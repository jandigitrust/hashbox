"""Private Page Blob staging and one conditional REST Gallery publication."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import time
import uuid

from hashbox.build.remote import RemoteSSH
from hashbox.operation import state
from hashbox.project.config import AzureProfile
from .builder import _workdir
from . import builder_claim
from .cli import AzureCLI, AzureError
from .errors import DemoError, _log, _require
from .resources import _deployment, _json_file


def _staging(root: Path, azure: AzureCLI, record: dict) -> None:
    account = f"hbxd{record['run_id']}"
    tags = {"hashbox_demo_run": record["run_id"], "hashbox_demo_role": "image"}
    _log("Creating private VHD staging storage...")
    response = _deployment(root, azure, record, "image", "staging",
                           "infra/providers/azure/cvm/staging.arm.json",
                           {"storageAccountName": account, "location": record["location"], "resourceTags": tags},
                           pre_phases={"image-group-created"})
    _staging_readback(root, azure, record, response)


def _staging_readback(root: Path, azure: AzureCLI, record: dict, response: dict,
                      *, checkpoint: bool = True) -> None:
    group = record["groups"]["image"]["name"]
    account = f"hbxd{record['run_id']}"
    blob_name = f"hashbox-demo-{record['run_id']}.vhd"
    _require((response.get("properties") or {}).get("provisioningState") == "Succeeded",
             "staging deployment has not succeeded; retry readback later")
    outputs = response["properties"].get("outputs") or {}
    storage_id = outputs.get("storageAccountId", {}).get("value")
    endpoint = outputs.get("blobEndpoint", {}).get("value")
    expected_id = record["groups"]["image"]["id"] + f"/providers/Microsoft.Storage/storageAccounts/{account}"
    _require(isinstance(storage_id, str) and storage_id.casefold() == expected_id.casefold(),
             "staging storage account ID differs")
    _require(endpoint == f"https://{account}.blob.core.windows.net/", "staging Blob endpoint differs")
    observed = azure.json("storage", "account", "show", "--resource-group", group, "--name", account)
    _require(observed.get("id", "").casefold() == storage_id.casefold() and
             (observed.get("tags") or {}).get("hashbox_demo_run") == record["run_id"] and
             (observed.get("tags") or {}).get("hashbox_demo_role") == "image",
             "staging storage identity or ownership tags differ")
    _require(observed.get("allowBlobPublicAccess") is False and observed.get("allowSharedKeyAccess") is True,
             "staging storage access policy differs from the private Gallery-import route")
    container = azure.json("storage", "container-rm", "show", "--resource-group", group,
                           "--storage-account", account, "--name", "vhds")
    _require((container.get("publicAccess") or "None").casefold() == "none", "staging container is public")
    record["resources"].update(storage_account_name=account, storage_account_id=storage_id,
                               blob_name=blob_name, blob_uri=endpoint + "vhds/" + blob_name)
    if checkpoint:
        state.advance(root, record, "staging-created")


def _recover_staging(root: Path, azure: AzureCLI, record: dict) -> None:
    """Read the exact submitted deployment; never replay an uncertain ARM write."""
    directory = state.run_path(root, record["run_id"])
    params = directory / "staging.parameters.json"
    _require(params.is_file(), "saved staging request is missing")
    saved = json.loads(params.read_text(encoding="utf-8"))["parameters"]
    expected = {"storageAccountName": f"hbxd{record['run_id']}",
                "location": record["location"],
                "resourceTags": {"hashbox_demo_run": record["run_id"],
                                 "hashbox_demo_role": "image"}}
    _require(saved == {key: {"value": value} for key, value in expected.items()},
             "saved staging request differs from this run")
    response = azure.json("deployment", "group", "show", "--resource-group",
                          record["groups"]["image"]["name"], "--name",
                          f"hbx-staging-{record['run_id']}")
    _require((response.get("properties") or {}).get("parameters") == saved,
             "Azure staging deployment parameters differ from the saved request")
    _staging_readback(root, azure, record, response,
                      checkpoint=record["phase"] in {"staging-submitted", "staging-created"})


def _grant_builder_blob(root: Path, azure: AzureCLI, record: dict) -> None:
    builder_claim.assert_held(azure, record)
    storage_id = record["resources"]["storage_account_id"]
    principal = record["resources"]["builder_principal_id"]
    existing = azure.json("role", "assignment", "list", "--all", "--scope", storage_id,
                          "--assignee-object-id", principal,
                          "--fill-principal-name", "false", "--fill-role-definition-name", "false")
    _require(isinstance(existing, list) and not any(
        item.get("scope", "").casefold() == storage_id.casefold() and
        item.get("principalId", "").casefold() == principal.casefold() and
        item.get("roleDefinitionId", "").casefold().endswith(
            "/ba92f5b4-2d11-453d-a403-e96b0029c9fe") for item in existing),
        "builder already has a Blob grant on this storage account")
    assignment_name = str(uuid.uuid5(uuid.NAMESPACE_URL,
                                     f"{record['run_id']}:{storage_id.casefold()}:{principal.casefold()}"))
    assignment_id = (storage_id + "/providers/Microsoft.Authorization/roleAssignments/" +
                     assignment_name)
    # Save the exact ID before Azure writes: a lost create response must still
    # leave cleanup able to revoke this run's grant.
    record["resources"]["blob_role_assignment_id"] = assignment_id
    state.advance(root, record, "blob-role-create-submitted")
    assignment = azure.json(
        "role", "assignment", "create", "--assignee-object-id", principal,
        "--assignee-principal-type", "ServicePrincipal", "--role", "Storage Blob Data Contributor",
        "--scope", storage_id, "--name", assignment_name, timeout=180,
    )
    _require(isinstance(assignment, dict) and
             assignment.get("id", "").casefold() == assignment_id.casefold(),
             "builder Blob role assignment readback differs")
    _require(assignment.get("principalId", "").casefold() == principal.casefold() and
             assignment.get("scope", "").casefold() == storage_id.casefold() and
             assignment.get("roleDefinitionId", "").casefold().endswith(
                 "/ba92f5b4-2d11-453d-a403-e96b0029c9fe"),
             "builder Blob role principal, scope or definition differs")
    record["resources"]["blob_role_assignment_id"] = assignment_id
    state.advance(root, record, "blob-role-created")


def _recover_builder_blob_role(root: Path, azure: AzureCLI, record: dict) -> None:
    """Accept only the one exact role assignment created for this builder."""
    storage_id = record["resources"]["storage_account_id"]
    principal = record["resources"]["builder_principal_id"]
    saved = record["resources"].get("blob_role_assignment_id")
    _require(isinstance(saved, str) and saved.casefold().startswith(
             (storage_id + "/providers/Microsoft.Authorization/roleAssignments/").casefold()),
             "builder Blob grant has no pre-recorded assignment identity")
    assignments = azure.json("role", "assignment", "list", "--all", "--scope", storage_id,
                             "--assignee-object-id", principal,
                             "--fill-principal-name", "false",
                             "--fill-role-definition-name", "false")
    _require(isinstance(assignments, list), "Blob role assignment readback is invalid")
    matches = [item for item in assignments if
               item.get("id", "").casefold() == saved.casefold() and
               item.get("scope", "").casefold() == storage_id.casefold() and
               item.get("principalId", "").casefold() == principal.casefold() and
               item.get("roleDefinitionId", "").casefold().endswith(
                   "/ba92f5b4-2d11-453d-a403-e96b0029c9fe") and
               item.get("id", "").casefold().startswith(
                   (storage_id + "/providers/Microsoft.Authorization/roleAssignments/").casefold())]
    _require(len(matches) == 1, "expected one exact builder Blob role; inspect before retry")
    if record["phase"] in {"blob-role-create-submitted", "blob-role-created"}:
        state.advance(root, record, "blob-role-created")


def _stage_blob(root: Path, profile: AzureProfile, record: dict, *, upload: bool = True) -> None:
    resources = record["resources"]
    remote = RemoteSSH(resources["builder_public_ip"], profile.ssh_private_key,
                       state.run_path(root, record["run_id"]) / "builder.known_hosts")
    account = resources["storage_account_name"]
    blob = resources["blob_name"]
    signed = f"{_workdir(record)}/dist/secure-boot"
    source = f"{signed}/HashBox-demo-secureboot-x86_64.vhd"
    readback = f"{signed}/readback.vhd"
    _log("Authenticating the builder managed identity for its storage account...")
    remote.run(["az", "login", "--identity", "--allow-no-subscriptions", "--output", "none"], timeout=120)
    for attempt in range(30):
        try:
            remote.run(["az", "storage", "container", "show", "--account-name", account,
                        "--name", "vhds", "--auth-mode", "login", "--output", "none"], timeout=90)
            break
        except Exception:
            if attempt == 29:
                raise DemoError("builder Blob data-plane role did not become effective")
            time.sleep(20)
    if upload:
        _log("Uploading the signed VHD as a new Page Blob from the builder...")
        state.advance(root, record, "blob-upload-submitted")
        command = (
            f"az storage blob upload --account-name {account} --container-name vhds "
            f"--name {blob} --file {source} --type page --auth-mode login "
            "--overwrite false --output none"
        )
        remote.run_logged("blob-upload", command, timeout=7200)
    # A resumed upload must already exist; never replay a possibly completed write.
    size_text = remote.run(["az", "storage", "blob", "show", "--account-name", account,
                            "--container-name", "vhds", "--name", blob, "--auth-mode", "login",
                            "--query", "properties.contentLength", "--output", "tsv"], timeout=90)
    _require(int(size_text) == record["artifacts"]["derived_vhd_size"], "staged Blob size differs")
    kind = remote.run(["az", "storage", "blob", "show", "--account-name", account,
                       "--container-name", "vhds", "--name", blob, "--auth-mode", "login",
                       "--query", "properties.blobType", "--output", "tsv"], timeout=90)
    _require(kind == "PageBlob", "staged Blob is not a Page Blob")
    _log("Downloading the staged Blob on the builder for a full SHA-256 readback...")
    remote.run(["rm", "-f", "--", readback], timeout=60)
    download = (
        f"az storage blob download --account-name {account} --container-name vhds "
        f"--name {blob} --file {readback} --auth-mode login --overwrite false --output none"
    )
    remote.run_logged("blob-readback", download, timeout=7200)
    digest = remote.run(["sha256sum", readback], timeout=120).split()[0]
    _require(digest == record["artifacts"]["derived_vhd_sha256"], "staged Blob bytes differ from signed VHD")
    remote.run(["rm", "--", readback], timeout=60)
    if record["phase"] in {"blob-upload-submitted", "blob-verified"}:
        state.advance(root, record, "blob-verified")


def _version_request(record: dict, tags: dict[str, str], cert_b64: str) -> dict:
    """Build the exact conditional REST request for this run's version."""
    return {
        "location": record["location"],
        "tags": tags,
        "properties": {
            "publishingProfile": {
                "excludeFromLatest": True, "replicationMode": "Full",
                "targetRegions": [{"name": record["location"], "regionalReplicaCount": 1,
                                   "storageAccountType": "Standard_LRS", "excludeFromLatest": True}],
            },
            "storageProfile": {"osDiskImage": {
                "hostCaching": "ReadOnly",
                "source": {"uri": record["resources"]["blob_uri"],
                           "storageAccountId": record["resources"]["storage_account_id"]},
            }},
            "safetyProfile": {"allowDeletionOfReplicatedLocations": True},
            "securityProfile": {"uefiSettings": {
                "signatureTemplateNames": ["MicrosoftUefiCertificateAuthorityTemplate"],
                "additionalSignatures": {"db": [{"type": "x509", "value": [cert_b64]}]},
            }},
        },
    }


def _wait_version(azure: AzureCLI, version_id: str) -> None:
    """Wait for this submitted version without submitting it again."""
    url = f"https://management.azure.com{version_id}?api-version=2025-12-03"
    deadline = time.monotonic() + 90 * 60
    for attempt in range(270):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            observed = azure.json("rest", "--method", "get", "--url", url,
                                  timeout=min(120, max(1, int(remaining))))
        except AzureError as error:
            if "404" not in str(error) or attempt >= 6:
                raise
            time.sleep(min(20, max(0, deadline - time.monotonic())))
            continue
        phase = (observed.get("properties") or {}).get("provisioningState")
        if phase == "Succeeded":
            return
        if phase in {"Failed", "Canceled"}:
            raise DemoError(f"Gallery version provisioning {phase}")
        if attempt % 3 == 0:
            _log(f"Gallery version provisioning: {phase}...")
        time.sleep(min(20, max(0, deadline - time.monotonic())))
    raise DemoError("Gallery version did not finish within 90 minutes")



def _read_image_deployment(root: Path, azure: AzureCLI, record: dict,
                           label: str, parameters: dict) -> None:
    """Reconcile an already submitted Gallery ARM request by exact readback."""
    path = state.run_path(root, record["run_id"]) / f"{label}.parameters.json"
    _require(path.is_file(), f"saved {label} ARM request is missing")
    saved = json.loads(path.read_text(encoding="utf-8"))["parameters"]
    _require(saved == {key: {"value": value} for key, value in parameters.items()},
             f"saved {label} ARM request differs from this run")
    response = azure.json("deployment", "group", "show", "--resource-group",
                          record["groups"]["image"]["name"], "--name",
                          f"hbx-{label}-{record['run_id']}")
    properties = response.get("properties") or {}
    _require(properties.get("parameters") == saved and
             properties.get("provisioningState") == "Succeeded",
             f"submitted {label} ARM deployment has not succeeded")


def _gallery(root: Path, azure: AzureCLI, record: dict, cert_b64: str, *, resume: str | None = None) -> None:
    group = record["groups"]["image"]["name"]
    run_id = record["run_id"]
    gallery = f"HbxDemo{run_id}"
    definition = "HashBoxDemo"
    version = "1.0.0"
    tags = {"hashbox_demo_run": run_id, "hashbox_demo_role": "image"}
    common = {"galleryName": gallery, "location": record["location"], "resourceTags": tags}
    _log("Creating the run-owned Compute Gallery and image definition...")
    if resume in {"gallery-submitted", "definition-submitted"}:
        _read_image_deployment(root, azure, record, "gallery", common)
    else:
        _deployment(root, azure, record, "image", "gallery", "infra/providers/azure/cvm/gallery.arm.json",
                    common, pre_phases={"builder-retained", "builder-retired"})
    gallery_readback = azure.json("sig", "show", "--resource-group", group, "--gallery-name", gallery)
    _require(gallery_readback.get("id", "").casefold() ==
             (record["groups"]["image"]["id"] +
              f"/providers/Microsoft.Compute/galleries/{gallery}").casefold() and
             (gallery_readback.get("tags") or {}).get("hashbox_demo_run") == run_id and
             (gallery_readback.get("tags") or {}).get("hashbox_demo_role") == "image",
             "Gallery ID or ownership differs")
    definition_parameters = {**common, "imageDefinitionName": definition}
    if resume == "definition-submitted":
        _read_image_deployment(root, azure, record, "definition", definition_parameters)
    else:
        _deployment(root, azure, record, "image", "definition", "infra/providers/azure/cvm/gallery-definition.arm.json",
                    definition_parameters, pre_phases={"gallery-submitted"})
    image = azure.json("sig", "image-definition", "show", "--resource-group", group,
                       "--gallery-name", gallery, "--gallery-image-definition", definition)
    expected_image_id = (record["groups"]["image"]["id"] +
                         f"/providers/Microsoft.Compute/galleries/{gallery}/images/{definition}")
    _require(image.get("id", "").casefold() == expected_image_id.casefold() and
             (image.get("tags") or {}).get("hashbox_demo_run") == run_id and
             (image.get("tags") or {}).get("hashbox_demo_role") == "image",
             "Gallery definition ID or ownership differs")
    features = {item.get("name"): item.get("value") for item in image.get("features", [])}
    _require(features.get("SecurityType") == "TrustedLaunchAndConfidentialVmSupported",
             "Gallery definition does not support custom UEFI DB and CVM")

    version_id = f"{image['id']}/versions/{version}"
    listed = azure.json("resource", "list", "--resource-group", group, timeout=120)
    _require(not any(item.get("id", "").casefold() == version_id.casefold() for item in listed),
             "exact Gallery version already exists")
    version_tags = {**tags, "artifact_sha256": record["artifacts"]["derived_vhd_sha256"],
                    "uefi_db_sha256": record["artifacts"]["uefi_db_certificate_sha256"]}
    body_path = state.run_path(root, run_id) / "version-1-0-0.request.json"
    request = _version_request(record, version_tags, cert_b64)
    if body_path.exists() or body_path.is_symlink():
        # A stop after writing this file, but before the PUT checkpoint, may
        # leave the definition phase saved. Reuse only the exact saved bytes.
        expected = (json.dumps(request, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _require(resume == "definition-submitted" and not record.get("gallery_publication") and
                 body_path.is_file() and not body_path.is_symlink() and
                 body_path.read_bytes() == expected,
                 "saved Gallery request differs before publication")
    else:
        _json_file(body_path, request)
    record["resources"].update(gallery_name=gallery, image_definition_name=definition,
                               gallery_version=version, gallery_version_id=version_id)
    record["gallery_publication"] = {
        "transport": "rest", "api_version": "2025-12-03", "version_id": version_id,
        "request_file": body_path.name, "request_sha256": hashlib.sha256(body_path.read_bytes()).hexdigest(),
        "conditional_header": "If-None-Match=*",
    }
    state.advance(root, record, "gallery-version-put-submitted")
    _log("Publishing one exact Gallery version with conditional REST PUT...")
    url = f"https://management.azure.com{version_id}?api-version=2025-12-03"
    azure.call("rest", "--method", "put", "--url", url,
               "--headers", "If-None-Match=*", "Content-Type=application/json",
               "--body", f"@{body_path}", timeout=300)
    _wait_version(azure, version_id)
    state.advance(root, record, "gallery-version-provisioned")

    _gallery_readback(root, azure, record, cert_b64)


def _recover_gallery(root: Path, azure: AzureCLI, record: dict, cert_b64: str) -> None:
    """Finish only the exact saved conditional PUT; never send it again."""
    publication = record.get("gallery_publication") or {}
    version_id = record["resources"].get("gallery_version_id")
    body_path = state.run_path(root, record["run_id"]) / "version-1-0-0.request.json"
    _require(version_id and publication.get("version_id") == version_id and
             publication.get("transport") == "rest" and
             publication.get("conditional_header") == "If-None-Match=*" and
             publication.get("request_file") == body_path.name and body_path.is_file() and
             hashlib.sha256(body_path.read_bytes()).hexdigest() == publication.get("request_sha256"),
             "saved Gallery PUT identity or request digest differs")
    tags = {"hashbox_demo_run": record["run_id"], "hashbox_demo_role": "image",
            "artifact_sha256": record["artifacts"]["derived_vhd_sha256"],
            "uefi_db_sha256": record["artifacts"]["uefi_db_certificate_sha256"]}
    _require(json.loads(body_path.read_text(encoding="utf-8")) ==
             _version_request(record, tags, cert_b64),
             "saved Gallery PUT body differs from the verified signed VHD")
    _wait_version(azure, version_id)
    _gallery_readback(root, azure, record, cert_b64)


def _gallery_readback(root: Path, azure: AzureCLI, record: dict, cert_b64: str) -> None:
    version_id = record["resources"]["gallery_version_id"]
    url = f"https://management.azure.com{version_id}?api-version=2025-12-03"
    version_tags = {"hashbox_demo_run": record["run_id"], "hashbox_demo_role": "image",
                    "artifact_sha256": record["artifacts"]["derived_vhd_sha256"],
                    "uefi_db_sha256": record["artifacts"]["uefi_db_certificate_sha256"]}
    observed = azure.json("rest", "--method", "get", "--url", url, timeout=120)
    properties = observed.get("properties") or {}
    _require(observed.get("id", "").casefold() == version_id.casefold() and
             properties.get("provisioningState") == "Succeeded", "Gallery version readback differs")
    observed_tags = observed.get("tags") or {}
    _require(all(observed_tags.get(key) == value for key, value in version_tags.items()),
             "Gallery version ownership or digest tags differ")
    source = ((properties.get("storageProfile") or {}).get("osDiskImage") or {}).get("source") or {}
    _require(source.get("uri") == record["resources"]["blob_uri"] and
             source.get("storageAccountId", "").casefold() ==
             record["resources"]["storage_account_id"].casefold(),
             "Gallery version source Blob identity differs")
    uefi = ((properties.get("securityProfile") or {}).get("uefiSettings") or {})
    if uefi:
        _require("MicrosoftUefiCertificateAuthorityTemplate" in (uefi.get("signatureTemplateNames") or []),
                 "Gallery version UEFI signature template differs")
    signatures = ((uefi.get("additionalSignatures") or {}).get("db") or [])
    values = [value for item in signatures if item.get("type") == "x509"
              for value in item.get("value", [])]
    if values:
        expected = base64.b64decode(cert_b64, validate=True)
        if not any(base64.b64decode(value, validate=True) == expected for value in values):
            record["blocker"] = "The completed Azure Gallery version returned a different UEFI DB certificate."
            state.advance(root, record, "gallery-uefi-blocked")
            raise DemoError(record["blocker"])
    record["gallery_api_certificate_observed"] = bool(values)
    record["gallery_publication"]["readback"] = "certificate-present" if values else "omitted-guest-required"
    if record["phase"] in {"gallery-version-put-submitted", "gallery-version-provisioned",
                           "gallery-api-checked"}:
        state.advance(root, record, "gallery-api-checked")
