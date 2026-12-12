"""OpenTofu builder, pinned SSH build, signing and retirement."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import ssl
import subprocess
import tarfile
import tempfile
import time

from hashbox.build.remote import RemoteError, RemoteSSH, pinned_host_key
from hashbox.build.live_log import follow_image_log
from hashbox.build import script_integrity
from hashbox.build.signing import certificate_identity, sign
from hashbox.operation import state, timing
from hashbox.project.config import AzureProfile, ConfigError
from hashbox.project.setup import current_ssh_source
from .cli import AzureCLI, power_codes
from . import builder_claim
from .errors import DemoError, _log, _require
from .resources import _group_readback


def _workdir(record: dict) -> str:
    return record["resources"].get("builder_workdir", "/home/hashbox-builder/project")


def _archive_path(record: dict) -> str:
    return record["resources"].get("builder_source_archive", "/home/hashbox-builder/source.tar.gz")


def _owner(record: dict) -> str:
    return record.get("builder_owner_run_id", record["run_id"])


def _builder_from_group(azure: AzureCLI, profile: AzureProfile, group_name: str) -> dict:
    """Read an explicitly selected HashBox builder without inventing past run state.

    The operator selects a group in the profile's subscription. Azure must
    confirm its original owner, canonical VM and image. Reuse then applies the
    normal identity and deallocation checks. SSH authenticates the configured
    key after startup: Azure's provisioning model can retain an older key after
    the guest's authorized_keys has been updated through VMAccess.
    """
    match = re.fullmatch(r"hbx-demo-([0-9a-f]{16})-builder-rg", group_name)
    _require(match is not None, "selected builder must be a HashBox builder group")
    owner = match.group(1)
    group_id = f"/subscriptions/{profile.subscription_id}/resourceGroups/{group_name}"
    candidate = {
        "run_id": owner, "subscription_id": profile.subscription_id, "location": profile.location,
        "groups": {"builder": {"name": group_name, "id": group_id, "observed": True}},
        "resources": {},
    }
    _group_readback(azure, candidate, "builder")
    name = "hashbox-builder-" + hashlib.sha256(owner.encode()).hexdigest()[:10]
    vm = azure.json("vm", "show", "--resource-group", group_name, "--name", name, timeout=90)
    os_profile = vm.get("osProfile") or {}
    _require(os_profile.get("adminUsername") == "hashbox-builder",
             "selected builder has a different administrator account")
    storage = vm.get("storageProfile") or {}
    image = storage.get("imageReference") or {}
    version = image.get("exactVersion") or image.get("version")
    _require((storage.get("osDisk") or {}).get("osType") == "Linux" and
             image.get("publisher") == "Canonical" and image.get("offer") == "ubuntu-24_04-lts" and
             image.get("sku") == "server" and isinstance(version, str) and
             re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version) is not None,
             "selected builder lacks the expected pinned Ubuntu image")
    principal = (vm.get("identity") or {}).get("principalId")
    _require(isinstance(principal, str) and
             re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", principal) is not None,
             "selected builder lacks its managed identity")
    builder_claim.identity(vm, principal)
    pip = azure.json("network", "public-ip", "show", "--resource-group", group_name,
                     "--name", name + "-pip", timeout=90)
    address = pip.get("ipAddress")
    try:
        ipaddress.ip_address(address)
    except ValueError:
        raise DemoError("selected builder lacks a public IP address") from None
    candidate["resources"] = {
        "builder_vm_name": name, "builder_public_ip": address, "builder_principal_id": principal,
        "builder_size": profile.builder_size, "builder_image_version": version,
        "builder_ssh_public_key_sha256": hashlib.sha256(profile.ssh_public_key.encode()).hexdigest(),
    }
    return candidate


def _confirm_role_absent(readback) -> None:
    """Require repeated exact-role absence after a submitted deletion."""
    consecutive = 0
    for attempt in range(12):
        consecutive = consecutive + 1 if not readback() else 0
        if consecutive == 3:
            return
        if attempt < 11:
            time.sleep(2)
    raise DemoError("builder Blob role deletion is not yet confirmed")


def _reusable_builder(azure: AzureCLI, origin: dict) -> bool:
    """Read exact Azure identity and deallocated state before lending a builder."""
    group = origin["groups"]["builder"]
    resources = origin["resources"]
    if not azure.group_exists(group["name"]):
        return False
    _group_readback(azure, origin, "builder")
    name = resources["builder_vm_name"]
    expected = group["id"] + "/providers/Microsoft.Compute/virtualMachines/" + name
    vm = azure.json("vm", "show", "--resource-group", group["name"], "--name", name, timeout=90)
    tags = vm.get("tags") or {}
    _require(vm.get("id", "").casefold() == expected.casefold() and
             tags.get("hashbox_demo_run") == origin["run_id"] and
             tags.get("hashbox_demo_role") == "builder" and
             (vm.get("hardwareProfile") or {}).get("vmSize") == resources["builder_size"] and
             (vm.get("identity") or {}).get("principalId", "").casefold() ==
             resources["builder_principal_id"].casefold(),
             "retained builder VM identity, size or principal differs")
    builder_claim.identity(vm, resources["builder_principal_id"])
    if (vm.get("tags") or {}).get(builder_claim.TAG):
        return False
    builder_claim.no_assignments(azure, resources["builder_principal_id"])
    pip_name = name + "-pip"
    pip = azure.json("network", "public-ip", "show", "--resource-group", group["name"],
                     "--name", pip_name, timeout=90)
    pip_id = group["id"] + "/providers/Microsoft.Network/publicIPAddresses/" + pip_name
    pip_tags = pip.get("tags") or {}
    _require(pip.get("id", "").casefold() == pip_id.casefold() and
             pip.get("ipAddress") == resources["builder_public_ip"] and
             pip_tags.get("hashbox_demo_run") == origin["run_id"] and
             pip_tags.get("hashbox_demo_role") == "builder",
             "retained builder public IP identity differs")
    view = azure.json("vm", "get-instance-view", "--resource-group", group["name"],
                      "--name", name, timeout=90)
    return "PowerState/deallocated" in power_codes(view)


def _tofu(root: Path, arguments: list[str], environment: dict[str, str], *, timeout: int) -> str:
    module = root / "infra/providers/azure/builder"
    command = ["tofu", f"-chdir={module}", *arguments]
    with timing.operation("opentofu", arguments[0]):
        try:
            result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise DemoError(f"OpenTofu {arguments[0]} did not complete: {type(error).__name__}") from error
        if result.returncode:
            raise DemoError(f"OpenTofu {arguments[0]} failed: {result.stderr[-700:] or result.stdout[-700:]}")
        return result.stdout.strip()


def _builder_apply(root: Path, profile: AzureProfile, record: dict) -> None:
    builder_claim.prepare_fresh_claim(root, record)
    directory = state.run_path(root, record["run_id"])
    tfstate = directory / "builder.tfstate"
    environment = os.environ.copy()
    environment.update({
        "TF_IN_AUTOMATION": "1",
        "TF_VAR_subscription_id": profile.subscription_id,
        "TF_VAR_location": profile.location,
        "TF_VAR_run_id": record["run_id"],
        "TF_VAR_builder_claim_value": builder_claim.claim_value(record),
        "TF_VAR_resource_group_name": record["groups"]["builder"]["name"],
        "TF_VAR_ssh_public_key": profile.ssh_public_key,
        "TF_VAR_ssh_source_cidr": profile.ssh_source_cidr,
        "TF_VAR_vm_size": profile.builder_size,
        "TF_VAR_source_image_version": profile.builder_image_version,
    })
    _tofu(root, ["init", "-input=false", "-no-color", "-lockfile=readonly"], environment, timeout=600)
    _tofu(root, ["validate", "-no-color"], environment, timeout=120)
    state.advance(root, record, "builder-apply-submitted")
    record["builder_claim"] = "submitted"
    state.save(root, record)
    _log("Creating the fresh builder resource group and VM...")
    _tofu(root, ["apply", "-auto-approve", "-input=false", "-no-color", f"-state={tfstate}"], environment, timeout=1800)
    _recover_builder_apply(root, profile, AzureCLI(profile.subscription_id), record,
                           environment=environment)


def _recover_builder_apply(root: Path, profile: AzureProfile, azure: AzureCLI,
                           record: dict, *, environment: dict[str, str] | None = None) -> None:
    """Read completed local OpenTofu outputs and exact Azure builder identity."""
    _require(record["phase"] == "builder-apply-submitted", "builder apply recovery phase differs")
    tfstate = state.run_path(root, record["run_id"]) / "builder.tfstate"
    _require(not tfstate.is_symlink() and tfstate.is_file() and tfstate.stat().st_size <= 16 * 1024 * 1024,
             "completed local builder state is unavailable; inspect before cleanup")
    environment = environment or os.environ.copy()
    actual_group = _tofu(root, ["output", f"-state={tfstate}", "-raw", "resource_group"], environment, timeout=30)
    _require(actual_group == record["groups"]["builder"]["name"], "OpenTofu returned another builder group")
    ip = _tofu(root, ["output", f"-state={tfstate}", "-raw", "public_ip"], environment, timeout=30)
    ipaddress.ip_address(ip)
    vm = _tofu(root, ["output", f"-state={tfstate}", "-raw", "vm_name"], environment, timeout=30)
    principal = _tofu(root, ["output", f"-state={tfstate}", "-raw", "builder_principal_id"], environment, timeout=30)
    _require(bool(re.fullmatch(r"[0-9a-fA-F-]{36}", principal)), "builder principal ID is invalid")
    expected_vm = "hashbox-builder-" + hashlib.sha256(record["run_id"].encode()).hexdigest()[:10]
    _require(vm == expected_vm, "OpenTofu builder VM identity differs")
    _group_readback(azure, record, "builder")
    group = record["groups"]["builder"]
    observed_vm = azure.json("vm", "show", "--resource-group", group["name"], "--name", vm, timeout=90)
    vm_tags = observed_vm.get("tags") or {}
    _require(observed_vm.get("id", "").casefold() ==
             (group["id"] + "/providers/Microsoft.Compute/virtualMachines/" + vm).casefold() and
             vm_tags.get("hashbox_demo_run") == record["run_id"] and
             vm_tags.get("hashbox_demo_role") == "builder" and
             (observed_vm.get("hardwareProfile") or {}).get("vmSize") == profile.builder_size and
             (observed_vm.get("identity") or {}).get("principalId", "").casefold() == principal.casefold(),
             "OpenTofu builder VM readback differs")
    pip_name = vm + "-pip"
    observed_pip = azure.json("network", "public-ip", "show", "--resource-group", group["name"],
                              "--name", pip_name, timeout=90)
    pip_tags = observed_pip.get("tags") or {}
    _require(observed_pip.get("id", "").casefold() ==
             (group["id"] + "/providers/Microsoft.Network/publicIPAddresses/" + pip_name).casefold() and
             observed_pip.get("ipAddress") == ip and
             pip_tags.get("hashbox_demo_run") == record["run_id"] and
             pip_tags.get("hashbox_demo_role") == "builder",
             "OpenTofu builder public IP readback differs")
    record["groups"]["builder"]["observed"] = True
    record["resources"].update(builder_vm_name=vm, builder_public_ip=ip, builder_principal_id=principal)
    # The creation-time claim is already held, so claim() does not check
    # direct RBAC grants on this path. Check the verified principal first.
    builder_claim.no_assignments(azure, principal)
    builder_claim.claim(root, azure, record, require_deallocated=False)
    state.advance(root, record, "builder-created")


def _connect_builder(root: Path, profile: AzureProfile, azure: AzureCLI, record: dict) -> RemoteSSH:
    """Authenticate the current operator key over an Azure-pinned SSH channel."""
    builder_claim.assert_held(azure, record)
    group = record["groups"]["builder"]["name"]
    vm = record["resources"]["builder_vm_name"]
    ip = record["resources"]["builder_public_ip"]
    known_hosts = state.run_path(root, record["run_id"]) / "builder.known_hosts"
    pinned_host_key(azure, group, vm, ip, known_hosts)
    if not os.environ.get("HASHBOX_DEMO_SSH_SOURCE_CIDR"):
        try:
            observed = current_ssh_source()
        except ConfigError:
            observed = None  # The earlier CLI admission still selected an explicit /32.
        saved_source = record["resources"].get("builder_ssh_source_cidr", profile.ssh_source_cidr)
        if observed and observed != saved_source:
            raise DemoError(
                f"operator IP changed before builder SSH; run 'hashbox access sync --profile {profile.name}' "
                f"then 'hashbox resume {record['run_id']}'. If HTTPS and SSH use different exits, "
                "choose the SSH /32 with access sync --ssh-source."
            )
    remote = RemoteSSH(ip, profile.ssh_private_key, known_hosts)
    try:
        remote.run(["true"], timeout=60)
    except RemoteError as error:
        if "timed out" in str(error).lower():
            raise DemoError(
                f"builder SSH port 22 timed out; check the SSH egress route and owned NSG rule. "
                f"Then run 'hashbox access sync --profile {profile.name}' and "
                f"'hashbox resume {record['run_id']}'. If SSH exits through another IP, "
                "pass --ssh-source ADDRESS/32 to access sync."
            ) from error
        raise
    return remote


def _builder_build(root: Path, profile: AzureProfile, azure: AzureCLI, record: dict,
                   *, resume_startup: bool = False) -> tuple[dict, str]:
    remote = _connect_builder(root, profile, azure, record)
    directory = state.run_path(root, record["run_id"])
    workdir = _workdir(record)
    if resume_startup:
        # No source-on-builder checkpoint exists yet. Preserve a partial
        # extraction from the interrupted upload before starting it afresh.
        backup = f"{workdir}.interrupted-{secrets.token_hex(4)}"
        remote.run(["sh", "-c", f"if [ -e {shlex.quote(workdir)} ]; then "
                    f"mv -- {shlex.quote(workdir)} {shlex.quote(backup)}; fi"], timeout=120)
    archive = directory / "source.tar.gz"
    _log("Uploading the bounded source archive to the builder...")
    remote.upload(archive, Path(_archive_path(record)).name, timeout=300)
    remote_sha = remote.run(["sha256sum", _archive_path(record)], timeout=60).split()[0]
    _require(remote_sha == record["artifacts"]["source_archive_sha256"], "builder source archive digest differs")
    remote.run(["sh", "-c", f"mkdir -m 700 {workdir} && tar -xzf {_archive_path(record)} -C {workdir}"], timeout=120)
    state.advance(root, record, "source-on-builder")
    _log("Checking authenticated Guix and Azure CLI on the builder...")
    remote.run_logged(f"install-guix-{record['run_id']}", f"sudo sh {workdir}/toolchain/builder/install-guix.sh", timeout=2700)
    remote.run_logged(f"install-azure-cli-{record['run_id']}", f"sudo sh {workdir}/toolchain/builder/install-azure-cli.sh", timeout=900)
    state.advance(root, record, "builder-ready")
    _log("Building the Guix raw image and fixed VHD on the builder...")
    _finish_existing_build(root, record, remote)
    state.advance(root, record, "base-vhd-built")
    return _sign_base_vhd(root, profile, record, remote, remote_sha)


def _capture_attestor_image(root: Path, record: dict, remote: RemoteSSH) -> None:
    """Bind the builder OCI bytes to this run when its saved source embeds Attestor."""
    source = state.run_path(root, record["run_id"]) / "source.tar.gz"
    with tarfile.open(source, "r:gz") as archive:
        if "toolchain/builder/build-attestor.sh" not in archive.getnames():
            return  # Older saved source archives predate the embedded collector.
        source_lock = json.load(archive.extractfile("ATTESTOR_LOCK.json"))
    workdir = _workdir(record)
    metadata = json.loads(remote.run(["cat", f"{workdir}/dist/attestor.oci.json"], timeout=60))
    _require(metadata.get("commit") == source_lock["commit"] and
             metadata.get("tree") == source_lock["tree"] and
             re.fullmatch(r"[0-9a-f]{64}", metadata.get("archive_sha256", "")) is not None and
             re.fullmatch(r"sha256:[0-9a-f]{64}", metadata.get("manifest_digest", "")) is not None,
             "builder Attestor OCI metadata differs from saved source")
    actual = remote.run(["sha256sum", f"{workdir}/dist/attestor.oci.tar"], timeout=300).split()[0]
    _require(actual == metadata["archive_sha256"], "builder Attestor OCI archive bytes differ")
    record["artifacts"]["attestor_oci"] = metadata
    state.save(root, record)


def _sign_base_vhd(root: Path, profile: AzureProfile, record: dict, remote: RemoteSSH,
                   remote_sha: str) -> tuple[dict, str]:
    workdir = _workdir(record)
    base = f"{workdir}/dist/HashBox-azure-gen2-x86_64.vhd"
    _log("Transferring the unsigned EFI entry for local signing; the VHD stays on the builder...")
    signed_output = f"{workdir}/dist/secure-boot"
    signing_dir = f"{workdir}/dist/signing-{record['run_id']}"
    unsigned_remote = signing_dir + "/unsigned.efi"
    signed_remote = signing_dir + "/signed.efi"
    certificate_remote = signing_dir + "/certificate.pem"
    cert_sha, local_der = certificate_identity(profile, root)
    _require(record["resources"].get("secure_boot_certificate_sha256") == cert_sha,
             "Secure Boot certificate differs from the saved run")
    state.advance(root, record, "unsigned-entry-prepare-submitted")
    # A retry replaces only this run's scratch and uncommitted derived output.
    remote.run(["rm", "-rf", "--", signing_dir, signed_output], timeout=120)
    remote.run(["mkdir", "-m", "700", signing_dir], timeout=60)
    extract = (f"cd {workdir} && ./backends/guix/guix.sh shell --pure "
               f"-m backends/guix/manifests/secure-boot-tools.scm -- "
               f"python3 -I -B toolchain/secure-boot/uki.py "
               f"--source-artifact {base} --output {unsigned_remote}")
    remote.run(["sh", "-c", extract], timeout=600)
    unsigned_size = int(remote.run(["stat", "-c", "%s", unsigned_remote], timeout=60))
    _require(0 < unsigned_size <= 64 * 1024 * 1024, "unsigned EFI entry exceeds its source bound")
    unsigned_sha = remote.run(["sha256sum", unsigned_remote], timeout=60).split()[0]
    saved_unsigned = record["artifacts"].get("unsigned_efi_sha256")
    _require(saved_unsigned is None or saved_unsigned == unsigned_sha,
             "resumed unsigned EFI differs from this run's earlier signing checkpoint")
    directory = state.run_path(root, record["run_id"])
    with tempfile.TemporaryDirectory(prefix="sign-", dir=directory) as temporary:
        unsigned = Path(temporary) / "unsigned.efi"
        signed = Path(temporary) / "signed.efi"
        remote.download_bounded(unsigned_remote, unsigned, maximum=unsigned_size, timeout=300)
        _require(unsigned.stat().st_size == unsigned_size and
                 hashlib.sha256(unsigned.read_bytes()).hexdigest() == unsigned_sha,
                 "transferred unsigned EFI entry differs from builder")
        record["artifacts"]["unsigned_efi_sha256"] = unsigned_sha
        state.advance(root, record, "unsigned-entry-downloaded")
        sign(profile, root, unsigned, signed,
             source_archive=directory / "source.tar.gz",
             source_sha256=record["artifacts"]["source_archive_sha256"])
        signed_sha = hashlib.sha256(signed.read_bytes()).hexdigest()
        record["artifacts"]["signed_efi_sha256"] = signed_sha
        state.advance(root, record, "signed-entry-upload-submitted")
        remote.transfer(signed, signed_remote, timeout=300)
        public_certificate = Path(temporary) / "certificate.pem"
        public_certificate.write_text(ssl.DER_cert_to_PEM_cert(local_der), encoding="ascii")
        remote.transfer(public_certificate, certificate_remote, timeout=60)
    _require(remote.run(["sha256sum", signed_remote], timeout=60).split()[0] == signed_sha,
             "builder signed EFI entry differs from the locally signed file")
    _log("Embedding the locally signed EFI entry in the builder VHD...")
    sign_command = (
        f"cd {workdir} && "
        f"./toolchain/secure-boot/run-demo.sh {base} {remote_sha} {signed_output} "
        f"{signed_remote} {certificate_remote}"
    )
    remote.run_logged(f"secure-boot-{record['run_id']}", sign_command, timeout=3600)
    metadata_text = remote.run(["cat", f"{signed_output}/metadata.json"], timeout=60)
    try:
        metadata = json.loads(metadata_text)
    except json.JSONDecodeError as error:
        raise DemoError("builder Secure Boot metadata is not JSON") from error
    _require(metadata.get("schema") == "hashbox.demo-secure-boot/v1",
             "builder Secure Boot metadata schema differs")
    _require(metadata.get("source_archive_sha256") == remote_sha,
             "signed VHD is bound to another source archive")
    _require(bool(re.fullmatch(r"[0-9a-f]{64}", metadata.get("derived_vhd_sha256", ""))),
             "signed VHD digest is invalid")
    _require(metadata.get("derived_vhd_size", 0) > 0 and metadata.get("derived_vhd_size", 0) % 512 == 0,
             "signed VHD size is invalid")
    cert_b64 = remote.run(["base64", "-w0", f"{signed_output}/uefi-db.der"], timeout=60)
    certificate = base64.b64decode(cert_b64, validate=True)
    _require(hashlib.sha256(certificate).hexdigest() == metadata.get("uefi_db_certificate_sha256"),
             "public UEFI DB certificate differs from signed VHD metadata")
    _require(certificate == local_der and metadata.get("signed_efi_entry_sha256") == signed_sha,
             "builder VHD differs from the locally signed EFI entry or public certificate")
    record["artifacts"].update(metadata)
    state.advance(root, record, "signed-vhd-ready")
    return metadata, cert_b64


def _retire_builder(root: Path, azure: AzureCLI, record: dict, *, delete_builder: bool) -> None:
    """Retire the exact builder after Blob readback, including lost replies."""
    incoming_phase = record["phase"]
    if (incoming_phase != "builder-delete-submitted" and
            record.get("builder_claim") not in {"releasing", "released"}):
        builder_claim.assert_held(azure, record)
    assignment = record["resources"].get("blob_role_assignment_id")
    if assignment:
        storage_id = record["resources"]["storage_account_id"]
        principal = record["resources"]["builder_principal_id"]
        def matching_roles() -> list[dict]:
            roles = azure.json("role", "assignment", "list", "--all", "--scope", storage_id,
                               "--assignee-object-id", principal,
                               "--fill-principal-name", "false", "--fill-role-definition-name", "false")
            _require(isinstance(roles, list), "builder Blob role readback is invalid")
            exact = [item for item in roles if item.get("id", "").casefold() == assignment.casefold() and
                     item.get("scope", "").casefold() == storage_id.casefold() and
                     item.get("principalId", "").casefold() == principal.casefold() and
                     item.get("roleDefinitionId", "").casefold().endswith(
                         "/ba92f5b4-2d11-453d-a403-e96b0029c9fe")]
            _require(len(exact) <= 1, "builder Blob role readback is ambiguous")
            return exact

        matching = matching_roles()
        if incoming_phase == "blob-role-delete-submitted":
            _confirm_role_absent(matching_roles)
        elif matching:
            _log("Removing the temporary builder Blob role...")
            state.advance(root, record, "blob-role-delete-submitted")
            azure.call("role", "assignment", "delete", "--ids", assignment, timeout=120)
            _confirm_role_absent(matching_roles)
        else:
            # Without a saved deletion checkpoint, absence does not prove
            # this run ever created or removed the grant.
            raise DemoError("builder Blob role absence is unconfirmed after interruption")
        record["resources"].pop("blob_role_assignment_id", None)
        state.advance(root, record, "blob-role-deleted")
    group = record["groups"]["builder"]["name"]
    if delete_builder:
        _require(not record.get("builder_owner_run_id"), "a borrowed builder belongs to its original run")
        if azure.group_exists(group):
            _group_readback(azure, record, "builder")
            _require(incoming_phase != "builder-delete-submitted",
                     "submitted builder group deletion is unconfirmed; inspect status and cleanup")
            state.advance(root, record, "builder-delete-submitted")
            azure.group_delete(group)
            azure.group_wait_deleted(group)
            _require(not azure.group_exists(group), "builder group still exists after deletion")
        else:
            _require(incoming_phase in {"builder-delete-submitted", "builder-retired"},
                     "builder group disappeared before its deletion checkpoint")
        record["groups"]["builder"]["deleted"] = True
        record["builder_claim"] = "released"
        state.advance(root, record, "builder-retired")
        return
    _group_readback(azure, record, "builder")
    name = record["resources"]["builder_vm_name"]
    expected_id = record["groups"]["builder"]["id"] + "/providers/Microsoft.Compute/virtualMachines/" + name
    vm = azure.json("vm", "show", "--resource-group", group, "--name", name, timeout=90)
    tags = vm.get("tags") or {}
    _require(vm.get("id", "").casefold() == expected_id.casefold() and
             tags.get("hashbox_demo_run") == _owner(record) and
             tags.get("hashbox_demo_role") == "builder",
             "builder identity or ownership differs before retention")
    view = azure.json("vm", "get-instance-view", "--resource-group", group, "--name", name, timeout=90)
    if "PowerState/deallocated" not in power_codes(view):
        _require(incoming_phase != "builder-deallocate-submitted",
                 "submitted builder deallocation is unconfirmed; inspect status and cleanup")
        state.advance(root, record, "builder-deallocate-submitted")
        azure.call("vm", "deallocate", "--resource-group", group, "--name", name,
                   "--no-wait", timeout=120)
        for _ in range(30):
            view = azure.json("vm", "get-instance-view", "--resource-group", group,
                              "--name", name, timeout=90)
            if "PowerState/deallocated" in power_codes(view):
                break
            time.sleep(20)
        else:
            raise DemoError("retained builder did not deallocate within 10 minutes")
    record["builder_deallocation"] = "verified"
    if record.get("builder_claim") == "released":
        vm = builder_claim.read(azure, record)
        _require(not (vm.get("tags") or {}).get(builder_claim.TAG),
                 "released builder claim unexpectedly remains on the VM")
    else:
        builder_claim.release(root, azure, record)
    state.advance(root, record, "builder-retained")
    _log(f"Builder {group} retained deallocated; disk and public IP still cost money.")



def _builder_retirement_readback(azure: AzureCLI, record: dict) -> None:
    """Before CVM recovery, verify the builder no longer holds Blob access or compute."""
    _require(not record["resources"].get("blob_role_assignment_id"),
             "temporary builder Blob role is still recorded")
    group = record["groups"]["builder"]
    if record.get("builder_disposition", "delete") == "delete":
        _require(group.get("deleted") is True and not azure.group_exists(group["name"]),
                 "deleted builder group reappeared or deletion was not verified")
        return
    _group_readback(azure, record, "builder")
    vm_name = record["resources"]["builder_vm_name"]
    vm = azure.json("vm", "show", "--resource-group", group["name"], "--name", vm_name)
    _require(vm.get("id", "").casefold() ==
             (group["id"] + "/providers/Microsoft.Compute/virtualMachines/" + vm_name).casefold() and
             (vm.get("tags") or {}).get("hashbox_demo_run") == _owner(record) and
             (vm.get("tags") or {}).get("hashbox_demo_role") == "builder",
             "retained builder identity differs before CVM recovery")
    view = azure.json("vm", "get-instance-view", "--resource-group", group["name"],
                      "--name", vm_name, timeout=90)
    _require("PowerState/deallocated" in power_codes(view),
             "retained builder is not deallocated before CVM recovery")


def _revoke_failed_blob_role(root: Path, azure: AzureCLI, record: dict) -> None:
    """Remove only this run's exact temporary data-plane grant after failure."""
    assignment = record["resources"].get("blob_role_assignment_id")
    if not assignment:
        if record["phase"] == "blob-role-create-submitted":
            record["failure_blob_role_revocation"] = {"status": "unconfirmed-create"}
            state.save(root, record)
        return
    _group_readback(azure, record, "image")
    storage_id = record["resources"]["storage_account_id"]
    principal = record["resources"]["builder_principal_id"]
    _require(storage_id.casefold().startswith(
                 record["groups"]["image"]["id"].casefold() +
                 "/providers/microsoft.storage/storageaccounts/"),
             "builder Blob role scope differs from owned image group")
    storage = azure.json("storage", "account", "show", "--ids", storage_id)
    _require(storage.get("id", "").casefold() == storage_id.casefold() and
             (storage.get("tags") or {}).get("hashbox_demo_run") == record["run_id"] and
             (storage.get("tags") or {}).get("hashbox_demo_role") == "image",
             "builder Blob role storage ownership differs")

    def exact_assignment() -> list[dict]:
        listed = azure.json("role", "assignment", "list", "--all", "--scope", storage_id,
                            "--assignee-object-id", principal,
                            "--fill-principal-name", "false", "--fill-role-definition-name", "false")
        _require(isinstance(listed, list), "builder Blob role readback is invalid")
        return [item for item in listed if
                item.get("id", "").casefold() == assignment.casefold() and
                item.get("id", "").casefold().startswith(
                    (storage_id + "/providers/Microsoft.Authorization/roleAssignments/").casefold()) and
                item.get("scope", "").casefold() == storage_id.casefold() and
                item.get("principalId", "").casefold() == principal.casefold() and
                item.get("roleDefinitionId", "").casefold().endswith(
                    "/ba92f5b4-2d11-453d-a403-e96b0029c9fe")]
    found = exact_assignment()
    _require(len(found) <= 1, "builder Blob role is ambiguous")
    pending = (record.get("failure_blob_role_revocation") or {}).get("status") == "submitted"
    if pending or record["phase"] == "blob-role-delete-submitted":
        _confirm_role_absent(exact_assignment)
    elif found:
        record["failure_blob_role_revocation"] = {"status": "submitted", "assignment_id": assignment}
        state.save(root, record)
        azure.call("role", "assignment", "delete", "--ids", assignment, timeout=120)
        _confirm_role_absent(exact_assignment)
    else:
        raise DemoError("builder Blob role absence is unconfirmed after interruption")
    record["resources"].pop("blob_role_assignment_id", None)
    record["failure_blob_role_revocation"] = {"status": "verified", "assignment_id": assignment}
    state.save(root, record)


def _deallocate_failed_builder(root: Path, azure: AzureCLI, record: dict) -> None:
    if record.get("builder_claim") in {"unclaimed", "released", "not-acquired"}:
        return
    if record.get("builder_owner_run_id") and not record.get("builder_claim"):
        return  # This run failed before attempting to acquire the shared VM.
    group = record["groups"]["builder"]["name"]
    if not azure.group_exists(group):
        return
    _group_readback(azure, record, "builder")
    vm = record["resources"].get("builder_vm_name")
    if not vm:
        observed = azure.json("vm", "list", "--resource-group", group, timeout=90)
        owned = [item.get("name") for item in observed
                 if (item.get("tags") or {}).get("hashbox_demo_run") == _owner(record)
                 and (item.get("tags") or {}).get("hashbox_demo_role") == "builder"]
        _require(len(owned) <= 1, "builder group contains ambiguous owned VMs")
        vm = owned[0] if owned else None
    if not vm:
        return
    builder_claim.assert_held(azure, record)
    observed = azure.json("vm", "show", "--resource-group", group, "--name", vm, timeout=90)
    _require(observed.get("id", "").casefold() ==
             (record["groups"]["builder"]["id"] +
              "/providers/Microsoft.Compute/virtualMachines/" + vm).casefold() and
             (observed.get("tags") or {}).get("hashbox_demo_run") == _owner(record) and
             (observed.get("tags") or {}).get("hashbox_demo_role") == "builder",
             "failed builder VM identity or ownership differs")
    view = azure.json("vm", "get-instance-view", "--resource-group", group,
                      "--name", vm, timeout=90)
    if "PowerState/deallocated" in power_codes(view):
        record["builder_failure_deallocation"] = "verified"
        state.save(root, record)
        if state.retained_builder_owner(record):
            builder_claim.release(root, azure, record)
        return
    _require((record.get("builder_restart") or {}).get("status") != "submitted" or
             "PowerState/running" in power_codes(view),
             "builder start is unconfirmed and VM is not running; inspect status and cleanup")
    _require(record["phase"] not in {"builder-deallocate-submitted", "builder-delete-submitted"},
             "builder retirement operation is unconfirmed; inspect status and cleanup")
    _require(record.get("builder_failure_deallocation") != "submitted",
             "prior failed-builder deallocation is unconfirmed; inspect status and cleanup")
    record["builder_failure_deallocation"] = "submitted"
    state.save(root, record)
    azure.call("vm", "deallocate", "--resource-group", group, "--name", vm,
               "--no-wait", timeout=120)
    for _ in range(30):
        view = azure.json("vm", "get-instance-view", "--resource-group", group,
                          "--name", vm, timeout=90)
        codes = power_codes(view)
        if "PowerState/deallocated" in codes:
            record["builder_failure_deallocation"] = "verified"
            state.save(root, record)
            if state.retained_builder_owner(record):
                builder_claim.release(root, azure, record)
            return
        time.sleep(20)
    raise DemoError("builder deallocation was submitted but not verified")


def _ensure_builder_running(root: Path, azure: AzureCLI, record: dict) -> None:
    """Restart only the exact retained builder after verified deallocation."""
    builder_claim.assert_held(azure, record)
    _group_readback(azure, record, "builder")
    group = record["groups"]["builder"]
    name = record["resources"]["builder_vm_name"]
    expected_id = group["id"] + "/providers/Microsoft.Compute/virtualMachines/" + name
    vm = azure.json("vm", "show", "--resource-group", group["name"], "--name", name, timeout=90)
    tags = vm.get("tags") or {}
    _require(vm.get("id", "").casefold() == expected_id.casefold() and
             tags.get("hashbox_demo_run") == _owner(record) and
             tags.get("hashbox_demo_role") == "builder" and
             (vm.get("hardwareProfile") or {}).get("vmSize") == record["resources"].get("builder_size") and
             (vm.get("identity") or {}).get("principalId", "").casefold() ==
             record["resources"].get("builder_principal_id", "").casefold(),
             "retained builder VM identity, tags, size or principal differ")
    pip_name = name + "-pip"
    pip = azure.json("network", "public-ip", "show", "--resource-group", group["name"],
                     "--name", pip_name, timeout=90)
    pip_id = group["id"] + "/providers/Microsoft.Network/publicIPAddresses/" + pip_name
    pip_tags = pip.get("tags") or {}
    _require(pip.get("id", "").casefold() == pip_id.casefold() and
             pip.get("ipAddress") == record["resources"].get("builder_public_ip") and
             pip_tags.get("hashbox_demo_run") == _owner(record) and
             pip_tags.get("hashbox_demo_role") == "builder",
             "retained builder public IP identity differs")
    view = azure.json("vm", "get-instance-view", "--resource-group", group["name"],
                      "--name", name, timeout=90)
    codes = power_codes(view)
    if "PowerState/running" in codes:
        if (record.get("builder_restart") or {}).get("status") == "submitted":
            record["builder_restart"] = {"status": "verified", "at": state.utc_now(),
                                         "vm_id": expected_id, "public_ip_id": pip_id}
            state.save(root, record)
        return
    if "PowerState/deallocated" in codes:
        if record.get("builder_failure_deallocation") == "submitted":
            record["builder_failure_deallocation"] = "verified"
            state.save(root, record)
        _require((record.get("builder_restart") or {}).get("status") != "submitted",
                 "submitted builder start is unconfirmed; inspect status and cleanup")
        job = record.get("builder_image_job")
        if job and job.get("status") == "submitted":
            # The old transient service cannot survive this verified VM stop.
            # Keep the exact unit identity for bounded recovery after startup.
            job["deallocated_before_resume"] = True
        record["builder_restart"] = {"status": "submitted", "at": state.utc_now()}
        state.save(root, record)
        _log("Starting the exact retained builder for bounded resume...")
        azure.call("vm", "start", "--resource-group", group["name"], "--name", name,
                   "--no-wait", timeout=120)
    else:
        _require("PowerState/starting" in codes,
                 f"retained builder is in an unsupported power state: {sorted(codes)}")
    for _ in range(30):
        view = azure.json("vm", "get-instance-view", "--resource-group", group["name"],
                          "--name", name, timeout=90)
        if "PowerState/running" in power_codes(view):
            record["builder_restart"] = {"status": "verified", "at": state.utc_now(),
                                         "vm_id": expected_id, "public_ip_id": pip_id}
            state.save(root, record)
            return
        time.sleep(20)
    raise DemoError("retained builder did not reach running power state")


def _sync_builder_owner_ssh_cidr(root: Path, record: dict, cidr: str) -> None:
    owner_id = record.get("builder_owner_run_id")
    if not owner_id or not state.run_path(root, owner_id).exists():
        return
    with state.locked(root, owner_id):
        owner = state.load(root, owner_id)
        own_group = owner["groups"]["builder"]
        borrowed_group = record["groups"]["builder"]
        _require(not owner.get("builder_owner_run_id") and not own_group.get("deleted") and
                 owner["subscription_id"].casefold() == record["subscription_id"].casefold() and
                 owner["location"] == record["location"] and
                 own_group["id"].casefold() == borrowed_group["id"].casefold() and
                 own_group["name"] == borrowed_group["name"] and
                 all(owner["resources"].get(key) == record["resources"].get(key)
                     for key in ("builder_vm_name", "builder_public_ip", "builder_principal_id")),
                 "retained builder owner identity differs")
        previous = (record.get("builder_ssh_rule_update") or {}).get("from")
        _require(owner["resources"].get("builder_ssh_source_cidr") in {cidr, previous},
                 "retained builder owner SSH CIDR differs")
        if owner["resources"].get("builder_ssh_source_cidr") != cidr:
            owner["resources"]["builder_ssh_source_cidr"] = cidr
            state.save(root, owner)


def _builder_ssh_cidr(azure: AzureCLI, record: dict) -> str:
    """Read the exact owned NSG and its single expected SSH rule."""
    _group_readback(azure, record, "builder")
    name = record["resources"]["builder_vm_name"] + "-nsg"
    expected_id = (record["groups"]["builder"]["id"] +
                   "/providers/Microsoft.Network/networkSecurityGroups/" + name)
    observed = azure.json("network", "nsg", "show", "--resource-group",
                          record["groups"]["builder"]["name"], "--name", name)
    tags = observed.get("tags") or {}
    _require(observed.get("id", "").casefold() == expected_id.casefold() and
             tags.get("hashbox_demo_run") == _owner(record) and
             tags.get("hashbox_demo_role") == "builder", "builder NSG ownership differs")
    rules = observed.get("securityRules") or []
    _require(len(rules) == 1 and rules[0].get("name") == "AllowOperatorSSH",
             "builder NSG has unexpected security rules")
    rule = rules[0]
    expected = {"priority": 100, "direction": "Inbound", "access": "Allow",
                "protocol": "Tcp", "sourcePortRange": "*",
                "destinationPortRange": "22", "destinationAddressPrefix": "*"}
    _require(all(rule.get(key) == value for key, value in expected.items()),
             "builder SSH rule properties differ")
    return rule.get("sourceAddressPrefix", "")


def _refresh_builder_ssh_rule(root: Path, azure: AzureCLI, record: dict, cidr: str) -> None:
    builder_claim.assert_held(azure, record)
    current = _builder_ssh_cidr(azure, record)
    name = record["resources"]["builder_vm_name"] + "-nsg"
    expected_id = (record["groups"]["builder"]["id"] +
                   "/providers/Microsoft.Network/networkSecurityGroups/" + name)
    pending = record.get("builder_ssh_rule_update") or {}
    if pending.get("status") == "submitted":
        _require(current == pending.get("to"),
                 "submitted builder SSH update is unconfirmed; inspect status and cleanup")
        record["builder_ssh_rule_update"] = {**pending, "status": "verified"}
        record["resources"]["builder_ssh_source_cidr"] = current
        state.save(root, record)
        _sync_builder_owner_ssh_cidr(root, record, current)
    saved = record["resources"].get("builder_ssh_source_cidr")
    _require(current == saved or (saved is None and current == cidr),
             "builder SSH ingress changed outside this run")
    if saved is None:
        record["resources"]["builder_ssh_source_cidr"] = current
        state.save(root, record)
    if current == cidr:
        _sync_builder_owner_ssh_cidr(root, record, current)
        return
    record["builder_ssh_rule_update"] = {"status": "submitted", "from": current,
                                         "to": cidr, "nsg_id": expected_id}
    state.save(root, record)
    _log("Updating the owned builder SSH rule for the current operator IPv4 /32...")
    updated = azure.json("network", "nsg", "rule", "update", "--resource-group",
                         record["groups"]["builder"]["name"], "--nsg-name", name,
                         "--name", "AllowOperatorSSH", "--source-address-prefixes", cidr, timeout=180)
    _require(updated.get("sourceAddressPrefix") == cidr and updated.get("provisioningState") == "Succeeded",
             "builder SSH rule update was not confirmed")
    _require(_builder_ssh_cidr(azure, record) == cidr, "builder SSH rule update readback differs")
    record["builder_ssh_rule_update"]["status"] = "verified"
    record["resources"]["builder_ssh_source_cidr"] = cidr
    state.save(root, record)
    _sync_builder_owner_ssh_cidr(root, record, cidr)


def _wait_for_existing_build(remote: RemoteSSH) -> None:
    deadline = time.monotonic() + 10800
    while time.monotonic() < deadline:
        try:
            active = remote.run(
                ["sh", "-c", "if pgrep -f '^/bin/sh ./toolchain/release/build.sh$' >/dev/null; "
                 "then echo running; else echo stopped; fi"], timeout=45,
            )
        except Exception:
            _log("Builder SSH temporarily unavailable; retrying the existing build readback...")
            time.sleep(20)
            continue
        if active == "stopped":
            return
        _log("Existing Guix image build is still running...")
        time.sleep(45)
    raise DemoError("existing Guix image build did not finish within the recovery window")


def _image_unit_state(remote: RemoteSSH, unit: str) -> dict[str, str]:
    output = remote.run(["systemctl", "show", unit,
                         "--property=LoadState,ActiveState,Result,ExecMainStatus"], timeout=60)
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def _wait_for_image_unit(root: Path, record: dict, remote: RemoteSSH) -> None:
    """Poll the exact detached builder job; SSH loss cannot kill its process."""
    unit = record["builder_image_job"]["unit"]
    deadline = time.monotonic() + 14400
    missing = 0
    while time.monotonic() < deadline:
        try:
            observed = _image_unit_state(remote, unit)
        except Exception as error:
            _log(f"Builder SSH readback interrupted ({type(error).__name__}); "
                 "detached image job remains on Azure.")
            time.sleep(30)
            continue
        if observed.get("LoadState") == "not-found":
            workdir = _workdir(record)
            base = f"{workdir}/dist/HashBox-azure-gen2-x86_64.vhd"
            ready = remote.run(["sh", "-c", f"if test -f {base} && test -f {base}.sha256; "
                                "then echo ready; else echo absent; fi"], timeout=60)
            if ready == "ready":
                # systemd may discard a successful transient unit before readback.
                # _finish_existing_build verifies both full VHD digests next.
                record["builder_image_job"]["status"] = "artifact-ready"
                state.save(root, record)
                return
            missing += 1
            if missing < 3:
                time.sleep(5)
                continue
            raise DemoError(f"detached image job {unit} is absent after submission; inspect before retry")
        missing = 0
        if observed.get("ActiveState") in {"active", "activating"}:
            time.sleep(30)
            continue
        if (observed.get("Result") != "success" or observed.get("ExecMainStatus") != "0"):
            log = remote.run(["journalctl", "-u", unit, "--no-pager", "-n", "25"], timeout=60)
            raise DemoError(f"detached image job {unit} failed: {observed}; {log[-1500:]}")
        record["builder_image_job"]["status"] = "succeeded"
        state.save(root, record)
        return
    raise DemoError(f"detached image job {unit} exceeded four hours")


def _finish_existing_build(root: Path, record: dict, remote: RemoteSSH) -> None:
    with timing.operation("builder", "image-and-vhd"):
        _finish_existing_build_impl(root, record, remote)


def _restart_stopped_image_job(remote: RemoteSSH, record: dict) -> bool:
    """Retry only an exact job interrupted by a verified builder deallocation."""
    job = record.get("builder_image_job") or {}
    if job.get("status") != "submitted" or job.get("deallocated_before_resume") is not True:
        return False
    unit = job.get("unit", "")
    _require(re.fullmatch(rf"hashbox-image-{record['run_id']}-a[1-3]\.service", unit) is not None,
             "saved image job unit differs from this run")
    observed = _image_unit_state(remote, unit)
    if observed.get("ActiveState") in {"active", "activating"}:
        return False
    _require(observed.get("LoadState") == "not-found" or
             observed.get("ActiveState") in {"inactive", "failed"},
             "saved image job state is uncertain; refusing a second build")
    _log(f"Image job {unit} stopped after builder deallocation; retrying on the same Guix store...")
    return True


def _finish_existing_build_impl(root: Path, record: dict, remote: RemoteSSH) -> None:
    """Use a verified VHD, or restart an interrupted build on the same builder."""
    if not record.get("builder_image_job"):
        _wait_for_existing_build(remote)
    workdir = _workdir(record)
    base = f"{workdir}/dist/HashBox-azure-gen2-x86_64.vhd"
    presence = remote.run(["sh", "-c", f"if [ -e {base} ] || [ -L {base} ]; "
                           "then echo present; else echo absent; fi"], timeout=60)
    checksum = remote.run(["sh", "-c", f"if [ -e {base}.sha256 ] || [ -L {base}.sha256 ]; "
                           "then echo present; else echo absent; fi"], timeout=60)
    job = record.get("builder_image_job")
    # A previous attempt may have left Guix store outputs even if the VM was
    # deallocated and the VHD is absent. Repair only before the first job.
    may_restore = (presence == checksum == "absent" and job is None and
                   int(record.get("builder_resume_build_attempts", 0)) == 0)
    script_integrity.check(root, record, remote, workdir=workdir,
                           may_restore=may_restore, announce=_log)
    if presence == "absent" and checksum == "absent":
        job = record.get("builder_image_job")
        if job and _restart_stopped_image_job(remote, record):
            match = re.fullmatch(rf"hashbox-image-{record['run_id']}-a([1-3])\.service",
                                 job["unit"])
            _require(match is not None and
                     int(record.get("builder_resume_build_attempts", 0)) == int(match.group(1)),
                     "saved image job attempt counter is inconsistent")
            record.setdefault("builder_image_job_history", []).append(dict(job))
            record["builder_image_job"] = None
            job = None
        if job is None:
            attempts = int(record.get("builder_resume_build_attempts", 0))
            _require(attempts < 3, "interrupted Guix build reached the bounded restart limit")
            unit = f"hashbox-image-{record['run_id']}-a{attempts + 1}.service"
            record["builder_resume_build_attempts"] = attempts + 1
            record["builder_image_job"] = {"status": "submitted", "unit": unit,
                                           "at": state.utc_now()}
            state.save(root, record)
            _log("No VHD exists; starting the Guix image as a detached Azure builder service...")
            try:
                remote.run(["sudo", "systemd-run", f"--unit={unit}",
                            "--property=Type=exec", "--property=User=hashbox-builder",
                            f"--property=WorkingDirectory={workdir}",
                            "--property=RuntimeMaxSec=14400", "/usr/bin/make", "image"], timeout=90)
            except Exception:
                # The reply may have been lost after systemd accepted the exact unit.
                _log("Detached image-job reply was uncertain; reading back the exact unit...")
        with follow_image_log(remote, record["builder_image_job"]["unit"],
                              state.run_path(root, record["run_id"]) / "builder-live.log"):
            _wait_for_image_unit(root, record, remote)
    else:
        _require(presence == "present" and checksum == "present",
                 "incomplete VHD or checksum is retained on the builder; refusing overwrite")
    remote.run(["python3", "-I", "-B", f"{workdir}/toolchain/disk/vhd.py",
                "check", base], timeout=180)
    actual = remote.run(["sha256sum", base], timeout=180).split()[0]
    expected = remote.run(["cat", base + ".sha256"], timeout=60).split()[0]
    _require(actual == expected, "completed base VHD checksum differs")
    _capture_attestor_image(root, record, remote)
    if record.get("builder_resume_build"):
        record["builder_resume_build"]["status"] = "verified"
        state.save(root, record)


def _resume_builder_install(root: Path, record: dict, remote: RemoteSSH) -> None:
    """Finish idempotent installer scripts after a lost SSH controller."""
    workdir = _workdir(record)
    active = remote.run(["sh", "-c", f"pgrep -af '^(sudo )?(/bin/)?sh "
                         f"{workdir}/toolchain/builder/install-(guix|azure-cli)\\.sh$' || true"], timeout=60)
    _require(not active, "builder installer is still running; wait before resuming")
    _require(remote.run(["test", "-f", f"{workdir}/toolchain/builder/install-guix.sh"], timeout=60) == "",
             "saved builder source tree is missing")
    state.advance(root, record, "builder-install-resume-submitted")
    remote.run_logged(f"install-guix-resume-{record['run_id']}",
                      f"sudo sh {workdir}/toolchain/builder/install-guix.sh", timeout=2700)
    remote.run_logged(f"install-azure-cli-resume-{record['run_id']}",
                      f"sudo sh {workdir}/toolchain/builder/install-azure-cli.sh", timeout=900)
    state.advance(root, record, "builder-ready")
