"""Fence builder use across controllers with conditional Azure VM tag updates.

Claims have no timeout and are never stolen. A crashed run keeps its claim until
its saved state is resumed or cleaned up. Azure RBAC remains the authority over
VM metadata; this coordinates cooperating controllers, not subscription admins.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import secrets

from hashbox.operation import state
from .cli import AzureCLI, AzureError, power_codes
from .errors import _require
from .resources import _group_readback, _json_file

TAG = "hashbox_builder_claim"
API_VERSION = "2025-04-01"


def claim_value(record: dict) -> str:
    token = record.get("builder_claim_token")
    _require(isinstance(token, str) and re.fullmatch(r"[0-9a-f]{32}", token) is not None,
             "builder claim token is missing; reconcile this run before builder use")
    return record["run_id"] + ":" + token


def prepare_fresh_claim(root: Path, record: dict) -> None:
    """Persist a token before applying a fresh builder for an older saved run."""
    if record.get("builder_claim_token") is not None:
        claim_value(record)
        return
    _require(record["phase"] == "source-captured" and
             record.get("builder_claim") in {None, "unclaimed"} and
             not record.get("builder_claim_patch") and
             not record["groups"]["builder"].get("observed") and
             not record["resources"].get("builder_vm_name"),
             "legacy builder may already exist; reconcile it before resume")
    record["builder_claim_token"] = secrets.token_hex(16)
    state.save(root, record)


def vm_name(record: dict) -> str:
    owner = record.get("builder_owner_run_id", record["run_id"])
    return record["resources"].get("builder_vm_name") or "hashbox-builder-" + hashlib.sha256(owner.encode()).hexdigest()[:10]


def _url(record: dict) -> str:
    return ("https://management.azure.com" + record["groups"]["builder"]["id"] +
            "/providers/Microsoft.Compute/virtualMachines/" + vm_name(record) +
            "?api-version=" + API_VERSION)


def identity(vm: dict, principal: str | None = None) -> None:
    """A dedicated builder exposes only its expected system-assigned identity."""
    value = vm.get("identity") or {}
    _require(value.get("type") == "SystemAssigned" and not value.get("userAssignedIdentities"),
             "builder must have only its system-assigned identity")
    if principal is not None:
        _require(value.get("principalId", "").casefold() == principal.casefold(),
                 "builder managed identity differs")


def no_assignments(azure: AzureCLI, principal: str) -> None:
    """Refuse old or unrelated direct RBAC grants in the selected subscription."""
    assignments = azure.json("role", "assignment", "list", "--assignee-object-id", principal,
                             "--all", "--fill-principal-name", "false",
                             "--fill-role-definition-name", "false", timeout=90)
    _require(isinstance(assignments, list) and not assignments,
             "builder identity still has Azure role assignments; reconcile them before reuse")


def read(azure: AzureCLI, record: dict) -> dict:
    _group_readback(azure, record, "builder")
    vm = azure.json("rest", "--method", "get", "--url", _url(record), timeout=90)
    owner = record.get("builder_owner_run_id", record["run_id"])
    expected_id = _url(record).split("?", 1)[0].removeprefix("https://management.azure.com")
    _require(isinstance(vm, dict) and vm.get("id", "").casefold() == expected_id.casefold() and
             (vm.get("tags") or {}).get("hashbox_demo_run") == owner and
             (vm.get("tags") or {}).get("hashbox_demo_role") == "builder" and
             (vm.get("properties", {}).get("hardwareProfile") or {}).get("vmSize") ==
             record["resources"].get("builder_size"), "builder claim resource identity differs")
    identity(vm, record["resources"].get("builder_principal_id"))
    properties = vm.get("properties") or {}
    image = (properties.get("storageProfile") or {}).get("imageReference") or {}
    _require((properties.get("osProfile") or {}).get("adminUsername") == "hashbox-builder" and
             image.get("publisher") == "Canonical" and image.get("offer") == "ubuntu-24_04-lts" and
             image.get("sku") == "server" and
             (image.get("exactVersion") or image.get("version")) ==
             record["resources"].get("builder_image_version"), "builder source image or administrator differs")
    return vm


def assert_held(azure: AzureCLI, record: dict) -> dict:
    vm = read(azure, record)
    _require((vm.get("tags") or {}).get(TAG) == claim_value(record) and
             record.get("builder_claim") not in {"releasing", "released", "not-acquired"},
             "builder is not claimed by this run; refusing to change it")
    return vm


def _usable_etag(vm: dict) -> str:
    etag = vm.get("etag")
    _require(isinstance(etag, str) and etag.startswith('"') and etag.endswith('"') and
             len(etag) <= 200 and all(32 <= ord(c) < 127 for c in etag),
             "builder has no usable ETag for conditional claim")
    return etag


def _update(root: Path, azure: AzureCLI, record: dict, vm: dict, holder: str) -> None:
    etag = _usable_etag(vm)
    tags = dict(vm.get("tags") or {})
    tags[TAG] = holder
    request_id = hashlib.sha256((etag + holder).encode()).hexdigest()[:16]
    path = state.run_path(root, record["run_id"]) / f"builder-claim-{request_id}.request.json"
    _json_file(path, {"tags": tags})
    # Compute VM PATCH supports If-Match (2025-04-01). Never retry with a new
    # ETag: another controller may have acquired the resource in the meantime.
    azure.call("rest", "--method", "patch", "--url", _url(record),
               "--headers", json.dumps({"If-Match": etag, "Content-Type": "application/json"}),
               "--body", "@" + str(path), timeout=180)


def claim(root: Path, azure: AzureCLI, record: dict, *, require_deallocated: bool = True) -> None:
    """Persist intent, atomically acquire, then reconcile even a lost reply."""
    vm = read(azure, record)
    holder = (vm.get("tags") or {}).get(TAG, "")
    if (not record.get("builder_claim_token") and holder == "" and
            record.get("builder_claim") in {None, "unclaimed", "submitted", "released"} and
            not record.get("builder_claim_patch")):
        # An older, never-claimed run can adopt the token protocol without
        # adopting a legacy run-ID-only claim held by another controller.
        record["builder_claim_token"] = secrets.token_hex(16)
        state.save(root, record)
    own = claim_value(record)
    _require(holder in ("", own), "builder is claimed by another run")
    _require(record.get("builder_claim") not in {"releasing", "not-acquired"},
             "builder claim is no longer available to this run")
    if record.get("builder_claim") == "released":
        _require(holder == "", "released builder claim unexpectedly remains on the VM")
    if record.get("builder_claim_patch") == "submitted":
        _require(holder == own, "builder claim PATCH is unconfirmed; reconcile Azure before retry")
    elif record.get("builder_claim") == "held":
        _require(holder == own, "held builder claim disappeared; refusing reacquisition")
    if holder == "":
        if require_deallocated:
            view = azure.json("vm", "get-instance-view", "--resource-group",
                              record["groups"]["builder"]["name"], "--name", vm_name(record), timeout=90)
            _require("PowerState/deallocated" in power_codes(view), "unclaimed builder is not deallocated")
        no_assignments(azure, vm["identity"]["principalId"])
        _usable_etag(vm)
        record["builder_claim"] = "submitted"
        record["builder_claim_patch"] = "submitted"
        state.save(root, record)
        try:
            _update(root, azure, record, vm, own)
        except AzureError:
            # A timeout can follow a successful PATCH; only exact readback can
            # establish ownership. A 412 loser must never stop the winner's VM.
            observed = (read(azure, record).get("tags") or {}).get(TAG, "")
            if observed != own:
                # An empty readback after a timeout is still uncertain. Retain
                # the submitted checkpoint so cleanup/resume reconciles again.
                if observed:
                    record["builder_claim"] = "not-acquired"
                state.save(root, record)
                raise
    record["builder_claim"] = "held"
    record["builder_claim_patch"] = "verified"
    assert_held(azure, record)
    state.save(root, record)


def release(root: Path, azure: AzureCLI, record: dict) -> None:
    """Release only after verified deallocation and removal of old RBAC grants."""
    vm = read(azure, record)
    holder = (vm.get("tags") or {}).get(TAG, "")
    own = claim_value(record)
    if record.get("builder_release_patch") == "submitted":
        _require(holder != own, "builder release PATCH is unconfirmed; reconcile Azure before retry")
        record["builder_release_patch"] = "verified"
        record["builder_claim"] = "released"
        state.save(root, record)
        return
    _require(record.get("builder_claim") != "releasing",
             "builder release lacks a saved PATCH checkpoint; reconcile Azure before retry")
    assert_held(azure, record)
    view = azure.json("vm", "get-instance-view", "--resource-group",
                      record["groups"]["builder"]["name"], "--name", vm_name(record), timeout=90)
    _require("PowerState/deallocated" in power_codes(view), "cannot release a running builder")
    no_assignments(azure, vm["identity"]["principalId"])
    _usable_etag(vm)
    record["builder_claim"] = "releasing"
    record["builder_release_patch"] = "submitted"
    state.save(root, record)
    try:
        _update(root, azure, record, vm, "")
    except AzureError:
        if (read(azure, record).get("tags") or {}).get(TAG) == own:
            raise
    _require((read(azure, record).get("tags") or {}).get(TAG) != own,
             "builder claim release was not confirmed")
    record["builder_release_patch"] = "verified"
    record["builder_claim"] = "released"
    state.save(root, record)
