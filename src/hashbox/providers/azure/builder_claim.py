"""Fence builder use across controllers with conditional Azure VM tag updates.

Claims have no timeout and are never stolen. A crashed run keeps its claim until
its saved state is resumed or cleaned up. Azure RBAC remains the authority over
VM metadata; this coordinates cooperating controllers, not subscription admins.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from hashbox.operation import state
from .cli import AzureCLI, AzureError, power_codes
from .errors import _require
from .resources import _group_readback, _json_file

TAG = "hashbox_builder_claim"
API_VERSION = "2025-04-01"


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
    _require((vm.get("tags") or {}).get(TAG) == record["run_id"] and
             record.get("builder_claim") not in {"released", "not-acquired"},
             "builder is not claimed by this run; refusing to change it")
    return vm


def _update(root: Path, azure: AzureCLI, record: dict, vm: dict, holder: str) -> None:
    etag = vm.get("etag")
    _require(isinstance(etag, str) and etag.startswith('"') and etag.endswith('"') and
             len(etag) <= 200 and all(32 <= ord(c) < 127 for c in etag),
             "builder has no usable ETag for conditional claim")
    tags = dict(vm.get("tags") or {})
    tags[TAG] = holder
    path = state.run_path(root, record["run_id"]) / "builder-claim.request.json"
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
    _require(holder in ("", record["run_id"]), "builder is claimed by another run")
    if holder == "":
        if require_deallocated:
            view = azure.json("vm", "get-instance-view", "--resource-group",
                              record["groups"]["builder"]["name"], "--name", vm_name(record), timeout=90)
            _require("PowerState/deallocated" in power_codes(view), "unclaimed builder is not deallocated")
        no_assignments(azure, vm["identity"]["principalId"])
        record["builder_claim"] = "submitted"
        state.save(root, record)
        try:
            _update(root, azure, record, vm, record["run_id"])
        except AzureError:
            # A timeout can follow a successful PATCH; only exact readback can
            # establish ownership. A 412 loser must never stop the winner's VM.
            observed = (read(azure, record).get("tags") or {}).get(TAG, "")
            if observed != record["run_id"]:
                # An empty readback after a timeout is still uncertain. Retain
                # the submitted checkpoint so cleanup/resume reconciles again.
                if observed:
                    record["builder_claim"] = "not-acquired"
                state.save(root, record)
                raise
    record["builder_claim"] = "held"
    assert_held(azure, record)
    state.save(root, record)


def release(root: Path, azure: AzureCLI, record: dict) -> None:
    """Release only after verified deallocation and removal of old RBAC grants."""
    vm = read(azure, record)
    holder = (vm.get("tags") or {}).get(TAG, "")
    if record.get("builder_claim") == "releasing" and holder != record["run_id"]:
        record["builder_claim"] = "released"
        state.save(root, record)
        return
    assert_held(azure, record)
    view = azure.json("vm", "get-instance-view", "--resource-group",
                      record["groups"]["builder"]["name"], "--name", vm_name(record), timeout=90)
    _require("PowerState/deallocated" in power_codes(view), "cannot release a running builder")
    no_assignments(azure, vm["identity"]["principalId"])
    record["builder_claim"] = "releasing"
    state.save(root, record)
    try:
        _update(root, azure, record, vm, "")
    except AzureError:
        if (read(azure, record).get("tags") or {}).get(TAG) == record["run_id"]:
            raise
    _require((read(azure, record).get("tags") or {}).get(TAG) != record["run_id"],
             "builder claim release was not confirmed")
    record["builder_claim"] = "released"
    state.save(root, record)
