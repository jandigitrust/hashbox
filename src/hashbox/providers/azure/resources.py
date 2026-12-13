"""Run-owned group readback and bounded ARM deployment mechanics."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile

from hashbox.operation import state
from .cli import AzureCLI
from .errors import _require


def _deployment_parameters_match(observed: object, saved: dict,
                                 *, redacted: frozenset[str] = frozenset()) -> bool:
    """Compare ARM readback with a saved request, including Azure's type metadata.

    Azure adds ``type`` to each returned parameter. SecureString values are
    omitted on GET, so callers must name those parameters explicitly and
    verify their effects through the deployed resource readback.
    """
    if not isinstance(observed, dict) or observed.keys() != saved.keys():
        return False
    types = {str: "string", dict: "object", list: "array", bool: "bool", int: "int"}
    for name, requested in saved.items():
        returned = observed[name]
        if not isinstance(requested, dict) or requested.keys() != {"value"} or not isinstance(returned, dict):
            return False
        kind = "securestring" if name in redacted else types.get(type(requested["value"]))
        if kind is None or set(returned) - {"type", "value"}:
            return False
        returned_type = returned.get("type")
        if returned_type is not None and (not isinstance(returned_type, str) or
                                          returned_type.casefold() != kind):
            return False
        if name in redacted and returned.get("value") is None:
            if returned_type is None:
                return False
        elif returned.get("value") != requested["value"]:
            return False
    return True


def _json_file(path: Path, value: dict) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(json.dumps(value, sort_keys=True, indent=2) + "\n")
            output.flush()
            os.fsync(output.fileno())
        # Linking in the same directory makes only a complete request visible
        # at the final path and still refuses to replace an existing request.
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def _group_readback(azure: AzureCLI, record: dict, role: str) -> dict:
    group = record["groups"][role]
    observed = azure.group_show(group["name"])
    tags = observed.get("tags") or {}
    _require(observed.get("id", "").casefold() == group["id"].casefold(), f"{role} group ID differs")
    _require(observed.get("location", "").casefold() == record["location"].casefold(), f"{role} group location differs")
    owner = record.get("builder_owner_run_id", record["run_id"]) if role == "builder" else record["run_id"]
    _require(tags.get("hashbox_demo_run") == owner and tags.get("hashbox_demo_role") == role,
             f"{role} group ownership tags differ")
    return observed


def _deployment(root: Path, azure: AzureCLI, record: dict, role: str, label: str,
                template: str, parameters: dict, *, pre_phases: set[str],
                timeout: int = 1800,
                redacted_parameters: frozenset[str] = frozenset()) -> dict:
    directory = state.run_path(root, record["run_id"])
    params_path = directory / f"{label}.parameters.json"
    request = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {key: {"value": value} for key, value in parameters.items()},
    }
    group = record["groups"][role]["name"]
    name = f"hbx-{label}-{record['run_id']}"
    submitted = f"{label}-submitted"
    if params_path.exists() or params_path.is_symlink():
        expected = (json.dumps(request, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _require(params_path.is_file() and not params_path.is_symlink() and
                 params_path.read_bytes() == expected,
                 f"saved {label} ARM request differs from this run")
        if record["phase"] == submitted:
            # The checkpoint precedes the Azure call, so its presence means
            # the write may have happened. Reconcile it without a second send.
            response = azure.json("deployment", "group", "show", "--resource-group", group,
                                  "--name", name, timeout=120)
            properties = response.get("properties") if isinstance(response, dict) else None
            _require(isinstance(properties, dict) and
                     _deployment_parameters_match(properties.get("parameters"), request["parameters"],
                                                  redacted=redacted_parameters) and
                     properties.get("provisioningState") == "Succeeded",
                     f"saved {label} ARM deployment has not succeeded with these parameters")
            return response
    _require(record["phase"] in pre_phases,
             f"{label} ARM deployment is not in its pre-submission phase")
    if not params_path.exists():
        _json_file(params_path, request)
    # A saved file with a pre-submission phase cannot have reached Azure: the
    # durable submitted checkpoint is written before the first create call.
    state.advance(root, record, submitted)
    response = azure.json(
        "deployment", "group", "create",
        "--resource-group", group,
        "--name", name,
        "--template-file", str(root / template),
        "--parameters", f"@{params_path}",
        timeout=timeout,
    )
    properties = response.get("properties") if isinstance(response, dict) else None
    _require(isinstance(properties, dict) and properties.get("provisioningState") == "Succeeded",
             f"{label} ARM deployment did not succeed")
    return response


def _create_group(root: Path, azure: AzureCLI, record: dict, role: str) -> None:
    _require(role in {"image", "cvm"}, "unsupported demo group role")
    group = record["groups"][role]["name"]
    label = "CVM" if role == "cvm" else "image"
    _require(not azure.group_exists(group), f"{label} group name already exists")
    state.advance(root, record, f"{role}-group-create-submitted")
    azure.group_create(group, record["location"], record["run_id"], role)
    _group_readback(azure, record, role)
    record["groups"][role]["observed"] = True
    state.advance(root, record, f"{role}-group-created")
