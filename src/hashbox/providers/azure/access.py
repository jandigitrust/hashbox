"""Explicit reconciliation of the operator's narrow SSH source across owned runs."""

from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import sys

from hashbox.operation import state
from hashbox.project.config import ConfigError, _read_toml, load_azure_profile, profile_path
from hashbox.project.setup import current_ssh_source, replace_profile_fields, valid_ssh_source
from . import builder_claim
from .builder import _builder_ssh_cidr, _refresh_builder_ssh_rule
from .cli import AzureCLI
from .cvm import _cvm_ssh_cidr, _refresh_cvm_ssh_rule
from .errors import _require
from .resources import _group_readback


def sync(root: Path, name: str, *, source: str | None = None, yes: bool = False) -> None:
    """Plan first, confirm, then update exact owned NSGs and finally the profile."""
    if os.environ.get("HASHBOX_DEMO_SSH_SOURCE_CIDR"):
        raise ConfigError("unset HASHBOX_DEMO_SSH_SOURCE_CIDR before syncing the profile")
    profile = load_azure_profile(name, root)
    desired = source or current_ssh_source()
    if not valid_ssh_source(desired):
        raise ConfigError("SSH source must be an explicit IPv4 /32")
    if source is None:
        print("Detected via direct HTTPS; confirm this matches your SSH egress route.")
    with state.builder_pool_locked(root):
        records = [state.load(root, run_id) for run_id in state.run_ids(root)]
        records = [record for record in records if record.get("profile") == name]
        _require(all(record.get("subscription_id", "").casefold() ==
                     profile.subscription_id.casefold() for record in records),
                 "a saved run uses this profile name with another subscription")
        azure = AzureCLI(profile.subscription_id)
        if records:
            account = azure.json("account", "show", timeout=60)
            _require(account.get("id", "").casefold() == profile.subscription_id.casefold(),
                     "Azure CLI subscription differs from the profile")
        plan = []
        deferred = []
        for record in records:
            run_id = record["run_id"]
            if record.get("phase") != "complete":
                deferred.append(run_id)
                continue
            builder_group = record["groups"]["builder"]
            if (not record.get("builder_owner_run_id") and
                    record.get("builder_disposition") == "retain" and
                    builder_group.get("observed") and not builder_group.get("deleted")):
                _require(not state.active_builder_borrowers(root, run_id),
                         f"builder {run_id} has an unfinished borrowing run")
                builder_claim.read(azure, record)
                old = _builder_ssh_cidr(azure, record)
                checkpoint = record.get("builder_ssh_rule_update") or {}
                pending = checkpoint.get("to") if checkpoint.get("status") == "submitted" else None
                if pending is not None:
                    _require(old == pending, "submitted builder SSH update is unconfirmed")
                _require(old in {record["resources"].get("builder_ssh_source_cidr"), pending},
                         "builder SSH rule differs from saved state")
                if old != desired or checkpoint.get("status") == "submitted":
                    plan.append((run_id, "builder", "", old))
            cvm_group = record["groups"]["cvm"]
            if cvm_group.get("observed") and not cvm_group.get("deleted"):
                _group_readback(azure, record, "cvm")
                for vm, instance in sorted(record.get("instances", {}).items()):
                    if instance.get("status") != "verified":
                        if instance.get("status") not in {"deleted", "deleted-with-group"}:
                            deferred.append(f"{run_id}/{vm}")
                        continue
                    old = _cvm_ssh_cidr(azure, record, vm)
                    checkpoint = instance.get("ssh_rule_update") or {}
                    pending = checkpoint.get("to") if checkpoint.get("status") == "submitted" else None
                    if pending is not None:
                        _require(old == pending, "submitted CVM SSH update is unconfirmed")
                    saved = instance.get("ssh_source_cidr") or instance.get("deployment_ssh_source_cidr")
                    _require(old in {saved, pending}, "CVM SSH rule differs from saved state")
                    if old != desired or checkpoint.get("status") == "submitted":
                        plan.append((run_id, "cvm", vm, old))
        plan.sort(key=lambda item: (item[1] != "builder", item[0], item[2]))
        print(f"Profile {name}: {profile.ssh_source_cidr} -> {desired}")
        for run_id, kind, vm, old in plan:
            print(f"  {run_id} {kind}{' ' + vm if vm else ''}: {old} -> {desired}")
        if deferred:
            print("  Unfinished runs will reconcile their rules on resume: " + ", ".join(deferred))
        if not plan and profile.ssh_source_cidr == desired:
            print("Profile and completed runs are already synchronized.")
            return
        if not yes:
            if not sys.stdin.isatty():
                raise ConfigError("confirmation required; rerun interactively or pass --yes")
            if input("Update these Azure rules and the local profile? [y/N] ").strip().lower() not in {"y", "yes"}:
                raise ConfigError("SSH source update cancelled")
        for run_id, kind, vm, _ in plan:
            with state.locked(root, run_id):
                record = state.load(root, run_id)
                _require(record.get("phase") == "complete", "run changed during SSH sync")
                if kind == "builder":
                    builder_claim.claim(root, azure, record)
                    _refresh_builder_ssh_rule(root, azure, record, desired)
                    builder_claim.release(root, azure, record)
                else:
                    _refresh_cvm_ssh_rule(root, replace(profile, ssh_source_cidr=desired),
                                          azure, record, vm)
        path = profile_path(name, root)
        data = _read_toml(path)
        access = data.get("access")
        _require(isinstance(access, dict), "profile access table changed during SSH sync")
        old = access.get("ssh_source")
        _require(old == profile.ssh_source_cidr, "profile changed during SSH sync")
        if old != desired:
            replace_profile_fields(path, {"ssh_source": old}, {"ssh_source": desired})
        print("SSH source is synchronized. If interrupted, rerun this command for readback.")
