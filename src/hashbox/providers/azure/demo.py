"""Public single-CVM demo entry points and visible step ordering."""

from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import re
import secrets
import tarfile
import time
from typing import Any

from hashbox.build.remote import RemoteSSH
from hashbox.build.signing import certificate_identity
from hashbox.build.source_archive import create as create_archive, sha256_file
from hashbox.operation import progress, state
from hashbox.project.config import load_azure_profile, load_region_profile
from hashbox.source.attestor import advise as advise_attestor
from .admission import _account_preflight, _absent_groups, _retail_vm_hourly, available_regions
from .arm_templates import verify as verify_arm_templates
from .builder import (_builder_apply, _builder_build, _deallocate_failed_builder,
                      _builder_from_group, _ensure_builder_running, _finish_existing_build,
                      _refresh_builder_ssh_rule, _retire_builder, _builder_retirement_readback,
                      _recover_builder_apply, _reusable_builder, _revoke_failed_blob_role,
                      _sign_base_vhd, _archive_path, _workdir, _resume_builder_install,
                      _connect_builder)
from . import builder_claim
from .cli import AzureCLI, power_codes
from .cvm import _deallocate_failed_cvm, _deploy_cvm, _resume_cvm, attestor_status
from .errors import DemoError, _log, _require
from .gallery import (_gallery, _grant_builder_blob, _recover_builder_blob_role,
                      _recover_gallery, _recover_staging, _stage_blob, _staging)
from .instances import (assert_owned_cvm_group, create_instance, delete_cvm_group,
                        delete_instance, list_instances, list_runs, resume_reserved_instance)
from .resources import _create_group, _group_readback


CVM_RESUME_PHASES = {"cvm-group-create-submitted", "cvm-group-created", "cvm-submitted",
                     "cvm-created", "cvm-start-submitted", "guest-secure-boot-verified"}
RETIREMENT_PHASES = {"blob-role-delete-submitted", "blob-role-deleted",
                     "builder-deallocate-submitted", "builder-retained",
                     "builder-delete-submitted", "builder-retired"}
PRE_GALLERY_RESUME_PHASES = RETIREMENT_PHASES | {"blob-verified", "gallery-submitted",
                                                  "definition-submitted"}
PUBLISHED_RESUME_PHASES = {"gallery-version-put-submitted", "gallery-version-provisioned",
                           "gallery-api-checked"} | RETIREMENT_PHASES | CVM_RESUME_PHASES
STARTUP_RESUME_PHASES = {"builder-apply-submitted", "builder-reuse-start-submitted",
                         "builder-created"}
SIGNING_RESUME_PHASES = {"source-on-builder", "builder-install-resume-submitted",
                         "builder-ready", "resume-builder-wait", "base-vhd-built",
                         "unsigned-entry-prepare-submitted", "unsigned-entry-downloaded",
                         "signed-entry-upload-submitted"}


def _limit_failed_run(root: Path, azure: AzureCLI, record: dict,
                      *, cvm_name: str | None = None) -> None:
    """Revoke the temporary storage grant, then stop only owned compute."""
    try:
        _revoke_failed_blob_role(root, azure, record)
    except Exception as error:
        state.record_error(root, record, f"builder Blob role revocation unresolved: {error}")
        _log("Builder Blob role revocation is unresolved; inspect the owned image group.")
    try:
        _deallocate_failed_builder(root, azure, record)
        if record.get("builder_failure_deallocation") == "verified":
            _log("Builder deallocation verified to limit compute cost.")
    except Exception as error:
        state.record_error(root, record, f"builder deallocation unresolved: {error}")
        _log("Builder deallocation is unresolved; inspect the exact builder group.")
    try:
        _deallocate_failed_cvm(root, azure, record, vm_name=cvm_name)
    except Exception as error:
        state.record_error(root, record, f"CVM deallocation unresolved: {error}")


def _retire_before_gallery(root: Path, azure: AzureCLI, record: dict,
                           *, resume_phase: str | None = None) -> None:
    """Retire after Blob readback and before Gallery; resume can publish without builder."""
    saved = record.get("pre_retirement_gallery_phase")
    _require(saved is None or saved in {"gallery-submitted", "definition-submitted"},
             "saved Gallery recovery phase is invalid")
    if resume_phase is not None:
        _require(resume_phase in {"gallery-submitted", "definition-submitted"} and
                 saved in {None, resume_phase}, "Gallery recovery phase differs")
        record["pre_retirement_gallery_phase"] = resume_phase
    record["builder_retirement_before_gallery"] = True
    state.save(root, record)
    delete_builder = record.get("builder_disposition", "delete") == "delete"
    retired = (record["groups"]["builder"].get("deleted") is True if delete_builder else
               record.get("builder_deallocation") == "verified")
    if retired:
        _builder_retirement_readback(azure, record)
    else:
        _retire_builder(root, azure, record, delete_builder=delete_builder)
    saved = record.get("pre_retirement_gallery_phase")
    if saved is not None:
        restored = dict(record)
        restored.pop("pre_retirement_gallery_phase")
        state.advance(root, restored, saved)
        record.clear()
        record.update(restored)


def _run_after_source(root: Path, profile: Any, azure: AzureCLI, record: dict,
                      origin: dict | None) -> str:
    """Continue a captured fresh run, including recovery from its first checkpoint."""
    run_id = record["run_id"]
    _absent_groups(azure, record)
    _log(f"Selected region: {profile.location}; builder, staging, Gallery and CVM stay there.")
    _log(f"Run {run_id}: image and CVM groups are reserved by name.")
    for role, group in record["groups"].items():
        _log(f"  {role}: {group['name']}")
    _log(f"  first instance: {record['resources']['cvm_name']}")
    _log(f"Compute retail: builder ${record['cost']['builder_vm_per_hour']:.3f}/h while running; "
         f"CVM ${record['cost']['cvm_vm_per_hour']:.3f}/h until cleanup; disks and storage extra.")
    if origin is None:
        _log("Creating a fresh builder; this run will retain it deallocated by default.")
        _builder_apply(root, profile, record)
    else:
        state.advance(root, record, "builder-reuse-start-submitted")
        _log(f"Reusing deallocated builder from run {origin['run_id']} and its Guix store...")
        builder_claim.claim(root, azure, record)
        _ensure_builder_running(root, azure, record)
        _refresh_builder_ssh_rule(root, azure, record, profile.ssh_source_cidr)
        state.advance(root, record, "builder-created")
    metadata, cert_b64 = _builder_build(root, profile, azure, record)
    return _finish_new_build(root, profile, azure, record, metadata, cert_b64)


def _finish_new_build(root: Path, profile: Any, azure: AzureCLI, record: dict,
                      metadata: dict, cert_b64: str) -> str:
    run_id = record["run_id"]
    _create_group(root, azure, record, "image")
    _staging(root, azure, record)
    _grant_builder_blob(root, azure, record)
    _stage_blob(root, profile, record)
    _retire_before_gallery(root, azure, record)
    _gallery(root, azure, record, cert_b64)
    _create_group(root, azure, record, "cvm")
    _deploy_cvm(root, profile, azure, record)
    _log(f"Run {run_id} complete: Secure Boot CVM and managed Attestor ready at "
         f"{record['resources']['cvm_public_ip']}")
    _log(f"Gallery version: {record['resources']['gallery_version_id']}")
    _log(f"Derived VHD SHA-256: {metadata['derived_vhd_sha256']}")
    return run_id


def regions(root: Path, profile_name: str, builder_size: str | None = None) -> dict:
    """Read CVM SKU availability and remaining quota across this subscription's regions."""
    profile = load_region_profile(profile_name, root, builder_size_override=builder_size)
    return available_regions(AzureCLI(profile.subscription_id), profile)


def run(root: Path, profile_name: str, region: str | None = None,
        group: str | None = None, name: str | None = None,
        delete_builder: bool = False, fresh_builder: bool = False,
        builder_group: str | None = None, *, builder_size: str | None = None) -> str:
    with state.builder_pool_locked(root):
        return _run_locked(root, profile_name, region, group, name, delete_builder,
                           fresh_builder, builder_group, builder_size)


def _run_locked(root: Path, profile_name: str, region: str | None,
                group: str | None, name: str | None,
                delete_builder: bool, fresh_builder: bool, builder_group: str | None = None,
                builder_size: str | None = None) -> str:
    """Run one fresh demo. Failed groups remain for explicit status/cleanup."""
    os.umask(0o077)
    explicit_builder = builder_group is not None
    _require(not explicit_builder or not (fresh_builder or delete_builder),
             "--builder-group cannot be combined with --fresh-builder or --delete-builder")
    _require(not explicit_builder or re.fullmatch(r"hbx-demo-[0-9a-f]{16}-builder-rg", builder_group) is not None,
             "selected builder must be a HashBox builder group")
    verify_arm_templates(root)
    advise_attestor(root, operation="new image build")
    profile = load_azure_profile(profile_name, root, builder_size_override=builder_size)
    certificate_sha, _ = certificate_identity(profile, root)
    if region is not None:
        _require(re.fullmatch(r"[a-z0-9-]+", region) is not None, "invalid Azure region")
        profile = replace(profile, location=region)
    azure = AzureCLI(profile.subscription_id)
    key_sha = hashlib.sha256(profile.ssh_public_key.encode()).hexdigest()
    if explicit_builder:
        candidates = [_builder_from_group(azure, profile, builder_group)]
        owner = candidates[0]["run_id"]
        if state.run_path(root, owner).exists():
            _require(state.retained_builder_owner(state.load(root, owner)),
                     "selected builder's original local run is not eligible to lend it")
    elif fresh_builder or delete_builder:
        candidates = []
    else:
        candidates = state.retained_builders(root, profile.subscription_id, profile.location,
                                            profile.builder_size, key_sha)
    profile = _account_preflight(azure, profile, builder_required=not bool(candidates))
    origin = None
    for candidate in candidates:
        if state.active_builder_borrowers(root, candidate["run_id"]):
            _require(not explicit_builder, "selected builder has an unfinished local borrowing run")
            continue
        try:
            if _reusable_builder(azure, candidate):
                origin = candidate
                break
        except Exception as error:
            if explicit_builder:
                raise
            _log(f"Retained builder {candidate['run_id']} is not reusable: {error}")
    _require(not explicit_builder or origin is not None, "selected builder is not deallocated and reusable")
    if candidates and origin is None:
        profile = _account_preflight(azure, profile, builder_required=True)
    if origin is not None:
        profile = replace(profile, builder_image_version=origin["resources"]["builder_image_version"])
    builder_hourly = _retail_vm_hourly(profile, profile.builder_size)
    cvm_hourly = _retail_vm_hourly(profile, profile.cvm_size)
    record = state.create(root, subscription_id=profile.subscription_id,
                          location=profile.location, profile=profile.name,
                          cvm_group=group, instance_name=name)
    record["resources"]["builder_image_version"] = profile.builder_image_version
    record["resources"]["secure_boot_certificate_sha256"] = certificate_sha
    record["resources"]["builder_size"] = profile.builder_size
    record["resources"]["builder_size_override"] = builder_size is not None
    record["resources"]["builder_ssh_public_key_sha256"] = key_sha
    record["resources"]["builder_ssh_source_cidr"] = (
        origin["resources"].get("builder_ssh_source_cidr", profile.ssh_source_cidr)
        if origin is not None else profile.ssh_source_cidr)
    record["resources"]["builder_workdir"] = f"/home/hashbox-builder/project-{record['run_id']}"
    record["resources"]["builder_source_archive"] = f"/home/hashbox-builder/source-{record['run_id']}.tar.gz"
    record["resources"]["cvm_size"] = profile.cvm_size
    record["builder_disposition"] = "delete" if delete_builder else "retain"
    record["cost"] = {"currency": "USD", "builder_vm_per_hour": builder_hourly,
                      "cvm_vm_per_hour": cvm_hourly, "excludes": "disks, IPs, Blob, Gallery and transfer"}
    if origin is not None:
        record["builder_owner_run_id"] = origin["run_id"]
        record["builder_claim"] = "unclaimed"
        record["groups"]["builder"] = deepcopy(origin["groups"]["builder"])
        record["groups"]["builder"]["borrowed_from"] = origin["run_id"]
        for key in ("builder_vm_name", "builder_public_ip", "builder_principal_id"):
            record["resources"][key] = origin["resources"][key]
    state.save(root, record)
    run_id = record["run_id"]
    with state.locked(root, run_id):
        try:
            directory = state.run_path(root, run_id)
            source_sha, file_count = create_archive(root, directory / "source.tar.gz",
                                                    private_key=profile.secure_boot_key)
            with tarfile.open(directory / "source.tar.gz", "r:gz") as source:
                service = source.extractfile("toolchain/attestor/start-guest-service.sh")
                _require(service is not None, "source archive lacks the managed Attestor service")
                service_sha = hashlib.sha256(service.read()).hexdigest()
            record["artifacts"].update(source_archive_sha256=source_sha, source_file_count=file_count,
                                       attestor_service_source_sha256=service_sha)
            state.advance(root, record, "source-captured")
            return _run_after_source(root, profile, azure, record, origin)
        except (Exception, KeyboardInterrupt) as error:
            state.record_error(root, record, f"{type(error).__name__}: {error}")
            _log(f"Run {run_id} failed in phase {record['phase']}: {error}")
            _limit_failed_run(root, azure, record)
            _log(f"Inspect with: hashbox status {run_id}")
            _log(f"Remove owned groups with: hashbox cleanup {run_id}")
            raise


def _profile_for_saved_run(root: Path, record: dict) -> Any:
    """Restore the explicit builder selection saved before a run's Azure effects."""
    resources = record["resources"]
    override = (resources["builder_size"]
                if resources.get("builder_size_override") is True else None)
    return load_azure_profile(record["profile"], root, builder_size_override=override)


def resume(root: Path, run_id: str) -> str:
    with state.builder_pool_locked(root):
        with state.locked(root, run_id):
            return _resume_locked(root, run_id)


def _resume_initial(root: Path, record: dict) -> str:
    """Recapture an interrupted local archive before any Azure write."""
    run_id = record["run_id"]
    profile = _profile_for_saved_run(root, record)
    resources = record["resources"]
    _require(profile.subscription_id.casefold() == record["subscription_id"].casefold() and
             profile.builder_size == resources.get("builder_size") and
             profile.cvm_size == resources.get("cvm_size") and
             hashlib.sha256(profile.ssh_public_key.encode()).hexdigest() ==
             resources.get("builder_ssh_public_key_sha256"),
             "initial resume profile differs from saved run")
    cert_sha, _ = certificate_identity(profile, root)
    _require(cert_sha == resources.get("secure_boot_certificate_sha256"),
             "initial resume certificate differs from saved run")
    _require(profile.builder_image_version in {"auto", resources.get("builder_image_version")},
             "initial resume builder image differs from saved run")
    profile = replace(profile, location=record["location"],
                      builder_image_version=resources["builder_image_version"])
    directory = state.run_path(root, run_id)
    archive = directory / "source.tar.gz"
    if record["phase"] == "allocated":
        temporary = directory / f".source-recapture-{secrets.token_hex(8)}.tar.gz"
        try:
            source_sha, file_count = create_archive(root, temporary,
                                                    private_key=profile.secure_boot_key)
            if archive.exists() or archive.is_symlink():
                _require(archive.is_file() and not archive.is_symlink(),
                         "interrupted source archive is not a regular file")
                if sha256_file(archive) != source_sha:
                    backup = directory / f".source-interrupted-{secrets.token_hex(8)}.tar.gz"
                    os.replace(archive, backup)
                    os.replace(temporary, archive)
                    _log(f"Preserved differing interrupted source archive as {backup.name}.")
            else:
                os.replace(temporary, archive)
        finally:
            temporary.unlink(missing_ok=True)
    else:
        _require(archive.is_file() and not archive.is_symlink(),
                 "saved source archive is not a regular file")
        source_sha = sha256_file(archive)
        file_count = record["artifacts"].get("source_file_count")
        _require(source_sha == record["artifacts"].get("source_archive_sha256"),
                 "saved source archive differs from initial run identity")
    with tarfile.open(archive, "r:gz") as source:
        service = source.extractfile("toolchain/attestor/start-guest-service.sh")
        _require(service is not None, "source archive lacks the managed Attestor service")
        service_sha = hashlib.sha256(service.read()).hexdigest()
    if record["phase"] == "allocated":
        record["artifacts"].update(source_archive_sha256=source_sha, source_file_count=file_count,
                                   attestor_service_source_sha256=service_sha)
        state.advance(root, record, "source-captured")
    else:
        _require(service_sha == record["artifacts"].get("attestor_service_source_sha256"),
                 "saved Attestor service differs from initial run identity")
    azure = AzureCLI(record["subscription_id"])
    origin = None
    if record.get("builder_owner_run_id"):
        owner_id = record["builder_owner_run_id"]
        origin = (state.load(root, owner_id) if state.run_path(root, owner_id).exists()
                  else _builder_from_group(azure, profile, record["groups"]["builder"]["name"]))
        original_group = origin["groups"]["builder"]
        borrowed_group = record["groups"]["builder"]
        _require(origin["subscription_id"].casefold() == record["subscription_id"].casefold() and
                 origin["location"] == record["location"] and
                 original_group["id"].casefold() == borrowed_group["id"].casefold() and
                 original_group["name"] == borrowed_group["name"] and
                 all(origin["resources"].get(key) == resources.get(key)
                     for key in ("builder_vm_name", "builder_public_ip", "builder_principal_id")) and
                 not any(borrower != run_id for borrower in
                         state.active_builder_borrowers(root, origin["run_id"])),
                 "borrowed builder identity or availability differs from initial run")
    profile = _account_preflight(azure, profile, builder_required=origin is None)
    if origin is not None:
        _require(_reusable_builder(azure, origin),
                 "borrowed builder is no longer deallocated and reusable")
    try:
        return _run_after_source(root, profile, azure, record, origin)
    except (Exception, KeyboardInterrupt) as error:
        state.record_error(root, record, f"initial resume: {type(error).__name__}: {error}")
        _limit_failed_run(root, azure, record)
        raise


def _resume_locked(root: Path, run_id: str) -> str:
    """Resume saved build, signing, publication and CVM phases by exact readback."""
    os.umask(0o077)
    verify_arm_templates(root)
    advise_attestor(root, operation="builder resume")
    record = state.load(root, run_id)
    if not record.get("builder_owner_run_id"):
        borrowers = state.active_builder_borrowers(root, run_id)
        _require(not borrowers, f"builder is referenced by unfinished runs: {', '.join(borrowers)}")
    if record["phase"] in {"allocated", "source-captured"}:
        return _resume_initial(root, record)
    additional_submitted = re.fullmatch(r"cvm-[0-9a-f]{8}-submitted", record["phase"]) is not None
    reserved_pending = (record["phase"] == "complete" and
                        any(name != record["resources"].get("cvm_name") and
                            item.get("status") in {"reserved", "deployment-submitted", "failed"}
                            for name, item in (record.get("instances") or {}).items()))
    _require(reserved_pending or additional_submitted or record["phase"] in {"builder-apply-submitted", "builder-reuse-start-submitted", "builder-created",
                                 "source-on-builder", "builder-install-resume-submitted",
                                 "builder-ready", "resume-builder-wait", "blob-role-created",
                                 "base-vhd-built", "unsigned-entry-prepare-submitted",
                                 "unsigned-entry-downloaded", "signed-entry-upload-submitted",
                                 "signed-vhd-ready", "image-group-create-submitted",
                                 "image-group-created", "staging-submitted", "staging-created",
                                 "blob-role-create-submitted", "blob-upload-submitted", "blob-verified",
                                 "gallery-submitted", "definition-submitted",
                                 "gallery-version-put-submitted", "gallery-version-provisioned",
                                 "gallery-api-checked", "blob-role-delete-submitted",
                                 "blob-role-deleted", "builder-deallocate-submitted",
                                 "builder-retained", "builder-delete-submitted", "builder-retired",
                                 "cvm-group-create-submitted", "cvm-group-created", "cvm-submitted",
                                 "cvm-created", "cvm-start-submitted", "guest-secure-boot-verified"},
             "this run phase cannot be resumed without a fresh readback")
    previous_phase = record["phase"]
    unsupported_legacy = not bool(record["resources"].get("secure_boot_certificate_sha256"))
    try:
        _require(not unsupported_legacy,
                 "saved run predates operator-local signing; start a fresh run")
        archive = state.run_path(root, run_id) / "source.tar.gz"
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        _require(digest == record["artifacts"]["source_archive_sha256"],
                 "saved source archive differs from the builder source identity")
        with tarfile.open(archive, "r:gz") as source:
            if "toolchain/secure-boot/Dockerfile.signer" not in source.getnames():
                unsupported_legacy = True
                raise DemoError("saved source predates operator-local signing; start a fresh run")
            try:
                service = source.extractfile("toolchain/attestor/start-guest-service.sh")
            except KeyError:
                service = None
            if service is None:
                unsupported_legacy = True
                raise DemoError("saved source predates the managed Attestor service; start a fresh run")
            service_sha = hashlib.sha256(service.read()).hexdigest()
        saved_service = record["artifacts"].get("attestor_service_source_sha256")
        _require(saved_service in (None, service_sha), "saved managed service digest differs")
        profile = _profile_for_saved_run(root, record)
        _require(profile.subscription_id.casefold() == record["subscription_id"].casefold() and
                 profile.builder_size == record["resources"].get("builder_size") and
                 profile.cvm_size == record["resources"].get("cvm_size"),
                 "resume profile subscription or VM sizes differ from saved run")
        cert_sha, cert_der = certificate_identity(
            profile, root,
            require_private_key=previous_phase in STARTUP_RESUME_PHASES | SIGNING_RESUME_PHASES)
        _require(cert_sha == record["resources"]["secure_boot_certificate_sha256"],
                 "resume Secure Boot certificate differs from saved run")
        profile = replace(profile, location=record["location"])
        record["artifacts"]["attestor_service_source_sha256"] = service_sha
        state.save(root, record)
    except (Exception, KeyboardInterrupt) as error:
        state.record_error(root, record, f"resume local admission: {type(error).__name__}: {error}")
        if not unsupported_legacy:
            try:
                azure = AzureCLI(record["subscription_id"])
                account = azure.json("account", "show", timeout=60)
                _require(account.get("id", "").casefold() == record["subscription_id"].casefold(),
                         "Azure CLI subscription differs from the run")
                _limit_failed_run(root, azure, record, cvm_name=record.get("pending_instance_name"))
            except Exception as cleanup_error:
                state.record_error(root, record, f"resume admission resource cleanup unresolved: {cleanup_error}")
                _log("Failed resume cleanup is unresolved; inspect owned groups with status.")
        raise
    azure = AzureCLI(record["subscription_id"])
    try:
        account = azure.json("account", "show", timeout=60)
        _require(account.get("id", "").casefold() == profile.subscription_id.casefold(),
                 "Azure CLI did not return this run's subscription")
        if reserved_pending:
            return resume_reserved_instance(root, profile, azure, record)
        if previous_phase in STARTUP_RESUME_PHASES:
            profile = _account_preflight(azure, profile, builder_required=False)
            if record.get("builder_owner_run_id"):
                profile = replace(profile, builder_image_version=record["resources"]["builder_image_version"])
            _require(profile.builder_image_version in {"auto", record["resources"].get("builder_image_version")},
                     "builder image version differs from saved startup")
            profile = replace(profile, builder_image_version=record["resources"]["builder_image_version"])
            if previous_phase == "builder-apply-submitted":
                _recover_builder_apply(root, profile, azure, record)
            builder_claim.claim(root, azure, record)
            _ensure_builder_running(root, azure, record)
            _refresh_builder_ssh_rule(root, azure, record, profile.ssh_source_cidr)
            metadata, cert_b64 = _builder_build(root, profile, azure, record, resume_startup=True)
            return _finish_new_build(root, profile, azure, record, metadata, cert_b64)
        revocation = (record.get("failure_blob_role_revocation") or {}).get("status")
        _require(revocation not in {"submitted", "unconfirmed-create"},
                 "temporary Blob role creation/deletion is unconfirmed; inspect status and cleanup")
        pre_gallery_resume = (previous_phase in PRE_GALLERY_RESUME_PHASES and
                              (record.get("builder_retirement_before_gallery") is True or
                               (previous_phase == "blob-verified" and revocation == "verified")))
        _require(revocation != "verified" or previous_phase in PUBLISHED_RESUME_PHASES or
                 pre_gallery_resume,
                 "temporary Blob role was revoked after failure; inspect status, cleanup and start a fresh run")
        if pre_gallery_resume:
            # The signed Blob was fully read back before retirement began.
            # Recover the exact retirement effect, then continue Gallery
            # without restarting the builder or restoring its Blob grant.
            _account_preflight(azure, profile, builder_required=False)
            _group_readback(azure, record, "image")
            gallery_resume = record.get("pre_retirement_gallery_phase") or (
                previous_phase if previous_phase in {"gallery-submitted", "definition-submitted"} else None)
            if (previous_phase == "blob-verified" or previous_phase in RETIREMENT_PHASES or
                    record.get("pre_retirement_gallery_phase")):
                _retire_before_gallery(root, azure, record, resume_phase=gallery_resume)
            else:
                _builder_retirement_readback(azure, record)
            _gallery(root, azure, record, base64.b64encode(cert_der).decode("ascii"),
                     resume=gallery_resume)
            _create_group(root, azure, record, "cvm")
            _deploy_cvm(root, profile, azure, record)
            _log(f"Run {run_id} complete: Secure Boot CVM at {record['resources']['cvm_public_ip']}")
            return run_id
        if previous_phase in PUBLISHED_RESUME_PHASES or additional_submitted:
            # The Blob was fully verified before the conditional Gallery PUT.
            # No builder restart or repeated upload is needed from this point.
            if previous_phase not in {"cvm-submitted", "cvm-created", "cvm-start-submitted",
                                      "guest-secure-boot-verified"} and not additional_submitted:
                _account_preflight(azure, profile, builder_required=False)
            _group_readback(azure, record, "image")
            _recover_gallery(root, azure, record, base64.b64encode(cert_der).decode("ascii"))
            if previous_phase in CVM_RESUME_PHASES or additional_submitted:
                _builder_retirement_readback(azure, record)
                _group_readback(azure, record, "cvm")
                if previous_phase == "cvm-group-create-submitted":
                    state.advance(root, record, "cvm-group-created")
            else:
                if record.get("builder_retirement_before_gallery") is True:
                    _builder_retirement_readback(azure, record)
                else:
                    _retire_builder(root, azure, record,
                                    delete_builder=record.get("builder_disposition", "delete") == "delete")
                _create_group(root, azure, record, "cvm")
            # A created CVM group has no deployment to recover yet.
            if previous_phase in {"cvm-group-create-submitted", "cvm-group-created"}:
                _deploy_cvm(root, profile, azure, record)
            elif previous_phase in {"cvm-submitted", "cvm-created", "cvm-start-submitted",
                                    "guest-secure-boot-verified"} or additional_submitted:
                _resume_cvm(root, profile, azure, record)
            else:
                _deploy_cvm(root, profile, azure, record)
            _log(f"Run {run_id} complete: Secure Boot CVM at {record['resources']['cvm_public_ip']}")
            return run_id
        profile = _account_preflight(azure, profile)
        if record.get("builder_owner_run_id"):
            profile = replace(profile, builder_image_version=record["resources"]["builder_image_version"])
        _require(profile.builder_image_version == record["resources"].get("builder_image_version"),
                 "builder image version differs from the saved run")
        hourly = _retail_vm_hourly(profile, profile.builder_size)
        _log(f"Retained builder compute retail: ${hourly:.3f}/h while running; disk and IP extra.")
        builder_claim.claim(root, azure, record)
        _ensure_builder_running(root, azure, record)
        _refresh_builder_ssh_rule(root, azure, record, profile.ssh_source_cidr)
        remote = _connect_builder(root, profile, azure, record)
        for attempt in range(20):
            try:
                source_digest = remote.run(["sha256sum", _archive_path(record)], timeout=60).split()[0]
                break
            except Exception:
                if attempt == 19:
                    raise
                time.sleep(15)
        _require(source_digest == digest, "builder source archive differs from the saved run")
    except (Exception, KeyboardInterrupt) as error:
        state.record_error(root, record, f"resume setup: {type(error).__name__}: {error}")
        _limit_failed_run(root, azure, record, cvm_name=record.get("pending_instance_name"))
        raise
    try:
        if previous_phase in {"source-on-builder", "builder-install-resume-submitted"}:
            _resume_builder_install(root, record, remote)
        if previous_phase in SIGNING_RESUME_PHASES:
            state.advance(root, record, "resume-builder-wait")
            _finish_existing_build(root, record, remote)
            state.advance(root, record, "base-vhd-built")
            _log("Existing Guix build produced a verified base VHD; continuing Secure Boot signing...")
            metadata, cert_b64 = _sign_base_vhd(root, profile, record, remote, digest)
            _create_group(root, azure, record, "image")
            _staging(root, azure, record)
            _grant_builder_blob(root, azure, record)
        else:
            if previous_phase == "signed-vhd-ready":
                _create_group(root, azure, record, "image")
            else:
                # A lost Azure reply may have left a group or deployment behind.
                # Read back the exact owned resource instead of replaying its write.
                _group_readback(azure, record, "image")
                if previous_phase == "image-group-create-submitted":
                    state.advance(root, record, "image-group-created")
            if previous_phase in {"signed-vhd-ready", "image-group-create-submitted",
                                  "image-group-created"}:
                _staging(root, azure, record)
            else:
                _recover_staging(root, azure, record)
            if previous_phase in {"signed-vhd-ready", "image-group-create-submitted",
                                  "image-group-created", "staging-submitted", "staging-created"}:
                _grant_builder_blob(root, azure, record)
            else:
                _recover_builder_blob_role(root, azure, record)
            _group_readback(azure, record, "image")
            metadata = record["artifacts"]
            _require(metadata.get("schema") == "hashbox.demo-secure-boot/v1" and
                     metadata.get("source_archive_sha256") == digest,
                     "saved Secure Boot artifact metadata differs")
            signed = f"{_workdir(record)}/dist/secure-boot"
            actual = remote.run(["sha256sum", signed + "/HashBox-demo-secureboot-x86_64.vhd"], timeout=180).split()[0]
            _require(actual == metadata.get("derived_vhd_sha256"), "signed VHD differs from saved metadata")
            cert_b64 = remote.run(["base64", "-w0", signed + "/uefi-db.der"], timeout=60)
            _require(hashlib.sha256(base64.b64decode(cert_b64, validate=True)).hexdigest() ==
                     metadata.get("uefi_db_certificate_sha256"), "UEFI DB certificate differs")
            _require(metadata.get("uefi_db_certificate_sha256") == cert_sha,
                     "resumed VHD certificate differs from local signer")
        if previous_phase in {"blob-upload-submitted", "blob-verified",
                              "gallery-submitted", "definition-submitted"}:
            _stage_blob(root, profile, record, upload=False)
        else:
            _stage_blob(root, profile, record)
        gallery_resume = previous_phase if previous_phase in {"gallery-submitted", "definition-submitted"} else None
        _retire_before_gallery(root, azure, record, resume_phase=gallery_resume)
        _gallery(root, azure, record, cert_b64, resume=gallery_resume)
        _create_group(root, azure, record, "cvm")
        _deploy_cvm(root, profile, azure, record)
        _log(f"Run {run_id} complete: Secure Boot CVM at {record['resources']['cvm_public_ip']}")
        _log(f"Derived VHD SHA-256: {metadata['derived_vhd_sha256']}")
        return run_id
    except (Exception, KeyboardInterrupt) as error:
        state.record_error(root, record, f"resume: {type(error).__name__}: {error}")
        _log(f"Run {run_id} recovery stopped in phase {record['phase']}: {error}")
        _limit_failed_run(root, azure, record, cvm_name=record.get("pending_instance_name"))
        _log("Inspect the exact owned groups before another recovery or cleanup.")
        raise


def status(root: Path, run_id: str) -> dict:
    """Read local state and fresh Azure group/VM facts without mutation."""
    progress.stage("reading saved run")
    record = state.load(root, run_id)
    azure = AzureCLI(record["subscription_id"])
    job = record.get("builder_image_job")
    result: dict[str, Any] = {
        "run_id": run_id, "phase": record["phase"],
        "saved_at": record.get("updated_at"),
        "region": record.get("location"),
        "builder_owner_run_id": record.get("builder_owner_run_id", run_id),
        "builder_disposition": record.get("builder_disposition", "delete"),
        "builder_image_job": ({key: job[key] for key in
                               ("status", "unit", "at", "deallocated_before_resume") if key in job}
                              if isinstance(job, dict) else None),
        "builder_image_job_attempts": record.get("builder_resume_build_attempts"),
        "source_archive_sha256": record["artifacts"].get("source_archive_sha256"),
        "base_vhd_sha256": record["artifacts"].get("base_vhd_sha256"),
        "derived_vhd_sha256": record["artifacts"].get("derived_vhd_sha256"),
        "uefi_db_certificate_sha256": record["artifacts"].get("uefi_db_certificate_sha256"),
        "attestor_service_source_sha256": record["artifacts"].get("attestor_service_source_sha256"),
        "blob_full_readback": record.get("blob_full_readback"),
        "gallery_version_id": record["resources"].get("gallery_version_id"),
        "cvm_azure_readback": record.get("cvm_azure_readback"),
        "cvm_guest_readback": record.get("cvm_guest_readback"),
        "attestor_guest_readback": record.get("attestor_guest_readback"),
        "blocker": record.get("blocker"),
        "cvm_id": record["resources"].get("cvm_id"),
        "cvm_public_ip": record["resources"].get("cvm_public_ip"),
        "groups": {}, "errors": record.get("errors", []),
    }
    for role, group in record["groups"].items():
        progress.stage(f"checking {role} resource group")
        try:
            present = azure.group_exists(group["name"])
            if present:
                _group_readback(azure, record, role)
                borrowed = role == "builder" and bool(record.get("builder_owner_run_id"))
                group_status = "borrowed-present" if borrowed else "owned-present"
                result["groups"][role] = {"name": group["name"], "status": group_status}
            else:
                result["groups"][role] = {"name": group["name"], "status": "absent"}
        except Exception as error:
            result["groups"][role] = {"name": group["name"], "status": "unreachable-or-foreign", "error": str(error)}
    version_id = record["resources"].get("gallery_version_id")
    if version_id and result["groups"].get("image", {}).get("status") == "owned-present":
        progress.stage("checking Gallery version")
        try:
            observed = azure.json("rest", "--method", "get", "--url",
                                  f"https://management.azure.com{version_id}?api-version=2025-12-03", timeout=120)
            _require(observed.get("id", "").casefold() == version_id.casefold(),
                     "Gallery version identity differs")
            tags = observed.get("tags") or {}
            _require(tags.get("hashbox_demo_run") == run_id and
                     tags.get("uefi_db_sha256") == record["artifacts"].get("uefi_db_certificate_sha256"),
                     "Gallery version ownership or certificate tag differs")
            properties = observed.get("properties") or {}
            security = properties.get("securityProfile") or {}
            db = (((security.get("uefiSettings") or {}).get("additionalSignatures") or {}).get("db") or [])
            cert_hashes = set()
            for signature in db:
                if signature.get("type") != "x509":
                    continue
                for value in signature.get("value", []):
                    cert_hashes.add(hashlib.sha256(base64.b64decode(value, validate=True)).hexdigest())
            result["gallery"] = {
                "provisioning_state": properties.get("provisioningState"),
                "uefi_db_certificate_in_rest_response":
                    record["artifacts"].get("uefi_db_certificate_sha256") in cert_hashes,
                "security_profile_in_rest_response": bool(security),
                "rest_omission_is_inconclusive": not bool(security),
            }
        except Exception as error:
            result["gallery"] = {"status": "unreachable-or-foreign", "error": str(error)}
    builder_vm = record["resources"].get("builder_vm_name")
    if builder_vm and result["groups"].get("builder", {}).get("status") in {"owned-present", "borrowed-present"}:
        progress.stage("checking builder VM power")
        try:
            view = azure.json("vm", "get-instance-view", "--resource-group",
                              record["groups"]["builder"]["name"], "--name", builder_vm, timeout=90)
            result["builder_power_states"] = [code for code in power_codes(view)
                                              if code.startswith("PowerState/")]
        except Exception as error:
            result["builder_power_states"] = [f"unreachable: {error}"]
    vm = record["resources"].get("cvm_name")
    if (vm and result["groups"].get("cvm", {}).get("status") == "owned-present" and
            record.get("instances", {}).get(vm, {}).get("status") not in {"deleted", "deleted-with-group"}):
        progress.stage("checking CVM power")
        try:
            view = azure.json("vm", "get-instance-view", "--resource-group",
                              record["groups"]["cvm"]["name"], "--name", vm, timeout=90)
            result["cvm_power_states"] = [code for code in power_codes(view)
                                          if code.startswith("PowerState/")]
        except Exception as error:
            result["cvm_power_states"] = [f"unreachable: {error}"]
    progress.stage("listing CVM instances")
    try:
        result["instance_summary"] = list_instances(root, run_id)
    except Exception as error:
        result["instance_summary"] = {"status": "unreachable", "error": str(error)}
    result["observed_at"] = state.utc_now()
    return result


def cleanup(root: Path, run_id: str) -> None:
    _cleanup_locked(root, run_id)


def _cleanup_locked(root: Path, run_id: str) -> None:
    """Delete only groups whose exact ID and run tags still match the saved run."""
    # The pool lock covers both the borrower read and builder-group deletion.
    # Builder selection takes the same lock before recording a new borrower.
    with state.builder_pool_locked(root), state.locked(root, run_id):
        record = state.load(root, run_id)
        roles = tuple(role for role in ("cvm", "image", "builder")
                      if role != "builder" or not record.get("builder_owner_run_id"))
        outcomes: list[tuple[str, str]] = []
        progress.stage("checking ownership before cleanup", completed=0, total=len(roles))
        azure = AzureCLI(record["subscription_id"])
        account = azure.json("account", "show", timeout=60)
        _require(account.get("id", "").casefold() == record["subscription_id"].casefold(),
                 "Azure CLI did not return this run's subscription")
        if not record.get("builder_owner_run_id"):
            borrowers = state.active_builder_borrowers(root, run_id)
            _require(not borrowers, f"builder is referenced by unfinished runs: {', '.join(borrowers)}")
            group = record["groups"]["builder"]["name"]
            if azure.group_exists(group):
                _group_readback(azure, record, "builder")
                vms = azure.json("vm", "list", "--resource-group", group, timeout=90)
                if vms:
                    _require(len(vms) == 1 and vms[0].get("name") == builder_claim.vm_name(record),
                             "builder group contains unexpected VMs; refusing cleanup")
                    builder_claim.claim(root, azure, record, require_deallocated=False)
        else:
            group = record["groups"]["builder"]["name"]
            claim_status = record.get("builder_claim")
            never_started = (claim_status == "unclaimed" or
                             (claim_status is None and record["phase"] in {"allocated", "source-captured"}))
            already_retained = claim_status is None and record.get("builder_deallocation") == "verified"
            if claim_status == "releasing":
                builder_claim.release(root, azure, record)
            elif (claim_status not in {"released", "not-acquired"} and not never_started and
                  not already_retained and azure.group_exists(group)):
                builder_claim.claim(root, azure, record, require_deallocated=False)
                _retire_builder(root, azure, record, delete_builder=False)
            record["groups"]["builder"]["borrow_released"] = True
            state.save(root, record)
        for role in ("cvm", "image", "builder"):
            if role == "builder" and record.get("builder_owner_run_id"):
                continue
            group = record["groups"][role]["name"]
            if not azure.group_exists(group):
                record["groups"][role]["deleted"] = True
                state.save(root, record)
                outcomes.append((role, "already absent"))
                progress.stage(f"{role} group already absent", completed=len(outcomes), total=len(roles))
                continue
            _group_readback(azure, record, role)
            if role == "cvm":
                assert_owned_cvm_group(azure, record)
            if role == "builder" and record.get("builder_claim") == "held":
                builder_claim.assert_held(azure, record)
            state.advance(root, record, f"cleanup-{role}-submitted")
            _log(f"Deleting owned {role} group {group}...")
            azure.group_delete(group)
            azure.group_wait_deleted(group)
            _require(not azure.group_exists(group), f"{role} group still exists")
            record["groups"][role]["deleted"] = True
            state.save(root, record)
            outcomes.append((role, "deleted now"))
            progress.stage(f"{role} group deletion verified", completed=len(outcomes), total=len(roles))
        state.advance(root, record, "cleanup-complete")
        details = ", ".join(f"{role} {outcome}" for role, outcome in outcomes)
        retained = ", borrowed builder retained" if record.get("builder_owner_run_id") else ""
        _log(f"Run {run_id}: cleanup completed; {details}{retained}; owned groups verified absent.")
