"""Concise operator view of a saved run and read-only Azure observations."""

from __future__ import annotations

from typing import Any


def _one_line(value: object, limit: int = 240) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _group(report: dict[str, Any], role: str) -> str:
    status = (report.get("groups") or {}).get(role, {}).get("status", "unknown")
    return {
        "owned-present": "owned group present",
        "borrowed-present": "borrowed group present",
        "absent": "group absent",
        "unreachable-or-foreign": "group readback uncertain",
    }.get(status, _one_line(status))


def _power(states: object) -> str:
    if not isinstance(states, list):
        return "VM power not checked"
    if any(isinstance(code, str) and code.startswith("unreachable:") for code in states):
        return "VM power readback uncertain"
    codes = [code.removeprefix("PowerState/") for code in states
             if isinstance(code, str) and code.startswith("PowerState/")]
    return "VM " + ", ".join(codes) if codes else "VM power unknown"


def _readback_warnings(report: dict[str, Any]) -> list[str]:
    warnings = []
    for role, group in (report.get("groups") or {}).items():
        if group.get("status") == "unreachable-or-foreign":
            warnings.append(f"{role} group: {_one_line(group.get('error', 'unconfirmed'))}")
    gallery = report.get("gallery") or {}
    if gallery.get("status") == "unreachable-or-foreign":
        warnings.append(f"Gallery: {_one_line(gallery.get('error', 'unconfirmed'))}")
    elif gallery.get("rest_omission_is_inconclusive"):
        warnings.append("Gallery: Azure omitted the security profile; UEFI DB readback is inconclusive")
    elif (gallery.get("security_profile_in_rest_response") and
          gallery.get("uefi_db_certificate_in_rest_response") is False):
        warnings.append("Gallery: saved UEFI DB certificate was not returned by Azure")
    for role in ("builder", "cvm"):
        states = report.get(f"{role}_power_states") or []
        for code in states:
            if isinstance(code, str) and code.startswith("unreachable:"):
                warnings.append(f"{role} power: {_one_line(code.removeprefix('unreachable:'))}")
    instances = report.get("instance_summary") or {}
    if instances.get("status") == "unreachable":
        warnings.append(f"CVM instances: {_one_line(instances.get('error', 'unconfirmed'))}")
    elif (report.get("groups", {}).get("cvm", {}).get("status") == "owned-present" and
          instances.get("group_status") == "absent"):
        warnings.append("CVM group changed during this status read")
    if report.get("phase") == "complete" and report.get("groups", {}).get("cvm", {}).get("status") == "absent":
        warnings.append("saved complete checkpoint conflicts with the absent CVM group")
    if report.get("phase") == "cleanup-complete":
        groups = report.get("groups") or {}
        if any(groups.get(role, {}).get("status") != "absent" for role in ("image", "cvm")) or \
                groups.get("builder", {}).get("status") == "owned-present":
            warnings.append("saved cleanup checkpoint conflicts with remaining owned groups")
    return warnings


def render(report: dict[str, Any]) -> str:
    """Keep saved checkpoints distinct from fresh cloud reads and next actions."""
    run_id = report["run_id"]
    region = f" ({report['region']})" if report.get("region") else ""
    lines = [f"Run {run_id}{region}",
             f"Saved checkpoint: {report.get('phase', 'unknown')}"
             + (f" (updated {report['saved_at']})" if report.get("saved_at") else ""),
             f"Azure readback: {report.get('observed_at', 'time unknown')}"]

    builder = _group(report, "builder")
    if builder in {"owned group present", "borrowed group present"}:
        builder += "; " + _power(report.get("builder_power_states"))
    lines.append("Builder: " + builder)

    job = report.get("builder_image_job")
    if job:
        attempt = report.get("builder_image_job_attempts")
        count = f"; attempts started: {attempt}" if isinstance(attempt, int) and attempt > 0 else ""
        lines.append(f"Image job (saved): {job.get('status', 'unknown')}{count}; "
                     "remote job activity not checked")

    artifacts = (("source archive", "source_archive_sha256"),
                 ("base VHD", "base_vhd_sha256"),
                 ("signed VHD", "derived_vhd_sha256"))
    if any(key in report for _, key in artifacts):
        lines.append("Artifacts (saved): " + "; ".join(
            f"{label} {'recorded' if report.get(key) else 'pending'}" for label, key in artifacts))

    lines.append("Image: " + _group(report, "image") +
                 ("; Gallery version saved" if report.get("gallery_version_id") else ""))
    cvm = _group(report, "cvm")
    instances = report.get("instance_summary") or {}
    if isinstance(instances.get("count"), int):
        cvm += f"; {instances['count']} CVM(s) observed"
    lines.append("CVM: " + cvm)

    errors = report.get("errors") or []
    if errors:
        latest = errors[-1]
        lines.append("Last recorded error: " + _one_line(latest.get("message", "unknown")) +
                     (f" ({latest['at']})" if latest.get("at") else ""))
    if report.get("blocker"):
        lines.append("Saved blocker: " + _one_line(report["blocker"]))

    warnings = _readback_warnings(report)
    for warning in warnings:
        lines.append("Readback uncertain: " + warning)

    if warnings:
        next_step = f"Repeat hashbox status {run_id}; inspect the uncertain Azure resource before resuming."
    elif report.get("blocker"):
        next_step = "Inspect the saved blocker and docs/recovery.md before another action."
    elif report.get("phase") == "cleanup-complete":
        if report.get("groups", {}).get("builder", {}).get("status") == "borrowed-present":
            next_step = "This run's owned groups are absent; the borrowed builder remains with its owner."
        else:
            next_step = "All recorded groups are absent in this Azure readback."
    elif report.get("phase") == "complete":
        next_step = f"Inspect instances with: hashbox instance list {run_id}"
    else:
        next_step = (f"If the original run has stopped, continue with: hashbox resume {run_id}. "
                     "Resume rechecks ownership and may refuse an uncertain effect.")
    lines.append("Next: " + next_step)
    lines.append(f"Details: hashbox status {run_id} --json")
    return "\n".join(lines)
