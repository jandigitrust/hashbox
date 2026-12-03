"""Export an unappraised, challenge-bound observation for reference enrollment.

The bundle preserves exact Attestor bytes and a restricted deployment receipt.
It contains no keys, credentials or approval decision. Sanctio owns preparation
and publisher/consumer trust decisions; docs/measurements.md defines the wire.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import time

from .cvm import checked_attestor_guest
from .errors import DemoError

SCHEMA = "hashbox.measurements/v1"
PROFILE = "azure-snp-vtpm-ima/1"
MAX_REPORT = 4 * 1024 * 1024
MAX_REPLY = 6 * 1024 * 1024

COLLECT_SCRIPT = r'''import base64
import http.client
import json
import pathlib
import platform
import sys

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

nonce, expected_boot = sys.argv[1:]
require(len(base64.b64decode(nonce, validate=True)) == 32, 'invalid challenge')
boot_path = pathlib.Path('/proc/sys/kernel/random/boot_id')
before = boot_path.read_text().strip()
require(before == expected_boot, 'guest boot changed before collection')
connection = http.client.HTTPConnection('127.0.0.1', 18001, timeout=25)
try:
    connection.request('POST', '/tee-report', json.dumps({'nonce': nonce}),
                       {'Content-Type': 'application/json'})
    response = connection.getresponse()
    require(response.status == 200, 'Attestor did not return evidence')
    require('no-store' in response.getheader('Cache-Control', '').lower(), 'missing no-store')
    body = bytearray()
    while True:
        chunk = response.read(min(65536, 4 * 1024 * 1024 + 1 - len(body)))
        if not chunk:
            break
        body.extend(chunk)
        require(len(body) <= 4 * 1024 * 1024, 'report size limit exceeded')
    require(response.length in (None, 0), 'incomplete Attestor response')
    require(0 < len(body) <= 4 * 1024 * 1024, 'report size limit exceeded')
finally:
    connection.close()
require(boot_path.read_text().strip() == before, 'guest boot changed during collection')
release = platform.freedesktop_os_release()
system = pathlib.Path('/run/current-system')
kernel = system / 'kernel'
system_path = str(system.resolve())
guest = {
    'boot_id': before,
    'kernel_release': platform.release(),
    'os': release.get('PRETTY_NAME', release.get('NAME', 'unknown')),
    'guix_system': system_path if system.exists() and system_path.startswith('/gnu/store/') else None,
    'kernel_package': str(kernel.resolve()) if kernel.exists() else platform.release(),
}
require(all(value is None or isinstance(value, str) and 0 < len(value.encode()) <= 512
            for value in guest.values()), 'guest metadata limit exceeded')
require(boot_path.read_text().strip() == before, 'guest boot changed during metadata collection')
print(json.dumps({'report_base64': base64.b64encode(body).decode(), 'guest': guest},
                 separators=(',', ':')))
'''


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DemoError("duplicate JSON field in measurements")
        result[key] = value
    return result


def _invalid_constant(_):
    raise DemoError("non-JSON number in measurements")


def _parse(data):
    try:
        return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise DemoError("invalid measurements JSON") from None


def _digest(value: object, field: str, size: int = 64) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{%d}" % size, value) is None:
        raise DemoError(f"deployment lacks a valid {field}")
    return value


def create_bundle(record: dict, name: str, readback: dict, reply: str,
                  nonce: bytes, requested_at: int, completed_at: int, elapsed_ms: int) -> dict:
    """Project checked run data and exact bounded report bytes into wire v1.

    This validates transport/envelope shape only; the result stays unappraised.
    No arbitrary run-record fields are copied into the transferable artifact.
    """
    if len(reply.encode()) > MAX_REPLY or len(nonce) != 32:
        raise DemoError("measurements size or challenge is invalid")
    if (not 0 <= requested_at <= completed_at <= 253402300799 or
            completed_at - requested_at > 121 or not 0 <= elapsed_ms <= 120000):
        raise DemoError("measurements collection deadline or clock check failed")
    data = _parse(reply)
    if not isinstance(data, dict) or set(data) != {"report_base64", "guest"}:
        raise DemoError("invalid measurement collection response")
    try:
        report = base64.b64decode(data["report_base64"], validate=True)
    except (TypeError, ValueError, binascii.Error):
        raise DemoError("invalid measurement report encoding") from None
    if not 0 < len(report) <= MAX_REPORT:
        raise DemoError("measurement report size is outside bounds")
    envelope = _parse(report)
    if (not isinstance(envelope, dict) or envelope.get("profile") != PROFILE or
            type(envelope.get("wireVersion")) is not int or envelope["wireVersion"] != 1):
        raise DemoError("unsupported measurement evidence profile")
    guest = data["guest"]
    if (not isinstance(guest, dict) or set(guest) != {
            "boot_id", "kernel_release", "os", "guix_system", "kernel_package"} or
            guest["boot_id"] != readback["observation"]["guest_boot_id"] or
            any(not isinstance(guest[key], str) or not 0 < len(guest[key].encode()) <= 512
                for key in ("boot_id", "kernel_release", "os", "kernel_package")) or
            guest["guix_system"] is not None and
            (not isinstance(guest["guix_system"], str) or
             not guest["guix_system"].startswith("/gnu/store/") or
             not 0 < len(guest["guix_system"].encode()) <= 512)):
        raise DemoError("guest identity or metadata differs from checked boot")
    artifacts = record["artifacts"]
    image = artifacts["attestor_oci"]
    manifest = image.get("manifest_digest", "")
    if not isinstance(manifest, str) or not manifest.startswith("sha256:"):
        raise DemoError("deployment lacks an Attestor manifest digest")
    _digest(manifest[7:], "Attestor manifest digest")
    return {
        "schema": SCHEMA, "profile": PROFILE, "assessment": "unappraised",
        "context": {"nonce_base64": base64.b64encode(nonce).decode(),
                    "requested_at": requested_at, "completed_at": completed_at,
                    "elapsed_milliseconds": elapsed_ms},
        "deployment": {
            "run_id": record["run_id"], "instance_name": name,
            "vm_id": record["instances"][name]["vm_id"],
            "image_version_id": record["resources"]["gallery_version_id"],
            "source_archive_sha256": _digest(artifacts.get("source_archive_sha256"), "source archive digest"),
            "vhd_sha256": _digest(artifacts.get("derived_vhd_sha256"), "signed VHD digest"),
            "uefi_db_certificate_sha256": _digest(artifacts.get("uefi_db_certificate_sha256"), "UEFI certificate digest"),
            "attestor": {"commit": _digest(image.get("commit"), "Attestor commit", 40),
                         "tree": _digest(image.get("tree"), "Attestor tree", 40),
                         "archive_sha256": _digest(image.get("archive_sha256"), "Attestor archive digest"),
                         "manifest_digest": manifest}},
        "guest": guest,
        "report": {"encoding": "base64", "sha256": hashlib.sha256(report).hexdigest(),
                   "data": data["report_base64"]}}


def export(root: Path, run_id: str, output: Path, vm_name: str | None = None) -> dict:
    """Collect from a freshly checked guest and publish a private no-clobber file."""
    if output.exists() or output.is_symlink():
        raise DemoError("measurement output already exists")
    with checked_attestor_guest(root, run_id, vm_name) as (record, name, guest, readback):
        nonce = secrets.token_bytes(32)
        requested_at = int(time.time())
        started = time.monotonic()
        reply = guest.run_bounded(
            ["python3", "-c", COLLECT_SCRIPT, base64.b64encode(nonce).decode(),
             readback["observation"]["guest_boot_id"]], max_output_bytes=MAX_REPLY, timeout=60)
        bundle = create_bundle(record, name, readback, reply, nonce, requested_at,
                               int(time.time()), int((time.monotonic() - started) * 1000))
        encoded = (json.dumps(bundle, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".measurements-", delete=False) as file:
                temporary = Path(file.name)
                os.chmod(file.name, 0o600)
                file.write(encoded)
                file.flush()
                os.fsync(file.fileno())
            os.link(temporary, output, follow_symlinks=False)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        # Persist the published name and temporary-name removal before issuing
        # a success receipt. File fsync alone does not persist directory entries.
        directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    return {"file": str(output), "sha256": hashlib.sha256(encoded).hexdigest(),
            "run_id": run_id, "instance_name": name, "assessment": "unappraised"}
