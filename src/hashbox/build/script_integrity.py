"""Check the builder's image script against the source pinned to this run."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import secrets
import tarfile
import tempfile

from hashbox.operation import state

from .remote import RemoteSSH
from .source_archive import sha256_file


SCRIPT = "toolchain/release/build-raw.sh"
MAX_SCRIPT_BYTES = 64 * 1024

_INSPECT = '''import hashlib, json, os, stat, sys
path = sys.argv[1]
try:
    info = os.lstat(path)
except FileNotFoundError:
    print(json.dumps({'status': 'missing'}))
    sys.exit(0)
if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536:
    print(json.dumps({'status': 'unsafe'}))
    sys.exit(0)
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        actual = os.fstat(source.fileno())
        if not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1 or actual.st_size > 65536:
            print(json.dumps({'status': 'unsafe'}))
            sys.exit(0)
        digest = hashlib.sha256(source.read()).hexdigest()
except OSError:
    print(json.dumps({'status': 'unsafe'}))
    sys.exit(0)
print(json.dumps({'status': 'regular', 'sha256': digest}))
'''

_RESTORE = '''import hashlib, json, os, stat, sys
target, staged, expected = sys.argv[1:]
parent = os.path.dirname(target)
if not stat.S_ISDIR(os.lstat(parent).st_mode):
    raise SystemExit('unsafe builder script directory')
source = os.lstat(staged)
if not stat.S_ISREG(source.st_mode) or source.st_nlink != 1 or source.st_size > 65536:
    raise SystemExit('unsafe staged builder script')
with open(staged, 'rb') as stream:
    if hashlib.sha256(stream.read()).hexdigest() != expected:
        raise SystemExit('staged builder script digest differs')
try:
    current = os.lstat(target)
except FileNotFoundError:
    current = None
if current is not None and (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1):
    raise SystemExit('unsafe existing builder script')
backup = None
if current is not None:
    backup = target + '.unexpected-' + os.urandom(8).hex()
    os.link(target, backup, follow_symlinks=False)
os.chmod(staged, 0o755)
os.replace(staged, target)
print(json.dumps({'backup': backup}))
'''


def _pinned_script(root: Path, record: dict) -> bytes:
    archive = state.run_path(root, record["run_id"]) / "source.tar.gz"
    expected_archive = record.get("artifacts", {}).get("source_archive_sha256")
    if not isinstance(expected_archive, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_archive):
        raise ValueError("saved run has no pinned source archive digest")
    if not archive.is_file() or archive.is_symlink() or sha256_file(archive) != expected_archive:
        raise ValueError("saved source archive differs from this run")
    with tarfile.open(archive, "r:gz") as source:
        members = [member for member in source if member.name == SCRIPT]
        if len(members) != 1 or not members[0].isfile() or not 0 < members[0].size <= MAX_SCRIPT_BYTES:
            raise ValueError("saved source archive lacks one regular image build script")
        contents = source.extractfile(members[0]).read(MAX_SCRIPT_BYTES + 1)
    if len(contents) != members[0].size:
        raise ValueError("saved image build script is incomplete")
    return contents


def _remote_digest(remote: RemoteSSH, target: str) -> tuple[str, str | None]:
    result = json.loads(remote.run(["python3", "-I", "-B", "-c", _INSPECT, target], timeout=60))
    if not isinstance(result, dict) or result.get("status") not in {"missing", "unsafe", "regular"}:
        raise ValueError("invalid builder script inspection")
    digest = result.get("sha256")
    if result["status"] == "regular" and (not isinstance(digest, str) or
                                            re.fullmatch(r"[0-9a-f]{64}", digest) is None):
        raise ValueError("invalid builder script digest")
    return result["status"], digest


def check(root: Path, record: dict, remote: RemoteSSH, *, workdir: str,
          may_restore: bool, announce) -> None:
    """Restore only pinned bytes, and only before an image job can use them."""
    from hashbox.providers.azure.errors import DemoError

    try:
        contents = _pinned_script(root, record)
    except (OSError, ValueError, tarfile.TarError) as error:
        raise DemoError(f"cannot verify saved image build script: {error}") from error
    expected = hashlib.sha256(contents).hexdigest()
    target = f"{workdir}/{SCRIPT}"
    status, actual = _remote_digest(remote, target)
    if b"--verbosity=3" not in contents:
        announce("This run is pinned to an older builder script without verbose Guix build output; "
                 "a fresh run is needed to use the newer recipe.")
    if status == "regular" and actual == expected:
        return
    if status == "unsafe":
        raise DemoError("builder image script is not a safe regular file; leaving it for inspection")
    if not may_restore:
        raise DemoError("builder image script differs from the saved run after a build attempt or VHD; "
                        "leaving the builder unchanged for inspection")
    announce("Builder image script is " + ("missing" if status == "missing" else "modified") +
             "; restoring the exact version from this run's pinned source archive.")
    directory = state.run_path(root, record["run_id"])
    uploaded = f"hashbox-script-{record['run_id']}-{secrets.token_hex(8)}.tmp"
    remote_stage = f"/home/hashbox-builder/{uploaded}"
    with tempfile.NamedTemporaryFile(mode="wb", prefix="builder-script-", dir=directory) as temporary:
        temporary.write(contents)
        temporary.flush()
        remote.upload(Path(temporary.name), uploaded, timeout=90)
    try:
        restored = json.loads(remote.run(["python3", "-I", "-B", "-c", _RESTORE,
                                          target, remote_stage, expected], timeout=60))
    except BaseException:
        try:
            remote.run(["rm", "-f", "--", remote_stage], timeout=30)
        except Exception:
            pass
        raise
    if not isinstance(restored, dict):
        raise DemoError("builder script restore result is invalid")
    backup = restored.get("backup")
    if backup:
        announce(f"Preserved the previous builder script at {backup}.")
    status, actual = _remote_digest(remote, target)
    if status != "regular" or actual != expected:
        raise DemoError("restored builder image script differs from the pinned archive")
