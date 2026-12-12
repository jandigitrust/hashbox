"""Guided, owner-only repair of the two local Azure profile placeholders."""

from __future__ import annotations

import fcntl
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
import uuid

from hashbox.operation import timing

from .config import ConfigError, _read_toml, _reject_extended_acl, profile_path


def current_ssh_source() -> str:
    """Observe the direct HTTPS egress IP; the operator must confirm SSH routing."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with timing.operation("network", "public-ip-check"):
        try:
            with opener.open("https://api.ipify.org", timeout=5) as response:
                address = ipaddress.IPv4Address(response.read(64).decode("ascii").strip())
        except (OSError, UnicodeError, ValueError) as error:
            raise ConfigError("cannot detect public IPv4; check your network or set "
                              "access.ssh_source manually") from error
    if not address.is_global:
        raise ConfigError("detected IPv4 is not public; set access.ssh_source manually")
    return f"{address}/32"


def selected_subscription() -> str:
    with timing.operation("azure-cli", "account-show"):
        try:
            result = subprocess.run(["az", "account", "show", "--query", "id", "--output", "tsv"],
                                    capture_output=True, text=True, check=True, timeout=15)
            return str(uuid.UUID(result.stdout.strip()))
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            raise ConfigError("cannot read the selected Azure subscription; run az login "
                              "or set subscription_id manually") from error


def valid_ssh_source(value: object) -> bool:
    if not isinstance(value, str) or not value.endswith("/32"):
        return False
    try:
        network = ipaddress.ip_network(value, strict=True)
        return network.version == 4 and network.prefixlen == 32
    except (TypeError, ValueError):
        return False


def replace_profile_fields(path: Path, old: dict[str, str], new: dict[str, str]) -> None:
    """Replace exact scalar fields only, preserving the rest of the TOML bytes."""
    if not new:
        return
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    temp_path = None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or
                metadata.st_mode & 0o077):
            raise ConfigError("profile is not an owner-only regular file")
        _reject_extended_acl(descriptor, "configuration file")
        before = os.read(descriptor, 64 * 1024 + 1).decode("utf-8")
        if len(before) > 64 * 1024:
            raise ConfigError("profile is too large")
        after = before
        for key, value in new.items():
            if key not in {"subscription_id", "ssh_source"}:
                raise ConfigError("unsupported profile field update")
            pattern = re.compile(rf'(?m)^([ \t]*{key}[ \t]*=[ \t]*)"([^"\n]*)"([ \t]*(?:#.*)?)$')
            matches = list(pattern.finditer(after))
            if len(matches) != 1 or matches[0].group(2) != old[key]:
                raise ConfigError(f"{key} changed or has unsupported formatting; inspect {path}")
            match = matches[0]
            after = after[:match.start()] + match.group(1) + '"' + value + '"' + match.group(3) + after[match.end():]
        current = os.stat(path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ConfigError("profile changed during setup; inspect it before retrying")
        temporary, temp_path = tempfile.mkstemp(prefix=".profile-", dir=path.parent)
        with os.fdopen(temporary, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(after.encode("utf-8"))
            output.flush()
            os.fsync(output.fileno())
        if sys.platform == "darwin":
            subprocess.run(["chmod", "-N", temp_path], check=True)
        check = os.open(temp_path, flags)
        try:
            _reject_extended_acl(check, "replacement configuration file")
        finally:
            os.close(check)
        current = os.stat(path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ConfigError("profile changed during setup; inspect it before retrying")
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path is not None:
            os.unlink(temp_path)
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _confirm(label: str, value: str) -> bool:
    print(f"{label}: {value}")
    return input("Use this value? [y/N] ").strip().lower() in {"y", "yes"}


def configure(root: Path, name: str) -> None:
    path = profile_path(name, root)
    data = _read_toml(path)
    if data.get("name") != name or data.get("schema") != "hashbox.azure-profile/v4":
        raise ConfigError("profile name or schema differs from the request")
    access = data.get("access")
    if not isinstance(access, dict):
        raise ConfigError("profile [access] table is missing or invalid")
    old = {"subscription_id": data.get("subscription_id", ""),
           "ssh_source": access.get("ssh_source", "")}
    needed = []
    try:
        uuid.UUID(old["subscription_id"])
    except (AttributeError, TypeError, ValueError):
        needed.append("subscription_id")
    if not valid_ssh_source(old["ssh_source"]):
        needed.append("ssh_source")
    if not needed:
        print(f"Profile {name} is configured. For a changed IP, run: hashbox access sync --profile {name}")
        return
    if not sys.stdin.isatty():
        raise ConfigError(f"profile needs {', '.join(needed)}; run 'hashbox setup --profile {name}' "
                          "in a terminal or edit the owner-only profile manually")
    new = {}
    if "subscription_id" in needed:
        try:
            candidate = selected_subscription()
            if _confirm("Selected Azure subscription", candidate):
                new["subscription_id"] = candidate
        except ConfigError as error:
            print(f"{error}.", file=sys.stderr)
    if "ssh_source" in needed:
        try:
            candidate = current_ssh_source()
            print("Detected via direct HTTPS; confirm it matches the network used for SSH.")
            if _confirm("Proposed SSH source", candidate):
                new["ssh_source"] = candidate
        except ConfigError as error:
            print(f"{error}.", file=sys.stderr)
    replace_profile_fields(path, old, new)
    remaining = [key for key in needed if key not in new]
    if remaining:
        raise ConfigError(f"edit {', '.join(remaining)} in {path} or rerun 'hashbox setup --profile {name}'")
    else:
        print(f"Profile ready: {path}")
