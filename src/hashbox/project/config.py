"""Owner-controlled Azure demo profile."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import errno
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib
import uuid

from hashbox.source.ssh_public_key import from_file
from .root import repository_root

PROFILE_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
REGION = re.compile(r"[a-z0-9-]+\Z")
VM_SIZE = re.compile(r"Standard_[A-Za-z0-9_]+\Z")
IMAGE_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)+\Z")
MAX_CONFIG_BYTES = 64 * 1024


class ConfigError(ValueError):
    """An Azure profile is missing or malformed."""


def profile_path(name: str, root: Path) -> Path:
    _string(name, PROFILE_NAME, "profile name")
    configured = os.environ.get("HASHBOX_DEMO_PROFILE_FILE")
    return (Path(configured).expanduser() if configured else
            repository_root(root) / ".local" / "profiles" / f"{name}.toml")


@dataclass(frozen=True)
class AzureProfile:
    name: str
    subscription_id: str
    location: str
    builder_size: str
    cvm_size: str
    builder_image_version: str
    ssh_public_key: str
    ssh_private_key: Path
    ssh_source_cidr: str
    secure_boot_key: Path | None
    secure_boot_certificate: Path | None


@dataclass(frozen=True)
class RegionProfile:
    name: str
    subscription_id: str
    builder_size: str
    cvm_size: str


def _read_toml(path: Path) -> dict:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ENOENT:
            raise ConfigError(f"profile is missing: {path}; run ./bin/init-demo") from error
        raise ConfigError(f"cannot open configuration: {path}: {error}") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size < 1
            or metadata.st_size > MAX_CONFIG_BYTES
            or metadata.st_mode & 0o077
            or metadata.st_uid != os.getuid()
        ):
            raise ConfigError(f"unsafe configuration file: {path}")
        _reject_extended_acl(descriptor, "configuration file")
        payload = os.read(descriptor, MAX_CONFIG_BYTES + 1)
    finally:
        os.close(descriptor)
    try:
        value = tomllib.loads(payload.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"invalid TOML configuration: {path}") from error
    if not isinstance(value, dict):
        raise ConfigError("configuration must be a TOML table")
    return value


def _string(value: object, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ConfigError(f"invalid {label}")
    return value


def _reject_extended_acl(descriptor: int, label: str) -> None:
    """Check the opened inode, not a pathname that may be replaced."""
    if sys.platform != "darwin":
        return
    try:
        system = ctypes.CDLL(None, use_errno=True)
        get_acl = system.acl_get_fd
        get_acl.argtypes = [ctypes.c_int]
        get_acl.restype = ctypes.c_void_p
        free_acl = system.acl_free
        free_acl.argtypes = [ctypes.c_void_p]
        free_acl.restype = ctypes.c_int
        ctypes.set_errno(0)
        acl = get_acl(descriptor)
        if acl:
            free_acl(acl)
            raise ConfigError(f"{label} has an extended ACL")
        if ctypes.get_errno() != errno.ENOENT:
            raise ConfigError(f"{label} ACL could not be checked")
    except (AttributeError, OSError) as error:
        raise ConfigError(f"{label} ACL could not be checked") from error


def _base_fields(data: dict, name: str, builder_size_override: str | None) -> tuple[str, str, str]:
    if data.get("name") != name or data.get("schema") != "hashbox.azure-profile/v4":
        raise ConfigError("Azure profile name or schema differs from the request")
    try:
        subscription = str(uuid.UUID(data["subscription_id"]))
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ConfigError("subscription_id must be an Azure subscription UUID; "
                          f"run 'hashbox setup --profile {name}'") from error
    try:
        build = data["build"]
        deployment = data["deployment"]
        selected_size = (builder_size_override if builder_size_override is not None
                         else os.environ.get("HASHBOX_DEMO_BUILDER_SIZE", build["vm_size"]))
        return (subscription, _string(selected_size, VM_SIZE, "builder size"),
                _string(deployment["vm_size"], VM_SIZE, "CVM size"))
    except (KeyError, TypeError, ValueError) as error:
        raise ConfigError(f"Azure profile sizes are incomplete or invalid: {error}") from error


def load_region_profile(name: str, root: Path, *,
                        builder_size_override: str | None = None) -> RegionProfile:
    """Only quota inputs are needed to list regions; SSH setup can follow."""
    data = _read_toml(profile_path(name, root))
    subscription, builder_size, cvm_size = _base_fields(data, name, builder_size_override)
    return RegionProfile(name, subscription, builder_size, cvm_size)


def load_azure_profile(name: str, root: Path | None = None, *,
                       builder_size_override: str | None = None) -> AzureProfile:
    project = repository_root(root or Path(__file__).resolve().parents[3])
    data = _read_toml(profile_path(name, project))
    subscription, builder_size, cvm_size = _base_fields(data, name, builder_size_override)
    try:
        location = _string(data["location"], REGION, "Azure region")
        build = data["build"]
        access = data["access"]
        image_version = build["source_image_version"]
        if image_version != "auto":
            image_version = _string(image_version, IMAGE_VERSION, "builder image version")
        key_path = Path(access["ssh_public_key"]).expanduser()
        key = from_file(key_path)
        secure_boot = data.get("secure_boot", {})
        if not isinstance(secure_boot, dict):
            raise ConfigError("secure_boot must be a table")
        signing_key = (Path(secure_boot["private_key"]).expanduser()
                       if "private_key" in secure_boot else None)
        signing_certificate = (Path(secure_boot["certificate"]).expanduser()
                               if "certificate" in secure_boot else None)
    except (KeyError, TypeError, ValueError, OSError) as error:
        raise ConfigError(f"Azure profile is incomplete or invalid: {error}") from error
    if signing_key is not None and signing_certificate is None:
        raise ConfigError("secure_boot.certificate is required with the private key")
    if key.key_type not in {"ssh-ed25519", "ssh-rsa"} or not str(key_path).endswith(".pub"):
        raise ConfigError("Azure profile requires an Ed25519 or RSA public-key file")
    private = Path(str(key_path)[:-4])
    try:
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(private, flags)
        try:
            metadata = os.fstat(descriptor)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077 or
                    metadata.st_uid != os.getuid()):
                raise ConfigError("SSH private key is not owner-only")
            _reject_extended_acl(descriptor, "SSH private key")
        finally:
            os.close(descriptor)
        generated = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", str(private)],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise ConfigError("SSH private key is unavailable or requires a prompt") from error
    if " ".join(generated.split()[:2]) != key.public_key:
        raise ConfigError("SSH private and public keys differ")
    cidr = os.environ.get("HASHBOX_DEMO_SSH_SOURCE_CIDR", access.get("ssh_source", ""))
    if not isinstance(cidr, str) or not cidr.endswith("/32"):
        raise ConfigError("access.ssh_source must be an explicit IPv4 /32; "
                          f"run 'hashbox setup --profile {name}'")
    try:
        network = ipaddress.ip_network(cidr, strict=True)
    except ValueError as error:
        raise ConfigError("access.ssh_source must be an explicit IPv4 /32; "
                          f"run 'hashbox setup --profile {name}'") from error
    if network.version != 4 or network.prefixlen != 32:
        raise ConfigError("access.ssh_source must be an explicit IPv4 /32; "
                          f"run 'hashbox setup --profile {name}'")
    return AzureProfile(
        name=name,
        subscription_id=subscription,
        location=location,
        builder_size=builder_size,
        cvm_size=cvm_size,
        builder_image_version=image_version,
        ssh_public_key=key.public_key,
        ssh_private_key=private,
        ssh_source_cidr=cidr,
        secure_boot_key=signing_key,
        secure_boot_certificate=signing_certificate,
    )
