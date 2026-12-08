"""Sign the small EFI entry on the operator's host, never on the Azure builder."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from hashbox.project.config import AzureProfile


class SigningError(ValueError):
    pass


def _openssl(*arguments: str, input: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(["openssl", *arguments], input=input, capture_output=True,
                                timeout=20, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise SigningError("local Secure Boot key or certificate is invalid") from error
    return result.stdout


def certificate_identity(profile: AzureProfile, root: Path) -> tuple[str, bytes]:
    key, certificate = profile.secure_boot_key, profile.secure_boot_certificate
    if key is None or certificate is None:
        raise SigningError("set secure_boot.private_key and secure_boot.certificate in the profile")
    checkout = root.resolve(strict=True)
    for path in (key, certificate):
        if not path.is_absolute() or path.resolve(strict=True).is_relative_to(checkout):
            raise SigningError("Secure Boot files must be absolute paths outside the checkout")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise SigningError("Secure Boot file is missing, linked, or owned by another user")
    if key.stat().st_mode & 0o077:
        raise SigningError("Secure Boot private key must be readable only by its owner")
    private_public = _openssl("pkey", "-in", str(key), "-passin", "pass:",
                              "-pubout", "-outform", "DER")
    certificate_public = _openssl("x509", "-in", str(certificate), "-pubkey", "-noout")
    public = _openssl("pkey", "-pubin", "-outform", "DER", input=certificate_public)
    if private_public != public:
        raise SigningError("Secure Boot private key and certificate do not match")
    _openssl("x509", "-in", str(certificate), "-checkend", "0", "-noout")
    der = _openssl("x509", "-in", str(certificate), "-outform", "DER")
    return hashlib.sha256(der).hexdigest(), der


def sign(profile: AzureProfile, root: Path, unsigned: Path, output: Path) -> None:
    """The Docker fallback builds a pinned local signer before it sees the key."""
    key, certificate = profile.secure_boot_key, profile.secure_boot_certificate
    certificate_identity(profile, root)
    if shutil.which("sbsign"):
        command = ["sbsign", "--key", str(key), "--cert", str(certificate),
                   "--output", str(output), str(unsigned)]
    else:
        if not shutil.which("docker"):
            raise SigningError("install sbsign or Docker for local EFI signing")
        directory = root / "toolchain/secure-boot"
        dockerfile = directory / "Dockerfile.signer"
        image_id_file = output.parent / "signer-image-id"
        try:
            subprocess.run(["docker", "build", "--quiet", "--iidfile", str(image_id_file),
                            "-f", str(dockerfile), str(directory)],
                           capture_output=True, check=True, timeout=600)
            image_id = image_id_file.read_text().strip()
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
                raise SigningError("local signer image identity is invalid")
        except (OSError, subprocess.SubprocessError) as error:
            raise SigningError("local Docker signer preparation failed") from error
        finally:
            image_id_file.unlink(missing_ok=True)
        command = ["docker", "run", "--rm", "--network", "none", "--read-only",
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--user", f"{os.getuid()}:{os.getgid()}",
                   "--mount", f"type=bind,src={key},dst=/key,readonly",
                   "--mount", f"type=bind,src={certificate},dst=/cert,readonly",
                   "--mount", f"type=bind,src={unsigned},dst=/unsigned,readonly",
                   "--mount", f"type=bind,src={output.parent},dst=/output",
                   image_id, "sbsign", "--key", "/key", "--cert", "/cert",
                   "--output", "/output/signed.efi", "/unsigned"]
    try:
        subprocess.run(command, check=True, timeout=300, capture_output=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise SigningError("local EFI signing failed") from error
    if not output.is_file() or output.stat().st_size > 80 * 1024 * 1024:
        raise SigningError("local signer did not produce a bounded EFI entry")
