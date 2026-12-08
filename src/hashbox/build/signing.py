"""Sign the small EFI entry on the operator's host, never on the Azure builder."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import tempfile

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
        try:
            if not path.is_absolute() or path.resolve(strict=True).is_relative_to(checkout):
                raise SigningError("Secure Boot files must be absolute paths outside the checkout")
            info = path.lstat()
        except OSError as error:
            raise SigningError("Secure Boot key or certificate is missing or inaccessible") from error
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
    details = _openssl("x509", "-in", str(certificate), "-text", "-noout").decode("utf-8")
    rsa = re.search(r"Public Key Algorithm: rsaEncryption\s+Public-Key: \((\d+) bit\)", details)
    if rsa is None or int(rsa.group(1)) < 3072:
        raise SigningError("Secure Boot certificate requires an RSA key of at least 3072 bits")
    _openssl("x509", "-in", str(certificate), "-checkend", "0", "-noout")
    der = _openssl("x509", "-in", str(certificate), "-outform", "DER")
    return hashlib.sha256(der).hexdigest(), der


def _asn1_items(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    """Read only the bounded DER wrappers needed to find Authenticode content."""
    items = []
    offset = start
    while offset < end:
        if offset + 2 > end:
            raise SigningError("truncated detached signature")
        tag = data[offset]
        length = data[offset + 1]
        cursor = offset + 2
        if length & 0x80:
            count = length & 0x7f
            if not 1 <= count <= 3 or cursor + count > end:
                raise SigningError("invalid detached signature length")
            length = int.from_bytes(data[cursor:cursor + count], "big")
            cursor += count
        finish = cursor + length
        if finish > end:
            raise SigningError("detached signature exceeds its DER wrapper")
        items.append((offset, tag, cursor, finish))
        offset = finish
    return items


def _indirect_content(signature: bytes, expected_tag: int) -> tuple[int, bytes]:
    if len(signature) > 64 * 1024:
        raise SigningError("detached signature exceeds its bound")
    outer = _asn1_items(signature, 0, len(signature))
    if len(outer) != 1 or outer[0][1] != 0x30:
        raise SigningError("invalid detached signature envelope")
    fields = _asn1_items(signature, outer[0][2], outer[0][3])
    if (len(fields) != 2 or fields[0][1] != 0x06 or fields[1][1] != 0xa0 or
            signature[fields[0][2]:fields[0][3]] != bytes.fromhex("2a864886f70d010702")):
        raise SigningError("not a signed PKCS7 envelope")
    wrapper = _asn1_items(signature, fields[1][2], fields[1][3])
    if len(wrapper) != 1 or wrapper[0][1] != 0x30:
        raise SigningError("invalid SignedData wrapper")
    signed_data = _asn1_items(signature, wrapper[0][2], wrapper[0][3])
    if len(signed_data) < 3 or signed_data[2][1] != 0x30:
        raise SigningError("missing indirect data")
    content_info = _asn1_items(signature, signed_data[2][2], signed_data[2][3])
    if (len(content_info) != 2 or content_info[0][1] != 0x06 or
            content_info[1][1] != 0xa0 or
            signature[content_info[0][2]:content_info[0][3]] !=
            bytes.fromhex("2b060104018237020104")):
        raise SigningError("unexpected Authenticode content type")
    inner = _asn1_items(signature, content_info[1][2], content_info[1][3])
    if len(inner) != 1 or inner[0][1] != expected_tag:
        raise SigningError("unexpected Authenticode data wrapper")
    offset, _, start, end = inner[0]
    if not 48 <= end - start <= 512:
        raise SigningError("indirect data length differs")
    return offset, signature[start:end]


def _docker_signer(image_id: str, work: Path, arguments: list[str], *,
                   ephemeral: Path | None = None) -> None:
    name = "hashbox-local-sign-" + secrets.token_hex(8)
    command = ["docker", "run", "--rm", "--name", name, "--network", "none",
               "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--user", f"{os.getuid()}:{os.getgid()}",
               "--mount", f"type=bind,src={work},dst=/work",]
    if ephemeral:
        command += ["--mount", f"type=bind,src={ephemeral},dst=/ephemeral,readonly"]
    command += [image_id, *arguments]
    try:
        subprocess.run(command, check=True, timeout=300, capture_output=True)
    except subprocess.CalledProcessError as error:
        raise SigningError(f"EFI preparation failed (exit {error.returncode})") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SigningError("EFI preparation timed out or could not start") from error
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=20)
            remaining = subprocess.run(
                ["docker", "ps", "--all", "--filter", f"name=^/{name}$",
                 "--format", "{{.ID}}"], capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SigningError("signer container cleanup is unverified; stop Docker before retrying") from error
        if remaining.returncode or remaining.stdout.strip():
            raise SigningError("signer container cleanup is unverified; stop Docker before retrying")


def sign(profile: AzureProfile, root: Path, unsigned: Path, output: Path) -> None:
    """The EFI parser sees only a throwaway key; the real key signs bounded IDC bytes."""
    key = profile.secure_boot_key
    _, certificate_der = certificate_identity(profile, root)
    if unsigned.parent != output.parent or unsigned.name != "unsigned.efi" or output.name != "signed.efi":
        raise SigningError("EFI signing files must use the owner-only run directory")
    work = output.parent
    directory = root / "toolchain/secure-boot"
    image_id_file = work / "signer-image-id"
    try:
        subprocess.run(["docker", "build", "--quiet", "--iidfile", str(image_id_file),
                        "-f", str(directory / "Dockerfile.signer"), str(directory)],
                       capture_output=True, check=True, timeout=600)
        image_id = image_id_file.read_text().strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            raise SigningError("local signer image identity is invalid")
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or b"").decode(errors="replace")[-600:]
        raise SigningError(f"Docker signer build failed ({error.returncode}): {detail}") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SigningError("Docker signer build timed out or could not start") from error
    finally:
        image_id_file.unlink(missing_ok=True)

    with tempfile.TemporaryDirectory(prefix="hashbox-throwaway-sign-") as temporary:
        ephemeral = Path(temporary)
        _openssl("req", "-new", "-x509", "-newkey", "rsa:3072", "-sha256", "-noenc",
                 "-keyout", str(ephemeral / "key.pem"), "-out", str(ephemeral / "cert.pem"),
                 "-days", "1", "-subj", "/CN=HashBox temporary digest extractor")
        _docker_signer(image_id, work,
                       ["sbsign", "--detached", "--key", "/ephemeral/key.pem",
                        "--cert", "/ephemeral/cert.pem", "--output", "/work/temporary.pk7",
                        "/work/unsigned.efi"], ephemeral=ephemeral)
    _, body = _indirect_content((work / "temporary.pk7").read_bytes(), 0x30)
    (work / "indirect.body").write_bytes(body)
    (work / "certificate.pem").write_text(ssl.DER_cert_to_PEM_cert(certificate_der), encoding="ascii")

    # OpenSSL sees only the small Authenticode content, never the builder's EFI.
    _openssl("cms", "-sign", "-binary", "-nodetach", "-md", "sha256",
             "-econtent_type", "1.3.6.1.4.1.311.2.1.4", "-in", str(work / "indirect.body"),
             "-outform", "DER", "-out", str(work / "signed.cms"),
             "-signer", str(work / "certificate.pem"), "-inkey", str(key))
    cms = bytearray((work / "signed.cms").read_bytes())
    offset, content = _indirect_content(cms, 0x04)
    if content != body:
        raise SigningError("signed Authenticode content differs from the EFI digest")
    cms[offset] = 0x30  # PKCS7 IDC is an ASN.1 SEQUENCE, not CMS's OCTET STRING.
    (work / "signature.pk7").write_bytes(cms)
    attached = work / "attached.efi"
    shutil.copyfile(unsigned, attached)
    _docker_signer(image_id, work, ["sbattach", "--attach", "/work/signature.pk7",
                                    "/work/attached.efi"])
    _docker_signer(image_id, work, ["sbverify", "--cert", "/work/certificate.pem",
                                    "/work/attached.efi"])
    if not attached.is_file() or attached.stat().st_size > 80 * 1024 * 1024:
        raise SigningError("local signer did not produce a bounded EFI entry")
    os.replace(attached, output)
