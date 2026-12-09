"""Sign the small EFI entry on the operator's host, never on the Azure builder."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import ssl
import struct
import stat
import subprocess
import sys
import tarfile
import tempfile

from hashbox.build.source_archive import MAX_ARCHIVE_BYTES, MAX_FILE_BYTES
from hashbox.project.config import AzureProfile


class SigningError(ValueError):
    pass


def _openssl(*arguments: str, input: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(["openssl", *arguments], input=input, capture_output=True,
                                timeout=20, check=True)
    except subprocess.CalledProcessError as error:
        raise SigningError(f"local OpenSSL {arguments[0]} failed (exit {error.returncode})") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SigningError(f"local OpenSSL {arguments[0]} could not complete") from error
    return result.stdout


def _reject_key_acl(key: Path) -> None:
    """macOS ACL grants can bypass owner-only mode bits."""
    if sys.platform != "darwin":
        return
    try:
        result = subprocess.run(["/bin/ls", "-led", str(key)], capture_output=True,
                                text=True, timeout=10, check=True)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SigningError("Secure Boot private key ACL could not be checked") from error
    lines = result.stdout.splitlines()
    if not lines or not lines[0].split() or lines[0].split()[0].endswith("+") or any(
            re.match(r"\s*\d+:\s", line) for line in lines[1:]):
        raise SigningError("Secure Boot private key has an extended ACL")


def certificate_identity(profile: AzureProfile, root: Path, *,
                         require_private_key: bool = True) -> tuple[str, bytes]:
    """Validate identity; require current validity and the key only before signing."""
    key, certificate = profile.secure_boot_key, profile.secure_boot_certificate
    if certificate is None or (require_private_key and key is None):
        raise SigningError("set secure_boot.private_key and secure_boot.certificate in the profile")
    checkout = root.resolve(strict=True)
    for path in ((key, certificate) if require_private_key else (certificate,)):
        try:
            if not path.is_absolute() or path.resolve(strict=True).is_relative_to(checkout):
                raise SigningError("Secure Boot files must be absolute paths outside the checkout")
            info = path.lstat()
        except OSError as error:
            raise SigningError("Secure Boot key or certificate is missing or inaccessible") from error
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise SigningError("Secure Boot file is missing, linked, or owned by another user")
    if require_private_key:
        if key.stat().st_mode & 0o077:
            raise SigningError("Secure Boot private key must be readable only by its owner")
        _reject_key_acl(key)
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
    if require_private_key:
        start = _openssl("x509", "-in", str(certificate), "-startdate", "-noout").decode("ascii").strip()
        try:
            not_before = datetime.strptime(start, "notBefore=%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
        except ValueError as error:
            raise SigningError("Secure Boot certificate start date is invalid") from error
        if not_before > datetime.now(timezone.utc):
            raise SigningError("Secure Boot certificate is not yet valid")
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



def _image_digest(unsigned: bytes) -> tuple[int, bytes]:
    """Check the unsigned PE layout and hash exactly its contiguous image bytes."""
    if not 512 <= len(unsigned) <= 64 * 1024 * 1024 or unsigned[:2] != b"MZ":
        raise SigningError("unsigned EFI is not a bounded PE image")
    pe = struct.unpack_from("<I", unsigned, 60)[0]
    if pe < 64 or pe + 24 + 152 > len(unsigned) or unsigned[pe:pe + 4] != b"PE\0\0":
        raise SigningError("invalid EFI PE header")
    optional = pe + 24
    count = struct.unpack_from("<H", unsigned, pe + 6)[0]
    optional_size = struct.unpack_from("<H", unsigned, pe + 20)[0]
    if (struct.unpack_from("<H", unsigned, pe + 4)[0] != 0x8664 or
            struct.unpack_from("<H", unsigned, optional)[0] != 0x20b or
            optional_size < 152 or not 1 <= count <= 128 or
            struct.unpack_from("<II", unsigned, optional + 144) != (0, 0)):
        raise SigningError("unsigned EFI is not an unsigned AMD64 PE32+ image")
    header_end = struct.unpack_from("<I", unsigned, optional + 60)[0]
    section_start = optional + optional_size
    if section_start + 40 * count > header_end or header_end > len(unsigned):
        raise SigningError("EFI section table exceeds its headers")
    ranges = []
    for index in range(count):
        section = section_start + 40 * index
        size, offset = struct.unpack_from("<II", unsigned, section + 16)
        if size:
            ranges.append((offset, size))
    cursor = header_end
    for offset, size in sorted(ranges):
        if offset != cursor or offset + size > len(unsigned):
            raise SigningError("EFI sections are not contiguous")
        cursor += size
    if cursor != len(unsigned):
        raise SigningError("EFI contains unhashed overlay or gaps")
    digest = hashlib.sha256(unsigned[:optional + 64] +
                            unsigned[optional + 68:optional + 144] +
                            unsigned[optional + 152:]).digest()
    return optional, digest


def _content_digest(body: bytes) -> bytes:
    # _indirect_content returns the SEQUENCE value, without its outer tag.
    parts = _asn1_items(body, 0, len(body))
    if len(parts) != 2 or parts[0][1] != 0x30 or parts[1][1] != 0x30:
        raise SigningError("missing Authenticode digest")
    digest_info = _asn1_items(body, parts[1][2], parts[1][3])
    if len(digest_info) != 2 or digest_info[0][1] != 0x30 or digest_info[1][1] != 0x04:
        raise SigningError("invalid Authenticode digest info")
    algorithm = _asn1_items(body, digest_info[0][2], digest_info[0][3])
    if not algorithm or algorithm[0][1] != 0x06 or body[algorithm[0][2]:algorithm[0][3]] != bytes.fromhex("608648016503040201"):
        raise SigningError("Authenticode requires SHA-256")
    digest = body[digest_info[1][2]:digest_info[1][3]]
    if len(digest) != 32:
        raise SigningError("invalid Authenticode SHA-256 length")
    return digest


def _verify_attached(unsigned: bytes, signed: bytes, signature: bytes, optional: int) -> None:
    """Verify parser output against the original bytes without asking Docker."""
    aligned = (len(unsigned) + 7) & ~7
    if len(signed) < optional + 152:
        raise SigningError("signed EFI header is truncated")
    cert_offset, cert_size = struct.unpack_from("<II", signed, optional + 144)
    expected_size = (8 + len(signature) + 7) & ~7
    if cert_offset != aligned or cert_size != expected_size or len(signed) != aligned + cert_size:
        raise SigningError("signed EFI certificate placement differs")
    expected = bytearray(unsigned + b"\0" * (aligned - len(unsigned)))
    observed = bytearray(signed[:aligned])
    for value in (expected, observed):
        value[optional + 64:optional + 68] = b"\0" * 4
        value[optional + 144:optional + 152] = b"\0" * 8
    if expected != observed:
        raise SigningError("signed EFI differs from the original downloaded payload")
    length, revision, kind = struct.unpack_from("<IHH", signed, aligned)
    if (length != 8 + len(signature) or revision != 0x200 or kind != 0x2 or
            signed[aligned + 8:aligned + length] != signature or
            any(signed[aligned + length:])):
        raise SigningError("attached certificate differs from locally signed content")


def _docker_signer(image_id: str, work: Path, arguments: list[str], *,
                   ephemeral: Path | None = None, input_efi: Path | None = None) -> None:
    for source in (work, ephemeral, input_efi):
        if source is not None and any(character in str(source) for character in ',\r\n"\\'):
            raise SigningError("Docker bind source path contains mount delimiters")
    name = "hashbox-local-sign-" + secrets.token_hex(8)
    command = ["docker", "run", "--rm", "--name", name, "--network", "none",
               "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--user", f"{os.getuid()}:{os.getgid()}",
               "--mount", f"type=bind,src={work},dst=/work",]
    if ephemeral:
        command += ["--mount", f"type=bind,src={ephemeral},dst=/ephemeral,readonly"]
    if input_efi:
        command += ["--mount", f"type=bind,src={input_efi},dst=/input.efi,readonly"]
    command += [image_id, *arguments]
    try:
        subprocess.run(command, check=True, timeout=300, capture_output=True)
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or b"").decode(errors="replace").strip().splitlines()[-1:]
        reason = detail[0][-400:] if detail else "no diagnostic"
        raise SigningError(f"EFI preparation failed (exit {error.returncode}): {reason}") from error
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


def _prepare_signer_source(archive_path: Path, expected_sha256: str,
                           destination: Path) -> None:
    """Populate an isolated Docker context from the verified saved archive."""
    try:
        payload = archive_path.read_bytes()
        if len(payload) > MAX_ARCHIVE_BYTES or hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise SigningError("saved source archive differs before local signing")
        prefix = "toolchain/secure-boot/"
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            members = [member for member in archive.getmembers()
                       if member.name.startswith(prefix)]
            names = [member.name for member in members]
            if "toolchain/secure-boot/Dockerfile.signer" not in names or len(names) != len(set(names)):
                raise SigningError("saved archive has missing or repeated signer files")
            for member in members:
                raw = member.name[len(prefix):]
                relative = PurePosixPath(raw)
                if (not member.isfile() or not raw or relative.is_absolute() or
                        relative.as_posix() != raw or ".." in relative.parts or
                        member.size < 0 or member.size > MAX_FILE_BYTES):
                    raise SigningError("saved archive has an unsafe signer path")
                source = archive.extractfile(member)
                if source is None:
                    raise SigningError("saved signer source is missing")
                content = source.read(member.size + 1)
                if len(content) != member.size:
                    raise SigningError("saved signer source length differs")
                target = destination.joinpath(*relative.parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.write_bytes(content)
                target.chmod(0o755 if member.mode & 0o111 else 0o644)
    except (OSError, tarfile.TarError) as error:
        raise SigningError("saved signer source could not be verified") from error


def _discard_signer_image(tag: str) -> None:
    try:
        result = subprocess.run(["docker", "image", "rm", tag], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SigningError("local signer image cleanup could not complete") from error
    if result.returncode:
        raise SigningError("local signer image cleanup is unverified")


def sign(profile: AzureProfile, root: Path, unsigned: Path, output: Path, *,
         source_archive: Path, source_sha256: str) -> None:
    """The EFI parser sees only a throwaway key; the real key signs bounded IDC bytes."""
    key = profile.secure_boot_key
    _, certificate_der = certificate_identity(profile, root)
    if unsigned.parent != output.parent or unsigned.name != "unsigned.efi" or output.name != "signed.efi":
        raise SigningError("EFI signing files must use the owner-only run directory")
    original = unsigned.read_bytes()
    optional, expected_digest = _image_digest(original)
    image_id_file = output.parent / "signer-image-id"
    image_tag = "hashbox-local-sign:" + secrets.token_hex(8)
    built = False
    try:
        with tempfile.TemporaryDirectory(prefix="hashbox-signer-source-", dir=output.parent) as context:
            directory = Path(context)
            _prepare_signer_source(source_archive, source_sha256, directory)
            subprocess.run(["docker", "build", "--quiet", "--tag", image_tag,
                            "--iidfile", str(image_id_file),
                            "-f", str(directory / "Dockerfile.signer"), str(directory)],
                           capture_output=True, check=True, timeout=600)
            built = True
        image_id = image_id_file.read_text().strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
            _discard_signer_image(image_tag)
            raise SigningError("local signer image identity is invalid")
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or b"").decode(errors="replace")[-600:]
        raise SigningError(f"Docker signer build failed ({error.returncode}): {detail}") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        if built:
            _discard_signer_image(image_tag)
        raise SigningError("Docker signer build timed out or could not start") from error
    finally:
        image_id_file.unlink(missing_ok=True)
    try:
        _sign_with_image(key, certificate_der, unsigned, output, original,
                         optional, expected_digest, image_id)
    finally:
        _discard_signer_image(image_tag)


def _sign_with_image(key: Path, certificate_der: bytes, unsigned: Path, output: Path,
                     original: bytes, optional: int, expected_digest: bytes,
                     image_id: str) -> None:

    # Discard the parser's writable directory before using the operator key.
    # This also prevents a parser-created symlink from becoming an OpenSSL path.
    with tempfile.TemporaryDirectory(prefix="hashbox-parse-", dir=output.parent) as parser:
        with tempfile.TemporaryDirectory(prefix="hashbox-throwaway-sign-") as throwaway:
            ephemeral = Path(throwaway)
            _openssl("req", "-new", "-x509", "-newkey", "rsa:3072", "-sha256", "-noenc",
                     "-keyout", str(ephemeral / "key.pem"), "-out", str(ephemeral / "cert.pem"),
                     "-days", "1", "-subj", "/CN=HashBox temporary digest extractor")
            _docker_signer(image_id, Path(parser),
                           ["sbsign", "--detached", "--key", "/ephemeral/key.pem",
                            "--cert", "/ephemeral/cert.pem", "--output", "/work/temporary.pk7",
                            "/input.efi"], ephemeral=ephemeral, input_efi=unsigned)
        detached = Path(parser, "temporary.pk7")
        if not stat.S_ISREG(detached.lstat().st_mode) or detached.stat().st_size > 64 * 1024:
            raise SigningError("parser did not produce a bounded regular signature")
        _, body = _indirect_content(detached.read_bytes(), 0x30)
    if _content_digest(body) != expected_digest:
        raise SigningError("parser Authenticode digest differs from the original EFI")
    with tempfile.TemporaryDirectory(prefix="hashbox-sign-work-", dir=output.parent) as temporary:
        work = Path(temporary)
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
        # CMS signs the eContent value octets. Authenticode uses the same
        # octets with a SEQUENCE tag; the tag itself is outside the digest.
        # sbverify below checks the resulting PKCS7 against the real EFI.
        cms[offset] = 0x30
        (work / "signature.pk7").write_bytes(cms)
        attached = work / "attached.efi"
        shutil.copyfile(unsigned, attached)
        _docker_signer(image_id, work, ["sbattach", "--attach", "/work/signature.pk7",
                                        "/work/attached.efi"])
        _docker_signer(image_id, work, ["sbverify", "--cert", "/work/certificate.pem",
                                        "/work/attached.efi"])
        attached_info = attached.lstat()
        if not stat.S_ISREG(attached_info.st_mode) or attached_info.st_nlink != 1 or attached_info.st_size > 80 * 1024 * 1024:
            raise SigningError("signer did not produce a bounded regular EFI")
        candidate = attached.read_bytes()
        _verify_attached(original, candidate, cms, optional)
        if hashlib.sha256(unsigned.read_bytes()).digest() != hashlib.sha256(original).digest():
            raise SigningError("unsigned EFI changed during local signing")
        os.replace(attached, output)
