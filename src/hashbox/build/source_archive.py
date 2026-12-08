"""Create a bounded, history-free source archive for the builder."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import re
from pathlib import Path
import stat
import subprocess
import tarfile

EXCLUDED = {
    ".git", ".local", ".azure", ".venv", ".terraform", ".DS_Store",
    ".pytest_cache", "dist", "logs", "tmp", "tests", "__pycache__",
}
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_FILES = 256


class SourceError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def collect(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if relative.parts[0] == "build":
            continue
        if any(
            part in EXCLUDED or part.startswith(".env") or part.endswith((".egg-info", ".dist-info"))
            for part in relative.parts
        ):
            continue
        metadata = path.lstat()
        if stat.S_ISDIR(metadata.st_mode):
            continue
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise SourceError(f"source contains a non-regular or linked path: {relative}")
        if metadata.st_size > MAX_FILE_BYTES:
            raise SourceError(f"source file exceeds the size limit: {relative}")
        files.append(relative)
    files.sort(key=lambda item: item.as_posix())
    if not files or len(files) > MAX_FILES:
        raise SourceError("source file count is outside bounds")
    if not (root / "hashbox.toml").is_file() or not (root / "backends/guix/images/azure-gen2.scm").is_file():
        raise SourceError("source is missing the project selector or Azure image")
    return files


def _private_key_encodings(private_key: Path, key_bytes: bytes) -> list[bytes]:
    """Recognize the original PEM and common DER re-encodings in source text."""
    values: list[bytes] = []

    def add_encodings(data: bytes) -> None:
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encode(data)
            values.extend((encoded, encoded.rstrip(b"=")))
        hexadecimal = data.hex().encode("ascii")
        values.extend((hexadecimal, hexadecimal.upper()))

    add_encodings(key_bytes)
    for block in re.finditer(
            rb"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\s*(.*?)\s*-----END \1-----",
            key_bytes, flags=re.S):
        add_encodings(base64.b64decode(re.sub(rb"\s+", b"", block.group(2)), validate=True))
    for command in (
            ["openssl", "pkey", "-in", str(private_key), "-passin", "pass:", "-outform", "DER"],
            ["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(private_key),
             "-passin", "pass:", "-outform", "DER"],
            ["openssl", "rsa", "-traditional", "-in", str(private_key), "-passin", "pass:",
             "-outform", "DER"]):
        try:
            result = subprocess.run(command, capture_output=True, timeout=20, check=True)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise SourceError("Secure Boot private key could not be checked for alternate encodings") from error
        der = result.stdout
        if not der:
            raise SourceError("Secure Boot private key DER encoding is empty")
        add_encodings(der)
    return values


def create(root: Path, output: Path, *, private_key: Path | None = None) -> tuple[str, int]:
    """Write a no-replace .tar.gz and return its digest and source file count."""
    if output.exists() or output.is_symlink():
        raise SourceError(f"source archive already exists: {output}")
    files = collect(root)
    key_info = private_key.stat() if private_key else None
    key_bytes = private_key.read_bytes() if private_key else None
    if key_bytes is not None and not key_bytes:
        raise SourceError("Secure Boot private key is empty")
    encoded_keys = _private_key_encodings(private_key, key_bytes) if key_bytes else []
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with output.open("xb") as target:
            with gzip.GzipFile(fileobj=target, mode="wb", filename="", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as archive:
                    for relative in files:
                        path = root / relative
                        content = path.read_bytes()
                        metadata = path.lstat()
                        if len(content) != metadata.st_size or not stat.S_ISREG(metadata.st_mode):
                            raise SourceError(f"source changed while archived: {relative}")
                        if key_info and ((metadata.st_dev, metadata.st_ino) ==
                                         (key_info.st_dev, key_info.st_ino) or key_bytes in content):
                            raise SourceError(f"source contains the Secure Boot private key: {relative}")
                        # The builder needs source text, not packaged binary or credentials.
                        # This also excludes a DER key or a re-encoded PEM key.
                        try:
                            content.decode("utf-8")
                        except UnicodeDecodeError as error:
                            raise SourceError(f"non-text source file: {relative}") from error
                        compact = re.sub(rb"\s+", b"", content)
                        if (b"\0" in content or
                                re.search(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", content) or
                                (b"PuTTY-" + b"User-Key-File-") in content or
                                any(len(value) >= 256 and value in compact for value in encoded_keys)):
                            raise SourceError(f"source contains binary data or private-key material: {relative}")
                        entry = tarfile.TarInfo(relative.as_posix())
                        entry.size = len(content)
                        entry.mode = 0o755 if metadata.st_mode & 0o111 else 0o644
                        entry.uid = entry.gid = 0
                        entry.uname = entry.gname = ""
                        entry.mtime = 0
                        archive.addfile(entry, io.BytesIO(content))
        if output.stat().st_size > MAX_ARCHIVE_BYTES:
            raise SourceError("source archive exceeds the size limit")
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return sha256_file(output), len(files)
