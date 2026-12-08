"""
Safe file upload streaming and ZIP archive extraction helpers.

Mitigates:
  - Unbounded memory exhaustion via streaming upload caps (HTTP 413)
  - Spoofed file extensions (magic-byte checks)
  - Zip-slip path traversal (`..`, absolute paths, drive letters, backslashes)
  - ZIP bombs (entry count, single file size, total decompressed bytes, compression ratio)
  - Symlink / special device extraction inside archives
"""
from __future__ import annotations

import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Tuple

from fastapi import HTTPException, UploadFile

from app.core.config import settings

_CHUNK_SIZE = 65536


async def stream_upload_to_tempfile(
    file: UploadFile,
    *,
    max_bytes: int,
    suffix: str = "",
) -> Tuple[Path, int]:
    """
    Stream an UploadFile to a secure temporary file in chunks, enforcing `max_bytes`.
    Raises HTTP 400 on empty uploads and HTTP 413 when `max_bytes` is exceeded.
    Caller is responsible for unlinking the returned temporary path.
    """
    total = 0
    fd, raw_path = tempfile.mkstemp(prefix="cybert_up_", suffix=suffix)
    tmp_path = Path(raw_path)
    try:
        with open(fd, "wb") as out:
            while True:
                chunk = await file.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
                    )
                out.write(chunk)
        if total == 0:
            raise HTTPException(status_code=400, detail="Uploaded file must not be empty.")
        return tmp_path, total
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


async def read_bounded_upload_bytes(
    file: UploadFile,
    *,
    max_bytes: int,
) -> bytes:
    """Stream smaller uploads into bounded memory buffer, raising 413 on overflow and 400 on empty."""
    chunks = bytearray()
    while True:
        chunk = await file.read(_CHUNK_SIZE)
        if not chunk:
            break
        if len(chunks) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size ({max_bytes} bytes).",
            )
        chunks.extend(chunk)
    if not chunks:
        raise HTTPException(status_code=400, detail="Uploaded file must not be empty.")
    return bytes(chunks)


def has_zip_magic(path: Path) -> bool:
    """Check whether file starts with standard PKZIP header signatures."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    return head in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def _validate_zip_member(info: zipfile.ZipInfo) -> Tuple[PurePosixPath, bool]:
    name = info.filename
    if not name or "\x00" in name or "\\" in name:
        raise HTTPException(status_code=400, detail="Unsafe or malformed path inside ZIP archive.")
    if len(name) > 512:
        raise HTTPException(status_code=400, detail="Archive entry path exceeds 512 characters.")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise HTTPException(status_code=400, detail="Absolute path inside ZIP archive is blocked.")

    mode = (info.external_attr >> 16) & 0o170000
    if stat.S_ISLNK(mode):
        raise HTTPException(status_code=400, detail="Symlinks inside ZIP archives are blocked.")
    if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        raise HTTPException(status_code=400, detail="Special file entries inside ZIP archives are blocked.")

    posix = PurePosixPath(name)
    for part in posix.parts:
        if part in ("", ".", ".."):
            if part == "..":
                raise HTTPException(status_code=400, detail="Unsafe path traversal inside ZIP archive.")
        if len(part) > 200:
            raise HTTPException(status_code=400, detail="Archive filename segment exceeds 200 characters.")

    return posix, info.is_dir()


def safe_extract_zip_file(zip_path: Path, dest: Path) -> int:
    """
    Validate magic bytes, ZIP bomb thresholds, symlinks, and paths before extracting.
    Returns total decompressed byte count.
    """
    if not has_zip_magic(zip_path):
        raise HTTPException(status_code=400, detail="Uploaded file is not a valid ZIP archive.")

    dest_resolved = dest.resolve()
    total_bytes = 0

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            members = zf.infolist()
            if len(members) > settings.MAX_ZIP_ENTRIES:
                raise HTTPException(
                    status_code=400,
                    detail=f"ZIP archive contains too many entries (max {settings.MAX_ZIP_ENTRIES}).",
                )

            # Pre-scan archive headers to defeat ZIP bombs before writing to disk
            declared_total = 0
            for member in members:
                _validate_zip_member(member)
                if member.file_size > settings.MAX_ZIP_FILE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Archive member exceeds per-file limit ({settings.MAX_ZIP_FILE_BYTES} bytes).",
                    )
                if member.compress_size > 0:
                    ratio = member.file_size / member.compress_size
                    if ratio > settings.MAX_ZIP_RATIO and member.file_size > 1024 * 1024:
                        raise HTTPException(
                            status_code=400,
                            detail="Suspicious compression ratio detected (potential ZIP bomb).",
                        )
                declared_total += member.file_size
                if declared_total > settings.MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Archive uncompressed size exceeds limit ({settings.MAX_ZIP_UNCOMPRESSED_BYTES} bytes).",
                    )

            for member in members:
                posix, is_dir = _validate_zip_member(member)
                out_path = (dest_resolved / Path(*posix.parts)).resolve()
                if not out_path.is_relative_to(dest_resolved):
                    raise HTTPException(status_code=400, detail="Unsafe path in zip archive (zip-slip blocked)")
                if is_dir:
                    out_path.mkdir(parents=True, exist_ok=True)
                    continue

                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, open(out_path, "wb") as dst:
                    entry_written = 0
                    while True:
                        chunk = src.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        entry_written += len(chunk)
                        total_bytes += len(chunk)
                        if entry_written > settings.MAX_ZIP_FILE_BYTES or total_bytes > settings.MAX_ZIP_UNCOMPRESSED_BYTES:
                            raise HTTPException(
                                status_code=413,
                                detail="Archive decompressed output exceeded safe limits.",
                            )
                        dst.write(chunk)
    except zipfile.BadZipFile as exc:
        shutil.rmtree(dest_resolved, ignore_errors=True)
        dest_resolved.mkdir(parents=True, exist_ok=True)
        raise HTTPException(status_code=400, detail="Invalid .zip file") from exc

    return total_bytes
