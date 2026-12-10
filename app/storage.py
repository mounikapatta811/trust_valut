from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any

import gridfs
from fastapi import HTTPException, UploadFile, status
from pymongo.database import Database

from app.config import settings
from app.file_security import (
    scan_for_malware,
    validate_extension_and_mime,
    verify_file_signature,
)


def _use_gridfs(db: Database[dict[str, Any]] | None) -> bool:
    if db is None or settings.storage_backend.lower() != "gridfs":
        return False
    return type(db).__module__.startswith("pymongo")


def ensure_storage_root(storage_dir: Path | None = None) -> Path:
    root = (storage_dir or settings.storage_path).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


async def save_uploaded_blob(
    upload: UploadFile,
    *,
    safe_filename: str,
    declared_content_type: str,
    db: Database[dict[str, Any]] | None = None,
    max_bytes: int | None = None,
    storage_dir: Path | None = None,
) -> tuple[str, int, str, str]:
    """
    Stream-validate and persist upload to GridFS (or isolated local blob path).
    Returns (storage_key, size_bytes, sha256_digest, ext).
    """
    ext = validate_extension_and_mime(safe_filename, declared_content_type)
    limit = max_bytes if max_bytes is not None else settings.max_upload_bytes
    storage_key = uuid.uuid4().hex
    hasher = hashlib.sha256()
    total_bytes = 0
    chunk_size = 65536
    header_checked = False
    header_buf = bytearray()

    use_grid = _use_gridfs(db)
    grid_file = None
    dest: Path | None = None
    disk_fh = None

    try:
        if use_grid:
            assert db is not None
            fs = gridfs.GridFS(db, collection="document_blobs")
            grid_file = fs.new_file(filename=storage_key, storage_key=storage_key)
        else:
            root = ensure_storage_root(storage_dir)
            dest = (root / storage_key).resolve()
            if dest.parent != root:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid storage path")
            disk_fh = dest.open("wb")

        # Keep bounded scan buffer up to limit (<= 25MB default) for signature/malware checks
        scan_buf = bytearray()

        while True:
            chunk = await upload.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > limit:
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds maximum allowed size of {limit} bytes",
                )
            hasher.update(chunk)

            if len(header_buf) < 64:
                needed = 64 - len(header_buf)
                header_buf.extend(chunk[:needed])
            if not header_checked and len(header_buf) >= 12:
                verify_file_signature(ext, bytes(header_buf))
                header_checked = True

            scan_buf.extend(chunk)
            if use_grid:
                assert grid_file is not None
                grid_file.write(chunk)
            else:
                assert disk_fh is not None
                disk_fh.write(chunk)

        if total_bytes == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file cannot be empty",
            )

        sha256_digest = hasher.hexdigest()
        full_data = bytes(scan_buf)
        verify_file_signature(ext, bytes(header_buf), full_bytes=full_data)
        scan_for_malware(full_data, sha256_digest=sha256_digest, filename=safe_filename)

        if use_grid:
            assert grid_file is not None
            grid_file.close()
        else:
            assert disk_fh is not None
            disk_fh.close()
            disk_fh = None

        return storage_key, total_bytes, sha256_digest, ext

    except Exception:
        if disk_fh is not None:
            disk_fh.close()
        if dest is not None and dest.exists():
            dest.unlink(missing_ok=True)
        if grid_file is not None:
            try:
                grid_file.abort()
            except Exception:
                pass
            if db is not None:
                delete_blob(storage_key, db=db)
        raise


def read_blob_bytes(
    storage_key: str,
    *,
    db: Database[dict[str, Any]] | None = None,
    storage_dir: Path | None = None,
) -> bytes:
    if not storage_key or not storage_key.isalnum():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")

    if _use_gridfs(db):
        assert db is not None
        fs = gridfs.GridFS(db, collection="document_blobs")
        grid_out = fs.find_one({"storage_key": storage_key})
        if grid_out is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")
        return grid_out.read()

    root = ensure_storage_root(storage_dir)
    target = (root / storage_key).resolve()
    if target.parent != root or not target.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")
    return target.read_bytes()


def delete_blob(
    storage_key: str,
    *,
    db: Database[dict[str, Any]] | None = None,
    storage_dir: Path | None = None,
) -> None:
    if not storage_key or not storage_key.isalnum():
        return

    if _use_gridfs(db):
        assert db is not None
        fs = gridfs.GridFS(db, collection="document_blobs")
        for grid_out in fs.find({"storage_key": storage_key}):
            fs.delete(grid_out._id)
        return

    root = ensure_storage_root(storage_dir)
    target = (root / storage_key).resolve()
    if target.parent == root and target.is_file():
        target.unlink(missing_ok=True)
