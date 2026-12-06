from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from fastapi import HTTPException, UploadFile, status

from app.config import settings


def ensure_storage_root(storage_dir: Path | None = None) -> Path:
    root = (storage_dir or settings.storage_path).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


async def save_uploaded_blob(
    upload: UploadFile,
    *,
    max_bytes: int | None = None,
    storage_dir: Path | None = None,
) -> tuple[str, int, str]:
    """Stream upload to an isolated UUID blob path outside web root, enforcing max_bytes."""
    limit = max_bytes if max_bytes is not None else settings.max_upload_bytes
    root = ensure_storage_root(storage_dir)
    storage_key = uuid.uuid4().hex
    dest = (root / storage_key).resolve()
    if dest.parent != root:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid storage path")

    hasher = hashlib.sha256()
    total_bytes = 0
    chunk_size = 65536

    try:
        with dest.open("wb") as out:
            while True:
                chunk = await upload.read(chunk_size)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > limit:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"File exceeds maximum allowed size of {limit} bytes",
                    )
                hasher.update(chunk)
                out.write(chunk)
        if total_bytes == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file cannot be empty",
            )
    except Exception:
        if dest.exists():
            dest.unlink(missing_ok=True)
        raise

    return storage_key, total_bytes, hasher.hexdigest()


def resolve_blob_path(storage_key: str, storage_dir: Path | None = None) -> Path:
    if not storage_key or not storage_key.isalnum():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")
    root = ensure_storage_root(storage_dir)
    target = (root / storage_key).resolve()
    if target.parent != root or not target.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")
    return target


def delete_blob(storage_key: str, storage_dir: Path | None = None) -> None:
    if not storage_key or not storage_key.isalnum():
        return
    root = ensure_storage_root(storage_dir)
    target = (root / storage_key).resolve()
    if target.parent == root and target.is_file():
        target.unlink(missing_ok=True)
