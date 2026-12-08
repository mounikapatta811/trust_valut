from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any

import gridfs
from fastapi import HTTPException, UploadFile, status
from pymongo.database import Database

from app.config import settings


def _use_gridfs(db: Database[dict[str, Any]] | None) -> bool:
    if db is None or settings.storage_backend.lower() != "gridfs":
        return False
    # mongomock databases do not support pymongo GridFS
    return type(db).__module__.startswith("pymongo")


def ensure_storage_root(storage_dir: Path | None = None) -> Path:
    root = (storage_dir or settings.storage_path).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


async def save_uploaded_blob(
    upload: UploadFile,
    *,
    db: Database[dict[str, Any]] | None = None,
    max_bytes: int | None = None,
    storage_dir: Path | None = None,
) -> tuple[str, int, str]:
    """Read upload with max_bytes enforcement and store in GridFS (prod) or isolated local blob path."""
    limit = max_bytes if max_bytes is not None else settings.max_upload_bytes
    storage_key = uuid.uuid4().hex
    hasher = hashlib.sha256()
    total_bytes = 0
    chunk_size = 65536
    chunks: list[bytes] = []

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
        chunks.append(chunk)

    if total_bytes == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file cannot be empty",
        )

    data = b"".join(chunks)
    if _use_gridfs(db):
        assert db is not None
        fs = gridfs.GridFS(db, collection="document_blobs")
        fs.put(data, filename=storage_key, storage_key=storage_key)
        return storage_key, total_bytes, hasher.hexdigest()

    root = ensure_storage_root(storage_dir)
    dest = (root / storage_key).resolve()
    if dest.parent != root:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid storage path")
    dest.write_bytes(data)
    return storage_key, total_bytes, hasher.hexdigest()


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
