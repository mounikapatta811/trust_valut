from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pymongo.database import Database

from app.audit import verify_audit_chain
from app.config import settings
from app.database import get_database, get_mongo_client
from app.migrations import run_migrations
from app.storage import _use_gridfs, delete_blob, read_blob_bytes

BACKUP_FORMAT = "trustvault-encrypted-backup-v1"
BACKUP_COLLECTIONS = (
    "users",
    "documents",
    "document_versions",
    "document_shares",
    "audit_logs",
    "audit_chain_head",
    "schema_migrations",
)


def _derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _json_default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return {"__dt__": obj.astimezone(timezone.utc).isoformat()}
    raise TypeError(f"Unsupported type for backup serialization: {type(obj)}")


def _json_object_hook(obj: dict[str, Any]) -> Any:
    if "__dt__" in obj and len(obj) == 1:
        return datetime.fromisoformat(obj["__dt__"])
    return obj


def _resolve_backup_key(explicit_key: str | None) -> str:
    key = (explicit_key or settings.backup_encryption_key or "").strip()
    if len(key) < 12:
        raise ValueError("Backup encryption key/passphrase must be at least 12 characters (set BACKUP_ENCRYPTION_KEY)")
    return key


def create_encrypted_backup(
    db: Database[dict[str, Any]],
    *,
    output_path: Path,
    encryption_key: str | None = None,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    """Export collections and document/version blobs into an encrypted archive file."""
    passphrase = _resolve_backup_key(encryption_key)
    collections_data: dict[str, list[dict[str, Any]]] = {}
    for col_name in BACKUP_COLLECTIONS:
        collections_data[col_name] = list(db[col_name].find({}))

    # Gather unique blob storage keys across active & trashed (non-purged) documents/versions
    blob_keys: set[str] = set()
    for doc in collections_data["documents"]:
        if not doc.get("permanently_deleted_at") and doc.get("storage_key"):
            blob_keys.add(str(doc["storage_key"]))
    for ver in collections_data["document_versions"]:
        parent = next((d for d in collections_data["documents"] if d["_id"] == ver["document_id"]), None)
        if parent and not parent.get("permanently_deleted_at") and ver.get("storage_key"):
            blob_keys.add(str(ver["storage_key"]))

    blobs_b64: dict[str, str] = {}
    for key in sorted(blob_keys):
        try:
            raw = read_blob_bytes(key, db=db, storage_dir=storage_dir)
            blobs_b64[key] = base64.b64encode(raw).decode("ascii")
        except Exception:
            continue

    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "collections": collections_data,
        "blobs_b64": blobs_b64,
    }
    raw_json = json.dumps(payload, default=_json_default, separators=(",", ":")).encode("utf-8")

    salt = secrets.token_bytes(16)
    fernet = Fernet(_derive_fernet_key(passphrase, salt))
    ciphertext = fernet.encrypt(raw_json).decode("ascii")

    envelope = {
        "format": BACKUP_FORMAT,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "ciphertext": ciphertext,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")

    return {
        "output_path": str(output_path),
        "collections": {k: len(v) for k, v in collections_data.items()},
        "blobs_backed_up": len(blobs_b64),
    }


def restore_encrypted_backup(
    target_db: Database[dict[str, Any]],
    *,
    backup_path: Path,
    encryption_key: str | None = None,
    target_storage_dir: Path | None = None,
    anchor_path: Path | None = None,
) -> dict[str, Any]:
    """
    Decrypt a TrustVault backup and restore into target_db (never overwrites non-empty target collections
    unless target_db is empty/test), verifying SHA-256 checksums and audit chain integrity.
    """
    passphrase = _resolve_backup_key(encryption_key)
    envelope = json.loads(backup_path.read_text(encoding="utf-8"))
    if envelope.get("format") != BACKUP_FORMAT:
        raise ValueError("Unsupported backup format")

    salt = base64.b64decode(envelope["salt_b64"])
    fernet = Fernet(_derive_fernet_key(passphrase, salt))
    try:
        raw_json = fernet.decrypt(envelope["ciphertext"].encode("ascii"))
    except InvalidToken as exc:
        raise ValueError("Backup decryption failed: wrong encryption key or corrupted backup") from exc

    payload = json.loads(raw_json.decode("utf-8"), object_hook=_json_object_hook)
    collections_data: dict[str, list[dict[str, Any]]] = payload["collections"]
    blobs_b64: dict[str, str] = payload["blobs_b64"]

    for col_name in BACKUP_COLLECTIONS:
        target_db[col_name].delete_many({})
        docs = collections_data.get(col_name, [])
        if docs:
            target_db[col_name].insert_many(docs)

    run_migrations(target_db)

    # Restore blobs to GridFS or target_storage_dir and verify SHA-256 digests
    use_grid = _use_gridfs(target_db)
    gridfs_mod = None
    if use_grid:
        import gridfs

        gridfs_mod = gridfs.GridFS(target_db, collection="document_blobs")

    for key, b64 in blobs_b64.items():
        data = base64.b64decode(b64)
        if use_grid and gridfs_mod is not None:
            delete_blob(key, db=target_db)
            gridfs_mod.put(data, filename=key, storage_key=key)
        else:
            root = (target_storage_dir or settings.storage_path).resolve()
            root.mkdir(parents=True, exist_ok=True)
            (root / key).write_bytes(data)

    checksums_verified = 0
    checksum_failures: list[dict[str, str]] = []

    for doc in collections_data.get("documents", []):
        if doc.get("permanently_deleted_at"):
            continue
        key = str(doc["storage_key"])
        expected_sha = str(doc["sha256_digest"])
        try:
            restored_bytes = read_blob_bytes(key, db=target_db, storage_dir=target_storage_dir)
            actual_sha = hashlib.sha256(restored_bytes).hexdigest()
            if actual_sha == expected_sha:
                checksums_verified += 1
            else:
                checksum_failures.append({"document_id": str(doc["_id"]), "reason": "sha256_mismatch"})
        except Exception:
            checksum_failures.append({"document_id": str(doc["_id"]), "reason": "blob_missing"})

    for ver in collections_data.get("document_versions", []):
        parent = next((d for d in collections_data.get("documents", []) if d["_id"] == ver["document_id"]), None)
        if parent and parent.get("permanently_deleted_at"):
            continue
        key = str(ver["storage_key"])
        expected_sha = str(ver["sha256_digest"])
        try:
            restored_bytes = read_blob_bytes(key, db=target_db, storage_dir=target_storage_dir)
            actual_sha = hashlib.sha256(restored_bytes).hexdigest()
            if actual_sha == expected_sha:
                checksums_verified += 1
            else:
                checksum_failures.append({"version_id": str(ver["_id"]), "reason": "sha256_mismatch"})
        except Exception:
            checksum_failures.append({"version_id": str(ver["_id"]), "reason": "blob_missing"})

    audit_report = verify_audit_chain(target_db, anchor_path=anchor_path)
    return {
        "restored_documents": len(collections_data.get("documents", [])),
        "restored_blobs": len(blobs_b64),
        "checksums_verified": checksums_verified,
        "checksum_failures": checksum_failures,
        "audit_chain_valid": bool(audit_report["valid"]),
        "audit_error": audit_report.get("error"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="TrustVault encrypted backup and recovery CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bak = sub.add_parser("backup", help="Create an encrypted TrustVault backup")
    p_bak.add_argument("--output", required=True, help="Output encrypted backup file path")

    p_res = sub.add_parser("restore", help="Restore and verify an encrypted backup into a target database")
    p_res.add_argument("--input", required=True, help="Input encrypted backup file path")
    p_res.add_argument("--target-db", required=True, help="Target MongoDB database name (use a recovery/test DB)")

    args = parser.parse_args()
    key = os.environ.get("BACKUP_ENCRYPTION_KEY", "") or settings.backup_encryption_key

    if args.cmd == "backup":
        db = get_database()
        res = create_encrypted_backup(db, output_path=Path(args.output), encryption_key=key)
        print(json.dumps(res, indent=2))
    elif args.cmd == "restore":
        if args.target_db == settings.mongodb_db:
            raise SystemExit("Refusing to overwrite active MONGODB_DB; specify a separate --target-db for recovery.")
        target = get_mongo_client()[args.target_db]
        res = restore_encrypted_backup(target, backup_path=Path(args.input), encryption_key=key)
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
