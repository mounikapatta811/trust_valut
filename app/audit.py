from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone
from typing import Any

from pymongo import ASCENDING
from pymongo.database import Database

from app.models import AuditLog, new_uuid

GENESIS_HASH = "0" * 64
_audit_lock = threading.Lock()


def format_audit_timestamp(dt: datetime | None = None) -> str:
    now = dt or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_entry_hash(
    *,
    seq: int,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_user_id: str | None,
    target_email: str | None,
    permission: str | None,
    ip_address: str | None,
    details: str | None,
    created_at: str,
    prev_hash: str,
) -> str:
    payload = {
        "seq": seq,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "document_id": document_id,
        "document_title": document_title,
        "target_user_id": target_user_id,
        "target_email": target_email,
        "permission": permission,
        "ip_address": ip_address,
        "details": details,
        "created_at": created_at,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit(
    db: Database[dict[str, Any]],
    *,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None = None,
    document_title: str | None = None,
    target_user_id: str | None = None,
    target_email: str | None = None,
    permission: str | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | str | None = None,
) -> AuditLog:
    """Append exactly one SHA-256 hash-chained audit entry atomically."""
    if isinstance(details, dict):
        details_str: str | None = json.dumps(details, sort_keys=True, separators=(",", ":"))
    else:
        details_str = details

    with _audit_lock:
        for _ in range(10):
            head = db["audit_chain_head"].find_one({"_id": "head"})
            if head is None:
                db["audit_chain_head"].update_one(
                    {"_id": "head"},
                    {"$setOnInsert": {"_id": "head", "last_seq": 0, "last_hash": GENESIS_HASH}},
                    upsert=True,
                )
                head = db["audit_chain_head"].find_one({"_id": "head"})
            assert head is not None

            current_seq = int(head["last_seq"])
            next_seq = current_seq + 1
            prev_hash = str(head["last_hash"])
            timestamp_str = format_audit_timestamp()

            entry_hash = compute_entry_hash(
                seq=next_seq,
                actor_id=actor_id,
                actor_email=actor_email,
                action=action,
                document_id=document_id,
                document_title=document_title,
                target_user_id=target_user_id,
                target_email=target_email,
                permission=permission,
                ip_address=ip_address,
                details=details_str,
                created_at=timestamp_str,
                prev_hash=prev_hash,
            )

            # Optimistic CAS update on audit_chain_head so multi-worker processes never collide
            res = db["audit_chain_head"].update_one(
                {"_id": "head", "last_seq": current_seq, "last_hash": prev_hash},
                {"$set": {"last_seq": next_seq, "last_hash": entry_hash}},
            )
            if res.modified_count != 1:
                continue

            entry_doc = {
                "_id": new_uuid(),
                "seq": next_seq,
                "actor_id": actor_id,
                "actor_email": actor_email,
                "action": action,
                "document_id": document_id,
                "document_title": document_title,
                "target_user_id": target_user_id,
                "target_email": target_email,
                "permission": permission,
                "ip_address": ip_address,
                "details": details_str,
                "created_at": timestamp_str,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
            db["audit_logs"].insert_one(entry_doc)
            return AuditLog.from_doc(entry_doc)

    raise RuntimeError("Failed to acquire audit chain sequence after retries")


def verify_audit_chain(db: Database[dict[str, Any]]) -> dict[str, Any]:
    """Verify the entire audit_logs hash chain for completeness, ordering, and immutability."""
    docs = list(db["audit_logs"].find({}).sort("seq", ASCENDING))
    expected_seq = 1
    expected_prev = GENESIS_HASH

    for raw in docs:
        row = AuditLog.from_doc(raw)
        if row.seq != expected_seq:
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": expected_seq,
                "error": f"Sequence gap or reorder detected: expected seq {expected_seq}, found {row.seq}",
            }
        if not hmac.compare_digest(row.prev_hash, expected_prev):
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": row.seq,
                "error": f"Chain break at seq {row.seq}: prev_hash does not match prior entry_hash",
            }
        recomputed = compute_entry_hash(
            seq=row.seq,
            actor_id=row.actor_id,
            actor_email=row.actor_email,
            action=row.action,
            document_id=row.document_id,
            document_title=row.document_title,
            target_user_id=row.target_user_id,
            target_email=row.target_email,
            permission=row.permission,
            ip_address=row.ip_address,
            details=row.details,
            created_at=row.created_at,
            prev_hash=row.prev_hash,
        )
        if not hmac.compare_digest(row.entry_hash, recomputed):
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": row.seq,
                "error": f"Tampering detected at seq {row.seq}: entry_hash mismatch",
            }
        expected_prev = row.entry_hash
        expected_seq += 1

    return {
        "valid": True,
        "total_entries": len(docs),
        "checked_entries": len(docs),
        "head_hash": expected_prev,
        "broken_seq": None,
        "error": None,
    }
