from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditChainHead, AuditLog

GENESIS_HASH = "0" * 64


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
    db: Session,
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
    """Append exactly one hash-chained audit entry inside the current DB transaction."""
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else "sqlite"

    if dialect == "postgresql":
        head = db.execute(select(AuditChainHead).where(AuditChainHead.id == 1).with_for_update()).scalar_one_or_none()
    else:
        # Touch the singleton row with an UPDATE or acquire lock semantics so concurrent SQLite
        # writers serialize cleanly before reading last_seq / last_hash.
        head = db.execute(select(AuditChainHead).where(AuditChainHead.id == 1)).scalar_one_or_none()

    if head is None:
        head = AuditChainHead(id=1, last_seq=0, last_hash=GENESIS_HASH)
        db.add(head)
        db.flush()

    if dialect == "sqlite":
        # Force an immediate write lock on the singleton head row before computing next_seq
        db.execute(text("UPDATE audit_chain_head SET last_seq = last_seq WHERE id = 1"))
        db.refresh(head)

    next_seq = head.last_seq + 1
    prev_hash = head.last_hash
    timestamp_str = format_audit_timestamp()
    if isinstance(details, dict):
        details_str: str | None = json.dumps(details, sort_keys=True, separators=(",", ":"))
    else:
        details_str = details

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

    entry = AuditLog(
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
        entry_hash=entry_hash,
    )
    db.add(entry)
    head.last_seq = next_seq
    head.last_hash = entry_hash
    db.flush()
    return entry


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Verify the entire audit_logs hash chain for completeness, ordering, and immutability."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.seq.asc())).scalars().all()
    expected_seq = 1
    expected_prev = GENESIS_HASH

    for row in rows:
        if row.seq != expected_seq:
            return {
                "valid": False,
                "total_entries": len(rows),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": expected_seq,
                "error": f"Sequence gap or reorder detected: expected seq {expected_seq}, found {row.seq}",
            }
        if not hmac.compare_digest(row.prev_hash, expected_prev):
            return {
                "valid": False,
                "total_entries": len(rows),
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
                "total_entries": len(rows),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": row.seq,
                "error": f"Tampering detected at seq {row.seq}: entry_hash mismatch",
            }
        expected_prev = row.entry_hash
        expected_seq += 1

    return {
        "valid": True,
        "total_entries": len(rows),
        "checked_entries": len(rows),
        "head_hash": expected_prev,
        "broken_seq": None,
        "error": None,
    }
