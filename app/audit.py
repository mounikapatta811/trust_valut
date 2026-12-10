from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from pymongo import ASCENDING
from pymongo.database import Database
from pymongo.errors import OperationFailure

from app.config import settings
from app.models import AuditLog, new_uuid

GENESIS_HASH = "0" * 64
_audit_lock = threading.Lock()
_anchor_lock = threading.Lock()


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


def _compute_anchor_hmac(seq: int, head_hash: str) -> str:
    msg = f"{seq}:{head_hash}".encode("utf-8")
    return hmac.new(settings.effective_anchor_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def write_external_anchor(seq: int, head_hash: str, *, anchor_path: Path | None = None) -> dict[str, Any]:
    """Append an HMAC-signed hash-chain checkpoint outside MongoDB."""
    target = (anchor_path or settings.anchor_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "anchored_at": format_audit_timestamp(),
        "seq": int(seq),
        "head_hash": head_hash,
        "hmac_signature": _compute_anchor_hmac(int(seq), head_hash),
    }
    line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    with _anchor_lock:
        with target.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()

    if settings.audit_anchor_webhook_url:
        try:
            httpx.post(settings.audit_anchor_webhook_url, json=record, timeout=3.0)
        except Exception:
            # Never fail primary audit capture if optional external webhook is transiently unreachable
            pass
    return record


def read_external_anchors(*, anchor_path: Path | None = None) -> list[dict[str, Any]]:
    target = (anchor_path or settings.anchor_path).resolve()
    if not target.is_file():
        return []
    anchors: list[dict[str, Any]] = []
    with _anchor_lock:
        for raw_line in target.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            anchors.append(json.loads(stripped))
    return anchors


def anchor_current_head(db: Database[dict[str, Any]], *, anchor_path: Path | None = None) -> dict[str, Any] | None:
    head = db["audit_chain_head"].find_one({"_id": "head"})
    if head is None or int(head.get("last_seq", 0)) == 0:
        return None
    return write_external_anchor(int(head["last_seq"]), str(head["last_hash"]), anchor_path=anchor_path)


def _append_in_db(
    db: Database[dict[str, Any]],
    *,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_user_id: str | None,
    target_email: str | None,
    permission: str | None,
    ip_address: str | None,
    details_str: str | None,
    session: Any = None,
) -> AuditLog:
    for _ in range(10):
        head = db["audit_chain_head"].find_one({"_id": "head"}, session=session)
        if head is None:
            db["audit_chain_head"].update_one(
                {"_id": "head"},
                {"$setOnInsert": {"_id": "head", "last_seq": 0, "last_hash": GENESIS_HASH}},
                upsert=True,
                session=session,
            )
            head = db["audit_chain_head"].find_one({"_id": "head"}, session=session)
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

        res = db["audit_chain_head"].update_one(
            {"_id": "head", "last_seq": current_seq, "last_hash": prev_hash},
            {"$set": {"last_seq": next_seq, "last_hash": entry_hash}},
            session=session,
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
        db["audit_logs"].insert_one(entry_doc, session=session)
        return AuditLog.from_doc(entry_doc)

    raise RuntimeError("Failed to acquire audit chain sequence after retries")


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
    """Append exactly one SHA-256 hash-chained audit entry atomically and anchor periodically."""
    if isinstance(details, dict):
        details_str: str | None = json.dumps(details, sort_keys=True, separators=(",", ":"))
    else:
        details_str = details

    entry: AuditLog | None = None
    with _audit_lock:
        is_pymongo = type(db).__module__.startswith("pymongo")
        if is_pymongo:
            try:
                with db.client.start_session() as mongo_session:
                    with mongo_session.start_transaction():
                        entry = _append_in_db(
                            db,
                            actor_id=actor_id,
                            actor_email=actor_email,
                            action=action,
                            document_id=document_id,
                            document_title=document_title,
                            target_user_id=target_user_id,
                            target_email=target_email,
                            permission=permission,
                            ip_address=ip_address,
                            details_str=details_str,
                            session=mongo_session,
                        )
            except (OperationFailure, NotImplementedError, AttributeError):
                # Standalone MongoDB without replica set: fall back to CAS update + insert
                entry = None

        if entry is None:
            entry = _append_in_db(
                db,
                actor_id=actor_id,
                actor_email=actor_email,
                action=action,
                document_id=document_id,
                document_title=document_title,
                target_user_id=target_user_id,
                target_email=target_email,
                permission=permission,
                ip_address=ip_address,
                details_str=details_str,
            )

    interval = max(1, int(settings.audit_anchor_interval))
    if entry.seq == 1 or entry.seq % interval == 0:
        write_external_anchor(entry.seq, entry.entry_hash)

    return entry


def verify_audit_chain(
    db: Database[dict[str, Any]],
    *,
    anchor_path: Path | None = None,
) -> dict[str, Any]:
    """Verify the MongoDB audit hash chain AND cross-check against external HMAC-signed anchors."""
    docs = list(db["audit_logs"].find({}).sort("seq", ASCENDING))
    expected_seq = 1
    expected_prev = GENESIS_HASH
    hashes_by_seq: dict[int, str] = {}

    for raw in docs:
        row = AuditLog.from_doc(raw)
        if row.seq != expected_seq:
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": expected_seq,
                "anchors_checked": 0,
                "error": f"Sequence gap or reorder detected: expected seq {expected_seq}, found {row.seq}",
            }
        if not hmac.compare_digest(row.prev_hash, expected_prev):
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": expected_seq - 1,
                "head_hash": expected_prev,
                "broken_seq": row.seq,
                "anchors_checked": 0,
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
                "anchors_checked": 0,
                "error": f"Tampering detected at seq {row.seq}: entry_hash mismatch",
            }
        hashes_by_seq[row.seq] = row.entry_hash
        expected_prev = row.entry_hash
        expected_seq += 1

    # Cross-check external immutable anchor file
    anchors = read_external_anchors(anchor_path=anchor_path)
    anchors_checked = 0
    for anchor in anchors:
        a_seq = int(anchor["seq"])
        a_hash = str(anchor["head_hash"])
        a_sig = str(anchor.get("hmac_signature", ""))
        expected_sig = _compute_anchor_hmac(a_seq, a_hash)
        if not hmac.compare_digest(a_sig, expected_sig):
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": len(docs),
                "head_hash": expected_prev,
                "broken_seq": a_seq,
                "anchors_checked": anchors_checked,
                "error": f"External anchor signature tampered at seq {a_seq}",
            }
        if a_seq not in hashes_by_seq:
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": len(docs),
                "head_hash": expected_prev,
                "broken_seq": a_seq,
                "anchors_checked": anchors_checked,
                "error": f"External anchor mismatch at seq {a_seq}: audit log entries were truncated or deleted",
            }
        if not hmac.compare_digest(hashes_by_seq[a_seq], a_hash):
            return {
                "valid": False,
                "total_entries": len(docs),
                "checked_entries": len(docs),
                "head_hash": expected_prev,
                "broken_seq": a_seq,
                "anchors_checked": anchors_checked,
                "error": f"External anchor mismatch at seq {a_seq}: MongoDB audit chain was rewritten",
            }
        anchors_checked += 1

    return {
        "valid": True,
        "total_entries": len(docs),
        "checked_entries": len(docs),
        "head_hash": expected_prev,
        "broken_seq": None,
        "anchors_checked": anchors_checked,
        "error": None,
    }
