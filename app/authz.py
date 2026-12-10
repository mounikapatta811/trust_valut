from __future__ import annotations

from typing import Any

from fastapi import HTTPException, status
from pymongo.database import Database

from app.audit import record_audit
from app.models import Document, User, as_utc, utcnow

PERM_OWNER = "owner"
PERM_ADMIN = "admin"
PERM_DOWNLOAD = "download"
PERM_VIEW = "view"
VALID_SHARE_PERMISSIONS = {PERM_VIEW, PERM_DOWNLOAD}


def get_active_document_or_404(db: Database[dict[str, Any]], document_id: str) -> Document:
    raw = db["documents"].find_one({"_id": document_id, "deleted_at": None})
    if raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    return Document.from_doc(raw)


def _record_share_expiry_once(db: Database[dict[str, Any]], share_doc: dict[str, Any], user: User, doc: Document) -> None:
    now = utcnow()
    updated = db["document_shares"].find_one_and_update(
        {"_id": share_doc["_id"], "expired_audited_at": {"$exists": False}},
        {"$set": {"expired_audited_at": now}},
    )
    if updated is not None:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="SHARE_EXPIRED",
            document_id=doc.id,
            document_title=doc.title,
            target_user_id=user.id,
            target_email=user.email,
            permission=share_doc.get("permission"),
            details={"share_id": share_doc["_id"], "expired_at": as_utc(share_doc["expires_at"]).isoformat()},
        )


def resolve_permission_with_reason(db: Database[dict[str, Any]], user: User, doc: Document) -> tuple[str | None, str | None]:
    """Return (effective_permission, denial_reason) evaluated live against MongoDB."""
    if doc.deleted_at is not None:
        return None, "Document has been deleted"
    if doc.owner_id == user.id:
        return PERM_OWNER, None
    if user.role == "admin":
        return PERM_ADMIN, None

    share = db["document_shares"].find_one(
        {
            "document_id": doc.id,
            "shared_with_user_id": user.id,
            "revoked_at": None,
        }
    )
    if share is None:
        return None, "Access denied: document is not shared with you"

    expires_at = share.get("expires_at")
    if expires_at is not None and as_utc(expires_at) <= utcnow():
        _record_share_expiry_once(db, share, user, doc)
        return None, "Access denied: your share access has expired"

    perm = share.get("permission")
    if perm in VALID_SHARE_PERMISSIONS:
        return str(perm), None
    return None, "Access denied: invalid share permission"


def get_effective_permission(db: Database[dict[str, Any]], user: User, doc: Document) -> str | None:
    perm, _ = resolve_permission_with_reason(db, user, doc)
    return perm


def require_can_view(db: Database[dict[str, Any]], user: User, doc: Document) -> str:
    perm, reason = resolve_permission_with_reason(db, user, doc)
    if perm not in (PERM_OWNER, PERM_ADMIN, PERM_VIEW, PERM_DOWNLOAD):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=reason or "Access denied: document is not shared with you",
        )
    return perm


def require_can_download(db: Database[dict[str, Any]], user: User, doc: Document) -> str:
    perm, reason = resolve_permission_with_reason(db, user, doc)
    if perm in (PERM_OWNER, PERM_ADMIN, PERM_DOWNLOAD):
        return perm
    if perm == PERM_VIEW:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you only have view permission for this document",
        )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=reason or "Access denied: document is not shared with you",
    )


def require_can_manage(db: Database[dict[str, Any]], user: User, doc: Document) -> str:
    perm, _ = resolve_permission_with_reason(db, user, doc)
    if perm not in (PERM_OWNER, PERM_ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: only the document owner or an admin can manage this document",
        )
    return perm


def require_can_view_audit(db: Database[dict[str, Any]], user: User, doc: Document) -> str:
    """Owners (even after soft-delete) and admins can view a document's audit trail."""
    if doc.owner_id == user.id:
        return PERM_OWNER
    if user.role == "admin":
        return PERM_ADMIN
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied: only the document owner or an admin can read its audit log",
    )
