from __future__ import annotations

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Document, DocumentShare, User

PERM_OWNER = "owner"
PERM_ADMIN = "admin"
PERM_DOWNLOAD = "download"
PERM_VIEW = "view"
VALID_SHARE_PERMISSIONS = {PERM_VIEW, PERM_DOWNLOAD}


def get_active_document_or_404(db: Session, document_id: str) -> Document:
    doc = db.execute(
        select(Document).where(Document.id == document_id, Document.deleted_at.is_(None))
    ).scalar_one_or_none()
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    return doc


def get_effective_permission(db: Session, user: User, doc: Document) -> str | None:
    """Resolve live server-side permission for a user on a document."""
    if doc.deleted_at is not None:
        return None
    if doc.owner_id == user.id:
        return PERM_OWNER
    if user.role == "admin":
        return PERM_ADMIN

    share = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.shared_with_user_id == user.id,
            DocumentShare.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if share is not None and share.permission in VALID_SHARE_PERMISSIONS:
        return share.permission
    return None


def require_can_view(db: Session, user: User, doc: Document) -> str:
    perm = get_effective_permission(db, user, doc)
    if perm not in (PERM_OWNER, PERM_ADMIN, PERM_VIEW, PERM_DOWNLOAD):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: document is not shared with you",
        )
    return perm


def require_can_download(db: Session, user: User, doc: Document) -> str:
    perm = get_effective_permission(db, user, doc)
    if perm in (PERM_OWNER, PERM_ADMIN, PERM_DOWNLOAD):
        return perm
    if perm == PERM_VIEW:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you only have view permission for this document",
        )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied: document is not shared with you",
    )


def require_can_manage(db: Session, user: User, doc: Document) -> str:
    perm = get_effective_permission(db, user, doc)
    if perm not in (PERM_OWNER, PERM_ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: only the document owner or an admin can manage this document",
        )
    return perm


def require_can_view_audit(db: Session, user: User, doc: Document) -> str:
    """Owners (even after soft-delete) and admins can view a document's audit trail."""
    if doc.owner_id == user.id:
        return PERM_OWNER
    if user.role == "admin":
        return PERM_ADMIN
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied: only the document owner or an admin can read its audit log",
    )
