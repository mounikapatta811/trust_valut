from __future__ import annotations

import mimetypes
import secrets
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse, Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.audit import record_audit
from app.authz import (
    PERM_ADMIN,
    PERM_OWNER,
    VALID_SHARE_PERMISSIONS,
    get_active_document_or_404,
    get_effective_permission,
    require_can_download,
    require_can_manage,
    require_can_view,
    require_can_view_audit,
)
from app.models import AuditLog, Document, DocumentShare, User, UserSession
from app.security import (
    client_ip,
    content_disposition_header,
    create_server_session,
    hash_password,
    sanitize_filename,
    utcnow,
    verify_password,
)
from app.storage import delete_blob, resolve_blob_path, save_uploaded_blob

SAFE_INLINE_IMAGE_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp"}
SAFE_INLINE_TEXT_EXTS = {
    ".txt",
    ".md",
    ".csv",
    ".json",
    ".log",
    ".py",
    ".js",
    ".ts",
    ".css",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".sql",
}
ACTIVE_HTML_OR_SVG_EXTS = {".html", ".htm", ".xhtml", ".svg", ".xml"}


def normalize_email(email: str) -> str:
    return email.strip().lower()


def register_user(
    db: Session,
    *,
    email: str,
    full_name: str,
    password: str,
    ip: str | None = None,
) -> User:
    clean_email = normalize_email(email)
    clean_name = full_name.strip()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Valid email is required")
    if len(clean_name) < 2:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Full name must be at least 2 characters")
    if len(password) < 8:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 8 characters")

    existing = db.execute(select(User).where(User.email == clean_email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

    user = User(
        email=clean_email,
        full_name=clean_name[:120],
        password_hash=hash_password(password),
        role="user",  # Never trust client-supplied role
    )
    db.add(user)
    db.flush()

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="REGISTER",
        ip_address=ip,
        details={"role": user.role},
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(
    db: Session,
    request: Request,
    *,
    email: str,
    password: str,
) -> tuple[User, str, UserSession]:
    clean_email = normalize_email(email)
    ip = client_ip(request)
    user = db.execute(select(User).where(User.email == clean_email)).scalar_one_or_none()

    if user is None or not verify_password(password, user.password_hash):
        record_audit(
            db,
            actor_id=user.id if user else None,
            actor_email=clean_email or "unknown",
            action="LOGIN_FAILED",
            ip_address=ip,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    raw_token, session_row = create_server_session(db, user, request)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGIN",
        ip_address=ip,
        details={"session_id": session_row.id},
    )
    db.commit()
    return user, raw_token, session_row


def logout_session(db: Session, session_row: UserSession, user: User, request: Request) -> None:
    session_row.revoked_at = utcnow()
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGOUT",
        ip_address=client_ip(request),
        details={"session_id": session_row.id},
    )
    db.commit()


async def upload_document(
    db: Session,
    *,
    owner: User,
    file: UploadFile,
    title: str | None = None,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Document:
    safe_filename = sanitize_filename(file.filename or "untitled.bin")
    doc_title = (title or "").strip() or safe_filename
    guessed_type, _ = mimetypes.guess_type(safe_filename)
    content_type = (file.content_type or guessed_type or "application/octet-stream").split(";")[0].strip().lower()

    storage_key, size_bytes, sha256_digest = await save_uploaded_blob(file, storage_dir=storage_dir)

    doc = Document(
        owner_id=owner.id,
        title=doc_title[:255],
        original_filename=safe_filename,
        storage_key=storage_key,
        content_type=content_type[:128],
        size_bytes=size_bytes,
        sha256_digest=sha256_digest,
    )
    db.add(doc)
    db.flush()

    record_audit(
        db,
        actor_id=owner.id,
        actor_email=owner.email,
        action="UPLOAD",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
        details={
            "filename": doc.original_filename,
            "size_bytes": doc.size_bytes,
            "sha256": doc.sha256_digest,
        },
    )
    db.commit()
    db.refresh(doc)
    return doc


def share_document(
    db: Session,
    *,
    actor: User,
    document_id: str,
    target_email: str,
    permission: str,
    ip: str | None = None,
) -> DocumentShare:
    doc = get_active_document_or_404(db, document_id)
    try:
        require_can_manage(db, actor, doc)
    except HTTPException:
        record_audit(
            db,
            actor_id=actor.id,
            actor_email=actor.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "SHARE"},
        )
        db.commit()
        raise

    clean_perm = permission.strip().lower()
    if clean_perm not in VALID_SHARE_PERMISSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Permission must be 'view' or 'download'",
        )

    clean_target_email = normalize_email(target_email)
    target_user = db.execute(select(User).where(User.email == clean_target_email)).scalar_one_or_none()
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found")
    if target_user.id == doc.owner_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot share document with its own owner")

    now = utcnow()
    # Revoke any prior active share for this user so every permission change rotates the share token
    existing_active = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.shared_with_user_id == target_user.id,
            DocumentShare.revoked_at.is_(None),
        )
    ).scalars().all()
    for prev in existing_active:
        prev.revoked_at = now
        prev.revoked_by_user_id = actor.id

    share = DocumentShare(
        document_id=doc.id,
        shared_with_user_id=target_user.id,
        granted_by_user_id=actor.id,
        permission=clean_perm,
        share_token=secrets.token_urlsafe(32),
    )
    db.add(share)
    db.flush()

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="SHARE",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=target_user.id,
        target_email=target_user.email,
        permission=clean_perm,
        ip_address=ip,
        details={"share_id": share.id},
    )
    db.commit()
    db.refresh(share)
    return share


def revoke_share(
    db: Session,
    *,
    actor: User,
    document_id: str,
    target_user_id: str,
    ip: str | None = None,
) -> int:
    doc = get_active_document_or_404(db, document_id)
    try:
        require_can_manage(db, actor, doc)
    except HTTPException:
        record_audit(
            db,
            actor_id=actor.id,
            actor_email=actor.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            target_user_id=target_user_id,
            ip_address=ip,
            details={"attempted_action": "REVOKE"},
        )
        db.commit()
        raise

    active_shares = db.execute(
        select(DocumentShare)
        .options(joinedload(DocumentShare.shared_with_user))
        .where(
            DocumentShare.document_id == doc.id,
            DocumentShare.shared_with_user_id == target_user_id,
            DocumentShare.revoked_at.is_(None),
        )
    ).scalars().all()

    if not active_shares:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active share found for that user")

    now = utcnow()
    target_email = active_shares[0].shared_with_user.email
    for share in active_shares:
        share.revoked_at = now
        share.revoked_by_user_id = actor.id

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="REVOKE",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=target_user_id,
        target_email=target_email,
        ip_address=ip,
        details={"revoked_share_count": len(active_shares)},
    )
    db.commit()
    return len(active_shares)


def soft_delete_document(
    db: Session,
    *,
    actor: User,
    document_id: str,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Document:
    doc = get_active_document_or_404(db, document_id)
    try:
        require_can_manage(db, actor, doc)
    except HTTPException:
        record_audit(
            db,
            actor_id=actor.id,
            actor_email=actor.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "DELETE"},
        )
        db.commit()
        raise

    now = utcnow()
    doc.deleted_at = now
    # Revoke any active shares immediately on delete
    active_shares = db.execute(
        select(DocumentShare).where(DocumentShare.document_id == doc.id, DocumentShare.revoked_at.is_(None))
    ).scalars().all()
    for share in active_shares:
        share.revoked_at = now
        share.revoked_by_user_id = actor.id

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="DELETE",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
        details={"filename": doc.original_filename},
    )
    db.commit()
    delete_blob(doc.storage_key, storage_dir=storage_dir)
    return doc


def list_user_documents(db: Session, user: User) -> dict[str, Any]:
    owned = db.execute(
        select(Document)
        .where(Document.owner_id == user.id, Document.deleted_at.is_(None))
        .order_by(Document.created_at.desc())
    ).scalars().all()

    shared_rows = db.execute(
        select(DocumentShare, Document, User)
        .join(Document, DocumentShare.document_id == Document.id)
        .join(User, Document.owner_id == User.id)
        .where(
            DocumentShare.shared_with_user_id == user.id,
            DocumentShare.revoked_at.is_(None),
            Document.deleted_at.is_(None),
            Document.owner_id != user.id,
        )
        .order_by(DocumentShare.created_at.desc())
    ).all()

    shared = [
        {
            "document": doc,
            "share": share,
            "owner": owner,
            "permission": share.permission,
        }
        for share, doc, owner in shared_rows
    ]
    return {"owned": owned, "shared": shared}


def get_document_shares(db: Session, doc: Document) -> list[DocumentShare]:
    return (
        db.execute(
            select(DocumentShare)
            .options(joinedload(DocumentShare.shared_with_user))
            .where(DocumentShare.document_id == doc.id, DocumentShare.revoked_at.is_(None))
            .order_by(DocumentShare.created_at.desc())
        )
        .scalars()
        .all()
    )


def resolve_share_token_for_user(db: Session, share_token: str, user: User, ip: str | None = None) -> tuple[Document, DocumentShare]:
    share = db.execute(
        select(DocumentShare)
        .options(joinedload(DocumentShare.document))
        .where(DocumentShare.share_token == share_token)
    ).scalar_one_or_none()

    if share is None or share.document is None or share.document.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share link not found")

    if share.shared_with_user_id != user.id or share.revoked_at is not None:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            document_id=share.document.id,
            document_title=share.document.title,
            ip_address=ip,
            details={
                "attempted_action": "SHARE_LINK",
                "revoked": share.revoked_at is not None,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: this share link is revoked or not assigned to your account",
        )
    return share.document, share


def prepare_view_response(
    db: Session,
    *,
    user: User,
    document_id: str,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Response:
    doc = get_active_document_or_404(db, document_id)
    try:
        perm = require_can_view(db, user, doc)
    except HTTPException:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "VIEW"},
        )
        db.commit()
        raise

    blob_path = resolve_blob_path(doc.storage_key, storage_dir=storage_dir)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="VIEW",
        document_id=doc.id,
        document_title=doc.title,
        permission=perm,
        ip_address=ip,
    )
    db.commit()

    ext = Path(doc.original_filename).suffix.lower()
    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition_header("inline", doc.original_filename),
    }

    # Neutralize active HTML/SVG/XML uploads so they can never execute scripts in our origin
    if ext in ACTIVE_HTML_OR_SVG_EXTS or doc.content_type in ("text/html", "image/svg+xml", "application/xhtml+xml"):
        raw = blob_path.read_bytes()[:524288]
        text_preview = raw.decode("utf-8", errors="replace")
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=text_preview, media_type="text/plain; charset=utf-8", headers=headers)

    if ext in SAFE_INLINE_TEXT_EXTS or doc.content_type.startswith("text/") or doc.content_type == "application/json":
        raw = blob_path.read_bytes()[:1_048_576]
        text_preview = raw.decode("utf-8", errors="replace")
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=text_preview, media_type="text/plain; charset=utf-8", headers=headers)

    if doc.content_type == "application/pdf" or ext == ".pdf":
        return FileResponse(path=str(blob_path), media_type="application/pdf", headers=headers)

    if doc.content_type in SAFE_INLINE_IMAGE_TYPES:
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return FileResponse(path=str(blob_path), media_type=doc.content_type, headers=headers)

    # For binary/office archives, serve a safe metadata summary in view mode so view-only users
    # cannot pull the raw binary attachment through /view.
    summary = (
        f"TrustVault Safe Preview\n"
        f"Title: {doc.title}\n"
        f"Filename: {doc.original_filename}\n"
        f"Content-Type: {doc.content_type}\n"
        f"Size: {doc.size_bytes} bytes\n"
        f"SHA-256: {doc.sha256_digest}\n\n"
        "Inline preview is not supported for this binary format. "
        "Download permission is required to retrieve the raw file."
    )
    headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return Response(content=summary, media_type="text/plain; charset=utf-8", headers=headers)


def prepare_download_response(
    db: Session,
    *,
    user: User,
    document_id: str,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> FileResponse:
    doc = get_active_document_or_404(db, document_id)
    try:
        perm = require_can_download(db, user, doc)
    except HTTPException:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "DOWNLOAD"},
        )
        db.commit()
        raise

    blob_path = resolve_blob_path(doc.storage_key, storage_dir=storage_dir)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="DOWNLOAD",
        document_id=doc.id,
        document_title=doc.title,
        permission=perm,
        ip_address=ip,
    )
    db.commit()

    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition_header("attachment", doc.original_filename),
    }
    return FileResponse(path=str(blob_path), media_type="application/octet-stream", headers=headers)


def list_audit_logs_for_user(
    db: Session,
    user: User,
    *,
    document_id: str | None = None,
    limit: int = 200,
) -> list[AuditLog]:
    if document_id:
        doc = db.execute(select(Document).where(Document.id == document_id)).scalar_one_or_none()
        if doc is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
        require_can_view_audit(db, user, doc)
        stmt = (
            select(AuditLog)
            .where(AuditLog.document_id == document_id)
            .order_by(AuditLog.seq.desc())
            .limit(limit)
        )
        return db.execute(stmt).scalars().all()

    if user.role == PERM_ADMIN:
        stmt = select(AuditLog).order_by(AuditLog.seq.desc()).limit(limit)
        return db.execute(stmt).scalars().all()

    # Ordinary user sees audit entries for documents they own, plus their own auth events
    owned_doc_ids = select(Document.id).where(Document.owner_id == user.id)
    stmt = (
        select(AuditLog)
        .where(
            or_(
                AuditLog.document_id.in_(owned_doc_ids),
                (AuditLog.document_id.is_(None) & (AuditLog.actor_id == user.id)),
            )
        )
        .order_by(AuditLog.seq.desc())
        .limit(limit)
    )
    return db.execute(stmt).scalars().all()
