from __future__ import annotations

import mimetypes
import secrets
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pymongo import DESCENDING
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.audit import record_audit
from app.authz import (
    PERM_ADMIN,
    VALID_SHARE_PERMISSIONS,
    get_active_document_or_404,
    require_can_download,
    require_can_manage,
    require_can_view,
    require_can_view_audit,
)
from app.models import AuditLog, Document, DocumentShare, User, UserSession, new_uuid, utcnow
from app.security import (
    client_ip,
    content_disposition_header,
    create_server_session,
    hash_password,
    sanitize_filename,
    verify_password,
)
from app.storage import delete_blob, read_blob_bytes, save_uploaded_blob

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
    db: Database[dict[str, Any]],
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

    if db["users"].find_one({"email": clean_email}) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

    user_doc = {
        "_id": new_uuid(),
        "email": clean_email,
        "full_name": clean_name[:120],
        "password_hash": hash_password(password),
        "role": "user",  # Never trust client-supplied role
        "created_at": utcnow(),
    }
    try:
        db["users"].insert_one(user_doc)
    except DuplicateKeyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists") from exc

    user = User.from_doc(user_doc)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="REGISTER",
        ip_address=ip,
        details={"role": user.role},
    )
    return user


def authenticate_user(
    db: Database[dict[str, Any]],
    request: Request,
    *,
    email: str,
    password: str,
) -> tuple[User, str, UserSession]:
    clean_email = normalize_email(email)
    ip = client_ip(request)
    raw_user = db["users"].find_one({"email": clean_email})
    user = User.from_doc(raw_user) if raw_user is not None else None

    if user is None or not verify_password(password, user.password_hash):
        record_audit(
            db,
            actor_id=user.id if user else None,
            actor_email=clean_email or "unknown",
            action="LOGIN_FAILED",
            ip_address=ip,
        )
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
    return user, raw_token, session_row


def logout_session(
    db: Database[dict[str, Any]],
    session_row: UserSession,
    user: User,
    request: Request,
) -> None:
    db["sessions"].update_one({"_id": session_row.id}, {"$set": {"revoked_at": utcnow()}})
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGOUT",
        ip_address=client_ip(request),
        details={"session_id": session_row.id},
    )


async def upload_document(
    db: Database[dict[str, Any]],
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

    storage_key, size_bytes, sha256_digest = await save_uploaded_blob(file, db=db, storage_dir=storage_dir)

    doc_raw = {
        "_id": new_uuid(),
        "owner_id": owner.id,
        "title": doc_title[:255],
        "original_filename": safe_filename,
        "storage_key": storage_key,
        "content_type": content_type[:128],
        "size_bytes": size_bytes,
        "sha256_digest": sha256_digest,
        "created_at": utcnow(),
        "deleted_at": None,
    }
    db["documents"].insert_one(doc_raw)
    doc = Document.from_doc(doc_raw)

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
    return doc


def share_document(
    db: Database[dict[str, Any]],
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
        raise

    clean_perm = permission.strip().lower()
    if clean_perm not in VALID_SHARE_PERMISSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Permission must be 'view' or 'download'",
        )

    clean_target_email = normalize_email(target_email)
    target_raw = db["users"].find_one({"email": clean_target_email})
    if target_raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found")
    target_user = User.from_doc(target_raw)

    if target_user.id == doc.owner_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot share document with its own owner")

    now = utcnow()
    # Revoke any prior active share for this user so every permission change rotates the share token
    db["document_shares"].update_many(
        {
            "document_id": doc.id,
            "shared_with_user_id": target_user.id,
            "revoked_at": None,
        },
        {"$set": {"revoked_at": now, "revoked_by_user_id": actor.id}},
    )

    share_raw = {
        "_id": new_uuid(),
        "document_id": doc.id,
        "shared_with_user_id": target_user.id,
        "granted_by_user_id": actor.id,
        "permission": clean_perm,
        "share_token": secrets.token_urlsafe(32),
        "created_at": now,
        "revoked_at": None,
        "revoked_by_user_id": None,
    }
    db["document_shares"].insert_one(share_raw)
    share = DocumentShare.from_doc(share_raw, shared_with_user=target_user, document=doc)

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
    return share


def revoke_share(
    db: Database[dict[str, Any]],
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
        raise

    active_shares = list(
        db["document_shares"].find(
            {
                "document_id": doc.id,
                "shared_with_user_id": target_user_id,
                "revoked_at": None,
            }
        )
    )
    if not active_shares:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active share found for that user")

    target_raw = db["users"].find_one({"_id": target_user_id})
    target_email = str(target_raw["email"]) if target_raw else "unknown"

    now = utcnow()
    res = db["document_shares"].update_many(
        {
            "document_id": doc.id,
            "shared_with_user_id": target_user_id,
            "revoked_at": None,
        },
        {"$set": {"revoked_at": now, "revoked_by_user_id": actor.id}},
    )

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
        details={"revoked_share_count": res.modified_count},
    )
    return int(res.modified_count)


def soft_delete_document(
    db: Database[dict[str, Any]],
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
        raise

    now = utcnow()
    db["documents"].update_one({"_id": doc.id}, {"$set": {"deleted_at": now}})
    db["document_shares"].update_many(
        {"document_id": doc.id, "revoked_at": None},
        {"$set": {"revoked_at": now, "revoked_by_user_id": actor.id}},
    )
    doc.deleted_at = now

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
    delete_blob(doc.storage_key, db=db, storage_dir=storage_dir)
    return doc


def list_user_documents(db: Database[dict[str, Any]], user: User) -> dict[str, Any]:
    owned_raw = list(
        db["documents"].find({"owner_id": user.id, "deleted_at": None}).sort("created_at", DESCENDING)
    )
    owned = [Document.from_doc(d) for d in owned_raw]

    active_shares = list(
        db["document_shares"]
        .find({"shared_with_user_id": user.id, "revoked_at": None})
        .sort("created_at", DESCENDING)
    )

    shared: list[dict[str, Any]] = []
    for share_raw in active_shares:
        doc_raw = db["documents"].find_one({"_id": share_raw["document_id"], "deleted_at": None})
        if doc_raw is None or doc_raw["owner_id"] == user.id:
            continue
        owner_raw = db["users"].find_one({"_id": doc_raw["owner_id"]})
        if owner_raw is None:
            continue
        doc = Document.from_doc(doc_raw)
        owner = User.from_doc(owner_raw)
        share = DocumentShare.from_doc(share_raw, shared_with_user=user, document=doc)
        shared.append(
            {
                "document": doc,
                "share": share,
                "owner": owner,
                "permission": share.permission,
            }
        )
    return {"owned": owned, "shared": shared}


def get_document_shares(db: Database[dict[str, Any]], doc: Document) -> list[DocumentShare]:
    shares_raw = list(
        db["document_shares"]
        .find({"document_id": doc.id, "revoked_at": None})
        .sort("created_at", DESCENDING)
    )
    result: list[DocumentShare] = []
    for share_raw in shares_raw:
        recipient_raw = db["users"].find_one({"_id": share_raw["shared_with_user_id"]})
        recipient = User.from_doc(recipient_raw) if recipient_raw else None
        result.append(DocumentShare.from_doc(share_raw, shared_with_user=recipient, document=doc))
    return result


def resolve_share_token_for_user(
    db: Database[dict[str, Any]],
    share_token: str,
    user: User,
    ip: str | None = None,
) -> tuple[Document, DocumentShare]:
    share_raw = db["document_shares"].find_one({"share_token": share_token})
    if share_raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share link not found")

    doc_raw = db["documents"].find_one({"_id": share_raw["document_id"], "deleted_at": None})
    if doc_raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share link not found")
    doc = Document.from_doc(doc_raw)

    if share_raw["shared_with_user_id"] != user.id or share_raw.get("revoked_at") is not None:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={
                "attempted_action": "SHARE_LINK",
                "revoked": share_raw.get("revoked_at") is not None,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: this share link is revoked or not assigned to your account",
        )
    return doc, DocumentShare.from_doc(share_raw, shared_with_user=user, document=doc)


def prepare_view_response(
    db: Database[dict[str, Any]],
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
        raise

    raw_bytes = read_blob_bytes(doc.storage_key, db=db, storage_dir=storage_dir)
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

    ext = Path(doc.original_filename).suffix.lower()
    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition_header("inline", doc.original_filename),
    }

    if ext in ACTIVE_HTML_OR_SVG_EXTS or doc.content_type in ("text/html", "image/svg+xml", "application/xhtml+xml"):
        text_preview = raw_bytes[:524288].decode("utf-8", errors="replace")
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=text_preview, media_type="text/plain; charset=utf-8", headers=headers)

    if ext in SAFE_INLINE_TEXT_EXTS or doc.content_type.startswith("text/") or doc.content_type == "application/json":
        text_preview = raw_bytes[:1_048_576].decode("utf-8", errors="replace")
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=text_preview, media_type="text/plain; charset=utf-8", headers=headers)

    if doc.content_type == "application/pdf" or ext == ".pdf":
        return Response(content=raw_bytes, media_type="application/pdf", headers=headers)

    if doc.content_type in SAFE_INLINE_IMAGE_TYPES:
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=raw_bytes, media_type=doc.content_type, headers=headers)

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
    db: Database[dict[str, Any]],
    *,
    user: User,
    document_id: str,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Response:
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
        raise

    raw_bytes = read_blob_bytes(doc.storage_key, db=db, storage_dir=storage_dir)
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

    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition_header("attachment", doc.original_filename),
    }
    return Response(content=raw_bytes, media_type="application/octet-stream", headers=headers)


def list_audit_logs_for_user(
    db: Database[dict[str, Any]],
    user: User,
    *,
    document_id: str | None = None,
    limit: int = 200,
) -> list[AuditLog]:
    if document_id:
        doc_raw = db["documents"].find_one({"_id": document_id})
        if doc_raw is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
        doc = Document.from_doc(doc_raw)
        require_can_view_audit(db, user, doc)
        rows = list(db["audit_logs"].find({"document_id": document_id}).sort("seq", DESCENDING).limit(limit))
        return [AuditLog.from_doc(r) for r in rows]

    if user.role == PERM_ADMIN:
        rows = list(db["audit_logs"].find({}).sort("seq", DESCENDING).limit(limit))
        return [AuditLog.from_doc(r) for r in rows]

    owned_doc_ids = [d["_id"] for d in db["documents"].find({"owner_id": user.id}, {"_id": 1})]
    query = {
        "$or": [
            {"document_id": {"$in": owned_doc_ids}},
            {"document_id": None, "actor_id": user.id},
        ]
    }
    rows = list(db["audit_logs"].find(query).sort("seq", DESCENDING).limit(limit))
    return [AuditLog.from_doc(r) for r in rows]
