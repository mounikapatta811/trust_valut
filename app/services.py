from __future__ import annotations

import mimetypes
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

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
from app.config import settings
from app.models import AuditLog, Document, DocumentShare, DocumentVersion, User, UserSession, as_utc, new_uuid, utcnow
from app.security import (
    check_login_rate_limit,
    clear_login_failures,
    client_ip,
    content_disposition_header,
    create_server_session,
    hash_password,
    hash_token,
    record_failed_login,
    revoke_all_user_sessions,
    sanitize_filename,
    send_reset_email,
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
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
}
ACTIVE_HTML_OR_SVG_EXTS = {".html", ".htm", ".xhtml", ".svg", ".xml"}


def normalize_email(email: str) -> str:
    return email.strip().lower()


def parse_share_expiry(
    *,
    expires_at: datetime | str | None = None,
    expires_in_hours: int | float | None = None,
) -> datetime | None:
    now = utcnow()
    if expires_in_hours is not None:
        hours = float(expires_in_hours)
        if hours <= 0:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Expiration hours must be positive")
        return now + timedelta(hours=hours)

    if expires_at is not None:
        if isinstance(expires_at, str):
            raw = expires_at.strip()
            if not raw:
                return None
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid expiration datetime format (use ISO-8601)",
                ) from exc
        else:
            parsed = expires_at
        parsed_utc = as_utc(parsed)
        if parsed_utc <= now:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Share expiration must be in the future",
            )
        return parsed_utc
    return None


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

    try:
        check_login_rate_limit(db, email=clean_email, ip=ip)
    except HTTPException:
        record_audit(
            db,
            actor_id=None,
            actor_email=clean_email or "unknown",
            action="LOGIN_RATE_LIMITED",
            ip_address=ip,
        )
        raise

    raw_user = db["users"].find_one({"email": clean_email})
    user = User.from_doc(raw_user) if raw_user is not None else None

    if user is None or not verify_password(password, user.password_hash):
        locked = record_failed_login(db, email=clean_email, ip=ip)
        record_audit(
            db,
            actor_id=user.id if user else None,
            actor_email=clean_email or "unknown",
            action="LOGIN_FAILED",
            ip_address=ip,
            details={"lockout_triggered": locked},
        )
        if locked:
            record_audit(
                db,
                actor_id=user.id if user else None,
                actor_email=clean_email or "unknown",
                action="ACCOUNT_LOCKED",
                ip_address=ip,
            )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    clear_login_failures(db, email=clean_email)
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
    db["sessions"].update_one(
        {"_id": session_row.id},
        {"$set": {"revoked_at": utcnow(), "revoked_reason": "user_logout"}},
    )
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGOUT",
        ip_address=client_ip(request),
        details={"session_id": session_row.id},
    )


def logout_all_sessions(
    db: Database[dict[str, Any]],
    user: User,
    request: Request,
) -> int:
    revoked_count = revoke_all_user_sessions(db, user.id, reason="logout_all")
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGOUT_ALL",
        ip_address=client_ip(request),
        details={"revoked_sessions": revoked_count},
    )
    return revoked_count


def request_password_reset(
    db: Database[dict[str, Any]],
    *,
    email: str,
    ip: str | None = None,
    email_sender: Callable[[str, str, str], None] | None = None,
) -> None:
    if email_sender is None and not settings.smtp_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Password reset email is not configured on this server (SMTP_HOST not set).",
        )

    clean_email = normalize_email(email)
    raw_user = db["users"].find_one({"email": clean_email})
    if raw_user is None:
        # Never leak account existence
        return

    user = User.from_doc(raw_user)
    raw_token = secrets.token_urlsafe(32)
    now = utcnow()
    db["password_reset_tokens"].insert_one(
        {
            "_id": new_uuid(),
            "token_hash": hash_token(raw_token),
            "user_id": user.id,
            "created_at": now,
            "expires_at": now + timedelta(minutes=settings.password_reset_ttl_minutes),
            "used_at": None,
        }
    )
    reset_url = f"{settings.app_base_url.rstrip('/')}/reset-password?token={raw_token}"
    send_reset_email(user.email, reset_url, email_sender=email_sender)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="PASSWORD_RESET_REQUESTED",
        ip_address=ip,
    )


def confirm_password_reset(
    db: Database[dict[str, Any]],
    *,
    token: str,
    new_password: str,
    ip: str | None = None,
) -> User:
    if len(new_password) < 8:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 8 characters")

    token_row = db["password_reset_tokens"].find_one({"token_hash": hash_token(token.strip()), "used_at": None})
    if token_row is None or as_utc(token_row["expires_at"]) <= utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired password reset token")

    raw_user = db["users"].find_one({"_id": token_row["user_id"]})
    if raw_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user = User.from_doc(raw_user)

    now = utcnow()
    db["password_reset_tokens"].update_one({"_id": token_row["_id"]}, {"$set": {"used_at": now}})
    db["users"].update_one({"_id": user.id}, {"$set": {"password_hash": hash_password(new_password)}})
    revoke_all_user_sessions(db, user.id, reason="password_reset")
    clear_login_failures(db, email=user.email)

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="PASSWORD_RESET_COMPLETED",
        ip_address=ip,
    )
    return user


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

    try:
        storage_key, size_bytes, sha256_digest, _ = await save_uploaded_blob(
            file,
            safe_filename=safe_filename,
            declared_content_type=content_type,
            db=db,
            storage_dir=storage_dir,
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT:
            record_audit(
                db,
                actor_id=owner.id,
                actor_email=owner.email,
                action="MALWARE_DETECTED",
                ip_address=ip,
                details={"filename": safe_filename, "reason": str(exc.detail)},
            )
        raise

    now = utcnow()
    doc_id = new_uuid()
    doc_raw = {
        "_id": doc_id,
        "owner_id": owner.id,
        "title": doc_title[:255],
        "original_filename": safe_filename,
        "storage_key": storage_key,
        "content_type": content_type[:128],
        "size_bytes": size_bytes,
        "sha256_digest": sha256_digest,
        "current_version": 1,
        "created_at": now,
        "deleted_at": None,
    }
    db["documents"].insert_one(doc_raw)
    db["document_versions"].insert_one(
        {
            "_id": new_uuid(),
            "document_id": doc_id,
            "version_number": 1,
            "original_filename": safe_filename,
            "storage_key": storage_key,
            "content_type": content_type[:128],
            "size_bytes": size_bytes,
            "sha256_digest": sha256_digest,
            "uploaded_by_user_id": owner.id,
            "uploaded_by_email": owner.email,
            "comment": "Initial upload",
            "created_at": now,
        }
    )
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
            "version": 1,
        },
    )
    return doc


async def upload_document_version(
    db: Database[dict[str, Any]],
    *,
    actor: User,
    document_id: str,
    file: UploadFile,
    comment: str | None = None,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> DocumentVersion:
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
            details={"attempted_action": "VERSION_UPLOAD"},
        )
        raise

    safe_filename = sanitize_filename(file.filename or doc.original_filename)
    guessed_type, _ = mimetypes.guess_type(safe_filename)
    content_type = (file.content_type or guessed_type or "application/octet-stream").split(";")[0].strip().lower()

    try:
        storage_key, size_bytes, sha256_digest, _ = await save_uploaded_blob(
            file,
            safe_filename=safe_filename,
            declared_content_type=content_type,
            db=db,
            storage_dir=storage_dir,
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT:
            record_audit(
                db,
                actor_id=actor.id,
                actor_email=actor.email,
                action="MALWARE_DETECTED",
                document_id=doc.id,
                document_title=doc.title,
                ip_address=ip,
                details={"filename": safe_filename, "reason": str(exc.detail)},
            )
        raise

    latest_ver_doc = db["document_versions"].find_one(
        {"document_id": doc.id},
        sort=[("version_number", DESCENDING)],
    )
    next_version = max(doc.current_version, int(latest_ver_doc["version_number"]) if latest_ver_doc else 1) + 1
    now = utcnow()

    # Backfill v1 record if this document predated version tracking
    if latest_ver_doc is None:
        db["document_versions"].insert_one(
            {
                "_id": new_uuid(),
                "document_id": doc.id,
                "version_number": 1,
                "original_filename": doc.original_filename,
                "storage_key": doc.storage_key,
                "content_type": doc.content_type,
                "size_bytes": doc.size_bytes,
                "sha256_digest": doc.sha256_digest,
                "uploaded_by_user_id": doc.owner_id,
                "uploaded_by_email": actor.email,
                "comment": "Initial upload",
                "created_at": doc.created_at,
            }
        )

    version_raw = {
        "_id": new_uuid(),
        "document_id": doc.id,
        "version_number": next_version,
        "original_filename": safe_filename,
        "storage_key": storage_key,
        "content_type": content_type[:128],
        "size_bytes": size_bytes,
        "sha256_digest": sha256_digest,
        "uploaded_by_user_id": actor.id,
        "uploaded_by_email": actor.email,
        "comment": (comment or "").strip()[:240] or None,
        "created_at": now,
    }
    db["document_versions"].insert_one(version_raw)
    db["documents"].update_one(
        {"_id": doc.id},
        {
            "$set": {
                "original_filename": safe_filename,
                "storage_key": storage_key,
                "content_type": content_type[:128],
                "size_bytes": size_bytes,
                "sha256_digest": sha256_digest,
                "current_version": next_version,
            }
        },
    )

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="VERSION_UPLOAD",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
        details={
            "version": next_version,
            "filename": safe_filename,
            "size_bytes": size_bytes,
            "sha256": sha256_digest,
        },
    )
    return DocumentVersion.from_doc(version_raw)


def list_document_versions(
    db: Database[dict[str, Any]],
    *,
    user: User,
    document_id: str,
) -> list[DocumentVersion]:
    doc = get_active_document_or_404(db, document_id)
    require_can_view(db, user, doc)
    rows = list(db["document_versions"].find({"document_id": doc.id}).sort("version_number", DESCENDING))
    if not rows:
        return [
            DocumentVersion(
                id=doc.id,
                document_id=doc.id,
                version_number=doc.current_version,
                original_filename=doc.original_filename,
                storage_key=doc.storage_key,
                content_type=doc.content_type,
                size_bytes=doc.size_bytes,
                sha256_digest=doc.sha256_digest,
                uploaded_by_user_id=doc.owner_id,
                uploaded_by_email="owner",
                comment="Initial upload",
                created_at=doc.created_at,
            )
        ]
    return [DocumentVersion.from_doc(r) for r in rows]


def share_document(
    db: Database[dict[str, Any]],
    *,
    actor: User,
    document_id: str,
    target_email: str,
    permission: str,
    expires_at: datetime | str | None = None,
    expires_in_hours: int | float | None = None,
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

    parsed_expiry = parse_share_expiry(expires_at=expires_at, expires_in_hours=expires_in_hours)

    clean_target_email = normalize_email(target_email)
    target_raw = db["users"].find_one({"email": clean_target_email})
    if target_raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found")
    target_user = User.from_doc(target_raw)

    if target_user.id == doc.owner_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot share document with its own owner")

    now = utcnow()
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
        "expires_at": parsed_expiry,
        "updated_at": None,
        "revoked_at": None,
        "revoked_by_user_id": None,
    }
    db["document_shares"].insert_one(share_raw)
    share = DocumentShare.from_doc(share_raw, shared_with_user=target_user, document=doc)

    details: dict[str, Any] = {"share_id": share.id}
    if parsed_expiry is not None:
        details["expires_at"] = parsed_expiry.isoformat()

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
        details=details,
    )
    return share


def update_share(
    db: Database[dict[str, Any]],
    *,
    actor: User,
    document_id: str,
    share_id: str,
    permission: str | None = None,
    expires_at: datetime | str | None = None,
    expires_in_hours: int | float | None = None,
    clear_expiry: bool = False,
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
            details={"attempted_action": "SHARE_UPDATE"},
        )
        raise

    share_raw = db["document_shares"].find_one({"_id": share_id, "document_id": doc.id, "revoked_at": None})
    if share_raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active share not found")

    target_raw = db["users"].find_one({"_id": share_raw["shared_with_user_id"]})
    target_user = User.from_doc(target_raw) if target_raw else None

    updates: dict[str, Any] = {"updated_at": utcnow()}
    new_perm = str(share_raw["permission"])
    if permission is not None:
        clean_perm = permission.strip().lower()
        if clean_perm not in VALID_SHARE_PERMISSIONS:
            raise HTTPException(status_code=400, detail="Permission must be 'view' or 'download'")
        if clean_perm != share_raw["permission"]:
            # Rotate token on permission change
            updates["share_token"] = secrets.token_urlsafe(32)
        updates["permission"] = clean_perm
        new_perm = clean_perm

    if clear_expiry:
        updates["expires_at"] = None
    elif expires_at is not None or expires_in_hours is not None:
        updates["expires_at"] = parse_share_expiry(expires_at=expires_at, expires_in_hours=expires_in_hours)

    db["document_shares"].update_one({"_id": share_id}, {"$set": updates, "$unset": {"expired_audited_at": ""}})
    updated_raw = db["document_shares"].find_one({"_id": share_id})
    assert updated_raw is not None
    updated_share = DocumentShare.from_doc(updated_raw, shared_with_user=target_user, document=doc)

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="SHARE_UPDATED",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=share_raw["shared_with_user_id"],
        target_email=target_user.email if target_user else "unknown",
        permission=new_perm,
        ip_address=ip,
        details={
            "share_id": share_id,
            "expires_at": updated_share.expires_at.isoformat() if updated_share.expires_at else None,
        },
    )
    return updated_share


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
    # Delete all version blobs plus primary key
    blob_keys = {doc.storage_key}
    for ver in db["document_versions"].find({"document_id": doc.id}, {"storage_key": 1}):
        blob_keys.add(ver["storage_key"])
    for key in blob_keys:
        delete_blob(key, db=db, storage_dir=storage_dir)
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

    now = utcnow()
    shared: list[dict[str, Any]] = []
    for share_raw in active_shares:
        expires_at = share_raw.get("expires_at")
        if expires_at is not None and as_utc(expires_at) <= now:
            continue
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


def get_document_shares(
    db: Database[dict[str, Any]],
    doc: Document,
    *,
    include_expired: bool = False,
) -> list[DocumentShare]:
    shares_raw = list(
        db["document_shares"]
        .find({"document_id": doc.id, "revoked_at": None})
        .sort("created_at", DESCENDING)
    )
    now = utcnow()
    result: list[DocumentShare] = []
    for share_raw in shares_raw:
        expires_at = share_raw.get("expires_at")
        if not include_expired and expires_at is not None and as_utc(expires_at) <= now:
            continue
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

    is_wrong_user = share_raw["shared_with_user_id"] != user.id
    is_revoked = share_raw.get("revoked_at") is not None
    expires_at = share_raw.get("expires_at")
    is_expired = expires_at is not None and as_utc(expires_at) <= utcnow()

    if is_wrong_user or is_revoked or is_expired:
        if is_expired and not is_wrong_user and not is_revoked:
            db["document_shares"].find_one_and_update(
                {"_id": share_raw["_id"], "expired_audited_at": {"$exists": False}},
                {"$set": {"expired_audited_at": utcnow()}},
            )
            record_audit(
                db,
                actor_id=user.id,
                actor_email=user.email,
                action="SHARE_EXPIRED",
                document_id=doc.id,
                document_title=doc.title,
                target_user_id=user.id,
                target_email=user.email,
                permission=share_raw.get("permission"),
                ip_address=ip,
                details={"share_id": share_raw["_id"]},
            )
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
                "revoked": is_revoked,
                "expired": is_expired,
            },
        )
        detail = (
            "Access denied: this share link has expired"
            if is_expired and not is_wrong_user
            else "Access denied: this share link is revoked or not assigned to your account"
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)
    return doc, DocumentShare.from_doc(share_raw, shared_with_user=user, document=doc)


def _resolve_target_blob(
    db: Database[dict[str, Any]],
    doc: Document,
    version_number: int | None,
) -> tuple[str, str, str, int, str, int]:
    if version_number is None:
        return (
            doc.storage_key,
            doc.original_filename,
            doc.content_type,
            doc.size_bytes,
            doc.sha256_digest,
            doc.current_version,
        )

    ver_raw = db["document_versions"].find_one({"document_id": doc.id, "version_number": version_number})
    if ver_raw is None:
        if version_number == 1 and doc.current_version == 1:
            return (
                doc.storage_key,
                doc.original_filename,
                doc.content_type,
                doc.size_bytes,
                doc.sha256_digest,
                1,
            )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document version not found")
    ver = DocumentVersion.from_doc(ver_raw)
    return (
        ver.storage_key,
        ver.original_filename,
        ver.content_type,
        ver.size_bytes,
        ver.sha256_digest,
        ver.version_number,
    )


def prepare_view_response(
    db: Database[dict[str, Any]],
    *,
    user: User,
    document_id: str,
    version_number: int | None = None,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Response:
    doc = get_active_document_or_404(db, document_id)
    try:
        perm = require_can_view(db, user, doc)
    except HTTPException as exc:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "VIEW", "reason": str(exc.detail)},
        )
        raise

    storage_key, orig_name, content_type, size_bytes, sha256_digest, ver_num = _resolve_target_blob(
        db, doc, version_number
    )
    raw_bytes = read_blob_bytes(storage_key, db=db, storage_dir=storage_dir)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="VIEW",
        document_id=doc.id,
        document_title=doc.title,
        permission=perm,
        ip_address=ip,
        details={"version": ver_num},
    )

    ext = Path(orig_name).suffix.lower()
    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition_header("inline", orig_name),
    }

    if ext in ACTIVE_HTML_OR_SVG_EXTS or content_type in ("text/html", "image/svg+xml", "application/xhtml+xml"):
        text_preview = raw_bytes[:524288].decode("utf-8", errors="replace")
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=text_preview, media_type="text/plain; charset=utf-8", headers=headers)

    if ext in SAFE_INLINE_TEXT_EXTS or content_type.startswith("text/") or content_type == "application/json":
        text_preview = raw_bytes[:1_048_576].decode("utf-8", errors="replace")
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=text_preview, media_type="text/plain; charset=utf-8", headers=headers)

    if content_type == "application/pdf" or ext == ".pdf":
        return Response(content=raw_bytes, media_type="application/pdf", headers=headers)

    if content_type in SAFE_INLINE_IMAGE_TYPES:
        headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return Response(content=raw_bytes, media_type=content_type, headers=headers)

    summary = (
        f"TrustVault Safe Preview\n"
        f"Title: {doc.title} (v{ver_num})\n"
        f"Filename: {orig_name}\n"
        f"Content-Type: {content_type}\n"
        f"Size: {size_bytes} bytes\n"
        f"SHA-256: {sha256_digest}\n\n"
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
    version_number: int | None = None,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Response:
    doc = get_active_document_or_404(db, document_id)
    try:
        perm = require_can_download(db, user, doc)
    except HTTPException as exc:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "DOWNLOAD", "reason": str(exc.detail)},
        )
        raise

    storage_key, orig_name, _ctype, _size, _digest, ver_num = _resolve_target_blob(db, doc, version_number)
    raw_bytes = read_blob_bytes(storage_key, db=db, storage_dir=storage_dir)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="DOWNLOAD",
        document_id=doc.id,
        document_title=doc.title,
        permission=perm,
        ip_address=ip,
        details={"version": ver_num},
    )

    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": content_disposition_header("attachment", orig_name),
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
