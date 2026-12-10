from __future__ import annotations

import hashlib
import hmac
import math
import mimetypes
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.audit import record_audit, verify_audit_chain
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
from app.mfa import (
    build_qr_svg_data_uri,
    create_mfa_challenge,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_recovery_codes,
    generate_totp_secret,
    lookup_active_mfa_challenge,
    mark_mfa_challenge_used,
    verify_and_consume_recovery_code,
    verify_totp_code,
)
from app.models import (
    DEFAULT_NOTIFICATION_PREFS,
    AuditLog,
    Document,
    DocumentShare,
    DocumentVersion,
    User,
    UserSession,
    as_utc,
    new_uuid,
    utcnow,
)
from app.notifications import (
    notify_access_revoked,
    notify_permission_changed,
    notify_share_expiring,
    notify_share_granted,
    notify_suspicious_login,
    notify_version_uploaded,
)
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


def parse_tags(raw_tags: str | list[str] | None) -> list[str]:
    if raw_tags is None:
        return []
    items = raw_tags.split(",") if isinstance(raw_tags, str) else raw_tags
    seen: list[str] = []
    for item in items:
        clean = item.strip().lower()[:40]
        if clean and clean not in seen:
            seen.append(clean)
        if len(seen) >= 15:
            break
    return seen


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
        "is_active": True,
        "deactivated_at": None,
        "mfa_enabled": False,
        "mfa_secret_enc": None,
        "mfa_pending_secret_enc": None,
        "mfa_recovery_hashes": [],
        "notification_prefs": dict(DEFAULT_NOTIFICATION_PREFS),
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


def _verify_user_mfa_code(db: Database[dict[str, Any]], user: User, code: str) -> str | None:
    """Verify TOTP or single-use recovery code. Returns 'totp' | 'recovery' | None."""
    if not user.mfa_secret_enc:
        return None
    secret = decrypt_mfa_secret(user.mfa_secret_enc)
    if verify_totp_code(secret, code):
        return "totp"
    if verify_and_consume_recovery_code(db, user, code):
        return "recovery"
    return None


def _finalize_authenticated_login(
    db: Database[dict[str, Any]],
    request: Request,
    user: User,
) -> tuple[User, str, UserSession]:
    ip = client_ip(request)
    # Detect login from unseen IP if user already has prior sessions
    if ip:
        prior_sessions = list(db["sessions"].find({"user_id": user.id}, {"ip_address": 1}).limit(50))
        known_ips = {s.get("ip_address") for s in prior_sessions if s.get("ip_address")}
        if known_ips and ip not in known_ips:
            notify_suspicious_login(
                db,
                user=user,
                reason=f"Sign-in from unrecognized IP address ({ip})",
                ip_address=ip,
            )

    clear_login_failures(db, email=user.email)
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


def authenticate_user(
    db: Database[dict[str, Any]],
    request: Request,
    *,
    email: str,
    password: str,
    mfa_code: str | None = None,
    next_url: str = "/documents",
) -> dict[str, Any]:
    """
    Authenticate credentials and enforce MFA if enabled.
    Returns either:
      {"mfa_required": False, "user": User, "token": str, "session": UserSession}
      {"mfa_required": True, "mfa_token": str, "user": User}
    """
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
            if user is not None:
                notify_suspicious_login(
                    db,
                    user=user,
                    reason="Account temporarily locked due to repeated failed login attempts",
                    ip_address=ip,
                )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if not user.is_active:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="ACCESS_DENIED",
            ip_address=ip,
            details={"attempted_action": "LOGIN_DEACTIVATED"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been deactivated",
        )

    if user.mfa_enabled:
        if mfa_code:
            method = _verify_user_mfa_code(db, user, mfa_code)
            if method is None:
                record_failed_login(db, email=user.email, ip=ip)
                record_audit(
                    db,
                    actor_id=user.id,
                    actor_email=user.email,
                    action="MFA_FAILED",
                    ip_address=ip,
                )
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code")
            record_audit(
                db,
                actor_id=user.id,
                actor_email=user.email,
                action="MFA_RECOVERY_USED" if method == "recovery" else "MFA_VERIFIED",
                ip_address=ip,
            )
            u, tok, sess = _finalize_authenticated_login(db, request, user)
            return {"mfa_required": False, "user": u, "token": tok, "session": sess}

        mfa_token = create_mfa_challenge(db, user, next_url=next_url)
        return {"mfa_required": True, "mfa_token": mfa_token, "user": user}

    u, tok, sess = _finalize_authenticated_login(db, request, user)
    return {"mfa_required": False, "user": u, "token": tok, "session": sess}


def complete_mfa_login(
    db: Database[dict[str, Any]],
    request: Request,
    *,
    mfa_token: str,
    code: str,
) -> tuple[User, str, UserSession, str]:
    ip = client_ip(request)
    challenge = lookup_active_mfa_challenge(db, mfa_token)
    if challenge is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired MFA challenge")

    raw_user = db["users"].find_one({"_id": challenge["user_id"]})
    if raw_user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    user = User.from_doc(raw_user)
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This account has been deactivated")

    check_login_rate_limit(db, email=user.email, ip=ip)
    method = _verify_user_mfa_code(db, user, code)
    if method is None:
        record_failed_login(db, email=user.email, ip=ip)
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="MFA_FAILED",
            ip_address=ip,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP or recovery code")

    if not mark_mfa_challenge_used(db, challenge["_id"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA challenge already used")

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="MFA_RECOVERY_USED" if method == "recovery" else "MFA_VERIFIED",
        ip_address=ip,
    )
    u, tok, sess = _finalize_authenticated_login(db, request, user)
    return u, tok, sess, str(challenge.get("next_url") or "/documents")


def begin_mfa_setup(db: Database[dict[str, Any]], user: User) -> dict[str, str]:
    secret = generate_totp_secret()
    db["users"].update_one(
        {"_id": user.id},
        {"$set": {"mfa_pending_secret_enc": encrypt_mfa_secret(secret)}},
    )
    return {
        "secret": secret,
        "qr_svg_data_uri": build_qr_svg_data_uri(secret, user.email),
    }


def enable_mfa(
    db: Database[dict[str, Any]],
    user: User,
    *,
    code: str,
    ip: str | None = None,
) -> list[str]:
    if not user.mfa_pending_secret_enc:
        raise HTTPException(status_code=400, detail="MFA setup has not been started")
    secret = decrypt_mfa_secret(user.mfa_pending_secret_enc)
    if not verify_totp_code(secret, code):
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="MFA_FAILED",
            ip_address=ip,
            details={"stage": "enrollment"},
        )
        raise HTTPException(status_code=400, detail="Invalid 6-digit verification code")

    plain_codes, hashed_codes = generate_recovery_codes(8)
    db["users"].update_one(
        {"_id": user.id},
        {
            "$set": {
                "mfa_enabled": True,
                "mfa_secret_enc": user.mfa_pending_secret_enc,
                "mfa_pending_secret_enc": None,
                "mfa_recovery_hashes": hashed_codes,
            }
        },
    )
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="MFA_ENABLED",
        ip_address=ip,
    )
    return plain_codes


def disable_mfa(
    db: Database[dict[str, Any]],
    user: User,
    *,
    current_password: str,
    code: str,
    ip: str | None = None,
) -> None:
    if not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not currently enabled")
    if not verify_password(current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if _verify_user_mfa_code(db, user, code) is None:
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="MFA_FAILED",
            ip_address=ip,
            details={"stage": "disable"},
        )
        raise HTTPException(status_code=401, detail="Invalid MFA or recovery code")

    db["users"].update_one(
        {"_id": user.id},
        {
            "$set": {
                "mfa_enabled": False,
                "mfa_secret_enc": None,
                "mfa_pending_secret_enc": None,
                "mfa_recovery_hashes": [],
            }
        },
    )
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="MFA_DISABLED",
        ip_address=ip,
    )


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


def revoke_single_session(
    db: Database[dict[str, Any]],
    *,
    user: User,
    session_id: str,
    ip: str | None = None,
) -> None:
    target = db["sessions"].find_one({"_id": session_id, "revoked_at": None})
    if target is None:
        raise HTTPException(status_code=404, detail="Active session not found")
    if target["user_id"] != user.id:
        raise HTTPException(status_code=403, detail="Cannot revoke another user's session")

    db["sessions"].update_one(
        {"_id": session_id},
        {"$set": {"revoked_at": utcnow(), "revoked_reason": "user_session_revoke"}},
    )
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="SESSION_REVOKED",
        ip_address=ip,
        details={"revoked_session_id": session_id},
    )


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
        return

    user = User.from_doc(raw_user)
    if not user.is_active:
        return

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


# --- Phase 7: Account Profile, Password Change, Export, Deactivation ---

def update_user_profile(
    db: Database[dict[str, Any]],
    user: User,
    *,
    full_name: str,
    ip: str | None = None,
) -> User:
    clean_name = full_name.strip()
    if len(clean_name) < 2:
        raise HTTPException(status_code=400, detail="Full name must be at least 2 characters")
    db["users"].update_one({"_id": user.id}, {"$set": {"full_name": clean_name[:120]}})
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="PROFILE_UPDATED",
        ip_address=ip,
    )
    updated = db["users"].find_one({"_id": user.id})
    assert updated is not None
    return User.from_doc(updated)


def update_notification_preferences(
    db: Database[dict[str, Any]],
    user: User,
    *,
    prefs: dict[str, bool],
    ip: str | None = None,
) -> dict[str, bool]:
    merged = dict(DEFAULT_NOTIFICATION_PREFS)
    for k in merged:
        if k in prefs:
            merged[k] = bool(prefs[k])
    db["users"].update_one({"_id": user.id}, {"$set": {"notification_prefs": merged}})
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="NOTIFICATION_PREFS_UPDATED",
        ip_address=ip,
    )
    return merged


def change_user_password(
    db: Database[dict[str, Any]],
    user: User,
    *,
    current_session_id: str,
    current_password: str,
    new_password: str,
    ip: str | None = None,
) -> None:
    if not verify_password(current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if len(new_password) < 8:
        raise HTTPException(status_code=400, detail="New password must be at least 8 characters")
    if verify_password(new_password, user.password_hash):
        raise HTTPException(status_code=400, detail="New password must differ from current password")

    db["users"].update_one({"_id": user.id}, {"$set": {"password_hash": hash_password(new_password)}})
    # Revoke all OTHER sessions on password change
    db["sessions"].update_many(
        {"user_id": user.id, "_id": {"$ne": current_session_id}, "revoked_at": None},
        {"$set": {"revoked_at": utcnow(), "revoked_reason": "password_changed"}},
    )
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="PASSWORD_CHANGED",
        ip_address=ip,
    )


def export_user_data(
    db: Database[dict[str, Any]],
    user: User,
    *,
    ip: str | None = None,
) -> dict[str, Any]:
    """Export strictly this user's own account metadata, documents metadata, shares, and visible audit logs."""
    owned_docs = [
        Document.from_doc(d)
        for d in db["documents"]
        .find({"owner_id": user.id, "permanently_deleted_at": None})
        .sort("created_at", DESCENDING)
    ]
    owned_ids = [d.id for d in owned_docs]

    shares_on_owned = []
    if owned_ids:
        for s in db["document_shares"].find({"document_id": {"$in": owned_ids}}):
            rec_raw = db["users"].find_one({"_id": s["shared_with_user_id"]}, {"email": 1})
            shares_on_owned.append(
                {
                    "share_id": s["_id"],
                    "document_id": s["document_id"],
                    "shared_with_email": rec_raw["email"] if rec_raw else "unknown",
                    "permission": s["permission"],
                    "created_at": as_utc(s["created_at"]).isoformat(),
                    "expires_at": as_utc(s["expires_at"]).isoformat() if s.get("expires_at") else None,
                    "revoked_at": as_utc(s["revoked_at"]).isoformat() if s.get("revoked_at") else None,
                }
            )

    shared_with_me = []
    for item in list_user_documents(db, user)["shared"]:
        d = item["document"]
        shared_with_me.append(
            {
                "document_id": d.id,
                "title": d.title,
                "original_filename": d.original_filename,
                "owner_email": item["owner"].email,
                "permission": item["permission"],
                "current_version": d.current_version,
            }
        )

    audit_entries = list_audit_logs_for_user(db, user, limit=1000)
    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="DATA_EXPORT",
        ip_address=ip,
        details={"owned_documents": len(owned_docs), "audit_entries": len(audit_entries)},
    )

    return {
        "exported_at": utcnow().isoformat(),
        "account": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "mfa_enabled": user.mfa_enabled,
            "notification_prefs": user.notification_prefs,
            "created_at": user.created_at.isoformat(),
        },
        "owned_documents": [
            {
                "id": d.id,
                "title": d.title,
                "original_filename": d.original_filename,
                "content_type": d.content_type,
                "size_bytes": d.size_bytes,
                "sha256_digest": d.sha256_digest,
                "current_version": d.current_version,
                "category": d.category,
                "tags": d.tags,
                "created_at": d.created_at.isoformat(),
                "deleted_at": d.deleted_at.isoformat() if d.deleted_at else None,
            }
            for d in owned_docs
        ],
        "shares_granted": shares_on_owned,
        "shared_with_me": shared_with_me,
        "audit_logs": [
            {
                "seq": e.seq,
                "action": e.action,
                "actor_email": e.actor_email,
                "document_id": e.document_id,
                "document_title": e.document_title,
                "target_email": e.target_email,
                "permission": e.permission,
                "created_at": e.created_at,
                "entry_hash": e.entry_hash,
            }
            for e in audit_entries
        ],
    }


def deactivate_account(
    db: Database[dict[str, Any]],
    user: User,
    *,
    current_password: str,
    mfa_code: str | None = None,
    ip: str | None = None,
) -> None:
    if not verify_password(current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if user.mfa_enabled:
        if not mfa_code or _verify_user_mfa_code(db, user, mfa_code) is None:
            raise HTTPException(status_code=401, detail="Valid MFA code required to deactivate account")

    now = utcnow()
    db["users"].update_one(
        {"_id": user.id},
        {"$set": {"is_active": False, "deactivated_at": now}},
    )
    revoke_all_user_sessions(db, user.id, reason="account_deactivated")

    # Revoke all active shares granted by or to this user so no dangling access survives
    owned_doc_ids = [d["_id"] for d in db["documents"].find({"owner_id": user.id}, {"_id": 1})]
    db["document_shares"].update_many(
        {
            "revoked_at": None,
            "$or": [
                {"shared_with_user_id": user.id},
                {"granted_by_user_id": user.id},
                {"document_id": {"$in": owned_doc_ids}},
            ],
        },
        {"$set": {"revoked_at": now, "revoked_by_user_id": user.id}},
    )

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="ACCOUNT_DEACTIVATED",
        ip_address=ip,
        details={"owned_documents_preserved": len(owned_doc_ids)},
    )


# --- Documents, Versions, Search, Trash, Integrity ---

async def upload_document(
    db: Database[dict[str, Any]],
    *,
    owner: User,
    file: UploadFile,
    title: str | None = None,
    category: str | None = None,
    tags: str | list[str] | None = None,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Document:
    safe_filename = sanitize_filename(file.filename or "untitled.bin")
    doc_title = (title or "").strip() or safe_filename
    clean_category = (category or "").strip()[:60] or None
    clean_tags = parse_tags(tags)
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
        "tags": clean_tags,
        "category": clean_category,
        "created_at": now,
        "deleted_at": None,
        "deleted_by_user_id": None,
        "permanently_deleted_at": None,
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


def update_document_metadata(
    db: Database[dict[str, Any]],
    *,
    actor: User,
    document_id: str,
    title: str | None = None,
    category: str | None = None,
    tags: str | list[str] | None = None,
    ip: str | None = None,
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
            details={"attempted_action": "METADATA_UPDATE"},
        )
        raise

    updates: dict[str, Any] = {}
    if title is not None and title.strip():
        updates["title"] = title.strip()[:255]
    if category is not None:
        updates["category"] = category.strip()[:60] or None
    if tags is not None:
        updates["tags"] = parse_tags(tags)

    if updates:
        db["documents"].update_one({"_id": doc.id}, {"$set": updates})
        record_audit(
            db,
            actor_id=actor.id,
            actor_email=actor.email,
            action="DOCUMENT_UPDATED",
            document_id=doc.id,
            document_title=updates.get("title", doc.title),
            ip_address=ip,
            details={"fields": sorted(updates.keys())},
        )
    return get_active_document_or_404(db, document_id)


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

    # Notify active, unexpired shared recipients about the new version
    for share in get_document_shares(db, doc):
        if share.shared_with_user and share.shared_with_user.is_active:
            notify_version_uploaded(
                db,
                recipient=share.shared_with_user,
                uploader_email=actor.email,
                doc_id=doc.id,
                doc_title=doc.title,
                version_number=next_version,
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


def verify_document_integrity(
    db: Database[dict[str, Any]],
    *,
    user: User,
    document_id: str,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> dict[str, Any]:
    doc = get_active_document_or_404(db, document_id)
    require_can_view(db, user, doc)

    versions = list_document_versions(db, user=user, document_id=doc.id)
    results: list[dict[str, Any]] = []
    all_valid = True

    for ver in versions:
        try:
            raw_bytes = read_blob_bytes(ver.storage_key, db=db, storage_dir=storage_dir)
            actual = hashlib.sha256(raw_bytes).hexdigest()
            matched = hmac.compare_digest(actual, ver.sha256_digest)
        except Exception:
            actual = "missing"
            matched = False
        if not matched:
            all_valid = False
        results.append(
            {
                "version_number": ver.version_number,
                "expected_sha256": ver.sha256_digest,
                "actual_sha256": actual,
                "valid": matched,
                "uploaded_by_email": ver.uploaded_by_email,
            }
        )

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="INTEGRITY_VERIFIED" if all_valid else "INTEGRITY_CHECK_FAILED",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
        details={"versions_checked": len(results), "valid": all_valid},
    )
    return {
        "document_id": doc.id,
        "valid": all_valid,
        "versions": results,
    }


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

    if not target_user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target user account is deactivated")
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
    notify_share_granted(
        db,
        recipient=target_user,
        owner_email=actor.email,
        doc_id=doc.id,
        doc_title=doc.title,
        permission=clean_perm,
        expires_at_iso=parsed_expiry.isoformat() if parsed_expiry else None,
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
            updates["share_token"] = secrets.token_urlsafe(32)
        updates["permission"] = clean_perm
        new_perm = clean_perm

    if clear_expiry:
        updates["expires_at"] = None
    elif expires_at is not None or expires_in_hours is not None:
        updates["expires_at"] = parse_share_expiry(expires_at=expires_at, expires_in_hours=expires_in_hours)

    db["document_shares"].update_one(
        {"_id": share_id},
        {"$set": updates, "$unset": {"expired_audited_at": "", "expiring_notified_at": ""}},
    )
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
    if target_user is not None:
        notify_permission_changed(
            db,
            recipient=target_user,
            owner_email=actor.email,
            doc_id=doc.id,
            doc_title=doc.title,
            permission=new_perm,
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
    target_user = User.from_doc(target_raw) if target_raw else None
    target_email = target_user.email if target_user else "unknown"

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
    if target_user is not None:
        notify_access_revoked(
            db,
            recipient=target_user,
            owner_email=actor.email,
            doc_id=doc.id,
            doc_title=doc.title,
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
    """Move document to Trash (revokes active shares and blocks access, retains blobs for restore)."""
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
    db["documents"].update_one(
        {"_id": doc.id},
        {"$set": {"deleted_at": now, "deleted_by_user_id": actor.id}},
    )
    db["document_shares"].update_many(
        {"document_id": doc.id, "revoked_at": None},
        {"$set": {"revoked_at": now, "revoked_by_user_id": actor.id}},
    )
    doc.deleted_at = now
    doc.deleted_by_user_id = actor.id

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="DELETE",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
        details={"filename": doc.original_filename, "moved_to_trash": True},
    )
    return doc


def list_trash_documents(db: Database[dict[str, Any]], user: User) -> list[Document]:
    query: dict[str, Any] = {
        "deleted_at": {"$ne": None},
        "permanently_deleted_at": None,
    }
    if user.role != PERM_ADMIN:
        query["owner_id"] = user.id
    rows = list(db["documents"].find(query).sort("deleted_at", DESCENDING))
    return [Document.from_doc(r) for r in rows]


def restore_document(
    db: Database[dict[str, Any]],
    *,
    actor: User,
    document_id: str,
    ip: str | None = None,
) -> Document:
    raw = db["documents"].find_one({"_id": document_id, "permanently_deleted_at": None})
    if raw is None or raw.get("deleted_at") is None:
        raise HTTPException(status_code=404, detail="Trashed document not found")
    doc = Document.from_doc(raw)
    if doc.owner_id != actor.id and actor.role != PERM_ADMIN:
        record_audit(
            db,
            actor_id=actor.id,
            actor_email=actor.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "RESTORE"},
        )
        raise HTTPException(status_code=403, detail="Only the document owner or an admin can restore this document")

    db["documents"].update_one(
        {"_id": doc.id},
        {"$set": {"deleted_at": None, "deleted_by_user_id": None}},
    )
    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="RESTORE",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
    )
    return get_active_document_or_404(db, doc.id)


def permanently_delete_document(
    db: Database[dict[str, Any]],
    *,
    actor: User,
    document_id: str,
    ip: str | None = None,
    storage_dir: Path | None = None,
) -> Document:
    raw = db["documents"].find_one({"_id": document_id, "permanently_deleted_at": None})
    if raw is None:
        raise HTTPException(status_code=404, detail="Document not found")
    doc = Document.from_doc(raw)
    if doc.owner_id != actor.id and actor.role != PERM_ADMIN:
        record_audit(
            db,
            actor_id=actor.id,
            actor_email=actor.email,
            action="ACCESS_DENIED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={"attempted_action": "PERMANENT_DELETE"},
        )
        raise HTTPException(
            status_code=403,
            detail="Only the document owner or an admin can permanently delete this document",
        )

    now = utcnow()
    db["documents"].update_one(
        {"_id": doc.id},
        {"$set": {"deleted_at": doc.deleted_at or now, "permanently_deleted_at": now}},
    )
    db["document_shares"].update_many(
        {"document_id": doc.id, "revoked_at": None},
        {"$set": {"revoked_at": now, "revoked_by_user_id": actor.id}},
    )

    blob_keys = {doc.storage_key}
    for ver in db["document_versions"].find({"document_id": doc.id}, {"storage_key": 1}):
        blob_keys.add(ver["storage_key"])
    for key in blob_keys:
        delete_blob(key, db=db, storage_dir=storage_dir)

    record_audit(
        db,
        actor_id=actor.id,
        actor_email=actor.email,
        action="PERMANENT_DELETE",
        document_id=doc.id,
        document_title=doc.title,
        ip_address=ip,
        details={"blobs_purged": len(blob_keys)},
    )
    doc.permanently_deleted_at = now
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


def search_documents(
    db: Database[dict[str, Any]],
    user: User,
    *,
    scope: str = "all",
    q: str = "",
    category: str = "",
    tag: str = "",
    owner_email: str = "",
    file_type: str = "",
    permission: str = "",
    date_from: str = "",
    date_to: str = "",
    sort: str = "newest",
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """
    Search & filter documents strictly within what the authenticated user is authorized to see.
    Never leaks existence or metadata of unshared documents owned by other users.
    """
    base = list_user_documents(db, user)
    candidates: list[dict[str, Any]] = []

    if scope in ("all", "owned"):
        for d in base["owned"]:
            candidates.append(
                {
                    "document": d,
                    "owner_email": user.email,
                    "permission": "owner",
                    "share": None,
                }
            )
    if scope in ("all", "shared"):
        for item in base["shared"]:
            candidates.append(
                {
                    "document": item["document"],
                    "owner_email": item["owner"].email,
                    "permission": item["permission"],
                    "share": item["share"],
                }
            )

    q_clean = q.strip().lower()
    cat_clean = category.strip().lower()
    tag_clean = tag.strip().lower()
    owner_clean = owner_email.strip().lower()
    ftype_clean = file_type.strip().lower()
    perm_clean = permission.strip().lower()

    dt_from: datetime | None = None
    dt_to: datetime | None = None
    if date_from.strip():
        try:
            dt_from = as_utc(datetime.fromisoformat(date_from.strip()))
        except ValueError:
            dt_from = None
    if date_to.strip():
        try:
            parsed_to = as_utc(datetime.fromisoformat(date_to.strip()))
            if len(date_to.strip()) == 10:
                parsed_to = parsed_to + timedelta(days=1)
            dt_to = parsed_to
        except ValueError:
            dt_to = None

    filtered: list[dict[str, Any]] = []
    for item in candidates:
        doc: Document = item["document"]
        if q_clean and q_clean not in doc.title.lower() and q_clean not in doc.original_filename.lower():
            continue
        if cat_clean and (doc.category or "").lower() != cat_clean:
            continue
        if tag_clean and tag_clean not in [t.lower() for t in doc.tags]:
            continue
        if owner_clean and owner_clean not in item["owner_email"].lower():
            continue
        if ftype_clean:
            ext = Path(doc.original_filename).suffix.lower()
            if ftype_clean not in doc.content_type.lower() and ftype_clean != ext and ftype_clean != ext.lstrip("."):
                continue
        if perm_clean and item["permission"] != perm_clean:
            continue
        if dt_from is not None and doc.created_at < dt_from:
            continue
        if dt_to is not None and doc.created_at > dt_to:
            continue
        filtered.append(item)

    if sort == "oldest":
        filtered.sort(key=lambda x: x["document"].created_at)
    elif sort == "filename":
        filtered.sort(key=lambda x: x["document"].original_filename.lower())
    else:
        filtered.sort(key=lambda x: x["document"].created_at, reverse=True)

    safe_size = max(1, min(100, int(page_size)))
    total = len(filtered)
    total_pages = max(1, math.ceil(total / safe_size))
    safe_page = max(1, min(total_pages, int(page)))
    start = (safe_page - 1) * safe_size
    items = filtered[start : start + safe_size]

    return {
        "items": items,
        "total": total,
        "page": safe_page,
        "page_size": safe_size,
        "total_pages": total_pages,
    }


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


def check_and_notify_expiring_shares(db: Database[dict[str, Any]], *, window_hours: int | None = None) -> int:
    """Find active shares expiring within window_hours and send one warning notification per share."""
    hours = window_hours if window_hours is not None else settings.share_expiring_soon_hours
    now = utcnow()
    cutoff = now + timedelta(hours=hours)
    soon_shares = list(
        db["document_shares"].find(
            {
                "revoked_at": None,
                "expires_at": {"$gt": now, "$lte": cutoff},
                "expiring_notified_at": {"$exists": False},
            }
        )
    )
    notified = 0
    for share_raw in soon_shares:
        doc_raw = db["documents"].find_one({"_id": share_raw["document_id"], "deleted_at": None})
        rec_raw = db["users"].find_one({"_id": share_raw["shared_with_user_id"]})
        if not doc_raw or not rec_raw:
            continue
        marked = db["document_shares"].find_one_and_update(
            {"_id": share_raw["_id"], "expiring_notified_at": {"$exists": False}},
            {"$set": {"expiring_notified_at": now}},
        )
        if marked is None:
            continue
        rec_user = User.from_doc(rec_raw)
        if rec_user.is_active:
            notify_share_expiring(
                db,
                recipient=rec_user,
                doc_id=doc_raw["_id"],
                doc_title=doc_raw["title"],
                expires_at_iso=as_utc(share_raw["expires_at"]).isoformat(),
            )
            notified += 1
    return notified


def get_security_dashboard(
    db: Database[dict[str, Any]],
    user: User,
    *,
    current_session_id: str,
) -> dict[str, Any]:
    check_and_notify_expiring_shares(db)
    now = utcnow()
    soon_cutoff = now + timedelta(hours=settings.share_expiring_soon_hours)

    # User's own active sessions (never exposing token_hash / csrf_token)
    active_sessions = []
    for s in db["sessions"].find({"user_id": user.id, "revoked_at": None}).sort("created_at", DESCENDING):
        if as_utc(s["expires_at"]) <= now:
            continue
        active_sessions.append(
            {
                "id": s["_id"],
                "created_at": as_utc(s["created_at"]),
                "last_seen_at": as_utc(s["last_seen_at"]) if s.get("last_seen_at") else None,
                "expires_at": as_utc(s["expires_at"]),
                "ip_address": s.get("ip_address") or "unknown",
                "user_agent": s.get("user_agent") or "unknown",
                "is_current": s["_id"] == current_session_id,
            }
        )

    owned_docs = list(db["documents"].find({"owner_id": user.id, "deleted_at": None}))
    owned_doc_ids = [d["_id"] for d in owned_docs]
    doc_titles = {d["_id"]: d["title"] for d in owned_docs}

    active_shares: list[dict[str, Any]] = []
    expiring_shares: list[dict[str, Any]] = []
    if owned_doc_ids:
        for sh in db["document_shares"].find({"document_id": {"$in": owned_doc_ids}, "revoked_at": None}):
            exp = as_utc(sh["expires_at"]) if sh.get("expires_at") else None
            if exp is not None and exp <= now:
                continue
            rec_raw = db["users"].find_one({"_id": sh["shared_with_user_id"]}, {"email": 1})
            entry = {
                "share_id": sh["_id"],
                "document_id": sh["document_id"],
                "document_title": doc_titles.get(sh["document_id"], "Document"),
                "recipient_email": rec_raw["email"] if rec_raw else "unknown",
                "permission": sh["permission"],
                "created_at": as_utc(sh["created_at"]),
                "expires_at": exp,
            }
            active_shares.append(entry)
            if exp is not None and exp <= soon_cutoff:
                expiring_shares.append(entry)

    visible_audit = list_audit_logs_for_user(db, user, limit=100)
    account_activity = [
        e
        for e in visible_audit
        if e.action
        in (
            "LOGIN",
            "LOGIN_FAILED",
            "LOGIN_RATE_LIMITED",
            "ACCOUNT_LOCKED",
            "MFA_ENABLED",
            "MFA_DISABLED",
            "MFA_VERIFIED",
            "MFA_FAILED",
            "MFA_RECOVERY_USED",
            "PASSWORD_CHANGED",
            "PASSWORD_RESET_COMPLETED",
            "SESSION_REVOKED",
            "LOGOUT_ALL",
        )
    ][:20]
    doc_access_events = [e for e in visible_audit if e.action in ("VIEW", "DOWNLOAD", "UPLOAD", "VERSION_UPLOAD", "SHARE", "REVOKE")][:20]
    failed_logins = [e for e in visible_audit if e.action in ("LOGIN_FAILED", "MFA_FAILED", "LOGIN_RATE_LIMITED")]
    unauthorized_attempts = [e for e in visible_audit if e.action == "ACCESS_DENIED"][:20]

    notifications = list(db["notification_logs"].find({"user_id": user.id}).sort("created_at", DESCENDING).limit(20))
    chain_status = verify_audit_chain(db)

    admin_summary = None
    if user.role == PERM_ADMIN:
        admin_summary = {
            "total_users": db["users"].count_documents({}),
            "active_users": db["users"].count_documents({"is_active": True}),
            "total_active_documents": db["documents"].count_documents({"deleted_at": None}),
            "total_active_sessions": db["sessions"].count_documents({"revoked_at": None}),
            "total_audit_entries": db["audit_logs"].count_documents({}),
        }

    return {
        "active_sessions": active_sessions,
        "active_shares": active_shares,
        "expiring_shares": expiring_shares,
        "account_activity": account_activity,
        "doc_access_events": doc_access_events,
        "failed_login_count": len(failed_logins),
        "unauthorized_attempts": unauthorized_attempts,
        "audit_status": chain_status,
        "notifications": notifications,
        "mfa_enabled": user.mfa_enabled,
        "admin_summary": admin_summary,
    }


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


def _verify_served_checksum_or_abort(
    db: Database[dict[str, Any]],
    *,
    user: User,
    doc: Document,
    version_number: int,
    expected_sha256: str,
    raw_bytes: bytes,
    ip: str | None,
) -> None:
    actual = hashlib.sha256(raw_bytes).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256):
        record_audit(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="INTEGRITY_CHECK_FAILED",
            document_id=doc.id,
            document_title=doc.title,
            ip_address=ip,
            details={
                "version": version_number,
                "expected_sha256": expected_sha256,
                "actual_sha256": actual,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Document integrity check failed: checksum mismatch. File refused for safety.",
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
    _verify_served_checksum_or_abort(
        db,
        user=user,
        doc=doc,
        version_number=ver_num,
        expected_sha256=sha256_digest,
        raw_bytes=raw_bytes,
        ip=ip,
    )

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="VIEW",
        document_id=doc.id,
        document_title=doc.title,
        permission=perm,
        ip_address=ip,
        details={"version": ver_num, "integrity": "verified"},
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

    storage_key, orig_name, _ctype, _size, sha256_digest, ver_num = _resolve_target_blob(
        db, doc, version_number
    )
    raw_bytes = read_blob_bytes(storage_key, db=db, storage_dir=storage_dir)
    _verify_served_checksum_or_abort(
        db,
        user=user,
        doc=doc,
        version_number=ver_num,
        expected_sha256=sha256_digest,
        raw_bytes=raw_bytes,
        ip=ip,
    )

    record_audit(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="DOWNLOAD",
        document_id=doc.id,
        document_title=doc.title,
        permission=perm,
        ip_address=ip,
        details={"version": ver_num, "integrity": "verified"},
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
