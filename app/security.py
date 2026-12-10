from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import smtplib
from datetime import datetime, timedelta
from email.message import EmailMessage
from typing import Any, Callable
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request, status
from pymongo.database import Database

from app.config import settings
from app.models import User, UserSession, as_utc, new_uuid, utcnow

SESSION_COOKIE_NAME = "tv_session"
_ph = PasswordHasher()


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client:
        return request.client.host[:64]
    return None


# --- Phase 3: Persistent Login Rate Limiting & Brute-Force Protection ---

def _rate_keys(email: str, ip: str | None) -> list[tuple[str, int]]:
    keys: list[tuple[str, int]] = []
    if email:
        keys.append((f"email:{email}", settings.login_max_attempts))
    if ip:
        keys.append((f"ip:{ip}", settings.login_ip_max_attempts))
    return keys


def check_login_rate_limit(db: Database[dict[str, Any]], *, email: str, ip: str | None) -> None:
    now = utcnow()
    for key, _limit in _rate_keys(email, ip):
        doc = db["login_attempts"].find_one({"key": key})
        if doc is None:
            continue
        locked_until = doc.get("locked_until")
        if locked_until is not None and as_utc(locked_until) > now:
            retry_after = max(1, int((as_utc(locked_until) - now).total_seconds()))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Account/IP temporarily locked; try again later.",
                headers={"Retry-After": str(retry_after)},
            )


def record_failed_login(db: Database[dict[str, Any]], *, email: str, ip: str | None) -> bool:
    """Increment failure counters; returns True if lockout was triggered on this attempt."""
    now = utcnow()
    window_delta = timedelta(minutes=settings.login_window_minutes)
    lockout_delta = timedelta(minutes=settings.login_lockout_minutes)
    triggered_lockout = False

    for key, limit in _rate_keys(email, ip):
        doc = db["login_attempts"].find_one({"key": key})
        if doc is None or as_utc(doc["window_start"]) + window_delta <= now:
            new_count = 1
            locked_until = now + lockout_delta if new_count >= limit else None
            db["login_attempts"].update_one(
                {"key": key},
                {
                    "$set": {
                        "key": key,
                        "count": new_count,
                        "window_start": now,
                        "locked_until": locked_until,
                        "updated_at": now,
                    }
                },
                upsert=True,
            )
            if locked_until is not None:
                triggered_lockout = True
        else:
            new_count = int(doc.get("count", 0)) + 1
            locked_until = now + lockout_delta if new_count >= limit else doc.get("locked_until")
            db["login_attempts"].update_one(
                {"key": key},
                {"$set": {"count": new_count, "locked_until": locked_until, "updated_at": now}},
            )
            if new_count >= limit:
                triggered_lockout = True

    return triggered_lockout


def clear_login_failures(db: Database[dict[str, Any]], *, email: str) -> None:
    if email:
        db["login_attempts"].delete_one({"key": f"email:{email}"})


# --- Phase 3: Server-Side Sessions, Rotation, Idle Timeout, Logout-All ---

def create_server_session(
    db: Database[dict[str, Any]],
    user: User,
    request: Request,
) -> tuple[str, UserSession]:
    # Session rotation: revoke any prior session presented on the incoming request
    existing_raw = request.cookies.get(SESSION_COOKIE_NAME)
    now = utcnow()
    if existing_raw:
        db["sessions"].update_one(
            {"token_hash": hash_token(existing_raw), "revoked_at": None},
            {"$set": {"revoked_at": now, "revoked_reason": "rotated_on_login"}},
        )

    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    session_doc = {
        "_id": new_uuid(),
        "token_hash": hash_token(raw_token),
        "csrf_token": csrf_token,
        "user_id": user.id,
        "created_at": now,
        "last_seen_at": now,
        "expires_at": now + timedelta(hours=settings.session_ttl_hours),
        "revoked_at": None,
        "ip_address": client_ip(request),
        "user_agent": (request.headers.get("user-agent") or "")[:512] or None,
    }
    db["sessions"].insert_one(session_doc)
    return raw_token, UserSession.from_doc(session_doc)


def resolve_session_from_request(request: Request, db: Database[dict[str, Any]]) -> UserSession | None:
    raw_token: str | None = None
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
    if not raw_token:
        raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None

    token_digest = hash_token(raw_token)
    doc = db["sessions"].find_one({"token_hash": token_digest, "revoked_at": None})
    if doc is None:
        return None

    session_obj = UserSession.from_doc(doc)
    now = utcnow()
    if as_utc(session_obj.expires_at) <= now:
        db["sessions"].update_one(
            {"_id": session_obj.id, "revoked_at": None},
            {"$set": {"revoked_at": now, "revoked_reason": "expired"}},
        )
        return None

    if settings.session_idle_minutes > 0 and session_obj.last_seen_at is not None:
        idle_limit = timedelta(minutes=settings.session_idle_minutes)
        if as_utc(session_obj.last_seen_at) + idle_limit <= now:
            db["sessions"].update_one(
                {"_id": session_obj.id, "revoked_at": None},
                {"$set": {"revoked_at": now, "revoked_reason": "idle_timeout"}},
            )
            return None

    db["sessions"].update_one({"_id": session_obj.id}, {"$set": {"last_seen_at": now}})
    return session_obj


def revoke_all_user_sessions(db: Database[dict[str, Any]], user_id: str, *, reason: str = "logout_all") -> int:
    res = db["sessions"].update_many(
        {"user_id": user_id, "revoked_at": None},
        {"$set": {"revoked_at": utcnow(), "revoked_reason": reason}},
    )
    return int(res.modified_count)


# --- Phase 3: Password Reset Email Helper ---

def send_reset_email(
    recipient_email: str,
    reset_url: str,
    *,
    email_sender: Callable[[str, str, str], None] | None = None,
) -> None:
    subject = f"{settings.app_name} Password Reset"
    body = (
        f"You requested a password reset for your {settings.app_name} account.\n\n"
        f"Use this link within {settings.password_reset_ttl_minutes} minutes to set a new password:\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can safely ignore this message."
    )
    if email_sender is not None:
        email_sender(recipient_email, subject, body)
        return

    if not settings.smtp_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Password reset email is not configured on this server (SMTP_HOST not set).",
        )

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from or settings.smtp_user
    msg["To"] = recipient_email
    msg.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        if settings.smtp_use_tls:
            smtp.starttls()
        if settings.smtp_user and settings.smtp_password:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)


def verify_csrf_for_form(request: Request, session_row: UserSession, submitted_csrf: str | None) -> None:
    """Verify CSRF token for cookie-authenticated HTML form submissions."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return
    token = submitted_csrf or request.headers.get("x-csrf-token")
    if not token or not hmac.compare_digest(token, session_row.csrf_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")


def verify_same_origin_for_api(request: Request) -> None:
    """Block cross-site browser requests when using cookie-authenticated API endpoints."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
    if sec_fetch_site == "cross-site":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-site request blocked")
    origin = request.headers.get("origin")
    if origin:
        host = request.headers.get("host", "")
        expected_prefixes = (f"https://{host}", f"http://{host}")
        if host and not origin.startswith(expected_prefixes):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Origin mismatch")


def sanitize_filename(filename: str) -> str:
    base = os.path.basename(filename or "document.bin")
    cleaned = re.sub(r"[\x00-\x1f\x7f\"\\/;]+", "_", base).strip()
    if not cleaned or cleaned in (".", ".."):
        return "document.bin"
    return cleaned[:200]


def content_disposition_header(disposition: str, filename: str) -> str:
    safe_name = sanitize_filename(filename)
    ascii_fallback = re.sub(r"[^A-Za-z0-9._ -]", "_", safe_name) or "document.bin"
    encoded = quote(safe_name)
    return f"{disposition}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"
