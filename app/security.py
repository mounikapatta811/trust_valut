from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from datetime import timedelta
from typing import Any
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


def create_server_session(
    db: Database[dict[str, Any]],
    user: User,
    request: Request,
) -> tuple[str, UserSession]:
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    now = utcnow()
    session_doc = {
        "_id": new_uuid(),
        "token_hash": hash_token(raw_token),
        "csrf_token": csrf_token,
        "user_id": user.id,
        "created_at": now,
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
    if as_utc(session_obj.expires_at) <= utcnow():
        return None
    return session_obj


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
