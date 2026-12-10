from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import timedelta
from typing import Any

import pyotp
import segno
from cryptography.fernet import Fernet
from pymongo.database import Database

from app.config import settings
from app.models import User, as_utc, new_uuid, utcnow


def _mfa_fernet() -> Fernet:
    digest = hashlib.sha256(f"trustvault-mfa:{settings.secret_key}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_mfa_secret(secret: str) -> str:
    return _mfa_fernet().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_mfa_secret(token: str) -> str:
    return _mfa_fernet().decrypt(token.encode("utf-8")).decode("utf-8")


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_qr_svg_data_uri(secret: str, email: str) -> str:
    uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=settings.mfa_issuer_name)
    qr = segno.make(uri, error="M")
    return qr.svg_data_uri(scale=5, dark="#0b1020", light="#ffffff")


def verify_totp_code(secret: str, code: str) -> bool:
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))


def hash_recovery_code(code: str) -> str:
    normalized = code.strip().upper().replace("-", "").replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Return (plaintext_codes_for_one_time_display, sha256_hashes_for_storage)."""
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(5).upper()  # 10 hex chars
        formatted = f"{raw[:5]}-{raw[5:]}"
        plain_codes.append(formatted)
        hashed_codes.append(hash_recovery_code(formatted))
    return plain_codes, hashed_codes


def verify_and_consume_recovery_code(db: Database[dict[str, Any]], user: User, code: str) -> bool:
    """Verify recovery code against hashed list and remove atomically on single use."""
    candidate_hash = hash_recovery_code(code)
    matched_hash: str | None = None
    for stored_hash in user.mfa_recovery_hashes:
        if hmac.compare_digest(stored_hash, candidate_hash):
            matched_hash = stored_hash
            break
    if matched_hash is None:
        return False

    res = db["users"].update_one(
        {"_id": user.id, "mfa_recovery_hashes": matched_hash},
        {"$pull": {"mfa_recovery_hashes": matched_hash}},
    )
    return res.modified_count == 1


def create_mfa_challenge(
    db: Database[dict[str, Any]],
    user: User,
    *,
    next_url: str = "/documents",
) -> str:
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = utcnow()
    db["mfa_challenges"].insert_one(
        {
            "_id": new_uuid(),
            "token_hash": token_hash,
            "user_id": user.id,
            "next_url": next_url,
            "created_at": now,
            "expires_at": now + timedelta(minutes=settings.mfa_challenge_ttl_minutes),
            "used_at": None,
        }
    )
    return raw_token


def lookup_active_mfa_challenge(db: Database[dict[str, Any]], raw_token: str) -> dict[str, Any] | None:
    if not raw_token:
        return None
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    doc = db["mfa_challenges"].find_one({"token_hash": token_hash, "used_at": None})
    if doc is None:
        return None
    if as_utc(doc["expires_at"]) <= utcnow():
        return None
    return doc


def mark_mfa_challenge_used(db: Database[dict[str, Any]], challenge_id: str) -> bool:
    res = db["mfa_challenges"].update_one(
        {"_id": challenge_id, "used_at": None},
        {"$set": {"used_at": utcnow()}},
    )
    return res.modified_count == 1
