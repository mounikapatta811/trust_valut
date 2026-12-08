from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


def as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass
class User:
    id: str
    email: str
    full_name: str
    password_hash: str
    role: str
    created_at: datetime

    @classmethod
    def from_doc(cls, doc: dict[str, Any]) -> User:
        return cls(
            id=doc["_id"],
            email=doc["email"],
            full_name=doc["full_name"],
            password_hash=doc["password_hash"],
            role=doc["role"],
            created_at=as_utc(doc["created_at"]),
        )


@dataclass
class UserSession:
    id: str
    token_hash: str
    csrf_token: str
    user_id: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    ip_address: str | None = None
    user_agent: str | None = None

    @classmethod
    def from_doc(cls, doc: dict[str, Any]) -> UserSession:
        return cls(
            id=doc["_id"],
            token_hash=doc["token_hash"],
            csrf_token=doc["csrf_token"],
            user_id=doc["user_id"],
            created_at=as_utc(doc["created_at"]),
            expires_at=as_utc(doc["expires_at"]),
            revoked_at=as_utc(doc["revoked_at"]) if doc.get("revoked_at") else None,
            ip_address=doc.get("ip_address"),
            user_agent=doc.get("user_agent"),
        )


@dataclass
class Document:
    id: str
    owner_id: str
    title: str
    original_filename: str
    storage_key: str
    content_type: str
    size_bytes: int
    sha256_digest: str
    created_at: datetime
    deleted_at: datetime | None = None

    @classmethod
    def from_doc(cls, doc: dict[str, Any]) -> Document:
        return cls(
            id=doc["_id"],
            owner_id=doc["owner_id"],
            title=doc["title"],
            original_filename=doc["original_filename"],
            storage_key=doc["storage_key"],
            content_type=doc["content_type"],
            size_bytes=int(doc["size_bytes"]),
            sha256_digest=doc["sha256_digest"],
            created_at=as_utc(doc["created_at"]),
            deleted_at=as_utc(doc["deleted_at"]) if doc.get("deleted_at") else None,
        )


@dataclass
class DocumentShare:
    id: str
    document_id: str
    shared_with_user_id: str
    granted_by_user_id: str
    permission: str
    share_token: str
    created_at: datetime
    revoked_at: datetime | None = None
    revoked_by_user_id: str | None = None
    shared_with_user: User | None = None
    document: Document | None = None

    @classmethod
    def from_doc(
        cls,
        doc: dict[str, Any],
        *,
        shared_with_user: User | None = None,
        document: Document | None = None,
    ) -> DocumentShare:
        return cls(
            id=doc["_id"],
            document_id=doc["document_id"],
            shared_with_user_id=doc["shared_with_user_id"],
            granted_by_user_id=doc["granted_by_user_id"],
            permission=doc["permission"],
            share_token=doc["share_token"],
            created_at=as_utc(doc["created_at"]),
            revoked_at=as_utc(doc["revoked_at"]) if doc.get("revoked_at") else None,
            revoked_by_user_id=doc.get("revoked_by_user_id"),
            shared_with_user=shared_with_user,
            document=document,
        )


@dataclass
class AuditLog:
    id: str
    seq: int
    actor_id: str | None
    actor_email: str
    action: str
    document_id: str | None
    document_title: str | None
    target_user_id: str | None
    target_email: str | None
    permission: str | None
    ip_address: str | None
    details: str | None
    created_at: str
    prev_hash: str
    entry_hash: str

    @classmethod
    def from_doc(cls, doc: dict[str, Any]) -> AuditLog:
        return cls(
            id=doc["_id"],
            seq=int(doc["seq"]),
            actor_id=doc.get("actor_id"),
            actor_email=doc["actor_email"],
            action=doc["action"],
            document_id=doc.get("document_id"),
            document_title=doc.get("document_title"),
            target_user_id=doc.get("target_user_id"),
            target_email=doc.get("target_email"),
            permission=doc.get("permission"),
            ip_address=doc.get("ip_address"),
            details=doc.get("details"),
            created_at=doc["created_at"],
            prev_hash=doc["prev_hash"],
            entry_hash=doc["entry_hash"],
        )
