from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database

from app.database import get_database

GENESIS_HASH = "0" * 64


def run_migrations(db: Database[dict[str, Any]] | None = None) -> list[str]:
    """Run idempotent MongoDB index and schema migrations."""
    target_db = db if db is not None else get_database()
    applied: list[str] = []

    def _already_applied(migration_id: str) -> bool:
        return target_db["schema_migrations"].find_one({"_id": migration_id}) is not None

    def _mark_applied(migration_id: str, description: str) -> None:
        target_db["schema_migrations"].update_one(
            {"_id": migration_id},
            {
                "$setOnInsert": {
                    "_id": migration_id,
                    "description": description,
                    "applied_at": datetime.now(timezone.utc),
                }
            },
            upsert=True,
        )
        applied.append(migration_id)

    if not _already_applied("0001_initial_collections_and_indexes"):
        target_db["users"].create_index([("email", ASCENDING)], unique=True, name="uq_users_email")
        target_db["sessions"].create_index([("token_hash", ASCENDING)], unique=True, name="uq_sessions_token_hash")
        target_db["sessions"].create_index([("user_id", ASCENDING)], name="ix_sessions_user_id")
        target_db["documents"].create_index([("storage_key", ASCENDING)], unique=True, name="uq_documents_storage_key")
        target_db["documents"].create_index(
            [("owner_id", ASCENDING), ("deleted_at", ASCENDING)],
            name="ix_documents_owner_active",
        )
        target_db["document_shares"].create_index(
            [("share_token", ASCENDING)],
            unique=True,
            name="uq_shares_token",
        )
        target_db["document_shares"].create_index(
            [("document_id", ASCENDING), ("shared_with_user_id", ASCENDING), ("revoked_at", ASCENDING)],
            name="ix_shares_doc_user_active",
        )
        target_db["document_shares"].create_index(
            [("shared_with_user_id", ASCENDING), ("revoked_at", ASCENDING)],
            name="ix_shares_recipient_active",
        )
        target_db["audit_logs"].create_index([("seq", ASCENDING)], unique=True, name="uq_audit_seq")
        target_db["audit_logs"].create_index([("document_id", ASCENDING), ("seq", DESCENDING)], name="ix_audit_doc_seq")
        target_db["audit_logs"].create_index([("actor_id", ASCENDING)], name="ix_audit_actor")
        target_db["audit_logs"].create_index([("created_at", DESCENDING)], name="ix_audit_created")

        target_db["audit_chain_head"].update_one(
            {"_id": "head"},
            {"$setOnInsert": {"_id": "head", "last_seq": 0, "last_hash": GENESIS_HASH}},
            upsert=True,
        )
        _mark_applied("0001_initial_collections_and_indexes", "Create unique/query indexes and genesis audit head")

    if not _already_applied("0002_phase2_to_4_indexes"):
        target_db["document_versions"].create_index(
            [("document_id", ASCENDING), ("version_number", DESCENDING)],
            unique=True,
            name="uq_doc_version_num",
        )
        target_db["document_versions"].create_index(
            [("storage_key", ASCENDING)],
            unique=True,
            name="uq_doc_versions_storage_key",
        )
        target_db["document_shares"].create_index(
            [("expires_at", ASCENDING)],
            name="ix_shares_expires_at",
        )
        target_db["login_attempts"].create_index(
            [("key", ASCENDING)],
            unique=True,
            name="uq_login_attempt_key",
        )
        target_db["password_reset_tokens"].create_index(
            [("token_hash", ASCENDING)],
            unique=True,
            name="uq_pwd_reset_token_hash",
        )
        target_db["password_reset_tokens"].create_index(
            [("user_id", ASCENDING)],
            name="ix_pwd_reset_user_id",
        )
        # Backfill current_version=1 on any pre-existing documents
        target_db["documents"].update_many(
            {"current_version": {"$exists": False}},
            {"$set": {"current_version": 1}},
        )
        _mark_applied(
            "0002_phase2_to_4_indexes",
            "Add indexes for document_versions, share expiration, login rate limits, and password resets",
        )

    return applied


if __name__ == "__main__":
    executed = run_migrations()
    print(f"Applied MongoDB migrations: {executed or ['up-to-date']}")
