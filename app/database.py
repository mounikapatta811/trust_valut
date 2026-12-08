from __future__ import annotations

from typing import Any, Generator

from pymongo import MongoClient
from pymongo.database import Database

from app.config import settings

_client: MongoClient[dict[str, Any]] | None = None
_override_db: Database[dict[str, Any]] | None = None


def set_database_override(db: Database[dict[str, Any]] | None) -> None:
    """Used by test suites to inject an isolated mongomock or test MongoDB database."""
    global _override_db
    _override_db = db


def get_mongo_client() -> MongoClient[dict[str, Any]]:
    global _client
    if _client is None:
        _client = MongoClient(
            settings.mongodb_uri,
            serverSelectionTimeoutMS=10000,
            tz_aware=True,
        )
    return _client


def get_database() -> Database[dict[str, Any]]:
    if _override_db is not None:
        return _override_db
    return get_mongo_client()[settings.mongodb_db]


def get_db() -> Generator[Database[dict[str, Any]], None, None]:
    yield get_database()


def close_mongo_client() -> None:
    global _client
    if _client is not None:
        _client.close()
        _client = None
