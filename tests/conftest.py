from __future__ import annotations

from pathlib import Path

import mongomock
import pytest
from fastapi.testclient import TestClient

from app import config as app_config
from app import database as app_database
from app import main as app_main
from app.migrations import run_migrations


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    storage_dir = tmp_path / "blobs"
    storage_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(app_config.settings, "storage_dir", str(storage_dir))
    monkeypatch.setattr(app_config.settings, "storage_backend", "local")
    monkeypatch.setattr(app_config.settings, "cookie_secure", False)
    monkeypatch.setattr(app_config.settings, "admin_password", "AdminStrongPass!99")

    mock_client = mongomock.MongoClient(tz_aware=True)
    test_db = mock_client["trustvault_test"]
    app_database.set_database_override(test_db)
    run_migrations(test_db)

    application = app_main.create_app()
    with TestClient(application) as client:
        yield {
            "client": client,
            "app": application,
            "db": test_db,
            "storage_dir": storage_dir,
        }

    app_database.set_database_override(None)
    mock_client.close()
