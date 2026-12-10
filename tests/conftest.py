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
    anchor_file = tmp_path / "audit_anchors.jsonl"

    monkeypatch.setattr(app_config.settings, "storage_dir", str(storage_dir))
    monkeypatch.setattr(app_config.settings, "storage_backend", "local")
    monkeypatch.setattr(app_config.settings, "audit_anchor_path", str(anchor_file))
    monkeypatch.setattr(app_config.settings, "audit_anchor_interval", 1)
    monkeypatch.setattr(app_config.settings, "audit_verify_interval_seconds", 0)
    monkeypatch.setattr(app_config.settings, "cookie_secure", False)
    monkeypatch.setattr(app_config.settings, "admin_password", "AdminStrongPass!99")
    monkeypatch.setattr(app_config.settings, "login_max_attempts", 5)
    monkeypatch.setattr(app_config.settings, "login_ip_max_attempts", 50)
    monkeypatch.setattr(app_config.settings, "malware_scanner_mode", "builtin")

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
            "anchor_file": anchor_file,
        }

    app_database.set_database_override(None)
    mock_client.close()
