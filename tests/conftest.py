from __future__ import annotations

from pathlib import Path
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import config as app_config
from app import database as app_database
from app import main as app_main


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_trustvault.db"
    storage_dir = tmp_path / "blobs"
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_url = f"sqlite:///{db_file.as_posix()}"

    monkeypatch.setattr(app_config.settings, "database_url", db_url)
    monkeypatch.setattr(app_config.settings, "storage_dir", str(storage_dir))
    monkeypatch.setattr(app_config.settings, "cookie_secure", False)
    monkeypatch.setattr(app_config.settings, "admin_password", "AdminStrongPass!99")

    test_engine = app_database.create_app_engine(db_url)
    test_session_local = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)

    monkeypatch.setattr(app_database, "engine", test_engine)
    monkeypatch.setattr(app_database, "SessionLocal", test_session_local)
    monkeypatch.setattr(app_main, "engine", test_engine)
    monkeypatch.setattr(app_main, "SessionLocal", test_session_local)

    alembic_cfg = Config("alembic.ini")
    command.upgrade(alembic_cfg, "head")

    application = app_main.create_app(init_db_tables=False)
    with TestClient(application) as client:
        yield {
            "client": client,
            "app": application,
            "engine": test_engine,
            "SessionLocal": test_session_local,
            "storage_dir": storage_dir,
            "db_file": db_file,
        }

    test_engine.dispose()

