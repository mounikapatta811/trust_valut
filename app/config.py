from __future__ import annotations

import secrets
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "TrustVault"
    secret_key: str = secrets.token_urlsafe(32)
    database_url: str = "sqlite:///./data/trustvault.db"
    storage_dir: str = "./storage/blobs"
    max_upload_bytes: int = 26_214_400  # 25 MB
    session_ttl_hours: int = 24
    cookie_secure: bool = False
    admin_email: str = "admin@trustvault.local"
    admin_password: str = ""

    @property
    def normalized_database_url(self) -> str:
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            return "postgresql+psycopg://" + url[len("postgres://") :]
        if url.startswith("postgresql://") and "+psycopg" not in url:
            return "postgresql+psycopg://" + url[len("postgresql://") :]
        return url

    @property
    def storage_path(self) -> Path:
        return Path(self.storage_dir).resolve()


settings = Settings()
