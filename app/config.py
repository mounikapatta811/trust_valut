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
    app_base_url: str = "http://127.0.0.1:8000"
    secret_key: str = secrets.token_urlsafe(32)
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db: str = "trustvault"
    storage_backend: str = "gridfs"  # "gridfs" | "local"
    storage_dir: str = "./storage/blobs"
    max_upload_bytes: int = 26_214_400  # 25 MB

    # Phase 3: Sessions & Rate Limiting
    session_ttl_hours: int = 24
    session_idle_minutes: int = 120
    cookie_secure: bool = False
    login_window_minutes: int = 15
    login_max_attempts: int = 5
    login_ip_max_attempts: int = 25
    login_lockout_minutes: int = 15

    # MFA & Notifications
    mfa_issuer_name: str = "TrustVault"
    mfa_challenge_ttl_minutes: int = 5
    share_expiring_soon_hours: int = 24

    # Audit integrity & external immutable anchoring
    audit_anchor_path: str = "./storage/audit_anchors.jsonl"
    audit_anchor_secret: str = ""
    audit_anchor_interval: int = 5
    audit_anchor_webhook_url: str = ""
    audit_verify_interval_seconds: int = 300

    # Encrypted backups
    backup_encryption_key: str = ""
    backup_dir: str = "./storage/backups"

    # Malware scanner ("builtin" | "clamav" | "webhook" | "disabled")
    malware_scanner_mode: str = "builtin"
    clamav_host: str = ""
    clamav_port: int = 3310
    malware_scanner_url: str = ""

    # SMTP for password reset & notifications
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_use_tls: bool = True
    password_reset_ttl_minutes: int = 30

    # Bootstrap admin
    admin_email: str = "admin@trustvault.local"
    admin_password: str = ""

    @property
    def storage_path(self) -> Path:
        return Path(self.storage_dir).resolve()

    @property
    def anchor_path(self) -> Path:
        return Path(self.audit_anchor_path).resolve()

    @property
    def backup_path(self) -> Path:
        return Path(self.backup_dir).resolve()

    @property
    def effective_anchor_secret(self) -> str:
        return self.audit_anchor_secret or self.secret_key

    @property
    def smtp_configured(self) -> bool:
        return bool(self.smtp_host.strip() and (self.smtp_from.strip() or self.smtp_user.strip()))


settings = Settings()
