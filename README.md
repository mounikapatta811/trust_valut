# TrustVault

A production-ready confidential document-sharing web application and REST API built with **FastAPI**, **PyMongo**, and **MongoDB Atlas (with GridFS)**, enforcing strict server-side authorization, TOTP MFA, email notifications, document search/versioning/trash recovery, checksum integrity verification, encrypted backups, and a tamper-evident hash-chained audit trail.

## Core Security Guarantees & Features

- **G1 — No Unauthorised Access (Private by Default):** Uploaded blobs are stored privately in MongoDB GridFS (`document_blobs`) or isolated `STORAGE_DIR` outside `/static` under random UUID `storage_key`s. Every route and search query enforces live MongoDB authorization in `app/authz.py`.
- **G2 — Immediate Revocation & Share Expiration:** Revoking or expiring a share denies `/documents/{id}`, `/view`, `/download`, `/versions/*`, `/s/{share_token}`, and `/api/...` on the very next request (`Cache-Control: no-store`). Updating or re-sharing rotates `share_token`.
- **G3 — Permission Levels Enforced Server-Side:** `view` recipients can preview across versions (`/view`) but receive `403 Forbidden` on `/download`, `/versions/{n}/download`, `/s/{token}/download`, and management routes.
- **G4 — Owners Only (plus Admin):** Only the document owner (or an `admin`) can share, update share permissions/expiry, revoke access, upload versions, update metadata, move to Trash, restore, permanently delete, or read a document's audit trail.
- **G5 — Complete & Tamper-Evident Audit Trail:** Every security-relevant event appends a single SHA-256 hash-chained entry (`seq`, `prev_hash`, `entry_hash`) using MongoDB transactions (on replica sets) and optimistic CAS sequencing, cross-checked against external HMAC-signed anchors (`AUDIT_ANCHOR_PATH` + optional `AUDIT_ANCHOR_WEBHOOK_URL`).
- **MFA (TOTP + Recovery Codes):** Optional authenticator-app TOTP (`pyotp` + SVG QR code via `segno`), Fernet-encrypted secrets at rest, 8 single-use SHA-256 hashed recovery codes, password+MFA verification to disable, and strict login bypass prevention.
- **Email Notifications:** Configurable SMTP notifications (`share_granted`, `permission_changed`, `access_revoked`, `share_expiring`, `version_uploaded`, `suspicious_login`) respecting per-user preferences, never exposing document contents, credentials, or share tokens.
- **Search, Organization & Trash Recovery:** Search by title/filename; filter by owner, type, date, permission, category, and tags; sort (`newest`, `oldest`, `filename`); paginate; separate Owned vs. Shared With Me views; Trash & Restore (`RESTORE`) vs. owner-only permanent purge (`PERMANENT_DELETE`) while preserving audit logs.
- **Document Integrity & Account Lifecycle:** SHA-256 checksum verification before every `/view` and `/download` (refusing corrupted files with `409`), dedicated `/security` dashboard with per-session revocation, profile/password management, personal JSON metadata export, account deactivation, and Fernet/PBKDF2 encrypted database + blob backups (`app/backup.py`).

## Project Structure

```text
trustvault/
├── app/
│   ├── audit.py             # Hash-chained audit logger, transactions & external HMAC anchors
│   ├── authz.py             # Centralized server-side authorization & expiry checks
│   ├── backup.py            # Encrypted backup & recovery CLI + checksum verification
│   ├── config.py            # Environment-driven settings (Pydantic)
│   ├── database.py          # PyMongo client & database dependency
│   ├── deps.py              # Web & API auth dependencies (with active account checks)
│   ├── file_security.py     # Extension, MIME, magic-byte, and malware scanner validation
│   ├── main.py              # FastAPI app, security headers, periodic audit verifier
│   ├── mfa.py               # TOTP secret encryption, QR SVG generation, recovery codes & challenges
│   ├── migrations.py        # Idempotent MongoDB index & schema migrations (0001-0003)
│   ├── models.py            # Dataclass models
│   ├── notifications.py     # Preference-aware SMTP email notifications
│   ├── routes_api.py        # JSON REST API (/api/*, OpenAPI docs at /api/docs)
│   ├── routes_web.py        # Server-rendered Jinja2 UI
│   ├── security.py          # Argon2id, rate limits, sessions, rotation, CSRF, SMTP reset
│   ├── services.py          # Shared domain services
│   ├── storage.py           # Streaming GridFS / isolated blob storage outside web root
│   ├── static/css/app.css   # Responsive dark-slate sidebar UI stylesheet
│   └── templates/           # Jinja2 templates
├── tests/
│   ├── conftest.py          # Isolated mongomock + storage + anchor fixtures
│   ├── test_trustvault_security.py  # G1-G5 & Phases 1-4 security tests (15 tests)
│   └── test_advanced_features.py    # MFA, notifications, search, trash, integrity, export, backup (8 tests)
├── Dockerfile
├── render.yaml              # Render Blueprint (Web Service connected to MongoDB Atlas)
├── THREATS.md               # Threat model, test mapping & honest limitations
└── PROMPTS.md               # Engineering & AI review log
```

## Quick Start (Local)

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1   # Windows PowerShell
pip install -r requirements.txt
cp .env.example .env           # Set MONGODB_URI, SECRET_KEY, optional SMTP_* and BACKUP_ENCRYPTION_KEY
python -m app.migrations
uvicorn app.main:app --reload
```
Open `http://127.0.0.1:8000` (interactive API docs at `/api/docs`).

## Encrypted Backup & Recovery

Create an encrypted backup (set `BACKUP_ENCRYPTION_KEY` in environment first):
```bash
python -m app.backup backup --output ./storage/backups/trustvault-backup.enc.json
```
Restore and verify checksums + audit chain into a **separate** recovery/test database:
```bash
python -m app.backup restore --input ./storage/backups/trustvault-backup.enc.json --target-db trustvault_recovery
```
`app/backup.py` refuses to overwrite the active `MONGODB_DB` directly; verify the restored database's `checksum_failures` (`[]`) and `audit_chain_valid` (`true`) before switching connection strings.

## Running Tests

```bash
pytest -v
```
Tests run offline against isolated `mongomock` instances and temporary storage/anchor paths, never touching production data.
