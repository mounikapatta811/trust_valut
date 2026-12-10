# TrustVault

A production-ready confidential document-sharing web application and REST API built with **FastAPI**, **PyMongo**, and **MongoDB Atlas (with GridFS)**, enforcing strict server-side authorization, advanced upload validation, hardened session controls, share expiration, document versioning, and a tamper-evident hash-chained audit trail.

## Core Security Guarantees & Features

- **G1 — No Unauthorised Access (Private by Default):** Uploaded blobs are stored in MongoDB GridFS (`document_blobs`) or isolated `STORAGE_DIR` outside `/static` under random UUID `storage_key`s. Every route enforces live MongoDB authorization in `app/authz.py`.
- **G2 — Immediate Revocation & Share Expiration:** Revoking or expiring a share denies `/documents/{id}`, `/view`, `/download`, `/versions/*`, `/s/{share_token}`, and `/api/...` on the very next request (`Cache-Control: no-store`). Updating or re-sharing rotates `share_token` so old tokens stay permanently dead.
- **G3 — Permission Levels Enforced Server-Side:** Recipients granted `view` access can open inline previews (`/view`) across versions but receive `403 Forbidden` on `/download`, `/versions/{n}/download`, `/s/{token}/download`, and management endpoints.
- **G4 — Owners Only (plus Admin):** Only the document owner (or an `admin`) can share, update share permissions/expiry, revoke access, upload new versions, soft-delete documents, or read a document's audit trail.
- **G5 — Complete & Tamper-Evident Audit Trail with External Anchoring:** Every security-relevant event (`REGISTER`, `LOGIN`, `LOGIN_FAILED`, `LOGIN_RATE_LIMITED`, `ACCOUNT_LOCKED`, `LOGOUT`, `LOGOUT_ALL`, `PASSWORD_RESET_*`, `UPLOAD`, `VERSION_UPLOAD`, `SHARE`, `SHARE_UPDATED`, `SHARE_EXPIRED`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, `MALWARE_DETECTED`, `ACCESS_DENIED`) appends a single SHA-256 hash-chained entry using MongoDB transactions (on replica sets) and optimistic CAS sequencing, cross-checked against external HMAC-signed anchors (`AUDIT_ANCHOR_PATH` + optional `AUDIT_ANCHOR_WEBHOOK_URL`).
- **Phase 2 File Security:** Extension allowlist & executable blocklist, MIME consistency verification, magic-byte signature validation, chunked streaming upload size enforcement, optional malware scanning (`builtin` EICAR/binary check, `clamav`, or `webhook`), and XSS neutralization on `/view`.
- **Phase 3 Auth & Session Hardening:** Argon2id password hashing, MongoDB-backed login rate limiting & lockout (`429`), session rotation on login, idle & absolute session expiration, **Log Out All Devices**, CSRF protection, and optional SMTP password reset workflow.
- **Phase 4 Share Management & Versioning:** Time-limited shares (`expires_in_hours` / `expires_at`), inline permission/expiry updates (`PATCH /api/documents/{id}/shares/{share_id}`), and full document version history (`document_versions`).

## Project Structure

```text
trustvault/
├── app/
│   ├── audit.py             # Hash-chained audit logger, transactions & external HMAC anchors
│   ├── authz.py             # Centralized server-side authorization & expiry checks
│   ├── config.py            # Environment-driven settings (Pydantic)
│   ├── database.py          # PyMongo client & database dependency
│   ├── deps.py              # Web & API auth dependencies
│   ├── file_security.py     # Extension, MIME, magic-byte, and malware scanner validation
│   ├── main.py              # FastAPI app, security headers, periodic audit verifier
│   ├── migrations.py        # Idempotent MongoDB index & genesis state migrations
│   ├── models.py            # Dataclass models
│   ├── routes_api.py        # JSON REST API (/api/*)
│   ├── routes_web.py        # Server-rendered Jinja2 UI
│   ├── security.py          # Argon2id, rate limits, sessions, rotation, CSRF, SMTP reset
│   ├── services.py          # Shared domain services
│   ├── storage.py           # Streaming GridFS / isolated blob storage outside web root
│   ├── static/css/app.css   # Application stylesheet
│   └── templates/           # Jinja2 templates
├── tests/                   # Security & end-to-end integration tests
├── Dockerfile
├── render.yaml              # Render Blueprint (Web Service connected to MongoDB Atlas)
├── THREATS.md               # Threat model, test mapping & honest limitations
└── PROMPTS.md               # Engineering & AI review log
```

## Quick Start (Local)

1. **Create a virtual environment and install dependencies:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # macOS/Linux:
   # source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure MongoDB Atlas (`.env`):**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set `MONGODB_URI` to your MongoDB Atlas connection string.

3. **Run MongoDB index migrations:**
   ```bash
   python -m app.migrations
   ```

4. **Start the server:**
   ```bash
   uvicorn app.main:app --reload
   ```
   Open `http://127.0.0.1:8000` in your browser.

## Running Tests

```bash
pytest -v
```
Tests run cleanly offline using `mongomock`, `app.migrations.run_migrations`, and isolated temporary storage/anchor files.

## Deploying to Render with MongoDB Atlas

1. In **MongoDB Atlas → Network Access**, add `0.0.0.0/0` so Render can reach `Cluster0`.
2. Push this repository to your **private** GitHub repository (keep private until the deadline).
3. In Render, click **New + → Blueprint** and connect your GitHub repo (`render.yaml` configures the Python web service).
4. Set `MONGODB_URI` in Render (with `<db_password>` replaced and URL-encoded if needed).
5. Once **Live**, open your `https://...onrender.com` URL in an incognito window to verify.
