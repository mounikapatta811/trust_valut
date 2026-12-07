# TrustVault

A confidential document-sharing web application and REST API built with **FastAPI**, **SQLAlchemy 2.0**, **Alembic**, and **PostgreSQL / SQLite**, designed around strict server-side authorization and a tamper-evident SHA-256 hash-chained audit trail.

## Core Security Guarantees

- **G1 — No Unauthorised Access (Private by Default):** Uploaded blobs are stored outside `/static` under random UUID storage keys. Every document route (`/documents/{id}`, `/view`, `/download`, `/api/...`) enforces live database authorization in `app/authz.py`.
- **G2 — Immediate Revocation:** Revoking a share updates `document_shares.revoked_at` in the database immediately, killing all future document requests, `/download` URLs, and `/s/{share_token}` links on the very next request (`Cache-Control: no-store`). Re-sharing generates a brand-new token so old links stay permanently dead.
- **G3 — Permission Levels Enforced Server-Side:** Recipients granted `view` access can open the inline preview (`/view`) but receive `403 Forbidden` on `/download`, `/s/{token}/download`, and `/share`.
- **G4 — Owners Only (plus Admin):** Only the document owner (or an `admin`) can share, revoke, delete, or read a document's audit trail.
- **G5 — Complete & Tamper-Evident Audit Trail:** Every security-relevant event (`REGISTER`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, `ACCESS_DENIED`) appends a single SHA-256 hash-chained entry protected by database `BEFORE UPDATE` / `BEFORE DELETE` triggers and `405` blocks on HTTP mutation verbs.

## Project Structure

```text
trustvault/
├── alembic/                 # Database migrations + DB-level immutability triggers
├── app/
│   ├── audit.py             # Hash-chained audit logger & chain integrity verifier
│   ├── authz.py             # Centralized server-side authorization checks
│   ├── config.py            # Environment-driven settings (Pydantic)
│   ├── database.py          # SQLAlchemy engine & session lifecycle
│   ├── deps.py              # Web & API auth dependencies
│   ├── main.py              # FastAPI app, security headers, lifespan bootstrap
│   ├── models.py            # User, UserSession, Document, DocumentShare, AuditLog
│   ├── routes_api.py        # JSON REST API (/api/*)
│   ├── routes_web.py        # Server-rendered Jinja2 UI
│   ├── security.py          # Argon2id hashing, opaque sessions, CSRF, header sanitization
│   ├── services.py          # Shared domain services
│   ├── storage.py           # Isolated blob storage outside web root
│   ├── static/css/app.css   # Application stylesheet
│   └── templates/           # Jinja2 templates
├── tests/                   # Security & end-to-end integration tests
├── Dockerfile
├── render.yaml              # Render Blueprint (Web Service + PostgreSQL)
├── THREATS.md               # Threat model & test mapping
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

2. **Configure environment (optional for local SQLite):**
   ```bash
   cp .env.example .env
   ```
   To bootstrap an admin user on startup, set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env`.

3. **Run database migrations:**
   ```bash
   alembic upgrade head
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
Every test runs against a fresh Alembic-migrated database (including SQL triggers) and isolated temporary blob storage.

## Deploying to Render (Free Tier + PostgreSQL)

1. Push this repository to a **private** GitHub repository (make it public only after the deadline as instructed).
2. In Render, click **New + -> Blueprint** and connect your GitHub repository — `render.yaml` automatically provisions:
   - A free managed **PostgreSQL** database (`trustvault-db`)
   - A Python web service running `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - Auto-generated `SECRET_KEY` and `COOKIE_SECURE=true`
3. Wait for the deploy to become Live, then test in an incognito browser window.
