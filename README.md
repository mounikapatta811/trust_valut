# TrustVault

A confidential document-sharing web application and REST API built with **FastAPI**, **PyMongo**, and **MongoDB Atlas (with GridFS)**, designed around strict server-side authorization and a tamper-evident SHA-256 hash-chained audit trail.

## Core Security Guarantees

- **G1 — No Unauthorised Access (Private by Default):** Uploaded blobs are stored in MongoDB GridFS (or isolated `STORAGE_DIR` outside `/static`) under random UUID `storage_key`s. Every document route (`/documents/{id}`, `/view`, `/download`, `/api/...`) enforces live database authorization in `app/authz.py`.
- **G2 — Immediate Revocation:** Revoking a share updates `document_shares.revoked_at` in MongoDB immediately, killing all future document requests, `/download` URLs, and `/s/{share_token}` links on the very next request (`Cache-Control: no-store`). Re-sharing generates a brand-new token so old links stay permanently dead.
- **G3 — Permission Levels Enforced Server-Side:** Recipients granted `view` access can open the inline preview (`/view`) but receive `403 Forbidden` on `/download`, `/s/{token}/download`, and `/share`.
- **G4 — Owners Only (plus Admin):** Only the document owner (or an `admin`) can share, revoke, delete, or read a document's audit trail.
- **G5 — Complete & Tamper-Evident Audit Trail:** Every security-relevant event (`REGISTER`, `LOGIN`, `LOGIN_FAILED`, `LOGOUT`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`, `ACCESS_DENIED`) appends a single SHA-256 hash-chained entry (`seq`, `prev_hash`, `entry_hash`) using optimistic CAS sequencing on `audit_chain_head`. HTTP mutation verbs (`POST`/`PUT`/`PATCH`/`DELETE`) on `/api/audit/*` return `405`.

## Project Structure

```text
trustvault/
├── app/
│   ├── audit.py             # Hash-chained audit logger & chain integrity verifier
│   ├── authz.py             # Centralized server-side authorization checks
│   ├── config.py            # Environment-driven settings (Pydantic)
│   ├── database.py          # PyMongo client & database dependency
│   ├── deps.py              # Web & API auth dependencies
│   ├── main.py              # FastAPI app, security headers, lifespan bootstrap
│   ├── migrations.py        # Idempotent MongoDB index & genesis state migrations
│   ├── models.py            # Dataclass models (User, UserSession, Document, DocumentShare, AuditLog)
│   ├── routes_api.py        # JSON REST API (/api/*)
│   ├── routes_web.py        # Server-rendered Jinja2 UI
│   ├── security.py          # Argon2id hashing, opaque sessions, CSRF, header sanitization
│   ├── services.py          # Shared domain services
│   ├── storage.py           # GridFS / isolated blob storage outside web root
│   ├── static/css/app.css   # Application stylesheet
│   └── templates/           # Jinja2 templates
├── tests/                   # Security & end-to-end integration tests
├── Dockerfile
├── render.yaml              # Render Blueprint (Web Service connected to MongoDB Atlas)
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

2. **Configure MongoDB Atlas (`.env`):**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set `MONGODB_URI` to your MongoDB Atlas connection string:
   ```env
   MONGODB_URI=mongodb+srv://<username>:<db_password>@cluster0.txmzjm1.mongodb.net/?retryWrites=true&w=majority
   MONGODB_DB=trustvault
   STORAGE_BACKEND=gridfs
   ```
   *(In MongoDB Atlas → **Network Access**, allow your IP or `0.0.0.0/0` so local/Render hosts can connect.)*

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
Tests run cleanly offline using `mongomock`, `app.migrations.run_migrations`, and isolated temporary storage directories.

## Deploying to Render with MongoDB Atlas

1. In **MongoDB Atlas → Network Access**, add `0.0.0.0/0` so Render can reach `Cluster0`.
2. Push this repository to your **private** GitHub repository (keep private until the deadline).
3. In Render, click **New + → Blueprint** and connect your GitHub repo (`render.yaml` configures the Python web service).
4. In Render, paste your `MONGODB_URI` connection string (with `<db_password>` replaced and URL-encoded if it contains special characters).
5. Once **Live**, open your `https://...onrender.com` URL in an incognito window to verify.
