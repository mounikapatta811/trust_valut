# AI Engineering & Prompt Log (`PROMPTS.md`)

This log tracks the concrete prompts used while building TrustVault, what the AI initially produced, the security or correctness flaws caught during review and testing, and the fixes implemented — linked to actual commits in this repository.

---

## Entry 1 — 2026-12-06 — Database Schema & Tamper-Evident Audit Trail Design
**Prompt / Goal:**  
Design the SQLAlchemy schema and Alembic migration for TrustVault, including an append-only, tamper-evident `audit_logs` table that works consistently across SQLite (local/tests) and PostgreSQL (production).

**What the AI produced first:**  
The initial draft proposed a standard `audit_logs` table with `DateTime(timezone=True)` for `created_at`, `ON DELETE CASCADE` on `document_id`, and relying solely on omitting `PUT`/`DELETE` FastAPI routes to keep logs append-only.

**What was wrong with it:**  
1. **`ON DELETE CASCADE` broke G5:** Deleting a document (`G4`) would cascade-delete its `audit_logs` rows, creating gaps in the audit trail.
2. **Timestamp drift broke hash verification:** SQLite strips timezone offsets from `DateTime`, causing `entry_hash` recomputation in `verify_audit_chain` to differ between write time and read time (and between SQLite and PostgreSQL).
3. **No DB-level immutability or hash chain:** Without triggers and a SHA-256 hash chain, direct database edits or missing sequences would go undetected.

**What I did instead:**  
- Switched `documents` to soft-delete (`deleted_at`) and used `ON DELETE RESTRICT` on `audit_logs.document_id` plus a `document_title` snapshot so audit history survives document deletion.
- Stored `audit_logs.created_at` as a canonical UTC ISO-8601 microsecond string (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) so hash computation is byte-identical on SQLite and PostgreSQL.
- Added an `audit_chain_head` singleton row, `prev_hash`/`entry_hash` SHA-256 chaining (`app/audit.py`), and Alembic-installed `BEFORE UPDATE` / `BEFORE DELETE` triggers in `alembic/versions/0001_initial_schema.py`.
- **Commit:** [`a8d1386`](../../commit/a8d1386)

---

## Entry 2 — 2026-12-06 — Server-Side Authorization & Share-Token Revocation (G1–G4)
**Prompt / Goal:**  
Implement centralized server-side authorization (`authz.py`) and sharing/revocation (`services.py`) ensuring immediate revocation across document URLs, API routes, and share links.

**What the AI produced first:**  
The initial proposal stored the user's granted document permissions in the server session payload at login/share time to save DB queries, and updated an existing `DocumentShare` row in-place (`revoked_at = None`) when re-sharing a document with the same user.

**What was wrong with it:**  
1. **Session-cached permissions violate G2:** Caching permissions in the user's session means revoking Bob's access would NOT stop Bob from accessing the document until Bob logged out and back in.
2. **In-place un-revocation resurrects leaked tokens:** Reusing the same `DocumentShare` row and `share_token` when re-sharing meant a revoked `/s/{token}` link would silently start working again later.

**What I did instead:**  
- Removed all permission caching; `app/authz.py:get_effective_permission` queries live `Document` and `DocumentShare` (`revoked_at IS NULL`) rows on every single request.
- Updated `share_document` (`app/services.py`) to revoke any prior active share row and generate a brand-new `secrets.token_urlsafe(32)` `share_token` on every share or permission change, keeping revoked tokens permanently dead.
- Added `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private` on all document content responses.
- **Commit:** [`495877b`](../../commit/495877b)

---

## Entry 3 — 2026-12-06 — Preventing Double `VIEW` Audit Entries & Stored XSS in Document Preview
**Prompt / Goal:**  
Implement the `/documents/{id}` viewer page and `/documents/{id}/view` endpoint so `view`-only users can preview documents safely while writing **exactly one** `VIEW` audit log entry per view.

**What the AI produced first:**  
The first draft logged `VIEW` inside both `GET /documents/{id}` (HTML page) and `GET /documents/{id}/view` (iframe content), and served uploaded `.html` / `.svg` files with their original `Content-Type` inside `/view`.

**What was wrong with it:**  
1. **Violated G5 ("exactly one entry"):** Loading `/documents/{id}` in a browser automatically fetched the embedded `<iframe src="/documents/{id}/view">`, recording **two** `VIEW` entries for a single user view.
2. **Stored XSS vulnerability:** Serving an uploaded `.svg` or `.html` inline on the same origin allowed embedded `<script>` or `onload=` payloads to execute in the victim's TrustVault session context.

**What I did instead:**  
- Moved `VIEW` audit logging exclusively into `prepare_view_response` (`/documents/{id}/view` and `/api/documents/{id}/view`) so both browser iframe loads and direct API calls record **exactly one** `VIEW` entry.
- Updated `prepare_view_response` (`app/services.py`) to detect active web types (`.html`, `.htm`, `.xhtml`, `.svg`, `.xml`) and serve them as `text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Commits:** [`495877b`](../../commit/495877b), [`acb4ae6`](../../commit/acb4ae6)

---

## Entry 4 — 2026-12-06 — SQLite vs. PostgreSQL Timezone Comparison & Audit Lock Serialization
**Prompt / Goal:**  
Fix subtle database concurrency and datetime bugs when running `UserSession` expiry checks and `record_audit` hash-chaining across both SQLite and PostgreSQL.

**What the AI produced first:**  
The initial session check compared `session_row.expires_at <= datetime.now(timezone.utc)` directly, and `record_audit` only used `.with_for_update()` for locking `AuditChainHead`.

**What was wrong with it:**  
1. **Crash on SQLite:** SQLite returns timezone-naive `datetime` objects from SQLAlchemy, raising `TypeError: can't compare offset-naive and offset-aware datetimes`.
2. **SQLite ignores `FOR UPDATE`:** Under concurrent requests in SQLite WAL mode, two transactions reading `AuditChainHead` before either writes would compute the same `seq`, causing a `UNIQUE constraint failed: audit_logs.seq` error.

**What I did instead:**  
- Added `as_utc()` in `app/security.py` to normalize naive DB timestamps to UTC before comparing against `utcnow()`.
- Updated `record_audit()` in `app/audit.py` to execute a row write (`UPDATE audit_chain_head SET last_seq = last_seq WHERE id = 1`) on SQLite to acquire an immediate write lock before computing `next_seq`, while using `SELECT ... FOR UPDATE` on PostgreSQL.
- **Commit:** [`495877b`](../../commit/495877b)

---

## Entry 5 — 2026-12-07 — CSRF Protection Without Breaking Programmatic API Security Tests
**Prompt / Goal:**  
Enforce strong CSRF protection on browser state-changing routes while still allowing cookie-based or Bearer-token automated API security tests (`curl` / `httpx`) to exercise `/api/*` endpoints cleanly.

**What the AI produced first:**  
The initial design required a hidden form `csrf_token` field on every `POST`/`DELETE` endpoint across both HTML and `/api/*` routes, even when called with `application/json`.

**What was wrong with it:**  
An automated security test or client calling `POST /api/auth/login` with cookies and then `POST /api/documents/{id}/share` with JSON would hit `403 Missing CSRF token` before even reaching the ownership check — breaking legitimate API clients that don't scrape HTML forms.

**What I did instead:**  
- Kept strict per-session synchronizer `csrf_token` verification (`verify_csrf_for_form`) on all HTML form routes (`/documents/upload`, `/share`, `/revoke`, `/delete`, `/logout`).
- Supported `Authorization: Bearer <token>` on `/api/*` and enforced `verify_same_origin_for_api` (`Sec-Fetch-Site != cross-site` and `Origin` host verification) alongside `SameSite=Lax` cookies for cookie-authenticated API calls.
- **Commits:** [`495877b`](../../commit/495877b), [`d00eb55`](../../commit/d00eb55)

---

## Entry 6 — 2026-12-07 — Fixing Test Isolation & Database Trigger Verification
**Prompt / Goal:**  
Write `pytest` tests that verify all five hard gates (G1–G5), including proving that the database-level `audit_logs` immutability triggers actually fire and that tampering is caught if triggers are bypassed.

**What the AI produced first:**  
The initial `tests/conftest.py` used `Base.metadata.create_all(bind=engine)` to create test tables quickly.

**What was wrong with it:**  
`Base.metadata.create_all()` only creates SQLAlchemy tables — it **skips Alembic migrations**, which meant the `trg_audit_logs_no_update` and `trg_audit_logs_no_delete` SQLite triggers were never installed in tests! A broken trigger in the migration would have passed CI unnoticed.

**What I did instead:**  
- Updated `tests/conftest.py` to run `alembic.command.upgrade(alembic_cfg, "head")` against a fresh temporary SQLite database per test, ensuring the migration and its triggers are exercised on every test run.
- Added `test_g5_audit_trail_completeness_immutability_and_tamper_detection` to assert that raw SQL `UPDATE`/`DELETE` raises `DatabaseError`, and that dropping the trigger + mutating a row is immediately caught by `verify_audit_chain`.
- **Commit:** [`d00eb55`](../../commit/d00eb55)

---

## Entry 7 — 2026-12-08 — Migrating to MongoDB Atlas, GridFS, and Optimistic CAS Audit Chaining
**Prompt / Goal:**  
Switch the database backend from PostgreSQL/SQLite to **MongoDB Atlas** (`pymongo`) without losing G1–G5 guarantees, persistent file storage on Render Free Tier, or offline testability.

**What the AI produced first:**  
A naive MongoDB conversion stored uploaded files only on local disk (`./storage/blobs`) and incremented `audit_logs.seq` using `count_documents({}) + 1`.

**What was wrong with it:**  
1. **Ephemeral file loss on Render Free Tier:** Storing uploaded files on local container disk loses blobs whenever the free dyno sleeps or redeploys, while MongoDB document metadata remains.
2. **Sequence race condition (`G5`):** `count_documents({}) + 1` is non-atomic under concurrent requests and breaks if two entries write simultaneously.

**What I did instead:**  
- Implemented **MongoDB GridFS** (`document_blobs` bucket in `app/storage.py`) when `STORAGE_BACKEND=gridfs`, persisting file bytes directly inside MongoDB Atlas alongside metadata (with automatic isolated disk fallback for `mongomock` tests).
- Replaced `count_documents` with an optimistic Compare-And-Swap (`update_one({"_id": "head", "last_seq": current_seq, "last_hash": prev_hash}, ...)`) on `audit_chain_head` paired with a unique `seq` index (`app/migrations.py`, `app/audit.py`).
- Verified all 11 security & integration tests pass against `mongomock` + `run_migrations`.
- **Commit:** [`8f19383`](../../commit/8f19383)

---

## Entry 8 — 2026-12-10 — Phases 1–4 Hardening, External Anchors, & `Retry-After` Header Bug
**Prompt / Goal:**  
Harden TrustVault across Phases 1–4: external HMAC audit anchoring against full DB rewrites, magic-byte & malware file validation, login rate limiting with `Retry-After`, session rotation & logout-all, share expiration & management, and document versioning.

**What the AI produced first:**  
The initial global `HTTPException` handler in `app/main.py` constructed `JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})` without forwarding `exc.headers`, and internal audit verification checked only the MongoDB chain.

**What was wrong with it:**  
1. **Dropped `Retry-After` on `429` Lockout:** When `check_login_rate_limit` raised `HTTPException(429, headers={"Retry-After": ...})`, the custom exception handler stripped the `Retry-After` header.
2. **Full-Chain Rewrite Risk in MongoDB:** Hash chaining alone inside MongoDB cannot detect an attacker with DB write access rewriting every `audit_logs` document from `seq=1`.

**What I did instead:**  
- Updated `handle_http_exception` in `app/main.py` to forward `headers=exc.headers`.
- Implemented external HMAC-signed hash anchoring (`write_external_anchor`, `verify_audit_chain` cross-checks, periodic `_periodic_audit_verifier`, and optional `AUDIT_ANCHOR_WEBHOOK_URL`) in `app/audit.py`.
- Added Phase 2 file validation (`app/file_security.py`), Phase 3 auth hardening (`app/security.py`), and Phase 4 share expiry/management/versioning (`app/services.py`, `app/routes_api.py`, `app/routes_web.py`), verified by 15 passing tests in `tests/test_trustvault_security.py`.
- **Commit:** [`72dac98`](../../commit/72dac98)

---

## Entry 9 — 2026-12-11 — Full Feature Expansion (MFA, Notifications, Search, Trash, Integrity, Backup)
**Prompt / Goal:**  
Integrate TOTP MFA with recovery codes, preference-based email notifications, authorized search/tags/pagination, Trash & recovery, Security Dashboard, pre-serve SHA-256 checksum verification, self-service data export, account deactivation, encrypted backup/restore, and a responsive sidebar UI.

**What the AI produced first:**  
An initial draft stored raw TOTP secrets in MongoDB, omitted `is_active` checks in `get_optional_auth`, and restored backups directly into `settings.mongodb_db`.

**What was wrong with it:**  
1. **Plaintext MFA secrets & stale deactivated sessions:** Storing raw TOTP seeds risks compromise if MongoDB is read, and checking `is_active` only at login leaves active sessions alive after deactivation until expiry.
2. **Unsafe backup restore default:** Restoring into the active database risks overwriting production data during recovery drills.

**What I did instead:**  
- Encrypted TOTP secrets at rest with Fernet (`app/mfa.py`) and hashed single-use recovery codes with SHA-256 + atomic `$pull` consumption.
- Enforced `user.is_active` inside `get_optional_auth` (`app/deps.py`) and revoked all sessions & active shares immediately inside `deactivate_account`.
- Required an explicit separate `--target-db` in `app/backup.py` (refusing `settings.mongodb_db`), verifying both restored SHA-256 checksums and the hash-chained audit trail across 23 passing automated tests.
