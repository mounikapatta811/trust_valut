# TrustVault Threat Model (`THREATS.md`)

This document enumerates the concrete attack vectors considered when designing TrustVault, how the application defeats each one on the server, the automated tests in `tests/test_trustvault_security.py` that prove each control works, and honest remaining limitations.

---

## 1. Broken Object Level Authorization / IDOR (G1)
- **Threat:** An authenticated ordinary user (`Bob`) guesses, increments, or copies another user's (`Alice`) document UUID or `/api/documents/{id}` URL to view or download a private file (or any older version of that file).
- **Mitigation:**
  - Documents use 122-bit random UUIDv4 IDs (`app/models.py:new_uuid`), preventing sequential enumeration.
  - Every document and version read/preview/download route invokes `require_can_view` or `require_can_download` in `app/authz.py`, querying `documents.owner_id` and active `document_shares` (`revoked_at: None`, unexpired `expires_at`) live in MongoDB.
  - Rejected attempts return `403 Forbidden` (or `404` when nonexistent) and write an `ACCESS_DENIED` entry to `audit_logs`.
- **Proof Tests:** `test_g1_private_by_default_and_no_unauthorized_access`, `test_phase4_share_expiration_management_and_document_versioning`

## 2. Direct Static File Exposure, Extension Spoofing & Path Traversal (G1, Phase 2)
- **Threat:** An attacker requests `/static/...`, uploads `../../evil.svg` or `payload.exe`, renames an executable to `.pdf`, mismatches MIME headers, uploads EICAR/malware, or floods memory with an oversized upload.
- **Mitigation:**
  - Uploaded blobs are stored privately in MongoDB GridFS (`document_blobs`) or an isolated `STORAGE_DIR` outside `app/static`, keyed only by random 32-char hex UUIDs (`storage_key`).
  - `validate_extension_and_mime` (`app/file_security.py`) blocks dangerous executables (`.exe`, `.dll`, `.bat`, `.ps1`, `.php`, etc.) and enforces an explicit allowlist + MIME consistency.
  - `verify_file_signature` checks magic bytes (`%PDF-`, PNG, JPEG, GIF, WebP, `PK` OOXML/ZIP, OLE2, RTF) and blocks PE/ELF/Mach-O headers across all uploads.
  - `save_uploaded_blob` (`app/storage.py`) streams uploads in 64KB chunks, enforcing `MAX_UPLOAD_BYTES` mid-stream before completing GridFS/disk writes.
  - `scan_for_malware` runs configurable scanning (`builtin` EICAR signature check, `clamav` TCP `INSTREAM`, or `webhook` HTTP scanner), recording `MALWARE_DETECTED` and rejecting with `422`.
  - Original filenames are sanitized (`app/security.py:sanitize_filename`) and encoded via RFC 5987 `Content-Disposition`.
- **Proof Tests:** `test_xss_neutralization_path_traversal_and_web_csrf`, `test_phase2_file_validation_magic_bytes_and_malware_scan`, `test_empty_and_oversized_upload_rejected`

## 3. Stale Access After Revocation, Expiration, or Share-Token Reuse (G2, Phase 4)
- **Threat:** After `Alice` revokes `Bob`'s access, or after a time-limited share expires, `Bob` tries to continue accessing the file via `/documents/{id}/download`, `/api/documents/{id}/view`, `/s/{share_token}`, `/s/{share_token}/download`, or browser cache.
- **Mitigation:**
  - Zero authorization state is cached in cookies or in memory. Every request resolves live MongoDB state (`revoked_at: None` and `expires_at > now()`).
  - Expired shares are rejected immediately with `403`, hidden from `Shared With Me`, and recorded once as `SHARE_EXPIRED` in `audit_logs`.
  - Updating permissions via `PATCH /api/documents/{id}/shares/{share_id}` or re-sharing rotates `share_token`, invalidating the previous token permanently.
  - All `/view` and `/download` responses emit `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private`.
- **Proof Tests:** `test_g2_immediate_revocation_kills_all_paths_and_tokens`, `test_phase4_share_expiration_management_and_document_versioning`

## 4. Share Token Leakage & Privilege Escalation (G1, G3, G4)
- **Threat:** `Carol` steals `Bob`'s `/s/{share_token}`; a `view`-only user tries `/download` or `/versions/{n}/download`; a recipient tries to share, update shares, upload versions, revoke, delete, or read the audit trail; or an attacker passes `{"role": "admin"}` during signup.
- **Mitigation:**
  - Share links bind strictly to `share.shared_with_user_id == current_user.id`.
  - `require_can_download` rejects `view` users with `403`.
  - `require_can_manage` restricts sharing, share updates, revocation, version uploads, and deletion to `owner` or `admin`.
  - `register_user` ignores client-supplied roles and hardcodes `role="user"`.
- **Proof Tests:** `test_g3_permission_levels_view_cannot_download_or_share`, `test_g4_owners_only_share_revoke_delete_and_audit_access`, `test_auth_lifecycle_and_role_escalation_blocked`

## 5. Audit Log Tampering, Sequence Gaps, & Full Chain Rewrite (G5)
- **Threat:** An attacker deletes/edits audit entries via HTTP (`PUT`/`PATCH`/`DELETE /api/audit/{id}`), deletes a document to erase its trail, races concurrent writes, or obtains direct MongoDB write access and rewrites the entire `audit_logs` hash chain from `seq=1`.
- **Mitigation:**
  - HTTP mutation methods on `/api/audit/*` return `405 Method Not Allowed`.
  - Documents use soft-delete (`deleted_at`), preserving `audit_logs` entries forever.
  - `record_audit` (`app/audit.py`) uses MongoDB multi-document transactions (on replica sets like Atlas) plus optimistic Compare-And-Swap on `audit_chain_head` and a unique `seq` index (`uq_audit_seq`).
  - Periodic and event-driven **external immutable hash anchoring** writes HMAC-SHA256 signed checkpoints (`seq`, `head_hash`, `hmac_signature`) outside MongoDB to `AUDIT_ANCHOR_PATH` (and optional `AUDIT_ANCHOR_WEBHOOK_URL`), verified periodically by `_periodic_audit_verifier` and on every `verify_audit_chain` call.
- **Proof Tests:** `test_g5_audit_trail_completeness_immutability_and_tamper_detection`, `test_phase1_external_anchor_detects_full_mongodb_chain_rewrite`

## 6. Brute-Force Login, Session Fixation, Idle Sessions & CSRF (Phase 3)
- **Threat:** Password guessing against user accounts, reusing a pre-login session cookie (fixation), keeping stolen sessions alive indefinitely, leaving secondary devices logged in after compromise, or cross-site CSRF form/API attacks.
- **Mitigation:**
  - Persistent MongoDB-backed `login_attempts` limiter locks an account/IP for `LOGIN_LOCKOUT_MINUTES` after `LOGIN_MAX_ATTEMPTS` failures (`429 Too Many Requests` + `Retry-After` + `ACCOUNT_LOCKED` audit event).
  - `create_server_session` rotates/revokes any incoming session cookie on login; `resolve_session_from_request` enforces both `expires_at` and `SESSION_IDLE_MINUTES`.
  - `POST /logout-all` & `/api/auth/logout-all` invalidate all active sessions across devices; password reset (`confirm_password_reset`) revokes all active sessions and enforces single-use SHA-256 hashed reset tokens.
  - HTML form POSTs require per-session synchronizer `csrf_token`; cookie-authenticated API calls enforce `Sec-Fetch-Site != cross-site` and `Origin` checks alongside `SameSite=Lax`.
- **Proof Tests:** `test_phase3_rate_limit_session_rotation_logout_all_and_password_reset`, `test_expired_session_rejected_and_cross_site_api_blocked`, `test_xss_neutralization_path_traversal_and_web_csrf`

## 7. Stored XSS via Uploaded Documents
- **Threat:** Uploading `.svg` or `.html` with `<script>` or `onload=` payloads.
- **Mitigation:** `prepare_view_response` serves `.html`/`.htm`/`.xhtml`/`.svg`/`.xml` strictly as `text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Proof Test:** `test_xss_neutralization_path_traversal_and_web_csrf`

## 8. MFA Bypass, Recovery Code Reuse, & Account Takeover
- **Threat:** Bypassing TOTP by calling `/api/auth/login` or `/login` without a second factor, reusing a recovery code, disabling MFA without reauthenticating, or leaking TOTP secrets/recovery codes in MongoDB.
- **Mitigation:**
  - `authenticate_user` issues **no** session cookie or Bearer token when `mfa_enabled=True` until TOTP or a recovery code is verified (`202 mfa_required` on API, `/login/mfa` redirect on Web).
  - TOTP secrets are Fernet-encrypted at rest (`mfa_secret_enc`), recovery codes are stored solely as SHA-256 hashes and atomically pulled on first use (`$pull`), and disabling MFA requires both `current_password` and a valid TOTP/recovery code.
- **Proof Test:** `test_mfa_setup_verify_invalid_totp_recovery_single_use_and_bypass_prevention`

## 9. Unauthorized Search, Corrupted Blobs, Trash Access, & Data Export Leakage
- **Threat:** Inferring private documents via search/filter/pagination, serving corrupted/tampered blobs, accessing trashed documents via old share tokens, or exporting another user's private documents or password hashes.
- **Mitigation:**
  - `search_documents` filters strictly over the authenticated user's owned and active shared documents.
  - `_verify_served_checksum_or_abort` verifies SHA-256 before serving `/view` or `/download`, rejecting mismatches with `409 Conflict` and logging `INTEGRITY_CHECK_FAILED` (while attribution comes from the authenticated audit trail, not the checksum).
  - Soft-deleted (trashed) documents immediately return `404` across all access paths and share tokens; only owners/admins can restore (`RESTORE`) or permanently purge (`PERMANENT_DELETE`) while keeping audit logs intact.
  - `export_user_data` exports only the authenticated user's own metadata and visible audit logs without secrets.
- **Proof Tests:** `test_search_filter_tags_pagination_and_unauthorized_search_prevention`, `test_document_checksum_mismatch_detection`, `test_trash_restore_and_permanent_deletion_authorization`, `test_security_dashboard_session_revocation_export_and_account_deactivation`, `test_encrypted_backup_and_recovery_to_separate_database`

---

## 10. Honest Residual Limitations
1. **Local Host Compromise vs. External Anchor:** When `AUDIT_ANCHOR_WEBHOOK_URL` is not configured, `AUDIT_ANCHOR_PATH` resides on the application host's filesystem. If an attacker compromises **both** MongoDB Atlas *and* the application server host (including `AUDIT_ANCHOR_SECRET`), they could rewrite both logs. For production high-assurance deployments, configure `AUDIT_ANCHOR_WEBHOOK_URL` to stream signed anchors to an independent off-host WORM store.
2. **Browser View-Only DRM:** Server-side enforcement blocks raw binary downloads (`403` on `/download`) and emits `Cache-Control: no-store`, but any pixels/text rendered in a user's browser can still be photographed or screenshotted on the client device.
3. **Optional External Services:** Built-in malware scanning detects the EICAR test signature and executable magic headers; full AV coverage requires running ClamAV (`MALWARE_SCANNER_MODE=clamav`) or an HTTP scanner (`webhook`). Email notifications and password reset emails require configuring `SMTP_HOST` / `SMTP_USER` / `SMTP_PASSWORD` / `SMTP_FROM`, and encrypted backups require setting `BACKUP_ENCRYPTION_KEY`.
