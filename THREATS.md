# TrustVault Threat Model (`THREATS.md`)

This document enumerates the concrete attack vectors considered when designing TrustVault, how the application defeats each one on the server, and the automated tests in `tests/test_trustvault_security.py` that prove each control works.

---

## 1. Broken Object Level Authorization / IDOR (G1)
- **Threat:** An authenticated ordinary user (`Bob`) guesses, increments, or copies another user's (`Alice`) document UUID or `/api/documents/{id}` URL to view or download a private file.
- **Mitigation:**
  - Documents use 122-bit random UUIDv4 IDs (`app/models.py:new_uuid`), preventing sequential enumeration.
  - More importantly, every single document read/preview/download route invokes `require_can_view` or `require_can_download` in `app/authz.py`, querying `Document.owner_id` and active `DocumentShare` rows (`revoked_at IS NULL`) live in the database.
  - Rejected attempts return `403 Forbidden` (or `404` when nonexistent) and write an `ACCESS_DENIED` entry to `audit_logs`.
- **Proof Test:** `test_g1_private_by_default_and_no_unauthorized_access`

## 2. Direct Static File Exposure & Path Traversal (G1)
- **Threat:** An attacker requests `/static/uploads/secret.pdf` directly, or uploads a file named `../../app/main.py` or `../../etc/passwd` to overwrite or read server files.
- **Mitigation:**
  - Uploaded files are never placed under `app/static`. They are streamed into an isolated `STORAGE_DIR` under a freshly generated 32-char hex `storage_key` (`app/storage.py:save_uploaded_blob`).
  - `resolve_blob_path` validates `storage_key.isalnum()` and asserts `target.parent == root`.
  - Original filenames are sanitized (`app/security.py:sanitize_filename`) and encoded safely in `Content-Disposition` (`RFC 5987`).
- **Proof Test:** `test_xss_neutralization_path_traversal_and_web_csrf`

## 3. Stale Access After Revocation / Share-Token Reuse (G2)
- **Threat:** After `Alice` revokes `Bob`'s access, `Bob` tries to continue accessing the file via a previously bookmarked `/documents/{id}/download`, `/api/documents/{id}/view`, `/s/{share_token}`, `/s/{share_token}/download`, or via browser/proxy cache. Alternatively, `Alice` later re-shares the document and `Bob` tries an old leaked `share_token`.
- **Mitigation:**
  - Zero authorization state is cached in cookies or in memory. Every request resolves live database state where `DocumentShare.revoked_at IS NULL`.
  - Re-sharing revokes any prior `DocumentShare` row and issues a fresh `share_token` (`app/services.py:share_document`), so revoked tokens are permanently dead.
  - All `/view` and `/download` responses emit `Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private` and `Pragma: no-cache`.
- **Proof Test:** `test_g2_immediate_revocation_kills_all_paths_and_tokens`

## 4. Share Token Leakage / Cross-User Token Theft (G1, G2)
- **Threat:** `Bob` forwards his `/s/{share_token}` link to `Carol` (who was never granted access), and `Carol` tries to open or download the document.
- **Mitigation:**
  - Share links require authentication and bind strictly to the recipient (`share.shared_with_user_id == current_user.id`) in `app/services.py:resolve_share_token_for_user`. Any other logged-in user receives `403 Forbidden` and triggers an `ACCESS_DENIED` audit log.
- **Proof Test:** `test_g3_permission_levels_view_cannot_download_or_share`

## 5. Horizontal & Vertical Privilege Escalation on Permissions (G3, G4)
- **Threat:**
  1. A user with `view` permission calls `/documents/{id}/download` or `/s/{token}/download` directly, bypassing the hidden Download button in the UI.
  2. A recipient with `view` or `download` calls `POST /documents/{id}/share` to escalate themselves to `download`, share with a third party, revoke other users, or `DELETE /documents/{id}`.
  3. An attacker registers with `{"role": "admin"}` in the JSON body (mass assignment).
- **Mitigation:**
  - `require_can_download` (`app/authz.py`) explicitly rejects `view` users with `403 Forbidden`.
  - `require_can_manage` (`app/authz.py`) strictly restricts share, revoke, and delete operations to `owner` or `admin`.
  - `register_user` (`app/services.py`) ignores any client-supplied role and hardcodes `role="user"`.
- **Proof Tests:** `test_g3_permission_levels_view_cannot_download_or_share`, `test_g4_owners_only_share_revoke_delete_and_audit_access`, `test_auth_lifecycle_and_role_escalation_blocked`

## 6. Audit Log Deletion, Forgery, or Silent Tampering (G5)
- **Threat:** An attacker or rogue user attempts to edit/delete audit entries via HTTP (`PUT`/`PATCH`/`DELETE /api/audit/{id}`), delete a document to wipe its audit trail (`ON DELETE CASCADE`), or tamper directly with rows in the `audit_logs` table.
- **Mitigation:**
  - HTTP mutation methods on `/api/audit/*` are explicitly rejected with `405 Method Not Allowed`.
  - Documents use soft-delete (`deleted_at`) with `ON DELETE RESTRICT` on `audit_logs.document_id`, preserving complete document audit history even after deletion.
  - Database triggers installed by Alembic (`trg_audit_logs_no_update` / `trg_audit_logs_no_delete` on SQLite; `trg_audit_logs_immutable` on PostgreSQL) abort any SQL `UPDATE` or `DELETE` on `audit_logs`.
  - Every `audit_logs` entry computes a SHA-256 `entry_hash` over canonical JSON including `seq`, all event fields, UTC microsecond timestamp, and `prev_hash`. `verify_audit_chain` (`app/audit.py`) detects any gap, reorder, or field mutation.
- **Proof Test:** `test_g5_audit_trail_completeness_immutability_and_tamper_detection`, `test_g4_owners_only_share_revoke_delete_and_audit_access`

## 7. Stored XSS via Malicious Document Uploads
- **Threat:** An attacker uploads an `.svg` or `.html` document containing `<script>alert(document.cookie)</script>` or `<svg onload=...>`, shares it with a victim, and executes JavaScript inside TrustVault's origin when the victim opens `/documents/{id}/view`.
- **Mitigation:**
  - `prepare_view_response` (`app/services.py`) neutralizes `.html`, `.htm`, `.xhtml`, `.svg`, and `.xml` files by serving them as `text/plain; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`.
  - Session cookies are `HttpOnly` so JavaScript cannot read session tokens even in theory.
- **Proof Test:** `test_xss_neutralization_path_traversal_and_web_csrf`

## 8. Session Hijacking, Post-Logout Reuse, & CSRF
- **Threat:**
  1. Reusing a session token after clicking Log Out or after session expiration.
  2. Tricking an authenticated user into submitting a cross-site form/request to share or delete a document.
- **Mitigation:**
  - Sessions are stored server-side in `sessions` as SHA-256 token hashes (`token_hash`) with `expires_at` and `revoked_at`. Logout immediately sets `revoked_at`, invalidating the token on the server.
  - Cookies use `HttpOnly`, `SameSite=Lax`, and `Secure` (in production).
  - HTML form POSTs require a per-session synchronizer `csrf_token` (`verify_csrf_for_form`), while cookie-authenticated API calls enforce `Sec-Fetch-Site != cross-site` and `Origin` checks (`verify_same_origin_for_api`).
- **Proof Tests:** `test_auth_lifecycle_and_role_escalation_blocked`, `test_expired_session_rejected_and_cross_site_api_blocked`, `test_xss_neutralization_path_traversal_and_web_csrf`

## 9. Honest Scope & Residual Risk Note
- **Browser View-Only DRM Limitation:** While `/documents/{id}/view` blocks attachment downloads for `view`-only users (`403` on `/download`, `Content-Disposition: inline`, `Cache-Control: no-store`), any content rendered on a user's screen can theoretically be photographed or screenshotted by the client device. Server-side enforcement prevents unauthorized raw binary retrieval of non-inline formats and cleanly separates `view` vs `download` capabilities and audit events.
