from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import mongomock
import pyotp
import pytest
from fastapi.testclient import TestClient

from app.audit import verify_audit_chain
from app.backup import create_encrypted_backup, restore_encrypted_backup
from app.notifications import set_notification_hook
from app.services import check_and_notify_expiring_shares


def _register_and_login(app, email: str, name: str, password: str = "StrongPass123!") -> tuple[TestClient, dict]:
    c = TestClient(app)
    r = c.post("/api/auth/register", json={"email": email, "full_name": name, "password": password})
    assert r.status_code == 201, r.text
    lr = c.post("/api/auth/login", json={"email": email, "password": password})
    assert lr.status_code == 200, lr.text
    return c, r.json()


def test_mfa_setup_verify_invalid_totp_recovery_single_use_and_bypass_prevention(isolated_env):
    app = isolated_env["app"]
    db = isolated_env["db"]
    alice, alice_user = _register_and_login(app, "mfa_alice@example.com", "Alice MFA")

    # 1. Start MFA setup -> returns QR SVG data URI + secret
    setup = alice.post("/api/auth/mfa/setup")
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["qr_svg_data_uri"].startswith("data:image/svg+xml")

    # Invalid code during enrollment rejected
    bad_enr = alice.post("/api/auth/mfa/enable", json={"code": "000000"})
    assert bad_enr.status_code == 400

    # Valid TOTP enables MFA and returns 8 single-use recovery codes
    totp = pyotp.TOTP(secret)
    enr = alice.post("/api/auth/mfa/enable", json={"code": totp.now()})
    assert enr.status_code == 200
    recovery_codes = enr.json()["recovery_codes"]
    assert len(recovery_codes) == 8

    # Confirm raw recovery codes & raw secret are NOT stored in MongoDB
    raw_user = db["users"].find_one({"_id": alice_user["id"]})
    assert raw_user["mfa_secret_enc"] != secret
    for rc in recovery_codes:
        assert rc not in raw_user["mfa_recovery_hashes"]

    # 2. MFA bypass prevention on API login
    client2 = TestClient(app)
    step1 = client2.post("/api/auth/login", json={"email": "mfa_alice@example.com", "password": "StrongPass123!"})
    assert step1.status_code == 202
    assert step1.json()["mfa_required"] is True
    assert "access_token" not in step1.json()
    assert "tv_session" not in client2.cookies
    mfa_token = step1.json()["mfa_token"]
    assert client2.get("/api/auth/me").status_code == 401

    # Invalid TOTP rejected
    bad_ver = client2.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"})
    assert bad_ver.status_code == 401

    # Valid TOTP completes login
    ok_ver = client2.post("/api/auth/mfa/verify", json={"mfa_token": mfa_token, "code": totp.now()})
    assert ok_ver.status_code == 200
    assert "access_token" in ok_ver.json()
    assert client2.get("/api/auth/me").status_code == 200

    # 3. MFA bypass prevention on Web login (redirects to /login/mfa without setting tv_session)
    web = TestClient(app)
    w1 = web.post(
        "/login",
        data={"email": "mfa_alice@example.com", "password": "StrongPass123!"},
        follow_redirects=False,
    )
    assert w1.status_code == 303
    assert w1.headers["location"] == "/login/mfa"
    assert "tv_session" not in web.cookies

    # 4. Recovery code works ONCE, then fails on second use
    first_rc = recovery_codes[0]
    w2 = web.post("/login/mfa", data={"code": first_rc}, follow_redirects=False)
    assert w2.status_code == 303
    assert w2.headers["location"] == "/documents"
    assert web.get("/documents").status_code == 200

    # Reuse of same recovery code must fail
    client3 = TestClient(app)
    s_rc = client3.post("/api/auth/login", json={"email": "mfa_alice@example.com", "password": "StrongPass123!"})
    mfa_tok2 = s_rc.json()["mfa_token"]
    reuse = client3.post("/api/auth/mfa/verify", json={"mfa_token": mfa_tok2, "code": first_rc})
    assert reuse.status_code == 401

    # 5. Disabling MFA requires correct password + valid code
    assert alice.post("/api/auth/mfa/disable", json={"current_password": "wrong", "code": totp.now()}).status_code == 401
    assert alice.post("/api/auth/mfa/disable", json={"current_password": "StrongPass123!", "code": "000000"}).status_code == 401
    dis = alice.post("/api/auth/mfa/disable", json={"current_password": "StrongPass123!", "code": totp.now()})
    assert dis.status_code == 200
    assert dis.json()["mfa_enabled"] is False


def test_email_notifications_preferences_and_no_secret_leakage(isolated_env):
    app = isolated_env["app"]
    db = isolated_env["db"]
    sent_emails: list[tuple[str, str, str]] = []
    set_notification_hook(lambda to, subj, body: sent_emails.append((to, subj, body)))

    try:
        alice, _ = _register_and_login(app, "notif_alice@example.com", "Alice N")
        bob, bob_user = _register_and_login(app, "notif_bob@example.com", "Bob N")

        up = alice.post(
            "/api/documents/upload",
            data={"title": "Secret Strategy"},
            files={"file": ("strategy.txt", b"TOP SECRET MERGER PAYLOAD", "text/plain")},
        )
        doc_id = up.json()["id"]

        # Share -> sends email without document contents or share token
        sh = alice.post(
            f"/api/documents/{doc_id}/share",
            json={"target_email": "notif_bob@example.com", "permission": "view", "expires_in_hours": 4},
        )
        share_id = sh.json()["share_id"]
        share_token = sh.json()["share_token"]
        assert len(sent_emails) == 1
        assert "Secret Strategy" in sent_emails[0][2]
        assert "TOP SECRET MERGER PAYLOAD" not in sent_emails[0][2]
        assert share_token not in sent_emails[0][2]

        # Permission change -> sends notification
        alice.patch(f"/api/documents/{doc_id}/shares/{share_id}", json={"permission": "download"})
        assert len(sent_emails) == 2

        # Expiring share warning -> sends notification once
        assert check_and_notify_expiring_shares(db, window_hours=24) == 1
        assert len(sent_emails) == 3

        # New version uploaded -> notifies Bob
        alice.post(
            f"/api/documents/{doc_id}/versions",
            files={"file": ("strategy_v2.txt", b"Updated v2 secret", "text/plain")},
        )
        assert len(sent_emails) == 4

        # Disable access_revoked preference -> revoke should skip sending email
        bob.put("/api/account/notifications", json={"prefs": {"access_revoked": False}})
        alice.post(f"/api/documents/{doc_id}/revoke", json={"target_user_id": bob_user["id"]})
        assert len(sent_emails) == 4  # skipped by preference

        # Notification logs never expose share tokens
        logs = list(db["notification_logs"].find({}))
        assert any(l["status"] == "skipped_preference" for l in logs)
        for l in logs:
            assert share_token not in json.dumps(l, default=str)
    finally:
        set_notification_hook(None)


def test_search_filter_tags_pagination_and_unauthorized_search_prevention(isolated_env):
    app = isolated_env["app"]
    alice, _ = _register_and_login(app, "srch_alice@example.com", "Alice Search")
    bob, _ = _register_and_login(app, "srch_bob@example.com", "Bob Search")

    # Alice uploads 3 documents with categories and tags; shares only 1 with Bob
    d1 = alice.post(
        "/api/documents/upload",
        data={"title": "Alpha Finance", "category": "Finance", "tags": "q4, confidential"},
        files={"file": ("alpha.txt", b"alpha", "text/plain")},
    ).json()
    alice.post(
        "/api/documents/upload",
        data={"title": "Private Beta", "category": "Finance", "tags": "q4, private"},
        files={"file": ("beta.txt", b"beta", "text/plain")},
    )
    d3 = alice.post(
        "/api/documents/upload",
        data={"title": "Gamma Legal", "category": "Legal", "tags": "contract"},
        files={"file": ("gamma.txt", b"gamma", "text/plain")},
    ).json()

    alice.post(f"/api/documents/{d1['id']}/share", json={"target_email": "srch_bob@example.com", "permission": "view"})

    # Bob searching for Alice's private document or tag MUST NOT return it
    bob_priv = bob.get("/api/documents/search?q=Private").json()
    assert bob_priv["total"] == 0
    bob_tag = bob.get("/api/documents/search?tag=private").json()
    assert bob_tag["total"] == 0

    # Bob searching for shared doc works with filter & permission
    bob_ok = bob.get("/api/documents/search?scope=shared&category=Finance&permission=view").json()
    assert bob_ok["total"] == 1
    assert bob_ok["items"][0]["id"] == d1["id"]

    # Alice pagination and sorting
    p1 = alice.get("/api/documents/search?scope=owned&sort=filename&page=1&page_size=2").json()
    assert p1["total"] == 3
    assert p1["total_pages"] == 2
    assert len(p1["items"]) == 2
    assert p1["items"][0]["original_filename"] == "alpha.txt"

    # Owner updates metadata
    upd = alice.patch(f"/api/documents/{d3['id']}", json={"category": "Compliance", "tags": ["iso", "audit"]})
    assert upd.status_code == 200
    assert upd.json()["category"] == "Compliance"
    assert upd.json()["tags"] == ["iso", "audit"]


def test_trash_restore_and_permanent_deletion_authorization(isolated_env):
    app = isolated_env["app"]
    alice, _ = _register_and_login(app, "tr_alice@example.com", "Alice Trash")
    bob, _ = _register_and_login(app, "tr_bob@example.com", "Bob Trash")

    up = alice.post(
        "/api/documents/upload",
        data={"title": "Recoverable Doc"},
        files={"file": ("rec.txt", b"important text", "text/plain")},
    )
    doc_id = up.json()["id"]
    sh = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "tr_bob@example.com", "permission": "download"},
    )
    share_token = sh.json()["share_token"]

    # Move to trash
    assert alice.delete(f"/api/documents/{doc_id}").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert bob.get(f"/api/s/{share_token}").status_code == 404

    # Bob cannot view Alice's trash, restore, or permanently delete
    assert bob.get("/api/trash").json()["items"] == []
    assert bob.post(f"/api/documents/{doc_id}/restore").status_code == 403
    assert bob.delete(f"/api/documents/{doc_id}/permanent").status_code == 403

    # Alice sees it in Trash and restores it
    assert len(alice.get("/api/trash").json()["items"]) == 1
    restored = alice.post(f"/api/documents/{doc_id}/restore")
    assert restored.status_code == 200
    assert alice.get(f"/api/documents/{doc_id}/download").content == b"important text"

    # Old share remains revoked after restore (must re-share explicitly)
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403

    # Permanent delete purges blob while preserving audit trail
    assert alice.delete(f"/api/documents/{doc_id}/permanent").status_code == 200
    assert alice.get(f"/api/documents/{doc_id}").status_code == 404
    actions = [e["action"] for e in alice.get(f"/api/audit?document_id={doc_id}").json()["entries"]]
    assert "DELETE" in actions
    assert "RESTORE" in actions
    assert "PERMANENT_DELETE" in actions


def test_document_checksum_mismatch_detection(isolated_env):
    app = isolated_env["app"]
    storage_dir: Path = isolated_env["storage_dir"]
    alice, _ = _register_and_login(app, "chk_alice@example.com", "Alice Integrity")

    up = alice.post(
        "/api/documents/upload",
        data={"title": "Integrity Doc"},
        files={"file": ("int.txt", b"original intact bytes", "text/plain")},
    )
    doc_id = up.json()["id"]

    # Valid integrity check passes
    ok = alice.post(f"/api/documents/{doc_id}/verify-integrity")
    assert ok.status_code == 200
    assert ok.json()["valid"] is True

    # Corrupt the stored blob on disk
    blob_files = [p for p in storage_dir.iterdir() if p.is_file()]
    assert len(blob_files) == 1
    blob_files[0].write_bytes(b"corrupted bytes!!")

    # Serving via /view or /download MUST refuse (409) and audit INTEGRITY_CHECK_FAILED
    assert alice.get(f"/api/documents/{doc_id}/view").status_code == 409
    assert alice.get(f"/api/documents/{doc_id}/download").status_code == 409
    bad = alice.post(f"/api/documents/{doc_id}/verify-integrity")
    assert bad.status_code == 200
    assert bad.json()["valid"] is False

    actions = [e["action"] for e in alice.get(f"/api/audit?document_id={doc_id}").json()["entries"]]
    assert "INTEGRITY_VERIFIED" in actions
    assert "INTEGRITY_CHECK_FAILED" in actions


def test_security_dashboard_session_revocation_export_and_account_deactivation(isolated_env):
    app = isolated_env["app"]
    alice, _ = _register_and_login(app, "acct_alice@example.com", "Alice Account")
    bob, _ = _register_and_login(app, "acct_bob@example.com", "Bob Account")

    # Alice uploads a private doc and opens a second session
    alice_up = alice.post(
        "/api/documents/upload",
        data={"title": "Alice Private"},
        files={"file": ("ap.txt", b"alice secret", "text/plain")},
    ).json()
    bob_up = bob.post(
        "/api/documents/upload",
        data={"title": "Bob Private"},
        files={"file": ("bp.txt", b"bob secret", "text/plain")},
    ).json()
    alice.post(
        f"/api/documents/{alice_up['id']}/share",
        json={"target_email": "acct_bob@example.com", "permission": "view"},
    )

    alice_2 = TestClient(app)
    l2 = alice_2.post("/api/auth/login", json={"email": "acct_alice@example.com", "password": "StrongPass123!"})
    tok2 = l2.json()["access_token"]

    # Security dashboard shows 2 active sessions for Alice; Bob cannot revoke Alice's session
    dash = alice.get("/api/security/dashboard").json()
    assert len(dash["active_sessions"]) == 2
    other_sess_id = [s["id"] for s in dash["active_sessions"] if not s["is_current"]][0]
    assert bob.delete(f"/api/auth/sessions/{other_sess_id}").status_code == 403
    assert alice.delete(f"/api/auth/sessions/{other_sess_id}").status_code == 200
    assert alice_2.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401

    # Export data isolation: Bob's export does not include Bob's password or Alice's private unshared data
    export_resp = bob.get("/api/account/export")
    assert export_resp.status_code == 200
    exp = export_resp.json()
    assert len(exp["owned_documents"]) == 1
    assert exp["owned_documents"][0]["id"] == bob_up["id"]
    assert "password_hash" not in json.dumps(exp)

    # Profile & password update
    assert alice.patch("/api/account/profile", json={"full_name": "Alice Updated"}).json()["full_name"] == "Alice Updated"
    assert (
        alice.post(
            "/api/account/password",
            json={"current_password": "wrong", "new_password": "NewStrongPass!99"},
        ).status_code
        == 401
    )
    assert (
        alice.post(
            "/api/account/password",
            json={"current_password": "StrongPass123!", "new_password": "NewStrongPass!99"},
        ).status_code
        == 200
    )

    # Account deactivation revokes all active shares & sessions, blocks login, preserves audit trail
    deact = alice.post("/api/account/deactivate", json={"current_password": "NewStrongPass!99"})
    assert deact.status_code == 200
    assert alice.get("/api/auth/me").status_code == 401
    assert bob.get(f"/api/documents/{alice_up['id']}/view").status_code == 403
    assert (
        TestClient(app)
        .post("/api/auth/login", json={"email": "acct_alice@example.com", "password": "NewStrongPass!99"})
        .status_code
        == 403
    )


def test_encrypted_backup_and_recovery_to_separate_database(isolated_env, tmp_path: Path):
    app = isolated_env["app"]
    db = isolated_env["db"]
    storage_dir: Path = isolated_env["storage_dir"]
    anchor_file: Path = isolated_env["anchor_file"]

    alice, _ = _register_and_login(app, "bak_alice@example.com", "Alice Backup")
    up = alice.post(
        "/api/documents/upload",
        data={"title": "Backup Target", "category": "Archive", "tags": "critical"},
        files={"file": ("bak.txt", b"Backup payload v1", "text/plain")},
    ).json()
    alice.post(
        f"/api/documents/{up['id']}/versions",
        data={"comment": "v2"},
        files={"file": ("bak_v2.txt", b"Backup payload v2", "text/plain")},
    )

    backup_file = tmp_path / "trustvault.enc.bak"
    key = "SuperStrongBackupPassphrase!2026"
    summary = create_encrypted_backup(db, output_path=backup_file, encryption_key=key, storage_dir=storage_dir)
    assert summary["blobs_backed_up"] == 2
    assert b"Backup payload" not in backup_file.read_bytes()

    # Wrong key fails decryption
    recovery_client = mongomock.MongoClient(tz_aware=True)
    recovery_db = recovery_client["trustvault_recovery_test"]
    recovery_storage = tmp_path / "recovery_blobs"
    with pytest.raises(ValueError):
        restore_encrypted_backup(
            recovery_db,
            backup_path=backup_file,
            encryption_key="WrongPassphrase123",
            target_storage_dir=recovery_storage,
            anchor_path=anchor_file,
        )

    # Correct key restores cleanly into separate recovery database and verifies checksums + audit chain
    report = restore_encrypted_backup(
        recovery_db,
        backup_path=backup_file,
        encryption_key=key,
        target_storage_dir=recovery_storage,
        anchor_path=anchor_file,
    )
    assert report["restored_documents"] == 1
    assert report["checksums_verified"] == 3  # 1 doc head + 2 versions
    assert report["checksum_failures"] == []
    assert report["audit_chain_valid"] is True
    assert verify_audit_chain(recovery_db, anchor_path=anchor_file)["valid"] is True
    recovery_client.close()


def test_web_ui_pages_render_and_mfa_flow_works(isolated_env):
    app = isolated_env["app"]
    c = TestClient(app)
    r = c.post(
        "/register",
        data={"full_name": "UI Tester", "email": "ui_adv@example.com", "password": "Password123!"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Search &amp; Filter Documents" in r.text or "Search & Filter Documents" in r.text

    for path in ("/documents?tab=owned", "/documents?tab=shared", "/trash", "/security", "/audit", "/settings/mfa", "/settings/notifications", "/settings/account"):
        resp = c.get(path)
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
