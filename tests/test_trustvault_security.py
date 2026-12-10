from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.audit import verify_audit_chain


def _api_register_and_login(app, email: str, name: str, password: str = "StrongPass123!") -> tuple[TestClient, dict]:
    c = TestClient(app)
    r = c.post("/api/auth/register", json={"email": email, "full_name": name, "password": password})
    assert r.status_code == 201, r.text
    user_data = r.json()
    login_r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert login_r.status_code == 200, login_r.text
    return c, user_data


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m is not None, "CSRF token not found in HTML"
    return m.group(1)


def test_auth_lifecycle_and_role_escalation_blocked(isolated_env):
    app = isolated_env["app"]
    c = TestClient(app)

    # Mass-assignment attempt: passing role='admin' must be ignored
    reg = c.post(
        "/api/auth/register",
        json={
            "email": "attacker@example.com",
            "full_name": "Attacker",
            "password": "Password123!",
            "role": "admin",
        },
    )
    assert reg.status_code == 201
    assert reg.json()["role"] == "user"

    # Wrong password returns 401 and logs LOGIN_FAILED
    bad = c.post("/api/auth/login", json={"email": "attacker@example.com", "password": "wrong"})
    assert bad.status_code == 401

    # Valid login returns token and cookie
    ok = c.post("/api/auth/login", json={"email": "attacker@example.com", "password": "Password123!"})
    assert ok.status_code == 200
    token = ok.json()["access_token"]
    assert ok.json()["user"]["role"] == "user"

    me = c.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200

    # Logout immediately revokes server-side session
    out = c.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 200

    me_after = c.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_after.status_code == 401


def test_g1_private_by_default_and_no_unauthorized_access(isolated_env):
    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice@example.com", "Alice")
    bob, _ = _api_register_and_login(app, "bob@example.com", "Bob")
    anon = TestClient(app)

    up = alice.post(
        "/api/documents/upload",
        data={"title": "Executive Comp"},
        files={"file": ("comp.txt", b"CEO bonus = $1M", "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Unauthenticated cannot reach anything
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401
    assert anon.get(f"/documents/{doc_id}", follow_redirects=False).status_code == 303

    # Bob cannot reach Alice's private document via API or Web routes
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/documents/{doc_id}").status_code == 403
    assert bob.get(f"/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403

    # Guessing a nonexistent document ID returns 404
    assert bob.get(f"/api/documents/{uuid.uuid4()}").status_code == 404

    # Bob's document list does not include Alice's document
    bob_list = bob.get("/api/documents").json()
    assert bob_list["owned"] == []
    assert bob_list["shared"] == []


def test_g2_immediate_revocation_kills_all_paths_and_tokens(isolated_env):
    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice2@example.com", "Alice Two")
    bob, bob_user = _api_register_and_login(app, "bob2@example.com", "Bob Two")

    up = alice.post(
        "/api/documents/upload",
        data={"title": "M&A Term Sheet"},
        files={"file": ("terms.txt", b"Confidential merger terms", "text/plain")},
    )
    doc_id = up.json()["id"]

    share_resp = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "bob2@example.com", "permission": "download"},
    )
    assert share_resp.status_code == 200
    share_token = share_resp.json()["share_token"]

    # Bob can view and download before revocation
    v1 = bob.get(f"/api/documents/{doc_id}/view")
    assert v1.status_code == 200
    assert "no-store" in v1.headers.get("cache-control", "")
    d1 = bob.get(f"/api/documents/{doc_id}/download")
    assert d1.status_code == 200
    assert d1.content == b"Confidential merger terms"
    assert bob.get(f"/api/s/{share_token}").status_code == 200
    assert bob.get(f"/api/s/{share_token}/download").status_code == 200

    # Alice revokes Bob's access
    rev = alice.post(f"/api/documents/{doc_id}/revoke", json={"target_user_id": bob_user["id"]})
    assert rev.status_code == 200

    # Immediately refused on every path
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/s/{share_token}").status_code == 403
    assert bob.get(f"/api/s/{share_token}/download").status_code == 403
    assert bob.get(f"/s/{share_token}").status_code == 403
    assert bob.get(f"/s/{share_token}/download").status_code == 403

    # Even if Alice re-shares later, the old share_token stays permanently revoked
    re_share = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "bob2@example.com", "permission": "view"},
    )
    assert re_share.status_code == 200
    new_token = re_share.json()["share_token"]
    assert new_token != share_token
    assert bob.get(f"/api/s/{share_token}").status_code == 403
    assert bob.get(f"/api/s/{new_token}").status_code == 200


def test_g3_permission_levels_view_cannot_download_or_share(isolated_env):
    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice3@example.com", "Alice Three")
    bob, _ = _api_register_and_login(app, "bob3@example.com", "Bob Three")
    carol, _ = _api_register_and_login(app, "carol3@example.com", "Carol Three")

    up = alice.post(
        "/api/documents/upload",
        data={"title": "Board Deck"},
        files={"file": ("deck.txt", b"Board numbers Q4", "text/plain")},
    )
    doc_id = up.json()["id"]

    sh = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "bob3@example.com", "permission": "view"},
    )
    assert sh.status_code == 200
    bob_token = sh.json()["share_token"]

    # Bob can view, but CANNOT download via direct endpoint or share token
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/s/{bob_token}").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/s/{bob_token}/download").status_code == 403

    # Bob cannot escalate himself or share with Carol
    assert (
        bob.post(
            f"/api/documents/{doc_id}/share",
            json={"target_email": "bob3@example.com", "permission": "download"},
        ).status_code
        == 403
    )
    assert (
        bob.post(
            f"/api/documents/{doc_id}/share",
            json={"target_email": "carol3@example.com", "permission": "view"},
        ).status_code
        == 403
    )

    # Carol cannot steal/use Bob's share_token
    assert carol.get(f"/api/s/{bob_token}").status_code == 403


def test_g4_owners_only_share_revoke_delete_and_audit_access(isolated_env):
    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice4@example.com", "Alice Four")
    bob, bob_user = _api_register_and_login(app, "bob4@example.com", "Bob Four")
    carol, _ = _api_register_and_login(app, "carol4@example.com", "Carol Four")

    up = alice.post(
        "/api/documents/upload",
        data={"title": "Owner Only Doc"},
        files={"file": ("owner.txt", b"Secret owner file", "text/plain")},
    )
    doc_id = up.json()["id"]

    # Grant Bob full download access — Bob is STILL not an owner
    alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "bob4@example.com", "permission": "download"},
    )

    # Bob & Carol cannot share, revoke, delete, or read document audit trail
    for actor in (bob, carol):
        assert (
            actor.post(
                f"/api/documents/{doc_id}/share",
                json={"target_email": "carol4@example.com", "permission": "view"},
            ).status_code
            == 403
        )
        assert (
            actor.post(
                f"/api/documents/{doc_id}/revoke",
                json={"target_user_id": bob_user["id"]},
            ).status_code
            == 403
        )
        assert actor.delete(f"/api/documents/{doc_id}").status_code == 403
        assert actor.get(f"/api/audit?document_id={doc_id}").status_code == 403

    # Owner deletes document -> succeeds, blob removed, Bob blocked, audit preserved
    del_resp = alice.delete(f"/api/documents/{doc_id}")
    assert del_resp.status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 404
    audit_resp = alice.get(f"/api/audit?document_id={doc_id}")
    assert audit_resp.status_code == 200
    actions = [e["action"] for e in audit_resp.json()["entries"]]
    assert "UPLOAD" in actions
    assert "SHARE" in actions
    assert "DELETE" in actions


def test_g5_audit_trail_completeness_immutability_and_tamper_detection(isolated_env):
    app = isolated_env["app"]
    db = isolated_env["db"]

    alice, _ = _api_register_and_login(app, "alice5@example.com", "Alice Five")
    bob, bob_user = _api_register_and_login(app, "bob5@example.com", "Bob Five")

    up = alice.post(
        "/api/documents/upload",
        data={"title": "Audit Doc"},
        files={"file": ("audit.txt", b"Audit content", "text/plain")},
    )
    doc_id = up.json()["id"]
    alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "bob5@example.com", "permission": "download"},
    )
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200
    alice.post(f"/api/documents/{doc_id}/revoke", json={"target_user_id": bob_user["id"]})

    # Exactly one entry per action on this doc
    doc_entries = alice.get(f"/api/audit?document_id={doc_id}").json()["entries"]
    doc_actions = [e["action"] for e in doc_entries]
    assert doc_actions.count("UPLOAD") == 1
    assert doc_actions.count("SHARE") == 1
    assert doc_actions.count("VIEW") == 1
    assert doc_actions.count("DOWNLOAD") == 1
    assert doc_actions.count("REVOKE") == 1

    # Chain verification passes
    verify_resp = alice.get("/api/audit/verify").json()
    assert verify_resp["valid"] is True
    assert verify_resp["total_entries"] >= 7

    # App endpoints forbid editing or deleting audit entries
    first_id = doc_entries[0]["id"]
    assert alice.delete(f"/api/audit/{first_id}").status_code == 405
    assert alice.put(f"/api/audit/{first_id}", json={"action": "FAKE"}).status_code == 405
    assert alice.patch(f"/api/audit/{first_id}", json={"action": "FAKE"}).status_code == 405

    # Simulate direct DB tampering in MongoDB -> hash chain detects exact seq!
    db["audit_logs"].update_one({"seq": 2}, {"$set": {"action": "FORGED"}})
    tamper_check = verify_audit_chain(db)
    assert tamper_check["valid"] is False
    assert tamper_check["broken_seq"] == 2

    # Simulate row deletion gap -> hash chain detects gap!
    db["audit_logs"].delete_one({"seq": 1})
    gap_check = verify_audit_chain(db)
    assert gap_check["valid"] is False
    assert gap_check["broken_seq"] == 1


def test_xss_neutralization_path_traversal_and_web_csrf(isolated_env):
    app = isolated_env["app"]
    storage_dir = isolated_env["storage_dir"]
    c = TestClient(app)

    # Register via Web HTML form
    r = c.post(
        "/register",
        data={"full_name": "Web User", "email": "web@example.com", "password": "WebPassword123!"},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "My Documents" in r.text
    csrf = _extract_csrf(r.text)

    # Missing CSRF on web form upload must be rejected (403)
    bad_up = c.post(
        "/documents/upload",
        data={"csrf_token": "wrong-token", "title": "Bad"},
        files={"file": ("x.txt", b"hi", "text/plain")},
    )
    assert bad_up.status_code == 403

    # Upload malicious SVG/HTML with path traversal filename
    ok_up = c.post(
        "/documents/upload",
        data={"csrf_token": csrf, "title": "XSS Probe"},
        files={"file": ("../../evil.svg", b"<svg onload=alert(1)><script>alert(2)</script></svg>", "image/svg+xml")},
        follow_redirects=False,
    )
    assert ok_up.status_code == 303
    doc_url = ok_up.headers["location"].split("?")[0]
    doc_id = doc_url.rsplit("/", 1)[-1]

    # Verify blob stored safely inside storage_dir with UUID key (no path traversal)
    stored_files = list(storage_dir.iterdir())
    assert len(stored_files) == 1
    assert "evil" not in stored_files[0].name

    # View response neutralizes SVG/HTML to text/plain with sandbox CSP and nosniff
    view = c.get(f"/documents/{doc_id}/view")
    assert view.status_code == 200
    assert view.headers["content-type"].startswith("text/plain")
    assert view.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in view.headers.get("content-security-policy", "")


def test_admin_can_inspect_audit_and_manage(isolated_env):
    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice_adm@example.com", "Alice")
    up = alice.post(
        "/api/documents/upload",
        data={"title": "Sensitive Doc"},
        files={"file": ("sens.txt", b"top secret", "text/plain")},
    )
    doc_id = up.json()["id"]

    admin_client = TestClient(app)
    login = admin_client.post(
        "/api/auth/login",
        json={"email": "admin@trustvault.local", "password": "AdminStrongPass!99"},
    )
    assert login.status_code == 200
    assert login.json()["user"]["role"] == "admin"

    audit = admin_client.get(f"/api/audit?document_id={doc_id}")
    assert audit.status_code == 200
    assert len(audit.json()["entries"]) == 1
    assert audit.json()["entries"][0]["action"] == "UPLOAD"


def test_expired_session_rejected_and_cross_site_api_blocked(isolated_env):
    app = isolated_env["app"]
    db = isolated_env["db"]
    alice, _ = _api_register_and_login(app, "alice_exp@example.com", "Alice Exp")

    # Cross-site cookie request must be refused by Sec-Fetch-Site / Origin check
    cross = alice.post(
        "/api/documents/upload",
        headers={"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
        files={"file": ("x.txt", b"hello", "text/plain")},
    )
    assert cross.status_code == 403

    # Expire session in MongoDB -> immediately rejected
    db["sessions"].update_many({}, {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(minutes=5)}})
    assert alice.get("/api/auth/me").status_code == 401


def test_web_ui_end_to_end_share_view_only_and_revoke(isolated_env):
    app = isolated_env["app"]
    alice_web = TestClient(app)
    bob_web = TestClient(app)

    alice_web.post(
        "/register",
        data={"full_name": "Alice Web", "email": "alicew@example.com", "password": "Password123!"},
        follow_redirects=True,
    )
    bob_reg = bob_web.post(
        "/register",
        data={"full_name": "Bob Web", "email": "bobw@example.com", "password": "Password123!"},
        follow_redirects=True,
    )
    assert bob_reg.status_code == 200

    docs_page = alice_web.get("/documents")
    alice_csrf = _extract_csrf(docs_page.text)

    up = alice_web.post(
        "/documents/upload",
        data={"csrf_token": alice_csrf, "title": "UI Contract"},
        files={"file": ("contract.txt", b"Confidential contract body", "text/plain")},
        follow_redirects=True,
    )
    assert up.status_code == 200
    doc_id = str(up.url).split("/documents/")[-1].split("?")[0]

    # Share with Bob as view-only via HTML form
    sh = alice_web.post(
        f"/documents/{doc_id}/share",
        data={"csrf_token": alice_csrf, "target_email": "bobw@example.com", "permission": "view"},
        follow_redirects=True,
    )
    assert sh.status_code == 200
    assert "bobw@example.com" in sh.text

    # Bob sees it in Shared With Me, can view, cannot download
    bob_docs = bob_web.get("/documents")
    assert "UI Contract" in bob_docs.text
    assert bob_web.get(f"/documents/{doc_id}").status_code == 200
    assert bob_web.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob_web.get(f"/documents/{doc_id}/download").status_code == 403

    # Alice revokes via HTML form
    bob_id_match = re.search(r'name="target_user_id"\s+value="([^"]+)"', sh.text)
    assert bob_id_match is not None
    rev = alice_web.post(
        f"/documents/{doc_id}/revoke",
        data={"csrf_token": alice_csrf, "target_user_id": bob_id_match.group(1)},
        follow_redirects=True,
    )
    assert rev.status_code == 200

    # Bob immediately loses access
    assert bob_web.get(f"/documents/{doc_id}").status_code == 403
    assert bob_web.get(f"/documents/{doc_id}/view").status_code == 403

    # Audit page renders cleanly for Alice and shows integrity verified
    audit_page = alice_web.get("/audit")
    assert audit_page.status_code == 200
    assert "Chain Integrity Verified" in audit_page.text


def test_empty_and_oversized_upload_rejected(isolated_env, monkeypatch):
    from app import config as app_config

    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice_sz@example.com", "Alice Size")

    empty = alice.post(
        "/api/documents/upload",
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty.status_code == 400

    monkeypatch.setattr(app_config.settings, "max_upload_bytes", 16)
    big = alice.post(
        "/api/documents/upload",
        files={"file": ("big.txt", b"0123456789abcdef0", "text/plain")},
    )
    assert big.status_code == 413


def test_phase1_external_anchor_detects_full_mongodb_chain_rewrite(isolated_env):
    from app.audit import GENESIS_HASH, compute_entry_hash, verify_audit_chain

    app = isolated_env["app"]
    db = isolated_env["db"]
    alice, _ = _api_register_and_login(app, "alice_anc@example.com", "Alice Anc")
    alice.post(
        "/api/documents/upload",
        data={"title": "Anchored Doc"},
        files={"file": ("anc.txt", b"anchor check", "text/plain")},
    )

    # Confirm valid before tampering
    ok = alice.get("/api/audit/verify").json()
    assert ok["valid"] is True
    assert ok["anchors_checked"] >= 1

    # Simulate an attacker with DB write access rewriting the entire MongoDB chain cleanly from seq=1
    docs = list(db["audit_logs"].find({}).sort("seq", 1))
    prev = GENESIS_HASH
    for d in docs:
        if d["seq"] == 1:
            d["action"] = "REWRITTEN_ACTION"
        new_hash = compute_entry_hash(
            seq=d["seq"],
            actor_id=d.get("actor_id"),
            actor_email=d["actor_email"],
            action=d["action"],
            document_id=d.get("document_id"),
            document_title=d.get("document_title"),
            target_user_id=d.get("target_user_id"),
            target_email=d.get("target_email"),
            permission=d.get("permission"),
            ip_address=d.get("ip_address"),
            details=d.get("details"),
            created_at=d["created_at"],
            prev_hash=prev,
        )
        db["audit_logs"].update_one(
            {"_id": d["_id"]},
            {"$set": {"action": d["action"], "prev_hash": prev, "entry_hash": new_hash}},
        )
        prev = new_hash
    db["audit_chain_head"].update_one({"_id": "head"}, {"$set": {"last_hash": prev}})

    # Even though the internal MongoDB chain is self-consistent, external anchor catches the rewrite!
    check = verify_audit_chain(db)
    assert check["valid"] is False
    assert "External anchor mismatch" in check["error"]


def test_phase2_file_validation_magic_bytes_and_malware_scan(isolated_env):
    from app.file_security import EICAR_SIGNATURE

    app = isolated_env["app"]
    alice, _ = _api_register_and_login(app, "alice_fs@example.com", "Alice Files")

    # 1. Blocked executable extension
    exe = alice.post(
        "/api/documents/upload",
        files={"file": ("payload.exe", b"MZ\x90\x00evil", "application/octet-stream")},
    )
    assert exe.status_code == 400

    # 2. Spoofed PDF containing Windows PE header or text
    spoof_pdf = alice.post(
        "/api/documents/upload",
        files={"file": ("fake.pdf", b"MZ\x90\x00not a pdf", "application/pdf")},
    )
    assert spoof_pdf.status_code == 400

    # 3. MIME mismatch (PNG file claiming application/pdf)
    mime_bad = alice.post(
        "/api/documents/upload",
        files={"file": ("pic.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "application/pdf")},
    )
    assert mime_bad.status_code == 400

    # 4. Malware signature (EICAR) rejected and logged
    eicar = alice.post(
        "/api/documents/upload",
        files={"file": ("eicar.txt", EICAR_SIGNATURE, "text/plain")},
    )
    assert eicar.status_code == 422
    audit = alice.get("/api/audit").json()["entries"]
    assert any(e["action"] == "MALWARE_DETECTED" for e in audit)

    # 5. Valid PDF magic signature succeeds
    good_pdf = alice.post(
        "/api/documents/upload",
        files={"file": ("valid.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", "application/pdf")},
    )
    assert good_pdf.status_code == 201


def test_phase3_rate_limit_session_rotation_logout_all_and_password_reset(isolated_env, monkeypatch):
    from app import config as app_config
    from app.services import request_password_reset

    app = isolated_env["app"]
    db = isolated_env["db"]
    monkeypatch.setattr(app_config.settings, "login_max_attempts", 3)

    c1 = TestClient(app)
    c1.post("/api/auth/register", json={"email": "sec@example.com", "full_name": "Sec User", "password": "Password123!"})

    # 3 failed logins trigger lockout -> 4th attempt returns 429
    for _ in range(3):
        r = c1.post("/api/auth/login", json={"email": "sec@example.com", "password": "wrong"})
        assert r.status_code == 401
    locked = c1.post("/api/auth/login", json={"email": "sec@example.com", "password": "Password123!"})
    assert locked.status_code == 429
    assert "retry-after" in {k.lower() for k in locked.headers.keys()}

    # Clear lock and test session rotation + logout-all
    db["login_attempts"].delete_many({})
    login1 = c1.post("/api/auth/login", json={"email": "sec@example.com", "password": "Password123!"})
    assert login1.status_code == 200
    tok1 = login1.json()["access_token"]

    # Logging in again on same client rotates old cookie session
    login2 = c1.post("/api/auth/login", json={"email": "sec@example.com", "password": "Password123!"})
    assert login2.status_code == 200
    tok2 = login2.json()["access_token"]
    assert tok1 != tok2
    assert c1.get("/api/auth/me", headers={"Authorization": f"Bearer {tok1}"}).status_code == 401
    assert c1.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 200

    # Second device login
    c2 = TestClient(app)
    login3 = c2.post("/api/auth/login", json={"email": "sec@example.com", "password": "Password123!"})
    tok3 = login3.json()["access_token"]
    assert c2.get("/api/auth/me", headers={"Authorization": f"Bearer {tok3}"}).status_code == 200

    # Logout all devices revokes both tok2 and tok3
    out_all = c1.post("/api/auth/logout-all", headers={"Authorization": f"Bearer {tok2}"})
    assert out_all.status_code == 200
    assert out_all.json()["revoked_sessions"] >= 2
    assert c1.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401
    assert c2.get("/api/auth/me", headers={"Authorization": f"Bearer {tok3}"}).status_code == 401

    # Idle session timeout
    login4 = c2.post("/api/auth/login", json={"email": "sec@example.com", "password": "Password123!"})
    tok4 = login4.json()["access_token"]
    db["sessions"].update_many({}, {"$set": {"last_seen_at": datetime.now(timezone.utc) - timedelta(hours=5)}})
    assert c2.get("/api/auth/me", headers={"Authorization": f"Bearer {tok4}"}).status_code == 401

    # Password reset flow with injected mail capture
    sent: list[tuple[str, str, str]] = []
    request_password_reset(
        db,
        email="sec@example.com",
        ip="127.0.0.1",
        email_sender=lambda to, subj, body: sent.append((to, subj, body)),
    )
    assert len(sent) == 1
    m = re.search(r"token=([A-Za-z0-9_-]+)", sent[0][2])
    assert m is not None
    reset_token = m.group(1)

    confirm = c1.post("/api/auth/password-reset/confirm", json={"token": reset_token, "new_password": "NewStrongPass!99"})
    assert confirm.status_code == 200
    # Token is single-use
    assert c1.post("/api/auth/password-reset/confirm", json={"token": reset_token, "new_password": "AnotherPass!99"}).status_code == 400
    # New password works
    assert c1.post("/api/auth/login", json={"email": "sec@example.com", "password": "NewStrongPass!99"}).status_code == 200


def test_phase4_share_expiration_management_and_document_versioning(isolated_env):
    app = isolated_env["app"]
    db = isolated_env["db"]
    alice, _ = _api_register_and_login(app, "alice_p4@example.com", "Alice P4")
    bob, _ = _api_register_and_login(app, "bob_p4@example.com", "Bob P4")

    # Upload v1
    up = alice.post(
        "/api/documents/upload",
        data={"title": "Policy Doc"},
        files={"file": ("policy.txt", b"Version 1 content", "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]
    assert up.json()["current_version"] == 1

    # Share with Bob as 'view' expiring in 2 hours
    sh = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"target_email": "bob_p4@example.com", "permission": "view", "expires_in_hours": 2},
    )
    assert sh.status_code == 200
    share_id = sh.json()["share_id"]
    share_token = sh.json()["share_token"]
    assert sh.json()["expires_at"] is not None

    # Owner uploads v2
    v2 = alice.post(
        f"/api/documents/{doc_id}/versions",
        data={"comment": "Added compliance section"},
        files={"file": ("policy_v2.txt", b"Version 2 content", "text/plain")},
    )
    assert v2.status_code == 201
    assert v2.json()["version_number"] == 2

    # Bob (view-only) cannot upload a version and cannot download v1 or v2
    assert (
        bob.post(
            f"/api/documents/{doc_id}/versions",
            files={"file": ("evil.txt", b"hijack", "text/plain")},
        ).status_code
        == 403
    )
    assert bob.get(f"/api/documents/{doc_id}/versions/1/view").content == b"Version 1 content"
    assert bob.get(f"/api/documents/{doc_id}/versions/2/view").content == b"Version 2 content"
    assert bob.get(f"/api/documents/{doc_id}/versions/1/download").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/versions/2/download").status_code == 403

    # Owner updates share permission from 'view' -> 'download' via Share Management endpoint
    upd = alice.patch(
        f"/api/documents/{doc_id}/shares/{share_id}",
        json={"permission": "download", "expires_in_hours": 5},
    )
    assert upd.status_code == 200
    assert upd.json()["permission"] == "download"
    new_token = upd.json()["share_token"]
    assert new_token != share_token

    # Old token dead after rotation; Bob can now download v1 & v2 using new access
    assert bob.get(f"/api/s/{share_token}").status_code in (403, 404)
    assert bob.get(f"/api/s/{new_token}").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/versions/1/download").content == b"Version 1 content"
    assert bob.get(f"/api/documents/{doc_id}/versions/2/download").content == b"Version 2 content"

    # Simulate share expiration in DB -> Bob immediately denied & SHARE_EXPIRED logged
    db["document_shares"].update_one(
        {"_id": share_id},
        {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=10)}},
    )
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get(f"/api/s/{new_token}").status_code == 403
    assert bob.get("/api/documents").json()["shared"] == []

    audit_entries = alice.get(f"/api/audit?document_id={doc_id}").json()["entries"]
    actions = [e["action"] for e in audit_entries]
    assert "VERSION_UPLOAD" in actions
    assert "SHARE_UPDATED" in actions
    assert "SHARE_EXPIRED" in actions
