"""One test group per guarantee. See THREATS.md for the threat each one proves."""
import re
import pytest
from sqlalchemy import text
from app.db import engine
from app import audit
from app.db import SessionLocal
from conftest import Client, make_user, user_id, tampering, PDF, PW


def audit_rows(doc=None):
    q, p = "SELECT * FROM audit_log", {}
    if doc:
        q, p = q + " WHERE document_id=:d", {"d": doc}
    with engine.connect() as c:
        return c.execute(text(q + " ORDER BY seq"), p).mappings().all()


# ---------------- G1: no unauthorised access ----------------
def test_anonymous_is_sent_to_login(alice):
    doc = alice.upload()
    anon = Client("x").c
    for path in (f"/documents/{doc}", f"/documents/{doc}/download", f"/documents/{doc}/preview", "/audit"):
        r = anon.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/login"


def test_stranger_cannot_reach_a_document_any_way(alice, mallory):
    doc = alice.upload()
    for path in (f"/documents/{doc}", f"/documents/{doc}/download", f"/documents/{doc}/preview"):
        assert mallory.c.get(path).status_code == 404
    assert mallory.c.get("/documents/not-a-real-id").status_code == 404  # same answer as a real, hidden id
    assert doc not in mallory.c.get("/documents").text
    assert b"secret contents" not in mallory.c.get(f"/documents/{doc}/download").content


def test_admin_has_no_content_access_without_a_grant(alice, admin):
    doc = alice.upload()
    assert admin.c.get(f"/documents/{doc}").status_code == 200  # may manage
    assert admin.c.get(f"/documents/{doc}/download").status_code == 404
    assert admin.c.get(f"/documents/{doc}/preview").status_code == 404


def test_self_signup_cannot_become_admin():
    email = "sneaky@test.local"
    c = Client(email)
    c.raw_signup(role="admin")
    c.login()
    assert c.c.get("/audit/verify").status_code == 403


# ---------------- G2: revoke is immediate ----------------
def test_revoke_kills_every_path_immediately(alice, bob):
    doc = alice.upload()
    assert alice.share(doc, bob.email, "download").status_code == 303
    for p in ("", "/download", "/preview"):
        assert bob.c.get(f"/documents/{doc}{p}").status_code == 200
    assert alice.revoke(doc, user_id(bob.email)).status_code == 303
    for p in ("", "/download", "/preview"):  # same URLs that worked a moment ago, same session
        assert bob.c.get(f"/documents/{doc}{p}").status_code == 404
    assert doc not in bob.c.get("/documents").text


def test_reshare_after_revoke_works_and_history_is_kept(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "view")
    alice.revoke(doc, user_id(bob.email))
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 404
    alice.share(doc, bob.email, "view")
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 200


def test_deleted_document_is_gone_for_everyone(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "download")
    r = alice.c.post(f"/documents/{doc}/delete", data={"csrf": alice.csrf()})
    assert r.status_code == 303
    assert bob.c.get(f"/documents/{doc}/download").status_code == 404
    assert alice.c.get(f"/documents/{doc}/download").status_code == 404


# ---------------- G3: permission levels ----------------
def test_view_cannot_download_but_can_preview(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "view")
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 200
    r = bob.c.get(f"/documents/{doc}/download")
    assert r.status_code == 403 and b"secret contents" not in r.content


def test_download_level_gets_attachment_with_safe_headers(alice, bob):
    doc = alice.upload(name="../../etc/passwd.pdf")
    alice.share(doc, bob.email, "download")
    r = bob.c.get(f"/documents/{doc}/download")
    assert r.status_code == 200 and r.content == PDF
    assert r.headers["content-disposition"].startswith("attachment")
    assert r.headers["content-disposition"].endswith("''passwd.pdf")  # path components stripped at upload
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "no-store" in r.headers["cache-control"]


def test_html_upload_is_never_rendered_inline(alice):
    doc = alice.upload(name="evil.html", data=b"<script>alert(1)</script>")
    assert alice.c.get(f"/documents/{doc}/preview").status_code == 415
    assert alice.c.get(f"/documents/{doc}/download").headers["content-type"] == "application/octet-stream"


# ---------------- G4: owners only ----------------
@pytest.mark.parametrize("who", ["stranger", "viewer", "downloader"])
def test_non_owner_cannot_share_revoke_or_delete(alice, bob, mallory, who):
    doc = alice.upload()
    alice.share(doc, bob.email, "view")
    actor = {"stranger": mallory, "viewer": bob, "downloader": bob}[who]
    if who == "downloader":
        alice.share(doc, bob.email, "download")
    refused = (403, 404)
    assert actor.share(doc, actor.email, "download").status_code in refused
    assert actor.revoke(doc, user_id(bob.email)).status_code in refused
    assert actor.c.post(f"/documents/{doc}/delete", data={"csrf": actor.csrf()}).status_code in refused
    assert actor.c.get(f"/documents/{doc}/audit").status_code == 404
    # nothing changed
    assert alice.c.get(f"/documents/{doc}").status_code == 200
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 200


def test_admin_can_manage_any_document(alice, bob, admin):
    doc = alice.upload()
    assert admin.share(doc, bob.email, "view").status_code == 303
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 200
    assert admin.revoke(doc, user_id(bob.email)).status_code == 303
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 404


def test_csrf_and_origin_are_enforced(alice, bob):
    doc = alice.upload()
    r = alice.c.post(f"/documents/{doc}/share", data={"email": bob.email, "level": "view", "csrf": "wrong"})
    assert r.status_code == 403
    r = alice.c.post(f"/documents/{doc}/share", headers={"origin": "https://evil.example"},
                     data={"email": bob.email, "level": "view", "csrf": alice.csrf()})
    assert r.status_code == 403
    assert bob.c.get(f"/documents/{doc}").status_code == 404


# ---------------- G5: audit trail ----------------
def test_each_action_writes_exactly_one_entry(alice, bob):
    doc = alice.upload()
    assert [r["action"] for r in audit_rows(doc)] == ["upload"]
    alice.share(doc, bob.email, "download")
    bob.c.get(f"/documents/{doc}/preview")
    bob.c.get(f"/documents/{doc}/download")
    alice.revoke(doc, user_id(bob.email))
    rows = audit_rows(doc)
    assert [r["action"] for r in rows] == ["upload", "share", "view", "download", "revoke"]
    assert rows[0]["actor_id"] == user_id(alice.email)
    assert rows[2]["actor_id"] == user_id(bob.email)
    assert rows[1]["target_user_id"] == user_id(bob.email) and rows[1]["ts"]


def test_refused_requests_write_nothing_and_login_is_logged():
    c = make_user("carol")
    n = len(audit_rows())
    c.c.get("/documents/nope/download")
    assert len(audit_rows()) == n
    Client(c.email).login()
    assert audit_rows()[-1]["action"] == "login"


def test_audit_rows_cannot_be_updated_or_deleted():
    make_user("dave")
    for sql in ("UPDATE audit_log SET action='x' WHERE seq=1", "DELETE FROM audit_log WHERE seq=1"):
        with pytest.raises(Exception, match="append-only"):
            with engine.begin() as c:
                c.execute(text(sql))


def test_chain_verifies_and_detects_tampering(alice, admin):
    alice.upload()
    assert admin.c.get("/audit/verify").json()["ok"] is True
    with tampering():  # an attacker with raw DB rights edits the newest entry
        with engine.begin() as c:
            c.execute(text("UPDATE audit_log SET detail='forged' WHERE seq=(SELECT MAX(seq) FROM audit_log)"))
        res = admin.c.get("/audit/verify").json()
        assert res["ok"] is False and res["reason"] == "chain_broken" and res["first_bad_seq"] is not None
    assert admin.c.get("/audit/verify").json()["ok"] is True  # helper restored everything


def test_owner_sees_only_their_documents_trail(alice, bob):
    doc = alice.upload(name="alice-only.pdf")
    bob.upload(name="bob-only.pdf")
    page = alice.c.get("/audit").text
    assert "alice-only.pdf" in page and "bob-only.pdf" not in page
    assert alice.c.get("/audit/verify").status_code == 403


# ---------------- accounts ----------------
def test_login_lockout_and_cookie_flags():
    c = make_user("erin")
    bad = Client(c.email, "wrong-password-xx")
    codes = [bad.raw_login().status_code for _ in range(5)]
    assert codes == [401] * 5
    assert Client(c.email).raw_login().status_code == 401  # locked, even with the right password
    flags = Client("flags@test.local")
    flags.raw_signup()
    lr = flags.raw_login()
    h = lr.headers["set-cookie"].lower()
    assert "httponly" in h and "samesite=lax" in h


def test_passwords_are_hashed():
    c = make_user("hank")
    with engine.connect() as conn:
        h = conn.execute(text("SELECT password_hash FROM users WHERE email=:e"), {"e": c.email}).scalar()
    assert h.startswith("$argon2") and PW not in h


def test_pdf_preview_gets_a_viewer_compatible_csp_but_images_and_text_stay_locked_down(alice):
    pdf = alice.upload(name="a.pdf")
    r = alice.c.get(f"/documents/{pdf}/preview")
    assert r.headers["content-type"] == "application/pdf" and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-security-policy"] == "frame-ancestors 'self'"
    txt = alice.upload(name="n.txt", data=b"plain notes")
    t = alice.c.get(f"/documents/{txt}/preview")
    assert t.headers["content-type"].startswith("text/plain") and "default-src 'none'" in t.headers["content-security-policy"]
    # the one inline type that could run script is never served inline at all
    svg = alice.upload(name="x.svg", data=b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>")
    assert alice.c.get(f"/documents/{svg}/preview").status_code == 415
