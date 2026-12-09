"""Comprehensive security control tests: CSRF, mass assignment, upload abuse, injection, fixation,
failed-transaction atomicity, DB constraints, and NUL-byte handling."""
import hashlib
import re
import threading
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as SASession
from app import audit, config, integrity
from app.db import SessionLocal, engine
from app.main import app
from app.models import now
from conftest import Client, make_user, user_id, tampering, PDF, PW


def one(sql, **p):
    with engine.connect() as c:
        return c.execute(text(sql), p).scalar()


def n_audit():
    return one("SELECT COUNT(*) FROM audit_log")


def csrf_pages(alice):
    return alice.csrf()


# ================= CSRF on EVERY state-changing endpoint =================
def test_every_post_endpoint_refuses_a_missing_or_wrong_csrf_token(alice, admin):
    doc = alice.upload()
    other = make_user("other")          # created first: signing in writes its own (legitimate) login entry
    before = n_audit()
    r = alice.c.post("/documents", data={"csrf": "wrong"}, files={"file": ("a.pdf", PDF, "application/pdf")})
    assert r.status_code == 403
    for path, data in [(f"/documents/{doc}/share", {"email": "x@test.local", "level": "view"}),
                       (f"/documents/{doc}/revoke", {"user_id": "u"}), (f"/documents/{doc}/delete", {}),
                       ("/logout", {}), ("/settings/password", {"current": "a", "new": "b", "confirm": "b"}),
                       ("/settings/sessions/revoke", {})]:
        for token in ("wrong", "x" * 40):
            assert alice.c.post(path, data={"csrf": token, **data}).status_code == 403, (path, token)
        # an empty/missing token is refused too (422 from form validation, before any handler code runs)
        assert alice.c.post(path, data={"csrf": "", **data}).status_code in (403, 422), path
    for path, data in [("/audit/integrity/checkpoint", {}), ("/audit/integrity/receipt", {"receipt": "x"})]:
        assert admin.c.post(path, data={"csrf": "wrong", **data}).status_code == 403, path
    # a token that belongs to someone else's session is just as invalid
    assert alice.c.post(f"/documents/{doc}/delete", data={"csrf": other.csrf()}).status_code == 403
    assert alice.c.get(f"/documents/{doc}").status_code == 200 and n_audit() == before


def test_every_post_endpoint_refuses_anonymous_callers_and_changes_nothing(alice):
    doc = alice.upload()
    before = n_audit()
    anon = Client("anon@test.local").c
    for path, data in [("/documents", {}), (f"/documents/{doc}/share", {"email": "a@b.co", "level": "view"}),
                       (f"/documents/{doc}/revoke", {"user_id": "u"}), (f"/documents/{doc}/delete", {}),
                       ("/logout", {}), ("/settings/password", {"current": "a", "new": "b", "confirm": "b"}),
                       ("/settings/sessions/revoke", {}), ("/audit/integrity/checkpoint", {}),
                       ("/audit/integrity/receipt", {"receipt": "x"})]:
        r = anon.post(path, data={"csrf": "x", **data})
        assert r.status_code in (303, 422), (path, r.status_code)
    assert alice.c.get(f"/documents/{doc}").status_code == 200 and n_audit() == before


def test_wrong_http_methods_and_hidden_schema_endpoints(alice):
    doc = alice.upload()
    for path in (f"/documents/{doc}/share", f"/documents/{doc}/revoke", f"/documents/{doc}/delete", "/logout",
                 "/settings/password", "/audit/integrity/checkpoint"):
        assert alice.c.get(path).status_code == 405, path
    assert alice.c.put(f"/documents/{doc}", data={}).status_code == 405
    assert alice.c.delete(f"/documents/{doc}").status_code == 405
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert alice.c.get(path).status_code == 404, path


# ================= mass assignment: never trust client-supplied owner/role/status =================
def test_client_supplied_owner_role_and_integrity_fields_are_ignored(alice, bob):
    victim = user_id(bob.email)
    r = alice.c.post("/documents", data={"csrf": alice.csrf(), "owner_id": victim, "role": "admin", "sha256": "0" * 64,
                                         "integrity_status": "ok", "size": "1", "deleted_at": "2020-01-01"},
                     files={"file": ("m.pdf", PDF, "application/pdf")})
    doc = r.headers["location"].rsplit("/", 1)[1]
    row = engine.connect().execute(text("SELECT owner_id, sha256, size, deleted_at FROM documents WHERE id=:d"), {"d": doc}).one()
    assert row[0] == user_id(alice.email) and row[1] == hashlib.sha256(PDF).hexdigest() and row[2] == len(PDF) and row[3] is None
    assert bob.c.get(f"/documents/{doc}").status_code == 404
    r = alice.c.post(f"/documents/{doc}/share", data={"csrf": alice.csrf(), "email": bob.email, "level": "view",
                                                       "granted_by": victim, "owner_id": victim, "id": "forced-id"})
    assert r.status_code == 303
    g = engine.connect().execute(text("SELECT granted_by, id FROM grants WHERE document_id=:d"), {"d": doc}).one()
    assert g[0] == user_id(alice.email) and g[1] != "forced-id"
    # naming "my" id on someone else's document gives no rights
    mallory = make_user("mallory")
    assert mallory.c.post(f"/documents/{doc}/delete", data={"csrf": mallory.csrf(), "owner_id": user_id(mallory.email)}).status_code == 404
    assert bob.c.post(f"/documents/{doc}/share", data={"csrf": bob.csrf(), "email": bob.email, "level": "download",
                                                        "owner_id": user_id(bob.email)}).status_code == 403


@pytest.mark.parametrize("level", ["owner", "admin", "manage", "DOWNLOAD", "download ", "view,download", "", "0", "*"])
def test_permission_level_escalation_values_are_rejected(alice, bob, level):
    doc = alice.upload()
    r = alice.share(doc, bob.email, level)
    assert r.status_code in (400, 422)
    assert bob.c.get(f"/documents/{doc}").status_code == 404
    assert one("SELECT COUNT(*) FROM grants WHERE document_id=:d", d=doc) == 0


def test_sharing_with_the_owner_and_revoking_nothing_are_refused(alice, bob):
    doc = alice.upload()
    assert alice.share(doc, alice.email, "view").status_code == 400
    assert alice.revoke(doc, user_id(bob.email)).status_code == 404       # bob never had access
    alice.share(doc, bob.email, "view"); alice.revoke(doc, user_id(bob.email))
    assert alice.revoke(doc, user_id(bob.email)).status_code == 404       # already revoked: not an event
    assert alice.c.post(f"/documents/{doc}/delete", data={"csrf": alice.csrf()}).status_code == 303
    assert alice.c.post(f"/documents/{doc}/delete", data={"csrf": alice.csrf()}).status_code == 404   # no double delete
    acts = [r[0] for r in engine.connect().execute(text("SELECT action FROM audit_log WHERE document_id=:d ORDER BY seq"), {"d": doc})]
    assert acts == ["upload", "share", "revoke", "delete"]


# ================= malicious uploads =================
def test_spoofed_types_never_become_inline_previewable(alice):
    cases = [("report.pdf", b"<html><script>alert(1)</script></html>"),   # HTML pretending to be a PDF
             ("photo.png", b"<svg onload=alert(1)>"),                      # not a PNG
             ("pic.jpg", b"GIF89a-not-a-jpeg"),
             ("notes.txt", b"\xff\xfe\x00\x01\x80binary\x00"),             # not UTF-8 text
             ("invoice.pdf.exe", PDF), ("x.html", b"<b>hi</b>"), ("x.svg", b"<svg/>"), ("x.xml", b"<a/>")]
    for name, data in cases:
        doc = alice.upload(name=name, data=data)
        assert alice.c.get(f"/documents/{doc}/preview").status_code == 415, name
        dl = alice.c.get(f"/documents/{doc}/download")
        assert dl.status_code == 200 and dl.headers["content-type"] == "application/octet-stream", name
        assert dl.headers["content-disposition"].startswith("attachment"), name


def test_empty_upload_is_refused_and_logs_nothing(alice):
    before = n_audit()
    r = alice.c.post("/documents", data={"csrf": alice.csrf()}, files={"file": ("empty.pdf", b"", "application/pdf")})
    assert r.status_code == 400 and n_audit() == before


def test_hostile_filenames_cannot_inject_headers_markup_or_paths(alice):
    evil = ['a\r\nSet-Cookie: pwn=1.pdf', 'a\x00b.pdf', '"><script>alert(1)</script>.txt', "../../etc/passwd",
            "..\\..\\windows\\system32\\x.pdf", "x" * 600 + ".pdf", "résumé 履歴書.pdf", "<img src=x onerror=alert(1)>.pdf"]
    for name in evil:
        doc = alice.upload(name=name)
        stored = one("SELECT filename FROM documents WHERE id=:d", d=doc)
        assert len(stored) <= 200 and not re.search(r"[\x00-\x1f<>\\/]", stored), (name, stored)
        dl = alice.c.get(f"/documents/{doc}/download")
        assert dl.status_code == 200
        cd = dl.headers["content-disposition"]
        assert "\r" not in cd and "\n" not in cd and cd.count(";") == 1 and "set-cookie" not in dl.headers
        page = alice.c.get(f"/documents/{doc}").text
        assert "<script>alert" not in page and "<img src=x" not in page


# ================= injection, guessed ids, traversal =================
def test_injection_and_malformed_ids_never_error_or_leak(alice):
    doc = alice.upload()
    users_before = one("SELECT COUNT(*) FROM users")
    payloads = ["' OR '1'='1", "1; DROP TABLE users;--", "../../etc/passwd", "%00", "00000000-0000-0000-0000-000000000000",
                "a" * 3000, "<script>alert(1)</script>", "${7*7}", "{{7*7}}"]
    for p in payloads:
        for tail in ("", "/preview", "/download", "/access"):
            r = alice.c.get(f"/documents/{quote(p, safe='')}{tail}")
            assert r.status_code in (400, 404, 414), (p, tail, r.status_code)   # 400 = NUL guard
        assert alice.c.get(f"/documents/{doc}/access", params={"q": p}).status_code in (200, 422)
        assert alice.c.get("/audit", params={"doc": p}).status_code in (400, 404)
    assert alice.c.get("/audit", params={"action": "' OR 1=1 --"}).status_code == 400
    r = Client("' OR 1=1 --").raw_login("x")
    assert r.status_code in (401, 422) and one("SELECT COUNT(*) FROM users") == users_before
    assert one("SELECT COUNT(*) FROM documents WHERE id=:d", d=doc) == 1


def test_static_route_cannot_read_source_or_databases():
    c = Client("x").c
    for path in ("/static/../app/main.py", "/static/%2e%2e/app/main.py", "/static/fonts/../../main.py",
                 "/static/..%2f..%2ftrustvault.db", "/static/", "/static/fonts"):
        r = c.get(path)
        assert r.status_code in (404, 307, 400) and b"FastAPI" not in r.content and b"SQLite" not in r.content, path


# ================= accounts =================
def test_signup_validation_and_case_insensitive_duplicates():
    u = make_user("dup")
    for email, pw, msg in [("not-an-email", PW, "valid email"), ("a@b", PW, "valid email"), (f"ok-{u.email}", "short", "at least 10"),
                           (u.email.upper(), PW, "already registered"), (f"  {u.email}  ", PW, "already registered")]:
        r = Client(email, pw).raw_signup()
        assert r.status_code == 400 and msg in r.text, (email, r.status_code)


def test_signup_is_rate_limited_per_address(monkeypatch):
    monkeypatch.setitem(config.LIMITS, "signup_ip", (2, 600))
    c = Client("rl-1@test.local"); c.c = TestClient(app, follow_redirects=False, client=("10.55.1.1", 9))
    codes = []
    for i in range(4):
        c.email = f"rl-{i}-{id(c)}@test.local"
        codes.append(c.raw_signup().status_code)
    assert codes == [303, 303, 429, 429]


def test_login_does_not_reveal_whether_an_account_exists(alice):
    wrong = Client(alice.email, "wrong-password-xx").raw_login()
    ghost = Client("nobody-here@test.local", "wrong-password-xx").raw_login()
    assert wrong.status_code == ghost.status_code == 401
    assert "Wrong email or password." in wrong.text and "Wrong email or password." in ghost.text


def test_session_fixation_attacker_chosen_token_never_becomes_valid(alice):
    victim = Client(alice.email)
    forced = "attacker-chosen-session-token-0123456789"
    pre = victim.pre_csrf()
    resp = victim.c.post("/login", data={"email": alice.email, "password": PW, "csrf": pre},
                         headers={"Cookie": f"tv_pre={victim.c.cookies.get('tv_pre')}; tv_session={forced}"})
    assert resp.status_code == 303
    issued = resp.cookies.get("tv_session")
    assert issued and issued != forced                       # a brand-new token was issued; the planted one was ignored

    def holder(token):
        c = TestClient(app, follow_redirects=False)
        return c.get("/documents", headers={"Cookie": f"tv_session={token}"}).status_code

    assert holder(issued) == 200                             # CONTROL: this mechanism does deliver a valid session
    assert holder(forced) == 303                             # ...so a rejection of the planted token is a real rejection


def test_active_session_refreshes_last_seen_but_only_occasionally(alice):
    sh = hashlib.sha256(alice.c.cookies.get("tv_session").encode()).hexdigest()
    old = now() - timedelta(minutes=5)
    with engine.begin() as c:
        c.execute(text("UPDATE sessions SET last_seen=:t WHERE token_hash=:h"), {"t": old, "h": sh})
    assert alice.c.get("/documents").status_code == 200
    as_dt = lambda v: datetime.fromisoformat(v) if isinstance(v, str) else v   # SQLite hands raw text back
    seen = as_dt(one("SELECT last_seen FROM sessions WHERE token_hash=:h", h=sh))
    assert seen > old + timedelta(minutes=4)            # refreshed
    alice.c.get("/documents")
    assert as_dt(one("SELECT last_seen FROM sessions WHERE token_hash=:h", h=sh)) == seen   # not rewritten on every request


def test_password_change_attempts_are_rate_limited(monkeypatch):
    u = make_user("pwl")
    monkeypatch.setitem(config.LIMITS, "password_change", (2, 3600))
    codes = [u.c.post("/settings/password", data={"csrf": u.csrf(), "current": "wrong-password-xx",
                                                  "new": "a-brand-new-passphrase", "confirm": "a-brand-new-passphrase"}).status_code
             for _ in range(4)]
    assert codes == [400, 400, 429, 429]


# ================= admin =================
def test_admin_can_delete_and_sees_everything_but_cannot_read_content(alice, bob, admin):
    doc = alice.upload(name="admin-target.pdf"); bob.upload(name="bob-private.pdf")
    alice.share(doc, bob.email, "download")
    page = admin.c.get(f"/documents/{doc}").text
    assert f"/documents/{doc}/download" not in page and "<iframe" not in page    # no content access without a grant
    timeline = admin.c.get("/audit").text
    assert "admin-target.pdf" in timeline and "bob-private.pdf" in timeline
    assert "bob-private.pdf" not in alice.c.get("/audit").text
    assert admin.c.post(f"/documents/{doc}/delete", data={"csrf": admin.csrf()}).status_code == 303
    assert bob.c.get(f"/documents/{doc}/download").status_code == 404 and alice.c.get(f"/documents/{doc}").status_code == 404
    who = engine.connect().execute(text("SELECT a.action, u.email FROM audit_log a JOIN users u ON u.id=a.actor_id WHERE a.document_id=:d ORDER BY a.seq DESC LIMIT 1"), {"d": doc}).one()
    assert tuple(who) == ("delete", "admin@test.local")


# ================= concurrency over real HTTP, and failing transactions =================
def test_concurrent_requests_still_write_exactly_one_entry_per_action():
    users = [make_user(f"cc{i}") for i in range(6)]
    before = n_audit()

    def work(i):
        me, nxt = users[i], users[(i + 1) % len(users)]
        docs = [me.upload(name=f"c{i}-{k}.pdf") for k in range(3)]
        assert me.share(docs[0], nxt.email, "view").status_code == 303
        for _ in range(2):
            assert me.c.get(f"/documents/{docs[1]}/preview").status_code == 200
        return docs

    with ThreadPoolExecutor(6) as ex:
        list(ex.map(work, range(6)))
    assert n_audit() - before == 6 * (3 + 1 + 2)          # 3 uploads + 1 share + 2 views each, no more, no less
    with SessionLocal() as db:
        v = audit.verify(db)
    assert v["ok"] is True and v["checked"] == n_audit()
    seqs = [r[0] for r in engine.connect().execute(text("SELECT seq FROM audit_log ORDER BY seq"))]
    assert seqs == list(range(1, len(seqs) + 1))


def _fail_commit_after_audit(monkeypatch):
    state = {"armed": False, "fired": False}
    real_record, real_commit = audit.record, SASession.commit

    def record(*a, **k):
        r = real_record(*a, **k); state["armed"] = True; return r

    def commit(self):
        if state["armed"] and not state["fired"]:
            state["fired"] = True
            raise RuntimeError("simulated commit failure")
        return real_commit(self)

    monkeypatch.setattr(audit, "record", record)
    monkeypatch.setattr(SASession, "commit", commit)
    return state


@pytest.mark.parametrize("action", ["upload", "share", "revoke", "download", "preview"])
def test_if_the_transaction_fails_nothing_is_recorded_and_nothing_is_served(alice, bob, monkeypatch, action):
    doc = alice.upload()
    alice.share(doc, bob.email, "download")
    late = make_user("late")                      # every helper request happens BEFORE the fault injector is armed
    token = alice.csrf()
    docs_before = one("SELECT COUNT(*) FROM documents")
    grants_before = one("SELECT COUNT(*) FROM grants WHERE revoked_at IS NULL")
    audit_before = n_audit()
    c = TestClient(app, raise_server_exceptions=False, follow_redirects=False)
    c.cookies.update(alice.c.cookies)
    state = _fail_commit_after_audit(monkeypatch)
    if action == "upload":
        r = c.post("/documents", data={"csrf": token}, files={"file": ("n.pdf", PDF, "application/pdf")})
    elif action == "share":
        r = c.post(f"/documents/{doc}/share", data={"csrf": token, "email": late.email, "level": "view"})
    elif action == "revoke":
        r = c.post(f"/documents/{doc}/revoke", data={"csrf": token, "user_id": user_id(bob.email)})
    else:
        r = c.get(f"/documents/{doc}/{'preview' if action == 'preview' else 'download'}")
    monkeypatch.undo()
    assert state["fired"], "the fault was never injected: this test would prove nothing"
    assert r.status_code == 500
    assert b"secret contents" not in r.content and PDF not in r.content      # audit failed => the bytes are not served
    assert n_audit() == audit_before                                          # no entry for an action that did not happen
    assert one("SELECT COUNT(*) FROM documents") == docs_before               # no half-created document
    assert one("SELECT COUNT(*) FROM grants WHERE revoked_at IS NULL") == grants_before   # grants untouched
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200         # and a failed revoke did not revoke
    with SessionLocal() as db:
        assert audit.verify(db)["ok"] is True                                 # chain still intact


# ================= database-level guarantees =================
def test_database_itself_rejects_duplicate_active_grants_bad_levels_and_orphans(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "view")
    uid, did = user_id(bob.email), doc
    ins = text("INSERT INTO grants (id, document_id, user_id, level, created_at) VALUES (:i,:d,:u,:l,:t)")
    for params in ({"i": "g-dup", "d": did, "u": uid, "l": "view", "t": now()},               # second ACTIVE grant
                   {"i": "g-lvl", "d": did, "u": user_id(alice.email), "l": "owner", "t": now()},   # level outside the CHECK
                   {"i": "g-orphan", "d": "no-such-doc", "u": uid, "l": "view", "t": now()}):          # foreign key
        with pytest.raises(IntegrityError):
            with engine.begin() as c:
                c.execute(ins, params)
    with pytest.raises(IntegrityError):
        with engine.begin() as c:
            c.execute(text("UPDATE users SET role='superuser' WHERE id=:u"), {"u": uid})
    with pytest.raises(IntegrityError):
        with engine.begin() as c:
            c.execute(text("INSERT INTO audit_log (seq,ts,action,detail,prev_hash,hash) VALUES (1,'t','login','','p','h')"))  # duplicate seq
    # a REVOKED duplicate is legitimate history, not a violation
    alice.revoke(doc, uid); alice.share(doc, bob.email, "download"); alice.revoke(doc, uid); alice.share(doc, bob.email, "view")
    assert one("SELECT COUNT(*) FROM grants WHERE document_id=:d", d=doc) == 3 and one("SELECT COUNT(*) FROM grants WHERE document_id=:d AND revoked_at IS NULL", d=doc) == 1


def test_checkpoint_statuses_distinguish_forgery_deletion_and_rewrite(alice, admin):
    alice.upload()
    admin.c.post("/audit/integrity/checkpoint", data={"csrf": admin.csrf()})
    cp = engine.connect().execute(text("SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1")).mappings().one()

    def status():
        with SessionLocal() as db:
            return {c["id"]: c["status"] for c in integrity.check_checkpoints(db)}[cp["id"]]

    assert status() == "ok"
    with tampering():
        with engine.begin() as c:
            c.execute(text("UPDATE audit_checkpoints SET hmac=:h WHERE id=:i"), {"h": "0" * 64, "i": cp["id"]})
        assert status() == "forged_checkpoint"
    with tampering():
        with engine.begin() as c:
            c.execute(text("UPDATE audit_log SET hash=:h WHERE seq=:s"), {"h": "f" * 64, "s": cp["seq"]})
        assert status() == "chain_mismatch"
    with tampering():
        with engine.begin() as c:
            c.execute(text("DELETE FROM audit_log WHERE seq >= :s"), {"s": cp["seq"]})
        assert status() == "entry_missing"
    assert status() == "ok"
    assert admin.c.get("/audit/checkpoints/999999/receipt").status_code == 404
    assert integrity.parse_receipt("seq: 1\nhash: nothex\ncreated_at: x\nhmac: y") is None
    assert integrity.parse_receipt("seq: -4\nhash: " + "a" * 64 + "\ncreated_at: x\nhmac: " + "b" * 64) is None


@pytest.mark.skipif(engine.dialect.name != "sqlite", reason="SQLite wording")
def test_integrity_center_is_honest_that_sqlite_has_no_roles(admin):
    assert "SQLite has no roles" in admin.c.get("/audit/integrity").text


# ================= NUL bytes: crashed Postgres drivers (found only by running the suite on Postgres) =================
def test_nul_bytes_are_rejected_before_they_can_reach_the_database(alice, bob):
    doc = alice.upload()
    for path in (f"/documents/a%00b", f"/documents/{doc}%00", f"/documents/%00/download", "/documents/a%00b/access"):
        assert alice.c.get(path).status_code == 400, path
    assert alice.c.get("/audit", params={"doc": "a\x00b"}).status_code == 400
    assert alice.c.get("/audit", params={"action": "view\x00"}).status_code == 400
    assert alice.c.get(f"/documents/{doc}/access", params={"q": "a\x00@b.co"}).status_code == 400
    # form fields that feed lookups are refused too (422), never a 500
    assert alice.c.post(f"/documents/{doc}/share", data={"csrf": alice.csrf(), "email": "a\x00@b.co", "level": "view"}).status_code == 422
    assert alice.c.post(f"/documents/{doc}/revoke", data={"csrf": alice.csrf(), "user_id": "a\x00b"}).status_code == 422
    assert Client("x").raw_login("pw").status_code == 401           # sanity: a normal failed login is still a 401
    c = Client("nul\x00@test.local")
    assert c.c.post("/login", data={"email": c.email, "password": "p", "csrf": c.pre_csrf()}).status_code == 422
    assert c.c.post("/signup", data={"email": c.email, "password": PW, "csrf": c.pre_csrf("/signup")}).status_code == 422
    assert alice.c.get(f"/documents/{doc}").status_code == 200       # nothing broke
