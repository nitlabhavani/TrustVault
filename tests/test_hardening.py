"""Security hardening & end-to-end walkthrough. Each test names the audit finding it closes."""
import hashlib
import os
import re
import subprocess
import sys
import threading
from datetime import timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from app import audit, config
from app.db import SessionLocal, engine
from app.main import app
from app.models import now
from conftest import Client, make_user, user_id, tampering, ROOT, PDF, PW


def n_audit():
    with engine.connect() as c:
        return c.execute(text("SELECT COUNT(*) FROM audit_log")).scalar()


# ---- Finding 3: concurrent audit writes ----
def test_concurrent_audit_writes_have_no_gaps_or_forks():
    results, before = [], n_audit()

    def worker():
        for _ in range(10):
            db = SessionLocal()
            try:
                audit.record(db, None, "login")
                db.commit()
                results.append("ok")
            except Exception as e:  # any failure is a test failure
                db.rollback()
                results.append(repr(e))
            finally:
                db.close()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results == ["ok"] * 80
    assert n_audit() == before + 80
    with SessionLocal() as db:
        v = audit.verify(db)
    assert v["ok"] is True and v["checked"] == n_audit()


def test_a_rolled_back_action_leaves_no_audit_entry():
    before = n_audit()
    db = SessionLocal()
    audit.record(db, None, "login")
    db.rollback()
    db.close()
    assert n_audit() == before
    with SessionLocal() as db:
        assert audit.verify(db)["ok"] is True  # head moved back with the rollback


def test_deleting_the_newest_entries_is_detected_via_the_head(alice, admin):
    alice.upload()
    with tampering():
        with engine.begin() as c:
            c.execute(text("DELETE FROM audit_log WHERE seq=(SELECT MAX(seq) FROM audit_log)"))
        res = admin.c.get("/audit/verify").json()
        assert res["ok"] is False and res["reason"] == "head_mismatch"


def test_removing_a_middle_entry_is_detected(alice, admin):
    alice.upload(); alice.upload()
    with tampering():
        with engine.begin() as c:
            c.execute(text("DELETE FROM audit_log WHERE seq=(SELECT MAX(seq)-1 FROM audit_log)"))
        res = admin.c.get("/audit/verify").json()
        assert res["ok"] is False and res["reason"] == "chain_broken"


# ---- Finding 9: assert replaced ----
def test_unknown_audit_action_is_rejected_even_with_python_O():
    code = "from app import audit\ntry:\n    audit.record(None, None, 'bogus')\nexcept ValueError:\n    print('REJECTED')"
    env = {"DATABASE_URL": "sqlite:///:memory:", "PATH": ""}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]  # needed on Windows for asyncio/_overlapped
    out = subprocess.run([sys.executable, "-O", "-c", code], cwd=ROOT, capture_output=True, text=True, env=env)
    assert "REJECTED" in out.stdout, out.stderr


# ---- migration v3 on a database that already has audit history ----
def test_migration_v3_seeds_head_from_existing_log(tmp_path):
    import sqlalchemy as sa
    from migrations import runner
    e = sa.create_engine(f"sqlite:///{tmp_path/'old.db'}")
    runner.run(e, upto=2)  # schema v2 prior to audit_head and rate_limits
    prev = audit.GENESIS
    with e.begin() as c:
        for seq in (1, 2, 3):
            h = audit._digest(seq, prev, "2026-01-01T00:00:00", None, "login", None, None, "")
            c.execute(text("INSERT INTO audit_log VALUES (:s,'2026-01-01T00:00:00',NULL,'login',NULL,NULL,'',:p,:h)"),
                      {"s": seq, "p": prev, "h": h})
            prev = h
    runner.run(e)
    runner.run(e)  # idempotent
    with e.connect() as c:
        assert tuple(c.execute(text("SELECT seq, hash FROM audit_head")).one()) == (3, prev)
    from sqlalchemy.orm import Session
    with Session(e) as db:
        assert audit.verify(db)["ok"] is True


# ---- Finding 4: upload size enforced while streaming ----
def test_oversize_upload_is_refused_with_413_and_stores_nothing(alice):
    before = n_audit()
    big = b"%PDF" + b"x" * (config.MAX_UPLOAD + 1024)
    r = alice.c.post("/documents", data={"csrf": alice.csrf()}, files={"file": ("big.pdf", big, "application/pdf")})
    assert r.status_code == 413
    assert n_audit() == before


def test_streamed_body_without_content_length_is_cut_off():
    c = Client("x@test.local").c
    chunk = b"a" * (256 * 1024)

    def body():
        for _ in range(60):  # 15 MB, no Content-Length header
            yield chunk

    r = c.post("/documents", content=body(), headers={"content-type": "multipart/form-data; boundary=zzz"})
    assert r.status_code == 413


def test_non_upload_posts_have_a_small_body_limit():
    c = Client("x@test.local")
    r = c.c.post("/login", data={"email": "a@b.co", "password": "p" * 200_000, "csrf": "x"})
    assert r.status_code == 413


# ---- Finding 5: cookies fail closed ----
def test_secure_cookie_is_the_default_unless_dev_is_explicit(monkeypatch):
    from fastapi.responses import Response
    from app.security import set_cookie
    monkeypatch.delenv("ENV", raising=False)
    assert config.secure_cookies() is True
    r = Response(); set_cookie(r, "tok")
    assert "secure" in r.headers["set-cookie"].lower() and "httponly" in r.headers["set-cookie"].lower()
    monkeypatch.setenv("ENV", "production"); assert config.secure_cookies() is True
    monkeypatch.setenv("ENV", "development"); assert config.secure_cookies() is False


def test_production_refuses_unsafe_configuration(monkeypatch):
    monkeypatch.setenv("ENV", "production")
    with pytest.raises(RuntimeError, match="Postgres"):
        config.validate("sqlite")
    config.validate("postgresql")
    monkeypatch.setenv("ADMIN_PASSWORD", "short")
    with pytest.raises(RuntimeError, match="12"):
        config.validate("postgresql")


# ---- Finding 8: login/signup CSRF ----
def test_login_and_signup_need_the_pre_session_token():
    c = Client("csrf-check@test.local")
    assert c.c.post("/login", data={"email": c.email, "password": PW}).status_code == 403
    c.c.get("/login")  # now a cookie exists, but we send a different form token
    assert c.c.post("/login", data={"email": c.email, "password": PW, "csrf": "forged"}).status_code == 403
    assert c.c.post("/signup", data={"email": c.email, "password": PW}).status_code == 403


# ---- Finding 2: email probing is capped; plus brute-force cap ----
def test_share_lookups_are_rate_limited_per_user(alice, bob, monkeypatch):
    monkeypatch.setitem(config.LIMITS, "share", (3, 3600))
    doc = alice.upload()
    codes = [alice.share(doc, f"nobody{i}@test.local", "view").status_code for i in range(5)]
    assert codes == [404, 404, 404, 429, 429]
    assert bob.c.get(f"/documents/{doc}").status_code == 404  # still private; limit is per user, not global


def test_login_attempts_are_rate_limited_per_ip(monkeypatch):
    monkeypatch.setitem(config.LIMITS, "login_ip", (3, 600))
    c = Client("nobody@test.local")
    c.c = TestClient(app, follow_redirects=False, client=("10.77.1.1", 4000))
    codes = [c.raw_login("whatever-password").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]
    other = Client("nobody@test.local")
    other.c = TestClient(app, follow_redirects=False, client=("10.77.2.2", 4000))
    assert other.raw_login("whatever-password").status_code == 401  # another address is unaffected


# ---- Finding 10: sessions ----
def _session_hash(client):
    return hashlib.sha256(client.c.cookies.get("tv_session").encode()).hexdigest()


def test_expired_and_idle_sessions_are_rejected_and_deleted(alice):
    sh = _session_hash(alice)
    assert alice.c.get("/documents").status_code == 200
    with engine.begin() as c:
        c.execute(text("UPDATE sessions SET last_seen=:t WHERE token_hash=:h"),
                  {"t": now() - timedelta(minutes=config.IDLE_MINUTES + 1), "h": sh})
    r = alice.c.get("/documents")
    assert r.status_code == 303 and r.headers["location"] == "/login"
    with engine.connect() as c:
        assert c.execute(text("SELECT COUNT(*) FROM sessions WHERE token_hash=:h"), {"h": sh}).scalar() == 0
    bob = make_user("bob")
    with engine.begin() as c:
        c.execute(text("UPDATE sessions SET expires_at=:t WHERE token_hash=:h"),
                  {"t": now() - timedelta(seconds=1), "h": _session_hash(bob)})
    assert bob.c.get("/documents").status_code == 303


def test_logout_kills_the_session_on_the_server(alice):
    stolen = alice.c.cookies.get("tv_session")
    thief = TestClient(app, follow_redirects=False)
    assert thief.get("/documents", headers={"Cookie": f"tv_session={stolen}"}).status_code == 200   # CONTROL: the cookie works
    assert alice.c.post("/logout", data={"csrf": alice.csrf()}).status_code == 303
    assert thief.get("/documents", headers={"Cookie": f"tv_session={stolen}"}).status_code == 303   # and is dead after logout


def test_unknown_and_malformed_session_tokens_are_rejected(alice):
    def status(token):
        return TestClient(app, follow_redirects=False).get("/documents", headers={"Cookie": f"tv_session={token}"}).status_code

    assert status(alice.c.cookies.get("tv_session")) == 200      # CONTROL: this way of presenting a cookie works
    for tok in ("", "x", "a" * 500, "' OR 1=1 --", "null", "../../x", "0" * 43):
        assert status(tok) == 303, tok


# ---- Finding 7: cross-site GETs cannot trigger content delivery or audit rows ----
def test_cross_site_get_of_content_is_not_served_or_logged(alice):
    doc = alice.upload()
    before = n_audit()
    for kind in ("download", "preview"):
        r = alice.c.get(f"/documents/{doc}/{kind}", headers={"sec-fetch-site": "cross-site"})
        assert r.status_code == 303 and r.headers["location"] == f"/documents/{doc}"
        assert b"secret contents" not in r.content
    assert n_audit() == before
    ok = alice.c.get(f"/documents/{doc}/download", headers={"sec-fetch-site": "same-origin"})
    assert ok.status_code == 200 and n_audit() == before + 1


# ---- the evaluator's walkthrough, end to end, with independent accounts ----
def test_evaluator_walkthrough_g1_to_g5(admin):
    owner, reader, outsider = make_user("owner"), make_user("reader"), make_user("outsider")
    doc = owner.upload(name="contract.pdf")
    base = f"/documents/{doc}"

    # G1: private by default; nobody else, anonymous or guessed
    for who in (reader, outsider, Client("anon").c and Client("anon")):
        assert who.c.get(f"{base}/download").status_code in (303, 404)
    assert outsider.c.get(f"{base}/preview").status_code == 404

    # G3: view cannot download, then upgrade to download
    assert owner.share(doc, reader.email, "view").status_code == 303
    assert reader.c.get(f"{base}/preview").status_code == 200
    assert reader.c.get(f"{base}/download").status_code == 403
    assert owner.share(doc, reader.email, "download").status_code == 303
    got = reader.c.get(f"{base}/download")
    assert got.status_code == 200 and got.content == PDF

    # G4: the reader cannot touch sharing, nor can the outsider
    assert reader.share(doc, outsider.email, "download").status_code in (403, 404)
    assert outsider.share(doc, outsider.email, "download").status_code in (403, 404)
    assert outsider.c.get(f"{base}/download").status_code == 404

    # G2: revoke -> the exact same URLs and session fail at once
    assert owner.revoke(doc, user_id(reader.email)).status_code == 303
    for tail in ("", "/preview", "/download"):
        assert reader.c.get(base + tail).status_code == 404

    # G5: one entry per action, in order, and the chain verifies
    with engine.connect() as c:
        actions = [r[0] for r in c.execute(text("SELECT action FROM audit_log WHERE document_id=:d ORDER BY seq"), {"d": doc})]
    assert actions == ["upload", "share", "view", "permission_change", "download", "revoke"]  # view -> download is a permission_change
    v = admin.c.get("/audit/verify").json()
    assert v["ok"] is True and v["checked"] == n_audit()


def test_session_token_is_stored_only_as_a_hash(alice):
    raw = alice.c.cookies.get("tv_session")
    assert len(raw) >= 40  # 256-bit random token, urlsafe
    with engine.connect() as c:
        stored = [r[0] for r in c.execute(text("SELECT token_hash FROM sessions"))]
    assert raw not in stored and hashlib.sha256(raw.encode()).hexdigest() in stored


def test_healthz_reports_db_status_without_leaking_details(monkeypatch):
    c = Client("health@test.local").c
    ok = c.get("/healthz")
    assert ok.status_code == 200 and ok.json() == {"status": "ok"}
    assert "no-store" in ok.headers["cache-control"]

    class BrokenDB:
        def execute(self, *_a, **_k):
            raise RuntimeError("postgresql://secret-user:secret-pass@host/db unreachable")

    from app.db import get_db
    app.dependency_overrides[get_db] = lambda: BrokenDB()
    try:
        bad = c.get("/healthz")
        assert bad.status_code == 503 and bad.json() == {"status": "unavailable"}
        assert "secret-pass" not in bad.text and "postgresql" not in bad.text
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_normalize_db_url_handles_postgres_variants():
    from app.db import normalize_db_url
    assert normalize_db_url("postgres://u:p@h:5432/db") == "postgresql+psycopg2://u:p@h:5432/db"
    assert normalize_db_url("  postgresql://u:p@h:5432/db?sslmode=require  ") == "postgresql+psycopg2://u:p@h:5432/db?sslmode=require"
    assert normalize_db_url("postgresql+psycopg2://u:p@h:5432/db") == "postgresql+psycopg2://u:p@h:5432/db"
    assert normalize_db_url("sqlite:///./trustvault.db") == "sqlite:///./trustvault.db"
