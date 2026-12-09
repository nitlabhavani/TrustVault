"""Document Integrity Verification Center and Smart Expiring Document Access tests."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session
from app import audit
from app.db import engine
from app.models import now
from conftest import Client, make_user, user_id, PDF


# ================= 1. Document Integrity Verification Center =================
def test_integrity_center_verifies_match_mismatch_and_failure_without_modifying_bytes(alice, bob, mallory, admin):
    doc = alice.upload(name="ledger.pdf", data=PDF)
    alice.share(doc, bob.email, "view")
    orig_hash = hashlib.sha256(PDF).hexdigest()

    # Center lists accessible docs and never asks for manual fingerprint input
    center = alice.c.get("/integrity")
    assert center.status_code == 200 and "ledger.pdf" in center.text
    assert 'name="sha256"' not in center.text

    # 1) Authorized owner verifies -> VERIFIED, audit logged, document bytes unchanged
    r_ok = alice.c.post(f"/documents/{doc}/verify", data={"csrf": alice.csrf(), "next": "center"})
    assert r_ok.status_code == 303 and "VERIFIED" in r_ok.headers["location"]
    assert "VERIFIED" in alice.c.get(f"/documents/{doc}").text
    with engine.connect() as conn:
        row = conn.execute(text("SELECT content, sha256, integrity_status FROM documents WHERE id=:d"), {"d": doc}).one()
        assert bytes(row[0]) == PDF and row[1] == orig_hash and row[2] == "ok"
        acts = [r[0] for r in conn.execute(text("SELECT action FROM audit_log WHERE document_id=:d ORDER BY seq"), {"d": doc})]
        assert "integrity_verified" in acts

    # Active recipient can verify, and sees ONLY their own runs (not Alice's)
    assert bob.c.post(f"/documents/{doc}/verify", data={"csrf": bob.csrf(), "next": "center"}).status_code == 303
    bob_center = bob.c.get("/integrity").text
    assert alice.email not in bob_center and bob.email in bob_center

    # Unauthorized stranger cannot verify or view verification history
    assert mallory.c.post(f"/documents/{doc}/verify", data={"csrf": mallory.csrf()}).status_code == 404
    mal_center = mallory.c.get("/integrity", params={"doc": doc}).text
    assert "ledger.pdf" not in mal_center and orig_hash[:12] not in mal_center

    # 2) Tampered bytes -> INTEGRITY MISMATCH + audit failure + owner notification
    with engine.begin() as conn:
        conn.execute(text("UPDATE documents SET content=:b WHERE id=:d"), {"b": b"%PDF-1.4\n%TAMPERED\n", "d": doc})
    r_bad = alice.c.post(f"/documents/{doc}/verify", data={"csrf": alice.csrf(), "next": "detail"})
    assert r_bad.status_code == 303 and "INTEGRITY%20MISMATCH" in r_bad.headers["location"]
    assert "INTEGRITY MISMATCH" in alice.c.get(f"/documents/{doc}").text
    alice_notifs = alice.c.get("/notifications/poll").json()["notifications"]
    assert any(n["event_type"] == "integrity_mismatch" for n in alice_notifs)
    assert bob.c.get("/notifications/poll").json()["notifications"] == [
        n for n in bob.c.get("/notifications/poll").json()["notifications"] if n["event_type"] != "integrity_mismatch"
    ]

    # 3) Missing original fingerprint -> VERIFICATION FAILED (fail closed)
    with engine.begin() as conn:
        conn.execute(text("UPDATE documents SET content=:b, sha256=NULL WHERE id=:d"), {"b": PDF, "d": doc})
    r_fail = admin.c.post(f"/documents/{doc}/verify", data={"csrf": admin.csrf(), "next": "detail"})
    assert r_fail.status_code == 303 and "VERIFICATION%20FAILED" in r_fail.headers["location"]
    assert "VERIFICATION FAILED" in admin.c.get(f"/documents/{doc}").text

    # Revoked recipient loses access to verification immediately
    alice.revoke(doc, user_id(bob.email))
    assert bob.c.post(f"/documents/{doc}/verify", data={"csrf": bob.csrf()}).status_code == 404


# ================= 2. Smart Expiring Document Access =================
def test_smart_share_validation_and_expiration_audit_and_notifications(alice, bob):
    doc = alice.upload(name="contract.pdf")

    # Bad expiry / bad max_downloads / conflicting expiry fields rejected
    for bad in ({"expires_at": "2020-01-01T00:00"}, {"expires_at": "not-a-date"},
                {"expires_in_hours": "2", "expires_at": "2099-01-01"},
                {"max_downloads": "0"}, {"max_downloads": "-5"}, {"max_downloads": "abc"}):
        r = alice.c.post(f"/documents/{doc}/share",
                         data={"csrf": alice.csrf(), "email": bob.email, "level": "download", **bad})
        assert r.status_code == 400, bad

    # Valid future expires_at date works
    future = (now() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M")
    ok = alice.c.post(f"/documents/{doc}/share",
                      data={"csrf": alice.csrf(), "email": bob.email, "level": "download", "expires_at": future})
    assert ok.status_code == 303
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200

    # When time passes, backend denies immediately, closes grant, logs grant_expired, and notifies owner
    with engine.begin() as conn:
        conn.execute(text("UPDATE grants SET expires_at=:t WHERE document_id=:d AND revoked_at IS NULL"),
                     {"t": now() - timedelta(minutes=1), "d": doc})
    assert bob.c.get(f"/documents/{doc}/download").status_code == 404
    assert bob.c.get(f"/documents/{doc}").status_code == 404
    with engine.connect() as conn:
        reason = conn.execute(text("SELECT ended_reason FROM grants WHERE document_id=:d"), {"d": doc}).scalar()
        acts = [r[0] for r in conn.execute(text("SELECT action FROM audit_log WHERE document_id=:d"), {"d": doc})]
    assert reason == "expired" and acts.count("grant_expired") == 1
    assert any(n["event_type"] == "share_expired" for n in alice.c.get("/notifications/poll").json()["notifications"])


def test_download_limit_enforcement_integrity_non_consumption_and_revoke(alice, bob):
    doc = alice.upload(name="limited.pdf")
    r = alice.c.post(f"/documents/{doc}/share", data={
        "csrf": alice.csrf(), "email": bob.email, "level": "download", "max_downloads": "2",
    })
    assert r.status_code == 303

    # Previews do not consume download quota
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 200

    # Tampered document (409) does NOT consume download quota
    with engine.begin() as conn:
        conn.execute(text("UPDATE documents SET content=:b WHERE id=:d"), {"b": b"%PDF-1.4\nbad", "d": doc})
    assert bob.c.get(f"/documents/{doc}/download").status_code == 409
    with engine.begin() as conn:
        conn.execute(text("UPDATE documents SET content=:b WHERE id=:d"), {"b": PDF, "d": doc})

    # Downloads 1 and 2 succeed; 3rd is denied automatically
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200
    assert bob.c.get(f"/documents/{doc}/download").status_code == 404
    assert bob.c.get(f"/documents/{doc}").status_code == 404

    with engine.connect() as conn:
        row = conn.execute(text("SELECT download_count, ended_reason FROM grants WHERE document_id=:d ORDER BY created_at DESC LIMIT 1"), {"d": doc}).one()
        assert tuple(row) == (2, "download_limit")
        acts = [r[0] for r in conn.execute(text("SELECT action FROM audit_log WHERE document_id=:d"), {"d": doc})]
        assert "download_limit_reached" in acts
    assert any(n["event_type"] == "download_limit_reached" for n in alice.c.get("/notifications/poll").json()["notifications"])

    # Re-share with limit 5, then immediate revoke still ends access immediately
    assert alice.c.post(f"/documents/{doc}/share", data={
        "csrf": alice.csrf(), "email": bob.email, "level": "download", "max_downloads": "5",
    }).status_code == 303
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200
    assert alice.revoke(doc, user_id(bob.email)).status_code == 303
    assert bob.c.get(f"/documents/{doc}/download").status_code == 404


def test_concurrent_downloads_cannot_bypass_download_limit(alice):
    doc = alice.upload(name="race.pdf")
    bob = make_user("race-bob")
    assert alice.c.post(f"/documents/{doc}/share", data={
        "csrf": alice.csrf(), "email": bob.email, "level": "download", "max_downloads": "2",
    }).status_code == 303
    cookies = dict(bob.c.cookies)

    def attempt(_i):
        from app.main import app
        from fastapi.testclient import TestClient
        c = TestClient(app, follow_redirects=False)
        c.cookies.update(cookies)
        return c.get(f"/documents/{doc}/download").status_code

    with ThreadPoolExecutor(6) as ex:
        statuses = list(ex.map(attempt, range(6)))

    assert statuses.count(200) == 2, statuses
    assert statuses.count(404) == 4, statuses
    with engine.connect() as conn:
        row = conn.execute(text("SELECT download_count, ended_reason FROM grants WHERE document_id=:d"), {"d": doc}).one()
        assert tuple(row) == (2, "download_limit")
        dls = conn.execute(text("SELECT COUNT(*) FROM audit_log WHERE document_id=:d AND action='download'"), {"d": doc}).scalar()
        assert dls == 2


def test_legacy_unlimited_grants_continue_working(alice, bob):
    doc = alice.upload(name="legacy.pdf")
    assert alice.share(doc, bob.email, "download").status_code == 303
    for _ in range(4):
        assert bob.c.get(f"/documents/{doc}/download").status_code == 200


# ================= 3. Additive Migration v5 -> v6 =================
def test_migration_v6_preserves_existing_data_and_audit_chain(tmp_path):
    import sqlalchemy as sa
    from migrations import runner
    e = sa.create_engine(f"sqlite:///{tmp_path / 'v5.db'}")
    runner.run(e, upto=5)
    with e.begin() as conn:
        conn.execute(text("INSERT INTO users (id,email,password_hash,role,failed_logins,created_at) "
                          "VALUES ('u1','o@x.io','h','user',0,'2026-01-01')"))
        conn.execute(text("INSERT INTO users (id,email,password_hash,role,failed_logins,created_at) "
                          "VALUES ('u2','r@x.io','h','user',0,'2026-01-01')"))
        conn.execute(text("INSERT INTO documents (id,owner_id,filename,mime,size,content,created_at,sha256,integrity_status) "
                          "VALUES ('d1','u1','a.pdf','application/pdf',5,:b,'2026-01-01','abc','ok')"), {"b": b"hello"})
        conn.execute(text("INSERT INTO grants (id,document_id,user_id,level,created_at) "
                          "VALUES ('g1','d1','u2','download','2026-01-01')"))
    with Session(e) as db:
        audit.record(db, "u1", "upload", "d1", detail="a.pdf (5 bytes)")
        db.commit()
    runner.run(e)
    runner.run(e)
    with e.connect() as conn:
        assert conn.execute(text("SELECT max_downloads, download_count FROM grants WHERE id='g1'")).one() == (None, 0)
        assert conn.execute(text("SELECT COUNT(*) FROM integrity_verifications")).scalar() == 0
        assert conn.execute(text("SELECT MAX(version) FROM schema_migrations")).scalar() == 6
    with Session(e) as db:
        v = audit.verify(db)
        assert v["ok"] is True and v["checked"] == 1


# ================= 4. Security Audit Remediation Regression Tests =================
def test_recipient_download_does_not_query_after_commit(alice, bob):
    from sqlalchemy import event as sa_event
    doc = alice.upload(name="no-post-commit-select.pdf")
    assert alice.c.post(f"/documents/{doc}/share", data={
        "csrf": alice.csrf(), "email": bob.email, "level": "download", "max_downloads": "2",
    }).status_code == 303

    queries_after_commit = []
    committed = {"flag": False}
    from sqlalchemy.orm import Session as SASession
    orig_commit = SASession.commit

    def spy_commit(self):
        orig_commit(self)
        committed["flag"] = True

    def before_exec(conn, clause, *_a):
        if committed["flag"]:
            queries_after_commit.append(str(clause))

    sa_event.listen(engine, "before_cursor_execute", before_exec)
    orig = SASession.commit
    SASession.commit = spy_commit
    try:
        r = bob.c.get(f"/documents/{doc}/download")
        assert r.status_code == 200
        assert "no-post-commit-select.pdf" in r.headers["content-disposition"]
    finally:
        SASession.commit = orig
        sa_event.remove(engine, "before_cursor_execute", before_exec)
    assert not any("FROM documents" in q for q in queries_after_commit), queries_after_commit


def test_integrity_history_sql_filter_not_starved_by_other_users(alice, bob):
    a_doc = alice.upload(name="alice-early.pdf")
    assert alice.c.post(f"/documents/{a_doc}/verify", data={"csrf": alice.csrf()}).status_code == 303

    b_doc = bob.upload(name="bob-spam.pdf")
    b_csrf = bob.csrf()
    for _ in range(105):
        assert bob.c.post(f"/documents/{b_doc}/verify", data={"csrf": b_csrf}).status_code == 303

    alice_center = alice.c.get("/integrity").text
    assert "alice-early.pdf" in alice_center
    assert "bob-spam.pdf" not in alice_center

    # Grant bob view on alice's doc; bob verifies once and sees only his own run, never alice's
    alice.share(a_doc, bob.email, "view")
    assert bob.c.post(f"/documents/{a_doc}/verify", data={"csrf": bob.csrf()}).status_code == 303
    bob_doc_hist = bob.c.get("/integrity", params={"doc": a_doc}).text
    assert bob.email in bob_doc_hist and alice.email not in bob_doc_hist


def test_share_expiry_normalizes_timezones_and_rejects_past_offsets(alice, bob):
    from datetime import timezone
    doc = alice.upload(name="tz.pdf")
    t_utc = now()

    # Future UTC Z, +05:30, -04:00, and naive datetime-local all succeed and normalize to UTC
    cases = [
        ((t_utc + timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ"), 3 * 3600),
        ((t_utc + timedelta(hours=9)).strftime("%Y-%m-%dT%H:%M+05:30"), 3.5 * 3600),
        ((t_utc - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M-04:00"), 3 * 3600),
        ((t_utc + timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M"), 5 * 3600),
    ]
    for exp_str, expected_delta_s in cases:
        r = alice.c.post(f"/documents/{doc}/share", data={
            "csrf": alice.csrf(), "email": bob.email, "level": "view", "expires_at": exp_str,
        })
        assert r.status_code == 303, exp_str
        with engine.connect() as conn:
            stored = conn.execute(text(
                "SELECT expires_at FROM grants WHERE document_id=:d AND revoked_at IS NULL"
            ), {"d": doc}).scalar()
        if isinstance(stored, str):
            from datetime import datetime as _dt
            stored = _dt.fromisoformat(stored)
        assert abs((stored - t_utc).total_seconds() - expected_delta_s) < 120, (exp_str, stored)

    # Past when converted from +05:30 (wall-clock +2h looks future, but UTC is -3.5h!) -> 400, not 500
    tricky_past = (t_utc + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M+05:30")
    for bad in (tricky_past, "2026-13-45T00:00", "not-a-date", (t_utc - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%MZ")):
        r = alice.c.post(f"/documents/{doc}/share", data={
            "csrf": alice.csrf(), "email": bob.email, "level": "view", "expires_at": bad,
        })
        assert r.status_code == 400, bad


def test_scoped_expiry_cleanup_avoids_cross_tenant_touch(alice, bob):
    carol = make_user("carol-scope")
    doc = alice.upload(name="scoped-exp.pdf")
    assert alice.c.post(f"/documents/{doc}/share", data={
        "csrf": alice.csrf(), "email": bob.email, "level": "view", "expires_in_hours": "1",
    }).status_code == 303

    with engine.begin() as conn:
        conn.execute(text("UPDATE grants SET expires_at=:t WHERE document_id=:d"),
                     {"t": now() - timedelta(minutes=5), "d": doc})

    # Unrelated Carol visiting /, /shared, /access, /integrity must not touch Alice/Bob's grant
    for path in ("/", "/shared", "/access", "/integrity"):
        assert carol.c.get(path).status_code == 200
    with engine.connect() as conn:
        assert conn.execute(text("SELECT revoked_at FROM grants WHERE document_id=:d"), {"d": doc}).scalar() is None

    # Bob's own access request denies immediately (404) and closes the grant once
    assert bob.c.get(f"/documents/{doc}").status_code == 404
    with engine.connect() as conn:
        assert conn.execute(text("SELECT ended_reason FROM grants WHERE document_id=:d"), {"d": doc}).scalar() == "expired"
