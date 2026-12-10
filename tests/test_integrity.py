"""Document integrity, Access Passport, grant history/expiry, timeline, Integrity Center, checkpoints."""
import hashlib
import os
from datetime import timedelta
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session
from app import audit, config, integrity, passport
from app.db import SessionLocal, engine
from app.models import Document, User, now
from conftest import Client, make_user, user_id, tampering, ROOT, PDF, PW


def rows(sql, **p):
    with engine.connect() as c:
        return c.execute(text(sql), p).mappings().all()


def actions(doc):
    return [r["action"] for r in rows("SELECT action FROM audit_log WHERE document_id=:d ORDER BY seq", d=doc)]


def set_content(doc, data):
    with engine.begin() as c:
        c.execute(text("UPDATE documents SET content=:c WHERE id=:d"), {"c": data, "d": doc})


# ================= A. fingerprint =================
def test_upload_stores_sha256_and_only_authorised_users_see_it(alice, mallory):
    doc = alice.upload()
    want = hashlib.sha256(PDF).hexdigest()
    assert rows("SELECT sha256, integrity_status FROM documents WHERE id=:d", d=doc)[0]["sha256"] == want
    assert want in alice.c.get(f"/documents/{doc}").text
    r = mallory.c.get(f"/documents/{doc}")
    assert r.status_code == 404 and want not in r.text


def test_tampered_bytes_are_never_served_and_failure_is_logged(alice, bob, mallory):
    doc = alice.upload()
    alice.share(doc, bob.email, "download")
    want = hashlib.sha256(PDF).hexdigest()
    set_content(doc, b"%PDF-1.4\n%EVIL replaced bytes\n")  # someone edits the stored bytes behind the app's back
    for who, path in ((alice, "download"), (alice, "preview"), (bob, "download")):
        r = who.c.get(f"/documents/{doc}/{path}")
        assert r.status_code == 409
        assert b"EVIL" not in r.content and want not in r.text  # no bytes, no fingerprint in the refusal
    assert mallory.c.get(f"/documents/{doc}/download").status_code == 404  # strangers learn nothing
    acts = actions(doc)
    assert acts.count("integrity_failure") == 3 and "view" not in acts and "download" not in acts
    assert rows("SELECT integrity_status FROM documents WHERE id=:d", d=doc)[0]["integrity_status"] == "failed"
    assert "FAILED" in alice.c.get(f"/documents/{doc}").text
    set_content(doc, PDF)  # restored bytes match the fingerprint again, so serving resumes
    assert bob.c.get(f"/documents/{doc}/download").content == PDF
    assert rows("SELECT integrity_status FROM documents WHERE id=:d", d=doc)[0]["integrity_status"] == "ok"


def test_integrity_failure_entries_are_capped_per_document(alice):
    doc = alice.upload()
    set_content(doc, b"tampered")
    codes = [alice.c.get(f"/documents/{doc}/download").status_code for _ in range(8)]
    assert codes == [409] * 8  # always refused...
    assert actions(doc).count("integrity_failure") == config.LIMITS["integrity_fail"][0]  # ...but the log is not flooded


def test_document_without_a_fingerprint_fails_closed(alice):
    doc = alice.upload()
    with engine.begin() as c:
        c.execute(text("UPDATE documents SET sha256=NULL WHERE id=:d"), {"d": doc})
    assert alice.c.get(f"/documents/{doc}/download").status_code == 409


def test_migration_v4_backfills_fingerprints_without_losing_data(tmp_path):
    import sqlalchemy as sa
    from migrations import runner
    e = sa.create_engine(f"sqlite:///{tmp_path/'old.db'}")
    runner.run(e, upto=3)  # database at schema v3
    with e.begin() as c:
        c.execute(text("INSERT INTO users VALUES ('u1','o@x.io','h','user',0,NULL,'2026-01-01')"))
        c.execute(text("INSERT INTO documents (id,owner_id,filename,mime,size,content,created_at) "
                       "VALUES ('d1','u1','a.pdf','application/pdf',5,:b,'2026-01-01')"), {"b": b"hello"})
        c.execute(text("INSERT INTO grants (id,document_id,user_id,level,created_at) VALUES ('g1','d1','u1','view','2026-01-01')"))
    runner.run(e); runner.run(e)  # idempotent
    with e.connect() as c:
        d = c.execute(text("SELECT sha256, integrity_status, size FROM documents")).one()
        g = c.execute(text("SELECT granted_by, ended_reason, expires_at FROM grants")).one()
        assert tuple(d) == (hashlib.sha256(b"hello").hexdigest(), "unverified", 5)
        assert tuple(g) == (None, None, None)  # old grants are kept, and we do not guess who made them


# ================= B. access passport =================
def test_passport_numbers_come_from_the_audit_log(alice, bob, mallory):
    carol = make_user("carol")
    doc = alice.upload()
    alice.share(doc, bob.email, "download"); alice.share(doc, carol.email, "view")
    for _ in range(2):
        bob.c.get(f"/documents/{doc}/preview")
    bob.c.get(f"/documents/{doc}/download")
    carol.c.get(f"/documents/{doc}/preview")
    carol.c.get(f"/documents/{doc}/download")  # 403: must not be counted
    mallory.c.get(f"/documents/{doc}/download")  # 404: must not be counted
    with SessionLocal() as db:
        pp = passport.build(db, db.get(Document, doc), "owner", db.get(User, user_id(alice.email)))
    truth = rows("SELECT action, COUNT(*) n, MAX(ts) m FROM audit_log WHERE document_id=:d AND action IN ('view','download') GROUP BY action", d=doc)
    n = {r["action"]: r["n"] for r in truth}
    assert (pp["views"], pp["downloads"]) == (n["view"], n["download"]) == (3, 1)
    assert pp["last_access"] == max(r["m"] for r in truth)[:19].replace("T", " ")
    assert {g["email"]: g["level"] for g in pp["active"]} == {bob.email: "download", carol.email: "view"}
    by = {g["email"]: g["stats"] for g in pp["active"]}
    assert by[bob.email]["view"] == 2 and by[bob.email]["download"] == 1 and by[carol.email]["view"] == 1
    assert pp["sha256"] == hashlib.sha256(PDF).hexdigest() and pp["sharing"] == "Shared with 2 users"
    assert pp["owner"] == alice.email and pp["size"] == len(PDF)


def test_private_document_passport_is_honest_about_having_no_activity(alice):
    doc = alice.upload()
    with SessionLocal() as db:
        pp = passport.build(db, db.get(Document, doc), "owner", db.get(User, user_id(alice.email)))
    assert pp["sharing"] == "Private (owner only)" and pp["views"] == pp["downloads"] == 0
    assert pp["last_access"] is None and pp["active"] == [] and pp["history"] == []


def test_recipient_passport_is_limited_to_their_own_view(alice, bob):
    carol = make_user("carol")
    doc = alice.upload()
    alice.share(doc, bob.email, "download"); alice.share(doc, carol.email, "view")
    carol.c.get(f"/documents/{doc}/preview")
    page = bob.c.get(f"/documents/{doc}").text
    assert carol.email not in page and "Activity on this document" not in page and "Revoke" not in page
    with SessionLocal() as db:
        pp = passport.build(db, db.get(Document, doc), "download", db.get(User, user_id(bob.email)))
    assert pp["full"] is False and [g["email"] for g in pp["active"]] == [bob.email]
    assert pp["views"] == 0  # carol's view is not bob's business


# ================= C. grant history, permission changes, expiry =================
def test_permission_change_is_its_own_event_and_history_is_kept(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "view")
    alice.share(doc, bob.email, "download")
    assert actions(doc) == ["upload", "share", "permission_change"]
    alice.share(doc, bob.email, "download")  # nothing changed -> nothing logged
    assert actions(doc) == ["upload", "share", "permission_change"]
    g = rows("SELECT level, ended_reason, revoked_by, granted_by FROM grants WHERE document_id=:d ORDER BY created_at", d=doc)
    assert [x["level"] for x in g] == ["view", "download"]
    assert g[0]["ended_reason"] == "superseded" and g[0]["revoked_by"] == user_id(alice.email)
    assert g[1]["ended_reason"] is None and g[1]["granted_by"] == user_id(alice.email)
    alice.revoke(doc, user_id(bob.email))
    assert rows("SELECT ended_reason FROM grants WHERE document_id=:d AND revoked_at IS NOT NULL ORDER BY created_at", d=doc)[-1]["ended_reason"] == "revoked"
    assert "superseded" in alice.c.get(f"/documents/{doc}").text


def test_delete_closes_grants_with_a_reason(alice, bob):
    doc = alice.upload()
    alice.share(doc, bob.email, "view")
    alice.c.post(f"/documents/{doc}/delete", data={"csrf": alice.csrf()})
    assert rows("SELECT ended_reason FROM grants WHERE document_id=:d", d=doc)[0]["ended_reason"] == "document_deleted"


def test_grant_expiry_is_enforced_on_the_server_and_does_not_replace_revocation(alice, bob):
    doc = alice.upload()
    assert alice.c.post(f"/documents/{doc}/share", data={"csrf": alice.csrf(), "email": bob.email,
                        "level": "download", "expires_in_hours": "1"}).status_code == 303
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200
    with engine.begin() as c:  # time passes
        c.execute(text("UPDATE grants SET expires_at=:t WHERE document_id=:d"), {"t": now() - timedelta(seconds=1), "d": doc})
    for tail in ("", "/preview", "/download"):
        assert bob.c.get(f"/documents/{doc}{tail}").status_code == 404
    assert doc not in bob.c.get("/documents").text
    assert alice.share(doc, bob.email, "view").status_code == 303  # re-share after expiry
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 200
    assert "expired" in [r["ended_reason"] for r in rows("SELECT ended_reason FROM grants WHERE document_id=:d", d=doc)]
    alice.revoke(doc, user_id(bob.email))  # explicit revoke still beats a far-future expiry
    alice.c.post(f"/documents/{doc}/share", data={"csrf": alice.csrf(), "email": bob.email, "level": "view", "expires_in_hours": "8000"})
    alice.revoke(doc, user_id(bob.email))
    assert bob.c.get(f"/documents/{doc}/preview").status_code == 404


@pytest.mark.parametrize("bad", ["0", "-3", "abc", "99999", "1.5"])
def test_bad_expiry_values_are_rejected(alice, bob, bad):
    doc = alice.upload()
    r = alice.c.post(f"/documents/{doc}/share", data={"csrf": alice.csrf(), "email": bob.email, "level": "view", "expires_in_hours": bad})
    assert r.status_code == 400 and bob.c.get(f"/documents/{doc}").status_code == 404


# ================= D. evidence timeline =================
def test_timeline_filters_pagination_and_scope(alice, bob):
    a_doc, _ = alice.upload(name="alice-doc.pdf"), bob.upload(name="bob-doc.pdf")
    page = alice.c.get("/audit?action=upload").text
    assert "alice-doc.pdf" in page and "bob-doc.pdf" not in page
    assert alice.c.get("/audit?action=nonsense").status_code == 400
    assert bob.c.get(f"/audit?doc={a_doc}").status_code == 404  # another user's document timeline
    assert alice.c.get(f"/audit?doc={a_doc}").status_code == 200
    assert "alice-doc.pdf" not in alice.c.get("/audit?before=1").text  # keyset pagination: nothing older than #1


# ================= E. integrity center + checkpoints =================
def test_integrity_center_is_admin_only(alice, admin):
    assert Client("anon").c.get("/audit/integrity").status_code == 303
    for r in (alice.c.get("/audit/integrity"), alice.c.post("/audit/integrity/checkpoint", data={"csrf": alice.csrf()}),
              alice.c.get("/audit/checkpoints/1/receipt")):
        assert r.status_code == 403
    page = admin.c.get("/audit/integrity")
    assert page.status_code == 200 and "VALID" in page.text and "tamper-<em>evident</em>" in page.text


def test_checkpoint_receipt_roundtrip_and_append_only(admin):
    before = rows("SELECT COUNT(*) n FROM audit_log WHERE action='checkpoint'")[0]["n"]
    assert admin.c.post("/audit/integrity/checkpoint", data={"csrf": admin.csrf()}).status_code == 303
    assert rows("SELECT COUNT(*) n FROM audit_log WHERE action='checkpoint'")[0]["n"] == before + 1  # exactly one entry
    cp = rows("SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1")[0]
    receipt = admin.c.get(f"/audit/checkpoints/{cp['id']}/receipt")
    assert receipt.status_code == 200 and f"seq: {cp['seq']}" in receipt.text
    ok = admin.c.post("/audit/integrity/receipt", data={"csrf": admin.csrf(), "receipt": receipt.text})
    assert "Receipt matches the live audit log" in ok.text
    assert "does not look like" in admin.c.post("/audit/integrity/receipt", data={"csrf": admin.csrf(), "receipt": "junk"}).text
    forged = receipt.text.replace(cp["hash"], "a" * 64)
    assert "Signature invalid" in admin.c.post("/audit/integrity/receipt", data={"csrf": admin.csrf(), "receipt": forged}).text
    for sql in ("UPDATE audit_checkpoints SET seq=1", "DELETE FROM audit_checkpoints"):
        with pytest.raises(Exception, match="append-only"):
            with engine.begin() as c:
                c.execute(text(sql))
    assert all(c["status"] == "ok" for c in _checkpoints())


def _checkpoints():
    with SessionLocal() as db:
        return integrity.check_checkpoints(db)


def test_checkpoint_is_refused_over_a_broken_chain(alice, admin):
    alice.upload()
    with tampering():
        with engine.begin() as c:
            c.execute(text("UPDATE audit_log SET detail='forged' WHERE seq=(SELECT MAX(seq) FROM audit_log)"))
        assert admin.c.post("/audit/integrity/checkpoint", data={"csrf": admin.csrf()}).status_code == 409


def test_full_chain_rewrite_passes_verify_but_the_offline_receipt_catches_it(alice, admin):
    alice.upload()
    admin.c.post("/audit/integrity/checkpoint", data={"csrf": admin.csrf()})
    cp = rows("SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1")[0]
    receipt = integrity.receipt_text(cp)  # the admin saved this OUTSIDE the database
    with tampering():  # attacker: raw DB rights, rewrites history from the checkpoint on, fixes every hash and the
        with engine.begin() as c:  # head, then deletes the checkpoint rows
            prev = c.execute(text("SELECT hash FROM audit_log WHERE seq=:p"), {"p": cp["seq"] - 1}).scalar() or audit.GENESIS
            for r in [dict(x) for x in c.execute(text("SELECT * FROM audit_log WHERE seq>=:k ORDER BY seq"), {"k": cp["seq"]}).mappings()]:
                detail = "REWRITTEN" if r["seq"] == cp["seq"] else r["detail"]
                h = audit._digest(r["seq"], prev, r["ts"], r["actor_id"], r["action"], r["document_id"], r["target_user_id"], detail)
                c.execute(text("UPDATE audit_log SET detail=:d, prev_hash=:p, hash=:h WHERE seq=:s"), dict(d=detail, p=prev, h=h, s=r["seq"]))
                prev = h
            c.execute(text("UPDATE audit_head SET hash=:h WHERE id=1"), {"h": prev})
            c.execute(text("DELETE FROM audit_checkpoints"))
        with SessionLocal() as db:
            assert audit.verify(db)["ok"] is True          # the chain is internally consistent: the in-app check is fooled
            assert integrity.check_checkpoints(db) == []   # and the in-database checkpoints are gone
            res = integrity.check_receipt(db, integrity.parse_receipt(receipt))
        assert res["ok"] is False and "rewritten" in res["problems"][0]   # ...but the receipt saved elsewhere is not
        page = admin.c.post("/audit/integrity/receipt", data={"csrf": admin.csrf(), "receipt": receipt})
        assert "does NOT match" in page.text


def test_deleting_audit_rows_is_caught_by_the_receipt_too(alice, admin):
    alice.upload()
    admin.c.post("/audit/integrity/checkpoint", data={"csrf": admin.csrf()})
    cp = rows("SELECT * FROM audit_checkpoints ORDER BY id DESC LIMIT 1")[0]
    receipt = integrity.receipt_text(cp)
    alice.upload()
    with tampering():
        with engine.begin() as c:
            c.execute(text("DELETE FROM audit_log WHERE seq >= :s"), {"s": cp["seq"]})
            c.execute(text("UPDATE audit_head SET seq=:s, hash=:h WHERE id=1"),
                      {"s": cp["seq"] - 1, "h": c.execute(text("SELECT hash FROM audit_log WHERE seq=:p"), {"p": cp["seq"] - 1}).scalar()})
            c.execute(text("DELETE FROM audit_checkpoints"))
        with SessionLocal() as db:
            assert audit.verify(db)["ok"] is True  # consistent again after the truncation + head fix
            res = integrity.check_receipt(db, integrity.parse_receipt(receipt))
        assert res["ok"] is False and "no longer exists" in res["problems"][0]


def test_production_requires_a_strong_audit_key(monkeypatch):
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "short")
    with pytest.raises(RuntimeError, match="AUDIT_HMAC_KEY"):
        config.validate("postgresql")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "k" * 40)
    config.validate("postgresql")


# ================= restricted database role (Postgres only) =================
@pytest.mark.skipif(engine.dialect.name != "postgresql", reason="roles/privileges exist only on Postgres")
def test_restricted_role_cannot_touch_audit_tables_even_though_it_can_write_normally():
    import sqlalchemy as sa
    script = (ROOT / "scripts" / "db_roles.sql").read_text().replace("CHANGE_ME", "role-test-pw")
    with engine.begin() as c:
        c.exec_driver_sql(script)
        c.exec_driver_sql(script)  # idempotent
    role_engine = sa.create_engine(engine.url.set(username="trustvault_app", password="role-test-pw"))
    try:
        for sql in ("UPDATE audit_log SET detail='x' WHERE seq=-1", "DELETE FROM audit_log WHERE seq=-1", "TRUNCATE audit_log",
                    "UPDATE audit_checkpoints SET seq=1 WHERE id=-1", "DELETE FROM audit_checkpoints WHERE id=-1",
                    "TRUNCATE audit_checkpoints", "INSERT INTO audit_head (id, seq, hash) VALUES (2, 0, 'x')",
                    "DELETE FROM audit_head", "DROP TABLE audit_log"):
            with pytest.raises(Exception, match="permission denied|must be owner"):
                with role_engine.begin() as c:
                    c.execute(text(sql))
        with Session(role_engine) as db:  # what the app really does must still work as that role
            audit.record(db, None, "login")
            db.execute(text("UPDATE users SET failed_logins = failed_logins WHERE id = 'none'"))
            assert integrity.role_privileges(db)["restricted"] is True
            db.rollback()
        with SessionLocal() as db:
            assert integrity.role_privileges(db)["restricted"] is False  # the owner connection is correctly reported
    finally:
        role_engine.dispose()
        with engine.begin() as c:
            c.exec_driver_sql("DROP OWNED BY trustvault_app; DROP ROLE trustvault_app")


@pytest.mark.skipif(engine.dialect.name != "postgresql", reason="Postgres-specific upgrade path (BYTEA, identity columns)")
def test_postgres_upgrade_from_v3_backfills_bytea_fingerprints():
    import sqlalchemy as sa
    from migrations import runner
    root = sa.create_engine(engine.url, isolation_level="AUTOCOMMIT")
    with root.connect() as c:
        c.execute(text("DROP DATABASE IF EXISTS tv_upgrade_test")); c.execute(text("CREATE DATABASE tv_upgrade_test"))
    e = sa.create_engine(engine.url.set(database="tv_upgrade_test"))
    try:
        runner.run(e, upto=3)
        with e.begin() as c:
            c.execute(text("INSERT INTO users VALUES ('u1','o@x.io','h','user',0,NULL,'2026-01-01')"))
            c.execute(text("INSERT INTO documents (id,owner_id,filename,mime,size,content,created_at) "
                           "VALUES ('d1','u1','a.pdf','application/pdf',5,:b,'2026-01-01')"), {"b": b"hello"})
        runner.run(e, upto=4)
        with e.connect() as c:
            assert c.execute(text("SELECT sha256 FROM documents")).scalar() == hashlib.sha256(b"hello").hexdigest()
            assert c.execute(text("SELECT MAX(version) FROM schema_migrations")).scalar() == 4
        runner.run(e); runner.run(e)
        with e.connect() as c:
            assert c.execute(text("SELECT MAX(version) FROM schema_migrations")).scalar() == 6
    finally:
        e.dispose()
        with root.connect() as c:
            c.execute(text("DROP DATABASE IF EXISTS tv_upgrade_test"))
        root.dispose()
