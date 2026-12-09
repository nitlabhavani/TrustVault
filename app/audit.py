"""Append-only, hash-chained audit log.

Each row's hash covers the previous row's hash, so editing or removing any row breaks every later hash.
record() runs inside the caller's transaction: an action and its audit entry commit or roll back together.

Concurrency: writers take turns by UPDATE-ing the single audit_head row first. The database holds that row
lock until the transaction ends, so two writers can never read the same "last" row (no duplicate seq, no fork).
This works the same on Postgres and SQLite. verify() never trusts audit_head: it cross-checks it against the log,
which also exposes deleted tail rows.
"""
import hashlib
import json
from datetime import datetime, timezone
from sqlalchemy import text

GENESIS = "0" * 64
ACTIONS = {"upload", "share", "permission_change", "revoke", "view", "download", "login", "delete",
           "integrity_failure", "integrity_verified", "checkpoint", "password_change", "sessions_revoked",
           "2fa_enabled", "2fa_disabled", "2fa_verified", "recovery_code_used",
           "login_lockout", "suspicious_login", "malware_detected", "scan_failed", "rescan",
           "grant_expired", "download_limit_reached"}


def _digest(seq, prev_hash, ts, actor_id, action, document_id, target_user_id, detail) -> str:
    payload = json.dumps(
        [seq, prev_hash, ts, actor_id, action, document_id, target_user_id, detail],
        separators=(",", ":"), ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def record(db, actor_id, action, document_id=None, target_user_id=None, detail=""):
    if action not in ACTIONS:  # a real check: unlike `assert`, it survives python -O
        raise ValueError(f"unknown audit action: {action!r}")
    if db.execute(text("UPDATE audit_head SET seq = seq WHERE id = 1")).rowcount != 1:  # takes the turn-lock
        raise RuntimeError("audit_head row is missing; refusing to write an unchained entry")
    head = db.execute(text("SELECT seq, hash FROM audit_head WHERE id = 1")).one()
    seq, prev = head.seq + 1, head.hash
    ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    h = _digest(seq, prev, ts, actor_id, action, document_id, target_user_id, detail)
    db.execute(
        text("""INSERT INTO audit_log
                (seq, ts, actor_id, action, document_id, target_user_id, detail, prev_hash, hash)
                VALUES (:seq,:ts,:a,:act,:d,:t,:detail,:p,:h)"""),
        dict(seq=seq, ts=ts, a=actor_id, act=action, d=document_id, t=target_user_id,
             detail=detail, p=prev, h=h),
    )
    db.execute(text("UPDATE audit_head SET seq = :s, hash = :h WHERE id = 1"), {"s": seq, "h": h})


def verify(db):
    """Recompute the whole chain and cross-check the head. Returns a dict."""
    prev, expected_seq, n = GENESIS, 1, 0
    for r in db.execute(text("SELECT * FROM audit_log ORDER BY seq")).mappings():
        n += 1
        ok = (
            r["seq"] == expected_seq
            and r["prev_hash"] == prev
            and r["hash"] == _digest(r["seq"], r["prev_hash"], r["ts"], r["actor_id"], r["action"],
                                     r["document_id"], r["target_user_id"], r["detail"])
        )
        if not ok:
            return {"ok": False, "checked": n, "first_bad_seq": r["seq"], "reason": "chain_broken",
                    "head": head(db)}
        prev, expected_seq = r["hash"], expected_seq + 1
    h = head(db)
    if h["seq"] != n or h["hash"] != prev:
        return {"ok": False, "checked": n, "first_bad_seq": None, "reason": "head_mismatch", "head": h}
    return {"ok": True, "checked": n, "first_bad_seq": None, "reason": None, "head": h}


def head(db):
    r = db.execute(text("SELECT seq, hash FROM audit_head WHERE id = 1")).first()
    return {"seq": r.seq, "hash": r.hash} if r else {"seq": 0, "hash": GENESIS}


def fetch(db, *, doc_id=None, owner_id=None, action=None, before_seq=None, limit=500):
    """doc_id: one document. owner_id: all documents that user owns. neither: everything (admin).
    action / before_seq filter and paginate (newest first)."""
    sql = """SELECT a.seq, a.ts, a.action, a.detail, a.document_id,
                    ua.email AS actor_email, ut.email AS target_email, d.filename
             FROM audit_log a
             LEFT JOIN users ua ON ua.id = a.actor_id
             LEFT JOIN users ut ON ut.id = a.target_user_id
             LEFT JOIN documents d ON d.id = a.document_id"""
    where, params = [], {"limit": limit}
    if doc_id:
        where.append("a.document_id = :doc"); params["doc"] = doc_id
    elif owner_id:
        where.append("d.owner_id = :owner"); params["owner"] = owner_id
    if action:
        where.append("a.action = :action"); params["action"] = action
    if before_seq:
        where.append("a.seq < :before"); params["before"] = before_seq
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY a.seq DESC LIMIT :limit"
    return db.execute(text(sql), params).mappings().all()


def access_stats(db, doc_id):
    """Real counts of successful views/downloads from the audit log, grouped by user."""
    rows = db.execute(text("""SELECT actor_id, action, COUNT(*) AS n, MAX(ts) AS last_ts FROM audit_log
                              WHERE document_id = :d AND action IN ('view','download')
                              GROUP BY actor_id, action"""), {"d": doc_id}).mappings().all()
    return rows


def fetch_account(db, user_id, limit=10):
    """The user's own account-level events (no document): sign-ins, password changes, session sign-outs."""
    return db.execute(text("""SELECT seq, ts, action, detail FROM audit_log
                              WHERE actor_id = :u AND document_id IS NULL AND action IN
                              ('login','password_change','sessions_revoked') ORDER BY seq DESC LIMIT :n"""),
                      {"u": user_id, "n": limit}).mappings().all()


def activity_by_day(db, since_iso, owner_id=None):
    """Event counts per UTC day since `since_iso`, for one owner's documents or (owner_id=None) everything."""
    if owner_id:
        sql = """SELECT substr(a.ts, 1, 10) AS day, COUNT(*) AS n FROM audit_log a
                 JOIN documents d ON d.id = a.document_id
                 WHERE d.owner_id = :o AND a.ts >= :since GROUP BY substr(a.ts, 1, 10)"""
        params = {"o": owner_id, "since": since_iso}
    else:
        sql = "SELECT substr(ts, 1, 10) AS day, COUNT(*) AS n FROM audit_log WHERE ts >= :since GROUP BY substr(ts, 1, 10)"
        params = {"since": since_iso}
    return {r["day"]: r["n"] for r in db.execute(text(sql), params).mappings()}
