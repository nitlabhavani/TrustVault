"""Security Overview numbers. Every figure is a query over real rows; nothing is estimated or hard-coded."""
from datetime import timedelta
from sqlalchemy import func, select, text
from . import audit, integrity
from .authz import active_clause
from .models import Document, Grant, User, now


def _count(db, *where, join_doc=True):
    q = select(func.count()).select_from(Grant)
    if join_doc:
        q = q.join(Document, Document.id == Grant.document_id)
    return db.scalar(q.where(*where)) or 0


def overview(db, user):
    t, uid, admin = now(), user.id, user.role == "admin"
    owned = db.scalar(select(func.count()).select_from(Document).where(Document.owner_id == uid, Document.deleted_at.is_(None))) or 0
    shared = _count(db, Grant.user_id == uid, Document.deleted_at.is_(None), active_clause())
    active_given = _count(db, Document.owner_id == uid, Document.deleted_at.is_(None), active_clause())
    revoked = _count(db, Document.owner_id == uid, Grant.ended_reason == "revoked")
    acc = {r["action"]: r["n"] for r in db.execute(text(
        """SELECT a.action, COUNT(*) AS n FROM audit_log a JOIN documents d ON d.id = a.document_id
           WHERE d.owner_id = :u AND a.action IN ('view','download') GROUP BY a.action"""), {"u": uid}).mappings()}
    integ = dict(db.execute(select(Document.integrity_status, func.count()).where(
        Document.owner_id == uid, Document.deleted_at.is_(None)).group_by(Document.integrity_status)).all())
    failed_docs = db.execute(select(Document.id, Document.filename).where(
        Document.owner_id == uid, Document.deleted_at.is_(None), Document.integrity_status == "failed")).all()
    expiring = db.execute(
        select(Grant, Document.filename, User.email).join(Document, Document.id == Grant.document_id)
        .join(User, User.id == Grant.user_id)
        .where(Document.owner_id == uid, Document.deleted_at.is_(None), active_clause(),
               Grant.expires_at.is_not(None), Grant.expires_at <= t + timedelta(days=7))
        .order_by(Grant.expires_at)).all()

    since = (t - timedelta(days=13)).strftime("%Y-%m-%d")
    counts = audit.activity_by_day(db, since, None if admin else uid)
    days = [((t - timedelta(days=13 - i)).strftime("%Y-%m-%d"),) for i in range(14)]
    series = [(d[0], counts.get(d[0], 0)) for d in days]

    failed, unverified, ok = integ.get("failed", 0), integ.get("unverified", 0), integ.get("ok", 0)
    if owned == 0:
        tone, headline = "neutral", "You have not uploaded anything yet."
    elif failed:
        tone, headline = "bad", f"{failed} of your {owned} document{'s' if owned != 1 else ''} failed an integrity check."
    elif unverified:
        tone, headline = "warn", f"No integrity failures. {unverified} of {owned} have not been re-checked since they were stored."
    else:
        tone, headline = "good", f"All {owned} of your document{'s' if owned != 1 else ''} matched their fingerprints at the last check."

    out = {
        "owned": owned, "shared": shared, "active_given": active_given, "revoked": revoked,
        "views": acc.get("view", 0), "downloads": acc.get("download", 0),
        "integrity": {"ok": ok, "unverified": unverified, "failed": failed}, "failed_docs": failed_docs,
        "expiring": expiring, "series": series, "series_total": sum(n for _, n in series), "series_max": max((n for _, n in series), default=0),
        "tone": tone, "headline": headline, "admin": admin,
        "recent": audit.fetch(db, limit=8) if admin else audit.fetch(db, owner_id=uid, limit=8),
        "chain": None,
    }
    if admin:  # full-chain verification touches every entry, so only admins pay for it (and see it)
        cps = integrity.check_checkpoints(db)
        out["chain"] = {"v": audit.verify(db), "last_checkpoint": cps[-1] if cps else None,
                        "checkpoints_bad": sum(1 for c in cps if c["status"] != "ok")}
    return out
