"""Access Passport: everything shown comes from real rows (documents, grants, users, audit_log). Nothing is invented.

Owners and admins get the full passport. A recipient gets a limited one: the document facts, their own grant and
their own access counts. They never see other recipients or the audit trail."""
from sqlalchemy import select
from . import audit
from .models import Document, Grant, User, now


def _status(g, t):
    if g.revoked_at is None:
        if g.expires_at and g.expires_at <= t:
            return "expired"
        if g.max_downloads is not None and (g.download_count or 0) >= g.max_downloads:
            return "download_limit"
        return "active"
    return g.ended_reason or "revoked"


def build(db, doc: Document, level: str, viewer: User):
    full = level in ("owner", "admin")
    t = now()
    owner = db.get(User, doc.owner_id)
    q = select(Grant, User.email).join(User, User.id == Grant.user_id).where(Grant.document_id == doc.id)
    if not full:
        q = q.where(Grant.user_id == viewer.id)
    rows = db.execute(q.order_by(Grant.created_at)).all()
    ids = {x for g, _ in rows for x in (g.granted_by, g.revoked_by) if x}
    names = {u.id: u.email for u in db.scalars(select(User).where(User.id.in_(ids)))} if ids else {}

    stats = {}  # actor_id -> {"view": n, "download": n, "last": ts}
    for r in audit.access_stats(db, doc.id):
        if not full and r["actor_id"] != viewer.id:
            continue
        s = stats.setdefault(r["actor_id"], {"view": 0, "download": 0, "last": ""})
        s[r["action"]] = r["n"]
        s["last"] = max(s["last"], r["last_ts"])
    grants = []
    for g, email in rows:
        st = _status(g, t)
        grants.append({"email": email, "user_id": g.user_id, "level": g.level, "status": st,
                       "shared_at": g.created_at, "expires_at": g.expires_at, "ended_at": g.revoked_at,
                       "max_downloads": g.max_downloads, "download_count": g.download_count or 0,
                       "granted_by": names.get(g.granted_by) if g.granted_by else None,
                       "ended_by": names.get(g.revoked_by) if g.revoked_by else None,
                       "stats": stats.get(g.user_id) if st == "active" else None})
    active = [g for g in grants if g["status"] == "active"]
    total_v = sum(s["view"] for s in stats.values())
    total_d = sum(s["download"] for s in stats.values())
    last = max((s["last"] for s in stats.values()), default="")
    if not full:
        sharing = f"Shared with you ({active[0]['level']})" if active else "Not currently shared with you"
    else:
        sharing = "Private (owner only)" if not active else f"Shared with {len(active)} user{'s' if len(active) != 1 else ''}"
    return {
        "full": full, "name": doc.filename, "owner": owner.email, "uploaded_at": doc.created_at, "size": doc.size,
        "sha256": doc.sha256, "integrity_status": doc.integrity_status, "integrity_checked_at": doc.integrity_checked_at,
        "sharing": sharing, "active": active, "history": [g for g in grants if g["status"] != "active"],
        "views": total_v, "downloads": total_d, "last_access": last[:19].replace("T", " ") if last else None,
    }
