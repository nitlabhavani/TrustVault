"""THE authorisation decision point. Every route that touches a document calls authorize().

need:
  metadata  - may see the document exists + its name (owner, admin, any active grant)
  view      - may read content inline (owner, grant view|download)
  download  - may fetch the file as an attachment (owner, grant download)
  manage    - share / revoke / delete / read its audit trail (owner, admin)

Admins can manage but get NO content access unless the document is shared with them.
Unrelated users get 404 (indistinguishable from a non-existent id); related users
with too little permission get 403. Everything is read from the DB on each call:
no caching, so revocation is immediate.
"""
from fastapi import HTTPException
from sqlalchemy import and_, or_, select, text
from . import audit, notifications
from .db import SessionLocal
from .models import Document, Grant, User, now

RANK = {"view": 1, "download": 2}


def active_clause():
    """A grant counts only if it is not revoked, not past its optional expiry, and under its download limit."""
    return and_(
        Grant.revoked_at.is_(None),
        or_(Grant.expires_at.is_(None), Grant.expires_at > now()),
        or_(Grant.max_downloads.is_(None), Grant.download_count < Grant.max_downloads),
    )


def active_grant(db, doc_id, user_id):
    return db.scalar(select(Grant).where(Grant.document_id == doc_id, Grant.user_id == user_id, active_clause()))


def close_expired_grants(doc_id: str | None = None, user_id: str | None = None, owner_id: str | None = None) -> int:
    """Atomically close time-expired grants within the requested scope, logging and notifying once per grant."""
    t = now()
    with SessionLocal() as s:
        q = select(Grant).where(
            Grant.revoked_at.is_(None),
            Grant.expires_at.is_not(None),
            Grant.expires_at <= t,
        )
        if doc_id is not None:
            q = q.where(Grant.document_id == doc_id)
        scope_filters = []
        if user_id is not None:
            scope_filters.append(Grant.user_id == user_id)
        if owner_id is not None:
            owned_subq = select(Document.id).where(Document.owner_id == owner_id)
            scope_filters.append(Grant.document_id.in_(owned_subq))
        if scope_filters:
            q = q.where(or_(*scope_filters))
        candidates = list(s.scalars(q))
        if not candidates:
            return 0
        closed = 0
        for g in candidates:
            res = s.execute(
                text(
                    "UPDATE grants SET revoked_at = :exp, ended_reason = 'expired' "
                    "WHERE id = :gid AND revoked_at IS NULL AND expires_at <= :t"
                ),
                {"exp": g.expires_at, "gid": g.id, "t": t},
            )
            if res.rowcount == 1:
                closed += 1
                doc = s.get(Document, g.document_id)
                target = s.get(User, g.user_id)
                doc_name = doc.filename if doc else g.document_id
                target_email = target.email if target else g.user_id
                audit.record(
                    s, g.user_id, "grant_expired", g.document_id, target_user_id=g.user_id,
                    detail=f"expired {g.expires_at.strftime('%Y-%m-%d %H:%M')} UTC",
                )
                if doc:
                    notifications.notify(
                        s, doc.owner_id, "share_expired", "Shared access expired",
                        f"Access for {target_email} to {doc_name} expired.",
                        severity="info", document_id=doc.id,
                    )
                notifications.notify(
                    s, g.user_id, "share_expired", "Document share expired",
                    f"Your access to {doc_name} expired.",
                    severity="info", document_id=g.document_id,
                )
        if closed:
            s.commit()
        return closed


def authorize(db, user, doc_id: str, need: str):
    doc = db.get(Document, doc_id)
    if doc is None or doc.deleted_at is not None:
        raise HTTPException(404, "Not found")
    if doc.owner_id == user.id:
        return doc, "owner"
    grant = active_grant(db, doc.id, user.id)
    if grant is None:
        lapsed = db.scalar(
            select(Grant.id).where(
                Grant.document_id == doc.id,
                Grant.user_id == user.id,
                Grant.revoked_at.is_(None),
                Grant.expires_at.is_not(None),
                Grant.expires_at <= now(),
            )
        )
        if lapsed is not None:
            close_expired_grants(doc.id)
    if need == "manage":
        if user.role == "admin":
            return doc, "admin"
        raise HTTPException(403 if grant else 404, "Forbidden" if grant else "Not found")
    if need == "metadata":
        if user.role == "admin":
            return doc, "admin"
        if grant:
            return doc, grant.level
        raise HTTPException(404, "Not found")
    if grant is None:
        raise HTTPException(404, "Not found")
    if RANK[grant.level] >= RANK[need]:
        return doc, grant.level
    raise HTTPException(403, "Your access level does not allow this")
