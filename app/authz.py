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
from sqlalchemy import and_, or_, select
from .models import Document, Grant, now

RANK = {"view": 1, "download": 2}


def active_clause():
    """A grant counts only if it is not revoked AND not past its optional expiry. Evaluated in SQL, live."""
    return and_(Grant.revoked_at.is_(None), or_(Grant.expires_at.is_(None), Grant.expires_at > now()))


def active_grant(db, doc_id, user_id):
    return db.scalar(select(Grant).where(Grant.document_id == doc_id, Grant.user_id == user_id, active_clause()))


def authorize(db, user, doc_id: str, need: str):
    doc = db.get(Document, doc_id)
    if doc is None or doc.deleted_at is not None:
        raise HTTPException(404, "Not found")
    if doc.owner_id == user.id:
        return doc, "owner"
    grant = active_grant(db, doc.id, user.id)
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
