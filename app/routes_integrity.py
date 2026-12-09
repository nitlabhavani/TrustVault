"""Audit Integrity Center (admin only)."""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select, text
from . import audit, integrity
from .authz import active_clause, close_expired_grants
from .db import get_db
from .models import Document, Grant
from .security import current_auth, require_admin, require_csrf
from .web import page

router = APIRouter()


def _center(request, db, auth, status=200, **extra):
    verification = audit.verify(db)
    return page(request, "integrity.html", auth, status=status, v=verification,
                verified_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                checkpoints=integrity.check_checkpoints(db), role=integrity.role_privileges(db), **extra)


@router.get("/integrity")
def document_integrity_center(request: Request, doc: str = "", result: str = "",
                              auth=Depends(current_auth), db=Depends(get_db)):
    """Dedicated Document Integrity Verification Center for authorized users."""
    close_expired_grants()
    u = auth.user
    if u.role == "admin":
        docs = list(db.scalars(
            select(Document).where(Document.deleted_at.is_(None)).order_by(Document.created_at.desc())
        ))
        history = integrity.verification_history(db, doc_id=doc or None, user=u, full=True, limit=100)
    else:
        owned = list(db.scalars(
            select(Document).where(Document.owner_id == u.id, Document.deleted_at.is_(None))
            .order_by(Document.created_at.desc())
        ))
        shared = list(db.scalars(
            select(Document).join(Grant, Grant.document_id == Document.id)
            .where(Grant.user_id == u.id, active_clause(), Document.deleted_at.is_(None))
            .order_by(Document.created_at.desc())
        ))
        seen_ids = set()
        docs = []
        for d in owned + shared:
            if d.id not in seen_ids:
                seen_ids.add(d.id)
                docs.append(d)
        owned_ids = {d.id for d in owned}
        all_h = integrity.verification_history(db, doc_id=doc or None, user=u, full=True, limit=100)
        allowed_ids = {d.id for d in docs}
        history = [
            h for h in all_h
            if h["document_id"] in allowed_ids and (h["document_id"] in owned_ids or h["verified_by_email"] == u.email)
        ]
    return page(request, "doc_integrity.html", auth, docs=docs, history=history,
                selected_doc=doc, flash_result=result)


@router.get("/audit/integrity")
def center(request: Request, auth=Depends(require_admin), db=Depends(get_db)):
    return _center(request, db, auth)


@router.post("/audit/integrity/checkpoint")
def make_checkpoint(csrf: str = Form(), auth=Depends(require_admin), db=Depends(get_db)):
    require_csrf(auth, csrf)
    try:
        cp = integrity.create_checkpoint(db, auth.user.id)
    except (integrity.ChainBroken, ValueError) as e:
        raise HTTPException(409, str(e))
    db.commit()
    return RedirectResponse(f"/audit/integrity#cp{cp['id']}", status_code=303)


@router.get("/audit/checkpoints/{cp_id}/receipt")
def receipt(cp_id: int, auth=Depends(require_admin), db=Depends(get_db)):
    row = db.execute(text("SELECT * FROM audit_checkpoints WHERE id = :i"), {"i": cp_id}).mappings().first()
    if row is None:
        raise HTTPException(404, "Not found")
    return Response(integrity.receipt_text(row), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="trustvault-checkpoint-{cp_id}.txt"'})


@router.post("/audit/integrity/receipt")
def check_receipt(request: Request, receipt: str = Form(), csrf: str = Form(),
                  auth=Depends(require_admin), db=Depends(get_db)):
    require_csrf(auth, csrf)
    parsed = integrity.parse_receipt(receipt)
    result = ({"ok": False, "problems": ["That does not look like a TrustVault checkpoint receipt."]}
              if parsed is None else integrity.check_receipt(db, parsed))
    return _center(request, db, auth, receipt_result=result)
