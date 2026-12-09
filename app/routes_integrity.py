"""Audit Integrity Center (admin only)."""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import text
from . import audit, integrity
from .db import get_db
from .security import require_admin, require_csrf
from .web import page

router = APIRouter()


def _center(request, db, auth, status=200, **extra):
    verification = audit.verify(db)
    return page(request, "integrity.html", auth, status=status, v=verification,
                verified_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                checkpoints=integrity.check_checkpoints(db), role=integrity.role_privileges(db), **extra)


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
