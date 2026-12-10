"""Overview, Shared With Me, Access Control Center, Security Settings, My Profile."""
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, func, select
from . import audit, config, limits, notifications, passport, stats, twofa
from .authz import active_clause, authorize, close_expired_grants
from .db import get_db
from .models import Document, Grant, Session as SessionRow, User, now
from .security import check_password, current_auth, hash_password, optional_auth, require_csrf
from .web import page

router = APIRouter()
MIN_PW = 10


@router.get("/")
def overview(request: Request, auth=Depends(optional_auth), db=Depends(get_db)):
    if auth is None:
        return page(request, "landing.html", landing=True)
    close_expired_grants(user_id=auth.user.id, owner_id=auth.user.id)
    s = stats.overview(db, auth.user)
    alerts = notifications.list_for_user(db, auth.user.id, unread_only=True, limit=5)
    return page(request, "overview.html", auth, s=s, alerts=alerts)


@router.get("/shared")
def shared_with_me(request: Request, auth=Depends(current_auth), db=Depends(get_db)):
    close_expired_grants(user_id=auth.user.id)
    rows = db.execute(
        select(Document, Grant, User.email).join(Grant, Grant.document_id == Document.id)
        .join(User, User.id == Document.owner_id)
        .where(Grant.user_id == auth.user.id, active_clause(), Document.deleted_at.is_(None))
        .order_by(Document.created_at.desc())).all()
    return page(request, "shared.html", auth, rows=rows)


# ---------- Access Control Center ----------
@router.get("/access")
def access_overview(request: Request, auth=Depends(current_auth), db=Depends(get_db)):
    close_expired_grants(owner_id=auth.user.id)
    uid = auth.user.id
    docs = db.execute(
        select(Document, func.count(Grant.id).filter(active_clause()).label("active"),
               func.count(Grant.id).filter(Grant.revoked_at.is_not(None)).label("ended"))
        .outerjoin(Grant, Grant.document_id == Document.id)
        .where(Document.owner_id == uid, Document.deleted_at.is_(None))
        .group_by(Document.id).order_by(Document.created_at.desc())).all()
    live = db.execute(
        select(Grant, Document.filename, User.email).join(Document, Document.id == Grant.document_id)
        .join(User, User.id == Grant.user_id)
        .where(Document.owner_id == uid, Document.deleted_at.is_(None), active_clause())
        .order_by(Grant.created_at.desc()).limit(200)).all()
    return page(request, "access.html", auth, docs=docs, live=live)


@router.get("/documents/{doc_id}/access")
def document_access(request: Request, doc_id: str, q: str = "", auth=Depends(current_auth), db=Depends(get_db)):
    close_expired_grants(doc_id)
    doc, level = authorize(db, auth.user, doc_id, "manage")  # owner or admin only, decided from the live DB
    pp = passport.build(db, doc, level, auth.user)
    found = searched = None
    if q.strip():
        if not limits.hit("user_search", auth.user.id):
            raise HTTPException(429, "Too many user lookups. Try again later.")
        searched = q.strip().lower()[:254]
        u = db.scalar(select(User).where(User.email == searched))  # exact match only: no listing, no prefixes
        if u:
            cur = next((g for g in pp["active"] if g["user_id"] == u.id), None)
            found = {"email": u.email, "is_owner": u.id == doc.owner_id, "current": cur}
    return page(request, "doc_access.html", auth, doc=doc, pp=pp, found=found, searched=searched, q=q,
                events=audit.fetch(db, doc_id=doc.id, limit=30))


# ---------- Security Settings / Profile ----------
def _settings_ctx(db, auth, **extra):
    sessions = db.scalars(select(SessionRow).where(SessionRow.user_id == auth.user.id)
                          .order_by(SessionRow.last_seen.desc())).all()
    return dict(sessions=sessions, current_hash=auth.session.token_hash, activity=audit.fetch_account(db, auth.user.id),
                cfg=config, **extra)


@router.get("/settings")
def settings(request: Request, saved: str = "", auth=Depends(current_auth), db=Depends(get_db)):
    return page(request, "settings.html", auth, saved=saved, **_settings_ctx(db, auth))


@router.post("/settings/password")
def change_password(request: Request, current: str = Form(), new: str = Form(), confirm: str = Form(),
                    csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    if not limits.hit("password_change", auth.user.id):
        raise HTTPException(429, "Too many password attempts. Try again later.")
    user = auth.user
    err = None
    if not check_password(user.password_hash, current):
        err = "Your current password is not correct."
    elif new != confirm:
        err = "The new passwords do not match."
    elif len(new) < MIN_PW:
        err = f"The new password must be at least {MIN_PW} characters."
    elif new == current:
        err = "Choose a password different from the current one."
    if err:
        return page(request, "settings.html", auth, status=400, saved="", pw_error=err, **_settings_ctx(db, auth))
    user.password_hash = hash_password(new)
    user.failed_logins, user.locked_until = 0, None
    n = db.execute(delete(SessionRow).where(SessionRow.user_id == user.id,
                                            SessionRow.token_hash != auth.session.token_hash)).rowcount
    audit.record(db, user.id, "password_change", detail=f"{n} other session(s) signed out")
    db.commit()
    return RedirectResponse("/settings?saved=password", status_code=303)


@router.post("/settings/sessions/revoke")
def revoke_other_sessions(csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    n = db.execute(delete(SessionRow).where(SessionRow.user_id == auth.user.id,
                                            SessionRow.token_hash != auth.session.token_hash)).rowcount
    if n:  # nothing signed out means nothing happened, so nothing to log
        audit.record(db, auth.user.id, "sessions_revoked", detail=f"{n} session(s) signed out")
    db.commit()
    return RedirectResponse("/settings?saved=sessions", status_code=303)


@router.get("/profile")
def profile(request: Request, saved: str = "", auth=Depends(current_auth), db=Depends(get_db)):
    u = auth.user
    owned = db.scalar(select(func.count()).select_from(Document).where(Document.owner_id == u.id, Document.deleted_at.is_(None)))
    logins = [r for r in audit.fetch_account(db, u.id, 50) if r["action"] == "login"]
    return page(request, "profile.html", auth, owned=owned, saved=saved,
                remaining_codes=twofa.remaining_recovery_codes(db, u.id),
                smtp_ready=config.email_configured() or config.is_dev(),
                email_provider=config.email_provider(),
                previous_login=logins[1]["ts"] if len(logins) > 1 else None, total_logins=len(logins))
