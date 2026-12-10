"""Advanced security control routes: 2FA management, login activity history, notifications & WebSocket."""
import asyncio
from fastapi import APIRouter, Depends, Form, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from . import audit, config, limits, login_monitor, mailer, notifications, twofa
from .db import SessionLocal, get_db
from .models import RecoveryCode, User
from .security import COOKIE, check_password, client_ip, current_auth, require_csrf, resolve_session
from .web import page

router = APIRouter()


# ---------- Two-Factor Authentication settings (Profile) ----------
@router.post("/profile/2fa/start")
def twofa_start(request: Request, current_password: str = Form(), csrf: str = Form(),
                auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    u = auth.user
    if u.two_factor_enabled:
        return RedirectResponse("/profile", status_code=303)
    if not check_password(u.password_hash, current_password):
        return _profile_with_2fa(request, db, auth, status=400, twofa_error="Your current password is not correct.")
    ch, _tok, otp = twofa.create_challenge(db, u, purpose="enable_2fa")
    try:
        mailer.send_otp(u.email, otp, purpose="enable_2fa")
    except mailer.MailDeliveryError as exc:
        db.rollback()
        return _profile_with_2fa(request, db, auth, status=503, twofa_error=str(exc))
    db.commit()
    return _profile_with_2fa(request, db, auth, pending_2fa=True)


@router.post("/profile/2fa/confirm")
def twofa_confirm(request: Request, otp: str = Form(), csrf: str = Form(),
                  auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    u = auth.user
    if not limits.hit("otp_verify", u.id):
        raise HTTPException(429, "Too many verification attempts. Try again later.")
    ch = db.scalar(
        select(twofa.OtpChallenge)
        .where(
            twofa.OtpChallenge.user_id == u.id,
            twofa.OtpChallenge.purpose == "enable_2fa",
            twofa.OtpChallenge.consumed_at.is_(None),
        )
        .order_by(twofa.OtpChallenge.created_at.desc())
    )
    if ch is None or ch.expires_at <= twofa.now():
        return _profile_with_2fa(request, db, auth, status=400, twofa_error="Verification challenge expired. Start 2FA setup again.")
    if not twofa.verify_otp(db, ch, otp):
        db.commit()
        return _profile_with_2fa(request, db, auth, status=400, pending_2fa=(ch.consumed_at is None),
                                 twofa_error="Invalid or expired verification code.")
    u.two_factor_enabled = True
    codes = twofa.generate_recovery_codes(db, u)
    audit.record(db, u.id, "2fa_enabled")
    notifications.notify(db, u.id, "two_factor_changed", "Two-factor authentication enabled",
                         "Email OTP verification is now active on your account.", severity="info")
    db.commit()
    return _profile_with_2fa(request, db, auth, recovery_codes=codes, twofa_saved="enabled")


@router.post("/profile/2fa/disable")
def twofa_disable(request: Request, current_password: str = Form(), csrf: str = Form(),
                  auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    u = auth.user
    if not check_password(u.password_hash, current_password):
        return _profile_with_2fa(request, db, auth, status=400, twofa_error="Your current password is not correct.")
    u.two_factor_enabled = False
    from sqlalchemy import delete
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == u.id))
    audit.record(db, u.id, "2fa_disabled")
    notifications.notify(db, u.id, "two_factor_changed", "Two-factor authentication disabled",
                         "Email OTP verification was turned off for your account.", severity="warn")
    db.commit()
    return RedirectResponse("/profile?saved=2fa_disabled", status_code=303)


@router.post("/profile/2fa/recovery-codes")
def twofa_regenerate_codes(request: Request, current_password: str = Form(), csrf: str = Form(),
                           auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    u = auth.user
    if not u.two_factor_enabled:
        raise HTTPException(400, "Two-factor authentication is not enabled")
    if not check_password(u.password_hash, current_password):
        return _profile_with_2fa(request, db, auth, status=400, twofa_error="Your current password is not correct.")
    codes = twofa.generate_recovery_codes(db, u)
    notifications.notify(db, u.id, "two_factor_changed", "Recovery codes regenerated",
                         "Your previous unused 2FA recovery codes were replaced.", severity="info")
    db.commit()
    return _profile_with_2fa(request, db, auth, recovery_codes=codes, twofa_saved="regenerated")


def _profile_with_2fa(request, db, auth, status=200, **extra):
    from sqlalchemy import func
    from .models import Document
    u = auth.user
    owned = db.scalar(select(func.count()).select_from(Document)
                      .where(Document.owner_id == u.id, Document.deleted_at.is_(None)))
    logins = [r for r in audit.fetch_account(db, u.id, 50) if r["action"] == "login"]
    return page(
        request, "profile.html", auth, status=status, owned=owned,
        previous_login=logins[1]["ts"] if len(logins) > 1 else None,
        total_logins=len(logins),
        remaining_codes=twofa.remaining_recovery_codes(db, u.id),
        smtp_ready=config.email_configured() or config.is_dev(),
        email_provider=config.email_provider(),
        **extra,
    )


# ---------- Login Activity ----------
@router.get("/security/logins")
def login_activity(request: Request, auth=Depends(current_auth), db=Depends(get_db)):
    events = login_monitor.history_for_user(db, auth.user.id, limit=100)
    return page(request, "login_activity.html", auth, events=events)


# ---------- Security Notifications ----------
@router.get("/notifications")
def notification_center(request: Request, filter: str = "", auth=Depends(current_auth), db=Depends(get_db)):
    unread_only = filter == "unread"
    items = notifications.list_for_user(db, auth.user.id, unread_only=unread_only, limit=100)
    return page(request, "notifications.html", auth, items=items, unread_only=unread_only)


@router.post("/notifications/{notif_id}/read")
def notification_mark_read(notif_id: int, csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    if not notifications.mark_read(db, auth.user.id, notif_id):
        raise HTTPException(404, "Notification not found")
    db.commit()
    return RedirectResponse("/notifications", status_code=303)


@router.post("/notifications/read-all")
def notification_mark_all_read(csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    notifications.mark_all_read(db, auth.user.id)
    db.commit()
    return RedirectResponse("/notifications", status_code=303)


@router.get("/notifications/poll")
def notification_poll(auth=Depends(current_auth), db=Depends(get_db)):
    items = notifications.list_for_user(db, auth.user.id, limit=25)
    return JSONResponse({
        "unread_count": notifications.unread_count(db, auth.user.id),
        "notifications": [notifications.serialize(n) for n in items],
    })


@router.websocket("/ws/notifications")
async def notification_ws(websocket: WebSocket):
    """Authenticated WebSocket feed strictly scoped to the signed-in user's notifications."""
    token = websocket.cookies.get(COOKIE)
    with SessionLocal() as db:
        auth = resolve_session(token, db)
        if auth is None:
            await websocket.close(code=1008)
            return
        user_id = auth.user.id
        await websocket.accept()
        last_seen_id = 0
        items = notifications.list_for_user(db, user_id, limit=10)
        if items:
            last_seen_id = items[0].id
        await websocket.send_json({
            "type": "snapshot",
            "unread_count": auth.unread_count,
            "notifications": [notifications.serialize(n) for n in items],
        })
    try:
        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_text(), timeout=15.0)
            except asyncio.TimeoutError:
                msg = "poll"
            with SessionLocal() as db:
                cur_auth = resolve_session(token, db)
                if cur_auth is None or cur_auth.user.id != user_id:
                    await websocket.close(code=1008)
                    return
                items = notifications.list_for_user(db, user_id, limit=10)
                if msg == "poll" or (items and items[0].id > last_seen_id):
                    if items:
                        last_seen_id = max(last_seen_id, items[0].id)
                    await websocket.send_json({
                        "type": "update",
                        "unread_count": cur_auth.unread_count,
                        "notifications": [notifications.serialize(n) for n in items],
                    })
    except WebSocketDisconnect:
        return
