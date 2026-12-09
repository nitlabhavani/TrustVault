import hashlib
import re
import secrets
from typing import Annotated
from datetime import timedelta
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from fastapi import Depends, Form, Request, HTTPException
from pydantic import AfterValidator
from sqlalchemy import text
from . import config, notifications
from .db import get_db
from .models import Session, User, now

ph = PasswordHasher()
DUMMY_HASH = ph.hash("not-a-real-password")  # equalises timing for unknown emails
COOKIE = "tv_session"
PRE_COOKIE = "tv_pre"  # pre-login CSRF token (double-submit cookie)
TWO_FA_COOKIE = "tv_2fa"  # pending 2FA challenge cookie (not a logged-in session)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")


def _no_nul(v: str) -> str:
    if "\x00" in v:
        raise ValueError("invalid character")
    return v


# A required form field that can never contain a NUL byte. Form() must live INSIDE the Annotated, otherwise FastAPI
# silently drops the validator. Use for every form field that is later used in a database lookup.
SafeForm = Annotated[str, AfterValidator(_no_nul), Form()]


class NotLoggedIn(Exception):
    pass


class Auth:
    def __init__(self, user, session, unread_count: int = 0):
        self.user, self.session, self.unread_count = user, session, unread_count


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db, user):
    token = secrets.token_urlsafe(32)  # fresh on every login: no session fixation
    t = now()
    db.add(Session(token_hash=_hash(token), user_id=user.id, csrf=secrets.token_urlsafe(24),
                   created_at=t, last_seen=t, expires_at=t + timedelta(hours=config.SESSION_HOURS)))
    return token


def purge_sessions(db):
    db.execute(text("DELETE FROM sessions WHERE expires_at < :t"), {"t": now()})


def _cookie(resp, name, value, max_age):
    resp.set_cookie(name, value, httponly=True, samesite="lax", secure=config.secure_cookies(),
                    max_age=max_age, path="/")


def set_cookie(resp, token):
    _cookie(resp, COOKIE, token, config.SESSION_HOURS * 3600)


def pre_token(request: Request) -> str:
    return request.cookies.get(PRE_COOKIE) or secrets.token_urlsafe(24)


def set_pre_cookie(resp, token):
    _cookie(resp, PRE_COOKIE, token, 3600)


def set_2fa_cookie(resp, token):
    _cookie(resp, TWO_FA_COOKIE, token, 600)


def clear_2fa_cookie(resp):
    resp.delete_cookie(TWO_FA_COOKIE, path="/")


def check_pre_csrf(request: Request, form_token: str):
    cookie = request.cookies.get(PRE_COOKIE, "")
    if not cookie or not secrets.compare_digest(cookie, form_token or ""):
        raise HTTPException(403, "Bad CSRF token")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def resolve_session(token: str | None, db) -> Auth | None:
    """Validate a raw session cookie token against the DB (used by HTTP and WebSocket auth)."""
    if not token:
        return None
    s = db.get(Session, _hash(token))
    if s is None:
        return None
    t = now()
    last = s.last_seen or s.created_at or (s.expires_at - timedelta(hours=config.SESSION_HOURS))
    if s.expires_at < t or t - last > timedelta(minutes=config.IDLE_MINUTES):
        db.delete(s)
        db.commit()
        return None
    if t - last > timedelta(seconds=60):  # keep writes low: refresh at most once a minute
        s.last_seen = t
        db.commit()
    user = db.get(User, s.user_id)
    if user is None:
        return None
    return Auth(user, s, unread_count=notifications.unread_count(db, user.id))


def current_auth(request: Request, db=Depends(get_db)) -> Auth:
    auth = resolve_session(request.cookies.get(COOKIE), db)
    if auth is None:
        raise NotLoggedIn()
    return auth


def optional_auth(request: Request, db=Depends(get_db)) -> Auth | None:
    """Return the active Auth session if signed in, or None for anonymous visitors."""
    try:
        return current_auth(request, db)
    except NotLoggedIn:
        return None


def require_csrf(auth: Auth, token: str):
    if not secrets.compare_digest(token or "", auth.session.csrf):
        raise HTTPException(403, "Bad CSRF token")


def hash_password(pw: str) -> str:
    return ph.hash(pw)


def check_password(stored: str | None, pw: str) -> bool:
    try:
        return ph.verify(stored or DUMMY_HASH, pw) and stored is not None
    except (VerifyMismatchError, InvalidHashError):
        return False


def require_admin(auth: Auth = Depends(current_auth)) -> Auth:
    if auth.user.role != "admin":
        raise HTTPException(403, "Admins only")
    return auth
