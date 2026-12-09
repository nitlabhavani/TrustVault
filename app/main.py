import hashlib
import mimetypes
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from sqlalchemy import create_engine, select, text

from . import audit, config, integrity, limits, login_monitor, mailer, notifications, passport, routes_integrity, routes_pages, routes_security, scanner, twofa
from .authz import active_clause, authorize
from .db import SessionLocal, engine, get_db, normalize_db_url
from .models import Document, Grant, Session as SessionRow, User, now
from .security import (COOKIE, EMAIL_RE, TWO_FA_COOKIE, NotLoggedIn, check_password, check_pre_csrf,
                       clear_2fa_cookie, client_ip, create_session, current_auth, hash_password,
                       pre_token, purge_sessions, require_csrf, set_2fa_cookie, set_cookie,
                       set_pre_cookie, SafeForm)
from .web import page, templates
from migrations import runner

MAX_UPLOAD = config.MAX_UPLOAD
MIN_PW = 10
PREVIEWABLE = {
    "application/pdf": (b"%PDF",), "image/png": (b"\x89PNG",), "image/jpeg": (b"\xff\xd8\xff",),
    "image/gif": (b"GIF8",), "text/plain": (),
}


def init_db():
    config.validate(engine.dialect.name)
    # Migrations may run under a more privileged DB role than the app uses at runtime (see scripts/db_roles.sql)
    mig_url = (os.environ.get("MIGRATION_DATABASE_URL") or "").strip()
    if mig_url:
        mig = create_engine(normalize_db_url(mig_url), pool_pre_ping=True)
        try:
            runner.run(mig)
        finally:
            mig.dispose()
    else:
        runner.run(engine)
    email = (os.environ.get("ADMIN_EMAIL") or "").strip().lower()
    pw = os.environ.get("ADMIN_PASSWORD")
    if email and pw:
        with SessionLocal() as db:
            if not db.scalar(select(User).where(User.email == email)):
                db.add(User(email=email, password_hash=hash_password(pw), role="admin"))
                db.commit()


@asynccontextmanager
async def lifespan(app):
    init_db()
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
# Pages load nothing but our own CSS/fonts: no inline styles, no scripts, no third parties.
PAGE_CSP = ("default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; frame-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'self'")
TITLES = {400: "That request was not valid", 403: "Not allowed", 404: "Not found", 409: "Request refused",
          413: "Too large", 415: "Unsupported file", 429: "Slow down"}
CROSS_SITE_CONTENT = re.compile(r"^/documents/([0-9a-fA-F-]{36})/(download|preview)$")


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and urlparse(origin).netloc != request.headers.get("host"):
            return PlainTextResponse("Cross-origin request refused", status_code=403)
    raw = request.scope.get("raw_path") or b""
    if "\x00" in request.url.path or b"%00" in raw.lower() or b"%00" in request.scope.get("query_string", b"").lower():
        return PlainTextResponse("Bad request", status_code=400)   # NUL bytes crash Postgres drivers: stop them here
    m = CROSS_SITE_CONTENT.match(request.url.path)
    if m and request.method == "GET" and request.headers.get("sec-fetch-site") == "cross-site":
        # A link or <img> on another site must not trigger content delivery (or an audit entry).
        return RedirectResponse(f"/documents/{m.group(1)}", status_code=303)
    resp = await call_next(request)
    # static assets may be cached; every other response (documents, pages) never is, so a revoked doc cannot linger
    resp.headers["Cache-Control"] = "public, max-age=3600" if request.url.path.startswith("/static/") else "no-store"
    resp.headers.setdefault("Content-Security-Policy", PAGE_CSP)  # document responses set their own stricter one
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


app.add_middleware(limits.BodyLimit)  # added last = outermost: sees the raw body first


app.mount("/static", StaticFiles(directory=str(__import__("pathlib").Path(__file__).parent / "static")), name="static")


@app.exception_handler(StarletteHTTPException)
async def http_error(request, exc):
    """Browsers get a readable page; API-style callers keep the JSON body. Messages are the same safe strings either way."""
    if "text/html" in request.headers.get("accept", ""):
        return templates.TemplateResponse(request, "error.html",
                                          {"status": exc.status_code, "title": TITLES.get(exc.status_code, "Something went wrong"),
                                           "message": exc.detail, "user": None, "csrf": ""},
                                          status_code=exc.status_code, headers=exc.headers)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(NotLoggedIn)
async def _not_logged_in(request, exc):
    return RedirectResponse("/login", status_code=303)


def pre_page(request, name, status=200, **ctx):
    token = pre_token(request)
    resp = page(request, name, status=status, csrf=token, **ctx)
    set_pre_cookie(resp, token)
    return resp


@app.get("/healthz")
def healthz(db=Depends(get_db)):
    """Unauthenticated health check for Render; verifies database connectivity without leaking details."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return {"status": "ok"}


@app.get("/signup")
def signup_form(request: Request):
    return pre_page(request, "signup.html")


@app.post("/signup")
def signup(request: Request, email: SafeForm, password: str = Form(), csrf: str = Form(""),
           db=Depends(get_db)):
    # role is never read from the request: every self-registered account is a plain user
    check_pre_csrf(request, csrf)
    if not limits.hit("signup_ip", client_ip(request)):
        raise HTTPException(429, "Too many sign-ups from this address. Try again later.")
    email = email.strip().lower()
    if not EMAIL_RE.match(email):
        return pre_page(request, "signup.html", status=400, error="Enter a valid email address.")
    if len(password) < MIN_PW:
        return pre_page(request, "signup.html", status=400, error=f"Password must be at least {MIN_PW} characters.")
    if db.scalar(select(User).where(User.email == email)):
        return pre_page(request, "signup.html", status=400, error="That email is already registered.")
    db.add(User(email=email, password_hash=hash_password(password), role="user"))
    db.commit()
    return RedirectResponse("/login?created=1", status_code=303)


@app.get("/login")
def login_form(request: Request, created: str = ""):
    return pre_page(request, "login.html", created=bool(created))


def _complete_login(db, request: Request, user: User, *, prior_failures: int = 0, via_2fa: str | None = None):
    user.failed_logins, user.locked_until = 0, None
    purge_sessions(db)
    limits.purge(db)
    token = create_session(db, user)
    audit.record(db, user.id, "login")
    if via_2fa:
        audit.record(db, user.id, via_2fa)
    login_monitor.record_success(db, user, client_ip(request), request.headers.get("user-agent", ""),
                                 prior_failures=prior_failures)
    db.commit()
    resp = RedirectResponse("/", status_code=303)  # land on the Overview
    set_cookie(resp, token)
    return resp


@app.post("/login")
def login(request: Request, email: SafeForm, password: str = Form(), csrf: str = Form(""),
          db=Depends(get_db)):
    check_pre_csrf(request, csrf)
    ip = client_ip(request)
    if not limits.hit("login_ip", ip):
        raise HTTPException(429, "Too many login attempts from this address. Try again later.")
    email_clean = email.strip().lower()
    ua = request.headers.get("user-agent", "")
    user = db.scalar(select(User).where(User.email == email_clean))
    fail = lambda m, st=401: pre_page(request, "login.html", status=st, error=m)
    if user and user.locked_until and user.locked_until > now():
        login_monitor.record_failure(db, user, email_clean, ip, ua, locked=False)
        db.commit()
        return fail("Too many failed attempts. Try again later.")
    if not check_password(user.password_hash if user else None, password):
        just_locked = False
        if user:
            user.failed_logins += 1
            if user.failed_logins >= config.MAX_FAILS:
                user.locked_until, user.failed_logins = now() + timedelta(minutes=config.LOCK_MIN), 0
                just_locked = True
        login_monitor.record_failure(db, user, email_clean, ip, ua, locked=just_locked)
        db.commit()
        return fail("Wrong email or password.")
    prior_failures = user.failed_logins
    if user.two_factor_enabled:
        _ch, raw_token, otp = twofa.create_challenge(db, user, purpose="login")
        try:
            mailer.send_otp(user.email, otp, purpose="login")
        except mailer.MailDeliveryError as exc:
            db.rollback()
            return fail(str(exc), st=503)
        db.commit()
        resp = RedirectResponse("/login/verify", status_code=303)
        set_2fa_cookie(resp, raw_token)
        return resp
    return _complete_login(db, request, user, prior_failures=prior_failures)


@app.get("/login/verify")
def login_verify_form(request: Request, sent: str = "", db=Depends(get_db)):
    ch = twofa.lookup_challenge(db, request.cookies.get(TWO_FA_COOKIE), "login")
    if ch is None:
        return RedirectResponse("/login", status_code=303)
    return pre_page(request, "login_verify.html", resent=bool(sent),
                    attempts_left=max(0, twofa.MAX_OTP_ATTEMPTS - ch.attempts))


@app.post("/login/verify")
def login_verify(request: Request, code: str = Form(""), csrf: str = Form(""), db=Depends(get_db)):
    check_pre_csrf(request, csrf)
    if not limits.hit("otp_verify", client_ip(request)):
        raise HTTPException(429, "Too many verification attempts. Try again later.")
    ch = twofa.lookup_challenge(db, request.cookies.get(TWO_FA_COOKIE), "login")
    if ch is None:
        return RedirectResponse("/login", status_code=303)
    user = db.get(User, ch.user_id)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    cleaned = code.strip()
    via = None
    if twofa.verify_otp(db, ch, cleaned):
        via = "2fa_verified"
    elif twofa.verify_recovery_code(db, user.id, cleaned):
        ch.consumed_at = now()
        via = "recovery_code_used"
    if via is None:
        exhausted = ch.consumed_at is not None
        db.commit()
        if exhausted:
            resp = pre_page(request, "login.html", status=401,
                            error="Too many invalid verification codes. Please sign in again.")
            clear_2fa_cookie(resp)
            return resp
        return pre_page(request, "login_verify.html", status=401,
                        error="Invalid or expired verification code.",
                        attempts_left=max(0, twofa.MAX_OTP_ATTEMPTS - ch.attempts))
    prior_failures = user.failed_logins
    resp = _complete_login(db, request, user, prior_failures=prior_failures, via_2fa=via)
    clear_2fa_cookie(resp)
    return resp


@app.post("/login/verify/resend")
def login_verify_resend(request: Request, csrf: str = Form(""), db=Depends(get_db)):
    check_pre_csrf(request, csrf)
    if not limits.hit("otp_resend", client_ip(request)):
        raise HTTPException(429, "Too many resend requests. Try again later.")
    ch = twofa.lookup_challenge(db, request.cookies.get(TWO_FA_COOKIE), "login")
    if ch is None:
        return RedirectResponse("/login", status_code=303)
    allowed, wait_sec = twofa.can_resend(ch)
    if not allowed:
        return pre_page(request, "login_verify.html", status=429,
                        error=f"Please wait {wait_sec}s before requesting another code.",
                        attempts_left=max(0, twofa.MAX_OTP_ATTEMPTS - ch.attempts))
    user = db.get(User, ch.user_id)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    otp = twofa.rotate_otp_for_resend(ch)
    try:
        mailer.send_otp(user.email, otp, purpose="login")
    except mailer.MailDeliveryError as exc:
        db.rollback()
        return pre_page(request, "login_verify.html", status=503, error=str(exc),
                        attempts_left=max(0, twofa.MAX_OTP_ATTEMPTS - ch.attempts))
    db.commit()
    return RedirectResponse("/login/verify?sent=1", status_code=303)


@app.post("/logout")
def logout(csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    db.delete(auth.session)
    db.commit()
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


# ---------- documents ----------
def clean_filename(name: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f<>:\"|?*]", "", name).strip(" .")
    return name[:200] or "file"


def detect_mime(filename: str, data: bytes) -> str:
    guess = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    if guess in PREVIEWABLE:  # only trust previewable types if the bytes agree
        magic = PREVIEWABLE[guess]
        if magic and not any(data.startswith(m) for m in magic):
            return "application/octet-stream"
        if guess == "text/plain":
            try:
                data[:4096].decode("utf-8")
            except UnicodeDecodeError:
                return "application/octet-stream"
        return guess
    return "application/octet-stream"


@app.get("/documents")
def my_documents(request: Request, auth=Depends(current_auth), db=Depends(get_db)):
    owned = db.scalars(select(Document).where(Document.owner_id == auth.user.id, Document.deleted_at.is_(None))
                       .order_by(Document.created_at.desc())).all()
    return page(request, "documents.html", auth, owned=owned, clamav_enabled=config.clamav_enabled())


@app.post("/documents")
async def upload(request: Request, csrf: str = Form(), file: UploadFile = File(),
                 auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large (10 MB max)")
    if not data:
        raise HTTPException(400, "Empty file")
    name = clean_filename(file.filename)
    scan_status, scan_detail, scan_at, quarantined = "UNSCANNED", "Scanner disabled", None, False
    if config.clamav_enabled():
        scan_status, scan_detail = scanner.scan_bytes(data)
        scan_at = now()
        quarantined = scan_status == "INFECTED"
    doc = Document(owner_id=auth.user.id, filename=name, mime=detect_mime(name, data), size=len(data),
                   content=data, sha256=integrity.fingerprint(data), integrity_status="ok",
                   integrity_checked_at=now(), scan_status=scan_status, scan_checked_at=scan_at,
                   scan_detail=scan_detail, quarantined=quarantined)
    db.add(doc)
    db.flush()
    audit.record(db, auth.user.id, "upload", doc.id, detail=f"{name} ({len(data)} bytes)")
    if scan_status == "INFECTED":
        audit.record(db, auth.user.id, "malware_detected", doc.id, detail=scan_detail)
        notifications.notify(db, auth.user.id, "malware_detected",
                             "Malware detected on upload",
                             f"{name} was quarantined ({scan_detail}).",
                             severity="alert", document_id=doc.id)
    elif scan_status == "FAILED":
        audit.record(db, auth.user.id, "scan_failed", doc.id, detail=scan_detail)
        notifications.notify(db, auth.user.id, "scan_failed",
                             "Malware scan failed",
                             f"{name} could not be scanned ({scan_detail}) and cannot be accessed until scanned.",
                             severity="warn", document_id=doc.id)
    db.commit()
    return RedirectResponse(f"/documents/{doc.id}", status_code=303)


@app.get("/documents/{doc_id}")
def detail(request: Request, doc_id: str, auth=Depends(current_auth), db=Depends(get_db)):
    doc, level = authorize(db, auth.user, doc_id, "metadata")
    can_manage = level in ("owner", "admin")
    events = audit.fetch(db, doc_id=doc.id, limit=100) if can_manage else []
    scan_ok = (not doc.quarantined) and doc.scan_status not in ("PENDING", "INFECTED", "FAILED") and (
        not config.clamav_enabled() or doc.scan_status == "CLEAN"
    )
    can_view = scan_ok and level in ("owner", "view", "download") and doc.mime in PREVIEWABLE
    verifications = integrity.verification_history(db, doc_id=doc.id, user=auth.user, full=can_manage, limit=25)
    return page(request, "detail.html", auth, doc=doc, level=level, can_manage=can_manage,
                can_download=scan_ok and level in ("owner", "download"), can_preview=can_view,
                clamav_enabled=config.clamav_enabled(), events=events, verifications=verifications,
                verified_result=request.query_params.get("verified", ""),
                pp=passport.build(db, doc, level, auth.user))


# Inline images/text get a locked-down CSP. PDFs are rendered by the browser's own viewer, which has known problems
# with `default-src 'none'`/`sandbox`; a PDF cannot run script in our origin (served as application/pdf + nosniff),
# so it only gets frame-ancestors. HTML/SVG are never served inline at all (see PREVIEWABLE).
STRICT_CONTENT_CSP = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'"
PDF_CONTENT_CSP = "frame-ancestors 'self'"


def _content_headers(doc, disposition):
    pdf_inline = doc.mime == "application/pdf" and disposition == "inline"
    return {
        "Content-Disposition": f"{disposition}; filename*=UTF-8''{quote(doc.filename)}",
        "Content-Security-Policy": PDF_CONTENT_CSP if pdf_inline else STRICT_CONTENT_CSP,
    }


def _serve_verified(db, user, doc, action, media_type, disposition):
    """Called only AFTER authorize() succeeded. Enforces malware scan clearance first, then recomputes
    the SHA-256 fingerprint; on mismatch serves nothing, records one integrity_failure entry and answers 409.
    For recipient downloads, atomically consumes a download allowance before committing."""
    if doc.quarantined or doc.scan_status == "INFECTED":
        raise HTTPException(403, "This document was quarantined by malware scanning and cannot be served.")
    if doc.scan_status == "PENDING":
        raise HTTPException(409, "This document is pending malware scanning and cannot be served yet.")
    if doc.scan_status == "FAILED":
        raise HTTPException(503, "Malware scanner was unavailable when this file was checked. Serving is blocked until scanning succeeds.")
    if config.clamav_enabled() and doc.scan_status != "CLEAN":
        raise HTTPException(409, "This document has not passed malware scanning and cannot be served.")
    ok, actual = integrity.check_document(doc)
    t = now()
    if not ok:
        should_log = limits.hit("integrity_fail", doc.id)  # own transaction; evaluated before we touch the doc
        doc.integrity_status, doc.integrity_checked_at = "failed", t
        if should_log:
            stored = (doc.sha256 or "none")[:12]
            audit.record(db, user.id, "integrity_failure", doc.id,
                         detail=f"on {action}: stored {stored}... recomputed {actual[:12]}...")
        db.commit()
        raise HTTPException(409, "This document failed its integrity check and was not served. The failure "
                                 "has been recorded in the audit trail.")

    doc_id_val = doc.id
    doc_filename = doc.filename
    doc_owner_id = doc.owner_id
    raw_bytes = bytes(doc.content)
    headers = _content_headers(doc, disposition)
    is_recipient_download = action == "download" and user.id != doc_owner_id

    if is_recipient_download and db.get_bind().dialect.name == "sqlite":
        # Release any SHARED read lock from earlier SELECTs so UPDATE starts cleanly as RESERVED.
        db.rollback()

    db.execute(
        text("UPDATE documents SET integrity_status = 'ok', integrity_checked_at = :t WHERE id = :d"),
        {"t": t, "d": doc_id_val},
    )
    if is_recipient_download:
        upd = db.execute(
            text(
                "UPDATE grants SET download_count = download_count + 1 "
                "WHERE document_id = :d AND user_id = :u AND revoked_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > :t) "
                "AND (max_downloads IS NULL OR download_count < max_downloads)"
            ),
            {"d": doc_id_val, "u": user.id, "t": t},
        )
        if upd.rowcount != 1:
            db.rollback()
            raise HTTPException(404, "Not found")
        g_row = db.execute(
            text(
                "SELECT id, download_count, max_downloads FROM grants "
                "WHERE document_id = :d AND user_id = :u AND revoked_at IS NULL"
            ),
            {"d": doc_id_val, "u": user.id},
        ).first()
    else:
        g_row = None

    audit.record(db, user.id, action, doc_id_val)
    if user.id != doc_owner_id:
        notifications.notify(db, doc_owner_id, "document_accessed", f"Document {action}ed",
                             f"{user.email} accessed {doc_filename} ({action}).",
                             severity="info", document_id=doc_id_val)
    if g_row and g_row.max_downloads is not None and g_row.download_count >= g_row.max_downloads:
        db.execute(
            text("UPDATE grants SET revoked_at = :t, ended_reason = 'download_limit' WHERE id = :gid AND revoked_at IS NULL"),
            {"t": t, "gid": g_row.id},
        )
        audit.record(db, user.id, "download_limit_reached", doc_id_val, target_user_id=user.id,
                     detail=f"limit {g_row.max_downloads} reached")
        notifications.notify(
            db, doc_owner_id, "download_limit_reached", "Download limit reached",
            f"{user.email} reached the {g_row.max_downloads}-download limit for {doc_filename}.",
            severity="warn", document_id=doc_id_val,
        )
        notifications.notify(
            db, user.id, "download_limit_reached", "Download limit reached",
            f"You used your final allowed download ({g_row.max_downloads}) for {doc_filename}.",
            severity="info", document_id=doc_id_val,
        )
    db.commit()
    return Response(raw_bytes, media_type=media_type, headers=headers)


@app.post("/documents/{doc_id}/verify")
def verify_document(doc_id: str, csrf: str = Form(), next: str = Form("detail"),
                    auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    doc, _ = authorize(db, auth.user, doc_id, "metadata")
    v = integrity.verify_and_record(db, doc, auth.user)
    db.commit()
    if next == "center":
        return RedirectResponse(f"/integrity?doc={doc.id}&result={quote(v.result)}", status_code=303)
    return RedirectResponse(f"/documents/{doc.id}?verified={quote(v.result)}", status_code=303)


@app.post("/documents/{doc_id}/rescan")
def rescan_document(doc_id: str, csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    doc, _ = authorize(db, auth.user, doc_id, "manage")
    if doc.quarantined or doc.scan_status == "INFECTED":
        raise HTTPException(409, "Quarantined documents cannot be re-enabled automatically.")
    ok, _ = integrity.check_document(doc)
    if not ok:
        raise HTTPException(409, "Document failed integrity check; refusing scan.")
    if not config.clamav_enabled():
        raise HTTPException(503, "Malware scanner is not enabled on this server.")
    status, detail = scanner.scan_bytes(bytes(doc.content))
    doc.scan_status, doc.scan_checked_at, doc.scan_detail = status, now(), detail
    doc.quarantined = status == "INFECTED"
    if status == "INFECTED":
        audit.record(db, auth.user.id, "malware_detected", doc.id, detail=detail)
        notifications.notify(db, auth.user.id, "malware_detected", "Malware detected on rescan",
                             f"{doc.filename} was quarantined ({detail}).", severity="alert", document_id=doc.id)
    elif status == "FAILED":
        audit.record(db, auth.user.id, "scan_failed", doc.id, detail=detail)
    else:
        audit.record(db, auth.user.id, "rescan", doc.id, detail=detail)
    db.commit()
    return RedirectResponse(f"/documents/{doc.id}", status_code=303)


@app.get("/documents/{doc_id}/preview")
def preview(doc_id: str, auth=Depends(current_auth), db=Depends(get_db)):
    doc, _ = authorize(db, auth.user, doc_id, "view")
    if doc.mime not in PREVIEWABLE:
        raise HTTPException(415, "No inline preview for this file type")
    return _serve_verified(db, auth.user, doc, "view", doc.mime, "inline")


@app.get("/documents/{doc_id}/download")
def download(doc_id: str, auth=Depends(current_auth), db=Depends(get_db)):
    doc, _ = authorize(db, auth.user, doc_id, "download")
    return _serve_verified(db, auth.user, doc, "download", "application/octet-stream", "attachment")


def _parse_expiry(expires_in_hours: str, expires_at_str: str, t: datetime) -> datetime | None:
    h_raw, d_raw = expires_in_hours.strip(), expires_at_str.strip()
    if h_raw and d_raw:
        raise HTTPException(400, "Specify either expiry hours or an expiry date, not both")
    if h_raw:
        try:
            hours = int(h_raw)
        except ValueError:
            raise HTTPException(400, "expiry must be a whole number of hours")
        if not 1 <= hours <= 24 * 365:
            raise HTTPException(400, "expiry must be between 1 hour and 365 days")
        return t + timedelta(hours=hours)
    if d_raw:
        try:
            if "T" in d_raw or " " in d_raw:
                parsed = datetime.fromisoformat(d_raw)
                if parsed.tzinfo is not None:
                    parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
            else:
                parsed = datetime.strptime(d_raw, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
        except ValueError:
            raise HTTPException(400, "expiry date must be YYYY-MM-DD or YYYY-MM-DDTHH:MM (UTC)")
        if parsed <= t:
            raise HTTPException(400, "expiry date must be in the future")
        return parsed
    return None


@app.post("/documents/{doc_id}/share")
def share(doc_id: str, email: SafeForm, level: str = Form(), csrf: str = Form(),
          expires_in_hours: str = Form(""), expires_at: str = Form(""),
          max_downloads: str = Form(""), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    doc, _ = authorize(db, auth.user, doc_id, "manage")
    if not limits.hit("share", auth.user.id):  # share doubles as an email-exists oracle: cap it
        raise HTTPException(429, "Too many sharing attempts. Try again later.")
    if level not in ("view", "download"):
        raise HTTPException(400, "level must be view or download")
    t = now()
    parsed_expiry = _parse_expiry(expires_in_hours, expires_at, t)
    max_dl = None
    if max_downloads.strip():
        try:
            max_dl = int(max_downloads.strip())
        except ValueError:
            raise HTTPException(400, "max downloads must be a whole number")
        if not 1 <= max_dl <= 10_000:
            raise HTTPException(400, "max downloads must be between 1 and 10000")
    target = db.scalar(select(User).where(User.email == email.strip().lower()))
    if target is None:
        raise HTTPException(404, "No user with that email")
    if target.id == doc.owner_id:
        raise HTTPException(400, "The owner already has full access")
    cur = db.scalar(select(Grant).where(Grant.document_id == doc.id, Grant.user_id == target.id,
                                        Grant.revoked_at.is_(None)))
    if cur is not None and (
        (cur.expires_at is not None and cur.expires_at <= t)
        or (cur.max_downloads is not None and (cur.download_count or 0) >= cur.max_downloads)
    ):
        ended_why = "expired" if (cur.expires_at is not None and cur.expires_at <= t) else "download_limit"
        cur.revoked_at, cur.ended_reason = (cur.expires_at if ended_why == "expired" else t), ended_why
        notifications.notify(db, target.id, "share_expired", "Document share expired",
                             f"Your prior access to {doc.filename} ended ({ended_why.replace('_', ' ')}).",
                             severity="info", document_id=doc.id)
        db.flush()
        cur = None
    note_parts = []
    if parsed_expiry:
        note_parts.append(f"expires {parsed_expiry.strftime('%Y-%m-%d %H:%M')} UTC")
    if max_dl is not None:
        note_parts.append(f"max {max_dl} download{'s' if max_dl != 1 else ''}")
    note = ("; " + ", ".join(note_parts)) if note_parts else ""
    if cur is None:
        action, detail = "share", f"level={level}{note}"
    else:
        if cur.level == level and cur.expires_at == parsed_expiry and cur.max_downloads == max_dl:
            return RedirectResponse(f"/documents/{doc.id}/access", status_code=303)  # nothing changed, nothing to log
        # a permission change ends the old grant and starts a new one, so history is never overwritten
        action = "permission_change"
        detail = (f"{cur.level} -> {level}" if cur.level != level else "access limits updated") + note
        cur.revoked_at, cur.revoked_by, cur.ended_reason = t, auth.user.id, "superseded"
        db.flush()
    db.add(Grant(document_id=doc.id, user_id=target.id, level=level, granted_by=auth.user.id,
                 expires_at=parsed_expiry, max_downloads=max_dl, download_count=0))
    audit.record(db, auth.user.id, action, doc.id, target.id, detail)
    notifications.notify(db, target.id, "document_shared", "Document shared with you",
                         f"{auth.user.email} shared {doc.filename} ({level}{note}).",
                         severity="info", document_id=doc.id)
    db.commit()
    return RedirectResponse(f"/documents/{doc.id}/access", status_code=303)


@app.post("/documents/{doc_id}/revoke")
def revoke(doc_id: str, user_id: SafeForm, csrf: str = Form(),
           auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    doc, _ = authorize(db, auth.user, doc_id, "manage")
    g = db.scalar(select(Grant).where(Grant.document_id == doc.id, Grant.user_id == user_id,
                                      Grant.revoked_at.is_(None)))
    if g is None:
        raise HTTPException(404, "No active access for that user")
    g.revoked_at, g.revoked_by, g.ended_reason = now(), auth.user.id, "revoked"
    audit.record(db, auth.user.id, "revoke", doc.id, g.user_id, f"was {g.level}")
    notifications.notify(db, g.user_id, "access_revoked", "Access revoked",
                         f"Your access to {doc.filename} was revoked.", severity="warn", document_id=doc.id)
    db.commit()
    return RedirectResponse(f"/documents/{doc.id}/access", status_code=303)


@app.post("/documents/{doc_id}/delete")
def delete(doc_id: str, csrf: str = Form(), auth=Depends(current_auth), db=Depends(get_db)):
    require_csrf(auth, csrf)
    doc, _ = authorize(db, auth.user, doc_id, "manage")
    doc.deleted_at, doc.content, doc.size = now(), b"", 0  # bytes are destroyed; the row + audit history remain
    for g in db.scalars(select(Grant).where(Grant.document_id == doc.id, Grant.revoked_at.is_(None))):
        g.revoked_at, g.revoked_by, g.ended_reason = now(), auth.user.id, "document_deleted"
    audit.record(db, auth.user.id, "delete", doc.id, detail=doc.filename)
    db.commit()
    return RedirectResponse("/documents", status_code=303)


# ---------- evidence timeline ----------
@app.get("/audit")
def audit_page(request: Request, action: str = "", before: int = 0, doc: str = "",
               auth=Depends(current_auth), db=Depends(get_db)):
    u = auth.user
    if action and action not in audit.ACTIONS:
        raise HTTPException(400, "Unknown action filter")
    PAGE = 100
    if doc:  # a specific document's timeline needs owner/admin rights on it
        d, _ = authorize(db, u, doc, "manage")
        events = audit.fetch(db, doc_id=d.id, action=action or None, before_seq=before or None, limit=PAGE)
        scope = f"document {d.filename}"
    elif u.role == "admin":
        events = audit.fetch(db, action=action or None, before_seq=before or None, limit=PAGE)
        scope = "all activity"
    else:
        events = audit.fetch(db, owner_id=u.id, action=action or None, before_seq=before or None, limit=PAGE)
        scope = "documents you own"
    nxt = events[-1]["seq"] if len(events) == PAGE else None
    return page(request, "audit.html", auth, events=events, scope=scope, actions=sorted(audit.ACTIONS),
                f_action=action, f_doc=doc, next_before=nxt)


@app.get("/audit/verify")
def audit_verify(auth=Depends(current_auth), db=Depends(get_db)):
    if auth.user.role != "admin":
        raise HTTPException(403, "Admins only")
    return JSONResponse(audit.verify(db))


app.include_router(routes_integrity.router)
app.include_router(routes_pages.router)
app.include_router(routes_security.router)
