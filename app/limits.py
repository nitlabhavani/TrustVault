"""DB-backed rate limits (survive restarts, shared by all workers) and a streaming request-size limit."""
import time
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from . import config
from .db import SessionLocal


def hit(name: str, ident: str, limits=None) -> bool:
    """Count one attempt. Returns True if still within the limit. Uses its own transaction, so the
    count is kept even when the caller's request later fails or rolls back."""
    limit, window = (limits or config.LIMITS)[name]
    start = int(time.time() // window) * window
    key = f"{name}:{ident}"[:200]
    with SessionLocal() as db:
        for _ in range(3):
            n = db.execute(text("UPDATE rate_limits SET hits = hits + 1 WHERE bucket_key=:k AND window_start=:w"),
                           {"k": key, "w": start}).rowcount
            if n:
                break
            try:
                db.execute(text("INSERT INTO rate_limits (bucket_key, window_start, hits) VALUES (:k,:w,1)"),
                           {"k": key, "w": start})
                break
            except IntegrityError:  # another request created the row first: retry as an UPDATE
                db.rollback()
        hits = db.execute(text("SELECT hits FROM rate_limits WHERE bucket_key=:k AND window_start=:w"),
                          {"k": key, "w": start}).scalar()
        db.commit()
    return hits <= limit


def purge(db):
    db.execute(text("DELETE FROM rate_limits WHERE window_start < :old"), {"old": int(time.time()) - 86400})


class _TooLarge(Exception):
    pass


class BodyLimit:
    """Pure-ASGI middleware: rejects oversize bodies WHILE they stream in (and up front via Content-Length),
    so the server never buffers a huge upload before deciding. Uploads get MAX_UPLOAD, every other POST 64 KB."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH"):
            return await self.app(scope, receive, send)
        limit = config.MAX_UPLOAD + 64 * 1024 if scope["path"] == "/documents" else config.MAX_FORM_BODY
        declared = dict(scope["headers"]).get(b"content-length")
        state = {"exceeded": False, "answered": False}

        async def reject():
            state["answered"] = True
            await send({"type": "http.response.start", "status": 413,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8"), (b"connection", b"close")]})
            await send({"type": "http.response.body", "body": b"Request body too large"})

        if declared and declared.isdigit() and int(declared) > limit:
            return await reject()
        seen = 0

        async def limited_receive():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    state["exceeded"] = True
                    raise _TooLarge()
            return msg

        async def guarded_send(msg):
            if state["exceeded"]:  # FastAPI turns the aborted parse into a 400; make it the 413 it really is
                if msg["type"] == "http.response.start" and not state["answered"]:
                    state["answered"] = True
                    return await send({"type": "http.response.start", "status": 413,
                                       "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                                   (b"connection", b"close")]})
                if msg["type"] == "http.response.body" and not state.get("body_sent"):
                    state["body_sent"] = True  # the inner stack may emit several chunks; answer exactly once
                    return await send({"type": "http.response.body", "body": b"Request body too large"})
                return
            await send(msg)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except _TooLarge:
            if not state["answered"]:
                await reject()
