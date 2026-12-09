"""User-scoped security notifications (DB-backed, safe for multi-worker & polling/WebSocket)."""
from sqlalchemy import func, select, update
from .models import Notification, now

SEVERITIES = {"info", "warn", "alert"}


def notify(db, user_id: str, event_type: str, title: str, message: str,
           *, severity: str = "info", document_id: str | None = None) -> Notification:
    """Create a notification for one user inside the caller's transaction. Never stores file bytes or secrets."""
    sev = severity if severity in SEVERITIES else "info"
    row = Notification(
        user_id=user_id,
        event_type=event_type[:40],
        severity=sev,
        title=title[:160],
        message=message[:500],
        document_id=document_id,
        created_at=now(),
    )
    db.add(row)
    return row


def unread_count(db, user_id: str) -> int:
    return db.scalar(
        select(func.count()).select_from(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
    ) or 0


def list_for_user(db, user_id: str, *, unread_only: bool = False, limit: int = 100) -> list[Notification]:
    q = select(Notification).where(Notification.user_id == user_id)
    if unread_only:
        q = q.where(Notification.read_at.is_(None))
    return list(db.scalars(q.order_by(Notification.id.desc()).limit(limit)))


def mark_read(db, user_id: str, notif_id: int) -> bool:
    """Mark a single notification as read ONLY if it belongs to `user_id`."""
    n = db.scalar(select(Notification).where(Notification.id == notif_id, Notification.user_id == user_id))
    if n is None:
        return False
    if n.read_at is None:
        n.read_at = now()
    return True


def mark_all_read(db, user_id: str) -> int:
    res = db.execute(
        update(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
        .values(read_at=now())
    )
    return res.rowcount or 0


def serialize(n: Notification) -> dict:
    return {
        "id": n.id,
        "event_type": n.event_type,
        "severity": n.severity,
        "title": n.title,
        "message": n.message,
        "document_id": n.document_id,
        "created_at": n.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if n.created_at else "",
        "read": n.read_at is not None,
    }
