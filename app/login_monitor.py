"""Login threat monitoring: failed-attempt bursts, lockouts, new IP/device detection, and history."""
import re
from datetime import timedelta
from sqlalchemy import func, select
from . import audit, notifications
from .models import LoginEvent, User, now

_CTRL = re.compile(r"[\x00-\x1f\x7f]")
REPEATED_FAIL_THRESHOLD = 3


def clean_ua(raw: str | None) -> str:
    return _CTRL.sub("", (raw or "").strip())[:250]


def record_failure(db, user: User | None, email: str, ip: str, ua: str, *, locked: bool = False) -> None:
    """Record a failed or locked sign-in attempt; notify and audit on repeated failures or lockout."""
    event_type = "account_locked" if locked else "failed_login"
    reason = "Account temporarily locked after repeated wrong passwords" if locked else "Invalid credentials"
    suspicious = bool(locked or (user and user.failed_logins >= REPEATED_FAIL_THRESHOLD))
    db.add(LoginEvent(
        user_id=user.id if user else None,
        email_attempted=email[:255],
        event_type=event_type,
        ip_address=ip[:64],
        user_agent=clean_ua(ua),
        suspicious=suspicious,
        reason=reason,
        created_at=now(),
    ))
    if user and locked:
        audit.record(db, user.id, "login_lockout", detail=f"temporary lockout from {ip[:64]}")
        notifications.notify(
            db, user.id, "repeated_failed_login",
            "Repeated failed sign-in attempts",
            f"Your account was temporarily locked after repeated wrong passwords from {ip[:64]}.",
            severity="alert",
        )
    elif user and user.failed_logins == REPEATED_FAIL_THRESHOLD:
        notifications.notify(
            db, user.id, "repeated_failed_login",
            "Multiple failed sign-in attempts",
            f"{user.failed_logins} consecutive failed sign-in attempts detected from {ip[:64]}.",
            severity="warn",
        )


def record_success(db, user: User, ip: str, ua: str, *, prior_failures: int = 0) -> None:
    """Record a successful login, detect new device/IP or post-failure anomalies, and notify the user."""
    ua_clean = clean_ua(ua)
    t = now()
    reasons: list[str] = []
    if user.last_login_ip and user.last_login_ip != ip:
        reasons.append(f"new IP {ip[:64]}")
    if user.last_login_ua and ua_clean and user.last_login_ua != ua_clean:
        reasons.append("new browser/device")
    if prior_failures >= 2:
        reasons.append(f"preceded by {prior_failures} failed attempt(s)")
    else:
        recent_fails = db.scalar(
            select(func.count()).select_from(LoginEvent).where(
                LoginEvent.user_id == user.id,
                LoginEvent.event_type.in_(("failed_login", "account_locked")),
                LoginEvent.created_at >= t - timedelta(minutes=30),
            )
        ) or 0
        if recent_fails >= REPEATED_FAIL_THRESHOLD:
            reasons.append(f"preceded by {recent_fails} recent failed attempts")

    suspicious = bool(reasons)
    reason_text = "; ".join(reasons) if reasons else "Normal sign-in"
    db.add(LoginEvent(
        user_id=user.id,
        email_attempted=user.email,
        event_type="suspicious_login" if suspicious else "login_success",
        ip_address=ip[:64],
        user_agent=ua_clean,
        suspicious=suspicious,
        reason=reason_text[:255],
        created_at=t,
    ))
    user.last_login_at, user.last_login_ip, user.last_login_ua = t, ip[:64], ua_clean

    if suspicious:
        audit.record(db, user.id, "suspicious_login", detail=reason_text[:200])
        evt = "new_device_login" if ("new IP" in reason_text or "new browser/device" in reason_text) else "suspicious_login"
        notifications.notify(
            db, user.id, evt,
            "Unusual sign-in detected",
            f"Sign-in succeeded ({reason_text}). If this was not you, change your password immediately.",
            severity="alert",
        )
    else:
        notifications.notify(
            db, user.id, "login",
            "Successful sign-in",
            f"Signed in from {ip[:64]}.",
            severity="info",
        )


def history_for_user(db, user_id: str, limit: int = 100) -> list[LoginEvent]:
    return list(
        db.scalars(
            select(LoginEvent)
            .where(LoginEvent.user_id == user_id)
            .order_by(LoginEvent.id.desc())
            .limit(limit)
        )
    )
