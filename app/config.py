"""Environment-driven settings. Production is the DEFAULT: you must opt in to development mode."""
import os

MAX_UPLOAD = 10 * 1024 * 1024
MAX_FORM_BODY = 64 * 1024        # every non-upload POST
SESSION_HOURS = 8
IDLE_MINUTES = 30
MAX_FAILS, LOCK_MIN = 5, 15

# name -> (max hits, window seconds); each can be overridden with env NAME_LIMIT. Mutable so tests can tighten them.
LIMITS = {name: (int(os.environ.get(name.upper() + "_LIMIT", n)), w) for name, n, w in (
    ("login_ip", 30, 600), ("signup_ip", 10, 3600), ("share", 30, 3600),
    ("integrity_fail", 5, 3600),      # per document: a tampered file must not flood the audit log
    ("user_search", 20, 3600),        # exact-email lookups in the Access Control Center (email-exists oracle)
    ("password_change", 10, 3600),
    ("otp_verify", 10, 600),
    ("otp_resend", 5, 600),
)}


def env() -> str:
    return os.environ.get("ENV", "production")


def is_dev() -> bool:
    return env() in ("development", "test")


def secure_cookies() -> bool:
    return not is_dev()  # fail closed: Secure unless explicitly in dev/test


def clamav_enabled() -> bool:
    return os.environ.get("CLAMAV_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def clamav_host() -> str:
    return (os.environ.get("CLAMAV_HOST") or "127.0.0.1").strip()


def clamav_port() -> int:
    return int(os.environ.get("CLAMAV_PORT") or "3310")


def clamav_socket() -> str:
    return (os.environ.get("CLAMAV_SOCKET") or "").strip()


def clamav_timeout() -> float:
    return float(os.environ.get("CLAMAV_TIMEOUT") or "10")


def smtp_configured() -> bool:
    return bool((os.environ.get("SMTP_HOST") or "").strip())


def smtp_settings() -> dict:
    raw_port = (os.environ.get("SMTP_PORT") or "587").strip()
    try:
        port = int(raw_port)
    except ValueError:
        port = 0
    user = (os.environ.get("SMTP_USERNAME") or os.environ.get("SMTP_USER") or "").strip()
    sender = (
        os.environ.get("SMTP_FROM_EMAIL")
        or os.environ.get("SMTP_FROM")
        or user
        or "no-reply@trustvault.local"
    ).strip()
    return {
        "host": (os.environ.get("SMTP_HOST") or "").strip(),
        "port": port,
        "user": user,
        "password": os.environ.get("SMTP_PASSWORD") or "",
        "sender": sender,
        "use_tls": os.environ.get("SMTP_USE_TLS", "true").strip().lower() in ("1", "true", "yes", "on"),
    }


def validate(dialect: str):
    """Refuse to start in an unsafe production configuration."""
    if not is_dev() and dialect == "sqlite":
        raise RuntimeError("Production needs a persistent Postgres DATABASE_URL (got SQLite). "
                           "Set ENV=development for local use.")
    key = os.environ.get("AUDIT_HMAC_KEY", "")
    if not is_dev() and len(key) < 32:
        raise RuntimeError("AUDIT_HMAC_KEY (32+ random characters) is required: it signs audit checkpoints")
    pw = os.environ.get("ADMIN_PASSWORD")
    if pw and len(pw) < 12:
        raise RuntimeError("ADMIN_PASSWORD must be at least 12 characters")
