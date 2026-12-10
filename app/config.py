"""Environment-driven settings. Production is the DEFAULT: you must opt in to development mode."""
from email.utils import parseaddr
import os
from pathlib import Path


def _parse_dotenv_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    return val


def load_local_env(dotenv_path: Path | None = None, *, force: bool = False) -> bool:
    """Load key=value pairs from a local .env file without overriding existing environment variables."""
    is_default = dotenv_path is None
    if is_default:
        if not force and os.environ.get("ENV") == "test":
            return False
        dotenv_path = Path(__file__).resolve().parent.parent / ".env"
    if not dotenv_path.is_file():
        return False
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if key:
            os.environ.setdefault(key, _parse_dotenv_value(raw_val))
    return True


load_local_env()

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


def _clean_setting(raw: str | None) -> str:
    return _parse_dotenv_value(raw or "")


def email_provider() -> str:
    return _clean_setting(os.environ.get("EMAIL_PROVIDER")).lower() or "smtp"


def brevo_settings() -> dict:
    raw_sender = (
        _clean_setting(os.environ.get("BREVO_FROM_EMAIL"))
        or _clean_setting(os.environ.get("SMTP_FROM_EMAIL"))
        or _clean_setting(os.environ.get("SMTP_FROM"))
    )
    parsed_name, parsed_email = parseaddr(raw_sender) if raw_sender else ("", "")
    sender_email = parsed_email.strip() if "@" in parsed_email else raw_sender
    sender_name = _clean_setting(os.environ.get("BREVO_FROM_NAME")) or parsed_name or "TrustVault"
    return {
        "api_key": _clean_setting(os.environ.get("BREVO_API_KEY")),
        "sender_email": sender_email,
        "sender_name": sender_name,
    }


def brevo_configured() -> bool:
    cfg = brevo_settings()
    return bool(cfg["api_key"] and cfg["sender_email"])


def email_configured() -> bool:
    provider = email_provider()
    if provider == "brevo":
        return brevo_configured()
    if provider == "smtp":
        return smtp_configured()
    return False


def smtp_configured() -> bool:
    return bool((os.environ.get("SMTP_HOST") or "").strip())


def smtp_settings() -> dict:
    raw_port = (os.environ.get("SMTP_PORT") or "").strip() or "587"
    try:
        port = int(raw_port)
    except ValueError:
        port = 0
    user = (
        (os.environ.get("SMTP_USERNAME") or "").strip()
        or (os.environ.get("SMTP_USER") or "").strip()
    )
    sender = (
        (os.environ.get("SMTP_FROM_EMAIL") or "").strip()
        or (os.environ.get("SMTP_FROM") or "").strip()
        or user
        or "no-reply@trustvault.local"
    )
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
