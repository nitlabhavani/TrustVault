"""Email delivery for 2FA OTPs via SMTP or Brevo HTTP API; never logs OTP codes or credentials."""
from collections import deque
from email.message import EmailMessage
import http.client
import json
import logging
import re
import smtplib
import ssl
import urllib.error
import urllib.request
from . import config

logger = logging.getLogger("trustvault.mailer")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(levelname)s [%(name)s] %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)

BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_KEY_RE = re.compile(r"(?:xkeysib-[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._-]+)", re.IGNORECASE)
_OTP_RE = re.compile(r"\b\d{6,}\b")


def _sanitize_error_detail(raw: bytes | str) -> str:
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = text.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                parts = [f"{k}={data[k]}" for k in ("code", "message") if data.get(k) is not None]
                if parts:
                    text = " ".join(parts)
        except ValueError:
            pass
    text = _EMAIL_RE.sub("[redacted-email]", text)
    text = _KEY_RE.sub("[redacted-key]", text)
    text = _OTP_RE.sub("[redacted-num]", text)
    text = re.sub(r"[\r\n\t]+", " ", text).strip()
    return text[:240] or "no-detail"

# In-memory outbox populated ONLY in development/test when the active provider is unconfigured.
DEV_OUTBOX: deque[dict] = deque(maxlen=50)


class MailDeliveryError(RuntimeError):
    pass


def _send_via_smtp(recipient: str, subject: str, body: str, *, purpose: str) -> None:
    cfg = config.smtp_settings()
    if cfg["port"] <= 0 or cfg["port"] > 65535:
        logger.warning("SMTP send aborted: invalid port=%s (purpose=%s)", cfg["port"], purpose)
        raise MailDeliveryError("Email service configuration is invalid.")
    if bool(cfg["user"]) != bool(cfg["password"]):
        logger.warning(
            "SMTP send aborted: incomplete auth credentials (purpose=%s host=%s port=%s has_user=%s)",
            purpose, cfg["host"], cfg["port"], bool(cfg["user"]),
        )
        raise MailDeliveryError("Email authentication configuration is incomplete.")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["sender"]
    msg["To"] = recipient
    msg.set_content(body)

    use_implicit_ssl = cfg["use_tls"] and cfg["port"] == 465
    tls_mode = "ssl" if use_implicit_ssl else ("starttls" if cfg["use_tls"] else "plain")
    tls_context = ssl.create_default_context() if cfg["use_tls"] else None
    stage = "connect"
    try:
        client = (
            smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=10, context=tls_context)
            if use_implicit_ssl
            else smtplib.SMTP(cfg["host"], cfg["port"], timeout=10)
        )
        with client as smtp:
            smtp.ehlo()
            if cfg["use_tls"] and not use_implicit_ssl:
                stage = "starttls"
                smtp.starttls(context=tls_context)
                smtp.ehlo()
            if cfg["user"]:
                stage = "login"
                smtp.login(cfg["user"], cfg["password"])
            stage = "send"
            smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        logger.warning(
            "SMTP authentication failed purpose=%s stage=%s host=%s port=%s tls=%s smtp_code=%s",
            purpose, stage, cfg["host"], cfg["port"], tls_mode, getattr(exc, "smtp_code", None),
        )
        raise MailDeliveryError("Unable to authenticate with the verification email server.") from exc
    except (smtplib.SMTPException, OSError) as exc:
        logger.error(
            "SMTP delivery failed purpose=%s stage=%s host=%s port=%s tls=%s exc=%s errno=%s smtp_code=%s",
            purpose, stage, cfg["host"], cfg["port"], tls_mode, type(exc).__name__,
            getattr(exc, "errno", None), getattr(exc, "smtp_code", None),
        )
        raise MailDeliveryError("Unable to deliver verification email.") from exc


def _send_via_brevo(recipient: str, subject: str, body: str, *, purpose: str) -> None:
    cfg = config.brevo_settings()
    if not cfg["sender_email"]:
        logger.warning("Brevo send aborted: missing sender email (purpose=%s)", purpose)
        raise MailDeliveryError("Email sender configuration is incomplete.")
    payload = json.dumps({
        "sender": {"name": cfg["sender_name"], "email": cfg["sender_email"]},
        "to": [{"email": recipient}],
        "subject": subject,
        "textContent": body,
    }).encode("utf-8")
    req = urllib.request.Request(
        BREVO_API_URL,
        data=payload,
        headers={
            "api-key": cfg["api_key"],
            "content-type": "application/json",
            "accept": "application/json",
            "User-Agent": "TrustVault-Mailer/1.0",
        },
        method="POST",
    )
    logger.info("Brevo API request attempted endpoint=%s purpose=%s timeout=%s", BREVO_API_URL, purpose, 10)
    try:
        with urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context()) as resp:
            logger.info("Brevo API response status=%s purpose=%s", resp.status, purpose)
            if not (200 <= resp.status < 300):
                raw_resp = resp.read(1024) if hasattr(resp, "read") else b""
                logger.error(
                    "Brevo delivery failed purpose=%s status=%s detail=%s",
                    purpose, resp.status, _sanitize_error_detail(raw_resp),
                )
                raise MailDeliveryError("Unable to deliver verification email.")
    except urllib.error.HTTPError as exc:
        try:
            raw_err = exc.read(1024)
        except Exception:
            raw_err = b""
        logger.error(
            "Brevo API error status=%s purpose=%s detail=%s",
            exc.code, purpose, _sanitize_error_detail(raw_err),
        )
        if exc.code in (401, 403):
            raise MailDeliveryError("Unable to authenticate with the verification email service.") from exc
        raise MailDeliveryError("Unable to deliver verification email.") from exc
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        logger.error(
            "Brevo delivery failed purpose=%s exc=%s detail=%s",
            purpose, type(exc).__name__, _sanitize_error_detail(getattr(exc, "reason", exc)),
        )
        raise MailDeliveryError("Unable to deliver verification email.") from exc


def send_otp(recipient: str, otp: str, *, purpose: str = "login") -> None:
    """Deliver an OTP via configured email provider, or DEV_OUTBOX in dev/test when unconfigured."""
    subject = "TrustVault verification code" if purpose == "login" else "Confirm TrustVault two-factor setup"
    body = (
        "Your TrustVault one-time verification code is:\n\n"
        f"    {otp}\n\n"
        "This code expires in 10 minutes and can only be used once. "
        "If you did not attempt to sign in, change your password immediately."
    )
    provider = config.email_provider()
    if provider not in ("smtp", "brevo"):
        logger.warning("Email send aborted: unsupported EMAIL_PROVIDER (purpose=%s)", purpose)
        raise MailDeliveryError("Email provider configuration is invalid.")

    configured = config.brevo_configured() if provider == "brevo" else config.smtp_configured()
    logger.info("Email delivery selected provider=%s configured=%s purpose=%s", provider, configured, purpose)
    if provider == "brevo" and config.brevo_settings()["api_key"] and not config.brevo_settings()["sender_email"]:
        logger.warning("Brevo send aborted: missing sender email (purpose=%s)", purpose)
        raise MailDeliveryError("Email sender configuration is incomplete.")
    if not configured:
        if config.is_dev():
            DEV_OUTBOX.append({"to": recipient, "subject": subject, "otp": otp, "purpose": purpose})
            return
        logger.warning("Email send aborted: provider=%s is not configured (purpose=%s)", provider, purpose)
        raise MailDeliveryError("Email delivery is not configured on this server.")

    if provider == "brevo":
        _send_via_brevo(recipient, subject, body, purpose=purpose)
    else:
        _send_via_smtp(recipient, subject, body, purpose=purpose)
