"""Email delivery for 2FA OTPs via SMTP or Brevo HTTP API; never logs OTP codes or credentials."""
from collections import deque
from email.message import EmailMessage
import json
import logging
import smtplib
import ssl
import urllib.error
import urllib.request
from . import config

logger = logging.getLogger("trustvault.mailer")
BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"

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
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context()) as resp:
            if not (200 <= resp.status < 300):
                logger.error("Brevo delivery failed purpose=%s status=%s", purpose, resp.status)
                raise MailDeliveryError("Unable to deliver verification email.")
    except urllib.error.HTTPError as exc:
        logger.error("Brevo delivery failed purpose=%s status=%s", purpose, exc.code)
        if exc.code in (401, 403):
            raise MailDeliveryError("Unable to authenticate with the verification email service.") from exc
        raise MailDeliveryError("Unable to deliver verification email.") from exc
    except (urllib.error.URLError, OSError) as exc:
        logger.error("Brevo delivery failed purpose=%s exc=%s", purpose, type(exc).__name__)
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
