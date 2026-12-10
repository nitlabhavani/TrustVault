"""Email delivery for 2FA OTPs. Uses SMTP when configured; never logs OTP codes."""
from collections import deque
from email.message import EmailMessage
import smtplib
from . import config

# In-memory outbox populated ONLY in development/test when SMTP_HOST is unset (never printed or logged).
DEV_OUTBOX: deque[dict] = deque(maxlen=50)


class MailDeliveryError(RuntimeError):
    pass


def send_otp(recipient: str, otp: str, *, purpose: str = "login") -> None:
    """Deliver an OTP via SMTP, or store in DEV_OUTBOX only in dev/test when SMTP_HOST is unset."""
    subject = "TrustVault verification code" if purpose == "login" else "Confirm TrustVault two-factor setup"
    body = (
        "Your TrustVault one-time verification code is:\n\n"
        f"    {otp}\n\n"
        "This code expires in 10 minutes and can only be used once. "
        "If you did not attempt to sign in, change your password immediately."
    )
    if not config.smtp_configured():
        if config.is_dev():
            DEV_OUTBOX.append({"to": recipient, "subject": subject, "otp": otp, "purpose": purpose})
            return
        raise MailDeliveryError("Email delivery is not configured on this server.")

    cfg = config.smtp_settings()
    if cfg["port"] <= 0 or cfg["port"] > 65535:
        raise MailDeliveryError("Email service configuration is invalid.")
    if bool(cfg["user"]) != bool(cfg["password"]):
        raise MailDeliveryError("Email authentication configuration is incomplete.")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg["sender"]
    msg["To"] = recipient
    msg.set_content(body)
    try:
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=10) as smtp:
            smtp.ehlo()
            if cfg["use_tls"]:
                smtp.starttls()
                smtp.ehlo()
            if cfg["user"]:
                smtp.login(cfg["user"], cfg["password"])
            smtp.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise MailDeliveryError("Unable to authenticate with the verification email server.") from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise MailDeliveryError("Unable to deliver verification email.") from exc
