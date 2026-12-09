"""Email OTP two-factor authentication and single-use recovery codes."""
import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from sqlalchemy import delete, select
from .models import OtpChallenge, RecoveryCode, User, now, new_id

OTP_TTL_SECONDS = 600
RESEND_COOLDOWN_SECONDS = 60
MAX_OTP_ATTEMPTS = 5
MAX_RESENDS = 5
RECOVERY_COUNT = 8
_NON_ALNUM = re.compile(r"[^A-Z0-9]")


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _hash_otp(challenge_id: str, otp: str) -> str:
    return hashlib.sha256(f"{challenge_id}:{otp.strip()}".encode()).hexdigest()


def _hash_recovery(user_id: str, code: str) -> str:
    normalized = _NON_ALNUM.sub("", (code or "").upper())
    return hashlib.sha256(f"rc:{user_id}:{normalized}".encode()).hexdigest()


def generate_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def create_challenge(db, user: User, purpose: str = "login") -> tuple[OtpChallenge, str, str]:
    """Invalidate prior unused challenges for the same user+purpose and create a fresh one.
    Returns (challenge, raw_cookie_token, raw_otp)."""
    t = now()
    for old in db.scalars(
        select(OtpChallenge).where(
            OtpChallenge.user_id == user.id,
            OtpChallenge.purpose == purpose,
            OtpChallenge.consumed_at.is_(None),
        )
    ):
        old.consumed_at = t

    cid = new_id()
    raw_token = secrets.token_urlsafe(32)
    otp = generate_otp()
    ch = OtpChallenge(
        id=cid,
        user_id=user.id,
        purpose=purpose,
        token_hash=_hash_token(raw_token),
        otp_hash=_hash_otp(cid, otp),
        attempts=0,
        resend_count=0,
        last_sent_at=t,
        expires_at=t + timedelta(seconds=OTP_TTL_SECONDS),
        created_at=t,
    )
    db.add(ch)
    return ch, raw_token, otp


def lookup_challenge(db, raw_token: str | None, purpose: str) -> OtpChallenge | None:
    if not raw_token:
        return None
    ch = db.scalar(
        select(OtpChallenge).where(
            OtpChallenge.token_hash == _hash_token(raw_token),
            OtpChallenge.purpose == purpose,
            OtpChallenge.consumed_at.is_(None),
        )
    )
    if ch is None or ch.expires_at <= now():
        return None
    return ch


def verify_otp(db, ch: OtpChallenge, submitted: str) -> bool:
    """Verify OTP against stored hash; enforces expiry, attempt limit, and single-use consumption."""
    t = now()
    if ch.consumed_at is not None or ch.expires_at <= t or ch.attempts >= MAX_OTP_ATTEMPTS:
        return False
    ch.attempts += 1
    expected = ch.otp_hash
    actual = _hash_otp(ch.id, submitted or "")
    if hmac.compare_digest(actual, expected):
        ch.consumed_at = t
        return True
    if ch.attempts >= MAX_OTP_ATTEMPTS:
        ch.consumed_at = t
    return False


def can_resend(ch: OtpChallenge) -> tuple[bool, int]:
    """Return (allowed, retry_after_seconds)."""
    if ch.resend_count >= MAX_RESENDS:
        return False, OTP_TTL_SECONDS
    elapsed = (now() - ch.last_sent_at).total_seconds()
    if elapsed < RESEND_COOLDOWN_SECONDS:
        return False, max(1, int(RESEND_COOLDOWN_SECONDS - elapsed))
    return True, 0


def rotate_otp_for_resend(ch: OtpChallenge) -> str:
    """Replace the challenge OTP hash with a new OTP (invalidating the previous code)."""
    t = now()
    otp = generate_otp()
    ch.otp_hash = _hash_otp(ch.id, otp)
    ch.resend_count += 1
    ch.attempts = 0
    ch.last_sent_at = t
    ch.expires_at = t + timedelta(seconds=OTP_TTL_SECONDS)
    return otp


def generate_recovery_codes(db, user: User) -> list[str]:
    """Replace any existing recovery codes for `user` and return the new plaintext codes once."""
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    t = now()
    plain: list[str] = []
    for _ in range(RECOVERY_COUNT):
        raw = secrets.token_hex(4).upper()
        formatted = f"{raw[:4]}-{raw[4:]}"
        plain.append(formatted)
        db.add(RecoveryCode(user_id=user.id, code_hash=_hash_recovery(user.id, formatted), created_at=t))
    return plain


def verify_recovery_code(db, user_id: str, code: str) -> bool:
    """Verify and consume a single-use recovery code."""
    candidate = _hash_recovery(user_id, code)
    rows = db.scalars(
        select(RecoveryCode).where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
    ).all()
    for row in rows:
        if hmac.compare_digest(candidate, row.code_hash):
            row.used_at = now()
            return True
    return False


def remaining_recovery_codes(db, user_id: str) -> int:
    rows = db.scalars(
        select(RecoveryCode.id).where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
    ).all()
    return len(rows)
