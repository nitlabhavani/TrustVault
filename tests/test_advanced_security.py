"""Advanced security control tests: Email 2FA + recovery codes, login monitoring, ClamAV malware scanning,
real-time notifications + WebSocket auth, and v4 -> v5 additive migration."""
import re
import smtplib
import socket
import struct
import threading
from datetime import timedelta
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from starlette.websockets import WebSocketDisconnect
from app import audit, config, mailer, twofa
from app.db import engine
from app.main import app
from app.models import now
from conftest import Client, make_user, user_id, PDF, PW

# Standard harmless EICAR antivirus test string (constructed split so static scanners don't flag test source)
EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def _latest_otp(email: str) -> str:
    for item in reversed(mailer.DEV_OUTBOX):
        if item["to"] == email:
            return item["otp"]
    raise AssertionError(f"No OTP found in DEV_OUTBOX for {email}")


def _enable_2fa(user_client: Client) -> list[str]:
    mailer.DEV_OUTBOX.clear()
    r = user_client.c.post("/profile/2fa/start", data={"csrf": user_client.csrf(), "current_password": user_client.pw})
    assert r.status_code == 200
    otp = _latest_otp(user_client.email)
    r2 = user_client.c.post("/profile/2fa/confirm", data={"csrf": user_client.csrf(), "otp": otp})
    assert r2.status_code == 200 and "Two-factor authentication is now active" in r2.text
    codes = re.findall(r"<code>([A-F0-9]{4}-[A-F0-9]{4})</code>", r2.text)
    assert len(codes) == twofa.RECOVERY_COUNT
    return codes


# ================= 1. Two-Factor Authentication =================
def test_2fa_otp_login_blocks_session_until_verified_and_prevents_replay():
    u = make_user("tfa1")
    _enable_2fa(u)

    # New login stops at /login/verify with tv_2fa and NO tv_session yet
    c = Client(u.email, u.pw)
    mailer.DEV_OUTBOX.clear()
    lr = c.raw_login()
    assert lr.status_code == 303 and lr.headers["location"] == "/login/verify"
    assert not c.c.cookies.get("tv_session")
    assert c.c.get("/documents").status_code == 303  # cannot bypass 2FA
    otp = _latest_otp(u.email)

    # Verify OTP hash is stored in DB, never plaintext OTP
    with engine.connect() as conn:
        hashes = [r[0] for r in conn.execute(text("SELECT otp_hash FROM otp_challenges WHERE user_id=:u"), {"u": user_id(u.email)})]
    assert all(otp not in h for h in hashes)

    # Wrong OTP fails
    bad = c.c.post("/login/verify", data={"csrf": c.pre_csrf("/login/verify"), "code": "000000"})
    assert bad.status_code == 401 and not c.c.cookies.get("tv_session")

    # Correct OTP completes login
    ok = c.c.post("/login/verify", data={"csrf": c.pre_csrf("/login/verify"), "code": otp})
    assert ok.status_code == 303 and ok.headers["location"] == "/"
    assert c.c.get("/documents").status_code == 200

    # Replay with same OTP on a fresh login challenge must fail
    c2 = Client(u.email, u.pw)
    c2.raw_login()
    replay = c2.c.post("/login/verify", data={"csrf": c2.pre_csrf("/login/verify"), "code": otp})
    assert replay.status_code == 401 and not c2.c.cookies.get("tv_session")


def test_2fa_expired_otp_and_attempt_limit_and_resend_cooldown(monkeypatch):
    u = make_user("tfa2")
    _enable_2fa(u)

    # Expired OTP rejected
    c = Client(u.email, u.pw)
    mailer.DEV_OUTBOX.clear()
    c.raw_login()
    otp = _latest_otp(u.email)
    with engine.begin() as conn:
        conn.execute(text("UPDATE otp_challenges SET expires_at=:t WHERE user_id=:u AND purpose='login' AND consumed_at IS NULL"),
                     {"t": now() - timedelta(minutes=1), "u": user_id(u.email)})
    r = c.c.post("/login/verify", data={"csrf": c.pre_csrf("/login"), "code": otp})
    assert r.status_code == 303 and r.headers["location"] == "/login"

    # Attempt limit (5 wrong tries invalidates challenge)
    c2 = Client(u.email, u.pw)
    mailer.DEV_OUTBOX.clear()
    c2.raw_login()
    for i in range(twofa.MAX_OTP_ATTEMPTS - 1):
        res = c2.c.post("/login/verify", data={"csrf": c2.pre_csrf("/login/verify"), "code": "999999"})
        assert res.status_code == 401
    last = c2.c.post("/login/verify", data={"csrf": c2.pre_csrf("/login/verify"), "code": "999999"})
    assert last.status_code == 401 and "Too many invalid verification codes" in last.text

    # Resend cooldown & invalidation of old OTP
    c3 = Client(u.email, u.pw)
    mailer.DEV_OUTBOX.clear()
    c3.raw_login()
    first_otp = _latest_otp(u.email)
    cd = c3.c.post("/login/verify/resend", data={"csrf": c3.pre_csrf("/login/verify")})
    assert cd.status_code == 429  # cooldown active
    with engine.begin() as conn:
        conn.execute(text("UPDATE otp_challenges SET last_sent_at=:t WHERE user_id=:u AND purpose='login' AND consumed_at IS NULL"),
                     {"t": now() - timedelta(seconds=120), "u": user_id(u.email)})
    res = c3.c.post("/login/verify/resend", data={"csrf": c3.pre_csrf("/login/verify")})
    assert res.status_code == 303 and res.headers["location"] == "/login/verify?sent=1"
    second_otp = _latest_otp(u.email)
    assert second_otp != first_otp
    assert c3.c.post("/login/verify", data={"csrf": c3.pre_csrf("/login/verify"), "code": first_otp}).status_code == 401
    assert c3.c.post("/login/verify", data={"csrf": c3.pre_csrf("/login/verify"), "code": second_otp}).status_code == 303

    # OTP resend rate limit per IP
    monkeypatch.setitem(config.LIMITS, "otp_resend", (1, 600))
    c4 = Client(u.email, u.pw)
    c4.c = TestClient(app, follow_redirects=False, client=("10.88.1.1", 4000))
    c4.raw_login()
    with engine.begin() as conn:
        conn.execute(text("UPDATE otp_challenges SET last_sent_at=:t WHERE user_id=:u AND purpose='login' AND consumed_at IS NULL"),
                     {"t": now() - timedelta(seconds=120), "u": user_id(u.email)})
    assert c4.c.post("/login/verify/resend", data={"csrf": c4.pre_csrf("/login/verify")}).status_code == 303
    assert c4.c.post("/login/verify/resend", data={"csrf": c4.pre_csrf("/login/verify")}).status_code == 429


def test_2fa_recovery_code_single_use_and_disable():
    u = make_user("tfa3")
    codes = _enable_2fa(u)

    c = Client(u.email, u.pw)
    c.raw_login()
    ok = c.c.post("/login/verify", data={"csrf": c.pre_csrf("/login/verify"), "code": codes[0]})
    assert ok.status_code == 303 and ok.headers["location"] == "/"

    # Reusing same recovery code fails
    c2 = Client(u.email, u.pw)
    c2.raw_login()
    reuse = c2.c.post("/login/verify", data={"csrf": c2.pre_csrf("/login/verify"), "code": codes[0]})
    assert reuse.status_code == 401 and not c2.c.cookies.get("tv_session")

    # Wrong password cannot disable 2FA; right password disables it
    assert u.c.post("/profile/2fa/disable", data={"csrf": u.csrf(), "current_password": "wrong"}).status_code == 400
    assert u.c.post("/profile/2fa/disable", data={"csrf": u.csrf(), "current_password": u.pw}).status_code == 303
    assert Client(u.email, u.pw).raw_login().headers["location"] == "/"


# ================= 2. Login Monitoring =================
def test_login_monitoring_failures_suspicious_success_and_user_isolation(monkeypatch):
    alice = make_user("lm-a")
    bob = make_user("lm-b")

    # Repeated failed attempts trigger lockout + notification + audit entry
    for _ in range(config.MAX_FAILS):
        assert Client(alice.email, "wrong-password-1").raw_login().status_code == 401
    assert Client(alice.email, alice.pw).raw_login().status_code == 401  # temporarily locked

    # Expire lockout -> legitimate login succeeds and flags suspicious post-failure / new IP
    with engine.begin() as conn:
        conn.execute(text("UPDATE users SET locked_until=:t WHERE id=:u"),
                     {"t": now() - timedelta(seconds=1), "u": user_id(alice.email)})
    c_new = Client(alice.email, alice.pw)
    c_new.c = TestClient(app, follow_redirects=False, client=("198.51.100.42", 5000))
    assert c_new.raw_login().status_code == 303

    hist = c_new.c.get("/security/logins")
    assert hist.status_code == 200 and "198.51.100.42" in hist.text and "Suspicious" in hist.text
    # Bob cannot see Alice's login events or IP
    assert "198.51.100.42" not in bob.c.get("/security/logins").text
    assert Client("anon").c.get("/security/logins").status_code == 303


# ================= 3. Malware Scanning (ClamAV) =================
def _start_mock_clamd():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                buf = b""
                while b"\x00" not in buf and not buf.startswith(b"zPING"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if buf.startswith(b"zPING\x00"):
                        conn.sendall(b"PONG\x00")
                        break
                    if buf.startswith(b"zINSTREAM\x00"):
                        rest = buf[len(b"zINSTREAM\x00"):]
                        payload = bytearray()
                        while True:
                            while len(rest) < 4:
                                more = conn.recv(4096)
                                if not more:
                                    break
                                rest += more
                            size = struct.unpack("!I", rest[:4])[0]
                            rest = rest[4:]
                            if size == 0:
                                break
                            while len(rest) < size:
                                rest += conn.recv(4096)
                            payload.extend(rest[:size])
                            rest = rest[size:]
                        if EICAR in payload:
                            conn.sendall(b"stream: Eicar-Signature FOUND\x00")
                        else:
                            conn.sendall(b"stream: OK\x00")
                        break

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, stop, srv


def test_clamav_clean_infected_quarantine_and_fail_closed(alice, bob, mallory, monkeypatch):
    port, stop, srv = _start_mock_clamd()
    try:
        monkeypatch.setenv("CLAMAV_ENABLED", "true")
        monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
        monkeypatch.setenv("CLAMAV_PORT", str(port))

        # 1) Clean file -> CLEAN -> preview & download succeed
        clean_doc = alice.upload(name="clean.pdf", data=PDF)
        assert alice.c.get(f"/documents/{clean_doc}").text.count("CLEAN") >= 1
        assert alice.c.get(f"/documents/{clean_doc}/download").status_code == 200

        # 2) EICAR fixture -> INFECTED & quarantined -> blocked for owner & shared user; 404 for stranger
        bad_doc = alice.upload(name="eicar.pdf", data=b"%PDF-1.4\n" + EICAR)
        alice.share(bad_doc, bob.email, "download")
        assert "INFECTED" in alice.c.get(f"/documents/{bad_doc}").text
        assert alice.c.get(f"/documents/{bad_doc}/download").status_code == 403
        assert alice.c.get(f"/documents/{bad_doc}/preview").status_code == 403
        assert bob.c.get(f"/documents/{bad_doc}/download").status_code == 403
        assert mallory.c.get(f"/documents/{bad_doc}/download").status_code == 404  # G1 preserved!
        assert alice.c.post(f"/documents/{bad_doc}/rescan", data={"csrf": alice.csrf()}).status_code == 409

        # 3) PENDING state blocks both preview and download
        with engine.begin() as conn:
            conn.execute(text("UPDATE documents SET scan_status='PENDING' WHERE id=:d"), {"d": clean_doc})
        assert alice.c.get(f"/documents/{clean_doc}/download").status_code == 409
        assert alice.c.get(f"/documents/{clean_doc}/preview").status_code == 409

        # 4) Existing UNSCANNED doc is blocked once CLAMAV_ENABLED=true until rescanned to CLEAN
        with engine.begin() as conn:
            conn.execute(text("UPDATE documents SET scan_status='UNSCANNED' WHERE id=:d"), {"d": clean_doc})
        assert alice.c.get(f"/documents/{clean_doc}/download").status_code == 409
        assert alice.c.post(f"/documents/{clean_doc}/rescan", data={"csrf": alice.csrf()}).status_code == 303
        assert alice.c.get(f"/documents/{clean_doc}/download").status_code == 200
    finally:
        stop.set()
        srv.close()

    # 4) Scanner unavailable -> FAILED -> blocked fail-closed (never assumed CLEAN), safe error message
    monkeypatch.setenv("CLAMAV_ENABLED", "true")
    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", "1")  # unreachable port
    monkeypatch.setenv("CLAMAV_TIMEOUT", "0.5")
    failed_doc = alice.upload(name="during-outage.pdf", data=PDF)
    page = alice.c.get(f"/documents/{failed_doc}").text
    assert "Scanner unavailable" in page and "127.0.0.1:1" not in page
    dl = alice.c.get(f"/documents/{failed_doc}/download")
    assert dl.status_code == 503
    assert alice.c.get(f"/documents/{failed_doc}/preview").status_code == 503

    # 5) Pre-flight ping(force=True) works while CLAMAV_ENABLED=false; rescan transitions FAILED -> CLEAN
    port2, stop2, srv2 = _start_mock_clamd()
    try:
        from app import scanner
        monkeypatch.setenv("CLAMAV_PORT", str(port2))
        monkeypatch.setenv("CLAMAV_ENABLED", "false")
        assert scanner.ping() == (False, "disabled")
        assert scanner.ping(force=True) == (True, "PONG")
        monkeypatch.setenv("CLAMAV_ENABLED", "true")
        assert scanner.ping() == (True, "PONG")
        assert alice.c.post(f"/documents/{failed_doc}/rescan", data={"csrf": alice.csrf()}).status_code == 303
        assert alice.c.get(f"/documents/{failed_doc}/download").status_code == 200
    finally:
        stop2.set()
        srv2.close()
    assert scanner.ping() == (False, "unreachable")


# ================= 4. Security Notifications & WebSocket =================
def test_notifications_events_read_state_user_isolation_and_websocket(alice, bob):
    doc = alice.upload(name="secret-plan.pdf")
    alice.share(doc, bob.email, "download")
    assert bob.c.get(f"/documents/{doc}/download").status_code == 200
    alice.revoke(doc, user_id(bob.email))

    # Bob received document_shared and access_revoked without leaking file content
    bob_poll = bob.c.get("/notifications/poll").json()
    bob_types = {n["event_type"] for n in bob_poll["notifications"]}
    assert {"document_shared", "access_revoked"} <= bob_types
    assert all("secret contents" not in n["message"] for n in bob_poll["notifications"])

    # Alice received document_accessed notification
    alice_poll = alice.c.get("/notifications/poll").json()
    assert any(n["event_type"] == "document_accessed" for n in alice_poll["notifications"])

    # Cross-user isolation: Alice cannot mark Bob's notification read
    bob_notif_id = bob_poll["notifications"][0]["id"]
    assert alice.c.post(f"/notifications/{bob_notif_id}/read", data={"csrf": alice.csrf()}).status_code == 404

    # Bob marks one read, then marks all read
    before = bob_poll["unread_count"]
    assert bob.c.post(f"/notifications/{bob_notif_id}/read", data={"csrf": bob.csrf()}).status_code == 303
    assert bob.c.get("/notifications/poll").json()["unread_count"] == before - 1
    assert bob.c.post("/notifications/read-all", data={"csrf": bob.csrf()}).status_code == 303
    assert bob.c.get("/notifications/poll").json()["unread_count"] == 0

    # WebSocket authentication & isolation
    anon = TestClient(app)
    with pytest.raises(WebSocketDisconnect):
        with anon.websocket_connect("/ws/notifications"):
            pass

    with bob.c.websocket_connect("/ws/notifications") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "snapshot" and msg["unread_count"] == 0


# ================= 5. Additive Migration v4 -> v5 & Production SMTP Guard =================
def test_production_2fa_requires_smtp_and_disables_dev_outbox(alice, monkeypatch):
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("SMTP_HOST", raising=False)
    mailer.DEV_OUTBOX.clear()
    with pytest.raises(mailer.MailDeliveryError):
        mailer.send_otp(alice.email, "123456", purpose="login")
    assert len(mailer.DEV_OUTBOX) == 0
    r = alice.c.post("/profile/2fa/start", data={"csrf": alice.csrf(), "current_password": alice.pw})
    assert r.status_code == 503 and "Email delivery is not configured" in r.text
    assert len(mailer.DEV_OUTBOX) == 0


def test_smtp_otp_delivery_gmail_starttls_setup_login_and_resend(monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            self.host = host
            self.port = port
            self.timeout = timeout
            self.calls = []

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            self.calls.append("ehlo")

        def starttls(self, context=None):
            assert context is not None
            self.calls.append("starttls")

        def login(self, user, password):
            self.calls.append(("login", user, password))

        def send_message(self, msg):
            sent.append((self.host, self.port, list(self.calls), msg))

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "sender@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "test-app-password-secret")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "sender@gmail.com")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    mailer.DEV_OUTBOX.clear()

    u = make_user("smtp-ok")
    r = u.c.post("/profile/2fa/start", data={"csrf": u.csrf(), "current_password": u.pw})
    assert r.status_code == 200
    assert len(mailer.DEV_OUTBOX) == 0
    assert len(sent) == 1
    host, port, calls, msg = sent[-1]
    assert (host, port) == ("smtp.gmail.com", 587)
    assert calls == ["ehlo", "starttls", "ehlo", ("login", "sender@gmail.com", "test-app-password-secret")]
    assert msg["From"] == "sender@gmail.com"
    assert msg["To"] == u.email
    setup_otp = re.search(r"\b(\d{6})\b", msg.get_content()).group(1)

    r2 = u.c.post("/profile/2fa/confirm", data={"csrf": u.csrf(), "otp": setup_otp})
    assert r2.status_code == 200 and "Two-factor authentication is now active" in r2.text

    c = Client(u.email, u.pw)
    lr = c.raw_login()
    assert lr.status_code == 303 and lr.headers["location"] == "/login/verify"
    assert len(sent) == 2
    login_otp = re.search(r"\b(\d{6})\b", sent[-1][3].get_content()).group(1)

    with engine.begin() as conn:
        conn.execute(text("UPDATE otp_challenges SET last_sent_at=:t WHERE user_id=:u AND purpose='login' AND consumed_at IS NULL"),
                     {"t": now() - timedelta(seconds=120), "u": user_id(u.email)})
    res = c.c.post("/login/verify/resend", data={"csrf": c.pre_csrf("/login/verify")})
    assert res.status_code == 303 and res.headers["location"] == "/login/verify?sent=1"
    assert len(sent) == 3
    resend_otp = re.search(r"\b(\d{6})\b", sent[-1][3].get_content()).group(1)
    assert resend_otp != login_otp

    ok = c.c.post("/login/verify", data={"csrf": c.pre_csrf("/login/verify"), "code": resend_otp})
    assert ok.status_code == 303 and ok.headers["location"] == "/"


def test_smtp_legacy_env_aliases_and_safe_failure_handling(monkeypatch):
    captured = []

    class AliasSMTP:
        def __init__(self, host, port, timeout=10):
            captured.append((host, port))

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            captured.append((user, password))

        def send_message(self, msg):
            captured.append(msg["From"])

    monkeypatch.setattr(smtplib, "SMTP", AliasSMTP)
    monkeypatch.delenv("SMTP_USERNAME", raising=False)
    monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)
    monkeypatch.setenv("SMTP_HOST", "smtp.legacy.test")
    monkeypatch.setenv("SMTP_PORT", "2525")
    monkeypatch.setenv("SMTP_USER", "legacy-user")
    monkeypatch.setenv("SMTP_PASSWORD", "super-secret-smtp-pass")
    monkeypatch.setenv("SMTP_FROM", "legacy@example.com")
    monkeypatch.setenv("SMTP_USE_TLS", "true")

    mailer.send_otp("user@example.com", "654321", purpose="login")
    assert captured == [("smtp.legacy.test", 2525), ("legacy-user", "super-secret-smtp-pass"), "legacy@example.com"]

    u = make_user("smtp-fail")

    class AuthFailSMTP(AliasSMTP):
        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Authentication failed for super-secret-smtp-pass")

    monkeypatch.setattr(smtplib, "SMTP", AuthFailSMTP)
    r_auth = u.c.post("/profile/2fa/start", data={"csrf": u.csrf(), "current_password": u.pw})
    assert r_auth.status_code == 503
    assert "Unable to authenticate with the verification email server." in r_auth.text
    assert "super-secret-smtp-pass" not in r_auth.text and "535" not in r_auth.text

    def conn_timeout(*args, **kwargs):
        raise TimeoutError("timed out connecting to smtp")

    monkeypatch.setattr(smtplib, "SMTP", conn_timeout)
    r_conn = u.c.post("/profile/2fa/start", data={"csrf": u.csrf(), "current_password": u.pw})
    assert r_conn.status_code == 503
    assert "Unable to deliver verification email." in r_conn.text
    assert "super-secret-smtp-pass" not in r_conn.text

    # Incomplete credentials or invalid port fail closed cleanly
    monkeypatch.delenv("SMTP_USER", raising=False)
    with pytest.raises(mailer.MailDeliveryError, match="incomplete"):
        mailer.send_otp("user@example.com", "654321")
    monkeypatch.setenv("SMTP_PORT", "not-a-port")
    with pytest.raises(mailer.MailDeliveryError, match="invalid"):
        mailer.send_otp("user@example.com", "654321")


def test_smtp_port_465_ssl_whitespace_env_and_safe_error_logging(monkeypatch, caplog):
    ssl_calls = []

    class FakeSMTPSSL:
        def __init__(self, host, port, timeout=10, context=None):
            ssl_calls.append(("init", host, port, timeout, context is not None))

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            ssl_calls.append(("ehlo",))

        def starttls(self, context=None):
            raise AssertionError("starttls must not be called on port 465 SMTP_SSL")

        def login(self, user, password):
            ssl_calls.append(("login", user, password))

        def send_message(self, msg):
            ssl_calls.append(("send", msg["From"], msg["To"]))

    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTPSSL)
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "465")
    monkeypatch.setenv("SMTP_USERNAME", "ssl-user@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "super-secret-ssl-pass")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "ssl-user@gmail.com")
    monkeypatch.setenv("SMTP_USE_TLS", "true")

    mailer.send_otp("target@example.com", "135790", purpose="enable_2fa")
    assert ssl_calls == [
        ("init", "smtp.gmail.com", 465, 10, True),
        ("ehlo",),
        ("login", "ssl-user@gmail.com", "super-secret-ssl-pass"),
        ("send", "ssl-user@gmail.com", "target@example.com"),
    ]

    # Whitespace-only SMTP_PORT / SMTP_USERNAME / SMTP_FROM_EMAIL fall back cleanly
    monkeypatch.setenv("SMTP_PORT", "   ")
    monkeypatch.setenv("SMTP_USERNAME", "  ")
    monkeypatch.setenv("SMTP_USER", "fallback@gmail.com")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "   ")
    monkeypatch.delenv("SMTP_FROM", raising=False)
    cfg = config.smtp_settings()
    assert cfg["port"] == 587
    assert cfg["user"] == "fallback@gmail.com"
    assert cfg["sender"] == "fallback@gmail.com"

    # Safe logging across stages: logs stage/host/port/code without leaking secrets, OTPs, or emails
    class SendRefusedSMTP:
        def __init__(self, host, port, timeout=10):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            pass

        def send_message(self, msg):
            raise smtplib.SMTPSenderRefused(550, b"5.7.1 Rejected for fallback@gmail.com", msg["From"])

    monkeypatch.setattr(smtplib, "SMTP", SendRefusedSMTP)
    with caplog.at_level("WARNING", logger="trustvault.mailer"):
        with pytest.raises(mailer.MailDeliveryError, match="Unable to deliver verification email"):
            mailer.send_otp("private-user@example.com", "864209", purpose="enable_2fa")

    assert "stage=send" in caplog.text
    assert "host=smtp.gmail.com" in caplog.text
    assert "port=587" in caplog.text
    assert "exc=SMTPSenderRefused" in caplog.text
    assert "smtp_code=550" in caplog.text
    assert "super-secret-ssl-pass" not in caplog.text
    assert "864209" not in caplog.text
    assert "private-user@example.com" not in caplog.text
    assert "fallback@gmail.com" not in caplog.text


def test_local_dotenv_loader_and_precedence(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment line\n"
        "EMAIL_PROVIDER=brevo\n"
        "BREVO_API_KEY=\n"
        "BREVO_FROM_EMAIL='sender@example.com'\n"
        'export BREVO_FROM_NAME="TrustVault Dev"\n'
        "EXISTING_VAR=from-dotenv\n",
        encoding="utf-8",
    )
    for k in ("EMAIL_PROVIDER", "BREVO_API_KEY", "BREVO_FROM_EMAIL", "BREVO_FROM_NAME"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("EXISTING_VAR", "from-shell")

    assert config.load_local_env(env_file) is True
    assert config.email_provider() == "brevo"
    assert config.brevo_configured() is False  # empty placeholder does not count as active key
    assert config.brevo_settings() == {
        "api_key": "",
        "sender_email": "sender@example.com",
        "sender_name": "TrustVault Dev",
    }
    import os
    assert os.environ["EXISTING_VAR"] == "from-shell"


def test_brevo_email_delivery_and_safe_failure_handling(monkeypatch, caplog):
    import io
    import json
    import urllib.error
    import urllib.request

    sent = []

    class FakeResp:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self):
            return b'{"messageId":"<m1@brevo>"}'

    def fake_urlopen(req, timeout=10, context=None):
        sent.append((req.full_url, dict(req.header_items()), json.loads(req.data.decode("utf-8")), timeout, context is not None))
        return FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("EMAIL_PROVIDER", "brevo")
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-secret-key")
    monkeypatch.setenv("BREVO_FROM_EMAIL", "verified@example.com")
    monkeypatch.setenv("BREVO_FROM_NAME", "TrustVault")
    mailer.DEV_OUTBOX.clear()

    u = make_user("brevo-ok")
    r = u.c.post("/profile/2fa/start", data={"csrf": u.csrf(), "current_password": u.pw})
    assert r.status_code == 200
    assert len(mailer.DEV_OUTBOX) == 0
    assert len(sent) == 1
    url, headers, body, timeout, has_ctx = sent[0]
    assert url == mailer.BREVO_API_URL and timeout == 10 and has_ctx is True
    assert headers["Api-key"] == "xkeysib-test-secret-key"
    assert body["sender"] == {"name": "TrustVault", "email": "verified@example.com"}
    assert body["to"] == [{"email": u.email}]
    otp = re.search(r"\b(\d{6})\b", body["textContent"]).group(1)

    r2 = u.c.post("/profile/2fa/confirm", data={"csrf": u.csrf(), "otp": otp})
    assert r2.status_code == 200 and "Two-factor authentication is now active" in r2.text

    # Production with empty BREVO_API_KEY refuses sending without touching DEV_OUTBOX
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("BREVO_API_KEY", "")
    assert config.email_configured() is False
    with pytest.raises(mailer.MailDeliveryError, match="not configured"):
        mailer.send_otp(u.email, "111222", purpose="login")

    # Missing BREVO_FROM_EMAIL (and no SMTP_FROM fallback) fails cleanly
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-test-secret-key")
    monkeypatch.delenv("BREVO_FROM_EMAIL", raising=False)
    monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)
    monkeypatch.delenv("SMTP_FROM", raising=False)
    with pytest.raises(mailer.MailDeliveryError, match="sender configuration is incomplete"):
        mailer.send_otp(u.email, "111222", purpose="login")

    # HTTP 401 and network failure log safely without exposing API key, OTP, or email
    monkeypatch.setenv("BREVO_FROM_EMAIL", "verified@example.com")

    def auth_err(req, timeout=10, context=None):
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, io.BytesIO(b"invalid api key"))

    monkeypatch.setattr(urllib.request, "urlopen", auth_err)
    with caplog.at_level("WARNING", logger="trustvault.mailer"):
        with pytest.raises(mailer.MailDeliveryError, match="authenticate"):
            mailer.send_otp("secret-recipient@example.com", "998877", purpose="enable_2fa")
    assert "status=401" in caplog.text
    assert "xkeysib-test-secret-key" not in caplog.text
    assert "998877" not in caplog.text
    assert "secret-recipient@example.com" not in caplog.text

    def net_err(req, timeout=10, context=None):
        raise urllib.error.URLError("dns lookup failed")

    monkeypatch.setattr(urllib.request, "urlopen", net_err)
    with pytest.raises(mailer.MailDeliveryError, match="Unable to deliver verification email"):
        mailer.send_otp("secret-recipient@example.com", "998877", purpose="login")


def test_brevo_sanitized_logging_user_agent_and_no_smtp_fallback(monkeypatch, caplog):
    import http.client
    import io
    import json
    import urllib.error
    import urllib.request

    # Even if SMTP_HOST is configured, EMAIL_PROVIDER=brevo must never touch SMTP
    def fail_smtp(*args, **kwargs):
        raise AssertionError("SMTP must not be called when EMAIL_PROVIDER=brevo")

    monkeypatch.setattr(smtplib, "SMTP", fail_smtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", fail_smtp)
    monkeypatch.setenv("SMTP_HOST", "smtp.blocked.invalid")
    monkeypatch.setenv("EMAIL_PROVIDER", '"brevo"')
    monkeypatch.setenv("BREVO_API_KEY", '"xkeysib-secret-quoted-key"')
    monkeypatch.setenv("BREVO_FROM_EMAIL", "TrustVault Sender <verified-sender@example.com>")
    monkeypatch.setenv("BREVO_FROM_NAME", "TrustVault")

    seen_headers = {}

    class OkResp:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def ok_urlopen(req, timeout=10, context=None):
        seen_headers.update({k.lower(): v for k, v in req.header_items()})
        body = json.loads(req.data.decode("utf-8"))
        assert body["sender"] == {"name": "TrustVault", "email": "verified-sender@example.com"}
        return OkResp()

    monkeypatch.setattr(urllib.request, "urlopen", ok_urlopen)
    with caplog.at_level("INFO", logger="trustvault.mailer"):
        mailer.send_otp("alice@example.com", "445566", purpose="enable_2fa")

    assert seen_headers.get("user-agent") == "TrustVault-Mailer/1.0"
    assert seen_headers.get("api-key") == "xkeysib-secret-quoted-key"
    assert "Email delivery selected provider=brevo configured=True" in caplog.text
    assert "Brevo API request attempted" in caplog.text
    assert "Brevo API response status=201" in caplog.text

    # HTTP 400 error body is sanitized (no email/key/OTP leaked in logs)
    caplog.clear()

    def bad_request(req, timeout=10, context=None):
        raw = b'{"code":"invalid_parameter","message":"sender verified-sender@example.com not valid for xkeysib-secret-quoted-key OTP 445566"}'
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(raw))

    monkeypatch.setattr(urllib.request, "urlopen", bad_request)
    with caplog.at_level("INFO", logger="trustvault.mailer"):
        with pytest.raises(mailer.MailDeliveryError, match="Unable to deliver verification email"):
            mailer.send_otp("alice@example.com", "445566", purpose="enable_2fa")

    assert "status=400" in caplog.text
    assert "code=invalid_parameter" in caplog.text
    assert "[redacted-email]" in caplog.text
    assert "verified-sender@example.com" not in caplog.text
    assert "alice@example.com" not in caplog.text
    assert "xkeysib-secret-quoted-key" not in caplog.text
    assert "445566" not in caplog.text

    # http.client.HTTPException (e.g. RemoteDisconnected) is safely mapped to MailDeliveryError
    def disconnected(req, timeout=10, context=None):
        raise http.client.RemoteDisconnected("Remote end closed connection")

    monkeypatch.setattr(urllib.request, "urlopen", disconnected)
    with pytest.raises(mailer.MailDeliveryError, match="Unable to deliver verification email"):
        mailer.send_otp("alice@example.com", "445566", purpose="login")


def test_profile_email_config_status_detection_brevo_and_smtp(alice, monkeypatch):
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("SMTP_HOST", raising=False)

    # 1. Brevo fully configured without SMTP_HOST -> detected as configured; no warning banner or secret leak
    monkeypatch.setenv("EMAIL_PROVIDER", "brevo")
    monkeypatch.setenv("BREVO_API_KEY", "xkeysib-profile-secret-token")
    monkeypatch.setenv("BREVO_FROM_EMAIL", "verified@example.com")
    assert config.email_configured() is True
    r_ok = alice.c.get("/profile")
    assert r_ok.status_code == 200
    assert "is not configured on this server" not in r_ok.text
    assert "Configure <code>SMTP_HOST</code>" not in r_ok.text
    assert "xkeysib-profile-secret-token" not in r_ok.text

    # 2. Brevo missing BREVO_FROM_EMAIL -> detected as unconfigured with Brevo guidance (not SMTP_HOST)
    monkeypatch.delenv("BREVO_FROM_EMAIL", raising=False)
    monkeypatch.delenv("SMTP_FROM_EMAIL", raising=False)
    monkeypatch.delenv("SMTP_FROM", raising=False)
    assert config.email_configured() is False
    r_no_sender = alice.c.get("/profile")
    assert r_no_sender.status_code == 200
    assert "Brevo email delivery is not configured on this server" in r_no_sender.text
    assert "SMTP_HOST" not in r_no_sender.text

    # 3. Brevo missing BREVO_API_KEY -> detected as unconfigured with Brevo guidance
    monkeypatch.setenv("BREVO_API_KEY", "")
    monkeypatch.setenv("BREVO_FROM_EMAIL", "verified@example.com")
    assert config.email_configured() is False
    r_no_key = alice.c.get("/profile")
    assert r_no_key.status_code == 200
    assert "Brevo email delivery is not configured on this server" in r_no_key.text

    # 4. SMTP provider missing vs configured
    monkeypatch.setenv("EMAIL_PROVIDER", "smtp")
    assert config.email_configured() is False
    r_smtp_missing = alice.c.get("/profile")
    assert r_smtp_missing.status_code == 200
    assert "SMTP email delivery is not configured on this server" in r_smtp_missing.text
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    assert config.email_configured() is True
    r_smtp_ok = alice.c.get("/profile")
    assert r_smtp_ok.status_code == 200
    assert "is not configured on this server" not in r_smtp_ok.text


def test_migration_v5_preserves_existing_data_and_audit_chain(tmp_path):
    import sqlalchemy as sa
    from migrations import runner
    from sqlalchemy.orm import Session
    e = sa.create_engine(f"sqlite:///{tmp_path / 'v4.db'}")
    runner.run(e, upto=4)
    with e.begin() as conn:
        conn.execute(text("INSERT INTO users VALUES ('u1','o@x.io','h','user',0,NULL,'2026-01-01')"))
        conn.execute(text("INSERT INTO users VALUES ('u2','r@x.io','h','user',0,NULL,'2026-01-01')"))
        conn.execute(text(
            "INSERT INTO documents (id,owner_id,filename,mime,size,content,created_at,sha256,integrity_status) "
            "VALUES ('d1','u1','a.pdf','application/pdf',5,:b,'2026-01-01','abc','ok')"
        ), {"b": b"hello"})
        conn.execute(text(
            "INSERT INTO grants (id,document_id,user_id,level,created_at) VALUES ('g1','d1','u2','view','2026-01-01')"
        ))
    with Session(e) as db:
        audit.record(db, "u1", "upload", "d1", detail="a.pdf (5 bytes)")
        db.commit()
    runner.run(e, upto=5)
    runner.run(e, upto=5)  # idempotent
    with e.connect() as conn:
        assert conn.execute(text("SELECT two_factor_enabled FROM users WHERE id='u1'")).scalar() == 0
        assert conn.execute(text("SELECT scan_status, quarantined FROM documents WHERE id='d1'")).one() == ("UNSCANNED", 0)
        assert conn.execute(text("SELECT level FROM grants WHERE id='g1'")).scalar() == "view"
        assert conn.execute(text("SELECT MAX(version) FROM schema_migrations")).scalar() == 5
    with Session(e) as db:
        v = audit.verify(db)
        assert v["ok"] is True and v["checked"] == 1
