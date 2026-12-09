import os, re, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
DB = ROOT / "test_trustvault.db"
DB.unlink(missing_ok=True)
# Run the same suite on SQLite (default) or a real Postgres: TEST_DATABASE_URL=postgresql://...
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{DB}"
if os.environ["DATABASE_URL"].startswith("postgres"):
    import sqlalchemy as _sa
    _e = _sa.create_engine(os.environ["DATABASE_URL"].replace("postgresql://", "postgresql+psycopg2://", 1))
    with _e.begin() as _c:  # start every run from an empty schema
        _c.execute(_sa.text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    _e.dispose()
os.environ["AUDIT_HMAC_KEY"] = "test-only-hmac-key-0123456789abcdef0123456789"
os.environ["ENV"] = "test"   # dev-mode cookies (plain http in TestClient); production behaviour is tested explicitly
for _k in ("LOGIN_IP_LIMIT", "SIGNUP_IP_LIMIT", "SHARE_LIMIT", "OTP_VERIFY_LIMIT", "OTP_RESEND_LIMIT"):
    os.environ[_k] = "100000"  # tests log in constantly from one fake IP; rate-limit tests tighten these themselves
os.environ["ADMIN_EMAIL"] = "admin@test.local"
os.environ["ADMIN_PASSWORD"] = "admin-password-123"

import pytest
from contextlib import contextmanager
from fastapi.testclient import TestClient
from sqlalchemy import text
from app.db import engine
from app.main import app, init_db

init_db()
PW = "correct-horse-battery"
PDF = b"%PDF-1.4\n%secret contents\n"


class Client:
    def __init__(self, email, pw=PW):
        self.email = email
        self.c = TestClient(app, follow_redirects=False)
        self.pw = pw

    def pre_csrf(self, page="/login"):
        return re.search(r'name="csrf" value="([^"]+)"', self.c.get(page).text).group(1)

    def raw_login(self, pw=None):
        return self.c.post("/login", data={"email": self.email, "password": pw or self.pw, "csrf": self.pre_csrf()})

    def raw_signup(self, **extra):
        return self.c.post("/signup", data={"email": self.email, "password": self.pw,
                                            "csrf": self.pre_csrf("/signup"), **extra})

    def login(self):
        r = self.raw_login()
        assert r.status_code == 303, r.text
        return self

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.c.get("/documents").text).group(1)

    def upload(self, name="plan.pdf", data=PDF):
        r = self.c.post("/documents", data={"csrf": self.csrf()}, files={"file": (name, data, "application/pdf")})
        assert r.status_code == 303, r.text
        return r.headers["location"].rsplit("/", 1)[1]

    def share(self, doc, email, level):
        return self.c.post(f"/documents/{doc}/share", data={"csrf": self.csrf(), "email": email, "level": level})

    def revoke(self, doc, user_id):
        return self.c.post(f"/documents/{doc}/revoke", data={"csrf": self.csrf(), "user_id": user_id})


def make_user(prefix="u"):
    email = f"{prefix}-{uuid.uuid4().hex[:8]}@test.local"
    c = Client(email)
    r = c.raw_signup()
    assert r.status_code == 303
    return c.login()


def user_id(email):
    from sqlalchemy import text
    from app.db import engine
    with engine.connect() as c:
        return c.execute(text("SELECT id FROM users WHERE email=:e"), {"e": email}).scalar()


@pytest.fixture
def alice(): return make_user("alice")
@pytest.fixture
def bob(): return make_user("bob")
@pytest.fixture
def mallory(): return make_user("mallory")
@pytest.fixture
def admin(): return Client("admin@test.local", "admin-password-123").login()


def _triggers(on: bool):
    """Switch the append-only triggers off/on: what an attacker with raw DB rights could do."""
    from migrations.runner import _versions
    v = _versions("sqlite")
    sqlite_create = list(v[1][1]) + [x for x in v[3][1] if isinstance(x, str) and x.startswith("CREATE TRIGGER")]
    with engine.begin() as c:
        # SQLite checks DDL names against a per-connection schema cache that only refreshes on a read, so a
        # pooled connection can wrongly think a trigger dropped elsewhere still exists. Read first to refresh.
        if engine.dialect.name == "sqlite":
            c.execute(text("SELECT 1 FROM sqlite_master LIMIT 1"))
        if engine.dialect.name == "postgresql":
            for t in ("audit_log", "audit_checkpoints"):
                c.execute(text(f"ALTER TABLE {t} {'ENABLE' if on else 'DISABLE'} TRIGGER USER"))
        elif on:
            for stmt in sqlite_create:
                c.execute(text(stmt))
        else:
            for name in ("audit_no_update", "audit_no_delete", "cp_no_update", "cp_no_delete"):
                c.execute(text(f"DROP TRIGGER {name}"))


@contextmanager
def tampering():
    """Give the test raw-DB powers over the audit tables, then restore every row, the head and the triggers."""
    with engine.begin() as c:
        log = [dict(r) for r in c.execute(text("SELECT * FROM audit_log ORDER BY seq")).mappings()]
        head = dict(c.execute(text("SELECT seq, hash FROM audit_head WHERE id=1")).mappings().one())
        cps = [dict(r) for r in c.execute(text("SELECT * FROM audit_checkpoints ORDER BY id")).mappings()]
    _triggers(False)
    try:
        yield
    finally:
        with engine.begin() as c:
            c.execute(text("DELETE FROM audit_log"))
            for r in log:
                c.execute(text("""INSERT INTO audit_log (seq, ts, actor_id, action, document_id, target_user_id,
                                  detail, prev_hash, hash) VALUES (:seq,:ts,:actor_id,:action,:document_id,
                                  :target_user_id,:detail,:prev_hash,:hash)"""), r)
            c.execute(text("UPDATE audit_head SET seq=:seq, hash=:hash WHERE id=1"), head)
            c.execute(text("DELETE FROM audit_checkpoints"))
            for r in cps:
                c.execute(text("""INSERT INTO audit_checkpoints (id, seq, hash, hmac, created_at, created_by)
                                  VALUES (:id,:seq,:hash,:hmac,:created_at,:created_by)"""), r)
        _triggers(True)
