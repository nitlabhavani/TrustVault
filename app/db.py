import os
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from . import config  # noqa: F401  (loads local .env before reading DATABASE_URL)

def normalize_db_url(raw: str) -> str:
    """Normalise Postgres URL schemes (postgres://, postgresql://) to postgresql+psycopg2://."""
    cleaned = raw.strip()
    if cleaned.startswith("postgres://"):
        return cleaned.replace("postgres://", "postgresql+psycopg2://", 1)
    if cleaned.startswith("postgresql://"):
        return cleaned.replace("postgresql://", "postgresql+psycopg2://", 1)
    return cleaned


url = normalize_db_url(os.environ.get("DATABASE_URL") or "sqlite:///./trustvault.db")

engine = create_engine(
    url,
    pool_pre_ping=True,
    connect_args={"check_same_thread": False, "timeout": 30} if url.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(engine, expire_on_commit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()  # uncommitted work is rolled back


if url.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _sqlite_foreign_keys(dbapi_conn, _record):
        # SQLite ignores FOREIGN KEY by default; turn it on so local runs enforce what Postgres enforces
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()
