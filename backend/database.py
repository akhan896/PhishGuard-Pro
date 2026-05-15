"""
database.py — SQLAlchemy setup for PhishGuard Pro
Supports PostgreSQL (production) with SQLite fallback (local dev).
"""

import os
import logging
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.pool import StaticPool

logger = logging.getLogger(__name__)

Base = declarative_base()

# ── Engine factory ─────────────────────────────────────────────────────────────

def _build_engine():
    db_url = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{Path(__file__).parent / 'phishguard.db'}",
    )

    if db_url.startswith("sqlite"):
        engine = create_engine(
            db_url,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
            echo=False,
        )
        # Enable WAL mode for concurrent reads
        @event.listens_for(engine, "connect")
        def _enable_wal(dbapi_conn, connection_record):
            dbapi_conn.execute("PRAGMA journal_mode=WAL")
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

        logger.info(f"Using SQLite database: {db_url}")
    else:
        # PostgreSQL
        if db_url.startswith("postgres://"):
            db_url = db_url.replace("postgres://", "postgresql://", 1)
        engine = create_engine(db_url, pool_size=10, max_overflow=20, echo=False)
        logger.info("Using PostgreSQL database")

    return engine


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)


def get_db() -> Session:
    """Dependency: yield a DB session and close on exit."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables (safe to call multiple times)."""
    from models import Scan, APIKey, DailyStat  # noqa: F401 — register models
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables initialised")
