"""Database engine, session factory, and the FastAPI DB dependency.

Production uses PostgreSQL (Neon). Tests default to in-memory SQLite. The same
ORM models run on both because they avoid DB-specific column types — see
``app/models.py``.

The service is *document-content stateless*: it keeps keys, document metadata,
and an audit log in Postgres, but never persists uploaded document bytes.
"""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings


class Base(DeclarativeBase):
    """Declarative base all ORM models inherit from."""


def normalize_database_url(url: str) -> str:
    """Pin the SQLAlchemy driver to psycopg v3 for Postgres URLs.

    Providers hand out ``postgresql://`` (or legacy ``postgres://``) URLs; we
    rewrite them to ``postgresql+psycopg://`` so SQLAlchemy uses psycopg 3.
    Non-Postgres URLs (e.g. SQLite) pass through untouched.
    """
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    return url


def create_db_engine(url: str) -> Engine:
    """Build an Engine, applying the right options for SQLite vs Postgres."""
    url = normalize_database_url(url)
    connect_args: dict = {}
    engine_kwargs: dict = {}

    if url.startswith("sqlite"):
        # Allow use across threads (TestClient / uvicorn workers).
        connect_args["check_same_thread"] = False
        # A single shared connection so an in-memory DB persists across sessions.
        if ":memory:" in url or "mode=memory" in url:
            engine_kwargs["poolclass"] = StaticPool
    else:
        # Verify connections before use — resilient to Neon idle disconnects.
        engine_kwargs["pool_pre_ping"] = True

    return create_engine(url, connect_args=connect_args, future=True, **engine_kwargs)


_settings = get_settings()
engine: Engine = create_db_engine(_settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, class_=Session)


def get_db() -> Iterator[Session]:
    """FastAPI dependency that yields a session and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables if they don't exist (dev/test convenience).

    Imports the models module so every table is registered on ``Base.metadata``
    before ``create_all`` runs. Production manages the schema with Alembic
    (``alembic upgrade head``) instead — see ``migrations/``.
    """
    from app import models  # noqa: F401  (import for side effect: table registration)

    Base.metadata.create_all(bind=engine)
