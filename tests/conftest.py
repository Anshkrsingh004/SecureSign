"""Shared pytest fixtures.

Environment variables are set *before* importing any ``app`` module, because
``app.config`` reads them at import time. Tests use in-memory SQLite by default;
set ``TEST_DATABASE_URL`` to run them against a real Postgres instead. Either
way, we never touch a production ``DATABASE_URL``.
"""

from __future__ import annotations

import os

from cryptography.fernet import Fernet

# A throwaway master key for the test process (unless one is already provided).
os.environ.setdefault("MASTER_KEY", Fernet.generate_key().decode())
# A throwaway JWT secret for the test process (unless one is already provided).
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-at-least-16-characters-long")
# Rate limiting off by default so tests can hit endpoints freely; the dedicated
# rate-limit test re-enables it via monkeypatch.
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
# Force the DB to the test target, overriding any real DATABASE_URL in the env.
os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL", "sqlite+pysqlite:///:memory:"
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402,F401  (import registers tables on Base.metadata)
from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.ratelimit import limiter  # noqa: E402


@pytest.fixture(autouse=True)
def _schema():
    """Give every test a clean schema and a fresh rate-limiter window."""
    Base.metadata.create_all(bind=engine)
    limiter.clear()
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def client():
    """A TestClient bound to the app (runs startup/shutdown lifespan)."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db_session():
    """A raw DB session for tests that need to set up rows directly."""
    from app.database import SessionLocal

    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def register_user(client):
    """Factory: register an account and return a bearer access token for it.

    Lets a single test act as more than one user (e.g. ownership checks)."""

    def _make(email: str = "user@example.com", password: str = "password123") -> str:
        client.post("/auth/register", json={"email": email, "password": password})
        resp = client.post("/auth/token", data={"username": email, "password": password})
        return resp.json()["access_token"]

    return _make


@pytest.fixture
def auth_client(register_user):
    """A *separate* TestClient pre-authenticated as a default user.

    It's a distinct instance from the ``client`` fixture (they share the app and
    DB), so a test can request both and have one authenticated and one not."""
    token = register_user()
    authed = TestClient(app)
    authed.headers["Authorization"] = f"Bearer {token}"
    with authed:
        yield authed
