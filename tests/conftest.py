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
# Force the DB to the test target, overriding any real DATABASE_URL in the env.
os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL", "sqlite+pysqlite:///:memory:"
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402,F401  (import registers tables on Base.metadata)
from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def _schema():
    """Give every test a clean schema."""
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def client():
    """A TestClient bound to the app (runs startup/shutdown lifespan)."""
    with TestClient(app) as test_client:
        yield test_client
