"""Tests for Phase 3 hardening: readiness, rate limiting, logging, timing header."""

from __future__ import annotations

import logging

from app.logging_config import JsonFormatter


# --------------------------------------------------------------------------- #
# Health vs readiness
# --------------------------------------------------------------------------- #
def test_health_is_liveness_only(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_ready_checks_database(client):
    resp = client.get("/ready")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ready"


def test_ready_reports_503_when_db_down(client, monkeypatch):
    """If the DB round-trip fails, readiness returns 503 so traffic is held."""
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session

    def boom(self, *args, **kwargs):
        raise OperationalError("SELECT 1", {}, Exception("db down"))

    monkeypatch.setattr(Session, "execute", boom)
    resp = client.get("/ready")
    assert resp.status_code == 503
    assert resp.json()["status"] == "not_ready"


# --------------------------------------------------------------------------- #
# Request timing header
# --------------------------------------------------------------------------- #
def test_process_time_header_present(client):
    resp = client.get("/health")
    assert "X-Process-Time-Ms" in resp.headers
    assert float(resp.headers["X-Process-Time-Ms"]) >= 0


# --------------------------------------------------------------------------- #
# Rate limiting
# --------------------------------------------------------------------------- #
def test_login_is_rate_limited(client, monkeypatch):
    from app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "rate_limit_auth", 2)

    # Two attempts are allowed (they 401 on bad creds); the third is throttled.
    creds = {"username": "nobody@example.com", "password": "whatever"}
    assert client.post("/auth/token", data=creds).status_code == 401
    assert client.post("/auth/token", data=creds).status_code == 401
    throttled = client.post("/auth/token", data=creds)
    assert throttled.status_code == 429
    assert "Retry-After" in throttled.headers


def test_rate_limit_disabled_lets_requests_through(client):
    """With limiting disabled (test default), repeated calls all succeed."""
    for _ in range(20):
        assert client.get("/health").status_code == 200


# --------------------------------------------------------------------------- #
# Structured logging never leaks secrets
# --------------------------------------------------------------------------- #
def test_json_formatter_emits_curated_fields():
    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="securesign.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="request",
        args=(),
        exc_info=None,
    )
    record.method = "POST"
    record.path = "/documents/sign"
    record.status = 200
    record.duration_ms = 12.3
    record.client = "10.0.0.1"
    # A sensitive attribute that is NOT in the allow-list must be dropped.
    record.authorization = "Bearer super-secret-token"

    import json

    payload = json.loads(formatter.format(record))
    assert payload["method"] == "POST"
    assert payload["path"] == "/documents/sign"
    assert payload["status"] == 200
    assert "authorization" not in payload
    assert "super-secret-token" not in formatter.format(record)
