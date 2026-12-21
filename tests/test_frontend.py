"""Tests for the single-page UI and meta endpoints."""

from __future__ import annotations


def test_root_serves_html_ui(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    body = resp.text
    assert "<title>SecureSign</title>" in body
    # Key UI affordances are present.
    assert "Generate a key" in body
    assert "Sign a document" in body
    assert "Verify a document" in body
    # Auth affordances (Phase 1/5): account sign-in and sign-out.
    assert "Account" in body
    assert "Sign in" in body
    assert "Sign out" in body


def test_info_endpoint(client):
    resp = client.get("/info")
    assert resp.status_code == 200
    assert resp.json()["service"] == "SecureSign"


def test_health_still_ok(client):
    assert client.get("/health").json() == {"status": "ok"}
