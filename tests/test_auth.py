"""Tests for registration, login, and token-protected access."""

from __future__ import annotations


def _register(client, email="newuser@example.com", password="password123"):
    return client.post("/auth/register", json={"email": email, "password": password})


def test_register_returns_user(client):
    resp = _register(client)
    assert resp.status_code == 201
    body = resp.json()
    assert body["email"] == "newuser@example.com"
    assert body["user_id"]
    # A registration response must never leak password material.
    assert "password" not in resp.text.lower()


def test_register_duplicate_email_conflicts(client):
    _register(client, email="dupe@example.com")
    resp = _register(client, email="dupe@example.com")
    assert resp.status_code == 409


def test_register_rejects_short_password(client):
    resp = client.post("/auth/register", json={"email": "x@example.com", "password": "short"})
    assert resp.status_code == 422


def test_register_rejects_bad_email(client):
    resp = client.post("/auth/register", json={"email": "not-an-email", "password": "password123"})
    assert resp.status_code == 422


def test_login_returns_bearer_token(client):
    _register(client, email="login@example.com")
    resp = client.post(
        "/auth/token", data={"username": "login@example.com", "password": "password123"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert body["expires_in"] > 0


def test_login_wrong_password_rejected(client):
    _register(client, email="wrongpw@example.com")
    resp = client.post(
        "/auth/token", data={"username": "wrongpw@example.com", "password": "nope"}
    )
    assert resp.status_code == 401


def test_login_unknown_user_rejected(client):
    resp = client.post(
        "/auth/token", data={"username": "ghost@example.com", "password": "password123"}
    )
    assert resp.status_code == 401


def test_email_is_case_insensitive(client):
    _register(client, email="Mixed@Example.com")
    # Log in with different casing.
    resp = client.post(
        "/auth/token", data={"username": "mixed@example.com", "password": "password123"}
    )
    assert resp.status_code == 200


def test_me_returns_current_user(auth_client):
    resp = auth_client.get("/auth/me")
    assert resp.status_code == 200
    assert resp.json()["email"] == "user@example.com"


def test_me_requires_token(client):
    assert client.get("/auth/me").status_code == 401


def test_invalid_token_rejected(client):
    client.headers["Authorization"] = "Bearer not.a.real.token"
    assert client.get("/auth/me").status_code == 401
