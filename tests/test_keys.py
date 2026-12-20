"""Tests for the key endpoints."""

from __future__ import annotations


def test_create_ecdsa_key(auth_client):
    resp = auth_client.post("/keys", json={"algorithm": "ECDSA-P256"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["key_id"]
    assert data["algorithm"] == "ECDSA-P256"
    assert "BEGIN PUBLIC KEY" in data["public_key"]
    # The response must never expose private key material.
    assert "PRIVATE KEY" not in resp.text


def test_create_rsa_key(auth_client):
    resp = auth_client.post("/keys", json={"algorithm": "RSA-3072"})
    assert resp.status_code == 201
    assert resp.json()["algorithm"] == "RSA-3072"


def test_create_key_defaults_to_ecdsa(auth_client):
    resp = auth_client.post("/keys", json={})
    assert resp.status_code == 201
    assert resp.json()["algorithm"] == "ECDSA-P256"


def test_create_key_requires_auth(client):
    """Key creation is protected — no token means 401."""
    resp = client.post("/keys", json={"algorithm": "ECDSA-P256"})
    assert resp.status_code == 401


def test_get_public_key(auth_client):
    key_id = auth_client.post("/keys", json={}).json()["key_id"]
    resp = auth_client.get(f"/keys/{key_id}/public")
    assert resp.status_code == 200
    body = resp.json()
    assert body["key_id"] == key_id
    assert "BEGIN PUBLIC KEY" in body["public_key"]


def test_get_public_key_is_public(client, auth_client):
    """Fetching a public key needs no auth — it's meant to be shared."""
    key_id = auth_client.post("/keys", json={}).json()["key_id"]
    resp = client.get(f"/keys/{key_id}/public")  # unauthenticated client
    assert resp.status_code == 200
    assert resp.json()["key_id"] == key_id


def test_get_public_key_not_found(client):
    resp = client.get("/keys/deadbeefdeadbeef/public")
    assert resp.status_code == 404


def test_invalid_algorithm_rejected(auth_client):
    resp = auth_client.post("/keys", json={"algorithm": "DSA-512"})
    assert resp.status_code == 422
