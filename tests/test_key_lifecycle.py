"""Tests for key listing, revocation, and rotation (Phase 2)."""

from __future__ import annotations

import io


def _as(client, token):
    """Point the shared client at a given user's bearer token."""
    client.headers["Authorization"] = f"Bearer {token}"


def _make_key(client, algorithm="ECDSA-P256") -> str:
    return client.post("/keys", json={"algorithm": algorithm}).json()["key_id"]


def _sign(client, key_id, content=b"data"):
    files = {"file": ("doc.txt", io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/sign", files=files, data={"key_id": key_id})


def _verify_stored(client, content, doc_id):
    files = {"file": ("doc.txt", io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/verify", files=files, data={"doc_id": doc_id})


# --------------------------------------------------------------------------- #
# Listing & metadata
# --------------------------------------------------------------------------- #
def test_list_keys_is_owner_scoped(client, register_user):
    token_a = register_user("alice@example.com")
    token_b = register_user("bob@example.com")

    _as(client, token_a)
    _make_key(client)
    _make_key(client)
    _as(client, token_b)
    _make_key(client)

    _as(client, token_a)
    keys = client.get("/keys").json()
    assert len(keys) == 2
    assert all(k["status"] == "active" for k in keys)
    assert all({"key_id", "algorithm", "status", "created_at"} <= k.keys() for k in keys)
    # No key material is ever present in metadata.
    assert "PRIVATE KEY" not in client.get("/keys").text


def test_list_keys_requires_auth(client):
    assert client.get("/keys").status_code == 401


def test_get_key_metadata_owner_only(client, register_user):
    token_a = register_user("alice@example.com")
    token_b = register_user("bob@example.com")

    _as(client, token_a)
    key_id = _make_key(client)
    assert client.get(f"/keys/{key_id}").json()["key_id"] == key_id

    _as(client, token_b)
    # A non-owner gets 404, not 403 — existence isn't leaked.
    assert client.get(f"/keys/{key_id}").status_code == 404


# --------------------------------------------------------------------------- #
# Revocation
# --------------------------------------------------------------------------- #
def test_revoke_blocks_further_signing(auth_client):
    key_id = _make_key(auth_client)
    assert _sign(auth_client, key_id).status_code == 200  # works while active

    revoked = auth_client.post(f"/keys/{key_id}/revoke").json()
    assert revoked["status"] == "revoked"
    assert revoked["revoked_at"] is not None

    resp = _sign(auth_client, key_id)
    assert resp.status_code == 403  # revoked key can no longer sign


def test_revoke_twice_conflicts(auth_client):
    key_id = _make_key(auth_client)
    assert auth_client.post(f"/keys/{key_id}/revoke").status_code == 200
    assert auth_client.post(f"/keys/{key_id}/revoke").status_code == 409


def test_revoke_requires_ownership(client, register_user):
    token_a = register_user("alice@example.com")
    token_b = register_user("bob@example.com")
    _as(client, token_a)
    key_id = _make_key(client)
    _as(client, token_b)
    assert client.post(f"/keys/{key_id}/revoke").status_code == 404


def test_old_signatures_still_verify_after_revocation(auth_client):
    """Revocation retires the key for signing but does not invalidate the maths:
    a signature made while the key was active still verifies, with the revoked
    status surfaced as context."""
    key_id = _make_key(auth_client)
    content = b"signed while active"
    doc_id = _sign(auth_client, key_id, content).json()["doc_id"]

    auth_client.post(f"/keys/{key_id}/revoke")

    body = _verify_stored(auth_client, content, doc_id).json()
    assert body["signature_valid"] is True
    assert body["integrity_status"] == "VALID"  # crypto unchanged by revocation
    assert body["key_status"] == "revoked"
    assert "revoked" in body["reason"].lower()


# --------------------------------------------------------------------------- #
# Rotation
# --------------------------------------------------------------------------- #
def test_rotate_issues_successor_and_revokes_old(auth_client):
    old_id = _make_key(auth_client)
    resp = auth_client.post(f"/keys/{old_id}/rotate")
    assert resp.status_code == 201
    new_id = resp.json()["key_id"]
    assert new_id != old_id
    assert "BEGIN PUBLIC KEY" in resp.json()["public_key"]

    old_meta = auth_client.get(f"/keys/{old_id}").json()
    assert old_meta["status"] == "revoked"
    assert old_meta["replaced_by_key_id"] == new_id

    # Old key can't sign; the successor can.
    assert _sign(auth_client, old_id).status_code == 403
    assert _sign(auth_client, new_id).status_code == 200


def test_rotate_preserves_algorithm(auth_client):
    old_id = _make_key(auth_client, algorithm="RSA-3072")
    new_id = auth_client.post(f"/keys/{old_id}/rotate").json()["key_id"]
    assert auth_client.get(f"/keys/{new_id}").json()["algorithm"] == "RSA-3072"


def test_rotate_already_revoked_conflicts(auth_client):
    key_id = _make_key(auth_client)
    auth_client.post(f"/keys/{key_id}/revoke")
    assert auth_client.post(f"/keys/{key_id}/rotate").status_code == 409


def test_rotate_requires_ownership(client, register_user):
    token_a = register_user("alice@example.com")
    token_b = register_user("bob@example.com")
    _as(client, token_a)
    key_id = _make_key(client)
    _as(client, token_b)
    assert client.post(f"/keys/{key_id}/rotate").status_code == 404
