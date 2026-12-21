"""Tests for signing, verification, tamper detection, and input validation."""

from __future__ import annotations

import hashlib
import io

import pytest

ALGORITHMS = ["ECDSA-P256", "RSA-3072"]

DEFAULT_EMAIL = "user@example.com"  # the account auth_client registers as


def _make_key(client, algorithm="ECDSA-P256") -> str:
    return client.post("/keys", json={"algorithm": algorithm}).json()["key_id"]


def _sign(client, key_id, content, filename="doc.txt"):
    files = {"file": (filename, io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/sign", files=files, data={"key_id": key_id})


def _verify(client, content, **form):
    files = {"file": ("doc.txt", io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/verify", files=files, data=form)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_sign_then_verify_valid(auth_client, algorithm):
    key_id = _make_key(auth_client, algorithm)
    content = b"hello world"
    resp = _sign(auth_client, key_id, content)
    assert resp.status_code == 200
    doc = resp.json()
    assert doc["algorithm"] == algorithm
    assert doc["sha256_hash"] == hashlib.sha256(content).hexdigest()
    assert doc["signature_version"] == "v2"

    body = _verify(auth_client, content, doc_id=doc["doc_id"]).json()
    assert body["signature_valid"] is True
    assert body["hash_match"] is True
    assert body["integrity_status"] == "VALID"
    assert body["document_id"] == doc["doc_id"]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_tamper_is_detected(auth_client, algorithm):
    """Changing the document content must fail verification as TAMPERED."""
    key_id = _make_key(auth_client, algorithm)
    doc = _sign(auth_client, key_id, b"the contract amount is $100").json()

    body = _verify(auth_client, b"the contract amount is $900", doc_id=doc["doc_id"]).json()
    assert body["signature_valid"] is False
    assert body["hash_match"] is False
    assert body["integrity_status"] == "TAMPERED"


def test_single_byte_change_detected(auth_client):
    key_id = _make_key(auth_client)
    content = bytearray(b"important data block")
    doc = _sign(auth_client, key_id, bytes(content)).json()
    content[0] ^= 0x01  # flip one bit
    body = _verify(auth_client, bytes(content), doc_id=doc["doc_id"]).json()
    assert body["integrity_status"] == "TAMPERED"


def test_verify_supplied_signature_mode(auth_client):
    key_id = _make_key(auth_client)
    content = b"payload bytes"
    doc = _sign(auth_client, key_id, content).json()

    # v2 signatures bind the doc_id, so supplied-mode must pass version + doc_id.
    body = _verify(
        auth_client,
        content,
        key_id=key_id,
        signature=doc["signature"],
        signature_version="v2",
        bound_doc_id=doc["doc_id"],
    ).json()
    assert body["signature_valid"] is True
    assert body["hash_match"] is None  # no stored hash in supplied mode
    assert body["integrity_status"] == "VALID"
    assert body["document_id"] is None


def test_verify_supplied_v2_requires_bound_doc_id(auth_client):
    """A v2 supplied-mode verify without the bound doc_id is a 422."""
    key_id = _make_key(auth_client)
    content = b"payload bytes"
    doc = _sign(auth_client, key_id, content).json()
    resp = _verify(
        auth_client, content, key_id=key_id, signature=doc["signature"], signature_version="v2"
    )
    assert resp.status_code == 422


def test_verify_is_public(client, auth_client):
    """Verification requires no auth — anyone should be able to verify."""
    key_id = _make_key(auth_client)
    content = b"payload bytes"
    doc = _sign(auth_client, key_id, content).json()
    # Use the unauthenticated client in supplied-signature mode.
    body = _verify(
        client,
        content,
        key_id=key_id,
        signature=doc["signature"],
        signature_version="v2",
        bound_doc_id=doc["doc_id"],
    ).json()
    assert body["integrity_status"] == "VALID"


def test_verify_wrong_key_is_invalid(auth_client):
    key_id = _make_key(auth_client)
    other_key = _make_key(auth_client)
    content = b"data"
    doc = _sign(auth_client, key_id, content).json()

    body = _verify(
        auth_client,
        content,
        key_id=other_key,
        signature=doc["signature"],
        signature_version="v2",
        bound_doc_id=doc["doc_id"],
    ).json()
    assert body["signature_valid"] is False
    assert body["integrity_status"] == "INVALID_SIGNATURE"


def test_sign_requires_auth(client, auth_client):
    """Signing without a token is rejected."""
    key_id = _make_key(auth_client)  # create a real key as the authed user
    resp = _sign(client, key_id, b"data")  # unauthenticated client
    assert resp.status_code == 401


def test_cannot_sign_with_another_users_key(client, register_user):
    """A user may not sign with a key owned by someone else."""
    token_a = register_user("alice@example.com")
    token_b = register_user("bob@example.com")

    client.headers["Authorization"] = f"Bearer {token_a}"
    key_id = _make_key(client)  # owned by alice

    client.headers["Authorization"] = f"Bearer {token_b}"
    resp = _sign(client, key_id, b"data")  # bob tries to use alice's key
    assert resp.status_code == 403


def test_sign_with_unknown_key_404(auth_client):
    resp = _sign(auth_client, "deadbeefdeadbeefdeadbeefdeadbeef", b"data")
    assert resp.status_code == 404


def test_verify_unknown_doc_returns_not_found(auth_client):
    resp = _verify(auth_client, b"data", doc_id="does-not-exist")
    assert resp.status_code == 200
    assert resp.json()["integrity_status"] == "NOT_FOUND"


def test_verify_requires_a_mode(auth_client):
    resp = _verify(auth_client, b"data")  # neither doc_id nor key_id+signature
    assert resp.status_code == 422


def test_empty_upload_rejected(auth_client):
    key_id = _make_key(auth_client)
    files = {"file": ("empty.txt", io.BytesIO(b""), "application/octet-stream")}
    resp = auth_client.post("/documents/sign", files=files, data={"key_id": key_id})
    assert resp.status_code == 422


def test_oversized_upload_rejected(auth_client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_upload_size", 10)
    key_id = _make_key(auth_client)
    files = {"file": ("big.txt", io.BytesIO(b"x" * 100), "application/octet-stream")}
    resp = auth_client.post("/documents/sign", files=files, data={"key_id": key_id})
    assert resp.status_code == 413


def test_signer_id_is_the_authenticated_email(auth_client):
    """signer_id is now the authenticated account, not a caller-supplied label."""
    key_id = _make_key(auth_client)
    doc = _sign(auth_client, key_id, b"data").json()
    assert doc["signer_id"] == DEFAULT_EMAIL


def test_repeated_signing_yields_distinct_documents(auth_client):
    """Lightweight stand-in for concurrent signing: repeated signs with one key
    all succeed and produce distinct document ids."""
    key_id = _make_key(auth_client)
    ids = {_sign(auth_client, key_id, f"doc {i}".encode()).json()["doc_id"] for i in range(5)}
    assert len(ids) == 5


def test_v1_stored_document_still_verifies(auth_client, db_session):
    """Back-compat: a document signed with the old v1 envelope (no doc_id bound)
    must still verify in stored mode, because verify reads the stored version."""
    from app import crypto
    from app.config import get_settings
    from app.crypto import Algorithm
    from app.models import Document, Key, User

    user = db_session.query(User).filter_by(email=DEFAULT_EMAIL).one()
    priv, pub = crypto.generate_keypair(Algorithm.ECDSA_P256)
    key = Key(
        public_key=pub.decode("ascii"),
        encrypted_private_key=crypto.encrypt_private_key(priv, get_settings().master_key_bytes),
        algorithm="ECDSA-P256",
        owner_id=user.user_id,
    )
    db_session.add(key)
    db_session.flush()

    content = b"a legacy v1-signed agreement"
    digest = crypto.sha256_digest(content)
    # v1 envelope: no doc_id bound.
    payload = crypto.build_signing_payload(Algorithm.ECDSA_P256, key.key_id, digest)
    doc = Document(
        filename="legacy.txt",
        sha256_hash=digest.hex(),
        signature=crypto.sign_payload(priv, payload, Algorithm.ECDSA_P256),
        signature_version="v1",
        signer_id=user.email,
        key_id=key.key_id,
    )
    db_session.add(doc)
    db_session.commit()

    body = _verify(auth_client, content, doc_id=doc.doc_id).json()
    assert body["signature_valid"] is True
    assert body["integrity_status"] == "VALID"


def test_audit_trail_pagination(auth_client):
    """The detail endpoint paginates the audit trail and reports the total."""
    key_id = _make_key(auth_client)
    doc_id = _sign(auth_client, key_id, b"paged").json()["doc_id"]
    for _ in range(4):
        _verify(auth_client, b"paged", doc_id=doc_id)  # 4 verify events + 1 sign = 5

    full = auth_client.get(f"/documents/{doc_id}").json()
    assert full["audit_total"] == 5
    assert len(full["audit_trail"]) == 5

    page = auth_client.get(f"/documents/{doc_id}?audit_limit=2&audit_offset=0").json()
    assert page["audit_total"] == 5
    assert len(page["audit_trail"]) == 2
