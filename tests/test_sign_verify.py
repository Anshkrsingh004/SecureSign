"""Tests for signing, verification, tamper detection, and input validation."""

from __future__ import annotations

import hashlib
import io

import pytest

ALGORITHMS = ["ECDSA-P256", "RSA-3072"]


def _make_key(client, algorithm="ECDSA-P256") -> str:
    return client.post("/keys", json={"algorithm": algorithm}).json()["key_id"]


def _sign(client, key_id, content, filename="doc.txt", signer_id=None):
    files = {"file": (filename, io.BytesIO(content), "application/octet-stream")}
    data = {"key_id": key_id}
    if signer_id is not None:
        data["signer_id"] = signer_id
    return client.post("/documents/sign", files=files, data=data)


def _verify(client, content, **form):
    files = {"file": ("doc.txt", io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/verify", files=files, data=form)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_sign_then_verify_valid(client, algorithm):
    key_id = _make_key(client, algorithm)
    content = b"hello world"
    resp = _sign(client, key_id, content)
    assert resp.status_code == 200
    doc = resp.json()
    assert doc["algorithm"] == algorithm
    assert doc["sha256_hash"] == hashlib.sha256(content).hexdigest()
    assert doc["signature_version"] == "v1"

    body = _verify(client, content, doc_id=doc["doc_id"]).json()
    assert body["signature_valid"] is True
    assert body["hash_match"] is True
    assert body["integrity_status"] == "VALID"
    assert body["document_id"] == doc["doc_id"]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_tamper_is_detected(client, algorithm):
    """Changing the document content must fail verification as TAMPERED."""
    key_id = _make_key(client, algorithm)
    doc = _sign(client, key_id, b"the contract amount is $100").json()

    body = _verify(client, b"the contract amount is $900", doc_id=doc["doc_id"]).json()
    assert body["signature_valid"] is False
    assert body["hash_match"] is False
    assert body["integrity_status"] == "TAMPERED"


def test_single_byte_change_detected(client):
    key_id = _make_key(client)
    content = bytearray(b"important data block")
    doc = _sign(client, key_id, bytes(content)).json()
    content[0] ^= 0x01  # flip one bit
    body = _verify(client, bytes(content), doc_id=doc["doc_id"]).json()
    assert body["integrity_status"] == "TAMPERED"


def test_verify_supplied_signature_mode(client):
    key_id = _make_key(client)
    content = b"payload bytes"
    doc = _sign(client, key_id, content).json()

    body = _verify(client, content, key_id=key_id, signature=doc["signature"]).json()
    assert body["signature_valid"] is True
    assert body["hash_match"] is None  # no stored hash in supplied mode
    assert body["integrity_status"] == "VALID"
    assert body["document_id"] is None


def test_verify_wrong_key_is_invalid(client):
    key_id = _make_key(client)
    other_key = _make_key(client)
    content = b"data"
    doc = _sign(client, key_id, content).json()

    body = _verify(client, content, key_id=other_key, signature=doc["signature"]).json()
    assert body["signature_valid"] is False
    assert body["integrity_status"] == "INVALID_SIGNATURE"


def test_sign_with_unknown_key_404(client):
    resp = _sign(client, "deadbeefdeadbeefdeadbeefdeadbeef", b"data")
    assert resp.status_code == 404


def test_verify_unknown_doc_returns_not_found(client):
    resp = _verify(client, b"data", doc_id="does-not-exist")
    assert resp.status_code == 200
    assert resp.json()["integrity_status"] == "NOT_FOUND"


def test_verify_requires_a_mode(client):
    resp = _verify(client, b"data")  # neither doc_id nor key_id+signature
    assert resp.status_code == 422


def test_empty_upload_rejected(client):
    key_id = _make_key(client)
    files = {"file": ("empty.txt", io.BytesIO(b""), "application/octet-stream")}
    resp = client.post("/documents/sign", files=files, data={"key_id": key_id})
    assert resp.status_code == 422


def test_oversized_upload_rejected(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "max_upload_size", 10)
    key_id = _make_key(client)
    files = {"file": ("big.txt", io.BytesIO(b"x" * 100), "application/octet-stream")}
    resp = client.post("/documents/sign", files=files, data={"key_id": key_id})
    assert resp.status_code == 413


def test_custom_signer_id_is_recorded_as_label(client):
    key_id = _make_key(client)
    doc = _sign(client, key_id, b"data", signer_id="alice@example.com").json()
    assert doc["signer_id"] == "alice@example.com"


def test_repeated_signing_yields_distinct_documents(client):
    """Lightweight stand-in for concurrent signing: repeated signs with one key
    all succeed and produce distinct document ids."""
    key_id = _make_key(client)
    ids = {_sign(client, key_id, f"doc {i}".encode()).json()["doc_id"] for i in range(5)}
    assert len(ids) == 5
