"""Tests for the audit trail surfaced by GET /documents/{id}."""

from __future__ import annotations

import io


def _sign(client, key_id, content):
    files = {"file": ("doc.txt", io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/sign", files=files, data={"key_id": key_id})


def _verify(client, content, **form):
    files = {"file": ("doc.txt", io.BytesIO(content), "application/octet-stream")}
    return client.post("/documents/verify", files=files, data=form)


def test_audit_trail_records_sign_and_both_verify_outcomes(client):
    key_id = client.post("/keys", json={}).json()["key_id"]
    content = b"audited content"
    doc_id = _sign(client, key_id, content).json()["doc_id"]

    _verify(client, content, doc_id=doc_id)  # succeeds -> VALID
    _verify(client, b"tampered!", doc_id=doc_id)  # fails -> TAMPERED

    detail = client.get(f"/documents/{doc_id}").json()
    trail = detail["audit_trail"]

    types = [e["type"] for e in trail]
    results = [e["result"] for e in trail]

    assert "sign" in types
    assert types.count("verify") == 2
    assert "SUCCESS" in results  # the sign
    assert "VALID" in results  # the good verify
    assert "TAMPERED" in results  # the failed verify is recorded too
    assert detail["algorithm"] == "ECDSA-P256"
    # Every entry carries a timestamp.
    assert all(e["timestamp"] for e in trail)


def test_get_document_not_found(client):
    resp = client.get("/documents/does-not-exist")
    assert resp.status_code == 404
