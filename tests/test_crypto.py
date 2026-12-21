"""Unit tests for the framework-free crypto core.

These tests exercise key generation, signing/verification (both algorithms),
tamper detection, and private-key encryption at rest — with no database and no
web layer involved.
"""

from __future__ import annotations

import base64

import pytest
from cryptography.fernet import Fernet, InvalidToken

from app import crypto
from app.crypto import Algorithm

ALGORITHMS = [Algorithm.ECDSA_P256, Algorithm.RSA_3072]


def _sign(private_pem: bytes, data: bytes, key_id: str, algorithm: Algorithm) -> str:
    """Helper: hash -> envelope -> signature, mirroring the signing service."""
    payload = crypto.build_signing_payload(algorithm, key_id, crypto.sha256_digest(data))
    return crypto.sign_payload(private_pem, payload, algorithm)


def _verify(public_pem: bytes, data: bytes, key_id: str, sig: str, algorithm: Algorithm) -> bool:
    payload = crypto.build_signing_payload(algorithm, key_id, crypto.sha256_digest(data))
    return crypto.verify_payload(public_pem, payload, sig, algorithm)


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def test_hash_is_deterministic_and_hex():
    assert crypto.hash_document(b"hello") == crypto.hash_document(b"hello")
    digest = crypto.hash_document(b"hello")
    assert len(digest) == 64  # 32 bytes hex-encoded
    int(digest, 16)  # must be valid hex


def test_hash_changes_with_content():
    assert crypto.hash_document(b"hello") != crypto.hash_document(b"hellp")


# --------------------------------------------------------------------------- #
# Key generation
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_generate_keypair_returns_pem(algorithm):
    private_pem, public_pem = crypto.generate_keypair(algorithm)
    assert b"BEGIN PRIVATE KEY" in private_pem
    assert b"BEGIN PUBLIC KEY" in public_pem


# --------------------------------------------------------------------------- #
# Sign / verify roundtrip
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_sign_verify_roundtrip(algorithm):
    private_pem, public_pem = crypto.generate_keypair(algorithm)
    data = b"The quick brown fox jumps over the lazy dog."
    sig = _sign(private_pem, data, "key-1", algorithm)
    assert _verify(public_pem, data, "key-1", sig, algorithm) is True


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_tamper_fails_verification(algorithm):
    """Flipping a single byte of the document must fail verification."""
    private_pem, public_pem = crypto.generate_keypair(algorithm)
    data = bytearray(b"important contract text")
    sig = _sign(bytes(private_pem), bytes(data), "key-1", algorithm)

    data[0] ^= 0x01  # flip one bit of one byte
    assert _verify(public_pem, bytes(data), "key-1", sig, algorithm) is False


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_wrong_public_key_fails_verification(algorithm):
    """A signature must not verify under a different key's public half."""
    private_pem, _ = crypto.generate_keypair(algorithm)
    _, other_public_pem = crypto.generate_keypair(algorithm)
    data = b"payload"
    sig = _sign(private_pem, data, "key-1", algorithm)
    assert _verify(other_public_pem, data, "key-1", sig, algorithm) is False


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_wrong_key_id_fails_verification(algorithm):
    """The envelope binds the key_id, so a mismatched key_id must fail."""
    private_pem, public_pem = crypto.generate_keypair(algorithm)
    data = b"payload"
    sig = _sign(private_pem, data, "key-1", algorithm)
    assert _verify(public_pem, data, "key-2", sig, algorithm) is False


def test_algorithm_binding_prevents_cross_algorithm_confusion():
    """A signature made under one algorithm's envelope must not verify under another."""
    priv, pub = crypto.generate_keypair(Algorithm.ECDSA_P256)
    data = b"payload"
    payload_ecdsa = crypto.build_signing_payload(
        Algorithm.ECDSA_P256, "key-1", crypto.sha256_digest(data)
    )
    sig = crypto.sign_payload(priv, payload_ecdsa, Algorithm.ECDSA_P256)
    # Same bytes, but verified as if it were an RSA envelope -> must be False
    # (the ECDSA public key is not an RSA key, and the payload differs).
    payload_rsa = crypto.build_signing_payload(
        Algorithm.RSA_3072, "key-1", crypto.sha256_digest(data)
    )
    assert crypto.verify_payload(pub, payload_rsa, sig, Algorithm.RSA_3072) is False


def test_malformed_signature_returns_false():
    _, public_pem = crypto.generate_keypair(Algorithm.ECDSA_P256)
    payload = crypto.build_signing_payload(
        Algorithm.ECDSA_P256, "key-1", crypto.sha256_digest(b"x")
    )
    result = crypto.verify_payload(public_pem, payload, "not-base64!!!", Algorithm.ECDSA_P256)
    assert result is False


def test_envelope_is_canonical_and_stable():
    digest = crypto.sha256_digest(b"doc")
    p1 = crypto.build_signing_payload(Algorithm.ECDSA_P256, "key-1", digest)
    p2 = crypto.build_signing_payload(Algorithm.ECDSA_P256, "key-1", digest)
    assert p1 == p2
    assert p1.startswith(b"SecureSign:v1\x00ECDSA-P256\x00key-1\x00")
    assert p1.endswith(digest)


# --------------------------------------------------------------------------- #
# Envelope v2 (binds doc_id)
# --------------------------------------------------------------------------- #
def test_v2_envelope_binds_doc_id():
    digest = crypto.sha256_digest(b"doc")
    payload = crypto.build_signing_payload(
        Algorithm.ECDSA_P256, "key-1", digest, version="v2", doc_id="doc-123"
    )
    assert payload.startswith(b"SecureSign:v2\x00ECDSA-P256\x00key-1\x00doc-123\x00")
    assert payload.endswith(digest)


def test_v2_requires_doc_id():
    digest = crypto.sha256_digest(b"doc")
    with pytest.raises(ValueError, match="doc_id"):
        crypto.build_signing_payload(Algorithm.ECDSA_P256, "key-1", digest, version="v2")


def test_unsupported_envelope_version_rejected():
    digest = crypto.sha256_digest(b"doc")
    with pytest.raises(ValueError, match="version"):
        crypto.build_signing_payload(Algorithm.ECDSA_P256, "key-1", digest, version="v9")


def test_v2_differs_from_v1_for_same_document():
    """Binding a different doc_id yields a different payload (and signature)."""
    digest = crypto.sha256_digest(b"doc")
    v1 = crypto.build_signing_payload(Algorithm.ECDSA_P256, "key-1", digest)
    v2a = crypto.build_signing_payload(
        Algorithm.ECDSA_P256, "key-1", digest, version="v2", doc_id="doc-a"
    )
    v2b = crypto.build_signing_payload(
        Algorithm.ECDSA_P256, "key-1", digest, version="v2", doc_id="doc-b"
    )
    assert v1 != v2a != v2b and v2a != v2b


# --------------------------------------------------------------------------- #
# Private-key encryption at rest (Fernet)
# --------------------------------------------------------------------------- #
def test_encrypt_decrypt_roundtrip():
    master_key = Fernet.generate_key()
    private_pem, _ = crypto.generate_keypair(Algorithm.ECDSA_P256)
    token = crypto.encrypt_private_key(private_pem, master_key)
    assert isinstance(token, str)
    assert token.encode() != private_pem  # actually encrypted
    assert crypto.decrypt_private_key(token, master_key) == private_pem


def test_wrong_master_key_fails_decryption():
    master_key = Fernet.generate_key()
    wrong_key = Fernet.generate_key()
    private_pem, _ = crypto.generate_keypair(Algorithm.ECDSA_P256)
    token = crypto.encrypt_private_key(private_pem, master_key)
    with pytest.raises(InvalidToken):
        crypto.decrypt_private_key(token, wrong_key)


def test_corrupted_token_fails_decryption():
    master_key = Fernet.generate_key()
    private_pem, _ = crypto.generate_keypair(Algorithm.ECDSA_P256)
    token = crypto.encrypt_private_key(private_pem, master_key)

    # Corrupt the token by flipping a character in the middle.
    raw = bytearray(base64.urlsafe_b64decode(token.encode()))
    raw[20] ^= 0x01
    corrupted = base64.urlsafe_b64encode(bytes(raw)).decode()
    with pytest.raises(InvalidToken):
        crypto.decrypt_private_key(corrupted, master_key)


def test_is_valid_master_key():
    assert crypto.is_valid_master_key(Fernet.generate_key()) is True
    assert crypto.is_valid_master_key(b"too-short") is False
    assert crypto.is_valid_master_key(b"") is False
