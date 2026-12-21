"""Cryptographic core for SecureSign.

This module is intentionally framework-free: it depends only on the
``cryptography`` library and the standard library, so it can be unit-tested in
isolation from FastAPI and the database.

It provides algorithm-agnostic primitives for two signature schemes:

* ``ECDSA-P256`` — ECDSA over the NIST P-256 (SECP256R1) curve with SHA-256.
* ``RSA-3072``   — RSA-3072 with RSA-PSS (MGF1/SHA-256) padding.

Signatures are produced over a *versioned signing envelope* rather than the
bare document digest. The envelope provides domain separation and binds the
signature to the chosen key and algorithm — see :func:`build_signing_payload`.

Private keys are never stored in the clear. :func:`encrypt_private_key` /
:func:`decrypt_private_key` wrap them with Fernet (AES-128-CBC + HMAC) using a
master key supplied by the caller.

SECURITY: never log the private PEM, the decrypted key material, or the master
key. Nothing in this module logs; keep it that way in callers.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from enum import Enum

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


class Algorithm(str, Enum):
    """Supported signature algorithms.

    The ``.value`` is the public, stable identifier used in the API, stored in
    the database, and embedded in the signing envelope.
    """

    ECDSA_P256 = "ECDSA-P256"
    RSA_3072 = "RSA-3072"


#: Envelope format versions.
ENVELOPE_V1 = "v1"  # prefix | algorithm | key_id | digest
ENVELOPE_V2 = "v2"  # prefix | algorithm | key_id | doc_id | digest  (binds doc_id)

#: Versions this build understands when verifying.
SUPPORTED_ENVELOPE_VERSIONS = frozenset({ENVELOPE_V1, ENVELOPE_V2})

#: Version the signing service emits for new signatures.
CURRENT_ENVELOPE_VERSION = ENVELOPE_V2

#: Backwards-compatible alias (older code referenced the single-version name).
ENVELOPE_VERSION = ENVELOPE_V1

#: Domain-separation tag that opens every envelope, before the version string.
_ENVELOPE_PREFIX = b"SecureSign:"

#: RSA-PSS padding, reused for signing and verification so the two are identical.
_PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def sha256_digest(data: bytes) -> bytes:
    """Return the raw (binary) SHA-256 digest of ``data``."""
    return hashlib.sha256(data).digest()


def hash_document(data: bytes) -> str:
    """Return the hex-encoded SHA-256 digest of ``data``.

    This hex string is what we persist as ``documents.sha256_hash`` and compare
    at verify time for the ``hash_match`` signal.
    """
    return sha256_digest(data).hex()


# --------------------------------------------------------------------------- #
# Key generation
# --------------------------------------------------------------------------- #
def generate_keypair(algorithm: Algorithm) -> tuple[bytes, bytes]:
    """Generate a fresh keypair for ``algorithm``.

    Returns ``(private_pem, public_pem)`` where the private key is a PKCS#8 PEM
    (unencrypted — the caller is responsible for encrypting it at rest) and the
    public key is a SubjectPublicKeyInfo PEM.
    """
    private_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    if algorithm == Algorithm.ECDSA_P256:
        private_key = ec.generate_private_key(ec.SECP256R1())
    elif algorithm == Algorithm.RSA_3072:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    else:  # pragma: no cover - guarded by the Algorithm enum
        raise ValueError(f"Unsupported algorithm: {algorithm!r}")

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


# --------------------------------------------------------------------------- #
# Signing envelope
# --------------------------------------------------------------------------- #
def build_signing_payload(
    algorithm: Algorithm,
    key_id: str,
    digest: bytes,
    *,
    version: str = ENVELOPE_V1,
    doc_id: str | None = None,
) -> bytes:
    """Build the canonical versioned envelope that actually gets signed.

    Layouts (NUL-separated, byte-identical in signing and verification)::

        v1:  b"SecureSign:v1" \\x00 <algorithm> \\x00 <key_id> \\x00 <digest>
        v2:  b"SecureSign:v2" \\x00 <algorithm> \\x00 <key_id> \\x00 <doc_id> \\x00 <digest>

    Because the document digest is embedded, any change to the document breaks
    the signature. The algorithm and key_id are bound in too (domain
    separation). **v2** additionally binds the ``doc_id`` so a signature can't be
    replayed against a different document record.

    ``version`` defaults to v1 so the primitive stays simple; the signing
    service opts into v2 explicitly and must pass ``doc_id``.
    """
    if version not in SUPPORTED_ENVELOPE_VERSIONS:
        raise ValueError(f"Unsupported envelope version: {version!r}")

    parts = [
        _ENVELOPE_PREFIX + version.encode("ascii"),
        algorithm.value.encode("ascii"),
        key_id.encode("utf-8"),
    ]
    if version == ENVELOPE_V2:
        if not doc_id:
            raise ValueError("doc_id is required for the v2 envelope.")
        parts.append(doc_id.encode("utf-8"))
    parts.append(digest)
    return b"\x00".join(parts)


# --------------------------------------------------------------------------- #
# Sign / verify
# --------------------------------------------------------------------------- #
def sign_payload(private_pem: bytes, payload: bytes, algorithm: Algorithm) -> str:
    """Sign ``payload`` with the private key, returning a base64 signature string."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)

    if algorithm == Algorithm.ECDSA_P256:
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("Loaded key is not an ECDSA private key.")
        signature = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    elif algorithm == Algorithm.RSA_3072:
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("Loaded key is not an RSA private key.")
        signature = private_key.sign(payload, _PSS_PADDING, hashes.SHA256())
    else:  # pragma: no cover - guarded by the Algorithm enum
        raise ValueError(f"Unsupported algorithm: {algorithm!r}")

    return base64.b64encode(signature).decode("ascii")


def verify_payload(
    public_pem: bytes, payload: bytes, signature_b64: str, algorithm: Algorithm
) -> bool:
    """Return ``True`` iff ``signature_b64`` is a valid signature over ``payload``.

    Any failure — a bad signature, malformed base64, or an unparseable public
    key — returns ``False`` rather than raising, so callers get a clean boolean.
    """
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False

    try:
        public_key = serialization.load_pem_public_key(public_pem)
    except (ValueError, UnsupportedAlgorithm):
        return False

    try:
        if algorithm == Algorithm.ECDSA_P256:
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                return False
            public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif algorithm == Algorithm.RSA_3072:
            if not isinstance(public_key, rsa.RSAPublicKey):
                return False
            public_key.verify(signature, payload, _PSS_PADDING, hashes.SHA256())
        else:  # pragma: no cover - guarded by the Algorithm enum
            return False
        return True
    except InvalidSignature:
        return False


# --------------------------------------------------------------------------- #
# Private-key encryption at rest (Fernet)
# --------------------------------------------------------------------------- #
def encrypt_private_key(private_pem: bytes, master_key: bytes) -> str:
    """Encrypt a private-key PEM with Fernet, returning the token as a string.

    ``master_key`` must be a url-safe base64-encoded 32-byte Fernet key.
    """
    return Fernet(master_key).encrypt(private_pem).decode("ascii")


def decrypt_private_key(token: str, master_key: bytes) -> bytes:
    """Decrypt a Fernet token back to the private-key PEM.

    Raises ``cryptography.fernet.InvalidToken`` if the master key is wrong or
    the token has been tampered with.
    """
    return Fernet(master_key).decrypt(token.encode("ascii"))


def is_valid_master_key(master_key: bytes) -> bool:
    """Return ``True`` if ``master_key`` is a usable Fernet key."""
    try:
        Fernet(master_key)
        return True
    except (ValueError, TypeError):
        return False
