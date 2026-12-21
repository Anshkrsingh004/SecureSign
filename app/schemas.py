"""Pydantic request/response models (the API's data contracts).

These define exactly what the service accepts and returns, and drive the
auto-generated OpenAPI/Swagger docs at ``/docs``.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.crypto import Algorithm


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
class UserCreateRequest(BaseModel):
    email: EmailStr = Field(description="Account email; also used as the signer identity.")
    password: str = Field(min_length=8, max_length=256, description="Account password.")


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    user_id: str
    email: str
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Seconds until the access token expires.")


class IntegrityStatus(str, Enum):
    """Outcome classification returned by the verify endpoint."""

    VALID = "VALID"  # signature verifies
    TAMPERED = "TAMPERED"  # signature fails AND the stored hash no longer matches
    INVALID_SIGNATURE = "INVALID_SIGNATURE"  # signature fails for another reason
    NOT_FOUND = "NOT_FOUND"  # referenced document or key doesn't exist


class KeyStatus(str, Enum):
    """Lifecycle state of a signing key."""

    ACTIVE = "active"  # usable for signing
    REVOKED = "revoked"  # retired; cannot sign, but old signatures still verify


# --------------------------------------------------------------------------- #
# Keys
# --------------------------------------------------------------------------- #
class KeyCreateRequest(BaseModel):
    algorithm: Algorithm = Field(
        default=Algorithm.ECDSA_P256,
        description="Signature algorithm for the new keypair.",
    )


class KeyCreateResponse(BaseModel):
    key_id: str
    algorithm: str
    public_key: str = Field(description="PEM-encoded public key.")
    created_at: datetime


class PublicKeyResponse(BaseModel):
    key_id: str
    algorithm: str
    public_key: str = Field(description="PEM-encoded public key for independent verification.")


class KeyMetadataResponse(BaseModel):
    """Key metadata (no key material) for listing and lifecycle operations."""

    model_config = ConfigDict(from_attributes=True)

    key_id: str
    algorithm: str
    status: KeyStatus
    created_at: datetime
    revoked_at: datetime | None = None
    replaced_by_key_id: str | None = Field(
        default=None, description="Successor key id, set when this key was rotated."
    )


# --------------------------------------------------------------------------- #
# Documents
# --------------------------------------------------------------------------- #
class SignResponse(BaseModel):
    doc_id: str
    filename: str
    sha256_hash: str
    signature: str = Field(description="Base64-encoded signature over the versioned envelope.")
    signature_version: str
    algorithm: str
    key_id: str
    signer_id: str
    signed_at: datetime


class VerifyResponse(BaseModel):
    document_id: str | None = Field(
        default=None, description="Document id when verifying a stored document; null otherwise."
    )
    signature_valid: bool
    hash_match: bool | None = Field(
        default=None,
        description="Whether the uploaded file matches the stored hash. Null when there is no "
        "stored hash to compare against (caller-supplied signature mode).",
    )
    integrity_status: IntegrityStatus
    key_status: KeyStatus | None = Field(
        default=None,
        description="Lifecycle state of the signing key, when known. A valid signature "
        "stays valid even if the key was later revoked — revocation is reported here as "
        "separate context, it does not change integrity_status.",
    )
    reason: str


class AuditEntry(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    type: str
    doc_id: str | None
    result: str
    actor: str | None
    detail: str | None
    timestamp: datetime


class DocumentDetailResponse(BaseModel):
    doc_id: str
    filename: str
    sha256_hash: str
    signature: str
    signature_version: str
    algorithm: str
    key_id: str
    signer_id: str
    signed_at: datetime
    audit_trail: list[AuditEntry] = Field(
        description="A page of audit entries (see audit_total for the full count)."
    )
    audit_total: int = Field(description="Total audit entries for this document.")
