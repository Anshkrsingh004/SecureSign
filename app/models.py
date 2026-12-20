"""SQLAlchemy ORM models.

Primary keys are 32-char hex UUID strings and columns use portable types
(``String``/``Text``/``DateTime``) so the identical models run on both SQLite
(tests) and PostgreSQL (production).

Note the audit log's ``doc_id`` is a plain nullable string, not a foreign key:
we want to record verification attempts even when the document isn't in our
store (e.g. verifying a caller-supplied signature), and failed lookups too.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _new_uuid() -> str:
    return uuid.uuid4().hex


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """An authenticated account. Owns keys and is the authoritative signer id."""

    __tablename__ = "users"

    user_id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_uuid)
    email: Mapped[str] = mapped_column(String(256), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)  # bcrypt
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    keys: Mapped[list["Key"]] = relationship(back_populates="owner")


class Key(Base):
    """A signing keypair. The private key is stored *encrypted* (Fernet)."""

    __tablename__ = "keys"

    key_id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_uuid)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)  # PEM
    encrypted_private_key: Mapped[str] = mapped_column(Text, nullable=False)  # Fernet token
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    owner_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("users.user_id"), index=True, nullable=False
    )
    # Lifecycle: "active" keys can sign; "revoked" keys cannot. Revocation is a
    # soft state change — the key row stays so old signatures remain verifiable.
    status: Mapped[str] = mapped_column(String(16), default="active", nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Set when this key was rotated: points at the successor key that replaced it.
    replaced_by_key_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("keys.key_id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    owner: Mapped["User"] = relationship(back_populates="keys")
    documents: Mapped[list["Document"]] = relationship(back_populates="key")


class Document(Base):
    """A signed document record — the hash and signature, never the file itself."""

    __tablename__ = "documents"

    doc_id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_uuid)
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # hex
    signature: Mapped[str] = mapped_column(Text, nullable=False)  # base64
    signature_version: Mapped[str] = mapped_column(String(16), nullable=False, default="v1")
    # Unverified label (no authenticated identity yet — see README security notes).
    signer_id: Mapped[str] = mapped_column(String(256), nullable=False, default="anonymous")
    key_id: Mapped[str] = mapped_column(String(32), ForeignKey("keys.key_id"), nullable=False)
    signed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    key: Mapped["Key"] = relationship(back_populates="documents")


class AuditLog(Base):
    """An append-only record of every sign and verify operation (incl. failures)."""

    __tablename__ = "audit_log"

    event_id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_uuid)
    type: Mapped[str] = mapped_column(String(16), nullable=False)  # "sign" | "verify"
    doc_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    result: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(256), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )
