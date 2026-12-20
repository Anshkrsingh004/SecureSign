"""Key lifecycle: generation (with encryption at rest), lookup, revoke, rotate."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto
from app.config import get_settings
from app.crypto import Algorithm
from app.models import Key
from app.schemas import KeyStatus


class KeyAlreadyRevokedError(Exception):
    """Raised when revoking/rotating a key that is already revoked."""


def create_key(db: Session, algorithm: Algorithm, *, owner_id: str) -> Key:
    """Generate a keypair, encrypt the private half, and persist it under an owner.

    The plaintext private PEM exists only as a local variable here and is never
    returned, stored, or logged — only its Fernet-encrypted form is saved.
    """
    settings = get_settings()
    private_pem, public_pem = crypto.generate_keypair(algorithm)
    encrypted_private_key = crypto.encrypt_private_key(private_pem, settings.master_key_bytes)

    key = Key(
        public_key=public_pem.decode("ascii"),
        encrypted_private_key=encrypted_private_key,
        algorithm=algorithm.value,
        owner_id=owner_id,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    return key


def get_key(db: Session, key_id: str) -> Key | None:
    """Return the key with ``key_id``, or ``None`` if it doesn't exist."""
    return db.get(Key, key_id)


def get_owned_key(db: Session, key_id: str, owner_id: str) -> Key | None:
    """Return the key only if it exists *and* is owned by ``owner_id``.

    Returns ``None`` both when the key is missing and when it belongs to someone
    else, so callers can answer with a uniform 404 that doesn't leak existence.
    """
    key = db.get(Key, key_id)
    if key is None or key.owner_id != owner_id:
        return None
    return key


def list_keys(db: Session, owner_id: str) -> list[Key]:
    """Return all keys owned by ``owner_id``, newest first."""
    return list(
        db.scalars(
            select(Key).where(Key.owner_id == owner_id).order_by(Key.created_at.desc())
        ).all()
    )


def revoke_key(db: Session, key: Key) -> Key:
    """Mark ``key`` revoked so it can no longer sign. Idempotency is the caller's
    concern: revoking an already-revoked key raises ``KeyAlreadyRevokedError``."""
    if key.status == KeyStatus.REVOKED.value:
        raise KeyAlreadyRevokedError(key.key_id)
    key.status = KeyStatus.REVOKED.value
    key.revoked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(key)
    return key


def rotate_key(db: Session, key: Key) -> Key:
    """Retire ``key`` and issue a fresh successor with the same algorithm/owner.

    Returns the new (active) key. The old key is revoked and linked to the
    successor via ``replaced_by_key_id``. Rotating an already-revoked key raises
    ``KeyAlreadyRevokedError``."""
    if key.status == KeyStatus.REVOKED.value:
        raise KeyAlreadyRevokedError(key.key_id)

    settings = get_settings()
    algorithm = Algorithm(key.algorithm)
    private_pem, public_pem = crypto.generate_keypair(algorithm)
    successor = Key(
        public_key=public_pem.decode("ascii"),
        encrypted_private_key=crypto.encrypt_private_key(private_pem, settings.master_key_bytes),
        algorithm=algorithm.value,
        owner_id=key.owner_id,
    )
    db.add(successor)
    db.flush()  # populate successor.key_id before linking the old key to it

    key.status = KeyStatus.REVOKED.value
    key.revoked_at = datetime.now(timezone.utc)
    key.replaced_by_key_id = successor.key_id

    db.commit()
    db.refresh(successor)
    return successor
