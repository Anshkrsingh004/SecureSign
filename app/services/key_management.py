"""Key lifecycle: generation (with encryption at rest) and lookup."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app import crypto
from app.config import get_settings
from app.crypto import Algorithm
from app.models import Key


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
