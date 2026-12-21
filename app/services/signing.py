"""Signing orchestration: hash -> load key -> decrypt -> sign -> persist -> audit."""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app import crypto
from app.audit import record_audit
from app.crypto import Algorithm
from app.models import Document
from app.schemas import KeyStatus
from app.services.key_management import get_key


class SigningError(Exception):
    """Raised when signing cannot proceed; carries an HTTP status + detail."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


def sign_document(
    db: Session,
    *,
    file_bytes: bytes,
    filename: str,
    key_id: str,
    owner_id: str,
    signer_id: str,
) -> Document:
    """Sign ``file_bytes`` with the key identified by ``key_id``.

    ``owner_id`` is the authenticated user's id: signing is only permitted with
    a key that user owns. ``signer_id`` is their email, recorded as the
    (now authenticated) signer identity.

    Stores a document record (hash + signature, never the file) and a ``sign``
    audit entry in one transaction. The decrypted private key lives only inside
    this function.
    """
    from app.config import get_settings

    key = get_key(db, key_id)
    if key is None:
        record_audit(
            db,
            event_type="sign",
            result="KEY_NOT_FOUND",
            actor=signer_id,
            detail=f"key_id={key_id}",
        )
        db.commit()
        raise SigningError(404, f"Key '{key_id}' not found")

    if key.owner_id != owner_id:
        # Don't reveal whether the key exists to a non-owner beyond this generic
        # forbidden response; the audit log keeps the detail server-side.
        record_audit(
            db,
            event_type="sign",
            result="FORBIDDEN",
            actor=signer_id,
            detail=f"key_id={key_id} not owned by {owner_id}",
        )
        db.commit()
        raise SigningError(403, "You do not have permission to sign with this key.")

    if key.status == KeyStatus.REVOKED.value:
        record_audit(
            db,
            event_type="sign",
            result="KEY_REVOKED",
            actor=signer_id,
            detail=f"key_id={key_id} is revoked",
        )
        db.commit()
        raise SigningError(403, "This key has been revoked and can no longer sign.")

    algorithm = Algorithm(key.algorithm)
    digest = crypto.sha256_digest(file_bytes)

    # Generate the doc_id up front so it can be bound into the v2 envelope.
    doc_id = uuid.uuid4().hex

    private_pem = crypto.decrypt_private_key(
        key.encrypted_private_key, get_settings().master_key_bytes
    )
    payload = crypto.build_signing_payload(
        algorithm, key_id, digest, version=crypto.CURRENT_ENVELOPE_VERSION, doc_id=doc_id
    )
    signature = crypto.sign_payload(private_pem, payload, algorithm)
    # private_pem is a local and goes out of scope on return; never persisted/logged.

    document = Document(
        doc_id=doc_id,
        filename=filename,
        sha256_hash=digest.hex(),
        signature=signature,
        signature_version=crypto.CURRENT_ENVELOPE_VERSION,
        signer_id=signer_id,
        key_id=key_id,
    )
    db.add(document)
    db.flush()

    record_audit(
        db,
        event_type="sign",
        result="SUCCESS",
        doc_id=document.doc_id,
        actor=signer_id,
        detail=filename,
    )
    db.commit()
    db.refresh(document)
    return document
