"""Signing orchestration: hash -> load key -> decrypt -> sign -> persist -> audit."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app import crypto
from app.audit import record_audit
from app.crypto import Algorithm
from app.models import Document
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
    signer_id: str,
) -> Document:
    """Sign ``file_bytes`` with the key identified by ``key_id``.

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

    algorithm = Algorithm(key.algorithm)
    digest = crypto.sha256_digest(file_bytes)

    private_pem = crypto.decrypt_private_key(
        key.encrypted_private_key, get_settings().master_key_bytes
    )
    payload = crypto.build_signing_payload(algorithm, key_id, digest)
    signature = crypto.sign_payload(private_pem, payload, algorithm)
    # private_pem is a local and goes out of scope on return; never persisted/logged.

    document = Document(
        filename=filename,
        sha256_hash=digest.hex(),
        signature=signature,
        signature_version=crypto.ENVELOPE_VERSION,
        signer_id=signer_id,
        key_id=key_id,
    )
    db.add(document)
    db.flush()  # populate document.doc_id before we reference it in the audit row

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
