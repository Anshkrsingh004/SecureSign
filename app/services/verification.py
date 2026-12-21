"""Verification orchestration.

Two modes:

* **Stored** — caller passes ``doc_id``; we look up the stored hash, signature,
  and key. We can report ``hash_match`` because we have the original hash.
* **Supplied** — caller passes ``key_id`` + ``signature`` (and the file). There
  is no stored hash, so ``hash_match`` is ``None``; we only report whether the
  signature verifies.

Every attempt — including not-found and failures — is written to the audit log.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app import crypto
from app.audit import record_audit
from app.crypto import Algorithm
from app.models import Document, Key
from app.schemas import IntegrityStatus, KeyStatus, VerifyResponse

_VALID_REASON = "Signature is valid; the document is authentic and unmodified."
_TAMPERED_REASON = "Document content differs from what was signed — verification failed."
_INVALID_REASON = "Signature does not verify for this document and key."
_REVOKED_NOTE = " (Note: the signing key has since been revoked.)"


def _key_status_and_reason(key: Key, reason: str) -> tuple[KeyStatus, str]:
    """Resolve a key's lifecycle status and append a note to ``reason`` if revoked.

    A revoked key does not make a valid signature invalid — the cryptography is
    unchanged — so this is reported as context alongside ``integrity_status``.
    """
    status = KeyStatus(key.status)
    if status == KeyStatus.REVOKED:
        reason = reason + _REVOKED_NOTE
    return status, reason


class VerificationError(Exception):
    """Raised for bad verification requests; carries an HTTP status + detail."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


def _classify(signature_valid: bool, hash_match: bool | None) -> tuple[IntegrityStatus, str]:
    if signature_valid:
        return IntegrityStatus.VALID, _VALID_REASON
    if hash_match is False:
        return IntegrityStatus.TAMPERED, _TAMPERED_REASON
    return IntegrityStatus.INVALID_SIGNATURE, _INVALID_REASON


def verify_document(
    db: Session,
    *,
    file_bytes: bytes,
    doc_id: str | None = None,
    key_id: str | None = None,
    signature: str | None = None,
    signature_version: str = "v1",
    bound_doc_id: str | None = None,
) -> VerifyResponse:
    """Dispatch to stored- or supplied-signature verification.

    In supplied mode the caller states the envelope ``signature_version`` (and,
    for v2, the ``bound_doc_id`` that was signed). Stored mode reads both from
    the persisted document, so old v1 signatures keep verifying unchanged.
    """
    if doc_id is not None:
        return _verify_stored(db, file_bytes, doc_id)
    if key_id is not None and signature is not None:
        return _verify_supplied(
            db, file_bytes, key_id, signature, signature_version, bound_doc_id
        )
    raise VerificationError(
        422, "Provide either 'doc_id', or both 'key_id' and 'signature'."
    )


def _verify_stored(db: Session, file_bytes: bytes, doc_id: str) -> VerifyResponse:
    document = db.get(Document, doc_id)
    if document is None:
        record_audit(
            db, event_type="verify", result=IntegrityStatus.NOT_FOUND.value,
            doc_id=doc_id, detail="document not found",
        )
        db.commit()
        return VerifyResponse(
            document_id=None, signature_valid=False, hash_match=None,
            integrity_status=IntegrityStatus.NOT_FOUND,
            reason="No document found with the given id.",
        )

    key = db.get(Key, document.key_id)
    if key is None:  # data-integrity edge case: signing key was removed
        record_audit(
            db, event_type="verify", result=IntegrityStatus.NOT_FOUND.value,
            doc_id=doc_id, detail="signing key missing",
        )
        db.commit()
        return VerifyResponse(
            document_id=doc_id, signature_valid=False, hash_match=None,
            integrity_status=IntegrityStatus.NOT_FOUND,
            reason="The signing key for this document no longer exists.",
        )

    algorithm = Algorithm(key.algorithm)
    digest = crypto.sha256_digest(file_bytes)
    hash_match = digest.hex() == document.sha256_hash
    # Rebuild the exact envelope that was signed, per the stored version.
    payload = crypto.build_signing_payload(
        algorithm,
        document.key_id,
        digest,
        version=document.signature_version,
        doc_id=document.doc_id,
    )
    signature_valid = crypto.verify_payload(
        key.public_key.encode("ascii"), payload, document.signature, algorithm
    )

    status, reason = _classify(signature_valid, hash_match)
    key_status, reason = _key_status_and_reason(key, reason)
    record_audit(
        db, event_type="verify", result=status.value, doc_id=doc_id,
        detail=f"hash_match={hash_match} key_status={key_status.value}",
    )
    db.commit()
    return VerifyResponse(
        document_id=doc_id, signature_valid=signature_valid, hash_match=hash_match,
        integrity_status=status, key_status=key_status, reason=reason,
    )


def _verify_supplied(
    db: Session,
    file_bytes: bytes,
    key_id: str,
    signature: str,
    signature_version: str,
    bound_doc_id: str | None,
) -> VerifyResponse:
    key = db.get(Key, key_id)
    if key is None:
        record_audit(
            db, event_type="verify", result=IntegrityStatus.NOT_FOUND.value,
            doc_id=None, detail=f"key_id={key_id} not found",
        )
        db.commit()
        return VerifyResponse(
            document_id=None, signature_valid=False, hash_match=None,
            integrity_status=IntegrityStatus.NOT_FOUND,
            reason="No key found with the given id.",
        )

    algorithm = Algorithm(key.algorithm)
    digest = crypto.sha256_digest(file_bytes)
    try:
        payload = crypto.build_signing_payload(
            algorithm, key_id, digest, version=signature_version, doc_id=bound_doc_id
        )
    except ValueError as exc:
        # e.g. unsupported version, or v2 without bound_doc_id.
        raise VerificationError(422, str(exc)) from exc
    signature_valid = crypto.verify_payload(
        key.public_key.encode("ascii"), payload, signature, algorithm
    )

    status = IntegrityStatus.VALID if signature_valid else IntegrityStatus.INVALID_SIGNATURE
    reason = _VALID_REASON if signature_valid else _INVALID_REASON
    key_status, reason = _key_status_and_reason(key, reason)
    record_audit(
        db, event_type="verify", result=status.value, doc_id=None,
        detail=f"key_id={key_id} key_status={key_status.value}",
    )
    db.commit()
    return VerifyResponse(
        document_id=None, signature_valid=signature_valid, hash_match=None,
        integrity_status=status, key_status=key_status, reason=reason,
    )
