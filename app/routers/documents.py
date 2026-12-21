"""Document endpoints: sign, verify, and fetch detail + audit trail."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import get_current_user
from app.models import AuditLog, Document, User
from app.ratelimit import rate_limit
from app.schemas import (
    AuditEntry,
    DocumentDetailResponse,
    SignResponse,
    VerifyResponse,
)
from app.services import signing, verification

router = APIRouter(prefix="/documents", tags=["documents"])

_CHUNK_SIZE = 64 * 1024

_sign_rate_limit = rate_limit("sign", lambda s: s.rate_limit_sign)
_verify_rate_limit = rate_limit("verify", lambda s: s.rate_limit_verify)


async def _read_upload_limited(file: UploadFile, max_size: int) -> bytes:
    """Read an upload in chunks, raising HTTP 413 if it exceeds ``max_size``.

    Counting bytes as we read is robust against a spoofed Content-Length header.
    """
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_size:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds the maximum allowed size of {max_size} bytes.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post(
    "/sign",
    response_model=SignResponse,
    summary="Sign an uploaded document",
    dependencies=[Depends(_sign_rate_limit)],
)
async def sign_document(
    file: UploadFile = File(..., description="The document to sign."),
    key_id: str = Form(..., description="Id of the key to sign with (must be owned by you)."),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SignResponse:
    data = await _read_upload_limited(file, get_settings().max_upload_size)
    if not data:
        raise HTTPException(status_code=422, detail="Uploaded document is empty.")

    try:
        document = signing.sign_document(
            db,
            file_bytes=data,
            filename=file.filename or "unnamed",
            key_id=key_id,
            owner_id=current_user.user_id,
            # The signer identity is now authenticated, not a caller-supplied label.
            signer_id=current_user.email,
        )
    except signing.SigningError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    return SignResponse(
        doc_id=document.doc_id,
        filename=document.filename,
        sha256_hash=document.sha256_hash,
        signature=document.signature,
        signature_version=document.signature_version,
        algorithm=document.key.algorithm,
        key_id=document.key_id,
        signer_id=document.signer_id,
        signed_at=document.signed_at,
    )


@router.post(
    "/verify",
    response_model=VerifyResponse,
    summary="Verify a document's signature",
    dependencies=[Depends(_verify_rate_limit)],
)
async def verify_document(
    file: UploadFile = File(..., description="The document to verify."),
    doc_id: str | None = Form(None, description="Verify against a stored document."),
    key_id: str | None = Form(None, description="Verify with this key (supplied-signature mode)."),
    signature: str | None = Form(None, description="Base64 signature (supplied-signature mode)."),
    signature_version: str = Form(
        "v1", description="Envelope version for supplied-signature mode (v1 or v2)."
    ),
    bound_doc_id: str | None = Form(
        None, description="doc_id bound into a v2 envelope (supplied-signature mode)."
    ),
    db: Session = Depends(get_db),
) -> VerifyResponse:
    data = await _read_upload_limited(file, get_settings().max_upload_size)
    if not data:
        raise HTTPException(status_code=422, detail="Uploaded document is empty.")

    try:
        return verification.verify_document(
            db,
            file_bytes=data,
            doc_id=doc_id,
            key_id=key_id,
            signature=signature,
            signature_version=signature_version,
            bound_doc_id=bound_doc_id,
        )
    except verification.VerificationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get(
    "/{doc_id}",
    response_model=DocumentDetailResponse,
    summary="Get document metadata, signature, and audit trail",
)
def get_document(
    doc_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    audit_limit: int = Query(50, ge=1, le=200, description="Max audit entries to return."),
    audit_offset: int = Query(0, ge=0, description="Audit entries to skip (pagination)."),
) -> DocumentDetailResponse:
    document = db.get(Document, doc_id)
    if document is None:
        raise HTTPException(status_code=404, detail=f"Document '{doc_id}' not found")

    # A document belongs to whoever owns the key it was signed with.
    if document.key.owner_id != current_user.user_id:
        raise HTTPException(status_code=404, detail=f"Document '{doc_id}' not found")

    audit_total = db.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.doc_id == doc_id)
    )
    audit_rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.doc_id == doc_id)
        .order_by(AuditLog.timestamp, AuditLog.event_id)
        .offset(audit_offset)
        .limit(audit_limit)
    ).all()

    return DocumentDetailResponse(
        doc_id=document.doc_id,
        filename=document.filename,
        sha256_hash=document.sha256_hash,
        signature=document.signature,
        signature_version=document.signature_version,
        algorithm=document.key.algorithm,
        key_id=document.key_id,
        signer_id=document.signer_id,
        signed_at=document.signed_at,
        audit_trail=[AuditEntry.model_validate(row) for row in audit_rows],
        audit_total=audit_total or 0,
    )
