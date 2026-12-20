"""Key endpoints: generate a keypair, fetch a public key."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import User
from app.schemas import (
    KeyCreateRequest,
    KeyCreateResponse,
    KeyMetadataResponse,
    PublicKeyResponse,
)
from app.services import key_management

router = APIRouter(prefix="/keys", tags=["keys"])


def _owned_key_or_404(db: Session, key_id: str, user: User):
    """Load a key the user owns, or raise 404 (also for keys owned by others)."""
    key = key_management.get_owned_key(db, key_id, user.user_id)
    if key is None:
        raise HTTPException(status_code=404, detail=f"Key '{key_id}' not found")
    return key


@router.post(
    "",
    response_model=KeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a new signing keypair",
)
def create_key(
    payload: KeyCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> KeyCreateResponse:
    """Generate a keypair owned by the authenticated user and return its id +
    public key. The private key is encrypted at rest and never leaves the server."""
    key = key_management.create_key(db, payload.algorithm, owner_id=current_user.user_id)
    return KeyCreateResponse(
        key_id=key.key_id,
        algorithm=key.algorithm,
        public_key=key.public_key,
        created_at=key.created_at,
    )


@router.get(
    "",
    response_model=list[KeyMetadataResponse],
    summary="List the keys you own",
)
def list_keys(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[KeyMetadataResponse]:
    keys = key_management.list_keys(db, current_user.user_id)
    return [KeyMetadataResponse.model_validate(k) for k in keys]


@router.get(
    "/{key_id}/public",
    response_model=PublicKeyResponse,
    summary="Fetch a public key for independent verification",
)
def get_public_key(key_id: str, db: Session = Depends(get_db)) -> PublicKeyResponse:
    # Public on purpose: public keys are meant to be shared, and old signatures
    # must stay verifiable even after a key is revoked.
    key = key_management.get_key(db, key_id)
    if key is None:
        raise HTTPException(status_code=404, detail=f"Key '{key_id}' not found")
    return PublicKeyResponse(
        key_id=key.key_id, algorithm=key.algorithm, public_key=key.public_key
    )


@router.get(
    "/{key_id}",
    response_model=KeyMetadataResponse,
    summary="Get metadata for a key you own",
)
def get_key_metadata(
    key_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> KeyMetadataResponse:
    key = _owned_key_or_404(db, key_id, current_user)
    return KeyMetadataResponse.model_validate(key)


@router.post(
    "/{key_id}/revoke",
    response_model=KeyMetadataResponse,
    summary="Revoke a key so it can no longer sign",
)
def revoke_key(
    key_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> KeyMetadataResponse:
    key = _owned_key_or_404(db, key_id, current_user)
    try:
        key = key_management.revoke_key(db, key)
    except key_management.KeyAlreadyRevokedError as exc:
        raise HTTPException(status_code=409, detail="Key is already revoked.") from exc
    return KeyMetadataResponse.model_validate(key)


@router.post(
    "/{key_id}/rotate",
    response_model=KeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Rotate a key: revoke it and issue a successor",
)
def rotate_key(
    key_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> KeyCreateResponse:
    key = _owned_key_or_404(db, key_id, current_user)
    try:
        successor = key_management.rotate_key(db, key)
    except key_management.KeyAlreadyRevokedError as exc:
        raise HTTPException(
            status_code=409, detail="Key is already revoked and cannot be rotated."
        ) from exc
    return KeyCreateResponse(
        key_id=successor.key_id,
        algorithm=successor.algorithm,
        public_key=successor.public_key,
        created_at=successor.created_at,
    )
