"""Key endpoints: generate a keypair, fetch a public key."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import User
from app.schemas import KeyCreateRequest, KeyCreateResponse, PublicKeyResponse
from app.services import key_management

router = APIRouter(prefix="/keys", tags=["keys"])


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
    "/{key_id}/public",
    response_model=PublicKeyResponse,
    summary="Fetch a public key for independent verification",
)
def get_public_key(key_id: str, db: Session = Depends(get_db)) -> PublicKeyResponse:
    key = key_management.get_key(db, key_id)
    if key is None:
        raise HTTPException(status_code=404, detail=f"Key '{key_id}' not found")
    return PublicKeyResponse(
        key_id=key.key_id, algorithm=key.algorithm, public_key=key.public_key
    )
