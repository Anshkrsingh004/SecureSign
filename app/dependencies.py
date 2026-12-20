"""Shared FastAPI dependencies for authentication.

``get_current_user`` extracts the bearer token, validates it, loads the user,
and hands the resolved :class:`~app.models.User` to the endpoint. Any failure
(missing/expired/invalid token, or a user that no longer exists) becomes a
single ``401`` with a ``WWW-Authenticate: Bearer`` header.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User
from app.security import TokenError, decode_access_token

# tokenUrl powers the "Authorize" button in Swagger UI (/docs).
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")

_CREDENTIALS_EXCEPTION = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    settings = get_settings()
    try:
        claims = decode_access_token(
            token, secret=settings.jwt_secret, algorithm=settings.jwt_algorithm
        )
    except TokenError as exc:
        raise _CREDENTIALS_EXCEPTION from exc

    user_id = claims.get("sub")
    if not user_id:
        raise _CREDENTIALS_EXCEPTION

    user = db.get(User, user_id)
    if user is None:
        raise _CREDENTIALS_EXCEPTION
    return user
