"""Auth endpoints: register an account, log in for an access token, read self."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import get_current_user
from app.models import User
from app.ratelimit import rate_limit
from app.schemas import TokenResponse, UserCreateRequest, UserResponse
from app.security import create_access_token
from app.services import users

router = APIRouter(prefix="/auth", tags=["auth"])

# Throttle login by client IP to blunt password brute-forcing.
_login_rate_limit = rate_limit("auth", lambda s: s.rate_limit_auth)


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new account",
)
def register(payload: UserCreateRequest, db: Session = Depends(get_db)) -> UserResponse:
    try:
        user = users.create_user(db, email=payload.email, password=payload.password)
    except users.UserExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc
    return UserResponse.model_validate(user)


@router.post(
    "/token",
    response_model=TokenResponse,
    summary="Log in for an access token",
    dependencies=[Depends(_login_rate_limit)],
)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)
) -> TokenResponse:
    """OAuth2 password flow. ``username`` is the account email.

    Returns a bearer JWT on success; ``401`` on bad credentials.
    """
    user = users.authenticate_user(db, email=form_data.username, password=form_data.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    token = create_access_token(
        user_id=user.user_id,
        email=user.email,
        secret=settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
        expires_minutes=settings.access_token_expire_minutes,
    )
    return TokenResponse(
        access_token=token, expires_in=settings.access_token_expire_minutes * 60
    )


@router.get("/me", response_model=UserResponse, summary="Current authenticated account")
def me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)
