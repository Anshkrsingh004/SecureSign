"""User lifecycle: registration (with password hashing) and authentication."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import security
from app.models import User


class UserExistsError(Exception):
    """Raised when registering an email that is already taken."""


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalars(select(User).where(User.email == email)).first()


def create_user(db: Session, *, email: str, password: str) -> User:
    """Create a user with a hashed password.

    The plaintext password is used only to compute the hash and is never
    stored or logged. Raises :class:`UserExistsError` if the email is taken.
    """
    email = email.strip().lower()
    if get_user_by_email(db, email) is not None:
        raise UserExistsError(email)

    user = User(email=email, password_hash=security.hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(db: Session, *, email: str, password: str) -> User | None:
    """Return the user if the email exists and the password matches, else ``None``.

    Always runs a hash comparison, even when the user doesn't exist, to avoid
    leaking account existence through response timing.
    """
    user = get_user_by_email(db, email.strip().lower())
    if user is None:
        # Compare against a dummy hash so timing doesn't reveal whether the
        # account exists. The result is discarded.
        security.verify_password(password, _DUMMY_HASH)
        return None
    if not security.verify_password(password, user.password_hash):
        return None
    return user


# A pre-computed bcrypt hash of a throwaway value, used only to equalize timing
# in :func:`authenticate_user` when the account doesn't exist.
_DUMMY_HASH = security.hash_password("timing-equalizer-not-a-real-password")
