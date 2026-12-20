"""Authentication primitives: password hashing and JWT access tokens.

Like :mod:`app.crypto`, this module is deliberately free of FastAPI and database
imports so it can be unit-tested in isolation.

**Passwords** are hashed with bcrypt. bcrypt silently truncates inputs at 72
bytes and stops at the first NUL byte, so we don't feed it the raw password:
instead we SHA-256 the password and base64-encode the digest first. That yields
a fixed 44-byte, NUL-free input, so arbitrarily long passwords are fully
accounted for with no surprising truncation.

**Access tokens** are JWTs signed with HMAC (HS256) using ``JWT_SECRET``. The
token carries the user id (``sub``), the email, and an expiry (``exp``).

SECURITY: never log a plaintext password, a password hash, or the JWT secret.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #
def _prehash(password: str) -> bytes:
    """Map a password to a fixed-length, NUL-free input for bcrypt.

    SHA-256 → base64 gives 44 ASCII bytes regardless of password length, so
    bcrypt's 72-byte cap and NUL-termination never silently drop characters.
    """
    return base64.b64encode(hashlib.sha256(password.encode("utf-8")).digest())


def hash_password(password: str) -> str:
    """Return a bcrypt hash of ``password`` as an ASCII string, ready to store."""
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    """Return ``True`` iff ``password`` matches the stored bcrypt ``password_hash``."""
    try:
        return bcrypt.checkpw(_prehash(password), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        # Malformed stored hash — treat as a non-match rather than raising.
        return False


# --------------------------------------------------------------------------- #
# JWT access tokens
# --------------------------------------------------------------------------- #
def create_access_token(
    *,
    user_id: str,
    email: str,
    secret: str,
    algorithm: str = "HS256",
    expires_minutes: int = 30,
) -> str:
    """Create a signed JWT access token for a user."""
    now = datetime.now(timezone.utc)
    claims = {
        "sub": user_id,
        "email": email,
        "iat": now,
        "exp": now + timedelta(minutes=expires_minutes),
    }
    return jwt.encode(claims, secret, algorithm=algorithm)


class TokenError(Exception):
    """Raised when an access token is missing, expired, or invalid."""


def decode_access_token(token: str, *, secret: str, algorithm: str = "HS256") -> dict:
    """Decode and validate a JWT access token, returning its claims.

    Raises :class:`TokenError` for any problem (expired, bad signature,
    malformed) so callers can map it to a single 401 response.
    """
    try:
        return jwt.decode(token, secret, algorithms=[algorithm])
    except jwt.PyJWTError as exc:  # expired, invalid signature, malformed, …
        raise TokenError(str(exc)) from exc
