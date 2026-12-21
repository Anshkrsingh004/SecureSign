"""Application configuration, loaded from environment variables.

Settings come from real environment variables or a local ``.env`` file (handy
for development; never commit a real ``.env``). In production on Cloud Run,
``DATABASE_URL`` and ``MASTER_KEY`` are injected from Google Secret Manager.

The ``MASTER_KEY`` is validated at load time so the service fails fast at
startup with a clear message rather than exploding on the first signing request.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.crypto import is_valid_master_key

#: Default maximum upload size: 10 MiB.
DEFAULT_MAX_UPLOAD_SIZE = 10 * 1024 * 1024


class Settings(BaseSettings):
    """Typed settings parsed from the environment.

    Field names map case-insensitively to env vars, so ``database_url`` is read
    from ``DATABASE_URL``, etc.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # SQLAlchemy connection URL. Postgres in production (Neon), e.g.
    # postgresql://user:pass@host/db?sslmode=require
    database_url: str

    # Fernet key (url-safe base64, 32 bytes) used to encrypt private keys at rest.
    master_key: str

    # Hard cap on uploaded file size, in bytes.
    max_upload_size: int = DEFAULT_MAX_UPLOAD_SIZE

    # --- Auth / JWT ---------------------------------------------------------
    # Secret used to sign JWT access tokens (HMAC). REQUIRED — like MASTER_KEY,
    # inject it from Secret Manager in production and never commit a real value.
    jwt_secret: str

    # HMAC algorithm for JWTs. HS256 is the standard symmetric choice.
    jwt_algorithm: str = "HS256"

    # How long an issued access token stays valid, in minutes.
    access_token_expire_minutes: int = 30

    # --- Hardening ----------------------------------------------------------
    # Log level for the structured application logger.
    log_level: str = "INFO"

    # Rate limiting. Limits are "requests per window" per client IP, per scope.
    # Disable in tests. Note: the limiter is per-process (per Cloud Run
    # instance), so it's a basic guard, not a distributed quota.
    rate_limit_enabled: bool = True
    rate_limit_window_seconds: int = 60
    rate_limit_auth: int = 10  # login attempts / window / IP
    rate_limit_sign: int = 60  # sign requests / window / IP
    rate_limit_verify: int = 120  # verify requests / window / IP

    # Create tables on startup with SQLAlchemy create_all. Convenient for local
    # dev and tests. In production set this False and manage the schema with
    # `alembic upgrade head` so changes are versioned and reviewable.
    auto_create_tables: bool = True

    @field_validator("jwt_secret")
    @classmethod
    def _validate_jwt_secret(cls, value: str) -> str:
        if len(value) < 16:
            raise ValueError(
                "JWT_SECRET must be at least 16 characters. Generate one with:\n"
                '  python -c "import secrets; print(secrets.token_urlsafe(32))"'
            )
        return value

    @field_validator("master_key")
    @classmethod
    def _validate_master_key(cls, value: str) -> str:
        if not is_valid_master_key(value.encode()):
            raise ValueError(
                "MASTER_KEY is not a valid Fernet key. Generate one with:\n"
                '  python -c "from cryptography.fernet import Fernet; '
                'print(Fernet.generate_key().decode())"'
            )
        return value

    @property
    def master_key_bytes(self) -> bytes:
        """The master key as the raw bytes Fernet expects."""
        return self.master_key.encode()


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance (parsed once per process)."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
