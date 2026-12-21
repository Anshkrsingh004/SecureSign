"""FastAPI application entrypoint.

Wires the routers together, creates database tables on startup, and exposes
health/root endpoints. Swagger UI is served automatically at ``/docs`` and the
OpenAPI schema at ``/openapi.json``.
"""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import __version__
from app.config import get_settings
from app.database import get_db, init_db
from app.logging_config import ACCESS_LOGGER, configure_logging
from app.routers import auth, documents, keys

STATIC_DIR = Path(__file__).parent / "static"

DESCRIPTION = """
SecureSign digitally signs documents and verifies them with public-key
cryptography. It uses **detached signatures**: only a document's SHA-256 hash
and signature are stored — never the document itself. Any change to a signed
document fails verification (tamper detection).

Supported algorithms: **ECDSA P-256** and **RSA-3072 (RSA-PSS)**. Private keys
are encrypted at rest with Fernet.

**Authentication.** Register an account and log in at `/auth/token` to get a
bearer token. Creating keys and signing require authentication; you can only
sign with keys you own, and the signer identity is taken from your account —
not a caller-supplied label. Public-key fetch and verification stay open so
anyone can verify a signature independently.
"""


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    # Dev/test convenience. In production set AUTO_CREATE_TABLES=false and run
    # `alembic upgrade head` so schema changes are versioned and reviewable.
    if settings.auto_create_tables:
        init_db()
    yield


app = FastAPI(
    title="SecureSign",
    description=DESCRIPTION,
    version=__version__,
    lifespan=lifespan,
)

_access_logger = logging.getLogger(ACCESS_LOGGER)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Time each request, add an ``X-Process-Time-Ms`` header, and log it.

    Only method/path/status/duration/client are logged — never headers (which
    carry the bearer token) or bodies."""
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    response.headers["X-Process-Time-Ms"] = str(duration_ms)
    _access_logger.info(
        "request",
        extra={
            "event": "http_request",
            "method": request.method,
            "path": request.url.path,  # path only — query strings may hold data
            "status": response.status_code,
            "duration_ms": duration_ms,
            "client": request.client.host if request.client else "unknown",
        },
    )
    return response


app.include_router(auth.router)
app.include_router(keys.router)
app.include_router(documents.router)


@app.get("/health", tags=["meta"], summary="Liveness check")
def health() -> dict[str, str]:
    """Liveness: the process is up. Does not touch the database."""
    return {"status": "ok"}


@app.get("/ready", tags=["meta"], summary="Readiness check (verifies the database)")
def ready(db: Session = Depends(get_db)) -> JSONResponse:
    """Readiness: the app can serve traffic, including reaching the database.

    Returns ``503`` if the database round-trip fails, so an orchestrator can
    hold traffic until the dependency recovers."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        _access_logger.warning("readiness check failed", extra={"event": "not_ready"})
        return JSONResponse(
            status_code=503, content={"status": "not_ready", "detail": "database unavailable"}
        )
    return JSONResponse(status_code=200, content={"status": "ready"})


@app.get("/info", tags=["meta"], summary="Service metadata")
def info() -> dict[str, str]:
    return {"service": "SecureSign", "version": __version__, "docs": "/docs"}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index() -> str:
    """Serve the single-page web UI."""
    return (STATIC_DIR / "index.html").read_text(encoding="utf-8")
