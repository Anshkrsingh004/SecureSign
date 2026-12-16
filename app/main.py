"""FastAPI application entrypoint.

Wires the routers together, creates database tables on startup, and exposes
health/root endpoints. Swagger UI is served automatically at ``/docs`` and the
OpenAPI schema at ``/openapi.json``.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI

from app import __version__
from app.database import init_db
from app.routers import documents, keys

DESCRIPTION = """
SecureSign digitally signs documents and verifies them with public-key
cryptography. It uses **detached signatures**: only a document's SHA-256 hash
and signature are stored — never the document itself. Any change to a signed
document fails verification (tamper detection).

Supported algorithms: **ECDSA P-256** and **RSA-3072 (RSA-PSS)**. Private keys
are encrypted at rest with Fernet.

> **Security note:** this version does not authenticate callers. `signer_id` is
> an unverified label and the signing endpoint is unrestricted — suitable for a
> controlled demo only. Add authentication/authorization before public use.
"""


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Create tables if they don't yet exist. (Alembic migrations are future work.)
    init_db()
    yield


app = FastAPI(
    title="SecureSign",
    description=DESCRIPTION,
    version=__version__,
    lifespan=lifespan,
)

app.include_router(keys.router)
app.include_router(documents.router)


@app.get("/health", tags=["meta"], summary="Liveness check")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", tags=["meta"], summary="Service root")
def root() -> dict[str, str]:
    return {"service": "SecureSign", "version": __version__, "docs": "/docs"}
