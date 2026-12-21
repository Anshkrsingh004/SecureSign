# SecureSign — Digital Document E-Signature Service

A backend REST service that digitally signs documents and verifies them using
public-key cryptography, with built-in **tamper detection**: any change to a
signed document — even a single byte — fails verification.

Built with FastAPI, SQLAlchemy, PostgreSQL, and the `cryptography` library;
containerized for Google Cloud Run. Callers authenticate with JWTs, keys are
owned per-account, and the service ships with a lightweight **single-page web
UI** (served at `/`) for driving the whole flow from a browser.

---

## Table of contents

- [How it works](#how-it-works)
- [Authentication & authorization](#authentication--authorization)
- [Security notes & limitations](#security-notes--limitations)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Local setup](#local-setup)
- [Running the service](#running-the-service)
- [Running the tests](#running-the-tests)
- [API reference](#api-reference)
- [End-to-end curl demo](#end-to-end-curl-demo)
- [The signing envelope (independent verification)](#the-signing-envelope-independent-verification)
- [Database migrations](#database-migrations)
- [Operational hardening](#operational-hardening)
- [Continuous integration](#continuous-integration)
- [Docker](#docker)
- [Deploying to Cloud Run](#deploying-to-cloud-run)
- [Future work](#future-work)

---

## How it works

**Detached signatures.** The service never stores your document. When you sign,
it computes the document's SHA-256 hash and signs it; it persists only the hash,
the signature, and some metadata. When you verify, you re-upload the document,
the service recomputes the hash, and the signature is checked against it.

**Document-content statelessness.** The service *does* keep state — users, keys,
document metadata, and an audit log live in PostgreSQL. What it never persists
is the uploaded **document content**. "Stateless" here means content-stateless,
which is the property that matters for privacy and for scaling on Cloud Run.

**Tamper detection falls out for free.** Because verification recomputes the
hash from the bytes you re-upload, changing any byte changes the hash, which
breaks the signature. There's no separate "tamper check" to implement — it's
inherent in the cryptography.

**Two algorithms.** Keys can be `ECDSA-P256` (ECDSA over NIST P-256 with
SHA-256) or `RSA-3072` (RSA-PSS with SHA-256). The algorithm is chosen at key
creation and bound into every signature (see
[the signing envelope](#the-signing-envelope-independent-verification)).

**Private keys are encrypted at rest.** A generated private key is encrypted
with [Fernet](https://cryptography.io/en/latest/fernet/) (AES-128-CBC + HMAC)
using a `MASTER_KEY` before it touches the database. The plaintext key exists
only in memory, only while signing, and is never returned or logged.

**Key lifecycle.** Keys can be **revoked** (retired so they can no longer sign;
old signatures still verify) and **rotated** (revoke a key and issue a linked
successor). Revocation is surfaced at verify time without changing the
cryptographic verdict — a signature made while the key was active stays valid.

---

## Authentication & authorization

Callers authenticate with **JWT bearer tokens**.

1. **Register** an account: `POST /auth/register` with an email and password.
   Passwords are hashed with bcrypt and never stored or logged in the clear.
2. **Log in**: `POST /auth/token` (OAuth2 password flow — `username` is the
   email) returns a signed JWT access token.
3. Send `Authorization: Bearer <token>` on protected endpoints.

**Ownership model.** Every key belongs to the account that created it. Creating
keys, signing, and reading a document's detail/audit trail all require a token,
and **you can only sign with keys you own** (otherwise `403`). The `signer_id`
recorded on a signature is the authenticated account's email — not a
caller-supplied label.

**Open by design.** Fetching a public key (`GET /keys/{id}/public`) and
verifying a signature (`POST /documents/verify`) require no authentication:
public keys are meant to be shared, and anyone should be able to verify a
signature independently.

---

## Security notes & limitations

- **Keep secrets out of the image and logs.** Private keys, decrypted PEM data,
  the `MASTER_KEY`, and the `JWT_SECRET` are never returned by the API or
  written to logs. The access log records only method/path/status/duration/
  client — never headers (which carry the bearer token) or bodies. Keep it that
  way in any code you add.
- **Secrets in production.** Inject `MASTER_KEY`, `JWT_SECRET`, and
  `DATABASE_URL` from Google Secret Manager (or equivalent) — never bake them
  into the image or commit them.
- **Master key is online.** Fernet protects keys at rest, but the service needs
  the master key in memory to sign. A KMS/HSM-backed signer (where the private
  key never leaves the HSM) is a stronger future enhancement.
- **Rate limiting is per-instance.** The built-in limiter is in-memory, so on
  Cloud Run it limits per container instance, not globally. It's a basic guard
  against bursts and brute-forcing — a true distributed quota needs a shared
  store (e.g. Redis).
- **Open registration.** Anyone can create an account. Put the service behind an
  allow-list, invite flow, or gateway if you need to restrict who can sign up.

---

## Tech stack

| Concern        | Choice                                             |
| -------------- | -------------------------------------------------- |
| Language       | Python 3.11+                                       |
| Web framework  | FastAPI (+ Uvicorn)                                |
| Crypto         | `cryptography` (ECDSA P-256, RSA-3072/PSS, Fernet) |
| Auth           | PyJWT (HS256) + bcrypt                             |
| ORM / DB       | SQLAlchemy 2.0 + PostgreSQL (psycopg 3)            |
| Migrations     | Alembic                                            |
| Validation     | Pydantic v2 / pydantic-settings                    |
| Tests          | pytest (+ httpx TestClient)                        |
| Lint / types   | ruff + mypy                                        |
| CI             | GitHub Actions (3.11 & 3.12)                       |
| Container      | Docker → Google Cloud Run                          |

---

## Project structure

```
app/
  main.py          FastAPI app, router wiring, logging/lifespan, /health, /ready
  config.py        Settings from env (DB, secrets, limits, rate limits)
  database.py      Engine, session, Base, get_db dependency
  models.py        ORM: User, Key, Document, AuditLog
  schemas.py       Pydantic request/response models
  crypto.py        Crypto core: keygen, hash, envelope (v1/v2), sign/verify, Fernet
  security.py      Password hashing (bcrypt) + JWT create/decode
  dependencies.py  get_current_user (bearer-token auth dependency)
  ratelimit.py     In-process fixed-window rate limiter
  logging_config.py  Structured JSON logging
  audit.py         Audit-log helper
  routers/         Thin HTTP layer: auth.py, keys.py, documents.py
  services/        Business logic: users.py, key_management.py, signing.py, verification.py
  static/          Single-page web UI (index.html) served at /
migrations/        Alembic environment + versioned migrations
tests/             Unit + API tests (crypto, auth, keys, lifecycle, sign/verify, audit, hardening, migrations, frontend)
.github/workflows/ CI (ruff + mypy + pytest)
Dockerfile         Cloud Run image
.env.example       Environment variables
```

---

## Local setup

```bash
# 1. Clone the repository and enter it
git clone https://github.com/Anshkrsingh004/SecureSign.git
cd SecureSign

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/Scripts/activate      # Windows (Git Bash)
# source .venv/bin/activate        # macOS / Linux

# 3. Install dependencies (dev includes test + lint tooling)
pip install -r requirements-dev.txt

# 4. Configure environment
cp .env.example .env
# Generate a Fernet master key:
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# Generate a JWT secret:
python -c "import secrets; print(secrets.token_urlsafe(32))"
# Paste both into .env as MASTER_KEY and JWT_SECRET.
```

> **Cloning over SSH** (if you've set up SSH keys with GitHub) uses
> `git clone git@github.com:Anshkrsingh004/SecureSign.git` instead. You'll need
> [Python 3.11+](https://www.python.org/downloads/) and Git installed first.

For a quick local run without Postgres, set this in `.env` (dev only — production
must use Postgres):

```
DATABASE_URL=sqlite+pysqlite:///./dev.db
```

---

## Running the service

```bash
uvicorn app.main:app --reload --port 8080
```

- **Web UI: <http://localhost:8080/>** — create an account, generate/rotate/revoke
  keys, sign, verify (watch VALID → TAMPERED), and page the audit trail.
- Swagger UI: <http://localhost:8080/docs> — click **Authorize** and paste a
  token from `/auth/token` to call protected endpoints.
- OpenAPI JSON: <http://localhost:8080/openapi.json>
- Liveness: <http://localhost:8080/health> · Readiness: <http://localhost:8080/ready>
- Service metadata: <http://localhost:8080/info>

---

## Running the tests

```bash
pytest          # tests
ruff check .    # lint
mypy app        # type-check
```

Tests default to an in-memory SQLite database, so no external database is
required. To run them against real Postgres instead, set `TEST_DATABASE_URL`:

```bash
TEST_DATABASE_URL="postgresql://user:pass@host/db?sslmode=require" pytest
```

The suite covers both algorithms, the tamper case, envelope v1/v2 (including v1
back-compat), authentication and key ownership, key revocation/rotation, the
audit trail (incl. failed verifications and pagination), rate limiting,
readiness, structured logging, and that migrations build the expected schema.

---

## API reference

| Method | Path                    | Auth | Description                                        |
| ------ | ----------------------- | ---- | -------------------------------------------------- |
| GET    | `/`                     | —    | Single-page web UI                                 |
| POST   | `/auth/register`        | —    | Create an account                                  |
| POST   | `/auth/token`           | —    | Log in; returns a JWT access token                 |
| GET    | `/auth/me`              | ✔    | The current authenticated account                  |
| POST   | `/keys`                 | ✔    | Generate a keypair you own; returns `key_id` + PEM |
| GET    | `/keys`                 | ✔    | List the keys you own                              |
| GET    | `/keys/{id}`            | ✔    | Metadata for a key you own                         |
| GET    | `/keys/{id}/public`     | —    | Fetch a public key (for independent verification)  |
| POST   | `/keys/{id}/revoke`     | ✔    | Revoke a key (409 if already revoked)              |
| POST   | `/keys/{id}/rotate`     | ✔    | Revoke and issue a successor key                   |
| POST   | `/documents/sign`       | ✔    | Sign an uploaded file with a `key_id` you own      |
| POST   | `/documents/verify`     | —    | Verify a file by `doc_id`, or `key_id` + signature |
| GET    | `/documents/{id}`       | ✔    | Metadata, signature, and paged audit trail (owner) |
| GET    | `/health`               | —    | Liveness check                                     |
| GET    | `/ready`                | —    | Readiness check (verifies the database)            |
| GET    | `/info`                 | —    | Service metadata (name, version)                   |

**Verify response shape:**

```jsonc
{
  "document_id": "…" | null,         // set in stored (doc_id) mode
  "signature_valid": true | false,   // does the cryptographic signature check out?
  "hash_match": true | false | null, // null when there's no stored hash to compare
  "integrity_status": "VALID" | "TAMPERED" | "INVALID_SIGNATURE" | "NOT_FOUND",
  "key_status": "active" | "revoked" | null,  // lifecycle context; does NOT change the verdict
  "reason": "human-readable explanation"
}
```

- `VALID` — signature verifies.
- `TAMPERED` — signature fails **and** the uploaded bytes no longer match the
  stored hash (the document content changed).
- `INVALID_SIGNATURE` — signature fails for another reason (e.g. wrong key).
- `NOT_FOUND` — the referenced document or key doesn't exist.

For **supplied-signature mode** (`key_id` + `signature`), pass
`signature_version` (`v1` or `v2`, default `v1`) and — for `v2` — the
`bound_doc_id` that was signed into the envelope.

---

## End-to-end curl demo

Creates an account, signs a file, verifies it (VALID), tampers with the file,
verifies again (TAMPERED), and reads the audit trail. Assumes the service is
running on `localhost:8080` and uses [`jq`](https://jqlang.github.io/jq/).

```bash
BASE=http://localhost:8080
echo "This agreement is binding." > contract.txt

# 1) Register + log in
curl -s -X POST $BASE/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"demo@example.com","password":"password123"}'
TOKEN=$(curl -s -X POST $BASE/auth/token \
  -d "username=demo@example.com&password=password123" | jq -r .access_token)

# 2) Create an ECDSA key
KEY_ID=$(curl -s -X POST $BASE/keys \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"algorithm":"ECDSA-P256"}' | jq -r .key_id)

# 3) Sign the document
DOC_ID=$(curl -s -X POST $BASE/documents/sign \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@contract.txt" -F "key_id=$KEY_ID" | jq -r .doc_id)

# 4) Verify the untouched document -> VALID (verifying needs no token)
curl -s -X POST $BASE/documents/verify \
  -F "file=@contract.txt" -F "doc_id=$DOC_ID" | jq

# 5) Tamper, then verify -> TAMPERED
echo "This agreement is NOT binding." > contract.txt
curl -s -X POST $BASE/documents/verify \
  -F "file=@contract.txt" -F "doc_id=$DOC_ID" | jq

# 6) Inspect metadata + audit trail
curl -s -H "Authorization: Bearer $TOKEN" $BASE/documents/$DOC_ID | jq
```

> On Windows PowerShell, `curl` is an alias for `Invoke-WebRequest` with
> different syntax. Use `curl.exe` explicitly, or drive the API from `/docs`.

---

## The signing envelope (independent verification)

SecureSign does not sign the raw document hash directly. It signs a canonical,
versioned **envelope** that binds the algorithm and key id alongside the digest.
This provides domain separation and prevents a signature from being reinterpreted
under a different key or algorithm.

```
v1:  b"SecureSign:v1" \x00 <algorithm> \x00 <key_id> \x00 <sha256(document)>
v2:  b"SecureSign:v2" \x00 <algorithm> \x00 <key_id> \x00 <doc_id> \x00 <sha256(document)>
```

- `\x00` is a single NUL byte separator.
- `<algorithm>` is the ASCII string `ECDSA-P256` or `RSA-3072`.
- `<key_id>` / `<doc_id>` are the UTF-8 ids.
- `<sha256(document)>` is the raw 32-byte digest (not hex).

New signatures use **v2**, which additionally binds the `doc_id` so a signature
can't be replayed against a different document record. Verification is
version-aware: stored documents are verified under the version they were signed
with, so existing **v1** signatures keep verifying unchanged.

The envelope is signed with:

- **ECDSA-P256** → ECDSA(SHA-256) over the payload.
- **RSA-3072** → RSA-PSS(MGF1-SHA-256, max salt length), SHA-256, over the payload.

Because the format is public, a third party can verify a SecureSign signature
**offline** using only the public key (from `GET /keys/{id}/public`), the
`algorithm`, the `key_id`, the `doc_id` (for v2), and the document. The web UI's
**Download verification bundle** button exports exactly these fields as JSON.

---

## Database migrations

Schema is managed with **Alembic**. In production, set `AUTO_CREATE_TABLES=false`
and apply migrations explicitly:

```bash
alembic upgrade head
```

Locally (and in tests) `AUTO_CREATE_TABLES` defaults to `true`, so the app
creates tables with `create_all` on startup for convenience. To create a new
migration after changing a model:

```bash
alembic revision --autogenerate -m "describe the change"
```

`migrations/env.py` resolves the database URL from `DATABASE_URL` (normalized to
the psycopg driver), so migrations target the same database the app uses.

---

## Operational hardening

- **Readiness vs. liveness.** `/health` reports only that the process is up;
  `/ready` runs `SELECT 1` and returns `503` if the database is unreachable, so
  an orchestrator can hold traffic until the dependency recovers.
- **Rate limiting.** Login, sign, and verify are rate-limited per client IP
  (configurable via `RATE_LIMIT_*`); over the limit returns `429` with a
  `Retry-After` header. In-memory, so per-instance — see
  [limitations](#security-notes--limitations).
- **Structured logging.** One JSON object per request to stdout (method, path,
  status, duration, client), ready for Cloud Logging. Secrets and headers are
  never logged. Every response carries an `X-Process-Time-Ms` header.

---

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull request,
on Python 3.11 and 3.12:

```
ruff check .   →   mypy app   →   pytest
```

---

## Docker

```bash
# Build
docker build -t securesign .

# Run (supply secrets via env; SQLite shown here for a quick local check)
docker run --rm -p 8080:8080 \
  -e DATABASE_URL="sqlite+pysqlite:///./dev.db" \
  -e MASTER_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')" \
  -e JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" \
  securesign
```

Then open <http://localhost:8080/>. The container binds to `$PORT`
(defaults to 8080), which is exactly what Cloud Run expects.

---

## Deploying to Cloud Run

Store secrets in Secret Manager, then deploy straight from source:

```bash
# One-time: create secrets
printf '%s' "postgresql://USER:PASS@HOST/DB?sslmode=require" \
  | gcloud secrets create securesign-database-url --data-file=-
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" \
  | gcloud secrets create securesign-master-key --data-file=-
python -c "import secrets; print(secrets.token_urlsafe(32))" \
  | gcloud secrets create securesign-jwt-secret --data-file=-

# Apply migrations against the production database, then deploy
AUTO_CREATE_TABLES=false DATABASE_URL="postgresql://…" alembic upgrade head

gcloud run deploy securesign \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars "AUTO_CREATE_TABLES=false" \
  --set-secrets "DATABASE_URL=securesign-database-url:latest,MASTER_KEY=securesign-master-key:latest,JWT_SECRET=securesign-jwt-secret:latest"
```

Point `DATABASE_URL` at your Neon database (with `?sslmode=require`). Because the
service is content-stateless, Cloud Run can scale it to zero and back up freely —
no document data lives on the instance.

> `--allow-unauthenticated` exposes the API publicly, but callers still need an
> account and token to create keys or sign. Registration is open by default — put
> the service behind a gateway or allow-list if you need to restrict sign-ups.

---

## Future work

- **KMS/HSM-backed signing** so private keys never leave a hardware boundary
  (the master key is currently online in memory).
- **Distributed rate limiting** backed by a shared store (e.g. Redis) instead of
  the per-instance in-memory limiter.
- Refresh tokens / token revocation, and configurable account roles.
- Invite-only registration or SSO.
