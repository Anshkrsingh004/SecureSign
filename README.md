# SecureSign — Digital Document E-Signature Service

A backend REST service that digitally signs documents and verifies them using
public-key cryptography, with built-in **tamper detection**: any change to a
signed document — even a single byte — fails verification.

Built with FastAPI, SQLAlchemy, PostgreSQL, and the `cryptography` library;
containerized for Google Cloud Run. Ships with a lightweight **single-page web UI**
(served at `/`) for driving the whole flow from a browser.

---

## Table of contents

- [How it works](#how-it-works)
- [Security notes & limitations](#security-notes--limitations)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Local setup](#local-setup)
- [Running the service](#running-the-service)
- [Running the tests](#running-the-tests)
- [API reference](#api-reference)
- [End-to-end curl demo](#end-to-end-curl-demo)
- [The signing envelope (independent verification)](#the-signing-envelope-independent-verification)
- [Docker](#docker)
- [Deploying to Cloud Run](#deploying-to-cloud-run)
- [Future work](#future-work)

---

## How it works

**Detached signatures.** The service never stores your document. When you sign,
it computes the document's SHA-256 hash and signs it; it persists only the hash,
the signature, and some metadata. When you verify, you re-upload the document,
the service recomputes the hash, and the signature is checked against it.

**Document-content statelessness.** The service *does* keep state — keys,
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

---

## Security notes & limitations

> **This version does not authenticate callers.** It is suitable as a
> controlled, local demo — **not** for public deployment as-is.

- **Unauthenticated signing.** The sign endpoint loads a private key by
  `key_id` with no authorization check. Anyone who learns a `key_id` could
  request signatures with that key. **Before deploying publicly, add
  authentication/authorization to restrict signing.** (JWT auth is planned —
  see [Future work](#future-work).)
- **`signer_id` is an unverified label**, not an authenticated identity. A
  client can send any value; it proves nothing about who actually signed. The
  service makes **no non-repudiation or legal-identity claims**.
- **Never log or expose secrets.** Private keys, decrypted PEM data, and the
  `MASTER_KEY` are never returned by the API or written to logs. Keep it that
  way in any code you add.
- **Secrets in production.** Inject `MASTER_KEY` and `DATABASE_URL` from Google
  Secret Manager (or equivalent) — never bake them into the image or commit them.
- **Master key is online.** Fernet protects keys at rest, but the service needs
  the master key in memory to sign. A KMS/HSM-backed signer (where the private
  key never leaves the HSM) is a stronger future enhancement.

---

## Tech stack

| Concern        | Choice                                             |
| -------------- | -------------------------------------------------- |
| Language       | Python 3.11+                                       |
| Web framework  | FastAPI (+ Uvicorn)                                |
| Crypto         | `cryptography` (ECDSA P-256, RSA-3072/PSS, Fernet) |
| ORM / DB       | SQLAlchemy 2.0 + PostgreSQL (psycopg 3)            |
| Validation     | Pydantic v2 / pydantic-settings                    |
| Tests          | pytest (+ httpx TestClient)                        |
| Container      | Docker → Google Cloud Run                          |

---

## Project structure

```
app/
  main.py          FastAPI app, router wiring, startup, /health
  config.py        Settings from env (DATABASE_URL, MASTER_KEY, MAX_UPLOAD_SIZE)
  database.py      Engine, session, Base, get_db dependency
  models.py        ORM: Key, Document, AuditLog
  schemas.py       Pydantic request/response models
  crypto.py        Crypto core: keygen, hash, envelope, sign/verify, Fernet
  audit.py         Audit-log helper
  routers/         Thin HTTP layer: keys.py, documents.py
  services/        Business logic: key_management.py, signing.py, verification.py
  static/          Single-page web UI (index.html) served at /
tests/             Unit + API tests (crypto, keys, sign/verify, audit, frontend)
Dockerfile         Cloud Run image
.env.example       Required environment variables
```

---

## Local setup

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/Scripts/activate      # Windows (Git Bash)
# source .venv/bin/activate        # macOS / Linux

# 2. Install dependencies (dev includes test tooling)
pip install -r requirements-dev.txt

# 3. Configure environment
cp .env.example .env
# Generate a master key and paste it into .env as MASTER_KEY:
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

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

- **Web UI: <http://localhost:8080/>** — a single-page app to generate keys, sign,
  verify (watch VALID → TAMPERED), and inspect the audit trail.
- Swagger UI: <http://localhost:8080/docs>
- OpenAPI JSON: <http://localhost:8080/openapi.json>
- Health check: <http://localhost:8080/health>
- Service metadata: <http://localhost:8080/info>

---

## Running the tests

```bash
pytest
```

Tests default to an in-memory SQLite database, so no external database is
required. To run them against real Postgres instead, set `TEST_DATABASE_URL`:

```bash
TEST_DATABASE_URL="postgresql://user:pass@host/db?sslmode=require" pytest
```

The suite covers both algorithms, the tamper case (modify bytes → verification
fails), input validation (empty / oversized uploads), and the audit trail
(including that failed verifications are recorded).

---

## API reference

| Method | Path                    | Description                                        |
| ------ | ----------------------- | -------------------------------------------------- |
| GET    | `/`                     | Single-page web UI                                 |
| POST   | `/keys`                 | Generate a keypair; returns `key_id` + public PEM  |
| GET    | `/keys/{id}/public`     | Fetch a public key (for independent verification)  |
| POST   | `/documents/sign`       | Sign an uploaded file with a `key_id`              |
| POST   | `/documents/verify`     | Verify a file by `doc_id`, or `key_id` + signature |
| GET    | `/documents/{id}`       | Metadata, signature, and audit trail               |
| GET    | `/health`               | Liveness check                                     |
| GET    | `/info`                 | Service metadata (name, version)                   |

**Verify response shape:**

```jsonc
{
  "document_id": "…" | null,         // set in stored (doc_id) mode
  "signature_valid": true | false,   // does the cryptographic signature check out?
  "hash_match": true | false | null, // null when there's no stored hash to compare
  "integrity_status": "VALID" | "TAMPERED" | "INVALID_SIGNATURE" | "NOT_FOUND",
  "reason": "human-readable explanation"
}
```

- `VALID` — signature verifies.
- `TAMPERED` — signature fails **and** the uploaded bytes no longer match the
  stored hash (the document content changed).
- `INVALID_SIGNATURE` — signature fails for another reason (e.g. wrong key).
- `NOT_FOUND` — the referenced document or key doesn't exist.

---

## End-to-end curl demo

The flow below creates a key, signs a file, verifies it (VALID), tampers with
the file, verifies again (TAMPERED), and reads the audit trail. Assumes the
service is running on `localhost:8080` and uses [`jq`](https://jqlang.github.io/jq/)
to extract ids.

```bash
BASE=http://localhost:8080

# A sample document
echo "This agreement is binding." > contract.txt

# 1) Create an ECDSA key
KEY_ID=$(curl -s -X POST $BASE/keys \
  -H "Content-Type: application/json" \
  -d '{"algorithm":"ECDSA-P256"}' | jq -r .key_id)
echo "key_id=$KEY_ID"

# 2) Sign the document
DOC_ID=$(curl -s -X POST $BASE/documents/sign \
  -F "file=@contract.txt" \
  -F "key_id=$KEY_ID" | jq -r .doc_id)
echo "doc_id=$DOC_ID"

# 3) Verify the untouched document -> VALID
curl -s -X POST $BASE/documents/verify \
  -F "file=@contract.txt" \
  -F "doc_id=$DOC_ID" | jq

# 4) Tamper with the document, then verify -> TAMPERED
echo "This agreement is NOT binding." > contract.txt
curl -s -X POST $BASE/documents/verify \
  -F "file=@contract.txt" \
  -F "doc_id=$DOC_ID" | jq

# 5) Inspect metadata + audit trail
curl -s $BASE/documents/$DOC_ID | jq
```

> On Windows PowerShell, `curl` is an alias for `Invoke-WebRequest` with
> different syntax. Use `curl.exe` explicitly (same flags as above), or just
> drive the API from the Swagger UI at `/docs`.

---

## The signing envelope (independent verification)

SecureSign does not sign the raw document hash directly. It signs a canonical,
versioned **envelope** that binds the algorithm and key id alongside the digest.
This provides domain separation and prevents a signature from being reinterpreted
under a different key or algorithm.

```
payload = b"SecureSign:v1" \x00 <algorithm> \x00 <key_id> \x00 <sha256(document)>
```

- `\x00` is a single NUL byte separator.
- `<algorithm>` is the ASCII string `ECDSA-P256` or `RSA-3072`.
- `<key_id>` is the UTF-8 key id.
- `<sha256(document)>` is the raw 32-byte digest (not hex).

The envelope is signed with:

- **ECDSA-P256** → ECDSA(SHA-256) over the payload.
- **RSA-3072** → RSA-PSS(MGF1-SHA-256, max salt length), SHA-256, over the payload.

Because the format is public, a third party can verify a SecureSign signature
**offline** using only the public key (from `GET /keys/{id}/public`), the
`algorithm`, the `key_id`, and the document — no access to this service
required. Reconstruct the payload exactly as above and run the standard verify
for the algorithm.

---

## Docker

```bash
# Build
docker build -t securesign .

# Run (supply secrets via env; SQLite shown here for a quick local check)
docker run --rm -p 8080:8080 \
  -e DATABASE_URL="sqlite+pysqlite:///./dev.db" \
  -e MASTER_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')" \
  securesign
```

Then open <http://localhost:8080/docs>. The container binds to `$PORT`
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

# Deploy (builds the container from the Dockerfile)
gcloud run deploy securesign \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-secrets "DATABASE_URL=securesign-database-url:latest,MASTER_KEY=securesign-master-key:latest"
```

Point `DATABASE_URL` at your Neon database (with `?sslmode=require`). Because the
service is content-stateless, Cloud Run can scale it to zero and back up freely —
no document data lives on the instance.

> `--allow-unauthenticated` exposes the API publicly. Given the
> [security limitations](#security-notes--limitations), keep public deployments
> to demos until authentication is added, or protect the service with Cloud Run
> IAM / an API gateway.

---

## Future work

- **JWT authentication** to derive an authenticated signer identity and restrict
  the signing endpoint.
- **KMS/HSM-backed signing** so private keys never leave a hardware boundary.
- Binding `doc_id` into the signing envelope (`v2`).
- Alembic migrations, rate limiting, and key rotation/revocation.
