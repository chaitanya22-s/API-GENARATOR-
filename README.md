# Custom API Key Manager (FastAPI + SQLite)

A self-hosted API key management system and web dashboard built with **Python**, **FastAPI**, and **SQLite**.

## Features

- **Cryptographically secure key generation** using Python `secrets.token_urlsafe(32)` (256 bits of entropy) with `sk_live_` / `sk_test_` prefixes.
- **Hashed-only storage**: Only the **SHA-256 hash** and a masked display prefix (e.g., `sk_live_AbCd123...xyz9`) are stored in SQLite. Plaintext keys are shown **once** on creation or rotation.
- **Constant-time verification** using `hmac.compare_digest`.
- **Scopes / permissions**: `read`, `write`, and `admin` (enforced via FastAPI dependency injection).
- **Expiration & revocation**: Optional expiry window, instant soft-revoke, atomic key rotation, and permanent deletion.
- **Per-key sliding-window rate limiting** returning `429 Too Many Requests` with `Retry-After` and `X-RateLimit-*` headers.
- **Audit logging & usage tracking**: Tracks `usage_count`, `last_used_at`, and recent events.
- **Web dashboard + auto-generated Swagger UI** (`/docs`) and **ReDoc** (`/redoc`).
- **Optional admin protection**: Set `ADMIN_API_KEY` in `.env` to protect `/api/keys*`, `/api/stats`, and `/api/logs` with `X-Admin-Key`.

## Quick Start

Activate the virtual environment and start the server:

```powershell
.\.venv\Scripts\activate
uvicorn app.main:app --reload
```

Then open:

- **Web Dashboard:** http://127.0.0.1:8000
- **Swagger UI:** http://127.0.0.1:8000/docs
- **ReDoc:** http://127.0.0.1:8000/redoc

## Configuration (Optional)

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

Available settings:

| Variable | Default | Description |
| --- | --- | --- |
| `DB_PATH` | `keys.db` | Path to SQLite database file |
| `ADMIN_API_KEY` | *(blank)* | When set, management endpoints require `X-Admin-Key` header |
| `DEFAULT_RATE_LIMIT_PER_MIN` | `60` | Default per-key rate limit (requests/min) |

> **Security note:** Leave `ADMIN_API_KEY` blank only for local development. Before exposing this server on a network or the internet, set a strong random `ADMIN_API_KEY` in `.env` and serve over HTTPS.

## API Overview

### Key Management
- `POST /api/keys` — Create a new API key (returns plaintext once)
- `GET /api/keys?status=all|active|revoked|expired` — List keys (metadata only)
- `GET /api/keys/{key_id}` — Get key metadata
- `POST /api/keys/{key_id}/revoke` — Revoke a key immediately
- `POST /api/keys/{key_id}/rotate` — Revoke old key and issue a new one
- `DELETE /api/keys/{key_id}` — Permanently delete a key
- `GET /api/stats` — Summary counts
- `GET /api/logs` — Recent audit log entries

### Verification & Protected Demo Endpoints
Accepts either `X-API-Key: <key>` or `Authorization: Bearer <key>`:

- `POST /api/verify` — Dry-run key validation (does not increment usage or rate limit)
- `GET /v1/me` — Returns authenticated key metadata (any valid key)
- `GET /v1/data` — Requires `read` (or `admin`) scope
- `POST /v1/data` — Requires `write` (or `admin`) scope
- `GET /v1/admin/stats` — Requires `admin` scope

### Example `curl` Request

```bash
curl -H "X-API-Key: sk_live_YOUR_KEY_HERE" http://127.0.0.1:8000/v1/me
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Protecting Your Own Endpoints

Use the `require_api_key` dependency on any new FastAPI route:

```python
from fastapi import Depends
from app.main import require_api_key

@app.get("/v1/secret")
def my_endpoint(key: dict = Depends(require_api_key(("read",)))):
    return {"message": f"Hello, {key['name']}!"}
```
