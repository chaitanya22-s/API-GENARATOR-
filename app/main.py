from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, Security, status
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from app.config import (
    AVAILABLE_SCOPES,
    BASE_DIR,
    get_admin_api_key,
    get_default_rate_limit,
)
from app.database import (
    compute_status,
    create_key_record,
    delete_key_record,
    get_key_record,
    get_raw_key_by_hash,
    get_summary_stats,
    init_db,
    list_key_records,
    list_recent_logs,
    record_audit_event,
    record_key_usage,
    revoke_key_record,
    rotate_key_record,
    serialize_key,
)
from app.security import (
    generate_api_key,
    hash_api_key,
    rate_limiter,
    utc_now_iso,
    verify_secret_equal,
)

STATIC_DIR = BASE_DIR / "static"

api_key_header_scheme = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    scheme_name="APIKeyHeader",
    description="API key created by this manager (e.g. sk_live_... or sk_test_...).",
)
admin_key_header_scheme = APIKeyHeader(
    name="X-Admin-Key",
    auto_error=False,
    scheme_name="AdminKeyHeader",
    description="Server ADMIN_API_KEY (required only when ADMIN_API_KEY env var is set).",
)
bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="BearerAuth",
    description="Send your API key as Authorization: Bearer sk_live_...",
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Custom API Key Manager",
    description=(
        "Generate, hash (SHA-256), validate, rotate, rate-limit, and revoke your own API keys. "
        "Plaintext keys are displayed once at creation time and never stored in the database."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)


def _unified_nav_html(active: str) -> str:
    """Shared top navigation bar linking Dashboard, Swagger UI, and ReDoc."""
    def cls(name: str) -> str:
        return "unified-nav-link active" if active == name else "unified-nav-link"

    return f"""
<style>
  body {{
    margin: 0;
  }}
  .unified-nav {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    background: #0f172a;
    color: #f8fafc;
    padding: 10px 20px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    font-size: 13px;
    border-bottom: 1px solid #1e293b;
    position: sticky;
    top: 0;
    z-index: 9999;
  }}
  .unified-nav-brand {{
    font-weight: 700;
    color: #ffffff;
    text-decoration: none;
    letter-spacing: -0.01em;
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }}
  .unified-nav-links {{
    display: flex;
    align-items: center;
    gap: 6px;
  }}
  .unified-nav-link {{
    color: #cbd5e1;
    text-decoration: none;
    padding: 6px 12px;
    border-radius: 7px;
    font-weight: 600;
    transition: background 0.15s, color 0.15s;
  }}
  .unified-nav-link:hover {{
    background: #1e293b;
    color: #ffffff;
  }}
  .unified-nav-link.active {{
    background: #2563eb;
    color: #ffffff;
  }}
</style>
<nav class="unified-nav" aria-label="Main navigation">
  <a href="/" class="unified-nav-brand">🔑 API Key Manager</a>
  <div class="unified-nav-links">
    <a href="/" class="{cls('dashboard')}">Web Dashboard</a>
    <a href="/docs" class="{cls('docs')}">Swagger UI</a>
    <a href="/redoc" class="{cls('redoc')}">ReDoc</a>
  </div>
</nav>
"""


def _inject_nav(response: HTMLResponse, active: str) -> HTMLResponse:
    html = response.body.decode("utf-8")
    nav = _unified_nav_html(active)
    if "<body>" in html:
        html = html.replace("<body>", f"<body>\n{nav}", 1)
    else:
        html = nav + html
    return HTMLResponse(content=html, status_code=response.status_code)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# Request / Response Models
# ---------------------------------------------------------------------------


class CreateKeyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80, examples=["Production Web App"])
    environment: Literal["live", "test"] = "live"
    scopes: list[str] = Field(default_factory=lambda: ["read"])
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    rate_limit_per_min: int | None = Field(default=None, ge=1, le=10000)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Name cannot be empty.")
        return cleaned

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, values: list[str]) -> list[str]:
        if not values:
            raise ValueError("At least one scope must be selected.")
        deduped: list[str] = []
        for scope in values:
            normalized = scope.strip().lower()
            if normalized not in AVAILABLE_SCOPES:
                raise ValueError(
                    f"Invalid scope '{scope}'. Allowed scopes: {', '.join(AVAILABLE_SCOPES)}."
                )
            if normalized not in deduped:
                deduped.append(normalized)
        return deduped


class VerifyKeyRequest(BaseModel):
    api_key: str | None = None


class SampleWriteRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=500, examples=["Hello from my API key!"])


# ---------------------------------------------------------------------------
# Auth Dependencies
# ---------------------------------------------------------------------------


def require_admin(
    x_admin_key: str | None = Security(admin_key_header_scheme),
) -> None:
    """Enforce X-Admin-Key when ADMIN_API_KEY is configured."""
    configured = get_admin_api_key()
    if not configured:
        return
    provided = x_admin_key.strip() if x_admin_key else ""
    if not provided or not verify_secret_equal(provided, configured):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                "Invalid or missing X-Admin-Key header. "
                "Provide the server's ADMIN_API_KEY via X-Admin-Key "
                "(or click Authorize in Swagger UI)."
            ),
        )


def _extract_api_key(
    api_key_header: str | None,
    bearer_creds: HTTPAuthorizationCredentials | None,
) -> str | None:
    if api_key_header and api_key_header.strip():
        return api_key_header.strip()
    if bearer_creds and bearer_creds.credentials.strip():
        return bearer_creds.credentials.strip()
    return None


def _authenticate_key(raw_key: str) -> tuple[dict[str, Any] | None, str | None]:
    """Validate raw API key and return (serialized_key, error_reason)."""
    if not raw_key or not raw_key.startswith(("sk_live_", "sk_test_")):
        return None, "Malformed API key format."

    key_hash = hash_api_key(raw_key)
    row = get_raw_key_by_hash(key_hash)
    if not row or not verify_secret_equal(key_hash, row["key_hash"]):
        return None, "API key not found."

    key_status = compute_status(row)
    serialized = serialize_key(row)
    if key_status == "revoked":
        return serialized, "API key has been revoked."
    if key_status == "expired":
        return serialized, "API key has expired."

    return serialized, None


def require_api_key(required_scopes: tuple[str, ...] = ()) -> Callable[..., dict[str, Any]]:
    """FastAPI dependency enforcing valid API key, scopes, and per-key rate limit."""

    def dependency(
        request: Request,
        response: Response,
        api_key_header: str | None = Security(api_key_header_scheme),
        bearer_creds: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    ) -> dict[str, Any]:
        raw_key = _extract_api_key(api_key_header, bearer_creds)
        endpoint = f"{request.method} {request.url.path}"

        if not raw_key:
            record_audit_event("auth_failed", detail=f"Missing key on {endpoint}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing API key. Send X-API-Key header or Authorization: Bearer <key>.",
            )

        key_data, err = _authenticate_key(raw_key)
        if err or key_data is None:
            record_audit_event(
                "auth_failed",
                key_id=key_data["id"] if key_data else None,
                key_name=key_data["name"] if key_data else None,
                detail=f"{err} ({endpoint})",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=err or "Invalid API key.",
            )

        # Scope check
        key_scopes = set(key_data["scopes"])
        missing_scopes = [s for s in required_scopes if s not in key_scopes and "admin" not in key_scopes]
        if missing_scopes:
            record_audit_event(
                "auth_failed",
                key_id=key_data["id"],
                key_name=key_data["name"],
                detail=f"Missing scope {','.join(missing_scopes)} ({endpoint})",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required scope: {', '.join(required_scopes)}.",
            )

        # Rate limit check
        rl = rate_limiter.check(key_data["id"], key_data["rate_limit_per_min"])
        response.headers["X-RateLimit-Limit"] = str(rl.limit)
        response.headers["X-RateLimit-Remaining"] = str(rl.remaining)
        response.headers["X-RateLimit-Reset"] = str(rl.reset_at)

        if not rl.allowed:
            record_audit_event(
                "rate_limited",
                key_id=key_data["id"],
                key_name=key_data["name"],
                detail=f"Exceeded {rl.limit}/min ({endpoint})",
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded ({rl.limit} requests/min). Please retry shortly.",
                headers={
                    "Retry-After": str(max(1, rl.reset_at - int(datetime.now(timezone.utc).timestamp()))),
                    "X-RateLimit-Limit": str(rl.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(rl.reset_at),
                },
            )

        record_key_usage(key_data["id"], key_data["name"], endpoint)
        return key_data

    return dependency


# ---------------------------------------------------------------------------
# Web UI & Health
# ---------------------------------------------------------------------------


@app.get("/", include_in_schema=False)
def serve_dashboard() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found.")
    return FileResponse(index_path)


@app.get("/docs", include_in_schema=False)
def custom_swagger_ui() -> HTMLResponse:
    response = get_swagger_ui_html(
        openapi_url=app.openapi_url or "/openapi.json",
        title=f"{app.title} — Swagger UI",
        swagger_ui_parameters={"persistAuthorization": True},
    )
    return _inject_nav(response, "docs")


@app.get("/redoc", include_in_schema=False)
def custom_redoc_ui() -> HTMLResponse:
    response = get_redoc_html(
        openapi_url=app.openapi_url or "/openapi.json",
        title=f"{app.title} — ReDoc",
    )
    return _inject_nav(response, "redoc")


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    return {"status": "ok", "timestamp": utc_now_iso()}


@app.get("/api/config", tags=["System"])
def public_config() -> dict[str, Any]:
    return {
        "auth_required": get_admin_api_key() is not None,
        "default_rate_limit": get_default_rate_limit(),
        "available_scopes": list(AVAILABLE_SCOPES),
    }


# ---------------------------------------------------------------------------
# Key Management Endpoints (Protected by optional ADMIN_API_KEY)
# ---------------------------------------------------------------------------


@app.get("/api/stats", tags=["Key Management"], dependencies=[Depends(require_admin)])
def get_stats() -> dict[str, int]:
    return get_summary_stats()


@app.get("/api/logs", tags=["Key Management"], dependencies=[Depends(require_admin)])
def get_logs(limit: int = Query(default=25, ge=1, le=200)) -> dict[str, Any]:
    return {"logs": list_recent_logs(limit=limit)}


@app.post(
    "/api/keys",
    status_code=status.HTTP_201_CREATED,
    tags=["Key Management"],
    dependencies=[Depends(require_admin)],
)
def create_key(payload: CreateKeyRequest) -> dict[str, Any]:
    plaintext, prefix, key_hash = generate_api_key(payload.environment)
    rate_limit = payload.rate_limit_per_min or get_default_rate_limit()
    record = create_key_record(
        name=payload.name,
        environment=payload.environment,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=payload.scopes,
        rate_limit_per_min=rate_limit,
        expires_in_days=payload.expires_in_days,
    )
    return {
        "api_key": plaintext,
        "warning": "Store this key securely now. It will not be shown again.",
        "key": record,
    }


@app.get("/api/keys", tags=["Key Management"], dependencies=[Depends(require_admin)])
def list_keys(
    status_filter: Literal["all", "active", "revoked", "expired"] = Query(
        default="all", alias="status"
    ),
) -> dict[str, Any]:
    items = list_key_records(status_filter=status_filter)
    return {"keys": items, "count": len(items)}


@app.get("/api/keys/{key_id}", tags=["Key Management"], dependencies=[Depends(require_admin)])
def get_key(key_id: str) -> dict[str, Any]:
    record = get_key_record(key_id)
    if not record:
        raise HTTPException(status_code=404, detail="API key not found.")
    return {"key": record}


@app.post("/api/keys/{key_id}/revoke", tags=["Key Management"], dependencies=[Depends(require_admin)])
def revoke_key(key_id: str) -> dict[str, Any]:
    record = revoke_key_record(key_id)
    if not record:
        raise HTTPException(status_code=404, detail="API key not found.")
    rate_limiter.reset(key_id)
    return {"key": record, "message": "API key revoked."}


@app.post("/api/keys/{key_id}/rotate", tags=["Key Management"], dependencies=[Depends(require_admin)])
def rotate_key(key_id: str) -> dict[str, Any]:
    existing = get_key_record(key_id)
    if not existing:
        raise HTTPException(status_code=404, detail="API key not found.")

    plaintext, new_prefix, new_hash = generate_api_key(existing["environment"])
    old_record, new_record = rotate_key_record(
        key_id,
        new_prefix=new_prefix,
        new_hash=new_hash,
    )
    rate_limiter.reset(key_id)
    return {
        "api_key": plaintext,
        "warning": "Store the new key securely now. The previous key has been revoked.",
        "revoked_key": old_record,
        "key": new_record,
    }


@app.delete("/api/keys/{key_id}", tags=["Key Management"], dependencies=[Depends(require_admin)])
def delete_key(key_id: str) -> dict[str, Any]:
    deleted = delete_key_record(key_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="API key not found.")
    rate_limiter.reset(key_id)
    return {"deleted": True, "id": key_id}


# ---------------------------------------------------------------------------
# Verification Endpoint (Dry-run check)
# ---------------------------------------------------------------------------


@app.post("/api/verify", tags=["Verification"])
def verify_key(
    payload: VerifyKeyRequest | None = None,
    api_key_header: str | None = Security(api_key_header_scheme),
    bearer_creds: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> dict[str, Any]:
    """Validate an API key without consuming its rate limit or incrementing usage."""
    raw_key = (payload.api_key.strip() if payload and payload.api_key else None) or _extract_api_key(
        api_key_header, bearer_creds
    )
    if not raw_key:
        return {"valid": False, "reason": "No API key provided.", "key": None}

    key_data, err = _authenticate_key(raw_key)
    if err:
        return {"valid": False, "reason": err, "key": key_data}
    return {"valid": True, "reason": "API key is active and valid.", "key": key_data}


# ---------------------------------------------------------------------------
# Protected Sample Endpoints (/v1/*)
# ---------------------------------------------------------------------------


@app.get("/v1/me", tags=["Protected Demo API"])
def get_current_key_info(key: dict[str, Any] = Depends(require_api_key())) -> dict[str, Any]:
    """Returns metadata for the authenticated API key (any valid key)."""
    return {
        "authenticated": True,
        "key": {
            "id": key["id"],
            "name": key["name"],
            "environment": key["environment"],
            "key_prefix": key["key_prefix"],
            "scopes": key["scopes"],
            "rate_limit_per_min": key["rate_limit_per_min"],
            "expires_at": key["expires_at"],
        },
        "timestamp": utc_now_iso(),
    }


@app.get("/v1/data", tags=["Protected Demo API"])
def read_sample_data(key: dict[str, Any] = Depends(require_api_key(("read",)))) -> dict[str, Any]:
    """Requires `read` (or `admin`) scope."""
    return {
        "ok": True,
        "accessed_by": key["name"],
        "data": [
            {"id": 1, "label": "Alpha metric", "value": 42.8},
            {"id": 2, "label": "Beta metric", "value": 98.1},
        ],
        "timestamp": utc_now_iso(),
    }


@app.post("/v1/data", tags=["Protected Demo API"])
def write_sample_data(
    payload: SampleWriteRequest,
    key: dict[str, Any] = Depends(require_api_key(("write",))),
) -> dict[str, Any]:
    """Requires `write` (or `admin`) scope."""
    return {
        "ok": True,
        "accessed_by": key["name"],
        "echo": payload.message,
        "timestamp": utc_now_iso(),
    }


@app.get("/v1/admin/stats", tags=["Protected Demo API"])
def admin_stats_endpoint(
    key: dict[str, Any] = Depends(require_api_key(("admin",))),
) -> dict[str, Any]:
    """Requires `admin` scope."""
    return {
        "ok": True,
        "accessed_by": key["name"],
        "stats": get_summary_stats(),
        "timestamp": utc_now_iso(),
    }
