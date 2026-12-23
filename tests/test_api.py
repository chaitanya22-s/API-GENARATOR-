from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.database import get_connection, init_db
from app.main import app
from app.security import hash_api_key, rate_limiter


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    db_file = tmp_path / "test_keys.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("DEFAULT_RATE_LIMIT_PER_MIN", "60")
    rate_limiter.reset()
    init_db(db_file)
    with TestClient(app) as test_client:
        yield test_client
    rate_limiter.reset()


def test_dashboard_and_health(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "API Key Manager" in resp.text
    assert 'href="/docs"' in resp.text
    assert 'href="/redoc"' in resp.text

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
    assert 'href="/"' in docs_resp.text
    assert 'href="/redoc"' in docs_resp.text
    assert "Swagger UI" in docs_resp.text

    redoc_resp = client.get("/redoc")
    assert redoc_resp.status_code == 200
    assert 'href="/"' in redoc_resp.text
    assert 'href="/docs"' in redoc_resp.text
    assert "ReDoc" in redoc_resp.text

    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    assert "/api/keys" in openapi_resp.json()["paths"]

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_stats_logs_and_config_endpoints(client: TestClient) -> None:
    cfg = client.get("/api/config")
    assert cfg.status_code == 200
    assert cfg.json()["available_scopes"] == ["read", "write", "admin"]

    stats_before = client.get("/api/stats")
    assert stats_before.status_code == 200
    assert stats_before.json()["total_keys"] == 0

    created = client.post(
        "/api/keys",
        json={"name": "Stats Check Key", "scopes": ["read"]},
    )
    assert created.status_code == 201
    raw_key = created.json()["api_key"]

    client.get("/v1/me", headers={"X-API-Key": raw_key})

    stats_after = client.get("/api/stats").json()
    assert stats_after["total_keys"] == 1
    assert stats_after["active_keys"] == 1
    assert stats_after["total_requests"] == 1

    logs = client.get("/api/logs?limit=10")
    assert logs.status_code == 200
    events = [entry["event"] for entry in logs.json()["logs"]]
    assert "created" in events
    assert "used" in events


def test_create_list_verify_and_no_plaintext_stored(client: TestClient, tmp_path: Path) -> None:
    create_resp = client.post(
        "/api/keys",
        json={
            "name": "Web Frontend",
            "environment": "live",
            "scopes": ["read", "write"],
            "expires_in_days": 30,
            "rate_limit_per_min": 10,
        },
    )
    assert create_resp.status_code == 201
    payload = create_resp.json()
    raw_key = payload["api_key"]
    key_meta = payload["key"]

    assert raw_key.startswith("sk_live_")
    assert key_meta["name"] == "Web Frontend"
    assert key_meta["scopes"] == ["read", "write"]
    assert key_meta["status"] == "active"
    assert "key_hash" not in key_meta

    # Ensure database stores only SHA-256 hash, never plaintext key
    db_file = tmp_path / "test_keys.db"
    with get_connection(db_file) as conn:
        row = conn.execute("SELECT key_hash FROM api_keys WHERE id = ?", (key_meta["id"],)).fetchone()
    assert row is not None
    assert row["key_hash"] == hash_api_key(raw_key)
    assert row["key_hash"] != raw_key

    # Verify list endpoint never exposes plaintext or hash
    list_resp = client.get("/api/keys")
    assert list_resp.status_code == 200
    listed = list_resp.json()["keys"]
    assert len(listed) == 1
    assert raw_key not in str(listed)
    assert "key_hash" not in listed[0]

    # Dry-run verify via JSON body and headers
    v1 = client.post("/api/verify", json={"api_key": raw_key})
    assert v1.status_code == 200
    assert v1.json()["valid"] is True

    v2 = client.post("/api/verify", headers={"Authorization": f"Bearer {raw_key}"})
    assert v2.status_code == 200
    assert v2.json()["valid"] is True

    # Dry-run verify should NOT increment usage count
    get_resp = client.get(f"/api/keys/{key_meta['id']}")
    assert get_resp.json()["key"]["usage_count"] == 0


def test_protected_endpoints_scopes_and_usage(client: TestClient) -> None:
    read_key = client.post(
        "/api/keys",
        json={"name": "Read Only", "scopes": ["read"]},
    ).json()["api_key"]

    # Missing key -> 401
    assert client.get("/v1/me").status_code == 401
    # Bad key -> 401
    assert client.get("/v1/me", headers={"X-API-Key": "sk_live_invalid"}).status_code == 401

    # Valid read key via X-API-Key
    me_resp = client.get("/v1/me", headers={"X-API-Key": read_key})
    assert me_resp.status_code == 200
    assert me_resp.json()["key"]["name"] == "Read Only"
    assert "X-RateLimit-Remaining" in me_resp.headers

    # Valid read key via Bearer header
    data_resp = client.get("/v1/data", headers={"Authorization": f"Bearer {read_key}"})
    assert data_resp.status_code == 200
    assert data_resp.json()["ok"] is True

    # Missing write scope -> 403
    write_resp = client.post(
        "/v1/data",
        headers={"X-API-Key": read_key},
        json={"message": "Should fail"},
    )
    assert write_resp.status_code == 403

    # Missing admin scope -> 403
    admin_resp = client.get("/v1/admin/stats", headers={"X-API-Key": read_key})
    assert admin_resp.status_code == 403

    # Usage count incremented by the 2 allowed requests (/v1/me and GET /v1/data)
    keys = client.get("/api/keys").json()["keys"]
    assert keys[0]["usage_count"] == 2
    assert keys[0]["last_used_at"] is not None

    # Admin key bypasses scope checks
    admin_key = client.post(
        "/api/keys",
        json={"name": "Super Key", "scopes": ["admin"]},
    ).json()["api_key"]
    assert client.post("/v1/data", headers={"X-API-Key": admin_key}, json={"message": "ok"}).status_code == 200
    assert client.get("/v1/admin/stats", headers={"X-API-Key": admin_key}).status_code == 200


def test_rate_limit_enforcement(client: TestClient) -> None:
    raw_key = client.post(
        "/api/keys",
        json={"name": "Limited Key", "scopes": ["read"], "rate_limit_per_min": 2},
    ).json()["api_key"]

    r1 = client.get("/v1/me", headers={"X-API-Key": raw_key})
    r2 = client.get("/v1/me", headers={"X-API-Key": raw_key})
    r3 = client.get("/v1/me", headers={"X-API-Key": raw_key})

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers


def test_revoke_rotate_and_delete(client: TestClient) -> None:
    created = client.post(
        "/api/keys",
        json={"name": "Rotatable Key", "environment": "test", "scopes": ["read", "write"]},
    ).json()
    old_key = created["api_key"]
    old_id = created["key"]["id"]

    # Rotate revokes old key and creates active replacement
    rotated = client.post(f"/api/keys/{old_id}/rotate")
    assert rotated.status_code == 200
    new_key = rotated.json()["api_key"]
    new_id = rotated.json()["key"]["id"]
    assert new_key.startswith("sk_test_")
    assert new_key != old_key
    assert rotated.json()["revoked_key"]["status"] == "revoked"
    assert rotated.json()["key"]["status"] == "active"

    # Old key rejected, new key works
    assert client.get("/v1/me", headers={"X-API-Key": old_key}).status_code == 401
    assert client.get("/v1/me", headers={"X-API-Key": new_key}).status_code == 200

    # Revoke new key
    rev = client.post(f"/api/keys/{new_id}/revoke")
    assert rev.status_code == 200
    assert rev.json()["key"]["status"] == "revoked"
    assert client.get("/v1/me", headers={"X-API-Key": new_key}).status_code == 401

    # Verify dry-run reports revoked reason
    v = client.post("/api/verify", json={"api_key": new_key}).json()
    assert v["valid"] is False
    assert "revoked" in v["reason"].lower()

    # Delete key
    del_resp = client.delete(f"/api/keys/{new_id}")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
    assert client.get(f"/api/keys/{new_id}").status_code == 404


def test_expired_key_rejected(client: TestClient, tmp_path: Path) -> None:
    created = client.post(
        "/api/keys",
        json={"name": "Soon Expired", "scopes": ["read"], "expires_in_days": 1},
    ).json()
    raw_key = created["api_key"]
    key_id = created["key"]["id"]

    # Backdate expires_at to the past directly in SQLite
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with get_connection(tmp_path / "test_keys.db") as conn:
        conn.execute("UPDATE api_keys SET expires_at = ? WHERE id = ?", (past, key_id))

    assert client.get("/v1/me", headers={"X-API-Key": raw_key}).status_code == 401
    v = client.post("/api/verify", json={"api_key": raw_key}).json()
    assert v["valid"] is False
    assert "expired" in v["reason"].lower()
    assert len(client.get("/api/keys?status=expired").json()["keys"]) == 1


def test_admin_api_key_protection(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMIN_API_KEY", "super-secret-admin-token")

    cfg = client.get("/api/config").json()
    assert cfg["auth_required"] is True

    # Without header -> 401
    assert client.get("/api/keys").status_code == 401
    assert client.post("/api/keys", json={"name": "Blocked"}).status_code == 401

    # Wrong header -> 401
    assert client.get("/api/keys", headers={"X-Admin-Key": "wrong"}).status_code == 401

    # Correct header -> 200/201 (also verify whitespace trimming)
    ok = client.post(
        "/api/keys",
        headers={"X-Admin-Key": "  super-secret-admin-token  "},
        json={"name": "Authorized"},
    )
    assert ok.status_code == 201

    # Confirm OpenAPI exposes X-Admin-Key security scheme for Swagger UI Authorize
    openapi = client.get("/openapi.json").json()
    security_schemes = openapi.get("components", {}).get("securitySchemes", {})
    header_names = {s.get("name") for s in security_schemes.values() if s.get("type") == "apiKey"}
    assert "X-Admin-Key" in header_names
    assert "X-API-Key" in header_names

    # Whitespace-only ADMIN_API_KEY disables enforcement (local dev mode)
    monkeypatch.setenv("ADMIN_API_KEY", "   ")
    assert client.get("/api/config").json()["auth_required"] is False
    assert client.get("/api/keys").status_code == 200
