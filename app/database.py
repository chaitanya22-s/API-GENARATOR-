from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import get_db_path
from app.security import parse_iso, utc_now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    environment TEXT NOT NULL CHECK(environment IN ('live', 'test')),
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    rate_limit_per_min INTEGER NOT NULL DEFAULT 60,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT,
    usage_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);

CREATE TABLE IF NOT EXISTS api_key_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT,
    key_name TEXT,
    event TEXT NOT NULL,
    detail TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_key_logs_created ON api_key_logs(created_at DESC);
"""


@contextmanager
def get_connection(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA_SQL)


def compute_status(row: sqlite3.Row | dict[str, Any]) -> str:
    if row["revoked_at"]:
        return "revoked"
    expires_at = parse_iso(row["expires_at"])
    if expires_at is not None and expires_at <= datetime.now(timezone.utc):
        return "expired"
    return "active"


def serialize_key(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    scopes = json.loads(row["scopes"]) if isinstance(row["scopes"], str) else list(row["scopes"])
    return {
        "id": row["id"],
        "name": row["name"],
        "environment": row["environment"],
        "key_prefix": row["key_prefix"],
        "scopes": scopes,
        "rate_limit_per_min": row["rate_limit_per_min"],
        "status": compute_status(row),
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "revoked_at": row["revoked_at"],
        "last_used_at": row["last_used_at"],
        "usage_count": row["usage_count"],
    }


def log_event(
    conn: sqlite3.Connection,
    event: str,
    *,
    key_id: str | None = None,
    key_name: str | None = None,
    detail: str | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO api_key_logs (key_id, key_name, event, detail, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (key_id, key_name, event, detail, utc_now_iso()),
    )


def create_key_record(
    *,
    name: str,
    environment: str,
    key_prefix: str,
    key_hash: str,
    scopes: list[str],
    rate_limit_per_min: int,
    expires_in_days: int | None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    key_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    created_at = now.isoformat()
    expires_at = (
        (now + timedelta(days=expires_in_days)).isoformat()
        if expires_in_days is not None
        else None
    )

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO api_keys (
                id, name, environment, key_prefix, key_hash,
                scopes, rate_limit_per_min, created_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                key_id,
                name,
                environment,
                key_prefix,
                key_hash,
                json.dumps(scopes),
                rate_limit_per_min,
                created_at,
                expires_at,
            ),
        )
        log_event(
            conn,
            "created",
            key_id=key_id,
            key_name=name,
            detail=f"env={environment}, scopes={','.join(scopes)}",
        )
        row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
    return serialize_key(row)


def list_key_records(status_filter: str = "all", db_path: Path | None = None) -> list[dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
    items = [serialize_key(r) for r in rows]
    if status_filter and status_filter != "all":
        items = [item for item in items if item["status"] == status_filter]
    return items


def get_key_record(key_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
    return serialize_key(row) if row else None


def get_raw_key_by_hash(key_hash: str, db_path: Path | None = None) -> sqlite3.Row | None:
    with get_connection(db_path) as conn:
        return conn.execute("SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,)).fetchone()


def record_key_usage(key_id: str, key_name: str, endpoint: str, db_path: Path | None = None) -> None:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE api_keys
            SET usage_count = usage_count + 1,
                last_used_at = ?
            WHERE id = ?
            """,
            (now, key_id),
        )
        log_event(conn, "used", key_id=key_id, key_name=key_name, detail=endpoint)


def record_audit_event(
    event: str,
    *,
    key_id: str | None = None,
    key_name: str | None = None,
    detail: str | None = None,
    db_path: Path | None = None,
) -> None:
    with get_connection(db_path) as conn:
        log_event(conn, event, key_id=key_id, key_name=key_name, detail=detail)


def revoke_key_record(key_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            return None
        if not row["revoked_at"]:
            now = utc_now_iso()
            conn.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE id = ?",
                (now, key_id),
            )
            log_event(conn, "revoked", key_id=key_id, key_name=row["name"], detail="Manually revoked")
            row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
    return serialize_key(row)


def rotate_key_record(
    key_id: str,
    *,
    new_prefix: str,
    new_hash: str,
    db_path: Path | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Revoke existing key and atomically create a replacement with the same config."""
    with get_connection(db_path) as conn:
        old_row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if not old_row:
            return None, None

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        # Preserve original expiry window length if the old key had one.
        expires_at: str | None = None
        old_expires = parse_iso(old_row["expires_at"])
        old_created = parse_iso(old_row["created_at"])
        if old_expires and old_created and old_expires > old_created:
            duration = old_expires - old_created
            expires_at = (now + duration).isoformat()

        if not old_row["revoked_at"]:
            conn.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE id = ?",
                (now_iso, key_id),
            )

        new_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO api_keys (
                id, name, environment, key_prefix, key_hash,
                scopes, rate_limit_per_min, created_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                new_id,
                old_row["name"],
                old_row["environment"],
                new_prefix,
                new_hash,
                old_row["scopes"],
                old_row["rate_limit_per_min"],
                now_iso,
                expires_at,
            ),
        )
        log_event(
            conn,
            "rotated",
            key_id=new_id,
            key_name=old_row["name"],
            detail=f"Replaced {old_row['key_prefix']}",
        )
        updated_old = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        created_new = conn.execute("SELECT * FROM api_keys WHERE id = ?", (new_id,)).fetchone()
    return serialize_key(updated_old), serialize_key(created_new)


def delete_key_record(key_id: str, db_path: Path | None = None) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT id, name, key_prefix FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        log_event(
            conn,
            "deleted",
            key_id=key_id,
            key_name=row["name"],
            detail=f"Deleted {row['key_prefix']}",
        )
    return True


def list_recent_logs(limit: int = 30, db_path: Path | None = None) -> list[dict[str, Any]]:
    safe_limit = max(1, min(limit, 200))
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, key_id, key_name, event, detail, created_at
            FROM api_key_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_summary_stats(db_path: Path | None = None) -> dict[str, int]:
    keys = list_key_records("all", db_path=db_path)
    active = sum(1 for k in keys if k["status"] == "active")
    revoked = sum(1 for k in keys if k["status"] == "revoked")
    expired = sum(1 for k in keys if k["status"] == "expired")
    total_requests = sum(int(k["usage_count"]) for k in keys)
    return {
        "total_keys": len(keys),
        "active_keys": active,
        "revoked_keys": revoked,
        "expired_keys": expired,
        "total_requests": total_requests,
    }
