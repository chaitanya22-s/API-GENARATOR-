from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

AVAILABLE_SCOPES: tuple[str, ...] = ("read", "write", "admin")
VALID_ENVIRONMENTS: tuple[str, ...] = ("live", "test")


def get_db_path() -> Path:
    raw = os.getenv("DB_PATH", "keys.db").strip() or "keys.db"
    path = Path(raw)
    if not path.is_absolute():
        path = BASE_DIR / path
    return path


def get_admin_api_key() -> str | None:
    val = os.getenv("ADMIN_API_KEY", "").strip()
    return val or None


def get_default_rate_limit() -> int:
    raw = os.getenv("DEFAULT_RATE_LIMIT_PER_MIN", "60").strip()
    try:
        value = int(raw)
        return value if value >= 1 else 60
    except ValueError:
        return 60
