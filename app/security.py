from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def generate_api_key(environment: str = "live") -> tuple[str, str, str]:
    """Generate a cryptographically secure API key.

    Returns:
        (plaintext_key, display_prefix, sha256_hex_hash)
    """
    env = environment if environment in ("live", "test") else "live"
    token = secrets.token_urlsafe(32)  # 256 bits of entropy
    plaintext = f"sk_{env}_{token}"
    display_prefix = f"{plaintext[:15]}...{plaintext[-4:]}"
    key_hash = hash_api_key(plaintext)
    return plaintext, display_prefix, key_hash


def hash_api_key(plaintext_key: str) -> str:
    """Return SHA-256 hex digest of an API key."""
    return hashlib.sha256(plaintext_key.encode("utf-8")).hexdigest()


def verify_secret_equal(provided: str, expected: str) -> bool:
    """Constant-time string comparison to mitigate timing attacks."""
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_at: int  # Unix epoch seconds


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-key sliding-window rate limiter (60s window)."""

    def __init__(self, window_seconds: int = 60) -> None:
        self._window = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def check(self, key_id: str, limit: int) -> RateLimitResult:
        now = time.monotonic()
        wall_now = int(time.time())
        cutoff = now - self._window

        with self._lock:
            bucket = self._hits.setdefault(key_id, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, int(self._window - (now - oldest)))
                return RateLimitResult(
                    allowed=False,
                    limit=limit,
                    remaining=0,
                    reset_at=wall_now + retry_after,
                )

            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            oldest = bucket[0]
            reset_in = max(1, int(self._window - (now - oldest)))
            return RateLimitResult(
                allowed=True,
                limit=limit,
                remaining=remaining,
                reset_at=wall_now + reset_in,
            )

    def reset(self, key_id: str | None = None) -> None:
        with self._lock:
            if key_id is None:
                self._hits.clear()
            else:
                self._hits.pop(key_id, None)


rate_limiter = SlidingWindowRateLimiter(window_seconds=60)
