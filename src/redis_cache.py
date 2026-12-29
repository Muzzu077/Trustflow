"""
Redis cache wrapper for TrustFlow.

- Lazy connection: nothing is contacted until first use.
- Graceful degradation: if Redis is unavailable, get() returns None and set()
  silently no-ops. This keeps threat-intel lookups working even if Redis is down.
- JSON-encoded values for any picklable dict; raw strings/ints supported via
  separate helpers.

Used by:
  - threat_intel*.py     — TTL-cached IP/domain reputation lookups
  - api_keys.py          — per-key sliding-window rate limiter
"""
from __future__ import annotations

import json
import os
import time
from typing import Optional

try:
    import redis as _redis
except ImportError:  # pragma: no cover — redis is in requirements.txt
    _redis = None


_client: Optional["_redis.Redis"] = None
_retry_after: float = 0.0
_RETRY_BACKOFF_SECONDS: float = 30.0


def _get_client():
    global _client, _retry_after
    if _client is not None:
        return _client
    if time.monotonic() < _retry_after:
        return None
    if _redis is None:
        _retry_after = time.monotonic() + _RETRY_BACKOFF_SECONDS
        return None
    url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    try:
        client = _redis.from_url(url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True)
        client.ping()
        _client = client
    except Exception:
        _retry_after = time.monotonic() + _RETRY_BACKOFF_SECONDS
        _client = None
    return _client


def _invalidate_client() -> None:
    global _client, _retry_after
    _client = None
    _retry_after = time.monotonic() + _RETRY_BACKOFF_SECONDS


def is_available() -> bool:
    return _get_client() is not None


def get_json(key: str) -> Optional[dict]:
    c = _get_client()
    if c is None:
        return None
    try:
        raw = c.get(key)
        if raw is None:
            return None
        return json.loads(raw)
    except Exception:
        _invalidate_client()
        return None


def set_json(key: str, value: dict, ttl_seconds: int) -> bool:
    c = _get_client()
    if c is None:
        return False
    try:
        c.set(key, json.dumps(value), ex=ttl_seconds)
        return True
    except Exception:
        _invalidate_client()
        return False


def incr_with_window(key: str, window_seconds: int) -> int:
    """True sliding-window rate limiter using Redis sorted sets.

    Each request is stored as a member with its timestamp as score.
    On every call we prune expired entries and count the remaining.
    Returns current count in the window. Returns 0 if Redis unavailable —
    callers should treat that as "skip the limiter, fail open".
    """
    c = _get_client()
    if c is None:
        return 0
    try:
        import time
        now = time.time()
        window_start = now - window_seconds
        member = f"{now}:{os.urandom(4).hex()}"
        pipe = c.pipeline()
        pipe.zremrangebyscore(key, 0, window_start)     # prune expired
        pipe.zadd(key, {member: now})                    # add this request
        pipe.zcard(key)                                  # count in window
        pipe.expire(key, window_seconds + 1)             # auto-cleanup
        result = pipe.execute()
        return int(result[2])
    except Exception:
        _invalidate_client()
        return 0


def reset(key: str) -> None:
    c = _get_client()
    if c is None:
        return
    try:
        c.delete(key)
    except Exception:
        pass
