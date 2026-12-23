from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Protocol

logger = logging.getLogger("averoft_gate.rate_limiter")

# Single atomic Redis Lua script: trim expired entries, check count, conditionally insert & set TTL.
# Eliminates the two-pipeline TOCTOU race condition across horizontally scaled replicas.
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local cutoff_ms = tonumber(ARGV[2])
local max_calls = tonumber(ARGV[3])
local ttl_sec = tonumber(ARGV[4])
local member = ARGV[5]

redis.call('ZREMRANGEBYSCORE', key, 0, cutoff_ms)
local current = redis.call('ZCARD', key)
if current >= max_calls then
  return {0, current}
end
redis.call('ZADD', key, now_ms, member)
redis.call('EXPIRE', key, ttl_sec)
return {1, current + 1}
"""


class RateLimiter(Protocol):
    def check_and_record(self, key: str, max_calls: int, window_seconds: int) -> tuple[bool, int]: ...
    def reset(self) -> None: ...


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter / velocity circuit breaker."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, key: str, max_calls: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_calls:
                return False, len(q)
            q.append(now)
            return True, len(q)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class RedisRateLimiter:
    """Atomic distributed sliding-window rate limiter backed by a Redis Lua script.

    Enabled automatically when `GATE_REDIS_URL` is configured (requires `averoft-gate[redis]`).
    """

    def __init__(self, redis_url: str, *, key_prefix: str = "averoft_gate:rl:") -> None:
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "Redis distributed rate limiter requires the 'redis' package. "
                "Install it with: pip install 'averoft-gate[redis]'"
            ) from exc
        self._prefix = key_prefix
        self._client = redis.Redis.from_url(redis_url, decode_responses=True)
        self._script = self._client.register_script(SLIDING_WINDOW_LUA)

    def check_and_record(self, key: str, max_calls: int, window_seconds: int) -> tuple[bool, int]:
        now_ms = int(time.time() * 1000)
        cutoff_ms = now_ms - (window_seconds * 1000)
        rkey = f"{self._prefix}{key}"
        member = f"{now_ms}-{uuid.uuid4().hex[:10]}"
        allowed, count = self._script(
            keys=[rkey],
            args=[now_ms, cutoff_ms, max_calls, window_seconds + 5, member],
        )
        return bool(int(allowed)), int(count)

    def reset(self) -> None:
        cursor = 0
        while True:
            cursor, keys = self._client.scan(cursor=cursor, match=f"{self._prefix}*", count=200)
            if keys:
                self._client.delete(*keys)
            if cursor == 0:
                break


def create_rate_limiter(redis_url: str | None = None) -> RateLimiter:
    if redis_url:
        logger.info("Initializing atomic Redis Lua sliding-window rate limiter.")
        return RedisRateLimiter(redis_url)
    return SlidingWindowRateLimiter()
