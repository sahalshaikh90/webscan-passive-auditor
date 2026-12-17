"""ratelimit — token-bucket rate limiting for scan submissions.

Per-client (IP) buckets: capacity 5, refill 1 token / 30 s, plus a global
concurrent-scan cap. Threads synchronize via a lock; buckets are lazy.
"""

from __future__ import annotations

import threading
import time


class TokenBucket:
    def __init__(self, capacity: int = 5, refill_per_second: float = 1 / 30):
        self.capacity = float(capacity)
        self.tokens = float(capacity)
        self.refill_rate = refill_per_second
        self.updated = time.monotonic()

    def _refill(self):
        now = time.monotonic()
        elapsed = now - self.updated
        self.tokens = min(self.capacity,
                          self.tokens + elapsed * self.refill_rate)
        self.updated = now

    def try_take(self) -> bool:
        self._refill()
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

    def retry_after(self) -> float:
        self._refill()
        if self.tokens >= 1.0:
            return 0.0
        return (1.0 - self.tokens) / self.refill_rate


class RateLimiter:
    """Per-key token buckets with a shared lock."""

    def __init__(self, capacity: int = 5, refill_per_second: float = 1 / 30,
                 max_concurrent: int = 2):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.max_concurrent = max_concurrent
        self._lock = threading.Lock()
        self._buckets: dict[str, TokenBucket] = {}
        self._active = 0

    def _bucket(self, key: str) -> TokenBucket:
        if key not in self._buckets:
            self._buckets[key] = TokenBucket(self.capacity,
                                             self.refill_per_second)
        return self._buckets[key]

    def allow(self, key: str) -> tuple[bool, float]:
        """(allowed?, retry_after_seconds). Also gates concurrency."""
        with self._lock:
            if self._active >= self.max_concurrent:
                return False, 1.0
            bucket = self._bucket(key)
            if bucket.try_take():
                self._active += 1
                return True, 0.0
            return False, bucket.retry_after()

    def release(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)


# Module-level default limiter used by the FastAPI app.
limiter = RateLimiter(capacity=5, refill_per_second=1 / 30, max_concurrent=2)


def reset_limiter():
    """Fresh limiter (used by tests to get clean buckets)."""
    global limiter
    limiter = RateLimiter(capacity=5, refill_per_second=1 / 30,
                          max_concurrent=2)
    return limiter
