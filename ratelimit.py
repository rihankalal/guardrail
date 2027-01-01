"""A sliding-window rate limiter, kept in memory.

The counts are per process and are lost on restart. Several workers or servers would need
a shared store such as Redis.
"""
import math
import threading
import time

WINDOW_SECONDS = 60


class RateLimiter:
    def __init__(self, limit: int, window_seconds: float = WINDOW_SECONDS):
        if limit < 1:
            raise ValueError("A rate limit must be at least 1")
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, list[float]] = {}
        self._last_cleanup = time.monotonic()
        self._lock = threading.Lock()  # FastAPI runs these routes in several threads

    def hit(self, key: str) -> int:
        """Counts one attempt. Returns 0 if it is allowed, otherwise the seconds to wait."""
        now = time.monotonic()
        with self._lock:
            self._forget_old_keys(now)
            recent = [t for t in self._hits.get(key, []) if now - t < self.window_seconds]
            if len(recent) >= self.limit:
                return max(1, math.ceil(self.window_seconds - (now - recent[0])))
            self._hits[key] = [*recent, now]
            return 0

    def reset(self) -> None:
        with self._lock:
            self._hits = {}

    def _forget_old_keys(self, now: float) -> None:
        # Without this, trying endless usernames would slowly fill the memory
        if now - self._last_cleanup < self.window_seconds:
            return
        self._hits = {k: hits for k, hits in self._hits.items() if now - hits[-1] < self.window_seconds}
        self._last_cleanup = now
