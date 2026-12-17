"""Production hardening utilities: sliding-window rate limiter and security headers."""

from __future__ import annotations

import os
import threading
import time
from collections import deque


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP / bucket."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if self.max_requests <= 0:
            return True, 0
        ts = now if now is not None else time.monotonic()
        cutoff = ts - self.window_seconds
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (ts - q[0])) + 1)
                return False, retry_after
            q.append(ts)
            return True, 0


def configured_rate_limit_rpm() -> int:
    raw = os.environ.get("PREFLIGHT_RATE_LIMIT_PER_MIN", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            return 60
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return 0
    return 60


def configured_ai_rate_limit_rpm() -> int:
    """Dedicated stricter rate limit for Ask AI / Explain endpoints (default 5 req/min)."""
    raw = os.environ.get("PREFLIGHT_AI_RATE_LIMIT_PER_MIN", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            return 5
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return 0
    return 5
