"""Production hardening utilities: rate limiters (memory + Redis), SSRF URL validation, and input guards."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import threading
import time
from collections import deque
from urllib.parse import urlparse

logger = logging.getLogger("preflight.hardening")

_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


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


class RedisSlidingWindowRateLimiter:
    """Redis-backed sliding-window rate limiter with automatic in-memory fallback."""

    def __init__(
        self,
        redis_client: object | None,
        max_requests: int = 60,
        window_seconds: int = 60,
        prefix: str = "preflight:rl",
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._redis = redis_client
        self._prefix = prefix
        self._fallback = SlidingWindowRateLimiter(max_requests=max_requests, window_seconds=window_seconds)

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        if self.max_requests <= 0:
            return True, 0
        if self._redis is None:
            return self._fallback.allow(key, now=now)
        ts = now if now is not None else time.time()
        cutoff = ts - self.window_seconds
        rkey = f"{self._prefix}:{key}"
        try:
            pipe = self._redis.pipeline()  # type: ignore[attr-defined]
            pipe.zremrangebyscore(rkey, "-inf", cutoff)
            pipe.zcard(rkey)
            _, count = pipe.execute()
            if int(count) >= self.max_requests:
                oldest = self._redis.zrange(rkey, 0, 0, withscores=True)  # type: ignore[attr-defined]
                if oldest:
                    retry = max(1, int(self.window_seconds - (ts - float(oldest[0][1]))) + 1)
                else:
                    retry = self.window_seconds
                return False, retry
            member = f"{ts}:{time.monotonic_ns()}"
            pipe2 = self._redis.pipeline()  # type: ignore[attr-defined]
            pipe2.zadd(rkey, {member: ts})
            pipe2.expire(rkey, self.window_seconds + 5)
            pipe2.execute()
            return True, 0
        except Exception:
            return self._fallback.allow(key)


def build_rate_limiter(max_requests: int, window_seconds: int = 60, prefix: str = "preflight:rl") -> SlidingWindowRateLimiter | RedisSlidingWindowRateLimiter:
    redis_url = os.environ.get("PREFLIGHT_REDIS_URL", "").strip()
    if redis_url and max_requests > 0:
        try:
            import redis

            client = redis.Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
            return RedisSlidingWindowRateLimiter(client, max_requests=max_requests, window_seconds=window_seconds, prefix=prefix)
        except Exception as exc:
            logger.warning("Redis rate limiter initialization failed, using in-memory limiter: %s", exc)
    return SlidingWindowRateLimiter(max_requests=max_requests, window_seconds=window_seconds)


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


def configured_auth_rate_limit_rpm() -> int:
    """Brute-force rate limit for login / register / guest endpoints (default 15 req/min)."""
    raw = os.environ.get("PREFLIGHT_AUTH_RATE_LIMIT_PER_MIN", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            return 15
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return 0
    return 15


def validate_identifier(value: str, label: str = "identifier") -> str:
    clean = value.strip()
    if not clean or not _ID_RE.match(clean) or ".." in clean:
        raise ValueError(f"Invalid {label}.")
    return clean


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_loopback: bool) -> bool:
    if ip_obj.is_loopback:
        return not allow_loopback
    return (
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_http_url(url: str, *, allow_localhost: bool = False) -> str:
    """Validate an HTTP(S) URL and block SSRF targets (cloud metadata, RFC1918, link-local)."""
    clean = url.strip()
    if not clean:
        return ""
    parsed = urlparse(clean)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must start with http:// or https:// and include a valid host.")
    if parsed.username or parsed.password:
        raise ValueError("URLs must not embed credentials.")
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host:
        raise ValueError("URL is missing a hostname.")
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"Blocked metadata host: {host}")
    if host in _LOCAL_HOSTS:
        if not allow_localhost:
            raise ValueError("Localhost/loopback URLs are not allowed.")
        return clean

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip_obj, allow_loopback=allow_localhost):
            raise ValueError(f"Blocked private or internal IP address: {host}")
        return clean
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise

    # Resolve hostname if DNS is available; block if it resolves to internal/metadata IPs
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            addr = info[4][0].split("%")[0]
            try:
                resolved_ip = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if _is_disallowed_ip(resolved_ip, allow_loopback=allow_localhost):
                raise ValueError(f"Hostname `{host}` resolves to a blocked internal IP ({addr}).")
    except socket.gaierror:
        pass
    return clean
