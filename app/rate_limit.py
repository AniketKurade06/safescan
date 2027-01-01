"""In-memory sliding-window per-IP rate limiter safe behind trusted proxies."""

from __future__ import annotations

import ipaddress
import math
import time
from collections import defaultdict, deque
from collections.abc import Callable
from threading import Lock

from fastapi import Request


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract_client_ip(request: Request, *, trusted_proxy_count: int = 0) -> str:
    """Return the real client IP without trusting spoofable X-Forwarded-For values.

    - When trusted_proxy_count == 0, X-Forwarded-For is ignored completely.
    - When trusted_proxy_count > 0 (e.g. 1 behind Render's proxy), takes the
      rightmost entry added by the trusted proxy (index -trusted_proxy_count),
      ignoring client-supplied leftmost entries.
    """
    peer_ip = request.client.host if request.client and request.client.host else "unknown"
    if trusted_proxy_count <= 0:
        return peer_ip

    xff = request.headers.get("x-forwarded-for", "")
    if not xff:
        return peer_ip

    hops = [part.strip() for part in xff.split(",") if part.strip()]
    if len(hops) < trusted_proxy_count:
        return peer_ip

    candidate = hops[-trusted_proxy_count]
    if not _is_valid_ip(candidate):
        return peer_ip
    return candidate


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by client IP."""

    def __init__(
        self,
        max_requests: int = 10,
        window_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, client_ip: str) -> tuple[bool, int]:
        """Record a request if allowed. Returns (allowed, retry_after_seconds)."""
        now = self._clock()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets[client_ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, math.ceil(self.window_seconds - (now - bucket[0])))
                return False, retry_after

            bucket.append(now)
            return True, 0
