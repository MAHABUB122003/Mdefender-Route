"""In-process sliding-window rate limiter.

A single-process limiter is enough for development and for a single resolver
worker. Production deployments should swap this for a Redis-backed limiter with
the same interface.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from .errors import ApiError


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str, *, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now))
                raise ApiError(
                    "RATE_LIMITED",
                    "Too many attempts. Please wait and try again.",
                    status=429,
                    details={"retry_after_seconds": retry_after},
                )

            if len(self._hits) > 25_000:
                stale = [
                    k for k, q in self._hits.items()
                    if not q or q[-1] < now - 3600
                ]
                for k in stale:
                    del self._hits[k]

            bucket.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = RateLimiter()
