"""Snapshot cache: pulls the network policy from the control plane and caches it."""

from __future__ import annotations

import time
import httpx
from .pipeline import Snapshot

DEFAULT_POLICY = {
    "network_id": "default",
    "key": "default",
    "version": "v1",
    "categories": {
        "adult": True,
        "gambling": True,
        "betting": True,
        "phishing": True,
        "malware": True,
        "suspicious": True,
        "ads": True,
        "downloads": True,
        "crypto": True,
        "social": False,
        "streaming": False,
        "gaming": False,
    },
    "rules": [],
    "safesearch": True,
    "block_doh": True,
    "timezone": "Asia/Dhaka",
    "schedules": [],
}


class SnapshotCache:
    def __init__(
        self,
        *,
        base_url: str,
        secret: str,
        ttl: float = 10.0,
        negative_ttl: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self._cache: dict[str, tuple[float, Snapshot | None]] = {
            "default": (time.monotonic(), Snapshot.from_api(DEFAULT_POLICY)),
            "local": (time.monotonic(), Snapshot.from_api(DEFAULT_POLICY)),
        }
        self._client = httpx.AsyncClient(timeout=0.5)
        self.fetch_errors = 0

    async def close(self) -> None:
        await self._client.aclose()

    async def get(self, key: str) -> Snapshot | None:
        now = time.monotonic()
        cached = self._cache.get(key)
        if cached and now - cached[0] < (self.ttl if cached[1] else self.negative_ttl):
            return cached[1]

        try:
            response = await self._client.get(
                f"{self.base_url}/api/v1/internal/snapshot/{key}",
                headers={"X-Resolver-Secret": self.secret},
            )
        except httpx.HTTPError:
            self.fetch_errors += 1
            if cached and cached[1]:
                return cached[1]  # serve stale rather than drop protection
            fallback = Snapshot.from_api({**DEFAULT_POLICY, "key": key})
            self._cache[key] = (now, fallback)
            return fallback

        if response.status_code == 404:
            self._cache[key] = (now, None)
            return None

        if response.status_code != 200:
            self.fetch_errors += 1
            if cached and cached[1]:
                return cached[1]
            fallback = Snapshot.from_api({**DEFAULT_POLICY, "key": key})
            self._cache[key] = (now, fallback)
            return fallback

        snapshot = Snapshot.from_api(response.json())
        self._cache[key] = (now, snapshot)
        return snapshot

    @property
    def size(self) -> int:
        return len(self._cache)
