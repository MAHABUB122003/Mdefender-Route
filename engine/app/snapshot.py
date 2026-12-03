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
        self._ip_cache: dict[str, tuple[float, Snapshot | None]] = {}
        self._client = httpx.AsyncClient(timeout=0.5)
        self.fetch_errors = 0

    async def close(self) -> None:
        await self._client.aclose()

    @staticmethod
    def _prune(store: dict[str, tuple[float, Snapshot | None]]) -> None:
        if len(store) > 50_000:
            cutoff = time.monotonic() - 60.0
            for k in [k for k, (ts, _) in store.items() if ts < cutoff]:
                store.pop(k, None)

    async def _fetch(
        self,
        store: dict[str, tuple[float, Snapshot | None]],
        cache_key: str,
        path: str,
        *,
        allow_default_fallback: bool,
    ) -> Snapshot | None:
        now = time.monotonic()
        cached = store.get(cache_key)
        if cached and now - cached[0] < (self.ttl if cached[1] else self.negative_ttl):
            return cached[1]

        self._prune(store)
        try:
            response = await self._client.get(
                f"{self.base_url}{path}",
                headers={"X-Resolver-Secret": self.secret},
            )
        except httpx.HTTPError:
            self.fetch_errors += 1
            if cached and cached[1]:
                return cached[1]  # serve stale rather than drop protection
            if allow_default_fallback:
                fallback = Snapshot.from_api({**DEFAULT_POLICY, "key": cache_key})
                store[cache_key] = (now, fallback)
                return fallback
            return None

        if response.status_code == 404:
            store[cache_key] = (now, None)
            return None

        if response.status_code != 200:
            self.fetch_errors += 1
            if cached and cached[1]:
                return cached[1]
            if allow_default_fallback:
                fallback = Snapshot.from_api({**DEFAULT_POLICY, "key": cache_key})
                store[cache_key] = (now, fallback)
                return fallback
            return None

        snapshot = Snapshot.from_api(response.json())
        store[cache_key] = (now, snapshot)
        return snapshot

    async def get(self, key: str) -> Snapshot | None:
        return await self._fetch(
            self._cache,
            key,
            f"/api/v1/internal/snapshot/{key}",
            allow_default_fallback=key in ("default", "local"),
        )

    async def get_by_ip(self, client_ip: str) -> Snapshot | None:
        return await self._fetch(
            self._ip_cache,
            client_ip,
            f"/api/v1/internal/snapshot-by-ip/{client_ip}",
            allow_default_fallback=False,
        )

    @property
    def size(self) -> int:
        return len(self._cache) + len(self._ip_cache)
