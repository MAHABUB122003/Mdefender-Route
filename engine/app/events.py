"""Batched event delivery to the control plane, grouped per network."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict

import httpx

logger = logging.getLogger("mdefender.events")


class EventSink:
    def __init__(
        self,
        *,
        base_url: str,
        secret: str,
        flush_seconds: float = 1.5,
        batch_size: int = 50,
    ) -> None:
        self.url = f"{base_url.rstrip('/')}/api/v1/internal/events"
        self.bulk_url = f"{self.url}/bulk"
        self.flush_seconds = flush_seconds
        self.batch_size = batch_size
        self.secret = secret
        self._buffer: dict[str, list[dict]] = defaultdict(list)
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(timeout=4.0)
        self._bulk_supported = True
        self.delivered = 0
        self.failed = 0
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="event-flush")

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        await self.flush()
        await self._client.aclose()

    async def add(self, network_key: str, event: dict) -> None:
        async with self._lock:
            buf = self._buffer[network_key]
            if len(buf) >= 2000:
                del buf[: len(buf) - 1999]
            buf.append(event)
            over_limit = len(buf) >= self.batch_size
        if over_limit:
            asyncio.create_task(self.flush())

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self.flush_seconds)
            try:
                await self.flush()
            except Exception:  # noqa: BLE001 - never kill the flush loop
                logger.exception("event flush failed")

    async def _post_single_batches(self, items: list[tuple[str, list[dict]]]) -> None:
        for key, batch in items:
            payload = {"network_key": key, "events": batch}
            try:
                response = await self._client.post(
                    self.url, json=payload, headers={"X-Resolver-Secret": self.secret}
                )
            except httpx.HTTPError:
                self.failed += len(batch)
                continue

            if response.status_code >= 400:
                self.failed += len(batch)
            else:
                self.delivered += len(batch)

    async def flush(self) -> None:
        async with self._lock:
            batches = {
                key: events[: self.batch_size]
                for key, events in self._buffer.items()
                if events
            }
            for key, batch in batches.items():
                remaining = self._buffer[key][len(batch) :]
                if remaining:
                    self._buffer[key] = remaining
                else:
                    self._buffer.pop(key, None)

        if not batches:
            return

        items = list(batches.items())
        if len(items) == 1 or not self._bulk_supported:
            await self._post_single_batches(items)
            return

        for offset in range(0, len(items), 200):
            chunk = items[offset : offset + 200]
            chunk_count = sum(len(batch) for _, batch in chunk)
            payload = {
                "batches": [{"network_key": key, "events": batch} for key, batch in chunk]
            }
            try:
                response = await self._client.post(
                    self.bulk_url,
                    json=payload,
                    headers={"X-Resolver-Secret": self.secret},
                )
            except httpx.HTTPError:
                self.failed += chunk_count
                continue

            if response.status_code == 404:
                self._bulk_supported = False
                await self._post_single_batches(chunk)
            elif response.status_code >= 400:
                self.failed += chunk_count
            else:
                self.delivered += chunk_count

    @property
    def pending(self) -> int:
        return sum(len(events) for events in self._buffer.values())
