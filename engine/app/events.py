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
        self.secret = secret
        self.flush_seconds = flush_seconds
        self.batch_size = batch_size
        self._buffer: dict[str, list[dict]] = defaultdict(list)
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(timeout=4.0)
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
            self._buffer[network_key].append(event)
            over_limit = len(self._buffer[network_key]) >= self.batch_size
        if over_limit:
            asyncio.create_task(self.flush())

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self.flush_seconds)
            try:
                await self.flush()
            except Exception:  # noqa: BLE001 - never kill the flush loop
                logger.exception("event flush failed")

    async def flush(self) -> None:
        async with self._lock:
            batches = {
                key: events[: self.batch_size]
                for key, events in self._buffer.items()
                if events
            }
            for key, batch in batches.items():
                self._buffer[key] = self._buffer[key][len(batch) :]

        for key, batch in batches.items():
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

    @property
    def pending(self) -> int:
        return sum(len(events) for events in self._buffer.values())
