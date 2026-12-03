"""Upstream resolution: forwards raw queries over UDP with in-memory LRU caching."""

from __future__ import annotations

import asyncio
import time
from dnslib import DNSRecord


class _Client(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001 - asyncio API
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


class DNSResponseCache:
    def __init__(self, maxsize: int = 20000, default_ttl: float = 300.0) -> None:
        self.maxsize = maxsize
        self.default_ttl = default_ttl
        self._cache: dict[tuple[str, int], tuple[float, bytes]] = {}

    def get(self, qname: str, qtype: int, query_id: int) -> bytes | None:
        now = time.monotonic()
        entry = self._cache.get((qname, qtype))
        if entry is None:
            return None
        expires_at, raw_reply = entry
        if now >= expires_at:
            self._cache.pop((qname, qtype), None)
            return None
        # Replace the 2-byte transaction ID in raw_reply with query_id
        return query_id.to_bytes(2, "big") + raw_reply[2:]

    def put(
        self,
        qname: str,
        qtype: int,
        reply: bytes,
        min_ttl: float = 30.0,
        max_ttl: float = 3600.0,
    ) -> None:
        now = time.monotonic()
        ttl = self.default_ttl
        try:
            parsed = DNSRecord.parse(reply)
            if parsed.rr:
                ttls = [r.ttl for r in parsed.rr if getattr(r, "ttl", None) is not None]
                if ttls:
                    ttl = min(ttls)
        except Exception:
            pass
        ttl = max(min_ttl, min(float(ttl), max_ttl))
        if len(self._cache) >= self.maxsize:
            items = sorted(self._cache.items(), key=lambda item: item[1][0])
            for k, _ in items[: len(items) // 5]:
                self._cache.pop(k, None)
        self._cache[(qname, qtype)] = (now + ttl, reply)

    def clear(self) -> None:
        self._cache.clear()


CACHE = DNSResponseCache()


async def exchange(
    query: bytes,
    *,
    host: str,
    port: int = 53,
    timeout: float = 2.0,
    use_cache: bool = True,
) -> bytes | None:
    qname = None
    qtype = None
    query_id = None

    if use_cache:
        try:
            parsed = DNSRecord.parse(query)
            qname = str(parsed.q.qname).rstrip(".").lower()
            qtype = int(parsed.q.qtype)
            query_id = int(parsed.header.id)
            cached_reply = CACHE.get(qname, qtype, query_id)
            if cached_reply is not None:
                return cached_reply
        except Exception:
            pass

    loop = asyncio.get_running_loop()
    attempts = 2 if timeout >= 0.8 else 1
    deadline = time.monotonic() + timeout

    for idx in range(attempts):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        per_try = min(remaining, timeout * 0.55) if (attempts == 2 and idx == 0) else remaining
        future: asyncio.Future[bytes] = loop.create_future()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _Client(future), remote_addr=(host, port)
            )
        except OSError:
            return None

        try:
            transport.sendto(query)
            result = await asyncio.wait_for(future, timeout=per_try)
            if use_cache and result and qname is not None and qtype is not None:
                CACHE.put(qname, qtype, result)
            return result
        except (TimeoutError, OSError):
            continue
        finally:
            transport.close()
    return None
