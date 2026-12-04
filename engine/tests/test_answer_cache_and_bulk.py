"""Tests for DnsAnswerCache and multi-network EventSink bulk flushing."""

from __future__ import annotations

import asyncio

import httpx
from dnslib import QTYPE, RCODE, RR, A, DNSRecord

from app import server as server_mod
from app.config import settings
from app.events import EventSink
from app.pipeline import Snapshot
from app.server import Engine


def test_dns_answer_cache_hits_and_skips_servfail(monkeypatch):
    engine = Engine()
    engine.pipeline.ml = None

    monkeypatch.setattr(settings, "events_enabled", False)
    monkeypatch.setattr(settings, "require_linked_ip", False)
    monkeypatch.setattr(settings, "answer_cache_size", 500)
    monkeypatch.setattr(settings, "answer_cache_min_ttl", 30)
    monkeypatch.setattr(settings, "answer_cache_max_ttl", 300)

    snap = Snapshot.from_api(
        {
            "network_id": "net_cache",
            "key": "net_cache01",
            "version": "v1",
            "categories": {},
            "rules": [],
            "safesearch": False,
            "block_doh": False,
            "timezone": "Asia/Dhaka",
            "schedules": [],
        }
    )

    async def fake_get(key: str):
        return snap

    monkeypatch.setattr(engine.cache, "get", fake_get)

    upstream_calls = 0

    async def fake_exchange(raw: bytes, *, host: str, port: int, timeout: float):
        nonlocal upstream_calls
        upstream_calls += 1
        req = DNSRecord.parse(raw)
        reply = req.reply()
        qname = str(req.q.qname).rstrip(".").lower()
        if qname == "flaky.example":
            reply.header.rcode = RCODE.SERVFAIL
            return bytes(reply.pack())
        reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
        return bytes(reply.pack())

    monkeypatch.setattr(server_mod, "exchange", fake_exchange)

    async def run_cases():
        q1 = DNSRecord.question("example.com", "A")
        q1.header.id = 0x1111
        r1 = await engine.resolve(bytes(q1.pack()), "10.0.0.1", network_key="net_cache01")
        assert r1 is not None
        p1 = DNSRecord.parse(r1)
        assert p1.header.id == 0x1111
        assert [str(r.rdata) for r in p1.rr] == ["93.184.216.34"]
        assert upstream_calls == 1
        assert engine.answer_cache.misses == 1

        # Second query with different tx id & mixed case must hit answer_cache
        q2 = DNSRecord.question("Example.COM", "A")
        q2.header.id = 0x2222
        r2 = await engine.resolve(bytes(q2.pack()), "10.0.0.2", network_key="net_cache01")
        assert r2 is not None
        p2 = DNSRecord.parse(r2)
        assert p2.header.id == 0x2222
        assert str(p2.q.qname).rstrip(".") == "Example.COM"
        assert [str(r.rdata) for r in p2.rr] == ["93.184.216.34"]
        assert upstream_calls == 1
        assert engine.answer_cache.hits == 1

        # SERVFAIL must never be cached
        qf = DNSRecord.question("flaky.example", "A")
        await engine.resolve(bytes(qf.pack()), "10.0.0.1", network_key="net_cache01")
        await engine.resolve(bytes(qf.pack()), "10.0.0.1", network_key="net_cache01")
        assert upstream_calls == 3

    asyncio.run(run_cases())


def test_event_sink_bulk_flush_and_legacy_fallback():
    async def run_bulk():
        requests_seen: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            requests_seen.append(request.url.path)
            if request.url.path.endswith("/events/bulk"):
                return httpx.Response(202, json={"accepted": 3, "networks": 3})
            return httpx.Response(202, json={"accepted": 1})

        sink = EventSink(base_url="http://backend", secret="sec", batch_size=50)
        await sink._client.aclose()
        sink._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

        await sink.add("net_a", {"domain": "a.com", "action": "allowed", "layer": "DEFAULT"})
        await sink.add("net_b", {"domain": "b.com", "action": "blocked", "layer": "L2_SIGNATURE"})
        await sink.add("net_c", {"domain": "c.com", "action": "allowed", "layer": "DEFAULT"})
        await sink.flush()
        await sink._client.aclose()

        assert requests_seen == ["/api/v1/internal/events/bulk"]
        assert sink.delivered == 3
        assert sink.failed == 0
        assert sink.pending == 0

    asyncio.run(run_bulk())

    async def run_fallback():
        requests_seen: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            requests_seen.append(request.url.path)
            if request.url.path.endswith("/events/bulk"):
                return httpx.Response(404, json={"detail": "Not Found"})
            return httpx.Response(202, json={"accepted": 1})

        sink = EventSink(base_url="http://backend", secret="sec", batch_size=50)
        await sink._client.aclose()
        sink._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

        await sink.add("net_a", {"domain": "a.com", "action": "allowed", "layer": "DEFAULT"})
        await sink.add("net_b", {"domain": "b.com", "action": "blocked", "layer": "L2_SIGNATURE"})
        await sink.flush()
        await sink._client.aclose()

        assert requests_seen == [
            "/api/v1/internal/events/bulk",
            "/api/v1/internal/events",
            "/api/v1/internal/events",
        ]
        assert sink._bulk_supported is False
        assert sink.delivered == 2
        assert sink.failed == 0

    asyncio.run(run_fallback())
