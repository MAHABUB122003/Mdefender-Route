"""Tests for strict Linked-IP & DoH network-key authorization in the DNS Engine."""

from __future__ import annotations

import asyncio

from dnslib import RCODE, DNSRecord

from app.config import settings
from app.pipeline import Snapshot
from app.server import Engine


def test_strict_linked_ip_refuses_unknown_ip_and_allows_linked_ip(monkeypatch):
    engine = Engine()
    engine.pipeline.ml = None

    monkeypatch.setattr(settings, "default_network_key", "default")
    monkeypatch.setattr(settings, "require_linked_ip", True)
    monkeypatch.setattr(settings, "require_network_key", True)
    monkeypatch.setattr(settings, "events_enabled", False)

    alice_snap = Snapshot.from_api(
        {
            "network_id": "net_a",
            "key": "net_alice01",
            "version": "v1",
            "categories": {"gambling": True, "betting": True},
            "rules": [{"kind": "block", "domain": "blocked-for-alice.example"}],
            "safesearch": True,
            "block_doh": True,
            "timezone": "Asia/Dhaka",
            "schedules": [],
        }
    )

    async def fake_get_by_ip(ip: str):
        if ip == "103.120.10.50":
            return alice_snap
        return None

    async def fake_get(key: str):
        if key == "net_alice01":
            return alice_snap
        return None

    monkeypatch.setattr(engine.cache, "get_by_ip", fake_get_by_ip)
    monkeypatch.setattr(engine.cache, "get", fake_get)

    query = DNSRecord.question("blocked-for-alice.example", "A").pack()

    async def run_cases():
        # 1. Stranger IP on port 53 must be REFUSED
        stranger_raw = await engine.resolve(query, "45.67.89.10")
        assert stranger_raw is not None
        assert DNSRecord.parse(stranger_raw).header.rcode == RCODE.REFUSED

        # 2. Alice's linked IP resolves under Alice's custom policy
        alice_raw = await engine.resolve(query, "103.120.10.50")
        assert alice_raw is not None
        alice_reply = DNSRecord.parse(alice_raw)
        assert alice_reply.header.rcode == RCODE.NOERROR
        assert [str(r.rdata) for r in alice_reply.rr] == ["0.0.0.0"]

        # 3. Unknown DoH network key is REFUSED
        bad_doh = await engine.resolve(query, "103.120.10.50", network_key="net_invalid")
        assert bad_doh is not None
        assert DNSRecord.parse(bad_doh).header.rcode == RCODE.REFUSED

        # 4. Valid DoH network key resolves properly
        good_doh = await engine.resolve(query, "45.67.89.10", network_key="net_alice01")
        assert good_doh is not None
        good_reply = DNSRecord.parse(good_doh)
        assert good_reply.header.rcode == RCODE.NOERROR
        assert [str(r.rdata) for r in good_reply.rr] == ["0.0.0.0"]

    asyncio.run(run_cases())
