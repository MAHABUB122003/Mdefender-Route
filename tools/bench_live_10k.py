#!/usr/bin/env python3
"""Live 10,000-domain end-to-end benchmark against the running MDefender Engine.

Tests real domains across Phishing, Malware, Adult, Gambling, VPN/Anti-Bypass,
Ads/Tracking, and Safe Benign domains via RFC 8484 Wire DNS-over-HTTPS
(against a live Mongo-backed network with `vpn=True` and `block_doh=True`)
plus a 500-domain live UDP Port-53 verification sweep.
"""

from __future__ import annotations

import asyncio
import json
import statistics
import struct
import sys
import time
import urllib.request
from pathlib import Path

import httpx
from dnslib import DNSRecord

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ROOT / "Datasets"

sys.path.insert(0, str(ROOT / "engine"))
from app.patterns import DOH_ENDPOINTS, VPN_BYPASS_ENDPOINTS  # noqa: E402

BACKEND = "http://127.0.0.1:8001/api/v1"
ENGINE_DOH = "http://127.0.0.1:8053"
UDP_HOST = "192.168.1.105"


def sample_feed(path: Path, count: int, exclude: set[str]) -> list[str]:
    lines: list[str] = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            d = raw.strip().lower().rstrip(".")
            if not d or d.startswith("#") or "." not in d or len(d) > 200:
                continue
            if d not in exclude:
                lines.append(d)
    if len(lines) <= count:
        picked = lines
    else:
        step = len(lines) / count
        picked = [lines[int(i * step)] for i in range(count)]
    exclude.update(picked)
    return picked


def load_benchmark_10k() -> dict[str, list[str]]:
    seen: set[str] = set()
    groups: dict[str, list[str]] = {}

    # 1. VPN & Anti-Bypass: include all explicit VPN/DoH endpoints + strided antibypass feed
    vpn_list: list[str] = []
    vpn_json = json.loads((DATASETS / "vpn_signatures.json").read_text(encoding="utf-8"))
    for app in (vpn_json.get("vpn_apps") or {}).values():
        for d in app.get("domains") or []:
            d = d.strip().lower()
            if d and d not in seen:
                vpn_list.append(d)
                seen.add(d)
    for d in sorted(VPN_BYPASS_ENDPOINTS | DOH_ENDPOINTS):
        if d not in seen:
            vpn_list.append(d)
            seen.add(d)
    need_vpn = max(0, 1500 - len(vpn_list))
    vpn_list.extend(sample_feed(DATASETS / "antibypass_fresh_feeds.txt", need_vpn, seen))
    groups["vpn_antibypass"] = vpn_list[:1500]

    # 2. Phishing, Malware, Adult, Gambling, Ads, Benign
    groups["phishing"] = sample_feed(DATASETS / "phishing_fresh_feeds.txt", 1500, seen)
    groups["malware"] = sample_feed(DATASETS / "malware_fresh_feeds.txt", 1500, seen)
    groups["adult"] = sample_feed(DATASETS / "adult_fresh_feeds.txt", 1500, seen)
    groups["gambling"] = sample_feed(DATASETS / "gambling_fresh_feeds.txt", 1500, seen)
    groups["ads"] = sample_feed(DATASETS / "ads_fresh_feeds.txt", 1000, seen)
    groups["safe_benign"] = sample_feed(DATASETS / "tranco_top_1m_clean_safe.txt", 1500, seen)
    return groups


def build_dns_query(domain: str) -> bytes:
    return bytes(DNSRecord.question(domain, "A").pack())


def parse_blocked(wire: bytes) -> bool:
    rec = DNSRecord.parse(wire)
    return [str(r.rdata) for r in rec.rr if r.rtype == 1] == ["0.0.0.0"]


def api_json(method: str, url: str, payload: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode()
        return resp.status, (json.loads(raw) if raw else {})


def setup_live_network() -> tuple[str, str, str]:
    email = "bench10k_runner@example.com"
    pw = "BenchPass!2026"
    try:
        _, auth = api_json(
            "POST",
            f"{BACKEND}/auth/login",
            {"email": email, "password": pw, "remember_me": False},
        )
    except Exception:
        _, auth = api_json(
            "POST",
            f"{BACKEND}/auth/register",
            {
                "email": email,
                "password": pw,
                "confirm_password": pw,
                "name": "Live 10k Benchmark",
                "accept_terms": True,
            },
        )
    token = auth["access_token"]
    _, net = api_json(
        "POST",
        f"{BACKEND}/networks",
        {"name": "Live 10k Bench Net", "type": "office", "router_vendor": "mikrotik"},
        token=token,
    )
    net_id = net["id"]
    net_key = net["dns"]["key"]
    api_json(
        "PATCH",
        f"{BACKEND}/networks/{net_id}",
        {"settings": {"safesearch": True, "block_doh": True, "logging_days": 7}},
        token=token,
    )
    api_json(
        "PATCH",
        f"{BACKEND}/networks/{net_id}/categories",
        {
            "categories": {
                "adult": True,
                "gambling": True,
                "betting": True,
                "phishing": True,
                "malware": True,
                "downloads": True,
                "suspicious": True,
                "ads": True,
                "crypto": True,
                "vpn": True,
                "social": False,
                "streaming": False,
                "gaming": False,
            }
        },
        token=token,
    )
    return token, net_id, net_key


def cleanup_live_network(token: str, net_id: str) -> None:
    req = urllib.request.Request(
        f"{BACKEND}/networks/{net_id}",
        headers={"Authorization": f"Bearer {token}"},
        method="DELETE",
    )
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass


async def run_live_doh_bench(net_key: str, groups: dict[str, list[str]]) -> dict[str, dict]:
    items = [(cat, d) for cat, doms in groups.items() for d in doms]
    sem = asyncio.Semaphore(100)
    results: dict[str, dict] = {
        cat: {"total": len(doms), "blocked": 0, "allowed": 0, "errors": 0, "misses": [], "lat_ms": []}
        for cat, doms in groups.items()
    }

    limits = httpx.Limits(max_connections=120, max_keepalive_connections=60)
    async with httpx.AsyncClient(base_url=ENGINE_DOH, timeout=5.0, limits=limits, trust_env=False) as client:
        # Warm snapshot cache before timing
        await client.post(
            f"/dns-query/{net_key}",
            content=build_dns_query("doubleclick.net"),
            headers={"Content-Type": "application/dns-message"},
        )

        async def query_one(cat: str, domain: str) -> None:
            pkt = build_dns_query(domain)
            async with sem:
                t0 = time.perf_counter()
                try:
                    resp = await client.post(
                        f"/dns-query/{net_key}",
                        content=pkt,
                        headers={"Content-Type": "application/dns-message"},
                    )
                    dt = (time.perf_counter() - t0) * 1000
                    results[cat]["lat_ms"].append(dt)
                    if resp.status_code != 200:
                        results[cat]["errors"] += 1
                        return
                    if parse_blocked(resp.content):
                        results[cat]["blocked"] += 1
                        if cat == "safe_benign" and len(results[cat]["misses"]) < 10:
                            results[cat]["misses"].append(domain)
                    else:
                        results[cat]["allowed"] += 1
                        if cat != "safe_benign" and len(results[cat]["misses"]) < 10:
                            results[cat]["misses"].append(domain)
                except Exception:
                    results[cat]["errors"] += 1

        started = time.perf_counter()
        await asyncio.gather(*(query_one(cat, d) for cat, d in items))
        elapsed = time.perf_counter() - started

    results["_meta"] = {"total": len(items), "elapsed_s": elapsed, "qps": len(items) / elapsed}
    return results


async def run_live_udp_sample(groups: dict[str, list[str]]) -> dict[str, tuple[int, int]]:
    sample_cats = {
        "phishing": groups["phishing"][:100],
        "malware": groups["malware"][:100],
        "adult": groups["adult"][:100],
        "gambling": groups["gambling"][:100],
        "ads": groups["ads"][:100],
        "safe_benign": groups["safe_benign"][:100],
    }

    class Proto(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.pending: dict[int, asyncio.Future[bytes]] = {}
            self.transport = None

        def connection_made(self, transport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr) -> None:
            tid = struct.unpack("!H", data[:2])[0]
            fut = self.pending.pop(tid, None)
            if fut and not fut.done():
                fut.set_result(data)

    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(Proto, remote_addr=(UDP_HOST, 53))
    out: dict[str, tuple[int, int]] = {}
    tid_counter = 1000
    try:
        for cat, doms in sample_cats.items():
            blocked = 0
            for d in doms:
                tid_counter = (tid_counter + 1) % 60000 + 1
                pkt = bytearray(build_dns_query(d))
                struct.pack_into("!H", pkt, 0, tid_counter)
                fut: asyncio.Future[bytes] = loop.create_future()
                proto.pending[tid_counter] = fut
                transport.sendto(bytes(pkt))
                try:
                    raw = await asyncio.wait_for(fut, timeout=3.0)
                    if parse_blocked(raw):
                        blocked += 1
                except asyncio.TimeoutError:
                    proto.pending.pop(tid_counter, None)
            out[cat] = (blocked, len(doms))
    finally:
        transport.close()
    return out


async def main() -> int:
    groups = load_benchmark_10k()
    total = sum(len(v) for v in groups.values())
    print(f"Loaded {total:,} live benchmark domains:")
    for cat, doms in groups.items():
        print(f"  - {cat:16s}: {len(doms):,}")

    token, net_id, net_key = setup_live_network()
    print(f"Created live Mongo test network key={net_key} (vpn=True, block_doh=True)")
    try:
        res = await run_live_doh_bench(net_key, groups)
        meta = res.pop("_meta")
        print(f"\n=== LIVE DoH RESULTS ({meta['total']:,} queries in {meta['elapsed_s']:.2f}s -> {meta['qps']:.1f} QPS) ===")
        all_lats: list[float] = []
        threat_total = threat_blocked = 0
        for cat, row in res.items():
            lats = sorted(row["lat_ms"])
            all_lats.extend(lats)
            p50 = lats[len(lats) // 2] if lats else 0.0
            p95 = lats[int(len(lats) * 0.95)] if lats else 0.0
            pct = (row["blocked"] / row["total"] * 100) if row["total"] else 0.0
            if cat != "safe_benign":
                threat_total += row["total"]
                threat_blocked += row["blocked"]
                print(f"  {cat:16s}: {row['blocked']:4d}/{row['total']:4d} BLOCKED ({pct:6.2f}%) | err={row['errors']} | p50={p50:.2f}ms p95={p95:.2f}ms | sample_misses={row['misses'][:5]}")
            else:
                fp_pct = row["blocked"] / row["total"] * 100
                print(f"  {cat:16s}: {row['allowed']:4d}/{row['total']:4d} ALLOWED | FP={row['blocked']} ({fp_pct:.2f}%) | err={row['errors']} | p50={p50:.2f}ms | sample_fps={row['misses'][:5]}")
        print(f"Overall Threat Block Rate: {threat_blocked}/{threat_total} ({threat_blocked/threat_total*100:.2f}%)")

        udp_res = await run_live_udp_sample(groups)
        print(f"\n=== LIVE UDP {UDP_HOST}:53 SAMPLE (600 queries) ===")
        for cat, (blk, tot) in udp_res.items():
            label = "BLOCKED" if cat != "safe_benign" else "FP_BLOCKED"
            print(f"  {cat:16s}: {blk:3d}/{tot:3d} {label}")
    finally:
        cleanup_live_network(token, net_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
