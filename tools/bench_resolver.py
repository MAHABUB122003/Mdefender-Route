"""Resolver load test.

Sends N queries over UDP from one process, with per-query round-trip timing.
This measures the resolver plus the local loopback; it is not an internet
latency benchmark.

Usage:
    python tools/bench_resolver.py --queries 3000 --concurrency 100
"""

from __future__ import annotations

import argparse
import asyncio
import random
import statistics
import time

from dnslib import DNSRecord

DOMAINS = [
    "pornhub.com",
    "1xbet.com",
    "doubleclick.net",
    "google.com",
    "youtube.com",
    "wikipedia.org",
    "tiktok.com",
    "babu88-login.xyz",
    "github.com",
    "some-unlisted-blog.dev",
]

# Blocked domains answer from policy without an upstream lookup, which isolates
# resolver throughput from internet latency.
BLOCKED_DOMAINS = ["pornhub.com", "1xbet.com", "doubleclick.net", "babu88-login.xyz"]


class Client(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.pending: dict[int, tuple[asyncio.Future, float]] = {}

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
        if len(data) < 2:
            return
        request_id = int.from_bytes(data[:2], "big")
        entry = self.pending.pop(request_id, None)
        if entry and not entry[0].done():
            entry[0].set_result((time.perf_counter() - entry[1], data))


async def run(args: argparse.Namespace) -> int:
    loop = asyncio.get_running_loop()
    transport, client = await loop.create_datagram_endpoint(
        Client, remote_addr=(args.host, args.port)
    )

    latencies: list[float] = []
    blocked = 0
    failures = 0
    lock = asyncio.Lock()
    semaphore = asyncio.Semaphore(args.concurrency)

    async def query(index: int) -> None:
        nonlocal blocked, failures
        async with semaphore:
            request_id = random.randint(1, 65535)
            pool = BLOCKED_DOMAINS if args.pool == "blocked" else DOMAINS
            request = DNSRecord.question(pool[index % len(pool)])
            request.header.id = request_id

            future: asyncio.Future = loop.create_future()
            client.pending[request_id] = (future, time.perf_counter())
            transport.sendto(request.pack())

            try:
                elapsed, data = await asyncio.wait_for(future, timeout=args.timeout)
            except (TimeoutError, asyncio.TimeoutError):
                client.pending.pop(request_id, None)
                async with lock:
                    failures += 1
                return

            is_blocked = False
            try:
                reply = DNSRecord.parse(data)
                is_blocked = any(str(rr.rdata) == "0.0.0.0" for rr in reply.rr)
            except Exception:  # noqa: BLE001 - parse failure is not a timeout
                pass

            async with lock:
                latencies.append(elapsed * 1000)
                if is_blocked:
                    blocked += 1

    start = time.perf_counter()
    await asyncio.gather(*(query(index) for index in range(args.queries)))
    elapsed = time.perf_counter() - start
    transport.close()

    if not latencies:
        print("no responses received")
        return 1

    latencies.sort()
    qps = len(latencies) / elapsed

    def percentile(fraction: float) -> float:
        index = min(len(latencies) - 1, int(len(latencies) * fraction))
        return latencies[index]

    print(f"host            {args.host}:{args.port}")
    print(f"queries sent    {args.queries}")
    print(f"responses       {len(latencies)}")
    print(f"timeouts        {failures}")
    print(f"blocked answers {blocked}")
    print(f"elapsed         {elapsed:.2f}s")
    print(f"throughput      {qps:,.0f} q/s")
    print(f"mean latency    {statistics.fmean(latencies):.3f} ms")
    print(f"p50             {percentile(0.50):.3f} ms")
    print(f"p95             {percentile(0.95):.3f} ms")
    print(f"p99             {percentile(0.99):.3f} ms")
    print(f"max             {latencies[-1]:.3f} ms")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="UDP resolver load test")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5354)
    parser.add_argument("--queries", type=int, default=2000)
    parser.add_argument("--concurrency", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument(
        "--pool",
        choices=["mixed", "blocked"],
        default="mixed",
        help="mixed includes allowed domains (upstream lookup); blocked isolates resolver work",
    )
    return asyncio.run(run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
