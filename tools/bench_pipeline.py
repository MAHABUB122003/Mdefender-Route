"""Micro-benchmark for the decision pipeline only (no sockets, no upstream).

Usage:
    python tools/bench_pipeline.py --iterations 50000
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

from app.pipeline import Pipeline, Snapshot  # noqa: E402

CATEGORIES = {
    "adult": True,
    "gambling": True,
    "betting": True,
    "phishing": True,
    "malware": True,
    "suspicious": True,
    "ads": True,
    "social": False,
    "streaming": False,
    "gaming": False,
    "downloads": True,
    "crypto": True,
}

DOMAINS = [
    "pornhub.com",
    "1xbet.com",
    "doubleclick.net",
    "babu88-login.xyz",
    "google.com",
    "youtube.com",
    "wikipedia.org",
    "tiktok.com",
    "github.com",
    "some-unlisted-blog.dev",
    "docs.python.org",
    "mail.google.com",
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=50000)
    parser.add_argument("--ml", default="")
    args = parser.parse_args()

    snapshot = Snapshot.from_api(
        {
            "network_id": "bench",
            "key": "bench",
            "version": "v1",
            "categories": CATEGORIES,
            "rules": [{"kind": "block", "domain": "example.com"}],
            "safesearch": True,
            "block_doh": False,
            "timezone": "Asia/Dhaka",
            "schedules": [],
        }
    )
    pipeline = Pipeline(ml_model_path=args.ml or None)

    latencies: list[float] = []
    start = time.perf_counter()
    for index in range(args.iterations):
        decision = pipeline.evaluate(DOMAINS[index % len(DOMAINS)], snapshot)
        latencies.append(decision.latency_ms)
    elapsed = time.perf_counter() - start

    latencies.sort()
    print(f"iterations      {args.iterations:,}")
    print(f"ml model        {'loaded' if pipeline.ml_enabled else 'not loaded'}")
    print(f"elapsed         {elapsed:.3f}s")
    print(f"decisions/sec   {args.iterations / elapsed:,.0f}")
    print(f"mean            {statistics.fmean(latencies) * 1000:.2f} us")
    print(f"p50             {latencies[len(latencies) // 2] * 1000:.2f} us")
    print(f"p95             {latencies[int(len(latencies) * 0.95)] * 1000:.2f} us")
    print(f"max             {latencies[-1] * 1000:.2f} us")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
