#!/usr/bin/env python3
"""
MDefender Route — Real 50,000 Unique Domains Benchmark from dataset_domains.csv
-------------------------------------------------------------------------------
Reads 50,000 DISTINCT, real-world domains directly from Datasets/dataset_domains.csv
and evaluates them through the MDefender decision pipeline.
"""

from __future__ import annotations

import csv
import os
import statistics
import sys
import time
from pathlib import Path

# Add engine directory to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot

CSV_PATH = Path(__file__).resolve().parents[1] / "Datasets" / "dataset_domains.csv"


def main() -> int:
    print(f"Reading 50,000 distinct domains from {CSV_PATH.name}...")

    if not CSV_PATH.exists():
        print(f"Error: {CSV_PATH} not found!")
        return 1

    safe_domains: list[tuple[str, int, str]] = []
    threat_domains: list[tuple[str, int, str]] = []

    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        header = next(reader, None)  # skip header
        for row in reader:
            if len(row) >= 3:
                domain = row[0].strip().lower()
                label = int(row[1].strip())
                category = row[2].strip()
                if label == 0 and len(safe_domains) < 25000:
                    safe_domains.append((domain, label, category))
                elif label == 1 and len(threat_domains) < 25000:
                    threat_domains.append((domain, label, category))
            if len(safe_domains) >= 25000 and len(threat_domains) >= 25000:
                break

    distinct_domains = safe_domains + threat_domains

    print(f"Loaded {len(distinct_domains):,} distinct, real-world domains.")
    print("Initializing MDefender Route Decision Pipeline...")

    snapshot = Snapshot.from_api(
        {
            "network_id": "real_bench",
            "key": "real_bench",
            "version": "v1",
            "categories": {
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
            },
            "rules": [],
            "safesearch": True,
            "block_doh": True,
            "timezone": "Asia/Dhaka",
            "schedules": [],
        }
    )
    pipeline = Pipeline(
        bloom_path=str(Path(__file__).resolve().parents[1] / "Datasets" / "threat_bloom.bin"),
        ml_model_path=str(Path(__file__).resolve().parents[1] / "Datasets" / "firewall_ml_model.pkl"),
    )

    print(f"Running evaluation on {len(distinct_domains):,} UNIQUE domains...")
    latencies: list[float] = []
    actions = {"allowed": 0, "blocked": 0, "rewritten": 0}

    t0 = time.perf_counter()
    for domain, label, cat in distinct_domains:
        d = pipeline.evaluate(domain, snapshot)
        latencies.append(d.latency_ms)
        actions[d.action] = actions.get(d.action, 0) + 1
    total_elapsed = time.perf_counter() - t0

    latencies.sort()
    mean_us = statistics.fmean(latencies) * 1000
    p50_us = latencies[len(latencies) // 2] * 1000
    p95_us = latencies[int(len(latencies) * 0.95)] * 1000
    max_us = latencies[-1] * 1000

    print("\n" + "=" * 60)
    print(" MDEFENDER ROUTE — 50,000 UNIQUE DOMAIN BENCHMARK RESULTS")
    print("=" * 60)
    print(f" Distinct Domains Tested : {len(distinct_domains):,} unique hosts")
    print(f" Total Evaluation Time   : {total_elapsed:.3f} seconds")
    print(f" Throughput              : {len(distinct_domains) / total_elapsed:,.0f} queries/sec")
    print(f" Actions Distribution    : {actions}")
    print("-" * 60)
    print(f" Mean Latency            : {mean_us:.2f} microseconds ({mean_us/1000:.4f} ms)")
    print(f" p50 (Median) Latency    : {p50_us:.2f} microseconds ({p50_us/1000:.4f} ms)")
    print(f" p95 Tail Latency        : {p95_us:.2f} microseconds ({p95_us/1000:.4f} ms)")
    print(f" Max Latency             : {max_us:.2f} microseconds ({max_us/1000:.4f} ms)")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
