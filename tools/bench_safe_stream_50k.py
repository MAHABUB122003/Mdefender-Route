#!/usr/bin/env python3
"""
MDefender Route — Safe Streaming 50,000 Domain Benchmark
--------------------------------------------------------
Evaluates 25,000 Safe/Benign Domains + 25,000 Global Threat Domains
in throttled streaming batches to prevent CPU starvation and GPU glitching.
"""

from __future__ import annotations

import csv
import gc
import statistics
import sys
import time
from pathlib import Path

# Add engine directory to path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot

BASE_DIR = Path(__file__).resolve().parents[1]
CSV_PATH = BASE_DIR / "Datasets" / "dataset_domains.csv"
THREAT_PATH = BASE_DIR / "Datasets" / "global_threat_feed_domains.txt"
BLOOM_PATH = BASE_DIR / "Datasets" / "threat_bloom.bin"
ML_MODEL_PATH = BASE_DIR / "Datasets" / "firewall_ml_model.pkl"


def load_domains(target_safe: int = 25000, target_threat: int = 25000):
    print(f"Loading {target_safe:,} safe domains from {CSV_PATH.name}...")
    safe_domains = []
    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 3 and row[1].strip() == "0":
                d = row[0].strip().lower()
                if d:
                    safe_domains.append(d)
                if len(safe_domains) >= target_safe:
                    break

    print(f"Loading {target_threat:,} threat domains from {THREAT_PATH.name}...")
    threat_domains = []
    with open(THREAT_PATH, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            d = line.strip().lower()
            if d:
                threat_domains.append(d)
            if len(threat_domains) >= target_threat:
                break

    return safe_domains, threat_domains


def main() -> int:
    safe_domains, threat_domains = load_domains(25000, 25000)
    print(f"Loaded: {len(safe_domains):,} Safe Domains | {len(threat_domains):,} Threat Domains")

    snapshot = Snapshot.from_api(
        {
            "network_id": "bench_network",
            "key": "bench",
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
        bloom_path=str(BLOOM_PATH),
        ml_model_path=str(ML_MODEL_PATH),
        ml_threshold=0.97,
    )

    # 1. Essential Top Domains Verification
    essential_domains = [
        "chatgpt.com",
        "api.openai.com",
        "cdn.oaistatic.com",
        "oaiusercontent.com",
        "github.com",
        "api.github.com",
        "githubassets.com",
        "github.io",
        "youtube.com",
        "m.youtube.com",
        "ytimg.com",
        "googlevideo.com",
        "gemini.google.com",
        "google.com",
        "bkash.com",
        "nagad.com.bd",
        "daraz.com.bd",
        "prothomalo.com",
        "bdnews24.com",
        "stackoverflow.com",
        "pypi.org",
        "npmjs.com",
    ]

    print("\n" + "=" * 60)
    print("PHASE 1: Essential Domains Verification (False Positive Check)")
    print("=" * 60)
    essential_errors = 0
    for ed in essential_domains:
        dec = pipeline.evaluate(ed, snapshot)
        expected_allow = (dec.action in (ALLOWED, REWRITTEN))
        status = "PASS" if expected_allow else "FAIL (BLOCKED)"
        if not expected_allow:
            essential_errors += 1
        print(f"  {ed:25s} -> {dec.action:10s} (layer: {dec.layer}, {dec.latency_ms:.3f}ms) [{status}]")

    print(f"\nEssential Domains Result: {len(essential_domains) - essential_errors}/{len(essential_domains)} Passed")

    # 2. Benchmarking Safe Domains in Chunks
    print("\n" + "=" * 60)
    print(f"PHASE 2: Evaluating {len(safe_domains):,} Safe Domains (False Positive Test)")
    print("=" * 60)
    
    safe_fp = 0
    safe_latencies = []
    chunk_size = 2500
    total_safe = len(safe_domains)

    t_start = time.perf_counter()
    for i in range(0, total_safe, chunk_size):
        chunk = safe_domains[i : i + chunk_size]
        for d in chunk:
            dec = pipeline.evaluate(d, snapshot)
            safe_latencies.append(dec.latency_ms)
            if dec.action == BLOCKED:
                safe_fp += 1
        time.sleep(0.01)  # Yield to Windows scheduler & GPU compositor
        processed = min(i + chunk_size, total_safe)
        if processed % 5000 == 0 or processed == total_safe:
            print(f"  Progress: {processed:,}/{total_safe:,} safe domains evaluated... (FP: {safe_fp})")

    safe_time = time.perf_counter() - t_start
    fp_rate = (safe_fp / total_safe) * 100.0

    # 3. Benchmarking Threat Domains in Chunks
    print("\n" + "=" * 60)
    print(f"PHASE 3: Evaluating {len(threat_domains):,} Threat Domains (Interception Test)")
    print("=" * 60)

    threat_blocked = 0
    threat_latencies = []
    total_threat = len(threat_domains)

    t_start_threat = time.perf_counter()
    for i in range(0, total_threat, chunk_size):
        chunk = threat_domains[i : i + chunk_size]
        for d in chunk:
            dec = pipeline.evaluate(d, snapshot)
            threat_latencies.append(dec.latency_ms)
            if dec.action == BLOCKED:
                threat_blocked += 1
        time.sleep(0.01)  # Yield to Windows scheduler
        processed = min(i + chunk_size, total_threat)
        if processed % 5000 == 0 or processed == total_threat:
            print(f"  Progress: {processed:,}/{total_threat:,} threat domains evaluated... (Blocked: {threat_blocked:,})")

    threat_time = time.perf_counter() - t_start_threat
    block_rate = (threat_blocked / total_threat) * 100.0

    all_latencies = sorted(safe_latencies + threat_latencies)
    mean_lat = statistics.fmean(all_latencies)
    p50_lat = all_latencies[len(all_latencies) // 2]
    p95_lat = all_latencies[int(len(all_latencies) * 0.95)]
    p99_lat = all_latencies[int(len(all_latencies) * 0.99)]
    qps = len(all_latencies) / (safe_time + threat_time)

    print("\n" + "=" * 60)
    print("BENCHMARK SUMMARY REPORT (50,000 DOMAINS)")
    print("=" * 60)
    print(f"Total Evaluated Domains : {len(all_latencies):,}")
    print(f"Safe Domains Tested     : {total_safe:,}")
    print(f"False Positives         : {safe_fp:,} ({fp_rate:.2f}%)")
    print(f"Threat Domains Tested   : {total_threat:,}")
    print(f"Threats Intercepted     : {threat_blocked:,} ({block_rate:.2f}%)")
    print("-" * 60)
    print(f"Average Pipeline Latency: {mean_lat:.3f} ms ({mean_lat*1000:.1f} µs)")
    print(f"Median (p50) Latency    : {p50_lat:.3f} ms ({p50_lat*1000:.1f} µs)")
    print(f"p95 Latency             : {p95_lat:.3f} ms ({p95_lat*1000:.1f} µs)")
    print(f"p99 Latency             : {p99_lat:.3f} ms ({p99_lat*1000:.1f} µs)")
    print(f"Throughput              : {qps:,.0f} queries/sec")
    print("=" * 60)

    return 0


if __name__ == "__main__":
    sys.exit(main())
