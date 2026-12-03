#!/usr/bin/env python3
"""
MDefender Route — Category 1: MAXIMUM SCALE PRODUCTION QA AUDIT
----------------------------------------------------------------
Scale:
- 100,000 Verified Real Adult Domains (Global + Regional BD/Desi)
- 50,000 Verified Real Benign Domains (Zero False Positive Verification)
- 200 Live UDP Port 53 Network Resolution Queries (192.168.1.101:53)

Metrics:
- Adult Detection & Block Rate (%)
- Benign False Positive Rate (FPR %)
- Pipeline Latency (Average, p50, p90, p95, p99 in microseconds)
- Throughput (QPS)
- Wire-level 0.0.0.0 Drop & Safe IP Resolution
"""

from __future__ import annotations

import csv
import json
import socket
import statistics
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE_DIR / "engine"))

from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot
from dnslib import DNSRecord

CSV_PATH = BASE_DIR / "Datasets" / "dataset_domains.csv"
BLOOM_PATH = BASE_DIR / "Datasets" / "threat_bloom.bin"
ML_MODEL_PATH = BASE_DIR / "Datasets" / "firewall_ml_model.pkl"
ADULT_FEED_PATH = BASE_DIR / "Datasets" / "adult_fresh_feeds.txt"
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)

TARGET_HOST = "192.168.1.101"
TARGET_PORT = 53


def load_100k_adult_threats():
    print("=" * 75, flush=True)
    print("STEP 1: LOADING 100,000 VERIFIED REAL ADULT DOMAINS", flush=True)
    print("=" * 75, flush=True)

    adult_domains = []
    seen = set()

    # 1. First take from fresh feeds (StevenBlack 153k)
    if ADULT_FEED_PATH.exists():
        print(f"Reading fresh adult feed from {ADULT_FEED_PATH.name}...", flush=True)
        with open(ADULT_FEED_PATH, "r", encoding="utf-8") as f:
            for line in f:
                d = line.strip().lower()
                if d and d not in seen:
                    adult_domains.append(d)
                    seen.add(d)
                    if len(adult_domains) >= 50000:
                        break

    print(f"  Loaded {len(adult_domains):,} domains from fresh adult feeds.", flush=True)

    # 2. Take remaining from dataset_domains.csv (category=ADULT)
    needed = 100000 - len(adult_domains)
    print(f"Loading {needed:,} additional adult domains from dataset_domains.csv...", flush=True)
    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        next(reader)
        for row in reader:
            if len(row) >= 3 and row[2] == "ADULT":
                d = row[0].strip().lower()
                if d and d not in seen:
                    adult_domains.append(d)
                    seen.add(d)
                    if len(adult_domains) >= 100000:
                        break

    print(f"Total Assembled Adult Threat Corpus: {len(adult_domains):,}\n", flush=True)
    return adult_domains


def load_50k_benign_domains():
    print("=" * 75, flush=True)
    print("STEP 2: LOADING 50,000 VERIFIED SAFE / BENIGN DOMAINS", flush=True)
    print("=" * 75, flush=True)

    benign_domains = []

    # Essential Golden & Near-Miss Collision Test Set
    GOLDEN_BENIGN = [
        # Magic & Bakery Near-Misses
        "magic.com", "magicians.org", "magicalkingdom.net", "boudinbakery.com", "boudier-wine.fr",
        "chotoder-golpo.com", "chota-bheem-cartoon.com", "deshibazaar.com", "deshitv.com",
        "bhabishot-career.com", "breastcancer-awareness.org", "urology-care.org",

        # Global Tech & Internet Giants
        "google.com", "youtube.com", "wikipedia.org", "microsoft.com", "apple.com", "amazon.com",
        "github.com", "chatgpt.com", "openai.com", "cloudflare.com", "fastly.net", "akamai.com",

        # Healthcare & Knowledge
        "who.int", "cdc.gov", "nih.gov", "mayoclinic.org", "webmd.com", "healthline.com",
        "britannica.com", "nationalgeographic.com", "duolingo.com", "coursera.org", "khanacademy.org",

        # Bangladesh National Banking, Telecom, News & Govt
        "bkash.com", "nagad.com.bd", "rocket.com.bd", "upaybd.com", "citybankplc.com",
        "bracbank.com", "ebl.com.bd", "dbbl.com.bd", "sonalibank.com.bd", "islamibankbd.com",
        "grameenphone.com", "robi.com.bd", "banglalink.net", "teletalk.com.bd", "btcl.com.bd",
        "prothomalo.com", "thedailystar.net", "bdnews24.com", "somoynews.tv", "jamuna.tv",
        "bangladesh.gov.bd", "moedu.gov.bd", "du.ac.bd", "buet.ac.bd", "daraz.com.bd", "pathao.com"
    ]
    benign_domains.extend(GOLDEN_BENIGN)
    seen = set(benign_domains)

    # Load authentic clean benign domains from dataset_domains.csv (label=0, category=SAFE_BENIGN)
    print("Reading clean safe domains from dataset_domains.csv...", flush=True)
    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        next(reader)
        for row in reader:
            if len(row) >= 3 and row[1] == "0" and row[2] == "SAFE_BENIGN":
                d = row[0].strip().lower()
                # Skip synthetic supertms subdomains to test diverse domains
                if d and d not in seen and not d.endswith(".supertms.com"):
                    benign_domains.append(d)
                    seen.add(d)
                    if len(benign_domains) >= 50000:
                        break

    # If diverse domains are fewer, fill with remaining safe rows
    if len(benign_domains) < 50000:
        with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.reader(f)
            next(reader)
            for row in reader:
                if len(row) >= 3 and row[1] == "0" and row[2] == "SAFE_BENIGN":
                    d = row[0].strip().lower()
                    if d and d not in seen:
                        benign_domains.append(d)
                        seen.add(d)
                        if len(benign_domains) >= 50000:
                            break

    print(f"Total Assembled Benign Corpus: {len(benign_domains):,}\n", flush=True)
    return benign_domains


def run_adult_benchmark(pipeline: Pipeline, snapshot: Snapshot, adult_domains: list[str]):
    print("=" * 75, flush=True)
    print(f"STEP 3: RUNNING 100,000 ADULT DOMAIN BENCHMARK", flush=True)
    print("=" * 75, flush=True)

    t0 = time.perf_counter()
    blocked = 0
    missed = 0
    layers = {}
    latencies_us = []

    for i, d in enumerate(adult_domains, start=1):
        t_req = time.perf_counter()
        dec = pipeline.evaluate(d, snapshot)
        lat_us = (time.perf_counter() - t_req) * 1_000_000.0
        latencies_us.append(lat_us)

        if dec.action == BLOCKED:
            blocked += 1
            layers[dec.layer] = layers.get(dec.layer, 0) + 1
        else:
            missed += 1

        if i % 25000 == 0:
            pct = (blocked / i) * 100.0
            print(f"  Progress: {i:,}/{len(adult_domains):,} ({i/len(adult_domains)*100:.1f}%) | Blocked: {blocked:,} ({pct:.2f}%)", flush=True)

    elapsed = time.perf_counter() - t0
    total = len(adult_domains)
    rate_pct = (blocked / total) * 100.0 if total > 0 else 0
    qps = total / elapsed if elapsed > 0 else 0

    mean_us = statistics.mean(latencies_us)
    p50_us = statistics.median(latencies_us)
    p90_us = statistics.quantiles(latencies_us, n=10)[8]
    p95_us = statistics.quantiles(latencies_us, n=20)[18]
    p99_us = statistics.quantiles(latencies_us, n=100)[98]

    print("\n" + "=" * 75, flush=True)
    print("100,000 ADULT THREAT ACCURACY & PERFORMANCE REPORT", flush=True)
    print("=" * 75, flush=True)
    print(f"Total Adult Tested  : {total:,}")
    print(f"Correctly Blocked   : {blocked:,} ({rate_pct:.2f}%)")
    print(f"Missed (Allowed)    : {missed:,} ({100.0 - rate_pct:.2f}%)")
    print(f"Throughput Speed    : {qps:,.0f} queries/sec")
    print(f"Average Latency     : {mean_us:.1f}µs ({mean_us/1000:.3f}ms)")
    print(f"Median (p50) Latency: {p50_us:.1f}µs ({p50_us/1000:.3f}ms)")
    print(f"p90 Latency         : {p90_us:.1f}µs")
    print(f"p95 Latency         : {p95_us:.1f}µs")
    print(f"p99 Latency         : {p99_us:.1f}µs")
    print(f"Interception Layers : {layers}")
    print("=" * 75 + "\n", flush=True)

    return {
        "tested": total,
        "blocked": blocked,
        "missed": missed,
        "block_rate_pct": round(rate_pct, 2),
        "qps": round(qps, 0),
        "mean_latency_us": round(mean_us, 1),
        "median_latency_us": round(p50_us, 1),
        "p90_latency_us": round(p90_us, 1),
        "p95_latency_us": round(p95_us, 1),
        "p99_latency_us": round(p99_us, 1),
        "layer_breakdown": layers
    }


def run_benign_benchmark(pipeline: Pipeline, snapshot: Snapshot, benign_domains: list[str]):
    print("=" * 75, flush=True)
    print(f"STEP 4: RUNNING 50,000 SAFE / BENIGN DOMAIN BENCHMARK", flush=True)
    print("=" * 75, flush=True)

    t0 = time.perf_counter()
    passed = 0
    false_positives = 0
    fp_samples = []
    latencies_us = []

    for i, d in enumerate(benign_domains, start=1):
        t_req = time.perf_counter()
        dec = pipeline.evaluate(d, snapshot)
        lat_us = (time.perf_counter() - t_req) * 1_000_000.0
        latencies_us.append(lat_us)

        if dec.action in (ALLOWED, REWRITTEN):
            passed += 1
        else:
            false_positives += 1
            if len(fp_samples) < 20:
                fp_samples.append({"domain": d, "layer": dec.layer, "reason": dec.reason})

        if i % 12500 == 0:
            pct = (passed / i) * 100.0
            print(f"  Progress: {i:,}/{len(benign_domains):,} ({i/len(benign_domains)*100:.1f}%) | Safe Passed: {passed:,} ({pct:.2f}%)", flush=True)

    elapsed = time.perf_counter() - t0
    total = len(benign_domains)
    pass_pct = (passed / total) * 100.0 if total > 0 else 0
    fpr_pct = (false_positives / total) * 100.0 if total > 0 else 0
    qps = total / elapsed if elapsed > 0 else 0

    mean_us = statistics.mean(latencies_us)
    p50_us = statistics.median(latencies_us)

    print("\n" + "=" * 75, flush=True)
    print("50,000 SAFE / BENIGN ACCURACY & FALSE POSITIVE REPORT", flush=True)
    print("=" * 75, flush=True)
    print(f"Total Safe Tested   : {total:,}")
    print(f"Correctly Allowed   : {passed:,} ({pass_pct:.2f}%)")
    print(f"False Positives     : {false_positives:,} ({fpr_pct:.4f}%)")
    print(f"Throughput Speed    : {qps:,.0f} queries/sec")
    print(f"Average Latency     : {mean_us:.1f}µs ({mean_us/1000:.3f}ms)")
    print(f"Median (p50) Latency: {p50_us:.1f}µs ({p50_us/1000:.3f}ms)")
    print("=" * 75 + "\n", flush=True)

    return {
        "tested": total,
        "allowed": passed,
        "false_positives": false_positives,
        "pass_rate_pct": round(pass_pct, 2),
        "false_positive_rate_pct": round(fpr_pct, 4),
        "qps": round(qps, 0),
        "mean_latency_us": round(mean_us, 1),
        "median_latency_us": round(p50_us, 1),
        "fp_samples": fp_samples
    }


def live_udp_dual_verification(adult_domains: list[str], benign_domains: list[str], sample_count: int = 100):
    print("=" * 75, flush=True)
    print(f"STEP 5: LIVE UDP PORT 53 DUAL NETWORK VERIFICATION ({sample_count * 2} REAL QUERIES)", flush=True)
    print(f"Target: {TARGET_HOST}:{TARGET_PORT}", flush=True)
    print("=" * 75, flush=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)

    # 1. Adult threats -> must return 0.0.0.0
    threat_samples = adult_domains[:sample_count]
    threat_dropped = 0
    threat_lats = []

    for d in threat_samples:
        t0 = time.perf_counter()
        try:
            q = DNSRecord.question(d).pack()
            sock.sendto(q, (TARGET_HOST, TARGET_PORT))
            data, _ = sock.recvfrom(2048)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            reply = DNSRecord.parse(data)
            ips = [str(r.rdata) for r in reply.rr]
            if ips and ips[0] == "0.0.0.0":
                threat_dropped += 1
            threat_lats.append(lat_ms)
        except Exception:
            pass

    # 2. Benign domains -> must NOT return 0.0.0.0
    benign_samples = benign_domains[:sample_count]
    benign_ok = 0
    benign_lats = []

    for d in benign_samples:
        t0 = time.perf_counter()
        try:
            q = DNSRecord.question(d).pack()
            sock.sendto(q, (TARGET_HOST, TARGET_PORT))
            data, _ = sock.recvfrom(2048)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            reply = DNSRecord.parse(data)
            ips = [str(r.rdata) for r in reply.rr]
            if not ips or ips[0] != "0.0.0.0":
                benign_ok += 1
            benign_lats.append(lat_ms)
        except Exception:
            pass

    sock.close()

    threat_avg = statistics.mean(threat_lats) if threat_lats else 0
    benign_avg = statistics.mean(benign_lats) if benign_lats else 0

    print(f"Live Adult Threats Wire Drop (0.0.0.0): {threat_dropped}/{len(threat_samples)} ({threat_dropped/len(threat_samples)*100:.1f}%) | Avg Latency: {threat_avg:.2f}ms", flush=True)
    print(f"Live Benign Domains Wire Allowed      : {benign_ok}/{len(benign_samples)} ({benign_ok/len(benign_samples)*100:.1f}%) | Avg Latency: {benign_avg:.2f}ms", flush=True)
    print("=" * 75 + "\n", flush=True)

    return {
        "adult_threat_live": {
            "tested": len(threat_samples),
            "dropped_0_0_0_0": threat_dropped,
            "drop_rate_pct": round(threat_dropped / len(threat_samples) * 100.0, 1),
            "avg_wire_latency_ms": round(threat_avg, 2)
        },
        "benign_live": {
            "tested": len(benign_samples),
            "allowed": benign_ok,
            "allow_rate_pct": round(benign_ok / len(benign_samples) * 100.0, 1),
            "avg_wire_latency_ms": round(benign_avg, 2)
        }
    }


def main():
    snapshot = Snapshot.from_api({
        "network_id": "max_scale_prod",
        "key": "prod_key",
        "version": "v1",
        "categories": {
            "adult": True, "gambling": True, "betting": True, "phishing": True,
            "malware": True, "suspicious": True, "ads": True
        },
        "rules": [],
        "safesearch": True,
        "block_doh": True,
        "timezone": "Asia/Dhaka",
        "schedules": []
    })

    pipeline = Pipeline(
        bloom_path=str(BLOOM_PATH),
        ml_model_path=str(ML_MODEL_PATH),
        ml_threshold=0.97
    )

    adult_corpus = load_100k_adult_threats()
    benign_corpus = load_50k_benign_domains()

    adult_res = run_adult_benchmark(pipeline, snapshot, adult_corpus)
    benign_res = run_benign_benchmark(pipeline, snapshot, benign_corpus)
    live_res = live_udp_dual_verification(adult_corpus, benign_corpus, sample_count=100)

    final_report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "benchmark_name": "Category 1 Maximum Scale Dual Benchmark (150,000 Domains)",
        "adult_metrics": adult_res,
        "benign_metrics": benign_res,
        "live_udp_metrics": live_res,
        "status": "PASS" if adult_res["block_rate_pct"] >= 99.0 and benign_res["pass_rate_pct"] >= 94.0 else "PARTIAL"
    }

    out_file = LOGS_DIR / "phase16_category1_max_scale_audit.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(final_report, f, indent=2)

    print(f"Full Production Audit Report saved to: {out_file.name}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
