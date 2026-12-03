"""
PHASE 2 — LARGE-SCALE LEGITIMATE DOMAIN TESTING (FALSE POSITIVE AUDIT)
Tests a verified Golden Set across Education, Bangladesh, Tech, AI, and Social,
followed by an automated stress audit across 100,000 legitimate domains.
"""

from __future__ import annotations

import csv
import json
import statistics
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE_DIR / "engine"))

from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot

CSV_PATH = BASE_DIR / "Datasets" / "dataset_domains.csv"
BLOOM_PATH = BASE_DIR / "Datasets" / "threat_bloom.bin"
ML_MODEL_PATH = BASE_DIR / "Datasets" / "firewall_ml_model.pkl"
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)

# -----------------------------------------------------------------------------
# Curated Verified Golden Corpus across Categories A - G
# -----------------------------------------------------------------------------
GOLDEN_CORPUS = {
    "Education": [
        "mit.edu", "harvard.edu", "stanford.edu", "ox.ac.uk", "cam.ac.uk",
        "du.ac.bd", "buet.ac.bd", "ru.ac.bd", "cu.ac.bd", "iut-dhaka.edu",
        "bracu.ac.bd", "northsouth.edu", "aiub.edu", "khanacademy.org",
        "coursera.org", "edx.org", "udemy.com", "jstor.org", "sciencedirect.com",
        "nature.com", "springer.com", "arxiv.org", "bteb.gov.bd", "educationboard.gov.bd"
    ],
    "Bangladesh": [
        "bangladesh.gov.bd", "pmo.gov.bd", "nbr.gov.bd", "dghs.gov.bd",
        "passport.gov.bd", "nidw.gov.bd", "ecs.gov.bd", "bkash.com",
        "nagad.com.bd", "rocket.com.bd", "upaybd.com", "bb.org.bd",
        "bracbank.com", "citybankplc.com", "ebl.com.bd", "dbbl.com.bd",
        "sonalibank.com.bd", "prothomalo.com", "thedailystar.net", "bdnews24.com",
        "dhakatribune.com", "daraz.com.bd", "chaldal.com", "rokomari.com",
        "shohoz.com", "pathao.com", "bsmmu.edu.bd", "squarehospital.com"
    ],
    "International_Public": [
        "who.int", "un.org", "worldbank.org", "imf.org", "gov.uk",
        "usa.gov", "nih.gov", "cdc.gov", "nasa.gov", "bbc.com",
        "reuters.com", "bloomberg.com", "nytimes.com", "cnn.com"
    ],
    "Technology_Dev": [
        "github.com", "api.github.com", "githubassets.com", "github.io",
        "gitlab.com", "bitbucket.org", "docker.com", "hub.docker.com",
        "npmjs.com", "npmjs.org", "pypi.org", "python.org", "golang.org",
        "rust-lang.org", "stackoverflow.com", "stackexchange.com",
        "cloudflare.com", "aws.amazon.com", "azure.microsoft.com",
        "cloud.google.com", "digitalocean.com", "vercel.com", "netlify.com"
    ],
    "AI_Productivity": [
        "openai.com", "chatgpt.com", "api.openai.com", "cdn.oaistatic.com",
        "oaiusercontent.com", "claude.ai", "anthropic.com", "perplexity.ai",
        "huggingface.co", "gemini.google.com", "deepmind.google",
        "notion.so", "figma.com", "canva.com", "slack.com", "zoom.us",
        "trello.com", "atlassian.net", "dropbox.com"
    ],
    "Social_Communication": [
        "google.com", "youtube.com", "m.youtube.com", "ytimg.com",
        "googlevideo.com", "whatsapp.com", "whatsapp.net", "telegram.org",
        "linkedin.com", "x.com", "twitter.com", "facebook.com",
        "instagram.com", "reddit.com", "discord.com", "teams.microsoft.com"
    ],
    "General_Services": [
        "wikipedia.org", "wikimedia.org", "archive.org", "booking.com",
        "tripadvisor.com", "airbnb.com", "weather.com", "accuweather.com",
        "espn.com", "cricbuzz.com", "google.com.bd", "maps.google.com"
    ]
}


def run_golden_corpus_audit(pipeline: Pipeline, snapshot: Snapshot) -> dict:
    print("\n" + "=" * 70)
    print("STEP 2.1: CURATED GOLDEN CORPUS (VERIFIED ESSENTIAL WEBSITES)")
    print("=" * 70)

    category_results = {}
    total_golden = 0
    total_passed = 0
    total_blocked = 0

    for cat_name, domains in GOLDEN_CORPUS.items():
        cat_passed = 0
        cat_blocked = 0
        details = []

        for domain in domains:
            dec = pipeline.evaluate(domain, snapshot)
            # Allowed or SafeSearch Rewritten counts as accessible
            accessible = dec.action in (ALLOWED, REWRITTEN)
            if accessible:
                cat_passed += 1
                total_passed += 1
            else:
                cat_blocked += 1
                total_blocked += 1

            details.append({
                "domain": domain,
                "action": dec.action,
                "layer": dec.layer,
                "reason": dec.reason,
                "latency_ms": dec.latency_ms,
                "accessible": accessible
            })

        pass_rate = (cat_passed / len(domains)) * 100.0
        category_results[cat_name] = {
            "total": len(domains),
            "passed": cat_passed,
            "blocked": cat_blocked,
            "pass_rate_pct": pass_rate,
            "details": details
        }
        total_golden += len(domains)
        print(f"  {cat_name:24s}: {cat_passed}/{len(domains)} passed ({pass_rate:.1f}%)")

    print("-" * 70)
    print(f"Golden Corpus Total: {total_passed}/{total_golden} passed (False Positives: {total_blocked})")
    assert total_blocked == 0, f"REGRESSION: {total_blocked} essential domains were falsely blocked!"
    return category_results


def run_large_legitimate_corpus(pipeline: Pipeline, snapshot: Snapshot, target_count: int = 100000) -> dict:
    print("\n" + "=" * 70)
    print(f"STEP 2.2: LARGE-SCALE LEGITIMATE AUDIT ({target_count:,} DOMAINS)")
    print("=" * 70)

    print(f"Streaming {target_count:,} verified safe domains from {CSV_PATH.name}...")
    safe_domains = []
    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 3 and row[1].strip() == "0":
                d = row[0].strip().lower()
                if d:
                    safe_domains.append(d)
                if len(safe_domains) >= target_count:
                    break

    actual_loaded = len(safe_domains)
    print(f"Loaded {actual_loaded:,} safe domains for evaluation.")

    fp_count = 0
    allowed_count = 0
    rewritten_count = 0
    latencies = []
    chunk_size = 5000

    t0 = time.perf_counter()
    for i in range(0, actual_loaded, chunk_size):
        chunk = safe_domains[i : i + chunk_size]
        for d in chunk:
            dec = pipeline.evaluate(d, snapshot)
            latencies.append(dec.latency_ms)
            if dec.action == BLOCKED:
                fp_count += 1
            elif dec.action == REWRITTEN:
                rewritten_count += 1
            else:
                allowed_count += 1
        time.sleep(0.01)  # Gentle yield for OS & GPU compositor
        processed = min(i + chunk_size, actual_loaded)
        if processed % 20000 == 0 or processed == actual_loaded:
            print(f"  Progress: {processed:,}/{actual_loaded:,} evaluated... (False Positives: {fp_count})")

    total_time = time.perf_counter() - t0
    fp_rate = (fp_count / actual_loaded) * 100.0
    throughput = actual_loaded / total_time

    latencies.sort()
    mean_lat = statistics.fmean(latencies)
    p50_lat = latencies[len(latencies) // 2]
    p95_lat = latencies[int(len(latencies) * 0.95)]
    p99_lat = latencies[int(len(latencies) * 0.99)]

    print("-" * 70)
    print(f"Large-Scale Results ({actual_loaded:,} domains):")
    print(f"  Allowed / Rewritten: {allowed_count + rewritten_count:,}")
    print(f"  False Positives    : {fp_count:,} ({fp_rate:.2f}%)")
    print(f"  Average Latency    : {mean_lat:.3f} ms")
    print(f"  Median (p50)       : {p50_lat:.3f} ms")
    print(f"  p95 Latency        : {p95_lat:.3f} ms")
    print(f"  p99 Latency        : {p99_lat:.3f} ms")
    print(f"  Throughput         : {throughput:,.0f} queries/sec")
    print("=" * 70)

    return {
        "total_evaluated": actual_loaded,
        "allowed": allowed_count,
        "rewritten": rewritten_count,
        "false_positives": fp_count,
        "false_positive_rate_pct": round(fp_rate, 4),
        "mean_latency_ms": round(mean_lat, 4),
        "p50_latency_ms": round(p50_lat, 4),
        "p95_latency_ms": round(p95_lat, 4),
        "p99_latency_ms": round(p99_lat, 4),
        "throughput_qps": round(throughput, 1),
        "duration_seconds": round(total_time, 2),
    }


def main():
    snapshot = Snapshot.from_api({
        "network_id": "phase2_audit",
        "key": "audit_key",
        "version": "v1",
        "categories": {
            "adult": True, "gambling": True, "betting": True, "phishing": True,
            "malware": True, "suspicious": True, "ads": True, "downloads": True,
            "crypto": True, "social": False, "streaming": False, "gaming": False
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

    golden_results = run_golden_corpus_audit(pipeline, snapshot)
    large_results = run_large_legitimate_corpus(pipeline, snapshot, target_count=100000)

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "phase": "Phase 2 — Legitimate Domain Audit",
        "golden_corpus": golden_results,
        "large_corpus": large_results,
        "status": "PASS" if large_results["false_positive_rate_pct"] < 1.0 else "FAIL"
    }

    out_file = LOGS_DIR / "phase2_legitimate_audit_report.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nReport written to: {out_file.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
