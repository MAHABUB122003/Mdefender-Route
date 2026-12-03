"""
PHASE 3 — MALICIOUS DOMAIN DETECTION & BLOCKING (100,000 THREAT DOMAINS)
Tests verified threat categories (Adult, Gambling, Phishing, Malware, Suspicious, Ads)
and evaluates a massive 100,000 threat corpus from live threat feeds.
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

THREAT_FEED_PATH = BASE_DIR / "Datasets" / "global_threat_feed_domains.txt"
CSV_PATH = BASE_DIR / "Datasets" / "dataset_domains.csv"
BLOOM_PATH = BASE_DIR / "Datasets" / "threat_bloom.bin"
ML_MODEL_PATH = BASE_DIR / "Datasets" / "firewall_ml_model.pkl"
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)

# -----------------------------------------------------------------------------
# Curated Verified Malicious Targets across Categories A - F
# -----------------------------------------------------------------------------
CURATED_THREATS = {
    "Adult_Content": [
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "onlyfans.com",
        "chaturbate.com", "redtube.com", "youporn.com", "cam4.com", "stripchat.com",
        "sex.com", "brazzers.com", "eporner.com", "spankbang.com", "livejasmin.com",
        "beeg.com", "porn555.com", "xxx-video-free99.top", "hentai-haven.xxx"
    ],
    "Gambling_Betting": [
        "1xbet.com", "bd.1xbet.com", "1xlite-49931.com", "1xbetmirror.com",
        "bet365.com", "melbet.com", "melbet-55.com", "parimatch.com",
        "parimatch-88.com", "betway.com", "babu88.com", "1win.com",
        "mostbet.com", "22bet.com", "krikya.com", "betjili.com",
        "baji999.com", "jeetwin.com", "mcwcasino.com", "dafabet.com"
    ],
    "Phishing_Impersonation": [
        "testsafebrowsing.appspot.com", "openphish.com",
        "login-verify-account992.com", "secure-user-portal-login.net",
        "paypal-verify-secure-claim.com", "binance-claim-update.org",
        "metamask-wallet-claim-airdrop.live", "appleid-support-verify.com"
    ],
    "Malware_C2": [
        "malware.wicar.org", "amtso.org", "malware.testcategory.com",
        "eicar.org", "vx-underground.org", "urlhaus.abuse.ch",
        "botnet-c2-beacon-payload.net", "stealer-dropper-payload01.com"
    ],
    "Ads_PushSpam_Trackers": [
        "doubleclick.net", "ad.doubleclick.net", "googlesyndication.com",
        "pagead2.googlesyndication.com", "taboola.com", "outbrain.com",
        "popads.net", "popcash.net", "propellerads.com", "adcash.com",
        "propush.me", "evadav.com", "richpush.co", "notix.co", "onclickads.net",
        "pushassist.com", "hilltopads.com", "admaven.com", "monetag.com"
    ],
    "Crypto_Drainer_Scams": [
        "coinhive.com", "crypto-loot.com", "minr.pw", "coin-have.com",
        "webminepool.com", "crypto-airdrop-bonus-reward.xyz", "usdt-doubler-giveaway.online"
    ]
}


def test_curated_threat_categories(pipeline: Pipeline, snapshot: Snapshot) -> dict:
    print("\n" + "=" * 70)
    print("STEP 3.1: CURATED THREAT CATEGORIES VERIFICATION")
    print("=" * 70)

    category_results = {}
    total_threats = 0
    total_blocked = 0

    for cat_name, domains in CURATED_THREATS.items():
        blocked = 0
        details = []
        for domain in domains:
            dec = pipeline.evaluate(domain, snapshot)
            is_blocked = (dec.action == BLOCKED)
            if is_blocked:
                blocked += 1
                total_blocked += 1
            details.append({
                "domain": domain,
                "action": dec.action,
                "layer": dec.layer,
                "reason": dec.reason,
                "category": dec.category,
                "latency_ms": dec.latency_ms,
                "blocked": is_blocked
            })

        det_rate = (blocked / len(domains)) * 100.0
        category_results[cat_name] = {
            "total": len(domains),
            "blocked": blocked,
            "missed": len(domains) - blocked,
            "detection_rate_pct": det_rate,
            "details": details
        }
        total_threats += len(domains)
        print(f"  {cat_name:24s}: {blocked}/{len(domains)} blocked ({det_rate:.1f}%)")

    print("-" * 70)
    print(f"Curated Threats Total: {total_blocked}/{total_threats} blocked ({(total_blocked/total_threats)*100:.1f}%)")
    return category_results


def run_large_threat_corpus(pipeline: Pipeline, snapshot: Snapshot, target_count: int = 100000) -> dict:
    print("\n" + "=" * 70)
    print(f"STEP 3.2: LARGE-SCALE THREAT DETECTION AUDIT ({target_count:,} DOMAINS)")
    print("=" * 70)

    # Load 50k from global_threat_feed_domains.txt + 50k from dataset_domains.csv (label 1)
    target_half = target_count // 2
    threat_corpus = []

    print(f"Loading {target_half:,} threat domains from {THREAT_FEED_PATH.name}...")
    with open(THREAT_FEED_PATH, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            d = line.strip().lower()
            if d:
                threat_corpus.append(d)
            if len(threat_corpus) >= target_half:
                break

    print(f"Loading {target_half:,} threat domains from {CSV_PATH.name} (label=1)...")
    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 3 and row[1].strip() == "1":
                d = row[0].strip().lower()
                if d:
                    threat_corpus.append(d)
                if len(threat_corpus) >= target_count:
                    break

    actual_loaded = len(threat_corpus)
    print(f"Total threat corpus loaded: {actual_loaded:,} domains")

    blocked_count = 0
    missed_count = 0
    latencies = []
    layer_distribution = {}
    chunk_size = 5000

    t0 = time.perf_counter()
    for i in range(0, actual_loaded, chunk_size):
        chunk = threat_corpus[i : i + chunk_size]
        for d in chunk:
            dec = pipeline.evaluate(d, snapshot)
            latencies.append(dec.latency_ms)
            if dec.action == BLOCKED:
                blocked_count += 1
                layer_distribution[dec.layer] = layer_distribution.get(dec.layer, 0) + 1
            else:
                missed_count += 1
        time.sleep(0.01)  # Yield for OS & GPU stability
        processed = min(i + chunk_size, actual_loaded)
        if processed % 20000 == 0 or processed == actual_loaded:
            print(f"  Progress: {processed:,}/{actual_loaded:,} evaluated... (Blocked: {blocked_count:,})")

    total_time = time.perf_counter() - t0
    det_rate = (blocked_count / actual_loaded) * 100.0
    fn_rate = (missed_count / actual_loaded) * 100.0
    throughput = actual_loaded / total_time

    latencies.sort()
    mean_lat = statistics.fmean(latencies)
    p50_lat = latencies[len(latencies) // 2]
    p95_lat = latencies[int(len(latencies) * 0.95)]
    p99_lat = latencies[int(len(latencies) * 0.99)]

    print("-" * 70)
    print(f"Large-Scale Results ({actual_loaded:,} Threat Domains):")
    print(f"  Correctly Blocked: {blocked_count:,} ({det_rate:.2f}%)")
    print(f"  Missed (Allowed) : {missed_count:,} ({fn_rate:.2f}%)")
    print(f"  Layer Breakdown  : {layer_distribution}")
    print(f"  Average Latency  : {mean_lat:.3f} ms")
    print(f"  Median (p50)     : {p50_lat:.3f} ms")
    print(f"  p95 Latency      : {p95_lat:.3f} ms")
    print(f"  p99 Latency      : {p99_lat:.3f} ms")
    print(f"  Throughput       : {throughput:,.0f} queries/sec")
    print("=" * 70)

    return {
        "total_evaluated": actual_loaded,
        "blocked": blocked_count,
        "missed": missed_count,
        "detection_rate_pct": round(det_rate, 4),
        "false_negative_rate_pct": round(fn_rate, 4),
        "layer_distribution": layer_distribution,
        "mean_latency_ms": round(mean_lat, 4),
        "p50_latency_ms": round(p50_lat, 4),
        "p95_latency_ms": round(p95_lat, 4),
        "p99_latency_ms": round(p99_lat, 4),
        "throughput_qps": round(throughput, 1),
        "duration_seconds": round(total_time, 2),
    }


def main():
    snapshot = Snapshot.from_api({
        "network_id": "phase3_threat",
        "key": "threat_key",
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

    curated_results = test_curated_threat_categories(pipeline, snapshot)
    large_results = run_large_threat_corpus(pipeline, snapshot, target_count=100000)

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "phase": "Phase 3 — Malicious Domain Detection",
        "curated_threats": curated_results,
        "large_threat_corpus": large_results,
        "status": "PASS" if large_results["detection_rate_pct"] >= 95.0 else "FAIL"
    }

    out_file = LOGS_DIR / "phase3_threat_audit_report.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nReport written to: {out_file.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
