"""End-to-End Live Decision & DNS Verification Script.

Tests the full integration of:
1. 5.24M Audited Threat Intelligence Bloom Filter (L3)
2. Production Zero-Day ML Classifier (L4)
3. App Blocker for TikTok/FreeFire (L2)
4. Anti-VPN / Anti-DoH Bypass (L5)
5. SafeSearch Rewrite (L5)
6. Legitimate Traffic Pass-Through
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))

from app.config import settings
from app.pipeline import Pipeline, Snapshot, ALLOWED, BLOCKED, REWRITTEN
from app.bloom import BloomFilter


def run_comprehensive_verification():
    print("=" * 75)
    print("🛡️ MDEFENDER ROUTE — LIVE CORE ENGINE & ML VERIFICATION")
    print("=" * 75)

    bloom_path = settings.bloom_path
    ml_path = settings.ml_model

    print(f"Bloom Filter Path : {bloom_path} (Exists: {os.path.exists(bloom_path)})")
    print(f"ML Model Path     : {ml_path} (Exists: {os.path.exists(ml_path)})")

    pipeline = Pipeline(
        bloom_path=bloom_path,
        ml_model_path=ml_path,
        ml_threshold=settings.ml_threshold,
    )

    print(f"   • Bloom Filter Loaded : {pipeline.bloom is not None} ({pipeline.bloom.count:,} threats if loaded)")
    print(f"   • ML Classifier Active: {pipeline.ml_enabled}")

    # Create a realistic network policy snapshot
    snap_payload = {
        "network_id": "net_live_verify",
        "key": "live_key",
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
            "gaming": False,
        },
        "blocked_apps": ["tiktok", "freefire"],
        "rules": [],
        "safesearch": True,
        "block_doh": True,
    }
    snapshot = Snapshot.from_api(snap_payload)

    test_matrix = [
        # Domain, Expected Action, Expected Layer, Description
        ("google.com", REWRITTEN, "L5_SAFESEARCH", "Google Search forced to SafeSearch"),
        ("bangladesh.gov.bd", ALLOWED, "L1_TRUSTED", "National Portal (Govt Whitelist)"),
        ("bkash.com", ALLOWED, "L1_TRUSTED", "bKash Mobile Banking (Whitelisted)"),
        ("dhakatribune.com", ALLOWED, "DEFAULT", "Legitimate News Media"),
        ("pornhub.com", BLOCKED, "L2_SIGNATURE", "Well-Known Adult Site (L2 Signature)"),
        ("xhamster.com", BLOCKED, "L2_SIGNATURE", "Adult CDN (L2 Signature)"),
        ("1xbet.com", BLOCKED, "L2_SIGNATURE", "Gambling Portal (L2 Signature)"),
        ("dl.dir.freefiremobile.com", BLOCKED, "L2_APP_BLOCK", "Free Fire CDN (App Blocker)"),
        ("p16-va.tiktokv.com", BLOCKED, "L2_APP_BLOCK", "TikTok CDN (App Blocker)"),
        ("api.turbovpn.co", BLOCKED, "L5_ANTI_BYPASS", "Turbo VPN Handshake Endpoint"),
        ("warp.cloudflareclient.com", BLOCKED, "L5_ANTI_BYPASS", "Cloudflare 1.1.1.1 WARP VPN"),
        ("croxyproxy.com", BLOCKED, "L5_ANTI_BYPASS", "Free Web Proxy Service"),
        ("jeetbuzz-online-login.club", BLOCKED, "L4_CLASSIFIER", "Unseen Zero-Day Gambling Mirror (ML NLP)")
    ]

    print("\nExecuting live multi-layer decisions across test matrix:")
    print("-" * 75)
    success_count = 0
    for domain, exp_action, exp_layer, desc in test_matrix:
        d = pipeline.evaluate(domain, snapshot)
        passed = (d.action == exp_action) and (d.layer == exp_layer)
        if passed:
            success_count += 1
            status_badge = "✅ PASS"
        else:
            status_badge = f"❌ FAIL (Got: {d.action} @ {d.layer})"

        print(f"{status_badge} | {domain:30} | {d.action.upper():9} | {d.layer:15} | {d.latency_ms:6.3f} ms | {desc}")

    print("-" * 75)
    print(f"Result: {success_count} / {len(test_matrix)} passed ({success_count / len(test_matrix) * 100:.1f}%)")
    print("=" * 75)


if __name__ == "__main__":
    run_comprehensive_verification()

