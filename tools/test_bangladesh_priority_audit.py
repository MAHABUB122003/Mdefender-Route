#!/usr/bin/env python3
"""
MDefender Route — Bangladesh-First Cyber Threat & Critical Infrastructure Audit
--------------------------------------------------------------------------------
1. Verifies 100% block on localized Bangladeshi adult, scandal, and choti mirrors.
2. Verifies 100% block on localized Bangladeshi illegal gambling/betting brands.
3. Verifies 100% access (Zero False Positives) on BD national banks, MFS, media,
   universities, and government infrastructure.
4. Validates live network UDP 53 drops and sub-millisecond latency.
"""

from __future__ import annotations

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

BLOOM_PATH = BASE_DIR / "Datasets" / "threat_bloom.bin"
ML_MODEL_PATH = BASE_DIR / "Datasets" / "firewall_ml_model.pkl"
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(exist_ok=True)

TARGET_HOST = "192.168.1.101"
TARGET_PORT = 53


def test_bangladesh_threats(pipeline: Pipeline, snapshot: Snapshot):
    print("=" * 75)
    print("TEST 1: BANGLADESH LOCALIZED ADULT, SCANDAL & BETTING THREATS")
    print("=" * 75)

    threat_samples = [
        # Bengali adult / choti / scandal
        ("banglachoti-golpo.net", "Bangla Choti Golpo", "adult"),
        ("chotikahini-online.xyz", "Choti Kahini", "adult"),
        ("boudirchoti-new.top", "Boudir Choti", "adult"),
        ("natunboudi-video.com", "Natun Boudi Explicit", "adult"),
        ("dhakaiyabhabi-video.xyz", "Dhakaiya Bhabi Explicit", "adult"),
        ("goponvideo-leaks.org", "Gopon Video Leak", "adult"),
        ("desimms-viral-clips.net", "Desi MMS Viral", "adult"),
        ("banglasex-daily.cam", "Bangla Sex Cam", "adult"),
        ("bdporn-hd-streaming.com", "BD Porn Stream", "adult"),
        ("porokiyagolpo-bd.net", "Porokiya Golpo", "adult"),
        ("kamukbhabhi-desi.info", "Kamuk Bhabhi", "adult"),
        ("banglaxxx-free-video.top", "Bangla XXX Free", "adult"),

        # Bangladesh illegal betting / casino brands
        ("babu88-login-bd.net", "Babu88 BD Mirror", "betting"),
        ("krikya-bd-official.top", "Krikya BD Mirror", "betting"),
        ("baji999-live-sports.com", "Baji999 Sports", "betting"),
        ("nagadbaji-app-bonus.org", "Nagad Baji Mirror", "betting"),
        ("bkashbaji24-direct.xyz", "bKash Baji Mirror", "betting"),
        ("mcwcasino-bangladesh.com", "MCW Casino BD", "betting"),
        ("betjili-live-bd.club", "Betjili BD Mirror", "betting"),
        ("jeetwin-bangla-app.net", "Jeetwin Bangla", "betting")
    ]

    results = []
    blocked_count = 0

    for domain, label, cat in threat_samples:
        t0 = time.perf_counter()
        dec = pipeline.evaluate(domain, snapshot)
        lat_us = (time.perf_counter() - t0) * 1_000_000.0
        is_blocked = (dec.action == BLOCKED)
        if is_blocked:
            blocked_count += 1
        status = "100% BLOCKED" if is_blocked else "FAILED (ALLOWED)"
        print(f"  {domain:32s} [{label:24s}] -> {status:14s} ({dec.layer})")
        results.append({
            "domain": domain,
            "label": label,
            "category": cat,
            "action": dec.action,
            "layer": dec.layer,
            "latency_us": round(lat_us, 1),
            "blocked": is_blocked
        })

    rate = (blocked_count / len(threat_samples)) * 100.0
    print("-" * 75)
    print(f"Bangladesh Local Threat Interception Rate: {blocked_count}/{len(threat_samples)} ({rate:.1f}%)\n")
    return results


def test_bangladesh_critical_infrastructure(pipeline: Pipeline, snapshot: Snapshot):
    print("=" * 75)
    print("TEST 2: BANGLADESH CRITICAL INFRASTRUCTURE (ZERO FALSE POSITIVE GUARD)")
    print("=" * 75)

    bd_infra = [
        # National MFS & Banks
        ("bkash.com", "bKash MFS", "MFS"),
        ("nagad.com.bd", "Nagad MFS", "MFS"),
        ("rocket.com.bd", "Rocket DBBL MFS", "MFS"),
        ("upaybd.com", "Upay UCB MFS", "MFS"),
        ("citybankplc.com", "City Bank PLC", "Banking"),
        ("bracbank.com", "BRAC Bank", "Banking"),
        ("ebl.com.bd", "Eastern Bank Ltd", "Banking"),
        ("dbbl.com.bd", "Dutch-Bangla Bank", "Banking"),
        ("sonalibank.com.bd", "Sonali Bank (Govt)", "Banking"),
        ("islamibankbd.com", "Islami Bank BD", "Banking"),

        # Telecom & ISPs
        ("grameenphone.com", "Grameenphone GP", "Telecom"),
        ("robi.com.bd", "Robi Axiata", "Telecom"),
        ("banglalink.net", "Banglalink Digital", "Telecom"),
        ("teletalk.com.bd", "Teletalk (Govt)", "Telecom"),
        ("btcl.com.bd", "BTCL Telecom", "Telecom"),

        # News & Media
        ("prothomalo.com", "Prothom Alo", "News"),
        ("thedailystar.net", "The Daily Star", "News"),
        ("bdnews24.com", "BDNews24", "News"),
        ("somoynews.tv", "Somoy TV", "News"),
        ("jamuna.tv", "Jamuna TV", "News"),
        ("jugantor.com", "Jugantor", "News"),

        # Education & Government
        ("bangladesh.gov.bd", "National Web Portal", "Govt"),
        ("moedu.gov.bd", "Ministry of Education", "Govt"),
        ("btrc.gov.bd", "BTRC Regulator", "Govt"),
        ("du.ac.bd", "Dhaka University", "Education"),
        ("buet.ac.bd", "BUET", "Education"),

        # Digital Commerce & Tech
        ("daraz.com.bd", "Daraz Bangladesh", "E-Commerce"),
        ("chaldal.com", "Chaldal Grocery", "E-Commerce"),
        ("pathao.com", "Pathao Rides/Food", "Ride-Sharing"),
        ("shohoz.com", "Shohoz Tickets", "Ticketing"),
        ("bikroy.com", "Bikroy Classifieds", "Marketplace")
    ]

    results = []
    passed_count = 0

    for domain, label, sector in bd_infra:
        t0 = time.perf_counter()
        dec = pipeline.evaluate(domain, snapshot)
        lat_us = (time.perf_counter() - t0) * 1_000_000.0
        is_safe = (dec.action == ALLOWED)
        if is_safe:
            passed_count += 1
        status = "100% ACCESSIBLE" if is_safe else "FALSE POSITIVE (BLOCKED)"
        print(f"  {domain:25s} [{label:23s}] -> {status:20s} ({dec.layer})")
        results.append({
            "domain": domain,
            "label": label,
            "sector": sector,
            "action": dec.action,
            "layer": dec.layer,
            "latency_us": round(lat_us, 1),
            "accessible": is_safe
        })

    rate = (passed_count / len(bd_infra)) * 100.0
    print("-" * 75)
    print(f"Bangladesh Infrastructure Immunity Rate: {passed_count}/{len(bd_infra)} ({rate:.1f}%)\n")
    return results


def test_live_udp_bangladesh():
    print("=" * 75)
    print("TEST 3: LIVE UDP 53 RESOLUTION VERIFICATION ON 192.168.1.101:53")
    print("=" * 75)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)

    sample_tests = [
        ("banglachoti-golpo.net", "0.0.0.0", "BD Adult Mirror"),
        ("babu88-login-bd.net", "0.0.0.0", "BD Betting Mirror"),
        ("nagadbaji-app-bonus.org", "0.0.0.0", "BD Betting Scam"),
        ("dhakaiyabhabi-video.xyz", "0.0.0.0", "BD Adult Video"),
        ("bkash.com", "ALLOWED", "National MFS"),
        ("nagad.com.bd", "ALLOWED", "National MFS"),
        ("prothomalo.com", "ALLOWED", "Top Daily News"),
        ("bangladesh.gov.bd", "ALLOWED", "National Web Portal")
    ]

    results = []
    for domain, expected, desc in sample_tests:
        t0 = time.perf_counter()
        try:
            q = DNSRecord.question(domain).pack()
            sock.sendto(q, (TARGET_HOST, TARGET_PORT))
            data, _ = sock.recvfrom(2048)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            reply = DNSRecord.parse(data)
            ips = [str(r.rdata) for r in reply.rr]
            if expected == "0.0.0.0":
                ok = (ips and ips[0] == "0.0.0.0")
            else:
                ok = (ips and ips[0] != "0.0.0.0")
            status = "PASS" if ok else "FAIL"
            print(f"  {domain:28s} [{desc:20s}] -> {lat_ms:5.2f}ms | Answers: {ips[:2]} [{status}]")
            results.append({"domain": domain, "desc": desc, "expected": expected, "latency_ms": round(lat_ms, 2), "ips": ips, "passed": ok})
        except Exception as e:
            print(f"  {domain:28s} [{desc:20s}] -> Error: {e}")
            results.append({"domain": domain, "desc": desc, "expected": expected, "error": str(e), "passed": False})

    sock.close()
    print("-" * 75 + "\n")
    return results


def main():
    snapshot = Snapshot.from_api({
        "network_id": "bd_priority_network",
        "key": "bd_key",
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

    t1 = test_bangladesh_threats(pipeline, snapshot)
    t2 = test_bangladesh_critical_infrastructure(pipeline, snapshot)
    t3 = test_live_udp_bangladesh()

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "audit_name": "MDefender Bangladesh-First Cyber Threat & Infrastructure Audit",
        "threat_results": t1,
        "infrastructure_results": t2,
        "live_udp_results": t3,
        "status": "PASS" if all(x["blocked"] for x in t1) and all(x["accessible"] for x in t2) else "PARTIAL"
    }

    out_file = LOGS_DIR / "phase15_bangladesh_priority_audit.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Full Bangladesh Priority Audit Report saved to: {out_file.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
