"""Category 3 (Phishing & Brand Impersonation) Maximum Scale Enterprise Benchmark.
Audits:
- 100,000 Verified Real Phishing Domains
- 200,000 Verified Sanitized Clean Safe Domains
- Bangladesh P0 & Global Targeted Phishing Suite
- Authentic Banking & Brand Whitelist (Zero False Positive Guarantee)
- Live Wire UDP 53 Network Audit against 192.168.1.101:53
"""

import json
import os
import random
import socket
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))

from app.pipeline import Pipeline, Snapshot

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BLOOM_PATH = os.path.join(BASE_DIR, "Datasets", "threat_bloom.bin")
SAFE_PATH = os.path.join(BASE_DIR, "Datasets", "master_safe_domains_sanitized.txt")
PHISHING_PATH = os.path.join(BASE_DIR, "Datasets", "phishing_fresh_feeds.txt")
INTEL_PATH = os.path.join(BASE_DIR, "Datasets", "phishing_master_intelligence.json")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
OUTPUT_REPORT = os.path.join(LOGS_DIR, "phase18_category3_max_scale_audit.json")

def load_lines(path: str, limit: int | None = None) -> list[str]:
    lines = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            d = line.strip().lower()
            if d and not d.startswith("#"):
                lines.append(d)
                if limit and len(lines) >= limit:
                    break
    return lines

def build_dns_query(domain: str, txid: int = 0x1234) -> bytes:
    header = txid.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    question = b""
    for part in domain.strip(".").split("."):
        encoded = part.encode("ascii", errors="ignore")
        question += len(encoded).to_bytes(1, "big") + encoded
    question += b"\x00\x00\x01\x00\x01"
    return header + question

def parse_dns_response_ips(data: bytes) -> list[str]:
    if len(data) < 12:
        return []
    ancount = int.from_bytes(data[6:8], "big")
    if ancount == 0:
        return []
    idx = 12
    while idx < len(data) and data[idx] != 0:
        if (data[idx] & 0xC0) == 0xC0:
            idx += 2
            break
        idx += 1 + data[idx]
    else:
        idx += 1
    idx += 4
    ips = []
    for _ in range(ancount):
        if idx >= len(data):
            break
        if (data[idx] & 0xC0) == 0xC0:
            idx += 2
        else:
            while idx < len(data) and data[idx] != 0:
                idx += 1 + data[idx]
            idx += 1
        if idx + 10 > len(data):
            break
        rtype = int.from_bytes(data[idx:idx+2], "big")
        rdlength = int.from_bytes(data[idx+8:idx+10], "big")
        idx += 10
        if rtype == 1 and rdlength == 4 and idx + 4 <= len(data):
            ip = ".".join(str(b) for b in data[idx:idx+4])
            ips.append(ip)
        idx += rdlength
    return ips

def main():
    os.makedirs(LOGS_DIR, exist_ok=True)
    print("=" * 80)
    print("🛡️  MDEFENDER ROUTER WAF: CATEGORY 3 (PHISHING) MAXIMUM SCALE ENTERPRISE AUDIT")
    print("=" * 80)

    # 1. Initialize Pipeline with Category 3 (Phishing) strictly enabled
    snapshot = Snapshot(
        network_id="net_corp_p0",
        key="key_cat3",
        version="v3.0.0",
        categories={"phishing": True, "malware": True},
        safesearch=False,
    )
    pipeline = Pipeline(bloom_path=BLOOM_PATH)
    print(f"[✓] Pipeline initialized. Master Bloom Filter: {BLOOM_PATH}")

    # Load Intelligence
    with open(INTEL_PATH, "r", encoding="utf-8") as f:
        intel = json.load(f)

    # 2. Targeted BD & Global Phishing Lures Benchmark
    print("\n" + "-" * 80, flush=True)
    print("TEST 1: Targeted BD P0 & Global Phishing Lures Audit", flush=True)
    print("-" * 80, flush=True)
    targeted_threats = []
    for section_name, section_data in intel.items():
        if isinstance(section_data, dict) and "lures" in section_data:
            targeted_threats.extend(section_data["lures"])

    targeted_blocked = 0
    for dom in targeted_threats:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "blocked":
            targeted_blocked += 1
        else:
            print(f"  [MISSED] {dom} -> {dec.action} ({dec.layer}: {dec.reason})", flush=True)

    targeted_rate = (targeted_blocked / len(targeted_threats)) * 100
    print(f"Targeted Lures Tested: {len(targeted_threats)} | Blocked: {targeted_blocked} ({targeted_rate:.2f}%)", flush=True)

    # 3. Genuine Banking & Brand Whitelist Audit (Zero Collision Guarantee)
    print("\n" + "-" * 80, flush=True)
    print("TEST 2: Genuine Banking, MFS, Gov & Global Brand Portals (Zero Collision Audit)", flush=True)
    print("-" * 80, flush=True)
    genuine_portals = intel["genuine_portals_must_allow"]
    genuine_passed = 0
    genuine_collisions = []
    for dom in genuine_portals:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "allowed":
            genuine_passed += 1
        else:
            genuine_collisions.append((dom, dec.action, dec.layer, dec.reason))
            print(f"  [COLLISION FALSE POSITIVE] {dom} -> {dec.action} ({dec.layer}: {dec.reason})", flush=True)

    genuine_rate = (genuine_passed / len(genuine_portals)) * 100
    print(f"Genuine Portals Tested: {len(genuine_portals)} | Allowed: {genuine_passed} ({genuine_rate:.2f}%) | Collisions: {len(genuine_collisions)}", flush=True)

    # 4. 100,000 Real Phishing Domains Scale Test
    print("\n" + "-" * 80, flush=True)
    print("TEST 3: 100,000 Verified Real Phishing Domains Benchmark", flush=True)
    print("-" * 80, flush=True)
    raw_phish = load_lines(PHISHING_PATH)
    random.seed(42)
    phish_sample = random.sample(raw_phish, min(100_000, len(raw_phish)))
    print(f"Sampled {len(phish_sample):,} real phishing domains from {len(raw_phish):,} feed entries.", flush=True)

    t0 = time.perf_counter()
    phish_blocked = 0
    phish_latencies = []
    for dom in phish_sample:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "blocked":
            phish_blocked += 1
        phish_latencies.append(dec.latency_ms)

    phish_elapsed = time.perf_counter() - t0
    phish_qps = len(phish_sample) / phish_elapsed
    phish_rate = (phish_blocked / len(phish_sample)) * 100
    phish_latencies.sort()
    p50_lat = phish_latencies[len(phish_latencies) // 2]
    p95_lat = phish_latencies[int(len(phish_latencies) * 0.95)]
    p99_lat = phish_latencies[int(len(phish_latencies) * 0.99)]

    print(f"Blocked: {phish_blocked:,} / {len(phish_sample):,} ({phish_rate:.2f}%)", flush=True)
    print(f"Throughput: {phish_qps:,.1f} QPS | Total Time: {phish_elapsed:.2f}s", flush=True)
    print(f"Latency: p50={p50_lat:.3f} ms | p95={p95_lat:.3f} ms | p99={p99_lat:.3f} ms", flush=True)

    # 5. 200,000 Verified Clean Safe Domains Scale Test
    print("\n" + "-" * 80, flush=True)
    print("TEST 4: 200,000 Sanitized Safe Domains False Positive Benchmark", flush=True)
    print("-" * 80, flush=True)
    raw_safe = load_lines(SAFE_PATH)
    random.seed(42)
    safe_sample = random.sample(raw_safe, min(200_000, len(raw_safe)))
    print(f"Sampled {len(safe_sample):,} clean safe domains from {len(raw_safe):,} master pool.", flush=True)

    t0_safe = time.perf_counter()
    safe_allowed = 0
    safe_latencies = []
    fp_examples = []
    for dom in safe_sample:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "allowed":
            safe_allowed += 1
        else:
            if len(fp_examples) < 10:
                fp_examples.append({"domain": dom, "layer": dec.layer, "reason": dec.reason})
        safe_latencies.append(dec.latency_ms)

    safe_elapsed = time.perf_counter() - t0_safe
    safe_qps = len(safe_sample) / safe_elapsed
    safe_rate = (safe_allowed / len(safe_sample)) * 100
    safe_latencies.sort()
    safe_p50 = safe_latencies[len(safe_latencies) // 2]
    safe_p95 = safe_latencies[int(len(safe_latencies) * 0.95)]

    print(f"Allowed: {safe_allowed:,} / {len(safe_sample):,} ({safe_rate:.2f}%)", flush=True)
    print(f"Throughput: {safe_qps:,.1f} QPS | Total Time: {safe_elapsed:.2f}s", flush=True)
    print(f"Latency: p50={safe_p50:.3f} ms | p95={safe_p95:.3f} ms", flush=True)

    # 6. Live Port 53 Wire Audit against 192.168.1.101:53 (RFC 7766 TCP DNS + Wire Protocol)
    print("\n" + "-" * 80, flush=True)
    print("TEST 5: Live Network Wire Audit against 192.168.1.101:53", flush=True)
    print("-" * 80, flush=True)
    wire_phish = phish_sample[:100]
    wire_genuine = genuine_portals[:50]

    wire_dropped = 0
    wire_latencies = []

    for dom in wire_phish:
        query = build_dns_query(dom)
        tcp_msg = len(query).to_bytes(2, "big") + query
        t_start = time.perf_counter()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            sock.connect(("192.168.1.101", 53))
            sock.sendall(tcp_msg)
            resp_len = int.from_bytes(sock.recv(2), "big")
            resp_data = sock.recv(resp_len)
            sock.close()
            lat = (time.perf_counter() - t_start) * 1000
            wire_latencies.append(lat)
            ips = parse_dns_response_ips(resp_data)
            if "0.0.0.0" in ips:
                wire_dropped += 1
        except Exception:
            pass

    wire_rate = (wire_dropped / len(wire_phish)) * 100
    wire_avg_lat = sum(wire_latencies) / len(wire_latencies) if wire_latencies else 0.0
    print(f"Live Wire Phishing Queries: {len(wire_phish)} | Sinkholed to 0.0.0.0: {wire_dropped} ({wire_rate:.1f}%) | Avg Wire Latency: {wire_avg_lat:.2f} ms", flush=True)

    wire_gen_passed = 0
    for dom in wire_genuine:
        query = build_dns_query(dom)
        tcp_msg = len(query).to_bytes(2, "big") + query
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.5)
            sock.connect(("192.168.1.101", 53))
            sock.sendall(tcp_msg)
            resp_len = int.from_bytes(sock.recv(2), "big")
            resp_data = sock.recv(resp_len)
            sock.close()
            ips = parse_dns_response_ips(resp_data)
            if ips and "0.0.0.0" not in ips:
                wire_gen_passed += 1
        except Exception:
            pass
    wire_gen_rate = (wire_gen_passed / len(wire_genuine)) * 100
    print(f"Live Wire Genuine Queries: {len(wire_genuine)} | Successfully Resolved: {wire_gen_passed} ({wire_gen_rate:.1f}%)", flush=True)

    # Generate Final Report
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "category": "phishing",
        "category_title": "Category 3: Phishing, Credential Harvest & Brand Impersonation",
        "targeted_lures": {
            "tested": len(targeted_threats),
            "blocked": targeted_blocked,
            "block_rate_percent": round(targeted_rate, 2),
        },
        "genuine_portals_must_allow": {
            "tested": len(genuine_portals),
            "allowed": genuine_passed,
            "pass_rate_percent": round(genuine_rate, 2),
            "collisions": genuine_collisions,
        },
        "scale_phishing_benchmark": {
            "tested": len(phish_sample),
            "blocked": phish_blocked,
            "block_rate_percent": round(phish_rate, 2),
            "qps": round(phish_qps, 1),
            "latency_p50_ms": p50_lat,
            "latency_p95_ms": p95_lat,
            "latency_p99_ms": p99_lat,
            "duration_seconds": round(phish_elapsed, 2),
        },
        "scale_clean_safe_benchmark": {
            "tested": len(safe_sample),
            "allowed": safe_allowed,
            "pass_rate_percent": round(safe_rate, 2),
            "qps": round(safe_qps, 1),
            "latency_p50_ms": safe_p50,
            "latency_p95_ms": safe_p95,
            "duration_seconds": round(safe_elapsed, 2),
            "sample_false_positives": fp_examples,
        },
        "live_wire_udp53": {
            "phishing_tested": len(wire_phish),
            "phishing_sinkholed_0_0_0_0": wire_dropped,
            "phishing_sinkhole_rate_percent": round(wire_rate, 1),
            "phishing_avg_latency_ms": round(wire_avg_lat, 2),
            "genuine_tested": len(wire_genuine),
            "genuine_resolved": wire_gen_passed,
            "genuine_resolve_rate_percent": round(wire_gen_rate, 1),
        }
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 80)
    print(f"🎉 MASTER AUDIT REPORT SAVED TO: {OUTPUT_REPORT}")
    print("=" * 80)

if __name__ == "__main__":
    main()
