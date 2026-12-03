"""Category 4 (Malware, C2 Botnets, Ransomware & Spyware) Maximum Scale Enterprise Benchmark.
Audits:
- 100,000 Verified Real Malware / C2 Domains (sampled from 3.94M feed)
- 200,000 Verified Sanitized Clean Safe Domains
- Targeted C2, Ransomware, Stealer & BD APT Suite
- Vital Software Updates & AV Whitelist (Zero False Positive Guarantee)
- Live Wire Port 53 Network Audit against 192.168.1.101:53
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
MALWARE_PATH = os.path.join(BASE_DIR, "Datasets", "malware_fresh_feeds.txt")
INTEL_PATH = os.path.join(BASE_DIR, "Datasets", "malware_master_intelligence.json")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
OUTPUT_REPORT = os.path.join(LOGS_DIR, "phase19_category4_max_scale_audit.json")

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
    print("=" * 80, flush=True)
    print("🛡️  MDEFENDER ROUTER WAF: CATEGORY 4 (MALWARE & C2) MAXIMUM SCALE ENTERPRISE AUDIT", flush=True)
    print("=" * 80, flush=True)

    # 1. Initialize Pipeline with Category 4 (Malware) strictly enabled
    snapshot = Snapshot(
        network_id="net_corp_p0",
        key="key_cat4",
        version="v4.0.0",
        categories={"malware": True, "phishing": True},
        safesearch=False,
    )
    pipeline = Pipeline(bloom_path=BLOOM_PATH)
    print(f"[✓] Pipeline initialized. Master Bloom Filter: {BLOOM_PATH}", flush=True)

    # Load Intelligence
    with open(INTEL_PATH, "r", encoding="utf-8") as f:
        intel = json.load(f)

    # 2. Targeted Malware, C2, Ransomware & BD APT Benchmark
    print("\n" + "-" * 80, flush=True)
    print("TEST 1: Targeted C2, Ransomware, Stealers & BD APT Suite Audit", flush=True)
    print("-" * 80, flush=True)
    targeted_threats = []
    for section_name, section_data in intel.items():
        if isinstance(section_data, dict) and "threat_samples" in section_data:
            targeted_threats.extend(section_data["threat_samples"])

    targeted_blocked = 0
    for dom in targeted_threats:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "blocked":
            targeted_blocked += 1
        else:
            print(f"  [MISSED] {dom} -> {dec.action} ({dec.layer}: {dec.reason})", flush=True)

    targeted_rate = (targeted_blocked / len(targeted_threats)) * 100
    print(f"Targeted Malware Threats Tested: {len(targeted_threats)} | Blocked: {targeted_blocked} ({targeted_rate:.2f}%)", flush=True)

    # 3. Vital Software Updates & Security Telemetry Whitelist (Zero Collision Guarantee)
    print("\n" + "-" * 80, flush=True)
    print("TEST 2: Vital Software Updates & AV Telemetry (Zero Collision Audit)", flush=True)
    print("-" * 80, flush=True)
    vital_portals = intel["vital_software_updates_must_allow"]
    vital_passed = 0
    vital_collisions = []
    for dom in vital_portals:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "allowed":
            vital_passed += 1
        else:
            vital_collisions.append((dom, dec.action, dec.layer, dec.reason))
            print(f"  [COLLISION FALSE POSITIVE] {dom} -> {dec.action} ({dec.layer}: {dec.reason})", flush=True)

    vital_rate = (vital_passed / len(vital_portals)) * 100
    print(f"Vital Domains Tested: {len(vital_portals)} | Allowed: {vital_passed} ({vital_rate:.2f}%) | Collisions: {len(vital_collisions)}", flush=True)

    # 4. 100,000 Real Malware / C2 Domains Scale Test
    print("\n" + "-" * 80, flush=True)
    print("TEST 3: 100,000 Verified Real Malware / C2 Domains Benchmark", flush=True)
    print("-" * 80, flush=True)
    raw_malware = load_lines(MALWARE_PATH)
    random.seed(42)
    malware_sample = random.sample(raw_malware, min(100_000, len(raw_malware)))
    print(f"Sampled {len(malware_sample):,} real malware/C2 domains from {len(raw_malware):,} feed entries.", flush=True)

    t0 = time.perf_counter()
    malware_blocked = 0
    malware_latencies = []
    for dom in malware_sample:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "blocked":
            malware_blocked += 1
        malware_latencies.append(dec.latency_ms)

    malware_elapsed = time.perf_counter() - t0
    malware_qps = len(malware_sample) / malware_elapsed
    malware_rate = (malware_blocked / len(malware_sample)) * 100
    malware_latencies.sort()
    p50_lat = malware_latencies[len(malware_latencies) // 2]
    p95_lat = malware_latencies[int(len(malware_latencies) * 0.95)]
    p99_lat = malware_latencies[int(len(malware_latencies) * 0.99)]

    print(f"Blocked: {malware_blocked:,} / {len(malware_sample):,} ({malware_rate:.2f}%)", flush=True)
    print(f"Throughput: {malware_qps:,.1f} QPS | Total Time: {malware_elapsed:.2f}s", flush=True)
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

    # 6. Live Port 53 Wire Audit against 192.168.1.101:53 (RFC 7766 TCP DNS)
    print("\n" + "-" * 80, flush=True)
    print("TEST 5: Live Network Wire Audit against 192.168.1.101:53", flush=True)
    print("-" * 80, flush=True)
    wire_malware = malware_sample[:100]
    wire_vital = vital_portals[:37]

    wire_dropped = 0
    wire_latencies = []

    for dom in wire_malware:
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

    wire_rate = (wire_dropped / len(wire_malware)) * 100
    wire_avg_lat = sum(wire_latencies) / len(wire_latencies) if wire_latencies else 0.0
    print(f"Live Wire Malware Queries: {len(wire_malware)} | Sinkholed to 0.0.0.0: {wire_dropped} ({wire_rate:.1f}%) | Avg Wire Latency: {wire_avg_lat:.2f} ms", flush=True)

    wire_vital_passed = 0
    for dom in wire_vital:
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
                wire_vital_passed += 1
        except Exception:
            pass
    wire_vital_rate = (wire_vital_passed / len(wire_vital)) * 100
    print(f"Live Wire Vital Updates: {len(wire_vital)} | Successfully Resolved: {wire_vital_passed} ({wire_vital_rate:.1f}%)", flush=True)

    # Generate Final Report
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "category": "malware",
        "category_title": "Category 4: Malware Hosts, C2 Botnets, Ransomware & Spyware",
        "targeted_threats": {
            "tested": len(targeted_threats),
            "blocked": targeted_blocked,
            "block_rate_percent": round(targeted_rate, 2),
        },
        "vital_software_updates_must_allow": {
            "tested": len(vital_portals),
            "allowed": vital_passed,
            "pass_rate_percent": round(vital_rate, 2),
            "collisions": vital_collisions,
        },
        "scale_malware_benchmark": {
            "tested": len(malware_sample),
            "blocked": malware_blocked,
            "block_rate_percent": round(malware_rate, 2),
            "qps": round(malware_qps, 1),
            "latency_p50_ms": p50_lat,
            "latency_p95_ms": p95_lat,
            "latency_p99_ms": p99_lat,
            "duration_seconds": round(malware_elapsed, 2),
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
        "live_wire_port53": {
            "malware_tested": len(wire_malware),
            "malware_sinkholed_0_0_0_0": wire_dropped,
            "malware_sinkhole_rate_percent": round(wire_rate, 1),
            "malware_avg_latency_ms": round(wire_avg_lat, 2),
            "vital_tested": len(wire_vital),
            "vital_resolved": wire_vital_passed,
            "vital_resolve_rate_percent": round(wire_vital_rate, 1),
        }
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 80, flush=True)
    print(f"🎉 MASTER AUDIT REPORT SAVED TO: {OUTPUT_REPORT}", flush=True)
    print("=" * 80, flush=True)

if __name__ == "__main__":
    main()
