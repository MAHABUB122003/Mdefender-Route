"""Category 5 (Downloads & Piracy) Maximum Scale Enterprise Benchmark.
Audits:
- Verified Real Warez, Cracked Software, and Torrent/Piracy Domains
- 200,000 Verified Sanitized Clean Safe Domains
- Targeted Warez, Keygens, Fake Updates & Impersonated Utility Clones Suite
- Official Open-Source & Vendor Whitelist (Zero False Positive Guarantee)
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
DOWNLOADS_PATH = os.path.join(BASE_DIR, "Datasets", "downloads_fresh_feeds.txt")
INTEL_PATH = os.path.join(BASE_DIR, "Datasets", "downloads_master_intelligence.json")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
OUTPUT_REPORT = os.path.join(LOGS_DIR, "phase20_category5_max_scale_audit.json")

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
    print("🛡️  MDEFENDER ROUTER WAF: CATEGORY 5 (DOWNLOADS & PIRACY) MAXIMUM SCALE ENTERPRISE AUDIT", flush=True)
    print("=" * 80, flush=True)

    # 1. Initialize Pipeline with Category 5 (Downloads) strictly enabled
    snapshot = Snapshot(
        network_id="net_corp_p0",
        key="key_cat5",
        version="v5.0.0",
        categories={"downloads": True, "malware": True},
        safesearch=False,
    )
    pipeline = Pipeline(bloom_path=BLOOM_PATH)
    print(f"[✓] Pipeline initialized. Master Bloom Filter: {BLOOM_PATH}", flush=True)

    # Load Intelligence
    with open(INTEL_PATH, "r", encoding="utf-8") as f:
        intel = json.load(f)

    # 2. Targeted Warez, Fake Updates, Impersonated Clones Suite
    print("\n" + "-" * 80, flush=True)
    print("TEST 1: Targeted Warez, Keygens, Fake Updates & Impersonated Clones Suite", flush=True)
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
    print(f"Targeted Threats Tested: {len(targeted_threats)} | Blocked: {targeted_blocked} ({targeted_rate:.2f}%)", flush=True)

    # 3. Official Open-Source & Software Whitelist (Zero Collision Guarantee)
    print("\n" + "-" * 80, flush=True)
    print("TEST 2: Official Open-Source & Vendor Portals (Zero Collision Audit)", flush=True)
    print("-" * 80, flush=True)
    genuine_portals = intel["genuine_software_must_allow"]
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
    print(f"Official Software Tested: {len(genuine_portals)} | Allowed: {genuine_passed} ({genuine_rate:.2f}%) | Collisions: {len(genuine_collisions)}", flush=True)

    # 4. Verified Real Downloads / Piracy Domains Scale Test
    print("\n" + "-" * 80, flush=True)
    print("TEST 3: Verified Real Downloads / Piracy Domains Benchmark", flush=True)
    print("-" * 80, flush=True)
    raw_dl = load_lines(DOWNLOADS_PATH)
    print(f"Loaded {len(raw_dl):,} verified piracy/downloads threat domains from feed.", flush=True)

    t0 = time.perf_counter()
    dl_blocked = 0
    dl_latencies = []
    for dom in raw_dl:
        dec = pipeline.evaluate(dom, snapshot)
        if dec.action == "blocked":
            dl_blocked += 1
        dl_latencies.append(dec.latency_ms)

    dl_elapsed = time.perf_counter() - t0
    dl_qps = len(raw_dl) / dl_elapsed if dl_elapsed > 0 else 0
    dl_rate = (dl_blocked / len(raw_dl)) * 100 if raw_dl else 0
    dl_latencies.sort()
    p50_lat = dl_latencies[len(dl_latencies) // 2] if dl_latencies else 0
    p95_lat = dl_latencies[int(len(dl_latencies) * 0.95)] if dl_latencies else 0
    p99_lat = dl_latencies[int(len(dl_latencies) * 0.99)] if dl_latencies else 0

    print(f"Blocked: {dl_blocked:,} / {len(raw_dl):,} ({dl_rate:.2f}%)", flush=True)
    print(f"Throughput: {dl_qps:,.1f} QPS | Total Time: {dl_elapsed:.2f}s", flush=True)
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
    wire_threats = raw_dl[:100]
    wire_genuine = genuine_portals[:28]

    wire_dropped = 0
    wire_latencies = []

    for dom in wire_threats:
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

    wire_rate = (wire_dropped / len(wire_threats)) * 100 if wire_threats else 0
    wire_avg_lat = sum(wire_latencies) / len(wire_latencies) if wire_latencies else 0.0
    print(f"Live Wire Downloads Queries: {len(wire_threats)} | Sinkholed to 0.0.0.0: {wire_dropped} ({wire_rate:.1f}%) | Avg Wire Latency: {wire_avg_lat:.2f} ms", flush=True)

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
    wire_gen_rate = (wire_gen_passed / len(wire_genuine)) * 100 if wire_genuine else 0
    print(f"Live Wire Official Software: {len(wire_genuine)} | Successfully Resolved: {wire_gen_passed} ({wire_gen_rate:.1f}%)", flush=True)

    # Generate Final Report
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "category": "downloads",
        "category_title": "Category 5: Malicious Downloads, Cracked Software, Fake Updates & Piracy",
        "targeted_threats": {
            "tested": len(targeted_threats),
            "blocked": targeted_blocked,
            "block_rate_percent": round(targeted_rate, 2),
        },
        "genuine_software_must_allow": {
            "tested": len(genuine_portals),
            "allowed": genuine_passed,
            "pass_rate_percent": round(genuine_rate, 2),
            "collisions": genuine_collisions,
        },
        "scale_downloads_benchmark": {
            "tested": len(raw_dl),
            "blocked": dl_blocked,
            "block_rate_percent": round(dl_rate, 2),
            "qps": round(dl_qps, 1),
            "latency_p50_ms": p50_lat,
            "latency_p95_ms": p95_lat,
            "latency_p99_ms": p99_lat,
            "duration_seconds": round(dl_elapsed, 2),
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
            "downloads_tested": len(wire_threats),
            "downloads_sinkholed_0_0_0_0": wire_dropped,
            "downloads_sinkhole_rate_percent": round(wire_rate, 1),
            "downloads_avg_latency_ms": round(wire_avg_lat, 2),
            "genuine_tested": len(wire_genuine),
            "genuine_resolved": wire_gen_passed,
            "genuine_resolve_rate_percent": round(wire_gen_rate, 1),
        }
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 80, flush=True)
    print(f"🎉 MASTER AUDIT REPORT SAVED TO: {OUTPUT_REPORT}", flush=True)
    print("=" * 80, flush=True)

if __name__ == "__main__":
    main()
