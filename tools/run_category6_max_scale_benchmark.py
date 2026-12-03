"""Category 6 (Suspicious Domains, DGA, NRD & Dynamic DNS) Maximum Scale Enterprise Benchmark.
Audits:
- Verified Real Suspicious & DGA Threat Domains (100,000 domains from fresh feeds)
- 200,000 Verified Sanitized Clean Safe Domains (False Positive Benchmark)
- Targeted DGA, High-Entropy Lures & Abused Dynamic DNS Suite
- Genuine Cloud / CDN Whitelist (Zero False Positive & Collision Audit)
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
SUSPICIOUS_PATH = os.path.join(BASE_DIR, "Datasets", "suspicious_fresh_feeds.txt")
INTEL_PATH = os.path.join(BASE_DIR, "Datasets", "suspicious_master_intelligence.json")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
OUTPUT_REPORT = os.path.join(LOGS_DIR, "phase21_category6_max_scale_audit.json")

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
    print("🛡️  MDEFENDER ROUTER WAF: CATEGORY 6 (SUSPICIOUS, DGA & DYN-DNS) MAXIMUM SCALE ENTERPRISE AUDIT", flush=True)
    print("=" * 80, flush=True)

    # 1. Initialize Pipeline with Category 6 (Suspicious) strictly enabled
    snapshot = Snapshot(
        network_id="net_corp_p0",
        key="key_cat6",
        version="v6.0.0",
        categories={"suspicious": True},
        safesearch=False,
    )
    pipeline = Pipeline(bloom_path=BLOOM_PATH)
    print(f"[✓] Pipeline initialized. Master Bloom Filter: {BLOOM_PATH}", flush=True)

    # Load Intelligence Dataset
    with open(INTEL_PATH, "r", encoding="utf-8") as f:
        intel = json.load(f)

    dga_lures = intel["dga_high_entropy_lures"]
    ddns_lures = intel["dynamic_dns_lures"]
    all_targeted = dga_lures + ddns_lures
    genuine_hosts = intel["genuine_cdn_and_cloud_hosts"]

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "category": "suspicious",
        "category_title": "Category 6: Suspicious Domains, DGA, NRD & Dynamic DNS",
    }

    # -------------------------------------------------------------------------
    # TEST 1: Targeted DGA & Dynamic DNS Suite
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80, flush=True)
    print("TEST 1: Targeted DGA, High-Entropy Lures & Abused Dynamic DNS Suite", flush=True)
    print("-" * 80, flush=True)

    targeted_blocked = 0
    targeted_results = []
    for domain in all_targeted:
        d = pipeline.evaluate(domain, snapshot)
        is_blocked = (d.action == "blocked")
        if is_blocked:
            targeted_blocked += 1
        else:
            print(f"  [MISSED] {domain} -> {d.action} ({d.layer}: {d.reason})", flush=True)
        targeted_results.append({
            "domain": domain,
            "action": d.action,
            "layer": d.layer,
            "reason": d.reason,
            "latency_ms": d.latency_ms,
        })

    targeted_block_rate = round((targeted_blocked / len(all_targeted)) * 100, 2)
    print(f"Targeted Threats Tested: {len(all_targeted)} | Blocked: {targeted_blocked} ({targeted_block_rate:.2f}%)", flush=True)
    report["targeted_threats"] = {
        "tested": len(all_targeted),
        "blocked": targeted_blocked,
        "block_rate_percent": targeted_block_rate,
    }

    # -------------------------------------------------------------------------
    # TEST 2: Genuine Cloud & CDN Whitelist (Zero Collision Guarantee)
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80, flush=True)
    print("TEST 2: Genuine Cloud & CDN Whitelist (Zero Collision Audit)", flush=True)
    print("-" * 80, flush=True)

    genuine_allowed = 0
    collisions = []
    for domain in genuine_hosts:
        d = pipeline.evaluate(domain, snapshot)
        if d.action == "allowed":
            genuine_allowed += 1
        else:
            collisions.append({"domain": domain, "action": d.action, "layer": d.layer, "reason": d.reason})
            print(f"  [COLLISION - FALSE POSITIVE] {domain} was {d.action}! ({d.layer}: {d.reason})", flush=True)

    genuine_pass_rate = round((genuine_allowed / len(genuine_hosts)) * 100, 2)
    print(f"Genuine Hosts Tested: {len(genuine_hosts)} | Allowed: {genuine_allowed} ({genuine_pass_rate:.2f}%) | Collisions: {len(collisions)}", flush=True)
    report["genuine_hosts_must_allow"] = {
        "tested": len(genuine_hosts),
        "allowed": genuine_allowed,
        "pass_rate_percent": genuine_pass_rate,
        "collisions": collisions,
    }

    # -------------------------------------------------------------------------
    # TEST 3: Verified Real Suspicious & DGA Domains Benchmark (100,000 domains)
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80, flush=True)
    print("TEST 3: Verified Real Suspicious & DGA Domains Benchmark (100,000 domains)", flush=True)
    print("-" * 80, flush=True)

    all_suspicious = load_lines(SUSPICIOUS_PATH)
    random.seed(42)
    sample_size = min(100_000, len(all_suspicious))
    suspicious_sample = random.sample(all_suspicious, sample_size)
    print(f"Loaded {len(all_suspicious):,} verified suspicious domains. Testing random sample of {sample_size:,}...", flush=True)

    blocked_count = 0
    latencies = []
    t_start = time.perf_counter()

    for domain in suspicious_sample:
        d = pipeline.evaluate(domain, snapshot)
        latencies.append(d.latency_ms)
        if d.action == "blocked":
            blocked_count += 1

    total_time = time.perf_counter() - t_start
    qps = round(sample_size / total_time, 1)
    latencies.sort()
    p50 = latencies[int(len(latencies) * 0.50)]
    p95 = latencies[int(len(latencies) * 0.95)]
    p99 = latencies[int(len(latencies) * 0.99)]
    block_rate = round((blocked_count / sample_size) * 100, 2)

    print(f"Blocked: {blocked_count:,} / {sample_size:,} ({block_rate:.2f}%)", flush=True)
    print(f"Throughput: {qps:,} QPS | Total Time: {total_time:.2f}s", flush=True)
    print(f"Latency: p50={p50:.3f} ms | p95={p95:.3f} ms | p99={p99:.3f} ms", flush=True)

    report["scale_suspicious_benchmark"] = {
        "tested": sample_size,
        "blocked": blocked_count,
        "block_rate_percent": block_rate,
        "qps": qps,
        "latency_p50_ms": p50,
        "latency_p95_ms": p95,
        "latency_p99_ms": p99,
        "duration_seconds": round(total_time, 2),
    }

    # -------------------------------------------------------------------------
    # TEST 4: 200,000 Clean Sanitized Safe Domains False Positive Benchmark
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80, flush=True)
    print("TEST 4: 200,000 Sanitized Safe Domains False Positive Benchmark", flush=True)
    print("-" * 80, flush=True)

    safe_domains = load_lines(SAFE_PATH)
    random.seed(99)
    safe_sample_size = min(200_000, len(safe_domains))
    safe_sample = random.sample(safe_domains, safe_sample_size)
    print(f"Sampled {safe_sample_size:,} clean safe domains from {len(safe_domains):,} master pool.", flush=True)

    safe_allowed = 0
    safe_latencies = []
    fps = []
    t_safe_start = time.perf_counter()

    for domain in safe_sample:
        d = pipeline.evaluate(domain, snapshot)
        safe_latencies.append(d.latency_ms)
        if d.action == "allowed":
            safe_allowed += 1
        else:
            if len(fps) < 10:
                fps.append({"domain": domain, "layer": d.layer, "reason": d.reason})

    safe_time = time.perf_counter() - t_safe_start
    safe_qps = round(safe_sample_size / safe_time, 1)
    safe_latencies.sort()
    safe_p50 = safe_latencies[int(len(safe_latencies) * 0.50)]
    safe_p95 = safe_latencies[int(len(safe_latencies) * 0.95)]
    safe_pass_rate = round((safe_allowed / safe_sample_size) * 100, 2)

    print(f"Allowed: {safe_allowed:,} / {safe_sample_size:,} ({safe_pass_rate:.2f}%)", flush=True)
    print(f"Throughput: {safe_qps:,} QPS | Total Time: {safe_time:.2f}s", flush=True)
    print(f"Latency: p50={safe_p50:.3f} ms | p95={safe_p95:.3f} ms", flush=True)

    report["scale_clean_safe_benchmark"] = {
        "tested": safe_sample_size,
        "allowed": safe_allowed,
        "pass_rate_percent": safe_pass_rate,
        "qps": safe_qps,
        "latency_p50_ms": safe_p50,
        "latency_p95_ms": safe_p95,
        "duration_seconds": round(safe_time, 2),
        "sample_false_positives": fps,
    }

    # -------------------------------------------------------------------------
    # TEST 5: Live Wire Network Port 53 Audit
    # -------------------------------------------------------------------------
    print("\n" + "-" * 80, flush=True)
    print("TEST 5: Live Network Wire Audit against 192.168.1.101:53", flush=True)
    print("-" * 80, flush=True)

    wire_sinkholed = 0
    wire_times = []
    wire_sample = random.sample(suspicious_sample, min(100, len(suspicious_sample)))

    for d in wire_sample:
        query = build_dns_query(d)
        t0 = time.perf_counter()
        try:
            with socket.create_connection(("192.168.1.101", 53), timeout=1.0) as sock:
                sock.sendall(len(query).to_bytes(2, "big") + query)
                raw_len = sock.recv(2)
                if len(raw_len) == 2:
                    resp_len = int.from_bytes(raw_len, "big")
                    resp = sock.recv(resp_len)
                    elapsed = (time.perf_counter() - t0) * 1000
                    wire_times.append(elapsed)
                    ips = parse_dns_response_ips(resp)
                    if "0.0.0.0" in ips:
                        wire_sinkholed += 1
        except Exception:
            pass

    avg_wire_lat = round(sum(wire_times) / max(len(wire_times), 1), 2)
    sinkhole_rate = round((wire_sinkholed / len(wire_sample)) * 100, 2)
    print(f"Live Wire Suspicious Queries: {len(wire_sample)} | Sinkholed to 0.0.0.0: {wire_sinkholed} ({sinkhole_rate}%) | Avg Wire Latency: {avg_wire_lat} ms", flush=True)

    wire_allowed = 0
    for d in genuine_hosts:
        query = build_dns_query(d)
        try:
            with socket.create_connection(("192.168.1.101", 53), timeout=1.0) as sock:
                sock.sendall(len(query).to_bytes(2, "big") + query)
                raw_len = sock.recv(2)
                if len(raw_len) == 2:
                    resp_len = int.from_bytes(raw_len, "big")
                    resp = sock.recv(resp_len)
                    ips = parse_dns_response_ips(resp)
                    if "0.0.0.0" not in ips:
                        wire_allowed += 1
        except Exception:
            pass

    wire_pass_rate = round((wire_allowed / len(genuine_hosts)) * 100, 2)
    print(f"Live Wire Genuine Hosts: {len(genuine_hosts)} | Successfully Resolved: {wire_allowed} ({wire_pass_rate}%)", flush=True)

    report["live_wire_network_audit"] = {
        "threat_queries_tested": len(wire_sample),
        "threat_sinkholed": wire_sinkholed,
        "threat_sinkhole_rate_percent": sinkhole_rate,
        "avg_wire_latency_ms": avg_wire_lat,
        "genuine_hosts_tested": len(genuine_hosts),
        "genuine_hosts_resolved": wire_allowed,
        "genuine_hosts_pass_rate_percent": wire_pass_rate,
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 80, flush=True)
    print(f"🎉 MASTER AUDIT REPORT SAVED TO: {OUTPUT_REPORT}", flush=True)
    print("=" * 80, flush=True)

if __name__ == "__main__":
    main()
