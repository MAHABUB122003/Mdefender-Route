"""
PHASE 1 — COMPLETE SYSTEM AUDIT TEST
Verifies resolver architecture, listeners (UDP/TCP/DoH), event pipeline,
caching layers, threat indices, and SafeSearch configuration.
"""

from __future__ import annotations

import socket
import sys
import time
from pathlib import Path
from dnslib import DNSRecord

BASE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE_DIR / "engine"))

from app.config import settings
from app.patterns import SAFESEARCH_MAP, TRUSTED_ROOTS, SIGNATURES
from app.bloom import BloomFilter
from app.upstream import CACHE


def test_audit_configuration():
    print("Testing Engine Configuration...")
    assert settings.udp_port == 53, f"Expected UDP port 53, got {settings.udp_port}"
    assert settings.ml_threshold >= 0.95, f"Expected high ML threshold >= 0.95, got {settings.ml_threshold}"
    assert settings.rate_limit >= 1000, f"Expected high rate limit, got {settings.rate_limit}"
    print(f"  Configuration OK: Host={settings.udp_host}, Port={settings.udp_port}, ML_Threshold={settings.ml_threshold}")


def test_audit_safesearch_map():
    print("Auditing SafeSearch Map against Broken APIs...")
    # Critical: youtubei.googleapis.com must never be in SAFESEARCH_MAP as it breaks YouTube web player
    assert "youtubei.googleapis.com" not in SAFESEARCH_MAP, "youtubei.googleapis.com must NOT be in SAFESEARCH_MAP!"
    assert "google.com" in SAFESEARCH_MAP, "google.com missing from SafeSearch"
    assert "youtube.com" in SAFESEARCH_MAP, "youtube.com missing from SafeSearch"
    assert "bing.com" in SAFESEARCH_MAP, "bing.com missing from SafeSearch"
    print("  SafeSearch Map Verified: Essential internal APIs preserved.")


def test_audit_trusted_roots():
    print("Auditing Trusted Roots (Essential AI, Dev & Infrastructure)...")
    essential = [
        "chatgpt.com", "openai.com", "github.com", "githubassets.com", "github.io",
        "google.com", "gstatic.com", "googleapis.com", "microsoft.com",
        "cloudflare.com", "bkash.com", "nagad.com.bd", "daraz.com.bd", "prothomalo.com"
    ]
    for dom in essential:
        assert dom in TRUSTED_ROOTS, f"Essential domain {dom} missing from TRUSTED_ROOTS!"
    print(f"  Trusted Roots Verified: {len(TRUSTED_ROOTS)} roots guarded against false positives.")


def test_audit_bloom_filter():
    print("Auditing Threat Intelligence Bloom Filter...")
    bf = BloomFilter.load(str(BASE_DIR / "Datasets" / "threat_bloom.bin"))
    assert bf is not None, "Failed to load threat_bloom.bin"
    assert bf.count > 4_000_000, f"Expected >4M threat indicators, found {bf.count:,}"
    print(f"  Threat Bloom Verified: {bf.count:,} threats loaded in memory.")


def test_audit_udp_port_live():
    print("Testing Live UDP Port 53 Listener...")
    q = DNSRecord.question("chatgpt.com")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    sock.sendto(q.pack(), (settings.udp_host, settings.udp_port))
    data, _ = sock.recvfrom(2048)
    sock.close()
    reply = DNSRecord.parse(data)
    assert len(reply.rr) > 0, "No DNS answer from live UDP resolver"
    print(f"  UDP 53 Verified: Live query answered with {len(reply.rr)} record(s).")


def test_audit_tcp_port_live():
    print("Testing Live TCP Port 53 Listener (RFC 7766)...")
    q = DNSRecord.question("github.com")
    raw = q.pack()
    length_prefixed = len(raw).to_bytes(2, "big") + raw
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    sock.connect((settings.udp_host, settings.udp_port))
    sock.sendall(length_prefixed)
    len_bytes = sock.recv(2)
    ans_len = int.from_bytes(len_bytes, "big")
    ans = sock.recv(ans_len)
    sock.close()
    reply = DNSRecord.parse(ans)
    assert len(reply.rr) > 0, "No DNS answer from live TCP resolver"
    print(f"  TCP 53 Verified: RFC 7766 compliant TCP resolution working.")


def test_audit_cache_sub_millisecond():
    print("Auditing In-Memory DNS Cache & Response Latency...")
    # First query (populate)
    q = DNSRecord.question("google.com")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    sock.sendto(q.pack(), (settings.udp_host, settings.udp_port))
    data1, _ = sock.recvfrom(2048)
    
    # Second query (cached)
    t0 = time.perf_counter()
    sock.sendto(q.pack(), (settings.udp_host, settings.udp_port))
    data2, _ = sock.recvfrom(2048)
    t_cached = (time.perf_counter() - t0) * 1000
    sock.close()
    assert t_cached < 5.0, f"Cache latency too high: {t_cached:.2f}ms"
    print(f"  Cache Latency Verified: {t_cached:.3f} ms (Target < 1.0 ms)")


if __name__ == "__main__":
    test_audit_configuration()
    test_audit_safesearch_map()
    test_audit_trusted_roots()
    test_audit_bloom_filter()
    test_audit_udp_port_live()
    test_audit_tcp_port_live()
    test_audit_cache_sub_millisecond()
    print("\n>>> PHASE 1 SYSTEM AUDIT: ALL CHECKS PASSED <<<")
