"""Category 13 (SafeSearch Enforcement, 16-App Blocker & Unified All-13-Category Enterprise Suite).

End-to-end validation of:
1. L5 SafeSearch Enforcement Matrix across 20+ global/regional search engines & YouTube
2. L2 Router-Level App Blocker across all 16 apps in APP_REGISTRY (70+ domains & CDNs)
3. L0 Precedence Matrix (Allow > Block, Device Pause exempting Trusted Infrastructure, Schedules)
4. Disabled-Category Opt-Out Isolation Audit (no false malware classification when social/streaming/gaming/vpn disabled)
5. All-13 Categories Simultaneous Unified Regression Benchmark (Threats vs Essential Infrastructure Whitelist)
6. Live Wire Dual-Protocol Audit: RFC 7766 TCP DNS (port 53) + RFC 8484 DoH JSON/Wire (port 8053)
"""

import json
import os
import random
import socket
import sys
import time
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))

from app.patterns import APP_REGISTRY, SAFESEARCH_MAP
from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BLOOM_PATH = os.path.join(BASE_DIR, "Datasets", "threat_bloom.bin")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
OUTPUT_REPORT = os.path.join(LOGS_DIR, "phase28_category13_unified_enterprise_audit.json")


def build_dns_query(domain: str, txid: int = 0x1234) -> bytes:
    header = txid.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    question = b""
    for part in domain.strip(".").split("."):
        encoded = part.encode("ascii", errors="ignore")
        question += len(encoded).to_bytes(1, "big") + encoded
    question += b"\x00\x00\x01\x00\x01"
    return header + question


def parse_dns_response(data: bytes) -> tuple[int, list[str]]:
    if len(data) < 12:
        return -1, []
    rcode = data[3] & 0x0F
    ancount = int.from_bytes(data[6:8], "big")
    if ancount == 0:
        return rcode, []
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
        rtype = int.from_bytes(data[idx:idx + 2], "big")
        rdlength = int.from_bytes(data[idx + 8:idx + 10], "big")
        idx += 10
        if rtype == 1 and rdlength == 4 and idx + 4 <= len(data):
            ips.append(".".join(str(b) for b in data[idx:idx + 4]))
        idx += rdlength
    return rcode, ips


def query_tcp_dns(host: str, domain: str, timeout: float = 2.5) -> tuple[int, list[str], float]:
    q = build_dns_query(domain)
    t0 = time.perf_counter()
    with socket.create_connection((host, 53), timeout=timeout) as sock:
        sock.sendall(len(q).to_bytes(2, "big") + q)
        raw_len = sock.recv(2)
        if len(raw_len) != 2:
            return -1, [], 0.0
        rlen = int.from_bytes(raw_len, "big")
        resp = sock.recv(rlen)
        elapsed = (time.perf_counter() - t0) * 1000
        rcode, ips = parse_dns_response(resp)
        return rcode, ips, elapsed


def query_doh_wire(domain: str, timeout: float = 3.0) -> tuple[int, list[str], float]:
    q = build_dns_query(domain)
    t0 = time.perf_counter()
    req = urllib.request.Request(
        "http://127.0.0.1:8053/dns-query",
        data=q,
        method="POST",
        headers={
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
        elapsed = (time.perf_counter() - t0) * 1000
        rcode, ips = parse_dns_response(raw)
        return rcode, ips, elapsed


def main():
    os.makedirs(LOGS_DIR, exist_ok=True)
    print("=" * 85, flush=True)
    print("🏆 MDEFENDER ROUTER WAF: CATEGORY 13 & UNIFIED ALL-13 ENTERPRISE CERTIFICATION SUITE", flush=True)
    print("=" * 85, flush=True)

    pipeline = Pipeline(bloom_path=BLOOM_PATH)
    print(f"[✓] Pipeline initialized with Master 32MB Bloom: {BLOOM_PATH}", flush=True)

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "category": "safesearch_appblocker_unified",
        "category_title": "Category 13: SafeSearch Enforcement, 16-App Blocker & Unified All-13 Certification",
    }

    # -------------------------------------------------------------------------
    # TEST 1: L5 SafeSearch Enforcement Matrix (Search Engines & YouTube Restricted)
    # -------------------------------------------------------------------------
    print("\n" + "-" * 85, flush=True)
    print("TEST 1: L5 SafeSearch Enforcement Matrix (All Configured Search Engines & Regional TLDs)", flush=True)
    print("-" * 85, flush=True)

    ss_on = Snapshot(
        network_id="net_ss", key="key_ss", version="v13",
        categories={"adult": True, "malware": True, "streaming": False},
        safesearch=True,
    )
    ss_off = Snapshot(
        network_id="net_ss_off", key="key_ss_off", version="v13",
        categories={"adult": True, "malware": True, "streaming": False},
        safesearch=False,
    )

    ss_tested = 0
    ss_passed = 0
    ss_failures = []
    for domain, expected_target in SAFESEARCH_MAP.items():
        ss_tested += 1
        dec_on = pipeline.evaluate(domain, ss_on)
        dec_off = pipeline.evaluate(domain, ss_off)
        if dec_on.action == REWRITTEN and dec_on.rewrite == expected_target and dec_off.action == ALLOWED:
            ss_passed += 1
        else:
            ss_failures.append({
                "domain": domain,
                "on": (dec_on.action, dec_on.layer, dec_on.rewrite),
                "off": (dec_off.action, dec_off.layer),
            })
            print(f"  [FAIL] {domain}: on={dec_on.action}/{dec_on.rewrite}, off={dec_off.action}", flush=True)

    ss_rate = round((ss_passed / ss_tested) * 100, 2)
    print(f"SafeSearch Entries Tested: {ss_tested} | Passed (Rewrite ON & Allow OFF): {ss_passed} ({ss_rate:.2f}%)", flush=True)
    report["safesearch_matrix"] = {"tested": ss_tested, "passed": ss_passed, "pass_rate_percent": ss_rate, "failures": ss_failures}

    # -------------------------------------------------------------------------
    # TEST 2: L2 Router-Level App Blocker Matrix (All 16 Apps & Subdomains)
    # -------------------------------------------------------------------------
    print("\n" + "-" * 85, flush=True)
    print(f"TEST 2: L2 Router-Level App Blocker Matrix ({len(APP_REGISTRY)} Apps Complete Domain Suite)", flush=True)
    print("-" * 85, flush=True)

    app_domains_tested = 0
    app_domains_blocked = 0
    app_isolation_passed = 0
    app_isolation_tested = 0
    app_failures = []

    for app_id, meta in APP_REGISTRY.items():
        snap_app = Snapshot(
            network_id="net_app", key="key_app", version="v13",
            categories={"malware": True, "social": False, "streaming": False, "gaming": False},
            blocked_apps=frozenset([app_id]),
            safesearch=False,
        )
        # Every domain + sub.domain of targeted app MUST block via L2_APP_BLOCK
        for dom in meta["domains"]:
            for variant in (dom, f"api.{dom}"):
                app_domains_tested += 1
                dec = pipeline.evaluate(variant, snap_app)
                if dec.action == BLOCKED and dec.layer == "L2_APP_BLOCK" and dec.category == f"app_{app_id}":
                    app_domains_blocked += 1
                else:
                    app_failures.append({"app": app_id, "domain": variant, "got": (dec.action, dec.layer, dec.category)})
                    print(f"  [APP FAIL] {app_id} -> {variant}: {dec.action} ({dec.layer}/{dec.category})", flush=True)

        # Pick an unrelated app domain to confirm strict isolation
        other_app = next(k for k in APP_REGISTRY if k != app_id)
        other_dom = next(iter(APP_REGISTRY[other_app]["domains"]))
        app_isolation_tested += 1
        dec_other = pipeline.evaluate(other_dom, snap_app)
        if dec_other.action == ALLOWED:
            app_isolation_passed += 1
        else:
            app_failures.append({"app_isolation_leak": app_id, "other": other_dom, "got": (dec_other.action, dec_other.layer)})
            print(f"  [ISOLATION LEAK] blocking {app_id} blocked {other_dom} ({dec_other.layer})", flush=True)

    app_rate = round((app_domains_blocked / app_domains_tested) * 100, 2)
    iso_rate = round((app_isolation_passed / app_isolation_tested) * 100, 2)
    print(f"App Domains & Subdomains Tested: {app_domains_tested} | Blocked by L2_APP_BLOCK: {app_domains_blocked} ({app_rate:.2f}%)", flush=True)
    print(f"Cross-App Isolation Checks: {app_isolation_tested} | Preserved Allowed: {app_isolation_passed} ({iso_rate:.2f}%)", flush=True)
    report["app_blocker_matrix"] = {
        "apps_registered": len(APP_REGISTRY),
        "domains_tested": app_domains_tested,
        "domains_blocked": app_domains_blocked,
        "block_rate_percent": app_rate,
        "isolation_tested": app_isolation_tested,
        "isolation_passed": app_isolation_passed,
        "isolation_rate_percent": iso_rate,
        "failures": app_failures,
    }

    # -------------------------------------------------------------------------
    # TEST 3: L0 Precedence, Device Pause, Schedule & Disabled-Category Opt-Out
    # -------------------------------------------------------------------------
    print("\n" + "-" * 85, flush=True)
    print("TEST 3: L0 Policy Precedence (Allow > Block, Device Pause, Schedule & Opt-Out)", flush=True)
    print("-" * 85, flush=True)

    l0_checks = []

    # 3a. Allow overrides Block and Category block + enforces SafeSearch
    snap_allow = Snapshot(
        network_id="n", key="k", version="v",
        categories={"social": True, "malware": True},
        allow=frozenset(["facebook.com", "google.com"]),
        block=frozenset(["facebook.com"]),
        safesearch=True,
    )
    d1 = pipeline.evaluate("facebook.com", snap_allow)
    l0_checks.append(("allow_overrides_block_and_category", d1.action == ALLOWED and d1.layer == "L0_ALLOW"))
    d2 = pipeline.evaluate("google.com", snap_allow)
    l0_checks.append(("allow_enforces_safesearch", d2.action == REWRITTEN and d2.rewrite == "forcesafesearch.google.com"))

    # 3b. Device Pause blocks general web but exempts TRUSTED banking/gov/OS
    snap_pause = Snapshot(
        network_id="n", key="k", version="v",
        categories={"malware": True},
        paused_devices=frozenset(["192.168.1.55"]),
    )
    d3 = pipeline.evaluate("reddit.com", snap_pause, client_ip="192.168.1.55")
    l0_checks.append(("device_pause_blocks_general", d3.action == BLOCKED and d3.layer == "L0_DEVICE_PAUSE"))
    d4 = pipeline.evaluate("bkash.com", snap_pause, client_ip="192.168.1.55")
    l0_checks.append(("device_pause_exempts_trusted_banking", d4.action == ALLOWED))
    d5 = pipeline.evaluate("reddit.com", snap_pause, client_ip="192.168.1.88")
    l0_checks.append(("unpaused_device_unaffected", d5.action == ALLOWED))

    # 3c. Active Schedule ("Study Hours") blocks gaming/social categories & apps
    now_dhaka = datetime(2026, 12, 3, 20, 0, tzinfo=timezone.utc)
    # 20:00 UTC is 02:00 Asia/Dhaka next day; build explicit schedule covering current Asia/Dhaka weekday+hour
    from zoneinfo import ZoneInfo
    local_now = now_dhaka.astimezone(ZoneInfo("Asia/Dhaka"))
    hhmm = local_now.strftime("%H:%M")
    snap_sched = Snapshot(
        network_id="n", key="k", version="v",
        categories={"social": False, "gaming": False},
        schedules=({
            "name": "Study Time",
            "days": [local_now.weekday()],
            "start": "00:00",
            "end": "23:59",
            "action": "block",
            "categories": ["gaming"],
            "apps": ["tiktok"],
        },),
    )
    d6 = pipeline.evaluate("roblox.com", snap_sched, now=now_dhaka)
    l0_checks.append(("schedule_blocks_gaming_category", d6.action == BLOCKED and d6.layer == "L0_SCHEDULE"))
    d7 = pipeline.evaluate("tiktok.com", snap_sched, now=now_dhaka)
    l0_checks.append(("schedule_blocks_tiktok_app", d7.action == BLOCKED and d7.layer == "L0_SCHEDULE"))

    # 3d. Disabled optional categories do NOT leak into L3_THREAT_FEED malware
    snap_opt_out = Snapshot(
        network_id="n", key="k", version="v",
        categories={"malware": True, "adult": True, "social": False, "streaming": False, "gaming": False, "vpn": False},
        block_doh=False, safesearch=False,
    )
    opt_hosts = ["facebook.com", "youtube.com", "netflix.com", "spotify.com", "roblox.com", "turbovpn.com", "dns.google"]
    opt_ok = all(pipeline.evaluate(h, snap_opt_out).action == ALLOWED for h in opt_hosts)
    l0_checks.append(("disabled_categories_not_blocked_as_malware", opt_ok))

    l0_passed = sum(1 for _, ok in l0_checks if ok)
    for name, ok in l0_checks:
        status_str = "PASS" if ok else "FAIL"
        print(f"  [{status_str}] {name}", flush=True)
    report["l0_precedence_and_isolation"] = {
        "tested": len(l0_checks),
        "passed": l0_passed,
        "pass_rate_percent": round((l0_passed / len(l0_checks)) * 100, 2),
    }

    # -------------------------------------------------------------------------
    # TEST 4: Unified All-13 Categories Active Simultaneous Regression Stress Benchmark
    # -------------------------------------------------------------------------
    print("\n" + "-" * 85, flush=True)
    print("TEST 4: Unified All-13 Categories Active Simultaneous Threat vs Whitelist Benchmark", flush=True)
    print("-" * 85, flush=True)

    all_active = Snapshot(
        network_id="net_enterprise_max",
        key="key_all13",
        version="v13.0.0",
        categories={
            "adult": True, "gambling": True, "betting": True, "phishing": True,
            "malware": True, "downloads": True, "suspicious": True, "ads": True,
            "crypto": True, "social": True, "streaming": True, "gaming": True,
            "vpn": True, "anti_vpn": True,
        },
        block_doh=True,
        safesearch=True,
    )

    # Sample 5,000 real domains across all category threat feeds
    feed_files = [
        ("adult", "adult_fresh_feeds.txt", 500),
        ("gambling", "gambling_fresh_feeds.txt", 500),
        ("phishing", "phishing_fresh_feeds.txt", 500),
        ("malware", "malware_fresh_feeds.txt", 500),
        ("downloads", "downloads_fresh_feeds.txt", 400),
        ("suspicious", "suspicious_fresh_feeds.txt", 500),
        ("ads", "ads_fresh_feeds.txt", 500),
        ("crypto", "crypto_fresh_feeds.txt", 400),
        ("social", "social_fresh_feeds.txt", 400),
        ("streaming", "streaming_fresh_feeds.txt", 400),
        ("gaming", "gaming_fresh_feeds.txt", 400),
        ("antibypass", "antibypass_fresh_feeds.txt", 500),
    ]

    unified_threats = []
    for cat_name, fname, cnt in feed_files:
        fpath = os.path.join(BASE_DIR, "Datasets", fname)
        if os.path.exists(fpath):
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                lines = [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
            unified_threats.extend(random.sample(lines, min(cnt, len(lines))))

    # Also include localized BD critical lures
    unified_threats.extend([
        "banglachoti-story.xyz", "babu88-bd-login.top", "bkash-eid-bonus-claim.xyz",
        "bracbank-ebank-verify.online", "lockbit3-leak-gate.top", "fitgirl-repacks-free.xyz",
        "free-fire-diamond-hack.online", "turbovpn.com", "dns.google", "mask.icloud.com",
    ])

    t0 = time.perf_counter()
    u_blocked = 0
    u_lat = []
    for d in unified_threats:
        dec = pipeline.evaluate(d, all_active)
        u_lat.append(dec.latency_ms)
        if dec.action == BLOCKED:
            u_blocked += 1
    u_elapsed = time.perf_counter() - t0
    u_qps = round(len(unified_threats) / u_elapsed, 1)
    u_lat.sort()
    u_p50 = u_lat[int(len(u_lat) * 0.50)]
    u_p95 = u_lat[int(len(u_lat) * 0.95)]
    u_rate = round((u_blocked / len(unified_threats)) * 100, 2)

    print(f"Unified 13-Category Threat Sample: {u_blocked:,} / {len(unified_threats):,} Blocked ({u_rate:.2f}%) | QPS: {u_qps:,} | p50: {u_p50:.3f} ms", flush=True)

    # Golden Essential Infrastructure Whitelist across ALL categories
    golden_whitelist = [
        # BD Gov, Financial & Telecom
        "bangladesh.gov.bd", "nidw.gov.bd", "bb.org.bd", "bkash.com", "nagad.com.bd",
        "rocket.com.bd", "upaybd.com", "sslcommerz.com", "shurjopay.com.bd",
        "bracbank.com", "dutchbanglabank.com", "citybankonline.com", "islamibankbd.com",
        "prothomalo.com", "thedailystar.net", "bdnews24.com", "btv.gov.bd",
        # Cloud, Certs & Dev Infrastructure
        "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
        "pypi.org", "npmjs.com", "docker.com", "stackoverflow.com",
        "cloudflare.com", "amazonaws.com", "s3.amazonaws.com", "microsoft.com",
        "office.com", "windowsupdate.com", "apple.com", "letsencrypt.org", "digicert.com",
        # Workplace, Medical, Game Engines & Education
        "zoom.us", "slack.com", "teams.microsoft.com", "meet.google.com", "notion.so", "figma.com",
        "web.whatsapp.com", "zendesk.com", "intercom.io", "freshchat.com",
        "who.int", "cdc.gov", "nih.gov", "mayoclinic.org", "khanacademy.org",
        "coursera.org", "edx.org", "ted.com", "10minuteschool.com", "wikipedia.org",
        "unity.com", "godotengine.org", "dev.epicgames.com", "blender.org",
        "play.google.com", "apps.apple.com", "openai.com", "claude.ai",
    ]
    w_allowed = 0
    w_collisions = []
    for d in golden_whitelist:
        dec = pipeline.evaluate(d, all_active)
        if dec.action == ALLOWED:
            w_allowed += 1
        else:
            w_collisions.append((d, dec.action, dec.layer, dec.reason))
            print(f"  [COLLISION] {d} -> {dec.action} ({dec.layer}: {dec.reason})", flush=True)

    w_rate = round((w_allowed / len(golden_whitelist)) * 100, 2)
    print(f"Golden All-Category Essential Whitelist: {w_allowed} / {len(golden_whitelist)} Allowed ({w_rate:.2f}%) | Collisions: {len(w_collisions)}", flush=True)

    report["unified_all13_benchmark"] = {
        "threats_tested": len(unified_threats),
        "threats_blocked": u_blocked,
        "block_rate_percent": u_rate,
        "qps": u_qps,
        "latency_p50_ms": u_p50,
        "latency_p95_ms": u_p95,
        "whitelist_tested": len(golden_whitelist),
        "whitelist_allowed": w_allowed,
        "whitelist_pass_rate_percent": w_rate,
        "collisions": w_collisions,
    }

    # -------------------------------------------------------------------------
    # TEST 5: Live Dual-Protocol Wire Audit (TCP DNS Port 53 + DoH Port 8053)
    # -------------------------------------------------------------------------
    print("\n" + "-" * 85, flush=True)
    print("TEST 5: Live Wire Dual-Protocol Audit (TCP Port 53 + DoH Port 8053)", flush=True)
    print("-" * 85, flush=True)

    dns_host = "192.168.1.105"
    try:
        with socket.create_connection((dns_host, 53), timeout=1.0):
            pass
    except Exception:
        dns_host = "127.0.0.1"

    wire_threats = ["dns.google", "cloudflare-dns.com", "turbovpn.com", "mask.icloud.com", "doubleclick.net", "coinhive.com", "babu88.live", "malware.wicar.org"]
    wire_safesearch = ["www.google.com", "www.youtube.com", "www.bing.com"]
    wire_genuine = ["github.com", "bkash.com", "khanacademy.org", "who.int", "letsencrypt.org"]

    tcp_threat_sink = 0
    doh_threat_sink = 0
    tcp_ss_ok = 0
    doh_ss_ok = 0
    tcp_gen_ok = 0
    doh_gen_ok = 0
    wire_latencies = []

    for d in wire_threats:
        _, ips_tcp, lat_tcp = query_tcp_dns(dns_host, d)
        wire_latencies.append(lat_tcp)
        if "0.0.0.0" in ips_tcp:
            tcp_threat_sink += 1
        _, ips_doh, _ = query_doh_wire(d)
        if "0.0.0.0" in ips_doh:
            doh_threat_sink += 1

    for d in wire_safesearch:
        _, ips_tcp, _ = query_tcp_dns(dns_host, d)
        if ips_tcp and "0.0.0.0" not in ips_tcp:
            tcp_ss_ok += 1
        _, ips_doh, _ = query_doh_wire(d)
        if ips_doh and "0.0.0.0" not in ips_doh:
            doh_ss_ok += 1

    for d in wire_genuine:
        _, ips_tcp, _ = query_tcp_dns(dns_host, d)
        if ips_tcp and "0.0.0.0" not in ips_tcp:
            tcp_gen_ok += 1
        _, ips_doh, _ = query_doh_wire(d)
        if ips_doh and "0.0.0.0" not in ips_doh:
            doh_gen_ok += 1

    # Browser DoH Canary check (NXDOMAIN expected!)
    canary_tcp_rcode, _, _ = query_tcp_dns(dns_host, "use-application-dns.net")
    canary_doh_rcode, _, _ = query_doh_wire("use-application-dns.net")
    canary_ok = (canary_tcp_rcode == 3 and canary_doh_rcode == 3)

    avg_wire = round(sum(wire_latencies) / max(len(wire_latencies), 1), 2)
    print(f"TCP Port 53 ({dns_host}:53) -> Threats Sinkholed: {tcp_threat_sink}/{len(wire_threats)} | SafeSearch Live: {tcp_ss_ok}/{len(wire_safesearch)} | Genuine: {tcp_gen_ok}/{len(wire_genuine)} | Avg Sinkhole Lat: {avg_wire} ms", flush=True)
    print(f"DoH Port 8053 (127.0.0.1:8053) -> Threats Sinkholed: {doh_threat_sink}/{len(wire_threats)} | SafeSearch Live: {doh_ss_ok}/{len(wire_safesearch)} | Genuine: {doh_gen_ok}/{len(wire_genuine)} | Canary NXDOMAIN: {'PASS' if canary_ok else 'FAIL'}", flush=True)

    report["live_dual_protocol_audit"] = {
        "tcp_host": dns_host,
        "wire_threats_tested": len(wire_threats),
        "tcp_sinkholed": tcp_threat_sink,
        "doh_sinkholed": doh_threat_sink,
        "avg_tcp_sinkhole_ms": avg_wire,
        "safesearch_wire_tested": len(wire_safesearch),
        "tcp_safesearch_resolved": tcp_ss_ok,
        "doh_safesearch_resolved": doh_ss_ok,
        "genuine_wire_tested": len(wire_genuine),
        "tcp_genuine_allowed": tcp_gen_ok,
        "doh_genuine_allowed": doh_gen_ok,
        "doh_canary_nxdomain": canary_ok,
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 85, flush=True)
    print(f"🏆 CATEGORY 13 & UNIFIED ENTERPRISE AUDIT SAVED TO: {OUTPUT_REPORT}", flush=True)
    print("=" * 85, flush=True)


if __name__ == "__main__":
    main()
