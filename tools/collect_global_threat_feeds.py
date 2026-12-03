"""MDefender Route — Global Threat Intelligence Collector & Compiler.

Fetches authoritative, industry-standard feeds for:
- Web Push Notification Scams & Fake Alerts
- Aggressive Popups, Popunders & Redirect Networks
- Global Adware, Tracking & Telemetry
- Adult, Pornography & Cam Networks
- Online Gambling, Betting & Regional Mirrors
- Active Malware, Ransomware C2 & Phishing

Applies:
- Strict Syntax Validation
- De-duplication
- Zero False-Positive Guard (National Banks, Gov, Edu & Critical Infrastructure Protection)
- Automated Bloom Filter Compilation with < 0.05% FPR
"""

from __future__ import annotations

import math
import os
import re
import socket
import sys
import time
import urllib.request
from typing import Set

socket.setdefaulttimeout(10)

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from engine.app.patterns import TRUSTED_ROOTS, TRUSTED_SUFFIXES

DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

FEED_SOURCES = [
    (
        "HaGeZi Multi PRO Wildcard (227k+ Popups, Scams, Malware, Push Spam)",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt"
    ),
    (
        "StevenBlack Unified (Base + Porn + Gambling + FakeNews)",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn/hosts"
    ),
    (
        "AdGuard Annoyances & Popups (Filter 20: Push Scams & Cookie Consents)",
        "https://adguardteam.github.io/HostlistsRegistry/assets/filter_20.txt"
    ),
    (
        "AdGuard Mobile Tracking & Ads (Filter 2)",
        "https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt"
    ),
    (
        "OISD Anti-Adware & Telemetry (Comprehensive)",
        "https://small.oisd.nl/"
    ),
    (
        "Spam404 Anti-Fraud & Scam List",
        "https://raw.githubusercontent.com/Spam404/lists/master/main-blacklist.txt"
    ),
    (
        "FadeMind Notification & Web Push Spam",
        "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Spam/hosts"
    ),
    (
        "Anudeep Adservers & Aggressive Popups",
        "https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt"
    ),
    (
        "URLhaus Active Malware Hosts",
        "https://malware-filter.gitlab.io/urlhaus-filter/urlhaus-filter-hosts.txt"
    ),
    (
        "OpenPhish Community Zero-Day Phishing Feed",
        "https://openphish.com/feed.txt"
    )
]

def is_trusted_or_critical(domain: str) -> bool:
    """Zero false positive guard against national infrastructure."""
    domain = domain.lower().strip()
    for root in TRUSTED_ROOTS:
        if domain == root or domain.endswith("." + root):
            return True
    for suffix in TRUSTED_SUFFIXES:
        if domain.endswith(suffix):
            return True
    # Explicit banking & telecom protects
    if any(k in domain for k in ("bkash", "nagad", "rocket", "upay", "banglalink", "grameenphone", "robi", "teletalk")):
        return True
    return False

def parse_feed_content(content: str) -> Set[str]:
    """Universal parser for hosts, Adblock Plus (||domain^), Wildcards (*.domain), and raw domains."""
    domains = set()
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!") or line.startswith("["):
            continue

        # Strip inline comments
        line = line.split("#")[0].strip()
        if not line:
            continue

        # Parse Adblock Plus syntax: ||domain.com^ or ||domain.com^$third-party
        if line.startswith("||"):
            line = line[2:]
            line = line.split("^")[0].strip()

        # Parse wildcard syntax: *.domain.com
        if line.startswith("*."):
            line = line[2:].strip()

        # Parse URLs (e.g. http://malicious.com/path)
        if "://" in line:
            line = line.split("://", 1)[1].split("/")[0].split(":")[0].strip()

        # Parse standard hosts: 0.0.0.0 domain.com or 127.0.0.1 domain.com
        parts = line.split()
        if not parts:
            continue
        if parts[0] in ("0.0.0.0", "127.0.0.1") and len(parts) >= 2:
            candidate = parts[1].strip().lower()
        else:
            candidate = parts[0].strip().lower()

        candidate = candidate.rstrip(".")
        if candidate in ("localhost", "local", "broadcasthost", "localdomain"):
            continue

        if DOMAIN_REGEX.match(candidate) and not is_trusted_or_critical(candidate):
            domains.add(candidate)
    return domains

def fetch_feed(name: str, url: str) -> Set[str]:
    print(f"📥 Fetching: {name} ...", end=" ", flush=True)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw_bytes = resp.read()
            text = raw_bytes.decode("utf-8", errors="ignore")
            parsed = parse_feed_content(text)
            print(f"✅ {len(parsed):,} valid threat domains (Payload: {len(raw_bytes)/1024/1024:.2f} MB)")
            return parsed
    except Exception as exc:
        print(f"⚠️ Failed ({exc})")
        return set()

def main():
    print("=" * 80)
    print("🌐 MDEFENDER ROUTE — GLOBAL THREAT FEED INGESTION & PIPELINE COMPILER")
    print("=" * 80)

    start_time = time.time()
    collected_domains: Set[str] = set()
    force_fetch = "--force" in sys.argv or "-f" in sys.argv

    collected_txt = os.path.join(root_dir, "Datasets", "global_threat_feed_domains.txt")
    if os.path.exists(collected_txt) and not force_fetch and os.path.getsize(collected_txt) > 1000:
        print(f"📖 Loading previously collected global feed domains from: {collected_txt}")
        with open(collected_txt, "r", encoding="utf-8") as f:
            for line in f:
                d = line.strip().lower()
                if d and DOMAIN_REGEX.match(d) and not is_trusted_or_critical(d):
                    collected_domains.add(d)
        print(f"✅ Loaded {len(collected_domains):,} global threat domains from disk.")
    else:
        print("🚀 Executing Comprehensive Live Multi-Feed Fetch...")
        feed_breakdown = []
        total_raw_collected = 0

        for name, url in FEED_SOURCES:
            feed_domains = fetch_feed(name, url)
            count_before = len(collected_domains)
            total_raw_collected += len(feed_domains)
            collected_domains.update(feed_domains)
            new_unique = len(collected_domains) - count_before
            overlap = len(feed_domains) - new_unique
            feed_breakdown.append((name, len(feed_domains), new_unique, overlap))

        print("\n" + "=" * 80)
        print("📊 FEED PREPROCESSING & DE-DUPLICATION AUDIT REPORT:")
        print("=" * 80)
        print(f"{'Feed Name':<45} | {'Parsed':<10} | {'New Unique':<10} | {'Overlaps':<10}")
        print("-" * 80)
        for fname, parsed_c, uniq_c, overlap_c in feed_breakdown:
            print(f"{fname[:44]:<45} | {parsed_c:<10,} | {uniq_c:<10,} | {overlap_c:<10,}")
        print("-" * 80)
        print(f"Total Raw Valid Threat Entries : {total_raw_collected:,}")
        print(f"Duplicate Entries Eliminated   : {total_raw_collected - len(collected_domains):,}")
        print(f"Total Unique Global Feed Threats: {len(collected_domains):,}")

        # Save to text file
        with open(collected_txt, "w", encoding="utf-8") as f:
            for d in sorted(collected_domains):
                f.write(d + "\n")
        print(f"💾 Saved clean unique threat list to: {collected_txt}")

    # Now load existing dataset domains and combine
    print("\n📦 Merging with existing 5.24M dataset...")
    existing_csv = os.path.join(root_dir, "Datasets", "dataset_domains.csv")
    master_threats: Set[str] = set(collected_domains)

    if os.path.exists(existing_csv):
        import csv
        with open(existing_csv, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            count = 0
            for row in reader:
                if len(row) >= 2 and row[1] == "1":
                    dom = row[0].strip().lower().rstrip(".")
                    if dom and DOMAIN_REGEX.match(dom) and not is_trusted_or_critical(dom):
                        master_threats.add(dom)
                        count += 1
        print(f"   • Loaded {count:,} existing Label 1 threats from CSV")

    print(f"🏆 COMBINED MASTER THREAT CORPUS: {len(master_threats):,} UNIQUE THREAT DOMAINS")

    # Compile into binary Bloom Filter using engine's BloomFilter class
    from engine.app.bloom import BloomFilter

    # Target FPR = 0.0005 (0.05%)
    n = len(master_threats)
    p = 0.0005
    m = int(- (n * math.log(p)) / (math.log(2) ** 2))
    # Round m to multiple of 64 bits
    m = ((m + 63) // 64) * 64
    k = max(1, int((m / n) * math.log(2)))

    byte_size = m // 8
    print(f"\n⚙️  OPTIMIZING BLOOM FILTER SPECIFICATION:")
    print(f"   • Total Items (n)        : {n:,}")
    print(f"   • Target FPR (p)         : {p * 100:.3f}%")
    print(f"   • Total Bits (m)         : {m:,} bits ({byte_size / 1024 / 1024:.2f} MB in RAM)")
    print(f"   • Hash Functions (k)     : {k}")

    print("\n🔨 Generating Bitarray and Double-Hashing threats via BloomFilter class...")
    bf = BloomFilter(num_bits=m, num_hashes=k)

    t0 = time.time()
    for item in master_threats:
        bf.add(item)

    hashing_time = time.time() - t0
    print(f"   • Hashing Completed in {hashing_time:.1f}s ({n / hashing_time:,.0f} domains/sec)")

    target_bloom = os.path.join(root_dir, "Datasets", "threat_bloom.bin")
    bf.save(target_bloom)

    file_size_mb = os.path.getsize(target_bloom) / (1024 * 1024)
    print(f"💾 Bloom Filter Written: {target_bloom} ({file_size_mb:.2f} MB)")

    # Verification on safe domains to prove zero degradation
    print("\n🧪 EMPIRICAL FALSE POSITIVE VERIFICATION:")
    safe_checked = 0
    fp_hits = 0
    if os.path.exists(existing_csv):
        with open(existing_csv, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if len(row) >= 2 and row[1] == "0":
                    dom = row[0].strip().lower().rstrip(".")
                    safe_checked += 1
                    if dom in bf:
                        fp_hits += 1

    actual_fpr = (fp_hits / safe_checked) * 100 if safe_checked else 0
    print(f"   • Safe Domains Checked : {safe_checked:,}")
    print(f"   • False Positive Hits  : {fp_hits:,}")
    print(f"   • Empirical FPR        : {actual_fpr:.4f}% (Theoretical Target: {p*100:.3f}%)")

    total_time = time.time() - start_time
    print("=" * 80)
    print(f"🎉 GLOBAL THREAT INGESTION & COMPILATION COMPLETE IN {total_time:.1f} SECONDS!")
    print("=" * 80)

if __name__ == "__main__":
    main()
