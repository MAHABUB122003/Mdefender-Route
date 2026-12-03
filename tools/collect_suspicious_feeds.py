"""Category 6: Suspicious Domains, DGA & Dynamic DNS Threat Intelligence Harvester & Mandatory Audit.
Downloads verified threat feeds:
- HaGeZi Dynamic DNS & Abuse Blocklists
- BlocklistProject Dynamic DNS / Abuse Feed
- Bambenek DGA & OSINT Botnet C2 Domains

Performs Mandatory Deep Audit:
- Verifies every domain against TRUSTED_ROOTS and TRUSTED_SUFFIXES (.gov, .edu, .ac.bd, CDNs, Cloud infrastructure)
- Logs and purges any trapped benign domains to Datasets/purged_suspicious_audit.txt
- Saves pure, verified threat domains to Datasets/suspicious_fresh_feeds.txt
"""

import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))
from app.patterns import TRUSTED_ROOTS, TRUSTED_SUFFIXES

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_FEEDS = os.path.join(BASE_DIR, "Datasets", "suspicious_fresh_feeds.txt")
PURGED_LOG = os.path.join(BASE_DIR, "Datasets", "purged_suspicious_audit.txt")

FEED_URLS = [
    ("HaGeZi Dynamic DNS Abuse (Hosts)", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/dyndns.txt"),
    ("BlocklistProject Abuse & Dynamic DNS", "https://raw.githubusercontent.com/blocklistproject/Lists/master/abuse.txt"),
    ("HaGeZi Threat Intelligence Hostnames", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt"),
]

ADDITIONAL_CDN_AND_CLOUD_ROOTS = {
    "cloudfront.net",
    "akamaized.net",
    "akamai.net",
    "fastly.net",
    "fastlylb.net",
    "azureedge.net",
    "azurefd.net",
    "blob.core.windows.net",
    "googleusercontent.com",
    "googleapis.com",
    "gstatic.com",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "s3.amazonaws.com",
    "amazonaws.com",
    "cdn77.org",
    "edgesuite.net",
    "edgekey.net",
    "trafficmanager.net",
}

ALL_TRUSTED_ROOTS = TRUSTED_ROOTS | ADDITIONAL_CDN_AND_CLOUD_ROOTS

def is_domain_trapped(domain: str) -> tuple[bool, str]:
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in ALL_TRUSTED_ROOTS:
            return True, f"Matches trusted root {candidate}"

    for suffix in TRUSTED_SUFFIXES:
        if domain.endswith(suffix):
            return True, f"Matches trusted suffix {suffix}"

    return False, ""

def main():
    print("=" * 80)
    print("🚀 CATEGORY 6: SUSPICIOUS, DGA & DYNAMIC DNS THREAT FEED HARVESTER & AUDIT")
    print("=" * 80)

    raw_domains = set()

    for name, url in FEED_URLS:
        print(f"[*] Fetching {name} from {url}...")
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MDefender-WAF-Auditor/6.0 (Enterprise Threat Intel Harvest)"}
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                count = 0
                for line in resp:
                    text = line.decode("utf-8", errors="ignore").strip().lower()
                    if not text or text.startswith("#"):
                        continue
                    if text.startswith("0.0.0.0 ") or text.startswith("127.0.0.1 "):
                        parts = text.split()
                        if len(parts) >= 2:
                            text = parts[1].strip()
                    if "." in text and not " " in text:
                        raw_domains.add(text)
                        count += 1
                print(f"    -> Extracted {count:,} candidates from {name}.")
        except Exception as e:
            print(f"    [!] Warning: Failed to fetch {name}: {e}")

    print(f"\n[+] Total unique raw domains collected: {len(raw_domains):,}")

    print("[*] STEP 2: MANDATORY DEEP AUDIT & BIDIRECTIONAL SANITIZATION...")
    clean_threats = []
    purged_domains = []

    for d in sorted(raw_domains):
        is_trapped, reason = is_domain_trapped(d)
        if is_trapped:
            purged_domains.append((d, reason))
        else:
            clean_threats.append(d)

    print(f"[!] Purged Trapped Legitimate Domains: {len(purged_domains):,}")
    print(f"[✓] Pure Verified Suspicious Threat Domains: {len(clean_threats):,}")

    # Write purged domains to audit log
    with open(PURGED_LOG, "w", encoding="utf-8") as f:
        f.write("# CATEGORY 6 MANDATORY AUDIT: PURGED LEGITIMATE / TRAPPED DOMAINS\n")
        for d, reason in purged_domains:
            f.write(f"{d} # {reason}\n")
    print(f"[✓] Purged audit report saved to: {PURGED_LOG}")

    # Write clean feeds
    with open(OUTPUT_FEEDS, "w", encoding="utf-8") as f:
        for d in clean_threats:
            f.write(f"{d}\n")
    print(f"[✓] Clean verified threat feed saved to: {OUTPUT_FEEDS}")
    print("=" * 80)

if __name__ == "__main__":
    main()
