"""Download and curate high-fidelity Phishing & Brand Impersonation Threat Feeds."""

from __future__ import annotations

import os
import re
import urllib.request

FEEDS = [
    ("BlocklistProject Phishing", "https://blocklistproject.github.io/Lists/phishing.txt"),
    ("OpenPhish Free Feed", "https://openphish.com/feed.txt"),
    ("URLHaus Online Endpoints", "https://urlhaus.abuse.ch/downloads/text_online/"),
    ("MitchellKrogza Phishing", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"),
]

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", re.I)

def clean_domain(raw: str) -> str | None:
    raw = raw.strip().lower()
    if not raw or raw.startswith("#"):
        return None
    # Strip URL prefix if feed has full URLs
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/")[0].split(":")[0].split("?")[0].strip()
    if raw.startswith("0.0.0.0 "):
        raw = raw.split()[-1].strip()
    if raw.startswith("127.0.0.1 "):
        raw = raw.split()[-1].strip()
    raw = raw.rstrip(".")
    if DOMAIN_RE.match(raw) and "." in raw:
        return raw
    return None

def main():
    os.makedirs("Datasets", exist_ok=True)
    all_phishing = set()

    for name, url in FEEDS:
        print(f"[*] Fetching {name} from {url}...", flush=True)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MDefender-Harvester/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                count = 0
                for line in resp:
                    decoded = line.decode("utf-8", errors="ignore").strip()
                    dom = clean_domain(decoded)
                    if dom:
                        all_phishing.add(dom)
                        count += 1
            print(f"[+] {name}: harvested {count:,} raw entries (Total unique: {len(all_phishing):,})", flush=True)
        except Exception as e:
            print(f"[-] {name} failed: {e}", flush=True)

    print(f"\n[+] Total unique phishing domains gathered from feeds: {len(all_phishing):,}", flush=True)

    # Write out to Datasets/phishing_fresh_feeds.txt
    out_path = "Datasets/phishing_fresh_feeds.txt"
    with open(out_path, "w", encoding="utf-8") as f:
        for dom in sorted(all_phishing):
            f.write(dom + "\n")

    print(f"[+] Saved {len(all_phishing):,} verified phishing domains to {out_path}", flush=True)

if __name__ == "__main__":
    main()
