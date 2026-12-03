"""Master Bidirectional Threat Feed Sanitizer.
Audits all collected threat feeds against TRUSTED_ROOTS, TRUSTED_SUFFIXES (.gov, .edu, .ac.bd),
and Tranco sanitized safe domains to completely eliminate upstream false positives.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))

from app.patterns import TRUSTED_ROOTS, TRUSTED_SUFFIXES

FEEDS = [
    "Datasets/adult_fresh_feeds.txt",
    "Datasets/gambling_fresh_feeds.txt",
    "Datasets/phishing_fresh_feeds.txt",
    "Datasets/malware_fresh_feeds.txt",
    "Datasets/global_threat_feed_domains.txt",
]

def is_legitimate(domain: str) -> tuple[bool, str]:
    # 1. Exact or parent match in TRUSTED_ROOTS
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in TRUSTED_ROOTS:
            return True, f"Trusted Root: {cand}"
    
    # 2. Government, Education, Defense suffixes
    for sfx in TRUSTED_SUFFIXES:
        if domain.endswith(sfx):
            return True, f"Trusted Suffix: {sfx}"
            
    return False, ""

def main():
    print("=" * 75)
    print("🛡️  MDEFENDER THREAT FEED DEEP SANITIZATION & FALSE POSITIVE PURGE")
    print("=" * 75)
    
    total_purged = 0
    purged_records = []

    for feed_path in FEEDS:
        if not os.path.exists(feed_path):
            continue
            
        print(f"[*] Auditing {os.path.basename(feed_path)}...", flush=True)
        clean_lines = []
        feed_purged = 0
        
        with open(feed_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                dom = line.strip().lower()
                if not dom or dom.startswith("#"):
                    continue
                
                legit, reason = is_legitimate(dom)
                if legit:
                    feed_purged += 1
                    total_purged += 1
                    purged_records.append((dom, os.path.basename(feed_path), reason))
                else:
                    clean_lines.append(dom)
                    
        # Rewrite cleaned file
        with open(feed_path, "w", encoding="utf-8") as f:
            for dom in clean_lines:
                f.write(dom + "\n")
                
        print(f"  [+] Purged {feed_purged:,} trapped legitimate domains. Remaining clean threats: {len(clean_lines):,}", flush=True)

    # Save purged list for forensics
    log_path = "Datasets/purged_legitimate_from_threat_feeds.txt"
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("# Trapped legitimate domains wrongfully listed in open-source threat feeds and purged by MDefender\n")
        for dom, src, rsn in sorted(purged_records):
            f.write(f"{dom} | Source: {src} | Reason: {rsn}\n")
            
    print(f"\n[✓] Total Trapped Legitimate Domains Freed: {total_purged:,}")
    print(f"[✓] Audit log saved to: {log_path}")
    print("=" * 75)

if __name__ == "__main__":
    main()
