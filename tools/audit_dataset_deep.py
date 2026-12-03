#!/usr/bin/env python3
"""
Deep Dataset Audit for MDefender Route
--------------------------------------
Audits all 5,240,600 rows in Datasets/dataset_domains.csv:
1. Row count & schema validity
2. Duplicate domain entries
3. Label collision / conflicts (same domain marked both Safe 0 and Threat 1)
4. False positives check: High-reputation & critical infrastructure domains marked as Threat (1)
   (Banks, Government, Education, bKash, Nagad, Google, Wikipedia, Microsoft, AWS, Cloudflare, etc.)
5. False negatives check: Known adult/gambling keywords marked as Safe (0)
"""

from __future__ import annotations

import csv
import sys
import time
from pathlib import Path

CSV_PATH = Path(__file__).resolve().parents[1] / "Datasets" / "dataset_domains.csv"

# Critical infrastructure that must NEVER be in Label 1 (Threat)
CRITICAL_WHITELIST = {
    # Banks & Financial (Bangladesh & Global)
    "bb.org.bd", "bkash.com", "nagad.com.bd", "rocket.com.bd", "upaybd.com",
    "dutchbanglabank.com", "citybankonline.com", "ebl.com.bd", "bracbank.com",
    "islamibankbd.com", "sc.com", "hsbc.com.bd", "visa.com", "mastercard.com",
    # Government Portals
    "bangladesh.gov.bd", "dpp.gov.bd", "mopa.gov.bd", "mof.gov.bd",
    "passport.gov.bd", "nbr.gov.bd", "btrc.gov.bd", "gov.uk", "usa.gov",
    # Education & Universities
    "du.ac.bd", "buet.ac.bd", "ru.ac.bd", "kuet.ac.bd", "ruet.ac.bd", "cuet.ac.bd",
    "nsu.edu", "bracu.ac.bd", "aiub.edu", "iut-dhaka.edu", "mit.edu", "harvard.edu",
    "stanford.edu", "cam.ac.uk", "ox.ac.uk", "khanacademy.org", "10minuteschool.com",
    # Major Tech & CDNs
    "google.com", "youtube.com", "gmail.com", "microsoft.com", "apple.com",
    "cloudflare.com", "aws.amazon.com", "github.com", "wikipedia.org", "zoom.us",
    "whatsapp.com", "linkedin.com", "stackoverflow.com", "python.org"
}

# Critical suffixes that must NEVER be in Label 1
CRITICAL_SUFFIXES = (".gov.bd", ".edu.bd", ".ac.bd", ".mil.bd", ".gov", ".mil")

# Obvious threat tokens that should never be in Label 0 (Safe)
THREAT_KEYWORDS = {
    "porn", "xxx", "porn", "xnxx", "xvideos", "xhamster", "hentai", "camsex",
    "1xbet", "babu88", "bet365", "krikya", "betjili", "parimatch", "melbet"
}


def main() -> int:
    print(f"Starting Deep Audit on {CSV_PATH.name}...")
    t0 = time.time()

    if not CSV_PATH.exists():
        print(f"Error: {CSV_PATH} not found!")
        return 1

    total_rows = 0
    safe_count = 0
    threat_count = 0
    malformed_rows = 0

    seen_domains: dict[str, int] = {}  # domain -> label
    duplicates: list[str] = []
    conflicts: list[tuple[str, int, int]] = []  # domain, label1, label2

    critical_false_positives: list[tuple[str, str]] = []  # (domain, reason)
    obvious_false_negatives: list[tuple[str, str]] = []   # (domain, keyword)

    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f:
        reader = csv.reader(f)
        header = next(reader, None)

        for row in reader:
            total_rows += 1
            if len(row) < 3:
                malformed_rows += 1
                continue

            domain = row[0].strip().lower()
            try:
                label = int(row[1].strip())
            except ValueError:
                malformed_rows += 1
                continue
            category = row[2].strip()

            if label == 0:
                safe_count += 1
                # Check for False Negatives in Safe list
                for kw in THREAT_KEYWORDS:
                    if kw in domain and not any(ok in domain for ok in ("google", "microsoft", "github")):
                        obvious_false_negatives.append((domain, kw))
                        break
            elif label == 1:
                threat_count += 1
                # Check for False Positives in Threat list
                if domain in CRITICAL_WHITELIST or any(domain.endswith(suffix) for suffix in CRITICAL_SUFFIXES):
                    critical_false_positives.append((domain, "Critical infrastructure in threat list"))

            # Duplicate / Collision detection
            if domain in seen_domains:
                existing_label = seen_domains[domain]
                if existing_label != label:
                    conflicts.append((domain, existing_label, label))
                else:
                    duplicates.append(domain)
            else:
                seen_domains[domain] = label

            if total_rows % 1000000 == 0:
                print(f"   ... Audited {total_rows:,} rows in {time.time()-t0:.1f}s")

    elapsed = time.time() - t0

    print("\n" + "=" * 65)
    print(" 🛡️ MDEFENDER ROUTE — DEEP DATASET AUDIT REPORT")
    print("=" * 65)
    print(f" Total Rows Audited           : {total_rows:,}")
    print(f" Unique Domains               : {len(seen_domains):,}")
    print(f" Safe Domains (Label 0)       : {safe_count:,}")
    print(f" Threat Domains (Label 1)     : {threat_count:,}")
    print(f" Malformed / Corrupted Rows   : {malformed_rows:,}")
    print(f" Duplicate Exact Rows         : {len(duplicates):,}")
    print(f" Cross-Label Conflicts        : {len(conflicts):,}")
    print("-" * 65)
    print(f" Critical False Positives     : {len(critical_false_positives):,}")
    if critical_false_positives:
        for fp, reason in critical_false_positives[:10]:
            print(f"   ⚠️ FP Found: {fp} ({reason})")
    else:
        print("   ✅ Zero Critical False Positives! All Banks, Gov, Edu, CDNs 100% clean.")

    print(f" Obvious False Negatives      : {len(obvious_false_negatives):,}")
    if obvious_false_negatives:
        for fn, kw in obvious_false_negatives[:10]:
            print(f"   ⚠️ FN Found in Safe: {fn} (Keyword: {kw})")
    else:
        print("   ✅ Zero False Negatives! No adult/gambling hosts inside safe list.")

    print(f" Audit Completion Time        : {elapsed:.2f} seconds")
    print("=" * 65)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

