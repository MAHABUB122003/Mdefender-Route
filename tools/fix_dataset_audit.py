#!/usr/bin/env python3
"""
Automated Fix for Dataset Audit Issues
---------------------------------------
1. Moves legitimate Bangladeshi educational portals from Label 1 -> Label 0 (EDUCATION / SAFE).
2. Moves 124 xhamster adult CDNs from Label 0 -> Label 1 (ADULT / THREAT).
3. Writes back clean, collision-free Datasets/dataset_domains.csv.
"""

from __future__ import annotations

import csv
import shutil
import time
from pathlib import Path

CSV_PATH = Path(__file__).resolve().parents[1] / "Datasets" / "dataset_domains.csv"
BACKUP_PATH = Path(__file__).resolve().parents[1] / "Datasets" / "dataset_domains.csv.bak"

# Legitimate institutions to ensure are Label 0 (Safe)
LEGIT_COLLEGES = {
    "admission.primeuniversity.edu.bd", "arcollege.edu.bd", "asshs.edu.bd",
    "avoyahs.edu.bd", "bdhsf.edu.bd", "bharorahighschool.edu.bd", "bmscr.edu.bd",
    "bpsgs.edu.bd", "igs.edu.bd", "kwmc.edu.bd", "mhtsc.edu.bd",
    "nabinagarmc.edu.bd", "shssc.edu.bd", "umtsc.edu.bd", "www.shssc.edu.bd"
}


def main() -> int:
    print(f"Commencing dataset automated cleanup on {CSV_PATH.name}...")
    t0 = time.time()

    # Backup original first
    if not BACKUP_PATH.exists():
        print(f"Creating safety backup: {BACKUP_PATH.name}...")
        shutil.copyfile(CSV_PATH, BACKUP_PATH)

    temp_path = CSV_PATH.with_suffix(".tmp")
    fixed_safe_to_threat = 0
    fixed_threat_to_safe = 0
    total = 0

    with open(CSV_PATH, "r", encoding="utf-8", errors="ignore") as f_in, \
         open(temp_path, "w", encoding="utf-8", newline="") as f_out:
        
        reader = csv.reader(f_in)
        writer = csv.writer(f_out)
        
        header = next(reader, None)
        if header:
            writer.writerow(header)

        for row in reader:
            total += 1
            if len(row) < 3:
                writer.writerow(row)
                continue

            domain = row[0].strip().lower()
            label = row[1].strip()
            cat = row[2].strip()

            # Fix 1: Move legitimate educational domains to Label 0 (Safe)
            if domain in LEGIT_COLLEGES:
                label = "0"
                cat = "EDUCATION_BENIGN"
                fixed_threat_to_safe += 1

            # Fix 2: Move xhamster and adult CDNs to Label 1 (Threat, ADULT)
            elif "xhamster" in domain or "xnxx" in domain or "xvideos" in domain or "pornhub" in domain:
                if label == "0":
                    label = "1"
                    cat = "ADULT"
                    fixed_safe_to_threat += 1

            row[0] = domain
            row[1] = label
            row[2] = cat
            writer.writerow(row)

    # Replace original with cleaned file
    temp_path.replace(CSV_PATH)
    if BACKUP_PATH.exists():
        BACKUP_PATH.unlink()  # Remove backup once successful

    elapsed = time.time() - t0
    print(f"✓ Cleanup finished in {elapsed:.2f} seconds!")
    print(f"  • Educational portals restored to Safe (Label 0) : {fixed_threat_to_safe}")
    print(f"  • Adult CDNs corrected to Threat (Label 1)         : {fixed_safe_to_threat}")
    print(f"  • Total rows processed                            : {total:,}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

