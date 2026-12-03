"""Compile 5.5M+ threat domains into an optimized binary Bloom filter (Datasets/threat_bloom.bin).
Includes:
- 4.99M malware/phishing domains from Datasets/dataset_domains.csv (label == "1")
- 342,614 verified real gambling domains from Datasets/gambling_fresh_feeds.txt
- 153,277 verified real adult domains from Datasets/adult_fresh_feeds.txt
- Global curated threat feed domains from Datasets/global_threat_feed_domains.txt
"""

import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))

from app.bloom import BloomFilter


def build_bloom():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    dataset_path = os.path.join(base_dir, "Datasets", "dataset_domains.csv")
    gambling_feed = os.path.join(base_dir, "Datasets", "gambling_fresh_feeds.txt")
    adult_feed = os.path.join(base_dir, "Datasets", "adult_fresh_feeds.txt")
    phishing_feed = os.path.join(base_dir, "Datasets", "phishing_fresh_feeds.txt")
    malware_feed = os.path.join(base_dir, "Datasets", "malware_fresh_feeds.txt")
    downloads_feed = os.path.join(base_dir, "Datasets", "downloads_fresh_feeds.txt")
    suspicious_feed = os.path.join(base_dir, "Datasets", "suspicious_fresh_feeds.txt")
    ads_feed = os.path.join(base_dir, "Datasets", "ads_fresh_feeds.txt")
    crypto_feed = os.path.join(base_dir, "Datasets", "crypto_fresh_feeds.txt")
    social_feed = os.path.join(base_dir, "Datasets", "social_fresh_feeds.txt")
    streaming_feed = os.path.join(base_dir, "Datasets", "streaming_fresh_feeds.txt")
    gaming_feed = os.path.join(base_dir, "Datasets", "gaming_fresh_feeds.txt")
    antibypass_feed = os.path.join(base_dir, "Datasets", "antibypass_fresh_feeds.txt")
    global_threats = os.path.join(base_dir, "Datasets", "global_threat_feed_domains.txt")
    output_path = os.path.join(base_dir, "Datasets", "threat_bloom.bin")

    print("=" * 75)
    print("🚀 COMPILING MASTER MULTI-CATEGORY BINARY BLOOM FILTER")
    print("=" * 75)

    # 268.4M bits (32.0 MB), 8 hash functions -> <0.005% FPR for 11.6M+ items (23.2 bits/item)
    bf = BloomFilter(num_bits=268_435_456, num_hashes=8)
    t0 = time.time()
    threat_count = 0

    # 1. Index dataset_domains.csv (label == "1" or category in GAMBLING, ADULT)
    if os.path.exists(dataset_path):
        print(f"Indexing threats from {os.path.basename(dataset_path)}...")
        lines_read = 0
        with open(dataset_path, "r", encoding="utf-8", errors="ignore") as f:
            header = f.readline()
            for line in f:
                lines_read += 1
                if lines_read % 1_000_000 == 0:
                    elapsed = time.time() - t0
                    print(f"   Processed {lines_read:,} rows... ({threat_count:,} threats indexed in {elapsed:.1f}s)")
                
                idx = line.find(",")
                if idx == -1:
                    continue
                domain = line[:idx].strip().lower()
                
                idx2 = line.find(",", idx + 1)
                if idx2 == -1:
                    label = line[idx + 1:].strip()
                    cat = ""
                else:
                    label = line[idx + 1:idx2].strip()
                    cat = line[idx2 + 1:].strip()

                if label == "1" or cat in ("GAMBLING", "ADULT", "PHISHING", "MALWARE"):
                    if domain:
                        bf.add(domain)
                        threat_count += 1

        print(f"  Total from dataset_domains.csv: {threat_count:,}")

    # 2. Index pure gambling feeds (342k domains)
    if os.path.exists(gambling_feed):
        print(f"Indexing pure gambling feeds from {os.path.basename(gambling_feed)}...")
        g_count = 0
        with open(gambling_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    g_count += 1
        print(f"  Indexed {g_count:,} gambling domains.")

    # 3. Index fresh adult feeds (153k domains)
    if os.path.exists(adult_feed):
        print(f"Indexing adult feeds from {os.path.basename(adult_feed)}...")
        a_count = 0
        with open(adult_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    a_count += 1
        print(f"  Indexed {a_count:,} adult domains.")

    # 4. Index fresh phishing feeds (577k domains)
    if os.path.exists(phishing_feed):
        print(f"Indexing phishing feeds from {os.path.basename(phishing_feed)}...")
        p_count = 0
        with open(phishing_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    p_count += 1
        print(f"  Indexed {p_count:,} phishing domains.")

    # 5. Index fresh malware & C2 feeds (3.94M domains)
    if os.path.exists(malware_feed):
        print(f"Indexing malware & C2 feeds from {os.path.basename(malware_feed)}...")
        m_count = 0
        with open(malware_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    m_count += 1
        print(f"  Indexed {m_count:,} malware & C2 domains.")

    # 6. Index fresh malicious downloads & piracy feeds (6k+ domains)
    if os.path.exists(downloads_feed):
        print(f"Indexing downloads & piracy feeds from {os.path.basename(downloads_feed)}...")
        dl_count = 0
        with open(downloads_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    dl_count += 1
        print(f"  Indexed {dl_count:,} downloads & piracy domains.")

    # 7. Index fresh suspicious, DGA & Dynamic DNS feeds (600k+ domains)
    if os.path.exists(suspicious_feed):
        print(f"Indexing suspicious & DGA feeds from {os.path.basename(suspicious_feed)}...")
        s_count = 0
        with open(suspicious_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    s_count += 1
        print(f"  Indexed {s_count:,} suspicious & DGA domains.")

    # 8. Index fresh ads, tracking & popunder feeds (400k+ domains)
    if os.path.exists(ads_feed):
        print(f"Indexing ads & tracking feeds from {os.path.basename(ads_feed)}...")
        ads_count = 0
        with open(ads_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    ads_count += 1
        print(f"  Indexed {ads_count:,} ads & tracking domains.")

    # 9. Index fresh cryptocurrency miners & web drainer feeds (7k+ domains)
    if os.path.exists(crypto_feed):
        print(f"Indexing crypto & mining feeds from {os.path.basename(crypto_feed)}...")
        c_count = 0
        with open(crypto_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    c_count += 1
        print(f"  Indexed {c_count:,} crypto & mining domains.")

    # 10. Index fresh social media & distraction feeds (80k+ domains)
    if os.path.exists(social_feed):
        print(f"Indexing social media feeds from {os.path.basename(social_feed)}...")
        soc_count = 0
        with open(social_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    soc_count += 1
        print(f"  Indexed {soc_count:,} social media domains.")

    # 11. Index fresh video, audio & OTT streaming feeds (82k+ domains)
    if os.path.exists(streaming_feed):
        print(f"Indexing streaming & OTT feeds from {os.path.basename(streaming_feed)}...")
        str_count = 0
        with open(streaming_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    str_count += 1
        print(f"  Indexed {str_count:,} streaming & OTT domains.")

    # 12. Index fresh online gaming, launchers & anti-cheat feeds (17k+ domains)
    if os.path.exists(gaming_feed):
        print(f"Indexing gaming & launcher feeds from {os.path.basename(gaming_feed)}...")
        gam_count = 0
        with open(gaming_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    gam_count += 1
        print(f"  Indexed {gam_count:,} gaming & launcher domains.")

    # 13. Index fresh anti-bypass feeds (VPN, DoH & Proxy - 16k+ domains)
    if os.path.exists(antibypass_feed):
        print(f"Indexing anti-bypass feeds from {os.path.basename(antibypass_feed)}...")
        ab_count = 0
        with open(antibypass_feed, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    ab_count += 1
        print(f"  Indexed {ab_count:,} anti-bypass (VPN/DoH/Proxy) domains.")

    # 14. Index global threat feed domains
    if os.path.exists(global_threats):
        print(f"Indexing global threats from {os.path.basename(global_threats)}...")
        gt_count = 0
        with open(global_threats, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    bf.add(d)
                    threat_count += 1
                    gt_count += 1
        print(f"  Indexed {gt_count:,} global threat domains.")

    total_time = time.time() - t0
    print(f"\nTotal Threat Domains Indexed: {threat_count:,} in {total_time:.2f}s!")
    print(f"Saving compiled Bloom Filter to {output_path}...")
    bf.save(output_path)
    file_size_mb = os.path.getsize(output_path) / (1024 * 1024)
    print(f"✓ Master Binary Bloom Filter saved! File size: {file_size_mb:.2f} MB")
    print("=" * 75)


if __name__ == "__main__":
    build_bloom()
