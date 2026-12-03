"""
Automated Threat Intelligence Sync Service (Phase 4)
---------------------------------------------------
Periodically synchronizes zero-day malware, phishing, and scam domains from
curated threat intelligence feeds and updates the MDefender decision engine.
"""

from __future__ import annotations

import csv
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from ..core.config import settings

logger = logging.getLogger("mdefender.threat_sync")

DATASET_CSV = Path(__file__).resolve().parents[3] / "Datasets" / "dataset_domains.csv"

# Critical roots that must NEVER be added as threats
IMMUNITY_LIST = {
    "google.com", "youtube.com", "microsoft.com", "apple.com", "cloudflare.com",
    "github.com", "wikipedia.org", "bkash.com", "nagad.com.bd", "bangladesh.gov.bd",
    "gov.bd", "edu.bd", "ac.bd", "gov", "edu", "mil"
}

# Public feeds with high-confidence malware & phishing domains
FEEDS = [
    {
        "name": "URLhaus (abuse.ch)",
        "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "category": "MALWARE_PHISHING",
        "format": "urlhaus_csv"
    }
]


def normalise_host(url_or_host: str) -> str:
    cleaned = url_or_host.strip().lower()
    for prefix in ("https://", "http://"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):]
    cleaned = cleaned.split("/")[0].split(":")[0].rstrip(".")
    if cleaned.startswith("www."):
        cleaned = cleaned[4:]
    return cleaned


def is_immune(domain: str) -> bool:
    if domain in IMMUNITY_LIST:
        return True
    return any(domain.endswith("." + suffix) or domain == suffix for suffix in IMMUNITY_LIST)


async def sync_latest_threats() -> dict[str, Any]:
    """Fetch recent zero-day threats from upstream feeds and update database."""
    started_at = datetime.now(UTC)
    new_threats: set[str] = set()
    feed_stats: dict[str, int] = {}

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        for feed in FEEDS:
            try:
                response = await client.get(feed["url"])
                if response.status_code == 200:
                    count = 0
                    lines = response.text.splitlines()
                    for line in lines:
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split('","') if '","' in line else line.split(",")
                        if len(parts) >= 3:
                            raw_url = parts[2].replace('"', '').strip()
                            host = normalise_host(raw_url)
                            if host and "." in host and not is_immune(host):
                                new_threats.add(host)
                                count += 1
                    feed_stats[feed["name"]] = count
                else:
                    feed_stats[feed["name"]] = 0
            except Exception as e:
                logger.warning("Threat feed '%s' sync failed: %s", feed["name"], e)
                feed_stats[feed["name"]] = 0

    # Read existing domains to prevent duplicates
    existing_domains: set[str] = set()
    if DATASET_CSV.exists():
        with open(DATASET_CSV, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.reader(f)
            next(reader, None)
            for row in reader:
                if row:
                    existing_domains.add(row[0].strip().lower())

    # Filter strictly new zero-day domains
    unique_new = [domain for domain in new_threats if domain not in existing_domains]

    # Append to master CSV
    if unique_new and DATASET_CSV.exists():
        with open(DATASET_CSV, "a", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            for domain in unique_new:
                writer.writerow([domain, "1", "MALWARE_PHISHING", str(len(domain)), domain.split(".")[-1]])

    duration = (datetime.now(UTC) - started_at).total_seconds()
    logger.info("Threat sync complete: %d new threats added in %.2fs", len(unique_new), duration)

    return {
        "status": "success",
        "timestamp": started_at.isoformat(),
        "duration_seconds": round(duration, 3),
        "total_fetched": len(new_threats),
        "new_threats_added": len(unique_new),
        "feed_breakdown": feed_stats
    }

