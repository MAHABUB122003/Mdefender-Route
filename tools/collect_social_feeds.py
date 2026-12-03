"""Category 9: Social Media, Distraction Networks & Messaging Services Harvester & Mandatory Audit.
Downloads verified threat feeds:
- BlocklistProject Social Blocklist
- StevenBlack Social Hosts List

Performs Mandatory Deep Audit:
- Verifies every domain against TRUSTED_ROOTS and TRUSTED_SUFFIXES
- Protects Developer Tools (GitHub, GitLab, StackOverflow), Workplace Communication (Slack, Zoom, Teams), News, Banking, .gov, .edu, .ac.bd
- Logs and purges any trapped benign domains to Datasets/purged_social_audit.txt
- Saves pure, verified social media domains to Datasets/social_fresh_feeds.txt
"""

import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))
from app.patterns import TRUSTED_ROOTS, TRUSTED_SUFFIXES

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_FEEDS = os.path.join(BASE_DIR, "Datasets", "social_fresh_feeds.txt")
PURGED_LOG = os.path.join(BASE_DIR, "Datasets", "purged_social_audit.txt")

FEED_URLS = [
    ("BlocklistProject Social", "https://raw.githubusercontent.com/blocklistproject/Lists/master/social.txt"),
    ("StevenBlack Social Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts"),
]

ADDITIONAL_WORKPLACE_AND_DEV_ROOTS = {
    # Developer Platforms & Package Repos
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "gitlab.com",
    "bitbucket.org",
    "stackoverflow.com",
    "stackexchange.com",
    "docker.com",
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "python.org",
    # Workplace Communication & Productivity
    "slack.com",
    "zoom.us",
    "zoom.com",
    "teams.microsoft.com",
    "microsoft.com",
    "office.com",
    "google.com",
    "workspace.google.com",
    # News & Media
    "prothomalo.com",
    "thedailystar.net",
    "bbc.com",
    "cnn.com",
    "reuters.com",
    # Banking & National Infrastructure
    "bkash.com",
    "nagad.com.bd",
    "bangladesh.gov.bd",
}

ALL_TRUSTED_ROOTS = TRUSTED_ROOTS | ADDITIONAL_WORKPLACE_AND_DEV_ROOTS

# Real social media platforms that should remain in social feed (even if in trusted for general)
# We want to be sure genuine non-social tools aren't purged if they are actual social media.
# But ALL_TRUSTED_ROOTS holds genuine developer/banking tools.

def is_domain_trapped(domain: str) -> tuple[bool, str]:
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        # If the candidate is a known social media network, do NOT purge it!
        if candidate in {
            "facebook.com", "fb.com", "fbcdn.net", "instagram.com", "cdninstagram.com",
            "threads.net", "tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com",
            "twitter.com", "x.com", "twimg.com", "t.co", "snapchat.com", "sc-cdn.net",
            "reddit.com", "redd.it", "redditmedia.com", "pinterest.com", "pinimg.com",
            "tumblr.com", "discord.com", "discordapp.com", "telegram.org", "weibo.com",
            "vk.com", "line.me", "kakaocorp.com", "bsky.app", "mastodon.social"
        }:
            return False, ""
            
        if candidate in ALL_TRUSTED_ROOTS:
            return True, f"Matches non-social trusted root {candidate}"

    for suffix in TRUSTED_SUFFIXES:
        if domain.endswith(suffix):
            return True, f"Matches trusted suffix {suffix}"

    return False, ""

def main():
    print("=" * 80)
    print("🚀 CATEGORY 9: SOCIAL MEDIA & DISTRACTION NETWORKS FEED HARVESTER & AUDIT")
    print("=" * 80)

    raw_domains = set()

    for name, url in FEED_URLS:
        print(f"[*] Fetching {name} from {url}...")
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MDefender-WAF-Auditor/9.0 (Enterprise Threat Intel Harvest)"}
            )
            with urllib.request.urlopen(req, timeout=35) as resp:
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

    print(f"[!] Purged Trapped Legitimate Non-Social Domains: {len(purged_domains):,}")
    print(f"[✓] Pure Verified Social Media Threat Domains: {len(clean_threats):,}")

    # Write purged domains to audit log
    with open(PURGED_LOG, "w", encoding="utf-8") as f:
        f.write("# CATEGORY 9 MANDATORY AUDIT: PURGED NON-SOCIAL LEGITIMATE DOMAINS\n")
        for d, reason in purged_domains:
            f.write(f"{d} # {reason}\n")
    print(f"[✓] Purged audit report saved to: {PURGED_LOG}")

    # Write clean feeds
    with open(OUTPUT_FEEDS, "w", encoding="utf-8") as f:
        for d in clean_threats:
            f.write(f"{d}\n")
    print(f"[✓] Clean verified social media feed saved to: {OUTPUT_FEEDS}")
    print("=" * 80)

if __name__ == "__main__":
    main()
