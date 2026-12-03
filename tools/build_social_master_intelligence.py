"""Category 9: Social Media & Distraction Networks Master Intelligence Suite.
Builds Datasets/social_master_intelligence.json with:
- Targeted Social Media Platforms & Media Delivery CDNs
- Genuine Non-Social Workplace, Dev Tools & Banking Whitelist (Zero Collisions Guarantee)
"""

import json
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_JSON = os.path.join(BASE_DIR, "Datasets", "social_master_intelligence.json")

TARGETED_SOCIAL_LURES = [
    # Meta / Facebook Ecosystem
    "facebook.com",
    "www.facebook.com",
    "m.facebook.com",
    "fb.com",
    "fbcdn.net",
    "static.xx.fbcdn.net",
    "instagram.com",
    "www.instagram.com",
    "cdninstagram.com",
    "threads.net",
    # ByteDance / TikTok Ecosystem
    "tiktok.com",
    "www.tiktok.com",
    "m.tiktok.com",
    "tiktokv.com",
    "tiktokcdn.com",
    "byteoversea.com",
    "musical.ly",
    # X / Twitter Ecosystem
    "twitter.com",
    "x.com",
    "twimg.com",
    "pbs.twimg.com",
    "t.co",
    # Snapchat Ecosystem
    "snapchat.com",
    "app.snapchat.com",
    "sc-cdn.net",
    # Reddit Ecosystem
    "reddit.com",
    "www.reddit.com",
    "redd.it",
    "redditmedia.com",
    "redditstatic.com",
    # Pinterest & Other Social
    "pinterest.com",
    "www.pinterest.com",
    "pinimg.com",
    "tumblr.com",
    "bsky.app",
]

GENUINE_WORKPLACE_AND_DEV_HOSTS = [
    # Developer Platforms
    "github.com",
    "www.github.com",
    "gitlab.com",
    "bitbucket.org",
    "stackoverflow.com",
    "docker.com",
    "pypi.org",
    "npmjs.com",
    # Workplace Communication & Collaboration
    "slack.com",
    "zoom.us",
    "zoom.com",
    "teams.microsoft.com",
    "microsoft.com",
    "office.com",
    "notion.so",
    "figma.com",
    "canva.com",
    "dropbox.com",
    # News & Media
    "prothomalo.com",
    "thedailystar.net",
    "bbc.com",
    "cnn.com",
    # Banking & National Infrastructure
    "bkash.com",
    "nagad.com.bd",
    "bangladesh.gov.bd",
    "bracbank.com",
]

def main():
    payload = {
        "targeted_social_lures": TARGETED_SOCIAL_LURES,
        "genuine_workplace_and_dev_hosts": GENUINE_WORKPLACE_AND_DEV_HOSTS,
    }
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[✓] Saved master intelligence to: {OUTPUT_JSON}")
    print(f"    - Targeted Social Lures: {len(TARGETED_SOCIAL_LURES)}")
    print(f"    - Genuine Workplace & Dev Whitelist: {len(GENUINE_WORKPLACE_AND_DEV_HOSTS)}")

if __name__ == "__main__":
    main()
