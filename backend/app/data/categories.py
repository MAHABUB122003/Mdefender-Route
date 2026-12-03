"""Filter categories — the product taxonomy, separate from the dataset labels."""

from __future__ import annotations

CATEGORIES = [
    {
        "id": "adult",
        "name": "Adult content",
        "description": "Explicit sites, adult blogs, cam and dating platforms.",
        "group": "content",
        "default": True,
    },
    {
        "id": "gambling",
        "name": "Online gambling",
        "description": "Casinos, lotteries, betting exchanges, in-play sites.",
        "group": "content",
        "default": True,
    },
    {
        "id": "betting",
        "name": "Betting mirrors",
        "description": "Rotating clone domains and regional betting mirrors.",
        "group": "content",
        "default": True,
    },
    {
        "id": "phishing",
        "name": "Phishing",
        "description": "Credential traps, bank clones, fake delivery portals.",
        "group": "threat",
        "default": True,
    },
    {
        "id": "malware",
        "name": "Malware hosts",
        "description": "Payload delivery, exploit kits and dropper domains.",
        "group": "threat",
        "default": True,
    },
    {
        "id": "downloads",
        "name": "Malicious downloads",
        "description": "Cracked software, trojan installers and fake updates.",
        "group": "threat",
        "default": True,
    },
    {
        "id": "suspicious",
        "name": "Suspicious domains",
        "description": "Newly registered, low-reputation and generated hosts.",
        "group": "threat",
        "default": True,
    },
    {
        "id": "ads",
        "name": "Pop-ups & ads",
        "description": "Aggressive ad networks and redirect chains.",
        "group": "content",
        "default": True,
    },
    {
        "id": "social",
        "name": "Social media",
        "description": "Feeds, shorts and infinite-scroll platforms.",
        "group": "distraction",
        "default": False,
    },
    {
        "id": "streaming",
        "name": "Video streaming",
        "description": "Streaming libraries and short-video apps.",
        "group": "distraction",
        "default": False,
    },
    {
        "id": "gaming",
        "name": "Online gaming",
        "description": "Game stores, launchers and matchmaking.",
        "group": "distraction",
        "default": False,
    },
    {
        "id": "crypto",
        "name": "Crypto scams",
        "description": "Fake exchanges, wallet drainers and giveaway traps.",
        "group": "threat",
        "default": True,
    },
    {
        "id": "vpn",
        "name": "VPN & bypass proxies",
        "description": "Consumer VPNs, encrypted DoH tunnels, web proxies and Tor gateways.",
        "group": "threat",
        "default": False,
    },
]

CATEGORY_BY_ID = {category["id"]: category for category in CATEGORIES}
DEFAULT_CATEGORIES = {category["id"]: category["default"] for category in CATEGORIES}
