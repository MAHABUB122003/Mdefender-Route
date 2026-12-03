"""Collect, Audit, and Sanitize Category 11 (Gaming & Online Launchers) Threat Feeds.

Extracts gaming domains from curated high-impact suites (Roblox, Steam, Epic Games, Riot,
Free Fire, PUBG Mobile, Supercell, Moonton, etc.), HaGeZi, StevenBlack, and dataset_domains.csv.
Performs mandatory bidirectional audit against TRUSTED_ROOTS and developer whitelists,
purging developer engines, app store update channels, cloud CDNs, and payment infrastructure.
"""

import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))
from app.patterns import TRUSTED_ROOTS

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATASETS_DIR = os.path.join(BASE_DIR, "Datasets")
OUTPUT_FEED = os.path.join(DATASETS_DIR, "gaming_fresh_feeds.txt")
PURGED_AUDIT = os.path.join(DATASETS_DIR, "purged_gaming_audit.txt")
INTEL_OUTPUT = os.path.join(DATASETS_DIR, "gaming_master_intelligence.json")
DATASET_CSV = os.path.join(DATASETS_DIR, "dataset_domains.csv")

DEVELOPER_AND_STORE_ROOTS = {
    # Game Engines, Development & 3D Tools
    "unity.com", "unity3d.com", "godotengine.org", "unrealengine.com",
    "blender.org", "github.com", "githubusercontent.com", "gitlab.com",
    "pypi.org", "npmjs.com", "crates.io", "docker.com", "flutter.dev",
    "android.com", "developer.android.com", "developer.apple.com",
    # Official App Stores & Core OS Distribution
    "google.com", "play.google.com", "apple.com", "microsoft.com",
    "windowsupdate.com", "amazon.com", "cloudflare.com", "fastly.net",
    "akamai.net", "akamaized.net", "cloudfront.net",
    # Payment & Enterprise
    "bkash.com", "nagad.com.bd", "rocket.com.bd", "upaybd.com",
    "sslcommerz.com", "shurjopay.com.bd", "stripe.com", "paypal.com",
    "bangladesh.gov.bd", "bracbank.com", "dutchbanglabank.com",
    "khanacademy.org", "coursera.org", "edx.org",
}

CURATED_GAMING_DOMAINS = [
    # Roblox
    "roblox.com", "www.roblox.com", "rbxcdn.com", "robloxlabs.com", "rbx.com",
    "api.roblox.com", "clientsettings.api.roblox.com", "versioncompatibility.api.roblox.com",
    "assetgame.roblox.com", "setup.rbxcdn.com", "epics.roblox.com", "chat.roblox.com",
    # Mobile Battle Royale & Addictive Games (Priority P0 Bangladesh)
    "freefiremobile.com", "www.freefiremobile.com", "ff.garena.com", "garena.com", "garenanow.com", "freefire.com",
    "dl.freefiremobile.com", "ff.garena.tw", "freefirebattlegrounds.com",
    "pubgmobile.com", "www.pubgmobile.com", "pubg.com", "proximabeta.com", "igamecj.com", "levelinfinite.com", "krafton.com",
    "cloudpubg.com", "file.igamecj.com", "down.anticheatexpert.com",
    "moonton.com", "mobilelegends.com", "api.mobilelegends.com", "sg.mobilelegends.com",
    "supercell.com", "clashofclans.com", "brawlstars.com", "clashroyale.com", "supercellid.com",
    "callofduty.com", "activision.com", "demonware.net", "codm.com",
    "gametion.com", "ludoking.com", "miniclip.com", "8ballpool.com", "king.com", "candycrushsaga.com",
    # PC, Console & Cloud Gaming Giants
    "steampowered.com", "www.steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net", "valvesoftware.com",
    "steam-chat.com", "steamcdn-a.akamaihd.net", "steambroadcast.akamaized.net",
    "epicgames.com", "www.epicgames.com", "fortnite.com", "launcher-service-prod06.ol.epicgames.com",
    "riotgames.com", "pvp.net", "riotcdn.net", "leagueoflegends.com", "playvalorant.com", "val.net", "rso.riotgames.com",
    "battle.net", "www.battle.net", "blizzard.com", "worldofwarcraft.com", "overwatch.com", "diablo.com", "starcraft.com", "bnet.cc",
    "ea.com", "www.ea.com", "origin.com", "eaassets.com", "tiberiumalliances.com", "apexlegends.com",
    "ubisoft.com", "uplay.com", "ubisoftconnect.com", "rainbow6.com",
    "playstation.com", "playstation.net", "sonyentertainmentnetwork.com", "psn.net",
    "xbox.com", "xboxlive.com", "xboxab.com", "gamepass.com",
    "nintendo.com", "nintendo.net", "nintendoswitch.com",
    "geforcenow.com", "boosteroid.com",
    # Anti-Cheat & Matchmaking Engines
    "easyanticheat.net", "easy.ac", "battleye.com", "denuvo.com", "punkbuster.com",
]

def is_developer_or_store(domain: str) -> bool:
    for root in DEVELOPER_AND_STORE_ROOTS:
        if domain == root or domain.endswith("." + root):
            return True
    return False

def is_trusted_root(domain: str) -> bool:
    for root in TRUSTED_ROOTS:
        if domain == root or domain.endswith("." + root):
            return True
    return False

def main():
    os.makedirs(DATASETS_DIR, exist_ok=True)
    print("=" * 80)
    print("🎮 MDEFENDER ROUTER WAF: CATEGORY 11 (GAMING & LAUNCHERS) COLLECTION & DEEP AUDIT")
    print("=" * 80)

    raw_candidates = set(CURATED_GAMING_DOMAINS)
    gaming_keywords = (
        "game", "gaming", "steam", "roblox", "garena", "pubg", "freefire",
        "riotgames", "fortnite", "epicgames", "blizzard", "battlenet",
        "moonton", "supercell", "activision", "ubisoft", "playstation", "xbox",
        "nintendo", "easyanticheat", "battleye"
    )

    # 1. Extract gaming domains from dataset_domains.csv
    if os.path.exists(DATASET_CSV):
        print(f"Extracting gaming domains from {DATASET_CSV}...")
        count_csv = 0
        with open(DATASET_CSV, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                idx = line.find(",")
                if idx != -1:
                    d = line[:idx].strip().lower()
                    if d and any(kw in d for kw in gaming_keywords):
                        raw_candidates.add(d)
                        count_csv += 1
        print(f"  -> Extracted {count_csv:,} candidates from dataset_domains.csv.")

    # 2. Extract gaming domains from HaGeZi Pro
    hagezi_url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
    try:
        print(f"Sampling gaming threats from {hagezi_url}...")
        req = urllib.request.Request(hagezi_url, headers={"User-Agent": "MDefender-Collector/2.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            count_hagezi = 0
            for line in resp:
                d = line.decode("utf-8", errors="ignore").strip().lower()
                if not d or d.startswith("#"):
                    continue
                if any(kw in d for kw in gaming_keywords):
                    raw_candidates.add(d)
                    count_hagezi += 1
            print(f"  -> Extracted {count_hagezi:,} candidates from HaGeZi.")
    except Exception as e:
        print(f"  [WARN] HaGeZi fetch failed: {e}")

    # 3. Extract gaming domains from StevenBlack hosts
    sb_url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    try:
        print(f"Sampling gaming threats from {sb_url}...")
        req = urllib.request.Request(sb_url, headers={"User-Agent": "MDefender-Collector/2.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            count_sb = 0
            for line in resp:
                s = line.decode("utf-8", errors="ignore").strip().lower()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                if len(parts) >= 2:
                    d = parts[1]
                    if any(kw in d for kw in gaming_keywords):
                        raw_candidates.add(d)
                        count_sb += 1
            print(f"  -> Extracted {count_sb:,} candidates from StevenBlack.")
    except Exception as e:
        print(f"  [WARN] StevenBlack fetch failed: {e}")

    print(f"\nTotal raw gaming candidates collected: {len(raw_candidates):,}")

    # MANDATORY DEEP AUDIT
    purged_trapped = []
    clean_gaming = []

    for d in raw_candidates:
        # Check against developer, engine, app store and payment roots
        if is_developer_or_store(d) and d not in (
            "roblox.com", "steampowered.com", "epicgames.com", "riotgames.com", "pubg.com"
        ):
            purged_trapped.append(d)
            continue
        # Check against trusted roots
        if is_trusted_root(d) and d not in (
            "roblox.com", "steampowered.com", "epicgames.com", "riotgames.com",
            "freefiremobile.com", "pubgmobile.com"
        ):
            purged_trapped.append(d)
            continue
        clean_gaming.append(d)

    clean_gaming.sort()
    purged_trapped.sort()

    print(f"Purged Trapped Legitimate Developer/Store/Cloud Domains: {len(purged_trapped):,}")
    print(f"Clean Verified Gaming Threat Domains: {len(clean_gaming):,}")

    with open(PURGED_AUDIT, "w", encoding="utf-8") as f:
        for d in purged_trapped:
            f.write(d + "\n")
    print(f"Saved purged audit log to: {PURGED_AUDIT}")

    with open(OUTPUT_FEED, "w", encoding="utf-8") as f:
        for d in clean_gaming:
            f.write(d + "\n")
    print(f"Saved clean gaming feed to: {OUTPUT_FEED}")

    # Build Master Intelligence Suite for Category 11
    targeted_gaming_lures = [
        # Roblox
        "roblox.com", "www.roblox.com", "rbxcdn.com", "robloxlabs.com", "api.roblox.com",
        "assetgame.roblox.com", "setup.rbxcdn.com",
        # Mobile Battle Royale & Addictive Games
        "freefiremobile.com", "www.freefiremobile.com", "ff.garena.com", "garena.com", "garenanow.com", "dl.freefiremobile.com",
        "pubgmobile.com", "www.pubgmobile.com", "pubg.com", "proximabeta.com", "igamecj.com", "levelinfinite.com",
        "moonton.com", "mobilelegends.com", "api.mobilelegends.com",
        "supercell.com", "clashofclans.com", "brawlstars.com", "clashroyale.com",
        "callofduty.com", "activision.com", "demonware.net",
        "gametion.com", "ludoking.com", "miniclip.com", "8ballpool.com", "king.com",
        # PC, Console & Cloud Gaming Giants
        "steampowered.com", "www.steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com",
        "epicgames.com", "www.epicgames.com", "fortnite.com",
        "riotgames.com", "pvp.net", "riotcdn.net", "leagueoflegends.com", "playvalorant.com",
        "battle.net", "www.battle.net", "blizzard.com", "worldofwarcraft.com",
        "ea.com", "www.ea.com", "origin.com", "eaassets.com",
        "ubisoft.com", "uplay.com", "ubisoftconnect.com",
        "playstation.com", "playstation.net",
        "xbox.com", "xboxlive.com",
        "nintendo.com", "nintendo.net",
        "geforcenow.com",
        # Anti-Cheat Engines
        "easyanticheat.net", "easy.ac", "battleye.com", "denuvo.com",
        # Web Gaming Portal & Generator Scams
        "poki.com", "y8.com", "kizi.com", "crazygames.com", "armorgames.com",
        "free-fire-diamond-hack.online", "pubg-uc-generator.top", "roblox-robux-free.xyz",
    ]

    genuine_developer_and_store_whitelist = [
        # Game Development Engines & 3D Creation Tools
        "unity.com", "www.unity.com", "unity3d.com", "docs.unity3d.com",
        "godotengine.org", "docs.godotengine.org",
        "unrealengine.com", "docs.unrealengine.com", "dev.epicgames.com",
        "blender.org", "www.blender.org",
        # Developer Code & Package Repositories
        "github.com", "www.github.com", "githubusercontent.com",
        "gitlab.com", "pypi.org", "npmjs.com", "docker.com",
        "developer.android.com", "developer.apple.com", "flutter.dev",
        # Official App Stores & OS Distribution Backbones
        "google.com", "play.google.com",
        "apple.com", "apps.apple.com",
        "microsoft.com", "windowsupdate.com",
        "cloudflare.com", "fastly.net", "akamaized.net", "cloudfront.net",
        # Educational & Banking Infrastructure
        "khanacademy.org", "coursera.org", "edx.org",
        "bangladesh.gov.bd", "bkash.com", "nagad.com.bd", "bracbank.com", "dutchbanglabank.com"
    ]

    intel = {
        "targeted_gaming_lures": targeted_gaming_lures,
        "genuine_developer_and_store_whitelist": genuine_developer_and_store_whitelist,
    }

    with open(INTEL_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(intel, f, indent=2)
    print(f"Saved master intelligence dataset to: {INTEL_OUTPUT}")
    print("=" * 80)

if __name__ == "__main__":
    main()
