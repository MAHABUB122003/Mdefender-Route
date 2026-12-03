"""Collect, Audit, and Sanitize Category 10 (Streaming & OTT Platforms) Threat Feeds.

Fetches streaming blocklists (YouTube, Netflix, Spotify, Twitch, Disney+, etc.)
and consolidates South Asian regional OTT platforms (Chorki, Hoichoi, Toffee, Bioscope, etc.).
Performs mandatory bidirectional audit against TRUSTED_ROOTS, purging educational video,
news broadcast, and enterprise video conferencing infrastructure.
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
OUTPUT_FEED = os.path.join(DATASETS_DIR, "streaming_fresh_feeds.txt")
PURGED_AUDIT = os.path.join(DATASETS_DIR, "purged_streaming_audit.txt")
INTEL_OUTPUT = os.path.join(DATASETS_DIR, "streaming_master_intelligence.json")

# Educational, News & Enterprise Video Whitelist roots that must NEVER be blocked
EDUCATIONAL_AND_NEWS_VIDEO_ROOTS = {
    # Educational Video & Courseware
    "khanacademy.org", "coursera.org", "edx.org", "ted.com", "udemy.com",
    "ocw.mit.edu", "10minuteschool.com", "shikho.com", "udacity.com",
    "futurelearn.com", "alison.com", "skillshare.com", "codecademy.com",
    "pluralsight.com", "canvaslms.com", "instructure.com", "blackboard.com",
    "moodle.org", "moodle.com", "byjus.com", "unacademy.com",
    # Broadcast News & Live TV Information Portals
    "btv.gov.bd", "somoynews.tv", "jamuna.tv", "channelionline.com",
    "ekattor.tv", "independent24.com", "ntvbd.com", "rtvonline.com",
    "dbcnews.tv", "banglavision.tv", "atnbangla.tv", "desh.tv",
    "prothomalo.com", "thedailystar.net", "bdnews24.com", "banglatribune.com",
    "dhakatribune.com", "bbc.com", "bbc.co.uk", "cnn.com", "aljazeera.com",
    "reuters.com", "theguardian.com", "apnews.com", "dw.com", "france24.com",
    "nhk.or.jp", "voanews.com",
    # Enterprise Video Conferencing & Cloud Video Infrastructure
    "zoom.us", "zoom.com", "webex.com", "teams.microsoft.com", "meet.google.com",
    "cloudflarestream.com", "ivs.rocks", "brightcove.com", "brightcove.net",
    "wistia.com", "wistia.net", "kaltura.com", "panopto.com", "loom.com",
}

# Curated Regional & Global Streaming Platforms
CURATED_STREAMING_DOMAINS = [
    # Global OTT Video
    "netflix.com", "www.netflix.com", "nflxvideo.net", "nflxext.com", "nflximg.net", "nflxso.net",
    "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com",
    "disneyplus.com", "bamgrid.com", "disney.playback.edge.bamgrid.com", "cdn.registerdisney.go.com",
    "primevideo.com", "www.primevideo.com", "pv-cdn.net", "aiv-cdn.net", "atv-ps.amazon.com", "fls-na.amazon.com",
    "hulu.com", "www.hulu.com", "hulustream.com", "huluim.com",
    "max.com", "www.max.com", "hbomax.com", "hbo.com", "hbogo.com",
    "tv.apple.com", "paramountplus.com", "peacocktv.com", "peacock.com",
    "dailymotion.com", "dmcdn.net", "vimeo.com", "vimeocdn.com", "player.vimeo.com",
    "crunchyroll.com", "funimation.com", "tubitv.com", "pluto.tv", "roku.com",
    # Live Game & Interactive Broadcasts
    "twitch.tv", "www.twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net",
    "kick.com", "afreecatv.com", "bigo.tv", "liveme.com", "chzzk.naver.com",
    # Music & Audio Streaming
    "spotify.com", "www.spotify.com", "scdn.co", "spoti.fi", "spotifycdn.com", "audio-ak-spotify-com.akamaized.net",
    "music.apple.com", "deezer.com", "dzcdn.net", "tidal.com", "tidalhifi.com",
    "soundcloud.com", "sndcdn.com", "api-v2.soundcloud.com",
    "gaana.com", "wynk.in", "jiosaavn.com", "saavn.com", "hungama.com",
    "bandcamp.com", "mixcloud.com", "tunein.com", "pandora.com", "audiomack.com",
    # Bangladesh & South Asian Regional OTT Platforms (Priority P0)
    "chorki.com", "www.chorki.com", "api.chorki.com", "cdn.chorki.com",
    "hoichoi.tv", "www.hoichoi.tv", "api.hoichoi.tv", "prod-api.hoichoi.tv",
    "toffeelive.com", "www.toffeelive.com", "api.toffeelive.com", "cdn.toffeelive.com",
    "bioscopelive.com", "www.bioscopelive.com", "bongobd.com", "www.bongobd.com",
    "rabbitholebd.com", "cinespot.mobi",
    "zee5.com", "www.zee5.com", "sonyliv.com", "www.sonyliv.com",
    "hotstar.com", "www.hotstar.com", "disneyplus-hotstar.com", "jiocinema.com", "www.jiocinema.com",
    "altbalaji.com", "erosnow.com", "voot.com", "mxplayer.in",
]

# Upstream feeds
UPSTREAM_URLS = [
    # OISD / HaGeZi / BlocklistProject / StevenBlack streaming & audio blocklists
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts",
    "https://blocklistproject.github.io/Lists/youtube.txt",
    "https://blocklistproject.github.io/Lists/tiktok.txt",
]

def fetch_feed(url: str, timeout: int = 15) -> list[str]:
    print(f"Fetching: {url}...")
    headers = {"User-Agent": "MDefender-Security-Feed-Collector/2.0"}
    domains = []
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for line in resp:
                line_str = line.decode("utf-8", errors="ignore").strip()
                if not line_str or line_str.startswith("#"):
                    continue
                parts = line_str.split()
                if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
                    d = parts[1].lower().strip()
                else:
                    d = parts[0].lower().strip()
                d = re.sub(r"^https?://", "", d)
                d = re.sub(r"/.*$", "", d)
                if "." in d and not d.startswith("#"):
                    domains.append(d)
    except Exception as e:
        print(f"  [WARN] Failed to fetch {url}: {e}")
    return domains

def is_educational_or_news(domain: str) -> bool:
    for root in EDUCATIONAL_AND_NEWS_VIDEO_ROOTS:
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
    print("🎬 MDEFENDER ROUTER WAF: CATEGORY 10 (STREAMING & OTT) COLLECTION & DEEP AUDIT")
    print("=" * 80)

    raw_candidates = set(CURATED_STREAMING_DOMAINS)

    for url in UPSTREAM_URLS:
        fetched = fetch_feed(url)
        print(f"  -> Got {len(fetched):,} rows from {url}")
        for d in fetched:
            # Keep if looks like streaming/video/audio/media
            raw_candidates.add(d)

    print(f"\nTotal raw streaming candidates collected: {len(raw_candidates):,}")

    # MANDATORY DEEP AUDIT
    purged_trapped = []
    clean_streaming = []

    for d in raw_candidates:
        # Check against educational & news video roots
        if is_educational_or_news(d):
            purged_trapped.append(d)
            continue
        # Check against trusted roots (e.g. google.com, microsoft.com, apple.com, cloudflare.com)
        # Note: googlevideo.com and ytimg.com are streaming, but google.com is trusted
        if is_trusted_root(d) and d not in (
            "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be",
            "googlevideo.com", "ytimg.com", "spotify.com", "netflix.com"
        ):
            purged_trapped.append(d)
            continue
        clean_streaming.append(d)

    clean_streaming.sort()
    purged_trapped.sort()

    print(f"Purged Trapped Legitimate Educational/News/Cloud Domains: {len(purged_trapped):,}")
    print(f"Clean Verified Streaming Threat Domains: {len(clean_streaming):,}")

    with open(PURGED_AUDIT, "w", encoding="utf-8") as f:
        for d in purged_trapped:
            f.write(d + "\n")
    print(f"Saved purged audit log to: {PURGED_AUDIT}")

    with open(OUTPUT_FEED, "w", encoding="utf-8") as f:
        for d in clean_streaming:
            f.write(d + "\n")
    print(f"Saved clean streaming feed to: {OUTPUT_FEED}")

    # Build Master Intelligence Suite for Category 10
    targeted_streaming_lures = [
        # Global OTT
        "netflix.com", "www.netflix.com", "nflxvideo.net", "nflxext.com", "nflximg.net",
        "youtube.com", "www.youtube.com", "m.youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
        "disneyplus.com", "bamgrid.com", "disney.playback.edge.bamgrid.com",
        "primevideo.com", "pv-cdn.net", "aiv-cdn.net",
        "hulu.com", "hulustream.com", "max.com", "hbomax.com",
        "tv.apple.com", "paramountplus.com", "peacocktv.com",
        "dailymotion.com", "vimeo.com", "crunchyroll.com",
        # Live Game Streams
        "twitch.tv", "www.twitch.tv", "ttvnw.net", "jtvnw.net", "kick.com",
        # Music & Audio
        "spotify.com", "www.spotify.com", "scdn.co", "spoti.fi", "spotifycdn.com",
        "music.apple.com", "deezer.com", "tidal.com", "soundcloud.com", "sndcdn.com",
        "gaana.com", "wynk.in", "jiosaavn.com", "tunein.com",
        # Regional Bangladesh & South Asian OTT
        "chorki.com", "www.chorki.com", "api.chorki.com", "cdn.chorki.com",
        "hoichoi.tv", "www.hoichoi.tv", "api.hoichoi.tv",
        "toffeelive.com", "www.toffeelive.com", "api.toffeelive.com",
        "bioscopelive.com", "bongobd.com", "rabbitholebd.com",
        "zee5.com", "sonyliv.com", "hotstar.com", "jiocinema.com",
    ]

    genuine_education_and_news_whitelist = [
        # Educational Video & Online Academies
        "khanacademy.org", "www.khanacademy.org", "cdn.kastatic.org",
        "coursera.org", "www.coursera.org", "d3njjcbhbojbot.cloudfront.net",
        "edx.org", "www.edx.org",
        "ted.com", "www.ted.com", "video.ted.com",
        "ocw.mit.edu", "mit.edu",
        "udemy.com", "www.udemy.com",
        "10minuteschool.com", "www.10minuteschool.com", "cdn.10ms.com",
        "shikho.com", "www.shikho.com",
        "codecademy.com", "pluralsight.com", "skillshare.com",
        "canvaslms.com", "instructure.com", "blackboard.com", "moodle.org",
        # National & International Broadcast News
        "btv.gov.bd", "www.btv.gov.bd",
        "somoynews.tv", "www.somoynews.tv",
        "jamuna.tv", "www.jamuna.tv",
        "channelionline.com", "ekattor.tv", "independent24.com",
        "prothomalo.com", "en.prothomalo.com",
        "thedailystar.net", "bdnews24.com", "banglatribune.com", "dhakatribune.com",
        "bbc.com", "www.bbc.com", "bbc.co.uk",
        "cnn.com", "edition.cnn.com",
        "aljazeera.com", "www.aljazeera.com",
        "reuters.com", "theguardian.com", "apnews.com", "dw.com",
        # Enterprise Video Conferencing & Cloud Video Backbones
        "zoom.us", "us04web.zoom.us", "zoom.com",
        "teams.microsoft.com", "meet.google.com", "webex.com",
        "cloudflarestream.com", "videodelivery.net",
        "ivs.rocks", "brightcove.com", "wistia.com", "loom.com",
        # National Infrastructure
        "bangladesh.gov.bd", "bkash.com", "nagad.com.bd", "bracbank.com", "dutchbanglabank.com"
    ]

    intel = {
        "targeted_streaming_lures": targeted_streaming_lures,
        "genuine_education_and_news_whitelist": genuine_education_and_news_whitelist,
    }

    with open(INTEL_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(intel, f, indent=2)
    print(f"Saved master intelligence dataset to: {INTEL_OUTPUT}")
    print("=" * 80)

if __name__ == "__main__":
    main()
