"""Download and Perform Mandatory Deep Sanitization on Category 5 (Downloads & Piracy) Feeds.
Strictly removes any legitimate open-source download portal, official vendor, or trusted root.
"""

from __future__ import annotations

import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))

from app.patterns import TRUSTED_ROOTS, TRUSTED_SUFFIXES

FEEDS = [
    ("BlocklistProject Piracy", "https://blocklistproject.github.io/Lists/piracy.txt"),
    ("BlocklistProject Torrent", "https://blocklistproject.github.io/Lists/torrent.txt"),
    ("Badd-Boyz Warez", "https://raw.githubusercontent.com/mitchellkrogza/Badd-Boyz-Hosts/master/hosts"),
]

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$", re.I)

GENUINE_SOFTWARE_ROOTS = {
    "videolan.org", "7-zip.org", "notepad-plus-plus.org", "python.org", "git-scm.com",
    "filezilla-project.org", "blender.org", "gimp.org", "audacityteam.org", "libreoffice.org",
    "inkscape.org", "getbootstrap.com", "adobe.com", "autodesk.com", "zoom.us",
    "anydesk.com", "teamviewer.com", "malwarebytes.com", "microsoft.com", "apple.com",
    "canonical.com", "ubuntu.com", "debian.org", "alpinelinux.org", "archlinux.org",
    "curl.se", "wireshark.org", "putty.org", "winscp.net", "keepass.info"
}

def clean_domain(raw: str) -> str | None:
    raw = raw.strip().lower()
    if not raw or raw.startswith("#") or raw.startswith("!"):
        return None
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/")[0].split(":")[0].split("?")[0].strip()
    if raw.startswith("0.0.0.0 "):
        raw = raw.split()[-1].strip()
    if raw.startswith("127.0.0.1 "):
        raw = raw.split()[-1].strip()
    if raw.startswith("*."):
        raw = raw[2:].strip()
    raw = raw.rstrip(".")
    if DOMAIN_RE.match(raw) and "." in raw:
        return raw
    return None

def is_legitimate(domain: str) -> tuple[bool, str]:
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in TRUSTED_ROOTS:
            return True, f"Trusted Root: {cand}"
        if cand in GENUINE_SOFTWARE_ROOTS:
            return True, f"Genuine Software Portal: {cand}"
            
    for sfx in TRUSTED_SUFFIXES:
        if domain.endswith(sfx):
            return True, f"Trusted Suffix: {sfx}"
            
    return False, ""

def main():
    os.makedirs("Datasets", exist_ok=True)
    print("=" * 80)
    print("🚀 STEP 1: DOWNLOADING CATEGORY 5 (DOWNLOADS & PIRACY) FEEDS")
    print("=" * 80)

    raw_threats = set()
    for name, url in FEEDS:
        print(f"[*] Fetching {name} from {url}...", flush=True)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MDefender-Harvester/1.0"})
            with urllib.request.urlopen(req, timeout=40) as resp:
                count = 0
                for line in resp:
                    decoded = line.decode("utf-8", errors="ignore").strip()
                    dom = clean_domain(decoded)
                    if dom:
                        raw_threats.add(dom)
                        count += 1
            print(f"[+] {name}: harvested {count:,} raw entries (Total unique: {len(raw_threats):,})", flush=True)
        except Exception as e:
            print(f"[-] {name} failed: {e}", flush=True)

    raw_out_path = "Datasets/downloads_raw_feeds.txt"
    with open(raw_out_path, "w", encoding="utf-8") as f:
        for dom in sorted(raw_threats):
            f.write(dom + "\n")
    print(f"\n[+] Saved {len(raw_threats):,} raw domains to {raw_out_path}", flush=True)

    print("\n" + "=" * 80)
    print("🛡️ STEP 2: MANDATORY DEEP SANITIZATION & FALSE POSITIVE AUDIT")
    print("=" * 80)

    purged = []
    clean_threats = []

    for dom in sorted(raw_threats):
        legit, reason = is_legitimate(dom)
        if legit:
            purged.append((dom, reason))
        else:
            clean_threats.append(dom)

    # Save audit purge log
    audit_log_path = "Datasets/purged_downloads_audit.txt"
    with open(audit_log_path, "w", encoding="utf-8") as f:
        f.write("# Trapped legitimate software portals & trusted roots purged from downloads feed\n")
        for dom, rsn in purged:
            f.write(f"{dom} | Reason: {rsn}\n")

    # Save 100% clean sanitized threat feed
    clean_out_path = "Datasets/downloads_fresh_feeds.txt"
    with open(clean_out_path, "w", encoding="utf-8") as f:
        for dom in clean_threats:
            f.write(dom + "\n")

    print(f"[✓] Raw Threats Scanned: {len(raw_threats):,}")
    print(f"[✓] Trapped Legitimate Domains Purged: {len(purged):,} (Logged to {audit_log_path})")
    print(f"[✓] 100% Pure Sanitized Threats Saved: {len(clean_threats):,} (Saved to {clean_out_path})")
    print("=" * 80)

if __name__ == "__main__":
    main()
