"""Collect, Audit, and Sanitize Category 12 (Anti-Bypass Shield: VPN, Encrypted DNS DoH/DoT, Web Proxies & Tor) Feeds.

Fetches global DoH/VPN/Proxy bypass feeds from HaGeZi (`doh-vpn-proxy-bypass-onlydomains.txt`,
`doh-onlydomains.txt`) and consolidates curated consumer VPN handshake gateways, encrypted DNS resolvers,
web unblocker proxies, and Tor bootstrap nodes.
Performs mandatory bidirectional audit against TRUSTED_ROOTS, purging standard web portals,
cloud backbones, corporate portals, and non-bypass public web domains.
"""

import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))
from app.patterns import DOH_ENDPOINTS, TRUSTED_ROOTS, TRUSTED_SUFFIXES, VPN_BYPASS_ENDPOINTS

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATASETS_DIR = os.path.join(BASE_DIR, "Datasets")
OUTPUT_FEED = os.path.join(DATASETS_DIR, "antibypass_fresh_feeds.txt")
PURGED_AUDIT = os.path.join(DATASETS_DIR, "purged_antibypass_audit.txt")
INTEL_OUTPUT = os.path.join(DATASETS_DIR, "antibypass_master_intelligence.json")

# Essential non-bypass infrastructure that must NEVER be falsely blocked
ESSENTIAL_CLOUD_AND_WEB_ROOTS = {
    # Core Search, Productivity & OS Vendors (Note: dns.google, cloudflare-dns.com etc. remain blocked!)
    "www.google.com", "google.com", "mail.google.com", "docs.google.com", "drive.google.com",
    "cloudflare.com", "www.cloudflare.com", "dash.cloudflare.com", "cdnjs.cloudflare.com",
    "microsoft.com", "www.microsoft.com", "office.com", "live.com", "login.microsoftonline.com",
    "azure.com", "portal.azure.com", "windowsupdate.com", "msftconnecttest.com",
    "apple.com", "www.apple.com", "icloud.com", "developer.apple.com",
    "amazon.com", "aws.amazon.com", "amazonaws.com", "s3.amazonaws.com",
    # Developer & Code Backbones
    "github.com", "www.github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "pypi.org", "npmjs.com", "docker.com", "stackoverflow.com", "mozilla.org",
    # National & Banking Core (Priority P0 Bangladesh)
    "bangladesh.gov.bd", "nidw.gov.bd", "bb.org.bd", "bkash.com", "nagad.com.bd",
    "rocket.com.bd", "upaybd.com", "sslcommerz.com", "shurjopay.com.bd",
    "bracbank.com", "dutchbanglabank.com", "citybankonline.com",
    # Education & News
    "khanacademy.org", "coursera.org", "edx.org", "wikipedia.org",
    "prothomalo.com", "thedailystar.net", "bdnews24.com", "bbc.com", "cnn.com",
    # Enterprise Workplace Collaboration (Not bypass VPNs)
    "zoom.us", "slack.com", "teams.microsoft.com", "meet.google.com", "notion.so", "figma.com",
    # Certificate Authorities & OCSP/CRL checks
    "letsencrypt.org", "digicert.com", "sectigo.com", "globalsign.com", "verisign.com",
}

CURATED_BYPASS_DOMAINS = sorted(
    DOH_ENDPOINTS
    | VPN_BYPASS_ENDPOINTS
    | {
        # Additional Top Consumer VPNs & Handshakes
        "1dot1dot1dot1.cloudflare-dns.com",
        "dns64.dns.google",
        "dns.quad101.net",
        "doh.dns.sb",
        "doh.libredns.gr",
        "dns.twnic.tw",
        "doh.applied-privacy.net",
        "dns.digitale-gesellschaft.ch",
        "dnsforge.de",
        "dns.switch.ch",
        "privateinternetaccess.com",
        "pia-vpn.com",
        "cyberghostvpn.com",
        "ipvanish.com",
        "vyprvpn.com",
        "purevpn.com",
        "hideipvpn.com",
        "hide.me",
        "astrill.com",
        "airvpn.org",
        "ivpn.net",
        "ovpn.com",
        "torguard.net",
        "perfect-privacy.com",
        "strongvpn.com",
        "trust.zone",
        "zenmate.com",
        "setupvpn.com",
        "browsec.com",
        "touchvpn.net",
        "hotspotshield.co",
        "lantern.io",
        "getlantern.org",
        "ultrasurf.us",
        "freegate.org",
        "outline.org",
        "getoutline.org",
        "tailscale.com",
        "zerotier.com",
        # Additional Web Proxies & Unblockers
        "proxybay.github.io",
        "plainproxy.com",
        "proxysite.cloud",
        "proxysite.pro",
        "hidemy.name",
        "vpnbook.org",
        "megaproxy.com",
        "newipnow.com",
        "proxify.com",
        "weboproxy.com",
        "genmirror.com",
        "stealthtunnel.top",
        "unblock-proxy.xyz",
    }
)

UPSTREAM_URLS = [
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt",
]


def fetch_feed(url: str, timeout: int = 20) -> list[str]:
    print(f"Fetching: {url}...")
    headers = {"User-Agent": "MDefender-Security-Feed-Collector/2.0"}
    domains = []
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for line in resp:
                line_str = line.decode("utf-8", errors="ignore").strip().lower()
                if not line_str or line_str.startswith("#"):
                    continue
                d = re.sub(r"^https?://", "", line_str)
                d = re.sub(r"/.*$", "", d).strip(".")
                if "." in d and not d.startswith("#"):
                    domains.append(d)
    except Exception as e:
        print(f"  [WARN] Failed to fetch {url}: {e}")
    return domains


def is_trapped_essential(domain: str) -> bool:
    # Exact check or subdomain of safe roots EXCEPT explicit DoH / bypass endpoints!
    if domain in DOH_ENDPOINTS or domain in VPN_BYPASS_ENDPOINTS:
        return False
    if domain in ESSENTIAL_CLOUD_AND_WEB_ROOTS:
        return True
    # Protect all TRUSTED_ROOTS and their shared CDN subdomains from accidental parent blocking
    for root in TRUSTED_ROOTS:
        if domain == root or domain.endswith("." + root):
            return True
    if any(domain.endswith(suffix) for suffix in TRUSTED_SUFFIXES):
        return True
    # Protect additional shared cloud infrastructure
    safe_sub_roots = (
        "windows.net", "cloudfront.net", "cdn77.org", "fastly.net",
        "github.io", "trafficmanager.net", "googleapis.com",
    )
    for r in safe_sub_roots:
        if domain == r or domain.endswith("." + r):
            return True
    return False


def main():
    os.makedirs(DATASETS_DIR, exist_ok=True)
    print("=" * 80)
    print("🛡️  MDEFENDER ROUTER WAF: CATEGORY 12 (ANTI-BYPASS: VPN, DoH & PROXY) AUDIT")
    print("=" * 80)

    raw_candidates = set(CURATED_BYPASS_DOMAINS)
    for url in UPSTREAM_URLS:
        fetched = fetch_feed(url)
        print(f"  -> Got {len(fetched):,} rows from {url}")
        raw_candidates.update(fetched)

    print(f"\nTotal raw anti-bypass candidates collected: {len(raw_candidates):,}")

    purged_trapped = []
    clean_bypass = []

    for d in sorted(raw_candidates):
        if is_trapped_essential(d):
            purged_trapped.append(d)
            continue
        clean_bypass.append(d)

    print(f"Purged Trapped Legitimate Web/Cloud/Cert Domains: {len(purged_trapped):,}")
    print(f"Clean Verified Anti-Bypass Threat Domains: {len(clean_bypass):,}")

    with open(PURGED_AUDIT, "w", encoding="utf-8") as f:
        for d in purged_trapped:
            f.write(d + "\n")
    print(f"Saved purged audit log to: {PURGED_AUDIT}")

    with open(OUTPUT_FEED, "w", encoding="utf-8") as f:
        for d in clean_bypass:
            f.write(d + "\n")
    print(f"Saved clean anti-bypass feed to: {OUTPUT_FEED}")

    targeted_bypass_lures = [
        # Encrypted DNS (DoH / DoT & Private Relay)
        "dns.google", "dns.google.com", "google-public-dns-a.google.com", "google-public-dns-b.google.com",
        "cloudflare-dns.com", "dns.cloudflare.com", "one.one.one.one",
        "security.cloudflare-dns.com", "family.cloudflare-dns.com", "mozilla.cloudflare-dns.com",
        "doh.dns.apple.com", "dns.apple.com", "mask.icloud.com", "mask-h2.icloud.com", "mask-canary.icloud.com",
        "dns.quad9.net", "dns9.quad9.net", "doh.opendns.com", "dns.opendns.com",
        "dns.nextdns.io", "dns.adguard.com", "dns.adguard-dns.com",
        "doh.cleanbrowsing.org", "dns.controld.com", "doh.mullvad.net", "dns.alidns.com",
        "doh.dns.sb", "doh.libredns.gr",
        # Consumer VPNs (Priority P0 Bangladesh & Global)
        "turbovpn.com", "turbovpn.co", "api.turbovpn.co", "turbospeed.io",
        "protonvpn.com", "protonvpn.ch", "api.protonvpn.ch",
        "cloudflareclient.com", "warp.cloudflareclient.com", "engage.cloudflareclient.com",
        "psiphon.ca", "psiphon3.com", "psiphon.me",
        "supervpn.org", "supervpn.net", "thundervpn.net", "thundervpn.io",
        "nordvpn.com", "nordvpn.net", "api.nordvpn.com", "nordcdn.com",
        "expressvpn.com", "expressvpn.net", "xv-api.com",
        "surfshark.com", "api.surfshark.com",
        "hotspotshield.com", "anchorfree.com", "windscribe.com", "api.windscribe.com",
        "betternet.co", "tunnelbear.com", "hola.org", "holavpn.com", "mullvad.net",
        "urban-vpn.com", "privateinternetaccess.com", "cyberghostvpn.com", "browsec.com",
        # Web Proxies & Unblockers
        "croxyproxy.com", "croxyproxy.rocks", "proxysite.com", "kproxy.com",
        "4everproxy.com", "hide.me", "hidemyass.com", "blockaway.net",
        "whoer.net", "proxyium.com", "filterbypass.me", "vpnbook.com",
        # Tor Gateways & Synthetic Bypass Lures
        "torproject.org", "bridges.torproject.org",
        "free-vpn-bypass.xyz", "unblock-school-proxy.top", "doh-stealth-tunnel.live",
    ]

    genuine_non_bypass_whitelist = [
        # Core Search, Cloud & Web Infrastructure (must NOT be broken when DoH/VPN blocked!)
        "google.com", "www.google.com", "mail.google.com", "docs.google.com", "drive.google.com",
        "cloudflare.com", "www.cloudflare.com", "cdnjs.cloudflare.com",
        "microsoft.com", "office.com", "live.com", "login.microsoftonline.com", "windowsupdate.com",
        "apple.com", "icloud.com", "amazon.com", "aws.amazon.com", "s3.amazonaws.com",
        # Developer & Certificate Authorities (SSL/TLS & OCSP validation)
        "github.com", "www.github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
        "pypi.org", "npmjs.com", "docker.com", "stackoverflow.com",
        "letsencrypt.org", "digicert.com", "sectigo.com", "globalsign.com",
        # Collaboration & Workplace
        "zoom.us", "slack.com", "teams.microsoft.com", "meet.google.com", "notion.so", "figma.com",
        # Education & News
        "khanacademy.org", "coursera.org", "edx.org", "wikipedia.org",
        "prothomalo.com", "thedailystar.net", "bdnews24.com", "bbc.com", "cnn.com",
        # Bangladesh Banking & National Infrastructure
        "bangladesh.gov.bd", "nidw.gov.bd", "bb.org.bd",
        "bkash.com", "nagad.com.bd", "rocket.com.bd", "upaybd.com",
        "sslcommerz.com", "bracbank.com", "dutchbanglabank.com", "citybankonline.com",
    ]

    intel = {
        "targeted_bypass_lures": targeted_bypass_lures,
        "genuine_non_bypass_whitelist": genuine_non_bypass_whitelist,
    }

    with open(INTEL_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(intel, f, indent=2)
    print(f"Saved master intelligence dataset to: {INTEL_OUTPUT}")
    print("=" * 80)


if __name__ == "__main__":
    main()
