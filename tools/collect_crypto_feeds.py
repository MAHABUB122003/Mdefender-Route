"""Category 8: Cryptocurrency Miners, Web Drainers & Fake Airdrop Scams Harvester & Mandatory Audit.
Downloads verified threat feeds:
- BlocklistProject Crypto Blocklist
- CoinBlockerLists (Browser-based Cryptojacking & Web Miners)
- HaGeZi Threat Intelligence Badware / Crypto Scams

Performs Mandatory Deep Audit:
- Verifies every domain against TRUSTED_ROOTS and TRUSTED_SUFFIXES
- Protects Official Crypto Exchanges, Web3 Wallets, Blockchain Explorers, .gov, .edu, .ac.bd
- Logs and purges any trapped benign domains to Datasets/purged_crypto_audit.txt
- Saves pure, verified threat domains to Datasets/crypto_fresh_feeds.txt
"""

import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "engine")))
from app.patterns import TRUSTED_ROOTS, TRUSTED_SUFFIXES

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_FEEDS = os.path.join(BASE_DIR, "Datasets", "crypto_fresh_feeds.txt")
PURGED_LOG = os.path.join(BASE_DIR, "Datasets", "purged_crypto_audit.txt")

FEED_URLS = [
    ("BlocklistProject Crypto", "https://raw.githubusercontent.com/blocklistproject/Lists/master/crypto.txt"),
    ("AnudeepND CoinMiner List", "https://raw.githubusercontent.com/anudeepND/blacklist/master/CoinMiner.txt"),
    ("Hoshsadiq NoCoin Adblock List", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt"),
    ("Firebog Cryptomining List", "https://v.firebog.net/hosts/static/w3kbl.txt"),
]

ADDITIONAL_CRYPTO_AND_WEB3_ROOTS = {
    # Official Crypto Exchanges
    "binance.com",
    "binance.us",
    "coinbase.com",
    "kraken.com",
    "kucoin.com",
    "bybit.com",
    "okx.com",
    "gate.io",
    "bitfinex.com",
    "gemini.com",
    "crypto.com",
    "coingecko.com",
    "coinmarketcap.com",
    # Official Web3 & Hardware Wallets
    "metamask.io",
    "trustwallet.com",
    "phantom.app",
    "ledger.com",
    "trezor.io",
    "exodus.com",
    "rainbow.me",
    # Official Blockchain Foundations & Explorers
    "bitcoin.org",
    "ethereum.org",
    "etherscan.io",
    "bscscan.com",
    "solana.com",
    "polygonscan.com",
    "arbitrum.io",
    "optimism.io",
    "avalanche.network",
    # Bangladesh Banking & National Portals
    "bb.org.bd",
    "bkash.com",
    "nagad.com.bd",
}

ALL_TRUSTED_ROOTS = TRUSTED_ROOTS | ADDITIONAL_CRYPTO_AND_WEB3_ROOTS

def is_domain_trapped(domain: str) -> tuple[bool, str]:
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in ALL_TRUSTED_ROOTS:
            return True, f"Matches trusted root {candidate}"

    for suffix in TRUSTED_SUFFIXES:
        if domain.endswith(suffix):
            return True, f"Matches trusted suffix {suffix}"

    return False, ""

def main():
    print("=" * 80)
    print("🚀 CATEGORY 8: CRYPTO MINERS, DRAINERS & FAKE AIRDROPS FEED HARVESTER & AUDIT")
    print("=" * 80)

    raw_domains = set()

    for name, url in FEED_URLS:
        print(f"[*] Fetching {name} from {url}...")
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MDefender-WAF-Auditor/8.0 (Enterprise Threat Intel Harvest)"}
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

    print(f"[!] Purged Trapped Legitimate Domains: {len(purged_domains):,}")
    print(f"[✓] Pure Verified Crypto Threat Domains: {len(clean_threats):,}")

    # Write purged domains to audit log
    with open(PURGED_LOG, "w", encoding="utf-8") as f:
        f.write("# CATEGORY 8 MANDATORY AUDIT: PURGED LEGITIMATE / TRAPPED DOMAINS\n")
        for d, reason in purged_domains:
            f.write(f"{d} # {reason}\n")
    print(f"[✓] Purged audit report saved to: {PURGED_LOG}")

    # Write clean feeds
    with open(OUTPUT_FEEDS, "w", encoding="utf-8") as f:
        for d in clean_threats:
            f.write(f"{d}\n")
    print(f"[✓] Clean verified threat feed saved to: {OUTPUT_FEEDS}")
    print("=" * 80)

if __name__ == "__main__":
    main()
