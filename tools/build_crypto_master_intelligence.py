"""Category 8: Crypto Miners, Drainers & Fake Airdrops Master Intelligence Suite.
Builds Datasets/crypto_master_intelligence.json with:
- Targeted In-Browser Miners, Stratum Callbacks & Web3 Wallet Drainers
- Genuine Crypto Exchanges, Web3 Wallets & Authority Whitelist (Zero Collisions Guarantee)
"""

import json
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_JSON = os.path.join(BASE_DIR, "Datasets", "crypto_master_intelligence.json")

TARGETED_CRYPTO_LURES = [
    # Top Known In-Browser Miners & Web Cryptojacking Domains
    "coinhive.com",
    "cryptoloot.pro",
    "coin-have.com",
    "webminepool.com",
    "jsecoin.com",
    "minr.pw",
    "monerominer.rocks",
    "crypto-loot.com",
    "authedmine.com",
    "webminerpool.com",
    "cloudcoins.co",
    "deepminer.org",
    # Web3 Wallet Drainers & Malicious Smart Contract Approval Scams
    "claim-usdt-airdrop-reward.xyz",
    "free-bitcoin-doubler.online",
    "ethereum-staking-bonus.top",
    "solana-reward-giveaway.click",
    "arbitrum-airdrop-claim.cam",
    "crypto-bonus-doubler.site",
    "tether-bonus-claim.top",
    "airdrop-token-reward-claim.online",
    "wallet-connect-drainer-bonus.xyz",
    "crypto-free-reward-doubler.cam",
]

GENUINE_CRYPTO_HOSTS = [
    # Official Major Exchanges
    "binance.com",
    "www.binance.com",
    "binance.us",
    "coinbase.com",
    "www.coinbase.com",
    "kraken.com",
    "kucoin.com",
    "bybit.com",
    "okx.com",
    "gate.io",
    "crypto.com",
    # Market Data & Research
    "coingecko.com",
    "coinmarketcap.com",
    # Official Non-Custodial & Hardware Wallets
    "metamask.io",
    "trustwallet.com",
    "phantom.app",
    "ledger.com",
    "trezor.io",
    "exodus.com",
    # Official Blockchain Foundations & Explorers
    "bitcoin.org",
    "ethereum.org",
    "etherscan.io",
    "bscscan.com",
    "solana.com",
    "polygonscan.com",
    # Bangladesh National Infrastructure
    "bb.org.bd",
    "bkash.com",
    "nagad.com.bd",
]

def main():
    payload = {
        "targeted_crypto_lures": TARGETED_CRYPTO_LURES,
        "genuine_crypto_hosts": GENUINE_CRYPTO_HOSTS,
    }
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[✓] Saved master intelligence to: {OUTPUT_JSON}")
    print(f"    - Targeted Crypto Lures: {len(TARGETED_CRYPTO_LURES)}")
    print(f"    - Genuine Crypto Whitelist: {len(GENUINE_CRYPTO_HOSTS)}")

if __name__ == "__main__":
    main()
