"""Build Phishing Master Intelligence & Sanitize Phishing Datasets.
Ensures comprehensive Bangladesh P0 MFS/Banking coverage + Global Brand Impersonation.
"""

import json
import re

PHISHING_INTEL = {
    "bangladesh_mfs_phishing": {
        "description": "Mobile Financial Services (MFS) phishing lures, fake cashout, bonus, OTP harvest",
        "brands": ["bkash", "nagad", "rocket", "upay", "nexuspay", "cellfin"],
        "lures": [
            "bkash-reward.com", "bkash-bonus.net", "bkash-offer2026.xyz", "bkash-eid-bonus.top",
            "bkash-pin-reset.online", "bkash-cashback-claim.xyz", "bkash-app-bonus.live",
            "nagad-bonus-claim.com", "nagad-reward24.xyz", "nagad-eid-offer.net", "nagad-cashout-free.top",
            "nagad-account-verify.online", "nagad-app-update.xyz",
            "rocket-bonus-offer.xyz", "rocket-cashback2026.net", "dbbl-rocket-claim.top",
            "upay-bonus-offer.xyz", "upay-cashback-reward.com",
            "nexuspay-verify.xyz", "nexuspay-card-update.com",
            "cellfin-bonus-claim.xyz", "cellfin-verify-account.net"
        ]
    },
    "bangladesh_banking_phishing": {
        "description": "Fake internet banking portals and credential-harvesting for major BD banks",
        "brands": ["bracbank", "citybank", "islamibank", "sonalibank", "ebl", "dbbl", "bankasia", "ucb", "pubali"],
        "lures": [
            "bracbank-login-portal.com", "bracbank-ebank-verify.xyz", "brac-online-security.net",
            "citytouch-login-portal.com", "citybank-ebank-verify.xyz", "citybank-account-update.net",
            "islamibank-ibanking-login.com", "ibbl-login-verify.xyz", "islamibank-security-update.top",
            "sonalibank-login-portal.com", "sonalibank-ebank-update.xyz", "sonali-portal-verify.net",
            "ebl-skybanking-login.xyz", "ebl-ebank-verify.com",
            "dbbl-nexus-login.xyz", "dutchbangla-verify-portal.net",
            "bankasia-smart-login.xyz", "bankasia-portal-verify.top"
        ]
    },
    "bangladesh_gov_telecom_phishing": {
        "description": "Fake government service portals, NID scams, and telecom free data lures",
        "brands": ["nid", "passport", "grameenphone", "robi", "banglalink", "teletalk"],
        "lures": [
            "nid-smartcard-verify.xyz", "services-nidw-bd.com", "nid-correction-online.net",
            "epassport-appointment-bd.xyz", "bd-passport-renewal.net",
            "gp-25gb-free-internet.xyz", "grameenphone-bonus-claim.top", "grameenphone-eid-offer.online",
            "robi-free-internet-offer.xyz", "robi-4g-bonus-claim.net",
            "banglalink-eid-bonus.xyz", "banglalink-free-net.top",
            "teletalk-admitcard-download.xyz"
        ]
    },
    "global_brand_impersonation": {
        "description": "Global enterprise, email, cloud and financial brand credential harvesting",
        "brands": ["google", "microsoft", "apple", "paypal", "facebook", "instagram", "netflix", "binance", "metamask"],
        "lures": [
            "accounts-google-verify-security.com", "google-drive-shared-files24.xyz", "gmail-account-security-alert.net",
            "microsoft365-login-verify.com", "office365-security-portal.xyz", "login-microsoft-auth.online",
            "appleid-verify-account-security.com", "icloud-find-my-iphone-support.xyz", "apple-device-lock-support.net",
            "paypal-security-center-update.com", "paypal-account-limited-verify.xyz", "paypal-resolution-dispute.net",
            "facebook-copyright-infringement-appeal.xyz", "facebook-meta-verified-badge.top",
            "instagram-help-security-review.xyz", "meta-copyright-support-portal.net",
            "netflix-billing-update-account.com", "netflix-reactivate-membership.xyz",
            "binance-claim-airdrop2026.xyz", "binance-security-verify-kyc.com",
            "metamask-wallet-synchronize.xyz", "trustwallet-connect-dapp.net"
        ]
    },
    "genuine_portals_must_allow": [
        # Zero False Positive Gold Standard
        "bkash.com", "www.bkash.com", "corporate.bkash.com",
        "nagad.com.bd", "www.nagad.com.bd",
        "rocket.com.bd", "upaybd.com",
        "bracbank.com", "www.bracbank.com",
        "citybankplc.com", "www.citybankplc.com",
        "ebl.com.bd", "www.ebl.com.bd",
        "dbbl.com.bd", "www.dbbl.com.bd",
        "sonalibank.com.bd", "www.sonalibank.com.bd",
        "islamibankbd.com", "www.islamibankbd.com",
        "bankasia-bd.com", "pubalibangla.com", "ucb.com.bd", "primebank.com.bd",
        "grameenphone.com", "robi.com.bd", "banglalink.net", "teletalk.com.bd",
        "bangladesh.gov.bd", "services.nidw.gov.bd", "epassport.gov.bd",
        "google.com", "accounts.google.com", "drive.google.com", "mail.google.com",
        "microsoft.com", "login.microsoftonline.com", "account.microsoft.com", "office.com",
        "apple.com", "appleid.apple.com", "icloud.com",
        "paypal.com", "www.paypal.com",
        "binance.com", "accounts.binance.com",
        "metamask.io", "netflix.com", "facebook.com", "instagram.com"
    ]
}

def main():
    with open("Datasets/phishing_master_intelligence.json", "w", encoding="utf-8") as f:
        json.dump(PHISHING_INTEL, f, indent=2)
    print("[+] Saved Datasets/phishing_master_intelligence.json successfully.")

if __name__ == "__main__":
    main()
