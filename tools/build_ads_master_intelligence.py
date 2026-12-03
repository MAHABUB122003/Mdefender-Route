"""Category 7: Ads, Tracking, Push Notification Spam & Popunders Master Intelligence Suite.
Builds Datasets/ads_master_intelligence.json with:
- Targeted Ad Networks, Popunders & Push Brokers
- Genuine News, Media, E-Commerce & Banking Whitelist (Zero Collisions Guarantee)
"""

import json
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_JSON = os.path.join(BASE_DIR, "Datasets", "ads_master_intelligence.json")

TARGETED_ADS_AND_PUSH_LURES = [
    # Top Known Ad & Tracker Networks
    "doubleclick.net",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "adcolony.com",
    "applovin.com",
    "unityads.unity3d.com",
    "outbrain.com",
    "taboola.com",
    "mgid.com",
    "revcontent.com",
    "popads.net",
    "propellerads.com",
    "exoclick.com",
    "trafficjunky.com",
    "clickadu.com",
    "adsterra.com",
    "inmobi.com",
    "ironsrc.com",
    "vungle.com",
    "chartboost.com",
    # Malicious Web Push Notification Brokers
    "push-notification-check.xyz",
    "alert-webpush-service.top",
    "webpush-stream-notice.click",
    "notify-alert-traffic.online",
    "push-monetize-stream.link",
    "webpush-verify-bot.live",
    "notification-cloud-alert.cam",
    "push-server-check.site",
    # Aggressive Popunders & Direct Ad Jump Networks
    "pop-traffic-jump.xyz",
    "popunder-cash-host.top",
    "direct-ad-traffic.click",
    "onclick-jump-ad.link",
    "under-traffic-cash.online",
    "direct-redirect-ad.live",
    "pop-click-host.cam",
]

GENUINE_MEDIA_AND_COMMERCE_HOSTS = [
    # Bangladesh Media & News
    "prothomalo.com",
    "www.prothomalo.com",
    "thedailystar.net",
    "www.thedailystar.net",
    "bdnews24.com",
    "banglatribune.com",
    "dhakatribune.com",
    "jugantor.com",
    "kalerkantho.com",
    "samakal.com",
    "somoynews.tv",
    "channelionline.com",
    # Global Media & News
    "bbc.com",
    "www.bbc.com",
    "cnn.com",
    "reuters.com",
    "theguardian.com",
    "aljazeera.com",
    "nytimes.com",
    "bloomberg.com",
    # E-Commerce & Shopping
    "amazon.com",
    "www.amazon.com",
    "daraz.com.bd",
    "chaldal.com",
    "rokomari.com",
    "aliexpress.com",
    "alibaba.com",
    "ebay.com",
    "walmart.com",
    "bikroy.com",
    # Payment Gateways & Banking
    "sslcommerz.com",
    "shurjopay.com.bd",
    "bkash.com",
    "nagad.com.bd",
    "stripe.com",
]

def main():
    payload = {
        "targeted_ads_and_push_lures": TARGETED_ADS_AND_PUSH_LURES,
        "genuine_media_and_commerce_hosts": GENUINE_MEDIA_AND_COMMERCE_HOSTS,
    }
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[✓] Saved master intelligence to: {OUTPUT_JSON}")
    print(f"    - Targeted Ads & Push Lures: {len(TARGETED_ADS_AND_PUSH_LURES)}")
    print(f"    - Genuine Media & Commerce Whitelist: {len(GENUINE_MEDIA_AND_COMMERCE_HOSTS)}")

if __name__ == "__main__":
    main()
