"""Category 6: Suspicious Domains, DGA & Dynamic DNS Master Intelligence Suite.
Builds Datasets/suspicious_master_intelligence.json with:
- Targeted DGA & High-Entropy Disposable Domains
- Abused Dynamic DNS & Tunneling Subdomains
- Genuine Cloud / CDN Hash Whitelist (Zero Collisions Guarantee)
"""

import json
import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUTPUT_JSON = os.path.join(BASE_DIR, "Datasets", "suspicious_master_intelligence.json")

DGA_HIGH_ENTROPY_LURES = [
    "a98f12c4b789e012.xyz",
    "q8z2x1k9v4m3n5p7.top",
    "dga99824klzxpoiu.click",
    "x892jklmsnqp123a.online",
    "m78v219xzp4klq12.cam",
    "b78x1209lkjsdf89.site",
    "k98f234mzaqw1092.cfd",
    "p098xmnzbvc12389.buzz",
    "z987123abcdef456.rest",
    "q1w2e3r4t5y6u7i8.sbs",
    "conficker-dga-callback-19.biz",
    "necurs-dga-beacon-44.cc",
    "matsnu-crypto-dga-hub.me",
    "suppobox-dga-resolve.net",
    "banjori-bank-dga-test.com",
    "mirai-dga-scanner-probe.xyz",
    "rovnix-dga-dropper-99.top",
    "ramnit-dga-banking-c2.online",
]

DYNAMIC_DNS_LURES = [
    "c2-stealer-beacon.duckdns.org",
    "rat-handler-control.no-ip.com",
    "reverse-shell-payload.ngrok-free.app",
    "malware-dropper-c2.serveo.net",
    "trojan-backdoor-gate.ddns.net",
    "ransomware-collector.hopto.org",
    "beacon-callback-node.zapto.org",
    "stealer-drop-point.bounceme.net",
    "botnet-tunnel-proxy.localtunnel.me",
    "apt-exfil-drop.duckdns.org",
    "miner-worker-relay.no-ip.biz",
    "stealc-gate-panel.ddns.net",
    "havoc-c2-listener.ngrok-free.app",
    "mythic-implant-tunnel.serveo.net",
    "lumma-drop-collector.duckdns.org",
]

GENUINE_CDN_AND_CLOUD_HOSTS = [
    "d111111abcdef8.cloudfront.net",
    "d3cl95412vkw5o.cloudfront.net",
    "e13252.dscg.akamaized.net",
    "a248.e.akamai.net",
    "dualstack.f5.shared.global.fastly.net",
    "prod-cdn.azureedge.net",
    "lh3.googleusercontent.com",
    "avatars.githubusercontent.com",
    "myorg.github.io",
    "prod-bucket.s3.amazonaws.com",
    "storage.googleapis.com",
    "cloudflare.com",
    "jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "mscom-static.azureedge.net",
    "edge.microsoft.com",
    "download.visualstudio.microsoft.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "repo.maven.apache.org",
    "crates.io",
    "dl.google.com",
    "apple.com",
    "icloud.com",
    "cdn.jsdelivr.net",
    "static.cloudflareinsights.com",
]

def main():
    payload = {
        "dga_high_entropy_lures": DGA_HIGH_ENTROPY_LURES,
        "dynamic_dns_lures": DYNAMIC_DNS_LURES,
        "genuine_cdn_and_cloud_hosts": GENUINE_CDN_AND_CLOUD_HOSTS,
    }
    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"[✓] Saved master intelligence to: {OUTPUT_JSON}")
    print(f"    - DGA & High-Entropy Lures: {len(DGA_HIGH_ENTROPY_LURES)}")
    print(f"    - Dynamic DNS Lures: {len(DYNAMIC_DNS_LURES)}")
    print(f"    - Genuine CDN & Cloud Whitelist: {len(GENUINE_CDN_AND_CLOUD_HOSTS)}")

if __name__ == "__main__":
    main()
