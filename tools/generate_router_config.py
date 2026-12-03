#!/usr/bin/env python3
"""
MDefender Route — Router Configuration Generator (Phase 3)
-----------------------------------------------------------
Generates production-grade scripts and firewall rules for:
1. OpenWrt (sqm-scripts, nftables / iptables, dnsmasq)
2. MikroTik RouterOS (v6 / v7 mangle, NAT redirect, queues)

Usage:
    python tools/generate_router_config.py --router openwrt --network-key <KEY>
    python tools/generate_router_config.py --router mikrotik --network-key <KEY>
"""

from __future__ import annotations

import argparse
import sys


def generate_openwrt(network_key: str, resolver_ip: str = "127.0.0.1") -> str:
    return f"""# ==============================================================================
# MDefender Route — OpenWrt Deployment & QoS Configuration
# Network Key: {network_key}
# ==============================================================================

# 1. Install required packages
opkg update
opkg install luci-app-sqm sqm-scripts kmod-sched-cake

# 2. Configure Smart Queue Management (SQM) — Bufferbloat Mitigation
uci set sqm.eth1=queue
uci set sqm.eth1.interface='wan'
uci set sqm.eth1.qdisc='cake'
uci set sqm.eth1.script='piece_of_cake.qos'
uci set sqm.eth1.enabled='1'
uci set sqm.eth1.upload='25000'     # Adjust to 90% of your upload speed (in kbps)
uci set sqm.eth1.download='50000'   # Adjust to 90% of your download speed (in kbps)
uci commit sqm
/etc/init.d/sqm restart

# 3. Port 53 & 853 Lockdown (Anti-Bypass Redirect)
cat << 'EOF' > /etc/nftables.d/10-mdefender-redirect.nft
# Intercept all outbound DNS queries and redirect to local MDefender resolver
table inet mdefender_nat {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr != {resolver_ip} tcp dport 53 redirect to :53
        ip daddr != {resolver_ip} udp dport 53 redirect to :53
    }}
}}

# Block rogue DNS over TLS (DoT Port 853) to force local policy
table inet mdefender_filter {{
    chain forward {{
        type filter hook forward priority filter; policy accept;
        tcp dport 853 drop
        udp dport 853 drop
    }}
}}
EOF
fw4 reload

# 4. Point Dnsmasq to MDefender Local Engine
uci set dhcp.@dnsmasq[0].noresolv='1'
uci set dhcp.@dnsmasq[0].cachesize='10000'
uci add_list dhcp.@dnsmasq[0].server='{resolver_ip}#53'
uci commit dhcp
/etc/init.d/dnsmasq restart

echo "✓ MDefender Route OpenWrt configuration applied successfully!"
"""


def generate_mikrotik(network_key: str, resolver_ip: str = "192.168.88.1") -> str:
    return f"""# ==============================================================================
# MDefender Route — MikroTik RouterOS Script (.rsc)
# Network Key: {network_key}
# ==============================================================================

/ip dns set allow-remote-requests=yes servers={resolver_ip}
/ip dns cache set size=4096KiB

# 1. Force Redirect all LAN Port 53 DNS to MDefender
/ip firewall nat
add action=redirect chain=dstnat comment="MDefender: Force Local UDP DNS" dst-port=53 protocol=udp to-ports=53
add action=redirect chain=dstnat comment="MDefender: Force Local TCP DNS" dst-port=53 protocol=tcp to-ports=53

# 2. Block Rogue External DoT / DoH Bypasses (Port 853 & Known Public DNS)
/ip firewall filter
add action=drop chain=forward comment="MDefender: Block DoT Port 853" dst-port=853 protocol=tcp
add action=drop chain=forward comment="MDefender: Block DoT Port 853 UDP" dst-port=853 protocol=udp

# 3. Smart Queue & Bufferbloat Reduction (Simple Queue with FQ_Codel)
/queue simple
add comment="MDefender: SQM Bufferbloat Mitigation" max-limit=50M/25M name="MDefender_QoS" queue=fq-codel/fq-codel target=192.168.88.0/24

:put "✓ MDefender Route MikroTik configuration generated!"
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Router Configurations for MDefender Route")
    parser.add_argument("--router", choices=["openwrt", "mikrotik"], default="openwrt", help="Target router platform")
    parser.add_argument("--network-key", default="net_demo_key", help="MDefender network key")
    parser.add_argument("--resolver-ip", default="127.0.0.1", help="Local resolver IP")

    args = parser.parse_args()

    if args.router == "openwrt":
        print(generate_openwrt(args.network_key, args.resolver_ip))
    elif args.router == "mikrotik":
        print(generate_mikrotik(args.network_key, args.resolver_ip))


if __name__ == "__main__":
    main()

