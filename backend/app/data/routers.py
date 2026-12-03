"""Router catalogue: guided setup per vendor and the enforcement each supports.

The steps are written for the person holding the router, and the limitations are
stated rather than hidden. `integration` decides the enforcement level a network
gets by default.
"""

from __future__ import annotations

ROUTERS = [
    {
        "id": "tp-link",
        "name": "TP-Link",
        "models": ["Archer AX series", "Archer C series", "Deco mesh"],
        "integration": "dns",
        "enforcement": "Domain filtering",
        "menu_path": "Advanced → Network → Internet → Advanced",
        "notes": [
            "Some ISP-supplied TP-Link builds hide the DNS fields. Update the firmware first.",
            "Deco mesh uses the same WAN DNS page; change it on the primary node only.",
        ],
        "steps": [
            "Open http://tplinkwifi.net and sign in as admin.",
            "Go to Advanced → Network → Internet.",
            "Find the Advanced section and switch DNS Address to “Use the following DNS Addresses”.",
            "Enter the primary address, then the secondary address.",
            "Click Save. The router may reboot for a few seconds.",
            "Come back here and run Verify. A canary lookup must arrive first.",
        ],
    },
    {
        "id": "tenda",
        "name": "Tenda",
        "models": ["AC series", "AX series", "Nova mesh"],
        "integration": "dns",
        "enforcement": "Domain filtering",
        "menu_path": "Internet Settings → DNS Settings",
        "notes": [
            "On several Tenda firmwares the DNS fields appear only after selecting “Static IP”.",
            "If the WAN type is DHCP and DNS is greyed out, set it on the LAN DHCP page instead.",
        ],
        "steps": [
            "Open http://tendawifi.com and sign in.",
            "Go to Internet Settings.",
            "Set DNS Settings to Manual.",
            "Enter the primary and secondary addresses.",
            "Save, then reboot the router if the change does not apply.",
            "Run Verify here to confirm the query reaches us.",
        ],
    },
    {
        "id": "netgear",
        "name": "Netgear",
        "models": ["Nighthawk", "Orbi"],
        "integration": "dns",
        "enforcement": "Domain filtering",
        "menu_path": "Internet Setup → Domain Name Server (DNS) Address",
        "notes": [
            "Orbi places the setting under Internet Setup on the main router, not on satellites.",
        ],
        "steps": [
            "Open http://routerlogin.net or the Nighthawk app.",
            "Go to Internet Setup.",
            "Choose “Use These DNS Servers”.",
            "Enter the primary and secondary addresses.",
            "Click Apply. The router restarts its WAN connection.",
            "Run Verify to confirm.",
        ],
    },
    {
        "id": "asus",
        "name": "ASUS",
        "models": ["RT-AX", "RT-AC", "ZenWiFi"],
        "integration": "doh",
        "enforcement": "Domain + encrypted DNS",
        "menu_path": "WAN → Internet Connection → DNS Server",
        "notes": [
            "ASUS supports DNS-over-TLS, which encrypts the lookup between the router and us.",
            "AiMesh applies the WAN DNS of the primary router to the whole mesh.",
        ],
        "steps": [
            "Open http://router.asus.com and sign in.",
            "Go to WAN → Internet Connection.",
            "Set “Connect to DNS Server automatically” to No.",
            "Enter the primary and secondary addresses.",
            "Optionally enable DNS Privacy Protocol and paste the DoT hostname.",
            "Apply, then run Verify.",
        ],
    },
    {
        "id": "mikrotik",
        "name": "MikroTik",
        "models": ["RouterOS 7", "hAP", "Chateau"],
        "integration": "doh",
        "enforcement": "Advanced enforcement",
        "menu_path": "IP → DNS",
        "notes": [
            "RouterOS 7 supports DNS-over-HTTPS and firewall rules that close encrypted-DNS bypasses.",
            "Disable “Allow Remote Requests” unless you intend to run a resolver.",
        ],
        "steps": [
            "Open WinBox or the web console.",
            "Go to IP → DNS.",
            "Set Servers to the primary and secondary addresses.",
            "Enable “Use DoH Server” and paste the DoH URL.",
            "Add a firewall rule to drop outbound port 853 if you want DoT closed.",
            "Run Verify to confirm the network key is in use.",
        ],
    },
    {
        "id": "openwrt",
        "name": "OpenWrt",
        "models": ["23.x", "24.x"],
        "integration": "agent",
        "enforcement": "Full enforcement",
        "menu_path": "Network → Interfaces → WAN → Advanced Settings",
        "notes": [
            "OpenWrt can run the optional agent for per-device enforcement.",
            "Install the https-dns-proxy package to use DoH.",
        ],
        "steps": [
            "Open LuCI and go to Network → Interfaces.",
            "Edit the WAN interface and open Advanced Settings.",
            "Untick “Use DNS servers advertised by peer”.",
            "Add the primary and secondary addresses under Custom DNS servers.",
            "Save and apply; optionally configure https-dns-proxy with the DoH URL.",
            "Run Verify here.",
        ],
    },
    {
        "id": "other",
        "name": "Other router",
        "models": ["Any router with custom DNS", "ISP-provided ONT"],
        "integration": "dns",
        "enforcement": "Domain filtering",
        "menu_path": "WAN / Internet / DHCP settings",
        "notes": [
            "If the router is locked by the ISP, set the DNS on a router behind it or use DoH on the devices.",
            "Changing the LAN DHCP DNS only works for clients that accept it; the WAN setting is what matters.",
        ],
        "steps": [
            "Sign in to the router administration panel.",
            "Find the WAN, Internet or DHCP DNS settings.",
            "Replace the existing DNS addresses with the pair shown here.",
            "Save the configuration.",
            "Reconnect devices or reboot the router.",
            "Run Verify and read the result.",
        ],
    },
]


def router_by_id(router_id: str) -> dict | None:
    return next((router for router in ROUTERS if router["id"] == router_id), None)
