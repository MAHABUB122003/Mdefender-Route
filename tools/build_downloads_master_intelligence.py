"""Build Category 5 (Downloads & Piracy) Master Intelligence.
Covers Warez, Cracked Software, Fake Updates, Open-Source Clones, and Genuine Whitelist.
"""

import json

DOWNLOADS_INTEL = {
    "cracked_software_activators": {
        "description": "Warez, cracked PC software, keygens, and KMS activator malware droppers",
        "threat_samples": [
            "getintopc-download.com", "getintopc-official.xyz", "cracked-software-free.net",
            "skidrow-games-pc.xyz", "fitgirl-repacks-mirror.top", "skidrowcodex-games.net",
            "keygen-hub-activator.xyz", "kmspico-download-free.net", "kmsauto-windows-activator.xyz",
            "windows11-activator-patch.com", "adobe-crack-patch-suite.xyz", "idm-crack-keygen.top",
            "autocad-crack-download.net", "crack-software-pc.xyz"
        ]
    },
    "fake_browser_updates": {
        "description": "SocGholish and FakeUpdates drive-by malware download campaigns",
        "threat_samples": [
            "chrome-update-required-patch.xyz", "google-chrome-update-patch.com",
            "browser-update-security-alert.net", "edge-update-critical-fix.online",
            "flashplayer-update-installer.xyz", "java-update-patch-download.top",
            "windows-critical-update-patch.xyz", "urgent-browser-update-check.net"
        ]
    },
    "impersonated_utility_clones": {
        "description": "Typo and lookalike domains impersonating open-source utilities to deliver stealers",
        "threat_samples": [
            "vlc-media-player-download.net", "videolan-vlc-free-setup.xyz",
            "7zip-download-free-setup.net", "7-zip-installer-pc.xyz",
            "notepadd-plus-plus-download.com", "notepad-plus-installer.top",
            "anydesk-download-setup-pc.xyz", "zoom-meeting-installer-free.net",
            "filezilla-free-download-setup.xyz", "audacity-download-free-pc.top",
            "putty-download-installer.xyz", "winscp-download-setup.net"
        ]
    },
    "malicious_torrents_piracy": {
        "description": "Torrent proxies and piracy mirrors distributing weaponized archives",
        "threat_samples": [
            "thepiratebay-proxy-mirror.xyz", "piratebay-torrent-free.net",
            "1337x-mirror-download.top", "1337x-torrent-portal.xyz",
            "rarbg-mirror-tracker.xyz", "yts-mx-movie-download.top",
            "torrentgalaxy-proxy-hub.net"
        ]
    },
    "genuine_software_must_allow": [
        # Absolute Zero False Positive Standard for Official Download Hubs
        "videolan.org", "www.videolan.org",
        "7-zip.org", "www.7-zip.org",
        "notepad-plus-plus.org", "www.notepad-plus-plus.org",
        "python.org", "www.python.org",
        "git-scm.com", "filezilla-project.org",
        "audacityteam.org", "blender.org",
        "gimp.org", "inkscape.org",
        "libreoffice.org", "getbootstrap.com",
        "adobe.com", "autodesk.com",
        "zoom.us", "anydesk.com", "teamviewer.com",
        "wireshark.org", "curl.se",
        "putty.org", "winscp.net", "keepass.info",
        "malwarebytes.com", "torrent.ubuntu.com"
    ]
}

def main():
    with open("Datasets/downloads_master_intelligence.json", "w", encoding="utf-8") as f:
        json.dump(DOWNLOADS_INTEL, f, indent=2)
    print("[+] Saved Datasets/downloads_master_intelligence.json successfully.")

if __name__ == "__main__":
    main()
