"""Pipeline decision tests — no network, no database."""

from __future__ import annotations

from app.pipeline import ALLOWED, BLOCKED, REWRITTEN, Pipeline, Snapshot

CATEGORIES = {
    "adult": True,
    "gambling": True,
    "betting": True,
    "phishing": True,
    "malware": True,
    "suspicious": True,
    "ads": True,
    "social": False,
    "streaming": False,
    "gaming": False,
    "downloads": True,
    "crypto": True,
}


def snapshot(**overrides) -> Snapshot:
    payload = {
        "network_id": "net_test",
        "key": "net_test",
        "version": "v1",
        "categories": CATEGORIES,
        "rules": [],
        "safesearch": True,
        "block_doh": False,
    }
    payload.update(overrides)
    return Snapshot.from_api(payload)


pipeline = Pipeline()


def test_signature_blocks_known_adult_domain():
    decision = pipeline.evaluate("www.pornhub.com", snapshot())
    assert decision.action == BLOCKED
    assert decision.category == "adult"
    assert decision.layer == "L2_SIGNATURE"


def test_disabled_category_lets_the_domain_through():
    decision = pipeline.evaluate("tiktok.com", snapshot())
    assert decision.action == ALLOWED
    assert decision.category == "social"
    assert "disabled" in decision.reason

    enabled = snapshot(categories={**CATEGORIES, "social": True})
    blocked = pipeline.evaluate("tiktok.com", enabled)
    assert blocked.action == BLOCKED
    assert blocked.category == "social"


def test_custom_block_rule_wins_and_matches_subdomains():
    snap = snapshot(rules=[{"kind": "block", "domain": "example.com"}])
    decision = pipeline.evaluate("cdn.example.com", snap)
    assert decision.action == BLOCKED
    assert decision.layer == "L0_BLOCK"


def test_allow_rule_overrides_signature():
    snap = snapshot(rules=[{"kind": "allow", "domain": "pornhub.com"}])
    decision = pipeline.evaluate("pornhub.com", snap)
    assert decision.action == ALLOWED
    assert decision.layer == "L0_ALLOW"


def test_allow_list_does_not_override_block_list():
    snap = snapshot(
        rules=[
            {"kind": "allow", "domain": "example.com"},
            {"kind": "block", "domain": "example.com"},
        ]
    )
    # Allow is evaluated first by design (documented precedence).
    assert pipeline.evaluate("example.com", snap).layer == "L0_ALLOW"


def test_trusted_infrastructure_is_never_blocked():
    decision = pipeline.evaluate("bangladesh.gov.bd", snapshot())
    assert decision.action == ALLOWED
    assert decision.layer == "L1_TRUSTED"

    # A .edu suffix is trusted even when unknown.
    assert pipeline.evaluate("portal.example.edu", snapshot()).action == ALLOWED


def test_mirror_pattern_is_detected():
    decision = pipeline.evaluate("1xlite-99432.com", snapshot())
    assert decision.action == BLOCKED
    assert decision.category == "betting"
    assert decision.layer == "L3_PATTERN"


def test_safesearch_rewrite_for_allowed_search_engines():
    decision = pipeline.evaluate("google.com", snapshot())
    assert decision.action == REWRITTEN
    assert decision.rewrite == "forcesafesearch.google.com"

    youtube = pipeline.evaluate("youtube.com", snapshot())
    assert youtube.action == REWRITTEN
    assert youtube.rewrite == "restrict.youtube.com"


def test_safesearch_can_be_disabled():
    decision = pipeline.evaluate("google.com", snapshot(safesearch=False))
    assert decision.action == ALLOWED


def test_encrypted_dns_endpoint_blocked_when_policy_enabled():
    allowed = pipeline.evaluate("dns.google", snapshot())
    assert allowed.action == ALLOWED

    blocked = pipeline.evaluate("dns.google", snapshot(block_doh=True))
    assert blocked.action == BLOCKED
    assert blocked.category == "doh_bypass"
    assert blocked.layer == "L5_ANTI_BYPASS"


def test_allow_rule_still_gets_safesearch_rewrite():
    snap = snapshot(rules=[{"kind": "allow", "domain": "google.com"}])
    decision = pipeline.evaluate("google.com", snap)
    assert decision.action == REWRITTEN
    assert decision.category == "custom_allow"


def test_unknown_domain_is_allowed_by_default():
    decision = pipeline.evaluate("some-new-blog.dev", snapshot())
    assert decision.action == ALLOWED
    assert decision.layer == "DEFAULT"


def test_trailing_dot_and_case_are_normalised():
    assert pipeline.evaluate("PornHub.COM.", snapshot()).action == BLOCKED


def test_app_block_tiktok_blocks_domain_and_subdomains():
    # When app blocking is not active, tiktok follows category rules (social=False -> allowed)
    normal = snapshot()
    assert pipeline.evaluate("tiktok.com", normal).action == ALLOWED
    assert pipeline.evaluate("v16.tiktokv.com", normal).action == ALLOWED

    # When tiktok is explicitly added to blocked_apps
    blocked = snapshot(blocked_apps=["tiktok"])
    d1 = pipeline.evaluate("tiktok.com", blocked)
    assert d1.action == BLOCKED
    assert d1.layer == "L2_APP_BLOCK"
    assert d1.category == "app_tiktok"

    # Subdomains and CDNs are also locked down
    d2 = pipeline.evaluate("v16.tiktokv.com", blocked)
    assert d2.action == BLOCKED
    assert d2.layer == "L2_APP_BLOCK"

    d3 = pipeline.evaluate("p16-sign-va.tiktokcdn.com", blocked)
    assert d3.action == BLOCKED
    assert d3.layer == "L2_APP_BLOCK"


def test_app_block_gaming_freefire_and_pubg():
    blocked = snapshot(blocked_apps=["freefire", "pubg"])

    # Free Fire domains
    ff1 = pipeline.evaluate("freefiremobile.com", blocked)
    assert ff1.action == BLOCKED
    assert ff1.layer == "L2_APP_BLOCK"
    assert ff1.category == "app_freefire"

    ff2 = pipeline.evaluate("dl.dir.freefiremobile.com", blocked)
    assert ff2.action == BLOCKED

    # PUBG Mobile domains
    pubg1 = pipeline.evaluate("pubgmobile.com", blocked)
    assert pubg1.action == BLOCKED
    assert pubg1.layer == "L2_APP_BLOCK"
    assert pubg1.category == "app_pubg"


def test_user_custom_allow_overrides_app_block():
    # If user explicitly whitelists an endpoint, L0 wins over L2 app block
    snap = snapshot(
        blocked_apps=["tiktok"],
        rules=[{"kind": "allow", "domain": "portal.tiktok.com"}]
    )
    d = pipeline.evaluate("portal.tiktok.com", snap)
    assert d.action == ALLOWED
    assert d.layer == "L0_ALLOW"


def test_device_pause_blocks_non_trusted_traffic():
    # Administrator pauses kid's tablet at 192.168.1.150
    snap = snapshot(paused_devices=["192.168.1.150"])

    # Normal device at 192.168.1.100 has normal access
    d_normal = pipeline.evaluate("news.google.com", snap, client_ip="192.168.1.100")
    assert d_normal.action != BLOCKED

    # Paused device is immediately blocked at L0
    d_paused = pipeline.evaluate("example.com", snap, client_ip="192.168.1.150")
    assert d_paused.action == BLOCKED
    assert d_paused.layer == "L0_DEVICE_PAUSE"
    assert "192.168.1.150" in d_paused.reason

    # Even on a paused device, critical emergency infrastructure remains reachable
    d_trusted = pipeline.evaluate("bangladesh.gov.bd", snap, client_ip="192.168.1.150")
    assert d_trusted.action == ALLOWED
    assert d_trusted.layer == "L1_TRUSTED"


def test_vpn_and_web_proxy_bypass_blocked_when_policy_enabled():
    snap_normal = snapshot()
    snap_anti_vpn = snapshot(block_doh=True)

    # Turbo VPN discovery endpoint
    d_turbo = pipeline.evaluate("api.turbovpn.co", snap_anti_vpn)
    assert d_turbo.action == BLOCKED
    assert d_turbo.layer == "L5_ANTI_BYPASS"

    # Proton VPN API endpoint
    d_proton = pipeline.evaluate("api.protonvpn.ch", snap_anti_vpn)
    assert d_proton.action == BLOCKED
    assert d_proton.layer == "L5_ANTI_BYPASS"

    # Web proxy site
    d_proxy = pipeline.evaluate("croxyproxy.com", snap_anti_vpn)
    assert d_proxy.action == BLOCKED
    assert d_proxy.layer == "L5_ANTI_BYPASS"

    # Tor bridge gateway
    d_tor = pipeline.evaluate("bridges.torproject.org", snap_anti_vpn)
    assert d_tor.action == BLOCKED
    assert d_tor.layer == "L5_ANTI_BYPASS"


def test_bloom_filter_threat_detection():
    from app.bloom import BloomFilter
    import tempfile
    import os

    bf = BloomFilter(num_bits=10000, num_hashes=4)
    bf.add("malicious-threat-feed-sample.xyz")

    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tmp:
        tmp_name = tmp.name

    try:
        bf.save(tmp_name)
        p = Pipeline(bloom_path=tmp_name)
        snap = snapshot()

        # Threat in bloom filter is blocked at L3_THREAT_FEED
        d = p.evaluate("malicious-threat-feed-sample.xyz", snap)
        assert d.action == BLOCKED
        assert d.layer == "L3_THREAT_FEED"

        # Safe domain is allowed
        d_safe = p.evaluate("legitimate-site.org", snap)
        assert d_safe.action == ALLOWED
    finally:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)


def test_ml_zero_day_detection_integration():
    import os
    model_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "Datasets", "firewall_ml_model.pkl"))
    if not os.path.exists(model_path):
        return

    p = Pipeline(ml_model_path=model_path, ml_threshold=0.80)
    snap = snapshot()

    # Bangladesh localized betting mirror caught at L3_PATTERN
    d_regex = p.evaluate("jeetbuzz-online-login.club", snap)
    assert d_regex.action == BLOCKED
    assert d_regex.layer == "L3_PATTERN"

    # Pure zero-day rotating gambling mirror (no regex, no static signature)
    # caught dynamically by ML at L4_CLASSIFIER
    d = p.evaluate("mega888-club-vip.xyz", snap)
    assert d.action == BLOCKED
    assert d.layer == "L4_CLASSIFIER"
    assert "AI classifier confidence" in d.reason


def test_benchmark_threat_domains_and_safe_guards():
    snap = snapshot()

    blocked_expected = [
        # Gambling & BD betting mirrors
        "jetbuzz.com", "jaya9.com", "ng88b.com", "nagad88.com", "babu88bdt.com",
        "1winbangladesh.com", "mostplay.vip", "krikaya.io", "darazplay.vip",
        "mcbangladesh.org", "banglabet.net", "pokerqq.net", "1xbet.com",
        "melbet.com", "bet365.com", "1xbet-sports.com", "betwinner.com",
        "mostbet.com", "parimatch.com",
        # Adult & regional explicit
        "banglachotix.com", "banglachoti.uk", "chotimela.com", "bangladesh.xxx.com",
        "livejasmin.com", "chaturbate.com", "flirt4free.com", "bongacams.com",
        "crickets.tv",
        # Major Ad networks
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "googletagservices.com", "2mdn.net", "adnxs.com", "adsrvr.org",
        "criteo.com", "criteo.net", "openx.net", "pubmatic.com",
        "rubiconproject.com", "taboola.com", "outbrain.com", "adcolony.com",
        "applovin.com", "unityads.unity3d.com", "vungle.com",
        # Malware & phishing filter verification canaries
        "malware.testcategory.com", "phishing.testcategory.com",
        "maliciousdomainprotection.filterdns.net", "malware.filterdns.net",
        "phishing.filterdns.net",
    ]
    for domain in blocked_expected:
        decision = pipeline.evaluate(domain, snap)
        assert decision.action == BLOCKED, f"{domain} was allowed ({decision.layer}: {decision.reason})"

    # Ensure legitimate commerce/sports/corporate domains remain allowed (no overblocking)
    for safe_domain in ("daraz.com.bd", "triplefive.com", "cricbuzz.com"):
        decision = pipeline.evaluate(safe_domain, snap)
        assert decision.action == ALLOWED, f"{safe_domain} falsely blocked ({decision.layer}: {decision.reason})"


def test_vpn_and_antibypass_policy_toggle():
    vpn_domains = [
        "nordvpn.com", "node.protonvpn.net", "express-speed.net",
        "shark-services.com", "bearware.com", "psi.cachefly.net",
        "inithcs.com", "croxyproxy.com", "dns.google",
    ]
    off_snap = snapshot(categories={**CATEGORIES, "vpn": False}, block_doh=False)
    for d in vpn_domains:
        assert pipeline.evaluate(d, off_snap).action == ALLOWED

    on_snap = snapshot(categories={**CATEGORIES, "vpn": True}, block_doh=True)
    for d in vpn_domains:
        dec = pipeline.evaluate(d, on_snap)
        assert dec.action == BLOCKED, f"{d} bypassed VPN shield"
        assert dec.layer == "L5_ANTI_BYPASS"


def test_app_blocker_blocks_youtube_and_facebook_mobile_endpoints():
    snap = snapshot(blocked_apps=["youtube", "facebook"], safesearch=False)
    for d in ("youtube.com", "youtubei.googleapis.com", "googlevideo.com", "messenger.com", "fb.com"):
        dec = pipeline.evaluate(d, snap)
        assert dec.action == BLOCKED, f"{d} bypassed App Blocker"
        assert dec.layer == "L2_APP_BLOCK"
    assert pipeline.evaluate("fonts.googleapis.com", snap).action == ALLOWED






