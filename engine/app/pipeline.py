"""The decision pipeline. Pure logic, no I/O, so it is easy to test.

Order (fixed, documented in the product):
  L0 custom rules -> L1 trusted allowlist -> L2 signatures -> L3 patterns
  -> L4 classifier -> L5 SafeSearch / anti-bypass -> default allow
"""

from __future__ import annotations

import pickle
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, time as clock
from zoneinfo import ZoneInfo

from .bloom import BloomFilter
from .patterns import (
    APP_DOMAIN_INDEX,
    APP_REGISTRY,
    DOH_ENDPOINTS,
    PATTERNS,
    SAFESEARCH_MAP,
    SIGNATURES,
    TRUSTED_ROOTS,
    TRUSTED_SUFFIXES,
    VPN_BYPASS_ENDPOINTS,
)

ALLOWED = "allowed"
BLOCKED = "blocked"
REWRITTEN = "rewritten"


def normalise(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def _find_match(domain: str, entries: set[str] | frozenset[str]) -> str | None:
    parts = domain.split(".")
    for index in range(len(parts) - 1):
        candidate = ".".join(parts[index:])
        if candidate in entries:
            return candidate
    return None


@dataclass(frozen=True)
class Snapshot:
    network_id: str
    key: str
    version: str
    categories: dict[str, bool]
    block: frozenset[str] = field(default_factory=frozenset)
    allow: frozenset[str] = field(default_factory=frozenset)
    blocked_apps: frozenset[str] = field(default_factory=frozenset)
    paused_devices: frozenset[str] = field(default_factory=frozenset)
    safesearch: bool = True
    block_doh: bool = False
    timezone: str = "Asia/Dhaka"
    schedules: tuple[dict, ...] = ()

    @classmethod
    def from_api(cls, payload: dict) -> "Snapshot":
        rules = payload.get("rules") or []
        return cls(
            network_id=payload["network_id"],
            key=payload["key"],
            version=str(payload.get("version", "")),
            categories=payload.get("categories") or {},
            block=frozenset(
                rule["domain"].lower() for rule in rules if rule.get("kind") == "block"
            ),
            allow=frozenset(
                rule["domain"].lower() for rule in rules if rule.get("kind") == "allow"
            ),
            blocked_apps=frozenset(
                str(app).lower() for app in (payload.get("blocked_apps") or [])
            ),
            paused_devices=frozenset(
                str(ip).strip() for ip in (payload.get("paused_devices") or [])
            ),
            safesearch=bool(payload.get("safesearch", True)),
            block_doh=bool(payload.get("block_doh", False)),
            timezone=payload.get("timezone") or "Asia/Dhaka",
            schedules=tuple(payload.get("schedules") or ()),
        )

    def category_enabled(self, category: str | None) -> bool:
        if not category:
            return False
        return bool(self.categories.get(category, False))

    def app_blocked(self, app_id: str | None) -> bool:
        if not app_id:
            return False
        return app_id.lower() in self.blocked_apps

    def device_paused(self, client_ip: str | None) -> bool:
        if not client_ip:
            return False
        return client_ip.strip() in self.paused_devices

    def active_schedules(self, now: datetime | None = None) -> list[dict]:
        """Schedules whose local window contains `now`."""
        if not self.schedules:
            return []

        try:
            zone = ZoneInfo(self.timezone)
        except Exception:  # noqa: BLE001 - bad timezone falls back to UTC
            zone = ZoneInfo("UTC")

        local = (now or datetime.now(UTC)).astimezone(zone)
        today = local.weekday()  # Monday = 0
        current = local.time()
        active: list[dict] = []

        for schedule in self.schedules:
            days = schedule.get("days") or []
            if not days:
                continue
            try:
                start = self._clock(schedule["start"])
                end = self._clock(schedule["end"])
            except (KeyError, ValueError):
                continue

            if start <= end:
                within = today in days and start <= current < end
            else:
                # Overnight window: it belongs to the day it starts.
                within = (today in days and current >= start) or (
                    ((today - 1) % 7) in days and current < end
                )

            if within:
                active.append(schedule)

        return active

    @staticmethod
    def _clock(value: str) -> clock:
        hour, minute = value.split(":")
        return clock(int(hour), int(minute))


@dataclass
class Decision:
    action: str
    layer: str
    reason: str
    category: str | None = None
    rewrite: str | None = None
    latency_ms: float = 0.0


class Pipeline:
    def __init__(
        self,
        *,
        ml_model_path: str | None = None,
        ml_threshold: float = 0.95,
        bloom_path: str | None = None,
    ) -> None:
        self.ml_threshold = ml_threshold
        self.ml_model = self._load_model(ml_model_path)
        self.bloom = self._load_bloom(bloom_path)
        self.signature_count = len(SIGNATURES)
        self._ml_cache: dict[str, float] = {}

    @staticmethod
    def _load_bloom(path: str | None) -> BloomFilter | None:
        if not path:
            return None
        try:
            return BloomFilter.load(path)
        except Exception:
            return None

    @staticmethod
    def _load_model(path: str | None):
        if not path:
            return None
        try:
            with open(path, "rb") as handle:
                return pickle.load(handle)  # noqa: S301 - operator-provided artifact
        except Exception:  # noqa: BLE001 - a missing model must not break resolution
            return None

    @property
    def ml_enabled(self) -> bool:
        return self.ml_model is not None

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _trusted(domain: str) -> bool:
        sig_match = _find_match(domain, SIGNATURES)
        trusted_match = _find_match(domain, TRUSTED_ROOTS)

        # Hierarchical domain specificity:
        # If an explicit subdomain exception is trusted (e.g. dev.epicgames.com > epicgames.com),
        # the longer/more specific trusted match takes precedence.
        if sig_match and trusted_match:
            if len(trusted_match) >= len(sig_match):
                return True
            if SIGNATURES.get(sig_match) in ("ads", "malware", "phishing", "crypto", "social", "streaming", "gaming", "vpn"):
                return False
            return True

        if sig_match and SIGNATURES.get(sig_match) in ("ads", "malware", "phishing", "crypto", "social", "streaming", "gaming", "vpn"):
            return False

        if trusted_match:
            return True

        return any(domain.endswith(suffix) for suffix in TRUSTED_SUFFIXES)

    def _classify(self, domain: str) -> tuple[str | None, str | None]:
        """Return (category, reason) from signatures or patterns."""
        match = _find_match(domain, SIGNATURES)
        if match:
            return SIGNATURES[match], f"Signature match: {match}"

        for pattern, category, label in PATTERNS:
            if pattern.search(domain):
                return category, label

        return None, None

    # ------------------------------------------------------------------ evaluate
    def _ml_score(self, host: str) -> float:
        """Classifier inference with a bounded per-process cache.

        The model costs around a millisecond per unseen host, which dominates
        p95. Popular hosts repeat heavily, so caching keeps the tail flat.
        """
        cached = self._ml_cache.get(host)
        if cached is not None:
            return cached

        try:
            score = float(self.ml_model.predict_proba([host])[0][1])
        except Exception:  # noqa: BLE001 - inference failure must not block
            score = 0.0

        if len(self._ml_cache) >= 20000:
            self._ml_cache.clear()
        self._ml_cache[host] = score
        return score

    def evaluate(
        self,
        domain: str,
        snapshot: Snapshot,
        now: datetime | None = None,
        client_ip: str | None = None,
    ) -> Decision:
        started = time.perf_counter()
        host = normalise(domain)
        trusted = self._trusted(host)

        active_schedules = snapshot.active_schedules(now)
        paused_by: dict | None = None
        scheduled_categories: set[str] = set()
        scheduled_apps: set[str] = set()
        for schedule in active_schedules:
            if schedule.get("action") == "pause":
                paused_by = schedule
            elif schedule.get("action") == "block":
                if schedule.get("categories"):
                    scheduled_categories.update(schedule["categories"])
                if schedule.get("apps"):
                    scheduled_apps.update(schedule["apps"])
                if not schedule.get("categories") and not schedule.get("apps"):
                    paused_by = schedule

        def finish(action: str, layer: str, reason: str, **extra) -> Decision:
            decision = Decision(
                action=action,
                layer=layer,
                reason=reason,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
                **extra,
            )
            return decision

        # Scheduled pause blocks everything except critical infrastructure.
        if paused_by and not trusted:
            return finish(
                BLOCKED,
                "L0_SCHEDULE",
                f"Internet paused by schedule: {paused_by.get('name', 'schedule')}",
                category="schedule",
            )

        # L0_DEVICE_PAUSE — Admin paused internet for this specific device
        if client_ip and snapshot.device_paused(client_ip) and not trusted:
            return finish(
                BLOCKED,
                "L0_DEVICE_PAUSE",
                f"Internet paused for this device ({client_ip})",
                category="device_pause",
            )

        # L0 — custom rules. Allow wins over block.
        allowed_by_user = _find_match(host, snapshot.allow)

        if allowed_by_user:
            if snapshot.safesearch and host in SAFESEARCH_MAP:
                return finish(
                    REWRITTEN,
                    "L5_SAFESEARCH",
                    f"Allowed by rule; SafeSearch enforced for {host}",
                    category="custom_allow",
                    rewrite=SAFESEARCH_MAP[host],
                )
            return finish(
                ALLOWED, "L0_ALLOW", f"Allowed by custom rule: {allowed_by_user}", category="custom_allow"
            )

        blocked_by_user = _find_match(host, snapshot.block)
        if blocked_by_user:
            return finish(
                BLOCKED, "L0_BLOCK", f"Blocked by custom rule: {blocked_by_user}", category="custom_block"
            )

        # L5 anti-bypass runs before threat layers: an encrypted-DNS endpoint or
        # VPN/Proxy server discovery endpoint is a bypass path.
        if (
            snapshot.block_doh
            or snapshot.category_enabled("vpn")
            or snapshot.category_enabled("anti_vpn")
            or snapshot.category_enabled("doh")
            or snapshot.category_enabled("bypass")
        ):
            if _find_match(host, DOH_ENDPOINTS):
                return finish(
                    BLOCKED,
                    "L5_ANTI_BYPASS",
                    "Encrypted DNS endpoint blocked by policy",
                    category="doh_bypass",
                )
            if _find_match(host, VPN_BYPASS_ENDPOINTS):
                return finish(
                    BLOCKED,
                    "L5_ANTI_BYPASS",
                    "VPN/Proxy bypass endpoint blocked by policy",
                    category="vpn_bypass",
                )

        # L2_APP — Router-level App Blocker (TikTok, PUBG, FreeFire, Roblox, YouTube, etc.)
        app_match = _find_match(host, APP_DOMAIN_INDEX)
        if app_match:
            app_id, app_name, app_cat = APP_DOMAIN_INDEX[app_match]
            if app_id in scheduled_apps:
                return finish(
                    BLOCKED,
                    "L0_SCHEDULE",
                    f"App blocked by schedule: {app_name}",
                    category=f"app_{app_id}",
                )
            if snapshot.app_blocked(app_id):
                return finish(
                    BLOCKED,
                    "L2_APP_BLOCK",
                    f"App blocked by policy: {app_name}",
                    category=f"app_{app_id}",
                )

        # L1 — trusted infrastructure cannot be caught by mistake.
        if trusted:
            if snapshot.safesearch and host in SAFESEARCH_MAP:
                return finish(
                    REWRITTEN,
                    "L5_SAFESEARCH",
                    "Trusted domain; SafeSearch enforced",
                    category="trusted",
                    rewrite=SAFESEARCH_MAP[host],
                )
            return finish(ALLOWED, "L1_TRUSTED", "Trusted infrastructure", category="trusted")

        # L2 + L3 — signatures and patterns, gated by the category switch.
        skip_bloom = False
        disabled_match: tuple[str, str, str] | None = None
        sig_match = _find_match(host, SIGNATURES)
        if sig_match:
            sig_cat = SIGNATURES[sig_match]
            if sig_cat in scheduled_categories:
                return finish(
                    BLOCKED,
                    "L0_SCHEDULE",
                    f"Blocked by schedule: {sig_cat}",
                    category=sig_cat,
                )
            if snapshot.category_enabled(sig_cat):
                return finish(
                    BLOCKED,
                    "L2_SIGNATURE",
                    f"Signature match: {sig_match}",
                    category=sig_cat,
                )
            disabled_match = ("L2_SIGNATURE", f"Signature matches disabled category ({sig_cat})", sig_cat)
            if sig_cat in ("social", "streaming", "gaming", "vpn", "ads", "crypto", "downloads"):
                # Respect explicit opt-out: do not fall back to L3_THREAT_FEED as generic malware
                skip_bloom = True

        for pattern, pat_cat, label in PATTERNS:
            if pattern.search(host):
                if pat_cat in scheduled_categories:
                    return finish(
                        BLOCKED,
                        "L0_SCHEDULE",
                        f"Blocked by schedule: {pat_cat}",
                        category=pat_cat,
                    )
                if snapshot.category_enabled(pat_cat):
                    return finish(
                        BLOCKED,
                        "L3_PATTERN",
                        label,
                        category=pat_cat,
                    )
                if disabled_match is None:
                    disabled_match = ("L3_PATTERN", f"{label} (category disabled)", pat_cat)
                if pat_cat in ("social", "streaming", "gaming", "vpn"):
                    skip_bloom = True

        # L3_THREAT_FEED — 11.7M Audited Threat Intelligence Bloom Filter
        if not skip_bloom and self.bloom is not None and host in self.bloom:
            threat_enabled = (
                snapshot.category_enabled("malware")
                or snapshot.category_enabled("phishing")
                or snapshot.category_enabled("adult")
                or snapshot.category_enabled("gambling")
                or snapshot.category_enabled("betting")
                or snapshot.category_enabled("downloads")
                or snapshot.category_enabled("suspicious")
                or snapshot.category_enabled("ads")
                or snapshot.category_enabled("tracking")
                or snapshot.category_enabled("crypto")
                or snapshot.category_enabled("social")
                or snapshot.category_enabled("streaming")
                or snapshot.category_enabled("gaming")
                or snapshot.category_enabled("vpn")
                or snapshot.category_enabled("anti_vpn")
                or snapshot.category_enabled("doh")
                or snapshot.category_enabled("bypass")
            )
            if threat_enabled:
                if (snapshot.category_enabled("vpn") or snapshot.category_enabled("anti_vpn") or snapshot.category_enabled("doh") or snapshot.category_enabled("bypass")) and not snapshot.category_enabled("malware"):
                    cat = "vpn"
                elif snapshot.category_enabled("gaming") and not snapshot.category_enabled("malware"):
                    cat = "gaming"
                elif snapshot.category_enabled("streaming") and not snapshot.category_enabled("malware"):
                    cat = "streaming"
                elif snapshot.category_enabled("social") and not snapshot.category_enabled("malware"):
                    cat = "social"
                elif snapshot.category_enabled("crypto") and not snapshot.category_enabled("malware"):
                    cat = "crypto"
                elif (snapshot.category_enabled("ads") or snapshot.category_enabled("tracking")) and not snapshot.category_enabled("malware"):
                    cat = "ads"
                else:
                    cat = "malware"
                return finish(
                    BLOCKED,
                    "L3_THREAT_FEED",
                    "Matched 11.5M threat intelligence feed",
                    category=cat,
                )

        # L4 — classifier for unseen hosts.
        if self.ml_model is not None and snapshot.category_enabled("suspicious"):
            score = self._ml_score(host)
            if score >= self.ml_threshold:
                return finish(
                    BLOCKED,
                    "L4_CLASSIFIER",
                    f"AI classifier confidence {score:.2f}",
                    category="suspicious",
                )

        # L5 — SafeSearch rewrite for an otherwise allowed domain.
        if snapshot.safesearch and host in SAFESEARCH_MAP:
            return finish(
                REWRITTEN,
                "L5_SAFESEARCH",
                "SafeSearch enforced",
                category="safesearch",
                rewrite=SAFESEARCH_MAP[host],
            )

        if disabled_match is not None:
            dis_layer, dis_reason, dis_cat = disabled_match
            return finish(ALLOWED, dis_layer, dis_reason, category=dis_cat)

        return finish(ALLOWED, "DEFAULT", "No policy matched")
