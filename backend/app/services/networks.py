"""Network lifecycle: DNS identity, plan limits, router selection, verification."""

from __future__ import annotations

import ipaddress
import secrets
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from ..core.config import settings
from ..core.errors import ApiError
from ..data.categories import DEFAULT_CATEGORIES
from ..data.routers import router_by_id
from ..models.network import NetworkCreate, NetworkUpdate
from ..store import get_store

PLAN_LIMITS = {
    "free": settings.max_networks_free,
    "home": settings.max_networks_home,
    "school": settings.max_networks_school,
    "enterprise": settings.max_networks_enterprise,
}

NETWORK_FIELDS = (
    "id",
    "name",
    "type",
    "timezone",
    "region",
    "dns",
    "router",
    "enforcement",
    "status",
    "verification",
    "settings",
    "categories",
    "family_mode",
    "created_at",
    "updated_at",
    "last_seen_at",
    "linked_ip",
    "linked_ip_updated_at",
)


def _now() -> datetime:
    return datetime.now(UTC)


def _limit_for(plan: str) -> int:
    return PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])


def _new_key() -> str:
    return f"net_{secrets.token_hex(5)}"


def _new_link_token() -> str:
    return f"lnk_{secrets.token_urlsafe(24)}"


def _ddns_url(link_token: str | None) -> str | None:
    if not link_token:
        return None
    base = settings.public_app_url.rstrip("/")
    return f"{base}{settings.api_prefix}/ddns/{link_token}"


def build_dns_identity(key: str) -> dict[str, Any]:
    """Shared anycast pair per region + a network-unique key.

    The addresses identify the resolver region; the key identifies this network.
    That distinction is deliberate: dedicated IPv4 addresses per network are not
    feasible, and the UI explains it instead of implying otherwise.
    """
    return {
        "key": key,
        "primary": settings.resolver_ipv4,
        "secondary": settings.resolver_ipv4_secondary,
        "ipv6_primary": settings.resolver_ipv6,
        "ipv6_secondary": settings.resolver_ipv6_secondary,
        "doh_url": f"https://{settings.resolver_doh_host}/dns-query/{key}",
        "dot_host": settings.resolver_dot_host,
        "canary": f"verify.{key}.{settings.resolver_doh_host}",
    }


def public_network(network: dict[str, Any]) -> dict[str, Any]:
    payload = {field: network.get(field) for field in NETWORK_FIELDS}
    if not payload.get("categories"):
        payload["categories"] = dict(DEFAULT_CATEGORIES)
    payload["family_mode"] = network.get("family_mode", "balanced")
    payload["device_count"] = network.get("device_count", 0)
    payload["queries_today"] = network.get("queries_today", 0)
    payload["ddns_url"] = _ddns_url(network.get("link_token"))
    return payload


def _status(network: dict[str, Any]) -> str:
    if network.get("status") == "paused":
        return "paused"
    state = network.get("verification", {}).get("state")
    if state == "verified":
        return "connected"
    if state == "pending":
        return "pending"
    if state == "failed":
        return "failed"
    return "not_connected"


async def create_network(user: dict[str, Any], payload: NetworkCreate) -> dict[str, Any]:
    store = get_store()

    plan = user.get("plan", "free")
    limit = _limit_for(plan)
    if await store.count_networks(user["id"]) >= limit:
        raise ApiError(
            "PLAN_LIMIT_REACHED",
            f"The {plan} plan allows {limit} network{'s' if limit != 1 else ''}. Upgrade to add another.",
            status=403,
            details={"plan": plan, "limit": limit},
        )

    router = router_by_id(payload.router_vendor)
    if not router:
        router = router_by_id("other")

    now = _now()
    key = _new_key()

    network = {
        "id": uuid4().hex,
        "owner_user_id": user["id"],
        "org_id": None,
        "name": payload.name,
        "type": payload.type,
        "timezone": payload.timezone,
        "region": settings.resolver_region,
        "dns": build_dns_identity(key),
        "router": {
            "vendor": router["id"],
            "model": payload.router_model,
            "integration": router["integration"],
            "label": router["name"],
        },
        "enforcement": router["integration"],
        "status": "not_connected",
        "verification": {
            "state": "not_started",
            "started_at": None,
            "verified_at": None,
            "last_probe_at": None,
            "source_ip": None,
            "checks": [],
            "message": None,
        },
        "settings": {"safesearch": True, "block_doh": False, "logging_days": 7},
        "categories": dict(DEFAULT_CATEGORIES),
        "created_at": now,
        "updated_at": now,
        "last_seen_at": None,
        "device_count": 0,
        "queries_today": 0,
        "linked_ip": None,
        "linked_ip_updated_at": None,
        "link_token": _new_link_token(),
    }

    await store.create_network(network)
    return public_network(network)


async def list_networks(user: dict[str, Any]) -> list[dict[str, Any]]:
    store = get_store()
    networks = await store.list_networks(user["id"])
    return [public_network(network) for network in networks]


async def _owned_network(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    store = get_store()
    network = await store.get_network(network_id)
    if not network or network["owner_user_id"] != user["id"]:
        raise ApiError("NETWORK_NOT_FOUND", "Network not found.", status=404)
    return network


async def get_network(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    return public_network(await _owned_network(user, network_id))


async def update_network(
    user: dict[str, Any], network_id: str, payload: NetworkUpdate
) -> dict[str, Any]:
    store = get_store()
    network = await _owned_network(user, network_id)
    patch: dict[str, Any] = {"updated_at": _now()}

    if payload.name is not None:
        patch["name"] = payload.name
    if payload.type is not None:
        patch["type"] = payload.type
    if payload.timezone is not None:
        patch["timezone"] = payload.timezone
    if payload.enforcement is not None:
        patch["enforcement"] = payload.enforcement
    if payload.settings is not None:
        patch["settings"] = payload.settings.model_dump()

    if payload.router_vendor is not None:
        router = router_by_id(payload.router_vendor) or router_by_id("other")
        patch["router"] = {
            "vendor": router["id"],
            "model": payload.router_model
            if payload.router_model is not None
            else network["router"].get("model"),
            "integration": router["integration"],
            "label": router["name"],
        }
        if payload.enforcement is None:
            patch["enforcement"] = router["integration"]

    updated = await store.update_network(network_id, patch)
    return public_network(updated or network)


async def delete_network(user: dict[str, Any], network_id: str) -> None:
    store = get_store()
    await _owned_network(user, network_id)
    await store.delete_network(network_id)


def _validate_client_ip(raw_ip: str) -> str:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError as exc:
        raise ApiError("INVALID_IP", "Could not detect a valid client IP address.", status=400) from exc


async def _bind_network_ip(store: Any, network: dict[str, Any], ip: str) -> dict[str, Any]:
    clean_ip = _validate_client_ip(ip)
    existing = await store.get_network_by_linked_ip(clean_ip)
    if existing and existing["id"] != network["id"]:
        raise ApiError(
            "IP_ALREADY_LINKED",
            "This IP address is already linked to another network. If your ISP shares IPs (CGNAT), use Encrypted DoH instead.",
            status=409,
        )
    now = _now()
    patch: dict[str, Any] = {
        "linked_ip": clean_ip,
        "linked_ip_updated_at": now,
        "updated_at": now,
    }
    if not network.get("link_token"):
        patch["link_token"] = _new_link_token()
    updated = await store.update_network(network["id"], patch)
    return public_network(updated or {**network, **patch})


async def link_ip(user: dict[str, Any], network_id: str, ip: str) -> dict[str, Any]:
    store = get_store()
    network = await _owned_network(user, network_id)
    return await _bind_network_ip(store, network, ip)


async def unlink_ip(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    store = get_store()
    network = await _owned_network(user, network_id)
    now = _now()
    patch = {"linked_ip": None, "linked_ip_updated_at": None, "updated_at": now}
    updated = await store.update_network(network["id"], patch)
    return public_network(updated or {**network, **patch})


async def rotate_link_token(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    store = get_store()
    network = await _owned_network(user, network_id)
    patch = {"link_token": _new_link_token(), "updated_at": _now()}
    updated = await store.update_network(network["id"], patch)
    return public_network(updated or {**network, **patch})


async def update_ip_by_ddns_token(token: str, ip: str) -> dict[str, Any]:
    if not token or not token.startswith("lnk_"):
        raise ApiError("INVALID_DDNS_TOKEN", "Invalid network update token.", status=401)
    store = get_store()
    network = await store.get_network_by_link_token(token)
    if not network:
        raise ApiError("INVALID_DDNS_TOKEN", "Invalid or rotated network update token.", status=401)
    updated = await _bind_network_ip(store, network, ip)
    return {
        "network_id": updated["id"],
        "network_name": updated["name"],
        "linked_ip": updated["linked_ip"],
        "updated_at": updated["linked_ip_updated_at"],
    }


async def start_verification(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    store = get_store()
    network = await _owned_network(user, network_id)
    now = _now()

    checks = [
        {"id": "canary", "label": "Canary lookup", "state": "waiting"},
        {"id": "ipv4", "label": "IPv4 DNS path", "state": "waiting"},
        {"id": "ipv6", "label": "IPv6 DNS path", "state": "unknown"},
        {"id": "doh", "label": "Encrypted DNS path", "state": "unknown"},
    ]

    verification = {
        "state": "pending",
        "started_at": now,
        "verified_at": network["verification"].get("verified_at"),
        "last_probe_at": network["verification"].get("last_probe_at"),
        "source_ip": None,
        "checks": checks,
        "message": (
            "Waiting for the first query from your network. This usually takes "
            "under a minute after the router saves its DNS settings."
        ),
    }

    updated = await store.update_network(
        network["id"],
        {"verification": verification, "status": "pending", "updated_at": now},
    )
    return public_network(updated or network)


async def record_probe(
    network_key: str, *, source_ip: str | None, canary: bool = False
) -> dict[str, Any] | None:
    """Called by the resolver when it sees traffic for a network key."""
    store = get_store()
    network = await store.get_network_by_key(network_key)
    if not network:
        return None

    now = _now()
    verification = dict(network.get("verification") or {})
    verification["state"] = "verified"
    verification["verified_at"] = verification.get("verified_at") or now
    verification["last_probe_at"] = now
    verification["source_ip"] = source_ip
    verification["message"] = "Queries are arriving from this network."
    verification["checks"] = [
        {"id": "canary", "label": "Canary lookup", "state": "passed" if canary else "unknown"},
        {"id": "ipv4", "label": "IPv4 DNS path", "state": "passed"},
        {"id": "ipv6", "label": "IPv6 DNS path", "state": "unknown"},
        {"id": "doh", "label": "Encrypted DNS path", "state": "unknown"},
    ]

    await store.update_network(
        network["id"],
        {
            "verification": verification,
            "status": "connected",
            "updated_at": now,
            "last_seen_at": now,
        },
    )
    return public_network(await store.get_network(network["id"]) or network)


async def simulate_probe(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    """Development helper: pretend the resolver saw a query for this network."""
    if not settings.expose_dev_tokens:
        raise ApiError(
            "DEV_ONLY",
            "This control is only available in development.",
            status=403,
        )
    network = await _owned_network(user, network_id)
    result = await record_probe(
        network["dns"]["key"], source_ip="127.0.0.1", canary=True
    )
    return result or public_network(network)


async def mark_failed(user: dict[str, Any], network_id: str, message: str) -> dict[str, Any]:
    store = get_store()
    network = await _owned_network(user, network_id)
    verification = dict(network.get("verification") or {})
    verification["state"] = "failed"
    verification["message"] = message
    updated = await store.update_network(
        network["id"],
        {"verification": verification, "status": "failed", "updated_at": _now()},
    )
    return public_network(updated or network)


def derive_status(network: dict[str, Any]) -> str:
    return _status(network)
