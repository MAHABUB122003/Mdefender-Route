"""Rules, categories, resolver snapshot and DNS event ingestion."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from ..core.errors import ApiError
from ..data.categories import CATEGORIES, CATEGORY_BY_ID, DEFAULT_CATEGORIES
from ..models.filtering import BulkEventBatch, CategoriesUpdate, EventBatch, EventIn, RuleCreate
from ..store import get_store
from . import notifications
from .devices import infer_devices
from .networks import _owned_network, public_network

RANGE_WINDOWS = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7)}


def _now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------- rules
async def list_rules(user: dict[str, Any], network_id: str) -> list[dict[str, Any]]:
    network = await _owned_network(user, network_id)
    store = get_store()
    return await store.list_rules(network["id"])


async def create_rule(
    user: dict[str, Any], network_id: str, payload: RuleCreate
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()

    existing = await store.list_rules(network["id"])
    if any(rule["kind"] == payload.kind and rule["domain"] == payload.domain for rule in existing):
        raise ApiError(
            "RULE_EXISTS",
            f"{payload.domain} is already on this {payload.kind} list.",
            status=409,
        )

    rule = {
        "id": uuid4().hex,
        "network_id": network["id"],
        "kind": payload.kind,
        "domain": payload.domain,
        "note": payload.note,
        "created_at": _now(),
    }
    created = await store.create_rule(rule)
    await store.update_network(network["id"], {"updated_at": _now()})
    return created


async def delete_rule(user: dict[str, Any], network_id: str, rule_id: str) -> None:
    network = await _owned_network(user, network_id)
    store = get_store()
    rule = await store.get_rule(rule_id)
    if not rule or rule["network_id"] != network["id"]:
        raise ApiError("RULE_NOT_FOUND", "Rule not found.", status=404)
    await store.delete_rule(rule_id)
    await store.update_network(network["id"], {"updated_at": _now()})


# ---------------------------------------------------------------- categories
def _category_states(categories: dict[str, bool]) -> list[dict[str, Any]]:
    return [
        {
            "id": category["id"],
            "name": category["name"],
            "description": category["description"],
            "group": category["group"],
            "enabled": categories.get(category["id"], category["default"]),
        }
        for category in CATEGORIES
    ]


async def get_categories(user: dict[str, Any], network_id: str) -> list[dict[str, Any]]:
    network = await _owned_network(user, network_id)
    return _category_states(network.get("categories") or DEFAULT_CATEGORIES)


async def update_categories(
    user: dict[str, Any], network_id: str, payload: CategoriesUpdate
) -> list[dict[str, Any]]:
    network = await _owned_network(user, network_id)
    merged = {**(network.get("categories") or DEFAULT_CATEGORIES), **payload.categories}
    store = get_store()
    await store.update_network(
        network["id"],
        {"categories": merged, "family_mode": "custom", "updated_at": _now()},
    )
    return _category_states(merged)


# ---------------------------------------------------------------- apps
async def get_apps(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    return {"blocked_apps": network.get("blocked_apps") or []}


async def update_apps(
    user: dict[str, Any], network_id: str, apps: list[str]
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()
    clean_apps = sorted(set(app.strip().lower() for app in apps if app.strip()))
    await store.update_network(
        network["id"],
        {"blocked_apps": clean_apps, "updated_at": _now()},
    )
    return {"blocked_apps": clean_apps}


# ---------------------------------------------------------------- snapshot
async def _build_snapshot(network: dict[str, Any], network_key: str) -> dict[str, Any]:
    store = get_store()
    rules, schedules, devices = await asyncio.gather(
        store.list_rules(network["id"]),
        store.list_schedules(network["id"]),
        store.list_devices(network["id"]),
    )
    paused_devices = [d["ip"] for d in devices if d.get("paused") and d.get("ip")]
    categories = network.get("categories") or DEFAULT_CATEGORIES
    settings = network.get("settings") or {}

    return {
        "network_id": network["id"],
        "key": network_key,
        "updated_at": network["updated_at"],
        "categories": categories,
        "rules": [
            {"kind": rule["kind"], "domain": rule["domain"]}
            for rule in rules
            if rule["kind"] in ("block", "allow")
        ],
        "allowlist": [],
        "blocked_apps": network.get("blocked_apps") or [],
        "paused_devices": paused_devices,
        "safesearch": bool(settings.get("safesearch", True)),
        "block_doh": bool(settings.get("block_doh", False)),
        "timezone": network.get("timezone", "Asia/Dhaka"),
        "schedules": [
            {
                "id": schedule["id"],
                "name": schedule["name"],
                "action": schedule["action"],
                "categories": schedule["categories"],
                "apps": schedule.get("apps") or [],
                "start": schedule["start"],
                "end": schedule["end"],
                "days": schedule["days"],
            }
            for schedule in schedules
            if schedule.get("enabled", True)
        ],
        "version": (
            f"{network['updated_at'].isoformat()}:{len(rules)}:{len(categories)}:"
            f"{sum(1 for schedule in schedules if schedule.get('enabled', True))}"
        ),
    }


async def snapshot(network_key: str) -> dict[str, Any]:
    store = get_store()
    network = await store.get_network_by_key(network_key)
    if not network:
        if network_key in ("default", "local", "net_default"):
            now = _now()
            return {
                "network_id": "default",
                "key": network_key,
                "updated_at": now,
                "categories": DEFAULT_CATEGORIES,
                "rules": [],
                "allowlist": [],
                "blocked_apps": [],
                "paused_devices": [],
                "safesearch": True,
                "block_doh": True,
                "timezone": "Asia/Dhaka",
                "schedules": [],
                "version": "default_v1",
            }
        raise ApiError("NETWORK_NOT_FOUND", "Network key not recognized.", status=404)

    return await _build_snapshot(network, network_key)


async def snapshot_by_ip(ip: str) -> dict[str, Any]:
    store = get_store()
    network = await store.get_network_by_linked_ip(ip)
    if not network:
        raise ApiError("NETWORK_NOT_FOUND", "No network linked to this IP address.", status=404)
    return await _build_snapshot(network, network["dns"]["key"])


def _build_event_docs(network_id: str, events: list[EventIn], now: datetime) -> list[dict[str, Any]]:
    return [
        {
            "id": uuid4().hex,
            "network_id": network_id,
            "domain": event.domain.strip().lower()[:253],
            "action": event.action,
            "category": event.category,
            "layer": event.layer,
            "reason": (event.reason or "")[:200] or None,
            "latency_ms": max(0.0, float(event.latency_ms)),
            "device_ip": event.device_ip,
            "qtype": event.qtype[:8],
            "ts": event.ts or now,
        }
        for event in events
    ]


async def _finalise_network_ingest(
    store: Any, network: dict[str, Any], documents: list[dict[str, Any]], now: datetime
) -> None:
    await infer_devices(network, documents)

    patch: dict[str, Any] = {"last_seen_at": now, "updated_at": now}
    verification = dict(network.get("verification") or {})
    canary_seen = any(document["domain"].startswith("verify.") for document in documents)

    if canary_seen and verification.get("state") != "verified":
        verification.update(
            {
                "state": "verified",
                "verified_at": now,
                "last_probe_at": now,
                "source_ip": documents[0].get("device_ip"),
                "message": "Queries are arriving from this network.",
                "checks": [
                    {"id": "canary", "label": "Canary lookup", "state": "passed"},
                    {"id": "ipv4", "label": "IPv4 DNS path", "state": "passed"},
                    {"id": "ipv6", "label": "IPv6 DNS path", "state": "unknown"},
                    {"id": "doh", "label": "Encrypted DNS path", "state": "unknown"},
                ],
            }
        )
        patch["verification"] = verification
        patch["status"] = "connected"
        await store.update_network(network["id"], patch)
        await notifications.for_verification(network)
    else:
        await store.update_network(network["id"], patch)

    await notifications.for_threats(network, documents)


# ---------------------------------------------------------------- events
async def ingest(batch: EventBatch) -> dict[str, Any]:
    store = get_store()
    network = await store.get_network_by_key(batch.network_key)
    if not network:
        if batch.network_key in ("default", "local", "net_default"):
            return {"accepted": len(batch.events), "reason": "default_local"}
        return {"accepted": 0, "reason": "network_key_not_found"}

    now = _now()
    documents = _build_event_docs(network["id"], batch.events, now)
    await store.add_events(documents)
    await _finalise_network_ingest(store, network, documents, now)
    return {"accepted": len(documents), "network_id": network["id"]}


async def ingest_bulk(payload: BulkEventBatch) -> dict[str, Any]:
    """Ingest batched events from many networks in one HTTP and DB write round-trip."""
    store = get_store()
    now = _now()
    networks_by_key: dict[str, dict[str, Any] | None] = {}
    all_documents: list[dict[str, Any]] = []
    per_network_docs: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
    default_accepted = 0

    for batch in payload.batches:
        if batch.network_key not in networks_by_key:
            networks_by_key[batch.network_key] = await store.get_network_by_key(batch.network_key)
        network = networks_by_key[batch.network_key]
        if not network:
            if batch.network_key in ("default", "local", "net_default"):
                default_accepted += len(batch.events)
            continue

        docs = _build_event_docs(network["id"], batch.events, now)
        all_documents.extend(docs)
        entry = per_network_docs.get(network["id"])
        if entry is None:
            per_network_docs[network["id"]] = (network, list(docs))
        else:
            entry[1].extend(docs)

    if all_documents:
        await store.add_events(all_documents)

    for network, docs in per_network_docs.values():
        await _finalise_network_ingest(store, network, docs, now)

    return {
        "accepted": len(all_documents) + default_accepted,
        "networks": len(per_network_docs),
    }


async def list_events(
    user: dict[str, Any],
    network_id: str,
    *,
    limit: int = 50,
    before: str | None = None,
    action: str | None = None,
    category: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()
    limit = max(1, min(limit, 200))
    offset = 0
    if before:
        try:
            offset = max(0, int(before))
        except (TypeError, ValueError):
            raise ApiError("INVALID_CURSOR", "Use the cursor from the previous page.", status=400) from None

    items = await store.list_events(
        network["id"],
        limit=limit,
        before=str(offset),
        action=action,
        category=category,
        query=query,
    )
    next_cursor = str(offset + limit) if len(items) == limit else None
    return {"items": items, "next_cursor": next_cursor}


async def overview(user: dict[str, Any], network_id: str, window: str = "24h") -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    if window not in RANGE_WINDOWS:
        raise ApiError("INVALID_RANGE", "Use 1h, 24h or 7d.", status=400)

    since = _now() - RANGE_WINDOWS[window]
    store = get_store()
    stats = await store.event_overview(network["id"], since)
    recent = await store.recent_events(network["id"], 8)

    return {
        "range": window,
        **stats,
        "recent": recent,
    }


__all__ = [
    "CATEGORY_BY_ID",
    "create_rule",
    "delete_rule",
    "get_categories",
    "ingest",
    "ingest_bulk",
    "list_events",
    "list_rules",
    "overview",
    "public_network",
    "snapshot",
    "update_categories",
]
