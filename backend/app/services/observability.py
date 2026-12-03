"""Engine inspector and performance views, both derived from real events."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from ..core.errors import ApiError
from ..store import get_store
from . import engine_client
from .networks import _owned_network

LAYERS = [
    {
        "id": "L0",
        "name": "Custom rules & schedules",
        "description": "Your block and allow lists decide first. Active schedules pause or restrict the network.",
    },
    {
        "id": "L1",
        "name": "Trusted allowlist",
        "description": "Banking, government, education and critical infrastructure cannot be blocked by mistake.",
    },
    {
        "id": "L2",
        "name": "Signature index",
        "description": "Known threat hosts matched by exact and parent-suffix lookup.",
    },
    {
        "id": "L3",
        "name": "Heuristic patterns",
        "description": "Mirror naming, regional betting brands and generated hostnames.",
    },
    {
        "id": "L4",
        "name": "ML classifier",
        "description": "Character n-gram model scores unseen domains against a calibrated threshold.",
    },
    {
        "id": "L5",
        "name": "SafeSearch & anti-bypass",
        "description": "Search engines rewritten to safe variants; known encrypted-DNS endpoints blocked.",
    },
]

LAYER_GROUPS = {
    "L0_ALLOW": "L0",
    "L0_BLOCK": "L0",
    "L0_SCHEDULE": "L0",
    "L0_DEVICE_PAUSE": "L0",
    "L0_CANARY": "L0",
    "L1_TRUSTED": "L1",
    "L2_SIGNATURE": "L2",
    "L2_APP_BLOCK": "L2",
    "L3_PATTERN": "L3",
    "L3_THREAT_FEED": "L3",
    "L4_CLASSIFIER": "L4",
    "L5_SAFESEARCH": "L5",
    "L5_ANTI_BYPASS": "L5",
}

WINDOWS = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7)}


def _now() -> datetime:
    return datetime.now(UTC)


def _engine_info(payload: dict[str, Any] | None) -> dict[str, Any]:
    if not payload:
        return {"reachable": False}
    events = payload.get("events") or {}
    return {
        "reachable": True,
        "uptime_seconds": payload.get("uptime_seconds"),
        "ml_enabled": payload.get("ml_enabled"),
        "signatures": payload.get("signatures"),
        "snapshot_cache": payload.get("snapshot_cache"),
        "delivered_events": events.get("delivered"),
        "failed_events": events.get("failed"),
        "upstream": payload.get("upstream"),
    }


async def engine_overview(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()
    since = _now() - WINDOWS["24h"]

    layer_rows = await store.layer_stats(network["id"], since)
    grouped: dict[str, dict[str, Any]] = {}
    for row in layer_rows:
        group = LAYER_GROUPS.get(row["layer"])
        if not group:
            continue
        bucket = grouped.setdefault(group, {"count": 0, "blocked": 0, "latency": 0.0})
        bucket["count"] += row["count"]
        bucket["blocked"] += row["blocked"]
        bucket["latency"] += (row["avg_latency_ms"] or 0) * row["count"]

    rules = await store.list_rules(network["id"])
    schedules = await store.list_schedules(network["id"])
    categories = network.get("categories") or {}
    engine_health = _engine_info(await engine_client.health())

    layers = []
    for layer in LAYERS:
        data = grouped.get(layer["id"], {"count": 0, "blocked": 0, "latency": 0.0})
        status = "active"
        if layer["id"] == "L4" and engine_health.get("ml_enabled") is False:
            status = "disabled"
        if layer["id"] == "L0" and not rules and not schedules:
            status = "idle"

        layers.append(
            {
                **layer,
                "count": data["count"],
                "blocked": data["blocked"],
                "avg_latency_ms": round(data["latency"] / data["count"], 3)
                if data["count"]
                else None,
                "status": status,
            }
        )

    recent = await store.list_events(network["id"], limit=5, action="blocked")

    return {
        "network_id": network["id"],
        "range": "24h",
        "layers": layers,
        "config": {
            "enforcement": network["enforcement"],
            "categories_enabled": sum(1 for value in categories.values() if value),
            "total_categories": len(categories) or 13,
            "safesearch": bool(network["settings"].get("safesearch")),
            "block_doh": bool(network["settings"].get("block_doh")),
            "rules": len(rules),
            "schedules": sum(1 for schedule in schedules if schedule.get("enabled", True)),
            "timezone": network.get("timezone"),
        },
        "recent_blocks": [
            {
                "id": event["id"],
                "domain": event["domain"],
                "category": event.get("category"),
                "layer": event["layer"],
                "ts": event["ts"],
            }
            for event in recent
        ],
        "engine": engine_health,
    }


def _explain(result: dict[str, Any]) -> str:
    action = result.get("action")
    layer = result.get("layer")
    reason = result.get("reason") or ""

    if action == "blocked":
        return f"Blocked at {layer}. {reason}"
    if action == "rewritten":
        target = result.get("rewritten_domain")
        return f"Rewritten at {layer} to {target}. {reason}".strip()
    return f"Allowed at {layer}. {reason}".strip()


async def inspect(user: dict[str, Any], network_id: str, domain: str) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    clean = domain.strip().lower().rstrip(".")
    if not clean or "." not in clean:
        raise ApiError("INVALID_DOMAIN", "Enter a domain such as example.com.", status=400)

    result = await engine_client.inspect(network["dns"]["key"], clean)
    if not result:
        raise ApiError(
            "ENGINE_UNAVAILABLE",
            "The resolver is not reachable, so a decision cannot be simulated right now.",
            status=503,
        )

    if result.get("error") == "no_snapshot":
        raise ApiError(
            "SNAPSHOT_MISSING",
            "The resolver has no policy for this network yet. Verify the connection first.",
            status=409,
        )

    return {
        "domain": result.get("domain", clean),
        "action": result.get("action", "allowed"),
        "layer": result.get("layer", "DEFAULT"),
        "reason": result.get("reason"),
        "category": result.get("category"),
        "latency_ms": result.get("latency_ms"),
        "rewritten_domain": result.get("rewritten_domain"),
        "explanation": _explain(result),
    }


async def performance(user: dict[str, Any], network_id: str, window: str = "24h") -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    if window not in WINDOWS:
        raise ApiError("INVALID_RANGE", "Use 1h, 24h or 7d.", status=400)

    store = get_store()
    stats = await store.event_overview(network["id"], _now() - WINDOWS[window])
    engine_health = _engine_info(await engine_client.health())

    queries = stats["queries"]
    return {
        "range": window,
        "queries": queries,
        "avg_latency_ms": stats["avg_latency_ms"],
        "p50_latency_ms": stats["p50_latency_ms"],
        "p95_latency_ms": stats["p95_latency_ms"],
        "max_latency_ms": stats["max_latency_ms"],
        "blocked": stats["blocked"],
        "blocked_ratio": round(stats["blocked"] / queries, 4) if queries else None,
        "hourly": stats["hourly"],
        "engine": engine_health,
        "note": (
            "Measured from resolver decision events in this window. "
            "Decision time excludes upstream resolution and network latency."
        ),
    }
