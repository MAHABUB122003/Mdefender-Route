"""Device inference, schedules and family mode."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from ..core.errors import ApiError
from ..data.categories import CATEGORIES, DEFAULT_CATEGORIES
from ..models.devices import (
    DeviceUpdate,
    FamilyUpdate,
    ScheduleCreate,
)
from ..store import get_store
from .networks import _owned_network

FAMILY_CATEGORIES = {
    "off": {
        "adult": False,
        "gambling": False,
        "betting": False,
        "phishing": True,
        "malware": True,
        "downloads": True,
        "suspicious": True,
        "ads": True,
        "social": False,
        "streaming": False,
        "gaming": False,
        "crypto": True,
        "vpn": False,
    },
    "balanced": DEFAULT_CATEGORIES,
    "strict": {category["id"]: True for category in CATEGORIES},
}


def _now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------- devices
async def infer_devices(network: dict[str, Any], documents: list[dict[str, Any]]) -> None:
    """Create or refresh devices from the client IPs seen in a batch of events."""
    store = get_store()
    grouped: dict[str, dict[str, int]] = {}
    for document in documents:
        ip = document.get("device_ip")
        if not ip:
            continue
        bucket = grouped.setdefault(ip, {"queries": 0, "blocked": 0})
        bucket["queries"] += 1
        if document.get("action") == "blocked":
            bucket["blocked"] += 1

    for ip, counts in grouped.items():
        await store.upsert_device(network["id"], ip, counts, _now())


async def list_devices(user: dict[str, Any], network_id: str) -> list[dict[str, Any]]:
    network = await _owned_network(user, network_id)
    return await get_store().list_devices(network["id"])


async def update_device(
    user: dict[str, Any], network_id: str, device_id: str, payload: DeviceUpdate
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()
    device = await store.get_device(device_id)
    if not device or device["network_id"] != network["id"]:
        raise ApiError("DEVICE_NOT_FOUND", "Device not found.", status=404)

    patch: dict[str, Any] = {}
    if payload.name is not None:
        patch["name"] = payload.name
    if payload.type is not None:
        patch["type"] = payload.type
    if payload.group is not None:
        patch["group"] = payload.group
    if payload.paused is not None:
        patch["paused"] = payload.paused

    updated = await store.update_device(device_id, patch)
    return updated or device


async def device_activity(
    user: dict[str, Any], network_id: str, device_id: str
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()
    device = await store.get_device(device_id)
    if not device or device["network_id"] != network["id"]:
        raise ApiError("DEVICE_NOT_FOUND", "Device not found.", status=404)

    events = await store.list_events(network["id"], limit=20)
    scoped = [event for event in events if event.get("device_ip") == device.get("ip")]
    return {"device": device, "events": scoped}


# ---------------------------------------------------------------- schedules
async def list_schedules(user: dict[str, Any], network_id: str) -> list[dict[str, Any]]:
    network = await _owned_network(user, network_id)
    return await get_store().list_schedules(network["id"])


async def create_schedule(
    user: dict[str, Any], network_id: str, payload: ScheduleCreate
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()

    schedule = {
        "id": uuid4().hex,
        "network_id": network["id"],
        "name": payload.name,
        "action": payload.action,
        "categories": payload.categories,
        "apps": payload.apps,
        "start": payload.start,
        "end": payload.end,
        "days": payload.days,
        "enabled": True,
        "created_at": _now(),
    }
    created = await store.create_schedule(schedule)
    await store.update_network(network["id"], {"updated_at": _now()})
    return created


async def delete_schedule(user: dict[str, Any], network_id: str, schedule_id: str) -> None:
    network = await _owned_network(user, network_id)
    store = get_store()
    schedule = await store.get_schedule(schedule_id)
    if not schedule or schedule["network_id"] != network["id"]:
        raise ApiError("SCHEDULE_NOT_FOUND", "Schedule not found.", status=404)
    await store.delete_schedule(schedule_id)
    await store.update_network(network["id"], {"updated_at": _now()})


async def toggle_schedule(
    user: dict[str, Any], network_id: str, schedule_id: str, enabled: bool
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    store = get_store()
    schedule = await store.get_schedule(schedule_id)
    if not schedule or schedule["network_id"] != network["id"]:
        raise ApiError("SCHEDULE_NOT_FOUND", "Schedule not found.", status=404)
    updated = await store.update_schedule(schedule_id, {"enabled": enabled})
    await store.update_network(network["id"], {"updated_at": _now()})
    return updated or schedule


# ---------------------------------------------------------------- family mode
async def get_family(user: dict[str, Any], network_id: str) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    return {
        "mode": network.get("family_mode", "balanced"),
        "categories": network.get("categories") or DEFAULT_CATEGORIES,
    }


async def set_family(
    user: dict[str, Any], network_id: str, payload: FamilyUpdate
) -> dict[str, Any]:
    network = await _owned_network(user, network_id)
    categories = FAMILY_CATEGORIES[payload.mode]
    store = get_store()
    await store.update_network(
        network["id"],
        {
            "family_mode": payload.mode,
            "categories": {**(network.get("categories") or {}), **categories},
            "updated_at": _now(),
        },
    )
    return {"mode": payload.mode, "categories": categories}
