"""In-app notifications.

Notifications are created by the platform, not by the user. Every write goes
through a dedupe key so a burst of identical events cannot spam the bell.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from ..core.errors import ApiError
from ..store import get_store


def _now() -> datetime:
    return datetime.now(UTC)


async def push(
    *,
    user_id: str,
    network_id: str | None,
    type: str,
    severity: str,
    title: str,
    body: str | None = None,
    dedupe_key: str | None = None,
) -> dict[str, Any] | None:
    store = get_store()
    if dedupe_key and await store.find_notification(dedupe_key):
        return None

    notification = {
        "id": uuid4().hex,
        "user_id": user_id,
        "network_id": network_id,
        "type": type,
        "severity": severity,
        "title": title,
        "body": body,
        "dedupe_key": dedupe_key,
        "read_at": None,
        "created_at": _now(),
    }
    try:
        return await store.create_notification(notification)
    except Exception:  # noqa: BLE001 - duplicate key race must not fail ingestion
        return None


async def for_verification(network: dict[str, Any]) -> None:
    await push(
        user_id=network["owner_user_id"],
        network_id=network["id"],
        type="verification",
        severity="info",
        title=f"{network['name']} is verified",
        body="Queries are arriving from this network and filtering is active.",
        dedupe_key=f"verified:{network['id']}",
    )


THREAT_TYPES = {"malware", "phishing", "crypto", "downloads", "vpn", "vpn_bypass", "doh_bypass"}


async def for_threats(network: dict[str, Any], documents: list[dict[str, Any]]) -> None:
    """One notification per category per day, not one per blocked query."""
    seen: set[str] = set()
    day = _now().strftime("%Y-%m-%d")

    for document in documents:
        category = document.get("category")
        if document.get("action") != "blocked" or category not in THREAT_TYPES:
            continue
        if category in seen:
            continue
        seen.add(category)

        await push(
            user_id=network["owner_user_id"],
            network_id=network["id"],
            type="threat",
            severity="warning",
            title=f"{category.title()} domain blocked",
            body=f"{document['domain']} was blocked on {network['name']}.",
            dedupe_key=f"threat:{network['id']}:{category}:{day}",
        )


async def list_for_user(user_id: str, limit: int = 50) -> dict[str, Any]:
    store = get_store()
    items = await store.list_notifications(user_id, limit)
    unread = await store.count_unread_notifications(user_id)
    return {"items": items, "unread": unread}


async def mark_read(user_id: str, notification_id: str) -> None:
    if not await get_store().mark_notification_read(notification_id, user_id):
        raise ApiError("NOTIFICATION_NOT_FOUND", "Notification not found.", status=404)


async def mark_all_read(user_id: str) -> int:
    return await get_store().mark_all_notifications_read(user_id)
