"""Subscription lifecycle and invoices (no payment provider yet)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from ..core.errors import ApiError
from ..data.plans import PLANS, plan_by_id, price_for
from ..store import get_store

INTERVAL_DAYS = {"monthly": 30, "yearly": 365}


def _now() -> datetime:
    return datetime.now(UTC)


def _default_billing() -> dict[str, Any]:
    return {
        "interval": "monthly",
        "status": "active",
        "started_at": None,
        "period_end": None,
        "cancel_at_period_end": False,
    }


async def list_plans() -> list[dict[str, Any]]:
    return [PLANS[plan_id] for plan_id in ("free", "home", "school", "enterprise")]


async def _expire_if_needed(user: dict[str, Any]) -> dict[str, Any]:
    """A cancelled subscription falls back to Free once the period ends."""
    billing = {**_default_billing(), **(user.get("billing") or {})}
    period_end = billing.get("period_end")

    if billing.get("status") == "canceled" and period_end and period_end <= _now():
        return (
            await get_store().update_user(
                user["id"],
                {
                    "plan": "free",
                    "billing": {
                        **_default_billing(),
                        "status": "active",
                        "started_at": period_end,
                    },
                },
            )
            or user
        )
    return user


async def subscription(user: dict[str, Any]) -> dict[str, Any]:
    fresh = await _expire_if_needed(user)
    plan_id = fresh.get("plan", "free")
    plan = plan_by_id(plan_id) or PLANS["free"]
    billing = {**_default_billing(), **(fresh.get("billing") or {})}
    store = get_store()
    networks_used = await store.count_networks(fresh["id"])
    price = float(plan["price_monthly"] or 0)
    if billing.get("interval") == "yearly":
        price = float(plan["price_yearly"] or 0)

    return {
        "plan": plan["id"],
        "plan_name": plan["name"],
        "interval": billing["interval"],
        "status": billing["status"],
        "price": 0.0 if plan["id"] == "free" else price,
        "started_at": billing.get("started_at"),
        "period_end": billing.get("period_end"),
        "cancel_at_period_end": bool(billing.get("cancel_at_period_end")),
        "max_networks": plan["max_networks"],
        "networks_used": networks_used,
    }


async def change_plan(user: dict[str, Any], plan_id: str, interval: str) -> dict[str, Any]:
    plan = plan_by_id(plan_id)
    if not plan:
        raise ApiError("PLAN_NOT_FOUND", "That plan does not exist.", status=404)
    if plan_id == "enterprise":
        raise ApiError(
            "CONTACT_SALES",
            "Enterprise plans are arranged with our team. Use the contact form.",
            status=400,
        )

    store = get_store()
    networks = await store.count_networks(user["id"])
    if networks > plan["max_networks"]:
        raise ApiError(
            "PLAN_LIMIT_CONFLICT",
            f"This account has {networks} networks, but {plan['name']} allows "
            f"{plan['max_networks']}. Delete a network first or choose a larger plan.",
            status=409,
            details={"networks": networks, "limit": plan["max_networks"]},
        )

    now = _now()
    billing = {
        "interval": interval,
        "status": "active",
        "started_at": now,
        "period_end": now + timedelta(days=INTERVAL_DAYS[interval]),
        "cancel_at_period_end": False,
    }
    updated = await store.update_user(user["id"], {"plan": plan_id, "billing": billing})

    price = price_for(plan_id, interval)
    invoice = None
    if price and price > 0:
        invoice = {
            "id": uuid4().hex,
            "user_id": user["id"],
            "number": f"INV-{now.strftime('%Y%m')}-{uuid4().hex[:6].upper()}",
            "plan": plan_id,
            "amount": float(price),
            "currency": "USD",
            "status": "paid",
            "interval": interval,
            "created_at": now,
        }
        await store.create_invoice(invoice)

    return {
        "subscription": await subscription(updated or user),
        "invoice": invoice,
    }


async def cancel(user: dict[str, Any]) -> dict[str, Any]:
    billing = {**_default_billing(), **(user.get("billing") or {})}
    if not billing.get("period_end"):
        raise ApiError(
            "NO_SUBSCRIPTION",
            "There is no paid subscription to cancel.",
            status=400,
        )

    billing["status"] = "canceled"
    billing["cancel_at_period_end"] = True
    store = get_store()
    updated = await store.update_user(user["id"], {"billing": billing})
    return await subscription(updated or user)


async def invoices(user: dict[str, Any]) -> list[dict[str, Any]]:
    return await get_store().list_invoices(user["id"])
