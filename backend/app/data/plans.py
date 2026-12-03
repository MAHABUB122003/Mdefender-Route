"""Plan catalogue. Prices are quoted in USD and shown on the public site."""

from __future__ import annotations

PLANS: dict[str, dict] = {
    "free": {
        "id": "free",
        "name": "Free",
        "tagline": "One home network, core protection.",
        "price_monthly": 0,
        "price_yearly": 0,
        "max_networks": 1,
        "features": [
            "1 network",
            "Core threat categories",
            "Custom block list",
            "7-day activity log",
        ],
    },
    "home": {
        "id": "home",
        "name": "Home Guardian",
        "tagline": "Every device in the house, with family controls.",
        "price_monthly": 4.99,
        "price_yearly": 49.0,
        "max_networks": 1,
        "features": [
            "Unlimited devices",
            "All 12 categories",
            "Allow list and false-positive fixes",
            "Family schedules and bedtime",
            "30-day activity log",
        ],
    },
    "school": {
        "id": "school",
        "name": "School & Office",
        "tagline": "Multiple networks, policies and reporting.",
        "price_monthly": 29.0,
        "price_yearly": 290.0,
        "max_networks": 5,
        "features": [
            "Up to 5 networks",
            "Per-group policies",
            "Scheduled restrictions",
            "Weekly reports and CSV export",
            "API access",
        ],
    },
    "enterprise": {
        "id": "enterprise",
        "name": "Enterprise",
        "tagline": "Multi-tenant deployments with white-label DNS.",
        "price_monthly": None,
        "price_yearly": None,
        "max_networks": 1000,
        "features": [
            "Multi-tenant network management",
            "White-label configuration",
            "API integration",
            "Enterprise support",
        ],
    },
}

PLAN_ORDER = ["free", "home", "school", "enterprise"]


def plan_by_id(plan_id: str) -> dict | None:
    return PLANS.get(plan_id)


def price_for(plan_id: str, interval: str) -> float | None:
    plan = PLANS.get(plan_id)
    if not plan:
        return None
    return plan["price_monthly"] if interval == "monthly" else plan["price_yearly"]
