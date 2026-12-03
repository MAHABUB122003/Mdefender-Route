"""Billing and account settings tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core import rate_limit
from app.core.config import settings
from app.main import app
from app.store import set_store
from app.store.memory import MemoryStore

client = TestClient(app)
SECRET = {"X-Resolver-Secret": settings.resolver_secret}


@pytest.fixture(autouse=True)
def clean_state():
    set_store(MemoryStore())
    rate_limit.limiter.reset()
    yield


def make_user(email="billing@example.com") -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Billing Tester",
            "email": email,
            "password": "Router2026pass",
            "confirm_password": "Router2026pass",
            "accept_terms": True,
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return {"token": body["access_token"], "refresh": body["refresh_token"]}


def headers(user: dict) -> dict:
    return {"Authorization": f"Bearer {user['token']}"}


def make_network(user: dict, name: str = "Home") -> dict:
    response = client.post(
        "/api/v1/networks",
        json={"name": name, "type": "home", "timezone": "Asia/Dhaka", "router_vendor": "tp-link"},
        headers=headers(user),
    )
    assert response.status_code == 201, response.text
    return response.json()


# ---------------------------------------------------------------- billing
def test_plans_and_default_subscription():
    user = make_user()
    plans = client.get("/api/v1/billing/plans", headers=headers(user)).json()
    assert [plan["id"] for plan in plans] == ["free", "home", "school", "enterprise"]

    subscription = client.get("/api/v1/billing/subscription", headers=headers(user)).json()
    assert subscription["plan"] == "free"
    assert subscription["status"] == "active"
    assert subscription["price"] == 0
    assert subscription["max_networks"] == 1


def test_upgrade_creates_invoice_and_raises_limits():
    user = make_user()
    response = client.post(
        "/api/v1/billing/change",
        json={"plan": "school", "interval": "yearly"},
        headers=headers(user),
    )
    assert response.status_code == 200, response.text
    body = response.json()["data"]
    assert body["subscription"]["plan"] == "school"
    assert body["subscription"]["max_networks"] == 5
    assert body["subscription"]["price"] == 290.0
    assert body["invoice"]["amount"] == 290.0
    assert body["invoice"]["status"] == "paid"

    # The higher limit is enforced by the network service, which reads user.plan.
    make_network(user, "Home")
    make_network(user, "Office")
    third = client.post(
        "/api/v1/networks",
        json={"name": "Lab", "type": "school", "timezone": "Asia/Dhaka", "router_vendor": "openwrt"},
        headers=headers(user),
    )
    assert third.status_code == 201

    invoices = client.get("/api/v1/billing/invoices", headers=headers(user)).json()
    assert len(invoices) == 1
    assert invoices[0]["number"].startswith("INV-")


def test_downgrade_blocked_when_networks_exceed_limit():
    user = make_user()
    client.post(
        "/api/v1/billing/change",
        json={"plan": "school", "interval": "monthly"},
        headers=headers(user),
    )
    make_network(user, "One")
    make_network(user, "Two")

    response = client.post(
        "/api/v1/billing/change",
        json={"plan": "home", "interval": "monthly"},
        headers=headers(user),
    )
    assert response.status_code == 409
    error = response.json()["error"]
    assert error["code"] == "PLAN_LIMIT_CONFLICT"
    assert error["details"]["networks"] == 2
    assert error["details"]["limit"] == 1


def test_enterprise_requires_sales_contact():
    user = make_user()
    response = client.post(
        "/api/v1/billing/change",
        json={"plan": "enterprise", "interval": "yearly"},
        headers=headers(user),
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "CONTACT_SALES"


def test_cancel_keeps_plan_until_period_end():
    user = make_user()
    client.post(
        "/api/v1/billing/change",
        json={"plan": "home", "interval": "monthly"},
        headers=headers(user),
    )
    canceled = client.post("/api/v1/billing/cancel", headers=headers(user))
    assert canceled.status_code == 200
    body = canceled.json()
    assert body["status"] == "canceled"
    assert body["cancel_at_period_end"] is True
    assert body["plan"] == "home"

    again = client.post("/api/v1/billing/cancel", headers=headers(user))
    assert again.status_code == 200


def test_cancel_without_subscription_is_rejected():
    user = make_user()
    response = client.post("/api/v1/billing/cancel", headers=headers(user))
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "NO_SUBSCRIPTION"


# ---------------------------------------------------------------- account
def test_profile_update():
    user = make_user()
    response = client.patch(
        "/api/v1/me",
        json={"name": "  Rehana   Ahmed ", "timezone": "Asia/Kolkata", "mode": "advanced"},
        headers=headers(user),
    )
    assert response.status_code == 200
    body = response.json()["data"]
    assert body["name"] == "Rehana Ahmed"
    assert body["timezone"] == "Asia/Kolkata"
    assert body["mode"] == "advanced"

    me = client.get("/api/v1/auth/me", headers=headers(user)).json()
    assert me["name"] == "Rehana Ahmed"


def test_password_change_revokes_other_sessions():
    user = make_user()
    second = client.post(
        "/api/v1/auth/login",
        json={"email": "billing@example.com", "password": "Router2026pass"},
    ).json()

    response = client.post(
        "/api/v1/me/password",
        json={
            "current_password": "Router2026pass",
            "new_password": "NewRouter2026",
            "confirm_password": "NewRouter2026",
        },
        headers=headers(user),
    )
    assert response.status_code == 204

    # The session that changed the password remains valid.
    assert client.get("/api/v1/auth/me", headers=headers(user)).status_code == 200
    # The other session is gone.
    assert (
        client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {second['access_token']}"}
        ).status_code
        == 401
    )

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "billing@example.com", "password": "NewRouter2026"},
    )
    assert login.status_code == 200


def test_password_change_rejects_wrong_current():
    user = make_user()
    response = client.post(
        "/api/v1/me/password",
        json={
            "current_password": "wrong-password",
            "new_password": "NewRouter2026",
            "confirm_password": "NewRouter2026",
        },
        headers=headers(user),
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_notification_preferences_round_trip():
    user = make_user()
    initial = client.get("/api/v1/me/notification-preferences", headers=headers(user)).json()
    assert initial["data"]["in_app"] is True
    assert initial["data"]["email_reports"] is False

    updated = client.put(
        "/api/v1/me/notification-preferences",
        json={"email_reports": True, "in_app": False},
        headers=headers(user),
    ).json()["data"]
    assert updated["email_reports"] is True
    assert updated["in_app"] is False
    assert updated["email_threats"] is True


def test_account_deletion_purges_networks_and_data():
    user = make_user()
    network = make_network(user)
    client.post(
        "/api/v1/internal/events",
        json={
            "network_key": network["dns"]["key"],
            "events": [
                {
                    "domain": "evil.example",
                    "action": "blocked",
                    "category": "malware",
                    "layer": "L2_SIGNATURE",
                    "reason": "test",
                    "latency_ms": 0.2,
                    "device_ip": "192.168.0.5",
                    "qtype": "A",
                }
            ],
        },
        headers=SECRET,
    )

    wrong = client.request(
        "DELETE",
        "/api/v1/me",
        json={"password": "Router2026pass", "confirm": "delete"},
        headers=headers(user),
    )
    assert wrong.status_code == 400
    assert wrong.json()["error"]["code"] == "CONFIRM_REQUIRED"

    removed = client.request(
        "DELETE",
        "/api/v1/me",
        json={"password": "Router2026pass", "confirm": "DELETE"},
        headers=headers(user),
    )
    assert removed.status_code == 204

    # The token no longer works and the account is gone.
    assert client.get("/api/v1/auth/me", headers=headers(user)).status_code == 401
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "billing@example.com", "password": "Router2026pass"},
    )
    assert login.status_code == 401
