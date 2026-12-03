"""Rules, categories, resolver snapshot and event ingestion tests."""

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
    original = settings.expose_dev_tokens
    settings.expose_dev_tokens = True
    yield
    settings.expose_dev_tokens = original


def make_user(email="filter@example.com") -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Filter Tester",
            "email": email,
            "password": "Router2026pass",
            "confirm_password": "Router2026pass",
            "accept_terms": True,
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return {"token": body["access_token"], "id": body["user"]["id"]}


def headers(user: dict) -> dict:
    return {"Authorization": f"Bearer {user['token']}"}


def make_network(user: dict) -> dict:
    response = client.post(
        "/api/v1/networks",
        json={
            "name": "Home",
            "type": "home",
            "timezone": "Asia/Dhaka",
            "router_vendor": "tp-link",
        },
        headers=headers(user),
    )
    assert response.status_code == 201, response.text
    return response.json()


# ---------------------------------------------------------------- rules
def test_rule_crud_and_normalisation():
    user = make_user()
    network = make_network(user)
    base = f"/api/v1/networks/{network['id']}/rules"

    created = client.post(
        base,
        json={"kind": "block", "domain": "https://www.Example.com/some/path", "note": "test"},
        headers=headers(user),
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["domain"] == "example.com"
    assert body["kind"] == "block"

    duplicate = client.post(
        base, json={"kind": "block", "domain": "example.com"}, headers=headers(user)
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "RULE_EXISTS"

    allow = client.post(
        base, json={"kind": "allow", "domain": "school.edu"}, headers=headers(user)
    )
    assert allow.status_code == 201

    listed = client.get(base, headers=headers(user)).json()
    assert len(listed) == 2
    assert {rule["domain"] for rule in listed} == {"example.com", "school.edu"}

    removed = client.delete(f"{base}/{body['id']}", headers=headers(user))
    assert removed.status_code == 204
    assert len(client.get(base, headers=headers(user)).json()) == 1


def test_invalid_domain_is_rejected():
    user = make_user()
    network = make_network(user)
    response = client.post(
        f"/api/v1/networks/{network['id']}/rules",
        json={"kind": "block", "domain": "not-a-domain"},
        headers=headers(user),
    )
    assert response.status_code == 422


def test_rules_are_owner_scoped():
    owner = make_user("owner@example.com")
    network = make_network(owner)
    stranger = make_user("stranger@example.com")

    assert (
        client.get(
            f"/api/v1/networks/{network['id']}/rules", headers=headers(stranger)
        ).status_code
        == 404
    )


# ---------------------------------------------------------------- categories
def test_categories_have_defaults_and_can_be_changed():
    user = make_user()
    network = make_network(user)
    url = f"/api/v1/networks/{network['id']}/categories"

    states = client.get(url, headers=headers(user)).json()
    assert len(states) == 13
    by_id = {state["id"]: state for state in states}
    assert by_id["adult"]["enabled"] is True
    assert by_id["social"]["enabled"] is False
    assert by_id["vpn"]["enabled"] is False

    updated = client.patch(
        url,
        json={"categories": {"social": True, "adult": False}},
        headers=headers(user),
    )
    assert updated.status_code == 200
    changed = {state["id"]: state["enabled"] for state in updated.json()}
    assert changed["social"] is True
    assert changed["adult"] is False


# ---------------------------------------------------------------- snapshot
def test_snapshot_requires_secret_and_returns_rules():
    user = make_user()
    network = make_network(user)
    key = network["dns"]["key"]

    client.post(
        f"/api/v1/networks/{network['id']}/rules",
        json={"kind": "block", "domain": "tiktok.com"},
        headers=headers(user),
    )

    unauthorised = client.get(f"/api/v1/internal/snapshot/{key}")
    assert unauthorised.status_code == 401

    snapshot = client.get(f"/api/v1/internal/snapshot/{key}", headers=SECRET)
    assert snapshot.status_code == 200
    body = snapshot.json()
    assert body["network_id"] == network["id"]
    assert body["rules"] == [{"kind": "block", "domain": "tiktok.com"}]
    assert body["categories"]["adult"] is True
    assert body["safesearch"] is True
    assert body["version"]


def test_snapshot_rejects_unknown_key():
    response = client.get("/api/v1/internal/snapshot/net_doesnotexist", headers=SECRET)
    assert response.status_code == 404


# ---------------------------------------------------------------- events
def _event(domain: str, action: str, *, layer: str = "L2_SIGNATURE", category: str | None = None):
    return {
        "domain": domain,
        "action": action,
        "category": category,
        "layer": layer,
        "reason": "test",
        "latency_ms": 0.4,
        "device_ip": "192.168.0.10",
        "qtype": "A",
    }


def test_ingest_events_verifies_network_and_fills_overview():
    user = make_user()
    network = make_network(user)
    key = network["dns"]["key"]

    batch = {
        "network_key": key,
        "events": [
            _event(f"verify.{key}.mdefenderroute.com", "rewritten", layer="L5_SAFESEARCH"),
            _event("pornhub.com", "blocked", category="adult"),
            _event("google.com", "allowed", layer="L1_ALLOWLIST"),
            _event("google.com", "allowed", layer="L1_ALLOWLIST"),
        ],
    }
    response = client.post("/api/v1/internal/events", json=batch, headers=SECRET)
    assert response.status_code == 202, response.text
    assert response.json()["accepted"] == 4

    refreshed = client.get(f"/api/v1/networks/{network['id']}", headers=headers(user)).json()
    assert refreshed["status"] == "connected"
    assert refreshed["verification"]["state"] == "verified"

    events = client.get(
        f"/api/v1/networks/{network['id']}/events", headers=headers(user)
    ).json()
    assert len(events["items"]) == 4
    assert events["items"][0]["ts"]

    overview = client.get(
        f"/api/v1/networks/{network['id']}/overview", headers=headers(user)
    ).json()
    assert overview["queries"] == 4
    assert overview["blocked"] == 1
    assert overview["allowed"] == 2
    assert overview["rewritten"] == 1
    assert overview["avg_latency_ms"] == pytest.approx(0.4)
    assert overview["top_categories"] == [{"id": "adult", "count": 1}]
    assert overview["top_blocked"] == [{"domain": "pornhub.com", "count": 1}]
    assert overview["recent"]
    assert overview["range"] == "24h"


def test_event_filters_and_pagination():
    user = make_user()
    network = make_network(user)
    key = network["dns"]["key"]

    events = [_event(f"site{i}.example", "blocked", category="malware") for i in range(5)]
    events.append(_event("good.example", "allowed"))
    client.post(
        "/api/v1/internal/events",
        json={"network_key": key, "events": events},
        headers=SECRET,
    )

    blocked = client.get(
        f"/api/v1/networks/{network['id']}/events?action=blocked", headers=headers(user)
    ).json()
    assert len(blocked["items"]) == 5

    searched = client.get(
        f"/api/v1/networks/{network['id']}/events?q=good", headers=headers(user)
    ).json()
    assert len(searched["items"]) == 1
    assert searched["items"][0]["domain"] == "good.example"

    page_one = client.get(
        f"/api/v1/networks/{network['id']}/events?limit=2", headers=headers(user)
    ).json()
    assert len(page_one["items"]) == 2
    assert page_one["next_cursor"]

    page_two = client.get(
        f"/api/v1/networks/{network['id']}/events?limit=2&before={page_one['next_cursor']}",
        headers=headers(user),
    ).json()
    assert len(page_two["items"]) == 2
    assert {item["id"] for item in page_two["items"]}.isdisjoint(
        {item["id"] for item in page_one["items"]}
    )


def test_ingest_rejects_bad_secret_and_unknown_network():
    unauthorised = client.post(
        "/api/v1/internal/events",
        json={"network_key": "net_x", "events": [_event("a.com", "allowed")]},
    )
    assert unauthorised.status_code == 401

    unknown = client.post(
        "/api/v1/internal/events",
        json={"network_key": "net_missing", "events": [_event("a.com", "allowed")]},
        headers=SECRET,
    )
    assert unknown.status_code == 202
    assert unknown.json()["accepted"] == 0


def test_blocked_apps_update_and_snapshot_sync():
    user = make_user("apps_test@example.com")
    network = make_network(user)

    # Initially empty
    initial = client.get(f"/api/v1/networks/{network['id']}/apps", headers=headers(user))
    assert initial.status_code == 200
    assert initial.json()["blocked_apps"] == []

    # Update blocked apps
    updated = client.patch(
        f"/api/v1/networks/{network['id']}/apps",
        headers=headers(user),
        json={"apps": ["tiktok", "freefire", "pubg"]},
    )
    assert updated.status_code == 200
    assert sorted(updated.json()["blocked_apps"]) == ["freefire", "pubg", "tiktok"]

    # Verify snapshot exposes blocked_apps to resolver
    key = network["dns"]["key"]
    snap = client.get(f"/api/v1/internal/snapshot/{key}", headers=SECRET)
    assert snap.status_code == 200
    assert sorted(snap.json()["blocked_apps"]) == ["freefire", "pubg", "tiktok"]

