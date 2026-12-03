"""Devices, schedules and family mode tests."""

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


def make_user(email="devices@example.com") -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Device Tester",
            "email": email,
            "password": "Router2026pass",
            "confirm_password": "Router2026pass",
            "accept_terms": True,
        },
    )
    assert response.status_code == 201, response.text
    return {"token": response.json()["access_token"]}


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


def ingest(network: dict, events: list[dict]) -> None:
    response = client.post(
        "/api/v1/internal/events",
        json={"network_key": network["dns"]["key"], "events": events},
        headers=SECRET,
    )
    assert response.status_code == 202, response.text


def event(domain: str, ip: str, action: str = "allowed") -> dict:
    return {
        "domain": domain,
        "action": action,
        "category": None,
        "layer": "DEFAULT",
        "reason": None,
        "latency_ms": 0.2,
        "device_ip": ip,
        "qtype": "A",
    }


# ---------------------------------------------------------------- devices
def test_devices_are_inferred_from_events():
    user = make_user()
    network = make_network(user)
    ingest(
        network,
        [
            event("a.example", "192.168.0.10"),
            event("b.example", "192.168.0.10", "blocked"),
            event("c.example", "192.168.0.11"),
        ],
    )

    devices = client.get(
        f"/api/v1/networks/{network['id']}/devices", headers=headers(user)
    ).json()
    assert len(devices) == 2
    by_ip = {device["ip"]: device for device in devices}
    assert by_ip["192.168.0.10"]["query_count"] == 2
    assert by_ip["192.168.0.10"]["blocked_count"] == 1
    assert by_ip["192.168.0.10"]["source"] == "dns"
    assert by_ip["192.168.0.11"]["query_count"] == 1


def test_device_can_be_renamed_and_grouped():
    user = make_user()
    network = make_network(user)
    ingest(network, [event("a.example", "192.168.0.20")])
    device = client.get(
        f"/api/v1/networks/{network['id']}/devices", headers=headers(user)
    ).json()[0]

    updated = client.patch(
        f"/api/v1/networks/{network['id']}/devices/{device['id']}",
        json={"name": "Kids tablet", "type": "tablet", "group": "kids"},
        headers=headers(user),
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["name"] == "Kids tablet"
    assert body["type"] == "tablet"
    assert body["group"] == "kids"


def test_devices_are_owner_scoped():
    owner = make_user("owner@example.com")
    network = make_network(owner)
    ingest(network, [event("a.example", "192.168.0.30")])

    stranger = make_user("stranger@example.com")
    assert (
        client.get(
            f"/api/v1/networks/{network['id']}/devices", headers=headers(stranger)
        ).status_code
        == 404
    )


def test_device_activity_is_filtered_by_ip():
    user = make_user()
    network = make_network(user)
    ingest(
        network,
        [
            event("mine.example", "192.168.0.40"),
            event("other.example", "192.168.0.41"),
        ],
    )
    device = next(
        item
        for item in client.get(
            f"/api/v1/networks/{network['id']}/devices", headers=headers(user)
        ).json()
        if item["ip"] == "192.168.0.40"
    )

    activity = client.get(
        f"/api/v1/networks/{network['id']}/devices/{device['id']}/activity",
        headers=headers(user),
    ).json()
    assert len(activity["events"]) == 1
    assert activity["events"][0]["domain"] == "mine.example"


# ---------------------------------------------------------------- schedules
def test_schedule_crud_and_snapshot_inclusion():
    user = make_user()
    network = make_network(user)
    base = f"/api/v1/networks/{network['id']}/schedules"

    created = client.post(
        base,
        json={
            "name": "Bedtime",
            "action": "pause",
            "categories": [],
            "start": "22:00",
            "end": "06:00",
            "days": [0, 1, 2, 3, 4],
        },
        headers=headers(user),
    )
    assert created.status_code == 201, created.text
    schedule = created.json()
    assert schedule["action"] == "pause"

    listed = client.get(base, headers=headers(user)).json()
    assert len(listed) == 1

    snapshot = client.get(
        f"/api/v1/internal/snapshot/{network['dns']['key']}", headers=SECRET
    ).json()
    assert snapshot["timezone"] == "Asia/Dhaka"
    assert len(snapshot["schedules"]) == 1
    assert snapshot["schedules"][0]["start"] == "22:00"

    toggled = client.patch(
        f"{base}/{schedule['id']}", json={"enabled": False}, headers=headers(user)
    )
    assert toggled.status_code == 200
    snapshot = client.get(
        f"/api/v1/internal/snapshot/{network['dns']['key']}", headers=SECRET
    ).json()
    assert snapshot["schedules"] == []

    removed = client.delete(f"{base}/{schedule['id']}", headers=headers(user))
    assert removed.status_code == 204
    assert client.get(base, headers=headers(user)).json() == []


def test_schedule_validation():
    user = make_user()
    network = make_network(user)
    base = f"/api/v1/networks/{network['id']}/schedules"

    bad_time = client.post(
        base,
        json={"name": "Late", "start": "25:00", "end": "06:00", "days": [0]},
        headers=headers(user),
    )
    assert bad_time.status_code == 422

    no_days = client.post(
        base,
        json={"name": "None", "start": "22:00", "end": "06:00", "days": []},
        headers=headers(user),
    )
    assert no_days.status_code == 422


# ---------------------------------------------------------------- family
def test_family_mode_updates_categories_and_snapshot():
    user = make_user()
    network = make_network(user)
    url = f"/api/v1/networks/{network['id']}/family"

    strict = client.put(url, json={"mode": "strict"}, headers=headers(user))
    assert strict.status_code == 200
    assert strict.json()["categories"]["social"] is True

    snapshot = client.get(
        f"/api/v1/internal/snapshot/{network['dns']['key']}", headers=SECRET
    ).json()
    assert snapshot["categories"]["social"] is True

    off = client.put(url, json={"mode": "off"}, headers=headers(user))
    assert off.json()["categories"]["adult"] is False

    state = client.get(url, headers=headers(user)).json()
    assert state["mode"] == "off"

    # Changing categories manually marks the mode as custom.
    client.patch(
        f"/api/v1/networks/{network['id']}/categories",
        json={"categories": {"social": True}},
        headers=headers(user),
    )
    assert client.get(url, headers=headers(user)).json()["mode"] == "custom"


def test_paused_device_propagates_to_resolver_snapshot():
    user = make_user("pause_device@example.com")
    network = make_network(user)

    # Ingest event from kid's tablet to discover device
    ingest(network, [{"domain": "youtube.com", "action": "allowed", "layer": "L1_TRUSTED", "device_ip": "192.168.1.150"}])

    devices = client.get(f"/api/v1/networks/{network['id']}/devices", headers=headers(user)).json()
    assert len(devices) == 1
    device_id = devices[0]["id"]

    # Pause device
    paused = client.patch(
        f"/api/v1/networks/{network['id']}/devices/{device_id}",
        headers=headers(user),
        json={"paused": True},
    )
    assert paused.status_code == 200
    assert paused.json()["paused"] is True

    # Verify snapshot now contains the paused device IP
    snap = client.get(f"/api/v1/internal/snapshot/{network['dns']['key']}", headers=SECRET).json()
    assert "192.168.1.150" in snap["paused_devices"]

