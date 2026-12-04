"""Network, DNS identity and verification tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core import rate_limit
from app.core.config import settings
from app.main import app
from app.store import set_store
from app.store.memory import MemoryStore

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_state():
    set_store(MemoryStore())
    rate_limit.limiter.reset()
    original = settings.expose_dev_tokens
    settings.expose_dev_tokens = True
    yield
    settings.expose_dev_tokens = original


def make_user(email: str = "owner@example.com") -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Network Owner",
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


def create_network(user: dict, **overrides) -> dict:
    payload = {
        "name": "Home network",
        "type": "home",
        "timezone": "Asia/Dhaka",
        "router_vendor": "tp-link",
        "router_model": "Archer AX55",
        **overrides,
    }
    response = client.post("/api/v1/networks", json=payload, headers=headers(user))
    assert response.status_code == 201, response.text
    return response.json()


def test_create_network_generates_dns_identity():
    user = make_user()
    network = create_network(user)

    assert network["name"] == "Home network"
    assert network["status"] == "not_connected"
    assert network["enforcement"] == "dns"
    assert network["router"]["vendor"] == "tp-link"
    assert network["router"]["label"] == "TP-Link"

    dns = network["dns"]
    assert dns["key"].startswith("net_")
    assert dns["primary"] == settings.resolver_ipv4
    assert dns["doh_url"].endswith(f"/dns-query/{dns['key']}")
    assert dns["canary"].endswith(f".{settings.resolver_doh_host}")
    assert ":" in dns["ipv6_primary"]

    verification = network["verification"]
    assert verification["state"] == "not_started"
    assert verification["checks"] == []


def test_upstream_router_sets_encrypted_dns_enforcement():
    user = make_user()
    network = create_network(user, router_vendor="mikrotik", router_model="hAP ax3")
    assert network["enforcement"] == "doh"
    assert network["router"]["label"] == "MikroTik"


def test_free_plan_allows_one_network():
    user = make_user()
    create_network(user)

    second = client.post(
        "/api/v1/networks",
        json={
            "name": "Second home",
            "type": "home",
            "timezone": "Asia/Dhaka",
            "router_vendor": "tenda",
        },
        headers=headers(user),
    )
    assert second.status_code == 403
    error = second.json()["error"]
    assert error["code"] == "PLAN_LIMIT_REACHED"
    assert error["details"]["limit"] == 1


def test_networks_are_scoped_to_their_owner():
    owner = make_user("owner@example.com")
    network = create_network(owner)

    stranger = make_user("stranger@example.com")
    assert (
        client.get(f"/api/v1/networks/{network['id']}", headers=headers(stranger)).status_code
        == 404
    )
    assert (
        client.delete(f"/api/v1/networks/{network['id']}", headers=headers(stranger)).status_code
        == 404
    )
    # The owner still sees exactly one network.
    listed = client.get("/api/v1/networks", headers=headers(owner)).json()
    assert len(listed) == 1


def test_verification_flow_from_pending_to_connected():
    user = make_user()
    network = create_network(user)
    network_id = network["id"]

    started = client.post(f"/api/v1/networks/{network_id}/verify", headers=headers(user))
    assert started.status_code == 200
    body = started.json()
    assert body["status"] == "pending"
    assert body["verification"]["state"] == "pending"
    assert [check["id"] for check in body["verification"]["checks"]] == [
        "canary",
        "ipv4",
        "ipv6",
        "doh",
    ]

    simulated = client.post(
        f"/api/v1/networks/{network_id}/verify/simulate", headers=headers(user)
    )
    assert simulated.status_code == 200
    result = simulated.json()
    assert result["status"] == "connected"
    assert result["verification"]["state"] == "verified"
    assert result["verification"]["verified_at"] is not None
    assert result["verification"]["checks"][0]["state"] == "passed"

    detail = client.get(
        f"/api/v1/networks/{network_id}/verification", headers=headers(user)
    ).json()["data"]
    assert detail["status"] == "connected"


def test_simulate_is_disabled_outside_development():
    user = make_user()
    network = create_network(user)
    settings.expose_dev_tokens = False

    response = client.post(
        f"/api/v1/networks/{network['id']}/verify/simulate", headers=headers(user)
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "DEV_ONLY"


def test_update_and_delete_network():
    user = make_user()
    network = create_network(user)
    network_id = network["id"]

    updated = client.patch(
        f"/api/v1/networks/{network_id}",
        json={"name": "Flat 4B", "settings": {"safesearch": False, "block_doh": True, "logging_days": 3}},
        headers=headers(user),
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["name"] == "Flat 4B"
    assert body["settings"]["safesearch"] is False
    assert body["settings"]["logging_days"] == 3

    removed = client.delete(f"/api/v1/networks/{network_id}", headers=headers(user))
    assert removed.status_code == 204
    assert (
        client.get(f"/api/v1/networks/{network_id}", headers=headers(user)).status_code == 404
    )


def test_router_catalogue_lists_supported_vendors():
    user = make_user()
    response = client.get("/api/v1/routers", headers=headers(user))
    assert response.status_code == 200
    routers = response.json()["data"]
    ids = {router["id"] for router in routers}
    assert {"tp-link", "tenda", "netgear", "asus", "mikrotik", "openwrt", "other"} <= ids
    for router in routers:
        assert len(router["steps"]) == 6
        assert router["notes"]


def test_network_requires_authentication():
    assert client.get("/api/v1/networks").status_code == 401
    assert client.post("/api/v1/networks", json={}).status_code == 401


def test_name_validation():
    user = make_user()
    response = client.post(
        "/api/v1/networks",
        json={"name": "x", "type": "home", "timezone": "Asia/Dhaka", "router_vendor": "tp-link"},
        headers=headers(user),
    )
    assert response.status_code == 422


def test_new_network_enforces_block_doh_by_default():
    user = make_user()
    network = create_network(user)
    assert network["settings"]["block_doh"] is True
    assert network["settings"]["safesearch"] is True
