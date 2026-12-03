"""Notifications, engine inspector and performance tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core import rate_limit
from app.core.config import settings
from app.main import app
from app.services import engine_client
from app.store import set_store
from app.store.memory import MemoryStore

client = TestClient(app)
SECRET = {"X-Resolver-Secret": settings.resolver_secret}


@pytest.fixture(autouse=True)
def clean_state():
    set_store(MemoryStore())
    rate_limit.limiter.reset()
    yield


def make_user(email="observe@example.com") -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Observer",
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


def make_network(user: dict) -> dict:
    response = client.post(
        "/api/v1/networks",
        json={"name": "Home", "type": "home", "timezone": "Asia/Dhaka", "router_vendor": "tp-link"},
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


def event(domain: str, action: str, layer: str, category=None, latency=0.5):
    return {
        "domain": domain,
        "action": action,
        "category": category,
        "layer": layer,
        "reason": "test",
        "latency_ms": latency,
        "device_ip": "192.168.0.10",
        "qtype": "A",
    }


# ---------------------------------------------------------------- notifications
def test_verification_and_threat_notifications():
    user = make_user()
    network = make_network(user)
    ingest(
        network,
        [
            event(f"verify.{network['dns']['key']}.mdefenderroute.com", "blocked", "L0_CANARY", "canary", 0.1),
            event("evil.example", "blocked", "L2_SIGNATURE", "malware", 0.2),
            event("google.com", "rewritten", "L5_SAFESEARCH", "safesearch", 0.3),
        ],
    )

    payload = client.get("/api/v1/notifications", headers=headers(user)).json()
    titles = [item["title"] for item in payload["items"]]
    assert any("verified" in title.lower() for title in titles)
    assert any("Malware" in title for title in titles)
    assert payload["unread"] == 2

    # A second malware block on the same day must not create another notification.
    ingest(network, [event("evil2.example", "blocked", "L2_SIGNATURE", "malware", 0.2)])
    again = client.get("/api/v1/notifications", headers=headers(user)).json()
    assert sum(1 for item in again["items"] if "Malware" in item["title"]) == 1


def test_mark_notifications_read():
    user = make_user()
    network = make_network(user)
    ingest(
        network,
        [
            event(f"verify.{network['dns']['key']}.mdefenderroute.com", "blocked", "L0_CANARY", "canary"),
        ],
    )

    items = client.get("/api/v1/notifications", headers=headers(user)).json()["items"]
    assert items

    response = client.post(
        f"/api/v1/notifications/{items[0]['id']}/read", headers=headers(user)
    )
    assert response.status_code == 204
    assert client.get("/api/v1/notifications", headers=headers(user)).json()["unread"] == 0

    ingest(network, [event("evil.example", "blocked", "L2_SIGNATURE", "phishing")])
    assert client.get("/api/v1/notifications", headers=headers(user)).json()["unread"] == 1

    cleared = client.post("/api/v1/notifications/read-all", headers=headers(user))
    assert cleared.status_code == 200
    assert client.get("/api/v1/notifications", headers=headers(user)).json()["unread"] == 0


def test_notifications_are_scoped_to_the_user():
    owner = make_user("owner@example.com")
    network = make_network(owner)
    ingest(network, [event("evil.example", "blocked", "L2_SIGNATURE", "malware")])

    stranger = make_user("stranger@example.com")
    assert client.get("/api/v1/notifications", headers=headers(stranger)).json()["items"] == []


# ---------------------------------------------------------------- engine
def test_engine_overview_groups_layers():
    user = make_user()
    network = make_network(user)
    ingest(
        network,
        [
            event("a.example", "blocked", "L2_SIGNATURE", "malware"),
            event("b.example", "blocked", "L2_SIGNATURE", "adult"),
            event("c.example", "blocked", "L3_PATTERN", "betting"),
            event("d.example", "allowed", "L1_TRUSTED", "trusted"),
            event("e.example", "allowed", "DEFAULT"),
            event("f.example", "rewritten", "L5_SAFESEARCH", "safesearch"),
        ],
    )

    payload = client.get(
        f"/api/v1/networks/{network['id']}/engine", headers=headers(user)
    ).json()

    layers = {layer["id"]: layer for layer in payload["layers"]}
    assert set(layers) == {"L0", "L1", "L2", "L3", "L4", "L5"}
    assert layers["L2"]["count"] == 2
    assert layers["L2"]["blocked"] == 2
    assert layers["L3"]["count"] == 1
    assert layers["L5"]["count"] == 1
    assert layers["L0"]["status"] == "idle"
    assert payload["config"]["categories_enabled"] == 9
    # Health depends on whether a resolver happens to be running; the shape is what matters.
    assert "reachable" in payload["engine"]
    assert len(payload["recent_blocks"]) == 3


def test_engine_inspect_proxies_to_resolver(monkeypatch):
    user = make_user()
    network = make_network(user)

    async def fake_inspect(key: str, domain: str) -> dict:
        assert key == network["dns"]["key"]
        return {
            "domain": domain,
            "action": "blocked",
            "layer": "L2_SIGNATURE",
            "reason": "Signature match: pornhub.com",
            "category": "adult",
            "latency_ms": 0.12,
            "rewritten_domain": None,
        }

    monkeypatch.setattr(engine_client, "inspect", fake_inspect)

    response = client.post(
        f"/api/v1/networks/{network['id']}/engine/inspect",
        json={"domain": "www.pornhub.com."},
        headers=headers(user),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["action"] == "blocked"
    assert body["category"] == "adult"
    assert "Blocked at L2_SIGNATURE" in body["explanation"]


def test_engine_inspect_handles_unreachable_resolver(monkeypatch):
    user = make_user()
    network = make_network(user)

    async def unavailable(key: str, domain: str):
        return None

    monkeypatch.setattr(engine_client, "inspect", unavailable)

    response = client.post(
        f"/api/v1/networks/{network['id']}/engine/inspect",
        json={"domain": "example.com"},
        headers=headers(user),
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "ENGINE_UNAVAILABLE"


def test_inspect_validates_domain():
    user = make_user()
    network = make_network(user)
    response = client.post(
        f"/api/v1/networks/{network['id']}/engine/inspect",
        json={"domain": "not a domain"},
        headers=headers(user),
    )
    assert response.status_code == 400


# ---------------------------------------------------------------- performance
def test_performance_percentiles_and_ratio(monkeypatch):
    user = make_user()
    network = make_network(user)

    async def no_engine():
        return None

    monkeypatch.setattr(engine_client, "health", no_engine)

    ingest(
        network,
        [
            event("a.example", "blocked", "L2_SIGNATURE", "malware", 0.2),
            event("b.example", "allowed", "DEFAULT", None, 0.4),
            event("c.example", "allowed", "DEFAULT", None, 0.6),
            event("d.example", "blocked", "L3_PATTERN", "betting", 2.0),
        ],
    )

    payload = client.get(
        f"/api/v1/networks/{network['id']}/performance?range=24h", headers=headers(user)
    ).json()

    assert payload["queries"] == 4
    assert payload["blocked"] == 2
    assert payload["blocked_ratio"] == 0.5
    assert payload["p50_latency_ms"] is not None
    assert payload["p95_latency_ms"] is not None
    assert payload["max_latency_ms"] == 2.0
    assert payload["engine"]["reachable"] is False
    assert "Measured from resolver" in payload["note"]
