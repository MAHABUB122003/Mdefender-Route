"""Tests for multi-network bulk DNS event ingestion."""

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


def _create_user_and_network(email: str, name: str) -> tuple[dict, dict]:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": name,
            "email": email,
            "password": "StrongPass2026!",
            "confirm_password": "StrongPass2026!",
            "accept_terms": True,
        },
    )
    assert reg.status_code == 201, reg.text
    token = reg.json()["access_token"]
    vtoken = reg.json()["dev_verification_url"].split("token=")[-1]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.post("/api/v1/auth/verify-email", json={"token": vtoken}, headers=headers).status_code == 200

    net = client.post(
        "/api/v1/networks",
        json={"name": name, "type": "home", "router_vendor": "mikrotik"},
        headers=headers,
    )
    assert net.status_code == 201, net.text
    return headers, net.json()


def test_bulk_event_ingestion_requires_secret_and_isolates_tenants():
    h1, n1 = _create_user_and_network("u1@example.com", "User 1 Router")
    h2, n2 = _create_user_and_network("u2@example.com", "User 2 Router")

    payload = {
        "batches": [
            {
                "network_key": n1["dns"]["key"],
                "events": [
                    {"domain": "jetbuzz.com", "action": "blocked", "category": "betting", "layer": "L2_SIGNATURE", "device_ip": "10.0.0.10"}
                ],
            },
            {
                "network_key": n2["dns"]["key"],
                "events": [
                    {"domain": "github.com", "action": "allowed", "category": "trusted", "layer": "L1_TRUSTED", "device_ip": "10.0.0.20"}
                ],
            },
            {
                "network_key": "default",
                "events": [
                    {"domain": "example.org", "action": "allowed", "layer": "DEFAULT"}
                ],
            },
        ]
    }

    unauth = client.post("/api/v1/internal/events/bulk", json=payload)
    assert unauth.status_code == 401

    ok = client.post(
        "/api/v1/internal/events/bulk",
        json=payload,
        headers={"X-Resolver-Secret": settings.resolver_secret},
    )
    assert ok.status_code == 202, ok.text
    assert ok.json() == {"accepted": 3, "networks": 2}

    ev1 = client.get(f"/api/v1/networks/{n1['id']}/events", headers=h1).json()["items"]
    ev2 = client.get(f"/api/v1/networks/{n2['id']}/events", headers=h2).json()["items"]
    assert [e["domain"] for e in ev1] == ["jetbuzz.com"]
    assert [e["domain"] for e in ev2] == ["github.com"]
