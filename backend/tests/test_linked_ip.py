"""Security and multi-tenant tests for Linked-IP & DDNS authorization."""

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


def make_verified_user(email: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "name": email.split("@")[0],
            "email": email,
            "password": "StrongPass2026!",
            "confirm_password": "StrongPass2026!",
            "accept_terms": True,
        },
    )
    assert res.status_code == 201, res.text
    body = res.json()
    token = body["access_token"]
    vtoken = body["dev_verification_url"].split("token=")[-1]
    assert (
        client.post(
            "/api/v1/auth/verify-email",
            json={"token": vtoken},
            headers={"Authorization": f"Bearer {token}"},
        ).status_code
        == 200
    )
    return {"token": token, "headers": {"Authorization": f"Bearer {token}"}}


def create_net(user: dict, name: str) -> dict:
    res = client.post(
        "/api/v1/networks",
        json={"name": name, "type": "home", "router_vendor": "tplink"},
        headers=user["headers"],
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_link_ip_prevents_hijack_conflict_between_users():
    alice = make_verified_user("alice@example.com")
    bob = make_verified_user("bob@example.com")
    net_a = create_net(alice, "Alice Home")
    net_b = create_net(bob, "Bob Office")

    # Alice links her authentic IP via trusted Nginx X-Real-IP
    linked = client.post(
        f"/api/v1/networks/{net_a['id']}/link-ip",
        headers={**alice["headers"], "X-Real-IP": "103.120.10.50"},
    )
    assert linked.status_code == 200, linked.text
    assert linked.json()["linked_ip"] == "103.120.10.50"

    # Bob cannot hijack or overwrite Alice's active linked IP
    hijack = client.post(
        f"/api/v1/networks/{net_b['id']}/link-ip",
        headers={**bob["headers"], "X-Real-IP": "103.120.10.50"},
    )
    assert hijack.status_code == 409
    assert hijack.json()["error"]["code"] == "IP_ALREADY_LINKED"

    # Internal resolver endpoint returns Alice's exact network key for 103.120.10.50
    snap = client.get(
        "/api/v1/internal/snapshot-by-ip/103.120.10.50",
        headers={"X-Resolver-Secret": settings.resolver_secret},
    )
    assert snap.status_code == 200
    assert snap.json()["key"] == net_a["dns"]["key"]

    # Unknown / unregistered IP returns 404
    missing = client.get(
        "/api/v1/internal/snapshot-by-ip/45.67.89.10",
        headers={"X-Resolver-Secret": settings.resolver_secret},
    )
    assert missing.status_code == 404

    # Alice unlinks, then Bob can cleanly link it if reassigned by ISP
    unlinked = client.delete(
        f"/api/v1/networks/{net_a['id']}/link-ip",
        headers=alice["headers"],
    )
    assert unlinked.status_code == 200
    assert unlinked.json()["linked_ip"] is None

    now_ok = client.post(
        f"/api/v1/networks/{net_b['id']}/link-ip",
        headers={**bob["headers"], "X-Real-IP": "103.120.10.50"},
    )
    assert now_ok.status_code == 200


def test_ddns_token_updates_ip_and_rotation_revokes_old_token():
    alice = make_verified_user("ddns@example.com")
    net = create_net(alice, "Router DDNS")
    assert net["ddns_url"] and "/api/v1/ddns/lnk_" in net["ddns_url"]
    old_token = net["ddns_url"].split("/ddns/")[-1]

    # Router calls DDNS webhook after ISP changes dynamic IP
    upd = client.get(
        f"/api/v1/ddns/{old_token}",
        headers={"X-Real-IP": "202.4.96.15"},
    )
    assert upd.status_code == 200, upd.text
    assert upd.json()["data"]["linked_ip"] == "202.4.96.15"

    # Spoofed leftmost X-Forwarded-For IP cannot override rightmost real client IP
    upd_spoof = client.get(
        f"/api/v1/ddns/{old_token}",
        headers={"X-Forwarded-For": "8.8.8.8, 202.4.96.99"},
    )
    assert upd_spoof.status_code == 200
    assert upd_spoof.json()["data"]["linked_ip"] == "202.4.96.99"

    # Rotating token immediately invalidates the old URL
    rot = client.post(
        f"/api/v1/networks/{net['id']}/link-token/rotate",
        headers=alice["headers"],
    )
    assert rot.status_code == 200
    new_token = rot.json()["ddns_url"].split("/ddns/")[-1]
    assert new_token != old_token

    revoked = client.get(
        f"/api/v1/ddns/{old_token}",
        headers={"X-Real-IP": "1.2.3.4"},
    )
    assert revoked.status_code == 401
