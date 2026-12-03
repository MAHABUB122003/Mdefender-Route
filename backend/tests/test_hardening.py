"""Hardening regression tests: headers, error shape, rate limiting."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core import rate_limit
from app.main import app
from app.store import set_store
from app.store.memory import MemoryStore

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_state():
    set_store(MemoryStore())
    rate_limit.limiter.reset()
    yield


def test_security_headers_are_present():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "permissions-policy" in response.headers
    assert response.headers["cross-origin-opener-policy"] == "same-origin"
    # HSTS is only sent in production.
    assert "strict-transport-security" not in response.headers


def test_request_id_is_echoed_or_generated():
    generated = client.get("/health")
    assert len(generated.headers["x-request-id"]) >= 8

    supplied = client.get("/health", headers={"X-Request-ID": "trace-123"})
    assert supplied.headers["x-request-id"] == "trace-123"


def test_errors_use_the_standard_envelope():
    response = client.get("/api/v1/networks")
    assert response.status_code == 401
    body = response.json()
    assert set(body) == {"error"}
    assert body["error"]["code"] == "NOT_AUTHENTICATED"
    assert body["error"]["message"]


def test_validation_errors_are_fielded():
    response = client.post(
        "/api/v1/auth/register",
        json={"name": "x", "email": "not-an-email", "password": "short", "confirm_password": "short", "accept_terms": True},
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert isinstance(error["details"], list)
    assert all("field" in item and "message" in item for item in error["details"])


def test_login_rate_limit_returns_retry_after():
    for _ in range(15):
        client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@example.com", "password": "wrong-password"},
        )
    blocked = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "wrong-password"},
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "RATE_LIMITED"
    assert blocked.json()["error"]["details"]["retry_after_seconds"] >= 1


def test_internal_resolver_endpoints_reject_bad_secret():
    assert client.get("/api/v1/internal/snapshot/net_x").status_code == 401
    response = client.post(
        "/api/v1/internal/events",
        json={"network_key": "net_x", "events": [{"domain": "a.com", "action": "allowed", "layer": "DEFAULT"}]},
    )
    assert response.status_code == 401


def test_api_responses_disable_caching():
    response = client.get("/api/v1/networks")
    assert response.status_code == 401
    assert response.headers.get("cache-control") == "no-store"


def test_apps_update_rejects_malicious_or_oversized_ids():
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Sec Tester",
            "email": "sec.apps@example.com",
            "password": "Router2026!Pass",
            "confirm_password": "Router2026!Pass",
            "accept_terms": True,
        },
    ).json()
    headers = {"Authorization": f"Bearer {reg['access_token']}"}
    net = client.post(
        "/api/v1/networks",
        json={"name": "SecNet", "type": "home", "timezone": "Asia/Dhaka", "router_vendor": "tp-link"},
        headers=headers,
    ).json()

    bad_app = client.patch(
        f"/api/v1/networks/{net['id']}/apps",
        json={"apps": ["<script>alert(1)</script>"]},
        headers=headers,
    )
    assert bad_app.status_code == 422

    too_many = client.patch(
        f"/api/v1/networks/{net['id']}/apps",
        json={"apps": [f"app{i}" for i in range(60)]},
        headers=headers,
    )
    assert too_many.status_code == 422


def test_untrusted_proxy_cannot_spoof_x_forwarded_for():
    from app.core.config import settings

    original = settings.trusted_proxies
    settings.trusted_proxies = "127.0.0.1"
    try:
        for i in range(30):
            client.post(
                "/api/v1/auth/login",
                json={"email": f"user{i}@example.com", "password": "wrong-password"},
                headers={"X-Forwarded-For": f"10.0.0.{i + 1}"},
            )
        blocked = client.post(
            "/api/v1/auth/login",
            json={"email": "user99@example.com", "password": "wrong-password"},
            headers={"X-Forwarded-For": "10.0.0.250"},
        )
        assert blocked.status_code == 429
    finally:
        settings.trusted_proxies = original
