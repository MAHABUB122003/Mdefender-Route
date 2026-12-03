"""Authentication flow tests. Run with: python -m pytest tests -q"""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from app.api.v1 import auth as auth_routes
from app.core import rate_limit
from app.core.config import settings
from app.core.security import _totp_code
from app.main import app
from app.services import auth as auth_service
from app.services.email import email_service
from app.store import set_store
from app.store.memory import MemoryStore

client = TestClient(app)

VALID = {
    "name": "Rehana Ahmed",
    "email": "rehana@example.com",
    "password": "Router2026pass",
    "confirm_password": "Router2026pass",
    "accept_terms": True,
}


@pytest.fixture(autouse=True)
def clean_state():
    set_store(MemoryStore())
    rate_limit.limiter.reset()
    original = settings.expose_dev_tokens
    settings.expose_dev_tokens = True
    yield
    settings.expose_dev_tokens = original


def register(email: str = "rehana@example.com", **overrides) -> dict:
    payload = {**VALID, "email": email, **overrides}
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------- registration
def test_register_returns_tokens_and_user():
    body = register()
    assert body["user"]["email"] == "rehana@example.com"
    assert body["user"]["email_verified"] is False
    assert body["verification_required"] is True
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["dev_verification_url"].startswith("http")

    me = client.get("/api/v1/auth/me", headers=auth_header(body["access_token"]))
    assert me.status_code == 200
    assert me.json()["email"] == "rehana@example.com"


def test_duplicate_email_is_rejected():
    register()
    response = client.post("/api/v1/auth/register", json=VALID)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "EMAIL_TAKEN"


def test_weak_password_is_rejected_with_reasons():
    response = client.post(
        "/api/v1/auth/register",
        json={**VALID, "password": "abcdefgh", "confirm_password": "abcdefgh"},
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "WEAK_PASSWORD"
    assert error["details"]["problems"]


def test_password_mismatch_is_a_validation_error():
    response = client.post(
        "/api/v1/auth/register", json={**VALID, "confirm_password": "different1"}
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_terms_must_be_accepted():
    response = client.post("/api/v1/auth/register", json={**VALID, "accept_terms": False})
    assert response.status_code == 422


# ---------------------------------------------------------------- login
def test_login_success_and_failure():
    register()
    ok = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "Router2026pass"},
    )
    assert ok.status_code == 200
    assert ok.json()["user"]["email"] == "rehana@example.com"

    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "wrong-password"},
    )
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_unknown_email_has_same_error_as_wrong_password():
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "ghost@example.com", "password": "Router2026pass"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"


def test_account_locks_after_ten_failures():
    register()
    for _ in range(10):
        client.post(
            "/api/v1/auth/login",
            json={"email": "rehana@example.com", "password": "wrong-password"},
        )
    locked = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "Router2026pass"},
    )
    assert locked.status_code == 423
    assert locked.json()["error"]["code"] == "ACCOUNT_LOCKED"


# ---------------------------------------------------------------- email verification
def test_email_verification_marks_account_verified():
    body = register()
    token = parse_qs(urlparse(body["dev_verification_url"]).query)["token"][0]

    verified = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert verified.status_code == 200
    assert verified.json()["data"]["verified"] is True

    me = client.get("/api/v1/auth/me", headers=auth_header(body["access_token"]))
    assert me.json()["email_verified"] is True

    reused = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert reused.status_code == 400
    assert reused.json()["error"]["code"] == "INVALID_TOKEN"


def test_resend_verification_is_always_accepted():
    response = client.post(
        "/api/v1/auth/verify-email/resend", json={"email": "nobody@example.com"}
    )
    assert response.status_code == 202


# ---------------------------------------------------------------- refresh rotation
def test_refresh_rotates_and_detects_reuse():
    body = register()
    first = body["refresh_token"]

    rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": first})
    assert rotated.status_code == 200
    second = rotated.json()["refresh_token"]
    assert second != first

    reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": first})
    assert reuse.status_code == 401
    assert reuse.json()["error"]["code"] == "SESSION_REVOKED"

    # The whole family is revoked, including the rotated token.
    after = client.post("/api/v1/auth/refresh", json={"refresh_token": second})
    assert after.status_code == 401


def test_logout_revokes_access_token():
    body = register()
    headers = auth_header(body["access_token"])

    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    logout = client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": body["refresh_token"]},
        headers=headers,
    )
    assert logout.status_code == 204
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401


# ---------------------------------------------------------------- password reset
def test_password_reset_revokes_sessions(monkeypatch):
    body = register()
    captured: dict[str, str] = {}

    async def fake_reset_email(*, email: str, name: str, url: str) -> None:
        captured["url"] = url

    monkeypatch.setattr(email_service, "send_password_reset", fake_reset_email)

    forgot = client.post("/api/v1/auth/forgot-password", json={"email": "rehana@example.com"})
    assert forgot.status_code == 202
    token = parse_qs(urlparse(captured["url"]).query)["token"][0]

    reset = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "password": "NewRouter2026", "confirm_password": "NewRouter2026"},
    )
    assert reset.status_code == 200
    assert reset.json()["data"]["reset"] is True

    # Old sessions are gone.
    assert (
        client.get("/api/v1/auth/me", headers=auth_header(body["access_token"])).status_code
        == 401
    )

    old_login = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "Router2026pass"},
    )
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "NewRouter2026"},
    )
    assert new_login.status_code == 200

    # Reset tokens are single use.
    reused = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "password": "Another2026pass", "confirm_password": "Another2026pass"},
    )
    assert reused.status_code == 400


def test_forgot_password_does_not_reveal_accounts(monkeypatch):
    calls = []

    async def fake_reset_email(*, email: str, name: str, url: str) -> None:
        calls.append(email)

    monkeypatch.setattr(email_service, "send_password_reset", fake_reset_email)
    known = client.post("/api/v1/auth/forgot-password", json={"email": "rehana@example.com"})
    unknown = client.post("/api/v1/auth/forgot-password", json={"email": "ghost@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()


# ---------------------------------------------------------------- two factor
def test_enable_2fa_and_challenge():
    body = register()
    headers = auth_header(body["access_token"])

    setup = client.post("/api/v1/auth/2fa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert len(setup.json()["recovery_codes"]) == 8

    code = _totp_code(secret, int(time.time()) // 30)
    enabled = client.post("/api/v1/auth/2fa/verify", json={"code": code}, headers=headers)
    assert enabled.status_code == 200
    assert enabled.json()["data"]["enabled"] is True

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "Router2026pass"},
    )
    assert login.status_code == 200
    assert login.json()["mfa_required"] is True
    assert login.json()["access_token"] is None
    temp_token = login.json()["temp_token"]

    bad = client.post(
        "/api/v1/auth/2fa/challenge", json={"temp_token": temp_token, "code": "000000"}
    )
    assert bad.status_code == 400

    good = client.post(
        "/api/v1/auth/2fa/challenge",
        json={"temp_token": temp_token, "code": _totp_code(secret, int(time.time()) // 30)},
    )
    assert good.status_code == 200
    assert good.json()["access_token"]


# ---------------------------------------------------------------- sessions
def test_sessions_list_and_revoke():
    first = register()
    second = client.post(
        "/api/v1/auth/login",
        json={"email": "rehana@example.com", "password": "Router2026pass"},
    ).json()

    sessions = client.get("/api/v1/auth/sessions", headers=auth_header(second["access_token"]))
    assert sessions.status_code == 200
    assert len(sessions.json()) == 2
    current = [item for item in sessions.json() if item["current"]]
    assert len(current) == 1

    other = [item for item in sessions.json() if not item["current"]][0]
    removed = client.delete(f"/api/v1/auth/sessions/{other['id']}", headers=auth_header(second["access_token"]))
    assert removed.status_code == 204
    assert client.get("/api/v1/auth/me", headers=auth_header(first["access_token"])).status_code == 401


# ---------------------------------------------------------------- google
def test_google_sign_in_creates_account(monkeypatch):
    async def fake_identity(_: str) -> dict:
        return {
            "sub": "google-123",
            "email": "nabil@example.com",
            "email_verified": "true",
            "name": "Nabil Hasan",
            "picture": "https://example.com/a.png",
        }

    monkeypatch.setattr(auth_service, "_google_identity", fake_identity)
    response = client.post("/api/v1/auth/google", json={"credential": "fake-credential"})
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["email"] == "nabil@example.com"
    assert body["user"]["email_verified"] is True

    # Signing in again reuses the account rather than creating a second one.
    again = client.post("/api/v1/auth/google", json={"credential": "fake-credential"})
    assert again.status_code == 200
    assert again.json()["user"]["id"] == body["user"]["id"]


# ---------------------------------------------------------------- health
def test_health_and_protected_routes():
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers=auth_header("not-a-token")).status_code == 401
