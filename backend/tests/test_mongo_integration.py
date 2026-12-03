"""Integration test against a real MongoDB.

Skipped automatically when no server is reachable at MONGO_URI. Run with:

    python -m pytest tests/test_mongo_integration.py -q
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.core import rate_limit
from app.main import app
from app.store import set_store
from app.store.memory import MemoryStore
from app.store.mongo import MongoStore

URI = "mongodb://localhost:27017"
DB = "mdefender_test"


def mongo_available() -> bool:
    try:
        MongoClient(URI, serverSelectionTimeoutMS=1200).admin.command("ping")
        return True
    except Exception:  # noqa: BLE001 - any connection failure means skip
        return False


pytestmark = pytest.mark.skipif(not mongo_available(), reason="MongoDB is not running")


@pytest.fixture
def db():
    client = MongoClient(URI)
    client.drop_database(DB)
    set_store(MongoStore(URI, DB))
    rate_limit.limiter.reset()
    yield client[DB]
    client.drop_database(DB)
    client.close()
    set_store(MemoryStore())


def test_registration_persists_and_indexes_exist(db):
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/auth/register",
            json={
                "name": "Mongo Tester",
                "email": "mongo@example.com",
                "password": "Router2026pass",
                "confirm_password": "Router2026pass",
                "accept_terms": True,
            },
        )
        assert response.status_code == 201, response.text
        body = response.json()

        user = db.users.find_one({"email": "mongo@example.com"})
        assert user is not None
        assert user["password_hash"].startswith("$argon2id")
        assert user["id"] == body["user"]["id"]

        assert db.sessions.count_documents({"user_id": user["id"]}) == 1
        assert db.tokens.count_documents({"user_id": user["id"]}) == 1

        # Unique + TTL indexes are created on startup.
        names = {index["name"] for index in db.users.list_indexes()}
        assert "email_1" in names
        token_indexes = {index["name"]: index for index in db.tokens.list_indexes()}
        assert token_indexes["expires_at_1"].get("expireAfterSeconds") == 0

        # Refresh rotates the stored hash rather than appending a plain token.
        refreshed = client.post(
            "/api/v1/auth/refresh", json={"refresh_token": body["refresh_token"]}
        )
        assert refreshed.status_code == 200
        assert db.sessions.count_documents({"user_id": user["id"]}) == 2
        revoked = db.sessions.count_documents({"user_id": user["id"], "revoked_at": {"$ne": None}})
        assert revoked == 1


def test_duplicate_email_unique_index(db):
    with TestClient(app) as client:
        payload = {
            "name": "Mongo Tester",
            "email": "mongo@example.com",
            "password": "Router2026pass",
            "confirm_password": "Router2026pass",
            "accept_terms": True,
        }
        assert client.post("/api/v1/auth/register", json=payload).status_code == 201
        rate_limit.limiter.reset()
        duplicate = client.post("/api/v1/auth/register", json=payload)
        assert duplicate.status_code == 409
        assert db.users.count_documents({"email": "mongo@example.com"}) == 1
