"""MongoDB-backed store (motor). Production target."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from motor.motor_asyncio import AsyncIOMotorClient

PROJECTION = {"_id": 0}


class MongoStore:
    def __init__(self, uri: str, database: str) -> None:
        self._client = AsyncIOMotorClient(uri, tz_aware=True)
        self._db = self._client[database]

    @property
    def users(self):
        return self._db["users"]

    @property
    def sessions(self):
        return self._db["sessions"]

    @property
    def tokens(self):
        return self._db["tokens"]

    @property
    def networks(self):
        return self._db["networks"]

    @property
    def rules(self):
        return self._db["rules"]

    @property
    def events(self):
        return self._db["events"]

    @property
    def devices(self):
        return self._db["devices"]

    @property
    def schedules(self):
        return self._db["schedules"]

    @property
    def notifications(self):
        return self._db["notifications"]

    @property
    def invoices(self):
        return self._db["invoices"]

    async def connect(self) -> None:
        await self._client.admin.command("ping")
        await self.users.create_index("email", unique=True)
        await self.users.create_index("google_sub", sparse=True)
        await self.sessions.create_index("refresh_hash", unique=True)
        await self.sessions.create_index([("user_id", 1), ("created_at", -1)])
        await self.tokens.create_index("jti", unique=True)
        await self.tokens.create_index("expires_at", expireAfterSeconds=0)
        await self.networks.create_index("dns.key", unique=True)
        await self.networks.create_index([("owner_user_id", 1), ("created_at", -1)])
        await self.networks.create_index(
            "linked_ip",
            unique=True,
            partialFilterExpression={"linked_ip": {"$type": "string"}},
        )
        await self.networks.create_index(
            "link_token",
            unique=True,
            partialFilterExpression={"link_token": {"$type": "string"}},
        )
        await self.rules.create_index(
            [("network_id", 1), ("kind", 1), ("domain", 1)], unique=True
        )
        await self.events.create_index([("network_id", 1), ("ts", -1)])
        await self.events.create_index("ts", expireAfterSeconds=60 * 60 * 24 * 7)
        await self.devices.create_index([("network_id", 1), ("ip", 1)], unique=True)
        await self.devices.create_index([("network_id", 1), ("last_seen", -1)])
        await self.schedules.create_index([("network_id", 1), ("created_at", -1)])
        await self.notifications.create_index([("user_id", 1), ("created_at", -1)])
        await self.notifications.create_index("dedupe_key", unique=True, sparse=True)
        await self.notifications.create_index(
            "created_at", expireAfterSeconds=60 * 60 * 24 * 60
        )
        await self.invoices.create_index([("user_id", 1), ("created_at", -1)])
        await self.invoices.create_index("number", unique=True)

    async def close(self) -> None:
        self._client.close()

    # ------------------------------------------------------------- users
    async def create_user(self, user: dict[str, Any]) -> dict[str, Any]:
        await self.users.insert_one(dict(user))
        return dict(user)

    async def get_user(self, user_id: str) -> dict[str, Any] | None:
        return await self.users.find_one({"id": user_id}, PROJECTION)

    async def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        return await self.users.find_one({"email": email}, PROJECTION)

    async def get_user_by_google_sub(self, sub: str) -> dict[str, Any] | None:
        return await self.users.find_one({"google_sub": sub}, PROJECTION)

    async def update_user(self, user_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        await self.users.update_one({"id": user_id}, {"$set": dict(patch)})
        return await self.get_user(user_id)

    async def delete_user(self, user_id: str) -> None:
        await self.users.delete_one({"id": user_id})
        await self.sessions.delete_many({"user_id": user_id})

    # ------------------------------------------------------------- networks
    async def create_network(self, network: dict[str, Any]) -> dict[str, Any]:
        await self.networks.insert_one(dict(network))
        return dict(network)

    async def get_network(self, network_id: str) -> dict[str, Any] | None:
        return await self.networks.find_one({"id": network_id}, PROJECTION)

    async def get_network_by_key(self, key: str) -> dict[str, Any] | None:
        return await self.networks.find_one({"dns.key": key}, PROJECTION)

    async def get_network_by_linked_ip(self, ip: str) -> dict[str, Any] | None:
        return await self.networks.find_one({"linked_ip": ip}, PROJECTION)

    async def get_network_by_link_token(self, token: str) -> dict[str, Any] | None:
        return await self.networks.find_one({"link_token": token}, PROJECTION)

    async def list_networks(self, owner_user_id: str) -> list[dict[str, Any]]:
        cursor = (
            self.networks.find({"owner_user_id": owner_user_id}, PROJECTION)
            .sort("created_at", -1)
            .limit(50)
        )
        return await cursor.to_list(length=50)

    async def count_networks(self, owner_user_id: str) -> int:
        return await self.networks.count_documents({"owner_user_id": owner_user_id})

    async def update_network(self, network_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        await self.networks.update_one({"id": network_id}, {"$set": dict(patch)})
        return await self.get_network(network_id)

    async def delete_network(self, network_id: str) -> None:
        await self.networks.delete_one({"id": network_id})

    # ------------------------------------------------------------- rules
    async def create_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        await self.rules.insert_one(dict(rule))
        return dict(rule)

    async def list_rules(self, network_id: str) -> list[dict[str, Any]]:
        cursor = self.rules.find({"network_id": network_id}, PROJECTION).sort("created_at", -1)
        return await cursor.to_list(length=500)

    async def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        return await self.rules.find_one({"id": rule_id}, PROJECTION)

    async def delete_rule(self, rule_id: str) -> None:
        await self.rules.delete_one({"id": rule_id})

    # ------------------------------------------------------------- events
    async def add_events(self, events: list[dict[str, Any]]) -> None:
        if events:
            await self.events.insert_many([dict(event) for event in events])

    async def list_events(
        self,
        network_id: str,
        *,
        limit: int,
        before: str | None = None,
        action: str | None = None,
        category: str | None = None,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        filters: dict[str, Any] = {"network_id": network_id}
        if action:
            filters["action"] = action
        if category:
            filters["category"] = category
        if query:
            filters["domain"] = {"$regex": query.lower().replace(".", "\\."), "$options": "i"}

        offset = int(before) if before else 0
        cursor = (
            self.events.find(filters, PROJECTION)
            .sort([("ts", -1), ("id", -1)])
            .skip(offset)
            .limit(limit)
        )
        return await cursor.to_list(length=limit)

    async def recent_events(self, network_id: str, limit: int = 10) -> list[dict[str, Any]]:
        cursor = (
            self.events.find({"network_id": network_id}, PROJECTION)
            .sort([("ts", -1), ("id", -1)])
            .limit(limit)
        )
        return await cursor.to_list(length=limit)

    async def event_overview(self, network_id: str, since) -> dict[str, Any]:
        match = {"network_id": network_id, "ts": {"$gte": since}}

        totals_cursor = self.events.aggregate(
            [
                {"$match": match},
                {
                    "$group": {
                        "_id": "$action",
                        "count": {"$sum": 1},
                        "avg": {"$avg": "$latency_ms"},
                    }
                },
            ]
        )
        totals = {row["_id"]: row for row in await totals_cursor.to_list(length=10)}
        total = sum(row["count"] for row in totals.values())
        weighted_latency = sum(row["count"] * (row.get("avg") or 0) for row in totals.values())

        blocked = totals.get("blocked", {}).get("count", 0)
        rewritten = totals.get("rewritten", {}).get("count", 0)
        allowed = totals.get("allowed", {}).get("count", 0)

        hourly_cursor = self.events.aggregate(
            [
                {"$match": match},
                {
                    "$group": {
                        "_id": {
                            "$dateToString": {"format": "%Y-%m-%dT%H:00", "date": "$ts"}
                        },
                        "blocked": {
                            "$sum": {"$cond": [{"$eq": ["$action", "blocked"]}, 1, 0]}
                        },
                        "allowed": {
                            "$sum": {"$cond": [{"$ne": ["$action", "blocked"]}, 1, 0]}
                        },
                    }
                },
                {"$sort": {"_id": 1}},
            ]
        )
        hourly = [
            {"hour": row["_id"], "blocked": row["blocked"], "allowed": row["allowed"]}
            for row in await hourly_cursor.to_list(length=48)
        ]

        p50 = None
        p95 = None
        if total:
            percentile_cursor = self.events.aggregate(
                [
                    {"$match": match},
                    {
                        "$group": {
                            "_id": None,
                            "p50": {
                                "$percentile": {
                                    "input": "$latency_ms",
                                    "p": [0.5],
                                    "method": "approximate",
                                }
                            },
                            "p95": {
                                "$percentile": {
                                    "input": "$latency_ms",
                                    "p": [0.95],
                                    "method": "approximate",
                                }
                            },
                            "max": {"$max": "$latency_ms"},
                        }
                    },
                ]
            )
            rows = await percentile_cursor.to_list(length=1)
            if rows:
                if rows[0].get("p50"):
                    p50 = round(rows[0]["p50"][0], 3)
                if rows[0].get("p95"):
                    p95 = round(rows[0]["p95"][0], 3)
                max_latency = rows[0].get("max")
        else:
            max_latency = None

        category_cursor = self.events.aggregate(
            [
                {"$match": {**match, "action": "blocked"}},
                {"$group": {"_id": "$category", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}},
                {"$limit": 5},
            ]
        )
        top_categories = [
            {"id": row["_id"] or "unknown", "count": row["count"]}
            for row in await category_cursor.to_list(length=5)
        ]

        domain_cursor = self.events.aggregate(
            [
                {"$match": {**match, "action": "blocked"}},
                {"$group": {"_id": "$domain", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}},
                {"$limit": 5},
            ]
        )
        top_blocked = [
            {"domain": row["_id"], "count": row["count"]}
            for row in await domain_cursor.to_list(length=5)
        ]

        return {
            "queries": total,
            "allowed": allowed,
            "blocked": blocked,
            "rewritten": rewritten,
            "avg_latency_ms": round(weighted_latency / total, 3) if total else None,
            "p50_latency_ms": p50,
            "p95_latency_ms": p95,
            "max_latency_ms": round(max_latency, 3) if max_latency is not None else None,
            "hourly": hourly,
            "top_categories": top_categories,
            "top_blocked": top_blocked,
        }

    # ------------------------------------------------------------- devices
    async def upsert_device(
        self, network_id: str, ip: str, counts: dict[str, int], seen_at
    ) -> dict[str, Any]:
        from uuid import uuid4

        existing = await self.devices.find_one(
            {"network_id": network_id, "ip": ip}, PROJECTION
        )
        if existing:
            await self.devices.update_one(
                {"id": existing["id"]},
                {
                    "$set": {"last_seen": seen_at},
                    "$inc": {
                        "query_count": counts.get("queries", 0),
                        "blocked_count": counts.get("blocked", 0),
                    },
                },
            )
            return await self.get_device(existing["id"]) or existing

        device = {
            "id": uuid4().hex,
            "network_id": network_id,
            "ip": ip,
            "name": f"Device {ip}",
            "type": "other",
            "group": None,
            "source": "dns",
            "first_seen": seen_at,
            "last_seen": seen_at,
            "query_count": counts.get("queries", 0),
            "blocked_count": counts.get("blocked", 0),
            "paused": False,
        }
        await self.devices.insert_one(dict(device))
        return device

    async def list_devices(self, network_id: str) -> list[dict[str, Any]]:
        cursor = (
            self.devices.find({"network_id": network_id}, PROJECTION)
            .sort("last_seen", -1)
            .limit(500)
        )
        return await cursor.to_list(length=500)

    async def get_device(self, device_id: str) -> dict[str, Any] | None:
        return await self.devices.find_one({"id": device_id}, PROJECTION)

    async def update_device(self, device_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        await self.devices.update_one({"id": device_id}, {"$set": dict(patch)})
        return await self.get_device(device_id)

    # ------------------------------------------------------------- schedules
    async def create_schedule(self, schedule: dict[str, Any]) -> dict[str, Any]:
        await self.schedules.insert_one(dict(schedule))
        return dict(schedule)

    async def list_schedules(self, network_id: str) -> list[dict[str, Any]]:
        cursor = (
            self.schedules.find({"network_id": network_id}, PROJECTION)
            .sort("created_at", -1)
            .limit(100)
        )
        return await cursor.to_list(length=100)

    async def get_schedule(self, schedule_id: str) -> dict[str, Any] | None:
        return await self.schedules.find_one({"id": schedule_id}, PROJECTION)

    async def update_schedule(
        self, schedule_id: str, patch: dict[str, Any]
    ) -> dict[str, Any] | None:
        await self.schedules.update_one({"id": schedule_id}, {"$set": dict(patch)})
        return await self.get_schedule(schedule_id)

    async def delete_schedule(self, schedule_id: str) -> None:
        await self.schedules.delete_one({"id": schedule_id})

    # ------------------------------------------------------------- notifications
    async def layer_stats(self, network_id: str, since) -> list[dict[str, Any]]:
        match = {"network_id": network_id, "ts": {"$gte": since}}
        cursor = self.events.aggregate(
            [
                {"$match": match},
                {
                    "$group": {
                        "_id": "$layer",
                        "count": {"$sum": 1},
                        "blocked": {
                            "$sum": {"$cond": [{"$eq": ["$action", "blocked"]}, 1, 0]}
                        },
                        "avg_latency": {"$avg": "$latency_ms"},
                    }
                },
                {"$sort": {"count": -1}},
            ]
        )
        rows = await cursor.to_list(length=50)
        return [
            {
                "layer": row["_id"],
                "count": row["count"],
                "blocked": row["blocked"],
                "avg_latency_ms": round(row["avg_latency"], 3)
                if row.get("avg_latency") is not None
                else None,
            }
            for row in rows
        ]

    async def create_notification(self, notification: dict[str, Any]) -> dict[str, Any]:
        await self.notifications.insert_one(dict(notification))
        return dict(notification)

    async def list_notifications(
        self, user_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        cursor = (
            self.notifications.find({"user_id": user_id}, PROJECTION)
            .sort("created_at", -1)
            .limit(limit)
        )
        return await cursor.to_list(length=limit)

    async def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        from datetime import UTC, datetime

        result = await self.notifications.update_one(
            {"id": notification_id, "user_id": user_id, "read_at": None},
            {"$set": {"read_at": datetime.now(UTC)}},
        )
        return result.modified_count == 1

    async def mark_all_notifications_read(self, user_id: str) -> int:
        from datetime import UTC, datetime

        result = await self.notifications.update_many(
            {"user_id": user_id, "read_at": None},
            {"$set": {"read_at": datetime.now(UTC)}},
        )
        return result.modified_count

    async def count_unread_notifications(self, user_id: str) -> int:
        return await self.notifications.count_documents(
            {"user_id": user_id, "read_at": None}
        )

    async def find_notification(self, dedupe_key: str) -> dict[str, Any] | None:
        return await self.notifications.find_one({"dedupe_key": dedupe_key}, PROJECTION)

    # ------------------------------------------------------------- billing
    async def create_invoice(self, invoice: dict[str, Any]) -> dict[str, Any]:
        await self.invoices.insert_one(dict(invoice))
        return dict(invoice)

    async def list_invoices(self, user_id: str) -> list[dict[str, Any]]:
        cursor = (
            self.invoices.find({"user_id": user_id}, PROJECTION)
            .sort("created_at", -1)
            .limit(100)
        )
        return await cursor.to_list(length=100)

    # ------------------------------------------------------------- lifecycle
    async def purge_network(self, network_id: str) -> None:
        await self.networks.delete_one({"id": network_id})
        await self.rules.delete_many({"network_id": network_id})
        await self.schedules.delete_many({"network_id": network_id})
        await self.devices.delete_many({"network_id": network_id})
        await self.events.delete_many({"network_id": network_id})

    async def delete_notifications_for_user(self, user_id: str) -> None:
        await self.notifications.delete_many({"user_id": user_id})

    # ------------------------------------------------------------- sessions
    async def create_session(self, session: dict[str, Any]) -> dict[str, Any]:
        await self.sessions.insert_one(dict(session))
        return dict(session)

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        return await self.sessions.find_one({"id": session_id}, PROJECTION)

    async def get_session_by_hash(self, refresh_hash: str) -> dict[str, Any] | None:
        return await self.sessions.find_one({"refresh_hash": refresh_hash}, PROJECTION)

    async def update_session(self, session_id: str, patch: dict[str, Any]) -> None:
        await self.sessions.update_one({"id": session_id}, {"$set": dict(patch)})

    async def list_sessions(self, user_id: str) -> list[dict[str, Any]]:
        cursor = self.sessions.find(
            {"user_id": user_id, "revoked_at": None}, PROJECTION
        ).sort("created_at", -1)
        return await cursor.to_list(length=50)

    async def revoke_sessions(self, user_id: str, *, except_id: str | None = None) -> None:
        query: dict[str, Any] = {"user_id": user_id, "revoked_at": None}
        if except_id:
            query["id"] = {"$ne": except_id}
        await self.sessions.update_many(query, {"$set": {"revoked_at": datetime.now(UTC)}})

    async def revoke_family(self, family_id: str) -> None:
        await self.sessions.update_many(
            {"family_id": family_id, "revoked_at": None},
            {"$set": {"revoked_at": datetime.now(UTC)}},
        )

    # ------------------------------------------------------------- tokens
    async def create_token(self, token: dict[str, Any]) -> None:
        await self.tokens.insert_one(dict(token))

    async def get_token(self, jti: str) -> dict[str, Any] | None:
        return await self.tokens.find_one({"jti": jti}, PROJECTION)

    async def use_token(self, jti: str) -> bool:
        result = await self.tokens.update_one(
            {"jti": jti, "used_at": None},
            {"$set": {"used_at": datetime.now(UTC)}},
        )
        return result.modified_count == 1
