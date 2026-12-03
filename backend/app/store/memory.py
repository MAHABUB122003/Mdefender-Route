"""In-memory store used for tests, local development and the preview build.

It implements the same async interface as the MongoDB backend, so services do
not know which one is running.
"""

from __future__ import annotations

import asyncio
from typing import Any


class MemoryStore:
    def __init__(self) -> None:
        self.users: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.networks: dict[str, dict[str, Any]] = {}
        self.rules: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.devices: dict[str, dict[str, Any]] = {}
        self.schedules: dict[str, dict[str, Any]] = {}
        self.notifications: list[dict[str, Any]] = []
        self.invoices: list[dict[str, Any]] = []
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    # ------------------------------------------------------------- users
    async def create_user(self, user: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            if any(existing["email"] == user["email"] for existing in self.users.values()):
                raise ValueError("duplicate email")
            self.users[user["id"]] = dict(user)
            return dict(user)

    async def get_user(self, user_id: str) -> dict[str, Any] | None:
        user = self.users.get(user_id)
        return dict(user) if user else None

    async def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        for user in self.users.values():
            if user["email"] == email:
                return dict(user)
        return None

    async def get_user_by_google_sub(self, sub: str) -> dict[str, Any] | None:
        for user in self.users.values():
            if user.get("google_sub") == sub:
                return dict(user)
        return None

    async def update_user(self, user_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        async with self._lock:
            user = self.users.get(user_id)
            if not user:
                return None
            user.update(patch)
            return dict(user)

    async def delete_user(self, user_id: str) -> None:
        async with self._lock:
            self.users.pop(user_id, None)
            for session_id in [key for key, value in self.sessions.items() if value["user_id"] == user_id]:
                self.sessions.pop(session_id, None)

    # ------------------------------------------------------------- networks
    async def create_network(self, network: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            if any(
                existing["dns"]["key"] == network["dns"]["key"]
                for existing in self.networks.values()
            ):
                raise ValueError("duplicate network key")
            self.networks[network["id"]] = dict(network)
            return dict(network)

    async def get_network(self, network_id: str) -> dict[str, Any] | None:
        network = self.networks.get(network_id)
        return dict(network) if network else None

    async def get_network_by_key(self, key: str) -> dict[str, Any] | None:
        for network in self.networks.values():
            if network["dns"]["key"] == key:
                return dict(network)
        return None

    async def get_network_by_linked_ip(self, ip: str) -> dict[str, Any] | None:
        for network in self.networks.values():
            if network.get("linked_ip") == ip:
                return dict(network)
        return None

    async def get_network_by_link_token(self, token: str) -> dict[str, Any] | None:
        for network in self.networks.values():
            if network.get("link_token") == token:
                return dict(network)
        return None

    async def list_networks(self, owner_user_id: str) -> list[dict[str, Any]]:
        return [
            dict(network)
            for network in sorted(
                self.networks.values(), key=lambda item: item["created_at"], reverse=True
            )
            if network["owner_user_id"] == owner_user_id
        ]

    async def count_networks(self, owner_user_id: str) -> int:
        return sum(1 for network in self.networks.values() if network["owner_user_id"] == owner_user_id)

    async def update_network(self, network_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        async with self._lock:
            network = self.networks.get(network_id)
            if not network:
                return None
            network.update(patch)
            return dict(network)

    async def delete_network(self, network_id: str) -> None:
        async with self._lock:
            self.networks.pop(network_id, None)

    # ------------------------------------------------------------- sessions
    async def create_session(self, session: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            self.sessions[session["id"]] = dict(session)
            return dict(session)

    async def get_session(self, session_id: str) -> dict[str, Any] | None:
        session = self.sessions.get(session_id)
        return dict(session) if session else None

    async def get_session_by_hash(self, refresh_hash: str) -> dict[str, Any] | None:
        for session in self.sessions.values():
            if session["refresh_hash"] == refresh_hash:
                return dict(session)
        return None

    async def update_session(self, session_id: str, patch: dict[str, Any]) -> None:
        async with self._lock:
            if session_id in self.sessions:
                self.sessions[session_id].update(patch)

    async def list_sessions(self, user_id: str) -> list[dict[str, Any]]:
        return [
            dict(session)
            for session in self.sessions.values()
            if session["user_id"] == user_id and not session.get("revoked_at")
        ]

    async def revoke_sessions(self, user_id: str, *, except_id: str | None = None) -> None:
        from datetime import UTC, datetime

        async with self._lock:
            for session in self.sessions.values():
                if session["user_id"] != user_id:
                    continue
                if except_id and session["id"] == except_id:
                    continue
                session["revoked_at"] = datetime.now(UTC)

    async def revoke_family(self, family_id: str) -> None:
        from datetime import UTC, datetime

        async with self._lock:
            for session in self.sessions.values():
                if session["family_id"] == family_id:
                    session["revoked_at"] = datetime.now(UTC)

    # ------------------------------------------------------------- tokens
    async def create_token(self, token: dict[str, Any]) -> None:
        async with self._lock:
            self.tokens[token["jti"]] = dict(token)

    async def get_token(self, jti: str) -> dict[str, Any] | None:
        token = self.tokens.get(jti)
        return dict(token) if token else None

    async def use_token(self, jti: str) -> bool:
        from datetime import UTC, datetime

        async with self._lock:
            token = self.tokens.get(jti)
            if not token or token.get("used_at"):
                return False
            token["used_at"] = datetime.now(UTC)
            return True

    # ------------------------------------------------------------- rules
    async def create_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            for existing in self.rules.values():
                if (
                    existing["network_id"] == rule["network_id"]
                    and existing["kind"] == rule["kind"]
                    and existing["domain"] == rule["domain"]
                ):
                    raise ValueError("duplicate rule")
            self.rules[rule["id"]] = dict(rule)
            return dict(rule)

    async def list_rules(self, network_id: str) -> list[dict[str, Any]]:
        return [
            dict(rule)
            for rule in sorted(
                self.rules.values(), key=lambda item: item["created_at"], reverse=True
            )
            if rule["network_id"] == network_id
        ]

    async def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        rule = self.rules.get(rule_id)
        return dict(rule) if rule else None

    async def delete_rule(self, rule_id: str) -> None:
        async with self._lock:
            self.rules.pop(rule_id, None)

    # ------------------------------------------------------------- events
    async def add_events(self, events: list[dict[str, Any]]) -> None:
        async with self._lock:
            self.events.extend(dict(event) for event in events)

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
        items = [event for event in self.events if event["network_id"] == network_id]
        if action:
            items = [event for event in items if event["action"] == action]
        if category:
            items = [event for event in items if event.get("category") == category]
        if query:
            needle = query.lower()
            items = [event for event in items if needle in event["domain"].lower()]

        items.sort(key=lambda event: (event["ts"], event["id"]), reverse=True)
        offset = int(before) if before else 0
        return [dict(event) for event in items[offset : offset + limit]]

    async def recent_events(self, network_id: str, limit: int = 10) -> list[dict[str, Any]]:
        items = [event for event in self.events if event["network_id"] == network_id]
        items.sort(key=lambda event: (event["ts"], event["id"]), reverse=True)
        return [dict(event) for event in items[:limit]]

    async def event_overview(self, network_id: str, since) -> dict[str, Any]:
        from collections import Counter

        items = [
            event for event in self.events if event["network_id"] == network_id and event["ts"] >= since
        ]
        latencies = sorted(event.get("latency_ms") or 0 for event in items)
        total = len(items)
        blocked = sum(1 for event in items if event["action"] == "blocked")
        rewritten = sum(1 for event in items if event["action"] == "rewritten")
        allowed = total - blocked - rewritten

        def percentile(values: list[float], fraction: float) -> float | None:
            if not values:
                return None
            index = min(len(values) - 1, int(len(values) * fraction))
            return round(values[index], 3)

        hourly: dict[str, dict[str, int]] = {}
        for event in items:
            key = event["ts"].strftime("%Y-%m-%dT%H:00")
            bucket = hourly.setdefault(key, {"hour": key, "blocked": 0, "allowed": 0})
            if event["action"] == "blocked":
                bucket["blocked"] += 1
            else:
                bucket["allowed"] += 1

        blocked_categories = Counter(
            event.get("category") or "unknown" for event in items if event["action"] == "blocked"
        )
        blocked_domains = Counter(event["domain"] for event in items if event["action"] == "blocked")

        return {
            "queries": total,
            "allowed": allowed,
            "blocked": blocked,
            "rewritten": rewritten,
            "avg_latency_ms": round(sum(latencies) / total, 3) if total else None,
            "p50_latency_ms": percentile(latencies, 0.5),
            "p95_latency_ms": percentile(latencies, 0.95),
            "max_latency_ms": round(latencies[-1], 3) if latencies else None,
            "hourly": sorted(hourly.values(), key=lambda bucket: bucket["hour"]),
            "top_categories": [
                {"id": category, "count": count}
                for category, count in blocked_categories.most_common(5)
            ],
            "top_blocked": [
                {"domain": domain, "count": count}
                for domain, count in blocked_domains.most_common(5)
            ],
        }

    async def layer_stats(self, network_id: str, since) -> list[dict[str, Any]]:
        buckets: dict[str, dict[str, float]] = {}
        for event in self.events:
            if event["network_id"] != network_id or event["ts"] < since:
                continue
            bucket = buckets.setdefault(
                event["layer"], {"count": 0, "blocked": 0, "latency": 0.0}
            )
            bucket["count"] += 1
            bucket["blocked"] += 1 if event["action"] == "blocked" else 0
            bucket["latency"] += event.get("latency_ms") or 0

        return [
            {
                "layer": layer,
                "count": int(data["count"]),
                "blocked": int(data["blocked"]),
                "avg_latency_ms": round(data["latency"] / data["count"], 3)
                if data["count"]
                else None,
            }
            for layer, data in sorted(buckets.items(), key=lambda item: -item[1]["count"])
        ]

    # ------------------------------------------------------------- notifications
    async def create_notification(self, notification: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            self.notifications.append(dict(notification))
            return dict(notification)

    async def list_notifications(
        self, user_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        items = [
            dict(notification)
            for notification in self.notifications
            if notification["user_id"] == user_id
        ]
        items.sort(key=lambda item: item["created_at"], reverse=True)
        return items[:limit]

    async def mark_notification_read(self, notification_id: str, user_id: str) -> bool:
        from datetime import UTC, datetime

        async with self._lock:
            for notification in self.notifications:
                if notification["id"] == notification_id and notification["user_id"] == user_id:
                    notification["read_at"] = datetime.now(UTC)
                    return True
        return False

    async def mark_all_notifications_read(self, user_id: str) -> int:
        from datetime import UTC, datetime

        changed = 0
        async with self._lock:
            for notification in self.notifications:
                if notification["user_id"] == user_id and not notification.get("read_at"):
                    notification["read_at"] = datetime.now(UTC)
                    changed += 1
        return changed

    async def count_unread_notifications(self, user_id: str) -> int:
        return sum(
            1
            for notification in self.notifications
            if notification["user_id"] == user_id and not notification.get("read_at")
        )

    async def find_notification(self, dedupe_key: str) -> dict[str, Any] | None:
        for notification in self.notifications:
            if notification.get("dedupe_key") == dedupe_key:
                return dict(notification)
        return None

    # ------------------------------------------------------------- billing
    async def create_invoice(self, invoice: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            self.invoices.append(dict(invoice))
            return dict(invoice)

    async def list_invoices(self, user_id: str) -> list[dict[str, Any]]:
        items = [dict(invoice) for invoice in self.invoices if invoice["user_id"] == user_id]
        items.sort(key=lambda item: item["created_at"], reverse=True)
        return items

    # ------------------------------------------------------------- lifecycle
    async def purge_network(self, network_id: str) -> None:
        async with self._lock:
            self.networks.pop(network_id, None)
            for rule_id in [
                rule["id"] for rule in self.rules.values() if rule["network_id"] == network_id
            ]:
                self.rules.pop(rule_id, None)
            for schedule_id in [
                schedule["id"]
                for schedule in self.schedules.values()
                if schedule["network_id"] == network_id
            ]:
                self.schedules.pop(schedule_id, None)
            for device_id in [
                device["id"]
                for device in self.devices.values()
                if device["network_id"] == network_id
            ]:
                self.devices.pop(device_id, None)
            self.events = [
                event for event in self.events if event["network_id"] != network_id
            ]

    async def delete_notifications_for_user(self, user_id: str) -> None:
        async with self._lock:
            self.notifications = [
                notification
                for notification in self.notifications
                if notification["user_id"] != user_id
            ]

    # ------------------------------------------------------------- devices
    async def upsert_device(
        self, network_id: str, ip: str, counts: dict[str, int], seen_at
    ) -> dict[str, Any]:
        from uuid import uuid4

        async with self._lock:
            for device in self.devices.values():
                if device["network_id"] == network_id and device["ip"] == ip:
                    device["last_seen"] = seen_at
                    device["query_count"] += counts.get("queries", 0)
                    device["blocked_count"] += counts.get("blocked", 0)
                    return dict(device)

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
            self.devices[device["id"]] = device
            return dict(device)

    async def list_devices(self, network_id: str) -> list[dict[str, Any]]:
        devices = [dict(device) for device in self.devices.values() if device["network_id"] == network_id]
        devices.sort(key=lambda device: device["last_seen"], reverse=True)
        return devices

    async def get_device(self, device_id: str) -> dict[str, Any] | None:
        device = self.devices.get(device_id)
        return dict(device) if device else None

    async def update_device(self, device_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        async with self._lock:
            device = self.devices.get(device_id)
            if not device:
                return None
            device.update(patch)
            return dict(device)

    # ------------------------------------------------------------- schedules
    async def create_schedule(self, schedule: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            self.schedules[schedule["id"]] = dict(schedule)
            return dict(schedule)

    async def list_schedules(self, network_id: str) -> list[dict[str, Any]]:
        schedules = [
            dict(schedule)
            for schedule in sorted(
                self.schedules.values(), key=lambda item: item["created_at"], reverse=True
            )
            if schedule["network_id"] == network_id
        ]
        return schedules

    async def get_schedule(self, schedule_id: str) -> dict[str, Any] | None:
        schedule = self.schedules.get(schedule_id)
        return dict(schedule) if schedule else None

    async def update_schedule(
        self, schedule_id: str, patch: dict[str, Any]
    ) -> dict[str, Any] | None:
        async with self._lock:
            schedule = self.schedules.get(schedule_id)
            if not schedule:
                return None
            schedule.update(patch)
            return dict(schedule)

    async def delete_schedule(self, schedule_id: str) -> None:
        async with self._lock:
            self.schedules.pop(schedule_id, None)
