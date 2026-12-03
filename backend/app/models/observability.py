"""Observability schemas: notifications, engine inspector, performance."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

NotificationType = Literal[
    "verification", "threat", "schedule", "sync", "error", "device"
]
Severity = Literal["info", "warning", "critical"]


class NotificationOut(BaseModel):
    id: str
    network_id: str | None = None
    type: NotificationType
    severity: Severity
    title: str
    body: str | None = None
    read_at: datetime | None = None
    created_at: datetime


class NotificationPage(BaseModel):
    items: list[NotificationOut]
    unread: int


class LayerState(BaseModel):
    id: str
    name: str
    description: str
    count: int = 0
    blocked: int = 0
    avg_latency_ms: float | None = None
    status: Literal["active", "idle", "disabled"] = "active"


class EngineInfo(BaseModel):
    reachable: bool = False
    uptime_seconds: float | None = None
    ml_enabled: bool | None = None
    signatures: int | None = None
    snapshot_cache: int | None = None
    delivered_events: int | None = None
    failed_events: int | None = None
    upstream: str | None = None


class EngineOverview(BaseModel):
    network_id: str
    range: str = "24h"
    layers: list[LayerState]
    config: dict
    recent_blocks: list[dict] = Field(default_factory=list)
    engine: EngineInfo


class InspectRequest(BaseModel):
    domain: str = Field(min_length=3, max_length=253)


class InspectResult(BaseModel):
    domain: str
    action: str
    layer: str
    reason: str | None = None
    category: str | None = None
    latency_ms: float | None = None
    rewritten_domain: str | None = None
    explanation: str


class PerformanceOut(BaseModel):
    range: str
    queries: int
    avg_latency_ms: float | None = None
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    max_latency_ms: float | None = None
    blocked: int = 0
    blocked_ratio: float | None = None
    hourly: list[dict] = Field(default_factory=list)
    engine: EngineInfo
    note: str
