"""Rule, event and overview schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

RuleKind = Literal["block", "allow"]
Action = Literal["allowed", "blocked", "rewritten"]
_APP_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def normalise_domain(value: str) -> str:
    domain = value.strip().lower()
    for prefix in ("http://", "https://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix) :]
    domain = domain.split("/")[0].split("?")[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain.rstrip(".")


class RuleCreate(BaseModel):
    kind: RuleKind
    domain: str = Field(min_length=3, max_length=253)
    note: str | None = Field(default=None, max_length=200)

    @field_validator("domain")
    @classmethod
    def clean_domain(cls, value: str) -> str:
        domain = normalise_domain(value)
        if "." not in domain:
            raise ValueError("Enter a domain such as example.com.")
        if any(character.isspace() for character in domain):
            raise ValueError("A domain cannot contain spaces.")
        if len(domain) > 253:
            raise ValueError("That domain is too long.")
        return domain


class RuleOut(BaseModel):
    id: str
    network_id: str
    kind: RuleKind
    domain: str
    note: str | None = None
    created_at: datetime


class CategoriesUpdate(BaseModel):
    categories: dict[str, bool]

    @field_validator("categories")
    @classmethod
    def known_ids(cls, value: dict[str, bool]) -> dict[str, bool]:
        from ..data.categories import CATEGORY_BY_ID

        unknown = [key for key in value if key not in CATEGORY_BY_ID]
        if unknown:
            raise ValueError(f"Unknown categories: {', '.join(sorted(unknown))}")
        return value


class EventIn(BaseModel):
    domain: str
    action: Action
    category: str | None = None
    layer: str
    reason: str | None = None
    latency_ms: float = 0
    device_ip: str | None = None
    qtype: str = "A"
    ts: datetime | None = None


class EventBatch(BaseModel):
    network_key: str
    events: list[EventIn] = Field(min_length=1, max_length=500)


class BulkEventBatch(BaseModel):
    batches: list[EventBatch] = Field(min_length=1, max_length=250)


class EventOut(BaseModel):
    id: str
    network_id: str
    domain: str
    action: Action
    category: str | None = None
    layer: str
    reason: str | None = None
    latency_ms: float
    device_ip: str | None = None
    qtype: str = "A"
    ts: datetime


class EventPage(BaseModel):
    items: list[EventOut]
    next_cursor: str | None = None


class CategoryState(BaseModel):
    id: str
    name: str
    description: str
    group: str
    enabled: bool


class Overview(BaseModel):
    range: str
    queries: int
    allowed: int
    blocked: int
    rewritten: int
    avg_latency_ms: float | None = None
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    max_latency_ms: float | None = None
    recent: list[EventOut] = Field(default_factory=list)
    hourly: list[dict] = Field(default_factory=list)
    top_categories: list[dict] = Field(default_factory=list)
    top_blocked: list[dict] = Field(default_factory=list)


class AppsUpdate(BaseModel):
    apps: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("apps")
    @classmethod
    def valid_app_ids(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            app_id = item.strip().lower()
            if not _APP_ID_RE.match(app_id):
                raise ValueError(f"Invalid app identifier: {item!r}")
            cleaned.append(app_id)
        return cleaned


class Snapshot(BaseModel):
    network_id: str
    key: str
    updated_at: datetime
    categories: dict[str, bool]
    rules: list[dict]
    allowlist: list[str]
    blocked_apps: list[str] = Field(default_factory=list)
    paused_devices: list[str] = Field(default_factory=list)
    safesearch: bool
    block_doh: bool
    version: str
    timezone: str = "Asia/Dhaka"
    schedules: list[dict] = Field(default_factory=list)
