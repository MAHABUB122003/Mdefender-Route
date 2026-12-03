"""Device and schedule schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

DeviceType = Literal["phone", "laptop", "desktop", "tv", "tablet", "iot", "console", "other"]
DeviceGroup = Literal["kids", "teens", "work", "guest", "iot"]
ScheduleAction = Literal["pause", "block"]

TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


class DeviceOut(BaseModel):
    id: str
    network_id: str
    ip: str | None = None
    name: str
    type: DeviceType
    group: DeviceGroup | None = None
    source: Literal["dns", "router"] = "dns"
    first_seen: datetime
    last_seen: datetime
    query_count: int = 0
    blocked_count: int = 0
    paused: bool = False


class DeviceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=60)
    type: DeviceType | None = None
    group: DeviceGroup | None = None
    paused: bool | None = None


class ScheduleWindow(BaseModel):
    days: list[int] = Field(min_length=1, max_length=7)
    start: str = "22:00"
    end: str = "06:00"

    @field_validator("days")
    @classmethod
    def valid_days(cls, value: list[int]) -> list[int]:
        if any(day < 0 or day > 6 for day in value):
            raise ValueError("Days must be 0 (Monday) to 6 (Sunday).")
        return sorted(set(value))

    @field_validator("start", "end")
    @classmethod
    def valid_time(cls, value: str) -> str:
        if not TIME_RE.match(value):
            raise ValueError("Use HH:MM in 24-hour time.")
        return value


class ScheduleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    action: ScheduleAction = "pause"
    categories: list[str] = Field(default_factory=list, max_length=16)
    apps: list[str] = Field(default_factory=list, max_length=20)
    start: str = "22:00"
    end: str = "06:00"
    days: list[int] = Field(default_factory=lambda: [0, 1, 2, 3, 4, 5, 6])

    @field_validator("start", "end")
    @classmethod
    def valid_time(cls, value: str) -> str:
        if not TIME_RE.match(value):
            raise ValueError("Use HH:MM in 24-hour time.")
        return value

    @field_validator("days")
    @classmethod
    def valid_days(cls, value: list[int]) -> list[int]:
        if not value or any(day < 0 or day > 6 for day in value):
            raise ValueError("Pick at least one day.")
        return sorted(set(value))


class ScheduleOut(BaseModel):
    id: str
    network_id: str
    name: str
    action: ScheduleAction
    categories: list[str]
    apps: list[str] = Field(default_factory=list)
    start: str
    end: str
    days: list[int]
    enabled: bool = True
    created_at: datetime


class FamilyUpdate(BaseModel):
    mode: Literal["off", "balanced", "strict"]
