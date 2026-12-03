"""Network and router schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

NetworkType = Literal["home", "school", "office"]
Enforcement = Literal["dns", "doh", "agent"]
NetworkStatus = Literal["not_connected", "pending", "connected", "failed", "paused"]
VerificationState = Literal["not_started", "pending", "verified", "failed"]


class DnsIdentity(BaseModel):
    key: str
    primary: str
    secondary: str
    ipv6_primary: str
    ipv6_secondary: str
    doh_url: str
    dot_host: str
    canary: str


class RouterInfo(BaseModel):
    vendor: str
    model: str | None = None
    integration: Enforcement = "dns"
    label: str | None = None


class VerificationInfo(BaseModel):
    state: VerificationState = "not_started"
    started_at: datetime | None = None
    verified_at: datetime | None = None
    last_probe_at: datetime | None = None
    source_ip: str | None = None
    checks: list[dict] = Field(default_factory=list)
    message: str | None = None


class NetworkSettings(BaseModel):
    safesearch: bool = True
    block_doh: bool = False
    logging_days: int = 7


class NetworkCreate(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    type: NetworkType = "home"
    timezone: str = Field(default="Asia/Dhaka", max_length=64)
    router_vendor: str = Field(min_length=2, max_length=40)
    router_model: str | None = Field(default=None, max_length=80)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        return " ".join(value.split())


class NetworkUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=60)
    type: NetworkType | None = None
    timezone: str | None = Field(default=None, max_length=64)
    router_vendor: str | None = Field(default=None, max_length=40)
    router_model: str | None = Field(default=None, max_length=80)
    enforcement: Enforcement | None = None
    settings: NetworkSettings | None = None


class NetworkOut(BaseModel):
    id: str
    name: str
    type: NetworkType
    timezone: str
    region: str
    dns: DnsIdentity
    router: RouterInfo
    enforcement: Enforcement
    status: NetworkStatus
    verification: VerificationInfo
    settings: NetworkSettings
    categories: dict[str, bool] = Field(default_factory=dict)
    family_mode: str = "balanced"
    created_at: datetime
    updated_at: datetime
    last_seen_at: datetime | None = None
    linked_ip: str | None = None
    linked_ip_updated_at: datetime | None = None
    ddns_url: str | None = None
    device_count: int = 0
    queries_today: int = 0
