"""Subscription and invoice schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

Interval = Literal["monthly", "yearly"]
PlanId = Literal["free", "home", "school", "enterprise"]


class PlanOut(BaseModel):
    id: str
    name: str
    tagline: str
    price_monthly: float | None
    price_yearly: float | None
    max_networks: int
    features: list[str]


class SubscriptionOut(BaseModel):
    plan: PlanId
    plan_name: str
    interval: Interval
    status: Literal["active", "canceled", "past_due"]
    price: float
    started_at: datetime | None = None
    period_end: datetime | None = None
    cancel_at_period_end: bool = False
    max_networks: int
    networks_used: int


class ChangePlanRequest(BaseModel):
    plan: PlanId
    interval: Interval = "monthly"


class InvoiceOut(BaseModel):
    id: str
    number: str
    plan: str
    amount: float
    currency: str = "USD"
    status: Literal["paid", "open", "void"]
    interval: Interval
    created_at: datetime
