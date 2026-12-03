"""Subscription and invoice endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ...api.deps import current_user, rate_limit
from ...models.billing import (
    ChangePlanRequest,
    InvoiceOut,
    PlanOut,
    SubscriptionOut,
)
from ...services import billing as billing_service

router = APIRouter(tags=["billing"])


@router.get("/billing/plans", response_model=list[PlanOut])
async def list_plans(_: dict = Depends(current_user)) -> list[dict]:
    return await billing_service.list_plans()


@router.get("/billing/subscription", response_model=SubscriptionOut)
async def get_subscription(user: dict = Depends(current_user)) -> dict:
    return await billing_service.subscription(user)


@router.post("/billing/change")
async def change_plan(
    payload: ChangePlanRequest, request: Request, user: dict = Depends(current_user)
) -> dict:
    rate_limit(request, "billing-change", limit=15, window=900)
    result = await billing_service.change_plan(user, payload.plan, payload.interval)
    return {"data": result}


@router.post("/billing/cancel", response_model=SubscriptionOut)
async def cancel_subscription(
    request: Request, user: dict = Depends(current_user)
) -> dict:
    rate_limit(request, "billing-cancel", limit=10, window=900)
    return await billing_service.cancel(user)


@router.get("/billing/invoices", response_model=list[InvoiceOut])
async def list_invoices(user: dict = Depends(current_user)) -> list[dict]:
    return await billing_service.invoices(user)
