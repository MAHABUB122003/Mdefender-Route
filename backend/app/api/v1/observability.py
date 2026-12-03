"""Notifications, engine inspector and performance endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response, status

from ...api.deps import current_user, rate_limit
from ...models.observability import (
    EngineOverview,
    InspectRequest,
    InspectResult,
    NotificationPage,
    PerformanceOut,
)
from ...services import notifications as notification_service
from ...services import observability

router = APIRouter(tags=["observability"])


@router.get("/notifications", response_model=NotificationPage)
async def list_notifications(
    user: dict = Depends(current_user),
    limit: int = Query(default=50, ge=1, le=100),
) -> dict:
    return await notification_service.list_for_user(user["id"], limit)


@router.post("/notifications/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
async def mark_notification(
    notification_id: str, user: dict = Depends(current_user)
) -> Response:
    await notification_service.mark_read(user["id"], notification_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/notifications/read-all")
async def mark_all(user: dict = Depends(current_user)) -> dict:
    changed = await notification_service.mark_all_read(user["id"])
    return {"data": {"updated": changed}}


@router.get("/networks/{network_id}/engine", response_model=EngineOverview)
async def engine_overview(network_id: str, user: dict = Depends(current_user)) -> dict:
    return await observability.engine_overview(user, network_id)


@router.post("/networks/{network_id}/engine/inspect", response_model=InspectResult)
async def inspect_domain(
    network_id: str,
    payload: InspectRequest,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "engine-inspect", limit=60, window=60)
    return await observability.inspect(user, network_id, payload.domain)


@router.get("/networks/{network_id}/performance", response_model=PerformanceOut)
async def performance(
    network_id: str,
    user: dict = Depends(current_user),
    range: str = Query(default="24h"),
) -> dict:
    return await observability.performance(user, network_id, range)
