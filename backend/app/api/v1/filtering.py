"""Filtering, activity and overview endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response, status

from ...api.deps import current_user, rate_limit
from ...models.filtering import (
    AppsUpdate,
    CategoriesUpdate,
    CategoryState,
    EventPage,
    Overview,
    RuleCreate,
    RuleOut,
)
from ...services import filtering as filtering_service

router = APIRouter(tags=["filtering"])


@router.get("/networks/{network_id}/rules", response_model=list[RuleOut])
async def list_rules(network_id: str, user: dict = Depends(current_user)) -> list[dict]:
    return await filtering_service.list_rules(user, network_id)


@router.post(
    "/networks/{network_id}/rules",
    response_model=RuleOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_rule(
    network_id: str,
    payload: RuleCreate,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "rule-create", limit=120, window=3600)
    return await filtering_service.create_rule(user, network_id, payload)


@router.delete("/networks/{network_id}/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    network_id: str, rule_id: str, user: dict = Depends(current_user)
) -> Response:
    await filtering_service.delete_rule(user, network_id, rule_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/networks/{network_id}/categories", response_model=list[CategoryState])
async def get_categories(network_id: str, user: dict = Depends(current_user)) -> list[dict]:
    return await filtering_service.get_categories(user, network_id)


@router.patch("/networks/{network_id}/categories", response_model=list[CategoryState])
async def update_categories(
    network_id: str,
    payload: CategoriesUpdate,
    user: dict = Depends(current_user),
) -> list[dict]:
    return await filtering_service.update_categories(user, network_id, payload)


@router.get("/networks/{network_id}/apps")
async def get_blocked_apps(
    network_id: str, user: dict = Depends(current_user)
) -> dict:
    return await filtering_service.get_apps(user, network_id)


@router.patch("/networks/{network_id}/apps")
async def update_blocked_apps(
    network_id: str,
    payload: AppsUpdate,
    user: dict = Depends(current_user),
) -> dict:
    return await filtering_service.update_apps(user, network_id, payload.apps)


@router.get("/networks/{network_id}/events", response_model=EventPage)
async def list_events(
    network_id: str,
    user: dict = Depends(current_user),
    limit: int = Query(default=50, ge=1, le=200),
    before: str | None = None,
    action: str | None = None,
    category: str | None = None,
    q: str | None = None,
) -> dict:
    return await filtering_service.list_events(
        user,
        network_id,
        limit=limit,
        before=before,
        action=action,
        category=category,
        query=q,
    )


@router.get("/networks/{network_id}/overview", response_model=Overview)
async def overview(
    network_id: str,
    user: dict = Depends(current_user),
    range: str = Query(default="24h"),
) -> dict:
    return await filtering_service.overview(user, network_id, range)
