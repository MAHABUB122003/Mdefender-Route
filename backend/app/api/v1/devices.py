"""Device, schedule and family endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel

from ...api.deps import current_user, rate_limit
from ...models.devices import (
    DeviceOut,
    DeviceUpdate,
    FamilyUpdate,
    ScheduleCreate,
    ScheduleOut,
)
from ...services import devices as device_service

router = APIRouter(tags=["devices"])


class ScheduleToggle(BaseModel):
    enabled: bool = True


@router.get("/networks/{network_id}/devices", response_model=list[DeviceOut])
async def list_devices(network_id: str, user: dict = Depends(current_user)) -> list[dict]:
    return await device_service.list_devices(user, network_id)


@router.patch("/networks/{network_id}/devices/{device_id}", response_model=DeviceOut)
async def update_device(
    network_id: str,
    device_id: str,
    payload: DeviceUpdate,
    user: dict = Depends(current_user),
) -> dict:
    return await device_service.update_device(user, network_id, device_id, payload)


@router.get("/networks/{network_id}/devices/{device_id}/activity")
async def device_activity(
    network_id: str, device_id: str, user: dict = Depends(current_user)
) -> dict:
    return await device_service.device_activity(user, network_id, device_id)


@router.get("/networks/{network_id}/schedules", response_model=list[ScheduleOut])
async def list_schedules(network_id: str, user: dict = Depends(current_user)) -> list[dict]:
    return await device_service.list_schedules(user, network_id)


@router.post(
    "/networks/{network_id}/schedules",
    response_model=ScheduleOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_schedule(
    network_id: str,
    payload: ScheduleCreate,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "schedule-create", limit=30, window=3600)
    return await device_service.create_schedule(user, network_id, payload)


@router.patch("/networks/{network_id}/schedules/{schedule_id}", response_model=ScheduleOut)
async def toggle_schedule(
    network_id: str,
    schedule_id: str,
    payload: ScheduleToggle,
    user: dict = Depends(current_user),
) -> dict:
    return await device_service.toggle_schedule(user, network_id, schedule_id, payload.enabled)


@router.delete(
    "/networks/{network_id}/schedules/{schedule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_schedule(
    network_id: str, schedule_id: str, user: dict = Depends(current_user)
) -> Response:
    await device_service.delete_schedule(user, network_id, schedule_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/networks/{network_id}/family")
async def get_family(network_id: str, user: dict = Depends(current_user)) -> dict:
    return await device_service.get_family(user, network_id)


@router.put("/networks/{network_id}/family")
async def set_family(
    network_id: str, payload: FamilyUpdate, user: dict = Depends(current_user)
) -> dict:
    return await device_service.set_family(user, network_id, payload)
