"""Resolver-facing endpoints. Authenticated with a shared secret, not user JWT."""

from __future__ import annotations

import hmac

from fastapi import APIRouter, Header, status

from ...core.config import settings
from ...core.errors import ApiError
from ...models.filtering import BulkEventBatch, EventBatch, Snapshot
from ...services import filtering as filtering_service

router = APIRouter(prefix="/internal", tags=["internal"], include_in_schema=False)


def _authorise(secret: str | None) -> None:
    if not secret or not hmac.compare_digest(secret, settings.resolver_secret):
        raise ApiError("RESOLVER_UNAUTHORISED", "Resolver credentials required.", status=401)


@router.get("/snapshot/{network_key}", response_model=Snapshot)
async def snapshot(
    network_key: str, x_resolver_secret: str | None = Header(default=None)
) -> dict:
    _authorise(x_resolver_secret)
    return await filtering_service.snapshot(network_key)


@router.get("/snapshot-by-ip/{client_ip}", response_model=Snapshot)
async def snapshot_by_ip(
    client_ip: str, x_resolver_secret: str | None = Header(default=None)
) -> dict:
    _authorise(x_resolver_secret)
    return await filtering_service.snapshot_by_ip(client_ip)


@router.post("/events", status_code=status.HTTP_202_ACCEPTED)
async def ingest(
    batch: EventBatch, x_resolver_secret: str | None = Header(default=None)
) -> dict:
    _authorise(x_resolver_secret)
    return await filtering_service.ingest(batch)


@router.post("/events/bulk", status_code=status.HTTP_202_ACCEPTED)
async def ingest_bulk(
    payload: BulkEventBatch, x_resolver_secret: str | None = Header(default=None)
) -> dict:
    _authorise(x_resolver_secret)
    return await filtering_service.ingest_bulk(payload)


@router.post("/sync-threats")
async def sync_threats(
    x_resolver_secret: str | None = Header(default=None)
) -> dict:
    _authorise(x_resolver_secret)
    from ...services import threat_sync
    return await threat_sync.sync_latest_threats()
