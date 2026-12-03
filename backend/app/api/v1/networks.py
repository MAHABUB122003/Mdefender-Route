"""Network, DNS identity and router-catalogue endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from ...api.deps import client_ip, current_user, rate_limit
from ...data.routers import ROUTERS
from ...models.network import NetworkCreate, NetworkOut, NetworkUpdate
from ...services import networks as network_service

router = APIRouter(tags=["networks"])


@router.get("/routers")
async def list_routers(_: dict = Depends(current_user)) -> dict:
    return {"data": ROUTERS}


@router.post("/networks", response_model=NetworkOut, status_code=status.HTTP_201_CREATED)
async def create_network(
    payload: NetworkCreate,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "network-create", limit=10, window=3600)
    return await network_service.create_network(user, payload)


@router.get("/networks", response_model=list[NetworkOut])
async def list_networks(user: dict = Depends(current_user)) -> list[dict]:
    return await network_service.list_networks(user)


@router.get("/networks/{network_id}", response_model=NetworkOut)
async def get_network(network_id: str, user: dict = Depends(current_user)) -> dict:
    return await network_service.get_network(user, network_id)


@router.patch("/networks/{network_id}", response_model=NetworkOut)
async def update_network(
    network_id: str,
    payload: NetworkUpdate,
    user: dict = Depends(current_user),
) -> dict:
    return await network_service.update_network(user, network_id, payload)


@router.delete("/networks/{network_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_network(
    network_id: str, user: dict = Depends(current_user)
) -> Response:
    await network_service.delete_network(user, network_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/networks/{network_id}/verify", response_model=NetworkOut)
async def start_verification(
    network_id: str,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "network-verify", limit=20, window=900)
    return await network_service.start_verification(user, network_id)


@router.get("/networks/{network_id}/verification")
async def get_verification(network_id: str, user: dict = Depends(current_user)) -> dict:
    network = await network_service.get_network(user, network_id)
    return {
        "data": {
            "network_id": network["id"],
            "status": network["status"],
            "verification": network["verification"],
            "dns": network["dns"],
        }
    }


@router.post("/networks/{network_id}/verify/simulate", response_model=NetworkOut)
async def simulate_probe(network_id: str, user: dict = Depends(current_user)) -> dict:
    """Development-only shortcut until the resolver reports real probes."""
    return await network_service.simulate_probe(user, network_id)


@router.get("/networks/{network_id}/client-ip")
async def preview_client_ip(
    network_id: str, request: Request, user: dict = Depends(current_user)
) -> dict:
    await network_service.get_network(user, network_id)
    return {"data": {"ip": client_ip(request)}}


@router.post("/networks/{network_id}/link-ip", response_model=NetworkOut)
async def link_network_ip(
    network_id: str,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "network-link-ip", limit=20, window=900)
    return await network_service.link_ip(user, network_id, client_ip(request))


@router.delete("/networks/{network_id}/link-ip", response_model=NetworkOut)
async def unlink_network_ip(
    network_id: str,
    user: dict = Depends(current_user),
) -> dict:
    return await network_service.unlink_ip(user, network_id)


@router.post("/networks/{network_id}/link-token/rotate", response_model=NetworkOut)
async def rotate_link_token(
    network_id: str,
    request: Request,
    user: dict = Depends(current_user),
) -> dict:
    rate_limit(request, "network-rotate-token", limit=10, window=900)
    return await network_service.rotate_link_token(user, network_id)


@router.api_route("/ddns/{token}", methods=["GET", "POST"])
async def ddns_update_ip(token: str, request: Request) -> dict:
    rate_limit(request, "ddns-update", limit=30, window=300)
    return {"data": await network_service.update_ip_by_ddns_token(token, client_ip(request))}
