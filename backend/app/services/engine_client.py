"""HTTP client for the resolver's introspection endpoints."""

from __future__ import annotations

from typing import Any

import httpx

from ..core.config import settings


async def health(timeout: float = 1.5) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.get(f"{settings.engine_url}/health")
    except httpx.HTTPError:
        return None

    if response.status_code != 200:
        return None
    return response.json()


async def inspect(
    network_key: str, domain: str, timeout: float = 6.0
) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(
                f"{settings.engine_url}/inspect",
                json={"network_key": network_key, "domain": domain},
                headers={"X-Resolver-Secret": settings.resolver_secret},
            )
    except httpx.HTTPError:
        return None

    if response.status_code == 404:
        try:
            payload = response.json()
            if isinstance(payload, dict):
                return payload
        except ValueError:
            return None
    if response.status_code != 200:
        return None
    return response.json()
