"""Request dependencies: authentication, client metadata, rate limits."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Any

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from ..core.config import settings
from ..core.errors import ApiError
from ..core.rate_limit import limiter
from ..core.security import decode_token
from ..store import get_store

bearer = HTTPBearer(auto_error=False)


@dataclass
class AuthContext:
    user: dict[str, Any]
    session_id: str | None
    claims: dict[str, Any]


def _is_trusted_proxy(peer_ip: str) -> bool:
    if peer_ip in settings.trusted_proxy_set:
        return True
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    for entry in settings.trusted_proxy_set:
        if "/" in entry:
            try:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _valid_ip(candidate: str) -> str | None:
    text = candidate.strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def client_ip(request: Request) -> str:
    peer_ip = request.client.host if request.client else "unknown"
    if _is_trusted_proxy(peer_ip):
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            valid = _valid_ip(real_ip)
            if valid:
                return valid
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # Walk right-to-left skipping internal trusted proxies to prevent client XFF spoofing.
            parts = [p.strip() for p in forwarded.split(",") if p.strip()]
            for item in reversed(parts):
                valid = _valid_ip(item)
                if valid and not _is_trusted_proxy(valid):
                    return valid
            for item in parts:
                valid = _valid_ip(item)
                if valid:
                    return valid
    return peer_ip


def user_agent(request: Request) -> str | None:
    return request.headers.get("user-agent")


def rate_limit(request: Request, bucket: str, *, limit: int, window: int) -> None:
    limiter.check(f"{bucket}:{client_ip(request)}", limit=limit, window_seconds=window)


async def current_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> AuthContext:
    if not credentials:
        raise ApiError("NOT_AUTHENTICATED", "Sign in to continue.", status=401)

    try:
        claims = decode_token(credentials.credentials, purpose="access")
    except jwt.ExpiredSignatureError:
        raise ApiError("TOKEN_EXPIRED", "Your session expired. Sign in again.", status=401) from None
    except jwt.PyJWTError:
        raise ApiError("NOT_AUTHENTICATED", "Sign in to continue.", status=401) from None

    store = get_store()
    user = await store.get_user(claims["sub"])
    if not user:
        raise ApiError("NOT_AUTHENTICATED", "Sign in to continue.", status=401)

    session_id = claims.get("sid")
    if session_id:
        session = await store.get_session(session_id)
        if not session or session.get("revoked_at"):
            raise ApiError("SESSION_REVOKED", "This session has ended. Sign in again.", status=401)

    return AuthContext(user=user, session_id=session_id, claims=claims)


async def current_user(auth: AuthContext = Depends(current_auth)) -> dict[str, Any]:
    return auth.user
