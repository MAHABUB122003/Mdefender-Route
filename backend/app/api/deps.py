"""Request dependencies: authentication, client metadata, rate limits."""

from __future__ import annotations

from dataclasses import dataclass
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


def client_ip(request: Request) -> str:
    peer_ip = request.client.host if request.client else "unknown"
    if peer_ip in settings.trusted_proxy_set:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip() or peer_ip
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
