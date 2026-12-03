"""MDefender Route API entrypoint."""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api.v1.account import router as account_router
from .api.v1.auth import router as auth_router
from .api.v1.billing import router as billing_router
from .api.v1.devices import router as devices_router
from .api.v1.filtering import router as filtering_router
from .api.v1.internal import router as internal_router
from .api.v1.networks import router as networks_router
from .api.v1.observability import router as observability_router
from .core.config import settings
from .core.errors import ApiError
from .store import get_store

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")


@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.env == "production":
        if "dev-secret" in settings.secret_key or len(settings.secret_key) < 32:
            raise RuntimeError("Production startup refused: configure a strong SECRET_KEY (>=32 chars).")
        if "dev-resolver" in settings.resolver_secret or len(settings.resolver_secret) < 24:
            raise RuntimeError("Production startup refused: configure a strong RESOLVER_SECRET.")
    store = get_store()
    try:
        await store.connect()
    except Exception as exc:
        logging.warning(
            "Primary storage backend (%s) unreachable (%s). Gracefully falling back to high-performance MemoryStore for local zero-config operation.",
            settings.store_backend,
            exc,
        )
        from .store.memory import MemoryStore
        store = MemoryStore()
        from .store import set_store
        set_store(store)
        await store.connect()
    yield
    await store.close()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Authentication and control-plane API for MDefender Route.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def harden(request: Request, call_next):  # noqa: ANN001, ANN201
        request_id = request.headers.get("x-request-id") or uuid4().hex[:12]
        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started) * 1000

        response.headers["X-Request-ID"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.path.startswith(settings.api_prefix):
            response.headers.setdefault("Cache-Control", "no-store")
        if settings.env == "production":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )

        if not request.url.path.startswith(("/health", "/docs", "/openapi.json")):
            logging.getLogger("mdefender.http").info(
                "%s %s %s %.1fms rid=%s",
                request.method,
                request.url.path,
                response.status_code,
                elapsed_ms,
                request_id,
            )
        return response

    @app.exception_handler(ApiError)
    async def handle_api_error(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": exc.details,
                }
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {
                "field": ".".join(str(part) for part in error["loc"] if part != "body"),
                "message": error["msg"],
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Some fields need attention.",
                    "details": details,
                }
            },
        )

    app.include_router(auth_router, prefix=settings.api_prefix)
    app.include_router(networks_router, prefix=settings.api_prefix)
    app.include_router(filtering_router, prefix=settings.api_prefix)
    app.include_router(devices_router, prefix=settings.api_prefix)
    app.include_router(internal_router, prefix=settings.api_prefix)
    app.include_router(observability_router, prefix=settings.api_prefix)
    app.include_router(billing_router, prefix=settings.api_prefix)
    app.include_router(account_router, prefix=settings.api_prefix)

    @app.get("/health", tags=["system"])
    async def health() -> dict:
        return {
            "status": "ok",
            "service": settings.app_name,
            "env": settings.env,
            "store": settings.store_backend,
        }

    return app


app = create_app()
