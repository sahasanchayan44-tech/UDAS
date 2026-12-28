"""FastAPI application factory for UDAS M1.5-R1 runtime foundation.

Exposes ONLY liveness and readiness endpoints in R1. Does NOT register
permissive CORS middleware (DEC-14-01 pending) or unapproved auth/admin routes.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse

from udas.application.service import RuntimeService
from udas.database.pool import DatabasePool
from udas.database.readonly_repository import ReadOnlyRepository
from udas.infrastructure.correlation import (
    normalize_or_generate_correlation_id,
    set_correlation_id,
)
from udas.infrastructure.logging import configure_logging
from udas.runtime.config import RuntimeConfig

from .admin_auth import AdminAuthVerifier
from .errors import register_exception_handlers
from .schemas import HealthLiveResponse, HealthReadyResponse
from .v1_readonly import router as v1_readonly_router

logger = logging.getLogger("udas.api")


def create_app(
    config: RuntimeConfig | None = None,
    *,
    control_config: RuntimeConfig | None = None,
    admin_verifier: AdminAuthVerifier | None = None,
) -> FastAPI:
    """Create a configured FastAPI runtime foundation app."""
    cfg = config if config is not None else RuntimeConfig.from_env()
    configure_logging(cfg.log_level)

    pool = DatabasePool(cfg)
    control_pool = DatabasePool(control_config) if control_config is not None else None
    service = RuntimeService(pool)
    readonly_repo = ReadOnlyRepository(pool, control_pool=control_pool)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        logger.info("starting UDAS runtime foundation", extra={"fields": {"env": cfg.environment}})
        pool.open()
        if control_pool is not None:
            control_pool.open()
        try:
            yield
        finally:
            if control_pool is not None:
                control_pool.close()
            pool.close()
            logger.info("stopped UDAS runtime foundation")

    app = FastAPI(
        title="UDAS Runtime Foundation",
        version="0.0.0-m1.5-p4b",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.db_pool = pool
    app.state.control_pool = control_pool
    app.state.runtime_service = service
    app.state.readonly_repo = readonly_repo
    app.state.admin_verifier = admin_verifier

    @app.middleware("http")
    async def correlation_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        cid = normalize_or_generate_correlation_id(request.headers.get("X-Request-ID"))
        set_correlation_id(cid)
        response = await call_next(request)
        response.headers["X-Request-ID"] = cid
        return response

    register_exception_handlers(app)
    app.include_router(v1_readonly_router)

    @app.get("/health/live", response_model=HealthLiveResponse)
    async def health_live() -> dict[str, str]:
        return {"status": "alive"}

    @app.get(
        "/health/ready",
        response_model=HealthReadyResponse,
        responses={503: {"description": "Database dependency unavailable."}},
    )
    async def health_ready() -> JSONResponse:
        if service.is_ready():
            return JSONResponse(status_code=200, content={"status": "ready", "database": "up"})
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "database": "unavailable"},
        )

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=(
                "UDAS M1.5 Phase 4B hardened read-only runtime API. "
                "All `/v1/*` routes fail closed with HTTP 503 when administrative authentication "
                "is not configured (WebAuthn session middleware per DEC-13-01 Option A is planned "
                "for Phase 4C). Runtime server keeps `openapi_url=None`."
            ),
            routes=app.routes,
        )
        components = schema.setdefault("components", {})
        components.setdefault("securitySchemes", {})["adminSessionCookie"] = {
            "type": "apiKey",
            "in": "cookie",
            "name": "udas_admin_session",
            "description": (
                "HttpOnly administrator session cookie (DEC-13-01 Option A). "
                "Required scopes per endpoint are listed on each operation's `security` block; "
                "`/v1/events` strictly requires `audit:read` on the dedicated control-plane pool."
            ),
        }
        # Remove unused default FastAPI validation error schemas replaced by ErrorEnvelope.
        schemas = components.get("schemas", {})
        schemas.pop("HTTPValidationError", None)
        schemas.pop("ValidationError", None)
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]

    return app
