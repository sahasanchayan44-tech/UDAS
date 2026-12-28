"""Uniform, sanitized JSON error handlers for the UDAS FastAPI runtime."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from udas.database.errors import DatabaseError
from udas.infrastructure.correlation import get_correlation_id

logger = logging.getLogger("udas.api.errors")


def _error_body(code: str, message: str) -> dict[str, Any]:
    body: dict[str, Any] = {"error": {"code": code, "message": message}}
    cid = get_correlation_id()
    if cid is not None:
        body["correlation_id"] = cid
    return body


def register_exception_handlers(app: FastAPI) -> None:
    """Register global handlers ensuring zero SQL/DSN/secret leaks."""

    @app.exception_handler(DatabaseError)
    async def handle_database_error(_request: Request, exc: DatabaseError) -> JSONResponse:
        logger.warning(
            "database error mapped",
            extra={"fields": {"error_code": exc.code, "status": exc.http_status}},
        )
        return JSONResponse(
            status_code=exc.http_status,
            content=_error_body(exc.code, exc.message),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=_error_body("validation_error", "Request validation failed."),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "unhandled runtime error",
            extra={"fields": {"exception_type": type(exc).__name__}},
        )
        return JSONResponse(
            status_code=500,
            content=_error_body("internal_error", "An internal error occurred."),
        )
