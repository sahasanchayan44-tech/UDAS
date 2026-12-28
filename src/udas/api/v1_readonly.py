"""Phase 4B strictly read-only tenant-scoped `/v1/*` HTTP API router.

Endpoints (GET only — zero mutation endpoints):
1. GET /v1/applications
2. GET /v1/applications/{application_id}
3. GET /v1/credentials
4. GET /v1/credentials/{credential_id}
5. GET /v1/keys
6. GET /v1/policies
7. GET /v1/events  (requires `audit:read` scope + dedicated control/audit pool ONLY)
8. GET /v1/rotation-workflows
"""

from __future__ import annotations

import re
from typing import Any, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from udas.database.readonly_repository import ReadOnlyRepository

from .admin_auth import require_admin_principal
from .errors import _error_body
from .schemas import (
    ApplicationItem,
    ApplicationListResponse,
    CredentialDetail,
    CredentialListResponse,
    ErrorEnvelope,
    EventListResponse,
    KeyListResponse,
    PolicyListResponse,
    RotationWorkflowListResponse,
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_COMMON_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorEnvelope, "description": "Invalid identifier or pagination cursor."},
    401: {"model": ErrorEnvelope, "description": "Authentication required or invalid."},
    403: {"model": ErrorEnvelope, "description": "Required authorization scope missing."},
    422: {"model": ErrorEnvelope, "description": "Request query validation failed."},
    503: {
        "model": ErrorEnvelope,
        "description": "Admin authentication or required database pool unavailable (fail closed).",
    },
}

_DETAIL_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    **_COMMON_ERROR_RESPONSES,
    404: {"model": ErrorEnvelope, "description": "Resource not found in caller tenant."},
}

ApplicationStatus = Literal["active", "disabled"]
CredentialStatus = Literal["created", "active", "suspended", "consumed", "expired", "revoked"]
KeyPurpose = Literal["bearer-verifier", "application-auth"]
KeyState = Literal["active", "verify_only", "retired"]
PolicyScopeType = Literal["global", "application"]
PolicyStatus = Literal["active", "archived"]
EventClass = Literal["A", "B", "C", "D", "E"]
WorkflowState = Literal[
    "requested",
    "replacement_created",
    "issuance_completed",
    "activation_pending",
    "activation_committed",
    "active_grace",
    "completed",
    "aborted",
    "indeterminate",
]

router = APIRouter(prefix="/v1", tags=["readonly-v1"])


def _repo(request: Request) -> ReadOnlyRepository:
    return request.app.state.readonly_repo


def _not_found(resource: str) -> JSONResponse:
    return JSONResponse(status_code=404, content=_error_body("not_found", f"{resource} not found."))


def _bad_uuid(field: str) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content=_error_body("invalid_identifier", f"Invalid canonical {field} UUID."),
    )


@router.get(
    "/applications",
    response_model=ApplicationListResponse,
    responses=_COMMON_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["applications:read"]}]},
)
async def list_applications(
    request: Request,
    status: ApplicationStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> Any:
    principal = require_admin_principal(request, required_scope="applications:read")
    items, next_cursor = _repo(request).list_applications(
        principal.tenant_id, status=status, limit=limit, cursor=cursor
    )
    return {"items": items, "count": len(items), "next_cursor": next_cursor}


@router.get(
    "/applications/{application_id}",
    response_model=ApplicationItem,
    responses=_DETAIL_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["applications:read"]}]},
)
async def get_application(request: Request, application_id: str) -> Any:
    principal = require_admin_principal(request, required_scope="applications:read")
    if not _UUID_RE.fullmatch(application_id):
        return _bad_uuid("application_id")
    item = _repo(request).get_application(principal.tenant_id, application_id)
    if item is None:
        return _not_found("Application")
    return item


@router.get(
    "/credentials",
    response_model=CredentialListResponse,
    responses=_COMMON_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["credentials:read"]}]},
)
async def list_credentials(
    request: Request,
    application_id: str | None = Query(default=None),
    status: CredentialStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> Any:
    principal = require_admin_principal(request, required_scope="credentials:read")
    if application_id is not None and not _UUID_RE.fullmatch(application_id):
        return _bad_uuid("application_id")
    items, next_cursor = _repo(request).list_credentials(
        principal.tenant_id,
        application_id=application_id,
        status=status,
        limit=limit,
        cursor=cursor,
    )
    return {"items": items, "count": len(items), "next_cursor": next_cursor}


@router.get(
    "/credentials/{credential_id}",
    response_model=CredentialDetail,
    responses=_DETAIL_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["credentials:read"]}]},
)
async def get_credential(request: Request, credential_id: str) -> Any:
    principal = require_admin_principal(request, required_scope="credentials:read")
    if not _UUID_RE.fullmatch(credential_id):
        return _bad_uuid("credential_id")
    item = _repo(request).get_credential(principal.tenant_id, credential_id)
    if item is None:
        return _not_found("Credential")
    return item


@router.get(
    "/keys",
    response_model=KeyListResponse,
    responses=_COMMON_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["keys:read"]}]},
)
async def list_keys(
    request: Request,
    purpose: KeyPurpose | None = Query(default=None),
    state: KeyState | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> Any:
    principal = require_admin_principal(request, required_scope="keys:read")
    items, next_cursor = _repo(request).list_keys(
        principal.tenant_id, purpose=purpose, state=state, limit=limit, cursor=cursor
    )
    return {"items": items, "count": len(items), "next_cursor": next_cursor}


@router.get(
    "/policies",
    response_model=PolicyListResponse,
    responses=_COMMON_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["policies:read"]}]},
)
async def list_policies(
    request: Request,
    scope_type: PolicyScopeType | None = Query(default=None),
    status: PolicyStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> Any:
    principal = require_admin_principal(request, required_scope="policies:read")
    items, next_cursor = _repo(request).list_policies(
        principal.tenant_id,
        scope_type=scope_type,
        status=status,
        limit=limit,
        cursor=cursor,
    )
    return {"items": items, "count": len(items), "next_cursor": next_cursor}


@router.get(
    "/events",
    response_model=EventListResponse,
    responses=_COMMON_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["audit:read"]}]},
)
async def list_events(
    request: Request,
    event_type: str | None = Query(
        default=None,
        max_length=64,
        pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$",
    ),
    event_class: EventClass | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> Any:
    # Strictly requires control/audit authorization + dedicated control pool.
    principal = require_admin_principal(request, required_scope="audit:read")
    items, next_cursor = _repo(request).list_events(
        principal.tenant_id,
        event_type=event_type,
        event_class=event_class,
        limit=limit,
        cursor=cursor,
    )
    return {"items": items, "count": len(items), "next_cursor": next_cursor}


@router.get(
    "/rotation-workflows",
    response_model=RotationWorkflowListResponse,
    responses=_COMMON_ERROR_RESPONSES,
    openapi_extra={"security": [{"adminSessionCookie": ["credentials:read"]}]},
)
async def list_rotation_workflows(
    request: Request,
    workflow_state: WorkflowState | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=512),
) -> Any:
    principal = require_admin_principal(request, required_scope="credentials:read")
    items, next_cursor = _repo(request).list_rotation_workflows(
        principal.tenant_id,
        workflow_state=workflow_state,
        limit=limit,
        cursor=cursor,
    )
    return {"items": items, "count": len(items), "next_cursor": next_cursor}
