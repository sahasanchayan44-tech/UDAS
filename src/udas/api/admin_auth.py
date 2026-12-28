"""Fail-closed administrative authentication boundary for Phase 4B `/v1/*` routes.

Per DEC-13-01 (approved Option A):
- Full WebAuthn browser session auth is NOT implemented here (exact session/step-up
  durations remain deployment-specific).
- When no `AdminAuthVerifier` is configured on the FastAPI app, ALL `/v1/*`
  endpoints fail closed with HTTP 503 (`admin_auth_not_configured`).
- `/v1/events` additionally requires explicit `audit:read` scope (never granted
  to ordinary runtime identities).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fastapi import Request

from udas.database.errors import DatabaseError, PermissionDeniedError
from udas.database.tenant import validate_canonical_tenant_id


class AdminAuthNotConfiguredError(DatabaseError):
    code = "admin_auth_not_configured"
    http_status = 503

    def __init__(self) -> None:
        super().__init__("Administrative authentication is not configured.")


class UnauthorizedError(DatabaseError):
    code = "unauthorized"
    http_status = 401

    def __init__(self) -> None:
        super().__init__("Authentication is required.")


@dataclass(frozen=True, slots=True)
class AdminPrincipal:
    tenant_id: str
    principal_id: str
    role: str
    scopes: frozenset[str]


class AdminAuthVerifier(Protocol):
    """Port for verifying administrative session/credential on `/v1/*` routes."""

    def verify_request(self, request: Request) -> AdminPrincipal | None:
        """Return verified principal or None if missing/invalid."""


def require_admin_principal(request: Request, *, required_scope: str) -> AdminPrincipal:
    verifier: AdminAuthVerifier | None = getattr(request.app.state, "admin_verifier", None)
    if verifier is None:
        raise AdminAuthNotConfiguredError()
    principal = verifier.verify_request(request)
    if principal is None:
        raise UnauthorizedError()
    validate_canonical_tenant_id(principal.tenant_id)
    if required_scope not in principal.scopes:
        raise PermissionDeniedError()
    return principal
