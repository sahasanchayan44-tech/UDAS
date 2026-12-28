"""Immutable, sanitized bearer verification request and result models."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from uuid import UUID


class AuthenticationReason(str, Enum):
    AUTHENTICATED = "authenticated"
    INVALID_TOKEN = "invalid_token"
    CREDENTIAL_NOT_FOUND = "credential_not_found"
    INVALID_RECORD = "invalid_record"
    VERIFIER_MISMATCH = "verifier_mismatch"
    KEY_NOT_VERIFIABLE = "key_not_verifiable"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    CONSUMED = "consumed"
    USAGE_LIMIT_REACHED = "usage_limit_reached"
    SCOPE_NOT_ALLOWED = "scope_not_allowed"
    PEER_IP_REQUIRED = "peer_ip_required"
    PEER_IP_NOT_ALLOWED = "peer_ip_not_allowed"
    PROVIDER_FAILURE = "provider_failure"
    REPOSITORY_FAILURE = "repository_failure"
    USAGE_RECORDING_FAILURE = "usage_recording_failure"


class PublicFailureCategory(str, Enum):
    NONE = "none"
    INVALID_CREDENTIAL = "invalid_credential"
    OPERATIONAL_FAILURE = "operational_failure"


@dataclass(frozen=True, slots=True, repr=False)
class VerificationRequest:
    """Input from a trusted adapter; tenant/application IDs are trusted context."""

    bearer_token: str = field(repr=False)
    tenant_id: UUID
    application_id: UUID
    requested_scopes: frozenset[str] = frozenset()
    trusted_peer_ip: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.bearer_token, str)
            or not isinstance(self.tenant_id, UUID)
            or not isinstance(self.application_id, UUID)
            or not isinstance(self.requested_scopes, frozenset)
            or any(not isinstance(s, str) or not s for s in self.requested_scopes)
            or (self.trusted_peer_ip is not None and not isinstance(self.trusted_peer_ip, str))
        ):
            raise ValueError("verification request is invalid")
        if self.trusted_peer_ip is not None:
            try:
                ipaddress.ip_address(self.trusted_peer_ip)
            except ValueError:
                raise ValueError("verification request is invalid") from None

    def __repr__(self) -> str:
        return (
            "VerificationRequest(bearer_token=<redacted>, tenant_id="
            f"{self.tenant_id!r}, application_id={self.application_id!r}, "
            f"requested_scopes={self.requested_scopes!r}, trusted_peer_ip={self.trusted_peer_ip!r})"
        )


@dataclass(frozen=True, slots=True)
class CredentialMetadata:
    credential_id: UUID
    public_id: str
    tenant_id: UUID
    application_id: UUID
    expires_at: datetime | None
    scopes: frozenset[str] | None
    use_count: int


@dataclass(frozen=True, slots=True, repr=False)
class AuthenticationResult:
    authenticated: bool
    reason: AuthenticationReason
    public_category: PublicFailureCategory
    credential: CredentialMetadata | None = None
    authorized_scopes: frozenset[str] = frozenset()

    def __repr__(self) -> str:
        return (
            "AuthenticationResult(authenticated="
            f"{self.authenticated!r}, reason={self.reason.value!r}, "
            f"public_category={self.public_category.value!r}, credential={self.credential!r}, "
            f"authorized_scopes={self.authorized_scopes!r})"
        )
