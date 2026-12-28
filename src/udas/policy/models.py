"""Immutable, provider-neutral M1 bearer policy and evaluation models."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import ClassVar


class PolicyScope(str, Enum):
    GLOBAL = "global"
    APPLICATION = "application"
    CREDENTIAL = "credential"


class CredentialStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    CONSUMED = "consumed"


class EligibilityReason(str, Enum):
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    SUSPENDED = "suspended"
    REVOKED = "revoked"
    CONSUMED = "consumed"
    USAGE_LIMIT_REACHED = "usage_limit_reached"
    SCOPE_NOT_ALLOWED = "scope_not_allowed"
    PEER_IP_REQUIRED = "peer_ip_required"
    PEER_IP_NOT_ALLOWED = "peer_ip_not_allowed"


@dataclass(frozen=True, slots=True)
class GlobalPolicy:
    """System baseline. `None` max TTL/use/scope/IP means no ceiling/filter."""

    scope: ClassVar[PolicyScope] = PolicyScope.GLOBAL
    min_entropy_bits: int | float = 128
    max_ttl_seconds: int | None = None
    single_use: bool = False
    max_uses: int | None = None
    allowed_scopes: frozenset[str] | None = None
    allowed_ip_cidrs: tuple[str, ...] | None = None
    rotation_grace_seconds: int = 0


@dataclass(frozen=True, slots=True)
class ApplicationPolicy:
    """Application policy; child constraints can only narrow the baseline."""

    scope: ClassVar[PolicyScope] = PolicyScope.APPLICATION
    secret_length_bytes: int = 32
    min_entropy_bits: int | float | None = None
    max_ttl_seconds: int | None = None
    single_use: bool = False
    max_uses: int | None = None
    allowed_scopes: frozenset[str] | None = None
    allowed_ip_cidrs: tuple[str, ...] | None = None
    rotation_grace_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class CredentialRestrictions:
    """Optional credential-level restrictions; no secret-length override."""

    scope: ClassVar[PolicyScope] = PolicyScope.CREDENTIAL
    min_entropy_bits: int | float | None = None
    max_ttl_seconds: int | None = None
    single_use: bool = False
    max_uses: int | None = None
    allowed_scopes: frozenset[str] | None = None
    allowed_ip_cidrs: tuple[str, ...] | None = None
    rotation_grace_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class EffectivePolicy:
    """Compiled policy snapshot used by issuance and pure evaluation."""

    secret_length_bytes: int
    min_entropy_bits: int | float
    max_ttl_seconds: int | None
    single_use: bool
    max_uses: int | None
    allowed_scopes: frozenset[str] | None
    allowed_ip_cidrs: tuple[str, ...] | None
    rotation_grace_seconds: int


@dataclass(frozen=True, slots=True)
class CredentialValidity:
    """Creation and expiry timestamps bound to an issued credential."""

    created_at: datetime
    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class CredentialState:
    """Non-secret state required by pure policy eligibility evaluation."""

    validity: CredentialValidity
    use_count: int = 0
    status: CredentialStatus = CredentialStatus.ACTIVE


@dataclass(frozen=True, slots=True)
class EligibilityResult:
    eligible: bool
    reasons: tuple[EligibilityReason, ...]

