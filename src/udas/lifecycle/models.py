"""Immutable, non-secret credential lifecycle domain models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from uuid import UUID

from udas.crypto.key_provider import KeyPurpose, KeyVersion
from udas.crypto.token import PUBLIC_ID_BYTES, decode_base64url
from udas.policy.models import EffectivePolicy
from udas.policy.validation import validate_effective_policy


class LifecycleError(Exception):
    """Base class for sanitized lifecycle errors."""


class InvalidCredentialError(LifecycleError):
    def __init__(self) -> None:
        super().__init__("credential metadata is invalid")


class CredentialNotFoundError(LifecycleError):
    def __init__(self) -> None:
        super().__init__("credential was not found")


class InvalidTransitionError(LifecycleError):
    def __init__(self) -> None:
        super().__init__("credential lifecycle transition is not permitted")


class CredentialExpiredError(LifecycleError):
    def __init__(self) -> None:
        super().__init__("credential is expired")


class DuplicateCredentialError(LifecycleError):
    def __init__(self) -> None:
        super().__init__("credential identifier already exists")


class LifecycleRepositoryError(LifecycleError):
    def __init__(self) -> None:
        super().__init__("credential repository operation failed")


class CredentialStatus(str, Enum):
    CREATED = "created"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    CONSUMED = "consumed"
    EXPIRED = "expired"
    REVOKED = "revoked"


class CredentialProtocol(str, Enum):
    BEARER = "bearer"


class LifecycleEventType(str, Enum):
    REGISTERED = "credential_registered"
    SUSPENDED = "credential_suspended"
    REACTIVATED = "credential_reactivated"
    REVOKED = "credential_revoked"
    EXPIRED = "credential_expired"
    CONSUMED = "credential_consumed"


def _aware(value: object) -> bool:
    return (
        isinstance(value, datetime)
        and value.tzinfo is not None
        and value.utcoffset() is not None
    )


@dataclass(frozen=True, slots=True, repr=False)
class VerifierMetadata:
    """Stored HMAC verifier and exact logical/provider version reference."""

    verifier_id: UUID
    verifier_hash: bytes = field(repr=False)
    key_version: KeyVersion
    algorithm: str = "HMAC-SHA-256"

    def __post_init__(self) -> None:
        if (
            not isinstance(self.verifier_id, UUID)
            or not isinstance(self.verifier_hash, bytes)
            or len(self.verifier_hash) != 32
            or not isinstance(self.key_version, KeyVersion)
            or self.key_version.purpose is not KeyPurpose.BEARER_VERIFIER
            or self.algorithm != "HMAC-SHA-256"
        ):
            raise InvalidCredentialError()

    def __repr__(self) -> str:
        return (
            "VerifierMetadata(verifier_id="
            f"{self.verifier_id!r}, verifier_hash=<redacted>, "
            f"key_version={self.key_version!r}, algorithm={self.algorithm!r})"
        )


@dataclass(frozen=True, slots=True, repr=False)
class CredentialRecord:
    """Repository record. Contains a verifier, never a bearer token or secret."""

    credential_id: UUID
    tenant_id: UUID
    application_id: UUID
    public_id: str
    protocol: CredentialProtocol
    status: CredentialStatus
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    use_count: int
    single_use: bool
    max_uses: int | None
    policy_snapshot: EffectivePolicy
    verifier: VerifierMetadata

    def __post_init__(self) -> None:
        try:
            valid_public_id = (
                isinstance(self.public_id, str)
                and len(decode_base64url(self.public_id, expected_length=PUBLIC_ID_BYTES))
                == PUBLIC_ID_BYTES
            )
        except Exception:
            valid_public_id = False
        if (
            not all(
                isinstance(value, UUID)
                for value in (self.credential_id, self.tenant_id, self.application_id)
            )
            or not valid_public_id
            or self.protocol is not CredentialProtocol.BEARER
            or not isinstance(self.status, CredentialStatus)
            or not _aware(self.created_at)
            or (self.expires_at is not None and not _aware(self.expires_at))
            or (self.revoked_at is not None and not _aware(self.revoked_at))
            or (self.expires_at is not None and self.expires_at <= self.created_at)
            or (self.revoked_at is not None and self.status is not CredentialStatus.REVOKED)
            or (self.status is CredentialStatus.REVOKED and self.revoked_at is None)
            or (self.status is CredentialStatus.EXPIRED and self.expires_at is None)
            or (self.revoked_at is not None and self.revoked_at < self.created_at)
            or isinstance(self.use_count, bool)
            or not isinstance(self.use_count, int)
            or self.use_count < 0
            or not isinstance(self.single_use, bool)
            or (self.max_uses is not None and (
                isinstance(self.max_uses, bool)
                or not isinstance(self.max_uses, int)
                or self.max_uses < 1
            ))
            or (self.max_uses is not None and self.use_count > self.max_uses)
            or (self.single_use and self.max_uses not in (None, 1))
            or not isinstance(self.policy_snapshot, EffectivePolicy)
            or validate_effective_policy(self.policy_snapshot)
            or self.single_use != self.policy_snapshot.single_use
            or self.max_uses != self.policy_snapshot.max_uses
            or not isinstance(self.verifier, VerifierMetadata)
        ):
            raise InvalidCredentialError()
        if self.status is CredentialStatus.CONSUMED and (
            self.max_uses is None or self.use_count < self.max_uses
        ):
            raise InvalidCredentialError()
        if self.policy_snapshot.max_ttl_seconds is not None and self.expires_at is None:
            raise InvalidCredentialError()
        if self.expires_at is not None and self.policy_snapshot.max_ttl_seconds is not None:
            if (self.expires_at - self.created_at).total_seconds() > self.policy_snapshot.max_ttl_seconds:
                raise InvalidCredentialError()

    def __repr__(self) -> str:
        return (
            "CredentialRecord(credential_id="
            f"{self.credential_id!r}, tenant_id={self.tenant_id!r}, "
            f"application_id={self.application_id!r}, public_id={self.public_id!r}, "
            f"protocol={self.protocol.value!r}, status={self.status.value!r}, "
            f"created_at={self.created_at!r}, expires_at={self.expires_at!r}, "
            f"revoked_at={self.revoked_at!r}, use_count={self.use_count!r}, "
            f"single_use={self.single_use!r}, max_uses={self.max_uses!r}, "
            f"policy_snapshot={self.policy_snapshot!r}, verifier=<redacted>)"
        )


@dataclass(frozen=True, slots=True)
class CredentialView:
    """Non-secret credential representation safe for a lifecycle caller."""

    credential_id: UUID
    tenant_id: UUID
    application_id: UUID
    public_id: str
    protocol: CredentialProtocol
    status: CredentialStatus
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    use_count: int
    single_use: bool
    max_uses: int | None
    policy_snapshot: EffectivePolicy

    @classmethod
    def from_record(cls, record: CredentialRecord) -> CredentialView:
        return cls(
            credential_id=record.credential_id,
            tenant_id=record.tenant_id,
            application_id=record.application_id,
            public_id=record.public_id,
            protocol=record.protocol,
            status=record.status,
            created_at=record.created_at,
            expires_at=record.expires_at,
            revoked_at=record.revoked_at,
            use_count=record.use_count,
            single_use=record.single_use,
            max_uses=record.max_uses,
            policy_snapshot=record.policy_snapshot,
        )


@dataclass(frozen=True, slots=True)
class LifecycleEvent:
    """Safe event representation; no verifier, token, secret, or actor data."""

    event_id: UUID
    event_type: LifecycleEventType
    credential_id: UUID
    tenant_id: UUID
    application_id: UUID
    public_id: str
    occurred_at: datetime
    previous_status: CredentialStatus | None
    new_status: CredentialStatus

    def __post_init__(self) -> None:
        try:
            public_id_valid = (
                isinstance(self.public_id, str)
                and len(decode_base64url(self.public_id, expected_length=PUBLIC_ID_BYTES))
                == PUBLIC_ID_BYTES
            )
        except Exception:
            public_id_valid = False
        if (
            not all(
                isinstance(value, UUID)
                for value in (
                    self.event_id,
                    self.credential_id,
                    self.tenant_id,
                    self.application_id,
                )
            )
            or not isinstance(self.event_type, LifecycleEventType)
            or not public_id_valid
            or not _aware(self.occurred_at)
            or (
                self.previous_status is not None
                and not isinstance(self.previous_status, CredentialStatus)
            )
            or not isinstance(self.new_status, CredentialStatus)
        ):
            raise InvalidCredentialError()


@dataclass(frozen=True, slots=True, repr=False)
class LifecycleResult:
    """Result of a lifecycle operation; token is present only on registration."""

    credential: CredentialView
    events: tuple[LifecycleEvent, ...] = ()
    delivery_token: str | None = field(default=None, repr=False)

    def __repr__(self) -> str:
        return (
            f"LifecycleResult(credential={self.credential!r}, events={self.events!r}, "
            "delivery_token=<redacted>)"
        )

