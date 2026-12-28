"""Credential registration and explicit lifecycle transitions."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Callable
from uuid import UUID, uuid4

from udas.crypto.key_provider import KeyPurpose, KeyState, KeyVersion
from udas.crypto.token import decode_base64url, encode_base64url, parse_bearer_token
from udas.policy.issuance import Clock, IssuedBearerCredential
from udas.policy.models import CredentialValidity
from udas.policy.validation import validate_effective_policy

from .models import (
    CredentialExpiredError,
    CredentialNotFoundError,
    CredentialProtocol,
    CredentialRecord,
    CredentialStatus,
    CredentialView,
    DuplicateCredentialError,
    InvalidCredentialError,
    InvalidTransitionError,
    LifecycleEvent,
    LifecycleEventType,
    LifecycleRepositoryError,
    LifecycleResult,
    VerifierMetadata,
)
from .repository import CredentialRepository


class CredentialLifecycleService:
    """Domain operations over a repository; this service does not authenticate."""

    def __init__(
        self,
        repository: CredentialRepository,
        clock: Clock,
        *,
        id_factory: Callable[[], UUID] = uuid4,
    ) -> None:
        if not callable(getattr(clock, "now", None)) or not callable(id_factory):
            raise InvalidCredentialError()
        self._repository = repository
        self._clock = clock
        self._id_factory = id_factory

    def _now(self) -> datetime:
        try:
            value = self._clock.now()
        except Exception:
            raise InvalidCredentialError() from None
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise InvalidCredentialError()
        return value

    def _event(
        self,
        record: CredentialRecord,
        event_type: LifecycleEventType,
        occurred_at: datetime,
        previous_status: CredentialStatus | None,
    ) -> LifecycleEvent:
        try:
            event_id = self._id_factory()
        except Exception:
            raise InvalidCredentialError() from None
        if not isinstance(event_id, UUID):
            raise InvalidCredentialError()
        return LifecycleEvent(
            event_id=event_id,
            event_type=event_type,
            credential_id=record.credential_id,
            tenant_id=record.tenant_id,
            application_id=record.application_id,
            public_id=record.public_id,
            occurred_at=occurred_at,
            previous_status=previous_status,
            new_status=record.status,
        )

    def _get(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> CredentialRecord:
        if not all(
            isinstance(value, UUID)
            for value in (tenant_id, application_id, credential_id)
        ):
            raise InvalidCredentialError()
        try:
            record = self._repository.get_by_id(tenant_id, application_id, credential_id)
        except Exception:
            raise LifecycleRepositoryError() from None
        if record is None:
            raise CredentialNotFoundError()
        return record

    def _update(self, record: CredentialRecord) -> None:
        try:
            self._repository.update(record)
        except Exception:
            raise LifecycleRepositoryError() from None

    @staticmethod
    def _view(record: CredentialRecord) -> CredentialView:
        return CredentialView.from_record(record)

    def register_issued(
        self,
        issued: IssuedBearerCredential,
        tenant_id: UUID,
        application_id: UUID,
    ) -> LifecycleResult:
        """Register issuance metadata, retaining only the verifier and safe fields.

        The returned delivery token is intended for initial disclosure by the
        caller. It is not copied into this service or repository.
        """

        if (
            not isinstance(issued, IssuedBearerCredential)
            or not isinstance(tenant_id, UUID)
            or not isinstance(application_id, UUID)
            or issued.tenant_id != tenant_id
            or issued.application_id != application_id
            or not isinstance(issued.key_version, KeyVersion)
            or issued.key_version.purpose is not KeyPurpose.BEARER_VERIFIER
            or issued.key_version.state is not KeyState.ACTIVE
            or validate_effective_policy(issued.policy)
            or not isinstance(issued.public_id, bytes)
            or len(issued.public_id) != 12
            or not isinstance(issued.verifier_tag, bytes)
            or len(issued.verifier_tag) != 32
        ):
            raise InvalidCredentialError()
        try:
            parsed = parse_bearer_token(issued.token)
            valid_token = (
                parsed.public_id == issued.public_id
                and len(parsed.secret) == issued.policy.secret_length_bytes
                and encode_base64url(parsed.public_id) == encode_base64url(issued.public_id)
            )
        except Exception:
            raise InvalidCredentialError() from None
        if not valid_token:
            raise InvalidCredentialError()

        now = self._now()
        validity = issued.validity
        if not isinstance(validity, CredentialValidity):
            raise InvalidCredentialError()
        if (
            not isinstance(validity.created_at, datetime)
            or validity.created_at.tzinfo is None
            or validity.created_at.utcoffset() is None
            or (
                validity.expires_at is not None
                and (
                    not isinstance(validity.expires_at, datetime)
                    or validity.expires_at.tzinfo is None
                    or validity.expires_at.utcoffset() is None
                    or validity.expires_at <= validity.created_at
                )
            )
        ):
            raise InvalidCredentialError()
        if validity.created_at > now or (
            validity.expires_at is not None and now >= validity.expires_at
        ):
            raise CredentialExpiredError()
        verifier_id = self._new_id()
        credential_id = self._new_id()
        verifier = VerifierMetadata(
            verifier_id=verifier_id,
            verifier_hash=issued.verifier_tag,
            key_version=issued.key_version,
        )
        record = CredentialRecord(
            credential_id=credential_id,
            tenant_id=tenant_id,
            application_id=application_id,
            public_id=encode_base64url(issued.public_id),
            protocol=CredentialProtocol.BEARER,
            status=CredentialStatus.ACTIVE,
            created_at=validity.created_at,
            expires_at=validity.expires_at,
            revoked_at=None,
            use_count=0,
            single_use=issued.policy.single_use,
            max_uses=issued.policy.max_uses,
            policy_snapshot=issued.policy,
            verifier=verifier,
        )
        event = self._event(
            record, LifecycleEventType.REGISTERED, now, previous_status=None
        )
        try:
            self._repository.create(record)
        except Exception as error:
            if isinstance(error, DuplicateCredentialError):
                raise
            raise LifecycleRepositoryError() from None
        return LifecycleResult(
            credential=self._view(record),
            events=(event,),
            delivery_token=issued.token,
        )

    def _new_id(self) -> UUID:
        try:
            value = self._id_factory()
        except Exception:
            raise InvalidCredentialError() from None
        if not isinstance(value, UUID):
            raise InvalidCredentialError()
        return value

    def get(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> CredentialView:
        return self._view(self._get(tenant_id, application_id, credential_id))

    def get_by_public_id(
        self, tenant_id: UUID, application_id: UUID, public_id: str
    ) -> CredentialView:
        if not isinstance(tenant_id, UUID) or not isinstance(application_id, UUID):
            raise InvalidCredentialError()
        try:
            decode_base64url(public_id, expected_length=12)
        except Exception:
            raise InvalidCredentialError() from None
        try:
            record = self._repository.get_by_public_id(tenant_id, application_id, public_id)
        except Exception:
            raise LifecycleRepositoryError() from None
        if record is None:
            raise CredentialNotFoundError()
        return self._view(record)

    def list_for_application(
        self, tenant_id: UUID, application_id: UUID
    ) -> tuple[CredentialView, ...]:
        if not isinstance(tenant_id, UUID) or not isinstance(application_id, UUID):
            raise InvalidCredentialError()
        try:
            records = self._repository.list_for_application(tenant_id, application_id)
        except Exception:
            raise LifecycleRepositoryError() from None
        return tuple(self._view(record) for record in records)

    def suspend(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> LifecycleResult:
        record = self._get(tenant_id, application_id, credential_id)
        now = self._now()
        if record.status is not CredentialStatus.ACTIVE:
            raise InvalidTransitionError()
        if record.expires_at is not None and now >= record.expires_at:
            raise CredentialExpiredError()
        updated = replace(record, status=CredentialStatus.SUSPENDED)
        event = self._event(updated, LifecycleEventType.SUSPENDED, now, record.status)
        self._update(updated)
        return LifecycleResult(self._view(updated), (event,))

    def reactivate(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> LifecycleResult:
        record = self._get(tenant_id, application_id, credential_id)
        now = self._now()
        if record.status is not CredentialStatus.SUSPENDED:
            raise InvalidTransitionError()
        if record.expires_at is not None and now >= record.expires_at:
            raise CredentialExpiredError()
        updated = replace(record, status=CredentialStatus.ACTIVE)
        event = self._event(updated, LifecycleEventType.REACTIVATED, now, record.status)
        self._update(updated)
        return LifecycleResult(self._view(updated), (event,))

    def revoke(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> LifecycleResult:
        record = self._get(tenant_id, application_id, credential_id)
        if record.status is CredentialStatus.REVOKED:
            return LifecycleResult(self._view(record))
        if record.status not in (CredentialStatus.ACTIVE, CredentialStatus.SUSPENDED):
            raise InvalidTransitionError()
        now = self._now()
        updated = replace(
            record, status=CredentialStatus.REVOKED, revoked_at=now
        )
        event = self._event(updated, LifecycleEventType.REVOKED, now, record.status)
        self._update(updated)
        return LifecycleResult(self._view(updated), (event,))

    def mark_expired_if_due(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> LifecycleResult:
        """Persist Expired only when explicitly called and expiry has arrived."""

        record = self._get(tenant_id, application_id, credential_id)
        now = self._now()
        if record.status is CredentialStatus.EXPIRED:
            return LifecycleResult(self._view(record))
        if record.status not in (CredentialStatus.ACTIVE, CredentialStatus.SUSPENDED):
            raise InvalidTransitionError()
        if record.expires_at is None or now < record.expires_at:
            return LifecycleResult(self._view(record))
        updated = replace(record, status=CredentialStatus.EXPIRED)
        event = self._event(updated, LifecycleEventType.EXPIRED, now, record.status)
        self._update(updated)
        return LifecycleResult(self._view(updated), (event,))

    def record_successful_use(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> LifecycleResult:
        """Record one use after a separate successful authentication decision."""

        record = self._get(tenant_id, application_id, credential_id)
        now = self._now()
        if record.status is not CredentialStatus.ACTIVE:
            raise InvalidTransitionError()
        if now < record.created_at:
            raise InvalidTransitionError()
        if record.expires_at is not None and now >= record.expires_at:
            raise CredentialExpiredError()
        if record.max_uses is not None and record.use_count >= record.max_uses:
            raise InvalidTransitionError()
        next_count = record.use_count + 1
        consumed = record.max_uses is not None and next_count >= record.max_uses
        updated = replace(
            record,
            use_count=next_count,
            status=CredentialStatus.CONSUMED if consumed else record.status,
        )
        event = (
            self._event(updated, LifecycleEventType.CONSUMED, now, record.status)
            if consumed
            else None
        )
        self._update(updated)
        events = () if event is None else (event,)
        return LifecycleResult(self._view(updated), events)

