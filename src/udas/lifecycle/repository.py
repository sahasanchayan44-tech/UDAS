"""Lifecycle repository boundary and non-durable in-memory test repository."""

from __future__ import annotations

from dataclasses import replace
from typing import Protocol
from uuid import UUID

from .models import (
    CredentialRecord,
    DuplicateCredentialError,
    LifecycleRepositoryError,
)


class CredentialRepository(Protocol):
    """Operations required by the lifecycle service, always scoped by tenant/app."""

    def create(self, record: CredentialRecord) -> None:
        """Create a credential and its verifier metadata as one repository call."""

    def get_by_id(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> CredentialRecord | None:
        """Return a scoped record or None for unknown/out-of-scope identifiers."""

    def get_by_public_id(
        self, tenant_id: UUID, application_id: UUID, public_id: str
    ) -> CredentialRecord | None:
        """Return a scoped record or None for unknown/out-of-scope public IDs."""

    def list_for_application(
        self, tenant_id: UUID, application_id: UUID
    ) -> tuple[CredentialRecord, ...]:
        """List records within exactly one tenant/application scope."""

    def update(self, record: CredentialRecord) -> None:
        """Replace lifecycle data while preserving immutable identity/verifier data."""


class InMemoryCredentialRepository:
    """Process-local repository for tests; not durable or transaction-safe storage."""

    def __init__(self) -> None:
        self._records: dict[UUID, CredentialRecord] = {}
        self._public_ids: dict[tuple[UUID, UUID, str], UUID] = {}

    @staticmethod
    def _copy(record: CredentialRecord) -> CredentialRecord:
        # Models and nested policy/verifier references are immutable. A fresh
        # record object also prevents callers from relying on internal identity.
        return replace(record)

    def create(self, record: CredentialRecord) -> None:
        if not isinstance(record, CredentialRecord):
            raise LifecycleRepositoryError()
        public_key = (record.tenant_id, record.application_id, record.public_id)
        if record.credential_id in self._records or public_key in self._public_ids:
            raise DuplicateCredentialError()
        try:
            self._records[record.credential_id] = self._copy(record)
            self._public_ids[public_key] = record.credential_id
        except Exception:
            self._records.pop(record.credential_id, None)
            self._public_ids.pop(public_key, None)
            raise LifecycleRepositoryError() from None

    def get_by_id(
        self, tenant_id: UUID, application_id: UUID, credential_id: UUID
    ) -> CredentialRecord | None:
        record = self._records.get(credential_id)
        if (
            record is None
            or record.tenant_id != tenant_id
            or record.application_id != application_id
        ):
            return None
        return self._copy(record)

    def get_by_public_id(
        self, tenant_id: UUID, application_id: UUID, public_id: str
    ) -> CredentialRecord | None:
        credential_id = self._public_ids.get((tenant_id, application_id, public_id))
        if credential_id is None:
            return None
        record = self._records.get(credential_id)
        return None if record is None else self._copy(record)

    def list_for_application(
        self, tenant_id: UUID, application_id: UUID
    ) -> tuple[CredentialRecord, ...]:
        records = (
            record
            for record in self._records.values()
            if record.tenant_id == tenant_id and record.application_id == application_id
        )
        return tuple(self._copy(record) for record in sorted(records, key=lambda item: str(item.credential_id)))

    def update(self, record: CredentialRecord) -> None:
        if not isinstance(record, CredentialRecord):
            raise LifecycleRepositoryError()
        previous = self._records.get(record.credential_id)
        if previous is None:
            raise LifecycleRepositoryError()
        if (
            previous.tenant_id != record.tenant_id
            or previous.application_id != record.application_id
            or previous.public_id != record.public_id
            or previous.protocol is not record.protocol
            or previous.created_at != record.created_at
            or previous.expires_at != record.expires_at
            or previous.policy_snapshot != record.policy_snapshot
            or previous.verifier != record.verifier
        ):
            raise LifecycleRepositoryError()
        self._records[record.credential_id] = self._copy(record)

