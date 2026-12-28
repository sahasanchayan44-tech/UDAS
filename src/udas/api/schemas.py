"""Typed Pydantic response and error schemas for UDAS Phase 4B `/v1/*` and health APIs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    code: str
    message: str


class ErrorEnvelope(BaseModel):
    error: ErrorDetail
    correlation_id: str | None = None


class HealthLiveResponse(BaseModel):
    status: str = Field(examples=["alive"])


class HealthReadyResponse(BaseModel):
    status: str = Field(examples=["ready"])
    database: str = Field(examples=["up"])


class ApplicationItem(BaseModel):
    id: str
    slug: str
    name: str
    client_type: str
    status: str
    auth_epoch: int
    created_at: str | None
    updated_at: str | None


class ApplicationListResponse(BaseModel):
    items: list[ApplicationItem]
    count: int
    next_cursor: str | None = None


class CredentialItem(BaseModel):
    credential_id: str
    application_id: str
    public_id: str
    status: str
    policy_version_id: str
    single_use: bool
    max_uses: int | None
    use_count: int
    state_epoch: int
    created_at: str | None
    expires_at: str | None
    rotation_grace_deadline_at: str | None


class CredentialDetail(CredentialItem):
    rotation_grace_seconds: int | None
    credential_rotation_grace_seconds: int | None


class CredentialListResponse(BaseModel):
    items: list[CredentialItem]
    count: int
    next_cursor: str | None = None


class KeyItem(BaseModel):
    key_id: str
    scope_id: str
    scope_type: str
    scope_key: str
    purpose: str
    algorithm_profile: str
    provider_ref: str
    provider_native_version: int | None
    state: str
    registry_epoch: int
    created_at: str | None
    state_changed_at: str | None


class KeyListResponse(BaseModel):
    items: list[KeyItem]
    count: int
    next_cursor: str | None = None


class PolicyItem(BaseModel):
    id: str
    application_id: str | None
    scope_type: str
    protocol: str
    name: str
    status: str
    created_at: str | None
    updated_at: str | None


class PolicyListResponse(BaseModel):
    items: list[PolicyItem]
    count: int
    next_cursor: str | None = None


class EventItem(BaseModel):
    event_id: str
    event_class: str
    event_type: str
    actor_ref: str | None
    operation_ref: str
    target_metadata: dict[str, Any]
    created_at_ms: int
    created_at: str | None


class EventListResponse(BaseModel):
    items: list[EventItem]
    count: int
    next_cursor: str | None = None


class RotationWorkflowItem(BaseModel):
    rotation_id: str
    application_id: str
    old_credential_id: str
    reserved_replacement_credential_id: str
    trigger_kind: str
    rotation_mode: str
    workflow_state: str
    effective_interval_seconds: int
    effective_grace_seconds: int
    created_at: str | None
    updated_at: str | None
    completed_at: str | None
    aborted_at: str | None


class RotationWorkflowListResponse(BaseModel):
    items: list[RotationWorkflowItem]
    count: int
    next_cursor: str | None = None
