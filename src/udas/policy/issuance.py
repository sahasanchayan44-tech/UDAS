"""One-time in-memory bearer issuance using the M1.1 crypto foundation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol
from uuid import UUID

from udas.crypto.bearer import issue_bearer_verifier
from udas.crypto.key_provider import KeyProvider, KeyVersion
from udas.crypto.randomness import secure_random_bytes, secure_random_secret
from udas.crypto.token import TOKEN_PREFIX, encode_base64url

from .errors import PolicyIssue, PolicyValidationError
from .models import CredentialValidity, EffectivePolicy
from .validation import build_credential_validity, validate_effective_policy

PUBLIC_ID_LENGTH_BYTES = 12


class Clock(Protocol):
    """Clock boundary supplied by the caller for deterministic issuance."""

    def now(self) -> datetime:
        """Return a timezone-aware timestamp."""


@dataclass(frozen=True, slots=True, repr=False)
class IssuedBearerCredential:
    """One-time token plus verifier for an internal persistence caller.

    The token is returned to the issuer for one-time disclosure. Both token
    and verifier are omitted from repr to reduce accidental logging.
    """

    token: str = field(repr=False)
    public_id: bytes
    verifier_tag: bytes = field(repr=False)
    validity: CredentialValidity
    policy: EffectivePolicy
    key_version: KeyVersion
    tenant_id: UUID
    application_id: UUID

    def __repr__(self) -> str:
        return (
            "IssuedBearerCredential(token=<redacted>, public_id=<12 bytes>, "
            "verifier_tag=<redacted>, validity="
            f"{self.validity!r}, policy={self.policy!r}, "
            f"key_version={self.key_version!r}, tenant_id={self.tenant_id!r}, "
            f"application_id={self.application_id!r})"
        )


def issue_bearer_credential(
    policy: EffectivePolicy,
    provider: KeyProvider,
    key_version: KeyVersion,
    tenant_uuid: str,
    application_uuid: str,
    *,
    ttl_seconds: int | None,
    clock: Clock,
) -> IssuedBearerCredential:
    """Validate, generate, format and compute the verifier for one credential.

    Policy and validity checks run before either CSPRNG or provider use. No
    persistence, retries, logging or fallback provider is performed here.
    """

    issues = validate_effective_policy(policy)
    if issues:
        raise PolicyValidationError(issues)
    if not callable(getattr(clock, "now", None)):
        raise PolicyValidationError(
            (PolicyIssue("clock", "clock_interface_required", "issuance"),)
        )
    created_at = clock.now()
    validity = build_credential_validity(created_at, ttl_seconds, policy)

    # Policy has already been validated. These are the existing OS-backed
    # generators; no application PRNG or local key fallback is available.
    public_id = secure_random_bytes(PUBLIC_ID_LENGTH_BYTES)
    secret = secure_random_secret(
        policy.secret_length_bytes, minimum_entropy_bits=policy.min_entropy_bits
    )
    token = (
        TOKEN_PREFIX
        + encode_base64url(public_id)
        + "_"
        + encode_base64url(secret)
    )
    verifier_tag = issue_bearer_verifier(
        provider,
        key_version,
        tenant_uuid,
        application_uuid,
        public_id,
        secret,
    )
    return IssuedBearerCredential(
        token=token,
        public_id=public_id,
        verifier_tag=verifier_tag,
        validity=validity,
        policy=policy,
        key_version=key_version,
        tenant_id=UUID(tenant_uuid),
        application_id=UUID(application_uuid),
    )
