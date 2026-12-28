"""Staged bearer authentication decision pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from udas.crypto.bearer import verify_bearer_verifier
from udas.crypto.errors import KeyStateError, ProviderFailureError, ProviderUnavailableError
from udas.crypto.key_provider import KeyProvider
from udas.crypto.token import encode_base64url, parse_bearer_token
from udas.lifecycle import (
    CredentialExpiredError,
    CredentialLifecycleService,
    CredentialNotFoundError,
    CredentialRecord,
    CredentialRepository,
    CredentialStatus as LifecycleStatus,
    InvalidCredentialError,
    InvalidTransitionError,
    LifecycleRepositoryError,
)
from udas.policy import (
    CredentialState,
    CredentialStatus,
    CredentialValidity,
    EligibilityReason,
    evaluate_credential_eligibility,
)

from .models import (
    AuthenticationReason,
    AuthenticationResult,
    CredentialMetadata,
    PublicFailureCategory,
    VerificationRequest,
)


@dataclass(frozen=True, slots=True)
class VerificationDependencies:
    credential_repository: CredentialRepository
    lifecycle_service: CredentialLifecycleService
    key_provider: KeyProvider
    clock: object


_POLICY_REASON = {
    EligibilityReason.NOT_YET_VALID: AuthenticationReason.NOT_YET_VALID,
    EligibilityReason.EXPIRED: AuthenticationReason.EXPIRED,
    EligibilityReason.SUSPENDED: AuthenticationReason.SUSPENDED,
    EligibilityReason.REVOKED: AuthenticationReason.REVOKED,
    EligibilityReason.CONSUMED: AuthenticationReason.CONSUMED,
    EligibilityReason.USAGE_LIMIT_REACHED: AuthenticationReason.USAGE_LIMIT_REACHED,
    EligibilityReason.SCOPE_NOT_ALLOWED: AuthenticationReason.SCOPE_NOT_ALLOWED,
    EligibilityReason.PEER_IP_REQUIRED: AuthenticationReason.PEER_IP_REQUIRED,
    EligibilityReason.PEER_IP_NOT_ALLOWED: AuthenticationReason.PEER_IP_NOT_ALLOWED,
}


def _result(reason: AuthenticationReason, *, operational: bool = False) -> AuthenticationResult:
    return AuthenticationResult(
        authenticated=False,
        reason=reason,
        public_category=(
            PublicFailureCategory.OPERATIONAL_FAILURE
            if operational
            else PublicFailureCategory.INVALID_CREDENTIAL
        ),
    )


def _now(clock: object) -> datetime:
    now = clock.now()  # type: ignore[attr-defined]
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("clock returned invalid time")
    return now


def _record_is_consistent(record: object, request: VerificationRequest, public_id: str) -> bool:
    if not isinstance(record, CredentialRecord):
        return False
    return (
        record.tenant_id == request.tenant_id
        and record.application_id == request.application_id
        and record.public_id == public_id
        and record.verifier.key_version.purpose.value == "bearer-verifier"
        and record.verifier.algorithm == "HMAC-SHA-256"
        and isinstance(record.verifier.verifier_hash, bytes)
        and len(record.verifier.verifier_hash) == 32
    )


def _resolve(request: VerificationRequest, deps: VerificationDependencies, public_id: str):
    try:
        record = deps.credential_repository.get_by_public_id(
            request.tenant_id, request.application_id, public_id
        )
    except Exception:
        return None, _result(AuthenticationReason.REPOSITORY_FAILURE, operational=True)
    if record is None:
        return None, _result(AuthenticationReason.CREDENTIAL_NOT_FOUND)
    try:
        if not _record_is_consistent(record, request, public_id):
            return None, _result(AuthenticationReason.INVALID_RECORD)
    except Exception:
        return None, _result(AuthenticationReason.INVALID_RECORD)
    return record, None


def _verify(request: VerificationRequest, deps: VerificationDependencies, record: CredentialRecord, parsed) -> tuple[bool, AuthenticationResult | None]:
    try:
        valid = verify_bearer_verifier(
            deps.key_provider,
            record.verifier.key_version,
            str(record.tenant_id),
            str(record.application_id),
            parsed.public_id,
            parsed.secret,
            record.verifier.verifier_hash,
        )
    except KeyStateError:
        return False, _result(AuthenticationReason.KEY_NOT_VERIFIABLE)
    except (ProviderUnavailableError, ProviderFailureError):
        return False, _result(AuthenticationReason.PROVIDER_FAILURE, operational=True)
    except Exception:
        return False, _result(AuthenticationReason.PROVIDER_FAILURE, operational=True)
    if not valid:
        return False, _result(AuthenticationReason.VERIFIER_MISMATCH)
    return True, None


def _evaluate(request: VerificationRequest, deps: VerificationDependencies, record: CredentialRecord):
    now = _now(deps.clock)
    policy_status = {
        LifecycleStatus.ACTIVE: CredentialStatus.ACTIVE,
        LifecycleStatus.SUSPENDED: CredentialStatus.SUSPENDED,
        LifecycleStatus.REVOKED: CredentialStatus.REVOKED,
        LifecycleStatus.CONSUMED: CredentialStatus.CONSUMED,
        LifecycleStatus.EXPIRED: CredentialStatus.ACTIVE,
        LifecycleStatus.CREATED: CredentialStatus.ACTIVE,
    }[record.status]
    eligibility = evaluate_credential_eligibility(
        record.policy_snapshot,
        CredentialState(
            validity=CredentialValidity(record.created_at, record.expires_at),
            use_count=record.use_count,
            status=policy_status,
        ),
        now=now,
        required_scopes=request.requested_scopes,
        peer_ip=request.trusted_peer_ip,
    )
    if not eligibility.eligible:
        return None, _result(_POLICY_REASON[eligibility.reasons[0]])
    # Record is only reached after authentication and policy eligibility.
    return now, None


def authenticate_bearer(
    request: VerificationRequest, dependencies: VerificationDependencies
) -> AuthenticationResult:
    """Authenticate one bearer request; exceptions/results never contain secrets."""
    if not isinstance(request, VerificationRequest) or not isinstance(dependencies, VerificationDependencies):
        return _result(AuthenticationReason.INVALID_TOKEN)
    try:
        parsed = parse_bearer_token(request.bearer_token)
    except Exception:
        return _result(AuthenticationReason.INVALID_TOKEN)

    record, error = _resolve(request, dependencies, encode_base64url(parsed.public_id))
    if error is not None:
        return error
    assert record is not None

    valid, error = _verify(request, dependencies, record, parsed)
    if error is not None:
        return error
    if not valid:
        return _result(AuthenticationReason.VERIFIER_MISMATCH)

    try:
        _, error = _evaluate(request, dependencies, record)
    except Exception:
        return _result(AuthenticationReason.INVALID_RECORD)
    if error is not None:
        return error

    try:
        usage = dependencies.lifecycle_service.record_successful_use(
            request.tenant_id, request.application_id, record.credential_id
        )
    except CredentialExpiredError:
        return _result(AuthenticationReason.EXPIRED)
    except InvalidTransitionError:
        # A concurrent mutation or a stale eligibility snapshot denies safely.
        return _result(AuthenticationReason.CONSUMED)
    except (CredentialNotFoundError, InvalidCredentialError):
        return _result(AuthenticationReason.INVALID_RECORD)
    except LifecycleRepositoryError:
        return _result(AuthenticationReason.USAGE_RECORDING_FAILURE, operational=True)
    except Exception:
        return _result(AuthenticationReason.USAGE_RECORDING_FAILURE, operational=True)

    policy = usage.credential.policy_snapshot
    metadata = CredentialMetadata(
        credential_id=usage.credential.credential_id,
        public_id=usage.credential.public_id,
        tenant_id=usage.credential.tenant_id,
        application_id=usage.credential.application_id,
        expires_at=usage.credential.expires_at,
        scopes=policy.allowed_scopes,
        use_count=usage.credential.use_count,
    )
    return AuthenticationResult(
        authenticated=True,
        reason=AuthenticationReason.AUTHENTICATED,
        public_category=PublicFailureCategory.NONE,
        credential=metadata,
        authorized_scopes=(
            request.requested_scopes
            if policy.allowed_scopes is None
            else request.requested_scopes
        ),
    )
