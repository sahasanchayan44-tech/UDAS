"""Pure runtime credential eligibility evaluation; no cryptography or I/O."""

from __future__ import annotations

import ipaddress
from datetime import datetime

from .errors import PolicyIssue, PolicyValidationError
from .models import (
    CredentialState,
    CredentialStatus,
    CredentialValidity,
    EffectivePolicy,
    EligibilityReason,
    EligibilityResult,
)
from .validation import validate_credential_state, validate_effective_policy


def _aware(value: object) -> bool:
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


def is_credential_expired(state: CredentialState, now: datetime) -> bool:
    """Return whether `now` is at or beyond a credential's expiry instant."""

    if not _aware(now):
        raise PolicyValidationError(
            (PolicyIssue("now", "timezone_aware_timestamp_required", "evaluation"),)
        )
    if not isinstance(state, CredentialState) or not isinstance(
        state.validity, CredentialValidity
    ):
        raise PolicyValidationError(
            (PolicyIssue("credential", "invalid_credential_state_type", "credential"),)
        )
    if not _aware(state.validity.created_at) or (
        state.validity.expires_at is not None and not _aware(state.validity.expires_at)
    ):
        raise PolicyValidationError(
            (PolicyIssue("validity", "timezone_aware_timestamp_required", "credential"),)
        )
    if state.validity.expires_at is not None and state.validity.expires_at <= state.validity.created_at:
        raise PolicyValidationError(
            (PolicyIssue("expires_at", "must_follow_created_at", "credential"),)
        )
    if state.validity.expires_at is None:
        return False
    return now >= state.validity.expires_at


def has_usage_remaining(state: CredentialState, policy: EffectivePolicy) -> bool:
    """Return whether an additional successful use is within the effective cap."""

    policy_issues = validate_effective_policy(policy)
    if policy_issues:
        raise PolicyValidationError(policy_issues)
    if not isinstance(state, CredentialState) or (
        isinstance(state.use_count, bool)
        or not isinstance(state.use_count, int)
        or state.use_count < 0
    ):
        raise PolicyValidationError(
            (PolicyIssue("use_count", "must_be_nonnegative_integer", "credential"),)
        )
    return policy.max_uses is None or state.use_count < policy.max_uses


def evaluate_credential_eligibility(
    policy: EffectivePolicy,
    state: CredentialState,
    *,
    now: datetime,
    required_scopes: frozenset[str] = frozenset(),
    peer_ip: str | None = None,
) -> EligibilityResult:
    """Evaluate policy/lifecycle constraints without proving token authenticity.

    `peer_ip` must be resolved by the caller from the trusted transport/proxy
    boundary. This function does not inspect forwarding headers.
    """

    policy_issues = validate_effective_policy(policy)
    if policy_issues:
        raise PolicyValidationError(policy_issues)
    state_issues = validate_credential_state(state, policy)
    if state_issues:
        raise PolicyValidationError(state_issues)
    if not _aware(now):
        raise PolicyValidationError(
            (PolicyIssue("now", "timezone_aware_timestamp_required", "evaluation"),)
        )
    if not isinstance(required_scopes, frozenset) or any(
        not isinstance(scope, str) or not scope for scope in required_scopes
    ):
        raise PolicyValidationError(
            (PolicyIssue("required_scopes", "invalid_scope_set", "evaluation"),)
        )

    reasons: list[EligibilityReason] = []
    if now < state.validity.created_at:
        reasons.append(EligibilityReason.NOT_YET_VALID)
    if state.validity.expires_at is not None and now >= state.validity.expires_at:
        reasons.append(EligibilityReason.EXPIRED)
    status_reason = {
        CredentialStatus.SUSPENDED: EligibilityReason.SUSPENDED,
        CredentialStatus.REVOKED: EligibilityReason.REVOKED,
        CredentialStatus.CONSUMED: EligibilityReason.CONSUMED,
    }.get(state.status)
    if status_reason is not None:
        reasons.append(status_reason)
    if not has_usage_remaining(state, policy):
        reasons.append(EligibilityReason.USAGE_LIMIT_REACHED)
    if policy.allowed_scopes is not None and not required_scopes.issubset(
        policy.allowed_scopes
    ):
        reasons.append(EligibilityReason.SCOPE_NOT_ALLOWED)

    if policy.allowed_ip_cidrs is not None:
        if peer_ip is None:
            reasons.append(EligibilityReason.PEER_IP_REQUIRED)
        else:
            try:
                address = ipaddress.ip_address(peer_ip)
            except ValueError:
                reasons.append(EligibilityReason.PEER_IP_NOT_ALLOWED)
            else:
                allowed = any(
                    address in ipaddress.ip_network(network, strict=True)
                    for network in policy.allowed_ip_cidrs
                )
                if not allowed:
                    reasons.append(EligibilityReason.PEER_IP_NOT_ALLOWED)
    return EligibilityResult(eligible=not reasons, reasons=tuple(reasons))
