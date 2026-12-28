"""Policy structure, hierarchy compatibility and validity validation."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timedelta
from typing import TypeAlias

from .errors import PolicyIssue, PolicyValidationError
from .models import (
    ApplicationPolicy,
    CredentialRestrictions,
    CredentialState,
    CredentialStatus,
    CredentialValidity,
    EffectivePolicy,
    GlobalPolicy,
)

PolicyLayer: TypeAlias = GlobalPolicy | ApplicationPolicy | CredentialRestrictions


def _aware(value: object) -> bool:
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


def _issue(field: str, code: str, scope: str) -> PolicyIssue:
    return PolicyIssue(field=field, code=code, scope=scope)


def _validate_layer(layer: object, expected_type: type, scope: str) -> list[PolicyIssue]:
    if not isinstance(layer, expected_type):
        return [_issue("policy", "invalid_policy_type", scope)]

    issues: list[PolicyIssue] = []
    if isinstance(layer, ApplicationPolicy):
        if (
            isinstance(layer.secret_length_bytes, bool)
            or not isinstance(layer.secret_length_bytes, int)
            or not 16 <= layer.secret_length_bytes <= 32
        ):
            issues.append(_issue("secret_length_bytes", "out_of_range", scope))

    entropy = layer.min_entropy_bits
    if isinstance(layer, GlobalPolicy) and entropy is None:
        issues.append(_issue("min_entropy_bits", "required_at_global_scope", scope))
    elif entropy is not None and (
        isinstance(entropy, bool)
        or not isinstance(entropy, (int, float))
        or not math.isfinite(entropy)
        or entropy < 128
    ):
        issues.append(_issue("min_entropy_bits", "below_minimum_or_invalid", scope))

    ttl = layer.max_ttl_seconds
    if ttl is not None and (
        isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1
    ):
        issues.append(_issue("max_ttl_seconds", "must_be_positive_integer_or_none", scope))

    if not isinstance(layer.single_use, bool):
        issues.append(_issue("single_use", "must_be_boolean", scope))

    max_uses = layer.max_uses
    if max_uses is not None and (
        isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses < 1
    ):
        issues.append(_issue("max_uses", "must_be_positive_integer_or_none", scope))
    if layer.single_use is True and isinstance(max_uses, int) and not isinstance(max_uses, bool) and max_uses > 1:
        issues.append(_issue("max_uses", "contradicts_single_use", scope))

    rotation = layer.rotation_grace_seconds
    if isinstance(layer, GlobalPolicy) and rotation is None:
        issues.append(_issue("rotation_grace_seconds", "required_at_global_scope", scope))
    elif rotation is not None and (
        isinstance(rotation, bool) or not isinstance(rotation, int) or rotation < 0
    ):
        issues.append(_issue("rotation_grace_seconds", "must_be_nonnegative_integer_or_none", scope))

    scopes = layer.allowed_scopes
    if scopes is not None and (
        not isinstance(scopes, frozenset)
        or any(not isinstance(item, str) or not item for item in scopes)
    ):
        issues.append(_issue("allowed_scopes", "must_be_frozenset_of_nonempty_strings_or_none", scope))

    cidrs = layer.allowed_ip_cidrs
    if cidrs is not None:
        if not isinstance(cidrs, tuple):
            issues.append(_issue("allowed_ip_cidrs", "must_be_tuple_or_none", scope))
        else:
            for value in cidrs:
                if not isinstance(value, str):
                    issues.append(_issue("allowed_ip_cidrs", "invalid_network", scope))
                    break
                try:
                    ipaddress.ip_network(value, strict=True)
                except ValueError:
                    issues.append(_issue("allowed_ip_cidrs", "invalid_network", scope))
                    break
    return issues


def validate_policy_structure(
    global_policy: object,
    application_policy: object,
    credential_restrictions: object | None = None,
) -> tuple[PolicyIssue, ...]:
    """Validate types and individual field shapes without composing layers."""

    issues = _validate_layer(global_policy, GlobalPolicy, "global")
    issues.extend(_validate_layer(application_policy, ApplicationPolicy, "application"))
    if credential_restrictions is not None:
        issues.extend(
            _validate_layer(credential_restrictions, CredentialRestrictions, "credential")
        )
    return tuple(issues)


def _intersection_scopes(
    parent: frozenset[str] | None, child: frozenset[str] | None
) -> frozenset[str] | None:
    if parent is None:
        return child
    if child is None:
        return parent
    return parent & child


def _intersection_networks(
    parent: tuple[str, ...] | None, child: tuple[str, ...] | None
) -> tuple[str, ...] | None:
    if parent is None:
        return child
    if child is None:
        return parent
    if not parent or not child:
        return ()
    intersections: set[str] = set()
    for parent_text in parent:
        parent_net = ipaddress.ip_network(parent_text, strict=True)
        for child_text in child:
            child_net = ipaddress.ip_network(child_text, strict=True)
            if parent_net.version != child_net.version:
                continue
            if parent_net.subnet_of(child_net):
                intersections.add(str(parent_net))
            elif child_net.subnet_of(parent_net):
                intersections.add(str(child_net))
    return tuple(sorted(intersections))


def validate_policy_compatibility(
    global_policy: GlobalPolicy,
    application_policy: ApplicationPolicy,
    credential_restrictions: CredentialRestrictions | None = None,
) -> tuple[PolicyIssue, ...]:
    """Validate cross-layer contradictions after structure has been checked."""

    layers: tuple[PolicyLayer, ...] = (
        (global_policy, application_policy)
        if credential_restrictions is None
        else (global_policy, application_policy, credential_restrictions)
    )
    issues: list[PolicyIssue] = []
    any_single_use = any(layer.single_use for layer in layers)
    if any_single_use:
        for layer, scope in zip(layers, ("global", "application", "credential")):
            if layer.max_uses is not None and layer.max_uses > 1:
                issues.append(_issue("max_uses", "contradicts_effective_single_use", scope))

    entropy_values = [layer.min_entropy_bits for layer in layers if layer.min_entropy_bits is not None]
    effective_entropy = max(entropy_values, default=128)
    if application_policy.secret_length_bytes * 8 < effective_entropy:
        issues.append(
            _issue("secret_length_bytes", "does_not_meet_entropy_floor", "application")
        )
    return tuple(issues)


def compile_policy(
    global_policy: GlobalPolicy,
    application_policy: ApplicationPolicy,
    credential_restrictions: CredentialRestrictions | None = None,
) -> EffectivePolicy:
    """Validate layers, then produce their monotonic immutable effective policy."""

    structural = validate_policy_structure(
        global_policy, application_policy, credential_restrictions
    )
    if structural:
        raise PolicyValidationError(structural)
    compatible = validate_policy_compatibility(
        global_policy, application_policy, credential_restrictions
    )
    if compatible:
        raise PolicyValidationError(compatible)

    layers: tuple[PolicyLayer, ...] = (
        (global_policy, application_policy)
        if credential_restrictions is None
        else (global_policy, application_policy, credential_restrictions)
    )
    entropy = max(
        (layer.min_entropy_bits for layer in layers if layer.min_entropy_bits is not None),
        default=128,
    )
    finite_ttls = [layer.max_ttl_seconds for layer in layers if layer.max_ttl_seconds is not None]
    finite_uses = [layer.max_uses for layer in layers if layer.max_uses is not None]
    finite_graces = [layer.rotation_grace_seconds for layer in layers if layer.rotation_grace_seconds is not None]

    allowed_scopes: frozenset[str] | None = None
    allowed_cidrs: tuple[str, ...] | None = None
    for layer in layers:
        allowed_scopes = _intersection_scopes(allowed_scopes, layer.allowed_scopes)
        allowed_cidrs = _intersection_networks(allowed_cidrs, layer.allowed_ip_cidrs)

    single_use = any(layer.single_use for layer in layers)
    max_uses = min(finite_uses) if finite_uses else None
    if single_use:
        max_uses = 1
    return EffectivePolicy(
        secret_length_bytes=application_policy.secret_length_bytes,
        min_entropy_bits=entropy,
        max_ttl_seconds=min(finite_ttls) if finite_ttls else None,
        single_use=single_use,
        max_uses=max_uses,
        allowed_scopes=allowed_scopes,
        allowed_ip_cidrs=allowed_cidrs,
        rotation_grace_seconds=(0 if single_use else min(finite_graces, default=0)),
    )


def validate_effective_policy(policy: object) -> tuple[PolicyIssue, ...]:
    """Validate an effective snapshot received by an integration boundary."""

    if not isinstance(policy, EffectivePolicy):
        return (_issue("policy", "invalid_effective_policy_type", "effective"),)
    issues: list[PolicyIssue] = []
    valid_secret_length = not (
        isinstance(policy.secret_length_bytes, bool)
        or not isinstance(policy.secret_length_bytes, int)
        or not 16 <= policy.secret_length_bytes <= 32
    )
    if not valid_secret_length:
        issues.append(_issue("secret_length_bytes", "out_of_range", "effective"))
    valid_entropy = not (
        isinstance(policy.min_entropy_bits, bool)
        or not isinstance(policy.min_entropy_bits, (int, float))
        or not math.isfinite(policy.min_entropy_bits)
        or policy.min_entropy_bits < 128
    )
    if not valid_entropy or (
        valid_secret_length and policy.secret_length_bytes * 8 < policy.min_entropy_bits
    ):
        issues.append(_issue("min_entropy_bits", "invalid_or_not_met", "effective"))
    if policy.max_ttl_seconds is not None and (
        isinstance(policy.max_ttl_seconds, bool)
        or not isinstance(policy.max_ttl_seconds, int)
        or policy.max_ttl_seconds < 1
    ):
        issues.append(_issue("max_ttl_seconds", "invalid_effective_value", "effective"))
    if not isinstance(policy.single_use, bool):
        issues.append(_issue("single_use", "must_be_boolean", "effective"))
    if policy.max_uses is not None and (
        isinstance(policy.max_uses, bool)
        or not isinstance(policy.max_uses, int)
        or policy.max_uses < 1
    ):
        issues.append(_issue("max_uses", "invalid_effective_value", "effective"))
    if policy.single_use and policy.max_uses != 1:
        issues.append(_issue("max_uses", "contradicts_single_use", "effective"))
    if (
        isinstance(policy.rotation_grace_seconds, bool)
        or not isinstance(policy.rotation_grace_seconds, int)
        or policy.rotation_grace_seconds < 0
        or (policy.single_use and policy.rotation_grace_seconds != 0)
    ):
        issues.append(_issue("rotation_grace_seconds", "invalid_effective_value", "effective"))
    # Reuse layer validation for immutable collection shapes and CIDR syntax.
    collection_probe = ApplicationPolicy(
        allowed_scopes=policy.allowed_scopes,
        allowed_ip_cidrs=policy.allowed_ip_cidrs,
    )
    for issue in _validate_layer(collection_probe, ApplicationPolicy, "effective"):
        if issue.field in ("allowed_scopes", "allowed_ip_cidrs"):
            issues.append(issue)
    return tuple(issues)


def validate_credential_state(
    state: object, policy: EffectivePolicy
) -> tuple[PolicyIssue, ...]:
    """Validate timestamps, lifecycle state and usage counters structurally."""

    policy_issues = validate_effective_policy(policy)
    if policy_issues:
        return policy_issues
    if not isinstance(state, CredentialState):
        return (_issue("credential", "invalid_credential_state_type", "credential"),)
    if not isinstance(state.validity, CredentialValidity):
        return (_issue("validity", "invalid_validity_type", "credential"),)
    issues: list[PolicyIssue] = []
    validity = state.validity
    if not _aware(validity.created_at):
        issues.append(_issue("created_at", "timezone_aware_timestamp_required", "credential"))
    if validity.expires_at is not None and not _aware(validity.expires_at):
        issues.append(_issue("expires_at", "timezone_aware_timestamp_required", "credential"))
    if _aware(validity.created_at) and validity.expires_at is not None and _aware(validity.expires_at):
        if validity.expires_at <= validity.created_at:
            issues.append(_issue("expires_at", "must_follow_created_at", "credential"))
        duration = validity.expires_at - validity.created_at
        if policy.max_ttl_seconds is not None and duration > timedelta(seconds=policy.max_ttl_seconds):
            issues.append(_issue("expires_at", "exceeds_max_ttl", "credential"))
    elif validity.expires_at is None and policy.max_ttl_seconds is not None:
        issues.append(_issue("expires_at", "required_by_finite_max_ttl", "credential"))
    if isinstance(state.use_count, bool) or not isinstance(state.use_count, int) or state.use_count < 0:
        issues.append(_issue("use_count", "must_be_nonnegative_integer", "credential"))
    elif policy.max_uses is not None and state.use_count > policy.max_uses:
        issues.append(_issue("use_count", "exceeds_max_uses", "credential"))
    if not isinstance(state.status, CredentialStatus):
        issues.append(_issue("status", "invalid_credential_status", "credential"))
    return tuple(issues)


def build_credential_validity(
    created_at: datetime,
    ttl_seconds: int | None,
    policy: EffectivePolicy,
) -> CredentialValidity:
    """Build validity from an explicit instant and requested TTL without guessing."""

    policy_issues = validate_effective_policy(policy)
    if policy_issues:
        raise PolicyValidationError(policy_issues)
    issues: list[PolicyIssue] = []
    if not _aware(created_at):
        issues.append(_issue("created_at", "timezone_aware_timestamp_required", "credential"))
    if ttl_seconds is None:
        if policy.max_ttl_seconds is not None:
            issues.append(_issue("ttl_seconds", "required_by_finite_max_ttl", "issuance"))
    elif isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1:
        issues.append(_issue("ttl_seconds", "must_be_positive_integer_or_none", "issuance"))
    elif policy.max_ttl_seconds is not None and ttl_seconds > policy.max_ttl_seconds:
        issues.append(_issue("ttl_seconds", "exceeds_max_ttl", "issuance"))
    if issues:
        raise PolicyValidationError(tuple(issues))
    expires_at = None
    if ttl_seconds is not None:
        try:
            expires_at = created_at + timedelta(seconds=ttl_seconds)
        except OverflowError:
            raise PolicyValidationError(
                (_issue("ttl_seconds", "outside_timestamp_range", "issuance"),)
            ) from None
    return CredentialValidity(created_at=created_at, expires_at=expires_at)
