from __future__ import annotations

import hashlib
import hmac
import io
import logging
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import UUID
from unittest.mock import patch

from udas.crypto.errors import ProviderFailureError, ProviderUnavailableError
from udas.crypto.key_provider import KeyPurpose, KeyState, KeyVersion
from udas.crypto.token import parse_bearer_token
from udas.crypto.randomness import secure_random_secret as real_secure_random_secret
from udas.policy import (
    ApplicationPolicy,
    CredentialRestrictions,
    CredentialState,
    CredentialStatus,
    CredentialValidity,
    EffectivePolicy,
    EligibilityReason,
    GlobalPolicy,
    PolicyValidationError,
    build_credential_validity,
    compile_policy,
    evaluate_credential_eligibility,
    has_usage_remaining,
    is_credential_expired,
    issue_bearer_credential,
    validate_credential_state,
    validate_policy_structure,
)

UTC = timezone.utc
NOW = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
TENANT = "00112233-4455-6677-8899-aabbccddeeff"
APPLICATION = "10213243-5465-7687-98a9-bacbdcedfe0f"
TEST_KEY = bytes(range(32))
KEY_VERSION = KeyVersion(
    UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
    KeyPurpose.BEARER_VERIFIER,
    KeyState.ACTIVE,
    "test/bearer",
    "1",
)


class FixedClock:
    def __init__(self, value: datetime) -> None:
        self.value = value

    def now(self) -> datetime:
        return self.value


class FakeProvider:
    def __init__(self, failure: Exception | None = None) -> None:
        self.failure = failure
        self.calls: list[tuple[str, bytes]] = []

    def compute_mac_for_issuance(self, key_version: KeyVersion, message: bytes) -> bytes:
        self.calls.append(("issue", message))
        if self.failure is not None:
            raise self.failure
        return hmac.new(TEST_KEY, message, hashlib.sha256).digest()

    def compute_mac_for_verification(self, key_version: KeyVersion, message: bytes) -> bytes:
        self.calls.append(("verify", message))
        if self.failure is not None:
            raise self.failure
        return hmac.new(TEST_KEY, message, hashlib.sha256).digest()


def effective(**app_fields: object) -> EffectivePolicy:
    return compile_policy(GlobalPolicy(), ApplicationPolicy(**app_fields))  # type: ignore[arg-type]


class PolicyStructureTests(unittest.TestCase):
    def test_default_policy_and_secret_length_boundaries(self) -> None:
        default = compile_policy(GlobalPolicy(), ApplicationPolicy())
        self.assertEqual(default.secret_length_bytes, 32)
        self.assertEqual(default.min_entropy_bits, 128)
        self.assertIsNone(default.max_ttl_seconds)
        self.assertFalse(default.single_use)
        self.assertIsNone(default.max_uses)

        for length in (16, 32):
            self.assertEqual(effective(secret_length_bytes=length).secret_length_bytes, length)

    def test_secret_length_and_entropy_floor_reject_invalid_combinations(self) -> None:
        for length in (15, 33, True, 16.0):
            with self.subTest(length=length), self.assertRaises(PolicyValidationError) as caught:
                compile_policy(GlobalPolicy(), ApplicationPolicy(secret_length_bytes=length))  # type: ignore[arg-type]
            self.assertNotIn(str(length), str(caught.exception))
        with self.assertRaises(PolicyValidationError) as caught:
            compile_policy(
                GlobalPolicy(),
                ApplicationPolicy(secret_length_bytes=16, min_entropy_bits=129),
            )
        self.assertIn("does_not_meet_entropy_floor", str(caught.exception))

    def test_field_types_and_duration_values_are_strict(self) -> None:
        cases = (
            ApplicationPolicy(single_use=1),  # type: ignore[arg-type]
            ApplicationPolicy(max_ttl_seconds=0),
            ApplicationPolicy(max_ttl_seconds=True),  # type: ignore[arg-type]
            ApplicationPolicy(max_uses=0),
            ApplicationPolicy(max_uses=False),  # type: ignore[arg-type]
            ApplicationPolicy(rotation_grace_seconds=-1),
            ApplicationPolicy(rotation_grace_seconds=True),  # type: ignore[arg-type]
            ApplicationPolicy(allowed_scopes={"a"}),  # type: ignore[arg-type]
            ApplicationPolicy(allowed_scopes=frozenset({""})),
            ApplicationPolicy(allowed_ip_cidrs=("not-a-network",)),
            GlobalPolicy(min_entropy_bits=127),
            GlobalPolicy(min_entropy_bits=None),  # type: ignore[arg-type]
            GlobalPolicy(min_entropy_bits=float("inf")),
            GlobalPolicy(rotation_grace_seconds=None),  # type: ignore[arg-type]
        )
        for policy in cases:
            with self.subTest(policy_type=type(policy).__name__), self.assertRaises(
                PolicyValidationError
            ):
                compile_policy(GlobalPolicy(), policy)

    def test_policy_layer_types_are_validated(self) -> None:
        issues = validate_policy_structure(object(), ApplicationPolicy())
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].code, "invalid_policy_type")

    def test_monotonic_ttl_use_entropy_and_scope_composition(self) -> None:
        policy = compile_policy(
            GlobalPolicy(
                min_entropy_bits=128,
                max_ttl_seconds=3600,
                max_uses=10,
                allowed_scopes=frozenset({"read", "write"}),
            ),
            ApplicationPolicy(
                min_entropy_bits=160,
                max_ttl_seconds=1800,
                max_uses=5,
                allowed_scopes=frozenset({"read", "write", "admin"}),
            ),
            CredentialRestrictions(
                min_entropy_bits=192,
                max_ttl_seconds=600,
                max_uses=3,
                allowed_scopes=frozenset({"read"}),
            ),
        )
        self.assertEqual(policy.min_entropy_bits, 192)
        self.assertEqual(policy.max_ttl_seconds, 600)
        self.assertEqual(policy.max_uses, 3)
        self.assertEqual(policy.allowed_scopes, frozenset({"read"}))

    def test_single_use_max_uses_contradictions_are_rejected(self) -> None:
        with self.assertRaises(PolicyValidationError):
            compile_policy(GlobalPolicy(), ApplicationPolicy(single_use=True, max_uses=2))
        with self.assertRaises(PolicyValidationError):
            compile_policy(
                GlobalPolicy(single_use=True),
                ApplicationPolicy(max_uses=2),
            )
        one = compile_policy(
            GlobalPolicy(), ApplicationPolicy(single_use=True, max_uses=1)
        )
        self.assertTrue(one.single_use)
        self.assertEqual(one.max_uses, 1)

    def test_unlimited_use_and_empty_scope_semantics(self) -> None:
        policy = compile_policy(
            GlobalPolicy(allowed_scopes=frozenset({"read"})),
            ApplicationPolicy(max_uses=None, allowed_scopes=frozenset()),
        )
        self.assertIsNone(policy.max_uses)
        self.assertEqual(policy.allowed_scopes, frozenset())

    def test_ip_cidr_intersection_and_empty_deny_all(self) -> None:
        policy = compile_policy(
            GlobalPolicy(allowed_ip_cidrs=("10.0.0.0/8",)),
            ApplicationPolicy(allowed_ip_cidrs=("10.1.0.0/16", "192.0.2.0/24")),
            CredentialRestrictions(allowed_ip_cidrs=("10.1.2.0/24",)),
        )
        self.assertEqual(policy.allowed_ip_cidrs, ("10.1.2.0/24",))
        denied = compile_policy(
            GlobalPolicy(allowed_ip_cidrs=()), ApplicationPolicy()
        )
        self.assertEqual(denied.allowed_ip_cidrs, ())

    def test_rotation_grace_composes_and_single_use_forces_zero(self) -> None:
        policy = compile_policy(
            GlobalPolicy(rotation_grace_seconds=120),
            ApplicationPolicy(rotation_grace_seconds=60),
            CredentialRestrictions(rotation_grace_seconds=30),
        )
        self.assertEqual(policy.rotation_grace_seconds, 30)
        single = compile_policy(
            GlobalPolicy(rotation_grace_seconds=90),
            ApplicationPolicy(single_use=True, rotation_grace_seconds=20),
        )
        self.assertEqual(single.rotation_grace_seconds, 0)


class ValidityAndEvaluationTests(unittest.TestCase):
    def test_ttl_creation_and_non_expiring_policy_semantics(self) -> None:
        policy = effective(max_ttl_seconds=60)
        validity = build_credential_validity(NOW, 60, policy)
        self.assertEqual(validity.created_at, NOW)
        self.assertEqual(validity.expires_at, NOW + timedelta(seconds=60))
        with self.assertRaises(PolicyValidationError):
            build_credential_validity(NOW, 61, policy)
        with self.assertRaises(PolicyValidationError):
            build_credential_validity(NOW, None, policy)

        unbounded = effective()
        self.assertIsNone(build_credential_validity(NOW, None, unbounded).expires_at)
        self.assertEqual(
            build_credential_validity(NOW, 60, unbounded).expires_at,
            NOW + timedelta(seconds=60),
        )

    def test_invalid_and_missing_timestamps_are_rejected(self) -> None:
        policy = effective()
        with self.assertRaises(PolicyValidationError):
            build_credential_validity(datetime(2030, 1, 1), 10, policy)
        with self.assertRaises(PolicyValidationError):
            build_credential_validity(NOW, 0, policy)
        bad_state = CredentialState(CredentialValidity(datetime(2030, 1, 1), None))
        self.assertTrue(validate_credential_state(bad_state, policy))
        with self.assertRaises(PolicyValidationError):
            evaluate_credential_eligibility(policy, bad_state, now=NOW)

    def test_expiration_before_at_and_after_boundary(self) -> None:
        policy = effective()
        state = CredentialState(
            CredentialValidity(NOW, NOW + timedelta(seconds=10))
        )
        self.assertFalse(is_credential_expired(state, NOW + timedelta(seconds=9)))
        self.assertTrue(is_credential_expired(state, NOW + timedelta(seconds=10)))
        self.assertTrue(is_credential_expired(state, NOW + timedelta(seconds=11)))
        before = evaluate_credential_eligibility(
            policy, state, now=NOW + timedelta(seconds=9)
        )
        at = evaluate_credential_eligibility(
            policy, state, now=NOW + timedelta(seconds=10)
        )
        self.assertTrue(before.eligible)
        self.assertEqual(at.reasons, (EligibilityReason.EXPIRED,))

    def test_not_yet_valid_and_non_active_states(self) -> None:
        policy = effective()
        validity = CredentialValidity(NOW + timedelta(seconds=1), None)
        future = evaluate_credential_eligibility(
            policy, CredentialState(validity), now=NOW
        )
        self.assertIn(EligibilityReason.NOT_YET_VALID, future.reasons)
        for status, reason in (
            (CredentialStatus.SUSPENDED, EligibilityReason.SUSPENDED),
            (CredentialStatus.REVOKED, EligibilityReason.REVOKED),
            (CredentialStatus.CONSUMED, EligibilityReason.CONSUMED),
        ):
            result = evaluate_credential_eligibility(
                policy,
                CredentialState(CredentialValidity(NOW, None), status=status),
                now=NOW,
            )
            self.assertEqual(result.reasons, (reason,))

    def test_usage_single_multiple_unlimited_and_invalid_counts(self) -> None:
        single = compile_policy(GlobalPolicy(), ApplicationPolicy(single_use=True))
        multi = effective(max_uses=2)
        unlimited = effective(max_uses=None)
        validity = CredentialValidity(NOW, None)
        self.assertTrue(has_usage_remaining(CredentialState(validity, 0), single))
        self.assertFalse(has_usage_remaining(CredentialState(validity, 1), single))
        self.assertTrue(has_usage_remaining(CredentialState(validity, 1), multi))
        self.assertFalse(has_usage_remaining(CredentialState(validity, 2), multi))
        self.assertTrue(has_usage_remaining(CredentialState(validity, 999), unlimited))
        limited = evaluate_credential_eligibility(
            multi, CredentialState(validity, 2), now=NOW
        )
        self.assertEqual(limited.reasons, (EligibilityReason.USAGE_LIMIT_REACHED,))
        for count in (-1, True, 3):
            bad = CredentialState(validity, count)  # type: ignore[arg-type]
            with self.subTest(count=count), self.assertRaises(PolicyValidationError):
                evaluate_credential_eligibility(multi, bad, now=NOW)

    def test_scope_and_ip_eligibility(self) -> None:
        policy = compile_policy(
            GlobalPolicy(allowed_scopes=frozenset({"read", "write"}), allowed_ip_cidrs=("10.0.0.0/8",)),
            ApplicationPolicy(allowed_scopes=frozenset({"read"}), allowed_ip_cidrs=("10.1.0.0/16",)),
        )
        state = CredentialState(CredentialValidity(NOW, None))
        allowed = evaluate_credential_eligibility(
            policy, state, now=NOW, required_scopes=frozenset({"read"}), peer_ip="10.1.2.3"
        )
        self.assertTrue(allowed.eligible)
        denied = evaluate_credential_eligibility(
            policy, state, now=NOW, required_scopes=frozenset({"write"}), peer_ip="192.0.2.1"
        )
        self.assertEqual(
            denied.reasons,
            (EligibilityReason.SCOPE_NOT_ALLOWED, EligibilityReason.PEER_IP_NOT_ALLOWED),
        )
        missing_ip = evaluate_credential_eligibility(policy, state, now=NOW)
        self.assertIn(EligibilityReason.PEER_IP_REQUIRED, missing_ip.reasons)


class IssuanceIntegrationTests(unittest.TestCase):
    def test_policy_length_drives_csprng_and_existing_bearer_verifier(self) -> None:
        policy = effective(secret_length_bytes=16)
        provider = FakeProvider()
        with patch(
            "udas.policy.issuance.secure_random_secret",
            wraps=real_secure_random_secret,
        ) as secret_generator:
            issued = issue_bearer_credential(
                policy,
                provider,
                KEY_VERSION,
                TENANT,
                APPLICATION,
                ttl_seconds=30,
                clock=FixedClock(NOW),
            )
        secret_generator.assert_called_once_with(16, minimum_entropy_bits=128)
        parsed = parse_bearer_token(issued.token)
        self.assertEqual(len(parsed.public_id), 12)
        self.assertEqual(len(parsed.secret), 16)
        self.assertEqual(issued.public_id, parsed.public_id)
        self.assertEqual(issued.validity.expires_at, NOW + timedelta(seconds=30))
        self.assertEqual(len(issued.verifier_tag), 32)
        self.assertIs(issued.key_version, KEY_VERSION)
        self.assertEqual(issued.tenant_id, UUID(TENANT))
        self.assertEqual(issued.application_id, UUID(APPLICATION))
        self.assertEqual(len(provider.calls), 1)
        self.assertNotIn(issued.token, repr(issued))
        self.assertNotIn(issued.verifier_tag.hex(), repr(issued))

    def test_invalid_policy_rejected_before_randomness_and_provider(self) -> None:
        bad_policy = EffectivePolicy(
            secret_length_bytes=15,
            min_entropy_bits=128,
            max_ttl_seconds=None,
            single_use=False,
            max_uses=None,
            allowed_scopes=None,
            allowed_ip_cidrs=None,
            rotation_grace_seconds=0,
        )
        provider = FakeProvider()
        with patch("udas.policy.issuance.secure_random_bytes") as id_rng, patch(
            "udas.policy.issuance.secure_random_secret"
        ) as secret_rng:
            with self.assertRaises(PolicyValidationError):
                issue_bearer_credential(
                    bad_policy,
                    provider,
                    KEY_VERSION,
                    TENANT,
                    APPLICATION,
                    ttl_seconds=None,
                    clock=FixedClock(NOW),
                )
        id_rng.assert_not_called()
        secret_rng.assert_not_called()
        self.assertEqual(provider.calls, [])

    def test_provider_failure_fails_closed_without_secret_disclosure(self) -> None:
        policy = effective(secret_length_bytes=16)
        marker = "provider-error-secret-marker"
        provider = FakeProvider(RuntimeError(marker))
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        logger = logging.getLogger("udas.policy")
        logger.addHandler(handler)
        try:
            with self.assertRaises(ProviderFailureError) as caught:
                issue_bearer_credential(
                    policy,
                    provider,
                    KEY_VERSION,
                    TENANT,
                    APPLICATION,
                    ttl_seconds=None,
                    clock=FixedClock(NOW),
                )
        finally:
            logger.removeHandler(handler)
        self.assertNotIn(marker, str(caught.exception))
        self.assertNotIn(marker, repr(caught.exception))
        self.assertNotIn(marker, stream.getvalue())

    def test_finite_ttl_omission_and_invalid_clock_reject_before_randomness(self) -> None:
        policy = effective(max_ttl_seconds=60)
        with patch("udas.policy.issuance.secure_random_bytes") as id_rng:
            with self.assertRaises(PolicyValidationError):
                issue_bearer_credential(
                    policy,
                    FakeProvider(),
                    KEY_VERSION,
                    TENANT,
                    APPLICATION,
                    ttl_seconds=None,
                    clock=FixedClock(NOW),
                )
        id_rng.assert_not_called()

        unbounded = effective()
        with patch("udas.policy.issuance.secure_random_bytes") as id_rng:
            with self.assertRaises(PolicyValidationError):
                issue_bearer_credential(
                    unbounded,
                    FakeProvider(),
                    KEY_VERSION,
                    TENANT,
                    APPLICATION,
                    ttl_seconds=30,
                    clock=object(),  # type: ignore[arg-type]
                )
        id_rng.assert_not_called()

        class NaiveClock:
            def now(self) -> datetime:
                return datetime(2030, 1, 1)

        with patch("udas.policy.issuance.secure_random_bytes") as id_rng:
            with self.assertRaises(PolicyValidationError):
                issue_bearer_credential(
                    unbounded,
                    FakeProvider(),
                    KEY_VERSION,
                    TENANT,
                    APPLICATION,
                    ttl_seconds=30,
                    clock=NaiveClock(),
                )
        id_rng.assert_not_called()


if __name__ == "__main__":
    unittest.main()
