from __future__ import annotations

import hashlib
import hmac
import unittest
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from uuid import UUID

from udas.crypto.errors import ProviderFailureError
from udas.crypto.key_provider import KeyPurpose, KeyState, KeyVersion
from udas.crypto.token import parse_bearer_token
from udas.lifecycle import (
    CredentialExpiredError,
    CredentialLifecycleService,
    CredentialNotFoundError,
    CredentialProtocol,
    CredentialRecord,
    CredentialStatus,
    DuplicateCredentialError,
    InMemoryCredentialRepository,
    InvalidCredentialError,
    InvalidTransitionError,
    LifecycleEventType,
    LifecycleRepositoryError,
    VerifierMetadata,
)
from udas.policy import (
    ApplicationPolicy,
    GlobalPolicy,
    PolicyValidationError,
    compile_policy,
    issue_bearer_credential,
)

UTC = timezone.utc
NOW = datetime(2035, 2, 3, 4, 5, tzinfo=UTC)
TENANT = UUID("00112233-4455-6677-8899-aabbccddeeff")
APPLICATION = UUID("10213243-5465-7687-98a9-bacbdcedfe0f")
OTHER_TENANT = UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
OTHER_APPLICATION = UUID("11111111-2222-4333-8444-555555555555")
KEY = KeyVersion(
    UUID("99999999-8888-4777-8666-555555555555"),
    KeyPurpose.BEARER_VERIFIER,
    KeyState.ACTIVE,
    "test-provider/bearer",
    "version-7",
)
KEY_BYTES = bytes(range(32))


class MutableClock:
    def __init__(self, value: datetime) -> None:
        self.value = value

    def now(self) -> datetime:
        return self.value


class Provider:
    def __init__(self, failure: Exception | None = None) -> None:
        self.failure = failure

    def compute_mac_for_issuance(self, key_version: KeyVersion, message: bytes) -> bytes:
        if self.failure:
            raise self.failure
        return hmac.new(KEY_BYTES, message, hashlib.sha256).digest()

    def compute_mac_for_verification(self, key_version: KeyVersion, message: bytes) -> bytes:
        if self.failure:
            raise self.failure
        return hmac.new(KEY_BYTES, message, hashlib.sha256).digest()


def policy(**kwargs: object):
    return compile_policy(GlobalPolicy(), ApplicationPolicy(**kwargs))  # type: ignore[arg-type]


def issue(clock: MutableClock, *, secret_length_bytes: int = 32, max_ttl_seconds=None,
          max_uses=None, single_use: bool = False):
    effective = policy(
        secret_length_bytes=secret_length_bytes,
        max_ttl_seconds=max_ttl_seconds,
        max_uses=max_uses,
        single_use=single_use,
    )
    ttl = 10 if max_ttl_seconds is not None else None
    return issue_bearer_credential(
        effective, Provider(), KEY, str(TENANT), str(APPLICATION),
        ttl_seconds=ttl, clock=clock,
    )


def service(repository: InMemoryCredentialRepository, clock: MutableClock):
    ids = iter(UUID(int=value) for value in range(100, 1000))
    return CredentialLifecycleService(repository, clock, id_factory=lambda: next(ids))


class LifecycleRegistrationTests(unittest.TestCase):
    def test_registration_preserves_key_version_and_returns_token_for_delivery(self) -> None:
        clock = MutableClock(NOW)
        repo = InMemoryCredentialRepository()
        lifecycle = service(repo, clock)
        issued = issue(clock, secret_length_bytes=16, max_ttl_seconds=60)
        parsed = parse_bearer_token(issued.token)

        result = lifecycle.register_issued(issued, TENANT, APPLICATION)
        stored = repo.get_by_id(TENANT, APPLICATION, result.credential.credential_id)

        self.assertEqual(result.credential.status, CredentialStatus.ACTIVE)
        self.assertEqual(result.credential.public_id, issued.token[8:24])
        self.assertEqual(result.credential.created_at, issued.validity.created_at)
        self.assertEqual(result.credential.expires_at, issued.validity.expires_at)
        self.assertEqual(result.delivery_token, issued.token)
        self.assertEqual(result.events[0].event_type, LifecycleEventType.REGISTERED)
        self.assertEqual(stored.verifier.verifier_hash, issued.verifier_tag)
        self.assertIs(stored.verifier.key_version, KEY)
        self.assertEqual(len(parsed.secret), 16)
        self.assertFalse(hasattr(stored, "token"))
        self.assertFalse(hasattr(stored, "secret"))
        self.assertNotIn(issued.token, repr(result))
        self.assertNotIn(parsed.secret.hex(), repr(stored))
        self.assertNotIn(issued.verifier_tag.hex(), repr(stored))
        self.assertNotIn(issued.token, repr(result.events))
        with self.assertRaises(FrozenInstanceError):
            result.credential.status = CredentialStatus.REVOKED  # type: ignore[misc]

    def test_minimum_and_maximum_secret_lengths_register(self) -> None:
        for length in (16, 32):
            with self.subTest(length=length):
                clock = MutableClock(NOW)
                issued = issue(clock, secret_length_bytes=length)
                result = service(InMemoryCredentialRepository(), clock).register_issued(
                    issued, TENANT, APPLICATION
                )
                self.assertEqual(
                    len(parse_bearer_token(result.delivery_token).secret), length
                )

    def test_malformed_issuance_metadata_rejected_without_sensitive_error(self) -> None:
        clock = MutableClock(NOW)
        issued = issue(clock, secret_length_bytes=16)
        lifecycle = service(InMemoryCredentialRepository(), clock)
        cases = (
            replace(issued, token=issued.token + "!"),
            replace(issued, public_id=b"wrong-public-id"),
            replace(issued, verifier_tag=b"short"),
            replace(issued, key_version=replace(KEY, state=KeyState.VERIFY_ONLY)),
            replace(issued, tenant_id=OTHER_TENANT),
            replace(issued, validity=None),
        )
        for malformed in cases:
            with self.subTest(case=repr(malformed)), self.assertRaises(
                InvalidCredentialError
            ) as caught:
                lifecycle.register_issued(malformed, TENANT, APPLICATION)
            self.assertNotIn(issued.token, str(caught.exception))
            self.assertNotIn(parse_bearer_token(issued.token).secret.hex(), repr(caught.exception))

    def test_duplicate_public_id_is_rejected_in_same_scope(self) -> None:
        clock = MutableClock(NOW)
        repo = InMemoryCredentialRepository()
        lifecycle = service(repo, clock)
        first = issue(clock)
        lifecycle.register_issued(first, TENANT, APPLICATION)
        # A realistic CSPRNG collision is not needed to exercise repository
        # uniqueness; keep the original valid token and verifier metadata.
        second = replace(first)
        with self.assertRaises(DuplicateCredentialError):
            lifecycle.register_issued(second, TENANT, APPLICATION)

    def test_registration_rejects_expired_or_future_issuance(self) -> None:
        clock = MutableClock(NOW)
        lifecycle = service(InMemoryCredentialRepository(), clock)
        expiring = issue(clock, max_ttl_seconds=60)
        clock.value = NOW + timedelta(seconds=10)
        with self.assertRaises(CredentialExpiredError):
            lifecycle.register_issued(expiring, TENANT, APPLICATION)

        clock.value = NOW + timedelta(seconds=1)
        nonexpiring = issue(clock)
        clock.value = NOW
        with self.assertRaises(CredentialExpiredError):
            lifecycle.register_issued(nonexpiring, TENANT, APPLICATION)

    def test_provider_failure_is_fail_closed_before_registration(self) -> None:
        clock = MutableClock(NOW)
        effective = policy(secret_length_bytes=16)
        with self.assertRaises(ProviderFailureError):
            issue_bearer_credential(
                effective, Provider(RuntimeError("private provider text")), KEY,
                str(TENANT), str(APPLICATION), ttl_seconds=None, clock=clock,
            )


class LifecycleModelAndRepositoryTests(unittest.TestCase):
    def test_record_rejects_invalid_identifier_timestamps_and_verifier_metadata(self) -> None:
        clock = MutableClock(NOW)
        issued = issue(clock)
        result = service(InMemoryCredentialRepository(), clock).register_issued(
            issued, TENANT, APPLICATION
        )
        repo_record = CredentialRecord(
            credential_id=result.credential.credential_id,
            tenant_id=TENANT,
            application_id=APPLICATION,
            public_id=result.credential.public_id,
            protocol=CredentialProtocol.BEARER,
            status=CredentialStatus.ACTIVE,
            created_at=NOW,
            expires_at=None,
            revoked_at=None,
            use_count=0,
            single_use=False,
            max_uses=None,
            policy_snapshot=issued.policy,
            verifier=VerifierMetadata(UUID(int=5), issued.verifier_tag, KEY),
        )
        with self.assertRaises(InvalidCredentialError):
            replace(repo_record, public_id="not-canonical!")
        with self.assertRaises(InvalidCredentialError):
            replace(repo_record, created_at=datetime(2035, 2, 3))
        with self.assertRaises(InvalidCredentialError):
            VerifierMetadata(UUID(int=5), b"short", KEY)

    def test_scoped_retrieval_isolated_and_returns_independent_records(self) -> None:
        clock = MutableClock(NOW)
        repo = InMemoryCredentialRepository()
        result = service(repo, clock).register_issued(issue(clock), TENANT, APPLICATION)
        first = repo.get_by_id(TENANT, APPLICATION, result.credential.credential_id)
        second = repo.get_by_id(TENANT, APPLICATION, result.credential.credential_id)
        self.assertIsNot(first, second)
        self.assertIsNone(repo.get_by_id(OTHER_TENANT, APPLICATION, result.credential.credential_id))
        self.assertIsNone(repo.get_by_id(TENANT, OTHER_APPLICATION, result.credential.credential_id))
        self.assertEqual(repo.list_for_application(OTHER_TENANT, APPLICATION), ())
        self.assertEqual(repo.list_for_application(TENANT, APPLICATION), (first,))

    def test_public_id_lookup_is_scoped_and_unknown_operations_are_sanitized(self) -> None:
        clock = MutableClock(NOW)
        lifecycle = service(InMemoryCredentialRepository(), clock)
        result = lifecycle.register_issued(issue(clock), TENANT, APPLICATION)
        self.assertEqual(
            lifecycle.get_by_public_id(TENANT, APPLICATION, result.credential.public_id),
            result.credential,
        )
        with self.assertRaises(CredentialNotFoundError):
            lifecycle.get(OTHER_TENANT, APPLICATION, result.credential.credential_id)
        with self.assertRaises(CredentialNotFoundError):
            lifecycle.get_by_public_id(OTHER_TENANT, APPLICATION, result.credential.public_id)

    def test_repository_failure_is_sanitized(self) -> None:
        marker = "raw-token-and-secret-marker"

        class BrokenRepository(InMemoryCredentialRepository):
            def get_by_id(self, tenant_id, application_id, credential_id):
                raise RuntimeError(marker)

        lifecycle = service(BrokenRepository(), MutableClock(NOW))
        with self.assertRaises(LifecycleRepositoryError) as caught:
            lifecycle.get(TENANT, APPLICATION, UUID(int=42))
        self.assertNotIn(marker, str(caught.exception))
        self.assertNotIn(marker, repr(caught.exception))


class LifecycleTransitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = MutableClock(NOW)
        self.repository = InMemoryCredentialRepository()
        self.lifecycle = service(self.repository, self.clock)
        self.issued = issue(self.clock, max_ttl_seconds=60)
        self.registered = self.lifecycle.register_issued(self.issued, TENANT, APPLICATION)
        self.credential_id = self.registered.credential.credential_id

    def test_suspend_reactivate_revocation_and_idempotent_revoke(self) -> None:
        suspended = self.lifecycle.suspend(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(suspended.credential.status, CredentialStatus.SUSPENDED)
        self.assertEqual(suspended.events[0].event_type, LifecycleEventType.SUSPENDED)
        with self.assertRaises(InvalidTransitionError):
            self.lifecycle.suspend(TENANT, APPLICATION, self.credential_id)

        resumed = self.lifecycle.reactivate(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(resumed.credential.status, CredentialStatus.ACTIVE)
        self.assertEqual(resumed.events[0].event_type, LifecycleEventType.REACTIVATED)
        revoked = self.lifecycle.revoke(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(revoked.credential.status, CredentialStatus.REVOKED)
        self.assertEqual(revoked.credential.revoked_at, NOW)
        self.assertEqual(revoked.events[0].event_type, LifecycleEventType.REVOKED)
        self.assertEqual(self.lifecycle.revoke(TENANT, APPLICATION, self.credential_id).events, ())
        with self.assertRaises(InvalidTransitionError):
            self.lifecycle.reactivate(TENANT, APPLICATION, self.credential_id)

    def test_expiration_condition_and_persisted_transition_are_separate(self) -> None:
        before = self.lifecycle.get(TENANT, APPLICATION, self.credential_id)
        self.clock.value = NOW + timedelta(seconds=9)
        not_due = self.lifecycle.mark_expired_if_due(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(not_due.credential.status, CredentialStatus.ACTIVE)
        self.assertEqual(not_due.events, ())
        self.clock.value = NOW + timedelta(seconds=10)
        expired = self.lifecycle.mark_expired_if_due(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(expired.credential.status, CredentialStatus.EXPIRED)
        self.assertEqual(expired.events[0].event_type, LifecycleEventType.EXPIRED)
        self.assertEqual(expired.credential.expires_at, before.expires_at)
        self.assertEqual(
            self.lifecycle.mark_expired_if_due(TENANT, APPLICATION, self.credential_id).events,
            (),
        )
        with self.assertRaises(InvalidTransitionError):
            self.lifecycle.revoke(TENANT, APPLICATION, self.credential_id)

        self.clock.value = NOW
        other_issued = issue(self.clock, max_ttl_seconds=60)
        other = self.lifecycle.register_issued(other_issued, TENANT, APPLICATION)
        self.clock.value = NOW + timedelta(seconds=11)
        after = self.lifecycle.mark_expired_if_due(
            TENANT, APPLICATION, other.credential.credential_id
        )
        self.assertEqual(after.credential.status, CredentialStatus.EXPIRED)
        self.assertEqual(after.events[0].event_type, LifecycleEventType.EXPIRED)

    def test_suspended_expiry_blocks_reactivation_until_expire_transition(self) -> None:
        self.lifecycle.suspend(TENANT, APPLICATION, self.credential_id)
        self.clock.value = NOW + timedelta(seconds=10)
        with self.assertRaises(CredentialExpiredError):
            self.lifecycle.reactivate(TENANT, APPLICATION, self.credential_id)
        still_suspended = self.lifecycle.get(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(still_suspended.status, CredentialStatus.SUSPENDED)
        expired = self.lifecycle.mark_expired_if_due(TENANT, APPLICATION, self.credential_id)
        self.assertEqual(expired.credential.status, CredentialStatus.EXPIRED)

    def test_usage_updates_then_consumes_at_the_limit(self) -> None:
        self.clock.value = NOW
        self.issued = issue(self.clock, max_uses=2)
        self.registered = self.lifecycle.register_issued(self.issued, TENANT, APPLICATION)
        credential_id = self.registered.credential.credential_id
        first = self.lifecycle.record_successful_use(TENANT, APPLICATION, credential_id)
        self.assertEqual(first.credential.use_count, 1)
        self.assertEqual(first.credential.status, CredentialStatus.ACTIVE)
        last = self.lifecycle.record_successful_use(TENANT, APPLICATION, credential_id)
        self.assertEqual(last.credential.use_count, 2)
        self.assertEqual(last.credential.status, CredentialStatus.CONSUMED)
        self.assertEqual(last.events[0].event_type, LifecycleEventType.CONSUMED)
        with self.assertRaises(InvalidTransitionError):
            self.lifecycle.record_successful_use(TENANT, APPLICATION, credential_id)

    def test_single_use_consumes_and_expiry_blocks_usage_at_boundary(self) -> None:
        single = issue(self.clock, single_use=True)
        registered = self.lifecycle.register_issued(single, TENANT, APPLICATION)
        consumed = self.lifecycle.record_successful_use(
            TENANT, APPLICATION, registered.credential.credential_id
        )
        self.assertEqual(consumed.credential.status, CredentialStatus.CONSUMED)

        self.clock.value = NOW
        expiring = issue(self.clock, max_ttl_seconds=60)
        another = self.lifecycle.register_issued(expiring, TENANT, APPLICATION)
        self.clock.value = NOW + timedelta(seconds=10)
        with self.assertRaises(CredentialExpiredError):
            self.lifecycle.record_successful_use(
                TENANT, APPLICATION, another.credential.credential_id
            )

    def test_unknown_and_terminal_transitions_fail(self) -> None:
        with self.assertRaises(CredentialNotFoundError):
            self.lifecycle.revoke(TENANT, APPLICATION, UUID(int=99999))
        self.lifecycle.suspend(TENANT, APPLICATION, self.credential_id)
        self.lifecycle.revoke(TENANT, APPLICATION, self.credential_id)
        with self.assertRaises(InvalidTransitionError):
            self.lifecycle.suspend(TENANT, APPLICATION, self.credential_id)


if __name__ == "__main__":
    unittest.main()
