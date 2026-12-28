from __future__ import annotations

import hashlib
import hmac
import io
import logging
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import UUID

from udas.crypto.errors import ProviderUnavailableError
from udas.crypto.key_provider import KeyPurpose, KeyState, KeyVersion
from udas.crypto.token import parse_bearer_token
from udas.lifecycle import (
    CredentialLifecycleService,
    CredentialStatus,
    InMemoryCredentialRepository,
)
from udas.policy import ApplicationPolicy, GlobalPolicy, compile_policy, issue_bearer_credential
from udas.verification import (
    AuthenticationReason,
    PublicFailureCategory,
    VerificationDependencies,
    VerificationRequest,
    authenticate_bearer,
)

UTC = timezone.utc
NOW = datetime(2037, 4, 5, 6, 7, tzinfo=UTC)
TENANT = UUID("00112233-4455-6677-8899-aabbccddeeff")
APP = UUID("10213243-5465-7687-98a9-bacbdcedfe0f")
OTHER = UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
KEY = KeyVersion(UUID(int=27), KeyPurpose.BEARER_VERIFIER, KeyState.ACTIVE, "fake/bearer", "v7")
KEY_BYTES = bytes(range(32))


class Clock:
    def __init__(self, now=NOW):
        self.value = now

    def now(self):
        return self.value


class Provider:
    def __init__(self, failure=None, malformed=False):
        self.failure = failure
        self.malformed = malformed
        self.versions = []

    def _mac(self, version, message):
        self.versions.append(version)
        if self.failure:
            raise self.failure
        if self.malformed:
            return b"bad"
        key_bytes = KEY_BYTES if version.native_version == "v7" else hashlib.sha256(version.native_version.encode()).digest()
        return hmac.new(key_bytes, message, hashlib.sha256).digest()

    def compute_mac_for_issuance(self, key_version, message):
        return self._mac(key_version, message)

    def compute_mac_for_verification(self, key_version, message):
        return self._mac(key_version, message)


def setup_credential(*, policy=None, clock=None, key=KEY, provider=None):
    clock = clock or Clock()
    provider = provider or Provider()
    policy = policy or compile_policy(
        GlobalPolicy(), ApplicationPolicy(allowed_scopes=frozenset({"read", "write"}))
    )
    issued = issue_bearer_credential(
        policy, provider, key, str(TENANT), str(APP), ttl_seconds=30 if policy.max_ttl_seconds else None,
        clock=clock,
    )
    repository = InMemoryCredentialRepository()
    ids = iter(UUID(int=x) for x in range(100, 500))
    lifecycle = CredentialLifecycleService(repository, clock, id_factory=lambda: next(ids))
    registered = lifecycle.register_issued(issued, TENANT, APP)
    deps = VerificationDependencies(repository, lifecycle, provider, clock)
    return issued.token, registered.credential, deps, clock, provider


def req(token, tenant=TENANT, app=APP, scopes=frozenset(), ip=None):
    return VerificationRequest(token, tenant, app, scopes, ip)


class VerificationPipelineTests(unittest.TestCase):
    def test_success_uses_exact_recorded_key_version_and_records_use(self):
        token, view, deps, _, provider = setup_credential()
        result = authenticate_bearer(req(token, scopes=frozenset({"read"})), deps)
        self.assertTrue(result.authenticated)
        self.assertEqual(result.authorized_scopes, frozenset({"read"}))
        self.assertEqual(result.credential.credential_id, view.credential_id)
        self.assertEqual(result.credential.use_count, 1)
        self.assertEqual(provider.versions[-1], KEY)

    def test_malformed_unknown_wrong_tenant_and_wrong_application_are_uniform(self):
        token, _, deps, _, _ = setup_credential()
        results = [
            authenticate_bearer(req("bad token"), deps),
            authenticate_bearer(req("udas_b1_AAAAAAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAA"), deps),
            authenticate_bearer(req(token, tenant=OTHER), deps),
            authenticate_bearer(req(token, app=OTHER), deps),
        ]
        self.assertTrue(all(r.public_category is PublicFailureCategory.INVALID_CREDENTIAL for r in results))
        self.assertTrue(all(r.credential is None for r in results))
        self.assertEqual(results[1].reason, AuthenticationReason.CREDENTIAL_NOT_FOUND)

    def test_wrong_secret_and_modified_public_id_are_rejected(self):
        token, _, deps, _, _ = setup_credential()
        parsed = parse_bearer_token(token)
        wrong_secret = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertFalse(authenticate_bearer(req(wrong_secret), deps).authenticated)
        other_id = "udas_b1_AAAAAAAAAAAAAAAA_" + token.rsplit("_", 1)[1]
        self.assertFalse(authenticate_bearer(req(other_id), deps).authenticated)
        self.assertEqual(len(parsed.public_id), 12)

    def test_verify_only_key_is_accepted_and_retired_key_is_rejected(self):
        verify_key = replace(KEY, state=KeyState.VERIFY_ONLY)
        token, view, deps, _, _ = setup_credential()
        stored = deps.credential_repository.get_by_id(TENANT, APP, view.credential_id)
        deps.credential_repository._records[view.credential_id] = replace(stored, verifier=replace(stored.verifier, key_version=verify_key))
        self.assertTrue(authenticate_bearer(req(token), deps).authenticated)
        retired = replace(KEY, state=KeyState.RETIRED)
        token2, view2, deps2, _, _ = setup_credential()
        stored2 = deps2.credential_repository.get_by_id(TENANT, APP, view2.credential_id)
        deps2.credential_repository._records[view2.credential_id] = replace(stored2, verifier=replace(stored2.verifier, key_version=retired))
        result = authenticate_bearer(req(token2), deps2)
        self.assertEqual(result.reason, AuthenticationReason.KEY_NOT_VERIFIABLE)

    def test_wrong_recorded_key_version_is_used_without_latest_version_fallback(self):
        token, view, deps, _, provider = setup_credential()
        stored = deps.credential_repository.get_by_id(TENANT, APP, view.credential_id)
        wrong = replace(KEY, native_version="v8")
        deps.credential_repository._records[view.credential_id] = replace(
            stored, verifier=replace(stored.verifier, key_version=wrong)
        )
        result = authenticate_bearer(req(token), deps)
        self.assertEqual(result.reason, AuthenticationReason.VERIFIER_MISMATCH)
        self.assertEqual(provider.versions[-1], wrong)

    def test_provider_unavailable_exception_and_malformed_result_fail_closed(self):
        for provider in (Provider(ProviderUnavailableError()), Provider(RuntimeError("private")), Provider(malformed=True)):
            token, _, deps, _, _ = setup_credential()
            deps = replace(deps, key_provider=provider)
            result = authenticate_bearer(req(token), deps)
            self.assertFalse(result.authenticated)
            self.assertEqual(result.public_category, PublicFailureCategory.OPERATIONAL_FAILURE)
            self.assertNotIn("private", repr(result))

    def test_lifecycle_states_expiry_boundary_usage_scope_and_ip(self):
        cases = (
            (CredentialStatus.SUSPENDED, AuthenticationReason.SUSPENDED),
            (CredentialStatus.REVOKED, AuthenticationReason.REVOKED),
        )
        for status, expected in cases:
            token, view, deps, _, _ = setup_credential()
            rec = deps.credential_repository.get_by_id(TENANT, APP, view.credential_id)
            deps.credential_repository.update(replace(rec, status=status, revoked_at=NOW if status is CredentialStatus.REVOKED else None))
            self.assertEqual(authenticate_bearer(req(token), deps).reason, expected)

        expiring = compile_policy(GlobalPolicy(), ApplicationPolicy(max_ttl_seconds=30))
        token, _, deps, clock, _ = setup_credential(policy=expiring)
        clock.value = NOW + timedelta(seconds=30)
        self.assertEqual(authenticate_bearer(req(token), deps).reason, AuthenticationReason.EXPIRED)

        scoped = compile_policy(GlobalPolicy(), ApplicationPolicy(allowed_scopes=frozenset({"read"})))
        token, _, deps, _, _ = setup_credential(policy=scoped)
        self.assertEqual(authenticate_bearer(req(token, scopes=frozenset({"write"})), deps).reason, AuthenticationReason.SCOPE_NOT_ALLOWED)

        ip_policy = compile_policy(GlobalPolicy(), ApplicationPolicy(allowed_ip_cidrs=("192.0.2.0/24",)))
        token, _, deps, _, _ = setup_credential(policy=ip_policy)
        self.assertEqual(authenticate_bearer(req(token, ip="198.51.100.1"), deps).reason, AuthenticationReason.PEER_IP_NOT_ALLOWED)
        self.assertEqual(authenticate_bearer(req(token), deps).reason, AuthenticationReason.PEER_IP_REQUIRED)

    def test_single_use_and_max_use_replay_boundaries(self):
        single = compile_policy(GlobalPolicy(), ApplicationPolicy(single_use=True))
        token, view, deps, _, _ = setup_credential(policy=single)
        self.assertTrue(authenticate_bearer(req(token), deps).authenticated)
        self.assertEqual(authenticate_bearer(req(token), deps).reason, AuthenticationReason.CONSUMED)
        self.assertEqual(deps.lifecycle_service.get(TENANT, APP, view.credential_id).status, CredentialStatus.CONSUMED)

        bounded = compile_policy(GlobalPolicy(), ApplicationPolicy(max_uses=2))
        token, _, deps, _, _ = setup_credential(policy=bounded)
        self.assertTrue(authenticate_bearer(req(token), deps).authenticated)
        self.assertTrue(authenticate_bearer(req(token), deps).authenticated)
        self.assertFalse(authenticate_bearer(req(token), deps).authenticated)

    def test_rejected_token_does_not_increment_usage(self):
        token, view, deps, _, _ = setup_credential()
        wrong = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertFalse(authenticate_bearer(req(wrong), deps).authenticated)
        self.assertEqual(deps.lifecycle_service.get(TENANT, APP, view.credential_id).use_count, 0)

    def test_expiration_during_provider_call_is_denied_before_usage(self):
        expiring = compile_policy(GlobalPolicy(), ApplicationPolicy(max_ttl_seconds=30))
        clock = Clock()
        token, view, deps, _, base_provider = setup_credential(policy=expiring, clock=clock)

        class AdvancingProvider(Provider):
            def compute_mac_for_verification(self, key_version, message):
                clock.value = NOW + timedelta(seconds=30)
                return base_provider.compute_mac_for_verification(key_version, message)

        deps = replace(deps, key_provider=AdvancingProvider())
        result = authenticate_bearer(req(token), deps)
        self.assertEqual(result.reason, AuthenticationReason.EXPIRED)
        self.assertEqual(deps.lifecycle_service.get(TENANT, APP, view.credential_id).use_count, 0)

    def test_repository_and_usage_write_failures_are_operational(self):
        token, _, deps, _, _ = setup_credential()

        class BrokenRepo(InMemoryCredentialRepository):
            def get_by_public_id(self, *args):
                raise RuntimeError("repository secret marker")

        bad_deps = replace(deps, credential_repository=BrokenRepo())
        result = authenticate_bearer(req(token), bad_deps)
        self.assertEqual(result.public_category, PublicFailureCategory.OPERATIONAL_FAILURE)
        self.assertNotIn("repository secret marker", repr(result))

        class BrokenLifecycle:
            def record_successful_use(self, *args):
                raise RuntimeError("usage secret marker")

        bad_deps = replace(deps, lifecycle_service=BrokenLifecycle())
        result = authenticate_bearer(req(token), bad_deps)
        self.assertEqual(result.reason, AuthenticationReason.USAGE_RECORDING_FAILURE)
        self.assertNotIn("usage secret marker", repr(result))

    def test_result_and_repr_do_not_disclose_token_or_verifier(self):
        token, view, deps, _, _ = setup_credential()
        record = deps.credential_repository.get_by_id(TENANT, APP, view.credential_id)
        marker = record.verifier.verifier_hash.hex()
        result = authenticate_bearer(req(token), deps)
        self.assertNotIn(token, repr(req(token)))
        self.assertNotIn(token, repr(result))
        self.assertNotIn(marker, repr(result))
        self.assertFalse(hasattr(result, "verifier"))


if __name__ == "__main__":
    unittest.main()
