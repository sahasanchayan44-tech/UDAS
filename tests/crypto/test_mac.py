from __future__ import annotations

import hashlib
import hmac
import io
import logging
import unittest
from unittest.mock import patch
from uuid import UUID

from udas.crypto.errors import (
    InvalidKeyError,
    InvalidMessageError,
    InvalidVerifierError,
    KeyPurposeMismatchError,
    KeyStateError,
    ProviderFailureError,
    ProviderUnavailableError,
)
from udas.crypto.key_provider import KeyPurpose, KeyState, KeyVersion
from udas.crypto.mac import issue_verifier, verify_verifier

KEY_A_ID = UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
KEY_B_ID = UUID("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff")
MESSAGE = b"UDAS M1.1 test message"


class FakeProvider:
    """Test-only provider; raw keys exist only inside this fixture."""

    def __init__(self) -> None:
        self._keys = {
            (KEY_A_ID, "vault/key-a", "7", KeyPurpose.BEARER_VERIFIER): bytes(
                range(32)
            ),
            (KEY_B_ID, "vault/key-b", "2", KeyPurpose.APPLICATION_AUTH): b"b" * 32,
        }
        self.calls: list[tuple[str, UUID, str, str]] = []

    def _compute(self, operation: str, key_version: KeyVersion, message: bytes) -> bytes:
        self.calls.append(
            (
                operation,
                key_version.key_id,
                key_version.provider_ref,
                key_version.native_version,
            )
        )
        identity = (
            key_version.key_id,
            key_version.provider_ref,
            key_version.native_version,
            key_version.purpose,
        )
        try:
            key = self._keys[identity]
        except KeyError:
            raise InvalidKeyError() from None
        return hmac.new(key, message, hashlib.sha256).digest()

    def compute_mac_for_issuance(self, key_version: KeyVersion, message: bytes) -> bytes:
        return self._compute("issue", key_version, message)

    def compute_mac_for_verification(
        self, key_version: KeyVersion, message: bytes
    ) -> bytes:
        return self._compute("verify", key_version, message)


def active_bearer_key() -> KeyVersion:
    return KeyVersion(
        KEY_A_ID, KeyPurpose.BEARER_VERIFIER, KeyState.ACTIVE, "vault/key-a", "7"
    )


class MacTests(unittest.TestCase):
    def test_hmac_sha256_known_answer_vector(self) -> None:
        # RFC 4231, Test Case 1.
        key = active_bearer_key()
        message = b"Hi There"
        expected = bytes.fromhex(
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7"
        )

        class VectorProvider:
            def compute_mac_for_issuance(
                self, key_version: KeyVersion, data: bytes
            ) -> bytes:
                if key_version != key:
                    raise InvalidKeyError()
                return hmac.new(bytes([0x0B]) * 20, data, hashlib.sha256).digest()

            def compute_mac_for_verification(
                self, key_version: KeyVersion, data: bytes
            ) -> bytes:
                return self.compute_mac_for_issuance(key_version, data)

        self.assertEqual(
            issue_verifier(
                VectorProvider(), key, KeyPurpose.BEARER_VERIFIER, message
            ),
            expected,
        )

    def test_issue_and_verify_bind_purpose_and_explicit_version(self) -> None:
        provider = FakeProvider()
        key = active_bearer_key()
        tag = issue_verifier(provider, key, KeyPurpose.BEARER_VERIFIER, MESSAGE)
        self.assertEqual(len(tag), 32)
        self.assertTrue(
            verify_verifier(provider, key, KeyPurpose.BEARER_VERIFIER, MESSAGE, tag)
        )
        self.assertEqual([call[3] for call in provider.calls], ["7", "7"])
        self.assertEqual([call[0] for call in provider.calls], ["issue", "verify"])

    def test_verification_mismatch_returns_false(self) -> None:
        provider = FakeProvider()
        self.assertFalse(
            verify_verifier(
                provider,
                active_bearer_key(),
                KeyPurpose.BEARER_VERIFIER,
                MESSAGE,
                b"x" * 32,
            )
        )

    def test_verify_only_key_can_verify_but_cannot_issue(self) -> None:
        provider = FakeProvider()
        key = KeyVersion(
            KEY_A_ID,
            KeyPurpose.BEARER_VERIFIER,
            KeyState.VERIFY_ONLY,
            "vault/key-a",
            "7",
        )
        with self.assertRaises(KeyStateError):
            issue_verifier(provider, key, KeyPurpose.BEARER_VERIFIER, MESSAGE)
        expected = hmac.new(bytes(range(32)), MESSAGE, hashlib.sha256).digest()
        self.assertTrue(
            verify_verifier(
                provider, key, KeyPurpose.BEARER_VERIFIER, MESSAGE, expected
            )
        )

    def test_retired_key_is_rejected_for_both_operations(self) -> None:
        provider = FakeProvider()
        key = KeyVersion(
            KEY_A_ID, KeyPurpose.BEARER_VERIFIER, KeyState.RETIRED, "vault/key-a", "7"
        )
        with self.assertRaises(KeyStateError):
            issue_verifier(provider, key, KeyPurpose.BEARER_VERIFIER, MESSAGE)
        with self.assertRaises(KeyStateError):
            verify_verifier(
                provider, key, KeyPurpose.BEARER_VERIFIER, MESSAGE, b"x" * 32
            )

    def test_wrong_purpose_is_rejected_before_provider_call(self) -> None:
        provider = FakeProvider()
        with self.assertRaises(KeyPurposeMismatchError):
            issue_verifier(
                provider,
                active_bearer_key(),
                KeyPurpose.APPLICATION_AUTH,
                MESSAGE,
            )
        self.assertEqual(provider.calls, [])

    def test_wrong_key_version_is_not_substituted(self) -> None:
        provider = FakeProvider()
        wrong_version = KeyVersion(
            KEY_A_ID,
            KeyPurpose.BEARER_VERIFIER,
            KeyState.ACTIVE,
            "vault/key-a",
            "8",
        )
        with self.assertRaises(InvalidKeyError):
            issue_verifier(
                provider, wrong_version, KeyPurpose.BEARER_VERIFIER, MESSAGE
            )

    def test_wrong_key_id_is_not_substituted(self) -> None:
        provider = FakeProvider()
        wrong_key = KeyVersion(
            UUID("cccccccc-dddd-4eee-8fff-000000000000"),
            KeyPurpose.BEARER_VERIFIER,
            KeyState.ACTIVE,
            "vault/key-a",
            "7",
        )
        with self.assertRaises(InvalidKeyError):
            issue_verifier(provider, wrong_key, KeyPurpose.BEARER_VERIFIER, MESSAGE)

    def test_invalid_expected_verifier_length_is_rejected(self) -> None:
        with self.assertRaises(InvalidVerifierError):
            verify_verifier(
                FakeProvider(),
                active_bearer_key(),
                KeyPurpose.BEARER_VERIFIER,
                MESSAGE,
                b"x" * 31,
            )

    def test_invalid_message_is_rejected(self) -> None:
        with self.assertRaises(InvalidMessageError):
            issue_verifier(
                FakeProvider(),
                active_bearer_key(),
                KeyPurpose.BEARER_VERIFIER,
                "secret",  # type: ignore[arg-type]
            )

    def test_constant_time_comparison_primitive_is_used(self) -> None:
        provider = FakeProvider()
        tag = issue_verifier(
            provider, active_bearer_key(), KeyPurpose.BEARER_VERIFIER, MESSAGE
        )
        with patch("udas.crypto.mac.hmac.compare_digest", return_value=True) as compare:
            self.assertTrue(
                verify_verifier(
                    provider,
                    active_bearer_key(),
                    KeyPurpose.BEARER_VERIFIER,
                    MESSAGE,
                    tag,
                )
            )
        compare.assert_called_once()

    def test_provider_failures_propagate_without_sensitive_context(self) -> None:
        message_secret = b"test-secret-in-message"

        class FailingProvider:
            def compute_mac_for_issuance(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                raise ProviderUnavailableError()

            def compute_mac_for_verification(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                raise ProviderFailureError()

        with self.assertRaises(ProviderUnavailableError) as caught:
            issue_verifier(
                FailingProvider(),
                active_bearer_key(),
                KeyPurpose.BEARER_VERIFIER,
                message_secret,
            )
        self.assertNotIn(message_secret.decode(), str(caught.exception))

    def test_unexpected_provider_error_is_sanitized(self) -> None:
        secret = "provider-response-secret-should-not-escape"

        class UnexpectedProvider:
            def compute_mac_for_issuance(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                raise RuntimeError(secret)

            def compute_mac_for_verification(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                raise RuntimeError(secret)

        with self.assertRaises(ProviderFailureError) as caught:
            issue_verifier(
                UnexpectedProvider(),
                active_bearer_key(),
                KeyPurpose.BEARER_VERIFIER,
                MESSAGE,
            )
        self.assertNotIn(secret, str(caught.exception))

    def test_malformed_provider_tag_fails_without_logging_secret(self) -> None:
        secret = b"never-log-this-secret-value"

        class MalformedProvider:
            def compute_mac_for_issuance(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                return b"short"

            def compute_mac_for_verification(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                return b"short"

        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        root = logging.getLogger()
        root.addHandler(handler)
        try:
            with self.assertRaises(ProviderFailureError) as caught:
                issue_verifier(
                    MalformedProvider(),
                    active_bearer_key(),
                    KeyPurpose.BEARER_VERIFIER,
                    secret,
                )
        finally:
            root.removeHandler(handler)
        self.assertNotIn(secret.decode(), str(caught.exception))
        self.assertNotIn(secret.decode(), stream.getvalue())

    def test_key_reference_validation(self) -> None:
        with self.assertRaises(InvalidKeyError):
            KeyVersion(
                "not-a-uuid",  # type: ignore[arg-type]
                KeyPurpose.BEARER_VERIFIER,
                KeyState.ACTIVE,
                "ref",
                "1",
            )


if __name__ == "__main__":
    unittest.main()
