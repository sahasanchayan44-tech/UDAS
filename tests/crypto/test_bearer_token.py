from __future__ import annotations

import hashlib
import hmac
import unittest
from unittest.mock import patch
from uuid import UUID

from udas.crypto import (
    InvalidBearerMessageError,
    InvalidBearerTokenError,
    KeyPurpose,
    KeyState,
    KeyVersion,
    ProviderFailureError,
    ProviderUnavailableError,
    build_bearer_verifier_message,
    decode_base64url,
    encode_base64url,
    issue_bearer_verifier,
    parse_bearer_token,
    verify_bearer_verifier,
)
from udas.crypto.token import MAX_BASE64URL_ENCODED_CHARS

TENANT = "00112233-4455-6677-8899-aabbccddeeff"
APPLICATION = "10213243-5465-7687-98a9-bacbdcedfe0f"
PUBLIC_ID = bytes(range(12))
SECRET = bytes(range(0x20, 0x40))
TEST_KEY = bytes(range(32))
TOKEN_PREFIX = "udas_b1_"


class VectorProvider:
    def __init__(self, failure: Exception | None = None) -> None:
        self.failure = failure
        self.calls: list[tuple[str, KeyVersion, bytes]] = []

    def _mac(self, operation: str, key_version: KeyVersion, message: bytes) -> bytes:
        self.calls.append((operation, key_version, message))
        if self.failure is not None:
            raise self.failure
        return hmac.new(TEST_KEY, message, hashlib.sha256).digest()

    def compute_mac_for_issuance(self, key_version: KeyVersion, message: bytes) -> bytes:
        return self._mac("issue", key_version, message)

    def compute_mac_for_verification(
        self, key_version: KeyVersion, message: bytes
    ) -> bytes:
        return self._mac("verify", key_version, message)


def active_key() -> KeyVersion:
    return KeyVersion(
        UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
        KeyPurpose.BEARER_VERIFIER,
        KeyState.ACTIVE,
        "test-only/bearer",
        "test-version-1",
    )


class Base64urlTests(unittest.TestCase):
    def test_canonical_encode_decode_round_trip(self) -> None:
        for data in (b"", b"f", bytes(range(12)), bytes(range(32))):
            with self.subTest(length=len(data)):
                encoded = encode_base64url(data)
                self.assertNotIn("=", encoded)
                self.assertEqual(decode_base64url(encoded), data)

    def test_decoder_rejects_padding_invalid_chars_and_noncanonical_tail_bits(self) -> None:
        for value in ("AA=", "AA+", "AA/", "A", "AB", "é"):
            with self.subTest(value=value), self.assertRaises(InvalidBearerTokenError):
                decode_base64url(value)

    def test_decoder_enforces_decoded_length_bounds(self) -> None:
        with self.assertRaises(InvalidBearerTokenError):
            decode_base64url(encode_base64url(b"x"), expected_length=2)
        with self.assertRaises(InvalidBearerTokenError):
            decode_base64url(encode_base64url(b"x" * 15), minimum_length=16)
        with self.assertRaises(InvalidBearerTokenError):
            decode_base64url(encode_base64url(b"x" * 33), maximum_length=32)

    def test_decoder_enforces_general_encoded_size_ceiling(self) -> None:
        below_data = b"x" * ((MAX_BASE64URL_ENCODED_CHARS // 4) * 3 - 1)
        below = encode_base64url(below_data)
        self.assertEqual(len(below), MAX_BASE64URL_ENCODED_CHARS - 1)
        self.assertEqual(len(decode_base64url(below)), len(below_data))

        at_data = b"x" * ((MAX_BASE64URL_ENCODED_CHARS // 4) * 3)
        at = encode_base64url(at_data)
        self.assertEqual(len(at), MAX_BASE64URL_ENCODED_CHARS)
        self.assertEqual(len(decode_base64url(at)), len(at_data))

        above = at + "A"
        self.assertEqual(len(above), MAX_BASE64URL_ENCODED_CHARS + 1)
        with patch("udas.crypto.token.base64.b64decode", side_effect=AssertionError):
            with self.assertRaises(InvalidBearerTokenError):
                decode_base64url(above)

    def test_decoded_bound_derives_tighter_encoded_limit(self) -> None:
        oversized_for_bound = encode_base64url(b"x" * 33)
        with self.assertRaises(InvalidBearerTokenError):
            decode_base64url(oversized_for_bound, maximum_length=32)


class BearerTokenTests(unittest.TestCase):
    def test_public_id_decodes_to_exactly_twelve_bytes(self) -> None:
        token = TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(SECRET)
        parsed = parse_bearer_token(token)
        self.assertEqual(parsed.public_id, PUBLIC_ID)
        self.assertEqual(parsed.secret, SECRET)
        self.assertEqual(len(encode_base64url(parsed.public_id)), 16)

    def test_minimum_and_maximum_secret_lengths(self) -> None:
        for length in (16, 32):
            secret = bytes(range(length))
            parsed = parse_bearer_token(
                TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(secret)
            )
            self.assertEqual(parsed.secret, secret)

    def test_underscore_is_valid_inside_fixed_width_id_and_secret(self) -> None:
        public_id = b"\xff" * 12
        secret = b"\xff" * 16
        self.assertIn("_", encode_base64url(public_id))
        self.assertIn("_", encode_base64url(secret))
        parsed = parse_bearer_token(
            TOKEN_PREFIX + encode_base64url(public_id) + "_" + encode_base64url(secret)
        )
        self.assertEqual((parsed.public_id, parsed.secret), (public_id, secret))

    def test_invalid_structures_are_rejected(self) -> None:
        valid = TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(SECRET)
        minimum_secret_token = (
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(b"x" * 16)
        )
        invalid = (
            valid.replace("udas", "UDAS", 1),
            valid.replace("b1", "b2", 1),
            "udas_b2_" + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(SECRET),
            "udas_b1_" + encode_base64url(PUBLIC_ID) + encode_base64url(SECRET),
            minimum_secret_token[:-1],
            valid + "=",
            valid + "!",
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(b"x" * 15),
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(b"x" * 33),
            valid + "trailing",
            valid + "_",
        )
        for token in invalid:
            with self.subTest(token_length=len(token)), self.assertRaises(
                InvalidBearerTokenError
            ):
                parse_bearer_token(token)

    def test_parser_rejects_non_ascii_and_lone_surrogate_without_disclosure(self) -> None:
        invalid_tokens = (
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(SECRET) + "é",
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(SECRET) + "\ud800",
        )
        for token in invalid_tokens:
            with self.subTest(token_kind="unicode"), self.assertRaises(
                InvalidBearerTokenError
            ) as caught:
                parse_bearer_token(token)
            self.assertNotIn(SECRET.hex(), str(caught.exception))
            self.assertNotIn(SECRET.hex(), repr(caught.exception))

    def test_in_range_appended_base64url_character_is_secret_data(self) -> None:
        secret = bytes(range(16))
        encoded_secret = encode_base64url(secret)
        extended_secret_text = encoded_secret + "A"
        parsed = parse_bearer_token(
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + extended_secret_text
        )
        expected_secret = decode_base64url(extended_secret_text)
        self.assertEqual(len(expected_secret), 17)
        self.assertEqual(parsed.secret, expected_secret)

    def test_invalid_secret_characters_and_out_of_range_lengths_rejected(self) -> None:
        public_text = encode_base64url(PUBLIC_ID)
        invalid_secret_texts = (
            encode_base64url(b"x" * 16) + "!",
            encode_base64url(b"x" * 15),
            encode_base64url(b"x" * 33),
        )
        for secret_text in invalid_secret_texts:
            with self.subTest(secret_text_length=len(secret_text)), self.assertRaises(
                InvalidBearerTokenError
            ):
                parse_bearer_token(TOKEN_PREFIX + public_text + "_" + secret_text)

    def test_token_errors_do_not_disclose_input(self) -> None:
        secret_text = "private-secret-material-DO-NOT-LEAK"
        malformed = TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + secret_text
        with self.assertRaises(InvalidBearerTokenError) as caught:
            parse_bearer_token(malformed)
        self.assertNotIn(secret_text, str(caught.exception))
        self.assertNotIn(secret_text, repr(caught.exception))

    def test_parsed_token_repr_redacts_secret(self) -> None:
        parsed = parse_bearer_token(
            TOKEN_PREFIX + encode_base64url(PUBLIC_ID) + "_" + encode_base64url(SECRET)
        )
        self.assertNotIn(SECRET.hex(), repr(parsed))
        self.assertIn("redacted", repr(parsed))


class BearerMessageTests(unittest.TestCase):
    def test_approved_message_and_hmac_known_answer_vector(self) -> None:
        expected_message = bytes.fromhex(
            "55444153006265617265722d766572696669657200763100"
            "00112233445566778899aabbccddeeff"
            "102132435465768798a9bacbdcedfe0f"
            "000102030405060708090a0b"
            "0020"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        )
        expected_tag = bytes.fromhex(
            "7cd161b3ea16ba9d70aee26e42f80fff"
            "5dbb4bf34cbf28220ac88d2a42d395ec"
        )
        message = build_bearer_verifier_message(TENANT, APPLICATION, PUBLIC_ID, SECRET)
        self.assertEqual(message, expected_message)
        provider = VectorProvider()
        tag = issue_bearer_verifier(
            provider, active_key(), TENANT, APPLICATION, PUBLIC_ID, SECRET
        )
        self.assertEqual(tag, expected_tag)
        self.assertEqual(provider.calls[0][2], expected_message)
        self.assertTrue(
            verify_bearer_verifier(
                provider, active_key(), TENANT, APPLICATION, PUBLIC_ID, SECRET, expected_tag
            )
        )

    def test_uuid_bytes_are_network_order_and_u16be_is_exact(self) -> None:
        secret = bytes(range(16))
        message = build_bearer_verifier_message(TENANT, APPLICATION, PUBLIC_ID, secret)
        self.assertEqual(message[24:40], UUID(TENANT).bytes)
        self.assertEqual(message[40:56], UUID(APPLICATION).bytes)
        self.assertEqual(message[68:70], b"\x00\x10")
        self.assertEqual(message[70:], secret)

    def test_invalid_uuid_and_field_sizes_rejected(self) -> None:
        for tenant in (TENANT.upper(), "1-1-1-1-1", TENANT + "x"):
            with self.subTest(tenant=tenant), self.assertRaises(InvalidBearerMessageError):
                build_bearer_verifier_message(tenant, APPLICATION, PUBLIC_ID, SECRET)
        bad_fields = ((b"short", SECRET), (PUBLIC_ID, b"x" * 15),
                      (PUBLIC_ID, b"x" * 33))
        for public_id, secret in bad_fields:
            with self.subTest(public_id_length=len(public_id), secret_length=len(secret)):
                with self.assertRaises(InvalidBearerMessageError):
                    build_bearer_verifier_message(TENANT, APPLICATION, public_id, secret)

    def test_mutating_each_field_changes_message_and_tag(self) -> None:
        baseline = build_bearer_verifier_message(TENANT, APPLICATION, PUBLIC_ID, SECRET)
        baseline_tag = hmac.new(TEST_KEY, baseline, hashlib.sha256).digest()
        cases = (
            ("00112233-4455-6677-8899-aabbccddeefe", APPLICATION, PUBLIC_ID, SECRET),
            (TENANT, "10213243-5465-7687-98a9-bacbdcedfe0e", PUBLIC_ID, SECRET),
            (TENANT, APPLICATION, b"\x01" + PUBLIC_ID[1:], SECRET),
            (TENANT, APPLICATION, PUBLIC_ID, SECRET[:-1] + b"\x00"),
        )
        for fields in cases:
            with self.subTest(fields=(fields[0], fields[1], len(fields[2]), len(fields[3]))):
                changed = build_bearer_verifier_message(*fields)
                self.assertNotEqual(changed, baseline)
                self.assertNotEqual(hmac.new(TEST_KEY, changed, hashlib.sha256).digest(), baseline_tag)

    def test_provider_failures_are_sanitized(self) -> None:
        secret_text = SECRET.hex()
        for failure, expected_type in (
            (ProviderUnavailableError(), ProviderUnavailableError),
            (RuntimeError(secret_text), ProviderFailureError),
        ):
            provider = VectorProvider(failure)
            with self.subTest(error=type(failure).__name__), self.assertRaises(
                expected_type
            ) as caught:
                issue_bearer_verifier(
                    provider, active_key(), TENANT, APPLICATION, PUBLIC_ID, SECRET
                )
            self.assertNotIn(secret_text, str(caught.exception))

    def test_verification_provider_failures_are_sanitized(self) -> None:
        secret_text = SECRET.hex()

        class ShortTagProvider(VectorProvider):
            def compute_mac_for_verification(
                self, key_version: KeyVersion, message: bytes
            ) -> bytes:
                return b"short"

        cases = (
            (VectorProvider(ProviderUnavailableError()), ProviderUnavailableError),
            (VectorProvider(RuntimeError(secret_text)), ProviderFailureError),
            (ShortTagProvider(), ProviderFailureError),
        )
        for provider, expected_error in cases:
            with self.subTest(error=expected_error.__name__), self.assertRaises(
                expected_error
            ) as caught:
                verify_bearer_verifier(
                    provider,
                    active_key(),
                    TENANT,
                    APPLICATION,
                    PUBLIC_ID,
                    SECRET,
                    b"x" * 32,
                )
            self.assertNotIn(secret_text, str(caught.exception))
            self.assertNotIn(secret_text, repr(caught.exception))


if __name__ == "__main__":
    unittest.main()
