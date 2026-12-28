from __future__ import annotations

import unittest
from unittest.mock import patch

from udas.crypto.entropy import (
    entropy_bits_for_alphabet,
    require_minimum_entropy,
    theoretical_entropy_bits,
)
from udas.crypto.randomness import (
    secure_random_bytes,
    secure_random_secret,
    secure_random_string,
)


class RandomnessTests(unittest.TestCase):
    def test_random_bytes_returns_requested_length(self) -> None:
        self.assertEqual(len(secure_random_bytes(16)), 16)
        self.assertEqual(len(secure_random_bytes(32)), 32)

    def test_random_bytes_rejects_invalid_lengths(self) -> None:
        for length in (0, -1, (1 << 20) + 1):
            with self.subTest(length=length), self.assertRaises(ValueError):
                secure_random_bytes(length)
        for length in (True, 1.5):
            with self.subTest(length=length), self.assertRaises(TypeError):
                secure_random_bytes(length)  # type: ignore[arg-type]

    def test_bearer_secret_policy_enforces_16_to_32_bytes(self) -> None:
        self.assertEqual(len(secure_random_secret(16)), 16)
        self.assertEqual(len(secure_random_secret()), 32)
        for length in (15, 33, 1.5, True):
            with self.subTest(length=length):
                with self.assertRaises((TypeError, ValueError)):
                    secure_random_secret(length)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            secure_random_secret(16, minimum_entropy_bits=129)

    def test_random_string_obeys_configured_alphabet(self) -> None:
        alphabet = "abcdef0123"
        result = secure_random_string(128, alphabet)
        self.assertEqual(len(result), 128)
        self.assertLessEqual(set(result), set(alphabet))

    def test_random_string_uses_unbiased_choice_api(self) -> None:
        selections = iter("cab")
        with patch(
            "udas.crypto.randomness.secrets.choice",
            side_effect=lambda _: next(selections),
        ):
            self.assertEqual(secure_random_string(3, "abc"), "cab")

    def test_random_string_rejects_invalid_configuration(self) -> None:
        cases = ((0, "ab", ValueError), (-2, "ab", ValueError),
                 (True, "ab", TypeError), (2, "", ValueError),
                 (2, "a", ValueError), (2, "aab", ValueError))
        for length, alphabet, error in cases:
            with self.subTest(length=length, alphabet=alphabet):
                with self.assertRaises(error):
                    secure_random_string(length, alphabet)  # type: ignore[arg-type]


class EntropyTests(unittest.TestCase):
    def test_entropy_formula_for_raw_bytes_and_base64_alphabet(self) -> None:
        self.assertEqual(theoretical_entropy_bits(16, 256), 128.0)
        self.assertEqual(theoretical_entropy_bits(32, 256), 256.0)
        self.assertEqual(theoretical_entropy_bits(22, 64), 132.0)

    def test_alphabet_entropy_requires_unique_symbols(self) -> None:
        self.assertEqual(entropy_bits_for_alphabet(10, "abcd"), 20.0)
        with self.assertRaises(ValueError):
            entropy_bits_for_alphabet(10, "aabc")

    def test_entropy_policy_accepts_and_rejects(self) -> None:
        alphabet = "".join(chr(i) for i in range(256))
        self.assertEqual(require_minimum_entropy(16, alphabet), 128.0)
        with self.assertRaisesRegex(ValueError, "below the minimum entropy policy"):
            require_minimum_entropy(15, alphabet)

    def test_entropy_calculation_rejects_invalid_inputs(self) -> None:
        for length, alphabet_size in (
            (-1, 2), (True, 2), (2, 1), (2, 2.0), (1, False)
        ):
            with self.subTest(length=length, alphabet_size=alphabet_size):
                with self.assertRaises(ValueError):
                    theoretical_entropy_bits(length, alphabet_size)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
