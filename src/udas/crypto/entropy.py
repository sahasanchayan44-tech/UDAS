"""Theoretical entropy calculations; these do not measure random output."""

from __future__ import annotations

import math


def theoretical_entropy_bits(length: int, alphabet_size: int) -> float:
    """Return L * log2(N) for L independent uniform choices from N symbols.

    This is a model of generated entropy. It is not a statistical assessment of
    an RNG and assumes each choice is independent and uniformly distributed.
    """

    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError("length must be a non-negative integer")
    if (
        isinstance(alphabet_size, bool)
        or not isinstance(alphabet_size, int)
        or alphabet_size < 2
    ):
        raise ValueError("alphabet_size must be an integer of at least 2")
    return length * math.log2(alphabet_size)


def entropy_bits_for_alphabet(length: int, alphabet: str) -> float:
    """Return theoretical entropy for uniform sampling from distinct symbols."""

    if not isinstance(alphabet, str):
        raise TypeError("alphabet must be a string")
    if len(set(alphabet)) != len(alphabet):
        raise ValueError("alphabet symbols must be unique")
    return theoretical_entropy_bits(length, len(alphabet))


def require_minimum_entropy(
    length: int, alphabet: str, minimum_bits: float = 128.0
) -> float:
    """Return theoretical entropy or reject a configuration below policy."""

    if isinstance(minimum_bits, bool) or not isinstance(minimum_bits, (int, float)):
        raise ValueError("minimum_bits must be a finite positive number")
    if not math.isfinite(minimum_bits) or minimum_bits <= 0:
        raise ValueError("minimum_bits must be a finite positive number")
    entropy = entropy_bits_for_alphabet(length, alphabet)
    if entropy < minimum_bits:
        raise ValueError("configured secret is below the minimum entropy policy")
    return entropy

