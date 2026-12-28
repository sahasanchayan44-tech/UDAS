"""OS-backed randomness helpers.

The Python secrets module obtains randomness from the operating system and uses
rejection sampling for bounded choices. This module never falls back to random.
"""

from __future__ import annotations

import math
import secrets

from .entropy import theoretical_entropy_bits

_MAX_RANDOM_BYTES = 1 << 20
_MAX_RANDOM_CHARACTERS = 1 << 20
MIN_BEARER_SECRET_BYTES = 16
MAX_BEARER_SECRET_BYTES = 32
DEFAULT_BEARER_SECRET_BYTES = 32


def secure_random_bytes(length: int) -> bytes:
    """Return exactly length OS-CSPRNG bytes, rejecting unsafe sizes."""

    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an integer")
    if not 1 <= length <= _MAX_RANDOM_BYTES:
        raise ValueError("length is outside the supported range")
    result = secrets.token_bytes(length)
    if not isinstance(result, bytes) or len(result) != length:
        raise RuntimeError("OS CSPRNG returned an invalid result")
    return result


def secure_random_secret(
    byte_length: int = DEFAULT_BEARER_SECRET_BYTES,
    minimum_entropy_bits: float = 128.0,
) -> bytes:
    """Generate a bearer-secret-sized byte string that meets entropy policy.

    M1 permits 16–32 bytes and defaults to 32. The entropy figure is theoretical
    under the uniform OS-CSPRNG assumption; it is not measured randomness.
    """

    if isinstance(byte_length, bool) or not isinstance(byte_length, int):
        raise TypeError("byte_length must be an integer")
    if not MIN_BEARER_SECRET_BYTES <= byte_length <= MAX_BEARER_SECRET_BYTES:
        raise ValueError("byte_length is outside the bearer secret range")
    entropy = theoretical_entropy_bits(byte_length, 256)
    if (
        isinstance(minimum_entropy_bits, bool)
        or not isinstance(minimum_entropy_bits, (int, float))
        or not math.isfinite(minimum_entropy_bits)
        or minimum_entropy_bits <= 0
        or entropy < minimum_entropy_bits
    ):
        raise ValueError("secret configuration is below the minimum entropy policy")
    return secure_random_bytes(byte_length)


def secure_random_string(length: int, alphabet: str) -> str:
    """Sample characters uniformly from a unique, caller-configured alphabet.

    secrets.choice uses an OS-backed source and unbiased bounded selection. A
    duplicate symbol is rejected because it would weight that symbol more than
    the others and make the stated alphabet entropy incorrect.
    """

    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an integer")
    if not 1 <= length <= _MAX_RANDOM_CHARACTERS:
        raise ValueError("length is outside the supported range")
    if not isinstance(alphabet, str):
        raise TypeError("alphabet must be a string")
    if len(alphabet) < 2:
        raise ValueError("alphabet must contain at least two symbols")
    if len(set(alphabet)) != len(alphabet):
        raise ValueError("alphabet symbols must be unique")
    if any(0xD800 <= ord(symbol) <= 0xDFFF for symbol in alphabet):
        raise ValueError("alphabet cannot contain surrogate code points")
    return "".join(secrets.choice(alphabet) for _ in range(length))

