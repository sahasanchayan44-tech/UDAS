"""Cryptographic foundation interfaces and utilities for UDAS M1.1."""

from .entropy import entropy_bits_for_alphabet, theoretical_entropy_bits
from .errors import (
    CryptoError,
    InvalidBearerMessageError,
    InvalidBearerTokenError,
    InvalidKeyError,
    InvalidMessageError,
    InvalidVerifierError,
    KeyPurposeMismatchError,
    KeyStateError,
    ProviderFailureError,
    ProviderUnavailableError,
)
from .bearer import (
    build_bearer_verifier_message,
    issue_bearer_verifier,
    verify_bearer_verifier,
)
from .key_provider import KeyPurpose, KeyState, KeyVersion, KeyProvider
from .mac import issue_verifier, verify_verifier
from .randomness import secure_random_bytes, secure_random_secret, secure_random_string
from .token import ParsedBearerToken, decode_base64url, encode_base64url, parse_bearer_token

__all__ = [
    "CryptoError",
    "InvalidKeyError",
    "InvalidBearerMessageError",
    "InvalidBearerTokenError",
    "InvalidMessageError",
    "InvalidVerifierError",
    "KeyPurpose",
    "KeyPurposeMismatchError",
    "KeyProvider",
    "KeyState",
    "KeyStateError",
    "KeyVersion",
    "ParsedBearerToken",
    "ProviderFailureError",
    "ProviderUnavailableError",
    "entropy_bits_for_alphabet",
    "build_bearer_verifier_message",
    "decode_base64url",
    "encode_base64url",
    "issue_bearer_verifier",
    "parse_bearer_token",
    "issue_verifier",
    "secure_random_bytes",
    "secure_random_secret",
    "secure_random_string",
    "theoretical_entropy_bits",
    "verify_verifier",
    "verify_bearer_verifier",
]

