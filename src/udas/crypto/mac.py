"""Purpose- and version-bound HMAC operations over a KeyProvider interface."""

from __future__ import annotations

import hmac

from .errors import (
    InvalidKeyError,
    InvalidMessageError,
    InvalidVerifierError,
    ProviderFailureError,
    ProviderUnavailableError,
)
from .key_provider import KeyPurpose, KeyProvider, KeyVersion

HMAC_SHA256_TAG_BYTES = 32
MAX_MESSAGE_BYTES = 1 << 20


def _validate_message(message: bytes) -> None:
    if not isinstance(message, bytes):
        raise InvalidMessageError()
    if len(message) > MAX_MESSAGE_BYTES:
        raise InvalidMessageError()


def _validate_tag(tag: bytes) -> bytes:
    if not isinstance(tag, bytes) or len(tag) != HMAC_SHA256_TAG_BYTES:
        raise ProviderFailureError()
    return tag


def _provider_mac(provider: KeyProvider, key_version: KeyVersion, message: bytes) -> bytes:
    try:
        return provider.compute_mac_for_issuance(key_version, message)
    except ProviderUnavailableError:
        raise ProviderUnavailableError() from None
    except InvalidKeyError:
        raise InvalidKeyError() from None
    except Exception:
        raise ProviderFailureError() from None


def _provider_verification_mac(
    provider: KeyProvider, key_version: KeyVersion, message: bytes
) -> bytes:
    try:
        return provider.compute_mac_for_verification(key_version, message)
    except ProviderUnavailableError:
        raise ProviderUnavailableError() from None
    except InvalidKeyError:
        raise InvalidKeyError() from None
    except Exception:
        raise ProviderFailureError() from None


def issue_verifier(
    provider: KeyProvider,
    key_version: KeyVersion,
    purpose: KeyPurpose,
    message: bytes,
) -> bytes:
    """Compute a 32-byte verifier with the explicit purpose and key version."""

    _validate_message(message)
    key_version.require_purpose(purpose)
    key_version.require_issuance_state()
    return _validate_tag(_provider_mac(provider, key_version, message))


def verify_verifier(
    provider: KeyProvider,
    key_version: KeyVersion,
    purpose: KeyPurpose,
    message: bytes,
    expected_verifier: bytes,
) -> bool:
    """Verify against one explicit version using constant-time comparison.

    Invalid credential tags return False. Provider failures raise sanitized
    provider exceptions and must be mapped to operational failure by callers.
    """

    _validate_message(message)
    if not isinstance(expected_verifier, bytes):
        raise InvalidVerifierError()
    if len(expected_verifier) != HMAC_SHA256_TAG_BYTES:
        raise InvalidVerifierError()
    key_version.require_purpose(purpose)
    key_version.require_verification_state()
    actual = _validate_tag(
        _provider_verification_mac(provider, key_version, message)
    )
    return hmac.compare_digest(actual, expected_verifier)

