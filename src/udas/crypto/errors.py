"""Sanitized errors for the UDAS cryptographic boundary.

Errors deliberately do not include tokens, secrets, messages, tags, or provider
response text. Applications may classify these types without logging inputs.
"""


class CryptoError(Exception):
    """Base class for safe-to-classify cryptographic errors."""


class InvalidKeyError(CryptoError):
    """The key reference is malformed or unavailable."""

    def __init__(self) -> None:
        super().__init__("key reference is invalid or unavailable")


class KeyPurposeMismatchError(CryptoError):
    """A key is being used for a different cryptographic purpose."""

    def __init__(self) -> None:
        super().__init__("key purpose does not match operation")


class KeyStateError(CryptoError):
    """The logical key state does not permit this operation."""

    def __init__(self) -> None:
        super().__init__("key state does not permit this operation")


class InvalidMessageError(CryptoError):
    """The cryptographic message has an invalid type or size."""

    def __init__(self) -> None:
        super().__init__("message is invalid")


class InvalidVerifierError(CryptoError):
    """The verifier has an invalid type or length."""

    def __init__(self) -> None:
        super().__init__("verifier is invalid")


class InvalidBearerTokenError(CryptoError):
    """Bearer token text or encoded fields do not match the approved format."""

    def __init__(self) -> None:
        super().__init__("bearer token is invalid")


class InvalidBearerMessageError(CryptoError):
    """Bearer HMAC message inputs do not match the approved byte profile."""

    def __init__(self) -> None:
        super().__init__("bearer verifier input is invalid")


class ProviderUnavailableError(CryptoError):
    """The configured cryptographic provider is unavailable."""

    def __init__(self) -> None:
        super().__init__("cryptographic provider is unavailable")


class ProviderFailureError(CryptoError):
    """The provider rejected or failed an operation."""

    def __init__(self) -> None:
        super().__init__("cryptographic provider operation failed")

