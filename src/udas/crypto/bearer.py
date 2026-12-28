"""Approved bearer-verifier v1 message construction and provider routing."""

from __future__ import annotations

import re

from .errors import InvalidBearerMessageError
from .key_provider import KeyPurpose, KeyProvider, KeyVersion
from .mac import issue_verifier, verify_verifier

_UUID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_MESSAGE_PREFIX = b"UDAS\x00bearer-verifier\x00v1\x00"
_PUBLIC_ID_BYTES = 12
_MIN_SECRET_BYTES = 16
_MAX_SECRET_BYTES = 32


def _uuid_network_bytes(value: str) -> bytes:
    if not isinstance(value, str) or _UUID_PATTERN.fullmatch(value) is None:
        raise InvalidBearerMessageError()
    try:
        # Hyphen-free lowercase hex has the RFC 4122/network byte sequence.
        return bytes.fromhex(value.replace("-", ""))
    except ValueError:
        raise InvalidBearerMessageError() from None


def build_bearer_verifier_message(
    tenant_uuid: str,
    application_uuid: str,
    public_id: bytes,
    secret: bytes,
) -> bytes:
    """Build the exact owner-approved bearer-verifier v1 HMAC message."""

    tenant_bytes = _uuid_network_bytes(tenant_uuid)
    application_bytes = _uuid_network_bytes(application_uuid)
    if not isinstance(public_id, bytes) or len(public_id) != _PUBLIC_ID_BYTES:
        raise InvalidBearerMessageError()
    if (
        not isinstance(secret, bytes)
        or not _MIN_SECRET_BYTES <= len(secret) <= _MAX_SECRET_BYTES
    ):
        raise InvalidBearerMessageError()
    return (
        _MESSAGE_PREFIX
        + tenant_bytes
        + application_bytes
        + public_id
        + len(secret).to_bytes(2, "big", signed=False)
        + secret
    )


def issue_bearer_verifier(
    provider: KeyProvider,
    key_version: KeyVersion,
    tenant_uuid: str,
    application_uuid: str,
    public_id: bytes,
    secret: bytes,
) -> bytes:
    """Issue a bearer tag through the existing provider-neutral HMAC API."""

    message = build_bearer_verifier_message(
        tenant_uuid, application_uuid, public_id, secret
    )
    return issue_verifier(provider, key_version, KeyPurpose.BEARER_VERIFIER, message)


def verify_bearer_verifier(
    provider: KeyProvider,
    key_version: KeyVersion,
    tenant_uuid: str,
    application_uuid: str,
    public_id: bytes,
    secret: bytes,
    expected_verifier: bytes,
) -> bool:
    """Verify a bearer tag through the existing constant-time HMAC API."""

    message = build_bearer_verifier_message(
        tenant_uuid, application_uuid, public_id, secret
    )
    return verify_verifier(
        provider,
        key_version,
        KeyPurpose.BEARER_VERIFIER,
        message,
        expected_verifier,
    )
