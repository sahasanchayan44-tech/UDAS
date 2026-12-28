"""Strict canonical Base64url and UDAS bearer token parsing."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field

from .errors import InvalidBearerTokenError

TOKEN_PREFIX = "udas_b1_"
PUBLIC_ID_BYTES = 12
PUBLIC_ID_CHARS = 16
MIN_SECRET_BYTES = 16
MAX_SECRET_BYTES = 32
MIN_TOKEN_CHARS = 47
MAX_TOKEN_CHARS = 68
# General ceiling for the exported decoder: 1 MiB of ASCII Base64url text
# represents at most about 768 KiB of decoded bytes. Field-specific bounds
# reduce this further when expected_length or maximum_length is supplied.
MAX_BASE64URL_ENCODED_CHARS = 1 << 20


@dataclass(frozen=True, slots=True, repr=False)
class ParsedBearerToken:
    """Decoded token components; secret material is omitted from repr."""

    public_id: bytes
    secret: bytes = field(repr=False)

    def __repr__(self) -> str:
        return "ParsedBearerToken(public_id=<12 bytes>, secret=<redacted>)"


def encode_base64url(data: bytes) -> str:
    """Encode bytes using RFC 4648 URL-safe alphabet without padding."""

    if not isinstance(data, bytes):
        raise InvalidBearerTokenError()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_base64url(
    encoded: str,
    *,
    expected_length: int | None = None,
    minimum_length: int | None = None,
    maximum_length: int | None = None,
) -> bytes:
    """Strictly decode canonical, unpadded Base64url bytes.

    The general input ceiling is 1 MiB of encoded ASCII characters. A supplied
    expected or maximum decoded byte length derives a tighter encoded ceiling
    using ceil(4*n/3). Length bounds are applied to decoded bytes. All failures
    have a fixed, sanitized exception message.
    """

    if not isinstance(encoded, str):
        raise InvalidBearerTokenError()
    bounds = (expected_length, minimum_length, maximum_length)
    if any(
        bound is not None
        and (isinstance(bound, bool) or not isinstance(bound, int) or bound < 0)
        for bound in bounds
    ):
        raise InvalidBearerTokenError()
    if (
        minimum_length is not None
        and maximum_length is not None
        and minimum_length > maximum_length
    ):
        raise InvalidBearerTokenError()
    if (
        expected_length is not None
        and (
            (minimum_length is not None and expected_length < minimum_length)
            or (maximum_length is not None and expected_length > maximum_length)
        )
    ):
        raise InvalidBearerTokenError()

    # For valid Base64url, ASCII character count equals encoded byte count.
    # Check before allocating the ASCII bytes representation.
    encoded_limit = MAX_BASE64URL_ENCODED_CHARS
    decoded_upper_bound = (
        expected_length if expected_length is not None else maximum_length
    )
    if decoded_upper_bound is not None:
        encoded_limit = min(encoded_limit, (4 * decoded_upper_bound + 2) // 3)
    if len(encoded) > encoded_limit:
        raise InvalidBearerTokenError()
    try:
        raw = encoded.encode("ascii")
    except UnicodeEncodeError:
        raise InvalidBearerTokenError() from None
    if b"=" in raw or any(
        byte not in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for byte in raw
    ):
        raise InvalidBearerTokenError()
    if len(raw) % 4 == 1:
        raise InvalidBearerTokenError()
    try:
        decoded = base64.b64decode(
            raw + b"=" * ((-len(raw)) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError):
        raise InvalidBearerTokenError() from None
    if encode_base64url(decoded) != encoded:
        raise InvalidBearerTokenError()
    if expected_length is not None and len(decoded) != expected_length:
        raise InvalidBearerTokenError()
    if minimum_length is not None and len(decoded) < minimum_length:
        raise InvalidBearerTokenError()
    if maximum_length is not None and len(decoded) > maximum_length:
        raise InvalidBearerTokenError()
    return decoded


def parse_bearer_token(token: str) -> ParsedBearerToken:
    """Parse `udas_b1_<16-char-public-id>_<canonical-secret>` strictly."""

    if not isinstance(token, str):
        raise InvalidBearerTokenError()
    try:
        token_bytes = token.encode("ascii")
    except UnicodeEncodeError:
        raise InvalidBearerTokenError() from None
    if not MIN_TOKEN_CHARS <= len(token_bytes) <= MAX_TOKEN_CHARS:
        raise InvalidBearerTokenError()
    if not token.startswith(TOKEN_PREFIX):
        raise InvalidBearerTokenError()

    # The public ID has a fixed width. `_` is itself in the Base64url
    # alphabet, so the remainder must be decoded as a whole.
    public_start = len(TOKEN_PREFIX)
    delimiter = public_start + PUBLIC_ID_CHARS
    if len(token) <= delimiter or token[delimiter] != "_":
        raise InvalidBearerTokenError()
    public_id = decode_base64url(
        token[public_start:delimiter], expected_length=PUBLIC_ID_BYTES
    )
    secret = decode_base64url(
        token[delimiter + 1 :],
        minimum_length=MIN_SECRET_BYTES,
        maximum_length=MAX_SECRET_BYTES,
    )
    return ParsedBearerToken(public_id=public_id, secret=secret)
