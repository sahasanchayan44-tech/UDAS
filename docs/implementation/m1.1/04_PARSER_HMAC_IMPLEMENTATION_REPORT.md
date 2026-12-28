# UDAS M1.1 Parser and Bearer HMAC Implementation Report

## Result

The authorized parser, canonical Base64url handling, and bearer-verifier v1 message construction are implemented and tested against the existing provider-neutral cryptographic foundation. The exact owner-approved bearer known-answer message and HMAC both match. This work does not claim overall M1.1 completion or production readiness. No ADR status was modified.

## Files created

- `docs/implementation/m1.1/03_PARSER_HMAC_IMPLEMENTATION_PREFLIGHT.md`
- `docs/implementation/m1.1/04_PARSER_HMAC_IMPLEMENTATION_REPORT.md`
- `src/udas/crypto/token.py`
- `src/udas/crypto/bearer.py`
- `tests/crypto/test_bearer_token.py`

## Files modified

- `src/udas/crypto/errors.py` — added sanitized token and bearer-message input errors.
- `src/udas/crypto/__init__.py` — exported the parser, encoding, message builder and provider-routing interfaces.

No architecture documents, ADRs, existing tests, or other milestone implementation files were changed.

## Interfaces implemented

| Interface | Behavior |
|---|---|
| `encode_base64url(data)` | RFC 4648 URL-safe encoding with no padding. Accepts bytes only. |
| `decode_base64url(encoded, expected_length=None, minimum_length=None, maximum_length=None)` | ASCII-only strict alphabet decode, rejects padding and noncanonical forms by re-encoding, caps encoded input at 1 MiB characters, and applies any tighter ceiling derived from decoded-length bounds. |
| `parse_bearer_token(token)` | Enforces ASCII, exact `udas_b1_` prefix, 47–68 character token size, fixed 16-character public ID field, canonical decoding, 12-byte ID and 16–32 byte secret. Uses positional parsing: the entire suffix after the public-ID delimiter is one secret field. Returns `ParsedBearerToken`; its representation redacts the secret. |
| `build_bearer_verifier_message(tenant_uuid, application_uuid, public_id, secret)` | Requires lowercase canonical UUID text and correctly sized byte fields; returns the exact profile bytes with network-order UUID octets and a two-byte unsigned big-endian secret length. |
| `issue_bearer_verifier(...)` | Builds the approved message and delegates to existing `issue_verifier()` with `KeyPurpose.BEARER_VERIFIER`. |
| `verify_bearer_verifier(...)` | Builds the same message and delegates to existing `verify_verifier()`, retaining its fixed tag-length checks and constant-time comparison. |

No HMAC primitive or key storage was added. Provider keys remain represented only by existing `KeyVersion` metadata and operations remain behind `KeyProvider`.

## Tests executed

Command:

```text
PYTHONPATH=src python3 -m unittest discover -s tests/crypto -v
```

Result: **39 tests passed, 0 failures, 0 errors**.

Command:

```text
python3 -m compileall -q src/udas tests/crypto
```

Result: completed successfully (exit status 0).

Coverage includes Base64url canonical round trips, padding/character/tail-bit rejection, public ID decoding, minimum and maximum secret lengths, malformed token structures, sanitized errors, secret-redacted representation, canonical UUID validation and network byte order, U16BE length encoding, field mutation, provider failure sanitization and the approved known-answer vector. The later review-correction report records decoder input-ceiling boundary cases and additional parser/verification negative tests.

## Known-answer vector verification

Using tenant `00112233-4455-6677-8899-aabbccddeeff`, application `10213243-5465-7687-98a9-bacbdcedfe0f`, public ID bytes `00..0b`, secret bytes `20..3f`, and test-only key bytes `00..1f`:

- The constructed message exactly matched the architecture §9.4 message, including `0020` as the U16BE secret length.
- Provider-routed HMAC-SHA-256 exactly matched `7cd161b3ea16ba9d70aee26e42f80fff5dbb4bf34cbf28220ac88d2a42d395ec`.
- The test asserts both full message bytes and full 32-byte tag; it computes the tag through the test provider using Python's standard-library HMAC-SHA-256 implementation.

The test key is a fixture only and is not a production key.

## Positional grammar limitation

The URL-safe Base64 alphabet includes `_`, which also appears as the field separator. The parser uses the fixed public-ID width, requires the delimiter at that boundary, and decodes the entire remaining suffix as one secret field. `_` is permitted within that field; no additional field separator is recognized after the public-ID boundary.

Because the secret is the final unframed field, appended valid Base64url characters can form a different canonical secret within the allowed 16–32 byte range. The parser cannot distinguish that input from a token containing the longer secret. It rejects invalid characters, noncanonical encoding and suffixes outside the allowed decoded-length range. Distinguishing valid appended data would require a changed wire grammar and owner approval; the approved wire format is preserved.

The exported decoder now rejects input longer than 1 MiB of encoded ASCII characters before converting it to `bytes` or calling the Base64 decoder. An `expected_length` or `maximum_length` decoded bound further caps the encoded length at `ceil(4*n/3)`. The bearer parser continues to apply its stricter total-token length limit of 68 characters.

The approved public-ID width and HMAC profile have no remaining contradiction: public ID is 12 bytes and UUID fields are 16 network-order bytes.

## Remaining M1.1 work and limitations

- No production provider adapter or provider conformance test exists. In particular, Vault version behavior, response encoding, ACLs and deployment remain unpinned and unverified.
- Key registry/state authority, key lifecycle operations, persistence, collision retry and database constraints are not implemented in this scope.
- This package does not implement token issuance/verification endpoints, application authentication, policy enforcement or platform flows.
- Parsed secret bytes necessarily exist in caller memory. The parsed value representation and exceptions avoid exposing them, but callers must continue to avoid logging or persisting plaintext secrets.
- Overall M1.1 completion is **not claimed**. The parser and bearer-message builder authorized by this task are complete against their local unit-test contract; the broader provider and integration work remains outstanding.
