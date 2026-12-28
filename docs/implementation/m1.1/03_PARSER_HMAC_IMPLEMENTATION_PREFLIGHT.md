# UDAS M1.1 Parser and Bearer HMAC Implementation Preflight

## Scope and sources

This preflight covers the approved M1.1 bearer token parser, canonical Base64url handling, bearer-verifier message construction and integration with the existing provider-neutral HMAC boundary. It does not authorize later milestones or infrastructure adapters.

Reviewed the canonical `docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md`, the M1.1 approved contract reconciliation, the existing M1.1 implementation preflight and implementation report, all files under `src/udas/crypto/` and `tests/crypto/`, and the current `src`, `tests` and M1.1 documentation directory structure.

## Existing interfaces

- `KeyVersion` is immutable metadata (`key_id`, `purpose`, `state`, `provider_ref`, `native_version`) and carries no key bytes.
- `KeyProvider` exposes `compute_mac_for_issuance(key_version, message)` and `compute_mac_for_verification(key_version, message)`.
- `issue_verifier(provider, key_version, purpose, message)` checks message, purpose and Active state, and requires a 32-byte provider result.
- `verify_verifier(provider, key_version, purpose, message, expected_verifier)` allows Active/Verify-only keys and compares a fixed 32-byte result using `hmac.compare_digest`.
- `secure_random_secret()` already implements the 16–32 byte bearer-secret generation policy; `secure_random_bytes()` provides OS-backed bytes.
- Existing tests use `unittest` and test-only provider fixtures. No production provider or local fallback is present.

## Canonical requirements

- Token form is `udas_b1_<public_id>_<secret>`, ASCII, 47–68 bytes.
- The public ID is exactly 12 bytes / 16 canonical unpadded Base64url characters; the secret is 16–32 bytes in canonical unpadded Base64url.
- Reject malformed prefix/version, missing delimiter, malformed length, invalid alphabet, padding, invalid decoded lengths and noncanonical encodings. Error text must not contain token or secret input.
- UUID input is canonical lowercase UUID text and serializes to 16 network-order bytes.
- Bearer message bytes are `UDAS\0bearer-verifier\0v1\0 || tenant[16] || application[16] || public_id[12] || U16BE(secret_length) || secret`.
- `v1` is the HMAC message profile; token version `b1` and provider key version remain independent. The full HMAC-SHA-256 tag is 32 bytes.
- The approved bearer vector uses test key bytes `00..1f`, and both its exact message and HMAC are specified in the architecture §9.4 and decision record.

## Positional token grammar and limitation

The accepted grammar is positional: exact prefix `udas_b1_`, the next 16 canonical Base64url characters as public ID, one delimiter `_` at that boundary, and all remaining characters as one canonical Base64url secret field. `_` is valid inside the secret and no later separator is recognized.

Because the secret is an unframed final field and `_` is part of its alphabet, appended valid Base64url text cannot be distinguished from secret data. The parser rejects invalid alphabet characters and out-of-range decoded lengths, but does not claim to identify otherwise-valid appended data as trailing material.

The exported decoder has a general maximum input size of 1 MiB encoded ASCII characters. When an expected or maximum decoded byte length is supplied, its encoded ceiling is tightened to `ceil(4*n/3)`. Bearer parsing retains its stricter 68-character token ceiling and field-specific decoded bounds.

## Implementation plan

1. Add a narrowly scoped token module with canonical Base64url encode/decode and a parsed-token value that hides secret bytes from `repr`.
2. Add a bearer module that validates canonical UUID text, builds exact profile bytes, and wraps the existing `issue_verifier()` / `verify_verifier()` calls with the bearer purpose.
3. Export the supported interfaces through `udas.crypto` and use fixed, sanitized input errors.
4. Add `unittest` coverage for structure, boundaries, canonical encodings, UUID byte order, length prefix, mutation behavior, provider errors and the approved message/HMAC vector.
5. Run the requested unittest discovery and compileall commands, then record exact results and remaining M1.1 boundaries in the implementation report.

## Contradictions

The public-ID size and bearer HMAC profile are resolved by the owner approval dated 2026-12-24; UUID fields remain 16 bytes while public ID is 12 bytes. The positional grammar above resolves parser behavior while recording the limitation inherent in the approved unframed wire format. No ADR status changes are needed.
