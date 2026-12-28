# UDAS M1.1 Independent Security and Code Review

## Review scope

Reviewed the requested crypto implementation files, all files under `tests/crypto/`, the canonical Architecture Specification v2, and M1.1 implementation reports. No source, test, ADR, or architecture file was modified. This review did not perform fuzzing, penetration testing, provider conformance testing, or external cryptographic validation.

## Summary

The message builder matches the approved bearer-verifier v1 profile. The known-answer test asserts exact message bytes and obtains the expected tag through a test-only provider using Python's standard-library HMAC-SHA-256. UUID byte order, U16BE encoding, full 32-byte tags, purpose routing, key state checks and constant-time comparison are correctly delegated or implemented in the inspected code.

The principal issue is a wire-contract ambiguity: `_` is both a Base64url data character and the token field separator. Positional parsing makes ordinary tokens unambiguous, but the parser cannot distinguish an “additional separator” or valid trailing Base64url text from secret data. The previous implementation report acknowledges this, while the architecture token section still requires exact components and rejection of additional/trailing data. The exported general Base64url decoder also has no input-size ceiling.

## Findings

### Finding 1 — Medium: token grammar cannot reject every additional separator or valid trailing character

**File and function:** `src/udas/crypto/token.py`, `parse_bearer_token()` (lines 82–109).

**Description:** The parser identifies the separator after the 16-character public ID, then treats the entire suffix as the secret. Since `_` is valid Base64url and the secret has no explicit encoded length or terminator, a later underscore or appended valid Base64url characters can be part of another valid secret. Thus the parser does not satisfy a literal interpretation of “reject additional separators” or “reject trailing data.”

**Evidence:** Lines 96–109 explicitly parse by fixed public-ID width and decode the entire remainder. A 16-byte secret's 22-character encoding can have `_` appended; the 23-character result decodes canonically to 17 bytes and remains within the permitted range. `tests/crypto/test_bearer_token.py::test_invalid_structures_are_rejected` tests an appended underscore only on the maximum-length token, where the total length limit rejects it; it does not cover an in-range appended underscore. Architecture Specification v2 §10 says exact four components and rejects trailing data.

**Impact:** Callers cannot rely on this parser to reject every string that a human or upstream splitter might interpret as having extra separators. Exact component-count validation is impossible under the current alphabet and unframed final field. If any consumer parses this token differently, it may derive different components from the same text.

**Recommended correction:** Resolve the contract before relying on this grammar in a service. Either explicitly define the accepted grammar as positional and state that all suffix Base64url characters, including `_`, are secret data, or change the wire format in a separately approved version to use an unambiguous delimiter/length encoding. Add a test demonstrating the selected behavior. Do not reject underscores in the secret while retaining the current Base64url contract.

### Finding 2 — Low: public Base64url decoder has no encoded-input size limit

**File and function:** `src/udas/crypto/token.py`, `decode_base64url()` (lines 39–79).

**Description:** The public decoder encodes, validates, decodes and re-encodes arbitrary-size input before applying decoded-length bounds. The bearer parser itself first limits tokens to 68 ASCII bytes, so normal parser calls are bounded; direct use of the exported decoder is not.

**Evidence:** `decode_base64url()` has no maximum encoded-length argument or fixed ceiling before `encoded.encode("ascii")` and `base64.b64decode(...)`. The function is exported from `udas.crypto`.

**Impact:** An untrusted caller that invokes the decoder directly with very large text can trigger avoidable CPU and memory use. This is not reachable through the bounded `parse_bearer_token()` path as currently implemented.

**Recommended correction:** Add a maximum encoded-size check before allocating the ASCII byte string, derived from caller-supplied decoded bounds or a documented general limit. Keep parser-specific length checks in place.

### Finding 3 — Low: negative-test coverage does not exercise several reviewed branches

**File and function:** `tests/crypto/test_bearer_token.py`, `BearerTokenTests` and `BearerMessageTests`; `tests/crypto/test_mac.py`, provider-failure cases.

**Description:** Existing coverage is broad, but some important rejection and operational paths are not directly asserted. Token tests reject the accented character `é` through the generic decoder, but do not call `parse_bearer_token()` with non-ASCII or lone-surrogate token input. Provider failure sanitization in the bearer-wrapper test exercises issuance; the verification provider failure path is not directly tested. The current extra-separator test only fails due to the total-length ceiling.

**Evidence:** `test_decoder_rejects_padding_invalid_chars_and_noncanonical_tail_bits` covers `decode_base64url("é")`, while `test_invalid_structures_are_rejected` contains no Unicode token case. `test_provider_failures_are_sanitized` calls `issue_bearer_verifier()` only. The shared generic MAC tests likewise assert provider errors on issuance, not an error from `compute_mac_for_verification()`.

**Impact:** The implementation currently suppresses Unicode encoding errors and normalizes verification provider exceptions in the inspected code, but regressions in those paths could go unnoticed. Existing tests do not fully substantiate those negative claims.

**Recommended correction:** Add direct parser cases for non-ASCII and surrogate input; add bearer verification tests for unavailable, unexpected and malformed provider results; and cover the chosen separator-ambiguity behavior from Finding 1.

## Reviewed controls that passed inspection

- **Token shape and Base64url:** Exact lowercase `udas_b1_` prefix, ASCII input, 47–68 total characters, 16-character public-ID position, 12 decoded ID bytes, and 16–32 decoded secret bytes are enforced. Padding and characters outside the URL-safe alphabet are rejected. Decode/re-encode equality rejects noncanonical encodings.
- **Errors and representation:** Token and message validation exceptions use fixed messages. Unicode encoding errors are raised without chained input details. `ParsedBearerToken.__repr__()` redacts secret bytes. No logging occurs in the reviewed crypto modules. This does not prevent callers from explicitly logging `parsed.secret`, serializing the dataclass, or retaining plaintext in memory.
- **Message profile:** `build_bearer_verifier_message()` validates lowercase UUID text, serializes hex in network order, emits the fixed `UDAS\0bearer-verifier\0v1\0` domain/version prefix, uses 12 raw public-ID bytes, and appends two-byte big-endian secret length followed by raw secret bytes. It excludes Base64url text and key-version metadata.
- **HMAC and purpose:** Bearer wrappers always route with `KeyPurpose.BEARER_VERIFIER`. `issue_verifier()` requires Active state and a 32-byte provider result. `verify_verifier()` allows Active/Verify-only, rejects Retired through `KeyVersion`, validates 32-byte expected and returned tags, and calls `hmac.compare_digest()`.
- **Provider boundary:** `KeyVersion` stores metadata, not keys. The protocol accepts and returns messages/tags and does not expose raw key bytes. Known provider exceptions are re-raised as sanitized instances; unexpected provider exceptions are normalized to `ProviderFailureError`; malformed provider tag types/lengths fail closed. No production provider is implemented or validated here.
- **Message mutation:** Tests change each field and assert both message and local HMAC change. HMAC output differences are probabilistic in the abstract, though the chosen deterministic fixture inputs produce the expected different outputs.
- **Dependencies and copies:** The reviewed implementation uses Python standard-library modules only. Building the message creates a concatenated immutable `bytes` value containing the secret, which is necessary for this provider interface; Python does not provide reliable zeroization for these immutable values.

## Test and compile results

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

The approved known-answer test asserts the exact message byte string, checks the provider received that same message, computes HMAC-SHA-256 through the test provider, and compares its 32-byte output to `7cd161b3ea16ba9d70aee26e42f80fff5dbb4bf34cbf28220ac88d2a42d395ec`.

## Conclusion

The cryptographic message construction and provider-neutral HMAC controls are sound within this unit-test scope. The token grammar ambiguity needs an explicit contract resolution, and the exported decoder should have a bounded-input contract before use with arbitrary untrusted input. No production readiness or external provider assurance is established.

ACCEPTED WITH CORRECTIONS
