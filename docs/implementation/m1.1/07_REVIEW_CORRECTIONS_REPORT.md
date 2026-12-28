# UDAS M1.1 Independent Review Corrections Report

## Result

The three review findings are addressed within the requested scope. The approved wire format and bearer HMAC profile are unchanged. No production readiness, provider conformance, or external cryptographic assurance is claimed.

## Findings and resolutions

### 1. Token grammar ambiguity

The parser contract is now explicitly positional and implemented as:

```text
udas_b1_ + public_id[16 Base64url characters] + "_" + secret[remaining Base64url characters]
```

The public ID is exactly the next 16 canonical unpadded Base64url characters after the fixed prefix and decodes to 12 bytes. The underscore immediately after those 16 characters is the field boundary. All remaining characters are decoded as one canonical secret field and must decode to 16–32 bytes. `_` is valid within that secret; no additional field separator is recognized after the public-ID boundary.

The unframed format cannot distinguish appended valid Base64url characters from secret data. Tests now show that an in-range appended `A` is included in the decoded secret, while invalid characters and secret lengths outside 16–32 bytes are rejected. The approved prefix, widths, HMAC message, and known-answer vector are unchanged.

### 2. Decoder input bound

`decode_base64url()` now caps general input at **1 MiB of encoded ASCII characters**. The size check occurs before converting the input to ASCII bytes or calling Python's Base64 decoder. This ceiling permits up to roughly 768 KiB of decoded data for general-purpose callers and avoids an unexpectedly small general limit.

When `expected_length` or `maximum_length` supplies a decoded-byte ceiling `n`, the decoder tightens the character limit to `ceil(4*n/3)`, capped by the 1 MiB general ceiling. This matches the maximum unpadded Base64url characters needed for `n` bytes. Existing canonical re-encoding and decoded-length checks remain in force. Bearer parsing remains further bounded by its 68-character token limit and 12-byte / 16–32-byte field constraints.

### 3. Negative-test coverage

Added direct parser tests for non-ASCII input and a lone surrogate, with sanitized exception message and representation checks. Added bearer verification tests for an unavailable provider, an unexpected provider exception containing secret text, and malformed provider output; the raised exceptions are checked for secret disclosure. Added explicit positional behavior coverage for an in-range appended Base64url character, valid underscore-containing secrets, invalid characters, and out-of-range secret sizes.

The decoder limit test exercises an encoded value one character below the ceiling, exactly at the ceiling, and one character above it. The over-limit case patches the Base64 decoder to fail if called, confirming the oversized input is rejected before decoder invocation.

## Files changed

- `src/udas/crypto/token.py` — positional grammar comments, 1 MiB general encoded-input ceiling, derived decoded-bound ceiling, and decoded-bound argument validation.
- `tests/crypto/test_bearer_token.py` — decoder ceiling boundaries, derived-bound coverage, positional grammar and invalid input tests, Unicode/surrogate tests, and verification provider failure tests.
- `docs/implementation/m1.1/03_PARSER_HMAC_IMPLEMENTATION_PREFLIGHT.md` — explicit positional grammar, limitation, and decoder size-limit documentation.
- `docs/implementation/m1.1/04_PARSER_HMAC_IMPLEMENTATION_REPORT.md` — updated interface and grammar/limit documentation.
- `docs/implementation/m1.1/07_REVIEW_CORRECTIONS_REPORT.md` — this report.

No other source or test files, ADRs, architecture documents, or approved cryptographic vectors were changed.

## Validation results

Command:

```text
PYTHONPATH=src python3 -m unittest discover -s tests/crypto -v
```

Result: **45 tests passed, 0 failures, 0 errors**.

Command:

```text
python3 -m compileall -q src/udas tests/crypto
```

Result: completed successfully, exit status **0**.

The existing approved known-answer test still checks the complete expected message bytes and computes and compares the expected 32-byte HMAC-SHA-256 tag. No crypto profile or vector was altered.

## Remaining limitations and owner decision boundary

Under the preserved unframed token format, valid Base64url characters appended to the secret field cannot be identified as trailing data; they are part of that field if the resulting canonical secret stays within the allowed decoded length. The parser makes no contrary claim.

No separate owner decision is needed for the positional semantics implemented here; they follow the requested interpretation of the already approved wire format. Any future wire-format change intended to distinguish appended valid secret data would require a separate owner decision and versioned contract. No provider conformance, Vault behavior, database integration, or production readiness is established by these corrections.

## Completion

All three review findings have been addressed within scope. The only item requiring a separate owner decision is any future change to the approved token grammar intended to add framing or distinguish valid appended Base64url data from secret data.
