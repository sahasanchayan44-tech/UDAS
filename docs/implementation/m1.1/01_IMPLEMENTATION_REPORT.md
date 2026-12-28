# UDAS M1.1 Cryptographic Foundation — Implementation Report

## Result

The independently testable, provider-neutral cryptographic foundation is implemented. Owner approval dated 2026-12-24 resolves the public-ID/profile contract: 12 random bytes encoded as 16 canonical Base64url characters, plus the exact bearer-verifier v1 HMAC profile. Token parsing and UDAS bearer-message construction remain unimplemented because this reconciliation task is limited to documentation. M1.1 is not complete. No ADR status was changed.

This work is not production readiness and does not verify any architecture finding.

## Files created

- src/udas/__init__.py
- src/udas/crypto/__init__.py
- src/udas/crypto/errors.py
- src/udas/crypto/entropy.py
- src/udas/crypto/randomness.py
- src/udas/crypto/key_provider.py
- src/udas/crypto/mac.py
- tests/crypto/test_randomness_entropy.py
- tests/crypto/test_mac.py
- docs/implementation/m1.1/00_IMPLEMENTATION_PREFLIGHT.md
- docs/implementation/m1.1/01_IMPLEMENTATION_REPORT.md

No existing architecture document or ADR was changed.

## Public interfaces

| Interface | Behavior |
|---|---|
| secure_random_bytes(length) | Returns exact OS-backed random bytes for bounded positive lengths. Uses Python secrets; there is no ordinary PRNG fallback. |
| secure_random_secret(byte_length=32, minimum_entropy_bits=128) | Enforces M1's 16–32 byte secret range and theoretical entropy threshold before generating bytes. |
| secure_random_string(length, alphabet) | Uniformly samples from a unique configured alphabet via secrets.choice, which uses unbiased bounded selection. |
| theoretical_entropy_bits(length, alphabet_size) | Computes L × log2(N); it describes a sampling model, not measured output quality. |
| entropy_bits_for_alphabet(length, alphabet) | Computes theoretical entropy for distinct symbols; duplicate alphabet symbols are rejected. |
| require_minimum_entropy(length, alphabet, minimum_bits=128) | Rejects alphabet/length configurations below the selected theoretical minimum. |
| KeyVersion | Immutable logical UUID, purpose, logical state, provider reference and opaque native-version label. Contains no key material. |
| KeyProvider | Protocol for separate issuance and verification MAC operations. Providers must enforce exact key identity/purpose/state and keep raw keys inside the provider boundary. |
| issue_verifier(provider, key_version, purpose, message) | Requires matching purpose and Active state; returns exactly 32 bytes from the selected provider version. |
| verify_verifier(provider, key_version, purpose, message, expected_verifier) | Allows Active or Verify-only; checks exact tag length and compares using hmac.compare_digest. Invalid tag returns false; provider faults raise sanitized typed errors. |

The supplied provider is an interface only. The test suite contains a fake provider whose keys are test fixtures. There is no local provider shipped for application use and no production Vault adapter.

## Implemented requirements

- OS-backed random bytes and unbiased alphabet character selection.
- Input and size validation for randomness and entropy helpers.
- M1 secret-size policy (16–32 bytes; 32-byte default) and 128-bit minimum theoretical entropy policy.
- Explicit HMAC purpose, logical key ID, provider reference and native version selection.
- Active-only issuance; Active/Verify-only verification; Retired rejection.
- Full HMAC-SHA-256 tag length validation and constant-time comparison.
- Typed provider errors with no message, tag or token context added by the core.
- Standard-library-only package with no FastAPI, PostgreSQL, Redis, Vault or HKDF dependency.

## Requirements deferred

- Token-format module, strict token encoding/parsing, public-ID handling and malformed-token cases: not implemented; the approved contract is recorded, and parser work is next scope.
- UDAS bearer-message construction: not implemented. The exact profile and both approved v2 vector fixtures are documented and independently reproduced in 02_PUBLIC_ID_AND_HMAC_DECISION.md. The existing unit suite still tests the HMAC primitive against RFC 4231 rather than the UDAS bearer builder.
- Production Vault adapter: provider release, API encoding, authentication and ACL profile are not pinned or tested.
- Provider registry/state authority, key creation/rotation/retirement operations, tenant scope, database fencing, persistence and audit: outside this M1.1 component.
- Application secret format, token issuance/verification flows and all platform APIs: outside scope.

## Tests executed

The environment does not have pytest installed. Tests use Python's standard unittest and no added dependencies.

Commands:

- PYTHONPATH=src python3 -c 'import udas.crypto; print("import ok")'
- PYTHONPATH=src python3 -m unittest discover -s tests/crypto -v
- python3 -m compileall -q src/udas tests/crypto

Results:

- Import smoke check: passed (import ok).
- Unit tests: **25 passed**, 0 failed, 0 skipped.
- Compile check: completed successfully.
- RFC 4231 HMAC-SHA-256 known-answer vector: passed.

No probabilistic test is used to claim CSPRNG quality. Randomness tests check output length, configured alphabet membership, validation and that bounded selection uses secrets.choice.

## Security review

- **Randomness:** secrets.token_bytes and secrets.choice are the only generation sources. There is no random fallback. Alphabet duplicates are rejected to avoid a misleading alphabet size/weighting.
- **Entropy:** Theoretical entropy is calculated from independent uniform choices. The helper does not claim to measure or prove actual entropy. The bearer-secret convenience function enforces the documented byte and minimum-bit profile.
- **Parser scope:** No parser was implemented in this documentation-only reconciliation. The public-ID encoding and bearer HMAC contract are now resolved; no parser security claim is made.
- **Secret handling:** The package has no persistence or logging path. Error text is fixed and does not include supplied message bytes, expected tags or secrets. This does not establish that a future caller or provider will avoid logging them.
- **Purpose/version confusion:** The core requires explicit purpose and key-version metadata and rejects mismatched purpose/state before provider calls. The provider must independently enforce the same binding; the interface cannot establish trusted registry state by itself.
- **Fallback behavior:** No production provider or local fallback exists. Missing/unavailable key errors propagate as operational failures.
- **Comparison:** Expected verifier length is checked before hmac.compare_digest; no normal equality comparison is used for tags.
- **Coupling:** Runtime imports are Python standard library only; no framework, database or network client is present.

## Known limitations and remaining decisions

1. Implement and test strict token parsing/encoding and the approved bearer-message builder in a later authorized code task.
2. Pin a production provider profile and implement/test its auth, permissions, exact version and response encoding. The interface is not proof that any provider conforms.
3. A KeyVersion value supplied to this core is metadata, not an authoritative registry lookup. A production integration must obtain it from the authoritative registry and have the provider enforce logical purpose/version/state constraints.
4. Plaintext secrets necessarily exist in caller memory during generation and use. This package neither persists nor logs them, but cannot control future caller behavior or process compromise.

## Completion assessment

The implemented cryptographic utilities and generic HMAC provider boundary meet their local tests. The overall M1.1 completion criterion is **not met** because token format/parser and UDAS bearer HMAC construction remain unimplemented. This report records the approved contract but does not authorize work beyond the current documentation reconciliation.
