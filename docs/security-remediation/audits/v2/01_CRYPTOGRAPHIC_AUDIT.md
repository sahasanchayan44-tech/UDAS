# 01 — Cryptographic Audit

See [findings register](09_FINDINGS_REGISTER.md) for complete finding fields.

## Assessment

The v2 bearer HMAC input names all fields and exact encodings: domain bytes, null delimiters, UUID network octets, 12-byte public ID, `U16BE` secret length, raw secret, full 32-byte HMAC-SHA-256. Canonical Base64url requirements and token bounds are precise. I independently recomputed the bearer and application-authentication test vectors; both expected tags match. I also recomputed the future HKDF vector, including Extract and one Expand block; the listed PRK and OKM match.

The text distinguishes wire format `b1`, HMAC profile `v1`, key purpose, and key version. Entropy is properly attributed to raw CSPRNG bytes rather than encoded characters; public ID is not counted as authentication entropy. Constant-time local comparison is specified when comparison occurs in the adapter/application.

## Findings

The provider HMAC version/tag mapping issue is recorded as V2-VAULT-02 in the findings register. No separate crypto finding was raised: the bearer/app byte framing and known-answer vectors are reproducible from the supplied specification.

## Additional notes

The exact UUID text policy says lowercase canonical `8-4-4-4-12`; it does not say whether nil or non-RFC variant/version UUID values are accepted. That is not a MAC ambiguity because all 16 octets are used, but identifiers should have one database/API validity policy. `AT-01` asks for deterministic rejection-sampling vectors although M1 uses raw random bytes followed by Base64url encoding; rejection sampling is only relevant to a future constrained alphabet. Remove or scope that criterion (V2-TEST-01).

No statistical randomness test can establish entropy. No CSPRNG implementation was inspected or executed.
