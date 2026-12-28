# 27 — Glossary

- **AEAD:** Authenticated Encryption with Associated Data (e.g., AES-256-GCM, NIST SP 800-38D).
- **Control Plane:** Administrative subsystem managing tenants, applications, policies, keys, and audits.
- **Credential-Class Separation:** Architectural invariant keeping application, user, device, bearer, session credentials, and cryptographic keys distinct.
- **CSPRNG:** Cryptographically Secure Pseudorandom Number Generator (OS entropy via `secrets` / `os.urandom`).
- **Data Plane:** Runtime subsystem handling token issuance, verification, consumption, and rate limiting.
- **HKDF:** HMAC-based Extract-and-Expand Key Derivation Function (RFC 5869).
- **HMAC:** Hash-based Message Authentication Code (RFC 2104).
- **Modulo Bias:** Non-uniform character distribution caused by `random_byte % N` when $256 \bmod N \neq 0$; prevented via rejection sampling.
- **Monotonic Policy Inheritance:** Policy hierarchy rule where child policies may only tighten, never weaken, parent constraints.
- **Public ID (`public_id`):** Non-UUID lookup identifier embedded in a structured opaque token; exactly 12 CSPRNG bytes encoded as 16 canonical unpadded Base64url characters. It is not authentication entropy. UUID fields are separate 16-byte RFC 4122/network-order values in cryptographic messages.
- **RLS (Row-Level Security):** PostgreSQL feature enforcing row-level tenant isolation at the database engine layer.
- **Verifier (`verifier_hash`):** Keyed `HMAC-SHA256` digest stored in PostgreSQL instead of the plaintext token.
