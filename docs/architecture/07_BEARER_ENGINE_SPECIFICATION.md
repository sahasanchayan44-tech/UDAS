# 07 — Bearer Authentication Engine Specification (Milestone 1)

The **UDAS Bearer Authentication Engine** is the first implementation milestone ([ADR-003](../adr/ADR-003.md)). Incorporates `UDAS-AUD-002`, `UDAS-AUD-006`, `UDAS-AUD-007`, and `UDAS-AUD-013`.

---

## 1. Token Generation & Entropy Mathematics
For M1, a secret is sampled as raw bytes from the OS-backed CSPRNG. Under the uniform-random-byte assumption, a secret of `L` bytes has `8L` bits of generated randomness. Canonical unpadded Base64url is an encoding and adds no entropy. The formula `H = L × log₂(N)` applies only when independently sampling characters uniformly from an alphabet of size `N`; rejection sampling is unnecessary for raw-byte generation and applies only to a future constrained alphabet.

- **M1 Encoding:** Unpadded canonical Base64url. Minimum generated randomness: **128 bits** (`16` CSPRNG bytes); default `32` bytes = `43` Base64url characters = `256` bits.
- **Prohibition:** Character-class composition rules (e.g., "at least 1 digit") are **prohibited**; pure uniform sampling is mandatory.
- **Public ID Exclusion:** `public_id` (12 CSPRNG bytes -> 16 Base64url chars) contributes **zero** authentication entropy. On `public_id` unique-constraint collision, UDAS regenerates `public_id` and retries.

The public ID is not a UUID. UUID fields used in cryptographic messages (tenant and application IDs) are 16 RFC 4122/network-order bytes. Owner approval dated 2026-12-24 confirms the 12-byte public ID and the exact bearer HMAC v1 profile in [Architecture Specification v2 §9.2](UDAS_ARCHITECTURE_SPECIFICATION_V2.md#92-bearer-hmac-input).

## 1.1 Approved bearer verifier profile

For the owner-approved bearer profile, construct the HMAC message as:

```text
ASCII("UDAS") || 0x00 || ASCII("bearer-verifier") || 0x00 ||
ASCII("v1") || 0x00 || tenant_uuid[16] || application_uuid[16] ||
public_id[12] || U16BE(secret_length) || secret_bytes
```

UUID fields are canonical lowercase UUIDs decoded to 16 network-order bytes. Public ID is decoded from exactly 16 canonical Base64url characters to 12 raw bytes. The key purpose is `bearer-verifier`; use the exact recorded key version. HMAC-SHA-256 output is exactly 32 bytes without truncation. The profile version `v1` is independent of token wire version `b1`. Owner-approved known-answer vectors are in v2 §9.4.

---

## 2. Issuance Flow & Idempotency (`UDAS-AUD-006`, `UDAS-AUD-007`)

See [issuance-flow.mmd](../diagrams/issuance-flow.mmd) for the reconciled flow. The PostgreSQL unique constraint on `(tenant_id, application_id, idempotency_key)` is the concurrency arbiter; an application-level check-then-insert is insufficient.

- **Lost-Response Recovery:** If the caller retries with the same `Idempotency-Key` after a committed issuance whose response was lost, UDAS returns `409 Conflict` (or `200` idempotency-replay status) with `credential_id` and `public_id` and **never** creates a duplicate credential or re-discloses the secret. The caller can explicitly revoke `credential_id` and issue a replacement.
- **Fingerprint conflict:** A reused key with a different canonical non-secret request fingerprint returns `409 idempotency_key_reused`. Fingerprint canonicalization, reservation retention, and expiration/reuse behavior remain open and must be fixed before implementation.
- **Atomicity:** Credential, verifier, completed idempotency row, state-change audit event, and outbox record commit together. No plaintext token is stored. Concurrent same-key behavior is governed by the unique constraint and must be covered by AT-14.
