# 05 — Data Plane Architecture

The **Data Plane** handles runtime authentication operations with deterministic, fail-closed execution. Incorporates `UDAS-AUD-003`, `UDAS-AUD-006`, `UDAS-AUD-008`, and `UDAS-AUD-012`.

---

## 1. Data Plane Responsibilities (M1)
1. **Credential Issuance (`POST /v1/credentials`):** Enforces `Idempotency-Key` deduplication (`issuance_idempotency_records`, never storing plaintext tokens), resolves immutable `policy_version`, generates CSPRNG token, computes HMAC verifier via `KeyProvider`, commits state + audit atomically, and returns plaintext token **once**.
2. **Token Parsing:** Validates `udas_b1_<public_id>_<secret>` structure, length bounds, and canonical unpadded Base64url before DB/KMS access.
3. **Layered Rate Limiting:** Coarse limit (app + trusted network peer IP) -> Token parse -> Fine limit (`public_id`). Default Redis outage policy: `degrade_to_pg` (with `503` fail-closed if both Redis and PostgreSQL are unavailable).
4. **Central Verification (`POST /v1/auth/verify`):** Executes constant-time HMAC verification, lifecycle/TTL/revocation checks, and atomic PostgreSQL consumption. Single-use verification is **non-idempotent**; replay never restores a consumed credential.
5. **Transactional Audit Emission:** Commits `audit_events` + `audit_outbox` atomically with every state-changing operation.

The token public ID is 12 random bytes encoded as exactly 16 canonical unpadded Base64url characters. It is not a UUID; UUID fields use 16 RFC 4122/network-order bytes. Owner approval dated 2026-12-24 also fixes the bearer-verifier v1 message profile; see [Architecture Specification v2 §9](UDAS_ARCHITECTURE_SPECIFICATION_V2.md).
