# 18 — Testing Strategy

UDAS M1 verification spans unit, property-based, concurrency, fuzzing, failure-injection, and release-security testing mapped directly to `AT-01`–`AT-24` in [24_ACCEPTANCE_CRITERIA.md](24_ACCEPTANCE_CRITERIA.md).

---

## 1. Test Layers
1. **Cryptographic & Parser Tests (`pytest` + `hypothesis`):** RFC 2104 and approved M1 UDAS-specific known-answer vectors, canonical unpadded Base64url rejection, non-ASCII/oversized input fuzzing. RFC 5869 vectors apply only if future HKDF Mode B is approved. Statistical randomness tests are not proof of cryptographic entropy; validate approved CSPRNG use and byte construction instead. See [Security Remediation v2.1 §12](../security-remediation/v2.1/12_DOCUMENTATION_AND_TEST_SCOPE.md).
2. **Real-PostgreSQL Concurrency Tests (`pytest` + `asyncio`):** 100 concurrent single-use verifications, $N$-bounded concurrency, concurrent revocation vs. verification, suspension vs. verification races.
3. **Policy & Idempotency Property Tests (`hypothesis`):** Monotonic field-by-field composition, `NULL` semantics for every field, lost-response issuance idempotency.
4. **Isolation & Audit Atomicity Tests:** Cross-tenant API/RLS checks, GUC spoofability documentation test, `audit_events` rollback on failed TX, `REVOKE UPDATE/DELETE` check.
5. **Failure-Mode & Chaos Tests (Docker):** Redis stop (`degrade_to_pg` / `fail_closed`), PostgreSQL stop (`503`), KMS timeout/outage (`503`), backup-restore revocation reconciliation drill.
6. **Release Security Pipeline:** SCA, SBOM generation, secret scanning, and signed artifact verification.
