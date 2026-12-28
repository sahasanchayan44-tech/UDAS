# 17 — Security Requirements (M1)

Derived from the **Level 2 Threat Model** ([16_THREAT_MODEL.md](16_THREAT_MODEL.md)), `UDAS-AUD-001`–`015`, **OWASP ASVS**, and **OWASP API Security Top 10 (2023)**.

---

| ID | Mandatory Security & Operational Requirement | Audit Ref |
|---|---|---|
| **SR-01** | >= 128 bits of generated randomness from >=16 OS-CSPRNG bytes (32-byte default); canonical Base64url encoding; no composition rules. Rejection sampling is not required for raw bytes. | `UDAS-AUD-013` |
| **SR-02** | Zero plaintext bearer tokens or `application_credentials` secrets in PostgreSQL, Redis, or logs. | `UDAS-AUD-006` |
| **SR-03** | Constant-time verifier comparison (`hmac.compare_digest` or KMS `VerifyMac`) with canonical length-prefixed input. | `UDAS-AUD-004` |
| **SR-04** | Atomic conditional `UPDATE ... RETURNING` for single-use, bounded, and unlimited tokens; serialized with revocations. | `UDAS-AUD-002` |
| **SR-05** | `FORCE ROW LEVEL SECURITY` on all tenant-scoped tables; no `SUPERUSER`/`BYPASSRLS`; GUC limitation documented. | `UDAS-AUD-001` |
| **SR-06** | Uniform external verification failure (`invalid_credential`); layered rate limiting using trusted peer/proxy IP. | `UDAS-AUD-003` |
| **SR-07** | Transactional `audit_events` + `audit_outbox`; append-only DB permissions (`REVOKE UPDATE, DELETE`). | `UDAS-AUD-007` |
| **SR-08** | Administrator MFA, short-lived sessions, CSRF protection, and out-of-band recovery. | `UDAS-AUD-009` |
| **SR-09** | API request-size limits, strict CORS policy, `TRUSTED_PROXY_CIDRS`, DB statement/lock timeouts, KMS RPC timeouts. | `UDAS-AUD-015` |
| **SR-10** | Redis outage defaults to `degrade_to_pg`; dual Redis+PG outage fails closed (`503`); KMS outage fails closed (`503`). | `UDAS-AUD-012` |
| **SR-11** | Production startup validation blocks `local_dev` key provider, insecure defaults, and `BYPASSRLS` roles. | `UDAS-AUD-015` |
| **SR-12** | CI/CD release controls: dependency SCA, SBOM generation, secret scanning, signed releases & provenance. | `UDAS-AUD-015` |
| **SR-13** | Documented backup WAL replay + post-restore revocation/key reconciliation procedure and periodic DR drills. | `UDAS-AUD-011` |
