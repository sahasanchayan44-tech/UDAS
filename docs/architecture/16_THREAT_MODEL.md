# 16 — Security & Threat Model (Level 2)

This threat model adopts **Level 2 — Database + Application Compromise** per the Architecture Audit v1.0, grounded in **STRIDE**, **OWASP ASVS** ([asvs.owasp.org](https://asvs.owasp.org/)), **OWASP API Security Top 10 (2023)** ([api-security.owasp.org](https://api-security.owasp.org/)), and **NIST SP 800-63B** ([csrc.nist.gov](https://csrc.nist.gov/pubs/sp/800/63/b/final)).

> **Disclaimer:** Documenting mitigations does not establish that UDAS is secure, penetration-tested, or certified.

---

## 1. Level 2 Threat Model Assumptions & Limitations
An attacker may obtain full read/write access to PostgreSQL, database backups, UDAS application runtime/memory/config, and Redis. **Only the external KMS/HSM remains outside direct compromise.**

- **What Level 2 protects:** Non-exportable cryptographic keys inside KMS/HSM cannot be extracted from app memory or DB dumps.
- **What Level 2 CANNOT guarantee:** While the verification application runtime is compromised, an attacker can invoke authorized KMS operations (KMS oracle), intercept presented tokens, forge verification responses, or mutate DB rows within `udas_app` privileges.
- **Mandatory Controls:** Non-exportable KMS keys, least-privilege workload identities, purpose-separated keys, independent KMS audit logging, emergency workload-identity revocation, and untrusted Redis.

## 2. STRIDE & Threat Matrix

| Threat | STRIDE | Attack Scenario | Severity | Mitigation | Residual Risk & Required Tests |
|---|---|---|---|---|---|
| **Token Prediction / Modulo Bias** | Spoofing | Attacker guesses token or exploits `% N` bias | **High** | >= 128 bits of generated randomness from raw OS-CSPRNG bytes + layered rate limits; rejection sampling only for a future constrained alphabet | OS entropy health -> `AT-01`, `AT-02` |
| **Replay / Race Condition** | Tampering | Concurrent requests consume single-use/bounded token | **High** | Atomic PostgreSQL conditional `UPDATE ... RETURNING` | Requires ACID PG -> `AT-07`–`AT-10` |
| **DB + App Compromise (Level 2)** | Elevation / Info | Attacker extracts app memory or DB dump | **Critical** | Non-exportable KMS HMAC keys; zero plaintext storage; emergency IAM revocation | App acts as KMS oracle until workload identity revoked -> `AT-21` |
| **Tenant GUC Spoofing** | Elevation | Compromised app role alters `app.current_tenant_id` | **Critical** | App AuthN/AuthZ primary; explicit `WHERE tenant_id`; `FORCE RLS` guards accidental bugs | Arbitrary SQL under app role bypasses GUC -> `AT-11`, `AT-12` |
| **Backup Rollback** | Tampering | Restoring old DB snapshot un-revokes tokens | **High** | Mandatory WAL replay + post-restore revocation/key reconciliation | Incomplete WAL requires key retirement -> `AT-19` |
| **Rate-Limit Bypass** | DoS | Spoofed `X-Forwarded-For` or Redis outage | **High** | Peer IP / `TRUSTED_PROXY_CIDRS`; `degrade_to_pg` + `503` if both down | Volumetric edge flood -> `AT-16`, `AT-17` |
| **Supply-Chain & Misconfig** | Tampering | Vulnerable package or `local_dev` key provider in prod | **Critical** | SBOM, SCA, signed releases, startup block on `local_dev` | Zero-day in deps -> `AT-22`, `AT-24` |
