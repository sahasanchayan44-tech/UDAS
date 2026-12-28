# UDAS Independent Architecture Security Audit v2.0

**Assessment:** NOT READY — CORRECTIONS AND OWNER DECISIONS REQUIRED  
**Scope:** Documentation review only. No application, database, Vault, deployment, or acceptance tests were executed.

## Executive verdict

The v2 dossier is materially clearer than its predecessors. Its bearer HMAC framing is byte-exact enough to reproduce, the supplied bearer/app/HKDF vectors independently reproduce with Python's standard-library primitives, and it correctly states that neither shared-role RLS nor Vault protects authentication integrity during full application-runtime compromise.

It is not yet a coherent, testable security architecture. The most consequential issues are: (1) the Vault adapter's HMAC encoding and exact provider-version mapping remain unproven for a pinned release; (2) the PostgreSQL expiry check uses `statement_timestamp()` while success is said to linearize at commit, permitting a lock-delayed statement to consume a credential after its expiration instant; (3) the final verification transaction does not visibly revalidate/serialize key retirement, leaving a race where a MAC checked before retirement may commit afterward; (4) the limiter sequence authenticates the application before its coarse limiter, so unauthenticated traffic can drive expensive credential-verifier/KMS work; and (5) the independent recovery ledger has no selected consistency, acknowledgement, completeness, or bounded-RPO mechanism, so the documented restore procedure cannot prove that all revocations have been recovered.

The shared database model is explicitly weaker than isolation against a compromised application role. That is an acknowledged threat-model limitation, not a hidden RLS bug. It still needs explicit owner acceptance because the product is multi-tenant and Level 2 includes runtime compromise. The compromised runtime can also invoke Vault and forge results; this is documented and cannot be designed away under the selected trust boundary.

## Findings by severity

| Severity | Count | Finding IDs |
|---|---:|---|
| Critical | 1 | V2-THREAT-01 |
| High | 6 | V2-VAULT-02, V2-DB-01, V2-DB-02, V2-TENANT-01, V2-REC-01, V2-RATE-01 |
| Medium | 6 | V2-DB-03, V2-DB-04, V2-IDEM-01, V2-API-01, V2-ADMIN-01, V2-OPS-01 |
| Low | 2 | V2-CONS-01, V2-TEST-01 |
| Informational | 0 | — |

All detailed finding records, including evidence, scenario, correction, test, and owner-approval status, are in [09_FINDINGS_REGISTER.md](09_FINDINGS_REGISTER.md).

One initial Vault threshold concern is recorded as **withdrawn** (V2-VAULT-01) after checking current official Transit documentation; it is excluded from finding totals. The reproducible crypto vectors are a positive audit observation, not a finding or system test.

## Direct answers

- **Internally consistent?** No. Expiry/linearization semantics and parts of older pipeline/admin documentation conflict or remain underspecified.
- **Threat model realistic?** Yes as a Level 2 compromise model, but its own stated limitations mean it does not provide tenant isolation or authentication integrity during application-runtime compromise. Owner acceptance and deployment-level tenant boundaries are needed for stronger guarantees.
- **Crypto independently reproducible?** Bearer/app HMAC and future HKDF vectors were independently reproduced from the explicit bytes. The cryptographic core contract is mostly reproducible. Vault's stored-tag/version mapping is not yet established for a pinned release; HMAC output parsing remains a conformance item.
- **Vault sufficiently specified?** No. Current Transit documentation separates minimum HMAC generation and verification versions, so the threshold strategy can support verify-only versions in principle. Adapter encoding/version mapping, pinned-release behavior, and ACL/rotation authority remain untested.
- **Tenant isolation meets objective?** It meets defense-in-depth against accidental query mistakes under intended role conditions. It does not meet isolation against arbitrary SQL under the compromised shared runtime role; the specification acknowledges this.
- **Critical/high remediation adequate?** No. Several are acknowledged or proposed but lack an enforceable design, owner acceptance, or evidence.
- **Gates A–D reconsiderable?** Gate A may be reconsidered after specification reconciliation; B–D remain blocked by the findings and missing conformance/implementation evidence. No gate is declared passed here.

## Evidence boundary

This audit examined repository documents and diagrams. No `pytest`, database race test, Vault adapter, proxy, recovery drill, deployment startup, or release pipeline was run. HMAC/HKDF vector reproduction is a check of the documented constants only, not an implementation test. No certification, penetration test, or production-readiness claim is made.

## Required next actions

1. Resolve Vault HMAC tag/version mapping and lifecycle behavior with a pinned-provider conformance profile.
2. Define expiry evaluation after row-lock acquisition and align the stated linearization point.
3. Serialize key retirement with successful verification at a clearly defined acceptance point.
4. Put bounded source/ingress controls ahead of expensive application authentication, preserving per-app controls after authentication.
5. Select a recovery architecture that can prove completeness and state its acknowledged RPO; otherwise restoration must remain unavailable.
6. Obtain owner decisions on shared-database compromise isolation, admin recovery, authorization boundaries, and outstanding profiles.

## Top ten risks

1. Full runtime compromise permits Vault-oracle use and forged verification responses (V2-THREAT-01; documented inherent limitation).
2. A stale database restore can revive a revoked credential until ledger completeness is provable (V2-REC-01).
3. Shared-role RLS does not isolate tenants against arbitrary SQL under runtime compromise (V2-TENANT-01).
4. A lock-delayed verification can pass an expiry check based on statement-start time (V2-DB-01).
5. Key retirement can race with pre-transaction MAC verification (V2-DB-02).
6. Unauthenticated calls can drive expensive app-auth DB/Vault work before coarse limiting (V2-RATE-01).
7. Vault HMAC tag/version mapping and adapter behavior are unproven (V2-VAULT-02).
8. Admin recovery can become an MFA bypass; the protocol is unresolved (V2-ADMIN-01).
9. Caller-asserted IP may influence authorization under legacy pipeline text (V2-API-01).
10. Idempotency retention/fingerprint choices and failure-audit durability remain open (V2-IDEM-01, V2-DB-04).

## Unresolved owner decisions

Owner decisions remain necessary for: tenant compromise isolation (DEC-08); recovery ledger, acknowledgement and RPO/RTO (DEC-09/16); idempotency retention (DEC-10); rate quotas and proxy topology (DEC-11/12); administrator factors/recovery (DEC-13); API role/origin/internal transport (DEC-14); audit retention/sink (DEC-15); release trust roots and thresholds (DEC-17); plus DEC-06 operation location and the exact Vault profile/key scope. These are proposals, not approvals.

## External validation and implementation evidence still required

- Pinned Vault Transit version/configuration, ACL review, HMAC generation/verify and native-version tests, outage/auth renewal and backup/restore evidence.
- PostgreSQL version-specific lock, expiry-boundary, retirement race, RLS/role/FK and transaction rollback tests.
- Recovery-ledger durability, anti-rollback and crash-boundary restore drill.
- Trusted-proxy parsing, pre-auth limiter resource bounds, Redis/PostgreSQL outage behavior, and admin recovery tests.
- Signed artifact/provenance verification under owner-selected release policy.

AT-01–AT-24 remain unexecuted specifications. No penetration test, certification, or implementation review was performed.

**Implementation authorization: NOT AUTHORIZED. Gate E remains pending.**
