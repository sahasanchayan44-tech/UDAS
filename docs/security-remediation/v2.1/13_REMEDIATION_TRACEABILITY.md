# 13 — Remediation Traceability

> **DEC-08 contract note (2026-12-26):** The owner selected DEC-08 shared/isolated profiles on 2026-12-25, and the logical database security contract is finalized in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed validation tests in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). The row statuses below are retained as unclosed remediation states; direction/contract finalization is not test evidence, and no finding is VERIFIED or ACCEPTED_RISK.
>
> **DEC-09/16 recovery-contract note (2026-12-26):** The logical recovery database/IRA event/pending-gate/six-stage protocol, failure matrix and proposed tests, and backup/WAL/restore/operational contract are finalized in [17](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). V2-REC-01 and all row statuses remain unclosed; no real IRA deployment/custody, executable schema/gate procedures, backup/restore tooling/environment, or test execution exists.
>
> **Consolidated DEC-10–DEC-17 note (2026-12-26):** Final explicit recommendations for DEC-10–DEC-15 and DEC-17 are recorded in [20](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md), with DEC-16 retained as already approved at direction/logical-contract scope. Recommendations are **not approvals**. Every finding row remains unclosed/OPEN (V2-CONS-01/V2-TEST-01 remain READY_FOR_REVIEW only), no finding is VERIFIED or ACCEPTED_RISK, and no executable schema, provider/recovery deployment, or test evidence is claimed. Total executed tests remain 0.

| Audit finding | Proposed remediation | Required tests | Evidence to close | Status |
|---|---|---|---|---|
| V2-THREAT-01 Critical | [02 threat/tenant proposal](02_THREAT_MODEL_AND_TENANT_ISOLATION.md); state runtime compromise boundary and deployment tiers. | AT-12/21 plus chosen tier tests. | Owner acceptance or selected isolation tier; privilege/network evidence; test records. | OWNER_DECISION_REQUIRED |
| V2-VAULT-02 High | [03 Vault profile](03_VAULT_CONFORMANCE_PROFILE.md); exact version/tag mapping and operation rules. | AT-04/05/06/18. | Pinned release, requests/responses, ACL and lifecycle conformance. | PROPOSED |
| V2-DB-01 High | [04 DB spec](04_DATABASE_CONCURRENCY_SPEC.md); post-lock timestamp and defined success instant. | AT-09 lock-delay schedule. | Real PG lock schedule and outcomes. | PROPOSED |
| V2-DB-02 High | [04 DB spec](04_DATABASE_CONCURRENCY_SPEC.md); key registry lock/epoch fence and fixed lock order. | AT-06 retirement race + AT-10. | Both race orders, commit trace. | OWNER_DECISION_REQUIRED |
| V2-TENANT-01 High | [02 threat/tenant proposal](02_THREAT_MODEL_AND_TENANT_ISOLATION.md); tiered boundaries. | AT-11/12 and isolation profile tests. | Owner-selected tier and role/identity tests. | OWNER_DECISION_REQUIRED |
| V2-REC-01 High | [05 recovery proposal](05_RECOVERY_LEDGER_ARCHITECTURE.md); independent write-ahead intents, checkpoint and restore gate. | AT-19 crash matrix. | Durability/anti-rollback guarantees, RPO/RTO, restore drill. | OWNER_DECISION_REQUIRED |
| V2-RATE-01 High | [06 rate/IP proposal](06_RATE_LIMITING_AND_IP_TRUST.md); pre-auth bounded gates. | AT-16/17 extended. | DB/Vault counters, capacity/outage tests. | OWNER_DECISION_REQUIRED |
| V2-DB-03 Medium | [07 schema/RLS contract](07_SCHEMA_AND_RLS_CONTRACT.md); tenant-qualified relationships/roles. | AT-11/12. | Schema introspection, negative FK/RLS tests. | PROPOSED |
| V2-DB-04 Medium | [08 audit policy](08_AUDIT_FAILURE_POLICY.md); taxonomy/loss semantics. | AT-15 extended. | Event and outage/flood evidence; owner retention decision. | OWNER_DECISION_REQUIRED |
| V2-IDEM-01 Medium | [09 idempotency contract](09_IDEMPOTENCY_CONTRACT.md); canonical fingerprint and lifecycle. | AT-14 extended. | Canonicalization, race, cleanup/quota tests; owner retention. | OWNER_DECISION_REQUIRED |
| V2-API-01 Medium | [06 rate/IP proposal](06_RATE_LIMITING_AND_IP_TRUST.md); shared trusted IP derivation. | AT-16 forged IP policy tests. | Proxy config and end-to-end outcome. | OWNER_DECISION_REQUIRED |
| V2-ADMIN-01 Medium | [10 admin proposal](10_ADMIN_AUTH_AND_RECOVERY.md). | New admin lifecycle/recovery tests. | Owner decision and test evidence. | OWNER_DECISION_REQUIRED |
| V2-OPS-01 Medium | [11 release policy](11_RELEASE_SECURITY_POLICY.md). | AT-24. | Owner-selected trust/policy and signed release fixtures. | OWNER_DECISION_REQUIRED |
| V2-CONS-01 Low | [12 docs/test scope](12_DOCUMENTATION_AND_TEST_SCOPE.md); update stale normative docs. | Consistency/link/diagram review. | No unresolved normative conflict; review record. | READY_FOR_REVIEW |
| V2-TEST-01 Low | [12 docs/test scope](12_DOCUMENTATION_AND_TEST_SCOPE.md); split M1 from future tests. | Matrix review; no implementation test needed for scope. | AT applicability is clear and linked. | READY_FOR_REVIEW |

## False-positive trace

V2-VAULT-01 from the v2 audit is preserved as withdrawn in its audit register. Current official Vault documentation distinguishes generation and verification thresholds. It is not one of the 14 mandatory findings. No status here treats the withdrawn concern as a defect.

## Status control

No row is VERIFIED or ACCEPTED_RISK. Documentation proposals are not closure evidence. Owner approval and actual tests are required where specified.
