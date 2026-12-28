# Requirements Traceability

## Finding-to-deliverable mapping

| Finding | Canonical correction | Acceptance | Owner dependency |
|---|---|---|---|
| V2-THREAT-01, V2-TENANT-01 | [01](01_CONSOLIDATED_FINDINGS_REGISTER.md), deployment profiles/tier in [10](10_OWNER_DECISION_REGISTER.md), logical contract in [M1.5 DEC-08 contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), proposed validation in [M1.5 DEC-08 matrix](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md) | AT-12, AT-21 plus DEC-08 CTX/RLS/ISO tests | DEC-08 direction selected; executable DDL/infrastructure/evidence remain open |
| V2-VAULT-02, V2.1-NEW-004 | [05](05_VAULT_IDENTITY_AND_CONFORMANCE.md) | AT-04, AT-05, AT-18 | DEC-05/06/07 |
| V2-DB-01, V2-DB-02, V2.1-NEW-002 | [03](03_ISSUANCE_AND_KEY_ROTATION_FENCING.md), [09](09_DATABASE_TRANSACTION_CONTRACTS.md) | AT-05/06/09 | Expiry/retirement semantics |
| V2-REC-01, V2.1-NEW-001 | [02](02_RECOVERY_CHECKPOINT_PROTOCOL.md); logical protocol/gate/failure/restore contracts finalized in [M1.5 Recovery Database Contract](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md) | AT-19 plus proposed IRA/PRT/GTE/USE/BAK/RST/OPS tests in [18](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) | DEC-09/16 direction approved and logical contracts finalized; real IRA deployment/custody, executable schema/gate procedures, backup/restore tooling/environments, numeric retention/RTO/RPO, and test execution remain open/unexecuted |
| V2-RATE-01, V2.1-NEW-003, V2-API-01 | [04](04_PREAUTH_LIMITER_ARCHITECTURE.md); consolidated recommendations in [M1.5 doc 20](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | AT-16 | DEC-11/12 recommendations recorded but not owner-approved; numeric budgets/proxy profile and tests open/unexecuted |
| V2-DB-03 | [09](09_DATABASE_TRANSACTION_CONTRACTS.md), logical contract in [M1.5 DEC-08 contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), proposed validation in [M1.5 DEC-08 matrix](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md) | AT-11/12 plus DEC-08 tests | Logical contract finalized; executable DDL/policies/grants and tests remain open/unexecuted |
| V2-DB-04, V2.1-NEW-006 | [07](07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md); consolidated recommendation in [M1.5 doc 20](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | AT-15/OUTBOX-01 | DEC-15 recommendation recorded but not owner-approved; sink/retention/capacity values and tests open/unexecuted |
| V2-IDEM-01 | [09](09_DATABASE_TRANSACTION_CONTRACTS.md); consolidated recommendation in [M1.5 doc 20](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | AT-14 | DEC-10 recommendation recorded but not owner-approved; retention/reuse/quota approval and tests open/unexecuted |
| V2-ADMIN-01, V2.1-NEW-005 | [06](06_API_AUTHORIZATION_MATRIX.md), [10](10_OWNER_DECISION_REGISTER.md); consolidated recommendation in [M1.5 doc 20](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | AT-22, AUTH-01–16 | DEC-13/14 recommendations recorded but not owner-approved; factor/recovery/role/origin/internal profile and tests open/unexecuted |
| V2-OPS-01 | [10](10_OWNER_DECISION_REGISTER.md), AT-24 in [11](11_CONSOLIDATED_ACCEPTANCE_TEST_PLAN.md); consolidated recommendation in [M1.5 doc 20](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | AT-24 | DEC-17 recommendation recorded but not owner-approved; thresholds/license/signer/trust roots/verifier/retention and tests open/unexecuted |
| V2-CONS-01, V2-TEST-01, V2.1-NEW-008 | [13](13_CROSS_DOCUMENT_CONSISTENCY_REPORT.md), [14](14_REMEDIATION_COMPLETION_REPORT.md) | link/ID/test audit | Architect-owned |
| V2.1-NEW-007 | [08](08_APPLICATION_CREDENTIAL_ROTATION.md) | AT-23 | DEC-03 clarification |

## Count reconciliation

Active findings: 15 original + 8 new = **23**. Original severity totals are Critical 1, High 6, Medium 6, Low 2. New findings: High 3 (001–003), Medium 4 (004–007), Low 1 (008). Combined: Critical 1, High 9, Medium 10, Low 3 = 23. V2-VAULT-01 is a withdrawn false positive in the original historical audit and is excluded; it is not silently removed from history or counted as active.

## Source lineage

Evidence lineage: `security-audit-v2/09_FINDINGS_REGISTER.md`, all detailed v2.0 audit reports; `security-remediation-v2.1/01_FINDINGS_REMEDIATION_REGISTER.md` and supporting specs; all `security-audit-v2.1/` reports, including original reassessment and new register. Original sources remain unchanged. The v2.2 register records proposed correction and evidence needed, not closure.
