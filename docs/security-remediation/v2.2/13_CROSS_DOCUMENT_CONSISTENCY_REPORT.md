# Cross-Document Consistency Report

> **DEC-09/16 logical contract note (2026-12-26):** Recovery, gate, failure, and restore rules are now refined at the logical-contract level in [M1.5 Recovery Database Contract](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19_BACKUP_WAL_RESTORE_CONTRACT.md](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). Historical v2.2 text below remains traceable; the M1.5 logical contracts and [06](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md) govern where they refine it. No deployment, executable schema/gate procedure, tooling, or test evidence is implied.
>
> **Consolidated DEC-10–DEC-17 note (2026-12-26):** The final consolidated recommendations and approval boundaries are in [M1.5 Consolidated Decision Resolution](../../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md). They do not resolve the owner-dependent deployment values listed below or approve executable schema/routes/provider profiles; DEC-10–DEC-15 and DEC-17 remain owner-pending and DEC-16 remains approved at direction/logical-contract scope. The verdict remains REMEDIATION PARTIALLY ADEQUATE; no finding verdict, ADR status, implementation authorization, or test execution count changed.

## Canonical proposed rules

- Recovery anchor and replay: [02](02_RECOVERY_CHECKPOINT_PROTOCOL.md).
- Key/credential lock order and issue/verify/retire semantics: [03](03_ISSUANCE_AND_KEY_ROTATION_FENCING.md) and [09](09_DATABASE_TRANSACTION_CONTRACTS.md).
- Pre-auth sequence and IP trust: [04](04_PREAUTH_LIMITER_ARCHITECTURE.md).
- Provider identity/encoding boundary: [05](05_VAULT_IDENTITY_AND_CONFORMANCE.md).
- API route rights: [06](06_API_AUTHORIZATION_MATRIX.md).
- Audit capacity and stopping: [07](07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md).
- Application credential activation: [08](08_APPLICATION_CREDENTIAL_ROTATION.md).
- Owner choices and ADR status: [10](10_OWNER_DECISION_REGISTER.md).

## Reconciliation actions required in source corpus

The v2.0 and v2.1 audit records are historical evidence and remain unchanged. Before implementation, update or explicitly supersede active source statements: (1) `11_VERIFICATION_PIPELINE.md`/v2.0 limiter order and caller-IP language; (2) `12_DATABASE_ARCHITECTURE.md`, `10_CREDENTIAL_LIFECYCLE.md`, `UDAS_ARCHITECTURE_SPECIFICATION_V2.md` and ADR-017 for expiry/lock details; (3) ADR-016 and `15_KEY_MANAGEMENT.md` for capability split and exact provider profile; (4) v2.1 §05 for backup anchor; (5) v2.1 §04/09 for issuance fencing; (6) v2.1 §06/AT-16 for distinct limiter DB calls; (7) API spec/AT-11 for complete route matrix; (8) v2.1 §08 for capacity stop/repair; (9) AT-23/ADR-019/021 for activation timeline; (10) v2.1 executive summary count 14 → 15 original plus 8 new in this set. These are not edits made by this task.

## Lock-order review

Cross-operation order is auth-state → key-registry → credential → idempotency → audit/outbox. Issuance uses key→idempotency; verification uses key→credential; rotation/retirement use key only; credential lifecycle uses credential; application auth/rotation uses auth-state then app credential; audit insertion follows state rows. If an operation needs both app auth-state and key registry, it uses auth-state first. Any implementation acquiring the reverse order violates this specification. External Vault/ledger calls never occur under DB locks. Deadlock/serialization failures use bounded idempotent retry.

## Outstanding consistency dependencies

This proposed set cannot select Vault release/auth, exact limiter numbers, deployment tier, recovery service/RPO, legal retention, admin recovery policy or release root. Numeric acceptance values must be fixed in the owner configuration profile. The API table is normative by action class; concrete path inventory is still required as an implementation-facing artifact and must have no unmapped route. Exact DDL and executable SQL are not supplied here. These dependencies keep verdict at REMEDIATION PARTIALLY ADEQUATE.

## Links and counts

All relative links between the v2.2 deliverables use local sibling paths. Finding count and severity arithmetic is reconciled in [12](12_REQUIREMENTS_TRACEABILITY.md). ADR statuses are not changed. No claim that all repository-wide links or anchors were tested is made until a link checker and manual review are run.
