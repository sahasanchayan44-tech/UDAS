# UDAS M1.5 Recovery Architecture Consistency Report

**Status at 2026-12-25; later decision note (2026-12-26):** DEC-08 logical database security contract is now finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); DEC-05/06/07 directions are selected in docs 11–13. The unresolved DEC-08 details listed below record the 2026-12-25 state; executable DDL/roles/grants, isolated infrastructure, pinned conformance, and test evidence remain open.

**Date:** 2026-12-25  
**Scope:** Documentation and architecture finalization only. No implementation, schema, migration, system configuration, or operational validation was performed.

> **Later logical contract note (2026-12-26):** The DEC-09/16 recovery architecture is refined at the logical level by the finalized recovery database/IRA protocol and pending-gate contract in [17_RECOVERY_DATABASE_CONTRACT.md](17_RECOVERY_DATABASE_CONTRACT.md), the failure matrix and proposed tests in [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and the backup/WAL/restore/operational contract in [19_BACKUP_WAL_RESTORE_CONTRACT.md](19_BACKUP_WAL_RESTORE_CONTRACT.md). This earlier consistency snapshot is preserved; executable DDL/roles/RLS/gate procedures, real IRA deployment/custody, backup/restore tooling/environments, numeric values, and all validation tests remain open/unexecuted.

## Sources inspected

The source review included:

- M1.5 records: `01_POSTGRESQL_IMPLEMENTATION_PREFLIGHT.md`, `02_POSTGRESQL_IMPLEMENTATION_REPORT.md`, `03_ARCHITECTURE_BLOCKER_DECISION_BRIEF.md`, `04_OWNER_DECISION_CONSOLIDATION_AND_RECOVERY_BRIEF.md`, and `05_RECOVERY_AND_DECISION_ANALYSIS_REPORT.md`.
- Owner records: `docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md`, `UDAS_OWNER_DECISION_REGISTER_V2.md`, and the M1.5 recommended configuration/dependency records.
- Canonical architecture: `docs/architecture/12_DATABASE_ARCHITECTURE.md`, `14_MULTI_TENANCY.md`, `15_KEY_MANAGEMENT.md`, `18_TESTING_STRATEGY.md`, and `UDAS_ARCHITECTURE_SPECIFICATION_V2.md`.
- Relevant v2.1 material: `02_THREAT_MODEL_AND_TENANT_ISOLATION.md`, `03_VAULT_CONFORMANCE_PROFILE.md`, `04_DATABASE_CONCURRENCY_SPEC.md`, `05_RECOVERY_LEDGER_ARCHITECTURE.md`, `07_SCHEMA_AND_RLS_CONTRACT.md`, `08_AUDIT_FAILURE_POLICY.md`, `09_IDEMPOTENCY_CONTRACT.md`, `10_ADMIN_AUTH_AND_RECOVERY.md`, `11_RELEASE_SECURITY_POLICY.md`, and `14_GATE_REASSESSMENT.md`.
- Relevant v2.2 material: `02_RECOVERY_CHECKPOINT_PROTOCOL.md`, `03_ISSUANCE_AND_KEY_ROTATION_FENCING.md`, `05_VAULT_IDENTITY_AND_CONFORMANCE.md`, `06_API_AUTHORIZATION_MATRIX.md`, `07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md`, `09_DATABASE_TRANSACTION_CONTRACTS.md`, `10_OWNER_DECISION_REGISTER.md`, `11_CONSOLIDATED_ACCEPTANCE_TEST_PLAN.md`, `12_REQUIREMENTS_TRACEABILITY.md`, `13_CROSS_DOCUMENT_CONSISTENCY_REPORT.md`, and `14_REMEDIATION_COMPLETION_REPORT.md`.
- ADRs `ADR-016.md`, `ADR-017.md`, `ADR-018.md`, `ADR-019.md`, and `ADR-021.md`.

The source files were read directly. Earlier reports were used as navigation/context, not as a substitute for source review.

## Files created and modified

Created:

- `docs/implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md`
- `docs/implementation/m1.5/07_RECOVERY_DECISION_RECORD.md`
- `docs/implementation/m1.5/08_M1.5_REMAINING_BLOCKERS.md`
- `docs/implementation/m1.5/09_RECOVERY_ARCHITECTURE_CONSISTENCY_REPORT.md`
- `docs/implementation/m1.5/10_DEC04_KEY_SCOPE_DECISION.md`

Modified to record precedence and reconciliation:

- `docs/architecture/12_DATABASE_ARCHITECTURE.md`
- `docs/architecture/14_MULTI_TENANCY.md`
- `docs/architecture/15_KEY_MANAGEMENT.md`
- `docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md`
- `docs/architecture/26_OPEN_QUESTIONS.md`
- `docs/architecture/UDAS_RISK_REGISTER_V2.md`
- `docs/architecture/UDAS_ARCHITECTURE_V2_COMPLETION_REPORT.md`
- `docs/security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md`
- `docs/security-remediation/v2.1/05_RECOVERY_LEDGER_ARCHITECTURE.md`
- `docs/security-remediation/v2.1/08_AUDIT_FAILURE_POLICY.md`
- `docs/security-remediation/v2.1/07_SCHEMA_AND_RLS_CONTRACT.md`
- `docs/security-remediation/v2.1/01_FINDINGS_REMEDIATION_REGISTER.md`
- `docs/security-remediation/v2.2/02_RECOVERY_CHECKPOINT_PROTOCOL.md`
- `docs/security-remediation/v2.2/03_ISSUANCE_AND_KEY_ROTATION_FENCING.md`
- `docs/security-remediation/v2.2/07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md`
- `docs/security-remediation/v2.2/09_DATABASE_TRANSACTION_CONTRACTS.md`
- `docs/security-remediation/v2.2/05_VAULT_IDENTITY_AND_CONFORMANCE.md`
- `docs/security-remediation/v2.2/10_OWNER_DECISION_REGISTER.md`
- `docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md`
- `docs/decisions/UDAS_OWNER_DECISION_REGISTER_V2.md`

No application source, tests, schema, migration, ADR status, or finding status was modified.

## Historical conflicts and resolution

| Conflict | Historical provisions | Consolidated resolution |
|---|---|---|
| Recovery write ordering | v2.1 §05 put pending deny state in PostgreSQL before independent ledger intent acknowledgement. v2.2 §02 described ledger intent → PostgreSQL commit/outbox → ledger commit association without the same explicit pre-intent pending gate and final gate clear. | The normative contract adds a durable target-bound deny gate before the v2.2 three-step core. It then requires durable intent acknowledgement, PG state/outbox commit while the gate remains, durable commit association, and a final PG gate commit. No single-side acknowledgement is success. Failures/timeouts preserve denial and reconcile by the same event ID. This is a proposed implementation contract at the owner-approved direction level; its exact storage mechanism still needs implementation specification and tests.
| Lock order | v2.1 §04 contains a conflicting proposed lock order. v2.2 transaction/key-fencing text supplied the direction accepted by the owner. | v2.2 owner-approved order is now the sole normative direction: application auth-state → sorted key UUIDs → sorted credential UUIDs → scoped idempotency → audit/outbox and counters. The v2.1 text is explicitly marked historical/superseded. Key retirement has no credential fan-out; credential-only operations take no key lock; Vault calls are outside locks.
| Backup anchor and sequence | Earlier text used a sequence/checkpoint or timestamp/LSN without fully tying ledger history to exact database backup contents. | An eligible backup needs a signed anchor binding DB system identity, backup ID, timeline, WAL manifest/recovery position, and corresponding critical-event inventory/root and ledger sequence. Restore proves the exact event set represented at the recovered LSN and later committed events. A UUID, sequence, LSN, or ordinary outbox alone is not a completeness proof.
| Bounded-use counters | Prior recovery lists did not explicitly make every finite-use increment durable. | Each increment that affects a finite maximum-use authorization rule is critical and follows the recovery protocol. It cannot be lost and silently permit another use. Unlimited-use counters may be PG-only accounting only when they have no authorization effect and no unresolved security gate applies.
| Audit/outbox responsibility | Some older recovery options referenced external audit/SIEM/outbox archives as recovery sources. | PostgreSQL outbox remains atomic with PG state and asynchronously exported for ordinary audit. It is not the independent recovery authority or restore completeness watermark. DEC-15 sink/capacity/retention remains open.
| Tenant isolation | Earlier records left deployment profile and compromise statement open. | DEC-08 shared+isolated profile direction and shared-runtime Level 2 limitation are recorded. Exact RLS, roles, global rows and isolated boundaries remain open; no isolation claims were expanded.
| Key retirement and verification | Key handling and recovery text did not always state the serialization fence alongside lock order. | Verification uses the recorded immutable key version and final permitted-state check under the key-registry fence, then credential serialization. Retirement locks registry rows only and has no credential fan-out. DEC-04 scope is selected in [10_DEC04_KEY_SCOPE_DECISION.md](10_DEC04_KEY_SCOPE_DECISION.md); provider/mode/registry authority choices remain DEC-05/06/07.

Historical text was not removed. Supersession notes point to the current contract.

## Decisions still unresolved at the 2026-12-25 report time

> **Later decision update (2026-12-26):** DEC-05 provider, DEC-06 operation mode, and DEC-07 logical registry authority/lifecycle/epoch/retirement fencing directions are now selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); see [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md). The list below records the 2026-12-25 state. Pinned Vault release/deployment/conformance, executable schema/roles/RLS/gates, migration convention, and all implementation/test evidence remain open.

- DEC-05 provider version, identity/authentication, HA/DR and conformance profile.
- DEC-06 location/mode of key operations.
- DEC-07 logical registry authority and provider retirement/version mapping.
- DEC-08 exact RLS policies, database roles, global/system-row access, and isolated-profile boundaries.
- DEC-04 schema implementation details: exact relational representation and constraints must implement the approved immutable scope tuple without pre-empting DEC-05/06/07.
- DEC-10 idempotency fingerprint, retention and retry/API behavior.
- DEC-11 rate quotas and failure behavior.
- DEC-12 trusted-proxy header/ingress profile.
- DEC-13/14 administrator factors, recovery, API authorization and transport details.
- DEC-15 audit sink, capacity, poison handling and retention.
- DEC-17 release thresholds, signer/provenance and exception policy.
- Deployment-specific IRA persistence, acknowledgment guarantees, backup/restore, numeric retention windows and configured RTO targets.
- PostgreSQL schema and event-to-WAL mapping design, migration conventions, driver/toolchain and actual integration environment.

ADR statuses remain unchanged. DEC-04 scope direction is approved; DEC-05/06/07 were unresolved at the 2026-12-25 time of this report and are now selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), with current consistency/readiness in [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md). No finding is marked VERIFIED or ACCEPTED_RISK.

## Assumptions requiring owner/implementation review

1. A PostgreSQL transition gate can be represented as durable coordination metadata bound to an event and target, checked on every relevant verification/use path without introducing a new lifecycle status. Exact schema and how to recover an in-flight gate remain implementation decisions.
2. The recovery authority can return a durable intent receipt and commit-association receipt with a stable sequence/checkpoint that can be verified independently. The protocol requires these properties but no concrete system has been selected or tested.
3. A backup mechanism can produce the exact WAL/LSN and critical-event inventory mapping required by the signed anchor. If it cannot, that backup is ineligible; no weaker substitute is assumed.
4. Required two-person approval, separate restore identity, fresh MFA and independent recovery-action auditing are architecture requirements. DEC-13/14 and recovery tooling still need to define their enforcement mechanisms.
5. For finite-use credentials, the extra synchronous durability dependency can deny successful authentication during IRA outage. This availability cost is accepted by the delegated durability direction; it is not quantified.

## Consistency and readiness assessment

The recovery contract is internally consistent at the architecture level: PostgreSQL remains live operational state; IRA is independent acknowledged history; a pending gate closes the gap between intent, database commit and ledger association; finite-use counters are included; restore is offline and evidence-gated; and ordinary outbox delivery is separate. No success or restore authorization is inferred from an ambiguous partial outcome.

This does **not** mean M1.5 can proceed to implementation. DEC-05/06/07 provider, operation-mode, and registry-authority directions were unresolved at the 2026-12-25 time of this report and are now selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); exact schema constraints/DDL, roles/RLS, gate/recovery representation, pinned Vault conformance, and environment evidence remain open. DEC-08 details affect RLS and database roles. Other decisions affect authorization, idempotency, rate limits, recovery access and audit capacity. The gate/ledger/backup-anchor mechanism also needs an implementable specification that can be tested against real PostgreSQL and an independently deployed authority. See [08_M1.5_REMAINING_BLOCKERS.md](08_M1.5_REMAINING_BLOCKERS.md) and [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md).

No PostgreSQL, concurrency, recovery, provider, or operational tests were run for this documentation-only task. No independent security validation or production-readiness claim is made. Required evidence includes actual PostgreSQL concurrency tests with independent connections, failure injection across all gate/ledger stages, restore after stale-backup revocation/key retirement/finite-use increments, signed-anchor and sequence validation, provider reconciliation, RLS/role tests, recovery drills, measured stage RTOs, and security review.
