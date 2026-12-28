# M1.5 Recovery and Decision Analysis Report

> **Later decision update (2026-12-26):** DEC-04 scope and DEC-05/06/07 provider, operation-mode, and registry-authority/lifecycle/epoch directions are now selected in [M1.5 docs 10–13](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md); the DEC-08 logical database security contract is finalized in [15](15_DEC08_DATABASE_SECURITY_CONTRACT.md)/[16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). Statements below treating those directions/details as open record the pre-decision analysis; pinned Vault conformance, executable schema/roles/policies/gates, isolated infrastructure, migration/test environments, and the unrelated decisions listed remain open.

## Status and scope

Created the owner decision consolidation and recovery analysis in 04_OWNER_DECISION_CONSOLIDATION_AND_RECOVERY_BRIEF.md. This work is documentation only. No M1.5 source, schema, migration, ADR, or finding status was changed. No software was installed, no system configuration was changed, and M1.5 implementation was not started.

## Explicitly approved decisions

Only the following decisions are recorded as approved, based on explicit owner instructions in conversation dated 2026-12-25:

1. **DEC-08:** UDAS supports shared and isolated deployment profiles. The shared-profile runtime/database-role compromise limitation is explicitly accepted. RLS and predicates are defense-in-depth against ordinary defects, not arbitrary SQL under compromised shared runtime. Exact RLS, roles, isolated boundaries, key/global access remain unresolved.
2. **Transaction lock-order direction:** application-auth state (when applicable) → sorted immutable key-registry UUIDs → sorted credential UUIDs → scoped idempotency rows → audit/outbox and local counters. Key retirement does not fan out to credential locks; credential-only operations take no key locks; Vault calls are outside DB locks; PostgreSQL concurrency tests remain necessary. Normative v2.1 conflict still must be reconciled.

These approvals do not change ADR status. They do not approve DEC-04, DEC-05, DEC-06, or DEC-07.

## Recovery and revocation durability findings

A stale PostgreSQL backup can restore a revoked credential as active because the revocation and PG outbox event may both be absent from the restored database history. The same rollback can restore a logically retired key as active/verify-only. Bounded-use count rollback may allow additional authentication unless usage state is replayed or affected credentials are invalidated. WAL only recovers transactions present in the restored WAL. Atomic PG outbox insertion prevents local state/event splits but the outbox itself rolls back with PG.

The documents provide four meaningful approaches:

- PG/WAL only: lowest operational cost, but no proof of post-backup revocations or retirements; unsafe to resume from an uncertain stale backup.
- Async external outbox export: known events may be replayed, but lag and missing completeness watermark prevent proving no event was lost.
- Synchronous external durable event acknowledgement: protects acknowledged critical events only under an ordered, idempotent protocol and offline restore gate; increases latency and makes critical state changes depend on ledger availability.
- Independent monotonic recovery authority and signed backup checkpoints: strongest documented restore evidence; replay events after the PG sequence represented in a backup and stay offline for gaps, expired history, invalid proofs, or mismatch. It has the greatest operational cost and cannot prove truth if a compromised runtime submits false events.

With no independent ledger, the documents allow only a selected bounded RPO plus conservative broad key/credential invalidation after an uncertain restore, or remaining offline. Broad invalidation does not recover individual revoke history. Resume without reconciliation is inconsistent with the rollback-protection requirements.

There are two proposed critical-event write orders requiring reconciliation. v2.1 commits a pending deny state in PG, gets an independent intent acknowledgement, finalizes PG, then reports success. v2.2 writes ledger intent, commits PG/outbox, gets ledger commit-association acknowledgement, then reports success. Both require stable IDs, retry-safe reconciliation and fail-closed indeterminate handling. Neither was selected in this report.

## Owner decisions still needed

DEC-09/16 require decisions on ledger deployment/trust boundary, sequence and checkpoint integrity, what events require synchronous acknowledgement, revoke/retirement success semantics, restore gating/replay procedure, numeric RPO/RTO, ledger outage behavior, retention/archive alignment, and administrative recovery/break-glass controls. The event scope must explicitly address bounded-use counter increments, not only final consumption.

Other M1.5 blockers are listed in the brief: DEC-04 key scope; DEC-05/06 provider and operation mode; DEC-07 registry authority and retirement fencing; DEC-08 exact role/RLS/global-key implementation; normative lock-order reconciliation; DEC-10 idempotency; DEC-11 rate budgets; DEC-12 proxy trust; DEC-13/14 admin recovery and API role/transport; DEC-15 audit/outbox; DEC-17 release trust; PostgreSQL migration and real test environment. The brief classifies each blocker and gives its dependency.

Recommendations in the brief—including a separately administered append-only authority, signed monotonic checkpoints, durable acknowledgement before declaring revocation or retirement complete, and fail-closed restore—are recommendations only. No recommendation is written as owner approval.

## Exact files

**Created:**

- docs/implementation/m1.5/04_OWNER_DECISION_CONSOLIDATION_AND_RECOVERY_BRIEF.md
- docs/implementation/m1.5/05_RECOVERY_AND_DECISION_ANALYSIS_REPORT.md

**Inspected:** The full list is recorded in section 4 of the decision brief. It includes the owner decision dossier/register/recommended configuration; relevant ADRs 002, 005, 006, 012, 016–019, and 021; architecture database, multi-tenancy, key-management, testing, and v2 documents; v2.1 threat/isolation, transaction, recovery, RLS, audit and gate documents; v2.2 recovery checkpoint, key fencing, Vault, audit/outbox, app rotation, transaction, owner register and completion report; and the existing M1.5 preflight, implementation report and blocker brief.

No application source, schema, migration, existing ADR, or existing implementation report was modified. No finding is marked VERIFIED or ACCEPTED_RISK. No test or PostgreSQL recovery evidence is claimed. M1.5 remains unimplemented and not production-ready.
