# M1.5 Owner Decision Consolidation and Recovery Brief

> **Later decision update (2026-12-26):** DEC-05 provider, DEC-06 operation mode, and DEC-07 key-registry authority/lifecycle/epoch fencing directions are selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); DEC-04 scope is selected in [10_DEC04_KEY_SCOPE_DECISION.md](10_DEC04_KEY_SCOPE_DECISION.md); the DEC-08 logical database security contract is finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). Statements below marking them unresolved record the 2026-12-25 state only. Pinned Vault deployment/conformance, executable schema/roles/policies/gates, isolated infrastructure, migration convention, and test evidence remain open.

**Status:** This brief records only owner approvals explicitly supplied in conversation on 2026-12-25. Recommendations are not approvals. ADR and finding statuses are unchanged.

## 1. Explicitly approved decisions

### DEC-08 — Tenant isolation

**Approved scope:** UDAS supports both shared and isolated deployment profiles. The shared profile uses a shared runtime/database authority, application authorization, explicit tenant predicates, tenant-qualified relationships, forced RLS, and transaction-local tenant context. The owner explicitly accepts that a compromised shared runtime/database role may run arbitrary SQL and change tenant context. RLS and predicates are defense-in-depth against ordinary application defects, not a boundary against that compromise.

**Still unresolved:** Exact isolated-profile runtime/database/secret/network/Vault boundaries; DB role credentials and grants; exact RLS policies and GUC contract; global/system-row access; key-registry access and cross-tenant key binding; migration/restore/exporter/break-glass privileges. This is not schema or RLS DDL approval. ADR statuses remain unchanged.

### Transaction lock-order direction

**Approved scope:** The global order is:

1. Application authentication-state rows, when applicable.
2. Key-registry rows, sorted by immutable UUID.
3. Credential rows, sorted by immutable UUID.
4. Idempotency rows, sorted by scoped key.
5. Audit/outbox rows and local counters.

Key retirement does not fan out to credential locks. Credential-only operations do not acquire key locks. Vault calls occur outside database locks. The conflicting v2.1 order must be reconciled in normative documents. Real PostgreSQL concurrency tests remain required.

**Still unresolved:** DEC-04 key scope; DEC-05 provider selection; DEC-06 operation mode; DEC-07 key-registry authority, provider reconciliation, exact retirement fencing/epoch semantics. The approved sequence's inclusion of a key-registry lock does not decide those questions. ADR-017 status is unchanged.

## 2. DEC-09 / DEC-16 recovery and revocation durability

### Stale-backup threat

1. Credential issuance commits a credential/verifier and its PostgreSQL audit/outbox event.
2. Revocation commits revoked state and a same-tenant revocation record with audit/outbox.
3. PostgreSQL is restored from a backup predating revocation, without WAL containing that transaction.
4. The restored credential is active. The revocation and its PostgreSQL outbox event may both be absent because both belong to rolled-back database history.
5. If traffic resumes without independent completeness proof, verification may accept the credential again. Finding a revoke in an external log can support replay, but absence from that log proves nothing unless a watermark proves complete delivery.

Key retirement has the same rollback risk: an old registry snapshot can restore Active or Verify-only state. If the external provider still permits that native key version, MAC operations may work. Provider disable or thresholds may deny use, but are not guaranteed to encode UDAS logical retirement and can invalidate a wider version range. They cannot be assumed to replace a ledger.

Other rollback-sensitive state includes suspension, tenant/application disable, policy restrictions, key rotation/epoch, and credential-use counters. Losing bounded-use increments can allow more uses after restore unless counters are replayed or affected credentials invalidated. The owner must decide whether every successful use increment, only final consumption, or selected state changes require independent durability.

### PostgreSQL, outbox, and independent ledger

- PostgreSQL is authoritative for live state. WAL replay preserves transactions present in recovered WAL; it cannot reconstruct transactions after the recovered LSN.
- A mutation and audit/outbox event in one PostgreSQL transaction prevent a database-local split. The outbox rolls back with PostgreSQL and cannot alone prove post-backup completeness.
- Async external export may preserve delivered events, but without an independent watermark/checkpoint it cannot prove every event through a restore point arrived.
- An independent authority can sequence/checkpoint events and support replay, but only if its service, keys, credentials, backups, retention, operators, and restore process are truly independent and tested.

### Documented recovery approaches

| Approach | Trust boundary and tamper resistance | Availability/failure behavior | Recovery and stale-backup outcome | Operations |
|---|---|---|---|---|
| PostgreSQL + WAL/PITR only (architecture 12 §4; ADR-018 alternatives) | Same database, backup chain, and administrators. Runtime append-only grants do not stop DB owner rollback. | Few dependencies. Missing WAL makes completeness unknown. | Replays only recovered transactions; cannot prove a later revoke/retirement. Stale restore can resurrect state. | Lowest added cost; backup/WAL/restore drills still required. |
| Async PostgreSQL outbox export to external SIEM/append-only sink (architecture 12 §3; v2.1 §05 option 1; DEC-15) | Separate only if sink credentials, operators, and backup path are separate. UUID dedupe helps, but append-only/checkpoint capabilities are service-specific. | PostgreSQL can commit before export acknowledgement; lag, backlog, or outage creates a gap. | Known delivered events can be replayed. Without a complete high-watermark, restore must stay blocked if missing events cannot be excluded. Not sufficient alone. | Low request latency; exporter, retry, poison, retention, and checkpoint work. |
| Synchronously acknowledged external durable event store (v2.1 §05 option 2) | External durable store outside PostgreSQL backup/runtime DB credentials; acknowledgement and identity separation must be proven. | Critical operations depend on it; outage denies/holds revoke/retire or leaves pending deny state. PostgreSQL failure after external acknowledgement may conservatively revoke anyway. | Acknowledged events can be replayed. Can protect acknowledged revokes if sequencing and restore gate prove completeness. | Adds latency and availability coupling; may use existing customer service. |
| Independent authority with monotonic sequence/checkpoints and backup anchors (v2.1 §05 option 3; v2.2 §02) | Separately administered append-only authority; checkpoint key outside PostgreSQL/runtime; independent retention and operators. Protects against PostgreSQL rollback if mapping and validation work. Cannot prove event truth if compromised runtime submits false events. | Ledger outage, sequence gap, expired history, invalid proof, or mismatch blocks restore. Dual-ack operations may fail closed. | Anchored backup identifies PostgreSQL LSN and ledger sequence. Verify checkpoint/head, replay later events by stable UUID, and open only after continuity/invariants pass. Strongest documented stale-backup gate, conditional on evidence. | Highest protocol/ops burden: dual acknowledgements, anchors, retention, replay, alerts, and drills. |
| No ledger + selected bounded RPO and broad invalidation (DEC-09 option 3; DEC-16 alternative) | No independent history authority; depends on operator and provider ability to invalidate. | Resume only after conservative emergency actions, with potentially broad outage/reissue. | Cannot recover individual revokes. Can prevent stale credentials being used only if every affected credential/key scope is invalidated before traffic. Otherwise remain offline. | Lowest ledger cost; highest incident and availability cost for uncertain restore. |

### Two proposed write protocols that require reconciliation

v2.1 §05 proposes: commit a local pending deny state; append/receive durable independent intent acknowledgement; finalize PostgreSQL state/audit/outbox; then report success. v2.2 §02 proposes: append durable ledger intent; commit corresponding PostgreSQL transaction/outbox; append/ack a ledger commit association; then report success. Both require stable event IDs, idempotent retry, indeterminate-result handling, and fail-closed state. They are proposals and must not be blended without normative reconciliation.

### Owner decision questions and alternatives

1. **Ledger deployment/trust:** (a) existing enterprise append-only SIEM/object-lock ledger with separately controlled exporter and verifiable checkpoints; (b) separately operated self-hosted append-only service/store; (c) no ledger plus bounded RPO and broad invalidation/maintenance mode. Select which database/runtime/provider/host/account/backup/operator identities are independent.
2. **Sequence/integrity:** (a) stable UUID dedupe plus monotonic sequence and authenticated/signed hash-linked checkpoints, checkpoint key outside database/runtime; (b) append-only retention without completeness proof, requiring offline restore whenever completeness is uncertain. Decide sequence authority, signature/key custody, backup LSN binding, checkpoint validation, and who can append/read/verify.
3. **Revocation durability:** (a) durable external intent acknowledgement before reporting revoke complete; (b) return after PostgreSQL commit and async export, but block uncertain restore until completeness proof or affected-scope invalidation; (c) explicit numeric event RPO with broad invalidation after an in-window restore. Define when revoke is complete, lost-ack/retry behavior, stable IDs, and whether pending state immediately denies live use.
4. **Key-retirement durability:** Apply external acknowledgement/fencing to logical retirement and epoch/state changes; treat provider-side disable as an additional control unless exact selective persistence is proven; or accept broad affected-key invalidation after uncertain restore. DEC-07 is not approved. Decide irreversibility, provider-disable dependency, and mismatch behavior.
5. **Restore/reconciliation:** (a) use v2.2 §02 anchor procedure: restore isolated/offline, validate system ID/backup ID/timeline/WAL manifest and signed anchor; compare database events to S_PG; replay S_PG < sequence <= S_H idempotently; verify continuity/signatures/invariants and get sign-off; (b) architecture v2 §21 checklist: maintenance, WAL replay, ledger check, replay revokes/retirements, provider/tenant/integrity checks, sign-off. Missing or ambiguous evidence means another eligible backup/rebuild or remain offline. Emergency broad invalidation is not individual event recovery.
6. **RPO/RTO:** Choose strict security-event RPO (no acknowledged critical event lost, without claiming zero RPO for all database data), bounded numeric event RPO with forced offline/invalidation behavior, or no safe resume after uncertain restore. Set numeric RTO for ledger outage, database restore, replay, and provider reconciliation; prove in drills.
7. **Ledger unavailable:** Choose per operation class: fail closed; leave durable pending deny; allow only reads while database is trusted and no health barrier exists; or tolerate selected bounded lag. Successful verification increments use_count and can consume credentials; decide whether each increment is ledger-critical. Permitting database-only increments creates rollback/replay exposure. Never assume completeness after timeout.
8. **Retention/archive:** Retain event/checkpoint history at least as long as any associated base backup/PITR/WAL can be restored; align ledger/anchor/backup retention (v2.1 §05, v2.2 §02). Select event-class/legal retention, archive immutability, deletion/legal hold, sequence continuity and restore eligibility. Expired history makes associated backups ineligible.
9. **Administrative recovery/break-glass:** Keep restore identity separate from runtime. Choose two-admin approval or controlled host CLI (DEC-13 alternatives), fresh MFA/step-up, custody, allowed offline commands, ledger-outage exception if any, independent audit, reopen evidence, and post-use review/rotation. No bypass may silently reopen traffic.

### Recommendations — not approved

- Prefer a separately administered append-only recovery authority with stable IDs, monotonic sequence, authenticated checkpoints, and backup anchors. Existing enterprise storage may avoid a new service if it meets tested requirements; self-hosted storage preserves deployment control but adds operations.
- Require durable independent acknowledgement before declaring revocation/key retirement complete. Keep ordinary async audit export separate. PostgreSQL outbox is required for atomic event creation but insufficient as anti-rollback proof.
- Remain in maintenance on missing ledger/history, sequence gap, invalid proof, expired retention, provider mismatch, or ambiguous backup-to-LSN mapping. Do not describe broad invalidation as recovery of individual revocations.
- Limit strict no-loss language to enumerated acknowledged security events. Do not claim general zero RPO; measure RTO with restore/fault-injection drills.
- Resolve whether each successful bounded-use counter update must reach the recovery authority before claiming use limits survive backup rollback.

## 3. Other remaining M1.5 blocker register

| Area | Status | Classification | Required dependency |
|---|---|---|---|
| DEC-04 key scope | Purpose-separation direction exists; global vs per-tenant scope open. | Owner decision required | Select scope/blast radius and binding; impacts registry, tenant access, provider policy, and recovery. |
| DEC-05/06 provider and operation mode | *(Historical 2026-12-25 entry; later selected 2026-12-26 in decisions 11–12: self-hosted Vault Transit + Vault-side Mode A, with pinned deployment/conformance still open.)* Vault preferred; provider release/auth/conformance and Mode A vs B operation location unapproved; ADR-016 Proposed. | Owner decision required | Select provider/profile and exact-version capabilities; no raw-key fallback. |
| DEC-07 key registry and retirement fence | Lifecycle direction exists; registry/provider authority, immediate retirement, epoch/cache/fence/reconciliation unapproved. | Owner decision required | Select authority and fence; schema and final verification transaction depend on it. |
| DEC-08 remaining details | Shared+isolated direction and shared-risk acceptance approved; exact roles, RLS/context, isolated boundaries, and global/key access open. | Implementation specification required | Define enforceable profiles, policy expressions, grants, and tests. |
| DEC-09/16 recovery | Ledger, sequence, acknowledgement, RPO/RTO, restore gate, outage, and retention open; ADR-018 Proposed. | Owner decision required | Select trust boundary/operation classes/targets; reconcile and drill protocol. |
| Lock-order reconciliation | Owner approved v2.2 direction; v2.1 text conflicts; ADR-017 Proposed. | Architecture reconciliation required | Update normative text consistently, then prove serialization/race behavior on PostgreSQL. |
| DEC-10 idempotency | Atomic unique-key direction proposed; fingerprint/retention/reuse/quota open. | Owner decision required | Freeze normalized request/fingerprint and retry/tombstone contract. |
| DEC-11 rate limits | Layering/fail-closed mechanics documented; quotas/cardinality/capacity open. | Owner decision required | Select numeric budgets and saturation/fallback behavior. |
| DEC-12 proxy | Socket peer default proposed; header/CIDR/topology/direct-ingress open. | Owner decision required | Select socket-only or trusted-ingress contract and validate it. |
| DEC-13/14 admin MFA/recovery/API role/transport | Factors, recovery, dual control, route roles/origins/internal transport open; ADR-019 Proposed. | Owner decision required | Define approvers, privileges, transport, and route authorization. |
| DEC-15 audit/outbox | Atomic PostgreSQL outbox direction; sink, retention, capacity, loss, and integrity open; ADR-018 Proposed. | Owner decision required | Set event classes, durability/failure, retention, and export contract; separate recovery ledger. |
| DEC-17 release trust | Signer/provenance roots, thresholds/license/exception policy open. | Owner decision required | Select release trust and acceptance thresholds. |
| PostgreSQL migration/test environment | No repository migration convention/driver; prior inspection found no PostgreSQL tools/driver and Docker socket inaccessible. | Environment preparation required | Provide authorized PostgreSQL 16+, driver, migration runner, and restricted runtime/migrator roles; execute real multi-connection tests. |

## 4. Sources inspected

- docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md (DEC-04–09, DEC-13–17 and approved-decision notes).
- docs/decisions/UDAS_OWNER_DECISION_REGISTER_V2.md; docs/decisions/UDAS_RECOMMENDED_M1_CONFIGURATION.md.
- docs/adr/ADR-002.md, ADR-005.md, ADR-006.md, ADR-012.md, ADR-016.md, ADR-017.md, ADR-018.md, ADR-019.md, ADR-021.md.
- docs/architecture/12_DATABASE_ARCHITECTURE.md §§2–5; 14_MULTI_TENANCY.md §1; 15_KEY_MANAGEMENT.md §§1–3; 18_TESTING_STRATEGY.md §§1–2.
- docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md §§9, 11, 13, 17, 20–23, 27.
- v2.1: 02_THREAT_MODEL_AND_TENANT_ISOLATION.md, 04_DATABASE_CONCURRENCY_SPEC.md, 05_RECOVERY_LEDGER_ARCHITECTURE.md, 07_SCHEMA_AND_RLS_CONTRACT.md, 08_AUDIT_FAILURE_POLICY.md, 14_GATE_REASSESSMENT.md.
- v2.2: 02_RECOVERY_CHECKPOINT_PROTOCOL.md, 03_ISSUANCE_AND_KEY_ROTATION_FENCING.md, 05_VAULT_IDENTITY_AND_CONFORMANCE.md, 07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md, 08_APPLICATION_CREDENTIAL_ROTATION.md, 09_DATABASE_TRANSACTION_CONTRACTS.md, 10_OWNER_DECISION_REGISTER.md, 14_REMEDIATION_COMPLETION_REPORT.md.
- docs/implementation/m1.5/01_POSTGRESQL_IMPLEMENTATION_PREFLIGHT.md, 02_POSTGRESQL_IMPLEMENTATION_REPORT.md, and 03_ARCHITECTURE_BLOCKER_DECISION_BRIEF.md.

## 5. M1.5 entry dependencies

Owner input remains required for DEC-04/05/06/07 and DEC-09/16, plus the listed DEC-10/11/12/13/14/15/17 decisions. Architecture owners must reconcile the approved lock-order direction in normative documents and specify DEC-08's exact implementation details. Reconcile the v2.1/v2.2 recovery write protocol and decide recovery-critical usage event scope. Then freeze roles/schema, select migration/driver dependencies, establish a real PostgreSQL test service, and demonstrate transaction, rollback, tenant isolation, key retirement, audit/outbox, and restore behavior.

This brief does not authorize M1.5 implementation or production-readiness claims. No ADR status or finding status is changed.
