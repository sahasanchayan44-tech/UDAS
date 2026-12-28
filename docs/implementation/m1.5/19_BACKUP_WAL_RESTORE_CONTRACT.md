# UDAS M1.5 — Backup, WAL, Restore, and Operational Recovery Contract

**Date:** 2026-12-26  
**Status:** Finalized at the logical architecture-contract level for the owner-approved DEC-09/DEC-16 direction. It defines identity binding, signed backup anchors, WAL/timeline and event-inventory verification, restore/replay/reconciliation, recovery authorization, isolation, sign-off, break-glass, and measurement obligations. It is **not** an implemented backup/restore tool, executable DDL, deployed infrastructure, retention/RTO/RPO setting, or test evidence. No ADR status or finding verdict is changed.

**Related contracts:** [17 — Recovery Database Contract](17_RECOVERY_DATABASE_CONTRACT.md) (event envelope, gates, transition protocol); [18 — Failure Matrix and Proposed Tests](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md); [06 — Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md); [07 — Recovery Decision Record](07_RECOVERY_DECISION_RECORD.md); [15 — DEC-08 Database Security Contract](15_DEC08_DATABASE_SECURITY_CONTRACT.md).

**Hard guarantees and limits:**

- The supported recovery guarantee is that **no acknowledged critical security event is lost during a supported recovery procedure** when the protocol, valid anchor/checkpoint history, retention/keys, and reconciliation complete as specified. It is **not** zero RPO for all PostgreSQL data and not protection against simultaneous compromise of the IRA, its signing authority/custody, all independent operators, and UDAS.
- PostgreSQL remains live authority; the independent IRA remains authoritative for acknowledged history/checkpoints/anchors. A single sequence number, timestamp, LSN, PG watermark, or async outbox archive does not prove completeness.
- The DEC-08 shared-runtime compromise limitation and practical isolated-tenant-cell boundaries remain. Shared cluster/host/operator/backup/Vault-administrator/ingress trust domains are not contained unless separately separated and tested. A shared-cluster physical backup that cannot prove each database's exact identity/position/event inventory is ineligible for that database.
- No secret material or signing private key is included in backup metadata, anchors, reconciliation reports, or logs. No numeric RPO/RTO/retention value is invented here.

## 1. Identity and authority model

| Identity | Contract |
|---|---|
| `ledger_id` | Immutable IRA ledger identity from [17](17_RECOVERY_DATABASE_CONTRACT.md) §3. Events, checkpoints, anchors, and receipts bind this ID. A restored/forked ledger with the same ID must preserve acknowledged history or fail closed. |
| IRA checkpoint-signing authority | Asymmetric signing private key/custody outside PostgreSQL and ordinary runtime; verification public keys pinned through an independent trust configuration. Public verification does not grant append authority. |
| `database_system_id` | Immutable UUID registered for one PostgreSQL database lineage before authentication. Bound with PostgreSQL `system_identifier`, immutable database identity/metadata (database name/OID or protected database UUID), server major version, and configuration/profile identifiers in protected/audit metadata. A new database/cluster receives a new ID. A physical clone/restore retains the ID only to restore that exact anchored lineage; it may not be used as a new independent authority/lineage or register a duplicate ID with different history. |
| `backup_id` / attempt ID | Immutable UUID for one candidate backup artifact; each retry/replacement has a new backup ID unless it is byte-for-byte the same completed artifact. `recovery_run_id` is a new UUID for every restore attempt. Neither is reused. |
| Physical backup/restore identity | Separate high-privilege operator/credential/network scope outside SQL runtime, with access only to its authorized backup set/cluster/cell; distinct from runtime, migrator, Vault admin/operator, and normal application administrators. |
| SQL recovery identity | `udas_recovery` (per-cell where applicable) as in [15](15_DEC08_DATABASE_SECURITY_CONTRACT.md) §5; maintenance-only, no DDL/ownership/raw-key access, uses reviewed recovery procedures/policies, cannot alone reopen traffic. |
| Independent audit/approval authority | Records recovery request, approvals, restore/replay/reopen actions, and sign-off outside PostgreSQL; approved recovery requires durable independent audit evidence, not only PG rows that may roll back. |
| Tenant-cell boundary (isolated profile) | Each tenant database is a separately registered identity with cell-scoped backups/restore credentials/encryption/network where isolation is claimed. Shared physical backups/restore operators that cover several cells remain shared trust domains; if they cannot isolate per-database artifact/restore proof, they are not evidence of tenant-cell backup isolation. |

For a shared PostgreSQL cluster, `system_identifier` can be common while each database has a distinct `database_system_id`, database identity, event history, and anchor. Restore verification requires both cluster/system lineage fields and exact database identity to match. A database restored onto another host/instance is still the same logical lineage only when all anchored identity fields, timeline history, and WAL manifest match; a fresh/new database cannot adopt an old ID or anchor.

## 2. Eligible backup and signed anchor contract

### 2.1 Eligible backup definition

An **eligible backup** is a physical PostgreSQL base backup plus the complete, verified WAL/timeline archive needed to restore that database exactly to its anchored consistent recovery position `L_end`, plus the exact critical-event/gate inventory visible at that position, plus a durable signed IRA anchor binding all of them. Logical dumps or backups lacking a verifiable transaction-commit-to-WAL/LSN mapping and exact inventory are **not eligible** under this M1 contract unless a separately approved mechanism proves equivalent properties.

A backup is not eligible merely because backup files exist, a base backup completed, or IRA records exist at some time. The anchor must be durably signed/acknowledged before the backup is marked eligible. A failed/partial/superseded backup is never eligible or used as a fallback without a new valid anchor.

### 2.2 Backup barrier and consistent critical-event cut

Generating metadata does not authorize using a backup. Before anchoring, the backup process must establish a **consistent critical-event cut** at `L_end`:

1. Allocate immutable `backup_id`; record database identity, tool/version/config, artifact/encryption metadata, and intended retention metadata in the trusted backup system.
2. Obtain a signed IRA barrier/checkpoint at a durable ledger cutoff `S_B`, serialized with IRA append ordering. This pins the ledger epoch/history and prevents truncation/expiry of records/checkpoints needed for the backup while it is being created. No PostgreSQL row lock is held during the IRA call.
3. Create the physical base backup and archive/verify the complete WAL/timeline chain from base-backup start `L_start` to the consistent end `L_end`, capturing the backup manifest and exact mapping of committed transactions to WAL/LSN. Do not apply WAL beyond `L_end` as part of this backup's restore proof.
4. Establish the exact cut at `L_end`: no unresolved `pending`/`state_committed` gate or partially committed critical transition may be treated as a completed event in the backup. The backup mechanism must either wait/resolve current gates and prevent a critical gate/state cut during the metadata boundary (for example a short coordinated backup barrier that does not hold DB locks across external calls), or declare the backup ineligible. It must not freeze authorization into an unsafe stale state; reads/unlimited non-critical activity may continue where safe, while critical transitions are serialized by the barrier.
5. For every critical event whose committed state is visible at `L_end`, verify a matching durable intent and commit-association record with exact event digest and PG transaction identity/LSN/outbox digest; every finalized/aborted gate represented must match its terminal record. If any event is missing/mismatched/unassociated, the backup is ineligible and must be retried rather than anchored with a guessed inventory.
6. Build the exact **included-event inventory manifest**: ordered mapping of each included critical event UUID/digest, event type/scope/target references, IRA intent/association sequence/record hashes, PostgreSQL transaction identity/commit LSN/outbox digest, and terminal gate state. Compute a canonical inventory digest/root over this exact set and a matching PG transaction-metadata mapping digest. Do not infer completeness from a maximum sequence number: includes and later events may be allocated out of PG commit order.
7. Submit the anchor request to the IRA. The IRA verifies the manifest/inventory against its records/checkpoints, verifies no missing/mismatched association or terminal conflict, and durably creates/acknowledges a signed anchor under §2.4. Only then mark the backup eligible.

If the backup/IRA/checkpoint/identity mapping cannot produce this proof, the backup remains ineligible. A temporary IRA unavailability stops anchor/eligibility completion; it does not authorize a weaker local watermark.

### 2.3 Timeline, WAL, and recovery position

The backup/WAL manifest records at minimum:

- base-backup start and consistent end LSNs (`L_start`, `L_end`), start/end timeline ID, timeline history file/digest, and the base backup manifest;
- exact WAL segment/object identities and digests covering the required range through `L_end`, archive identity/location/version, compression/encryption metadata, retention/deletion state, and proof of no gap/corruption;
- PostgreSQL `system_identifier`, database identity, server major version/build/config digest, data directory/tablespace mapping and manifest digest, and any extension/schema migration identifiers needed to reproduce the exact catalog;
- backup tool/version/command/config digest and verification results, without secrets.

Restore targets **exactly `L_end`** on the anchored timeline and verifies consistency there. WAL beyond `L_end` is not replayed into the restored database during the anchored restore; later state is reconciled from IRA events under this contract. An operator who needs a later recovery point must create/verify another eligible anchored backup/recovery position. Timeline switch/history or WAL divergence inconsistent with the backup manifest makes the backup ineligible or the restore invalid.

### 2.4 Signed backup anchor contents

The IRA-signed anchor binds at least:

| Field group | Required contents |
|---|---|
| Anchor/ledger identity | `anchor_id` UUID, protocol/version, `ledger_id`, `database_system_id`, barrier/checkpoint reference (`S_B`, checkpoint seq/hash, ledger signing-key ID/proof), `created_at_ms`, retention/eligibility deadline, unique anchor sequence/receipt. |
| Database identity | PostgreSQL `system_identifier`, database identity/name/OID/protected UUID, major version/build, schema/migration manifest digest, database/system configuration identity. |
| Backup identity/artifact | `backup_id`, manifest/artifact digest, backup tool/version/config digest, base start/end LSNs, timeline ID/history digest, base backup manifest digest, encryption/key-reference metadata (no key material), artifact access scope. |
| WAL/PITR proof | Exact WAL object/segment IDs/digests covering through `L_end`, archive identity, deletion/retention state, verification result, and no-gap proof. |
| Critical-event inventory | Exact included event UUIDs/digests, types/scopes/targets, IRA intent/association record seq/hashes, PG transaction/XID/commit LSN/outbox digest, terminal gate state, inventory count/digest/root, PG commit-metadata mapping digest, and manifest reference. |
| Checkpoint/signature | Signed anchor body digest, IRA checkpoint/covered-sequence proof and hash, `signing_key_id`/algorithm/signature, and chain linkage to the signed ledger history. |

The anchor is immutable and independently signed; a mutable database/outbox field cannot substitute. Retention must keep the anchor, required checkpoints/ledger records/signing verification keys, WAL, base backup, and manifest valid for the entire period the backup remains eligible. A backup becomes ineligible **before** any required ledger/checkpoint/anchor/key/WAL retention expires. Legal hold suspends applicable deletion; deleting records without proof no restorable backup depends on them violates eligibility.

## 3. Restore verification, missing-event detection, and replay

### 3.1 Isolation and verification sequence

Traffic/auth must be stopped and the restore executed in an isolated environment with runtime app access/network/ingress/Vault runtime capability disabled or unreachable. Restore follows this fail-closed sequence:

1. **R0 isolate and bind run:** allocate immutable `recovery_run_id`; create/enforce external maintenance and system recovery-deny gate; disable runtime/control/tenant connections and normal Vault workload access; enable only separately authorized restore/recovery identities; record start/approval/audit events.
2. **R1 verify artifacts and identity:** verify backup artifact authenticity/digests/encryption access, manifest, `backup_id`, `database_system_id`, PostgreSQL `system_identifier`, database identity, version, timeline history, and archive object IDs/retention. Any mismatch stops.
3. **R2 restore to exact anchor:** restore base backup + verified WAL on the anchored timeline, stop exactly at `L_end`, verify consistency/checksums, and verify all database/schema/role/RLS artifacts match the approved migration/schema manifest from DEC-08. Applying unverified WAL beyond `L_end` or attaching production ingress is forbidden.
4. **R3 verify IRA and anchor:** using the independent pinned public trust set, verify ledger ID/sequence continuity/hash chain/checkpoints/signatures/key validity/rotation intervals, anchor signature, anchor hash, all included fields, retention through current verified signed head `S_H`, and absence of gaps/forks/expiry. A sequence/checkpoint without signature/chain/retention proof is insufficient.
5. **R4 compare exact event inventory:** derive the restored database's actual critical-event/gate/association/outbox inventory and transaction commit positions from PostgreSQL itself, not from a trusted watermark. Compare it with the signed anchor inventory and IRA commit associations. All included events/terminal gates must match; detect and classify missing, extra, mismatched, duplicate, digest-conflicting, unassociated, or ineligible records.
6. **R5 determine later/aborted/unresolved transitions:** classify IRA records through the verified `S_H`:
   - terminal commit associations already represented in the anchored inventory are no-ops;
   - terminal commit associations committed after `L_end`/not represented are replay candidates;
   - terminal aborts have no state effect and must not correspond to a committed mutation in PG;
   - any still-open intent/gate/unresolved transition blocks reopening and must be completed/aborted through the protocol or kept denied under incident handling.
7. **R6 replay:** apply all required later committed events idempotently in the safe order of §3.3 under recovery-only authority, recording durable applied-event/recovery-run records and independent recovery audit. A partial/failed replay leaves isolation/gates active; never skip an event to make progress.
8. **R7 reconcile and validate:** perform all reconciliation in §4 and validate schema/RLS/roles/invariants, provider/logical registry consistency, finite-use counts, and open/terminal gates. Produce the recovery report.
9. **R8 approve/sign off/reopen:** verify two-person approval/fresh MFA and independent audit, obtain scoped sign-off, record the recovery/reopen critical event/gate protocol, clear the system/tenant maintenance gate only through authorized recovery/system action, then release ingress/runtime access. Any failure leaves traffic blocked and escalates.

### 3.2 Missing-event and inventory failure detection

Restore stops (and affected/all traffic remains blocked) on any of:

- missing/invalid/expired anchor, checkpoint, signature, signing-key interval, ledger checkpoint chain/root/retention, or ledger `ledger_id` mismatch/sequence gap/fork/regression;
- missing/extra/changed/superseded WAL object, timeline history/position mismatch, wrong PostgreSQL/database system identity or version, corrupt artifact, or restore stopping at a different LSN;
- a critical event in the anchor inventory absent from restored PG/outbox/gates or with changed digest/target/scope/association/LSN/transaction evidence;
- a critical PG state event/outbox/gate visible at `L_end` not in the signed inventory or lacking matching intent/association/terminal evidence;
- a commit association stating the event committed at/before `L_end` although restored PG lacks it, or a PG state showing an effect whose event was durably aborted or absent;
- conflicting event ID/digest/terminal record, duplicate/ambiguous association, unsupported/corrupt gate state, or any unresolved gate/transition that cannot be safely resolved;
- inability to derive exact finite-use count/order or reconcile keys/provider/credentials/tenant/application/policy/RLS state.

Missing/corrupt/unverifiable history means no authentication: select another eligible backup with valid proof or perform a separately authorized controlled rebuild from trusted sources. Broad key retirement/bulk credential invalidation is a possible emergency mitigation only when separately authorized/audited; it does not prove individual revocation completeness and does not bypass recovery sign-off.

### 3.3 Idempotent event replay and ordering

- Replay only events whose terminal commit association and inventory status are verified. Never create a new event ID for an already-acknowledged event and never invent state from an intent-only or conflicting record.
- Order by target/resource dependencies and the transition ordering serialized by gate locks (ascending IRA intent sequence for same-target serialized transitions). Independent target events may commute. For each event, under recovery locks, check current expected prior state/version/epoch/count and existing applied-event marker. If already represented, verify consistency and no-op. If preconditions fail, stop/quarantine rather than skip, overwrite, or draft a duplicate.
- Every applied event is keyed durably by `(event_id, event_digest)` with `recovery_run_id` and audit/outbox evidence. A crash/retry rechecks the marker/state and applies at most once. A different digest for the same event ID is an integrity failure.
- Replay rules by transition type:
  - **Deny-increasing/lifecycle-restricting transitions** (revocation, suspension, disablement, retirement, policy restriction, consumption/finite-use increment): apply exact state change once while replaying; never resurrect or lower a deny/counter.
  - **Issuance/secret-creating transitions:** never mint a credential/token, derive a verifier/secret, or fabricate missing credential material from IRA history. If the credential/verifier state is absent because issuance occurred after the backup, keep it absent/denied and record it as invalidated/requiring fresh authorized issuance with a new event. Do not make an old token valid or return a new token from recovery.
  - **Activation/reactivation/policy relaxation/key activation/rotation:** apply only if all immutable target/key metadata, verified preconditions, and current authority/provider reconciliation permit it; otherwise keep affected scope denied/blocked. Never adopt an arbitrary provider key or re-enable a retired key.
  - **Aborted transitions:** no state effect; verify restored state agrees. A committed effect for an aborted event is an integrity failure.
  - **Unresolved/pending transitions:** preserve/reconstruct denial for covered targets; require protocol completion/abort before reopening. Do not auto-expire the gate during restore.

A partial replay interrupted at any point remains in recovery isolation with the recovery maintenance gate active. The next run verifies what was applied before continuing, uses the same event IDs/digests, and does not reapply finite-use increments or re-create credentials.

### 3.4 Repeated restores

Each restore attempt has a new `recovery_run_id` and starts in a fresh/clean isolated restored environment or is verified to be reset to the exact backup baseline before replay; a partially recovered database is not silently promoted. Repeating the same eligible backup with the same verified `S_H` must produce the same reconciled logical state and no-op on already represented events; no logical transition/increment/credential is duplicated. A prior failed run's records are preserved for audit and are not treated as proof of success. If a previously restored database is to become the source of a new backup, it must first complete reconciliation/sign-off and then go through the normal eligible backup/anchor process with proper authority.

## 4. Reconciliation requirements

Reconciliation runs offline under recovery/control identities separate from runtime; provider interactions use read-only metadata/readback and never retrieve raw key material. Readiness requires all applicable domains consistent and evidenced:

| Domain | Required comparison/action | Failure behavior |
|---|---|---|
| Logical key registry vs Vault physical state | Compare immutable key ID/purpose/scope/provider reference/native version/lifecycle/epoch and exact physical key existence/configuration/version for each registered key. Verify unique active per purpose/scope; retired logical state wins even if provider key remains enabled; missing/extra/disabled/version-mismatched keys identified; no provider auto-adoption or remapping. Provider metadata/readback only through approved recovery/control identity. | Keep affected key/scope operations denied (or all auth if global/integrity uncertain) until authorized reconciliation; never fall back/adopt a provider key or use a retired key. |
| Credentials/verifiers | Match credential identity, tenant/application, policy binding, immutable key ID/version/scope, verifier state, expiry, revocation/suspension/reactivation/consumption and lifecycle rules; absent post-backup secret-bearing credentials are not recreated. | Affected credential denied; unresolved/conflicting identity or binding blocks affected scope. |
| Finite-use counters | Derive exact usage from anchored inventory plus replayed commit events; ensure current count is exact/never lower than the highest committed count and never resets/lowers to authorize more uses; over-limit/ambiguous/duplicate mismatch is integrity failure. | Deny affected credential/use; never silently convert to unlimited or reset count. |
| Tenant/application state and scope | Verify tenant/application status (enabled/disabled/reactivated), relationships, immutable application/scope bindings, installation/migration state, and admin/control scope references. | Block affected tenant/application (or broader if relationship integrity uncertain). |
| Security policies and versions | Verify immutable policy versions/snapshots/scope and application to credentials; apply replay according to policy transition type; detect missing/unrecognized versions and bindings. | Block affected credentials/policy scope until restored/authorized. |
| Gates/pending transitions | Inventory every gate/target; verify terminal state/evidence; no unresolved `pending`/`state_committed` gate for a path to reopen; reconstruct/make explicit any missing denial gate from authoritative evidence; system maintenance gate still denies. | Remain isolated/denied; complete/abort through protocol or escalate. |
| Database schema, roles, RLS, privileges | Verify migrations/schema/function/trigger allowlist, table/partition forced RLS, policies, role attributes/memberships/ownership/grants, `SECURITY DEFINER` allowlist/search_path, and system-schema isolation against the approved DEC-08/migration manifest. Restored roles/RLS are not trusted merely because backup restored them. | Any deviation or disabled/weakened control blocks reopen; do not patch around authorization in traffic. |
| Audit/outbox/applied-event state | Verify immutable event/outbox records, applied-event markers, recovery actions/approvals, and anchor/checkpoint references; no secrets; preserve evidence and retention/legal hold. | Missing/corrupt/conflicting audit evidence blocks sign-off/reopen; escalate. |

Reconciliation report/evidence includes identities, backup/anchor/ledger/checkpoint IDs, timeline/WAL manifest digest, restored `L_end`, exact inventory comparison/root, replay manifest (applied/no-op/aborted/unresolved), all domain comparison results, finite-use counter derivation, provider reconciliation metadata (no secrets), schema/RLS/role catalog diffs, validation results, software/tool versions, approvals/sign-off/audit receipts, and unresolved limitations. The report is immutable/retained with the recovery audit.

## 5. Operational recovery, authorization, break-glass, and escalation

### 5.1 Roles, isolation, and approvals

- **Restore isolation:** no production database connection/ingress/auth/issuance/Vault workload path during restore; separate restore network/host/credentials where required. Runtime/control and migration credentials are disabled or absent; only maintenance/recovery/approval/audit paths operate. A database service start does not itself enable traffic.
- **Separate identities:** physical restore/backup operator, SQL `udas_recovery`, independent IRA operator/signing authority, system administrator, migrator, runtime, tenant control, Vault administrator, approvers, and auditor are distinct. No single identity combines restore authorization, restore execution, validation, and sign-off. Recovery credentials are time-bound, disabled outside maintenance where feasible, backed up/escrowed securely, and audited.
- **Two-person approval and fresh MFA:** sensitive restore/replay/reopen and any break-glass use require two distinct authorized human approvers, neither approving their own request, with fresh MFA/step-up (exact factors/session/role policy per DEC-13/14) and explicit confirmation bound to `recovery_run_id`, `backup_id`, `database_system_id`, target scope/anchor/checkpoint, requested action, and expiry. Approvals are one-use/scope-limited; a single or stale/reused/mismatched approval cannot restore or reopen. Application layer is not a substitute for DB role isolation; compromised runtime remains outside this boundary.
- **Independent recovery audit:** recovery requests, approvals, identity activation, restore/replay/reconciliation actions, validation results, sign-off, reopen, and break-glass use are durably recorded in an independent audit/IRA channel outside PG and ordinary runtime, with timestamps/actor/target/result and no secrets. If independent audit/acknowledgement is unavailable, sensitive restore/reopen actions and traffic cannot proceed; remain isolated and escalate.
- **Validation/sign-off before reopen:** a named authorized validator/security authority and required approvers review the complete recovery report and all §4 checks, sign off for the specific run/backup/scope, and the system records sign-off. Reopen is itself a critical recovery event following [17](17_RECOVERY_DATABASE_CONTRACT.md): record/associate/finalize under system/recovery authority, clear the maintenance gate via controlled procedure, then release network/ingress/runtime access last. Any failure at reopening keeps traffic off.

### 5.2 Break-glass procedure

A sealed emergency credential/identity (`udas_breakglass`, separate from recovery/runtime/migrator/sysadmin/Vault admin) may be activated only for an approved incident with:

- two-person authorization where available and fresh MFA/step-up (or the explicitly approved emergency approval procedure under DEC-13/14), incident ID, exact scope/commands, time limit, and independent alert/audit;
- minimal temporary capability, no routine login, no standing ownership/membership, no access to raw keys, no authority to disable RLS/roles, fabricate evidence, modify immutable history, or approve itself;
- strict prohibition on bypassing missing anchor/checkpoint/sequence evidence, unresolved gates, reconciliation, validation, or sign-off; break-glass may assist isolated recovery tasks but cannot open traffic or bypass evidence;
- mandatory independent audit recording, post-use revocation/rotation of any exposed credential, and post-incident security review. Failure to obtain independent audit blocks the action except a separately approved documented life-safety/business-continuity procedure that must still not reopen traffic on unverifiable history;
- if emergency broad key retirement/bulk credential invalidation is chosen as an availability/security mitigation, it is separately authorized/audited, follows the critical-transition protocol where applicable, is documented as not proving individual revocation completeness, and does not waive restore validation/sign-off.

### 5.3 Failures and escalation

Any failed verification, missing/conflicting evidence, invalid signature/chain, unavailable IRA/ledger, provider/registry mismatch, incomplete replay, schema/RLS/role drift, unsatisfied approval/audit, or attempted early reopen triggers:

1. keep traffic/authentication isolated and gates denied;
2. preserve/quarantine evidence and prevent secret-bearing logs;
3. revoke/rotate any compromised restoration credential/session or break-glass access;
4. notify independent incident/security/operations owners and the IRA/trust authority with sanitized scope/impact;
5. choose only an approved path: obtain verified history/keys and retry bounded steps for the same run/event IDs, select a different eligible anchored backup, or perform a separately authorized controlled rebuild; never auto-fallback to a weaker/incomplete backup;
6. record all decisions/actions in independent recovery audit and require fresh validation/sign-off before any reopen.

If the history cannot be verified, authentication remains off. Broad invalidation is an emergency mitigation, not a substitute for integrity evidence. Shared-profile/isolated-profile residual trust-domain compromise is reported honestly; recovery does not convert shared infrastructure into an isolated trust root.

## 6. RPO, RTO, retention, and measurement obligations

No numeric RPO, RTO, backup interval, WAL archive delay, approval SLA, or retention duration is set by this document. Operators/owners must select and record them from measured evidence, with at least:

- **RPO model:** acknowledge the contract that no completed critical event is lost in a supported recovery; measure delivery/acknowledgement failure rates, critical-transition latency, maximum unresolved-gate duration, and any emergency-invalidation branch. Separately measure and document non-critical PostgreSQL write loss between eligible backups/archives; never state zero RPO for all PG data.
- **Retention/eligibility:** record retention for base backups, WAL, anchors, checkpoint/ledger records, signing-key verification material/trust records, recovery reports, and independent audit. Ensure each backup/WAL chain becomes ineligible before any dependency expires and delete only with legal-hold/policy evidence that no eligible backup relies on it. Include cross-references for anchor/checkpoint chain retention and key rotation.
- **RTO stages:** measure actual durations for detection, traffic isolation, approval/step-up, backup selection, artifact/WAL restore, anchor/ledger verification, inventory comparison, replay, domain reconciliation, validation/sign-off, and reopen. Record failures/retries/queueing and volume/data-size dependence; set per-deployment targets with margin only after drills, not inferred theoretical times.
- **Drill evidence:** run the proposed tests in [18](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), including failure injection at every stage, stale backup after revocation/retirement/rotation/disable/policy/consumption/finite-use, missing/expired/tampered history, partial/repeated restore, MFA/dual approval, break-glass, early reopen attempts, and isolated-cell backup/restore scope. Evidence must be sanitized and independently reviewed. None of these drills has been executed for this contract.

## 7. Readiness boundary and remaining blockers

**Finalized logically:** exact identity/backup/timeline/WAL/anchor binding, backup eligibility and critical-event cut, signed-anchor contents, restore isolation/verification sequence, exact inventory comparison and missing-event detection, idempotent replay/reconciliation rules, repeated restore, two-person/MFA/audit/sign-off/reopen, break-glass boundaries, escalation, and RPO/RTO measurement obligations. This is precise enough to design schema, backup manifests, IRA anchor/receipt APIs, recovery procedures, and test fixtures for review.

**Not authorized/implemented:** no actual IRA service/release, durable append/checkpoint/signing-key custody/rotation/HA/DR, executable gate/schema/migration/role/RLS SQL, physical backup/WAL archival tooling or provably exact manifest/cut, real PostgreSQL or restore isolation environment, approved approval/MFA/session implementation, pinned provider recovery reconciliation deployment, numeric retention/RPO/RTO/backup cadence, or executed test evidence exists in this repository. Remaining dependencies include DEC-10 idempotency binding, DEC-13/14 admin authorization/MFA/recovery roles, DEC-15 audit/outbox retention/capacity, DEC-17 release trust where applicable, DEC-05/06/07 pinned Vault/registry implementation, and DEC-08 executable controls. Every property/test remains proposed and unexecuted; no ADR/finding status or production-readiness claim changes.
