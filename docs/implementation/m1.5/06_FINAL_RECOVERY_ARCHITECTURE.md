# UDAS M1.5 Final Recovery Architecture

**Status:** Normative architecture direction for M1.5, based on owner-approved DEC-04, DEC-09 and DEC-16 directions supplied 2026-12-25. **Later decision update (2026-12-26):** DEC-05 provider, DEC-06 operation mode, and DEC-07 key-registry authority/lifecycle/epoch directions are selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); no Vault release/conformance, schema, migration, or implementation evidence exists. **Later logical contract update (2026-12-26):** the exact IRA event/checkpoint protocol, pending-deny gate contract, six-stage transition rules, failure matrix, and backup/WAL/restore/operational contract are finalized at the logical level in [17_RECOVERY_DATABASE_CONTRACT.md](17_RECOVERY_DATABASE_CONTRACT.md), [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19_BACKUP_WAL_RESTORE_CONTRACT.md](19_BACKUP_WAL_RESTORE_CONTRACT.md). Those contracts refine this architecture direction; executable schema/DDL/gate procedures, real IRA deployment/custody, backup/WAL/restore tooling, environments, numeric retention/RTO/RPO values, and all proposed tests remain open and unexecuted. Historical text below referring to DEC-05/06/07 as unresolved records the 2025-12-25 state. This document does not change ADR status and is not implementation or operational evidence.

## 1. Security objective and guarantees

PostgreSQL remains the authoritative live state store. A dedicated self-hosted Independent Recovery Authority (IRA) is authoritative for acknowledged security-event history, monotonic event sequencing, and backup/recovery anchors. It is outside the UDAS application runtime, PostgreSQL, runtime DB credentials, runtime administrative credentials, PG backup/restore credentials, and ordinary application operators.

The supported recovery objective is: **no acknowledged critical security event is lost during a supported recovery procedure**. This applies to the event classes in §3 and only when the independent authority acknowledgement and the associated PostgreSQL transition have completed according to §4. This is not zero RPO for all PostgreSQL data and is not a claim against compromise of all independent infrastructure administrators/trust domains.

The IRA must be separately identified, stored, administered, backed up, and recovered. Its append identity cannot update or delete previously acknowledged records or checkpoints. Checkpoint signing keys are not held by PostgreSQL or ordinary UDAS runtime. Prefer a separate host or independently controlled infrastructure trust domain. A separate process/database on the same host under the same host administrator is not evidence of independence.

The IRA protects acknowledged history from silent rewrite/deletion by the compromised UDAS runtime. The runtime may still submit a false event through an authorized append interface if compromised; ledger integrity proves the submitted history and its ordering, not the truth of runtime assertions. No claim is made against simultaneous compromise of the IRA, its signing authority, all independent operators, and UDAS.

Ordinary audit export and the IRA are distinct. PostgreSQL audit/outbox records are transactionally coupled to local state changes and exported at least once. The outbox does not replace the IRA, since both state and outbox can be rolled back together.

## 2. Recovery authority and event records

The IRA deployment architecture must define:

- Independent service identity and narrowly scoped append/query/checkpoint APIs.
- Durable storage and persistence behavior, including acknowledged-write semantics.
- Separate administrative identities and access logging.
- Separate backup, archival, restore, and recovery credentials.
- Retention and legal-hold controls independent of PostgreSQL.
- Checkpoint-signing authority and key custody outside PG and ordinary UDAS runtime.
- Monitoring for authority health, append/ack lag, checkpoint age, retention, sequence gaps, and tamper/integrity failures.

Each logical security event has a stable globally unique event UUID, tenant/resource identifiers, event type, canonical payload and digest, operation/idempotency ID, request/actor reference where available, and timestamps. Never include bearer/app secrets, raw key material, HMAC input, or provider credentials. Retries submit the same event UUID and byte-equivalent canonical payload. Duplicate ID with a different payload digest is an integrity failure.

The append-only authority assigns monotonically increasing ledger sequence numbers. Intent, commit-association, and abort records are immutable records associated with the same event UUID; their physical appends may be retried, but each logical phase has one idempotent effect. A later record never edits an earlier acknowledged record.

The authority maintains a hash-linked event/checkpoint history and authenticated, signed checkpoints over ledger identity, sequence/head, previous checkpoint hash, event root/digest, and creation time. The signing private key is unavailable to PG and ordinary UDAS runtime. Restore verifies signatures, chain continuity, sequence continuity, event payload digests, and checkpoint freshness/retention. A UUID without a signed completeness watermark is not proof that all events are present.

## 3. Critical event coverage

The independent durability protocol applies to:

- Credential issuance.
- Credential revocation, suspension, reactivation, and consumption.
- Every successful use increment for a credential whose finite maximum-use policy can be affected by that counter. Losing such an increment must not permit an extra post-restore use.
- Tenant disablement and reactivation.
- Application disablement and reactivation.
- Key activation, retirement, rotation, and registry epoch changes.
- Security-relevant policy changes, including changes that can alter authorization of existing credentials.
- Recovery/checkpoint/restore actions.
- Any future transition whose rollback could restore previously denied authentication.

For unlimited-use credentials, a usage counter that does not influence authorization may be treated as non-security accounting state; its rollback cannot be used to claim preservation of a finite-use policy. Credential consumption remains critical. The exact event classification must be kept synchronized when future protocol modules add state.

Every PG-local state mutation and corresponding immutable audit/outbox event still commit atomically. The IRA acknowledgement is a second authority, not a substitute for the PostgreSQL transaction.

## 4. One transition protocol: deny gate, intent, PG commit, association, finalize

This protocol reconciles v2.1's pending-deny requirement with v2.2's intent → PostgreSQL commit → ledger commit-association sequence. It is one protocol; no operation is complete based on one authority's acknowledgement alone.

The transition gate is durable PostgreSQL coordination metadata bound to the target resource and event UUID. It is an overlay, not a new credential lifecycle status. Final authentication decisions must check the applicable gate under the resource's serialization lock. The schema representation is an M1.5 implementation detail, but it must be transactionally visible, tenant-scoped, and impossible to bypass in verification.

1. **Prepare and gate.** Authorize the operation; create the stable event UUID and canonical payload. In a short PG transaction, acquire target locks in the global order, recheck current state, and persist a pending transition gate. The target's prior stored lifecycle value is not yet presented as the new completed value. A pending gate denies authentication/issuance/use affected by that transition. Commit the gate. If this PG commit fails, do not contact the IRA or report success.
2. **Append intent.** Outside all PG locks, append the intent with the same event UUID/payload to the IRA. Require durable acknowledgement and sequence/checkpoint receipt. If unavailable or timed out, treat the outcome as indeterminate, retain the gate, and reconcile by the same event UUID. A pending gate remains denied.
3. **Commit PG state.** In a new short PG transaction, take the approved locks, verify that the gate/event still matches, recheck current lifecycle/policy/key/usage predicates and expiry, apply the requested state or bounded-use increment, and insert audit/outbox records with the event UUID, intent sequence, digest, and transaction reference. Keep the transition gate present. Commit. Do not hold PG locks while calling the IRA or Vault.
4. **Append commit association.** Outside PG locks, append an immutable IRA association for the event UUID and intent sequence, binding the PG transaction identity/commit metadata and event digest. Require durable acknowledgement. A timeout is indeterminate; query/retry by the same ID. If PG final commit failed, no commit association may be asserted; append an explicit terminal abort association only after confirming/reconciling PG state. Conflicting or ambiguous records block the operation and recovery.
5. **Finalize gate and report.** In a final PG transaction, lock the target using the same global order, verify the committed PG event and matching IRA association receipt, then remove/finalize the gate. For deny transitions, target state remains denied. For activation/reactivation, effect becomes eligible only after the gate is finalized. For bounded use, count/consumption is already committed and only now may success be returned. The operation is complete only after this final PG commit.

The pending gate prevents a verification from bypassing an unresolved transition. Credential verification and usage finalization recheck gates under the credential row lock. Key transitions are gated on the key registry row; final verification checks that row/gate. Tenant/application transitions are gated on their corresponding auth-state row. A transition touching multiple resource classes locks all target rows in global order. Credential-only operations do not lock keys; key retirement never locks/fans out to credential rows.

### Failure and retry states

| Failure point | Required behavior |
|---|---|
| Gate transaction fails | No IRA event, no state mutation, no success. |
| Gate committed, intent not acknowledged | Keep the target denied. Retry/query same event UUID. Do not report completion. An authorized abort must itself be durably recorded before gate removal. |
| Intent acknowledged, PG state transaction fails | Keep the target denied. Reconcile/retry the same operation. Do not append a commit association for a nonexistent PG event. If the operation is abandoned, append terminal abort and only then clear the gate. |
| PG state/outbox committed, IRA association unavailable | Keep the gate. Operation result is indeterminate and not successful. Retry association by event UUID; do not apply the PG transition twice. |
| IRA association acknowledged, gate-finalization PG commit fails | Keep the gate. Reconciler verifies both authorities and retries finalization. Do not report completion until finalization commits. |
| Final gate commit succeeds but response is lost | Operation is committed. A retry queries/reconciles by event UUID/idempotency identity; it must not repeat the effect. Issuance never re-discloses persisted plaintext token because no token is stored. |
| Duplicate UUID with different digest, contradictory PG/IRA state, or uncertain timeout | Fail closed, preserve evidence, return/record indeterminate operational outcome, and require reconciliation. Never guess that one side won. |

Event handlers are idempotent by event UUID and expected prior state/version. A replayed transition whose event UUID and digest already exist is a no-op after consistency verification. A conflicting payload/state is an integrity failure. Use increments apply once; ledger delivery retries cannot increment twice.

For issuance, the generated token is not persisted. Do not deliver it until gate finalization. If the process loses the response after completion, existing idempotency/API rules apply; the secret is not replayed. Reconciliation must not create a second credential for the same event.

For bounded-use verification, the successful use increment is a critical event and follows this protocol. If the IRA is unavailable or the gate is unresolved, authentication does not return success and the finite-use count does not silently become unlimited. Unlimited-use counters may use PG-only accounting only when they do not affect authorization and no other critical transition/gate is unresolved.

## 5. Lock ordering and key fencing

The owner-approved global lock order is:

1. Application authentication-state rows, when applicable.
2. Key-registry rows, sorted by immutable UUID.
3. Credential rows, sorted by immutable UUID.
4. Idempotency rows, sorted by scoped key.
5. Audit/outbox rows and local counters.

Transition gates are acquired/checked while holding the corresponding target row in this order; they do not introduce an earlier lock class. Key retirement locks the key registry only and does not fan out to credentials. Credential-only suspend/revoke/use operations do not acquire key locks. Provider/Vault calls, IRA calls, network access, sleeps, and ledger waits occur outside PG locks.

HMAC/provider work uses the exact recorded immutable key version outside locks. The final PG verification transaction rechecks key registry identity, permitted logical state, epoch/version binding, and transition gate under the key lock before taking the credential lock and applying use. Retirement and verification serialize on the key row. If retirement commits first, verification cannot complete. If verification's final gated/ledger protocol completes first, it may succeed before retirement. Revocation/suspension and usage serialize on the credential row. No packet-arrival ordering is promised.

The DEC-04 key scope and cross-scope binding direction is recorded in [10_DEC04_KEY_SCOPE_DECISION.md](10_DEC04_KEY_SCOPE_DECISION.md). DEC-05 provider, DEC-06 operation mode, and DEC-07 registry authority/lifecycle/epoch/provider-mismatch behavior are selected in [11](11_DEC05_PROVIDER_DECISION.md), [12](12_DEC06_OPERATION_MODE_DECISION.md), and [13](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), at the architecture-direction scope; no provider conformance/schema/implementation evidence is claimed. This lock/fence contract does not change M1.1 crypto bytes.

## 6. Backup anchors, restore, and replay

An eligible backup is bound to a signed IRA anchor containing:

- Immutable backup ID and database system identity/major version.
- Base-backup start and consistent end LSN, timeline, WAL archive identity/manifest and digest.
- IRA ledger/checkpoint identity and sequence head observed at the barrier.
- A verifiable inventory/root of critical event IDs and commit associations represented in the PG snapshot, including the database commit metadata/LSN mapping needed to distinguish events included from later events.
- Checkpoint signature/hash, retention deadline, and anchor creation identity/time.

Use a signed barrier serialized with IRA event sequencing. The backup is not eligible until the complete WAL manifest and consistent LSN are known and the IRA durably anchors the backup metadata. If the backup provider cannot prove event-commit-to-WAL/LSN mapping or exact event inventory, the backup is ineligible. A simple UUID list or a PG-only watermark is insufficient.

Restore procedure:

1. Enter maintenance; stop authentication and issuance traffic.
2. Restore PG in an isolated environment with network/auth disabled.
3. Verify backup ID, PG system identity/version, timeline, WAL manifest, recovery position, and signed anchor.
4. Verify IRA checkpoint authenticity, hash links, sequence continuity, event digests, and retention through the current signed head.
5. Establish the exact critical-event inventory represented by restored PG at the recovered LSN and compare it with the anchor and IRA commit associations.
6. Identify every later committed critical event not represented in PG. Replay it idempotently in ledger sequence/target-safe order using stable event IDs. Events with missing/contradictory association, or whose PG commit metadata claims they should be in the backup but are absent, are integrity failures.
7. Reconcile credentials, revocations, suspensions/reactivations, tenant/application state, policy versions, key versions/epochs, and bounded-use counters.
8. Verify event sequence continuity/integrity and all database invariants and tenant-qualified relationships.
9. Reconcile logical key registry with provider/Vault physical state using exact key IDs/native versions. Any mismatch or retired-state ambiguity blocks reopening.
10. Produce a recovery report containing backup/anchor IDs, LSN/timeline/WAL evidence, ledger head/checkpoints, event inventory, replayed/no-op IDs, discrepancies, provider reconciliation, invariant results, and tool/version digests.
11. Obtain independent authorized sign-off. Reopen authentication only after all gates pass.

Missing, expired, inconsistent, tampered, incomplete, or unverifiable history means no authentication. Select another eligible backup or perform a controlled rebuild from trusted sources; otherwise remain offline. Broad credential/key invalidation is an emergency mitigation only and is not individual revocation recovery.

## 7. Availability, RPO/RTO, retention, and administrative recovery

When the IRA is unavailable:

- Critical mutations are not reported complete.
- Pending deny gates remain denied.
- Issuance, revoke/suspend/reactivate, tenant/application state changes, key transitions, security-relevant policy changes, consumption, and finite-use increments fail closed or remain pending.
- Verification cannot bypass unresolved gates or key/credential state. Bounded-use policy never degrades to unlimited.
- Timeout is indeterminate until reconciliation by event UUID.
- Read-only inspection/health may continue only when it cannot expose unauthorized tenant data and does not claim state is current beyond the verified PG authority. Diagnostics must not reveal secrets.
- Unbounded reusable verification may continue only when its counter has no authorization effect, PG and key state are trusted/current, no gate or recovery/health barrier exists, and no required event/audit dependency failed. This allowance does not apply to bounded/single-use credentials.
- If recovery completeness is uncertain, all authentication remains stopped.

RPO objective: no acknowledged critical security event is lost during supported recovery. Do not claim zero RPO for all PG data. Operators configure numeric RTO objectives for IRA outage, PG restore, replay, provider reconciliation, and reopening; UDAS does not invent a universal production SLA. Drills measure actual achieved RTO and report stage durations and failures.

Retain critical events, signed checkpoints, anchors, and required integrity material for at least the full restore eligibility window of every associated backup and WAL chain. A backup must become ineligible before its required ledger history expires. Keep sequence continuity and verifiable manifests across archive tiers. Legal hold suspends deletion for applicable records; expired records may be deleted only under the approved retention/deletion policy, with evidence that no restorable backup still depends on them. Retention duration remains an owner/deployer value.

Restore credentials are separate from runtime credentials and disabled outside recovery where operationally possible. Sensitive recovery, anchor override, ledger repair, or traffic reopening requires two distinct authorized approvers and fresh MFA/step-up. Break-glass is separately controlled, narrowly scoped, independently audited, alerted, and followed by credential rotation and review. No break-glass action can bypass missing sequence/checkpoint evidence and reopen traffic. Exact administrator factor/role implementation remains subject to DEC-13/14.

## 8. Ordinary audit and outbox boundary

PG state mutation and immutable audit/outbox event commit atomically. Export remains asynchronous and at-least-once with stable IDs, bounded retries, poison visibility, and no secret data. Outbox delivery is operational audit export; it is not the recovery authority and cannot authorize restore without IRA checkpoint/anchor proof. Class A state events are never silently dropped. Capacity exhaustion denies new required state changes and bounded-use success. DEC-15 still owns sink, capacity, and retention specifics.

## 9. Required evidence

Before claiming implementation correctness, test with real supported PostgreSQL and an independently deployed recovery authority. Inject failures before/after gate commit, intent append/ack, PG transition/outbox commit, commit-association append/ack, gate finalization, response delivery, checkpoint/anchor writes, and restore. Race use against revoke/suspend/key retirement/rotation using independent DB connections. Verify single-use and maximum-use successes never exceed policy, each event UUID has one logical effect, and no success is reported for unresolved transitions.

Restore tests must include stale backup after revoke, key retirement, disablement, policy restriction, consumption, and each bounded-use increment; missing/expired/duplicate/mutated events; ledger and PG outages; signature/chain failure; WAL gaps; backup-anchor mismatch; provider mismatch; pool/role isolation; retry/indeterminate results; and no reactivation before sign-off. Capture PG LSN/transaction evidence, ledger receipts/checkpoints, event inventories, event IDs, outcomes, and stage RTOs. No such evidence is claimed by this document.
