# UDAS M1.5 — Recovery Database Contract

**Date:** 2026-12-26  
**Status:** Finalized at the logical architecture-contract level for the owner-approved DEC-09/DEC-16 direction in [06_FINAL_RECOVERY_ARCHITECTURE.md](06_FINAL_RECOVERY_ARCHITECTURE.md) and [07_RECOVERY_DECISION_RECORD.md](07_RECOVERY_DECISION_RECORD.md). It specifies the IRA event protocol, PostgreSQL pending-deny gates, transaction boundaries, and the critical-transition protocol precisely enough to design schema and interfaces for review. It is **not** executable DDL, an implemented IRA, deployed infrastructure, operational procedure approval, or validation evidence. No ADR status, finding verdict, or readiness status is changed.

**Companion contracts:** [Failure Matrix and Proposed Tests](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md); [Backup, WAL, Restore and Operational Contract](19_BACKUP_WAL_RESTORE_CONTRACT.md); [DEC-08 Database Security Contract](15_DEC08_DATABASE_SECURITY_CONTRACT.md). Related selected decisions: [DEC-04 scope](10_DEC04_KEY_SCOPE_DECISION.md), [DEC-05 provider](11_DEC05_PROVIDER_DECISION.md), [DEC-06 operation mode](12_DEC06_OPERATION_MODE_DECISION.md), and [DEC-07 registry authority](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md).

**Hard boundaries retained:**

- PostgreSQL is authoritative for live credential, policy, and logical key-registry state. The dedicated self-hosted Independent Recovery Authority (IRA) is authoritative for acknowledged critical-event history, monotonic sequencing, signed checkpoints, and signed backup anchors. Neither authority alone authorizes authentication or restore completion.
- The IRA records runtime assertions faithfully; it does not establish that a compromised shared runtime's assertion is true. The DEC-08 shared-profile Level 2 limitation remains. A compromised runtime authorized to call permitted Vault HMAC operations can still forge requests/responses; gate and ledger integrity do not remove that trust-boundary limitation.
- No acknowledged critical event may be lost during a supported recovery procedure. This is not a zero-RPO claim for all PostgreSQL data. Numeric retention, availability, and RTO/RPO targets are deployment/owner values, not inferred here.
- No bearer/app secret, raw key, HMAC input, HMAC tag, provider credential, session token, or recovery private signing key enters the event envelope, PostgreSQL event metadata, or IRA records.

## 1. Logical authorities and records

| Authority/record | Authoritative for | Not authoritative for |
|---|---|---|
| PostgreSQL primary | Live state, constrained transitions, serialized target locks, durable pending-deny gates, transactional audit/outbox, and atomic state mutation | Proving completeness after its own rollback or superuser/restore rewrite |
| IRA | Durable immutable append history, global record sequence, event UUID/digest uniqueness, phase records, hash-linked history, signed checkpoints, signed backup anchors, and retained recovery history | Deciding whether live runtime state is currently authorized, executing Vault operations, or proving runtime assertions are truthful |
| Vault Transit | Physical key existence/configuration and execution/valid output of permitted HMAC operations | Logical lifecycle/scope authority, credential/use-counter validity, or authorization when PostgreSQL/IRA denies |

Every critical logical transition has one immutable `event_id` (UUID), one canonical event envelope/digest, and at most one terminal IRA record (`commit_association` or `abort`). Its PostgreSQL gate has one stable `gate_id`, bound to the same `event_id`, digest, and logical targets. Physical request retries reuse the same records and IDs; they never create a second logical transition.

## 2. IRA event envelope and canonical serialization

### 2.1 Envelope

The protocol version is `udas.recovery.v1`. The immutable envelope has these required fields; event-specific payloads may add only fields registered for that event type in the frozen protocol schema:

| Field | Contract |
|---|---|
| `protocol_version` | Exact literal `udas.recovery.v1`. Unknown/missing versions are rejected. |
| `event_id` | Canonical lowercase hyphenated UUID assigned once at transition creation; globally unique within the bound ledger/authority and never reused or reallocated. |
| `ledger_id` | Immutable UUID of the IRA ledger/authority instance that owns this event history. The same `event_id` in a different ledger is a conflict, not a second event. |
| `database_system_id` | Immutable UUID registered for the affected PostgreSQL database system identity; binds the event to the exact database lineage. |
| `event_type` | Registered immutable event type from §2.2. Unknown types fail closed. |
| `scope` | Explicit `{type, tenant_id?, application_id?, key_id?, credential_id?}` matching the event type. Non-applicable fields are absent (not `null`); scope shape is validated. Tenant-owned events require non-null tenant identity; global/system events require an explicit system purpose/scope. |
| `targets` | Ordered list of one or more logical targets with resource type and immutable UUID/reference (`tenant`, `application`, `credential`, `key_scope`, `key`, `system`). Every affected authorization path is covered. No wildcard/untyped target is permitted. |
| `operation_ref` | Non-secret opaque operation/transition binding used to map retries to this event. Exact API idempotency-key canonicalization remains DEC-10 work; the durable binding is created before the gate commit. |
| `actor_ref` | Non-secret authenticated actor/principal reference or service identity (no session token or secret). May be absent only for an authorized internal recovery event whose audit record identifies the approvers/run separately. |
| `created_at_ms` | Integer Unix epoch milliseconds UTC fixed when the event is created; preserved on every retry. Not a freshness/authorization timestamp by itself. |
| `payload` | Event-specific immutable, non-secret payload sufficient to verify and safely reconcile the transition. It contains expected prior state/version/epoch/count and intended operation/post-state identifiers, not credentials/keys/tokens/tags. |
| `payload_digest` | SHA-256 of the canonical `payload` object with domain separation (§2.3). |

`event_digest` is the SHA-256 digest of the complete canonical envelope with `payload_digest` included and with domain separation. It is stored in PostgreSQL/outbox and in the IRA; any mismatch is an integrity failure. Transport metadata (attempt number, retry time, trace/request header, TLS peer, receipt signature wrapper) is outside the canonical event envelope and does not change the digest.

### 2.2 Critical event types and coverage

The initial registry must cover at least:

- `credential.issue`, `credential.revoke`, `credential.suspend`, `credential.reactivate`, `credential.consume` (including every successful increment affecting a finite maximum-use policy).
- `tenant.disable`, `tenant.reactivate`.
- `application.disable`, `application.reactivate`.
- `key.activate`, `key.rotate`, `key.retire`, and any standalone security-relevant registry-epoch/state change.
- `policy.security_change` affecting authorization of existing/new credentials.
- `recovery.restore`, `recovery.replay_apply`, `recovery.reopen`, and other recovery/checkpoint actions that can affect authorization or restoration eligibility.

`credential.consume` is required when a successful use increment can affect a finite-use maximum; it cannot be omitted, sampled, or treated as non-critical accounting. Unlimited-use counters that cannot influence authorization may remain PostgreSQL-only accounting when no gate/recovery condition depends on them. `credential.issue` and other event payloads never contain the bearer token, app secret, verifier tag, or raw key material; recovery must not mint or derive a secret from an event record.

If a future module adds an authorization-relevant transition whose rollback could restore previously denied auth or change finite-use eligibility, it must register a critical event type and target/gate coverage before being enabled. An unregistered type or unsupported transition is blocked.

### 2.3 Canonical serialization and digest

Canonical serialization is deterministic and single-profile so the same bytes/digest are computed by runtime, PostgreSQL/outbox verification, and IRA:

1. Encode the JSON value using RFC 8785 JSON Canonicalization Scheme (JCS) as UTF-8 with no BOM and no insignificant whitespace.
2. Restrict values to objects, arrays, strings, booleans, `null`, and exact integers in the interoperable range `[-(2^53-1), 2^53-1]`. Floats, exponents, NaN/Infinity, duplicate object keys, lone surrogates, invalid UTF-8, and non-JSON values are rejected. Decimal strings are used for values outside that range (notably large sequence identifiers in receipts).
3. UUIDs use lowercase canonical 8-4-4-4-12 hyphenated text. Event types and enum values are lowercase fixed strings. Timestamps are integer UTC milliseconds. Digests are lowercase 64-character hex. Absent optional fields are omitted, never `null`; arrays preserve their registered order.
4. The event schema is closed: unknown fields, missing required fields, wrong scope shape, or unregistered payload fields are rejected rather than ignored.

Digest domains prevent cross-use:

- `payload_digest = SHA-256("udas-recovery-payload-v1\n" || canonical_bytes(payload))`.
- `event_digest = SHA-256("udas-recovery-event-v1\n" || canonical_bytes(envelope))`.

The protocol schema must freeze one known-answer serialization/digest vector per event type and a duplicate/whitespace/key-order/Unicode corpus before implementation acceptance. Digest integrity proves byte identity/integrity, not that the event's assertion is truthful.

## 3. IRA records, sequencing, hash chain, checkpoints, and receipts

### 3.1 Immutable record kinds and global sequence

The IRA assigns a strictly increasing, gapless positive integer `seq` per `ledger_id`, beginning at 1, to each accepted immutable record. Allocation is atomic and durable with append; acknowledged sequences are never reused, reset, or reassigned after a restart/restore. A recovered authority that would reset/reuse or diverge from the acknowledged history fails closed. Records are:

| Record kind | Unique logical rule | Required content |
|---|---|---|
| `intent` | At most one per `(ledger_id,event_id)` and must match the one `event_digest`. | Canonical event envelope and `event_digest`. |
| `commit_association` | Terminal record; at most one per event and mutually exclusive with `abort`. Requires an existing matching intent. | `event_digest`, intent `seq`/record hash, PostgreSQL `database_system_id`, committed transaction identity/LSN/outbox or state-mutation digest, and exact phase evidence. Must not be appended for a rolled-back/nonexistent PG commit. |
| `abort` | Terminal record; at most one per event and mutually exclusive with `commit_association`. Requires an existing matching intent and proof that no committed state mutation of this event exists. | `event_digest`, intent `seq`/record hash, reason category, and non-secret authorization/reconciliation evidence. |

No later record edits or deletes an earlier record. A logical event may stop with an `intent` and no terminal record while unresolved; it may not have both terminal records. Recovery/replay actions that change state are themselves critical events and use the same three-record protocol.

Record hashing is domain-separated and chains each record to its predecessor:

`record_body = {protocol_version, ledger_id, seq, record_kind, event_id, event_digest, phase_data, previous_record_hash}`

- `previous_record_hash` is the fixed genesis digest for `seq = 1`, otherwise the immediately preceding record's `record_hash`.
- `record_hash = SHA-256("udas-recovery-record-v1\n" || canonical_bytes(record_body))`.
- `record_hash` for sequence `N` is committed/persisted before any record `N+1` can be acknowledged. A gap, duplicate sequence, changed predecessor, or rehashed differing history is an integrity failure.

Global sequence is allocation/acceptance order, not PostgreSQL commit order across unrelated resources. Events touching the same target are serialized by PostgreSQL gates; independent events can be replayed commutatively. Recovery never infers completeness from a single high-water mark alone ([19](19_BACKUP_WAL_RESTORE_CONTRACT.md)).

### 3.2 Checkpoints and signed receipts

The IRA maintains checkpoints that bind the complete record history through a sequence. A checkpoint body contains:

- `ledger_id`, `checkpoint_seq` (strictly increasing positive integer), and `covered_seq`;
- `chain_head_hash` (the `record_hash` at `covered_seq`, or the genesis value when empty);
- `event_root`, the RFC 6962-style Merkle tree hash over all `record_hash` leaves `1..covered_seq` with domain-separated leaf/node hashing and the exact leaf count;
- `previous_checkpoint_hash`, the digest of the previous signed checkpoint body (fixed genesis for the first), and `checkpoint_hash = SHA-256("udas-recovery-checkpoint-v1\n" || canonical_bytes(checkpoint_body))`;
- `created_at_ms`, `signing_key_id`, `signature_algorithm`, and `signature`.

The signature is produced by the IRA checkpoint-signing authority over `checkpoint_hash` (or an equivalent domain-separated canonical body defined and test-vectored with the protocol schema). The private signing key is never available to PostgreSQL or UDAS runtime/control operations. Verification uses the independently pinned public trust set and must check signature validity, allowed signing-key state at creation/coverage, `checkpoint_seq`/hash continuity, `covered_seq`/chain head, Merkle root/inclusion/consistency proof, ledger ID, and retention.

An append acknowledgement is durable only after a signed checkpoint covers the record's `seq`. Checkpoint batching is allowed only if the signed checkpoint covering a record is durably created before returning its receipt. A receipt contains at least `ledger_id`, `record_kind`, `event_id`, `event_digest`/phase digest, `seq`, `record_hash`, `checkpoint_seq`, `checkpoint_hash`, and the signed checkpoint or verifiable receipt signature. PostgreSQL/gate finalization must verify a matching authenticated receipt; caller-asserted numbers or unsigned JSON are not evidence.

### 3.3 Signature verification and signing-key rotation

- Supported signature algorithms and key sizes are frozen in the protocol profile; verification rejects unknown/unconfigured algorithms, malformed signatures, and keys not authorized in the pinned independent trust configuration.
- The trust configuration is controlled/backed up outside PostgreSQL and ordinary runtime. Each signing key has an immutable `signing_key_id`, public key, algorithm, activation authority/evidence, and state (`active`, `verify_only`, `retired`). At most one key is active for issuing new checkpoints at a time.
- Rotation is an independently audited authority action recorded in the signed checkpoint/trust history. New checkpoints use only the new active key. The old key moves to `verify_only` and remains acceptable only for checkpoints created before its rotation/revocation boundary and within retention; it can never sign new checkpoints again.
- Existing signed checkpoints are never re-signed, overwritten, or replaced. Rollback to an older checkpoint/key state, an untrusted key, a signature by a verify-only/retired key outside its valid interval, or a break in checkpoint sequence/hash continuity fails closed.
- Emergency signing-key revocation blocks new acknowledgements if no valid replacement is available; historical recovery acceptance requires a valid checkpoint/key interval and chain through the verified head. Key rotation/revocation itself follows independent authorization/audit and must not be executable by UDAS runtime or PostgreSQL roles.

### 3.4 Duplicate submission, idempotent acknowledgement, and conflicts

- The idempotency key for a phase record is `(ledger_id, event_id, record_kind)` with canonical content fixed by `event_digest` plus canonical phase bytes. A byte-equivalent duplicate returns the original persisted record's exact `seq`, `record_hash`, checkpoint, and receipt. It never allocates a new sequence or changes history.
- Same `event_id` with a different `event_digest`, different immutable payload, different ledger binding, or a different duplicate phase digest is an integrity conflict. The IRA preserves the original record, rejects the conflicting write, flags/quarantines the event/affected scope, and records sanitized incident evidence.
- `commit_association` and `abort` are mutually exclusive for an event. A second/different terminal record is a conflict and blocks completion/reconciliation; it is never resolved by "latest wins."
- Association/abort submitted before a matching acknowledged intent is rejected without allocating a sequence (no speculative phase record). The caller must reconcile/retry the same intent; a legitimate association after an intent-ack loss is accepted once the intent exists.
- Physical retries of association use the exact same phase content/digest. A changed PG transaction/LSN or different association content for the same event is a conflict, not a replacement.
- Two distinct events may be submitted in any arrival order; their global sequences reflect durable acceptance order. They do not borrow each other's IDs/effects. Same-target ordering is enforced by PostgreSQL serialization/gates, and restore replay verifies expected prior state rather than assuming global sequence equals business order.

### 3.5 Retry, timeout, and indeterminate outcomes

- A timeout, connection loss, unknown 5xx, or lost acknowledgement is **indeterminate**, never failure and never success. The operation remains gated/denied. The caller queries/retries the same phase with the same canonical bytes and event ID within bounded retry/deadline policy; it never starts a second transition, allocates a second event ID, or selects a fallback provider/ledger.
- A definitive schema/digest/conflict rejection or integrity failure is terminal for that submission and requires reconciliation/security escalation; blind retry is prohibited. A transient unavailability/timeout retries with bounded backoff; deadline exhaustion is reported as sanitized unavailable/pending, not completion.
- If an append may have committed while its receipt was lost, retry/query returns the original receipt by event ID/phase. If PG state may have committed while its result/receipt was lost, the gate remains denied and recovery reconciles by event ID before any retry of state mutation. An ambiguous outcome is never inferred from one side alone.

## 4. PostgreSQL pending-deny gates

### 4.1 Ownership, identifiers, relations, and privileges

A gate is durable PostgreSQL coordination metadata bound to a logical transition, **not** a credential/key lifecycle status. Logically the schema needs:

- `gate` / transition record: immutable `gate_id` UUID, `event_id` UUID (unique per logical transition), `database_system_id`, canonical `event_digest`, `event_type`, `operation_ref`, scope, `created_at_ms`, and controlled lifecycle state (`pending`, `state_committed`, `finalized`, or `aborted`).
- One or more immutable `gate_target` rows per gate: target type (`credential`, `application`, `tenant`, `key_scope`, `key`, `system`), immutable target UUID/reference, and tenant/application ownership columns for RLS/constraint qualification. A gate cannot exist without a target. Multi-target transitions (for example rotation involving old/new key rows) share the same gate/event and list every target.
- Immutable phase-evidence rows/columns recording verifiable IRA intent/association/abort receipt references (ledger/seq/checkpoint/record digest), PostgreSQL committed transaction identity/LSN/outbox reference for `state_committed`, and finalization/abort authorization/audit references. Application-supplied boolean "done" fields are forbidden as evidence.
- An operation/transition binding from the authenticated operation/idempotency reference to `event_id`/`gate_id`, created in the same committed gate transaction so retries after a lost response resolve the original event.

Logical ownership is the schema/migration/owner role. Tenant gates/evidence have forced RLS and tenant-qualified columns; system gates/evidence live in `udas_system` with system/recovery RLS. Ordinary runtime/control roles receive **no direct INSERT/UPDATE/DELETE** on gate tables and cannot change status/evidence. They may execute only reviewed, scope-limited transition procedures (or use a controlled transition service) for gates they are authorized to create/advance/finalize; these procedures enforce locks, expected state, canonical event/evidence verification, and target ownership. System/recovery procedures are separate, unavailable to runtime/control, and audited. A compromised shared runtime can still submit false authorized operations under the DEC-08 Level 2 limitation; privileges must still prevent arbitrary direct gate fabrication/clearing and cross-scope/system manipulation.

### 4.2 Gate scope and applicability

All applicable gates must be resolved before authorization. A target/ancestor gate denies as follows, and a pending/unrecognized/corrupt state is never ignored:

| Gate target | Blocks while unresolved | Creation/clearing authority |
|---|---|---|
| `credential` | Verification/use/consumption and revoke/suspend/reactivate/rotation of that exact credential; no issuance/use success for it. | Authorized credential operation/recovery for that credential; finalization only after protocol evidence. |
| `application` | Application authentication/authorization, credential issuance/verification/use for that application, application-scoped key transitions, and application disable/reactivate. | Tenant/application control operation or recovery; not sibling tenant/app roles. |
| `tenant` | All tenant authentication, issuance, verification/use, credential/app/key/policy changes and tenant disable/reactivate in that tenant. | Authorized tenant/system operation or recovery; tenant scope only. |
| `key_scope` | Issuance selecting an active key for that purpose/scope and verification/use of credentials bound to keys in that scope; key activation/rotation/retirement in that scope. | Authorized key/system controller or recovery; key registry lock. |
| `key` | Any issuance/verification/use referencing that exact key ID and lifecycle/epoch changes on it. | Authorized key/system controller or recovery; key-registry row lock only for retirement. |
| `system` | Global/system key registration/lifecycle, system policy/control actions, database recovery/reopen/restore system operations. Global maintenance/restore also relies on isolated maintenance/network and disabled runtime access as specified in [19](19_BACKUP_WAL_RESTORE_CONTRACT.md). | System-key controller/system authority or separate recovery identity with approvals; never a tenant runtime/control role. |

Creation checks for an overlapping unresolved ancestor/descendant or same-target gate fail closed: the new operation is rejected/retried rather than stacking conflicting transitions. Same `event_id`/digest resumes the existing gate; it never creates another. Multiple benign gates are not used as a bypass or idempotency substitute.

### 4.3 Gate lifecycle and clearing rules

1. **`pending`:** Created/committed in Step 1 with target(s), canonical event digest, operation binding, and audit; immediately denies. No target lifecycle/state mutation from the transition is yet visible.
2. **`state_committed`:** Reached only in Step 3 after the state mutation, credential/verifier/key/tenant/app/policy change, and audit/outbox were committed atomically while the gate remained active. Records committed PG transaction/LSN and verified intent receipt. Still denies.
3. **`finalized` (terminal):** Reached only in Step 5 by the controlled finalizer after locking/checking targets, proving the `state_committed` mutation matches the event/digest, verifying the durable IRA `commit_association` receipt for the same event/intent/PG commit, and confirming no abort/conflict. The state effect is now eligible for normal authorization reporting. Gate evidence is retained; a finalized record is not deleted.
4. **`aborted` (terminal):** Allowed only before `state_committed`, after verifying no committed state mutation exists for the event and appending/verifying a durable terminal `abort` record with the same event ID/digest. State is unchanged; the prior gate stops denying only after PG records the abort evidence atomically. A gate after `state_committed` cannot be aborted or deleted; it must be reconciled/finalized or remain denied under incident handling with a separate authorized compensating transition if needed.

No timer, HTTP cancellation, process exit, connection close, or provider timeout clears or expires a gate. Missing/corrupt evidence, conflicting terminal records, failed receipt verification, unknown status/target, or inability to prove state => remain denied/quarantine.

### 4.4 Enforcement under serialization locks

- Every authorization-relevant transaction locks the applicable target row/guard under the approved global order and checks all gates covering that target/ancestor plus system recovery/maintenance readiness. Gate creation acquires the same target/guard lock before inserting the gate, so a check cannot race past a committed gate. Gate rows are not a new arbitrary lock class; multi-target transitions lock target rows/guards in the approved order: application/tenant authentication-state rows when applicable → key-registry/key-scope rows by immutable UUID → credential rows by UUID → idempotency rows by scoped key → audit/outbox/counters. Credential-only operations never take key locks; key retirement does not lock/fan out to credentials.
- A precheck before expensive/provider work may reject early, but the final check under the target lock is mandatory. A Vault result or cached state never bypasses a gate. No authentication decision is made from a stale replica or positive cache; authoritative gate/state checks occur in the transaction that commits acceptance or use.
- Covered paths include issuance, credential verification/use/consumption, every finite-use increment, revoke/suspend/reactivate, tenant/application disable/reactivate, key activation/rotation/retirement/epoch change, security-policy change, system/global operations, recovery replay/reopen, and any path that could roll back denied auth. A view/function/RPC path that authorizes or mutates protected state must perform the same check under the same locks; no `security_invoker` view or allowlisted privileged function may bypass gates.
- A missing/unreadable gate lookup due to error, permission/RLS anomaly, unknown schema, or integrity mismatch denies with a sanitized operational error. Startup/readiness and migration checks verify gate schema/privileges/RLS/triggers and fail closed if disabled.

### 4.5 Gate persistence and recovery after crashes

Committed gate rows survive process and PostgreSQL crash/restart; ordinary startup never removes them. Recovery workers scan unresolved gates under separate recovery/system identity in maintenance mode, reconcile by `event_id`/digest with PostgreSQL and IRA, and resume the next legal phase or terminal abort using the same IDs. They never guess a winner, fabricate a receipt, or clear a gate by timeout. A PG restore that omits a gate but retains/persists a later committed critical action is detected as a missing/inconsistent event during restore; replay must reconstruct the gate/terminal state or keep traffic blocked ([19](19_BACKUP_WAL_RESTORE_CONTRACT.md)). An orphan gate not resolvable from either authority remains denied and is escalated.

## 5. Critical transition protocol and transaction boundaries

No external network call—Vault, IRA, DNS, wait/sleep, or retry—occurs while a PostgreSQL transaction/row lock is held. Candidate Vault HMAC work may occur before Step 1 or outside all locks where a flow permits; its result is only a candidate and is revalidated at Step 3/5. A failed provider call never mutates logical state.

| Step | Transaction/lock boundary | Required action | Required evidence | Gate/outcome |
|---|---|---|---|---|
| 1 | Short PG transaction; lock target(s)/guards in approved order | Authenticate/authorize operation; resolve or allocate stable event ID/digest and operation binding (reuse existing if retry); validate registered payload and scope; reject overlapping unresolved gate/conflict; insert pending gate + targets + audit. Commit. | Canonical event envelope/digest, gate ID/targets, operation binding, audit. | On commit, gate `pending` and denies. No state mutation visible. If commit fails/rolls back, no gate/event is accepted; no IRA call is made. |
| 2 | No PG transaction/locks | Submit immutable `intent` to IRA; require durable signed receipt/checkpoint covering `seq`. Retry/query same event/digest on timeout. | Signed intent receipt/checkpoint. | Gate remains `pending`. Timeout/unavailability = indeterminate/denied; never success or abort. |
| 3 | New short PG transaction; reacquire target locks in approved order | Verify existing gate `pending` and matching event/digest; revalidate current authorization, expected prior state/version/epoch/usage/policy, key/provider mapping and gates; apply transition state mutation + immutable audit/outbox (with event ID/digest/intent seq); record gate `state_committed` evidence in same transaction. Commit. | Verified intent receipt, committed PG tx ID/LSN/outbox ref, gate transition/evidence. | Gate remains `state_committed` and denies. If fails/rolls back, no state/outbox mutation; resume Step 3 or abort per §5.1. |
| 4 | No PG transaction/locks | Submit `commit_association` binding event/digest/intent seq to exact committed PG transaction identity/LSN/outbox digest; require durable signed receipt/checkpoint. Retry/query same association on timeout. | Signed association receipt/checkpoint. | Gate still denies. Never apply PG effect a second time. Do not append association for a failed/rolled-back PG tx. |
| 5 | Short PG transaction; lock same target(s) in approved order | Verify gate `state_committed`, matching committed state/outbox, verified IRA association receipt and matching sequence/digest/PG commit evidence, no abort/conflict; mark gate `finalized` and record operation completion/audit atomically. Commit. | Association receipt/checkpoint, state/outbox equality check, finalized gate record. | Only now is the transition eligible/complete. Before this commit, any crash/timeout leaves gate denying. |
| 6 | After Step 1–5 commits | Report success/disclose a newly issued token if applicable. On retry/lost response resolve completed operation by operation binding/event ID; never rerun the transition or issue a second credential. | Completion record/API idempotency outcome. | Completion is reported only after Step 5 commit. Issuance never re-discloses a persisted plaintext token because no token is stored; recovery must not mint one. |

Exact implementation of step procedures, signature verification in PostgreSQL/controlled service, timeouts, and retry counts must be approved and tested; their absence keeps the protocol proposed. A clock/timestamp is never proof of completion.

### 5.1 Abort and indeterminate recovery rules

- **Before Step 1 commit:** no accepted transition/gate/event; caller receives failure/unknown for the request and retries the same API operation under its selected idempotency contract. No IRA record exists.
- **After Step 1 commit, before Step 3 state commit:** gate remains `pending`/denied. An authorized abort must append/verify a durable IRA `abort` terminal record for the same event/digest (if no commit association exists), then in a locked PG transaction mark gate `aborted` with that evidence and audit. If an intent/association might exist, reconcile by event ID before abort.
- **After Step 3 commit (`state_committed`):** no abort/deletion. The committed state/outbox is durable. Recovery must obtain/verify the commit association and finalize, or keep the gate/quarantine active under incident handling. A later compensating authorization transition uses its own new event ID and gate; it does not erase evidence or resurrect an old operation.
- **Lost response after Step 5:** transition is committed/finalized. Retry returns the completed outcome by stable binding; no new event/state effect is created. For issuance, the plaintext token cannot be re-recovered from storage and is not re-minted; the operator/client follows the approved lost-issuance response procedure.
- **Ambiguity, conflict, or unavailable authority:** preserve gate denial/evidence, return sanitized indeterminate/unavailable outcome, escalate/reconcile. Never choose success by one authority's acknowledgement, delete a gate, or reuse an event ID for a different payload/state.

## 6. Integration with existing decisions and blockers

- **DEC-04/07:** Event scope/targets carry immutable key ID/purpose/scope and exact provider mapping references; the final Step 3/5 key-row/epoch/gate fence preserves no positive cache and provider calls outside locks. Key retirement locks key rows only and never fans out to credential rows.
- **DEC-08:** Gate tables, procedures, RLS, identity separation, and durable evidence follow [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md): runtime/control cannot directly mutate gates; system gates live in `udas_system`; recovery/system roles remain separate. Shared-profile runtime compromise limitation remains.
- **DEC-09/16:** This document is the detailed protocol supplement to [06_FINAL_RECOVERY_ARCHITECTURE.md](06_FINAL_RECOVERY_ARCHITECTURE.md); [19](19_BACKUP_WAL_RESTORE_CONTRACT.md) defines anchors, restore/replay, reconciliation, approvals, and no-traffic-before-sign-off. [18](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) defines all fault/timeout behavior and proposed tests.
- **Remaining blockers:** real IRA service/release/storage/signing-key custody/conformance, executable schema/migrations/gate procedures/role-grant/RLS SQL, exact receipt verification mechanism, pinned PostgreSQL and backup/WAL tooling, real restore/network isolation, DEC-10 idempotency binding, DEC-13/14 admin approvals/MFA, DEC-15 audit sink/capacity/retention, DEC-17 release trust where applicable, deployment-specific numeric retention/RTO/RPO targets, and execution/review of every proposed test. All security properties here are proposed and untested; no ADR or finding status changes.
