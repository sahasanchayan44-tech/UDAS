# 05 — Independent Recovery Ledger Architecture

**Status:** Options and recommendation proposed; owner decision required. No zero-RPO claim is made.

> **Historical recovery alternatives superseded at direction level (2026-12-25):** Owner-approved DEC-09/DEC-16 direction is the dedicated independent self-hosted recovery authority and offline reconciliation contract in [M1.5 Final Recovery Architecture](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). Preserve the options below as decision history, but do not use their older async-export/pending-deny sequence as normative. The current sequence is durable deny gate → IRA intent → PostgreSQL commit/outbox → IRA commit association → gate finalization. Operational and implementation specifics remain blockers.
>
> **Later logical contract finalization (2026-12-26):** The exact event/canonical-digest/sequence/checkpoint/signature/rotation protocol, pending-deny gate and six-stage transition rules are in [17_RECOVERY_DATABASE_CONTRACT.md](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), failure behavior and proposed tests in [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and backup/WAL/restore/reconciliation/sign-off/measurement contract in [19_BACKUP_WAL_RESTORE_CONTRACT.md](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). The alternatives below remain historical decision options, not active competing architecture; real IRA deployment, executable schema/gate procedures, tooling, numeric retention/RTO/RPO values, and tests remain open/unexecuted.

## Security objective

Prevent a PostgreSQL backup/PITR rollback from reactivating a credential or key version after a security-critical revocation/retirement has been accepted. Recovery records are separate from ordinary async audit export. A restore is not available unless the system proves the required event history is complete for the restore point.

## Design options

| Design | Completeness / acknowledgement | Failure behavior / replay | Anti-rollback | RPO / RTO | Complexity and residuals |
|---|---|---|---|---|---|
| 1. Asynchronous external append-only ledger from PG outbox | Durable only after exporter acknowledgement. PG commit may precede ledger persistence; cannot prove that an unexported event existed unless a separately persisted high-watermark covers it. | At-least-once, event UUID dedup; if ledger unavailable, backlog accumulates; restore blocked unless external checkpoint proves backlog completeness. | Signed/hash-linked checkpoints plus sequence continuity, but a sequence stored only in PG can roll back; external watermark needed. | RPO is maximum acknowledged export lag only if bounded and measurable; otherwise unknown. RTO includes replay/verification. | Lowest service-path latency; fails strongest “never revive” objective during unacknowledged gap. |
| 2. Synchronously acknowledged external durable event store | Security event gets stable ID and durable external acknowledgement before system reports operation accepted. To protect DB rollback, acknowledgement must precede PG final commit or be coupled to a completeness watermark. | Duplicate writes deduplicated by event ID; outage denies/holds revocation/retirement operations or leaves them pending and fail-closed. Recovery replays acknowledged events. | External store monotonic sequence and authenticated checkpoint outside PG backups/runtime DB role. | For the specific acknowledged security events, no event acknowledged by the authority should be lost; this is not zero RPO for other DB changes. RTO depends on ledger/provider recovery. | Requires online external dependency and careful cross-system ordering; a PG failure after ledger ack can create conservative extra revocation. |
| 3. Independent recovery authority with monotonic checkpoints | Authority owns append sequence and durable checkpoint; PG event rows/outbox include last acknowledged sequence. Checkpoint must prove expected security-event range independent of PG. | Authority unavailable => no revocation/retirement completion and no restore. Replay is idempotent and uses stable event IDs; missing sequence blocks. | Monotonic checkpoint signed/attested by independent authority; checkpoint stored off-host and cannot be rolled back by PG admin/runtime. | RPO can be zero for security events only if DB state transition is not considered committed/acknowledged before authority durable intent and checkpoint. Otherwise explicitly bounded and restore remains blocked during gap. RTO includes authority reconciliation. | Strongest proof model and clearest restore gate; highest protocol/ops burden; authority compromise can forge its own history. |

## Recommended proposal: write-ahead independent security-event authority

Recommend Option 3 for revocation and key retirement, implemented using a synchronous durable append service/storage with monotonic checkpoint semantics. Keep ordinary audit export asynchronous and separate. This is a proposal; the owner must select the actual service, trust boundary, custody, latency and availability trade-off.

### Proposed operation protocol

1. Verify actor authorization and create a canonical event ID and intent payload (target, tenant, event type, reason/actor reference, timestamp, operation ID). Do not include bearer secret, app secret or HMAC input.
2. Mark target locally revoking / retiring in PostgreSQL and commit that deny state. Verification rejects pending states. For key versions, registry state is pending retirement and final verify rejects it. This makes live operation fail-closed.
3. Append the intent to independent authority; require durable acknowledgement with monotonic sequence/checkpoint and integrity proof. No success response before acknowledgement.
4. Finalize PostgreSQL state (revoked/retired) with audit/outbox, referencing the authority sequence and event ID. If this fails, target remains pending/denied. A recovery process replays the durable intent idempotently.
5. If authority is unavailable, leave target pending and deny use; return operational failure. Do not roll back to active in a way that could permit use after an acknowledged intent.

This is not a distributed atomic transaction. The safe asymmetry is conservative: an acknowledged intent may cause revocation even if the corresponding final DB commit failed. It may reduce availability but must not restore validity. Exact pending state, retry, actor response and retry semantics require implementation design and owner approval.

Verification needs a defined way to see pending state. In the proposal, pending status is committed in PostgreSQL before external append, and any crash before that commit means the operation was not accepted. Once ledger ack exists, PostgreSQL pending state already denies. If PostgreSQL then rolls back/restores before the pending update, the external ledger event is replayed before traffic. Ledger acknowledgement is part of reporting revocation success. This protects acknowledged security operations, not all database writes. RPO is not described as zero for general database state.

## Checkpoint and integrity requirements

- Global monotonically increasing sequence or equivalent non-rollbackable authority ordering.
- Durable event ID uniqueness and target-scoped idempotency.
- Authenticated checkpoint over sequence range and digest/root, with key custody outside UDAS runtime/PG role.
- Explicit checkpoint query after restore, including last acknowledged sequence and completeness proof.
- Retention long enough to cover oldest restorable DB backup/PITR and compliance period; retention value owner-selected.
- Export and replay preserve order where relevant; duplicated event IDs are harmless; gaps or invalid proof halt.
- Independent observer alerts if append latency, backlog, checkpoint age, or authority unavailability exceeds selected thresholds.

## Restore procedure requirements

1. Enter maintenance before connecting restored DB to public traffic.
2. Restore PostgreSQL and WAL; record target LSN/time.
3. Query independent authority for signed/verified high-watermark applicable to that restore point.
4. Validate integrity, continuity, retention coverage and target IDs; replay later revocation/retirement/disable intents idempotently.
5. Reconcile provider key registry/native versions and ensure no retired key becomes eligible.
6. Run tenant/schema consistency checks and record operator sign-off.
7. Resume only after complete evidence. Unavailable source, missing retention coverage, checkpoint rollback, gap, invalid signature, unknown event or provider mismatch means remain offline.

Emergency branch: broad key retirement or bulk credential invalidation may restore safety at a major availability cost. It does not prove individual revocation completeness and must be separately authorized/audited.

## RPO/RTO options for owner

- **Strict security-event RPO:** no acknowledged revoke/retirement lost; requires write-ahead durable acknowledgement and fail-closed service during authority outage. Does not promise all DB data zero RPO.
- **Bounded RPO:** accept a specified export lag and invalidate affected scope after any restore that may fall within it; owner must quantify maximum exposure and availability cost.
- **Unspecified RPO:** unacceptable for resuming traffic after uncertain restore; remain in maintenance.

No duration is selected here. RTO is operationally measured in a drill, not inferred from this design.

## Required tests and evidence

AT-19 must crash at pending DB commit; before authority append; after durable append/before ack delivery; after ack/before PG finalization; after final commit/before HTTP response; during checkpoint update; and during restore. Tests prove acknowledged intents never disappear, duplicate replay is safe, and all uncertain states block traffic. Need actual authority durability/anti-rollback evidence and restore exercise. Not run.
