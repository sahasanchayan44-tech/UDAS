# Recovery Checkpoint Protocol

**Proposed; no service/provider selected and no recovery test executed.** This specifies a fail-closed protocol, not an RPO guarantee. The owner must select the independent ledger service, retention and RPO/RTO.

> **Owner direction and reconciliation (2026-12-25):** The intent → PostgreSQL commit/outbox → ledger commit-association core is adopted and refined by the durable pending-deny gate protocol in [M1.5 Final Recovery Architecture](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). This v2.2 text is historical where it omits the pre-intent gate or post-association finalization. Backup anchors bind database system identity, backup identity, timeline, WAL recovery position, and a verifiable corresponding event inventory/ledger sequence; a sequence number alone is not proof of completeness. No deployment or test evidence is implied.
>
> **Later logical contract finalization (2026-12-26):** The exact event envelope/canonical digest/global sequence/hash chain/checkpoint/signing-key rotation/duplicate-conflict-timeout protocol, pending-deny gate scopes/lifecycle/locks, and six-stage transition rules are finalized in [17_RECOVERY_DATABASE_CONTRACT.md](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md); failure behavior and proposed tests in [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md); and backup/WAL/restore/reconciliation/approvals/sign-off/measurement contract in [19_BACKUP_WAL_RESTORE_CONTRACT.md](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). Historical IAL terminology below maps to the independent recovery authority (IRA); real deployment, executable schema/gate procedures, tooling, numeric retention/RTO/RPO values, and all tests remain open/unexecuted.

## Authorities and records

PostgreSQL (PG) is authoritative for live credential state. An independently administered append-only ledger (IAL) is authoritative for durable security-event sequence and backup anchors. PG outbox delivery is at-least-once and uses immutable event UUIDs; IAL deduplicates IDs and assigns monotonically increasing sequence `S`. Each accepted event stores canonical payload digest, event UUID, tenant/key/credential identity, event type, PG transaction identifier and commit metadata. IAL checkpoints sign `(ledger_id, S, prior_checkpoint_hash, event_root, created_at)` using an authority key unavailable to PG/runtime. Signatures, sequence continuity, retention and operator access are independently verified.

Required revocation, suspension, key-state and credential-rotation events use a synchronous dual-ack protocol: append durable intent to IAL, commit corresponding PG transaction and outbox row, then append/ack commit association to IAL before reporting success. If the final acknowledgement is lost, operation result is indeterminate; retry by event UUID and read both authorities. Authorization-changing operations fail closed while this protocol is unavailable. It does not promise zero RPO. Read-only verification may continue only while trusted PG state is current and no recovery/ledger health alarm or required consistency barrier is active; profile/owner availability choice remains open.

## Backup/PITR anchor ordering

1. Allocate immutable backup ID and record PG system identifier, major version, base-backup start LSN, timeline, WAL archive identity and retention deadline.
2. Request IAL barrier `B`. The barrier serializes with event append and returns signed sequence `S_B` plus an event-root/checkpoint digest.
3. Begin/continue backup and capture base backup metadata and exact WAL coverage. The backup is **not restore-eligible** until the final consistent LSN `L_end`, timeline and complete WAL object manifest are known.
4. Request IAL anchor commit binding immutable backup ID, backup metadata digest, `L_start`, `L_end`, timeline/WAL manifest digest, `S_B`, the highest PG-committed event sequence proven present in that backup (`S_PG`), and checkpoint signature/hash. Events concurrent with backup are classified by PG commit LSN: events at or before `L_end` must be present in backup and associated to `S_PG`; later events are replay candidates. A backup tool must provide a verifiable mapping from transaction commit metadata to WAL LSN. If it cannot, the anchor is ambiguous and backup is ineligible.
5. Anchor acknowledgement is durable and signed by IAL before the backup is marked eligible. Keep backup, WAL, anchor and ledger records for mutually compatible retention windows; never retain a backup longer than its validating anchor/history.

## Restore gate and replay

Restore PG into isolated maintenance mode with network/auth disabled. Verify PG system identity, backup ID, timeline and WAL chain against the signed anchor. Verify IAL signature chain, sequence continuity and retention through a signed head `S_H`. Compare restored PG event/outbox state at `L_end` with anchor `S_PG`. Replay exactly IAL events with sequence greater than `S_PG` and not already represented by event UUID; apply idempotently in sequence order. Verify every event through `S_H` is accounted for and recompute state invariants before opening traffic.

- **Missing checkpoint/anchor:** backup ineligible; remain offline. Select another anchored backup or rebuild from a complete retained ledger plus trusted snapshot.
- **Ledger unavailable:** remain offline; no timeout-based assumption of completeness.
- **Backup older than available ledger history:** ineligible because omitted events cannot be excluded; use a newer backup or full rebuild from another trusted source.
- **PG watermark rolled back:** ignore it as authority; derive replay boundary from external signed anchor.
- **Duplicate event:** deduplicate by immutable event UUID and verify payload digest equality; mismatch is integrity failure and offline.
- **Missing event/sequence gap:** quarantine recovery, remain offline, restore ledger continuity from independently verified replicas/backups; never skip.
- **Signature/integrity failure:** revoke restore eligibility, preserve evidence, alert incident response, remain offline.

Recovery completion record contains backup/anchor IDs, exact LSN/timeline/WAL manifest, `S_PG`, `S_H`, replayed/skipped UUID lists, signatures, verification software digest, operator approvals and final invariant report. Authentication resumes only after all checks pass. RPO is the maximum loss window owner accepts for acknowledged operations; this protocol requires security-state acknowledgements before success and does not infer zero RPO for unrelated writes.

## Acceptance

AT-19 injects crashes before/after each IAL and PG acknowledgement and concurrent backup/event boundaries; rollback PG watermark; remove/duplicate/mutate events; expire ledger retention; corrupt checkpoint signature; and partition IAL. Pass requires exact independently derived replay set and zero authentication while evidence is missing or invalid. Evidence: immutable backup metadata, IAL signed receipts, WAL/LSN traces, fault schedule, replay manifest and deny/allow service logs.
