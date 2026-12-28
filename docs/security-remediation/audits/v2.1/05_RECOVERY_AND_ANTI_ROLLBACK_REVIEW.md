# Recovery and Anti-Rollback Review

## Assessment

The write-ahead independent authority proposal is substantially safer than asynchronous-only export for revocation and key retirement. Its fail-closed rule is correct: restore must not resume when completeness cannot be proven. It does not yet provide the proof it requires.

### Critical missing relation: database point ↔ authority sequence

The restore procedure asks the authority for a high-watermark “applicable” to a PostgreSQL restore LSN/time. No protocol says how a backup/PITR coordinate is bound to that sequence outside PostgreSQL. If the sequence anchor is stored only in a snapshot or database table, rollback can erase it. If operators use the current authority high-watermark and replay everything, replaying all events may be safe only if retention includes the system’s complete lifetime and all event semantics are idempotent; that alternative is not specified and has substantial retention/availability costs.

A minimal architecture must define: immutable backup identity and WAL range; authenticated authority checkpoint captured/associated with that backup; races between checkpoint capture, WAL archival and independent event append; PITR interval selection; replay lower/upper bounds; retention for all restorable points; and the fail-closed response when a point cannot be mapped. See V2.1-NEW-001.

## Acknowledgement semantics

The proposed sequence commits a local pending/deny state, appends intent externally, then finalizes local state. This avoids a successful response before external acknowledgement, but has notable cases:

- Crash after pending commit/before append: live credential is denied though no ledger event exists. Recovery needs a durable reconciliation worker to identify pending rows and retry safely.
- External append succeeds/ack response is lost: retry must deduplicate by event ID and return the same authoritative sequence, not append a semantically duplicate event.
- Ledger ack succeeds/PG finalization fails: local state stays pending and denied; restore must replay intent and finalize idempotently.
- PG restore predates pending state but ledger has intent: replay must identify target and tenant without relying on rows that do not yet exist in the restored DB; unknown target cannot be silently ignored.
- Ledger unavailable: new revocation/retirement cannot complete; existing verification may continue except already-pending/local-retired targets. The broad availability impact and whether an emergency broad kill switch exists are owner decisions.

The document says source unavailability means no restore, which is appropriate. It needs an exact reconciliation state machine and authenticated checkpoint/anchor protocol.

## Key and backup consistency

A PostgreSQL restore and Vault restore can expose different native key versions. A registry record saying Active/Verify-only may point to a missing/trimmed Vault version; a Vault rollback may remove a later version that credentials reference. The profile correctly says to fail closed, but does not specify how mapping history survives PG rollback or how to distinguish safe key rotation from corrupted metadata. Restore must test both matched and mismatched recovery points.

## Audit vs recovery

Ordinary async audit export is not the recovery authority. At-least-once outbox delivery and dedup do not provide completeness unless a separate source tracks every accepted event and anchors it to database recovery state. The proposal understands this distinction but still needs the mechanism above.

## Required acceptance cases

AT-19 must include (a) backup anchor creation while revocation is pending, (b) WAL archive gap, (c) restore to points before/after external append/ack/final commit, (d) lost ack replay, (e) ledger retention expiry, (f) checkpoint rollback/tamper, (g) unknown target on old DB, (h) Vault/PG mismatch, and (i) no anchor. Expected outcome for every uncertainty is maintenance mode. Evidence must include authority-side durable receipt, independently verified checkpoint, exact restored LSN and replay set, not merely DB rows. No such evidence exists.
