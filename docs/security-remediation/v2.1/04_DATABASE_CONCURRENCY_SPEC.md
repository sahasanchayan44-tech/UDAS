# 04 — PostgreSQL Transaction and Concurrency Specification

**Status:** Proposed; owner must approve timing/retirement semantics. No SQL was executed.

> **Historical lock-order text superseded (2026-12-25):** The owner-approved global order is recorded in [M1.5 Final Recovery Architecture](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md) and [Recovery Decision Record](../../implementation/m1.5/07_RECOVERY_DECISION_RECORD.md): application authentication-state → sorted key-registry UUIDs → sorted credential UUIDs → scoped idempotency → audit/outbox and local counters. This v2.1 document remains historical for traceability; its conflicting order is not normative. Key retirement does not fan out to credential locks; Vault calls occur outside database locks. PostgreSQL concurrency evidence remains required.

## Verification success point and expiry semantics

Define an authenticated verification as successful only if the PostgreSQL transaction commits a guarded credential-use mutation plus required success audit/outbox rows. Before that commit, the service must not return `authenticated=true`. The credential use transaction acquires its row lock before its authoritative time/state decision.

`statement_timestamp()` is the start of the current statement, not a post-lock current-time reading; PostgreSQL documents `clock_timestamp()` as actual current time that changes during statement execution. See [PostgreSQL 16 date/time functions](https://www.postgresql.org/docs/16/functions-datetime.html). Proposed sequence:

```sql
BEGIN ISOLATION LEVEL READ COMMITTED;
SELECT id, tenant_id, application_id, status, use_count, max_uses,
       single_use, expires_at, key_version_id
FROM credentials
WHERE id = $1 AND tenant_id = $2 AND application_id = $3
FOR UPDATE;
-- After the row lock is acquired, acquire key-version row lock in fixed order.
-- Evaluate clock_timestamp() only after all required locks are held.
-- Reject unless active, unexpired, below use bound, not revoked,
-- and key lifecycle state/epoch is allowed.
UPDATE credentials
SET use_count = use_count + 1,
    status = CASE
      WHEN single_use OR (max_uses IS NOT NULL AND use_count + 1 >= max_uses)
      THEN 'consumed' ELSE 'active' END,
    last_used_at = clock_timestamp()
WHERE id = $1
  AND tenant_id = $2
  AND application_id = $3
  AND status = 'active'
  AND (max_uses IS NULL OR use_count < max_uses)
  AND (expires_at IS NULL OR expires_at > $accepted_at)
RETURNING id, status, use_count;
-- insert audit and outbox; COMMIT; only then return success
```

The snippet is architecture pseudocode: the lock read, current time capture, state checks, revocation/key-state recheck and update must be in one transaction. `clock_timestamp()` should be sampled once into `$accepted_at` after locks, not repeatedly in a way that gives contradictory predicate/update values. Exact implementation SQL is deferred to migration/code review; no claim that this snippet is executable as-is.

### Boundary outcomes

| Request / lock / expiry timeline | Result |
|---|---|
| Arrives before expiry; gets all locks and samples DB time strictly before `expires_at`; commit is shortly after expiry | May succeed; authorization decision instant is the post-lock sampled time. Commit is success linearization for use/revocation ordering, but the validity instant is explicitly the sampled decision time. |
| Starts before expiry but waits on credential row until after expiry | Deny after lock; do not rely on statement-start time. |
| Row lock becomes available after expiry | Deny. |
| Acquires all locks and samples at exactly `expires_at` | Deny because valid iff `expires_at > accepted_at`. |
| Acquires locks after expiry | Deny. |
| Samples before expiry, then commit is delayed past expiry | May succeed if transaction commits; this is the deliberate authorization-time semantics. Bound with transaction/lock timeouts. If owner instead requires no commit after expiry, a DB transaction cannot guarantee this under arbitrary commit latency without a stronger serialization/clock contract; owner must choose and specify. |

This separates expiry authorization instant from state mutation commit point. Requests do not succeed merely because they arrived before expiry.

## Lock order and lifecycle

Proposed global order:

1. Credential row.
2. Referenced key-version registry row (if verification needs key acceptance fence).
3. Any per-credential revocation/secondary state rows, only if not represented on credential row.
4. Audit/outbox inserts (no external calls while transaction open).

Key retirement takes key-version row lock; it must not lock key row then credential rows if verification takes credential then key. Prefer no fanout credential-row locks during retirement: mark key Retired under key row lock, and credential verification final key-state check rejects. Emergency revocation can separately update credentials in bounded batches after retirement; verify checks registry state regardless. This avoids opposite-order deadlocks.

Verification MAC call happens before DB transaction. Then final transaction locks credential and key-version rows in the order above, rechecks key state and lifecycle. If it sees Retired, deny. Retirement waits if verification already owns the key row; the verification may commit first. If retirement commits first, verification cannot commit success. This defines ordering at registry-row serialization/transaction commit. Owner approval required for this acceptance model.

Normal rotation: V1 Active, V2 Provisioning; provider conformance check; lock purpose/scope registry; activate V2 and change V1 to Verify-only in one PostgreSQL transaction; issuance reads Active under a consistent key registry operation. Verify-only remains accepted by verification final check. Retired is never accepted. Provider threshold/config changes may occur outside DB transaction and partial states remain `reconciliation_required`; no issuance/verification under ambiguous registry/provider mapping.

Emergency retirement: atomically transition registry logical state to Retired and increment key epoch; all later final checks deny. Provider disable/verification threshold changes are defense in depth. If provider cannot selectively retire one version, invalidate all versions affected by provider threshold and document availability impact. Recovery ledger record required before declaring recovery protection complete.

## Use limits and revocation

For all use modes apply exactly `(max_uses IS NULL OR use_count < max_uses)`.

- Single-use: require `single_use=true`, set effective finite maximum to 1; one transaction wins and sets consumed.
- Bounded: increment under row lock; Nth use changes status to consumed; DB constraint bounds count.
- Unlimited: `max_uses IS NULL`, remain active and increment count.
- Revocation/suspension update same credential row. Commit order determines online mutation winner. A response committed before revoke may arrive after revoke over network; no packet-order guarantee.

Audit/outbox rows share the mutation transaction. Insert failure rolls back use/transition. Revocation record and credential status update share transaction. Do not hold locks during Vault/network calls.

## Required tests

Extend AT-09 with start-before-expiry/lock-after-expiry and all boundary rows above. Extend AT-06 with verification paused after MAC result and key retirement in both orderings. AT-07/08/10 exercise concurrent use and revoke/suspend orders, including audit rollback. All require real supported PostgreSQL and deterministic synchronization. Not run.
