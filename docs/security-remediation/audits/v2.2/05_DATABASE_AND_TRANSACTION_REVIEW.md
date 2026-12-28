# Database and Transaction Review

## Improvements

v2.2 gives a global order (app auth state → key registry → credential → idempotency → audit/outbox), requires short `READ COMMITTED` transactions, bans external calls under locks, fences issuance by key epoch, serializes retirement with verification, and samples database time after locks. These decisions address several concrete races in the prior design.

## Remaining transaction gaps

1. **Proposed lock order is not executable SQL.** `09_DATABASE_TRANSACTION_CONTRACTS.md` states the order and tests but omits exact lock queries, conditional predicates and SQLSTATE/retry handling. It does not show how the implementation avoids a race between the initial credential lookup and acquiring key then credential locks. A typical lookup by `public_id` is needed to discover the credential/key; lock acquisition must then re-read and validate immutable relationships under locks.
2. **`READ COMMITTED` snapshot rules matter.** Every statement gets a new snapshot; a prior MAC lookup can become stale. The final transaction must re-read all security-relevant rows after acquiring locks and verify tenant, app, credential-to-key binding, registry state/epoch, policy version and status. The prose says this generally, but doesn't define a complete guarded query/state tuple. Deadlocks/serialization errors need bounded full-transaction retries, while external HMAC results and idempotency candidates must be safely discarded or reused.
3. **Audit/ledger sequencing spans a distributed transaction.** No PG locks may be held over IAL calls. The exact sequence that makes a security mutation deny-first, preserves successful audit atomicity, and handles an indeterminate external acknowledgement needs an explicit state machine (V2.2-NEW-001). A DB commit followed by lost IAL acknowledgement is not the same as rollback.
4. **Expiry semantics are explicit but intentionally not commit-time.** One post-lock sample defines authorization validity; a transaction can commit after expiration. This is coherent if the owner approves the boundary and transaction timeouts cap the gap. The older lifecycle and ADR text still presents historical statement-time SQL, though marked superseded.
5. **Single-use and bounded-use predicates are conceptually sound.** The same credential row must serialize every consume, revoke, suspend and restore; the guarded mutation and required event must be atomic. Tests need actual PG schedules, not unit simulations. The schema must enforce consistency between `single_use`, `max_uses`, counter and status.
6. **RLS is not hostile-runtime isolation.** Exact policies/roles remain absent. `FORCE RLS` and a custom GUC protect against omission/accidental access only; a runtime role that can set the GUC can spoof it. Composite tenant FKs and no `BYPASSRLS` are necessary but not sufficient for runtime compromise.

## Idempotency and lost responses

The v2.2 semantic fingerprint fields are better defined but serializer/profile, API defaults and cleanup race require a frozen API schema. Same-key retry after commit intentionally cannot recover the token; this is secure but must be explicit to clients. A retry after ambiguous transaction commit must inspect durable operation state, and never regenerate a different token under the same key. UUID collision retries, quota and idempotency cleanup need limits.

## Required implementation artifacts

Pinned PostgreSQL release/config; executable schema/DDL and grants; query-level lock graph; transaction pseudocode translated into reviewable SQL; explicit `READ COMMITTED` snapshot and retry behavior; constraints and FK inventory; role-separated negative tests; deterministic concurrent barriers; and evidence that audit/outbox mutation rolls back with state. No such artifacts or DB tests were reviewed.
