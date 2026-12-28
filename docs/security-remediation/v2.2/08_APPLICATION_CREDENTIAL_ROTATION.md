# Application Credential Replacement

## Zero-overlap definition

Zero overlap means there is no instant, under authoritative authentication decisions, at which both old and replacement credentials are accepted. The single linearization point is the commit of one PG transaction that changes the application’s active credential pointer from old ID to new ID and increments an auth epoch. Before commit old is accepted and new is not; after commit new is accepted and old is not. This permits a brief outage if replacement is not ready; it does not permit a grace period.

## Protocol

1. Create replacement as `PENDING`, store only verifier, bind to same application/tenant and current auth epoch. It is not accepted.
2. Validate replacement verifier/config without granting it active authority.
3. Activate in one transaction: lock application auth-state row then credential rows in stable ID order; verify old pointer/epoch and new pending verifier; atomically set new active pointer, mark old revoked, increment epoch, append required audit/outbox/ledger event; commit is activation point.
4. Authentication reads authoritative active pointer and epoch from PG on every decision. Positive verifier cache is prohibited. A request that read old state but has not completed final guarded authorization must recheck epoch under the auth-state lock/transaction. The same serialization row defines the decision point.
5. Lost activation response: client queries operation ID/status; retry is idempotent and never reactivates old. If outcome cannot be determined, fail closed until authoritative state is read.

Timeline: `t < commit C`: old accepted, new denied. `t = C`: atomic state transition. `t > C`: old denied, new accepted. Concurrent request linearized before C may finish under old; one linearized after C must use new. “Zero overlap” concerns authorization decision order, not packets already admitted before C.

Stale replicas must not serve positive auth decisions from cache. Read replicas are not authoritative for this path unless they provide a proven commit-consistent epoch barrier; default is primary PG. Pool/session context is reset between tenants. Provider HMAC for app secret verification occurs without holding PG row lock, followed by final epoch/state check under lock; a rotation committed first denies stale result. Lock order is application auth-state row before credential row, consistently with transaction contract [09](09_DATABASE_TRANSACTION_CONTRACTS.md).

AT-23 uses barriers before HMAC, after HMAC, before activation commit and across replicas; inject stale cache, lost response and duplicate request. Assert accepted set and durable audit event in each order. Business owner must accept possible activation interruption semantics. No tests executed.
