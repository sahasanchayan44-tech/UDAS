# Database Concurrency Review

## Expiry and verification success

The proposed contract makes two different instants explicit: expiry is judged at one `clock_timestamp()` sample after locks; success becomes externally returnable only after transaction commit. This avoids the original `statement_timestamp()` defect and is a coherent design if the owner accepts that a transaction sampled just before expiry may commit just after expiry. It does not guarantee that no successful commit occurs after the wall-clock expiration.

The SQL is expressly pseudocode. `$accepted_at` is not shown being bound in a PostgreSQL statement, and the example UPDATE omits revocation and key-state conditions. The prose requires them, but the test and implementation contract must establish exactly how state read before `UPDATE` is protected against changes. Under READ COMMITTED, credential row locking serializes credential status/use mutations, but every lifecycle writer must update that same row. Key version must be separately locked/rechecked as specified.

### Reproducible expiry scenarios

1. Set `expires_at = T + 2s`. Transaction A locks the credential and sleeps until after T. Verification B starts before T and waits. Release A after T. B must acquire lock, sample time after T, deny, and commit no use/audit-success/outbox row.
2. Set expiry to T. B obtains all locks and samples exactly T under controlled clock/test seam. It must deny because comparison is strict `expires_at > accepted_at`.
3. B samples T−ε, then stall before commit until T+ε. Proposal permits success. This outcome is observable and should be an explicit owner-accepted invariant, not an ambiguous test expectation.
4. Concurrent revocation and verification: both lock credential first. Whichever transaction obtains/commits state change first controls eligibility; no verify mutation after committed revocation. Ensure revocation inserts a durable revocation row and status in same transaction.

## Locking and deadlock analysis

The stated order credential → key-version avoids deadlock only if all transactions that need both use this order and retirement never locks credentials after key. Audit/outbox insert order is safe if inserts do not call triggers that lock in reverse order. The design should name lock timeout, statement timeout, transaction deadline, retryable SQLSTATE handling and whether deadlock retries may repeat provider calls. Do not retry the verification HMAC within a DB transaction.

Key retirement and verification are linearized by the key-version row lock. If verification locks key first, retirement waits and verification may commit first; if retirement commits first, a waiting verification sees Retired and denies. This is technically sound under READ COMMITTED when the locked row is re-read from the current committed version. “Emergency immediate” means immediately after retirement transaction commit, not instant request initiation, and a verification holding the key lock can win. This distinction must be accepted and tested.

## Issue/key rotation gap

Verification fencing is not enough. The issuer computes a MAC before its DB transaction, and no final Active-state epoch check is mandated. See V2.1-NEW-002. The issuance key choice must be fenced at commit or the system explicitly accepts stale issue behavior.

## Schema and RLS

Composite tenant FKs and role constraints are a useful contract, not a complete schema. Key scope binding has two mutually exclusive patterns; exact RLS policy for every table/global row and grants are not fixed. Table ownership, SECURITY DEFINER functions, sequences, views, partition tables, triggers and exporter grants are not fully covered. A role can often access data through a function or view if privileges permit; direct table tests alone are insufficient.

The sample RLS expression with `current_setting(..., true)::uuid` fails closed to SQL NULL when absent, but malformed nonempty values raise a cast error. That can be acceptable fail-closed behavior, though objective API behavior/alerting should be defined. Custom GUC remains spoofable by any role able to run arbitrary SQL. No RLS claim covers application runtime compromise.

## Other race and consistency issues

- **NULL max_uses:** Correct predicate is stated and unlimited mode is explicit. Tests must assert null and bounded constraints at the DB layer.
- **Single/bounded consumption:** Row lock and guarded count can provide at-most-N when all writers follow the contract; test audit/outbox cardinality with actual concurrency.
- **Suspension/revocation:** Same-row serialization is sound, but every admin and automated transition must follow it.
- **Idempotency:** Unique scoped key prevents duplicate committed rows. Canonical fingerprint field list is not tied to a final API schema; cleanup/reuse races and retention remain owner-controlled.
- **Audit:** Mutation plus event/outbox atomicity is sound; asynchronous delivery does not make the external sink part of the transaction.
- **Application auth:** Replacement/rotation semantics have no single-active invariant/freshness requirement; V2.1-NEW-007.

## Required correction and evidence

Before Gate C reconsideration, publish executable transaction pseudocode or a normative step-by-step procedure, lock/timeout/retry matrix, issuance key fence, full table/role/function inventory, and exact authorization-time boundary. Then run deterministic tests on supported PostgreSQL for all schedules above, including replicas, connection-pool reuse, rollback and deadlock paths. No such execution evidence exists in this audit.
