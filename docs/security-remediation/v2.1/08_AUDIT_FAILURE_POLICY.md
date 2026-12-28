# 08 — Audit and Failure-Event Policy

**Status:** Proposed taxonomy; retention, external channel and loss tolerance need owner approval.

> **M1.5 boundary:** PostgreSQL audit/outbox remains ordinary audit export and does not authorize recovery. Critical transition durability and finite-use increments require the independent recovery authority and gate protocol in [M1.5 Final Recovery Architecture](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). DEC-15 sink, capacity, poison handling and retention details remain unresolved.

## Event classes

| Class | Examples | Persistence rule | Sampling/drop rule |
|---|---|---|---|
| A. State/security-critical mutation | Issuance, activation, suspend/reactivate/revoke, use consumption, app credential change, key state/rotation, tenant disable, recovery action | Required audit_events + outbox in same PostgreSQL transaction as mutation. Failure rolls back mutation. Recovery-critical events also follow independent authority protocol in [05](05_RECOVERY_LEDGER_ARCHITECTURE.md). | Never sampled/dropped while transaction succeeds. |
| B. Privileged authentication/control events | Admin login success/failure, MFA enrollment/rebind/removal, session create/revoke, step-up, denied admin operation, recovery attempt | Persist to PG when available; high-risk successful operations joined to state change. Independent alert for repeated failures or possible bypass. | Per-event may be aggregated under flood only under approved rule; preserve counters/time/source class and alert. |
| C. App-auth and bearer failures | Invalid app secret, malformed token, unknown ID, MAC mismatch, revoked/expired/suspended/consumed | Bounded aggregate counters by fixed windows and trusted source/app dimension where known; sampled exemplars may be stored, never secrets. | Individual event may be sampled/dropped after caps; aggregate count and saturation alert are mandatory when storage available. |
| D. Operational/security dependency faults | Vault timeout/deny/seal, DB pool exhausted, limiter failure, checkpoint/restore mismatch, startup hardening failure | Structured operational event/metric/alert, redact sensitive values. Restore mismatch blocks readiness. | Not silently suppressed; rate-limited alert with durable counters where configured. |
| E. Low-value diagnostics | Routine health checks, benign parser detail | Metrics/diagnostics only; no row per request by default. | May be dropped. |

## Transaction and outage semantics

State-change Class A events and outbox rows commit atomically. No success is returned if audit insert fails. Audit insertion failure rolls back corresponding mutation. Class B/C events are not claimed durable if PostgreSQL is unavailable. If all configured durable/monitoring destinations are unavailable, UDAS must state event recording failed; protected admin/state-changing operations fail closed, and verification behavior follows dependency policy without claiming an event exists. An independent metrics/alert path may help only when separately configured and tested.

High-volume failures must not allocate unbounded rows, labels, buckets or queue items. Use fixed dimensions, short aggregation windows, bounded queue, maximum cardinality, backpressure and explicit saturation alert. Do not log request bodies, bearer/app secrets, HMAC inputs, Vault tokens, raw SQL or provider payloads. Hashing caller identifiers for aggregation still needs cardinality caps.

## Append-only, export and integrity

Runtime cannot UPDATE/DELETE audit payload. Separate mutable outbox delivery metadata from immutable event payload if necessary. Export is at-least-once and sink deduplicates stable UUID event ID. Poison rows alert and remain visible; retries use bounded backoff but do not discard. Retention by event class, legal hold, export sink, integrity checkpoint/key custody and read access are owner decisions. PG append-only rights do not protect from DB owner/superuser or rollback; use independent sink/ledger.

## Acceptance evidence

Extend AT-15 with each class, flood/cap, DB outage, outbox unavailable, sink outage, duplicate, poison, redaction and retention scenario. Evidence includes row counts, aggregate counts, drop counters, alerts, grants, sink receipts and explicit outage message. No tests run; no durability claim during total store outage.
