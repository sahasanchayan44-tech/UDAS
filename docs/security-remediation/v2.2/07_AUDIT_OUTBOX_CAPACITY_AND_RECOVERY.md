# Audit Outbox Capacity and Recovery

> **M1.5 responsibility boundary:** The PostgreSQL transactional outbox remains an audit delivery mechanism. It is not the independent recovery authority, completeness watermark, or restore authorization source. Every successful finite maximum-use increment is recovery-critical and follows the IRA protocol. See [M1.5 Final Recovery Architecture](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). DEC-15 operational details remain open.
>
> **Automatic rotation alignment (2026-12-27):** [M1.5 21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](../../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) §10 and [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](../../implementation/m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md) classify rotation issuance, activation, old revocation/grace expiry, emergency revocation, and rotation-affecting policy changes/reschedules as **Class A** security-state events: state + immutable audit + transactional outbox commit atomically in S3, never sampled/dropped, also use the IRA gate protocol, carry no token/secret/HMAC input/key material, and fail closed at capacity. This alignment is a proposed owner-pending extension; no implementation, capacity value, or test execution is added here.

## Event classes and durability

Class A required security state: issuance, revoke/suspend/reactivate, key state/epoch, application credential activation, admin recovery, policy change and checkpoint/restore action. State and immutable outbox event commit atomically; security events also use the independent ledger acknowledgement protocol in [02](02_RECOVERY_CHECKPOINT_PROTOCOL.md). Class B security failures: authentication failures, authorization denials, provider errors, limiter trips and admin failures. Class C diagnostics: routine health/latency.

A events are never sampled or silently deleted. B event sampling/aggregation is allowed only under a declared per-class policy with counters and explicit lost-detail signal; high-risk admin/provider/integrity events are mandatory. C may be sampled. If PG is unavailable, an event is durable only if an independently acknowledged channel accepted it; otherwise the request’s state-changing operation cannot succeed. No claim that an in-memory queue is durable.

## Capacity contract

Before deployment owner fixes maximum outbox bytes and rows, per-tenant quotas, reserved free-space watermark, event maximum size, retry schedule/count, retention periods, sink delivery SLO, quarantine capacity and expansion window. Startup fails if these are absent. Capacity accounting includes indexes, WAL, replicas and quarantine, not payload bytes alone. Admission rejects new state-changing transactions before crossing hard budget; existing durable events are retained. Verification policy when only B/C delivery is impaired is an owner availability decision, but A-path dependency cannot be bypassed.

## Retry, poison and repair

Delivery is at-least-once with stable event UUID and immutable payload digest. Backoff is bounded; after configured attempts/age, mark poison and quarantine the immutable record with error metadata, never delete or rewrite payload. Quarantine remains capacity-accounted. Operator repair creates a linked remediation record, validates sink/schema, replays same ID/payload, and records acknowledgement. If payload itself is invalid, preserve original and create corrected linked event under separate ID; both remain auditable. Sink recovery drains in sequence/priority order with bounded concurrency and verifies consumer deduplication.

## Stop rules and monitoring

At warning watermark alert; at admission watermark reject issuance, revocation, policy/key/admin mutations requiring durable audit/ledger acknowledgement. At hard capacity, no writes that would generate required events; readiness degrades and incident alarm fires. Never discard Class A to preserve availability. Verification may continue only if it produces no required state event and database/key/ledger authority is healthy; any consume/use-count event is Class A and requires capacity. Monitoring covers bytes/rows/WAL, oldest age, retries, poison count, sink lag, ledger ack lag, rejected operations and free disk. Alerts go to independent operations channel.

AT-15/OUTBOX-01 tests outage duration, poison record, duplicate delivery, saturation thresholds, concurrent admission, repair and recovery. Pass: no Class A loss, exact stop point, bounded resources, stable IDs and successful replay. Owner supplies numeric capacity/retention/SLO; none is presumed here.
