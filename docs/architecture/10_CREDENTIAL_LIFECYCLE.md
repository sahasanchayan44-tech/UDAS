# 10 — Credential Lifecycle

> **Automatic rotation contract note (2026-12-27):** The M1.2 automatic credential rotation architecture gap is specified at the **logical contract-proposal level** in [M1.5 Automatic Credential Rotation Contract](../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [Failure Matrix](../implementation/m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). It proposes using the existing `created` state as a persisted non-authorizing replacement, separate activation, finite grace deadline vs zero-overlap atomic old revocation, replacement relation/idempotency constraints, and six-stage IRA integration. Those are **owner-pending and unimplemented**; the lifecycle/transaction text below remains the historical/current baseline and ADR statuses are unchanged. All proposed rotation tests remain `PROPOSED — NOT EXECUTED` (executed rotation tests: 0).

This document records the **M1 Bearer Credential State Machine** and an earlier transaction proposal (`UDAS-AUD-002`, `UDAS-AUD-010`, `UDAS-AUD-014`). Transaction details below that use `statement_timestamp()` are historical and superseded by the proposed post-lock contract in [Security Remediation v2.1 §04](../security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md). Owner review remains pending.

---

## 1. State Machine Diagram

```mermaid
stateDiagram-v2
    [*] --> Created: Issue request validated
    Created --> Active: Verifier persisted & activated
    Active --> Active: Reusable verification (use_count < max_uses)
    Active --> Suspended: Admin / policy temporary suspension
    Suspended --> Active: Admin reactivation (if not expired)
    Active --> Consumed: Single-use or max_uses reached (atomic TX)
    Active --> Expired: Current time >= expires_at
    Suspended --> Expired: Current time >= expires_at
    Created --> Revoked: Issuance aborted / revoked
    Active --> Revoked: Explicit revocation / compromise
    Suspended --> Revoked: Explicit revocation
    Consumed --> [*]
    Expired --> [*]
    Revoked --> [*]
```
*(Source: [credential-lifecycle.mmd](../diagrams/credential-lifecycle.mmd))*

---

## 2. Distinct Lifecycle Transaction Semantics (`UDAS-AUD-014`)

### Transaction ordering

M1 lifecycle mutations use short PostgreSQL `READ COMMITTED` transactions. The credential row is locked/updated first by verification, suspension, and revocation; each state mutation, `audit_events` row, and required `audit_outbox` row commits atomically. Verification success linearizes at that transaction's commit. A verification committing before revocation may succeed; one attempting its mutation after revocation commits must fail. No network-response arrival ordering is promised. Expiry is evaluated in the final mutation statement using the database statement timestamp. KMS calls must not occur while holding the credential row lock.

| Operation | Transaction Behaviour (Single ACID TX + `audit_events`) |
|---|---|
| **Single-Use Consumption** | Conditional update requires `(max_uses IS NULL OR use_count < max_uses)`, active status, unexpired time, and no same-tenant revocation; sets `use_count = 1, status = 'consumed'`. Schema/policy must constrain single-use finite bounds to 1. |
| **Bounded Reusable** | Same conditional update increments `use_count`; transitions to `'consumed'` when `use_count + 1 >= max_uses`. |
| **Unlimited Reusable** | Same conditional update with `max_uses IS NULL` increments `use_count` and retains active status until another lifecycle condition applies. |
| **Suspension** | Conditional update of the credential row in the same lock order; only subsequent verification mutations are blocked. |
| **Reactivation** | Conditional update under the credential-row serialization rule; succeeds only when suspended and not expired at `statement_timestamp()`. |
| **Expiration Enforcement** | Enforced authoritatively in the final PostgreSQL mutation statement using `statement_timestamp()` (background sweep is housekeeping only, never sole enforcement). |
| **Revocation** | `UPDATE credentials SET status = 'revoked' ...` + same-tenant `INSERT INTO revocations`, audit event, and outbox in the same transaction. |
| **Compromise Invalidation** | Immediate revocation bypassing all `rotation_grace_seconds` windows; optionally sets compromised `key_version_id` to `retired`. |
