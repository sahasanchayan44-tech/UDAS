# UDAS M1.5 — Owner Decision Approval Record (DEC-10/11/12/13/14/15/17 + Automatic Rotation)

**Date:** 2026-12-28  
**Status:** Owner-ratified architectural directions. Controls are authorized for schema/baseline inclusion only; they are not implemented, verified, accepted-risk, or Gate E authorized. No ADR status, finding verdict, or Gate E authorization is changed by this record.

## 1. Purpose

This record documents owner ratification of the following previously pending M1.5 recommendations and architectural inputs:

| Item | Source | Scope of approval |
|---|---|---|
| DEC-10 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | Race-safe issuance idempotency: RFC 8785 canonicalization, `udas-issue-v1` profile, scoped UUID key, unified operation binding, deterministic retry, no plaintext replay/recovery, durable tombstone/cleanup semantic boundaries |
| DEC-11 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | Token buckets on `(application_id, trusted source IP)` and `(tenant_id, credential public_id)`; Redis optional/non-authoritative; PG authoritative persistence; dedicated role/bounded pool; circuit-breaker/fail-closed; 429/503 behavior; bounded cardinality/expiration |
| DEC-12 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | Socket peer default; explicit trusted proxy CIDRs; one selected client-IP header; ingress overwrite; right-to-left trusted-chain parsing; reject malformed/ambiguous; direct-ingress restrictions; IPv4/IPv6/mapped handling |
| DEC-13 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | Separate admin auth; WebAuthn user verification baseline; strong enrollment/extension/replacement; recovery not solely email; dual-admin approval for normal sensitive recovery; audited offline break-glass; explicit sessions/expiry/revocation/step-up; CSRF; explicit bootstrap/first-admin enrollment |
| DEC-14 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | Explicit endpoint-role authorization matrix; deny-by-default; no wildcard credentialed CORS; restrictive origins; CSRF for cookie admin operations; non-browser admin default; TLS 1.3 external; internal TLS unless validated private-network exception |
| DEC-15 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | Class A atomic audit/outbox distinct from IRA; stable event IDs; at-least-once export; idempotent consumers; poison quarantine/repair/replay; bounded growth/capacity stop; audit immutability/restricted privileges; explicit retention/sink/monitoring config |
| DEC-17 | [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) | SPDX SBOM; dependency vuln scanning; KEV/critical blocking; reachable high-severity blocking; expiring explicitly authorized exceptions; secret scan blocker; license allowlist; pinned inputs; signed provenance/digests; pinned trust roots/verification |
| Automatic bearer credential rotation | [21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md), [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md) | Approved architectural input for initial baseline schema: rotation policy/version, interval config, authorized credential overrides, next-due/last-rotation, rotation state/attempts, stable rotation UUID, old/replacement relationships, immutable grace deadline, idempotency bindings, event associations, emergency/recovery state, uniqueness constraints, tenant-qualified FKs, audit/outbox |

## 2. What is approved (architectural/schema inclusion only)

Owner approval authorizes inclusion of the above directions in the M1.5 PostgreSQL baseline schema freeze (`docs/implementation/m1.5/schema/`), specifically:

- The closed 20-event taxonomy in `udas.is_registered_critical_event_type` (16 existing + 4 rotation events: `credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule`).
- Rotation workflow entities: `udas.rotation_workflows`, `udas.credential_replacement_relations`, `udas.rotation_transition_events`, plus `udas.operation_bindings`, `udas.transition_gates`, `udas.transition_gate_targets`, `udas.transition_gate_evidence` for the six-stage S1–S5 rotation protocol.
- Rotation lifecycle states: `requested`, `replacement_created`, `issuance_completed`, `activation_pending`, `activation_committed`, `active_grace`, `completed`, `aborted`, `indeterminate`.
- Grace deadline semantics: `min(old.expires_at, activation_time + configured_grace)`, denial at `now >= rotation_grace_deadline_at`, immutable once fixed at activation.
- Zero-overlap mode: old `active → revoked` (`rotation_superseded`) at activation S3; replacement non-authorizing until activation committed.
- Grace mode: old stays `active`, linked as rotated-out, immutable deadline; expiry persists `expired` (`rotation_grace_expired`).
- Tenant-qualified composite FKs: `(tenant_id, id)` / `(tenant_id, application_id, credential_id)` / `(tenant_id, rotation_id)`.
- Append-only Class-A audit/outbox (`tg_append_only` on `audit_events`, `audit_outbox`).
- All 47 tables with forced RLS and owner `udas_migrator`; least-privilege grants in `80_grants.sql`; `90_schema_postconditions.sql` catalog assertions.
- The `rotation_grace_seconds` policy column is preserved as overlap grace for DEC-08 key rotation, distinct from automatic rotation interval (`effective_interval_seconds`/`effective_grace_seconds` on `rotation_workflows`).
- The proposed 30-day idempotency retention remains a proposed default unless separately owner-approved; no numeric retention value is baked into schema.

## 3. What is NOT approved

The following are explicitly NOT approved or implemented by this record:

- Any Vault adapter, IRA service, runtime/FastAPI, or restore integration.
- Any claim of VERIFIED, ACCEPTED_RISK, or Gate E authorization.
- Any deployment-specific numeric value (CIDRs, rate budgets, capacity, retention periods, quotas, RTO/RPO/SLOs, TLS topology, exception expiry).
- Any ADR status change, finding verdict change, or Gate E authorization change.
- Production readiness for Vault, IRA, or restore.
- The 30-day idempotency retention default (proposed only; not owner-approved as a fixed value).

## 4. Preserved decisions (not reopened)

All of the following remain unchanged and are not reconsidered by this record:

- DEC-01 through DEC-09/16 directions and logical contracts.
- DEC-07: PostgreSQL logical key authority + Vault physical/execution authority; immutable exact key mapping/version; fail-closed PG/Vault mismatch; no positive cache.
- DEC-08: shared-profile Level 2 limitation; forced RLS; system-schema isolation.
- The approved global lock order: app auth-state → key-registry rows by UUID → credential rows by UUID → operation/idempotency rows by scoped key → audit/outbox/local counters.
- DEC-09/16 six-stage S1–S6 IRA protocol: gates `pending`/`state_committed`/`finalized`/`aborted`; timeout indeterminate; no timeout clear.
- Existing `KeyProvider` two-method interface; `KeyVersion` immutability; key states `active`/`verify_only`/`retired`; credential lifecycle statuses `created`/`active`/`suspended`/`consumed`/`expired`/`revoked`.
- DEC-10: versioned domain separation including `udas-issue-v1` and `udas-rotation-v1`; scoped UUID keys; unified operation binding; deterministic retry; no plaintext replay/recovery.
- DEC-15: Class A atomic audit/outbox distinct from IRA.
- M1.1 wire format/HMAC construction unchanged.
- ADR-021 remains `Proposed`; no ADR status changes.

## 5. Approval boundaries and disclaimers

- Approvals authorize **architectural/schema inclusion only**. Controls are not thereby implemented, verified, accepted-risk, or Gate E authorized.
- No test was executed as part of this record. Total executed M1.5 tests remain **0**.
- All schema SQL is unreviewed-by-execution and unvalidated against a live PostgreSQL instance.
- Historical evidence in docs 08/20/21/22/23/24 is preserved with dated supersession notes; nothing is deleted.

## 6. Supersession

This record supersedes the "owner-pending" status of DEC-10/11/12/13/14/15/17 and the automatic credential rotation contract proposal (docs 21/22) as recorded in [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) §1. It does not supersede any previously approved DEC-01..09/16 direction, ADR status, finding verdict, or Gate E authorization.
