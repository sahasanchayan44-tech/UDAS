# UDAS M1.5 — PostgreSQL Schema Freeze

**Date:** 2026-12-28  
**Status:** Schema review-ready draft. No SQL has been executed against a live PostgreSQL instance. All validation rows in [28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md](28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md) remain `PROPOSED — NOT EXECUTED` or `BLOCKED`. This document does not implement Vault, IRA, runtime, FastAPI, or restore integration.

## 1. Scope

Complete executable PostgreSQL baseline schema under `docs/implementation/m1.5/schema/`, ordered and dependency-aware:

| File | Contents |
|---|---|
| `00_bootstrap_roles.sql` | 18 NOLOGIN capability/owner roles; `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT` |
| `10_schemas_helpers.sql` | Schemas `udas`, `udas_system`, `udas_meta`, `udas_limiter`; `schema_migrations`; 13 helper/trigger functions; PUBLIC revokes on all schemas |
| `20_tenant_identity_policy.sql` | Tenants, administrators, WebAuthn credentials, sessions, recovery requests/approvals, applications, token policies, policy versions |
| `25_tenant_identity_guards.sql` | Guard triggers for tenants, administrators, WebAuthn, sessions, recovery requests/approvals, applications, token policies |
| `30_keys_application_credentials.sql` | Key scopes, key registry, credential guard, application credentials, application auth state, `pre_auth_resolve_application_credential` resolver (SECURITY DEFINER, `udas_auth_resolver_owner`) |
| `35_key_scope_guards.sql` | Key scope guard trigger |
| `40_credentials_verifiers.sql` | Credentials, verifiers, revocations; credential/verifier/revocation guard triggers |
| `50_operations_rotation_audit.sql` | `jsonb_has_forbidden_secret_key`, `is_registered_critical_event_type` (closed 20-event taxonomy); audit events, outbox, delivery, quarantine, legal holds; transition gates/targets/evidence; operation bindings; rotation workflows; credential replacement relations; rotation transition events |
| `51_operations_helpers.sql` | `has_gate_for_credential`, `assert_session_event_capable` |
| `52_operations_rotation_triggers.sql` | Audit/outbox/gate/targets/evidence/operation-bindings/rotation-workflows/replacement-relations/rotation-transition-events guard triggers |
| `54_gate_functions.sql` | Allowlisted tenant SECURITY DEFINER gate functions: `gate_s1_open`, `rotation_create_workflow`, `gate_s3_state_committed`, `gate_s3_abort`, `gate_s5_finalize`, `cleanup_terminal_operation_bindings` |
| `60_system_limiter.sql` | `udas_system` platform tables (15); `udas_limiter` dedicated store tables (4) |
| `62_system_limiter_triggers.sql` | System and limiter guard triggers |
| `64_system_limiter_functions.sql` | System gate functions and limiter consume/record/read/cleanup functions (SECURITY DEFINER) |
| `70_rls.sql` | Forced RLS policies on all 47 tables; tenant-scoped, resolver, gate-ops, maintenance, limiter, and system policies; exporter restricted to audit tables |
| `80_grants.sql` | Explicit least-privilege schema/table/column/function grants; default-deny PUBLIC revocation on all schemas/tables/functions/sequences; no wildcard grants |
| `90_schema_postconditions.sql` | Catalog assertions: 47-table inventory, forced RLS, ownership, no PUBLIC grants, SECURITY DEFINER allowlist, fixed search_path, 20-event taxonomy, composite FKs, uniqueness, no nullable tenant_id, rotation state constraints, grace deadline column, append-only triggers |

## 2. Ownership model

- All 47 tables owned by `udas_migrator` (NOLOGIN).
- All 47 tables have `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- All table triggers owned by `udas_migrator`.
- SECURITY DEFINER functions owned by dedicated NOLOGIN roles: `udas_auth_resolver_owner`, `udas_gate_ops_owner`, `udas_control_ops_owner`, `udas_maintenance_owner`, `udas_system_ops_owner`, `udas_limiter_owner`.
- No function or table is owned by `PUBLIC` or by any runtime/login role.
- `REVOKE ALL ... FROM PUBLIC` on every schema, table, sequence, and function.
- `ALTER DEFAULT PRIVILEGES ... REVOKE ALL ... FROM PUBLIC` for future objects.

## 3. Rotation model (automatic bearer credential rotation)

Approved architectural input from [21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md), included in the initial baseline schema.

### 3.1 Entities

| Table | Purpose |
|---|---|
| `udas.rotation_workflows` | Durable rotation lifecycle: stable `rotation_id`, reserved replacement UUID, idempotency binding, S1–S5 workflow states, policy snapshot, effective interval/grace |
| `udas.credential_replacement_relations` | Old→replacement relationship; `grace_deadline_at` (immutable once fixed); disposition states; terminal event/reason |
| `udas.rotation_transition_events` | Event associations linking rotation_id, event_id, gate_id, operation_binding_id, event_type |
| `udas.operation_bindings` | DEC-10 idempotency binding: scoped key + fingerprint (`udas-issue-v1` / `udas-rotation-v1`) + operation ref |
| `udas.transition_gates` / `_targets` / `_evidence` | Six-stage S1–S5 pending-deny gates per critical event |

### 3.2 Workflow states

`requested → replacement_created → issuance_completed → activation_pending → activation_committed → active_grace → completed`, with `aborted` and `indeterminate` as off-ramps from any nonterminal state. Terminal states (`completed`, `aborted`) never resurrect.

### 3.3 Grace deadline

Formula: `min(old.expires_at, activation_time + configured_grace)`, fixed at activation S3, immutable thereafter. Denial predicate: `now >= rotation_grace_deadline_at`. Grace expiry persists `expired` with reason `rotation_grace_expired`.

### 3.4 Zero-overlap vs grace

- **zero_overlap**: old `active → revoked` (`rotation_superseded`) at activation S3; `effective_grace_seconds = 0`; replacement non-authorizing until activation committed.
- **grace**: old stays `active` (linked as rotated-out) until `rotation_grace_deadline_at`; `effective_grace_seconds > 0`; old expires at deadline.

### 3.5 Event types (closed 20-event taxonomy)

All four rotation event types from docs 21/22 are registered exactly, none renamed/omitted/merged:

1. `credential.rotate_issue` — S1 gate opens rotation
2. `credential.rotate_activate` — activation gate
3. `credential.rotation_grace_expire` — grace deadline terminalization
4. `credential.rotation_reschedule` — explicit reschedule/tighten

Plus 16 existing: `credential.issue`, `credential.revoke`, `credential.suspend`, `credential.reactivate`, `credential.consume`, `tenant.disable`, `tenant.reactivate`, `application.disable`, `application.reactivate`, `key.activate`, `key.rotate`, `key.retire`, `policy.security_change`, `recovery.restore`, `recovery.replay_apply`, `recovery.reopen`.

### 3.6 Uniqueness constraints

- One open rotation per old credential: `rotation_workflows_one_open_per_old` partial unique index on `(tenant_id, old_credential_id)` where state not in (`completed`, `aborted`).
- One replacement per rotation: `UNIQUE (tenant_id, reserved_replacement_credential_id)` on `rotation_workflows`; `UNIQUE (tenant_id, replacement_credential_id)` on `credential_replacement_relations`.
- Stable rotation UUID: `PRIMARY KEY (tenant_id, rotation_id)` + `UNIQUE (rotation_id)`.
- Idempotency binding: `UNIQUE (tenant_id, request_binding_id)` on `rotation_workflows`.

### 3.7 Rotation_grace_seconds preservation

`rotation_grace_seconds` on `credentials` / `policy_versions` is preserved as overlap grace for DEC-08 key rotation (distinct concept). Automatic rotation interval/grace are separate columns (`effective_interval_seconds`, `effective_grace_seconds`) on `rotation_workflows`. No reuse or conflation.

## 4. Security model

### 4.1 Forced RLS

All 47 tenant/system/limiter tables: `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`. Every RLS policy references `current_tenant_uuid()` (tenant-scoped) or `USING (true)` (system/limiter dedicated roles). No `BYPASSRLS` on any role.

### 4.2 Role and grant matrix

| Role | Schema usage | Table grants | Function execute |
|---|---|---|---|
| `udas_runtime_shared_grp` / `udas_runtime_cell_grp` | `udas` | SELECT on tenants, applications, key_registry, key_scopes, credentials, credential_verifiers, token_policies, policy_versions | `pre_auth_resolve_application_credential`, `current_tenant_uuid`, `is_canonical_uuid_text`, `is_registered_critical_event_type`, `has_gate_for_credential` |
| `udas_control_shared_grp` / `udas_control_cell_grp` | `udas` | SELECT all 28 tenant tables; INSERT/UPDATE on admin/application/policy tables | Gate functions (`gate_s1_open`, `rotation_create_workflow`, `gate_s3_*`, `gate_s5_finalize`), `current_tenant_uuid`, `assert_session_event_capable`, `is_registered_critical_event_type`, `has_gate_for_credential` |
| `udas_auth_resolver_owner` | `udas` | SELECT on tenants, applications, application_credentials | (owns resolver; no caller EXECUTE needed) |
| `udas_gate_ops_owner` | `udas` | SELECT on tenants, applications, credentials, key_registry, key_scopes, rotation_workflows, audit_outbox; SELECT/INSERT/UPDATE on gates/targets/evidence/bindings/rotation events | (owns gate functions) + `current_tenant_uuid`, `is_registered_critical_event_type`, `assert_session_event_capable` |
| `udas_control_ops_owner` | `udas` | SELECT on operation_bindings, transition_gates, transition_gate_targets; INSERT on rotation_workflows, rotation_transition_events | (owns rotation_create_workflow) + `current_tenant_uuid`, `assert_session_event_capable` |
| `udas_maintenance_owner` | `udas` | SELECT on operation_bindings, transition_gates, rotation_workflows, rotation_transition_events; DELETE on operation_bindings | (owns cleanup_terminal_operation_bindings) + `current_tenant_uuid` |
| `udas_recovery_grp` | `udas` | SELECT all 28 tenant tables | `current_tenant_uuid`, `assert_session_event_capable`, `is_registered_critical_event_type` |
| `udas_recovery_ops_owner` | `udas`, `udas_system` | SELECT all tenant tables; ALL on system tables | System/tenant functions as needed |
| `udas_exporter_grp` | `udas` | SELECT on audit_events, audit_outbox, audit_outbox_delivery, audit_quarantine, audit_legal_holds; UPDATE on audit_outbox_delivery only | None on audit tables (RLS-mediated) |
| `udas_limiter_grp` | `udas_limiter` | None (no direct table access) | `consume_global_bucket`, `consume_application_source_bucket`, `consume_credential_bucket`, `read_store_circuit_state`, `record_store_circuit_result` |
| `udas_limiter_owner` | `udas_limiter`, `udas` | ALL on limiter tables | `current_tenant_uuid`, `cleanup_expired_buckets` |
| `udas_system_runtime_grp` | `udas_system` | ALL on 15 system tables | System gate functions |
| `udas_system_ops_owner` | `udas_system` | ALL on system tables | (owns system gate functions) + `assert_session_system_event_capable`, `udas.is_registered_critical_event_type` |
| `udas_breakglass_grp` | — | No standing grants | None |
| `udas_migrator` | All schemas | Owner of everything | Owner of all functions |

No wildcard grants. Exporter has NO `udas_system` table access. Limiter group has NO `udas` table access.

### 4.3 SECURITY DEFINER allowlist

| Function | Owner | Callers |
|---|---|---|
| `pre_auth_resolve_application_credential(text)` | `udas_auth_resolver_owner` | runtime groups |
| `gate_s1_open(...)` | `udas_gate_ops_owner` | control groups |
| `rotation_create_workflow(...)` | `udas_control_ops_owner` | control groups |
| `gate_s3_state_committed(uuid, uuid, pg_lsn)` | `udas_gate_ops_owner` | control groups |
| `gate_s3_abort(...)` | `udas_gate_ops_owner` | control groups |
| `gate_s5_finalize(...)` | `udas_gate_ops_owner` | control groups |
| `cleanup_terminal_operation_bindings(integer)` | `udas_maintenance_owner` | maintenance owner |
| `system_gate_s1_open(...)` | `udas_system_ops_owner` | system runtime group |
| `system_gate_s3_state_committed(...)` | `udas_system_ops_owner` | system runtime group |
| `system_gate_s3_abort(...)` | `udas_system_ops_owner` | system runtime group |
| `system_gate_s5_finalize(...)` | `udas_system_ops_owner` | system runtime group |
| `consume_global_bucket(...)` | `udas_limiter_owner` | limiter group |
| `consume_application_source_bucket(...)` | `udas_limiter_owner` | limiter group |
| `consume_credential_bucket(...)` | `udas_limiter_owner` | limiter group |
| `read_store_circuit_state(text)` | `udas_limiter_owner` | limiter group |
| `record_store_circuit_result(...)` | `udas_limiter_owner` | limiter group |
| `cleanup_expired_buckets(integer)` | `udas_limiter_owner` | limiter owner |

All SECURITY DEFINER functions have `SET search_path` fixed to schema-qualified `pg_catalog` + target schema. No dynamic SQL. PUBLIC execute revoked on every function.

## 5. Schema/SQL deliverables

| Deliverable | File | Lines |
|---|---|---|
| Bootstrap roles | `00_bootstrap_roles.sql` | 63 |
| Schemas + helpers + migration metadata | `10_schemas_helpers.sql` | 210 |
| Tenant/admin/app/policy tables | `20_tenant_identity_policy.sql` | 257 |
| Tenant guard triggers | `25_tenant_identity_guards.sql` | 427 |
| Key scopes/registry/credentials/resolver | `30_keys_application_credentials.sql` | 397 |
| Key scope guards | `35_key_scope_guards.sql` | 32 |
| Credentials/verifiers/revocations/guards | `40_credentials_verifiers.sql` | 540 |
| Audit/outbox/gates/rotation tables + event taxonomy | `50_operations_rotation_audit.sql` | 630 |
| Gate/lookup helpers | `51_operations_helpers.sql` | 97 |
| Rotation/audit/guard triggers | `52_operations_rotation_triggers.sql` | 1023 |
| Tenant SECURITY DEFINER gate functions | `54_gate_functions.sql` | 544 |
| System/limiter tables | `60_system_limiter.sql` | 410 |
| System/limiter triggers | `62_system_limiter_triggers.sql` | 565 |
| System/limiter SECURITY DEFINER functions | `64_system_limiter_functions.sql` | 697 |
| Forced RLS policies (all 47 tables) | `70_rls.sql` | 586 |
| Least-privilege grants (default-deny) | `80_grants.sql` | new |
| Schema postcondition catalog assertions | `90_schema_postconditions.sql` | new |

Total: 17 SQL files, ~6,478 + ~new lines.

## 6. What is NOT in the baseline

- Vault adapter or any Vault ACL/policy SQL.
- IRA service, IRA API, or IRA signing-key custody tables outside `udas_system` gate tables.
- Runtime/FastAPI application code.
- Restore/backup/WAL tooling SQL.
- Numeric deployment values (rate budgets, retention periods, CIDRs, timeouts, SLOs).
- The 30-day idempotency retention default (proposed only).

## 7. Review readiness vs validation

This schema freeze package is **review-ready**: all DDL, grants, RLS policies, triggers, and SECURITY DEFINER allowlists are present and self-consistent at the source level. It is **not validation-ready** and **not migration-ready** until:

1. A live PostgreSQL instance is available and all 90_postconditions catalog assertions pass.
2. Independent review confirms the grant/RLS/definer matrix matches actual execution paths.
3. All validation rows in doc 28 are executed against real infrastructure (currently all `PROPOSED — NOT EXECUTED`).
