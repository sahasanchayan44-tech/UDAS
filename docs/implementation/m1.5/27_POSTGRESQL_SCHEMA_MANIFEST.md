# UDAS M1.5 — PostgreSQL Schema Manifest

**Date:** 2026-12-28  
**Status:** Manifest of all schema files, tables, functions, triggers, roles, RLS policies, and grants in the M1.5 PostgreSQL baseline schema freeze. Review-level inventory only; not executed against a live PostgreSQL instance.

## 1. File inventory (18 SQL files, ordered by dependency)

| # | File | Purpose | Approx. lines |
|---|---|---|---|
| 00 | `00_bootstrap_roles.sql` | 18 NOLOGIN capability/owner roles | 63 |
| 10 | `10_schemas_helpers.sql` | Schemas `udas`/`udas_system`/`udas_meta`; `schema_migrations`; 13 helper/trigger functions; PUBLIC schema revokes | 210 |
| 20 | `20_tenant_identity_policy.sql` | Tenants, administrators, WebAuthn, sessions, recovery, applications, token policies, policy versions | 257 |
| 25 | `25_tenant_identity_guards.sql` | Guard triggers for tenant/admin/WebAuthn/session/recovery/application/policy tables | 427 |
| 30 | `30_keys_application_credentials.sql` | Key scopes, key registry, credential guard, application credentials, auth state, resolver | 397 |
| 35 | `35_key_scope_guards.sql` | Key scope guard trigger | 32 |
| 40 | `40_credentials_verifiers.sql` | Credentials, verifiers, revocations; guard triggers | 540 |
| 50 | `50_operations_rotation_audit.sql` | Event taxonomy, secret-scan UDF, audit/outbox tables, gates/targets/evidence, operation bindings, rotation workflows, replacement relations, rotation transition events | 630 |
| 51 | `51_operations_helpers.sql` | `has_gate_for_credential`, `assert_session_event_capable` | 97 |
| 52 | `52_operations_rotation_triggers.sql` | Guard triggers for audit/outbox/gates/targets/evidence/bindings/rotation/replacement/rotation events | 1023 |
| 54 | `54_gate_functions.sql` | Tenant SECURITY DEFINER gate functions (S1/S2/S3/S5, rotation create, cleanup) + 9 runtime-specific gate wrappers (`SSR-007`) | updated |
| 55 | `55_state_transition_functions.sql` | 12 narrow S3 SECURITY DEFINER state-transition procedures (`SSR-006`) | new |
| 60 | `60_system_limiter.sql` | `udas_system` platform tables (15); `udas_limiter` store tables (4) | 410 |
| 62 | `62_system_limiter_triggers.sql` | System and limiter guard triggers | 565 |
| 64 | `64_system_limiter_functions.sql` | System gate functions and limiter functions (SECURITY DEFINER) | 697 |
| 70 | `70_rls.sql` | Forced RLS policies on all 47 tables | 586 |
| 80 | `80_grants.sql` | Least-privilege grants; default-deny PUBLIC revocation | new |
| 90 | `90_schema_postconditions.sql` | Catalog postcondition assertions | new |

**Baseline total (00–70):** 6,478 lines across 15 files.  
**With grants + postconditions (80–90):** 17 files total.

## 2. Table inventory (48 tables: 47 forced-RLS + 1 `udas_meta.schema_migrations`)

### 2.1 Schema `udas` — 28 tenant tables

| # | Table | Owner | RLS | Forced RLS | Primary key |
|---|---|---|---|---|---|
| 1 | `tenants` | `udas_migrator` | yes | yes | `(id)` |
| 2 | `administrators` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 3 | `administrator_webauthn_credentials` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 4 | `administrator_sessions` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 5 | `administrator_recovery_requests` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 6 | `administrator_recovery_approvals` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 7 | `applications` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 8 | `token_policies` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 9 | `policy_versions` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 10 | `key_scopes` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 11 | `key_registry` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 12 | `application_credentials` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 13 | `application_auth_state` | `udas_migrator` | yes | yes | `(tenant_id, application_id)` |
| 14 | `credentials` | `udas_migrator` | yes | yes | `(tenant_id, credential_id)` |
| 15 | `credential_verifiers` | `udas_migrator` | yes | yes | `(tenant_id, credential_id)` |
| 16 | `revocations` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 17 | `audit_events` | `udas_migrator` | yes | yes | `(tenant_id, event_id)` |
| 18 | `audit_outbox` | `udas_migrator` | yes | yes | `(tenant_id, outbox_id)` |
| 19 | `audit_outbox_delivery` | `udas_migrator` | yes | yes | `(tenant_id, outbox_id)` |
| 20 | `audit_quarantine` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 21 | `audit_legal_holds` | `udas_migrator` | yes | yes | `(tenant_id, id)` |
| 22 | `transition_gates` | `udas_migrator` | yes | yes | `(tenant_id, gate_id)` |
| 23 | `transition_gate_targets` | `udas_migrator` | yes | yes | `(tenant_id, gate_id, target_sequence)` |
| 24 | `transition_gate_evidence` | `udas_migrator` | yes | yes | `(tenant_id, gate_id, phase_kind)` |
| 25 | `operation_bindings` | `udas_migrator` | yes | yes | `(tenant_id, binding_id)` |
| 26 | `rotation_workflows` | `udas_migrator` | yes | yes | `(tenant_id, rotation_id)` |
| 27 | `credential_replacement_relations` | `udas_migrator` | yes | yes | `(tenant_id, rotation_id)` |
| 28 | `rotation_transition_events` | `udas_migrator` | yes | yes | `(tenant_id, event_id)` |

### 2.2 Schema `udas_system` — 15 platform tables

| # | Table | Owner | RLS | Forced RLS |
|---|---|---|---|---|
| 29 | `platform_administrators` | `udas_migrator` | yes | yes |
| 30 | `platform_administrator_webauthn_credentials` | `udas_migrator` | yes | yes |
| 31 | `platform_administrator_sessions` | `udas_migrator` | yes | yes |
| 32 | `platform_administrator_recovery_requests` | `udas_migrator` | yes | yes |
| 33 | `platform_administrator_recovery_approvals` | `udas_migrator` | yes | yes |
| 34 | `system_key_registry` | `udas_migrator` | yes | yes |
| 35 | `system_transition_gates` | `udas_migrator` | yes | yes |
| 36 | `system_transition_gate_targets` | `udas_migrator` | yes | yes |
| 37 | `system_transition_gate_evidence` | `udas_migrator` | yes | yes |
| 38 | `system_operation_bindings` | `udas_migrator` | yes | yes |
| 39 | `system_audit_events` | `udas_migrator` | yes | yes |
| 40 | `system_audit_outbox` | `udas_migrator` | yes | yes |
| 41 | `system_audit_outbox_delivery` | `udas_migrator` | yes | yes |
| 42 | `system_audit_quarantine` | `udas_migrator` | yes | yes |
| 43 | `system_audit_legal_holds` | `udas_migrator` | yes | yes |

### 2.3 Schema `udas_limiter` — 4 dedicated store tables

| # | Table | Owner | RLS | Forced RLS |
|---|---|---|---|---|
| 44 | `global_buckets` | `udas_migrator` | yes | yes |
| 45 | `application_source_buckets` | `udas_migrator` | yes | yes |
| 46 | `credential_buckets` | `udas_migrator` | yes | yes |
| 47 | `store_circuit_state` | `udas_migrator` | yes | yes |

### 2.4 Schema `udas_meta` — 1 migration table

| # | Table | Owner | RLS | Forced RLS |
|---|---|---|---|---|
| 48 | `schema_migrations` | `udas_migrator` | no | no |

## 3. Function inventory

### 3.1 Helper/trigger functions (schema `udas`, owner `udas_migrator`)

| # | Function | Kind | SECURITY DEFINER |
|---|---|---|---|
| 1 | `current_tenant_uuid()` | helper | no |
| 2 | `is_canonical_uuid_text(text)` | helper | no |
| 3 | `tg_forbid_update_delete()` | trigger | no |
| 4 | `tg_forbid_immutable_columns()` | trigger | no |
| 5 | `tg_append_only()` | trigger | no |
| 6 | `tg_touch_updated_at()` | trigger | no |
| 7 | `tg_forbid_tenant_relocation()` | trigger | no |
| 8 | `actor_in_role(text)` | helper | no |
| 9 | `actor_is_runtime()` | helper | no |
| 10 | `actor_is_control()` | helper | no |
| 11 | `actor_is_privileged_recovery()` | helper | no |
| 12 | `actor_is_system_runtime()` | helper | no |
| 13 | `jsonb_has_forbidden_secret_key(jsonb)` | helper | no |
| 14 | `is_registered_critical_event_type(text)` | helper | no |
| 15 | `has_gate_for_credential(uuid, text, uuid, text[])` | helper | no |
| 16 | `assert_session_event_capable(text)` | helper | no |

### 3.2 Resolver (schema `udas`, SECURITY DEFINER)

| # | Function | Owner | PUBLIC revoked |
|---|---|---|---|
| 17 | `pre_auth_resolve_application_credential(text)` | `udas_auth_resolver_owner` | yes |

### 3.3 Gate functions (schema `udas`, SECURITY DEFINER)

| # | Function | Owner | PUBLIC revoked |
|---|---|---|---|
| 18 | `gate_s1_open(uuid, uuid, uuid, text, bytea, text, text, text, uuid, uuid, uuid, uuid, jsonb, jsonb, uuid)` | `udas_gate_ops_owner` | yes |
| 19 | `rotation_create_workflow(uuid, uuid, uuid, uuid, text, text, uuid, integer, integer, uuid)` | `udas_control_ops_owner` | yes |
| 20 | `gate_s3_state_committed(uuid, uuid, pg_lsn)` | `udas_gate_ops_owner` | yes |
| 21 | `gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)` | `udas_gate_ops_owner` | yes |
| 22 | `gate_s5_finalize(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz)` | `udas_gate_ops_owner` | yes |
| 23 | `cleanup_terminal_operation_bindings(integer)` | `udas_maintenance_owner` | yes |

### 3.4 Guard triggers (schema `udas`, owner `udas_migrator`)

| # | Trigger function | Table(s) |
|---|---|---|
| 24 | `tg_tenants_guard()` | `tenants` |
| 25 | `tg_administrators_guard()` | `administrators` |
| 26 | `tg_admin_webauthn_guard()` | `administrator_webauthn_credentials` |
| 27 | `tg_admin_sessions_guard()` | `administrator_sessions` |
| 28 | `tg_admin_recovery_requests_guard()` | `administrator_recovery_requests` |
| 29 | `tg_admin_recovery_approval_guard()` | `administrator_recovery_approvals` |
| 30 | `tg_applications_guard()` | `applications` |
| 31 | `tg_token_policies_guard()` | `token_policies` |
| 32 | `tg_key_scopes_guard()` | `key_scopes` |
| 33 | `tg_key_registry_guard()` | `key_registry` |
| 34 | `tg_application_credentials_guard()` | `application_credentials` |
| 35 | `tg_application_auth_state_guard()` | `application_auth_state` |
| 36 | `tg_credentials_guard()` | `credentials` |
| 37 | `tg_credential_verifier_guard()` | `credential_verifiers` |
| 38 | `tg_audit_outbox_insert_guard()` | `audit_outbox` |
| 39 | `tg_audit_outbox_delivery_guard()` | `audit_outbox_delivery` |
| 40 | `tg_audit_quarantine_guard()` | `audit_quarantine` |
| 41 | `tg_audit_legal_holds_guard()` | `audit_legal_holds` |
| 42 | `tg_transition_gates_guard()` | `transition_gates` |
| 43 | `tg_validate_gate_target()` | `transition_gate_targets` |
| 44 | `tg_require_gate_targets()` | `transition_gate_targets` |
| 45 | `tg_transition_gate_evidence_guard()` | `transition_gate_evidence` |
| 46 | `tg_operation_bindings_guard()` | `operation_bindings` |
| 47 | `tg_rotation_workflows_guard()` | `rotation_workflows` |
| 48 | `tg_credential_replacement_relations_guard()` | `credential_replacement_relations` |
| 49 | `tg_rotation_transition_events_guard()` | `rotation_transition_events` |

### 3.5 System functions (schema `udas_system`)

| # | Function | Owner | SECURITY DEFINER |
|---|---|---|---|
| 50 | `assert_session_system_event_capable(text)` | `udas_migrator` | no |
| 51 | `system_gate_s1_open(...)` | `udas_system_ops_owner` | yes |
| 52 | `system_gate_s3_state_committed(uuid, uuid, pg_lsn)` | `udas_system_ops_owner` | yes |
| 53 | `system_gate_s3_abort(...)` | `udas_system_ops_owner` | yes |
| 54 | `system_gate_s5_finalize(...)` | `udas_system_ops_owner` | yes |

### 3.6 Limiter functions (schema `udas_limiter`)

| # | Function | Owner | SECURITY DEFINER |
|---|---|---|---|
| 55 | `consume_global_bucket(text, text, numeric, numeric, numeric, integer)` | `udas_limiter_owner` | yes |
| 56 | `consume_application_source_bucket(uuid, inet, numeric, numeric, numeric, integer)` | `udas_limiter_owner` | yes |
| 57 | `consume_credential_bucket(text, numeric, numeric, numeric, integer)` | `udas_limiter_owner` | yes |
| 58 | `read_store_circuit_state(text)` | `udas_limiter_owner` | yes |
| 59 | `record_store_circuit_result(text, boolean, integer, integer)` | `udas_limiter_owner` | yes |
| 60 | `cleanup_expired_buckets(integer)` | `udas_limiter_owner` | yes |

### 3.7 System guard triggers (owner `udas_migrator`)

| # | Trigger function | Table(s) |
|---|---|---|
| 61 | `tg_system_key_registry_guard()` | `system_key_registry` |
| 62 | `tg_system_audit_append_only()` | system audit tables |
| 63 | `tg_system_outbox_insert_guard()` | `system_audit_outbox` |
| 64 | `tg_system_delivery_guard()` | `system_audit_outbox_delivery` |
| 65 | `tg_system_quarantine_guard()` | `system_audit_quarantine` |
| 66 | `tg_system_legal_holds_guard()` | `system_audit_legal_holds` |
| 67 | `tg_system_gates_guard()` | `system_transition_gates` |
| 68 | `tg_validate_system_gate_target()` | `system_transition_gate_targets` |
| 69 | `tg_require_system_gate_targets()` | `system_transition_gate_targets` |
| 70 | `tg_system_gate_evidence_guard()` | `system_transition_gate_evidence` |
| 71 | `tg_system_operation_bindings_guard()` | `system_operation_bindings` |
| 72 | `tg_platform_admin_guard()` | platform administrator tables |
| 73 | `tg_circuit_guard()` | `store_circuit_state` |

## 4. Role inventory (18 roles)

All roles: `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`.

| # | Role | Class | Purpose |
|---|---|---|---|
| 1 | `udas_migrator` | Deployment | Schema/object owner; DDL and controlled migration |
| 2 | `udas_runtime_shared_grp` | Capability | Shared-profile runtime |
| 3 | `udas_runtime_cell_grp` | Capability | Isolated-cell runtime |
| 4 | `udas_control_shared_grp` | Capability | Shared-profile control plane |
| 5 | `udas_control_cell_grp` | Capability | Isolated-cell control plane |
| 6 | `udas_system_runtime_grp` | Capability | System platform/global-key control |
| 7 | `udas_recovery_grp` | Capability | Recovery/maintenance SQL |
| 8 | `udas_exporter_grp` | Capability | Audit/outbox export (audit tables only) |
| 9 | `udas_limiter_grp` | Capability | DEC-11 limiter functions only |
| 10 | `udas_breakglass_grp` | Capability | Sealed break-glass; no standing grants |
| 11 | `udas_auth_resolver_owner` | Definer owner | Resolver function owner |
| 12 | `udas_runtime_ops_owner` | Ops owner | Declared; no baseline function ownership |
| 13 | `udas_control_ops_owner` | Definer owner | `rotation_create_workflow` |
| 14 | `udas_system_ops_owner` | Definer owner | System gate functions |
| 15 | `udas_recovery_ops_owner` | Ops owner | System recovery operations |
| 16 | `udas_limiter_owner` | Definer owner | Limiter functions |
| 17 | `udas_gate_ops_owner` | Definer owner | Tenant gate functions |
| 18 | `udas_maintenance_owner` | Definer owner | `cleanup_terminal_operation_bindings` |

## 5. Closed event taxonomy (20 events in `udas.is_registered_critical_event_type`)

| # | Event type | Source |
|---|---|---|
| 1 | `credential.issue` | Existing M1.1–M1.4 |
| 2 | `credential.revoke` | Existing |
| 3 | `credential.suspend` | Existing |
| 4 | `credential.reactivate` | Existing |
| 5 | `credential.consume` | Existing |
| 6 | `credential.rotate_issue` | Doc 21/22 (rotation) |
| 7 | `credential.rotate_activate` | Doc 21/22 (rotation) |
| 8 | `credential.rotation_grace_expire` | Doc 21/22 (rotation) |
| 9 | `credential.rotation_reschedule` | Doc 21/22 (rotation) |
| 10 | `tenant.disable` | Existing |
| 11 | `tenant.reactivate` | Existing |
| 12 | `application.disable` | Existing |
| 13 | `application.reactivate` | Existing |
| 14 | `key.activate` | Existing |
| 15 | `key.rotate` | Existing |
| 16 | `key.retire` | Existing |
| 17 | `policy.security_change` | Existing |
| 18 | `recovery.restore` | Existing |
| 19 | `recovery.replay_apply` | Existing |
| 20 | `recovery.reopen` | Existing |

No event types are silently renamed, omitted, or merged.

## 6. SECURITY DEFINER allowlist

| # | Function | Owner | Fixed search_path | PUBLIC revoked |
|---|---|---|---|---|
| 1 | `pre_auth_resolve_application_credential(text)` | `udas_auth_resolver_owner` | `pg_catalog, udas` | yes |
| 2 | `gate_s1_open(...)` | `udas_gate_ops_owner` | `pg_catalog, udas` | yes |
| 3 | `rotation_create_workflow(...)` | `udas_control_ops_owner` | `pg_catalog, udas` | yes |
| 4 | `gate_s3_state_committed(uuid, uuid, pg_lsn)` | `udas_gate_ops_owner` | `pg_catalog, udas` | yes |
| 5 | `gate_s3_abort(...)` | `udas_gate_ops_owner` | `pg_catalog, udas` | yes |
| 6 | `gate_s5_finalize(...)` | `udas_gate_ops_owner` | `pg_catalog, udas` | yes |
| 7 | `cleanup_terminal_operation_bindings(integer)` | `udas_maintenance_owner` | `pg_catalog, udas` | yes |
| 8 | `system_gate_s1_open(...)` | `udas_system_ops_owner` | `pg_catalog, udas_system, udas` | yes |
| 9 | `system_gate_s3_state_committed(...)` | `udas_system_ops_owner` | `pg_catalog, udas_system, udas` | yes |
| 10 | `system_gate_s3_abort(...)` | `udas_system_ops_owner` | `pg_catalog, udas_system, udas` | yes |
| 11 | `system_gate_s5_finalize(...)` | `udas_system_ops_owner` | `pg_catalog, udas_system, udas` | yes |
| 12 | `consume_global_bucket(...)` | `udas_limiter_owner` | `pg_catalog, udas_limiter` | yes |
| 13 | `consume_application_source_bucket(...)` | `udas_limiter_owner` | `pg_catalog, udas_limiter, udas` | yes |
| 14 | `consume_credential_bucket(...)` | `udas_limiter_owner` | `pg_catalog, udas_limiter, udas` | yes |
| 15 | `read_store_circuit_state(text)` | `udas_limiter_owner` | `pg_catalog, udas_limiter` | yes |
| 16 | `record_store_circuit_result(...)` | `udas_limiter_owner` | `pg_catalog, udas_limiter` | yes |
| 17 | `cleanup_expired_buckets(integer)` | `udas_limiter_owner` | `pg_catalog, udas_limiter` | yes |

## 7. Rotation entities (automatic bearer credential rotation)

| Entity | Schema | Table | Purpose |
|---|---|---|---|
| Rotation workflow | `udas` | `rotation_workflows` | Stable `rotation_id`, S1–S5 states, policy snapshot, interval/grace |
| Replacement relation | `udas` | `credential_replacement_relations` | Old→replacement link, `grace_deadline_at`, disposition |
| Rotation transition events | `udas` | `rotation_transition_events` | Event/gate/binding associations per rotation |
| Operation bindings | `udas` | `operation_bindings` | DEC-10 idempotency binding + `udas-rotation-v1` fingerprint |
| Transition gates | `udas` | `transition_gates` / `_targets` / `_evidence` | Six-stage pending-deny gates |

## 8. Grant summary

- All `REVOKE ALL ... FROM PUBLIC` on every schema, table, sequence, function.
- `GRANT USAGE` on schemas to specific roles only.
- Table grants are least-privilege and matched to RLS policy paths (no `ALL` on tenant tables for non-owners).
- Function EXECUTE grants are exact allowlists per role.
- Exporter: audit table SELECT + `audit_outbox_delivery` UPDATE only; NO `udas_system` access.
- Limiter group: limiter function EXECUTE only; NO `udas` table access.
- `ALTER DEFAULT PRIVILEGES ... REVOKE ALL ... FROM PUBLIC` for all four schemas.

## 9. What is NOT in this manifest

- Vault adapter, IRA service, runtime/FastAPI, restore/backup/WAL SQL.
- Numeric deployment values (rate budgets, retention, CIDRs, timeouts, SLOs).
- 30-day idempotency retention default (proposed only; not owner-approved as a fixed value).

## 10. Review readiness

This manifest is complete at the source level. It is **not** validated against a live PostgreSQL instance. All catalog assertions in `90_schema_postconditions.sql` remain unexecuted.
