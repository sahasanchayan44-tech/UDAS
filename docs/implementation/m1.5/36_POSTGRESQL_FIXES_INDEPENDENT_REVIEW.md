# UDAS M1.5 — Independent Review of Live PostgreSQL 17.12 SQL Corrections

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**Baseline commit:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5`  
**Scope:** Independent source-diff and live-catalog (`PostgreSQL 17.12`) review of every SQL correction documented in [Report 35](35_POSTGRESQL_IMPLEMENTATION_AND_VALIDATION_REPORT.md), covering `00_bootstrap_roles.sql`, `10_schemas_helpers.sql`, `50_operations_rotation_audit.sql`, `55_state_transition_functions.sql`, `60_system_limiter.sql`, `62_system_limiter_triggers.sql`, `64_system_limiter_functions.sql`, `80_grants.sql`, and `90_schema_postconditions.sql`.  
**Verdict:** **APPROVED WITH MINOR DEFENSE-IN-DEPTH FINDINGS** (`0 CRITICAL`, `0 HIGH`, `0 MEDIUM`, `4 LOW`, `1 INFO`). No privilege escalation, RLS bypass, `PUBLIC EXECUTE`, or `search_path` vulnerability found. No finding authorizes Gate E or production readiness.

---

## 1. Live Catalog Evidence Verified

Inspected directly against `udas_m15_test` on `PostgreSQL 17.12`:

- **Role attributes:** All **18** `udas_*` roles have `rolsuper=f`, `rolbypassrls=f`, `rolcanlogin=f`, `rolcreaterole=f`, `rolcreatedb=f`.
- **Role memberships:**
  - `udas_migrator` holds `inherit_option=f, set_option=t` on the 8 dedicated NOLOGIN `*_owner` roles solely for `ALTER FUNCTION ... OWNER TO` during schema bootstrap.
  - Every test login (`t_rt_login`, `t_ctrl_login`, `t_exp_login`, `t_lim_login`, `t_sys_login`, `t_rec_login`) belongs to **exactly one** group role.
  - Zero runtime roles hold membership in control-plane or `*_owner` roles.
- **Schema ACLs (`pg_namespace.nspacl`):**
  - `udas`, `udas_limiter`, `udas_meta`, `udas_system`: **only `udas_migrator`** retains `CREATE` (`UC`). All temporary bootstrap `CREATE` grants to NOLOGIN definer owners are verified revoked.
- **`SECURITY DEFINER` `search_path`:** Query returned **0 rows** missing `search_path=...` across all `udas%` schemas.
- **`PUBLIC EXECUTE`:** `aclexplode` query returned **0 rows** granted to `PUBLIC` (`grantee = 0`) across all `udas%` schemas.
- **`tg_key_registry_guard()`:** Confirmed live definition raises `55000` on any `UPDATE` where `NEW.state = OLD.state` and `55000` on any mutation to immutable identity/scope/provider columns.

---

## 2. File-by-File Diff Review

| SQL File | Change Reviewed | Security Assessment |
|---|---|---|
| `00_bootstrap_roles.sql` | `GRANT CREATE ON DATABASE ... TO udas_migrator` + `GRANT <8 *_owner> TO udas_migrator WITH INHERIT FALSE, SET TRUE` | Safe — `udas_migrator` is `NOLOGIN`, non-superuser, `NOBYPASSRLS`, and ungranted to runtime/control logins. See `PGR-002`. |
| `10_schemas_helpers.sql` | Temporary `CREATE` on `udas`/`udas_system` for definer owners; `actor_in_role()` changed `'MEMBER'` → `'USAGE'` | Safe — temporary `CREATE` revoked in `80_grants.sql` (verified live). `'USAGE'` matches PostgreSQL `INHERIT`/active-role checks properly. |
| `50_operations_rotation_audit.sql` | Qualified `e.key, e.value` / `a.value` in `jsonb_has_forbidden_secret_key()`; added bearer token regex `udas_b1_[A-Za-z0-9_-]{16}_` and 7 additional secret key names | Safe — fixes PG 17 ambiguity and strengthens secret-leakage prevention deterministically. |
| `55_state_transition_functions.sql` | `v_event_type` capture in `s3_application_credential_activate/revoke`; `pg_has_role` check in `s3_credential_expire`; `activation_pending` intermediate update in `s3_rotation_activate_replacement`; `activation_committed -> active_grace` for grace mode | Safe — preserves global lock order (`s3_rotation_activate_replacement` locks both credentials with `ORDER BY c.credential_id FOR UPDATE`). All 12 functions have dedicated NOLOGIN owners and fixed `search_path = pg_catalog, udas`. See `PGR-003` and `PGR-005`. |
| `60_system_limiter.sql` | Temporary `CREATE` on `udas_limiter` for `udas_limiter_owner`; `system_audit_legal_holds` `'tenant'` → `'system'`; `decided_at >= created_at`; SSR-024 FK trade-off comment | Safe — temporary `CREATE` revoked in `80_grants.sql` (verified live). |
| `62_system_limiter_triggers.sql` | Restored closing `END; $$; ALTER FUNCTION ... OWNER TO udas_migrator;` on `tg_system_gate_evidence_guard()`; added S2→S3→S4 evidence checks | Safe — restores valid PL/pgSQL syntax and enforces strict S2–S5 monotonic ledger sequence. |
| `64_system_limiter_functions.sql` | Fixed `p_refill` → `p_refill_per_second` in `consume_global_bucket()`; bounded 3-attempt upsert retry loop on cleanup race; per-tenant `cleanup_expired_buckets()` | Safe — fixes real runtime bug and prevents race failures without weakening tenant scoping. |
| `80_grants.sql` | Removed duplicate `COMMENT ON ROLE`; revoked temporary owner `CREATE`; per-owner `SET ROLE` exact `REVOKE`/`GRANT`; `EXECUTE` on `jsonb_has_forbidden_secret_key`; `SELECT` on `audit_events` for ops owners; `UPDATE (state_changed_at)` on `key_registry` for `udas_runtime_ops_owner`; `SELECT` on `transition_gates`/`transition_gate_targets`/`rotation_workflows` for runtime | **1 minor finding (`PGR-001`)**: `udas.audit_events` redundantly listed under `GRANT INSERT, UPDATE ... TO udas_control_ops_owner` (fixed in this pass). All other grants match least privilege and live trigger/PG 17 `CHECK` requirements. See `PGR-004`. |
| `90_schema_postconditions.sql` | Added `AND c.relkind = 'r'` in §11 (`NOT NULL` check on `tenant_id`) | Safe — eliminates false positive on index columns without weakening table checks. |

---

## 3. Findings Register

### `PGR-001` — LOW — Redundant `UPDATE` grant on append-only `udas.audit_events`
- **File:** `docs/implementation/m1.5/schema/80_grants.sql` (lines 265–271)
- **Description:** `udas.audit_events` was included in both `GRANT INSERT, UPDATE` and `GRANT INSERT` for `udas_control_ops_owner`.
- **Impact:** Defense-in-depth violation only; append-only `BEFORE UPDATE OR DELETE` trigger still blocks any update.
- **Disposition:** **FIXED** — removed `udas.audit_events` from the `GRANT INSERT, UPDATE` list in `80_grants.sql` (leaving `INSERT` only).

### `PGR-002` — LOW — Persistent `udas_migrator` membership in NOLOGIN definer owners
- **File:** `docs/implementation/m1.5/schema/00_bootstrap_roles.sql` (lines 39–56)
- **Description:** `udas_migrator` retains `WITH INHERIT FALSE, SET TRUE` membership in the 8 NOLOGIN `*_owner` roles and `CREATE ON DATABASE` after bootstrap.
- **Impact:** Safe while `udas_migrator` remains `NOLOGIN`, non-superuser, and ungranted to any runtime/control/exporter/limiter identity. Future operational migration runners must keep `udas_migrator` strictly isolated.
- **Disposition:** **DOCUMENTED — ACCEPTABLE FOR MIGRATOR ROLE** (re-verify in isolated-cell deployment tests).

### `PGR-003` — LOW — `s3_credential_expire()` is non-gated and emits no Class-A audit row
- **File:** `docs/implementation/m1.5/schema/55_state_transition_functions.sql` (lines 530–575)
- **Description:** Unlike the other 11 `s3_*` procedures, `s3_credential_expire(p_credential_id, p_reason_code)` checks `pg_has_role(session_user, ...)` (`udas_control_shared_grp`, `udas_control_cell_grp`, `udas_recovery_grp`) without requiring a transition gate or inserting into `audit_events`/`audit_outbox`.
- **Impact:** Matches natural time-based expiry semantics, but if owner policy classifies `credential.expire` as requiring Class-A audit persistence, an audit insert should be added.
- **Disposition:** **DOCUMENTED FOR OWNER CONFIRMATION**.

### `PGR-004` — LOW — `GRANT UPDATE (state_changed_at)` on `udas.key_registry` for `FOR SHARE`
- **File:** `docs/implementation/m1.5/schema/80_grants.sql` (line 235)
- **Description:** PostgreSQL requires `UPDATE` privilege on >= 1 column for `SELECT ... FOR SHARE`. Granting `UPDATE (state_changed_at)` to `udas_runtime_ops_owner` relies on `tg_key_registry_guard()` blocking `NEW.state = OLD.state` updates.
- **Impact:** Verified live that `tg_key_registry_guard()` rejects same-state updates and immutable column changes (`55000`). No runtime escalation path exists while the trigger remains enabled.
- **Disposition:** **DOCUMENTED — VERIFIED MITIGATED BY TRIGGER**.

### `PGR-005` — INFORMATIONAL — `active_grace` set during S3 before S5 gate finalization
- **File:** `docs/implementation/m1.5/schema/55_state_transition_functions.sql` (lines 849–856)
- **Description:** `s3_rotation_activate_replacement()` transitions `rotation_workflows.workflow_state` from `activation_committed` → `active_grace` in grace mode inside the pending `credential.rotate_activate` gate (explicitly allowed by `52_operations_rotation_triggers.sql` line 798).
- **Impact:** If executed in one transaction (as validated), failure rolls back cleanly. In split-transaction S3→S5 execution, `active_grace` is visible prior to S5 commit, matching `credential_replacement_relations.disposition = 'active_grace'`.
- **Disposition:** **DOCUMENTED — CONSISTENT WITH TRIGGER CONTRACT**.

---

## 4. Governance Note

This independent review covers only the live PostgreSQL 17.12 SQL corrections. It does **not** alter any ADR status, close any of the 23 historical v2.2 findings, validate Vault/IRA/Redis/restore infrastructure, certify production readiness, or authorize Gate E.
