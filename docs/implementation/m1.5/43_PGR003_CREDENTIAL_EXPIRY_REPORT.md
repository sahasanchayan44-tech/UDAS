# UDAS — Phase 4C Step 1 Report: Workstream B (`PGR-003` Option B) Credential Expiry

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Owner Approval Basis:** `PGR-003` Option B ([41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md](41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md)).  
**Scope:** Workstream B (`PGR-003`) **only**. Workstreams A, C, D, and E were **NOT** started. Vault and IRA remain M1.6.

> **Governance notice:** Protected M1.1–M1.4 files are untouched (`33/33` SHA-256 `OK`). Existing SQL baseline files `00`–`90` were **not** modified. `ADR-012`–`ADR-021` remain `Proposed`. All **23** historical v2.2 findings remain **`OPEN / NOT VERIFIED`**. **Gate E is NOT AUTHORIZED.** **UDAS is NOT production-ready.**

---

## 1. Implementation Summary

### A. Additive PostgreSQL Migration — [95_pgr003_credential_expiry.sql](schema/95_pgr003_credential_expiry.sql)
- **Dedicated caller group:** Creates `udas_maintenance_grp` (`NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`) with zero runtime/control/recovery privileges.
- **Event taxonomy extension:** Registers `'credential.expire'` in `udas.is_registered_critical_event_type(text)` (all 20 prior registered critical event types preserved unchanged) so Class-A `audit_events_class_a_event_chk` succeeds atomically.
- **Minimal least-privilege grants & forced RLS:**
  - `udas_maintenance_grp`: `USAGE ON SCHEMA udas`, `SELECT` on `udas.credentials` (under new forced-RLS policy `credentials_maintenance_grp_select`), `EXECUTE` on `current_tenant_uuid()` and `udas.s3_credential_expire(...)` **only** — zero direct `UPDATE`/`INSERT`/`DELETE` on any table.
  - `udas_maintenance_owner` (dedicated `NOLOGIN` `SECURITY DEFINER` owner): `SELECT, UPDATE` on `udas.credentials`, `SELECT` on `udas.policy_versions` (required by `tg_credentials_guard`) and `udas.audit_events` (required by `tg_audit_outbox_insert_guard`), `INSERT` on `udas.audit_events`, `udas.audit_outbox`, `udas.audit_outbox_delivery`, and `EXECUTE` on `jsonb_has_forbidden_secret_key(jsonb)`. Temporary `CREATE ON SCHEMA udas` is revoked immediately after `ALTER FUNCTION ... OWNER TO udas_maintenance_owner`.
- **Atomic `udas.s3_credential_expire(...)`:**
  - Replaces legacy 2-arg non-audited signature with 9-arg atomic Class-A audited procedure (`SET search_path = pg_catalog, udas`, zero dynamic SQL, `PUBLIC` revoked).
  - Authorizes `udas_maintenance_grp`, `udas_control_shared_grp`, `udas_control_cell_grp`, and `udas_recovery_grp` only (`session_user` check).
  - Uses PostgreSQL-authoritative `clock_timestamp()` sampled **after** row lock.
  - Supports `p_skip_locked boolean DEFAULT false` so `FOR UPDATE SKIP LOCKED` executes **inside** the `SECURITY DEFINER` procedure (avoiding direct `UPDATE` grants on `udas_maintenance_grp`).
  - Strictly excludes rotation grace-mode rows (`rotation_grace_deadline_at IS NOT NULL`) and rejects `p_reason_code = 'rotation_grace_expired'`.
  - Approved global lock order: `#3 credentials (FOR UPDATE [SKIP LOCKED])` → `#5 audit_events / audit_outbox / audit_outbox_delivery`.
  - **Non-gated per `PGR-003` Option B:** creates zero `transition_gates` rows and makes **no** IRA acknowledgement claim (ordinary Class-A audit/outbox != IRA per DEC-15).

### B. Expiry Sweeper Worker — [expiry_sweeper.py](../../../src/udas/workers/expiry_sweeper.py)
- `ExpirySweeper.sweep_tenant(tenant_id, batch_size=..., reason_code=...)` performs bounded per-tenant discovery under forced RLS and expires each candidate in its own transaction via `udas.s3_credential_expire(..., p_skip_locked=true)`.
- `build_expiry_audit_payload(...)` emits canonical JSON, SHA-256 `payload_digest`, and domain-separated `event_digest` (`b"udas-audit-event-v1\x00" + canonical`).
- Rejects invalid `batch_size` (outside `1..1000`) and `rotation_grace_expired`.
- Zero plaintext bearer tokens, verifier hashes, or key material handled or logged.

### C. Tests — [test_expiry_sweeper.py](../../../tests/runtime/test_expiry_sweeper.py) & [test_pg_integration.py](../../../tests/runtime/test_pg_integration.py)
- Updated `test_runtime_permission_denied_on_direct_delete_and_control_proc` to call the new 9-arg `s3_credential_expire` signature.
- Added `test_sweeper_rejects_invalid_batch_and_grace_reason` and `test_pgr003_atomic_expiry_idempotent_concurrent_and_isolated` covering:
  - Runtime login denied `EXECUTE` on `s3_credential_expire`
  - Maintenance login denied direct `UPDATE udas.credentials` and direct `INSERT udas.audit_events`
  - Cross-tenant expiry rejected under Tenant A context
  - Transaction rollback atomicity (credential remains `active`, zero partial audit rows)
  - Concurrent 2-worker sweeper race (`ThreadPoolExecutor(max_workers=2)`): every Tenant A elapsed credential expired **once** with **exact 1** Class-A `audit_events` + `audit_outbox` + `audit_outbox_delivery` (`pending`) row and **0** `transition_gates` rows
  - Tenant B credential untouched by Tenant A sweep
  - Idempotent repeated sweep (`expired == 0`)

---

## 2. Live PostgreSQL `17.12` Bring-Up Defects Found & Fixed

1. **`ALTER FUNCTION ... OWNER TO udas_maintenance_owner` failed** (`permission denied for schema udas`) because `80_grants.sql` revokes bootstrap `CREATE` privileges. Fixed by scoped `GRANT CREATE` / `ALTER FUNCTION` / `REVOKE CREATE`.
2. **`udas_maintenance_owner` lacked `SELECT` on `udas.audit_events`** (required by `tg_audit_outbox_insert_guard`). Added explicit `GRANT SELECT`.
3. **`udas_maintenance_owner` lacked `SELECT` on `udas.policy_versions`** (required by `tg_credentials_guard`). Added explicit `GRANT SELECT` (existing RLS policy already includes `udas_maintenance_owner`).
4. **Eliminated direct `UPDATE` need for sweeper:** moved `FOR UPDATE SKIP LOCKED` inside `SECURITY DEFINER` `udas.s3_credential_expire(..., p_skip_locked=true)`.

---

## 3. Verification Results (All Executed in This Run)

| Check | Result | Notes |
|---|---|---|
| Additive SQL migration `95_pgr003_credential_expiry.sql` | **PASS (exit `0`)** | Applied cleanly to `udas_m15_test` (PostgreSQL `17.12`). |
| `90_schema_postconditions.sql` | **PASS (exit `0`)** | All catalog assertions passed after `95_pgr003_credential_expiry.sql`. |
| Live PG `17.12` + FastAPI pytest (`tests/runtime/`) | **`37 passed, 1 warning` (`8.66s`)** | **0 skipped, 0 failed.** Includes `test_pgr003_atomic_expiry_idempotent_concurrent_and_isolated` and `test_expiry_boundary_enforced_by_db_clock`. Ephemeral passwords for `t_rt_login`, `t_ctrl_login`, `t_maint_login`, and `postgres` reset to `PASSWORD NULL` on exit. Warning is non-blocking `StarletteDeprecationWarning`. |
| M1.1–M1.4 unit regression (`unittest`) | **`92/92 OK` (`0.075s`)** | Verified earlier in this session; protected source untouched. |
| Protected file SHA-256 hashes | **`33/33 OK`** | Verified against `/tmp/opencode/udas_src_tests_before.sha256`. |
| Python compile check (`compileall`) | **Exit `0`** | Verified clean. |

---

## 4. Remaining Limitations & Security Implications

- **Deployment config unresolved (Workstream E):** sweep interval, per-tenant batch size, statement/lock timeouts, and overdue-lag alert threshold must be configured per environment.
- **No daemon scheduler loop yet:** `ExpirySweeper.sweep_tenant()` is implemented and tested, while a multi-tenant scheduler loop and operational alerting belong to deployment orchestration.
- **Audit outbox export pending (Workstream C):** `audit_outbox_delivery` rows remain in `'pending'` until the dedicated exporter (`udas_exporter_grp`) is implemented.
- **No IRA acknowledgement:** ordinary Class-A `audit_events`/`audit_outbox` records are **not** IRA acknowledgements (`DEC-15`).
- **Clean-rebuild migration order:** `95_pgr003_credential_expiry.sql` is an additive post-`90` migration and must be executed **after** `00`–`90` on fresh databases (manifest update can be performed when finalizing M1.5 acceptance).
- **Non-blocking warning:** `StarletteDeprecationWarning` for `httpx` with `starlette.testclient`.
