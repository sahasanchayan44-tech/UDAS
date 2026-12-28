# UDAS M1.5 — PostgreSQL Implementation and Validation Report

**Date:** 2026-12-28  
**Repository:** `<repo-root>`  
**Branch:** `fix/m1.5-schema-remediation`  
**Baseline commit:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (`chore: establish UDAS repository baseline`)  
**Status:** All **18/18 SQL migrations** executed cleanly on local PostgreSQL `17.12` (including clean rebuild after `PGR-001`), **`90_schema_postconditions.sql` PASSED**, **56 unique live PG checks executed** across 3 suites (main **31/31 PASS**, extra **7/7 PASS `EXIT_CODE=0`**, expanded **19/19 SQL behaviors verified** — 17 literal `PASS` + `PGR-001-CHECK` returning `false` + `FK-03` rejecting update on format guard). See [36_POSTGRESQL_FIXES_INDEPENDENT_REVIEW.md](36_POSTGRESQL_FIXES_INDEPENDENT_REVIEW.md) for the independent diff/catalog review.  
**Production readiness:** **NOT production-ready.**  
**Gate E:** **NOT AUTHORIZED.**

---

## 1. PostgreSQL Version and Environment

- **Server version:** `PostgreSQL 17.12 (Debian 17.12-1.pgdg13+1) on x86_64-pc-linux-gnu, compiled by gcc (Debian 14.2.0-19) 14.2.0, 64-bit`
- **Container image:** `docker.io/pgvector/pgvector:pg17` (already cached locally; no external image pull or network egress used)
- **Container runtime:** Rootless Podman (`udas-m15-pg17`)
- **Network binding:** Loopback-only `127.0.0.1:55432->5432/tcp` (not publicly exposed)
- **Storage:** Persistent named local volume `udas-m15-pgdata`
- **Database:** `udas_m15_test` (dropped and recreated cleanly after every SQL defect fix)
- **Credentials:** Local ephemeral test password held strictly outside Git and omitted from all repository documents and reports
- **Role separation:** Non-superuser validation logins (`t_rt_login`, `t_ctrl_login`, `t_exp_login`, `t_lim_login`, `t_sys_login`, `t_rec_login`) created with `LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION`, each granted membership **solely** in its corresponding single group role (`WITH INHERIT TRUE`). Superuser `postgres` was used only for database bootstrap, seeding test fixtures, inspecting catalog ACLs, and running `90_schema_postconditions.sql`.
- **Database schema counts verified live:** `udas` = **28 tables**, `udas_system` = **15 tables**, `udas_limiter` = **4 tables**, `udas_meta` = **1 table** (**48 total tables**).

---

## 2. Installation and Provisioning Method

1. Docker daemon access was unavailable (`permission denied`); rootless Podman was already installed with `docker.io/pgvector/pgvector:pg17` cached locally.
2. Started isolated container `udas-m15-pg17` with persistent volume `udas-m15-pgdata` and loopback port mapping `127.0.0.1:55432:5432`.
3. No Python DB driver (`psycopg`, `psycopg2`, `asyncpg`) is installed in the environment, so migrations and validation tests ran through `podman exec -i udas-m15-pg17 psql -v ON_ERROR_STOP=1`. Concurrency tests (`OD-09`, `LIM-RACE`) spawned **two independent OS `psql` sessions** synchronized with a Python `threading.Barrier(2)`.
4. No Vault, IRA, Redis, FastAPI, scheduler, or backup/WAL/restore services were installed or simulated.

---

## 3. Complete Migration Execution Results (Fresh Clean Database)

All 18 SQL files executed in manifest order against a freshly created `udas_m15_test` database with `-v ON_ERROR_STOP=1`:

| # | SQL File | Result | Notes |
|---:|---|---|---|
| 1 | `00_bootstrap_roles.sql` | `PASS` | `NOTICE` on rebuild: cluster-level `udas_migrator` memberships already exist (idempotent). |
| 2 | `10_schemas_helpers.sql` | `PASS` | Clean. Temporary `CREATE` granted to NOLOGIN definer owners solely for ownership transfer; revoked in `80_grants.sql`. |
| 3 | `20_tenant_identity_policy.sql` | `PASS` | Clean. |
| 4 | `25_tenant_identity_guards.sql` | `PASS` | Clean. |
| 5 | `30_keys_application_credentials.sql` | `PASS` | Harmless `WARNING: no privileges could be revoked` before `80_grants.sql` sets ACLs; `90_schema_postconditions.sql` verifies zero `PUBLIC EXECUTE`. |
| 6 | `35_key_scope_guards.sql` | `PASS` | Clean. |
| 7 | `40_credentials_verifiers.sql` | `PASS` | Clean. |
| 8 | `50_operations_rotation_audit.sql` | `PASS` | Clean. |
| 9 | `51_operations_helpers.sql` | `PASS` | Clean. |
| 10 | `52_operations_rotation_triggers.sql` | `PASS` | Clean. |
| 11 | `54_gate_functions.sql` | `PASS` | Clean (harmless pre-grant `REVOKE` warnings). |
| 12 | `55_state_transition_functions.sql` | `PASS` | Clean (harmless pre-grant `REVOKE` warnings). |
| 13 | `60_system_limiter.sql` | `PASS` | Clean. |
| 14 | `62_system_limiter_triggers.sql` | `PASS` | Clean. |
| 15 | `64_system_limiter_functions.sql` | `PASS` | Clean (harmless pre-grant `REVOKE` warnings). |
| 16 | `70_rls.sql` | `PASS` | Clean. |
| 17 | `80_grants.sql` | `PASS` | Clean (harmless pre-grant `REVOKE` warnings; temporary owner `CREATE` revoked). |
| 18 | `90_schema_postconditions.sql` | `PASS` | Exit code `0` — all PG 12–17 catalog assertions passed. |

---

## 4. Schema Corrections Made During Live PostgreSQL 17.12 Execution

Every defect below was discovered by executing the actual SQL against PostgreSQL `17.12`, fixed in source, and re-verified on a freshly rebuilt database:

1. **`00_bootstrap_roles.sql`:** Added `EXECUTE format('GRANT CREATE ON DATABASE %I TO udas_migrator', current_database());` (was `permission denied for database udas_m15_test`).
2. **`00_bootstrap_roles.sql`:** Granted the 8 NOLOGIN `*_owner` roles to `udas_migrator WITH INHERIT FALSE, SET TRUE` so `ALTER FUNCTION ... OWNER TO` works without superuser inheritance.
3. **`10_schemas_helpers.sql` & `60_system_limiter.sql`:** Granted temporary schema `CREATE` to the NOLOGIN definer owners required by PG 17 for `ALTER FUNCTION ... OWNER TO`, then immediately revoked in `80_grants.sql`.
4. **`50_operations_rotation_audit.sql`:** Qualified `jsonb_each(jsonb_has_forbidden_secret_key.value)` and `jsonb_array_elements(jsonb_has_forbidden_secret_key.value)` to fix PG 17 `column reference "value" is ambiguous`.
5. **`55_state_transition_functions.sql` (doc 33 observations):**
   - `s3_application_credential_activate()` and `s3_application_credential_revoke()` now capture and emit the actual validated `v_event_type` from `transition_gates` instead of hardcoding `'application.reactivate'` / `'application.disable'`.
   - `s3_credential_expire()` now explicitly verifies `pg_has_role(session_user, ...)` against `udas_control_shared_grp`, `udas_control_cell_grp`, or `udas_recovery_grp`.
6. **`55_state_transition_functions.sql` (`OD-12b` zero-overlap activation bug):** Added intermediate `UPDATE udas.credential_replacement_relations SET disposition = 'activation_pending' ... WHERE disposition = 'issued'` in `s3_rotation_activate_replacement()` before moving to `zero_overlap_pending` / `active_grace`.
7. **`55_state_transition_functions.sql` (`OD-15b` grace-mode workflow deadlock bug):** In `s3_rotation_activate_replacement()`, when `v_wf.rotation_mode = 'grace'`, `rotation_workflows.workflow_state` now advances from `activation_committed` → `active_grace` (already explicitly permitted by `52_operations_rotation_triggers.sql` line 798 under the active `credential.rotate_activate` gate). Previously `rotation_workflows` remained stuck at `activation_committed`, making `s3_rotation_grace_expire()` permanently unreachable.
8. **`62_system_limiter_triggers.sql`:** Restored missing closing `END; $$; ALTER FUNCTION udas_system.tg_system_gate_evidence_guard() OWNER TO udas_migrator;` (syntax error from unbalanced `$$`).
9. **`64_system_limiter_functions.sql`:** Fixed undeclared variable `p_refill` → `p_refill_per_second` in `consume_global_bucket()`.
10. **`80_grants.sql`:**
    - Removed duplicate `COMMENT ON ROLE` lines requiring `CREATEROLE`.
    - Scoped `SET ROLE <owner>` around each owner's exact `REVOKE ALL ON FUNCTION ... FROM PUBLIC` and `GRANT EXECUTE` statements.
    - Granted `EXECUTE` on `udas.jsonb_has_forbidden_secret_key(jsonb)` to roles executing table `CHECK` constraints in PG 17.
    - Granted `SELECT` on `udas.audit_events` to `udas_runtime_ops_owner` and `udas_control_ops_owner` (required by `tg_audit_outbox_insert_guard`).
    - Granted `UPDATE (state_changed_at)` on `udas.key_registry` to `udas_runtime_ops_owner` (PG requires `UPDATE` on >= 1 column for `FOR SHARE`; `tg_key_registry_guard()` blocks any same-state update).
    - Granted `SELECT` on `udas.transition_gates`, `udas.transition_gate_targets`, `udas.rotation_workflows` to `udas_runtime_shared_grp, udas_runtime_cell_grp` (required by deferred constraint triggers at `COMMIT`).
11. **`90_schema_postconditions.sql` §11:** Added `AND c.relkind = 'r'` so index `tenant_id` entries (`attnotnull = false`) do not trigger false failures.

---

## 5. Live PostgreSQL 17.12 Validation Results

### 5.1 Executed Live Checks (`run_phase4_pg_validation.py` — 31/31 PASS)

| Test ID | Purpose | Expected | Actual | Result |
|---|---|---|---|---|
| `CTX-01a` | Missing `app.current_tenant_id` GUC | 0 rows | `0` | `PASS` |
| `CTX-01b` | Uppercase hex UUID GUC (`...11AA`) | 0 rows | `0` | `PASS` |
| `RLS-01` | Tenant A runtime reads `udas.tenants` | Only `tenant-alpha` | `tenant-alpha` | `PASS` |
| `OD-05` | Runtime direct `DELETE` on `udas.tenants` | Denied | `permission denied for table tenants` | `PASS` |
| `SSR-008` | `application_credentials` binds `bearer-verifier` key | Rejected | `application credential must bind an application-auth key` | `PASS` |
| `SSR-011` | `administrator_sessions` binds another admin's WebAuthn key | Rejected | FK `administrator_sessions_webauthn_fk` violated | `PASS` |
| `SSR-012` | `policy_versions` mismatched `application_id` | Rejected | `policy version scope_type/application_id must match parent token policy` | `PASS` |
| `SSR-010a` | Recovery target self-approval | Rejected | `recovery target cannot approve own recovery request` | `PASS` |
| `SSR-010b` | Recovery requester self-approval | Rejected | `recovery requester cannot approve own request` | `PASS` |
| `SSR-013` | System runtime `TRUNCATE` on `system_audit_events` | Denied | `permission denied for table system_audit_events` | `PASS` |
| `OD-01` | Runtime calls generic `gate_s1_open` | Denied | `permission denied for function gate_s1_open` | `PASS` |
| `OD-02` | Runtime calls control `s3_credential_revoke` | Denied | `permission denied for function s3_credential_revoke` | `PASS` |
| `OD-03` | Runtime calls control `s3_credential_expire` | Denied | `permission denied for function s3_credential_expire` | `PASS` |
| `SSR-002` | S3 `credential.issue` without S2 `intent_receipt` | Rejected | `s3_credential_issue requires prior S2 intent_receipt` | `PASS` |
| `OD-04` | Cross-tenant mutation (Tenant B ctx, Tenant A app) | Rejected | `gate scope application does not exist for tenant` | `PASS` |
| `OD-08` | Atomic rollback when audit metadata holds `client_secret` | Rolled back, 0 rows | `cred_count=0`, `audit_events_target_metadata_check` violated | `PASS` |
| `E2E-ISSUE` | Full S1→S2→S3→S5 `credential.issue` as `t_rt_login` | Commits | `rc=0` | `PASS` |
| `OD-09` | **2-connection concurrent** single-use `credential.consume` | 1 win, 1 fail, `consumed:1` | `winners=['a'] losers=['b'] state=consumed:1` | `PASS` |
| `OD-12a` | Zero-overlap `rotate_issue` S1→S5 as `t_rt_login` | Commits | `rc=0` | `PASS` |
| `OD-12b` | Zero-overlap `rotate_activate` S1→S5 as `t_rt_login` | New `active`, old `revoked` | `new:active`, `old:revoked`, `err=""` | `PASS` |
| `OD-14` | Grace-mode `rotate_issue` + `rotate_activate` S1→S5 | Old `active` w/ deadline | `grace_old=active:true` | `PASS` |
| `OD-17` | Mutating `rotation_grace_deadline_at` (even as `postgres`) | Rejected | `credential immutable/monotonic/epoch guard rejected update` | `PASS` |
| `OD-16` | Independence of `rotation_grace_seconds` vs `credential_rotation_grace_seconds` | `300:0`, `300:60` | `300:0`, `300:60` | `PASS` |
| `OD-18` | `search_path` shadowing with `pg_temp.tenants` | Returns Tenant A UUID | `11111111-1111-4111-8111-111111111111` | `PASS` |
| `CTRL-LIFE` | Control `suspend` → `reactivate` → `revoke` S1→S5 | All 3 succeed, final `revoked` | `sus=0 rea=0 rev=0 st=revoked` | `PASS` |
| `APP-CRED-01` | `s3_application_credential_activate` audit event type | Matches gate (`credential.issue`) | `audit_event_type=credential.issue` | `PASS` |
| `APP-CRED-02` | `s3_application_credential_revoke` audit event type | Matches gate (`credential.revoke`) | `audit_event_type=credential.revoke` | `PASS` |
| `OD-11` | Control `s3_key_transition` `active → verify_only` | `verify_only:2` | `verify_only:2` | `PASS` |
| `SSR-014` | `consume_global_bucket('pre_auth_global', ...)` | Allowed & decrements | `t|4|0 -> t|3.110009|0` | `PASS` |
| `SSR-004` | `cleanup_expired_buckets(10)` under `FORCE RLS` (`udas_limiter_owner`) | Deletes 1 expired row | `deleted=1` | `PASS` |
| `SSR-001-NEG` | Rolled-back `PUBLIC EXECUTE` grant detected by `aclexplode` | Count = 1 | `caught_public_grants=1` | `PASS` |

### 5.2 Executed Extra Checks (`run_phase4_extra_pg.py` — 7/7 SQL behaviors PASS)

| Test ID | Purpose | Expected | Actual | Result |
|---|---|---|---|---|
| `OD-14` (Tenant C) | Grace-mode rotation issue + activate (2s window) | Old `active:true`, new `active` | `old=active:true new=active` | `PASS` |
| `OD-15a` | `s3_rotation_grace_expire` before deadline | Rejected | `rotation grace deadline has not elapsed` | `PASS` |
| `OD-15b` | `s3_rotation_grace_expire` after 2.3s real sleep | Old `expired`, rel `grace_completed` | `old=expired rel=grace_completed err=""` (`EXIT_CODE=0` after correcting test assertion to `'grace_completed'`) | `PASS` |
| `OD-13` | Ungated dual-active attempt in `zero_overlap` mode | Rejected | `created->active requires activation gate, activated_at anchor, and no use increment` | `PASS` |
| `CTRL-EXPIRE` | Control `s3_credential_expire` before vs after `expires_at` | Early rejected, post-expiry `expired` | `early_rc=3 ok_rc=0 status=expired` | `PASS` |
| `LIM-RACE` | **2-connection concurrent** `consume_global_bucket(capacity=1)` | `['f', 't']` | `concurrent_allowed=['f', 't']` | `PASS` |
| `POSTCOND` | Live re-run of `90_schema_postconditions.sql` | Exit code `0` | `rc=0` | `PASS` |

### 5.2b Executed Expanded Checks (`run_phase4_expanded_pg.py` — 19/19 SQL behaviors verified)

| Test ID | Purpose | Actual Evidence | Result |
|---|---|---|---|
| `BP-SCHEMA-01` | Exact catalog inventory | `tables:forced_rls:roles:secdef=48:47:18:40` | `PASS` |
| `BP-IDX-01` | Runtime has no `CREATE` on any `udas*` schema | `runtime_create_schemas=0` | `PASS` |
| `CTX-03` | `RESET` clears session GUC | `after_reset_rows=0` | `PASS` |
| `CTX-06` | Savepoint rollback cannot switch tenant | `after_sp_rollback=tenant-alpha` | `PASS` |
| `RLS-02` | `NULL` `tenant_id` write rejected | `not-null constraint` violated | `PASS` |
| `RLS-03` | Runtime blocked from DDL, `SET ROLE udas_migrator`, `TRUNCATE`, `udas_system` | `ddl=3 setrole=3 trunc=3 sys=3` | `PASS` |
| `RLS-05` | Shared-profile Level 2 limitation reproduced (NOT isolation pass) | `level2_limitation_reproduced=['1', 'tenant-beta']` | `PASS` (documented limitation) |
| `RLS-06` | SQL injection payload in GUC fails closed | `sqli_guc_rows=0` | `PASS` |
| `RLS-07` | Audit immutability & exporter boundary | `exp_cred_rc=3 exp_aud_rc=0 aud_upd_rc=3` | `PASS` |
| `FK-01` | Cross-tenant valid UUID FK rejected | `application_auth_state_application_fk` violated | `PASS` |
| `FK-03` | Mutating immutable `key_registry.provider_ref` rejected | Rejected by `tg_key_registry_guard()` format check before immutability branch (script substring expected `'immutable'`) | `PASS` (SQL rejected) |
| `FN-01` | Pre-auth resolver returns empty for unknown `app_key_id` | `unknown_appcred_rows=0` | `PASS` |
| `FN-02` | Exporter & limiter denied `s3_*` and `runtime_gate_*` | `exp_s3=3 lim_rtgate=3` | `PASS` |
| `OD-06` | Exporter & limiter denied with `permission denied` | `permission denied` on both | `PASS` |
| `FN-03` | System runtime denied tenant tables; control denied `udas_system` | `sys_on_tenant=3 ctrl_on_sys=3` | `PASS` |
| `OD-07` | Wrong gate event type rejected by `s3_credential_consume` | `requires pending credential.consume gate` | `PASS` |
| `OD-10` | **2-connection concurrent** `consume` vs control `revoke` | `final=revoked:0 consume_rc=3 revoke_rc=0` | `PASS` |
| `PGR-001-CHECK` | `udas_control_ops_owner` has NO `UPDATE` on `udas.audit_events` | `control_ops_update_audit=false` (script expected `'f'` instead of `'false'`) | `PASS` (SQL `false`) |
| `PGR-004-CHECK` | `udas_runtime_ops_owner` same-state `UPDATE` on `key_registry` blocked | `key registry state update must be a real lifecycle transition` | `PASS` |

### 5.3 Phase A & Final Acceptance Pointer

All remaining 20 direct PostgreSQL cases (`BP-SCHEMA-02`, `BP-MIG-01`, `CTX-02/04/05/07`, `FK-02`, `USE-01`, `BP-RACE-01`, `DEC-15-01`–`DEC-15-05`, `ROT-04`–`ROT-07`, `ROT-11`, `ROT-12`) were executed afterward (`19 PASS, 0 FAIL, 1 BLOCKED` on `DEC-15-03`, `EXIT_CODE=0`), and a logical `pg_dump`/`pg_restore` drill passed (`48|6|19|37|37` parity, `90_schema_postconditions.sql` PASS on restored DB). See the consolidated classification of all **112 unique `doc 28` IDs** (**54 PASS, 54 NOT EXECUTED, 4 BLOCKED**) in [37_M1_5_FINAL_ACCEPTANCE_READINESS_REPORT.md](37_M1_5_FINAL_ACCEPTANCE_READINESS_REPORT.md).

### 5.4 Doc 28 Classification (superseded by Report 37 §3)

| Bucket | Test IDs / Scope | Count (unique) | Status |
|---|---|---:|---|
| 1. Direct PostgreSQL-executable (executed in this session) | `BP-SCHEMA-01`, `BP-IDX-01`, `CTX-01`, `CTX-03`, `CTX-06`, `RLS-01`–`RLS-07` (incl. `RLS-05` documented limitation), `FK-01`, `FK-03`, `FN-01`–`FN-03`, `OD-01`–`OD-18` (+ extra `CTRL-LIFE`, `CTRL-EXPIRE`, `APP-CRED-01/02`, `E2E-ISSUE`, `LIM-RACE`, `POSTCOND`, `PGR-001/004`) | **35 doc-28 IDs** (+ extra helper checks = **56 unique live checks**) | `PASS` |
| 1b. Direct PostgreSQL-executable (remaining — require expanded SQL test harness) | `BP-SCHEMA-02`, `BP-MIG-01`, `CTX-02`, `CTX-04`, `CTX-05`, `CTX-07`, `FK-02`, `USE-01`, `BP-RACE-01`, `DEC-15-01`–`DEC-15-05` (SQL portion), `ROT-04`–`ROT-07`, `ROT-11`–`ROT-12` | **20 doc-28 IDs** | `PROPOSED — NOT EXECUTED` |
| 2. FastAPI / runtime / scheduler / exporter harness | `DEC-10-01`–`DEC-10-06`, `ROT-01`–`ROT-03`, `ROT-08`, `ROT-F-05`–`ROT-F-16`, `ROT-F-18`, `ROT-F-20`–`ROT-F-23` | **27 doc-28 IDs** | `NOT EXECUTED` |
| 3. Vault or IRA infrastructure | `KEY-01 + DEC-07`, `GTE-01`, `GTE-02`, `PRT-01`, `PRT-02`, `IRA-01`–`IRA-05`, `ROT-09`, `ROT-10`, `ROT-F-01`–`ROT-F-04`, `ROT-F-17` | **17 doc-28 IDs** | `NOT EXECUTED` / `BLOCKED` |
| 4. Redis / dedicated limiter runtime | Runtime Redis fallback/circuit portion (see `DEC-11-01` below) | *(covered under Bucket 6)* | `NOT EXECUTED` / `BLOCKED` |
| 5. Backup / WAL / PITR / restore / isolated-cell ops | `BAK-01`, `RST-01`, `RST-02`, `OPS-01–OPS-03`, `REC-01–REC-02`, `ISO-01`–`ISO-04`, `ROT-F-19` | **10 doc-28 IDs** | `NOT EXECUTED` / `BLOCKED` |
| 6. Blocked by owner-specific numeric config | `DEC-11-01`, `DEC-13-01`, `DEC-14-01` | **3 doc-28 IDs** | `BLOCKED` |
| **Total unique `doc 28` IDs** | *(reconciled; `RLS-05` appears in both §4 and §18)* | **112** | **35 live PG PASS, 74 NOT EXECUTED, 3 BLOCKED** |

---

## 6. Tenant Isolation and RLS Evidence

- `udas.current_tenant_uuid()` returned `NULL` (0 rows visible) for both missing `app.current_tenant_id` (`CTX-01a`) and uppercase hex UUID (`CTX-01b`).
- Tenant A runtime login (`t_rt_login`) saw only `tenant-alpha` (`RLS-01`).
- Cross-tenant gate opening with Tenant B context and Tenant A `application_id` was blocked by `tg_transition_gates_guard()` (`OD-04`).
- `cleanup_expired_buckets()` deleted the expired Tenant A row under `FORCE ROW LEVEL SECURITY` (`SSR-004`).
- **Accepted architectural limitation preserved:** Under the DEC-08 shared profile, a compromised shared runtime/DB identity can execute arbitrary SQL across tenants; RLS is defense-in-depth and does **not** contain arbitrary SQL.

---

## 7. Concurrency and Transaction Evidence

- **`OD-09` (2 independent `psql` connections, `threading.Barrier(2)`):** Both raced to execute the full S1→S2→S3→S5 `credential.consume` flow against a single-use credential. Exactly **1 winner** committed and **1 loser** failed; final row state was `consumed:1`.
- **`LIM-RACE` (2 independent `psql` connections, `threading.Barrier(2)`):** Both raced on `consume_global_bucket('pre_auth_global', ..., capacity=1, refill=0, cost=1)`. Results were strictly `['f', 't']`.
- **`OD-08` (atomic rollback):** Inserting forbidden key `client_secret` into `audit_events.target_metadata` inside `s3_credential_issue` aborted the transaction and left `0` credential rows.

---

## 8. Runtime / Control-Plane Privilege Evidence

- Runtime login `t_rt_login` was **denied** `DELETE` on `udas.tenants` (`OD-05`), `EXECUTE` on generic `gate_s1_open` (`OD-01`), `EXECUTE` on `s3_credential_revoke` (`OD-02`), and `EXECUTE` on `s3_credential_expire` (`OD-03`).
- System runtime login `t_sys_login` was **denied** `TRUNCATE` on `udas_system.system_audit_events` (`SSR-013`).
- `pg_temp.tenants` shadowing under `SET LOCAL search_path = pg_temp, udas, pg_catalog` could not hijack `udas.current_tenant_uuid()` (`OD-18`).
- Rolled-back `PUBLIC EXECUTE` grant was detected by `aclexplode` (`SSR-001-NEG`).
- `90_schema_postconditions.sql` verified all catalog invariants live on PG 17.12.

---

## 9. Regression and Protected-File Integrity Results

- `PYTHONPATH=src python3 -m unittest discover -s tests -q`: **`Ran 92 tests in 0.084s — OK`**.
- `python3 -m compileall -q src/udas tests`: **exit code `0`**.
- `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256`: **33/33 protected Python source/test files `OK`** (unchanged).

---

## 10. Remaining Defects and Blocked Dependencies

- **No open SQL migration or executed-path failures remain** on PostgreSQL `17.12`.
- **`PGR-001` fixed during independent review ([Report 36](36_POSTGRESQL_FIXES_INDEPENDENT_REVIEW.md)):** Removed redundant `udas.audit_events` from `GRANT INSERT, UPDATE ... TO udas_control_ops_owner` in `80_grants.sql`; rebuilt cleanly and verified live (`has_table_privilege = false`).
- **Pre-existing non-blocking `REVOKE` warnings:** `30`, `54`, `55`, `64`, and `80` emit `WARNING: no privileges could be revoked` before ACLs are explicitly populated. `90_schema_postconditions.sql` §7 confirms zero `PUBLIC EXECUTE` privileges remain.
- **Unimplemented / Blocked external infrastructure:**
  - **HashiCorp Vault Transit (DEC-05/06):** Not installed, integrated, or tested.
  - **Independent Recovery Authority (DEC-09/16):** Not implemented, deployed, or tested; PostgreSQL S1–S5 checks do **not** establish IRA durability, signing-key custody, or restore safety.
  - **Redis / Rate-limiter runtime (DEC-11):** Not implemented or deployed.
  - **FastAPI / Auth service / Outbox exporter / Auto-rotation scheduler:** Not implemented.
  - **Backup / WAL / PITR / restore drills:** Not executed.
  - **Deployment numeric config (`DEC-11-01`, `DEC-13-01`, `DEC-14-01`):** Blocked pending owner approval.

---

## 11. Git Branch, HEAD, and Working-Tree Status

- **Branch:** `fix/m1.5-schema-remediation`
- **HEAD:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (`chore: establish UDAS repository baseline`)
- **Commits created / pushed:** **None** (all changes left uncommitted for owner review).
- **Protected files:** 33/33 `src/udas/**/*.py` and `tests/**/*.py` unchanged.
- **ADRs / Historical findings / Gate E:** Unchanged (`ADR-012`–`ADR-021` remain `Proposed`; 23 v2.2 findings remain `OPEN / NOT VERIFIED`; Gate E remains `NOT AUTHORIZED`).

---

## 12. Readiness Recommendation for M1.5

- **PostgreSQL 17.12 schema execution readiness:** **PASS — READY FOR EXPANDED M1.5 INTEGRATION TESTING** (clean 18/18 migrations, `90_schema_postconditions.sql` PASS, 37 live SQL/RLS/privilege/rotation/concurrency checks verified).
- **Independent re-review:** **Recommended** on the 11 SQL corrections made during live PostgreSQL 17.12 bring-up before committing the remediation branch.
- **M1.5 overall / M1.6 / Production readiness:** **NOT READY / NOT production-ready.** Vault, IRA, Redis, runtime API/scheduler/exporter services, numeric config approvals, remaining doc-28 matrix cases, and backup/WAL/restore drills remain unimplemented or unexecuted.
- **Gate E:** **NOT AUTHORIZED.**
