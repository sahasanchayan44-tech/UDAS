# UDAS M1.5 — PostgreSQL Schema Remediation Implementation Report

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation` (branched from `main` at `8c83e204c86dbcc2f57f226dd2f831b227f68ec5`)  
**Commit status:** **Not committed** (working tree changes presented for review).  
**Infrastructure status:** No PostgreSQL, HashiCorp Vault, IRA, Redis, or backup/WAL/restore instance available locally. **Zero SQL statements executed against PostgreSQL.**

> **Non-claims & governance notice:** Fixing source-level SQL does **not** constitute PostgreSQL runtime validation, finding closure (`VERIFIED` or `ACCEPTED_RISK`), ADR status change, Gate E authorization, or production readiness. All 23 historical v2.2 findings remain `OPEN / NOT VERIFIED`; `ADR-012`–`ADR-021` remain `Proposed`; Gate E remains **NOT AUTHORIZED**.

---

## 1. Complete Finding Disposition (`SSR-001`–`SSR-024`)

| ID | Orig. Sev | Final Disposition | File(s) Changed | Summary of Action |
|---|---|---|---|---|
| `SSR-001` | HIGH | **Fixed (static — NOT EXECUTED)** | `90_schema_postconditions.sql` | Rewrote catalog assertions for PG 12–17: `pg_get_constraintdef(con.oid)`, `aclexplode()` (`grantee = 0` for `PUBLIC`), exact `proconfig` `search_path` equality, `is_registered_critical_event_type()` behavioral check, named composite FKs, explicit `RAISE EXCEPTION` in §10, 19-function `SECURITY DEFINER` allowlist, `udas_system` `DELETE`/`TRUNCATE` prohibition, and role-attribute check |
| `SSR-002` | HIGH | **Fixed (static — NOT EXECUTED)** | `52_operations_rotation_triggers.sql`, `54_gate_functions.sql`, `62_system_limiter_triggers.sql`, `64_system_limiter_functions.sql`, `80_grants.sql` | Added `udas.gate_s2_intent_receipt()` and `udas_system.system_gate_s2_intent_receipt()` (`SECURITY DEFINER`, dedicated owners, fixed `search_path`, `PUBLIC` revoked, `EXECUTE` granted); enforced S2 `intent_receipt` before S3 `state_committed`, 4-phase count on S5 `finalized`, and `ledger_id` / monotonic `record_seq` match on S4 `association_receipt` |
| `SSR-003` | HIGH | **Fixed (static — NOT EXECUTED)** | `52_operations_rotation_triggers.sql` | Removed premature `old_status = 'active'` check for `zero_overlap_pending` in `BEFORE UPDATE`; added `DEFERRABLE INITIALLY DEFERRED` constraint trigger `credential_replacement_relations_s3_postcheck` asserting commit-time `old = revoked(rotation_superseded, rotated_out=true)` / `replacement = active` for `zero_overlap_pending` and matching `grace_deadline_at` for `active_grace` |
| `SSR-004` | HIGH | **Fixed (static — NOT EXECUTED)** | `64_system_limiter_functions.sql` | Required `v_tenant := udas.current_tenant_uuid()` in `cleanup_expired_buckets()` and filtered `application_source_buckets` / `credential_buckets` by `tenant_id = v_tenant` (no cross-tenant permission added) |
| `SSR-005` | HIGH | **Fixed (static — NOT EXECUTED)** | `80_grants.sql` | Added `GRANT SELECT ON udas.credentials, udas.policy_versions TO udas_control_ops_owner;` for `tg_rotation_workflows_guard()` invoked by `rotation_create_workflow()` |
| `SSR-006` | HIGH | **Blocked — Owner Decision Required** | *(Held per §2 governance rule)* | `25_OWNER_DECISION_APPROVAL_RECORD.md` does not explicitly authorize the exact S3 `SECURITY DEFINER` mutation procedure surface vs. minimal column-level DML grants. Concise proposal recorded in §4 below |
| `SSR-007` | HIGH | **Blocked — Owner Decision Required** | *(Held per §2 governance rule)* | `25_OWNER_DECISION_APPROVAL_RECORD.md` does not specify whether runtime logins directly invoke gate functions for `credential.issue`/`consume`/rotation events or route through the control plane. Proposal recorded in §4 below |
| `SSR-008` | HIGH | **Fixed (static — NOT EXECUTED)** | `30_keys_application_credentials.sql` | Added `UNIQUE (tenant_id, key_id, scope_id, purpose)` on `udas.key_registry`, included `key_purpose` in `application_credentials_key_fk`, and added `kr.purpose = 'application-auth'` check in `tg_application_credentials_guard()` |
| `SSR-009` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `60_system_limiter.sql`, `62_system_limiter_triggers.sql` | Added guard triggers for all 4 `udas_system.platform_administrator_*` sub-tables (`webauthn`, `sessions`, `recovery_requests`, `recovery_approvals`) including quorum, no target self-approval, and `decided_at >= created_at` |
| `SSR-010` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `20_tenant_identity_policy.sql`, `25_tenant_identity_guards.sql` | Added `decided_at >= created_at` CHECK; blocked target self-approval, non-pending request approvals, and inactive approvers; required `count(DISTINCT approver_administrator_id) >= required_approvals` `'approve'` rows on `pending -> approved` |
| `SSR-011` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `20_tenant_identity_policy.sql` | Added `UNIQUE (tenant_id, administrator_id, id)` on `administrator_webauthn_credentials` and updated `administrator_sessions_webauthn_fk` to include `administrator_id` |
| `SSR-012` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `25_tenant_identity_guards.sql` | Added `tg_policy_versions_scope_guard()` `BEFORE INSERT` on `udas.policy_versions` enforcing matching `scope_type` and `application_id` against `udas.token_policies` |
| `SSR-013` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `80_grants.sql` | Replaced `GRANT ALL ON ALL TABLES IN SCHEMA udas_system` with explicit least-privilege `SELECT`/`INSERT`/`UPDATE` grants; zero `DELETE`, `TRUNCATE`, `REFERENCES`, or `TRIGGER` grants to non-migrator roles |
| `SSR-014` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `64_system_limiter_functions.sql` | Added 3-attempt bounded retry loop on `INSERT ... ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE` in all 3 consume functions (raises `40001` if still missing); standardized refill calculation on `p_refill_per_second` (**also fixed pre-existing undeclared `p_refill` bug in `consume_global_bucket()`!**) |
| `SSR-015` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `54_gate_functions.sql` | Validated `p_rotation_id` existence, matching `application_id`, and target credential inclusion inside `gate_s1_open()` for non-`rotate_issue` rotation events |
| `SSR-016` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `40_credentials_verifiers.sql`, `52_operations_rotation_triggers.sql` | Added `tg_revocations_insert_guard()` `BEFORE INSERT` on `udas.revocations` requiring `status = 'revoked'` and active `credential.revoke`/`credential.rotate_activate` gate; added gate-existence checks on `tg_rotation_workflows_guard()` state transitions |
| `SSR-017` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `51_operations_helpers.sql`, `80_grants.sql` | Added optional `p_gate_id uuid DEFAULT NULL` to `udas.has_gate_for_credential()` with transaction-local `app.current_gate_id` fallback binding mutations to exact gate ID; updated `EXECUTE` grant signature |
| `SSR-018` | MEDIUM | **Fixed (static — NOT EXECUTED)** | `54_gate_functions.sql`, `64_system_limiter_functions.sql` | Added `FOR UPDATE` to `gate_s3_state_committed()` initial gate `SELECT` and validated `p_pg_lsn > '0/0'::pg_lsn AND p_pg_lsn <= pg_current_wal_lsn()` in both tenant and system S3 functions |
| `SSR-019` | LOW | **Fixed (static — NOT EXECUTED)** | `50_operations_rotation_audit.sql` | Expanded `jsonb_has_forbidden_secret_key()` with compound secret key names and `udas_b1_<16B64>_` string-value prefix detection |
| `SSR-020` | LOW | **Fixed (static — NOT EXECUTED)** | `70_rls.sql` | Removed `udas_exporter_grp` from non-delivery `INSERT`/`UPDATE` RLS policies and removed `udas_runtime_shared_grp`/`udas_runtime_cell_grp` from all `INSERT`/`UPDATE` tenant RLS policies |
| `SSR-021` | LOW | **Blocked — Owner Decision Required** | *(Held per §2 governance rule)* | Separating `credential_rotation_grace_seconds` from key-rotation `rotation_grace_seconds` changes the automatic-rotation contract schema; awaiting owner confirmation (§4) |
| `SSR-022` | LOW | **Fixed (docs)** | `27_POSTGRESQL_SCHEMA_MANIFEST.md`, `90_schema_postconditions.sql` | Corrected 6 table PKs and updated table header to `48 tables: 47 forced-RLS + 1 udas_meta.schema_migrations` |
| `SSR-023` | INFO | **Fixed (static — NOT EXECUTED)** | `10_schemas_helpers.sql`, `54_gate_functions.sql`, `60_system_limiter.sql` | Switched `actor_in_role()` from `'MEMBER'` to `'USAGE'`; scoped `cleanup_terminal_operation_bindings()` lock to `FOR UPDATE OF b SKIP LOCKED`; changed `system_audit_legal_holds.hold_scope` from `'tenant'` to `'system'` |
| `SSR-024` | INFO | **Documented** | `60_system_limiter.sql` | Documented limiter FK coupling (`FOR KEY SHARE` locks on new-bucket inserts) and mandatory pre-auth gating ahead of `credential_buckets` |

**Bonus defect caught and fixed during Batch 2:** In `64_system_limiter_functions.sql` (`consume_global_bucket`), lines 393 & 402 referenced an **undeclared identifier `p_refill`** instead of `p_refill_per_second`, which would have raised a runtime error on every call. Fixed as part of `SSR-014`.

**Validation-count reconciliation completed:** Updated `28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md` (§19 & §21), `29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md` (§5), and `docs/PROJECT_STATUS.md` to the verified inventory: **95 physical rows / 94 unique IDs** (`RLS-05` appears in §4 and §18), **`0 EXECUTED`**, **`92 PROPOSED — NOT EXECUTED` (91 unique)**, **`3 BLOCKED`** (`DEC-11-01`, `DEC-13-01`, `DEC-14-01`).

---

## 2. Files Changed

- **Modified SQL files (15 of 17):**
  - `10_schemas_helpers.sql`, `20_tenant_identity_policy.sql`, `25_tenant_identity_guards.sql`, `30_keys_application_credentials.sql`, `40_credentials_verifiers.sql`, `50_operations_rotation_audit.sql`, `51_operations_helpers.sql`, `52_operations_rotation_triggers.sql`, `54_gate_functions.sql`, `60_system_limiter.sql`, `62_system_limiter_triggers.sql`, `64_system_limiter_functions.sql`, `70_rls.sql`, `80_grants.sql`, `90_schema_postconditions.sql` (15 SQL files modified; `00_bootstrap_roles.sql` and `35_key_scope_guards.sql` unchanged).
- **Modified documentation (4 files):**
  - `27_POSTGRESQL_SCHEMA_MANIFEST.md`, `28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md`, `29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md`, `docs/PROJECT_STATUS.md`.
- **Untracked files preserved/created:**
  - `docs/implementation/m1.5/30_INDEPENDENT_SCHEMA_SECURITY_REVIEW.md` (preserved)
  - `docs/implementation/m1.5/31_SCHEMA_REMEDIATION_PLAN.md` (preserved)
  - `docs/implementation/m1.5/32_SCHEMA_REMEDIATION_IMPLEMENTATION_REPORT.md` (created by this task)
- **Protected files untouched:** All 33 Python source/test files under `src/udas/` and `tests/`.

---

## 3. Verification & Tests Executed

| Check | Command / Method | Result |
|---|---|---|
| M1.1–M1.4 Python regression suite | `PYTHONPATH=src python3 -m unittest discover -s tests -q` | **PASS** — `Ran 92 tests in 0.085s — OK` |
| Python compilation check | `python3 -m compileall -q src/udas tests` | **PASS** — exit code `0` |
| Protected Python hash check | `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256` | **PASS** — `33/33 OK` |
| Static SQL audit (17 files) | Python regex/pattern audit | **PASS** — `0` `consrc`, `0` `::regrole`, `0` `p_refill`, `0` `GRANT ALL` on `udas_system`, `0` broken ACL `LIKE` patterns, `0` `pg_proc.event_type`, `0` dynamic `EXECUTE` outside `00_bootstrap_roles.sql`, `19/19` `SECURITY DEFINER` functions with fixed `search_path`, `1` exporter write RLS policy (`audit_outbox_delivery` `FOR UPDATE`), `0` runtime `INSERT`/`UPDATE` RLS policies |
| `doc 28` programmatic count check | Python parser over §2–§18 | **PASS** — `95` physical rows, `94` unique IDs, `92` `PROPOSED — NOT EXECUTED` (`91` unique), `3` `BLOCKED` |

### Tests **NOT EXECUTED**

- **PostgreSQL execution of `00`→`90`:** `NOT EXECUTED` (no PostgreSQL binary/instance/driver available locally).
- **All 94 unique validation cases in `doc 28`:** `NOT EXECUTED` (`91 PROPOSED — NOT EXECUTED`, `3 BLOCKED`).
- **HashiCorp Vault, IRA, Redis, scheduler, delivery, and backup/WAL/restore tests:** `NOT EXECUTED` (no infrastructure provisioned).

---

## 4. Remaining Owner Decisions (Blocked Items)

1. **`SSR-006` — S3 Mutation Procedure Surface:** Authorize authoring a dedicated `55_state_transition_functions.sql` containing narrow `SECURITY DEFINER` procedures (dedicated NOLOGIN owners, fixed `search_path`, tenant GUC check, approved global lock order, atomic state + Class-A audit + outbox commit) for issuance, consumption, revocation, suspend/reactivate, expiry, key rotation/retirement, app-credential activation/revocation, and rotation replacement activation/grace-expiry.
2. **`SSR-007` — Runtime vs. Control Gate Invocation Model:** Choose between (a) runtime-specific `SECURITY DEFINER` gate wrappers restricted strictly to `credential.issue`, `credential.consume`, `credential.rotate_issue`, `credential.rotate_activate`, and `credential.rotation_grace_expire` (no control-role membership on runtime logins), or (b) routing all gate invocations through control-plane logins and trimming runtime events from `assert_session_event_capable()`.
3. **`SSR-021` — Grace Column Separation:** Confirm adding a distinct `credential_rotation_grace_seconds` column on `policy_versions`/`credentials` (keeping `rotation_grace_seconds` exclusively for DEC-08 key-rotation overlap) vs. updating docs 25/26 to explicitly document shared overlap semantics.
4. **Deployment numeric configs:** Rate budgets, CIDRs, session/step-up lifetimes, origins, TLS profile, retention (including proposed 30-day idempotency retention), quotas, RTO/RPO/SLOs.

---

## 5. Independent Fresh Static Security Review Summary

Re-inspected all modified SQL files:
- **Privilege escalation / `BYPASSRLS`:** Zero `BYPASSRLS`, zero `GRANT ALL` on `udas_system`, zero `DELETE`/`TRUNCATE` to non-migrator roles on `udas_system`.
- **`SECURITY DEFINER` hygiene:** All **19** `SECURITY DEFINER` functions have dedicated `NOLOGIN` owners, fixed schema-qualified `search_path`, zero dynamic SQL, and `REVOKE ALL ... FROM PUBLIC`.
- **RLS & cross-tenant access:** All 47 tenant/system/limiter tables keep `FORCE ROW LEVEL SECURITY` and `tenant_id = udas.current_tenant_uuid()` (except intentional resolver `USING (true)` and `global_buckets`/`store_circuit_state`). Exporter has `UPDATE` RLS only on `audit_outbox_delivery`. Runtime has zero `INSERT`/`UPDATE` RLS policies.
- **Trigger ordering / deferred constraints:** Zero-overlap S3 post-state is enforced at `COMMIT` via `DEFERRABLE INITIALLY DEFERRED` trigger (`credential_replacement_relations_s3_postcheck`).
- **Remaining risks:** S3 runtime workflow cannot be executed non-migrator until `SSR-006`/`SSR-007` are decided; PostgreSQL execution, concurrency barrier tests, and Vault/IRA/restore integration remain unexecuted; DEC-08 shared-profile Level 2 arbitrary-SQL compromise limitation remains unchanged.

---

## 6. Updated Readiness Assessment

- **Batch 1, 2, 3, 5 SQL fixes:** Complete at source level — **ready for independent re-review**.
- **Batch 4 (`SSR-006`, `SSR-007`) & `SSR-021`:** **Held pending explicit owner decisions.**
- **PostgreSQL execution testing:** **NOT READY** until `SSR-006`/`SSR-007` are decided and a supported PostgreSQL instance is provisioned.
- **Production readiness / Gate E:** **NOT READY / NOT AUTHORIZED.**

---

## 7. Git State

- **Branch:** `fix/m1.5-schema-remediation`
- **Baseline commit:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (unchanged)
- **Remediation commit:** None (uncommitted for owner review; nothing pushed).
