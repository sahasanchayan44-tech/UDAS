# UDAS M1.5 — PostgreSQL Schema Remediation Plan

**Date:** 2026-12-28  
**Status:** **Planning only — NO implementation authorized.** No SQL, Python, test, ADR, decision, review, freeze, or manifest files were modified.  
**Git Branch / Baseline Commit:** `main` / `8c83e204c86dbcc2f57f226dd2f831b227f68ec5`  
**Source Review:** [30_INDEPENDENT_SCHEMA_SECURITY_REVIEW.md](30_INDEPENDENT_SCHEMA_SECURITY_REVIEW.md) (untracked, verdict: `READY WITH CORRECTIONS`)

> **Governance notice:** This plan does **not** modify any ADR status, change any security finding verdict, mark any finding `VERIFIED` or `ACCEPTED_RISK`, authorize Gate E, or claim PostgreSQL/Vault/IRA/restore validation or production readiness.

---

## A. Executive Assessment

- **Source review verdict:** `READY WITH CORRECTIONS` (static source-level inspection only).
- **Finding totals (all independently re-verified against the 17 SQL files):** **24 findings** — **0 CRITICAL**, **8 HIGH** (`SSR-001`–`SSR-008`), **10 MEDIUM** (`SSR-009`–`SSR-018`), **4 LOW** (`SSR-019`–`SSR-022`), **2 INFORMATIONAL** (`SSR-023`–`SSR-024`).
- **Main technical risk areas:**
  1. **Broken schema postcondition gate (`SSR-001`):** `90_schema_postconditions.sql` cannot execute on PostgreSQL 12–17 and contains false-negative ACL checks.
  2. **Incomplete S1–S6 protocol & DML execution surface (`SSR-002`, `SSR-005`, `SSR-006`, `SSR-007`, `SSR-017`, `SSR-018`):** Missing S2 `intent_receipt` functions/enforcement, missing `SELECT` grants for `rotation_create_workflow()`'s invoker trigger, missing S3 mutation procedures, and runtime/control gate-capability mismatch.
  3. **Rotation & forced-RLS correctness (`SSR-003`, `SSR-004`, `SSR-015`, `SSR-016`):** Zero-overlap S3 `BEFORE UPDATE` ordering contradiction and `cleanup_expired_buckets()` silently deleting 0 rows under forced RLS.
  4. **Purpose/scope/privilege hardening (`SSR-008`, `SSR-009`, `SSR-010`, `SSR-011`, `SSR-012`, `SSR-013`):** Missing `key_registry.purpose` check on `application_credentials`, unguarded `udas_system` platform admin sub-tables, tenant recovery quorum/self-approval gaps, missing composite FKs, and `GRANT ALL` (including `TRUNCATE`) on `udas_system`.
- **Dependencies preventing safe PostgreSQL execution:** Until Batch 1–4 defects are remediated (especially `SSR-001`, `SSR-003`, `SSR-004`, `SSR-005`, `SSR-006`, `SSR-007`), a fresh database run cannot complete postconditions or execute non-migrator S1–S5 workflows.
- **Static vs. execution evidence:** Static review confirms SQL syntax/catalog/grant/trigger defects directly from file contents. Concurrency safety (`BP-RACE-01`, `SSR-014`, `SSR-018`), deferred trigger commit timing (`SSR-003`, `SSR-015`), Vault/IRA behavior, and restore replay **cannot** be established without real infrastructure execution.

---

## B. Complete Finding Traceability Matrix (`SSR-001`–`SSR-024`)

Original review severities are preserved verbatim.

| ID | Sev | Title | SQL File(s) | Affected Object(s) | Problem Summary | Confirmation Status | Proposed Remediation | Dependencies | Regression Tests | DB Acceptance Criteria | Fix Risk | Owner Decision? |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `SSR-001` | HIGH | `90_schema_postconditions.sql` PG 12+ errors & false-negative ACL checks | `90_schema_postconditions.sql` | §§2, 4, 7, 8, 9, 10, 12, 13, 14, 17, 19, 20, 21, 24 | Uses removed `pg_constraint.consrc`, nonexistent `pg_proc.event_type`, invalid `(ai::text)::regrole` casts, wrong ACL string patterns, `AND`/`OR` bug, missing `RAISE EXCEPTION` in §10, weak FK/search_path checks | Confirmed static defect | Rewrite with `pg_get_constraintdef(con.oid)`, `aclexplode()`, `grantee = 0` for PUBLIC, `p.prosrc` check for §8, explicit named FK list in §9, `RAISE EXCEPTION` in §10, exact `proconfig` `search_path` equality in §19 | Run after all schema/grant edits | `BP-SCHEMA-01`, `RLS-04` | Script exits 0 on valid schema; fails closed when PUBLIC grant, wildcard grant, or bad `search_path` is injected | False-positive assertion if catalog query is overly brittle to PG minor versions | No |
| `SSR-002` | HIGH | Missing S2 `intent_receipt` enforcement | `52_operations_rotation_triggers.sql`, `54_gate_functions.sql`, `62_system_limiter_triggers.sql`, `64_system_limiter_functions.sql` | `tg_transition_gates_guard`, `gate_s3_state_committed`, `tg_system_gates_guard`, `system_gate_s3_state_committed` | No `gate_s2_intent_receipt()` / `system_gate_s2_intent_receipt()`; S3 and S5 never check for `'intent_receipt'` evidence row | Confirmed static defect | Add S2 `SECURITY DEFINER` receipt functions; require `'intent_receipt'` before `pending -> state_committed`; count all 4 phases on `finalized`; verify `ledger_id` match and `record_seq` monotonicity vs. `intent_receipt` | Reconcile with `SSR-006`/`SSR-007` caller grants | `GTE-01`, `PRT-01`, `PRT-02` | S3/S5 fail closed with `23514` if no S2 `intent_receipt` row exists; S1→S2→S3→S5 succeeds | Slightly more S1–S5 round-trips; must preserve abort-before-S3 path | No |
| `SSR-003` | HIGH | Zero-overlap S3 trigger ordering contradiction | `52_operations_rotation_triggers.sql` | `tg_credential_replacement_relations_guard` | `BEFORE UPDATE` checks `old_status = 'active'` when moving to `zero_overlap_pending`; fails if old is revoked first, fails to enforce revocation if updated first | Confirmed static defect | Replace point-in-time `old_status` check for `zero_overlap_pending` with a `DEFERRABLE INITIALLY DEFERRED` constraint trigger checking commit-time state (`old.status='revoked'`, `terminal_reason_code='rotation_superseded'`, `rotated_out=true`, `replacement.status='active'`) | `SSR-006` S3 rotation procedure | `ROT-04`, `ROT-05`, `ROT-09` | Both statement orders succeed when atomic; committing `zero_overlap_pending` with `old` still `active` fails at `COMMIT` | Deferred trigger runs at `COMMIT`; errors surface later in transaction | No |
| `SSR-004` | HIGH | `cleanup_expired_buckets()` deletes 0 tenant rows under forced RLS | `64_system_limiter_functions.sql`, `70_rls.sql` | `cleanup_expired_buckets`, `application_source_buckets`, `credential_buckets` | Deletes without `app.current_tenant_id`; `FORCE RLS` requires `tenant_id = current_tenant_uuid()` → `NULL` matches 0 rows | Confirmed static defect | Option A (recommended): require `current_tenant_uuid()` per-tenant cleanup like `cleanup_terminal_operation_bindings()`. Option B: dedicated NOLOGIN limiter-cleanup role with RLS policy restricted to `expires_at <= clock_timestamp()` | None | `DEC-11-01` (SQL-level portion) | Expired rows deleted for target tenant; non-expired and other-tenant rows untouched | Option B would add a cross-tenant policy; Option A preserves strict tenant scoping | Optional if cross-tenant sweep desired |
| `SSR-005` | HIGH | `rotation_create_workflow()` missing `SELECT` grants on `udas_control_ops_owner` | `80_grants.sql`, `52_operations_rotation_triggers.sql`, `54_gate_functions.sql` | `udas_control_ops_owner`, `rotation_create_workflow`, `tg_rotation_workflows_guard` | Invoker trigger queries `udas.credentials` and `udas.policy_versions`, but `80_grants.sql` §2e omits `SELECT` grants on both tables | Confirmed static defect | Add `GRANT SELECT ON udas.credentials, udas.policy_versions TO udas_control_ops_owner;` in `80_grants.sql` (RLS policies already include `udas_control_ops_owner`) | None | `ROT-06`, `FN-02` | `rotation_create_workflow()` succeeds as `udas_control_shared_grp` without `permission denied` | Slightly widens read surface of `udas_control_ops_owner` to 2 tables required by its own trigger | No |
| `SSR-006` | HIGH | Incomplete DML / `SECURITY DEFINER` surface for core S3 mutations | `80_grants.sql` (+ new procedure SQL file) | `credentials`, `credential_verifiers`, `revocations`, `key_scopes`, `key_registry`, `application_credentials`, `application_auth_state`, `audit_events`, `audit_outbox`, `audit_quarantine`, `audit_legal_holds`, `credential_replacement_relations`, `tenants` | Default-deny leaves zero non-migrator roles able to execute S3 state/audit/outbox inserts | Confirmed static defect (incomplete baseline) | Author reviewed `SECURITY DEFINER` mutation procedures (owned by dedicated NOLOGIN owners) for S3 atomic state+audit+outbox commits, key lifecycle, revocation, and replacement activation following approved lock order | Owner approval on procedure boundary vs. minimal DML; `SSR-002`, `SSR-003`, `SSR-007` | `BP-SCHEMA-02`, `GTE-01`, `PRT-01`, `USE-01`, `DEC-15-01` | End-to-end S1–S5 executes with zero `udas_migrator` usage | Overbroad procedures would bypass invariants; must remain narrow and allowlisted | **Yes** — approve S3 procedure surface vs. column DML |
| `SSR-007` | HIGH | Runtime vs. control capability mismatch for gate execution | `51_operations_helpers.sql`, `80_grants.sql` | `assert_session_event_capable`, `gate_s1_open`, `rotation_create_workflow`, `gate_s3_*`, `gate_s5_finalize` | Runtime allowed 5 event types in `assert_session_event_capable()`, but `80_grants.sql` grants `EXECUTE` on gate functions only to control roles | Confirmed static defect | Either add minimal runtime-scoped gate wrappers (enforcing runtime event allowlist only) granted to `udas_runtime_*_grp`, or restrict `assert_session_event_capable()` to match `80_grants.sql` | `SSR-006` | `FN-02`, `USE-01`, `ROT-11` | Runtime can execute only approved runtime events; control-only events remain denied (`42501`) | Do **not** grant `udas_control_*` to runtime logins | **Yes** — confirm whether runtime opens `issue`/`consume`/rotation gates directly |
| `SSR-008` | HIGH | `application_credentials` missing `key_registry.purpose = 'application-auth'` enforcement | `30_keys_application_credentials.sql` | `key_registry`, `application_credentials`, `tg_application_credentials_guard` | FK omits `purpose` and trigger never queries `key_registry`; allows binding a `'bearer-verifier'` key | Confirmed static defect | Add `UNIQUE (tenant_id, key_id, scope_id, purpose)` on `key_registry` and include `key_purpose` in `application_credentials_key_fk`, AND check `kr.purpose = 'application-auth'` in `tg_application_credentials_guard()` | None | `FK-02`, `KEY-01` | Inserting `application_credentials` referencing a `bearer-verifier` key fails with `23503`/`23514` | None (tightens existing invariant) | No |
| `SSR-009` | MEDIUM | Missing guard triggers on `udas_system` platform admin sub-tables | `60_system_limiter.sql`, `62_system_limiter_triggers.sql` | `platform_administrator_webauthn_credentials`, `_sessions`, `_recovery_requests`, `_recovery_approvals` | Zero guard triggers attached; deletes, `sign_count` rollbacks, and self-approvals are unblocked | Confirmed static defect | Mirror tenant guard triggers (`25_tenant_identity_guards.sql`) onto all 4 `udas_system.platform_administrator_*` tables with `SSR-010` fixes | `SSR-010` | `FN-03`, `DEC-13-01` | Delete/rollback/self-approval attempts fail with `55000`/`23514` | Ensure legitimate status transitions remain allowed | No |
| `SSR-010` | MEDIUM | Tenant admin recovery quorum & target self-approval gaps | `20_tenant_identity_policy.sql`, `25_tenant_identity_guards.sql` | `administrator_recovery_requests`, `administrator_recovery_approvals`, `tg_admin_recovery_requests_guard`, `tg_admin_recovery_approval_guard` | Allows target self-approval, non-active approver, approval of non-pending request, `pending -> approved` with `< required_approvals`, and `decided_at < created_at` | Confirmed static defect | Reject `target = approver`, require `request.status = 'pending'` and `approver.status = 'active'`, enforce `count(*) >= required_approvals` `'approve'` rows on `pending -> approved`, add `decided_at >= created_at` | None | `DEC-13-01` | Self-approval and under-quorum approval fail with `23514` | Check that test fixtures insert approvers before approving request | No |
| `SSR-011` | MEDIUM | `administrator_sessions` FK omits `administrator_id` | `20_tenant_identity_policy.sql` | `administrator_webauthn_credentials`, `administrator_sessions` | Session for Admin A can reference Admin B's WebAuthn credential in same tenant | Confirmed static defect | Add `UNIQUE (tenant_id, administrator_id, id)` on `administrator_webauthn_credentials`; update `administrator_sessions_webauthn_fk` to `(tenant_id, administrator_id, webauthn_credential_id)` | None | `FK-01`, `DEC-13-01` | Cross-admin WebAuthn credential binding fails with `23503` | None | No |
| `SSR-012` | MEDIUM | `policy_versions` lacks composite binding to `token_policies` `(scope_type, application_id)` | `20_tenant_identity_policy.sql`, `25_tenant_identity_guards.sql` | `token_policies`, `policy_versions` | Separate FKs allow `policy_versions` with mismatched `scope_type`/`application_id` relative to `token_policies` | Confirmed static defect | Add `BEFORE INSERT` guard trigger on `policy_versions` verifying matching `scope_type` and `application_id` (`IS NOT DISTINCT FROM`) against `token_policies` (trigger handles `NULL` `application_id` cleanly) | None | `FK-01`, `FK-02` | Mismatched `policy_versions` insert fails with `23514` | None | No |
| `SSR-013` | MEDIUM | `GRANT ALL ON ALL TABLES IN SCHEMA udas_system` (includes `TRUNCATE`) | `80_grants.sql` | `udas_system.*`, `udas_system_runtime_grp`, `udas_recovery_grp`, `udas_system_ops_owner`, `udas_recovery_ops_owner` | `TRUNCATE` bypasses `BEFORE DELETE ... FOR EACH ROW` triggers; non-superuser can wipe system audit/outbox/gates | Confirmed static defect | Replace `GRANT ALL` with explicit per-table `SELECT`/`INSERT`/`UPDATE` grants; revoke `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` from all non-migrator roles | `SSR-009` | `RLS-03`, `FN-03`, `RLS-07` | `TRUNCATE` as `udas_system_runtime_grp` or `udas_recovery_grp` fails with `42501` | Verify system gate functions still have exact required DML | No |
| `SSR-014` | MEDIUM | Limiter bucket upsert race with cleanup & inconsistent refill args | `64_system_limiter_functions.sql` | `consume_global_bucket`, `consume_application_source_bucket`, `consume_credential_bucket` | `INSERT ... ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE` returns NULLs if deleted by concurrent cleanup; inconsistent `v_refill` vs `p_refill_per_second` | Probable defect | Retry/loop on `IF NOT FOUND` (or atomic `INSERT ... ON CONFLICT DO UPDATE`), and standardize refill calculation using caller-supplied or stored parameters consistently | `SSR-004` | `DEC-11-01` | Concurrent consume + cleanup never returns NULL `remaining` or skips bucket creation | Bounded retry loop (max 3 attempts) to prevent infinite loop | No |
| `SSR-015` | MEDIUM | `gate_s1_open()` lacks cross-table validation for `rotation_id` & co-tx constraint | `54_gate_functions.sql`, `52_operations_rotation_triggers.sql` | `gate_s1_open`, `tg_validate_gate_target` | Doesn't verify `application_id`/`p_targets` match `p_rotation_id`; `rotate_issue` fails if committed alone without `rotation_create_workflow()` | Confirmed static defect | Validate `rotation_workflows` `application_id` and target credential UUIDs inside `gate_s1_open()` for non-`rotate_issue` rotation events; document mandatory single-tx S1 for `rotate_issue` | `SSR-005` | `ROT-06`, `ROT-09` | Mismatched `rotation_id` target/app fails with `23514` | None | No |
| `SSR-016` | MEDIUM | Ungated `rotation_workflows` updates & `revocations` `INSERT` | `52_operations_rotation_triggers.sql`, `40_credentials_verifiers.sql` | `tg_rotation_workflows_guard`, `revocations` | Workflow updates don't check gate existence; `revocations` has no `BEFORE INSERT` guard linking to `credentials.status = 'revoked'` / gate | Design weakness | Add `BEFORE INSERT` guard on `revocations` (check credential `status = 'revoked'` and `credential.revoke` gate); check matching gate status in `tg_rotation_workflows_guard()` on state transitions | `SSR-017` | `GTE-01`, `ROT-09`, `ROT-10` | Inserting spurious `revocations` row or advancing workflow without gate fails with `23514` | Ensure statement ordering inside S3 inserts `revocations` after credential update (or deferred) | No |
| `SSR-017` | MEDIUM | `has_gate_for_credential()` accepts any matching gate, not active one | `51_operations_helpers.sql` | `has_gate_for_credential` | Checks `EXISTS(...)` across all `pending`/`state_committed` gates for that credential + event type; stale unresolved gate satisfies guard | Design weakness | Add optional `p_gate_id uuid` (read from transaction-local `app.current_gate_id` or explicit arg) and require exact `g.gate_id` match in mutation paths | `SSR-006` | `GTE-02`, `USE-01` | Mutation fails if only an unrelated stale gate exists for the credential | Requires coordinator/procedures to set `app.current_gate_id` transaction-locally | No |
| `SSR-018` | MEDIUM | `gate_s3_state_committed()` omits `FOR UPDATE` and trusts caller `p_pg_lsn` | `54_gate_functions.sql`, `64_system_limiter_functions.sql` | `gate_s3_state_committed`, `system_gate_s3_state_committed` | Initial `SELECT` lacks `FOR UPDATE` (unlike abort/finalize); `p_pg_lsn` is caller-supplied | Design weakness | Add `FOR UPDATE` to initial `SELECT`; optionally capture `pg_current_wal_lsn()` or validate `p_pg_lsn` against current WAL LSN | `SSR-002` | `BP-RACE-01`, `GTE-01` | Concurrent S3 calls serialize cleanly; no invalid zero/future LSN recorded | Confirm `pg_current_wal_lsn()` is executable by definer owner (no special role needed in PG 10+) | No |
| `SSR-019` | LOW | `jsonb_has_forbidden_secret_key()` fixed denylist | `50_operations_rotation_audit.sql` | `jsonb_has_forbidden_secret_key` | Misses compound keys (`client_secret`, `access_token`) and token-prefix values (`udas_b1_`) | Design weakness | Treat as defense-in-depth; optionally expand key patterns and scan string values for `udas_b1_` | None | `DEC-10-06`, `DEC-15-05` | Sample forbidden keys/prefixes rejected | Keep check deterministic and low-cost | No |
| `SSR-020` | LOW | Extra inert RLS write policies for `udas_exporter_grp` / `udas_runtime_*` | `70_rls.sql` | Multiple `FOR INSERT`/`FOR UPDATE` policies | Inert today via `80_grants.sql`, but future grant mistakes would immediately pass RLS | Design weakness | Scope `FOR INSERT`/`FOR UPDATE` RLS policies only to roles intended to hold write privileges | `SSR-006`, `SSR-007` | `RLS-04`, `RLS-07` | Policy list matches actual grant matrix | Re-check whenever new S3 procedures are added | No |
| `SSR-021` | LOW | Cross-document conflation of `rotation_grace_seconds` | `20_tenant_identity_policy.sql`, `52_operations_rotation_triggers.sql` | `policy_versions`, `credentials`, `rotation_workflows` | Docs 25/26 claim `rotation_grace_seconds` is key-rotation overlap distinct from auto-rotation; SQL bounds auto-rotation grace against it | Design weakness / doc mismatch | Either rename/add `credential_rotation_grace_seconds` or update docs 25/26 to reflect shared semantics explicitly | None | `ROT-01`, `ROT-05` | Documentation and SQL constraint agree unambiguously | Column rename would require updating docs 26/27/28 | **Yes** — separate column vs. doc clarification |
| `SSR-022` | LOW | `27_POSTGRESQL_SCHEMA_MANIFEST.md` PK & count discrepancies | `27_POSTGRESQL_SCHEMA_MANIFEST.md`, `90_schema_postconditions.sql`, `00_bootstrap_roles.sql` | 6 table PKs, §0 comment (`47` vs `48`), unused `udas_runtime_ops_owner` | Manifest disagrees with actual SQL PKs on 6 tables; `90_` comment says 47 while array lists 48; `udas_runtime_ops_owner` owns 0 functions | Documentation inconsistency | Update doc 27 PKs and `90_` comment; keep `udas_runtime_ops_owner` noted as reserved or assign runtime S3 procedures under `SSR-006` | `SSR-006`, `SSR-001` | `BP-SCHEMA-01` | Manifest matches live `pg_constraint`/`pg_class` 1:1 | None | No |
| `SSR-023` | INFO | Unused `actor_in_role()` `'MEMBER'` check, `system_audit_legal_holds` scope literal, `SKIP LOCKED` join | `10_schemas_helpers.sql`, `60_system_limiter.sql`, `54_gate_functions.sql` | `actor_in_role`, `actor_is_*`, `system_audit_legal_holds`, `cleanup_terminal_operation_bindings` | `'MEMBER'` ignores `NOINHERIT`/`SET ROLE`; `'tenant'` literal in system legal holds; `FOR UPDATE` locks joined `transition_gates` too | Design weakness | Optionally switch `actor_in_role` to `'USAGE'`; change system hold scope to `'system'`/`'event_class'`; use `FOR UPDATE OF b` in cleanup | None | `RLS-04` | Clean lock scope and accurate check literal | None | No |
| `SSR-024` | INFO | `udas_limiter` FKs couple bucket inserts to tenant rows | `60_system_limiter.sql` | `application_source_buckets`, `credential_buckets` | New bucket inserts acquire `FOR KEY SHARE` locks on tenant/app/credential rows and fail on unknown public IDs | Accepted trade-off candidate | Keep pre-auth gating (ingress/Redis/`global_buckets`) strictly ahead of `credential_buckets`; document FK coupling | None | `DEC-11-01` | Unknown public IDs rejected pre-auth before hitting `credential_buckets` | Dropping FKs would lose referential bound against bogus IDs | No |

---

## C. Detailed Remediation Analysis (`SSR-001`–`SSR-008`)

### `SSR-001` — Broken `90_schema_postconditions.sql`
- **Current path:** Runs 25 `DO $$ ... END $$;` blocks querying `pg_constraint`, `pg_proc`, `pg_class.relacl`, and `pg_proc.proacl`.
- **Failure mechanism:** `pg_constraint.consrc` removed in PG 12; `pg_proc.event_type` does not exist; `(ai::text)::regrole` fails parsing `role=privs/grantor`; `LIKE '%=PUBLIC/%'` and `'%=ALL/%'` never match Postgres ACL strings; §10 never raises; §9 only checks existence of any `*_fk`.
- **Intended invariant:** Fail-closed catalog verification passing on clean install and failing immediately on any drift (missing table, unforced RLS, PUBLIC/wildcard grant, bad `search_path`, missing composite FK).
- **Proposed correction:** Use `pg_get_constraintdef(con.oid)`, `aclexplode()` (`grantee = 0` for `PUBLIC`, `privilege_type IN ('DELETE','TRUNCATE',...)`), `p.prosrc` regex/array check for all 20 event types, explicit list of expected composite FK names/columns, `RAISE EXCEPTION` in §10, and exact `proconfig` matching.
- **Proof tests:** Run against fresh PG 15/16/17; then in a rolled-back transaction inject (a) `GRANT SELECT ON udas.tenants TO PUBLIC`, (b) `GRANT TRUNCATE ON udas_system.system_audit_events TO udas_system_runtime_grp`, (c) a `SECURITY DEFINER` function without `search_path`, and confirm each triggers `55000`.

### `SSR-002` — Missing S2 `intent_receipt` enforcement
- **Current path:** `gate_s1_open()` creates `pending` gate → caller calls `gate_s3_state_committed()` → `gate_s5_finalize()`.
- **Failure mechanism:** Neither `tg_transition_gates_guard()` nor `gate_s3_state_committed()` (nor their `udas_system` counterparts) checks for an `'intent_receipt'` row; no S2 SQL function exists.
- **Intended invariant:** No S3 state commitment or S5 finalization without recorded S2 IRA `intent_receipt` evidence matching the same gate/event.
- **Proposed correction:** Add `udas.gate_s2_intent_receipt(...)` (owner `udas_gate_ops_owner`) and `udas_system.system_gate_s2_intent_receipt(...)` (owner `udas_system_ops_owner`); require `phase_kind = 'intent_receipt'` on `pending -> state_committed` and count all 4 required phases (`intent_receipt`, `state_committed`, `association_receipt`, `finalization`) on `state_committed -> finalized`; verify `association_receipt.ledger_id = intent_receipt.ledger_id` and `association_receipt.record_seq >= intent_receipt.record_seq`.
- **Proof tests:** Attempt S1→S3 and S1→S3→S5 without S2 (must fail `23514`); attempt S1→S2→S3→S4/S5 with valid receipts (must succeed); verify S1→abort before S3 still works.

### `SSR-003` — Zero-overlap S3 rotation transition contradiction
- **Current path:** `tg_credential_replacement_relations_guard()` fires `BEFORE UPDATE` and asserts `old_status = 'active'` for both `zero_overlap_pending` and `active_grace`.
- **Failure mechanism:** In `zero_overlap` mode, revoking `old` first causes `old_status = 'revoked'` → exception; updating `credential_replacement_relations` first succeeds without ever checking that `old` became `revoked`.
- **Intended invariant:** At S3 commit in `zero_overlap` mode, `old.status = 'revoked'`, `old.terminal_reason_code = 'rotation_superseded'`, `old.rotated_out = true`, `replacement.status = 'active'`, and no instant exists where both are committed `active`.
- **Proposed correction:** Move cross-table S3 credential-status assertions into a `DEFERRABLE INITIALLY DEFERRED` constraint trigger `AFTER UPDATE ON udas.credential_replacement_relations` (for `zero_overlap_pending`, assert `old` is `revoked`/`rotation_superseded`/`rotated_out` and `replacement` is `active`; for `active_grace`, assert both are `active` and `old.rotation_grace_deadline_at = NEW.grace_deadline_at`).
- **Proof tests:** Run zero-overlap S3 in both statement orders (both must commit); omit revoking `old` (must fail at `COMMIT`); verify `grace` mode preserves both `active` with matching immutable `grace_deadline_at`.

### `SSR-004` — `cleanup_expired_buckets()` under forced RLS
- **Current path:** `cleanup_expired_buckets(p_limit)` runs `DELETE` on `global_buckets`, `application_source_buckets`, and `credential_buckets` without setting `app.current_tenant_id`.
- **Failure mechanism:** `FORCE ROW LEVEL SECURITY` applies even to `udas_limiter_owner`; `USING (tenant_id = udas.current_tenant_uuid())` evaluates to `UNKNOWN` when GUC is unset → 0 tenant rows deleted.
- **Intended invariant:** Expired limiter buckets can be reliably reclaimed without exposing active rows or granting cross-tenant `SELECT`/`DELETE` broadly.
- **Proposed correction:** Recommended Option A — require `v_tenant := udas.current_tenant_uuid()` for tenant-scoped bucket cleanup (matching `cleanup_terminal_operation_bindings()`), plus a separate global-bucket cleanup function or conditional call. If cross-tenant sweep is required by ops, use Option B (dedicated `udas_limiter_cleanup_owner` with RLS `DELETE` restricted strictly to `expires_at <= clock_timestamp()`).
- **Proof tests:** Seed expired and active buckets for Tenants A and B; call cleanup under Tenant A context (deletes only Tenant A expired rows; leaves Tenant A active and all Tenant B rows intact).

### `SSR-005` — `rotation_create_workflow()` missing `SELECT` grants
- **Current path:** Control role calls `udas.rotation_create_workflow(...)` (`SECURITY DEFINER`, owner `udas_control_ops_owner`) → inserts into `udas.rotation_workflows` → fires invoker trigger `tg_rotation_workflows_guard()` → queries `udas.credentials` and `udas.policy_versions`.
- **Failure mechanism:** `80_grants.sql` §2e omits `GRANT SELECT` on `udas.credentials` and `udas.policy_versions` for `udas_control_ops_owner` → guaranteed `permission denied for table credentials`.
- **Intended invariant:** `rotation_create_workflow()` executes strictly under `udas_control_ops_owner` without needing `udas_migrator` or `SECURITY DEFINER` on the trigger.
- **Proposed correction:** Add `GRANT SELECT ON udas.credentials, udas.policy_versions TO udas_control_ops_owner;` in `80_grants.sql` (both tables already include `udas_control_ops_owner` in their tenant-scoped `SELECT` RLS policies).
- **Proof tests:** Execute `gate_s1_open()` + `rotation_create_workflow()` in one transaction as `udas_control_shared_grp` with tenant GUC set; confirm success and verify `udas_control_ops_owner` still cannot `INSERT`/`UPDATE`/`DELETE` `credentials` or `policy_versions`.

### `SSR-006` — Incomplete DML / `SECURITY DEFINER` path for S3 writes
- **Current path:** `80_grants.sql` revokes `PUBLIC` and gives `runtime` read-only access and `control` DML only on 8 admin/app/policy tables.
- **Failure mechanism:** No non-migrator role can write `credentials`, `credential_verifiers`, `revocations`, `key_scopes`, `key_registry`, `application_credentials`, `application_auth_state`, `audit_events`, `audit_outbox`, or `credential_replacement_relations`. `gate_s3_state_committed()` requires an existing `audit_outbox` row.
- **Intended invariant:** Every required state mutation executes through a narrow, reviewed `SECURITY DEFINER` procedure (with fixed `search_path`, tenant GUC check, exact lock order, and atomic Class-A audit+outbox insertion) or explicitly approved minimal DML grants.
- **Proposed correction:** Author a new SQL file (e.g., `55_state_transition_functions.sql` after owner approval) containing narrow `SECURITY DEFINER` procedures for: issuance S3, verification/consumption S3, revocation S3, suspend/reactivate S3, expiry, key register/rotate/retire S3, app-credential activate/revoke, rotation replacement issue/activate/grace-expire/reschedule, and tenant/app enable/disable.
- **Proof tests:** Run full S1–S5 lifecycle suites strictly as `udas_runtime_*` / `udas_control_*` logins (never `udas_migrator`).

### `SSR-007` — Runtime vs. control gate capability mismatch
- **Current path:** `assert_session_event_capable()` allows `udas_runtime_*_grp` to perform 5 events (`credential.issue`, `credential.consume`, `credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`), while `80_grants.sql` §6i grants `EXECUTE` on all 5 gate functions exclusively to `udas_control_*_grp`.
- **Failure mechanism:** Runtime logins receive `permission denied for function gate_s1_open`.
- **Intended invariant:** Exact 1:1 alignment between `assert_session_event_capable()` and `80_grants.sql` `EXECUTE` grants, preserving runtime vs. control separation.
- **Proposed correction:** Owner decides whether runtime directly drives `credential.consume` / `credential.issue` / rotation gates or delegates through control plane. Grant minimal `EXECUTE` (or runtime-specific wrappers enforcing the 5-event subset) accordingly, and align `assert_session_event_capable()`.
- **Proof tests:** Matrix test calling each of the 20 event types as runtime and control roles; confirm exact allow/deny match.

### `SSR-008` — `application_credentials` missing `key_registry.purpose` check
- **Current path:** `application_credentials_key_fk` checks `(tenant_id, key_id, key_scope_id)` only; `tg_application_credentials_guard()` checks `key_scopes` only.
- **Failure mechanism:** A `'bearer-verifier'` key scoped to an application can be bound to `udas.application_credentials` with `key_purpose = 'application-auth'`.
- **Intended invariant:** Every `application_credentials` row binds strictly to a `key_registry` row with `purpose = 'application-auth'` (DEC-04).
- **Proposed correction:** Add `UNIQUE (tenant_id, key_id, scope_id, purpose)` on `udas.key_registry`, update `application_credentials_key_fk` to `(tenant_id, key_id, key_scope_id, key_purpose) REFERENCES udas.key_registry(tenant_id, key_id, scope_id, purpose)`, AND assert `kr.purpose = 'application-auth'` in `tg_application_credentials_guard()`.
- **Proof tests:** Attempt binding a `bearer-verifier` app-scoped key into `application_credentials` (must fail `23503`/`23514`); confirm binding an `application-auth` app-scoped key succeeds.

---

## D. Remediation Dependency Graph

```mermaid
flowchart TD
    B1["Batch 1: Schema & FK Integrity\n(SSR-008, SSR-011, SSR-012, SSR-009, SSR-010)"]
    B2["Batch 2: Grants, RLS & Limiter Fixes\n(SSR-005, SSR-013, SSR-004, SSR-014, SSR-020, SSR-023)"]
    B3["Batch 3: Gate Protocol & S2/S3 Hardening\n(SSR-002, SSR-017, SSR-018, SSR-015, SSR-003, SSR-016)"]
    B4["Batch 4: S3 Mutation Surface & Role Alignment\n(SSR-006, SSR-007)"]
    B5["Batch 5: Postconditions, Docs & Low Items\n(SSR-001, SSR-019, SSR-021, SSR-022, SSR-024)"]
    EXEC["PostgreSQL Execution Testing\n(94 unique validation cases)"]

    B1 --> B2
    B1 --> B3
    B2 --> B4
    B3 --> B4
    B4 --> B5
    B5 --> EXEC
```

**Ordering rationale:** Integrity constraints/triggers (Batch 1) and grant/RLS fixes (Batch 2) establish reliable foundations before modifying gate/rotation state machines (Batch 3) and authoring S3 mutation procedures (Batch 4). `90_schema_postconditions.sql` and manifest updates (Batch 5) must reflect the final schema objects before executing live PostgreSQL tests.

---

## E. Prioritized Implementation Batches (Proposed Sequence Only)

| Batch | Included SSR IDs | Objective | Expected Files | Prerequisites | Required Tests | Independent Re-review? |
|---|---|---|---|---|---|---|
| **Batch 1** | `SSR-008`, `SSR-009`, `SSR-010`, `SSR-011`, `SSR-012` | Close FK/purpose/trigger gaps on keys, policies, and tenant/platform admin recovery | `20_tenant_identity_policy.sql`, `25_tenant_identity_guards.sql`, `30_keys_application_credentials.sql`, `60_system_limiter.sql`, `62_system_limiter_triggers.sql` | Owner approval to remediate M1.5 SQL | `FK-01`, `FK-02`, `KEY-01`, `DEC-13-01` (SQL portion) | Yes |
| **Batch 2** | `SSR-004`, `SSR-005`, `SSR-013`, `SSR-014`, `SSR-020`, `SSR-023` | Fix `udas_control_ops_owner` grants, remove `GRANT ALL`/`TRUNCATE` on `udas_system`, fix limiter cleanup RLS & race, tighten inert RLS write policies | `10_schemas_helpers.sql`, `54_gate_functions.sql`, `60_system_limiter.sql`, `64_system_limiter_functions.sql`, `70_rls.sql`, `80_grants.sql` | Batch 1 | `RLS-03`, `RLS-04`, `RLS-07`, `FN-02`, `FN-03`, `DEC-11-01` (SQL portion) | Yes |
| **Batch 3** | `SSR-002`, `SSR-003`, `SSR-015`, `SSR-016`, `SSR-017`, `SSR-018` | Enforce S2 `intent_receipt`, fix zero-overlap S3 deferred check, bind `gate_id` in guards, add `FOR UPDATE` on S3 gate read, guard `revocations` & `rotation_workflows` | `40_credentials_verifiers.sql`, `51_operations_helpers.sql`, `52_operations_rotation_triggers.sql`, `54_gate_functions.sql`, `62_system_limiter_triggers.sql`, `64_system_limiter_functions.sql` | Batch 1 & 2 | `GTE-01`, `GTE-02`, `PRT-01`, `ROT-04`, `ROT-05`, `ROT-09`, `BP-RACE-01` | Yes |
| **Batch 4** | `SSR-006`, `SSR-007` | Author minimal S3 `SECURITY DEFINER` mutation procedures & reconcile runtime vs. control gate execution | New `55_*` procedure file (TBD), `51_operations_helpers.sql`, `80_grants.sql` | Owner decision on S3 surface & runtime gate scope; Batches 1–3 | Full S1–S5 lifecycle tests as non-migrator roles | **Mandatory** |
| **Batch 5** | `SSR-001`, `SSR-019`, `SSR-021`, `SSR-022`, `SSR-024` | Fix `90_schema_postconditions.sql` for PG 12+, reconcile doc 27 PKs/counts, clarify `rotation_grace_seconds` & doc 28 counts | `90_schema_postconditions.sql`, `50_operations_rotation_audit.sql` (optional), `27_POSTGRESQL_SCHEMA_MANIFEST.md`, `28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md` | Batches 1–4; owner decision on `SSR-021` | `BP-SCHEMA-01`, `RLS-04` + negative drift injection | Yes |

*Security invariants preserved across all batches:* No raw keys/secrets in PG, strict `FORCE RLS`, no `BYPASSRLS`, fixed `search_path`, approved global lock order, no external calls under lock, no auto-clearing gates, M1.1–M1.4 Python core untouched.

---

## F. Regression and PostgreSQL Validation Strategy

All tests below are **`PROPOSED — NOT EXECUTED`** (zero PostgreSQL/Vault/IRA infrastructure available).

| Category | Test Focus | Setup / Action | Expected Result | Failure Condition |
|---|---|---|---|---|
| **Static** | SQL & manifest parity | Diff doc 27 PKs/counts & `90_` assertions against DDL | 100% exact match | Any mismatch |
| **SQL Integration** | Fresh install (`00`→`90`) | Run on clean PG 15/16/17 DB as intended roles | Exit 0, zero errors | Any syntax/catalog/grant error |
| **SQL Integration** | Postcondition negative drift | Inject PUBLIC grant, `TRUNCATE` on `udas_system`, missing `search_path` in rolled-back tx | `90_schema_postconditions.sql` raises `55000` | Any silent pass |
| **SQL Integration** | Role & privilege negative probes | Attempt `TRUNCATE`, `DELETE`, `SET ROLE`, cross-schema access as runtime/control/exporter/limiter/system | All unauthorized ops fail `42501`/`55000` | Any unauthorized success |
| **SQL Integration** | Shared-tenant RLS isolation | Seed Tenants A & B; query/write with missing/bad/A/B GUC | Only exact matching tenant rows visible/mutable | Any cross-tenant or NULL-context row |
| **SQL Integration** | Key purpose & scope binding | Bind `bearer-verifier` key to `application_credentials`; cross-app key to `credential_verifiers` | Rejected (`23503`/`23514`) | Any accepted mismatch |
| **SQL Integration** | Cleanup under forced RLS | Seed expired & active buckets/bindings across A & B; run cleanup | Reclaims only eligible expired rows for allowed scope | 0 rows reclaimed or active rows deleted |
| **Concurrency** | Zero-overlap & grace rotation S3 | Run concurrent S1/S3 activations; reverse statement order in zero-overlap S3 | One winner; zero-overlap revokes old atomically; grace fixes immutable deadline | Dual active in zero-overlap, lost race, or deadlock |
| **Concurrency** | Limiter consume vs. cleanup | Barrier between `INSERT ON CONFLICT DO NOTHING` and `cleanup_expired_buckets()` | Retry recovers; no NULL `remaining` | Spurious denial or 0-row silent update |
| **Failure Injection** | S2–S6 IRA gates | Skip S2 before S3; timeout at S2/S4; abort pre-S3; replay duplicate event | Skip-S2 rejected; timeouts stay `indeterminate`/deny; abort closes cleanly | S3/S5 commits without S2 or auto-clears gate |
| **Operational Drill** | Isolated cell & restore replay | Two separate DB cells + stale backup + IRA replay (requires real IRA/Vault/backup env) | Cross-cell blocked; stale revocations never resurrect | Any cross-cell access or resurrected credential |

---

## G. Unresolved Questions and Owner Decisions

- **Already approved (not reopened):** DEC-01/02/03/04/05/06/07/08/09/16 directions, global lock order, and 2026-12-28 ratification of DEC-10–15, DEC-17, and AUTO-ROT for **schema inclusion only** (`25_OWNER_DECISION_APPROVAL_RECORD.md`).
- **Existing ADR proposals (unchanged):** `ADR-012`–`ADR-021` remain `Proposed`.
- **Fresh owner decisions genuinely needed:**
  1. **`SSR-006`:** Approve explicit `SECURITY DEFINER` mutation procedure surface vs. minimal column-level DML grants for S3 state writes.
  2. **`SSR-007`:** Confirm whether runtime logins directly invoke gate functions for `credential.issue`/`consume`/rotation events or route through the control plane.
  3. **`SSR-021`:** Confirm whether to add a distinct `credential_rotation_grace_seconds` column or update docs 25/26 to explicitly reflect shared overlap semantics with `rotation_grace_seconds`.
  4. **`SSR-004` (optional):** Confirm per-tenant cleanup sweep (Option A, recommended) vs. dedicated cross-tenant expired-only cleanup role (Option B).
  5. **Deployment numeric configs (existing blocker):** Rate budgets, CIDRs, session/step-up lifetimes, origins, TLS profile, retention (incl. proposed 30-day idempotency retention), quotas, RTO/RPO/SLOs.
- **Engineering-owned details (within approved architecture):** Exact SQL rewrites in `90_schema_postconditions.sql`, deferred trigger syntax, `FOR UPDATE OF b` scoping, manifest corrections, retry loop in limiter consume functions, and guard triggers mirroring existing tenant patterns.

---

## H. Validation-Count Discrepancy Investigation

Forensic programmatic recount of `docs/implementation/m1.5/28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md` (excluding §1's 3 status-legend rows):

| Metric | Actual §2–§18 Table Rows | Doc 28 §19 Summary Table (Column Sums) | Doc 28 §19 Reported `Total` Row |
|---|---|---|---|
| **Total rows (incl. duplicate `RLS-05`)** | **95** | **96** | **95** |
| **Unique test IDs** | **94** (`RLS-05` in §4 and §18) | — | **94** (footnote) |
| **`EXECUTED`** | **0** | **0** | **0** |
| **`PROPOSED — NOT EXECUTED`** | **92** (**91 unique**) | **91** | **89** |
| **`BLOCKED`** | **3** (`DEC-11-01`, `DEC-13-01`, `DEC-14-01`) | **5** | **6** |

**Exact root causes found in doc 28 §19:**
1. **`BAK/RST/OPS/REC` overcounted by +1:** §19 states **6** rows, but §17 actually contains **5** rows (`BAK-01`, `RST-01`, `RST-02`, `OPS-01–OPS-03`, `REC-01–REC-02`).
2. **`RLS-05` status mismatch:** Both §4 and §18 label `RLS-05` as **`PROPOSED — NOT EXECUTED`**, yet §19 reports 1 `BLOCKED` row under `RLS-*` and 1 `BLOCKED` row under `ISO-* + RLS-05` (inconsistent with both the tables and §20).
3. **Arithmetic errors in §19 `Total` row:** §19's own column sums are `96 / 0 / 91 / 5`, not `95 / 0 / 89 / 6`.
4. **Propagation:** The inaccurate `95 / 0 / 89 / 6` summary was subsequently copied into `29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md` §5 and `docs/PROJECT_STATUS.md`.

**Proposed resolution (not applied yet):** In Batch 5 (with owner authorization), update doc 28 §19 to match the actual §2–§18 rows (`95 rows / 94 unique IDs: 0 EXECUTED, 92 PROPOSED — NOT EXECUTED [91 unique], 3 BLOCKED`), and propagate the corrected summary to doc 29 and `docs/PROJECT_STATUS.md`.

---

## I. Final Readiness Assessment

| Gate / Readiness Dimension | Status | Basis |
|---|---|---|
| **1. Remediation planning readiness** | **READY** | All 24 SSR findings traced to exact SQL objects with dependency-ordered batches |
| **2. Implementation readiness** | **PENDING OWNER AUTHORIZATION** | Requires owner sign-off on Batch 1–5 sequence and `SSR-006`/`SSR-007`/`SSR-021` decisions |
| **3. PostgreSQL execution readiness** | **NOT READY** | Blocked by `SSR-001`–`SSR-008` and lack of a provisioned PostgreSQL instance |
| **4. Independent re-review readiness** | **NOT APPLICABLE YET** | Will follow completion of remediation batches |
| **5. Gate E authorization** | **NOT AUTHORIZED** | 23 historical v2.2 findings remain `OPEN / NOT VERIFIED`; zero live infra tests executed |
