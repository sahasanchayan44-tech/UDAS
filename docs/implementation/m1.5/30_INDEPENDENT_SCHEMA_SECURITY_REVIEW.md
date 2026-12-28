# UDAS M1.5 — Independent PostgreSQL Schema Security Review

**Review Date:** 2026-12-28  
**Reviewer Role:** Independent static security & correctness reviewer (read-only assessment)  
**Repository:** `<repo-root>`  
**Git Branch / Baseline Commit:** `main` / `8c83e204c86dbcc2f57f226dd2f831b227f68ec5`  
**Verdict:** **`READY WITH CORRECTIONS`**

> **Non-claims & governance notice:** This is a **static, source-level review only**. Zero SQL statements were executed against PostgreSQL. No HashiCorp Vault, Independent Recovery Authority (IRA), Redis, or backup/WAL/restore tests were executed. This report does **not** modify any existing SQL, Python source, test, ADR, decision record, or historical finding status; does **not** mark any finding `VERIFIED` or `ACCEPTED_RISK`; does **not** authorize Gate E; and does **not** claim production readiness.

---

## 1. Executive Verdict

**Verdict: `READY WITH CORRECTIONS`**

The M1.5 PostgreSQL baseline schema freeze (17 SQL files, 7,551 lines, 48 tables, 47 forced-RLS tables, 18 `NOLOGIN` roles, 17 `SECURITY DEFINER` functions, closed 20-event taxonomy) demonstrates strong architectural alignment with UDAS's approved security contracts:

- All 18 declared roles are `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`.
- All 47 tenant, system, and limiter tables have both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- Every `SECURITY DEFINER` function uses a dedicated NOLOGIN owner, fixed schema-qualified `search_path`, zero dynamic SQL, and `REVOKE ALL ... FROM PUBLIC`.
- `key_registry` and `credential_verifiers` preserve immutable mappings and exact provider-native version references without storing plaintext bearer secrets or raw HMAC key material.
- `audit_events` and `audit_outbox` are append-only and separated from `transition_gates`.

However, static inspection uncovered **confirmed source-level defects** that will cause immediate runtime failures, silent control bypasses, or privilege gaps when executed against supported PostgreSQL (12+):

- **8 HIGH findings** (including broken `90_schema_postconditions.sql` catalog queries using removed `pg_constraint.consrc` and invalid `regrole` casts; missing S2 `intent_receipt` gate enforcement; `zero_overlap` S3 trigger ordering contradiction; `cleanup_expired_buckets()` silently deleting 0 rows under forced RLS; `rotation_create_workflow()` missing `SELECT` grants on `credentials`/`policy_versions` for its invoker trigger; incomplete DML/procedure path for S3 state writes; runtime vs. control role mismatch for gate execution; and missing `key_registry.purpose` check on `application_credentials`).
- **10 MEDIUM findings** (including unguarded `udas_system` platform admin tables; tenant recovery quorum/self-approval gaps; `administrator_sessions` WebAuthn FK omitting `administrator_id`; `policy_versions` missing composite FK to `token_policies`; `GRANT ALL` including `TRUNCATE` on `udas_system`; limiter cleanup race; `gate_s1_open()` cross-table validation gaps; ungated `rotation_workflows` updates and `revocations` inserts; `has_gate_for_credential()` accepting stale gates; and `gate_s3_state_committed()` missing `FOR UPDATE`).
- **4 LOW findings** and **2 INFORMATIONAL findings** (including cross-document `rotation_grace_seconds` conflation, manifest PK discrepancies, inert excess RLS policies, `jsonb_has_forbidden_secret_key()` limits, `actor_in_role()` `'MEMBER'` semantics, and limiter FK coupling).

The schema should **not** be treated as ready for PostgreSQL execution testing until the HIGH and blocking MEDIUM defects below are corrected in a subsequent owner-authorized remediation pass.

---

## 2. Review Scope and Methodology

- **Read-only inspection** of all 17 SQL files under `docs/implementation/m1.5/schema/` (7,551 lines total), reading actual SQL statements and cross-file interactions rather than relying on filenames, comments, or prior reports.
- **Cross-referenced governance & architecture documents:**
  - `AGENTS.md`, `README.md`, `docs/PROJECT_STATUS.md`
  - `docs/adr/README.md`
  - `docs/decisions/UDAS_OWNER_DECISION_REGISTER_V2.md`, `docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md`
  - `docs/implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md`
  - `docs/implementation/m1.5/26_POSTGRESQL_SCHEMA_FREEZE.md`
  - `docs/implementation/m1.5/27_POSTGRESQL_SCHEMA_MANIFEST.md`
  - `docs/implementation/m1.5/28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md`
  - `docs/implementation/m1.5/29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md`
  - `docs/security-remediation/v2.2/01_CONSOLIDATED_FINDINGS_REGISTER.md`
- **No dynamic execution:** No PostgreSQL binary, driver, Vault instance, or IRA service exists in this environment. Every finding clearly labels whether it is a **Confirmed static defect**, **Probable defect requiring execution**, **Design weakness**, **Missing validation evidence**, or **Accepted architectural limitation**.

---

## 3. Baseline Commit and SQL File Hashes

- **Branch:** `main`
- **HEAD:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (`chore: establish UDAS repository baseline`)
- **Working tree at review start:** clean

| SQL File | Lines | SHA-256 |
|---|---|---|
| `00_bootstrap_roles.sql` | 63 | `0af7d77df5a7676716a6e6419bd627e1bc2c0edef06f394c1713a137c71debdb` |
| `10_schemas_helpers.sql` | 210 | `72f0a509f1c8cda27aed51bd77e975d7d517cd98f10a323f8074bf3941c3aa0d` |
| `20_tenant_identity_policy.sql` | 257 | `18ccb5646d1971c7d78d0f7e586c9a25d7f4db0b2f185f2e6b51bbfb9c7e5854` |
| `25_tenant_identity_guards.sql` | 427 | `20a1a3529775dc96b3b618dbb14b42b62eed65e2bd531b1460caa7a1f9050149` |
| `30_keys_application_credentials.sql` | 397 | `a67d3d0c7464c3d4779d75b9daab2e752cb7029caac4b0fae33ac2d3f9aba510` |
| `35_key_scope_guards.sql` | 32 | `1a50027fa76c7d92dd67b7337dc9e99910d2da752e1dcdc7088d263faed3e406` |
| `40_credentials_verifiers.sql` | 540 | `117a78d74f58de3905340fbd928b0bf3d6a0656c9f95ff139eb5ed8dbcec1792` |
| `50_operations_rotation_audit.sql` | 630 | `d92e57ded98c898b3ea30da2cfddee2afe8d5092876c56e10011c21151302097` |
| `51_operations_helpers.sql` | 97 | `0bbb05d1cf8fe155fe6f9a854358cece039b218fdd9a670f76e7590032418596` |
| `52_operations_rotation_triggers.sql` | 1021 | `75f567b8fa14c376a9a43385259a9cf8c32376fb8acfa44282a5134c8e7a9904` |
| `54_gate_functions.sql` | 544 | `1f1a79febdb8b37cba16ad5f87bdb8c8e1ac18b60aebe2d79cef878ca5b6a105` |
| `60_system_limiter.sql` | 410 | `321f5a543384d106e59d9402ff79562523c6905ff99f98a92221702dc3b7c49c` |
| `62_system_limiter_triggers.sql` | 565 | `2519583ef89fa179271ab58e2dd28c87356c941083d705c97ba9b288d019170f` |
| `64_system_limiter_functions.sql` | 697 | `41572cad30737131f3daeac8af42993fa990133f213cb373b14082961e43552b` |
| `70_rls.sql` | 586 | `3f872e889fefeb7b23d53710abe81cf7250463b2ab53875d04e82d83ac6a8927` |
| `80_grants.sql` | 442 | `df84c6a2e071b95c966d099814e51eff779e7ee2bdd584e0914d1254870720b9` |
| `90_schema_postconditions.sql` | 633 | `70010e5e4e8334d5c8799e756ea731f59b403e91d03cf944e09c3d4e18c52847` |

**Total:** 17 SQL files, **7,551 lines**.

---

## 4. Architecture and Decision References

- **DEC-01/02/03:** Bearer wire format (`udas_b1_<12B>_<16-32B>`), `bearer-verifier v1` HMAC-SHA-256, static app credential direction.
- **DEC-04:** Tenant-default, optional app-scoped, isolated global/system key scopes and strict purpose separation (`bearer-verifier` vs. `application-auth`).
- **DEC-05/06/07:** Self-hosted Vault Transit Mode A, PostgreSQL logical key registry authority, monotonic `registry_epoch`, no positive cache, fail-closed mismatch.
- **DEC-08:** Shared and isolated deployment profiles; owner-accepted Level 2 limitation that forced RLS does not contain arbitrary SQL from a compromised shared runtime/DB identity.
- **DEC-09/16:** Dedicated IRA, S1–S6 six-stage pending-deny gate protocol, offline restore/reconciliation, approved global lock order.
- **DEC-10–15, DEC-17 & AUTO-ROT:** Owner-ratified for **schema inclusion only** per `25_OWNER_DECISION_APPROVAL_RECORD.md` (2026-12-28). Not implemented, verified, or Gate E authorized.
- **Historical findings & Gate E:** 23 active findings in `v2.2/01_CONSOLIDATED_FINDINGS_REGISTER.md` remain **OPEN / NOT VERIFIED**; `ADR-012`–`ADR-021` remain `Proposed`; Gate E is **NOT AUTHORIZED**.

---

## 5. Findings Summary by Severity

| Severity | Count | Finding IDs |
|---|---|---|
| **CRITICAL** | 0 | — |
| **HIGH** | 8 | `SSR-001` – `SSR-008` |
| **MEDIUM** | 10 | `SSR-009` – `SSR-018` |
| **LOW** | 4 | `SSR-019` – `SSR-022` |
| **INFORMATIONAL** | 2 | `SSR-023` – `SSR-024` |
| **Total** | **24** | — |

---

## 6. Detailed Findings with Evidence

### HIGH Findings

#### `SSR-001` — `90_schema_postconditions.sql` contains guaranteed runtime errors and false-negative ACL checks on PostgreSQL 12+
- **Severity:** HIGH (Confirmed static defect)
- **File / Object:** `90_schema_postconditions.sql` (§2 L97, §4 L138–142, §7 L225, §8 L258, §9 L297, §10 L317–332, §12 L389–394, §13 L410–425, §14 L459–463, §17 L505–520, §19 L536, §20–21 L555–585, §24 L618–621)
- **Description:**
  1. §12, §14, and §24 reference `pg_constraint.consrc`, which was **removed in PostgreSQL 12** (replaced by `pg_get_constraintdef(con.oid)`).
  2. §8 queries `SELECT array_agg(event_type ...) FROM pg_proc`, but `pg_proc` has no `event_type` column.
  3. §4, §20, and §21 cast ACL array items directly via `(ai::text)::regrole`; Postgres ACL text format (`role=privs/grantor`) is not valid `regrole` input and raises a runtime error.
  4. §2 (`ai::text LIKE '%=PUBLIC/%'`), §4 (`ai::text LIKE '%=ALL/%'`), and §7 (`ai::text LIKE '=X/PUBLIC%' OR ai::text LIKE '%X/PUBLIC%'`) do not match PostgreSQL's actual `aclitem` rendering (empty grantee `=privs/grantor` for `PUBLIC`, single-letter privilege flags `arwdDxt` instead of `ALL`). §7 also has an `AND`/`OR` precedence bug.
  5. §10 computes `bad` and never raises an exception if non-empty. §9 only checks that *some* `*_fk` constraint exists rather than verifying the required composite FKs. §19 only checks `proconfig::text LIKE '%search_path%'` instead of verifying exact schema-qualified values.
- **Concrete failure scenario:** Running `90_schema_postconditions.sql` on any supported PostgreSQL version (12–17) aborts immediately at §4/§8/§12/§14/§20/§21/§24, and §§2/7/10 silently pass even when PUBLIC or wildcard grants exist.
- **Impact:** The automated fail-closed schema gate cannot execute and produces false negatives on privilege assertions.
- **Why existing controls do not mitigate it:** No other automated catalog gate exists in the package.
- **Recommended correction:** Replace `con.consrc` with `pg_get_constraintdef(con.oid)`; use `aclexplode(c.relacl)` / `aclexplode(p.proacl)` with `grantee = 0` for `PUBLIC` and `privilege_type` checks; fix §8 to inspect `p.prosrc` (or test the function directly); add explicit `RAISE EXCEPTION` to §10; assert exact named composite FKs in §9; verify exact `search_path` values in §19.
- **Requires PostgreSQL execution to confirm:** Yes (after rewriting).

#### `SSR-002` — Missing S2 (`intent_receipt`) enforcement in tenant and system gate state machines
- **Severity:** HIGH (Confirmed static defect)
- **File / Object:** `52_operations_rotation_triggers.sql` (`tg_transition_gates_guard` L232–240), `54_gate_functions.sql` (`gate_s3_state_committed` L330–380), `62_system_limiter_triggers.sql` (`tg_system_gates_guard` L282–290), `64_system_limiter_functions.sql` (`system_gate_s3_state_committed` L139–189)
- **Description:** Neither `gate_s3_state_committed()` nor `tg_transition_gates_guard()` (nor their `udas_system` equivalents) checks that an `intent_receipt` evidence row exists before transitioning `pending -> state_committed` or `state_committed -> finalized`. Furthermore, neither `54_gate_functions.sql` nor `64_system_limiter_functions.sql` provides an S2 `intent_receipt` insertion function.
- **Concrete failure scenario:** A control caller invokes `gate_s1_open()`, skips IRA S2 entirely, commits state via `gate_s3_state_committed()`, and calls `gate_s5_finalize()`. The database accepts the transition as `finalized` with zero S2 intent evidence.
- **Impact:** Violates the approved DEC-09/16 S1–S6 protocol's core guarantee that durable IRA intent exists before PostgreSQL state commits.
- **Why existing controls do not mitigate it:** `transition_gate_evidence` permits `'intent_receipt'` rows, but nothing requires them.
- **Recommended correction:** Add `gate_s2_intent_receipt()` and `system_gate_s2_intent_receipt()` `SECURITY DEFINER` functions; require an `intent_receipt` row in `tg_transition_gates_guard()` / `tg_system_gates_guard()` before `pending -> state_committed` (and include all 4 phases in the `finalized` count); verify `association_receipt` matches `intent_receipt`'s `ledger_id` and `record_seq` monotonicity.
- **Requires PostgreSQL execution to confirm:** No (visible statically); runtime test needed post-fix.

#### `SSR-003` — Zero-overlap rotation S3 trigger ordering contradiction
- **Severity:** HIGH (Confirmed static defect)
- **File / Object:** `52_operations_rotation_triggers.sql` (`tg_credential_replacement_relations_guard` L868–871)
- **Description:** On `UPDATE` to `zero_overlap_pending` or `active_grace`, the `BEFORE UPDATE` trigger enforces `IF old_status IS DISTINCT FROM 'active' THEN RAISE EXCEPTION 'activation requires old credential active at S3'`. In `zero_overlap` mode, the approved contract revokes the old credential (`active -> revoked`, `rotation_superseded`) atomically at activation S3.
- **Concrete failure scenario:** During S3 of a zero-overlap rotation, if the coordinator updates `udas.credentials` (revoking `old`) before updating `udas.credential_replacement_relations` to `zero_overlap_pending`, the trigger rejects the transaction. If it updates `credential_replacement_relations` first, nothing verifies at `COMMIT` that `old` was actually revoked.
- **Impact:** Either breaks valid zero-overlap activation S3 or permits committing `zero_overlap_pending` with `old` still `active`.
- **Why existing controls do not mitigate it:** `tg_credentials_guard()` does not cross-check `credential_replacement_relations`.
- **Recommended correction:** Use a `DEFERRABLE INITIALLY DEFERRED` constraint trigger for cross-table S3 post-state invariants (verifying for `zero_overlap_pending` that `old.status = 'revoked'`, `old.terminal_reason_code = 'rotation_superseded'`, `old.rotated_out = true`, and `replacement.status = 'active'` at commit time), or explicitly enforce statement order + deferred check.
- **Requires PostgreSQL execution to confirm:** Yes (to verify exact S3 transaction script).

#### `SSR-004` — `udas_limiter.cleanup_expired_buckets()` silently deletes 0 tenant-scoped rows under `FORCE ROW LEVEL SECURITY`
- **Severity:** HIGH (Confirmed static defect)
- **File / Object:** `64_system_limiter_functions.sql` (`cleanup_expired_buckets` L650–697), `70_rls.sql` (`application_source_buckets_limiter_owner_delete`, `credential_buckets_limiter_owner_delete`)
- **Description:** `cleanup_expired_buckets()` deletes expired rows across `global_buckets`, `application_source_buckets`, and `credential_buckets` without setting or requiring `app.current_tenant_id`. Both tenant-scoped tables have `FORCE ROW LEVEL SECURITY` with `DELETE` policies requiring `tenant_id = udas.current_tenant_uuid()`.
- **Concrete failure scenario:** A maintenance job runs `SELECT udas_limiter.cleanup_expired_buckets(1000)` without a tenant GUC. `current_tenant_uuid()` returns `NULL`, so RLS silently filters out every row of `application_source_buckets` and `credential_buckets`, returning 0 deleted rows indefinitely.
- **Impact:** Unbounded growth of expired limiter buckets, eventually exhausting disk/index capacity and triggering DEC-11 fail-closed denial of service.
- **Why existing controls do not mitigate it:** `udas_limiter_owner` is subject to `FORCE RLS` and has `NOBYPASSRLS`.
- **Recommended correction:** Either parameterize cleanup per tenant (requiring `current_tenant_uuid()` like `cleanup_terminal_operation_bindings()`), or add a dedicated NOLOGIN limiter-maintenance role with an explicit scoped RLS policy solely for expired rows (`expires_at <= clock_timestamp()`).
- **Requires PostgreSQL execution to confirm:** No (static policy mismatch); execution confirms 0-row return.

#### `SSR-005` — `udas.rotation_create_workflow()` cannot pass `tg_rotation_workflows_guard()` due to missing grants on `udas_control_ops_owner`
- **Severity:** HIGH (Confirmed static defect)
- **File / Object:** `54_gate_functions.sql` (`rotation_create_workflow` L237–328), `52_operations_rotation_triggers.sql` (`tg_rotation_workflows_guard` L651–715), `80_grants.sql` (§2e L148–159)
- **Description:** `rotation_create_workflow()` runs as `SECURITY DEFINER` owned by `udas_control_ops_owner`. Its `INSERT INTO udas.rotation_workflows` fires `tg_rotation_workflows_guard()`, which runs as the **invoker** (`udas_control_ops_owner`) and executes `SELECT` against `udas.credentials` and `udas.policy_versions`. `80_grants.sql` §2e does **not** grant `udas_control_ops_owner` `SELECT` on `udas.credentials` or `udas.policy_versions`, and `70_rls.sql` has no `SELECT` policy for `udas_control_ops_owner` on `udas.credentials` or `udas.policy_versions` (only on `udas_control_ops_owner` inside the generic tenant policies — which do include it — so table `GRANT SELECT` is missing).
- **Concrete failure scenario:** Any call to `udas.rotation_create_workflow(...)` fails unconditionally with `ERROR: permission denied for table credentials`.
- **Impact:** Automatic credential rotation workflow creation is completely inoperable under the frozen grant matrix.
- **Why existing controls do not mitigate it:** `tg_rotation_workflows_guard()` is not `SECURITY DEFINER`.
- **Recommended correction:** Grant `SELECT` on `udas.credentials` and `udas.policy_versions` to `udas_control_ops_owner` in `80_grants.sql` (and document it in `26_POSTGRESQL_SCHEMA_FREEZE.md`), matching the existing tenant-scoped RLS policies.
- **Requires PostgreSQL execution to confirm:** No (definite privilege error).

#### `SSR-006` — Incomplete DML / `SECURITY DEFINER` execution surface for core S3 state mutations
- **Severity:** HIGH (Confirmed static defect / incomplete baseline freeze)
- **File / Object:** `80_grants.sql` (§2a–2i L78–208)
- **Description:** Under `80_grants.sql`, no non-migrator role has `INSERT`/`UPDATE` grants or `SECURITY DEFINER` procedures for: `udas.tenants`, `udas.key_scopes`, `udas.key_registry`, `udas.application_credentials`, `udas.application_auth_state`, `udas.credentials`, `udas.credential_verifiers`, `udas.revocations`, `udas.audit_events`, `udas.audit_outbox`, `udas.audit_quarantine`, `udas.audit_legal_holds`, or `udas.credential_replacement_relations`. Even `gate_s3_state_committed()` requires an existing `udas.audit_outbox` row that neither `udas_runtime_*`, `udas_control_*`, nor `udas_gate_ops_owner` can insert.
- **Concrete failure scenario:** Attempting to execute end-to-end issuance, verification, consumption, revocation, key rotation, or S3 commit flows as any non-migrator capability role fails with `permission denied`.
- **Impact:** Blocks execution testing of `BP-SCHEMA-02`, `GTE-01`, `PRT-01`, `USE-01`, `ROT-*`, and `DEC-15-*` unless callers illegally run as `udas_migrator`.
- **Why existing controls do not mitigate it:** This is intentional default-deny posture in `80_grants.sql`, but the corresponding reviewed `SECURITY DEFINER` mutation procedures are not yet authored.
- **Recommended correction:** Define the explicit, reviewed `SECURITY DEFINER` procedures (or minimal column-level DML grants if intended) for S3 credential/verifier/revocation/audit/outbox/key/replacement mutations before running non-migrator validation tests.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-007` — Runtime vs. control capability mismatch for gate execution
- **Severity:** HIGH (Confirmed static defect / cross-file contradiction)
- **File / Object:** `51_operations_helpers.sql` (`assert_session_event_capable` L46–58), `80_grants.sql` (§6i L330–352)
- **Description:** `assert_session_event_capable()` authorizes `udas_runtime_shared_grp` and `udas_runtime_cell_grp` for `credential.issue`, `credential.consume`, `credential.rotate_issue`, `credential.rotate_activate`, and `credential.rotation_grace_expire`. However, `80_grants.sql` §6i grants `EXECUTE` on `gate_s1_open()`, `rotation_create_workflow()`, `gate_s3_state_committed()`, `gate_s3_abort()`, and `gate_s5_finalize()` **only** to `udas_control_shared_grp` and `udas_control_cell_grp`.
- **Concrete failure scenario:** A runtime connection attempting to open/commit a `credential.consume` or `credential.issue` gate fails with `permission denied for function gate_s1_open`.
- **Impact:** Either runtime cannot perform critical issuance/consumption transitions or deployments are tempted to grant `udas_control_*` membership to runtime logins, collapsing the runtime/control separation boundary.
- **Why existing controls do not mitigate it:** No runtime-specific consume/issue gate wrappers exist.
- **Recommended correction:** Reconcile the design: either grant minimal runtime-scoped gate wrappers (enforcing allowed runtime event types) to `udas_runtime_*_grp`, or restrict `assert_session_event_capable()` to match the actual `80_grants.sql` callers.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-008` — `udas.application_credentials` does not enforce `key_registry.purpose = 'application-auth'`
- **Severity:** HIGH (Confirmed static defect)
- **File / Object:** `30_keys_application_credentials.sql` (`application_credentials_key_fk` L165–168, `tg_application_credentials_guard` L187–244)
- **Description:** The FK binds `(tenant_id, key_id, key_scope_id)` to `key_registry(tenant_id, key_id, scope_id)` and omits `purpose`. Unlike `tg_credential_verifier_guard()` (`40_credentials_verifiers.sql:490–496`), `tg_application_credentials_guard()` never queries `udas.key_registry` to verify `kr.purpose = 'application-auth'`.
- **Concrete failure scenario:** A row inserted into `udas.application_credentials` sets `key_purpose = 'application-auth'` while referencing a same-tenant, same-application key whose actual `key_registry.purpose` is `'bearer-verifier'`.
- **Impact:** Violates DEC-04 key-purpose separation and could allow cross-purpose HMAC key reuse between bearer tokens and application credentials.
- **Why existing controls do not mitigate it:** `tg_key_registry_guard()` requires `application-auth` keys to use `application` scope, but allows `bearer-verifier` keys to also use `application` scope.
- **Recommended correction:** Add a `key_registry` lookup inside `tg_application_credentials_guard()` rejecting any row where `kr.purpose <> 'application-auth'` (or add `UNIQUE (tenant_id, key_id, scope_id, purpose)` on `key_registry` and include `key_purpose` in the composite FK).
- **Requires PostgreSQL execution to confirm:** No.

---

### MEDIUM Findings

#### `SSR-009` — Missing guard triggers on `udas_system` platform administrator sub-tables
- **Severity:** MEDIUM (Confirmed static defect)
- **File / Object:** `60_system_limiter.sql` (L23–114), `62_system_limiter_triggers.sql` (only `platform_administrators_guard` at L514)
- **Description:** `platform_administrator_webauthn_credentials`, `platform_administrator_sessions`, `platform_administrator_recovery_requests`, and `platform_administrator_recovery_approvals` have **zero** guard triggers (unlike their tenant equivalents in `25_tenant_identity_guards.sql`).
- **Concrete failure scenario:** A system runtime role can delete approvals, self-approve recovery requests, roll back WebAuthn `sign_count`, or reactivate revoked platform sessions.
- **Impact:** Weakens DEC-13 platform-admin integrity controls at the database layer.
- **Recommended correction:** Mirror the tenant guard triggers onto all four `udas_system.platform_administrator_*` tables (including fixes from `SSR-010`).
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-010` — Tenant admin recovery quorum and target self-approval gaps
- **Severity:** MEDIUM (Confirmed static defect)
- **File / Object:** `20_tenant_identity_policy.sql` (L122–125), `25_tenant_identity_guards.sql` (`tg_admin_recovery_requests_guard` L232–279, `tg_admin_recovery_approval_guard` L289–302)
- **Description:** `tg_admin_recovery_approval_guard()` blocks `creator_id = NEW.approver_administrator_id`, but does not block `target_administrator_id = NEW.approver_administrator_id`, does not verify `request.status = 'pending'`, and does not verify `approver.status = 'active'`. `tg_admin_recovery_requests_guard()` permits `pending -> approved` without verifying that `required_approvals` distinct `'approve'` rows exist. `administrator_recovery_time_chk` omits `decided_at >= created_at`.
- **Concrete failure scenario:** Admin A creates a recovery request targeting Admin B; Admin B approves their own recovery; the request transitions `pending -> approved` with only 1 approval (or 0 approvals).
- **Impact:** Weakens DEC-13 dual-admin recovery enforcement.
- **Recommended correction:** Reject `target_administrator_id = approver_administrator_id`, check `request.status = 'pending'` and `approver.status = 'active'`, require `count(*) >= required_approvals` `'approve'` rows on `pending -> approved`, and add `decided_at >= created_at`.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-011` — `udas.administrator_sessions` FK omits `administrator_id` when referencing WebAuthn credentials
- **Severity:** MEDIUM (Confirmed static defect)
- **File / Object:** `20_tenant_identity_policy.sql` (L87–89)
- **Description:** `administrator_sessions_webauthn_fk` references `(tenant_id, webauthn_credential_id)` -> `administrator_webauthn_credentials(tenant_id, id)` instead of `(tenant_id, administrator_id, webauthn_credential_id)` (unlike `udas_system.platform_administrator_sessions` which properly binds `(admin_id, webauthn_credential_id)`).
- **Impact:** A session row for Admin A can reference a WebAuthn credential belonging to Admin B in the same tenant.
- **Recommended correction:** Add `UNIQUE (tenant_id, administrator_id, id)` on `administrator_webauthn_credentials` and update the composite FK.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-012` — `udas.policy_versions` lacks composite binding to `token_policies` `(scope_type, application_id)`
- **Severity:** MEDIUM (Confirmed static defect)
- **File / Object:** `20_tenant_identity_policy.sql` (L214–219), `25_tenant_identity_guards.sql` (L425–427)
- **Description:** `policy_versions` has separate FKs to `token_policies(tenant_id, id)` and `applications(tenant_id, id)`, and only `policy_versions_append_only` is attached.
- **Impact:** A `policy_versions` row can claim `application_id = app_B` while referencing a `token_policies` row owned by `app_A` or `'global'` in the same tenant.
- **Recommended correction:** Add `UNIQUE (tenant_id, id, scope_type, application_id)` (or a `BEFORE INSERT` guard trigger) on `policy_versions` -> `token_policies` to verify matching `scope_type` and `application_id`.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-013` — Overbroad `GRANT ALL ON ALL TABLES IN SCHEMA udas_system` (includes `TRUNCATE`)
- **Severity:** MEDIUM (Confirmed static defect / design weakness)
- **File / Object:** `80_grants.sql` (§3 L216–220)
- **Description:** `GRANT ALL ON ALL TABLES IN SCHEMA udas_system` grants `SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER` to `udas_system_runtime_grp`, `udas_recovery_grp`, `udas_system_ops_owner`, and `udas_recovery_ops_owner`.
- **Concrete failure scenario:** PostgreSQL `TRUNCATE` does **not** fire `BEFORE DELETE ... FOR EACH ROW` triggers! A compromised `udas_system_runtime_grp` session could `TRUNCATE udas_system.system_audit_events, udas_system.system_audit_outbox, udas_system.system_transition_gates` bypassing append-only triggers completely.
- **Impact:** Total loss of system audit/outbox/gate evidence within PostgreSQL by a non-superuser role.
- **Recommended correction:** Replace `GRANT ALL` on `udas_system` with explicit least-privilege table grants (`SELECT`/`INSERT`/`UPDATE` only where needed; zero `DELETE` or `TRUNCATE` on audit/outbox/gate/key tables).
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-014` — Limiter bucket upsert race with cleanup & inconsistent refill parameter handling
- **Severity:** MEDIUM (Probable defect requiring execution)
- **File / Object:** `64_system_limiter_functions.sql` (`consume_global_bucket` L350–415, `consume_application_source_bucket` L417–490, `consume_credential_bucket` L492–560)
- **Description:** Each consume function does `INSERT ... ON CONFLICT DO NOTHING` followed by `SELECT ... FOR UPDATE`. If `cleanup_expired_buckets()` deletes an expired row between those two statements, `SELECT ... INTO` returns `NULL`s, `v_tokens >= p_cost` evaluates to `NULL`, the `ELSE` branch returns `allowed = false` with `remaining = NULL`, and the `UPDATE` touches 0 rows. Also, `consume_global_bucket()` refills using stored `v_refill` while the other two use caller-supplied `p_refill_per_second`, and all three overwrite stored `capacity`/`refill_tokens_per_second`.
- **Impact:** Transient spurious denials during concurrent cleanup and inconsistent dynamic rate-budget behavior.
- **Recommended correction:** Loop/retry once on `IF NOT FOUND` after `SELECT ... FOR UPDATE` (or use atomic `INSERT ... ON CONFLICT DO UPDATE`), and standardize refill calculation across all three functions.
- **Requires PostgreSQL execution to confirm:** Yes (race barrier test).

#### `SSR-015` — `gate_s1_open()` lacks cross-table validation for attached `rotation_id` and requires co-transaction workflow creation
- **Severity:** MEDIUM (Confirmed static defect)
- **File / Object:** `54_gate_functions.sql` (`gate_s1_open` L183–189), `52_operations_rotation_triggers.sql` (`tg_validate_gate_target` L408)
- **Description:** When `p_rotation_id` is supplied for `credential.rotate_activate`, `credential.rotation_grace_expire`, or `credential.rotation_reschedule`, `gate_s1_open()` does not verify that `v_application_id` or `p_targets` match the rotation workflow's `application_id` / `old_credential_id` / `reserved_replacement_credential_id`. Also, for `credential.rotate_issue`, committing `gate_s1_open()` without calling `rotation_create_workflow()` in the same transaction fails at `COMMIT` due to deferred `tg_validate_gate_target`.
- **Impact:** Cross-workflow event association mismatch or unexpected S1 commit failure if split across transactions.
- **Recommended correction:** Validate rotation workflow ownership/targets in `gate_s1_open()` (or `tg_rotation_transition_events_guard()`) and document the mandatory single-transaction S1 sequence for `rotate_issue`.
- **Requires PostgreSQL execution to confirm:** Yes (for deferred trigger commit test).

#### `SSR-016` — `rotation_workflows` updates are not gate-verified and `revocations` lacks an `INSERT` guard
- **Severity:** MEDIUM (Design weakness)
- **File / Object:** `52_operations_rotation_triggers.sql` (`tg_rotation_workflows_guard` L718–800), `40_credentials_verifiers.sql` (`revocations` L518–539)
- **Description:** `tg_rotation_workflows_guard()` enforces state-machine transitions and immutability on `UPDATE`, but does not check `has_gate_for_credential()` / `transition_gates` status. `udas.revocations` has only `revocations_append_only` (`BEFORE UPDATE OR DELETE`) with no `BEFORE INSERT` check that the target credential is `revoked` or linked to a `credential.revoke` gate.
- **Impact:** A role with future DML grants could advance `rotation_workflows.workflow_state` or insert spurious `revocations` rows out of sync with `credentials.status`.
- **Recommended correction:** Add a `BEFORE INSERT` guard on `revocations` (verify credential status & event gate) and tie `rotation_workflows` state transitions to corresponding gate states.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-017` — `udas.has_gate_for_credential()` accepts any matching gate, not the active operation's gate
- **Severity:** MEDIUM (Design weakness)
- **File / Object:** `51_operations_helpers.sql` (`has_gate_for_credential` L7–32)
- **Description:** `has_gate_for_credential()` checks `EXISTS (...)` for any `pending` or `state_committed` gate of `p_event_type` targeting `p_credential_id`.
- **Concrete failure scenario:** A stale, unresolved/indeterminate `credential.consume` or `credential.revoke` gate from a previous aborted/timed-out attempt satisfies the guard for a different mutation of the same credential and event type.
- **Impact:** Weakens one-to-one binding between critical credential mutations and their specific authorized gate.
- **Recommended correction:** Pass the current transaction's `gate_id` via transaction-local GUC or explicit function parameter into guarded mutations and match `g.gate_id`.
- **Requires PostgreSQL execution to confirm:** No.

#### `SSR-018` — `gate_s3_state_committed()` omits `FOR UPDATE` on initial read and trusts caller-supplied `p_pg_lsn`
- **Severity:** MEDIUM (Design weakness)
- **File / Object:** `54_gate_functions.sql` (`gate_s3_state_committed` L330–380)
- **Description:** Unlike `gate_s3_abort`, `gate_s5_finalize`, and `system_gate_s3_state_committed`, `gate_s3_state_committed()` reads `transition_gates` without `FOR UPDATE` (relying on the final `UPDATE ... WHERE status = 'pending'` to raise `40001`). Both tenant and system S3 functions also accept `p_pg_lsn` as a caller parameter without validation against `pg_current_wal_lsn()`.
- **Impact:** Inconsistent lock acquisition between tenant/system S3 functions and possibility of recording an inaccurate LSN if the caller computes it incorrectly.
- **Recommended correction:** Add `FOR UPDATE` to the initial `SELECT` (respecting lock order), and either derive `pg_current_wal_lsn()` inside S3 or explicitly validate/document caller-supplied LSN bounds.
- **Requires PostgreSQL execution to confirm:** Yes (concurrency barrier test).

---

### LOW Findings

#### `SSR-019` — `jsonb_has_forbidden_secret_key()` key denylist is incomplete
- **Severity:** LOW (Design weakness)
- **File / Object:** `50_operations_rotation_audit.sql` (L4–41)
- **Description:** Checks exact lowercase key names (`'secret'`, `'token'`, etc.); does not catch compound variants (`client_secret`, `access_token`, `raw_secret`, `credential_secret`) or token patterns (`udas_b1_`) inside string values.
- **Recommended correction:** Treat as defense-in-depth only; do not rely on it as the sole secret-leakage control; optionally broaden substring matching and add value-prefix scanning in application tests.

#### `SSR-020` — Extra inert RLS write policies for `udas_exporter_grp` and `udas_runtime_*`
- **Severity:** LOW (Design weakness / defense-in-depth cleanup)
- **File / Object:** `70_rls.sql` (multiple `FOR INSERT`/`FOR UPDATE` policies)
- **Description:** `70_rls.sql` creates `INSERT` and `UPDATE` RLS policies for `udas_exporter_grp` on `audit_events`, `audit_outbox`, `audit_quarantine`, and `audit_legal_holds`, and for `udas_runtime_*_grp` on all 28 tenant tables. Today, `80_grants.sql` denies those table privileges, so the policies are inert.
- **Impact:** Any accidental future `GRANT INSERT`/`UPDATE` immediately becomes RLS-permitted.
- **Recommended correction:** Restrict RLS `FOR INSERT`/`FOR UPDATE` policies to the exact roles that hold or are expected to hold those grants.

#### `SSR-021` — Cross-document semantic conflation of `rotation_grace_seconds`
- **Severity:** LOW (Cross-document discrepancy)
- **File / Object:** `20_tenant_identity_policy.sql` (L232–238), `52_operations_rotation_triggers.sql` (L680–715) vs. `25_OWNER_DECISION_APPROVAL_RECORD.md` §2 and `26_POSTGRESQL_SCHEMA_FREEZE.md` §3.7
- **Description:** Docs 25 and 26 state `rotation_grace_seconds` is preserved for DEC-08 key-rotation overlap and kept distinct from automatic credential rotation. In the SQL, `policy_versions_rotation_shape_chk` enforces `rotation_grace_seconds < rotation_interval_seconds` when `automatic_rotation_enabled = true`, and `tg_rotation_workflows_guard()` bounds `effective_grace_seconds` against `credentials.rotation_grace_seconds` and `policy_versions.rotation_grace_seconds`.
- **Recommended correction:** Explicitly document in docs 25/26 (or separate into `credential_rotation_grace_seconds`) so key-rotation overlap and credential-rotation overlap are never ambiguously shared.

#### `SSR-022` — Manifest Primary Key and count discrepancies in `27_POSTGRESQL_SCHEMA_MANIFEST.md`
- **Severity:** LOW (Cross-document discrepancy)
- **File / Object:** `27_POSTGRESQL_SCHEMA_MANIFEST.md` §2.1, `90_schema_postconditions.sql` §0 comment, `00_bootstrap_roles.sql`
- **Description:** Six manifest PK entries do not match actual SQL:
  - `administrator_webauthn_credentials`: manifest `(admin_id, id)` vs. SQL `(tenant_id, id)` (`20_tenant_identity_policy.sql:56`)
  - `credential_verifiers`: manifest `(tenant_id, credential_id, key_id)` vs. SQL `(tenant_id, credential_id)` (`40_credentials_verifiers.sql:463`)
  - `audit_events`: manifest `(tenant_id, gate_id)` vs. SQL `(tenant_id, event_id)` (`50_operations_rotation_audit.sql:92`)
  - `audit_outbox`: manifest `(tenant_id, event_id)` vs. SQL `(tenant_id, outbox_id)` (`50_operations_rotation_audit.sql:124`)
  - `audit_outbox_delivery`: manifest `(tenant_id, event_id)` vs. SQL `(tenant_id, outbox_id)` (`50_operations_rotation_audit.sql:151`)
  - `audit_quarantine`: manifest `(tenant_id, event_id)` vs. SQL `(tenant_id, id)` (`50_operations_rotation_audit.sql:179`)
  - `90_schema_postconditions.sql` §0 comment says `47 tables` while the array lists **48** tables (includes `udas_meta.schema_migrations`).
  - `udas_runtime_ops_owner` is declared in `00_bootstrap_roles.sql` and granted schema usage/RLS policies but owns zero baseline functions.
- **Recommended correction:** Update `27_POSTGRESQL_SCHEMA_MANIFEST.md` and the `90_schema_postconditions.sql` header comment after SQL fixes.

---

### INFORMATIONAL Findings

#### `SSR-023` — Unused `actor_in_role()` / `actor_is_*()` helpers, `system_audit_legal_holds` scope literal, and `SKIP LOCKED` join lock scope
- **Severity:** INFORMATIONAL
- **File / Object:** `10_schemas_helpers.sql` (L145–199), `60_system_limiter.sql` (L332), `54_gate_functions.sql` (L510)
- **Description:** `actor_in_role()` checks `'MEMBER'` rather than `'USAGE'` (ignoring `NOINHERIT` / `SET ROLE` activation), and none of `actor_is_*()` are called in the 17 SQL files. `system_audit_legal_holds.hold_scope` permits `'tenant'` in the system schema. `cleanup_terminal_operation_bindings()` uses `FOR UPDATE SKIP LOCKED` over a join of `operation_bindings` and `transition_gates` (locking both tables; `FOR UPDATE OF b` is tighter).

#### `SSR-024` — `udas_limiter` FKs couple bucket inserts to tenant rows
- **Severity:** INFORMATIONAL (Design trade-off / accepted limitation candidate)
- **File / Object:** `60_system_limiter.sql` (L370–395)
- **Description:** `application_source_buckets` and `credential_buckets` hold FKs to `udas.tenants`, `udas.applications`, and `udas.credentials`, acquiring `FOR KEY SHARE` locks on inserts and failing with FK errors for unknown public IDs. Pre-auth traffic must still be gated by `global_buckets` / Redis / ingress limiters so unknown IDs never hit `credential_buckets`.

---

## 7. Role and Privilege Matrix (Summary)

All 18 roles in `00_bootstrap_roles.sql` are created `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`. No `GRANT <role> TO <role>` memberships or `LOGIN` roles exist in the SQL package (deployment inputs).

| Role | Schema `USAGE` | Table Grants | Function `EXECUTE` | Review Note |
|---|---|---|---|---|
| `udas_migrator` | Owner of all 4 schemas | Owner of all 48 tables | Owner of triggers/helpers | Controlled migration only |
| `udas_runtime_shared_grp` / `_cell_grp` | `udas` | `SELECT` on 8 auth/lookup tables | Helpers + `pre_auth_resolve_application_credential` | Missing gate execution path (`SSR-007`) |
| `udas_control_shared_grp` / `_cell_grp` | `udas` | `SELECT` all 28 `udas`; `INSERT`/`UPDATE` 8 admin/app/policy tables | Helpers + 5 tenant gate functions | Missing S3 DML procedures (`SSR-006`) |
| `udas_auth_resolver_owner` | `udas` | `SELECT` on `tenants`, `applications`, `application_credentials` | Owns resolver | Least-privilege, `USING (true)` scoped to owner |
| `udas_gate_ops_owner` | `udas` | `SELECT` 7 tables; `SELECT`/`INSERT`/`UPDATE` 5 gate/op/rot tables | Owns 4 gate functions | Missing S2 function (`SSR-002`) |
| `udas_control_ops_owner` | `udas` | `SELECT` 3 tables; `INSERT` 2 rotation tables | Owns `rotation_create_workflow` | **Missing `SELECT` on `credentials`, `policy_versions` (`SSR-005`)** |
| `udas_maintenance_owner` | `udas` | `SELECT` 4 tables; `DELETE` `operation_bindings` | Owns `cleanup_terminal_operation_bindings` | Scoped cleanly |
| `udas_recovery_grp` | `udas`, `udas_system` | `SELECT` all 28 `udas`; **`ALL` on 15 `udas_system`** | Helpers | **`TRUNCATE` risk on `udas_system` (`SSR-013`)** |
| `udas_recovery_ops_owner` | `udas`, `udas_system` | `SELECT` all 28 `udas`; **`ALL` on 15 `udas_system`** | Helpers | Same `TRUNCATE` risk (`SSR-013`) |
| `udas_exporter_grp` | `udas` | `SELECT` 5 audit tables; `UPDATE` `audit_outbox_delivery` | `current_tenant_uuid` | Clean grant boundary; inert extra RLS policies (`SSR-020`) |
| `udas_limiter_grp` | `udas_limiter` | None | 5 limiter functions | Zero `udas` table access |
| `udas_limiter_owner` | `udas_limiter`, `udas` | `ALL` on 4 limiter tables | Owns 6 limiter functions | `cleanup_expired_buckets` blocked by forced RLS (`SSR-004`) |
| `udas_system_runtime_grp` | `udas_system` | **`ALL` on 15 `udas_system`** | 4 system gate functions | **`TRUNCATE` risk (`SSR-013`)** |
| `udas_system_ops_owner` | `udas_system` | **`ALL` on 15 `udas_system`** | Owns 4 system gate functions | **`TRUNCATE` risk (`SSR-013`)** |
| `udas_breakglass_grp` | None | None | None | No standing grants |
| `udas_runtime_ops_owner` | `udas` | None | Helpers | Unused in baseline (`SSR-022`) |

---

## 8. RLS and Tenant-Isolation Assessment

- **Coverage:** All **47** tables across `udas` (28), `udas_system` (15), and `udas_limiter` (4) have `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`. Only `udas_meta.schema_migrations` omits RLS (migrator-only).
- **Fail-closed context:** `udas.current_tenant_uuid()` parses `current_setting('app.current_tenant_id', true)` with strict canonical lowercase UUID regex `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` and returns `NULL` on missing/malformed/uppercase/exception input.
- **No broad NULL-tenant fallback:** Tenant policies use `tenant_id = udas.current_tenant_uuid()` (or `id = udas.current_tenant_uuid()` on `tenants`); `NULL = tenant_id` evaluates to `UNKNOWN` (denied).
- **Pre-auth resolver exception:** `udas_auth_resolver_owner` has `USING (true)` `SELECT` policies on `tenants`, `applications`, and `application_credentials`, reachable only via `pre_auth_resolve_application_credential(text)`. This is intentional for pre-auth app lookup.
- **Shared vs. isolated profile (DEC-08):** The owner-accepted **Level 2 limitation** stands unchanged — forced RLS defends against ordinary defects and missing predicates, **not** against arbitrary SQL executed by a compromised shared runtime/database identity. Strong compromise isolation requires the isolated tenant-cell deployment profile (separate DB, roles, credentials, Vault policies, backups).
- **Confirmed RLS issues:** `SSR-004` (`cleanup_expired_buckets()` silently deletes 0 rows under forced RLS) and `SSR-020` (inert excess RLS policies for `udas_exporter_grp` and `udas_runtime_*`).

---

## 9. `SECURITY DEFINER` Assessment

All **17** `SECURITY DEFINER` functions were inspected directly:

- Every function has an explicit dedicated NOLOGIN owner (`udas_auth_resolver_owner`, `udas_gate_ops_owner`, `udas_control_ops_owner`, `udas_maintenance_owner`, `udas_system_ops_owner`, or `udas_limiter_owner`).
- Every function sets a fixed schema-qualified `search_path` (`pg_catalog, udas`, `pg_catalog, udas_system, udas`, `pg_catalog, udas_limiter`, or `pg_catalog, udas_limiter, udas`).
- **Zero dynamic SQL (`EXECUTE`)** exists in any of the 17 functions.
- Every function has `REVOKE ALL ... FROM PUBLIC` immediately after owner assignment.
- **Issues found:** `SSR-002` (no S2 `intent_receipt` function), `SSR-004` (`cleanup_expired_buckets` vs. forced RLS), `SSR-005` (`rotation_create_workflow` owner missing `SELECT` grants on trigger-queried tables), `SSR-007` (caller grant mismatch with `assert_session_event_capable`), `SSR-014` (limiter cleanup race), `SSR-015` (`gate_s1_open` rotation validation), `SSR-018` (`gate_s3_state_committed` missing `FOR UPDATE`).

---

## 10. Credential Lifecycle and Rotation Assessment

- **Preserved lifecycle states:** `credentials.status` enforces exactly `created`, `active`, `suspended`, `consumed`, `expired`, `revoked`.
- **Single/bounded-use checks:** `credentials_usage_shape_chk` enforces `use_count <= max_uses` and `single_use => max_uses IS NULL OR max_uses = 1`; `tg_credentials_guard()` enforces monotonic `use_count` (+1 max) and atomic transition to `consumed` when reaching `effective_limit`.
- **Expiry boundary:** Natural and grace expiry checks enforce `clock_timestamp() >= expires_at` / `rotation_grace_deadline_at`.
- **Rotation uniqueness:** `rotation_workflows_one_open_per_old` partial unique index enforces one open rotation per old credential; `UNIQUE (tenant_id, reserved_replacement_credential_id)` and `UNIQUE (tenant_id, replacement_credential_id)` enforce one replacement per rotation; `UNIQUE (tenant_id, request_binding_id)` binds idempotency.
- **Grace deadline formula:** `tg_credential_replacement_relations_guard()` enforces `grace_deadline_at = min(old.expires_at, activated_at + effective_grace_seconds)` and immutability once set.
- **Issues found:** `SSR-003` (zero-overlap S3 `BEFORE UPDATE` contradiction), `SSR-005` (`rotation_create_workflow` missing grants), `SSR-015` (`gate_s1_open` rotation validation), `SSR-016` (ungated `rotation_workflows` updates), `SSR-021` (`rotation_grace_seconds` conflation).

---

## 11. Lock-Order and Concurrency Assessment

Approved global lock order: (1) `application_auth_state` → (2) `key_registry` by UUID → (3) `credentials` by UUID → (4) `operation_bindings`/idempotency by scoped key → (5) audit/outbox/local counters.

- **Observed in SQL:**
  - `gate_s3_abort()` and `gate_s5_finalize()` lock `transition_gates` (`FOR UPDATE`), then update `transition_gates`, then `operation_bindings` — consistent order between those two tables.
  - `gate_s3_state_committed()` omits `FOR UPDATE` on the initial `SELECT` (`SSR-018`).
  - `cleanup_terminal_operation_bindings()` locks `operation_bindings JOIN transition_gates ... FOR UPDATE SKIP LOCKED` (`SSR-023`), which inverts the `transition_gates -> operation_bindings` lock order relative to `gate_s3_abort`/`gate_s5_finalize` if the planner scans `operation_bindings` first (mitigated somewhat by `SKIP LOCKED`, but `FOR UPDATE OF b` is cleaner).
  - Limiter functions lock a single bucket row per call, though `INSERT ... ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE` races with `cleanup_expired_buckets()` (`SSR-014`).
  - No SQL function performs external network/Vault/IRA calls under DB locks (none exist in SQL).
- **Concurrency safety CANNOT be claimed** without real multi-connection PostgreSQL barrier testing (`BP-RACE-01`, `USE-01`, `ROT-06`, `DEC-10-03`).

---

## 12. Recovery and IRA Database-Side Assessment

- Gate states (`pending`, `state_committed`, `finalized`, `aborted`) and non-resurrection of terminal gates are well-modeled in CHECK constraints and triggers.
- No timeout column or auto-clearing job exists; unresolved gates remain denied by design.
- **Database-side gaps:** Missing S2 `intent_receipt` requirement and functions (`SSR-002`); `has_gate_for_credential()` accepts any matching gate rather than the current operation's gate (`SSR-017`); `gate_s3_state_committed()` accepts caller-supplied `p_pg_lsn` (`SSR-018`).
- **Cannot be established statically:** IRA durability, cryptographic receipt signature verification, checkpoint chain continuity, backup/WAL anchor validation, and restore replay safety require an actual deployed IRA service and restore environment.

---

## 13. Audit / Outbox Assessment

- `audit_events` and `audit_outbox` are strictly append-only via `tg_append_only()` (`BEFORE UPDATE OR DELETE`).
- `tg_audit_outbox_insert_guard()` verifies `payload_canonical` and `payload_digest` match the immutable `audit_events` row.
- `audit_events_class_a_event_chk` requires registered critical event types and non-null `event_digest` for Class A events.
- `audit_outbox_delivery` separates mutable delivery/lease/quarantine state from immutable payload, and `udas_exporter_grp` has no access to `udas_system` or non-audit tables.
- **Issues found:** `SSR-013` (`TRUNCATE` bypass risk on `udas_system` audit tables due to `GRANT ALL`), `SSR-019` (`jsonb_has_forbidden_secret_key` limits), `SSR-020` (inert extra RLS write policies for exporter).

---

## 14. Schema Postcondition Assessment

`90_schema_postconditions.sql` is **not executable as written** on any supported PostgreSQL version (12–17) due to `SSR-001` (`pg_constraint.consrc`, `pg_proc.event_type`, `(ai::text)::regrole`, wrong ACL string patterns, `AND`/`OR` precedence bug, missing `RAISE EXCEPTION` in §10, and superficial FK/search_path checks). It must be rewritten and executed against a live PostgreSQL instance before it can serve as a schema gate.

---

## 15. Cross-Document Consistency Assessment

- **Aligned:** Role count (18), SQL file count (17), table count (48 total / 47 forced-RLS), closed 20-event taxonomy (including all 4 rotation events), `SECURITY DEFINER` allowlist (17 functions), DEC-08 Level 2 limitation, `ADR-012`–`ADR-021` `Proposed` status, 23 open historical findings, Gate E not authorized.
- **Discrepancies identified:**
  - `SSR-007`: Runtime capability assertions in `51_operations_helpers.sql` vs. control-only gate `EXECUTE` grants in `80_grants.sql`.
  - `SSR-021`: `rotation_grace_seconds` described as DEC-08 key-rotation overlap in docs 25/26 vs. used directly to bound automatic credential rotation in SQL.
  - `SSR-022`: Six primary key mismatches and `47` vs. `48` table header count in `27_POSTGRESQL_SCHEMA_MANIFEST.md` / `90_schema_postconditions.sql`.

---

## 16. PostgreSQL Execution Requirements

Before any validation row in `28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md` can move to `EXECUTED`:

1. Provision a supported PostgreSQL instance (e.g., PG 15/16/17) with test drivers (`psql`, `psycopg`).
2. Fix `SSR-001`–`SSR-008` and blocking MEDIUM findings (`SSR-009`–`SSR-018`) in a separate, owner-authorized remediation task.
3. Run `00_bootstrap_roles.sql` through `90_schema_postconditions.sql` on a fresh database as the intended roles (confirming zero errors and zero false negatives).
4. Execute multi-connection concurrency barriers (`BP-RACE-01`, `USE-01`, `ROT-06`, `DEC-10-03`, limiter cleanup races).
5. Execute negative privilege probes (confirm `TRUNCATE`, cross-tenant SQL, `PUBLIC` execute, and `SET ROLE` fail as required).

---

## 17. Remediation Priorities

1. **P0 (Blockers for PostgreSQL execution testing):** `SSR-001` (fix `90_schema_postconditions.sql`), `SSR-005` (`udas_control_ops_owner` grants), `SSR-006` (author reviewed S3 mutation procedures), `SSR-004` (`cleanup_expired_buckets` forced RLS), `SSR-003` (zero-overlap S3 deferred check).
2. **P1 (Security correctness before validation):** `SSR-002` (enforce S2 `intent_receipt`), `SSR-007` (reconcile runtime vs. control gate capability), `SSR-008` (`application_credentials` key purpose check), `SSR-013` (remove `GRANT ALL`/`TRUNCATE` on `udas_system`), `SSR-009` (`udas_system` platform admin guard triggers), `SSR-010` (recovery quorum/self-approval).
3. **P2 (Defense-in-depth & consistency):** `SSR-011`, `SSR-012`, `SSR-014`, `SSR-015`, `SSR-016`, `SSR-017`, `SSR-018`, `SSR-019`, `SSR-020`, `SSR-021`, `SSR-022`.

---

## 18. Explicit Limitations

- **Zero live execution:** No PostgreSQL, Vault, IRA, Redis, or backup/WAL/restore environment was available or contacted.
- **No external verification:** IRA cryptographic receipt verification, Vault Transit API response normalization, and backup/restore replay cannot be validated from SQL alone.
- **No protected-file edits:** This review modified zero SQL, Python, ADR, or finding files.
- **Historical status unchanged:** All 23 v2.2 findings remain `OPEN / NOT VERIFIED`; `ADR-012`–`ADR-021` remain `Proposed`; Gate E remains **NOT AUTHORIZED**.

---

## 19. Final Verdict

# **`READY WITH CORRECTIONS`**

The M1.5 PostgreSQL schema freeze has a sound architectural skeleton and strong role/RLS/definer hygiene, but **must not** proceed to PostgreSQL execution testing or migration implementation until the confirmed static defects (`SSR-001`–`SSR-008` and P1 MEDIUM items `SSR-009`, `SSR-010`, `SSR-013`) are remediated and `90_schema_postconditions.sql` is corrected for PostgreSQL 12+ catalogs.
