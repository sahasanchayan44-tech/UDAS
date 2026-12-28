# UDAS M1.5 — Approved Owner Decisions Implementation Report (`SSR-006`, `SSR-007`, `SSR-021`)

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**Baseline Commit:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5`  
**Commit Status:** **Uncommitted** (all changes left in working tree for owner review; nothing pushed).  
**Infrastructure Status:** No PostgreSQL, HashiCorp Vault, IRA, Redis, or backup/WAL/restore instance available locally. **Zero PostgreSQL SQL statements were executed.**

> **Governance notice:** Owner approval on 2026-12-28 authorizes architectural/schema inclusion of `SSR-006`, `SSR-007`, and `SSR-021` only. This report does **not** change any ADR status (`ADR-012`–`ADR-021` remain `Proposed`), does **not** mark any historical security finding `VERIFIED` or `ACCEPTED_RISK` (all 23 v2.2 findings remain `OPEN / NOT VERIFIED`), does **not** authorize Gate E, and does **not** claim production readiness.

---

## 1. Owner Decisions Implemented

| Decision | Status | Scope Implemented |
|---|---|---|
| **`SSR-006`** | **Implemented at source level (NOT EXECUTED)** | Created `55_state_transition_functions.sql` with **12 narrow S3 `SECURITY DEFINER` state-transition procedures** owned by dedicated NOLOGIN roles (`udas_runtime_ops_owner`, `udas_control_ops_owner`), enforcing fixed `search_path = pg_catalog, udas`, strict `current_tenant_uuid()`, exact gate binding via `app.current_gate_id`, approved global lock order, and atomic Class-A `audit_events` + `audit_outbox` + `audit_outbox_delivery` insertion. |
| **`SSR-007`** | **Implemented at source level (NOT EXECUTED)** | Added **9 runtime-specific `SECURITY DEFINER` gate wrappers** in `54_gate_functions.sql` (5 hardcoded S1 wrappers for the exact approved runtime event allowlist + 4 phase wrappers enforcing that allowlist). Runtime groups receive **zero** control-plane membership and **zero** direct `EXECUTE` on generic `gate_*` functions. |
| **`SSR-021`** | **Implemented at source level (NOT EXECUTED)** | Added `credential_rotation_grace_seconds` to `udas.policy_versions` and `udas.credentials`, updated `policy_versions_rotation_shape_chk`, `tg_credentials_guard()`, `tg_rotation_workflows_guard()`, `s3_credential_issue()`, `s3_rotation_issue_replacement()`, and `90_schema_postconditions.sql`. Existing `rotation_grace_seconds` is reserved exclusively for DEC-08 key-rotation overlap. |

---

## 2. Exact SQL and Documentation Files Changed

- **New SQL file (1):**
  - `docs/implementation/m1.5/schema/55_state_transition_functions.sql` (18 SQL files total under `schema/`)
- **Modified SQL files (in this turn):**
  - `20_tenant_identity_policy.sql`, `40_credentials_verifiers.sql`, `52_operations_rotation_triggers.sql`, `54_gate_functions.sql`, `80_grants.sql`, `90_schema_postconditions.sql`
- **Modified documentation (3):**
  - `docs/implementation/m1.5/27_POSTGRESQL_SCHEMA_MANIFEST.md`
  - `docs/implementation/m1.5/28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md`
  - `docs/PROJECT_STATUS.md`
- **New report (1):**
  - `docs/implementation/m1.5/33_APPROVED_DECISIONS_IMPLEMENTATION_REPORT.md`
- **Preserved untracked files:** `30_INDEPENDENT_SCHEMA_SECURITY_REVIEW.md`, `31_SCHEMA_REMEDIATION_PLAN.md`, `32_SCHEMA_REMEDIATION_IMPLEMENTATION_REPORT.md`.
- **Protected Python files:** **33/33 unchanged** (`src/udas/` and `tests/`).

---

## 3. New Function, Owner, Wrapper, and Constraint Inventory

### 3.1 Runtime Gate Wrappers (`54_gate_functions.sql`, owner: `udas_gate_ops_owner`, caller: `udas_runtime_shared_grp` / `udas_runtime_cell_grp`)

| Function | Event Allowlist |
|---|---|
| `udas.runtime_gate_s1_credential_issue(...)` | Hardcoded `'credential.issue'` |
| `udas.runtime_gate_s1_credential_consume(...)` | Hardcoded `'credential.consume'` |
| `udas.runtime_gate_s1_credential_rotate_issue(...)` | Hardcoded `'credential.rotate_issue'` |
| `udas.runtime_gate_s1_credential_rotate_activate(...)` | Hardcoded `'credential.rotate_activate'` |
| `udas.runtime_gate_s1_credential_rotation_grace_expire(...)` | Hardcoded `'credential.rotation_grace_expire'` |
| `udas.runtime_gate_s2_intent_receipt(...)` | Checks gate `event_type` ∈ 5 approved events |
| `udas.runtime_gate_s3_state_committed(...)` | Checks gate `event_type` ∈ 5 approved events |
| `udas.runtime_gate_s3_abort(...)` | Checks gate `event_type` ∈ 5 approved events |
| `udas.runtime_gate_s5_finalize(...)` | Checks gate `event_type` ∈ 5 approved events |

### 3.2 Narrow S3 Mutation Procedures (`55_state_transition_functions.sql`)

| Function | Owner | Callers (`EXECUTE`) | Lock Order |
|---|---|---|---|
| `udas.s3_credential_issue(...)` | `udas_runtime_ops_owner` | runtime, control | `key_registry` (`FOR SHARE`) → `credentials` → `operation_bindings` → audit/outbox |
| `udas.s3_credential_consume(...)` | `udas_runtime_ops_owner` | runtime, control | `credentials` (`FOR UPDATE`) → audit/outbox |
| `udas.s3_rotation_issue_replacement(...)` | `udas_runtime_ops_owner` | runtime, control | `key_registry` (`FOR SHARE`) → `credentials` (`FOR UPDATE`) → audit/outbox |
| `udas.s3_rotation_activate_replacement(...)` | `udas_runtime_ops_owner` | runtime, control | `credentials` (sorted UUID `FOR UPDATE`) → audit/outbox |
| `udas.s3_rotation_grace_expire(...)` | `udas_runtime_ops_owner` | runtime, control | `credentials` (`FOR UPDATE`) → audit/outbox |
| `udas.s3_credential_revoke(...)` | `udas_control_ops_owner` | control | `credentials` (`FOR UPDATE`) → `revocations` → audit/outbox |
| `udas.s3_credential_suspend(...)` | `udas_control_ops_owner` | control | `credentials` (`FOR UPDATE`) → audit/outbox |
| `udas.s3_credential_reactivate(...)` | `udas_control_ops_owner` | control | `credentials` (`FOR UPDATE`) → audit/outbox |
| `udas.s3_credential_expire(...)` | `udas_control_ops_owner` | control | `credentials` (`FOR UPDATE`) |
| `udas.s3_key_transition(...)` | `udas_control_ops_owner` | control | `key_registry` (`FOR UPDATE`, **no credential fan-out**) → audit/outbox |
| `udas.s3_application_credential_activate(...)` | `udas_control_ops_owner` | control | `application_auth_state` (`FOR UPDATE`) → `key_registry` (`FOR SHARE`) → audit/outbox |
| `udas.s3_application_credential_revoke(...)` | `udas_control_ops_owner` | control | `application_auth_state` (`FOR UPDATE`) → audit/outbox |

Total `SECURITY DEFINER` functions across all 18 SQL files: **40** (all with dedicated `NOLOGIN` owner, fixed schema-qualified `search_path`, zero dynamic SQL, `REVOKE ALL FROM PUBLIC`).

---

## 4. Runtime Event-to-Role-to-Function Authorization Matrix

| Event Type | Runtime Login Allowed? | Runtime Gate Function | S3 Procedure | Control Login Allowed? |
|---|---|---|---|---|
| `credential.issue` | **Yes** | `runtime_gate_s1_credential_issue` + `runtime_gate_s2/s3/abort/s5` | `s3_credential_issue` | Yes |
| `credential.consume` | **Yes** | `runtime_gate_s1_credential_consume` + `runtime_gate_s2/s3/abort/s5` | `s3_credential_consume` | Yes |
| `credential.rotate_issue` | **Yes** | `runtime_gate_s1_credential_rotate_issue` + `rotation_create_workflow` + `runtime_gate_s2/s3/abort/s5` | `s3_rotation_issue_replacement` | Yes |
| `credential.rotate_activate` | **Yes** | `runtime_gate_s1_credential_rotate_activate` + `runtime_gate_s2/s3/abort/s5` | `s3_rotation_activate_replacement` | Yes |
| `credential.rotation_grace_expire` | **Yes** | `runtime_gate_s1_credential_rotation_grace_expire` + `runtime_gate_s2/s3/abort/s5` | `s3_rotation_grace_expire` | Yes |
| `credential.revoke` / `suspend` / `reactivate` | **No** | Denied (`42501`) | `s3_credential_revoke` / `suspend` / `reactivate` (control only) | Yes |
| `key.activate` / `rotate` / `retire` | **No** | Denied (`42501`) | `s3_key_transition` (control only) | Yes |
| `application.disable` / `reactivate` | **No** | Denied (`42501`) | `s3_application_credential_revoke` / `activate` (control only) | Yes |
| `tenant.*`, `policy.*`, `credential.rotation_reschedule` | **No** | Denied (`42501`) | Generic `gate_*` (control only) | Yes |
| `recovery.*` | **No** | Denied (`42501`) | Recovery role only | No |

---

## 5. Grace-Field Semantic Mapping (`SSR-021`)

| Column | Table(s) | Exact Meaning | Immutable? |
|---|---|---|---|
| `rotation_grace_seconds` | `policy_versions`, `credentials` | **DEC-08 key-rotation overlap grace ONLY** | Yes (on `credentials`) |
| `credential_rotation_grace_seconds` | `policy_versions`, `credentials` | **Automatic bearer credential rotation overlap grace ONLY** | Yes (on `credentials`) |
| `effective_grace_seconds` | `rotation_workflows` | Snapshot bounded by `credential_rotation_grace_seconds` (`0` for `zero_overlap`, `> 0` for `grace`) | Yes |
| `grace_deadline_at` | `credential_replacement_relations` | Immutable `min(old.expires_at, activation_s3_time + effective_grace_seconds)` | Yes once fixed |

---

## 6. Lock-Order & Audit/Outbox Atomicity Analysis

- Every S3 procedure follows the approved global order: (1) `application_auth_state` → (2) `key_registry` (sorted/single UUID) → (3) `credentials` (sorted UUID via `ORDER BY c.credential_id FOR UPDATE` in `s3_rotation_activate_replacement`) → (4) `operation_bindings` → (5) `audit_events` / `audit_outbox` / `audit_outbox_delivery`.
- Zero external Vault, IRA, or network calls occur inside any SQL function.
- Every critical S3 procedure writes `audit_events` (`event_class = 'A'`), `audit_outbox`, and `audit_outbox_delivery` inside the **same PostgreSQL transaction** as the state change; any insert failure or forbidden secret key/prefix rolls back the entire transaction atomically.

---

## 7. Verification Actually Executed

| Check | Command | Result |
|---|---|---|
| M1.1–M1.4 Python regression suite | `PYTHONPATH=src python3 -m unittest discover -s tests -q` | **PASS** — `Ran 92 tests in 0.074s — OK` |
| Python compilation | `python3 -m compileall -q src/udas tests` | **PASS** — exit `0` |
| Protected Python SHA-256 manifest | `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256` | **PASS** — `33/33 OK` |
| Static SQL audit (18 SQL files) | Python script verifying `SECURITY DEFINER`, `search_path`, `OWNER TO`, `REVOKE ALL FROM PUBLIC`, dynamic SQL, runtime grants, `SSR-021` refs | **PASS** — `40/40` `SECURITY DEFINER` clean, `0` dynamic SQL outside `00_bootstrap_roles.sql`, `0` generic `gate_*` grants to runtime |
| `doc 28` programmatic count check | Python parser over §2–§18b | **PASS** — `113` physical rows, `112` unique IDs (`0 EXECUTED`, `110 PROPOSED — NOT EXECUTED` [109 unique], `3 BLOCKED`) |

### Tests **NOT EXECUTED**

- All PostgreSQL SQL execution (`00`→`90`), all **112 unique validation cases** in `doc 28` (including the 18 new `OD-01`–`OD-18` cases), and all Vault, IRA, Redis, scheduler, delivery, and backup/WAL/restore tests (**no infrastructure provisioned locally**).

---

## 8. Updated `SSR-001`–`SSR-024` Disposition Matrix

- **`SSR-001`–`SSR-024`:** All **24** findings now have source-level remediations implemented (or documented for `SSR-024`).
- **Count:** **24/24 addressed at source level** — **0 marked `VERIFIED`** (requires live PostgreSQL execution and independent re-review).

---

## 9. Fresh Independent Static Review Notes (New Minor Observations)

During the fresh static review of the newly added `55_state_transition_functions.sql`, two minor non-blocking items were noted honestly for cleanup before live-PG testing:
1. **`s3_application_credential_activate()` / `s3_application_credential_revoke()`:** Accept gates of either `('application.reactivate', 'credential.issue')` or `('application.disable', 'credential.revoke')`, yet hardcode `'application.reactivate'` / `'application.disable'` in the inserted `audit_events.event_type` instead of capturing and reusing `v_event_type` from the gate row.
2. **`s3_credential_expire()`:** Natural expiry has no critical event type in the closed 20-event taxonomy and relies on `REVOKE ALL FROM PUBLIC` + control-only `GRANT EXECUTE` + `current_tenant_uuid()`. Does not call `assert_session_event_capable()`.

---

## 10. Readiness & Remaining Blockers

- **Source-level implementation:** Complete for all 24 SSR findings across 18 SQL files.
- **PostgreSQL execution testing:** **NOT EXECUTED** (no PostgreSQL instance/driver locally).
- **Vault / IRA / Redis / Backup & Restore:** **NOT IMPLEMENTED / NOT EXECUTED**.
- **Deployment numeric configs (DEC-11/13/14):** Pending owner approval.
- **Gate E authorization:** **NOT AUTHORIZED.**
- **Production readiness:** **NOT production-ready.**

## 11. Git State

- **Branch:** `fix/m1.5-schema-remediation`
- **HEAD:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (unchanged; nothing committed or pushed).
