# UDAS M1.5 — PostgreSQL Schema Freeze Report

**Date:** 2026-12-28  
**Status:** Complete schema freeze package authored and self-consistent at source level. **Not validated against a live PostgreSQL instance; not migration-ready.** Distinguishes schema review readiness from actual validation and migration readiness throughout.

## 1. Created and updated files

### 1.1 New files (this freeze)

| File | Purpose | Status |
|---|---|---|
| `docs/implementation/m1.5/schema/80_grants.sql` | Explicit least-privilege schema/table/function grants; default-deny PUBLIC revocation; no wildcard grants | Created |
| `docs/implementation/m1.5/schema/90_schema_postconditions.sql` | Catalog postcondition assertions: 47-table inventory, forced RLS, ownership, grants, SECURITY DEFINER allowlist, fixed search_path, 20-event taxonomy, composite FKs, uniqueness, no nullable tenant_id | Created |
| `docs/implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md` | Dated owner ratification of DEC-10/11/12/13/14/15/17 + automatic rotation | Created |
| `docs/implementation/m1.5/26_POSTGRESQL_SCHEMA_FREEZE.md` | Normative schema freeze specification | Created |
| `docs/implementation/m1.5/27_POSTGRESQL_SCHEMA_MANIFEST.md` | Complete file/table/function/trigger/role/RLS/grant inventory | Created |
| `docs/implementation/m1.5/28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md` | Validation plan covering all blueprint suites + ROT-F-01–23; all rows PROPOSED/BLOCKED | Created |
| `docs/implementation/m1.5/29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md` | This consolidated report | Created |

### 1.2 Modified files (this freeze)

| File | Change | Reason |
|---|---|---|
| `docs/implementation/m1.5/schema/52_operations_rotation_triggers.sql` | Removed unused `old_grace` variable and duplicate `c.rotation_grace_seconds` SELECT column; semantics unchanged (`old_rotation_grace` retained) | Cleanup defect; no semantic change |
| `docs/implementation/m1.5/schema/70_rls.sql` | Removed `udas_exporter_grp` from all non-audit tenant RLS policies (84 removals); re-added to 15 audit-table policies (audit_events, audit_outbox, audit_outbox_delivery, audit_quarantine, audit_legal_holds × SELECT/INSERT/UPDATE) | Resolve system audit-export boundary; exporter has no non-audit table access |

### 1.3 Unchanged baseline files (15 SQL files, 6,478 lines)

`00_bootstrap_roles.sql`, `10_schemas_helpers.sql`, `20_tenant_identity_policy.sql`, `25_tenant_identity_guards.sql`, `30_keys_application_credentials.sql`, `35_key_scope_guards.sql`, `40_credentials_verifiers.sql`, `50_operations_rotation_audit.sql`, `51_operations_helpers.sql`, `54_gate_functions.sql`, `60_system_limiter.sql`, `62_system_limiter_triggers.sql`, `64_system_limiter_functions.sql` — plus modified `52_operations_rotation_triggers.sql` and `70_rls.sql`.

No M1.1–M1.4 source or test files were modified.

## 2. Decisions and approved preservation

### 2.1 Owner-approved directions included in baseline (from doc 25)

DEC-10, DEC-11, DEC-12, DEC-13, DEC-14, DEC-15, DEC-17, and automatic bearer credential rotation (docs 21/22) are owner-approved as architectural directions for schema inclusion only. Controls are not implemented, verified, accepted-risk, or Gate E authorized.

### 2.2 Preserved decisions (not reopened)

All of the following remain unchanged:

- DEC-01 through DEC-09/16 directions and logical contracts.
- DEC-07: PostgreSQL logical key authority + Vault physical/execution authority; immutable exact key mapping/version; fail-closed PG/Vault mismatch; no positive cache.
- DEC-08: shared-profile Level 2 limitation; forced RLS; system-schema isolation.
- Approved global lock order: app auth-state → key-registry rows by UUID → credential rows by UUID → operation/idempotency rows by scoped key → audit/outbox/local counters.
- DEC-09/16 six-stage S1–S6 IRA protocol: gates `pending`/`state_committed`/`finalized`/`aborted`; timeout indeterminate; no timeout clear.
- Existing `KeyProvider` two-method interface; `KeyVersion` immutability; key states `active`/`verify_only`/`retired`; credential lifecycle statuses `created`/`active`/`suspended`/`consumed`/`expired`/`revoked`.
- DEC-10: versioned domain separation including `udas-issue-v1` and `udas-rotation-v1`; scoped UUID keys; unified operation binding; deterministic retry; no plaintext replay/recovery.
- DEC-15: Class A atomic audit/outbox distinct from IRA.
- M1.1 wire format/HMAC construction unchanged.
- `rotation_grace_seconds` preserved as overlap grace (DEC-08), distinct from automatic rotation interval.
- Proposed 30-day idempotency retention remains proposed only; no numeric value baked into schema.

### 2.3 Unchanged statuses (explicitly NOT modified)

- ADR-021 remains `Proposed`; no ADR status changes.
- No security finding status changes.
- No Gate E authorization changes.
- No `VERIFIED` or `ACCEPTED_RISK` markings anywhere.

## 3. Rotation coverage (automatic bearer credential rotation)

### 3.1 Entities in baseline schema

| Entity | File | Table | Purpose |
|---|---|---|---|
| Rotation workflow | `50_operations_rotation_audit.sql` | `udas.rotation_workflows` | Stable `rotation_id`, S1–S5 states, policy snapshot, effective interval/grace, idempotency binding |
| Replacement relation | `50_operations_rotation_audit.sql` | `udas.credential_replacement_relations` | Old→replacement link, immutable `grace_deadline_at`, disposition, terminal event/reason |
| Rotation transition events | `50_operations_rotation_audit.sql` | `udas.rotation_transition_events` | Event/gate/binding/operation associations per rotation |
| Guard trigger | `52_operations_rotation_triggers.sql` | `udas.tg_rotation_workflows_guard()` | Enforces state machine, immutability, grace rules |
| Guard trigger | `52_operations_rotation_triggers.sql` | `udas.tg_credential_replacement_relations_guard()` | Enforces replacement relation lifecycle |
| Guard trigger | `52_operations_rotation_triggers.sql` | `udas.tg_rotation_transition_events_guard()` | Enforces event association immutability |
| Gate function | `54_gate_functions.sql` | `udas.rotation_create_workflow()` | SECURITY DEFINER, opens rotation workflow from S1 gate |

### 3.2 Workflow states

`requested → replacement_created → issuance_completed → activation_pending → activation_committed → active_grace → completed`, with `aborted` and `indeterminate` as off-ramps. Terminal states never resurrect. Explicitly documented as a refinement of the blueprint's illustrative state set.

### 3.3 Grace deadline

Formula: `min(old.expires_at, activation_time + configured_grace)`, fixed at activation S3, immutable thereafter. Denial at `now >= rotation_grace_deadline_at`. Grace expiry persists `expired` with reason `rotation_grace_expired`.

### 3.4 Zero-overlap vs grace

- **zero_overlap**: old `active → revoked` (`rotation_superseded`) at activation S3; `effective_grace_seconds = 0`.
- **grace**: old stays `active` (linked rotated-out) until `rotation_grace_deadline_at`; `effective_grace_seconds > 0`.

### 3.5 Event types (all 4 from docs 21/22, none renamed/omitted/merged)

`credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule` — registered in `udas.is_registered_critical_event_type` alongside 16 existing events (closed 20-event taxonomy).

### 3.6 Uniqueness constraints

- One open rotation per old credential: partial unique index `rotation_workflows_one_open_per_old` on `(tenant_id, old_credential_id)` where state not in (`completed`, `aborted`).
- One replacement per rotation: `UNIQUE (tenant_id, reserved_replacement_credential_id)` on `rotation_workflows`; `UNIQUE (tenant_id, replacement_credential_id)` on `credential_replacement_relations`.
- Stable rotation UUID: `PRIMARY KEY (tenant_id, rotation_id)` + `UNIQUE (rotation_id)`.
- Idempotency binding: `UNIQUE (tenant_id, request_binding_id)` on `rotation_workflows`.
- Tenant-qualified composite FKs: `(tenant_id, application_id, credential_id)` → `udas.credentials`, `(tenant_id, rotation_id)` → `udas.rotation_workflows`.

### 3.7 Rotation failure matrix coverage (doc 28)

All 23 scenarios ROT-F-01 through ROT-F-23 are represented in the validation plan, each as `PROPOSED — NOT EXECUTED`. No scenario is silently omitted or merged.

## 4. Schema/SQL deliverables

| Category | Count | Details |
|---|---|---|
| SQL files | 17 | `00` through `90` (baseline 00–70 plus new `80_grants.sql` and `90_schema_postconditions.sql`) |
| Tables | 48 | 28 `udas` tenant + 15 `udas_system` + 4 `udas_limiter` + 1 `udas_meta.schema_migrations` |
| Tables with forced RLS | 47 | All `udas`/`udas_system`/`udas_limiter` tables; `udas_meta.schema_migrations` has no RLS (migrator-only) |
| Helper/trigger functions | 16 | All `udas` schema, owned `udas_migrator`, not SECURITY DEFINER |
| SECURITY DEFINER functions | 17 | Allowlist: resolver (1), tenant gate (6), system gate (4), limiter (6) |
| Roles | 18 | All `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT` |
| Event types | 20 | Closed taxonomy in `udas.is_registered_critical_event_type` |
| RLS policies | ~100+ | Forced on all 47 tables; tenant-scoped + resolver + gate-ops + maintenance + limiter + system |
| Grant statements | ~100 | Explicit least-privilege; no wildcard; default-deny PUBLIC |

### 4.1 What is NOT in the baseline

- Vault adapter, IRA service, runtime/FastAPI, restore/backup/WAL SQL.
- Numeric deployment values (rate budgets, retention, CIDRs, timeouts, SLOs).
- 30-day idempotency retention default (proposed only).

## 5. Executed vs unexecuted validation

| Metric | Value |
|---|---|
| Total validation rows (doc 28) | 95 physical rows / 94 unique IDs (`RLS-05` appears in §4 and §18) |
| `EXECUTED` | 0 |
| `PROPOSED — NOT EXECUTED` | 92 physical rows (91 unique) |
| `BLOCKED` | 3 (`DEC-11-01`, `DEC-13-01`, `DEC-14-01`) |
| M1.1–M1.4 regression tests executed | 92 OK (pre-existing baseline, unchanged) |
| M1.5 tests executed | 0 |
| PostgreSQL execution environment | None available locally (`psql`, `pg_isready`, `pg_ctl`, `postgres`, `vault`, `psycopg`, `sqlalchemy`, `hvac`, `pglast`, `sqlparse`, `sqlglot` all missing) |

**Conclusion: Schema is review-ready at source level. NOT validation-ready. NOT migration-ready.**

## 6. Remaining configuration and blockers

| Blocker | Affected work | Required resolution |
|---|---|---|
| No PostgreSQL instance/driver/parser locally | All SQL-dependent validation rows | Provision supported PostgreSQL; run `90_schema_postconditions.sql`; independent review |
| No Vault instance | KEY-01, ROT-F-02, ROT-F-17, ROT-F-22 | Provision pinned Vault test deployment; DEC-05/06 conformance |
| No IRA instance | PRT-*, IRA-*, ROT-F-03, ROT-F-04 | Deploy independent IRA service with signing-key custody |
| No scheduler/runtime | ROT-02, ROT-F-05 | Implement rotation scheduler/worker |
| No delivery environment | ROT-08, ROT-F-13, ROT-F-14 | Stand up secure token delivery channel |
| No backup/restore environment | BAK-01, RST-01, RST-02, ROT-F-19 | Provision backup/WAL/restore test infrastructure |
| DEC-11/13/14 numeric config not owner-approved | DEC-11-01, DEC-13-01, DEC-14-01 | Owner must approve deployment-specific numeric values |
| RLS-05 / ISO-04 shared-profile limitation | RLS-05, ISO-04 | Documented limitation; not claimed as isolation pass |

## 7. Unchanged ADR / finding / Gate E status

- ADR-021: `Proposed` (unchanged).
- No ADR status changes.
- No security finding status changes.
- No Gate E authorization changes.
- No `VERIFIED` or `ACCEPTED_RISK` markings.
- No production-readiness claims for Vault, IRA, or restore.

## 8. Schema review readiness

**The schema freeze package IS review-ready at the source level.** All of the following are present and self-consistent:

- 17 ordered, dependency-aware SQL files (no placeholder SQL).
- Complete 48-table inventory with forced RLS on 47 tables.
- Least-privilege grants with default-deny PUBLIC revocation (no wildcard grants).
- SECURITY DEFINER allowlist with fixed `search_path` on all 17 definer functions.
- Closed 20-event taxonomy including all 4 rotation event types.
- Rotation model embedded in baseline: workflow states, grace deadline formula, zero-overlap/grace modes, uniqueness constraints, tenant-qualified composite FKs, append-only Class-A audit/outbox.
- Catalog postcondition assertions in `90_schema_postconditions.sql`.
- Exporter audit-export boundary resolved (no `udas_system` access; audit tables only).
- Unused `old_grace` variable removed from `52_operations_rotation_triggers.sql` without semantic change.

**Independent review is still required** before any migration implementation. The source-level self-consistency check has been performed (static audit of all 17 files), but no catalog assertion has been executed against a live PostgreSQL instance.

## 9. Migration implementation readiness

**The schema freeze package is NOT migration-ready.** The following preconditions from blueprint §H.1 are not met:

1. No live PostgreSQL instance available for catalog assertion execution.
2. No Vault instance for DEC-05/06 provider conformance.
3. No IRA instance for six-stage protocol validation.
4. No numeric deployment values owner-approved (CIDRs, rate budgets, retention, quotas, timeouts, SLOs).
5. DEC-11/13/14 recommendations are owner-approved as architectural directions but deployment-specific numeric values remain configuration inputs.
6. All 94 validation rows are `PROPOSED — NOT EXECUTED` or `BLOCKED`.

Migration implementation may proceed only after:
- All `90_schema_postconditions.sql` catalog assertions pass against a live PostgreSQL instance.
- Independent security review confirms the grant/RLS/definer matrix matches actual execution paths.
- Owner approves deployment-specific numeric values for DEC-11/13/14.
- Real PostgreSQL + Vault + IRA test environments are provisioned.
- All validation rows are executed (or explicitly BLOCKED with recorded reason).

## 10. Reconciliation notes

Docs 08/20/21/22/23/24 retain their historical content with dated approval context added in doc 25. Doc 20's "owner-pending" status for DEC-10/11/12/13/14/15/17 and automatic rotation is superseded by doc 25's owner ratification (architectural/schema inclusion only). Nothing is deleted; historical evidence is preserved.

Doc 08 (remaining blockers) is not rewritten; its blocker register remains valid and is summarized in section 6 of this report. Doc 23 (blueprint) and doc 24 (validation report) retain their `PROPOSED — NOT EXECUTED` labels for all validation rows; doc 28 operationalizes those labels into the detailed per-row plan.
