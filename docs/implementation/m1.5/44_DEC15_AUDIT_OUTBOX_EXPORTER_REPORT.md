# UDAS — Phase 4C Workstream C Report: Audit Outbox Exporter (`DEC-15`)

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Architectural Basis:** `DEC-15` (ordinary Class-A audit/outbox export is **distinct** from the Independent Recovery Authority / IRA and can never authorize restore or substitute for IRA receipts).  
**Scope:** Workstream C **only**. Workstreams A, D, and E were **NOT** started. Vault and IRA remain M1.6.

> **Governance notice:** Protected M1.1–M1.4 files are untouched (`33/33` SHA-256 `OK`). Baseline SQL files `00`–`95` were **not** modified. `ADR-012`–`ADR-021` remain `Proposed`. All **23** historical v2.2 findings remain **`OPEN / NOT VERIFIED`**. **Gate E is NOT AUTHORIZED.** **UDAS is NOT production-ready.**

---

## 1. Implementation Summary

### A. Additive PostgreSQL Migration — [96_dec15_outbox_exporter.sql](schema/96_dec15_outbox_exporter.sql)
- **Dedicated quarantine owner:** Creates `udas_exporter_ops_owner` (`NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`) with zero access to `credentials`, `key_registry`, `applications`, `policies`, or `udas_system.*`.
- **Minimal forced-RLS grants on `udas_exporter_ops_owner`:** `SELECT` on `audit_outbox` and `audit_outbox_delivery`, `UPDATE` on `audit_outbox_delivery`, `INSERT` on `audit_quarantine`, and `EXECUTE` on `current_tenant_uuid()`. `audit_events` and `audit_outbox` remain strictly immutable.
- **Narrow `SECURITY DEFINER` quarantine procedure:** `udas.exporter_quarantine_outbox(p_outbox_id, p_quarantine_id, p_lease_owner, p_reason_code, p_evidence_ref, p_error_category)`:
  - Fixed `search_path = pg_catalog, udas`, zero dynamic SQL, `PUBLIC` revoked, `EXECUTE` granted **only** to `udas_exporter_grp`.
  - Verifies `session_user` membership in `udas_exporter_grp` and caller owns the active `'leased'` row (`FOR UPDATE`).
  - Atomically transitions `audit_outbox_delivery` to `'quarantined'` and inserts one `'open'` row in `udas.audit_quarantine`.
  - Temporary `CREATE ON SCHEMA udas` is revoked immediately after `ALTER FUNCTION ... OWNER TO udas_exporter_ops_owner`.

### B. Exporter Worker — [outbox_exporter.py](../../../src/udas/workers/outbox_exporter.py)
- Runs strictly under `udas_exporter_grp` (`SELECT` on immutable `audit_events`/`audit_outbox`/delivery metadata, `UPDATE` **only** on `audit_outbox_delivery`, quarantine **only** via `udas.exporter_quarantine_outbox`).
- `AuditOutboxExporter.claim_batch()`: atomic `FOR UPDATE SKIP LOCKED` claim of due `'pending'` rows or expired `'leased'` rows (crash recovery).
- `AuditOutboxExporter.export_once()`: delivers immutable `payload_canonical` + `event_id` idempotency key + SHA-256 `payload_digest` to `AuditSinkPort` **outside PostgreSQL row locks**.
- Bounded retries with jittered exponential backoff (`next_attempt_at`), sanitized error categories (`^[a-z][a-z0-9_]{0,63}$`), and deterministic quarantine on permanent errors or exhausted retry budgets.
- `AuditOutboxExporter.backlog_metrics()`: read-only tenant-scoped capacity & lag metrics (`pending_count`, `leased_count`, `quarantined_count`, `oldest_pending_age_seconds`, `hard_limit_exceeded`).

### C. Live PostgreSQL `17.12` Tests — [test_outbox_exporter.py](../../../tests/runtime/test_outbox_exporter.py)
- `test_exporter_config_validation`: validates `worker_id`, `batch_size`, and backoff bounds.
- `test_dec15_exporter_concurrency_recovery_quarantine_and_isolation`:
  - Unauthorized exporter access denied on `credentials`, `key_registry`, `applications`, `UPDATE audit_events`, `UPDATE audit_outbox`, and direct `INSERT audit_quarantine`.
  - Runtime role (`t_rt_login`) denied `EXECUTE` on `exporter_quarantine_outbox`.
  - Transaction rollback atomicity verified on quarantine (row stays `'leased'`, `0` rows in `audit_quarantine`).
  - Backlog & hard-limit capacity boundary metrics verified.
  - Concurrent 2-worker claiming (`ThreadPoolExecutor(max_workers=2)`) delivers normal items once with matching `sink_ack_ref`.
  - Crash recovery after sink ack before DB ack reclaims expired lease and redelivers idempotently (`attempt_count == 2`, same `event_id`).
  - Transient failure schedules retry with future `next_attempt_at` and sanitized `last_error_category`.
  - Permanent failure atomically quarantines item and creates exact `1` `'open'` `audit_quarantine` row.
  - Tenant B outbox item remains untouched (`pending`, `0` attempts).

---

## 2. Verification Results (All Executed in This Run)

| Check | Result | Notes |
|---|---|---|
| Additive SQL migration `96_dec15_outbox_exporter.sql` | **PASS (exit `0`)** | Applied cleanly to `udas_m15_test` (PostgreSQL `17.12`). |
| `90_schema_postconditions.sql` (unmodified baseline) | **PASS at baseline / expected drift post-96** | Passes on `00`–`90` untouched. After additive `96_dec15_outbox_exporter.sql`, flags new additive owner `udas_exporter_ops_owner`. |
| `97_schema_postconditions_v2.sql` (clean rebuild `00`–`96`) | **PASS (exit `0`)** | Clean fresh DB `udas_m15_rebuild_test` rebuilt from `00` through `96` in manifest order: `m1.5 schema postconditions v2: all 00..96 assertions passed` (47 forced-RLS tables, 41 `SECURITY DEFINER` functions with `search_path`, zero `PUBLIC` grants, exact `udas_exporter_ops_owner` & `udas_maintenance_grp` least-privilege checks). Temp DB dropped after verification. |
| Live PG `17.12` + FastAPI pytest (`tests/runtime/`) | **`39 passed, 1 warning` (`8.78s`)** | **0 skipped, 0 failed.** Ephemeral passwords for `t_rt_login`, `t_ctrl_login`, `t_maint_login`, `t_exp_login`, and `postgres` reset to `PASSWORD NULL` on exit. Warning is non-blocking `StarletteDeprecationWarning`. |
| M1.1–M1.4 unit regression (`unittest`) | **`92/92 OK` (`0.074s`)** | Zero failures, errors, or skips. |
| Protected file SHA-256 hashes | **`33/33 OK`** | Verified against `/tmp/opencode/udas_src_tests_before.sha256`. |
| Python compile check (`compileall`) | **Exit `0`** | `python3 -m compileall -q src/udas tests` clean. |

---

## 3. Remaining Limitations, Security Implications & Unresolved Decisions

- **Real independent sink not yet selected (Workstream E):** `AuditSinkPort` was verified with a test-only idempotent fake sink (`_IdempotentFakeSink`). Production sink endpoint, authentication, TLS, and retention remain owner/operator inputs.
- **Unresolved numeric configuration (Workstream E):** poll interval, lease duration, `max_attempts`, backoff base/cap, and Class-A backlog hard-limit stop threshold must be set per environment.
- **Baseline postcondition allowlist:** `90_schema_postconditions.sql` was intentionally left untouched to preserve baseline `00`–`90` history; on the next schema-freeze consolidation, `udas_exporter_ops_owner` should be added to the owner allowlist.
- **No daemon loop / internal metrics HTTP listener yet:** `AuditOutboxExporter` exposes `export_once()` and `backlog_metrics()`, ready to wire into the internal-only exporter listener (`DEC-14-01`).
- **Mutation backpressure wiring pending:** callers of Class-A mutating endpoints should check `hard_limit_exceeded` and fail closed once the operational backlog stop threshold is configured.
- **Not IRA:** exported outbox records are **never** IRA acknowledgements (`DEC-15`).
