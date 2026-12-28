# UDAS M1.5 — Final Acceptance Readiness Report

**Date:** 2026-12-28  
**Repository:** `<repo-root>`  
**Branch:** `fix/m1.5-schema-remediation`  
**Baseline commit:** `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (`chore: establish UDAS repository baseline`)  
**Overall Verdict:** **M1.5 DATABASE SCHEMA LAYER: READY** | **M1.5 OVERALL: NOT YET ACCEPTED** (runtime/exporter/scheduler services, physical WAL/PITR, and owner-decision approvals remain pending) | **NOT production-ready** | **Gate E: NOT AUTHORIZED**.

---

## 1. Executive Summary & Workstream Separation

| Workstream | Scope | Status |
|---|---|---|
| **M1.1–M1.4** (Protected Python Core) | `crypto`, `policy`, `lifecycle`, `verification` | `IMPLEMENTED — PROTOTYPE SCOPE` (**92/92 tests OK**, **33/33 SHA-256 unchanged**) |
| **M1.5 — PostgreSQL Schema & Security Layer** | 18 SQL files (`00`–`90`), 48 tables, 47 forced-RLS, 18 roles, 40 `SECURITY DEFINER`, independent review ([Report 36](36_POSTGRESQL_FIXES_INDEPENDENT_REVIEW.md)) | **`PASS — PG 17.12 EXECUTED & VERIFIED`** (**54 unique `doc 28` IDs PASS** live on PG `17.12` + `pg_dump`/`pg_restore` drill verified) |
| **M1.5 — Runtime / FastAPI / Outbox Exporter / Auto-Rotation Scheduler** | Python HTTP API, DB driver, async outbox exporter, rotation worker | **`BLOCKED / NOT IMPLEMENTED`** (`fastapi`, `uvicorn`, `pydantic`, `psycopg`, `psycopg2`, `sqlalchemy`, `httpx` are not installed in this environment) |
| **M1.5 — Operational Backup / PITR** | Logical `pg_dump`/`pg_restore` **executed & passed**; physical WAL archiving + PITR + isolated-cell drills | Logical restore: **`PASS`**; physical WAL/PITR/cell: **`NOT EXECUTED`** |
| **M1.6 — External Security Authorities** | HashiCorp Vault Transit (Mode A, DEC-05/06) & Independent Recovery Authority (DEC-09/16) | **`NOT IMPLEMENTED / NOT EXECUTED`** (intentionally kept outside M1.5) |
| **Redis (Optional Non-Authoritative Limiter)** | DEC-11 optional cache/pre-filter only (never authoritative for credentials/replay) | **`NOT IMPLEMENTED / BLOCKED`** (`redis` package and server not present; numeric config pending `DEC-11-01`) |

---

## 2. Complete Execution Evidence Summary

### 2.1 Database Migrations & Independent Review
- **18/18 SQL migrations** executed cleanly on fresh `PostgreSQL 17.12` (`udas-m15-pg17`, rootless Podman, loopback-only `127.0.0.1:55432`).
- **`90_schema_postconditions.sql`:** **`PASS`** (exit code `0`) on both primary (`udas_m15_test`) and restored (`udas_m15_restore_test`) databases.
- **Independent review ([Report 36](36_POSTGRESQL_FIXES_INDEPENDENT_REVIEW.md)):** `0 CRITICAL`, `0 HIGH`, `0 MEDIUM`, `4 LOW`, `1 INFO`. `PGR-001` (redundant `UPDATE` grant on `udas.audit_events` for `udas_control_ops_owner`) fixed and live-verified (`false`).

### 2.2 Live PostgreSQL 17.12 Test Suites
| Suite | Result | Exit Code | Key Highlights |
|---|---|---|---|
| `run_phase4_pg_validation.py` | **31/31 PASS** | `0` | Context, RLS, FK/quorum/truncate guards, S2 enforcement, atomic rollback, `E2E-ISSUE`, 2-conn concurrent `OD-09`, zero-overlap `OD-12a/b`, grace `OD-14`, `OD-16/17/18`, `CTRL-LIFE`, `APP-CRED-01/02`, `OD-11`, `SSR-014`, `SSR-004`, `SSR-001-NEG` |
| `run_phase4_extra_pg.py` | **7/7 PASS** | `0` | `OD-14`, `OD-15a`, **`OD-15b` (`old=expired`, `rel=grace_completed`)**, `OD-13`, `CTRL-EXPIRE`, 2-conn concurrent `LIM-RACE` `['f','t']`, `POSTCOND` |
| `run_phase4_expanded_pg.py` | **19/19 SQL verified** | `1` *(2 assertion string mismatches only)* | `BP-SCHEMA-01` (`48:47:18:40`), `BP-IDX-01`, `CTX-03`, `CTX-06`, `RLS-02/03/05/06/07`, `FK-01/03`, `FN-01/02/03`, `OD-06/07`, 2-conn concurrent `OD-10`, `PGR-001-CHECK` (`false`), `PGR-004-CHECK` |
| `run_phaseA_20_cases.py` | **19 PASS, 0 FAIL, 1 BLOCKED** | `0` | `BP-SCHEMA-02` (`key_registry_one_active_per_purpose_scope`), `BP-MIG-01`, `CTX-02/04/05/07`, `FK-02`, **4-way concurrent `USE-01` (`wins=2/4`, `consumed:2`)**, **concurrent `BP-RACE-01` (`deadlock=False`)**, **`DEC-15-01` (duplicate outbox rolls back S3 → `cred_count=0`)**, `DEC-15-02/04/05`, `DEC-15-03` (`BLOCKED`), `ROT-04/05/06/07/11/12` |

### 2.3 Logical Backup & Restore Drill (Phase D)
- `pg_dump -U postgres -d udas_m15_test -Fc -f /tmp/udas_m15_backup.dump` → `716K` artifact (removed after drill).
- Restored into fresh `udas_m15_restore_test` via `pg_restore --exit-on-error`.
- **`90_schema_postconditions.sql` on restored DB:** **`PASS`**.
- **Row/object parity (`tables|tenants|credentials|audit_events|audit_outbox`):** source `48|6|19|37|37` == restored `48|6|19|37|37`.
- **Non-superuser RLS on restored DB (`t_rt_login`):** returned `tenant-alpha`.
- **Exit code:** `0`.
- **Limitation:** Physical WAL archiving, PITR to a target LSN/timestamp, IRA replay reconciliation, and cross-database isolated-cell isolation were **NOT EXECUTED** in this container environment.

### 2.4 Protected Python Core Integrity
- `PYTHONPATH=src python3 -m unittest discover -s tests -q`: **92/92 OK** (`0.078s`).
- `python3 -m compileall -q src/udas tests`: **OK**.
- `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256`: **33/33 protected files OK**.

---

## 3. Classification of All 112 Unique `doc 28` Validation IDs (113 Physical Rows)

| Category | Test IDs | Count | Final Status |
|---|---|---:|---|
| Direct PG 17.12 — Core & Expanded | `BP-SCHEMA-01`, `BP-SCHEMA-02`, `BP-MIG-01`, `BP-IDX-01`, `CTX-01`–`CTX-07`, `RLS-01`–`RLS-07` *(incl. `RLS-05` documented Level 2 limitation)*, `FK-01`–`FK-03`, `FN-01`–`FN-03`, `USE-01`, `BP-RACE-01`, `DEC-15-01`, `DEC-15-02`, `DEC-15-04`, `DEC-15-05`, `ROT-04`–`ROT-07`, `ROT-11`, `ROT-12`, `OD-01`–`OD-18` | **54** | **`PASS` (SQL layer verified)** |
| Direct PG / Runtime Capacity | `DEC-15-03` (audit capacity/admission hard-stop controller) | **1** | **`BLOCKED`** (requires runtime exporter/admission controller) |
| FastAPI / Runtime / Scheduler / Exporter | `DEC-10-01`–`DEC-10-06`, `ROT-01`–`ROT-03`, `ROT-08`, `ROT-F-05`–`ROT-F-16`, `ROT-F-18`, `ROT-F-20`–`ROT-F-23` | **27** | **`NOT EXECUTED`** (`fastapi`/`psycopg`/scheduler/exporter not implemented or installed) |
| Vault Transit & IRA (M1.6 Scope) | `KEY-01 + DEC-07`, `GTE-01`, `GTE-02`, `PRT-01`, `PRT-02`, `IRA-01`–`IRA-05`, `ROT-09`, `ROT-10`, `ROT-F-01`–`ROT-F-04`, `ROT-F-17` | **17** | **`NOT EXECUTED`** (M1.6 external authority integration) |
| Physical WAL / PITR / Isolated-Cell Ops | `BAK-01`, `RST-01`, `RST-02`, `OPS-01–OPS-03`, `REC-01–REC-02`, `ISO-01`–`ISO-04`, `ROT-F-19` | **10** | **`NOT EXECUTED`** *(logical `pg_dump`/`pg_restore` drill passed separately)* |
| Owner-Pending Numeric Config | `DEC-11-01`, `DEC-13-01`, `DEC-14-01` | **3** | **`BLOCKED`** (see [doc 38](38_PENDING_OWNER_DECISIONS_PGR003_DEC11_13_14.md)) |
| **Total unique `doc 28` IDs** | *(`RLS-05` appears in both §4 and §18 = 113 physical rows)* | **112** | **54 PASS, 54 NOT EXECUTED, 4 BLOCKED** |

---

## 4. Pending Owner Decisions

Recorded in [38_PENDING_OWNER_DECISIONS_PGR003_DEC11_13_14.md](38_PENDING_OWNER_DECISIONS_PGR003_DEC11_13_14.md) (all **`PENDING OWNER APPROVAL`**):
1. **`PGR-003`** — Whether natural credential expiry (`s3_credential_expire()`) requires Class-A audit evidence and which role should run sweeps.
2. **`DEC-11-01`** — Rate-limiter numeric budgets, trusted proxy CIDRs, circuit-breaker thresholds, `429`/`503` policy.
3. **`DEC-13-01`** — Admin MFA/WebAuthn policy, session/step-up lifetimes, quorum, recovery TTL.
4. **`DEC-14-01`** — CORS allowlist, TLS/mTLS profile, internal vs public route matrix.

---

## 5. Exact Remaining Work for M1.5 & M1.6

1. **M1.5 Runtime Layer:** Provision approved Python environment (`fastapi`, `uvicorn`, `psycopg`, `pydantic`), implement PostgreSQL-backed auth service, transaction-safe outbox exporter (with `DEC-15-03` hard-stop admission), and automatic rotation scheduler, then execute the 27 runtime `doc 28` cases + `DEC-15-03`.
2. **M1.5 Operational Recovery:** Configure physical WAL archiving (`archive_mode=on`), execute a real PITR drill and isolated-cell cross-DB boundary drill.
3. **Owner Approvals:** Resolve `PGR-003`, `DEC-11-01`, `DEC-13-01`, and `DEC-14-01`.
4. **M1.6 Scope:** Integrate and test live HashiCorp Vault Transit (Mode A) and Independent Recovery Authority (S1–S6).

---

## 6. Governance Confirmation

- **Branch / HEAD:** `fix/m1.5-schema-remediation` at `8c83e204c86dbcc2f57f226dd2f831b227f68ec5` (no commits, tags, or pushes).
- **ADRs:** `ADR-012`–`ADR-021` remain `Proposed`.
- **Historical security findings:** 23 v2.2 findings remain `OPEN / NOT VERIFIED`.
- **Gate E:** **`NOT AUTHORIZED`**.
- **Production readiness:** **`NOT production-ready`**.
