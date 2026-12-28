# UDAS M1.5-R1 — Runtime Foundation Implementation Report

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**Base commit (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Status:** **`M1.5-R1 FOUNDATION IMPLEMENTED & TESTED`** (uncommitted; no push, tag, or merge)  
**Overall M1.5:** **`NOT YET ACCEPTED`** | **Production readiness:** **`NOT production-ready`** | **Gate E:** **`NOT AUTHORIZED`**

---

## 1. Components Implemented

New modular packages added alongside the untouched, framework-independent M1.1–M1.4 core (`src/udas/{crypto,policy,lifecycle,verification}/`):

| Package / File | Responsibility |
|---|---|
| `src/udas/runtime/config.py` | Frozen Pydantic v2 `RuntimeConfig` loaded from env (`UDAS_DATABASE_URL`, bounded pool min/max/timeout, connect/statement/lock timeouts, `SecretStr` DSN). Rejects missing DSN, non-Postgres schemes, and `min_size > max_size`. |
| `src/udas/infrastructure/correlation.py` | `contextvars`-backed correlation ID validator/generator (`X-Request-ID`). |
| `src/udas/infrastructure/logging.py` | Single-line structured JSON formatter with recursive sensitive-key, `udas_b1_*` bearer token, and DSN password redaction. |
| `src/udas/database/errors.py` | Sanitized domain exception hierarchy (`TenantContextError`, `DatabaseUnavailableError`, `PoolExhaustedError`, `PermissionDeniedError`, `ConstraintViolationError`). |
| `src/udas/database/pool.py` | Bounded `psycopg_pool.ConnectionPool` wrapper with non-blocking startup (`open(wait=False)`), controlled shutdown, bounded checkout timeout, and `ping()` readiness check. |
| `src/udas/database/tenant.py` | Fail-closed canonical lowercase hyphenated UUID validator + `tenant_transaction()` setting transaction-local `app.current_tenant_id`, `statement_timeout`, and `lock_timeout` (`set_config(..., true)`), rolling back on error. |
| `src/udas/database/repository.py` | Narrow `RuntimeRepository` reading under forced RLS (`get_current_tenant`) and calling allowlisted `pre_auth_resolve_application_credential()`. Zero direct DML on tenant tables; zero control-plane calls. |
| `src/udas/application/service.py` | `RuntimeService` exposing foundation liveness/readiness; documents blocked feature boundaries. |
| `src/udas/api/errors.py` | Global sanitized JSON error handlers (attaches `correlation_id`; zero SQL/DSN/secret leaks). |
| `src/udas/api/app.py` | FastAPI `create_app()` factory with lifespan startup/shutdown, `X-Request-ID` middleware, `GET /health/live`, and `GET /health/ready` (`200` when DB up, `503` when DB unavailable). No permissive CORS wildcard; Swagger/OpenAPI disabled by default. |
| `requirements-runtime.txt`, `requirements-dev.txt` | Exact pinned isolated `.venv` dependencies. |

---

## 2. Environment & Dependency Decisions

- **Isolated venv:** `.venv/` (Python `3.14.3`; ignored by `.gitignore`; zero global installs).
- **Pinned versions:** `fastapi==0.169.1`, `uvicorn==0.58.0`, `pydantic==2.14.4`, `psycopg==3.3.11`, `psycopg-binary==3.3.11`, `psycopg-pool==3.3.4`, `pytest==9.2.0`, `httpx==0.29.0`.
- **Note:** System `/usr/bin/python3` remains `3.10.12` and runs all 92 protected M1.1–M1.4 `unittest` tests cleanly with zero third-party packages.

---

## 3. Runtime Identity & Permission Mapping

- Connects using a dedicated least-privilege runtime login (`t_rt_login`, member of `udas_runtime_shared_grp` only; `NOSUPERUSER`, `NOBYPASSRLS`).
- Verified live: `DELETE FROM udas.tenants` and `udas.s3_credential_expire(...)` raise `PermissionDeniedError` (`403` sanitized).
- Ephemeral test password set via in-memory random hex and reset to `PASSWORD NULL` immediately after the test run; never printed or stored.

---

## 4. Test Execution Evidence

- **Protected M1.1–M1.4 suites (`unittest`, stdlib only):**
  - `tests/crypto`: `45` OK (`0.061s`)
  - `tests/policy`: `19` OK (`0.002s`)
  - `tests/lifecycle`: `16` OK (`0.004s`)
  - `tests/verification`: `12` OK (`0.005s`)
  - **Total:** **`92/92 OK`**
- **Protected file integrity:** `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256` → **`33/33 OK`**.
- **Bytecode compile check:** `python3 -m compileall -q src/udas tests` → exit **`0`**.
- **New M1.5-R1 runtime & live PostgreSQL `17.12` suite (`.venv/bin/pytest -v tests/runtime/`):**
  - **`21 passed, 1 warning in 1.19s`** (`13` unit tests + `8` live PostgreSQL `17.12` integration tests):
    - Config validation, `SecretStr` repr hiding, log redaction, correlation ID validation, canonical UUID fail-closed checks (5 parametrized cases), app lifespan, `/health/live`, `/health/ready` `503` outage handling, sanitized error handlers.
    - Live PG `17.12`: `/health/ready` `200`, RLS tenant isolation + zero GUC leak across pooled connection, missing/uppercase tenant context rejection, rollback resets GUC, runtime `PermissionDeniedError` on direct `DELETE` and control-plane proc, **real pool exhaustion** (`PoolExhaustedError`), `pre_auth_resolve_application_credential` returning `None`, and **concurrent 4-worker `ThreadPoolExecutor` isolated reads**.
- **Warning noted:** `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (non-blocking test-client notice).

---

## 5. Intentionally Unimplemented / Blocked Boundaries

No speculative defaults were introduced for pending owner decisions or missing infrastructure:
- **`PGR-003`:** Natural credential expiry audit policy.
- **`DEC-11-01`:** Rate-limiter budgets, trusted proxy CIDRs, Redis fallback policy.
- **`DEC-13-01`:** Admin MFA/WebAuthn recovery policy and session lifetimes.
- **`DEC-14-01`:** CORS allowlist, internal TLS/mTLS profile, route exposure matrix.
- **M1.6 external authorities:** HashiCorp Vault Transit (Mode A) and Independent Recovery Authority (S1–S6).
- **Next M1.5 milestones:** Async outbox exporter, automatic credential rotation worker/scheduler, physical WAL/PITR drill, and credential issuance/verification HTTP routes once Vault/IRA adapters are ready.

---

## 6. Governance & Git State

- **Branch / HEAD:** `fix/m1.5-schema-remediation` at `1c7cfef6d832a938d86298ffc99d5f796fd3caac` (uncommitted; no new branch, commit, tag, merge, or push).
- **Proprietary license:** Unchanged.
- **ADRs (`ADR-012`–`ADR-021`):** Remain `Proposed`.
- **Historical security findings:** 23 v2.2 findings remain `OPEN / NOT VERIFIED`.
- **Gate E:** `NOT AUTHORIZED`.
- **Production readiness:** `NOT production-ready`.
