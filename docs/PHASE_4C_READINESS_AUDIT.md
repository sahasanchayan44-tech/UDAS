# UDAS — Phase 4C Readiness Audit (Evidence-Based Review of Phase 4B)

**Audit Date:** 2026-12-28  
**Repository:** `<repo-root>`  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Scope:** Independent source-level and test-level audit of Phase 4B before Phase 4C implementation.  
**Verdict:** **CONDITIONAL PASS — READY TO PLAN PHASE 4C WITH REMEDIATION ITEMS.** Phase 4B's runtime authorization boundaries fail closed against PostgreSQL `17.12`, zero mutation routes are exposed, and protected M1.1–M1.4 baselines are intact; however, **4 concrete Phase 4B hardening gaps** and **4 Phase 4C prerequisites** were identified directly from source and must be addressed before exposing any endpoints beyond local dev/test.

> **Governance notice:** This audit does **not** authorize Gate E, does **not** change ADR statuses (`ADR-012`–`ADR-021` remain `Proposed`), does **not** mark any of the 23 historical v2.2 findings `VERIFIED` or `ACCEPTED_RISK`, and makes **no** production-readiness claim.

---

## 1. Test & Integrity Evidence Actually Executed in This Audit

| Check | Exact Command | Result | Notes |
|---|---|---|---|
| Git state | `git branch --show-current && git rev-parse HEAD && git status --short` | **PASS** | Branch `fix/m1.5-schema-remediation`; HEAD `1c7cfef6d832a938d86298ffc99d5f796fd3caac`. All uncommitted Phase R1/R2/Frontend/4A/4B work intact. |
| M1.1–M1.4 unit suite | `PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -t . -v` | **PASS (`92/92`, `0.083s`)** | Zero failures, errors, or skips. |
| Protected file SHA-256 | `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256` | **PASS (`33/33 OK`)** | All protected M1.1–M1.4 source and test files unmodified. |
| Runtime pytest (no live PG env) | `PYTHONPATH=src .venv/bin/pytest tests/runtime/ -v` | **PASS (`17 passed, 16 skipped, 1 warning`, `0.73s`)** | Non-live checks executed & passed (`503`, `401`, `403`, zero mutation methods, config/log/correlation/tenant checks). 16 live-PG tests skipped because `UDAS_TEST_PG_URL` / `UDAS_TEST_CTRL_PG_URL` were intentionally unset during this audit run. *(Prior Phase 4B run recorded `33 passed` with live PG `17.12`.)* |

**Unverified in this audit run:** Live PostgreSQL execution of the 16 `UDAS_TEST_PG_URL`-gated tests (skipped here to avoid altering ephemeral DB credentials during a read-only audit).

---

## 2. Phase 4B Verification Matrix

| Requirement | Status | Evidence (Actual Source Inspected) |
|---|---|---|
| All 8 read-only routes mounted | **PASS** | [v1_readonly.py](src/udas/api/v1_readonly.py) mounted in [app.py](src/udas/api/app.py#L86): `GET /v1/applications`, `/v1/applications/{application_id}`, `/v1/credentials`, `/v1/credentials/{credential_id}`, `/v1/keys`, `/v1/policies`, `/v1/events`, `/v1/rotation-workflows`. |
| No unintended mutation methods exposed | **PASS** | Only `@router.get(...)` handlers exist in [v1_readonly.py](src/udas/api/v1_readonly.py); enforced by `test_v1_has_no_mutation_methods`. |
| UUID & pagination validation | **PASS (with note)** | Lowercase canonical `_UUID_RE` enforced on `application_id` & `credential_id` (`400 invalid_identifier`); `limit: Query(default=50, ge=1, le=200)` (`422 validation_error`). **Gap:** no cursor/offset pagination and no enum allowlist on filter strings (`status`, `purpose`, `state`, `scope_type`, `event_type`, `event_class`, `workflow_state`). |
| Tenant isolation | **PASS (with test gap)** | Every query uses `tenant_transaction(..., principal.tenant_id)` setting transaction-local `app.current_tenant_id` (`is_local=true`) plus explicit `WHERE tenant_id = %s::uuid` under forced RLS. **Gap:** `test_readonly_api.py` tests detail + cross-tenant `404` + bad UUID `400` for `/v1/applications/{id}`, but does **not** yet have matching tests for `/v1/credentials/{id}`. |
| `/v1/events` uses control pool & requires `audit:read` | **PASS (DB) / GAP (App)** | Router enforces `require_admin_principal(request, required_scope="audit:read")` ([v1_readonly.py#L130](src/udas/api/v1_readonly.py#L130)). **DB layer:** `80_grants.sql` denies `SELECT` on `udas.audit_events` to runtime groups and grants it to `udas_control_*_grp`. **App-layer gap (P4B-GAP-01):** [readonly_repository.py#L251](src/udas/database/readonly_repository.py#L251) silently falls back to `self._runtime_pool` when `self._control_pool is None` instead of failing closed immediately. |
| Secret-bearing fields & binary blobs excluded | **PASS (with defense-in-depth note)** | `ReadOnlyRepository` never selects `verifier_hash`, plaintext bearer tokens, `payload_canonical`, `payload_digest`, or `event_digest`. `list_events()` returns `target_metadata` (JSONB) verbatim — guarded by PG `jsonb_has_forbidden_secret_key` CHECK constraint, though an API-layer projection/allowlist is not yet added. |
| Admin authentication fails closed | **PASS** | [admin_auth.py#L51-L63](src/udas/api/admin_auth.py#L51-L63) raises `503 admin_auth_not_configured` when `admin_verifier is None`, `401 unauthorized` when verifier returns `None`, validates canonical tenant UUID, and raises `403 permission_denied` when `required_scope` is absent. |
| Sanitized error responses | **PASS** | [errors.py](src/udas/api/errors.py) maps `DatabaseError`, `RequestValidationError`, and `Exception` to uniform `{"error": {"code", "message"}, "correlation_id"}` with zero SQL/DSN/stacktrace leaks. |
| OpenAPI accurately represents routes & auth | **FAIL (P4B-GAP-02)** | [openapi.m1.5-r2.json](docs/frontend/openapi.m1.5-r2.json) lists all 10 paths (`GET` only, version `0.0.0-m1.5-p4b`), **but**: (1) defines **no `securitySchemes` or per-operation `security`**, (2) omits `400`, `401`, `403`, `404`, and `503` responses, (3) uses untyped response schemas (`additionalProperties: true` / empty schema), (4) lists FastAPI's default `HTTPValidationError` for `422` instead of the sanitized `_error_body` envelope, and (5) keeps the stale filename `openapi.m1.5-r2.json`. |

---

## 3. Concrete Audit Findings (Phase 4B)

| ID | Severity | Location | Finding | Required Fix (Before/In Phase 4C) |
|---|---|---|---|---|
| **P4B-GAP-01** | **MEDIUM** | [readonly_repository.py#L251](src/udas/database/readonly_repository.py#L251) | `list_events()` falls back to `self._runtime_pool` if `self._control_pool is None`. Relies solely on PG grants to block runtime audit reads instead of failing closed at the app layer. | Require `self._control_pool is not None` in `list_events()`; raise `PermissionDeniedError` (or dedicated `ControlPoolUnavailableError` `503`) immediately if absent. |
| **P4B-GAP-02** | **MEDIUM** | [openapi.m1.5-r2.json](docs/frontend/openapi.m1.5-r2.json), [v1_readonly.py](src/udas/api/v1_readonly.py) | OpenAPI omits auth security schemes, required scopes, error envelopes (`400`/`401`/`403`/`404`/`503`), and typed Pydantic response models; `422` advertises the wrong schema. | Add Pydantic response/error models, declare cookie/session security scheme + per-endpoint scope docs, and export a versioned `openapi.m1.5-p4b.json` (or `openapi.v1.json`). |
| **P4B-GAP-03** | **LOW** | [test_readonly_api.py](tests/runtime/test_readonly_api.py) | Missing detail-endpoint tests for `GET /v1/credentials/{credential_id}` (200, cross-tenant 404, invalid UUID 400) and missing `404`/`400` tests for `application_id` query filter on `/v1/credentials`. | Add those test cases and assert live PG execution for all 8 routes in CI/local verification. |
| **P4B-GAP-04** | **LOW** | [v1_readonly.py](src/udas/api/v1_readonly.py) | List endpoints use limit-only pagination (no cursor/offset) and accept unconstrained filter strings up to `max_length`. | Add keyset/cursor pagination and explicit `Literal`/enum validation on filter params. |

---

## 4. Phase 4C Schema & Grant Gaps Verified Directly

1. **`PGR-003` (`s3_credential_expire` + `udas_maintenance_owner`):**
   - [55_state_transition_functions.sql#L529-L574](docs/implementation/m1.5/schema/55_state_transition_functions.sql#L529-L574): `udas.s3_credential_expire()` is currently owned by `udas_control_ops_owner`, authorizes only `udas_control_shared_grp` / `udas_control_cell_grp` / `udas_recovery_grp`, **does not** authorize `udas_maintenance_owner`, and performs **no** Class-A `audit_events` / `audit_outbox` / `audit_outbox_delivery` inserts.
   - [80_grants.sql#L285-L294](docs/implementation/m1.5/schema/80_grants.sql#L285-L294): `udas_maintenance_owner` currently has only `SELECT`/`DELETE` on `operation_bindings` (+ `SELECT` on `transition_gates`, `rotation_workflows`, `rotation_transition_events`). It lacks `SELECT`/`UPDATE` on `udas.credentials` and `INSERT` on `udas.audit_events`, `udas.audit_outbox`, `udas.audit_outbox_delivery` (plus matching RLS policies).
2. **Audit Outbox Exporter (`udas_exporter_grp`):**
   - [80_grants.sql#L313-L323](docs/implementation/m1.5/schema/80_grants.sql#L313-L323) & [70_rls.sql#L215-L267](docs/implementation/m1.5/schema/70_rls.sql#L215-L267): `udas_exporter_grp` has `SELECT` on `audit_events`, `audit_outbox`, `audit_outbox_delivery`, `audit_quarantine`, `audit_legal_holds` and `UPDATE` **only** on `audit_outbox_delivery`. It **cannot** `INSERT` into `udas.audit_quarantine` — poison-message quarantine needs either a narrow `SECURITY DEFINER` quarantine procedure or an explicit `INSERT` grant + RLS policy.
3. **Administrator / WebAuthn / Recovery tables:**
   - Already drafted in [20_tenant_identity_policy.sql#L21-L148](docs/implementation/m1.5/schema/20_tenant_identity_policy.sql#L21-L148) (`administrators`, `administrator_webauthn_credentials`, `administrator_sessions`, `administrator_recovery_requests`, `administrator_recovery_approvals`) and [60_system_limiter.sql#L4-L120](docs/implementation/m1.5/schema/60_system_limiter.sql#L4-L120) (`platform_administrator*`).
   - `udas_control_*_grp` already holds `INSERT, UPDATE` on the tenant admin tables ([80_grants.sql#L172-L181](docs/implementation/m1.5/schema/80_grants.sql#L172-L181)), while `udas.administrator_recovery_approvals` also permits `INSERT`/`UPDATE` (verify immutability trigger so approvals cannot be rewritten after submission).
4. **Frontend API Client:**
   - [api.ts](frontend/src/data/api.ts) currently exports only `checkBackendReadiness` and `ApiClientError`. None of the 8 `/v1/*` routes are connected.
   - [client.ts](frontend/src/data/client.ts) has good baseline hygiene (no `localStorage`/`sessionStorage` tokens, no silent fallback to demo data, `X-Request-ID`), and will need `credentials: "include"` + CSRF header support once cookie-based WebAuthn sessions land.
