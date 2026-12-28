# UDAS — Phase 4B Hardening Report (Step 0)

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Authorization Basis:** Owner authorization for Step 0 (`P4B-GAP-01`–`04`) from [PHASE_4C_READINESS_AUDIT.md](../../PHASE_4C_READINESS_AUDIT.md) and [PHASE_4C_IMPLEMENTATION_PLAN.md](../../PHASE_4C_IMPLEMENTATION_PLAN.md).  
**Scope:** Hardening only. Zero database schema changes. Phase 4C Steps 1–5 **NOT** started.

> **Governance notice:** Protected M1.1–M1.4 files are untouched (`33/33` SHA-256 `OK`). `ADR-012`–`ADR-021` remain `Proposed`. All **23** historical v2.2 findings remain **`OPEN / NOT VERIFIED`**. **Gate E is NOT AUTHORIZED.** **UDAS is NOT production-ready.**

---

## 1. Remediations Implemented

| Gap ID | Severity | Change Summary | Files Modified / Created |
|---|---|---|---|
| **P4B-GAP-01** | MEDIUM | Removed silent `self._runtime_pool` fallback from `ReadOnlyRepository.list_events()`. Added `ControlPoolUnavailableError` (`503 control_pool_unavailable`) raised immediately when `self._control_pool is None`. Added spy test proving zero runtime-pool calls occur. | [errors.py](../../../src/udas/database/errors.py), [readonly_repository.py](../../../src/udas/database/readonly_repository.py), [test_readonly_api.py](../../../tests/runtime/test_readonly_api.py) |
| **P4B-GAP-02** | MEDIUM | Added typed Pydantic response & error models (`ErrorEnvelope`, `ApplicationItem`/`ListResponse`, `CredentialItem`/`Detail`/`ListResponse`, `KeyItem`/`ListResponse`, `PolicyItem`/`ListResponse`, `EventItem`/`ListResponse`, `RotationWorkflowItem`/`ListResponse`, `HealthLiveResponse`, `HealthReadyResponse`). Registered `components.securitySchemes.adminSessionCookie` and per-endpoint `security` scopes (`audit:read` on `/v1/events`). Documented `400`, `401`, `403`, `404` (detail), `422`, and `503` using `ErrorEnvelope` and removed unused FastAPI `HTTPValidationError`/`ValidationError` schemas. Renamed spec from `openapi.m1.5-r2.json` to `openapi.m1.5-p4b.json`, updated references, and regenerated reproducibly. | [schemas.py](../../../src/udas/api/schemas.py) (new), [app.py](../../../src/udas/api/app.py), [v1_readonly.py](../../../src/udas/api/v1_readonly.py), [export_openapi.py](../../../scripts/export_openapi.py), [openapi.m1.5-p4b.json](../../frontend/openapi.m1.5-p4b.json), [UDAS_API_INVENTORY.md](../../frontend/UDAS_API_INVENTORY.md), [UDAS_FRONTEND_PHASE_3_REPORT.md](../../frontend/UDAS_FRONTEND_PHASE_3_REPORT.md) |
| **P4B-GAP-03** | LOW | Added `GET /v1/credentials/{credential_id}` detail tests (bad UUID `400`, missing `404`, valid `200` + secret exclusion if row exists, cross-tenant `404`), plus `GET /v1/credentials?application_id=...` malformed UUID `400` and cross-tenant isolation (`APP_B` returns `0` items). | [test_readonly_api.py](../../../tests/runtime/test_readonly_api.py) |
| **P4B-GAP-04** | LOW | Added deterministic keyset cursor pagination (`encode_cursor` / `decode_cursor`, unpadded base64url JSON bound to `(tenant_id, resource, sort_key, id)`) with `limit + 1` lookahead and `next_cursor` field. Cross-tenant, cross-resource, padded, or malformed cursors fail closed with `400 invalid_cursor`. Added strict `Literal` filter enums matching exact SQL `CHECK` constraints (plus `event_type` regex). Zero DB schema changes. | [readonly_repository.py](../../../src/udas/database/readonly_repository.py), [v1_readonly.py](../../../src/udas/api/v1_readonly.py), [schemas.py](../../../src/udas/api/schemas.py), [test_readonly_api.py](../../../tests/runtime/test_readonly_api.py) |

---

## 2. Verification Results (All Executed in This Run)

| Check | Result | Notes |
|---|---|---|
| Live PG `17.12` + FastAPI pytest (`tests/runtime/`) | **`35 passed, 1 warning` (`8.45s`)** | **0 skipped, 0 failed.** Ephemeral `t_rt_login` & `t_ctrl_login` passwords reset to `PASSWORD NULL` on exit. Warning is non-blocking `StarletteDeprecationWarning` for `httpx` with `starlette.testclient`. |
| M1.1–M1.4 unit regression (`unittest`) | **`92/92 OK` (`0.080s`)** | Zero failures, errors, or skips. |
| Protected file SHA-256 hashes | **`33/33 OK`** | Verified against `/tmp/opencode/udas_src_tests_before.sha256`. |
| Python compile check (`compileall`) | **Exit `0`** | `python3 -m compileall -q src/udas tests` clean. |
| OpenAPI export & consistency check | **PASS (`10 paths`)** | `docs/frontend/openapi.m1.5-p4b.json` verified by `test_openapi_security_scopes_and_error_envelopes`. |
| Frontend build | **NOT RUN (unaffected)** | No files under `frontend/` were modified. |

---

## 3. Remaining Limitations & Unresolved Items

- **Authentication runtime:** `AdminAuthVerifier` remains a fail-closed port (`503 admin_auth_not_configured` when unset); real WebAuthn browser session middleware (`DEC-13-01` Option A) is deferred to Phase 4C Workstream A.
- **Audit metadata projection:** `list_events()` returns `target_metadata` (JSONB) constrained by PostgreSQL `jsonb_has_forbidden_secret_key` CHECK constraint; an API-layer key allowlist can be added as defense-in-depth in a later phase.
- **Live credential detail row coverage:** In `test_v1_all_8_endpoints_live_pg_isolation_and_no_secrets`, the positive `200` + cross-tenant `404` branch for `/v1/credentials/{credential_id}` executes conditionally on `if creds_items:` (seeded DB state).
- **Cursor signing:** Cursors are opaque base64url JSON strictly validated against caller `tenant_id` and `resource` plus forced RLS, so cross-tenant replay fails closed; optional HMAC integrity signing is not yet added.
- **Open Phase 4C items (NOT started):** Workstream A (WebAuthn admin auth), Workstream B (`PGR-003` expiry sweeper + SQL migration), Workstream C (outbox exporter + quarantine procedure), Workstream D (frontend live API integration), Workstream E (owner-supplied deployment numeric configs).
