# UDAS — Phase 4A: Read-Only API Implementation Plan

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Status:** **`PLANNING ONLY — NO IMPLEMENTATION STARTED`**  
**Active endpoints today:** Only `GET /health/live` and `GET /health/ready` exist in `src/udas/api/app.py`.

---

## 1. Capability Classification (Grounded in `80_grants.sql`)

### Category A — Safe Read-Only APIs Implementable Using Existing Validated Grants (No Schema Changes)

All endpoints below are strictly **read-only**, require explicit canonical `tenant_id` context (`SET LOCAL app.current_tenant_id`), preserve forced RLS, return **zero** secrets/HMAC verifiers/raw key material, and execute only `SELECT` queries already granted in `docs/implementation/m1.5/schema/80_grants.sql`:

| Method | Proposed Path | DB Role | SQL Tables Read (existing `SELECT` grant) | Pagination / Filtering |
|---|---|---|---|---|
| `GET` | `/v1/applications` | `udas_runtime_*` or `udas_control_*` | `udas.applications` | Cursor (`id`), filter `status` |
| `GET` | `/v1/applications/{application_id}` | `udas_runtime_*` or `udas_control_*` | `udas.applications` | Exact UUID |
| `GET` | `/v1/credentials` | `udas_runtime_*` or `udas_control_*` | `udas.credentials` (excluding verifier/secret columns) | Cursor (`credential_id`), filter `application_id`, `status` |
| `GET` | `/v1/credentials/{credential_id}` | `udas_runtime_*` or `udas_control_*` | `udas.credentials` + `udas.key_registry` metadata | Exact UUID |
| `GET` | `/v1/keys` | `udas_runtime_*` or `udas_control_*` | `udas.key_registry`, `udas.key_scopes` (metadata only; never key material) | Cursor (`key_id`), filter `purpose`, `state` |
| `GET` | `/v1/policies` | `udas_runtime_*` or `udas_control_*` | `udas.token_policies`, `udas.policy_versions` | Cursor (`id`), filter `scope_type`, `status` |
| `GET` | `/v1/events` | **`udas_control_*` ONLY** *(runtime denied `audit_events`)* | `udas.audit_events` (`target_metadata` sanitized; no canonical binary blobs) | Cursor (`created_at_ms, event_id`), filter `event_type`, `event_class` |
| `GET` | `/v1/rotation-workflows` | `udas_runtime_*` or `udas_control_*` | `udas.rotation_workflows`, `udas.transition_gates` | Cursor (`rotation_id`), filter `workflow_state` |

*(Note: Even Category A endpoints MUST be gated behind owner-approved authentication/authorization and `DEC-13-01`/`DEC-14-01` before external network exposure. Local/dev integration testing can use explicit server-side tenant/role injection only in test fixtures — never unauthenticated public access.)*

### Category B — Require Additional Authz, Schema, or Runtime Work

- Authenticated admin session middleware (`DEC-13-01`: WebAuthn, session cookies, CSRF, step-up).
- Read-only `GET /v1/settings` org/deployment metadata view (`PGR-003`, `DEC-11-01`, `DEC-13-01`, `DEC-14-01`).
- Aggregate `/v1/control-room/summary` metrics (avoid expensive unbounded `COUNT(*)` on large `credentials` tables without indexed rollups or bounded windows).

### Category C — Blocked by External Infrastructure (M1.6 / Operational)

- Live Vault Transit status & cryptographic execution health (`M1.6`).
- Live Independent Recovery Authority (IRA) checkpoints, S1–S6 verification receipts, and recovery history (`M1.6`).
- Physical WAL/PITR readiness and restore verification status.
- Outbox exporter delivery lag & poison-quarantine metrics (exporter runtime not implemented).

---

## 2. Security & Contract Invariants

Every proposed endpoint must adhere to [UDAS_FRONTEND_API_CONTRACT.md](frontend/UDAS_FRONTEND_API_CONTRACT.md):
- Uniform sanitized error envelope (`error.code`, `error.message`, `correlation_id`).
- Canonical lowercase hyphenated UUIDs; UTC ISO-8601 timestamps ending in `Z`.
- Strict `LIMIT` cap (e.g., default `50`, max `200`).
- Zero direct DML (`SELECT` only); zero `SECURITY DEFINER` expansion.
- `audit_events` read **strictly separated** from runtime login (`udas_control_*` or dedicated read role).
- Zero plaintext bearer tokens, verifier hashes (`credential_verifiers.verifier_hash`), or provider secrets in any JSON response.

---

## 3. Frontend Route Integration Mapping

| Route | Replaces `DEMO DATA` When Live? | Preserves `DEMO DATA` Strip Until Tested? |
|---|---|---|
| `/control-room` | Health badge live today; metrics/donut/dispatches wait for Category B + C | Yes |
| `/applications` | `GET /v1/applications`, `GET /v1/applications/{id}` | Yes |
| `/credentials` | `GET /v1/credentials`, `GET /v1/credentials/{id}` *(suspend/revoke remain disabled)* | Yes |
| `/key-workshop` | `GET /v1/keys` *(Vault status stays `PENDING`)* | Yes |
| `/policies` | `GET /v1/policies` | Yes |
| `/event-ledger` | `GET /v1/events` *(control/audit role only)* | Yes |
| `/recovery` | `GET /v1/rotation-workflows` *(IRA stays `PENDING`)* | Yes |
| `/settings` | Health probe live today; config waits for doc 38 approvals | Yes |

---

## 4. Test Strategy (When Implementation Is Approved)

1. Live PostgreSQL `17.12` tests for every endpoint under **both** `t_rt_login` and `t_ctrl_login`.
2. Cross-tenant isolation: Tenant A context cannot see Tenant B rows (zero leakage, `404` on foreign UUID).
3. Missing/malformed/uppercase tenant context fails closed (`400`).
4. Runtime login attempting `GET /v1/events` returns `403` sanitized (`PermissionDeniedError`).
5. Response payload scan asserting zero `verifier_hash`, `plaintext_token`, `secret`, or `dsn` fields.
6. Pagination bounds, invalid cursor rejection, and Playwright frontend integration tests verifying loading/empty/error states with **zero silent demo fallback**.

---

## 5. Next Step

Await explicit owner approval on [PHASE_4A_OWNER_DECISION_REVIEW.md](PHASE_4A_OWNER_DECISION_REVIEW.md) (`PGR-003`, `DEC-11-01`, `DEC-13-01`, `DEC-14-01`) and authorization to begin **Phase 4B** read-only API implementation.
