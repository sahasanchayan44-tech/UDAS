# UDAS — Phase 4C Implementation Plan

**Plan Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Prerequisite Audit:** [PHASE_4C_READINESS_AUDIT.md](PHASE_4C_READINESS_AUDIT.md)  
**Approved Architectural Directions:** [41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md](implementation/m1.5/41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md) (`PGR-003` Option B, `DEC-11-01` Option A, `DEC-13-01` Option A, `DEC-14-01` Option A)  
**Status:** **PLAN ONLY — IMPLEMENTATION NOT STARTED.**

> **Governance boundaries:** Vault Transit & IRA remain **M1.6** (out of scope for Phase 4C). Protected M1.1–M1.4 files remain untouched. ADR statuses (`ADR-012`–`ADR-021` `Proposed`), 23 historical v2.2 findings (`OPEN / NOT VERIFIED`), and **Gate E (`NOT AUTHORIZED`)** remain unchanged.

---

## 0. Phase 4B Hardening Pre-Step (Before Workstream A)

Fix the 4 verified findings from [PHASE_4C_READINESS_AUDIT.md](PHASE_4C_READINESS_AUDIT.md):
1. **P4B-GAP-01:** Remove the `self._runtime_pool` fallback in `ReadOnlyRepository.list_events()` so missing `control_pool` fails closed immediately in Python.
2. **P4B-GAP-02:** Add Pydantic response/error models, `securitySchemes`, required scopes, and `400`/`401`/`403`/`404`/`503` responses to OpenAPI; export updated spec.
3. **P4B-GAP-03:** Add `GET /v1/credentials/{credential_id}` (200, cross-tenant 404, invalid UUID 400) and `application_id` query-filter tests to `tests/runtime/test_readonly_api.py`.
4. **P4B-GAP-04:** Add keyset/cursor pagination and explicit enum allowlists for filter parameters on `/v1/*` list routes.

---

## 1. Workstream A — Administrator Authentication & Sessions (`DEC-13-01` Option A)

**Existing schema foundation:** `udas.administrators`, `udas.administrator_webauthn_credentials`, `udas.administrator_sessions`, `udas.administrator_recovery_requests`, `udas.administrator_recovery_approvals` ([20_tenant_identity_policy.sql](implementation/m1.5/schema/20_tenant_identity_policy.sql)) and `udas_system.platform_administrator*` ([60_system_limiter.sql](implementation/m1.5/schema/60_system_limiter.sql)).

### Scope & Design
1. **WebAuthn Authentication (mandatory UV):**
   - Registration & assertion challenge issuance with short-lived, single-use, tenant-bound challenge storage (fail closed if expired/replayed).
   - Pin a maintained Python WebAuthn library (e.g., `webauthn` / `fido2`) in `requirements-runtime.txt` after dependency audit.
   - Enforce `user_verification_required = true` (reject assertions without UV flag) and strict `sign_count` monotonicity where non-zero.
   - Bind RP ID and allowed origins strictly from deployment config (`DEC-14-01`; no wildcard defaults).
2. **Administrator Session Issuance, Validation & Revocation:**
   - Generate CSPRNG opaque session token + separate CSRF token; store **only SHA-256 hashes** (`session_token_hash`, `csrf_token_hash`, 32 bytes each) in `udas.administrator_sessions`.
   - Deliver session cookie as `HttpOnly; Secure; SameSite=Strict` (never `localStorage`/`sessionStorage`, never returned in JSON body).
   - Implement `WebAuthnSessionVerifier` conforming to the existing `AdminAuthVerifier` protocol in `src/udas/api/admin_auth.py`.
   - Single-call logout/revocation sets `status = 'revoked'` and `revoked_at = clock_timestamp()`.
3. **Idle & Absolute Session Expiration:**
   - Enforced on the **PostgreSQL clock** (`clock_timestamp()`): deny when `now >= idle_expires_at` or `now >= absolute_expires_at`.
   - Sliding `last_seen_at` / `idle_expires_at` updates clamped strictly to `<= absolute_expires_at`.
   - Exact durations come **exclusively** from required deployment config (no hardcoded production defaults).
4. **CSRF Protection:**
   - Double-submit / session-bound CSRF token check (`hmac.compare_digest` on SHA-256 hash against `csrf_token_hash`) required on all state-changing admin endpoints (`POST`/`PUT`/`PATCH`/`DELETE`), plus `Origin` header check against exact allowlist.
5. **Step-Up Authentication:**
   - Fresh WebAuthn assertion (UV required) updates `step_up_at = clock_timestamp()`.
   - Sensitive control-plane/recovery actions verify `now - step_up_at <= configured_step_up_max_age`; otherwise return `403 step_up_required`.
6. **Two-Person Approval Enforcement & No Email-Only Recovery:**
   - Sensitive recovery requests (`authenticator_replacement`, `account_recovery`, `breakglass_followup`) require `required_approvals >= 2` distinct active administrators (`approver_administrator_id != created_by_administrator_id` and `!= target_administrator_id`).
   - Verify/add DB guard preventing post-insert mutation of `administrator_recovery_approvals`.
   - **Prohibited:** any email-only, password-only, or magic-link recovery flow.

### Acceptance Criteria
- Virtual-authenticator WebAuthn registration + assertion + UV=false rejection tests pass.
- Expired idle, expired absolute, revoked, and cross-tenant session cookies all return `401`.
- Missing/invalid CSRF token returns `403`.
- Missing/stale `step_up_at` returns `403 step_up_required`.
- Self-approval and `< 2` approval execution attempts fail closed at **both** API and PostgreSQL layers.
- Zero plaintext session or CSRF tokens persisted in DB or logged.

---

## 2. Workstream B — Natural Credential Expiry (`PGR-003` Option B)

### Scope & Design
1. **Dedicated Maintenance Identity & Privilege Boundaries:**
   - Deployment-provisioned login role granted membership in `udas_maintenance_owner` (or a dedicated narrow `udas_maintenance_grp` member granted `EXECUTE` only on maintenance procedures — keep `NOLOGIN` owner separation).
   - **No** runtime/control/recovery/BYPASSRLS grants on the maintenance login.
2. **Schema Migration (New SQL Revision — Preserve Existing `00`–`90` Baseline History):**
   - Update `udas.s3_credential_expire(p_credential_id, p_audit_outbox_id, p_audit_payload_canonical, p_audit_payload_digest, p_audit_event_digest, p_reason_code, p_target_metadata)`:
     - Authorize `udas_maintenance_owner` (via dedicated caller group or owner-scoped execution) alongside existing authorized roles.
     - Preserve DB-authoritative expiry condition: `status IN ('active', 'suspended') AND expires_at IS NOT NULL AND clock_timestamp() >= expires_at`.
     - Follow approved global lock order: `#3 credentials (FOR UPDATE)` → `#5 audit_events / audit_outbox / audit_outbox_delivery`.
     - Atomically insert Class-A `audit_events` + `audit_outbox` + `audit_outbox_delivery` in the **same transaction** as the credential transition to `'expired'`.
   - Grant minimal privileges and forced-RLS policies for the maintenance owner: `SELECT, UPDATE` on `udas.credentials`, `INSERT` on `udas.audit_events`, `udas.audit_outbox`, `udas.audit_outbox_delivery`.
   - Keep `s3_credential_expire` non-gated (no S1–S5 IRA dependency for natural expiry), per approved `PGR-003` Option B.
3. **Expiry Sweeper Worker (`src/udas/workers/expiry_sweeper.py`):**
   - Per-tenant bounded batch scan (`WHERE status IN ('active','suspended') AND expires_at <= clock_timestamp() ORDER BY expires_at ASC, credential_id ASC LIMIT batch_size`), using `FOR UPDATE SKIP LOCKED` to avoid worker contention.
   - Sweeper delay **never** extends credential validity because authentication checks `now >= expires_at` directly on the DB clock.
   - Structured metrics/logs (expired count, skipped/locked count, error count, lag seconds) with zero secret fields.

### Acceptance Criteria
- Clean migration rebuild + `90_schema_postconditions.sql` PASS.
- Concurrent 2-worker sweeper race produces **exactly one** transition and **exactly one** Class-A audit/outbox row per credential (idempotent).
- Sweeper cannot execute non-expiry mutations (key transitions, issuance, revocation, `audit_events` UPDATE/DELETE).
- Authentication verification denies at `now >= expires_at` **even when the sweeper has not run**.

---

## 3. Workstream C — Audit Outbox Exporter

### Scope & Design
1. **Dedicated Exporter Identity:**
   - Uses existing `udas_exporter_grp` boundary ([80_grants.sql#L313-L323](implementation/m1.5/schema/80_grants.sql#L313-L323)): `SELECT` on `audit_events`, `audit_outbox`, `audit_outbox_delivery`, `audit_quarantine`, `audit_legal_holds`; `UPDATE` **only** on `audit_outbox_delivery`.
   - Add a narrow `SECURITY DEFINER` quarantine procedure (owned by a dedicated `NOLOGIN` owner) so `udas_exporter_grp` can record poison-message entries in `udas.audit_quarantine` without broad table `INSERT` grants.
   - Zero access to `credentials`, `keys`, `applications`, `policies`, or `udas_system.*`.
2. **At-Least-Once Delivery, Leases & Idempotency:**
   - Claim due rows per tenant where `delivery_state = 'pending'` (or `delivery_state = 'leased' AND lease_until < clock_timestamp()`), setting `delivery_state = 'leased'`, `lease_owner`, `lease_until`, and incrementing `attempt_count` atomically (`FOR UPDATE SKIP LOCKED`).
   - Send immutable `payload_canonical` + `event_id` idempotency key + `payload_digest` to a configured independent sink interface (`AuditSinkPort` — distinct from IRA per DEC-15).
   - On sink ack, transition to `delivery_state = 'delivered'` with non-null `sink_ack_ref`.
3. **Retry, Backoff & Poison-Message Handling:**
   - Bounded exponential backoff with jitter (`next_attempt_at`) using deployment-configured max attempts and backoff caps.
   - Non-retryable errors or `attempt_count >= max_attempts` transition `delivery_state = 'quarantined'` and write sanitized `reason_code` + `evidence_ref` to `udas.audit_quarantine` (never copying raw secrets into `last_error_category`).
4. **Capacity Controls & Independent Monitoring:**
   - Configurable backlog warning/stop thresholds; when Class-A backlog exceeds the hard capacity stop limit, surface unhealthy readiness on the internal exporter listener and signal mutation backpressure (fail closed per DEC-15).
   - Expose read-only metrics on the **internal-only exporter listener** (`pending_count`, `leased_count`, `quarantined_count`, `oldest_pending_age_seconds`, `delivery_latency_ms`).

### Acceptance Criteria
- 2-worker concurrent exporter lease race never double-claims an active lease; expired lease is reclaimed cleanly.
- Duplicate sink delivery is idempotent by `event_id`.
- Poison message transitions to `quarantined` and creates one `audit_quarantine` row.
- Exporter role is verified unable to `SELECT` credentials/keys/apps or `UPDATE`/`DELETE` `audit_events` or `audit_outbox`.
- Monitoring alerts fire when `oldest_pending_age_seconds` or `quarantined_count > 0`.

---

## 4. Workstream D — Frontend Live API Integration

### Scope & Design
- **Preserve visual identity:** Keep the exact approved Security Journal layout, crimson frame, ivory canvas, 3-column grid, typography, and all 8 routes unchanged.
- **Extend typed API client (`frontend/src/data/`):**
  - Update `client.ts` to include `credentials: "include"` (for `HttpOnly` session cookies), CSRF header forwarding on future mutations, configurable timeout, and normalized handling for `401`, `403`, `404`, `429`, `503`, and network/abort timeouts.
  - Add typed endpoint modules for all 8 read-only routes (`applications.ts`, `credentials.ts`, `keys.ts`, `policies.ts`, `events.ts`, `rotations.ts`) generated or validated against the updated OpenAPI spec.
- **Strict Live vs. Demo Separation:**
  - Introduce an explicit per-route data-source state badge (`LIVE — POSTGRESQL`, `DEMO DATA`, `AUTH REQUIRED`, `UNAVAILABLE`).
  - **Never** silently fall back from a failed live API call (`401`/`403`/`503`/timeout) to demo data.
  - `/control-room` aggregates only available live endpoints and marks unavailable metrics (e.g., Vault/IRA/verification throughput) honestly as `PENDING` or `DEMO`.
- **Zero Control-Plane Credentials in Browser:**
  - No DSNs, API keys, Vault tokens, bearer tokens, or session tokens in `VITE_*` env vars, JS bundles, `localStorage`, or `sessionStorage`.
  - Use same-origin reverse proxy or exact-origin allowlisted HTTPS listener (`DEC-14-01`).

### Acceptance Criteria
- Playwright tests verify each route renders real data when authenticated, clean sign-in/error UI on `401`/`403`/`503`/timeout, and **zero** silent demo fallback.
- Build bundle scan confirms zero hardcoded secrets/DSNs/tokens.
- Existing 5-viewport visual QA checks remain passing with `0` console/page errors.

---

## 5. Workstream E — Deployment Configuration Inventory (Unresolved — Do Not Invent)

All values below **must** be supplied by the project owner / operator per environment (`dev`, `staging`, `prod`). **No silent defaults are authorized.**

| Category | Decision Ref | Unresolved Parameters Required |
|---|---|---|
| Rate limiting | `DEC-11-01` | Per-endpoint / per-app / per-source / per-credential token bucket capacities & refill rates; Redis TTL/timeout; trusted proxy CIDRs (default empty `[]`). |
| Admin auth & recovery | `DEC-13-01` | WebAuthn RP ID & allowed origins; session `idle_timeout_seconds`; session `absolute_timeout_seconds`; `step_up_max_age_seconds`; recovery request `expires_in_seconds`; `required_approvals` override (`>= 2`). |
| Network & transport | `DEC-14-01` | Exact CORS allowed origin list (default deny); TLS certificate/key custody & minimum TLS version (`1.3` preferred / `1.2` fallback); listen addresses/ports for public auth, internal control, internal recovery, and internal exporter listeners; HSTS settings. |
| Expiry sweeper | `PGR-003` | Sweep interval; batch size per tenant; advisory/statement timeouts; alert threshold for overdue-unexpired credential lag. |
| Outbox exporter | `DEC-15` | Independent sink endpoint & auth; poll interval; lease duration; max retry attempts; exponential backoff base/cap; hard Class-A backlog stop threshold; legal-hold retention policy. |
| Operational backup | M1.5/M1.6 | Physical WAL archive target; PITR retention window; RTO/RPO targets. |

---

## 6. Recommended Dependency Sequence

```mermaid
flowchart LR
    P4B["0. Phase 4B Hardening\n(GAP-01..04)"] --> WA["A. Admin Auth & WebAuthn\n(DEC-13-01)"]
    P4B --> WB["B. Expiry Sweeper & SQL\n(PGR-003)"]
    WB --> WC["C. Audit Outbox Exporter\n(DEC-15)"]
    WA --> WD["D. Frontend Live Integration\n(8 Read-Only Routes)"]
    WE["E. Deployment Configs\n(Owner-Supplied)"] -.-> WA
    WE -.-> WB
    WE -.-> WC
    WE -.-> WD
```

1. **Step 0 — Phase 4B Hardening** (`P4B-GAP-01`–`04`): removes the `list_events` runtime fallback, fixes OpenAPI, adds missing detail tests.
2. **Step 1 — Workstream B (`PGR-003`):** self-contained SQL + sweeper worker, testable immediately against local PG `17.12`.
3. **Step 2 — Workstream C (Outbox Exporter):** consumes the Class-A outbox rows emitted by both auth transitions and the new `PGR-003` expiry sweeper.
4. **Step 3 — Workstream A (Admin Auth & WebAuthn):** replaces the `503` placeholder with real cookie/CSRF/WebAuthn sessions once `DEC-13-01` / `DEC-14-01` dev values are supplied.
5. **Step 4 — Workstream D (Frontend Live Integration):** connects the 8 Security Journal routes once real session auth is active.
6. **Separate Track (M1.6):** Vault Transit Mode A, IRA service, physical WAL/PITR drill, isolated-cell verification, and Gate E review.

---

## 7. Key Risks & Blockers

- **Missing deployment config values (Workstream E)** block staging/prod rollout of Workstreams A–D (local dev/test can use explicitly labeled test-only configs).
- **WebAuthn library pinning & security review:** new Python dependency requires vulnerability and license review before adding to `requirements-runtime.txt`.
- **Independent sink availability:** exporter testing requires a local test sink (file/HTTP stub clearly labeled test-only) until a real independent audit sink is selected.
- **No silent downgrades:** shared-profile arbitrary-SQL compromise (`RLS-05`/`ISO-04`) remains an accepted architectural limitation; M1.6 Vault/IRA and Gate E remain separate gates.
