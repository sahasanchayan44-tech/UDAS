# UDAS M1.5 — Pending Owner Decision Requests (`PGR-003`, `DEC-11-01`, `DEC-13-01`, `DEC-14-01`)

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**Status:** **Architectural direction `APPROVED` on 2026-12-28** — see [41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md](41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md) (`PGR-003` Option B; `DEC-11-01`, `DEC-13-01`, `DEC-14-01` Option A). Deployment-specific numeric parameters, origins, TLS configs, and session/step-up durations remain **PENDING** until explicitly configured.

---

## 1. `PGR-003` — Natural Credential Expiry (`s3_credential_expire()`) Audit & Authorization Model

- **Source:** `docs/implementation/m1.5/schema/55_state_transition_functions.sql` (lines 530–575)
- **Current implementation:** `s3_credential_expire(p_credential_id, p_reason_code)` checks `pg_has_role(session_user, ...)` against `udas_control_shared_grp`, `udas_control_cell_grp`, or `udas_recovery_grp`, locks the credential row, verifies `now >= expires_at`, and transitions status to `'expired'` without requiring a transition gate or inserting into `audit_events`/`audit_outbox`.
- **Decision required:**
  - **Option A (keep current):** Natural time-based expiry remains non-gated and emits no Class-A audit row (reduces write amplification; expiry is deterministically enforced by `now >= expires_at` even if not swept).
  - **Option B (Class-A audit without gate):** Keep non-gated but insert a Class-A `audit_events` + `audit_outbox` + `audit_outbox_delivery` row atomically on expiry sweep.
  - **Option C (full S1–S5 gated):** Require full IRA S1–S5 gate and Class-A audit for every expiry transition (highest overhead).
- **Also confirm:** Should `udas_maintenance_owner` (or a dedicated sweeper role) be permitted to invoke `s3_credential_expire()` instead of control/recovery roles?

---

## 2. `DEC-11-01` — Rate-Limiter Numeric Configuration

- **Status:** `BLOCKED` pending owner-approved deployment values.
- **Required values (per deployment profile):**
  - Pre-auth global bucket (`pre_auth_global`): `capacity`, `refill_per_second`, `ttl_seconds`.
  - Pre-auth source bucket (`pre_auth_source`): `capacity`, `refill_per_second`, `ttl_seconds`.
  - Pre-auth route bucket (`pre_auth_route`): `capacity`, `refill_per_second`, `ttl_seconds`.
  - Application+source bucket & credential bucket limits.
  - Circuit-breaker thresholds (`failure_threshold`, `open_seconds`) and timeout budgets.
  - Trusted proxy CIDR allowlist for `trusted_source_ip` extraction.
  - HTTP `429` vs `503` fail-closed policy when limiter store is degraded.
  - Optional Redis role confirmation: non-authoritative cache/pre-filter only; PostgreSQL remains fallback/authority for durable state.

---

## 3. `DEC-13-01` — Administrative Authentication & Recovery Numeric Configuration

- **Status:** `BLOCKED` pending owner-approved deployment values.
- **Required values:**
  - Allowed MFA/WebAuthn authenticator policies (resident key, UV, AAGUID allowlist).
  - Admin session `idle_expires_at` and `absolute_expires_at` lifetimes and `step_up_at` freshness window.
  - Minimum `required_approvals` for tenant and platform admin recovery (schema enforces `>= 2`; confirm whether higher quorum is required for specific operations).
  - Recovery request `expires_at` TTL.
  - Bootstrap initial-admin ceremony procedure and break-glass rotation SLA.

---

## 4. `DEC-14-01` — Network, Origin & Transport Deployment Configuration

- **Status:** `BLOCKED` pending owner-approved deployment values.
- **Required values:**
  - Explicit CORS origin allowlist (default deny).
  - Internal service-to-service TLS / mTLS profile (minimum TLS version, cipher suites, certificate rotation).
  - Exposed vs internal-only route matrix (public auth endpoints vs control-plane vs recovery vs exporter endpoints).
  - Reverse-proxy header trust boundary and ingress rate limits.

---

## 5. Governance Note

These four items remain **PENDING OWNER APPROVAL**. Implementing speculative defaults in production code is prohibited under `AGENTS.md`.
