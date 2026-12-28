# UDAS — Phase 4A: Owner Decision Review

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Source:** [docs/implementation/m1.5/38_PENDING_OWNER_DECISIONS_PGR003_DEC11_13_14.md](implementation/m1.5/38_PENDING_OWNER_DECISIONS_PGR003_DEC11_13_14.md)  
**Status:** **`PENDING OWNER APPROVAL`** — This review does **not** approve, close, or alter any decision, ADR, security finding, or Gate E status.

---

## 1. `PGR-003` — Natural Credential Expiry Audit & Authorization Model

- **Original question (doc 38 §1):** Should `s3_credential_expire(p_credential_id, p_reason_code)` remain non-gated with no Class-A audit row, emit Class-A audit without a gate, or require a full S1–S5 gate? Also confirm whether `udas_maintenance_owner` (or a dedicated sweeper role) should invoke it instead of control/recovery roles.
- **Options:**
  - **Option A (keep current):** Non-gated, no Class-A audit row.
  - **Option B (recommended):** Non-gated, **with atomic Class-A `audit_events` + `audit_outbox` + `audit_outbox_delivery` insert** on expiry sweep.
  - **Option C:** Full S1–S5 IRA-gated expiry with Class-A audit.
- **Rationale for Option B:** Expiry is already deterministically enforced by `now >= expires_at` even before any sweep runs, so Option C creates unnecessary IRA round-trip load and failure blast radius. Option B preserves operational simplicity while giving auditors an immutable record of lifecycle state transitions.
- **Security & operational implications:**
  - Option A leaves a silent `active -> expired` row mutation in DB with no Class-A audit trail.
  - Option B adds one small append-only audit/outbox write per expired credential sweep (respecting outbox capacity stop).
  - Restricting execution to a dedicated sweeper / `udas_maintenance_owner` role avoids overloading interactive control-plane identities.
- **Dependencies:** Update `55_state_transition_functions.sql` (`s3_credential_expire`) and `80_grants.sql` only after explicit owner approval; rerun PG `17.12` migration & expiry tests.
- **Risk if left unresolved:** Expiry sweeper automation cannot be finalized without risking audit-policy drift.

---

## 2. `DEC-11-01` — Rate-Limiter Numeric Configuration

- **Original question (doc 38 §2):** Define deployment-profile numeric values for `pre_auth_global`, `pre_auth_source`, `pre_auth_route`, application+source, and credential buckets (`capacity`, `refill_per_second`, `ttl_seconds`), circuit-breaker thresholds (`failure_threshold`, `open_seconds`), timeout budgets, trusted proxy CIDRs, `429` vs `503` degraded policy, and optional Redis role.
- **Options:**
  - **Option A (recommended baseline):** Approve conservative environment-specific profiles (dev/staging/prod), keep **Redis strictly non-authoritative** (pre-filter/cache only; PostgreSQL `udas_limiter` fallback/authority), return `429` on bucket exhaustion and `503` fail-closed on limiter outage, and maintain explicit empty-by-default trusted proxy CIDRs unless deployed behind a known ingress.
  - **Option B:** Defer Redis entirely and run PostgreSQL-only `udas_limiter` in initial deployments.
- **Security & operational implications:** Missing numeric budgets block `DEC-11-01` tests and expose public endpoints to brute-force/DoS without rate limits. Over-tight defaults cause false `429` lockouts; untrusted `X-Forwarded-For` headers enable IP-spoofing bypass.
- **Dependencies:** Ingress/reverse-proxy topology (`DEC-14-01`), load-test baseline, Redis deployment decision.
- **Risk if left unresolved:** Public authentication HTTP endpoints cannot safely launch.

---

## 3. `DEC-13-01` — Administrative Authentication & Recovery Numeric Configuration

- **Original question (doc 38 §3):** Define allowed MFA/WebAuthn authenticator policies (resident key, UV, AAGUID allowlist), admin session `idle_expires_at` / `absolute_expires_at` / `step_up_at` lifetimes, minimum `required_approvals` (schema enforces `>= 2`), recovery request `expires_at` TTL, bootstrap initial-admin ceremony, and break-glass rotation SLA.
- **Options:**
  - **Option A (recommended):** Require phishing-resistant WebAuthn (`user_verification_required = true`), short step-up freshness window (e.g., 5–15 min for destructive/key ops), finite idle/absolute session lifetimes (no indefinite sessions), `required_approvals >= 2` (higher quorum for platform/root recovery if desired), and explicit documented bootstrap ceremony.
  - **Option B:** Lower friction for local dev only — **must never** leak into production profiles.
- **Security & operational implications:** Without approved admin authn/session policy, **no authenticated admin/control-plane HTTP APIs** (applications, credentials mutate, key transitions, policy edits, audit read) can safely go live.
- **Dependencies:** Browser session cookie + CSRF design (`DEC-14-01`), hardware authenticator inventory.
- **Risk if left unresolved:** Frontend routes `/applications`, `/credentials`, `/key-workshop`, `/policies`, `/event-ledger`, `/recovery`, and `/settings` remain blocked behind `DEMO DATA` / read-only foundation state.

---

## 4. `DEC-14-01` — Network, Origin & Transport Deployment Configuration

- **Original question (doc 38 §4):** Define explicit CORS origin allowlist (default deny), internal TLS/mTLS profile (min TLS version, cipher suites, cert rotation), exposed vs internal-only route matrix, reverse-proxy header trust boundary, and ingress rate limits.
- **Options:**
  - **Option A (recommended):** Default-deny CORS (exact frontend origin only, never `*`), TLS 1.3 (1.2+ fallback) everywhere, separate public auth listener from internal-only control/recovery/exporter listeners (mTLS internally), strict proxy header trust list.
  - **Option B:** Single-origin reverse proxy eliminating cross-origin browser calls altogether (simplifies CORS; still requires TLS + internal route separation).
- **Security & operational implications:** Prevents cross-origin CSRF/data theft, cleartext credential exposure, and accidental public exposure of control-plane or recovery endpoints.
- **Dependencies:** Hosting topology (`docs/frontend/UDAS_HOSTING_AND_DEPLOYMENT.md`), custom domain selection.
- **Risk if left unresolved:** No FastAPI HTTP routes beyond `/health/live` and `/health/ready` should be exposed publicly.

---

## 5. Summary of Required Owner Actions

None of the four decisions above are approved by this document. Owner approval should record exact values in `docs/implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md` (or a new dated addendum) before implementation proceeds.
