# UDAS — Phase 4B Owner Decision Approval Record (Addendum)

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Status:** **Architectural directions APPROVED by owner.** Deployment-specific numeric parameters, ADR statuses, historical security findings (`23` v2.2 `OPEN / NOT VERIFIED`), and **Gate E (`NOT AUTHORIZED`)** remain unchanged.

---

## Approved Architectural Directions

| Decision | Approved Option | Key Terms | Remaining Deployment-Specific Items |
|---|---|---|---|
| **`PGR-003`** | **Option B** | Non-gated natural credential expiry via `s3_credential_expire()`; dedicated expiry sweeper + `udas_maintenance_owner` role; atomic Class-A `audit_events` + `audit_outbox` + `audit_outbox_delivery` insert; DB-authoritative expiry (`now >= expires_at`); sweeper delay never extends validity. | SQL migration change for `s3_credential_expire()` + sweeper role scheduled separately (not bundled into Phase 4B read-only HTTP routes). |
| **`DEC-11-01`** | **Option A** | Conservative per-environment rate-limit budgets; Redis non-authoritative; PostgreSQL `udas_limiter` authoritative; HTTP `429` on limit / `503` on authoritative outage; trusted proxy CIDRs default empty. | Numeric budgets, quotas, and capacity parameters remain unresolved until configured. |
| **`DEC-13-01`** | **Option A** | WebAuthn admin auth baseline; `user_verification_required = true`; short-lived step-up; finite idle & absolute session lifetimes; `required_approvals >= 2` for sensitive recovery; no email-only recovery. | Exact session and step-up durations remain deployment-specific. |
| **`DEC-14-01`** | **Option A** | Default-deny CORS; exact-origin allowlisting; TLS 1.3 preferred / TLS 1.2 fallback; separate public auth listener from internal-only control/recovery/exporter listeners. | Actual allowed origins, TLS config, and network topology remain deployment-specific. |

## Phase 4B Authorization

Authorized **strictly** for the 8 read-only, tenant-scoped `/v1/*` HTTP APIs (`GET` only; no mutation endpoints; control/audit authorization strictly required for `/v1/events`; fail closed when admin auth verifier is absent).
