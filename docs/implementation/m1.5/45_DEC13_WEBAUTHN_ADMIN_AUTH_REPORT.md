# UDAS — Phase 4C Workstream A Report: WebAuthn Administrator Auth & Sessions (`DEC-13-01` Option A)

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**HEAD (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Architectural Basis:** `DEC-13-01` Option A ([41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md](41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md)) & `DEC-14-01` Option A.  
**Scope:** Part 1 (Workstream C schema validation reconciliation + clean rebuild `00`–`96`) + Part 2 (Workstream A). Workstreams D and E were **NOT** started. Vault and IRA remain M1.6.

> **Governance notice:** Protected M1.1–M1.4 files are untouched (`33/33` SHA-256 `OK`). Historical SQL files `00`–`96` and `90_schema_postconditions.sql` were **not** modified. `ADR-012`–`ADR-021` remain `Proposed`. All **23** historical v2.2 findings remain **`OPEN / NOT VERIFIED`**. **Gate E is NOT AUTHORIZED.** **UDAS is NOT production-ready.**

---

## 1. Part 1 — Workstream C Schema Validation Reconciliation

- Added versioned validator [97_schema_postconditions_v2.sql](schema/97_schema_postconditions_v2.sql) preserving historical `90_schema_postconditions.sql` untouched.
- Verifies all **47** forced-RLS tables, zero `PUBLIC` grants on tables/functions, **41** `SECURITY DEFINER` functions with explicit `search_path`, strict role flags (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOLOGIN NOINHERIT`) on `udas_maintenance_grp`, `udas_maintenance_owner`, `udas_exporter_ops_owner`, and `udas_exporter_grp`, `'credential.expire'` registration, zero credential/key/app/audit-UPDATE access on `udas_exporter_ops_owner`, and exact `EXECUTE` grants on `udas.exporter_quarantine_outbox(...)`.
- **Clean database rebuild (`udas_m15_rebuild_test`):** executed all 20 SQL files (`00` through `96`) in manifest order + `97_schema_postconditions_v2.sql` → **exit `0` (`m1.5 schema postconditions v2: all 00..96 assertions passed`)**. Temporary rebuild DB dropped on exit. Documented in [44_DEC15_AUDIT_OUTBOX_EXPORTER_REPORT.md](44_DEC15_AUDIT_OUTBOX_EXPORTER_REPORT.md).

---

## 2. Part 2 — Workstream A Implementation (`src/udas/admin_auth/`)

Uses existing PostgreSQL control-plane tables (`udas.administrators`, `udas.administrator_webauthn_credentials`, `udas.administrator_sessions`, `udas.administrator_recovery_requests`, `udas.administrator_recovery_approvals`) with **zero schema changes**:

- [config.py](../../../src/udas/admin_auth/config.py): `AdminAuthConfig` — requires explicit `rp_id`, exact `https://` `allowed_origins` (no wildcards), and all durations (`idle_timeout_seconds`, `absolute_timeout_seconds`, `step_up_max_age_seconds`, `challenge_ttl_seconds`, `recovery_ttl_seconds`). **Zero invented production defaults.**
- [errors.py](../../../src/udas/admin_auth/errors.py): sanitized exception hierarchy (`WebAuthnVerificationError`, `ChallengeError`, `SessionExpiredError`, `CsrfError`, `StepUpRequiredError`, `ApprovalPolicyError`, `EmailRecoveryProhibitedError`).
- [webauthn_port.py](../../../src/udas/admin_auth/webauthn_port.py): provider-agnostic `WebAuthnVerifierPort` protocol (no unreviewed local crypto fallback embedded; real deployments must bind a pinned, audited WebAuthn/FIDO2 library).
- [repository.py](../../../src/udas/admin_auth/repository.py): `AdminAuthRepository` over the control-plane pool under forced RLS:
  - Stores **only 32-byte SHA-256 hashes** of CSPRNG session and CSRF tokens.
  - Explicit `ROLE_SCOPES` mapping (`tenant_admin`, `security_auditor`, `operator_readonly`; unknown role → empty scope set; authentication != blanket authorization).
  - DB-clock idle & absolute expiration (`clock_timestamp() < LEAST(absolute_expires_at, last_seen_at + idle_timeout_seconds)`), respecting existing immutable `idle_expires_at`/`absolute_expires_at` trigger.
  - Monotonic `sign_count` updates, authenticator/session revocation.
  - Two-person recovery approval enforcement (`required_approvals >= 2`, approver distinct from creator & target, unique per `(request_id, approver)`).
- [service.py](../../../src/udas/admin_auth/service.py): `AdminAuthService` + `WebAuthnSessionVerifier` (implements `AdminAuthVerifier` for `/v1/*` routes):
  - Single-use, tenant-bound, TTL-bounded WebAuthn challenges.
  - Mandatory `user_verified = True` on registration, authentication, and step-up.
  - `HttpOnly; Secure; SameSite=Strict` session cookies (never `localStorage`).
  - `hmac.compare_digest` CSRF verification + exact `Origin` allowlist check.
  - Fresh step-up enforcement (`StepUpRequiredError`).
  - Unconditional prohibition of email-only recovery (`EmailRecoveryProhibitedError`).

---

## 3. Verification Results (All Executed in This Run)

| Check | Result | Notes |
|---|---|---|
| Clean DB rebuild (`00`–`96`) + `97_schema_postconditions_v2.sql` | **PASS (exit `0`)** | Temporary `udas_m15_rebuild_test` dropped cleanly. |
| `tests/runtime/test_admin_auth.py` (live PG `17.12`) | **`4 passed` (`3.54s`)** | Config validation, unknown role scopes, email-only recovery denied, DB-down fail-closed, WebAuthn reg/auth/UV=false/replay/wrong-tenant/sign-count, SHA-256 token storage, cookie flags, CSRF + Origin, tenant isolation, FastAPI `/v1/*` (`tenant_admin` `200`, `operator_readonly` `403` on `/v1/events`), two-person approval quorum + self/duplicate denial, stale step-up, logout, revoked authenticator. |
| Remaining `tests/runtime/` suite (`task-1116`) | **`39 passed`** | All auth, expiry sweeper, outbox exporter, PG integration, foundation, and readonly API tests passed in the same run (`43/43` total runtime tests passing). |
| M1.1–M1.4 unit regression (`unittest`) | **`92/92 OK` (`0.078s`)** | Zero failures, errors, or skips. |
| Protected file SHA-256 hashes | **`33/33 OK`** | Verified against `/tmp/opencode/udas_src_tests_before.sha256`. |
| Python compile check (`compileall`) | **Exit `0`** | `python3 -m compileall -q src/udas tests` clean. |

Ephemeral DB passwords for `t_rt_login`, `t_ctrl_login`, `t_maint_login`, `t_exp_login`, and `postgres` were reset to `PASSWORD NULL` on exit.

---

## 4. Explicit Limitations & Unresolved Deployment Decisions

- **Simulated WebAuthn double in tests:** None of `cryptography`, `webauthn`, `fido2`, or `cbor2` are currently installed in `.venv/`. `tests/runtime/test_admin_auth.py` uses `_SimulatedWebAuthnVerifier` (explicit test double). **Real hardware/browser WebAuthn ceremony validation is NOT yet executed.**
- **Single-process challenge store:** `AdminAuthService._challenges` is an in-memory TTL store suitable for single-process testing only; multi-worker deployments require a shared TTL store (e.g., Redis or a PostgreSQL challenge table).
- **Unresolved deployment parameters (Workstream E):** `rp_id`, exact `https://` `allowed_origins`, `idle_timeout_seconds`, `absolute_timeout_seconds`, `step_up_max_age_seconds`, `challenge_ttl_seconds`, `recovery_ttl_seconds`, TLS settings, and separate public/internal listener bindings.
- **No HTTP login/logout/step-up routes mounted yet:** `AdminAuthService` and `WebAuthnSessionVerifier` are ready; mounting them onto the dedicated internal admin listener awaits the pinned WebAuthn library and Workstream E config.
- **Non-blocking test warnings:** `StarletteDeprecationWarning` for `httpx` with `starlette.testclient` and per-request `cookies=` deprecation warning in `test_admin_auth.py`.
