# UDAS M1.5-R2 — PostgreSQL-Backed Authentication Integration Report

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**Base commit (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Status:** **`M1.5-R2 IMPLEMENTED & PG 17.12 TESTED`** (uncommitted; no push, tag, or merge)  
**Overall M1.5:** **`NOT YET ACCEPTED`** | **Production readiness:** **`NOT production-ready`** | **Gate E:** **`NOT AUTHORIZED`**

---

## 1. Implemented Operations

New modules added alongside untouched M1.1–M1.4 core and R1 foundation:

- **`src/udas/database/auth_repository.py`**
  - `KeyRegistryRecord`, `VerificationLookup`, `S2IntentReceipt`, `S5FinalizationReceipt`, `ConsumptionResult`, `RecoveryReceiptPort` (`Protocol`).
  - `AuthRepository.get_active_bearer_key(tenant_id, application_id)` — read-only tenant-scoped lookup under forced RLS, called **outside** write locks.
  - `AuthRepository.get_credential_for_verification(tenant_id, public_id)` — joins `credentials`, `credential_verifiers`, and `key_registry` with authoritative DB `clock_timestamp()`.
  - `AuthRepository.issue_bearer_credential(...)` — executes full **S1 → S2 → S3 (`s3_credential_issue`) → S3 committed → S5 (`runtime_gate_s5_finalize`)** via approved `SECURITY DEFINER` runtime wrappers.
  - `AuthRepository.consume_bearer_credential(...)` — executes full **S1 → S2 → S3 (`s3_credential_consume`) → S3 committed → S5** with atomic `FOR UPDATE` post-lock expiry and single-use/bounded-use enforcement.
- **`src/udas/application/auth_service.py`**
  - `InvalidCredentialError` (uniform sanitized `401` / `invalid_credential`).
  - `IssuedTokenResult` (one-time plaintext token returned **only** after S5 commits; never persisted or logged).
  - `VerificationResult` (non-secret metadata only).
  - `BearerAuthService.issue_bearer(...)` — reuses M1.1 `secure_random_bytes`, `encode_base64url`, and `issue_bearer_verifier` (**outside** DB locks).
  - `BearerAuthService.verify_and_consume_bearer(...)` — reuses M1.1 `parse_bearer_token` and constant-time `verify_bearer_verifier` (**outside** DB locks), enforces authoritative DB clock expiry (`now >= expires_at` and `now >= rotation_grace_deadline_at`), and consumes atomically **only** after all checks succeed.

---

## 2. Database Procedure & Runtime Permission Mapping

All runtime writes execute solely through `t_rt_login` (`udas_runtime_shared_grp` only; `NOSUPERUSER`, `NOBYPASSRLS`):

| Operation | SQL Object / Procedure | Direct DML? |
|---|---|---|
| Active key lookup | `SELECT` on `udas.key_registry`, `udas.key_scopes` | Read-only (forced RLS) |
| Verification lookup | `SELECT` on `udas.credentials`, `udas.credential_verifiers`, `udas.key_registry`, `clock_timestamp()` | Read-only (forced RLS) |
| Issuance S1–S5 | `runtime_gate_s1_credential_issue`, `runtime_gate_s2_intent_receipt`, `s3_credential_issue`, `runtime_gate_s3_state_committed`, `runtime_gate_s5_finalize` | No |
| Consumption S1–S5 | `runtime_gate_s1_credential_consume`, `runtime_gate_s2_intent_receipt`, `s3_credential_consume`, `runtime_gate_s3_state_committed`, `runtime_gate_s5_finalize` | No |
| Pre-auth resolver (R1) | `pre_auth_resolve_application_credential(text)` | No |

Verified live: runtime login receives `PermissionDeniedError` when attempting `SELECT` on `udas.audit_events`, `DELETE` on `udas.tenants`, or `s3_credential_expire`.

---

## 3. Executed Test Results

- **Protected M1.1–M1.4 regression suite (`unittest`, stdlib only):**
  - `tests/crypto`: `45` OK (`0.065s`)
  - `tests/policy`: `19` OK (`0.002s`)
  - `tests/lifecycle`: `16` OK (`0.004s`)
  - `tests/verification`: `12` OK (`0.006s`)
  - **Total:** **`92/92 OK`**
- **Protected file hashes:** `sha256sum -c /tmp/opencode/udas_src_tests_before.sha256` → **`33/33 OK`**.
- **R1 + R2 runtime & live PostgreSQL `17.12` suite (`.venv/bin/pytest -v tests/runtime/`):**
  - **`27 passed, 1 warning in 8.18s`** (`13` R1 unit + `8` R1 live PG + `6` R2 live PG auth integration tests):
    - `test_issue_verify_consume_and_no_plaintext_persisted` — `PASSED` (also verifies runtime denied reading `udas.audit_events`).
    - `test_invalid_tampered_and_cross_tenant_rejected_without_increment` — `PASSED`.
    - `test_single_use_and_concurrent_race` (**4-worker `ThreadPoolExecutor`**) — `PASSED` (`1` win, `3` rejected, DB `consumed:1`).
    - `test_bounded_max_uses_concurrent_race` (**4-worker `ThreadPoolExecutor`**, `max_uses=2`) — `PASSED` (`2` wins, `2` rejected, DB `consumed:2`).
    - `test_expiry_boundary_enforced_by_db_clock` — `PASSED` (`use_count=0` after DB clock passes `expires_at`).
    - `test_db_unavailable_fails_closed` — `PASSED` (`DatabaseUnavailableError`).
- **Test doubles disclosure:** `tests/runtime/test_auth_integration.py` uses clearly marked **test-only** `_TestOnlyKeyProvider` and `_TestOnlyRecoveryPort` doubles. Zero production local cryptographic fallback or fake IRA exists in `src/udas/`.
- **Ephemeral credentials:** Random `t_rt_login` password reset to `PASSWORD NULL` immediately after execution; never printed or stored.

---

## 4. Blocked Operations & Remaining Work

- **Live HashiCorp Vault Transit (Mode A) & IRA (S1–S6):** M1.6 scope (not implemented/integrated).
- **Application-auth HMAC encoding:** Intentionally not invented.
- **Owner decisions pending ([doc 38](38_PENDING_OWNER_DECISIONS_PGR003_DEC11_13_14.md)):** `PGR-003`, `DEC-11-01`, `DEC-13-01`, `DEC-14-01`.
- **Async outbox exporter, automatic rotation scheduler, HTTP issuance/verification routes, physical WAL/PITR:** Not yet implemented/executed.
- **Governance:** `ADR-012`–`ADR-021` remain `Proposed`; **23 v2.2 findings** remain `OPEN / NOT VERIFIED`; **Gate E** remains `NOT AUTHORIZED`; **NOT production-ready**.
