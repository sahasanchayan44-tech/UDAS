# AGENTS.md — Permanent Repository Instructions

This file defines binding instructions for all AI coding agents and automated contributors working in `/home/sanchayan/Projects/UDAS`.

---

## 1. Project Identity and Architectural Principles

- **Project:** UDAS (Universal Dynamic Authentication System) — self-hosted, multi-tenant, bearer-first authentication system.
- **Canonical architecture:** `docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md`, plus finalized M1.5 logical contracts under `docs/implementation/m1.5/` and owner approvals recorded in `docs/implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md`.
- **Goal:** Continuity, verifiability, and strict security governance. Never redesign approved contracts silently.
- **Current state:** Prototype scope (M1.1–M1.4) plus a drafted, unexecuted M1.5 PostgreSQL schema freeze. **Not production-ready.**

## 2. Python Framework-Independent Core

- `src/udas/` (`crypto`, `policy`, `lifecycle`, `verification`) is intentionally framework-independent.
- Do **not** introduce FastAPI, SQLAlchemy, Vault SDKs, Redis clients, or web framework dependencies into `src/udas/crypto/`, `src/udas/policy/`, `src/udas/lifecycle/`, or `src/udas/verification/` without explicit instruction.
- **Protected baseline:** M1.1–M1.4 source files (`src/udas/**/*.py`) and tests (`tests/**/*.py`) must **not** be modified without explicit owner authorization.

## 3. Bearer Token Grammar and Cryptographic Contract

- Token format: `udas_b1_<public_id>_<secret>` (positional grammar).
  - Prefix: `udas_b1_`
  - `public_id`: exactly 16 canonical unpadded Base64url characters decoding to 12 random bytes (not a UUID).
  - Boundary: underscore immediately after those 16 characters.
  - `secret`: remaining canonical unpadded Base64url characters decoding to 16–32 CSPRNG bytes (default 32 bytes). `_` is valid inside the secret field.
- HMAC verifier profile: `bearer-verifier v1` using full 32-byte HMAC-SHA-256 and canonical 16-byte network-order tenant/application UUID bytes.
- Do not change wire format, Base64url bounds, message framing, or known-answer vectors without explicit owner approval and a versioned contract.

## 4. `KeyProvider` Interface and Raw Key Material Prohibition

- Preserve the two-method `KeyProvider` interface and `KeyVersion` immutability.
- Mode A (provider-side Vault Transit HMAC) is the selected M1 operation mode.
- **Never** retrieve, export, cache, persist, or log raw HMAC key material or plaintext bearer secrets in PostgreSQL, Redis, logs, traces, errors, or test output.
- **Never** introduce local cryptographic fallback or Mode B where Vault-side operations are required.
- Always pass explicit exact native `key_version` (never omitted, `0`, or `latest`).

## 5. Tenant Isolation and Deployment Profiles

- **Shared profile:** Uses application authorization, explicit tenant predicates, tenant-qualified composite FKs, transaction-local tenant context, and forced RLS as defense-in-depth. Carries the owner-accepted **DEC-08 Level 2 limitation**: a compromised shared runtime/DB identity can execute arbitrary SQL across tenants. Never claim shared-profile RLS contains arbitrary SQL.
- **Isolated profile:** Uses distinct tenant cells (runtime, DB/roles, credentials, Vault policies, backups).
- **Never** bypass tenant-scoping predicates or introduce nullable/global tenant fallbacks for tenant authentication.

## 6. PostgreSQL Logical Authority and Vault Physical Authority (DEC-07)

- PostgreSQL (`udas.key_registry`, `udas_system.system_key_registry`) is the logical authority for key identity, scope, purpose, state (`active`, `verify_only`, `retired`), and monotonic `registry_epoch`.
- Vault Transit is the physical cryptographic execution authority.
- Exactly one `active` key per `(scope, purpose)`.
- No unbounded positive key-state cache. Final locked revalidation occurs before acceptance/commit.
- Any PG/Vault disagreement, timeout, seal, malformed response, or version mismatch **fails closed**.

## 7. Independent Recovery Authority (IRA) and S1–S6 Protocol (DEC-09/16)

- Critical transitions execute the six-stage protocol:
  1. **S1:** Open pending gate and event/operation binding in PostgreSQL.
  2. **S2:** Record durable intent receipt in IRA.
  3. **S3:** Commit PostgreSQL state/outbox and `state_committed` gate evidence.
  4. **S4:** Record commit-association receipt in IRA.
  5. **S5:** Finalize gate in PostgreSQL.
  6. **S6:** Report success / disclose one-time token.
- Gate states: `pending`, `state_committed`, `finalized`, `aborted`.
- Timeouts remain `indeterminate`; unresolved gates deny; timeouts **never** auto-clear.
- No success response or token disclosure before S5 commits.

## 8. Approved Global Database Lock Order

Every multi-row PostgreSQL transaction must strictly follow this order:

1. `application_auth_state` rows
2. `key_registry` rows (sorted by immutable UUID)
3. `credentials` rows (sorted by immutable UUID)
4. `operation_bindings` / idempotency rows (sorted by scoped key)
5. `audit_events` / `audit_outbox` / local counters

- External calls (Vault, IRA, network, sleep/retry) must **never** occur while holding PostgreSQL row locks.
- Key retirement must never fan out to credential row locks.

## 9. Credential Lifecycle and Verification Rules

- Lifecycle states: `created`, `active`, `suspended`, `consumed`, `expired`, `revoked`.
- Expiry boundary: deny when `now >= expires_at`.
- Single-use and bounded-use enforcement must be atomic and serialized on the credential row in PostgreSQL (not yet implemented in M1.4 in-memory code).
- Post-authentication usage recording must never run on failed parse, lookup, HMAC, policy, or eligibility checks.
- Credential failure responses remain uniform (`invalid_credential`) and sanitized.

## 10. Automatic Bearer Credential Rotation Contract

- Architectural direction ratified for **schema inclusion only** on 2026-12-28 (`docs/implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md`).
- Defined in `docs/implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md` and `22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md`.
- Uses `udas-rotation-v1` idempotency profile, 4 registered event types (`credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule`), zero-overlap vs. immutable finite grace deadline (`min(old.expires_at, activation_time + configured_grace)`), one open rotation per old credential, and S1–S5 gate integration.
- `rotation_grace_seconds` on policy/credential records remains preserved as DEC-08 key-rotation overlap, distinct from automatic rotation interval.
- **Status:** Schema objects drafted in `docs/implementation/m1.5/schema/`; **runtime/scheduler/worker NOT IMPLEMENTED** and **NOT EXECUTED**.

## 11. Audit/Outbox vs. IRA Distinction (DEC-15)

- Class A transactional `audit_events` and `audit_outbox` are append-only, atomic with state changes, never sampled, and exported asynchronously (at-least-once) to an independent sink.
- Ordinary audit/outbox is **distinct from the IRA** and can **never** authorize restore or substitute for IRA acknowledgements.
- At capacity, required state mutations stop (fail closed).

## 12. M1.1–M1.7 Roadmap and Actual Status

| Milestone | Status |
|---|---|
| M1.1 — Crypto foundation (`src/udas/crypto/`) | Implemented — prototype scope |
| M1.2 — Policy engine (`src/udas/policy/`) | Implemented — prototype scope (auto-rotation interval not implemented) |
| M1.3 — Credential lifecycle (`src/udas/lifecycle/`) | Implemented — prototype scope (in-memory only) |
| M1.4 — Verification pipeline (`src/udas/verification/`) | Implemented — prototype scope (in-memory only) |
| M1.5 — PostgreSQL schema & backend isolation | Schema drafted / source-level review-ready; unexecuted; runtime not implemented |
| M1.6 — Security validation & acceptance testing | Not executed |
| M1.7 / Post-M1 — Deferred phases (console, SDKs, TOTP/HOTP, sessions) | Not implemented / deferred |

## 13. ADR and Owner-Decision Governance

- Authoritative ADR index: `docs/adr/README.md`.
- Authoritative owner decision records: `docs/decisions/UDAS_OWNER_DECISION_REGISTER_V2.md`, `docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md`, and `docs/implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md`.
- Distinguish **owner-approved architectural direction** from **implementation**, **test execution**, **finding verification**, and **Gate E authorization**.
- Preserve historical supersession records; never delete superseded decisions or audits.

## 14. Security Finding and Gate E Restrictions

- 23 active historical findings in `docs/security-remediation/v2.2/01_CONSOLIDATED_FINDINGS_REGISTER.md` remain **OPEN / NOT VERIFIED**.
- **Never** change a security finding status or mark any finding `VERIFIED` or `ACCEPTED_RISK` without explicit owner approval and reproducible evidence.
- **Never** authorize Gate E.
- **Never** claim production readiness.

## 15. Testing, Evidence, and Reporting Requirements

- Report only commands and tests **actually executed** in the current run.
- Mark unexecuted checks as `NOT EXECUTED` or `BLOCKED` with the exact reason.
- Never claim PostgreSQL, Vault, IRA, Redis, backup/WAL, or restore validation unless executed against real infrastructure.
- Check protected file integrity (hashes / git diff) when making documentation or governance changes.

---

## Permanent Non-Negotiable Rules

- Never modify security architecture decisions without explicit owner approval.
- Never change ADR or finding statuses without explicit owner approval.
- Never represent an untested feature as implemented or validated.
- Never weaken security constraints to make tests pass.
- Never introduce local cryptographic fallback where Vault-side operations are required.
- Never store bearer plaintext secrets or raw HMAC key material in PostgreSQL or logs.
- Never bypass tenant-scoping requirements.
- Never modify protected M1.1–M1.4 source/tests without explicit authorization.
- Never authorize Gate E without explicit approval.
- Preserve historical audit and remediation documents.
