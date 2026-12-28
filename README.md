# UDAS — Universal Dynamic Authentication System

UDAS is a self-hosted, multi-tenant, bearer-first authentication system designed around a framework-independent Python cryptographic and policy core, PostgreSQL logical authority, provider-side HMAC key isolation (HashiCorp Vault Transit selected for M1, pending conformance), and an Independent Recovery Authority (IRA).

> **Status notice:** UDAS is **NOT production-ready**. Only milestones M1.1–M1.4 are implemented within their documented in-memory prototype scope. M1.5 currently exists only as a drafted, unexecuted PostgreSQL schema freeze package. Vault, IRA, FastAPI runtime, Redis, application authentication, and recovery/restore integrations are not implemented or tested. Gate E is not authorized.

## Project Mission

Provide a self-hosted authentication subsystem with:

- Explicit tenant and application isolation boundaries.
- Provider-side HMAC verification with zero raw key material entering application memory, databases, or logs.
- Hierarchical, monotonic policy composition and immutable policy snapshots.
- Deterministic, race-safe credential lifecycle and single-use/bounded-use enforcement.
- Auditable, fail-closed recovery and anti-rollback controls via an independent recovery authority.

## High-Level Architecture

- **Framework-independent Python core (`src/udas/`):** Pure domain logic for token parsing/encoding, CSPRNG/entropy helpers, HMAC verifier contracts (`KeyProvider`), policy composition/eligibility, lifecycle state transitions, and composed bearer verification.
- **Token & crypto contract:** Structured opaque bearer token `udas_b1_<public_id>_<secret>` using a positional grammar (16 canonical unpadded Base64url characters decoding to a 12-byte random `public_id`, `_` boundary, and a 16–32-byte CSPRNG secret defaulting to 32 bytes) with full 32-byte HMAC-SHA-256 (`bearer-verifier v1`).
- **Key & tenancy hierarchy:** Tenant-scoped keys by default, optional application-scoped keys within the tenant boundary, and isolated global/system keys in `udas_system` (never a fallback for tenant authentication). Shared and isolated tenant-cell deployment profiles are defined; the shared profile carries an explicit Level 2 limitation that a compromised shared runtime/database identity can execute arbitrary SQL across tenants.
- **Authority split:** PostgreSQL holds logical key/credential state and monotonic `registry_epoch`; HashiCorp Vault Transit (Mode A) is selected as the physical HMAC execution authority with no local fallback and no positive state cache.
- **Recovery protocol (DEC-09/16):** Critical transitions use the six-stage S1–S6 IRA protocol (`pending` → `state_committed` → `finalized` / `aborted`; timeouts remain `indeterminate` and never auto-clear). Ordinary transactional audit/outbox (`audit_events`, `audit_outbox`) is distinct from the IRA and never authorizes restore.
- **Approved global lock order:** `application_auth_state` → `key_registry` (by UUID) → `credentials` (by UUID) → `operation_bindings`/idempotency (by scoped key) → audit/outbox/local counters. External Vault, IRA, and network calls happen outside PostgreSQL row locks.

See [Architecture Specification v2](docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md) and [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) for details.

## Current Implementation Scope

- **M1.1 (`src/udas/crypto/`)** — Implemented (prototype scope): positional bearer token parser/encoder, CSPRNG/entropy checks, HMAC-SHA-256 verifier helpers, and two-method `KeyProvider` interface.
- **M1.2 (`src/udas/policy/`)** — Implemented (prototype scope): Global/Application/Credential policy validation, composition, eligibility evaluation, and issuance integration. Automatic interval-based rotation is not implemented (only `rotation_grace_seconds` exists in code).
- **M1.3 (`src/udas/lifecycle/`)** — Implemented (prototype scope): immutable lifecycle models, `CredentialLifecycleService`, and `InMemoryCredentialRepository`. Events are returned in memory and are not durably persisted.
- **M1.4 (`src/udas/verification/`)** — Implemented (prototype scope): `authenticate_bearer` pipeline composing M1.1–M1.3. No concurrency/distributed replay guarantee exists in memory.
- **M1.5 (`docs/implementation/m1.5/schema/`)** — Schema drafted and source-level review-ready (17 SQL files, 48 tables, 47 forced-RLS tables, 18 roles, closed 20-event taxonomy). **Not executed against PostgreSQL.**

Not yet implemented: PostgreSQL migrations/runtime, HashiCorp Vault adapter, IRA service, FastAPI API plane, application authentication, Redis/limiter integration, automatic rotation worker/scheduler, backup/WAL/restore tooling, Developer Console, SDKs, TOTP/HOTP, and sessions.

## Milestone Roadmap

See [23_DEVELOPMENT_ROADMAP.md](docs/architecture/23_DEVELOPMENT_ROADMAP.md) and [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md):

| Milestone | Scope | Status |
|---|---|---|
| Phase 0 | Architecture, requirements, threat model, ADRs | Documented baseline |
| M1.1 | Cryptographic foundation (`udas.crypto`) | Implemented — prototype scope |
| M1.2 | Policy & token design (`udas.policy`) | Implemented — prototype scope (auto-rotation interval not implemented) |
| M1.3 | Credential lifecycle (`udas.lifecycle`) | Implemented — prototype scope (in-memory only) |
| M1.4 | Verification engine (`udas.verification`) | Implemented — prototype scope (in-memory only) |
| M1.5 | Backend, PostgreSQL schema, isolation | Schema drafted / review-ready; runtime & DB execution not implemented |
| M1.6 | Security validation & acceptance testing | Not executed |
| Post-M1 | Console, SDKs, TOTP/HOTP, device auth, sessions | Future / deferred |

## Security and Governance Principles

- **Owner approval required:** Architectural decisions, ADR status changes, security finding status changes, and Gate E authorization require explicit owner approval.
- **No fabricated assurance:** Unexecuted tests, integrations, or conformance checks are never reported as passed, verified, or accepted risk.
- **Fail-closed defaults:** Missing config, provider outages, malformed responses, version mismatches, and unresolved transition gates fail closed.
- **Historical preservation:** Past ADRs, audits, remediation plans, and supersession records are preserved intact.
- **Agent rules:** See [AGENTS.md](AGENTS.md) for permanent instructions governing future work in this repository.

## Repository Directory Overview

- `src/udas/` — framework-independent Python packages (`crypto`, `policy`, `lifecycle`, `verification`).
- `tests/` — `unittest` suites covering M1.1–M1.4.
- `docs/architecture/` — architecture specifications, requirements, roadmap, risk register, traceability.
- `docs/adr/` — Architecture Decision Records (`ADR-001`–`ADR-021`) and [index](docs/adr/README.md).
- `docs/decisions/` — Owner Decision Dossier, Register v2, dependency map, M1 configuration notes.
- `docs/implementation/` — milestone preflights, reports, M1.5 contracts, blueprint, freeze docs, and `m1.5/schema/` (17 SQL files).
- `docs/security-remediation/` — versioned remediation plans (`v2.1`, `v2.2`) and independent security audits (`v1.1`, `v2`, `v2.1`, `v2.2`).
- `docs/diagrams/` — Mermaid architecture and workflow diagrams.
- `docs/PROJECT_STATUS.md` — factual snapshot of implementation, review, and blocker status.
- `docs/CHANGELOG.md` — repository baseline changelog.

## Development and Testing

The repository currently uses the Python standard library `unittest` runner (no `pyproject.toml` or `requirements.txt` exists yet).

Run the M1.1–M1.4 regression suite:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Run Python compilation checks:

```bash
python3 -m compileall -q src/udas tests
```

PostgreSQL schema files under `docs/implementation/m1.5/schema/` are **not** executed by these commands.

## Current Limitations

- **Not production-ready.** No deployment, SLA, compliance, or external security assurance is claimed.
- **In-memory prototype only:** M1.1–M1.4 have no durable persistence, distributed replay protection, or HTTP API surface.
- **No live infrastructure validation:** No PostgreSQL, HashiCorp Vault, IRA, Redis, or backup/WAL/restore tests have been executed.
- **Open governance items:** `ADR-012`–`ADR-021` remain `Proposed`; 23 historical security findings remain open/unverified; deployment-specific numeric configurations for DEC-11/13/14 are pending; Gate E is not authorized.
- **Shared-profile limitation (DEC-08):** Forced RLS does not contain arbitrary SQL from a compromised shared runtime/database identity.
