# M1.5 PostgreSQL Implementation Report

> **Later decision update (2026-12-26):** DEC-05 provider, DEC-06 operation mode, and DEC-07 registry authority/lifecycle/epoch directions are selected in [11](11_DEC05_PROVIDER_DECISION.md), [12](12_DEC06_OPERATION_MODE_DECISION.md), and [13](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md) (DEC-04 scope in [10](10_DEC04_KEY_SCOPE_DECISION.md)); the DEC-08 logical database security contract is finalized in [15](15_DEC08_DATABASE_SECURITY_CONTRACT.md)/[16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); see [14](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md). This report remains accurate that no schema/source implementation was performed; pinned Vault conformance, executable schema/roles/policies/gates, isolated infrastructure, and test environments remain blocked.

## Status

M1.5 implementation is **blocked before schema or source changes**. The required preflight is complete in [01_POSTGRESQL_IMPLEMENTATION_PREFLIGHT.md](01_POSTGRESQL_IMPLEMENTATION_PREFLIGHT.md). Stopping here follows the task instruction not to invent unresolved security-sensitive decisions.

## Inspected implementation

The existing M1.1 crypto/provider interfaces, M1.2 policy engine, M1.3 lifecycle repository/service, M1.4 verification pipeline, and their tests were inspected. Credential state currently lives only in `InMemoryCredentialRepository`; the repository interface has no transaction/conditional mutation operation. The verifier record retains exact `KeyVersion`, but no authoritative persisted key registry or key-state refresh/fence interface exists.

## Blockers

1. **Tenant/RLS and role model:** DEC-08 remains open. Canonical database documents require explicit predicates, composite tenant-qualified relationships, forced RLS, a transaction-local tenant GUC, and a non-owner/non-`BYPASSRLS` runtime role, while also stating exact policies/global-key handling are a pre-implementation requirement. Selecting or weakening the RLS/role model here would invent an owner decision.
2. **Key registry and fencing:** *(Pre-decision 2026-12-25; DEC-04 scope and DEC-05/06/07 directions are now selected in docs 10–13, while pinned Vault conformance, schema/roles/RLS/gates, and test environments remain open.)* key scope and registry authority remain unresolved in DEC-04/05/06/07. M1.5 verification's key retirement fence cannot be implemented correctly from the current in-memory `KeyVersion` snapshot alone.
3. **Transaction order:** ADR-017 remains Proposed. The v2.1 concurrency specification orders credential then key-version locks; the v2.2 database transaction contract orders key registry then credential. The conflicting lock order must be reconciled before code can safely coordinate verification with retirement.
4. **Audit/outbox:** canonical DB documents require state changes and successful use to commit with audit and outbox records. DEC-15 and related owner decisions leave sink, retention, capacity, and write-failure behavior open. No behavior was invented.
5. **PostgreSQL evidence/tooling:** this environment has no PostgreSQL client/server readiness tools and no Python PostgreSQL driver. The repository has no existing migration convention or declared dependencies. As a result, genuine PostgreSQL and multi-connection concurrency tests cannot be executed here.

## Requested report items

- **Implemented components:** None. No PostgreSQL adapter, schema, migration, or transaction integration was added.
- **Schema/migrations:** Proposed schema tables, constraints, indexes, and missing key-registry/audit decisions are documented in the preflight. No migration was created.
- **Repository integration:** Existing repository interface and required transaction-safe extension are documented in the preflight. No source interface was changed.
- **Transaction/concurrency strategy:** The proposed row-serialized `READ COMMITTED` use update and post-lock `clock_timestamp()` semantics are recorded, alongside the conflicting lock-order specifications. No correctness claim is made.
- **Tenant isolation:** Existing explicit predicates/composite-key/RLS requirements and the unresolved DEC-08 role/isolation decision are recorded. No role or policy was selected.
- **Tests/results:** No M1.5 tests were added or run. Unit suite, PostgreSQL integration, concurrency, migration validation, and compilation are **not run for M1.5**. There is no PostgreSQL substitution or fabricated result.
- **Known limitations:** Current in-memory persistence remains non-durable and non-concurrency-safe. M1.4 usage read/evaluation/write is not atomic across concurrent callers.
- **Unresolved dependencies:** DEC-08, key scope/registry authority decisions, ADR-017 lock-order reconciliation, DEC-15 audit/outbox semantics, and migration/driver choice plus an available PostgreSQL test instance.
- **Files created:** `docs/implementation/m1.5/01_POSTGRESQL_IMPLEMENTATION_PREFLIGHT.md`; `docs/implementation/m1.5/02_POSTGRESQL_IMPLEMENTATION_REPORT.md`.
- **Files modified:** None outside the two M1.5 documents above; no source or tests changed.
- **Completion criteria:** **Not satisfied.** Durable PostgreSQL persistence, atomic lifecycle transactions, and real PostgreSQL concurrency evidence are absent.

No ADR or finding status was changed. M1.6 was not started. After the listed decisions are resolved and a PostgreSQL test environment is available, M1.5 can continue from the recorded schema and test plan.
