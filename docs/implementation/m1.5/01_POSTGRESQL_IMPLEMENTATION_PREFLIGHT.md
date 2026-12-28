# M1.5 PostgreSQL Implementation Preflight

> **Later decision update (2026-12-26):** DEC-05 self-hosted Vault Transit initial provider, DEC-06 Vault-side Transit HMAC operations, and DEC-07 PostgreSQL logical key-registry authority/lifecycle/epoch fencing directions are selected in [11](11_DEC05_PROVIDER_DECISION.md), [12](12_DEC06_OPERATION_MODE_DECISION.md), and [13](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); see [14](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md). The DEC-08 logical database security contract is finalized in [15](15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed validation tests in [16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). This preflight remains accurate that no PostgreSQL schema, migration, driver, or integration harness exists; pinned Vault conformance, executable schema/role/policy/gate details, isolated infrastructure, migration convention, and test environments remain blockers.

## Inspection summary

The repository currently has no PostgreSQL adapter, schema migration, migration runner, package manifest, database driver dependency, or database integration-test harness. M1.1–M1.4 are framework-independent Python domain modules with in-memory test providers/repositories. The M1.4 authentication service resolves a `CredentialRecord`, performs the provider HMAC check, evaluates policy, then calls `CredentialLifecycleService.record_successful_use()` as a separate operation.

The relevant source interfaces were inspected directly:

- M1.1 `KeyVersion` is an immutable value containing logical ID, purpose, state, provider reference, and native version. `KeyProvider` exposes only issuance and verification MAC methods; there is no persistent key registry, metadata lookup, transaction fence, epoch, or state-refresh operation.
- M1.3 `CredentialRepository` exposes `create`, scoped `get_by_id`, scoped `get_by_public_id`, scoped list, and whole-record `update`. It has no transaction or conditional-use operation. `InMemoryCredentialRepository` is explicitly neither durable nor concurrency-safe.
- `CredentialLifecycleService` performs read/check/update in Python for every lifecycle operation.
- M1.4 verification performs key verification and policy evaluation before calling the separate lifecycle usage operation.
- Existing tests are unittest suites over in-memory fakes. There are no database dependencies or migration conventions.

## 1. Existing repository behavior to preserve

`CredentialRepository` must continue to return no result for unknown and cross-scope records; internal credential ID and `(tenant_id, application_id, public_id)` must remain unique. `CredentialRecord` and `VerifierMetadata` are immutable and contain status, creation/expiry/revocation times, usage count and limits, effective policy snapshot, verifier tag, verifier ID, and exact `KeyVersion`. Records must never gain the bearer token or bearer secret.

The current public methods are insufficient to guarantee concurrent use limits: `update(record)` is not conditional, and M1.4's eligibility read and usage write are separated. A PostgreSQL implementation needs a transaction-capable lifecycle operation that atomically locks/checks/mutates the row and returns the committed view. It must remain behind the current repository/lifecycle domain surface so M1.4 does not branch on storage type.

## 2. Proposed PostgreSQL schema, subject to blockers below

Based on `docs/architecture/12_DATABASE_ARCHITECTURE.md`, `docs/security-remediation/v2.1/07_SCHEMA_AND_RLS_CONTRACT.md`, and the M1.3 record model:

- `credentials`: UUID credential ID, tenant/application UUIDs, canonical 16-character public ID, bearer protocol, lifecycle status, creation/expiry/revocation timestamps, use count, single-use flag, nullable max-use count, and JSONB effective-policy snapshot.
- `credential_verifiers`: tenant + credential ID, verifier UUID, exact 32-byte verifier tag, algorithm, and exact logical key-version ID. Composite primary/foreign keys provide one verifier per credential and prevent tenant-crossing links.
- A key-version registry is required for transactionally rechecking logical Active/Verify-only/Retired state. Its scope model and relationship to global versus tenant-scoped keys are not settled; it cannot safely be designed as a migration in this milestone without those decisions.
- Revocation and state-change audit/outbox persistence are required by the canonical database/lifecycle contracts for durable revocation and atomic changes. The current domain does not supply actor/reason fields, and audit retention/sink/availability decisions are open. A safe minimal lifecycle event payload can use existing typed event fields, but the required audit class and write-failure semantics must first be reconciled with the decisions below.

Required credential constraints/indexes include:

- Primary/unique tenant-qualified credential identity; composite application foreign key `(tenant_id, application_id)`.
- Unique `(tenant_id, application_id, public_id)` and a canonical Base64url-format/length constraint.
- `use_count >= 0`; `max_uses IS NULL OR max_uses >= 1`; `max_uses IS NULL OR use_count <= max_uses`; single-use implies unbounded-or-one maximum as in the existing model (effective policy constrains it to one).
- Status and protocol checks matching current enums; timestamp/status consistency constraints where expressible.
- Verifier composite FK to credential and fixed 32-byte verifier constraint; key-version FK preserving exact ID.
- Lookup index/unique index on `(tenant_id, application_id, public_id)` and scoped credential-ID index. Additional status/expiry indexes should be justified by actual lifecycle sweep/query patterns; no background sweeper is currently specified by code.

## 3. Migration convention and tooling

No established migration tooling or PostgreSQL driver is present. The environment has no `psycopg`, `psycopg2`, `psql`, or `pg_isready`. Introducing a driver and a migration format would require an explicit implementation choice and dependency declaration. No migration tooling or database code has been introduced in this preflight.

## 4. Transaction boundaries proposed by existing documents

The intended transaction classes are registration (credential + verifier + audit/outbox), each lifecycle state transition (row mutation + audit/outbox), and verification use (final state check + use increment/consumption + success audit/outbox). HMAC provider calls and policy evaluation stay outside the credential transaction; success is returned only after commit. Repeated revocation remains idempotent. Expiration uses the database decision time after all required locks, with denial at `expires_at <= sampled_time`.

However, the sources conflict on lock order: `security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md` orders credential row before key-version row, while `security-remediation/v2.2/09_DATABASE_TRANSACTION_CONTRACTS.md` orders key registry row before credential row. Both specify key retirement/verification serialization. Choosing one can introduce a deadlock or invalidate the documented retirement fence. This order must be reconciled before implementation.

## 5. Concurrency and replay strategy

The proposed use-limit strategy is a short PostgreSQL `READ COMMITTED` transaction, row lock/conditional update, one post-lock `clock_timestamp()` sample, active/unexpired/below-limit checks, and one atomic count increment plus transition to Consumed at the applicable boundary. Database checks independently enforce `use_count <= max_uses`. Suspension and revocation serialize on the same credential row. No Python lock is part of the guarantee.

This strategy is technically specified as a proposal in ADR-017 and remediation documents, but ADR-017 remains Proposed with owner approval pending. The two remediation documents currently disagree on lock ordering, and no real PostgreSQL instance/driver is available in this environment. No distributed or concurrent correctness claim can be made without resolving the order and executing multi-connection tests on PostgreSQL.

## 6. Tenant/application isolation

All SQL must use explicit tenant and application predicates, all relationships must use tenant-qualified composite foreign keys, and unknown/out-of-scope lookup must remain indistinguishable. `architecture/14_MULTI_TENANCY.md` specifies `FORCE ROW LEVEL SECURITY` and transaction-local tenant GUC defense-in-depth, while `architecture/12_DATABASE_ARCHITECTURE.md` states exact policies and global-key handling must be specified before implementation.

DEC-08 is still open: no owner selection/acceptance exists for deployment isolation tier and shared-runtime compromise risk. The owner decision register explicitly says approval is still required. The schema/RLS proposal also leaves key global-scope policy and policy expression details outstanding. The implementation must not silently select a shared runtime role/GUC model or claim RLS protects against arbitrary SQL under runtime compromise. This blocks a safe complete role/RLS migration.

## 7. Unresolved decisions that block safe implementation

1. **DEC-08 / tenant isolation:** deployment isolation tier and owner acceptance of the shared runtime/GUC residual risk remain open. Required role boundary and exact RLS policies cannot be treated as approved.
2. **Key registry scope and authority:** *(Pre-decision 2026-12-25; DEC-04 scope and DEC-05/06/07 directions are now selected in docs 10–13, while pinned Vault conformance, schema/roles/RLS/gates, and test environments remain open.)* DEC-04 key scope and DEC-05/06/07 provider/registry operation choices remain open. M1.4 stores a `KeyVersion` snapshot, but M1.5's required retirement fence needs an authoritative persisted row and exact tenant/global binding contract.
3. **Transaction locking contract:** ADR-017 is Proposed, and v2.1 versus v2.2 specify opposite key/credential lock orders.
4. **Audit/outbox decisions:** ADR-018/DEC-15 and v2.2 owner decisions leave sink, retention, capacity/failure policy, and recovery acknowledgement open. The canonical DB spec requires all state transitions and successful usage to insert audit/outbox atomically, so the repository cannot safely omit them or invent write-failure semantics.
5. **Migrations and driver:** no current convention exists; a driver/migration tooling choice and version pin have not been made or installed. PostgreSQL is unavailable locally (`psql`, `pg_isready`, and Python PostgreSQL drivers absent), so required integration/concurrency tests cannot run here.

The first three are security-critical blockers to a complete authoritative repository and atomic verification service. Per the M1.5 instructions, implementation stops before schema/code changes rather than inventing RLS, key-registry, or transaction-order contracts. Resolving these owner/architecture dependencies is required to continue. The environment limitation separately prevents the required PostgreSQL evidence.

## 8. Integration-test strategy once unblocked

Use an actual pinned PostgreSQL 16+ instance and multiple independent connections. Apply migrations under a dedicated migrator identity, then run repository/lifecycle tests under the non-owner runtime role with no `SUPERUSER`/`BYPASSRLS`. Cover schema constraints, exact key-version round trip, tenant/application negative lookups and FK rejection, lifecycle atomicity/idempotent revoke, expiry exactly at the database decision boundary, rollback injection, and DB connection failure sanitization. Use transaction barriers to race 100 independent single-use requests and N+ concurrent maximum-use requests; assert committed successes never exceed the permitted count, the persisted count never exceeds maximum, and losing transactions write neither success audit nor outbox event. Also test revocation/suspension order, connection-pool tenant GUC reset, and inspect the database for absence of token/secret/key bytes.

Unit tests remain the existing unittest suite with the in-memory repository. PostgreSQL test execution must be reported independently; absence of PostgreSQL must remain an explicit unexecuted result, never a substituted SQLite claim.

## 9. Expected files/interfaces after blocker resolution

No implementation files are changed in this preflight. Once decisions are resolved, expected work includes:

- Versioned SQL migrations and a documented migration runner/driver dependency.
- `src/udas/lifecycle/postgres_repository.py` implementing `CredentialRepository` with sanitized driver errors and scoped SQL.
- A transaction-safe repository/lifecycle operation for conditional use and atomic lifecycle transition/audit persistence, preserving existing domain semantics.
- A PostgreSQL verification dependency path that allows M1.4 to use the same repository interface while the final use decision and commit gate are enforced by PostgreSQL.
- PostgreSQL integration tests with independent connections, plus test configuration/documentation.
- `docs/implementation/m1.5/02_POSTGRESQL_IMPLEMENTATION_REPORT.md` after implementation is authorized and evidenced.

At this point only the required preflight has been created; no source, migration, or test code has been modified.
