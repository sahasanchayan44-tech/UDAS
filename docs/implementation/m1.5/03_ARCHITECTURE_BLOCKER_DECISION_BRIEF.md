# M1.5 Architecture Blocker Decision Brief

> **Later decision update (2026-12-26):** DEC-05 provider, DEC-06 operation mode, and DEC-07 key-registry authority/lifecycle/epoch fencing directions are selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); DEC-04 scope is selected in [10_DEC04_KEY_SCOPE_DECISION.md](10_DEC04_KEY_SCOPE_DECISION.md); the DEC-08 logical database security contract is finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). Statements below describing those as open record the pre-decision 2026-12-25 state. Pinned Vault release/conformance, executable schema/roles/policies/gates, isolated infrastructure, migration convention, and implementation evidence remain blockers.

**Purpose:** Prepare owner decisions needed before M1.5 PostgreSQL schema, repository, and transaction implementation. This brief records the owner's DEC-08 decision supplied on 2026-12-25. Other recommendations remain recommendations, not approvals. ADR status is unchanged and no finding is marked resolved.

## 1. DEC-08 — Tenant isolation

### Owner decision and remaining implementation decisions

The owner has approved DEC-08, selected support for both shared and isolated deployment profiles, and explicitly accepted the Level 2 shared-runtime compromise limitation. For the shared profile, RLS and tenant predicates are defense-in-depth against ordinary application defects; they do not contain arbitrary SQL under a compromised shared runtime/database role. This approval is a deployment-profile direction and risk acceptance, not approval of schema or RLS DDL.

The following implementation decisions remain unresolved as the owner explicitly lists: exact isolated-profile trust boundaries; database role and credential separation; global/system-row access; key-registry access and cross-tenant key binding; exact RLS policies and transaction-local tenant context; and runtime, migration, restore, and break-glass permissions.

The owner question in `docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md`, “DEC-08 — Tenant isolation and PostgreSQL RLS,” contains the earlier options and trade-offs. The new owner decision selects support for both profiles and accepts the shared-runtime limitation; this brief does not change the ADR status.

`docs/security-remediation/v2.1/02_THREAT_MODEL_AND_TENANT_ISOLATION.md` further distinguishes the possible attacker and deployment models. The owner has now resolved the profile-direction question by selecting both profiles. `docs/architecture/12_DATABASE_ARCHITECTURE.md` and `docs/security-remediation/v2.1/07_SCHEMA_AND_RLS_CONTRACT.md` still leave exact RLS policies, global-row access, key policy handling, and role grants to be finalized and tested.

### Existing approaches and trade-offs

| Approach | Protection and limitations | Operational trade-off |
|---|---|---|
| Shared UDAS runtime and shared DB role, explicit predicates, tenant-qualified foreign keys, `FORCE RLS`, transaction-local tenant GUC | Contains ordinary missing-predicate/query defects when policies are correct. It does **not** contain arbitrary SQL from a compromised runtime that can set the GUC. Does not contain DB administrator or host compromise. | Lowest cost; one service and DB role/pool. Requires careful RLS coverage, role grants, GUC reset tests, and clear shared-compromise-domain disclosure. |
| Shared application runtime with separate DB roles/schema/database per tenant | Can constrain SQL only if the runtime cannot obtain or use every tenant's DB credential. A single compromised process holding all tenant credentials defeats the separation. Separate schemas under one shared role are not a boundary against arbitrary SQL. | Moderate to high routing, credential, pool, migration, restore, and monitoring complexity. |
| Separate runtime and DB role/credential per tenant trust domain; optionally separate database instance | Arbitrary SQL is confined to the tenant domain if network and secret policy enforce that each runtime only has its tenant's DB identity. A shared host or control plane can remain a common failure domain. | More runtime instances, connection pools, tenant provisioning, upgrades, operations, and restore procedures. A separate instance costs more but improves DB-admin boundary when administrative identities are also separated. |
| Separate infrastructure trust domains per tenant (runtime, DB, Vault identity/policy, network; separate host/account where required) | Strongest listed containment when all identities and network policy are genuinely separated. Shared host/cloud control-plane compromise remains unless those are separated too. | Highest operating and infrastructure cost; not the current simple shared modular-monolith profile. |

These alternatives and caveats are already documented in `UDAS_OWNER_DECISION_DOSSIER.md` DEC-08 and the v2.1 tenant-isolation proposal. RLS is defense-in-depth for accidental defects, not proof of tenant identity under compromised runtime SQL.

### Architecture consistency and recommendation

The current approved product direction is self-hosted PostgreSQL and a modular monolith (ADR-002 and ADR-006). The owner's decision now requires both a shared profile and an isolated profile. The shared profile is consistent with `docs/architecture/14_MULTI_TENANCY.md`'s application authorization, explicit predicates, forced RLS, and Level 2 warning. The owner has explicitly accepted the shared compromise limitation. The isolated profile direction is approved, but its exact isolation unit remains an implementation architecture decision to be specified. Neither profile may be described as having stronger guarantees than its implemented and tested boundaries.

**Implementation guidance:** Implement the approved shared profile with explicit tenant/application predicates, tenant-qualified relationships, forced RLS, fail-closed transaction-local tenant context, and separated least-privilege roles. Define the isolated profile as a separate deployment architecture with independently scoped runtime/database identities, credentials, and network boundaries; decide whether separate instances and Vault identities are needed before claiming containment. Do not claim that separate schemas alone provide that property.

### Precise owner decisions required

1. Specify the isolated-profile unit and enforceable runtime, database credential, network, secret, and Vault boundaries. Decide if separate DB instances are required.
2. Define exact RLS policies and transaction-local context contract for both profiles, including missing/malformed context failure behavior and pool reset behavior.
3. Define runtime, migrator, restore, exporter, and break-glass role privileges. Ensure the shared-profile runtime role has the owner-accepted limitation and isolated-profile runtime cannot obtain other tenants' identities.
4. Define global/system-row and key-registry access and cross-tenant binding; prohibit broad `tenant_id IS NULL` access.
5. Keep the explicit shared-profile compromise caveat in deployment guidance and security claims. This risk acceptance does not assert that RLS contains compromised runtime SQL.

## 2. Key-registry authority and retirement fencing

### Existing registry model and authority statements

The architecture already describes a UDAS logical key-version registry. `docs/architecture/15_KEY_MANAGEMENT.md` says the UDAS registry is authoritative for logical Active, Verify-only, and Retired status; the external provider is authoritative for physical key existence and enablement; mismatches fail closed. It intends one Active version per purpose/scope, immutable provider/native-version mapping, old versions becoming Verify-only during rotation, and logical retirement committing before best-effort provider disable.

The v2 architecture spec §11.1–11.3 repeats the logical/physical split and requires exact native version association. §9.2 proposes one global physical key per purpose by default but says per-tenant keys may be selected. `docs/security-remediation/v2.1/07_SCHEMA_AND_RLS_CONTRACT.md` proposes normalized `key_scopes` and `key_versions` and identifies two alternatives for binding global keys to tenants: an explicit `tenant_key_version_bindings` table with composite FK, or a reviewed constraint trigger. It explicitly says to choose one before schema freeze.

The implemented M1.1 `KeyVersion` is only an immutable value with ID, purpose, state, provider reference, and native version. M1.1 `KeyProvider` only computes issuance/verification MACs. M1.3 persists that exact value inside the in-memory verifier record. There is no PostgreSQL registry, registry repository, state-refresh operation, epoch, or transaction fence in M1.1–M1.4.

### Verification, issuance, retirement and races

M1.4 authenticates using the exact stored `KeyVersion` snapshot and performs the provider HMAC before its separate use-recording operation. In PostgreSQL, doing only that snapshot check would permit this race:

1. Verification reads an Active/Verify-only key snapshot and calls provider HMAC outside a transaction.
2. Retirement commits logical Retired state.
3. Verification later records use using its stale in-memory key state and returns success.

That violates immediate logical retirement ordering. Similarly, issuance can compute an HMAC for a previously Active version, then commit a credential after rotation/retirement unless issuance revalidates the exact key ID, provider/native version, state, and epoch in its transaction.

The v2.2 proposal adds monotonically increasing registry epochs. It performs provider HMAC outside DB locks, then locks and revalidates the registry row. For issuance, the transaction requires the same Active key ID/epoch/native version. For verification, it requires a state that permits verification and the exact immutable key association. Retirement increments epoch and marks Retired. If retirement commits first, final verification/issuance checks reject stale work; if an operation commits first, that operation may succeed. Provider-side physical disable can remain best-effort only under the proposed logical-authority contract, with fail-closed reconciliation on mismatch.

### Consistent implementation alternatives

| Alternative | Fit with existing documents | Main consequence |
|---|---|---|
| UDAS PostgreSQL registry authoritative for logical status/epoch; provider authoritative for physical existence/enabled state; exact ID/native version retained; final transaction fence | Closest to `architecture/15_KEY_MANAGEMENT.md`, v2 §11, and v2.2 §03/§09. | Requires owner confirmation of DEC-07, schema scope/bindings, epoch, retirement ordering, provider exact-version conformance, and transaction lock order. No key bytes enter PostgreSQL. |
| Provider authoritative for status on each operation, with no UDAS logical-state authority | Listed as a DEC-07 alternative. | Requires a provider API with precise status/version query semantics and adds provider latency/availability. Must reconcile the existing `verify_only` versus `retired` semantics and ensure a final state check participates in the DB commit ordering. Not supported by current `KeyProvider`. |
| Duplicated UDAS/provider state with eventual synchronization | Listed in DEC-07 alternatives but has known inconsistency risk. | A stale state window can accept retired keys or deny valid ones. It does not safely implement immediate logical retirement without a fence and fail-closed reconciliation. Not recommended for M1.5. |
| Per-purpose global physical keys versus per-tenant key scope | Both are described in v2 §9.2 and DEC-04. | Global keys minimize key count but broaden compromise blast radius; per-tenant keys increase provider metadata, ACL, rotation, backup, and registry binding complexity. Per-application keys are not the documented default. |

### Recommendation and explicit owner approvals

**Recommendation:** Use the PostgreSQL UDAS registry as authority for logical key state/epoch and the provider as authority for physical existence/enablement, with no unbounded positive state cache. Keep key ID, purpose, scope, provider reference, native version and epoch immutable or explicitly versioned as appropriate. Do provider HMAC outside row locks, then revalidate exact registry identity/state in the final transaction. Store no key bytes and never infer “latest.” Fail closed on registry/provider mismatch.

This is consistent with architecture documents but remains an owner decision, not an approved implementation contract.

Owner decisions required:

1. DEC-04: select global, per-tenant, or another explicitly bounded key scope and state compromise blast radius.
2. DEC-05/06: select the provider and Mode A/Mode B operation location, exact-version capabilities, and conformance boundary. Current key interface is not a persistent registry API.
3. DEC-07: approve UDAS registry logical authority, provider physical authority, single-active-per-purpose/scope rule, Verify-only semantics, immediate retirement ordering, epoch/fencing semantics, cache policy, and mismatch/reconciliation behavior.
4. Choose and approve global-key-to-tenant binding DDL: binding table or reviewed constraint trigger.
5. Decide whether each tenant runtime can query registry rows for other tenants/global keys directly or whether narrowly scoped functions/roles are required.
6. Resolve the recovery/ledger dependency for retirement durability separately (DEC-09/16); a PostgreSQL registry alone does not prevent restored-backup rollback.

## 3. Conflicting transaction lock orders

### Sources and sequences

The sources specifying key/credential ordering are:

- `docs/security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md`, “Lock order and lifecycle” (§ after verification contract): **credential row → referenced key-version registry row**. It says key retirement must not take key then credential if verification takes credential then key, and recommends retirement lock only the key row.
- `docs/security-remediation/v2.2/03_ISSUANCE_AND_KEY_ROTATION_FENCING.md`, “Lock order and transaction rules”: **key registry row(s), sorted by immutable UUID → credential row(s), sorted by immutable UUID → idempotency row(s), sorted by scoped key → audit/outbox row(s)**.
- `docs/security-remediation/v2.2/09_DATABASE_TRANSACTION_CONTRACTS.md`, “Global order” and “Verification and expiry”: **application auth-state row → key registry row(s) → credential row(s) → idempotency row(s) → audit/outbox rows/local counters**. Verification locks key, then credential. Retirement/rotation locks key only and must not fan out to credentials.

`docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md` §17 (PostgreSQL design and concurrency) says revocation/suspension update the credential row and verification uses that row as lifecycle serialization point; key rotation serializes on the key-purpose/scope registry row. It does not specify a cross-resource key/credential order. It therefore does not resolve the conflict. The M1.5 preflight cites v2.1 and v2.2; this brief makes the conflict explicit.

| Transaction | v2.1 sequence | v2.2 sequence |
|---|---|---|
| Verification after successful provider HMAC | Credential lock → key-version lock → final time/state checks → guarded use/status update → audit/outbox → commit | Key registry lock → credential lock → final time/state checks → guarded use/status update → audit/outbox → commit |
| Issuance candidate finalization | Not fully ordered in this section; key registry consistency is discussed separately | Key registry lock → idempotency claim/lock → credential/verifier insert → audit/outbox → commit |
| Key rotation/retirement | Key-version row lock only; explicitly says do not lock key then credentials when verification is credential then key | Key registry row lock only; rotation never locks credential rows; audit/outbox → commit |
| Suspension/revocation/expiry/use | Credential row is the serialization point; no key row required for these operations | Credential row(s) in global order; no key row required for lifecycle-only operations |

### Deadlock and race analysis

If the v2.1 verification order is used while any rotation/retirement or other transaction takes key then credential, a cycle is possible: verification holds credential and waits for key; key transition holds key and waits for credential. The v2.1 document attempts to avoid that by requiring retirement to lock only the key row and not fan out. Under that restricted behavior, verification credential→key and retirement key-only do not themselves create a two-row cycle, but their wait/commit semantics still need consistent definition.

If different M1.5 code paths mix v2.1 and v2.2 orders, verification-like transactions can deadlock directly. More seriously, if one path checks key state before acquiring the final key serialization lock, retirement can commit after the stale check but before use commit, allowing success after retirement. For issuance, stale Active state can similarly commit an exact-version verifier after key transition unless state/epoch is checked under the serialization lock.

### Recommendation (not approved)

**Recommend the v2.2 global order:** application auth-state (when applicable) → key registry UUID(s), sorted → credential UUID(s), sorted → idempotency key(s) → audit/outbox. Rotation/retirement takes only the key registry lock and never fans out to credential locks. Credential-only transitions lock only credential rows. All provider calls remain outside DB locks. This order is coherent across v2.2 issuance/key-fencing and transaction-contract documents and makes stale-key verification/issuance fencing explicit. With retirement not taking credential locks, the ordinary retirement-versus-verification race serializes on the key row; revocation/suspension-versus-verification serializes on the credential row.

Before adopting it, the owner/architecture authority should explicitly reconcile and supersede the v2.1 credential→key sequence in the normative source set. Then run real PostgreSQL lock-barrier tests for verification vs retirement, verification vs revocation/suspension, issuance vs rotation/retirement, both outcomes of each serialization order, transaction rollback, and bounded retry/deadlock behavior. This recommendation is not an approved architecture change.

## 4. PostgreSQL environment readiness

### Observed environment

- OS: Zorin OS 17.3 (`ID_LIKE=ubuntu debian`, Ubuntu Jammy base).
- Python: `3.14.3`.
- Docker CLI is present at `/usr/bin/docker`, but the current user cannot connect to `/var/run/docker.sock` (`permission denied` from `docker info`). Container commands below require an already authorized Docker daemon/context; they were not retried with privilege escalation.
- `psql`, `pg_isready`, `postgres`, and `initdb` were not found.
- Python modules `psycopg`, `psycopg2`, and `pytest` were absent at preflight. The existing project tests use standard-library `unittest`, so pytest is not a prerequisite unless the test design deliberately changes.
- No project PostgreSQL driver, migration runner, or migration convention is declared.

### Suggested commands (not run)

If an authorized Docker daemon/context is made available, the Docker CLI can run a disposable PostgreSQL 16 test container without installing PostgreSQL system packages or changing host DB configuration:

```bash
docker run --name udas-pg16-m15 \
  --env POSTGRES_USER=udas_test \
  --env POSTGRES_PASSWORD=udas_test_local_only \
  --env POSTGRES_DB=udas_test \
  --publish 127.0.0.1:5432:5432 \
  --detach postgres:16

docker exec udas-pg16-m15 pg_isready -U udas_test -d udas_test
docker exec udas-pg16-m15 psql -U udas_test -d udas_test -c 'SELECT version();'
```

The repository uses unittest, which is already included in Python. A project-local virtual environment can supply psycopg 3 without modifying system Python:

```bash
python3 -m venv .venv-m15
. .venv-m15/bin/activate
python -m pip install --upgrade pip
python -m pip install 'psycopg[binary]'
python -c 'import psycopg; print(psycopg.__version__)'
```

After a migration and integration-test harness exist, a connection smoke test can be run with:

```bash
export UDAS_TEST_DATABASE_URL='postgresql://udas_test:udas_test_local_only@127.0.0.1:5432/udas_test'
python -c 'import os, psycopg; c=psycopg.connect(os.environ["UDAS_TEST_DATABASE_URL"]); print(c.execute("SELECT current_database(), current_user").fetchone()); c.close()'
```

To stop and remove the disposable container after test work:

```bash
docker rm --force udas-pg16-m15
```

These commands are installation/setup guidance only. They were not run; no package, image, container, or system configuration was changed. In the observed session, the container commands cannot currently connect to Docker because of the socket permission failure. `postgres:16` pins the PostgreSQL major, not a minor image digest. A reproducible CI/deployment test environment should pin a reviewed image digest and record the actual PostgreSQL minor version. The final integration suite must additionally create/use separate migrator and non-owner runtime roles to test RLS and grants; the simple bootstrap user above is not evidence of runtime-role isolation.

## 5. Final decision summary

| Blocker | Exact sources | Existing approved decisions | Unresolved decisions | Recommended resolution | Explicit owner approval? | Dependencies before M1.5 |
|---|---|---|---|---|---|---|
| DEC-08 tenant isolation | `architecture/14_MULTI_TENANCY.md` §1; `architecture/12_DATABASE_ARCHITECTURE.md` §§2–3; v2.1 `02_THREAT_MODEL_AND_TENANT_ISOLATION.md`; v2.1 `07_SCHEMA_AND_RLS_CONTRACT.md`; owner dossier DEC-08; v2.2 owner register DEC-08; owner decision supplied 2026-12-25 | ADR-002 self-hosted/PostgreSQL direction; ADR-006 modular monolith. Owner-approved: both shared and isolated profiles; explicit shared-profile Level 2 risk acceptance. RLS/predicates remain defense-in-depth, not a compromised-runtime boundary. | Exact isolated boundary, role/credential separation, global/key access, RLS policy and tenant context contract, role privileges. | Implement shared profile within the accepted limitation and specify a genuinely separated isolated profile before making containment claims. | **Profile direction/risk acceptance approved.** Implementation details remain open; ADR statuses unchanged. | Specify RLS/context and role grants, isolated-profile boundaries, global/key access; test cross-tenant predicates/FKs/RLS and role separation. |
| Key registry authority/fence | `architecture/15_KEY_MANAGEMENT.md` §§1–3; v2 §9.2 and §11; ADR-005; ADR-016; owner dossier DEC-04–07; v2.1 `07_SCHEMA_AND_RLS_CONTRACT.md` key scope; v2.2 `03_ISSUANCE_AND_KEY_ROTATION_FENCING.md` | ADR-005 approves key isolation/Level 2 boundary conditionally; M1.1 exact recorded-version MAC contract and purpose separation exist. | Scope, provider/mode, registry authority, epoch/fence semantics, global binding DDL, provider mismatch/cache semantics, recovery dependency. | UDAS PostgreSQL registry authoritative for logical state/epoch; provider authoritative for physical state; exact-version operations and post-MAC registry fence; fail closed. | **At 2026-12-25: DEC-04/05/06/07 unresolved/Proposed. Later 2026-12-26: directions selected in M1.5 docs 10–13; pinned Vault conformance, schema/roles/RLS/gates, and evidence still open.** | Key scope/provider choices; registry DDL and binding; lock order; key-state integration interface; provider exact-version conformance; recovery decision as applicable. |
| Lock-order conflict | v2.1 `04_DATABASE_CONCURRENCY_SPEC.md` “Lock order and lifecycle”; v2.2 `03_ISSUANCE_AND_KEY_ROTATION_FENCING.md` “Lock order and transaction rules”; v2.2 `09_DATABASE_TRANSACTION_CONTRACTS.md` “Global order” and “Verification and expiry”; architecture v2 lifecycle/verification §17 | Existing credential-row serialization rule for verification/revocation/suspension; no ADR approves either conflicting cross-resource order. | Normative order for operations touching key and credential; retirement and issuance ordering; acceptance semantics of operation commit vs retirement commit. | Recommend v2.2 key→credential→idempotency→audit/outbox, with key transition never fanning out to credential rows; reconcile v2.1 text explicitly. | **Owner/architecture reconciliation required.** ADR-017 is Proposed and this choice changes its implementation contract. | Resolve one canonical order; implement common transaction helpers; test every lock race on actual PostgreSQL. |
| PostgreSQL readiness | M1.5 preflight §3; `architecture/12_DATABASE_ARCHITECTURE.md` PostgreSQL 16+; `architecture/18_TESTING_STRATEGY.md`; v2.2 `09_DATABASE_TRANSACTION_CONTRACTS.md` test evidence | PostgreSQL is the documented authoritative DB direction (ADR-002 approved; ADR-018 proposed on consistency/outbox details). | Driver/migration tooling dependency and tested DB minor/digest; operational server/container provisioning. | Use isolated psycopg 3 dependency and a pinned PostgreSQL 16 test service; keep unittest unless a separate decision justifies a different runner. | **No owner security choice is inherently required for a local test driver.** Project dependency/tooling conventions should be agreed by maintainers; owner approval needed only if deployment architecture/operational requirements change. | Install/setup in a project venv/container; establish a real PostgreSQL 16+ instance; create restricted migrator/runtime roles; run schema, RLS, migration and multi-connection concurrency tests. |

### M1.5 implementation entry gate

DEC-08's deployment-profile direction and shared-risk acceptance are now recorded as approved. Do not begin the blocked schema/repository work until its remaining exact RLS/context, role, global/key access, and isolated-boundary details are specified; DEC-04/05/06/07 settle key scope/provider/registry authority and retirement fencing; and the v2.1/v2.2 lock-order conflict is reconciled in the normative source. Confirm the audit/outbox mutation contract and selected migration/driver/test environment as separate implementation dependencies. The PostgreSQL setup commands above have not been run and do not satisfy integration-test evidence.

No source, schema, migration, ADR status, or existing implementation report was modified by this brief. No finding is marked VERIFIED or ACCEPTED_RISK.
