# UDAS M1.5 — DEC-08 Database Security Contract

**Decision date:** 2026-12-26  
**Status:** Finalized at the logical architecture-contract level for the owner-selected DEC-08 direction. It specifies the shared and isolated database security profiles, tenant-context contract, RLS/relationship rules, and database identity separation. It is **not** executable DDL, an approved migration, deployed infrastructure, Vault integration, or test evidence. ADR statuses are unchanged; no finding is marked VERIFIED or ACCEPTED_RISK; no production-readiness claim is made.

**Related records:** [Owner decision record](07_RECOVERY_DECISION_RECORD.md) (DEC-08 direction and shared-level limitation, 2026-12-25), [M1.5 Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md) (DEC-09/16 and lock order), [logical recovery/IRA/gate protocol](17_RECOVERY_DATABASE_CONTRACT.md), [failure matrix/proposed tests](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), [backup/WAL/restore contract](19_BACKUP_WAL_RESTORE_CONTRACT.md), [DEC-04 Key Scope](10_DEC04_KEY_SCOPE_DECISION.md), [DEC-05 provider](11_DEC05_PROVIDER_DECISION.md), [DEC-06 operation mode](12_DEC06_OPERATION_MODE_DECISION.md), [DEC-07 registry authority](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), [consistency report](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md), and the companion [DEC-08 Threat Model and Validation Matrix](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md).

**Hard security statement (retained from the owner direction):** In the shared profile, application authorization, explicit tenant predicates, tenant-qualified relationships, forced RLS, and transaction-local tenant context are defense-in-depth against application defects. They **do not** isolate tenants against arbitrary SQL executed under a compromised shared runtime/database identity. That identity can set `app.current_tenant_id` and query within its granted table/RPC surface. RLS is not a cryptographic or process-isolation boundary.

## 1. Decision summary

1. UDAS supports **shared** and **isolated** deployment profiles. Both use the same logical schema, key-scope, registry, recovery, and verification contracts; they differ in the runtime/database/secret trust boundaries.
2. The shared profile uses one shared application runtime and one non-owner, non-`BYPASSRLS`, non-superuser runtime database identity per database, with forced RLS on every tenant-owned table and transaction-local tenant context.
3. The isolated profile is a **per-tenant deployment cell**: a tenant-specific UDAS runtime deployment, a dedicated tenant PostgreSQL database (a physical server per tenant is not required), a tenant-only database login role, tenant-scoped runtime/control credentials, and tenant-scoped Vault authorization. Shared cluster/host/operator infrastructure remains a shared trust domain unless separately separated; no stronger isolation is claimed until implemented and tested.
4. Tenant identity is established only from authenticated application/admin/control-plane state stored in authoritative records. Request headers, query parameters, bodies, bearer-token claims, and token metadata never establish or override tenant context.
5. Global/system-owned JSON/table records are isolated from ordinary tenant tables/roles in a separate system schema. A broad `tenant_id IS NULL` RLS policy is forbidden. Tenant-owned tables require non-null tenant ownership keys.
6. Database identities are separated: shared/isolated runtime, tenant control plane, system-key controller, schema migration, recovery/restore, audit export, system administration, and break-glass. No identity combines migration, runtime, and break-glass, and no runtime identity owns tenant tables, has `BYPASSRLS`/`SUPERUSER`, or administers global/system keys.
7. DEC-04 scope/purpose, DEC-05/06 Vault profile/mode, DEC-07 logical registry/epoch/fencing, and DEC-09/16 recovery/gate/lock-order contracts are preserved unchanged. Gate checks are part of every authorization-relevant transaction. **Later logical contract update (2026-12-26):** the exact IRA event/checkpoint protocol, pending-deny gate ownership/scope/lifecycle/locks, six-stage transition rules, failure matrix/proposed tests, and backup/WAL/restore/operational contract are finalized in [17_RECOVERY_DATABASE_CONTRACT.md](17_RECOVERY_DATABASE_CONTRACT.md), [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19_BACKUP_WAL_RESTORE_CONTRACT.md](19_BACKUP_WAL_RESTORE_CONTRACT.md); exact executable gate/schema/procedures, real IRA deployment/custody, tooling/environments, numeric values, and test evidence remain open/unexecuted.
8. This contract is precise enough to begin schema/role/policy design and draft executable DDL for review. Executable DDL/migrations remain blocked on the remaining items in §9 and [08_M1.5_REMAINING_BLOCKERS.md](08_M1.5_REMAINING_BLOCKERS.md), and every security property in this document is **proposed and untested** until the tests in doc 16 are executed on real PostgreSQL and reviewed.

## 2. Shared profile trust boundary

### 2.1 Inside the shared trust domain

The shared profile deliberately places these capabilities in one compromise domain:

- All application data-plane and tenant control logic in one shared runtime deployment.
- One runtime database login role (and any tenant control-plane role whose credentials are co-resident in the same deployment/config). A compromise of the process or its runtime credential is within the shared compromise domain.
- The tenant context GUC set by that runtime. Any SQL under the runtime role can change it for its own transaction.
- The runtime's permitted Vault HMAC identity/capability. A compromised runtime can use its permitted HMAC endpoints as an oracle and forge HTTP responses, as already recorded in the Level 2 threat model.

### 2.2 What the shared profile still contains (defense-in-depth, proposed)

Subject to correct schema/policies/grants and tests, the shared profile reduces:

- **Ordinary application defects:** omitted tenant predicates, mistaken UUID lookups, cross-tenant foreign-key references, and wrong-tenant writes are rejected by forced RLS and tenant-qualified constraints.
- **Accidental privilege sprawl:** runtime cannot own tables, alter schema/policies, disable RLS, read global/system key metadata, or mutate key lifecycle/epoch fields.
- **Pool context bugs:** transaction-local context and mandatory reset prevent a previous tenant context from authorizing a later query in normal operation; reset failure rejects/destroys the connection.

These are not guarantees against arbitrary SQL under a compromised shared runtime role. A malicious runtime-equivalent connection can issue `set_config('app.current_tenant_id', '<other tenant>', true)` and then use its granted DML/RPC privileges against other tenant rows. Tests must demonstrate this limitation rather than describe it as a pass for tenant isolation.

### 2.3 Outside the shared isolation boundary

Shared-profile protections do not contain:

- Arbitrary SQL/process control under the shared runtime identity or credential.
- Compromise of the schema migration/owner role, database system administrator/superuser, infrastructure host, container orchestrator, shared backup/restore operator, or Vault operator.
- A compromised runtime's ability to invoke permitted Vault operations and forge authentication responses.
- PostgreSQL backup rollback or deletion outside the separate DEC-09/16 recovery protocol.

## 3. Tenant context contract (shared and isolated)

### 3.1 Establishment

1. Authenticate the caller against authoritative data:
   - **Application/API caller:** resolve the application credential by its globally unique `app_key_id`/credential identifier using the reviewed pre-auth lookup path in §3.4; verify the application credential secret/verifier under the existing M1.3/ADR-019 contract; derive immutable `tenant_id` and `application_id` from the winning `application_credentials` + `applications` rows. An issued bearer token is parsed and verified only after application/context binding; token fields are claims to validate, never the source of database authorization.
   - **Admin/control-plane caller:** resolve the authenticated admin session/principal from the stored admin identity and session record (DEC-13/14 owns exact authentication factors); derive its immutable tenant scope, or privileged system scope only for a separately authorized system path.
   - **Internal recovery/system service:** authenticate the dedicated service identity and activate the reviewed recovery/system path; never use the tenant runtime role/credential.
2. The server compares the authenticated principal's tenant binding with any caller-supplied tenant/application parameter. Caller-supplied values may only select within the authenticated binding; a mismatch is rejected before any query. They never establish context.
3. After a successful authentication lookup, the connection's transaction begins and the server calls the transaction-local setter with the canonical lowercase UUID string derived from the authoritative record: `SELECT set_config('app.current_tenant_id', $1, true)`. Application context may likewise be carried in a transaction-local GUC for convenience, but RLS is tenant-scoped and application authorization uses explicit stored application identity/predicates.
4. A single transaction has **one** tenant context. No tenant switch is allowed in the same transaction, including under `SAVEPOINT`. Nested service calls must assert the existing context matches their authenticated principal and must not re-set or change it.
5. The context setter (application database wrapper, not untrusted SQL) must:
   - require an open, read-write transaction started by the authenticated unit-of-work;
   - reject missing/malformed authenticated tenant IDs;
   - verify the context is absent before setting it; if context is already set to the same tenant in the same unit-of-work, treat the operation as nested and do not re-set; if set to another tenant, abort the transaction and reject;
   - never issue `SET`, `SET SESSION`, or `set_config(..., false)` session-level state;
   - bind the value as a parameter, never interpolate SQL text.

### 3.2 Reading and fail-closed behavior

RLS policies use a reviewed stable helper/expression equivalent to:

- read `current_setting('app.current_tenant_id', true)`;
- accept only the canonical 36-character lowercase UUID representation;
- return SQL `NULL` for missing/empty/malformed/non-canonical context, without broadening access;
- compare against the table's tenant owner key (`tenant_id` for tenant-owned rows, or `id` for the `tenants` row).

Failure behavior:

| Situation | Required behavior |
|---|---|
| Missing context (unset/empty after transaction start) | Context helper returns `NULL`; tenant rows are invisible and INSERT/UPDATE `WITH CHECK` fails. No ordinary table access and no fallback to any tenant/global row. |
| Malformed or non-canonical context | Context helper returns `NULL` (or the DB raises an invalid-input error before policy evaluation); query/statement fails closed without returning rows or committing writes. Wrapper also rejects before query. |
| Context stale at connection checkout (non-null before a new transaction's setter) | Reject the checkout, roll back, destroy/return connection to quarantine, surface operational error; never reuse with stale context. |
| Context mismatches authenticated principal (e.g., principal tenant A vs context B) | Reject before query/commit. Do not silently overwrite inside an active transaction; roll back, discard the connection, and require a fresh transaction/authentication decision. |
| Context changed by nested call/savepoint | Different tenant change is prohibited and fails; a savepoint rollback that removes context leaves subsequent queries with missing context, which fail closed. |
| Direct ordinary SQL without context | Same as missing context; no rows/writes. |
| Runtime uses session-level `SET`/`set_config(..., false)` | Prohibited by wrapper contract; tests must confirm pool reset/quarantine catches any leakage. DB privileges do not prevent a compromised runtime role from calling `set_config`, which is the accepted shared-profile limitation. |

### 3.3 Nested transactions and savepoints

- Establish context once in the outermost transaction after authentication.
- Nested calls use the same context; they cannot establish a new tenant context.
- `SAVEPOINT` does not grant a new tenant scope. If a savepoint was created before context was set and is rolled back, the context disappears; the wrapper must detect that and abort the outer operation rather than continuing or silently re-setting under different authorization. If context was set before a savepoint, rolling back the savepoint preserves that outer context as PostgreSQL transaction-local state; tests must verify both directions on the pinned PostgreSQL release.
- No tenant switch, `SET ROLE`, or `SET SESSION AUTHORIZATION` is allowed inside request transactions.

### 3.4 Pre-authentication lookup exception

Establishing the first authenticated tenant binding normally occurs before a tenant RLS context exists. The only permitted bypass-like read path is an explicitly enumerated, reviewed **pre-authentication resolver**, not a general privileged query path:

- It is a narrowly scoped `SECURITY DEFINER` function/procedure (or equally strong controlled mechanism) owned by a dedicated NOLOGIN role that is not superuser and has no `BYPASSRLS`. It is not the table owner and not granted to `PUBLIC`.
- Only the runtime/control login role(s) receive `EXECUTE`; the function uses schema-qualified names and a fixed `search_path` (e.g., `pg_catalog, udas`), has no dynamic SQL, and accepts only a canonical globally unique credential identifier plus provided secret/auth material. It cannot accept a tenant identifier as authority or return arbitrary rows.
- It returns only the minimal authentication record needed (tenant ID, application ID/status, credential status/expiry, verifier/key reference, non-secret auth state) after exact lookup; it never returns other tenants or bulk/list results, and logs/errors are sanitized with no secrets.
- Application credential identifiers used by the resolver must resolve uniquely across the database (`app_key_id`/equivalent globally unique), or the resolver must reject ambiguity. It must not use caller-supplied tenant hints to resolve a collision.
- Its dedicated function-owner RLS policy/grant is limited to the authentication relations/columns it needs; it cannot read credentials, keys, audit, or other tenant data beyond the lookup. Direct runtime table/query access remains subject to normal RLS.
- The lookup is subject to pre-auth rate limiting and uniform auth failures. Any exception to this allowlist requires security review and catalog test.

If a pre-auth lookup cannot be implemented within these limits for a route, that route is blocked until a reviewed design exists; it may not silently use table-owner/superuser access.

### 3.5 Connection pools

- Every request/operation uses a short transaction; begin transaction, establish authenticated context transaction-locally, execute only within that transaction, then commit or roll back before returning the connection.
- No session-level tenant setting is allowed. Context must never be stored only in process/task globals; pool checkout is where it is validated.
- On return, pool wrapper guarantees no transaction remains open, issues the equivalent of `ROLLBACK; DISCARD ALL` (or a pinned transaction-pooling proxy's verified reset), and verifies the tenant GUC is absent/cleared before a connection is handed out again. `DISCARD ALL` must run outside a transaction per PostgreSQL rules; wrapper sequencing and failure handling are tested.
- If reset/discard fails, or if a stale context is observed at checkout, the connection is destroyed/quarantined and the request gets a sanitized operational failure. It is never cleared by overwriting with a new tenant in the same checkout.
- In the isolated profile, pools are per tenant cell; a pool must never be shared across tenants or configured with another cell's credentials. In the shared profile, a shared pool is permitted only with the transaction-local/reset contract.
- Timeouts (`statement_timeout`, `lock_timeout`, `idle_in_transaction_session_timeout`) are configured so an abandoned transaction cannot retain context/row locks indefinitely; exact production values remain deployment configuration.

## 4. Forced RLS and policy contract

### 4.1 Coverage and default deny

- Every M1 relation containing tenant-owned rows has `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`. This includes partitions and inherited child relations; RLS must be enabled/forced on each partition as applicable, and access must not bypass a disabled parent/child.
- Required tenant-owned M1 relations:
  - `tenants` (special ownership key `id`);
  - `administrators` (tenant-scoped admin identities; platform/system identities are separate system-schema records);
  - `applications`, `application_credentials`, `issuance_idempotency_records`;
  - `token_policies`, `policy_versions`;
  - `credentials`, `credential_verifiers`, `revocations`, and any M1 `verification_attempts` relation if implemented;
  - tenant/application-scoped key registry/scope/binding rows (`encryption_key_versions` or its normalized replacement, key-scope/binding relations, and tenant-scoped transition-gate rows);
  - `audit_events`, `audit_outbox` (immutable payload separated from mutable delivery metadata where needed);
  - `rate_limit_buckets` if present in the tenant database; if exposed only through the dedicated limiter role/functions (v2.2 §04), those functions/relations retain tenant-scoped RLS and no application-table access for the limiter.
  - Any future tenant-owned table must be added to the schema inventory and RLS/grant test suite before use; the list is not an allowlist that permits unlisted tenant tables.
- Default is deny: no policy means no rows/commands for a role. Policies are role-targeted (`TO` explicit roles) and are not created for `PUBLIC` across tenant data. Restrictive policies may be added; a permissive policy cannot broaden beyond the tenant predicate.
- Global/system relations (system key registry metadata/scopes/bindings, platform administrators, system audit/gates, system configuration) live in a separate `udas_system` schema/relations with no `USAGE`/table privileges for ordinary tenant runtime/control roles. They have their own forced-RLS policy for dedicated system/recovery roles. They are never exposed by a nullable-tenant policy on a tenant table.

### 4.2 Command policies

For each tenant-owned table, the policy shape is:

- **SELECT:** `USING` requires the tenant ownership key to equal the validated transaction-local tenant UUID. No row with a different tenant or `tenant_id IS NULL` is visible.
- **INSERT:** `WITH CHECK` requires the row's tenant ownership key to equal the current tenant UUID and all tenant-qualified relationships to be valid. The tenant key and immutable ownership/application columns are not runtime-updatable.
- **UPDATE:** `USING` and `WITH CHECK` both require the row's current and resulting tenant ownership key to equal the current tenant UUID. The ownership key/application key cannot change under any tenant role. Only columns granted for the specific operation may be updated; immutable columns are further protected by constraints/triggers/role grants.
- **DELETE:** no ordinary tenant runtime/control DELETE policy or privilege exists on M1 credential, key-registry, audit, outbox, revocation, tenant, or admin records. Operational cleanup (for example expiry-bucket cleanup) is performed through a reviewed bounded routine/system process; it remains tenant-scoped or system-scope as designed and audited, never by a broad runtime DELETE. Rows requiring retention are not deleted.
- For role-specific exceptions, policies are additive only for that named role and limited to that role's tables (for example exporter audit/outbox reads; recovery-only maintenance policies/functions). They must be listed in the policy inventory and tested negatively for all other roles.

### 4.3 Special tables and values

- **`tenants`:** row owner is `id`; a tenant runtime sees only its own tenant row. Tenant creation/disable/reactivation is system/control-path activity with recovery gates as applicable, not ordinary tenant runtime mutation. Platform tenant-wide administration is a system role unless a tenant-scoped admin is explicitly authorized.
- **`administrators`:** tenant administrators carry non-null `tenant_id` and are tenant-qualified. Platform administrators/system identities are in the system schema, not rows with `tenant_id IS NULL` exposed to tenant policies.
- **Tenant-scoped vs application-scoped key registry rows:** tenant key rows have non-null `tenant_id` and no application; application-scoped rows have non-null `tenant_id` + `application_id` with a tenant-qualified FK to `applications`. Ordinary tenant runtime/control sees only its authenticated tenant's rows through RLS. Application-ID matching and purpose restrictions are enforced by constraints and queries. System/global rows are in the separate system schema, not visible through tenant policies.
- **`tenant_id IS NULL`:** forbidden in ordinary tenant-owned tables. If any implementation retains a shared physical table with nullable scope columns, policies must explicitly require `tenant_id IS NOT NULL` and tenant equality; no `OR tenant_id IS NULL`, `COALESCE`, `IS DISTINCT FROM` null-accepting branch, or broad system policy is permitted for tenant identities. The default schema design isolates system records in separate relations/schema.
- **Immutable audit/outbox:** `audit_events` and immutable event payload columns are `SELECT`/`INSERT` for tenant runtime/control (read own tenant if API allows), never `UPDATE`/`DELETE`. If delivery metadata shares an outbox table, mutable delivery columns are separated by table or column grants and only exporter/controlled role may update them; immutable payload cannot be changed. System audit events use system schema/role policy.
- **Gates:** tenant-scoped pending-deny gates follow RLS and are visible to authorization paths only as needed to deny; runtime cannot clear/fabricate gate outcomes. A gate check is mandatory under the target serialization lock, not optional SQL that a runtime can omit. Exact gate representation is DEC-09/16 work; its privileges must prevent runtime bypass.

### 4.4 Views, functions, triggers, and RLS bypass

- All views exposed to tenant roles use `security_invoker = true` (pinned PostgreSQL 15+/16+) so base-table RLS and privileges apply as the invoker. Views not marked invoker are not granted to tenant roles. No view may be owned by a superuser/BYPASSRLS owner used to hide cross-tenant data.
- New relations (views, partitioned tables, materialized views, sequences) receive explicit grant/policy review. Tenant data materialized views or temporary cross-tenant caches are prohibited unless separately designed and tested. Sequences used by tenant roles follow the same schema/role scope; identity/UUID keys avoid cross-tenant sequence leakage.
- `SECURITY DEFINER` functions/procedures are prohibited unless on a reviewed allowlist (pre-auth resolver and bounded administrative/limiter/recovery operations). Each allowlisted function:
  - is owned by a dedicated NOLOGIN owner role that is not superuser and has no `BYPASSRLS` unless a specific approved justification exists (default none);
  - sets a fixed safe `search_path`, uses schema-qualified objects, avoids dynamic SQL, validates all inputs, and returns only the minimum fields;
  - revokes `EXECUTE` from `PUBLIC`; only named service/control roles receive it;
  - does not accept caller-supplied tenant identity as authorization and does not bypass the normal tenant predicate for routine operations;
  - performs the same authorization/transition/gate checks as the non-definer path and cannot mutate key registry lifecycle/epoch or credential state outside authorized rules.
- Trigger functions default to invoker rights; security-definer triggers require separate review. Trigger/constraint functions are owned by the migration/owner role and cannot be created/disabled by runtime. They enforce immutability, state transitions, and tenant-qualified scope checks, and must not rely on mutable session settings for authorization beyond validated tenant context.
- `BYPASSRLS` is withheld from all runtime/control/tenant roles. Only dedicated system administration and, if strictly required, approved recovery/break-glass capabilities may hold it as documented in §5. Table owners are subject to forced RLS for DML; ownership does not grant a silent runtime exception.

## 5. Database identities and privilege separation

Canonical logical role names are specified below; exact login names and credential provisioning are deployment/migration details. Group/owner roles are NOLOGIN; service login roles are narrowly scoped and must not be combined. No password/secret is stored in the repository or application database.

| Identity | Login / lifecycle | Ownership & DDL | Table/schema privileges and RLS | Key-registry permissions | Credential-lifecycle permissions | Global/system access |
|---|---|---|---|---|---|---|
| **Shared runtime** (`udas_runtime`) | Service login; short-lived/rotated DB credential; shared data-plane deployment. | No table/schema ownership; no CREATE/ALTER/DROP/GRANT; no policy/trigger/function DDL. | `USAGE` on application schema only. RLS enforced (no `SUPERUSER`, no `BYPASSRLS`, not owner). SELECT tenant rows; INSERT/UPDATE only for issuance/verification DML and append-only audit/outbox inserts within tenant context; no DELETE on protected tables; audit UPDATE/DELETE denied. Uses controlled pre-auth resolver and tenant-qualified predicates. | SELECT tenant/application-scoped registry metadata under RLS and acquire row-share revalidation locks (e.g., `SELECT ... FOR SHARE`) under DEC-07; no INSERT/UPDATE/DELETE on registry, scope, mapping, epoch, state, or gates; no lifecycle procedures. | May create credential/verifier/idempotency records at issuance and perform guarded use/consume update at verification. No revoke/suspend/reactivate, app-credential rotation, policy mutation, key lifecycle, or bulk admin mutation (tenant control-plane role owns those routes). | No `USAGE`/privileges on `udas_system`; no global/system key metadata or lifecycle; no global fallback. |
| **Isolated-profile runtime** (`udas_runtime_<tenant>`) | Tenant-cell service login; credential valid only for that tenant database/role; not present in other cells. | Same prohibitions as shared runtime; no ownership/DDL. | Same least table/RPC grants and forced RLS as shared runtime, but database contains only that tenant's data and the role has CONNECT only to that database. No other tenant credentials/pools. | Same read/row-share registry permissions in its tenant database only; no system schema/global keys. | Same issuance/verification permissions only within its tenant cell. | None; system/global keys are not provisioned in the tenant database or Vault policy. |
| **Tenant control plane** (`udas_control_tenant` / `udas_control_<tenant>`) *(required companion identity)* | Internal control-plane service login; not the runtime login; in isolated profile its credential is not accessible to the data-plane runtime process. | No ownership/DDL. | RLS enforced in authenticated tenant context; can insert/update tenant applications, policies, tenant admin/credential metadata, and credential revoke/suspend/reactivate paths within tenant; append audit/outbox; no audit payload update/delete; no cross-tenant queries. | Can request tenant/application-scoped key lifecycle transitions only through controlled procedures, with expected state/epoch and recovery gates; cannot directly rewrite immutable key ID/purpose/scope/provider mapping/epoch or system/global keys. | Authorized tenant credential lifecycle mutations (issuance admin, revoke, suspend, reactivate, app credential replacement) through guarded paths and audit/outbox/gates. | None for global/system keys. |
| **System-key controller** (`udas_system_controller`) *(required system identity)* | Restricted control-plane/internal login; separate credential/secret; not tenant runtime/control. | No ownership/DDL; no tenant table access. | `USAGE` on `udas_system`; forced RLS system-role policies; can read/system key metadata and execute controlled global/system key registration/lifecycle procedures; no runtime answer path, no credential/auth table access. | Global/system scope registration/metadata/lifecycle only via reviewed procedures satisfying DEC-07 immutable mapping, unique-active, epoch, transition gates/recovery; never creates global tenant-auth keys or binds tenant credentials. | No tenant credential lifecycle mutation. | Authorized global/system key metadata/lifecycle only; no raw key material (Vault owns physical key); no silent tenant access. |
| **Schema migration** (`udas_migrator`) | Deployment-only login/owner; separate short-lived credential; must not be present in runtime config/process; disabled outside migration window. | Owns application/system schemas, tables, sequences, functions, triggers, and policies; CREATE/ALTER/DROP/GRANT and RLS/policy changes. Highest schema authority; can disable controls if misused. | DDL and controlled migration/backfill only; DML/backfill under explicit tenant context or reviewed migration procedures; no application runtime grants to migrator. | Creates/migrates registry objects/procedures; does not act as routine key lifecycle operator. | DDL only, not routine credential-lifecycle actor; direct data repair is a privileged migration event with approval/audit. | Can create/migrate system schema objects but holds no Vault runtime/HMAC identity and no raw keys. |
| **Recovery/restore** (`udas_recovery` plus physical restore operator) | SQL recovery login enabled only in maintenance/isolation under dual authorization; physical restore identity/backup credential separate from runtime, migration, and ordinary operators. | No DDL/ownership for SQL recovery role (migrations use migrator). Physical restore operator restores cluster/files and is outside SQL RLS. | SQL recovery role: no `BYPASSRLS`; uses reviewed recovery-only policies/functions or explicit per-tenant context within its recovery scope; disabled for normal traffic. Can verify/replay authorized critical events, reconcile rows/gates, append recovery audit, and check invariants. Physical restore operator can read/restore all data in its backup/cluster scope. | Read/reconcile registry metadata and replay authorized key activation/retirement/rotation/epoch transitions through recovery procedures; no raw keys; no ordinary key administration. | Replay authorized recoveries/revocations/suspensions/consumption and repair inconsistent state only under recovery protocol/sign-off; no arbitrary normal-operation mutation. | May read system metadata needed for reconciliation under recovery policy; global/system lifecycle changes require system-key controller/authorized recovery procedure, not unrestricted recovery DML. |
| **Audit/export** (`udas_exporter`) | Service login for ordinary async audit export; separate credential; distinct from independent recovery authority (IRA). | No ownership/DDL. | SELECT on audit event/immutable outbox payload and UPDATE only on mutable delivery metadata columns/table for its tenant/export scope; dedicated exporter RLS policy on audit/outbox only. No access to credentials, secrets, verifiers, apps, policies, keys, idempotency, or tenant identity tables. No DELETE/UPDATE immutable payload. | None on tenant registry or system key registry (unless a future audited export contract explicitly covers key audit events, still metadata only). | None. | No global/system key access; may read explicitly authorized system audit events only if separate policy/allowlist exists. |
| **System administration** (`udas_sysadmin`, cluster/DBA) | Dedicated infrastructure/DBA login, never app runtime; strong authentication, restricted network, audited sessions; separate from migrator/break-glass. | May administer cluster/extensions/roles/configuration; typically `SUPERUSER`/ownership/`BYPASSRLS` as required for cluster operations, documented as high privilege. | Can alter roles/policies/schemas and read/mutate all database data, bypassing RLS; this is outside tenant isolation. Must not run normal app requests. | Physically able to modify registry/credentials; routine key administration is prohibited by procedure and should use controlled change workflow; compromise is high impact. | Physically able, prohibited for routine lifecycle; recovery/incident actions require break-glass authorization/tooling. | Physical access to all system/global records; no raw key material in PG/Vault storage; cannot derive raw Vault key material. |
| **Break-glass** (`udas_breakglass`) | Emergency-only sealed credential; normally disabled/no standing login; time-bound activation with two distinct authorized approvers, incident reference, independent alert/audit, and post-use rotation/review. | No routine ownership; may be granted temporary emergency role membership/capability only for approved commands. | May be granted temporary elevated read/write or RLS-bypassing capability when strictly necessary; grant expires and is audited. Must not bypass registry immutability, recovery gate evidence, or restore sign-off. Separate credential from sysadmin/migrator/runtime. | Emergency key lifecycle only under authorized incident/recovery protocol and gate rules; never a silent routine path. | Emergency revoke/suspend/disable under approved incident procedure with audit; no routine management. | Highest emergency access; use is outside normal tenant boundary and monitored; no claim it resists a host/DB root compromise. |

Additional constraints:

- `udas_runtime`/`udas_runtime_<tenant>` must not have role membership in `udas_migrator`, `udas_sysadmin`, `udas_system_controller`, `udas_recovery`, `udas_exporter`, or `udas_breakglass`; no `SET ROLE` escalation path. `SET ROLE` from runtime to any non-runtime role must fail.
- Tenant runtime must not own any relation, schema, function, or type; ownership catalog checks fail startup/migration gates if violated.
- Tenant roles cannot `TRUNCATE`, create temporary cross-tenant objects, access `dblink`/foreign data wrappers/other databases (except their own DB connection in isolated profile), or use large-object APIs unless explicitly reviewed; extensions with filesystem/network/privileged capabilities are restricted to sysadmin/migrator and absent from runtime grants.
- `udas_limiter` (v2.2 §04) is a separate dedicated role/pool for bounded limiter functions only, with no application table grants; it must not acquire tenant/control/credential permissions. Its limiter tables/functions follow the same tenant-scoped/limited-function rules.
- Recovery gate checks: every authorization-relevant path (issuance, verification/use, key activation/retirement/rotation, tenant/application state) checks the applicable gate under its target serialization lock. Runtime can cause denial due to an unresolved gate but cannot clear/fabricate a gate; finalization/reconciliation belongs to the controlled/recovery path and follows DEC-09/16. Exact privileges/RPC for gates are frozen with gate schema.
- Physical backup/restore and Vault admin are high-privilege shared trust domains outside SQL role separation; see §6.

## 6. Isolated deployment profile (M1 practical definition)

### 6.1 Isolation unit: tenant cell

A **tenant cell** is the containment unit. It contains:

1. **Tenant-specific UDAS runtime deployment:** a service instance/process (for example container/pod or local process group) configured for exactly one tenant, with only that tenant's runtime DB credential, Vault workload identity/policy, and configuration/secrets. No shared multi-tenant runtime or shared credential bundle may serve multiple tenants if isolation from runtime compromise is claimed. A shared control plane that holds all tenants' DB/Vault credentials is not outside this boundary; it is part of the compromise domain and must not be used for containment claims.
2. **Dedicated tenant PostgreSQL database:** each tenant has its own database and login role(s) (`udas_runtime_<tenant>`, and if used `udas_control_<tenant>`), with `CONNECT` revoked from `PUBLIC`, credentials unique per tenant, and database-level/network access limited to the cell. Sharing the same physical PostgreSQL server/cluster across tenant databases is permitted for the practical M1 profile: no physical database server per tenant is required. Separate schemas in one shared database under one role are **not** an isolated profile.
3. **Tenant-scoped secrets:** runtime/control database credentials, application secrets, TLS keys, and Vault auth material are scoped to one tenant cell. Secret manager namespaces/policies prevent one cell's runtime identity from reading another cell's secrets. Shared secret-manager administrator credentials remain a shared trust domain.
4. **Tenant-scoped Vault authorization:** a dedicated workload identity/auth role and policy (or stronger separate mount/namespace) per tenant cell permits only the exact HMAC key references/versions belonging to that tenant's registered keys (and no system/global paths, key creation/rotation/configuration/export/delete, or other tenant paths). The UDAS control-plane identity permitted to create/register tenant keys is separately scoped to that tenant; global/system keys live under a separate system policy/identity and are never mounted/available in tenant cells.
5. **Tenant-scoped administration and migration:** migration, recovery, and operator credentials are issued per tenant database where practical; a central migration/recovery operator that holds all cells' credentials is a shared trust domain. Upgrades/rollbacks are staged per cell/database with separate migration execution and evidence; a shared deployment pipeline can exist but its control-plane compromise is outside cell isolation unless separately protected.
6. **Backup/restore boundaries:** tenant backups/logical exports/restore credentials are scoped per cell/database and access-controlled/encrypted so a tenant cell's identity or backup credential cannot restore/list another cell's data. If the deployment uses shared-cluster physical base backups/PITR where one backup contains all tenant databases, that backup medium/restore operator is a shared trust domain and cannot be claimed as tenant-isolated; stronger isolation requires separate cluster/backup/encryption authority per trust domain.
7. **Network/ingress boundary:** tenant runtime may reach only its own database endpoint/database and Vault paths/secrets; network policy/firewall and `pg_hba`/TLS identity restrictions block other tenant databases and credential endpoints. Shared ingress/load balancers can terminate/rout globally and are a shared trust domain; if cross-tenant containment from ingress compromise is required, separate ingress/tenant endpoints/trust roots are needed.

### 6.2 What the practical M1 isolated profile does and does not claim

| Compromise / boundary | Practical M1 isolated-profile claim (proposed, untested) |
|---|---|
| Compromise of one tenant's runtime process/config/DB role | Contained to that tenant cell's database and tenant-scoped Vault HMAC identity; it cannot obtain another cell's DB credentials, secrets, Vault policy, or backup access **provided** secret/network/role/policy separation is implemented and tested. It can still corrupt or deny that tenant and use that tenant's permitted Vault oracle. |
| Arbitrary SQL under one tenant runtime role | Limited to that tenant database; no cross-tenant rows/relations exist there, and the role cannot connect to other tenant databases or system schema. RLS remains defense-in-depth inside the cell. |
| Compromised shared runtime deployment holding multiple tenants | **Not isolated.** This violates the tenant-cell definition; treat as shared profile / outside guarantee. |
| Shared PostgreSQL cluster admin/DBA/superuser or host administrator | **Shared trust domain.** They can access all tenant databases/backups on the cluster; not contained by this M1 isolated profile. Stronger separation requires separate cluster/host/administrative trust domains. |
| Shared backup/restore operator or shared-cluster physical backup | **Shared trust domain** if backups include multiple tenants; use per-tenant backup streams/encryption or separate cluster to claim backup isolation. |
| Shared orchestrator/hypervisor/host or shared Vault operator/admin | Shared infrastructure/Vault administration trust domain; a host/admin compromise can affect multiple cells, and a Vault admin can alter policies/mounts (though non-exportable keys still resist raw key extraction). Not contained unless separate infrastructure/Vault trust roots are deployed. |
| Compromised shared ingress/load balancer | Shared trust domain for cross-tenant traffic/routing; TLS/tenant auth limits application damage but does not prevent ingress-layer observation/DoS unless separated. |
| Compromised tenant cell's own control plane | Affects that tenant cell only if its control credential is not shared with other cells; if tenant runtime also possesses control/migration/recovery credentials, those capabilities are compromised within that cell and any credentials held are exposed. |

This practical definition intentionally allows multiple tenant databases on a shared PostgreSQL cluster and does not require one physical database server per tenant. It claims only per-tenant runtime/role/database/secret/Vault-policy separation from another tenant cell's runtime compromise; it makes **no** isolation claim against shared cluster/host/operator/ingress/Vault administrator compromise or the owner-accepted shared-profile compromise. If a deployment needs containment from DB cluster/host/backup operators, use separately administered clusters/hosts/trust roots and validate that stronger profile separately.

## 7. Relationships and constraints

All tenant-owned relations use tenant-qualified primary/unique keys and composite foreign keys. A valid internal UUID from another tenant must never satisfy a relationship. The following is the required logical contract; exact constraint names/DDL and trigger implementation are schema work.

| Relationship | Required key / composite FK / scope rule |
|---|---|
| Tenant → tenant-owned child | Child PK is `(tenant_id, id)` (or equivalent non-null tenant key plus immutable UUID); FK `(tenant_id)` → `tenants(id)`; all tenant child rows have `tenant_id NOT NULL`. Cross-tenant child creation denied by RLS and FK. |
| Application → application_credentials | Applications PK/unique `(tenant_id, id)`. Application credentials PK `(tenant_id, id)`; FK `(tenant_id, application_id)` → applications; unique `(tenant_id, application_id, app_key_id)` plus a global uniqueness rule for the pre-auth lookup key. Credential `app_key_id`/key binding/tenant/application immutable. |
| Application → token_policies / policy_versions | Token policies PK `(tenant_id, id)`; optional application scope must satisfy FK `(tenant_id, application_id)` when present (optional composite FK skipped only when truly absent, with independent tenant FK; check enforces application present/absent per scope). Policy versions PK `(tenant_id, id)`; FK `(tenant_id, policy_id)` to policies; unique version per policy/tenant; snapshot immutable. |
| Policy version → credentials | Credential FK references `(tenant_id, policy_version_id)`; policy version must belong to same tenant and if policy is application-scoped, its application must equal the credential application. A UUID alone is insufficient. |
| Application → credentials | Credentials PK `(tenant_id, id)`; FK `(tenant_id, application_id)` → applications; unique `(tenant_id, application_id, public_id)`; composite policy/application constraints; `tenant_id`/`application_id`/public ID immutable. |
| Credential → credential_verifier | Verifier FK `(tenant_id, credential_id)` → credentials PK with one verifier per credential; no verifier rows crossing credentials/tenants. Store immutable full tag, algorithm, purpose, key ID/version binding; never raw provider key. |
| Credential verifier → key registry | Verifier references `(tenant_id, key_id)` (and purpose/scope binding) to a tenant/application-scoped key registry row; tenant-scoped key requires same tenant and no app scope; application-scoped key requires exact same `(tenant_id, application_id)` and cannot bind sibling app or another tenant. Global/system key has no tenant-verifier foreign key/path. Provider reference/native version mapping and key purpose/scope are immutable; verifier binding cannot be rebound. Enforce through normalized scope relations/composite unique key/constraint trigger validated at schema freeze; nullable scope columns must not skip the check. |
| Credential → revocation | Revocation PK `(tenant_id, id)`; FK `(tenant_id, credential_id)` → credentials; no cross-tenant revocation; one terminal record or append-only event per chosen lifecycle contract. |
| Credential/tenant → issuance idempotency | Idempotency PK `(tenant_id, id)`; FK `(tenant_id, application_id)` → applications; unique `(tenant_id, application_id, idempotency_key)`; when credential ID is present, composite FK to credential `(tenant_id, application_id, credential_id)` or equivalent enforces same tenant/app. No cross-tenant credential target. |
| Credential/tenant → audit and outbox | Audit event has globally unique event ID plus non-null tenant key for tenant events, PK/unique `(tenant_id, event_id)`; outbox FK `(tenant_id, audit_event_id)` → audit events; actor/object references where stored are tenant-qualified. System events live in system schema/relations. Immutable payload retained; delivery metadata separate/mutable only by exporter. |
| Tenant → verification attempts/rate buckets (if implemented) | Non-null tenant ID and composite FK to tenant/credential as applicable; rate bucket key includes tenant ID and bounded scope; no global/unbounded key; controlled cleanup only. |
| Tenant/application key scope → tenant key registry | Tenant-scoped key: `tenant_id NOT NULL`, `application_id IS NULL`, FK to tenant, purpose non-null; application-scoped key: both non-null, FK `(tenant_id, application_id)` to applications; global/system key: separate system schema/relations with explicit system purpose and no tenant/auth binding. Scope shape, purpose, immutable mapping, lifecycle constraints per DEC-07. Unique active key per `(purpose, scope tuple)` with normalized non-null scope key/`UNIQUE NULLS NOT DISTINCT` or equally strong constraint; duplicate active fails closed. |
| Key registry → tenant/application lifecycle gates | Gate rows are tenant-scoped (non-null tenant) with tenant-qualified resource FK/reference and cannot be mutated by runtime. System gates in system schema. Gate checks do not grant broader access. |

Optional relationship rule: where a child FK includes a nullable optional component (for example optional application scope), pair it with an independent mandatory owner FK and a check that the optional component is all-null or all-present as appropriate; make sure nullable columns cannot bypass validation. Every FK must include the tenant identity even when the referenced UUID is globally unique; UUID uniqueness is not tenant ownership.

## 8. Integration with DEC-04/07/09/16

### 8.1 Key management (DEC-04 and DEC-07)

- Tenant-scoped keys remain the default for tenant authentication. Application scope is explicitly selected and narrows to one same-tenant application; it never grants sibling-app/tenant access and has no fallback to tenant/global keys. Global/system scope is for explicit system purposes only and is unavailable to ordinary tenant runtime/control.
- PostgreSQL remains logical registry authority for immutable `key_id`, purpose, scope tuple, provider reference/native version, lifecycle, epoch, and active uniqueness (DEC-07). Vault remains physical authority. Runtime reads exact mapped key metadata and obtains a **row-share lock** for final revalidation (which conflicts with lifecycle UPDATEs) without having registry `UPDATE`/lifecycle privileges. Lifecycle control/recovery roles take exclusive row locks and update only through controlled procedures with expected state/epoch/gates.
- Runtime key-registry permissions are SELECT + row-share lock/revalidation only. It may not update immutable columns, state, epoch, provider mapping, active uniqueness, or gates; not even `UPDATE` on a dummy column is required or desired. Schema tests must verify runtime can acquire the required row-share serialization lock and that it conflicts with the lifecycle update on the pinned PostgreSQL release; if a controlled locking procedure is required instead, it must be allowlisted and reviewed.
- Exact `key_id`, purpose, scope tuple, provider reference/native version, and `registry_epoch` are revalidated at the final serialization lock before acceptance; no positive lifecycle/state cache. Provider calls remain outside PostgreSQL locks; approved global lock order is unchanged (optional auth-state → key registry by UUID → credential by UUID → idempotency by scoped key → audit/outbox/counters). Key retirement locks only key-registry rows, commits logical `retired` first, and never fans out to credential rows; provider disablement/reconciliation follows separately. Fail-closed PG/Vault mismatch behavior is unchanged from DEC-07.
- Credential/verifier bindings and key scope constraints in §7 make cross-scope/global tenant-auth binding impossible at the schema layer; runtime/control privileges cannot alter them after binding.

### 8.2 Recovery and gates (DEC-09 and DEC-16)

- Every authorization-relevant path checks applicable recovery transition gates under the target resource lock: issuance, verification/use/consumption, key activation/retirement/rotation/epoch changes, tenant/application state, and other critical transitions. A pending/unresolved gate denies regardless of runtime cache/provider success.
- Critical transitions follow the existing DEC-09 gate → IRA intent acknowledgement → PostgreSQL state/outbox commit → IRA commit-association acknowledgement → gate finalization contract. This document does not simplify or replace it.
- Recovery/restore identity remains separate; physical restore runs in maintenance/network-isolated conditions; traffic reopens only after signed anchor/checkpoint verification, critical-event replay, provider/registry reconciliation, invariant validation, and authorized sign-off. Stale restore cannot resurrect a revoked/retired/consumed state; RLS/roles/grants themselves are part of restored schema verification and cannot be disabled/open to traffic as a recovery shortcut.
- Gate/role privileges ensure runtime can trigger/observe denial but cannot finalize/clear gates or fabricate an acknowledgment; recovery/system roles perform controlled finalization/reconciliation with separate credentials. Exact gate schema and RPCs remain open DEC-09/16 implementation work.

## 9. Remaining blockers and readiness boundary

**Finalized at the logical architecture level:** shared and isolated deployment-profile definitions, shared compromise limitation, tenant-context lifecycle, RLS coverage/command-policy/default-deny rules, global/system isolation approach, composite-relationship contract, role separation/responsibilities, key-registry privilege split, recovery gate integration obligations, and threat/validation framing.

**Schema design can proceed:** use this contract to draft normalized schema, constraints, policies, role/grant inventory, function allowlist, and gate integration for review.

**Executable DDL/migrations are not yet approved or ready:** remaining items include:

1. Exact relational DDL and constraint mechanisms (normalized scope keys/partial-unique or `NULLS NOT DISTINCT`, optional composite FK handling, constraint triggers/procedures for scope/purpose/immutability, gate/epoch schema, audit payload vs delivery split).
2. Exact executable RLS policy SQL/helper function, role/login mapping, grants, `SECURITY DEFINER` function allowlist/owners, startup catalog checks, and migration bootstrap order for roles/ownership/system schema.
3. DEC-09/16 executable gate schema/RPCs/IRA deployment/custody/retention/RTO and recovery replay/sign-off tooling; the logical gate/protocol is finalized in [17_RECOVERY_DATABASE_CONTRACT.md](17_RECOVERY_DATABASE_CONTRACT.md)–[19_BACKUP_WAL_RESTORE_CONTRACT.md](19_BACKUP_WAL_RESTORE_CONTRACT.md), while multi-row activation/rotation/retirement procedure implementation and all tests remain unexecuted.
4. Migration convention/tooling/rollback and a real pinned PostgreSQL 16+ environment with independent connections and the validation suite. No database service was provisioned and no SQL/DDL/test was executed for this contract.
5. DEC-13/14 admin authentication/role matrix/API transport for mapping authenticated admin/control principals to database roles; DEC-10 idempotency details; DEC-11 rate limiter/DB fallback role; DEC-15 audit retention/export; DEC-17 release trust where applicable; DEC-05/06 pinned Vault conformance for provider integration.
6. Implementation evidence for all proposed controls, including the full [validation matrix](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md) and the DEC-07/DEC-09/16 tests. All current properties are proposed and untested.

This contract does not change ADR statuses, mark findings VERIFIED/ACCEPTED_RISK, approve schema/migrations, or claim classical/compromise isolation beyond the stated boundaries. No source, tests, schema, or migration was modified by this documentation task.
