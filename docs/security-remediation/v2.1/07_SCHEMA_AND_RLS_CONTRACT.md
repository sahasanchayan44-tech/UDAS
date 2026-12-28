# 07 — Schema and RLS Contract

**Status:** Architecture-level relational contract proposal. Snippets are illustrative SQL, not migrations and not executed.

> **DEC-08 contract alignment (2026-12-26):** The logical database security contract is finalized in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), with proposed validation tests in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). This document remains a historical/illustrative contract proposal; its examples are not executable DDL and were not run. Normative refinements in doc 15 supersede or tighten this text: global/system key and system records are isolated in the separate `udas_system` schema (never a nullable-tenant policy on tenant tables); tenant/application-scoped rows have non-null tenant ownership with composite scope/relationship constraints; policy checks use a fail-closed helper that rejects missing/malformed/non-canonical context (not an unchecked cast); context is established only from authenticated stored state, is transaction-local, supports no tenant switch/nested reset, and pools reset/discard or quarantine on stale/reset failure; views exposed to tenant roles use `security_invoker`, and `SECURITY DEFINER` is limited to a reviewed allowlist with fixed `search_path` and minimal returns (including the constrained pre-auth resolver); canonical identities are shared/isolated runtime (`udas_runtime` / `udas_runtime_<tenant>`), tenant control plane, system-key controller, `udas_migrator`, recovery/restore (`udas_recovery` plus physical restore), `udas_exporter`, system administration, and break-glass; recovery gates (DEC-09/16) and the runtime read/row-share-only key-registry privilege split are mandatory. The old tenant-to-global-key binding alternatives below remain superseded for tenant authentication and must not create a tenant-auth global-key path. Exact executable DDL/migrations, grants, and tests remain open and unapproved.

## Tenant-qualified identity and relationships

Every tenant-owned table carries tenant_id NOT NULL except explicitly global provider key records. Relationship keys include tenant identity so an object from tenant B cannot be referenced by a tenant A row.

    CREATE TABLE applications (
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      id uuid NOT NULL,
      PRIMARY KEY (tenant_id, id)
    );

    CREATE TABLE application_credentials (
      tenant_id uuid NOT NULL,
      application_id uuid NOT NULL,
      id uuid NOT NULL,
      app_key_id uuid NOT NULL,
      secret_verifier bytea NOT NULL CHECK (octet_length(secret_verifier) = 32),
      key_version_id uuid NOT NULL,
      status text NOT NULL CHECK (status IN ('active','revoked','expired')),
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, application_id, app_key_id),
      FOREIGN KEY (tenant_id, application_id)
        REFERENCES applications (tenant_id, id)
    );

These are architecture examples only. They do not create or migrate a database.

## Required relational constraints

| Relationship | Required key/FK |
|---|---|
| Application | PK/unique (tenant_id, id). |
| Application credential | Composite FK (tenant_id, application_id) to applications; app key ID unique within tenant/app. |
| Token policy | Tenant-qualified policy key; optional application scope uses composite tenant/application FK. |
| Policy version | Unique (tenant_id, policy_id, id); FK (tenant_id, policy_id) to policy. Credential points to policy version with tenant-qualified FK. |
| Credential | PK (tenant_id, id); unique (tenant_id, application_id, public_id); composite application and policy-version FKs; use_count >= 0; finite max >= 1; bounded count; single_use implies effective max 1. |
| Verifier | PK/FK (tenant_id, credential_id) references credential; one verifier per credential; exact full tag representation references immutable key-version ID and purpose. |
| Revocation | Composite FK (tenant_id, credential_id) to credential; unique per credential if one terminal revocation record, else append-only events. |
| Audit event | Globally unique event UUID; tenant-bound actor/object relationships are tenant-qualified. |
| Outbox | Composite FK (tenant_id, audit_event_id) to audit event; unique event ID for dedup; delivery state cannot mutate event payload. |
| Idempotency | Unique (tenant_id, application_id, idempotency_key) and composite app FK; credential target finalized in same issuance transaction. |

## Global and tenant-scoped key records

> **DEC-04 scope supersession (2026-12-25):** The historical global-key-to-tenant verifier binding alternatives below are superseded for tenant authentication. Global/system keys must not authenticate tenant credentials. Use the explicit tenant or `(tenant_id, application_id)` scope binding in [M1.5 DEC-04 Key Scope Decision](../../implementation/m1.5/10_DEC04_KEY_SCOPE_DECISION.md). Retain the old proposal for traceability only; it is not a valid tenant-key schema path.

Do not rely on nullable tenant_id alone to enforce global-vs-tenant verifier binding: ordinary composite FK behavior with null scope can skip validation. Proposed normalized model has key_scopes(scope_id PK, scope_kind, tenant_id nullable, CHECK global iff tenant null, tenant iff tenant not null) and key_versions(id PK, scope_id FK, purpose, native ref/version, state, epoch). Credential-verifier binding to a global key requires either an explicit tenant-to-global-key binding row (tenant_key_version_bindings(tenant_id,key_version_id)) with a composite FK, or a reviewed constraint trigger validating scope/purpose. Choose one before schema freeze. Binding rows are logical authorization associations, not extra physical keys.

Unique active key requirement is partial unique by (scope_id,purpose) where state is Active. Key IDs are immutable; native versions cannot be remapped after issuance.

## RLS policy and GUC

For every tenant table: enable and force RLS. A tenant policy constrains both visibility and writes (USING and WITH CHECK equivalent), with fail-closed behavior when transaction context is unset. Example shape:

    ALTER TABLE credentials ENABLE ROW LEVEL SECURITY;
    ALTER TABLE credentials FORCE ROW LEVEL SECURITY;
    CREATE POLICY credentials_tenant_scope ON credentials
      USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
      WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

Application sets tenant context with transaction-local set_config after authenticating principal. A compromised runtime role can set a different value; this is not a cryptographic boundary. All application queries still include tenant/application predicates.

RLS coverage includes tenants, administrators, applications, app credentials, idempotency, policies/versions, credentials/verifiers, key scope/bindings, revocations, audit events/outbox and rate buckets. Shared/system records need explicit policies/roles; never add broad tenant_id IS NULL access.

## Roles and privileges

- udas_runtime: no superuser, no BYPASSRLS, not table owner, no DDL/policy changes, least table/sequence/function rights. Separate app runtime identity in isolated-tenant deployments.
- udas_migrator: controlled owner/migration identity, not loaded in application runtime; short-lived and audited.
- udas_restore: restore/reconciliation only; disabled outside recovery; not runtime credential.
- udas_breakglass: separate emergency identity, explicit authorization, strong custody, out-of-band audit and post-use rotation/review.
- udas_exporter: read/lease outbox and update delivery metadata only; cannot alter event payload. Split immutable event payload from mutable delivery state if table grants cannot enforce that.

No role list prevents host administrator compromise.

## Pool behavior

Acquire transaction; set GUC transaction-locally after auth; execute only in transaction; commit/rollback; return connection. Never use session-level SET. Test connection reuse, aborted transactions, reset failure, missing context and tenant switch. Pool checkout must not inherit previous tenant context.

AT-11/12 require schema introspection, all table policy and FK negative cases, and role attributes. No database objects were created or tested.
