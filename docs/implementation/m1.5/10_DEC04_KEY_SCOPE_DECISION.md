# UDAS M1.5 — DEC-04 Key Scope Decision

**Decision date:** 2026-12-25  
**Status:** Owner-delegated scope direction selected for architecture. No ADR status is changed. This is not a schema migration, provider approval, implementation authorization, or security validation. **Later M1.5 decisions (2026-12-26):** DEC-05/06/07 are now selected in [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); see [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md). The DEC-04 scope/purpose contract remains unchanged. Historical statements below that provider/mode/registry choices were unresolved record the 2026-12-25 state only; no schema, migration, Vault adapter, or conformance/test evidence was created.

## Decision

UDAS key scope is an explicit immutable part of key identity. Authentication key selection is scoped by cryptographic purpose and one of tenant or application scope. Global/system scope is reserved for explicitly named system purposes and cannot authenticate tenant credentials.

### Scope hierarchy

| Scope | Immutable binding | Permitted use | Prohibited behavior |
|---|---|---|---|
| Tenant | One immutable tenant ID; no application ID in the key scope tuple. | Default for tenant authentication credentials. It may serve credentials in that tenant only when tenant policy selects it. The M1.1 verifier message remains bound to both tenant and application identity. | Access to another tenant; using tenant scope to bypass application authorization; fallback from another scope. |
| Application | One immutable tenant ID and one immutable application ID, with the application belonging to that tenant. | Optional for a tenant application that explicitly selects independent application-level cryptographic isolation. Only that exact application may issue or verify credentials against it. | Implicit access to sibling applications or another tenant; implicit fallback to the tenant-scoped key or another app key. |
| Global/system | No tenant or application ID; an explicit system-purpose designation and separately authorized system path. | Only the named system operation. For example, recovery checkpoint signing belongs to the independent recovery authority and its separate signing authority under DEC-09. | Tenant bearer verification, ordinary tenant runtime use, or silent fallback for any tenant/application key lookup. |

Tenant scope is the default for tenant authentication. Application scope is always narrower than tenant scope—it augments tenant binding and never weakens or substitutes for tenant isolation. Application scope is selected only by explicit application policy/control-plane action and stored at issuance. Verification uses the credential's recorded exact scope/key binding; it does not search tenant, application, or global scopes in sequence. Missing, inconsistent, inaccessible, or retired binding denies the operation.

### Issuance and verification binding validation

- **Issuance:** The caller's authenticated tenant/application identity, the credential's selected scope, and the explicit cryptographic purpose must match one registry key identity exactly. Tenant scope requires the credential tenant to match the key tenant and forbids an application-scoped binding. Application scope requires the exact credential tenant/application pair to match the key's tenant/application pair and the application to belong to that tenant. Global/system scope is never eligible for tenant credential issuance. The created verifier stores the exact immutable `key_id`/version reference; it never stores a mutable "latest" pointer.
- **Verification:** Resolve the credential and its stored verifier binding, read the exact recorded key ID and provider-native version, and validate that the key's purpose and scope tuple still match the credential's tenant/application identity before provider work and again at the final registry serialization fence. No scope fallback, sibling-application use, cross-tenant resolution, or latest-version substitution is permitted. Missing, mismatched, inaccessible, retired, or unverifiable binding fails closed.

## Purpose separation

Every logical key version has exactly one explicit cryptographic purpose. The purpose is part of the registry identity and provider request validation. A key cannot be shared across purposes, even when the algorithms are both HMAC-SHA-256. Bearer verifier HMAC, application-credential verification, recovery checkpoint signing, and future protocol purposes occupy separate purpose namespaces and authorization paths.

The bearer verifier purpose remains the approved M1.1 purpose/profile. This decision does not change token grammar, HMAC input bytes, output length, known-answer vectors, or constant-time comparison. It does not select Mode A/Mode B, require HKDF, or approve a provider. Any future derivation mode must preserve purpose and scope separation and have its own approved byte profile; identifiers alone are not key material.

Recovery checkpoint signing keys are controlled by the independent recovery authority, outside PostgreSQL and ordinary UDAS runtime control as required by DEC-09. They are not globally visible tenant-registry rows and are not available through the tenant bearer MAC path.

## Immutable key identity and credential binding

The logical identity of one immutable key version is the tuple:

`(key_id, purpose, scope_type, tenant_id?, application_id?, provider_reference, provider_native_version)`

Rules:

- `key_id` is a globally unique immutable UDAS identifier for one key version. It is not a purpose, scope, or provider alias.
- `purpose` is explicit and immutable for that key ID.
- `scope_type` is exactly tenant, application, or global/system. Tenant scope requires tenant ID and forbids application ID. Application scope requires both tenant ID and application ID. Global/system scope forbids both and requires a named system purpose.
- Application ID is validated together with tenant ID using the immutable application relationship. A mismatched tenant/application pair is invalid.
- `provider_reference` and `provider_native_version` identify the exact provider key/version. They cannot be remapped for a key ID after a credential references it. A mutable “latest” alias is not an immutable version.
- Logical lifecycle state is recorded separately from identity. Its allowed values and authority/transition semantics remain DEC-07; DEC-04 does not approve the existing proposed Active/Verify-only/Retired state authority.
- A monotonically increasing `registry_epoch` may be included if selected by DEC-07. Its semantics and increments remain DEC-07. It does not replace immutable key ID or native version.

Each credential verifier references exactly one immutable `key_id`/key-version identity and records or foreign-key-resolves the bearer verifier purpose. The reference must resolve to a key whose purpose and scope match the credential's tenant/application and the selected scope policy. The verifier record must not be rebound to a different key version during rotation. Verification requests the exact recorded provider-native version. It never substitutes the latest active version.

Credential identity already includes tenant and application. Database relationships must enforce both identities for application-scoped keys. For tenant-scoped keys, the verifier-to-key relationship must enforce same-tenant identity. For global/system keys, there is no credential verifier relationship; a null tenant column is not an authorization grant.

## Cross-scope authorization and database enforcement

- Tenant authentication may use a tenant-scoped bearer verifier key by default or an explicitly selected application-scoped bearer verifier key. Tenant/application authorization is checked before key access and again in the final serialized verification state check.
- A tenant runtime is limited to key operations for its authenticated tenant. Application-scoped use additionally requires the exact authenticated application. It cannot list or probe another tenant/application's keys.
- Ordinary runtime identities cannot enumerate, use, create, rotate, retire, or administer global/system keys. Global operations use a distinct system identity and purpose-specific path. Recovery checkpoint signing uses the IRA's separately controlled signing identity.
- Tenant-scoped key lifecycle administration is limited to a control-plane principal authorized for that exact tenant scope. Application-scoped lifecycle administration is limited to a principal authorized for that exact tenant/application pair. A tenant-wide principal does not thereby gain sibling-application key administration; app-scoped keys require the app identity in the authorization decision.
- Global/system key administration is limited to a distinct system-level control-plane identity and explicit system purpose. The recovery checkpoint signer is the IRA signing authority, not an ordinary UDAS or tenant administrator.
- No broad provider identity or tenant admin role implicitly grants cross-tenant or global authority. Exact human/admin role and MFA policy remains DEC-13/14; logical registry authority and its control-plane mapping follow [DEC-07](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md).
- Repository operations include tenant ID and application ID predicates where relevant. Composite foreign keys and checks enforce scope shape and tenant/application relationships. Forced RLS applies to tenant-owned key registry/binding rows, with transaction-local tenant context and fail-closed missing context. Global/system material is not exposed with a broad `tenant_id IS NULL` RLS branch.
- Database privileges must withhold global/system key relations (isolated in `udas_system` under the finalized DEC-08 contract), registry-administration procedures, and lifecycle mutation paths from tenant runtime roles. Tenant runtime grants are limited to the authenticated tenant's permitted operations and exact purpose-scoped key lookups plus row-share revalidation lock under DEC-07; application-scoped paths additionally require the authenticated application. Migration/owner, system-key controller, recovery/restore, system administration, and break-glass identities remain separate and auditably distinct; executable grants and policy SQL remain open implementation work.
- Under DEC-08, shared-profile RLS and predicates are defense-in-depth against defects, not protection from arbitrary SQL under a compromised shared runtime/database role. The practical M1 tenant-cell isolated-profile boundaries are defined at the logical level in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) §6; implementation and tests remain open.
- Schema may normalize scope into a scope relation and immutable key-version relation or use equivalent constraints. Either representation must make invalid scope combinations, cross-tenant/app links, duplicate active selection for the same purpose/scope, global tenant-auth binding, and provider-version remapping impossible. [DEC-07](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md) selects the lifecycle uniqueness/state/epoch contract; executable schema/DDL remains a separate implementation approval.

## Rotation and recovery binding

Rotation never moves an existing credential to a different scope. A new key version is created within the same explicit purpose/scope, and issuance chooses only the version permitted by the registry contract. Existing credentials retain the exact immutable key ID/native version. Moving a tenant key to application scope, moving between applications, or moving a key between tenants is not rotation; it requires a separately authorized migration/re-issuance design and cannot rewrite existing verifier bindings.

Restore verifies the exact scope tuple and tenant/application relationships for every key and credential reference, the immutable provider reference/native version, and any DEC-07 epoch/state. It reconciles provider state against the logical registry and the independent recovery authority before reopening traffic. Missing or conflicting scope, provider version, retirement, or recovery evidence is fail-closed. PostgreSQL backup rollback must not restore a previously retired key or lose a recovery-critical bounded-use increment; the M1.5 recovery contract governs that evidence and replay.

## Threat analysis and required evidence

| Threat | Control in this decision | Residual risk / required evidence |
|---|---|---|
| Compromised tenant runtime | Key scope is tenant-qualified; no other tenant/global fallback; exact tenant predicates and forced RLS. | Shared runtime arbitrary SQL can change tenant context under DEC-08. Isolated boundaries and workload identity need implementation. Test scope probes and RLS behavior under ordinary defects; state the Level 2 limit. |
| Compromised application credential | Credential maps to authenticated tenant and exact application; app-scoped keys bind both. | Stolen static app credentials remain replayable until revocation; this is not solved by key scope. Test cross-app auth and lifecycle revocation. |
| Cross-tenant key-reference substitution | Immutable key ID plus scope tuple and tenant-qualified FK/predicate; verification checks binding. | A compromised shared runtime may bypass app-level checks; test mismatched tenant/key and corrupt relationship records. |
| Global-key exposure | Global/system purpose and path are separate; tenant runtime has no implicit access; checkpoint signing key is controlled by IRA. | System credential or administrator compromise remains high impact. Test negative tenant-role access and system identity separation. |
| Incorrect scope assignment | Scope shape and app-to-tenant relationship are validated at creation and use; issuance stores exact binding. | Authorized control-plane/operator error remains possible. Test invalid tuples and ensure no fallback. |
| Rotation across scope boundaries | Rotation stays in the same purpose/scope; existing verifier binding is immutable. | Migration/re-issuance policy is not defined here. Test stale issuance and attempted scope mutation. |
| Provider-version mismatch | Immutable provider reference/native version is attached to key ID and credential binding; request exact version. | Vault response/version/ACL behavior remains unverified pending pinned DEC-05/06 conformance tests. |
| Database backup rollback | IRA anchors/events and offline reconciliation restore scope, key state and exact references before traffic. | No protection if independent authority/history is also compromised or unavailable. Test stale backup after rotation/retirement and mismatched provider state. |
| Recovery-authority reconciliation | Signed sequence/checkpoint and backup anchors; replay critical events idempotently; compare exact scope and version mappings. | Runtime can submit false event assertions while compromised; authority proves sequence/integrity, not truth. Test gaps, tampering, expiry and false/mismatched binding detection. |

No tests or provider behavior are claimed as demonstrated. Required tests include schema-level scope constraints and purpose-binding constraints; cross-tenant and cross-application issuance/verification negative lookups; scope-tuple mismatch and incorrect-scope-assignment rejection; global/system access denial from ordinary tenant runtime roles and database grants; exact recorded key-version lookup with no scope search or latest fallback; rotation within the same scope plus attempted cross-scope mutation/migration; provider-version mismatch rejection; RLS behavior and pool-context isolation; and stale-backup plus recovery-authority reconciliation tests using the DEC-09/16 integration tests.

## Decision boundaries

DEC-04 key-scope hierarchy and purpose-separation direction are selected. DEC-05 provider/version/auth/HA/DR, DEC-06 operation mode, and DEC-07 registry authority/lifecycle/epoch/retirement fencing were unresolved when this decision was recorded on 2026-12-25; they are now selected at the architecture-direction scope in [11](11_DEC05_PROVIDER_DECISION.md), [12](12_DEC06_OPERATION_MODE_DECISION.md), and [13](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), without changing this scope contract. This document does not approve broad key administration, a database schema, Vault integration, global-row access policies, or production readiness. ADR statuses remain unchanged; no finding is marked VERIFIED or ACCEPTED_RISK.

## Schema design readiness

The logical scope model is sufficiently precise to begin schema design: the immutable identity tuple, tenant/application scope shape, exact credential-to-key binding, purpose separation, provider-native-version immutability, and prohibition on global tenant-auth binding are fixed. As of 2026-12-26, DEC-05/06/07 also supply the logical provider-reference/native-version mapping, lifecycle, epoch-fencing, and active-uniqueness contracts, and [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) supplies the logical role/RLS/global-row/isolated-profile contract. Final executable constraints, grants, and migrations must still wait for executable DEC-08 role/RLS/policy DDL, DEC-09/16 gate/recovery representation, migration convention, and real PostgreSQL/Vault conformance environments. No schema is created by this decision.
