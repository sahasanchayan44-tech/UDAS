# UDAS M1.5 — DEC-07 Key Registry Authority Decision

**Decision date:** 2026-12-26  
**Status:** Owner-delegated architecture direction selected for M1.5. PostgreSQL is the logical key-registry authority and Vault is the physical execution authority at the boundaries below. No ADR status is changed. This is not schema/migration approval, implementation authorization, provider conformance evidence, test evidence, production readiness, or a finding closure.

**Related decisions:** [DEC-04 key scope](10_DEC04_KEY_SCOPE_DECISION.md), [DEC-05 provider](11_DEC05_PROVIDER_DECISION.md), [DEC-06 operation mode](12_DEC06_OPERATION_MODE_DECISION.md), [M1.5 Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md), [M1.5 Recovery Decision Record](07_RECOVERY_DECISION_RECORD.md), and [DEC-08 isolation direction](07_RECOVERY_DECISION_RECORD.md).

## 1. Decision summary

PostgreSQL is authoritative for every logical key-registry fact:

- Immutable `key_id` (UUID), cryptographic purpose, and explicit immutable scope tuple selected under DEC-04.
- Immutable provider reference and provider-native version mapping.
- Logical lifecycle state: `active`, `verify_only`, or `retired`.
- A per-key monotonic `registry_epoch` changed only with committed lifecycle transitions.
- At most one `active` key version per explicit purpose/scope, enforced by PostgreSQL constraints and serialized transitions.
- Lifecycle transition gates, serialized authorization fences, audit/outbox coupling, and recovery-event history integration.

Vault is authoritative only for physical/provider facts: whether the mapped key exists, its physical key configuration/material, whether Vault will execute the requested operation, and the resulting valid HMAC response. Vault cannot grant UDAS authorization that PostgreSQL denies. PostgreSQL cannot claim that a provider operation succeeded merely because a row is logically active.

Neither authority alone overrides the other to permit authentication. The operation succeeds only when PostgreSQL's final serialized check permits the exact immutable key identity/version and the pinned provider returns a valid response for that same identity/version. Any disagreement, ambiguity, stale epoch, unresolved gate, unverifiable mapping, or duplicate active key fails closed.

| Operation | Logical state required | Provider requirement | Final PostgreSQL serialization |
|---|---|---|---|
| Issuance | `active` only | Exact mapped key/version succeeds for exact UDAS message bytes | Key row lock, current epoch and state revalidation, recovery-protocol gates, atomic credential/idempotency/audit/outbox commit, then required recovery finalization |
| Verification | `active` or `verify_only` | Exact mapped key/version succeeds and the returned tag is compared in constant time with the stored verifier | Key row lock first, then credential row lock; exact state/epoch/mapping/gate and credential/usage predicates revalidated before accepting |
| Retirement | Transition from `active` or `verify_only` to terminal `retired` | Provider-side disablement/reconciliation only after logical retirement; never a prerequisite | Key row lock only; no credential-row fan-out; logical retirement commits first |

## 2. Alternatives and decision rationale

| Alternative | Advantages | Disadvantages / reason not selected |
|---|---|---|
| PostgreSQL logical authority + Vault physical authority (selected) | Deterministic local authorization, atomic lifecycle/schema/audit/recovery coupling, exact immutable native mapping, clear fail-closed conflict handling, rotation/retirement fencing independent of provider availability. | Requires reconciliation against physical Vault state, explicit epoch/gate schema, and separation of control-plane/provider administration roles; provider outage still denies operations requiring it. |
| Vault authoritative for logical state/version selection | One source at provider; no local key-state reconciliation. | Every authorization becomes a provider-state query; provider outage/ACL/threshold semantics control lifecycle; impossible to atomically coordinate PostgreSQL credential/usage/audit state with key transitions or recovery gates; cross-provider semantics differ. |
| Duplicated authority with eventual synchronization | Potentially faster local reads or provider-native lifecycle. | Split-brain/ambiguous state; stale positive permit during rotation/retirement; reconciliation cannot establish which side authorized a decision; violates fail-closed and the approved recovery protocol. |
| Version/state stored only on credential rows, no separate registry | Fewer tables. | Cannot enforce one active key per purpose/scope, immutable shared provider mapping, global retirement, or serialized rotation without fan-out; retirement would have to mutate credential rows, which the approved lock order prohibits. |
| Cache positive lifecycle/authorization state in runtime | Lower database/provider latency. | Stale active/verify-only authorization survives retirement/rotation; a positive cache is not authoritative and cannot be made safe without bounded invalidation/fencing; M1 does not select one. |

The selected split follows the existing M1.1 provider neutrality: the core verifies purpose/state/version on a `KeyVersion` snapshot, while M1.5 makes PostgreSQL state and epoch revalidation mandatory at the transaction fence. Vault-side execution remains an external call outside PostgreSQL locks under DEC-06.

## 3. Trust boundaries and security rationale

| Boundary | Authoritative for | Must not be able to |
|---|---|---|
| PostgreSQL key registry | Logical identity, purpose, scope tuple, provider reference/native-version mapping, lifecycle state, epoch, active uniqueness, transition gates | Store raw key material, provider credentials, or infer authorization from provider health/capability. |
| Vault Transit | Physical key existence, key material/configuration, physical operation execution/denial | Define logical credential lifecycle/scope authorization or force UDAS to accept a logically retired key. |
| UDAS runtime/data plane | Authenticated request handling, token/message bytes, policy/credential checks, exact registry reads, constant-time tag comparison | Update registry mappings, perform lifecycle transitions, retrieve raw keys, bypass epoch/gate checks, or fall back to another provider/key. |
| Key-management control plane | Authorized candidate creation/configuration and approved lifecycle transitions through the registry contract | Serve runtime requests with control-plane credentials; mutate immutable identity/mapping; activate without required validation/recovery protocol. |
| Independent Recovery Authority | Durable acknowledged critical-event history, sequence/checkpoint/backup anchors | Replace the live PostgreSQL registry or authorize runtime acceptance without the PostgreSQL transaction. |
| Operator/deployment authority | Vault release pin, seal/unseal custody, backups/restore, ACL/auth administration | Bypass logical retirement, silently rewrite registry audit history, or share runtime credentials. |

Security rationale:

- **Retirement is a local logical kill switch.** Once `retired` commits, UDAS rejects issuance and verification regardless of whether Vault still has an enabled key, returns a tag, or restore made the key available. Provider disablement is cleanup/reconciliation, not the authorization boundary.
- **Rotation is deterministic.** Active issuance selection is backed by a unique-active constraint and committed transition. In-flight use of a stale snapshot is rejected at the final key-row fence; it never commits a credential or usage with stale state/epoch.
- **Provider compromise/outage cannot grant authentication.** Missing, disabled, sealed, unauthorized, malformed, or mismatched Vault responses fail closed. Vault's ability to execute an authorized HMAC call does not prove credential validity; the stored verifier comparison and credential lifecycle checks remain required.
- **Under the Level 2 threat model**, a compromised runtime authorized to call Vault can still invoke permitted HMAC operations and forge application responses. Registry authority preserves state consistency and revocation/fencing; it does not make a compromised runtime trustworthy. Under DEC-08, a compromised shared runtime/database role can still execute arbitrary SQL and alter PostgreSQL state; the shared-profile limitation is not removed here.
- **No unbounded positive cache.** Registry/authorization decisions are not cached as positive grants. Every acceptance is serialized against current authoritative PostgreSQL state and the current epoch/gate.

## 4. Logical key-version registry contract

### 4.1 Identity and immutable mapping

Each logical key version is exactly one immutable registry row. The schema must represent at least the following facts and must reject invalid/missing combinations:

| Fact | Contract | Mutability |
|---|---|---|
| `key_id` | Globally unique immutable UUID identifying this key version. | Immutable primary identity. Never reused or reassigned. |
| `purpose` | Explicit declared purpose such as existing `bearer-verifier` or `application-auth` (and separately named system purposes where authorized). One purpose per key version; no key shared across purposes. | Immutable. |
| Scope tuple | DEC-04 shape: tenant scope has `tenant_id` and no application; application scope has `tenant_id` + `application_id` with the application belonging to that tenant; global/system scope has no tenant/application and has an explicit `system_purpose` designation. | Immutable. Cross-scope movement is prohibited; rotation creates a new key version in the same purpose/scope. |
| `provider_ref` | Exact provider/mount/key-name reference under the selected DEC-05/DEC-06 grammar (`vault:<mount>:<key_name>` for M1). No mutable alias, `latest`, default-key reference, or interpolation. | Immutable. Never remapped to another provider key. |
| `provider_native_version` | Exact provider-native version for that key. Its logical representation is canonical positive decimal text compatible with `KeyVersion.native_version`; the database may use an integer or constrained canonical text if round-trip/range/format validation is exact. Zero, negative, leading-zero/non-canonical numbers, empty/non-decimal values, or `latest` are invalid. For the M1 selected Vault profile this is `1` for each unique provider key. | Immutable. Never rewritten or inferred from the credential wire version or token `b1`. |
| Algorithm/capability profile | HMAC-SHA-256 / exact 32-byte output for the selected M1 Vault profile, matching the adapter contract. | Immutable for the key row; algorithm/profile drift is a reconciliation failure. |
| `registry_epoch` | Positive integer, initialized to `1` when a new row is inserted, incremented exactly once per committed lifecycle state transition; never decremented or reused. | Mutable only by the controlled lifecycle transition rule below. |
| `state` | Exactly one of `active`, `verify_only`, `retired` (matching the existing `KeyState` values). | Mutable only through allowed transitions below. |

For global/system rows, the registry must not be exposed to ordinary tenant runtime roles or through a broad nullable-tenant RLS/query path. Under the finalized DEC-08 contract ([15](15_DEC08_DATABASE_SECURITY_CONTRACT.md)), global/system records are isolated in the `udas_system` schema; exact scope columns, normalized scope keys, composite foreign keys/checks, and executable RLS/role grants must make malformed scope tuples and cross-tenant/application relationships impossible. Provider reference/native version and all other immutable attributes must be protected from ordinary runtime updates by privileges and/or database constraints; exact enforcement mechanics require schema design.

The registry is the sole mapping from `key_id` to `(provider_ref, provider_native_version)`. There is no mutable "current/latest" pointer on a key row. Rotation creates a distinct immutable key ID and provider reference; it never changes an existing key row's provider mapping.

### 4.2 Lifecycle states, transitions, and uniqueness

| Current state | Issuance | Verification | Allowed next states |
|---|---|---|---|
| `active` | Permitted after all purpose/scope/policy/provider-present checks. | Permitted after all binding/credential checks. | `verify_only` (rotation/demotion), `retired` (emergency/retirement). |
| `verify_only` | Denied before any provider call. | Permitted for credentials bound to this exact key ID/version. | `retired`. Never returns to `active`. |
| `retired` | Denied before any provider call. | Denied before any provider call. | Terminal. No outgoing transition. |

Rules:

1. A new key row is inserted as `active` only after the control plane has created/configured the provider candidate and verified the required provider capability/operation through the pin/conformance profile. The candidate is not reachable by runtime until the activation transaction commits; no issuance/verification selection uses uncommitted or pre-registration candidate metadata.
2. Exactly one `active` row may exist for each `(purpose, scope tuple)` at every committed point. The database must enforce this with a unique constraint/index (using `NULLS NOT DISTINCT` or a normalized non-null scope key to avoid nullable-column uniqueness holes) and/or an equally strong serialized constraint. A concurrent activation must fail/retry within a bounded policy; it must never leave two active rows or choose an arbitrary winner at runtime.
3. Rotation is one PostgreSQL transition that demotes the current `active` row to `verify_only` (incrementing its epoch) and inserts/activates the new `active` row (epoch `1`) for the same purpose/scope. Existing credential verifiers keep referencing the old immutable key ID/version and remain eligible for verification while it is `verify_only`.
4. A row cannot move from `verify_only` back to `active`. Re-enabling a previously retired/verify-only key requires a new key-version/provisioning decision, not a state flip.
5. `retired` is terminal and permanently rejected. No credential, provider restore, backup restore, operator convenience path, or provider response may reactivate it.
6. Lifecycle changes may occur only through authorized control-plane/recovery database operations (exact roles/API authorization under DEC-08 and DEC-13/14), never from ordinary tenant runtime credentials. The final transition and its audit/outbox/recovery event gates are committed under the lock/recovery contracts; a provider call never changes registry state directly.
7. A state-changing transition increments `registry_epoch` exactly once in the same row update. No-op updates do not increment it. Concurrent transition updates must include the expected current state/epoch (conditional update or equivalent lock check); losing stale updates fail and are retried or rejected. Epoch is not derived from timestamps and is never decremented/reset.

### 4.3 Provider call and epoch fencing contract

Every operation that produces or checks an HMAC follows this fence:

1. **Resolve snapshot.** Resolve the credential/key identity (or the selected active key for issuance) and read the authoritative row snapshot: `key_id`, purpose, scope tuple, `provider_ref`, `provider_native_version`, `state`, and `registry_epoch`, plus applicable gates. The snapshot is only a candidate reference; it is not a positive authorization cache.
2. **Prechecks outside locks.** Validate purpose/scope/state semantics against the operation using the existing M1.1 checks (`active` only for issuance; `active`/`verify_only` for verification; reject `retired`). Construct the exact approved UDAS message bytes. No token/secret/message/provider credential is logged or persisted as a side effect of the check.
3. **Provider work outside PostgreSQL locks.** Call the provider with the exact immutable `key_id` mapping and exact `provider_native_version` using the DEC-06 adapter. Never perform a Vault call, retry wait, or recovery-authority wait while holding a PostgreSQL row lock. A retry of one provider request uses the same exact identity/version/message; it never substitutes another key or version and never converts a failure into success.
4. **Final serialized validation.** Open the controlled PostgreSQL transaction, acquire locks in the approved global order (application auth-state if applicable → key-registry row(s) sorted by immutable UUID → credential row(s) sorted by UUID → idempotency row(s) by scoped key → audit/outbox/counters). Under the key-row lock, revalidate:
   - the row still exists with the exact same immutable `key_id`, purpose, scope tuple, provider reference, and native version;
   - `registry_epoch` equals the snapshot epoch used for the provider call, so no committed lifecycle transition occurred in flight;
   - current logical state permits the operation (`active` for issuance; `active`/`verify_only` for verification; never `retired`);
   - all applicable transition/recovery gates are resolved and permit the operation;
   - for verification, the credential still binds to this exact key ID/version/purpose/scope, its own predicates remain satisfied after locking the credential row, and the tag comparison succeeded;
   - for issuance, all idempotency/credential/outbox/recovery predicates hold and the candidate was computed for this exact snapshot.
   Any mismatch, stale epoch, changed state, unresolved gate, or integrity violation discards the provider result and rejects the operation (or retries from a fresh snapshot under a bounded retry policy; it never commits stale candidate material).
5. **Commit/finalize according to recovery protocol.** Critical issuance, usage, and key transitions follow the pending gate → IRA intent acknowledgment → PostgreSQL state/outbox commit → IRA commit-association acknowledgment → PostgreSQL gate finalization contract in [06_FINAL_RECOVERY_ARCHITECTURE.md](06_FINAL_RECOVERY_ARCHITECTURE.md). Success is not returned and state is not treated as complete before required finalization/sign-off conditions. Provider calls remain outside all PostgreSQL locks; the lock order permits key-row lock before credential row and never the reverse.

For issuance specifically, selecting a new active key after a rotation race requires a fresh operation/snapshot and fresh HMAC candidate; the old candidate cannot be relabeled to a new key/version. For verification, a stale epoch/state result is never accepted from the old snapshot; after rejection the caller may retry from a fresh current snapshot within bounds. If retirement commits first, verification cannot accept; if verification's final recovery-compliant transaction/finalization commits first, it may succeed before a later retirement, consistent with serialization ordering rather than packet-arrival order.

### 4.4 No positive state cache / exact revalidation

- M1 does not use an unbounded or positive authorization cache for key lifecycle, active-key selection, purpose/scope binding, provider version mapping, or credential verification. Runtime state snapshots in memory are not authorization evidence beyond the final locked validation.
- Provider health/capability checks, earlier successful HMAC calls, and previously cached `KeyVersion` state objects never authorize a later operation. Vault's physical response and PostgreSQL's current row must both permit the exact operation.
- Short-lived caching of provider *authentication tokens* is a transport/auth concern only if the pinned profile permits it with bounded TTL, renewal, revocation, and fail-closed behavior; it must not cache key state/authorization and must not hold raw key material. Exact auth/token cache policy remains deployment conformance work.
- The final validation under the key-row lock (and, where applicable, the credential row lock and gate check) is mandatory even if the row was read moments earlier. Missing data, ambiguous cache state, or unverifiable freshness fails closed.

### 4.5 Retirement protocol and provider-side action

1. **Logical retirement first.** In the controlled transition, lock only the affected key-registry row(s) sorted by UUID (plus any earlier auth-state lock only if the operation actually targets auth state). Set `state = retired`, increment `registry_epoch`, and commit the PostgreSQL state/audit/outbox transition under the required recovery gate protocol. Do not lock or update credential rows; key retirement has no credential fan-out. Existing credential rows remain immutable in their key binding and are denied by the key-state fence.
2. **Provider-side disablement after logical commit.** Only after logical retirement is committed does a separate control-plane/recovery operation attempt provider-side disablement/threshold/configuration actions that the pinned provider profile supports and tests. Results are tracked idempotently by a stable operation/event ID and audited; retries/timeouts enter reconciliation rather than being blindly repeated. If provider actions are unsupported, ambiguous, or fail, logical `retired` remains authoritative and operations remain denied. Provider-side actions must never silently re-enable, reactivate, or alter the registry state.
3. **No credential fan-out.** Credential rows may remain stored for audit/expiry/revocation workflows, but no retirement path locks or rewrites them to implement key rejection. Credential-level revocation/suspension remains a separate credential-row operation with its own lock/recovery contract.

## 5. Authority conflicts and failure behavior

| Condition | Required behavior |
|---|---|
| Registry `active`; Vault key exists and returns a valid response for exact version/message | Proceed subject to final epoch/gate/purpose/scope/policy/credential checks. |
| Registry `active` or `verify_only`; Vault key missing, disabled, sealed, unavailable, timed out, permission denied, malformed/ambiguous response, unsupported algorithm, or version mismatch | Fail closed as sanitized provider unavailable/failure. No issuance/verification success, no logical state mutation, no fallback to another key/version/provider. Persistent/missing/disagreement state requires reconciliation. |
| Registry `verify_only`; Vault responds; issuance attempted | Issuance rejected before provider call based on logical state; verification of a correctly bound credential may proceed under current epoch/state if provider succeeds. |
| Registry `retired`; Vault key still enabled/restored/returns valid HMAC | Issuance and verification rejected before provider call. Provider-side disablement/reconciliation is tracked; physical availability never overrides logical retirement. |
| Provider returns a syntactically valid 32-byte tag that differs from the stored verifier for a legitimate verification request | Credential failure (`False`/invalid credential), not a provider outage and not an automatic key transition. |
| Registry row/immutable mapping missing, malformed, scope-invalid, or provider/native-version mapping altered | Integrity failure; fail closed for affected key/scope and prohibit acceptance; require authorized reconciliation/repair with audit evidence. Never remap in place or infer a replacement version. |
| More than one active row for the same purpose/scope, or concurrent activation anomaly | Invariant violation; fail closed and block automated selection/acceptance for that purpose/scope; do not pick an arbitrary row by timestamp/UUID; reconcile through authorized recovery. |
| Snapshot epoch differs from final locked epoch, or an applicable gate is unresolved | Reject stale candidate/tag; bounded fresh retry only; never commit from stale state. |
| PostgreSQL unavailable/unverifiable or transaction cannot serialize | Fail closed for operations requiring authoritative state; no provider-only or cached-state success. |
| Provider vault/PG restore leaves missing, extra, or mismatched keys/versions/states | Block affected operations (or all traffic for recovery-level inconsistency) until reconciliation and authorized sign-off; extra/unmapped provider keys are never usable by UDAS. |
| Provider-side key creation/configuration/disable timeout or ambiguous outcome | Mark reconciliation-required by stable operation/event ID; verify metadata/readback with control-plane/recovery identity before retry/adoption. Never speculate activation, delete, or substitute a version. |

Provider failures never automatically mutate logical state. Logical transitions occur only through authorized registry/recovery operations; reconciliation may flag and block, but automatic state adoption from provider state is prohibited. Logging/errors remain sanitized: no raw key bytes, UDAS message/token/secret, HMAC tag, provider response body, or provider token in error text/logs.

## 6. Reconciliation and recovery boundaries

Reconciliation is required at startup/profile changes, after interrupted lifecycle/provider operations, after Vault/PG restore or failover/DR events, and on monitoring-detected mismatch. It runs with separate control-plane/recovery identities and outside runtime PostgreSQL row locks:

- Compare each registered row's immutable `key_id`, `provider_ref`, `provider_native_version`, algorithm/profile expectations, and expected physical existence/state against pinned Vault metadata/readback; never retrieve/export raw keys.
- Verify logical lifecycle state/epochs, unresolved gates, unique-active invariant, scope/purpose/tenant-application relationships, and immutable mapping against audit/outbox and independent recovery-authority evidence.
- Compare restored PostgreSQL state and Vault physical state against critical-event history before reopening traffic under DEC-09/16. A stale backup or Vault restore must not resurrect a retired key or erase a retirement/rotation event; logical `retired` wins over physical presence, and ambiguous/missing history keeps traffic blocked.
- Extra/unmapped provider keys are quarantined from UDAS use and handled by separately approved operator cleanup; missing/mismatched provider keys deny the affected registered keys. No reconciliation action silently adopts a provider key into an existing logical key ID or changes mapping. Results and sign-off evidence are recorded without secrets.

The code/schema for reconciliation jobs, transition gates, unique-active constraints, and recovery evidence must be specified and tested after the remaining dependencies below are resolved.

## 7. Dependencies and unverified items

- DEC-05: selected Vault profile, workload/control-plane/recovery/migration/break-glass identity separation, ACL policy, HA/backup/DR, release/build pin, and environment-dependent validation remain unverified until a pinned deployment is tested. No Vault instance was contacted.
- DEC-06: exact Vault response normalization, explicit native-version request handling, timeout/retry bounds, and pinned-release HMAC/verify conformance remain to be validated; adapter implementation is not created here.
- DEC-08: the logical RLS/role/global-row/isolated-boundary contract is finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); executable DDL/role grants, isolated infrastructure, and validation evidence required to protect registry immutability/lifecycle paths remain open. Shared-profile arbitrary-SQL limitation is not removed.
- DEC-09/16: exact pending-gate schema/representation, multi-row activation/retirement handling, IRA service/deployment, event/checkpoint/backup-anchor format, and restore reconciliation tooling remain open implementation/specification work.
- DEC-10 idempotency canonical fingerprint/retention, DEC-13/14 administrator authentication/API authorization, DEC-15 audit/outbox capacity/retention, and DEC-17 release trust remain dependencies for full implementation.
- PostgreSQL schema/migration convention and real test environment remain unconfirmed. No DDL, schema, migration, provider adapter, or operational evidence was produced by this decision.

## 8. Required schema, implementation, and conformance tests

Before implementation or conformance acceptance:

1. **Schema invariants:** scope-shape checks and tenant/application relationship constraints; immutable purpose/scope/provider mapping updates denied; state enum/transition checks; `retired` terminal; epoch initialization/increment rules; unique-active enforcement for every scope/purpose including global/system rows and concurrent activation races; duplicate-active corruption fails closed.
2. **Lock and fence tests:** deterministic barriers after snapshot read, after provider HMAC return, before final key lock, before credential lock, and before commit; concurrent issuance/verification against rotation and retirement on two independent PostgreSQL connections; assertions that no stale epoch/state candidate or usage commits, lock traces match the approved global order, provider calls occur outside locks, and retirement takes no credential-row locks/fan-out.
3. **Authority mismatch tests:** active row with missing/disabled/unavailable/sealed/timeout/malformed/wrong-version/forbidden Vault response fails closed; verify-only verification works while issuance is denied; retired row is denied with zero provider calls even when Vault returns a valid tag; valid-but-different tag returns credential failure, not provider outage; extra/unmapped Vault keys are unusable; immutable-mapping/duplicate-active corruption fails closed.
4. **Cache/freshness tests:** mutate/retire/rotate between snapshot and final check; verify no positive state cache bypasses final revalidation; unresolved gate and changed epoch reject; provider health success never implies key usability.
5. **Recovery integration tests:** key activation/rotation/retirement through the complete gate → IRA intent → PG commit/outbox → association → finalization protocol; IRA/PG failures and indeterminate timeouts stay denied; stale-backup restore after retirement/rotation remains retired/consistent; Vault backup/restore/DR reconciliation blocks reopening on missing/extra/mismatched keys until authorized sign-off. Capture PG LSN/lock/transaction evidence, ledger receipts/checkpoints, reconciliation reports, and state assertions.
6. **Role/ACL negative tests:** runtime cannot mutate registry/immutable columns/epochs/lifecycle/gate state; control-plane cannot serve authentication; recovery/migration/break-glass roles remain separated and audited as specified. Exact RLS/role tests depend on DEC-08 and cannot be claimed from this document.
7. **Provider adapter/regression tests:** existing M1.1–M1.4 crypto messages, token grammar, output bytes, known-answer vectors, and constant-time comparison remain unchanged; DEC-05/06 pinned Vault fixtures/conformance tests prove exact key/version request, response parsing, and failure classification.

No tests were executed for this decision and no results are claimed.

## 9. Decision boundary and schema/adapter readiness

DEC-07 selects the logical authority, lifecycle semantics, immutable mapping, epoch fencing, no-positive-cache rule, and fail-closed conflict behavior. Together with DEC-04 scope/purpose, DEC-05 provider profile, DEC-06 operation mode, and the finalized DEC-08 logical database security contract ([15](15_DEC08_DATABASE_SECURITY_CONTRACT.md)), they provide the logical contracts needed to begin schema design and provider-adapter design/testing. This decision does not approve executable DDL, constraints/triggers, role/RLS grant SQL, gate tables, migrations, adapter implementation, or deployment. Exact executable schema remains blocked on executable DEC-08 role/RLS/grant DDL, DEC-09/16 gate/recovery representation, and the migration/test-environment convention. Provider acceptance remains blocked on a pinned Vault release/deployment and executed conformance tests. ADR statuses remain unchanged; no finding is marked VERIFIED or ACCEPTED_RISK and no production-readiness claim is made.
