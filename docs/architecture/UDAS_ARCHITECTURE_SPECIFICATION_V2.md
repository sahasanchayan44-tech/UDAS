# UDAS Architecture Specification v2.0

**Status:** Consolidated v2.0 baseline for owner/security review. It is not implementation approval, production readiness, or certification. The proposed [Security Remediation v2.1](../security-remediation/v2.1/00_REMEDIATION_EXECUTIVE_SUMMARY.md) supersedes expiry/locking, tenant isolation, rate-limit ordering and M1 test-scope details where identified; those proposals remain subject to owner review.

> **M1.5 normative addendum (2026-12-25; updated 2026-12-26):** For recovery, restore, event durability, backup anchors, and the global transaction lock order, the owner-approved contract in [M1.5 Final Recovery Architecture](../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md) takes precedence over older Proposed/open text in this specification and v2.1 remediation material, refined at the logical contract level by [17_RECOVERY_DATABASE_CONTRACT.md](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19_BACKUP_WAL_RESTORE_CONTRACT.md](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). DEC-04 scope is selected in [10_DEC04_KEY_SCOPE_DECISION.md](../implementation/m1.5/10_DEC04_KEY_SCOPE_DECISION.md). DEC-05 selects self-hosted Vault Transit as the initial provider in [11_DEC05_PROVIDER_DECISION.md](../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md); DEC-06 selects Vault-side Transit operations with no raw-key retrieval/persistence in [12_DEC06_OPERATION_MODE_DECISION.md](../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md); DEC-07 selects PostgreSQL logical key-registry authority with Vault physical authority, lifecycle/epoch fencing, and fail-closed mismatch behavior in [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md). No Vault release, provider adapter, schema/migration, real IRA deployment/custody, backup/restore tooling, or conformance/test evidence exists yet; environment-dependent behavior remains unverified. Historical provisions remain for traceability and are not silently deleted. Exact RLS/role details, numeric retention/RTO/RPO values, and unrelated owner decisions remain unresolved; see [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](../implementation/m1.5/14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md) and [08_M1.5_REMAINING_BLOCKERS.md](../implementation/m1.5/08_M1.5_REMAINING_BLOCKERS.md).

## 1. Executive summary

UDAS is a self-hosted, multi-tenant authentication authority. M1 is a modular monolith that issues and centrally verifies structured opaque bearer credentials. PostgreSQL is authoritative for credential and policy state. Redis is optional and non-authoritative. Under DEC-05/06, self-hosted HashiCorp Vault Transit is the selected initial key provider and uses Vault-side Transit HMAC operations with no raw-key retrieval/persistence in UDAS, subject to a pinned release/profile and adapter conformance. DEC-07 selects PostgreSQL logical key-registry authority and Vault physical authority with fail-closed reconciliation. Application runtime compromise remains inside the Level 2 threat model: Vault protects key material from direct extraction but cannot preserve authentication integrity from a runtime authorized to invoke Vault.

This version consolidates the v1.1 dossier and owner selections. Owner selections are recorded as directions, not ADR approvals. Items marked **PROPOSED** need owner review. Items marked **OPEN** block final acceptance. No acceptance test is claimed as run.

## 2. System objectives

- Issue and centrally verify high-entropy bearer credentials.
- Support tenant/application policy, revocation, expiry, single-use and bounded/unbounded-use lifecycles.
- Keep secret verifiers and cryptographic key material out of PostgreSQL plaintext fields.
- Maintain future protocol boundaries without implementing future protocols in M1.
- Make failure behavior deterministic and fail closed when a security dependency is unavailable.
- Preserve a clear Level 2 boundary and avoid claims RLS or Vault cannot support.

## 3. Functional requirements

| ID | Requirement | Status |
|---|---|---|
| FR-01 | Multi-tenant system with applications scoped to tenants. | Existing approved project requirement |
| FR-02 | Confidential applications authenticate with rotatable app key ID/secret. | Owner-selected M1 direction |
| FR-03 | Policies constrain secret length, entropy floor, TTL, usage and scopes. | Existing dossier; policy details need consistency review |
| FR-04 | Credentials bind to immutable policy-version snapshots. | Proposed requirement |
| FR-05 | Generate CSPRNG bearer token; disclose plaintext once. | Existing requirement |
| FR-06 | Central verification validates token, verifier, policy, state and usage atomically. | Foundational M1 direction; ADR-012 stays Proposed |
| FR-07 | Suspend, revoke, expire, rotate, and recover credential state. | M1 lifecycle requirement |
| FR-08 | Security events are transactionally persisted and exported. | M1 requirement; export profile proposed |

## 4. Non-functional requirements

- External production transport: TLS 1.3.
- PostgreSQL is authoritative. Redis is optional and never authoritative for credential state.
- Cryptographic core has no FastAPI, PostgreSQL, Redis, or Vault client dependencies; infrastructure adapters call its narrow interfaces.
- No custom cryptographic primitives. Use vetted HMAC-SHA-256, HKDF only for an explicitly selected future Mode B profile, OS CSPRNG, and supported standard libraries.
- Production fails closed for missing provider capability, ambiguous key state, DB failure, or inability to enforce configured rate limits.
- Self-hosted deployment stays one modular monolith; no M1 microservices or geo-distributed active-active.

## 5. Threat model

### 5.1 Level 2 assumptions

Attacker may control PostgreSQL data/backups, application runtime/memory/configuration, and Redis. Vault is a separate trust boundary. Do not assume Vault protects against an authorized compromised application calling cryptographic operations.

### 5.2 What the design can protect

- Raw key extraction from PostgreSQL and application memory, when Vault Transit HMAC keys remain non-exportable and adapter/ACL configuration enforces that.
- Accidental cross-tenant query omissions, through application predicates, tenant-scoped FKs, and RLS under the intended runtime role.
- Race conditions in lifecycle counters, through PostgreSQL conditional row updates.
- Lost issuance responses from creating duplicate committed credentials, through unique idempotency keys.

### 5.3 What it cannot protect

- Authentication integrity during full application-runtime compromise. An attacker can present tokens to the compromised app, invoke allowed Vault operations, access/mutate state through the runtime role, and forge responses.
- Tenant isolation against arbitrary SQL executed under a shared compromised runtime role. Custom GUC RLS context is set by the application and is spoofable by that role.
- Revocation visibility after restoring a stale database unless an independent recovery source is complete and reconciled.
- A stolen static app secret from replay until revocation; it is not a request-signing protocol.

## 6. Architecture

M1 is a modular monolith with separate Control Plane and Data Plane modules, a framework-independent crypto core, PostgreSQL repository, optional Redis limiter adapter, and Vault Transit adapter. Central verification is used for M1; local/stateless verification is deferred. See [component architecture](../diagrams/component-architecture.mmd) and [control/data interaction](../diagrams/control-data-interaction.mmd).

## 7. Control Plane

Control Plane manages tenant/application registration, app credential lifecycle, immutable policy versions, credential governance, key metadata, admin identity, and audit views. It is logically separated and may be restricted to an administrative network. It shares the modular monolith deployment for M1. Admin authentication is separate from app/bearer auth: MFA required; short-lived Secure/HttpOnly/SameSite=Strict sessions with idle and absolute timeout; CSRF checks on state changes; explicit RBAC. Key retirement, bulk revocation, recovery and policy relaxation require explicit confirmation and fresh MFA. Recovery choices (two-admin approval vs controlled host CLI) remain Proposed and must be audited independently.

## 8. Data Plane

Data Plane handles application authentication, layered rate limiting, token issue/parse/verify, atomic lifecycle transitions, and event persistence. No admin-only route is callable using an application credential; no data-plane bearer token authenticates an administrator.

## 9. Cryptographic architecture

### 9.1 Byte conventions

- UUID text on the API is canonical lowercase `8-4-4-4-12` hexadecimal. Cryptographic inputs use its 16-byte network-order/RFC 4122 octet sequence: remove hyphens and decode hex; no host-endian field swapping.
- `U16BE(n)` means exactly two unsigned big-endian bytes, with `0 <= n <= 65535`.
- Public ID and secret use RFC 4648 URL-safe alphabet `A-Z a-z 0-9 - _`, no `=`, ASCII only. Decode then re-encode without padding; byte equality with input is required. Reject noncanonical tail bits.
- The bearer public ID is a separate 12-byte random identifier, not a UUID. It is encoded as exactly 16 canonical unpadded Base64url characters. UUID fields such as tenant_uuid and application_uuid remain 16 network-order bytes.
- Secret bytes are generated directly by OS-backed CSPRNG. Base64url is representation and adds no entropy.

### 9.2 Bearer HMAC input

**Owner-selected structure:** domain separator, tenant UUID bytes, application UUID bytes, public ID bytes, and length-prefixed secret bytes.

**Owner-approved exact profile (2026-12-24):**

```text
ASCII("UDAS") || 0x00 ||
ASCII("bearer-verifier") || 0x00 ||
ASCII("v1") || 0x00 ||
tenant_uuid[16] ||
application_uuid[16] ||
public_id[12] ||
U16BE(secret_length) || secret_bytes[16..32]
```

The `v1` above is the HMAC-message profile version. It is distinct from token wire version `b1` and from the UUID/key identity that maps to a Vault key version. HMAC is HMAC-SHA-256 with exactly 32 output bytes, without truncation. `key_purpose=bearer-verifier` is checked in the registry and cannot be substituted by an application-authentication key. The public ID contributes exactly 12 raw bytes; it is not decoded as a UUID.

**Proposed key scope:** one global physical Vault key for `bearer-verifier` and one for `application-auth` per UDAS deployment; tenant/application separation is in HMAC message bytes. This keeps key count and rotation operations small but increases compromise blast radius. Per-tenant keys may be selected where isolation requirements justify provider metadata, Vault policy, backup, and rotation costs; per-application keys are not the default.

### 9.3 Application-authentication HMAC input

**Proposed exact profile:**

```text
ASCII("UDAS") || 0x00 ||
ASCII("application-auth") || 0x00 ||
ASCII("v1") || 0x00 ||
tenant_uuid[16] ||
application_uuid[16] ||
application_credential_uuid[16] ||
U16BE(32) || app_secret[32]
```

The public `app_key_id` is a canonical UUID identifying the application-credential row; it is parsed to the 16 raw bytes above. The 32-byte app secret is high-entropy credential material and is not stored. Separate HMAC key purpose is mandatory. This exact encoding is **PROPOSED pending owner review**, even though the application credential model itself is owner-selected.

### 9.4 Owner-approved known-answer test vectors (2026-12-24)

Both vectors below were approved by the owner on 2026-12-24. They use a test-only HMAC key `00 01 ... 1f`; it is not a production key. Inputs are shown as hex after construction. The bearer vector is for the approved bearer profile in §9.2. The application-auth vector remains a test fixture for the exact bytes shown and does not expand the bearer profile.

| Vector | Input components | Complete message hex | Expected HMAC-SHA-256 |
|---|---|---|---|
| Bearer | tenant UUID `00112233-4455-6677-8899-aabbccddeeff`; app UUID `10213243-5465-7687-98a9-bacbdcedfe0f`; public ID bytes `00..0b`; secret bytes `20..3f` | `55444153006265617265722d76657269666965720076310000112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f000102030405060708090a0b0020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` | `7cd161b3ea16ba9d70aee26e42f80fff5dbb4bf34cbf28220ac88d2a42d395ec` |
| App auth | Same tenant/app; app credential UUID `ffeeddcc-bbaa-4988-7766-554433221100`; secret bytes `20..3f` | `55444153006170706c69636174696f6e2d617574680076310000112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0fffeeddccbbaa498877665544332211000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` | `61fa9ac29193ba750d323dd5ce8b098053e701ba76cd112a4746e1469fa8551d` |

Vector generation was performed with the local Python standard-library HMAC implementation for documentation. This is not a system test or provider conformance result. AT-04 must independently reproduce the values.

### 9.5 Randomness and entropy

- Secret length is 16–32 random bytes; default 32 bytes. Uniform full-byte CSPRNG output gives 8 bits per generated byte: 128-bit minimum and 256-bit default.
- Public ID is 12 CSPRNG bytes encoded as exactly 16 canonical unpadded Base64url characters (96 bits for identifier collision resistance, not authentication entropy). It is not a 16-byte UUID.
- Use operating-system CSPRNG only. Rejection sampling is required if generating from a constrained alphabet; no modulo bias and no character-class composition rules.
- A statistical test cannot prove entropy. Evidence is approved source, byte count, correct construction, and code review/testing once implementation exists.

### 9.6 HKDF future profile

HKDF is not the M1 default. If future Mode B is approved, use RFC 5869 HKDF-SHA-256 with both Extract and Expand, output 32 bytes. Proposed future inputs:

- `IKM`: exactly 32 random bytes per logical key version, wrapped by a selected authenticated provider operation.
- `salt = ASCII("UDAS-HKDF-SALT") || 0x00 || ASCII("v1") || key_version_uuid[16]`.
- `info = ASCII("UDAS-HKDF-INFO") || 0x00 || ASCII("v1") || 0x00 || purpose_ascii || 0x00 || scope`, where purpose is exactly `bearer-verifier` or `application-auth`; scope is `0x00` for global or `0x01 || tenant_uuid[16]` for tenant-scoped.
- Compute `PRK=HMAC-SHA256(salt, IKM)` then `OKM=HMAC-SHA256(PRK, info || 0x01)` for 32-byte output. This is one Expand block.

**Future profile vector (PROPOSED):** IKM `00..1f`; key-version UUID `aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee`; purpose `bearer-verifier`; tenant UUID same as bearer vector. Expected PRK `e0413479f739eecc67518786c29a481d6eb218a098f2e9c3286fcff44ea005d3`; expected OKM `deb8181ecc1bda867d53f98f3e914e6af320d670d1c3c2e51617b732fa0263e2`. Also run RFC 5869 published test vectors. This profile does not authorize Mode B.

## 10. Token format

Format: `udas_b1_<public_id>_<secret>`.

- Prefix is exact lowercase ASCII `udas`; token wire version is exact `b1`.
- Public ID is 12 bytes encoded as exactly 16 canonical unpadded Base64url characters.
- Public ID is not a UUID. UUID fields elsewhere in the token/HMAC contract use 16 RFC 4122/network-order bytes.
- Secret is 16–32 bytes encoded as canonical unpadded Base64url; 32-byte default is 43 characters. A 16-byte minimum is 22 characters.
- Total token length is 47–68 ASCII bytes inclusive. Parser accepts only ASCII, exact four components, exact prefix/version, and strict canonical decode/re-encode. Reject before DB/Vault.
- Public ID collision is resolved by PostgreSQL unique constraint and bounded regeneration/retry. Exhaustion fails issuance; no duplicate ID is returned.
- `b1` does not encode or imply the cryptographic key version.

## 11. Key management and Vault integration

### 11.1 KeyProvider contract

**M1.5 implementation boundary:** The existing runnable M1.1 `KeyProvider` protocol is narrowly scoped to `compute_mac_for_issuance` and `compute_mac_for_verification` over an immutable `KeyVersion` snapshot and returns exact full 32-byte HMAC-SHA-256 tags. Lifecycle creation/metadata/retirement operations below are conceptual control-plane capabilities with separate identities, not methods authorized on the runtime provider interface (DEC-06/07). Provider-neutral interface contract:

| Operation | Contract |
|---|---|
| `create_key_version(purpose, scope, request_id)` | Control-plane capability: creates or registers a candidate non-exportable provider key under the selected profile, reconciled by request ID before activation; returns provider reference, provider-native version, algorithm, and status metadata. Not available to UDAS runtime verification/issuance. |
| `compute_mac_for_issuance(key_version_id, message)` | Only for logical Active key after purpose/scope/state validation; exact HMAC-SHA-256; returns 32 bytes; never available for Verify-only/Retired. Under DEC-06 calls Vault with the exact immutable key reference and explicit native version outside PostgreSQL locks. |
| `compute_mac_for_verification(key_version_id, message)` | For Active or Verify-only key; returns exact 32-byte MAC for adapter-level constant-time compare. Retired is rejected before provider call. Under DEC-06 M1 uses this Vault generation path plus local constant-time comparison; provider-side `/verify` is not the primary M1 operation. |
| `verify_mac_for_credential(key_version_id, message, expected_mac)` | Conceptual convenience: invalid MAC is ordinary invalid credential; provider outage/permission/malformed response is an operational failure. Only selected where pinned provider conformance establishes exact semantics. |
| `get_key_metadata(key_version_id)` | Control-plane/reconciliation capability: returns provider identity, native version, algorithm, purpose/scope reference, and physical state only; no key bytes. |
| `health()` | Bounded provider health/capability check; never treated as proof that a particular key/version is usable or that logical state is active. |
| `retire_key_version(key_version_id, reason, request_id)` | Control-plane/recovery capability: commits UDAS logical retirement first and permanently; provider-side disablement/reconciliation follows where supported. All calls idempotent/audited and subject to DEC-07/recovery gates. |

Timeouts are bounded. No unbounded retries or positive key-state cache; retry only idempotent operations within deadline. Key creation/configuration timeout enters reconciliation-required state before activation. No silent app-side key fallback. Provider auth is workload-specific and least-privilege. Never use Vault root token in the application.

### 11.2 Vault Transit adapter selected profile

Under DEC-05/06, self-hosted HashiCorp Vault Transit is the selected initial M1 provider and M1 uses Vault-side Transit HMAC operations for issuance and verification. No specific Vault release, edition, auth mount, ACL text, HA/backup/DR deployment, or response behavior has been tested in this repository; the adapter is not production-ready until a pinned release/profile passes conformance. Current HashiCorp documentation describes Transit HMAC and verification endpoints and key versions; HMAC response examples differ between the simple and batch examples (`vault:vN:` vs a bare value). Adapter conformance must freeze the exact response grammar for the selected build rather than assuming either form. Relevant current docs: [Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit) and [Transit overview](https://developer.hashicorp.com/vault/docs/secrets/transit).

**Selected DEC-05/06/07 compatibility profile (environment-dependent items still require pinned conformance):**

- Pin an explicit supported self-hosted Vault release/edition/build artifact and deployment profile after conformance testing; floating `latest` tags/ranges and mixed-version serving are prohibited. No version is asserted here.
- Use a dedicated Transit mount and one unique immutable Transit `hmac` key per immutable UDAS key version; key names follow the deployment-pinned `udas-<key_id>` grammar and are never reused. Under this profile each provider key has native version `1`, and requests explicitly send `key_version: 1` (never omitted, `0`, or `latest`). This avoids relying on unverified in-place rotation behavior for HMAC keys.
- Use Transit HMAC SHA-256 only (`/hmac/<name>/sha2-256`); require 32-byte/256-bit HMAC key material where the pinned build supports the required key-size metadata, and reject unexpected algorithms/response lengths.
- Configure `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false`, derived/convergent use disabled, and auto-rotate disabled; verify creation/read metadata on the pinned release. No raw key retrieval/export/persistence in UDAS; only exact 32-byte verifier tags are stored in PostgreSQL.
- Store UDAS key-version UUID, Vault mount/key reference, and Vault-native key version as immutable registry mapping under DEC-07. Never infer native version from token wire version `b1` or a mutable alias. Unsupported/ambiguous response prefixes or native-version disagreement fail closed and fail conformance if they cannot be resolved deterministically.
- Vault ACL policy must deny runtime key create/config/rotate/delete/export/backup/policy/mount/unwrap/encrypt/decrypt/rewrap/datakey paths and permit only required exact HMAC generation paths for registered key references; metadata reads and provider-side lifecycle/disable actions require separate control-plane/recovery identities. Runtime, control-plane, migration, recovery/restore, break-glass, and Vault operator/deployment identities are separate under DEC-05.
- Authentication: use a supported workload identity for the pinned deployment; for standalone Docker, short-lived token delivery through a separately protected auth agent/credential mechanism requires operator selection and conformance. Do not store a long-lived token in the image, source, logs, or ordinary config. Token refresh failure fails closed.
- TLS certificate and hostname validation are mandatory; configure the pinned CA and reject invalid trust/hostname/no-verify modes. Provider errors: timeout, permission denied, unknown key/version, disabled key, malformed/ambiguous result, version mismatch, and seal/unavailability fail closed; invalid MAC is a credential failure, not an operational outage. Retry only bounded transient idempotent HMAC requests without exceeding the configured deadline and without changing exact key/version.
- Backup/recovery: Vault seal/unseal custody, quorum, HA/failover, backup/restore, and DR procedures are separate from PostgreSQL restore and subject to pinned-edition conformance. Before UDAS readiness after either restore, reconcile exact logical registry state/provider mapping/version and required retirement/revocation events; no Vault backup key recovery is claimed without tested procedure/evidence.

Provider references: HashiCorp [Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit) is source for documented routes/fields. Documentation is not conformance evidence. Vault version behavior, response encoding, ACL semantics, HA, and recovery must be tested in the selected deployment. The earlier proposal to rely on in-place HMAC-key rotation or `min_encryption_version`/`min_decryption_version` thresholds as primary lifecycle authority is superseded by DEC-05/06/07: thresholds are not relied on for logical authorization; unique per-version keys and the PostgreSQL registry fence are authoritative.

### 11.3 Lifecycle

- **Active:** may issue and verify subject to current registry epoch/state/gate checks. UDAS issuance selects the unique active version for the explicit purpose/scope.
- **Verify-only:** verifies credentials bound to that exact immutable key ID/native version only; never issues and never returns to Active.
- **Retired:** terminal; rejects issuance and verification before provider call, whether or not provider-side disable succeeds. Under compromise, logical retirement is immediate and authoritative; provider-side disablement/threshold/deletion actions follow best-effort after logical commit and never fan out to credential rows.
- Logical state is authoritative in the PostgreSQL UDAS registry under DEC-07, together with immutable purpose/scope/provider mapping, unique-active constraint, and monotonic per-key `registry_epoch`. Physical provider state is authoritative for whether the key exists/is enabled/executes. Any mismatch, missing/extra key, stale epoch, unresolved gate, or inconsistent mapping fails closed and requires reconciliation. No unbounded positive state cache is permitted.
- Normal rotation: create/validate a new unique provider key outside registry authority, then atomically insert the new Active immutable key version (epoch 1) and demote the previous Active to Verify-only (epoch increment) in one registry transition with required recovery gates; existing credentials keep their exact old key ID/native version. Concurrent issuance/verification revalidates epoch/state under the key-row lock and never commits stale material.
- Emergency rotation/retirement: retire the affected version logically, deny all further issuance/verification for it, record audit/recovery events, and reconcile provider state afterwards. No grace period on compromise and no local fallback.

## 12. Application authentication

M1 uses static confidential app key ID and 32-byte OS-CSPRNG app secret over TLS 1.3. Store only HMAC-SHA-256 verifier under separate `application-auth` key purpose. Authentication binds caller to tenant/application from DB; request fields cannot override it. Public/browser/mobile clients cannot receive confidential credentials and must use a confidential backend/BFF. Revocation is immediate. Rotation overlap is zero. Future request signing and mTLS are evaluated separately, not M1 requirements.

## 13. Tenant isolation

Application authorization and explicit tenant/application predicates are primary. Enable and FORCE RLS on all M1 tenant-scoped tables. Runtime role must not be superuser, `BYPASSRLS`, table owner, or migration role; it has no DDL/policy-alteration grants. Migration, restore, and break-glass roles are separate. Tenant context is transaction-local; pool reuse is tested. Composite tenant FKs prevent cross-tenant relationships. Under DEC-04, global/system key rows are inaccessible to ordinary tenant runtime and cannot bind tenant authentication credentials. RLS is only a defense against accidental query omission; arbitrary SQL under compromised runtime role can spoof a custom GUC. Separate DB/deployment per tenant is an optional stronger isolation model with cost, not current M1 default.

## 14. Policy engine

Policy inheritance is monotonic: child policy may tighten, not weaken. Credentials bind to immutable policy-version snapshot. Minimum entropy cannot be below 128 bits; `max_uses=NULL` means unlimited when not single-use; single-use means one successful consumption. Scope and IP constraints intersect. Exact field truth tables remain in `09_POLICY_ENGINE.md`; policy updates do not silently mutate already-issued credential snapshots. Admin relaxation requires fresh MFA and audit.

## 15. Credential lifecycle

States: created, active, suspended, consumed, expired, revoked. Creation is not externally usable until verifier and credential commit. Successful bounded/single use increments count and transitions to consumed when bound reached. Unlimited use retains active state until expiry/suspension/revocation. Revoked/consumed terminal states do not reactivate. Credential rotation is distinct from key rotation. Compromise bypasses any normal rotation grace; app credential M1 overlap is zero. **Proposed contract note (2026-12-27):** automatic/manual credential rotation details (policy interval/due clock, independent replacement issuance, persisted `created` activation, finite grace/zero-overlap deadlines, idempotency/replacement constraints, six-stage IRA integration, secure one-time delivery, emergency handling) are in [M1.5 Automatic Credential Rotation Contract](../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [Failure Matrix](../implementation/m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md); they are **owner-pending, unimplemented, and not framework evidence**. ADR-021 remains Proposed.

## 16. Verification pipeline

1. Authenticate app credential; bind tenant and application.
2. Coarse app/source-IP limit using socket peer or trusted proxy-derived IP.
3. Parse and canonicalize token before DB/Vault.
4. Fine `(tenant_id, public_id)` limiter.
5. Scoped DB lookup and recorded key-version/purpose resolution.
6. Vault HMAC verification for Active/Verify-only logical version.
7. Policy/context checks.
8. Short PostgreSQL `READ COMMITTED` transaction, conditional credential update and same-tenant revocation check.
9. Insert success/state audit and transactional outbox in same transaction; commit.
10. Return success only after commit.

See [verification flow](../diagrams/verification-flow.mmd). Invalid/missing/mismatched/expired/revoked/suspended/consumed credentials receive uniform `authenticated=false, invalid_credential`. Provider/DB outage yields operational failure (503) without silently disabling controls.

## 17. PostgreSQL design and concurrency

PostgreSQL 16+ is authoritative. Runtime uses short READ COMMITTED transactions. Do not perform Vault RPC while holding credential row locks. The statement-time expiry rule and SQL below are historical v2.0 text, superseded by the post-lock time sample and retirement fence proposed in [Security Remediation v2.1 §04](../security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md). Do not use the SQL below as a normative transaction contract pending owner review.

Required conditional use predicate:

```sql
(max_uses IS NULL OR use_count < max_uses)
```

**Historical, superseded v2.0 mutation example (non-normative; retained for traceability):**

```sql
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL app.current_tenant_id = '<authenticated tenant UUID>';

UPDATE credentials AS c
SET use_count = c.use_count + 1,
    status = CASE
      WHEN c.single_use
        OR (c.max_uses IS NOT NULL AND c.use_count + 1 >= c.max_uses)
      THEN 'consumed'
      ELSE 'active'
    END,
    last_used_at = statement_timestamp()
WHERE c.id = $1
  AND c.tenant_id = $2
  AND c.application_id = $3
  AND c.status = 'active'
  AND (c.max_uses IS NULL OR c.use_count < c.max_uses)
  AND (c.expires_at IS NULL OR c.expires_at > statement_timestamp())
  AND NOT EXISTS (
      SELECT 1 FROM revocations AS r
      WHERE r.credential_id = c.id AND r.tenant_id = c.tenant_id
  )
RETURNING c.id, c.status, c.use_count;
-- If one row returned: insert success audit + outbox, then COMMIT.
-- If zero rows: do not return authenticated success.
```

The application treats zero rows as authentication failure. Audit/outbox failure rolls back the mutation. The tenant GUC comes only from authenticated application context but remains spoofable by a compromised database role.

The mutation updates `use_count=use_count+1`, sets `status='consumed'` for `single_use` or when `use_count+1 >= max_uses`, otherwise remains active, and checks active status, expiry, tenant/application IDs, policy/key state as applicable, and no same-tenant revocation.

Verification, suspension, and revocation update the same credential row. If verification commit precedes later revocation, it may succeed. If revocation/suspension commits first, subsequent mutation fails. This is DB commit order; a previously committed response may arrive later over the network.

Required checks: `use_count>=0`; finite `max_uses>=1`; bounded `use_count<=max_uses`; single-use finite max is 1; unique `(tenant_id,application_id,public_id)`; composite tenant FKs; one active key per purpose/scope. RLS requires exact policies including global rows. Failure of audit/outbox insert rolls back state mutation.

M1 tenant tables requiring RLS are `tenants`, `administrators`, `applications`, `application_credentials`, `issuance_idempotency_records`, `token_policies`, `policy_versions`, `credentials`, `credential_verifiers`, `encryption_key_versions`, `revocations`, `audit_events`, `audit_outbox`, and `rate_limit_buckets`. Table owner/migration/restore roles are separate from runtime. Tests inspect policy flags and behavior, role flags, composite FKs, and pooled-connection tenant context.

### Issuance idempotency

Enforce unique `(tenant_id, application_id, idempotency_key)` in PostgreSQL. Canonicalize non-secret issuance fields and store a request fingerprint. The winning transaction writes credential, verifier, completed idempotency record, audit event, and outbox atomically. Same key/same fingerprint after commit returns conflict with non-secret IDs only; same key/different fingerprint returns `409 idempotency_key_reused`. No plaintext token is persisted or replayed. Generate verifier before the short DB transaction; uniqueness resolves races and losing requests discard generated token material. Fingerprint canonicalization and retention/reuse interval are owner decisions.

### Revocation/suspension transaction

Revocation updates the credential row first, then inserts the same-tenant revocation record, audit event, and outbox in the same transaction. Suspension updates the same credential row and commits its event/outbox in that transaction. Verification conditional update uses that same row as serialization point. Do not lock the revocation table before credential row in either path; keep one lock order. Key rotation serializes on the key-purpose/scope registry row and unique active-key constraint; Vault coordination is not a distributed atomic transaction, so partial completion enters fail-closed reconciliation state.

## 18. API security

- TLS 1.3 externally. Verify certificates for Vault and database connections where networked.
- Publish endpoint-by-role/tenant authorization matrix. Application caller cannot invoke admin functions.
- CORS is not auth; explicit origin/method/header allowlists; no wildcard credentialed CORS. Admin origins default absent until console is in scope.
- M1 max body is 64 KiB; reject oversized bodies before JSON parsing; response limits and per-route tighter limits are deployment configuration.
- Uniform verification failure body; operational dependency failures are 503. Never disclose key IDs, tenant existence, raw SQL/provider errors, or token values.
- Internal HTTP is allowed only over a private isolated container network without untrusted access. Otherwise TLS; mTLS is a deployment option, not required for every internal hop.

### M1 authorization matrix (proposed)

| Operation | App credential | Tenant auditor | Tenant admin | Platform super-admin |
|---|---:|---:|---:|---:|
| `POST /v1/auth/verify` | Own app only | No | No | No (admin identity cannot substitute) |
| `POST /v1/credentials` | Own app/policy scope | No | Optional tenant-governed issue only if explicitly enabled | Yes |
| Credential revoke/suspend/reactivate | No by default | No | Own tenant | Yes |
| Application/app-secret management | No | No | Own tenant | Yes |
| Policy read | No | Read only if assigned | Own tenant | Yes |
| Policy mutation | No | No | Own tenant with policy bounds | Yes; relaxation requires fresh MFA |
| Audit read/export | No | Own tenant read-only | Own tenant | Global |
| Key retirement/rotation | No | No | No | Yes, fresh MFA + explicit confirmation |

Exact route list and scope overrides remain owner-review items; default is deny if absent from the matrix.

## 19. Rate limiting

Order: app auth → `(application_id, source_ip)` coarse limit → parse → `(tenant_id, public_id)` limit → DB/Vault. Default source IP is socket peer. If configured proxy parsing, only configured CIDRs and one selected forwarding header are trusted; ingress overwrites header; malformed/duplicate/overlong chain is rejected or falls back to socket peer per explicit deployment config, never caller body IP.

**Proposed algorithm:** Token bucket, atomic updates, configurable per-app/IP and tenant/public-ID quotas, TTL, per-tenant/global bucket caps, bounded cleanup. Redis optional fast store; Redis outage uses PostgreSQL atomic upsert fallback. If Redis and PG unavailable, return 503. If fallback is at capacity or cannot record, fail closed. Exact quotas are capacity/deployment parameters, not fabricated global constants. Volumetric edge protection may be provided by ingress but does not replace UDAS dimensions.

## 20. Audit integrity

State-changing events (issuance, activation, successful consumption, suspension, reactivation, rotation, revocation, key lifecycle) are inserted in the primary transaction with outbox. Failure attempts with no state mutation are separate events and may be sampled/rate-limited only if policy says so; security state events are never sampled. Stable event UUID, event type, tenant/actor IDs, timestamp, correlation/request ID, result category; no token, secret, HMAC input, or raw provider credentials.

Outbox delivery is async at-least-once; sink deduplicates by stable event ID. Exporter retries bounded with backoff, alerting on age/backlog and poison event. Runtime role cannot update/delete audit events; separate owner/superuser still can, so this does not protect against DB compromise. Independent append-only store and integrity verification are required for stronger tamper evidence. Retention and sink provider remain owner/deployer configuration.

## 21. Recovery and backup restoration

**Proposed default:** Independent security-event/recovery ledger outside PG and runtime write credentials. Events include revocation, key retirement, app/tenant disable, and recovery-relevant policy changes. Each event has stable ID, ordered checkpoint/sequence, target, event type, effective time, source transaction reference when available, and integrity evidence supported by chosen store. Export requires durable acknowledgement or explicitly declared RPO. Ordinary async SIEM logs alone do not prove recovery completeness.

Restore procedure: enter maintenance; restore PG and replay available WAL to target; validate independent ledger checkpoint/sequence; apply all applicable later revocations/retirements idempotently; reconcile registry with Vault state; run integrity and tenant consistency checks; record operator signoff. Missing ledger, gap, invalid checkpoint, ambiguous key state, or incomplete WAL keeps Data Plane blocked. Emergency branch may retire affected key versions/bulk revoke, but that is invalidation, not proof of individual event completeness. Ledger system/RPO are proposed/open.

## 22. Deployment

Self-hosted Docker-compatible modular monolith. PostgreSQL primary, optional Redis, external Vault deployment, encrypted backups/PITR. Runtime, migrations, restore, and Vault operator identities separated. Production startup rejects local dev key provider, DB superuser/BYPASSRLS, invalid Vault TLS, unresolved provider capability, missing body limits, unsafe CORS, and trusted-proxy settings without CIDRs. Vault operational availability, unseal/seal controls, HA, backup, restore, and token auth are deployment runbook requirements. No cloud or separate UDAS microservice is required by default.

Release integrity requires dependency scanning, SBOM, secret scanning, signed artifact and provenance verification. Proposed policy blocks known-exploited and critical findings absent time-limited owner-approved exception; license threshold and trusted signer identity remain open.

## 23. Testing

AT-01–AT-24 are detailed in [UDAS_SECURITY_ACCEPTANCE_MATRIX_V2.md](UDAS_SECURITY_ACCEPTANCE_MATRIX_V2.md). Required before authorization: exact crypto vectors, Vault version conformance, PostgreSQL lock schedules, tenant isolation, idempotency races, proxy/rate-limit failure tests, audit/export failure injection, recovery drill, startup validation, and signed release verification. No tests are represented as passed here.

## 24. M1 scope

Included: crypto foundation, structured bearer token, CSPRNG/entropy policy, Vault adapter after conformance, app authentication, tenant authorization, immutable policies, issue/lifecycle/revoke, central verification, atomic usage limits, rate limiting, audit/outbox, PostgreSQL, Docker deployment, security validation.

Deferred: TOTP, HOTP, challenge-response, device-bound authentication, full user sessions, public developer console, website, SDKs, geo-distributed active-active, local stateless verification, and microservices.

## 25. Future roadmap

Only after M1 acceptance and owner authorization: consider additional provider adapters, Mode B if needed, request-signed application authentication/mTLS, future protocol modules, session/device systems, SDKs, and UI. Each requires a separate threat/ADR review.

## 26. Residual risks

- Compromised runtime can use Vault oracle and forge app responses; no authentication-integrity claim during that period.
- Shared runtime DB role plus custom-GUC RLS does not isolate against arbitrary SQL compromise.
- Vault native key-version and response-format behavior must be pinned/conformance-tested; no production-ready adapter is claimed.
- Independent recovery completeness depends on selected ledger guarantees and acknowledgement RPO.
- Static app secrets are replayable until immediate revocation.
- Operational rate quotas, CORS origins, admin recovery, ledger, audit retention, and release policy require owner/deployer decisions.

## 27. Open decisions

DEC-08 deployment-profile direction, DEC-09/DEC-16 recovery direction, DEC-04 scope/purpose direction, and DEC-05/06/07 provider/operation/registry-authority directions are recorded in the M1.5 decision records; the DEC-08 logical database security contract is finalized in [15](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); the DEC-09/16 logical recovery database/IRA/pending-gate/six-stage protocol, failure matrix/proposed tests, and backup/WAL/restore/operational contract are finalized in [17](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md); and explicit consolidated DEC-10–DEC-17 recommendations with approval boundaries, dependencies, implementation consequences, and proposed validation are recorded in [20](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) (**recommendations only; owner approval pending for DEC-10–DEC-15 and DEC-17**). Remaining open items include: owner approval of those DEC-10–DEC-15/17 recommendations and deployment-specific values; pinned Vault release/edition/build, auth/renewal method, ACL policy text, HA/backup/DR and exact HMAC response behavior; executable registry schema/constraints/roles/grants/gate procedures, isolated tenant-cell infrastructure, and migration convention; exact byte profiles and independent vectors; real IRA deployment/custody and backup/WAL/restore tooling/environments plus numeric retention/RTO/RPO values; idempotency retention/reuse/quota approval; rate quotas/proxy header and numeric budgets; admin recovery/session/two-person/break-glass approval and API authorization/CORS/internal TLS deployment profile; audit sink/capacity/retention; release thresholds/signer/license/exception policy; owner ADR actions and Gate E. See [owner register v2](../decisions/UDAS_OWNER_DECISION_REGISTER_V2.md), [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](../implementation/m1.5/14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md), and [08_M1.5_REMAINING_BLOCKERS.md](../implementation/m1.5/08_M1.5_REMAINING_BLOCKERS.md).

**M1.5 status note (2026-12-25; updated 2026-12-26):** DEC-04 scope, DEC-08 deployment-profile direction, DEC-09/DEC-16 recovery direction, and the transaction lock order remain owner-approved at the scope recorded in the M1.5 decision records. DEC-05/06/07 provider, operation-mode, and registry-authority directions are selected (owner-delegated architecture direction) in [11](../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md), [12](../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md), and [13](../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md). The DEC-08 logical database security contract is finalized in [15](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); the DEC-09/16 logical recovery database/IRA/pending-gate/six-stage protocol, failure matrix/proposed tests, and backup/WAL/restore/operational contract are finalized in [17](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). The final consolidated DEC-10–DEC-17 pass is recorded in [20](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md); it makes explicit recommendations for DEC-10–DEC-15 and DEC-17 that remain **owner-pending** (not approved by that document), retains the already-approved DEC-16 direction and logical contracts without reopening them, distinguishes architectural choices from deployment-specific configuration, and identifies the concrete PostgreSQL implementation blueprint as the next milestone once approvals/authorization exist. No Vault release/provider conformance, real IRA deployment/custody, executable schema/migration/roles/grants/gate procedures, backup/restore tooling, isolated infrastructure, numeric retention/RTO/RPO values, or implementation/test evidence is claimed; gates/recovery deployment and unrelated decisions remain outstanding. The former open recovery-ledger direction in this section is superseded by the M1.5 recovery contract. ADR statuses are unchanged and no finding is marked VERIFIED or ACCEPTED_RISK. Total executed tests remain 0.
