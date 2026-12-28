# UDAS M1.5 — DEC-06 Operation Mode Decision

**Decision date:** 2026-12-26  
**Status:** Owner-delegated architecture direction selected for M1.5. M1 uses Vault-side Transit cryptographic operations (Mode A) with no raw key retrieval or persistence in UDAS. No ADR status is changed. This is not implementation authorization, provider conformance evidence, test evidence, production readiness, or a finding closure.

**Related decisions:** [DEC-05 provider decision](11_DEC05_PROVIDER_DECISION.md), [DEC-07 registry authority](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), [DEC-04 scope](10_DEC04_KEY_SCOPE_DECISION.md), [M1.5 Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md).  
**Existing implementation contracts:** `src/udas/crypto/key_provider.py`, `mac.py`, `bearer.py`, `token.py`, `errors.py`; M1.1 implementation report; M1.4 verification implementation report.

## 1. Decision

M1 uses **Vault-side Transit HMAC operations for both issuance and verification**. The UDAS process constructs the exact UDAS message bytes, calls the Vault Transit HMAC endpoint with the exact immutable key reference and provider-native version, receives a 32-byte HMAC-SHA-256 tag, and performs local constant-time comparison for verification through the existing `KeyProvider` interface.

The selected constraints are:

- **No raw key retrieval, export, decryption, unwrapping, persistence, logging, or memory residency in UDAS.** Only message bytes, request metadata, provider response validation state, and the 32-byte output tag are present in UDAS memory. PostgreSQL stores the 32-byte verifier tag and immutable key identity/mapping, never raw key bytes or provider credentials.
- **No Mode B, envelope unwrap, HKDF-derived app-side key, local provider, or fallback in M1.** Future Mode B/provider work requires separate conformance and threat review and must not silently alter M1 behavior.
- **Exact provider-native version selection.** Every operation sends the exact positive native version from the immutable PostgreSQL key-registry mapping. Omission of `key_version`, value `0`, `"latest"`, or any alias substitution is prohibited.
- **Response validation and normalization.** The adapter accepts only the frozen pinned-release successful response shape, rejects malformed/unsupported/ambiguous/version-mismatched responses, and returns exactly 32 raw HMAC-SHA-256 bytes to the existing crypto core.
- **Existing interface compatibility.** The M1 Vault adapter implements the existing two-method `KeyProvider` protocol; cryptographic message bytes, token grammar, HMAC output size, constant-time comparison, and approved vectors are unchanged.
- **Future-provider extensibility.** Lifecycle, registry, credential verification, and token logic remain provider-neutral. A future provider must implement the same immutable key-version operation contract and its own conformance suite without redesigning lifecycle or verification.

## 2. Alternatives and rationale

| Alternative | Advantages | Disadvantages / decision |
|---|---|---|
| Vault-side Transit HMAC (selected, Mode A) | Raw key material stays outside PostgreSQL and UDAS process memory; fits self-hosted Vault selection and existing HMAC interface; HMAC inputs/outputs remain explicit. | Adds network/provider availability and oracle exposure; compromised runtime can still invoke allowed HMAC operations. Requires exact Vault profile/conformance. |
| App-side Mode B with envelope-unwrapped IKM and HKDF | Could fit providers that only wrap/unwrap keys; may reduce per-MAC provider calls if local caching were allowed. | Exposes raw/derived key material in compromised runtime memory and requires a new HKDF byte profile, wrapping/AAD, cache lifecycle, recovery, and provider KDF/unwrap conformance. Deferred; not authorized. |
| Provider-side boolean verify endpoint only | Could avoid returning a tag to UDAS and centralize comparison. | Existing M1.1 `KeyProvider` returns bytes; provider boolean/prefix semantics are not uniformly documented and would require changing the crypto/verification interface; a compromised runtime can still call allowed operations. Not selected for M1. |
| Local dev key provider or raw-key fallback | Simple development. | Violates key-isolation boundary and risks production misuse; no production fallback is allowed. Existing test fakes remain test fixtures only. |

## 3. Trust boundary and limitations

Vault protects key secrecy to the extent the pinned non-exportable profile and ACLs are implemented and tested. It does not prevent a compromised UDAS runtime holding a valid workload token from requesting HMACs for allowed paths or from forging application responses. Rate limiting, authentication, logging, and runtime compromise protections remain separate requirements. The adapter must never log or expose message bytes, token/secret values, HMAC tags, provider tokens, or raw provider response bodies; only sanitized categories and identifiers may be recorded.

The adapter is a cryptographic oracle client under the runtime identity. It does not validate tenant authorization, credential lifecycle, policy, scope, or key logical state on its own; those authoritative checks are performed by the application/PostgreSQL transaction contract in DEC-07. The adapter does enforce its local exact key-reference/state prechecks before network I/O and fails closed on invalid inputs.

## 4. Compatibility with the existing M1.1 `KeyProvider` contract

### 4.1 Existing interfaces preserved

| Interface | Existing contract (unchanged) | Vault adapter behavior |
|---|---|---|
| `KeyVersion` | Frozen logical reference: immutable UUID `key_id`, explicit `purpose` (`bearer-verifier` or `application-auth`), logical `state` (`active`, `verify_only`, `retired`), nonempty `provider_ref`, nonempty `native_version`; no key material. | Adapter validates exact types, parses `provider_ref` and canonical decimal native version, and treats it as an immutable reference. It never mutates or infers a different version. |
| `KeyProvider.compute_mac_for_issuance(key_version, message)` | Called only for an Active exact key version after purpose/state checks; returns full 32-byte HMAC-SHA-256 tag. | Sends exact `provider_ref`/native version request to Vault; returns normalized 32-byte tag. Rejects Retired/Verify-only/malformed/unsupported references before network where possible. |
| `KeyProvider.compute_mac_for_verification(key_version, message)` | Called for Active or Verify-only version; returns full 32-byte tag for comparison. | Same exact-version Vault HMAC request; no latest lookup, no automatic retry with another key/version, no fallback. |
| `issue_verifier` / `verify_verifier` | Purpose/state validation, 32-byte length validation, provider exception mapping, local `hmac.compare_digest` in verification. | Adapter returns tag bytes; core comparison and approved bearer/application message construction remain unchanged. |
| `issue_bearer_verifier` / `verify_bearer_verifier` | Approved bearer-verifier v1 message bytes and 32-byte output; approved vectors remain unchanged. | Adapter is injected as `KeyProvider`; message bytes are passed unchanged and encoded only for the Vault JSON request. |
| Existing sanitized errors | `ProviderUnavailableError`, `ProviderFailureError`, `InvalidKeyError`, `KeyStateError`, `KeyPurposeMismatchError`, `InvalidMessageError`, `InvalidVerifierError`; no secrets/tags/messages in messages. | Adapter maps failures to these existing types; it does not leak provider bodies, raw input, tokens, or tags in exception text or repr. |

### 4.2 What the adapter must not implement through `KeyProvider`

The narrow M1.1 protocol intentionally has no key creation, metadata read, rotation, deletion, or export methods. Provisioning/lifecycle management is a separate control-plane operation using the management identity and the DEC-07 registry/recovery contracts. It must not be added to the data-plane `KeyProvider` protocol in M1. Runtime code must not expose raw-key retrieval or administration methods through the provider injected into verification/issuance.

### 4.3 State snapshots and M1.5 fencing

Existing M1.3/M1.4 objects carry a `KeyVersion` state snapshot for prechecks/tests. In M1.5 that snapshot is not authoritative beyond the provider call:

1. The application resolves the credential/key from PostgreSQL and obtains the current registry row/epoch for the in-flight operation.
2. The adapter receives a `KeyVersion` representing that resolved row (state included only for the existing precheck); it enforces that the state permits the requested operation before making the Vault call.
3. After the provider call, the final PostgreSQL transaction locks the key-registry row and revalidates current lifecycle state, epoch, immutable provider reference/native version, and any pending gate before accepting the operation/committing usage or credential state (DEC-07).
4. A stale snapshot, epoch change, retired transition, malformed provider response, or mismatch causes rejection/retry within the bound; stale material is never committed.

The M1.4 in-memory verification service is not a distributed concurrency implementation; M1.5 integration must supply the authoritative transaction/fence without changing M1.1 crypto bytes or approved vectors.

## 5. Exact Vault operation contract for the M1 adapter

### 5.1 Request selection and encoding

The adapter supports only the selected Vault profile from DEC-05: dedicated Transit `hmac` key, unique immutable key name per UDAS key version, explicit native version `1`, SHA-256.

**Request:**

- Method/path: `POST /v1/<configured_transit_mount>/hmac/<provider_key_name>/sha2-256` on the pinned Vault base URL. The mount is the deployment-pinned Transit mount; the key name comes only from the validated `provider_ref` for the exact `KeyVersion`.
- Authentication: short-lived workload token obtained through the pinned auth method; sent only over verified TLS. Token handling is adapter-internal and never part of exception/result/log text.
- JSON body fields:
  - `"input"`: canonical standard Base64 encoding of the exact UDAS message bytes passed to the adapter. Do not reinterpret text, change encoding, add newlines, or use Base64url. Canonical standard Base64 is required by the adapter; Vault response fixtures must confirm acceptance.
  - `"key_version"`: JSON integer of the exact provider-native version (for the selected profile, `1`). The field is always present, positive, canonical, and equal to the immutable registry mapping. It is never omitted, never `0`, never a string `"latest"`, and never derived from the token's `b1` text.
- No `batch_input`, no `context`, no `derived`/convergent request fields, no algorithm in the JSON body overriding the path, no `prehashed`/signature fields, and no other key or version.
- Message size follows existing M1 crypto limits (at most `MAX_MESSAGE_BYTES = 1 MiB` as enforced by the crypto core; typical bearer messages are bounded by token/secret limits). The adapter does not increase those limits.

### 5.2 Response validation and normalization

The adapter requires HTTP 200, JSON content type/parseable JSON object, a `data` object containing a nonempty string `hmac`, and no provider error object. It rejects unexpected success structures such as `batch_results`, missing/extra HMAC fields, non-string values, whitespace/newlines, invalid Base64, unexpected prefixes, or any output that does not decode to exactly 32 bytes.

Accepted `data.hmac` string forms under the pinned conformance profile:

1. **Version-prefixed form:** `vault:v<positive-canonical-decimal>:<standard-Base64>`. The parsed native version must equal the requested `key_version` exactly (the selected M1 profile expects `vault:v1:`); any mismatch, missing version, zero/leading-zero version, or additional prefix is rejected. The suffix must be canonical standard Base64 that decodes to exactly 32 bytes and re-encodes identically.
2. **Bare form:** canonical standard Base64 decoding to exactly 32 bytes, **only** if the frozen pinned-build conformance profile establishes that the configured Vault release's single-input `/hmac/.../sha2-256` response uses bare Base64 and that the request's explicit `key_version` is honored as required. The bare form is never used to infer a version; the version remains the exact requested/registry-bound native version, and the conformance record must prove the version-selection rule. A bare response when the pinned profile requires a version prefix is malformed and rejected.

Normalization returns exactly the 32 raw bytes to `KeyProvider`/`verify_verifier`; UDAS stores only those 32 tag bytes in the credential verifier and references the immutable key ID/provider mapping separately. The adapter does not persist Vault's prefix string, response JSON, raw message, or token. Strict parsing must be covered by fixture tests for both accepted forms and invalid/mismatch mutations, plus real pinned-build conformance evidence.

### 5.3 Selection, preservation, and no `latest` substitution

- The exact `(key_id, provider_ref, native_version)` tuple comes from the immutable PostgreSQL key registry/credential binding at issuance or verification resolution. The adapter does not select keys by purpose/scope, query "latest", or use a default Vault key.
- `provider_ref` is parsed only under the exact DEC-05 grammar (`vault:<mount>:<key_name>`), validated against the configured mount/key allowlist and ASCII segment constraints. Unknown mount/name/path injection is rejected before network I/O.
- `native_version` must be a canonical positive decimal string for the selected Vault profile, converted to the JSON integer sent in `key_version`. Leading zeros, signs, zero, empty, `latest`, non-decimal text, or values outside the adapter's positive integer range are invalid and raise `InvalidKeyError`/`ProviderFailureError` without calling Vault.
- The adapter must never substitute a newer/older version if the requested version fails, disappears, returns a mismatch, or is disabled. Failure is closed and may trigger reconciliation; it is not a trigger to retry another version or key.

### 5.4 Verification comparison and operation mapping

- **Issuance:** `issue_bearer_credential` requires a logically Active exact key version; `issue_verifier` checks purpose/state and calls `compute_mac_for_issuance`; the adapter requests HMAC generation on the exact version; only the normalized 32-byte tag is returned/stored for the credential verifier.
- **Verification:** `verify_bearer_verifier` builds the same approved message bytes and calls `verify_verifier`, which requires Active/Verify-only then calls `compute_mac_for_verification` for the exact stored key version and does local `hmac.compare_digest` against the stored 32-byte verifier. The M1 adapter does not use `/transit/verify` as the primary verification operation, avoiding provider-specific boolean/tag-string semantics and keeping the interface compatible.
- **Invalid MAC:** HTTP 200 with a well-formed 32-byte tag that differs from the expected verifier returns `False` from `verify_verifier`/`verify_bearer_verifier` (credential failure). It is not misclassified as a provider outage.
- **Provider failure:** Any transport, TLS, auth, permission, status, malformed response, unsupported algorithm/version, or length/prefix mismatch is an operational provider failure, never authentication success and never a fallback trigger.
- **State/purpose error:** Existing `KeyPurposeMismatchError`/`KeyStateError` semantics remain; adapter local prechecks raise `InvalidKeyError`/`KeyStateError` before network where applicable.

## 6. Failure mapping and sanitized errors

| Failure condition | Existing error / outcome | Retry policy | Notes |
|---|---|---|---|
| Malformed `KeyVersion`, invalid `provider_ref`, invalid decimal/zero/negative/`latest` version, wrong key name/mount, malformed message size | `InvalidKeyError` (or existing message error before adapter) | No retry | Detected before Vault call; no secret details in message. |
| Disallowed logical state/purpose | `KeyStateError` / `KeyPurposeMismatchError` | No retry | Existing M1.1 prechecks; final DB fence additionally rejects stale state/epoch. |
| Connect timeout/refused/DNS failure, Vault sealed/unavailable, HTTP 502/503/504, TLS handshake with valid trust configuration failing due to provider outage, token renewal failure | `ProviderUnavailableError` | Bounded retries only within overall deadline for idempotent HMAC request (at most two attempts total unless profile lowers); auth/permission decisions are not retried | Caller/service maps to sanitized operational failure (503); no fallback. |
| HTTP 400/401/403/404/405/412/429, permission denied, unknown key/version, disabled key, auth/login rejection, algorithm unsupported, malformed/ambiguous/oversized JSON, missing `data.hmac`, unexpected `batch_results`, bad Base64, wrong tag length, version prefix mismatch, unexpected fields/algorithm | `ProviderFailureError` (401/403/auth failures are operational failures and fail closed; no credential success) | No automatic retry except bounded idempotent transport retry only if classified transient by pinned profile; 429/403 not retried by blind loops | Preserve sanitized category only; never log provider body, token, message, tag, or raw response. |
| Provider returns a syntactically valid HMAC that does not match stored tag | Normal `verify_verifier` result `False` → invalid credential response | No retry with another version/key | Invalid credential is not a provider outage. |
| Lost/ambiguous key creation/rotation/config response | Reconciliation-required operational state; no speculative activation | No blind retry | Track by stable operation/event ID and reconcile via metadata/readback before retry; DEC-07 governs registry activation. |

No error text may include Vault response text, HMAC input message, secret, token, provider token, or tag bytes. Logging/metrics are limited to sanitized operation class, key ID/reference metadata approved for logging, duration, outcome category, and alert correlation.

## 7. Precise Vault API facts with documentation evidence (and limits)

The following are current official Vault API documentation facts observed on 2026-12-26 at [Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit), [Vault `/sys/seal-status`](https://developer.hashicorp.com/vault/api-docs/system/seal-status), and [Vault `/sys/health`](https://developer.hashicorp.com/vault/api-docs/system/health). They are documentation evidence only, not conformance evidence for a pinned UDAS deployment.

- **Generate HMAC:** documentation lists `POST /transit/hmac/:name(/:algorithm)`, default `sha2-256`, supplied `input` as a Base64-encoded string, optional `batch_input` array alternative, and `key_version` integer whose documented default is `0` ("Leave `key_version` unset to use the latest version") and which "must be unset or greater than or equal to the associated `min_encryption_version` value." Supported algorithm list includes SHA-2 and SHA-3 variants; UDAS selects only `sha2-256`.
- **Response-shape discrepancy:** the current simple sample response shows `"data": {"hmac": "<Base64-looking value>"}` without a version prefix; the current batch response sample shows `"hmac": "vault:v1:<Base64>"`. This discrepancy is why §5.2 requires strict pinned-build conformance evidence and prohibits guessing/stripping/mixing forms.
- **Verify endpoint:** documentation lists `POST /transit/verify/:name(/:hash_algorithm)` accepting `input` plus `hmac`/`signature`/`cmac`; UDAS M1 adapter does not use it as primary verification because the existing `KeyProvider` contract returns bytes for local constant-time comparison.
- **Key creation/metadata:** documentation lists `POST /transit/keys/:name` with type including `hmac`, `key_size` applicable to HMAC (32–512 bytes), `exportable` and `allow_plaintext_backup` defaulting false and documented as unable to be disabled once set, `auto_rotate_period` default `0`/disabled. `GET /transit/keys/:name` returns key metadata including `type`, `deletion_allowed`, `derived`, `exportable`, `allow_plaintext_backup`, `keys` mapping each version to creation time (not key material), `min_decryption_version`, `min_encryption_version`, and support booleans.
- **Key configuration:** `POST /transit/keys/:name/config` documents `min_decryption_version` (for HMAC, minimum key version allowed as verification key), `min_encryption_version` (minimum version for generating HMACs; must be `0` or at least `min_decryption_version`), `deletion_allowed`, `exportable`, `allow_plaintext_backup`, and `auto_rotate_period`. `DELETE /transit/keys/:name` requires `deletion_allowed` and removes the named key.
- **Rotation limitation:** the current docs describe `POST /transit/keys/:name/rotate` as rotating the named key version, and explicitly state it "is only supported with keys that support encryption and decryption operations" and note imported-key rotation requires `allow_rotation=true`; this supports DEC-05's choice of unique `hmac` keys per immutable UDAS key version rather than relying on in-place `hmac` rotation.
- **Version reporting:** `/sys/seal-status` documentation shows fields including `version`, `build_date`, `sealed`, `initialized`, cluster/storage metadata; `/sys/health` shows `version`, seal/standby/enterprise fields and status codes (e.g., 503 sealed). Exact startup verification behavior and field handling must be tested for the pinned release.

**Not established by those docs:** whether the selected Vault release accepts every required create/config field for `hmac`, whether it returns version-prefixed or bare HMAC strings, how explicit `key_version` behaves for single-version `hmac` keys, exact ACL capability/path matching, audit contents, HA/seal/backup/restore behavior, or any performance/availability numbers. These remain environment-dependent conformance items.

## 8. Required implementation and conformance tests

Before accepting a Vault adapter, implement and record:

1. **Existing crypto regression:** all M1.1–M1.4 tests remain unchanged and green; approved bearer-verifier message/tag vector and token parser behavior remain byte-identical; adapter fixture tests do not alter core profiles.
2. **Adapter unit/fixture tests:** exact request JSON/Base64 bytes; explicit `key_version` integer; rejected omitted/zero/`latest`/malformed versions; strict standard-Base64 response validation; version-prefix mismatch rejection; bare/prefix profile gating; wrong tag length rejection; extra/missing fields/`batch_results` rejection; sanitized error/repr/log behavior; timeout/retry bounds; no key bytes in memory/DB/logs; `KeyProvider` protocol compatibility for both operations.
3. **Real pinned Vault conformance (AT-04/05/18):** exact build/edition/digest/mount/config; key creation/read metadata for required `hmac` fields; known-answer message bytes through Vault vs expected 32-byte tags; wrong key/version/purpose/algorithm; Active and Verify-only provider operation under final DB fence; permission denials for runtime/control-plane/recovery identities; auth/TLS/seal/outage/malformed/timeout cases; no raw key material retrieval/export; backup/restore/failover reconciliation; ACL negative probes.
4. **Future-provider portability test:** lifecycle/credential/verification code compiles/operates against the provider-neutral `KeyProvider` protocol and a second test fake without importing Vault-specific types into core policy/lifecycle/verification contracts.

No test result or provider conformance is claimed by this decision.

## 9. Dependencies, unverified items, and decision boundary

- Pinned Vault release/edition/build, auth method/role/TLS/ACL, exact response shape, key create/metadata behavior, HA/backup/restore/DR, and deployment timeouts remain unverified (see DEC-05 and [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md)).
- DEC-07 PostgreSQL registry authority/epoch fencing and M1.5 recovery gate protocol must be implemented for final acceptance; existing M1.1–M1.4 in-memory/integration behavior is not M1.5 concurrency evidence.
- DEC-08 logical tenant/role/RLS contract is finalized in [15](15_DEC08_DATABASE_SECURITY_CONTRACT.md)/[16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); executable roles/grants/policies, DEC-09/16 recovery deployment, DEC-10 idempotency, DEC-11/12 limiter/proxy, DEC-13/14 admin/API, DEC-15 audit/outbox, DEC-17 release trust, and database migration/test environment remain open dependencies.
- This decision does not change ADR status, modify source code, approve schema/migrations, close any finding, mark findings VERIFIED/ACCEPTED_RISK, or authorize production implementation.
