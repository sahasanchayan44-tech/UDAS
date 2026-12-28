# 03 — Vault Transit Conformance Profile

**Status:** Proposed/historical conformance contract; no Vault release has been selected or tested. This section does not invent unsupported provider behavior.

> **M1.5 decision update (2026-12-26):** DEC-05/06/07 in [11_DEC05_PROVIDER_DECISION.md](../../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md), [12_DEC06_OPERATION_MODE_DECISION.md](../../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md), and [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](../../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md) select self-hosted Vault Transit as the initial provider, Vault-side Transit HMAC generation for issuance and verification, PostgreSQL logical registry authority with Vault physical authority, and logical Active/Verify-only/Retired lifecycle with epoch fencing. No release/edition/auth/ACL/HA/DR or response shape is verified. Where historical text below relies on in-place HMAC key rotation or provider threshold controls as primary lifecycle authority, the selected DEC-05/06/07 unique-key profile and PostgreSQL fence take precedence. AT-04/05/06/18 evidence remains required and unexecuted.

## M1.5 selected profile delta

- Use a dedicated Transit mount and one unique immutable Transit `hmac` key per immutable UDAS `key_id` version, with unique name grammar `udas-<key_id-lowercase-canonical>` and native version `1`. Do not rely on in-place rotation of HMAC keys (current 2026-12-26 official docs state Transit rotate applies to encryption/decryption-capable key types).
- Required create/config/read-key profile: `type=hmac`, SHA-256 only (`sha2-256` endpoint), 256-bit/32-byte key material (`key_size: 32`) where supported by the pinned build, `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false`, derived/convergent disabled, `auto_rotate_period=0`. Any unsupported required field, mismatch, or inability to read/verify settings fails conformance.
- Request contract: `POST /v1/<mount>/hmac/<key_name>/sha2-256`, JSON `input` = canonical standard Base64 of exact UDAS message bytes, explicit JSON integer `key_version: 1` (never omitted/0/`latest`), no batch/context/derived fields. Verify the pinned build honors explicit native version and which error shape it returns for invalid/nonexistent versions.
- Response contract: resolve on the pinned build whether single-input HMAC succeeds with `vault:v1:<Base64>` or bare Base64; strict parser accepts only the pinned documented shape, verifies version prefix equals requested version when present, validates canonical standard Base64 and exactly 32 bytes, and rejects unexpected fields/algorithm/length/prefix/version. Do not strip or guess prefix forms without evidence. M1 verification generates via `/hmac/.../sha2-256` and compares the normalized 32-byte tag locally in constant time; `/transit/verify` is not the primary M1 operation.
- Identity/ACL: separate runtime, control-plane, migration, recovery/restore, break-glass, and Vault operator/deployment identities. Runtime is allowlisted only for HMAC generation on registered key names and denied create/config/rotate/delete/export/backup/verify/policy/mount/metadata paths as specified in DEC-05; negative probes required. No root token or long-lived token in images/config; short-lived workload auth/token renewal failure fails closed; pinned TLS trust mandatory.
- Authority/failure: PostgreSQL DEC-07 registry is authoritative for logical identity/scope/provider ref/native-version mapping/state/epoch/unique-active; Vault is authoritative for physical existence/configuration/execution. Final locked epoch/state/gate revalidation is mandatory; no positive state cache; provider calls outside DB locks; retirement is logical-first without credential-row fan-out; missing/extra/disabled/mismatched/unavailable/sealed/malformed/timeout provider behavior fails closed and requires reconciliation. No raw-key material enters UDAS memory/DB/logs.

## Provider pin and key configuration

Before an adapter is accepted, owner/deployer must name an exact Vault release (or tightly bounded tested release range), edition, Transit engine path/mount, API TLS profile, auth method, token lifetime/renewal behavior, and supported upgrade policy. “Current Vault” is not a pin.

Current official Transit docs state that all supported key types can support HMAC via a secondary randomly generated HMAC key; the HMAC-only key type supports HMAC and key import and defaults to 256-bit key material. The docs list configurable HMAC `key_size` from 32 to 512 bytes. This is a current documentation fact, not evidence that a selected deployed release/configuration conforms. See [key parameters](https://developer.hashicorp.com/vault/api-docs/secret/transit).

**Proposed M1 profile for review:** dedicated Transit key of type `hmac` if supported by the pinned version; SHA-256; 32-byte/256-bit key material; non-exportable; `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false`. If the pinned provider cannot attest these settings, adapter startup/conformance fails. Key names/versions are never reused across purpose or environment.

## Exact operation boundary

The adapter input message is the exact byte array from v2 cryptographic profile, transported as the Vault API's documented Base64-encoded `input` field. Transport JSON encoding is distinct from message encoding. TLS validation is mandatory. Secrets, raw message and provider token must not be logged.

| Operation | Proposed request / result handling | Must be confirmed in pinned release |
|---|---|---|
| HMAC generation | `POST /v1/<mount>/hmac/<key>/sha2-256`; `input` = standard Base64 of exact message bytes. For issuance use explicit current provider key version where API semantics allow, or key default only under documented threshold policy. | Exact accepted request field, API capability, response syntax for single and batch calls, output length, version prefix behavior, key-version used, errors and ACL capabilities. |
| HMAC verification | `POST /v1/<mount>/verify/<key>/sha2-256`; provide Base64 message and provider's exact accepted HMAC string, including version marker where provider requires it. Treat `valid=false` as credential failure. | Exact HMAC input string grammar, whether version is parsed from prefix, version selection, invalid MAC response, mismatch behavior, supported ACL path capability and threshold effects. |
| Metadata | Read key metadata using separate control-plane/operator identity; adapter maps provider key name + native version to immutable UDAS key-version UUID. | Metadata visibility, role permissions, native version format and post-rotation/restore consistency. |

Do not strip `vault:vN:` or decode the suffix to raw bytes unless the pinned release's contract and test prove that exact transformation is reversible and preserves native version binding. Do not assume a simple response and batch response are interchangeable. The official API currently shows a simple HMAC response example without a version prefix and batch examples with `vault:vN:`; this difference must be resolved by conformance evidence. [Official API examples](https://developer.hashicorp.com/vault/api-docs/secret/transit).

## UDAS persisted key mapping

Every verifier row binds to a UDAS `key_version_id`; the key registry binds that UUID to provider namespace/mount, key name, native integer version, purpose, scope, algorithm and lifecycle state. Every computed tag record stores either:

- the exact provider-native versioned HMAC string as an opaque value, if that is the selected portable database contract; or
- exact 32-byte SHA-256 tag bytes plus an independently persisted provider native version, and reconstructs the exact provider input string by a tested deterministic rule.

Do not mix these forms between rows. Never derive provider version from token wire version `b1`. Verify must use the version stored on the credential's verifier, not `latest`. If API responses do not attest version, selected endpoint behavior and registry binding must prove it.

## Key lifecycle profile

- **Active:** may issue and verify. UDAS issuance always chooses one registry Active row for purpose/scope.
- **Verify-only:** may verify credentials bound to that exact native version; never selected for issuance.
- **Retired:** UDAS rejects both issuance and verification. Retirement is permanent in UDAS registry.
- **Vault thresholds:** Current API docs distinguish `min_encryption_version` for operations generating HMACs from `min_decryption_version`, which controls minimum version usable for HMAC verification. Proposed normal rotation raises generation minimum to the new active version and retains verification minimum low enough for verify-only versions. Confirm behavior on chosen version. Emergency retirement may raise verification minimum and invalidate all earlier native versions, not selectively one.
- **Rotation:** Provider key rotation/configuration and UDAS row changes are not one distributed transaction. Use an explicit staged state: create/rotate provider version; verify metadata and test HMAC; set allowed generation version; atomically change registry Active/Verify-only; reconcile any partial failure; never issue against ambiguous state.
- **Retirement:** UDAS logical state is authoritative for authorization; provider thresholds are defense in depth. Verification transaction checks registry state at its acceptance point. If provider operation fails after logical retirement, logical rejection remains. Keep provider ACL/config changes in operator workflow.

## ACL and identity proposal

Application runtime should have only HMAC generation/verification capability on explicitly allowed key paths and required read-only metadata, without Transit key create/config/rotate/delete/export privileges. Transit ACL path/capability matching and whether provider Verify is permitted separately from HMAC must be confirmed. Use a workload identity with short-lived credential where supported. For Docker deployments without workload identity, an external auth agent/token delivery method needs owner/deployer selection; never bake a long-lived token into image/config. Renewal failure fails closed.

The application cannot be protected from abusing operations it is authorized to perform after runtime compromise. Vault audit logs should record operation, identity, key reference/version where available, and result without UDAS message/secret content; audit enablement and retention are operational requirements to validate.

## Timeout, outages, backup and recovery

Set explicit connect/read/overall deadlines and bounded retries only for idempotent/reconcilable operations. Do not retry authentication, malformed response or permission denial as transient. Vault sealed/unavailable, TLS/auth failure, unknown key/version, malformed response and timeout yield fail-closed service behavior; no local raw-key fallback.

Vault backup, seal/unseal quorum, HA/DR replication and restore procedures are distinct from PostgreSQL. Before UDAS readiness after either restore, reconcile key identity/version mapping and required revocation/retirement events. Never claim Vault backup contains recoverable key material unless provider documentation and tested procedure establish it.

## Conformance suite (AT-18, AT-05/06 extensions)

1. Record exact Vault version, edition, engine mount, key type/config response, key name and native version.
2. Send each v2 known-answer message. Capture redacted structured request fields and exact response shape; independently decode only under the selected rule and compare expected 32-byte HMAC.
3. Verify using Active and Verify-only versions, wrong tag, malformed prefix, wrong native version and cross-purpose key; distinguish `valid=false` from provider error.
4. Exercise generation/verification thresholds: after V2 active, V1 generation is denied and V1 verification works; after retirement cutoff, V1 verification is denied while V2 remains valid.
5. Test ACL denial for create/config/rotate/delete/export, unauthorized key name, unapproved algorithm, and metadata access.
6. Test auth expiry/renewal, TLS invalid CA/name, timeout, sealed Vault, permission denial, malformed responses, bounded retries and no fallback.
7. Test key creation/configuration timeouts and reconcile ambiguous provider state without duplicate/unknown versions; test unique-key naming/quota/idempotency and exact provider metadata for the required profile fields.
8. Test Vault backup/restore/HA process with UDAS DB snapshot, ensuring no key identity ambiguity; verify logical retired state remains authoritative even if Vault restore makes a key available and reconciliation blocks reopening on mismatch.
9. Test strict request/response fixtures for explicit `key_version: 1`, accepted pinned response form, version-prefix/bare mismatch, malformed Base64/length/extra fields, no `latest`/default substitution, and sanitized errors/logs with no raw message/tag/token/key bytes.
10. Test runtime/control-plane/recovery/operator ACL negative probes and absence of raw-key export/retrieval paths under the pinned build.

Acceptance requires recorded evidence against the pinned release. None has been executed.
