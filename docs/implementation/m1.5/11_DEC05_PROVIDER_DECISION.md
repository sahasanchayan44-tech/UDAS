# UDAS M1.5 — DEC-05 Provider Decision

**Decision date:** 2026-12-26  
**Status:** Owner-delegated architecture direction selected for M1.5. Self-hosted HashiCorp Vault Transit is the initial M1 provider under the profile below. No ADR status is changed. This is not provider conformance evidence, implementation authorization, schema approval, production readiness, or a finding closure.

**Related decisions:** [DEC-06 operation mode](12_DEC06_OPERATION_MODE_DECISION.md), [DEC-07 registry authority](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), [DEC-04 scope](10_DEC04_KEY_SCOPE_DECISION.md), [M1.5 Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md).  
**Related profile:** [v2.1 Vault Conformance Profile](../../security-remediation/v2.1/03_VAULT_CONFORMANCE_PROFILE.md), [v2.2 Vault Identity and Conformance](../../security-remediation/v2.2/05_VAULT_IDENTITY_AND_CONFORMANCE.md).

## 1. Decision summary

M1 uses **self-hosted HashiCorp Vault with the Transit secrets engine** as the initial and only approved provider for UDAS key operations. The provider is selected at the architecture level; no exact Vault release, edition build, authentication mount, ACL policy text, or HA/DR deployment has been tested in this repository and none is claimed as verified.

The selected direction is:

- Self-hosted Vault, not HCP Vault Dedicated or a cloud KMS/HSM as the initial provider.
- One exact pinned Vault release, edition, build digest, Transit mount, and deployment profile per environment.
- Dedicated Transit `hmac` keys, one immutable Vault key per immutable UDAS key version, with exact provider key/version mapping in the PostgreSQL registry selected by DEC-07.
- Vault-side Transit HMAC operations only (DEC-06); no raw key export, retrieval, persistence, backup, decryption, encryption, rewrap, datakey, derivation, or envelope-unwrapping path is authorized for UDAS.
- Separate runtime, control-plane/management, migration, recovery, break-glass, and Vault operator/deployment identities with separate credentials and policies.
- Bounded timeouts, fail-closed behavior, HA, backup/restore, and disaster-recovery reconciliation requirements described below.
- An explicit conformance gate before any Vault adapter is accepted or deployed. Environment-dependent behavior is marked as requiring validation and is not asserted here.

### Alternatives retained as decision history

| Alternative | Advantages | Disadvantages / reason not selected |
|---|---|---|
| Vault Transit (selected) | Fits self-hosted-first architecture; current official API documents HMAC generation/verification, key metadata, key version selection, nonexportable key settings, and workload auth options. | Adds an operational service, auth/ACL complexity, HA/seal/backup obligations, and a provider outage dependency. No release or deployment profile is verified by this decision. |
| Cloud KMS such as AWS KMS or Google Cloud KMS | Managed availability and IAM integration in cloud deployments. | Conflicts with self-hosted-first baseline, introduces cloud dependency/egress and provider-specific identity/quotas, and does not supply verified UDAS conformance either. |
| PKCS#11/HSM boundary | Keeps keys in hardware and can support local crypto boundaries. | Hardware/client/driver support, availability, vendor conformance, and operational burden are not established here. |
| No concrete initial provider (`KeyProvider` interface only) | Minimal commitment. | Leaves M1 issuance/verification unable to be accepted or tested against a real provider; Gate B remains blocked indefinitely. |
| Multiple initial providers | Portability. | Multiplies conformance, ACL, lifecycle, outage, and backup/restore test matrices before one provider is proven. |

The owner has selected Vault as the initial provider. Provider-neutrality remains an interface/architecture property: future providers must implement the same logical contracts and pass their own conformance suites, but are not authorized by this decision.

## 2. Security rationale and trust boundaries

### 2.1 What Vault protects

When the pinned deployment and ACLs are correctly implemented and tested, Vault Transit keeps the HMAC key material inside the Vault/HSM or sealed storage boundary. UDAS processes receive HMAC outputs for authorized operations; they do not receive raw key bytes. PostgreSQL stores verifier tags, key identity, native versions, and metadata, not raw key material.

### 2.2 What Vault does not protect

Vault does not protect authentication integrity from a compromised UDAS runtime that is authorized to call the HMAC endpoint. A Level 2 runtime attacker can invoke allowed Vault operations, submit arbitrary messages within the endpoint's constraints, and forge responses. Vault also does not make PostgreSQL RLS contain a compromised shared runtime/database role (DEC-08 limitation), and it does not prove runtime-submitted recovery events are truthful. No credential, key, or provider decision in this document may be used to claim encryption of arbitrary application data or full compromise containment.

### 2.3 Trust boundaries

| Boundary | Authoritative for | Must not cross |
|---|---|---|
| PostgreSQL key registry | Logical key identity, purpose, scope tuple, lifecycle state, epoch, provider reference/native-version mapping (DEC-07). | Raw key material, provider credentials, provider response bodies, or authorization based on a mutable provider "latest" alias. |
| Vault Transit | Physical key existence, key material, physical key/version configuration, and execution of permitted HMAC operations. | Logical lifecycle authorization for UDAS credentials; a physical key remaining enabled does not make a logically retired key usable. |
| UDAS runtime | Token parsing, message construction, registry enforcement, policy/credential checks, constant-time tag comparison. | Raw key retrieval/export, key creation/rotation/config/delete, provider root tokens, long-lived secrets in images or config. |
| Independent Recovery Authority (IRA) | Durable critical-event history, sequencing/checkpoints, and backup anchors (DEC-09/16). | Provider key material or replacement for PostgreSQL live authorization. |
| Vault operator/deployment authority | Vault release pinning, unseal/seal custody, auth mount/policy administration, HA/backup/restore. | Routine request-serving HMAC calls or shared credentials with the UDAS runtime/control plane. |

## 3. Exact release and version policy

M1 does not assert a tested Vault version. The following policy is selected and is a prerequisite to conformance:

1. **One exact release per deployment profile.** The deployment records the exact upstream Vault release version, edition (Community/Enterprise or other licensed build), build identifier/date, and container/package artifact digest. The pinned values must be selected from an upstream-supported release at admission time. Floating tags such as `latest`, unpinned minor ranges, and silently upgraded packages are prohibited.
2. **Startup/deployment verification.** The adapter/deployment profile must verify that the reachable Vault reports the configured release via a pinned, documented mechanism. Current official Vault system API documentation exposes `version` (and `build_date` in `/sys/seal-status`); the exact introspection mechanism and field validation must be frozen and tested for the selected release. A missing, different, or unverifiable version fails closed and no UDAS provider operation is enabled. Deployment image/digest verification is a separate DEC-17/release-integrity obligation; the Vault API version string alone does not prove the artifact digest.
3. **Upgrade policy.** A Vault upgrade is a provider-profile change. It requires a new exact pin, re-execution of the conformance suite, review of release notes/security advisories, a controlled deployment/upgrade procedure, and evidence that PK/ACL/response/key-metadata behavior remains compatible. Mixed-version serving is not permitted unless the pinned Vault deployment procedure and UDAS conformance evidence explicitly validate it. A faster security patch process may be approved separately, but still records the new exact build and revalidates before use.
4. **No reliance on current documentation as conformance.** Current public documentation was consulted for API shape only. It is not evidence that a selected build behaves identically. All provider-specific facts in §§4–6 that are marked environment-dependent must be validated against the pinned build.

## 4. Required Transit profile

### 4.1 Mount and namespace

- One dedicated Transit secrets engine mount path is pinned per deployment profile (for example, a dedicated `transit` mount or a deployment-specified path). The exact mount path is recorded in the deployment profile; the adapter accepts only that configured mount.
- Transit keys are dedicated to UDAS. Shared use with other applications or unrelated encryption/signing keys is prohibited.
- Key names are UDAS-controlled, unique, immutable, and never reused across environments, purposes, scopes, or key IDs. The selected canonical name form is `udas-<key_id-lowercase-canonical>` where `<key_id>` is the immutable UUID allocated to the UDAS key version. The provider reference passed through the provider boundary is `vault:<mount>:<key_name>`; mount and key name are restricted to configured, validated ASCII path segments and cannot contain path traversal, URL separators, or user-supplied text.
- Key creation/configuration is a control-plane operation, not a runtime operation. The key is created before the activation transaction that registers it as logically `active`; an unactivated candidate is not reachable through the UDAS provider path.

### 4.2 Key type and settings

Current official Transit documentation states that the `hmac` key type supports HMAC generation/verification and key import, defaults to 256-bit HMAC key material, and that HMAC `key_size` is configurable from 32 through 512 bytes. The selected required profile is:

| Property | Required M1 setting / verification | Evidence boundary |
|---|---|---|
| Transit key type | `hmac` (dedicated HMAC-only key type; not an encryption/signing key type used as an HMAC carrier). | Must be present in create response/read-key metadata on the pinned release and verified by conformance. |
| Key material size | 256 bits = 32 bytes (`key_size: 32`) where the key-type configuration accepts it. | Vault docs list `key_size` applicable to HMAC; the exact create/read fields must be verified on the pinned build. |
| Algorithm | HMAC-SHA-256 only, via the `sha2-256` endpoint/field. | Reject any default/other algorithm, SHA-1/SHA-224/384/512/SHA-3, or unrequested algorithm. |
| Derivation / convergent use | Not used; no context/derived behavior for UDAS keys. | Reject derived key configuration; reject requests carrying contexts for UDAS operations. |
| Auto-rotation | Disabled (`auto_rotate_period: 0`). | Read-key metadata must prove auto-rotation is disabled. Any unexpected native version is a reconciliation failure. |
| `exportable` | `false` (must remain false). Current docs state once set, it cannot be disabled. | Read-key metadata and ACL negative probes; raw key/export endpoint denied. |
| `allow_plaintext_backup` | `false` (must remain false). | Read-key metadata and backup endpoint negative probes where applicable. |
| `deletion_allowed` | `false` in the initial profile. Deletion of keys is not part of normal UDAS lifecycle and requires a separately approved operator procedure. | Read/config metadata; runtime and control-plane identities may not delete. |
| Key naming / reuse | Unique immutable `udas-<key_id>` name; name/version pair never reused. | Registry uniqueness and conformance fixtures. |
| Provider-native version | New keys expose native version `1` in read-key metadata; the adapter must explicitly send `key_version: 1` and never omit it or send `0`/latest. | Metadata response and request transcript on the pinned release. |

### 4.3 One Transit key per immutable UDAS key version

M1 selects a **unique Vault Transit key per immutable UDAS key version**, rather than rotating a single `hmac` key in place. On rotation, the control plane creates a new Vault key with a new unique name and native version `1`; the new immutable UDAS `key_id` maps to `(provider_ref, "1")`, and the old key remains mapped to its original immutable pair while its logical state becomes `verify_only`. This preserves exact native-version binding and avoids depending on unverified in-place rotation behavior.

Rationale from current official documentation:

- The current Transit docs state that the `rotate` endpoint is only supported for keys that support encryption and decryption operations, while also noting that the `hmac` key type only supports HMAC/import. That makes in-place rotation of an `hmac` key an unverified/possibly unsupported capability for M1. Selecting one key per version avoids relying on it.
- Using a dedicated `hmac` key type avoids granting an encryption-capable carrier key type and avoids depending on a secondary HMAC secret attached to an encryption key.
- Native version is still explicit, immutable, and preserved: each provider key has exactly version `1`, and the adapter sends `key_version: 1` explicitly. The selected unique-key model does not create a "latest" alias or allow version substitution.

The conformance profile must verify on the pinned release that creating multiple uniquely named `hmac` keys works, that each key's metadata shows one native version `1` and the required settings, and that an explicit request for a nonexistent version or a different key name does not silently succeed. If the pinned release cannot satisfy this profile (for example, it rejects required creation fields or does not expose verifiable metadata), the adapter is not conformant and Vault is unavailable for M1 under this decision; no fallback key type or unverified workaround is authorized.

### 4.4 Provider thresholds and physical disablement

Current API docs describe `min_encryption_version` (minimum key version allowed for HMAC generation) and `min_decryption_version` (minimum key version allowed as the key for verification), with `min_encryption_version` required to be `0` or at least `min_decryption_version`. The selected one-key/version model does not rely on these thresholds as lifecycle authorization:

- PostgreSQL logical state and epoch fencing (DEC-07) are authoritative for issuance/verification authorization.
- The adapter must not configure a threshold that blocks a logically `verify_only` version from verification. Threshold settings remain at the profile's safe defaults unless a separately conformance-tested operator action is approved.
- Physical disablement/deletion/threshold changes for retired keys are best-effort control-plane/operator reconciliation only after logical retirement commits. They are not prerequisites for logical rejection and must not be used to re-enable or infer a logical state. Provider-side actions that affect a range of versions or the whole key must not silently change UDAS authorization.

## 5. Identity separation and workload authentication

### 5.1 Required identities and separation

All identities below require distinct credentials/roles and audit attribution. The exact Vault auth mounts, role names, policies, and credential delivery mechanisms are deployment-specific and must be pinned and tested; none are assumed verified.

| Identity | Vault capability / purpose | Explicitly denied / separation rule |
|---|---|---|
| UDAS runtime/data-plane workload | Invoke HMAC generation on only the configured UDAS key paths needed for registered key versions, using short-lived workload-authenticated tokens. It may also read only the minimal health/self information needed by the pinned deployment if separately justified. | No key create/read/list/config/rotate/delete/export/backup/unwrap/encrypt/decrypt/rewrap/datakey/policy/mount/audit administration. No root token. Cannot obtain control-plane credentials. Runtime tokens are never placed in images, source config, logs, or shared with other UDAS roles. |
| Key-management/control-plane workload | Create candidate Transit keys with the required profile, read key metadata, validate candidate operation, and execute approved lifecycle/reconciliation operations. It may perform HMAC on candidate keys only for conformance validation if explicitly allowlisted. | No request-serving credential/token access, no raw key export, no tenant data access, no unapproved scope/key-name changes, no deletion unless separately approved. Separate credential from runtime. |
| PostgreSQL migration/schema identity | Execute approved PostgreSQL DDL/migrations and schema ownership duties under the migration convention. | No runtime authentication serving; no Vault runtime or key-management credential unless separately approved for a one-time bootstrap; schema migrations do not perform runtime provider operations. |
| Recovery/restore identity | Used only during maintenance/restore/reconciliation; may inspect key metadata and reconcile registry/provider state, invoke approved provider recovery actions, and operate restore gates. | Disabled/denied outside recovery where possible; cannot serve normal traffic; separate from runtime, control plane, and migration credentials; no raw key retrieval; no bypass of IRA completeness or independent approval. |
| Break-glass identity | Emergency, narrowly scoped operator access for key/policy confinement or recovery, with fresh MFA/step-up, dual control, independent audit, alerting, and post-use review per DEC-13/14 and DEC-09/16. | Not held by runtime/control plane; cannot silently bypass missing recovery evidence, unseal controls, or audit; no broad root-token use; rotation/review after use. |
| Vault operator/deployment authority | Install/pin Vault, configure mount/auth/ACL/audit, manage seal/unseal and storage backup/restore, approve dual-control lifecycle changes. | No routine application HMAC calls; no shared credentials with application roles; changes logged/audited and separately approved. |

### 5.2 Workload authentication requirements

- Production uses a workload identity/auth method supported by the selected self-hosted deployment and pinned release. For a container/Kubernetes deployment this may be a platform workload identity; for a standalone Docker deployment, AppRole or another short-lived token-delivery mechanism requires an operator-selected, tested agent/secret delivery path. The exact method is not selected by this document and remains a deployment/conformance blocker.
- Tokens are short-lived and renewable/revocable where supported. Renewal happens before expiry; renewal failure stops provider calls and fails closed. Authentication credentials and Vault tokens are never baked into images, committed to config, returned in API responses, or written to logs/traces/outbox.
- Vault TLS certificate verification and hostname validation are mandatory. No insecure-skip-verify mode, plaintext HTTP, or unverified custom CA path is permitted in production.
- Vault audit logging is required where supported by the selected edition, configured to record identity, operation/path, key/version where available, outcome, and request metadata without recording HMAC input message bytes, UDAS token/secret, or raw key material. Runtime audit enablement, sink, and retention must be operationalized and tested; no Vault audit behavior is claimed verified here.

## 6. ACL and key-administration boundaries

The exact Vault policy text is a pinned deployment artifact. The following required authorization matrix must be proven with positive and negative probes:

| Operation/path class | Runtime data plane | Control plane | Recovery | Operator/deployment |
|---|---:|---:|---:|---:|
| HMAC generate on registered UDAS key names (`/transit/hmac/:name/sha2-256`) | Allow for configured runtime key allowlist only | Candidate validation only if explicitly allowlisted | Only during tested reconciliation if needed; otherwise deny | Deny routine calls |
| HMAC verify provider endpoint (`/transit/verify/...`) | Deny in M1 (adapter uses generate + local constant-time comparison per DEC-06) | Deny routine use | Deny routine use | Deny routine use |
| Transit key create/configure/rotate | Deny | Allow only controlled candidate/management paths | Deny unless approved recovery operation | Allow through controlled operator workflow |
| Read Transit key metadata | Deny by default (runtime does not need metadata per request) | Allow for registered keys | Allow for reconciliation | Allow |
| List all Transit keys | Deny | Deny unless a controlled reconciliation workflow explicitly requires bounded list access | Narrowly allow for reconciliation if required | Allow |
| Delete key / change thresholds / export / backup / wrap / unwrap / encrypt / decrypt / rewrap / datakey | Deny | Deny except separately approved lifecycle operations; delete not normal | Deny unless approved recovery action | Controlled, dual-approved operator only |
| Vault auth mount, policy, audit, seal/unseal, storage/replication configuration | Deny | Deny | Deny routine; separate recovery procedure | Allow with operator custody controls |
| Vault root token | Never available to UDAS roles | Never | Never | Root token is not used by UDAS; operator break-glass controls are separate and independently audited |

Required negative probes: runtime token must fail against create/config/rotate/delete/export/backup/policy/mount/listing/metadata paths, unauthorized key names, wrong algorithm paths, and `/transit/verify` if M1 denies it. Control-plane token must fail against tenant credential operations and any path not explicitly allowlisted. Any permission denial is an operational failure, not an authentication success or fallback trigger.

## 7. Availability, failure behavior, HA, backup, and DR

### 7.1 Failure behavior and timeouts

- Each provider configuration must pin connect, read, and overall operation deadlines before deployment; the M1 default contract is at most 500 ms connect and 2000 ms total per HMAC operation, with any higher value requiring explicit profile review/conformance. A request deadline is never extended by retries.
- HMAC generation is idempotent for an exact key/version/message pair. At most two attempts within the overall deadline are permitted for transient transport/unavailability failures; retries must be bounded, use the same exact immutable request parameters, and stop on auth/permission denial, TLS/malformed response, unsupported algorithm/version, or an ambiguous lifecycle operation.
- Key creation/rotation/configuration operations are not blindly retried on timeout. They enter reconciliation-required state identified by a stable operation/event ID and are reconciled by metadata/readback before retrying; no duplicate or unknown provider key/version may be silently adopted.
- Vault sealed, unavailable, unsealed/quorum failure, TLS failure, auth/renewal failure, unknown key/version, disabled key, malformed/unsupported response, and version mismatch all fail closed for issuance and verification requiring Vault. The API/service layer returns a sanitized operational failure (for example, HTTP 503) rather than success; it must not downgrade to a local key, another key/version, another provider, or cached positive state.
- Invalid credential MAC (a valid provider response that does not match the stored verifier) is a credential failure, not a provider outage. It must remain distinguishable internally from provider operational failure.
- Provider health checks are bounded and must not be treated as proof that a particular key/version is usable. A healthy Vault with a missing/retired/incorrect key version still fails closed for that operation.

### 7.2 HA and seal controls

- Production M1 requires a self-hosted Vault deployment with HA/quorum appropriate to the pinned edition, automatic failover/traffic routing that does not split writes, and validated seal/unseal or auto-unseal custody. Single-node Vault is development/test only unless the owner explicitly accepts a production availability exception recorded outside this document.
- Vault seal/unseal keys or auto-unseal root-of-trust credentials are controlled by the operator/deployment authority, not UDAS runtime/control-plane workloads. A sealed/unavailable cluster denies UDAS provider operations; no degradation to a local provider is allowed.
- Monitoring must cover seal state, active/standby/leader health, auth/token renewal failures, TLS errors, request latency/error rate, 403/429/5xx responses, key metadata drift, and backup/restore freshness. Alerts must not include secrets or raw HMAC input.

### 7.3 Backup, restore, and disaster recovery

- Vault storage backups/snapshots and any supported disaster-recovery replication must be configured for the pinned edition, encrypted in transit and at rest, access-controlled separately from UDAS runtime, retained to satisfy the chosen recovery window, and restore-tested. Current documentation says plaintext Transit key backup is controlled by `allow_plaintext_backup`; that setting is required false, so UDAS must not depend on plaintext Transit backup endpoints.
- No claim is made that a Vault backup contains recoverable key material until the selected edition's documented backup/restore procedure and an actual restore drill establish it. The deployment profile must state whether restore restores Transit keys, metadata/native versions, policies, and auth configuration, and must test the full restore.
- Vault restore/failover is coordinated with PostgreSQL and IRA recovery under [06_FINAL_RECOVERY_ARCHITECTURE.md](06_FINAL_RECOVERY_ARCHITECTURE.md). Before traffic reopens, reconciliation must verify every UDAS key ID's provider reference, native version, key metadata/profile, lifecycle state/epoch, and recovery event history. Logical `retired` remains retired even if Vault restore brings back a physically enabled key. Missing/extra/ambiguous keys or version/metadata mismatches fail closed.
- Vault backup retention, HA/DR product features, restore time, and numeric RPO/RTO are deployment-profile values requiring owner/conformance approval; no universal numeric values are claimed here.

## 8. Version pinning, conformance, and environment-dependent validation

Before any Vault adapter is accepted or deployed, the conformance record must freeze at least:

- Exact Vault release version, edition, build/artifact digest, container/package provenance, Transit mount path, key naming, key creation/configuration fields, and read-key metadata shape.
- Exact auth method/mount/role/audience, token TTL/renewal/revocation behavior, workload credential delivery (including Docker fallback where applicable), TLS CA/hostname/trust configuration, and ACL policy text for every identity.
- Exact HMAC request/response schema on the pinned build, including whether `data.hmac` is version-prefixed, bare Base64, or another documented form, how explicit `key_version` is honored, error shapes, and response length/content rules. Current public docs show a simple response example without a version prefix and batch examples with `vault:vN:`; this difference must be resolved by conformance evidence, not assumed.
- Key creation/read/config behavior for `type=hmac`, `key_size=32`, `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false`, `auto_rotate_period=0`, and native version `1`; any unsupported/rejected field or metadata inconsistency fails conformance.
- Provider outage/seal/auth/TLS/permission/malformed/version-mismatch behavior, bounded timeout/retry behavior, and verification that no raw key or secret enters UDAS memory/DB/logs.
- HA/failover, seal/unseal, backup/restore, and DR behavior, including reconciliation before traffic resumption.

Required acceptance evidence includes AT-04/05/18 and the Vault conformance suite extensions in [v2.1 §03](../../security-remediation/v2.1/03_VAULT_CONFORMANCE_PROFILE.md) and [v2.2 §05](../../security-remediation/v2.2/05_VAULT_IDENTITY_AND_CONFORMANCE.md). **No Vault instance was contacted, no release was selected as tested, and no conformance result is claimed by this document.**

## 9. Dependencies and unverified items

- DEC-06 Vault-side operation contract and exact response normalization (recorded separately).
- DEC-07 PostgreSQL logical registry authority, epoch fencing, lifecycle enforcement, and provider reconciliation (recorded separately).
- Approved DEC-04 scope/purpose tuple and DEC-08 shared/isolated trust-boundary limitations; the DEC-08 logical contract is finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md), while executable DDL/roles/grants, isolated infrastructure, and tests remain open.
- DEC-09/16 recovery authority, gate protocol, backup anchors, and restore reconciliation; deployment/interface/retention specifics remain open.
- DEC-13/14 administrator identity/factor/recovery and API authorization; DEC-15 audit/outbox sink/capacity/retention; DEC-17 release trust/signing.
- Real self-hosted Vault deployment and exact release/profile; all environment-dependent Vault behavior above remains unverified until tested.
- PostgreSQL schema/migration convention and real PostgreSQL test environment.

## 10. Decision boundary

DEC-05 provider selection and self-hosted Vault Transit profile direction are selected at the scope above. This document does not select a tested release, approve ACL text, authorize implementation/deployment, change ADR status, close V2-VAULT-02 or any other finding, mark any finding VERIFIED/ACCEPTED_RISK, or claim production readiness.
