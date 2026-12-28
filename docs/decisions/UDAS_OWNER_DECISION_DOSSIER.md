# UDAS Owner Decision Dossier

**Purpose:** Present architecture choices and owner decisions that affect a clean v1.1 re-audit. Recommendations remain recommendations unless an owner approval is explicitly recorded below. This dossier does not change ADR statuses or by itself authorize implementation.

**Decision status:** Every recommendation below is **owner-pending** unless explicitly identified as an existing approved decision or as owner-approved for schema inclusion only per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md) (2026-12-28). Existing approved decisions are not reopened here.

> **Consolidated DEC-10–DEC-17 resolution note (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) records explicit recommendations, approval boundaries, dependencies, implementation consequences, and proposed validation for DEC-10–DEC-15 and DEC-17, and retains the already-approved DEC-16 direction/logical contracts. **Supersession note (2026-12-28):** DEC-10–DEC-15, DEC-17, and the automatic credential rotation contract (docs 21/22) are now **owner-approved as architectural directions for schema inclusion only** per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md). Controls are not implemented, verified, accepted-risk, or Gate E authorized. The questions and historical alternatives below remain visible as historical evidence. No ADR status or finding verdict is changed.

## Decision summary and priority

| Priority | Decision IDs | Decision group |
|---|---|---|
| P0 | DEC-01, DEC-02, DEC-03, DEC-04, DEC-05, DEC-06, DEC-07 | Token/credential bytes, entropy, key hierarchy, provider, modes, lifecycle |
| P0 | DEC-08, DEC-09, DEC-16 | Tenant boundary, recovery ledger, restore/rollback behavior |
| P1 | DEC-10, DEC-11, DEC-12 | Idempotency, rate limits, proxy trust |
| P1 | DEC-13, DEC-14 | Administrator authentication and API/transport |
| P1 | DEC-15 | Audit retention/integrity |
| P2 | DEC-17 | Release policy |

The dependency graph is in [UDAS_DECISION_DEPENDENCY_MAP.md](UDAS_DECISION_DEPENDENCY_MAP.md). The proposed configuration, separating approved baseline from recommendations and open decisions, is in [UDAS_RECOMMENDED_M1_CONFIGURATION.md](UDAS_RECOMMENDED_M1_CONFIGURATION.md).

---

## DEC-01 — Bearer-token format and cryptographic byte encoding

**Exact owner question:** Approve the M1 token wire format and a single byte-exact HMAC input profile, including identifier encoding and domain labels?

**Why it matters:** Parser interoperability, tenant/application binding, MAC test vectors, database lookup, token entropy accounting, and key separation all depend on one canonical representation. The specific public-ID and bearer HMAC contract was owner-approved on 2026-12-24; ADR-013 remains Proposed. The example secret decodes canonically to 24 bytes; it meets the 16-byte minimum but differs from the stated 32-byte default.

**Alternatives:**

1. Keep structured token `udas_b1_<public_id>_<secret>`; public ID 12 random bytes; unpadded canonical Base64url; HMAC input uses canonical fixed-width UUID bytes and explicit fields.
2. (Historical alternative; superseded by the v2 proposed profile.) Keep the visible token but encode tenant/app IDs as length-prefixed UTF-8 strings.
3. Use an unstructured random bearer token, requiring a separate lookup strategy or trial verification across key versions.

| Alternative | Advantages | Disadvantages |
|---|---|---|
| 1 | Fixed identity representation; easy independent vectors; direct lookup; least ambiguity. | Requires agreeing that DB IDs are UUIDs and that raw UUID bytes are canonical. |
| 2 | Flexible for non-UUID identifiers; compatible with current draft direction. | Requires character normalization, UTF-8 bounds, and canonicalization rules; more parser/encoding edge cases. |
| 3 | Smaller conceptual token format; no public ID field. | Harder indexed lookup and rotation; trial work increases with key versions; less convenient uniform rate limiting. |

**Security implications:** All options require strict unpadded Base64url decode/re-encode validation, exact segment bounds, domain separation, and a full-length HMAC-SHA-256 verifier. `public_id` contributes no authentication entropy. No RLS or KMS property substitutes for correct tenant/app binding.

**Operational/maintenance:** Option 1 is easiest to document, scan, parse, and support. Option 2 requires preserving Unicode and identifier rules in every language SDK. Option 3 adds migration/rotation complexity.

**Performance/infrastructure:** Option 1 and 2 support indexed public-ID lookup and one key-version lookup. Option 3 can increase cryptographic calls during key rotation.

**Dependencies:** DEC-02 secret bounds; DEC-04 key hierarchy; DEC-05/06 provider mode; exact HMAC test vectors; database public-ID uniqueness in DEC-08.

**Owner decision recorded 2026-12-24:** Alternative 1 is approved for the specific public-ID and bearer HMAC contract. Public ID is 12 random bytes encoded as 16 canonical unpadded Base64url characters; it is not a UUID. Tenant/application UUIDs use 16 RFC 4122/network-order bytes. The exact bearer-verifier v1 sequence and full 32-byte HMAC-SHA-256 output are recorded in Architecture Specification v2 §9.2. Both §9.4 known-answer vector fixtures are owner-approved and independently reproduced. This decision does not change ADR-013 or ADR-015 status.

**Why:** UUID raw bytes remove text normalization ambiguity; explicit length on secret supports bounded variable length; the domain labels distinguish protocol and purpose. It preserves the current structured token and central lookup design without custom cryptography.

**Implementation boundary:** The contract decision is recorded; parser, cross-language SDK, provider conformance and implementation tests remain separate work. The owner decision does not itself constitute test evidence or implementation authorization.

---

## DEC-02 — Secret length and entropy policy

**Exact owner question:** Should M1 use a fixed 32-byte secret or a configurable 16–32-byte CSPRNG secret with a 128-bit floor?

**Why it matters:** This determines actual guessing resistance, token length limits, entropy claims, policy composition, and parser bounds.

**Alternatives:**

1. Fixed 32 random bytes (256 bits) for all M1 bearer credentials.
2. Configurable 16–32 random bytes, default 32, no composition rules.
3. Larger values, e.g. 64 bytes, for future high-assurance profiles.

**Advantages/disadvantages:** Fixed length is simplest and eliminates policy entropy mistakes, but removes the existing configurable-length promise. A range retains policy flexibility and supports 128-bit minimum, but creates more boundary and policy cases. Larger secrets add token size without practical benefit for M1 and constrain transport limits.

**Security implications:** Entropy is the number of independent uniform CSPRNG bits: 16 bytes gives 128 bits; 32 gives 256 bits. Statistical randomness tests are not proof of entropy. Base64url character count is representation length, not the entropy source itself. No character-class composition rule should be applied.

**Operational/maintenance:** A fixed length simplifies scanning and support. Configurable bounds need validation and pinned policy snapshots. Secret bytes must never be persisted in DB, Redis, logs, traces, or outbox.

**Performance/infrastructure:** Difference in HMAC input size is negligible within a small bound. No infrastructure choice is needed.

**Dependencies:** DEC-01 parser maximum and HMAC framing; AT-01/02/04; public token example.

**Recommendation:** Alternative 2 with a strict 16–32-byte range and 32-byte default. This retains the existing configurable policy while keeping token/request size bounded. Reject policies below 16 or above 32 bytes.

**Why:** Meets the dossier’s existing 128-bit floor and 32-byte default while remaining a small, testable range. An exact 32-byte sample then uses 43 unpadded Base64url characters.

**If postponed:** The stated default remains inconsistent with configurable bounds and tests cannot establish exact parser/entropy conditions.

---

## DEC-03 — Application credential format and authentication

**Exact owner question:** Approve the confidential application credential wire form, secret format, verification operation, replay posture, and rotation overlap?

**Why it matters:** Every Data Plane call depends on reliable app-to-tenant binding. A database HMAC verifier does not prevent replay of a stolen static secret presented over the network.

**Alternatives:**

1. Static high-entropy app secret (`app_key_id:app_secret`) over TLS; store HMAC verifier; rotate/revoke with no overlap by default.
2. Request-signed MAC with timestamp and nonce/request ID, requiring replay-window state.
3. Mutual TLS client identity, possibly combined with an app secret.

**Trade-offs:** Option 1 is simplest and matches the current API, but any stolen secret is replayable until revoked. Option 2 limits replay but introduces canonical request signing, clock-skew policy, nonce storage, and new denial-of-service state. Option 3 gives strong channel/client binding but depends on certificate issuance, renewal, proxy forwarding, and deployer PKI.

**Security implications:** TLS protects credentials in transit only to the TLS termination boundary. Under Level 2 runtime compromise, the attacker can use or steal app credentials. Public clients must not hold confidential application secrets. Rate limiting remains necessary for every alternative.

**Operational/maintenance:** Option 1 offers easiest self-hosting and secret rotation. Option 2 requires durable nonce replay detection. Option 3 requires certificate lifecycle and trusted proxy configuration.

**Performance/infrastructure:** Option 1 needs one app-secret verifier operation. Option 2 needs a nonce store and additional parsing. Option 3 requires PKI/ingress support.

**Dependencies:** DEC-01/04 byte encoding and key purpose; DEC-05/06 provider; DEC-07 rotation; DEC-11/12 rate limits/proxy; DEC-14 transport.

**Recommendation:** Option 1 for M1, with a 32-byte CSPRNG app secret, HMAC verifier under a separate application-credential purpose, TLS 1.3, per-app/source rate limits, immediate revocation, and zero overlap as default. If operational rotation overlap is required, owner approves a small explicit upper bound. Do not claim replay resistance beyond TLS and revocation.

**Why:** It aligns with the existing API and avoids a nonce service or mandatory customer PKI while clearly stating static-secret limits. mTLS or request signing can be considered after M1 evidence.

**If postponed:** Tenant/app binding and AT-23 cannot be objectively tested; app-secret treatment remains ambiguous.

---

## DEC-04 — HKDF and HMAC key hierarchy

**Owner decision recorded 2026-12-25:** The owner delegated and approved the tenant-default, optional explicit application, and isolated global/system scope hierarchy plus purpose separation documented in [M1.5 DEC-04 Key Scope Decision](../implementation/m1.5/10_DEC04_KEY_SCOPE_DECISION.md). Application scope is an additional restriction within the tenant boundary and never weakens tenant isolation; each credential verifier binds to one exact immutable key version and purpose. The recommendation and alternatives below are retained as decision history; they do not leave key scope open. DEC-05 provider selection, DEC-06 provider operation mode, and DEC-07 registry authority/lifecycle/epoch/retirement semantics were unresolved at that time and were later selected on 2026-12-26 in [DEC-05](../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md), [DEC-06](../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md), and [DEC-07](../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md).

**Exact owner question:** Use per-purpose HMAC keys directly in Mode A, and use HKDF only when Mode B requires app-side derived subkeys; approve exact derivation bytes?

**Why it matters:** Key separation and byte encoding must agree across issuance, verification, tenants, apps, and key versions.

**Alternatives:**

1. Direct HMAC with a distinct KMS key per purpose; bind protocol/tenant/app in message bytes.
2. HKDF-derived subkeys for every purpose/tenant/app, including with provider-supported KDF.
3. Envelope-wrapped IKM and app-side HKDF for Mode B only.

**Advantages/disadvantages:** Option 1 minimizes derivation logic and key material exposure but may require many provider keys if tenant-specific keys are chosen. Option 2 centralizes hierarchy but depends on provider KDF support or unwrap and requires more exact derivation state. Option 3 supports envelope-only providers but exposes IKM to compromised runtime and adds wrapping complexity.

**Security implications:** Purpose separation is mandatory. HKDF does not turn a compromised application into a trusted verifier. Do not derive secrets from IDs alone; KDF input must include actual protected IKM. Use full HMAC-SHA-256 outputs.

**Operational/maintenance:** Direct keys need lifecycle for each purpose/scope. HKDF reduces physical key count but makes derivation profile migration important. Mode B needs wrapped-key backup/recovery semantics and memory handling.

**Performance/infrastructure:** Mode A uses one remote MAC operation. Mode B adds unwrap plus local HMAC/HKDF; depending on caching, it may add RPCs and memory exposure. Avoid caching IKM.

**Dependencies:** DEC-01 byte encoding; DEC-05 provider; DEC-06 mode; DEC-07 lifecycle.

**Recommendation:** Option 1 as M1 baseline. Keep a versioned, normative HKDF profile only for a separately approved Mode B adapter; do not require HKDF support from Mode A providers. Proposed Mode B should use RFC 5869 Extract then Expand with fixed test vectors and explicit purpose/scope labels.

**Why:** Minimizes moving parts and avoids pretending every KMS supports KDF. The current dossier already recognizes direct provider HMAC as preferred.

**If postponed:** Mode B and cross-provider key portability cannot be specified; Gate B remains blocked. Mode A can still be fully defined once byte profile and adapter are chosen.

---

## DEC-05 — KMS/HSM provider architecture

**Owner-delegated architecture decision recorded 2026-12-26:** Self-hosted HashiCorp Vault Transit is selected as the initial M1 provider under the pinned profile in [M1.5 DEC-05 Provider Decision](../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md). The profile requires one exact pinned Vault release/edition/build, dedicated Transit mount, unique immutable `hmac` key per immutable UDAS key version, SHA-256/32-byte key-size settings, `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false`, disabled auto-rotation/derived use, separate runtime/control-plane/migration/recovery/break-glass/operator identities, ACL negative probes, bounded timeouts, fail-closed outage/seal behavior, HA/backup/restore/DR reconciliation, and environment-dependent conformance validation. No Vault release has been selected as tested, contacted, or verified; provider conformance and production readiness remain open. Historical alternatives and recommendation below are retained as decision history.

**Exact owner question:** Which provider class and initial adapter must M1 support, and is “provider-neutral” an interface goal or a tested multi-provider guarantee?

**Why it matters:** Provider operation semantics, key states, HMAC algorithms, limits, error behavior, audit, and deployment burden differ. The repository currently names examples but selects no provider.

**Alternatives:**

1. Define `KeyProvider` and require the deployer to supply a compatible Mode A provider; ship one adapter only after owner selection.
2. Select a self-hosted Vault Transit adapter.
3. Select a cloud KMS adapter such as AWS KMS or Google Cloud KMS.
4. Select PKCS#11 as the initial HSM boundary.
5. Support multiple adapters in M1.

**Capability evidence (not approval):** AWS KMS documents HMAC key specs and `GenerateMac`/`VerifyMac`; Google Cloud KMS documents MAC sign/verify operations; HashiCorp Vault Transit documents HMAC generation/verification and key versions. These establish possible API shapes, not UDAS suitability, availability, compliance, price, or customer fit. See [AWS HMAC key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html), [AWS VerifyMac](https://docs.aws.amazon.com/kms/latest/APIReference/API_VerifyMac.html), [Google Cloud MAC signatures](https://docs.cloud.google.com/kms/docs/mac-signatures), and [Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit).

**Trade-offs:** Option 1 has lowest commitment but leaves M1 untestable without a selected adapter. Vault Transit fits self-hosted environments but adds an operational service. Cloud KMS reduces local operations but introduces a cloud dependency and IAM/network requirements. PKCS#11 fits HSM deployments but adapter behavior and vendor support can vary. Multiple adapters increase test and maintenance matrix.

**Security implications:** Treat provider calls as an oracle available to the authorized runtime. Provider isolation prevents raw key extraction only when capability and configuration actually do so. Provider audit must be verified, not assumed.

**Operational/maintenance:** One adapter is maintainable; multiple adapters require conformance vectors and lifecycle tests per provider. Self-hosters need credentials, connectivity, quotas, upgrades, and outage runbooks.

**Performance/infrastructure:** Remote MAC adds network latency and quota dependencies. Local PKCS#11 can reduce network hops but introduces HSM client/driver and hardware operations.

**Dependencies:** DEC-04 hierarchy; DEC-06 mode; DEC-07 lifecycle; deployment topology and workload identity.

**Recommendation:** Option 1 as architecture boundary, but require the owner to select one real Mode A adapter for M1 acceptance. Do not promise “multi-provider support” until each adapter passes the same conformance suite. Avoid adding Vault or a cloud dependency unless owner deployment needs justify it.

**Why:** Preserves self-hosted portability without adding microservices or claiming an abstraction is provider-neutral before it is tested.

**If postponed:** KMS integration remains an interface-only design; Gate B and AT-04/05/06/18 remain blocked.

---

## DEC-06 — Mode A versus Mode B

**Owner-delegated architecture decision recorded 2026-12-26:** M1 selects Vault-side Transit HMAC operations (Mode A) in [M1.5 DEC-06 Operation Mode Decision](../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md). UDAS sends exact approved message bytes to Vault with the immutable provider key/native version, receives/strictly validates a full 32-byte HMAC-SHA-256 tag, and compares in constant time for verification; no raw-key retrieval, export, persistence, local HKDF, Mode B, or fallback is permitted. The adapter preserves the existing two-method `KeyProvider` interface, always sends an explicit positive `key_version` (never omitted/0/`latest`), and fails closed on timeout/malformed/unsupported/version-mismatch responses. Exact Vault response grammar and release behavior remain unverified until pinned conformance; no Mode B implementation is authorized. Historical alternatives and recommendation below are retained as decision history.

**Exact owner question:** Is M1 production limited to Mode A provider-side HMAC, with Mode B deferred until a real supported provider requires it?

**Why it matters:** Mode A and Mode B have materially different trust and memory behavior; an abstraction must not blur them.

**Alternatives:** Mode A only; Mode B only; both in M1; Mode A in M1 and Mode B later.

**Security implications:** Mode A keeps raw key material outside app memory but not the KMS oracle or response-forgery risk. Mode B exposes unwrapped IKM in runtime memory and so gives less protection under Level 2. Neither mode protects authentication integrity during full runtime compromise.

**Operational/maintenance:** Mode A needs HMAC-capable KMS/HSM APIs and key policies. Mode B needs wrapping, authenticated AAD, HKDF byte compatibility, memory lifecycle, and recovery of wrapped blobs. Both increase support burden.

**Performance/infrastructure:** Mode A is normally one MAC request. Mode B may require unwrap plus local KDF/MAC and complicates caching.

**Dependencies:** DEC-05 provider selection; DEC-04 derivation profile; DEC-01 encoding; DEC-07 lifecycle.

**Recommendation:** Mode A only for M1 production. Keep Mode B as a documented future adapter profile and fail startup if a deployment requests unsupported behavior. Do not use app-side raw keys as a silent fallback.

**Why:** This is the narrowest production profile compatible with the Level 2 trust boundary. It avoids writing an untested envelope format before a concrete provider requires one.

**If postponed:** Runtime may accidentally mix modes or treat provider MAC output as an assumed verification API; Gate B remains blocked.

---

## DEC-07 — Key rotation and retirement

**Owner-delegated architecture decision recorded 2026-12-26:** PostgreSQL is authoritative for the logical key registry (immutable key ID, purpose, DEC-04 scope tuple, immutable provider reference/native-version mapping, `active`/`verify_only`/`retired` state, monotonic per-key `registry_epoch`, unique active key per purpose/scope); Vault is authoritative for physical existence/execution. [M1.5 DEC-07 Key Registry Authority Decision](../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md) fixes issuance only on `active`, verification on `active`/`verify_only`, `retired` terminal/rejected before provider work, exact locked epoch/state/gate/mapping revalidation before accepting any operation, no unbounded positive state cache, provider calls outside PostgreSQL locks, the approved lock order, logical retirement first without credential-row fan-out, and fail-closed PG/Vault disagreement with reconciliation. Exact schema/DDL, roles/RLS, gate representation, and tests remain unapproved/unexecuted. Historical alternatives and recommendation below are retained as decision history.

**Exact owner question:** Approve the UDAS registry as authority for logical key state, a single active version per purpose/scope, verify-only old versions, and immediate logical retirement even if provider disable fails?

**Why it matters:** Verification and issuance must choose a key deterministically during rotation and compromise response.

**Alternatives:** Registry-authoritative logical states with provider physical state reconciliation; provider-authoritative states queried per operation; duplicated state with eventual sync.

**Advantages/disadvantages:** Registry authority is deterministic and testable but means provider-side disable may lag. Provider authority reduces stale UDAS metadata but ties policy and availability to provider APIs. Duplicated state adds inconsistency risk.

**Security implications:** `verify_only` may verify existing credentials but never issue. `retired` rejects issuance and verification. Under compromise, revoke workload identity and retire the affected key; neither alone undoes forged responses already produced by compromised runtime.

**Operational/maintenance:** Registry authority needs reconciliation and provider-specific disable/runbook. Caching must have a maximum staleness bound or be avoided for retirement decisions.

**Performance/infrastructure:** DB registry read is already in verification lookup. Provider state query per request adds latency and dependency.

**Dependencies:** DEC-05/06 provider and mode; DEC-09 recovery ledger; DEC-01 token-to-key version reference.

**Recommendation:** UDAS registry is authoritative for logical status; provider is authoritative for physical existence/enabled status. Logical retirement commits first and blocks all UDAS use. Provider disable is best-effort where supported and reconciled. No positive state cache until a bound is approved.

**Why:** Consistent with PostgreSQL authoritative state and immediate local rejection, without inventing provider-side disable capability.

**If postponed:** Rotation races and “immediate retirement” cannot be objectively guaranteed; AT-05/06 are blocked.

---

## DEC-08 — Tenant isolation and PostgreSQL RLS

**Owner decision recorded 2026-12-25:** Option B, shared and isolated deployment profiles, is approved at the scope in [M1.5 Recovery Decision Record](../implementation/m1.5/07_RECOVERY_DECISION_RECORD.md). The documented shared-runtime arbitrary-SQL compromise is explicitly accepted. This supersedes the recommendation below as a choice prompt; it does not approve exact RLS policies, database roles, global-row access, or isolated-profile boundaries.

**Contract status update (2026-12-26):** The logical DEC-08 database security contract is finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), with threat analysis and proposed validation tests in [16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). It specifies the shared/isolated profiles, fail-closed tenant-context lifecycle, forced-RLS command policies, `udas_system` global/system isolation, composite tenant-qualified relationships, separate database identities, key-registry runtime privilege split, practical tenant-cell isolated boundaries, and the proposed test matrix. The 2026-12-25 paragraph above is retained as historical: logical architecture details are now defined, but executable DDL/migrations, role/grant bootstrap, `SECURITY DEFINER` allowlist, gate schema integration, isolated infrastructure, and all validation evidence remain open and unapproved. No ADR status or finding status changes; all security properties/tests remain proposed and untested.

**Exact owner question:** Is application authorization plus explicit tenant predicates plus `FORCE RLS` with transaction-local GUC accepted, with an explicit statement that this does not defend against arbitrary SQL under compromised runtime credentials?

**Why it matters:** The Level 2 model includes application runtime compromise. RLS based on an app-controlled GUC cannot prove tenant identity against that attacker.

**Alternatives:**

1. Shared DB/runtime role with app authorization, predicates, and RLS as accidental-bug defense.
2. Separate DB role/schema/database per tenant.
3. Separate UDAS deployment per tenant.

**Trade-offs:** Option 1 is simplest and matches documented model; it does not resist arbitrary runtime SQL. Option 2 limits SQL blast radius but connection/role routing and operational complexity increase. Option 3 provides strongest separation but duplicates deployment/operations and changes multi-tenant product model.

**Security implications:** RLS must not be advertised as protection from compromised runtime. Runtime cannot own tables or have `BYPASSRLS`/superuser/DDL. Migration and maintenance identities are separated. Composite tenant FKs add defense against accidental cross-tenant references.

**Operational/maintenance:** Option 1 is manageable; global rows and pooled GUC context still require careful policy/tests. Options 2/3 add onboarding, upgrades, monitoring, and restore complexity.

**Performance/infrastructure:** Option 1 uses one PG cluster. Options 2/3 increase pools, roles or database count, and deployment footprint.

**Dependencies:** DEC-09 recovery; schema design and pool implementation; DEC-14 API tenant identity.

**Recommendation:** Option 1, explicitly accepted as defense against query mistakes only, not arbitrary SQL compromise. Require tenant predicates, forced RLS, non-owner runtime role, composite tenant FKs, pool-context tests. If the owner requires isolation against a compromised app runtime, choose option 2/3 and revise the current architecture/threat model before implementation.

**Why:** It fits the existing Level 2 disclaimer and avoids pretending RLS solves a threat it cannot solve.

**If postponed:** DB schema, database role design, and AT-11/12 cannot be finalized.

---

## DEC-09 — Independent recovery ledger

**Owner decision recorded 2026-12-25:** The owner delegated and approved the independent self-hosted recovery authority direction, integrity/sequence/checkpoint/anchor requirements, critical-event durability classes, and reconciled write protocol documented in [M1.5 Recovery Decision Record](../implementation/m1.5/07_RECOVERY_DECISION_RECORD.md) and [M1.5 Final Recovery Architecture](../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). Historical alternatives below are retained for traceability and are not active competing options. Deployment and implementation specifics remain open.

**Later logical contract update (2026-12-26):** The exact IRA event-envelope/canonical-serialization/digest protocol, global sequencing, hash chain/checkpoint/signing-key rotation, duplicate/conflict/timeout rules, pending-deny gate scopes/lifecycle/locks, and six-stage transition contract are finalized in [M1.5 Recovery Database Contract](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md); failure/timeout behavior and proposed validation tests are in [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md); and backup/WAL/anchors, restore/replay/reconciliation, approvals/sign-off, break-glass, and measurement obligations are in [19_BACKUP_WAL_RESTORE_CONTRACT.md](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). Real IRA product/deployment/HA/DR, signing-key custody, executable schema/gate procedures, backup/restore tooling, numeric retention/RTO/RPO values, and test execution remain open and unapproved.

**Exact owner question:** Select a recovery source outside PostgreSQL/runtime credentials and define whether revocation must await durable ledger acknowledgment.

**Why it matters:** PostgreSQL backups and outbox can roll back together. WAL replay to an older point cannot prove all later revocations/key retirements are known.

**Alternatives:**

1. Existing enterprise append-only SIEM/object-lock ledger with separately controlled exporter and verifiable checkpoints.
2. Self-hosted append-only service/store operated separately from UDAS/PG.
3. No independent ledger; accept a documented RPO and manually re-revoke/retire after restore.

**Trade-offs:** Option 1 uses customer infrastructure but vendor properties vary. Option 2 preserves self-hosting but adds an independent service and operations. Option 3 is simplest but cannot provide deterministic completeness and requires broad revocation or key retirement after uncertain recovery.

**Security implications:** Ledger must be outside DB backup and runtime write credentials, append-only for exporter, sequence/checkpoint verifiable, and fail closed on gaps. Asynchronous export creates a window before independent durability. A ledger can record forged runtime actions during compromise; it is recovery evidence, not authentication integrity.

**Operational/maintenance:** Need retention, access separation, exporter retry/dedup, checkpoint verification, disaster drills, and maintenance-mode procedures.

**Performance/infrastructure:** Synchronous acknowledgment adds dependency/latency to critical revocation operations. Async export is cheaper but offers a nonzero RPO.

**Dependencies:** DEC-07 key lifecycle; DEC-15 audit export/retention; DEC-16 restore; selected storage capabilities.

**Recommendation:** Option 1 when deployer already has suitable immutable storage; otherwise option 2. Require durable acknowledgment for revocation and key retirement before reporting recovery protection as complete. If that is operationally unacceptable, explicitly accept an RPO and require fail-closed recovery actions for every restore within the window.

**Why:** It avoids a new UDAS microservice while requiring an independent source and explicit completeness evidence.

**If postponed:** Recovery rollback protection remains unproven. Any restore of uncertain completeness must remain in maintenance mode or perform emergency key retirement/bulk revocation.

---

## DEC-10 — Race-safe issuance idempotency

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) refines this recommendation to align the single S3 state commit with the approved S1–S5 recovery gate protocol, specifies same-key pending/completed/reuse behavior, and proposes a 30-day minimum tombstone retention default pending owner approval. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. The 30-day retention default remains proposed, not owner-approved as a fixed value.**

**Exact owner question:** Approve scoped unique keys, canonical request fingerprints, and atomic credential/idempotency/audit/outbox commit, including retention and same-key reuse behavior?

**Why it matters:** Application-level check-then-insert can issue duplicate secrets under concurrent calls. Post-commit retry cannot safely re-disclose a token.

**Alternatives:** One transaction with unique-key insert and credential creation; multi-transaction reservation with lease/fencing; remove idempotency and require caller-managed reconciliation.

**Trade-offs:** Single transaction is simplest and safest but can hold a transaction during KMS work unless the MAC is computed before reservation. Multi-transaction avoids long transaction but needs leases and crash recovery. No idempotency avoids DB state but duplicates are possible after response loss.

**Security implications:** Store no plaintext token. Same key plus different request must conflict. Fingerprint must not leak secret content. Returned token is once-only.

**Operational/maintenance:** Single transaction has simple recovery. Lease model needs expiry, owner fencing, cleanup and monitoring. Retention/reuse policy impacts DB growth and duplicate issuance risk.

**Performance/infrastructure:** Unique index and one transaction are small overhead. Long KMS work should happen before the row lock/reservation transaction; a racing loser discards its generated token.

**Dependencies:** DEC-01 canonical request fields; DEC-03 app identity; DEC-07 key selection; DEC-15 audit/outbox.

**Recommendation:** Single PostgreSQL transaction with unique `(tenant_id, application_id, idempotency_key)`, fingerprint, credential/verifier, audit/outbox, and completed record. Perform KMS work before transaction; insert once; on unique conflict return existing non-secret identifiers/conflict. Reuse only after explicit retention expiry, with no guarantee of old-key replay beyond that point.

**Why:** Minimal state machine and no lease service. KMS operation may be wasted by racing callers, but there is no duplicate committed credential.

**If postponed:** AT-14 cannot prove no duplicate and issuance retry behavior remains ambiguous.

---

## DEC-11 — Rate limiting and Redis failure behavior

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) specifies the ordered token-bucket pipeline, dimensions, dedicated limiter role/pool/functions, circuit-breaker/failure behavior, and startup configuration rules at the architecture level. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. Numeric quotas/capacity remain deployment-specific owner/deployer values.**

**Exact owner question:** Approve a bounded token-bucket (or fixed-window) profile, thresholds, dimensions, and PostgreSQL fallback limits for M1?

**Why it matters:** Limits protect credential guessing and KMS/DB capacity. Unbounded public-ID buckets can move a DoS from Redis into PostgreSQL.

**Alternatives:** Token bucket; fixed window; sliding window; external gateway-only limits; disable limits on Redis outage.

**Trade-offs:** Token bucket smooths bursts but requires atomic refill math. Fixed window is easy but permits boundary bursts. Sliding window is accurate but more state/CPU. Gateway-only limits lack UDAS app/public-ID dimensions. Disable-on-outage is unacceptable.

**Security implications:** App ID and trusted peer coarse limits precede parsing; tenant/public-ID limit follows parsing. Never trust client `context.client_ip`. Bound bucket cardinality and expiry. Redis is untrusted/non-authoritative; Redis+PG outage returns 503.

**Operational/maintenance:** Operators need quota configuration, metric visibility, cleanup, PG fallback capacity, and abuse tuning. Fallback may increase authoritative DB load.

**Performance/infrastructure:** Redis supports low-latency atomic counters; PostgreSQL fallback must be bounded and indexed. Choose a clear policy for limiter storage errors.

**Dependencies:** DEC-12 proxy identity; DEC-14 API auth/order; PG capacity and Redis optional deployment.

**Recommendation:** Token bucket with configured limits for `(app_id, source_ip)` and `(tenant_id, public_id)`, TTL and strict per-tenant/global bucket caps. PostgreSQL fallback uses atomic upsert and bounded cleanup; if PG cannot safely enforce, return 503. Do not rely on unspecified external gateway limits.

**Why:** Handles bursts while preserving the existing layered design. Exact numeric thresholds should be owner/deployment config based on capacity and use case, not hardcoded here.

**If postponed:** Operational thresholds and resource ceilings remain unknown; AT-16 is not executable.

---

## DEC-12 — Trusted proxy and client-IP handling

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) recommends socket peer by default; for proxy deployments, recommends a single trusted ingress overwriting one selected header (recommended strict `Forwarded` grammar), explicit trusted CIDRs, right-to-left trust walk, rejection of malformed/ambiguous chains, direct-ingress blocking, and one shared trusted-IP resolver. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. Topology/header/CIDRs remain owner/deployment selections.**

**Exact owner question:** Which forwarding header and proxy-chain contract is accepted, and is direct app ingress blocked?

**Why it matters:** Source IP is a limiter dimension only if derived from a trusted boundary. Misparsing lets callers spoof identity or bypass limits.

**Alternatives:** Socket peer only; a single trusted ingress-provided client-IP header; standard `Forwarded`/`X-Forwarded-For` chain with configured CIDRs.

**Trade-offs:** Socket peer is simplest but sees only ingress IP behind proxy. A single header works if ingress strips/sets it and direct access is blocked. Multi-hop chains support complex topology but parsing/trust errors are common.

**Security implications:** Never accept caller-provided body IP for limits. Reject malformed/duplicate/overlong header cases or ignore headers and use peer. Walk trusted hops from right to left; choose first untrusted hop. Trust only configured CIDRs.

**Operational/maintenance:** CIDR changes require controlled config rollout and startup validation. Direct ingress tests are necessary.

**Performance/infrastructure:** Negligible parsing cost; ingress network rules are the real dependency.

**Dependencies:** DEC-11 rate limits; DEC-14 transport/API deployment profile.

**Recommendation:** Prefer socket peer if ingress is direct. If proxying, accept exactly one chosen header, have the ingress overwrite it, configure trusted proxy CIDRs, parse right-to-left, and block direct application ingress. Reject malformed chains rather than guessing.

**Why:** Clear trust boundary and small parser surface.

**If postponed:** All IP limits must use socket peer only; do not trust forwarding headers until contract is approved.

---

## DEC-13 — Administrator MFA, sessions, and recovery

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) recommends WebAuthn user verification for all platform and tenant administrators, keeps TOTP/HOTP deferred for M1 unless the owner explicitly expands scope, and specifies bootstrap, session/CSRF, step-up, two-admin recovery, and break-glass boundaries. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. Session/step-up lifetimes and recovery delay/notification numbers remain owner/deployment selections.**

**Exact owner question:** Which MFA factors and recovery paths are allowed for platform and tenant admins, and what actions require fresh step-up authentication?

**Why it matters:** Admins can issue/rotate credentials, alter policies, and manage keys. Recovery can bypass MFA and become the weakest control-plane path.

**Alternatives:** WebAuthn-only; WebAuthn plus TOTP; TOTP-only; host-level break-glass; multi-admin recovery; combinations.

**Trade-offs:** WebAuthn is phishing resistant but device/enrollment support is harder. TOTP is widely available but phishable and seed recovery is sensitive. TOTP-only is easier but weaker. Multi-admin recovery improves separation but needs multiple trusted admins. Host CLI avoids web recovery but shifts risk to infrastructure operators.

**Security implications:** Short-lived Secure/HttpOnly/SameSite sessions, CSRF, session revocation, recovery audit, and fresh MFA for high-risk actions are needed. Password reset must not silently remove MFA. Runtime compromise still defeats application-level admin controls.

**Operational/maintenance:** Enrollment support, lost-device handling, emergency access, support procedures, and staff turnover require runbooks.

**Performance/infrastructure:** WebAuthn needs browser/device support; TOTP needs secure secret storage and recovery management. No extra distributed service is mandatory.

**Dependencies:** DEC-14 API/transport; DEC-15 audit; DB admin schema/role boundaries.

**Recommendation:** Require WebAuthn for platform super-admin; allow WebAuthn or TOTP for tenant admins with WebAuthn preferred; require fresh MFA for key retirement, recovery, and policy relaxation. Recovery is either two-admin approval or host-level CLI with independent audit; do not permit email-only MFA reset. Session tokens are separate from bearer credentials.

**Why:** Meaningful phishing resistance for highest privilege without requiring an external identity service. Host CLI is viable for self-hosted break-glass if operationally controlled.

**If postponed:** Control Plane remains not ready for M1; tests cannot establish recovery and privilege safety.

---

## DEC-14 — API authorization, CORS, and internal transport

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) recommends the v2.2 §06 default-deny action matrix, complete concrete route-to-action mapping, no public browser admin origin by default, explicit HTTPS origin allowlist for any approved browser access, no wildcard credentialed CORS, external TLS 1.3, and internal HTTP only on validated private network isolation or TLS otherwise. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. Role/business assignments and deployment origins/network profile remain owner selections.**

**Exact owner question:** Approve endpoint-role authorization, browser-origin policy, and proxy-to-app transport for self-hosted deployments?

**Why it matters:** TLS termination, CORS, and route authorization define which callers can exercise Data Plane and Control Plane operations.

**Alternatives:** Admin API is non-browser/internal only; explicit browser origin allowlist; wildcard CORS; HTTP inside trusted container network; TLS or mTLS internally.

**Trade-offs:** Non-browser admin surface is simplest and safest but limits console integration. Explicit origins work with a future console but need deployment configuration. Wildcard is easy but unsafe with credentials. Internal HTTP is simplest in a tightly controlled local network; TLS/mTLS reduces network trust but adds cert management.

**Security implications:** CORS is not authorization. Every endpoint needs role/tenant checks. External TLS 1.3 is required. Direct app ingress must be restricted if proxy headers are trusted. Request size/rate limits are needed before parsing.

**Operational/maintenance:** Allowlist and cert rotation must be manageable. Self-hosted deployment docs need secure defaults and explicit override behavior.

**Performance/infrastructure:** TLS overhead is small; cert operations and proxy configuration are the main costs.

**Dependencies:** DEC-12 proxy; DEC-13 admin auth; DEC-03 application auth; future developer console is out of M1 scope.

**Recommendation:** External TLS 1.3, explicit endpoint-role matrix, no wildcard credentialed CORS, and default admin endpoints to non-browser/internal access until an owner-approved console origin exists. Internal HTTP only on a private container network when network isolation is validated; otherwise TLS. Do not require microservices or mTLS everywhere.

**Why:** Secure, deployable defaults with low infrastructure burden.

**If postponed:** Start-up validation and API negative tests remain incomplete; production deployment profile cannot be specified.

---

## DEC-15 — Audit retention, export, and integrity

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) recommends the five-class audit taxonomy, never-sampled Class A transactional outbox, independently administered append-only sink distinct from the IRA, class retention/legal hold, capacity stop rules, and immutable quarantine/repair. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. Sink product, retention periods, sampling/loss tolerance, and numeric capacity/SLO values remain owner/deployment selections.**

**Exact owner question:** Which events are mandatory, how long are they retained, which external sink is used, and what integrity evidence is required under the Level 2 model?

**Why it matters:** Atomic DB audit and outbox prevent transactional omission, but a database owner/attacker can still alter DB records. External delivery may be duplicated or delayed.

**Alternatives:** DB-only append-only permissions; async outbox to ordinary log sink; async outbox to independently administered immutable/retention-locked sink; synchronous external event write.

**Trade-offs:** DB-only is simple but weakest against DB compromise. Async independent sink has manageable latency but delivery gap. Synchronous sink tightens evidence but couples auth availability to sink outage and cannot create a true cross-system atomic commit without distributed protocol.

**Security implications:** State-change events and outbox row share transaction; delivery is at-least-once and consumers dedupe stable event IDs. Logs must omit secrets and MAC input. Audit does not prove runtime truth during compromise.

**Operational/maintenance:** Define retention, access separation, retries, poison-event handling, integrity checks, export monitoring, and deletion/legal hold.

**Performance/infrastructure:** DB outbox adds one row per event; external asynchronous export avoids per-request synchronous latency.

**Dependencies:** DEC-09 recovery ledger; DEC-16 restore; event taxonomy and admin/auth operations.

**Recommendation:** Transactional PostgreSQL outbox for all state-change events, async at-least-once export, stable event IDs, and an independently administered append-only sink. Keep invalid-token attempt logging sampled/rate-limited to prevent attacker-driven audit DoS; security-relevant state changes must not be sampled.

**Why:** Preserves transaction integrity without making SIEM availability a verification dependency, while acknowledging DB compromise.

**If postponed:** Audit persistence and retention are not operationally verifiable; AT-15 and recovery acceptance are blocked.

---

## DEC-16 — Backup restoration and rollback protection

> **Later consolidated decision note (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) retains the owner-approved DEC-16 direction and finalized logical contracts unchanged; no new direction approval is required. Deployment-specific numeric RTO/RPO/retention, IRA product/deployment/custody, backup/restore tooling, isolated environments, and proposed validation remain open/unexecuted.

**Owner decision recorded 2026-12-25:** Offline restore and reconciliation is approved at the scope in the [M1.5 Recovery Decision Record](../implementation/m1.5/07_RECOVERY_DECISION_RECORD.md). The historical alternatives below remain for traceability; they do not authorize reopening on incomplete evidence. Numeric RTO and retention configuration remain deployment decisions.

**Later logical contract update (2026-12-26):** Backup/database identity, signed anchors, exact WAL/timeline and event-inventory proof, isolated restore, missing-event detection, idempotent replay, reconciliation of keys/provider/credential/tenant/application/policy/finite-use state, two-person approval/fresh MFA/independent audit/sign-off, break-glass boundaries, escalation, and RTO/RPO measurement obligations are finalized at the logical level in [M1.5 Backup, WAL, Restore and Operational Contract](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md), with the event/gate protocol in [17](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md) and failure/proposed-test matrix in [18](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md). No backup/restore tool, executable schema, environment, numeric target, or test evidence is approved or executed.

**Exact owner question:** After a restore that may omit post-snapshot state, should UDAS remain offline until independent-ledger reconciliation, or may it resume under an explicit RPO and emergency invalidation procedure?

**Why it matters:** Older snapshots can reactivate revoked credentials or key versions. WAL replay only protects events present in the recovered WAL.

**Alternatives:** Strict fail-closed reconciliation; accept bounded RPO with broad key retirement/revocation; restore and resume without external reconciliation.

**Trade-offs:** Strict reconciliation is safest but delays recovery if ledger unavailable. Bounded RPO is operationally practical but can invalidate many credentials and leaves a defined loss window. Resume without reconciliation is incompatible with rollback protection.

**Security implications:** Missing ledger sequences/checkpoints or provider mismatch must block traffic under strict mode. Key retirement can invalidate credentials but does not reconstruct individual revocations.

**Operational/maintenance:** Need restore drills, ledger credentials, checkpoints, operator signoff, emergency bulk invalidation and user communication.

**Performance/infrastructure:** Recovery time depends on external ledger throughput and backup/WAL size; normal request path need not call ledger.

**Dependencies:** DEC-09 ledger; DEC-07 key lifecycle; DEC-15 event export.

**Recommendation:** Strict fail-closed reconciliation for M1. If source is unavailable or incomplete, remain in maintenance mode; use emergency key retirement/bulk revocation only as a deliberate documented recovery branch, not as proof of individual revocation completeness.

**Why:** Avoids silently reactivating known-revoked credentials and preserves a clear security boundary.

**If postponed:** Any uncertain restore must stay offline; availability is sacrificed until owner accepts a recovery model.

---

## DEC-17 — Release integrity and dependency policy

> **Later consolidated recommendation (2026-12-26):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) recommends blocking KEV/Critical/high-reachable-or-unknown-reachability findings and embedded secrets with bounded exceptions, SPDX SBOM and recorded KEV snapshot, explicit owner/legal license allowlist, key-based signed artifacts/provenance under an owner-controlled trust root, deployment verification, and immutable evidence retention. **Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md); controls not implemented, verified, or Gate E authorized. Thresholds, license list, signer/trust roots, exception governance, tooling, and retention remain owner selections.**

**Exact owner question:** Which vulnerability/license thresholds, release signer identity, provenance checks, and artifact-retention requirements are mandatory?

**Why it matters:** SCA/SBOM/signing are not meaningful pass criteria without defined policy and trusted signer.

**Alternatives:** Advisory-only scans; block known exploited/critical findings; block all high/critical findings; signed artifacts with provenance; unsigned internal artifacts.

**Trade-offs:** Strict block thresholds reduce exposure but can delay releases due to false positives. Advisory-only is operationally easy but weak. Signing/provenance add CI key custody and verification maintenance.

**Security implications:** Must protect signing identity and verify artifacts before deployment; SBOM and secret scans are evidence, not absence-of-vulnerability guarantees.

**Operational/maintenance:** Exception expiry, patch SLAs, signer rotation, and archival are required.

**Performance/infrastructure:** CI workload and artifact storage rise modestly; deployment verification is low overhead.

**Dependencies:** Deployment pipeline and owner risk tolerance; AT-24.

**Recommendation:** Block known exploited and critical vulnerabilities absent a time-limited approved exception; publish SBOM and scan reports; sign release artifacts and verify provenance against a pinned owner-controlled identity. Set license policy explicitly before first release.

**Why:** This provides objective minimum controls without pretending any scanner certifies safety.

**If postponed:** AT-24 cannot pass and release integrity remains an undocumented operator responsibility.

---

## Existing approved decisions (not reopened)

- **ADR-001:** Multi-protocol architecture with isolated protocol semantics.
- **ADR-002:** Self-hosted-first deployment.
- **ADR-003:** Bearer-first M1; future protocols remain deferred.
- **ADR-004:** Credential-class separation.
- **ADR-005:** Cryptographic key isolation and Level 2 KMS boundary.
- **ADR-006:** Modular monolith, not microservices.

Central verification is specified as the M1 foundational direction in the project brief and in Proposed ADR-012; this dossier does not change ADR-012’s status.

## Owner approval record

### Owner-approved directions recorded 2026-12-25

The owner explicitly approved DEC-04 tenant/application/global key-scope hierarchy and purpose separation; DEC-08 shared and isolated deployment profiles, including the shared-runtime Level 2 compromise limitation; and the DEC-09/DEC-16 recovery architecture directions. The global v2.2 transaction lock-order direction was also approved. Exact scope and limitations are recorded in [M1.5 DEC-04 Key Scope Decision](../implementation/m1.5/10_DEC04_KEY_SCOPE_DECISION.md), [M1.5 Recovery Decision Record](../implementation/m1.5/07_RECOVERY_DECISION_RECORD.md), and [M1.5 Final Recovery Architecture](../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md).

These directions do not change ADR statuses, authorize implementation, constitute test evidence, or mark findings VERIFIED/ACCEPTED_RISK. Exact RLS/roles/system-row access, isolated-profile boundaries, recovery deployment parameters/retention values, schema/migration/gate representation, and implementation evidence remain open. Gate E and M1.5 implementation readiness remain pending. *(Update 2026-12-26: DEC-08 logical contract finalization is recorded below; executable DDL/grants/infrastructure and all test evidence remain open.)*

### Key-management directions recorded 2026-12-26

The owner delegated and selected the coordinated M1.5 architecture directions in [DEC-05 Provider Decision](../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md), [DEC-06 Operation Mode Decision](../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md), and [DEC-07 Key Registry Authority Decision](../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md): self-hosted HashiCorp Vault Transit as initial provider under a pinned profile; Vault-side Transit HMAC operations with explicit immutable native version and no raw-key retrieval/persistence; PostgreSQL logical key-registry authority with Vault physical authority, Active/Verify-only/Retired lifecycle, unique active per purpose/scope, immutable mapping, per-key epoch fencing, and fail-closed reconciliation.

These are architecture directions only. No Vault release/edition/build, authentication/ACL deployment, HMAC response behavior, HA/backup/DR procedure, schema/DDL, role/RLS policy, gate representation, or implementation/test evidence is approved or verified. No ADR status is changed, no finding is marked VERIFIED or ACCEPTED_RISK, and no production readiness is claimed. Remaining blockers and schema/adapter readiness are assessed in [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](../implementation/m1.5/14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md).

### DEC-08 logical contract finalization recorded 2026-12-26

The DEC-08 logical database security architecture is finalized in [15_DEC08_DATABASE_SECURITY_CONTRACT.md](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) and its companion [16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). It preserves the owner-selected shared and isolated deployment profiles and shared-runtime Level 2 compromise limitation while defining the exact logical tenant-context contract, forced-RLS policy coverage/command-policy rules, system-schema global-row isolation, composite relationships, database identity separation, runtime registry privileges, practical isolated tenant-cell boundaries, and proposed validation tests.

This finalization is at the logical architecture level only. It does not approve executable DDL/schema/migrations, role/login/grant bootstrap, migration tooling, isolated infrastructure deployment, or any test result; all security properties and tests remain proposed and untested. No ADR status is changed and no finding is marked VERIFIED or ACCEPTED_RISK. Remaining executable blockers are in [08_M1.5_REMAINING_BLOCKERS.md](../implementation/m1.5/08_M1.5_REMAINING_BLOCKERS.md).

### DEC-09/16 logical recovery contracts finalized 2026-12-26

The DEC-09/16 recovery architecture is specified at the logical contract level in [17_RECOVERY_DATABASE_CONTRACT.md](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md) (IRA event envelope/canonical digest, global sequence/checkpoint/signature/rotation, duplicate/conflict/timeout handling, pending-deny gate ownership/lifecycle/scope/locks, and six-stage critical-transition protocol), [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) (stage/edge-case failure matrix and proposed unexecuted validation tests), and [19_BACKUP_WAL_RESTORE_CONTRACT.md](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md) (identity, signed backup anchors, WAL/timeline/event-inventory proof, isolated restore, replay/repeated restore, reconciliation, approval/MFA/audit/sign-off, break-glass, escalation, and RPO/RTO measurement).

This finalization is at the logical architecture level only. It preserves the no-zero-RPO guarantee for non-critical PostgreSQL data, the owner-approved lock order, and the DEC-08 shared-profile limitation. It does not approve executable schema/DDL/migrations, gate procedures, a real IRA product/deployment or signing-key custody, backup/WAL/restore tooling, isolated environments, numeric retention/RTO/RPO values, or any test result. All proposed tests remain unexecuted; no ADR status is changed and no finding is marked VERIFIED or ACCEPTED_RISK. Remaining blockers are in [08_M1.5_REMAINING_BLOCKERS.md](../implementation/m1.5/08_M1.5_REMAINING_BLOCKERS.md).

### Automatic credential rotation contract proposal — owner-approved as architectural direction (2026-12-28)

The M1.2 automatic credential rotation gap is documented as a complete **logical contract** in [M1.5 Automatic Credential Rotation Contract](../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) with [Automatic Rotation Failure Matrix](../implementation/m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). It proposes application-level interval/bounds/override/due-clock policy, independent replacement issuance under the unchanged M1.1 bearer/HMAC profile, persisted `created`/activation lifecycle behavior, finite configurable grace vs zero-overlap semantics, replacement relationships/idempotency profile `"udas-rotation-v1"`, logical persistence constraints, six-stage IRA integration (including new event types `credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule`), one-time secure delivery with no token storage/re-retrieval, and emergency compromise/no-grace/key-retirement/outage handling.

**Owner-approved as architectural direction for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md).** Controls are not implemented, verified, accepted-risk, or Gate E authorized. All deployment numeric/delivery/retention/worker/alert values remain owner/deployment selections. ADR-021 remains Proposed; no source, tests, SQL/schema/migration, infrastructure, finding verdict, ADR status, or execution evidence is changed by this approval, and all proposed tests remain `PROPOSED — NOT EXECUTED` (executed tests: 0). The M1.5 baseline schema freeze (`docs/implementation/m1.5/schema/00`–`90`) includes the rotation model from this contract.

### Consolidated DEC-10–DEC-17 decision resolution — owner-approved as architectural direction (2026-12-28)

The final consolidated architecture-decision pass is recorded in [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md). It provides explicit recommendations for DEC-10–DEC-15 and DEC-17, retains the already owner-approved DEC-16 direction and finalized logical contracts, distinguishes architectural decisions from deployment-specific configuration, and defines implementation consequences and proposed validation. **DEC-10–DEC-15, DEC-17, and automatic credential rotation are owner-approved as architectural directions for schema inclusion only (2026-12-28) per [25_OWNER_DECISION_APPROVAL_RECORD.md](../implementation/m1.5/25_OWNER_DECISION_APPROVAL_RECORD.md).** Controls are not implemented, verified, accepted-risk, or Gate E authorized. DEC-16 requires no new direction approval. All recommendations remain separate from executable schema implementation, provider/recovery deployment, numeric production targets, tests, ADR status, and Gate E/implementation authorization.
