# 09 — Findings Register

Evidence is repository documentation unless explicitly identified as official provider documentation. No runtime control or acceptance test was executed. “Owner approval required” refers to architectural risk/choice approval, not implementation approval.

## V2-THREAT-01 — Critical — Documented Level 2 residual limitation

- **Affected documents/sections:** `UDAS_ARCHITECTURE_SPECIFICATION_V2.md` §§5.1–5.3, 13, 26; `16_THREAT_MODEL.md` §1; `UDAS_OWNER_DECISION_REGISTER_V2.md` DEC-08.
- **Exact problem:** A shared compromised application runtime can call authorized Vault HMAC operations, access/mutate PostgreSQL through its runtime role, and forge verification responses. Custom-GUC RLS can be spoofed, so shared DB does not isolate tenants from arbitrary SQL under that role.
- **Attack/failure scenario:** Runtime compromise reads submitted tokens, mints acceptable MACs, or changes tenant context/rows and reports authentication success or accesses another tenant.
- **Why insufficient:** The limitation is accurately stated, but “multi-tenant” and Level 2 do not imply tenant integrity under compromise. No independent per-tenant trust boundary is selected, and the residual risk is not shown as accepted by the owner.
- **Recommended correction:** Retain the limitation explicitly. Owner must choose between accepting that Level 2 consequence for shared deployment or requiring separate UDAS deployment/database/credential boundary per tenant trust domain. Do not describe RLS as a control against arbitrary compromised-role SQL.
- **Required acceptance test:** AT-21 controlled KMS-oracle/response-forgery demonstration; AT-12 GUC spoof demonstration; if stronger isolation is chosen, cross-tenant compromise test at the selected boundary.
- **Owner approval required:** Yes, for residual-risk acceptance or stronger deployment requirement.
- **Evidence:** v2 §§5.3/13 expressly acknowledge arbitrary SQL and KMS oracle; AT-12 notes spoofing; no selected stronger isolation or implementation evidence.

## V2-VAULT-01 — Withdrawn false positive — Threshold concern corrected after provider-documentation check

- **Affected documents/sections:** v2 §11.2 and §11.3.
- **Exact problem:** None established. Initial reading treated Vault's minimum generation threshold as if it also barred old-version verification.
- **Attack/failure scenario:** Not applicable; this is a withdrawn false positive, retained to make the audit correction traceable.
- **Why insufficient:** Not a defect after checking the current official API documentation.
- **Recommended correction:** No documentation correction required for this claim. Preserve explicit provider conformance testing for the pinned Vault release.
- **Required acceptance test:** AT-05 must still demonstrate old-version verification and active-version issuance with actual selected Vault configuration.
- **Owner approval required:** No for the finding correction; provider profile approval remains separately required under V2-VAULT-02.
- **Evidence:** Current [Transit API key configuration](https://developer.hashicorp.com/vault/api-docs/secret/transit) defines `min_encryption_version` for HMAC generation and `min_decryption_version` as minimum HMAC version permitted for verification. This supports separate thresholds in principle; no UDAS Vault deployment was tested.

## V2-VAULT-02 — High — HMAC tag/provider-version mapping unproven

- **Affected documents/sections:** v2 §§11.1–11.2; `15_KEY_MANAGEMENT.md`; AT-04, AT-05, AT-18.
- **Exact problem:** UDAS says it stores a raw 32-byte MAC verifier while also requiring selection of exact Vault native key version. The specification notes potentially version-prefixed Vault HMAC strings but does not normative-define how the adapter parses a version, converts the HMAC tag, and supplies the version to verification for the pinned provider. The record schema must preserve the producing key version separately from tag bytes.
- **Attack/failure scenario:** Adapter strips or misreads prefix/version, uses latest key rather than credential's key, or stores provider text inconsistently; legitimate credentials fail or version confusion causes unintended acceptance/rejection.
- **Why insufficient:** Provider API docs and current response examples are not implementation evidence; a 32-byte MAC alone cannot identify which key version computed it.
- **Recommended correction:** Normatively define stored verifier fields (`algorithm`, exact 32 tag bytes, logical key-version UUID, provider key reference/native version) and adapter encoding/decoding rules; reject malformed/prefix-version mismatch. State whether verification passes `key_version` explicitly and what output fields attest the version.
- **Required acceptance test:** AT-04/05/18 round-trip every provider response form on a pinned Vault release; modify tag/version independently and assert rejection; inspect database bytes and provider request/response audit.
- **Owner approval required:** Yes, pinned provider profile and stored representation.
- **Evidence:** v2 §11.2 itself says HMAC examples differ and exact conversion must be tested; v2 §17 refers to `key_version_id`; no adapter or test evidence exists.

## V2-DB-01 — High — Expiry check can use pre-lock timestamp

- **Affected documents/sections:** v2 §17 SQL and linearization prose; `10_CREDENTIAL_LIFECYCLE.md` §2; `11_VERIFICATION_PIPELINE.md` §2.7; AT-09.
- **Exact problem:** `statement_timestamp()` is fixed at statement start. The UPDATE can block on a credential row lock after starting. If it starts before `expires_at`, waits until after expiry, and then rechecks the row, the timestamp expression remains the statement-start time and can pass. Yet successful verification is said to linearize at commit and expiry is described as checked in the final mutation.
- **Attack/failure scenario:** Hold the credential row lock across expiry; start verification just before expiry; release the lock after expiry. The waiter may increment use_count and commit a success after expiration.
- **Why insufficient:** The SQL's time predicate does not represent post-lock wall-clock time, so the declared timing guarantee is stronger than the expression ensures.
- **Recommended correction:** Define expiry semantics explicitly and ensure check occurs after obtaining the row lock using a current-time source in a controlled locked transaction (or a safely designed equivalent). Align commit/acceptance semantics; avoid pretending an instant-time check can be atomic with commit. Include clock source and tolerated timing boundary.
- **Required acceptance test:** Extend AT-09 with a row-lock barrier: update statement begins before expiry, blocks, resumes after expiry; assert denied and no count/event mutation. Repeat just-before/at/after boundaries.
- **Owner approval required:** Approval of the intended expiration boundary semantics; technical correction itself can be made within that decision.
- **Evidence:** v2 §17 uses `statement_timestamp()` in UPDATE and claims commit linearization; PostgreSQL defines it as statement start time. No race test ran.

## V2-DB-02 — High — Verification and key retirement race

- **Affected documents/sections:** v2 §§11.3, 16, 17; ADR-016/017; AT-05/06.
- **Exact problem:** MAC verification and key-state lookup occur before the credential consumption transaction. The shown UPDATE does not join or lock the key registry row. Retirement can commit between the precheck/Vault call and credential UPDATE, after which an in-flight verification may still commit even though Retired is specified to reject verification immediately.
- **Attack/failure scenario:** Verify request confirms key Active/Verify-only and obtains valid HMAC; administrator commits Retired; request then increments credential and returns success.
- **Why insufficient:** “Retirement immediate” has no defined linearization/serialization relationship to in-flight verifications. Checking only before an external RPC is subject to TOCTOU.
- **Recommended correction:** Define whether an operation authorized before retirement may complete. If no verification may commit after retirement, lock/recheck key registry state in the final short transaction (after Vault call, no RPC under lock), or use an epoch/fencing design whose final DB predicate rejects stale epochs. Commit retirement against the same serialization object.
- **Required acceptance test:** Add deterministic retirement-vs-verification race to AT-06: pause after Vault match, retire key, resume update; expected result matches approved semantics. Verify reverse order too.
- **Owner approval required:** Yes, immediate-retirement semantics and coordination choice.
- **Evidence:** v2 §16 puts Vault check before transaction; §17 SQL has no key-state predicate/lock; §11.3 calls retirement immediate. No test executed.

## V2-TENANT-01 — High — Shared runtime role does not isolate tenants under Level 2 compromise

- **Affected documents/sections:** v2 §§5.3/13/17; `14_MULTI_TENANCY.md`; ADR-005; DEC-08.
- **Exact problem:** Shared DB + app-controlled GUC RLS is defense against accidental omissions only, not arbitrary SQL under compromised runtime. This leaves cross-tenant data and mutation exposure within the explicitly assumed runtime compromise.
- **Attack/failure scenario:** Attacker runs SQL via compromised runtime role, sets tenant GUC to another tenant, and queries or modifies rows; RLS trusts spoofed context.
- **Why insufficient:** Requirement/feature term “multi-tenant isolation” may be read as stronger than provided. Current design intentionally does not meet isolation against the threat actor named by Level 2.
- **Recommended correction:** Obtain explicit owner acceptance of this residual risk for shared deployments, or mandate stronger trust boundaries for tenants requiring isolation. State exactly which isolation objective M1 promises.
- **Required acceptance test:** AT-12 documents successful GUC spoof under controlled compromised-role test; separate test validates any owner-selected per-tenant database/deployment boundary.
- **Owner approval required:** Yes.
- **Evidence:** v2 §13 explicitly says GUC spoofable and offers separate DB/deployment as optional; no owner acceptance evidence.

## V2-REC-01 — High — Recovery ledger cannot yet prove revocation completeness

- **Affected documents/sections:** v2 §21; DEC-09/16; ADR-018; AT-19.
- **Exact problem:** Ledger is only a proposed direction. No selected store, transaction/ack protocol, contiguous high-watermark, anti-rollback proof, retention, RPO, or behavior for a PG commit whose asynchronous outbox event was not yet accepted by ledger is defined.
- **Attack/failure scenario:** Revocation commits in PostgreSQL, asynchronous export lags, database is lost/restored to a snapshot before revocation, and ledger has no acknowledged record. If the system cannot prove a gap, the credential may become valid again after startup.
- **Why insufficient:** “Fail closed on missing/gap” cannot detect an event that was never durably represented or whose expected sequence watermark was itself rolled back with the database. No completeness proof links restored DB point to independent ledger point.
- **Recommended correction:** Select independent ledger and define a commit acknowledgement/high-watermark strategy that makes recovery completeness measurable. Specify integrity/authentication, monotonicity, retention, outage behavior, RPO/RTO and deployment operator controls. If no proven completeness, remain in maintenance mode or invalidate affected scopes conservatively.
- **Required acceptance test:** AT-19 must simulate crash/loss at each boundary (PG commit before ledger ack, after ack, ledger unavailable, event gap, checkpoint rollback); prove no traffic resumes when completeness cannot be established.
- **Owner approval required:** Yes, infrastructure/RPO and availability trade-off.
- **Evidence:** v2 §21 explicitly leaves system/RPO open and export can be asynchronous; AT-19 is marked blocked.

## V2-RATE-01 — High — Expensive app authentication precedes coarse limiting

- **Affected documents/sections:** v2 §§16/19; `11_VERIFICATION_PIPELINE.md`; ADR-018; AT-16/18.
- **Exact problem:** Required order is application authentication then coarse app/source-IP rate limiting. App authentication likely requires DB lookup and a Vault HMAC operation. Before valid authentication, source-IP/ingress controls are not specified at the application boundary.
- **Attack/failure scenario:** Flood unauthenticated requests with guessed or known app key IDs/secrets, causing DB/Vault calls and memory/connection use before a limiter can reject them; cardinality of caller-controlled identifiers can exhaust storage.
- **Why insufficient:** App-scoped limits cannot protect the authentication operation that establishes the app identity. The rate-limit section does not define a pre-auth budget or edge failure semantics.
- **Recommended correction:** Put bounded socket-peer/ingress pre-auth limits before DB/Vault authentication, with fixed-size/TTL state and global capacity caps. After successful authentication, apply app/source-IP then public-ID controls. Define unauthenticated behavior when Redis/DB are unavailable and keep edge protection as a supplementary control.
- **Required acceptance test:** Extend AT-16 to demonstrate pre-auth requests are bounded before any DB/Vault call; include high-cardinality key IDs, missing/invalid credentials, store outages, and cardinality cap saturation.
- **Owner approval required:** Yes for quotas/capacity and ingress topology.
- **Evidence:** v2 §19 sequence starts `app auth → ... coarse limit`; v2 §16 same order; no pre-auth limiter or measurement evidence is specified.

## V2-DB-03 — Medium — Schema/RLS transaction artifacts remain requirements, not exact contract

- **Affected documents/sections:** v2 §§13/17; `12_DATABASE_ARCHITECTURE.md`; AT-12.
- **Exact problem:** Required constraints, composite tenant FKs, RLS coverage and roles are named, but exact DDL/policy predicates, cross-tenant key pairs, global key-row policies, and privileged-role grants are absent. The SQL is illustrative, not complete executable SQL; authenticated GUC setup is a placeholder.
- **Attack/failure scenario:** Different implementers choose different `WITH CHECK`/`USING` policies, omit a tenant from an FK, or permit broad role access, creating cross-tenant references or updates.
- **Why insufficient:** Testable prose is not a complete relational invariant set and cannot be checked against a migration/schema artifact.
- **Recommended correction:** Add normative schema contract table with exact tenant-qualified unique keys, composite FKs, RLS predicates for every listed table including global rows, role grants, and transaction-local context setter; explicitly identify it as DDL design pending implementation.
- **Required acceptance test:** AT-11/12 against exact deployed schema; direct SQL negative tests for every FK/RLS table and pooled connection reuse.
- **Owner approval required:** No for detailed technical specification; yes if it changes tenant model/roles.
- **Evidence:** v2 §17 lists constraints abstractly and table coverage but no exact schema; AT-12 cannot run against docs alone.

## V2-DB-04 — Medium — Audit failure-event durability is underspecified

- **Affected documents/sections:** v2 §20; `11_VERIFICATION_PIPELINE.md` §2.8; `12_DATABASE_ARCHITECTURE.md`; AT-15.
- **Exact problem:** Successful state mutations and outbox events are atomic. Failure events without mutation are “separate append-only inserts,” and may be sampled/rate-limited “only if policy says so,” but no policy, independent sink, or DB outage behavior defines which security failures are retained.
- **Attack/failure scenario:** An attacker causes repeated auth failures or provider/DB errors during an outage; audit evidence is sampled/dropped or cannot be persisted, undermining detection/incident reconstruction.
- **Why insufficient:** “Append-only” applies to database permissions but not against DB compromise; no definite mandatory event coverage or outage queue is specified.
- **Recommended correction:** Define event taxonomy, unsampled mandatory events, sampling only for explicitly low-value classes, caps/aggregation, outage buffer (if any) and its trust/overflow behavior, alerting, retention, and independently protected events. Do not claim unavailable-DB events are durable without another system.
- **Required acceptance test:** AT-15 inject audit insert/DB outage and rate-limit saturation; assert mandatory categories, alert, bounded storage, and declared loss behavior.
- **Owner approval required:** Yes for retention and loss/availability policy.
- **Evidence:** v2 §20 leaves sampling conditional; no selected sink/retention; AT-15 unrun.

## V2-IDEM-01 — Medium — Idempotency fingerprint and retention are open

- **Affected documents/sections:** v2 §17 issuance idempotency; `07_BEARER_ENGINE_SPECIFICATION.md`; AT-14; DEC-10.
- **Exact problem:** Unique key and same/different fingerprint behavior are specified, but canonical request fields/serialization, key format/maximum, fingerprint algorithm/keying, retention/reuse window, and cleanup behavior remain owner decisions.
- **Attack/failure scenario:** Equivalent JSON requests serialize differently and conflict, or a key is reused after retention and produces another credential where client expected permanent deduplication; attacker supplies huge/high-cardinality keys causing storage exhaustion.
- **Why insufficient:** Race-safe unique insert is not complete idempotency semantics without stable canonicalization and lifecycle. Reuse is a product/security choice with credential duplication implications.
- **Recommended correction:** Specify bounded key syntax/size, canonical field inclusion/exclusion, versioned fingerprint encoding, response behavior, retention floor, deletion/reuse semantics, and per-tenant storage quotas. Keep plaintext token out of DB and retries.
- **Required acceptance test:** AT-14 equivalent encodings/order/defaults, changed payload, key-size/cardinality attacks, retention boundary, crash at transaction points, and lost response.
- **Owner approval required:** Yes for retention and reuse behavior.
- **Evidence:** v2 §17 explicitly leaves fingerprint and retention owner decisions open; AT-14 doesn't exercise canonicalization/retention.

## V2-API-01 — Medium — Caller-asserted IP may influence policy authorization

- **Affected documents/sections:** `11_VERIFICATION_PIPELINE.md` step 6; v2 §§16/19; `13_API_SPECIFICATION.md`; AT-16.
- **Exact problem:** Legacy pipeline permits IP allowlist evaluation against a “documented app-asserted IP,” while v2 requires trusted socket/proxy source for rate-limit identity. No canonical trusted source is specified for IP policy enforcement.
- **Attack/failure scenario:** A relying application or caller submits a context IP inside an allowlist to satisfy a policy despite originating elsewhere.
- **Why insufficient:** Rate-limit trust rules do not automatically apply to authorization policy, and the old text explicitly admits caller assertion.
- **Recommended correction:** Remove caller-asserted IP as an authorization input. Use direct peer or validated trusted-proxy-derived address; if app supplies end-user IP, label it informational unless separately authenticated by a trusted protocol.
- **Required acceptance test:** AT-16 with forged body/header IP across policy allowlist and direct/proxy paths; only trusted source affects authorization.
- **Owner approval required:** No, unless the product requires a different trusted-client-IP protocol.
- **Evidence:** `11_VERIFICATION_PIPELINE.md` §2 step 6; v2 §19 has trusted source rules; no end-to-end IP-policy test specified.

## V2-ADMIN-01 — Medium — Administrator MFA and recovery protocol incomplete

- **Affected documents/sections:** v2 §7; `04_CONTROL_PLANE.md`; ADR-019; DEC-13; AT-22.
- **Exact problem:** Requirements name MFA, short-lived secure cookies, CSRF, RBAC, fresh MFA for privileged tasks, and either two-admin approval or host CLI as proposed recovery, but enrollment, factor options, session revocation, bootstrap, lost-factor identity proofing, emergency access, and audit custody are not defined.
- **Attack/failure scenario:** Account recovery or emergency path bypasses MFA and permits key retirement, bulk revocation, or policy relaxation.
- **Why insufficient:** Stating MFA is not enough to assess the recovery path that can override it. WebAuthn/TOTP defaults are proposed in decision docs, not owner-approved or specified end-to-end.
- **Recommended correction:** Select factor set and recovery model; define binding/rebinding, recovery quorum/custody, session and factor revocation, fresh-auth rules, emergency path constraints, and independent audit evidence.
- **Required acceptance test:** Add admin lifecycle tests: factor loss, recovery abuse, two-admin separation, emergency action, session/CSRF fixation, and fresh-MFA expiration for privileged operations.
- **Owner approval required:** Yes.
- **Evidence:** v2 §7 explicitly leaves recovery alternatives Proposed; ADR-019 says admin details open; AT-22 is startup configuration only.

## V2-OPS-01 — Medium — Release integrity policy is not objectively pass/fail

- **Affected documents/sections:** v2 §§22/24; `24_ACCEPTANCE_CRITERIA.md` AT-24; DEC-17.
- **Exact problem:** SBOM, scanning, signing, and provenance are requirements, but trusted signer identity, provenance verifier/format, vulnerability severity/time thresholds, exception authority/expiry, license policy, and artifact retention remain open.
- **Attack/failure scenario:** A release contains a vulnerability or is signed by an unintended identity yet pipeline declares success under undefined thresholds.
- **Why insufficient:** AT-24's positive and negative fixtures cannot have objective expected outcomes until policy and trust roots are pinned.
- **Recommended correction:** Define release policy values, signer trust roots and rotation, provenance predicate, exception process, audit and retention before implementation/release.
- **Required acceptance test:** AT-24 against signed clean and negative fixtures under the approved policy; verify the exact artifact digest and provenance identity.
- **Owner approval required:** Yes.
- **Evidence:** v2 §§22/23 and acceptance matrix mark policy pending; no CI artifacts exist.

## V2-CONS-01 — Low — Legacy terminology conflicts with v2

- **Affected documents/sections:** `11_VERIFICATION_PIPELINE.md` §2 steps 3 and 6; `15_KEY_MANAGEMENT.md`; v2 §§10/16/19; v1.1 audit/blocker records.
- **Exact problem:** Legacy docs say UTF-8 token validity despite v2 ASCII-only; permit app-asserted IP for policy checks; preserve a local-file-provider diagram and older “RLS enforced” framing; and retain older open questions for KMS backends and app-auth choices already directionally selected by the owner. `03_SYSTEM_ARCHITECTURE.md` shows `/v1/sessions` without marking it deferred and groups HKDF/AEAD in the core; the executive summary still labels the dossier v1.1. Historical key interface names and unresolved statements remain alongside v2 canonical text.
- **Attack/failure scenario:** Implementers use the older section as normative and accept Unicode or untrusted IP values, or implement inconsistent KeyProvider methods.
- **Why insufficient:** A “v2 canonical” statement at document level may not be noticed by readers and links are not inline at each conflicting section.
- **Recommended correction:** Mark old sections superseded with direct links or reconcile them; retain audit history but clearly label it non-normative. Mark session endpoints and HKDF/AEAD as future-only in all diagrams/documents. Add a normative document precedence rule and update dossier status references.
- **Required acceptance test:** Documentation consistency scan confirms no active normative statement conflicts; parser/IP behavior tests AT-02/16.
- **Owner approval required:** No.
- **Evidence:** Exact legacy phrases in `11_VERIFICATION_PIPELINE.md`; `19_DEPLOYMENT_ARCHITECTURE.md` still diagrams a local file provider and “RLS Enforced”; `26_OPEN_QUESTIONS.md` items 1 and 3 retain generic KMS/mTLS confirmation questions; `03_SYSTEM_ARCHITECTURE.md` depicts sessions and future crypto primitives without scope labels; completion report acknowledges older supporting text may remain.

## V2-TEST-01 — Low — Test applicability exceeds M1 scope

- **Affected documents/sections:** `24_ACCEPTANCE_CRITERIA.md` AT-01/04; `18_TESTING_STRATEGY.md`; v2 §§9.5–9.6/23.
- **Exact problem:** AT-01 asks for rejection-sampling vectors though M1 secrets are raw bytes encoded in Base64url; AT-04 requests RFC 5869 vectors despite HKDF being future Mode B and not M1 default.
- **Attack/failure scenario:** This is not a direct exploit; it can block M1 on irrelevant future behavior or encourage unnecessary implementation of derivation/character sampling.
- **Why insufficient:** Test scope is not tagged M1 versus future profile and conflicts with feature deferral.
- **Recommended correction:** Make AT-01 raw-byte CSPRNG length/API construction only; move rejection sampling to future constrained-alphabet profile. Make RFC 5869 checks conditional on future Mode B and exclude from M1 pass criteria.
- **Required acceptance test:** Test-plan review confirms only M1 applicable tests block M1 and future tests are gated on feature activation.
- **Owner approval required:** No.
- **Evidence:** v2 §9.5 says constrained alphabet is future; §9.6 says Mode B is not M1 default; AT-01/04 have broad checks.

## Finding totals

Critical: 1. High: 6. Medium: 6. Low: 2. Informational: 0. One false positive (V2-VAULT-01) was withdrawn after checking current official provider documentation. Severity denotes potential impact in the stated deployment; it is not a finding that a live system was exploited.
