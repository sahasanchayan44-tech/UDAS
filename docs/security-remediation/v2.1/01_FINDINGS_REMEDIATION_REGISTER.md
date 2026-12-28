# UDAS v2.1 Findings Remediation Register

> **DEC-08 status note (2026-12-26):** The owner selected the DEC-08 shared/isolated profile direction on 2026-12-25, and the logical database security contract is finalized in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed validation tests in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). The remediation statuses below are retained as an unclosed v2.1 snapshot; no item is VERIFIED or ACCEPTED_RISK and executable DDL/infrastructure/evidence remain open.
>
> **DEC-09/16 recovery-contract note (2026-12-26):** The logical IRA event/pending-gate/six-stage protocol, failure matrix/proposed tests, and backup/WAL/restore/operational contract are finalized in [17_RECOVERY_DATABASE_CONTRACT.md](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19_BACKUP_WAL_RESTORE_CONTRACT.md](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). V2-REC-01 remains an unclosed finding: no real IRA deployment/custody, executable schema/gate procedures, backup/restore tooling/environment, or test execution exists. No item is VERIFIED or ACCEPTED_RISK.

Source of original statements and severity: [Independent Architecture Security Audit v2.0](../audits/v2/09_FINDINGS_REGISTER.md). Status is remediation maturity only. **No item is VERIFIED or ACCEPTED_RISK.**

## V2-THREAT-01 — Critical — OWNER_DECISION_REQUIRED

- **Original:** Full app-runtime compromise can use Vault as an oracle, mutate PostgreSQL under runtime privileges, and forge responses; no authentication integrity during compromise.
- **Root cause:** The runtime is the trusted authorization and DB principal and is authorized to invoke cryptographic operations.
- **Scenario:** Compromised process verifies arbitrary credential material or reports forged auth, and crosses shared tenant data using arbitrary SQL/GUC changes.
- **Proposed correction:** Define deployment isolation tiers in [02](02_THREAT_MODEL_AND_TENANT_ISOLATION.md). State that no shared-runtime design protects auth integrity during runtime compromise. Make shared tenant compromise risk an explicit owner-approved deployment trade-off.
- **Consequences:** Strong tenant separation raises operational cost; separate processes alone do not prevent SQL/runtime cross-tenant access if they share DB roles/credentials.
- **Dependencies:** V2-TENANT-01, V2-VAULT-02, V2-REC-01.
- **Owner decision:** Required: acceptable shared-deployment residual risk and tenant isolation tier.
- **Security acceptance:** M1 docs make no Level 2 integrity/isolation claim beyond actual boundary; chosen tier and residual risks are explicit.
- **Tests/evidence:** AT-12/21 plus tenant-boundary tests for selected tier; threat-model review, identity/DB privilege evidence. No current evidence.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-VAULT-02 — High — PROPOSED

- **Original:** Vault HMAC tag/version mapping and adapter semantics unproven.
- **Root cause:** Provider-native result strings include version semantics, while UDAS database contract speaks of 32-byte tags and logical/native IDs; no pinned build/profile exists.
- **Scenario:** Adapter strips version metadata, verifies against wrong version, parses output inconsistently, or leaks/exposes unexpected provider text as a credential verifier.
- **Proposed correction:** [03](03_VAULT_CONFORMANCE_PROFILE.md) defines canonical DB fields, exact intended API request shapes, strict parse behavior and an evidence checklist. Unknown response forms fail startup/conformance.
- **Consequences:** Provider dependency and release pinning; potential adapter-specific constraints. Do not assume every provider supports same semantics.
- **Dependencies:** Key lifecycle/retirement (V2-DB-02), recovery (V2-REC-01), DEC-05/06/07.
- **Owner decision:** DEC-04 key-scope hierarchy is selected in the M1.5 DEC-04 record. DEC-05/06/07 provider, Vault-side operation mode, and PostgreSQL registry-authority/lifecycle/epoch directions were selected 2026-12-26 in [M1.5 docs 11–13](../../implementation/m1.5/14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md); pinned Vault release/profile and conformance evidence remain required before acceptance.
- **Security acceptance:** A stored verifier binds to exactly one immutable UDAS key-version ID and Vault native version; malformed or mismatched output fails closed.
- **Tests/evidence:** AT-04/05/06/18 on pinned real Vault, request/response fixtures, ACL denial cases, generated and verified tags, metadata mapping, logs redacted. No current evidence.
- **Status:** PROPOSED.

## V2-DB-01 — High — PROPOSED

- **Original:** `statement_timestamp()` is statement-start time and can predate expiry while an UPDATE waits on a row lock.
- **Root cause:** Expiry predicate and success linearization use different time points.
- **Scenario:** Verification statement starts before expiry, blocks behind row lock, resumes/commits after expiry, and may still pass.
- **Proposed correction:** [04](04_DATABASE_CONCURRENCY_SPEC.md) uses an explicit row lock followed by a current-time (`clock_timestamp()`) check after lock acquisition, then state mutation/audit/outbox commit. Success point is that guarded mutation's commit; expiry decision point is post-lock check. A commit can physically finish just after expiry if check occurred before it; this boundary is explicit, not hidden.
- **Consequences:** A short transaction/lock may extend past expiry after acceptance check; transaction timeout and no success before commit remain required.
- **Dependencies:** Revocation/suspension and key retirement serialization V2-DB-02.
- **Owner decision:** Required to accept post-lock authorization instant rather than demand wall-clock-before-commit.
- **Security acceptance:** Any lock released after expiry causes denial; a lock released before expiry can proceed if current-time check is still strictly before expiry.
- **Tests/evidence:** AT-09 deterministic blocked statement schedule before/at/after expiry, plus real PostgreSQL trace. Not run.
- **Status:** PROPOSED.

## V2-DB-02 — High — OWNER_DECISION_REQUIRED

- **Original:** Key retirement can commit after a pre-transaction MAC check and before credential use commit.
- **Root cause:** Vault verification occurs outside transaction; key state is not fenced in final SQL.
- **Scenario:** Valid MAC under Active key, admin retires key, verification later consumes credential and returns success.
- **Proposed correction:** [04](04_DATABASE_CONCURRENCY_SPEC.md) locks credential and registry key row in fixed order, rechecks logical state and key epoch before mutation. Retirement takes the same registry row lock; its commit is ordered with verification. No external provider call under locks.
- **Consequences:** Key-row serialization can add contention; retirement waits for accepted transactions or wins before them. Emergency operation may need targeted invalidation and restore record.
- **Dependencies:** Vault mapping V2-VAULT-02, recovery V2-REC-01.
- **Owner decision:** Required: retirement effective at registry commit; already accepted verification may finish only if it holds the registry lock first.
- **Security acceptance:** No successful verification transaction commits after Retired state commits for that key version.
- **Tests/evidence:** Pause-after-Vault-match and race both lock orders; real PG transaction IDs and results; AT-06 extension. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-TENANT-01 — High — OWNER_DECISION_REQUIRED

- **Original:** Shared application runtime can spoof GUC and access other tenants via arbitrary SQL; RLS does not meet isolation against runtime compromise.
- **Root cause:** One runtime DB principal can set tenant context and query multiple tenants.
- **Scenario:** Attacker uses SQL execution through compromised runtime to select another tenant context or directly access cross-tenant rows.
- **Proposed correction:** [02](02_THREAT_MODEL_AND_TENANT_ISOLATION.md) compares tiers. Recommended default is separate deployment/runtime and DB role per tenant trust domain when runtime-compromise tenant isolation is a product security objective; RLS remains defense-in-depth within each domain.
- **Consequences:** Highest isolation tiers add infrastructure, onboarding and maintenance. Separate schemas under same role are not sufficient against arbitrary SQL.
- **Dependencies:** V2-THREAT-01, DEC-08, release/deployment profile.
- **Owner decision:** Required: select shared service with accepted residual risk or mandate per-tenant boundary.
- **Security acceptance:** Claims match selected isolation tier; no assertion that RLS prevents arbitrary SQL by compromised role.
- **Tests/evidence:** AT-11/12 and role/host-boundary tests matching chosen tier; no current evidence.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-REC-01 — High — OWNER_DECISION_REQUIRED

- **Original:** Async ledger lacks acknowledgement/completeness proof; restore could omit committed revocation.
- **Root cause:** Outbox and PG state can roll back together before event is durably outside that boundary.
- **Scenario:** Revoke commit, database loss, restore old snapshot; event not yet externally durable; credential becomes valid again.
- **Proposed correction:** [05](05_RECOVERY_LEDGER_ARCHITECTURE.md) compares three designs and proposes write-ahead acknowledged security intents, pending/revoking fail-closed state, contiguous authenticated checkpoints and restore gate. The current owner-approved logical protocol is finalized in [M1.5 Recovery Database Contract](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), with failure/proposed tests in [18](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) and backup/WAL/restore/operational contract in [19](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md); executable schema/deployment/tests remain open.
- **Consequences:** Revocation may be unavailable while ledger is unavailable; write-ahead may conservatively revoke when DB finalization fails. No zero-RPO claim for general database state.
- **Dependencies:** DB row lifecycle V2-DB-02; audit V2-DB-04; key lifecycle V2-VAULT-02.
- **Owner decision:** Required: ledger infrastructure, acknowledgement, RPO/RTO, availability/over-revocation trade-off.
- **Security acceptance:** Restore cannot resume until ledger completeness covering restore point is established and all events replayed; unavailable/gapped ledger means maintenance mode.
- **Tests/evidence:** Crash matrix AT-19 including each write/ack/commit boundary, anti-rollback checkpoint proof, DR drill. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-RATE-01 — High — OWNER_DECISION_REQUIRED

- **Original:** App authentication precedes coarse limiter, so unauthenticated requests can cause DB/Vault work.
- **Root cause:** App-specific dimensions are applied before a cheap pre-auth budget exists.
- **Scenario:** Flood valid/invalid key IDs to exhaust DB pools/Vault quotas and attacker-controlled limiter buckets.
- **Proposed correction:** [06](06_RATE_LIMITING_AND_IP_TRUST.md): ingress + global pre-auth limits before parse/DB/Vault, then app, tenant, and credential limits. Fixed cardinality/TTL caps.
- **Consequences:** False positives under shared NAT/global limit; ingress and UDAS limits must coordinate. Fail-closed storage outage reduces availability.
- **Dependencies:** V2-API-01, trusted proxy, DEC-11/12.
- **Owner decision:** Required: numerical budgets, token bucket parameters, capacity and ingress profile.
- **Security acceptance:** No attacker-controlled request can trigger unbounded backend/provider operations or unbounded bucket creation.
- **Tests/evidence:** AT-16 extended with call counters, volume/high-cardinality tests, store outages and proxy-chain cases. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-DB-03 — Medium — PROPOSED

- **Original:** Exact constraints, RLS policies, composite keys and role grants were not specified.
- **Root cause:** Abstract invariants were not mapped to key pairs/table-level contracts.
- **Scenario:** Implementer omits tenant from one FK/policy, enabling cross-tenant relation or write.
- **Proposed correction:** [07](07_SCHEMA_AND_RLS_CONTRACT.md) lists table keys, FK tuples, exact RLS predicate shape and role separation; snippets are architecture examples, not migrations.
- **Consequences:** Global key metadata requires explicit global scope handling; separate migration/restore identities.
- **Dependencies:** Tenant model V2-TENANT-01.
- **Owner decision:** Required only for selected tenant deployment tier/global-key scope.
- **Security acceptance:** Every tenant-bearing relation has tenant-qualified relationship; runtime lacks ownership, BYPASSRLS, DDL and policy changes.
- **Tests/evidence:** Schema introspection and negative SQL tests AT-11/12 after implementation. Not run.
- **Status:** PROPOSED.

## V2-DB-04 — Medium — OWNER_DECISION_REQUIRED

- **Original:** Failure-event durability, mandatory classes, sampling, and outage behavior are open.
- **Root cause:** State-change outbox semantics do not define no-state-change failure telemetry.
- **Scenario:** Auth abuse occurs while DB/outbox unavailable or event volume causes silent drops.
- **Proposed correction:** [08](08_AUDIT_FAILURE_POLICY.md) classifies mandatory durable, aggregated, and droppable events; declares no durability when all stores are unavailable.
- **Consequences:** Durable failure events consume storage and can create DoS; aggregation and bounded queues may lose detail.
- **Dependencies:** V2-REC-01, V2-RATE-01, release/ops monitoring.
- **Owner decision:** Required: retention, event loss tolerance, independent monitor destination.
- **Security acceptance:** Every class has a deterministic persistence/loss/alert rule; no claim of durable recording under total store outage.
- **Tests/evidence:** AT-15 plus event flood, DB outage, queue saturation, redaction and retention checks. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-IDEM-01 — Medium — OWNER_DECISION_REQUIRED

- **Original:** Request canonicalization, key syntax/retention/reuse and resource bounds open.
- **Root cause:** Unique constraint was specified without a stable request byte protocol or lifecycle.
- **Scenario:** Equivalent requests conflict, key reuse yields duplicate issuance, or high-cardinality keys exhaust storage.
- **Proposed correction:** [09](09_IDEMPOTENCY_CONTRACT.md) fixes canonical field order/encoding and SHA-256 fingerprint profile, key syntax and transactional winner behavior; proposes retention but marks it owner-selectable.
- **Consequences:** Sensitive input never stored; expired records may permit new issuance only according to explicit key-reuse period.
- **Dependencies:** V2-DB-03 and audit V2-DB-04.
- **Owner decision:** Required: retention/reuse duration and storage quotas.
- **Security acceptance:** One committed credential per tenant/app/key during retention; no token plaintext/replay; changed fingerprint conflicts.
- **Tests/evidence:** AT-14 canonicalization equivalence, race, failpoints, expired key and resource limits. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-API-01 — Medium — PROPOSED

- **Original:** Legacy pipeline lets app-asserted IP affect IP policy.
- **Root cause:** Proxy/rate-limit trust and authorization source were not unified.
- **Scenario:** Caller puts an allowed IP in request context and passes policy from a different source.
- **Proposed correction:** [06](06_RATE_LIMITING_AND_IP_TRUST.md) uses one resolved trusted source for both throttling and IP authorization; ignores caller-provided values.
- **Consequences:** Deployments behind proxy must configure and secure exact hop/header behavior; otherwise use socket peer.
- **Dependencies:** V2-RATE-01, DEC-12/14.
- **Owner decision:** Required: header strategy and ingress CIDRs.
- **Security acceptance:** All IP security decisions derive only from trusted socket/proxy chain.
- **Tests/evidence:** Forge JSON/header IP; verify policy and limits use same result under direct and proxy paths. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-ADMIN-01 — Medium — OWNER_DECISION_REQUIRED

- **Original:** MFA/recovery/session protocol incomplete.
- **Root cause:** Requirements named controls without enrollment and recovery lifecycle.
- **Scenario:** Lost factor recovery bypasses MFA and enables privileged key/policy operations.
- **Proposed correction:** [10](10_ADMIN_AUTH_AND_RECOVERY.md) sets a concrete proposed admin protocol while isolating choices requiring owner approval.
- **Consequences:** WebAuthn-first setup and multi-admin recovery add onboarding/operator cost; emergency path is high-value.
- **Dependencies:** Audit V2-DB-04, API roles, deployment tenant model.
- **Owner decision:** Required: factors, recovery quorum/custody, host CLI option and role governance.
- **Security acceptance:** No email-only reset; privileged operations require recent step-up; recovery cannot silently remove MFA and is independently auditable.
- **Tests/evidence:** Enrollment, theft, revocation, CSRF, recovery quorum, emergency access and rate-limit suite. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-OPS-01 — Medium — OWNER_DECISION_REQUIRED

- **Original:** Release gates lack objective thresholds and trust roots.
- **Root cause:** SBOM/scanning/signing listed without enforcement policy.
- **Scenario:** Vulnerable or wrongly signed artifact passes under undefined threshold.
- **Proposed correction:** [11](11_RELEASE_SECURITY_POLICY.md) sets recommended defaults and separates owner-approved values.
- **Consequences:** Release blocks and signer custody add operational burden; false positives require bounded exceptions.
- **Dependencies:** Deployment and CI owner/governance.
- **Owner decision:** Required: license allowlist, signer roots/rotation, threshold/exception authority.
- **Security acceptance:** Artifact digest, SBOM, provenance and signer are verified at deployment; exceptions are expiring and auditable.
- **Tests/evidence:** AT-24 fixture matrix, reproducible verifier output, signed pipeline reports. Not run.
- **Status:** OWNER_DECISION_REQUIRED.

## V2-CONS-01 — Low — READY_FOR_REVIEW

- **Original:** Legacy docs contain stale token/IP/provider/RLS/M1 scope language.
- **Root cause:** No precedence rule or systematic version reconciliation.
- **Scenario:** Implementer follows old UTF-8/IP/local-provider/session directions over v2.
- **Proposed correction:** [12](12_DOCUMENTATION_AND_TEST_SCOPE.md) defines precedence and a list of exact corrections; deterministic edits made in this remediation are reported in final response.
- **Consequences:** Historical records preserved but explicitly non-normative.
- **Dependencies:** All other remediation decisions; updates cannot preempt owner choices.
- **Owner decision:** No for labeling and fully determined scope corrections; owner review still needed for proposals.
- **Security acceptance:** No current normative statement contradicts v2/remediation; M1/future clearly labeled.
- **Tests/evidence:** Automated link/text inventory and manual diagram/ADR review. Documentation check completed, no missing local links; not a security test.
- **Status:** READY_FOR_REVIEW.

## V2-TEST-01 — Low — READY_FOR_REVIEW

- **Original:** AT-01 rejection sampling and AT-04 RFC 5869 were M1 requirements despite raw-byte Base64url bearer secret and future-only Mode B.
- **Root cause:** Test matrix did not separate feature applicability.
- **Scenario:** M1 is blocked by an unselected future mode or implementation scope expands unintentionally.
- **Proposed correction:** [12](12_DOCUMENTATION_AND_TEST_SCOPE.md): M1 AT-01 checks CSPRNG API/byte length only; RFC 5869 is future-only until Mode B selected.
- **Consequences:** Future KDF profile needs its own test gate; no current test passes by documentation.
- **Dependencies:** DEC-06/Mode B future selection.
- **Owner decision:** No for scope correction; future Mode B approval remains separate.
- **Security acceptance:** M1 matrix contains only M1-required crypto behavior; future vector tests are clearly conditional.
- **Tests/evidence:** Review updated AT scope and future-mode labels. No implementation test.
- **Status:** READY_FOR_REVIEW.

## Status integrity

No finding is `VERIFIED`. No finding is `ACCEPTED_RISK`; no explicit owner acceptance was provided. `READY_FOR_REVIEW` means proposed documentation is internally available for review, not that the finding is resolved.
