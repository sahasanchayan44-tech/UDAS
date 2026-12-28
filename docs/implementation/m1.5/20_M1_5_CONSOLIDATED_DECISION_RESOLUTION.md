# UDAS M1.5 — Consolidated Decision Resolution (DEC-10–DEC-17)

**Date:** 2026-12-26 (original); **supersession note added 2026-12-28**  
**Status:** Final consolidated architecture-decision pass. **Documentation only.** This document makes explicit recommendations and approval boundaries; it does **not** approve any recommendation, executable DDL/schema/migration, real provider or recovery deployment, numeric production target, ADR status change, finding verdict, or implementation. No test was executed.

**Supersession note (2026-12-28):** DEC-10, DEC-11, DEC-12, DEC-13, DEC-14, DEC-15, and DEC-17 recommendations, and the automatic credential rotation contract (docs 21/22), are now **owner-approved as architectural directions for schema inclusion only** per [25_OWNER_DECISION_APPROVAL_RECORD.md](25_OWNER_DECISION_APPROVAL_RECORD.md). Controls are not implemented, verified, accepted-risk, or Gate E authorized. No ADR status, finding verdict, or Gate E authorization is changed. The baseline PostgreSQL schema freeze (`docs/implementation/m1.5/schema/00`–`90`) includes the approved rotation model and all closed event types.

**Normative bases retained:** [M1.5 Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md), [Recovery Decision Record](07_RECOVERY_DECISION_RECORD.md), [DEC-04 Key Scope](10_DEC04_KEY_SCOPE_DECISION.md), [DEC-05 Provider](11_DEC05_PROVIDER_DECISION.md), [DEC-06 Operation Mode](12_DEC06_OPERATION_MODE_DECISION.md), [DEC-07 Key Registry Authority](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md), [DEC-08 Database Security Contract](15_DEC08_DATABASE_SECURITY_CONTRACT.md), [Recovery Database Contract](17_RECOVERY_DATABASE_CONTRACT.md), [Recovery Protocol Failure Matrix](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [Backup/WAL/Restore Contract](19_BACKUP_WAL_RESTORE_CONTRACT.md). Historical v2.1/v2.2 text remains traceable; where it conflicts, the finalized M1.5 logical contracts and owner-approved lock order govern.

**Hard boundaries preserved:**

- DEC-04 through DEC-09/16 directions, logical contracts, and the approved global lock order are not reopened. No normative contradiction was found in this pass. **Later note (2026-12-27):** the M1.2 automatic credential rotation gap is now specified as a separate logical contract proposal in [21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md); it preserves this DEC-10 fingerprint/key/no-replay pattern with a distinct `"udas-rotation-v1"` profile and this DEC-15 Class-A/outbox/IRA separation for rotation transitions. Rotation recommendations remain **owner-pending and unimplemented**; no test/schema/implementation is added.
- DEC-16 direction and its logical contract are already owner-approved/finalized; only deployment values, tooling, environments, and executable design remain open.
- DEC-10, DEC-11, DEC-12, DEC-13, DEC-14, DEC-15, and DEC-17 recommendations below are **new recommendations requiring explicit owner approval** at their stated scope. They are not silently approved by being recorded here.
- The DEC-08 shared-profile Level 2 limitation remains: a compromised shared runtime/database identity can execute arbitrary SQL and is not contained by RLS. The IRA records runtime assertions faithfully but does not prove their truth. Vault-side Mode A does not prevent an authorized compromised runtime from invoking allowed HMAC operations or forging responses.
- Ordinary PostgreSQL audit/outbox is not the IRA and cannot authorize restore. No acknowledged critical event may be lost during a supported recovery procedure; this is not a zero-RPO claim for all PostgreSQL data.
- All proposed validation tests, including the 16 recovery tests in [18](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) and all AT/AUTH tests, remain `PROPOSED — NOT EXECUTED`. Total executed tests remain **0**.
- No application source, tests, schema/DDL, migrations, infrastructure, ADR status, or finding status was changed by this document.

## 1. Decision status and approval model

| Decision | Existing status before this pass | Resolution recorded here | Owner action required |
|---|---|---|---|
| DEC-10 | Proposed; no owner selection | Explicit recommended idempotency/fingerprint/gate-integrated profile, retention/reuse policy, and failure behavior | **Yes** — approve recommended architecture and retention/reuse policy; select numeric quotas as deployment config |
| DEC-11 | Proposed; no owner selection | Explicit recommended layered token-bucket profile, dimensions, store/failure behavior, and startup/config rules | **Yes** — approve architecture/profile; approve deployment-specific numeric budgets and capacity limits |
| DEC-12 | Proposed; no owner selection | Explicit recommended socket-peer default and single-header trusted-proxy contract | **Yes** — select topology/header/trusted CIDRs/direct-ingress control; parser/rejection mechanics are architect-owned |
| DEC-13 | Proposed; no owner selection | Explicit recommended WebAuthn-only M1 factor baseline, session/step-up model, recovery quorum, and break-glass boundaries | **Yes** — approve factor/recovery/bootstrap/step-up/lifetimes/two-person actions and emergency policy |
| DEC-14 | Proposed; no owner selection | Explicit recommended deny-by-default role matrix, admin-origin/no-browser default, CORS and internal transport boundaries | **Yes** — approve business role assignment and deployment origin/internal profile; route inventory/authorization mechanics are architect-owned |
| DEC-15 | Proposed; no owner selection | Explicit recommended audit classes, transactional outbox, independent sink, sampling, capacity stop, poison/quarantine, and retention architecture | **Yes** — approve sink independence/type, retention policy, loss tolerance, sampling policy, and deployment capacity/SLO values |
| DEC-16 | Owner-approved direction; logical contracts finalized 2026-12-26 | Retained as approved; deployment values, tooling, environments, and tests remain open | **No new direction approval**; approve deployment-specific RTO/RPO/retention values and executable tooling/procedures separately |
| DEC-17 | Proposed; no owner selection | Explicit recommended scanning thresholds, SBOM/provenance/signing model, exception rules, license policy requirement, and retention | **Yes** — approve thresholds, license allowlist, signer/trust roots, provenance predicate, exception authority/period, and retention |

### 1.1 Distinguishing decision types

- **Previously approved owner decisions:** DEC-01/02 specific profiles, DEC-04 scope/purpose, DEC-05/06/07 selected directions, DEC-08 shared/isolated direction and limitation, DEC-09/16 recovery direction, and the global lock order.
- **New recommendations needing explicit owner approval:** DEC-10–DEC-15 and DEC-17 as summarized in §1 and detailed below.
- **Already-finalized logical contracts, not executable approvals:** DEC-08 logical security contract and DEC-09/16 logical recovery/gate/transition/failure/backup-restore contracts.
- **Deployment-specific configuration choices:** numeric rate budgets/capacity/pool sizes/timeouts; trusted proxy CIDRs and topology/header; admin RP/origins/session lifetimes/recovery delay numbers; API origin allowlist and internal TLS/network placement; audit sink product, retention periods, capacity watermarks/SLOs, sampling thresholds; Vault release/edition/build/mount/auth/ACL/HA/DR; PostgreSQL instance/version/topology; IRA product/deployment/HA/DR/signing-key custody; backup/WAL/restore tooling and numeric RTO/RPO/retention; release signer trust roots/tooling, license allowlist, retention periods, and deployment verifier.
- **Architect-owned mechanics (not owner deferrals):** exact canonical JSON serialization and test vectors, SQL constraints/indexes/rollback plan, lock/fence transaction mechanics, route inventory and object authorization implementation, proxy parser grammar once topology/header is selected, gate procedures, failure injection/oracles, and evidence format.

## 2. Cross-cutting implementation rules applied to every recommendation

1. **Global lock order is unchanged:** application authentication-state rows (if applicable) → key-registry rows sorted by immutable UUID → credential rows sorted by immutable UUID → idempotency rows sorted by scoped key → audit/outbox rows and local counters. Gates are checked/acquired with the corresponding target row in this order, not as an earlier arbitrary lock class. Vault, IRA, sleep/retry, and network calls occur outside PostgreSQL row locks. Key retirement never fans out to credential locks; credential-only operations never acquire key locks.
2. **Critical transitions use the six-stage protocol** in [17](17_RECOVERY_DATABASE_CONTRACT.md) and [18](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md): S1 pending gate/event binding → S2 IRA intent receipt → S3 PostgreSQL state/outbox commit with `state_committed` evidence → S4 IRA commit-association receipt → S5 gate finalize → S6 report/disclose. No success or token disclosure before S5 commits. Timeouts are indeterminate; unresolved gates deny.
3. **DEC-10 atomicity is refined, not contradicted:** the single atomic credential/verifier/idempotency/audit/outbox commit is the S3 state transaction. The S1 gate binding and S5 finalization are separate short transactions required by the approved recovery protocol; no long transaction or row lock spans Vault or IRA calls.
4. **Ordinary audit differs from IRA:** critical events have both the transactional audit/outbox record and the IRA durable protocol record (using the same stable event identity where practical). Ordinary audit export is async at-least-once; it never authorizes restore or substitutes for IRA acknowledgements.
5. **No positive state cache and fail-closed dependencies:** final acceptance revalidates current locked key/credential/tenant/application/policy/gate state. Vault outage, PostgreSQL unavailability, IRA unavailability, malformed responses, missing configuration, or unverifiable authority state denies or remains pending as specified; no local fallback bypass.

---

## 3. DEC-10 — Race-safe issuance idempotency

### 3.1 Existing approved direction and unresolved points

The existing requirement is unique scoped idempotency keys, canonical request fingerprints, atomic credential/idempotency/audit/outbox commit, no secret replay, conflict on changed request, and no plaintext token storage (v2.1 §09; v2.2 §03/§09). The dossier explains the choice between one transaction, leased reservation, or no idempotency and recommends one transaction with unique key and pre-transaction Vault work. Unresolved points are: exact canonical fingerprint payload/version semantics; how the single transaction composes with the now-approved S1–S5 recovery gate protocol; pending-operation and lost-response API behavior; retention/tombstone/reuse period; per-key/per-tenant quotas and cleanup; and distinguishability between the API idempotency key, recovery `event_id`, operation binding, and credential identity.

### 3.2 Recommended resolution

1. **Key syntax and scope.** `Idempotency-Key` is exactly one canonical lowercase 36-character hyphenated UUID (`8-4-4-4-12` hex). Reject missing, duplicate, whitespace-padded, uppercase/noncanonical, malformed, or overlong values before PostgreSQL/Vault work. Scope is `(tenant_id, application_id, idempotency_key)` using the authenticated application context, never request body fields. The key is a deduplication handle, not authentication and not a secret.
2. **Canonical request fingerprint.** Build a normalized issuance object containing every issuance-affecting input after schema validation/default resolution: tenant UUID, application UUID, selected immutable policy-version UUID, secret length, expiry/TTL, single-use flag, finite/unlimited max-use state, requested scopes, subject reference, and any other response/credential-affecting field. Use explicit null/empty values per API schema. Exclude transport headers, request ID, and the idempotency key. Serialize with RFC 8785 JSON Canonicalization Scheme over UTF-8 with profile marker `"udas-issue-v1"`; UUIDs are lowercase canonical; integers are JSON safe-range integers with no floats; arrays with set semantics are validated, deduplicated, and sorted lexicographically by UTF-8 bytes; strings preserve exact accepted code points (any future UDAS Unicode normalization is a new fingerprint profile). Fingerprint is `SHA-256(UTF8(canonical_json))` as exactly 32 bytes. Persist profile/version and digest; never include token, secret, raw HMAC message, or app credential. Any profile change requires a new version and explicit coexistence behavior.
3. **Unique concurrency arbiter and gate composition.** A unique constraint on `(tenant_id, application_id, idempotency_key)` plus the S1 operation binding is the concurrency arbiter. In S1, the winning issuer creates the stable `event_id`, canonical event digest, pending gate/targets, and immutable operation/idempotency binding mapping the scoped key and fingerprint to that event/gate; this is in the same committed S1 gate transaction as required by [17](17_RECOVERY_DATABASE_CONTRACT.md). Candidate token/public ID/verifier HMAC work may occur outside all locks before or after S1; the candidate is discardable and not authorization. S3 is the **single atomic state transaction** that inserts the credential, verifier, idempotency completion/result references (non-secret credential/public IDs), audit, outbox, and `state_committed` gate evidence while revalidating current key/epoch/state/gates, credential predicates, and fingerprint. S5 finalizes the gate. S6 may return the plaintext token once. No plaintext token, Base64 secret, raw HMAC input, or recoverable token is ever stored or logged.
4. **Explicit same-key behavior.**
   - Same key + different fingerprint, at any phase: conflict (`409 idempotency_key_reused` or frozen API equivalent); no credential/state mutation and no new event.
   - Same key + same fingerprint while the original operation is pending/indeterminate/unresolved: return a non-success in-progress/indeterminate response (recommend `409 idempotency_in_progress` with non-secret operation status/retry guidance, exact code frozen in API contract); never return a token, never start a second event/transition, and reconcile by the original operation/event binding.
   - Same key + same fingerprint after completion: return a non-secret duplicate/lost-secret outcome (`409 idempotency_secret_unavailable` or equivalent) with the existing credential/public identifiers only; never re-disclose or reconstruct the token. Caller may revoke and issue with a new key if needed.
   - Same key after retention expiry and committed cleanup deletion: permitted reuse is a **new** issuance with a new event/credential; no old-key replay guarantee exists. Cleanup must not race an in-flight gate; delete only tombstones with terminal finalized/aborted state and no unresolved operation/gate, in bounded batches, with uniqueness applying after committed deletion.
5. **Retention/reuse recommendation.** Retain the idempotency binding/tombstone for at least **30 days after terminal completion** by default, then permit reuse only after expiry and committed cleanup. Thirty days is a recommendation, not an approved production value; permanent compact tombstones are the stricter alternative. Owner selects the retry horizon and reuse semantics. No key reuse is permitted during retention.
6. **Resource protection.** Enforce request-body size limit, maximum requests per key, total outstanding row/byte quota per tenant/application, index capacity, bounded cleanup batch/expiry index, and admission rejection (`429`/`503` or frozen API equivalent) on capacity exhaustion; never bypass dedup. Startup/deployment fails if mandatory limits are absent.
7. **Recovery/lost-response behavior.** Before S3 commit, failure/abort leaves no credential state; if a gate committed, it remains denied until resumed or durably aborted with IRA evidence. After S3 commit, no second transition or increment is applied; association/finalization reconciles by event ID. After S5, a lost response is resolved by completion lookup without re-minting or re-disclosing a token. PRT-02 and USE-01 behavior governs finite-use and lost-response checks.

### 3.3 Security implications and accepted limitations

- Database uniqueness plus gate serialization prevents duplicate committed credentials under concurrent calls; S3 revalidation prevents stale key/epoch issuance.
- A caller that loses the only token disclosure cannot retrieve it; this is intentional because no recoverable secret is stored. Availability is sacrificed to prevent secret replay.
- The idempotency key is correlatable metadata; do not log it unnecessarily or treat it as entropy/authentication.
- Fingerprint equality is a request-equivalence check, not proof of caller identity; authentication/authorization precedes lookup. Changed payload conflict prevents key-reuse substitution.
- Under DEC-08 shared-profile Level 2 compromise, arbitrary SQL can alter rows; under runtime compromise an authorized caller can submit false issuance assertions. The gate/IRA proves history consistency, not truthfulness.
- Pending/indeterminate operations can temporarily deny reuse/availability; no timeout auto-clears a gate.

### 3.4 Dependencies

- **PostgreSQL:** idempotency/operation binding schema, unique constraints, immutable fingerprint profile/digest, S1/S3/S5 gate integration, audit/outbox and cleanup indexes, quota/capacity enforcement.
- **Vault:** exact active key selection and HMAC candidate computed outside locks; final S3 fence rejects stale key/epoch/state; no Vault calls under lock; Vault outage blocks issuance.
- **IRA:** S1–S5 durable intent/association/finalization for `credential.issue`; unresolved gate blocks; lost response reconciles by event ID.
- **Deployment/config:** retention/reuse window, quotas, request-size limit, cleanup batch policy, API status codes/response schema. Requires DEC-08 schema/roles, DEC-15 audit/outbox, DEC-13/14 admin/API authorization for status/replay endpoints, and DEC-17 release process.

### 3.5 Exact implementation consequences

- Database table(s)/constraints for scoped idempotency with state and operation/event/gate linkage; immutable completed result references; no secret fields.
- Canonicalization module and frozen fingerprint test vectors; schema/profile version column; rejection of unsupported profile versions.
- API endpoint parsing/validation, conflict/in-progress/lost-secret responses, status lookup by same authenticated tenant/application membership only, quota rejection.
- Gate/event coordinator integration for issuance (S1/S3/S5/S6), cleanup/retention job with bounded locking and audit, monitoring for pending/indeterminate/cleanup/quotas.
- S3 transaction includes credential/verifier/idempotency/audit/outbox; S5 finalize before token report; no token in logs/errors/traces.

### 3.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: extend AT-14 and use PRT-02/GTE-01/USE-01 where applicable. Cases: canonical JSON equivalence and property/default normalization; sorted/deduplicated scopes; Unicode/profile-version behavior; duplicate/invalid/malformed idempotency headers; same-key/same-fingerprint concurrent N-way race with barriers around S1/S2/S3/S4/S5/S6; same key/different fingerprint conflict; rollback/failure at each insert/phase; lost response after S3 and after S5; token non-storage/non-replay scan across DB/logs/backups/traces; retention boundary/reuse; concurrent cleanup vs insert; quota/capacity exhaustion; Vault timeout/rotation race; IRA timeout/conflict; unresolved gate denial and restore replay idempotency; no Vault/IRA calls under PostgreSQL locks. Capture digest profile, request/response transcripts (redacted), row counts, gate/event IDs/receipts, lock traces, and scan evidence.

### 3.7 Approval boundary

Owner must explicitly approve the recommended unique-key/fingerprint/no-replay architecture, gate-integrated single S3 state commit, same-key response behavior, default retention/reuse policy (or another value), and quota/cleanup policy. Numeric quotas/request limits and retention duration are deployment configurable once policy is approved; canonical JSON mechanics, schema constraints, and test vectors are architect-owned implementation design requiring executable-schema approval later.

---

## 4. DEC-11 — Rate limiting and Redis failure behavior

### 4.1 Existing approved direction and unresolved points

The existing architecture requires pre-auth limits before app credential lookup/Vault, optional non-authoritative Redis, bounded PostgreSQL fallback with a dedicated pool/role, and fail-closed behavior when stores are unavailable (v2.1 §06; v2.2 §04). Unresolved points are exact algorithm/profile, dimensions and ordering, numeric quotas/capacities/timeouts, Redis/PG fallback admission/circuit-breaker rules, bucket cleanup/cardinality caps, and how limiter persistence stays isolated from authoritative tenant data and DEC-08 roles.

### 4.2 Recommended resolution

1. **Algorithm and pipeline.** Use token buckets (with exact refill/atomicity math frozen in the blueprint) at ordered stages: (1) ingress connection/request/body/TLS ceilings; (2) process/instance emergency limiter with fixed memory/cardinality/TTL, keyed only by bounded source/route class, never caller-selected app/public ID; (3) optional Redis global pre-auth limiter before app credential lookup/Vault; (4) optional dedicated PostgreSQL fallback only through fixed-cost functions and a dedicated limiter pool/role; (5) application credential authentication; (6) authenticated tenant/application budgets plus token-parse/public-ID/credential budgets. Pre-auth stages must reject before any application table lookup, tenant lookup, Vault call, idempotency lookup, or app-policy query.
2. **Dimensions and order.** Pre-auth: bounded global/instance and trusted-source/route-class buckets; after authentication: `(application_id, trusted_client_ip)` and application-wide quota; after bounded token parse: tenant-wide and `(tenant_id, public_id)`/credential quota. Random app/public IDs must not allocate unbounded persistent buckets; use fixed cardinality/TTL or bounded hashed bucket maps. Never key on caller body/context IP.
3. **Storage and isolation.** Redis is optional, non-authoritative, untrusted storage with fixed key schema, TTL, max bucket count, and atomic bounded update. PostgreSQL fallback uses a dedicated connection pool and dedicated locked-down role/schema/functions, separate from authoritative transaction pools, with fixed per-instance maxima, queue/statement/connect timeouts, reserved pool capacity, circuit breaker (open/half-open thresholds/recovery interval), and bounded batch/cleanup size. The role cannot read/write credentials, keys, tenants, applications, idempotency, gate, audit/outbox, or other application tables. Startup fails if required limiter config/pool/role/capacity is absent or invalid.
4. **Failure behavior.** Redis unavailable → use PostgreSQL fallback only when breaker is closed and dedicated capacity is reserved; otherwise apply ingress/emergency budget and reject excess (`429`/`503` per frozen API contract) without calling app auth. PostgreSQL saturated/unavailable/atomic update fails → breaker opens, no retries/amplification, emergency/ingress ceilings apply, excess rejects; no app DB/Vault call for rejected requests. Redis+PG unavailable → ingress/emergency ceilings only and fail closed. Store full/cardinality exceeded/TTL cleanup unable to keep bound → reject/alert; never silently disable or create unbounded rows. If Redis is absent by configuration, use PG; if PG fallback unavailable, reject; never bypass.
5. **Recovery and observability.** Half-open probes with gradual admission; no replay of queued limiter increments; counters are advisory abuse controls, not authorization truth or recovery events. Emit bounded operational/security telemetry for breaker trips/trips/overload; never unbounded caller-supplied labels or secrets. Keep `limiter_store_ops`, `auth_lookup_ops`, and `vault_ops` counters distinct.
6. **Numeric configuration rule.** Do not hardcode thresholds here. Owner/deployer must freeze request rates, burst sizes, refill, pool slots, query deadline, bucket cardinality, breaker thresholds, and emergency budgets for a test/deployment profile before validation; missing values fail startup.

### 4.3 Security implications and accepted limitations

- Pre-auth gating protects Vault/DB/auth capacity from obvious abuse, but ingress/network ceilings remain necessary against distributed volumetric attacks; UDAS cannot protect against upstream link saturation.
- Redis compromise/eviction or non-atomic/clock issues can distort budgets; it is non-authoritative. PostgreSQL fallback consumes bounded DB capacity and can intentionally deny legitimate traffic under saturation; that is fail-closed, not availability loss hidden as bypass.
- Shared NAT/source IPs create collateral throttling; multiple instances/local emergency limiters are not globally exact. Rate limits do not replace authentication/authorization, finite-use atomicity, or audit.
- A compromised shared runtime can bypass or alter in-app limits under DEC-08 Level 2; limiter counters never grant permission. PostgreSQL authorization/state validation still decides credential success.
- No IRA event is created for ordinary limiter rejects; limiter trip telemetry is ordinary bounded audit/ops evidence, not critical-state recovery proof.

### 4.4 Dependencies

- **PostgreSQL:** dedicated pool/role/schema/functions/bucket table or function-owned counters, TTL cleanup indexes, startup config, role/grant tests, capacity metrics; must integrate with DEC-08 identity/catalog rules and not expose tenant data.
- **Vault:** no Vault call before pre-auth pass; limiter protects Vault capacity; Vault outage/error telemetry is separate.
- **IRA:** not on the limiter path; rate limiting must not require IRA. Rejected requests cause no critical transition.
- **Deployment/config:** Redis optional deployment/topology, ingress/emergency/LB controls, numeric budgets, circuit-breaker/timeout settings; depends on DEC-12 trusted IP and DEC-14 API/auth ordering. Requires DEC-15 for bounded audit/ops events.

### 4.5 Exact implementation consequences

- Config schema and startup validation for direct/Redis/PG fallback modes, all numeric caps/timeouts, required admission values; fail-closed default.
- Dedicated limiter DB role/pool/functions and fixed-order admission pipeline; no shared app transaction pool; no raw caller-controlled keys/metric labels.
- Redis atomic bounded update scripts plus local fixed-memory emergency limiter; circuit breaker state/metrics; `429/503` mapping; no stacked retry loops.
- Fixed-window/bucket cleanup and capacity alarms; metrics distinguishing limiter ops/auth lookups/Vault ops; tests can assert zero downstream calls on rejection.
- No changes to existing bearer/auth semantics or Vault KeyProvider contract; rate limits apply before and after authentication in the specified order.

### 4.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: extend AT-16/AT-17 and v2.2 §04 cases. Freeze test profile values and verify: per-stage counters and zero credential/Vault/tenant/idempotency lookups on rejected pre-auth requests; malformed/oversized bodies and connections rejected at ingress; high-cardinality random app/public IDs and forged headers do not expand buckets; Redis-only outage triggers bounded PG fallback; PG saturation/pool exhaustion/query timeout opens breaker with no retry storm; both stores unavailable fails closed with emergency/ingress limits; bucket-full/capacity/TTL cleanup behavior; concurrent atomic refill/update correctness; startup fails with missing/partial config; limiter role/function cannot read application tables or cross tenant data; policy authorization and rate limiting use the same resolved trusted IP (with DEC-12); no secret/raw token in metrics/logs. Evidence: config digest, request/response and pool/limiter counters, DB call traces, fault injection logs, metrics/alerts, role/catalog checks.

### 4.7 Approval boundary

Owner must approve the recommended ordered token-bucket architecture, dimensions, storage/failure rules, and dedicated PG fallback posture. Deployment-specific numeric rates/bursts/pool sizes/timeouts/breaker thresholds and optional Redis topology are owner/deployer config frozen before tests and deployment. Parser/algorithm/SQL details and test barriers are architect-owned; executable schema/role functions require later approval.

---

## 5. DEC-12 — Trusted proxy and client-IP handling

### 5.1 Existing approved direction and unresolved points

The existing requirement is one derived client IP for both limiting and IP-policy authorization, defaulting to socket peer; proxy mode only with explicit trusted CIDRs, one configured header strategy, ingress overwrite/stripping of caller copies, direct-ingress blocking, bounded parsing, and rejection of malformed/ambiguous chains (v2.1 §06; v2.2 §04). Unresolved points are actual deployment topology (direct vs proxy), selected header grammar, trusted CIDR list, maximum chain bytes/hops, IPv4/IPv6/port/obfuscation rules for the chosen grammar, duplicate header handling, and how startup/network controls enforce direct-ingress blocking.

### 5.2 Recommended resolution

1. **Default is direct socket peer.** Unless an explicit proxy profile is configured and deployed, ignore all forwarding headers and caller body/context IP fields; the direct TCP socket peer is the sole source identity.
2. **Recommended proxy mode profile.** If an ingress proxy is mandatory, recommend a single trusted ingress boundary that overwrites (not appends to) one selected standard header — **recommended `Forwarded` (RFC 7239) with a strict minimal `for=` grammar** — and strips all caller-supplied forwarding headers. If the deployment's ingress can only emit `X-Forwarded-For`, that is a deployment-specific alternative only with equivalently strict parsing and tests; never accept or mix both grammars. Configure explicit non-empty trusted proxy CIDRs, hop direction, maximum chain length/bytes, and allowed IPv4/IPv6 canonicalization. Network/firewall policy must prevent direct application ingress bypass; direct path must be tested.
3. **Parsing algorithm.** If socket peer is not in trusted CIDRs, use socket peer and ignore forwarding data (never use caller header/body IP). If socket peer is trusted, require exactly one configured header field instance (or exact grammar-defined canonical representation) and parse from nearest trusted hop right-to-left, skipping configured trusted proxy addresses; select the first untrusted syntactically valid IP literal. Empty/all-trusted chain, malformed/obfuscated/quoted/invalid syntax, ports/unexpected params, non-IP tokens, duplicate/ambiguous headers, overlong chains/bytes, or header/chain mismatch are rejected before auth/DB/Vault; never guess or fall back to caller data. Only normalized canonical IP (including IPv4-mapped IPv6 policy) is used as `trusted_client_ip`.
4. **One resolver for all uses.** Rate-limit keys and IP-based policy authorization must call the same resolver/function and use the exact same derived value. `context.client_ip`/body IP is never authorization or limiter identity; if retained as telemetry, mark untrusted and redact/bound.
5. **Startup/config enforcement.** Partial proxy config (CIDRs without header/mode, header without CIDRs, invalid CIDR syntax, zero trusted proxies in proxy mode, mixed headers, invalid chain limits) fails startup. Config change is controlled and audited; no silent runtime fallback to trusting headers. Logs/metrics must not explode with raw attacker header cardinality.

### 5.3 Security implications and accepted limitations

- Forwarding headers are attacker-controlled unless ingress stripping/overwrite and direct-ingress blocking are actually verified; network policy is part of the security control, not optional documentation.
- A compromised/misconfigured trusted proxy or ingress can spoof source identity and bypass IP policy/limits; the proxy is inside the trust boundary for source IP.
- NAT/proxy aggregation causes shared rate buckets; IPv6 privacy addresses/address rotation can reduce IP-based abuse controls. IP limits are coarse, not identity/authentication.
- Rejecting malformed trusted-proxy chains can deny requests; this is preferred to guessing. Untrusted direct peers with malformed headers are ignored and governed by their socket peer; do not accidentally let such headers affect policy.
- Shared-profile Level 2 compromise can change code/config; no header contract contains a compromised runtime.

### 5.4 Dependencies

- **PostgreSQL:** no direct requirement except rejected pre-auth requests must make zero DB calls; trusted IP feeds DEC-11 limiter keys and policy predicates stored/checked in PG.
- **Vault/IRA:** no Vault/IRA call before trusted IP/limiter gate; no recovery event for parsing/limiter rejects.
- **Deployment:** ingress/LB header overwrite/stripping, network policy blocking direct app path, trusted CIDR inventory, header grammar selection and chain limits; depends on DEC-11 budgets and DEC-14 API/transport profile; impacts DEC-15 telemetry cardinality/redaction.

### 5.5 Exact implementation consequences

- Config model and startup validation for `direct` vs `proxy` mode, trusted CIDR list, selected header, chain limits, IPv4/IPv6 normalization policy, and canonical `trusted_client_ip` resolver shared by limiter/policy code.
- Network/ingress configuration templates and deployment verification for overwrite/stripping/direct-block; generated negative tests; no fallback mixing of `Forwarded` and `X-Forwarded-For`.
- Rejection paths before auth/DB/Vault, deterministic error mapping, bounded parsing allocations, no raw chain in unbounded logs/metrics.
- Policy/auth code must remove trust in caller body/context IP except explicitly non-security telemetry; tests inspect every use.

### 5.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: extend AT-16 and v2.1 §06 required tests. Cases: direct mode ignores `Forwarded`/`X-Forwarded-For`/body IP and uses socket peer; proxy mode with valid chain, trusted hops right-to-left selection, first untrusted hop, IPv4/IPv6/mapped forms, trusted/untrusted peer behavior; malformed/duplicate/multiple header instances, mixed grammars, quoted/obfuscated values, ports, empty/all-trusted/overlong chains, unexpected params rejected before auth; direct ingress bypass attempt fails at network/ingress boundary; startup rejects partial/invalid config; exact same resolved IP used by limiter and policy authorization; logs/metrics redaction/cardinality; zero DB/Vault calls for rejected/malformed requests. Evidence: ingress/network config, request/header corpus, resolver outputs, limiter/policy traces, call counters, startup-failure logs.

### 5.7 Approval boundary

Owner/deployer must approve topology (direct vs proxy), header/grammar contract, trusted CIDRs, direct-ingress network control, and chain limits; these are deployment-specific except the security algorithm (socket peer default, right-to-left trust walk, reject malformed, one resolver, no body IP) which is architect-owned normative behavior. Parser implementation and tests require approval in blueprint but not separate owner choice once profile is selected. `Forwarded` is recommended; selecting `X-Forwarded-For` requires explicit deployment profile approval.

---

## 6. DEC-13 — Administrator MFA, sessions, and recovery

### 6.1 Existing approved direction and unresolved points

Existing baseline requires admin authentication separate from application/bearer credentials, immutable admin identities/roles/tenant scope, MFA/enrollment/step-up/CSRF/session controls, two-admin recovery or controlled host-level break-glass, no email-only reset, and independent audit (v2.1 §10; v2.2 §06/§10; recovery approvals in docs 06/19). Unresolved points are allowed factors, whether TOTP is in M1 scope, authenticator count per role, bootstrap custody/proofing, exact session/step-up lifetimes, which actions require fresh MFA/two-person approval, recovery delay/notification details, break-glass custody/command set, and interaction with DEC-16 restore approvals.

### 6.2 Recommended resolution

1. **M1 factor baseline.** Require **WebAuthn/passkey with user verification (UV)** for all platform and tenant administrators; require two enrolled WebAuthn authenticators for platform super-administrators (at least one WebAuthn credential for tenant admins, with a second recommended for recovery availability). Keep **TOTP/HOTP out of M1** consistent with Architecture Specification §24 deferral; do not enable TOTP or SMS/email OTP fallback unless the owner explicitly expands M1 scope and approves secure seed storage/recovery. No password-only admin access. Authenticator attestation/AAGUID acceptance policy and synced-passkey/counter policy are part of the frozen WebAuthn profile.
2. **Identity and separation.** Admin identities have immutable UUID, tenant/platform scope, status, roles (platform admin, tenant admin, tenant auditor), and audit identity. They are not application credentials and never authenticate with UDAS-issued bearer tokens. Platform/tenant scopes and auditor read-only redaction are enforced server-side on every request. No external IdP is required.
3. **Bootstrap and enrollment/rebinding.** First platform administrator bootstrap is offline/operator-controlled, one-time, short-lived, identity-proofed/enrolled through WebAuthn UV, and disabled after first use; owner approves bootstrap custody/proofing procedure. Normal enrollment requires authorized invite, identity verification/proofing, WebAuthn UV ceremony, and audit. Factor replacement/rebinding of lost authenticator requires fresh step-up or approved normal recovery; atomically revoke old factor and all sessions and bind replacement; requester cannot self-approve recovery. No email-only reset.
4. **WebAuthn ceremony.** Challenges are unpredictable CSPRNG, one-use, short-lived, bound to origin, RP ID, ceremony type, and session; reject replay, origin/RP mismatch, user-handle mismatch, invalid signature, and unacceptable counter/authenticator policy. Store only public credential material/metadata and challenge state, no private keys. RP ID/HTTPS origin allowlist is explicit configuration.
5. **Sessions and CSRF.** On success rotate session identifier and issue opaque 32-byte CSPRNG session secret in `Secure; HttpOnly; SameSite=Strict` cookie; store only keyed verifier/hash of secret, identity, auth time/factor level, idle/absolute expiry, revocation state, CSRF binding. Recommended lifetimes: **15-minute idle, 8-hour absolute, 5-minute fresh step-up freshness** (owner must approve or set values). Check session status/expiry/admin status/role/tenant scope server-side every request; rotate session on privilege change; logout/factor replacement/admin disable/recovery revoke sessions. State-changing requests require synchronizer token or strict custom header tied to session plus Origin validation and SameSite; no bearer token accepted as admin session. CORS explicit and never authorization.
6. **Step-up and two-person actions.** Require fresh WebAuthn UV no older than the approved freshness window, explicit target/action confirmation, and audit for high-risk actions: key create/configure/rotate/retire (via privileged control path), admin recovery/factor replacement/role grant, policy relaxation/security-policy change, bulk/global destructive operations, credential restore, audit export, and idempotency status/replay/other actions marked `*` in the authorization matrix. Require two distinct authorized principals for platform-wide/destructive operations per matrix and recovery contract: platform-wide bulk revoke, key lifecycle/control-plane actions requiring operator dual approval, platform-wide audit export, restore/reopen approvals, and other owner-approved destructive global actions. Exact mapping must be frozen in the route/action matrix.
7. **Normal recovery.** Lost-factor recovery requires two distinct already-enrolled administrators in the same authorized scope; requester cannot approve own request; non-zero notification/delay window (exact duration owner/deployment policy) with audit/alert; revoke lost factor and all sessions; identity re-proofing and WebAuthn enrollment; record reason, approvers, timestamps, target. A tenant with no second admin cannot use email recovery; it must have a second admin provisioned or use approved host-level break-glass with independent audit.
8. **Break-glass.** Offline/sealed host-level emergency credential outside PostgreSQL/UDAS runtime, operator-controlled, two-person authorization where supported (recommend always two-person), limited command set, no routine API login, always emitted to independent audit/recovery history and alerts; if independent audit unavailable, block emergency action except a documented owner-approved life-safety/business-continuity accepted-risk procedure. Break-glass cannot bypass missing recovery evidence/sign-off (DEC-16/19) and triggers session revocation, credential review, and post-use rotation. Runtime compromise defeats application-layer admin controls.

### 6.3 Security implications and accepted limitations

- WebAuthn UV is phishing-resistant relative to passwords/TOTP and avoids M1 TOTP seed-management scope; it requires browser/hardware/passkey support and enrollment support/runbooks. Losing all authenticators without a second admin/recovery path causes availability loss; that is preferable to insecure email reset.
- Synced/backed-up passkeys and authenticator compromise can still impersonate an admin; device/passkey lifecycle and RP origin security matter. Session cookie theft/malicious browser extension can bypass some controls; CSRF/Origin/SameSite/short lifetimes and server-side checks reduce but do not eliminate it.
- Recovery and break-glass are high-value bypass paths; two-person approval, notification delay, independent audit, and rotation are mandatory but social/operator collusion remains possible.
- A compromised runtime/DB/Vault admin can still act within its privileges; admin MFA does not protect against a compromised application process or host administrator. Shared-profile DEC-08 limitation remains.
- Admin recovery/policy/key/restore events may require IRA/gate protocol; ordinary login/enrollment is ordinary audit (Class B), not a recovery-critical event.

### 6.4 Dependencies

- **PostgreSQL:** admin identity/roles, WebAuthn credentials/challenges, session verifier/state, recovery requests/approvals/delay, audit/outbox schema, DEC-08 role/RLS separation; no bearer credential storage for admin auth.
- **Vault:** no direct dependency for WebAuthn/session; privileged key lifecycle/admin operations call Vault via separate control-plane identity outside DB locks per DEC-05/06/07; admin session never gets Vault ACL.
- **IRA:** critical admin recovery/policy/key lifecycle/restore transitions integrate with gates/IRA per DEC-09/16; normal admin login/enrollment/session events remain ordinary audit. Restore/reopen uses DEC-16/19 two-person/fresh-MFA approvals.
- **Deployment/config:** RP ID/origin allowlist, TLS/HTTPS, session lifetimes, step-up freshness, notification/delay durations, bootstrap/break-glass custody, independent audit path; depends on DEC-14 API/transport/origins and DEC-15 audit events; recovery approvals depend on DEC-16/19.

### 6.5 Exact implementation consequences

- Schema/relations and procedures for admin identities/roles, WebAuthn credentials/challenges, sessions, recovery requests/approvals, audit events; no plaintext cookies/secrets.
- Admin authentication service/middleware: WebAuthn RP configuration, one-use challenge storage/expiry, session issuance/rotation/revocation, CSRF/Origin checks, RBAC/tenant object checks, fresh step-up middleware, dual-approval workflow.
- Bootstrap CLI/offline enrollment workflow; factor enrollment/rebinding/recovery UI/API; break-glass tooling/runbook with guarded commands and mandatory audit; no email reset route.
- Audit/telemetry and alerting for login/recovery/step-up failures; rate/failure windows via DEC-11/12; no privilege escalation via key lifecycle route; admin API non-browser by default per DEC-14.
- Runbooks for lost device, operator turnover, recovery delay/notification, break-glass review/rotation.

### 6.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: extend AT-22/AUTH-12/13 and use OPS-01/OPS-03 for recovery approvals. Cases: bootstrap one-time/expiry/disabled-after-use; enrollment/UV and two-authenticator platform rule; WebAuthn replay/origin/RP/user-handle mismatch/attestation/counter policy; session fixation/rotation, idle/absolute expiry, logout/revocation, admin disable/factor replacement/recovery revoking all sessions; CSRF/Origin/SameSite; tenant role abuse/cross-tenant object; step-up freshness boundary; self-approval rejection and two-distinct-admin quorum; delay/notification enforcement; lost-factor recovery and no-email-only proof; break-glass two-person, limited scope, audit-before/with action, rotation/review, inability to bypass restore sign-off; rate-limit/failure windows; no secrets in logs/audit; admin session cannot obtain Vault ACL or bearer credential powers. Evidence: config/RP/origin digest, ceremony/session/recovery transcripts (sanitized), audit/IRA receipts where critical, negative/positive matrices, break-glass exercise record.

### 6.7 Approval boundary

Owner must approve the WebAuthn-only M1 factor baseline and TOTP deferral, authenticator count rules, bootstrap custody/proofing, session/step-up lifetimes, two-person action list, normal recovery quorum/delay/notification policy, and break-glass custody/procedure/exception boundaries. RP ID/origins, notification channel/delay numbers, session lifetimes (if owner adjusts), and operator custody are deployment-specific configuration. Ceremony/session/schema mechanics and tests are architect-owned implementation design requiring later executable approval.

---

## 7. DEC-14 — API authorization, CORS, and internal transport

### 7.1 Existing approved direction and unresolved points

Existing direction requires external TLS 1.3, app/admin auth separation, explicit endpoint authorization/default deny, no wildcard credentialed CORS, admin non-browser/internal default unless an approved console origin exists, and internal HTTP only on validated private container networking or TLS otherwise (dossier DEC-14; v2.2 §06). Unresolved points are business role assignments/action matrix confirmation, concrete route inventory mapping, admin browser origin policy, CORS allowlist policy, internal transport profile/TLS requirement, request/response size limits, and internal service identity mechanism.

### 7.2 Recommended resolution

1. **Authorization matrix.** Approve the v2.2 §06 action-class matrix as the M1 default-deny contract for principals `P` (platform admin), `T` (tenant admin), `A` (tenant auditor), `X` (authenticated application principal), `I` (internal service identity), with every cell mapped to tests. Every concrete method/path must be enumerated and mapped to a row before implementation; unmapped routes fail startup and test review. Object authorization binds tenant/application/key/credential identity from authoritative stored state; request tenant/filter fields cannot expand scope. Application principal is bound to one application/tenant via stored credential. Key create/configure/rotate/retire is not exposed on user-facing API; only privileged control-plane identity with two-person approval. Internal identities have per-operation allowlists, not blanket authority or Vault ACL.
2. **Step-up/dual control.** Apply fresh step-up and two-person requirements from the matrix (see DEC-13); every `*` cell requires fresh step-up; platform-wide/destructive actions require two distinct principals. AUDITOR is read-only redacted; no state change or export without explicit cell and step-up/dual approval.
3. **Admin and public origins.** Public admin/browser origin is absent by default; admin API is non-browser/internal-only equipped with service/admin credentials where configured. If browser access is required in a later/approved deployment, use explicit HTTPS origin allowlist, WebAuthn RP/origin binding, CORS explicit and Origin/CSRF validation; no wildcard credentialed CORS. A developer console remains out of M1 scope.
4. **TLS and internal transport.** External boundary enforces TLS 1.3 and rejects plaintext/weak protocols. Proxy-to-application transport: default allow HTTP only inside a validated private container/network segment with direct ingress blocked and runtime/DB/Vault identities separated; if traffic crosses a shared/untrusted network or isolation is not validated, require TLS (recommended TLS 1.3). Do not require microservices or mTLS everywhere; internal service identities may use dedicated credentials/mTLS where available, but every internal route still enforces per-operation allowlist and network restriction. TLS termination/proxy config follows DEC-12.
5. **CORS semantics.** CORS is not authorization; every request still authenticates/authorizes. If any browser origin is enabled, configure exact scheme/host/port/method/header allowlist, no wildcard with credentials, no reflection of arbitrary Origin, preflight validation; admin/default no-browser mode disables browser origins. State-changing requests require CSRF/Origin controls per admin/session contract.
6. **Limits and error handling.** Enforce request-body size (existing 64 KB target becomes enforced configurable default), per-endpoint/response limits, header/parameter bounds, and pre-auth rate limits before parsing/auth; reject malformed/oversized requests with bounded errors. Errors do not disclose tenants, existence, secrets, or internal details. Startup fails on unsafe CORS, missing body limits, invalid TLS/proxy config, unresolved provider capability, dev provider, or superuser/BYPASSRLS runtime DB identity per Architecture Specification §22.
7. **Route availability/admin separation.** Body/verification/issuance data-plane routes and admin/control routes are separated by listener/network/credentials as deployment permits; no bearer credential accepted as admin session; no admin route grants Vault ACL. Health/liveness minimal public; readiness/provider/internal diagnostics restricted to internal service identity and no tenant detail.

### 7.3 Security implications and accepted limitations

- Default deny plus explicit route/role/object checks limits accidental exposure, but an incomplete route inventory or misconfigured origin/network can still bypass expectations; route inventory enforcement and tests are mandatory.
- CORS does not stop non-browser clients or misconfigured wildcard reflection; CSRF/Origin/SameSite/custom headers complement it. TLS terminates at ingress; internal plaintext on a compromised/shared network can be intercepted or altered. Network isolation/compromise is a trust assumption; validate in deployment.
- Admin API non-browser default reduces browser attack surface but does not protect compromised admin host/credentials; admin MFA/recovery controls from DEC-13 apply.
- Internal service identities without mTLS rely on network/credential control; compromised shared runtime/DB can access what its credentials allow under DEC-08 Level 2. No claim of microservice isolation or full internal zero-trust.
- Request size/limit configs can reject legitimate traffic under attack; fail-closed behavior is intentional.

### 7.4 Dependencies

- **PostgreSQL:** route/object authorization queries against authoritative tenant/application/key/credential state; admin/session tables from DEC-13; startup role/catalog checks; DEC-08 role/RLS grants.
- **Vault:** no route grants raw Vault ACL; control-plane key lifecycle calls via separate identity; provider capability startup check depends on DEC-05/06.
- **IRA/maintenance:** internal ledger/checkpoint/reconcile routes use dedicated internal identity and maintenance/gate state; restore/reopen routes remain blocked until recovery sign-off. No ordinary API route is an IRA authorization substitute.
- **Deployment/config:** ingress/TLS/certificate/proxy config, CORS origin allowlist, admin origin mode, internal network/TLS profile, body/response limits, listener separation, internal identity mechanism; depends on DEC-12 proxy and DEC-13 admin auth; emits DEC-15 audit events; release artifacts governed by DEC-17.

### 7.5 Exact implementation consequences

- Complete method/path/principal/object/step-up/two-person route inventory artifact; enforcement that startup/test fails on any route missing coverage; middleware order: limits/ingress → trusted IP/limiter → auth → object/role/tenant authorization → state/mutation; deny-by-default.
- TLS/CORS/network/body-limit config validation and startup checks; reject unsafe wildcard/credentialed CORS, missing origins/tls/proxy CIDRs; admin endpoint exposure disabled by default.
- Internal service identity/allowlist config; maintain separation of data-plane and control-plane listeners/credentials; no Vault token exposure; no tenant detail in public health; diagnostic routes internal-only.
- Error concealment/redaction, audit event emission, route-by-route test harness; proxy/direct ingress config aligned with DEC-12; admin session cookie/CSRF aligned with DEC-13.
- No new microservices required; maintain modular monolith structure.

### 7.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: AT-22/AUTH-01–16 route-by-route matrix. For every route: allowed role and every denied role; absent/expired/revoked session; cross-tenant ID substitution; list/filter leakage; bulk selection boundary; invalid state transition; audit record; error concealment; rate limiting; step-up/two-person enforcement; internal identity allowlist; unmapped-route startup/test failure. Transport/CORS: external TLS1.3 enforcement/rejection of plaintext/weak TLS; explicit origin allowlist/preflight; wildcard credentialed rejection; admin default non-browser/no public origin; private internal HTTP only with validated isolation or TLS otherwise; body/header/response limits; proxy/trusted-IP integration; Vault capability startup failure; runtime DB superuser/BYPASSRLS/dev provider unsafe config startup rejection. Evidence: generated route matrix, config digests, negative/positive request/response logs (sanitized), audit records, TLS/network test output, startup-failure evidence.

### 7.7 Approval boundary

Owner must confirm business role assignments/action-class matrix (including who holds P/T/A/I roles and destructive two-person actions) and deployment admin-origin/internal transport profile (no public browser admin by default; internal HTTP only with validated isolated network; TLS otherwise). Concrete route inventory, object authorization mechanics, CORS/TLS implementation, and error handling are architect-owned implementation design. Deployment-specific origins, certificates, network segments, and limits are configuration.

---

## 8. DEC-15 — Audit retention, export, and integrity

### 8.1 Existing approved direction and unresolved points

Existing requirements: state-change audit and outbox commit atomically with the mutation; append-only runtime grants; async at-least-once export with stable event IDs and consumer dedupe; no secrets in logs; Class A never silently dropped; capacity stop rules; quarantine/repair for poison; ordinary audit is not the IRA or restore authority (v2.1 §08; v2.2 §07). Unresolved points are event-class taxonomy/sampling/loss tolerance for B/C/D, external sink type/independence, exact retention periods/legal hold, numeric capacity/watermarks/quota/retry/SLO/expansion/quarantine values, redaction enforcement, and how critical events share identity with IRA without conflating authorities.

### 8.2 Recommended resolution

1. **Event classes.** Adopt five classes:
   - **A — security state/critical:** issuance, activation/suspend/reactivate/revoke/consume, app credential changes, tenant/application disable/reactivate, key activation/rotation/retirement/epoch changes, security-relevant policy changes, admin recovery, restore/checkpoint/reopen/ledger actions. State + immutable audit + transactional outbox commit atomically; recovery-critical events also follow the IRA gate protocol with stable event identity. Never sampled or dropped while transaction succeeds.
   - **B — privileged authentication/control:** admin login success/failure, MFA/factor enrollment/rebind/removal, session create/revoke, step-up, denied admin/control action, limiter trip/abuse events where security-relevant. Persist when PostgreSQL available; high-risk admin/provider/integrity events mandatory; flood aggregation/sampling only under an owner-approved declared per-class policy preserving counters/time/source class and explicit lost-detail signal.
   - **C — app-auth/bearer failures:** invalid app secret, malformed token, unknown ID, MAC mismatch, revoked/expired/suspended/consumed. Bounded aggregate counters by fixed window/source/app dimension; exemplars may be sampled after caps; aggregate count + saturation alert mandatory when storage available; no secrets.
   - **D — operational/security dependency faults:** Vault timeout/deny/seal, DB pool exhaustion, limiter failure, checkpoint/restore mismatch, startup hardening failure. Structured operational event/metric/alert; redact sensitive values; not silently suppressed; rate-limited alert with durable counters where configured.
   - **E — low-value diagnostics:** routine health/parser detail; metrics/diagnostics only; may be dropped.
2. **Sink and independence.** Export Class A/B/D from transactional PostgreSQL outbox to an **independently administered append-only/retention-locked sink** (e.g., WORM/object-lock store or separately administered immutable logging service) with separate credentials/access/administration from PostgreSQL runtime/owner and distinct from the IRA. Async at-least-once with stable UUID event ID and immutable payload digest; consumers dedupe stable IDs; no secrets/raw tokens/keys/HMAC input/session tokens/provider credentials/request bodies in rows or copiesso logs. Ordinary audit sink cannot authorize restore; IRA remains mandatory for recovery completeness. Runtime cannot UPDATE/DELETE audit payload; mutable outbox delivery metadata may be separated from immutable payload. Owner must select sink product/independence and verify it; DB owner/superuser can still alter PG rows.
3. **Retention and legal hold.** Owner selects retention by class from legal/business requirements; recommend Class A retained at least the longer of the legal minimum and the recoverability/audit horizon, with no deletion while legal hold applies or backup/IRA dependencies remain; B/C/D shorter configurable periods; E metrics no rows by default. Retention/deletion requires approved policy, export confirmation and audit; legal hold suspends deletion. Startup fails if required retention/class policy is absent. No secret/PII beyond necessary identifiers; redaction/sanitization deterministic and tested.
4. **Capacity and stop rules.** Owner fixes maximum outbox bytes/rows, per-tenant quotas, reserved free-space watermark, max event size, retry schedule/count, sink delivery SLO, quarantine capacity, expansion window, and capacity accounting including indexes/WAL/replicas/quarantine; startup fails if absent. Warning watermark alerts. Admission watermark rejects new state-changing transactions before crossing hard budget for events requiring durable audit/ledger acknowledgement. Hard capacity: no writes generating required events; readiness degrades; alarm fires; existing events retained. Never discard Class A to preserve availability. Verification may continue only if it produces no required state event and DB/key/IRA authority is healthy; any consume/use-count event is Class A and requires capacity. Class A-path cannot bypass audit/IRA dependency.
5. **Retry/poison/repair.** Bounded backoff/retry; after configured attempts/age mark immutable record poison and quarantine it with error metadata; never delete/rewrite payload; quarantine remains capacity-accounted. Operator repair creates linked remediation record, validates sink/schema, replays same ID/payload and records acknowledgement. Invalid payload preserved; create corrected linked event under separate ID; both auditable. Sink recovery drains in sequence/priority with bounded concurrency and verifies consumer dedupe. Poison alert visible to operators and independent monitoring.
6. **Outage semantics and observability.** If PostgreSQL unavailable, no durability claim; state-changing operation cannot succeed unless an independently acknowledged channel accepted the event (and critical events require IRA/governance). Do not claim an in-memory queue is durable. Monitor bytes/rows/WAL, oldest age, retries, poison count, sink lag, ledger ack lag, rejected operations, free disk; alert to independent operations channel. No event recording means protected state-changing/admin operation fails closed and reports failure; verification behavior follows dependency/event-class policy without inventing events.

### 8.3 Security implications and accepted limitations

- Transactional outbox prevents state/audit mismatch and protects Class A from silent loss under ordinary failure, but a DB owner/superuser/restore can alter PG rows; independent sink and IRA are required against different threats. Append-only grants do not resist superuser.
- Async export has delivery lag/duplicate opportunities; sink/consumer dedupe and monitoring reduce but do not eliminate gaps. Sink compromise/availability can delay or forge evidence; independently administered sink is a trust domain. Total store outage cannot be covered for ordinary audit by claim.
- Audit records prove submitted evidence, not runtime truth under compromise; compromised runtime can emit false events. Sampling B/C/D intentionally loses detail under flood; A is never sampled. High-cardinality attacker events must not become unbounded rows/metrics.
- Critical event double-path (transactional outbox + IRA) adds operational dependency; IRA unavailable blocks critical transition success by design. Ordinary audit sink outage need not block until capacity watermark, except critical/IRA dependency cannot be bypassed.
- Retention/deletion and legal hold require operator discipline; secrets accidentally logged would persist in immutable sink/backups, hence redaction/scanning mandatory.

### 8.4 Dependencies

- **PostgreSQL:** audit_events/outbox/quarantine schema, immutable payload vs delivery metadata, triggers/grants, transaction admission capacity checks, admission/retention indexes, exporter state, DEC-08 role separation/RLS; outbox/event IDs linked to gate/event where critical.
- **Vault:** provider errors/timeouts generate D/B operational events without leaking provider payloads; Vault unavailable never bypasses audit/capacity; Vault does not store audit payload/keys.
- **IRA:** critical Class A events use IRA protocol separately; outbox event/audit shares stable event identity/metadata with IRA where practical; ordinary audit export is not IRA proof and cannot authorize restore; IRA unavailable blocks critical transitions and finite-use success.
- **Deployment/config:** independent sink product/credentials/retention lock, retention periods, capacity watermarks/quotas/SLO/retry/quarantine/expansion values, monitoring/alert channel, exporter scheduling; depends on DEC-09/16, DEC-10, DEC-13/14 event producers and DEC-17 for pipeline artifacts.

### 8.5 Exact implementation consequences

- Schema and privileges: immutable audit/outbox payload inserts, delivery state isolated, quarantine table, retention/legal-hold metadata, capacity accounting; runtime cannot update/delete payload; exporter role limited to outbox delivery.
- Transactional producer library used by all state changes (including critical gate/event integration); admission checks before state mutation; no secret/token logging; redaction/filtering.
- Exporter worker: bounded retry/backoff, stable ID/digest, poison detection/quarantine, sink acknowledgement/receipt, sequence/priority drain, bounded concurrency, metrics/alerts; repair CLI/procedure with linked audit records.
- Capacity/watermark/startup validation config and metrics; retention/legal-hold job with approved deletion evidence; independent sink configuration and verification; monitoring/alerting to independent channel.
- Tests/tools for flood/sampling/redaction/capacity/outage/poison/duplicate/repair/retention; no ordinary audit route authorizes restore.

### 8.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: extend AT-15/OUTBOX-01 and v2.1 §08 cases. Cases: each event class persistence/sampling/loss rules; Class A never sampled/dropped; secret/redaction scan across rows/sink/logs; transaction rollback if audit/outbox insert fails; DB/outbox/sink outage and total store outage explicit failure/no false durability claim; duplicate delivery/consumer dedupe; poison record quarantine/repair/replay and original preservation; invalid payload linked correction; capacity fill-to-warning/admission/hard stop exact boundaries; concurrent admission at watermark; capacity accounting includes WAL/indexes/quarantine; retention/legal-hold/deletion expiry and no deletion during hold; startup missing config fails; monitoring/alert evidence; outbox cannot authorize restore/IRA independence demonstrated. Evidence: row/sink receipts, counters, event IDs/digests, quarantine/repair records, capacity telemetry, redaction scans, fault-injection logs.

### 8.7 Approval boundary

Owner must approve class taxonomy/sampling/loss tolerance, sink independence/type/product, class retention periods and legal-hold/deletion policy, capacity/quota/SLO/watermark numeric values, independent operations alert channel, and any accepted availability tradeoff. Outbox transaction/immutability/quarantine/stop-rule mechanics and event schema are architect-owned implementation design; numeric deployment values remain owner/deployer configuration. Any change to Class A never-sampled rule or ordinary audit vs IRA boundary reopens approved recovery architecture and is not proposed.

---

## 9. DEC-16 — Backup restoration and rollback protection (retained approved decision)

### 9.1 Existing approved direction and unresolved points

DEC-16 direction is **owner-approved (2026-12-25)** in [07_RECOVERY_DECISION_RECORD.md](07_RECOVERY_DECISION_RECORD.md), with finalized logical contracts in [17](17_RECOVERY_DATABASE_CONTRACT.md), [18](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](19_BACKUP_WAL_RESTORE_CONTRACT.md): dedicated independent self-hosted IRA, durable gate/intent/PG commit/association/finalization protocol, signed checkpoints/backup anchors, exact WAL/timeline/system identity/event-inventory proof, isolated restore, idempotent replay, credential/key/provider/tenant/app/policy/finite-use reconciliation, two-person fresh-MFA approval and independent audit/sign-off before reopening, controlled break-glass, escalation, and measured RTO/RPO obligations. No acknowledged critical event may be lost in supported recovery; this is not zero RPO for all PostgreSQL data. Remaining points are implementation/deployment/evidence, not architecture direction: IRA product/deployment/HA/DR/signing-key custody; physical backup/WAL/restore tooling; isolated restore/network; executable schema/gate procedures; approval/MFA workflow; numeric RTO/RPO/retention/backup schedule/drill cadence; real environment/tests.

### 9.2 Recommended resolution

Preserve the approved strict fail-closed offline reconciliation direction unchanged. Do not reopen strict-vs-bounded-RPO alternatives; no traffic reopens without verified signed anchor/checkpoint/event inventory and completed reconciliation/sign-off. Use the logical contracts directly as the blueprint basis for schema/gate/IRA/backup/restore tooling. Choose deployment parameters (IRA deployment/custody, backup tooling, numeric targets, retention) as explicit deployment configuration; do not invent universal production RTO/RPO or zero-RPO claims here.

### 9.3 Security implications and accepted limitations

- Availability loss when IRA/history is unavailable or incomplete is intentional; broad key retirement/bulk revocation is emergency mitigation, not proof of individual revocation completeness.
- Recovery protects against stale-backup resurrection only while independent history/signing trust domains are intact; simultaneous compromise of all independent trust domains or compromised runtime truth assertions remains outside the guarantee.
- DEC-08 shared-profile compromise limitation remains; restore reconciliation cannot repair a compromised runtime's false events. Break-glass cannot bypass missing evidence/sign-off. Approvals/quorum delay availability.
- No zero-RPO claim for non-critical PostgreSQL data; numeric RTO must be measured by drills, not promised.

### 9.4 Dependencies

- **PostgreSQL:** pinned supported PostgreSQL 16+ instance/version/system identity, WAL archiving/physical backup/PITR, gate tables/procedures, transaction/LSN evidence, schema/RLS/invariants.
- **IRA:** independently administered service with durable storage, append/query/checkpoint APIs, signing-key custody/rotation, hash/checkpoint chain, retention/HA/DR, separate recovery/admin identities.
- **Vault:** exact declared version mapping and provider reconciliation with restored registry; retired logical state wins over physical presence; missing/extra/mismatched keys block reopening.
- **Deployment/config:** backup tooling and schedules, WAL archive/retention, isolated restore environment/network/auth disablement, numeric RTO/RPO/retention, drill schedule, approver/break-glass custody; depends on DEC-13/14 for approval/MFA/roles, DEC-15 distinction from ordinary audit, DEC-07 registry, DEC-08 roles, DEC-17 artifact trust for tooling.

### 9.5 Exact implementation consequences

- Schema/gates/transitions per docs 17/18; IRA protocol/client and receipt verification; checkpoint/backup-anchor record format and retention; backup barrier and manifest tooling; restore runner with isolation, verification, inventory comparison, replay, reconciliation, report/sign-off and readiness/traffic gate.
- Recovery/approval roles and MFA/dual-control workflow; break-glass commands/logging/rotation; operational runbooks and drill evidence.
- Monitoring for ledger/ack lag, checkpoint age, retention/backup eligibility, gate backlog, provider mismatch; startup/readiness blocks when recovery prerequisites missing.

### 9.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: AT-19 and all 16 tests in [18](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) (IRA-01–05, PRT-01–02, GTE-01–02, USE-01, BAK-01, RST-01–02, OPS-01–03), plus DEC-08 matrix tests and provider reconciliation tests. Real pinned PostgreSQL/IRA/WAL/backup/Vault + separate recovery identities required; mocks/in-memory/single-connection cannot prove properties. Evidence: signed chain/anchor manifests, LSN/timeline/WAL proofs, gate/pg/IRA receipts, replay/inventory diffs, provider/registry reconciliation, role/network/break-glass records, measured stage durations/RTO. No test executed.

### 9.7 Approval boundary

No new owner approval for DEC-16 direction or logical contract. Owner/deployer must approve deployment-specific numeric RTO/RPO/retention/backup schedule/drill cadence, IRA product/deployment/custody, restore isolation/network, and executable tooling/procedures; implementation remains unauthorized until Gate E/separate approval and evidence.

---

## 10. DEC-17 — Release integrity and dependency policy

### 10.1 Existing approved direction and unresolved points

Existing requirements: SPDX SBOM, dependency/artifact vulnerability scan including CISA KEV, secret scan, license policy, signed artifact digest and provenance, deployment verification, bounded exceptions (v2.1 §11; v2.2 §11/§12). Unresolved points are exact vulnerability thresholds/blocking behavior, exception authority/duration and KEV override governance, license allowlist, signing mechanism/trust roots/rotation, provenance predicate/verifier, SBOM/scan tooling, rotation/revocation and artifact-retention period.

### 10.2 Recommended resolution

1. **Inventory and scans.** For every release artifact (including container/image/service artifacts), generate SPDX JSON SBOM (recommended SPDX 2.3 profile) from exact build inputs with dependency inventory, artifact digest, and immutable retained copy; record tool cannot represent component as documented exception. Run maintained dependency/artifact vulnerability scanner with a recorded CISA KEV feed snapshot timestamp/version, source + history/build-log/artifact secret scanning, and license metadata scan. Record scanner/tool versions, database timestamp, artifact digest, SBOM digest, results and release identity.
2. **Blocking thresholds.** Block release on: any vulnerability listed in current CISA KEV catalog (no default exception); Critical (CVSS 9.0+) in shipped runtime artifact/dependency absent time-limited approved exception; High (CVSS 7.0–8.9) when reachable/exploitable in product path, or when reachability cannot be established (treat as blocking pending review); embedded secret/credential/private key finding (no exception); invalid/missing signature (no exception); unknown/unmaintained dependency, unsupported runtime, missing/incompatible/prohibited license metadata or license; unsigned/unverifiable/wrong-signer/mismatched-digest/stale/tampered provenance. Medium/Low tracked with remediation due dates, severity may increase with exploitation evidence. Recommended exemptions: security-owner approval, affected artifact digest, analysis, compensating controls, issue owner, expiry ≤30 days; KEV exception prohibited unless explicit documented owner governance override; no exception for secrets/invalid signatures.
3. **License policy.** Owner/legal must approve an explicit allowlist for direct and transitive licenses before first release; unknown, missing, incompatible or prohibited licenses block until legal review; publish attribution/notice obligations. No exact license list is invented or silently approved here.
4. **Signing and provenance.** Recommend **key-based artifact signing under an owner-controlled trust root with protected root/offline custody and documented online signer rotation** (a self-hosted-friendly baseline); Sigstore/keyless or other mechanisms are acceptable only if owner pins identity/trust roots and verifier behavior. Sign immutable artifact digest in a controlled build identity (separate from runtime image secrets). Generate signed in-toto/SLSA-compatible provenance binding source repository/commit, workflow identity, builder, build parameters/materials/dependencies, artifact digest, SBOM digest, and release authorization; exact predicate/level frozen in profile. At deployment verify signature over exact artifact digest, signer identity against pinned trust roots/identity constraints, provenance source/ref/workflow/materials, SBOM digest, release authorization, and that artifact is not stale/revoked; reject unsigned, wrong signer, digest mismatch, missing/tampered/stale/invalid provenance. Signing keys/trust roots never stored in application image. Signer rotation publishes authenticated old/new trust overlap and rollback prevention; compromised signer revoked and artifacts signed only by it blocked. Retain immutable SBOM/scan reports/signature/provenance/exceptions/release approval/deployment verification results for owner-selected retention (recommend lifetime of artifact plus audit/legal retention).
5. **Pipeline ownership/evidence.** Owner selects CI/build system, scanner/SBOM tools, signing mechanism/trust-root custody, verifier location, license allowlist, exception authority and retention; freeze policy/profile digests before AT-24. No pipeline/scan/signing was run in this repository.

### 10.3 Security implications and accepted limitations

- Scans/SBOM are evidence, not proof of absence of vulnerabilities or malicious dependencies; zero-day/unknown defects remain. False positives can delay releases; exceptions must be time-limited, auditable, and not used to waive secrets/signatures.
- Signing protects artifact authenticity only if build identity, signing key/trust root, provenance and deployment verifier are uncompromised/controlled; a compromised CI/build/signer can produce trusted malicious artifacts. Root/key rotation/revocation and custody are operational security assets.
- SBOM/provenance may expose dependency/component metadata; share with appropriate parties/retention. Secret scanning can miss encoded/novel secrets; prevention and runtime hygiene remain needed.
- Policy enforcement is CI/deployment process control, not runtime isolation; DEC-08 Level 2/Vault runtime compromise limitations remain. No release based on this text alone; no production readiness claimed.

### 10.4 Dependencies

- **PostgreSQL/Vault/IRA:** no direct runtime schema dependency for release policy, but deployment verification/rotation of artifacts/tools and provider/recovery deployment artifacts are subject to release policy; Vault release build/image pinning and IRA/backup tooling artifacts must be signed/verified. Decision evidence/records retained independently and auditable.
- **Deployment/CI:** build pipeline, artifact registry supports immutable digest/signature/provenance, signing key custody/trust root distribution, CI scanner/SBOM tools, license metadata, deployment verifier, exception workflow, retention/archival storage; depends on DEC-13/14 for deployment authority/roles and DEC-16 for recovery tooling; supports all acceptance evidence integrity.

### 10.5 Exact implementation consequences

- CI jobs generating SPDX SBOM, vulnerability/KEV scan reports, secret/license scan and policy evaluation; fail release on blockers; generate/store exception records with owner/expiry/digest/analysis/compensating controls.
- Signing workflow with owner-controlled key/root custody and rotation/revocation procedure; provenance generation with signed predicate binding source/workflow/materials/digest/SBOM; artifact registry immutable retention.
- Deployment verifier step verifying digest/signature/trust root/provenance/SBOM/release authorization before rollout, failing closed on missing/invalid; verifier configuration pinned and protected.
- Policy/config-as-code with digests, audit records, retention job for SBOM/scans/signatures/provenance/approvals/verification outputs; license allowlist maintained by owner/legal.
- Tool/version/feed timestamp in evidence; no secrets in build logs/provenance/SBOM; clean artifact retention/revocation/blocklist behavior.

### 10.6 Proposed validation requirements

All are **PROPOSED — NOT EXECUTED**: AT-24 cases. Clean artifact passes; KEV/critical/high-reachable/high-unknown-reachability block; medium/low tracked; prohibited/unknown/missing license block; embedded secret blocks with no exception; valid exception accepted only before expiry/scoped digest, expired/wrong-scope/wrong-authority rejected; unsigned/wrong-signer/untrusted/revoked signer/digest mismatch/stale artifact rejected; missing/tampered/incorrect-source/incorrect-builder provenance rejected; missing SBOM/SBOM digest mismatch rejected; build/signing key rotation/revocation overlap/rollback prevention tested; deployment verifier fails closed; retention/evidence available; scanner/tool/feed version recorded; no secret leaks in logs/SBOM/provenance. Evidence: pipeline run logs, signed artifacts, SBOM/scan/KEV snapshot, exception records, verifier outputs, trust-root/rotation records.

### 10.7 Approval boundary

Owner must approve vulnerability/block thresholds and exception period/authority/KEV governance, explicit license allowlist (owner/legal), signing mechanism/trust roots/key custody/rotation, provenance predicate/verifier, tool choices/deployment verifier, and artifact/evidence retention. CI/signing implementation and AT-24 fixtures are architect-owned implementation design; concrete keys/tool configuration and license content are deployment/organizational policy. No release policy is approved by this document.

---

## 11. Final readiness assessment

### 11.1 Which decisions are fully specified?

At the **architecture/logical-contract level**, the M1.5 decision set is now complete and non-contradictory:

- **Owner-approved/finalized already:** DEC-04 scope/purpose; DEC-05 provider, DEC-06 operation mode, and DEC-07 registry authority/lifecycle/epoch directions; DEC-08 shared/isolated profile and logical database security contract; DEC-09/16 recovery direction and logical protocol/gate/failure/backup-restore contracts; global transaction lock order; DEC-01/02 specific profiles. DEC-16 needs no new direction approval.
- **Fully drafted but not owner-approved:** DEC-10–DEC-15 and DEC-17 have explicit, implementation-actionable recommendations in this document, including failure behavior, dependencies, security limitations, implementation consequences, and proposed tests. They must not be cited as approved until the owner records approval.
- **Existing separate item not reopened here:** DEC-03's exact application-credential HMAC encoding remains as recorded in the owner register/earlier material; this pass did not change it.

### 11.2 Which decisions still require explicit owner approval?

Required before executable implementation/migration approval:

1. DEC-10 recommendation: unique/fingerprint/no-replay architecture, gate-composed S3 atomic commit, same-key responses, retention/reuse policy, quota/cleanup policy.
2. DEC-11 recommendation: ordered pre-auth token-bucket architecture, dimensions/failure rules, dedicated PG fallback; deployment numeric quotas/capacity/timeouts.
3. DEC-12 recommendation: topology/header selection, trusted CIDRs, direct-ingress blocking, chain limits (parser mechanics architect-owned).
4. DEC-13 recommendation: WebAuthn-only M1 factor baseline/TOTP deferral, authenticator counts, bootstrap custody/proofing, session/step-up lifetimes, recovery quorum/delay/notification, two-person action list, break-glass policy.
5. DEC-14 recommendation: business role assignments/action matrix, admin-origin/no-browser default, CORS/origin policy, internal transport/TLS profile, limits.
6. DEC-15 recommendation: class taxonomy/sampling/loss tolerance, independent sink type, retention/legal hold/deletion, capacity/SLO/watermark/quota values, independent alert channel.
7. DEC-17 recommendation: thresholds/exceptions/KEV governance, license allowlist, signing mechanism/trust roots/rotation, provenance predicate/verifier, tooling/retention.
8. Deployment-specific values for DEC-05/06/07 (pinned Vault release/edition/build/auth/ACL/HA/DR/response conformance), DEC-08 (executable roles/RLS/infrastructure/migration convention), DEC-09/16 (IRA deployment/custody/tooling/numeric RTO/RPO/retention), and all environment/test deployment configs.
9. Formal ADR decisions and Gate E/implementation authorization remain separate; no approval is inferred from this document.

### 11.3 Which are deployment-specific choices versus architectural choices?

- **Architectural/policy choices requiring owner direction:** DEC-10 unique-key/fingerprint/gate/no-replay behavior and retention/reuse policy; DEC-11 layered limiting/failure ordering and dedicated fallback posture; DEC-12 trust algorithm (socket default, right-to-left CIDR walk, malformed reject, one resolver, no body IP); DEC-13 factor/session/recovery/break-glass security model and two-person actions; DEC-14 deny-by-default role/action contract and CORS/auth separation rules; DEC-15 never-drop Class A, transactional outbox, independent sink/IRA separation, quarantine/stop-rule behavior; DEC-16 approved recovery logical contracts; DEC-17 blocking thresholds, trust/signing model, license/exception governance.
- **Deployment/configuration values:** exact numeric rate budgets/bursts/pool sizes/timeouts/breaker thresholds; exact proxy CIDRs/header choice/topology/chain limits; admin RP ID/origins/real lifetimes/delay durations/bootstrap custody; API origin allowlist/certificates/network segmentation/TLS placement/size limits; audit sink product/retention durations/capacity watermarks/SLOs/sampling thresholds; Vault release/edition/build/mount/auth/ACL/HA/DR; PostgreSQL version/instance/topology/migration tooling; IRA product/deployment/HA/DR/signing-key custody; backup/WAL/restore tooling/schedules/numeric RTO/RPO/retention; release signer keys/tooling/license list/retention/verifier placement.
- **Architect-owned mechanics once policy is fixed:** canonical JSON/fingerprint vectors, schema constraints/SQL/transaction/gate procedures, route inventory/authorization enforcement, proxy parser implementation, audit/outbox/exporter/quarantine implementation, recovery tooling interfaces, test barriers/evidence format. These require executable design review and evidence, not a new owner policy choice.

### 11.4 Can schema drafting begin?

**Yes for a concrete PostgreSQL implementation blueprint and draft logical schema specification; no for executable/approved migrations.** The fixed logical contracts (DEC-04/07/08/09/16 plus doc 15/17/18/19) and the explicit recommendations above are sufficient to design relations/constraints/indexes/RLS/roles/gate/outbox/idempotency/audit/limiter/admin/recovery schema and interfaces, with unresolved/deployment-specific values parameterized or marked approval-gated. Drafting must remain clearly non-executable/unapproved until owner decisions and executable-schema review complete. Do not create or apply a migration claiming approval.

### 11.5 What exactly blocks executable migrations?

1. **Owner approval of the schema-affecting recommendations in this document:** DEC-10 retention/reuse/quota and idempotency schema; DEC-11 limiter store/role/function and support tables; DEC-13 admin/WebAuthn/session/recovery schema; DEC-14 role/service-identity/route policy and startup config; DEC-15 audit/outbox/quarantine/retention/capacity schema; DEC-17 release-policy records/tool artifacts where schema/deployment stores them. DEC-12 affects config/network rather than core tables but must be selected before proxy-aware startup/tests.
2. **Approved executable schema/DDL design** derived from DEC-07/08/09/16 logical contracts: exact tables/columns/constraints/triggers, composite tenant FKs, RLS/helper policies, system-schema objects, role/login/grant bootstrap, `SECURITY DEFINER` allowlist/fixed `search_path`, gate schema/procedures, lifecycle/immutable mapping/unique-active/epoch constraints, and isolated tenant-cell boundaries. No schema or role bootstrap is approved.
3. **Migration convention/tooling and rollout/rollback contract:** repository currently has no established migration convention; select tool, ordering/versioning, forward/rollback/irreversible-change rules, safe re-run/idempotency, trigger/policy installation, and test/reset strategy before authoring executable migrations.
4. **Pinned supported PostgreSQL target and real environment:** select supported PostgreSQL version/instance/driver/toolchain, real isolated test database, migration application/rollback tests, and backup/WAL/restore target. No verified PostgreSQL service/target is recorded; SQLite or documentation cannot substitute.
5. **Recovery/provider/executable integration dependencies for migrated schema validation:** gate/receipt verifier schema/procedures require a real independently deployed IRA protocol and signing trust fixtures; provider/registry/role tests require a pinned self-hosted Vault test deployment/profile and real identities/ACLs; audit/admin/approval/break-glass procedures require real identity/session/audit/sink integration. These may be prepared in parallel with schema drafting but block executable acceptance and deployment, not necessarily drafting of the blueprint.
6. **Numeric/deployment configuration freeze:** mandatory rate/retention/capacity/session/recovery/RTO/RPO values and startup checks must be defined for target/test profiles so migrations/constraints/defaults/readiness behavior can be validated (missing values must fail startup rather than create unsafe defaults).
7. **Separate Gate E/owner implementation authorization** and independent review/evidence; no ADR status or finding verdict changes implicitly.

### 11.6 Can implementation begin with stable interfaces while Vault/IRA remain pending?

**Technically yes for interface-bound core pieces once the blueprint and owner/Gate E authorization exist; not currently authorized and not sufficient for conformance/acceptance.** Stable interfaces already exist/are specified: `KeyProvider` two-method contract (DEC-06 compatibility), registry/state/gate abstractions (DEC-07/09/16), and approved lock/transaction contracts. After authorization, non-vendor-specific core pieces — token parser/canonicalization/crypto core, policy evaluation, route/auth middleware skeleton, schema/migration blueprint, gate coordinator interface, audit/outbox library, fail-closed/no-op provider and recovery-authority adapters for unit tests — can be implemented against those interfaces with strict fail-closed default behavior. However:

- A fake/mock Vault or mock IRA may be used only for unit/contract tests labelled as such; it cannot be claimed as provider/recovery conformance, integration, restore-drill, or security evidence.
- Real Vault adapter/pinned release/ACL/auth/HA/DR conformance, real IRA service/storage/signing/custody/HA/DR, executable gate procedures, real PostgreSQL role/RLS/schema migrations, backup/WAL/restore tooling, and all AT/AUTH/recovery tests remain blocked until environments and approvals exist.
- M1.5 cannot be accepted, findings cannot be marked VERIFIED/ACCEPTED_RISK, and production readiness cannot be claimed until real connectors/infrastructure and executed evidence exist.
- Current Gate E is not authorized; this answer describes a technically feasible risk boundary, not implementation permission.

### 11.7 Shortest responsible path to a working M1.5 implementation

1. **Single owner approval pass on this document and deployment profile.** Record explicit decisions for DEC-10–DEC-15/17 recommendations and deployment-specific owner values needed for the first M1.5 environment (retention/reuse, rate profile test values, proxy topology/header/CIDRs or socket-only, WebAuthn/recovery/session policy, admin-origin/internal transport/role matrix, audit sink/retention/capacity, release policy/license/signer/trust roots, recovery numeric targets). Preserve Gate E as separate authorization.
2. **Produce the concrete PostgreSQL implementation blueprint (next milestone).** Cover exact schema/constraints/triggers/RLS/roles/grants/system schema, gate procedures/state evidence, idempotency/fingerprint schema, audit/outbox/quarantine/limiter/admin/session/approval schema, Vault adapter and IRA client interfaces, migration convention/tooling/rollback, startup/readiness checks, and traceability to docs 15–20. Subject it to independent design review and owner approval; keep DDL drafted but unapproved until this completes.
3. **Prepare environments in parallel.** Pin and provision supported PostgreSQL test instance/driver/toolchain; pinned self-hosted Vault release/profile with separate runtime/control/recovery/operator identities, ACLs and conformance fixtures; independently deployed IRA with durable storage/signing keys/custody; physical backup/WAL/archive/isolated restore environment; CI/release pipeline with SBOM/scans/signing/provenance/verifier and independent audit sink; freeze test configuration/values and evidence format.
4. **Implement behind stable interfaces in risk order.** Executable schema/migrations/roles/RLS/gates → crypto/parser/policy/registry core → Vault adapter/pinned conformance → recovery gate/IRA/backup/restore tooling → API issuance/idempotency/verification/use lifecycle → pre-auth/rate-limiting/proxy → admin/WebAuthn/session/recovery/break-glass → audit/outbox exporter → release pipeline/signing. Every external dependency path defaults fail-closed; no positive state cache; Vault/IRA never called under DB locks.
5. **Execute and review validation.** Run the proposed DEC-08 matrix (doc 16), all 16 recovery tests (doc 18), AT-01–AT-24/AUTH-01–16, and the validation cases in this document on real pinned infrastructure with deterministic barriers/fault injection and sanitized evidence. Fix findings and re-run; keep all tests `PROPOSED — NOT EXECUTED` until evidence is reviewed.
6. **Independent review and formal closure.** Review schema/roles/RLS/provider/IRA/recovery/release evidence, confirm no unexecuted claim, complete ADR/owner/Gate decisions separately, and only then authorize any production-readiness statement or finding status change. Never bypass a failed gate, missing evidence, or deployment configuration error to claim readiness.

---

## 12. Non-claims and next milestone

- This document does not change any ADR status, finding verdict, implementation authorization, or test execution count. Executed tests remain **0**. All recommended decisions remain owner-pending except where explicitly marked previously approved.
- No application source, tests, schema/DDL, migration, infrastructure, Vault/IRA service, or operational configuration was created.
- **Next milestone:** concrete PostgreSQL implementation blueprint derived from this decision set, followed by environment preparation and implementation only after the required approvals and Gate E authorization.
