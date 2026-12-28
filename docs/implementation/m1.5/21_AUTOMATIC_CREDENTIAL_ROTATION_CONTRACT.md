# UDAS M1.5 — Automatic Credential Rotation Contract

**Date:** 2026-12-27 (original); **supersession note added 2026-12-28**  
**Status:** Complete normative **contract proposal** for the M1.2 automatic credential rotation gap. **Documentation only; not implemented, and not validation evidence.** Automatic-rotation behavior, policy fields, lifecycle extensions, event types, idempotency profile, and delivery mechanics are now **owner-approved as architectural directions for schema inclusion only** per [25_OWNER_DECISION_APPROVAL_RECORD.md](25_OWNER_DECISION_APPROVAL_RECORD.md). Controls are not implemented, verified, accepted-risk, or Gate E authorized. The M1.5 baseline schema freeze (`docs/implementation/m1.5/schema/00`–`90`) includes the rotation model from this contract. Executed tests remain **0**.

**Normative bases retained:** [M1.5 Final Recovery Architecture](06_FINAL_RECOVERY_ARCHITECTURE.md) (owner-approved lock order and six-stage direction), [DEC-08 Database Security Contract](15_DEC08_DATABASE_SECURITY_CONTRACT.md) (shared-profile Level 2 limitation), [Recovery Database Contract](17_RECOVERY_DATABASE_CONTRACT.md) (IRA envelope/digest/sequence/gates/six-stage protocol), [Recovery Protocol Failure Matrix](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), [DEC-10–DEC-17 Consolidated Decision Resolution](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) (DEC-10/DEC-15 recommendations remain owner-pending), [M1.2 Policy Engine report](../m1.2/02_POLICY_ENGINE_IMPLEMENTATION_REPORT.md), [M1.3 Lifecycle report](../m1.3/02_CREDENTIAL_LIFECYCLE_IMPLEMENTATION_REPORT.md), [Policy Engine](../../architecture/09_POLICY_ENGINE.md), [Credential Lifecycle](../../architecture/10_CREDENTIAL_LIFECYCLE.md), [Verification Pipeline](../../architecture/11_VERIFICATION_PIPELINE.md), [Key Management](../../architecture/15_KEY_MANAGEMENT.md), [ADR-021](../../adr/ADR-021.md) (remains Proposed), and [application-credential replacement](../../security-remediation/v2.2/08_APPLICATION_CREDENTIAL_ROTATION.md) (distinct mechanism).

**Companion:** [Automatic Rotation Failure Matrix](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md).

## 1. Scope, boundaries, and approval classification

This contract defines automatic, manual, and emergency rotation of **UDAS-issued bearer credentials** under the existing M1.1 bearer-verifier v1 and M1.2/M1.3 policy/lifecycle models. It does not define cryptographic key rotation (DEC-07), application-credential replacement (zero-overlap app auth), tenant/application lifecycle, or a new bearer token/HMAC profile.

### 1.1 Distinct mechanisms

| Mechanism | What changes | Authority/boundary | Grace permitted? |
|---|---|---|---|
| Credential expiration | Existing credential reaches its immutable `expires_at` from TTL policy | Authoritative verification predicate and lifecycle `expired` persistence | No; expiry denies at `now >= expires_at` |
| Scheduled automatic credential rotation | A policy-due active credential gets a newly issued replacement credential, delivered once, then activated under policy grace or zero overlap | This contract; policy interval/due clock; six-stage recovery protocol | Only the finite old-credential overlap defined in §5 |
| Manual credential rotation | Authorized caller requests replacement of an eligible active credential before its due time | This contract; same issuance/activation/idempotency protocol as scheduled rotation | Same policy-bound grace/zero-overlap rules |
| Cryptographic key rotation | A new immutable key version becomes active; previous key becomes verify-only; credentials keep their recorded key version | DEC-07 registry/epoch authority | Independent of credential rotation; retiring a key immediately affects bound credentials |
| Emergency revocation / compromise response | Compromised/at-risk credential is revoked immediately, with no grace exemption; a new credential may be issued only after revocation | Existing `credential.revoke` protocol + this contract | **Never**; replacement is a post-revocation action |
| Application-credential replacement | Application authentication credential pointer/epoch changes atomically (zero overlap) | v2.2 §08 and DEC-03 | M1 app credential overlap is always zero; not governed by `rotation_grace_seconds` |

A credential rotation **does not** rotate the HMAC key. A replacement binds the currently selected active `bearer-verifier` key version at its own issuance under DEC-04/DEC-07 and the M1.1 HMAC profile; the old credential keeps its exact recorded key version unless that key is separately retired.

### 1.2 Approval classification

| Item | Classification | Notes |
|---|---|---|
| M1.1 token format, secret/public-ID bytes, bearer-verifier v1 HMAC | Previously approved/existing implementation contract | No crypto/HMAC change is introduced by this document |
| M1.2 existing `rotation_grace_seconds` composition (`MIN`, `0` for single-use, global default `0`) | Existing implemented policy field | Remains credential overlap grace only; not an automatic schedule |
| Existing M1.3 lifecycle states `created`, `active`, `suspended`, `consumed`, `expired`, `revoked` and terminal states | Existing canonical architecture baseline | Rotation adds persisted workflow metadata and proposed expiry-reason extension; no new lifecycle status is proposed |
| DEC-04/07/08/09/16 directions, global lock order, six-stage protocol | Owner-approved/finalized baseline | Reused unchanged; new event types and target details below require registration approval |
| Automatic-rotation policy fields/bounds/defaults/due semantics; credential override rules; policy-change behavior | **New recommendation — owner approval required** | §3 |
| Replacement issuance/`created` activation model, grace/zero-overlap lifecycle semantics, expiry-reason extension, one-open-rotation constraint | **New recommendation — owner approval required** | §4–§5 |
| Rotation idempotency profile `udas-rotation-v1`, same-key responses, retention/reuse | **New recommendation — owner approval required** | §6; reconciles DEC-10 recommendation, which is itself owner-pending |
| New critical IRA event types (`credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule`) and gate targets | **New recommendation — owner approval required; protocol-schema registration required before enablement** | §7; doc 17 event registry is closed and cannot be bypassed |
| Emergency-compromise workflow, key-retirement interaction, audit classes | **New recommendation — owner approval required**, reusing approved revocation/no-grace/key-registry directions | §8–§9 |
| Numeric global interval min/max, default interval/grace, scheduler cadence, delivery window, retention duration, capacity quotas, alert thresholds | **Deployment/owner configuration** | §3, §6, §10; missing/invalid mandatory config must fail startup |
| Logical relation/constraint field names, indexes, RLS wording, SQL/procedure mechanics, test fixtures, canonical JSON test vectors | **Architect-owned executable blueprint design requiring later schema/execution approval** | §6.4, §10; no SQL is provided here |
| Any implementation, schema, migration, real Vault/IRA behavior, or test execution | **Not approved / not performed** | All tests below are `PROPOSED — NOT EXECUTED` |

## 2. Invariants

1. A replacement credential is issued independently with fresh CSPRNG public ID and secret uses the exact M1.1 bearer-verifier v1 format and the existing M1.1 `KeyProvider` contract. No existing credential's plaintext secret is reused, derived, or reconstructed.
2. Replacement issuance never authorizes the replacement. Authorization becomes eligible only after activation's six-stage gate is finalized (S5); the replacement is non-authorizing while `created` or while any applicable gate is unresolved.
3. Old credential validity during grace is finite and bounded by the earlier of its immutable `expires_at` and the persisted `rotation_grace_deadline_at`. The deadline is fixed at activation S3 and is never extended by worker downtime, retries, delivery outcomes, activation delay, or recovery.
4. In zero-overlap mode there is no instant at which both old and replacement credentials are authorized. Activation S3 atomically moves old to terminal and replacement to active under one rotation gate; only S5 finalization makes replacement eligible, while the unresolved gate denies both.
5. At most one nonterminal replacement relationship/rotation per old credential can exist. Concurrent workers, duplicate schedules, and retries cannot create a second replacement credential for the same rotation event.
6. Every critical rotation transition has one stable `event_id`, canonical envelope/digest, pending-deny gate, and at most one terminal IRA record. Physical retries never allocate a new event or replacement. Timeout/lost acknowledgement is indeterminate, never success.
7. Plaintext replacement tokens/secrets never enter PostgreSQL, WAL/backups, logs, audit/outbox, IRA records, metrics, traces, errors, or event payloads. One-time delivery happens only in the S6 response/channel after S5 commits; no later retrieval or re-minting exists.
8. Approved global lock order is preserved; Vault and IRA calls occur outside PostgreSQL locks. A stale candidate, stale key version, unresolved gate, disabled tenant/application, retired key, or invalid pre-state fails closed.
9. Emergency compromise revocation has no grace exemption and cannot be overridden by a pending/grace rotation. Key retirement always wins over credential grace. Vault/IRA/PostgreSQL unavailability never produces an allow or success.
10. DEC-08 shared-profile Level 2 limitation remains: a compromised shared runtime/database identity can execute arbitrary SQL and submit false authorized operations; gates/IRA prove consistency of submitted history, not truthfulness against such compromise.

## 3. Rotation policy and due-time model

### 3.1 Proposed policy fields and hierarchy

Existing policy hierarchy remains global → application → credential restriction, child-only tightening. `rotation_grace_seconds` keeps its existing behavior. The following fields are proposed additions (not implemented in M1.2 code):

| Field | Layer(s) | Proposed composition/validation | Unset/disabled semantics |
|---|---|---|---|
| `automatic_rotation_allowed` | Global only | Boolean, default `false`. Feature gate: if `false`, no application may enable automatic rotation. | Automatic rotation disabled globally |
| `min_rotation_interval_seconds` | Global only | Positive integer deployment baseline; must be at least a configured hard safety floor (recommended initial floor `3600`; owner must approve/adjust). | Required when `automatic_rotation_allowed=true`; otherwise still required for predictable validation if any app enables |
| `max_rotation_interval_seconds` | Global only | Positive integer ≥ min; recommended initial ceiling `31536000` (365 days); owner must approve/adjust. | Required when automatic rotation is enabled; bounds every application/credential effective interval |
| `automatic_rotation_enabled` | Application | Boolean, default `false`. May be `true` only if `automatic_rotation_allowed=true` and a valid interval is configured. | Disabled |
| `rotation_interval_seconds` | Application | Positive integer; required when application automatic rotation is enabled; must satisfy `min <= interval <= max`. | No automatic due time |
| `rotation_interval_seconds` | Credential restriction | Optional tighter interval only: if set it must satisfy `min <= value <= application effective interval`; effective interval is the minimum non-null application/credential value. | Inherits application interval; cannot lengthen or disable |
| `rotation_grace_seconds` (existing) | Global/application/credential | Existing `MIN` composition; `0` if single-use. When automatic rotation is effective, `0 <= grace < effective interval` is proposed. | `0` = zero-overlap activation |

Additional rules:

- A credential restriction cannot enable automatic rotation when the application did not enable it, cannot lengthen the interval, cannot raise grace above the effective application/global value, and cannot weaken other M1.2 restrictions. Credential-level `single_use=true` forces effective grace `0`.
- **Single-use credentials are exempt from scheduled automatic rotation.** A consumed single-use credential is terminal and is never automatically replaced. An unused single-use credential may be manually rotated only with zero overlap; its replacement is a new credential.
- Policy validation must reject enabled automatic rotation with missing/out-of-bounds interval or `grace >= interval`; single-use application policies may remain configured but scheduled eligibility excludes affected credentials.
- Automatic rotation requires a finite credential lifetime. A credential whose effective policy/validity has no finite `expires_at` is ineligible for automatic rotation (manual rotation/issuance must then rely on explicit policy and never creates an indefinite grace). Deployment/owner may require finite TTL whenever automatic rotation is enabled.

### 3.2 Anchors, due times, and authoritative clock

- Each credential durably records: immutable policy snapshot binding, `rotation_interval_seconds` effective at its activation, `rotation_grace_seconds` effective at its activation, `rotation_anchor_at` (activation time), and `next_rotation_at = rotation_anchor_at + effective_interval`. Initial registration activates at S3; replacement activation sets these at its own activation S3. The anchor is never reset by lookup, failed rotation, worker restart, or a missed sweep.
- The **PostgreSQL database clock** sampled once immediately after acquiring required target locks (`clock_timestamp()` semantics) is authoritative for due/eligibility/activation/deadline decisions. Scheduler timestamps, API-supplied time, worker leases, and cached application clocks are hints only and never authorize.
- A credential is **rotation-due** when it is `active` and `now >= next_rotation_at`. Exact boundary is due at equality. It is **not due** while suspended or for any terminal/ineligible state.
- **Missed intervals:** scheduler downtime or repeated skipped sweeps never produce multiple catch-up replacements. When `now` is past one or many intervals, at most one rotation is due; after a successful rotation, the replacement gets a new anchor at its activation. There is no back-dated chain of rotations and no automatic due-time drift.
- A rotation request is an operation-now decision; it does not reserve eligibility. The final S3 lock recheck re-evaluates status, expiry, due condition, open-rotation uniqueness, policy snapshot, key state, tenant/application state, and gates using the fresh post-lock clock sample.
- Timezone-aware UTC instants are stored; display timezone is irrelevant. Database clock rollback/skew is an operational integrity fault: stored terminals cannot be reactivated, deadlines are absolute, and health checks must fail closed for affected rotation operations if clock integrity cannot be established.

### 3.3 Eligibility and treatment of non-active states

Automatic due selection and manual rotation require all of the following under the final lock: tenant and application enabled/active; credential `active`; not expired (`now < expires_at` when finite); not consumed; no pending rotation/activation gate affecting it; no open nonterminal rotation where it is the old credential; it is not already marked rotated-out/grace-only; effective policy snapshot supports rotation; a current `active` bearer-verifier key version exists for the tenant/application/purpose and its registry/scope gate is resolved; and an approved one-time delivery path is available before starting issuance.

| Current credential state | Scheduled due | Manual rotation | Notes |
|---|---|---|---|
| `created` (pending initial/replacement) | No | No | Only its issuance/activation workflow may activate or abort/revoke it |
| `active`, before due | No | Yes (authorized) | Manual request must still pass eligibility; emits audit/recovery event |
| `active`, due | Yes, at most one open rotation | Yes | Concurrent triggers coalesce/conflict; no duplicate replacement |
| `active` during grace as old rotated-out credential | No | No | Old credential cannot start another rotation; replacement owns future schedule; original expiry/grace/suspension/revocation still apply |
| `suspended` | No | No | On reactivation, existing `next_rotation_at` remains; if already due it becomes due immediately. Suspension never resets anchor |
| `expired` | No | No | Terminal; no post-expiry automatic replacement or resurrection |
| `consumed` | No | No | Terminal; no automatic replacement of a consumed credential |
| `revoked` | No | No | Terminal; compromise recovery uses explicit post-revocation issuance |

### 3.4 Manual trigger

An authorized control-plane/application operation may request rotation of an eligible active credential before `next_rotation_at`, using the scoped idempotency and six-stage protocol in §6–§7. Manual rotation uses the credential's effective snapshot grace unless the request explicitly asks for a shorter grace (including zero), never a longer one, and cannot target terminal or suspended credentials. Manual trigger cannot force a second rotation while one is open; it cannot override emergency revocation or key retirement. Manual rotation of an unused single-use credential is zero-overlap only.

### 3.5 Policy changes on existing credentials

- Policy mutations create a new immutable policy version and are security-relevant `policy.security_change` critical transitions (with IRA gate/audit) when they alter authorization or rotation behavior. Existing credentials keep their immutable policy snapshot and persisted interval/anchor/next-due/grace; policy changes do **not** silently rewrite existing schedules or grace deadlines.
- New credentials and replacements issued after the policy change use the new policy version/snapshot (a replacement's own activation resets its own future schedule using its issuance policy).
- **Tightening** an existing credential's interval or grace (or enabling rotation) requires an explicit authorized `reschedule` operation under the six-stage protocol for that credential, producing a new persisted `next_rotation_at`/snapshot binding and audit. It never cancels an open rotation or shortens an already-fixed grace deadline retroactively; the new values apply to the next schedule/rotation.
- **Relaxation or disabling** never loosens an existing credential automatically. Disabling automatic rotation for an application affects new credentials and requires explicit authorized handling of existing scheduled credentials; in-flight/pending rotations still complete or abort only through their own protocol, and an already-created grace deadline is not extended. A policy change cannot remove an unresolved gate or reverse a revocation/expiry.

## 4. Replacement issuance and lifecycle integration

### 4.1 Independent issuance

Replacement issuance reuses the existing M1.1/M1.2 issuance primitives with no wire/crypto change:

- Generate a new 12-byte OS-CSPRNG public ID and a new secret of the effective `secret_length_bytes` (16–32, entropy floor ≥128 bits) as an independent credential. Never copy/reuse the old public ID/secret or derive from it.
- Format `udas_b1_<16-char-public-id>_<secret>` exactly as M1.1. Compute one full 32-byte HMAC-SHA-256 bearer-verifier tag with the approved v1 message using the exact active `KeyVersion` selected for `bearer-verifier` in the credential's tenant/application scope. No new HMAC message/algorithm or key profile is proposed.
- Apply the M1.2 effective policy and validity: same tenant/application; non-broadening credential restrictions derived from the old credential snapshot (or tighter authorized request), fresh `created_at`/TTL-derived `expires_at` at issuance/activation according to the issuance contract, fresh use counters, same/current selected active key version, and policy snapshot binding. A replacement never inherits the old credential's remaining use counter or old expiry timestamp.
- Persist only the replacement public ID, verifier metadata (tag + exact immutable key version/purpose/scope binding), non-secret policy/lifecycle fields, and replacement relationship. Plaintext token/secret/candidate verifier input stays in process memory until one-time delivery and is never persisted or logged.
- A public-ID collision retries bounded generation before commit; only the winning committed event creates a replacement.

### 4.2 Proposed lifecycle extension using existing states

No new credential status is introduced. The canonical `created` state becomes representable as a durable, non-authorizing record for a pending replacement (and pending initial issuance when integrated later). Proposed lifecycle/validator extensions:

- `created → active` only through successful replacement activation S3 (or initial issuance S3); `created` never authenticates and cannot be reactivated/used.
- Zero-overlap activation atomically performs replacement `created → active` and old `active → revoked` (`revoked_at = activation state-commit instant`, proposed stable reason code `rotation_superseded`, linked to the replacement relation). Old becomes terminal; no grace.
- Grace activation atomically performs replacement `created → active` and records immutable old `rotation_grace_deadline_at`; old stays `active` during overlap until the deadline (`active → expired`, proposed reason code `rotation_grace_expired`) or earlier natural expiry (`expired`), suspension/revocation, or consumption.
- Old `suspended` during grace may still transition to `expired` at deadline/expiry; terminal states remain terminal. Existing `active/suspended` suspension/revocation semantics continue unchanged.
- Lifecycle validators/repository must permit proposed `expired` records whose terminal bound is the earlier of `expires_at` and `rotation_grace_deadline_at`, and must preserve immutable identity/verifier/key/public-ID/creation/policy fields. `revoked`/`expired`/`consumed` never reactivate and cannot be resurrected by recovery.
- Existing M1.3 code creates only `active` registrations and has no `created` persistence, rotation deadline, reason code, or activation workflow. These are required future implementation changes, not present behavior.

### 4.3 Issuance versus adoption and repeated/unacknowledged replacement

- **Issuance is not adoption.** Creating/completing replacement issuance S5 (and even delivering its token) does not change old credential validity or authorize the replacement. Activation is a separate critical transition with its own event/gate.
- Replacement activation requires the old credential to still satisfy activation preconditions under S3 lock: relation/rotation state valid; old not revoked, suspended, expired, or consumed after issuance; key version bound to replacement still `active` for its purpose/scope (not `verify_only`/`retired`); tenant/application active; no conflicting gate; policy/scope unchanged in a way that invalidates the replacement. If any fails, activation is rejected and the pending replacement remains `created` or is explicitly aborted/revoked; a fresh issuance under current state is required.
- If a replacement remains unactivated/unacknowledged, old validity is still bounded by its immutable original `expires_at` (and auto-rotation requires finite expiry). The pending replacement cannot cause old to be extended indefinitely. Repeated rotation requests while an open rotation exists are coalesced/conflicted by §6; after abort/revocation a new authorized rotation uses a new event/idempotency key. Pre-compromise pending replacements are never auto-activated after emergency revocation.
- Activation trigger: an authenticated authorized control-plane request or policy-approved automatic coordinator may start activation only after issuance S5 and a recorded delivery outcome. Definitive delivery failure before token emission rejects activation; unknown/lost response requires an explicit authorized activation/recovery decision and is never assumed delivered. Automatic activation policy must be owner-approved and must not claim the recipient actually received the token; the system records transport outcome only.
- A grace-mode grace period begins from activation S3 state commit, and its deadline is `min(old.expires_at, activation_s3_time + effective_grace_seconds)` (if `expires_at` is finite). Delaying S4/S5 or recovery never extends it. S5 commits before success or normal eligibility is reported; gates deny covered credentials until S5.

## 5. Grace and zero-overlap semantics

Let `G` be the effective `rotation_grace_seconds` fixed in the credential/rotation snapshot and `A` the S3 activation state-commit instant sampled on the database clock with locks held.

**G = 0 (zero overlap):**

1. Before activation S1 commit: old and replacement have their prior states; replacement is `created` and non-authorizing.
2. From activation S1 gate commit through S5: the rotation gate covers old and replacement; any applicable authorization attempt denies both (pending-deny), and replacement remains non-authorizing.
3. In S3 (same transaction): old `active → revoked` with `revoked_at=A` and reason `rotation_superseded`; replacement `created → active`; relationship/deadlines/gate evidence/audit/outbox commit atomically. `A` is the activation state commit; no instant after S5 has both authorized.
4. At S5 finalize commit: replacement becomes eligible (subject to all other checks); old remains revoked/denied. If S5 never finalizes, gate denies both. A lost activation response cannot reactivate old or authorize before S5; retry resolves same operation.
5. Old cannot be reactivated; no grace exception applies.

**G > 0 (bounded grace overlap):**

1. Same pre-S3 behavior: replacement `created`, old continues to authorize until activation S1 gate commit; from S1 through S5 the gate covers both old and replacement and denies both while unresolved (brief fail-closed transition).
2. In S3: replacement `created → active`; old stays `active` but is linked as rotated-out with immutable `rotation_grace_deadline_at = min(old.expires_at if present, A + G)` and grace reason metadata; gate remains `state_committed`. Authorization still denies while gate unresolved.
3. At S5 finalize: replacement becomes eligible; old is eligible only while old state is `active`, both gates are resolved, and database `now < rotation_grace_deadline_at` (and `now < expires_at` if earlier). Exact boundary: at `now >= deadline`, old is denied.
4. Grace-period expiry is enforced authoritatively on every verification/use transaction by the deadline predicate, never solely by a background job. An authorized critical transition (`credential.rotation_grace_expire`) persists old `active/suspended → expired` with reason `rotation_grace_expired` and audit/outbox/IRA evidence; background timing cannot extend or re-enable old.
5. During grace, old remains subject to ordinary suspension/revocation/consumption/expiry (any earlier terminal/deny condition wins immediately). Suspension of old does not extend grace; reactivation of old during grace is governed by existing policy and does not change the fixed deadline. Replacement is independently subject to suspension/revocation/use limits after activation.
6. Recovery after a crash/outage never recalculates or extends the fixed deadline. If an outage spans the deadline, old is already denied at authorization recheck when service resumes; persistence/IRA finalization follows the repair protocol.

**Transition failure:** if activation S3 fails/rolls back, old and replacement remain in their prior states (old unchanged, replacement `created`); retry same activation event or durably abort. After activation S3 commits, it cannot be aborted; complete S4/S5 or keep gate denied under incident handling. A later compensating revocation/issuance uses a new event and never erases evidence.

## 6. Idempotency, concurrency, and atomic replacement relationships

### 6.1 Identities and canonical fingerprint

- Each rotation workflow has a stable `rotation_id` UUID; each critical transition (issuance, activation, grace expiry, revoke/suspend) has a stable `event_id` UUID allocated once in its S1 gate transaction and persisted before any IRA call. Retries and recovered workers reuse them. A different event is never created because a response was lost.
- Manual/API rotation uses the DEC-10 `Idempotency-Key` syntax: one canonical lowercase hyphenated UUID scoped by `(tenant_id, application_id, idempotency_key)` from authenticated context. Scheduled worker requests use a durable worker-assigned canonical UUID idempotency key persisted with the scheduler/rotation request before attempt; retry reuses it. The idempotency key is not a secret or authentication proof.
- Canonical rotation request fingerprint: normalize all response/credential-affecting inputs after validation/defaults — tenant UUID, application UUID, old credential ID, trigger kind (`scheduled`/`manual`), requested activation mode/grace bound (if allowed), requested TTL/validity input (if manual replacement allows explicit input), any replacement credential restriction request, and effective immutable policy version/snapshot reference. Use explicit null/empty values; exclude transport headers, request ID, idempotency key, and timestamps not affecting the credential. Serialize with RFC 8785 JCS UTF-8 under proposed profile marker `"udas-rotation-v1"`, lowercase UUIDs, safe integers, deduplicated sorted set arrays, exact Unicode; digest is `SHA-256(UTF8(canonical_json))` (32 bytes). Persist profile/version and digest; profile changes require a new version. This aligns with but is distinct from DEC-10's `"udas-issue-v1"`.
- Scoped unique `(tenant_id, application_id, idempotency_key)` is a concurrency arbiter but not the only one: the DB also enforces at most one open/nonterminal rotation relationship per old credential and one replacement per rotation.

### 6.2 Same-key/conflict behavior (DEC-10 alignment)

| Case | Required behavior |
|---|---|
| Same key + different fingerprint, any phase | Reject conflict (frozen API equivalent of `409 idempotency_key_reused`); no credential/relationship/event mutation; no new event |
| Same key + same fingerprint while pending/indeterminate (`pending`/`state_committed` gate, or issuance complete awaiting activation) | Return non-success in-progress/indeterminate response with non-secret operation status/retry guidance; never return a token, never start a second event/transition; resolve by existing event/gate |
| Same key + same fingerprint after issuance/activation/terminal completion | Return non-secret completed/duplicate outcome (credential/public IDs, state/status) or `idempotency_secret_unavailable`; **never** re-disclose/re-mint plaintext token |
| Same key after retention expiry and committed cleanup deletion | New request may create a new event/credential; no replay guarantee for old key; cleanup cannot delete tombstones with unresolved gates/events |
| Different key but concurrent open rotation on same old credential | Coalesce to existing nonterminal rotation/status where safe or reject conflict/in-progress (`409 rotation_in_progress` equivalent); never create second replacement |
| Repeated manual trigger after prior rotation completed | Allowed only when old has subsequently terminated and a new eligible credential exists with a new rotation; an old rotated-out/grace credential is ineligible |

Retention/reuse follows DEC-10 recommendation: proposed minimum 30 days after terminal completion, then reuse only after committed cleanup; retention period owner-pending and deployment-configurable. Never delete credential/rotational history or gates required by audit/IRA/legal hold; bounded cleanup must not race an in-flight gate and must preserve referential integrity.

### 6.3 Concurrency and lock order

All rotation S1/S3/S5 transactions use the approved global lock order:

1. application authentication-state rows, when applicable;
2. key-registry rows sorted by immutable `key_id` UUID;
3. credential rows sorted by immutable `credential_id` UUID (old and replacement rows together where both exist; allocate IDs before locks where needed);
4. idempotency rows sorted by scoped key;
5. audit/outbox rows and local counters.

Gates are checked/acquired with their corresponding target row, not as a new earlier lock class. **No Vault, IRA, sleep, retry, or network call occurs while any PostgreSQL lock/transaction is held.** Candidate token/HMAC may be computed outside locks and is revalidated/discarded at S3. Locking behavior:

- Issuance S1 serializes on the old credential row and creates the open rotation claim/relationship + pending gate for the reserved replacement ID and event; its S3 rechecks due/eligibility/open uniqueness under locks and inserts replacement `created` + relation atomically. Concurrent S1 loser sees the open claim/gate and coalesces/conflicts.
- Activation S1/S3 lock old and replacement credential rows sorted, plus the replacement key-registry row(s) by key UUID when revalidating key binding; S3 rechecks old/replacement/key/policy/tenant/application/gate state atomically before switching states/deadline.
- Suspension/revocation/grace-expiry use the credential row as serialization point; existing verification/use checks gates, grace deadline, key state and status under credential lock in the approved order. Zero-overlap activation versus verification/use serializes on old credential row: whichever commits first wins; no verification mutation commits after old revocation/expiry terminal commit.
- Key retirement locks key-registry only and never fans out to credential rows; verification/issuance revalidates key state/epoch under key lock before credential lock. If retirement commits first, old/new operations fail closed even during grace.
- Restart/recovery resumes stored events without holding locks across external calls; SQL/procedure mechanics must enforce these orders and prevent direct bypass.

### 6.4 Logical persistence model (no executable SQL)

Proposed logical relations/fields; exact names/SQL/constraints remain blueprint/executable approval:

| Logical record | Required fields/relationships | Key invariants |
|---|---|---|
| Rotation policy/version | Immutable policy version, layer/scope IDs, existing policy fields, proposed rotation fields, global min/max bounds, timestamps/status | App/credential validation; new version per mutation; credential snapshots bind exact policy version and effective rotation/grace values |
| Credential (extended M1.3) | Existing credential/verifier/public-ID/key-version/policy-snapshot/status/timestamps/counters; proposed `activated_at`, `rotation_interval_seconds`, `rotation_grace_seconds`, `rotation_anchor_at`, `next_rotation_at`, `rotation_grace_deadline_at`, terminal reason code, `rotation_state`/rotated-out marker | Unique public ID per tenant/app; immutable identity/verifier/key binding; finite deadline; created non-authorizing; terminal never reactivates |
| Credential replacement relationship | `tenant_id`, `application_id`, `old_credential_id`, `replacement_credential_id`, `rotation_id`, activation mode (`grace`/`zero_overlap`), `created_at`, `activated_at`, `grace_deadline_at`, disposition/terminal reference | Composite tenant/app FKs; old≠replacement; both same tenant/app; unique replacement source; at most one nonterminal relationship per old; immutable after terminal except disposition |
| Rotation workflow/event | Stable `rotation_id` UUID, critical `event_id` UUID per transition, tenant/app/old/replacement IDs, trigger kind, idempotency binding, fingerprint profile/digest, workflow state (`requested`, `gated`, `replacement_created`, `activation_pending`, `active_grace`, `completed`, `aborted`, `indeterminate` etc. reflecting S1–S5), S1/S3/S5 timestamps, policy snapshot, gate refs, IRA receipt references, delivery-outcome category (no secret) | Unique event IDs; stable across retries; state transitions match gate phases; no secret fields; event id/digest immutable |
| Operation/idempotency binding | Scope `(tenant_id, application_id, idempotency_key)`, operation type, profile/version, fingerprint digest, rotation/event/gate linkage, pending/completed/terminal status, non-secret result references, retention/cleanup metadata | Unique scoped key; immutable digest/profile; no plaintext token; cleanup only terminal/unreferenced by open gate; DEC-10 alignment |
| Pending-deny gate/evidence | Existing doc 17 gate/event/digest/target/operation refs, state/receipts/tx/LSN/outbox references | Same gate/event protocol; immutable evidence; unresolved denies covered targets; tenant-qualified RLS |
| Rotation schedule/index | Persisted `next_rotation_at`/effective eligibility fields; optional scan index/candidate rows | No distributed lease is authoritative; due scan gives candidates only; S1/S3 post-lock recheck and open-relation uniqueness arbitrate |
| Audit/outbox | Transactional class-A audit/outbox records with stable event ID, digest/category, tenant/app/credential/replacement IDs, actor/operation refs, gate/IRA refs | Atomic with S3 state; immutable; no token/secret/HMAC input; at-least-once export with dedup; distinct from IRA |

Tenant/lifecycle constraints: all tenant-owned rows carry non-null tenant/application ownership with composite foreign keys and forced RLS/DEC-08 role separation; system/schema owner alone owns grants; runtime uses controlled procedures for gate/state transitions; tenant isolation prevents cross-tenant replacement, idempotency, gate, schedule, or audit references. Database constraints and lifecycle procedures enforce `created` non-authorizing, terminal immutability, grace deadline invariants, replacement uniqueness, idempotency uniqueness, and event/gate consistency. Recovery/replay can reconstruct missing rows only from authoritative verified history and never invent a new replacement, token, or reactivation.

## 7. IRA and six-stage protocol integration

All critical rotation transitions use the exact six-stage protocol and envelope/phase semantics of [doc 17](17_RECOVERY_DATABASE_CONTRACT.md): S1 gate/operation binding → S2 IRA intent → S3 PG state/outbox/`state_committed` → S4 IRA commit association → S5 gate finalize → S6 report/deliver. New event types (`credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule`) must be registered in the closed protocol schema (and digest/known-answer vectors frozen) before use; existing `credential.revoke`/`credential.suspend`/`policy.security_change` retain their registered semantics:

| Operation | Proposed critical event type/targets | S1/S2/S3 behavior | S5/S6 and recovery |
|---|---|---|---|
| Replacement issuance | `credential.rotate_issue`; gate target reserved replacement credential ID (and rotation claim/old relation identifiers in envelope/targets), scope tenant/app | S1 creates rotation claim/gate/event binding; S3 inserts replacement `created` + relation + audit/outbox + `state_committed`, rechecking old due/eligibility/open uniqueness/key state/policy; no old state/authorization change | S5 completes issuance state only (replacement still non-authorizing); S6 may disclose token once. Crash/retry resumes same event/ID; no duplicate replacement; lost response never re-mints |
| Replacement activation | `credential.rotate_activate`; gate targets old + replacement credential rows (sorted by UUID) and key row where applicable | S3 rechecks all activation preconditions and atomically activates replacement; zero overlap revokes old; grace sets fixed deadline/marks old rotated-out; audit/outbox same tx; gate covers both until S5 | Replacement eligible only after S5; grace starts from fixed S3 activation time; crash/timeout leaves gate denying; after state commit cannot abort, complete S4/S5 |
| Old credential suspension/revocation | Existing `credential.suspend` / `credential.revoke` event types on old credential (with rotation reason code where applicable), plus optional rotation relation update in same S3 | S1 gate denies old immediately; S3 updates old state terminal/suspended and relation disposition if rotation-related; never touches key rows on credential-only op | S5 finalizes; terminal revoke cannot be reactivated; grace deadline does not override |
| Grace-period expiration | Proposed `credential.rotation_grace_expire`; gate target old credential | At deadline authorization already denies by time predicate. Persistence transition S3 sets `expired`/reason + relation completed + audit/outbox; no background-only enforcement | S5 finalizes persistence; crash/outage delays only bookkeeping, never re-enables old; recovery completes same event |
| Authorized reschedule/tightening | Proposed `credential.rotation_reschedule`; gate target exact credential (and policy/application gate as applicable) | S3 updates persisted rotation interval/snapshot binding and future `next_rotation_at` under locks; never cancels open rotation or shortens fixed grace deadline | S5 finalizes; recovery preserves new schedule; no silent retroactive mutation |
| Interrupted rotation | Same `event_id`/digest and rotation workflow; reconcile both authorities | Before S3 abort path uses durable IRA `abort` then gate `aborted`; after S3 cannot abort, resume S4/S5 with exact commit evidence | Never duplicate replacement/state; no new event due to lost ack; unresolved gate denies covered credentials; stale pre-state fails S3 |
| Emergency compromise revocation | Existing `credential.revoke` (immediate, possibly multiple targets) with proposed compromise reason class; no new grace | S1 gate denies compromised credential(s); S2/S3/S4/S5 per protocol; no grace; revocation state commits S3; replacement issuance only as fresh post-revocation operation | S5 reports success; pre-existing pending/grace replacement is not auto-activated after compromise; key retirement (DEC-07) is separate critical event and overrides; recovery/audit preserves evidence |

Additional protocol rules:

- Event payloads carry only non-secret IDs/state/digests/expected pre-state and references; never token/secret/verifier/raw HMAC input/plaintext delivery data. IRA recovery never mints, derives, or reconstructs a secret.
- Per-event stable `event_id`/canonical digest; duplicate identical phase returns original receipt; conflict or out-of-order terminal blocks finalization/quarantines; timeout is indeterminate and gate denies. See doc 17 §3/§5.
- S3 revalidation is authoritative after acquiring locks and fresh clock sample; pre-S1/pre-S3 Vault HMAC candidates are discardable and never authorization. Vault outage blocks replacement issuance (no HMAC) and all verification (fail closed); Vault is never called under PostgreSQL locks.
- Once revocation/expiry/key retirement/application disable is committed/finalized, replay/recovery may never revive the credential or activate a pre-invalidation replacement. A contradiction is an integrity failure requiring incident handling, not last-write-wins.

## 8. Secure delivery and lost-response behavior

- The replacement plaintext token exists only in memory from generation through the single S6 delivery after the issuance gate finalizes. Only the authenticated authorized recipient/channel chosen by the implementation receives it once. No database column, log, metric label, trace, audit/outbox event, IRA envelope, backup, error message, repr, or idempotency record may contain it or any recoverable encoding/HMAC input. Verifier tags may be stored only in the existing verifier metadata contract; they are not disclosure tokens.
- Delivery must use the approved secure transport/channel (TLS/explicit internal profile per later API blueprint) and must not write the token to disk/queue storage at rest. The contract records only a bounded non-secret delivery-outcome category (`not_attempted`, `transport_accepted`, `definitive_failure`, `unknown_lost_response`) and timestamp; it is not proof of recipient possession.
- **Lost response/failed delivery:** if the response is lost after issuance S5/S6, the token is unrecoverable by design. Retry with the same idempotency key returns only non-secret status/credential identifiers, never the token or a second credential. If old is still valid (issuance only or grace), the recipient may have the replacement revoked/aborted (post-activation or pre-activation via critical event) and start a fresh rotation with a new key. If zero-overlap activation already committed and token was lost, old is already revoked and replacement activation may be completed/revoked as authorized; possible availability outage is the accepted cost of no token storage, never resurrect old. The recipient can request fresh post-outage issuance only through an authorized operation.
- **Unacknowledged replacement:** absence of delivery acknowledgement leaves the replacement non-authorizing until authorized activation proceeds; activation does not claim recipient possession. If delivery definitively failed before emission, activation is refused and the pending replacement is revoked/aborted; old maintains its own finite validity/deadline. No automated process may extend old grace/expiry because delivery failed.
- No reusable retrieval endpoint/query exists. Emergency revocation of the replacement requires its non-secret credential ID/status, not its token, and is always allowed through normal authorized revocation.

## 9. Emergency compromise handling

1. **Immediate revocation:** on confirmed/credible compromise, an authorized control-plane/incident operation creates `credential.revoke` (no grace, no waiting for `next_rotation_at`), targeting the compromised credential and any other confirmed credentials. S1 pending gate denies the covered credential(s) as soon as committed; S3 commits `revoked`/`revoked_at` + audit/outbox; S5 finalizes. Any grace deadline, pending replacement, or scheduled due is ignored; suspension cannot be used in place of required revocation.
2. **Pending/grace replacement handling:** pre-existing unactivated replacement or active grace replacement from before the compromise is not automatically adopted as the compromise response. The incident authority determines scope:
   - If the replacement secret/token may have been exposed or its delivery was unacknowledged, revoke/abort the replacement via critical event too.
   - If it was independently generated and verified uncompromised, activation may proceed only through a fresh authorized post-compromise decision (not automatic retry of pre-compromise operation) with audit; if old revocation already committed, activation rule may require re-issuance rather than pre-created replacement. Default fail-safe is to revoke pending replacement and issue a fresh credential after revocation completes.
3. **Replacement issuance after compromise:** only after old revocation finalizes (and any compromised key is retired as needed) may authorized issuance create a new credential using fresh CSPRNG secret/public ID, current policy, and a currently `active` key version for the exact tenant/application scope. Never reuse old secret/public ID/key binding; never remove revocation history. If a new key version is required, DEC-07 key rotation/retirement critical protocol must complete and Vault provide the active physical key before issuance; if unavailable, fail closed.
4. **Key retirement interaction:** if the compromise affects the key version, DEC-07 logical retirement is immediate and authoritative for all bound credentials (issuance and verification reject retired key regardless of credential status/grace). Credential revocation events still record credential-level denial; key retirement does not fan out to credential locks. Vault-side disabling/reconciliation occurs outside locks; failure to disable externally never re-enables logical use.
5. **Vault/PostgreSQL/IRA unavailability:** emergency revocation must fail closed. If PostgreSQL is unavailable, no authorization decision can succeed; if Vault is unavailable, verification MAC work fails closed; if IRA is unavailable, S1 pending gate still denies the targeted credential once committed, but revocation cannot commit/report success or finalize without intent/association receipts. No grace window may be invoked to keep a suspected-compromised credential usable during an outage. Incident operators may use approved fail-closed containment/disablement paths, but no local-only success/fallback is permitted.
6. **Recovery/audit:** every emergency action is class-A critical with stable event IDs, reason class (no sensitive free text/secret), actor/operation reference, key/credential targets, incident reference where stored, and IRA history; restore/replay preserves revocation/terminal state and never resurrects old/pending credentials. Post-incident review reconstructs affected credentials/keys/replacements from non-secret records; no token recovery is attempted.

## 10. Audit, observability, implementation consequences, and proposed validation

### 10.1 Audit and observability (DEC-15 alignment)

Rotation issuance, activation, old termination/grace expiry, emergency revocation, policy changes affecting rotation, and reschedule are **Class A security-state events**: state + immutable audit + transactional outbox commit atomically in S3, never sampled/dropped; critical events also use the IRA gate protocol. Ordinary outbox export is at-least-once with stable event IDs and dedup, separate from IRA. Audit payloads include IDs/status/timestamps/reason codes/policy versions/gate-receipt references and contain no token/secret/HMAC input/key material. Bounded operational metrics/alerts cover due count, issuance/activation outcomes, grace-expiry lag, unresolved gates/IRA lag, delivery outcome category, failed/aborted rotations, and capacity/retention stop conditions; avoid high-cardinality identifiers/secrets in metric labels. Capacity exhaustion/readiness failure must fail closed before state-changing rotation; alerts go to the independent operations channel when configured under DEC-15.

### 10.2 Required implementation changes (after approvals)

- Policy models/validation/composition and immutable policy version persistence for proposed rotation fields, bounds, snapshots, and reschedule semantics.
- Lifecycle model/service/repository extensions for persisted `created` replacements, activation, rotation fields/relation, reason codes, grace-deadline expiry predicate/status, terminal immutability, and tenant-scoped queries.
- Rotation application service/orchestrator: scheduler due scan, manual trigger/idempotency canonicalization (`udas-rotation-v1`), replacement issuance using existing M1.1 primitives, delivery boundary with no storage, activation handler, grace expiry worker, emergency path integration.
- Recovery/IRA/gate integration: protocol-schema registration/vectors for proposed event types, S1–S5 implementation, target/lock order, reconciliation/restart workers, abort handling; Vault/key-selection integration outside locks with DEC-07 state/epoch fencing.
- PostgreSQL logical schema/migrations/roles/RLS/procedures per approved blueprint; idempotency/rotation/schedule/outbox indexes and capacity/quota enforcement; startup/readiness validation.
- Verification path integration: authoritative post-lock checks for credential status, grace deadline, gates, key state, tenant/application state, and use limits; no positive cache bypass; uniform external denial semantics.
- API/control-plane authorization/step-up/route mapping under DEC-13/14, secure one-time delivery contract, status/abort/re-rotate endpoints without token retrieval; audit/alert wiring; cleanup/retention jobs.

No implementation is authorized by this contract. Gate E remains pending.

### 10.3 Proposed validation requirements

**All tests below are `PROPOSED — NOT EXECUTED`.** They require real PostgreSQL with approved schema/roles/RLS/gates, a pinned Vault conformance profile, an independently deployed IRA with durable signed protocol, deterministic crash/fault injection, and separate delivery/audit identities. Unit fakes alone cannot satisfy these rows.

| Test ID | Scope / required cases | Required pass evidence | Status |
|---|---|---|---|
| ROT-01 | Policy composition: global allow/bounds, app interval/grace, credential tightening/rejection, single-use exemption/zero grace, finite-TTL requirement, invalid/missing startup config | Composed snapshots, validation rejects, config startup failure, no crypto/DB called on invalid | PROPOSED — NOT EXECUTED |
| ROT-02 | Due-time/clock/missed intervals/manual trigger: exact boundary `now == due`, multiple missed intervals, suspended/expired/consumed/revoked exclusion, manual early trigger, concurrent eligibility recheck | DB-clock samples, due/eligibility transcripts, at most one replacement, no catch-up duplicates | PROPOSED — NOT EXECUTED |
| ROT-03 | Replacement issuance independence/binding: fresh CSPRNG public ID/secret, exact M1.1 token/HMAC v1, tenant/app/purpose/exact active key binding, policy snapshot, `created` non-authorizing, no plaintext persisted | Row/log/backup/IRA/metrics scans clean; known-answer HMAC profile unchanged; new record in `created` only after S5 | PROPOSED — NOT EXECUTED |
| ROT-04 | Grace and zero-overlap lifecycle: exact S5 eligibility boundaries, S3 fixed deadline, `now >= deadline` denial, old expiry earlier, suspension/revocation during grace, zero-overlap atomic old revoke/replacement activate, no dual acceptance, unresolved gate denies both | Barrier/commit-order matrix, authorization decision traces by exact boundary, terminal state checks | PROPOSED — NOT EXECUTED |
| ROT-05 | Issuance/activation idempotency/concurrency: same key same/different fingerprint, pending/completed/lost-secret responses, N-way manual/scheduler races, different keys on one old credential, retention cleanup race, DEC-10 profile alignment | Idempotency/event/gate rows, one credential per rotation, conflict responses, no token replay | PROPOSED — NOT EXECUTED |
| ROT-06 | Ignored policy change/reschedule rules: tightening explicit reschedule, relaxation no retrofit, open rotation/grace deadline unchanged, new credentials inherit new policy, policy change critical event/gate | Snapshot/due changes only by reschedule, audit/IRA records, pre/post schedules | PROPOSED — NOT EXECUTED |
| ROT-07 | Delivery and lost response: transport failure/unknown/lost after issuance/activation, token unrecoverable, no second credential, no old extension, abort/revoke replacement, zero-overlap outage semantics, no reusable retrieval | Delivery category rows, response transcripts redacted, scan over all sinks, old/replacement outcomes | PROPOSED — NOT EXECUTED |
| ROT-08 | Six-stage crash/timeout/abort at S1–S6 and IRA lost ack/conflict: gate durability, resume same event, no duplicate replacement/state, pre-S3 abort vs post-S3 finalize, restart reconciliation | Stage-by-stage fault matrix, PG LSN/txids, IRA receipts, gate rows, before/after state digests | PROPOSED — NOT EXECUTED |
| ROT-09 | Failure matrix scenarios: PG/Vault/IRA outages, duplicate scheduling, concurrent workers, revoked/expired during rotation, key verify-only/retired, tenant/application disabled, grace expiry during outage, recovery after incomplete rotation, duplicate idempotency payload | All rows in [doc 22](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md) observed exactly; no success on uncertainty | PROPOSED — NOT EXECUTED |
| ROT-10 | Emergency compromise: immediate no-grace revoke, pending/grace replacement handling, fresh post-revocation issuance, key retirement override/no fan-out, Vault/IRA/PG outage fail-closed, audit/recovery no resurrection | Event/gate/key/credential state, denied outcomes during outage, recovery inventory, audit/IRA history | PROPOSED — NOT EXECUTED |
| ROT-11 | Tenant isolation/schema invariants/roles: composite FKs, RLS, one-open-rotation, unique replacement/idempotency/event, immutable identities, runtime cannot direct mutate gates/relations, cleanup/replay preserves history | Catalog/role/RLS checks, negative cross-tenant SQL/API attempts, constraint violation matrix | PROPOSED — NOT EXECUTED |
| ROT-12 | Audit/outbox/capacity: Class A atomicity, stable IDs, no sampling, outbox duplicate export dedup, capacity stop before mutation, IRA/outbox separation, no secrets in any sink | Transaction fault injection, outbox/sink/IRA reconciliation, capacity thresholds, secret scans | PROPOSED — NOT EXECUTED |

## 11. Approval and next-milestone boundary

This contract completes the **logical** automatic-rotation architecture proposal and its failure matrix; it does not approve any new policy field, lifecycle extension, event type, idempotency profile, deployment numeric value, schema/SQL, or implementation. The owner must explicitly approve the recommendations marked in §1.2, select deployment numeric bounds/retention/delivery policy, and preserve ADR-021 as Proposed until the separate ADR/Gate E process. The next milestone remains the consolidated PostgreSQL implementation blueprint covering the full credential lifecycle (including automatic rotation once approved); no executable migration may claim approval before that review and the remaining DEC-10/15/etc. approvals. No ADR status, finding verdict, test count, or readiness claim is changed by this document.
