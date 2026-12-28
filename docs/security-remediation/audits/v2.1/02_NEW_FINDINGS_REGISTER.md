# New Findings Register

These findings arise from the v2.1 proposal, not the original v2.0 audit. Status: OPEN. No test has been executed.

## V2.1-NEW-001 — High — Restore point is not anchored to an independent ledger sequence

**Evidence:** `docs/security-remediation/v2.1/05_RECOVERY_LEDGER_ARCHITECTURE.md`, “Checkpoint and integrity requirements” and “Restore procedure requirements,” require a high-watermark “applicable to that restore point” but define no durable protocol that binds PostgreSQL backup/WAL LSN or PITR target to an authority sequence. PostgreSQL restore snapshots may predate the latest PG-to-ledger association.

**Scenario:** Restore backup at LSN L. Operator asks ledger for current max sequence S and replays records deemed later than a DB-stored sequence that itself rolled back. There is no trusted way to know whether sequence S includes all events accepted before L, or which ledger events are later than L. Either over-replay or omit a revocation; an omitted revoke can reactivate a credential.

**Required correction:** Define an independently stored backup/PITR anchor protocol: before a backup is declared restorable, bind its immutable backup identity and WAL/LSN coverage to an authority checkpoint; define how PITR targets map to an exact checkpoint/sequence; keep anchors outside PG rollback and retain them at least as long as backups; if mapping is absent or ambiguous, require full retained-ledger replay or remain offline. State how backup creation races with event append are ordered.

**Acceptance test:** AT-19 extension: create backup and record anchor; revoke/retire concurrently around backup/WAL boundaries; restore at points before/after each; delete/rollback PG watermark; prove the exact replay set is independently derived and no traffic resumes on missing anchor.

**Owner approval:** Owner selects service/retention/RPO, but a technical anchor contract is required before choosing. **Status: OPEN.**

## V2.1-NEW-002 — High — Issuance can race key rotation and use a no-longer-active key

**Evidence:** `04_DATABASE_CONCURRENCY_SPEC.md` says “issuance reads Active under a consistent key registry operation” but defines a lock protocol only for verification. `09_IDEMPOTENCY_CONTRACT.md` computes candidate token/verifier before inserting the issuance transaction and does not require final active-state/epoch validation. `03_VAULT_CONFORMANCE_PROFILE.md` allows current provider version behavior with reconciliation.

**Scenario:** Issuer reads K1 Active and computes HMAC; rotation commits K1 Verify-only/K2 Active; issuer commits credential verifier bound to K1. This violates “Active alone issues” at issuance commit and can create credentials dependent on a key intended only for verification. If retirement races, it may create an already unusable credential.

**Required correction:** Specify issuance fencing. Bind candidate verifier to immutable registry key ID/epoch; in the issuance transaction acquire the key registry lock in a globally consistent order and require logical state Active and epoch unchanged before committing credential/verifier/idempotency/audit/outbox. Define retry/discard behavior on stale epoch. If holding key lock across Vault call is prohibited, explicitly accept a bounded stale issue window or use an issuance reservation/fencing token with a final transactional check.

**Acceptance test:** Barrier after HMAC generation and before issuance commit; rotate and retire in both orderings; prove no committed issuance uses Verify-only/Retired key and stale candidates are discarded/recomputed safely.

**Owner approval:** The invariant Active-only issuance is selected; implementation strategy is technical. **Status: OPEN.**

## V2.1-NEW-003 — High — Pre-auth limiter fallback contradicts “no DB operation before limit”

**Evidence:** `06_RATE_LIMITING_AND_IP_TRUST.md` §Ordered control pipeline says the global pre-auth limiter precedes any DB/Vault operation. §Store and failure behavior says PostgreSQL is the limiter fallback when Redis is unavailable. `AT-16` expects blocked pre-auth requests to cause zero DB/Vault calls without distinguishing limiter SQL from credential/application lookups.

**Scenario:** Redis is down. The pre-auth limit performs PostgreSQL upserts. A flood now drives database work before the source/global limiter can reject, or shares the application pool and starves authoritative credential transactions. A test may report “DB call” even though the design relies on DB limiter calls.

**Required correction:** Define separate permitted pre-auth limiter I/O versus forbidden identity/credential DB and Vault operations. Specify dedicated connection pool/role, bounded query cost, global vs per-process algorithm, failure behavior and circuit breaker. If pre-auth PG fallback cannot safely operate during DB stress, fail closed at ingress/global in-memory budget and do not call app auth. Define precise counters for AT-16.

**Acceptance test:** With Redis down and PG healthy, show bounded limiter-query count/pool use and zero app credential/Vault calls for rejected traffic; saturate PG and demonstrate limiter failure does not amplify load or bypass limits.

**Owner approval:** Numerical capacity thresholds are owner/deployer choices; separation semantics are technical. **Status: OPEN.**

## V2.1-NEW-004 — Medium — Vault management privileges and runtime `KeyProvider` operations are not separated

**Evidence:** `03_VAULT_CONFORMANCE_PROFILE.md` says the application runtime should not create/configure/rotate/delete keys and should have HMAC plus required metadata access. The v2 `KeyProvider` contract includes create, metadata, health and retirement methods without defining distinct control-plane identity/client, while ADR-016 and `15_KEY_MANAGEMENT.md` give a broad provider contract.

**Scenario:** An implementation grants one runtime identity all interface operations for convenience. Compromise of the data plane can rotate or alter provider keys, potentially invalidate verifiers, create versions, or expose metadata and cause denial of service. Conversely, removing all management capabilities may make lifecycle workflow impossible without a specified operator path.

**Required correction:** Split capability contracts and identities: data-plane MAC-only methods; privileged control-plane/operator key lifecycle methods; read-only reconciliation identity if needed. Define who invokes each operation, credential custody, audit, approval, and which control-plane actions are never callable by the request-serving process.

**Acceptance test:** ACL conformance using data-plane identity: HMAC allowed only for approved names/algorithms; create/config/rotate/delete/export denied. Separate authorized operator identity succeeds only for approved actions; logs identify principal and operation.

**Owner approval:** Owner selects auth method/custody; privilege separation itself is technical. **Status: OPEN.**

## V2.1-NEW-005 — Medium — API authorization matrix is still absent

**Evidence:** `10_ADMIN_AUTH_AND_RECOVERY.md` says platform admin, tenant admin and auditor are separate and default deny; `13_API_SPECIFICATION.md` and v2 architecture do not provide a complete route × principal × tenant × action matrix. AT-11 asks for conformance to an “explicit role matrix,” but no linked normative matrix is present.

**Scenario:** Different implementations authorize listing, bulk revocation, policy relaxation, key actions, export, and error detail differently; a tenant auditor or application principal obtains an unapproved mutation/read path.

**Required correction:** Publish a normative endpoint/action authorization matrix, including tenant binding, object-level rules, step-up/two-person requirements, response concealment, and internal-only routes. Map each AT-11/22 case to matrix rows.

**Acceptance test:** Generate positive and negative route tests from every matrix row; include cross-tenant identifier substitution and role escalation; fail on any undocumented route.

**Owner approval:** Business role assignments and approval thresholds require owner input; matrix mechanics are architect-owned. **Status: OPEN.**

## V2.1-NEW-006 — Medium — Outbox poison-row retention can exhaust primary storage

**Evidence:** `08_AUDIT_FAILURE_POLICY.md` says poison rows alert and remain visible and retries use bounded backoff but never discard; it also requires bounded queues/cardinality, without a maximum age/quarantine/capacity or operator remediation path.

**Scenario:** A permanently invalid sink record or prolonged sink outage accumulates outbox rows until PostgreSQL storage is exhausted, blocking all credential mutations because state/audit/outbox are atomic. Security-event integrity is preserved at the cost of system-wide denial of service, with no stated capacity threshold or recovery process.

**Required correction:** Define queue capacity/retention and a non-destructive quarantine/repair process that preserves immutable payload and stable IDs; specify when issuance/revocation/verification stops, alarm thresholds, operator capacity expansion, and proof of eventual delivery. Never silently delete required events.

**Acceptance test:** Force permanent poison event and prolonged outage; fill to configured threshold; prove alert and deterministic admission/fail-closed behavior, no payload loss, and successful repair/replay after sink recovery.

**Owner approval:** Retention and availability policy require owner decision; capacity/error mechanics are technical. **Status: OPEN.**

## V2.1-NEW-007 — Medium — Application credential rotation lacks atomic active-credential semantics

**Evidence:** Owner direction DEC-03 requires zero overlap. AT-23 says old credential fails once replacement activation commits, but no application credential schema/unique-active constraint or transaction protocol defines how replacement activates while old is active. `07_SCHEMA_AND_RLS_CONTRACT.md` example allows multiple credential rows with statuses but does not specify a single active credential invariant.

**Scenario:** Two replicas cache old verifier or observe replacement activation at different times; one accepts old credential after activation commit. Or the old credential is revoked before new one is usable, causing outage. If two active rows briefly exist, “zero overlap” is violated.

**Required correction:** Define the authentication linearization source (authoritative DB read/locked state, no positive cache or bounded invalidation), replacement transaction and row/unique invariant; specify whether zero overlap means no instant of simultaneous acceptance or simply no grace after explicit activation. Include response and replica-cache semantics.

**Acceptance test:** Multi-replica barrier tests around activate/revoke commit, with old/new credentials and forced stale cache; verify exact accepted set and no overlap after selected linearization event.

**Owner approval:** Product must confirm availability semantics for replacement; technical fencing/cache rule is architect-owned. **Status: OPEN.**

## V2.1-NEW-008 — Low — Remediation scope count is inconsistent

**Evidence:** 00_REMEDIATION_EXECUTIVE_SUMMARY.md says “addresses 14 mandatory findings”; the remediation register and traceability matrix list 15 original findings, including V2-CONS-01 and V2-TEST-01. The current audit task explicitly asks reassessment of all 15.

**Scenario:** Reviewers or project tracking may treat one low finding as out of scope and close the remediation batch with an untracked issue. It also weakens audit completeness evidence.

**Required correction:** Correct the summary to state all 15 findings are tracked, or precisely explain which finding is excluded and why while retaining its disposition. Reconcile counts in changelog, traceability and gate documents.

**Acceptance test:** A documentation check compares unique original finding IDs in audit register, remediation register, traceability matrix and executive counts; all equal 15 (with the withdrawn false positive explicitly separate).

**Owner approval:** No. **Status: OPEN.**
