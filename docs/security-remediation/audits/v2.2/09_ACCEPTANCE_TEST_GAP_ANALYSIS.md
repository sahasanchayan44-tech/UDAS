# Acceptance Test Gap Analysis

The consolidated plan is substantially better structured than earlier criteria: it calls for pinned versions, fixtures, explicit barriers and evidence, and explicitly says all tests are unexecuted. It remains a plan, not objective runnable criteria. A test title and desired assertion do not prove the test is implementable without additional normative values.

| Area | Current gap | Evidence needed before pass/fail is objective |
|---|---|---|
| AT-01/02 entropy and parsing | CSPRNG API/platform approval and exact parser resource caps are not frozen. | Approved source/API and platform assumptions; deterministic malformed corpus and allocation/call counters. |
| AT-04/05/18 crypto/Vault | Provider release, response grammar, ACL profile and exact vectors are unselected. | Pinned provider config digest, adapter vectors/transcripts, explicit-version and negative ACL probes. |
| AT-06/09 lifecycle | Commit order and post-lock sample are stated, but actual SQL and DB synchronization seam are absent. | Executable SQL, PG build/config, lock trace, DB clock seam and deterministic competing transactions. |
| AT-07/08/10 use/revoke | Exactly permitted depends on schema constraints, side effects and event class. | Frozen DDL, workloads, concurrency repetitions and exact state/event oracle. |
| AT-11/12 tenancy | No exact DDL/route inventory; RLS policy testing cannot be performed on prose. | DDL digest, all object inventory, role grants and generated cross-tenant negative suite. |
| AT-14 idempotency | Fingerprint profile still says freeze syntax/algorithm; owner retention/quota not selected. | API schema/profile, fixed limits, cleanup-race schedules and lost-response oracle. |
| AT-15 outbox | Numeric capacity/retention, Class B treatment and alert channel absent. | Capacity profile including WAL/index/quarantine, poison fixtures, alert receipts and stop-point measurement. |
| AT-16 limiter/IP | Numeric budgets, ingress topology, proxy grammar/CIDRs and error mapping are unresolved. | Frozen profile, network topology, parser corpus, instrumented per-stage call/pool counters. |
| AT-19 recovery | Intent/commit replay ambiguity and external proof model remain. | State-machine oracle, pinned ledger/backup products, signed evidence, WAL-to-event proof and full restore drill. |
| AT-21 compromise | Controlled compromise and chosen isolation tier are not operationally defined. | Threat exercise plan, scoped identities, expected successful attacker actions and objective boundary failures. |
| AT-22 startup/admin | Matrix maps admin tests to AT-22/AUTH IDs, while old AT-22 is startup hardening. | Stable test ID ownership and explicit route/factor suite; avoid ID collision/relabel ambiguity. |
| AT-23 app credential rotation | Commit timeline is clear, but exact authentication final guard and side-effect boundary need specification. | Implemented epoch check and multi-replica schedules, exact accepted set and audit record. |
| AT-24 supply chain | Trust roots and thresholds are owner choices, not fixed. | Verifier policy digest and signed/altered/stale/untrusted/exception fixtures. |

## Traceability weaknesses

The v2.2 traceability table maps findings to test IDs, but several rows map one finding to broad tests that do not explicitly assert every requirement. For example, V2-ADMIN-01 maps to the API matrix and AT-22 although AT-22's original role is startup configuration; tests need stable sub-IDs and a requirement-by-requirement oracle. V2-DB-04 failure-event policy and V2.1-NEW-006 capacity/poison behavior share AT-15, but mandatory failure event classes and capacity stop behavior require distinct assertions.

Test readiness requires a canonical requirements-to-test matrix with a unique assertion per requirement, an implementation owner, fixture/config digest, repeat count, timeout, collected evidence and disposition rule. No run evidence currently exists; no status can be VERIFIED.
