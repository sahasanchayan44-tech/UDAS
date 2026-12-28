# Acceptance Test Quality Review — AT-01 through AT-24

None of these tests was executed. “Testability” below assesses whether the written plan can produce objective pass/fail evidence once an implementation and choices exist.

| Test | Quality assessment | Main gap / required refinement |
|---|---|---|
| AT-01 | Partial | OS API inspection and byte lengths are measurable; “uniformly random” cannot be empirically proven. State static/source review checks approved OS CSPRNG, no application transform bias and exact bytes; statistical testing is explicitly non-evidence. |
| AT-02 | Good direction, partial parameters | Canonical decode/re-encode and zero DB/Vault calls are objective. Boundary range 47–68 and exact per-field byte lengths should be enumerated in vectors; distinguish malformed ASCII from Unicode transport rejection. |
| AT-03 | Partial | Sink list is useful but “enumerated sinks” must name all telemetry, reverse proxy, APM, crash dump, support bundle and backup paths. Define scan completeness and verifier fields. |
| AT-04 | Blocked | Exact profiles are Proposed, not approved; local and Vault result representations must be settled. Input vectors and negative mutations are measurable after approval. |
| AT-05 | Partial | Need exact provider profile, multi-replica scheduling, failed/ambiguous rotation recovery, issuance fence and verification fence. No time bound selected. |
| AT-06 | Blocked | “Declared propagation bound” has no value and logical retirement is commit-based. Separate UDAS registry denial from Vault physical threshold enforcement and test both. |
| AT-07 | Good basic property | Specify isolation/version, deterministic start barrier, duplicate HTTP retries, audit uniqueness and failure injection; exactly one committed transition should be counted, not just HTTP 200. |
| AT-08 | Good basic property | Include N=1, null, near-limit counter, database constraints and lifecycle race; clarify `exactly N` only when sufficient valid attempts and no competing transition. |
| AT-09 | Partial | Scenarios are good. A real database clock is not trivially controllable at exact equality; use a test seam or sufficiently deterministic timestamp/clock harness and declare precision. Clarify expected success when pre-expiry sample commits post-expiry. |
| AT-10 | Good direction | Define lock barriers and exact committed row/version evidence; test direct SQL/admin transition routes and transaction rollback. |
| AT-11 | Blocked | “Explicit role matrix” is absent. List every route/role/action and expected status/response; include enumeration behavior. |
| AT-12 | Partial | Good RLS limitation check. Need all relations including views/functions/partitions/sequence privileges, owner/security-definer execution, pool state, and test role SQL authority. |
| AT-13 | Blocked | Policy truth table is not included. Enumerate each field’s omitted/null/empty/boundary semantics and parent-child merge result before property testing. |
| AT-14 | Partial | Transaction races and lost response are covered. Fix every canonical request field/schema version, retention value and exact first-winner/loser response. Add same-key stale auth and cleanup race. |
| AT-15 | Partial | Atomic DB event/outbox can be tested. “Retries do not lose events” needs a finite fault duration and delivery SLO; poison row capacity and repair are unresolved (NEW-006). Independent ledger events need separate assertions. |
| AT-16 | Blocked | Quotas/proxy grammar/capacity are unselected. Distinguish limiter PG calls from app-auth DB calls; define cluster vs per-process budget, bucket-full policy and measurable resource ceilings (NEW-003). |
| AT-17 | Partial | Failure injection set is useful; exact route-by-route response/readiness and transaction outcome table is not linked. Set bounded timeouts and test commit response loss separately. |
| AT-18 | Blocked | Requires pinned Vault release and exact response parser. Numeric deadlines/retry budgets, supported ACL identity and negative error taxonomy absent. |
| AT-19 | Blocked | Core test is right, but “recovery point covered” cannot be objectively proven without external backup-to-ledger anchor (NEW-001). Extend race and retention cases. |
| AT-20 | Partial | Good sentinel method; same sink-inventory completeness issue as AT-03. Include crash dumps/telemetry export/support bundles and ensure initial response capture is isolated. |
| AT-21 | Partial | Demonstration of limitation is valuable. “Within declared bound” lacks a bound; test exact token revocation propagation and distinguish Vault denial from still-forgeable app response. It proves limitation, not mitigation. |
| AT-22 | Blocked | Forbidden settings are listed but exact valid profile and route matrix/CORS/proxy values are open. Startup tests do not establish admin MFA. |
| AT-23 | Partial | Zero-overlap semantics and atomic replacement are undefined; stale process/cache behavior needs explicit schedule. See NEW-007. |
| AT-24 | Blocked | Thresholds, signer identity, provenance format, license policy and exception rules are pending. Fixtures cannot have stable expected results until policy is pinned. |

## Cross-cutting objective evidence

Each executable test should record fixed software/DB/provider versions, configuration digest, preconditions, synchronization points, expected status and DB effects, timeouts, repeat count, evidence owner and cleanup. For concurrency, transaction order must be established by explicit barriers/commit records, not wall-clock log ordering. For security tests, include negative control and demonstrate test harness cannot bypass production path. Documentation review is not a pass result.
