# UDAS v2.2 Independent Security Audit — Executive Verdict

## Verdict: REMEDIATION PARTIALLY ADEQUATE

The v2.2 remediation materially improves the architecture proposal. It introduces explicit key and credential serialization, pre-auth limiter stages, capability-separated Vault identities, route-class authorization, recovery anchors, and outbox stop rules. Those are substantive design corrections. The set is still not ready for implementation planning: several contracts are proposals with unresolved authority and deployment choices, and important details remain internally incomplete or depend on unselected providers and executable artifacts.

No finding is VERIFIED. No owner has approved an ACCEPTED_RISK. The 23 active findings remain open or partially addressed; this audit does not authorize implementation.

## Main reasons

- **Recovery is not yet a complete proof.** The independent ledger protocol has an intent/PG commit/final-ack sequence, but the state machine and replay semantics for intent-only and PG-committed/final-ack-missing operations are not fully defined. A signed anchor binds backup metadata to `S_PG`, but the verifiable derivation of that watermark and interaction with uncommitted intents remains an assumption. The owner has not selected ledger, retention, RPO/RTO, or availability behavior.
- **Database transaction contracts are clearer but not executable.** Lock order is stated, but the design does not fully specify SQL that safely follows that order under PostgreSQL `READ COMMITTED`; conditional lock acquisition, retry boundaries, external ledger acknowledgements and rollback handling are underspecified. DDL, grants, constraints, exact RLS policies and route inventory remain absent.
- **Authorization is a matrix of route classes, not a complete API contract.** Several cells grant internal identity `I` broad lifecycle operations while elsewhere control-plane key operations are disallowed to user-facing routes. Concrete method/path mapping, actor identity provenance, object-level predicates and privilege boundaries remain to be supplied. Admin enrollment and recovery details are deferred.
- **Important availability and abuse controls need operational numbers and failure semantics.** Rate budgets, audit capacities, poison handling thresholds, timeouts, retention, health gates and recovery service objectives are intentionally unselected. Without fixed parameters, tests cannot yet produce objective pass/fail results.
- **Cryptographic and Vault behavior is accurately marked unproven.** Raw HMAC bytes and key version fields are specified, but concrete adapter encoding, message-vector reproduction, native-version targeting, policy ACLs and the pinned Vault build are not established.
- **Shared runtime compromise remains a product-level isolation limitation.** The remediation documents it rather than solves it. DEC-08 is open; RLS and tenant-bound application queries do not contain arbitrary SQL or response forgery from a compromised shared runtime.

## What v2.2 gets right

The strongest improvements are the final DB fencing for issuance and verification, commit-ordered retirement semantics, post-lock expiry sampling with an explicitly accepted authorization instant, explicit pre-auth limiter I/O separation, independent-provider identity separation, and a clear statement that proposed acceptance tests are not executed evidence. The audit considers these meaningful design progress, not security assurance.

## Conditions before implementation planning

Resolve material owner decisions in [11_OWNER_DECISION_GAPS.md](11_OWNER_DECISION_GAPS.md), close the protocol gaps in recovery, transaction and authorization contracts, reconcile the canonical rules into the source architecture and ADRs, and freeze a test configuration profile with measurable budgets and pinned providers. Then conduct technical validation against executable schema, adapter, route and recovery artifacts. Detailed planning may start only after those prerequisites have a stable, approved target.

## Scope and assurance

This is a documentation audit. Existing architecture, ADR and remediation documents were inspected; no application code, SQL migrations, Vault instance, deployment or runtime test was exercised. The deliverables assess documentation coherence and testability, not actual implementation security, compliance, production readiness or safety to deploy. See [13_EVIDENCE_AND_LIMITATIONS.md](13_EVIDENCE_AND_LIMITATIONS.md).
