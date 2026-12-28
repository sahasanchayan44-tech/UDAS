# UDAS v1.1 Correction Changelog

## Scope and baseline

Baseline inventory found the architecture dossier under `docs/`, ADRs `ADR-001`–`ADR-021`, and seven Mermaid diagrams. No audit directory, v1.1 correction-plan file, or separate prior audit artifact was present. The v1.1 plan applied here is the prior conversation correction-plan response. The baseline documents were read before editing; this changelog records documentation changes only.

## Applied documentation changes

- Made KMS MAC issuance and verification distinct in `docs/architecture/15_KEY_MANAGEMENT.md`; documented adapter-specific provider-side verification or local constant-time comparison without assuming a provider API.
- Clarified logical registry versus physical provider authority, fail-closed mismatch behavior, and verify-only/retired semantics.
- Marked exact Mode B envelope/HKDF bytes and exact normative identifier/app-credential byte profiles as blocked where owner approval was required.
- Added PostgreSQL transaction ordering, commit linearization, lock/race semantics, statement-time expiry, and tenant-qualified revocation predicates to lifecycle and verification documents.
- Added M1 schema invariant, role-separation, tenant-FK, RLS, pool-context, idempotency uniqueness, and recovery-ledger requirements to the database and tenancy documents.
- Reconciled state-change audit/outbox atomicity and documented asynchronous at-least-once export with stable event IDs and limits of DB append-only permissions.
- Corrected the API token sample finding: the secret segment is canonical and decodes to 24 bytes; it meets the 16-byte minimum but is not the stated 32-byte default.
- Replaced the vague AT matrix with setup/assertion/pass-condition specifications for AT-01–AT-24. These are specifications only; no test execution is claimed.
- Reconciled the M1 executive summary, testing strategy, bearer idempotency text, architecture diagram rate-limit label, and verification/issuance flow diagrams with the updated text contract.
- Revised ADR-012, ADR-013, ADR-016, ADR-017, and ADR-018 while preserving Proposed status and adding context, decision, alternatives, consequences, security implications, and related findings. ADR-012 now records central M1 verification as the foundational proposal but is not marked Approved.
- Added traceability, remaining blockers, and reconciliation report documents.

## Not changed

- Foundational approved ADRs ADR-001–ADR-006 remain unchanged.
- Historical reconciliation records ADR-007–ADR-011 remain unchanged.
- Proposed ADRs not needed to record an applied correction remain unchanged, including ADR-014/015 and ADR-019–ADR-021. Their Proposed/Open status remains in force.
- `verification-flow.mmd` and `issuance-flow.mmd` were updated to show commit ordering, outbox, and unique idempotency arbitration. Other diagrams remain unchanged because owner-dependent topology details are unresolved and they do not supply normative contracts. Remaining simplifications are listed in the reconciliation report.
- Future-phase console, website, and brand documents remain unchanged and out of M1 scope.

## Validation limits

Documentation searches and reference checks were performed after edits. No application code, dependencies, or security tests were run. No implementation, production-readiness, or independent-certification claim is made.
