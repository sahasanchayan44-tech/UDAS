# UDAS Security Remediation v2.1 — Executive Summary

**Status:** Proposed architecture corrections for owner and independent review. No implementation, test execution, ADR approval, or Gate E authorization is claimed.

## Scope and source

This remediation set uses each detailed record in the [independent v2 audit findings register](../audits/v2/09_FINDINGS_REGISTER.md), not only its executive summary. It addresses 14 mandatory findings. It preserves the withdrawn false-positive record V2-VAULT-01 as audit history; it is not part of the 14-finding scope. Existing ADR statuses remain unchanged.

## Proposed architecture decisions

1. Treat application runtime compromise as a complete UDAS authorization-integrity loss during compromise. Offer deployment isolation levels; shared RLS is an accidental-query defense only. Require owner acceptance of shared multi-tenant residual risk.
2. Pin and test a Vault Transit release. Use exact provider-native HMAC representations and explicit version mapping; do not call unprefixed tag bytes interchangeable with Vault's versioned string. Vault docs currently describe HMAC-only key type, 256-bit default, configurable 32–512 byte key size, and distinct min generation/verification thresholds, but UDAS must confirm the chosen release/configuration. [Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit)
3. Define verification success at a database acceptance point after acquiring required row locks and evaluating current database time. Keep the credential use/audit/outbox commit atomic. Clarify that response delivery can fail after successful commit.
4. Serialize key retirement by a shared database key-version row/epoch check in the final verification transaction. No Vault RPC is performed under that transaction lock.
5. Propose write-ahead independent recovery intent records for revocation/key retirement, acknowledged before PostgreSQL finalization; a pending state fails closed. Restore remains blocked unless ledger sequence/checkpoint completeness is proven. RPO/RTO are owner selections; no general zero-RPO claim.
6. Add bounded pre-auth source/global limits before app DB/Vault authentication, then app, tenant, and credential controls. Apply the same trusted derived IP to authorization; never accept caller-supplied IP.
7. Define exact relational and role invariants, mandatory failure-event categories, issuance idempotency bytes/lifecycle, admin protocol proposal, and release policy proposal.
8. Mark legacy documents non-normative and separate M1 tests from future Mode B and constrained-alphabet tests.

## Finding status summary

No finding is VERIFIED or ACCEPTED_RISK. Several corrections are PROPOSED or READY_FOR_REVIEW as text, but remain unverified. Owner decisions remain for deployment isolation, recovery RPO/availability, Vault release/auth profile, admin recovery, limits, retention, and release trust policy. Full dispositions: [remediation register](01_FINDINGS_REMEDIATION_REGISTER.md).

## Gates

- Gate A: not satisfied; these proposed corrections need review and integration.
- Gate B: not satisfied; Vault profile requires pinning and conformance evidence.
- Gate C: not satisfied; SQL/schema/recovery proposals need owner review and later implementation tests.
- Gate D: not satisfied; acceptance tests remain specifications.
- Gate E: not authorized.

## Work boundary

No application source, migration, Vault configuration, deployment script, or infrastructure was created. No security tests were run. The architecture remains under review.
