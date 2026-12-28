# 10 — Remediation Roadmap

This is a documentation and architecture sequence, not implementation authorization.

## P0 — Resolve before architecture gate reconsideration

1. **Vault lifecycle:** close V2-VAULT-02. Choose provider versioning topology and authority; specify exact tag/version representation, version-selection calls, and ACL/operator actors. Pin Vault release and publish conformance criteria. V2-VAULT-01 is withdrawn after checking current Transit documentation.
2. **Database linearization:** resolve V2-DB-01/02. Specify post-lock expiration semantics and key retirement fencing. Make deterministic concurrency schedules and expected outcomes normative.
3. **Recovery completeness:** resolve V2-REC-01. Select independent ledger and prove a high-watermark/ack relationship to PostgreSQL commits; set RPO/RTO and outage mode. Until then, restored traffic remains disabled absent a conservative invalidation procedure.
4. **Tenant risk:** resolve V2-TENANT-01. Record owner acceptance of shared-role tenant compromise limitation or make stronger tenant separation a deployment requirement.
5. **Pre-auth resource control:** resolve V2-RATE-01. Specify bounded pre-auth ingress/socket rate limiting before DB/Vault and failure behavior.

## P1 — Complete before Gate D test plans are frozen

6. Fix schema contract: exact composite FKs, constraints, RLS policies, global rows, role grants, pool context, and SQL form (V2-DB-03).
7. Define mandatory audit failure events and outage loss behavior (V2-DB-04).
8. Finalize issuance fingerprint/key retention/reuse and cardinality rules (V2-IDEM-01).
9. Remove caller-asserted IP from security policy evaluation (V2-API-01).
10. Finalize admin authentication, factor recovery and emergency access (V2-ADMIN-01).
11. Pin release signer, provenance, vulnerability, exception, and license policies (V2-OPS-01).
12. Reconcile normative legacy docs and scope AT-01/AT-04 to M1 (V2-CONS-01, V2-TEST-01).

## P2 — External validation and implementation evidence, only after owner authorization

- Provider conformance against pinned Vault versions and ACLs.
- Real PostgreSQL lock/race and schema/RLS tests.
- Recovery crash-boundary and restore drills.
- Proxy, pre-auth rate-limit, and outage tests.
- Admin session/recovery and release pipeline validation.
- Independent security review of implementation and deployment artifacts.

No item above authorizes implementation; owner sign-off and Gate E remain separate.
