# 03 — Tenant Isolation Audit

## Assessment

The v2 specification is candid that RLS driven by `app.current_tenant_id` is spoofable by arbitrary SQL executed through the shared runtime database role. `FORCE ROW LEVEL SECURITY`, explicit predicates, composite tenant foreign keys, and a non-owner/non-BYPASSRLS runtime role reduce accidental cross-tenant access; they do not enforce tenant separation once that role is controlled. This is consistent with PostgreSQL role/RLS semantics and the Level 2 assumption.

## Finding V2-TENANT-01 — High

The shared database/shared application role proposal does not meet a security objective of tenant isolation against the specified application-runtime compromise. This is an acknowledged design trade-off, not a failure to understand RLS. Owner approval is required to accept the residual risk or choose stronger per-tenant boundaries (separate deployment/database/credential roles, with operational costs). Evidence and test are in the [findings register](09_FINDINGS_REGISTER.md#v2-tenant-01).

## Specification gaps

The table list for RLS is present, but exact `CREATE POLICY` predicates, `USING`/`WITH CHECK` clauses, global-row behavior, role grants, and migration/restore ownership are not enumerated. Composite foreign keys are required but their exact key pairs are not listed. These are architecture requirements rather than implemented evidence. Pool connection context cleanup is testable and included in AT-12, but unexecuted.

AT-11 and AT-12 cannot establish isolation against a fully compromised role; they can establish the documented application-layer and accidental-query protections and demonstrate the GUC spoof limitation. Do not interpret those tests as proving Level 2 tenant isolation.
