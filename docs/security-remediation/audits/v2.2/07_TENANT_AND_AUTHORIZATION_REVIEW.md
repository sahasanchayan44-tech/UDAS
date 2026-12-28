# Tenant Isolation and Authorization Review

## Tenant isolation

The documentation now states the central limitation plainly: shared PostgreSQL plus an application-controlled tenant GUC is defense against accidental query omissions, not arbitrary SQL under a compromised shared runtime. A compromised runtime can change tenant context, access DB rows allowed to its role, call Vault HMAC and forge API results. This is a material Level 2 residual risk, not a control validated by RLS. No owner decision selects a stronger tenant isolation tier.

For ordinary bugs, composite tenant-qualified FKs, tenant predicates, forced RLS, least privilege and pool-local context remain useful defense in depth. They need exact DDL, role grants and tests across every table, view, function, partition, sequence and security-definer object. Global key records and tenant binding are especially sensitive; nullable tenant scope alone is not a sufficient relational invariant.

## API authorization

The action-class matrix improves on generic default-deny language and correctly binds objects to stored tenant identity. It prohibits tenant auditors from mutation and application principals from selecting their tenant. But it is not a complete authorization contract because concrete method/path routes are not enumerated, I covers distinct internal duties, and some entries leave internal identities broadly able to revoke, restore, mutate policy and administer recovery. Authentication of each identity, actor delegation, tenant restriction, break-glass scope and object-state predicate need exact definition.

The matrix also places key lifecycle in an all-denied user-facing row, while operator/control-plane flows are described outside the route table. Ensure no hidden admin or internal endpoint bypasses the row mapping. Health/readiness and diagnostics must not leak provider/key/tenant state.

## Administrative recovery

Step-up, WebAuthn user verification, dual control and independent audit are named, but enrollment, recovery challenge binding, factor replacement, quorum membership, session invalidation, emergency custody, delay and self-approval prevention are not specified as a complete protocol. ADR-019 leaves factor/recovery details open; the owner decision register confirms this. They are not testable yet.

## Application credential replacement

The new active-pointer/auth-epoch commit point and no-positive-cache rule are a meaningful zero-overlap definition. However, app-secret HMAC is performed outside the DB lock. Each request must final-check the same auth epoch under the serialization row before it is authorized; merely checking after HMAC is not enough if authentication has already triggered policy reads or protected side effects. The exact decision point and side-effect boundary must be explicit. Stale replicas are forbidden unless commit-consistent epoch proof exists.

## Required evidence

Complete route-to-principal map; exact auth/session mechanisms and internal identity policies; executable RLS and FK tests; cross-tenant identifier substitution; process compromise exercise for each promised tier; and two-replica app-credential rotation tests with stale-state attempts. Current materials are proposals only.
