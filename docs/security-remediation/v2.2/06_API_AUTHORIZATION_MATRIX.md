# API Authorization Matrix

Normative proposal: deny unless an explicit cell grants the action. Object authorization always binds the object’s tenant from authoritative stored state; request tenant IDs and filters cannot expand scope. `P` = platform administrator, `T` = tenant administrator, `A` = tenant auditor, `X` = authenticated application principal, `I` = internal service identity. `✓` allowed subject to listed controls; `—` denied. Every cell maps to test IDs below.

| Action / route class | P | T | A | X | I | Tests / scope |
|---|---:|---:|---:|---:|---:|---|
| Health/liveness public minimal | ✓ | ✓ | ✓ | ✓ | ✓ | AUTH-01; no tenant/state detail |
| Readiness/provider detail | — | — | — | — | ✓ | AUTH-02 internal network/service auth |
| Issue credential | ✓* | ✓* | — | — | — | AUTH-03 tenant/object; step-up for P/T |
| Verify credential | — | — | — | ✓ | I | AUTH-04 app bound to credential tenant; internal caller scope |
| Revoke/suspend/restore credential | ✓* | ✓* | — | — | I* | AUTH-05 tenant binding, step-up, audit; restore only authorized workflow |
| List/read credential metadata | ✓* | ✓* | ✓† | — | I | AUTH-06 tenant filter and field concealment |
| Bulk revoke | ✓* | ✓* | — | — | I* | AUTH-07 explicit bounded selection, step-up; two-person for platform-wide |
| Modify tenant/application policy | ✓* | ✓* | — | — | I | AUTH-08 tenant boundary, monotonic restrictions, step-up |
| Read audit events | ✓* | ✓* | ✓† | — | I | AUTH-09 tenant-scoped immutable view; secrets excluded |
| Export audit | ✓* | ✓* | — | — | I | AUTH-10 step-up, bounded export, dual approval platform-wide |
| Key create/configure/rotate/retire | —* | —* | — | — | — | AUTH-11 lifecycle only via privileged control-plane identity; two-person operator approval |
| Admin user/factor/session management | ✓* | ✓* | — | — | I | AUTH-12 self-service limits; recovery cannot self-approve |
| Administrative recovery | ✓* | ✓* | — | — | I* | AUTH-13 dual control, delay/custody policy, independent audit |
| Idempotency status/replay | ✓* | ✓* | — | — | I | AUTH-14 same tenant/app/key/fingerprint; never re-disclose token |
| Internal ledger/checkpoint/reconcile | — | — | — | — | I | AUTH-15 dedicated identity, signed requests, maintenance gate |
| Internal metrics/diagnostics | — | — | — | — | I | AUTH-16 no secret/tenant enumeration; network-authenticated |

`*` Requires fresh step-up; platform-wide/destructive operation requires two distinct authorized principals. `†` Auditor is read-only and receives redacted fields. Application principal is bound to one application/tenant through stored credential; it cannot choose tenant. Key lifecycle methods are not exposed on user-facing API. Internal service identities have per-operation allowlists, not blanket authority.

## Route inventory and acceptance mapping

The API specification must enumerate every concrete method/path and map to one row above. Unmapped route fails startup/test review. For each route, tests include allowed role, every denied role, absent/expired session, cross-tenant ID substitution, list/filter leakage, bulk boundary, object state transition, audit record, error concealment and rate limiting. AUTH-01–16 correspond row-for-row; each is expanded in [11](11_CONSOLIDATED_ACCEPTANCE_TEST_PLAN.md). Application verification has AT-02/16/17 and authenticated tenant scope. No API route grants control-plane Vault ACL.

Owner must confirm business role assignment, admin origins, factors and approval threshold. Matrix mechanics, deny-by-default and object binding are architect-owned. No route test was executed.
