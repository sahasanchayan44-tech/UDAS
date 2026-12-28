# 02 — Threat Model and Tenant Isolation Proposal

**Status:** Historical proposal; DEC-08 direction selected 2026-12-25 and logical database security contract finalized 2026-12-26 in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md). Threat analysis and proposed validation matrix are in [16_DEC08 Threat Model and Validation Matrix](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). This document does not assert that any model is implemented or tested.

> **DEC-08 resolution note (2026-12-26):** The owner selected both shared and isolated deployment profiles. The practical M1 isolated profile is a per-tenant deployment cell (tenant-specific runtime, dedicated tenant PostgreSQL database — possibly on a shared cluster — tenant-only DB login role, tenant-scoped secrets/network, and tenant-scoped Vault workload authorization). It claims no containment against shared cluster/host/operator/admin, shared physical-base-backup/restore, shared ingress, or shared Vault-administration trust domains unless those are separately separated. Shared-profile arbitrary SQL under the compromised runtime role remains an accepted limitation, not a mitigated boundary. The shared and isolated trust boundaries, tenant-context/RLS rules, and required tests are in docs 15 and 16; all tests remain proposed and unexecuted.

## Threat distinctions

| Adversary | What can be claimed under shared runtime + shared DB role? |
|---|---|
| Accidental missing tenant predicate / ordinary application defect | Explicit tenant predicates, tenant-qualified FKs, forced RLS and role separation can reduce/contain mistakes, subject to correct policies and tests. |
| Unauthorized SQL through compromised application runtime | No tenant boundary if the same role can query all tenant rows and set custom GUC. RLS is not a defense against this adversary. |
| Database administrator / superuser compromise | Database-only integrity and availability cannot be guaranteed; admin can bypass RLS, alter rows/policies and roll back DB state. Independent recovery records can assist rollback detection, not prove all runtime decisions correct. |
| Host infrastructure compromise | Containers, runtime identity, mounted secrets, network and often DB/Vault credentials may be controlled. Application-level controls cannot establish isolation. Requires host/hypervisor/cloud boundary controls and credential revocation. |

Full application-runtime compromise also permits use of any authorized Vault MAC oracle and response forgery. This remains true with per-tenant databases unless the compromised process does not possess other tenants' credentials/identities and infrastructure enforces that separation.

## Isolation alternatives

| Model | Accidental query error | Arbitrary SQL via compromised runtime | DB administrator compromise | Host compromise | Cost / trade-off |
|---|---|---|---|---|---|
| Shared runtime + shared DB role + GUC RLS | Good defense in depth if policies correct | No; caller can set GUC and query tenant rows | No | No | Lowest operational cost; suitable only when owner accepts shared compromise domain. |
| Shared app runtime + separate DB roles per tenant | RLS still helps within each DB role; query routing bugs contained if role choice is bound | Only if runtime cannot obtain/use all tenant role credentials. If all secrets are in the same compromised process/config, separation is not meaningful under full runtime compromise. | No per DB; each DBA can control its instance | No | Moderate complexity, secret/connection pool isolation; insufficient if one runtime holds all tenant credentials. |
| Separate application runtime per tenant + distinct DB role/credential | Strong accidental isolation | Cross-tenant SQL blocked if each runtime possesses only its tenant identity and network/secret policy enforces this | No | Shared host compromise can control all runtimes | Practical self-hosted isolation unit; separate control plane must not reintroduce shared credentials. |
| Separate database instances per tenant + separate runtime/identity | Strongest database-level containment among listed options | Arbitrary SQL confined to tenant DB if runtime identity scoped | DBA of that tenant instance can alter it; cross-tenant DBA separation required | Shared host still common failure domain | High cost/operations; suitable high-assurance tenant boundary. |
| Stronger infrastructure-level isolation (separate host/account/VPC/cluster, runtime, DB and Vault identity) | Strong | Isolated per trust domain if policy truly denies cross-domain access | Separate admin authorities reduce blast radius | Requires distinct infrastructure trust roots; shared hypervisor/provider still residual | Highest assurance/cost; host/cloud control plane remains a common risk unless separated. |

Separate schemas under one shared SQL role are not a security boundary against arbitrary SQL. Separate database roles are only meaningful if a compromised runtime cannot access all credentials or impersonate the others. Process separation without credential/network separation is not enough.

## Recommended practical model

**Proposal:** UDAS may offer two deployment profiles:

1. **Shared-service profile:** one modular monolith and shared PostgreSQL/runtime role; forced RLS and tenant FKs protect against accidental defects. Explicitly state that tenants share the application-runtime and DB-role compromise domain. Owner must accept this limitation.
2. **Isolated-tenant profile:** separate runtime, DB role, and database per tenant trust domain; separately scoped Vault identity and network policy. This is the recommended profile when the requirement is to contain a compromised tenant-facing runtime. For strongest protection against host compromise, place trust domains on separate infrastructure accounts/hosts and independent Vault policies.

This keeps the approved modular monolith and self-hosted direction. It does add deployment profiles and operations. Whether M1 must support the isolated profile or may ship shared profile only was an owner decision (DEC-08); the owner selected both profiles, and the practical tenant-cell definition is finalized in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) §6. No RLS-only guarantee is claimed.

## Acceptance criteria for selected model

- Threat model explicitly names which compromises are contained.
- Shared runtime cannot retrieve other tenant identities/credentials in isolated profile.
- Direct SQL under tenant runtime role cannot read or mutate another tenant DB in isolated profile.
- Shared profile tests demonstrate GUC spoofability, documenting expected limitation instead of passing an isolation claim.
- Host/DB admin compromise remains a documented residual and is addressed only by a stronger infrastructure trust boundary.

AT-11/12/21 need profile-specific fixtures; the DEC-08 validation matrix is [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). No tests have been run.
