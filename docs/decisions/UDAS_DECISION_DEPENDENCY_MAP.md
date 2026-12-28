# UDAS Owner Decision Dependency Map

This map shows architectural dependencies; a decision may be discussed independently but cannot be finalized or tested until its prerequisites are fixed. Recommendations remain owner-pending.

## Dependency graph

```mermaid
flowchart TD
    D01[DEC-01 Token and byte encoding] --> D02[DEC-02 Secret length/entropy]
    D01 --> D03[DEC-03 App credential protocol]
    D01 --> D04[DEC-04 HKDF/HMAC hierarchy]
    D05[DEC-05 KMS/HSM provider] --> D06[DEC-06 Mode A/Mode B]
    D04 --> D06
    D01 --> D06
    D05 --> D07[DEC-07 Key lifecycle]
    D06 --> D07
    D07 --> D09[DEC-09 Recovery ledger]
    D08[DEC-08 Tenant isolation/schema] --> D10[DEC-10 Issuance idempotency]
    D01 --> D10
    D03 --> D10
    D15[DEC-15 Audit integrity/export] --> D10
    D12[DEC-12 Trusted proxy] --> D11[DEC-11 Rate limiting]
    D03 --> D11
    D14[DEC-14 API authorization/transport] --> D12
    D14 --> D13[DEC-13 Admin MFA/recovery]
    D03 --> D14
    D09 --> D16[DEC-16 Restore/rollback]
    D07 --> D16
    D15 --> D16
    D17[DEC-17 Release policy]
```

## Dependency register

| Decision | Depends on | Blocks / feeds |
|---|---|---|
| **DEC-01 Token and byte encoding** | UUID identity model; token shape decision | DEC-02, 03, 04, 06, 10; AT-02/04; crypto vectors |
| **DEC-02 Secret length/entropy** | DEC-01 token bounds and policy semantics | Parser bounds, issue policy, AT-01/02 |
| **DEC-03 App credential protocol** | DEC-01 canonical app ID/secret bytes; DEC-04 key purpose | Auth pipeline, DEC-10/11/14, AT-23 |
| **DEC-04 Key hierarchy** | DEC-01 domains and input encoding | DEC-06; all HMAC vectors; rotation design |
| **DEC-05 Provider** | Deployment/customer requirements, supported operations | DEC-06/07; provider-specific conformance and outage tests |
| **DEC-06 Mode A/B** | DEC-04 hierarchy, DEC-05 capabilities, DEC-01 bytes | DEC-07 and AT-04/18 |
| **DEC-07 Key lifecycle** | DEC-05/06, PostgreSQL key registry, DEC-01 version binding | DEC-09/16; AT-05/06/18 |
| **DEC-08 Tenant isolation** | Tenant/app identity schema, DB role model | Logical contract finalized in [M1.5 DEC-08 contract](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) with [proposed tests](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md); executable composite FKs, RLS, tenant context, and tenant-cell isolation remain to be built/tested |
| **DEC-09 Recovery ledger** | DEC-07 key events, DEC-15 event/retention profile | DEC-16 restore procedure and AT-19 |
| **DEC-10 Idempotency** | DEC-01 request canonicalization, DEC-03 caller identity, DEC-08 tenant keys, DEC-15 audit | Issuance transaction/API and AT-14 |
| **DEC-11 Rate limits** | DEC-03 authenticated app ID, DEC-12 source-IP rule, deployment capacities | Verification order and Redis/PG behavior; AT-16/17 |
| **DEC-12 Proxy trust** | DEC-14 ingress topology and header configuration | IP dimension for DEC-11; AT-16 |
| **DEC-13 Admin auth/recovery** | DEC-14 routes/transport, DEC-15 audit | Control Plane authorization and recovery; AT-11/22 |
| **DEC-14 API/transport** | DEC-03 app auth, DEC-12 ingress, future console origin decision | Route authorization/CORS/TLS and startup checks |
| **DEC-15 Audit export/integrity** | Event taxonomy, DB outbox, selected sink/retention | DEC-09/10/13/16; AT-15/19 |
| **DEC-16 Restore/rollback** | DEC-09 ledger, DEC-07 key lifecycle, DEC-15 archive | DR procedure, maintenance readiness; AT-19 |
| **DEC-17 Release policy** | Owner risk tolerance, CI/release identity | AT-24 and production release gate |

## Critical ordering

1. Decide token/app identity encodings and secret bounds (DEC-01–03).
2. Select a real provider and M1 mode, then finish key lifecycle (DEC-04–07).
3. Finalize tenant schema/roles and ledger/audit contracts (DEC-08/09/15/16).
4. Finalize app auth, proxy, rate limits, admin and API profiles (DEC-03/11–14).
5. Close idempotency and acceptance vectors after the inputs above are fixed (DEC-10 and AT suite).
6. Set release policy and separately decide Gate E (DEC-17).

No dependency implies an ADR approval. Changes to approved foundational decisions require a separate explicit owner action and ADR process.
