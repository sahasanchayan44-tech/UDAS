# 03 — System Architecture

## 1. System Context
UDAS operates as a self-hosted authentication authority inside customer-controlled infrastructure. Relying applications and administrators interact with UDAS over TLS 1.3.

```mermaid
flowchart LR
    subgraph External["External Actors & Relying Systems"]
        Admin["Platform / Tenant Admin"]
        ConfApp["Confidential Backend App"]
        PubClient["Public Client (Web / Mobile / Desktop)"]
        EndUser["End User / Device"]
    end

    subgraph UDAS["UDAS Self-Hosted Boundary"]
        CP["UDAS Control Plane (/v1/applications, /v1/policies, /v1/admin)"]
        DP["UDAS Data Plane (/v1/auth, /v1/credentials; sessions deferred)"]
        Crypto["Cryptographic Core (CSPRNG, HMAC; HKDF/AEAD future only)"]
    end

    subgraph Infra["Customer-Controlled Infrastructure"]
        PG[("PostgreSQL Primary (Source of Truth + RLS)")]
        Redis[("Optional Redis (Rate Limit / Ephemeral Cache)")]
        KMS["Vault Transit selected initial provider; conformance pending (local provider development-only)"]
        Audit["Structured Audit & SIEM Sink"]
    end

    Admin -->|"HTTPS / TLS 1.3 + Admin Auth"| CP
    ConfApp -->|"HTTPS / TLS 1.3 + App Credential"| DP
    ConfApp -->|"HTTPS / TLS 1.3 + App Credential"| CP
    PubClient -->|"Submits Token to Relying App"| ConfApp
    EndUser -->|"Uses"| PubClient

    CP --> Crypto
    DP --> Crypto
    CP --> PG
    DP --> PG
    DP -.->|"Optional / Non-Authoritative"| Redis
    Crypto -->|"HMAC via KeyProvider; no raw key in UDAS"| KMS
    CP --> Audit
    DP --> Audit
```
*(Source: [system-context.mmd](../diagrams/system-context.mmd))*

---

## 2. Modular Monolith Component Architecture ([ADR-006](../adr/ADR-006.md))

UDAS is structured as a **modular monolith** in Python/FastAPI with strict internal package boundaries:

1. **Transport & API Layer (`udas.api`):** FastAPI routers, request validation, OpenAPI schema, authentication middleware, rate-limiting hooks. Separated into Control Plane and Data Plane router groups.
2. **Domain Services (`udas.domain`):** Tenant & Application Isolation, Hierarchical Policy Engine, Credential Lifecycle State Machine, Security Audit Service.
3. **Protocol Modules (`udas.protocols`):**
   - `bearer` (M1): Opaque token generation, parsing, HMAC-SHA256 verification, atomic consumption.
   - `totp` / `hotp` / `challenge` (Future): Isolated modules with protocol-specific state and verification semantics.
4. **Cryptographic Core (`udas.crypto`):** Vetted primitives with zero dependencies on FastAPI, Pydantic HTTP models, PostgreSQL drivers, or Redis. M1 uses CSPRNG and HMAC; HKDF Mode B and AEAD secret storage are future-only.
5. **Infrastructure Adapters (`udas.infra`):** PostgreSQL repository (with RLS session context), optional Redis rate-limiter, and `KeyProvider` adapters (KMS/HSM/Dev).

```mermaid
flowchart TD
    subgraph Transport["Transport & API Layer (FastAPI)"]
        RouterCP["Control Plane Routers (/v1/applications, /v1/policies, /v1/admin, /v1/audit)"]
        RouterDP["Data Plane Routers (/v1/auth, /v1/credentials; sessions deferred)"]
        AuthMW["App & Admin Auth Middleware + Rate Limiter"]
    end

    subgraph Domain["Domain Services (Modular Monolith)"]
        TenantSvc["Tenant & App Isolation Service"]
        PolicyEng["Hierarchical Policy Engine"]
        LifecycleEng["Credential Lifecycle State Machine"]
        AuditSvc["Security Audit Service"]
    end

    subgraph Protocols["Protocol Verification Modules"]
        BearerMod["Bearer Engine (M1 Primary)"]
        TOTPMod["TOTP Module (Future RFC 6238)"]
        HOTPMod["HOTP Module (Future RFC 4226)"]
        ChalMod["Challenge-Response Module (Future)"]
    end

    subgraph CryptoCore["Cryptographic Core (Framework-Independent Python)"]
        CSPRNG["CSPRNG & Rejection Sampling"]
        KDF["HKDF (future Mode B only)"]
        MAC["HMAC-SHA256 Verifier & Constant-Time Compare"]
        AEAD["AEAD (future secret protocols only)"]
        KeyMgr["Key Version & KMS Adapter Interface"]
    end

    subgraph Adapters["Infrastructure Adapters"]
        PGRepo["PostgreSQL Repository (RLS + Transactions)"]
        RedisAdapter["Optional Redis Rate Limiter (PG Fallback; Fail Closed if Both Unavailable)"]
        KMSAdapter["Vault Transit selected initial provider; conformance pending; local dev only"]
    end

    RouterCP --> AuthMW
    RouterDP --> AuthMW
    AuthMW --> TenantSvc
    AuthMW --> PolicyEng
    AuthMW --> BearerMod
    AuthMW --> TOTPMod
    AuthMW --> HOTPMod
    AuthMW --> ChalMod

    BearerMod --> LifecycleEng
    BearerMod --> PolicyEng
    BearerMod --> CryptoCore
    BearerMod --> AuditSvc

    TenantSvc --> PGRepo
    PolicyEng --> PGRepo
    LifecycleEng --> PGRepo
    AuditSvc --> PGRepo
    AuthMW -.-> RedisAdapter
    KeyMgr --> KMSAdapter
```
*(Source: [component-architecture.mmd](../diagrams/component-architecture.mmd))*

---

## 3. Logical Separation of Control Plane & Data Plane

- **Why separate?** Authentication verification (`/v1/auth/verify`) is latency-sensitive, high-frequency, and must remain available even if administrative workflows or policy-authoring endpoints experience load or are network-restricted to internal VPNs.
- **Deployment flexibility:** In small self-hosted deployments, both planes run in one FastAPI container. In hardened deployments, the deployer can run two separate container groups from the same image using `UDAS_ENABLE_CONTROL_PLANE=true|false` and `UDAS_ENABLE_DATA_PLANE=true|false`, restricting Control Plane ingress to admin networks.
