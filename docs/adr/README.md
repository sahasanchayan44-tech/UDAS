# Architecture Decision Register (ADR) Index

Updated per **Architecture Audit v1.0**. Audit disposition recommendations are recorded accurately without fabricating formal Gate E approval.

| ADR ID | Title | Status / Audit Disposition | Scope / Notes |
|---|---|---|---|
| [ADR-001](ADR-001.md) | Multi-Protocol Authentication Scope | Approved | Reconciles with ADR-007 |
| [ADR-002](ADR-002.md) | Self-Hosted First Deployment Model | Approved | Reconciles with ADR-008 |
| [ADR-003](ADR-003.md) | Bearer-First Implementation Milestone | Approved | Reconciles with ADR-009 |
| [ADR-004](ADR-004.md) | Credential-Class Separation | Approved | Reconciles with ADR-010 |
| [ADR-005](ADR-005.md) | Cryptographic Key Isolation | Approved (Conditional — Level 2 KMS Boundary Updated) | Reconciles with ADR-011 |
| [ADR-006](ADR-006.md) | Modular Monolith vs. Microservices | Approved | Preserves framework-independent crypto core |
| [ADR-007](ADR-007.md)–[ADR-011](ADR-011.md) | Historical Reconciliation Records | Approved (Historical) | Retained for register continuity |
| [ADR-012](ADR-012.md) | Central vs. Local vs. Hybrid Token Verification | Proposed (Audit: Approve Central for M1) | Awaiting Gate E sign-off |
| [ADR-013](ADR-013.md) | Structured Opaque Bearer Token Format | Proposed — specific profile and vectors owner-approved 2026-12-24; ADR status remains Proposed | `udas_b1_<12B>_<secret>` |
| [ADR-014](ADR-014.md) | Hierarchical Policy Assignment & Inheritance | Proposed (Audit: Conditional — Composition Specified) | Field rules + `NULL` semantics |
| [ADR-015](ADR-015.md) | Token Public Identifier Design | Proposed — 12-byte ID owner-approved 2026-12-24; DB/test evidence pending | Non-secret lookup ID |
| [ADR-016](ADR-016.md) | HMAC Key Provider and Rotation Strategy | Proposed — Vault preferred; adapter conformance and operation location pending | Explicit issue vs verify operations |
| [ADR-017](ADR-017.md) | Atomic Single-Use Enforcement | Proposed — transaction contract specified; approval pending | `max_uses IS NULL OR ...`; commit linearization |
| [ADR-018](ADR-018.md) | PostgreSQL and Redis Consistency Model | Proposed — fallback specified; recovery ledger open | `503` if both down; independent recovery source required |
| [ADR-019](ADR-019.md) | Application and Administrator Authentication | Proposed — M1 app direction selected; admin details open | Static app credential; separate admin auth |
| [ADR-020](ADR-020.md) | Session Architecture | Proposed (Audit: Approve Deferral) | Deferred past M1 |
| [ADR-021](ADR-021.md) | Credential and Key Rotation Behavior | Proposed (Audit: Conditional — Grace & Compromise) | Default `0`; max ceiling |
