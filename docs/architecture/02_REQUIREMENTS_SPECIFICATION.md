# 02 — Requirements Specification

This document distinguishes **Approved Requirements** (mandated by the project charter) from **Proposed Engineering Requirements** (derived for M1 and subject to formal sign-off).

---

## 1. Functional Requirements (M1 — Bearer Authentication Engine)

| ID | Requirement | Status |
|---|---|---|
| **FR-01** | Multi-tenant isolation: support multiple independent tenants, each owning multiple applications. | Approved |
| **FR-02** | Application registration & credential management: confidential apps authenticate via rotatable `application_credentials`. | Approved |
| **FR-03** | Configurable token policy engine: length, charset, entropy floor, TTL, rotation interval, single-use/max-uses, scopes. | Approved |
| **FR-04** | Immutable policy versioning: credentials bind to a specific `policy_versions` snapshot at issuance. | Proposed |
| **FR-05** | CSPRNG bearer token issuance returning the plaintext token **exactly once** to the authorized caller. | Approved |
| **FR-06** | Central verification endpoint (`POST /v1/auth/verify`) validating format, HMAC verifier, status, TTL, revocation, policy, and single-use consumption. | Proposed |
| **FR-07** | Credential lifecycle operations: suspend, reactivate, rotate, and revoke credentials. | Approved |
| **FR-08** | Structured security audit trail for all administrative, issuance, verification, and failure events. | Approved |

> **Automatic rotation contract note (2026-12-27):** The rotation-interval and rotate requirements (FR-03/FR-07) are now detailed only as a **logical contract proposal** in [M1.5 Automatic Credential Rotation Contract](../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [Failure Matrix](../implementation/m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). New policy fields/due-time rules, replacement lifecycle/grace/zero-overlap semantics, event types, delivery, and emergency behavior remain **owner-pending and unimplemented**; ADR-021 remains Proposed and no validation was executed.

## 2. Non-Functional & Security Requirements

| ID | Requirement | Target / Standard |
|---|---|---|
| **NFR-01** | Minimum cryptographic entropy for high-security bearer tokens. | >= 128 bits CSPRNG |
| **NFR-02** | Zero plaintext storage of bearer secrets or application secrets in PostgreSQL or logs. | HMAC-SHA256 verifier only |
| **NFR-03** | Constant-time verifier comparison to prevent timing side-channels. | `hmac.compare_digest` |
| **NFR-04** | Atomic single-use enforcement under concurrent load. | At-most-once via PostgreSQL TX |
| **NFR-05** | Deployment portability. | Docker + PostgreSQL 16+ (Redis optional) |
| **NFR-06** | Transport security in production. | TLS 1.3 (RFC 8446) |
| **NFR-07** | Cryptographic core independence. | Zero FastAPI/DB imports in crypto package |

## 3. Future Milestone Requirements (Post-M1)
- **FR-F1:** TOTP enrollment and verification (RFC 6238) with AEAD-encrypted shared secrets (`credential_secrets`).
- **FR-F2:** HOTP enrollment and counter-synchronized verification (RFC 4226).
- **FR-F3:** Asymmetric challenge-response (`challenges`, `devices`, `device_keys`).
- **FR-F4:** Session credential lifecycle (`sessions`).
- **FR-F5:** Developer Console UI and multi-language SDKs.
