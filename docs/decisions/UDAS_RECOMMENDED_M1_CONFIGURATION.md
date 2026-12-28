# UDAS Recommended M1 Configuration

**Status:** Recommendation for owner review only. Nothing here changes ADR status or authorizes implementation.

## Existing approved decisions

These are already recorded as Approved in ADR-001–ADR-006 and are not reopened:

- Multi-protocol architecture with protocol-specific semantics (ADR-001).
- Self-hosted-first deployment (ADR-002).
- Bearer-first M1 (ADR-003).
- Credential-class separation (ADR-004).
- Cryptographic key isolation and separate KMS/HSM trust boundary (ADR-005).
- Modular monolith with framework-independent crypto core (ADR-006).
- PostgreSQL authoritative state and optional/non-authoritative Redis are stated in the architecture dossier; detailed ADR-018 remains Proposed.
- Central verification is the M1 foundational direction in the project brief and Proposed ADR-012; ADR-012 remains Proposed.

## M1 configuration decisions and remaining recommendations

| Area | Recommended M1 profile | Rationale / limit |
|---|---|---|
| Token | `udas_b1_<12-byte public ID>_<secret>`; exactly 16 canonical unpadded Base64url characters encode the 12-byte public ID. | Owner-approved 2026-12-24; public ID is separate from 16-byte network-order UUID fields. |
| Secret | CSPRNG secret 16–32 bytes, 32-byte default; no composition rules. | Minimum 128 bits, default 256 bits. Statistical tests do not prove entropy. |
| Bearer MAC bytes | Exact bearer-verifier v1 profile: ASCII domain/version, 16-byte tenant and application UUID bytes, 12-byte public ID, U16BE secret length and raw secret. | Owner-approved 2026-12-24; both §9.4 vector fixtures approved and independently reproduced. |
| App credentials | Confidential app ID + 32-byte random secret over TLS; purpose-separated HMAC verifier; revoke immediately; zero overlap default. | Simple M1 interface. Static secret remains replayable if stolen; do not claim request-level replay protection. |
| Key hierarchy | Direct per-purpose Mode A HMAC key; full HMAC-SHA-256 tag. | Avoid unnecessary HKDF in Mode A. HKDF only for a separately approved Mode B. |
| KMS/HSM | Stable `KeyProvider` abstraction with one selected and tested Mode A adapter for initial production support. | Avoid false multi-provider claims and no extra service unless deployment requires it. AWS KMS, Google Cloud KMS, and Vault Transit document HMAC operations, but owner must select based on deployment and actual policy. |
| Mode | Mode A only for M1 production; fail closed for unsupported operations. Mode B deferred until provider and exact authenticated wrapping profile are selected. | Best aligned with Level 2 key-isolation intent; still does not stop a compromised authorized runtime from using KMS or forging responses. |
| Key lifecycle | PostgreSQL registry authoritative for logical state; one active key per purpose/scope; verify-only may verify but never issue; retired rejects both. | Provider state separately reconciled; no unbounded positive cache. |
| PostgreSQL | `READ COMMITTED`; row update is lifecycle serialization point; sample expiry time after all required locks using `clock_timestamp()` for the proposed post-lock check; state/audit/outbox commit together. | Explicit commit-order semantics; no response-arrival guarantee. |
| Tenant isolation | App authorization + explicit tenant predicates + FORCE RLS as defense in depth; runtime not owner/BYPASSRLS/superuser; composite tenant FKs. | Explicitly does not resist arbitrary SQL under compromised app role. |
| Recovery | Independent append-only ledger outside DB/runtime credentials; restore fails closed on missing checkpoint/sequence; strict ledger reconciliation before traffic. | System choice and RPO remain owner decisions; do not claim rollback protection until proven. |
| Idempotency | Unique `(tenant_id, application_id, idempotency_key)`; request fingerprint; one atomic transaction for credential/verifier/idempotency/audit/outbox; never replay secret. | Minimal state machine; fingerprint and retention details need approval. |
| Rate limiting | App+trusted source IP coarse limit, then public ID limit; token bucket recommendation; Redis primary optional, PG fallback, 503 if both unavailable; bucket caps/TTL. | Exact quotas depend on capacity; no silent disable. |
| Proxy | Socket peer by default; if behind proxy, exactly one owner-selected header, trusted CIDRs, right-to-left chain parse, malformed chain rejected, direct app ingress blocked. | Small trust surface; exact ingress/header choice remains owner decision. |
| Admin | WebAuthn required for platform super-admin; WebAuthn or TOTP for tenant admin; fresh MFA on key retirement/recovery/policy relaxation; no email-only reset. | Stronger protection for privileged actions; recovery approvals and details need owner decision. |
| API/transport | TLS 1.3 externally; explicit route-role matrix; no wildcard credentialed CORS; internal HTTP only on validated private network, otherwise TLS. | Minimal infrastructure while preserving clear boundaries. |
| Audit | State events and outbox atomically stored; async at-least-once export with stable IDs; independently administered append-only sink; no secrets. | DB append-only grants alone do not protect against DB compromise. |
| Release | Signed artifact/provenance verification, SBOM, SCA and secret scanning; block known exploited/critical issues absent time-limited exception. | Thresholds, trusted signer and license policy still require approval. |

## Decisions still requiring explicit owner approval

1. Exact token and application credential formats, HMAC bytes, identifiers, and vectors.
2. 16–32-byte secret range and 32-byte default.
3. App-secret static replay posture, overlap policy, and whether mTLS/request signing is required.
4. Mode A-only production M1 and initial adapter/provider selection.
5. Mode B deferral, key lifecycle authority, and retirement propagation bound.
6. RLS policy expressions, global key access, DB roles and exact tenant FKs.
7. Recovery-ledger system, checkpoint/integrity evidence, retention, acknowledgment and RPO.
8. Idempotency fingerprint canonicalization, record retention and key reuse behavior.
9. Rate algorithm/thresholds, bucket caps, proxy header and direct-ingress policy.
10. Admin factors, recovery and fresh-auth requirements.
11. API route matrix, CORS origins, internal TLS profile and limits.
12. Audit event retention/sink/verification and release thresholds/signing identity.
13. Formal owner review and Gate E implementation authorization.

## M1 exclusions retained

Do not add TOTP/HOTP verification, challenge-response, full session credential management, device-bound authentication, a developer console, a marketing website, microservices, or a custom cryptographic primitive to M1. The cryptographic core remains independent of FastAPI, PostgreSQL, Redis, and provider adapters while using vetted libraries.

## Readiness

This recommended profile is not approved and is not evidence that AT-01–AT-24 pass. Owner decisions, dossier updates, and an independent re-audit are required before Gate E. Implementation remains unauthorized.
