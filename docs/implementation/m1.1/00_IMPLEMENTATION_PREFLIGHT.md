# UDAS M1.1 Implementation Preflight

**Scope:** pre-implementation review for the limited cryptographic foundation. This document does not change ADR status or approve the full M1 platform.

## Canonical inputs inspected

Reviewed the architecture dossier and v2 consolidated specification, relevant original numbered documents (cryptographic architecture, bearer engine, token format, key management, security requirements and threat model), ADRs 001–021, the v2.1 remediation set, the v2.2 remediation set, and the v2.2 independent security audit. ADR-001 through ADR-006 are approved; ADR-007 through ADR-011 are reconciled records; ADR-012 through ADR-021 are proposed/deferred as their files state. No status is changed here.

## Requirements sufficiently specified for this component

- Bearer secret bytes are generated with an OS-backed CSPRNG; minimum is 16 bytes (128 bits), default is 32 bytes; no character composition rules.
- For raw bytes, theoretical generated entropy is 8 bits per byte under the uniform CSPRNG assumption. For independently and uniformly sampled alphabet characters, theoretical entropy is L × log2(N). Statistical output tests do not establish entropy.
- Alphabet selection must avoid modulo bias; Python's secrets APIs are suitable OS-randomness interfaces.
- HMAC-SHA-256 output is a full 32-byte tag; no truncation.
- HMAC purpose separation is required. Bearer and application-auth use distinct purposes. M1 does not default to HKDF or an app-derived hierarchy.
- Logical key states are Active, Verify-only and Retired. Active may issue and verify, Verify-only may verify only, and Retired may do neither.
- Core APIs must not expose raw key bytes. A provider boundary is required. Provider outage, unknown key, malformed output and permission failure fail closed.
- Constant-time comparison is required if comparison happens in the UDAS process. Python's standard library hmac.compare_digest is an available vetted primitive for byte strings.
- Cryptographic byte profiles must not pull in FastAPI, PostgreSQL or Redis. No production Vault adapter is authorized by the current unpinned provider profile.

## Public ID and UUID field distinction — owner decision recorded

Canonical M1 sources specify a 12-byte random public ID encoded as exactly 16 canonical Base64url characters. UUID fields such as tenant_uuid and application_uuid use 16-byte RFC 4122/network-order representation:

- docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md §§9.2, 9.5 and 10;
- docs/architecture/06_CRYPTOGRAPHIC_ARCHITECTURE.md;
- docs/architecture/07_BEARER_ENGINE_SPECIFICATION.md;
- docs/architecture/08_TOKEN_FORMAT_ANALYSIS.md;
- ADR-013 and ADR-015.

ADR-013 separately says UUID fields use 16-byte network-order bytes, but explicitly specifies public_id as 12 bytes. These refer to different identifier types; the canonical documents are not contradictory on this point. The prior implementation task introduced the conflicting 16-byte-public-ID instruction. The owner decision dated 2026-12-24 resolves the requested contract in favor of the canonical 12-byte public ID and approves the exact bearer-verifier v1 message profile and both known-answer vector fixtures. See [02_PUBLIC_ID_AND_HMAC_DECISION.md](02_PUBLIC_ID_AND_HMAC_DECISION.md) and [02_APPROVED_CONTRACT_RECONCILIATION.md](02_APPROVED_CONTRACT_RECONCILIATION.md).

## Other unresolved decisions and limits

- The bearer-verifier v1 HMAC message profile and both proposed known-answer vector fixtures are owner-approved dated 2026-12-24. Independent vector reproduction is recorded in [02_PUBLIC_ID_AND_HMAC_DECISION.md](02_PUBLIC_ID_AND_HMAC_DECISION.md). Provider conformance remains untested and is not implied.
- Vault release, edition, authentication method, ACL and native response encoding are unpinned. No Vault implementation will be created.
- The provider cannot be selected for production. A test-only fake provider can exercise the core contract; no local key provider will be shipped as a production fallback.
- Native provider version representation is adapter-specific. The provider interface will carry an opaque native-version label and immutable logical UUID without parsing or inferring provider semantics.
- Public-ID collision retry, credential lifecycle/database atomicity, tenant authorization, deployment behavior and full authentication flows remain outside M1.1.

## Safe to implement

- OS CSPRNG byte generation and unbiased configurable alphabet sampling.
- Theoretical entropy calculations and minimum-policy enforcement, with explicit distinction from measured randomness.
- Provider-neutral key-purpose/state/version metadata and a narrow KeyProvider protocol with no raw-key getter.
- Generic HMAC-SHA-256 operation routing through that provider protocol, output-length enforcement and constant-time tag comparison.
- Deterministic unit tests using a test-only fake provider and known-answer vector.

## Must remain interfaces, stubs, or out of scope

- Token format/parser and UDAS bearer-message builder are now sufficiently specified by the approved contract, but remain unimplemented under the documentation-only scope of the current reconciliation task.
- Production Vault adapter and lifecycle/control-plane operations: interface only; no pinned conformance profile.
- PostgreSQL registry, issuance, verification, tenant isolation, routes, admin functions, backups and deployment: not part of this authorization.

## Preflight disposition

The public-ID/profile decision is resolved by the owner approval dated 2026-12-24. The token parser and bearer-message builder remain the next implementation scope; this documentation reconciliation does not implement them. Provider conformance, full M1.1 completion and production readiness are not claimed.
