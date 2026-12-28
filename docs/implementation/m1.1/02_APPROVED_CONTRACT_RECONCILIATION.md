# M1.1 Approved Contract Reconciliation

**Owner approval date:** 2026-12-24  
**Scope:** Documentation and contract reconciliation only. This report does not claim M1.1 completion or authorize implementation beyond the already approved M1.1 scope.

## Recorded decisions

- Bearer public ID: 12 cryptographically random bytes, encoded as exactly 16 canonical, unpadded Base64url characters. It is a non-UUID lookup identifier and is not authentication entropy.
- UUID fields remain 16 RFC 4122/network-order bytes. UUID serialization applies to UUID-typed fields such as tenant, application and application-credential IDs, not to `public_id`.
- Bearer HMAC profile: `ASCII("UDAS") || 0x00 || ASCII("bearer-verifier") || 0x00 || ASCII("v1") || 0x00 || tenant_uuid[16] || application_uuid[16] || public_id[12] || U16BE(secret_length) || secret_bytes`.
- UUID text is canonical lowercase ASCII parsed to network-order bytes. `public_id` is canonical Base64url decoded to 12 bytes. Secret is raw bytes with a two-byte unsigned big-endian length prefix.
- HMAC purpose is exactly `bearer-verifier`; select the exact recorded key version and do not infer it from token text or substitute the latest key. The message profile version `v1`, token version `b1`, and provider/logical key version are distinct.
- Use HMAC-SHA-256 with the full 32-byte output and no truncation.
- Both known-answer vector fixtures in Architecture Specification v2 §9.4 are owner-approved. The bearer profile approval does not, by itself, approve all parts of the broader application-auth key-management profile.
- ADR status fields were preserved.

## Why the identifier wording is consistent

The canonical documents distinguish the types. ADR-013 and Architecture Specification v2 define UUID byte serialization as 16 network-order bytes and separately define `public_id` as 12 bytes. ADR-015 and the token-format documents also define a 12-byte public ID. The earlier M1.1 implementation request to treat the public ID as a UUID introduced the conflict; the approved decision now aligns implementation records with the canonical public-ID contract.

## Files changed

Canonical architecture and contracts:

- `docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md`
- `docs/architecture/06_CRYPTOGRAPHIC_ARCHITECTURE.md`
- `docs/architecture/07_BEARER_ENGINE_SPECIFICATION.md`
- `docs/architecture/08_TOKEN_FORMAT_ANALYSIS.md`
- `docs/architecture/12_DATABASE_ARCHITECTURE.md`
- `docs/architecture/24_ACCEPTANCE_CRITERIA.md`
- `docs/architecture/UDAS_SECURITY_ACCEPTANCE_MATRIX_V2.md`
- `docs/architecture/05_DATA_PLANE.md`
- `docs/architecture/11_VERIFICATION_PIPELINE.md`
- `docs/architecture/13_API_SPECIFICATION.md`
- `docs/architecture/27_GLOSSARY.md`
- `docs/diagrams/database-erd.mmd`
- `docs/diagrams/issuance-flow.mmd`
- `docs/diagrams/verification-flow.mmd`

Decision and implementation records:

- `docs/adr/ADR-013.md` (decision text reconciled; status field preserved)
- `docs/adr/ADR-015.md` (decision text reconciled; status field preserved)
- `docs/adr/README.md`
- `docs/decisions/UDAS_OWNER_DECISION_REGISTER_V2.md`
- `docs/decisions/UDAS_RECOMMENDED_M1_CONFIGURATION.md`
- `docs/decisions/UDAS_OWNER_DECISION_DOSSIER.md`
- `docs/implementation/m1.1/00_IMPLEMENTATION_PREFLIGHT.md`
- `docs/implementation/m1.1/01_IMPLEMENTATION_REPORT.md`
- `docs/implementation/m1.1/02_PUBLIC_ID_AND_HMAC_DECISION.md`
- `docs/implementation/m1.1/02_APPROVED_CONTRACT_RECONCILIATION.md` (this report)

No source code or existing test file was modified. Historical v2.1/v2.2 audit and remediation records were inspected but not rewritten.

## Vector preservation and checks

The bearer and application-auth fixture message hex strings and 32-byte expected tags remain byte-for-byte identical between Architecture Specification v2 §9.4 and the M1.1 decision record. The decision record documents independent reproduction using a minimal Python reference calculation (`uuid.UUID(...).bytes`, `struct.pack(">H", length)`, and `hmac.new(..., hashlib.sha256)`). This is vector arithmetic evidence, not provider conformance or production assurance.

Checks actually performed:

- Searched canonical docs for public-ID references adjacent to “16-byte” or “UUID”, and for `public_id[16]`. Current contract references distinguish the 12-byte public ID from 16-byte UUID fields. The only 16-byte public-ID wording is Option B in `02_PUBLIC_ID_AND_HMAC_DECISION.md`, explicitly labeled as the unselected comparison alternative.
- Compared the four approved fixture strings (two full message hex values and two tags) between the architecture specification and decision record; all four occur unchanged in both.
- Compared ADR status fields against a pre-edit snapshot of all 21 ADRs; all 21 fields are unchanged.
- Inspected the updated canonical architecture, ADR, database, acceptance criteria, security acceptance matrix, diagrams and M1.1 records for the reconciled contract.
- No application tests were run as part of this documentation-only task. No parser or bearer-message builder was implemented here.

## ADR status comparison

All 21 ADR status fields match the pre-edit snapshot, including ADR-013 and ADR-015. Owner approval of the specific public-ID and bearer HMAC contract is recorded in decision text; it does not change either ADR’s Proposed status or satisfy implementation/database acceptance evidence.

## Unresolved issues and boundaries

- The bearer token parser and bearer-message builder remain unimplemented. Existing source code was not changed under this task’s strict scope.
- Acceptance criteria describe future implementation evidence; they were not executed by this documentation reconciliation.
- No production KeyProvider/Vault adapter conformance, key custody, ACL, API behavior, or deployment behavior is established.
- Broader application-auth profile and provider decisions remain distinct from approval of its §9.4 fixture. Its vector is preserved as an approved known-answer fixture, but no broader application-auth implementation is authorized here.
- Database enforcement of canonical public-ID representation and scoped uniqueness remains an implementation/schema validation item.
- The v2.1/v2.2 historical documents may continue to describe the profile as proposed because they record the state of review at their time. They do not override the 2026-12-24 owner approval recorded in the current contract documents.

## Next implementation scope

The next M1.1 code change may implement the parser and bearer HMAC message construction against the contracts above, with deterministic fixture tests and no modification to ADR status. Provider integration, PostgreSQL, FastAPI, Redis, deployment, and M1.2 remain outside this reconciliation. M1.1 is not claimed complete.
