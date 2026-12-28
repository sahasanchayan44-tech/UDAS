# M1.1 Public ID and Bearer HMAC Decision Record

**Status: OWNER-APPROVED CONTRACT (2026-12-24); documentation reconciliation recorded.** This decision record does not itself change ADR status or implement a parser/bearer-message builder.

## 1. What the UUID wording means

The reviewed canonical documents are internally consistent on identifier types. The phrase “UUID fields use 16-byte network-order/RFC 4122 octets” refers to fields that are actually UUIDs, such as tenant UUID, application UUID and application-credential UUID. It does not redefine the separately named bearer public ID.

Evidence:

- Architecture Specification v2 §9.1 defines the byte conversion for UUID text.
- §9.2 then lists tenant_uuid[16], application_uuid[16], and separately public_id[12] in the bearer message.
- §9.3 uses three UUID fields, each 16 bytes, for application authentication.
- §10 and Token Format Analysis define the public ID as 12 random bytes, encoded as 16 Base64url characters.
- ADR-013 states both that UUID fields use 16-byte network-order representation and that public ID is 12 bytes.
- ADR-015 explicitly records the 12-byte random public ID direction.

Therefore, UUID network-order bytes and 12-byte public ID describe different identifier types in the canonical corpus. The contradiction arose from the prior implementation task's explicit instruction to use a 16-byte UUID public ID, which conflicts with that corpus.

## 2. Options

| Property | A — 12-byte random public ID | B — 16-byte UUID public ID |
|---|---|---|
| Wire encoding | Canonical unpadded Base64url; exactly 16 characters for 12 bytes. | If Base64url encodes the 16 raw UUID bytes, exactly 22 characters. Canonical UUID text would instead be 36 characters and is incompatible with the existing 16-character public-ID rule. The owner must choose/define this if B is selected. |
| Token size | Prefix udas_b1_ is 8 bytes, separator is 1, public ID is 16, and the 16–32 byte secret encodes to 22–43 chars: total 47–68 bytes. | With Base64url UUID bytes: total 53–74 bytes. With 36-character UUID text: total 67–88 bytes. |
| Collision probability | 96 random bits. Approximate birthday collision probability for n generated IDs in one uniqueness scope is n(n−1)/2^97. At n=10^9 this is about 6.3×10⁻¹². Tenant/application-scoped uniqueness lowers per-scope n. | A UUIDv4 has 122 random bits after version/variant bits; approximate probability is n(n−1)/2^123, about 9.4×10⁻²⁰ at n=10^9. A full 128 random-bit identifier would be lower, but is not a standard UUIDv4 representation. |
| Collision handling | Unique constraint on tenant, application and public ID; regenerate with bounded retries. This is the existing documented behavior. | Still needs a unique constraint and bounded retry. UUID collision is much less likely, not impossible. UUID version/variant and generation policy must be fixed. |
| Database representation | Existing ERD stores public_id as text; the canonical stored form is the 16-character Base64url string. HMAC construction decodes it to 12 raw bytes. DDL must enforce canonical form. | Natural PostgreSQL UUID column if the identifier is a UUID value; alternatively 16-byte binary. Application and database must agree on network-byte-order serialization. |
| Parsing | Decode canonical Base64url and require exactly 12 bytes; encoded length exactly 16. Existing grammar and total length apply. | Decode/re-encode canonical Base64url and require exactly 16 bytes (22 encoded chars), or parse canonical UUID text if selected. Both require changing current lengths and acceptance vectors. |
| HMAC compatibility | Exact compatibility with proposed public_id[12] bearer profile and existing bearer vector. | Changes the bearer message field from 12 to 16 bytes and invalidates the existing bearer known-answer vector. A new profile/vector is required; do not pad, truncate or reinterpret. |
| Existing architecture compatibility | Directly matches v2 §§9.2, 9.5 and 10, crypto architecture, bearer specification, token analysis and ADR-013/015. | Conflicts with each current public-ID size/encoding statement and the proposed HMAC profile. |
| Migration | No format change from the current architecture proposal. It still needs implementation DDL and tests. | A format/profile migration is needed if any tokens or records already exist. Although M1 has no released implementation per current project docs, the wire version and data contract must still be revised before rollout; retaining b1 with changed interpretation risks ambiguity. |
| Security consequences | 96-bit lookup ID is not authentication entropy; the secret independently provides at least 128 bits. Collision risk is handled at persistence boundary. | Larger identifier collision margin but no increase in bearer authentication strength because the ID is public and excluded from secret entropy. Longer token and greater compatibility cost. |

## 3. Recommendation

**Owner-approved choice: Option A — 12-byte cryptographically random public ID, canonical unpadded Base64url, exactly 16 characters.**

Reasons:

1. It follows the existing explicit M1 direction in ADR-013 and ADR-015 and the canonical v2 token format, rather than treating a UUID encoding convention as a public-ID requirement.
2. It preserves the defined token length (47–68 bytes), parser requirements and proposed HMAC field width.
3. The public ID is only an indexed lookup handle, not authentication entropy. The bearer secret already has a documented 128-bit minimum and 256-bit default.
4. The scoped uniqueness constraint and bounded collision retry provide an objective correctness control. The 96-bit identifier collision probability is small at expected system scales and does not permit credential forgery.
5. Option B yields no increase in authentication strength and requires a new encoding choice, profile version/vector, token-size contract and architecture revision.

The owner approved Option A on 2026-12-24. ADR-013 and ADR-015 remain Proposed; their statuses are not changed by this document.

## 4. Owner-approved bearer HMAC message profile

The following is the exact profile approved by the owner on 2026-12-24.

### Fields and byte sequence

1. ASCII bytes UDAS: 4 bytes.
2. One zero byte.
3. ASCII bytes bearer-verifier: 15 bytes.
4. One zero byte.
5. ASCII bytes v1: 2 bytes, the HMAC-message profile version.
6. One zero byte.
7. Tenant UUID: canonical lowercase UUID text decoded to exactly 16 RFC 4122/network-order bytes; no host-endian field swapping.
8. Application UUID: same encoding, exactly 16 bytes.
9. Public ID: raw 12 bytes under Option A.
10. Secret length: unsigned 16-bit big-endian integer, exactly two bytes.
11. Secret: raw 16–32 bytes.

Concatenation:

    ASCII("UDAS") || 0x00 || ASCII("bearer-verifier") || 0x00 ||
    ASCII("v1") || 0x00 || tenant_uuid[16] || application_uuid[16] ||
    public_id[12] || U16BE(secret_length) || secret_bytes

The domain separator distinguishes bearer verification from application authentication and other uses. v1 identifies the message encoding profile; it is distinct from token wire-format version b1 and from the logical/provider key version. The cryptographic purpose is exactly bearer-verifier. Select the exact recorded key version; never infer it from token text or use “latest.” Compute full HMAC-SHA-256 with exactly 32 output bytes; do not truncate.

Option B was not selected. The approved profile uses exactly public_id[12]; changing that width would require a separately versioned message profile and new vectors.

## 5. Known-answer vector reproduction

I independently reproduced the two §9.4 owner-approved vector fixtures with a minimal reference script using Python uuid.UUID(...).bytes, struct.pack(">H", length), and hmac.new(key, message, hashlib.sha256). This script was separate from the M1.1 package/provider test fixture. UUID .bytes supplies the network-order representation. Test key is bytes 00 through 1f, not a production key.

### Bearer vector

- Tenant UUID: 00112233-4455-6677-8899-aabbccddeeff
- Application UUID: 10213243-5465-7687-98a9-bacbdcedfe0f
- Public ID bytes: 00 through 0b
- Secret bytes: 20 through 3f (32 bytes)
- Full message hex:

  55444153006265617265722d76657269666965720076310000112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f000102030405060708090a0b0020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f

- Independently computed HMAC-SHA-256:

  7cd161b3ea16ba9d70aee26e42f80fff5dbb4bf34cbf28220ac88d2a42d395ec

**Result:** matches the owner-approved v2 §9.4 expected message and tag exactly.

### Application-auth vector

This vector is included because it appears beside the bearer vector in the §9.4 table and was approved as a fixture. Approval of this fixture does not, by itself, approve every aspect of the broader application-auth key-management profile. It is not affected by public-ID choice.

- Tenant UUID: 00112233-4455-6677-8899-aabbccddeeff
- Application UUID: 10213243-5465-7687-98a9-bacbdcedfe0f
- Application credential UUID: ffeeddcc-bbaa-4988-7766-554433221100
- Secret bytes: 20 through 3f (32 bytes)
- Purpose/domain: application-auth, profile v1
- Full message hex:

  55444153006170706c69636174696f6e2d617574680076310000112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0fffeeddccbbaa498877665544332211000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f

- Independently computed HMAC-SHA-256:

  61fa9ac29193ba750d323dd5ce8b098053e701ba76cd112a4746e1469fa8551d

**Result:** matches the owner-approved v2 §9.4 expected message and tag exactly.

Vector reproduction confirms byte construction for these fixtures. It does not establish Vault conformance or prove production key custody.

## 6. Compatibility and files requiring owner-directed revision

Option A is approved. Canonical docs now distinguish UUID fields from the 12-byte public ID. Parser and bearer-message implementation remain separate code work.

The documentation reconciliation updated these canonical references:

- docs/architecture/UDAS_ARCHITECTURE_SPECIFICATION_V2.md §§9.1–9.5 and 10, including bearer vector and token lengths;
- docs/architecture/06_CRYPTOGRAPHIC_ARCHITECTURE.md §2;
- docs/architecture/07_BEARER_ENGINE_SPECIFICATION.md §1;
- docs/architecture/08_TOKEN_FORMAT_ANALYSIS.md;
- docs/adr/ADR-013.md and docs/adr/ADR-015.md, preserving their existing statuses unless governance separately changes them;
- relevant schema/acceptance references, including docs/architecture/12_DATABASE_ARCHITECTURE.md, docs/architecture/24_ACCEPTANCE_CRITERIA.md, docs/architecture/UDAS_SECURITY_ACCEPTANCE_MATRIX_V2.md, and token/issuance diagrams;
- docs/implementation/m1.1/00_IMPLEMENTATION_PREFLIGHT.md and 01_IMPLEMENTATION_REPORT.md.

The v2.1/v2.2 remediation material inspected does not choose a different public-ID size; it refers back to the existing token and database contract. The v2.2 audit historically treated the exact token/profile as proposed and called for vector evidence; owner approval recorded here resolves the public-ID choice and bearer profile. Historical audit wording remains historical evidence and was not rewritten.

## 7. Owner approval record

**Approved choice:** Option A, 12 random bytes, 16 canonical Base64url characters.

**Decision recorded:** Option A (12 random bytes, exactly 16 canonical unpadded Base64url characters) and the exact bearer-verifier v1 profile in §4 are approved. Both §9.4 known-answer vector fixtures are approved. UUID fields remain 16 RFC 4122/network-order bytes. Approval date: 2026-12-24.

Canonical architecture reconciliation is recorded in 02_APPROVED_CONTRACT_RECONCILIATION.md. ADR statuses remain unchanged. Parser and bearer-message builder implementation remain out of scope for this documentation task.
