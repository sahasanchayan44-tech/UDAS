# 23 — Development Roadmap

UDAS follows a milestone-driven roadmap. **Phase 0 is the current deliverable.**

---

## Phase 0 — Architecture & Research (Current)
- Standards research, requirements, threat model, ADRs, PostgreSQL schema, API contracts, acceptance criteria.
- **Deliverable:** Approved Architecture Dossier (`UDAS/docs/`).

## Phase 1 — Cryptographic Foundation (`M1.1`)
- OS CSPRNG raw-byte generation, entropy/encoding checks, structured token encoder/parser, HMAC-SHA256, and `KeyProvider` interface with a production provider conformance gate. HKDF-SHA256 is future Mode B only; rejection sampling applies only to a future constrained alphabet. See [Security Remediation v2.1](../security-remediation/v2.1/12_DOCUMENTATION_AND_TEST_SCOPE.md).
- **Deliverable:** Framework-independent `udas.crypto` package + RFC test vectors.

## Phase 2 — Policy & Token Design (`M1.2`)
- Hierarchical policy engine, monotonic restriction validator, immutable `policy_versions`.

## Phase 3 — Credential Lifecycle (`M1.3`)
- State machine (`created`, `active`, `suspended`, `consumed`, `expired`, `revoked`), issuance, rotation, revocation.

## Phase 4 — Verification Engine (`M1.4`)
- 17-step verification pipeline, constant-time checks, atomic PostgreSQL single-use consumption, rate limiting.

## Phase 5 — Backend & Isolation (`M1.5`)
- FastAPI Control/Data Plane routers, PostgreSQL migrations + `FORCE ROW LEVEL SECURITY`, application auth, structured audit logging, Docker Compose.

## Phase 6 — Security Validation (`M1.6`)
- Full execution of [24_ACCEPTANCE_CRITERIA.md](24_ACCEPTANCE_CRITERIA.md): concurrency, fuzzing, RLS isolation, secret-leakage audit, failure injection, external security review.

## Future Phases (Post-M1 — Order Revisited After M1 Security Validation)
- Developer Console UI & Multi-language SDKs (Python, TypeScript, Java).
- TOTP (RFC 6238) & HOTP (RFC 4226) protocol modules.
- Asymmetric Challenge-Response & Device Management (`devices`, `device_keys`, `challenges`).
- Session Management (`sessions`) & Public Website.
