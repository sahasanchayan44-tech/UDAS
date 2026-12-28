# UDAS v1.1 Remaining Blockers

These blockers require explicit owner decisions or provider-specific evidence. Their presence means Gate A–D cannot be declared passed and implementation remains unauthorized.

| Blocker | Required decision/evidence | Affected areas | Tests held |
|---|---|---|---|
| Exact cryptographic profile | Approve canonical tenant/app identifier representation, Unicode policy, application credential IDs/secrets, secret maximum, exact HMAC bytes and known-answer vectors. | `06_CRYPTOGRAPHIC_ARCHITECTURE.md`, `08_TOKEN_FORMAT_ANALYSIS.md`, ADR-013/015/019 | AT-04, AT-23 |
| Mode B provider profile | Select actual providers and document authenticated wrapping operation, exact AAD/wrapped-object format, HKDF salt/info, lifecycle and memory handling. Do not infer capabilities. | `06_CRYPTOGRAPHIC_ARCHITECTURE.md`, `15_KEY_MANAGEMENT.md`, ADR-016 | AT-04, AT-18 |
| Key state propagation | Approve cache policy and maximum retirement propagation time; provide capability evidence for provider disable/audit. | `15_KEY_MANAGEMENT.md`, ADR-016 | AT-05, AT-06, AT-18 |
| DB schema completion | Specify exact RLS policy expressions, nullable global-key access, cross-table verifier/key purpose constraints, index/constraint implementation, owner and maintenance role boundaries. | `12_DATABASE_ARCHITECTURE.md`, `14_MULTI_TENANCY.md` | AT-08, AT-11, AT-12 |
| Recovery ledger | Select independent system, event coverage, integrity/checkpoint proof, retention, acknowledgment guarantee, RPO and restore runbook. | `12_DATABASE_ARCHITECTURE.md`, `19_DEPLOYMENT_ARCHITECTURE.md`, ADR-018 | AT-19 |
| Issuance idempotency | Approve request canonicalization/fingerprint, reservation transaction/lease model, retention and key reuse rules. | `07_BEARER_ENGINE_SPECIFICATION.md`, `12_DATABASE_ARCHITECTURE.md`, `13_API_SPECIFICATION.md` | AT-14 |
| Admin authentication/recovery | Specify MFA factors, enrollment, session rotation/revocation, step-up freshness, recovery authority and multi-admin/host intervention rules. | `04_CONTROL_PLANE.md`, `13_API_SPECIFICATION.md`, ADR-019/020 | AT-11, AT-22 |
| App authentication/rotation | Specify app-secret length/encoding, overlap maximum, rotation boundary semantics, replay protections, public-client restrictions, mTLS scope. | `04_CONTROL_PLANE.md`, `13_API_SPECIFICATION.md`, ADR-019 | AT-23 |
| Rate limiting/proxies | Choose algorithm, thresholds, counter windows, capacity/cardinality bounds, trusted header, malformed-chain handling, direct-ingress rule and outage profile. | `11_VERIFICATION_PIPELINE.md`, `19_DEPLOYMENT_ARCHITECTURE.md`, ADR-018 | AT-16, AT-17 |
| API and transport | Approve endpoint-role matrix, CORS allowlist/method/header rules, internal TLS/mTLS profile, response/body limits, proxy boundary. | `13_API_SPECIFICATION.md`, `19_DEPLOYMENT_ARCHITECTURE.md` | AT-11, AT-22 |
| Audit export/retention | Select sink, delivery acknowledgment/retry policy, retention, integrity evidence, and event categories requiring external export. | `12_DATABASE_ARCHITECTURE.md`, ADR-018 | AT-15 |
| Release policy | Set vulnerability/license thresholds, trusted signing identity, provenance requirements, and artifact retention. | `17_SECURITY_REQUIREMENTS.md`, `24_ACCEPTANCE_CRITERIA.md` | AT-24 |
| Architecture gate approval | Owner must review revised dossier and explicitly grant Gate E. | `24_ACCEPTANCE_CRITERIA.md` | Gate E |

## Operational rule while blocked

Do not begin M1 implementation. Do not represent the architecture as production-ready. A restored database whose completeness cannot be proven stays in maintenance mode. Unsupported KMS operations fail closed rather than falling back silently.
