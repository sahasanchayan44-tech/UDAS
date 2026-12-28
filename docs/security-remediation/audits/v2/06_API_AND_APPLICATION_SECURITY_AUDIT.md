# 06 — API and Application Security Audit

## Findings

- **V2-RATE-01 (High):** Application authentication precedes the coarse limiter. If authentication performs PostgreSQL lookup and Vault HMAC, unauthenticated traffic can consume those dependencies before being limited. Require a pre-auth socket/ingress limiter with bounded dimensions, then app-scoped and public-ID limits after authentication/parsing. Avoid unbounded buckets keyed by caller-controlled app IDs. See [finding](09_FINDINGS_REGISTER.md#v2-rate-01).
- **V2-API-01 (Medium):** Verification policy IP restrictions may use “documented app-asserted IP” in `11_VERIFICATION_PIPELINE.md`; caller-asserted IP is not trustworthy for security authorization. Use only socket peer or an explicitly trusted proxy-derived address, or define app context as non-security metadata. See register.
- **V2-ADMIN-01 (Medium):** MFA, session flags, CSRF, RBAC, and fresh-MFA operations are listed, but enrollment, factor assurance, recovery proofing, emergency access, revocation, and administrator lifecycle are open. This is not an implementable admin protocol.

## Additional API concerns

The proposed role matrix contains potentially conflicting authority for application versus platform admin on credential issuance, and labels tenant admin issuance “optional.” Exact routes, role scopes, bootstrap, and deny behavior must be resolved before implementation. TLS 1.3 external is specified; internal TLS versus private-network HTTP remains a deployment choice. CORS is correctly identified as non-authorization. Static application secrets are replayable by design until revocation; zero overlap limits rotation exposure but is not request replay protection.

Trusted proxy requirements are directionally strong: direct peer by default, allowlisted CIDRs, one header, ingress overwrite. The malformed-chain rule still allows “reject or fall back” according to deployment config; choose one normative behavior per profile and ensure the caller cannot influence it.
