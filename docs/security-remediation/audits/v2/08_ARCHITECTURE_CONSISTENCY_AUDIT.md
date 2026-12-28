# 08 — Architecture Consistency Audit

## Findings

- **V2-CONS-01 (Low):** Older `11_VERIFICATION_PIPELINE.md` still refers to UTF-8 validity for token parsing and allows “documented app-asserted IP” for policy checks, while v2 token is ASCII-only and v2 §19 says source IP must be socket/proxy trusted. The old `15_KEY_MANAGEMENT.md` retains an interface convenience method distinct from the desired minimal issue/verify operations. The ADR index and earlier v1.1 blockers also contain historical text. The v2 docs sometimes state the consolidated contract is canonical but do not mark all conflicting legacy passages as superseded.
- **V2-TEST-01 (Low):** AT-01's M1 rejection-sampling vectors and AT-04's RFC 5869 expectation are broader than M1's raw-byte bearer issuance and future-only HKDF; tests need applicability labels to prevent future Mode B requirements from becoming M1 gates.

## Scope and diagram review

The v2 scope keeps TOTP, HOTP, challenge-response, device-bound auth, general user sessions, developer console, website, SDKs, active-active, local stateless verification, and microservices deferred. Admin sessions remain a necessary control-plane mechanism and are not equivalent to implementing general user sessions. Diagrams broadly reflect modular monolith, central verification, optional Redis, and Vault boundary; diagrams cannot resolve missing transaction/provider details.

## Cross-document inconsistencies of consequence

The online verification pipeline says app authentication is first, which conflicts with the resource-exhaustion need for pre-auth limiting. Expiry is stated as final mutation/commit semantics but uses statement-start time. The key version is checked before transaction and not visibly locked/rechecked in final SQL. Current Vault documentation distinguishes generation and verification thresholds, so those settings are not inherently contradictory; adapter behavior remains untested.
