# 12 — Documentation Precedence and M1 Test Scope

> **DEC-08 note (2026-12-26):** The owner-selected shared and isolated profiles and the logical database security contract are recorded in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), with proposed validation tests in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). No test is executed or passing.

## Document precedence

If documents disagree, apply this order for architecture review:

1. Explicit owner-selected directions in current owner decision record, interpreted as direction and not ADR approval.
2. Current consolidated architecture specification and accepted/approved ADRs; approved ADRs cannot be silently changed by a lower-precedence document.
3. Current security remediation v2.1 proposals only where labeled Proposed/owner-decision-required. They do not override an approved ADR or owner choice.
4. Numbered legacy docs, diagrams and historical audit/reconciliation records are context only when superseded or inconsistent; they must be reconciled before implementation.

Any conflict between an approved ADR and current owner direction is an owner governance question. Do not silently change status or assume newer prose has approval.

## Deterministic M1 corrections

- Token parser accepts ASCII only; remove active normative UTF-8 validity wording for token.
- IP used for security decisions is the resolved socket/proxy-trusted address; remove caller-asserted IP as policy authorization input.
- Verification order includes cheap bounded global/source pre-auth control before app DB/Vault authentication; application-specific controls follow successful identity binding.
- Session endpoints, TOTP/HOTP, challenge/device modules, HKDF Mode B, AEAD secret storage, console and website are future/deferred where depicted.
- Local file key provider may be development-only; self-hosted Vault Transit is the selected initial provider with Vault-side HMAC operations and conformance pending. RLS label is defense in depth, not isolation against compromised runtime.
- AT-01 tests OS CSPRNG byte construction and configured 16–32-byte length only; rejection-sampling vectors are future-only for a constrained alphabet.
- AT-04 M1 covers HMAC vectors and provider conformance only. RFC 5869 vectors are future Mode B tests, not an M1 gate unless Mode B is later selected.
- Vault generation/verification thresholds remain subject to pinned-release conformance; withdrawn v2 audit V2-VAULT-01 is not propagated as a defect.

## Test applicability matrix

| Test | M1 scope | Future/conditional |
|---|---|---|
| AT-01 CSPRNG/raw byte length | Approved OS API, min/default byte length, no composition rules; no statistical entropy claim. | Rejection sampling only if constrained alphabet selected. |
| AT-02 parser | Canonical ASCII Base64url, exact segments/lengths, malformed cases before DB/Vault. | Other token versions separately versioned. |
| AT-03/20 secret leakage | Yes. | Add future protocol secret stores when implemented. |
| AT-04 HMAC | RFC 2104, UDAS bearer/app vectors and provider path. | RFC 5869 vectors/profile only if Mode B selected. |
| AT-05/06/18 key provider | Yes, blocked until provider release/profile pinned. | Other provider adapters separately tested. |
| AT-07–10 DB concurrency | Yes, after schema/implementation; include lock-delayed expiry and retirement race. | Future protocol-specific state races. |
| AT-11/12 tenant isolation | Yes for selected tier; tests cannot claim shared RLS withstands arbitrary SQL. | Stronger tenant profile needs infrastructure tests. |
| AT-13 policy | Yes. | Protocol-specific fields when added. |
| AT-14 idempotency | Yes, once lifecycle accepted. | None. |
| AT-15 audit | Yes, with taxonomy/retention accepted. | Additional future event classes. |
| AT-16/17 limits/failure | Yes, after proxy/quota and pre-auth design. | Alternative profiles separately. |
| AT-19 recovery | Yes but blocked until authority selected. | Provider-specific DR separately. |
| AT-21 runtime compromise | Demonstrate limitation, not mitigation pass. | No design can claim integrity during authorized runtime compromise. |
| AT-22 startup | Yes after production profile defined. | Add checks for deployment profiles. |
| AT-23 app credential rotation | Zero overlap/revoke race. | Request signing/mTLS future. |
| AT-24 release | Yes after release policy approval. | Tool/provider profiles pinned. |

Acceptance tests are specifications; no test passes by being listed. READY_FOR_REVIEW is not verification.

## Reconciled legacy document pointers

- 00_EXECUTIVE_SUMMARY.md: status and links identify v2 architecture/remediation review, not v1.1 as current dossier.
- 03_SYSTEM_ARCHITECTURE.md: mark sessions, HKDF/AEAD and future protocols deferred.
- 11_VERIFICATION_PIPELINE.md: ASCII parser; pre-auth limiting; trusted IP only; no app-asserted policy IP; link lock-delayed expiry and key retirement fence.
- 15_KEY_MANAGEMENT.md: link provider profile; retain no assumed capability.
- 19_DEPLOYMENT_ARCHITECTURE.md: RLS defense-in-depth label; Vault Transit selected initial provider/conformance pending; local provider dev-only.
- 26_OPEN_QUESTIONS.md: retain open choices; avoid asking already selected directions as unselected.
- Diagrams: mirror pipeline/lifecycle labels and deferred scope; no RLS compromise-boundary claim.
- ADRs: preserve statuses; cross-reference proposals only. No Proposed status promoted.

Deterministic consistency corrections were made in existing docs where fully determined. Open owner choices remain unchanged.
