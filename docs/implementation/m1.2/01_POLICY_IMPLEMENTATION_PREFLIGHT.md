# UDAS M1.2 Policy Engine Implementation Preflight

## Scope and sources inspected

Reviewed the canonical Architecture Specification v2; bearer engine, token format, policy engine, credential lifecycle, verification pipeline, API and acceptance specifications; all ADR files and the owner decision register/dossier; M1.1 implementation, review and correction reports; all source under `src/udas/`; and all tests under `tests/`.

This preflight authorizes implementation of policy structure, monotonic application/credential composition, pure eligibility evaluation, and an in-memory issuance integration using existing M1.1 crypto interfaces. It does not authorize database, API, provider adapter, or automatic key-rotation work.

> **Later architecture-contract update (2026-12-27):** The previously deferred automatic credential rotation gap is now specified at the **logical contract-proposal level** in [M1.5 Automatic Credential Rotation Contract](../m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [Failure Matrix](../m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). Proposed policy fields, due-time semantics, lifecycle extensions, replacement issuance/activation, grace/zero-overlap behavior, idempotency profile, new recovery event types, and implementation changes are **not owner-approved and not implemented**. This historical preflight remains the record of what M1.2 implemented: `rotation_grace_seconds` only, with no automatic interval/due-time or replacement workflow. ADR-021 remains Proposed and all proposed tests remain `PROPOSED — NOT EXECUTED` (executed tests for this contract: 0).

## Existing contracts

- Bearer secret: OS-CSPRNG raw bytes, 16–32 bytes, default 32; at least 128 bits under the uniform-byte model; no character composition rules.
- Public ID: exactly 12 OS-CSPRNG bytes, canonical unpadded Base64url encoding of 16 characters.
- Token: `udas_b1_<public_id>_<secret>`, with positional parsing established by the M1.1 review correction. The suffix after the fixed public-ID boundary is one secret field; `_` is valid within it. Appended valid Base64url characters are indistinguishable from secret data in this unframed format.
- HMAC: approved bearer-verifier v1 message and full HMAC-SHA-256 tag, routed through `issue_bearer_verifier()` and existing `KeyProvider`/`KeyVersion` state checks.
- Policy hierarchy: global baseline → application policy → credential-level restrictions. Children can only tighten.
- `min_entropy_bits`: global floor is at least 128; application/credential `None` inherits; composition is maximum.
- `max_ttl_seconds`: global/application `None` means no ceiling; credential `None` inherits; finite values compose by minimum.
- `single_use`: non-nullable false by default and composes with logical OR.
- `max_uses`: positive finite integer or `None`; `None` means unlimited when not single-use; finite values compose by minimum; single-use is at most one use.
- `allowed_scopes`: intersection; app `None` inherits and empty set denies all.
- `allowed_ip_cidrs`: intersection; `None` means no additional restriction/inherit and empty list denies all.
- `rotation_grace_seconds`: nonnegative and inherited/composed by minimum, with zero for single-use and global default zero. This is a credential overlap grace, not an automatic rotation schedule.
- Expiration boundary: a credential is expired when `now >= expires_at`. The lifecycle schema permits `expires_at IS NULL`; non-expiring credentials are compatible only where the effective TTL ceiling is absent.
- M1.1 exposes `secure_random_bytes()`, `secure_random_secret()`, Base64url encoding, and bearer verifier issuance. It has no token-assembly or composite credential-issuance interface; M1.2 can safely compose these existing primitives without changing crypto modules.

## Required capabilities and proposed package

Create `src/udas/policy/` with:

- `models.py`: immutable policy layer, effective policy, credential validity/state, eligibility result and public metadata types.
- `errors.py`: sanitized structured policy issue/error types.
- `validation.py`: independent structural checks, compatibility/composition checks, and effective policy compilation.
- `evaluation.py`: pure time, usage, scope, IP and lifecycle eligibility functions with explicit `now` input.
- `issuance.py`: generate the configured secret and 12-byte public ID via M1.1 CSPRNG utilities, format the approved token, compute verifier via `issue_bearer_verifier()`, and return one issuance result with non-secret policy metadata plus the one-time token/tag required by an internal persistence caller.
- `tests/policy/`: model/validation/composition, timestamp boundaries, use boundaries, scope/IP, rotation-grace metadata, CSPRNG and provider integration tests.

Application policy is the only configurable policy scope for issuance. Credential restrictions may tighten the specified inherited fields. No tenant-specific policy layer or override precedence is added. The configured secret byte length belongs to the application issuance policy; the canonical policy table does not define credential-level secret-length overrides.

## Unresolved requirements and handling

1. **Automatic rotation interval:** `docs/architecture/02_REQUIREMENTS_SPECIFICATION.md` names a rotation interval, while `09_POLICY_ENGINE.md` defines only `rotation_grace_seconds`; ADR-021 is Proposed and distinguishes credential rotation from cryptographic key rotation. No interval default, clock origin, or automatic action is approved. Implement grace configuration/compatibility only. Do not claim interval-triggered rotation evaluation. *(2026-12-27: proposed contract recorded in [M1.5 doc 21](../m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md); remains unapproved/unimplemented.)*
2. **Scope value syntax:** policy docs define set intersection but no string grammar. Validate scope values as non-empty strings without inventing a namespace grammar; exact semantic scope authorization remains the caller's responsibility.
3. **Trusted IP source:** policy docs require a trusted socket/proxy-derived address. This package accepts an already resolved peer IP for pure evaluation and will not parse proxy headers or establish trust.
4. **TTL request default:** docs define a maximum TTL, not a requested-TTL default. Issuance will accept explicit `ttl_seconds`; if an effective finite ceiling exists, omission is rejected. A `None` TTL is only allowed when no effective ceiling exists. This avoids silently assigning a duration.
5. **Token segmentation conflict:** Architecture Specification v2 and `08_TOKEN_FORMAT_ANALYSIS.md` retain “exact four underscore-separated components,” which conflicts with the approved M1.1 positional grammar because `_` is valid Base64url. Follow the M1.1 correction/user direction: fixed public-ID position, then one remaining secret field. Do not modify architecture docs or wire format in this task.

## Required separation and test plan

- Structure validation reports field/type/range errors without echoing supplied values.
- Compatibility validation composes only documented parent-child rules and rejects contradictions such as single-use with `max_uses > 1` or a configured secret length below effective entropy floor.
- Runtime evaluation does not perform HMAC verification and returns deterministic reasons for not-yet-valid, expired, non-active, exhausted, scope-denied, or IP-denied credentials.
- Expiry uses aware datetimes and an injected clock/explicit time; exact expiry is denied.
- Issuance validates/compiles policy before any random generation or provider call, uses only existing CSPRNG/HMAC interfaces, and fails closed on provider errors.
- Tests cover every finite boundary, invalid type, policy inheritance/intersection, no-leak errors/reprs, and no-provider-call/no-randomness-on-invalid-policy behavior.

No unresolved item above blocks the settled policy dimensions. Automatic interval-based rotation remains the one explicitly deferred feature pending a normative owner-approved contract.
