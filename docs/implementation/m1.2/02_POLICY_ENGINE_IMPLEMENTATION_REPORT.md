# UDAS M1.2 Policy Engine Implementation Report

## Result

Implemented the settled bearer policy model, hierarchy validation/composition, pure credential eligibility evaluation, and an in-memory issuance integration using existing M1.1 CSPRNG and HMAC interfaces. No M1.1 cryptographic profile was changed. No database, API, Redis, Vault, app-auth, or automatic key-rotation functionality was added.

The interval-based automatic credential rotation requirement remains unresolved and is not implemented. The code supports the documented credential rotation grace window only. Because a normative interval, its start point, and enabled/disabled semantics are absent from the policy truth table and ADR-021 remains Proposed, overall M1.2 completion is not claimed against that unresolved requirement.

> **Later architecture-contract update (2026-12-27):** The automatic-credential-rotation architecture gap is now documented as a complete **logical contract proposal** in [M1.5 21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](../m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) with [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](../m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). It defines proposed application interval/override/bounds/due-time rules, independent replacement issuance, `created`-state activation, finite grace/zero-overlap boundaries, idempotency/concurrency, logical persistence, and six-stage IRA/emergency integration. That contract is **not owner-approved**, no source/schema/tests were changed, and the M1.2 package still lacks automatic interval rotation, persisted `created`/grace lifecycle behavior, and the rotation service/worker. All proposed validation is `PROPOSED — NOT EXECUTED`; executed tests remain 0. This note reconciles the architecture gap only and does not revise the historical implementation result below.

## Package structure and public interfaces

The new provider-neutral package is `src/udas/policy/`:

- `models.py` — frozen policy layers, compiled policy, credential validity/state and eligibility result models.
- `errors.py` — sanitized `PolicyIssue` and `PolicyValidationError` types. Issues include only field, stable code and scope, never submitted values.
- `validation.py` — separate structural validation, cross-layer compatibility validation, policy composition, effective snapshot validation and credential validity validation.
- `evaluation.py` — pure expiry, usage and eligibility functions. It has no provider, persistence, logging or network dependency.
- `issuance.py` — policy-driven one-time token creation, using only existing M1.1 random, encoding and verifier functions.
- `__init__.py` — exports the package interfaces.

Public interfaces:

| Interface | Behavior |
|---|---|
| `GlobalPolicy`, `ApplicationPolicy`, `CredentialRestrictions` | Immutable global, application and credential restriction layers. No tenant layer or credential secret-length override is added. |
| `validate_policy_structure(...)` | Checks policy object types and field types/shapes without doing hierarchy composition. Returns ordered structured issues. |
| `validate_policy_compatibility(...)` | Checks cross-layer contradictions and effective entropy feasibility. |
| `compile_policy(global, application, credential=None)` | Validates and composes the layers into immutable `EffectivePolicy`, or raises sanitized `PolicyValidationError`. |
| `validate_effective_policy(policy)` | Revalidates a snapshot at an integration boundary. |
| `build_credential_validity(created_at, ttl_seconds, policy)` | Validates an explicit aware creation instant and requested TTL; does not guess a TTL. |
| `validate_credential_state(state, policy)` | Checks timestamp, state and usage counter structure against the effective policy. |
| `is_credential_expired(state, now)` | Returns true at and after expiry; requires timezone-aware `now`. |
| `has_usage_remaining(state, policy)` | Checks effective maximum use count; `None` remains unlimited unless single-use composition sets the effective limit to one. |
| `evaluate_credential_eligibility(...)` | Returns a deterministic eligibility result and ordered reason codes for time, lifecycle status, use count, requested scopes and peer IP. It does not perform cryptographic verification. |
| `issue_bearer_credential(...)` | Validates policy and TTL before randomness, obtains an injected clock time, generates ID/secret through the existing CSPRNG helpers, formats the existing token, and calls `issue_bearer_verifier()`. |

`Clock` is a small protocol with `now() -> datetime`. Issuance requires a clock object and uses no implicit local wall clock.

## Policy field definitions and validation

- `secret_length_bytes`: application-level issuance setting, default 32, inclusive range 16–32. The effective minimum entropy floor is the maximum across global/application/credential layers and cannot be below 128 bits. Configured length must meet that floor (`8 * bytes`). Generation delegates to `secure_random_secret(length, minimum_entropy_bits=...)`.
- `min_entropy_bits`: required global floor of at least 128; `None` at application/credential levels means inherit; composition uses maximum.
- `max_ttl_seconds`: a positive integer or `None`. Global/application `None` means no ceiling; credential `None` inherits. Finite values compose by minimum.
- `single_use`: strict boolean, false by default; layers compose with OR. The effective use cap is one. A layer that combines single-use with a finite `max_uses > 1` is rejected.
- `max_uses`: positive integer or `None`; `None` is unlimited unless effective single-use applies. Finite values compose by minimum. Boolean values are rejected as integers.
- `allowed_scopes`: `None` inherits/no additional restriction; immutable sets compose by intersection; an empty set denies every requested scope. Values are required to be non-empty strings; no undocumented scope naming grammar is imposed.
- `allowed_ip_cidrs`: `None` adds no restriction, empty tuple denies all, and CIDR sets compose by network intersection. CIDRs are parsed strictly. Runtime evaluation takes an already trusted/resolved peer IP; it does not trust or parse forwarding headers.
- `rotation_grace_seconds`: nonnegative integer, default zero at the global layer; optional child values compose by minimum. Effective single-use policy forces effective grace to zero. This field represents post-rotation overlap only.

Policy and credential validation rejects malformed types, naive timestamps, nonpositive finite TTLs, invalid use counts, expiration at/before creation, finite-TTL credentials without expiry, and credential validity beyond the effective TTL ceiling. Expiry is denied when `now >= expires_at`.

Non-expiring credentials are representable only when the effective `max_ttl_seconds` has no finite ceiling. If a finite maximum exists, issuance requires an explicit `ttl_seconds`; omission is rejected rather than assigned an invented default. `ttl_seconds=None` with no effective ceiling produces `expires_at=None`.

## Evaluation semantics

Eligibility checks report all applicable reasons in a stable order: not-yet-valid, expired, suspended/revoked/consumed, usage cap, scope restriction, and peer-IP restriction. Empty allowed scope/IP sets deny all. An invalid supplied peer IP is denied when an IP policy applies. Evaluation is a policy result only and is not evidence that a token's HMAC is valid.

The engine does not mutate `use_count`, consume single-use credentials, serialize concurrent requests, write audit events, resolve trusted proxies, or persist policy snapshots. Those require later service/database integration.

## M1.1 issuance integration

Issuance validates the compiled policy and validity request before CSPRNG or provider calls. It creates exactly 12 random public-ID bytes using `secure_random_bytes(12)`, generates the configured 16–32-byte secret using `secure_random_secret()`, formats `udas_b1_<public_id>_<secret>` using M1.1 canonical Base64url encoding, and obtains a 32-byte verifier by calling `issue_bearer_verifier()` with the provided tenant/application IDs and exact `KeyVersion`.

The result contains the token for one-time delivery, public ID, verifier tag for an internal persistence caller, validity timestamps and effective policy metadata. Token and verifier are omitted from the result's `repr`. The function does not persist or log either value. Provider errors propagate through M1.1 sanitized errors; there is no fallback provider. Active-key issuance restrictions remain owned by M1.1.

Public-ID uniqueness retries are not implemented because there is no persistence/unique constraint in this package. A caller integrating with PostgreSQL must provide the documented bounded collision handling atomically.

## Conflicts and unresolved owner decisions

1. `docs/architecture/02_REQUIREMENTS_SPECIFICATION.md` lists a configurable rotation interval. `09_POLICY_ENGINE.md` defines `rotation_grace_seconds`, but no automatic interval field, clock origin, or action semantics. ADR-021 remains Proposed. Automatic rotation enablement/interval and “rotation due” evaluation are therefore not implemented; a separate normative owner decision is required. *(2026-12-27: the separate logical contract proposal is recorded in [M1.5 doc 21](../m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [doc 22](../m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md); it requires explicit owner approval and is not implemented; executed tests remain 0.)*
2. The token-format document retains “exact four underscore-separated segments,” while M1.1 review corrections establish positional parsing because underscore is Base64url data. The M1.2 issuer follows the existing M1.1 positional parser/wire behavior and does not change the token format. The architecture document was not modified.
3. Exact TTL issuance default is unspecified. The implementation requires an explicit TTL when a finite maximum exists and permits no expiry only with no effective maximum; this is recorded as the integration interface behavior, not a new policy default.
4. There is no tenant-specific policy layer in the canonical hierarchy. None was added. Credential-level policy is restriction-only; no precedence or relaxation rule is invented.

## Exact files created

- `docs/implementation/m1.2/01_POLICY_IMPLEMENTATION_PREFLIGHT.md`
- `docs/implementation/m1.2/02_POLICY_ENGINE_IMPLEMENTATION_REPORT.md`
- `src/udas/policy/__init__.py`
- `src/udas/policy/errors.py`
- `src/udas/policy/evaluation.py`
- `src/udas/policy/issuance.py`
- `src/udas/policy/models.py`
- `src/udas/policy/validation.py`
- `tests/__init__.py`
- `tests/crypto/__init__.py`
- `tests/policy/__init__.py`
- `tests/policy/test_policy_engine.py`

No existing source, crypto test, ADR, architecture document or owner decision was modified. Test package markers were added because the requested recursive unittest command originally reported zero tests; with package markers it discovers the complete suite.

## Tests and validation

Command:

```text
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Final result: **64 tests run, 64 passed, 0 failures, 0 errors, 0 skipped**. This includes all existing M1.1 crypto tests and 19 new policy tests. An initial run before adding test package markers found zero tests; the command was rerun after adding those markers and the result above is the final run.

Command:

```text
python3 -m compileall -q src/udas tests
```

Result: completed successfully, exit status **0**.

No existing test regressions were observed in the final suite. The approved M1.1 known-answer test remains unchanged and passes.

## Known limitations and deferred functionality

- Automatic credential rotation interval and due-time evaluation await a normative owner-approved contract.
- `rotation_grace_seconds` is represented/composed but no old/new credential overlap state machine is implemented.
- No database-backed atomic consumption, revocation, suspension, policy version storage, audit, collision retry, or idempotent issuance is implemented.
- No FastAPI, PostgreSQL, Redis, or Vault integration is present.
- Scope string syntax and trusted-proxy resolution are caller/integration responsibilities.
- The provider is an interface/test fake in this repository; this report makes no provider conformance or production-readiness claim.
