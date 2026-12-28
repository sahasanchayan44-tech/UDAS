# M1.4 Bearer Verification Implementation Report

## Outcome

Implemented a framework-independent bearer authentication pipeline under `src/udas/verification/`. It composes the existing M1.1 token/HMAC primitives, the M1.2 eligibility evaluator, and M1.3 scoped lookup and usage lifecycle operations. Existing M1.1–M1.3 source and cryptographic profile files were not changed.

## Pipeline and public interfaces

- `VerificationRequest` is frozen and repr-redacts the bearer token. It accepts canonical typed tenant/application UUIDs, a frozen set of non-empty requested scope strings, and an optional syntactically valid peer IP. The UUIDs are trusted context from an adapter that has authenticated the calling application; they are not body claims. This package does not authenticate applications or inspect forwarding headers.
- `VerificationDependencies` injects the credential repository, lifecycle service, M1.1 key provider, and clock.
- `authenticate_bearer(request, dependencies)` performs parsing, scoped lookup, record binding checks, cryptographic verification, policy/lifecycle evaluation, post-verification usage recording, and sanitized result construction.
- `AuthenticationResult` and `CredentialMetadata` are frozen. Failures expose no credential metadata. Successful metadata contains only credential/public identifiers, scope IDs, expiration, effective allowed scopes, and use count. No token, verifier, key reference, HMAC input, or provider response is returned.

## Credential resolution and cryptographic verification

The service calls `parse_bearer_token()` before any repository/provider operation. It calls `CredentialRepository.get_by_public_id()` with the parsed canonical public ID and the request tenant/application pair. Unknown and out-of-scope records produce no credential metadata. Returned records are checked for scope, public ID, bearer verifier purpose, algorithm, and full tag length; invalid/corrupt records fail closed.

The verifier check calls M1.1 `verify_bearer_verifier()` with the tenant/application stored on the record, parsed raw public ID and secret, stored full verifier tag, and the exact `record.verifier.key_version`. That M1.1 function builds the approved bearer-verifier v1 message and delegates to the constant-time `verify_verifier()` implementation. No raw key bytes are retrieved. No latest-version lookup or provider fallback exists. Active and Verify-only references can verify; Retired references are rejected by M1.1 state validation.

## Policy and lifecycle integration

After the HMAC succeeds, the service passes the stored immutable policy snapshot, current lifecycle snapshot, requested scopes, trusted peer IP, and injected current time to `evaluate_credential_eligibility()`. It enforces not-yet-valid, `now >= expires_at`, suspension, revocation, consumption, use cap, requested scope, and configured IP restrictions. The policy engine result is never treated as proof of authenticity.

Only an authentic and eligible credential reaches `CredentialLifecycleService.record_successful_use()`. M1.3 re-reads scoped state and checks active status, creation time, expiration, and use limit before updating. Failed parsing, lookup, HMAC, policy, or eligibility never increments use count. Single-use and maximum-use credentials become consumed on their final successful use, following M1.3 semantics. If current expiry/state changes before the use operation, the pipeline denies the request.

## Replay protection and limits

Sequential replay after a single-use or maximum-use credential is consumed is rejected. The in-memory repository's update operation is neither concurrency-safe nor durable. Lookup, evaluation, and use recording are separate calls; simultaneous requests may race, and behavior is not guaranteed across threads, processes, or application instances. No lock is presented as a distributed guarantee.

M1.5 PostgreSQL work must provide transactional/conditional usage enforcement with a serialized credential-row mutation, post-lock authoritative expiry check, suspension/revocation ordering, and atomic lifecycle/audit/outbox persistence. No M1.5 work was started here.

## Failure mapping and information controls

Credential failures carry the public category `invalid_credential`, consistent with the documented uniform API mapping for malformed/unknown/mismatched/retired/expired/suspended/revoked/consumed credentials. Stable internal reason codes are retained for service diagnostics. Provider, repository, and usage-recording failures are operational failures and deny authentication; provider internals are not included. The repository API specification does not settle exact HTTP status mapping for those operational failures, so an HTTP adapter must resolve that mapping without exposing provider details. No HTTP endpoint was added.

The service, request, result, M1.1 parser, and M1.3 record representations omit or redact secrets and verifier tags. Exceptions from provider/repository/lifecycle boundaries are collapsed to fixed internal outcomes. The service does not log tokens or secrets.

## Tests and validation

Added deterministic verification tests for valid/malformed/unknown/out-of-scope tokens, bad secrets and IDs, exact recorded key-version use, Verify-only and Retired key behavior, provider outage/exception/malformed result, lifecycle states, expiry boundary and expiry during verification, use limits, requested scopes, peer IP restrictions, rejected-use accounting, single-use and bounded replay, usage-write failure, and safe representations/results.

Final commands:

```text
PYTHONPATH=src python3 -m unittest discover -s tests -v
Ran 92 tests in 0.084s
OK
Failures: 0; errors: 0; skipped: 0

python3 -m compileall -q src/udas tests
Exit status: 0
```

The suite includes the existing M1.1 known-answer vector test unchanged.

## Files created and modified

Created:

- `docs/implementation/m1.4/01_VERIFICATION_IMPLEMENTATION_PREFLIGHT.md`
- `docs/implementation/m1.4/02_VERIFICATION_IMPLEMENTATION_REPORT.md`
- `src/udas/verification/__init__.py`
- `src/udas/verification/models.py`
- `src/udas/verification/service.py`
- `tests/verification/__init__.py`
- `tests/verification/test_verification.py`

Modified: none of the pre-existing files.

## Remaining limitations, decisions, and deferred work

- Application-authentication and trusted identity-context construction are not implemented. Callers must only pass tenant/application IDs obtained from an authenticated app credential binding. No API endpoint was added.
- Provider/repository/use-write operational HTTP failure mapping is unresolved at the API adapter boundary; internal results remain fail-closed and sanitized.
- M1.3 lifecycle events are in-memory return values, not durable audit records. Durable use and audit atomicity require M1.5 PostgreSQL transactions.
- The M1.3 in-memory repository cannot enforce simultaneous replay protection, durability, or multi-instance consistency.
- No FastAPI, PostgreSQL, Redis, Vault adapter, application-auth, trusted-proxy behavior, production-readiness claim, or distributed replay guarantee was added.
- ADR statuses and finding statuses were not changed.
