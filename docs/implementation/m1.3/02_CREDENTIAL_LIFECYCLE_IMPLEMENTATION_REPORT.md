# M1.3 Credential Lifecycle Implementation Report

> **Later architecture-contract update (2026-12-27):** The automatic credential rotation gap is documented as a complete **logical contract proposal** in [M1.5 21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](../m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](../m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). Proposed changes would extend the M1.3 domain for persisted `created` replacements, replacement activation, old revocation/grace-deadline expiry with reason codes, immutable rotation relationships, tenant-scoped constraints, and S1–S5 gate/orchestration integration. Those changes are **owner-pending/not implemented**; no M1.3 source, schema, or test was modified. The M1.3 result below remains the historical record of executable domain behavior; newly proposed rotation tests are `PROPOSED — NOT EXECUTED` and executed rotation tests remain 0.

## Implemented capabilities

M1.3 adds an executable, typed lifecycle domain and repository boundary. It supports bearer credential registration from the M1.2 issuance result, tenant/application-scoped lookup and listing, suspension, reactivation, revocation, explicit expiration updates, and post-verification usage recording through consumption.

The existing M1.1 token parser and HMAC profile are unchanged. Registration reuses the positional token parser, preserves the full verifier and exact key reference, and does not place the issued token or plaintext secret in a repository record. The effective policy snapshot is retained with each credential record.

## Domain model and interfaces

Package: `src/udas/lifecycle/`

- `CredentialRecord` is immutable and stores credential, tenant, and application UUIDs; the canonical public ID text; bearer protocol; lifecycle state; creation, expiry, and revocation timestamps; usage count and bounds; effective policy snapshot; and verifier metadata.
- `VerifierMetadata` stores a 32-byte verifier tag, algorithm label, verifier ID, and exact M1.1 `KeyVersion` reference. Its repr redacts the tag.
- `CredentialView` is the non-secret lookup/operation representation and omits verifier metadata.
- `LifecycleEvent` is immutable and contains identifiers, public ID, event type, status change, and timestamp. It has no token, secret, verifier, key, actor, or arbitrary reason field.
- `CredentialLifecycleService` receives a repository and injected clock. It accepts M1.2 issuance output in `register_issued()`, returns the delivery token only in that registration result, and exposes scoped inspection and lifecycle methods.
- `CredentialRepository` defines create, scoped lookup by internal/public ID, application listing, and lifecycle update.
- `InMemoryCredentialRepository` is the test implementation. It enforces unique credential IDs and `(tenant_id, application_id, public_id)` values, returns fresh immutable record copies, and does not return records outside the requested scope.

`IssuedBearerCredential` in M1.2 now also includes the exact `KeyVersion`, `tenant_id`, and `application_id` used for issuance. Registration checks these values against its requested scope. This closes the interface gap that otherwise allowed the stored verifier to be associated with an unrelated key reference or tenant/application.

## State transition table

| Current state | Operation/condition | Result |
|---|---|---|
| Created | Successful registration accepts the complete credential and verifier record | Active. The transient Created step is not exposed as a stored record. |
| Created | Issuance abort/revoke | No pending-registration workflow is exposed by the M1.2 result interface. |
| Active | Suspend | Suspended. |
| Suspended | Reactivate before expiration | Active. Authorization is external to this domain service. |
| Active or Suspended | Explicit `mark_expired_if_due()` at `now >= expires_at` | Expired. |
| Active | Post-verification use below its configured cap | Active with incremented usage count. |
| Active | Post-verification use reaches single-use/max-use cap | Consumed. |
| Active or Suspended | Revoke | Revoked, with `revoked_at`; verifier metadata is retained. |
| Revoked | Revoke again | Idempotent unchanged result with no second event, matching the API contract. |
| Consumed, Expired, or Revoked | Other transition | Rejected. |

`get()` and other inspection methods do not mutate status. Eligibility is time-based at `now >= expires_at`; a due expiration is persisted only when `mark_expired_if_due()` is called. Usage recording is explicitly a post-authentication operation and does not prove token authenticity.

## Registration flow

1. Validate the M1.2 result, tenant/application binding, active bearer-verifier key reference, effective policy, timestamps, token grammar, public ID, secret length, and full verifier size.
2. Derive the stored public ID from the 12-byte issuance ID and construct immutable verifier metadata with the exact key version.
3. Construct an Active record with the M1.2 creation/expiration times, usage defaults, and policy snapshot.
4. Submit the record and verifier together through one repository `create()` call.
5. Return a non-secret `CredentialView`, a registration event, and the token for initial caller delivery. Token and verifier fields are repr-redacted.

The repository record does not retain the issuance result, token, or parsed secret. Duplicate registration fails and does not return the token again.

## Revocation, suspension, and expiration

Suspension is a reversible Active → Suspended restriction; reactivation is permitted only from Suspended and before expiry. Revocation is terminal and records the injected-clock timestamp. The API contract makes repeat revocation idempotent, so repeated revoke returns the already-revoked representation without another event. Revoked and consumed records cannot be reactivated.

Expiration uses the M1.2 boundary `now >= expires_at`. An expired timestamp blocks reactivation and successful-use recording even if the stored state has not yet been changed. The service does not silently convert status during lookup or another operation; the explicit expiration method records the terminal state and event.

## Lifecycle events

Typed events cover registration, suspension, reactivation, revocation, expiration, and consumption. Events are returned from the operation that produced them. They are not stored in a durable audit log and are not transactionally coupled to state changes. No actor identity or revocation reason is emitted because the canonical material does not define a safe domain contract for either.

## Tests and validation

Ran the requested full suite:

```text
PYTHONPATH=src python3 -m unittest discover -s tests -v
Ran 80 tests in 0.066s
OK
```

- Tests: 80
- Passed: 80
- Failures: 0
- Errors: 0
- Skipped: 0
- Existing M1.1/M1.2 tests: passed as part of the full suite

Ran compilation:

```text
python3 -m compileall -q src/udas tests
exit status: 0
```

Coverage includes invalid and redacted issuance metadata, 16/32-byte secrets, verifier and exact key-version preservation, tenant/application binding, policy snapshot retention, duplicate registration, unknown/out-of-scope lookup, independent repository objects, repository failures, suspension/reactivation/revocation/expiration/consumption boundaries, idempotent revoke, provider failure, and no token/secret/verifier exposure in views, records, events, and reprs.

## Files created and modified

Created:

- `docs/implementation/m1.3/01_CREDENTIAL_LIFECYCLE_PREFLIGHT.md`
- `docs/implementation/m1.3/02_CREDENTIAL_LIFECYCLE_IMPLEMENTATION_REPORT.md`
- `src/udas/lifecycle/__init__.py`
- `src/udas/lifecycle/models.py`
- `src/udas/lifecycle/repository.py`
- `src/udas/lifecycle/service.py`
- `tests/lifecycle/__init__.py`
- `tests/lifecycle/test_lifecycle.py`

Modified:

- `src/udas/policy/issuance.py` — added exact key-version and HMAC-bound tenant/application metadata to issuance output.
- `tests/policy/test_policy_engine.py` — asserted the new issuance metadata propagation.

## Known limitations and unresolved owner decisions

- PostgreSQL persistence, RLS, ACID mutation/audit/outbox coupling, durable revocation, and concurrency-safe consumption are not implemented. The in-memory repository is neither durable nor transaction-safe and cannot guarantee single-use under concurrent requests.
- The service does not authenticate a caller or authorize suspension, reactivation, or revocation. Control-plane authorization and actor identity remain outside this domain package.
- The database specification lists `reason` and `revoked_by` for revocation, but the API does not define their request shape or a safe reason vocabulary, and the ERD omits `revoked_by`. An owner decision is needed before persistent revocation/audit integration. M1.3 records the timestamp only. *(2026-12-27: the rotation contract proposes stable reason codes and linked replacement metadata for rotation-related revocation/expiry, subject to owner approval; not implemented.)*
- FR-04 policy-version binding is Proposed. M1.2 provides an effective snapshot but no policy-version ID. M1.3 stores that snapshot; durable binding needs a separate policy repository/interface decision.
- The canonical state machine includes Created → Revoked for an aborted issuance. M1.3 has no persisted pending-registration/abort flow; successful registration creates the complete Active record, while failures leave no registered record.
- Suspension timestamp, actor, and reason metadata are not specified by the lifecycle schema and are not added.
- Lifecycle event objects are representations only; no durable audit delivery or recovery guarantee is claimed.

No ADR statuses were changed. No production-readiness claim is made.
