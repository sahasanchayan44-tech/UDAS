# M1.3 Credential Lifecycle Implementation Preflight

> **Later architecture-contract update (2026-12-27):** The M1.2 automatic credential rotation gap is specified at the **logical contract-proposal level** in [M1.5 21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](../m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) and [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](../m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). It proposes using the existing `created` state as a persisted non-authorizing replacement record, replacement activation/lifecycle extensions, finite grace deadlines and `expired` reason support, zero-overlap old revocation, rotation relationship/idempotency constraints, and six-stage IRA integration; new event types and schema remain owner-pending and unapproved. **No M1.3 source was changed by that contract:** the current service still has no persisted `created` state, no rotation grace/relationship/activation workflow, no concurrency/durability guarantees, and its tests remain the historical executed suite only. All rotation tests are `PROPOSED — NOT EXECUTED`; ADR statuses are unchanged.

## Existing contracts

- The canonical architecture and lifecycle specification define the bearer lifecycle states `Created`, `Active`, `Suspended`, `Consumed`, `Expired`, and `Revoked`. The documented transitions are shown below. `Consumed`, `Expired`, and `Revoked` are terminal.
- M1.1 token text is positional: `udas_b1_` + 16 canonical unpadded Base64url public-ID characters + `_` + the remaining secret field. The public ID is 12 bytes, and the secret is 16–32 bytes. Underscores in the secret are valid. This milestone will not reinterpret that format.
- M1.1 verifier generation produces the full HMAC-SHA256 verifier tag and uses the provider/key-state interfaces. No key material is available to lifecycle code.
- M1.2 `issue_bearer_credential()` returns an `IssuedBearerCredential` with a one-time token, public ID bytes, verifier tag, `CredentialValidity`, and `EffectivePolicy`. Its token and verifier are omitted from repr. M1.2 policy validity requires timezone-aware timestamps and applies `now >= expires_at` as expired.
- The database design specifies tenant/application-scoped uniqueness for public IDs, credential and verifier records, exact key-version association, use counters, and tenant-scoped lookups. PostgreSQL is the authoritative store in the architecture, but PostgreSQL is outside this task.
- The API contract specifies idempotent revocation. This implementation will return the unchanged revoked record on a repeated revoke without producing another transition event.

## State transitions

| Current state | Operation/condition | Next state | M1.3 behavior |
|---|---|---|---|
| Created | verifier and credential registration succeeds | Active | Registration stores an Active record only after the repository accepts the complete record and verifier together. The in-memory repository does not claim durable commit semantics. |
| Created | issuance aborted/revoked | Revoked | No public pending-creation/abort workflow is specified by the M1.2 result interface; not exposed by this service. |
| Active | successful reusable use below the cap | Active | The lifecycle service can record a post-verification use; no authentication or cryptography is performed here. |
| Active | successful use reaches single-use/max-use cap | Consumed | Recorded as a terminal transition. No cross-request atomicity is claimed. |
| Active | suspension | Suspended | Supported. |
| Suspended | reactivation while not expired | Active | Supported as a domain transition. Caller authorization is outside this package. |
| Active or Suspended | explicit expiration operation at `now >= expires_at` | Expired | Persisted status transition is separate from the calculated expiration predicate. |
| Active or Suspended | revocation | Revoked | Timestamp is recorded; verifier metadata is retained. Repeated revoke is idempotent per API contract. |
| Consumed, Expired, Revoked | any transition | — | Terminal; rejected except idempotent repeated revoke. |

Expiration checks use the injected clock and `now >= expires_at`. Lookup does not mutate status. A caller can ask the service to mark an eligible record Expired; policy/verification eligibility still treats a record as expired based on its timestamp even before that state update.

## Required record metadata

The domain record will hold internal, tenant, and application UUIDs; canonical 16-character public ID; bearer protocol; lifecycle status; timezone-aware creation/expiration/revocation timestamps; usage count and applicable use limits; the M1.2 effective-policy snapshot; and verifier metadata containing the 32-byte verifier tag and exact logical `KeyVersion` reference. It will not contain the issued token or plaintext secret. Verifier bytes and token text will be excluded from reprs.

The database ERD does not list a creation timestamp on `credentials`, suspension metadata, a lifecycle revision, or a policy snapshot column (it references a policy version instead). The domain includes creation time and the M1.2 effective snapshot because the task requires those values and the issuance result already supplies them. No suspension actor/reason, record revision, or policy-version identifier will be invented. The `policy_version_id` requirement is Proposed (FR-04), while M1.2 supplies a snapshot but no version ID.

## Repository operations

The service needs scoped retrieval by credential ID and public ID, scoped listing, registration, and lifecycle update. The in-memory implementation will enforce global internal-ID and `(tenant, application, public_id)` uniqueness, return immutable copies, and return the same not-found result for an out-of-scope record as for an unknown one. It is test support only: it is neither durable nor a substitute for PostgreSQL transactions, RLS, audit/outbox commits, or concurrency controls.

## Lifecycle events

Typed events will represent registration, suspension, reactivation, revocation, expiration, and consumption transitions. Events will include only identifiers, state changes, public ID where useful, and timestamps. They will not contain the token, secret, verifier tag, HMAC input, raw key, actor, or arbitrary free-form reason. Events are returned as domain results and are not a durable audit log or transactional outbox.

## Integration gap and reuse

`IssuedBearerCredential` currently omits both the exact `KeyVersion` passed to `issue_bearer_credential()` and the tenant/application UUIDs bound into the HMAC message. A lifecycle record cannot preserve the required key reference or prove that its scope matches the HMAC-bound scope from the issuance result alone. The smallest justified interface change is to add those immutable metadata values to the result and populate them from the exact issuance arguments. No M1.1 HMAC behavior changes.

Registration will validate the issued result, parse the token using the existing positional parser, check public-ID/secret length consistency, policy and validity, verifier size, and key purpose/state, then discard the parsed secret and token from the stored record. It returns a public credential view and the token for initial delivery. The repository receives only the record and verifier metadata.

## Unresolved requirements and owner decisions

- Credential-level policy version binding is Proposed and M1.2 has no policy-version identifier. M1.3 stores the immutable effective policy snapshot; durable binding to `policy_versions` needs a separate interface/design decision.
- The database specification lists revocation `reason` and `revoked_by`, but the API does not define request fields or a safe reason vocabulary, and actor authorization is not part of the domain interface. M1.3 therefore records `revoked_at` and emits a reason-free event. A persistent revocation reason/actor contract needs an owner decision before database integration.
- The lifecycle specification says suspension/reactivation are administrative or policy actions; exact authorization, actor identity, and suspension metadata are not specified for this package. The service exposes domain transitions only and does not authorize callers.
- The state machine calls out transactionally atomic consumption, lifecycle mutation, audit rows, and outbox rows. Those guarantees cannot be provided by the requested in-memory repository and remain deferred to persistent repository work.
- The canonical database description is authoritative PostgreSQL, while this task explicitly excludes PostgreSQL. This implementation is an executable domain/service boundary, not a claim of authoritative or durable lifecycle state.

## Proposed files

- `src/udas/policy/issuance.py` — add exact key-version metadata to M1.2 issuance output (integration gap only).
- `src/udas/lifecycle/__init__.py` — public lifecycle exports.
- `src/udas/lifecycle/models.py` — immutable records, views, verifier metadata, statuses, events, and safe errors.
- `src/udas/lifecycle/repository.py` — repository protocol and in-memory implementation.
- `src/udas/lifecycle/service.py` — registration, scoped inspection, explicit transitions, expiration, and post-verification use recording.
- `tests/lifecycle/test_lifecycle.py` — model, registration, transition, expiry, repository, integration, and redaction tests.
- `tests/policy/test_policy_engine.py` — regression assertion for exact key-version propagation.
- `docs/implementation/m1.3/02_CREDENTIAL_LIFECYCLE_IMPLEMENTATION_REPORT.md` — results and limitations.

