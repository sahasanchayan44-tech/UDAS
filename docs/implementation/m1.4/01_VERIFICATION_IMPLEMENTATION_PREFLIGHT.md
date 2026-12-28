# M1.4 Verification Implementation Preflight

## Existing interfaces

- M1.1: `parse_bearer_token()` strictly parses canonical tokens; `verify_bearer_verifier()` builds the approved message and delegates to `verify_verifier()`, which checks exact key state/purpose and uses constant-time comparison. `KeyProvider` returns MAC bytes and never raw key bytes.
- M1.2: immutable `EffectivePolicy`, `CredentialState`, and `evaluate_credential_eligibility()` enforce time, status, use count, scopes, and peer IP. Expiry is `now >= expires_at`.
- M1.3: immutable `CredentialRecord` contains verifier metadata and the exact `KeyVersion`; `CredentialLifecycleService.get_by_public_id()` and its repository are scoped by tenant/application; `record_successful_use()` increments usage and consumes at policy limits.
- `InMemoryCredentialRepository` is process-local, non-durable, and not concurrency-safe. It has no transaction or compare-and-swap contract.

## Requirements and pipeline

1. Accept a bounded bearer-token string, trusted tenant/application UUIDs, a frozen set of requested scopes, and an optional trusted peer IP. The identities must originate from an authenticated application context. This milestone does not implement app-auth or infer trusted proxy headers.
2. Parse the token before repository/provider access. Resolve its public ID only inside the supplied tenant/application scope. Unknown and out-of-scope IDs have one result.
3. Validate returned record invariants and its binding to the supplied scope and parsed public ID. Preserve the stored verifier tag and exact key-version object.
4. Verify using M1.1 with stored tenant/application IDs and the stored key version. Active and Verify-only are valid verification states; Retired is rejected by the existing primitive. Never fetch key bytes or choose a current/latest version.
5. Only after HMAC success, evaluate the stored policy snapshot and lifecycle snapshot using injected clock and M1.2. A non-active, expired, not-yet-valid, over-limit, out-of-scope, or IP-denied credential is rejected.
6. Only after cryptographic and policy eligibility, call M1.3 `record_successful_use()`. That operation re-reads scoped state and enforces expiry and terminal-state rules before incrementing. Return success only if usage recording succeeds.
7. Construct a sanitized immutable result. Follow the API spec's uniform `HTTP 200 {authenticated:false, reason:"invalid_credential"}` for credential failures. Provider/repository/usage infrastructure failures fail closed and are represented internally as operational failure; exact HTTP mapping belongs to the API adapter and remains subject to the API's provider-failure contract.

## Requirements mapping

- **Lookup:** scoped public ID lookup, preserving non-disclosure for unknown and cross-scope IDs.
- **Policy:** M1.2 evaluator, credential's immutable effective policy snapshot, caller-requested scopes, and caller-supplied trusted peer IP only.
- **Lifecycle:** M1.3 status/expiry/use semantics; explicit `now >= expires_at` boundary check before use recording.
- **Usage:** a successful use is recorded after HMAC and eligibility. Single-use/max-use transition behavior remains M1.3-owned.
- **Replay:** sequential replay is blocked after a consumed transition. The in-memory repository cannot serialize simultaneous calls across threads/processes/instances and offers no durability. PostgreSQL M1.5 must supply transactional row serialization, authoritative post-lock expiry, revocation/suspension ordering, and atomic audit/outbox persistence.
- **Provider errors:** sanitized M1.1 exceptions remain fail-closed. No local key fallback. Invalid MAC is an authentication failure; provider unavailable/failure or malformed tag is an internal operational failure.
- **Identity:** service request UUIDs are trusted context, not claims trusted from a body. Application authentication/binding is outside M1.4's implemented dependency surface.
- **External failure mapping:** `docs/architecture/11_VERIFICATION_PIPELINE.md` and `13_API_SPECIFICATION.md` specify `invalid_credential` for malformed, unknown, mismatch, retired, expired, suspended, revoked, and consumed credentials. No HTTP endpoint is implemented. Operational failure mapping must remain in the future adapter.

## Unresolved decisions and limitations

- Application-auth interface and identity-context type are not implemented in this repository. This service treats its immutable tenant/application request fields as trusted adapter output; callers must not populate them from an untrusted request body.
- Exact HTTP mapping for key-provider, repository, and usage-write failure is not established by the M1 API documents. These remain distinguishable as sanitized internal operational categories without exposing provider detail.
- M1.3 lifecycle events are returned but are not durably audited. M1.5 PostgreSQL must atomically record use, lifecycle events, audit events, and outbox rows.
- In-memory lookup and `record_successful_use()` are separate operations and not concurrency-safe. The service makes no concurrent replay guarantee.

## Proposed files

- `src/udas/verification/models.py`: immutable request, reason/result, safe metadata models and input validation.
- `src/udas/verification/service.py`: staged resolver, crypto check, policy evaluation, lifecycle use recording, and sanitized result construction.
- `src/udas/verification/__init__.py`: public service API.
- `tests/verification/test_verification.py`: deterministic fixtures and parsing, scope, crypto, provider failure, policy, lifecycle, usage, and leakage coverage.
- This preflight and `02_VERIFICATION_IMPLEMENTATION_REPORT.md`.

No existing M1.1–M1.3 contract or implementation is to be changed.
