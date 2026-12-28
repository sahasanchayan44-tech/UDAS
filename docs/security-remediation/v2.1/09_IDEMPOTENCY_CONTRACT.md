# 09 — Issuance Idempotency Contract

**Status:** Proposed; retention/reuse/quota values require owner approval.

> **Automatic rotation alignment (2026-12-27):** [M1.5 21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](../../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) §6 reapplies this scoped-UUID-key, RFC 8785 JCS + SHA-256, same-key/no-secret-replay, retention/cleanup, and S1–S5 gate composition pattern to manual/scheduled credential rotation under a separate proposed profile `"udas-rotation-v1"`. Rotation additionally uses DB-enforced at-most-one open rotation per old credential, stable `rotation_id`/`event_id`, and activation-specific same-key behavior. Rotation idempotency is **owner-pending and unimplemented**; this existing issuance contract remains unchanged and no token is ever stored or re-disclosed.

## Key syntax and scope

- Header name: Idempotency-Key.
- Require canonical lowercase UUID text (36 ASCII chars, 8-4-4-4-12 hexadecimal with hyphens). Reject whitespace, duplicate header, malformed/noncanonical text, and overlong values before DB access.
- Scope is (tenant_id, application_id, idempotency_key), where tenant/application come from authenticated app context, never body.
- UUID is a deduplication handle, not authentication. Do not log raw key unnecessarily; it is not a secret, but can correlate requests.

## Canonical request fingerprint

After schema validation and default resolution, construct one normalized request object containing all fields that affect issuance: tenant UUID, application UUID, selected immutable policy-version UUID, secret byte length, expiry/TTL, single-use flag, finite/unlimited max-use state, requested scopes, subject reference and any other issuance-affecting caller field. Fields not applicable are explicit null/empty values according to API schema. Exclude transport-only headers, request ID and the idempotency key itself.

Serialize using RFC 8785 JSON Canonicalization Scheme over UTF-8. UUID strings are lowercase canonical format; integers are JSON safe-range integers; no floating point; arrays with set semantics (such as scopes) are validated, sorted lexicographically by UTF-8 bytes, and deduplicated before serialization. Strings preserve exact accepted code points; if UDAS later normalizes Unicode, that normalization must be versioned. Include a schema marker such as fingerprint_profile: udas-issue-v1.

request_fingerprint = SHA-256(UTF8(canonical_json)), exactly 32 bytes. This is unkeyed because input contains no secret; do not fingerprint/store bearer token or app secret. Persist fingerprint profile/version and digest. Profile changes require a new version and explicit coexistence behavior.

Owner/API review must ensure every response-affecting and credential-affecting input is either included or deliberately excluded.

## Transaction and races

Use a unique constraint on tenant/application/key as concurrency arbiter. One transaction creates credential, verifier, completed idempotency row, audit event and outbox. Do not persist token plaintext, base64 secret, raw HMAC message, or a recoverable token.

- **First winner:** Generates token/verifier; inserts all records; commits; returns plaintext token once.
- **Concurrent same key/same fingerprint:** Loser waits for unique conflict resolution, reads winner row; returns 409 secret unavailable with non-secret credential/public IDs. It never returns or reconstructs bearer token.
- **Same key/different fingerprint:** 409 idempotency_key_reused; no credential inserted.
- **Failure before transaction commit:** Entire issuance rolls back; no completed key record or credential persists. A retry can win and issue.
- **Commit succeeds, response lost:** Retry returns conflict/secret unavailable and identifiers; caller revokes if needed and issues with a new key.
- **Public-ID collision:** Regenerate under bounded retry; only winning credential transaction has durable records.
- **Vault timeout/unknown status before transaction:** No DB issuance commit. Reconcile provider operation if a key-management action was involved; bearer HMAC operation is retried only per provider operation contract.

The design avoids a reservation lease because credential, verifier, idempotency and audit rows are one short transaction. Do not hold a transaction during long Vault operation; compute candidate token/verifier before insert, and discard loser material.

## Retention, reuse and resource protection

Proposed default is retain idempotency tombstone for at least 30 days after commit, then permit reuse only after expiry and cleanup are committed. Thirty days is a recommendation, not owner-approved. Alternative: permanent compact tombstones (strongest duplicate prevention, unbounded logical growth). Owner selects retry horizon and reuse semantics.

Enforce max requests/key per tenant/app, total outstanding row quota, request-body size, index capacity, cleanup batch limit and expiry index. Reject capacity exhaustion with 503/429, never bypass dedup. Expiration cleanup cannot race with an in-flight conflicting insert; delete in bounded transaction and uniqueness applies after deletion. Document that reuse after tombstone deletion is a new issuance.

## Required tests

Extend AT-14 to test canonical JSON equivalence, property omission/default normalization, sorted scopes, Unicode, duplicate keys/header, invalid key syntax, same/different fingerprint, N-way race, rollback at all inserts, lost response, retention boundaries, concurrent cleanup and quota exhaustion. Inspect all sinks for token non-storage. No tests run.
