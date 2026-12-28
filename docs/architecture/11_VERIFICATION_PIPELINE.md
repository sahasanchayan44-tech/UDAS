# 11 — Verification Pipeline

This document specifies the **layered M1 Bearer Verification Pipeline** executed by `POST /v1/auth/verify`, incorporating audit corrections `UDAS-AUD-002`, `UDAS-AUD-003`, `UDAS-AUD-007`, `UDAS-AUD-008`, and `UDAS-AUD-012`.

---

## 1. Pipeline Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client / Presenter
    participant App as Relying Application
    participant DP as UDAS Data Plane (/v1/auth/verify)
    participant RL as Ingress + bounded pre-auth + layered limiter
    participant Crypto as Cryptographic Core
    participant KMS as KeyProvider / KMS
    participant DB as PostgreSQL (RLS)

    Client->>App: Request with Bearer Token
    App->>DP: POST /v1/auth/verify (App Auth + token + trusted peer IP)
    DP->>RL: 1. Network/global source pre-auth limits (no DB/Vault yet)
    DP->>DP: 2. Parse bounded app credential identifier
    DP->>DP: 3. Authenticate calling app & bind tenant_id / app_id
    DP->>RL: 4. App + trusted peer/proxy IP limit
    alt Coarse rate limit exceeded
        RL-->>DP: Denied
        DP-->>App: 429 Too Many Requests
    end
    DP->>Crypto: 5. Parse ASCII token (canonical Base64url)
    alt Malformed / noncanonical token
        DP->>DB: INSERT audit_events (auth.failed: malformed)
        DP-->>App: 200 OK {authenticated: false, reason: "invalid_credential"}
    end
    DP->>RL: 6. Tenant/public-ID rate limit
    alt Public-ID limit exceeded
        RL-->>DP: Denied
        DP-->>App: 429 Too Many Requests
    end
    DP->>DB: 7. SELECT credential, verifier, policy_version, revocation WHERE public_id AND tenant_id
    DB-->>DP: Record (or Not Found)
    DP->>KMS: 8. Verify HMAC-SHA256 via key_version_id (active/verify_only; reject retired)
    KMS-->>DP: Constant-time match result
    alt Hash mismatch or not found or retired key
        DP->>DB: INSERT audit_events (auth.failed: invalid_verifier)
        DP-->>App: 200 OK {authenticated: false, reason: "invalid_credential"}
    end
    DP->>DP: 9. Check policy and advisory lifecycle state
    DP->>DB: 10. BEGIN READ COMMITTED; lock rows, post-lock time/state check, guarded mutation
    alt 0 rows updated (revoked / suspended / expired / race lost)
        DB-->>DP: 0 rows
        DP->>DB: INSERT audit_events (auth.replay_or_state_rejected)
        DP-->>App: 200 OK {authenticated: false, reason: "invalid_credential"}
    end
    DP->>DB: 11. INSERT success audit_event + audit_outbox; COMMIT TX
    DP-->>App: 200 OK {authenticated: true, credential_id, subject_ref, scopes}
```
*(Source: [verification-flow.mmd](../diagrams/verification-flow.mmd))*

---

## 2. Layered Verification & Rate-Limiting Sequence (`UDAS-AUD-003`)

1. **Ingress and pre-auth limit:** Apply network and bounded global/source-IP limits before any DB or Vault operation. No caller-controlled key creates an unbounded bucket.
2. **Authenticate Calling Application:** Verify `application_credentials` (`app_key_id` + HMAC-verified `app_secret`) and bind `tenant_id` and `application_id`.
3. **Application/source limit:** Enforce configured limits by bound `application_id` and the one trusted socket/proxy-derived IP. Never use caller-supplied `context.client_ip`.
4. **Parse & Canonicalize Token:** Validate `udas_b1_<public_id>_<secret>`, 47–68 ASCII-byte bounds, exact segments and canonical unpadded Base64url before bearer DB/Vault lookup. The public ID is exactly 16 encoded characters decoding to 12 raw bytes; it is not a UUID. UUID fields in the bearer HMAC are separate 16-byte network-order values.
5. **Tenant/public-ID limit:** Apply bounded tenant and `(tenant_id, public_id)` controls. Redis outage uses PG fallback; if PG is unavailable or limiter storage is exhausted, fail closed with `503`. Rate limiting is never silently disabled.
6. **Retrieve Record & Verify HMAC:** Fetch `credentials`, `credential_verifiers`, `policy_versions`, and `revocations` scoped by `(tenant_id, application_id, public_id)`. Verify `key_version_id` is `active` or `verify_only` (reject `retired`) and verify the owner-approved bearer-verifier v1 HMAC-SHA-256 profile via `KeyProvider`, using the exact recorded key version and full 32-byte tag.
7. **Evaluate Policy & Context Restrictions:** Check `required_scopes` subset of `allowed_scopes` and any `ip_allowlist` against the same socket-peer/trusted-proxy-derived address used by rate limiting. Caller-asserted IP is never an authorization input.
8. **Atomic Lifecycle & Consumption Transaction (`UDAS-AUD-002`):
     Use PostgreSQL `READ COMMITTED` with a short transaction. KMS calls and policy computation occur before the transaction; the final mutation rechecks mutable lifecycle state. A successful verification linearizes at commit of the credential update and its audit/outbox rows. No success response is returned before commit. The credential row is the serialization point shared by verification, suspension, and revocation. If verification commits before a later revocation, it may succeed; if revocation commits first, a later verification cannot succeed. A response already committed before a later revocation may arrive over the network after that revocation; the guarantee is commit order, not packet arrival order.

     Expiry must be evaluated after required row locks are acquired using one database current-time sample. `statement_timestamp()` is statement-start time and is not a post-lock decision clock. The proposed boundary semantics are in [remediation v2.1 §04](../security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md), pending owner review.

     **The single-statement SQL example below is historical and superseded** because statement_timestamp() is fixed at statement start and does not satisfy post-lock expiry semantics. Use the proposed lock/check/update contract in [remediation v2.1 §04](../security-remediation/v2.1/04_DATABASE_CONCURRENCY_SPEC.md); do not treat the old snippet as normative.

     Execute inside that transaction:
   ```sql
   UPDATE credentials
   SET use_count = use_count + 1,
       status = CASE
           WHEN single_use = true OR (max_uses IS NOT NULL AND use_count + 1 >= max_uses)
           THEN 'consumed'
           ELSE 'active'
       END,
       last_used_at = statement_timestamp()
   WHERE id = $1
     AND tenant_id = $2
     AND application_id = $3
     AND status = 'active'
     AND (max_uses IS NULL OR use_count < max_uses)
     AND (expires_at IS NULL OR expires_at > statement_timestamp())
     AND NOT EXISTS (
         SELECT 1 FROM revocations r
         WHERE r.credential_id = credentials.id
           AND r.tenant_id = credentials.tenant_id
     )
   RETURNING id, status, use_count, max_uses, expires_at;
   ```
   - **Single-use (`single_use = true, max_uses = 1`):** Exactly 1 concurrent request updates the row and transitions `status` to `'consumed'`.
   - **Bounded reusable (`single_use = false, max_uses = N`):** At most $N$ requests succeed; the $N$-th transitions `status` to `'consumed'`.
   - **Unlimited reusable (`single_use = false, max_uses IS NULL`):** `(max_uses IS NULL OR use_count < max_uses)` evaluates `TRUE`; `status` remains `'active'` until expiry, suspension, or revocation.
   - **Revocation/Suspension serialization:** Revocation and suspension must update the same credential row. Under `READ COMMITTED`, a blocked conditional update rechecks the updated row version after the competing transaction commits. The guarantee is that no verification mutation commits after a revocation/suspension commit. This does not guarantee network response arrival order.
9. **Transactional Audit Commit (`UDAS-AUD-007`):** Insert state-change/success `audit_events` and their `audit_outbox` rows in the **same ACID transaction** before returning success. Failure-attempt events with no lifecycle mutation follow the proposed policy in [remediation v2.1 §08](../security-remediation/v2.1/08_AUDIT_FAILURE_POLICY.md). Outbox delivery is asynchronous and at-least-once with stable event IDs; selected sink and retention remain open.

---

## 3. Retry Semantics & Failure States (`UDAS-AUD-008`, `UDAS-AUD-012`)
- **Non-Idempotent Single-Use Verification:** If a single-use verification commits in PostgreSQL and the HTTP response is lost in transit, the token is already `'consumed'` and a retry will return `authenticated: false` (`invalid_credential`). Replay **never** restores a consumed credential.
- **Rate-Limit Storage Failure:** If Redis is unreachable, default M1 mode `degrade_to_pg` uses PostgreSQL-backed rate-limit counters. If both Redis and PostgreSQL are unavailable, fail closed with `HTTP 503`. Rate limiting is **never** silently disabled.
- **Uniform External Failure:** Malformed, unknown, HMAC mismatch, retired key, expired, suspended, revoked, and consumed all return `HTTP 200 {"authenticated": false, "reason": "invalid_credential"}`.
