# 13 — REST API Specification (M1)

All endpoints are served over **HTTPS (TLS 1.3)** under `/v1/` with strict request-size limits (e.g., `64 KB` max body). Incorporates `UDAS-AUD-003`, `UDAS-AUD-006`, `UDAS-AUD-008`, and `UDAS-AUD-009`.

---

## 1. Core M1 Endpoints

The token's `public_id` is 12 raw random bytes represented as exactly 16 canonical unpadded Base64url characters. It is not a UUID. UUID fields such as `credential_id`, tenant ID and application ID use canonical UUID representation; cryptographic UUID bytes are 16 RFC 4122/network-order bytes. Owner approval dated 2026-12-24 confirms the bearer HMAC v1 contract in [Architecture Specification v2 §9](UDAS_ARCHITECTURE_SPECIFICATION_V2.md).

### 1.1 `POST /v1/auth/verify` (Data Plane)
- **AuthN / AuthZ:** Confidential `application_credentials` (`Authorization: UdasApp <app_key_id>:<app_secret>`).
- **Rate Limits (Layered):** (1) App + trusted network peer IP (ignoring unverified `context.client_ip`); (2) `public_id` rate limit.
- **Retry Semantics (`UDAS-AUD-008`):** Non-idempotent for `single_use=true`. If a response is lost after commit, retrying returns `authenticated: false` (`invalid_credential`).

**Example Request:**
```json
{
  "token": "udas_b1_9xK2mP4qR7vL1nW8_4fH8zC3yT6jN0dG5sA2uE9kM1pQ7rX4w",
  "context": {
    "required_scopes": ["orders:read"]
  }
}
```
**Example Response (`200 OK` — Valid / Invalid):**
```json
{ "authenticated": true, "credential_id": "01941234-5678-7abc-8def-0123456789ab", "public_id": "9xK2mP4qR7vL1nW8", "subject_ref": "svc:billing-worker", "scopes": ["orders:read"], "expires_at": "2026-12-24T15:25:34Z" }
```
```json
{ "authenticated": false, "reason": "invalid_credential" }
```

The shown secret segment is 32 unpadded Base64url characters and canonically decodes to 24 bytes. It satisfies the 16-byte minimum; it is not the stated 32-byte default. A 32-byte default example must use a canonical 43-character secret segment.

### 1.2 `POST /v1/credentials` (Data Plane — Issuance Idempotency `UDAS-AUD-006`)
- **Required Header:** `Idempotency-Key: <uuid-or-client-key>` (scoped to `(tenant_id, application_id)`).
- **First Call (`201 Created`):** Returns `credential_id`, `public_id`, `token` (**once**), `expires_at`.
- **Lost-Response Retry (`409 Conflict`):** Returns `{"error": "idempotency_conflict_secret_unavailable", "credential_id": "...", "public_id": "..."}`—never creates a duplicate credential and never re-discloses the secret. Caller may revoke `credential_id` and issue a new one.

### 1.3 `POST /v1/credentials/{credential_id}/revoke` & Control Plane Endpoints
- **Revocation:** Idempotent (`200 OK`), atomic `credentials` + `revocations` + `audit_events` commit.
- **Control Plane (`/v1/applications`, `/v1/policies`, `/v1/admin`, `/v1/audit`):** Requires separate **Administrator Auth** (MFA + short-lived session + CSRF protection + RBAC).

## 2. Authorization, CORS, and transport contract status

Production transport requires TLS 1.3 at the external boundary. Proxy-to-application protection, direct-ingress restriction, and whether TLS must be re-established internally remain deployment-profile decisions. CORS is not an authorization mechanism. Exact allowed origins, methods, headers, and credential behavior are **open** and must be configured explicitly; wildcard origins are prohibited for credentialed requests. Endpoint-by-role authorization must be documented before implementation. Existing `64 KB` request-body limit is a stated target; response-size and per-endpoint limits remain to be specified.
