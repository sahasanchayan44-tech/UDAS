# UDAS Frontend API Contract Conventions

**Status:** Integration-readiness contract for future M1.5/M1.6 HTTP endpoints.  
**Active endpoints today:** Only `GET /health/live` and `GET /health/ready` exist.

---

## 1. Structure & Versioning

- **API prefix & versioning:** Future business endpoints should use explicit URI versioning (`/v1/...`), leaving `/health/live` and `/health/ready` unversioned.
- **Resource naming:** Lowercase plural nouns (`/v1/applications`, `/v1/credentials`, `/v1/keys`, `/v1/policies`, `/v1/events`, `/v1/recovery-gates`).
- **Correlation ID:** Every request sends or receives `X-Request-ID` (`^[A-Za-z0-9._-]{1,64}$`); backend echoes it on all responses including errors.
- **Pagination / Filtering / Sorting:** Cursor-based pagination (`cursor`, `limit` with strict server-side max), explicit allowlisted filters, deterministic ordering (e.g., `(created_at DESC, id DESC)`).
- **Identifiers & Timestamps:** Canonical lowercase hyphenated UUIDv4 strings; UTC ISO-8601 timestamps ending in `Z`.

---

## 2. Sanitized Error Envelope

Matches `src/udas/api/errors.py`:

```json
{
  "error": {
    "code": "invalid_credential",
    "message": "Invalid credential."
  },
  "correlation_id": "a1b2c3d4-..."
}
```

Never expose SQL errors, stack traces, DSNs, database passwords, Vault responses, raw HMAC keys, or plaintext bearer tokens.

---

## 3. Security Requirements (Owner Decisions Preserved)

- **Tenant context:** Always validated as canonical lowercase hyphenated UUID and bound via `SET LOCAL app.current_tenant_id`. Missing/malformed context fails closed (`400`/`401`).
- **Admin vs. application auth:** Separate planes. Browser admin auth/session lifetimes/WebAuthn recovery require owner approval (`DEC-13-01`); **do not invent** a browser auth mechanism.
- **CSRF & CORS:** Required for browser-based cookie sessions once `DEC-13-01` and `DEC-14-01` are approved. No wildcard CORS.
- **Rate limiting:** Numeric budgets and trusted proxy CIDRs require owner approval (`DEC-11-01`).
- **Client storage:** Never store bearer secrets in `localStorage` or `sessionStorage`.
- **No silent demo fallback:** Failed live API calls surface explicit error/unavailable states; demo data is never substituted silently for live failures.
