# 04 — Control Plane Architecture

The **Control Plane** manages configuration, administrative identity, tenant/application lifecycle, policy versioning, key metadata, and audit visibility. It is **not** on the critical path for per-request token verification. Incorporates `UDAS-AUD-009`.

---

## 1. Control Plane Responsibilities (M1)
- **Tenant & Application Management:** Register tenants and applications (`confidential` vs `public`).
- **Application Credential Management:** Issue, rotate with zero overlap in M1, and revoke `application_credentials` (`app_key_id` + keyed HMAC `secret_verifier`). See the consolidated proposed protocol in [v2 §12](UDAS_ARCHITECTURE_SPECIFICATION_V2.md#12-application-authentication).
- **Policy Management:** Author hierarchical policies and publish immutable `policy_versions`.
- **Credential Governance & Key Metadata:** Suspend, revoke, and rotate credentials; trigger `encryption_key_versions` lifecycle transitions (`active` -> `verify_only` -> `retired`).
- **Audit Management:** Query tenant-scoped `audit_events` and monitor `audit_outbox`.

## 2. Administrator Authentication & Security (`UDAS-AUD-009`)
Administrator authentication is **completely separate** from Data Plane bearer authentication and `application_credentials`:
- **MFA Mandatory:** All `platform_super_admin` and `tenant_admin` accounts must enroll in MFA (WebAuthn/TOTP) before accessing Control Plane mutations.
- **Session Security:** Short-lived, HttpOnly/Secure/SameSite=Strict admin sessions with idle and absolute timeouts, separate from Data Plane tokens.
- **CSRF Protection:** Anti-CSRF tokens or custom header enforcement on all state-changing admin endpoints.
- **Recovery:** Break-glass recovery requires out-of-band multi-admin approval or host-level CLI/operator intervention, emitting high-priority `audit_events`.
- **RBAC:** `platform_super_admin` (global), `tenant_admin` (single tenant), `tenant_auditor` (single tenant read-only).
