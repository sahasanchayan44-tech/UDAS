# 10 — Administrator Authentication and Recovery Proposal

**Status:** Proposed implementable baseline; factor/bootstrap/recovery choices require owner approval. Administrator auth is separate from app and bearer auth.

## Identity and enrollment

- Each administrator has immutable UUID, tenant/platform scope, status, roles, and audit identity.
- Admin identities are not application_credentials and never authenticate with bearer credentials issued by UDAS.
- **Recommended factor baseline:** WebAuthn/passkey with user verification for all platform and tenant administrators; require two enrolled authenticators for platform super-admins. TOTP as fallback is not included unless owner explicitly approves secure seed storage/recovery. This avoids silently introducing TOTP protocol scope into M1.
- Enrollment requires an authorized invite/bootstrap, identity verification, binding ceremony, user verification and audit event. Rebinding/replacing a lost authenticator requires step-up or approved recovery path; old factor revoked atomically.
- Bootstrap of first platform administrator must be offline/operator-controlled, one-time, expiring and disabled after use. Owner must select bootstrap custody and proofing.

## Login and session

1. Public admin origin is absent by default; if browser access enabled, use explicit HTTPS origin allowlist.
2. Apply network/global pre-auth limits and admin-identity failure counters before expensive factor checks. Do not disclose whether identity exists.
3. WebAuthn challenge is unpredictable, one-use, short-lived and bound to origin, RP ID, ceremony type and session. Reject replay, origin mismatch, user handle mismatch and signature/counter policy failures according to selected authenticator profile.
4. On success rotate session identifier and issue opaque 32-byte CSPRNG session secret in Secure, HttpOnly, SameSite=Strict cookie; store only keyed verifier/hash of secret, identity, auth time, factor level, created/idle/absolute expiry, revocation state and CSRF binding.
5. Proposed lifetimes: 15-minute idle and 8-hour absolute for normal admin; privileged step-up freshness 5 minutes. These are recommendations and require owner approval.
6. Every request checks session status, expiry, admin status, role and tenant scope server-side. Logout, factor replacement, admin disable, credential compromise and recovery revoke sessions. Rotate session on privilege change.
7. State-changing requests require anti-CSRF synchronizer token or strict custom header tied to session, Origin validation and SameSite cookie. CORS is explicit and never authorization. No bearer token accepted as admin session.

## Authorization and step-up

Default deny. Platform admin, tenant admin and tenant auditor are separate scopes. Tenant-admin operations require exact tenant match. Key retirement, recovery, bulk revocation, policy relaxation, admin factor replacement and role grant require fresh WebAuthn user verification no older than selected step-up window, explicit confirmation with target/action display, and a second administrator approval for destructive global operations. Owner must decide which actions require two-person rule.

## Recovery and emergency access

Proposed normal lost-factor recovery: two distinct already-enrolled administrators in the same authorized scope approve a recovery request; one cannot approve own request; delay/notification window; revoke lost factor and all sessions; enroll replacement with identity re-proofing; record reason, approvers, timestamps and target. A tenant with no second admin cannot recover using email alone.

Proposed emergency path: offline host-level break-glass credential, sealed/custodied outside the UDAS database/runtime; two-person operator authorization where supported; limited command set, no routine API login; always emits independent recovery/audit record and triggers alert, session revocation, credential review and post-use rotation. If independent audit channel unavailable, emergency action is blocked except separately approved life-safety/business continuity procedure that is documented as an accepted risk.

These alternatives are not approved. Owner must select factor model, bootstrap authority, quorum, delays, emergency process and recovery evidence. Runtime compromise defeats application-layer admin checks.

## Brute-force, audit and tests

Use pre-auth source/global limits from [06](06_RATE_LIMITING_AND_IP_TRUST.md), fixed identity failure windows, generic errors, lockout/step-up that avoids attacker-triggered permanent account denial, and alerts for failure spikes. Log no passwords, assertion secrets, WebAuthn challenge secrets beyond safe short-lived state, session cookie, CSRF token or recovery code.

Required future tests: enrollment/factor replacement, cross-origin and replayed WebAuthn, session fixation, expiry, logout/revocation, CSRF, tenant role abuse, step-up freshness, two-admin separation, lost-factor recovery, emergency use and rate-limit exhaustion. AT-22 does not cover these. No tests run.
