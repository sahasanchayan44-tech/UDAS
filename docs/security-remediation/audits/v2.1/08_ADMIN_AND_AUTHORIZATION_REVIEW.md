# Administrator and Authorization Review

## Administrator protocol

The proposal separates administrator authentication from app/bearer credentials and includes WebAuthn challenges, short-lived opaque sessions, CSRF protection, server-side session state, step-up, tenant scoping, factor replacement and a multi-admin recovery concept. This is a meaningful improvement.

It is not yet a complete protocol. The relying-party ID/origin/host deployment mapping, authenticator attestation/backup eligibility policy, user verification requirement, challenge-store atomic consume behavior, session cookie path/domain, session key/verifier key management, recovery delay, quorum for an empty tenant, bootstrap identity proofing, break-glass custody, and audit authority are open or only described generally. Recovery is the highest-risk MFA bypass and cannot be approved by saying “two admins” until identity, authority scope and inability to self-approve are enforced.

A host CLI break-glass path may be safer than an unaudited web bypass, but it still needs an operator identity, dual-control/custody, command scope, replay prevention, independent event record and post-use action. The proposed behavior that emergency action is blocked when audit is unavailable may conflict with a business continuity requirement; owner decides that trade-off.

## API authorization

“Default deny” and separate role names are not sufficient without a complete route/action matrix (V2.1-NEW-005). It must enumerate application, tenant admin, platform admin, auditor, recovery and internal operator for every endpoint and every object/action, including cross-tenant target IDs, list filters, bulk operations, key lifecycle, audit export, health, idempotency replay and admin recovery. AT-11 currently depends on a matrix absent from the inspected dossier.

CORS is not authorization. Exact allowed origins, credentialed request policy and admin/public origin separation need a selected profile. Internal TLS and service authentication also remain profile decisions. Generic errors should not leak tenant/object existence but operational failures must remain visible to operators.

## Owner vs architect

Owner decisions: MFA factor baseline, recovery quorum and emergency availability, admin bootstrap authority, two-person operations, public admin origin, role/business permissions, and tenant-level risk tolerance. Architect-owned work: exact protocol invariants, route matrix, replay prevention, factor/session revocation ordering, CSRF tests, and auditable failure behavior. The owner should approve risk choices, not have to invent protocol mechanics.

## Tests

AT-22 is only startup configuration validation and does not test admin auth/recovery. Separate executable tests are required for WebAuthn origin/RP binding, challenge one-use, session fixation and revocation, CSRF, step-up age, cross-tenant authorization, recovery quorum abuse, factor loss, emergency path, audit outage and brute-force/resource limits. No admin tests have run.
