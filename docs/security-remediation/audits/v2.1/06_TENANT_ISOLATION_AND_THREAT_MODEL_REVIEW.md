# Tenant Isolation and Threat Model Review

## Threat model

The remediation accurately states that shared runtime compromise permits unauthorized SQL under the runtime role, spoofing of tenant GUC, use of authorized Vault MAC operations, and forged application responses. It does not claim authentication integrity during this compromise. This is the correct boundary statement.

The isolation comparison is useful but should be read as conditional:

- Shared runtime/shared role: RLS and explicit predicates reduce accidental errors only. Arbitrary SQL using that shared role crosses tenant rows.
- Shared runtime/separate roles: meaningful only if runtime cannot access all credentials, connection pools are separated, and attacker cannot switch database identities. One process holding all role secrets remains a shared compromise domain.
- Per-tenant runtime/role/database: confines a tenant runtime only if orchestration, secret delivery and network policy prevent access to other tenant credentials and DBs. Shared host/root remains a common control plane.
- Separate infra accounts/hosts and Vault identities: strongest listed boundary, but host/cloud provider/control-plane and operator compromise remain.
- Database administrator compromise: per-tenant instances reduce cross-tenant reach only with distinct admin authorities; superuser can alter tenant DB state and defeat RLS.

## Practical recommendation

For a self-hosted M1, the owner must make an explicit product claim. If UDAS promises tenant containment against a compromised application runtime, the practical minimum is isolated runtime identity and DB authority per tenant trust domain, with separate network policy, secret delivery, and Vault ACL identity. If operations require one shared modular monolith and role, describe it as a shared compromise domain and do not market database RLS as tenant security against runtime compromise. Infrastructure isolation options can be staged without microservices.

This is a genuine owner risk decision because it trades deployment cost/complexity against the tenant security claim. The architecture author can recommend a tier but cannot accept risk for the owner.

## Test scope

AT-11 should test the published endpoint/role matrix, not merely two tenant IDs. AT-12 should include a controlled arbitrary-SQL/GUC spoof demonstration and prove the documented expected limitation. Isolated profile requires tests of secret access, runtime identity, DB grants, network reachability and pool separation. AT-21 must demonstrate the app’s authorized Vault oracle and forged response limitation; it cannot “pass” as prevention.

No tests were executed. Shared RLS does not satisfy isolation under the full Level 2 runtime compromise assumption. Host compromise remains a separate infrastructure control problem.
