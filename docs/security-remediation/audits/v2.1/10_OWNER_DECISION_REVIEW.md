# Owner Decision Review

Owner approval is appropriate for business risk, availability, cost, deployment promise and governance. It should not be used to defer protocol details an architect can specify.

## Genuine owner decisions

| Decision | Why owner approval is needed | Architecture recommendation |
|---|---|---|
| Shared vs isolated tenant deployment (DEC-08) | Cost and product promise; determines whether tenant isolation is claimed during runtime compromise. | If runtime compromise containment is promised, require per-tenant runtime identity, DB authority, network policy and Vault identity. Otherwise describe a shared compromise domain and RLS as bug defense only. |
| Recovery authority and RPO/RTO (DEC-09/16) | Infrastructure spend and willingness to block revocation/restore when authority is unavailable. | Synchronous independent security-event authority for revoke/retire; fail closed. Bind backup/PITR anchors to authority sequence before accepting restore points. |
| Vault release/edition/auth profile and MAC location (DEC-05/06) | Provider support, self-hosted operations, recovery, token custody. | Pin a supported Vault release; separate runtime MAC identity from operator lifecycle identity; no local fallback. |
| Key scope / blast radius (DEC-04/07) | Global vs per-tenant operational cost and compromise impact. | Start global purpose-separated keys only if shared risk is accepted; isolated tenant profile should use separate provider identity/key scope where practical. |
| Expiry validity instant | User-visible token lifetime semantics. | Use post-lock database sample; a transaction sampled before expiry can commit afterward. Declare validity at sampled authorization instant. |
| Rate quotas, capacity and ingress topology | Availability and abuse tolerance depend on workload and deployment. | Fixed bounded budgets and ingress limits; use dedicated limiter pool; fail closed on store exhaustion. |
| Proxy header and trusted CIDRs | Specific reverse-proxy stack and network ownership. | Socket peer default; one documented header grammar; overwrite at ingress; block direct access. |
| Audit loss/retention/sink | Compliance, cost and forensic evidence requirements. | Mandatory state events transactional; independent authority for revocation/key events; capped aggregates and explicit loss alerts. |
| Idempotency retention/reuse | Client retry window and duplicate issuance risk/storage cost. | Retain tombstones longer than maximum documented retry window; no reuse during that horizon. |
| Admin factor/recovery/emergency rules | Admin onboarding, availability and irreversible action governance. | WebAuthn user verification; two-person recovery for privileged admins; no email-only reset; offline break-glass under dual control. |
| API route permissions, public admin origin, internal transport | Business roles, deployment topology and public exposure. | Default deny, complete route matrix, explicit origins, TLS on untrusted/shared network. |
| Release thresholds, signer root, license policy | Risk appetite, legal policy and organization trust roots. | Block KEV/critical and unverifiable provenance; signed exact artifact digest; expiring exceptions. |

## Architect-owned specifications

- Exact PostgreSQL row lock order, guard predicates, SQLSTATE retry handling and timeout behavior.
- Key registry issuance fencing and verification retirement fencing.
- Exact Vault request/response parsing for the selected pinned release.
- KeyProvider capability split and error taxonomy.
- Canonical request fingerprint field list after API schema freeze.
- RLS coverage/table/function/sequence inventory and role privileges.
- Proxy-chain parser grammar after header choice.
- Test barriers, expected rows/events, fixture outputs and evidence format.
- Recovery backup/PITR anchor protocol and fail-closed state machine.

The owner should accept or reject recommended risk/operational profiles; missing technical details should not be presented as choices for the owner to design.

## Decisions currently unresolved in repository

Owner decision register V2 marks DEC-06, DEC-08–17 as Proposed/open in varying forms; ADR-016–019 remain Proposed. There is no evidence of owner approval for a v2.1 remediation profile or implementation. No approval is inferred by this audit.
