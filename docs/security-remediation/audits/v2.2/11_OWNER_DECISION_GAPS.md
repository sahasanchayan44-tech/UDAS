# Owner Decision Gaps

Every item below is still open in v2.2. Recommendation is not approval. None is marked ACCEPTED_RISK.

| Decision | Required owner choice | Security/availability consequence |
|---|---|---|
| DEC-08 tenant isolation | Select shared-runtime guarantee or require separate runtime identity, DB authority, network and Vault scope per tenant trust domain. | Shared mode permits cross-tenant access and response forgery under runtime compromise; stronger isolation costs operationally. |
| DEC-09/16 recovery | Select independent ledger, administration/trust boundary, retention, RPO/RTO and availability mode. Decide whether durable intent alone accepts revocation. | Ledger failure can block authorization-changing operations and restore; incomplete proof must keep service offline. |
| DEC-15 audit | Set event retention, sink, loss policy, capacity, alert SLO and business continuity. | Stop-on-capacity protects event integrity but can stop issuance, verification consumption and admin changes. |
| DEC-11 limiter | Freeze global/per-instance rates, bursts, memory/cardinality caps, pool slots, timeouts and breaker thresholds. | Tight values reject legitimate load; loose values permit resource exhaustion. |
| DEC-12 network/IP | Choose ingress topology, trusted CIDRs, forwarded header/grammar, hop direction and bypass prevention. | Wrong proxy trust lets clients forge source identity; no proxy means socket peer identity. |
| DEC-05/06/07 Vault | Pin release/edition/build, auth method, hosting, tenant/purpose scope, custody and operator approval. | Provider-specific API/ACL/version behavior controls whether issuance and verification are safe and available. |
| DEC-10 idempotency | Approve retention, key reuse, retry horizon and quotas. | Short retention can create duplicates after client retries; long/permanent retention consumes storage. |
| DEC-13/14 admin | Approve factor assurance, enrollment/recovery, quorum, admin origin, internal transport and break-glass model. | Recovery can bypass MFA or create prolonged lockout; insufficient separation creates privileged abuse path. |
| DEC-17 release trust | Choose signer and trust roots, artifact/provenance predicate, SBOM/license/vulnerability thresholds and exception rules. | Unverifiable or compromised artifacts may deploy; strict policy can block emergency releases. |
| DEC-03 clarification | Accept zero-overlap activation semantics and possible brief denial if replacement is unhealthy. | Prevents concurrent old/new acceptance but replacement failure can make app auth unavailable. |
| Expiry semantics | Confirm post-lock sample is authorization instant even if commit is after expires_at. | Any alternative requires a stronger clock/commit contract; selected semantics permit a narrowly later commit. |
| Key retirement semantics | Confirm verification transaction winning the shared registry lock may finish before retirement; later commit is denied. | Defines “immediate” by serialized DB commit order, not network response arrival. |

## Owner decision versus technical work

Owner approval cannot substitute for technical specification and evidence. DDL/grants, exact route mapping, provider adapter grammar, lock SQL, ledger state machine, alert failure path and test oracles remain architect/implementation work. A risk acceptance must explicitly name scope, threat actor, residual consequence, duration/review trigger and approving authority; none is present for Level 2 shared-runtime exposure.
