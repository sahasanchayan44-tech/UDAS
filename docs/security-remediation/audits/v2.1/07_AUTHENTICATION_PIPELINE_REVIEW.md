# Authentication Pipeline Review

## Pre-auth controls

The revised sequence correctly inserts network/global source controls before application credential verification and Vault work. It rejects caller-supplied IP and uses one trusted derived IP for throttling and policy. It also correctly acknowledges distributed volume cannot be stopped by per-source application limits alone.

The critical ambiguity is Redis-down behavior. If PostgreSQL fallback is invoked before application authentication, the phrase “no DB operation before this passes” is false unless it means no application credential/credential lookup. A fallback limiter write is still DB work and can consume the same resource being protected. Specify separate limiter pool/role, transaction budget and saturation policy. Define per-process vs cluster-global limit semantics; an attacker may multiply a process-local limit over replicas or reset it by restart.

Trusted proxy chain logic is directionally sound, but `Forwarded` and `X-Forwarded-For` differ grammatically. One must be selected before a parser is testable. “Exactly one configured header instance” may be incompatible with proxy stacks that append multiple header field instances; canonical combine/duplicate rules must be explicit. Ingress overwrite and direct-ingress prevention must be verified at the actual network boundary.

## Application credential authentication

Static key ID + 32-byte secret with HMAC verifier and TLS is owner-selected. It remains replayable by design. The system must avoid claiming request-level replay resistance. Unknown key IDs should be bounded and indistinguishable enough to avoid identifier enumeration. The v2.1 pipeline does not show whether application-secret verification uses Vault or a local verifier key, nor whether registry/key lifecycle checks are fenced with authentication. A captured valid app secret can trigger calls until immediate revocation is effective.

Zero-overlap application rotation is underspecified: database active uniqueness, exact activation transaction, multi-replica freshness, and in-flight request semantics are absent (NEW-007). AT-23 gives a result phrase without defining the accepted ordering for a request that authenticated just before revoke.

## Bearer verification

Canonical parsing and fixed length limits occur before credential lookup. The v2 cryptographic section contains byte-level bearer and app HMAC profiles and sample vectors; those are proposed, not approved. Constant-time local compare is required only for local comparison; provider verification behavior remains adapter-specific. Operational errors must remain distinct internally while external invalid-credential outcomes avoid useful enumeration.

## Rate and failure behavior

After app auth, tenant/public-ID controls are sensible, but unknown/not-found credentials should not allocate unlimited persistent buckets. For failed app auth, source/global counters must remain bounded. Redis and PG outages fail closed for protected work. Requirements should distinguish 429 due quota from 503 due unavailable security dependency and define retry headers/observability without exposing sensitive state.

## Reproducible attack cases

1. Disable Redis, flood many unknown app IDs from many source addresses, monitor PG limiter pool and Vault calls; demonstrate hard bounds.
2. Add arbitrary `X-Forwarded-For`/`Forwarded` from direct peer and through trusted proxy; ensure caller cannot select client IP.
3. Send multiple header lines, quoted/obfuscated Forwarded values, IPv4/IPv6 ports, all-trusted hops, overlong chains and proxy path bypass; each expected result must be explicit.
4. Pause application authentication after verifier result, revoke/rotate credential, and resume; establish exact acceptance point.
5. Pause issuance after MAC generation, rotate key; ensure issuance fence (NEW-002).
6. Exhaust buckets, PG connection pool and audit aggregation store; no silent limiter or audit bypass.

## Conclusion

The order correction is good but pipeline remains blocked by limiter fallback semantics, numeric limits, proxy profile, application credential rotation and authorization matrix. No end-to-end security test has run.
