# 06 — Rate Limiting and Trusted Client IP

**Status:** Proposal; quotas, deployment topology and capacity remain owner/deployer decisions.

## Single derived IP rule

One resolved trusted_client_ip value is used for network rate limiting and IP-based policy authorization.

1. Default: use direct TCP socket peer. Ignore all forwarding headers and body/context IP fields.
2. Proxy mode: enable only with explicit trusted proxy CIDRs, one configured header strategy (recommend Forwarded or X-Forwarded-For, never an ambiguous mix), ingress that overwrites/removes caller-provided copies, and firewall/network policy preventing direct app ingress.
3. If socket peer is not in a trusted proxy CIDR, use socket peer and ignore forwarded data.
4. If socket peer is trusted proxy, require exactly one configured header instance and parse a bounded address list. Walk from nearest hop right-to-left, skipping configured trusted proxy addresses; select first untrusted address as client. Require syntactically valid IP literals and bounded hop count/bytes.
5. Duplicate header instances, malformed values, empty chain, all-trusted chain, overlong chain, unexpected port/obfuscated values, or header mismatch: reject before auth; do not fall back to caller-controlled data.
6. Never use context.client_ip or another caller-asserted value for authorization or rate-limit keys. It may be retained only as explicitly untrusted telemetry, if needed and redacted.

Exact header format and CIDRs are deployment-profile choices; this algorithm is normative once the owner selects the header. Do not enable proxy mode with partial config.

## Ordered control pipeline

1. **Network ingress limits:** LB/reverse proxy enforces connection/request-rate, connection count, TLS, body-size and coarse source controls before forwarding. UDAS cannot guarantee protection against upstream network saturation.
2. **Global pre-auth UDAS limit:** Before parsing app identity into a resource key, apply fixed-cardinality process/instance and source-IP token buckets. No Vault/DB operation before this passes. Unknown caller IDs do not allocate per-ID buckets.
3. **Pre-auth parsing guard:** Enforce header/body sizes, syntax and bounded app key ID format; compute a bounded, non-reversible bucket key only from canonical key ID if a fixed global map can be used. No raw credential secret stored in bucket.
4. **Application authentication:** Resolve app credential in PostgreSQL and verify HMAC using KeyProvider. Invalid credentials increment a bounded global/source failure counter, not attacker-controlled arbitrary app buckets.
5. **Application limits:** After authentication bind tenant/app from DB, then apply application_id + trusted_client_ip and application-wide quota.
6. **Token parse:** Strict ASCII canonical bearer parser before bearer DB/Vault lookup.
7. **Tenant and credential limits:** Apply tenant-wide quota and tenant_id + public_id limit; cardinality/TTL caps apply. Random public IDs must not allocate unlimited persistent buckets.
8. **Credential lookup/MAC/policy/atomic use:** Proceed only under configured limits. Record audit according to [08](08_AUDIT_FAILURE_POLICY.md).

The global pre-auth token bucket must be conservative and bounded. Numerical values require load/capacity testing and owner approval. Per-source controls cannot stop distributed volumetric abuse; ingress limits are required.

## Store and failure behavior

- Redis is optional, non-authoritative and treated as untrusted input. Use atomic bounded updates, TTL and fixed maximum bucket count.
- If Redis is configured but unavailable and PostgreSQL is healthy, use PostgreSQL atomic-upsert fallback with strict connection/statement limits and bucket cap.
- If PostgreSQL is unavailable, application auth and credential state cannot be validated; return 503 even if Redis is healthy.
- If both Redis and PostgreSQL are unavailable, return 503. Never bypass configured limits.
- If a limiter store is full, cannot atomically update, or exceeds a configured capacity threshold, reject/503 and alert; do not create unbounded fallback rows.
- If Redis is absent, use PostgreSQL by configuration. If the PG fallback is capacity-exhausted, fail closed.
- Keep attacker input out of unbounded metric labels/log keys. Aggregate failures into fixed dimensions/windows and cap TTL/eviction work.

## Required tests

Expand AT-16 with DB/Vault call count zero for blocked pre-auth requests, high-cardinality app IDs/public IDs, both-store outage, Redis-only outage, PG-only outage, bucket-full behavior, malformed/duplicate forwarding headers, direct ingress, untrusted peer, and mixed trusted chain. Verify policy authorization uses the exact same resolved IP as limits. Not run.
