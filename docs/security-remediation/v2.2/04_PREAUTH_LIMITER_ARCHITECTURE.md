# Pre-Authentication Limiter Architecture

## Ordered stages

1. **Ingress**: connection, body-size, TLS and per-listener request ceilings; reject malformed/oversized traffic before application work.
2. **Emergency limiter**: fixed-memory token buckets keyed only by bounded source identity and route class; hard cap on entries, short TTL, no caller-selected app/public IDs. This is process/edge protection, not globally exact.
3. **Redis global pre-auth limiter**: bounded source/network and route budgets before application credential lookup. Redis keys have fixed schema, TTL and cardinality ceiling.
4. **Optional PG persistence fallback**: only dedicated limiter pool and `udas_limiter` role with execute permission on fixed-cost functions, no application table access. A separate pool cap, statement timeout, queue timeout and circuit breaker are mandatory. No unbounded retry or per-request fallback loop.
5. **Application authentication**: only after pre-auth pass may app credential DB lookup and Vault HMAC occur.
6. **Tenant/application/credential limits**: apply authenticated tenant/app budgets; after bounded token parse, apply public-ID/credential budget. These cannot replace pre-auth limits.

Permitted pre-auth storage operations are only the defined limiter counters. Prohibited before gate: application credential/table lookup, tenant lookup, Vault/KMS call, idempotency lookup or app-specific policy query. Metrics distinguish `limiter_store_ops` from `auth_lookup_ops` and `vault_ops`.

## Budgets and isolation

Use one dedicated PG pool and role for limiter persistence, separate from authoritative transaction pools. Fixed per-instance maxima and query timeout are owner parameters and must be configured before deployment; absent configured values startup fails. Admission requires enough available limiter-pool capacity; pool exhaustion trips circuit breaker. PG function accepts only normalized fixed-size bucket keys and bounded batch sizes. Role cannot read/write credentials, keys, outbox or tenant data. Redis and PG budgets have cluster and per-instance caps; ingress/emergency limits cap overload if global consistency is lost.

No exact numerical rate is asserted here because workload/availability budget is an owner decision. The test profile must freeze requests/second, burst, pool slots, query deadline, bucket cardinality, breaker open/half-open thresholds and recovery interval before test execution.

## Failure behavior

- Redis unavailable: use PG fallback only when breaker closed and dedicated pool has reserved capacity. Otherwise ingress/emergency budget applies and excess is rejected (429/503 per frozen API contract); do not call app auth.
- PG saturated: limiter breaker opens; no new PG limiter calls, no retries, no app DB/Vault call for rejected requests. Existing authenticated operations remain governed by independent app pools and their own admission limits.
- Redis and PG unavailable: emergency/ingress ceilings only; requests beyond conservative fixed local budget fail closed. Never disable limiting silently.
- Recovery: bounded half-open probes, gradual admission, counters and alarms; no replay of queued limiter increments. Counters are advisory abuse controls, not authorization truth.

## Client IP and proxy parsing

Default source is socket peer. If a trusted proxy is selected, network policy blocks direct ingress; proxy overwrites exactly one selected header and strips caller copies. Select one grammar (`Forwarded` or `X-Forwarded-For`), trusted CIDR list, hop direction, maximum chain length and IPv4/IPv6 normalization. Reject malformed, duplicate/ambiguous or overlong input. Caller body IP is never authorization or limiter identity. Owner selects topology/CIDRs; parser and rejection behavior are architect-owned.

AT-16 uses forged headers/body, direct path, malformed chains, high-cardinality keys, Redis outage, PG saturation and pool exhaustion. Pass requires bounded resource counters, zero credential/Vault operations before gate and no limiter amplification. No tests executed.
