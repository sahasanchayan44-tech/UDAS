# Recovery and Operational Review

## Backup, PITR and ledger checkpoint anchoring

v2.2 improves materially on a simple asynchronous outbox: it binds immutable backup identity, PostgreSQL system ID, LSN/timeline/WAL manifest and an external signed ledger checkpoint; recovery is isolated and offline until evidence validates. It correctly rejects missing anchors, gaps, old backups beyond retained ledger history and invalid signatures.

The remaining critical issue is the exact proof relation among ledger sequence S_B, PG-committed event watermark S_PG, WAL commit metadata, transaction ID and event UUID. Events are appended to the ledger before PG commit for some operations. A backup can include an intent but not its PG commit, or include the commit while the ledger's commit association is absent. The documents do not define which record sets are replayed and which intents are considered accepted. The signed checkpoint protocol therefore does not yet provide an unambiguous completeness proof. Restore from WAL and verify all events needs an independently reproducible mapping, not just a metadata field supplied by a backup process.

The chosen design also couples authorization-changing operations to a synchronous external dependency while allowing verification to continue under conditions that are not fully operationalized. Trusted PG state is current needs a startup/health state machine and a durable method to know a ledger outage did not overlap an unobserved rollback or recovery condition. No timeout-based completeness is correct, but service availability choices need owner approval.

## Audit outbox and poison events

Class A events, immutable UUID/digest, bounded retries, quarantine and stop admission address the poison-row exhaustion issue. Missing decisions remain material: exact byte/row/WAL limits, capacity reserve, retention, sink SLO, quarantine sizing and what verification can continue if Class B/C failure logging is impaired. The independent operations channel is required by prose but not selected or made failure-observable. At hard capacity, an alert might itself be unable to persist in the same system.

## Rate limiting and trusted proxy

Stage order separates emergency fixed-memory buckets and Redis from a dedicated PG limiter pool/role and app authentication. This is technically plausible. No rate, burst, memory/cardinality, pool, timeout, breaker or overload values are fixed; no ingress provider/topology/header/CIDR is selected. Emergency-only operation during Redis+PG outage has no globally consistent limit; this is acknowledged but must be part of the availability/security profile. A pre-auth per-process bucket may be bypassed by distributing source addresses unless ingress/global capacity is also specified.

## Disaster recovery and key custody

No actual independent ledger service, backup product, immutable storage, signed checkpoint-key custody, retention configuration, operator role model, secondary-region plan, tested RTO or restore drill exists. Key custody, Vault restore, DB restore and ledger recovery must be treated as one coordinated failure domain. A signed anchor is not useful if its signing key or ledger administration shares the same compromised runtime/DB authority.

## Deployment trust roots and provenance

The docs name SBOM, signatures, provenance, SCA, secret scanning and startup hardening but do not select signer, trust root, verification policy, dependency thresholds, provenance predicate, exception process, base image policy or deployment verifier. AT-24 is not objective until those values and the exact enforcement point are frozen. There is no evidence of artifact signatures or reproducible provenance.

## Privileged actions

The route matrix references step-up and two-person approval, but privileged identity lifecycle, recovery quorum and internal service authority remain incomplete. Event retention, independent alerting, break-glass use and post-use review lack a selected operator model. No privileged action has runtime evidence.
