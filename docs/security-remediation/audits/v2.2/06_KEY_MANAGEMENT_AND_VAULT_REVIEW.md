# Key Management and Vault Review

## Data plane versus control plane

The three-identity model is directionally strong: request-serving data plane may invoke allowlisted exact-version HMAC; control plane provisions and rotates; operator/deployment authority configures Vault and custody. Separate credentials, policies, identities and network paths are required. These are proposals only. There is no selected Vault release/edition, auth method, deployment, ACL text, identity attestation or evidence that data-plane processes cannot obtain control credentials.

## Key lifecycle coherence

The registry's immutable UDAS key ID, provider ref/native version, state and epoch is a coherent authority model. Issuance computes outside locks then verifies exact active ID/epoch/version under lock. Verification computes provider MAC outside locks then final-checks registry state under the same lock used by retirement. The commit order defines race semantics and avoids RPC-held database locks. Stale issuance candidates are discarded.

Open edge cases include concurrent key creation/activation retries, partial provider operation and registry transaction, alias/version remapping prevention, tenant/global key scope binding, and whether epoch changes for every metadata change that affects authorization. A provider can be physically usable after logical retirement; every request path must enforce DB state. Conversely, premature physical threshold change can make verify-only credentials unavailable. Reconciliation must not infer state from Vault “latest.”

## ACL and cryptographic conformance

The v2.2 doc says data plane is denied create/configure/rotate/delete/export/list and control plane lacks credential access. AT-18 should verify every path, not merely successful HMAC. Need exact key path allowlisting and purpose-specific request data; native version must be explicitly selected, and key provider must reject unknown algorithm, malformed encoding, missing version and response/request version mismatch.

The proposed 32-byte tag representation is plausible but adapter-specific response forms remain deliberately unasserted. This must be resolved for a pinned release with actual requests and responses. Ensure management identity does not get broad wildcard capabilities for convenience, and audit log principal/operation records are independently retained.

## Custody, failure and recovery

No key backup/custody, Vault seal/unseal, HA, restore, disaster recovery, break-glass, auth token renewal or provider audit retention model is chosen. Vault outage correctly fails issuance and verification closed, but availability bounds and health/readiness behavior must be fixed. Emergency retirement's logical DB fence can deny usage immediately only while the authoritative DB is intact; restored DB protection depends on the independent ledger protocol.

## Evidence needed

Provider build digest and configuration; actual ACL policy and negative capability probes; workload identity claim and credential isolation; known-answer vectors; explicit-version requests; rotation/retirement race schedules; sealed/outage/renewal/recovery drills; independent provider audit receipts; and proof no raw key leaves Vault. Nothing in the reviewed material supplies these runtime results.
