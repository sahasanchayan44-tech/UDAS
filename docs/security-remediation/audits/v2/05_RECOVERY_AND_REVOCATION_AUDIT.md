# 05 — Recovery and Revocation Audit

## Assessment

The specification correctly identifies stale PostgreSQL restore as capable of reviving revoked credentials, and distinguishes an independent recovery record from ordinary asynchronous SIEM export. It specifies maintenance mode and fail-closed handling for detected gaps. It does not yet establish that absence of a detected gap proves completeness.

## Finding V2-REC-01 — High

No ledger technology, write path, atomic acknowledgement protocol, sequence authority, tamper-evident checkpoint scheme, retention, RPO, or outage recovery has been selected. If PostgreSQL commits a revocation and the outbox commit succeeds but the asynchronous exporter has not durably exported it before the database is lost, a stale database snapshot plus an apparently valid ledger checkpoint can omit the revocation unless an explicit high-watermark/ack proof exists. Therefore the dossier does not yet prove a revoked credential cannot become valid after restoration. Full details: [findings register](09_FINDINGS_REGISTER.md#v2-rec-01).

## Recovery behavior

“Complete verified recovery evidence” is the right gate but is not an implementable criterion until the independent system can prove a contiguous, authenticated high-watermark covering the restored DB commit point. An emergency bulk retirement can prevent use by invalidating whole key scopes, but the spec correctly states this is a coarse availability-impacting fallback and not proof of event completeness. RPO/RTO are open. AT-19 remains blocked and unexecuted.

Revocation and suspension share the credential row serialization point for online verification, subject to the expiry and key-retirement findings. The semantics are documented but untested.
