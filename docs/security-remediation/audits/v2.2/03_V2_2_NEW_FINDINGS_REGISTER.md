# New Findings Identified in the v2.2 Remediation

These findings are distinct from the 23 tracked items. They concern gaps within the proposed v2.2 corrections themselves. No finding is asserted about running code.

## V2.2-NEW-001 — High — Recovery ledger event state and replay eligibility are ambiguous

- **Affected components:** Independent ledger, PG outbox, revocation/key/app-credential transactions, backup anchor, restore replayer.
- **Scenario:** A durable IAL intent is appended, then the process crashes before the PG mutation; alternatively PG commits but the final ledger association acknowledgement is lost. On restore, AT-19 says to replay IAL events greater than `S_PG`, while the recovery protocol does not normatively define which ledger record states represent a committed mutation, a conservative deny intent, or an operation that must be discarded. Replaying an intent-only operation can revoke state that was never committed; skipping a committed operation can resurrect it. “Apply idempotently” does not resolve which state transition is authoritative.
- **Impact:** Incorrect or incomplete recovery of security state; either unintended mass denial or revival of revoked/retired credentials.
- **Documentation evidence:** `security-remediation-v2.2/02_RECOVERY_CHECKPOINT_PROTOCOL.md` gives intent → PG commit/outbox → commit association, then says replay IAL events after `S_PG`; it does not define an event state machine or recovery rule for each intent/commit combination. AT-19 repeats the ambiguity.
- **Recommended correction:** Specify immutable records and explicit states (`INTENT`, `PG_COMMIT_PROVEN`, `ABORTED` or equivalent), legal transitions, authority for each state, per-operation replay semantics, and how intent-only records conservatively affect authorization. Bind PG commit proof to transaction/event ID and WAL position. Define handling when the PG commit exists but association is absent.
- **Required acceptance test:** Crash at every state transition; restore from before/after corresponding WAL commit; assert exact operation state and authorization result for intent-only, committed-unacknowledged, acknowledged, duplicate and conflicting payload cases. Demonstrate independent derivation of state from ledger plus WAL.
- **Owner decision required:** Yes. The owner must approve whether a durable intent alone constitutes an accepted revocation/retirement and the resulting availability trade-off.
- **Status:** OPEN

## V2.2-NEW-002 — Medium — Route-class authorization leaves internal principal and route binding underdefined

- **Affected components:** API gateway, control plane, internal service identities, ledger/recovery routes, administrative lifecycle routes.
- **Scenario:** The matrix grants `I` many state-changing operations and also describes a dedicated internal ledger/checkpoint identity. Without a concrete route inventory and a per-operation internal identity allowlist, an implementation can map a broadly authenticated service identity to restore, credential mutation, or administrative recovery routes. The matrix's role-class test promise does not establish how service identity, tenant scope, caller delegation, and object authorization are authenticated.
- **Impact:** Privilege escalation or confused-deputy access through internal APIs; unauthorized administrative or cross-tenant state changes.
- **Documentation evidence:** `security-remediation-v2.2/06_API_AUTHORIZATION_MATRIX.md` uses one `I` column across many rows, while separately saying internal identities have per-operation allowlists. No concrete principal inventory or route-to-identity bindings are present; `13_CROSS_DOCUMENT_CONSISTENCY_REPORT.md` acknowledges route inventory remains outstanding.
- **Recommended correction:** Replace generic `I` grants with named service identities and exact permitted methods, tenant scope, authentication mechanism, network boundary, delegation rules, and per-operation authorization predicates. Split ledger/restore, exporter, verifier, and lifecycle workers where duties differ.
- **Required acceptance test:** Enumerate every method/path and service identity; generate denial tests for every ungranted operation, cross-tenant/object substitution, credential replay, and direct-network bypass. Show identity claims and policy digest in evidence.
- **Owner decision required:** Yes for internal trust topology and which service/operator identities may perform sensitive operations.
- **Status:** OPEN

## V2.2-NEW-003 — Medium — Recovery and audit stop rules do not define an independent alarm path as a required control

- **Affected components:** Outbox capacity, independent ledger, operations alerting, recovery readiness.
- **Scenario:** At audit/ledger failure or hard outbox capacity, mutations stop and readiness degrades. The design says alerts go to an independent operations channel, but does not require that channel, define its identity/availability, or say what happens when it is also unavailable. A storage exhaustion or ledger partition can therefore make the system fail closed without reliably notifying operators, prolonging outage and delaying incident response.
- **Impact:** Extended denial of service, missed recovery failure, or unnoticed inability to retain critical security events.
- **Documentation evidence:** `security-remediation-v2.2/07_AUDIT_OUTBOX_CAPACITY_AND_RECOVERY.md` requires independent operations alerts but leaves channel/capacity profile to owner. `02_RECOVERY_CHECKPOINT_PROTOCOL.md` requires alerting on integrity failure without defining delivery/fallback proof.
- **Recommended correction:** Define a separately administered, bounded alert path and health signal, on-call ownership, durable alert acknowledgement, local emergency behavior, and a maximum unacknowledged-alert interval. Explicitly state behavior if the alert path is unavailable; do not imply fail-closed itself gives observability.
- **Required acceptance test:** Disable primary and secondary alert routes during outbox saturation, ledger gap and restore-integrity failure; demonstrate bounded local signaling, independent detection, escalation and recovery without consuming the database capacity being protected.
- **Owner decision required:** Yes, operations channel, ownership and alert SLO.
- **Status:** OPEN

## Register summary

Three additional findings are recorded. They are not counted among the original 23 and are not VERIFIED or ACCEPTED_RISK.
