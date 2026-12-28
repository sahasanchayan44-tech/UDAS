# 04 — Database and Concurrency Audit

## Findings

- **V2-DB-01 (High):** Expiry is checked using `statement_timestamp()` in an UPDATE that may wait for the credential row lock. PostgreSQL fixes this timestamp at statement start, so if the statement begins before expiry, waits behind another transaction, and resumes after expiry, the predicate can still pass. That conflicts with “final mutation” and commit-linearization language. Require a post-lock current-time check or define a different precise time-of-check guarantee. See [finding](09_FINDINGS_REGISTER.md#v2-db-01).
- **V2-DB-02 (High):** The SQL does not include a final logical key-state check/serialization point. The Vault HMAC check occurs before the transaction; concurrent key retirement can race with credential consumption. Specify whether already-started checks may commit and implement a key-registry lock/check if retirement must be immediate at commit order.
- **V2-DB-03 (Medium):** The SQL shape is not complete executable DDL/transaction text: tenant setting is a placeholder `SET LOCAL`, application/version/policy joins are absent, and exact constraints/FK column pairs/global RLS policies are not given. This is acceptable as a design sketch, but not a final acceptance-ready DB specification.
- **V2-DB-04 (Medium):** Audit/outbox atomicity is clear for successful state changes. Failure-event writes occur separately and their durability, rate-sampling rules, actor binding, and behavior under DB outage are not fully specified. No event can be recorded to PostgreSQL when PostgreSQL is down; an independent channel is not specified for all failures.

## Positive properties

The nullable usage predicate is correct. PostgreSQL row update serialization under READ COMMITTED can support one single-use winner and at-most-N bounded consumption if the conditional UPDATE and all other state transitions use the same credential row. Revocation/suspension commit-order semantics are substantially clear. No claim is made here that these properties were tested.

## Required tests

AT-07–10 need real PostgreSQL and deterministic barriers. AT-09 must include a statement that starts before expiry, waits on the row lock past expiry, then resumes; expected result must be deny if expiry is evaluated at post-lock mutation time. AT-05/06 need a retirement-versus-verification schedule, not only rotation-versus-issuance.
