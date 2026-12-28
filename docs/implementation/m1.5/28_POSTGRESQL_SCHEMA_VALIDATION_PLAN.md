# UDAS M1.5 — PostgreSQL Schema Validation Plan

**Date:** 2026-12-28  
**Status:** Validation plan authored. **Zero rows executed.** All rows are `PROPOSED — NOT EXECUTED` or `BLOCKED` with reason. No written test is marked `EXECUTED`. This plan covers schema correctness, concurrency, security, recovery, and every docs 21/22 rotation failure-matrix scenario (ROT-F-01 through ROT-F-23).

## 1. Execution status rules

| Status | Meaning |
|---|---|
| `EXECUTED` | Test was run against a live PostgreSQL instance and evidence recorded. **No row currently holds this status.** |
| `PROPOSED — NOT EXECUTED` | Test is designed but has not been run. No test infrastructure (PostgreSQL, drivers, parsers) is available locally. |
| `BLOCKED` | Test cannot be designed or run until a dependency is resolved (e.g., owner-approved numeric config, real environment, Vault/IRA deployment). Reason stated. |

## 2. Blueprint schema, migration, constraint, and rollback tests

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| BP-SCHEMA-01 | Schema inventory/DDL review | Every expected object exists; no extra tenant tables/views/partitions/sequences; migration checksum matches | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| BP-SCHEMA-02 | Constraints/invariants | Invalid rows fail atomically; duplicate active/one-open/one-replacement/idempotency races yield one winner/fail closed | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| BP-MIG-01 | Migration bootstrap/rollback/forward repair | Failed migration rolls back/fail-closed; no partial insecure grants/RLS-less table; forward repair preserves evidence | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available; migration tooling not selected |
| BP-IDX-01 | Index/catalog/performance guard | Required uniqueness/FK/lookup indexes exist; concurrent lock/timeout behavior without deadlock; runtime has no CREATE/default ownership | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 3. Tenant context lifecycle tests (CTX-01 through CTX-07)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| CTX-01 | Missing/malformed/non-canonical GUC | Denies/no rows/writes | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| CTX-02 | Principal mismatch | Denies/no rows/writes | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| CTX-03 | Session-level/stale GUC | Denies; context set once transaction-local | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| CTX-04 | Pooled cross-tenant reuse | Pool destroys/quarantines on reset failure | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| CTX-05 | Reset/discard failure | Connection destroyed/quarantined | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| CTX-06 | Nested/savepoint rollback | Savepoint cannot switch tenant | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| CTX-07 | Pinned PG behavior | Wrapper/gate failures sanitized | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 4. Forced RLS, roles, exporter, injection tests (RLS-01 through RLS-07)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| RLS-01 | Cross-tenant SELECT/INSERT/UPDATE/DELETE | Cross-tenant/null writes fail or affect zero rows | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| RLS-02 | NULL/global probes | NULL/global rows never satisfy policy | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| RLS-03 | Runtime DDL/SET ROLE/row_security=off/TRUNCATE/system access | Blocked or sanitized | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| RLS-04 | Full catalog inventory | Policies/grants/ownership exact match to manifest | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| RLS-05 | Shared-runtime compromise demonstration | Compromise limitation reproduced and recorded, not called isolation pass | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| RLS-06 | SQL injection corpus | Injection cannot alter schema/rows | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| RLS-07 | Audit immutability/exporter boundary | Audit payload immutable; exporter limited to audit tables | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 5. Composite FKs, scope, immutability tests (FK-01 through FK-03)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| FK-01 | Cross-tenant valid UUIDs, mismatched tenant/app, nullable scope | All invalid relationships fail atomically | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| FK-02 | Sibling-app key binding, global key binding, verifier scope/purpose | Same-tenant valid controls succeed; dangling references impossible | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| FK-03 | Immutable column updates, key/credential mutation attempts | Immutable identities/mappings cannot change | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 6. Definer/function/system separation tests (FN-01 through FN-03)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| FN-01 | Allowlisted pre-auth resolver valid/invalid/ambiguous inputs | Only allowlisted fixed-search-path/no-dynamic-SQL minimal-return functions work | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| FN-02 | Extra payloads, direct owner SET ROLE, non-granted execution, tenant-parameter injection | No PUBLIC execute; pre-auth cannot enumerate/cross-tenant | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| FN-03 | Tenant roles against udas_system; system controller against tenant tables | Tenant cannot access/bind system keys; system controller no tenant access | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 7. Key registry privileges/lifecycle/fencing/provider races (KEY-01 + DEC-07 suite)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| KEY-01 + DEC-07 | Runtime SELECT/FOR SHARE vs UPDATE; key rotation/retirement races; provider missing/disabled/sealed/timeout/malformed/wrong-version | Runtime cannot mutate registry/state/epoch/gates; retirement locks only key rows/no credential fan-out; provider failures fail closed | `PROPOSED — NOT EXECUTED` | No PostgreSQL/Vault instance available |

## 8. Gate protocol tests (GTE-01 / GTE-02)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| GTE-01 | Gate lifecycle S1–S5 | Gate denies until S5; same event one logical effect | `PROPOSED — NOT EXECUTED` | No PostgreSQL/IRA instance available |
| GTE-02 | Indeterminate/timeouts | Timeout indeterminate; unresolved gates deny | `PROPOSED — NOT EXECUTED` | No PostgreSQL/IRA instance available |

## 9. Six-stage protocol / IRA idempotency / chain / checkpoints / signing-key rotation / crashes (PRT-01, PRT-02 + IRA-01 through IRA-05)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| PRT-01 | Crash/partition before/after S1–S6 | No success/token before S5 commit; timeouts indeterminate | `PROPOSED — NOT EXECUTED` | No PostgreSQL/IRA instance available |
| PRT-02 | Duplicate/conflicting intent/association/abort; lost acks | Duplicates return exact original seq/hash/checkpoint/receipt; conflicts quarantined | `PROPOSED — NOT EXECUTED` | No PostgreSQL/IRA instance available |
| IRA-01 | Concurrent appends; checkpoint writer failure | Chain/signature/Merkle/continuity/retention failures fail closed | `PROPOSED — NOT EXECUTED` | No IRA instance available |
| IRA-02 | Tamper/delete/reorder/forge/replay | Tampering detected; no acknowledged record lacks signed checkpoint | `PROPOSED — NOT EXECUTED` | No IRA instance available |
| IRA-03 | Signing-key rotate/verify-only/retired | Key state transitions enforced; verify_only permits bound verification | `PROPOSED — NOT EXECUTED` | No IRA/Vault instance available |
| IRA-04 | Kill/restart IRA; verify receipts | Recovery reconciles state; lost S6 success resolves non-secret | `PROPOSED — NOT EXECUTED` | No IRA instance available |
| IRA-05 | No re-minting/re-disclosing token | Lost response never causes token replay or duplicate effect | `PROPOSED — NOT EXECUTED` | No IRA instance available |

## 10. Single-use/bounded-use counters/races/replay (USE-01)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| USE-01 | Concurrent verification/use vs gate/IRA timeout/revoke/suspend/key retirement; N-way single/max-use races | Max-use/single-use successes never exceed policy; same event increments at most once | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 11. DEC-10 idempotency suite (maps PRT-02/GTE-01/USE-01)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| DEC-10-01 | Canonical JSON equivalence/property/default normalization | RFC 8785 canonicalization passes/fails as specified | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-10-02 | Malformed/noncanonical/duplicate keys rejected pre-DB/Vault | Invalid idempotency keys rejected before any work | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-10-03 | N-way same key same/different fingerprint | Same key+same fingerprint one credential/event; different fingerprint conflict no mutation | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-10-04 | S1–S6 lost responses | Completed retry never token replay; pending/indeterminate never success | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-10-05 | Retention boundary; cleanup vs in-flight gate | Cleanup only terminal/no open gate; no bypass | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-10-06 | Quota/capacity exhaustion; secret scans | Quotas fail closed; no secret persisted/logged/backed up | `PROPOSED — NOT EXECUTED` | No execution environment |

## 12. Lock order/deadlock independent connections (BP-RACE-01)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| BP-RACE-01 | Concurrent cross-operation matrix with barrier traces | Lock order matches application auth-state → key UUID → credential UUID → operation/idempotency → audit/outbox/counter; no deadlocks or bounded retry | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |

## 13. Audit/outbox classes/atomicity/export/capacity/retention (DEC-15 suite, maps RLS-07/ROT-12)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| DEC-15-01 | Inject failure inserting audit/outbox in S3 | Class A never sampled/dropped; atomic rollback if any insert fails | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-15-02 | Duplicate/out-of-order export; poison payload | Poison quarantined/original preserved/linked repair; duplicate delivery deduped | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-15-03 | Sink unavailable; capacity fill to warning/admission/hard stop | Capacity stop before new required state writes; no bypass | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-15-04 | Concurrent admissions; legal hold/retention | Retention/legal hold honored; independent sink not IRA | `PROPOSED — NOT EXECUTED` | No execution environment |
| DEC-15-05 | Scan DB/WAL/backups/logs/sink for secrets | No secrets in any sink | `PROPOSED — NOT EXECUTED` | No execution environment |

## 14. DEC-11 limiter / DEC-13/14 admin-route tests (owner-pending)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| DEC-11-01 | Limiter dedicated role/pool/fallback; fail-closed; 429/503 | Dedicated limiter no app-table grants; fail-closed behavior | `BLOCKED` | DEC-11 numeric budgets/capacity/timeouts are deployment config, not owner-approved as fixed values |
| DEC-13-01 | Admin MFA/WebAuthn/session/recovery/two-person approval | Admin identity/session/recovery/two-person prerequisites enforced | `BLOCKED` | DEC-13 factor/recovery/bootstrap/step-up/lifetimes/two-person policy not owner-approved as fixed values |
| DEC-14-01 | Route authorization matrix; CORS/internal transport negative probes | Deny-by-default routes; no missing config fallback | `BLOCKED` | DEC-14 origin allowlist/internal TLS profile not owner-approved as fixed values |

## 15. Rotation tests (ROT-01 through ROT-12)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| ROT-01 | Policy composition/bounds/startup | Rotation policy fields validated at startup; missing config fails closed | `PROPOSED — NOT EXECUTED` | Numeric interval/grace bounds are deployment config |
| ROT-02 | Due clock/missed intervals | At most one due rotation; no catch-up chain | `PROPOSED — NOT EXECUTED` | No scheduler/runtime instance |
| ROT-03 | Fresh CSPRNG replacement / M1.1 HMAC vector | Replacement uses fresh CSPRNG; M1.1 HMAC construction unchanged | `PROPOSED — NOT EXECUTED` | No Vault/crypto execution environment |
| ROT-04 | Created non-authorizing | Replacement `created` does not authorize until activation S5 | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-05 | Grace/zero-overlap boundaries | Zero overlap: no instant both authorized; grace: deadline fixed at S3 never extended | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-06 | One-open/one-replacement/concurrency/intent | At most one open rotation per old; one replacement per rotation | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-07 | Reschedule/policy change | Explicit reschedule is separate authorized critical event; no silent extension | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-08 | Delivery/lost response/no token storage | Fresh token once only; never persisted/recovered/re-minted | `PROPOSED — NOT EXECUTED` | No delivery/IRA environment |
| ROT-09 | Six-stage crash/timeout/abort | Unresolved gates deny both old and replacement | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-10 | Emergency compromise/key retirement | Emergency revocation no grace; key retirement wins/no fan-out | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-11 | Tenant isolation/roles | Rotation confined to tenant cell; roles match grant matrix | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-12 | Audit/capacity | Rotation events Class A; capacity stop applies | `PROPOSED — NOT EXECUTED` | No execution environment |

## 16. Rotation failure-matrix scenarios (ROT-F-01 through ROT-F-23)

All 23 scenarios from [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). Every row documents the fault, persisted state, authorization outcome, retry behavior, recovery action, and whether success report is allowed.

| ID | Scenario / fault | Status | Reason / evidence |
|---|---|---|---|
| ROT-F-01 | PostgreSQL unavailable before S1 or during S1/S3/S5 transaction/lock/commit | `PROPOSED — NOT EXECUTED` | No PostgreSQL instance available |
| ROT-F-02 | Vault unavailable/sealed/timed out/malformed/provider error during replacement issuance | `PROPOSED — NOT EXECUTED` | No Vault instance available |
| ROT-F-03 | IRA unavailable/partitioned/cannot verify signed checkpoint/signature during S1–S5 | `PROPOSED — NOT EXECUTED` | No IRA instance available |
| ROT-F-04 | Lost IRA acknowledgement after S2 intent / S4 association / abort-append | `PROPOSED — NOT EXECUTED` | No IRA instance available |
| ROT-F-05 | Duplicate scheduling (two due scans / repeated schedule item for same due credential) | `PROPOSED — NOT EXECUTED` | No scheduler/runtime instance |
| ROT-F-06 | Concurrent workers (issuance/activation/grace-expiry/scheduling/emergency revocation racing) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-07 | Process/DB crash at S1 (before/during gate commit or immediately after S1 commit) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-08 | Process/DB crash at S2 (during intent submission or after intent receipt before S3) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-09 | Process/DB crash at S3 (before commit / during commit / after commit before coordinator observes) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-10 | Process/DB crash at S4 (before/during association append / after association before S5) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-11 | Process/DB crash at S5 (before/during finalize commit / after finalize before response) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-12 | Process/DB crash at S6 (after S5 commit / during/after token delivery) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-13 | Delivery failure (definitive failure before/at token emission / secure channel unavailable) | `PROPOSED — NOT EXECUTED` | No delivery environment |
| ROT-F-14 | Lost response after success (issuance or activation S5/S6 response dropped) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-15 | Policy change during rotation (interval/grace/enable/disable/tighten/relax; S1/S3/S5 race) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-16 | Revoked/expired credential during rotation (old or replacement between issuance and activation) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-17 | Key version becomes verify_only/retired during rotation (key scope/epoch mismatch) | `PROPOSED — NOT EXECUTED` | No Vault/registry execution environment |
| ROT-F-18 | Tenant/application disabled during rotation | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-19 | Recovery after incomplete rotation (restore/replay/open gate/partial S1–S5 crash / stale backup) | `PROPOSED — NOT EXECUTED` | No backup/restore environment |
| ROT-F-20 | Grace expiration during outage (PG/Vault/IRA/scheduler unavailable across fixed rotation_grace_deadline_at) | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-21 | Duplicate idempotency key with different payload/fingerprint | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-22 | Emergency revocation during pending/grace rotation or compromise while Vault/IRA/PG impaired | `PROPOSED — NOT EXECUTED` | No execution environment |
| ROT-F-23 | Conflicting/invalid event/gate evidence / plaintext leakage attempt / direct mutation/bypass during rotation | `PROPOSED — NOT EXECUTED` | No execution environment |

## 17. Backup/WAL/restore/replay/provider/schema reconciliation/isolation (BAK-01, RST-01, RST-02, OPS-01–OPS-03, REC-01–REC-02)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| BAK-01 | Eligible/ineligible backups; wrong system ID/timeline/WAL/manifest/anchor/expiry | Ineligible backups rejected; all history/chain/anchor/inventory checks required | `PROPOSED — NOT EXECUTED` | No backup/WAL environment |
| RST-01 | Restore stale backup after revoke/retire/disable/policy/consume; missing/extra/mutated events | Stale state cannot resurrect denied auth; any mismatch remains offline | `PROPOSED — NOT EXECUTED` | No restore environment |
| RST-02 | Interrupted replay; repeated restore; provider key mismatch/retired/extra; RLS/role drift | Replay idempotent in safe order; restored schema/RLS/roles/keys/counters reconciled before reopen | `PROPOSED — NOT EXECUTED` | No restore environment |
| OPS-01–OPS-03 | Early traffic/single approval/break-glass bypass; recovery identity scope; cross-cell boundaries | Independent two-person fresh step-up sign-off before traffic; no early reopen/bypass | `PROPOSED — NOT EXECUTED` | No operational environment |
| REC-01–REC-02 | Recovery role/break-glass scoped/audited/rotated; no secret leak | Recovery role limited; break-glass audited and rotated | `PROPOSED — NOT EXECUTED` | No operational environment |

## 18. Isolated profile vs shared limitation (ISO-01 through ISO-04 + RLS-05)

| ID | Test area | Expected invariant | Status | Reason / evidence |
|---|---|---|---|---|
| ISO-01 | Two tenant cells sharing a cluster with distinct DB/roles/credentials/Vault policies/backups | Isolated cell compromise cannot reach other cell DB/rows/secrets/Vault paths/backups/system schema | `PROPOSED — NOT EXECUTED` | No cell deployment environment |
| ISO-02 | Cross-database connection/extension/secret paths; Vault cross-tenant/system/admin ACL | Cross-cell access blocked | `PROPOSED — NOT EXECUTED` | No cell deployment environment |
| ISO-03 | Backup/restore/migration operator/ingress/shared admin access | Shared cluster/host/operator/backup/ingress/Vault-admin domains outside containment | `PROPOSED — NOT EXECUTED` | No cell deployment environment |
| ISO-04 | Full cell compromise simulation; compare shared-profile compromise | Shared-profile limitation documented; not claimed as isolation | `PROPOSED — NOT EXECUTED` | No cell deployment environment |
| RLS-05 | Shared-runtime arbitrary SQL demonstration | Compromise limitation reproduced and recorded | `PROPOSED — NOT EXECUTED` | No execution environment |

## 19. Execution summary

| Category | Total rows | EXECUTED | PROPOSED — NOT EXECUTED | BLOCKED |
|---|---|---|---|---|
| Schema/migration/constraint/rollback (BP-*) | 4 | 0 | 4 | 0 |
| Tenant context (CTX-*) | 7 | 0 | 7 | 0 |
| RLS/roles/exporter/injection (RLS-*) | 7 | 0 | 6 | 1 (RLS-05 overlaps ISO-04) |
| Composite FKs/scope/immutability (FK-*) | 3 | 0 | 3 | 0 |
| Definer/function/system (FN-*) | 3 | 0 | 3 | 0 |
| Key registry/lifecycle/fencing (KEY-01 + DEC-07) | 1 | 0 | 1 | 0 |
| Gate protocol (GTE-*) | 2 | 0 | 2 | 0 |
| Six-stage/IRA (PRT-* + IRA-*) | 7 | 0 | 7 | 0 |
| Single-use/bounded-use (USE-01) | 1 | 0 | 1 | 0 |
| DEC-10 idempotency suite | 6 | 0 | 6 | 0 |
| Lock order/deadlock (BP-RACE-01) | 1 | 0 | 1 | 0 |
| DEC-15 audit/outbox suite | 5 | 0 | 5 | 0 |
| DEC-11/13/14 admin-route | 3 | 0 | 0 | 3 |
| Rotation (ROT-01–12) | 12 | 0 | 12 | 0 |
| Rotation failure matrix (ROT-F-01–23) | 23 | 0 | 23 | 0 |
| Backup/restore/replay (BAK/RST/OPS/REC) | 6 | 0 | 6 | 0 |
| Isolated profile (ISO-* + RLS-05) | 5 | 0 | 4 | 1 |
| **Total** | **95** | **0** | **89** | **6** |

**Note:** RLS-05 is counted once under RLS and once under ISO (overlap). Total unique rows = 94.

## 20. Blockers

| Blocker | Affected rows | Required resolution |
|---|---|---|
| No PostgreSQL instance/driver/parser locally | All SQL-dependent rows | Provision supported PostgreSQL; install drivers; run 90_schema_postconditions.sql |
| No Vault instance | KEY-01, ROT-F-02, ROT-F-17, ROT-F-22 | Provision pinned Vault test deployment |
| No IRA instance | PRT-*, IRA-*, ROT-F-03, ROT-F-04 | Deploy independent IRA service with signing-key custody |
| No scheduler/runtime | ROT-02, ROT-F-05 | Implement rotation scheduler/worker |
| No delivery environment | ROT-08, ROT-F-13, ROT-F-14 | Stand up secure token delivery channel |
| No backup/restore environment | BAK-01, RST-01, RST-02, ROT-F-19 | Provision backup/WAL/restore test infrastructure |
| DEC-11/13/14 numeric config not owner-approved | DEC-11-01, DEC-13-01, DEC-14-01 | Owner must approve deployment-specific numeric values |
| RLS-05 / ISO-04 shared-profile limitation | RLS-05, ISO-04 | Documented limitation; not claimed as isolation pass |

## 21. Exit criteria

None currently met. Exit criteria from blueprint §I.5 require all rows `EXECUTED` with evidence or explicitly `BLOCKED` with recorded reason, plus real-environment execution of every rotation failure-matrix scenario. Current state: **0 executed, 89 PROPOSED — NOT EXECUTED, 6 BLOCKED**.
