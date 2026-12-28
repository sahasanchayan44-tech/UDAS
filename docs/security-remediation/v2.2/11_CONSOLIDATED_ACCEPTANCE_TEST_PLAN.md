# Consolidated Acceptance Test Plan

All tests below are planned, not executed. Each executable run must pin build/config/DB/provider versions, fixture digest, expected HTTP result and database/event effects, explicit barriers, deadlines, repeat count and evidence owner. No test can mark a finding VERIFIED until evidence is reviewed.

> **DEC-09/16 recovery-contract note (2026-12-26):** AT-19's detailed protocol failure matrix and proposed validation rows (IRA-01–05, PRT-01–02, GTE-01–02, USE-01, BAK-01, RST-01–02, OPS-01–03) are in [M1.5 Recovery Protocol Failure Matrix](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), with logical contracts in [17](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md) and [19](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). Every test remains PROPOSED — NOT EXECUTED; no real IRA/deployment, schema/gate implementation, backup/restore tooling/environment, or evidence exists.

| Test | Coverage and objective pass criteria | Evidence |
|---|---|---|
| AT-01/02 | Approved CSPRNG source and exact byte construction; parser canonicality/bounds; malformed tokens cause zero DB/Vault calls. No statistical randomness claim. | Source review, vectors, call counters. |
| AT-03/20 | Inventory token/verifier sinks including logs, proxy/APM, crash dumps, support bundles/backups; scans find no secret. | Sink inventory, scanner/version, fixtures. |
| AT-04 | Pinned HMAC input/output bytes and known-answer vectors; wrong length/domain/version rejected. | Vector report and stored bytes. |
| AT-05 | Issue/rotation concurrency barriers; only current active key ID/epoch commits. | Provider version requests, PG lock trace, rows. |
| AT-06 | Verification/retirement in both commit orders; retirement first denies, verification first may commit; no after-retirement commit. | Barrier schedule and DB/event state. |
| AT-07/08 | Duplicate concurrent use and bounded N consumption; exactly permitted successful mutations and one Class A event each. | Transaction outcomes, counters, event IDs. |
| AT-09 | Lock waiter starts before expiry and resumes after; denies, no mutation; sample-before-expiry commit-after-expiry behavior matches declared authorization instant. | DB clock seam, barriers, timestamps. |
| AT-10 | Revoke/suspend/restore races; same credential row order and atomic audit event. | Commit order, state and outbox. |
| AT-11/12 | Exact schema constraints, role grants, all tenant tables/views/functions/partitions; GUC spoof limitation shown; pooled context cleared. Proposed DEC-08 test mapping in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). | DDL digest and negative SQL suite. |
| AT-13 | Policy field truth table for absent/null/empty/boundary and monotonic composition. | Fixture matrix and decision outputs. |
| AT-14 | Canonical idempotency fields, equivalent JSON, changed payload, collisions, lost response, retention and quota. Same key never re-discloses token. | Request digest, operation rows, responses. |
| AT-15/OUTBOX-01 | Outbox outage/poison/duplicate/saturation; no Class A deletion; exact admission stop and repair/replay. | Capacity telemetry, event IDs, sink receipts. |
| AT-16 | Ingress/emergency/Redis/PG fallback sequence; PG saturation does not amplify load; zero credential/Vault calls before gate; forged IP rejected. | Per-stage counters, pool metrics, header corpus. |
| AT-17 | Route-by-route failures and transaction outcome, bounded timeouts and response-loss idempotency. | Fault matrix, status and DB snapshots. |
| AT-18 | Pinned Vault version, auth renewal/outage, ACL denial, encoding/version mismatch, verify-only/retired behavior. | Vault config digest, redacted transcript, audit. |
| AT-19 | Backup/ledger concurrent events, all crash boundaries, rolled-back watermark, missing/duplicate/tampered events, ledger unavailable/retention expired. Restore stays offline absent exact proof. Detailed proposed tests in [18](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) (not executed). | Signed anchor chain, LSN/WAL manifest, replay set, readiness logs. |
| AT-21 | Controlled shared-runtime compromise demonstrates documented forge/GUC limitation; selected isolation tier cross-boundary denial. Proposed DEC-08 threat/test mapping in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). | Reproducible exercise and network/identity evidence. |
| AT-22 / AUTH-01–16 | Admin enrollment, WebAuthn origin/RP, one-use challenge, session revocation, CSRF, step-up, recovery quorum, every matrix route/principal/object. | Generated route matrix results and audit evidence. |
| AT-23 | Credential replacement activation barriers, stale cache, concurrent requests, lost response; old/new accepted set matches commit timeline. | Auth epoch timeline and exact outcomes. |
| AT-24 | Release trust root, signed/altered/untrusted/stale artifacts, provenance, SBOM/license and expired exception fixtures. | Verifier output and policy digest. |

Before execution, freeze numeric budgets, timeouts, retention, provider build, DB version, role matrix and policy profiles. Findings remain OPEN until independent review of complete artifacts; no claim of tests passed is made here.
