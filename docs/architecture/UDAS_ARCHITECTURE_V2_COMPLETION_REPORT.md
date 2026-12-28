# UDAS Architecture Specification v2.0 — Completion Report

**Status:** Documentation consolidation completed for owner and independent security review. No implementation authorization is implied. Gate E is not authorized.

> **Later owner-decision updates (2026-12-25; 2026-12-26):** The open-item snapshot below predates M1.5 DEC-04 finalization, the DEC-08 logical contract finalization, and DEC-05/06/07 selection. Tenant-default, optional exact-application, global/system-only scope and purpose separation are owner-approved at the scope in [M1.5 DEC-04 Key Scope Decision](../implementation/m1.5/10_DEC04_KEY_SCOPE_DECISION.md). The DEC-08 logical database security contract is finalized in [15](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md) with proposed tests in [16](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). Self-hosted Vault Transit initial provider, Vault-side operation mode, and PostgreSQL registry authority/lifecycle/epoch fencing are selected at the architecture-direction scope in [DEC-05](../implementation/m1.5/11_DEC05_PROVIDER_DECISION.md), [DEC-06](../implementation/m1.5/12_DEC06_OPERATION_MODE_DECISION.md), and [DEC-07](../implementation/m1.5/13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md); see [14](../implementation/m1.5/14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md). The DEC-09/16 logical recovery database/IRA/pending-gate/six-stage protocol, failure matrix/proposed tests, and backup/WAL/restore/operational contract are finalized in [17](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). The final consolidated DEC-10–DEC-17 pass is recorded in [20](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md): explicit recommendations for DEC-10–DEC-15 and DEC-17 remain **owner-pending** and do not approve implementation, deployment values, schema, or tests; DEC-16 is retained as already approved at direction/logical-contract scope. ADR statuses and this report's historical review state are unchanged; no Vault release conformance, real IRA deployment, executable schema/DDL, isolated infrastructure, backup/restore tooling, or implementation/test evidence is claimed. Total executed tests remain 0.

## Documents inspected

The repository contains the 28 numbered architecture documents (`docs/00`–`docs/27`), ADR-001–ADR-021 and `docs/adr/README.md`, the existing Mermaid diagrams, the v1.0 audit artifacts, the v1.1 correction traceability/changelog/blockers/reconciliation report, and the owner decision dossier, dependency map, and recommended M1 configuration. The new v2 specification, decision register, acceptance matrix, traceability matrix, and risk register were cross-checked against those materials. The existing repository has no Git metadata in the working directory, so a Git diff/status was unavailable.

## Documents created

- [UDAS_ARCHITECTURE_SPECIFICATION_V2.md](UDAS_ARCHITECTURE_SPECIFICATION_V2.md)
- [UDAS_OWNER_DECISION_REGISTER_V2.md](../decisions/UDAS_OWNER_DECISION_REGISTER_V2.md)
- [UDAS_ARCHITECTURE_TRACEABILITY_V2.md](UDAS_ARCHITECTURE_TRACEABILITY_V2.md)
- [UDAS_SECURITY_ACCEPTANCE_MATRIX_V2.md](UDAS_SECURITY_ACCEPTANCE_MATRIX_V2.md)
- [UDAS_RISK_REGISTER_V2.md](UDAS_RISK_REGISTER_V2.md)
- [UDAS_ARCHITECTURE_V2_COMPLETION_REPORT.md](UDAS_ARCHITECTURE_V2_COMPLETION_REPORT.md)
- Diagrams: `diagrams/control-data-interaction.mmd`, `vault-integration.mmd`, `key-rotation.mmd`, `tenant-isolation.mmd`, `revocation.mmd`, `backup-restoration.mmd`, and `audit-export.mmd`.

## Documents modified

- `docs/architecture/06_CRYPTOGRAPHIC_ARCHITECTURE.md` and `docs/architecture/08_TOKEN_FORMAT_ANALYSIS.md` now point to the v2 byte and parser contracts and correct the 24-byte sample discrepancy.
- `docs/architecture/24_ACCEPTANCE_CRITERIA.md` now points to the canonical v2 matrix and tests the owner-selected zero-overlap app-credential rotation.
- ADR-013, ADR-015, ADR-016, and ADR-019 were revised to reflect owner-selected directions while retaining Proposed status.
- Existing component, context, deployment, database ERD, and credential lifecycle diagrams were reconciled with the consolidated proposal.

The other numbered documents and ADRs were left unchanged where they remain supporting/historical material or where a proposed decision lacked enough owner approval to replace it. Older supporting documents may contain more detailed historical text; the v2 specification identifies itself as the consolidated proposed contract. Any unresolved disagreement is listed below rather than treated as silently approved.

## Owner selections preserved

DEC-01–DEC-07 are represented as owner-selected directions, not automatic ADR approvals. In particular, the structured bearer format and secret bounds, static app key/secret model with zero overlap, purpose-separated keys, Vault preference, pending cryptographic-operation location, and Active/Verify-only/Retired lifecycle are recorded without asserting provider conformance.

DEC-08–DEC-17 are proposals or open choices. Shared-database tenant isolation, global-per-purpose key scope, recovery ledger provider/retention, admin recovery, proxy topology, endpoint origins, audit retention, and release policy remain owner-review items.

## ADR status

No ADR status was changed to Approved. ADR-013, ADR-015, ADR-016, and ADR-019 remain Proposed. Existing approved ADRs ADR-001–ADR-006 were preserved. All remaining Proposed statuses remain as recorded in the ADR index.

## Audit disposition

- **Resolved at documentation level:** traceability for UDAS-AUD-001 through UDAS-AUD-015 is provided in the v2 traceability matrix; proposed bearer/app HMAC byte formats and vectors, key lifecycle operations, PostgreSQL linearization behavior, tenant isolation limits, rate-limit ordering/failure behavior, audit/outbox, and restore gating are specified.
- **Partially resolved:** acceptance-test designs AT-01–AT-24 are documented, but cannot establish behavior without implementation. Some tests require owner-approved limits, provider-specific conformance, a selected recovery ledger, or a pinned deployment profile.
- **Blocked/open:** final approval of cryptographic byte profiles and physical key scope; Vault adapter capability and pinned release; operation-location choice; recovery-ledger infrastructure and completeness evidence; RPO/RTO; administrator MFA/recovery and emergency access; trusted proxy deployment; exact endpoint authorization/origins/internal TLS; audit retention; release signer/vulnerability/license policy. These are not inferred from recommendations.

## Contradictions discovered and handled

- The earlier token analysis specified a 256-byte upper bound despite the selected 16–32-byte secret policy. It now states the proposed 47–68-byte token bounds.
- The prior review’s claim that the 32-character secret example had invalid Base64url characters was factually incorrect. It is valid if canonical decoding succeeds and represents 24 bytes; the discrepancy is only from the 32-byte default.
- A legacy acceptance criterion allowed an application-secret overlap window. It now specifies zero-overlap M1 rotation.
- The earlier owner decision dossier contains UTF-8 identifier encoding as a considered alternative. The v2 proposed profile uses raw 16-byte UUID octets and labels that old alternative as historical, not normative.
- The exact provider output/verification semantics are not assumed. Adapter behavior remains conditional on pinned-provider conformance evidence.

## M1 scope

No scope expansion was made. M1 remains bearer-first in a self-hosted modular monolith with PostgreSQL authoritative state, optional Redis, central verification, and an external KeyProvider boundary. TOTP, HOTP, challenge-response, device-bound authentication, full user sessions, public developer console, marketing website, SDKs, geo-distributed active-active, local stateless verification, and microservices remain deferred.

## Security risks remaining

The Level 2 application-runtime compromise can invoke authorized Vault operations and can undermine authentication integrity. Shared PostgreSQL plus application-controlled tenant GUCs does not protect tenant boundaries from arbitrary SQL under a compromised shared app role. Static app secrets are replayable until revocation. Recovery records must be independent and complete before stale database restores can safely resume service. Vault availability, authentication, key-version mapping, rotation propagation, admin recovery, proxy trust, rate-limit capacity, and release integrity remain untested or deployment-specific.

## Acceptance tests

AT-01–AT-24 are specifications only. No executable implementation tests or provider conformance tests were run, and no test is claimed as passed. Several tests remain blocked by the listed owner decisions and infrastructure selections.

## Gate assessment

- **Gate A — Architecture corrections:** **Not satisfied.** The material is traceable, but owner review and reconciliation of remaining open decisions are required before closure.
- **Gate B — Cryptographic contract:** **Not satisfied.** Byte profiles and vectors are proposed; owner approval and pinned Vault adapter conformance are outstanding.
- **Gate C — Data integrity/isolation:** **Not satisfied.** Transaction behavior is specified, but schema/role/provider implementation and independent recovery evidence do not exist in this documentation-only task.
- **Gate D — Testable requirements:** **Not satisfied.** AT-01–AT-24 have specifications; no implemented system or execution evidence exists.
- **Gate E — Implementation authorization:** **Pending and not authorized.**

## Recommended next milestone

Owner review of the v2 decision register, prioritizing DEC-06 and DEC-08–DEC-17, followed by a focused independent architecture re-audit of the approved decision set. Only after the owner explicitly closes the architecture gates should a separate authorization decision be considered. This report does not approve implementation or assert production readiness.
