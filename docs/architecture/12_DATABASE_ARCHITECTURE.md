# 12 — Database Architecture (PostgreSQL)

PostgreSQL 16+ is the **sole authoritative source of truth** for UDAS. Redis is optional and never authoritative for credential state ([ADR-018](../adr/ADR-018.md)). This specification incorporates `UDAS-AUD-001`, `UDAS-AUD-002`, `UDAS-AUD-006`, `UDAS-AUD-007`, and `UDAS-AUD-011`.

---

## 1. Entity Relationship Diagram

```mermaid
erDiagram
    tenants ||--o{ administrators : "employs"
    tenants ||--o{ applications : "owns"
    tenants ||--o{ token_policies : "defines"
    tenants ||--o{ encryption_key_versions : "scopes_or_inherits"
    applications ||--o{ application_credentials : "authenticates_with"
    applications ||--o{ credentials : "issues"
    applications ||--o{ issuance_idempotency_records : "deduplicates"
    applications ||--o{ devices : "registers_future"
    token_policies ||--o{ policy_versions : "versions"
    policy_versions ||--o{ credentials : "governs"
    credentials ||--|| credential_verifiers : "verified_by"
    credentials ||--o| credential_secrets : "encrypts_future_totp_hotp"
    encryption_key_versions ||--o{ credential_verifiers : "keys"
    credentials ||--o{ revocations : "revoked_by"
    credentials ||--o{ verification_attempts : "logs"
    credentials ||--o{ sessions : "establishes_future"
    devices ||--o{ device_keys : "holds_future"
    credentials ||--o{ challenges : "issues_future"
    tenants ||--o{ audit_events : "records"
    audit_events ||--o| audit_outbox : "queues_siem"
```
*(Source: [database-erd.mmd](../diagrams/database-erd.mmd))*

---

## 2. M1 vs. Future Milestone Table Scoping

| Table | Milestone | Tenant-Scoped RLS? | Purpose |
|---|---|---|---|
| `tenants` | **M1** | Yes (by `id`) | Tenant boundary, slug, status (`active`, `suspended`). |
| `administrators` | **M1** | Yes (`tenant_id`) | Control-plane admins, RBAC roles, MFA metadata, auth verifiers. |
| `applications` | **M1** | Yes (`tenant_id`) | Registered relying apps (`confidential` / `public`). |
| `application_credentials` | **M1** | Yes (`tenant_id`) | `app_key_id`, keyed HMAC `secret_verifier`, `key_version_id`, `expires_at`. |
| `issuance_idempotency_records` | **M1** | Yes (`tenant_id`) | Deduplicates `POST /v1/credentials` retries using `(tenant_id, application_id, idempotency_key)` — **zero plaintext secrets**. |
| `token_policies` | **M1** | Yes (`tenant_id`) | Policy metadata (`tenant_id`, `application_id`, `protocol_type`). |
| `policy_versions` | **M1** | Yes (`tenant_id`) | Immutable `config_snapshot` JSONB per policy version. |
| `credentials` | **M1** | Yes (`tenant_id`) | Core credential state (`public_id`, `status`, `single_use`, `max_uses`, `use_count`, `expires_at`). |
| `credential_verifiers` | **M1** | Yes (`tenant_id`) | `verifier_hash` (BYTEA), `key_version_id`, `algorithm`. |
| `encryption_key_versions` | **M1** | Yes for tenant/application scoped records; global/system records isolated in `udas_system` schema | Key metadata (`purpose`, immutable scope tuple, provider reference/native version, logical state, `registry_epoch`) — **no raw keys**. Global/system keys are never tenant-auth candidates and use separate schema/role policies. |
| `revocations` | **M1** | Yes (`tenant_id`) | Explicit revocation records (`reason`, `revoked_by`, `revoked_at`). |
| `audit_events` | **M1** | Yes (`tenant_id`) | Append-only security audit log (`INSERT`-only for app role). |
| `audit_outbox` | **M1** | Yes (`tenant_id`) | Transactional outbox for reliable external SIEM delivery (`UDAS-AUD-007`). |
| `rate_limit_buckets` | **M1** | Yes (`tenant_id`) | PostgreSQL fallback rate-limit counters (`degrade_to_pg`, `UDAS-AUD-012`) with TTL cleanup. |
| `credential_secrets`, `devices`, `device_keys`, `challenges`, `sessions` | **Future** | Yes | Deferred past M1. |

### Relational and lifecycle invariants

The following constraints are required in the M1 schema (exact constraint names are migration details):

- Credential `public_id` is stored as the canonical 16-character unpadded Base64url representation of exactly 12 raw random bytes, consistent with the existing ERD `text` field. It is a non-UUID identifier; UUID columns remain UUID values and their cryptographic representation is 16 RFC 4122/network-order bytes. Database uniqueness is on `(tenant_id, application_id, public_id)`; implementation DDL must enforce the 16-character/allowed-character form.
- `use_count >= 0`; `max_uses IS NULL OR max_uses >= 1`; and when bounded, `use_count <= max_uses`.
- `single_use = false OR max_uses IS NULL OR max_uses = 1`.
- Unique `(tenant_id, application_id, public_id)` for credentials and unique `(tenant_id, application_id, idempotency_key)` for issuance idempotency.
- Tenant-scoped foreign keys include `tenant_id` with the referenced object key, preventing cross-tenant references even if application predicates are omitted.
- DEC-04 requires one explicit scope and purpose per immutable key version. Enforce the DEC-04 scope shape and tenant/application relationships in schema constraints. A credential verifier may reference only the exact same-tenant tenant key or exact same-tenant/application application key selected at issuance; a global/system key cannot bind to tenant authentication. Provider reference/native version cannot be remapped after credential binding. DEC-07 specifies one logically active key per purpose/scope, `active`/`verify_only`/`retired` state transitions, immutable provider/native-version mapping, and per-key `registry_epoch`; executable uniqueness/immutability/lifecycle constraints remain schema work to draft against DEC-07, the finalized DEC-08 contract, and DEC-09/16 gates before DDL/migrations are approved.

These invariants do not make custom-GUC RLS an isolation boundary against arbitrary SQL under the compromised runtime role.

### Database role boundaries

The DEC-08 logical contract is finalized in [M1.5 DEC-08 Database Security Contract](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), with proposed validation tests in [16_DEC08 Threat Model and Validation Matrix](../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). Shared and isolated deployments use separate database identities: runtime (`udas_runtime` or per-cell `udas_runtime_<tenant>`), tenant control plane, system-key controller, schema migration (`udas_migrator`), recovery/restore (`udas_recovery` plus physical restore), audit/export (`udas_exporter`), system administration, and break-glass. Runtime has no `SUPERUSER`, `BYPASSRLS`, schema ownership, DDL, or privileged-role membership and cannot own or administer global/system keys. Every tenant-owned table has `FORCE ROW LEVEL SECURITY` with fail-closed transaction-local tenant context; global/system records are isolated in `udas_system`, never exposed by a nullable-tenant tenant policy. Exact executable policy SQL, grants, function allowlist, gate schema, and migration bootstrap remain open implementation work; all properties and tests are proposed and unexecuted. See [14 — Multi-Tenancy](14_MULTI_TENANCY.md) for deployment-profile trust boundaries.

---

## 3. Transactional Integrity & Append-Only Audit Permissions (`UDAS-AUD-007`)
- **Atomic State + Audit Commits:** Issuance, verification consumption, suspension, reactivation, rotation, and revocation **must** insert their `audit_events` (and `audit_outbox`) rows inside the **same ACID transaction** as the credential/policy mutation.
- **Append-Only Enforcement:** The runtime PostgreSQL application role is granted `SELECT, INSERT` on `audit_events`—**never** `UPDATE` or `DELETE` (enforced via PostgreSQL `REVOKE UPDATE, DELETE ON audit_events FROM udas_app`).
- **Timeouts:** Enforce `statement_timeout` (e.g., `5000ms`), `lock_timeout` (`2000ms`), and `idle_in_transaction_session_timeout` (`10000ms`).
- **Audit classification:** Credential issue/activation, successful verification consumption, suspension, reactivation, rotation, revocation, and key lifecycle registry mutation events are inserted with the corresponding mutation. Invalid-token attempts and operational/provider errors have no associated credential mutation and use separate append-only audit inserts when PostgreSQL is available.
- **Outbox:** Every committed state-change audit event has a transactional outbox row. Export is asynchronous and at-least-once; consumers deduplicate by immutable event ID. Delivery retries and retention are operational configuration and must be specified per deployment. PostgreSQL append-only grants do not protect against database owner/superuser compromise; independent export integrity is required for that threat.

---

## 4. Backup Restoration & Rollback Protection (`UDAS-AUD-011`)
Restoring an older PostgreSQL snapshot without replaying WAL can silently "un-revoke" credentials or "un-retire" compromised keys. Mandatory recovery procedure:
1. Restore base backup and **replay WAL** to the exact target recovery timestamp/LSN.
2. Before opening Data Plane traffic, operator must run the **Post-Restore Reconciliation Checklist**:
   - Re-apply any known post-snapshot `revocations` from external SIEM/`audit_outbox` archives.
   - Re-verify `encryption_key_versions` against KMS/HSM state and mark any rotated/compromised keys `retired`.
   - If WAL was lost (incomplete PITR), **retire** the active HMAC key version or issue emergency bulk revocation before resuming traffic.
3. Require explicit operator sign-off to lift maintenance mode.

**Correction status:** This checklist is insufficient to prove completeness when the database/outbox is rolled back. An independent append-only recovery ledger, its trust boundary, integrity/checkpoint format, delivery guarantee, retention, watermark, and recovery point objective require owner selection. Until that is specified and a restore drill passes, recovery-ledger protection is **BLOCKED** and Data Plane traffic must remain in maintenance mode after a restore whose completeness cannot be established.

### Proposed ledger contract (infrastructure selection blocked)

The recovery source must be outside the PostgreSQL cluster, its backup path, and the runtime's database credentials. Candidate events include credential revocation, key retirement/disable, tenant/application disable, and recovery-relevant policy changes. Each event should have an immutable event ID, monotonically ordered sequence/checkpoint, event type, target identifier, effective time, source transaction reference/LSN where available, and integrity evidence. Export is retried by event ID; a restore process verifies sequence/checkpoint continuity, replays applicable events idempotently, reconciles key state with the provider, and records operator evidence before reopening traffic. Missing source, sequence gap, invalid integrity evidence, or provider mismatch keeps traffic blocked.

These properties are requirements, not claims about an unselected system. The owner must select a system and verify its actual append-only, retention, integrity, and durability properties. The acceptable recovery point objective and whether a revocation must await ledger acknowledgement remain open.

### M1.5 normative recovery contract (2026-12-25)

The open selections in this historical paragraph are resolved at the architecture-direction level by the owner-approved M1.5 recovery contract in [06_FINAL_RECOVERY_ARCHITECTURE.md](../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). Use that document as normative for IRA independence, event durability, signed backup anchors, restore gating, RPO, and failure behavior. It supersedes the earlier suggestion that known revocations may be reconstructed from ordinary SIEM/outbox archives. Ordinary audit export is not an independent recovery authority.

Critical state follows the deny-gate → IRA intent acknowledgement → PostgreSQL state/outbox commit → IRA commit-association acknowledgement → gate finalization protocol. A finite maximum-use increment is critical. Timeout or partial completion remains indeterminate and denied until idempotent reconciliation. The required backup/WAL/event-inventory binding is in the recovery contract; a timestamp/LSN alone is not a completeness proof.

The owner-approved lock order is application authentication-state rows (if applicable), key-registry rows sorted by immutable UUID, credential rows sorted by immutable UUID, idempotency rows sorted by scoped key, then audit/outbox rows and local counters. Key retirement does not fan out to credential locks; credential-only operations do not acquire key locks; Vault calls occur outside database locks. DEC-04 scope and DEC-05/06/07 provider/operation-mode/registry-authority directions are selected in the M1.5 decision records (docs 10–13); the DEC-08 logical database security contract is finalized in [15](../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md). The exact logical IRA event/checkpoint protocol, pending-deny gate, six-stage transition, failure-matrix, and backup/WAL/restore/operational contracts are finalized in [17](../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), [18](../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md), and [19](../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). The final consolidated DEC-10–DEC-17 recommendations (idempotency/fingerprint/gate composition, limiter schema/roles, trusted-proxy input, admin/WebAuthn/session/recovery schema, route/authorization matrix, audit/outbox/quarantine/capacity schema, release policy) are recorded in [20](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md); they are **recommendations requiring owner approval**, not approved DDL/behavior. Executable schema/DDL, exact policy/role/function/gate SQL, isolated-profile infrastructure, real IRA deployment/custody, backup/restore tooling, pinned Vault conformance, numeric deployment values, and all validation evidence remain open; see [08_M1.5_REMAINING_BLOCKERS.md](../implementation/m1.5/08_M1.5_REMAINING_BLOCKERS.md).

## 5. Issuance idempotency transaction (`UDAS-AUD-006`)

The database must enforce unique `(tenant_id, application_id, idempotency_key)`. The record stores a non-secret request fingerprint and state/credential identifiers, never plaintext token material. Same key and same request cannot create a second credential; same key with a different fingerprint returns a conflict. Credential, verifier, completed idempotency record, audit event, and outbox row commit atomically. Concurrent reservation behavior, record retention/reuse window, and any multi-transaction lease policy remain Proposed until the API contract is finalized; application-level check-then-insert is not sufficient.

**Consolidated DEC-10 recommendation (2026-12-26, not approved):** [M1.5 Consolidated Decision Resolution](../implementation/m1.5/20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md) recommends a versioned RFC 8785 canonical issuance fingerprint (`udas-issue-v1`, SHA-256 32 bytes), a canonical lowercase UUID key scoped to `(tenant_id, application_id)`, S1 operation binding plus the single S3 atomic state/audit/outbox commit within the approved S1–S5 recovery gate protocol, no secret replay, same-key pending/conflict/lost-secret behavior, a proposed 30-day minimum tombstone retention/reuse rule, and bounded quotas/cleanup. Owner approval remains required before schema DDL is executable.
