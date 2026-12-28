# Database Transaction Contracts

These are proposed normative transaction rules, not executable SQL or verified PostgreSQL behavior. Target major/minor version and schema must be pinned before tests. Use short `READ COMMITTED` transactions unless an explicit contract says otherwise; all retries are bounded and idempotent.

> **DEC-08 contract alignment (2026-12-26):** The logical database security contract is finalized in [M1.5 DEC-08 Database Security Contract](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md), with proposed validation tests in [16](../../implementation/m1.5/16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md). This transaction contract remains the transaction-level basis; DEC-08 supplies the broader tenant-context lifecycle, forced-RLS command policies, `udas_system` global/system isolation, composite-relationship rules, identity separation, runtime registry privilege split, and isolated tenant-cell boundaries. Executable SQL/DDL, schema, role bootstrap, and all tests remain open and unexecuted.
>
> **DEC-09/16 logical protocol alignment (2026-12-26):** Pending-deny gate storage/lifecycle/locks and the six-stage critical-transition protocol are finalized in [M1.5 Recovery Database Contract](../../implementation/m1.5/17_RECOVERY_DATABASE_CONTRACT.md), with failure matrix/proposed tests in [18](../../implementation/m1.5/18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md) and backup/WAL/restore obligations in [19](../../implementation/m1.5/19_BACKUP_WAL_RESTORE_CONTRACT.md). Gate state is an overlay coordinated with these transaction rules; no executable procedure or test evidence exists.

> **Owner-approved order and recovery refinement (2026-12-25):** Use the global lock order and gate protocol in [M1.5 Final Recovery Architecture](../../implementation/m1.5/06_FINAL_RECOVERY_ARCHITECTURE.md). This v2.2 transaction contract remains the transaction-level basis except where the M1.5 contract adds gate persistence/finalization and independent IRA acknowledgements. No PostgreSQL behavior is verified until real-instance concurrency and failure tests pass.

## Global order

1. Application auth-state row (for app credential auth/rotation).
2. Key registry rows, sorted by immutable key UUID.
3. Credential rows, sorted by immutable credential UUID.
4. Idempotency rows, sorted by scoped key.
5. Audit/outbox rows and local counters.

Transactions may omit earlier classes but may never acquire a lower class then an earlier one. No Vault, network, external ledger wait or sleep under PG locks. For operations needing external ledger acknowledgement, use intent/ack protocol with explicit indeterminate recovery; do not hold locks across RPC.

## Verification and expiry

Parse/authenticate before credential transaction. Provider MAC check uses recorded immutable key version outside lock. Begin transaction, lock key registry row, verify state permits verification and epoch/version binding; then lock credential row; verify tenant/application/policy/status/usage predicates. Sample `clock_timestamp()` once after all relevant row locks. Authorization-time expiry rule: deny when `expires_at <= sampled_time`; a sample before expiry may commit after expiry, and response follows the committed transaction. Mutate usage/status and insert required event/outbox atomically. If retirement or revocation commits first, deny; if verification transaction commits first, operation may succeed. No statement-start timestamp for expiry.

## Key transition

Rotation/retirement locks key registry row, updates logical states and epoch, inserts audit/outbox and commits. Rotation never locks a credential table. Verification/issuance take same registry lock before credential/idempotency. Issuance candidate HMAC is external to transaction and is revalidated by exact active ID/epoch/version under registry lock before credential insert. See [03](03_ISSUANCE_AND_KEY_ROTATION_FENCING.md).

## Revocation, suspension and usage

All lifecycle transitions serialize on credential row. Same single-use/bounded-use guard applies to all successful consumes. Database constraints enforce nonnegative counters and `use_count <= max_uses` when bounded. Revocation/suspension state change and Class A event are atomic. Restore/reactivation is a distinct authorized operation, not deletion of history.

## Schema/roles/RLS contract

Every tenant-owned table has non-null tenant ID and tenant-qualified unique keys; no nullable-tenant tenant policy exists. Every reference between tenant-owned tables uses composite `(tenant_id, object_id)` foreign key (optional scope components cannot bypass the mandatory owner FK). Global/system key registry rows and gates are isolated in the dedicated `udas_system` schema and inaccessible to tenant roles; reviewed functions expose only required operations. Canonical identities are shared/isolated runtime (`udas_runtime` / per-cell `udas_runtime_<tenant>`), tenant control plane, system-key controller, `udas_migrator`, recovery/restore, exporter, system administration, and break-glass; runtime is not owner, superuser, `BYPASSRLS`, or able to assume privileged roles. Each tenant table has both `USING` and `WITH CHECK` tenant predicates implementing default deny/role-targeted command policies; `FORCE ROW LEVEL SECURITY`; no implicit global-row access; audit/outbox payload is append-only; views use `security_invoker`; and `SECURITY DEFINER` is allowlisted with fixed `search_path` and minimal exposure. Context is set transaction-locally from authenticated authoritative state by trusted middleware, cannot be switched/nested, and is cleared or the connection quarantined on pool return/checkout/reset failure; GUC does not defend against malicious runtime SQL. Grant inventory includes tables, sequences, functions, views, partitions, and security-definer owners. Exact DDL remains an implementation artifact required for closure; see [15](../../implementation/m1.5/15_DEC08_DATABASE_SECURITY_CONTRACT.md).

## Idempotency and errors

Canonical fingerprint includes version, tenant, application, requested policy version, expiry, use limits, scopes, metadata fields that affect token semantics, and all defaults after normalization. Excludes transport-only fields and secret output. Syntax/size, serialization and algorithm must be frozen with API schema. Unique scoped idempotency key arbitrates race; same fingerprint returns stored operation result without token re-disclosure, different fingerprint conflicts. Retain tombstone per owner-selected window.

AT-07–10, 12, 14, 23 exercise lock barriers, expiry, row constraints, all role grants, canonical request races and audit atomicity. Evidence includes exact DB version/config, SQL/DDL digest, lock timeline, SQLSTATEs, state snapshots and event IDs. No database tests run.
