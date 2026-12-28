# UDAS M1.5 — PostgreSQL Blueprint Validation Report

**Date:** 2026-12-27 (original); **supersession note added 2026-12-28**  
**Companion blueprint:** [23_POSTGRESQL_IMPLEMENTATION_BLUEPRINT.md](23_POSTGRESQL_IMPLEMENTATION_BLUEPRINT.md)  
**Scope:** Documentation-only reconciliation and static review of the M1.5 logical PostgreSQL implementation design. This report is **not** executable schema validation, provider conformance, recovery certification, security acceptance, or production readiness. The M1.5 schema freeze package (`docs/implementation/m1.5/schema/00`–`90` plus docs 25–29) is now authored and source-consistent per [29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md](29_POSTGRESQL_SCHEMA_FREEZE_REPORT.md); the detailed per-row validation plan is in [28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md](28_POSTGRESQL_SCHEMA_VALIDATION_PLAN.md). No source, test, SQL/schema/migration artifact, infrastructure, ADR status, or finding status was changed. Executed M1.5 PostgreSQL/Vault/IRA/restore validation tests: **0**.

## 1. Files inspected and review evidence

### 1.1 M1.5 recovery, security, key, gate, and rotation contracts

- [06_FINAL_RECOVERY_ARCHITECTURE.md](06_FINAL_RECOVERY_ARCHITECTURE.md)
- [07_RECOVERY_DECISION_RECORD.md](07_RECOVERY_DECISION_RECORD.md)
- [08_M1.5_REMAINING_BLOCKERS.md](08_M1.5_REMAINING_BLOCKERS.md)
- [10_DEC04_KEY_SCOPE_DECISION.md](10_DEC04_KEY_SCOPE_DECISION.md)
- [11_DEC05_PROVIDER_DECISION.md](11_DEC05_PROVIDER_DECISION.md)
- [12_DEC06_OPERATION_MODE_DECISION.md](12_DEC06_OPERATION_MODE_DECISION.md)
- [13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md](13_DEC07_KEY_REGISTRY_AUTHORITY_DECISION.md)
- [14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md](14_PROVIDER_REGISTRY_CONSISTENCY_REPORT.md)
- [15_DEC08_DATABASE_SECURITY_CONTRACT.md](15_DEC08_DATABASE_SECURITY_CONTRACT.md)
- [16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md](16_DEC08_THREAT_MODEL_AND_VALIDATION_MATRIX.md)
- [17_RECOVERY_DATABASE_CONTRACT.md](17_RECOVERY_DATABASE_CONTRACT.md)
- [18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md](18_RECOVERY_PROTOCOL_FAILURE_MATRIX.md)
- [19_BACKUP_WAL_RESTORE_CONTRACT.md](19_BACKUP_WAL_RESTORE_CONTRACT.md)
- [20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md](20_M1_5_CONSOLIDATED_DECISION_RESOLUTION.md)
- [21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md](21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md)
- [22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md](22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md)

### 1.2 Architecture, decisions, ADR, and security-remediation context

- [09_POLICY_ENGINE.md](../../architecture/09_POLICY_ENGINE.md)
- [10_CREDENTIAL_LIFECYCLE.md](../../architecture/10_CREDENTIAL_LIFECYCLE.md)
- [11_VERIFICATION_PIPELINE.md](../../architecture/11_VERIFICATION_PIPELINE.md)
- [12_DATABASE_ARCHITECTURE.md](../../architecture/12_DATABASE_ARCHITECTURE.md)
- [14_MULTI_TENANCY.md](../../architecture/14_MULTI_TENANCY.md)
- [15_KEY_MANAGEMENT.md](../../architecture/15_KEY_MANAGEMENT.md)
- [ADR-021.md](../../adr/ADR-021.md) — verified status remains **Proposed**
- [UDAS_OWNER_DECISION_REGISTER_V2.md](../../decisions/UDAS_OWNER_DECISION_REGISTER_V2.md)
- [UDAS_OWNER_DECISION_DOSSIER.md](../../decisions/UDAS_OWNER_DECISION_DOSSIER.md)
- Security-remediation v2.1 schema/RLS, concurrency, recovery-ledger, idempotency, audit, admin, and release-policy documents under `docs/security-remediation/v2.1/`
- Security-remediation v2.2 database-transaction, issuance/key-rotation fencing, pre-auth limiter, Vault identity, API authorization, audit/outbox, application-credential rotation, owner decisions, acceptance-test, and consistency documents under `docs/security-remediation/v2.2/`

### 1.3 Implemented M1.1–M1.4 source and tests inspected

- `src/udas/crypto/bearer.py`, `src/udas/crypto/key_provider.py`, `src/udas/crypto/mac.py`, `src/udas/crypto/token.py`, `src/udas/crypto/entropy.py`, `src/udas/crypto/randomness.py`, `src/udas/crypto/errors.py`
- `src/udas/policy/models.py`, `src/udas/policy/validation.py`, `src/udas/policy/issuance.py`, `src/udas/policy/evaluation.py`
- `src/udas/lifecycle/models.py`, `src/udas/lifecycle/repository.py`, `src/udas/lifecycle/service.py`
- `src/udas/verification/models.py`, `src/udas/verification/service.py`
- `tests/crypto/*`, `tests/policy/*`, `tests/lifecycle/*`, `tests/verification/*`

## 2. Verified implementation contracts (existing source, unchanged)

| Contract | Verified repository fact | Blueprint consequence |
|---|---|---|
| Key provider boundary | `KeyProvider` remains a two-method protocol: `compute_mac_for_issuance` and `compute_mac_for_verification`; `KeyVersion` is immutable; `KeyState` is `active`/`verify_only`/`retired`. | Blueprint Section D keeps the interface unchanged and adds no lifecycle/export/admin/read methods. |
| Token/HMAC profile | Existing M1.1 bearer token format, public-ID entropy, bearer-verifier v1 message construction, 32-byte HMAC-SHA-256 tag, and local constant-time comparison remain the baseline. | The schema stores only public IDs, 32-byte verifier tags, and immutable key bindings—never plaintext tokens, secrets, raw keys, or HMAC input. |
| Policy model | Policy hierarchy, effective policy composition, validation, and existing `rotation_grace_seconds` field exist; `rotation_grace_seconds` is credential overlap grace only and no automatic schedule/due-policy fields are implemented. | Blueprint keeps M1.2 behavior and labels automatic-rotation policy extensions owner-pending/unimplemented. |
| Lifecycle model | `CredentialStatus` is `created`/`active`/`suspended`/`consumed`/`expired`/`revoked`; repository/service are in-memory/non-durable; no rotation workflow or durable gate integration exists. | Baseline schema models these states without adding new lifecycle states; proposed rotation reuses existing states via owner-pending extension only. |
| Verification pipeline | M1.4 stages verify/use in memory with documented race limitations; legacy policy mapping treats `CREATED`/`EXPIRED` specially in the existing path. | M1.5 requires authoritative final locked revalidation and separate denial predicates; no positive cache or stale replica may authorize. |
| Existing tests | `PYTHONPATH=src python3 -m unittest discover -s tests -q` ran **92 tests in 0.065s — OK**. SHA-256 baseline check against `/tmp/opencode/udas_src_tests_before.sha256` reported all files `OK`. | Baseline tests confirm only unchanged M1.1–M1.4 behavior; they do not validate any M1.5 schema, RLS, gate, IRA, Vault, rotation, or restore claim. |
| Repository state | No `.sql`/`.ddl` files, migration directory, or new executable schema/test artifact exists. `docs/implementation/m1.5/23...` and `24...` are the only new deliverables from this review pass. | Every validation row in blueprint Section I remains **PROPOSED — NOT EXECUTED**. |

## 3. Logical schema entity and relationship coverage

The blueprint defines exhaustive logical entities in Section B with columns, types, primary/composite keys, checks, foreign keys, indexes, ownership, write pathways, and retention classification:

- **Tenant/control identity:** `tenants`, `administrators`, `applications`, `application_auth_state`, `application_credentials`, `token_policies`, `policy_versions`.
- **Key/scoping:** `key_scopes`, tenant/application `key_registry`, separate `udas_system.system_key_registry`, immutable purpose/scope/provider mapping and partial-unique active-key rule.
- **Credential/verifier/lifecycle:** `credentials`, `credential_verifiers`, `revocations`, optional proposed rotation relations (`rotation_workflows`, `credential_replacement_relations`).
- **Operation/gates:** `operation_bindings` (S1 operation binding plus proposed DEC-10 idempotency semantics), `transition_gates`, `transition_gate_targets`, `transition_gate_evidence`.
- **Audit/export/limits:** immutable `audit_events` and `audit_outbox`, mutable `audit_outbox_delivery`, optional owner-pending `audit_quarantine`, `rate_limit_buckets`, and `verification_attempts`.
- **System schema:** `udas_system.platform_administrators`, system key registry, system gates/targets/evidence, operation bindings, audit/outbox/delivery/quarantine, and optional configuration.
- **Migration metadata:** schema migration history and checksum/actor record, migrator-owned and not tenant-accessible.

Relationship review confirmed tenant-qualified composite keys/FKs for tenant-owned entities, composite credential→application binding, credential→verifier one-to-one binding, verifier→key/scope binding, optional policy-to-application scope validation, gate target polymorphism via constraint-trigger or typed-FK review, outbox/delivery isolation, and strict separation between `udas` tenant rows and `udas_system` global rows. No nullable-tenant policy bridge or cross-schema system-key bind to tenant credentials is proposed.

**Unresolved schema limitations:** exact SQL DDL, constraint/trigger/function bodies, catalog assertions, PostgreSQL driver/migration tooling, and replay-acceptable documented backfill do not exist. Trigger recursion/deferred-constraint behavior, RLS-helper parsing on the pinned PostgreSQL release, and executable procedure bodies remain unverified.

## 4. Transaction and lock-order consistency review

The blueprint Section E preserves the approved global order consistently across operation matrices and the Section F six-stage protocol:

`application auth-state row (where applicable) → key-registry rows by immutable key_id UUID → credential rows by immutable credential_id UUID → operation/idempotency rows by scoped key → audit/outbox rows and local counters`

Review findings:

- **Consistent ordering:** key activation/rotation/retirement lock registry rows; credential revocation/suspension/reactivation lock credential rows without key fan-out; credential rotation (proposed) locks old/replacement credential rows by UUID and revalidates key rows in the earlier registry class; application credential replacement locks application auth-state first. Gate checks/inserts occur with their corresponding target row locks, not as a new earlier lock class.
- **No external calls under locks:** Vault HMAC, IRA intent/association, retry waits, and network work are necessarily outside PostgreSQL transactions/locks. Final state/authorization decisions occur in a fresh short transaction after external work.
- **Authoritative revalidation:** the adapter resolves a snapshot, invokes the unchanged two-method `KeyProvider`, then re-locks and revalidates exact key row/mapping/state/epoch/scope, credential predicates, usage bounds, gates, and fingerprint before commit. No positive cache or stale tag may commit.
- **Six-stage gates:** S1 pending gate/operation binding; S2 IRA intent outside locks; S3 atomic state/audit/outbox + `state_committed` evidence; S4 IRA commit association outside locks; S5 verification of all evidence and finalization; S6 report/delivery after S5. Pending/state_committed/indeterminate denies; timeout never clears a gate or becomes success.
- **Key retirement boundary:** logical retirement locks only registry rows and commits before any separate provider-side disablement attempt; no credential fan-out; retired remains authoritative even if Vault still returns a valid tag.
- **Recovery replay:** uses maintenance/system identity, verifies signed anchor/checkpoint/event inventory, replays same event IDs/digests in safe order under the same protocols, reconciles credentials/keys/counters/schema/roles, and blocks reopen until independent dual approval/sign-off.

**Limits:** concurrency, FK-induced parent-key lock acquisition, trigger recursion, statement/lock timeout effects, deadlock absence, and crash/window behavior are not executed. They remain `BP-RACE-01`, `PRT-01`/`PRT-02`, `KEY-01`, `GTE-01`/`GTE-02`, `USE-01` rows with status **PROPOSED — NOT EXECUTED**.

## 5. Tenant security review

The blueprint Sections A/C preserve DEC-08 and doc 15 requirements:

- Forced RLS (`ENABLE` + `FORCE ROW LEVEL SECURITY`) and role-targeted default-deny policies on every tenant table and partition; no `PUBLIC` policies; no nullable/global fallback branch.
- Fail-closed canonical lowercase UUID tenant-context helper; transaction-local `set_config('app.current_tenant_id', $1, true)` only; no session-level setting, tenant switch, or savepoint reset; pool `ROLLBACK` + `DISCARD ALL` with quarantine on stale/failed reset.
- Identity separation: shared `udas_runtime` or isolated `udas_runtime_<tenant>`, tenant control, system controller, migrator, recovery+physical restore, exporter, proposed limiter, separate sysadmin, and sealed break-glass. No runtime ownership/DDL/BYPASSRLS/SUPERUSER/privilege membership.
- `SECURITY DEFINER` allowlist only, NOLOGIN non-privileged owner, fixed schema-qualified `search_path`, no dynamic SQL, `REVOKE EXECUTE FROM PUBLIC`, minimal inputs/returns, no caller-tenant-as-authority. Views require `security_invoker=true`.
- `udas_system` separated with no `USAGE`/object privileges for tenant roles; system keys never bind to tenant credentials.
- Shared-profile Level 2 limitation explicitly retained: RLS is not containment against arbitrary SQL under a compromised shared runtime identity. Isolated-cell containment claims require deployed separation and `ISO-01`–`ISO-04` execution; they are not proven here.

**Classification:** logical directions are **APPROVED DIRECTION**; helper/policy/procedure shapes are **IMPLEMENTATION DETAIL**; unexecuted checks are **PROPOSED — NOT EXECUTED**; concrete environments/numeric settings are **UNRESOLVED BLOCKER**.

## 6. Vault and IRA contract review

### 6.1 DEC-04–DEC-07 / Vault

Blueprint Section D keeps the approved authority split: PostgreSQL is logical key-registry authority; Vault Transit is physical existence/execution authority; runtime gets registry SELECT + row-share revalidation only; control/system procedures own lifecycle transitions; mismatch fails closed. It preserves immutable key ID/purpose/scope/provider reference/native version, epoch fencing, unique active key, no positive cache, and no raw key export. The adapter uses the existing two-method `KeyProvider`; it calls Vault Transit HMAC outside PostgreSQL locks with exact key name/version, validates normalized 32-byte output, and relies on existing local constant-time comparison—not `/transit/verify`.

### 6.2 DEC-09/16 / IRA and gates

Sections F/G preserve protocol `udas.recovery.v1`, closed schemas, RFC 8785 JCS and domain-separated payload/event/record/checkpoint digests, per-ledger gapless sequence/hash chain, signed checkpoints/Merkle roots, immutable intent/commit-association/abort records, idempotent duplicate handling, conflict quarantine, independent signing custody, signed backup anchors, and restore/replay/reconciliation blocks. Gate/evidence rules match doc 17: runtime/control cannot directly mutate/finalize/clear gates; no timeout auto-clear; multi-target gate covers all affected resources; state_committed cannot abort/delete; S5 requires verified signed association and matching PG/outbox evidence.

**Unresolved:** real self-hosted Vault release/edition/build/mount/ACL/TLS/WIF profile; real IRA service, canonical vectors, signing-key custody/rotation, receipt verifier placement; backup/WAL/PITR tooling and isolated restore environment; provided readiness gating. Numeric timeouts/retries/retention/RTO/RPO are owner/deployment configuration and were not invented.

## 7. Automatic credential rotation review (proposed, not approved)

Blueprint Section G is fully labeled **PROPOSED / OWNER APPROVAL REQUIRED** and explicitly separated from approved M1.5 baseline:

- Distinguishes credential expiration, scheduled/manual bearer credential rotation, cryptographic key rotation, emergency compromise revocation, zero-overlap application-credential replacement, and existing `rotation_grace_seconds` semantics.
- Requires fresh CSPRNG replacement credentials, replacement `created` non-authorizing until activation S5, issuance/activation as separate protocols, no plaintext token persistence or recovery, and one-time delivery only after S5.
- Enforces at most one open rotation per old credential and one replacement per rotation; fixes `rotation_grace_deadline_at` at activation S3; zero-overlap has no instant both credentials authorize; emergency compromise bypasses grace; key retirement remains authoritative without credential fan-out.
- Defines owner-pending policy/due/anchor/reschedule fields, proposed events `credential.rotate_issue`, `credential.rotate_activate`, `credential.rotation_grace_expire`, `credential.rotation_reschedule`, and profile `udas-rotation-v1`; none is registered or enabled until approval/schema-vector freeze.
- Uses the same six-stage gate/IRA/retry/crash/recovery rules and fail-closed outcomes as approved critical operations.

**Status:** unimplemented, unapproved, untested. ADR-021 remains **Proposed**. No automatic-rotation event type or table is included in executable baseline schema by this blueprint.

## 8. Contradictions and unresolved decisions

### 8.1 Consistency result

No irreconcilable logical contradiction was found among docs 06–22, architecture 09/10/11/12/14/15, ADR-021, owner decisions, implemented M1.1–M1.4 interfaces, and blueprint Sections A–J. The main reconciliations are:

- Existing `rotation_grace_seconds` remains the approved M1.2 overlap-grace field; the automatic-rotation use is a separate owner-pending extension, not silently retrofitted.
- DEC-07 global/system keys live only in `udas_system`; tenant schema has no nullable-tenant bridge.
- DEC-10 issuance idempotency is generalized into the S1 `operation_bindings` logical relation without creating duplicate mutable binding tables.
- Application credential replacement (v2.2 §08) remains distinct from proposed bearer credential rotation and always zero-overlap.
- Gate/IRA types for approved critical operations do not include the new rotation event types until owner approval.

### 8.2 Unresolved decisions and documentation limitations

- Owner recommendations DEC-10, DEC-11, DEC-12, DEC-13, DEC-14, DEC-15, and DEC-17 remain unapproved (except retained DEC-16 direction as stated in doc 20).
- Docs 21/22 automatic rotation recommendations and event types remain unapproved/unimplemented.
- No exact numeric values were selected for retention, grace/interval bounds, quotas, limiter values, timeouts, retry counts, scan cadence, delivery/backoff, alert thresholds, capacity watermarks, or RTO/RPO; these are owner/deployment configuration and must fail closed when mandatory values are absent.
- No exact executable SQL schema, migration tool, role bootstrap, function/procedure bodies, receipt verifier, reconciliation tool, or environment is defined/validated.
- Existing M1.1–M1.4 in-memory tests cannot prove PostgreSQL concurrency, RLS, gate, IRA, Vault, rotation, or restore behavior.

## 9. Exact owner approvals still required

| Required approval | Current status | Needed before executable use |
|---|---|---|
| DEC-10 issuance idempotency profile `udas-issue-v1`, canonical key rules, same-key responses, retention (including recommended 30-day minimum), quota/cleanup policy | **PROPOSED / OWNER APPROVAL REQUIRED** | Freeze canonical vectors/retention/quota and approve schema/procedure semantics. |
| DEC-11 pre-auth limiter design/fallback and limiter schema/role | **PROPOSED / OWNER APPROVAL REQUIRED** | Approve limiter model/numeric config and whether PG limiter tables are included. |
| DEC-12 proxy/IP trust policy | **PROPOSED / OWNER APPROVAL REQUIRED** | Approve before implementing network/limiter dependencies. |
| DEC-13 administrator MFA/WebAuthn/session/recovery/bootstrap and admin schemas | **PROPOSED / OWNER APPROVAL REQUIRED** | Approve identity/factor/session/recovery schema and workflow. |
| DEC-14 API authorization/CORS/transport route matrix | **PROPOSED / OWNER APPROVAL REQUIRED** | Approve route/scope/transport rules before binding procedures/routes. |
| DEC-15 audit classes A–E, independent sink, retention/legal hold, capacity/quota/SLO/retry/quarantine | **PROPOSED / OWNER APPROVAL REQUIRED** | Approve taxonomy, sink, numeric retention/capacity rules, repair workflow. |
| DEC-17 release integrity/signing/verification policy | **PROPOSED / OWNER APPROVAL REQUIRED** | Approve before deployment pipeline claims. |
| Automatic rotation docs 21/22 including policy fields, due/anchor/reschedule, new event types, `udas-rotation-v1`, delivery/emergency details, schema extension | **PROPOSED / OWNER APPROVAL REQUIRED**; unimplemented; ADR-021 Proposed | Separate owner approval + event-schema registration/known-answer vectors + versioned migration before implementation. |
| Blueprint executable-schema/DDL design review (exact relations/columns/constraints/triggers/RLS/grants/procedure allowlist/owners) | **IMPLEMENTATION DETAIL — approval required** | Review/freeze manifest before authoring DDL/migrations. |
| Deployment values and environments: PG version/driver, numeric timeouts/retention/limits/quotas, Vault pin/profile, IRA implementation/custody/vector/receipt, backup/WAL/PITR/restore and isolated-cell topology | **UNRESOLVED BLOCKER** | Resolve/provision and validate; no default numbers were invented here. |

Already-approved logical direction retained: DEC-04 key scope/purpose, DEC-05/06 self-hosted Vault Transit HMAC mode, DEC-07 registry authority/lifecycle/epoch/fencing, DEC-08 logical security contract with shared-profile limitation, DEC-09/16 recovery/IRA/gate direction, and the approved global lock order.

## 10. Environment dependencies and current availability

| Dependency | Requirement | Current environment check |
|---|---|---|
| PostgreSQL 16+ | Exact pinned release, real multi-connection/role test DBs, catalog assertions, timeout/lock/deadlock/RLS testing | `psql`, `pg_isready`, `postgres`, `pg_ctl`, `pg_basebackup` missing; Python `psycopg`, `psycopg2`, `asyncpg`, `sqlalchemy` missing. |
| Vault Transit | Self-hosted pinned release/profile, workload identity/ACL, TLS, real key create/HMAC/deny/version tests | `vault` CLI missing; `hvac` Python package missing. |
| IRA | Independently deployed durable append/checkpoint/signing authority and receipt verifier | No IRA service/protocol implementation or test environment present in repository. |
| Backup/WAL/restore | Real physical base backup, WAL archive manifest/digest, PITR/isolated restore, signed anchor verification, reconciliation and approval drill | Backup/PITR/restore tooling and environment absent. |
| Isolated profile | Separate per-tenant DB/roles/secrets/Vault ACL/network/restore boundaries, plus shared-profile limitation test | Not provisioned; no topology invented. |
| M1.1–M1.4 baseline | Existing source/tests unchanged and green | 92 tests passed in 0.065s; SHA-256 baseline check all `OK`. |
| M1.5 executable validation | Real tests for schema/RLS/constraints/rollback/races/keys/gates/IRA/restore/rotation/isolation | **0 executed**; all proposed rows unexecuted. |

## 11. Implementation-planning readiness and blockers

**Ready for review:** logical blueprint (Sections A–J) and this traceability/validation report. The design describes complete entity families, trust boundaries, lock/transaction protocol, gate/IRA semantics, key/Vault boundary, proposed rotation extension, migration/deployment plan, and unexecuted test matrix.

**Not ready for executable implementation or acceptance:** no owner approvals for DEC-10–15/17 and rotation; no approved executable schema/DDL review; no pinned PostgreSQL/Vault/IRA/restore environment; no real driver/migration tooling; no executable implementation or tests; no target catalog/manifest; no production-readiness or finding-closure claim. Key blockers are the pending decisions in Section 9 and missing environments in Section 10. Any attempt to implement now would either invent unapproved policy/numeric values or create untestable privileged procedures.

## 12. Recommended next implementation sequence

1. **Freeze review scope and obtain owner decisions:** obtain explicit decisions on DEC-10–DEC-15/DEC-17; explicitly defer docs 21/22 rotation from initial baseline or approve it separately with event-schema registration.
2. **Resolve deployment values and environments:** select exact PostgreSQL 16+ release/driver/migration tooling; pin Vault profile; specify IRA protocol/implementation/signing custody and receipt verification; provision backup/WAL/PITR/restore and isolated-cell test topology; record all mandatory numeric deployment values without defaults invented by architecture.
3. **Freeze executable schema manifest:** review blueprint Sections B/C/D/F against owners and derive exact relations, columns, checks, composite FKs, indexes, triggers, RLS policies, role attributes/memberships, grants, function owners, `SECURITY DEFINER` allowlist, fixed `search_path`, and catalog assertions.
4. **Author versioned migration/bootstrap artifacts only after approval:** build empty-DB bootstrap and migration with manifest/checksum assertions; keep rotation/unapproved DEC tables/events disabled/absent unless separately approved.
5. **Provision test DBs and roles:** shared DB and isolated cells; run schema/catalog/RLS/constraint/immutability/migration-failure/forward-repair checks (`BP-SCHEMA-*`, `BP-MIG-01`, `CTX-*`, `RLS-*`, `FK-*`, `FN-*`).
6. **Implement minimal approved core paths behind stable interfaces:** preserve M1.1–M1.4 contracts; implement authoritative tenant context, registry/provider adapter fence, issuance/lifecycle/verification procedures, gates, class-A audit/outbox, and critical-operation S1–S6 integration.
7. **Implement external authority conformance only against real services:** Vault profile/conformance and IRA append/checkpoint/receipt verification; add crash/timeout/restart/idempotency/reconciliation and backup-restore/reopen tests (`KEY-*`, `GATE-*`, `PRT-*`, `IRA-*`, `USE-*`, `BAK-*`, `RST-*`, `OPS-*`, `ISO-*`).
8. **Implement automatic rotation only after separate approval:** schema/events/idempotency profile/delivery/emergency/tests `ROT-01`–`ROT-12`, `ROT-F-01`–`ROT-F-23`.
9. **Independent review and evidence gate:** sanitize exact test evidence, fix/re-run failures, verify every required row executes on pinned environments; then seek separate deployment/Gate E approval. Do not change ADR/finding status or claim production readiness from documentation alone.

## 13. Documentation link and static consistency checks

All checks below were executed on 2026-12-27 from `/home/sanchayan/Projects/UDAS`. They are documentation/static checks only; they do not validate PostgreSQL, RLS, Vault, IRA, rollback, concurrency, rotation, restore, or production readiness.

### 13.1 Documentation relative-link check

**Command**

```bash
python3 - <<'PY'
import re
from pathlib import Path
link_re = re.compile(r'\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
total = 0
missing = []
for md in sorted(Path('docs').rglob('*.md')):
    text = md.read_text(encoding='utf-8')
    for raw in link_re.findall(text):
        if raw.startswith(('http://','https://','mailto:','#')):
            continue
        target = raw.split('#',1)[0]
        if not target:
            continue
        total += 1
        p = (md.parent / target).resolve()
        if not p.exists():
            missing.append((str(md), raw, str(p)))
print(f'markdown_links_checked={total}')
print(f'missing_links={len(missing)}')
PY
```

**Result:** `markdown_links_checked=949`; `missing_links=0`. Initial report draft had nine incorrect relative links from `docs/implementation/m1.5/24...` to `docs/architecture`, `docs/adr`, and `docs/decisions`; all were corrected to `../../...` and the final scan had zero missing links.

### 13.2 SQL/DDL/migration artifacts and scope check

**Commands**

```bash
find . -type f \( -name '*.sql' -o -name '*.ddl' \) -print
find . -type d \( -iname '*migration*' -o -iname '*schema*' \) -print
git status --short
```

**Result:** both `find` commands produced no output (no SQL/DDL files and no migration/schema directories). `git status --short` shows only repository-wide untracked baseline entries (`?? .gitignore`, `?? README.md`, `?? docs/`, `?? src/`, `?? tests/`); this repository has no committed baseline, so scope confirmation relies additionally on source/test hash verification below and on the two new files being `docs/implementation/m1.5/23_POSTGRESQL_IMPLEMENTATION_BLUEPRINT.md` and `docs/implementation/m1.5/24_POSTGRESQL_BLUEPRINT_VALIDATION_REPORT.md`.

### 13.3 ADR status check

**Command**

```bash
grep -n -m1 'Status:' docs/adr/ADR-021.md
```

**Result**

```text
3:- **Status:** Proposed (Audit: Conditional — Grace Ceiling & Compromise Rules Specified per `UDAS-AUD-010`)
```

ADR-021 remains **Proposed**; no ADR or finding status was changed.

### 13.4 Existing M1.1–M1.4 baseline tests and source/test hash check

**Commands**

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q
sha256sum -c /tmp/opencode/udas_src_tests_before.sha256
```

**Results**

- `Ran 92 tests in 0.064s` — `OK`.
- `sha256sum -c` reported all 33 snapshot entries `OK` (no source/test changes since the pre-blueprint baseline snapshot).
- These results cover unchanged M1.1–M1.4 baseline only; they are not M1.5 validation. Executed M1.5 validation tests remain **0**.

### 13.5 Blueprint evidence-label and unexecuted-validation-row scan

**Command**

```bash
python3 - <<'PY'
from pathlib import Path
s=Path('docs/implementation/m1.5/23_POSTGRESQL_IMPLEMENTATION_BLUEPRINT.md').read_text()
for label in ['APPROVED DIRECTION','PROPOSED / OWNER APPROVAL REQUIRED','IMPLEMENTATION DETAIL','UNRESOLVED BLOCKER','PROPOSED — NOT EXECUTED']:
    print(f'{label}: {s.count(label)}')
print('executed_m15_validation_tests=0')
PY
```

**Result**

```text
APPROVED DIRECTION: 101
PROPOSED / OWNER APPROVAL REQUIRED: 80
IMPLEMENTATION DETAIL: 114
UNRESOLVED BLOCKER: 32
PROPOSED — NOT EXECUTED: 37
executed_m15_validation_tests=0
```

The blueprint contains all four required classification labels and explicitly marks every validation matrix row `PROPOSED — NOT EXECUTED`; no executed result was fabricated.

### 13.6 Non-claims

No runtime, database, provider, recovery, concurrency, rotation, or production conformance is claimed by Section 13. These checks establish only documentation integrity, scope discipline, and unchanged baseline tests at the recorded time.
