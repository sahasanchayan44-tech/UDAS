# 09 — Authentication Policy Engine

The **Policy Engine** governs token generation constraints, verification rules, and lifecycle limits. Incorporates `UDAS-AUD-005`.

---

## 1. Field-by-Field Monotonic Composition & `NULL` Semantics (`UDAS-AUD-005`)

Hierarchy: **Global System Baseline** -> **Application-Level Policy** -> **Credential-Level Restrictions**.  
Child policies may **only tighten** parent constraints, never weaken them.

| Policy Field | Composition Rule | `NULL` Semantics (Explicit) |
|---|---|---|
| `min_entropy_bits` | `MAX(global, app, cred)` | `NULL` not permitted at Global (floor `128`); at App/Cred means **inherit** parent. |
| `max_ttl_seconds` | `MIN(global, app, cred)` | `NULL` at Global/App means **no ceiling** (not recommended in prod); at Cred means **inherit** parent. |
| `single_use` | `global OR app OR cred` | Non-nullable boolean (`false` default). |
| `max_uses` | `MIN` of non-null finite bounds (`1` if `single_use=true`) | `NULL` means **unlimited** (when `single_use=false`); a finite child value overrides `NULL` (tightens). |
| `allowed_scopes` | `INTERSECTION(parent, child)` | `NULL` at App means **inherit**; empty set `[]` means **zero scopes**. |
| `allowed_ip_cidrs` | `INTERSECTION` of CIDR ranges (every allowed IP must be permitted by both parent & child) | `NULL` means **no IP restriction** (inherit parent); empty list `[]` means **deny all**. |
| `rotation_grace_seconds` | `MIN(global, app, cred)` (`0` if `single_use=true`) | `NULL` means **inherit** parent (Global default `0`). |

> **Automatic interval-rotation contract note (2026-12-27):** The rotation-interval/timing gap (FR-03) is specified only as a proposed logical contract in [M1.5 Automatic Credential Rotation Contract](../implementation/m1.5/21_AUTOMATIC_CREDENTIAL_ROTATION_CONTRACT.md) §3 and [Failure Matrix](../implementation/m1.5/22_AUTOMATIC_ROTATION_FAILURE_MATRIX.md). Proposed global/application/credential fields (enablement, min/max bounds, interval tightening, finite due clock, grace `< interval`, policy-change/reschedule rules) are **not owner-approved, not in the M1.2 truth table implementation, and not implemented**. The existing `rotation_grace_seconds` remains overlap grace only; ADR-021 remains Proposed and no tests were executed.

## 2. Break-Glass Override Governance
Any break-glass relaxation of a parent policy requires:
1. Explicit `platform_super_admin` authorization with fresh MFA verification.
2. Restricted eligibility (never allowed to lower `min_entropy_bits` below `128` or enable `single_use` overlap).
3. Mandatory high-severity `audit_events` record with justification.

## 3. Immutable Policy Versions
Every policy mutation creates a new `policy_versions` row. Issued credentials bind to `policy_version_id` and retain their issuance rules unless explicitly migrated or revoked.
