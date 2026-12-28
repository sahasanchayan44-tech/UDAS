# 20 — UDAS Developer Console Architecture (Future Phase)

The **UDAS Developer Console** is the administrative web interface for Control Plane operations. It is **strictly separate** from the public marketing website ([21_PUBLIC_WEBSITE_DESIGN.md](21_PUBLIC_WEBSITE_DESIGN.md)) and prioritizes **usability, precision, accessibility (WCAG 2.1 AA), and operational clarity** over expressive pop-art styling.

---

## 1. Functional Modules
- **Dashboard:** Active tenant summary, verification throughput, error/rate-limit spikes, active key version status.
- **Tenant & Application Management:** Register apps (`confidential` vs `public`), manage `application_credentials` (copy `app_secret` **once** at creation).
- **Policy Builder:** Visual editor for hierarchical policies with real-time entropy calculator ($H = L \times \log_2 N$) and immutable `policy_versions` diffing.
- **Credential Governance:** Issue test/service credentials (one-time reveal modal), inspect metadata (`public_id`, `status`, `use_count`), suspend, or revoke.
- **Device Management (Post-M1):** Registered devices and public keys.
- **Audit & Auth Events:** Filterable, exportable `audit_events` viewer.
- **Security & Key Settings:** View `encryption_key_versions` (`active`, `verify_only`, `retired`) and trigger key rotation—**never** displays raw key material or plaintext secrets.

## 2. Authorization Model
- Maps directly to Control Plane RBAC (`platform_super_admin`, `tenant_admin`, `tenant_auditor`).
- Destructive actions (key retirement, bulk revocation, policy floor changes) require explicit confirmation and emit audit events.

## 3. Console Wireframe (Layout Architecture)
```text
+-----------------------------------------------------------------------+
| [UDAS Console]   Tenant: acme-prod v   Env: Self-Hosted   [Admin v]   |
+----------------+------------------------------------------------------+
| NAV            |  APPLICATIONS > billing-api > POLICIES               |
| - Dashboard    |  +------------------------------------------------+  |
| - Applications |  | Policy: service-bearer-v3 (Immutable)          |  |
| - Policies     |  | Entropy: 192 bits | Length: 32 | Base64url     |  |
| - Credentials  |  | Single-Use: [ ]   | TTL: 3600s | Max Uses: N/A |  |
| - Devices *    |  +------------------------------------------------+  |
| - Audit Logs   |  | Active Credentials (142)   [+ Issue Token]     |  |
| - Key Versions |  | public_id        | status | uses | expires_at  |  |
| - Settings     |  | 9xK2mP4qR7vL1nW8 | active | 14   | 2026-12-24  |  |
+----------------+------------------------------------------------------+
```
*(No frontend code is implemented in this blueprint.)*
