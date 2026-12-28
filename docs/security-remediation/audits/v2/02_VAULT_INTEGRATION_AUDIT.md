# 02 — Vault Integration Audit

## Assessment

Vault Transit is named as preferred, while the specification appropriately disclaims conformance. This remains a design proposal, not an operational KeyProvider contract proven against a specific Vault release. Current HashiCorp API documentation separates `min_encryption_version`, which constrains HMAC generation, from `min_decryption_version`, which controls the minimum HMAC key version allowed for verification. Thus, setting the generation threshold to the active version while retaining a lower verification threshold can support verify-only versions in principle. This audit withdraws the claim that these thresholds inherently conflict. See [Transit API: key configuration and HMAC](https://developer.hashicorp.com/vault/api-docs/secret/transit).

## Findings

- **V2-VAULT-01 (Informational, withdrawn):** No threshold contradiction is established by current API documentation. Separate generation/verification thresholds can express the intended lifecycle; conformance is still required.
- **V2-VAULT-02 (High):** Versioned HMAC output/tag persistence and version selection remain unresolved. An unversioned 32-byte tag does not by itself identify a Vault key version; the registry must bind each credential to exact native version and adapter parsing must be specified/tested. API examples and batch output behavior require pinned-version conformance.
- **V2-DB-02 (High):** Logical retirement is not serialized with verification after its pre-transaction Vault operation. A retirement may commit while an in-flight verification later updates the credential unless the final transaction checks/locks the key registry or defines the earlier operation as the authorization linearization point.

## Capability and operations review

The application role's proposed denial of create/config/rotate/delete is directionally sound, but the dossier does not fully identify which operator/service creates keys, activates versions, updates thresholds, or reconciles partial rotation. A key creation call that times out has an explicit reconciliation state; the identity and runbook for reconciliation are not selected. Vault authentication method, token renewal, HA, seal/unseal, backup/restore, and emergency workload revocation remain deployment decisions.

No Vault was available or contacted. AT-05, AT-06, AT-18, and AT-21 are unexecuted. External provider docs support capabilities only; they do not prove adapter behavior or deployment security.
