# 07 — Operational Security Audit

## Findings

- **V2-OPS-01 (Medium):** Release controls name SBOM, SCA, secret scans, signing, and provenance, but vulnerability exception, signer trust, provenance format/verifier, license policy, retention, and enforcement roles remain open. No release pipeline or artifact evidence exists.
- **V2-ADMIN-01 (Medium):** Administrator recovery and emergency access are unresolved despite control-plane privileged actions. AT-22 does not prove recovery security.

## Operational strengths and gaps

The proposed fail-closed behavior for Vault/DB outages, bounded retries, TLS validation, startup checks, separate runtime/migration/restore roles, append-only runtime audit grants, and explicit secret redaction are reasonable requirements. They are not controls evidenced in a running system. Vault auth delivery/renewal and outage behavior, PostgreSQL backup access, restore role controls, monitoring/alert thresholds, log access, operator separation, break-glass custody, and secret rotation are still deployment-specific.

AT-03, AT-15, AT-18, AT-21, AT-22, and AT-24 remain specifications only. AT-24 is not objectively pass/fail until release thresholds and trusted signer identity are selected.
