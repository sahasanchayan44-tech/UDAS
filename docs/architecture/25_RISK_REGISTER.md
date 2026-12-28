# 25 — Risk Register

| Risk ID | Risk Description | Likelihood | Impact | Mitigation / Tracking |
|---|---|---|---|---|
| **RSK-01** | Deployer runs `local_dev` key provider in production. | Medium | Critical | Hard startup failure in `UDAS_ENV=production` (`AT-22`). |
| **RSK-02** | Runtime DB role has `BYPASSRLS` or `SUPERUSER`, or compromised app spoofs `app.current_tenant_id`. | Medium | Critical | Startup check (`AT-12`) + document Level 2 GUC limitation (`UDAS-AUD-001`). |
| **RSK-03** | Compromised app runtime acts as KMS cryptographic oracle (Level 2). | Low | Critical | Non-exportable KMS keys, least-privilege IAM, independent KMS audit, emergency identity revocation (`AT-21`). |
| **RSK-04** | Backup restoration un-revokes recently revoked credentials. | Low | High | Mandatory WAL replay + post-restore reconciliation procedure (`AT-19`). |
| **RSK-05** | Public client embeds static `application_credentials`. | High | High | Enforce `client_type='public'` restriction + BFF pattern. |
| **RSK-06** | Redis outage silently disables rate limiting. | Medium | High | Default `degrade_to_pg` + `503` if both Redis & PG fail (`AT-16`, `AT-17`). |
| **RSK-07** | Scope creep into post-M1 features before Bearer Engine is hardened. | Medium | Medium | Strict M1 boundary + Gates A–E (`24_ACCEPTANCE_CRITERIA.md`). |
