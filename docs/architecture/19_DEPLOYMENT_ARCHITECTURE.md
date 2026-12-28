# 19 — Deployment Architecture

UDAS is **self-hosted first** ([ADR-002](../adr/ADR-002.md)), packaged as a Docker-compatible modular monolith ([ADR-006](../adr/ADR-006.md)). Incorporates `UDAS-AUD-011`, `UDAS-AUD-012`, and `UDAS-AUD-015`.

---

## 1. Topology

```mermaid
flowchart TD
    Internet["External Clients & Relying Apps"] -->|"HTTPS / TLS 1.3"| LB["Reverse Proxy / Ingress (Nginx / Caddy / Envoy)"]

    subgraph DockerNet["Self-Hosted Docker / Container Network"]
        LB -->|"Internal HTTP / mTLS"| API["UDAS Modular Monolith (FastAPI + Gunicorn/Uvicorn)"]
        API -->|"TLS + restricted runtime role; RLS defense in depth"| PG[("PostgreSQL 16+ Primary")]
        API -.->|"Optional TLS / Auth"| Redis[("Redis 7+ (Rate Limits / Non-Authoritative)")]
    end

    subgraph KeyStorage["Key Isolation Boundary"]
        API -->|"Vault Transit HMAC; conformance pending"| KMS["Vault Transit selected initial provider (local provider development-only)"]
    end

    PG -->|"Streaming Replication / WAL"| PGBak[("Encrypted Backups & PITR")]
    PG -.->|"Independent recovery records (provider / RPO open)"| SIEM
    API -->|"JSON structured telemetry"| SIEM
```
*(Source: [deployment-architecture.mmd](../diagrams/deployment-architecture.mmd))*

---

## 2. Production Hardening & Startup Validation (`UDAS-AUD-015`)
On startup in `UDAS_ENV=production`, UDAS must **abort** if any check fails:
- `KEY_PROVIDER` is `local_dev`.
- PostgreSQL runtime role has `SUPERUSER` or `BYPASSRLS`.
- `TRUSTED_PROXY_CIDRS` is unconfigured when proxy header parsing is enabled.
- TLS/CORS/request-size limits are missing or set to permissive wildcards.

## 3. Operational Controls
- **Timeouts:** HTTP request-size limit (`64 KB`), PostgreSQL `statement_timeout=5s`, `lock_timeout=2s`, KMS RPC timeout `2s`.
- **Rate-Limit Outage:** Default `degrade_to_pg`; `503` if both Redis and PostgreSQL fail.
- **Backup & Disaster Recovery (`UDAS-AUD-011`):** Mandatory WAL replay + post-restore revocation/key-retirement reconciliation + operator sign-off before resuming traffic.
