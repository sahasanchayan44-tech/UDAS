# UDAS — Hosting and Deployment Architecture

**Status:** Planning document only. **No domains, hosting, subscriptions, or public deployments have been purchased or executed.** UDAS is **NOT production-ready**.

---

## 1. Recommended Target Topology (Zero Laptop Dependency)

1. **Static Frontend (`frontend/dist/`):**
   - Host on **Cloudflare Pages** (or equivalent global static CDN) with immutable asset caching and SPA fallback (`/* → /index.html`).
   - Build command: `cd frontend && npm ci && npm run build`.
   - Environment variable: `VITE_API_BASE_URL=https://api.<domain>` (no secrets in frontend build).
2. **FastAPI Backend (`src/udas/api/`):**
   - Separate TLS-terminated container service (e.g., Fly.io, Render, ECS, or self-hosted VM/Kubernetes).
   - Runs strictly under a dedicated least-privilege PostgreSQL runtime login (never superuser or migrator).
   - Configure `UDAS_DATABASE_URL` via platform secret manager; never commit DSNs.
   - Health probes: `/health/live` (liveness) and `/health/ready` (DB readiness).
   - CORS allowlist restricted strictly to the approved frontend origin once `DEC-14-01` is approved.
3. **PostgreSQL Persistence:**
   - Managed PostgreSQL `17.x` with automated physical WAL archiving, PITR, encrypted backups, and verified restore drills.
4. **Future M1.6 Authorities:**
   - Self-hosted HashiCorp Vault Transit (Mode A) and Independent Recovery Authority (S1–S6) in isolated trust domains with separate signing-key custody.

---

## 2. Operational Requirements Before Public Launch

- Approve `PGR-003`, `DEC-11-01`, `DEC-13-01`, and `DEC-14-01`.
- Complete Vault Transit & IRA integration (M1.6) and outbox exporter + rotation scheduler (M1.5).
- Execute physical WAL/PITR and isolated-cell restore drills.
- Resolve `npm audit` findings and pin verified CSP/security headers at the CDN edge.
- Configure structured log shipping, uptime monitoring, and rollback procedures.
- Explicitly obtain Gate E owner authorization.
