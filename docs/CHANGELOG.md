# UDAS Changelog

This changelog records repository baseline milestones. Entries do **not** represent software releases, production readiness, or Gate E authorization.

## 2026-12-28 — Repository Baseline Established

- Established local Git repository baseline on branch `main` (no remote configured, nothing pushed).
- Preserved all existing project artifacts without modifying M1.1–M1.4 source/tests, M1.5 SQL files, ADRs, decision records, or historical security audits:
  - Framework-independent Python prototype (`src/udas/` and `tests/` for M1.1–M1.4).
  - Architecture specifications, diagrams, ADRs (`ADR-001`–`ADR-021`), owner decision dossier/register, and security remediation/audit archives (`v1.1`, `v2`, `v2.1`, `v2.2`).
  - M1.5 PostgreSQL baseline schema freeze package (`docs/implementation/m1.5/schema/`, 17 SQL files, 48 tables, 47 forced-RLS tables, 18 roles, unexecuted).
- Added/updated repository governance and orientation files:
  - `README.md`
  - `AGENTS.md`
  - `docs/PROJECT_STATUS.md`
  - `docs/CHANGELOG.md`
  - `.gitignore` (expanded to exclude secrets, keys, local DBs, logs, caches, IDE/OS files).
