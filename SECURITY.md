# Security Policy

> **Status Warning:** UDAS (Universal Dynamic Authentication System) is **under active development** and is **NOT production-ready**. Do **not** deploy or rely on the current prototype for production authentication, sensitive data, or regulated systems.

## Current Assurance Scope

- Only milestones **M1.1–M1.4** are implemented within their documented in-memory prototype scope.
- **M1.5** has a PostgreSQL `17.12` validated schema layer (`54/112` unique `doc 28` cases passed, logical `pg_dump`/`pg_restore` drill passed), but overall M1.5 acceptance, FastAPI/runtime/exporter/scheduler implementation, physical WAL/PITR, and owner-specific numeric configuration remain pending.
- **M1.6** (HashiCorp Vault Transit Mode A and Independent Recovery Authority) is **not implemented**.
- **23 historical security findings** in `docs/security-remediation/v2.2/01_CONSOLIDATED_FINDINGS_REGISTER.md` remain **OPEN / NOT VERIFIED**.
- **Gate E** is **NOT AUTHORIZED**.

## Reporting a Vulnerability

If you discover a potential security vulnerability in UDAS:

1. **Do not open a public GitHub issue** containing exploit details, proof-of-concept payloads, or sensitive data.
2. Report the issue privately using **GitHub's private vulnerability reporting** feature (`Security` → `Report a vulnerability` on this repository, if enabled).
3. Include in your report:
   - Affected file(s), function(s), SQL object(s), or documentation reference.
   - Impact assessment and threat scenario.
   - Minimal reproduction steps using synthetic/non-production data only.
   - Never submit live credentials, bearer tokens, HMAC keys, or private keys.

## Responsible Disclosure Expectations

- Allow reasonable time for triage, verification, and remediation before public disclosure.
- Do not access, modify, or exfiltrate data you do not own.
- Because UDAS is currently a pre-production prototype with no deployed service, there is no SLA or bug bounty program.
