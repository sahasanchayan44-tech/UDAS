# UDAS Route-to-API Integration Matrix

All 8 routes currently live under the approved **Security Journal** broadsheet shell. Only the **PostgreSQL readiness badge** calls a real endpoint (`GET /health/ready`); all other panel rows are explicitly labelled **`DEMO DATA`**.

| Route | Data Displayed | Current Source | Existing Backend API | Missing Backend API | Permissions / Tenant Scope | Can Go Live Today? | Pending Dependencies |
|---|---|---|---|---|---|---|---|
| `/control-room` | Infra status badge (`PostgreSQL 17.12`), metrics, globe, lifecycle donut, dispatches, risk index | **Mixed:** `GET /health/ready` (live) + `DEMO DATA` | `GET /health/ready` | Summary metrics, lifecycle counts, dispatch feed | Public/ops health only today; future metrics require tenant-scoped read role | **Health badge only** | Runtime metrics/audit read APIs, Vault, IRA |
| `/applications` | App registry, search, detail card | `DEMO DATA` | None | `GET /v1/applications`, `GET /v1/applications/{id}` | Control/admin tenant-scoped read | **No** | `DEC-13-01`, `DEC-14-01`, admin HTTP API |
| `/credentials` | Credential inventory, status filter, detail, disabled suspend/revoke | `DEMO DATA` | None (`BearerAuthService` not HTTP-exposed) | `GET /v1/credentials`, `POST .../suspend`, `POST .../revoke` | Runtime vs control-plane separation (`s3_credential_*`) | **No** | Vault Transit, IRA, `DEC-13-01`, `DEC-14-01` |
| `/key-workshop` | Key IDs, purposes, scopes, versions, states, epochs | `DEMO DATA` | None | `GET /v1/keys`, key transition endpoints | Control-plane tenant-scoped | **No** | Vault Transit (M1.6), `DEC-13-01` |
| `/policies` | Rule sheets, grace fields, versions | `DEMO DATA` | None | `GET /v1/policies`, policy history API | Control-plane tenant-scoped | **No** | `DEC-11-01`, `DEC-13-01`, `DEC-14-01`, `PGR-003` |
| `/event-ledger` | Chronological audit events, expandable detail | `DEMO DATA` | None | `GET /v1/events` (read-only audit view) | Dedicated audit-read / admin role (NOT runtime login) | **No** | Outbox exporter, `DEC-13-01`, `DEC-14-01` |
| `/recovery` | S1–S6 architecture status, recovery notices | Static architecture + `DEMO DATA` | None | Recovery gate/checkpoint read APIs | Recovery/break-glass role | **No** | IRA service (M1.6), physical WAL/PITR |
| `/settings` | Env/license snapshot, backend probe trigger, pending config | **Mixed:** `GET /health/ready` (live) + read-only metadata | `GET /health/ready` | Config/org settings APIs | Admin role | **Health probe only** | `PGR-003`, `DEC-11-01`, `DEC-13-01`, `DEC-14-01` |

Every route implements visible **loading / empty / unavailable / error** boundaries without simulating backend mutations.
