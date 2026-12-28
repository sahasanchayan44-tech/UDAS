# UDAS — Website Architecture

## 1. Stack Selection

- **Framework:** React `19.1.0` + TypeScript `5.8.3`
- **Build tool:** Vite `6.3.5` + `@vitejs/plugin-react` `4.4.1`
- **Routing:** `react-router-dom` `7.6.1`
- **Icons:** `lucide-react` `0.511.0`
- **Visualizations:** Lightweight hand-authored inline SVGs (zero heavy charting, mapping, or UI-kit dependencies).

All dependencies are pinned in `frontend/package.json` and installed locally under `frontend/node_modules/` (ignored by `.gitignore`).

---

## 2. Directory Layout

```
frontend/
├── index.html
├── package.json
├── tsconfig.json
├── vite.config.ts
└── src/
    ├── main.tsx
    ├── App.tsx
    ├── vite-env.d.ts
    ├── styles/
    │   ├── tokens.css
    │   └── journal.css
    ├── data/
    │   ├── types.ts       # Shared TypeScript interfaces
    │   ├── api.ts         # Real FastAPI `/health/ready` probe only
    │   └── demoData.ts    # Clearly labelled demonstration records
    ├── components/
    │   ├── JournalShell.tsx
    │   ├── WorldMapGlobe.tsx
    │   ├── CredentialAnatomy.tsx
    │   ├── LifecycleDonut.tsx
    │   ├── SystemTopology.tsx
    │   └── Sparklines.tsx
    └── pages/
        ├── ControlRoomPage.tsx
        ├── ApplicationsPage.tsx
        ├── CredentialsPage.tsx
        ├── KeyWorkshopPage.tsx
        ├── PoliciesPage.tsx
        ├── EventLedgerPage.tsx
        ├── RecoveryPage.tsx
        └── SettingsPage.tsx
```

---

## 3. Data Separation & Security Rules

1. **Live API data (`src/data/api.ts`):** Probes **only** the real M1.5-R1 FastAPI `GET /health/ready` endpoint (proxied via `/api` in dev or configured via `VITE_API_BASE_URL`). Falls back honestly to `UNCHECKED` / `OFFLINE` — never fabricates `ONLINE`.
2. **Demonstration data (`src/data/demoData.ts`):** Fictional UI inspection records, visibly marked by the persistent dark `DEMO DATA` strip across all 8 routes.
3. **Never exposed:** DSNs, passwords, bearer secrets, HMAC material, Vault tokens, or raw SQL errors.
4. **No fake security mutations:** Destructive controls (`Suspend`, `Revoke`) display an explicit `ACTION NOT AVAILABLE` notice until control-plane HTTP APIs are wired.
