# UDAS Frontend Phase 2 — Visual QA, Interaction Testing & Security Audit

**Date:** 2026-12-28  
**Branch:** `fix/m1.5-schema-remediation`  
**Base commit (unchanged):** `1c7cfef6d832a938d86298ffc99d5f796fd3caac`  
**Reference image:** `docs/frontend/reference/udas-security-journal-reference.png` (`1671×941`, untouched)  
**Status:** **`PHASE 2 QA PASS`** (uncommitted; no push, tag, merge, or public deployment)

---

## 1. Dependency Security Audit (`npm audit`)

Before patching (`3` vulnerabilities: `2 high`, `1 critical`):
- **`react-router-dom@7.6.1`** (`high`, direct runtime dep, via `react-router@<=7.18.4`) → safely patched to **`7.18.8`** (`isSemVerMajor: false`).
- **`vite@6.3.5`** (`critical`, direct dev dep) → safely patched to **`6.4.6`** (`isSemVerMajor: false`).

After patching + installing pinned dev tool `playwright-core@1.52.0` (using system `/usr/bin/google-chrome`):
- **`npm audit`:** **`found 0 vulnerabilities`**.
- **`npm run build` (`tsc --noEmit && vite build`):** **Exit `0`** (`1.40s`; `dist/index.html` `0.80 kB`, CSS `15.56 kB`, JS `277.03 kB`).

---

## 2. Visual Fidelity Audit & Screenshots Captured

Captured via headless Chrome (`playwright-core@1.52.0`) against `vite preview` (`dist/`):
- `docs/frontend/qa/control-room-1671x941.png` (exact approved reference dimensions)
- `docs/frontend/qa/control-room-1440x900.png`
- `docs/frontend/qa/control-room-1280x800.png`
- `docs/frontend/qa/control-room-768x1024.png` (tablet)
- `docs/frontend/qa/control-room-390x844.png` (mobile)

Visual comparison against `udas-security-journal-reference.png` confirmed faithful match on: crimson outer desk, textured warm ivory broadsheet, 3-column layout, UDAS crest/wordmark, numbered nav, `FIG. A` exploded bearer credential anatomy, `THE UDAS` + crimson globe with animated arcs & concentric pulse rings, 4 metric cells with sparklines, lifecycle donut, `FIG. B` system topology, latest dispatches, honest infrastructure status (`OFFLINE` / `PENDING`), and `LOW` risk index.

**Visual discrepancies fixed in this pass:**
1. Enlarged and repositioned the hero hemispherical globe (`width: 82%`, `height: 315px`, `top: -18px`) and adjusted `.hero-band` (`min-height: 410px`) to better balance the lower split on `1671×941`.
2. Added a mobile media rule (`≤820px`) softening the globe (`opacity: 0.42`, `height: 240px`) so `THE UDAS` stays crisp and legible on `390×844` phones.
3. Nudged `FIG. A` layer `01 ID` leader line down `2px` (`y=52`/`55`) for cleaner clearance.

---

## 3. Playwright Interaction, Accessibility & API Boundary Results

Command exited **`0`** (all assertions passed):
- **All 8 routes & active nav states:** `PASS` (`/control-room`, `/applications`, `/credentials`, `/key-workshop`, `/policies`, `/event-ledger`, `/recovery`, `/settings`).
- **Browser refresh on nested route (`/credentials`):** `PASS`.
- **Credentials filter & disabled revoke guard:** `rows=1`, `notice=true` (`ACTION NOT AVAILABLE` displayed; no fake mutation).
- **Applications search (`"atlas"`):** `rows=1`.
- **Event ledger expandable technical detail:** `PASS`.
- **World map animation (`prefers-reduced-motion: no-preference`):** `pulseRing` active.
- **Reduced motion (`prefers-reduced-motion: reduce`):** `none` (animations stopped).
- **Keyboard focus (`Tab`):** `BUTTON` focus verified with `:focus-visible` outline.
- **Honest infrastructure & `DEMO DATA` strip:** `PASS` (PostgreSQL shown `OFFLINE` / `UNCHECKED` when backend stopped; Vault & IRA `PENDING`).
- **API calls intercepted:** `["GET http://127.0.0.1:4173/api/health/ready"]` — **zero unapproved endpoints**.
- **Page errors / unexpected console errors:** `0` / `0`.

---

## 4. Regression & Integrity Verification

- **Protected M1.1–M1.4 Python unit tests (`unittest`):** **`92/92 OK`** (`45` crypto, `19` policy, `16` lifecycle, `12` verification).
- **Protected M1.1–M1.4 SHA-256 hashes:** **`33/33 OK`**.
- **M1.5-R1 & R2 Python files:** Untouched (`27/27` pytest last verified in [Report 40](../implementation/m1.5/40_AUTHENTICATION_INTEGRATION_REPORT.md)).

---

## 5. Remaining Blockers

- Live CRUD HTTP endpoints (applications, credentials, keys, policies, event ledger, control-plane suspend/revoke) are not yet exposed by the FastAPI backend.
- HashiCorp Vault Transit (Mode A) and Independent Recovery Authority (S1–S6) remain pending M1.6 work.
- `PGR-003`, `DEC-11-01`, `DEC-13-01`, `DEC-14-01` remain pending owner approval.
- UDAS remains **NOT production-ready**, **Gate E NOT AUTHORIZED**, **23 v2.2 findings OPEN / NOT VERIFIED**.
