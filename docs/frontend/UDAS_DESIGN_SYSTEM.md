# UDAS — The Security Journal Design System

**Reference image:** `docs/frontend/reference/udas-security-journal-reference.png` (preserved untouched, `1671×941`, `396K`)  
**Implementation:** `frontend/src/styles/tokens.css`, `frontend/src/styles/journal.css`

---

## 1. Color Tokens

| Token | Value | Usage |
|---|---|---|
| `--crimson-desk` | `#a4161a` | Outer full-bleed background framing the editorial broadsheet |
| `--crimson-deep` | `#820e12` | Outer radial vignette shadow |
| `--signal-red` | `#d31d21` | Active nav block, masthead accents, metric badges, revoked pills, globe body |
| `--ivory-paper` | `#f3ede0` | Primary broadsheet canvas with subtle paper grain |
| `--ivory-bright` | `#f8f4ea` | Inset editorial tables, metric cells, and status cards |
| `--ivory-shade` | `#e8e0cf` | Table headers and subtle panel tint |
| `--ink-black` | `#141414` | Primary borders, display typography, dividers |
| `--ink-muted` | `#5a554c` | Secondary technical labels and metadata |
| `--verified-green` | `#2c7a3f` | Positive deltas & `OK` / `ONLINE` / `ACTIVE` status pills |
| `--safety-yellow` | `#d9a01b` | `PLAN` / `SUSPENDED` / `VERIFY_ONLY` notices |
| `--electric-blue` | `#1f5fd1` | `UPDATE` badge and keyboard `:focus-visible` outlines |

---

## 2. Typography Scale

- **Display condensed (`--font-display`):** `Anton`, `Impact`, `Arial Narrow` — oversized `THE UDAS`, section headers, metric numerals, `LOW` risk word, footer route title.
- **Editorial serif (`--font-serif`):** `Playfair Display`, `Georgia` — `Authentication Infrastructure Active.`, page titles, journal masthead, infrastructure card names.
- **Technical monospace (`--font-mono`):** `IBM Plex Mono`, monospace — numbered nav items, badges, timestamps, key/credential references, technical captions.
- **Body sans (`--font-sans`):** `Inter`, system-ui — compact supporting descriptions.

---

## 3. Structural Grid & Motion

- **Desktop (≥1181px):** 3-column broadsheet `214px | minmax(0, 1fr) | 292px` framed by `1.5px solid #141414`.
- **Tablet (821–1180px):** 2-column grid with right dispatch column reflowing beneath.
- **Mobile (≤820px):** Single-column stacked editorial flow; 2-column nav grid and 2×2 metric strip.
- **Motion:** Subtle globe heartbeat rings and dashed arc flow (`WorldMapGlobe.tsx`), fully disabled under `@media (prefers-reduced-motion: reduce)`.
