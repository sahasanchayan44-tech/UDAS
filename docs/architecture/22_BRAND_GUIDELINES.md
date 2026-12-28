# 22 — Brand Guidelines & Design System

This specification defines the **proposed** UDAS visual system for the Public Website (and contrasts it with the high-clarity Console tokens).

---

## 1. Color Tokens (Proposed — Subject to Contrast Validation)

| Token | Hex | Role | Accessibility Note |
|---|---|---|---|
| `--udas-purple` | `#32164F` | Primary dark surface / hero background | High contrast with `#F2F0ED`, `#B4F51C`, `#FFD21F`. |
| `--udas-pink` | `#FF3DBB` | Accent card / CTA highlight | Use `#000000` text on `#FF3DBB` (avoid white text on pink for AA compliance). |
| `--udas-lime` | `#B4F51C` | Technical highlight / entropy badge | Always pair with `#000000` text/borders. |
| `--udas-orange` | `#FF9A00` | Warning / protocol badge | Pair with `#000000` text. |
| `--udas-yellow` | `#FFD21F` | Secondary card surface | Pair with `#000000` text. |
| `--udas-paper` | `#F2F0ED` | Warm white page background | Pair with `#000000` or `#32164F` text. |
| `--udas-ink` | `#000000` | Borders, offset shadows, primary ink | `2px–3px` solid outlines; `6px 6px 0 #000000` shadows. |

## 2. Typography System
- **Display:** `Anton` or `Archivo Black` (uppercase/tight tracking `-0.02em`, line-height `0.95`).
- **Body / UI:** `Inter` or `Geist` (16px base, line-height `1.5`).
- **Code / Tokens:** `JetBrains Mono` (tabular numerals for entropy & timestamps).

## 3. Spacing, Layout & Animation Principles
- **Spacing Scale:** 4px base unit (`4, 8, 12, 16, 24, 32, 48, 64, 96`).
- **Responsive:** Tilted cards (`rotate(-2deg)` / `rotate(1.5deg)`) flatten to `0deg` on mobile (`< 768px`) to prevent horizontal overflow.
- **Animation:** Snappy spring/stepped transitions (`150ms cubic-bezier(0.2, 0.8, 0.2, 1)`); respect `prefers-reduced-motion: reduce` by disabling card tilts/bounces.
- **Mascot Direction:** Original vector character with 4 core poses (*Inspecting*, *Guarding*, *Rotating Keys*, *Alert*). Never copy third-party mascots or generic padlocks.
