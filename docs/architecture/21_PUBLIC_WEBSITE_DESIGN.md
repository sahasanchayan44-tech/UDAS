# 21 — Public Website Design Architecture (Future Phase)

The **UDAS Public Website** communicates genuine cryptographic engineering with an expressive, developer-first pop-art/brutalist visual identity. It is **completely separate** from the [Developer Console](20_DEVELOPER_CONSOLE.md).

---

## 1. Visual Pillars (Original UDAS Identity)
1. **Oversized Expressive Typography:** Heavy condensed display headlines (`Anton` or `Archivo Black`), tight line-height (`0.92–1.0`), paired with `Inter`/`Geist` body copy and `JetBrains Mono` for token formats, entropy math, and API snippets.
2. **Original UDAS Mascot:** An original illustrated character system (e.g., **"Keystone" / "Vex" the Cryptographic Chameleon or Sentinel Hound**—distinct from any third-party brand, avoiding generic robot-and-padlock clichés) with multiple poses interacting with headlines and code cards.
3. **Tilted Colorful Cards:** Neo-brutalist cards with `2–3px` solid `#000000` borders, hard offset black shadows (`6px 6px 0px #000000`), slight rotations (`-2deg` to `+2deg`), and overlapping asymmetric compositions.

## 2. Information Architecture (9 Sections)
1. **Homepage:** Oversized hero ("AUTH YOU ACTUALLY OWN"), live interactive entropy formula visual ($H = L \times \log_2 N$), protocol cards, self-hosted Docker callout.
2. **Platform:** Control Plane vs. Data Plane, PostgreSQL RLS, KMS isolation.
3. **Authentication Protocols:** Bearer (M1), TOTP, HOTP, Challenge-Response roadmap.
4. **Developer Resources:** SDKs (Python, TS, Java), OpenAPI specs, architecture ADRs.
5. **Documentation:** Guides, threat model transparency, deployment runbooks.
6. **Security:** Cryptographic standards, constant-time guarantees, responsible disclosure.
7. **Self-Hosted Deployment:** Docker Compose quickstart, KMS/HSM options.
8. **Pricing / Licensing:** Open-source / self-hosted licensing model (TBD).
9. **Sign-In & Onboarding:** Links to self-hosted Console docs or managed onboarding if ever offered.

## 3. Homepage Wireframe
```text
+-----------------------------------------------------------------------+
| [UDAS*]   Platform  Protocols  Security  Docs  Self-Host   [Get Docs] |
+-----------------------------------------------------------------------+
|                                                                       |
|   UNIVERSAL DYNAMIC                     +--------------------------+  |
|   AUTHENTICATION                        | [Tilted Card: #B4F51C]   |  |
|   YOU ACTUALLY OWN.                     | udas_b1_9xK2..._4fH8zC3y |  |
|                                         | >= 128-bit CSPRNG        |  |
|   [Self-Host with Docker] [Read ADRs]   +--------------------------+  |
+-----------------------------------------------------------------------+
|  [Card #FF3DBB -1.5deg]    [Card #FFD21F +1.5deg]   [Card #FF9A00]   |
|  BEARER ENGINE (M1)        POSTGRESQL + RLS         KMS ISOLATED      |
+-----------------------------------------------------------------------+
```
*(No frontend code is implemented in this blueprint.)*
