# UDAS Licensing Policy

**Status:** Owner-selected proprietary source-available policy (draft contract under [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md) is **`DRAFT — SUBJECT TO LEGAL REVIEW`**).

---

## 1. Core Licensing Model

UDAS is published as **proprietary, source-available** software. It is **not** open-source software and is **not** licensed under Apache 2.0 or any OSI-approved license.

| Right / Term | Policy |
|---|---|
| Source inspection | Permitted via the public repository |
| Fee model | **One-time commercial license fee** per legal organization |
| Duration | **Perpetual** usage rights after payment in full |
| Recurring subscription | **None** required under the standard license |
| Internal commercial use | Permitted **with paid organizational license** |
| Internal non-commercial use | Permitted **with paid organizational license** |
| Internal source modification | Permitted **for licensed organizations only** |
| Redistribution / resale / sublicensing | **Prohibited** without prior written authorization |
| Third-party provision (SaaS / hosted / managed) | **Prohibited** without separate written authorization |
| Affiliates and subsidiaries | **Not automatically included** (separate license or explicit addendum required) |

---

## 2. Third-Party Dependency Status

- The protected Python core (`src/udas/`) and test suite (`tests/`) currently use **100% Python standard library** imports with zero bundled third-party dependencies.
- External tools or runtimes referenced in documentation (e.g., PostgreSQL, Podman, HashiCorp Vault, Redis, Gitleaks) remain governed by their respective licenses. UDAS does not claim ownership over or relicense third-party software.

---

## 3. Requesting a Commercial License

Organizations wishing to obtain a commercial license or execute a customized agreement should contact the repository owner via GitHub (**https://github.com/sahasanchayan44-tech/udas**). *(Formal licensing contact email and executed agreement schedule are pending legal review.)*

---

## 4. Contributions

External contributions are **not** automatically accepted under an open-source license. Contributors must review [CONTRIBUTING.md](../../CONTRIBUTING.md) before submitting pull requests and must not submit third-party code with incompatible license obligations.
