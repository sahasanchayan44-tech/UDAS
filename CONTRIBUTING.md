# Contributing to UDAS

Thank you for your interest in UDAS (Universal Dynamic Authentication System).

> **Important:** UDAS is **NOT production-ready**. Review [AGENTS.md](AGENTS.md), [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md), and [SECURITY.md](SECURITY.md) before opening a pull request.

## Project Scope and Architecture

- **Framework-independent core (`src/udas/`):** Pure Python standard-library packages (`crypto`, `policy`, `lifecycle`, `verification`). Do **not** add FastAPI, SQLAlchemy, Vault SDK, Redis, or web-framework dependencies to `src/udas/` without explicit owner authorization.
- **Protected baseline:** M1.1–M1.4 source (`src/udas/**/*.py`) and tests (`tests/**/*.py`) must not be modified without explicit owner authorization.
- **PostgreSQL schema (`docs/implementation/m1.5/schema/`):** 18 SQL files enforcing forced RLS, composite tenant-qualified FKs, least-privilege roles, fixed `search_path`, and the approved global lock order (`application_auth_state` → `key_registry` → `credentials` → `operation_bindings`/idempotency → audit/outbox/counters).

## Development Setup and Testing

No third-party Python packages are currently required for M1.1–M1.4 (there is no `pyproject.toml` or `requirements.txt` yet).

Run the M1.1–M1.4 regression suite:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Run Python bytecode compilation checks:

```bash
python3 -m compileall -q src/udas tests
```

SQL files under `docs/implementation/m1.5/schema/` are not executed by these commands.

## Code Quality and Security Rules

- **No raw secrets:** Never commit, persist, log, or embed plaintext bearer secrets, raw HMAC key material, API keys, `.env` files, private keys, or real database credentials.
- **Cryptographic and contract changes:** Any change to token grammar, `bearer-verifier v1`, `KeyProvider`, lock ordering, or S1–S6 gate protocols requires explicit owner approval, a versioned contract, and dedicated tests.
- **Fail closed:** Never introduce local cryptographic fallbacks, nullable/global tenant fallbacks, or implicit key-scope defaults.
- **Honest reporting:** Report only commands and tests actually executed. Mark unexecuted checks as `NOT EXECUTED` or `BLOCKED` with exact reasons. Never claim production readiness or mark security findings `VERIFIED` / `ACCEPTED_RISK` without owner approval and evidence.
- **Governance:** Do not change ADR statuses, historical audit records, or Gate E status without explicit owner approval.

## Pull Request Expectations

1. Keep changes focused and minimal; avoid unrelated refactoring.
2. Include exact test commands executed and their outputs (redacted of any sensitive data).
3. Update relevant documentation when behavior or status changes.
4. Confirm no protected M1.1–M1.4 files were modified unintentionally.
5. **Licensing:** UDAS is **proprietary, source-available software** (see [LICENSE](LICENSE) and [docs/legal/LICENSE_POLICY.md](docs/legal/LICENSE_POLICY.md)) — it is **not** Apache 2.0 or open source. Do not submit pull requests containing third-party code with incompatible licenses. Any accepted contribution requires explicit rights-holder authorization and written licensing/assignment terms.
