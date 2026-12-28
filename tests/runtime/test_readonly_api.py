"""Live PostgreSQL 17.12 + FastAPI tests for Phase 4B hardened read-only `/v1/*` APIs.

Verifies:
- Fail-closed admin auth (`503`/`401`/`403`)
- P4B-GAP-01: `/v1/events` strictly requires `control_pool` (`503 control_pool_unavailable`)
  and NEVER queries the ordinary runtime pool when `control_pool` is absent
- P4B-GAP-02: OpenAPI security scheme, per-endpoint scopes, ErrorEnvelope responses,
  typed response models, and removal of default `HTTPValidationError`
- P4B-GAP-03: Credential detail (`200`, cross-tenant `404`, bad UUID `400`) and
  `application_id` query-filter validation & tenant isolation
- P4B-GAP-04: Stable tenant/resource-bound cursor pagination and strict filter enums
- Zero mutation methods and zero secret/verifier exposure

Uses a TEST-ONLY `AdminAuthVerifier` double (real WebAuthn browser session auth
per DEC-13-01 Option A is planned for Phase 4C).
"""

from __future__ import annotations

import os
from unittest.mock import MagicMock

from fastapi import Request
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from udas.api.admin_auth import AdminPrincipal
from udas.api.app import create_app
from udas.database.errors import InvalidCursorError
from udas.database.readonly_repository import decode_cursor, encode_cursor
from udas.runtime.config import RuntimeConfig

PG_URL = os.environ.get("UDAS_TEST_PG_URL")
CTRL_PG_URL = os.environ.get("UDAS_TEST_CTRL_PG_URL")
TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"
APP_A = "aaaa1111-1111-4111-8111-111111111111"
APP_B = "bbbb2222-2222-4222-8222-222222222222"

ALL_SCOPES = frozenset(
    {"applications:read", "credentials:read", "keys:read", "policies:read", "audit:read"}
)
RUNTIME_READ_SCOPES = frozenset(
    {"applications:read", "credentials:read", "keys:read", "policies:read"}
)


class _TestOnlyAdminVerifier:
    """TEST-ONLY header verifier for exercising `/v1/*` authorization boundaries."""

    def verify_request(self, request: Request) -> AdminPrincipal | None:
        tok = request.headers.get("X-Test-Principal")
        if tok == "alpha-admin":
            return AdminPrincipal(TENANT_A, "admin-a", "tenant_admin", ALL_SCOPES)
        if tok == "alpha-no-audit":
            return AdminPrincipal(TENANT_A, "reader-a", "reader", RUNTIME_READ_SCOPES)
        if tok == "beta-admin":
            return AdminPrincipal(TENANT_B, "admin-b", "tenant_admin", ALL_SCOPES)
        return None


def _cfg(url: str) -> RuntimeConfig:
    return RuntimeConfig(
        database_url=SecretStr(url),
        db_pool_min_size=1,
        db_pool_max_size=3,
        db_pool_timeout_seconds=3.0,
        db_connect_timeout_seconds=3,
        db_statement_timeout_ms=3000,
        db_lock_timeout_ms=1500,
        environment="test",
    )


def test_v1_fails_closed_503_when_admin_verifier_not_configured() -> None:
    app = create_app(_cfg("postgresql://u:p@127.0.0.1:1/none"))
    with TestClient(app) as client:
        for path in (
            "/v1/applications",
            "/v1/credentials",
            "/v1/keys",
            "/v1/policies",
            "/v1/events",
            "/v1/rotation-workflows",
        ):
            r = client.get(path)
            assert r.status_code == 503
            assert r.json()["error"]["code"] == "admin_auth_not_configured"


def test_v1_rejects_missing_or_invalid_auth_401() -> None:
    app = create_app(
        _cfg("postgresql://u:p@127.0.0.1:1/none"),
        admin_verifier=_TestOnlyAdminVerifier(),
    )
    with TestClient(app) as client:
        r1 = client.get("/v1/applications")
        assert r1.status_code == 401
        assert r1.json()["error"]["code"] == "unauthorized"

        r2 = client.get("/v1/events", headers={"X-Test-Principal": "bogus"})
        assert r2.status_code == 401


def test_v1_events_forbidden_without_audit_read_scope() -> None:
    app = create_app(
        _cfg("postgresql://u:p@127.0.0.1:1/none"),
        admin_verifier=_TestOnlyAdminVerifier(),
    )
    with TestClient(app) as client:
        r = client.get("/v1/events", headers={"X-Test-Principal": "alpha-no-audit"})
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "permission_denied"


def test_v1_events_fails_closed_without_querying_runtime_pool() -> None:
    """P4B-GAP-01: missing control_pool fails closed (503) with ZERO runtime DB access."""
    app = create_app(
        _cfg("postgresql://u:p@127.0.0.1:1/none"),
        control_config=None,
        admin_verifier=_TestOnlyAdminVerifier(),
    )
    runtime_spy = MagicMock(side_effect=AssertionError("runtime pool must NOT be touched for /v1/events"))
    app.state.db_pool.connection = runtime_spy  # type: ignore[method-assign]
    with TestClient(app) as client:
        r = client.get("/v1/events", headers={"X-Test-Principal": "alpha-admin"})
        assert r.status_code == 503
        assert r.json()["error"]["code"] == "control_pool_unavailable"
        assert runtime_spy.call_count == 0


def test_v1_has_no_mutation_methods() -> None:
    app = create_app(
        _cfg("postgresql://u:p@127.0.0.1:1/none"),
        admin_verifier=_TestOnlyAdminVerifier(),
    )
    for route in app.routes:
        path = getattr(route, "path", "")
        if path.startswith("/v1/"):
            methods = set(getattr(route, "methods", set()))
            assert not (methods & {"POST", "PUT", "PATCH", "DELETE"}), (
                f"Unexpected mutation on {path}: {methods}"
            )


def test_v1_filter_enum_and_cursor_validation_fail_closed() -> None:
    """P4B-GAP-04: invalid enum filters return sanitized 422; cursor checks are strict."""
    app = create_app(
        _cfg("postgresql://u:p@127.0.0.1:1/none"),
        admin_verifier=_TestOnlyAdminVerifier(),
    )
    headers_a = {"X-Test-Principal": "alpha-admin"}
    with TestClient(app) as client:
        for path in (
            "/v1/applications?status=bogus",
            "/v1/credentials?status=bogus",
            "/v1/keys?purpose=bogus",
            "/v1/keys?state=bogus",
            "/v1/policies?scope_type=bogus",
            "/v1/policies?status=bogus",
            "/v1/events?event_class=Z",
            "/v1/events?event_type=INVALID",
            "/v1/rotation-workflows?workflow_state=bogus",
        ):
            r = client.get(path, headers=headers_a)
            assert r.status_code == 422, f"{path} returned {r.status_code}"
            assert r.json()["error"]["code"] == "validation_error"

    valid_ts_cursor = encode_cursor(TENANT_A, "applications", "2026-12-28T00:00:00Z", APP_A)
    assert decode_cursor(
        valid_ts_cursor, expected_tenant_id=TENANT_A, expected_resource="applications"
    ) == ("2026-12-28T00:00:00Z", APP_A)

    # Cross-tenant replay MUST fail closed.
    with pytest.raises(InvalidCursorError):
        decode_cursor(
            valid_ts_cursor, expected_tenant_id=TENANT_B, expected_resource="applications"
        )
    # Cross-resource replay MUST fail closed.
    with pytest.raises(InvalidCursorError):
        decode_cursor(
            valid_ts_cursor, expected_tenant_id=TENANT_A, expected_resource="credentials"
        )
    # Padded or malformed cursor MUST fail closed.
    with pytest.raises(InvalidCursorError):
        decode_cursor(
            valid_ts_cursor + "=", expected_tenant_id=TENANT_A, expected_resource="applications"
        )
    with pytest.raises(InvalidCursorError):
        decode_cursor("not-valid!", expected_tenant_id=TENANT_A, expected_resource="applications")


def test_openapi_security_scopes_and_error_envelopes() -> None:
    """P4B-GAP-02: exported OpenAPI accurately reflects auth, scopes, and error envelopes."""
    app = create_app(_cfg("postgresql://u:p@127.0.0.1:1/none"))
    schema = app.openapi()
    components = schema["components"]
    assert "adminSessionCookie" in components["securitySchemes"]
    assert "ErrorEnvelope" in components["schemas"]
    assert "HTTPValidationError" not in components["schemas"]
    assert "ValidationError" not in components["schemas"]

    expected_scopes = {
        "/v1/applications": "applications:read",
        "/v1/applications/{application_id}": "applications:read",
        "/v1/credentials": "credentials:read",
        "/v1/credentials/{credential_id}": "credentials:read",
        "/v1/keys": "keys:read",
        "/v1/policies": "policies:read",
        "/v1/events": "audit:read",
        "/v1/rotation-workflows": "credentials:read",
    }
    for path, scope in expected_scopes.items():
        op = schema["paths"][path]["get"]
        assert op["security"] == [{"adminSessionCookie": [scope]}]
        for code in ("400", "401", "403", "422", "503"):
            assert code in op["responses"], f"Missing {code} on {path}"
            ref = op["responses"][code]["content"]["application/json"]["schema"]["$ref"]
            assert ref == "#/components/schemas/ErrorEnvelope"
        if "{" in path:
            assert "404" in op["responses"]
            assert (
                op["responses"]["404"]["content"]["application/json"]["schema"]["$ref"]
                == "#/components/schemas/ErrorEnvelope"
            )
        # Ensure typed 200 response schema ref exists
        ok_schema = op["responses"]["200"]["content"]["application/json"]["schema"]
        assert "$ref" in ok_schema, f"Untyped 200 response on {path}"


@pytest.mark.skipif(not PG_URL or not CTRL_PG_URL, reason="Live PG URLs not set")
def test_v1_all_8_endpoints_live_pg_isolation_and_no_secrets() -> None:
    assert PG_URL is not None and CTRL_PG_URL is not None
    app = create_app(
        _cfg(PG_URL),
        control_config=_cfg(CTRL_PG_URL),
        admin_verifier=_TestOnlyAdminVerifier(),
    )
    headers_a = {"X-Test-Principal": "alpha-admin"}
    headers_b = {"X-Test-Principal": "beta-admin"}
    with TestClient(app) as client:
        # 1. Applications list + detail + cross-tenant 404 + bad UUID 400
        r_apps = client.get("/v1/applications", headers=headers_a)
        assert r_apps.status_code == 200
        apps_body = r_apps.json()
        assert "next_cursor" in apps_body
        assert all(i["id"] != APP_B for i in apps_body["items"])
        assert client.get(f"/v1/applications/{APP_A}", headers=headers_a).status_code == 200
        assert client.get(f"/v1/applications/{APP_B}", headers=headers_a).status_code == 404
        assert client.get("/v1/applications/not-a-uuid", headers=headers_a).status_code == 400

        # 2. Credentials list + application_id filter validation & cross-tenant isolation (P4B-GAP-03)
        r_creds_bad = client.get("/v1/credentials?application_id=not-a-uuid", headers=headers_a)
        assert r_creds_bad.status_code == 400
        assert r_creds_bad.json()["error"]["code"] == "invalid_identifier"

        r_creds_foreign = client.get(f"/v1/credentials?application_id={APP_B}", headers=headers_a)
        assert r_creds_foreign.status_code == 200
        assert r_creds_foreign.json()["items"] == []
        assert r_creds_foreign.json()["count"] == 0

        r_creds = client.get(f"/v1/credentials?application_id={APP_A}", headers=headers_a)
        assert r_creds.status_code == 200
        creds_items = r_creds.json()["items"]

        # Credential detail: bad UUID 400; missing/foreign 404; valid 200 if row exists
        assert client.get("/v1/credentials/not-a-uuid", headers=headers_a).status_code == 400
        assert (
            client.get(
                "/v1/credentials/99999999-9999-4999-8999-999999999999", headers=headers_a
            ).status_code
            == 404
        )
        if creds_items:
            cid_a = creds_items[0]["credential_id"]
            r_det_a = client.get(f"/v1/credentials/{cid_a}", headers=headers_a)
            assert r_det_a.status_code == 200
            det_text = r_det_a.text.lower()
            assert "verifier_hash" not in det_text
            assert "plaintext_token" not in det_text
            assert "udas_b1_" not in det_text
            # Cross-tenant detail MUST return 404
            assert client.get(f"/v1/credentials/{cid_a}", headers=headers_b).status_code == 404

        # 3. Remaining list endpoints + secret exclusion + cursor shape
        for path in (
            "/v1/keys",
            "/v1/policies",
            "/v1/events",
            "/v1/rotation-workflows",
        ):
            r = client.get(path, headers=headers_a)
            assert r.status_code == 200, f"{path} failed: {r.text}"
            assert "next_cursor" in r.json()
            text = r.text.lower()
            assert "verifier_hash" not in text
            assert "plaintext_token" not in text
            assert "udas_b1_" not in text

        # 4. Cross-tenant cursor replay rejected with 400 invalid_cursor
        bad_tenant_cursor = encode_cursor(TENANT_B, "applications", "2026-12-28T00:00:00Z", APP_B)
        r_cur = client.get(f"/v1/applications?cursor={bad_tenant_cursor}", headers=headers_a)
        assert r_cur.status_code == 400
        assert r_cur.json()["error"]["code"] == "invalid_cursor"

        # 5. Live pagination step on /v1/events (limit=1) if >= 2 events exist
        r_ev1 = client.get("/v1/events?limit=1", headers=headers_a)
        assert r_ev1.status_code == 200
        ev1_body = r_ev1.json()
        if ev1_body["next_cursor"] is not None:
            r_ev2 = client.get(
                f"/v1/events?limit=1&cursor={ev1_body['next_cursor']}", headers=headers_a
            )
            assert r_ev2.status_code == 200
            ev2_body = r_ev2.json()
            assert ev2_body["count"] == 1
            assert ev2_body["items"][0]["event_id"] != ev1_body["items"][0]["event_id"]

        # 6. Cross-tenant isolation on /v1/applications for Tenant B
        r_b = client.get(f"/v1/applications/{APP_A}", headers=headers_b)
        assert r_b.status_code == 404

        # 7. Pagination limit validation (>200 rejected with sanitized 422)
        r_lim = client.get("/v1/applications?limit=500", headers=headers_a)
        assert r_lim.status_code == 422
        assert r_lim.json()["error"]["code"] == "validation_error"
