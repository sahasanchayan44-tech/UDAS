"""Strictly read-only PostgreSQL repository for UDAS Phase 4B `/v1/*` APIs.

- Uses ONLY existing `SELECT` grants in `docs/implementation/m1.5/schema/80_grants.sql`.
- Zero direct DML (`INSERT`/`UPDATE`/`DELETE`).
- Never selects `verifier_hash`, plaintext secrets, or canonical binary audit blobs.
- `list_events()` strictly REQUIRES the dedicated control/audit pool and fails
  closed (`ControlPoolUnavailableError`, HTTP 503) if it is not configured —
  zero fallback to the ordinary runtime login pool (P4B-GAP-01).
- List queries use deterministic keyset cursor pagination bound to
  `(tenant_id, resource, sort_key, id)` so cursors cannot be replayed across
  tenants or resources (P4B-GAP-04).
"""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from typing import Any

from .errors import ControlPoolUnavailableError, InvalidCursorError
from .pool import DatabasePool
from .tenant import tenant_transaction

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat().replace("+00:00", "Z")


def encode_cursor(tenant_id: str, resource: str, sort_value: str | int, item_id: str) -> str:
    payload = json.dumps(
        {"t": tenant_id, "r": resource, "ts": sort_value, "id": item_id},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")


def decode_cursor(
    cursor: str, *, expected_tenant_id: str, expected_resource: str, expect_int_ts: bool = False
) -> tuple[str | int, str]:
    if not cursor or len(cursor) > 512:
        raise InvalidCursorError()
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        # Reject non-canonical unpadded input or padding characters
        if "=" in cursor or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != cursor:
            raise InvalidCursorError()
        data = json.loads(raw.decode("utf-8"))
    except InvalidCursorError:
        raise
    except Exception as exc:
        raise InvalidCursorError() from exc

    if not isinstance(data, dict) or set(data.keys()) != {"t", "r", "ts", "id"}:
        raise InvalidCursorError()
    if data["t"] != expected_tenant_id or data["r"] != expected_resource:
        raise InvalidCursorError()
    item_id = data["id"]
    if not isinstance(item_id, str) or not _UUID_RE.fullmatch(item_id):
        raise InvalidCursorError()
    ts = data["ts"]
    if expect_int_ts:
        if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            raise InvalidCursorError()
    else:
        if not isinstance(ts, str) or not ts or len(ts) > 64:
            raise InvalidCursorError()
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError as exc:
            raise InvalidCursorError() from exc
    return ts, item_id


def _paginate(
    rows: list[tuple[Any, ...]],
    limit: int,
    tenant_id: str,
    resource: str,
    sort_value_fn: Any,
    id_fn: Any,
) -> tuple[list[tuple[Any, ...]], str | None]:
    has_more = len(rows) > limit
    page = rows[:limit]
    if has_more and page:
        last = page[-1]
        return page, encode_cursor(tenant_id, resource, sort_value_fn(last), id_fn(last))
    return page, None


class ReadOnlyRepository:
    """Tenant-scoped read-only queries under forced PostgreSQL RLS."""

    def __init__(self, runtime_pool: DatabasePool, control_pool: DatabasePool | None = None) -> None:
        self._runtime_pool = runtime_pool
        self._control_pool = control_pool

    def list_applications(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        if cursor is not None:
            cur_ts, cur_id = decode_cursor(
                cursor, expected_tenant_id=tenant_id, expected_resource="applications"
            )
            clauses.append("(created_at, id) < (%s::timestamptz, %s::uuid)")
            params.extend([cur_ts, cur_id])
        params.append(limit + 1)
        sql = (
            "SELECT id::text, slug, name, client_type, status, auth_epoch, created_at, updated_at "
            f"FROM udas.applications WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, id DESC LIMIT %s"
        )
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        page, next_cursor = _paginate(
            rows, limit, tenant_id, "applications", lambda r: _iso(r[6]), lambda r: r[0]
        )
        return (
            [
                {
                    "id": r[0],
                    "slug": r[1],
                    "name": r[2],
                    "client_type": r[3],
                    "status": r[4],
                    "auth_epoch": int(r[5]),
                    "created_at": _iso(r[6]),
                    "updated_at": _iso(r[7]),
                }
                for r in page
            ],
            next_cursor,
        )

    def get_application(self, tenant_id: str, application_id: str) -> dict[str, Any] | None:
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id::text, slug, name, client_type, status, auth_epoch, created_at, updated_at "
                    "FROM udas.applications WHERE tenant_id = %s::uuid AND id = %s::uuid",
                    (tenant_id, application_id),
                )
                r = cur.fetchone()
        if r is None:
            return None
        return {
            "id": r[0],
            "slug": r[1],
            "name": r[2],
            "client_type": r[3],
            "status": r[4],
            "auth_epoch": int(r[5]),
            "created_at": _iso(r[6]),
            "updated_at": _iso(r[7]),
        }

    def list_credentials(
        self,
        tenant_id: str,
        *,
        application_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if application_id is not None:
            clauses.append("application_id = %s::uuid")
            params.append(application_id)
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        if cursor is not None:
            cur_ts, cur_id = decode_cursor(
                cursor, expected_tenant_id=tenant_id, expected_resource="credentials"
            )
            clauses.append("(created_at, credential_id) < (%s::timestamptz, %s::uuid)")
            params.extend([cur_ts, cur_id])
        params.append(limit + 1)
        sql = (
            "SELECT credential_id::text, application_id::text, public_id, status, "
            "policy_version_id::text, single_use, max_uses, use_count, state_epoch, "
            "created_at, expires_at, rotation_grace_deadline_at "
            f"FROM udas.credentials WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, credential_id DESC LIMIT %s"
        )
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        page, next_cursor = _paginate(
            rows, limit, tenant_id, "credentials", lambda r: _iso(r[9]), lambda r: r[0]
        )
        return (
            [
                {
                    "credential_id": r[0],
                    "application_id": r[1],
                    "public_id": r[2],
                    "status": r[3],
                    "policy_version_id": r[4],
                    "single_use": bool(r[5]),
                    "max_uses": r[6],
                    "use_count": int(r[7]),
                    "state_epoch": int(r[8]),
                    "created_at": _iso(r[9]),
                    "expires_at": _iso(r[10]),
                    "rotation_grace_deadline_at": _iso(r[11]),
                }
                for r in page
            ],
            next_cursor,
        )

    def get_credential(self, tenant_id: str, credential_id: str) -> dict[str, Any] | None:
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT c.credential_id::text, c.application_id::text, c.public_id, c.status, "
                    "c.policy_version_id::text, c.single_use, c.max_uses, c.use_count, c.state_epoch, "
                    "c.created_at, c.expires_at, c.rotation_grace_deadline_at, "
                    "c.rotation_grace_seconds, c.credential_rotation_grace_seconds "
                    "FROM udas.credentials c "
                    "WHERE c.tenant_id = %s::uuid AND c.credential_id = %s::uuid",
                    (tenant_id, credential_id),
                )
                r = cur.fetchone()
        if r is None:
            return None
        return {
            "credential_id": r[0],
            "application_id": r[1],
            "public_id": r[2],
            "status": r[3],
            "policy_version_id": r[4],
            "single_use": bool(r[5]),
            "max_uses": r[6],
            "use_count": int(r[7]),
            "state_epoch": int(r[8]),
            "created_at": _iso(r[9]),
            "expires_at": _iso(r[10]),
            "rotation_grace_deadline_at": _iso(r[11]),
            "rotation_grace_seconds": r[12],
            "credential_rotation_grace_seconds": r[13],
        }

    def list_keys(
        self,
        tenant_id: str,
        *,
        purpose: str | None = None,
        state: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        clauses = ["kr.tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if purpose is not None:
            clauses.append("kr.purpose = %s")
            params.append(purpose)
        if state is not None:
            clauses.append("kr.state = %s")
            params.append(state)
        if cursor is not None:
            cur_ts, cur_id = decode_cursor(
                cursor, expected_tenant_id=tenant_id, expected_resource="keys"
            )
            clauses.append("(kr.created_at, kr.key_id) < (%s::timestamptz, %s::uuid)")
            params.extend([cur_ts, cur_id])
        params.append(limit + 1)
        sql = (
            "SELECT kr.key_id::text, kr.scope_id::text, ks.scope_type, ks.scope_key, "
            "kr.purpose, kr.algorithm_profile, kr.provider_ref, kr.provider_native_version, "
            "kr.state, kr.registry_epoch, kr.created_at, kr.state_changed_at "
            "FROM udas.key_registry kr "
            "JOIN udas.key_scopes ks ON ks.tenant_id = kr.tenant_id AND ks.id = kr.scope_id "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY kr.created_at DESC, kr.key_id DESC LIMIT %s"
        )
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        page, next_cursor = _paginate(
            rows, limit, tenant_id, "keys", lambda r: _iso(r[10]), lambda r: r[0]
        )
        return (
            [
                {
                    "key_id": r[0],
                    "scope_id": r[1],
                    "scope_type": r[2],
                    "scope_key": r[3],
                    "purpose": r[4],
                    "algorithm_profile": r[5],
                    "provider_ref": r[6],
                    "provider_native_version": r[7],
                    "state": r[8],
                    "registry_epoch": int(r[9]),
                    "created_at": _iso(r[10]),
                    "state_changed_at": _iso(r[11]),
                }
                for r in page
            ],
            next_cursor,
        )

    def list_policies(
        self,
        tenant_id: str,
        *,
        scope_type: str | None = None,
        status: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        clauses = ["p.tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if scope_type is not None:
            clauses.append("p.scope_type = %s")
            params.append(scope_type)
        if status is not None:
            clauses.append("p.status = %s")
            params.append(status)
        if cursor is not None:
            cur_ts, cur_id = decode_cursor(
                cursor, expected_tenant_id=tenant_id, expected_resource="policies"
            )
            clauses.append("(p.created_at, p.id) < (%s::timestamptz, %s::uuid)")
            params.extend([cur_ts, cur_id])
        params.append(limit + 1)
        sql = (
            "SELECT p.id::text, p.application_id::text, p.scope_type, p.protocol, p.name, p.status, "
            "p.created_at, p.updated_at "
            f"FROM udas.token_policies p WHERE {' AND '.join(clauses)} "
            "ORDER BY p.created_at DESC, p.id DESC LIMIT %s"
        )
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        page, next_cursor = _paginate(
            rows, limit, tenant_id, "policies", lambda r: _iso(r[6]), lambda r: r[0]
        )
        return (
            [
                {
                    "id": r[0],
                    "application_id": r[1],
                    "scope_type": r[2],
                    "protocol": r[3],
                    "name": r[4],
                    "status": r[5],
                    "created_at": _iso(r[6]),
                    "updated_at": _iso(r[7]),
                }
                for r in page
            ],
            next_cursor,
        )

    def list_events(
        self,
        tenant_id: str,
        *,
        event_type: str | None = None,
        event_class: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Read Class-A/B audit events strictly through the control/audit pool.

        Fails closed with `ControlPoolUnavailableError` (HTTP 503) if the
        dedicated control-plane pool is absent — NEVER falls back to runtime.
        """
        if self._control_pool is None:
            raise ControlPoolUnavailableError()
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if event_type is not None:
            clauses.append("event_type = %s")
            params.append(event_type)
        if event_class is not None:
            clauses.append("event_class = %s")
            params.append(event_class)
        if cursor is not None:
            cur_ms, cur_id = decode_cursor(
                cursor,
                expected_tenant_id=tenant_id,
                expected_resource="events",
                expect_int_ts=True,
            )
            clauses.append("(created_at_ms, event_id) < (%s::bigint, %s::uuid)")
            params.extend([cur_ms, cur_id])
        params.append(limit + 1)
        sql = (
            "SELECT event_id::text, event_class, event_type, actor_ref, operation_ref, "
            "target_metadata, created_at_ms, created_at "
            f"FROM udas.audit_events WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at_ms DESC, event_id DESC LIMIT %s"
        )
        with tenant_transaction(self._control_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        page, next_cursor = _paginate(
            rows, limit, tenant_id, "events", lambda r: int(r[6]), lambda r: r[0]
        )
        return (
            [
                {
                    "event_id": r[0],
                    "event_class": r[1],
                    "event_type": r[2],
                    "actor_ref": r[3],
                    "operation_ref": r[4],
                    "target_metadata": r[5],
                    "created_at_ms": int(r[6]),
                    "created_at": _iso(r[7]),
                }
                for r in page
            ],
            next_cursor,
        )

    def list_rotation_workflows(
        self,
        tenant_id: str,
        *,
        workflow_state: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if workflow_state is not None:
            clauses.append("workflow_state = %s")
            params.append(workflow_state)
        if cursor is not None:
            cur_ts, cur_id = decode_cursor(
                cursor, expected_tenant_id=tenant_id, expected_resource="rotation-workflows"
            )
            clauses.append("(created_at, rotation_id) < (%s::timestamptz, %s::uuid)")
            params.extend([cur_ts, cur_id])
        params.append(limit + 1)
        sql = (
            "SELECT rotation_id::text, application_id::text, old_credential_id::text, "
            "reserved_replacement_credential_id::text, trigger_kind, rotation_mode, "
            "workflow_state, effective_interval_seconds, effective_grace_seconds, "
            "created_at, updated_at, completed_at, aborted_at "
            f"FROM udas.rotation_workflows WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, rotation_id DESC LIMIT %s"
        )
        with tenant_transaction(self._runtime_pool, tenant_id) as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        page, next_cursor = _paginate(
            rows, limit, tenant_id, "rotation-workflows", lambda r: _iso(r[9]), lambda r: r[0]
        )
        return (
            [
                {
                    "rotation_id": r[0],
                    "application_id": r[1],
                    "old_credential_id": r[2],
                    "reserved_replacement_credential_id": r[3],
                    "trigger_kind": r[4],
                    "rotation_mode": r[5],
                    "workflow_state": r[6],
                    "effective_interval_seconds": int(r[7]),
                    "effective_grace_seconds": int(r[8]),
                    "created_at": _iso(r[9]),
                    "updated_at": _iso(r[10]),
                    "completed_at": _iso(r[11]),
                    "aborted_at": _iso(r[12]),
                }
                for r in page
            ],
            next_cursor,
        )
