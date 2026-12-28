-- UDAS M1.5 additive migration — 95 PGR-003 Option B natural credential expiry
-- Owner approval recorded: 2026-12-28 (docs/implementation/m1.5/41_PHASE_4B_OWNER_APPROVAL_ADDENDUM.md).
-- Preserves existing 00..90 baseline SQL files untouched.
--
-- Part 1 (bootstrap superuser): creates NOLOGIN caller group `udas_maintenance_grp`
--   with zero runtime/control/recovery/BYPASSRLS privileges.
-- Part 2 (`udas_migrator`):
--   - Adds 'credential.expire' to closed critical event taxonomy (all 20 existing
--     events preserved unchanged) so Class-A audit_events CHECK constraint succeeds.
--   - Grants narrow least-privilege DML to `udas_maintenance_owner` (matching
--     existing forced-RLS policies in 70_rls.sql).
--   - Grants SELECT on udas.credentials (under forced RLS) to `udas_maintenance_grp`
--     for bounded per-tenant due-row discovery by the expiry sweeper.
--   - Replaces `udas.s3_credential_expire` with an atomic Class-A audited version
--     owned by `udas_maintenance_owner`, fixed search_path, zero dynamic SQL,
--     DB-authoritative clock_timestamp(), and approved lock order (#3 -> #5).
--   - Remains NON-GATED for natural expiry (excludes rotation grace-mode rows,
--     which remain strictly gated by 'credential.rotation_grace_expire').
--
-- IRA acknowledgement is NOT claimed here; ordinary audit/outbox != IRA (DEC-15).

-- ===========================================================================
-- Part 1: Run as bootstrap superuser (idempotent)
-- ===========================================================================
DO
$$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'udas_maintenance_grp') THEN
        CREATE ROLE udas_maintenance_grp
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;
END
$$;

COMMENT ON ROLE udas_maintenance_grp IS
    'Narrow PGR-003 maintenance sweeper caller group; SELECT due credentials (RLS) and EXECUTE s3_credential_expire only.';

-- ===========================================================================
-- Part 2: Run as udas_migrator
-- ===========================================================================
SET ROLE udas_migrator;

-- 2a. Register 'credential.expire' in closed critical event taxonomy (PGR-003 Option B).
--     All 20 prior registered event types are preserved unchanged.
CREATE OR REPLACE FUNCTION udas.is_registered_critical_event_type(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog
AS
$$
SELECT value = ANY (ARRAY[
    'credential.issue',
    'credential.revoke',
    'credential.suspend',
    'credential.reactivate',
    'credential.consume',
    'credential.expire',
    'credential.rotate_issue',
    'credential.rotate_activate',
    'credential.rotation_grace_expire',
    'credential.rotation_reschedule',
    'tenant.disable',
    'tenant.reactivate',
    'application.disable',
    'application.reactivate',
    'key.activate',
    'key.rotate',
    'key.retire',
    'policy.security_change',
    'recovery.restore',
    'recovery.replay_apply',
    'recovery.reopen'
])
$$;
ALTER FUNCTION udas.is_registered_critical_event_type(text) OWNER TO udas_migrator;

-- 2b. Narrow least-privilege grants & RLS for maintenance roles.
GRANT USAGE ON SCHEMA udas TO udas_maintenance_grp;
GRANT SELECT ON udas.credentials TO udas_maintenance_grp;

DO
$$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'udas'
           AND tablename = 'credentials'
           AND policyname = 'credentials_maintenance_grp_select'
    ) THEN
        CREATE POLICY credentials_maintenance_grp_select ON udas.credentials
            FOR SELECT TO udas_maintenance_grp
            USING (tenant_id = udas.current_tenant_uuid());
    END IF;
END
$$;

GRANT EXECUTE ON FUNCTION udas.current_tenant_uuid() TO udas_maintenance_grp;
GRANT EXECUTE ON FUNCTION udas.jsonb_has_forbidden_secret_key(jsonb) TO udas_maintenance_owner;

GRANT SELECT, UPDATE ON udas.credentials TO udas_maintenance_owner;
GRANT SELECT ON udas.policy_versions, udas.audit_events TO udas_maintenance_owner;
GRANT INSERT ON
    udas.audit_events,
    udas.audit_outbox,
    udas.audit_outbox_delivery
TO udas_maintenance_owner;

-- 2c. Drop legacy 2-arg non-audited signature and install atomic Class-A audited procedure.
DROP FUNCTION IF EXISTS udas.s3_credential_expire(uuid, text);
DROP FUNCTION IF EXISTS udas.s3_credential_expire(
    uuid, uuid, uuid, bytea, bytea, bytea, text, jsonb, boolean
);

CREATE FUNCTION udas.s3_credential_expire(
    p_credential_id uuid,
    p_event_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_reason_code text DEFAULT 'expired_natural',
    p_target_metadata jsonb DEFAULT '{}'::jsonb,
    p_skip_locked boolean DEFAULT false
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_now timestamptz;
    v_expires timestamptz;
    v_grace_deadline timestamptz;
    v_status text;
    v_op_ref text;
    v_actor_ref text;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;

    IF NOT (
        pg_has_role(session_user, 'udas_maintenance_grp', 'MEMBER')
        OR pg_has_role(session_user, 'udas_control_shared_grp', 'MEMBER')
        OR pg_has_role(session_user, 'udas_control_cell_grp', 'MEMBER')
        OR pg_has_role(session_user, 'udas_recovery_grp', 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'session is not authorized for credential natural expiry' USING ERRCODE = '42501';
    END IF;

    IF p_credential_id IS NULL OR p_event_id IS NULL OR p_audit_outbox_id IS NULL
       OR p_audit_payload_canonical IS NULL OR p_audit_payload_digest IS NULL
       OR p_audit_event_digest IS NULL THEN
        RAISE EXCEPTION 'required s3_credential_expire argument is null' USING ERRCODE = '22004';
    END IF;

    IF COALESCE(p_reason_code, 'expired_natural') = 'rotation_grace_expired' THEN
        RAISE EXCEPTION 'rotation grace expiry must use gated s3_rotation_grace_expire' USING ERRCODE = '23514';
    END IF;

    -- Approved lock order #3: credentials (FOR UPDATE [SKIP LOCKED]), post-lock DB clock sample.
    IF COALESCE(p_skip_locked, false) THEN
        SELECT c.status, c.expires_at, c.rotation_grace_deadline_at
          INTO v_status, v_expires, v_grace_deadline
          FROM udas.credentials c
         WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id
         FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
    ELSE
        SELECT c.status, c.expires_at, c.rotation_grace_deadline_at
          INTO v_status, v_expires, v_grace_deadline
          FROM udas.credentials c
         WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id
         FOR UPDATE;
    END IF;

    v_now := clock_timestamp();

    IF NOT FOUND
       OR v_status NOT IN ('active', 'suspended')
       OR v_grace_deadline IS NOT NULL
       OR v_expires IS NULL
       OR v_now < v_expires THEN
        IF COALESCE(p_skip_locked, false) THEN
            RETURN NULL;
        END IF;
        RAISE EXCEPTION 'credential not eligible for natural expiry' USING ERRCODE = '23514';
    END IF;

    UPDATE udas.credentials
       SET status = 'expired',
           suspended_at = NULL,
           expired_at = v_now,
           terminal_reason_code = COALESCE(p_reason_code, 'expired_natural'),
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = p_credential_id;

    -- Approved lock order #5: atomic Class-A audit_events + audit_outbox + audit_outbox_delivery.
    v_op_ref := 'credential.expire:' || p_credential_id::text;
    v_actor_ref := 'role:' || session_user;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, p_event_id, 'A', 'credential.expire', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest,
        (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );

    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, p_event_id, p_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );

    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);

    RETURN v_now;
END;
$$;

GRANT CREATE ON SCHEMA udas TO udas_maintenance_owner;
ALTER FUNCTION udas.s3_credential_expire(
    uuid, uuid, uuid, bytea, bytea, bytea, text, jsonb, boolean
) OWNER TO udas_maintenance_owner;
REVOKE CREATE ON SCHEMA udas FROM udas_maintenance_owner;

SET ROLE udas_maintenance_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_expire(
    uuid, uuid, uuid, bytea, bytea, bytea, text, jsonb, boolean
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION udas.s3_credential_expire(
    uuid, uuid, uuid, bytea, bytea, bytea, text, jsonb, boolean
) TO udas_maintenance_grp, udas_control_shared_grp, udas_control_cell_grp;

SET ROLE udas_migrator;
