-- UDAS M1.5 additive migration — 96 DEC-15 audit outbox exporter quarantine boundary
-- Preserves existing 00..95 SQL files untouched.
--
-- Part 1 (bootstrap superuser): creates dedicated NOLOGIN SECURITY DEFINER owner
--   `udas_exporter_ops_owner` with zero runtime/control/recovery/BYPASSRLS privileges.
-- Part 2 (`udas_migrator`):
--   - Grants narrow least-privilege privileges + forced-RLS policies to
--     `udas_exporter_ops_owner` strictly for atomic poison-message quarantine
--     (`audit_outbox_delivery` UPDATE + `audit_quarantine` INSERT).
--   - Installs `udas.exporter_quarantine_outbox(...)` owned by `udas_exporter_ops_owner`
--     (fixed search_path = pg_catalog, udas; zero dynamic SQL; PUBLIC revoked;
--     EXECUTE granted ONLY to `udas_exporter_grp`).
--   - `audit_events` and `audit_outbox` remain strictly immutable.
--   - Zero access to credentials, key_registry, applications, policies, or udas_system.
--   - Ordinary audit/outbox export is DISTINCT from IRA (DEC-15).

-- ===========================================================================
-- Part 1: Run as bootstrap superuser (idempotent)
-- ===========================================================================
DO
$$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'udas_exporter_ops_owner') THEN
        CREATE ROLE udas_exporter_ops_owner
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;
    GRANT udas_exporter_ops_owner TO udas_migrator WITH INHERIT FALSE, SET TRUE;
END
$$;

COMMENT ON ROLE udas_exporter_ops_owner IS
    'Dedicated NOLOGIN owner for narrow DEC-15 poison-message quarantine procedure; no credential/key/app access.';

-- ===========================================================================
-- Part 2: Run as udas_migrator
-- ===========================================================================
SET ROLE udas_migrator;

GRANT USAGE ON SCHEMA udas TO udas_exporter_ops_owner;
GRANT EXECUTE ON FUNCTION udas.current_tenant_uuid() TO udas_exporter_ops_owner;

GRANT SELECT ON udas.audit_outbox, udas.audit_outbox_delivery TO udas_exporter_ops_owner;
GRANT UPDATE ON udas.audit_outbox_delivery TO udas_exporter_ops_owner;
GRANT INSERT ON udas.audit_quarantine TO udas_exporter_ops_owner;

DO
$$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'udas' AND tablename = 'audit_outbox'
           AND policyname = 'audit_outbox_exporter_ops_select'
    ) THEN
        CREATE POLICY audit_outbox_exporter_ops_select ON udas.audit_outbox
            FOR SELECT TO udas_exporter_ops_owner
            USING (tenant_id = udas.current_tenant_uuid());
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'udas' AND tablename = 'audit_outbox_delivery'
           AND policyname = 'audit_outbox_delivery_exporter_ops_select'
    ) THEN
        CREATE POLICY audit_outbox_delivery_exporter_ops_select ON udas.audit_outbox_delivery
            FOR SELECT TO udas_exporter_ops_owner
            USING (tenant_id = udas.current_tenant_uuid());
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'udas' AND tablename = 'audit_outbox_delivery'
           AND policyname = 'audit_outbox_delivery_exporter_ops_update'
    ) THEN
        CREATE POLICY audit_outbox_delivery_exporter_ops_update ON udas.audit_outbox_delivery
            FOR UPDATE TO udas_exporter_ops_owner
            USING (tenant_id = udas.current_tenant_uuid())
            WITH CHECK (tenant_id = udas.current_tenant_uuid());
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_policies
         WHERE schemaname = 'udas' AND tablename = 'audit_quarantine'
           AND policyname = 'audit_quarantine_exporter_ops_insert'
    ) THEN
        CREATE POLICY audit_quarantine_exporter_ops_insert ON udas.audit_quarantine
            FOR INSERT TO udas_exporter_ops_owner
            WITH CHECK (tenant_id = udas.current_tenant_uuid());
    END IF;
END
$$;

DROP FUNCTION IF EXISTS udas.exporter_quarantine_outbox(uuid, uuid, text, text, text, text);

CREATE FUNCTION udas.exporter_quarantine_outbox(
    p_outbox_id uuid,
    p_quarantine_id uuid,
    p_lease_owner text,
    p_reason_code text,
    p_evidence_ref text,
    p_error_category text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_state text;
    v_owner text;
    v_now timestamptz;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;

    IF NOT pg_has_role(session_user, 'udas_exporter_grp', 'MEMBER') THEN
        RAISE EXCEPTION 'session is not authorized for outbox quarantine' USING ERRCODE = '42501';
    END IF;

    IF p_outbox_id IS NULL OR p_quarantine_id IS NULL OR p_lease_owner IS NULL
       OR p_reason_code IS NULL OR p_evidence_ref IS NULL OR p_error_category IS NULL THEN
        RAISE EXCEPTION 'required exporter_quarantine_outbox argument is null' USING ERRCODE = '22004';
    END IF;

    SELECT d.delivery_state, d.lease_owner
      INTO v_state, v_owner
      FROM udas.audit_outbox_delivery d
     WHERE d.tenant_id = v_tenant AND d.outbox_id = p_outbox_id
     FOR UPDATE;

    IF NOT FOUND OR v_state <> 'leased' OR v_owner IS DISTINCT FROM p_lease_owner THEN
        RAISE EXCEPTION 'outbox item is not leased by caller' USING ERRCODE = '23514';
    END IF;

    v_now := clock_timestamp();

    UPDATE udas.audit_outbox_delivery
       SET delivery_state = 'quarantined',
           lease_owner = NULL,
           lease_until = NULL,
           next_attempt_at = NULL,
           last_error_category = p_error_category,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND outbox_id = p_outbox_id;

    INSERT INTO udas.audit_quarantine (
        tenant_id, id, outbox_id, reason_code, evidence_ref,
        remediation_status, quarantined_at, updated_at
    ) VALUES (
        v_tenant, p_quarantine_id, p_outbox_id, p_reason_code, p_evidence_ref,
        'open', v_now, v_now
    );
END;
$$;

GRANT CREATE ON SCHEMA udas TO udas_exporter_ops_owner;
ALTER FUNCTION udas.exporter_quarantine_outbox(
    uuid, uuid, text, text, text, text
) OWNER TO udas_exporter_ops_owner;
REVOKE CREATE ON SCHEMA udas FROM udas_exporter_ops_owner;

SET ROLE udas_exporter_ops_owner;
REVOKE ALL ON FUNCTION udas.exporter_quarantine_outbox(
    uuid, uuid, text, text, text, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION udas.exporter_quarantine_outbox(
    uuid, uuid, text, text, text, text
) TO udas_exporter_grp;

SET ROLE udas_migrator;
