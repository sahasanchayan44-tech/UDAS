-- UDAS M1.5 PostgreSQL baseline schema freeze — 00 bootstrap roles
-- Execute as a cluster/bootstrap superuser on a fresh database before 10_*.sql.
-- Login roles and credentials are deployment inputs and are NOT created here.
-- Every capability/login role must be NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS.

DO
$$
DECLARE
    role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'udas_migrator',
        'udas_runtime_shared_grp',
        'udas_runtime_cell_grp',
        'udas_control_shared_grp',
        'udas_control_cell_grp',
        'udas_system_runtime_grp',
        'udas_recovery_grp',
        'udas_exporter_grp',
        'udas_limiter_grp',
        'udas_breakglass_grp',
        'udas_auth_resolver_owner',
        'udas_runtime_ops_owner',
        'udas_control_ops_owner',
        'udas_system_ops_owner',
        'udas_recovery_ops_owner',
        'udas_limiter_owner',
        'udas_gate_ops_owner',
        'udas_maintenance_owner'
    ]
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format(
                'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT',
                role_name
            );
        END IF;
    END LOOP;
    EXECUTE format('GRANT CREATE ON DATABASE %I TO udas_migrator', current_database());
    -- Allow udas_migrator (NOLOGIN migration owner) to assign ownership of
    -- reviewed SECURITY DEFINER functions to their dedicated NOLOGIN owner roles.
    -- INHERIT FALSE prevents implicit privilege inheritance; runtime/control roles
    -- receive NONE of these memberships.
    FOREACH role_name IN ARRAY ARRAY[
        'udas_auth_resolver_owner',
        'udas_runtime_ops_owner',
        'udas_control_ops_owner',
        'udas_system_ops_owner',
        'udas_recovery_ops_owner',
        'udas_limiter_owner',
        'udas_gate_ops_owner',
        'udas_maintenance_owner'
    ]
    LOOP
        EXECUTE format('GRANT %I TO udas_migrator WITH INHERIT FALSE, SET TRUE', role_name);
    END LOOP;
END
$$;

COMMENT ON ROLE udas_migrator IS
    'NOLOGIN schema/object owner. Deployment login member performs reviewed migrations only.';
COMMENT ON ROLE udas_runtime_shared_grp IS
    'Shared-profile runtime capability group; no ownership, DDL, BYPASSRLS, or direct protected-table mutation.';
COMMENT ON ROLE udas_runtime_cell_grp IS
    'Isolated-cell runtime capability group; deployment grants database CONNECT only inside its cell database.';
COMMENT ON ROLE udas_control_shared_grp IS
    'Shared-profile tenant control-plane capability group; no direct protected-table mutation.';
COMMENT ON ROLE udas_control_cell_grp IS
    'Isolated-cell tenant control capability group; deployment grants database CONNECT only inside its cell database.';
COMMENT ON ROLE udas_system_runtime_grp IS
    'System platform/global-key control capability group; no tenant table access.';
COMMENT ON ROLE udas_recovery_grp IS
    'Recovery/maintenanceSQL capability group; disabled from normal runtime traffic.';
COMMENT ON ROLE udas_exporter_grp IS
    'Audit/outbox export group limited to immutable audit/outbox read and mutable delivery metadata.';
COMMENT ON ROLE udas_limiter_grp IS
    'Dedicated DEC-11 limiter group; execute allowlisted limiter function only.';
COMMENT ON ROLE udas_gate_ops_owner IS
    'Dedicated NOLOGIN owner for reviewed tenant gate-phase SECURITY DEFINER functions; no direct table grants to callers.';
COMMENT ON ROLE udas_breakglass_grp IS
    'Sealed break-glass capability group; no standing object grants in baseline.';
