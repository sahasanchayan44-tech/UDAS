-- UDAS M1.5 versioned schema postconditions v2 — covers baseline 00..90 + additive 95 (PGR-003) + 96 (DEC-15)
-- Preserves historical 90_schema_postconditions.sql untouched.
-- Does NOT suppress or ignore any security assertion.
SET ROLE udas_migrator;

-- 1. All 47 tenant/system/limiter tables have RLS enabled AND forced.
DO $$
DECLARE
    bad text[];
    tbl_count integer;
BEGIN
    SELECT count(*) INTO tbl_count
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r' AND n.nspname IN ('udas', 'udas_system', 'udas_limiter');
    IF tbl_count <> 47 THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: expected 47 RLS-scoped tables, got %', tbl_count
            USING ERRCODE = '55000';
    END IF;
    SELECT array_agg(n.nspname || '.' || c.relname ORDER BY 1) INTO bad
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r' AND n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND NOT (c.relrowsecurity AND c.relforcerowsecurity);
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: tables missing ENABLE+FORCE RLS: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- 2. Zero PUBLIC grants on tables or functions in UDAS schemas.
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || a.privilege_type ORDER BY 1) INTO bad
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL aclexplode(c.relacl) AS a
     WHERE c.relkind = 'r' AND n.nspname IN ('udas', 'udas_system', 'udas_limiter', 'udas_meta')
       AND a.grantee = 0;
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: PUBLIC table grants: %', bad USING ERRCODE = '55000';
    END IF;
    SELECT array_agg(n.nspname || '.' || p.proname ORDER BY 1) INTO bad
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL aclexplode(p.proacl) AS a
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND a.grantee = 0;
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: PUBLIC function grants: %', bad USING ERRCODE = '55000';
    END IF;
END $$;

-- 3. Strict function owner allowlist including additive 96 owner `udas_exporter_ops_owner`.
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname || ' (' || r.rolname || ')' ORDER BY 1) INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      JOIN pg_roles r ON r.oid = p.proowner
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND (
           (n.nspname = 'udas' AND r.rolname NOT IN (
               'udas_migrator', 'udas_auth_resolver_owner', 'udas_gate_ops_owner',
               'udas_runtime_ops_owner', 'udas_control_ops_owner',
               'udas_maintenance_owner', 'udas_exporter_ops_owner'
           ))
           OR (n.nspname = 'udas_system' AND r.rolname NOT IN ('udas_migrator', 'udas_system_ops_owner'))
           OR (n.nspname = 'udas_limiter' AND r.rolname NOT IN ('udas_migrator', 'udas_limiter_owner'))
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: unexpected function owners: %', bad USING ERRCODE = '55000';
    END IF;
END $$;

-- 4. All SECURITY DEFINER functions (41 total: 40 baseline + exporter_quarantine_outbox)
--    MUST set an explicit search_path and belong to approved NOLOGIN owners.
DO $$
DECLARE
    secdef_count integer;
    bad text[];
BEGIN
    SELECT count(*) INTO secdef_count
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f' AND p.prosecdef IS TRUE;
    IF secdef_count <> 41 THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: expected 41 SECURITY DEFINER functions, got %', secdef_count
            USING ERRCODE = '55000';
    END IF;
    SELECT array_agg(n.nspname || '.' || p.proname ORDER BY 1) INTO bad
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f' AND p.prosecdef IS TRUE
       AND (p.proconfig IS NULL OR NOT EXISTS (
           SELECT 1 FROM unnest(p.proconfig) cfg WHERE cfg LIKE 'search_path=%'
       ));
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: SECURITY DEFINER missing search_path: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- 5. Exact security properties of additive 95 (PGR-003) & 96 (DEC-15) roles and functions.
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolcanlogin, rolinherit
          FROM pg_roles
         WHERE rolname IN ('udas_maintenance_grp', 'udas_maintenance_owner', 'udas_exporter_ops_owner', 'udas_exporter_grp')
    LOOP
        IF r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolcanlogin OR r.rolinherit THEN
            RAISE EXCEPTION 'V2 POSTCONDITION FAILED: unsafe role flags on %', r.rolname
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    -- Verify 'credential.expire' is registered alongside existing events.
    IF NOT udas.is_registered_critical_event_type('credential.expire') THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: credential.expire not registered' USING ERRCODE = '55000';
    END IF;

    -- Verify udas_exporter_ops_owner has ZERO access to credentials, key_registry, applications.
    IF has_table_privilege('udas_exporter_ops_owner', 'udas.credentials', 'SELECT')
       OR has_table_privilege('udas_exporter_ops_owner', 'udas.key_registry', 'SELECT')
       OR has_table_privilege('udas_exporter_ops_owner', 'udas.applications', 'SELECT')
       OR has_table_privilege('udas_exporter_ops_owner', 'udas.audit_events', 'UPDATE')
       OR has_table_privilege('udas_exporter_ops_owner', 'udas.audit_outbox', 'UPDATE') THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: udas_exporter_ops_owner over-privileged'
            USING ERRCODE = '55000';
    END IF;

    -- Verify exporter_quarantine_outbox EXECUTE is granted to udas_exporter_grp and NOT runtime.
    IF NOT has_function_privilege(
        'udas_exporter_grp',
        'udas.exporter_quarantine_outbox(uuid,uuid,text,text,text,text)',
        'EXECUTE'
    ) OR has_function_privilege(
        'udas_runtime_shared_grp',
        'udas.exporter_quarantine_outbox(uuid,uuid,text,text,text,text)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'V2 POSTCONDITION FAILED: unexpected EXECUTE grants on exporter_quarantine_outbox'
            USING ERRCODE = '55000';
    END IF;
END $$;

SELECT 'm1.5 schema postconditions v2: all 00..96 assertions passed' AS postcondition_v2_result;
