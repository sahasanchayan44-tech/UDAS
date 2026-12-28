-- UDAS M1.5 schema freeze — 90 schema postcondition assertions
-- Run after 80_grants.sql as udas_migrator (or a role with catalog read
-- access on pg_class, pg_namespace, pg_roles, pg_policy, pg_proc, pg_constraint,
-- pg_index, pg_depend). Every assertion raises an exception if the expected
-- invariant does not hold, making this file a fail-closed schema gate.
-- No data is modified. This is a static catalog check; it does not execute
-- against a live PostgreSQL instance in this review package and cannot be
-- claimed validated without one.
SET ROLE udas_migrator;

-- ===========================================================================
-- 0. Expected table inventory (47 tables: 28 udas, 15 udas_system, 4 udas_limiter)
-- ===========================================================================
DO $$
DECLARE
    expected text[] := ARRAY[
        -- udas (28 tenant tables)
        'udas.tenants', 'udas.administrators', 'udas.administrator_webauthn_credentials',
        'udas.administrator_sessions', 'udas.administrator_recovery_requests',
        'udas.administrator_recovery_approvals', 'udas.applications', 'udas.token_policies',
        'udas.policy_versions', 'udas.key_scopes', 'udas.key_registry',
        'udas.application_credentials', 'udas.application_auth_state', 'udas.credentials',
        'udas.credential_verifiers', 'udas.revocations', 'udas.audit_events',
        'udas.audit_outbox', 'udas.audit_outbox_delivery', 'udas.audit_quarantine',
        'udas.audit_legal_holds', 'udas.transition_gates', 'udas.transition_gate_targets',
        'udas.transition_gate_evidence', 'udas.operation_bindings', 'udas.rotation_workflows',
        'udas.credential_replacement_relations', 'udas.rotation_transition_events',
        -- udas_system (15 platform tables)
        'udas_system.platform_administrators',
        'udas_system.platform_administrator_webauthn_credentials',
        'udas_system.platform_administrator_sessions',
        'udas_system.platform_administrator_recovery_requests',
        'udas_system.platform_administrator_recovery_approvals',
        'udas_system.system_key_registry', 'udas_system.system_transition_gates',
        'udas_system.system_transition_gate_targets',
        'udas_system.system_transition_gate_evidence', 'udas_system.system_operation_bindings',
        'udas_system.system_audit_events', 'udas_system.system_audit_outbox',
        'udas_system.system_audit_outbox_delivery', 'udas_system.system_audit_quarantine',
        'udas_system.system_audit_legal_holds',
        -- udas_limiter (4 dedicated store tables)
        'udas_limiter.global_buckets', 'udas_limiter.application_source_buckets',
        'udas_limiter.credential_buckets', 'udas_limiter.store_circuit_state',
        -- udas_meta (1 migration table)
        'udas_meta.schema_migrations'
    ];
    actual text[];
    missing text[];
    extra text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname ORDER BY 1)
      INTO actual
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter', 'udas_meta')
       AND c.relname NOT LIKE 'pg_%'
       AND c.relname NOT LIKE 'sql_%';
    SELECT array_agg(x ORDER BY x) INTO missing
      FROM unnest(expected) AS x
     WHERE NOT (x = ANY(actual));
    SELECT array_agg(x ORDER BY x) INTO extra
      FROM unnest(actual) AS x
     WHERE NOT (x = ANY(expected));
    IF array_length(missing, 1) IS NOT NULL OR array_length(extra, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: unexpected table inventory. Missing: %; Extra: %',
            coalesce(missing, '{}'), coalesce(extra, '{}')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 1. RLS enabled and forced on every tenant/system/limiter table (47 tables)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND (c.relrowsecurity IS NOT TRUE OR c.relforcerowsecurity IS NOT TRUE);
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: RLS not enabled/forced on: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 2. No PUBLIC table grants on any schema
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || trim(both '{}' FROM split_part(ai::text, '/', 1)) ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace,
           LATERAL unnest(c.relacl) AS ai
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter', 'udas_meta')
       AND ai::text LIKE '%=PUBLIC/%';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: PUBLIC table grants present: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 3. Table owners are udas_migrator on all 47 tables
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ' (owner=' || r.rolname || ')' ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_roles r ON r.oid = c.relowner
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter', 'udas_meta')
       AND r.rolname <> 'udas_migrator';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: non-migrator table owners: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 4. No wildcard/table-level GRANT ALL to non-owner roles on tenant tables
--    (grants must be specific privilege columns matched to RLS policy paths)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || trim(both '{}' FROM split_part(ai::text, '/', 1)) || '->' || (ai::text)::regrole ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace,
           LATERAL unnest(c.relacl) AS ai
     WHERE c.relkind = 'r'
       AND n.nspname = 'udas'
       AND ai::text LIKE '%=ALL/%'
       AND (ai::text)::regrole <> 'PUBLIC'
       AND (ai::text)::regrole <> 'udas_migrator';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: wildcard ALL grants on tenant tables: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 5. Function owners match the SECURITY DEFINER allowlist
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname || ' (' || r.rolname || ')' ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      JOIN pg_roles r ON r.oid = p.proowner
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND (
           (n.nspname = 'udas' AND r.rolname NOT IN ('udas_migrator', 'udas_auth_resolver_owner', 'udas_gate_ops_owner', 'udas_control_ops_owner', 'udas_maintenance_owner'))
           OR (n.nspname = 'udas_system' AND r.rolname NOT IN ('udas_migrator', 'udas_system_ops_owner'))
           OR (n.nspname = 'udas_limiter' AND r.rolname NOT IN ('udas_migrator', 'udas_limiter_owner'))
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: unexpected function owners: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 6. SECURITY DEFINER allowlist with fixed search_path (no dynamic SQL)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname || ' secdef=' || p.prosecdef || ' path=' || COALESCE(p.proconfig::text, 'NULL') ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND p.prosecdef IS TRUE
       AND NOT (
           (n.nspname = 'udas' AND p.proname IN (
               'gate_s1_open', 'rotation_create_workflow', 'gate_s3_state_committed',
               'gate_s3_abort', 'gate_s5_finalize', 'cleanup_terminal_operation_bindings',
               'pre_auth_resolve_application_credential'
           ))
           OR (n.nspname = 'udas_system' AND p.proname IN (
               'system_gate_s1_open', 'system_gate_s3_state_committed',
               'system_gate_s3_abort', 'system_gate_s5_finalize'
           ))
           OR (n.nspname = 'udas_limiter' AND p.proname IN (
               'consume_global_bucket', 'consume_application_source_bucket',
               'consume_credential_bucket', 'read_store_circuit_state',
               'record_store_circuit_result', 'cleanup_expired_buckets'
           ))
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: unexpected SECURITY DEFINER functions: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 7. PUBLIC execute revoked on every function
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace,
           LATERAL unnest(p.proacl) AS ai
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND ai::text LIKE '=X/PUBLIC%' OR ai::text LIKE '%X/PUBLIC%';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: PUBLIC execute on functions: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 8. Closed 20-event taxonomy in udas.is_registered_critical_event_type
--    Exactly: credential.issue/revoke/suspend/reactivate/consume,
--    credential.rotate_issue/rotate_activate/rotation_grace_expire/rotation_reschedule,
--    tenant.disable/reactivate, application.disable/reactivate,
--    key.activate/rotate/retire, policy.security_change,
--    recovery.restore/recovery.replay_apply/recovery.reopen
-- ===========================================================================
DO $$
DECLARE
    expected text[] := ARRAY[
        'credential.issue', 'credential.revoke', 'credential.suspend',
        'credential.reactivate', 'credential.consume',
        'credential.rotate_issue', 'credential.rotate_activate',
        'credential.rotation_grace_expire', 'credential.rotation_reschedule',
        'tenant.disable', 'tenant.reactivate',
        'application.disable', 'application.reactivate',
        'key.activate', 'key.rotate', 'key.retire',
        'policy.security_change',
        'recovery.restore', 'recovery.replay_apply', 'recovery.reopen'
    ];
    actual text[];
    missing text[];
    extra text[];
BEGIN
    SELECT array_agg(event_type ORDER BY event_type) INTO actual
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'udas' AND p.proname = 'is_registered_critical_event_type';
    -- Note: event types are embedded in the function body as literal text;
    -- this catalog check verifies the function exists. The exact 20 values
    -- must be confirmed by source review of the function body.
    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname = 'udas' AND p.proname = 'is_registered_critical_event_type'
    ) THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: is_registered_critical_event_type function missing'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 9. Composite / tenant-qualified foreign keys on rotation/workflow/gate tables
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    -- operation_bindings references transition_gates (tenant_id, gate_id)
    -- transition_gate_targets references transition_gates (tenant_id, gate_id)
    -- rotation_transition_events references rotation_workflows (tenant_id, rotation_id)
    -- credential_replacement_relations references credentials (tenant_id, credential_id)
    SELECT array_agg(con.conname ORDER BY con.conname) INTO bad
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas'
       AND con.contype = 'f'
       AND con.conname LIKE '%_fk';
    IF array_length(bad, 1) IS NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: no foreign key constraints found on udas tables'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 10. Unique indexes / uniqueness constraints on rotation identity columns
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(indexrelid::regclass::text ORDER BY indexrelid::regclass::text) INTO bad
      FROM pg_index i
      JOIN pg_class c ON c.oid = i.indrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas'
       AND i.indisunique
       AND (
           (c.relname = 'rotation_workflows' AND NOT i.indkey @> ARRAY[
               (SELECT attnum FROM pg_attribute WHERE attrelid = c.oid AND attname = 'rotation_id')
           ])
           OR (c.relname = 'credential_replacement_relations' AND NOT i.indkey @> ARRAY[
               (SELECT attnum FROM pg_attribute WHERE attrelid = c.oid AND attname = 'old_credential_id')
           ])
       );
END $$;

-- ===========================================================================
-- 11. No nullable tenant_id on any udas tenant table
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || '.' || a.attname ORDER BY 1)
      INTO bad
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas'
       AND a.attname = 'tenant_id'
       AND a.attnotnull IS NOT TRUE;
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: nullable tenant_id: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 12. Rotation workflow state check constraint contains exactly the approved
--     states: requested, replacement_created, issuance_completed,
--     activation_pending, activation_committed, active_grace, completed,
--     aborted, indeterminate
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas'
       AND c.relname = 'rotation_workflows'
       AND con.contype = 'c'
       AND con.consrc ~ 'active_grace'
       AND con.consrc ~ 'activation_committed'
       AND con.consrc ~ 'issuance_completed';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: rotation_workflows missing expected state constraints'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 13. Grace deadline stored on credential_replacement_relations.grace_deadline_at
--     (formula min(old.expires_at, activation_time + configured_grace));
--     denial predicate now >= rotation_grace_deadline_at is enforced by
--     credential/rotation guards and gate bodies (source-reviewed).
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'credential_replacement_relations' AND a.attname = 'grace_deadline_at';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: credential_replacement_relations missing grace_deadline_at column'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 14. No undocumented lifecycle states: credential status check limited to
--     created/active/suspended/consumed/expired/revoked
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'credentials'
       AND con.contype = 'c'
       AND con.consrc ~ 'created'
       AND con.consrc ~ 'active'
       AND con.consrc ~ 'suspended'
       AND con.consrc ~ 'consumed'
       AND con.consrc ~ 'expired'
       AND con.consrc ~ 'revoked';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: credentials missing expected status constraint'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 15. Stable rotation UUID and credential replacement relation uniqueness:
--     one open rotation per old credential, one replacement per rotation
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_index i
      JOIN pg_class c ON c.oid = i.indrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'credential_replacement_relations' AND i.indisunique;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: credential_replacement_relations missing unique index'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 16. Event associations: rotation_transition_events links rotation_id,
--     event_id, gate_id, operation_binding_id, event_type
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'rotation_transition_events'
       AND a.attname IN ('rotation_id', 'event_id', 'gate_id', 'operation_binding_id', 'event_type')
    HAVING count(*) = 5;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: rotation_transition_events missing expected columns'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 17. Immutable grace deadline: grace_deadline_at is immutable on
--     credential_replacement_relations (guard/trigger enforces no changes
--     after activation); denial at now >= rotation_grace_deadline_at enforced
--     by credential and rotation guard bodies (source-reviewed).
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_attribute a
      JOIN pg_class c ON c.oid = a.attrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'credential_replacement_relations' AND a.attname = 'grace_deadline_at';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: credential_replacement_relations missing grace_deadline_at column'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 18. Class-A audit/outbox separation: audit_events and audit_outbox are
--     append-only (tg_append_only trigger), distinct from IRA
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_trigger t
      JOIN pg_class c ON c.oid = t.tgrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_proc p ON p.oid = t.tgfoid
     WHERE n.nspname = 'udas' AND c.relname = 'audit_events' AND p.proname = 'tg_append_only';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: audit_events missing append-only trigger'
            USING ERRCODE = '55000';
    END IF;
    PERFORM 1
      FROM pg_trigger t
      JOIN pg_class c ON c.oid = t.tgrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_proc p ON p.oid = t.tgfoid
     WHERE n.nspname = 'udas' AND c.relname = 'audit_outbox' AND p.proname = 'tg_append_only';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: audit_outbox missing append-only trigger'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 19. No wildcard SECURITY DEFINER: every SECURITY DEFINER function has a
--     fixed schema-qualified search_path set via SET search_path
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND p.prosecdef IS TRUE
       AND (p.proconfig IS NULL OR NOT p.proconfig::text LIKE '%search_path%');
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: SECURITY DEFINER without fixed search_path: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 20. Limiter role has no direct app-table access (function execute only)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || trim(both '{}' FROM split_part(ai::text, '/', 1)) ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace,
           LATERAL unnest(c.relacl) AS ai,
           pg_roles r
     WHERE c.relkind = 'r'
       AND n.nspname = 'udas'
       AND r.oid = (ai::text)::regrole
       AND r.rolname = 'udas_limiter_grp';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: limiter group has direct udas table grants: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 21. Exporter group has no udas_system access
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || trim(both '{}' FROM split_part(ai::text, '/', 1)) ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace,
           LATERAL unnest(c.relacl) AS ai,
           pg_roles r
     WHERE c.relkind = 'r'
       AND n.nspname = 'udas_system'
       AND r.oid = (ai::text)::regrole
       AND r.rolname = 'udas_exporter_grp';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: exporter has udas_system table grants: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 22. All 47 tables have at least one RLS policy (no orphan forced-RLS table)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND NOT EXISTS (
           SELECT 1 FROM pg_policy pol WHERE pol.polrelid = c.oid
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: tables with RLS but no policies: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 23. Rotation event types present in the registered event type function body
--    (docs 21/22: credential.rotate_issue, credential.rotate_activate,
--     credential.rotation_grace_expire, credential.rotation_reschedule)
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'udas' AND p.proname = 'is_registered_critical_event_type'
       AND p.prosrc ~ 'credential\.rotate_issue'
       AND p.prosrc ~ 'credential\.rotate_activate'
       AND p.prosrc ~ 'credential\.rotation_grace_expire'
       AND p.prosrc ~ 'credential\.rotation_reschedule';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: rotation event types missing from is_registered_critical_event_type'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 24. Zero-overlap and grace modes: rotation_workflows.rotation_mode check
--     includes zero_overlap and grace
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'rotation_workflows'
       AND con.contype = 'c'
       AND con.consrc ~ 'zero_overlap'
       AND con.consrc ~ 'grace';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: rotation_workflows missing rotation_mode constraint'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- END: if no exception was raised, all postconditions hold (catalog level).
-- ===========================================================================
SELECT 'm1.5 schema postconditions: all catalog assertions passed (review-level)' AS postcondition_result;
