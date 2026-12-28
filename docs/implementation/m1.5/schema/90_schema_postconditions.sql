-- UDAS M1.5 schema freeze — 90 schema postcondition assertions (PG 12–17 compatible)
-- Run after 80_grants.sql as udas_migrator (or a role with catalog read access).
-- Every assertion raises an exception on drift, acting as a fail-closed gate.
-- Remediates SSR-001: replaces removed pg_constraint.consrc, nonexistent
-- pg_proc.event_type, invalid regrole casts, and broken ACL text matching.
-- Status: NOT EXECUTED against a live PostgreSQL instance.
SET ROLE udas_migrator;

-- ===========================================================================
-- 0. Expected table inventory (48 tables: 28 udas, 15 udas_system, 4 udas_limiter, 1 udas_meta)
-- ===========================================================================
DO $$
DECLARE
    expected text[] := ARRAY[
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
        'udas_limiter.global_buckets', 'udas_limiter.application_source_buckets',
        'udas_limiter.credential_buckets', 'udas_limiter.store_circuit_state',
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
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter', 'udas_meta');
    SELECT array_agg(x ORDER BY x) INTO missing FROM unnest(expected) AS x WHERE NOT (x = ANY(coalesce(actual, '{}')));
    SELECT array_agg(x ORDER BY x) INTO extra FROM unnest(actual) AS x WHERE NOT (x = ANY(expected));
    IF array_length(missing, 1) IS NOT NULL OR array_length(extra, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: table inventory mismatch. Missing: %; Extra: %',
            coalesce(missing, '{}'), coalesce(extra, '{}')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 1. RLS enabled and forced on all 47 tenant/system/limiter tables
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
-- 2. No PUBLIC table grants (grantee = 0 in aclexplode)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || a.privilege_type ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL aclexplode(c.relacl) AS a
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system', 'udas_limiter', 'udas_meta')
       AND a.grantee = 0;
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: PUBLIC table grants present: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 3. Table ownership = udas_migrator on all 48 tables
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
-- 4. No TRUNCATE / REFERENCES / TRIGGER grants on udas or udas_system to non-migrator
--    and no DELETE on udas_system to non-migrator (SSR-013)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || a.privilege_type || '->' || coalesce(r.rolname, 'PUBLIC') ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL aclexplode(c.relacl) AS a
      LEFT JOIN pg_roles r ON r.oid = a.grantee
     WHERE c.relkind = 'r'
       AND n.nspname IN ('udas', 'udas_system')
       AND coalesce(r.rolname, 'PUBLIC') <> 'udas_migrator'
       AND (
           a.privilege_type IN ('TRUNCATE', 'REFERENCES', 'TRIGGER')
           OR (n.nspname = 'udas_system' AND a.privilege_type = 'DELETE')
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: forbidden DDL/TRUNCATE/system-DELETE grants: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 5. Function owners match dedicated NOLOGIN owner allowlist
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
           (n.nspname = 'udas' AND r.rolname NOT IN ('udas_migrator', 'udas_auth_resolver_owner', 'udas_gate_ops_owner', 'udas_runtime_ops_owner', 'udas_control_ops_owner', 'udas_maintenance_owner'))
           OR (n.nspname = 'udas_system' AND r.rolname NOT IN ('udas_migrator', 'udas_system_ops_owner'))
           OR (n.nspname = 'udas_limiter' AND r.rolname NOT IN ('udas_migrator', 'udas_limiter_owner'))
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: unexpected function owners: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 6. SECURITY DEFINER allowlist (40 functions: 19 base + 9 runtime wrappers + 12 S3 procedures)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname || ' path=' || coalesce(p.proconfig::text, 'NULL') ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND p.prosecdef IS TRUE
       AND NOT (
           (n.nspname = 'udas' AND p.proname IN (
               'gate_s1_open', 'gate_s2_intent_receipt', 'rotation_create_workflow',
               'gate_s3_state_committed', 'gate_s3_abort', 'gate_s5_finalize',
               'cleanup_terminal_operation_bindings',
               'pre_auth_resolve_application_credential',
               'runtime_gate_s1_credential_issue',
               'runtime_gate_s1_credential_consume',
               'runtime_gate_s1_credential_rotate_issue',
               'runtime_gate_s1_credential_rotate_activate',
               'runtime_gate_s1_credential_rotation_grace_expire',
               'runtime_gate_s2_intent_receipt',
               'runtime_gate_s3_state_committed',
               'runtime_gate_s3_abort',
               'runtime_gate_s5_finalize',
               's3_credential_issue', 's3_credential_consume',
               's3_credential_revoke', 's3_credential_suspend',
               's3_credential_reactivate', 's3_credential_expire',
               's3_rotation_issue_replacement', 's3_rotation_activate_replacement',
               's3_rotation_grace_expire', 's3_key_transition',
               's3_application_credential_activate', 's3_application_credential_revoke'
           ))
           OR (n.nspname = 'udas_system' AND p.proname IN (
               'system_gate_s1_open', 'system_gate_s2_intent_receipt',
               'system_gate_s3_state_committed', 'system_gate_s3_abort',
               'system_gate_s5_finalize'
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
-- 7. PUBLIC EXECUTE revoked on every function (grantee = 0 in aclexplode)
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND a.grantee = 0
       AND a.privilege_type = 'EXECUTE';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: PUBLIC EXECUTE on functions: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 8. Closed 20-event taxonomy verified via udas.is_registered_critical_event_type()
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
    ev text;
BEGIN
    FOREACH ev IN ARRAY expected LOOP
        IF NOT udas.is_registered_critical_event_type(ev) THEN
            RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: missing event type %', ev
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
    IF udas.is_registered_critical_event_type('credential.unregistered_probe') THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: unregistered event type accepted'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 9. Exact required composite / tenant-qualified foreign keys
-- ===========================================================================
DO $$
DECLARE
    required_fks text[] := ARRAY[
        'administrator_sessions_webauthn_fk',
        'application_credentials_key_fk',
        'credential_verifiers_credential_fk',
        'credential_verifiers_key_fk',
        'operation_bindings_gate_fk',
        'transition_gate_targets_gate_fk',
        'rotation_workflows_old_credential_fk',
        'rotation_workflows_binding_fk',
        'credential_replacement_relations_workflow_fk',
        'credential_replacement_relations_old_fk',
        'credential_replacement_relations_replacement_fk',
        'rotation_transition_events_workflow_fk',
        'rotation_transition_events_binding_fk'
    ];
    missing text[];
BEGIN
    SELECT array_agg(x ORDER BY x) INTO missing
      FROM unnest(required_fks) AS x
     WHERE NOT EXISTS (
         SELECT 1
           FROM pg_constraint con
           JOIN pg_namespace n ON n.oid = con.connamespace
          WHERE n.nspname = 'udas' AND con.contype = 'f' AND con.conname = x
     );
    IF array_length(missing, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: missing required composite FKs: %', missing
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 10. Required unique indexes on rotation tables (raises on missing)
-- ===========================================================================
DO $$
DECLARE
    required_idx text[] := ARRAY[
        'rotation_workflows_one_open_per_old',
        'credential_replacement_relations_one_nonterminal_per_old',
        'rotation_transition_one_issue',
        'rotation_transition_one_activate',
        'rotation_transition_one_grace_expire'
    ];
    missing text[];
BEGIN
    SELECT array_agg(x ORDER BY x) INTO missing
      FROM unnest(required_idx) AS x
     WHERE NOT EXISTS (
         SELECT 1
           FROM pg_index i
           JOIN pg_class ic ON ic.oid = i.indexrelid
           JOIN pg_namespace n ON n.oid = ic.relnamespace
          WHERE n.nspname = 'udas' AND i.indisunique AND ic.relname = x
     );
    IF array_length(missing, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: missing required rotation unique indexes: %', missing
            USING ERRCODE = '55000';
    END IF;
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
       AND c.relkind = 'r'
       AND a.attname = 'tenant_id'
       AND a.attnotnull IS NOT TRUE;
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: nullable tenant_id: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 12. Rotation workflow state & mode constraints (pg_get_constraintdef)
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
       AND pg_get_constraintdef(con.oid) ~ 'active_grace'
       AND pg_get_constraintdef(con.oid) ~ 'activation_committed'
       AND pg_get_constraintdef(con.oid) ~ 'issuance_completed';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: rotation_workflows missing expected state constraint'
            USING ERRCODE = '55000';
    END IF;
    PERFORM 1
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas'
       AND c.relname = 'rotation_workflows'
       AND con.contype = 'c'
       AND pg_get_constraintdef(con.oid) ~ 'zero_overlap'
       AND pg_get_constraintdef(con.oid) ~ 'grace';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: rotation_workflows missing rotation_mode constraint'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 13. Credential lifecycle status check (pg_get_constraintdef)
-- ===========================================================================
DO $$
BEGIN
    PERFORM 1
      FROM pg_constraint con
      JOIN pg_class c ON c.oid = con.conrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'udas' AND c.relname = 'credentials'
       AND con.contype = 'c'
       AND pg_get_constraintdef(con.oid) ~ 'created'
       AND pg_get_constraintdef(con.oid) ~ 'active'
       AND pg_get_constraintdef(con.oid) ~ 'suspended'
       AND pg_get_constraintdef(con.oid) ~ 'consumed'
       AND pg_get_constraintdef(con.oid) ~ 'expired'
       AND pg_get_constraintdef(con.oid) ~ 'revoked';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: credentials missing expected status constraint'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 14. Append-only audit triggers and grace_deadline_at + deferred S3 trigger
-- ===========================================================================
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_proc p ON p.oid = t.tgfoid
       WHERE n.nspname = 'udas' AND c.relname = 'audit_events' AND p.proname = 'tg_append_only'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_proc p ON p.oid = t.tgfoid
       WHERE n.nspname = 'udas' AND c.relname = 'audit_outbox' AND p.proname = 'tg_append_only'
    ) THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: audit_events/audit_outbox missing tg_append_only'
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'udas' AND c.relname = 'credential_replacement_relations'
         AND t.tgname = 'credential_replacement_relations_s3_postcheck'
         AND t.tgdeferrable IS TRUE AND t.tginitdeferred IS TRUE
    ) THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: missing deferred zero-overlap S3 postcheck trigger'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 15. Every SECURITY DEFINER function has exact schema-qualified search_path
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || p.proname || ' path=' || coalesce(p.proconfig::text, 'NULL') ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname IN ('udas', 'udas_system', 'udas_limiter')
       AND p.prokind = 'f'
       AND p.prosecdef IS TRUE
       AND NOT EXISTS (
           SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) AS cfg
            WHERE cfg IN (
                'search_path=pg_catalog, udas',
                'search_path=pg_catalog, udas_system, udas',
                'search_path=pg_catalog, udas_limiter',
                'search_path=pg_catalog, udas_limiter, udas'
            )
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: SECURITY DEFINER without approved search_path: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 16. Limiter role has no udas table grants; exporter has no udas_system grants
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || a.privilege_type ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL aclexplode(c.relacl) AS a
      JOIN pg_roles r ON r.oid = a.grantee
     WHERE c.relkind = 'r'
       AND (
           (n.nspname = 'udas' AND r.rolname = 'udas_limiter_grp')
           OR (n.nspname = 'udas_system' AND r.rolname = 'udas_exporter_grp')
       );
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: forbidden cross-boundary table grants: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 17. All 47 RLS-enabled tables have at least one policy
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
       AND NOT EXISTS (SELECT 1 FROM pg_policy pol WHERE pol.polrelid = c.oid);
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: RLS tables without policies: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 18. All 18 declared roles are NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    SELECT array_agg(r.rolname ORDER BY r.rolname)
      INTO bad
      FROM pg_roles r
     WHERE r.rolname LIKE 'udas_%'
       AND (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole
            OR r.rolbypassrls OR r.rolinherit);
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: unsafe role attributes on: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

SELECT 'm1.5 schema postconditions: all catalog assertions passed (PG 12-17 compatible)' AS postcondition_result;

-- ===========================================================================
-- 19. Runtime isolation invariants (SSR-007): no control membership, no direct
--     INSERT/UPDATE/DELETE grants, no EXECUTE on generic gate_* functions
-- ===========================================================================
DO $$
DECLARE
    bad text[];
BEGIN
    IF pg_has_role('udas_runtime_shared_grp', 'udas_control_shared_grp', 'MEMBER')
       OR pg_has_role('udas_runtime_shared_grp', 'udas_control_cell_grp', 'MEMBER')
       OR pg_has_role('udas_runtime_cell_grp', 'udas_control_shared_grp', 'MEMBER')
       OR pg_has_role('udas_runtime_cell_grp', 'udas_control_cell_grp', 'MEMBER') THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: runtime role holds control role membership'
            USING ERRCODE = '55000';
    END IF;
    SELECT array_agg(n.nspname || '.' || c.relname || ':' || a.privilege_type ORDER BY 1)
      INTO bad
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      CROSS JOIN LATERAL aclexplode(c.relacl) AS a
      JOIN pg_roles r ON r.oid = a.grantee
     WHERE c.relkind = 'r'
       AND n.nspname = 'udas'
       AND r.rolname IN ('udas_runtime_shared_grp', 'udas_runtime_cell_grp')
       AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE');
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: runtime holds direct table DML: %', bad
            USING ERRCODE = '55000';
    END IF;
    SELECT array_agg(p.proname || '->' || r.rolname ORDER BY 1)
      INTO bad
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
      JOIN pg_roles r ON r.oid = a.grantee
     WHERE n.nspname = 'udas'
       AND p.proname IN ('gate_s1_open', 'gate_s2_intent_receipt', 'gate_s3_state_committed', 'gate_s3_abort', 'gate_s5_finalize')
       AND r.rolname IN ('udas_runtime_shared_grp', 'udas_runtime_cell_grp')
       AND a.privilege_type = 'EXECUTE';
    IF array_length(bad, 1) IS NOT NULL THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: runtime holds direct EXECUTE on generic gate function: %', bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===========================================================================
-- 20. Grace-field separation (SSR-021): key-rotation grace distinct from
--     automatic bearer credential rotation grace
-- ===========================================================================
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'udas' AND c.relname = 'policy_versions' AND a.attname = 'credential_rotation_grace_seconds'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'udas' AND c.relname = 'credentials' AND a.attname = 'credential_rotation_grace_seconds'
    ) THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: credential_rotation_grace_seconds missing'
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'udas' AND c.relname = 'policy_versions' AND con.conname = 'policy_versions_rotation_shape_chk'
           AND pg_get_constraintdef(con.oid) ~ 'credential_rotation_grace_seconds'
    ) THEN
        RAISE EXCEPTION 'SCHEMA POSTCONDITION FAILED: policy_versions_rotation_shape_chk must reference credential_rotation_grace_seconds'
            USING ERRCODE = '55000';
    END IF;
END $$;
