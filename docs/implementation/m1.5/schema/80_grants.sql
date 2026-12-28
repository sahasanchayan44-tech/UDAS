-- UDAS M1.5 schema freeze — 80 explicit least-privilege grants
-- Run after 70_rls.sql as udas_migrator (table/function owner).
-- No wildcard grants. DEFAULT-DENY: every PUBLIC privilege is revoked first,
-- then only the exact schema/table/column/function privileges required by
-- each capability or definer-owner role are granted.
-- FORCE RLS applies to all 47 tenant/system/limiter tables; grants alone do
-- not bypass row-level policies. SECURITY DEFINER functions run as their
-- dedicated NOLOGIN owner, so the owner needs table privileges matching the
-- RLS policies and the CALLER needs EXECUTE on the function.
SET ROLE udas_migrator;

-- ===========================================================================
-- 0. DEFAULT-DENY: revoke ALL from PUBLIC on every schema, table, function,
--    sequence. Login/credential roles are deployment inputs and are not
--    created here; capability groups are NOLOGIN and are granted via this file.
-- ===========================================================================

REVOKE ALL ON SCHEMA udas FROM PUBLIC;
REVOKE ALL ON SCHEMA udas_system FROM PUBLIC;
REVOKE ALL ON SCHEMA udas_meta FROM PUBLIC;
REVOKE ALL ON SCHEMA udas_limiter FROM PUBLIC;

REVOKE ALL ON ALL TABLES IN SCHEMA udas FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA udas_system FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA udas_meta FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA udas_limiter FROM PUBLIC;

REVOKE ALL ON ALL SEQUENCES IN SCHEMA udas FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA udas_system FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA udas_meta FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA udas_limiter FROM PUBLIC;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA udas FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA udas_system FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA udas_limiter FROM PUBLIC;

-- Revoke temporary bootstrap CREATE privileges from NOLOGIN definer owners.
REVOKE CREATE ON SCHEMA udas FROM
    udas_auth_resolver_owner,
    udas_gate_ops_owner,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_maintenance_owner;
REVOKE CREATE ON SCHEMA udas_system FROM udas_system_ops_owner;
REVOKE CREATE ON SCHEMA udas_limiter FROM udas_limiter_owner;

-- ===========================================================================
-- 1. SCHEMA USAGE: only roles that need to resolve objects in a schema.
-- ===========================================================================

-- Tenant/schema access for tenant-facing capability roles.
GRANT USAGE ON SCHEMA udas TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_exporter_grp,
    udas_recovery_grp,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_recovery_ops_owner,
    udas_maintenance_owner,
    udas_gate_ops_owner,
    udas_auth_resolver_owner,
    udas_limiter_owner;

-- System schema access for system-facing roles (no exporter).
GRANT USAGE ON SCHEMA udas_system TO
    udas_system_runtime_grp,
    udas_recovery_grp,
    udas_system_ops_owner,
    udas_recovery_ops_owner;

-- Limiter schema access.
GRANT USAGE ON SCHEMA udas_limiter TO
    udas_limiter_grp,
    udas_limiter_owner;

-- Revoke PUBLIC on SECURITY DEFINER functions owned by dedicated NOLOGIN owners
-- (executed under each owner's role for its own exact functions).
SET ROLE udas_auth_resolver_owner;
REVOKE ALL ON FUNCTION udas.pre_auth_resolve_application_credential(text) FROM PUBLIC;
SET ROLE udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.gate_s1_open(uuid, uuid, uuid, text, bytea, text, text, text, uuid, uuid, uuid, uuid, jsonb, jsonb, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.gate_s3_state_committed(uuid, uuid, pg_lsn) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.gate_s5_finalize(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_issue(uuid, uuid, uuid, bytea, text, text, text, uuid, uuid, jsonb, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_consume(uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_rotate_issue(uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_rotate_activate(uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_rotation_grace_expire(uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s3_state_committed(uuid, uuid, pg_lsn) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.runtime_gate_s5_finalize(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz) FROM PUBLIC;
SET ROLE udas_runtime_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_issue(uuid, uuid, uuid, text, uuid, bytea, timestamptz, boolean, integer, integer, integer, uuid, bytea, uuid, uuid, bigint, bigint, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_credential_consume(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_rotation_issue_replacement(uuid, uuid, text, bytea, timestamptz, uuid, bytea, uuid, uuid, bigint, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_rotation_activate_replacement(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_rotation_grace_expire(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
SET ROLE udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.rotation_create_workflow(uuid, uuid, uuid, uuid, text, text, uuid, integer, integer, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_credential_revoke(uuid, uuid, uuid, text, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_credential_suspend(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_credential_reactivate(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_credential_expire(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_key_transition(uuid, uuid, bigint, text, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_application_credential_activate(uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas.s3_application_credential_revoke(uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
SET ROLE udas_maintenance_owner;
REVOKE ALL ON FUNCTION udas.cleanup_terminal_operation_bindings(integer) FROM PUBLIC;
SET ROLE udas_system_ops_owner;
REVOKE ALL ON FUNCTION udas_system.system_gate_s1_open(uuid, uuid, uuid, text, bytea, text, text, text, uuid, jsonb, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_system.system_gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_system.system_gate_s3_state_committed(uuid, uuid, pg_lsn) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_system.system_gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_system.system_gate_s5_finalize(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz) FROM PUBLIC;
SET ROLE udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.consume_global_bucket(text, text, numeric, numeric, numeric, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_limiter.consume_application_source_bucket(uuid, inet, numeric, numeric, numeric, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_limiter.consume_credential_bucket(text, numeric, numeric, numeric, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_limiter.read_store_circuit_state(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_limiter.record_store_circuit_result(text, boolean, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION udas_limiter.cleanup_expired_buckets(integer) FROM PUBLIC;
SET ROLE udas_migrator;

-- Migration metadata is migrator-only (owner has implicit privileges).

-- ===========================================================================
-- 2. TENANT TABLE GRANTS (schemas.udas): least-privilege, matched to RLS
--    policies and actual execution paths. No role receives blanket DML on
--    credential, key, policy, operation-binding, gate, or rotation tables.
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- 2a. Runtime capability groups: read-only auth/verification surface only.
--     Direct DML on credentials/keys/policies/operations is forbidden;
--     issuance/verification mutations go through SECURITY DEFINER gate
--     functions or the resolver.
-- ---------------------------------------------------------------------------
GRANT SELECT ON
    udas.tenants,
    udas.applications,
    udas.key_registry,
    udas.key_scopes,
    udas.credentials,
    udas.credential_verifiers,
    udas.token_policies,
    udas.policy_versions,
    udas.transition_gates,
    udas.transition_gate_targets,
    udas.rotation_workflows
TO udas_runtime_shared_grp, udas_runtime_cell_grp;

-- ---------------------------------------------------------------------------
-- 2b. Control capability groups: read all tenant tables; direct DML only on
--     admin/application/policy tables they manage. Credential/key/rotation
--     mutations go through allowlisted SECURITY DEFINER gate functions.
-- ---------------------------------------------------------------------------
GRANT SELECT ON ALL TABLES IN SCHEMA udas TO
    udas_control_shared_grp, udas_control_cell_grp;

GRANT INSERT, UPDATE ON
    udas.administrators,
    udas.administrator_webauthn_credentials,
    udas.administrator_sessions,
    udas.administrator_recovery_requests,
    udas.administrator_recovery_approvals,
    udas.applications,
    udas.token_policies,
    udas.policy_versions
TO udas_control_shared_grp, udas_control_cell_grp;

-- ---------------------------------------------------------------------------
-- 2c. Resolver owner: reads exactly tenants, applications, application_credentials
--     for pre_auth_resolve_application_credential (SECURITY DEFINER).
-- ---------------------------------------------------------------------------
GRANT SELECT ON
    udas.tenants,
    udas.applications,
    udas.application_credentials
TO udas_auth_resolver_owner;

-- ---------------------------------------------------------------------------
-- 2d. Gate-ops owner: tenant-scoped read/write on gate/operation/rotation
--     relations accessed by gate_s1_open, gate_s3_*, gate_s5_finalize.
--     Read-only on tenants, applications, credentials, key_registry, key_scopes,
--     rotation_workflows, audit_outbox for trigger validation.
-- ---------------------------------------------------------------------------
GRANT SELECT ON
    udas.tenants,
    udas.applications,
    udas.credentials,
    udas.key_registry,
    udas.key_scopes,
    udas.rotation_workflows,
    udas.audit_outbox
TO udas_gate_ops_owner;

GRANT SELECT, INSERT, UPDATE ON
    udas.transition_gates,
    udas.transition_gate_targets,
    udas.transition_gate_evidence,
    udas.operation_bindings,
    udas.rotation_transition_events
TO udas_gate_ops_owner;

-- ---------------------------------------------------------------------------
-- 2e. Control-ops owner: rotation_create_workflow reads operation_bindings,
--     transition_gates, transition_gate_targets; inserts rotation_workflows,
--     rotation_transition_events.
-- ---------------------------------------------------------------------------
GRANT SELECT ON
    udas.tenants,
    udas.applications,
    udas.key_scopes,
    udas.key_registry,
    udas.policy_versions,
    udas.credentials,
    udas.credential_verifiers,
    udas.transition_gates,
    udas.transition_gate_targets,
    udas.transition_gate_evidence,
    udas.operation_bindings,
    udas.rotation_workflows,
    udas.credential_replacement_relations,
    udas.audit_events
TO udas_runtime_ops_owner;

-- PostgreSQL requires UPDATE privilege on >=1 column for SELECT ... FOR SHARE;
-- tg_key_registry_guard() blocks any same-state mutation by runtime_ops_owner.
GRANT UPDATE (state_changed_at) ON udas.key_registry TO udas_runtime_ops_owner;

GRANT INSERT, UPDATE ON
    udas.credentials,
    udas.operation_bindings,
    udas.rotation_workflows,
    udas.credential_replacement_relations
TO udas_runtime_ops_owner;

GRANT INSERT ON
    udas.credential_verifiers,
    udas.audit_events,
    udas.audit_outbox,
    udas.audit_outbox_delivery
TO udas_runtime_ops_owner;

GRANT SELECT ON
    udas.credentials,
    udas.policy_versions,
    udas.operation_bindings,
    udas.transition_gates,
    udas.transition_gate_targets,
    udas.transition_gate_evidence,
    udas.key_registry,
    udas.key_scopes,
    udas.application_auth_state,
    udas.application_credentials,
    udas.audit_events
TO udas_control_ops_owner;

GRANT INSERT, UPDATE ON
    udas.credentials,
    udas.key_registry,
    udas.application_auth_state,
    udas.application_credentials
TO udas_control_ops_owner;

GRANT INSERT ON
    udas.revocations,
    udas.rotation_workflows,
    udas.rotation_transition_events,
    udas.audit_events,
    udas.audit_outbox,
    udas.audit_outbox_delivery
TO udas_control_ops_owner;

-- ---------------------------------------------------------------------------
-- 2f. Maintenance owner: cleanup_terminal_operation_bindings reads
--     operation_bindings, transition_gates, rotation_workflows,
--     rotation_transition_events; deletes eligible operation_bindings.
-- ---------------------------------------------------------------------------
GRANT SELECT ON
    udas.operation_bindings,
    udas.transition_gates,
    udas.rotation_workflows,
    udas.rotation_transition_events
TO udas_maintenance_owner;

GRANT DELETE ON
    udas.operation_bindings
TO udas_maintenance_owner;

-- ---------------------------------------------------------------------------
-- 2g. Recovery group: read all tenant tables for reconciliation/replay.
--     No direct credential/key/mutation write path except via protocol gates.
-- ---------------------------------------------------------------------------
GRANT SELECT ON ALL TABLES IN SCHEMA udas TO udas_recovery_grp;

-- ---------------------------------------------------------------------------
-- 2h. Recovery ops owner: same tenant read surface plus system-table access
--     for system recovery operations.
-- ---------------------------------------------------------------------------
GRANT SELECT ON ALL TABLES IN SCHEMA udas TO udas_recovery_ops_owner;

-- ---------------------------------------------------------------------------
-- 2i. Exporter group: audit/outbox export boundary. SELECT on immutable
--     audit/outbox payload only; UPDATE only on mutable delivery metadata of
--     audit_outbox_delivery. NO credential/key/application/policy/idempotency
--     grants; NO udas_system table access.
-- ---------------------------------------------------------------------------
GRANT SELECT ON
    udas.audit_events,
    udas.audit_outbox,
    udas.audit_outbox_delivery,
    udas.audit_quarantine,
    udas.audit_legal_holds
TO udas_exporter_grp;

GRANT UPDATE ON
    udas.audit_outbox_delivery
TO udas_exporter_grp;

-- ===========================================================================
-- 3. SYSTEM TABLE GRANTS (schema.udas_system): least-privilege, explicit
--    DML only; NO DELETE, TRUNCATE, REFERENCES, or TRIGGER grants to
--    non-migrator roles (SSR-013).
-- ===========================================================================

GRANT SELECT ON ALL TABLES IN SCHEMA udas_system TO
    udas_system_runtime_grp,
    udas_recovery_grp,
    udas_system_ops_owner,
    udas_recovery_ops_owner;

GRANT INSERT, UPDATE ON
    udas_system.platform_administrators,
    udas_system.platform_administrator_webauthn_credentials,
    udas_system.platform_administrator_sessions,
    udas_system.platform_administrator_recovery_requests,
    udas_system.system_key_registry,
    udas_system.system_audit_outbox_delivery,
    udas_system.system_audit_quarantine,
    udas_system.system_audit_legal_holds
TO udas_system_runtime_grp, udas_recovery_grp, udas_recovery_ops_owner;

GRANT INSERT ON
    udas_system.platform_administrator_recovery_approvals,
    udas_system.system_audit_events,
    udas_system.system_audit_outbox
TO udas_system_runtime_grp, udas_recovery_grp, udas_recovery_ops_owner;

GRANT INSERT, UPDATE ON
    udas_system.system_transition_gates,
    udas_system.system_operation_bindings
TO udas_system_ops_owner;

GRANT INSERT ON
    udas_system.system_transition_gate_targets,
    udas_system.system_transition_gate_evidence
TO udas_system_ops_owner;

-- ===========================================================================
-- 4. LIMITER TABLE GRANTS (schema.udas_limiter): owner-only DML on bucket
--    and circuit-state store; group roles get function execute only.
-- ===========================================================================

GRANT ALL ON ALL TABLES IN SCHEMA udas_limiter TO udas_limiter_owner;

-- ===========================================================================
-- 5. MIGRATION METADATA: udas_migrator owns everything in udas_meta; no
--    grants to other roles.
-- ===========================================================================

-- ===========================================================================
-- 6. FUNCTION EXECUTE GRANTS: exact allowlist per role. Trigger functions
--    (tg_*) do not require caller EXECUTE (trigger mechanism handles
--    invocation). SECURITY DEFINER function owners need EXECUTE on every
--    helper function their body calls.
-- ===========================================================================

-- 6a. current_tenant_uuid: used in RLS policy expressions and by SECURITY
--     DEFINER function bodies. Every role subject to a policy that references
--     it, plus every definer owner whose function calls it, needs EXECUTE.
GRANT EXECUTE ON FUNCTION udas.current_tenant_uuid() TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_exporter_grp,
    udas_recovery_grp,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_recovery_ops_owner,
    udas_maintenance_owner,
    udas_gate_ops_owner,
    udas_auth_resolver_owner,
    udas_limiter_owner;

-- 6b. is_canonical_uuid_text: used by guard/validation paths.
GRANT EXECUTE ON FUNCTION udas.is_canonical_uuid_text(text) TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_recovery_grp,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_recovery_ops_owner,
    udas_maintenance_owner,
    udas_gate_ops_owner,
    udas_auth_resolver_owner,
    udas_limiter_owner;

-- 6c. is_registered_critical_event_type: used in CHECK constraints (owner
--     privileges) and directly by assertion functions/gate bodies.
GRANT EXECUTE ON FUNCTION udas.is_registered_critical_event_type(text) TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_recovery_grp,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_recovery_ops_owner,
    udas_maintenance_owner,
    udas_gate_ops_owner,
    udas_auth_resolver_owner,
    udas_system_ops_owner,
    udas_limiter_owner;

-- 6d. assert_session_event_capable: called by tenant gate SECURITY DEFINER
--     bodies (owner needs EXECUTE); not directly called by callers.
GRANT EXECUTE ON FUNCTION udas.assert_session_event_capable(text) TO
    udas_gate_ops_owner,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_maintenance_owner;

-- 6e. has_gate_for_credential: called by credential/rotation guard triggers
--     (SECURITY INVOKER); the invoking caller needs EXECUTE.
GRANT EXECUTE ON FUNCTION udas.has_gate_for_credential(uuid, text, uuid, text[], uuid) TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_recovery_grp,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_recovery_ops_owner,
    udas_gate_ops_owner;

-- 6f. Actor-in-role helpers: used by guard/validation paths.
GRANT EXECUTE ON FUNCTION udas.actor_in_role(text) TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_recovery_grp,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_recovery_ops_owner,
    udas_maintenance_owner,
    udas_gate_ops_owner;

GRANT EXECUTE ON FUNCTION udas.actor_is_runtime() TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.actor_is_control() TO
    udas_control_shared_grp,
    udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.actor_is_privileged_recovery() TO
    udas_recovery_grp,
    udas_recovery_ops_owner;

GRANT EXECUTE ON FUNCTION udas.actor_is_system_runtime() TO
    udas_system_runtime_grp,
    udas_recovery_grp,
    udas_system_ops_owner,
    udas_recovery_ops_owner;

-- 6g. jsonb_has_forbidden_secret_key: CHECK constraints execute under the
--     inserting role's privileges in PostgreSQL; grant EXECUTE to every role
--     that inserts into tables with forbidden-secret CHECK constraints.
GRANT EXECUTE ON FUNCTION udas.jsonb_has_forbidden_secret_key(jsonb) TO
    udas_gate_ops_owner,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_control_shared_grp,
    udas_control_cell_grp,
    udas_system_runtime_grp,
    udas_system_ops_owner,
    udas_recovery_grp,
    udas_recovery_ops_owner;

-- 6h. Resolver: SECURITY DEFINER owned by udas_auth_resolver_owner; callers
--     are runtime roles performing pre-auth credential resolution.
SET ROLE udas_auth_resolver_owner;
GRANT EXECUTE ON FUNCTION udas.pre_auth_resolve_application_credential(text) TO
    udas_runtime_shared_grp,
    udas_runtime_cell_grp;

-- 6i. Tenant gate SECURITY DEFINER functions: callers are control-plane roles.
SET ROLE udas_gate_ops_owner;
GRANT EXECUTE ON FUNCTION udas.gate_s1_open(
    uuid, uuid, uuid, text, bytea, text, text, text,
    uuid, uuid, uuid, uuid, jsonb, jsonb, uuid
) TO udas_control_shared_grp, udas_control_cell_grp;

SET ROLE udas_control_ops_owner;
GRANT EXECUTE ON FUNCTION udas.rotation_create_workflow(
    uuid, uuid, uuid, uuid, text, text, uuid, integer, integer, uuid
) TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp;

-- 6i-2. Runtime-specific gate wrappers (SSR-007): 5 approved events ONLY.
SET ROLE udas_gate_ops_owner;
GRANT EXECUTE ON FUNCTION udas.runtime_gate_s1_credential_issue(
    uuid, uuid, uuid, bytea, text, text, text, uuid, uuid, jsonb, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s1_credential_consume(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s1_credential_rotate_issue(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s1_credential_rotate_activate(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s1_credential_rotation_grace_expire(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s2_intent_receipt(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s3_state_committed(uuid, uuid, pg_lsn)
TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s3_abort(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

GRANT EXECUTE ON FUNCTION udas.runtime_gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) TO udas_runtime_shared_grp, udas_runtime_cell_grp;

-- 6i-3. Narrow S3 state-transition SECURITY DEFINER procedures (SSR-006).
SET ROLE udas_runtime_ops_owner;
GRANT EXECUTE ON FUNCTION udas.s3_credential_issue(
    uuid, uuid, uuid, text, uuid, bytea, timestamptz, boolean, integer,
    integer, integer, uuid, bytea, uuid, uuid, bigint, bigint,
    uuid, bytea, bytea, bytea, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_credential_consume(
    uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_rotation_issue_replacement(
    uuid, uuid, text, bytea, timestamptz, uuid, bytea, uuid, uuid, bigint,
    uuid, bytea, bytea, bytea, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_rotation_activate_replacement(
    uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_rotation_grace_expire(
    uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp;

SET ROLE udas_control_ops_owner;
GRANT EXECUTE ON FUNCTION udas.s3_credential_revoke(
    uuid, uuid, uuid, text, uuid, bytea, bytea, bytea, jsonb
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_credential_suspend(
    uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_credential_reactivate(
    uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_credential_expire(uuid, text)
TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_key_transition(
    uuid, uuid, bigint, text, uuid, bytea, bytea, bytea, jsonb
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_application_credential_activate(
    uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.s3_application_credential_revoke(
    uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb
) TO udas_control_shared_grp, udas_control_cell_grp;

SET ROLE udas_gate_ops_owner;
GRANT EXECUTE ON FUNCTION udas.gate_s2_intent_receipt(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.gate_s3_state_committed(uuid, uuid, pg_lsn) TO
    udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.gate_s3_abort(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea
) TO udas_control_shared_grp, udas_control_cell_grp;

GRANT EXECUTE ON FUNCTION udas.gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) TO udas_control_shared_grp, udas_control_cell_grp;

-- 6j. Maintenance SECURITY DEFINER function: caller is maintenance owner.
SET ROLE udas_maintenance_owner;
GRANT EXECUTE ON FUNCTION udas.cleanup_terminal_operation_bindings(integer) TO
    udas_maintenance_owner;

-- 6k. System gate SECURITY DEFINER functions: caller is system runtime group.
SET ROLE udas_system_ops_owner;
GRANT EXECUTE ON FUNCTION udas_system.system_gate_s1_open(
    uuid, uuid, uuid, text, bytea, text, text, text, uuid, jsonb, jsonb
) TO udas_system_runtime_grp;

GRANT EXECUTE ON FUNCTION udas_system.system_gate_s2_intent_receipt(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea
) TO udas_system_runtime_grp;

GRANT EXECUTE ON FUNCTION udas_system.system_gate_s3_state_committed(uuid, uuid, pg_lsn) TO
    udas_system_runtime_grp;

GRANT EXECUTE ON FUNCTION udas_system.system_gate_s3_abort(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea
) TO udas_system_runtime_grp;

GRANT EXECUTE ON FUNCTION udas_system.system_gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) TO udas_system_runtime_grp;

-- 6l. System assertion helper: called by system gate bodies; owner needs EXECUTE.
SET ROLE udas_migrator;
GRANT EXECUTE ON FUNCTION udas_system.assert_session_system_event_capable(text) TO
    udas_system_ops_owner;

GRANT EXECUTE ON FUNCTION udas.is_registered_critical_event_type(text) TO
    udas_system_ops_owner;

-- 6m. Limiter SECURITY DEFINER functions: callers are limiter group members.
SET ROLE udas_limiter_owner;
GRANT EXECUTE ON FUNCTION udas_limiter.consume_global_bucket(
    text, text, numeric, numeric, numeric, integer
) TO udas_limiter_grp;

GRANT EXECUTE ON FUNCTION udas_limiter.consume_application_source_bucket(
    uuid, inet, numeric, numeric, numeric, integer
) TO udas_limiter_grp;

GRANT EXECUTE ON FUNCTION udas_limiter.consume_credential_bucket(
    text, numeric, numeric, numeric, integer
) TO udas_limiter_grp;

GRANT EXECUTE ON FUNCTION udas_limiter.read_store_circuit_state(text) TO
    udas_limiter_grp;

GRANT EXECUTE ON FUNCTION udas_limiter.record_store_circuit_result(
    text, boolean, integer, integer
) TO udas_limiter_grp;

GRANT EXECUTE ON FUNCTION udas_limiter.cleanup_expired_buckets(integer) TO
    udas_limiter_owner;

SET ROLE udas_migrator;

-- ===========================================================================
-- 7. DEFAULT PRIVILEGES: future objects in the schema inherit default-deny
--    (no PUBLIC). Migrator as owner creates new objects; no automatic grants
--    to capability roles. Deployment must explicitly grant on new objects.
-- ===========================================================================

ALTER DEFAULT PRIVILEGES IN SCHEMA udas REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas_system REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas_system REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas_limiter REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas_limiter REVOKE ALL ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas_meta REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA udas_meta REVOKE ALL ON FUNCTIONS FROM PUBLIC;

COMMENT ON TABLE udas.audit_events IS 'Immutable audit events; exporter SELECT only.';
COMMENT ON TABLE udas.audit_outbox IS 'Immutable audit outbox; exporter SELECT only.';
COMMENT ON TABLE udas.audit_outbox_delivery IS 'Mutable delivery metadata; exporter UPDATE only.';
COMMENT ON TABLE udas.audit_quarantine IS 'Quarantined/poison events; exporter SELECT only.';
COMMENT ON TABLE udas.audit_legal_holds IS 'Legal holds; exporter SELECT only.';
-- Note: COMMENT ON ROLE statements live in 00_bootstrap_roles.sql (executed as bootstrap superuser).
