-- UDAS M1.5 schema freeze — 70 forced RLS policies
SET ROLE udas_migrator;

ALTER TABLE udas.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenants_tenant_select ON udas.tenants
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (id = udas.current_tenant_uuid());
CREATE POLICY tenants_tenant_insert ON udas.tenants
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (id = udas.current_tenant_uuid());
CREATE POLICY tenants_tenant_update ON udas.tenants
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (id = udas.current_tenant_uuid())
    WITH CHECK (id = udas.current_tenant_uuid());

ALTER TABLE udas.administrators ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.administrators FORCE ROW LEVEL SECURITY;
CREATE POLICY administrators_tenant_select ON udas.administrators
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrators_tenant_insert ON udas.administrators
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrators_tenant_update ON udas.administrators
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.administrator_webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.administrator_webauthn_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY administrator_webauthn_credentials_tenant_select ON udas.administrator_webauthn_credentials
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_webauthn_credentials_tenant_insert ON udas.administrator_webauthn_credentials
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_webauthn_credentials_tenant_update ON udas.administrator_webauthn_credentials
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.administrator_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.administrator_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY administrator_sessions_tenant_select ON udas.administrator_sessions
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_sessions_tenant_insert ON udas.administrator_sessions
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_sessions_tenant_update ON udas.administrator_sessions
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.administrator_recovery_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.administrator_recovery_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY administrator_recovery_requests_tenant_select ON udas.administrator_recovery_requests
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_recovery_requests_tenant_insert ON udas.administrator_recovery_requests
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_recovery_requests_tenant_update ON udas.administrator_recovery_requests
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.administrator_recovery_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.administrator_recovery_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY administrator_recovery_approvals_tenant_select ON udas.administrator_recovery_approvals
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_recovery_approvals_tenant_insert ON udas.administrator_recovery_approvals
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY administrator_recovery_approvals_tenant_update ON udas.administrator_recovery_approvals
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.applications FORCE ROW LEVEL SECURITY;
CREATE POLICY applications_tenant_select ON udas.applications
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY applications_tenant_insert ON udas.applications
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY applications_tenant_update ON udas.applications
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.token_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.token_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY token_policies_tenant_select ON udas.token_policies
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY token_policies_tenant_insert ON udas.token_policies
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY token_policies_tenant_update ON udas.token_policies
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.policy_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_versions_tenant_select ON udas.policy_versions
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY policy_versions_tenant_insert ON udas.policy_versions
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY policy_versions_tenant_update ON udas.policy_versions
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.key_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.key_scopes FORCE ROW LEVEL SECURITY;
CREATE POLICY key_scopes_tenant_select ON udas.key_scopes
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY key_scopes_tenant_insert ON udas.key_scopes
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY key_scopes_tenant_update ON udas.key_scopes
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.key_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.key_registry FORCE ROW LEVEL SECURITY;
CREATE POLICY key_registry_tenant_select ON udas.key_registry
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY key_registry_tenant_insert ON udas.key_registry
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY key_registry_tenant_update ON udas.key_registry
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.application_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.application_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY application_credentials_tenant_select ON udas.application_credentials
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_credentials_tenant_insert ON udas.application_credentials
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_credentials_tenant_update ON udas.application_credentials
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.application_auth_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.application_auth_state FORCE ROW LEVEL SECURITY;
CREATE POLICY application_auth_state_tenant_select ON udas.application_auth_state
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_auth_state_tenant_insert ON udas.application_auth_state
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_auth_state_tenant_update ON udas.application_auth_state
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY credentials_tenant_select ON udas.credentials
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credentials_tenant_insert ON udas.credentials
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credentials_tenant_update ON udas.credentials
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.credential_verifiers ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.credential_verifiers FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_verifiers_tenant_select ON udas.credential_verifiers
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_verifiers_tenant_insert ON udas.credential_verifiers
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_verifiers_tenant_update ON udas.credential_verifiers
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY revocations_tenant_select ON udas.revocations
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY revocations_tenant_insert ON udas.revocations
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY revocations_tenant_update ON udas.revocations
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_tenant_select ON udas.audit_events
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_events_tenant_insert ON udas.audit_events
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_events_tenant_update ON udas.audit_events
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.audit_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.audit_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_outbox_tenant_select ON udas.audit_outbox
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_outbox_tenant_insert ON udas.audit_outbox
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_outbox_tenant_update ON udas.audit_outbox
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.audit_outbox_delivery ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.audit_outbox_delivery FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_outbox_delivery_tenant_select ON udas.audit_outbox_delivery
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_outbox_delivery_tenant_insert ON udas.audit_outbox_delivery
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_outbox_delivery_tenant_update ON udas.audit_outbox_delivery
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.audit_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.audit_quarantine FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_quarantine_tenant_select ON udas.audit_quarantine
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_quarantine_tenant_insert ON udas.audit_quarantine
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_quarantine_tenant_update ON udas.audit_quarantine
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.audit_legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.audit_legal_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_legal_holds_tenant_select ON udas.audit_legal_holds
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_legal_holds_tenant_insert ON udas.audit_legal_holds
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_legal_holds_tenant_update ON udas.audit_legal_holds
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_exporter_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.transition_gates ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.transition_gates FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_gates_tenant_select ON udas.transition_gates
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gates_tenant_insert ON udas.transition_gates
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gates_tenant_update ON udas.transition_gates
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.transition_gate_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.transition_gate_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_gate_targets_tenant_select ON udas.transition_gate_targets
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gate_targets_tenant_insert ON udas.transition_gate_targets
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gate_targets_tenant_update ON udas.transition_gate_targets
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.transition_gate_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.transition_gate_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY transition_gate_evidence_tenant_select ON udas.transition_gate_evidence
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gate_evidence_tenant_insert ON udas.transition_gate_evidence
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gate_evidence_tenant_update ON udas.transition_gate_evidence
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.operation_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.operation_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY operation_bindings_tenant_select ON udas.operation_bindings
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY operation_bindings_tenant_insert ON udas.operation_bindings
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY operation_bindings_tenant_update ON udas.operation_bindings
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.rotation_workflows ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.rotation_workflows FORCE ROW LEVEL SECURITY;
CREATE POLICY rotation_workflows_tenant_select ON udas.rotation_workflows
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY rotation_workflows_tenant_insert ON udas.rotation_workflows
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY rotation_workflows_tenant_update ON udas.rotation_workflows
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.credential_replacement_relations ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.credential_replacement_relations FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_replacement_relations_tenant_select ON udas.credential_replacement_relations
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_replacement_relations_tenant_insert ON udas.credential_replacement_relations
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_replacement_relations_tenant_update ON udas.credential_replacement_relations
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas.rotation_transition_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas.rotation_transition_events FORCE ROW LEVEL SECURITY;
CREATE POLICY rotation_transition_events_tenant_select ON udas.rotation_transition_events
    FOR SELECT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY rotation_transition_events_tenant_insert ON udas.rotation_transition_events
    FOR INSERT TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY rotation_transition_events_tenant_update ON udas.rotation_transition_events
    FOR UPDATE TO udas_runtime_shared_grp, udas_runtime_cell_grp, udas_control_shared_grp, udas_control_cell_grp, udas_recovery_grp, udas_migrator, udas_runtime_ops_owner, udas_control_ops_owner, udas_recovery_ops_owner, udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

CREATE POLICY operation_bindings_cleanup_delete ON udas.operation_bindings
    FOR DELETE TO udas_maintenance_owner
    USING (tenant_id = udas.current_tenant_uuid());

CREATE POLICY tenants_preauth_resolver_select ON udas.tenants
    FOR SELECT TO udas_auth_resolver_owner
    USING (true);
CREATE POLICY applications_preauth_resolver_select ON udas.applications
    FOR SELECT TO udas_auth_resolver_owner
    USING (true);
CREATE POLICY application_credentials_preauth_resolver_select ON udas.application_credentials
    FOR SELECT TO udas_auth_resolver_owner
    USING (true);

-- Dedicated limiter tables: forced RLS with limiter-owner-only access policies.
ALTER TABLE udas_limiter.global_buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_limiter.global_buckets FORCE ROW LEVEL SECURITY;
CREATE POLICY global_buckets_limiter_owner_all ON udas_limiter.global_buckets
    FOR ALL TO udas_limiter_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_limiter.store_circuit_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_limiter.store_circuit_state FORCE ROW LEVEL SECURITY;
CREATE POLICY store_circuit_state_limiter_owner_all ON udas_limiter.store_circuit_state
    FOR ALL TO udas_limiter_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_limiter.application_source_buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_limiter.application_source_buckets FORCE ROW LEVEL SECURITY;
CREATE POLICY application_source_buckets_limiter_owner_select ON udas_limiter.application_source_buckets
    FOR SELECT TO udas_limiter_owner, udas_migrator
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_source_buckets_limiter_owner_insert ON udas_limiter.application_source_buckets
    FOR INSERT TO udas_limiter_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_source_buckets_limiter_owner_update ON udas_limiter.application_source_buckets
    FOR UPDATE TO udas_limiter_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY application_source_buckets_limiter_owner_delete ON udas_limiter.application_source_buckets
    FOR DELETE TO udas_limiter_owner
    USING (tenant_id = udas.current_tenant_uuid());

ALTER TABLE udas_limiter.credential_buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_limiter.credential_buckets FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_buckets_limiter_owner_select ON udas_limiter.credential_buckets
    FOR SELECT TO udas_limiter_owner, udas_migrator
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_buckets_limiter_owner_insert ON udas_limiter.credential_buckets
    FOR INSERT TO udas_limiter_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_buckets_limiter_owner_update ON udas_limiter.credential_buckets
    FOR UPDATE TO udas_limiter_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credential_buckets_limiter_owner_delete ON udas_limiter.credential_buckets
    FOR DELETE TO udas_limiter_owner
    USING (tenant_id = udas.current_tenant_uuid());

-- System schema: forced RLS restricted to dedicated system/recovery/capability roles.
ALTER TABLE udas_system.platform_administrators ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.platform_administrators FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_administrators_system_roles_all ON udas_system.platform_administrators
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.platform_administrator_webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.platform_administrator_webauthn_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_administrator_webauthn_credentials_system_roles_all ON udas_system.platform_administrator_webauthn_credentials
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.platform_administrator_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.platform_administrator_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_administrator_sessions_system_roles_all ON udas_system.platform_administrator_sessions
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.platform_administrator_recovery_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.platform_administrator_recovery_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_administrator_recovery_requests_system_roles_all ON udas_system.platform_administrator_recovery_requests
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.platform_administrator_recovery_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.platform_administrator_recovery_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_administrator_recovery_approvals_system_roles_all ON udas_system.platform_administrator_recovery_approvals
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_key_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_key_registry FORCE ROW LEVEL SECURITY;
CREATE POLICY system_key_registry_system_roles_all ON udas_system.system_key_registry
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_transition_gates ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_transition_gates FORCE ROW LEVEL SECURITY;
CREATE POLICY system_transition_gates_system_roles_all ON udas_system.system_transition_gates
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_transition_gate_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_transition_gate_targets FORCE ROW LEVEL SECURITY;
CREATE POLICY system_transition_gate_targets_system_roles_all ON udas_system.system_transition_gate_targets
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_transition_gate_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_transition_gate_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY system_transition_gate_evidence_system_roles_all ON udas_system.system_transition_gate_evidence
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_operation_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_operation_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY system_operation_bindings_system_roles_all ON udas_system.system_operation_bindings
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY system_audit_events_system_roles_all ON udas_system.system_audit_events
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_audit_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_audit_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY system_audit_outbox_system_roles_all ON udas_system.system_audit_outbox
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_audit_outbox_delivery ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_audit_outbox_delivery FORCE ROW LEVEL SECURITY;
CREATE POLICY system_audit_outbox_delivery_system_roles_all ON udas_system.system_audit_outbox_delivery
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_audit_quarantine ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_audit_quarantine FORCE ROW LEVEL SECURITY;
CREATE POLICY system_audit_quarantine_system_roles_all ON udas_system.system_audit_quarantine
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);

ALTER TABLE udas_system.system_audit_legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE udas_system.system_audit_legal_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY system_audit_legal_holds_system_roles_all ON udas_system.system_audit_legal_holds
    FOR ALL TO udas_system_runtime_grp, udas_recovery_grp, udas_system_ops_owner, udas_recovery_ops_owner, udas_migrator
    USING (true) WITH CHECK (true);


-- Dedicated gate-phase SECURITY DEFINER owner (`udas_gate_ops_owner`) needs
-- tenant-scoped read access for trigger validation and controlled DML only on
-- gates, gate targets/evidence, operation bindings, and rotation event links.
-- Direct caller roles have no table DML grants on these objects.
CREATE POLICY tenants_gate_ops_select ON udas.tenants
    FOR SELECT TO udas_gate_ops_owner
    USING (id = udas.current_tenant_uuid());
CREATE POLICY applications_gate_ops_select ON udas.applications
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY credentials_gate_ops_select ON udas.credentials
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY key_registry_gate_ops_select ON udas.key_registry
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY key_scopes_gate_ops_select ON udas.key_scopes
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY rotation_workflows_gate_ops_select ON udas.rotation_workflows
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY audit_outbox_gate_ops_select ON udas.audit_outbox
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());

CREATE POLICY transition_gates_gate_ops_select ON udas.transition_gates
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gates_gate_ops_insert ON udas.transition_gates
    FOR INSERT TO udas_gate_ops_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gates_gate_ops_update ON udas.transition_gates
    FOR UPDATE TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

CREATE POLICY transition_gate_targets_gate_ops_select ON udas.transition_gate_targets
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gate_targets_gate_ops_insert ON udas.transition_gate_targets
    FOR INSERT TO udas_gate_ops_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

CREATE POLICY transition_gate_evidence_gate_ops_select ON udas.transition_gate_evidence
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY transition_gate_evidence_gate_ops_insert ON udas.transition_gate_evidence
    FOR INSERT TO udas_gate_ops_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

CREATE POLICY operation_bindings_gate_ops_select ON udas.operation_bindings
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY operation_bindings_gate_ops_insert ON udas.operation_bindings
    FOR INSERT TO udas_gate_ops_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
CREATE POLICY operation_bindings_gate_ops_update ON udas.operation_bindings
    FOR UPDATE TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid())
    WITH CHECK (tenant_id = udas.current_tenant_uuid());

CREATE POLICY rotation_transition_events_gate_ops_select ON udas.rotation_transition_events
    FOR SELECT TO udas_gate_ops_owner
    USING (tenant_id = udas.current_tenant_uuid());
CREATE POLICY rotation_transition_events_gate_ops_insert ON udas.rotation_transition_events
    FOR INSERT TO udas_gate_ops_owner
    WITH CHECK (tenant_id = udas.current_tenant_uuid());
