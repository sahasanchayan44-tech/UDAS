-- UDAS M1.5 schema freeze — 20 tenant identity, administrators, applications, policies
SET ROLE udas_migrator;

CREATE TABLE udas.tenants (
    id uuid PRIMARY KEY,
    slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    status text NOT NULL CHECK (status IN ('active', 'disabled')),
    auth_epoch bigint NOT NULL DEFAULT 1 CHECK (auth_epoch > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz NULL,
    disabled_reason_code text NULL,
    CONSTRAINT tenants_status_time_chk CHECK (
        (status = 'disabled' AND disabled_at IS NOT NULL AND disabled_reason_code IS NOT NULL)
        OR (status = 'active' AND disabled_at IS NULL AND disabled_reason_code IS NULL)
    )
);
ALTER TABLE udas.tenants OWNER TO udas_migrator;
COMMENT ON TABLE udas.tenants IS 'Tenant authority row; non-null tenant key is id; no nullable/global rows.';

CREATE TABLE udas.administrators (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    principal_ref text NOT NULL,
    display_name text NULL,
    role_ref text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'disabled', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz NULL,
    revoked_at timestamptz NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, principal_ref),
    CONSTRAINT administrators_status_time_chk CHECK (
        (status = 'active' AND disabled_at IS NULL AND revoked_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
ALTER TABLE udas.administrators OWNER TO udas_migrator;

CREATE TABLE udas.administrator_webauthn_credentials (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    administrator_id uuid NOT NULL,
    credential_id bytea NOT NULL,
    public_key_cose bytea NOT NULL,
    aaguid uuid NULL,
    sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    transports text NULL,
    user_verification_required boolean NOT NULL DEFAULT true CHECK (user_verification_required),
    backup_eligible boolean NOT NULL DEFAULT false,
    backup_state boolean NOT NULL DEFAULT false,
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz NULL,
    revoked_at timestamptz NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, administrator_id, id),
    UNIQUE (credential_id),
    CONSTRAINT administrator_webauthn_admin_fk
        FOREIGN KEY (tenant_id, administrator_id)
        REFERENCES udas.administrators(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT administrator_webauthn_revocation_chk CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
ALTER TABLE udas.administrator_webauthn_credentials OWNER TO udas_migrator;

CREATE TABLE udas.administrator_sessions (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    administrator_id uuid NOT NULL,
    webauthn_credential_id uuid NOT NULL,
    session_token_hash bytea NOT NULL CHECK (octet_length(session_token_hash) = 32),
    csrf_token_hash bytea NOT NULL CHECK (octet_length(csrf_token_hash) = 32),
    status text NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    step_up_at timestamptz NULL,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (session_token_hash),
    CONSTRAINT administrator_sessions_admin_fk
        FOREIGN KEY (tenant_id, administrator_id)
        REFERENCES udas.administrators(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT administrator_sessions_webauthn_fk
        FOREIGN KEY (tenant_id, administrator_id, webauthn_credential_id)
        REFERENCES udas.administrator_webauthn_credentials(tenant_id, administrator_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT administrator_sessions_time_chk CHECK (
        idle_expires_at > created_at
        AND absolute_expires_at >= idle_expires_at
        AND last_seen_at >= created_at
        AND (step_up_at IS NULL OR (step_up_at >= created_at AND step_up_at <= absolute_expires_at))
        AND ((status = 'active' AND revoked_at IS NULL)
             OR (status IN ('revoked', 'expired') AND revoked_at IS NOT NULL))
    )
);
ALTER TABLE udas.administrator_sessions OWNER TO udas_migrator;

CREATE TABLE udas.administrator_recovery_requests (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    target_administrator_id uuid NOT NULL,
    created_by_administrator_id uuid NOT NULL,
    request_kind text NOT NULL CHECK (request_kind IN ('authenticator_replacement', 'account_recovery', 'breakglass_followup')),
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'expired')),
    required_approvals integer NOT NULL DEFAULT 2 CHECK (required_approvals >= 2),
    reason_code text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    decided_at timestamptz NULL,
    executed_at timestamptz NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT administrator_recovery_target_fk
        FOREIGN KEY (tenant_id, target_administrator_id)
        REFERENCES udas.administrators(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT administrator_recovery_creator_fk
        FOREIGN KEY (tenant_id, created_by_administrator_id)
        REFERENCES udas.administrators(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT administrator_recovery_time_chk CHECK (
        expires_at > created_at
        AND (decided_at IS NULL OR (decided_at >= created_at AND decided_at <= expires_at))
        AND (executed_at IS NULL OR (status = 'executed' AND executed_at >= created_at))
    )
);
ALTER TABLE udas.administrator_recovery_requests OWNER TO udas_migrator;

CREATE TABLE udas.administrator_recovery_approvals (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    request_id uuid NOT NULL,
    approver_administrator_id uuid NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approve', 'reject')),
    approval_evidence_ref text NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, request_id, approver_administrator_id),
    CONSTRAINT administrator_recovery_approval_request_fk
        FOREIGN KEY (tenant_id, request_id)
        REFERENCES udas.administrator_recovery_requests(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT administrator_recovery_approval_approver_fk
        FOREIGN KEY (tenant_id, approver_administrator_id)
        REFERENCES udas.administrators(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.administrator_recovery_approvals OWNER TO udas_migrator;

CREATE TABLE udas.applications (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    slug text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name text NOT NULL,
    client_type text NOT NULL CHECK (client_type IN ('confidential', 'public')),
    status text NOT NULL CHECK (status IN ('active', 'disabled')),
    auth_epoch bigint NOT NULL DEFAULT 1 CHECK (auth_epoch > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz NULL,
    disabled_reason_code text NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, slug),
    CONSTRAINT applications_status_time_chk CHECK (
        (status = 'active' AND disabled_at IS NULL AND disabled_reason_code IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL AND disabled_reason_code IS NOT NULL)
    )
);
ALTER TABLE udas.applications OWNER TO udas_migrator;

CREATE TABLE udas.token_policies (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    application_id uuid NULL,
    scope_type text NOT NULL CHECK (scope_type IN ('global', 'application')),
    protocol text NOT NULL CHECK (protocol = 'bearer'),
    name text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'archived')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT token_policies_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT token_policies_scope_shape_chk CHECK (
        (scope_type = 'global' AND application_id IS NULL)
        OR (scope_type = 'application' AND application_id IS NOT NULL)
    )
);
ALTER TABLE udas.token_policies OWNER TO udas_migrator;
CREATE UNIQUE INDEX token_policies_one_active_global
    ON udas.token_policies (tenant_id, protocol)
    WHERE scope_type = 'global' AND status = 'active';
CREATE UNIQUE INDEX token_policies_one_active_application
    ON udas.token_policies (tenant_id, application_id, protocol)
    WHERE scope_type = 'application' AND status = 'active';

CREATE TABLE udas.policy_versions (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    policy_id uuid NOT NULL,
    application_id uuid NULL,
    scope_type text NOT NULL CHECK (scope_type IN ('global', 'application')),
    version_no integer NOT NULL CHECK (version_no > 0),
    config_snapshot jsonb NOT NULL CHECK (jsonb_typeof(config_snapshot) = 'object'),
    snapshot_digest bytea NOT NULL CHECK (octet_length(snapshot_digest) = 32),
    schema_version text NOT NULL,
    automatic_rotation_allowed boolean NOT NULL DEFAULT false,
    min_rotation_interval_seconds bigint NULL CHECK (min_rotation_interval_seconds IS NULL OR min_rotation_interval_seconds > 0),
    max_rotation_interval_seconds bigint NULL CHECK (max_rotation_interval_seconds IS NULL OR max_rotation_interval_seconds > 0),
    automatic_rotation_enabled boolean NOT NULL DEFAULT false,
    rotation_interval_seconds bigint NULL CHECK (rotation_interval_seconds IS NULL OR rotation_interval_seconds > 0),
    rotation_grace_seconds integer NULL CHECK (rotation_grace_seconds IS NULL OR rotation_grace_seconds >= 0),
    credential_rotation_grace_seconds integer NULL CHECK (credential_rotation_grace_seconds IS NULL OR credential_rotation_grace_seconds >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, policy_id, version_no),
    CONSTRAINT policy_versions_policy_fk
        FOREIGN KEY (tenant_id, policy_id)
        REFERENCES udas.token_policies(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT policy_versions_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT policy_versions_scope_shape_chk CHECK (
        (scope_type = 'global' AND application_id IS NULL)
        OR (scope_type = 'application' AND application_id IS NOT NULL)
    ),
    CONSTRAINT policy_versions_rotation_shape_chk CHECK (
        (scope_type = 'global'
         AND automatic_rotation_enabled = false
         AND rotation_interval_seconds IS NULL
         AND (automatic_rotation_allowed = false
              OR (min_rotation_interval_seconds IS NOT NULL
                  AND max_rotation_interval_seconds IS NOT NULL
                  AND min_rotation_interval_seconds <= max_rotation_interval_seconds)))
        OR
        (scope_type = 'application'
         AND automatic_rotation_allowed = false
         AND min_rotation_interval_seconds IS NULL
         AND max_rotation_interval_seconds IS NULL
         AND (automatic_rotation_enabled = false
              OR (rotation_interval_seconds IS NOT NULL
                  AND credential_rotation_grace_seconds IS NOT NULL
                  AND credential_rotation_grace_seconds < rotation_interval_seconds)))
    )
);
ALTER TABLE udas.policy_versions OWNER TO udas_migrator;
COMMENT ON COLUMN udas.policy_versions.rotation_grace_seconds IS
    'DEC-08 key-rotation overlap grace ONLY; distinct from automatic bearer credential rotation overlap (SSR-021).';
COMMENT ON COLUMN udas.policy_versions.credential_rotation_grace_seconds IS
    'Automatic bearer credential rotation overlap grace seconds; distinct from key-rotation rotation_grace_seconds (SSR-021).';
COMMENT ON COLUMN udas.policy_versions.rotation_interval_seconds IS
    'Approved automatic bearer credential rotation interval; distinct from both grace fields.';

CREATE INDEX policy_versions_policy_lookup
    ON udas.policy_versions (tenant_id, policy_id, version_no DESC);
CREATE INDEX policy_versions_application_lookup
    ON udas.policy_versions (tenant_id, application_id, created_at DESC)
    WHERE application_id IS NOT NULL;
