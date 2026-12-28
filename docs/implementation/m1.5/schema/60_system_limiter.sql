-- UDAS M1.5 schema freeze — 60 system schema and dedicated limiter store
SET ROLE udas_migrator;

CREATE TABLE udas_system.platform_administrators (
    admin_id uuid PRIMARY KEY,
    principal_ref text NOT NULL UNIQUE CHECK (char_length(principal_ref) BETWEEN 1 AND 256),
    display_name text NULL,
    role_ref text NOT NULL CHECK (char_length(role_ref) BETWEEN 1 AND 128),
    status text NOT NULL CHECK (status IN ('active', 'disabled', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz NULL,
    revoked_at timestamptz NULL,
    CONSTRAINT platform_administrators_status_time_chk CHECK (
        (status = 'active' AND disabled_at IS NULL AND revoked_at IS NULL)
        OR (status = 'disabled' AND disabled_at IS NOT NULL AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
ALTER TABLE udas_system.platform_administrators OWNER TO udas_migrator;

CREATE TABLE udas_system.platform_administrator_webauthn_credentials (
    admin_id uuid NOT NULL REFERENCES udas_system.platform_administrators(admin_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    credential_id bytea NOT NULL UNIQUE,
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
    PRIMARY KEY (admin_id, id),
    CONSTRAINT platform_webauthn_revocation_chk CHECK (
        (status = 'active' AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    )
);
ALTER TABLE udas_system.platform_administrator_webauthn_credentials OWNER TO udas_migrator;

CREATE TABLE udas_system.platform_administrator_sessions (
    admin_id uuid NOT NULL REFERENCES udas_system.platform_administrators(admin_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    webauthn_credential_id uuid NOT NULL,
    session_token_hash bytea NOT NULL UNIQUE CHECK (octet_length(session_token_hash) = 32),
    csrf_token_hash bytea NOT NULL CHECK (octet_length(csrf_token_hash) = 32),
    status text NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    step_up_at timestamptz NULL,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz NULL,
    PRIMARY KEY (admin_id, id),
    CONSTRAINT platform_sessions_webauthn_fk
        FOREIGN KEY (admin_id, webauthn_credential_id)
        REFERENCES udas_system.platform_administrator_webauthn_credentials(admin_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT platform_sessions_time_chk CHECK (
        idle_expires_at > created_at
        AND absolute_expires_at >= idle_expires_at
        AND last_seen_at >= created_at
        AND (step_up_at IS NULL OR (step_up_at >= created_at AND step_up_at <= absolute_expires_at))
        AND ((status = 'active' AND revoked_at IS NULL)
             OR (status IN ('revoked', 'expired') AND revoked_at IS NOT NULL))
    )
);
ALTER TABLE udas_system.platform_administrator_sessions OWNER TO udas_migrator;

CREATE TABLE udas_system.platform_administrator_recovery_requests (
    id uuid PRIMARY KEY,
    target_admin_id uuid NOT NULL REFERENCES udas_system.platform_administrators(admin_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    created_by_admin_id uuid NOT NULL REFERENCES udas_system.platform_administrators(admin_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    request_kind text NOT NULL
        CHECK (request_kind IN ('authenticator_replacement', 'account_recovery', 'breakglass_followup')),
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'expired')),
    required_approvals integer NOT NULL DEFAULT 2 CHECK (required_approvals >= 2),
    reason_code text NOT NULL CHECK (char_length(reason_code) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    decided_at timestamptz NULL,
    executed_at timestamptz NULL,
    CONSTRAINT platform_recovery_time_chk CHECK (
        expires_at > created_at
        AND (decided_at IS NULL OR (decided_at >= created_at AND decided_at <= expires_at))
        AND (executed_at IS NULL OR (status = 'executed' AND executed_at >= created_at))
    )
);
ALTER TABLE udas_system.platform_administrator_recovery_requests OWNER TO udas_migrator;

CREATE TABLE udas_system.platform_administrator_recovery_approvals (
    id uuid PRIMARY KEY,
    request_id uuid NOT NULL REFERENCES udas_system.platform_administrator_recovery_requests(id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    approver_admin_id uuid NOT NULL REFERENCES udas_system.platform_administrators(admin_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    decision text NOT NULL CHECK (decision IN ('approve', 'reject')),
    approval_evidence_ref text NOT NULL CHECK (char_length(approval_evidence_ref) BETWEEN 1 AND 256),
    approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (request_id, approver_admin_id)
);
ALTER TABLE udas_system.platform_administrator_recovery_approvals OWNER TO udas_migrator;

CREATE TABLE udas_system.system_key_registry (
    key_id uuid PRIMARY KEY,
    system_purpose text NOT NULL CHECK (system_purpose ~ '^[a-z][a-z0-9_.-]{2,63}$'
                                        AND system_purpose <> 'tenant-auth'),
    algorithm_profile text NOT NULL CHECK (algorithm_profile = 'hmac-sha-256/32'),
    provider_ref text NOT NULL UNIQUE,
    provider_native_version text NOT NULL CHECK (provider_native_version ~ '^[1-9][0-9]*$'),
    state text NOT NULL CHECK (state IN ('active', 'verify_only', 'retired')),
    registry_epoch bigint NOT NULL DEFAULT 1 CHECK (registry_epoch > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT system_key_provider_ref_chk CHECK (
        provider_ref ~ '^vault:[A-Za-z0-9][A-Za-z0-9._-]*:udas-system-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND provider_ref LIKE '%:udas-system-' || key_id::text
    )
);
ALTER TABLE udas_system.system_key_registry OWNER TO udas_migrator;
CREATE UNIQUE INDEX system_key_registry_one_active_per_purpose
    ON udas_system.system_key_registry (system_purpose)
    WHERE state = 'active';
CREATE INDEX system_key_registry_state_idx
    ON udas_system.system_key_registry (system_purpose, state);

CREATE TABLE udas_system.system_transition_gates (
    gate_id uuid PRIMARY KEY,
    event_id uuid NOT NULL UNIQUE,
    database_system_id uuid NOT NULL,
    event_type text NOT NULL CHECK (udas.is_registered_critical_event_type(event_type)),
    event_digest bytea NOT NULL CHECK (octet_length(event_digest) = 32),
    operation_ref text NOT NULL UNIQUE CHECK (char_length(operation_ref) BETWEEN 1 AND 256),
    actor_ref text NULL CHECK (actor_ref IS NULL OR char_length(actor_ref) BETWEEN 1 AND 256),
    scope_type text NOT NULL CHECK (scope_type IN ('system', 'system_key')),
    scope_system_key_id uuid NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'state_committed', 'finalized', 'aborted')),
    created_at_ms bigint NOT NULL CHECK (created_at_ms > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state_committed_at timestamptz NULL,
    finalized_at timestamptz NULL,
    aborted_at timestamptz NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT system_gates_scope_chk CHECK (
        (scope_type = 'system' AND scope_system_key_id IS NULL)
        OR (scope_type = 'system_key' AND scope_system_key_id IS NOT NULL)
    ),
    CONSTRAINT system_gates_time_chk CHECK (
        (status = 'pending' AND state_committed_at IS NULL AND finalized_at IS NULL AND aborted_at IS NULL)
        OR (status = 'state_committed' AND state_committed_at IS NOT NULL
            AND finalized_at IS NULL AND aborted_at IS NULL)
        OR (status = 'finalized' AND state_committed_at IS NOT NULL
            AND finalized_at IS NOT NULL AND aborted_at IS NULL AND finalized_at >= state_committed_at)
        OR (status = 'aborted' AND state_committed_at IS NULL
            AND finalized_at IS NULL AND aborted_at IS NOT NULL AND aborted_at >= created_at)
    )
);
ALTER TABLE udas_system.system_transition_gates OWNER TO udas_migrator;

CREATE TABLE udas_system.system_transition_gate_targets (
    gate_id uuid NOT NULL REFERENCES udas_system.system_transition_gates(gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    target_type text NOT NULL CHECK (target_type IN ('system', 'system_key', 'platform_administrator')),
    target_id uuid NOT NULL,
    target_sequence integer NOT NULL CHECK (target_sequence > 0),
    PRIMARY KEY (gate_id, target_type, target_id),
    UNIQUE (gate_id, target_sequence)
);
ALTER TABLE udas_system.system_transition_gate_targets OWNER TO udas_migrator;

CREATE TABLE udas_system.system_transition_gate_evidence (
    gate_id uuid NOT NULL REFERENCES udas_system.system_transition_gates(gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    phase_kind text NOT NULL
        CHECK (phase_kind IN ('intent_receipt', 'state_committed', 'association_receipt', 'finalization', 'abort_receipt')),
    ledger_id uuid NULL,
    record_seq bigint NULL CHECK (record_seq IS NULL OR record_seq > 0),
    record_hash bytea NULL CHECK (record_hash IS NULL OR octet_length(record_hash) = 32),
    checkpoint_seq bigint NULL CHECK (checkpoint_seq IS NULL OR checkpoint_seq > 0),
    checkpoint_hash bytea NULL CHECK (checkpoint_hash IS NULL OR octet_length(checkpoint_hash) = 32),
    receipt_canonical bytea NULL CHECK (receipt_canonical IS NULL OR octet_length(receipt_canonical) > 0),
    pg_txid xid8 NULL,
    pg_lsn pg_lsn NULL,
    outbox_event_id uuid NULL,
    outbox_payload_digest bytea NULL CHECK (outbox_payload_digest IS NULL OR octet_length(outbox_payload_digest) = 32),
    evidence_ref text NULL CHECK (evidence_ref IS NULL OR char_length(evidence_ref) BETWEEN 1 AND 256),
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (gate_id, phase_kind),
    CONSTRAINT system_gate_evidence_ira_chk CHECK (
        phase_kind NOT IN ('intent_receipt', 'association_receipt', 'abort_receipt')
        OR (ledger_id IS NOT NULL AND record_seq IS NOT NULL AND record_hash IS NOT NULL
            AND checkpoint_seq IS NOT NULL AND checkpoint_hash IS NOT NULL AND receipt_canonical IS NOT NULL)
    ),
    CONSTRAINT system_gate_evidence_state_chk CHECK (
        phase_kind <> 'state_committed'
        OR (pg_txid IS NOT NULL AND pg_lsn IS NOT NULL
            AND outbox_event_id IS NOT NULL AND outbox_payload_digest IS NOT NULL)
    ),
    CONSTRAINT system_gate_evidence_finalization_chk CHECK (
        phase_kind <> 'finalization' OR evidence_ref IS NOT NULL
    )
);
ALTER TABLE udas_system.system_transition_gate_evidence OWNER TO udas_migrator;

CREATE TABLE udas_system.system_operation_bindings (
    binding_id uuid PRIMARY KEY,
    operation_type text NOT NULL CHECK (udas.is_registered_critical_event_type(operation_type)),
    operation_ref text NOT NULL UNIQUE CHECK (char_length(operation_ref) BETWEEN 1 AND 256),
    idempotency_key uuid NULL UNIQUE,
    fingerprint_profile text NULL
        CHECK (fingerprint_profile IS NULL OR fingerprint_profile IN ('udas-issue-v1', 'udas-rotation-v1')),
    fingerprint_digest bytea NULL CHECK (fingerprint_digest IS NULL OR octet_length(fingerprint_digest) = 32),
    event_id uuid NOT NULL UNIQUE,
    gate_id uuid NOT NULL UNIQUE REFERENCES udas_system.system_transition_gates(gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'aborted')),
    result_refs jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(result_refs) = 'object'
               AND NOT udas.jsonb_has_forbidden_secret_key(result_refs)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz NULL,
    aborted_at timestamptz NULL,
    retention_until timestamptz NULL,
    CONSTRAINT system_bindings_idempotency_shape_chk CHECK (
        (idempotency_key IS NULL AND fingerprint_profile IS NULL AND fingerprint_digest IS NULL)
        OR (idempotency_key IS NOT NULL AND fingerprint_profile IS NOT NULL AND fingerprint_digest IS NOT NULL)
    ),
    CONSTRAINT system_bindings_status_time_chk CHECK (
        (status = 'pending' AND completed_at IS NULL AND aborted_at IS NULL)
        OR (status = 'completed' AND completed_at IS NOT NULL AND aborted_at IS NULL)
        OR (status = 'aborted' AND completed_at IS NULL AND aborted_at IS NOT NULL)
    )
);
ALTER TABLE udas_system.system_operation_bindings OWNER TO udas_migrator;

CREATE TABLE udas_system.system_audit_events (
    event_id uuid PRIMARY KEY,
    event_class text NOT NULL CHECK (event_class IN ('A', 'B', 'C', 'D', 'E')),
    event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
    actor_ref text NULL CHECK (actor_ref IS NULL OR char_length(actor_ref) BETWEEN 1 AND 256),
    operation_ref text NOT NULL CHECK (char_length(operation_ref) BETWEEN 1 AND 256),
    target_metadata jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(target_metadata) = 'object'
               AND NOT udas.jsonb_has_forbidden_secret_key(target_metadata)),
    payload_canonical bytea NOT NULL CHECK (octet_length(payload_canonical) > 0),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    event_digest bytea NULL CHECK (event_digest IS NULL OR octet_length(event_digest) = 32),
    created_at_ms bigint NOT NULL CHECK (created_at_ms > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT system_audit_class_a_chk CHECK (
        event_class <> 'A'
        OR (udas.is_registered_critical_event_type(event_type) AND event_digest IS NOT NULL)
    )
);
ALTER TABLE udas_system.system_audit_events OWNER TO udas_migrator;

CREATE TABLE udas_system.system_audit_outbox (
    outbox_id uuid PRIMARY KEY,
    audit_event_id uuid NOT NULL UNIQUE,
    event_id uuid NOT NULL UNIQUE,
    payload_canonical bytea NOT NULL CHECK (octet_length(payload_canonical) > 0),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT system_outbox_event_equal_chk CHECK (audit_event_id = event_id),
    CONSTRAINT system_outbox_audit_fk FOREIGN KEY (audit_event_id)
        REFERENCES udas_system.system_audit_events(event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas_system.system_audit_outbox OWNER TO udas_migrator;

CREATE TABLE udas_system.system_audit_outbox_delivery (
    outbox_id uuid PRIMARY KEY REFERENCES udas_system.system_audit_outbox(outbox_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    delivery_state text NOT NULL DEFAULT 'pending'
        CHECK (delivery_state IN ('pending', 'leased', 'delivered', 'quarantined')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    next_attempt_at timestamptz NULL,
    lease_owner text NULL CHECK (lease_owner IS NULL OR char_length(lease_owner) BETWEEN 1 AND 128),
    lease_until timestamptz NULL,
    sink_ack_ref text NULL CHECK (sink_ack_ref IS NULL OR char_length(sink_ack_ref) BETWEEN 1 AND 256),
    last_error_category text NULL
        CHECK (last_error_category IS NULL OR last_error_category ~ '^[a-z][a-z0-9_]{0,63}$'),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT system_delivery_lease_chk CHECK (
        (lease_owner IS NULL AND lease_until IS NULL)
        OR (delivery_state = 'leased' AND lease_owner IS NOT NULL AND lease_until IS NOT NULL)
    ),
    CONSTRAINT system_delivery_ack_chk CHECK (
        delivery_state <> 'delivered' OR sink_ack_ref IS NOT NULL
    )
);
ALTER TABLE udas_system.system_audit_outbox_delivery OWNER TO udas_migrator;

CREATE TABLE udas_system.system_audit_quarantine (
    id uuid PRIMARY KEY,
    outbox_id uuid NOT NULL REFERENCES udas_system.system_audit_outbox(outbox_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    reason_code text NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    evidence_ref text NOT NULL CHECK (char_length(evidence_ref) BETWEEN 1 AND 256),
    remediation_status text NOT NULL DEFAULT 'open'
        CHECK (remediation_status IN ('open', 'repaired', 'replaying', 'resolved')),
    quarantined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE udas_system.system_audit_quarantine OWNER TO udas_migrator;

CREATE TABLE udas_system.system_audit_legal_holds (
    id uuid PRIMARY KEY,
    hold_scope text NOT NULL CHECK (hold_scope IN ('system', 'event_class')),
    event_class text NULL CHECK (event_class IS NULL OR event_class IN ('A', 'B', 'C', 'D', 'E')),
    status text NOT NULL CHECK (status IN ('active', 'released')),
    reason_ref text NOT NULL CHECK (char_length(reason_ref) BETWEEN 1 AND 256),
    placed_by text NOT NULL CHECK (char_length(placed_by) BETWEEN 1 AND 256),
    placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_by text NULL CHECK (released_by IS NULL OR char_length(released_by) BETWEEN 1 AND 256),
    released_at timestamptz NULL,
    CONSTRAINT system_holds_shape_chk CHECK (
        (hold_scope = 'event_class' AND event_class IS NOT NULL)
        OR (hold_scope = 'system' AND event_class IS NULL)
    ),
    CONSTRAINT system_holds_status_chk CHECK (
        (status = 'active' AND released_by IS NULL AND released_at IS NULL)
        OR (status = 'released' AND released_by IS NOT NULL AND released_at IS NOT NULL
            AND released_at >= placed_at)
    )
);
ALTER TABLE udas_system.system_audit_legal_holds OWNER TO udas_migrator;

-- DEC-11 dedicated PostgreSQL limiter store. Numeric capacity/refill values are
-- supplied by deployment configuration at call time; none are defaulted here.
-- SSR-024 trade-off: application_source_buckets and credential_buckets carry
-- FKs to udas.tenants/applications/credentials, which acquire FOR KEY SHARE
-- locks on new-bucket inserts and reject unknown public IDs. Pre-auth traffic
-- MUST pass ingress/Redis/global_buckets limits before reaching these tables.
CREATE SCHEMA udas_limiter AUTHORIZATION udas_migrator;
REVOKE ALL ON SCHEMA udas_limiter FROM PUBLIC;
-- Temporary CREATE solely for ALTER FUNCTION ... OWNER TO udas_limiter_owner; revoked in 80_grants.sql.
GRANT CREATE ON SCHEMA udas_limiter TO udas_limiter_owner;

CREATE TABLE udas_limiter.global_buckets (
    bucket_kind text NOT NULL CHECK (bucket_kind IN ('pre_auth_global', 'pre_auth_source', 'pre_auth_route')),
    bucket_key text NOT NULL CHECK (char_length(bucket_key) BETWEEN 1 AND 256),
    token_count numeric(20, 6) NOT NULL CHECK (token_count >= 0),
    capacity numeric(20, 6) NOT NULL CHECK (capacity > 0),
    refill_tokens_per_second numeric(20, 6) NOT NULL CHECK (refill_tokens_per_second >= 0),
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (bucket_kind, bucket_key),
    CONSTRAINT global_buckets_bound_chk CHECK (
        token_count <= capacity AND expires_at > updated_at
    )
);
ALTER TABLE udas_limiter.global_buckets OWNER TO udas_migrator;

CREATE TABLE udas_limiter.application_source_buckets (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    application_id uuid NOT NULL,
    trusted_source_ip inet NOT NULL,
    token_count numeric(20, 6) NOT NULL CHECK (token_count >= 0),
    capacity numeric(20, 6) NOT NULL CHECK (capacity > 0),
    refill_tokens_per_second numeric(20, 6) NOT NULL CHECK (refill_tokens_per_second >= 0),
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, application_id, trusted_source_ip),
    CONSTRAINT application_source_buckets_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_source_buckets_bound_chk CHECK (
        token_count <= capacity AND expires_at > updated_at
    )
);
ALTER TABLE udas_limiter.application_source_buckets OWNER TO udas_migrator;
CREATE INDEX application_source_buckets_expiry_idx
    ON udas_limiter.application_source_buckets (tenant_id, expires_at);

CREATE TABLE udas_limiter.credential_buckets (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    credential_public_id text NOT NULL CHECK (credential_public_id ~ '^[A-Za-z0-9_-]{16}$'),
    token_count numeric(20, 6) NOT NULL CHECK (token_count >= 0),
    capacity numeric(20, 6) NOT NULL CHECK (capacity > 0),
    refill_tokens_per_second numeric(20, 6) NOT NULL CHECK (refill_tokens_per_second >= 0),
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, credential_public_id),
    CONSTRAINT credential_buckets_credential_fk
        FOREIGN KEY (tenant_id, credential_public_id)
        REFERENCES udas.credentials(tenant_id, public_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_buckets_bound_chk CHECK (
        token_count <= capacity AND expires_at > updated_at
    )
);
ALTER TABLE udas_limiter.credential_buckets OWNER TO udas_migrator;
CREATE INDEX credential_buckets_expiry_idx
    ON udas_limiter.credential_buckets (tenant_id, expires_at);

CREATE TABLE udas_limiter.store_circuit_state (
    store_name text PRIMARY KEY CHECK (store_name IN ('redis_global_preauth')),
    state text NOT NULL CHECK (state IN ('closed', 'open', 'half_open')),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    next_probe_at timestamptz NULL,
    failure_count integer NOT NULL DEFAULT 0 CHECK (failure_count >= 0)
);
ALTER TABLE udas_limiter.store_circuit_state OWNER TO udas_migrator;
