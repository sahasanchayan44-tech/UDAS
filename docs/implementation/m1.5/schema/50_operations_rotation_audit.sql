-- UDAS M1.5 schema freeze — 50 audit/outbox, gates, operations, rotation, retention
SET ROLE udas_migrator;

CREATE FUNCTION udas.jsonb_has_forbidden_secret_key(value jsonb)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    k text;
    child jsonb;
BEGIN
    IF jsonb_typeof(value) = 'object' THEN
        FOR k, child IN SELECT e.key, e.value FROM jsonb_each(jsonb_has_forbidden_secret_key.value) AS e
        LOOP
            IF lower(k) = ANY (ARRAY[
                'secret', 'token', 'plaintext', 'verifier', 'verifier_hash',
                'verifier_tag', 'raw_key', 'hmac_input', 'hmac_tag', 'password',
                'session_token', 'app_secret', 'bearer_token', 'private_key',
                'api_key', 'delivery_secret', 'refresh_token', 'signing_key',
                'client_secret', 'access_token', 'raw_secret', 'credential_secret',
                'bearer_token_raw', 'app_key_secret', 'secret_value'
            ]) THEN
                RETURN true;
            END IF;
            IF udas.jsonb_has_forbidden_secret_key(child) THEN
                RETURN true;
            END IF;
        END LOOP;
    ELSIF jsonb_typeof(value) = 'array' THEN
        FOR child IN SELECT a.value FROM jsonb_array_elements(jsonb_has_forbidden_secret_key.value) AS a
        LOOP
            IF udas.jsonb_has_forbidden_secret_key(child) THEN
                RETURN true;
            END IF;
        END LOOP;
    ELSIF jsonb_typeof(value) = 'string' THEN
        IF (value #>> '{}') ~ 'udas_b1_[A-Za-z0-9_-]{16}_' THEN
            RETURN true;
        END IF;
    END IF;
    RETURN false;
END;
$$;
ALTER FUNCTION udas.jsonb_has_forbidden_secret_key(jsonb) OWNER TO udas_migrator;

-- Event taxonomy is closed for the baseline freeze. It includes every event in
-- docs 17 and all four approved rotation events without renaming or omission.
CREATE FUNCTION udas.is_registered_critical_event_type(value text)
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

create table udas.audit_events (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_id uuid NOT NULL,
    event_class text NOT NULL CHECK (event_class IN ('A', 'B', 'C', 'D', 'E')),
    event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
    actor_ref text NULL,
    operation_ref text NOT NULL CHECK (char_length(operation_ref) BETWEEN 1 AND 256),
    target_metadata jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(target_metadata) = 'object'
               AND NOT udas.jsonb_has_forbidden_secret_key(target_metadata)),
    payload_canonical bytea NOT NULL CHECK (octet_length(payload_canonical) > 0),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    event_digest bytea NULL CHECK (event_digest IS NULL OR octet_length(event_digest) = 32),
    created_at_ms bigint NOT NULL CHECK (created_at_ms > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (event_id),
    CONSTRAINT audit_events_class_a_event_chk CHECK (
        event_class <> 'A'
        OR (udas.is_registered_critical_event_type(event_type) AND event_digest IS NOT NULL)
    ),
    CONSTRAINT audit_events_actor_chk CHECK (
        actor_ref IS NULL OR char_length(actor_ref) BETWEEN 1 AND 256
    )
);
ALTER TABLE udas.audit_events OWNER TO udas_migrator;
COMMENT ON TABLE udas.audit_events IS
    'Append-only tenant audit events. Class A critical events are never sampled/dropped and carry event_digest.';

CREATE INDEX audit_events_tenant_created_idx
    ON udas.audit_events (tenant_id, created_at);
CREATE INDEX audit_events_tenant_class_created_idx
    ON udas.audit_events (tenant_id, event_class, created_at);
CREATE INDEX audit_events_tenant_operation_idx
    ON udas.audit_events (tenant_id, operation_ref);
CREATE INDEX audit_events_tenant_type_created_idx
    ON udas.audit_events (tenant_id, event_type, created_at);

CREATE TABLE udas.audit_outbox (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    outbox_id uuid NOT NULL,
    audit_event_id uuid NOT NULL,
    event_id uuid NOT NULL,
    payload_canonical bytea NOT NULL CHECK (octet_length(payload_canonical) > 0),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, outbox_id),
    UNIQUE (tenant_id, audit_event_id),
    UNIQUE (tenant_id, event_id),
    CONSTRAINT audit_outbox_event_equal_chk CHECK (audit_event_id = event_id),
    CONSTRAINT audit_outbox_audit_fk
        FOREIGN KEY (tenant_id, audit_event_id)
        REFERENCES udas.audit_events(tenant_id, event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.audit_outbox OWNER TO udas_migrator;
COMMENT ON TABLE udas.audit_outbox IS
    'Immutable transactional outbox payload for independent async at-least-once export; distinct from IRA.';

CREATE INDEX audit_outbox_tenant_created_idx
    ON udas.audit_outbox (tenant_id, created_at);

CREATE TABLE udas.audit_outbox_delivery (
    tenant_id uuid NOT NULL,
    outbox_id uuid NOT NULL,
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
    PRIMARY KEY (tenant_id, outbox_id),
    CONSTRAINT audit_outbox_delivery_outbox_fk
        FOREIGN KEY (tenant_id, outbox_id)
        REFERENCES udas.audit_outbox(tenant_id, outbox_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT audit_outbox_delivery_lease_chk CHECK (
        (lease_owner IS NULL AND lease_until IS NULL)
        OR (delivery_state = 'leased' AND lease_owner IS NOT NULL AND lease_until IS NOT NULL)
    ),
    CONSTRAINT audit_outbox_delivery_ack_chk CHECK (
        delivery_state <> 'delivered' OR sink_ack_ref IS NOT NULL
    )
);
ALTER TABLE udas.audit_outbox_delivery OWNER TO udas_migrator;
COMMENT ON TABLE udas.audit_outbox_delivery IS
    'Mutable exporter-only delivery metadata; immutable payload remains in udas.audit_outbox.';

CREATE INDEX audit_outbox_delivery_due_idx
    ON udas.audit_outbox_delivery (tenant_id, delivery_state, next_attempt_at);

CREATE TABLE udas.audit_quarantine (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    outbox_id uuid NOT NULL,
    reason_code text NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    evidence_ref text NOT NULL CHECK (char_length(evidence_ref) BETWEEN 1 AND 256),
    remediation_status text NOT NULL DEFAULT 'open'
        CHECK (remediation_status IN ('open', 'repaired', 'replaying', 'resolved')),
    quarantined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT audit_quarantine_outbox_fk
        FOREIGN KEY (tenant_id, outbox_id)
        REFERENCES udas.audit_outbox(tenant_id, outbox_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.audit_quarantine OWNER TO udas_migrator;
CREATE INDEX audit_quarantine_outbox_idx
    ON udas.audit_quarantine (tenant_id, outbox_id);

CREATE TABLE udas.audit_legal_holds (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    hold_scope text NOT NULL CHECK (hold_scope IN ('tenant', 'event_class')),
    event_class text NULL CHECK (event_class IS NULL OR event_class IN ('A', 'B', 'C', 'D', 'E')),
    status text NOT NULL CHECK (status IN ('active', 'released')),
    reason_ref text NOT NULL CHECK (char_length(reason_ref) BETWEEN 1 AND 256),
    placed_by text NOT NULL CHECK (char_length(placed_by) BETWEEN 1 AND 256),
    placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_by text NULL CHECK (released_by IS NULL OR char_length(released_by) BETWEEN 1 AND 256),
    released_at timestamptz NULL,
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT audit_legal_holds_shape_chk CHECK (
        (hold_scope = 'tenant' AND event_class IS NULL)
        OR (hold_scope = 'event_class' AND event_class IS NOT NULL)
    ),
    CONSTRAINT audit_legal_holds_status_chk CHECK (
        (status = 'active' AND released_by IS NULL AND released_at IS NULL)
        OR (status = 'released' AND released_by IS NOT NULL AND released_at IS NOT NULL
            AND released_at >= placed_at)
    )
);
ALTER TABLE udas.audit_legal_holds OWNER TO udas_migrator;

CREATE TABLE udas.transition_gates (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    gate_id uuid NOT NULL,
    event_id uuid NOT NULL,
    database_system_id uuid NOT NULL,
    event_type text NOT NULL CHECK (udas.is_registered_critical_event_type(event_type)),
    event_digest bytea NOT NULL CHECK (octet_length(event_digest) = 32),
    operation_ref text NOT NULL CHECK (char_length(operation_ref) BETWEEN 1 AND 256),
    actor_ref text NULL CHECK (actor_ref IS NULL OR char_length(actor_ref) BETWEEN 1 AND 256),
    scope_type text NOT NULL CHECK (scope_type IN ('tenant', 'application', 'credential', 'key_scope', 'key')),
    scope_application_id uuid NULL,
    scope_credential_id uuid NULL,
    scope_key_id uuid NULL,
    scope_key_scope_id uuid NULL,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'state_committed', 'finalized', 'aborted')),
    created_at_ms bigint NOT NULL CHECK (created_at_ms > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state_committed_at timestamptz NULL,
    finalized_at timestamptz NULL,
    aborted_at timestamptz NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, gate_id),
    UNIQUE (tenant_id, event_id),
    UNIQUE (gate_id),
    UNIQUE (event_id),
    CONSTRAINT transition_gates_scope_shape_chk CHECK (
        (scope_type = 'tenant'
         AND scope_application_id IS NULL AND scope_credential_id IS NULL
         AND scope_key_id IS NULL AND scope_key_scope_id IS NULL)
        OR (scope_type = 'application'
            AND scope_application_id IS NOT NULL AND scope_credential_id IS NULL
            AND scope_key_id IS NULL AND scope_key_scope_id IS NULL)
        OR (scope_type = 'credential'
            AND scope_application_id IS NOT NULL AND scope_credential_id IS NOT NULL
            AND scope_key_id IS NULL AND scope_key_scope_id IS NULL)
        OR (scope_type = 'key'
            AND scope_application_id IS NULL AND scope_credential_id IS NULL
            AND scope_key_id IS NOT NULL AND scope_key_scope_id IS NULL)
        OR (scope_type = 'key_scope'
            AND scope_application_id IS NULL AND scope_credential_id IS NULL
            AND scope_key_id IS NULL AND scope_key_scope_id IS NOT NULL)
    ),
    CONSTRAINT transition_gates_time_chk CHECK (
        (status = 'pending'
         AND state_committed_at IS NULL AND finalized_at IS NULL AND aborted_at IS NULL)
        OR (status = 'state_committed'
            AND state_committed_at IS NOT NULL AND finalized_at IS NULL AND aborted_at IS NULL)
        OR (status = 'finalized'
            AND state_committed_at IS NOT NULL AND finalized_at IS NOT NULL
            AND aborted_at IS NULL AND finalized_at >= state_committed_at)
        OR (status = 'aborted'
            AND state_committed_at IS NULL AND finalized_at IS NULL
            AND aborted_at IS NOT NULL AND aborted_at >= created_at)
    )
);
ALTER TABLE udas.transition_gates OWNER TO udas_migrator;
COMMENT ON TABLE udas.transition_gates IS
    'Durable pending-deny gate metadata; not a credential lifecycle status. No timeout clears a gate.';

CREATE INDEX transition_gates_tenant_status_idx
    ON udas.transition_gates (tenant_id, status);
CREATE INDEX transition_gates_tenant_type_status_idx
    ON udas.transition_gates (tenant_id, event_type, status);
CREATE INDEX transition_gates_operation_ref_idx
    ON udas.transition_gates (tenant_id, operation_ref);

CREATE TABLE udas.transition_gate_targets (
    tenant_id uuid NOT NULL,
    gate_id uuid NOT NULL,
    target_type text NOT NULL
        CHECK (target_type IN ('tenant', 'application', 'credential', 'key_scope', 'key')),
    target_id uuid NOT NULL,
    application_id uuid NULL,
    target_sequence integer NOT NULL CHECK (target_sequence > 0),
    PRIMARY KEY (tenant_id, gate_id, target_type, target_id),
    UNIQUE (tenant_id, gate_id, target_sequence),
    CONSTRAINT transition_gate_targets_gate_fk
        FOREIGN KEY (tenant_id, gate_id)
        REFERENCES udas.transition_gates(tenant_id, gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT transition_gate_targets_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.transition_gate_targets OWNER TO udas_migrator;

CREATE INDEX transition_gate_targets_target_idx
    ON udas.transition_gate_targets (tenant_id, target_type, target_id, gate_id);

CREATE TABLE udas.transition_gate_evidence (
    tenant_id uuid NOT NULL,
    gate_id uuid NOT NULL,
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
    PRIMARY KEY (tenant_id, gate_id, phase_kind),
    CONSTRAINT transition_gate_evidence_gate_fk
        FOREIGN KEY (tenant_id, gate_id)
        REFERENCES udas.transition_gates(tenant_id, gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT transition_gate_evidence_outbox_fk
        FOREIGN KEY (tenant_id, outbox_event_id)
        REFERENCES udas.audit_outbox(tenant_id, event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT transition_gate_evidence_ira_phase_chk CHECK (
        phase_kind NOT IN ('intent_receipt', 'association_receipt', 'abort_receipt')
        OR (ledger_id IS NOT NULL AND record_seq IS NOT NULL AND record_hash IS NOT NULL
            AND checkpoint_seq IS NOT NULL AND checkpoint_hash IS NOT NULL
            AND receipt_canonical IS NOT NULL)
    ),
    CONSTRAINT transition_gate_evidence_state_chk CHECK (
        phase_kind <> 'state_committed'
        OR (pg_txid IS NOT NULL AND pg_lsn IS NOT NULL
            AND outbox_event_id IS NOT NULL AND outbox_payload_digest IS NOT NULL)
    ),
    CONSTRAINT transition_gate_evidence_finalization_chk CHECK (
        phase_kind <> 'finalization' OR evidence_ref IS NOT NULL
    )
);
ALTER TABLE udas.transition_gate_evidence OWNER TO udas_migrator;
COMMENT ON TABLE udas.transition_gate_evidence IS
    'Append-only verified phase evidence for gates (IRA receipts, PG tx/LSN/outbox, finalize/abort references).';

CREATE INDEX transition_gate_evidence_gate_idx
    ON udas.transition_gate_evidence (tenant_id, gate_id);

CREATE TABLE udas.operation_bindings (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    binding_id uuid NOT NULL,
    application_id uuid NULL,
    operation_type text NOT NULL CHECK (udas.is_registered_critical_event_type(operation_type)),
    operation_ref text NOT NULL CHECK (char_length(operation_ref) BETWEEN 1 AND 256),
    idempotency_key uuid NULL,
    fingerprint_profile text NULL
        CHECK (fingerprint_profile IS NULL OR fingerprint_profile IN ('udas-issue-v1', 'udas-rotation-v1')),
    fingerprint_digest bytea NULL CHECK (fingerprint_digest IS NULL OR octet_length(fingerprint_digest) = 32),
    event_id uuid NOT NULL,
    gate_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'aborted')),
    result_credential_id uuid NULL,
    result_public_id text NULL CHECK (result_public_id IS NULL OR result_public_id ~ '^[A-Za-z0-9_-]{16}$'),
    result_refs jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(result_refs) = 'object'
               AND NOT udas.jsonb_has_forbidden_secret_key(result_refs)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz NULL,
    aborted_at timestamptz NULL,
    retention_until timestamptz NULL,
    PRIMARY KEY (tenant_id, binding_id),
    UNIQUE (binding_id),
    UNIQUE (tenant_id, operation_ref),
    UNIQUE (tenant_id, event_id),
    UNIQUE (tenant_id, gate_id),
    UNIQUE (event_id),
    UNIQUE (gate_id),
    CONSTRAINT operation_bindings_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT operation_bindings_gate_fk
        FOREIGN KEY (tenant_id, gate_id)
        REFERENCES udas.transition_gates(tenant_id, gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT operation_bindings_result_credential_fk
        FOREIGN KEY (tenant_id, application_id, result_credential_id)
        REFERENCES udas.credentials(tenant_id, application_id, credential_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT operation_bindings_idempotency_shape_chk CHECK (
        (idempotency_key IS NULL
         AND (fingerprint_profile IS NULL) = (fingerprint_digest IS NULL))
        OR (idempotency_key IS NOT NULL
            AND application_id IS NOT NULL
            AND fingerprint_profile IS NOT NULL
            AND fingerprint_digest IS NOT NULL)
    ),
    CONSTRAINT operation_bindings_result_shape_chk CHECK (
        (result_credential_id IS NULL) = (result_public_id IS NULL)
        AND (result_credential_id IS NULL OR application_id IS NOT NULL)
    ),
    CONSTRAINT operation_bindings_status_time_chk CHECK (
        (status = 'pending' AND completed_at IS NULL AND aborted_at IS NULL)
        OR (status = 'completed' AND completed_at IS NOT NULL AND aborted_at IS NULL)
        OR (status = 'aborted' AND completed_at IS NULL AND aborted_at IS NOT NULL)
    )
);
ALTER TABLE udas.operation_bindings OWNER TO udas_migrator;
COMMENT ON TABLE udas.operation_bindings IS
    'S1 operation binding and scoped idempotency handle for critical operations; no plaintext token/secret fields.';

CREATE UNIQUE INDEX operation_bindings_scoped_idempotency
    ON udas.operation_bindings (tenant_id, application_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX operation_bindings_operation_lookup
    ON udas.operation_bindings (tenant_id, application_id, operation_type, created_at);
CREATE INDEX operation_bindings_cleanup_due
    ON udas.operation_bindings (retention_until)
    WHERE status IN ('completed', 'aborted');
CREATE INDEX operation_bindings_pending_gate
    ON udas.operation_bindings (tenant_id, gate_id)
    WHERE status = 'pending';

CREATE TABLE udas.rotation_workflows (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    rotation_id uuid NOT NULL,
    application_id uuid NOT NULL,
    old_credential_id uuid NOT NULL,
    reserved_replacement_credential_id uuid NOT NULL,
    trigger_kind text NOT NULL CHECK (trigger_kind IN ('scheduled', 'manual')),
    rotation_mode text NOT NULL CHECK (rotation_mode IN ('zero_overlap', 'grace')),
    workflow_state text NOT NULL DEFAULT 'requested'
        CHECK (workflow_state IN (
            'requested', 'replacement_created', 'issuance_completed',
            'activation_pending', 'activation_committed', 'active_grace',
            'completed', 'aborted', 'indeterminate'
        )),
    policy_version_id uuid NOT NULL,
    effective_interval_seconds integer NOT NULL CHECK (effective_interval_seconds > 0),
    effective_grace_seconds integer NOT NULL CHECK (effective_grace_seconds >= 0),
    request_binding_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz NULL,
    aborted_at timestamptz NULL,
    PRIMARY KEY (tenant_id, rotation_id),
    UNIQUE (rotation_id),
    UNIQUE (tenant_id, reserved_replacement_credential_id),
    UNIQUE (tenant_id, request_binding_id),
    UNIQUE (tenant_id, rotation_id, old_credential_id, reserved_replacement_credential_id),
    CONSTRAINT rotation_workflows_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_workflows_old_credential_fk
        FOREIGN KEY (tenant_id, application_id, old_credential_id)
        REFERENCES udas.credentials(tenant_id, application_id, credential_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_workflows_policy_version_fk
        FOREIGN KEY (tenant_id, policy_version_id)
        REFERENCES udas.policy_versions(tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_workflows_binding_fk
        FOREIGN KEY (tenant_id, request_binding_id)
        REFERENCES udas.operation_bindings(tenant_id, binding_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_workflows_ids_chk CHECK (old_credential_id <> reserved_replacement_credential_id),
    CONSTRAINT rotation_workflows_grace_chk CHECK (
        effective_grace_seconds < effective_interval_seconds
        AND ((rotation_mode = 'zero_overlap' AND effective_grace_seconds = 0)
             OR (rotation_mode = 'grace' AND effective_grace_seconds > 0))
    ),
    CONSTRAINT rotation_workflows_terminal_chk CHECK (
        (workflow_state = 'completed' AND completed_at IS NOT NULL AND aborted_at IS NULL)
        OR (workflow_state = 'aborted' AND aborted_at IS NOT NULL AND completed_at IS NULL)
        OR (workflow_state NOT IN ('completed', 'aborted')
            AND completed_at IS NULL AND aborted_at IS NULL)
    )
);
ALTER TABLE udas.rotation_workflows OWNER TO udas_migrator;
COMMENT ON TABLE udas.rotation_workflows IS
    'Durable rotation workflow (stable rotation_id, reserved replacement UUID, idempotency binding, explicit S1-S5 workflow states).';
COMMENT ON COLUMN udas.rotation_workflows.reserved_replacement_credential_id IS
    'Allocated at S1; deliberately no FK to credentials until S3 insertion validates equality.';

CREATE UNIQUE INDEX rotation_workflows_one_open_per_old
    ON udas.rotation_workflows (tenant_id, old_credential_id)
    WHERE workflow_state NOT IN ('completed', 'aborted');
CREATE INDEX rotation_workflows_old_idx
    ON udas.rotation_workflows (tenant_id, old_credential_id, workflow_state);
CREATE INDEX rotation_workflows_application_state_idx
    ON udas.rotation_workflows (tenant_id, application_id, workflow_state);

CREATE TABLE udas.credential_replacement_relations (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    rotation_id uuid NOT NULL,
    application_id uuid NOT NULL,
    old_credential_id uuid NOT NULL,
    replacement_credential_id uuid NOT NULL,
    rotation_mode text NOT NULL CHECK (rotation_mode IN ('zero_overlap', 'grace')),
    disposition text NOT NULL DEFAULT 'issued'
        CHECK (disposition IN (
            'issued', 'activation_pending', 'zero_overlap_pending', 'active_grace',
            'zero_overlap_completed', 'grace_completed', 'aborted', 'revoked', 'indeterminate'
        )),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    activated_at timestamptz NULL,
    grace_deadline_at timestamptz NULL,
    terminal_at timestamptz NULL,
    terminal_event_id uuid NULL,
    terminal_reason_code text NULL
        CHECK (terminal_reason_code IS NULL OR char_length(terminal_reason_code) BETWEEN 1 AND 64),
    PRIMARY KEY (tenant_id, rotation_id),
    UNIQUE (tenant_id, replacement_credential_id),
    CONSTRAINT credential_replacement_relations_workflow_fk
        FOREIGN KEY (tenant_id, rotation_id)
        REFERENCES udas.rotation_workflows(tenant_id, rotation_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_replacement_relations_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_replacement_relations_old_fk
        FOREIGN KEY (tenant_id, application_id, old_credential_id)
        REFERENCES udas.credentials(tenant_id, application_id, credential_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_replacement_relations_replacement_fk
        FOREIGN KEY (tenant_id, application_id, replacement_credential_id)
        REFERENCES udas.credentials(tenant_id, application_id, credential_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_replacement_relations_terminal_event_fk
        FOREIGN KEY (tenant_id, terminal_event_id)
        REFERENCES udas.transition_gates(tenant_id, event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_replacement_relations_ids_chk CHECK (
        old_credential_id <> replacement_credential_id
    ),
    CONSTRAINT credential_replacement_relations_mode_time_chk CHECK (
        (rotation_mode = 'zero_overlap' AND grace_deadline_at IS NULL)
        OR (rotation_mode = 'grace'
            AND (activated_at IS NULL AND grace_deadline_at IS NULL
                 OR activated_at IS NOT NULL AND grace_deadline_at IS NOT NULL
                    AND grace_deadline_at >= activated_at))
    ),
    CONSTRAINT credential_replacement_relations_disposition_time_chk CHECK (
        (disposition IN ('issued', 'activation_pending')
         AND activated_at IS NULL AND grace_deadline_at IS NULL
         AND terminal_at IS NULL AND terminal_event_id IS NULL AND terminal_reason_code IS NULL)
        OR (disposition = 'zero_overlap_pending'
            AND activated_at IS NOT NULL AND grace_deadline_at IS NULL
            AND terminal_at IS NULL AND terminal_event_id IS NULL AND terminal_reason_code IS NULL)
        OR (disposition = 'active_grace'
            AND activated_at IS NOT NULL AND grace_deadline_at IS NOT NULL
            AND terminal_at IS NULL AND terminal_event_id IS NULL AND terminal_reason_code IS NULL)
        OR (disposition IN ('zero_overlap_completed', 'grace_completed', 'aborted', 'revoked')
            AND terminal_at IS NOT NULL AND terminal_event_id IS NOT NULL
            AND terminal_reason_code IS NOT NULL)
        OR (disposition = 'indeterminate' AND terminal_at IS NULL)
    )
);
ALTER TABLE udas.credential_replacement_relations OWNER TO udas_migrator;
COMMENT ON TABLE udas.credential_replacement_relations IS
    'One replacement relationship per rotation/replacement credential; fixed grace deadline and terminal disposition.';
COMMENT ON COLUMN udas.credential_replacement_relations.grace_deadline_at IS
    'Immutable grace deadline min(old.expires_at, activation_s3_time + effective_grace_seconds); never extended.';

CREATE UNIQUE INDEX credential_replacement_relations_one_nonterminal_per_old
    ON udas.credential_replacement_relations (tenant_id, old_credential_id)
    WHERE disposition IN ('issued', 'activation_pending', 'zero_overlap_pending', 'active_grace', 'indeterminate');
CREATE INDEX credential_replacement_relations_old_idx
    ON udas.credential_replacement_relations (tenant_id, old_credential_id, disposition);
CREATE INDEX credential_replacement_relations_replacement_idx
    ON udas.credential_replacement_relations (tenant_id, replacement_credential_id);

CREATE TABLE udas.rotation_transition_events (
    tenant_id uuid NOT NULL,
    rotation_id uuid NOT NULL,
    event_id uuid NOT NULL,
    gate_id uuid NOT NULL,
    operation_binding_id uuid NOT NULL,
    event_type text NOT NULL CHECK (event_type IN (
        'credential.rotate_issue',
        'credential.rotate_activate',
        'credential.rotation_grace_expire',
        'credential.rotation_reschedule'
    )),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (event_id),
    CONSTRAINT rotation_transition_events_workflow_fk
        FOREIGN KEY (tenant_id, rotation_id)
        REFERENCES udas.rotation_workflows(tenant_id, rotation_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_transition_events_gate_fk
        FOREIGN KEY (tenant_id, event_id)
        REFERENCES udas.transition_gates(tenant_id, event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_transition_events_gate_id_fk
        FOREIGN KEY (tenant_id, gate_id)
        REFERENCES udas.transition_gates(tenant_id, gate_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT rotation_transition_events_binding_fk
        FOREIGN KEY (tenant_id, operation_binding_id)
        REFERENCES udas.operation_bindings(tenant_id, binding_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.rotation_transition_events OWNER TO udas_migrator;

CREATE UNIQUE INDEX rotation_transition_one_issue
    ON udas.rotation_transition_events (tenant_id, rotation_id)
    WHERE event_type = 'credential.rotate_issue';
CREATE UNIQUE INDEX rotation_transition_one_activate
    ON udas.rotation_transition_events (tenant_id, rotation_id)
    WHERE event_type = 'credential.rotate_activate';
CREATE UNIQUE INDEX rotation_transition_one_grace_expire
    ON udas.rotation_transition_events (tenant_id, rotation_id)
    WHERE event_type = 'credential.rotation_grace_expire';
CREATE INDEX rotation_transition_events_rotation_idx
    ON udas.rotation_transition_events (tenant_id, rotation_id, created_at);
