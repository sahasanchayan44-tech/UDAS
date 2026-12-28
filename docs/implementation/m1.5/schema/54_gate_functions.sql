-- UDAS M1.5 schema freeze — 54 allowlisted SECURITY DEFINER gate-phase functions
-- Owners are dedicated NOLOGIN roles with no BYPASSRLS/SUPERUSER, fixed
-- schema-qualified search_path, no dynamic SQL, PUBLIC execute revoked.
SET ROLE udas_migrator;

CREATE FUNCTION udas.gate_s1_open(
    p_gate_id uuid,
    p_event_id uuid,
    p_database_system_id uuid,
    p_event_type text,
    p_event_digest bytea,
    p_operation_ref text,
    p_actor_ref text,
    p_scope_type text,
    p_scope_application_id uuid,
    p_scope_credential_id uuid,
    p_scope_key_id uuid,
    p_scope_key_scope_id uuid,
    p_targets jsonb,
    p_operation jsonb,
    p_rotation_id uuid DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    target jsonb;
    v_binding_id uuid;
    v_application_id uuid;
    v_idempotency_key uuid;
    v_profile text;
    v_digest_hex text;
    v_digest bytea;
    v_key text;
    v_is_rotation_event boolean;
    v_is_issue boolean;
    v_rw_app uuid;
    v_rw_old uuid;
    v_rw_repl uuid;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    IF p_gate_id IS NULL OR p_event_id IS NULL OR p_database_system_id IS NULL
       OR p_operation_ref IS NULL OR p_scope_type IS NULL OR p_targets IS NULL
       OR p_operation IS NULL THEN
        RAISE EXCEPTION 'required gate S1 argument is null' USING ERRCODE = '22004';
    END IF;
    IF NOT udas.is_registered_critical_event_type(p_event_type) THEN
        RAISE EXCEPTION 'unregistered critical event type %', p_event_type USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(p_event_type);
    IF p_event_digest IS NULL OR octet_length(p_event_digest) <> 32 THEN
        RAISE EXCEPTION 'event digest must be 32 bytes' USING ERRCODE = '23514';
    END IF;
    IF char_length(p_operation_ref) NOT BETWEEN 1 AND 256
       OR (p_actor_ref IS NOT NULL AND char_length(p_actor_ref) NOT BETWEEN 1 AND 256) THEN
        RAISE EXCEPTION 'operation_ref/actor_ref length invalid' USING ERRCODE = '23514';
    END IF;
    IF jsonb_typeof(p_targets) <> 'array' OR jsonb_array_length(p_targets) = 0 THEN
        RAISE EXCEPTION 'gate targets must be a non-empty JSON array' USING ERRCODE = '23514';
    END IF;
    IF jsonb_typeof(p_operation) <> 'object' THEN
        RAISE EXCEPTION 'operation binding must be a JSON object' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (
        SELECT 1
          FROM jsonb_object_keys(p_operation) AS k
         WHERE k NOT IN ('binding_id', 'application_id', 'idempotency_key',
                         'fingerprint_profile', 'fingerprint_digest_hex')
    ) THEN
        RAISE EXCEPTION 'operation binding contains unknown or forbidden field' USING ERRCODE = '23514';
    END IF;
    IF NOT (p_operation ? 'binding_id') THEN
        RAISE EXCEPTION 'operation binding requires binding_id' USING ERRCODE = '23514';
    END IF;

    v_binding_id := (p_operation->>'binding_id')::uuid;
    v_application_id := NULLIF(p_operation->>'application_id', '')::uuid;
    v_idempotency_key := NULLIF(p_operation->>'idempotency_key', '')::uuid;
    v_profile := NULLIF(p_operation->>'fingerprint_profile', '');
    v_digest_hex := NULLIF(p_operation->>'fingerprint_digest_hex', '');
    v_is_rotation_event := p_event_type IN (
        'credential.rotate_issue', 'credential.rotate_activate',
        'credential.rotation_grace_expire', 'credential.rotation_reschedule'
    );
    v_is_issue := (p_event_type = 'credential.issue');

    IF p_event_type = 'credential.rotate_issue' THEN
        IF p_rotation_id IS NOT NULL THEN
            RAISE EXCEPTION 'rotate_issue gate opens before workflow creation; pass null rotation_id'
                USING ERRCODE = '23514';
        END IF;
    ELSIF v_is_rotation_event THEN
        IF p_rotation_id IS NULL THEN
            RAISE EXCEPTION 'rotation event requires rotation_id' USING ERRCODE = '23514';
        END IF;
    ELSIF p_rotation_id IS NOT NULL THEN
        RAISE EXCEPTION 'non-rotation event cannot carry rotation_id' USING ERRCODE = '23514';
    END IF;

    IF v_is_issue OR v_is_rotation_event THEN
        IF v_idempotency_key IS NULL OR v_profile IS NULL OR v_digest_hex IS NULL THEN
            RAISE EXCEPTION 'issuance/rotation event requires scoped idempotency key, profile, digest'
                USING ERRCODE = '23514';
        END IF;
        IF v_application_id IS NULL THEN
            RAISE EXCEPTION 'issuance/rotation event requires application_id' USING ERRCODE = '23514';
        END IF;
        IF v_is_issue AND v_profile <> 'udas-issue-v1' THEN
            RAISE EXCEPTION 'credential.issue requires udas-issue-v1 fingerprint profile' USING ERRCODE = '23514';
        END IF;
        IF v_is_rotation_event AND v_profile <> 'udas-rotation-v1' THEN
            RAISE EXCEPTION 'rotation event requires udas-rotation-v1 fingerprint profile' USING ERRCODE = '23514';
        END IF;
    ELSE
        IF v_idempotency_key IS NOT NULL OR v_profile IS NOT NULL OR v_digest_hex IS NOT NULL THEN
            RAISE EXCEPTION 'non-issuance critical event must not carry a client idempotency fingerprint'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    IF v_profile IS NOT NULL THEN
        IF v_profile NOT IN ('udas-issue-v1', 'udas-rotation-v1')
           OR v_digest_hex IS NULL
           OR v_digest_hex !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'fingerprint profile/digest invalid' USING ERRCODE = '23514';
        END IF;
        v_digest := decode(v_digest_hex, 'hex');
    END IF;

    INSERT INTO udas.transition_gates (
        tenant_id, gate_id, event_id, database_system_id, event_type,
        event_digest, operation_ref, actor_ref, scope_type,
        scope_application_id, scope_credential_id, scope_key_id, scope_key_scope_id,
        status, created_at_ms, created_at
    ) VALUES (
        v_tenant, p_gate_id, p_event_id, p_database_system_id, p_event_type,
        p_event_digest, p_operation_ref, p_actor_ref, p_scope_type,
        p_scope_application_id, p_scope_credential_id, p_scope_key_id, p_scope_key_scope_id,
        'pending', (extract(epoch FROM clock_timestamp()) * 1000)::bigint, clock_timestamp()
    );

    FOR target IN SELECT value FROM jsonb_array_elements(p_targets) LOOP
        IF jsonb_typeof(target) <> 'object'
           OR NOT (target ? 'target_type') OR NOT (target ? 'target_id')
           OR NOT (target ? 'target_sequence') THEN
            RAISE EXCEPTION 'each target needs target_type, target_id, target_sequence'
                USING ERRCODE = '23514';
        END IF;
        IF EXISTS (
            SELECT 1 FROM jsonb_object_keys(target) AS k
             WHERE k NOT IN ('target_type', 'target_id', 'application_id', 'target_sequence')
        ) THEN
            RAISE EXCEPTION 'gate target carries unknown field' USING ERRCODE = '23514';
        END IF;
        INSERT INTO udas.transition_gate_targets (
            tenant_id, gate_id, target_type, target_id, application_id, target_sequence
        ) VALUES (
            v_tenant, p_gate_id,
            target->>'target_type',
            (target->>'target_id')::uuid,
            NULLIF(target->>'application_id', '')::uuid,
            (target->>'target_sequence')::integer
        );
    END LOOP;

    INSERT INTO udas.operation_bindings (
        tenant_id, binding_id, application_id, operation_type, operation_ref,
        idempotency_key, fingerprint_profile, fingerprint_digest,
        event_id, gate_id, status, result_refs, created_at, updated_at
    ) VALUES (
        v_tenant, v_binding_id, v_application_id, p_event_type, p_operation_ref,
        v_idempotency_key, v_profile, v_digest,
        p_event_id, p_gate_id, 'pending', '{}'::jsonb, clock_timestamp(), clock_timestamp()
    );

    IF v_is_rotation_event AND p_rotation_id IS NOT NULL THEN
        SELECT rw.application_id, rw.old_credential_id, rw.reserved_replacement_credential_id
          INTO v_rw_app, v_rw_old, v_rw_repl
          FROM udas.rotation_workflows rw
         WHERE rw.tenant_id = v_tenant AND rw.rotation_id = p_rotation_id;
        IF NOT FOUND OR v_rw_app IS DISTINCT FROM v_application_id THEN
            RAISE EXCEPTION 'rotation gate application_id does not match rotation workflow'
                USING ERRCODE = '23514';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements(p_targets) AS tgt
             WHERE tgt->>'target_type' = 'credential'
               AND (tgt->>'target_id')::uuid IN (v_rw_old, v_rw_repl)
        ) THEN
            RAISE EXCEPTION 'rotation gate targets must include rotation workflow credential'
                USING ERRCODE = '23514';
        END IF;
        INSERT INTO udas.rotation_transition_events (
            tenant_id, rotation_id, event_id, gate_id, operation_binding_id, event_type
        ) VALUES (
            v_tenant, p_rotation_id, p_event_id, p_gate_id, v_binding_id, p_event_type
        );
    END IF;
END;
$$;
ALTER FUNCTION udas.gate_s1_open(
    uuid, uuid, uuid, text, bytea, text, text, text,
    uuid, uuid, uuid, uuid, jsonb, jsonb, uuid
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.gate_s1_open(
    uuid, uuid, uuid, text, bytea, text, text, text,
    uuid, uuid, uuid, uuid, jsonb, jsonb, uuid
) FROM PUBLIC;


CREATE FUNCTION udas.rotation_create_workflow(
    p_rotation_id uuid,
    p_application_id uuid,
    p_old_credential_id uuid,
    p_reserved_replacement_credential_id uuid,
    p_trigger_kind text,
    p_rotation_mode text,
    p_policy_version_id uuid,
    p_effective_interval_seconds integer,
    p_effective_grace_seconds integer,
    p_request_binding_id uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_id uuid;
    v_gate_id uuid;
    v_event_type text;
    v_binding_app uuid;
    v_binding_profile text;
    v_binding_digest bytea;
    v_gate_status text;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_rotation_id IS NULL OR p_application_id IS NULL
       OR p_old_credential_id IS NULL OR p_reserved_replacement_credential_id IS NULL
       OR p_trigger_kind IS NULL OR p_rotation_mode IS NULL OR p_policy_version_id IS NULL
       OR p_effective_interval_seconds IS NULL OR p_effective_grace_seconds IS NULL
       OR p_request_binding_id IS NULL THEN
        RAISE EXCEPTION 'tenant context and complete rotation workflow arguments are required'
            USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.rotate_issue');
    SELECT b.event_id, b.gate_id, b.operation_type, b.application_id,
           b.fingerprint_profile, b.fingerprint_digest
      INTO v_event_id, v_gate_id, v_event_type, v_binding_app,
           v_binding_profile, v_binding_digest
      FROM udas.operation_bindings b
     WHERE b.tenant_id = v_tenant AND b.binding_id = p_request_binding_id;
    IF NOT FOUND OR v_event_type <> 'credential.rotate_issue'
       OR v_binding_app IS DISTINCT FROM p_application_id
       OR v_binding_profile IS DISTINCT FROM 'udas-rotation-v1'
       OR v_binding_digest IS NULL THEN
        RAISE EXCEPTION 'rotation workflow requires matching udas-rotation-v1 credential.rotate_issue binding'
            USING ERRCODE = '23514';
    END IF;
    SELECT g.status INTO v_gate_status
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = v_gate_id;
    IF NOT FOUND OR v_gate_status <> 'pending' THEN
        RAISE EXCEPTION 'rotation workflow requires pending request gate' USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM udas.transition_gate_targets t
         WHERE t.tenant_id = v_tenant AND t.gate_id = v_gate_id
           AND t.target_type = 'credential' AND t.target_id = p_old_credential_id
    ) OR NOT EXISTS (
        SELECT 1 FROM udas.transition_gate_targets t
         WHERE t.tenant_id = v_tenant AND t.gate_id = v_gate_id
           AND t.target_type = 'credential'
           AND t.target_id = p_reserved_replacement_credential_id
    ) THEN
        RAISE EXCEPTION 'rotate_issue gate must target old and reserved replacement credential UUIDs'
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO udas.rotation_workflows (
        tenant_id, rotation_id, application_id, old_credential_id,
        reserved_replacement_credential_id, trigger_kind, rotation_mode,
        workflow_state, policy_version_id, effective_interval_seconds,
        effective_grace_seconds, request_binding_id, created_at, updated_at
    ) VALUES (
        v_tenant, p_rotation_id, p_application_id, p_old_credential_id,
        p_reserved_replacement_credential_id, p_trigger_kind, p_rotation_mode,
        'requested', p_policy_version_id, p_effective_interval_seconds,
        p_effective_grace_seconds, p_request_binding_id, clock_timestamp(), clock_timestamp()
    );
    INSERT INTO udas.rotation_transition_events (
        tenant_id, rotation_id, event_id, gate_id, operation_binding_id, event_type
    ) VALUES (
        v_tenant, p_rotation_id, v_event_id, v_gate_id, p_request_binding_id, 'credential.rotate_issue'
    );
END;
$$;
ALTER FUNCTION udas.rotation_create_workflow(
    uuid, uuid, uuid, uuid, text, text, uuid, integer, integer, uuid
) OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.rotation_create_workflow(
    uuid, uuid, uuid, uuid, text, text, uuid, integer, integer, uuid
) FROM PUBLIC;

CREATE FUNCTION udas.gate_s2_intent_receipt(
    p_gate_id uuid,
    p_ledger_id uuid,
    p_record_seq bigint,
    p_record_hash bytea,
    p_checkpoint_seq bigint,
    p_checkpoint_hash bytea,
    p_receipt_canonical bytea,
    p_intent_digest bytea
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_type text;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_gate_id IS NULL OR p_ledger_id IS NULL
       OR p_record_seq IS NULL OR p_record_hash IS NULL OR p_checkpoint_seq IS NULL
       OR p_checkpoint_hash IS NULL OR p_receipt_canonical IS NULL OR p_intent_digest IS NULL THEN
        RAISE EXCEPTION 'tenant context and complete S2 intent receipt are required' USING ERRCODE = '42501';
    END IF;
    IF p_record_seq <= 0 OR p_checkpoint_seq <= 0
       OR octet_length(p_record_hash) <> 32 OR octet_length(p_checkpoint_hash) <> 32
       OR octet_length(p_intent_digest) <> 32 OR octet_length(p_receipt_canonical) = 0 THEN
        RAISE EXCEPTION 'S2 intent receipt sequence/hash/digest invalid' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_type INTO v_event_type
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id AND g.status = 'pending'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S2 intent receipt requires same-tenant pending gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);
    INSERT INTO udas.transition_gate_evidence (
        tenant_id, gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, receipt_canonical, evidence_digest, created_at
    ) VALUES (
        v_tenant, p_gate_id, 'intent_receipt', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_receipt_canonical, p_intent_digest, clock_timestamp()
    );
END;
$$;
ALTER FUNCTION udas.gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)
    OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION udas.gate_s3_state_committed(
    p_gate_id uuid,
    p_outbox_event_id uuid,
    p_pg_lsn pg_lsn
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_gate_event_id uuid;
    v_event_type text;
    v_outbox_digest bytea;
    v_now timestamptz;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_gate_id IS NULL OR p_outbox_event_id IS NULL OR p_pg_lsn IS NULL THEN
        RAISE EXCEPTION 'tenant context and complete S3 arguments are required' USING ERRCODE = '42501';
    END IF;
    IF p_pg_lsn <= '0/0'::pg_lsn OR p_pg_lsn > pg_current_wal_lsn() THEN
        RAISE EXCEPTION 'S3 pg_lsn out of valid WAL range' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_id, g.event_type INTO v_gate_event_id, v_event_type
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id AND g.status = 'pending'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S3 requires same-tenant pending gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);
    IF v_gate_event_id IS DISTINCT FROM p_outbox_event_id THEN
        RAISE EXCEPTION 'S3 outbox event must equal gate event_id' USING ERRCODE = '23514';
    END IF;
    SELECT o.payload_digest INTO v_outbox_digest
      FROM udas.audit_outbox o
     WHERE o.tenant_id = v_tenant AND o.event_id = p_outbox_event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S3 requires same-tenant immutable audit outbox row' USING ERRCODE = '23503';
    END IF;
    v_now := clock_timestamp();
    INSERT INTO udas.transition_gate_evidence (
        tenant_id, gate_id, phase_kind, pg_txid, pg_lsn,
        outbox_event_id, outbox_payload_digest, evidence_digest, created_at
    ) VALUES (
        v_tenant, p_gate_id, 'state_committed', pg_current_xact_id(), p_pg_lsn,
        p_outbox_event_id, v_outbox_digest, v_outbox_digest, v_now
    );
    UPDATE udas.transition_gates
       SET status = 'state_committed',
           state_committed_at = v_now
     WHERE tenant_id = v_tenant AND gate_id = p_gate_id AND status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S3 gate state_committed transition lost race' USING ERRCODE = '40001';
    END IF;
END;
$$;
ALTER FUNCTION udas.gate_s3_state_committed(uuid, uuid, pg_lsn)
    OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.gate_s3_state_committed(uuid, uuid, pg_lsn) FROM PUBLIC;

CREATE FUNCTION udas.gate_s3_abort(
    p_gate_id uuid,
    p_ledger_id uuid,
    p_record_seq bigint,
    p_record_hash bytea,
    p_checkpoint_seq bigint,
    p_checkpoint_hash bytea,
    p_receipt_canonical bytea,
    p_abort_digest bytea
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_type text;
    v_now timestamptz;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_gate_id IS NULL OR p_ledger_id IS NULL
       OR p_record_seq IS NULL OR p_record_hash IS NULL OR p_checkpoint_seq IS NULL
       OR p_checkpoint_hash IS NULL OR p_receipt_canonical IS NULL OR p_abort_digest IS NULL THEN
        RAISE EXCEPTION 'tenant context and complete abort receipt are required' USING ERRCODE = '42501';
    END IF;
    IF octet_length(p_record_hash) <> 32 OR octet_length(p_checkpoint_hash) <> 32
       OR octet_length(p_abort_digest) <> 32 OR octet_length(p_receipt_canonical) = 0 THEN
        RAISE EXCEPTION 'abort receipt hash/digest lengths invalid' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_type INTO v_event_type
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id AND g.status = 'pending'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'abort only permitted while same-tenant gate is pending' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);
    v_now := clock_timestamp();
    INSERT INTO udas.transition_gate_evidence (
        tenant_id, gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, receipt_canonical, evidence_digest, created_at
    ) VALUES (
        v_tenant, p_gate_id, 'abort_receipt', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_receipt_canonical, p_abort_digest, v_now
    );
    UPDATE udas.transition_gates
       SET status = 'aborted', aborted_at = v_now
     WHERE tenant_id = v_tenant AND gate_id = p_gate_id AND status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'abort gate transition lost race' USING ERRCODE = '40001';
    END IF;
    UPDATE udas.operation_bindings
       SET status = 'aborted', aborted_at = v_now, updated_at = v_now
     WHERE tenant_id = v_tenant AND gate_id = p_gate_id AND status = 'pending';
END;
$$;
ALTER FUNCTION udas.gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)
    OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION udas.gate_s5_finalize(
    p_gate_id uuid,
    p_ledger_id uuid,
    p_record_seq bigint,
    p_record_hash bytea,
    p_checkpoint_seq bigint,
    p_checkpoint_hash bytea,
    p_association_receipt bytea,
    p_association_digest bytea,
    p_finalization_evidence_ref text,
    p_finalization_digest bytea,
    p_retention_until timestamptz DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_type text;
    v_now timestamptz;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_gate_id IS NULL OR p_ledger_id IS NULL
       OR p_record_seq IS NULL OR p_record_hash IS NULL OR p_checkpoint_seq IS NULL
       OR p_checkpoint_hash IS NULL OR p_association_receipt IS NULL
       OR p_association_digest IS NULL OR p_finalization_evidence_ref IS NULL
       OR p_finalization_digest IS NULL THEN
        RAISE EXCEPTION 'tenant context and complete S5 evidence are required' USING ERRCODE = '42501';
    END IF;
    IF octet_length(p_record_hash) <> 32 OR octet_length(p_checkpoint_hash) <> 32
       OR octet_length(p_association_digest) <> 32 OR octet_length(p_finalization_digest) <> 32
       OR octet_length(p_association_receipt) = 0
       OR char_length(p_finalization_evidence_ref) NOT BETWEEN 1 AND 256 THEN
        RAISE EXCEPTION 'S5 evidence hash/digest/ref invalid' USING ERRCODE = '23514';
    END IF;
    IF p_retention_until IS NOT NULL AND p_retention_until <= clock_timestamp() THEN
        RAISE EXCEPTION 'S5 retention_until must be null or in the future' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_type INTO v_event_type
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id AND g.status = 'state_committed'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S5 finalize requires same-tenant state_committed gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);
    v_now := clock_timestamp();
    INSERT INTO udas.transition_gate_evidence (
        tenant_id, gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, receipt_canonical, evidence_digest, created_at
    ) VALUES (
        v_tenant, p_gate_id, 'association_receipt', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_association_receipt, p_association_digest, v_now
    );
    INSERT INTO udas.transition_gate_evidence (
        tenant_id, gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, evidence_ref, evidence_digest, created_at
    ) VALUES (
        v_tenant, p_gate_id, 'finalization', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_finalization_evidence_ref, p_finalization_digest, v_now
    );
    UPDATE udas.transition_gates
       SET status = 'finalized', finalized_at = v_now
     WHERE tenant_id = v_tenant AND gate_id = p_gate_id AND status = 'state_committed';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S5 gate finalize lost race' USING ERRCODE = '40001';
    END IF;
    UPDATE udas.operation_bindings
       SET status = 'completed', completed_at = v_now, retention_until = p_retention_until,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND gate_id = p_gate_id AND status = 'pending';
END;
$$;
ALTER FUNCTION udas.gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) FROM PUBLIC;

CREATE FUNCTION udas.cleanup_terminal_operation_bindings(p_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_deleted integer;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_limit IS NULL OR p_limit <= 0 THEN
        RAISE EXCEPTION 'tenant context and positive cleanup limit are required' USING ERRCODE = '42501';
    END IF;
    WITH doomed AS (
        SELECT b.tenant_id, b.binding_id
          FROM udas.operation_bindings b
          JOIN udas.transition_gates g
            ON g.tenant_id = b.tenant_id AND g.gate_id = b.gate_id
         WHERE b.tenant_id = v_tenant
           AND b.status IN ('completed', 'aborted')
           AND b.retention_until IS NOT NULL
           AND b.retention_until <= clock_timestamp()
           AND g.status IN ('finalized', 'aborted')
           AND NOT EXISTS (
               SELECT 1 FROM udas.rotation_workflows rw
                WHERE rw.tenant_id = b.tenant_id AND rw.request_binding_id = b.binding_id
           )
           AND NOT EXISTS (
               SELECT 1 FROM udas.rotation_transition_events rte
                WHERE rte.tenant_id = b.tenant_id AND rte.operation_binding_id = b.binding_id
           )
         ORDER BY b.retention_until
         LIMIT p_limit
         FOR UPDATE OF b SKIP LOCKED
    )
    DELETE FROM udas.operation_bindings b
     USING doomed d
     WHERE b.tenant_id = d.tenant_id AND b.binding_id = d.binding_id;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;
ALTER FUNCTION udas.cleanup_terminal_operation_bindings(integer)
    OWNER TO udas_maintenance_owner;
REVOKE ALL ON FUNCTION udas.cleanup_terminal_operation_bindings(integer) FROM PUBLIC;

-- ===========================================================================
-- Runtime-specific SECURITY DEFINER gate wrappers (SSR-007).
-- Allowlist EXACTLY 5 event types:
--   1. credential.issue
--   2. credential.consume
--   3. credential.rotate_issue
--   4. credential.rotate_activate
--   5. credential.rotation_grace_expire
-- No generic p_event_type parameter. Runtime roles NEVER hold control membership
-- and NEVER receive direct EXECUTE on generic gate_s1_open / gate_s2 / gate_s3 / gate_s5.
-- ===========================================================================

CREATE FUNCTION udas.runtime_gate_s1_credential_issue(
    p_gate_id uuid, p_event_id uuid, p_database_system_id uuid, p_event_digest bytea,
    p_operation_ref text, p_actor_ref text, p_scope_type text,
    p_scope_application_id uuid, p_scope_credential_id uuid,
    p_targets jsonb, p_operation jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    PERFORM udas.gate_s1_open(
        p_gate_id, p_event_id, p_database_system_id, 'credential.issue', p_event_digest,
        p_operation_ref, p_actor_ref, p_scope_type, p_scope_application_id,
        p_scope_credential_id, NULL, NULL, p_targets, p_operation, NULL
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s1_credential_issue(
    uuid, uuid, uuid, bytea, text, text, text, uuid, uuid, jsonb, jsonb
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_issue(
    uuid, uuid, uuid, bytea, text, text, text, uuid, uuid, jsonb, jsonb
) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s1_credential_consume(
    p_gate_id uuid, p_event_id uuid, p_database_system_id uuid, p_event_digest bytea,
    p_operation_ref text, p_actor_ref text,
    p_scope_application_id uuid, p_scope_credential_id uuid,
    p_targets jsonb, p_operation jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    PERFORM udas.gate_s1_open(
        p_gate_id, p_event_id, p_database_system_id, 'credential.consume', p_event_digest,
        p_operation_ref, p_actor_ref, 'credential', p_scope_application_id,
        p_scope_credential_id, NULL, NULL, p_targets, p_operation, NULL
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s1_credential_consume(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_consume(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb
) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s1_credential_rotate_issue(
    p_gate_id uuid, p_event_id uuid, p_database_system_id uuid, p_event_digest bytea,
    p_operation_ref text, p_actor_ref text,
    p_scope_application_id uuid, p_scope_credential_id uuid,
    p_targets jsonb, p_operation jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    PERFORM udas.gate_s1_open(
        p_gate_id, p_event_id, p_database_system_id, 'credential.rotate_issue', p_event_digest,
        p_operation_ref, p_actor_ref, 'credential', p_scope_application_id,
        p_scope_credential_id, NULL, NULL, p_targets, p_operation, NULL
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s1_credential_rotate_issue(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_rotate_issue(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb
) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s1_credential_rotate_activate(
    p_gate_id uuid, p_event_id uuid, p_database_system_id uuid, p_event_digest bytea,
    p_operation_ref text, p_actor_ref text,
    p_scope_application_id uuid, p_scope_credential_id uuid,
    p_targets jsonb, p_operation jsonb, p_rotation_id uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    PERFORM udas.gate_s1_open(
        p_gate_id, p_event_id, p_database_system_id, 'credential.rotate_activate', p_event_digest,
        p_operation_ref, p_actor_ref, 'credential', p_scope_application_id,
        p_scope_credential_id, NULL, NULL, p_targets, p_operation, p_rotation_id
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s1_credential_rotate_activate(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_rotate_activate(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid
) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s1_credential_rotation_grace_expire(
    p_gate_id uuid, p_event_id uuid, p_database_system_id uuid, p_event_digest bytea,
    p_operation_ref text, p_actor_ref text,
    p_scope_application_id uuid, p_scope_credential_id uuid,
    p_targets jsonb, p_operation jsonb, p_rotation_id uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    PERFORM udas.gate_s1_open(
        p_gate_id, p_event_id, p_database_system_id, 'credential.rotation_grace_expire', p_event_digest,
        p_operation_ref, p_actor_ref, 'credential', p_scope_application_id,
        p_scope_credential_id, NULL, NULL, p_targets, p_operation, p_rotation_id
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s1_credential_rotation_grace_expire(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s1_credential_rotation_grace_expire(
    uuid, uuid, uuid, bytea, text, text, uuid, uuid, jsonb, jsonb, uuid
) FROM PUBLIC;

-- Runtime phase wrappers strictly bound to the 5-event allowlist
CREATE FUNCTION udas.runtime_gate_s2_intent_receipt(
    p_gate_id uuid, p_ledger_id uuid, p_record_seq bigint, p_record_hash bytea,
    p_checkpoint_seq bigint, p_checkpoint_hash bytea, p_receipt_canonical bytea,
    p_intent_digest bytea
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid := udas.current_tenant_uuid();
BEGIN
    IF v_tenant IS NULL OR NOT EXISTS (
        SELECT 1 FROM udas.transition_gates g
         WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
           AND g.event_type IN (
               'credential.issue', 'credential.consume',
               'credential.rotate_issue', 'credential.rotate_activate',
               'credential.rotation_grace_expire'
           )
    ) THEN
        RAISE EXCEPTION 'runtime S2 wrapper permits only the 5 approved runtime event types' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.gate_s2_intent_receipt(
        p_gate_id, p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_receipt_canonical, p_intent_digest
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)
    OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s3_state_committed(
    p_gate_id uuid, p_outbox_event_id uuid, p_pg_lsn pg_lsn
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid := udas.current_tenant_uuid();
BEGIN
    IF v_tenant IS NULL OR NOT EXISTS (
        SELECT 1 FROM udas.transition_gates g
         WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
           AND g.event_type IN (
               'credential.issue', 'credential.consume',
               'credential.rotate_issue', 'credential.rotate_activate',
               'credential.rotation_grace_expire'
           )
    ) THEN
        RAISE EXCEPTION 'runtime S3 wrapper permits only the 5 approved runtime event types' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.gate_s3_state_committed(p_gate_id, p_outbox_event_id, p_pg_lsn);
END;
$$;
ALTER FUNCTION udas.runtime_gate_s3_state_committed(uuid, uuid, pg_lsn) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s3_state_committed(uuid, uuid, pg_lsn) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s3_abort(
    p_gate_id uuid, p_ledger_id uuid, p_record_seq bigint, p_record_hash bytea,
    p_checkpoint_seq bigint, p_checkpoint_hash bytea, p_receipt_canonical bytea,
    p_abort_digest bytea
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid := udas.current_tenant_uuid();
BEGIN
    IF v_tenant IS NULL OR NOT EXISTS (
        SELECT 1 FROM udas.transition_gates g
         WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
           AND g.event_type IN (
               'credential.issue', 'credential.consume',
               'credential.rotate_issue', 'credential.rotate_activate',
               'credential.rotation_grace_expire'
           )
    ) THEN
        RAISE EXCEPTION 'runtime abort wrapper permits only the 5 approved runtime event types' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.gate_s3_abort(
        p_gate_id, p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_receipt_canonical, p_abort_digest
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)
    OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION udas.runtime_gate_s5_finalize(
    p_gate_id uuid, p_ledger_id uuid, p_record_seq bigint, p_record_hash bytea,
    p_checkpoint_seq bigint, p_checkpoint_hash bytea, p_association_receipt bytea,
    p_association_digest bytea, p_finalization_evidence_ref text,
    p_finalization_digest bytea, p_retention_until timestamptz DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid := udas.current_tenant_uuid();
BEGIN
    IF v_tenant IS NULL OR NOT EXISTS (
        SELECT 1 FROM udas.transition_gates g
         WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
           AND g.event_type IN (
               'credential.issue', 'credential.consume',
               'credential.rotate_issue', 'credential.rotate_activate',
               'credential.rotation_grace_expire'
           )
    ) THEN
        RAISE EXCEPTION 'runtime S5 wrapper permits only the 5 approved runtime event types' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.gate_s5_finalize(
        p_gate_id, p_ledger_id, p_record_seq, p_record_hash, p_checkpoint_seq,
        p_checkpoint_hash, p_association_receipt, p_association_digest,
        p_finalization_evidence_ref, p_finalization_digest, p_retention_until
    );
END;
$$;
ALTER FUNCTION udas.runtime_gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) OWNER TO udas_gate_ops_owner;
REVOKE ALL ON FUNCTION udas.runtime_gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) FROM PUBLIC;
