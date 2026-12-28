-- UDAS M1.5 schema freeze — 64 allowlisted system gate and limiter functions
-- Owners are dedicated NOLOGIN roles with no SUPERUSER/BYPASSRLS, fixed
-- schema-qualified search_path, no dynamic SQL, PUBLIC execute revoked.
SET ROLE udas_migrator;

CREATE FUNCTION udas_system.assert_session_system_event_capable(p_event_type text)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system, udas
AS
$$
BEGIN
    IF p_event_type IS NULL OR NOT udas.is_registered_critical_event_type(p_event_type) THEN
        RAISE EXCEPTION 'registered critical event type is required' USING ERRCODE = '23514';
    END IF;
    IF pg_has_role(session_user, 'udas_system_runtime_grp', 'MEMBER')
       OR pg_has_role(session_user, 'udas_recovery_grp', 'MEMBER') THEN
        RETURN;
    END IF;
    RAISE EXCEPTION 'session is not authorized for system critical event %', p_event_type
        USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION udas_system.assert_session_system_event_capable(text) OWNER TO udas_migrator;

CREATE FUNCTION udas_system.system_gate_s1_open(
    p_gate_id uuid,
    p_event_id uuid,
    p_database_system_id uuid,
    p_event_type text,
    p_event_digest bytea,
    p_operation_ref text,
    p_actor_ref text,
    p_scope_type text,
    p_scope_system_key_id uuid,
    p_targets jsonb,
    p_operation jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_system, udas
AS
$$
DECLARE
    target jsonb;
    v_binding_id uuid;
    v_idempotency_key uuid;
    v_profile text;
    v_digest_hex text;
    v_digest bytea;
BEGIN
    IF p_gate_id IS NULL OR p_event_id IS NULL OR p_database_system_id IS NULL
       OR p_event_type IS NULL OR p_event_digest IS NULL OR p_operation_ref IS NULL
       OR p_scope_type IS NULL OR p_targets IS NULL OR p_operation IS NULL THEN
        RAISE EXCEPTION 'required system gate S1 argument is null' USING ERRCODE = '22004';
    END IF;
    PERFORM udas_system.assert_session_system_event_capable(p_event_type);
    IF octet_length(p_event_digest) <> 32 THEN
        RAISE EXCEPTION 'event digest must be 32 bytes' USING ERRCODE = '23514';
    END IF;
    IF char_length(p_operation_ref) NOT BETWEEN 1 AND 256
       OR (p_actor_ref IS NOT NULL AND char_length(p_actor_ref) NOT BETWEEN 1 AND 256) THEN
        RAISE EXCEPTION 'operation_ref/actor_ref length invalid' USING ERRCODE = '23514';
    END IF;
    IF jsonb_typeof(p_targets) <> 'array' OR jsonb_array_length(p_targets) = 0 THEN
        RAISE EXCEPTION 'system gate targets must be a non-empty JSON array' USING ERRCODE = '23514';
    END IF;
    IF jsonb_typeof(p_operation) <> 'object' THEN
        RAISE EXCEPTION 'system operation binding must be a JSON object' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (
        SELECT 1 FROM jsonb_object_keys(p_operation) AS k
         WHERE k NOT IN ('binding_id', 'idempotency_key',
                         'fingerprint_profile', 'fingerprint_digest_hex')
    ) OR NOT (p_operation ? 'binding_id') THEN
        RAISE EXCEPTION 'system operation binding fields invalid' USING ERRCODE = '23514';
    END IF;
    v_binding_id := (p_operation->>'binding_id')::uuid;
    v_idempotency_key := NULLIF(p_operation->>'idempotency_key', '')::uuid;
    v_profile := NULLIF(p_operation->>'fingerprint_profile', '');
    v_digest_hex := NULLIF(p_operation->>'fingerprint_digest_hex', '');
    IF v_profile IS NULL THEN
        IF v_idempotency_key IS NOT NULL OR v_digest_hex IS NOT NULL THEN
            RAISE EXCEPTION 'system idempotency requires profile and digest' USING ERRCODE = '23514';
        END IF;
    ELSE
        IF v_idempotency_key IS NULL OR v_profile NOT IN ('udas-issue-v1', 'udas-rotation-v1')
           OR v_digest_hex IS NULL OR v_digest_hex !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'system fingerprint profile/key/digest invalid' USING ERRCODE = '23514';
        END IF;
        v_digest := decode(v_digest_hex, 'hex');
    END IF;

    INSERT INTO udas_system.system_transition_gates (
        gate_id, event_id, database_system_id, event_type, event_digest,
        operation_ref, actor_ref, scope_type, scope_system_key_id,
        status, created_at_ms, created_at
    ) VALUES (
        p_gate_id, p_event_id, p_database_system_id, p_event_type, p_event_digest,
        p_operation_ref, p_actor_ref, p_scope_type, p_scope_system_key_id,
        'pending', (extract(epoch FROM clock_timestamp()) * 1000)::bigint, clock_timestamp()
    );

    FOR target IN SELECT value FROM jsonb_array_elements(p_targets) LOOP
        IF jsonb_typeof(target) <> 'object'
           OR NOT (target ? 'target_type') OR NOT (target ? 'target_id')
           OR NOT (target ? 'target_sequence')
           OR EXISTS (
               SELECT 1 FROM jsonb_object_keys(target) AS k
                WHERE k NOT IN ('target_type', 'target_id', 'target_sequence')
           ) THEN
            RAISE EXCEPTION 'each system target needs only target_type,target_id,target_sequence'
                USING ERRCODE = '23514';
        END IF;
        INSERT INTO udas_system.system_transition_gate_targets (
            gate_id, target_type, target_id, target_sequence
        ) VALUES (
            p_gate_id, target->>'target_type', (target->>'target_id')::uuid,
            (target->>'target_sequence')::integer
        );
    END LOOP;

    INSERT INTO udas_system.system_operation_bindings (
        binding_id, operation_type, operation_ref, idempotency_key,
        fingerprint_profile, fingerprint_digest, event_id, gate_id,
        status, result_refs, created_at, updated_at
    ) VALUES (
        v_binding_id, p_event_type, p_operation_ref, v_idempotency_key,
        v_profile, v_digest, p_event_id, p_gate_id,
        'pending', '{}'::jsonb, clock_timestamp(), clock_timestamp()
    );
END;
$$;
ALTER FUNCTION udas_system.system_gate_s1_open(
    uuid, uuid, uuid, text, bytea, text, text, text, uuid, jsonb, jsonb
) OWNER TO udas_system_ops_owner;
REVOKE ALL ON FUNCTION udas_system.system_gate_s1_open(
    uuid, uuid, uuid, text, bytea, text, text, text, uuid, jsonb, jsonb
) FROM PUBLIC;

CREATE FUNCTION udas_system.system_gate_s2_intent_receipt(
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
SET search_path = pg_catalog, udas_system, udas
AS
$$
DECLARE
    v_event_type text;
BEGIN
    IF p_gate_id IS NULL OR p_ledger_id IS NULL OR p_record_seq IS NULL
       OR p_record_hash IS NULL OR p_checkpoint_seq IS NULL OR p_checkpoint_hash IS NULL
       OR p_receipt_canonical IS NULL OR p_intent_digest IS NULL THEN
        RAISE EXCEPTION 'complete system S2 intent receipt is required' USING ERRCODE = '42501';
    END IF;
    IF p_record_seq <= 0 OR p_checkpoint_seq <= 0
       OR octet_length(p_record_hash) <> 32 OR octet_length(p_checkpoint_hash) <> 32
       OR octet_length(p_intent_digest) <> 32 OR octet_length(p_receipt_canonical) = 0 THEN
        RAISE EXCEPTION 'system S2 intent receipt sequence/hash/digest invalid' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_type INTO v_event_type
      FROM udas_system.system_transition_gates g
     WHERE g.gate_id = p_gate_id AND g.status = 'pending'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system S2 intent receipt requires pending gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas_system.assert_session_system_event_capable(v_event_type);
    INSERT INTO udas_system.system_transition_gate_evidence (
        gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, receipt_canonical, evidence_digest, created_at
    ) VALUES (
        p_gate_id, 'intent_receipt', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_receipt_canonical, p_intent_digest, clock_timestamp()
    );
END;
$$;
ALTER FUNCTION udas_system.system_gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)
    OWNER TO udas_system_ops_owner;
REVOKE ALL ON FUNCTION udas_system.system_gate_s2_intent_receipt(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION udas_system.system_gate_s3_state_committed(
    p_gate_id uuid,
    p_outbox_event_id uuid,
    p_pg_lsn pg_lsn
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_system, udas
AS
$$
DECLARE
    v_gate_event_id uuid;
    v_event_type text;
    v_outbox_digest bytea;
    v_now timestamptz;
BEGIN
    IF p_gate_id IS NULL OR p_outbox_event_id IS NULL OR p_pg_lsn IS NULL THEN
        RAISE EXCEPTION 'complete system S3 arguments are required' USING ERRCODE = '42501';
    END IF;
    IF p_pg_lsn <= '0/0'::pg_lsn OR p_pg_lsn > pg_current_wal_lsn() THEN
        RAISE EXCEPTION 'system S3 pg_lsn out of valid WAL range' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_id, g.event_type INTO v_gate_event_id, v_event_type
      FROM udas_system.system_transition_gates g
     WHERE g.gate_id = p_gate_id AND g.status = 'pending'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S3 requires pending system gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas_system.assert_session_system_event_capable(v_event_type);
    IF v_gate_event_id IS DISTINCT FROM p_outbox_event_id THEN
        RAISE EXCEPTION 'S3 outbox event must equal system gate event_id' USING ERRCODE = '23514';
    END IF;
    SELECT o.payload_digest INTO v_outbox_digest
      FROM udas_system.system_audit_outbox o
     WHERE o.event_id = p_outbox_event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'S3 requires immutable system audit outbox row' USING ERRCODE = '23503';
    END IF;
    v_now := clock_timestamp();
    INSERT INTO udas_system.system_transition_gate_evidence (
        gate_id, phase_kind, pg_txid, pg_lsn,
        outbox_event_id, outbox_payload_digest, evidence_digest, created_at
    ) VALUES (
        p_gate_id, 'state_committed', pg_current_xact_id(), p_pg_lsn,
        p_outbox_event_id, v_outbox_digest, v_outbox_digest, v_now
    );
    UPDATE udas_system.system_transition_gates
       SET status = 'state_committed', state_committed_at = v_now
     WHERE gate_id = p_gate_id AND status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system S3 gate transition lost race' USING ERRCODE = '40001';
    END IF;
END;
$$;
ALTER FUNCTION udas_system.system_gate_s3_state_committed(uuid, uuid, pg_lsn)
    OWNER TO udas_system_ops_owner;
REVOKE ALL ON FUNCTION udas_system.system_gate_s3_state_committed(uuid, uuid, pg_lsn) FROM PUBLIC;

CREATE FUNCTION udas_system.system_gate_s3_abort(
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
SET search_path = pg_catalog, udas_system, udas
AS
$$
DECLARE
    v_event_type text;
    v_now timestamptz;
BEGIN
    IF p_gate_id IS NULL OR p_ledger_id IS NULL OR p_record_seq IS NULL
       OR p_record_hash IS NULL OR p_checkpoint_seq IS NULL OR p_checkpoint_hash IS NULL
       OR p_receipt_canonical IS NULL OR p_abort_digest IS NULL THEN
        RAISE EXCEPTION 'complete system abort receipt is required' USING ERRCODE = '42501';
    END IF;
    IF octet_length(p_record_hash) <> 32 OR octet_length(p_checkpoint_hash) <> 32
       OR octet_length(p_abort_digest) <> 32 OR octet_length(p_receipt_canonical) = 0 THEN
        RAISE EXCEPTION 'system abort receipt hash/digest lengths invalid' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_type INTO v_event_type
      FROM udas_system.system_transition_gates g
     WHERE g.gate_id = p_gate_id AND g.status = 'pending'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system abort requires pending gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas_system.assert_session_system_event_capable(v_event_type);
    v_now := clock_timestamp();
    INSERT INTO udas_system.system_transition_gate_evidence (
        gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, receipt_canonical, evidence_digest, created_at
    ) VALUES (
        p_gate_id, 'abort_receipt', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_receipt_canonical, p_abort_digest, v_now
    );
    UPDATE udas_system.system_transition_gates
       SET status = 'aborted', aborted_at = v_now
     WHERE gate_id = p_gate_id AND status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system abort gate transition lost race' USING ERRCODE = '40001';
    END IF;
    UPDATE udas_system.system_operation_bindings
       SET status = 'aborted', aborted_at = v_now, updated_at = v_now
     WHERE gate_id = p_gate_id AND status = 'pending';
END;
$$;
ALTER FUNCTION udas_system.system_gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea)
    OWNER TO udas_system_ops_owner;
REVOKE ALL ON FUNCTION udas_system.system_gate_s3_abort(uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION udas_system.system_gate_s5_finalize(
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
SET search_path = pg_catalog, udas_system, udas
AS
$$
DECLARE
    v_event_type text;
    v_now timestamptz;
BEGIN
    IF p_gate_id IS NULL OR p_ledger_id IS NULL OR p_record_seq IS NULL
       OR p_record_hash IS NULL OR p_checkpoint_seq IS NULL OR p_checkpoint_hash IS NULL
       OR p_association_receipt IS NULL OR p_association_digest IS NULL
       OR p_finalization_evidence_ref IS NULL OR p_finalization_digest IS NULL THEN
        RAISE EXCEPTION 'complete system S5 evidence is required' USING ERRCODE = '42501';
    END IF;
    IF octet_length(p_record_hash) <> 32 OR octet_length(p_checkpoint_hash) <> 32
       OR octet_length(p_association_digest) <> 32 OR octet_length(p_finalization_digest) <> 32
       OR octet_length(p_association_receipt) = 0
       OR char_length(p_finalization_evidence_ref) NOT BETWEEN 1 AND 256 THEN
        RAISE EXCEPTION 'system S5 evidence hash/digest/ref invalid' USING ERRCODE = '23514';
    END IF;
    IF p_retention_until IS NOT NULL AND p_retention_until <= clock_timestamp() THEN
        RAISE EXCEPTION 'system S5 retention_until must be null or future' USING ERRCODE = '23514';
    END IF;
    SELECT g.event_type INTO v_event_type
      FROM udas_system.system_transition_gates g
     WHERE g.gate_id = p_gate_id AND g.status = 'state_committed'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system S5 finalize requires state_committed gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas_system.assert_session_system_event_capable(v_event_type);
    v_now := clock_timestamp();
    INSERT INTO udas_system.system_transition_gate_evidence (
        gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, receipt_canonical, evidence_digest, created_at
    ) VALUES (
        p_gate_id, 'association_receipt', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_association_receipt, p_association_digest, v_now
    );
    INSERT INTO udas_system.system_transition_gate_evidence (
        gate_id, phase_kind, ledger_id, record_seq, record_hash,
        checkpoint_seq, checkpoint_hash, evidence_ref, evidence_digest, created_at
    ) VALUES (
        p_gate_id, 'finalization', p_ledger_id, p_record_seq, p_record_hash,
        p_checkpoint_seq, p_checkpoint_hash, p_finalization_evidence_ref,
        p_finalization_digest, v_now
    );
    UPDATE udas_system.system_transition_gates
       SET status = 'finalized', finalized_at = v_now
     WHERE gate_id = p_gate_id AND status = 'state_committed';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system S5 finalize lost race' USING ERRCODE = '40001';
    END IF;
    UPDATE udas_system.system_operation_bindings
       SET status = 'completed', completed_at = v_now,
           retention_until = p_retention_until, updated_at = v_now
     WHERE gate_id = p_gate_id AND status = 'pending';
END;
$$;
ALTER FUNCTION udas_system.system_gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) OWNER TO udas_system_ops_owner;
REVOKE ALL ON FUNCTION udas_system.system_gate_s5_finalize(
    uuid, uuid, bigint, bytea, bigint, bytea, bytea, bytea, text, bytea, timestamptz
) FROM PUBLIC;

-- DEC-11 limiter store functions. All capacity/refill/retry/TTL parameters are
-- explicit configuration inputs; no production numeric defaults are invented.
CREATE FUNCTION udas_limiter.consume_global_bucket(
    p_bucket_kind text,
    p_bucket_key text,
    p_capacity numeric,
    p_refill_per_second numeric,
    p_cost numeric,
    p_ttl_seconds integer
)
RETURNS TABLE (allowed boolean, remaining numeric, retry_after_seconds numeric)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_limiter
AS
$$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_tokens numeric;
    v_updated timestamptz;
    v_expires timestamptz;
    v_capacity numeric;
    v_refill numeric;
    v_allowed boolean;
    v_new numeric;
    v_retry numeric;
    v_attempt integer;
BEGIN
    IF p_bucket_kind IS NULL
       OR p_bucket_kind NOT IN ('pre_auth_global', 'pre_auth_source', 'pre_auth_route')
       OR p_bucket_key IS NULL OR char_length(p_bucket_key) NOT BETWEEN 1 AND 256
       OR p_capacity IS NULL OR p_capacity <= 0
       OR p_refill_per_second IS NULL OR p_refill_per_second < 0
       OR p_cost IS NULL OR p_cost <= 0 OR p_cost > p_capacity
       OR p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 THEN
        RAISE EXCEPTION 'global limiter bundle/config/cost invalid' USING ERRCODE = '22023';
    END IF;
    FOR v_attempt IN 1..3 LOOP
        INSERT INTO udas_limiter.global_buckets (
            bucket_kind, bucket_key, token_count, capacity,
            refill_tokens_per_second, updated_at, expires_at
        ) VALUES (
            p_bucket_kind, p_bucket_key, p_capacity, p_capacity,
            p_refill_per_second, v_now, v_now + make_interval(secs => p_ttl_seconds)
        )
        ON CONFLICT (bucket_kind, bucket_key) DO NOTHING;

        SELECT b.token_count, b.updated_at, b.expires_at, b.capacity, b.refill_tokens_per_second
          INTO v_tokens, v_updated, v_expires, v_capacity, v_refill
          FROM udas_limiter.global_buckets b
         WHERE b.bucket_kind = p_bucket_kind AND b.bucket_key = p_bucket_key
         FOR UPDATE;
        EXIT WHEN FOUND;
    END LOOP;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'global limiter bucket raced with cleanup' USING ERRCODE = '40001';
    END IF;
    IF v_expires <= v_now THEN
        v_tokens := p_capacity;
    ELSE
        v_tokens := LEAST(p_capacity, v_tokens + p_refill_per_second * EXTRACT(EPOCH FROM (v_now - v_updated)));
    END IF;
    IF v_tokens >= p_cost THEN
        v_allowed := true;
        v_new := v_tokens - p_cost;
        v_retry := 0;
    ELSE
        v_allowed := false;
        v_new := v_tokens;
        v_retry := CASE WHEN p_refill_per_second > 0 THEN (p_cost - v_tokens) / p_refill_per_second ELSE NULL END;
    END IF;
    UPDATE udas_limiter.global_buckets b
       SET token_count = v_new,
           capacity = p_capacity,
           refill_tokens_per_second = p_refill_per_second,
           updated_at = v_now,
           expires_at = v_now + make_interval(secs => p_ttl_seconds)
     WHERE b.bucket_kind = p_bucket_kind AND b.bucket_key = p_bucket_key;
    RETURN QUERY SELECT v_allowed, v_new, v_retry;
END;
$$;
ALTER FUNCTION udas_limiter.consume_global_bucket(text, text, numeric, numeric, numeric, integer)
    OWNER TO udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.consume_global_bucket(text, text, numeric, numeric, numeric, integer) FROM PUBLIC;

CREATE FUNCTION udas_limiter.consume_application_source_bucket(
    p_application_id uuid,
    p_trusted_source_ip inet,
    p_capacity numeric,
    p_refill_per_second numeric,
    p_cost numeric,
    p_ttl_seconds integer
)
RETURNS TABLE (allowed boolean, remaining numeric, retry_after_seconds numeric)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_limiter, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_now timestamptz := clock_timestamp();
    v_tokens numeric;
    v_updated timestamptz;
    v_expires timestamptz;
    v_allowed boolean;
    v_new numeric;
    v_retry numeric;
    v_attempt integer;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_application_id IS NULL OR p_trusted_source_ip IS NULL
       OR p_capacity IS NULL OR p_capacity <= 0
       OR p_refill_per_second IS NULL OR p_refill_per_second < 0
       OR p_cost IS NULL OR p_cost <= 0 OR p_cost > p_capacity
       OR p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 THEN
        RAISE EXCEPTION 'application/source limiter context/config/cost invalid' USING ERRCODE = '22023';
    END IF;
    FOR v_attempt IN 1..3 LOOP
        INSERT INTO udas_limiter.application_source_buckets (
            tenant_id, application_id, trusted_source_ip, token_count, capacity,
            refill_tokens_per_second, updated_at, expires_at
        ) VALUES (
            v_tenant, p_application_id, p_trusted_source_ip, p_capacity, p_capacity,
            p_refill_per_second, v_now, v_now + make_interval(secs => p_ttl_seconds)
        )
        ON CONFLICT (tenant_id, application_id, trusted_source_ip) DO NOTHING;

        SELECT b.token_count, b.updated_at, b.expires_at
          INTO v_tokens, v_updated, v_expires
          FROM udas_limiter.application_source_buckets b
         WHERE b.tenant_id = v_tenant AND b.application_id = p_application_id
           AND b.trusted_source_ip = p_trusted_source_ip
         FOR UPDATE;
        EXIT WHEN FOUND;
    END LOOP;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'application/source limiter bucket raced with cleanup' USING ERRCODE = '40001';
    END IF;
    IF v_expires <= v_now THEN
        v_tokens := p_capacity;
    ELSE
        v_tokens := LEAST(p_capacity, v_tokens + p_refill_per_second * EXTRACT(EPOCH FROM (v_now - v_updated)));
    END IF;
    IF v_tokens >= p_cost THEN
        v_allowed := true;
        v_new := v_tokens - p_cost;
        v_retry := 0;
    ELSE
        v_allowed := false;
        v_new := v_tokens;
        v_retry := CASE WHEN p_refill_per_second > 0 THEN (p_cost - v_tokens) / p_refill_per_second ELSE NULL END;
    END IF;
    UPDATE udas_limiter.application_source_buckets b
       SET token_count = v_new, capacity = p_capacity,
           refill_tokens_per_second = p_refill_per_second,
           updated_at = v_now, expires_at = v_now + make_interval(secs => p_ttl_seconds)
     WHERE b.tenant_id = v_tenant AND b.application_id = p_application_id
       AND b.trusted_source_ip = p_trusted_source_ip;
    RETURN QUERY SELECT v_allowed, v_new, v_retry;
END;
$$;
ALTER FUNCTION udas_limiter.consume_application_source_bucket(uuid, inet, numeric, numeric, numeric, integer)
    OWNER TO udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.consume_application_source_bucket(uuid, inet, numeric, numeric, numeric, integer) FROM PUBLIC;

CREATE FUNCTION udas_limiter.consume_credential_bucket(
    p_credential_public_id text,
    p_capacity numeric,
    p_refill_per_second numeric,
    p_cost numeric,
    p_ttl_seconds integer
)
RETURNS TABLE (allowed boolean, remaining numeric, retry_after_seconds numeric)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_limiter, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_now timestamptz := clock_timestamp();
    v_tokens numeric;
    v_updated timestamptz;
    v_expires timestamptz;
    v_allowed boolean;
    v_new numeric;
    v_retry numeric;
    v_attempt integer;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_credential_public_id IS NULL
       OR p_credential_public_id !~ '^[A-Za-z0-9_-]{16}$'
       OR p_capacity IS NULL OR p_capacity <= 0
       OR p_refill_per_second IS NULL OR p_refill_per_second < 0
       OR p_cost IS NULL OR p_cost <= 0 OR p_cost > p_capacity
       OR p_ttl_seconds IS NULL OR p_ttl_seconds <= 0 THEN
        RAISE EXCEPTION 'credential limiter context/config/cost invalid' USING ERRCODE = '22023';
    END IF;
    FOR v_attempt IN 1..3 LOOP
        INSERT INTO udas_limiter.credential_buckets (
            tenant_id, credential_public_id, token_count, capacity,
            refill_tokens_per_second, updated_at, expires_at
        ) VALUES (
            v_tenant, p_credential_public_id, p_capacity, p_capacity,
            p_refill_per_second, v_now, v_now + make_interval(secs => p_ttl_seconds)
        )
        ON CONFLICT (tenant_id, credential_public_id) DO NOTHING;

        SELECT b.token_count, b.updated_at, b.expires_at
          INTO v_tokens, v_updated, v_expires
          FROM udas_limiter.credential_buckets b
         WHERE b.tenant_id = v_tenant AND b.credential_public_id = p_credential_public_id
         FOR UPDATE;
        EXIT WHEN FOUND;
    END LOOP;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'credential limiter bucket raced with cleanup' USING ERRCODE = '40001';
    END IF;
    IF v_expires <= v_now THEN
        v_tokens := p_capacity;
    ELSE
        v_tokens := LEAST(p_capacity, v_tokens + p_refill_per_second * EXTRACT(EPOCH FROM (v_now - v_updated)));
    END IF;
    IF v_tokens >= p_cost THEN
        v_allowed := true;
        v_new := v_tokens - p_cost;
        v_retry := 0;
    ELSE
        v_allowed := false;
        v_new := v_tokens;
        v_retry := CASE WHEN p_refill_per_second > 0 THEN (p_cost - v_tokens) / p_refill_per_second ELSE NULL END;
    END IF;
    UPDATE udas_limiter.credential_buckets b
       SET token_count = v_new, capacity = p_capacity,
           refill_tokens_per_second = p_refill_per_second,
           updated_at = v_now, expires_at = v_now + make_interval(secs => p_ttl_seconds)
     WHERE b.tenant_id = v_tenant AND b.credential_public_id = p_credential_public_id;
    RETURN QUERY SELECT v_allowed, v_new, v_retry;
END;
$$;
ALTER FUNCTION udas_limiter.consume_credential_bucket(text, numeric, numeric, numeric, integer)
    OWNER TO udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.consume_credential_bucket(text, numeric, numeric, numeric, integer) FROM PUBLIC;

CREATE FUNCTION udas_limiter.read_store_circuit_state(p_store_name text)
RETURNS TABLE (state text, next_probe_at timestamptz, failure_count integer)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, udas_limiter
AS
$$
BEGIN
    IF p_store_name IS NULL OR p_store_name <> 'redis_global_preauth' THEN
        RAISE EXCEPTION 'unknown limiter store' USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT s.state, s.next_probe_at, s.failure_count
          FROM udas_limiter.store_circuit_state s
         WHERE s.store_name = p_store_name;
END;
$$;
ALTER FUNCTION udas_limiter.read_store_circuit_state(text) OWNER TO udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.read_store_circuit_state(text) FROM PUBLIC;

CREATE FUNCTION udas_limiter.record_store_circuit_result(
    p_store_name text,
    p_success boolean,
    p_failure_threshold integer,
    p_open_seconds integer
)
RETURNS TABLE (state text, next_probe_at timestamptz, failure_count integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_limiter
AS
$$
DECLARE
    v_now timestamptz := clock_timestamp();
    v_state text;
    v_next timestamptz;
    v_failures integer;
BEGIN
    IF p_store_name IS NULL OR p_store_name <> 'redis_global_preauth'
       OR p_success IS NULL
       OR p_failure_threshold IS NULL OR p_failure_threshold <= 0
       OR p_open_seconds IS NULL OR p_open_seconds <= 0 THEN
        RAISE EXCEPTION 'limiter circuit config/result invalid' USING ERRCODE = '22023';
    END IF;
    INSERT INTO udas_limiter.store_circuit_state (
        store_name, state, changed_at, next_probe_at, failure_count
    ) VALUES (p_store_name, 'closed', v_now, NULL, 0)
    ON CONFLICT (store_name) DO NOTHING;
    SELECT s.state, s.next_probe_at, s.failure_count
      INTO v_state, v_next, v_failures
      FROM udas_limiter.store_circuit_state s
     WHERE s.store_name = p_store_name
     FOR UPDATE;
    IF v_state = 'open' AND v_next IS NOT NULL AND v_now >= v_next THEN
        v_state := 'half_open';
        v_next := NULL;
    END IF;
    IF p_success THEN
        v_state := 'closed';
        v_failures := 0;
        v_next := NULL;
    ELSE
        v_failures := v_failures + 1;
        IF v_state = 'half_open' OR v_failures >= p_failure_threshold THEN
            v_state := 'open';
            v_next := v_now + make_interval(secs => p_open_seconds);
        END IF;
    END IF;
    UPDATE udas_limiter.store_circuit_state s
       SET state = v_state, next_probe_at = v_next, failure_count = v_failures
     WHERE s.store_name = p_store_name;
    RETURN QUERY SELECT v_state, v_next, v_failures;
END;
$$;
ALTER FUNCTION udas_limiter.record_store_circuit_result(text, boolean, integer, integer)
    OWNER TO udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.record_store_circuit_result(text, boolean, integer, integer) FROM PUBLIC;

CREATE FUNCTION udas_limiter.cleanup_expired_buckets(p_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas_limiter
AS
$$
DECLARE
    v_tenant uuid;
    v_now timestamptz := clock_timestamp();
    v_total integer := 0;
    v_n integer;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL OR p_limit IS NULL OR p_limit <= 0 THEN
        RAISE EXCEPTION 'tenant context and positive cleanup limit are required' USING ERRCODE = '42501';
    END IF;
    WITH doomed AS (
        SELECT bucket_kind, bucket_key FROM udas_limiter.global_buckets
         WHERE expires_at <= v_now
         ORDER BY expires_at LIMIT p_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM udas_limiter.global_buckets b USING doomed d
     WHERE b.bucket_kind = d.bucket_kind AND b.bucket_key = d.bucket_key;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;

    WITH doomed AS (
        SELECT tenant_id, application_id, trusted_source_ip
          FROM udas_limiter.application_source_buckets
         WHERE tenant_id = v_tenant AND expires_at <= v_now
         ORDER BY expires_at LIMIT p_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM udas_limiter.application_source_buckets b USING doomed d
     WHERE b.tenant_id = d.tenant_id AND b.application_id = d.application_id
       AND b.trusted_source_ip = d.trusted_source_ip;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;

    WITH doomed AS (
        SELECT tenant_id, credential_public_id
          FROM udas_limiter.credential_buckets
         WHERE tenant_id = v_tenant AND expires_at <= v_now
         ORDER BY expires_at LIMIT p_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM udas_limiter.credential_buckets b USING doomed d
     WHERE b.tenant_id = d.tenant_id AND b.credential_public_id = d.credential_public_id;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    v_total := v_total + v_n;
    RETURN v_total;
END;
$$;
ALTER FUNCTION udas_limiter.cleanup_expired_buckets(integer) OWNER TO udas_limiter_owner;
REVOKE ALL ON FUNCTION udas_limiter.cleanup_expired_buckets(integer) FROM PUBLIC;
