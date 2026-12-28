-- UDAS M1.5 schema freeze — 55 narrow S3 SECURITY DEFINER state-transition procedures (SSR-006)
-- Owners: dedicated NOLOGIN roles (udas_runtime_ops_owner, udas_control_ops_owner).
-- Every function: fixed search_path = pg_catalog, udas; zero dynamic SQL;
-- PUBLIC EXECUTE revoked; strict current_tenant_uuid() check; binds exact gate via
-- transaction-local app.current_gate_id (SSR-017); preserves approved global lock order:
--   1. application_auth_state
--   2. key_registry (sorted by immutable UUID)
--   3. credentials (sorted by immutable UUID)
--   4. operation_bindings
--   5. audit_events / audit_outbox / audit_outbox_delivery
-- Atomic state mutation + Class-A audit_events + audit_outbox + audit_outbox_delivery.
-- No Vault/IRA/network calls. No plaintext bearer secrets or raw HMAC keys.
-- Owner-approved architectural surface: 2026-12-28 (SSR-006 / SSR-007 / SSR-021).
-- Status: NOT EXECUTED against a live PostgreSQL instance.
SET ROLE udas_migrator;

-- ===========================================================================
-- 1. s3_credential_issue (runtime or control) — owner: udas_runtime_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_credential_issue(
    p_gate_id uuid,
    p_application_id uuid,
    p_credential_id uuid,
    p_public_id text,
    p_policy_version_id uuid,
    p_policy_snapshot_digest bytea,
    p_expires_at timestamptz,
    p_single_use boolean,
    p_max_uses integer,
    p_rotation_grace_seconds integer,
    p_credential_rotation_grace_seconds integer,
    p_verifier_id uuid,
    p_verifier_hash bytea,
    p_key_id uuid,
    p_key_scope_id uuid,
    p_expected_key_epoch bigint,
    p_rotation_interval_seconds bigint,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_id uuid;
    v_event_type text;
    v_op_ref text;
    v_actor_ref text;
    v_key_state text;
    v_key_epoch bigint;
    v_key_purpose text;
    v_now timestamptz;
    v_next_rot timestamptz;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.issue');
    IF p_gate_id IS NULL OR p_application_id IS NULL OR p_credential_id IS NULL
       OR p_public_id IS NULL OR p_policy_version_id IS NULL OR p_policy_snapshot_digest IS NULL
       OR p_verifier_id IS NULL OR p_verifier_hash IS NULL OR p_key_id IS NULL
       OR p_key_scope_id IS NULL OR p_expected_key_epoch IS NULL
       OR p_audit_outbox_id IS NULL OR p_audit_payload_canonical IS NULL
       OR p_audit_payload_digest IS NULL OR p_audit_event_digest IS NULL THEN
        RAISE EXCEPTION 'required s3_credential_issue argument is null' USING ERRCODE = '22004';
    END IF;

    -- Verify pending gate + S2 intent_receipt exists for this exact gate
    SELECT g.event_id, g.event_type, g.operation_ref, g.actor_ref
      INTO v_event_id, v_event_type, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.issue' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_credential_issue requires pending credential.issue gate' USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM udas.transition_gate_evidence e
         WHERE e.tenant_id = v_tenant AND e.gate_id = p_gate_id AND e.phase_kind = 'intent_receipt'
    ) THEN
        RAISE EXCEPTION 's3_credential_issue requires prior S2 intent_receipt' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    -- Lock order #2: key_registry (FOR SHARE — fence epoch/state without locking unrelated keys)
    SELECT kr.state, kr.registry_epoch, kr.purpose
      INTO v_key_state, v_key_epoch, v_key_purpose
      FROM udas.key_registry kr
     WHERE kr.tenant_id = v_tenant AND kr.key_id = p_key_id AND kr.scope_id = p_key_scope_id
     FOR SHARE;
    IF NOT FOUND OR v_key_state <> 'active' OR v_key_epoch <> p_expected_key_epoch
       OR v_key_purpose <> 'bearer-verifier' THEN
        RAISE EXCEPTION 'key registry fence failed for issuance' USING ERRCODE = '40001';
    END IF;

    v_now := clock_timestamp();
    v_next_rot := CASE
        WHEN p_rotation_interval_seconds IS NOT NULL
            THEN v_now + (p_rotation_interval_seconds * interval '1 second')
        ELSE NULL
    END;

    -- Lock order #3: credentials (insert created -> activate in same tx)
    INSERT INTO udas.credentials (
        tenant_id, credential_id, application_id, public_id, protocol, status,
        policy_version_id, policy_snapshot_digest, created_at, updated_at,
        expires_at, single_use, max_uses, rotation_grace_seconds,
        credential_rotation_grace_seconds
    ) VALUES (
        v_tenant, p_credential_id, p_application_id, p_public_id, 'bearer', 'created',
        p_policy_version_id, p_policy_snapshot_digest, v_now, v_now,
        p_expires_at, COALESCE(p_single_use, false), p_max_uses,
        COALESCE(p_rotation_grace_seconds, 0), COALESCE(p_credential_rotation_grace_seconds, 0)
    );

    INSERT INTO udas.credential_verifiers (
        tenant_id, credential_id, verifier_id, verifier_hash, algorithm,
        key_id, key_scope_id, key_purpose, created_at
    ) VALUES (
        v_tenant, p_credential_id, p_verifier_id, p_verifier_hash, 'HMAC-SHA-256',
        p_key_id, p_key_scope_id, 'bearer-verifier', v_now
    );

    UPDATE udas.credentials
       SET status = 'active',
           activated_at = v_now,
           rotation_interval_seconds = p_rotation_interval_seconds,
           rotation_anchor_at = CASE WHEN p_rotation_interval_seconds IS NOT NULL THEN v_now ELSE NULL END,
           next_rotation_at = v_next_rot,
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = p_credential_id;

    -- Lock order #4: operation_bindings
    UPDATE udas.operation_bindings
       SET result_credential_id = p_credential_id,
           result_public_id = p_public_id,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND gate_id = p_gate_id AND status = 'pending';

    -- Lock order #5: Class-A audit_events + audit_outbox + audit_outbox_delivery
    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.issue', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);

    RETURN v_now;
END;
$$;
ALTER FUNCTION udas.s3_credential_issue(
    uuid, uuid, uuid, text, uuid, bytea, timestamptz, boolean, integer,
    integer, integer, uuid, bytea, uuid, uuid, bigint, bigint,
    uuid, bytea, bytea, bytea, jsonb
) OWNER TO udas_runtime_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_issue(
    uuid, uuid, uuid, text, uuid, bytea, timestamptz, boolean, integer,
    integer, integer, uuid, bytea, uuid, uuid, bigint, bigint,
    uuid, bytea, bytea, bytea, jsonb
) FROM PUBLIC;

-- ===========================================================================
-- 2. s3_credential_consume (runtime or control) — owner: udas_runtime_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_credential_consume(
    p_gate_id uuid,
    p_credential_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS TABLE (new_status text, new_use_count bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_id uuid;
    v_op_ref text;
    v_actor_ref text;
    v_status text;
    v_expires timestamptz;
    v_grace_deadline timestamptz;
    v_single boolean;
    v_max_uses integer;
    v_use_count bigint;
    v_eff_limit bigint;
    v_now timestamptz;
    v_next_status text;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.consume');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.consume' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_credential_consume requires pending credential.consume gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    -- Lock order #3: credentials (post-lock clock sampling)
    SELECT c.status, c.expires_at, c.rotation_grace_deadline_at,
           c.single_use, c.max_uses, c.use_count
      INTO v_status, v_expires, v_grace_deadline, v_single, v_max_uses, v_use_count
      FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id
     FOR UPDATE;
    v_now := clock_timestamp();
    IF NOT FOUND OR v_status <> 'active' THEN
        RAISE EXCEPTION 'credential ineligible for consumption' USING ERRCODE = '23514';
    END IF;
    IF (v_expires IS NOT NULL AND v_now >= v_expires)
       OR (v_grace_deadline IS NOT NULL AND v_now >= v_grace_deadline) THEN
        RAISE EXCEPTION 'credential expired at post-lock instant' USING ERRCODE = '23514';
    END IF;

    v_eff_limit := CASE
        WHEN v_single THEN 1
        WHEN v_max_uses IS NOT NULL THEN v_max_uses::bigint
        ELSE NULL
    END;
    v_use_count := v_use_count + 1;
    IF v_eff_limit IS NOT NULL AND v_use_count >= v_eff_limit THEN
        v_next_status := 'consumed';
    ELSE
        v_next_status := 'active';
    END IF;

    UPDATE udas.credentials
       SET status = v_next_status,
           use_count = v_use_count,
           consumed_at = CASE WHEN v_next_status = 'consumed' THEN v_now ELSE NULL END,
           terminal_reason_code = CASE WHEN v_next_status = 'consumed' THEN 'use_limit_reached' ELSE NULL END,
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = p_credential_id;

    -- Lock order #5: Class-A audit + outbox + delivery
    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.consume', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);

    RETURN QUERY SELECT v_next_status, v_use_count;
END;
$$;
ALTER FUNCTION udas.s3_credential_consume(uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_runtime_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_consume(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 3. s3_credential_revoke (control only) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_credential_revoke(
    p_gate_id uuid,
    p_credential_id uuid,
    p_revocation_id uuid,
    p_reason_code text,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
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
    v_op_ref text;
    v_actor_ref text;
    v_status text;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.revoke');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.revoke' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_credential_revoke requires pending credential.revoke gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    SELECT c.status INTO v_status
      FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'credential not found' USING ERRCODE = '23503';
    END IF;
    IF v_status <> 'revoked' THEN
        UPDATE udas.credentials
           SET status = 'revoked',
               revoked_at = v_now,
               suspended_at = NULL,
               terminal_reason_code = p_reason_code,
               state_epoch = state_epoch + 1,
               updated_at = v_now
         WHERE tenant_id = v_tenant AND credential_id = p_credential_id;

        INSERT INTO udas.revocations (
            tenant_id, id, credential_id, revoked_at, reason_code,
            actor_ref, operation_ref, event_id, created_at
        ) VALUES (
            v_tenant, p_revocation_id, p_credential_id, v_now, p_reason_code,
            COALESCE(v_actor_ref, 'control'), v_op_ref, v_event_id, v_now
        );
    END IF;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.revoke', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);
END;
$$;
ALTER FUNCTION udas.s3_credential_revoke(uuid, uuid, uuid, text, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_revoke(uuid, uuid, uuid, text, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 4. s3_credential_suspend (control only) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_credential_suspend(
    p_gate_id uuid,
    p_credential_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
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
    v_op_ref text;
    v_actor_ref text;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.suspend');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.suspend' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_credential_suspend requires pending credential.suspend gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    PERFORM 1 FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id AND c.status = 'active'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'credential not active for suspend' USING ERRCODE = '23514';
    END IF;
    UPDATE udas.credentials
       SET status = 'suspended', suspended_at = v_now, state_epoch = state_epoch + 1, updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = p_credential_id;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.suspend', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);
END;
$$;
ALTER FUNCTION udas.s3_credential_suspend(uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_suspend(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 5. s3_credential_reactivate (control only) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_credential_reactivate(
    p_gate_id uuid,
    p_credential_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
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
    v_op_ref text;
    v_actor_ref text;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.reactivate');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.reactivate' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_credential_reactivate requires pending credential.reactivate gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    PERFORM 1 FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id AND c.status = 'suspended'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'credential not suspended for reactivate' USING ERRCODE = '23514';
    END IF;
    UPDATE udas.credentials
       SET status = 'active', suspended_at = NULL, state_epoch = state_epoch + 1, updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = p_credential_id;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.reactivate', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);
END;
$$;
ALTER FUNCTION udas.s3_credential_reactivate(uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_reactivate(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 6. s3_credential_expire (control only) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_credential_expire(
    p_credential_id uuid,
    p_reason_code text DEFAULT 'expired_natural'
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_now timestamptz;
    v_expires timestamptz;
    v_status text;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    IF NOT (
        pg_has_role(session_user, 'udas_control_shared_grp', 'MEMBER')
        OR pg_has_role(session_user, 'udas_control_cell_grp', 'MEMBER')
        OR pg_has_role(session_user, 'udas_recovery_grp', 'MEMBER')
    ) THEN
        RAISE EXCEPTION 'session is not authorized for credential natural expiry' USING ERRCODE = '42501';
    END IF;
    SELECT c.status, c.expires_at INTO v_status, v_expires
      FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = p_credential_id
     FOR UPDATE;
    v_now := clock_timestamp();
    IF NOT FOUND OR v_status NOT IN ('active', 'suspended') OR v_expires IS NULL OR v_now < v_expires THEN
        RAISE EXCEPTION 'credential not eligible for natural expiry' USING ERRCODE = '23514';
    END IF;
    UPDATE udas.credentials
       SET status = 'expired',
           suspended_at = NULL,
           expired_at = v_now,
           terminal_reason_code = COALESCE(p_reason_code, 'expired_natural'),
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = p_credential_id;
END;
$$;
ALTER FUNCTION udas.s3_credential_expire(uuid, text) OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_credential_expire(uuid, text) FROM PUBLIC;

-- ===========================================================================
-- 7. s3_rotation_issue_replacement (runtime or control) — owner: udas_runtime_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_rotation_issue_replacement(
    p_gate_id uuid,
    p_rotation_id uuid,
    p_public_id text,
    p_policy_snapshot_digest bytea,
    p_expires_at timestamptz,
    p_verifier_id uuid,
    p_verifier_hash bytea,
    p_key_id uuid,
    p_key_scope_id uuid,
    p_expected_key_epoch bigint,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_id uuid;
    v_op_ref text;
    v_actor_ref text;
    v_wf record;
    v_key_state text;
    v_key_epoch bigint;
    v_key_purpose text;
    v_old record;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.rotate_issue');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.rotate_issue' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_rotation_issue_replacement requires pending credential.rotate_issue gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    SELECT rw.* INTO v_wf
      FROM udas.rotation_workflows rw
     WHERE rw.tenant_id = v_tenant AND rw.rotation_id = p_rotation_id AND rw.workflow_state = 'requested';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rotation workflow not found or not in requested state' USING ERRCODE = '23514';
    END IF;

    -- Lock order #2: key_registry (FOR SHARE)
    SELECT kr.state, kr.registry_epoch, kr.purpose
      INTO v_key_state, v_key_epoch, v_key_purpose
      FROM udas.key_registry kr
     WHERE kr.tenant_id = v_tenant AND kr.key_id = p_key_id AND kr.scope_id = p_key_scope_id
     FOR SHARE;
    IF NOT FOUND OR v_key_state <> 'active' OR v_key_epoch <> p_expected_key_epoch
       OR v_key_purpose <> 'bearer-verifier' THEN
        RAISE EXCEPTION 'key registry fence failed for replacement issuance' USING ERRCODE = '40001';
    END IF;

    -- Lock order #3: old credential (FOR UPDATE)
    SELECT c.single_use, c.max_uses, c.rotation_grace_seconds, c.credential_rotation_grace_seconds
      INTO v_old
      FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = v_wf.old_credential_id AND c.status = 'active'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'old credential must remain active during replacement issuance' USING ERRCODE = '23514';
    END IF;

    -- Replacement starts created (non-authorizing), fresh public_id/verifier, zero use_count
    INSERT INTO udas.credentials (
        tenant_id, credential_id, application_id, public_id, protocol, status,
        policy_version_id, policy_snapshot_digest, created_at, updated_at,
        expires_at, single_use, max_uses, rotation_grace_seconds,
        credential_rotation_grace_seconds
    ) VALUES (
        v_tenant, v_wf.reserved_replacement_credential_id, v_wf.application_id, p_public_id,
        'bearer', 'created', v_wf.policy_version_id, p_policy_snapshot_digest, v_now, v_now,
        p_expires_at, v_old.single_use, v_old.max_uses,
        v_old.rotation_grace_seconds, v_old.credential_rotation_grace_seconds
    );
    INSERT INTO udas.credential_verifiers (
        tenant_id, credential_id, verifier_id, verifier_hash, algorithm,
        key_id, key_scope_id, key_purpose, created_at
    ) VALUES (
        v_tenant, v_wf.reserved_replacement_credential_id, p_verifier_id, p_verifier_hash,
        'HMAC-SHA-256', p_key_id, p_key_scope_id, 'bearer-verifier', v_now
    );
    INSERT INTO udas.credential_replacement_relations (
        tenant_id, rotation_id, application_id, old_credential_id,
        replacement_credential_id, rotation_mode, disposition, created_at
    ) VALUES (
        v_tenant, p_rotation_id, v_wf.application_id, v_wf.old_credential_id,
        v_wf.reserved_replacement_credential_id, v_wf.rotation_mode, 'issued', v_now
    );

    UPDATE udas.credentials
       SET rotation_attempt_count = rotation_attempt_count + 1,
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = v_wf.old_credential_id;

    UPDATE udas.rotation_workflows
       SET workflow_state = 'replacement_created', updated_at = v_now
     WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;
    UPDATE udas.rotation_workflows
       SET workflow_state = 'issuance_completed', updated_at = v_now
     WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.rotate_issue', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);

    RETURN v_wf.reserved_replacement_credential_id;
END;
$$;
ALTER FUNCTION udas.s3_rotation_issue_replacement(
    uuid, uuid, text, bytea, timestamptz, uuid, bytea, uuid, uuid, bigint,
    uuid, bytea, bytea, bytea, jsonb
) OWNER TO udas_runtime_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_rotation_issue_replacement(
    uuid, uuid, text, bytea, timestamptz, uuid, bytea, uuid, uuid, bigint,
    uuid, bytea, bytea, bytea, jsonb
) FROM PUBLIC;

-- ===========================================================================
-- 8. s3_rotation_activate_replacement (runtime or control) — owner: udas_runtime_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_rotation_activate_replacement(
    p_gate_id uuid,
    p_rotation_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_id uuid;
    v_op_ref text;
    v_actor_ref text;
    v_wf record;
    v_old_expiry timestamptz;
    v_now timestamptz;
    v_grace_deadline timestamptz := NULL;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.rotate_activate');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.rotate_activate' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_rotation_activate_replacement requires pending credential.rotate_activate gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    SELECT rw.* INTO v_wf
      FROM udas.rotation_workflows rw
     WHERE rw.tenant_id = v_tenant AND rw.rotation_id = p_rotation_id
       AND rw.workflow_state IN ('issuance_completed', 'activation_pending');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rotation workflow not eligible for activation' USING ERRCODE = '23514';
    END IF;

    -- Lock order #3: lock BOTH credentials sorted by immutable UUID (prevents deadlock)
    PERFORM 1 FROM udas.credentials c
     WHERE c.tenant_id = v_tenant
       AND c.credential_id IN (v_wf.old_credential_id, v_wf.reserved_replacement_credential_id)
     ORDER BY c.credential_id
     FOR UPDATE;

    SELECT c.expires_at INTO v_old_expiry
      FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = v_wf.old_credential_id AND c.status = 'active';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'old credential must be active at activation S3' USING ERRCODE = '23514';
    END IF;

    v_now := clock_timestamp();

    -- Advance replacement relation through activation_pending if still issued
    UPDATE udas.credential_replacement_relations
       SET disposition = 'activation_pending'
     WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id AND disposition = 'issued';

    -- Activate replacement credential
    UPDATE udas.credentials
       SET status = 'active',
           activated_at = v_now,
           rotation_interval_seconds = v_wf.effective_interval_seconds,
           rotation_anchor_at = v_now,
           next_rotation_at = v_now + (v_wf.effective_interval_seconds * interval '1 second'),
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = v_wf.reserved_replacement_credential_id;

    IF v_wf.rotation_mode = 'zero_overlap' THEN
        -- Zero-overlap: revoke old atomically at S3 (deferred postcheck validates commit state)
        UPDATE udas.credentials
           SET status = 'revoked',
               revoked_at = v_now,
               rotated_out = true,
               terminal_reason_code = 'rotation_superseded',
               state_epoch = state_epoch + 1,
               updated_at = v_now
         WHERE tenant_id = v_tenant AND credential_id = v_wf.old_credential_id;
        UPDATE udas.credential_replacement_relations
           SET disposition = 'zero_overlap_pending',
               activated_at = v_now
         WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;
    ELSE
        -- Grace mode: immutable deadline = min(old.expires_at, activated_at + effective_grace_seconds)
        v_grace_deadline := v_now + make_interval(secs => v_wf.effective_grace_seconds);
        IF v_old_expiry IS NOT NULL AND v_old_expiry < v_grace_deadline THEN
            v_grace_deadline := v_old_expiry;
        END IF;
        UPDATE udas.credentials
           SET rotated_out = true,
               rotation_grace_deadline_at = v_grace_deadline,
               last_rotation_at = v_now,
               state_epoch = state_epoch + 1,
               updated_at = v_now
         WHERE tenant_id = v_tenant AND credential_id = v_wf.old_credential_id;
        UPDATE udas.credential_replacement_relations
           SET disposition = 'active_grace',
               activated_at = v_now,
               grace_deadline_at = v_grace_deadline
         WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;
    END IF;

    IF v_wf.workflow_state = 'issuance_completed' THEN
        UPDATE udas.rotation_workflows
           SET workflow_state = 'activation_pending', updated_at = v_now
         WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;
    END IF;
    UPDATE udas.rotation_workflows
       SET workflow_state = 'activation_committed', updated_at = v_now
     WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;
    IF v_wf.rotation_mode = 'grace' THEN
        UPDATE udas.rotation_workflows
           SET workflow_state = 'active_grace', updated_at = v_now
         WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;
    END IF;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.rotate_activate', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);

    RETURN v_grace_deadline;
END;
$$;
ALTER FUNCTION udas.s3_rotation_activate_replacement(uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_runtime_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_rotation_activate_replacement(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 9. s3_rotation_grace_expire (runtime or control) — owner: udas_runtime_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_rotation_grace_expire(
    p_gate_id uuid,
    p_rotation_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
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
    v_op_ref text;
    v_actor_ref text;
    v_wf record;
    v_deadline timestamptz;
    v_now timestamptz;
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    PERFORM udas.assert_session_event_capable('credential.rotation_grace_expire');
    SELECT g.event_id, g.operation_ref, g.actor_ref
      INTO v_event_id, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type = 'credential.rotation_grace_expire' AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_rotation_grace_expire requires pending credential.rotation_grace_expire gate' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('app.current_gate_id', p_gate_id::text, true);

    SELECT rw.* INTO v_wf
      FROM udas.rotation_workflows rw
     WHERE rw.tenant_id = v_tenant AND rw.rotation_id = p_rotation_id AND rw.workflow_state = 'active_grace';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'rotation workflow not in active_grace state' USING ERRCODE = '23514';
    END IF;

    SELECT c.rotation_grace_deadline_at INTO v_deadline
      FROM udas.credentials c
     WHERE c.tenant_id = v_tenant AND c.credential_id = v_wf.old_credential_id AND c.status = 'active'
     FOR UPDATE;
    v_now := clock_timestamp();
    IF NOT FOUND OR v_deadline IS NULL OR v_now < v_deadline THEN
        RAISE EXCEPTION 'rotation grace deadline has not elapsed' USING ERRCODE = '23514';
    END IF;

    UPDATE udas.credentials
       SET status = 'expired',
           expired_at = v_now,
           terminal_reason_code = 'rotation_grace_expired',
           state_epoch = state_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND credential_id = v_wf.old_credential_id;

    UPDATE udas.credential_replacement_relations
       SET disposition = 'grace_completed',
           terminal_at = v_now,
           terminal_event_id = v_event_id,
           terminal_reason_code = 'rotation_grace_expired'
     WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;

    UPDATE udas.rotation_workflows
       SET workflow_state = 'completed', completed_at = v_now, updated_at = v_now
     WHERE tenant_id = v_tenant AND rotation_id = p_rotation_id;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', 'credential.rotation_grace_expire', v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);
END;
$$;
ALTER FUNCTION udas.s3_rotation_grace_expire(uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_runtime_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_rotation_grace_expire(uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 10. s3_key_transition (control only; NO credential fan-out) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_key_transition(
    p_gate_id uuid,
    p_key_id uuid,
    p_expected_epoch bigint,
    p_new_state text,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    v_tenant uuid;
    v_event_id uuid;
    v_event_type text;
    v_op_ref text;
    v_actor_ref text;
    v_curr_epoch bigint;
    v_new_epoch bigint;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    SELECT g.event_id, g.event_type, g.operation_ref, g.actor_ref
      INTO v_event_id, v_event_type, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type IN ('key.rotate', 'key.retire') AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_key_transition requires pending key.rotate or key.retire gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);

    -- Lock order #2 ONLY (never fan out to credential rows)
    SELECT kr.registry_epoch INTO v_curr_epoch
      FROM udas.key_registry kr
     WHERE kr.tenant_id = v_tenant AND kr.key_id = p_key_id
     FOR UPDATE;
    IF NOT FOUND OR v_curr_epoch <> p_expected_epoch THEN
        RAISE EXCEPTION 'key registry epoch mismatch or missing key' USING ERRCODE = '40001';
    END IF;
    v_new_epoch := v_curr_epoch + 1;
    UPDATE udas.key_registry
       SET state = p_new_state, registry_epoch = v_new_epoch, state_changed_at = v_now
     WHERE tenant_id = v_tenant AND key_id = p_key_id;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', v_event_type, v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);

    RETURN v_new_epoch;
END;
$$;
ALTER FUNCTION udas.s3_key_transition(uuid, uuid, bigint, text, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_key_transition(uuid, uuid, bigint, text, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 11. s3_application_credential_activate (control only) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_application_credential_activate(
    p_gate_id uuid,
    p_application_id uuid,
    p_application_credential_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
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
    v_event_type text;
    v_op_ref text;
    v_actor_ref text;
    v_key_id uuid;
    v_scope_id uuid;
    v_key_state text;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    SELECT g.event_id, g.event_type, g.operation_ref, g.actor_ref
      INTO v_event_id, v_event_type, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type IN ('application.reactivate', 'credential.issue') AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_application_credential_activate requires pending gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);

    -- Lock order #1: application_auth_state
    PERFORM 1 FROM udas.application_auth_state s
     WHERE s.tenant_id = v_tenant AND s.application_id = p_application_id
     FOR UPDATE;

    SELECT ac.key_id, ac.key_scope_id INTO v_key_id, v_scope_id
      FROM udas.application_credentials ac
     WHERE ac.tenant_id = v_tenant AND ac.application_id = p_application_id
       AND ac.id = p_application_credential_id AND ac.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pending application credential not found' USING ERRCODE = '23503';
    END IF;

    -- Lock order #2: key_registry (FOR SHARE)
    SELECT kr.state INTO v_key_state
      FROM udas.key_registry kr
     WHERE kr.tenant_id = v_tenant AND kr.key_id = v_key_id AND kr.scope_id = v_scope_id
       AND kr.purpose = 'application-auth'
     FOR SHARE;
    IF NOT FOUND OR v_key_state <> 'active' THEN
        RAISE EXCEPTION 'application-auth key must be active' USING ERRCODE = '23514';
    END IF;

    UPDATE udas.application_credentials
       SET status = 'active', activated_at = v_now
     WHERE tenant_id = v_tenant AND id = p_application_credential_id;

    UPDATE udas.application_auth_state
       SET active_credential_id = p_application_credential_id,
           auth_epoch = auth_epoch + 1,
           updated_at = v_now
     WHERE tenant_id = v_tenant AND application_id = p_application_id;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', v_event_type, v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);
END;
$$;
ALTER FUNCTION udas.s3_application_credential_activate(uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_application_credential_activate(uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;

-- ===========================================================================
-- 12. s3_application_credential_revoke (control only) — owner: udas_control_ops_owner
-- ===========================================================================
CREATE FUNCTION udas.s3_application_credential_revoke(
    p_gate_id uuid,
    p_application_id uuid,
    p_application_credential_id uuid,
    p_audit_outbox_id uuid,
    p_audit_payload_canonical bytea,
    p_audit_payload_digest bytea,
    p_audit_event_digest bytea,
    p_target_metadata jsonb DEFAULT '{}'::jsonb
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
    v_event_type text;
    v_op_ref text;
    v_actor_ref text;
    v_active_id uuid;
    v_now timestamptz := clock_timestamp();
BEGIN
    v_tenant := udas.current_tenant_uuid();
    IF v_tenant IS NULL THEN
        RAISE EXCEPTION 'tenant context is required' USING ERRCODE = '42501';
    END IF;
    SELECT g.event_id, g.event_type, g.operation_ref, g.actor_ref
      INTO v_event_id, v_event_type, v_op_ref, v_actor_ref
      FROM udas.transition_gates g
     WHERE g.tenant_id = v_tenant AND g.gate_id = p_gate_id
       AND g.event_type IN ('application.disable', 'credential.revoke') AND g.status = 'pending';
    IF NOT FOUND THEN
        RAISE EXCEPTION 's3_application_credential_revoke requires pending gate' USING ERRCODE = '23514';
    END IF;
    PERFORM udas.assert_session_event_capable(v_event_type);

    -- Lock order #1: application_auth_state
    SELECT s.active_credential_id INTO v_active_id
      FROM udas.application_auth_state s
     WHERE s.tenant_id = v_tenant AND s.application_id = p_application_id
     FOR UPDATE;

    UPDATE udas.application_credentials
       SET status = 'revoked', revoked_at = v_now
     WHERE tenant_id = v_tenant AND application_id = p_application_id
       AND id = p_application_credential_id AND status IN ('pending', 'active');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'application credential not eligible for revocation' USING ERRCODE = '23514';
    END IF;

    IF v_active_id = p_application_credential_id THEN
        UPDATE udas.application_auth_state
           SET active_credential_id = NULL,
               auth_epoch = auth_epoch + 1,
               updated_at = v_now
         WHERE tenant_id = v_tenant AND application_id = p_application_id;
    END IF;

    INSERT INTO udas.audit_events (
        tenant_id, event_id, event_class, event_type, actor_ref, operation_ref,
        target_metadata, payload_canonical, payload_digest, event_digest, created_at_ms, created_at
    ) VALUES (
        v_tenant, v_event_id, 'A', v_event_type, v_actor_ref, v_op_ref,
        COALESCE(p_target_metadata, '{}'::jsonb), p_audit_payload_canonical,
        p_audit_payload_digest, p_audit_event_digest, (extract(epoch FROM v_now) * 1000)::bigint, v_now
    );
    INSERT INTO udas.audit_outbox (
        tenant_id, outbox_id, audit_event_id, event_id, payload_canonical, payload_digest, created_at
    ) VALUES (
        v_tenant, p_audit_outbox_id, v_event_id, v_event_id,
        p_audit_payload_canonical, p_audit_payload_digest, v_now
    );
    INSERT INTO udas.audit_outbox_delivery (tenant_id, outbox_id, updated_at)
    VALUES (v_tenant, p_audit_outbox_id, v_now);
END;
$$;
ALTER FUNCTION udas.s3_application_credential_revoke(uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb)
    OWNER TO udas_control_ops_owner;
REVOKE ALL ON FUNCTION udas.s3_application_credential_revoke(uuid, uuid, uuid, uuid, bytea, bytea, bytea, jsonb) FROM PUBLIC;
