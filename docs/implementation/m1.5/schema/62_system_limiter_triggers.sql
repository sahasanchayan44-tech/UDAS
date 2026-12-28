-- UDAS M1.5 schema freeze — 62 system and limiter triggers
SET ROLE udas_migrator;

CREATE FUNCTION udas_system.tg_system_key_registry_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system key registry rows cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'active' OR NEW.registry_epoch <> 1 THEN
            RAISE EXCEPTION 'new system key starts active with epoch 1'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.key_id IS DISTINCT FROM OLD.key_id
       OR NEW.system_purpose IS DISTINCT FROM OLD.system_purpose
       OR NEW.algorithm_profile IS DISTINCT FROM OLD.algorithm_profile
       OR NEW.provider_ref IS DISTINCT FROM OLD.provider_ref
       OR NEW.provider_native_version IS DISTINCT FROM OLD.provider_native_version
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'system key immutable mapping/identity columns cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.state = OLD.state THEN
        RAISE EXCEPTION 'system key update must be a real state transition'
            USING ERRCODE = '55000';
    END IF;
    IF NOT ((OLD.state = 'active' AND NEW.state IN ('verify_only', 'retired'))
            OR (OLD.state = 'verify_only' AND NEW.state = 'retired')) THEN
        RAISE EXCEPTION 'illegal system key transition % -> %', OLD.state, NEW.state
            USING ERRCODE = '55000';
    END IF;
    IF NEW.registry_epoch <> OLD.registry_epoch + 1 THEN
        RAISE EXCEPTION 'system key registry_epoch must increment by exactly one'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.state_changed_at < OLD.state_changed_at THEN
        RAISE EXCEPTION 'system key state_changed_at cannot move backward'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_key_registry_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_key_registry_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.system_key_registry
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_key_registry_guard();

CREATE FUNCTION udas_system.tg_system_audit_append_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS
$$
BEGIN
    RAISE EXCEPTION 'system audit relation %.% is append-only', TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = '55000';
END;
$$;
ALTER FUNCTION udas_system.tg_system_audit_append_only() OWNER TO udas_migrator;

CREATE TRIGGER system_audit_events_append_only
BEFORE UPDATE OR DELETE ON udas_system.system_audit_events
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_audit_append_only();

CREATE TRIGGER system_audit_outbox_append_only
BEFORE UPDATE OR DELETE ON udas_system.system_audit_outbox
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_audit_append_only();

CREATE FUNCTION udas_system.tg_system_outbox_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
DECLARE
    audit_payload bytea;
    audit_digest bytea;
BEGIN
    SELECT ae.payload_canonical, ae.payload_digest
      INTO audit_payload, audit_digest
      FROM udas_system.system_audit_events ae
     WHERE ae.event_id = NEW.audit_event_id;
    IF NOT FOUND
       OR audit_payload IS DISTINCT FROM NEW.payload_canonical
       OR audit_digest IS DISTINCT FROM NEW.payload_digest THEN
        RAISE EXCEPTION 'system outbox must equal immutable system audit payload/digest'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_outbox_insert_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_audit_outbox_insert_guard
BEFORE INSERT ON udas_system.system_audit_outbox
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_outbox_insert_guard();

CREATE FUNCTION udas_system.tg_system_delivery_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system outbox delivery cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.delivery_state <> 'pending' OR NEW.attempt_count <> 0
           OR NEW.sink_ack_ref IS NOT NULL OR NEW.lease_owner IS NOT NULL
           OR NEW.lease_until IS NOT NULL THEN
            RAISE EXCEPTION 'system delivery starts pending with zero attempts'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.outbox_id IS DISTINCT FROM OLD.outbox_id THEN
        RAISE EXCEPTION 'system delivery identity is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.attempt_count < OLD.attempt_count THEN
        RAISE EXCEPTION 'system delivery attempt_count cannot decrease'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.delivery_state <> OLD.delivery_state THEN
        IF NOT (
            (OLD.delivery_state = 'pending' AND NEW.delivery_state IN ('leased', 'quarantined'))
            OR (OLD.delivery_state = 'leased' AND NEW.delivery_state IN ('pending', 'delivered', 'quarantined'))
            OR (OLD.delivery_state = 'quarantined' AND NEW.delivery_state = 'pending'
                AND (pg_has_role(current_user, 'udas_recovery_grp', 'MEMBER')
                     OR pg_has_role(current_user, 'udas_migrator', 'MEMBER')))
        ) THEN
            RAISE EXCEPTION 'illegal system delivery transition % -> %',
                OLD.delivery_state, NEW.delivery_state USING ERRCODE = '55000';
        END IF;
    ELSIF OLD.delivery_state = 'delivered' THEN
        RAISE EXCEPTION 'delivered system delivery metadata is terminal'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_delivery_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_audit_outbox_delivery_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.system_audit_outbox_delivery
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_delivery_guard();

CREATE FUNCTION udas_system.tg_system_quarantine_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system quarantine records cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.remediation_status <> 'open' THEN
            RAISE EXCEPTION 'system quarantine starts open'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.outbox_id IS DISTINCT FROM OLD.outbox_id
       OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
       OR NEW.evidence_ref IS DISTINCT FROM OLD.evidence_ref
       OR NEW.quarantined_at IS DISTINCT FROM OLD.quarantined_at THEN
        RAISE EXCEPTION 'system quarantine immutable columns cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.remediation_status = 'resolved' AND NEW.remediation_status <> 'resolved' THEN
        RAISE EXCEPTION 'resolved system quarantine cannot reopen'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_quarantine_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_audit_quarantine_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.system_audit_quarantine
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_quarantine_guard();

CREATE FUNCTION udas_system.tg_system_legal_holds_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system legal holds cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.hold_scope IS DISTINCT FROM OLD.hold_scope
       OR NEW.event_class IS DISTINCT FROM OLD.event_class
       OR NEW.reason_ref IS DISTINCT FROM OLD.reason_ref
       OR NEW.placed_by IS DISTINCT FROM OLD.placed_by
       OR NEW.placed_at IS DISTINCT FROM OLD.placed_at THEN
        RAISE EXCEPTION 'system legal hold immutable columns cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'released' AND NEW.status <> 'released' THEN
        RAISE EXCEPTION 'released system legal hold cannot reopen'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_legal_holds_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_audit_legal_holds_guard
BEFORE UPDATE OR DELETE ON udas_system.system_audit_legal_holds
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_legal_holds_guard();

CREATE FUNCTION udas_system.tg_system_gates_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
DECLARE
    evidence_count integer;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system transition gates cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' THEN
            RAISE EXCEPTION 'system gate insert must be pending'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.scope_type = 'system_key'
           AND NOT EXISTS (SELECT 1 FROM udas_system.system_key_registry k
                           WHERE k.key_id = NEW.scope_system_key_id) THEN
            RAISE EXCEPTION 'system gate scope key does not exist'
                USING ERRCODE = '23503';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.gate_id IS DISTINCT FROM OLD.gate_id OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.database_system_id IS DISTINCT FROM OLD.database_system_id
       OR NEW.event_type IS DISTINCT FROM OLD.event_type
       OR NEW.event_digest IS DISTINCT FROM OLD.event_digest
       OR NEW.operation_ref IS DISTINCT FROM OLD.operation_ref
       OR NEW.actor_ref IS DISTINCT FROM OLD.actor_ref
       OR NEW.scope_type IS DISTINCT FROM OLD.scope_type
       OR NEW.scope_system_key_id IS DISTINCT FROM OLD.scope_system_key_id
       OR NEW.created_at_ms IS DISTINCT FROM OLD.created_at_ms
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'system gate identity/scope/digest columns are immutable'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status IN ('finalized', 'aborted') THEN
        RAISE EXCEPTION 'terminal system gate cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.status = OLD.status THEN
        RAISE EXCEPTION 'system gate update must be a lifecycle transition'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'pending' AND NEW.status = 'state_committed' THEN
        SELECT count(*) INTO evidence_count FROM udas_system.system_transition_gate_evidence e
         WHERE e.gate_id = NEW.gate_id AND e.phase_kind = 'state_committed';
        IF evidence_count <> 1 OR NEW.state_committed_at IS NULL THEN
            RAISE EXCEPTION 'system state_committed requires evidence and timestamp'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status = 'pending' AND NEW.status = 'aborted' THEN
        SELECT count(*) INTO evidence_count FROM udas_system.system_transition_gate_evidence e
         WHERE e.gate_id = NEW.gate_id AND e.phase_kind = 'abort_receipt';
        IF evidence_count <> 1 OR NEW.aborted_at IS NULL THEN
            RAISE EXCEPTION 'system abort requires abort_receipt evidence and timestamp'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status = 'state_committed' AND NEW.status = 'finalized' THEN
        SELECT count(*) INTO evidence_count FROM udas_system.system_transition_gate_evidence e
         WHERE e.gate_id = NEW.gate_id
           AND e.phase_kind IN ('state_committed', 'association_receipt', 'finalization');
        IF evidence_count <> 3 OR NEW.finalized_at IS NULL
           OR NEW.finalized_at < OLD.state_committed_at THEN
            RAISE EXCEPTION 'system finalize requires full evidence and monotonic timestamp'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'illegal system gate transition % -> %', OLD.status, NEW.status
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_gates_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_transition_gates_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.system_transition_gates
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_gates_guard();

CREATE FUNCTION udas_system.tg_validate_system_gate_target()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
DECLARE
    found_target boolean := false;
BEGIN
    IF NEW.target_type = 'system' THEN
        found_target := (NEW.target_id = NEW.gate_id);
    ELSIF NEW.target_type = 'system_key' THEN
        SELECT EXISTS (SELECT 1 FROM udas_system.system_key_registry k
                        WHERE k.key_id = NEW.target_id) INTO found_target;
    ELSIF NEW.target_type = 'platform_administrator' THEN
        SELECT EXISTS (SELECT 1 FROM udas_system.platform_administrators a
                        WHERE a.admin_id = NEW.target_id) INTO found_target;
    END IF;
    IF NOT found_target THEN
        RAISE EXCEPTION 'system gate target %.% does not resolve', NEW.target_type, NEW.target_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION udas_system.tg_validate_system_gate_target() OWNER TO udas_migrator;

CREATE CONSTRAINT TRIGGER system_gate_targets_validate
AFTER INSERT ON udas_system.system_transition_gate_targets
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_validate_system_gate_target();

CREATE FUNCTION udas_system.tg_require_system_gate_targets()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM udas_system.system_transition_gate_targets t
                   WHERE t.gate_id = NEW.gate_id) THEN
        RAISE EXCEPTION 'system transition gate must have at least one target'
            USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION udas_system.tg_require_system_gate_targets() OWNER TO udas_migrator;

CREATE CONSTRAINT TRIGGER system_gates_require_targets
AFTER INSERT ON udas_system.system_transition_gates
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_require_system_gate_targets();

CREATE TRIGGER system_gate_targets_append_only
BEFORE UPDATE OR DELETE ON udas_system.system_transition_gate_targets
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();

CREATE FUNCTION udas_system.tg_system_gate_evidence_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
DECLARE
    gate_status text;
    gate_event_id uuid;
    outbox_digest bytea;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'system gate evidence is append-only'
            USING ERRCODE = '55000';
    END IF;
    SELECT g.status, g.event_id INTO gate_status, gate_event_id
      FROM udas_system.system_transition_gates g
     WHERE g.gate_id = NEW.gate_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'system gate evidence requires existing gate'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.phase_kind IN ('intent_receipt', 'state_committed') AND gate_status <> 'pending' THEN
        RAISE EXCEPTION 'system phase % requires pending gate', NEW.phase_kind
            USING ERRCODE = '55000';
    END IF;
    IF NEW.phase_kind IN ('association_receipt', 'finalization') AND gate_status <> 'state_committed' THEN
        RAISE EXCEPTION 'system phase % requires state_committed gate', NEW.phase_kind
            USING ERRCODE = '55000';
    END IF;
    IF NEW.phase_kind = 'abort_receipt' AND gate_status <> 'pending' THEN
        RAISE EXCEPTION 'system abort receipt only permitted pre-state-commit'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.phase_kind = 'state_committed' THEN
        IF NEW.outbox_event_id IS DISTINCT FROM gate_event_id THEN
            RAISE EXCEPTION 'system state_committed outbox event must match gate event'
                USING ERRCODE = '23514';
        END IF;
        SELECT o.payload_digest INTO outbox_digest FROM udas_system.system_audit_outbox o
         WHERE o.event_id = NEW.outbox_event_id;
        IF NOT FOUND OR outbox_digest IS DISTINCT FROM NEW.outbox_payload_digest THEN
            RAISE EXCEPTION 'system state_committed outbox digest mismatch'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.pg_txid IS DISTINCT FROM pg_current_xact_id() THEN
            RAISE EXCEPTION 'system state_committed pg_txid must equal current transaction'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_gate_evidence_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_gate_evidence_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.system_transition_gate_evidence
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_gate_evidence_guard();

CREATE FUNCTION udas_system.tg_system_operation_bindings_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
DECLARE
    g_type text;
    g_event uuid;
    g_ref text;
    g_status text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'system operation bindings cannot be deleted by ordinary operation'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' OR NEW.result_refs <> '{}'::jsonb
           OR NEW.retention_until IS NOT NULL THEN
            RAISE EXCEPTION 'system operation binding inserts pending without result/retention'
                USING ERRCODE = '23514';
        END IF;
        SELECT g.event_type, g.event_id, g.operation_ref, g.status
          INTO g_type, g_event, g_ref, g_status
          FROM udas_system.system_transition_gates g
         WHERE g.gate_id = NEW.gate_id;
        IF NOT FOUND OR g_event IS DISTINCT FROM NEW.event_id
           OR g_type IS DISTINCT FROM NEW.operation_type
           OR g_ref IS DISTINCT FROM NEW.operation_ref OR g_status <> 'pending' THEN
            RAISE EXCEPTION 'system operation binding must match pending S1 gate'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.binding_id IS DISTINCT FROM OLD.binding_id
       OR NEW.operation_type IS DISTINCT FROM OLD.operation_type
       OR NEW.operation_ref IS DISTINCT FROM OLD.operation_ref
       OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.fingerprint_profile IS DISTINCT FROM OLD.fingerprint_profile
       OR NEW.fingerprint_digest IS DISTINCT FROM OLD.fingerprint_digest
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.gate_id IS DISTINCT FROM OLD.gate_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'system operation binding immutable columns cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status IN ('completed', 'aborted') THEN
        RAISE EXCEPTION 'terminal system operation binding cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.result_refs <> '{}'::jsonb AND NEW.result_refs IS DISTINCT FROM OLD.result_refs THEN
        RAISE EXCEPTION 'written system operation result references are immutable'
            USING ERRCODE = '55000';
    END IF;
    SELECT g.status INTO g_status FROM udas_system.system_transition_gates g
     WHERE g.gate_id = NEW.gate_id;
    IF NEW.status = 'completed' AND (NEW.completed_at IS NULL OR g_status <> 'finalized') THEN
        RAISE EXCEPTION 'system binding completes only after gate finalized'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.status = 'aborted' AND (NEW.aborted_at IS NULL OR g_status <> 'aborted') THEN
        RAISE EXCEPTION 'system binding aborts only after gate aborted'
            USING ERRCODE = '23514';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_system_operation_bindings_guard() OWNER TO udas_migrator;

CREATE TRIGGER system_operation_bindings_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.system_operation_bindings
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_system_operation_bindings_guard();

CREATE FUNCTION udas_system.tg_platform_admin_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_system
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'platform administrators cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.admin_id IS DISTINCT FROM OLD.admin_id
           OR NEW.principal_ref IS DISTINCT FROM OLD.principal_ref
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'platform administrator identity is immutable'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
            RAISE EXCEPTION 'revoked platform administrator cannot be reactivated'
                USING ERRCODE = '55000';
        END IF;
        NEW.updated_at := clock_timestamp();
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_system.tg_platform_admin_guard() OWNER TO udas_migrator;

CREATE TRIGGER platform_administrators_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas_system.platform_administrators
FOR EACH ROW EXECUTE FUNCTION udas_system.tg_platform_admin_guard();

CREATE FUNCTION udas_limiter.tg_circuit_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas_limiter
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'limiter circuit state cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.store_name IS DISTINCT FROM OLD.store_name THEN
            RAISE EXCEPTION 'limiter circuit store identity is immutable'
                USING ERRCODE = '55000';
        END IF;
        NEW.changed_at := clock_timestamp();
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas_limiter.tg_circuit_guard() OWNER TO udas_migrator;

CREATE TRIGGER store_circuit_state_guard
BEFORE UPDATE OR DELETE ON udas_limiter.store_circuit_state
FOR EACH ROW EXECUTE FUNCTION udas_limiter.tg_circuit_guard();
