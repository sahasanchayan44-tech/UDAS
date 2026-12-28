-- UDAS M1.5 schema freeze — 52 triggers for audit/outbox, gates, operations, rotation
SET ROLE udas_migrator;

-- Audit/outbox immutability and consistency
CREATE TRIGGER audit_events_append_only
BEFORE UPDATE OR DELETE ON udas.audit_events
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();

CREATE TRIGGER audit_outbox_append_only
BEFORE UPDATE OR DELETE ON udas.audit_outbox
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();

CREATE FUNCTION udas.tg_audit_outbox_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    audit_payload bytea;
    audit_digest bytea;
BEGIN
    SELECT ae.payload_canonical, ae.payload_digest
      INTO audit_payload, audit_digest
      FROM udas.audit_events ae
     WHERE ae.tenant_id = NEW.tenant_id
       AND ae.event_id = NEW.audit_event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit outbox requires same-tenant audit event'
            USING ERRCODE = '23503';
    END IF;
    IF audit_payload IS DISTINCT FROM NEW.payload_canonical
       OR audit_digest IS DISTINCT FROM NEW.payload_digest THEN
        RAISE EXCEPTION 'audit outbox payload/digest must equal immutable audit event'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_audit_outbox_insert_guard() OWNER TO udas_migrator;

CREATE TRIGGER audit_outbox_insert_guard
BEFORE INSERT ON udas.audit_outbox
FOR EACH ROW EXECUTE FUNCTION udas.tg_audit_outbox_insert_guard();

CREATE FUNCTION udas.tg_audit_outbox_delivery_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit outbox delivery metadata cannot be deleted by ordinary operation'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.delivery_state <> 'pending' OR NEW.attempt_count <> 0
           OR NEW.sink_ack_ref IS NOT NULL OR NEW.lease_owner IS NOT NULL
           OR NEW.lease_until IS NOT NULL THEN
            RAISE EXCEPTION 'audit outbox delivery starts pending with zero attempts'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.outbox_id IS DISTINCT FROM OLD.outbox_id THEN
            RAISE EXCEPTION 'audit outbox delivery identity is immutable'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.attempt_count < OLD.attempt_count THEN
            RAISE EXCEPTION 'audit outbox attempt_count cannot decrease'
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
                RAISE EXCEPTION 'illegal audit outbox delivery transition % -> %',
                    OLD.delivery_state, NEW.delivery_state
                    USING ERRCODE = '55000';
            END IF;
        ELSIF OLD.delivery_state = 'delivered' THEN
            RAISE EXCEPTION 'delivered outbox metadata is terminal'
                USING ERRCODE = '55000';
        END IF;
        NEW.updated_at := clock_timestamp();
        RETURN NEW;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_audit_outbox_delivery_guard() OWNER TO udas_migrator;

CREATE TRIGGER audit_outbox_delivery_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.audit_outbox_delivery
FOR EACH ROW EXECUTE FUNCTION udas.tg_audit_outbox_delivery_guard();

CREATE FUNCTION udas.tg_audit_quarantine_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit quarantine records are retained'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.remediation_status <> 'open' THEN
            RAISE EXCEPTION 'audit quarantine starts open'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.outbox_id IS DISTINCT FROM OLD.outbox_id
       OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
       OR NEW.evidence_ref IS DISTINCT FROM OLD.evidence_ref
       OR NEW.quarantined_at IS DISTINCT FROM OLD.quarantined_at THEN
        RAISE EXCEPTION 'audit quarantine immutable columns cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.remediation_status = 'resolved' AND NEW.remediation_status <> 'resolved' THEN
        RAISE EXCEPTION 'resolved quarantine cannot reopen'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_audit_quarantine_guard() OWNER TO udas_migrator;

CREATE TRIGGER audit_quarantine_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.audit_quarantine
FOR EACH ROW EXECUTE FUNCTION udas.tg_audit_quarantine_guard();

CREATE FUNCTION udas.tg_audit_legal_holds_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit legal holds cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.id IS DISTINCT FROM OLD.id
           OR NEW.hold_scope IS DISTINCT FROM OLD.hold_scope
           OR NEW.event_class IS DISTINCT FROM OLD.event_class
           OR NEW.reason_ref IS DISTINCT FROM OLD.reason_ref
           OR NEW.placed_by IS DISTINCT FROM OLD.placed_by
           OR NEW.placed_at IS DISTINCT FROM OLD.placed_at THEN
            RAISE EXCEPTION 'audit legal hold immutable columns cannot change'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.status = 'released' AND NEW.status <> 'released' THEN
            RAISE EXCEPTION 'released legal hold cannot be reopened'
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_audit_legal_holds_guard() OWNER TO udas_migrator;

CREATE TRIGGER audit_legal_holds_guard
BEFORE UPDATE OR DELETE ON udas.audit_legal_holds
FOR EACH ROW EXECUTE FUNCTION udas.tg_audit_legal_holds_guard();

-- Gate lifecycle and target/evidence guards
CREATE FUNCTION udas.tg_transition_gates_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    evidence_count integer;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'transition gates cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending'
           OR NEW.created_at_ms <= 0
           OR NEW.scope_type IS NULL THEN
            RAISE EXCEPTION 'gate insert must be pending with complete scope'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.scope_application_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM udas.applications a
                           WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.scope_application_id) THEN
            RAISE EXCEPTION 'gate scope application does not exist for tenant'
                USING ERRCODE = '23503';
        END IF;
        IF NEW.scope_credential_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM udas.credentials c
                           WHERE c.tenant_id = NEW.tenant_id AND c.credential_id = NEW.scope_credential_id) THEN
            RAISE EXCEPTION 'gate scope credential does not exist for tenant'
                USING ERRCODE = '23503';
        END IF;
        IF NEW.scope_key_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM udas.key_registry kr
                           WHERE kr.tenant_id = NEW.tenant_id AND kr.key_id = NEW.scope_key_id) THEN
            RAISE EXCEPTION 'gate scope key does not exist for tenant'
                USING ERRCODE = '23503';
        END IF;
        IF NEW.scope_key_scope_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM udas.key_scopes ks
                           WHERE ks.tenant_id = NEW.tenant_id AND ks.id = NEW.scope_key_scope_id) THEN
            RAISE EXCEPTION 'gate scope key_scope does not exist for tenant'
                USING ERRCODE = '23503';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.gate_id IS DISTINCT FROM OLD.gate_id
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.database_system_id IS DISTINCT FROM OLD.database_system_id
       OR NEW.event_type IS DISTINCT FROM OLD.event_type
       OR NEW.event_digest IS DISTINCT FROM OLD.event_digest
       OR NEW.operation_ref IS DISTINCT FROM OLD.operation_ref
       OR NEW.actor_ref IS DISTINCT FROM OLD.actor_ref
       OR NEW.scope_type IS DISTINCT FROM OLD.scope_type
       OR NEW.scope_application_id IS DISTINCT FROM OLD.scope_application_id
       OR NEW.scope_credential_id IS DISTINCT FROM OLD.scope_credential_id
       OR NEW.scope_key_id IS DISTINCT FROM OLD.scope_key_id
       OR NEW.scope_key_scope_id IS DISTINCT FROM OLD.scope_key_scope_id
       OR NEW.created_at_ms IS DISTINCT FROM OLD.created_at_ms
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'transition gate identity/scope/digest columns are immutable'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.status IN ('finalized', 'aborted') THEN
        RAISE EXCEPTION 'terminal transition gate cannot change'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.status = OLD.status THEN
        RAISE EXCEPTION 'transition gate update must be a lifecycle transition'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.status = 'pending' AND NEW.status = 'state_committed' THEN
        SELECT count(*) INTO evidence_count
          FROM udas.transition_gate_evidence e
         WHERE e.tenant_id = NEW.tenant_id
           AND e.gate_id = NEW.gate_id
           AND e.phase_kind IN ('intent_receipt', 'state_committed');
        IF evidence_count <> 2 THEN
            RAISE EXCEPTION 'state_committed requires both intent_receipt (S2) and state_committed (S3) evidence rows'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.state_committed_at IS NULL OR NEW.state_committed_at < OLD.created_at THEN
            RAISE EXCEPTION 'state_committed_at required and monotonic'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status = 'pending' AND NEW.status = 'aborted' THEN
        SELECT count(*) INTO evidence_count
          FROM udas.transition_gate_evidence e
         WHERE e.tenant_id = NEW.tenant_id
           AND e.gate_id = NEW.gate_id
           AND e.phase_kind = 'abort_receipt';
        IF evidence_count <> 1 THEN
            RAISE EXCEPTION 'aborted gate requires abort_receipt evidence'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.aborted_at IS NULL OR NEW.aborted_at < OLD.created_at THEN
            RAISE EXCEPTION 'aborted_at required and monotonic'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status = 'state_committed' AND NEW.status = 'finalized' THEN
        SELECT count(*) INTO evidence_count
          FROM udas.transition_gate_evidence e
         WHERE e.tenant_id = NEW.tenant_id
           AND e.gate_id = NEW.gate_id
           AND e.phase_kind IN ('intent_receipt', 'state_committed', 'association_receipt', 'finalization');
        IF evidence_count <> 4 THEN
            RAISE EXCEPTION 'finalized gate requires intent_receipt, state_committed, association_receipt, and finalization evidence'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.finalized_at IS NULL OR NEW.finalized_at < OLD.state_committed_at THEN
            RAISE EXCEPTION 'finalized_at required and not before state_committed_at'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'illegal transition gate transition % -> %', OLD.status, NEW.status
            USING ERRCODE = '55000';
    END IF;

    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_transition_gates_guard() OWNER TO udas_migrator;

CREATE TRIGGER transition_gates_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.transition_gates
FOR EACH ROW EXECUTE FUNCTION udas.tg_transition_gates_guard();

CREATE FUNCTION udas.tg_validate_gate_target()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    gate_event_type text;
    target_exists boolean;
    expected_app uuid;
BEGIN
    SELECT event_type INTO gate_event_type
      FROM udas.transition_gates
     WHERE tenant_id = NEW.tenant_id AND gate_id = NEW.gate_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'gate target requires same-tenant gate'
            USING ERRCODE = '23503';
    END IF;

    target_exists := false;
    IF NEW.target_type = 'tenant' THEN
        target_exists := (NEW.target_id = NEW.tenant_id
                          AND EXISTS (SELECT 1 FROM udas.tenants t WHERE t.id = NEW.target_id));
        IF NEW.application_id IS NOT NULL THEN
            RAISE EXCEPTION 'tenant target does not carry application_id'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.target_type = 'application' THEN
        target_exists := EXISTS (SELECT 1 FROM udas.applications a
                                 WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.target_id);
        IF target_exists AND NEW.application_id IS DISTINCT FROM NEW.target_id THEN
            RAISE EXCEPTION 'application target application_id must equal target_id'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.target_type = 'credential' THEN
        SELECT c.application_id INTO expected_app
          FROM udas.credentials c
         WHERE c.tenant_id = NEW.tenant_id AND c.credential_id = NEW.target_id;
        IF FOUND THEN
            target_exists := true;
            IF NEW.application_id IS DISTINCT FROM expected_app THEN
                RAISE EXCEPTION 'credential target application_id must match credential application'
                    USING ERRCODE = '23514';
            END IF;
        ELSE
            SELECT rw.application_id INTO expected_app
              FROM udas.rotation_workflows rw
             WHERE rw.tenant_id = NEW.tenant_id
               AND rw.reserved_replacement_credential_id = NEW.target_id;
            IF FOUND AND gate_event_type = 'credential.rotate_issue' THEN
                target_exists := true;
                IF NEW.application_id IS DISTINCT FROM expected_app THEN
                    RAISE EXCEPTION 'reserved replacement target application_id must match rotation application'
                        USING ERRCODE = '23514';
                END IF;
            END IF;
        END IF;
    ELSIF NEW.target_type = 'key_scope' THEN
        SELECT ks.application_id INTO expected_app
          FROM udas.key_scopes ks
         WHERE ks.tenant_id = NEW.tenant_id AND ks.id = NEW.target_id;
        target_exists := FOUND;
        IF target_exists AND NEW.application_id IS DISTINCT FROM expected_app THEN
            RAISE EXCEPTION 'key_scope target application_id must match key scope application'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.target_type = 'key' THEN
        SELECT ks.application_id INTO expected_app
          FROM udas.key_registry kr
          JOIN udas.key_scopes ks
            ON ks.tenant_id = kr.tenant_id AND ks.id = kr.scope_id
         WHERE kr.tenant_id = NEW.tenant_id AND kr.key_id = NEW.target_id;
        target_exists := FOUND;
        IF target_exists AND NEW.application_id IS DISTINCT FROM expected_app THEN
            RAISE EXCEPTION 'key target application_id must match key scope application'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NOT target_exists THEN
        RAISE EXCEPTION 'gate target %.% does not resolve in tenant %',
            NEW.target_type, NEW.target_id, NEW.tenant_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION udas.tg_validate_gate_target() OWNER TO udas_migrator;

CREATE CONSTRAINT TRIGGER transition_gate_targets_validate
AFTER INSERT ON udas.transition_gate_targets
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION udas.tg_validate_gate_target();

CREATE FUNCTION udas.tg_require_gate_targets()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM udas.transition_gate_targets t
                   WHERE t.tenant_id = NEW.tenant_id AND t.gate_id = NEW.gate_id) THEN
        RAISE EXCEPTION 'transition gate must have at least one target'
            USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION udas.tg_require_gate_targets() OWNER TO udas_migrator;

CREATE CONSTRAINT TRIGGER transition_gates_require_targets
AFTER INSERT ON udas.transition_gates
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION udas.tg_require_gate_targets();

CREATE TRIGGER transition_gate_targets_append_only
BEFORE UPDATE OR DELETE ON udas.transition_gate_targets
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();

CREATE FUNCTION udas.tg_transition_gate_evidence_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    gate_status text;
    gate_event_id uuid;
    outbox_digest bytea;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'transition gate evidence is append-only'
            USING ERRCODE = '55000';
    END IF;

    SELECT g.status, g.event_id INTO gate_status, gate_event_id
      FROM udas.transition_gates g
     WHERE g.tenant_id = NEW.tenant_id AND g.gate_id = NEW.gate_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'gate evidence requires same-tenant gate'
            USING ERRCODE = '23503';
    END IF;

    IF NEW.phase_kind IN ('intent_receipt', 'state_committed') AND gate_status <> 'pending' THEN
        RAISE EXCEPTION 'phase % is only recorded while gate is pending', NEW.phase_kind
            USING ERRCODE = '55000';
    END IF;
    IF NEW.phase_kind IN ('association_receipt', 'finalization') AND gate_status <> 'state_committed' THEN
        RAISE EXCEPTION 'phase % is only recorded while gate is state_committed', NEW.phase_kind
            USING ERRCODE = '55000';
    END IF;
    IF NEW.phase_kind = 'abort_receipt' AND gate_status <> 'pending' THEN
        RAISE EXCEPTION 'abort receipt only permitted before state_committed'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.phase_kind = 'state_committed' THEN
        IF NOT EXISTS (
            SELECT 1 FROM udas.transition_gate_evidence e
             WHERE e.tenant_id = NEW.tenant_id
               AND e.gate_id = NEW.gate_id
               AND e.phase_kind = 'intent_receipt'
        ) THEN
            RAISE EXCEPTION 'state_committed (S3) requires prior intent_receipt (S2) evidence'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.outbox_event_id IS DISTINCT FROM gate_event_id THEN
            RAISE EXCEPTION 'state_committed outbox event must equal gate event_id'
                USING ERRCODE = '23514';
        END IF;
        SELECT o.payload_digest INTO outbox_digest
          FROM udas.audit_outbox o
         WHERE o.tenant_id = NEW.tenant_id AND o.event_id = NEW.outbox_event_id;
        IF NOT FOUND OR outbox_digest IS DISTINCT FROM NEW.outbox_payload_digest THEN
            RAISE EXCEPTION 'state_committed outbox digest must match immutable outbox row'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.pg_txid IS DISTINCT FROM pg_current_xact_id() THEN
            RAISE EXCEPTION 'state_committed pg_txid must equal current transaction id'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NEW.phase_kind = 'association_receipt' THEN
        IF NOT EXISTS (
            SELECT 1 FROM udas.transition_gate_evidence e
             WHERE e.tenant_id = NEW.tenant_id
               AND e.gate_id = NEW.gate_id
               AND e.phase_kind = 'intent_receipt'
               AND e.ledger_id = NEW.ledger_id
               AND e.record_seq <= NEW.record_seq
        ) THEN
            RAISE EXCEPTION 'association_receipt (S4) must match S2 intent_receipt ledger_id with monotonic record_seq'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_transition_gate_evidence_guard() OWNER TO udas_migrator;

CREATE TRIGGER transition_gate_evidence_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.transition_gate_evidence
FOR EACH ROW EXECUTE FUNCTION udas.tg_transition_gate_evidence_guard();

-- Operation bindings
CREATE FUNCTION udas.tg_operation_bindings_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    gate_type text;
    gate_event uuid;
    gate_ref text;
    gate_status text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_user <> 'udas_maintenance_owner' THEN
            RAISE EXCEPTION 'operation bindings cannot be deleted outside approved terminal cleanup procedure'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.status NOT IN ('completed', 'aborted') THEN
            RAISE EXCEPTION 'only terminal operation bindings may be cleaned up'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.retention_until IS NULL OR OLD.retention_until > clock_timestamp() THEN
            RAISE EXCEPTION 'operation binding retention has not elapsed'
                USING ERRCODE = '55000';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM udas.transition_gates g
             WHERE g.tenant_id = OLD.tenant_id AND g.gate_id = OLD.gate_id
               AND g.status IN ('finalized', 'aborted')
        ) THEN
            RAISE EXCEPTION 'operation binding cleanup requires terminal gate'
                USING ERRCODE = '55000';
        END IF;
        IF EXISTS (
            SELECT 1 FROM udas.rotation_workflows rw
             WHERE rw.tenant_id = OLD.tenant_id AND rw.request_binding_id = OLD.binding_id
        ) OR EXISTS (
            SELECT 1 FROM udas.rotation_transition_events rte
             WHERE rte.tenant_id = OLD.tenant_id AND rte.operation_binding_id = OLD.binding_id
        ) THEN
            RAISE EXCEPTION 'operation binding referenced by rotation history cannot be cleaned up'
                USING ERRCODE = '55000';
        END IF;
        RETURN OLD;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' OR NEW.completed_at IS NOT NULL OR NEW.aborted_at IS NOT NULL
           OR NEW.result_credential_id IS NOT NULL OR NEW.result_public_id IS NOT NULL
           OR NEW.result_refs <> '{}'::jsonb OR NEW.retention_until IS NOT NULL THEN
            RAISE EXCEPTION 'operation binding must insert pending with no result/cleanup state'
                USING ERRCODE = '23514';
        END IF;
        SELECT g.event_type, g.event_id, g.operation_ref, g.status
          INTO gate_type, gate_event, gate_ref, gate_status
          FROM udas.transition_gates g
         WHERE g.tenant_id = NEW.tenant_id AND g.gate_id = NEW.gate_id;
        IF NOT FOUND
           OR gate_event IS DISTINCT FROM NEW.event_id
           OR gate_type IS DISTINCT FROM NEW.operation_type
           OR gate_ref IS DISTINCT FROM NEW.operation_ref
           OR gate_status <> 'pending' THEN
            RAISE EXCEPTION 'operation binding must match its S1 pending gate event/type/ref'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.binding_id IS DISTINCT FROM OLD.binding_id
           OR NEW.application_id IS DISTINCT FROM OLD.application_id
           OR NEW.operation_type IS DISTINCT FROM OLD.operation_type
           OR NEW.operation_ref IS DISTINCT FROM OLD.operation_ref
           OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
           OR NEW.fingerprint_profile IS DISTINCT FROM OLD.fingerprint_profile
           OR NEW.fingerprint_digest IS DISTINCT FROM OLD.fingerprint_digest
           OR NEW.event_id IS DISTINCT FROM OLD.event_id
           OR NEW.gate_id IS DISTINCT FROM OLD.gate_id
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'operation binding immutable columns cannot change'
                USING ERRCODE = '55000';
        END IF;
        IF OLD.status IN ('completed', 'aborted') THEN
            RAISE EXCEPTION 'terminal operation binding cannot change'
                USING ERRCODE = '55000';
        END IF;
        IF (OLD.result_credential_id IS NOT NULL AND NEW.result_credential_id IS DISTINCT FROM OLD.result_credential_id)
           OR (OLD.result_public_id IS NOT NULL AND NEW.result_public_id IS DISTINCT FROM OLD.result_public_id)
           OR (OLD.result_refs <> '{}'::jsonb AND NEW.result_refs IS DISTINCT FROM OLD.result_refs) THEN
            RAISE EXCEPTION 'written operation result references are immutable'
                USING ERRCODE = '55000';
        END IF;
        SELECT g.status INTO gate_status
          FROM udas.transition_gates g
         WHERE g.tenant_id = NEW.tenant_id AND g.gate_id = NEW.gate_id;
        IF NEW.status = 'completed' THEN
            IF NEW.completed_at IS NULL OR NEW.aborted_at IS NOT NULL OR gate_status <> 'finalized' THEN
                RAISE EXCEPTION 'operation binding completes only after gate finalized'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF NEW.status = 'aborted' THEN
            IF NEW.aborted_at IS NULL OR NEW.completed_at IS NOT NULL OR gate_status <> 'aborted' THEN
                RAISE EXCEPTION 'operation binding aborts only after gate aborted'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF NEW.status = 'pending' THEN
            IF NEW.completed_at IS NOT NULL OR NEW.aborted_at IS NOT NULL THEN
                RAISE EXCEPTION 'pending operation binding cannot carry terminal timestamp'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        NEW.updated_at := clock_timestamp();
        RETURN NEW;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_operation_bindings_guard() OWNER TO udas_migrator;

CREATE TRIGGER operation_bindings_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.operation_bindings
FOR EACH ROW EXECUTE FUNCTION udas.tg_operation_bindings_guard();

-- Rotation workflow state machine and immutable binding
CREATE FUNCTION udas.tg_rotation_workflows_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    old_status text;
    old_single boolean;
    old_expiry timestamptz;
    old_cred_rotation_grace integer;
    binding_event_type text;
    binding_event_id uuid;
    binding_gate_id uuid;
    pv_scope text;
    pv_app uuid;
    pv_interval bigint;
    pv_cred_grace integer;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'rotation workflows cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.workflow_state <> 'requested' OR NEW.completed_at IS NOT NULL OR NEW.aborted_at IS NOT NULL THEN
            RAISE EXCEPTION 'rotation workflow must start requested'
                USING ERRCODE = '23514';
        END IF;
        SELECT c.status, c.credential_rotation_grace_seconds, c.single_use, c.expires_at
          INTO old_status, old_cred_rotation_grace, old_single, old_expiry
          FROM udas.credentials c
         WHERE c.tenant_id = NEW.tenant_id
           AND c.application_id = NEW.application_id
           AND c.credential_id = NEW.old_credential_id;
        IF NOT FOUND OR old_status <> 'active' THEN
            RAISE EXCEPTION 'rotation requires same-tenant/application active old credential'
                USING ERRCODE = '23514';
        END IF;
        IF EXISTS (SELECT 1 FROM udas.credentials c
                   WHERE c.tenant_id = NEW.tenant_id AND c.credential_id = NEW.reserved_replacement_credential_id)
           OR NEW.reserved_replacement_credential_id = NEW.old_credential_id THEN
            RAISE EXCEPTION 'reserved replacement UUID must be fresh for tenant'
                USING ERRCODE = '23505';
        END IF;
        IF NEW.trigger_kind = 'scheduled' AND old_expiry IS NULL THEN
            RAISE EXCEPTION 'scheduled rotation requires finite credential expires_at'
                USING ERRCODE = '23514';
        END IF;
        IF old_single AND NEW.effective_grace_seconds <> 0 THEN
            RAISE EXCEPTION 'single-use credential rotation must be zero overlap'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.effective_grace_seconds > old_cred_rotation_grace THEN
            RAISE EXCEPTION 'rotation grace cannot exceed credential_rotation_grace_seconds'
                USING ERRCODE = '23514';
        END IF;

        SELECT b.operation_type, b.event_id, b.gate_id
          INTO binding_event_type, binding_event_id, binding_gate_id
          FROM udas.operation_bindings b
         WHERE b.tenant_id = NEW.tenant_id AND b.binding_id = NEW.request_binding_id;
        IF NOT FOUND OR binding_event_type <> 'credential.rotate_issue'
           OR binding_gate_id IS NULL THEN
            RAISE EXCEPTION 'rotation workflow requires credential.rotate_issue request binding'
                USING ERRCODE = '23514';
        END IF;

        SELECT pv.scope_type, pv.application_id, pv.rotation_interval_seconds, pv.credential_rotation_grace_seconds
          INTO pv_scope, pv_app, pv_interval, pv_cred_grace
          FROM udas.policy_versions pv
         WHERE pv.tenant_id = NEW.tenant_id AND pv.id = NEW.policy_version_id;
        IF NOT FOUND OR pv_scope <> 'application' OR pv_app IS DISTINCT FROM NEW.application_id
           OR pv_interval IS NULL OR pv_interval <= 0
           OR NEW.effective_interval_seconds > pv_interval
           OR NEW.effective_grace_seconds > COALESCE(pv_cred_grace, 0) THEN
            RAISE EXCEPTION 'rotation workflow policy snapshot/interval/grace invalid for application'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.rotation_id IS DISTINCT FROM OLD.rotation_id
       OR NEW.application_id IS DISTINCT FROM OLD.application_id
       OR NEW.old_credential_id IS DISTINCT FROM OLD.old_credential_id
       OR NEW.reserved_replacement_credential_id IS DISTINCT FROM OLD.reserved_replacement_credential_id
       OR NEW.trigger_kind IS DISTINCT FROM OLD.trigger_kind
       OR NEW.rotation_mode IS DISTINCT FROM OLD.rotation_mode
       OR NEW.policy_version_id IS DISTINCT FROM OLD.policy_version_id
       OR NEW.effective_interval_seconds IS DISTINCT FROM OLD.effective_interval_seconds
       OR NEW.effective_grace_seconds IS DISTINCT FROM OLD.effective_grace_seconds
       OR NEW.request_binding_id IS DISTINCT FROM OLD.request_binding_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'rotation workflow identity/binding/snapshot columns are immutable'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.workflow_state IN ('completed', 'aborted') THEN
        RAISE EXCEPTION 'terminal rotation workflow cannot change'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.workflow_state = OLD.workflow_state THEN
        RAISE EXCEPTION 'rotation workflow update must be a real state transition'
            USING ERRCODE = '55000';
    END IF;

    IF NOT (
        (OLD.workflow_state = 'requested' AND NEW.workflow_state IN ('replacement_created', 'aborted', 'indeterminate'))
        OR (OLD.workflow_state = 'replacement_created' AND NEW.workflow_state IN ('issuance_completed', 'aborted', 'indeterminate'))
        OR (OLD.workflow_state = 'issuance_completed' AND NEW.workflow_state IN ('activation_pending', 'aborted', 'indeterminate'))
        OR (OLD.workflow_state = 'activation_pending' AND NEW.workflow_state IN ('activation_committed', 'aborted', 'indeterminate'))
        OR (OLD.workflow_state = 'activation_committed'
            AND NEW.workflow_state IN ('active_grace', 'completed', 'indeterminate'))
        OR (OLD.workflow_state = 'active_grace' AND NEW.workflow_state IN ('completed', 'indeterminate'))
        OR (OLD.workflow_state = 'indeterminate'
            AND NEW.workflow_state IN ('replacement_created', 'issuance_completed',
                                       'activation_pending', 'activation_committed',
                                       'active_grace', 'completed', 'aborted'))
    ) THEN
        RAISE EXCEPTION 'illegal rotation workflow transition % -> %',
            OLD.workflow_state, NEW.workflow_state
            USING ERRCODE = '55000';
    END IF;

    IF OLD.workflow_state = 'activation_committed' THEN
        IF NEW.rotation_mode = 'zero_overlap' AND NEW.workflow_state <> 'completed' THEN
            RAISE EXCEPTION 'zero-overlap activation finalization must complete workflow'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.rotation_mode = 'grace' AND NEW.workflow_state = 'active_grace' THEN
            NULL;
        ELSIF NEW.rotation_mode = 'grace' AND NEW.workflow_state = 'completed' THEN
            RAISE EXCEPTION 'grace-mode activation finalization must enter active_grace before completion'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NEW.workflow_state IN ('replacement_created', 'issuance_completed') THEN
        IF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_issue', OLD.old_credential_id) THEN
            RAISE EXCEPTION 'rotation workflow state % requires credential.rotate_issue gate', NEW.workflow_state
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.workflow_state IN ('activation_pending', 'activation_committed') THEN
        IF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', OLD.old_credential_id) THEN
            RAISE EXCEPTION 'rotation workflow state % requires credential.rotate_activate gate', NEW.workflow_state
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.workflow_state = 'active_grace' THEN
        IF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', OLD.old_credential_id, ARRAY['pending', 'state_committed', 'finalized']) THEN
            RAISE EXCEPTION 'rotation workflow active_grace requires credential.rotate_activate gate'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.workflow_state = 'active_grace' AND NEW.workflow_state = 'completed' THEN
        IF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotation_grace_expire', OLD.old_credential_id, ARRAY['pending', 'state_committed', 'finalized']) THEN
            RAISE EXCEPTION 'rotation workflow grace completion requires credential.rotation_grace_expire gate'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NEW.workflow_state = 'completed' THEN
        IF NEW.completed_at IS NULL OR NEW.completed_at < OLD.created_at
           OR NEW.aborted_at IS NOT NULL THEN
            RAISE EXCEPTION 'completed workflow requires completed_at and no aborted_at'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.workflow_state = 'aborted' THEN
        IF NEW.aborted_at IS NULL OR NEW.aborted_at < OLD.created_at
           OR NEW.completed_at IS NOT NULL THEN
            RAISE EXCEPTION 'aborted workflow requires aborted_at and no completed_at'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.completed_at IS NOT NULL OR NEW.aborted_at IS NOT NULL THEN
        RAISE EXCEPTION 'nonterminal workflow cannot carry terminal timestamp'
            USING ERRCODE = '23514';
    END IF;

    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_rotation_workflows_guard() OWNER TO udas_migrator;

CREATE TRIGGER rotation_workflows_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.rotation_workflows
FOR EACH ROW EXECUTE FUNCTION udas.tg_rotation_workflows_guard();

-- Credential replacement relation trigger with exact grace deadline formula
CREATE FUNCTION udas.tg_credential_replacement_relations_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    wf_old uuid;
    wf_reserved uuid;
    wf_mode text;
    wf_grace integer;
    wf_state text;
    old_status text;
    old_expiry timestamptz;
    repl_status text;
    expected_deadline timestamptz;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'credential replacement relations cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    SELECT rw.old_credential_id, rw.reserved_replacement_credential_id,
           rw.rotation_mode, rw.effective_grace_seconds, rw.workflow_state
      INTO wf_old, wf_reserved, wf_mode, wf_grace, wf_state
      FROM udas.rotation_workflows rw
     WHERE rw.tenant_id = NEW.tenant_id AND rw.rotation_id = NEW.rotation_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'replacement relation requires same-tenant rotation workflow'
            USING ERRCODE = '23503';
    END IF;

    SELECT c.status, c.expires_at INTO old_status, old_expiry
      FROM udas.credentials c
     WHERE c.tenant_id = NEW.tenant_id
       AND c.application_id = NEW.application_id
       AND c.credential_id = NEW.old_credential_id;
    SELECT c.status INTO repl_status
      FROM udas.credentials c
     WHERE c.tenant_id = NEW.tenant_id
       AND c.application_id = NEW.application_id
       AND c.credential_id = NEW.replacement_credential_id;

    IF TG_OP = 'INSERT' THEN
        IF NEW.disposition <> 'issued' OR NEW.activated_at IS NOT NULL
           OR NEW.grace_deadline_at IS NOT NULL OR NEW.terminal_at IS NOT NULL
           OR NEW.terminal_event_id IS NOT NULL OR NEW.terminal_reason_code IS NOT NULL THEN
            RAISE EXCEPTION 'replacement relation inserts issued with no activation/terminal metadata'
                USING ERRCODE = '23514';
        END IF;
        IF wf_old IS DISTINCT FROM NEW.old_credential_id
           OR wf_reserved IS DISTINCT FROM NEW.replacement_credential_id
           OR wf_mode IS DISTINCT FROM NEW.rotation_mode
           OR wf_state NOT IN ('requested', 'replacement_created', 'indeterminate') THEN
            RAISE EXCEPTION 'replacement relation must match workflow reserved/replacement/mode/state'
                USING ERRCODE = '23514';
        END IF;
        IF old_status IS DISTINCT FROM 'active' OR repl_status IS DISTINCT FROM 'created' THEN
            RAISE EXCEPTION 'replacement relation requires old active and replacement created'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.rotation_id IS DISTINCT FROM OLD.rotation_id
       OR NEW.application_id IS DISTINCT FROM OLD.application_id
       OR NEW.old_credential_id IS DISTINCT FROM OLD.old_credential_id
       OR NEW.replacement_credential_id IS DISTINCT FROM OLD.replacement_credential_id
       OR NEW.rotation_mode IS DISTINCT FROM OLD.rotation_mode
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR (OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at)
       OR (OLD.grace_deadline_at IS NOT NULL AND NEW.grace_deadline_at IS DISTINCT FROM OLD.grace_deadline_at)
       OR (OLD.terminal_at IS NOT NULL AND NEW.terminal_at IS DISTINCT FROM OLD.terminal_at)
       OR (OLD.terminal_event_id IS NOT NULL AND NEW.terminal_event_id IS DISTINCT FROM OLD.terminal_event_id)
       OR (OLD.terminal_reason_code IS NOT NULL AND NEW.terminal_reason_code IS DISTINCT FROM OLD.terminal_reason_code) THEN
        RAISE EXCEPTION 'replacement relation immutable/terminal columns cannot change'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.disposition IN ('zero_overlap_completed', 'grace_completed', 'aborted', 'revoked') THEN
        RAISE EXCEPTION 'terminal replacement relation cannot change'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.disposition = OLD.disposition THEN
        RAISE EXCEPTION 'replacement relation update must change disposition'
            USING ERRCODE = '55000';
    END IF;

    IF NOT (
        (OLD.disposition = 'issued' AND NEW.disposition IN ('activation_pending', 'aborted', 'indeterminate'))
        OR (OLD.disposition = 'activation_pending' AND NEW.disposition IN ('zero_overlap_pending', 'active_grace', 'aborted', 'indeterminate'))
        OR (OLD.disposition = 'zero_overlap_pending' AND NEW.disposition IN ('zero_overlap_completed', 'indeterminate'))
        OR (OLD.disposition = 'active_grace' AND NEW.disposition IN ('grace_completed', 'revoked', 'indeterminate'))
        OR (OLD.disposition = 'indeterminate'
            AND NEW.disposition IN ('activation_pending', 'zero_overlap_pending', 'active_grace',
                                    'zero_overlap_completed', 'grace_completed', 'aborted', 'revoked'))
    ) THEN
        RAISE EXCEPTION 'illegal replacement relation disposition % -> %',
            OLD.disposition, NEW.disposition
            USING ERRCODE = '55000';
    END IF;

    IF OLD.disposition = 'issued' AND NEW.disposition = 'activation_pending' THEN
        -- activation S1 never mutates credential state
        IF NEW.activated_at IS NOT NULL OR NEW.grace_deadline_at IS NOT NULL THEN
            RAISE EXCEPTION 'activation S1 must not set activation time/deadline'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NEW.disposition IN ('zero_overlap_pending', 'active_grace') THEN
        IF NEW.activated_at IS NULL THEN
            RAISE EXCEPTION 'activation S3 requires activated_at state-commit instant'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.activated_at < NEW.created_at OR NEW.activated_at > clock_timestamp() THEN
            RAISE EXCEPTION 'activated_at must be a real DB clock instant at/after relation creation'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.disposition = 'active_grace' AND old_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'grace activation requires old credential active at S3'
                USING ERRCODE = '23514';
        END IF;
        IF repl_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'activation requires replacement credential active at S3'
                USING ERRCODE = '23514';
        END IF;
        IF wf_mode IS DISTINCT FROM NEW.rotation_mode OR wf_grace IS NULL THEN
            RAISE EXCEPTION 'activation relation mode/grace must match workflow'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.rotation_mode = 'zero_overlap' THEN
            IF NEW.grace_deadline_at IS NOT NULL THEN
                RAISE EXCEPTION 'zero-overlap relation cannot have grace deadline'
                    USING ERRCODE = '23514';
            END IF;
        ELSE
            expected_deadline := NEW.activated_at + make_interval(secs => wf_grace);
            IF old_expiry IS NOT NULL AND old_expiry < expected_deadline THEN
                expected_deadline := old_expiry;
            END IF;
            IF NEW.grace_deadline_at IS DISTINCT FROM expected_deadline THEN
                RAISE EXCEPTION 'grace_deadline_at must equal min(old.expires_at, activation_s3_time + configured_grace)'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
    END IF;

    IF NEW.disposition IN ('zero_overlap_completed', 'grace_completed', 'aborted', 'revoked') THEN
        IF NEW.terminal_at IS NULL OR NEW.terminal_event_id IS NULL
           OR NEW.terminal_reason_code IS NULL THEN
            RAISE EXCEPTION 'terminal disposition requires terminal timestamp/event/reason'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NEW.disposition = 'zero_overlap_completed' AND NEW.rotation_mode <> 'zero_overlap' THEN
        RAISE EXCEPTION 'zero_overlap_completed requires zero_overlap mode'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.disposition = 'grace_completed' AND NEW.rotation_mode <> 'grace' THEN
        RAISE EXCEPTION 'grace_completed requires grace mode'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.disposition = 'grace_completed' AND (NEW.grace_deadline_at IS NULL OR NEW.activated_at IS NULL) THEN
        RAISE EXCEPTION 'grace completion must preserve activation time/deadline'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_credential_replacement_relations_guard() OWNER TO udas_migrator;

CREATE TRIGGER credential_replacement_relations_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.credential_replacement_relations
FOR EACH ROW EXECUTE FUNCTION udas.tg_credential_replacement_relations_guard();

-- Deferred commit-time check for zero-overlap & grace S3 post-state invariants (SSR-003).
-- Allows atomic S3 statements in either order while rejecting invalid committed state.
CREATE FUNCTION udas.tg_credential_replacement_s3_postcheck()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    old_status text;
    old_reason text;
    old_rotated_out boolean;
    old_grace_deadline timestamptz;
    repl_status text;
BEGIN
    IF NEW.disposition = 'zero_overlap_pending' THEN
        SELECT c.status, c.terminal_reason_code, c.rotated_out
          INTO old_status, old_reason, old_rotated_out
          FROM udas.credentials c
         WHERE c.tenant_id = NEW.tenant_id
           AND c.application_id = NEW.application_id
           AND c.credential_id = NEW.old_credential_id;
        SELECT c.status INTO repl_status
          FROM udas.credentials c
         WHERE c.tenant_id = NEW.tenant_id
           AND c.application_id = NEW.application_id
           AND c.credential_id = NEW.replacement_credential_id;
        IF old_status IS DISTINCT FROM 'revoked'
           OR old_reason IS DISTINCT FROM 'rotation_superseded'
           OR NOT COALESCE(old_rotated_out, false)
           OR repl_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'zero_overlap S3 commit requires old revoked(rotation_superseded, rotated_out=true) and replacement active'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.disposition = 'active_grace' THEN
        SELECT c.status, c.rotation_grace_deadline_at
          INTO old_status, old_grace_deadline
          FROM udas.credentials c
         WHERE c.tenant_id = NEW.tenant_id
           AND c.application_id = NEW.application_id
           AND c.credential_id = NEW.old_credential_id;
        SELECT c.status INTO repl_status
          FROM udas.credentials c
         WHERE c.tenant_id = NEW.tenant_id
           AND c.application_id = NEW.application_id
           AND c.credential_id = NEW.replacement_credential_id;
        IF old_status IS DISTINCT FROM 'active'
           OR old_grace_deadline IS DISTINCT FROM NEW.grace_deadline_at
           OR repl_status IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'grace S3 commit requires both active with matching immutable grace_deadline_at'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION udas.tg_credential_replacement_s3_postcheck() OWNER TO udas_migrator;

CREATE CONSTRAINT TRIGGER credential_replacement_relations_s3_postcheck
AFTER UPDATE ON udas.credential_replacement_relations
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
WHEN (NEW.disposition IN ('zero_overlap_pending', 'active_grace'))
EXECUTE FUNCTION udas.tg_credential_replacement_s3_postcheck();

CREATE FUNCTION udas.tg_rotation_transition_events_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    g_event uuid;
    g_event_type text;
    g_gate uuid;
    b_event uuid;
    b_gate uuid;
    b_type text;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'rotation transition event associations are append-only'
            USING ERRCODE = '55000';
    END IF;
    SELECT g.event_id, g.event_type, g.gate_id
      INTO g_event, g_event_type, g_gate
      FROM udas.transition_gates g
     WHERE g.tenant_id = NEW.tenant_id
       AND g.event_id = NEW.event_id;
    IF NOT FOUND
       OR g_event IS DISTINCT FROM NEW.event_id
       OR g_gate IS DISTINCT FROM NEW.gate_id
       OR g_event_type IS DISTINCT FROM NEW.event_type THEN
        RAISE EXCEPTION 'rotation transition event must match same gate/event/type'
            USING ERRCODE = '23514';
    END IF;
    SELECT b.event_id, b.gate_id, b.operation_type
      INTO b_event, b_gate, b_type
      FROM udas.operation_bindings b
     WHERE b.tenant_id = NEW.tenant_id
       AND b.binding_id = NEW.operation_binding_id;
    IF NOT FOUND
       OR b_event IS DISTINCT FROM NEW.event_id
       OR b_gate IS DISTINCT FROM NEW.gate_id
       OR b_type IS DISTINCT FROM NEW.event_type THEN
        RAISE EXCEPTION 'rotation transition event must match operation binding event/gate/type'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_rotation_transition_events_guard() OWNER TO udas_migrator;

CREATE TRIGGER rotation_transition_events_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.rotation_transition_events
FOR EACH ROW EXECUTE FUNCTION udas.tg_rotation_transition_events_guard();
