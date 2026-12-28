-- UDAS M1.5 schema freeze — 51 gate lookup helpers used by state guards
SET ROLE udas_migrator;

-- True only when a same-tenant gate of the exact registered event type covers
-- the exact credential target and is in one of the supplied states. Used by
-- credential/rotation triggers so critical transitions cannot bypass gates.
CREATE FUNCTION udas.has_gate_for_credential(
    p_tenant_id uuid,
    p_event_type text,
    p_credential_id uuid,
    p_statuses text[] DEFAULT ARRAY['pending', 'state_committed'],
    p_gate_id uuid DEFAULT NULL
)
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, udas
AS
$$
SELECT CASE
    WHEN p_tenant_id IS NULL OR p_event_type IS NULL OR p_credential_id IS NULL OR p_statuses IS NULL
        THEN false
    ELSE EXISTS (
        SELECT 1
          FROM udas.transition_gates g
          JOIN udas.transition_gate_targets t
            ON t.tenant_id = g.tenant_id AND t.gate_id = g.gate_id
         WHERE g.tenant_id = p_tenant_id
           AND g.event_type = p_event_type
           AND g.status = ANY (p_statuses)
           AND t.target_type = 'credential'
           AND t.target_id = p_credential_id
           AND (
               COALESCE(
                   p_gate_id,
                   CASE
                       WHEN current_setting('app.current_gate_id', true) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                           THEN current_setting('app.current_gate_id', true)::uuid
                       ELSE NULL
                   END
               ) IS NULL
               OR g.gate_id = COALESCE(
                   p_gate_id,
                   CASE
                       WHEN current_setting('app.current_gate_id', true) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                           THEN current_setting('app.current_gate_id', true)::uuid
                       ELSE NULL
                   END
               )
           )
    )
END;
$$;
ALTER FUNCTION udas.has_gate_for_credential(uuid, text, uuid, text[], uuid)
    OWNER TO udas_migrator;

-- Capability check used by allowlisted tenant SECURITY DEFINER functions.
-- The original caller is identified by session_user (the deployment service
-- login, which must be a member of exactly its capability group); inside a
-- SECURITY DEFINER function current_user is the dedicated function owner.
CREATE FUNCTION udas.assert_session_event_capable(p_event_type text)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF p_event_type IS NULL THEN
        RAISE EXCEPTION 'event type is required' USING ERRCODE = '22004';
    END IF;

    IF pg_has_role(session_user, 'udas_runtime_shared_grp', 'MEMBER')
       OR pg_has_role(session_user, 'udas_runtime_cell_grp', 'MEMBER') THEN
        IF p_event_type IN (
            'credential.issue',
            'credential.consume',
            'credential.rotate_issue',
            'credential.rotate_activate',
            'credential.rotation_grace_expire'
        ) THEN
            RETURN;
        END IF;
    END IF;

    IF pg_has_role(session_user, 'udas_control_shared_grp', 'MEMBER')
       OR pg_has_role(session_user, 'udas_control_cell_grp', 'MEMBER') THEN
        IF p_event_type IN (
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
            'policy.security_change'
        ) THEN
            RETURN;
        END IF;
    END IF;

    IF pg_has_role(session_user, 'udas_recovery_grp', 'MEMBER')
       AND udas.is_registered_critical_event_type(p_event_type) THEN
        RETURN;
    END IF;

    RAISE EXCEPTION 'session is not authorized for critical event %', p_event_type
        USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION udas.assert_session_event_capable(text) OWNER TO udas_migrator;
