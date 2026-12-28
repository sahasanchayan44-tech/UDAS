-- UDAS M1.5 schema freeze — 25 tenant/admin/application/policy trigger guards
SET ROLE udas_migrator;

CREATE FUNCTION udas.tg_tenants_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'tenants cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.auth_epoch <> 1
           OR NEW.disabled_at IS NOT NULL OR NEW.disabled_reason_code IS NOT NULL THEN
            RAISE EXCEPTION 'tenant must insert active with auth_epoch 1 and no disabled metadata'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.slug IS DISTINCT FROM OLD.slug
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'tenant identity/slug/creation is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.status = OLD.status THEN
        RAISE EXCEPTION 'tenant update must be a status transition'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.auth_epoch <> OLD.auth_epoch + 1 THEN
        RAISE EXCEPTION 'tenant auth_epoch must increment exactly once per transition'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'disabled' AND NEW.status = 'active' THEN
        IF NEW.disabled_at IS NOT NULL OR NEW.disabled_reason_code IS NOT NULL THEN
            RAISE EXCEPTION 'reactivating a tenant clears disabled metadata only'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_tenants_guard() OWNER TO udas_migrator;
CREATE TRIGGER tenants_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.tenants
FOR EACH ROW EXECUTE FUNCTION udas.tg_tenants_guard();

CREATE FUNCTION udas.tg_administrators_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'administrators cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status = 'active' AND (NEW.disabled_at IS NOT NULL OR NEW.revoked_at IS NOT NULL) THEN
            RAISE EXCEPTION 'active administrator cannot carry disabled/revoked timestamp'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.principal_ref IS DISTINCT FROM OLD.principal_ref
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'administrator identity is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'revoked administrator cannot be restored'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.status <> OLD.status THEN
        IF NOT (
            (OLD.status = 'active' AND NEW.status IN ('disabled', 'revoked'))
            OR (OLD.status = 'disabled' AND NEW.status IN ('active', 'revoked'))
        ) THEN
            RAISE EXCEPTION 'illegal administrator transition % -> %', OLD.status, NEW.status
                USING ERRCODE = '55000';
        END IF;
        IF NEW.status = 'active' AND NEW.disabled_at IS NOT NULL THEN
            RAISE EXCEPTION 'reactivated administrator must clear disabled_at'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.status = 'revoked' AND NEW.revoked_at IS NULL THEN
            RAISE EXCEPTION 'revoked administrator requires revoked_at'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'revoked administrator is terminal'
            USING ERRCODE = '55000';
    ELSIF NEW.role_ref IS DISTINCT FROM OLD.role_ref
          OR NEW.display_name IS DISTINCT FROM OLD.display_name THEN
        NULL;
    ELSE
        RAISE EXCEPTION 'administrator update must change role/display/status'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_administrators_guard() OWNER TO udas_migrator;
CREATE TRIGGER administrators_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.administrators
FOR EACH ROW EXECUTE FUNCTION udas.tg_administrators_guard();

CREATE FUNCTION udas.tg_admin_webauthn_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'administrator WebAuthn credentials cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'WebAuthn credential must insert active without revoked_at'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.administrator_id IS DISTINCT FROM OLD.administrator_id
       OR NEW.credential_id IS DISTINCT FROM OLD.credential_id
       OR NEW.public_key_cose IS DISTINCT FROM OLD.public_key_cose
       OR NEW.aaguid IS DISTINCT FROM OLD.aaguid
       OR NEW.transports IS DISTINCT FROM OLD.transports
       OR NEW.user_verification_required IS DISTINCT FROM OLD.user_verification_required
       OR NEW.backup_eligible IS DISTINCT FROM OLD.backup_eligible
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'WebAuthn credential identity/public-key metadata is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.sign_count < OLD.sign_count THEN
        RAISE EXCEPTION 'WebAuthn sign_count cannot decrease'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'revoked' AND NEW.status <> 'revoked' THEN
        RAISE EXCEPTION 'revoked WebAuthn credential cannot be restored'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'active' AND NEW.status <> 'active' THEN
        IF NEW.status <> 'revoked' OR NEW.revoked_at IS NULL THEN
            RAISE EXCEPTION 'WebAuthn credential may only transition active -> revoked'
                USING ERRCODE = '55000';
        END IF;
    END IF;
    IF OLD.status = 'revoked' AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'WebAuthn revoked_at is immutable once set'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.last_used_at IS NOT NULL AND (NEW.last_used_at IS NULL OR NEW.last_used_at < OLD.last_used_at) THEN
        RAISE EXCEPTION 'WebAuthn last_used_at must be monotonic'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_admin_webauthn_guard() OWNER TO udas_migrator;
CREATE TRIGGER admin_webauthn_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.administrator_webauthn_credentials
FOR EACH ROW EXECUTE FUNCTION udas.tg_admin_webauthn_guard();

CREATE FUNCTION udas.tg_admin_sessions_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'administrator sessions cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'administrator session must insert active with no revoked_at'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.administrator_id IS DISTINCT FROM OLD.administrator_id
       OR NEW.webauthn_credential_id IS DISTINCT FROM OLD.webauthn_credential_id
       OR NEW.session_token_hash IS DISTINCT FROM OLD.session_token_hash
       OR NEW.csrf_token_hash IS DISTINCT FROM OLD.csrf_token_hash
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.idle_expires_at IS DISTINCT FROM OLD.idle_expires_at
       OR NEW.absolute_expires_at IS DISTINCT FROM OLD.absolute_expires_at THEN
        RAISE EXCEPTION 'administrator session identity/token-hash/expiry is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.last_seen_at < OLD.last_seen_at THEN
        RAISE EXCEPTION 'administrator session last_seen_at cannot move backward'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.step_up_at IS NOT NULL
       AND (NEW.step_up_at IS NULL OR NEW.step_up_at < OLD.step_up_at) THEN
        RAISE EXCEPTION 'administrator step_up_at cannot be cleared or moved backward'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.status <> 'active' AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'terminal administrator session cannot transition'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'active' AND NEW.status <> 'active' THEN
        IF NEW.status NOT IN ('revoked', 'expired') OR NEW.revoked_at IS NULL THEN
            RAISE EXCEPTION 'administrator session terminalization requires revoked/expired and revoked_at'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'administrator session revoked_at is immutable'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_admin_sessions_guard() OWNER TO udas_migrator;
CREATE TRIGGER admin_sessions_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.administrator_sessions
FOR EACH ROW EXECUTE FUNCTION udas.tg_admin_sessions_guard();

CREATE FUNCTION udas.tg_admin_recovery_requests_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    approve_count integer;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'administrator recovery requests cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' OR NEW.decided_at IS NOT NULL OR NEW.executed_at IS NOT NULL THEN
            RAISE EXCEPTION 'recovery request must insert pending with no decision/execution timestamp'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.target_administrator_id IS DISTINCT FROM OLD.target_administrator_id
       OR NEW.created_by_administrator_id IS DISTINCT FROM OLD.created_by_administrator_id
       OR NEW.request_kind IS DISTINCT FROM OLD.request_kind
       OR NEW.required_approvals IS DISTINCT FROM OLD.required_approvals
       OR NEW.reason_code IS DISTINCT FROM OLD.reason_code
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'recovery request identity/basis/expiry is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status IN ('rejected', 'executed', 'expired') AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'terminal recovery request cannot transition'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.status <> OLD.status THEN
        IF NOT (
            (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected', 'expired'))
            OR (OLD.status = 'approved' AND NEW.status IN ('executed', 'expired'))
        ) THEN
            RAISE EXCEPTION 'illegal recovery request transition % -> %', OLD.status, NEW.status
                USING ERRCODE = '55000';
        END IF;
        IF NEW.status IN ('approved', 'rejected') AND NEW.decided_at IS NULL THEN
            RAISE EXCEPTION 'approved/rejected recovery request requires decided_at'
                USING ERRCODE = '23514';
        END IF;
        IF OLD.status = 'pending' AND NEW.status = 'approved' THEN
            SELECT count(DISTINCT a.approver_administrator_id) INTO approve_count
              FROM udas.administrator_recovery_approvals a
             WHERE a.tenant_id = NEW.tenant_id
               AND a.request_id = NEW.id
               AND a.decision = 'approve';
            IF approve_count < NEW.required_approvals THEN
                RAISE EXCEPTION 'recovery request requires % distinct approvals (found %)',
                    NEW.required_approvals, approve_count
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        IF NEW.status = 'executed' AND NEW.executed_at IS NULL THEN
            RAISE EXCEPTION 'executed recovery request requires executed_at'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_admin_recovery_requests_guard() OWNER TO udas_migrator;
CREATE TRIGGER admin_recovery_requests_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.administrator_recovery_requests
FOR EACH ROW EXECUTE FUNCTION udas.tg_admin_recovery_requests_guard();

CREATE FUNCTION udas.tg_admin_recovery_approval_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    creator_id uuid;
    target_id uuid;
    req_status text;
    approver_status text;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'administrator recovery approvals are append-only'
            USING ERRCODE = '55000';
    END IF;
    SELECT r.created_by_administrator_id, r.target_administrator_id, r.status
      INTO creator_id, target_id, req_status
      FROM udas.administrator_recovery_requests r
     WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.request_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approval requires same-tenant recovery request'
            USING ERRCODE = '23503';
    END IF;
    IF req_status <> 'pending' THEN
        RAISE EXCEPTION 'approval only permitted while recovery request is pending'
            USING ERRCODE = '23514';
    END IF;
    IF creator_id = NEW.approver_administrator_id THEN
        RAISE EXCEPTION 'recovery requester cannot approve own request'
            USING ERRCODE = '23514';
    END IF;
    IF target_id = NEW.approver_administrator_id THEN
        RAISE EXCEPTION 'recovery target cannot approve own recovery request'
            USING ERRCODE = '23514';
    END IF;
    SELECT a.status INTO approver_status
      FROM udas.administrators a
     WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.approver_administrator_id;
    IF NOT FOUND OR approver_status <> 'active' THEN
        RAISE EXCEPTION 'recovery approver must be an active same-tenant administrator'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_admin_recovery_approval_guard() OWNER TO udas_migrator;
CREATE TRIGGER admin_recovery_approval_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.administrator_recovery_approvals
FOR EACH ROW EXECUTE FUNCTION udas.tg_admin_recovery_approval_guard();

CREATE FUNCTION udas.tg_applications_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'applications cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' OR NEW.auth_epoch <> 1
           OR NEW.disabled_at IS NOT NULL OR NEW.disabled_reason_code IS NOT NULL THEN
            RAISE EXCEPTION 'application must insert active with auth_epoch 1'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.slug IS DISTINCT FROM OLD.slug
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'application identity/slug/creation is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF NEW.status <> OLD.status THEN
        IF NOT (
            (OLD.status = 'active' AND NEW.status = 'disabled')
            OR (OLD.status = 'disabled' AND NEW.status = 'active')
        ) THEN
            RAISE EXCEPTION 'illegal application transition % -> %', OLD.status, NEW.status
                USING ERRCODE = '55000';
        END IF;
        IF NEW.auth_epoch <> OLD.auth_epoch + 1 THEN
            RAISE EXCEPTION 'application status transition increments auth_epoch exactly once'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.auth_epoch <> OLD.auth_epoch THEN
        RAISE EXCEPTION 'application auth_epoch changes only with a committed transition'
            USING ERRCODE = '23514';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_applications_guard() OWNER TO udas_migrator;
CREATE TRIGGER applications_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.applications
FOR EACH ROW EXECUTE FUNCTION udas.tg_applications_guard();

CREATE FUNCTION udas.tg_token_policies_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'token policies cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status NOT IN ('active', 'archived') THEN
            RAISE EXCEPTION 'token policy status invalid'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.application_id IS DISTINCT FROM OLD.application_id
       OR NEW.scope_type IS DISTINCT FROM OLD.scope_type
       OR NEW.protocol IS DISTINCT FROM OLD.protocol
       OR NEW.name IS DISTINCT FROM OLD.name
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'token policy identity/scope/name/creation is immutable'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'archived' AND NEW.status <> 'archived' THEN
        RAISE EXCEPTION 'archived token policy cannot be reactivated'
            USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'active' AND NEW.status <> 'active' AND NEW.status <> 'archived' THEN
        RAISE EXCEPTION 'token policy may only transition active -> archived'
            USING ERRCODE = '55000';
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_token_policies_guard() OWNER TO udas_migrator;
CREATE TRIGGER token_policies_guard
BEFORE INSERT OR UPDATE OR DELETE ON udas.token_policies
FOR EACH ROW EXECUTE FUNCTION udas.tg_token_policies_guard();

CREATE FUNCTION udas.tg_policy_versions_scope_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    tp_scope text;
    tp_app uuid;
BEGIN
    SELECT tp.scope_type, tp.application_id
      INTO tp_scope, tp_app
      FROM udas.token_policies tp
     WHERE tp.tenant_id = NEW.tenant_id AND tp.id = NEW.policy_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'policy version requires same-tenant token policy'
            USING ERRCODE = '23503';
    END IF;
    IF tp_scope IS DISTINCT FROM NEW.scope_type
       OR tp_app IS DISTINCT FROM NEW.application_id THEN
        RAISE EXCEPTION 'policy version scope_type/application_id must match parent token policy'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_policy_versions_scope_guard() OWNER TO udas_migrator;
CREATE TRIGGER policy_versions_scope_guard
BEFORE INSERT ON udas.policy_versions
FOR EACH ROW EXECUTE FUNCTION udas.tg_policy_versions_scope_guard();

CREATE TRIGGER policy_versions_append_only
BEFORE UPDATE OR DELETE ON udas.policy_versions
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();
