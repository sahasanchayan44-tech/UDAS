-- UDAS M1.5 schema freeze — 30 key scopes/registry and application credentials
SET ROLE udas_migrator;

CREATE TABLE udas.key_scopes (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    scope_type text NOT NULL CHECK (scope_type IN ('tenant', 'application')),
    application_id uuid NULL,
    scope_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, scope_key),
    CONSTRAINT key_scopes_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT key_scopes_shape_chk CHECK (
        (scope_type = 'tenant' AND application_id IS NULL
         AND scope_key = 'tenant:' || tenant_id::text)
        OR (scope_type = 'application' AND application_id IS NOT NULL
            AND scope_key = 'application:' || tenant_id::text || ':' || application_id::text)
    )
);
ALTER TABLE udas.key_scopes OWNER TO udas_migrator;
CREATE INDEX key_scopes_application_idx
    ON udas.key_scopes (tenant_id, application_id)
    WHERE application_id IS NOT NULL;

CREATE TABLE udas.key_registry (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    key_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('bearer-verifier', 'application-auth')),
    algorithm_profile text NOT NULL CHECK (algorithm_profile = 'hmac-sha-256/32'),
    provider_ref text NOT NULL,
    provider_native_version text NOT NULL CHECK (provider_native_version ~ '^[1-9][0-9]*$'),
    state text NOT NULL CHECK (state IN ('active', 'verify_only', 'retired')),
    registry_epoch bigint NOT NULL DEFAULT 1 CHECK (registry_epoch > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, key_id),
    UNIQUE (key_id),
    UNIQUE (provider_ref),
    UNIQUE (tenant_id, key_id, scope_id),
    UNIQUE (tenant_id, key_id, scope_id, purpose),
    CONSTRAINT key_registry_scope_fk
        FOREIGN KEY (tenant_id, scope_id)
        REFERENCES udas.key_scopes(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.key_registry OWNER TO udas_migrator;
COMMENT ON TABLE udas.key_registry IS
    'PostgreSQL logical key authority. Vault remains physical authority; exact immutable provider mapping.';

CREATE UNIQUE INDEX key_registry_one_active_per_purpose_scope
    ON udas.key_registry (tenant_id, scope_id, purpose)
    WHERE state = 'active';
CREATE INDEX key_registry_scope_state_idx
    ON udas.key_registry (tenant_id, scope_id, purpose, state);
CREATE INDEX key_registry_provider_ref_idx
    ON udas.key_registry (provider_ref);

CREATE FUNCTION udas.tg_key_registry_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    expected_prefix text;
    scoped_scope_type text;
    scoped_application_id uuid;
BEGIN
    expected_prefix := 'vault:';
    IF NEW.provider_ref !~ '^vault:[A-Za-z0-9][A-Za-z0-9._-]*:udas-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       OR NEW.provider_ref NOT LIKE '%:udas-' || NEW.key_id::text THEN
        RAISE EXCEPTION 'key registry provider_ref must equal vault:<mount>:udas-<key_id>'
            USING ERRCODE = '23514';
    END IF;

    SELECT ks.scope_type, ks.application_id
      INTO scoped_scope_type, scoped_application_id
      FROM udas.key_scopes ks
     WHERE ks.tenant_id = NEW.tenant_id AND ks.id = NEW.scope_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'key registry scope does not exist for tenant'
            USING ERRCODE = '23503';
    END IF;
    IF NEW.purpose = 'application-auth' AND scoped_scope_type <> 'application' THEN
        RAISE EXCEPTION 'application-auth key must use application scope'
            USING ERRCODE = '23514';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'active' OR NEW.registry_epoch <> 1 THEN
            RAISE EXCEPTION 'new key registry row starts active with registry_epoch 1'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.key_id IS DISTINCT FROM OLD.key_id
           OR NEW.scope_id IS DISTINCT FROM OLD.scope_id
           OR NEW.purpose IS DISTINCT FROM OLD.purpose
           OR NEW.algorithm_profile IS DISTINCT FROM OLD.algorithm_profile
           OR NEW.provider_ref IS DISTINCT FROM OLD.provider_ref
           OR NEW.provider_native_version IS DISTINCT FROM OLD.provider_native_version
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'key registry immutable mapping/identity columns cannot change'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.state = OLD.state THEN
            RAISE EXCEPTION 'key registry state update must be a real lifecycle transition'
                USING ERRCODE = '55000';
        END IF;
        IF NOT (
            (OLD.state = 'active' AND NEW.state IN ('verify_only', 'retired'))
            OR (OLD.state = 'verify_only' AND NEW.state = 'retired')
        ) THEN
            RAISE EXCEPTION 'illegal key registry transition % -> %', OLD.state, NEW.state
                USING ERRCODE = '55000';
        END IF;
        IF NEW.registry_epoch <> OLD.registry_epoch + 1 THEN
            RAISE EXCEPTION 'key registry epoch must increment exactly once per transition'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.state_changed_at < OLD.state_changed_at THEN
            RAISE EXCEPTION 'key registry state_changed_at must not move backward'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_key_registry_guard() OWNER TO udas_migrator;

CREATE TRIGGER key_registry_guard
BEFORE INSERT OR UPDATE ON udas.key_registry
FOR EACH ROW EXECUTE FUNCTION udas.tg_key_registry_guard();

CREATE TRIGGER key_registry_forbid_delete
BEFORE DELETE ON udas.key_registry
FOR EACH ROW EXECUTE FUNCTION udas.tg_forbid_update_delete();

CREATE TABLE udas.application_credentials (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    app_key_id text NOT NULL CHECK (app_key_id ~ '^[A-Za-z0-9._~-]{16,128}$'),
    secret_verifier bytea NOT NULL CHECK (octet_length(secret_verifier) = 32),
    verifier_algorithm text NOT NULL CHECK (verifier_algorithm = 'HMAC-SHA-256'),
    key_id uuid NOT NULL,
    key_scope_id uuid NOT NULL,
    key_purpose text NOT NULL CHECK (key_purpose = 'application-auth'),
    status text NOT NULL CHECK (status IN ('pending', 'active', 'revoked', 'expired')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    activated_at timestamptz NULL,
    revoked_at timestamptz NULL,
    expires_at timestamptz NULL,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (app_key_id),
    UNIQUE (tenant_id, application_id, id),
    CONSTRAINT application_credentials_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_credentials_key_fk
        FOREIGN KEY (tenant_id, key_id, key_scope_id, key_purpose)
        REFERENCES udas.key_registry(tenant_id, key_id, scope_id, purpose) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_credentials_time_chk CHECK (
        (expires_at IS NULL OR expires_at > created_at)
        AND (activated_at IS NULL OR activated_at >= created_at)
        AND (revoked_at IS NULL OR revoked_at >= created_at)
        AND (
            (status = 'pending' AND activated_at IS NULL AND revoked_at IS NULL)
            OR (status = 'active' AND activated_at IS NOT NULL AND revoked_at IS NULL)
            OR (status = 'revoked' AND revoked_at IS NOT NULL)
            OR (status = 'expired' AND expires_at IS NOT NULL AND revoked_at IS NULL)
        )
    )
);
ALTER TABLE udas.application_credentials OWNER TO udas_migrator;
CREATE INDEX application_credentials_tenant_application_idx
    ON udas.application_credentials (tenant_id, application_id, status);
CREATE INDEX application_credentials_app_key_idx
    ON udas.application_credentials (app_key_id);

CREATE FUNCTION udas.tg_application_credentials_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    scoped_scope_type text;
    scoped_application_id uuid;
    kr_purpose text;
BEGIN
    SELECT kr.purpose INTO kr_purpose
      FROM udas.key_registry kr
     WHERE kr.tenant_id = NEW.tenant_id
       AND kr.key_id = NEW.key_id
       AND kr.scope_id = NEW.key_scope_id;
    IF NOT FOUND OR kr_purpose <> 'application-auth' OR NEW.key_purpose <> 'application-auth' THEN
        RAISE EXCEPTION 'application credential must bind an application-auth key'
            USING ERRCODE = '23514';
    END IF;

    SELECT ks.scope_type, ks.application_id
      INTO scoped_scope_type, scoped_application_id
      FROM udas.key_scopes ks
     WHERE ks.tenant_id = NEW.tenant_id AND ks.id = NEW.key_scope_id;
    IF NOT FOUND
       OR (scoped_scope_type = 'application' AND scoped_application_id <> NEW.application_id) THEN
        RAISE EXCEPTION 'application credential key scope must be tenant or same application'
            USING ERRCODE = '23514';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'pending' THEN
            RAISE EXCEPTION 'application credential must be created pending'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.id IS DISTINCT FROM OLD.id
           OR NEW.application_id IS DISTINCT FROM OLD.application_id
           OR NEW.app_key_id IS DISTINCT FROM OLD.app_key_id
           OR NEW.secret_verifier IS DISTINCT FROM OLD.secret_verifier
           OR NEW.verifier_algorithm IS DISTINCT FROM OLD.verifier_algorithm
           OR NEW.key_id IS DISTINCT FROM OLD.key_id
           OR NEW.key_scope_id IS DISTINCT FROM OLD.key_scope_id
           OR NEW.key_purpose IS DISTINCT FROM OLD.key_purpose
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR (OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at)
           OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
            RAISE EXCEPTION 'application credential immutable columns cannot change'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.status = OLD.status THEN
            RAISE EXCEPTION 'application credential update must be a status transition'
                USING ERRCODE = '55000';
        END IF;
        IF NOT (
            (OLD.status = 'pending' AND NEW.status IN ('active', 'revoked'))
            OR (OLD.status = 'pending' AND NEW.status = 'expired'
                AND NEW.expires_at IS NOT NULL AND clock_timestamp() >= NEW.expires_at)
            OR (OLD.status = 'active' AND NEW.status = 'revoked')
            OR (OLD.status = 'active' AND NEW.status = 'expired'
                AND NEW.expires_at IS NOT NULL AND clock_timestamp() >= NEW.expires_at)
        ) THEN
            RAISE EXCEPTION 'illegal application credential transition % -> %', OLD.status, NEW.status
                USING ERRCODE = '55000';
        END IF;
        IF NEW.status = 'active' AND NEW.activated_at IS NULL THEN
            RAISE EXCEPTION 'application credential activation requires activated_at'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.status = 'revoked' AND (NEW.revoked_at IS NULL
           OR (NEW.activated_at IS NOT NULL AND NEW.revoked_at < NEW.activated_at)) THEN
            RAISE EXCEPTION 'application credential revocation requires revoked_at not before activation'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_application_credentials_guard() OWNER TO udas_migrator;

CREATE TRIGGER application_credentials_guard
BEFORE INSERT OR UPDATE ON udas.application_credentials
FOR EACH ROW EXECUTE FUNCTION udas.tg_application_credentials_guard();

CREATE TRIGGER application_credentials_forbid_delete
BEFORE DELETE ON udas.application_credentials
FOR EACH ROW EXECUTE FUNCTION udas.tg_forbid_update_delete();

CREATE TABLE udas.application_auth_state (
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    auth_epoch bigint NOT NULL DEFAULT 1 CHECK (auth_epoch > 0),
    active_credential_id uuid NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, application_id),
    CONSTRAINT application_auth_state_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT application_auth_state_credential_fk
        FOREIGN KEY (tenant_id, application_id, active_credential_id)
        REFERENCES udas.application_credentials(tenant_id, application_id, id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.application_auth_state OWNER TO udas_migrator;
CREATE UNIQUE INDEX application_auth_state_one_active_credential
    ON udas.application_auth_state (tenant_id, active_credential_id)
    WHERE active_credential_id IS NOT NULL;

CREATE FUNCTION udas.tg_application_auth_state_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    active_status text;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.application_id IS DISTINCT FROM OLD.application_id THEN
            RAISE EXCEPTION 'application auth state identity is immutable'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.auth_epoch <> OLD.auth_epoch + 1 THEN
            RAISE EXCEPTION 'application auth_epoch must increase exactly once on state change'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.active_credential_id IS NOT DISTINCT FROM OLD.active_credential_id THEN
            RAISE EXCEPTION 'application auth state update must change active credential pointer'
                USING ERRCODE = '55000';
        END IF;
    ELSIF TG_OP = 'INSERT' THEN
        IF NEW.auth_epoch <> 1 THEN
            RAISE EXCEPTION 'application auth state must insert with auth_epoch 1'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    IF NEW.active_credential_id IS NOT NULL THEN
        SELECT ac.status INTO active_status
          FROM udas.application_credentials ac
         WHERE ac.tenant_id = NEW.tenant_id
           AND ac.application_id = NEW.application_id
           AND ac.id = NEW.active_credential_id;
        IF NOT FOUND OR active_status <> 'active' THEN
            RAISE EXCEPTION 'active_credential_id must reference an active same-application credential'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_application_auth_state_guard() OWNER TO udas_migrator;

CREATE TRIGGER application_auth_state_guard
BEFORE INSERT OR UPDATE ON udas.application_auth_state
FOR EACH ROW EXECUTE FUNCTION udas.tg_application_auth_state_guard();

CREATE TRIGGER application_auth_state_forbid_delete
BEFORE DELETE ON udas.application_auth_state
FOR EACH ROW EXECUTE FUNCTION udas.tg_forbid_update_delete();

-- Pre-auth resolver: only the globally unique application credential lookup key is accepted.
-- The caller must still verify the secret/verifier outside locks and revalidate under locks.
CREATE FUNCTION udas.pre_auth_resolve_application_credential(p_app_key_id text)
RETURNS TABLE (
    tenant_id uuid,
    tenant_status text,
    tenant_auth_epoch bigint,
    application_id uuid,
    application_status text,
    application_auth_epoch bigint,
    application_credential_id uuid,
    app_key_id text,
    secret_verifier bytea,
    verifier_algorithm text,
    key_id uuid,
    key_scope_id uuid,
    key_purpose text,
    status text,
    expires_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF p_app_key_id IS NULL OR p_app_key_id !~ '^[A-Za-z0-9._~-]{16,128}$' THEN
        RETURN;
    END IF;
    RETURN QUERY
        SELECT ac.tenant_id,
               t.status,
               t.auth_epoch,
               ac.application_id,
               a.status,
               a.auth_epoch,
               ac.id,
               ac.app_key_id,
               ac.secret_verifier,
               ac.verifier_algorithm,
               ac.key_id,
               ac.key_scope_id,
               ac.key_purpose,
               ac.status,
               ac.expires_at
          FROM udas.application_credentials ac
          JOIN udas.applications a
            ON a.tenant_id = ac.tenant_id AND a.id = ac.application_id
          JOIN udas.tenants t
            ON t.id = ac.tenant_id
         WHERE ac.app_key_id = p_app_key_id;
END;
$$;
ALTER FUNCTION udas.pre_auth_resolve_application_credential(text) OWNER TO udas_auth_resolver_owner;
REVOKE ALL ON FUNCTION udas.pre_auth_resolve_application_credential(text) FROM PUBLIC;
