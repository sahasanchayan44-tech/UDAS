-- UDAS M1.5 PostgreSQL baseline schema freeze — 10 schemas, helpers, generic triggers
-- Run after 00_bootstrap_roles.sql as udas_migrator (or a member able to SET ROLE).
SET ROLE udas_migrator;

CREATE SCHEMA udas AUTHORIZATION udas_migrator;
CREATE SCHEMA udas_system AUTHORIZATION udas_migrator;
CREATE SCHEMA udas_meta AUTHORIZATION udas_migrator;

REVOKE ALL ON SCHEMA udas FROM PUBLIC;
REVOKE ALL ON SCHEMA udas_system FROM PUBLIC;
REVOKE ALL ON SCHEMA udas_meta FROM PUBLIC;

-- Temporary CREATE grants solely so udas_migrator can transfer ownership of
-- reviewed SECURITY DEFINER functions to dedicated NOLOGIN owner roles.
-- Revoked at the end of schema bootstrap in 80_grants.sql.
GRANT CREATE ON SCHEMA udas TO
    udas_auth_resolver_owner,
    udas_gate_ops_owner,
    udas_runtime_ops_owner,
    udas_control_ops_owner,
    udas_maintenance_owner;
GRANT CREATE ON SCHEMA udas_system TO
    udas_system_ops_owner;

COMMENT ON SCHEMA udas IS 'Tenant-owned row data and tenant-callable helpers; forced RLS.';
COMMENT ON SCHEMA udas_system IS 'Platform/global/system records; no tenant runtime or control access.';
COMMENT ON SCHEMA udas_meta IS 'Migration metadata; migrator-only, no runtime access.';

CREATE TABLE udas_meta.schema_migrations (
    migration_id text PRIMARY KEY,
    checksum_sha256 bytea NOT NULL CHECK (octet_length(checksum_sha256) = 32),
    description text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    applied_by text NOT NULL
);
ALTER TABLE udas_meta.schema_migrations OWNER TO udas_migrator;

-- Fail-closed canonical lowercase hyphenated UUID parser. Missing/malformed/uppercase input -> NULL.
CREATE FUNCTION udas.current_tenant_uuid()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    raw_value text;
BEGIN
    raw_value := current_setting('app.current_tenant_id', true);
    IF raw_value IS NULL OR raw_value !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        RETURN NULL;
    END IF;
    RETURN raw_value::uuid;
EXCEPTION
    WHEN others THEN
        RETURN NULL;
END;
$$;
ALTER FUNCTION udas.current_tenant_uuid() OWNER TO udas_migrator;

CREATE FUNCTION udas.is_canonical_uuid_text(value text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog
AS
$$
SELECT value ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
$$;
ALTER FUNCTION udas.is_canonical_uuid_text(text) OWNER TO udas_migrator;

CREATE FUNCTION udas.tg_forbid_update_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS
$$
BEGIN
    RAISE EXCEPTION 'immutable relation %.% rejects %', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = '55000';
END;
$$;
ALTER FUNCTION udas.tg_forbid_update_delete() OWNER TO udas_migrator;

-- Rejects changes to columns named in TG_ARGV; used for identity, mapping, digest, and payload columns.
CREATE FUNCTION udas.tg_forbid_immutable_columns()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS
$$
DECLARE
    col_name text;
BEGIN
    FOREACH col_name IN ARRAY TG_ARGV
    LOOP
        IF (to_jsonb(NEW) -> col_name) IS DISTINCT FROM (to_jsonb(OLD) -> col_name) THEN
            RAISE EXCEPTION 'immutable column %.% cannot change on %.%',
                TG_TABLE_SCHEMA, col_name, TG_TABLE_SCHEMA, TG_TABLE_NAME
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_forbid_immutable_columns() OWNER TO udas_migrator;

-- Rejects any UPDATE/DELETE on append-only rows. Used by audit, outbox payload, gate evidence, and revocations.
CREATE FUNCTION udas.tg_append_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS
$$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        RAISE EXCEPTION 'append-only relation %.% rejects %',
            TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
            USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END;
$$;
ALTER FUNCTION udas.tg_append_only() OWNER TO udas_migrator;

-- Generic updated_at helper for controlled mutable rows; callers still set semantic fields explicitly.
CREATE FUNCTION udas.tg_touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS
$$
BEGIN
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_touch_updated_at() OWNER TO udas_migrator;

CREATE FUNCTION udas.tg_forbid_tenant_relocation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS
$$
BEGIN
    IF (to_jsonb(NEW) -> 'tenant_id') IS DISTINCT FROM (to_jsonb(OLD) -> 'tenant_id') THEN
        RAISE EXCEPTION 'tenant_id is immutable on %.%', TG_TABLE_SCHEMA, TG_TABLE_NAME
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_forbid_tenant_relocation() OWNER TO udas_migrator;


-- Capability checks used by trigger guards. Service login roles are separate from
-- these capability groups and use SET ROLE to enter an authorized capability.
CREATE FUNCTION udas.actor_in_role(p_role text)
RETURNS boolean
LANGUAGE sql
STABLE
STRICT
SET search_path = pg_catalog
AS
$$
SELECT current_user = p_role::name
    OR pg_has_role(current_user, p_role::name, 'USAGE'::text)
$$;
ALTER FUNCTION udas.actor_in_role(text) OWNER TO udas_migrator;

CREATE FUNCTION udas.actor_is_runtime()
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, udas
AS
$$
SELECT udas.actor_in_role('udas_runtime_shared_grp')
    OR udas.actor_in_role('udas_runtime_cell_grp')
$$;
ALTER FUNCTION udas.actor_is_runtime() OWNER TO udas_migrator;

CREATE FUNCTION udas.actor_is_control()
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, udas
AS
$$
SELECT udas.actor_in_role('udas_control_shared_grp')
    OR udas.actor_in_role('udas_control_cell_grp')
$$;
ALTER FUNCTION udas.actor_is_control() OWNER TO udas_migrator;

CREATE FUNCTION udas.actor_is_privileged_recovery()
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, udas
AS
$$
SELECT udas.actor_in_role('udas_recovery_grp')
    OR udas.actor_in_role('udas_migrator')
    OR udas.actor_in_role('udas_breakglass_grp')
$$;
ALTER FUNCTION udas.actor_is_privileged_recovery() OWNER TO udas_migrator;

CREATE FUNCTION udas.actor_is_system_runtime()
RETURNS boolean
LANGUAGE sql
STABLE
SET search_path = pg_catalog, udas
AS
$$
SELECT udas.actor_in_role('udas_system_runtime_grp')
    OR udas.actor_in_role('udas_migrator')
    OR udas.actor_in_role('udas_recovery_grp')
    OR udas.actor_in_role('udas_breakglass_grp')
$$;
ALTER FUNCTION udas.actor_is_system_runtime() OWNER TO udas_migrator;
