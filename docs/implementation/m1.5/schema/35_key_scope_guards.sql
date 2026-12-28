-- UDAS M1.5 schema freeze — 35 immutable key scope guard
SET ROLE udas_migrator;

CREATE FUNCTION udas.tg_key_scopes_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'key scopes cannot be deleted'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.id IS DISTINCT FROM OLD.id
           OR NEW.scope_type IS DISTINCT FROM OLD.scope_type
           OR NEW.application_id IS DISTINCT FROM OLD.application_id
           OR NEW.scope_key IS DISTINCT FROM OLD.scope_key
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'key scope identity is immutable'
                USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_key_scopes_guard() OWNER TO udas_migrator;
CREATE TRIGGER key_scopes_guard
BEFORE UPDATE OR DELETE ON udas.key_scopes
FOR EACH ROW EXECUTE FUNCTION udas.tg_key_scopes_guard();
