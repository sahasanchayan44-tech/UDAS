-- UDAS M1.5 schema freeze — 40 credentials, verifiers, revocations
SET ROLE udas_migrator;

CREATE TABLE udas.credentials (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    credential_id uuid NOT NULL,
    application_id uuid NOT NULL,
    public_id text NOT NULL CHECK (public_id ~ '^[A-Za-z0-9_-]{16}$'),
    protocol text NOT NULL CHECK (protocol = 'bearer'),
    status text NOT NULL CHECK (status IN ('created', 'active', 'suspended', 'consumed', 'expired', 'revoked')),
    policy_version_id uuid NOT NULL,
    policy_snapshot_digest bytea NOT NULL CHECK (octet_length(policy_snapshot_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    activated_at timestamptz NULL,
    expires_at timestamptz NULL,
    suspended_at timestamptz NULL,
    revoked_at timestamptz NULL,
    consumed_at timestamptz NULL,
    expired_at timestamptz NULL,
    terminal_reason_code text NULL CHECK (terminal_reason_code IS NULL OR char_length(terminal_reason_code) BETWEEN 1 AND 64),
    use_count bigint NOT NULL DEFAULT 0 CHECK (use_count >= 0),
    state_epoch bigint NOT NULL DEFAULT 1 CHECK (state_epoch > 0),
    single_use boolean NOT NULL DEFAULT false,
    max_uses integer NULL CHECK (max_uses IS NULL OR max_uses >= 1),
    rotation_interval_override_seconds bigint NULL CHECK (rotation_interval_override_seconds IS NULL OR rotation_interval_override_seconds > 0),
    rotation_interval_seconds bigint NULL CHECK (rotation_interval_seconds IS NULL OR rotation_interval_seconds > 0),
    rotation_grace_seconds integer NOT NULL DEFAULT 0 CHECK (rotation_grace_seconds >= 0),
    credential_rotation_grace_seconds integer NOT NULL DEFAULT 0 CHECK (credential_rotation_grace_seconds >= 0),
    rotation_anchor_at timestamptz NULL,
    next_rotation_at timestamptz NULL,
    rotation_grace_deadline_at timestamptz NULL,
    rotated_out boolean NOT NULL DEFAULT false,
    rotation_attempt_count bigint NOT NULL DEFAULT 0 CHECK (rotation_attempt_count >= 0),
    last_rotation_at timestamptz NULL,
    PRIMARY KEY (tenant_id, credential_id),
    UNIQUE (credential_id),
    UNIQUE (tenant_id, application_id, credential_id),
    UNIQUE (public_id),
    UNIQUE (tenant_id, public_id),
    UNIQUE (tenant_id, application_id, public_id),
    CONSTRAINT credentials_application_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES udas.applications(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credentials_policy_version_fk
        FOREIGN KEY (tenant_id, policy_version_id)
        REFERENCES udas.policy_versions(tenant_id, id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credentials_usage_shape_chk CHECK (
        (max_uses IS NULL OR use_count <= max_uses)
        AND (NOT single_use OR max_uses IS NULL OR max_uses = 1)
    ),
    CONSTRAINT credentials_rotation_time_chk CHECK (
        (rotation_interval_override_seconds IS NULL OR rotation_interval_seconds IS NULL
         OR rotation_interval_seconds <= rotation_interval_override_seconds)
        AND (
            (rotation_interval_seconds IS NULL
             AND rotation_anchor_at IS NULL
             AND next_rotation_at IS NULL)
            OR
            (rotation_interval_seconds IS NOT NULL
             AND rotation_anchor_at IS NOT NULL
             AND next_rotation_at IS NOT NULL
             AND next_rotation_at = rotation_anchor_at + (rotation_interval_seconds * interval '1 second'))
        )
        AND (rotation_interval_seconds IS NULL OR expires_at IS NOT NULL)
        AND (rotation_grace_deadline_at IS NULL
             OR expires_at IS NULL
             OR rotation_grace_deadline_at <= expires_at)
    ),
    CONSTRAINT credentials_status_time_chk CHECK (
        (expires_at IS NULL OR expires_at > created_at)
        AND (activated_at IS NULL OR activated_at >= created_at)
        AND (revoked_at IS NULL OR revoked_at >= created_at)
        AND (consumed_at IS NULL OR consumed_at >= created_at)
        AND (expired_at IS NULL OR expired_at >= created_at)
        AND (suspended_at IS NULL OR suspended_at >= created_at)
        AND (
            (status = 'created'
             AND activated_at IS NULL AND suspended_at IS NULL
             AND revoked_at IS NULL AND consumed_at IS NULL AND expired_at IS NULL
             AND terminal_reason_code IS NULL)
            OR
            (status = 'active'
             AND activated_at IS NOT NULL AND suspended_at IS NULL
             AND revoked_at IS NULL AND consumed_at IS NULL AND expired_at IS NULL
             AND terminal_reason_code IS NULL)
            OR
            (status = 'suspended'
             AND activated_at IS NOT NULL AND suspended_at IS NOT NULL
             AND revoked_at IS NULL AND consumed_at IS NULL AND expired_at IS NULL
             AND terminal_reason_code IS NULL)
            OR
            (status = 'consumed'
             AND activated_at IS NOT NULL AND suspended_at IS NULL
             AND revoked_at IS NULL AND expired_at IS NULL
             AND consumed_at IS NOT NULL
             AND terminal_reason_code IS NOT NULL
             AND ((single_use AND use_count >= 1)
                  OR (max_uses IS NOT NULL AND use_count >= max_uses))
             AND (max_uses IS NULL OR use_count >= max_uses))
            OR
            (status = 'expired'
             AND activated_at IS NOT NULL AND suspended_at IS NULL
             AND revoked_at IS NULL AND consumed_at IS NULL
             AND expired_at IS NOT NULL
             AND terminal_reason_code IS NOT NULL
             AND (expires_at IS NOT NULL OR rotation_grace_deadline_at IS NOT NULL))
            OR
            (status = 'revoked'
             AND suspended_at IS NULL
             AND consumed_at IS NULL AND expired_at IS NULL
             AND revoked_at IS NOT NULL
             AND terminal_reason_code IS NOT NULL)
        )
    )
);
ALTER TABLE udas.credentials OWNER TO udas_migrator;
COMMENT ON COLUMN udas.credentials.rotation_grace_seconds IS
    'DEC-08 key-rotation overlap grace seconds ONLY; distinct from automatic bearer credential rotation overlap (SSR-021).';
COMMENT ON COLUMN udas.credentials.credential_rotation_grace_seconds IS
    'Automatic bearer credential rotation overlap grace seconds; exact deadline is immutable rotation_grace_deadline_at (SSR-021).';
COMMENT ON COLUMN udas.credentials.rotated_out IS
    'True when this credential was superseded by an approved rotation; terminal revocation/expiry cannot be reversed.';

CREATE INDEX credentials_tenant_application_status_idx
    ON udas.credentials (tenant_id, application_id, status);
CREATE INDEX credentials_status_expiry_idx
    ON udas.credentials (tenant_id, status, expires_at)
    WHERE expires_at IS NOT NULL;
CREATE INDEX credentials_rotation_due_idx
    ON udas.credentials (tenant_id, next_rotation_at)
    WHERE status = 'active' AND next_rotation_at IS NOT NULL;
CREATE INDEX credentials_grace_deadline_idx
    ON udas.credentials (tenant_id, rotation_grace_deadline_at)
    WHERE rotation_grace_deadline_at IS NOT NULL;
CREATE INDEX credentials_policy_version_idx
    ON udas.credentials (tenant_id, policy_version_id);

CREATE FUNCTION udas.tg_credentials_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    pv_scope text;
    pv_app uuid;
    pv_auto_enabled boolean;
    pv_interval bigint;
    pv_cred_grace integer;
    policy_changed boolean;
    schedule_changed boolean;
    rotation_meta_changed boolean;
    use_increment boolean;
    effective_limit bigint;
BEGIN
    SELECT pv.scope_type, pv.application_id, pv.automatic_rotation_enabled,
           pv.rotation_interval_seconds, pv.credential_rotation_grace_seconds
      INTO pv_scope, pv_app, pv_auto_enabled, pv_interval, pv_cred_grace
      FROM udas.policy_versions pv
     WHERE pv.tenant_id = NEW.tenant_id AND pv.id = NEW.policy_version_id;
    IF NOT FOUND
       OR (pv_scope = 'application' AND pv_app IS DISTINCT FROM NEW.application_id) THEN
        RAISE EXCEPTION 'credential policy version must exist for tenant and compatible scope'
            USING ERRCODE = '23514';
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'created'
           OR NEW.activated_at IS NOT NULL
           OR NEW.revoked_at IS NOT NULL
           OR NEW.consumed_at IS NOT NULL
           OR NEW.expired_at IS NOT NULL
           OR NEW.suspended_at IS NOT NULL
           OR NEW.terminal_reason_code IS NOT NULL
           OR NEW.use_count <> 0
           OR NEW.state_epoch <> 1
           OR NEW.rotated_out
           OR NEW.rotation_attempt_count <> 0
           OR NEW.last_rotation_at IS NOT NULL THEN
            RAISE EXCEPTION 'credential must be inserted created/non-authorizing with zero counters and epoch 1'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.rotation_interval_seconds IS NOT NULL
           OR NEW.rotation_anchor_at IS NOT NULL
           OR NEW.next_rotation_at IS NOT NULL
           OR NEW.rotation_grace_deadline_at IS NOT NULL THEN
            RAISE EXCEPTION 'rotation schedule/deadline fields are set only on committed activation or reschedule'
                USING ERRCODE = '23514';
        END IF;
        IF pv_auto_enabled AND pv_cred_grace IS NOT NULL
           AND NEW.credential_rotation_grace_seconds > pv_cred_grace THEN
            RAISE EXCEPTION 'credential rotation grace cannot exceed policy version credential_rotation_grace_seconds'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.credential_id IS DISTINCT FROM OLD.credential_id
           OR NEW.application_id IS DISTINCT FROM OLD.application_id
           OR NEW.public_id IS DISTINCT FROM OLD.public_id
           OR NEW.protocol IS DISTINCT FROM OLD.protocol
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.single_use IS DISTINCT FROM OLD.single_use
           OR NEW.max_uses IS DISTINCT FROM OLD.max_uses
           OR NEW.rotation_grace_seconds IS DISTINCT FROM OLD.rotation_grace_seconds
           OR NEW.credential_rotation_grace_seconds IS DISTINCT FROM OLD.credential_rotation_grace_seconds
           OR (OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at)
           OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
           OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at)
           OR (OLD.expired_at IS NOT NULL AND NEW.expired_at IS DISTINCT FROM OLD.expired_at)
           OR (OLD.rotation_anchor_at IS NOT NULL
               AND NEW.rotation_anchor_at IS DISTINCT FROM OLD.rotation_anchor_at)
           OR (OLD.rotation_grace_deadline_at IS NOT NULL
               AND NEW.rotation_grace_deadline_at IS DISTINCT FROM OLD.rotation_grace_deadline_at)
           OR (OLD.last_rotation_at IS NOT NULL
               AND NEW.last_rotation_at IS DISTINCT FROM OLD.last_rotation_at)
           OR (OLD.rotated_out AND NOT NEW.rotated_out)
           OR NEW.use_count < OLD.use_count
           OR NEW.use_count > OLD.use_count + 1
           OR NEW.rotation_attempt_count < OLD.rotation_attempt_count
           OR NEW.rotation_attempt_count > OLD.rotation_attempt_count + 1
           OR NEW.state_epoch <> OLD.state_epoch + 1
           OR NEW.updated_at < OLD.updated_at THEN
            RAISE EXCEPTION 'credential immutable/monotonic/epoch guard rejected update'
                USING ERRCODE = '55000';
        END IF;

        IF NEW.status NOT IN ('consumed', 'expired', 'revoked')
           AND NEW.terminal_reason_code IS NOT NULL THEN
            RAISE EXCEPTION 'nonterminal credential cannot carry terminal_reason_code'
                USING ERRCODE = '23514';
        END IF;

        policy_changed := NEW.policy_version_id IS DISTINCT FROM OLD.policy_version_id
                          OR NEW.policy_snapshot_digest IS DISTINCT FROM OLD.policy_snapshot_digest;
        schedule_changed := policy_changed
                          OR NEW.rotation_interval_override_seconds IS DISTINCT FROM OLD.rotation_interval_override_seconds
                          OR NEW.rotation_interval_seconds IS DISTINCT FROM OLD.rotation_interval_seconds
                          OR NEW.rotation_anchor_at IS DISTINCT FROM OLD.rotation_anchor_at
                          OR NEW.next_rotation_at IS DISTINCT FROM OLD.next_rotation_at;
        rotation_meta_changed := NEW.rotated_out IS DISTINCT FROM OLD.rotated_out
                              OR NEW.rotation_attempt_count IS DISTINCT FROM OLD.rotation_attempt_count
                              OR NEW.last_rotation_at IS DISTINCT FROM OLD.last_rotation_at
                              OR NEW.rotation_grace_deadline_at IS DISTINCT FROM OLD.rotation_grace_deadline_at;
        use_increment := NEW.use_count = OLD.use_count + 1;

        IF policy_changed THEN
            IF pv_scope = 'application' AND pv_app IS DISTINCT FROM NEW.application_id THEN
                RAISE EXCEPTION 'rescheduled policy version scope mismatch'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        IF NEW.rotation_interval_seconds IS NOT NULL THEN
            IF NOT pv_auto_enabled OR pv_interval IS NULL
               OR NEW.rotation_interval_seconds > pv_interval
               OR (pv_cred_grace IS NOT NULL AND NEW.credential_rotation_grace_seconds > pv_cred_grace)
               OR (NEW.rotation_interval_override_seconds IS NOT NULL
                   AND NEW.rotation_interval_override_seconds > pv_interval) THEN
                RAISE EXCEPTION 'credential rotation schedule/grace exceeds policy version bounds or rotation disabled'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        effective_limit := CASE
            WHEN NEW.single_use THEN 1
            WHEN NEW.max_uses IS NOT NULL THEN NEW.max_uses::bigint
            ELSE NULL
        END;

        IF NEW.status <> OLD.status THEN
            IF NOT (
                (OLD.status = 'created' AND NEW.status IN ('active', 'revoked', 'expired'))
                OR (OLD.status = 'active' AND NEW.status IN ('suspended', 'consumed', 'expired', 'revoked'))
                OR (OLD.status = 'suspended' AND NEW.status IN ('active', 'expired', 'revoked'))
            ) THEN
                RAISE EXCEPTION 'illegal credential transition % -> %', OLD.status, NEW.status
                    USING ERRCODE = '55000';
            END IF;

            IF NEW.status = 'active' THEN
                IF OLD.status = 'created' THEN
                    IF NEW.activated_at IS NULL
                       OR (NEW.rotation_interval_seconds IS NOT NULL
                           AND (NEW.rotation_anchor_at IS NULL
                                OR NEW.rotation_anchor_at <> NEW.activated_at))
                       OR NEW.use_count <> OLD.use_count
                       OR NOT (udas.has_gate_for_credential(NEW.tenant_id, 'credential.issue', NEW.credential_id)
                               OR udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', NEW.credential_id)) THEN
                        RAISE EXCEPTION 'created->active requires activation gate, activated_at anchor, and no use increment'
                            USING ERRCODE = '23514';
                    END IF;
                ELSE
                    IF NEW.suspended_at IS NOT NULL
                       OR NEW.use_count <> OLD.use_count
                       OR NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.reactivate', NEW.credential_id)
                       OR (NEW.expires_at IS NOT NULL AND clock_timestamp() >= NEW.expires_at)
                       OR (NEW.rotation_grace_deadline_at IS NOT NULL
                           AND clock_timestamp() >= NEW.rotation_grace_deadline_at)
                       OR schedule_changed OR rotation_meta_changed THEN
                        RAISE EXCEPTION 'suspended->active requires reactivation gate, unexpired credential, and no schedule mutation'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;

            ELSIF NEW.status = 'suspended' THEN
                IF NEW.suspended_at IS NULL
                   OR NEW.use_count <> OLD.use_count
                   OR schedule_changed OR rotation_meta_changed
                   OR NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.suspend', NEW.credential_id) THEN
                    RAISE EXCEPTION 'active->suspended requires suspend gate and no use/schedule mutation'
                        USING ERRCODE = '23514';
                END IF;

            ELSIF NEW.status = 'consumed' THEN
                IF NEW.consumed_at IS NULL
                   OR effective_limit IS NULL
                   OR NEW.use_count < effective_limit
                   OR NEW.use_count NOT IN (OLD.use_count, OLD.use_count + 1)
                   OR schedule_changed OR rotation_meta_changed
                   OR NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.consume', NEW.credential_id) THEN
                    RAISE EXCEPTION 'consume transition requires consume gate, effective max use, and no schedule mutation'
                        USING ERRCODE = '23514';
                END IF;

            ELSIF NEW.status = 'expired' THEN
                IF NEW.expired_at IS NULL OR schedule_changed OR rotation_meta_changed THEN
                    RAISE EXCEPTION 'expiry transition requires expired_at and no schedule mutation'
                        USING ERRCODE = '23514';
                END IF;
                IF OLD.rotation_grace_deadline_at IS NOT NULL
                   OR NEW.terminal_reason_code = 'rotation_grace_expired' THEN
                    IF NEW.terminal_reason_code IS DISTINCT FROM 'rotation_grace_expired'
                       OR NEW.rotation_grace_deadline_at IS NULL
                       OR NEW.expired_at < NEW.rotation_grace_deadline_at
                       OR clock_timestamp() < NEW.rotation_grace_deadline_at
                       OR NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotation_grace_expire', NEW.credential_id) THEN
                        RAISE EXCEPTION 'grace expiry requires deadline elapsed and rotation_grace_expire gate'
                            USING ERRCODE = '23514';
                    END IF;
                ELSE
                    IF NEW.expires_at IS NULL
                       OR NEW.expired_at < NEW.expires_at
                       OR clock_timestamp() < NEW.expires_at THEN
                        RAISE EXCEPTION 'natural expiry requires expires_at elapsed'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;

            ELSIF NEW.status = 'revoked' THEN
                IF NEW.revoked_at IS NULL
                   OR NEW.use_count <> OLD.use_count
                   OR schedule_changed THEN
                    RAISE EXCEPTION 'revocation requires revoked_at and no use/schedule mutation'
                        USING ERRCODE = '23514';
                END IF;
                IF NEW.terminal_reason_code = 'rotation_superseded' THEN
                    IF NOT (udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', NEW.credential_id)
                            OR udas.has_gate_for_credential(NEW.tenant_id, 'credential.revoke', NEW.credential_id)) THEN
                        RAISE EXCEPTION 'rotation_superseded revocation requires rotate_activate or revoke gate'
                            USING ERRCODE = '23514';
                    END IF;
                ELSIF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.revoke', NEW.credential_id) THEN
                    RAISE EXCEPTION 'revocation requires credential.revoke gate targeting credential'
                        USING ERRCODE = '23514';
                END IF;
                IF rotation_meta_changed
                   AND NOT (NEW.terminal_reason_code = 'rotation_superseded'
                            AND NEW.rotated_out
                            AND udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', NEW.credential_id)) THEN
                    RAISE EXCEPTION 'revocation rotation metadata changes require rotate_activate supersession'
                        USING ERRCODE = '23514';
                END IF;
            END IF;

        ELSE
            IF OLD.status <> 'active' THEN
                RAISE EXCEPTION 'same-state update only permitted for active credential use/reschedule/rotation metadata'
                    USING ERRCODE = '55000';
            END IF;
            IF use_increment THEN
                IF schedule_changed OR rotation_meta_changed THEN
                    RAISE EXCEPTION 'use increment cannot combine with schedule/rotation metadata mutation'
                        USING ERRCODE = '23514';
                END IF;
                IF effective_limit IS NOT NULL THEN
                    IF NEW.use_count >= effective_limit THEN
                        RAISE EXCEPTION 'reaching effective max use must transition same transaction to consumed'
                            USING ERRCODE = '23514';
                    END IF;
                    IF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.consume', NEW.credential_id) THEN
                        RAISE EXCEPTION 'finite-use increment requires credential.consume gate targeting credential'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;
            ELSE
                IF NOT (schedule_changed OR rotation_meta_changed) THEN
                    RAISE EXCEPTION 'active same-state update must be use increment, reschedule, or rotation metadata'
                        USING ERRCODE = '55000';
                END IF;
                IF schedule_changed THEN
                    IF OLD.rotation_anchor_at IS NULL AND NEW.rotation_anchor_at IS NOT NULL THEN
                        RAISE EXCEPTION 'active update cannot establish initial rotation anchor without issuance activation'
                            USING ERRCODE = '23514';
                    END IF;
                    IF NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotation_reschedule', NEW.credential_id) THEN
                        RAISE EXCEPTION 'schedule/policy change requires credential.rotation_reschedule gate targeting credential'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;
                IF rotation_meta_changed THEN
                    IF NEW.rotation_grace_deadline_at IS NOT NULL
                       AND OLD.rotation_grace_deadline_at IS NULL THEN
                        IF NOT NEW.rotated_out
                           OR NOT udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', NEW.credential_id) THEN
                            RAISE EXCEPTION 'grace deadline requires rotate_activate gate and rotated_out true'
                                USING ERRCODE = '23514';
                        END IF;
                    END IF;
                    IF (NEW.rotation_attempt_count <> OLD.rotation_attempt_count
                        OR NEW.last_rotation_at IS DISTINCT FROM OLD.last_rotation_at)
                       AND NOT (udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_issue', NEW.credential_id)
                                OR udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', NEW.credential_id)) THEN
                        RAISE EXCEPTION 'rotation attempt metadata requires rotate_issue or rotate_activate gate'
                            USING ERRCODE = '23514';
                    END IF;
                END IF;
            END IF;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_credentials_guard() OWNER TO udas_migrator;

CREATE TRIGGER credentials_guard
BEFORE INSERT OR UPDATE ON udas.credentials
FOR EACH ROW EXECUTE FUNCTION udas.tg_credentials_guard();

CREATE TRIGGER credentials_forbid_delete
BEFORE DELETE ON udas.credentials
FOR EACH ROW EXECUTE FUNCTION udas.tg_forbid_update_delete();

CREATE TABLE udas.credential_verifiers (
    tenant_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    verifier_id uuid NOT NULL,
    verifier_hash bytea NOT NULL CHECK (octet_length(verifier_hash) = 32),
    algorithm text NOT NULL CHECK (algorithm = 'HMAC-SHA-256'),
    key_id uuid NOT NULL,
    key_scope_id uuid NOT NULL,
    key_purpose text NOT NULL CHECK (key_purpose = 'bearer-verifier'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, credential_id),
    UNIQUE (verifier_id),
    CONSTRAINT credential_verifiers_credential_fk
        FOREIGN KEY (tenant_id, credential_id)
        REFERENCES udas.credentials(tenant_id, credential_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT credential_verifiers_key_fk
        FOREIGN KEY (tenant_id, key_id, key_scope_id)
        REFERENCES udas.key_registry(tenant_id, key_id, scope_id) ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.credential_verifiers OWNER TO udas_migrator;

CREATE FUNCTION udas.tg_credential_verifier_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    credential_application_id uuid;
    key_record record;
    scope_record record;
BEGIN
    SELECT c.application_id INTO credential_application_id
      FROM udas.credentials c
     WHERE c.tenant_id = NEW.tenant_id AND c.credential_id = NEW.credential_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'credential verifier requires same-tenant credential'
            USING ERRCODE = '23503';
    END IF;

    SELECT kr.purpose, kr.scope_id INTO key_record
      FROM udas.key_registry kr
     WHERE kr.tenant_id = NEW.tenant_id
       AND kr.key_id = NEW.key_id
       AND kr.scope_id = NEW.key_scope_id;
    IF NOT FOUND OR key_record.purpose <> 'bearer-verifier' OR NEW.key_purpose <> 'bearer-verifier' THEN
        RAISE EXCEPTION 'credential verifier must bind exact bearer-verifier key'
            USING ERRCODE = '23514';
    END IF;

    SELECT ks.scope_type, ks.application_id INTO scope_record
      FROM udas.key_scopes ks
     WHERE ks.tenant_id = NEW.tenant_id AND ks.id = NEW.key_scope_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'credential verifier key scope missing'
            USING ERRCODE = '23503';
    END IF;
    IF scope_record.scope_type = 'application'
       AND scope_record.application_id <> credential_application_id THEN
        RAISE EXCEPTION 'application-scoped key must match credential application'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_credential_verifier_guard() OWNER TO udas_migrator;

CREATE TRIGGER credential_verifier_guard
BEFORE INSERT ON udas.credential_verifiers
FOR EACH ROW EXECUTE FUNCTION udas.tg_credential_verifier_guard();

CREATE TRIGGER credential_verifier_append_only
BEFORE UPDATE OR DELETE ON udas.credential_verifiers
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();

CREATE INDEX credential_verifiers_key_binding_idx
    ON udas.credential_verifiers (tenant_id, key_id, key_scope_id);

CREATE TABLE udas.revocations (
    tenant_id uuid NOT NULL REFERENCES udas.tenants(id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    id uuid NOT NULL,
    credential_id uuid NOT NULL,
    revoked_at timestamptz NOT NULL,
    reason_code text NOT NULL CHECK (char_length(reason_code) BETWEEN 1 AND 64),
    actor_ref text NOT NULL,
    operation_ref text NOT NULL,
    event_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, credential_id),
    CONSTRAINT revocations_credential_fk
        FOREIGN KEY (tenant_id, credential_id)
        REFERENCES udas.credentials(tenant_id, credential_id) ON UPDATE RESTRICT ON DELETE RESTRICT
);
ALTER TABLE udas.revocations OWNER TO udas_migrator;

CREATE FUNCTION udas.tg_revocations_insert_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, udas
AS
$$
DECLARE
    cred_status text;
BEGIN
    SELECT c.status INTO cred_status
      FROM udas.credentials c
     WHERE c.tenant_id = NEW.tenant_id
       AND c.credential_id = NEW.credential_id;
    IF NOT FOUND OR cred_status <> 'revoked' THEN
        RAISE EXCEPTION 'revocation record requires same-tenant credential in revoked status'
            USING ERRCODE = '23514';
    END IF;
    IF NOT (
        udas.has_gate_for_credential(NEW.tenant_id, 'credential.revoke', NEW.credential_id)
        OR udas.has_gate_for_credential(NEW.tenant_id, 'credential.rotate_activate', NEW.credential_id)
    ) THEN
        RAISE EXCEPTION 'revocation record requires active credential.revoke or credential.rotate_activate gate'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION udas.tg_revocations_insert_guard() OWNER TO udas_migrator;

CREATE TRIGGER revocations_insert_guard
BEFORE INSERT ON udas.revocations
FOR EACH ROW EXECUTE FUNCTION udas.tg_revocations_insert_guard();

CREATE TRIGGER revocations_append_only
BEFORE UPDATE OR DELETE ON udas.revocations
FOR EACH ROW EXECUTE FUNCTION udas.tg_append_only();
