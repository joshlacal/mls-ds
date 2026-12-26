-- Partridge clean-slate cutover (schema `labyrinth` -> `partridge`),
-- Space URI cutover (`blue.catbird.labyrinth.conversation` -> `blue.catbird.partridge.conversation`),
-- P0 S2 split device trust tiers (`chat.devices.verification_tier`),
-- and P0 S2b dual-proof leaf-recovery admission proof storage (`chat.leaf_recovery_requests.admission_proof`).

-- =============================================================================
-- 1. Rename Postgres schema `labyrinth` -> `partridge` and rewrite PL/pgSQL bodies
-- =============================================================================

ALTER SCHEMA labyrinth RENAME TO partridge;

CREATE OR REPLACE FUNCTION partridge.open_retention_scope()
RETURNS void
LANGUAGE sql
AS $$ SELECT set_config('partridge.retention_scope', txid_current()::text, true) $$;

CREATE OR REPLACE FUNCTION partridge.in_retention_scope()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT coalesce(current_setting('partridge.retention_scope', true), '')
           = txid_current()::text
$$;

CREATE OR REPLACE FUNCTION partridge.enforce_retained_identity()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    mutable_columns TEXT[] := CASE WHEN TG_NARGS = 0 THEN ARRAY[]::TEXT[] ELSE TG_ARGV END;
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF partridge.in_retention_scope() THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'immutable partridge row cannot be deleted: %.%', TG_TABLE_SCHEMA, TG_TABLE_NAME
            USING ERRCODE = '23514';
    END IF;
    IF (to_jsonb(NEW) - mutable_columns) IS DISTINCT FROM (to_jsonb(OLD) - mutable_columns) THEN
        RAISE EXCEPTION 'immutable partridge identity/provenance changed: %.%', TG_TABLE_SCHEMA, TG_TABLE_NAME
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION partridge.epoch_head_floors_monotonic()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'partridge epoch_head_floors cannot be deleted'
            USING ERRCODE = '23514';
    END IF;
    IF NEW.did IS DISTINCT FROM OLD.did OR NEW.max_epoch_number < OLD.max_epoch_number THEN
        RAISE EXCEPTION 'partridge epoch_head_floors is monotonic'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION partridge.gc_operations(before TIMESTAMPTZ, batch_limit INTEGER)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    removed INTEGER;
BEGIN
    PERFORM partridge.open_retention_scope();
    WITH doomed AS (
        SELECT owner_did, operation_id FROM partridge.operations
         WHERE created_at < before
         ORDER BY created_at
         LIMIT batch_limit
         FOR UPDATE SKIP LOCKED
    )
    DELETE FROM partridge.operations o USING doomed
     WHERE o.owner_did = doomed.owner_did AND o.operation_id = doomed.operation_id;
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$$;

CREATE OR REPLACE FUNCTION partridge.purge_mailbox(owner TEXT)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    prior_max BIGINT;
BEGIN
    PERFORM partridge.open_retention_scope();
    SELECT MAX(epoch_number) INTO prior_max
      FROM partridge.epoch_heads
     WHERE did = owner;
    IF prior_max IS NOT NULL THEN
        INSERT INTO partridge.epoch_head_floors (did, max_epoch_number, updated_at)
        VALUES (owner, prior_max, clock_timestamp())
        ON CONFLICT (did) DO UPDATE
           SET max_epoch_number = GREATEST(
                   partridge.epoch_head_floors.max_epoch_number,
                   EXCLUDED.max_epoch_number
               ),
               updated_at = EXCLUDED.updated_at;
    END IF;
    DELETE FROM partridge.epoch_heads WHERE did = owner;
END;
$$;

CREATE OR REPLACE FUNCTION partridge.purge_operations(owner TEXT)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM partridge.open_retention_scope();
    DELETE FROM partridge.operations WHERE owner_did = owner;
END;
$$;

-- Update `partridge.operations` NSID check constraint (`blue.catbird.labyrinth.*` -> `blue.catbird.partridge.*`).
ALTER TABLE partridge.operations
    DROP CONSTRAINT IF EXISTS operations_nsid_check;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM partridge.operations WHERE endpoint_nsid LIKE 'blue.catbird.labyrinth.%') THEN
        ALTER TABLE partridge.operations DISABLE TRIGGER USER;
        UPDATE partridge.operations
           SET endpoint_nsid = replace(endpoint_nsid, 'blue.catbird.labyrinth.', 'blue.catbird.partridge.')
         WHERE endpoint_nsid LIKE 'blue.catbird.labyrinth.%';
        ALTER TABLE partridge.operations ENABLE TRIGGER USER;
    END IF;
END $$;

ALTER TABLE partridge.operations
    ADD CONSTRAINT operations_nsid_check CHECK (endpoint_nsid LIKE 'blue.catbird.partridge.%');

-- =============================================================================
-- 2. Rewrite conversation Space URIs `blue.catbird.labyrinth.conversation` -> `blue.catbird.partridge.conversation`
-- =============================================================================

ALTER TABLE chat.conversation_spaces
    DROP CONSTRAINT IF EXISTS conversation_spaces_uri_check;

DO $$
DECLARE
    fk RECORD;
    target RECORD;
    saved_fks JSONB := '[]'::jsonb;
BEGIN
    FOR fk IN
        SELECT conrelid::regclass::text AS tbl, conname, pg_get_constraintdef(oid) AS def
          FROM pg_constraint
         WHERE contype = 'f'
           AND conparentid = 0
           AND confrelid = 'chat.conversation_spaces'::regclass
    LOOP
        saved_fks := saved_fks || jsonb_build_object('tbl', fk.tbl, 'name', fk.conname, 'def', fk.def);
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', fk.tbl, fk.conname);
    END LOOP;

    FOR target IN
        SELECT * FROM (VALUES
            ('chat.conversation_spaces'),
            ('chat.conversation_space_syncers'),
            ('chat.conversation_space_writers'),
            ('chat.conversation_space_subscribers'),
            ('chat.managed_space_members'),
            ('chat.conversation_space_records'),
            ('chat.space_credential_jtis')
        ) AS t(tbl)
    LOOP
        EXECUTE format(
            'UPDATE %s SET space_uri = replace(space_uri, %L, %L) WHERE space_uri LIKE %L',
            target.tbl,
            '/blue.catbird.labyrinth.conversation/',
            '/blue.catbird.partridge.conversation/',
            '%/blue.catbird.labyrinth.conversation/%'
        );
    END LOOP;

    FOR fk IN SELECT * FROM jsonb_to_recordset(saved_fks) AS s(tbl TEXT, name TEXT, def TEXT)
    LOOP
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s', fk.tbl, fk.name, fk.def);
    END LOOP;
END $$;

ALTER TABLE chat.conversation_spaces
    ADD CONSTRAINT conversation_spaces_uri_check
    CHECK (space_uri LIKE 'at:space/%/blue.catbird.partridge.conversation/%');

-- =============================================================================
-- 3. P0 S2: Split device trust tiers (`chat.devices.verification_tier`)
-- =============================================================================

LOCK TABLE chat.devices IN ACCESS EXCLUSIVE MODE;

ALTER TABLE chat.devices
    ADD COLUMN IF NOT EXISTS verification_tier TEXT NOT NULL DEFAULT 'verified'
        CONSTRAINT devices_verification_tier_check
        CHECK (verification_tier IN ('verified', 'unattested'));

ALTER TABLE chat.devices DISABLE TRIGGER devices_identity_immutable;
ALTER TABLE chat.devices DISABLE TRIGGER devices_lifecycle_monotonic;

UPDATE chat.devices
   SET verification_tier = 'unattested'
 WHERE status = 'pending_approval';

ALTER TABLE chat.devices ENABLE TRIGGER devices_lifecycle_monotonic;
ALTER TABLE chat.devices ENABLE TRIGGER devices_identity_immutable;

DROP TRIGGER IF EXISTS devices_identity_immutable ON chat.devices;
CREATE TRIGGER devices_identity_immutable
BEFORE UPDATE OR DELETE ON chat.devices
FOR EACH ROW EXECUTE FUNCTION chat.enforce_immutable_identity(
    'device_name', 'status', 'verification_tier', 'dpop_jkt', 'auth_generation',
    'capabilities', 'last_active_at', 'dormant_at', 'updated_at', 'revoked_at',
    'revocation_id'
);

-- Pending devices always begin `unattested` regardless of insert path.
CREATE OR REPLACE FUNCTION chat.normalize_pending_device_tier()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.status = 'pending_approval' THEN
        NEW.verification_tier := 'unattested';
    END IF;
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS devices_normalize_pending_tier ON chat.devices;
CREATE TRIGGER devices_normalize_pending_tier
BEFORE INSERT ON chat.devices
FOR EACH ROW EXECUTE FUNCTION chat.normalize_pending_device_tier();

CREATE OR REPLACE FUNCTION chat.enforce_device_auth_lifecycle_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status = 'revoked' AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'revoked device is terminal' USING ERRCODE = '23514';
    END IF;
    IF NEW.auth_generation < OLD.auth_generation
       OR ((OLD.dpop_jkt IS NOT NULL OR NEW.dpop_jkt IS NOT NULL)
           AND NEW.auth_generation > OLD.auth_generation + 1)
       OR (OLD.dpop_jkt IS NOT NULL AND NEW.dpop_jkt IS NOT NULL
           AND ((NEW.dpop_jkt IS DISTINCT FROM OLD.dpop_jkt)
                <> (NEW.auth_generation = OLD.auth_generation + 1)))
       OR NEW.updated_at < OLD.updated_at
       OR (OLD.status = 'active' AND NEW.status NOT IN ('active', 'revoked'))
       OR (OLD.status = 'pending_approval'
           AND NEW.status NOT IN ('pending_approval', 'active', 'revoked')) THEN
        RAISE EXCEPTION 'invalid device lifecycle transition' USING ERRCODE = '23514';
    END IF;
    IF OLD.verification_tier = 'verified' AND NEW.verification_tier <> 'verified' THEN
        RAISE EXCEPTION 'verified device trust tier cannot be downgraded' USING ERRCODE = '23514';
    END IF;
    IF NEW.status = 'pending_approval' AND NEW.verification_tier <> 'unattested' THEN
        RAISE EXCEPTION 'pending_approval device must remain unattested' USING ERRCODE = '23514';
    END IF;
    IF NEW.status = 'revoked' AND OLD.status <> 'pending_approval'
       AND EXISTS (
            SELECT 1 FROM chat.device_revocations revocation
             WHERE revocation.revocation_id = NEW.revocation_id
               AND revocation.revocation_kind = 'pending_expiry'
       ) THEN
        RAISE EXCEPTION 'pending device expiry may only revoke a pending device'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

-- =============================================================================
-- 4. P0 S2b: Dual-proof leaf-recovery admission proof storage
-- =============================================================================

ALTER TABLE chat.leaf_recovery_requests
    ADD COLUMN IF NOT EXISTS admission_proof JSONB,
    DROP CONSTRAINT IF EXISTS leaf_recovery_requests_admission_proof_check,
    ADD CONSTRAINT leaf_recovery_requests_admission_proof_check CHECK (
        admission_proof IS NULL
        OR (
            jsonb_typeof(admission_proof) = 'object'
            AND admission_proof->>'$type' IN (
                'blue.catbird.chat.defs#siblingLeafApproval',
                'blue.catbird.chat.defs#recoveryChainProof'
            )
            AND source = 'requestLeafRecovery'
        )
    );
