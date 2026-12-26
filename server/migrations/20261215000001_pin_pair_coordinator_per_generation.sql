-- 20261215000001_pin_pair_coordinator_per_generation.sql
-- Workstream C P0-2 + P1-3 server resilience hardening:
-- 1. Immutably pin 1:1 direct pair coordinator & per-party home DS DIDs per
--    `(conversation_id, generation)` on `chat.generations` so mid-generation
--    `blue.catbird.chat.declaration/self` changes never flip the coordinator
--    or split delivery across delivery services.
-- 2. Immutably pin prepared pair routing on `chat.direct_request_attempts` so
--    in-flight `prepareDirectRequest` -> `publishDirectRequest` transitions
--    keep the genesis coordinator and participant homes.
-- 3. Add partial indexes on `chat.transitions` (`kind = 'resetActivation'`)
--    to back bounded per-conversation and per-actor `activateReset` cooldowns
--    and rolling rate-limit windows.

-- =============================================================================
-- 1. Pin 1:1 pair coordinator & participant home DS per (conversation_id, generation)
-- =============================================================================

ALTER TABLE chat.generations
    ADD COLUMN IF NOT EXISTS pair_coordinator_did TEXT,
    ADD COLUMN IF NOT EXISTS direct_low_home_ds TEXT,
    ADD COLUMN IF NOT EXISTS direct_high_home_ds TEXT;

ALTER TABLE chat.generations
    DROP CONSTRAINT IF EXISTS generations_pair_routing_did_check,
    DROP CONSTRAINT IF EXISTS generations_pair_routing_shape_check;

ALTER TABLE chat.generations
    ADD CONSTRAINT generations_pair_routing_did_check CHECK (
        (pair_coordinator_did IS NULL OR chat.is_bare_did(pair_coordinator_did))
        AND (direct_low_home_ds IS NULL OR chat.is_bare_did(direct_low_home_ds))
        AND (direct_high_home_ds IS NULL OR chat.is_bare_did(direct_high_home_ds))
    ),
    ADD CONSTRAINT generations_pair_routing_shape_check CHECK (
        (pair_coordinator_did IS NULL
            AND direct_low_home_ds IS NULL
            AND direct_high_home_ds IS NULL)
        OR (pair_coordinator_did IS NOT NULL
            AND direct_low_home_ds IS NOT NULL
            AND direct_high_home_ds IS NOT NULL
            AND pair_coordinator_did IN (direct_low_home_ds, direct_high_home_ds))
    );

-- Backfill existing direct generations where the database already holds
-- affirmative non-ambiguous coordinator and peer-home provenance.
-- `chat.generations.generations_identity_immutable` enforces immutability for
-- every column outside ('lifecycle','current_state_version','superseded_seq','superseded_at').
-- The ALTER TABLE above holds ACCESS EXCLUSIVE until commit, so only this
-- migration backfill can temporarily disable the trigger.
ALTER TABLE chat.generations DISABLE TRIGGER generations_identity_immutable;
ALTER TABLE chat.generations DISABLE TRIGGER generations_lifecycle_monotonic;

-- (a) C33 direct publications whose coordinator reserved a remote recipient home:
--     `cs.authority_did` is this coordinator (and sender's home DS), while
--     `ri.recipient_ds_did` is the remote recipient's home DS.
UPDATE chat.generations g
   SET pair_coordinator_did = split_part(cs.authority_did, '#', 1),
       direct_low_home_ds = CASE
           WHEN c.direct_did_low = ri.recipient_did THEN split_part(ri.recipient_ds_did, '#', 1)
           ELSE split_part(cs.authority_did, '#', 1)
       END,
       direct_high_home_ds = CASE
           WHEN c.direct_did_high = ri.recipient_did THEN split_part(ri.recipient_ds_did, '#', 1)
           ELSE split_part(cs.authority_did, '#', 1)
       END
  FROM chat.conversations c
  JOIN chat.conversation_spaces cs
    ON cs.conversation_id = c.conversation_id
  JOIN chat.direct_request_publications p
    ON p.conversation_id = c.conversation_id AND p.generation = cs.generation
  JOIN chat.direct_request_reservation_intents ri
    ON ri.request_id = p.request_id
 WHERE g.conversation_id = c.conversation_id
   AND g.generation = cs.generation
   AND g.pair_coordinator_did IS NULL
   AND c.kind = 'direct'
   AND NOT c.is_remote
   AND chat.is_bare_did(split_part(cs.authority_did, '#', 1))
   AND chat.is_bare_did(split_part(ri.recipient_ds_did, '#', 1))
   AND (c.direct_did_low = ri.recipient_did OR c.direct_did_high = ri.recipient_did);

-- (b) Direct generations where participant `ds_did` recorded an explicit home DS
--     alongside `chat.conversation_spaces.authority_did`.
UPDATE chat.generations g
   SET pair_coordinator_did = split_part(cs.authority_did, '#', 1),
       direct_low_home_ds = COALESCE(
           (SELECT split_part(p.ds_did, '#', 1)
              FROM chat.participants p
             WHERE p.conversation_id = c.conversation_id
               AND p.user_did = c.direct_did_low
               AND p.ds_did IS NOT NULL
             ORDER BY p.current_membership DESC, p.created_at DESC
             LIMIT 1),
           split_part(cs.authority_did, '#', 1)
       ),
       direct_high_home_ds = COALESCE(
           (SELECT split_part(p.ds_did, '#', 1)
              FROM chat.participants p
             WHERE p.conversation_id = c.conversation_id
               AND p.user_did = c.direct_did_high
               AND p.ds_did IS NOT NULL
             ORDER BY p.current_membership DESC, p.created_at DESC
             LIMIT 1),
           split_part(cs.authority_did, '#', 1)
       )
  FROM chat.conversations c
  JOIN chat.conversation_spaces cs
    ON cs.conversation_id = c.conversation_id
 WHERE g.conversation_id = c.conversation_id
   AND g.generation = cs.generation
   AND g.pair_coordinator_did IS NULL
   AND c.kind = 'direct'
   AND NOT c.is_remote
   AND chat.is_bare_did(split_part(cs.authority_did, '#', 1))
   AND EXISTS (
       SELECT 1 FROM chat.participants p
        WHERE p.conversation_id = c.conversation_id
          AND p.ds_did IS NOT NULL
   )
   AND split_part(cs.authority_did, '#', 1) IN (
       COALESCE(
           (SELECT split_part(p.ds_did, '#', 1)
              FROM chat.participants p
             WHERE p.conversation_id = c.conversation_id
               AND p.user_did = c.direct_did_low
               AND p.ds_did IS NOT NULL
             ORDER BY p.current_membership DESC, p.created_at DESC
             LIMIT 1),
           split_part(cs.authority_did, '#', 1)
       ),
       COALESCE(
           (SELECT split_part(p.ds_did, '#', 1)
              FROM chat.participants p
             WHERE p.conversation_id = c.conversation_id
               AND p.user_did = c.direct_did_high
               AND p.ds_did IS NOT NULL
             ORDER BY p.current_membership DESC, p.created_at DESC
             LIMIT 1),
           split_part(cs.authority_did, '#', 1)
       )
   );

-- (c) Carry forward backfilled pair routing to successor generations (e.g. post-reset).
UPDATE chat.generations g
   SET pair_coordinator_did = prior.pair_coordinator_did,
       direct_low_home_ds = prior.direct_low_home_ds,
       direct_high_home_ds = prior.direct_high_home_ds
  FROM (
      SELECT DISTINCT ON (g2.conversation_id, g2.generation)
             g2.conversation_id,
             g2.generation,
             p.pair_coordinator_did,
             p.direct_low_home_ds,
             p.direct_high_home_ds
        FROM chat.generations g2
        JOIN chat.generations p
          ON p.conversation_id = g2.conversation_id
         AND p.generation < g2.generation
         AND p.pair_coordinator_did IS NOT NULL
       WHERE g2.pair_coordinator_did IS NULL
       ORDER BY g2.conversation_id, g2.generation, p.generation DESC
  ) prior
 WHERE g.conversation_id = prior.conversation_id
   AND g.generation = prior.generation
   AND g.pair_coordinator_did IS NULL;

SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE chat.generations ENABLE TRIGGER generations_lifecycle_monotonic;
ALTER TABLE chat.generations ENABLE TRIGGER generations_identity_immutable;

-- =============================================================================
-- 2. Pin prepared pair routing on `chat.direct_request_attempts`
-- =============================================================================

ALTER TABLE chat.direct_request_attempts
    ADD COLUMN IF NOT EXISTS pair_coordinator_did TEXT,
    ADD COLUMN IF NOT EXISTS sender_home_ds TEXT,
    ADD COLUMN IF NOT EXISTS recipient_home_ds TEXT;

ALTER TABLE chat.direct_request_attempts
    DROP CONSTRAINT IF EXISTS direct_request_attempts_pair_routing_did_check,
    DROP CONSTRAINT IF EXISTS direct_request_attempts_pair_routing_shape_check;

ALTER TABLE chat.direct_request_attempts
    ADD CONSTRAINT direct_request_attempts_pair_routing_did_check CHECK (
        (pair_coordinator_did IS NULL OR chat.is_bare_did(pair_coordinator_did))
        AND (sender_home_ds IS NULL OR chat.is_bare_did(sender_home_ds))
        AND (recipient_home_ds IS NULL OR chat.is_bare_did(recipient_home_ds))
    ),
    ADD CONSTRAINT direct_request_attempts_pair_routing_shape_check CHECK (
        (pair_coordinator_did IS NULL
            AND sender_home_ds IS NULL
            AND recipient_home_ds IS NULL)
        OR (pair_coordinator_did IS NOT NULL
            AND sender_home_ds IS NOT NULL
            AND recipient_home_ds IS NOT NULL
            AND pair_coordinator_did IN (sender_home_ds, recipient_home_ds))
    );

-- Preserve immutability of the pinned pair-routing columns alongside attempt identity.
CREATE OR REPLACE FUNCTION chat.preserve_direct_request_attempt() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF chat.in_conversation_wipe_scope() THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'direct request tombstones cannot be deleted';
    END IF;
    IF OLD.status <> 'prepared' AND NEW IS DISTINCT FROM OLD THEN
        RAISE EXCEPTION 'terminal direct request receipt is immutable';
    END IF;
    IF ROW(NEW.request_id,NEW.actor_did,NEW.actor_device_id,NEW.actor_key_id,NEW.actor_auth_generation,
           NEW.recipient_did,NEW.prepare_digest,NEW.prepare_response,NEW.selected_digest,NEW.prepared_at,
           NEW.lease_expires_at,NEW.created_at,NEW.pair_coordinator_did,NEW.sender_home_ds,NEW.recipient_home_ds)
       IS DISTINCT FROM ROW(OLD.request_id,OLD.actor_did,OLD.actor_device_id,OLD.actor_key_id,OLD.actor_auth_generation,
           OLD.recipient_did,OLD.prepare_digest,OLD.prepare_response,OLD.selected_digest,OLD.prepared_at,
           OLD.lease_expires_at,OLD.created_at,OLD.pair_coordinator_did,OLD.sender_home_ds,OLD.recipient_home_ds) THEN
        RAISE EXCEPTION 'direct request identity and selection are immutable';
    END IF;
    RETURN NEW;
END $$;

-- =============================================================================
-- 3. Partial indexes on `chat.transitions` for `activateReset` rate limiting
-- =============================================================================

CREATE INDEX IF NOT EXISTS transitions_reset_activation_convo_idx
    ON chat.transitions (conversation_id, accepted_at DESC)
    WHERE kind = 'resetActivation';

CREATE INDEX IF NOT EXISTS transitions_reset_activation_actor_idx
    ON chat.transitions (actor_did, accepted_at DESC)
    WHERE kind = 'resetActivation';
