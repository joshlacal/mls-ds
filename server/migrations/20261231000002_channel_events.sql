-- Phase 2 Wave 2 Task W2-1: Channel-scoped event delivery (`§6.5`, `§6.6`, `Y-7`, `OQ-7`).
--
-- Moves `conversationKind = 'channel'` off per-recipient `chat.event_recipients` and
-- `chat.entry_recipients` fan-out onto O(1) `chat.channel_events` rows authorized at
-- read time by `chat.application_intervals` / `chat.channel_close_memberships`, while
-- keeping `direct` and `group` 100% unchanged (`I1`–`I16`, `assert_event_recipient_chain`).
--
-- Reversible rollback (down):
--   1. Restore `chat.assert_application_interval_provenance` (from 20260919000002),
--      `chat.assert_application_terminal_proof` (from 20260919000007),
--      `chat.assert_conversation_terminal_schedules` (from 20261031200001), and
--      `chat.wipe_closed_conversation_operational_rows` (from 20261202000003).
--   2. ALTER TABLE chat.direct_request_transport_entries DROP COLUMN IF EXISTS channel_broadcast;
--   3. ALTER TABLE chat.conversations DROP CONSTRAINT IF EXISTS conversations_channel_retention_days_check;
--      ALTER TABLE chat.conversations DROP COLUMN IF EXISTS channel_retention_days;
--   4. DROP TABLE IF EXISTS chat.channel_push_subscriptions;
--      DROP TABLE IF EXISTS chat.channel_close_memberships;
--      DROP TABLE IF EXISTS chat.channel_device_cursors;
--      DROP TABLE IF EXISTS chat.channel_events;

SET LOCAL lock_timeout = '5s';

-- 1. Channel-scoped event index: 1 row per channel event instead of O(L) `chat.event_recipients`.
CREATE TABLE IF NOT EXISTS chat.channel_events (
    conversation_id UUID NOT NULL,
    event_position BIGINT NOT NULL REFERENCES chat.events (event_position),
    generation BIGINT NOT NULL,
    entry_seq BIGINT,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (conversation_id, event_position),
    UNIQUE (event_position),
    CONSTRAINT channel_events_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT channel_events_position_check CHECK (chat.is_safe_integer(event_position) AND event_position >= 1),
    CONSTRAINT channel_events_generation_check CHECK (chat.is_safe_integer(generation) AND generation >= 0),
    CONSTRAINT channel_events_entry_seq_check CHECK (
        entry_seq IS NULL OR (chat.is_safe_integer(entry_seq) AND entry_seq >= 1)
    )
);

CREATE INDEX IF NOT EXISTS channel_events_position_idx
    ON chat.channel_events (event_position);

CREATE INDEX IF NOT EXISTS channel_events_convo_seq_idx
    ON chat.channel_events (conversation_id, entry_seq)
    WHERE entry_seq IS NOT NULL;

-- 2. Batched per-(device, channel) stream cursor progress (replaces per-event
--    `chat.event_cursor_receipts` writes + `inventory_sessions FOR UPDATE` for channels).
CREATE TABLE IF NOT EXISTS chat.channel_device_cursors (
    user_did TEXT NOT NULL,
    device_id UUID NOT NULL,
    conversation_id UUID NOT NULL,
    last_event_position BIGINT NOT NULL,
    last_entry_seq BIGINT,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_did, device_id, conversation_id),
    FOREIGN KEY (user_did, device_id)
        REFERENCES chat.devices (user_did, device_id)
        ON DELETE CASCADE,
    CONSTRAINT channel_device_cursors_user_did_check CHECK (chat.is_bare_did(user_did)),
    CONSTRAINT channel_device_cursors_device_id_check CHECK (chat.is_uuid_v4(device_id)),
    CONSTRAINT channel_device_cursors_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT channel_device_cursors_pos_check CHECK (
        chat.is_safe_integer(last_event_position) AND last_event_position >= 0
    ),
    CONSTRAINT channel_device_cursors_seq_check CHECK (
        last_entry_seq IS NULL OR (chat.is_safe_integer(last_entry_seq) AND last_entry_seq >= 0)
    )
);

CREATE INDEX IF NOT EXISTS channel_device_cursors_convo_idx
    ON chat.channel_device_cursors (conversation_id);

-- 3. Retained terminal close final-membership authorization for closed channels (§6.6 #5).
--    Populated atomically before `O7` operational wipe so closed channels still serve
--    their signed close tombstone on `getEntries` and `subscribeEvents` with ZERO
--    `chat.event_recipients` rows and ZERO device locks.
CREATE TABLE IF NOT EXISTS chat.channel_close_memberships (
    event_position BIGINT NOT NULL REFERENCES chat.events (event_position),
    conversation_id UUID NOT NULL,
    user_did TEXT NOT NULL,
    device_id UUID NOT NULL,
    final_start_seq BIGINT NOT NULL,
    final_terminal_seq BIGINT NOT NULL,
    PRIMARY KEY (event_position, user_did, device_id),
    FOREIGN KEY (user_did, device_id)
        REFERENCES chat.devices (user_did, device_id)
        ON DELETE CASCADE,
    CONSTRAINT channel_close_memberships_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT channel_close_memberships_user_did_check CHECK (chat.is_bare_did(user_did)),
    CONSTRAINT channel_close_memberships_device_id_check CHECK (chat.is_uuid_v4(device_id)),
    CONSTRAINT channel_close_memberships_bounds_check CHECK (
        chat.is_safe_integer(final_start_seq)
        AND chat.is_safe_integer(final_terminal_seq)
        AND final_start_seq >= 0
        AND final_terminal_seq >= final_start_seq
    )
);

CREATE INDEX IF NOT EXISTS channel_close_memberships_lookup_idx
    ON chat.channel_close_memberships (conversation_id, user_did, device_id, event_position DESC);

CREATE INDEX IF NOT EXISTS channel_close_memberships_device_pos_idx
    ON chat.channel_close_memberships (user_did, device_id, event_position);

-- 4. Per-(device, channel) push subscription level (`all | mentions | muted`, §6.5 / OQ-7 7A).
--    Absent row uses server default: `mentions` when active members > 50, else `all`.
--    Zero mention hints exist on the server (`7A`): only `all` emits background wakes.
CREATE TABLE IF NOT EXISTS chat.channel_push_subscriptions (
    user_did TEXT NOT NULL,
    device_id UUID NOT NULL,
    conversation_id UUID NOT NULL,
    level TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_did, device_id, conversation_id),
    FOREIGN KEY (user_did, device_id)
        REFERENCES chat.devices (user_did, device_id)
        ON DELETE CASCADE,
    CONSTRAINT channel_push_subscriptions_user_did_check CHECK (chat.is_bare_did(user_did)),
    CONSTRAINT channel_push_subscriptions_device_id_check CHECK (chat.is_uuid_v4(device_id)),
    CONSTRAINT channel_push_subscriptions_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT channel_push_subscriptions_level_check CHECK (level IN ('all', 'mentions', 'muted'))
);

CREATE INDEX IF NOT EXISTS channel_push_subscriptions_convo_idx
    ON chat.channel_push_subscriptions (conversation_id);

-- 5. Channel rolling transport TTL config (`Y-7`, 7 or 14 days configurable; NULL uses server default 7d).
ALTER TABLE chat.conversations
    ADD COLUMN IF NOT EXISTS channel_retention_days SMALLINT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conname = 'conversations_channel_retention_days_check'
           AND conrelid = 'chat.conversations'::regclass
    ) THEN
        ALTER TABLE chat.conversations
            ADD CONSTRAINT conversations_channel_retention_days_check CHECK (
                channel_retention_days IS NULL
                OR (kind = 'channel' AND channel_retention_days IN (7, 14))
            ) NOT VALID;
    END IF;
END
$$;

-- Permit updating `channel_retention_days` (still gated by `conversations_channel_retention_days_check`
-- to `NULL` or `kind = 'channel' AND IN (7, 14)`) alongside all previously mutable head columns.
DROP TRIGGER IF EXISTS conversations_identity_immutable ON chat.conversations;
CREATE TRIGGER conversations_identity_immutable
BEFORE UPDATE OR DELETE ON chat.conversations
FOR EACH ROW EXECUTE FUNCTION chat.enforce_immutable_identity(
    'lifecycle', 'current_generation', 'current_state_version', 'next_entry_seq',
    'close_transition_id', 'close_generation', 'close_state_version', 'close_seq',
    'closed_at', 'historical_bootstrap_last_seq', 'historical_bootstrap_birth_xid',
    'protocol_version', 'is_remote', 'sequencer_ds', 'sequencer_term',
    'channel_retention_days'
);

-- 6. Channel-scoped S2S transport broadcast marker (`D1`, §6.6 #8): allows a remote home DS
--    to accept a single compact broadcast relay per remote home without writing O(L)
--    `chat.group_transport_entry_recipients` rows.
ALTER TABLE chat.direct_request_transport_entries
    ADD COLUMN IF NOT EXISTS channel_broadcast BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS direct_request_transport_entries_channel_broadcast_idx
    ON chat.direct_request_transport_entries (conversation_id, seq)
    WHERE channel_broadcast;

-- 7. Update deferred interval / terminal proof validators so `channel` conversations do not
--    require per-recipient `chat.entry_recipients` rows, while `direct` and `group` keep
--    their exact existing checks byte-for-byte.
CREATE OR REPLACE FUNCTION chat.assert_application_interval_provenance(target_interval UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    interval_row chat.application_intervals%ROWTYPE;
    conv_kind TEXT;
BEGIN
    SELECT * INTO interval_row
      FROM chat.application_intervals
     WHERE membership_interval_id = target_interval;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT kind INTO conv_kind
      FROM chat.conversations
     WHERE conversation_id = interval_row.conversation_id
     FOR UPDATE;

    IF NOT EXISTS (
        SELECT 1
          FROM chat.transitions transition
          JOIN chat.entries entry
            ON entry.conversation_id = transition.conversation_id
           AND entry.seq = transition.entry_seq
           AND entry.transition_id = transition.transition_id
          JOIN chat.generation_states state
            ON state.conversation_id = interval_row.conversation_id
           AND state.generation = interval_row.generation
           AND state.state_version = interval_row.opening_state_version
           AND state.group_id = interval_row.opening_group_id
           AND state.epoch = interval_row.opening_epoch
           AND state.group_context_hash = interval_row.opening_group_context_hash
           AND state.confirmation_tag = interval_row.opening_confirmation_tag
           AND state.producing_transition_id = interval_row.opening_transition_id
         WHERE transition.transition_id = interval_row.opening_transition_id
           AND transition.conversation_id = interval_row.conversation_id
           AND transition.entry_seq = interval_row.start_seq
           AND entry.outer_entry_fingerprint = interval_row.opening_outer_entry_fingerprint
           AND (
                (interval_row.opening_kind = 'creation'
                 AND transition.kind = 'creation'
                 AND state.state_kind = 'creation')
                OR
                (interval_row.opening_kind = 'add'
                 AND transition.kind = 'leafRecovery'
                 AND state.state_kind = 'commit')
                OR
                (interval_row.opening_kind = 'reset'
                 AND transition.kind = 'resetActivation'
                 AND state.state_kind = 'resetSuccessor')
                OR (interval_row.opening_kind = 'directRequest'
                    AND transition.kind = 'directRequestPublication'
                    AND state.state_kind = 'directRequestPublication'
                    AND chat.direct_request_leaf_has_provenance(interval_row.opening_leaf_period_id))
           )
    ) THEN
        RAISE EXCEPTION 'application interval provenance mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF interval_row.terminal_seq IS NOT NULL AND NOT EXISTS (
        SELECT 1
          FROM chat.transitions transition
          JOIN chat.entries entry
            ON entry.conversation_id = transition.conversation_id
           AND entry.seq = transition.entry_seq
           AND entry.transition_id = transition.transition_id
         WHERE transition.transition_id = interval_row.closing_transition_id
           AND transition.conversation_id = interval_row.conversation_id
           AND transition.entry_seq = interval_row.terminal_seq
           AND entry.outer_entry_fingerprint = interval_row.closing_outer_entry_fingerprint
           AND (
                (interval_row.closing_kind = 'remove'
                 AND transition.kind IN ('commit', 'leaveCommit'))
                OR
                (interval_row.closing_kind = 'replace'
                 AND transition.kind = 'leafRecovery')
                OR
                (interval_row.closing_kind = 'reset'
                 AND transition.kind = 'resetActivation')
                OR (interval_row.closing_kind = 'directRequest'
                    AND transition.kind = 'directRequestPublication')
                OR
                (interval_row.closing_kind = 'terminal'
                 AND transition.kind = 'closeConversation')
           )
    ) THEN
        RAISE EXCEPTION 'application interval provenance mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF conv_kind IS DISTINCT FROM 'channel'
       AND interval_row.closing_kind IN ('remove', 'replace', 'reset', 'directRequest')
       AND NOT EXISTS (
        SELECT 1
          FROM chat.entry_recipients recipient
         WHERE recipient.conversation_id = interval_row.conversation_id
           AND recipient.seq = interval_row.terminal_seq
           AND recipient.user_did = interval_row.recipient_did
           AND recipient.device_id = interval_row.recipient_device_id
           AND recipient.entitlement_kind = 'intervalClose'
    ) THEN
        RAISE EXCEPTION 'interval close recipient routing missing'
            USING ERRCODE = '23514';
    END IF;

    IF interval_row.closing_kind = 'terminal' AND NOT EXISTS (
        SELECT 1
          FROM chat.application_schedule_terminal_proofs proof
         WHERE proof.conversation_id = interval_row.conversation_id
           AND proof.recipient_did = interval_row.recipient_did
           AND proof.recipient_device_id = interval_row.recipient_device_id
           AND proof.terminal_seq = interval_row.terminal_seq
           AND proof.transition_id = interval_row.closing_transition_id
           AND proof.outer_entry_fingerprint = interval_row.closing_outer_entry_fingerprint
           AND (
                conv_kind = 'channel'
                OR EXISTS (
                    SELECT 1
                      FROM chat.entry_recipients recipient
                     WHERE recipient.conversation_id = proof.conversation_id
                       AND recipient.seq = proof.terminal_seq
                       AND recipient.user_did = proof.recipient_did
                       AND recipient.device_id = proof.recipient_device_id
                       AND recipient.entitlement_kind = 'scheduleTerminal'
                )
           )
    ) THEN
        RAISE EXCEPTION 'terminal proof provenance mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_application_terminal_proof(
    target_conversation UUID,
    target_did TEXT,
    target_device UUID
)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    conv_kind TEXT;
BEGIN
    SELECT kind INTO conv_kind
      FROM chat.conversations
     WHERE conversation_id = target_conversation
     FOR UPDATE;

    IF NOT EXISTS (
        SELECT 1
          FROM chat.application_schedule_terminal_proofs proof
          JOIN chat.transitions transition
            ON transition.transition_id = proof.transition_id
           AND transition.conversation_id = proof.conversation_id
           AND transition.entry_seq = proof.terminal_seq
           AND transition.kind = 'closeConversation'
         WHERE proof.conversation_id = target_conversation
           AND proof.recipient_did = target_did
           AND proof.recipient_device_id = target_device
           AND (
                conv_kind = 'channel'
                OR EXISTS (
                    SELECT 1
                      FROM chat.entry_recipients recipient
                     WHERE recipient.conversation_id = proof.conversation_id
                       AND recipient.seq = proof.terminal_seq
                       AND recipient.user_did = proof.recipient_did
                       AND recipient.device_id = proof.recipient_device_id
                       AND recipient.entitlement_kind = 'scheduleTerminal'
                )
           )
           AND EXISTS (
                SELECT 1
                  FROM (
                    SELECT interval.*
                      FROM chat.application_intervals interval
                     WHERE interval.conversation_id = proof.conversation_id
                       AND interval.recipient_did = proof.recipient_did
                       AND interval.recipient_device_id = proof.recipient_device_id
                       AND interval.start_seq < proof.terminal_seq
                     ORDER BY interval.start_seq DESC
                     LIMIT 1
                  ) latest
                 WHERE (
                    latest.closing_kind = 'terminal'
                    AND latest.terminal_seq = proof.terminal_seq
                    AND latest.closing_transition_id = proof.transition_id
                    AND latest.closing_outer_entry_fingerprint = proof.outer_entry_fingerprint
                 ) OR (
                    latest.closing_kind IN ('remove', 'reset', 'directRequest')
                    AND latest.terminal_seq < proof.terminal_seq
                 )
           )
           AND NOT EXISTS (
                SELECT 1
                  FROM chat.application_intervals later
                 WHERE later.conversation_id = proof.conversation_id
                   AND later.recipient_did = proof.recipient_did
                   AND later.recipient_device_id = proof.recipient_device_id
                   AND later.start_seq >= proof.terminal_seq
           )
    ) THEN
        RAISE EXCEPTION 'terminal proof provenance mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_conversation_terminal_schedules(target_conversation UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    conversation_row chat.conversations%ROWTYPE;
    schedule_count BIGINT;
    proof_count BIGINT;
BEGIN
    SELECT * INTO conversation_row
      FROM chat.conversations
     WHERE conversation_id = target_conversation
     FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT count(*) INTO schedule_count FROM (
        SELECT DISTINCT recipient_did, recipient_device_id
          FROM chat.application_intervals
         WHERE conversation_id = target_conversation
    ) schedules;
    SELECT count(*) INTO proof_count
      FROM chat.application_schedule_terminal_proofs
     WHERE conversation_id = target_conversation;

    IF conversation_row.lifecycle = 'active' THEN
        IF proof_count <> 0 THEN
            RAISE EXCEPTION 'active conversation has terminal schedule proof'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    IF conversation_row.close_transition_id IS NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM chat.direct_request_lifecycle l
             WHERE l.conversation_id = target_conversation
               AND l.consent = 'expired'
        ) OR proof_count <> 0 THEN
            RAISE EXCEPTION 'expired direct request terminal schedule state invalid'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    IF schedule_count <> proof_count OR EXISTS (
        SELECT 1
          FROM (
            SELECT DISTINCT recipient_did, recipient_device_id
              FROM chat.application_intervals
             WHERE conversation_id = target_conversation
          ) schedule
          LEFT JOIN chat.application_schedule_terminal_proofs proof
            ON proof.conversation_id = target_conversation
           AND proof.recipient_did = schedule.recipient_did
           AND proof.recipient_device_id = schedule.recipient_device_id
         WHERE proof.conversation_id IS NULL
    ) OR EXISTS (
        SELECT 1
          FROM chat.application_schedule_terminal_proofs proof
         WHERE proof.conversation_id = target_conversation
           AND (
                proof.terminal_seq <> conversation_row.close_seq
                OR proof.transition_id <> conversation_row.close_transition_id
                OR proof.received_at <> conversation_row.closed_at
                OR NOT EXISTS (
                    SELECT 1
                      FROM chat.application_intervals interval
                     WHERE interval.conversation_id = proof.conversation_id
                       AND interval.recipient_did = proof.recipient_did
                       AND interval.recipient_device_id = proof.recipient_device_id
                       AND interval.start_seq < proof.terminal_seq
                )
                OR (
                    conversation_row.kind IS DISTINCT FROM 'channel'
                    AND NOT EXISTS (
                        SELECT 1
                          FROM chat.entry_recipients recipient
                         WHERE recipient.conversation_id = proof.conversation_id
                           AND recipient.seq = proof.terminal_seq
                           AND recipient.user_did = proof.recipient_did
                           AND recipient.device_id = proof.recipient_device_id
                           AND recipient.entitlement_kind = 'scheduleTerminal'
                    )
                )
                OR EXISTS (
                    SELECT 1
                      FROM chat.application_intervals later
                     WHERE later.conversation_id = proof.conversation_id
                       AND later.recipient_did = proof.recipient_did
                       AND later.recipient_device_id = proof.recipient_device_id
                       AND later.start_seq >= proof.terminal_seq
                )
           )
    ) THEN
        RAISE EXCEPTION 'terminal conversation schedule proof set mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

-- 8. Extend `O7` close operational wipe to atomically purge `chat.channel_events`,
--    `chat.channel_device_cursors`, and `chat.channel_push_subscriptions` while preserving
--    retained close tombstone evidence (`chat.conversation_close_terminal_entries` +
--    `chat.channel_close_memberships`).
CREATE OR REPLACE FUNCTION chat.wipe_closed_conversation_operational_rows(target_conversation UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    conv_lifecycle TEXT;
    req_ids UUID[];
    lease_ids UUID[];
    request_packages BYTEA[];
    join_req_packages BYTEA[];
    gross_retained BIGINT := 0;
BEGIN
    SELECT lifecycle INTO conv_lifecycle
      FROM chat.conversations
     WHERE conversation_id = target_conversation
     FOR UPDATE;
    IF NOT FOUND THEN
        IF NOT EXISTS (
            SELECT 1 FROM chat.conversation_close_terminal_entries terminal
            JOIN chat.events event USING (event_position)
             WHERE event.event_kind = 'conversationClosed'
               AND convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId'
                   = target_conversation::text
        ) THEN
            RETURN FALSE;
        END IF;
    ELSIF conv_lifecycle = 'active' THEN
        RAISE EXCEPTION 'cannot wipe operational rows of active conversation %', target_conversation
            USING ERRCODE = '23514';
    END IF;

    PERFORM chat.open_conversation_wipe_scope();

    SELECT array_agg(request_id) INTO req_ids
      FROM (
          SELECT request_id FROM chat.direct_request_publications
           WHERE conversation_id = target_conversation
          UNION
          SELECT request_id FROM chat.direct_request_transport_inbox
           WHERE conversation_id = target_conversation
      ) requests;

    -- Defense in depth: release any KeyPackages still reserved by pending join requests
    -- before wiping `chat.chat_join_requests` and `chat.chat_invite_links`.
    SELECT array_agg(key_package_ref) INTO join_req_packages
      FROM chat.chat_join_requests
     WHERE conversation_id = target_conversation
       AND status = 'pending'
       AND key_package_reserved;

    DELETE FROM chat.chat_join_requests WHERE conversation_id = target_conversation;
    IF join_req_packages IS NOT NULL THEN
        UPDATE chat.key_packages
           SET status = CASE WHEN not_after <= clock_timestamp() THEN 'expired' ELSE 'available' END,
               terminal_at = CASE WHEN not_after <= clock_timestamp() THEN not_after ELSE NULL END
         WHERE key_package_ref = ANY(join_req_packages)
           AND status = 'reserved';
    END IF;
    DELETE FROM chat.chat_invite_links WHERE conversation_id = target_conversation;

    -- O7 atomic wipe of channel operational event/cursor/push rows (`§6.6 #5`).
    DELETE FROM chat.channel_events WHERE conversation_id = target_conversation;
    DELETE FROM chat.channel_device_cursors WHERE conversation_id = target_conversation;
    DELETE FROM chat.channel_push_subscriptions WHERE conversation_id = target_conversation;

    DELETE FROM chat.device_entry_acks WHERE conversation_id = target_conversation;
    DELETE FROM chat.conversation_space_writers
     WHERE space_uri IN (
         SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.conversation_space_syncers
     WHERE space_uri IN (
         SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.space_credential_jtis
     WHERE space_uri IN (
         SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.conversation_spaces WHERE conversation_id = target_conversation;

    DELETE FROM chat.inventory_welcome_items
     WHERE transport_inbox_delivery_id IN (
         SELECT delivery_id FROM chat.direct_request_transport_inbox
          WHERE conversation_id = target_conversation
     )
        OR direct_request_id = ANY(COALESCE(req_ids, ARRAY[]::UUID[]));
    DELETE FROM chat.direct_request_transport_entries WHERE conversation_id = target_conversation;
    DELETE FROM chat.direct_request_transport_inbox WHERE conversation_id = target_conversation;

    DELETE FROM public.federation_outbox WHERE conversation_id = target_conversation::text;
    -- Keep minimal, still-undelivered lifecycle notices until their home
    -- acknowledges them. Drop old admin request notices and other queued work.
    DELETE FROM public.outbound_queue
     WHERE convo_id = target_conversation::text
       AND NOT (
           method = 'blue.catbird.mlsDS.deliverJoinRequestEvent'
           AND status IN ('pending', 'in_flight')
           AND id ~ '^invite-event-[0-9a-f-]{36}-(approved|rejected|withdrawn|linkRevoked)-[0-9a-f]{64}$'
       );
    DELETE FROM public.federation_sync_state WHERE convo_id = target_conversation::text;
    DELETE FROM chat.federation_delivery_receipts WHERE conversation_id = target_conversation;
    DELETE FROM chat.inventory_conversation_items WHERE conversation_id = target_conversation;
    DELETE FROM chat.inventory_welcome_items
     WHERE welcome_id IN (
         SELECT welcome_id FROM chat.welcome_bundles WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.inventory_recovery_items
     WHERE leaf_recovery_request_id IN (
         SELECT recovery_request_id FROM chat.leaf_recovery_requests WHERE conversation_id = target_conversation
     )
        OR recovery_work_id IN (
         SELECT recovery_work_id FROM chat.recovery_work_items WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.recovery_work_items WHERE conversation_id = target_conversation;
    DELETE FROM chat.welcome_dispositions
     WHERE welcome_id IN (
         SELECT welcome_id FROM chat.welcome_bundles WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.welcome_deliveries
     WHERE welcome_id IN (
         SELECT welcome_id FROM chat.welcome_bundles WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.welcome_bundles WHERE conversation_id = target_conversation;
    DELETE FROM chat.leaf_recovery_requests WHERE conversation_id = target_conversation;
    DELETE FROM chat.key_package_reservations WHERE conversation_id = target_conversation;
    DELETE FROM chat.leave_requests WHERE conversation_id = target_conversation;
    DELETE FROM chat.reset_requests WHERE conversation_id = target_conversation;
    DELETE FROM chat.application_schedule_terminal_proofs WHERE conversation_id = target_conversation;
    DELETE FROM chat.application_intervals WHERE conversation_id = target_conversation;
    DELETE FROM chat.entry_recipients WHERE conversation_id = target_conversation;
    DELETE FROM chat.message_sends WHERE conversation_id = target_conversation;
    DELETE FROM chat.metadata_snapshots WHERE conversation_id = target_conversation;
    DELETE FROM chat.member_devices WHERE conversation_id = target_conversation;
    DELETE FROM chat.participants WHERE conversation_id = target_conversation;

    IF req_ids IS NOT NULL THEN
        -- Whole charges: their releases are deleted with them below.
        SELECT COALESCE(sum(charge.charged_bytes), 0)
          INTO gross_retained
          FROM chat.direct_request_retained_charges charge
         WHERE charge.request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_push_event_recipients WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_push_events WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_welcome_outcomes WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_welcome_slots WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_decision_slots WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_expiry_receipts WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_acceptance_claims WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_retained_releases WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_retained_charges WHERE request_id = ANY(req_ids);
        IF gross_retained > 0 THEN
            UPDATE chat.direct_request_budget
               SET retained_bytes = retained_bytes - gross_retained
             WHERE singleton;
        END IF;
        DELETE FROM chat.direct_request_pending_releases WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_lifecycle_reserves WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_lifecycle WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_reserved_remote_packages WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_reservation_intents WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_outbound_routes WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_device_deliveries WHERE request_id = ANY(req_ids);
        DELETE FROM chat.direct_request_selected_devices WHERE request_id = ANY(req_ids);

        SELECT array_agg(lease_id) INTO lease_ids
          FROM chat.direct_request_remote_leases
         WHERE request_id = ANY(req_ids);
        SELECT array_agg(key_package_ref) INTO request_packages
          FROM chat.key_packages
         WHERE terminal_remote_lease_id = ANY(COALESCE(lease_ids, ARRAY[]::UUID[]))
            OR terminal_transition_id = ANY(req_ids);
        IF request_packages IS NOT NULL THEN
            -- A package can have earlier expired preparations or released
            -- remote leases. They cannot keep a spent package's operational
            -- bytes alive after its consuming conversation closes.
            DELETE FROM chat.direct_request_selected_devices WHERE key_package_ref = ANY(request_packages);
            DELETE FROM chat.direct_request_grants WHERE key_package_ref = ANY(request_packages);
            DELETE FROM chat.direct_request_retired_packages WHERE key_package_ref = ANY(request_packages);
        END IF;
        DELETE FROM chat.direct_request_remote_leases
         WHERE request_id = ANY(req_ids)
            OR key_package_ref = ANY(COALESCE(request_packages, ARRAY[]::BYTEA[]));
        IF request_packages IS NOT NULL THEN
            DELETE FROM chat.key_packages WHERE key_package_ref = ANY(request_packages);
        END IF;
        DELETE FROM chat.direct_request_publications WHERE request_id = ANY(req_ids);
    END IF;

    DELETE FROM chat.key_packages
     WHERE terminal_transition_id IN (
         SELECT transition_id FROM chat.transitions WHERE conversation_id = target_conversation
     );
    DELETE FROM chat.entries WHERE conversation_id = target_conversation;
    DELETE FROM chat.transitions WHERE conversation_id = target_conversation;
    DELETE FROM chat.generation_states WHERE conversation_id = target_conversation;
    DELETE FROM chat.generations WHERE conversation_id = target_conversation;
    DELETE FROM chat.conversations WHERE conversation_id = target_conversation;

    RETURN TRUE;
END;
$$;
