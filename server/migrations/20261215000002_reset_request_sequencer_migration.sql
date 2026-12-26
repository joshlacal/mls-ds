-- 20261215000002_reset_request_sequencer_migration.sql
-- Workstream C P2-5a server sequencer migration support:
-- 1. Persist optional `new_sequencer_did` on `chat.reset_requests` (bare DID,
--    immutable via the existing `reset_requests_identity_immutable` trigger) so
--    admin-signed `generation + 1` sequencer takeovers bind request and
--    activation targets durably across restarts and replays.
-- 2. Permit `historical_bootstrap_last_seq` to remain sealed after a formerly
--    remote bootstrapped mirror takes over local sequencing (`sequencer_term >= 1`)
--    in both `conversations_historical_bootstrap_last_seq_check` and
--    `chat.assert_message_send_mapping`.

-- =============================================================================
-- 1. Optional `new_sequencer_did` on `chat.reset_requests`
-- =============================================================================

ALTER TABLE chat.reset_requests
    ADD COLUMN IF NOT EXISTS new_sequencer_did TEXT;

ALTER TABLE chat.reset_requests
    DROP CONSTRAINT IF EXISTS reset_requests_new_sequencer_did_check;

ALTER TABLE chat.reset_requests
    ADD CONSTRAINT reset_requests_new_sequencer_did_check CHECK (
        new_sequencer_did IS NULL OR chat.is_bare_did(new_sequencer_did)
    );

-- =============================================================================
-- 2. Preserve historical bootstrap cutoff across local sequencer takeover
-- =============================================================================

ALTER TABLE chat.conversations
    DROP CONSTRAINT IF EXISTS conversations_historical_bootstrap_last_seq_check;

ALTER TABLE chat.conversations
    ADD CONSTRAINT conversations_historical_bootstrap_last_seq_check CHECK (
        historical_bootstrap_last_seq IS NULL
        OR (
            (is_remote OR sequencer_term >= 1)
            AND chat.is_safe_integer(historical_bootstrap_last_seq)
            AND historical_bootstrap_last_seq >= 1
        )
    );

CREATE OR REPLACE FUNCTION chat.assert_message_send_mapping(
    target_conversation UUID,
    target_message UUID
)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    remote BOOLEAN;
    convo_term BIGINT;
    cutoff BIGINT;
    entry_seq BIGINT;
    entry_state_version_null BOOLEAN;
    send_row chat.message_sends%ROWTYPE;
    send_found BOOLEAN;
    entry_count BIGINT;
BEGIN
    SELECT is_remote, sequencer_term, historical_bootstrap_last_seq
      INTO remote, convo_term, cutoff
      FROM chat.conversations
     WHERE conversation_id = target_conversation
     FOR UPDATE;

    SELECT * INTO send_row
      FROM chat.message_sends
     WHERE conversation_id = target_conversation
       AND message_id = target_message;
    send_found := FOUND;

    SELECT count(*), min(seq), bool_and(state_version IS NULL)
      INTO entry_count, entry_seq, entry_state_version_null
      FROM chat.entries
     WHERE conversation_id = target_conversation
       AND message_id = target_message;

    IF (remote OR convo_term >= 1)
       AND cutoff IS NOT NULL
       AND entry_count = 1
       AND entry_seq <= cutoff
       AND entry_state_version_null THEN
        IF send_found THEN
            RAISE EXCEPTION 'historical bootstrap application entry must have zero message_sends'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    IF NOT send_found THEN
        IF entry_count <> 0 THEN
            RAISE EXCEPTION 'application message mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    IF send_row.status = 'accepted' THEN
        IF entry_count <> 1 OR NOT EXISTS (
            SELECT 1 FROM chat.entries
             WHERE conversation_id = target_conversation
               AND seq = send_row.accepted_entry_seq
               AND message_id = target_message
               AND entry_kind = 'blue.catbird.chat.defs#applicationEntry'
               AND signed_request_bytes IS NOT DISTINCT FROM send_row.signed_request_bytes
               AND (payload_pruned_at IS NULL) = (send_row.payload_pruned_at IS NULL)
               AND request_digest = send_row.request_digest
               AND signature = send_row.signature
               AND received_at = send_row.received_at
        ) THEN
            RAISE EXCEPTION 'application message mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF entry_count <> 0 THEN
        RAISE EXCEPTION 'application message mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;
