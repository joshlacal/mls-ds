-- 20261224000001_restore_historical_bootstrap_invitation_quota.sql
-- Restores the historical-import exemption in chat.enforce_invitation_quota().
--
-- 20260828000001 exempted pending invitations inside a sealed historical prefix of a remote
-- conversation. 20261202000001 replaced the function to keep invite-link joiners out of the
-- inviter's 24-hour budget, but started from the older body and dropped that exemption, so
-- importing a conversation could fail with 'invitation limit reached'.
--
-- This version keeps both rules. The limits for live invitations are unchanged. Only the
-- importing transaction can seal a prefix (chat.enforce_historical_bootstrap_cutoff), so an
-- ordinary invitation cannot qualify for the exemption.

CREATE OR REPLACE FUNCTION chat.enforce_invitation_quota()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    pair_live_count BIGINT;
    inviter_recent_count BIGINT;
    recipient_live_count BIGINT;
    convo_remote BOOLEAN;
    convo_cutoff BIGINT;
    provenance_seq BIGINT;
    provenance_kind TEXT;
BEGIN
    IF NOT (NEW.current_membership AND NEW.status = 'pending') THEN
        RETURN NEW;
    END IF;

    -- Historical remote-prefix bootstrap operates on an already-authenticated remote
    -- sequencer prefix with an immutable historical bootstrap cutoff. Pending
    -- invitations originating from historical creation or policy transitions at or
    -- below the cutoff are exempt from live quota enforcement.
    SELECT c.is_remote, c.historical_bootstrap_last_seq, provenance.seq, provenance.entry_kind
      INTO convo_remote, convo_cutoff, provenance_seq, provenance_kind
      FROM chat.conversations AS c
      JOIN chat.entries AS provenance
        ON provenance.conversation_id = c.conversation_id
       AND provenance.entry_id = NEW.invitation_entry_id
       AND provenance.transition_id = NEW.invitation_transition_id
     WHERE c.conversation_id = NEW.conversation_id;
    IF convo_remote
       AND convo_cutoff IS NOT NULL
       AND provenance_kind IN ('blue.catbird.chat.defs#creationEntry', 'blue.catbird.chat.defs#policyEntry')
       AND provenance_seq <= convo_cutoff THEN
        RETURN NEW;
    END IF;

    PERFORM 1 FROM chat.principals
     WHERE user_did IN (NEW.created_by_did, NEW.user_did)
     ORDER BY user_did
     FOR UPDATE;

    SELECT count(*) INTO pair_live_count
      FROM chat.participants
     WHERE created_by_did = NEW.created_by_did
       AND user_did = NEW.user_did
       AND current_membership
       AND status = 'pending';
    IF pair_live_count > 5 THEN
        RAISE EXCEPTION 'invitation limit reached: at most 5 live pending invitations per (inviter, recipient) pair'
            USING ERRCODE = '23514';
    END IF;

    SELECT count(*) INTO inviter_recent_count
      FROM chat.participants p
      JOIN chat.transitions t
        ON t.transition_id = p.invitation_transition_id
     WHERE p.created_by_did = NEW.created_by_did
       AND p.invitation_transition_id IS NOT NULL
       AND t.kind IN ('creation', 'policy')
       AND p.created_at >= now() - INTERVAL '24 hours';
    IF inviter_recent_count > 100 THEN
        RAISE EXCEPTION 'invitation limit reached: at most 100 newly created pending invitations per inviter per rolling 24h'
            USING ERRCODE = '23514';
    END IF;

    SELECT count(*) INTO recipient_live_count
      FROM chat.participants
     WHERE user_did = NEW.user_did
       AND current_membership
       AND status = 'pending';
    IF recipient_live_count > 100 THEN
        RAISE EXCEPTION 'invitation limit reached: at most 100 live pending invitations per recipient'
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END
$$;
