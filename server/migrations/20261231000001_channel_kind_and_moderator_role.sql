-- Phase 1 Atmosphere Groups MLS Channels:
-- 1. Extend `chat.conversations.kind` domain to `('direct', 'group', 'channel')`.
-- 2. Extend `chat.participants.role` and `chat.transitions.actor_role` to include
--    `'moderator'` (enforced strictly on `kind = 'channel'` conversations).
-- 3. Allow `'moderator'` actors on `'channel'` conversations to commit `'policy'`
--    removals and `'inviteLinkCreate'` / `'inviteLinkRevoke'` link rotations, while
--    keeping `'creation'`, `'metadata'`, `'resetActivation'`, `'closeConversation'`,
--    `'joinRequestApprove'`, policy additions, and role changes admin-only.
-- 4. Raise `chat.chat_invite_links.max_uses` upper bound from 100 to 2000 (matching
--    Wave 0 lexicon; application layer continues enforcing `<= 100` for `'group'`).
-- 5. Update core lifecycle, roster, participant provenance, and G7 inventory triggers
--    for `'channel'` and `'moderator'`.

SET LOCAL lock_timeout = '5s';

ALTER TABLE chat.conversations
    DROP CONSTRAINT conversations_kind_check,
    ADD CONSTRAINT conversations_kind_check CHECK (kind IN ('direct', 'group', 'channel')) NOT VALID,
    DROP CONSTRAINT conversations_kind_shape_check,
    ADD CONSTRAINT conversations_kind_shape_check CHECK (
        (kind = 'direct' AND direct_did_low IS NOT NULL AND direct_did_high IS NOT NULL
            AND direct_did_low COLLATE "C" < direct_did_high COLLATE "C")
        OR (kind IN ('group', 'channel') AND direct_did_low IS NULL AND direct_did_high IS NULL)
    ) NOT VALID;

ALTER TABLE chat.participants
    DROP CONSTRAINT participants_role_check,
    ADD CONSTRAINT participants_role_check CHECK (role IN ('member', 'moderator', 'admin')) NOT VALID;

ALTER TABLE chat.transitions
    DROP CONSTRAINT transitions_actor_authority_check,
    ADD CONSTRAINT transitions_actor_authority_check CHECK (
        actor_role IN ('member', 'moderator', 'admin') AND actor_device_status = 'active'
        AND (kind NOT IN (
                'creation', 'policy', 'metadata', 'resetActivation', 'closeConversation',
                'directRequestPublication', 'directRequestAcceptance',
                'inviteLinkCreate', 'inviteLinkRevoke', 'joinRequestApprove'
            )
            OR actor_role = 'admin'
            OR (kind IN ('policy', 'inviteLinkCreate', 'inviteLinkRevoke')
                AND actor_role = 'moderator'))
    ) NOT VALID;

ALTER TABLE chat.chat_invite_links
    DROP CONSTRAINT chat_invite_links_uses_check,
    ADD CONSTRAINT chat_invite_links_uses_check CHECK (
        (max_uses IS NULL OR max_uses BETWEEN 1 AND 2000)
        AND use_count >= 0
        AND (max_uses IS NULL OR use_count <= max_uses)
    ) NOT VALID;

CREATE OR REPLACE FUNCTION chat.enforce_channel_moderator_transition_authority()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    conversation_kind TEXT;
BEGIN
    IF NEW.actor_role = 'moderator' THEN
        SELECT kind INTO conversation_kind
          FROM chat.conversations
         WHERE conversation_id = NEW.conversation_id;
        IF conversation_kind IS DISTINCT FROM 'channel' THEN
            RAISE EXCEPTION 'moderator actor_role is only valid on channel conversations'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS enforce_channel_moderator_transition_authority ON chat.transitions;
CREATE TRIGGER enforce_channel_moderator_transition_authority
    BEFORE INSERT OR UPDATE ON chat.transitions
    FOR EACH ROW
    EXECUTE FUNCTION chat.enforce_channel_moderator_transition_authority();

CREATE OR REPLACE FUNCTION chat.enforce_core_lifecycle_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    conversation_kind TEXT;
BEGIN
    IF TG_TABLE_NAME = 'devices' THEN
        IF OLD.status = 'revoked' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'revoked device is terminal' USING ERRCODE = '23514';
        END IF;
        IF NEW.auth_generation < OLD.auth_generation
           OR NEW.auth_generation > OLD.auth_generation + 1
           OR (OLD.dpop_jkt IS NOT NULL AND NEW.dpop_jkt IS NOT NULL
               AND ((NEW.dpop_jkt IS DISTINCT FROM OLD.dpop_jkt)
                    <> (NEW.auth_generation = OLD.auth_generation + 1)))
           OR NEW.updated_at < OLD.updated_at
           OR (OLD.status = 'active' AND NEW.status NOT IN ('active','revoked')) THEN
            RAISE EXCEPTION 'invalid device lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'device_keys' THEN
        IF OLD.revoked_at IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'revoked device key is terminal' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'key_packages' THEN
        IF OLD.status IN ('consumed','expired','revoked') AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'terminal KeyPackage cannot be rewritten' USING ERRCODE = '23514';
        END IF;
        IF (OLD.status = 'available' AND NEW.status NOT IN ('available','reserved','expired','revoked'))
           OR (OLD.status = 'reserved' AND NEW.status NOT IN ('reserved','available','consumed','expired','revoked'))
           OR NEW.terminal_at < OLD.terminal_at THEN
            RAISE EXCEPTION 'invalid KeyPackage lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'conversations' THEN
        IF OLD.lifecycle = 'superseded' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'superseded conversation is terminal' USING ERRCODE = '23514';
        END IF;
        IF NEW.current_generation < OLD.current_generation
           OR (NEW.current_generation = OLD.current_generation
               AND NEW.current_state_version < OLD.current_state_version)
           OR NEW.next_entry_seq < OLD.next_entry_seq
           OR (OLD.lifecycle = 'active' AND NEW.lifecycle NOT IN ('active','superseded')) THEN
            RAISE EXCEPTION 'invalid conversation lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'generations' THEN
        IF OLD.lifecycle = 'superseded' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'superseded generation is terminal' USING ERRCODE = '23514';
        END IF;
        IF NEW.current_state_version < OLD.current_state_version
           OR (OLD.lifecycle = 'active' AND NEW.lifecycle NOT IN ('active','superseded')) THEN
            RAISE EXCEPTION 'invalid generation lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'participants' THEN
        SELECT kind INTO conversation_kind
          FROM chat.conversations
         WHERE conversation_id = NEW.conversation_id;
        IF NOT OLD.current_membership AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'closed participant period is terminal' USING ERRCODE = '23514';
        END IF;
        IF ((NEW.role IS DISTINCT FROM OLD.role) <> (
                NEW.role_transition_id IS DISTINCT FROM OLD.role_transition_id
                AND NEW.role_changed_at > OLD.role_changed_at
            ))
           OR ((NEW.role_transition_id IS DISTINCT FROM OLD.role_transition_id)
               <> (NEW.role_changed_at IS DISTINCT FROM OLD.role_changed_at))
           OR (NEW.role IS DISTINCT FROM OLD.role AND (
                conversation_kind NOT IN ('group', 'channel')
                OR (NEW.role = 'moderator' AND conversation_kind <> 'channel')
                OR OLD.status <> 'active' OR NEW.status <> 'active'
                OR NOT OLD.current_membership OR NOT NEW.current_membership
           ))
           OR (OLD.status = 'active' AND NEW.status <> 'active')
           OR (OLD.status = 'pending' AND NEW.status NOT IN ('pending','active'))
           OR (NOT OLD.current_membership AND NEW.current_membership)
           OR (OLD.acceptance_transition_id IS NOT NULL
               AND (NEW.acceptance_transition_id, NEW.acceptance_entry_id, NEW.accepted_at)
                   IS DISTINCT FROM
                   (OLD.acceptance_transition_id, OLD.acceptance_entry_id, OLD.accepted_at))
           OR (OLD.removing_transition_id IS NOT NULL
               AND (NEW.removing_transition_id, NEW.removing_seq, NEW.removed_at)
                   IS DISTINCT FROM
                   (OLD.removing_transition_id, OLD.removing_seq, OLD.removed_at)) THEN
            RAISE EXCEPTION 'invalid participant lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'member_devices' THEN
        IF NOT OLD.active AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'closed leaf period is terminal' USING ERRCODE = '23514';
        END IF;
        IF (NOT OLD.active AND NEW.active)
           OR (OLD.removed_transition_id IS NOT NULL
               AND (NEW.removed_state_version, NEW.removed_transition_id,
                    NEW.removed_seq, NEW.removed_at)
                   IS DISTINCT FROM
                   (OLD.removed_state_version, OLD.removed_transition_id,
                    OLD.removed_seq, OLD.removed_at)) THEN
            RAISE EXCEPTION 'invalid leaf lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'key_package_reservations' THEN
        IF OLD.status <> 'active' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'terminal reservation cannot be rewritten' USING ERRCODE = '23514';
        END IF;
        IF OLD.status = 'active'
           AND NEW.status NOT IN ('active','consumed','expired','released') THEN
            RAISE EXCEPTION 'invalid reservation lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'reset_requests' THEN
        IF OLD.status <> 'pending' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'terminal reset request cannot be rewritten' USING ERRCODE = '23514';
        END IF;
        IF OLD.status = 'pending'
           AND NEW.status NOT IN ('pending','stale','consumed','expired','revoked') THEN
            RAISE EXCEPTION 'invalid reset request lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'leaf_recovery_requests' THEN
        IF OLD.status <> 'open' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'terminal recovery request cannot be rewritten' USING ERRCODE = '23514';
        END IF;
        IF OLD.status = 'open'
           AND NEW.status NOT IN ('open','fulfilled','cancelled','expired','superseded') THEN
            RAISE EXCEPTION 'invalid recovery request lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'leave_requests' THEN
        IF OLD.status <> 'pending' AND NEW IS DISTINCT FROM OLD THEN
            RAISE EXCEPTION 'terminal leave request cannot be rewritten' USING ERRCODE = '23514';
        END IF;
        IF OLD.status = 'pending'
           AND NEW.status NOT IN ('pending','fulfilled','cancelled','expired','stale') THEN
            RAISE EXCEPTION 'invalid leave request lifecycle transition' USING ERRCODE = '23514';
        END IF;
    ELSIF TG_TABLE_NAME = 'relationship_projection_revision_allocations' THEN
        IF OLD.consumed_projection_id IS NOT NULL
           OR OLD.consumed_at IS NOT NULL
           OR NEW.consumed_projection_id IS NULL
           OR NEW.consumed_at IS NULL
           OR NEW.consumed_at < OLD.allocated_at THEN
            RAISE EXCEPTION 'invalid relationship projection allocation lifecycle transition'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION chat.enforce_roster_invariants()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    target_conversation UUID;
    conversation_kind TEXT;
    conversation_lifecycle TEXT;
    direct_did_low TEXT;
    direct_did_high TEXT;
    current_count BIGINT;
    active_admin_count BIGINT;
    invalid_pending_count BIGINT;
    invalid_moderator_count BIGINT;
    pending_with_leaf_count BIGINT;
    invalid_direct_count BIGINT;
BEGIN
    IF TG_OP = 'DELETE' THEN target_conversation := OLD.conversation_id;
    ELSE target_conversation := NEW.conversation_id;
    END IF;
    PERFORM 1 FROM chat.conversations
     WHERE conversation_id = target_conversation
     FOR UPDATE;
    SELECT kind, lifecycle, c.direct_did_low, c.direct_did_high
      INTO conversation_kind, conversation_lifecycle, direct_did_low, direct_did_high
      FROM chat.conversations c WHERE c.conversation_id = target_conversation;
    SELECT count(*),
           count(*) FILTER (WHERE status = 'active' AND role = 'admin'),
           count(*) FILTER (WHERE status = 'pending' AND (
               (conversation_kind IN ('group', 'channel') AND role <> 'member')
               OR (conversation_kind = 'direct' AND role <> 'admin')
           )),
           count(*) FILTER (WHERE role = 'moderator' AND conversation_kind <> 'channel')
      INTO current_count, active_admin_count, invalid_pending_count, invalid_moderator_count
      FROM chat.participants
     WHERE conversation_id = target_conversation AND current_membership;
    SELECT count(*) INTO pending_with_leaf_count
      FROM chat.participants p
     WHERE p.conversation_id = target_conversation
       AND p.current_membership
       AND p.status = 'pending'
       AND EXISTS (
           SELECT 1 FROM chat.member_devices m
           WHERE m.participant_period_id = p.participant_period_id AND m.active
             AND NOT chat.is_authorized_pending_request_leaf(m.leaf_period_id)
       );
    SELECT count(*) INTO invalid_direct_count
      FROM chat.participants participant
     WHERE participant.conversation_id = target_conversation
       AND participant.current_membership
       AND conversation_kind = 'direct'
       AND (participant.user_did NOT IN (direct_did_low, direct_did_high)
            OR participant.role <> 'admin');
    IF conversation_lifecycle = 'active' THEN
        IF current_count < 1 OR current_count > 100 OR active_admin_count < 1
           OR invalid_pending_count <> 0 OR invalid_moderator_count <> 0
           OR pending_with_leaf_count <> 0
           OR (conversation_kind = 'direct'
               AND (current_count <> 2 OR invalid_direct_count <> 0)) THEN
            RAISE EXCEPTION 'logical roster invariant violated' USING ERRCODE = '23514';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION chat.assert_participant_provenance(target_participant UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    participant_row chat.participants%ROWTYPE;
    conversation_kind TEXT;
BEGIN
    SELECT * INTO participant_row
      FROM chat.participants
     WHERE participant_period_id = target_participant;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT kind INTO conversation_kind
      FROM chat.conversations
     WHERE conversation_id = participant_row.conversation_id
     FOR UPDATE;

    IF participant_row.invitation_transition_id IS NULL THEN
        IF NOT EXISTS (
            SELECT 1
              FROM chat.transitions transition
              JOIN chat.entries entry
                ON entry.conversation_id = transition.conversation_id
               AND entry.seq = transition.entry_seq
               AND entry.transition_id = transition.transition_id
             WHERE transition.conversation_id = participant_row.conversation_id
               AND transition.kind IN ('creation', 'directRequestPublication')
               AND transition.actor_did = participant_row.created_by_did
               AND transition.actor_device_id = participant_row.created_by_device_id
               AND entry.entry_kind = CASE transition.kind WHEN 'creation' THEN 'blue.catbird.chat.defs#creationEntry'
                    ELSE 'blue.catbird.chat.defs#directRequestEntry' END
               AND participant_row.user_did = participant_row.created_by_did
               AND participant_row.created_at = transition.accepted_at
               AND entry.received_at = transition.accepted_at
        ) THEN
            RAISE EXCEPTION 'participant provenance mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF NOT EXISTS (
            SELECT 1
              FROM chat.entries entry
              JOIN chat.transitions transition
                ON transition.transition_id = entry.transition_id
               AND transition.conversation_id = entry.conversation_id
               AND transition.entry_seq = entry.seq
             WHERE entry.entry_id = participant_row.invitation_entry_id
               AND entry.conversation_id = participant_row.conversation_id
               AND entry.transition_id = participant_row.invitation_transition_id
               AND transition.actor_did = participant_row.created_by_did
               AND transition.actor_device_id = participant_row.created_by_device_id
               AND participant_row.invited_at = transition.accepted_at
               AND entry.received_at = transition.accepted_at
               AND (
                    (entry.entry_kind = 'blue.catbird.chat.defs#creationEntry'
                     AND transition.kind = 'creation'
                     AND participant_row.created_at = transition.accepted_at)
                    OR (entry.entry_kind = 'blue.catbird.chat.defs#directRequestEntry'
                        AND transition.kind = 'directRequestPublication'
                        AND participant_row.created_at = transition.accepted_at
                        AND EXISTS (SELECT 1 FROM chat.direct_request_publications p WHERE p.request_id = transition.transition_id
                            AND p.recipient_did = participant_row.user_did))
                    OR (entry.entry_kind = 'blue.catbird.chat.defs#policyEntry'
                        AND transition.kind = 'policy'
                        AND transition.actor_role = 'admin'
                        AND transition.actor_device_status = 'active'
                        AND participant_row.created_at = transition.accepted_at)
                    OR (entry.entry_kind = 'blue.catbird.chat.defs#inviteLinkCreatedEntry'
                        AND transition.kind = 'inviteLinkCreate'
                        AND (transition.actor_role = 'admin'
                             OR (transition.actor_role = 'moderator' AND conversation_kind = 'channel'))
                        AND transition.actor_device_status = 'active'
                        AND participant_row.created_at >= transition.accepted_at
                        AND participant_row.accepted_at IS NOT NULL
                        AND participant_row.created_at = participant_row.accepted_at)
               )
        ) THEN
            RAISE EXCEPTION 'participant provenance mismatch'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF participant_row.acceptance_transition_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
          FROM chat.entries entry
          JOIN chat.transitions transition
            ON transition.transition_id = entry.transition_id
           AND transition.conversation_id = entry.conversation_id
           AND transition.entry_seq = entry.seq
         WHERE entry.entry_id = participant_row.acceptance_entry_id
           AND entry.conversation_id = participant_row.conversation_id
           AND entry.transition_id = participant_row.acceptance_transition_id
           AND participant_row.accepted_at = transition.accepted_at
           AND entry.received_at = transition.accepted_at
           AND (
                ((entry.entry_kind = 'blue.catbird.chat.defs#participantAcceptanceEntry'
                  AND transition.kind = 'acceptConversation')
                 OR (entry.entry_kind = 'blue.catbird.chat.defs#directRequestAcceptanceEntry'
                     AND transition.kind = 'directRequestAcceptance')
                 OR (entry.entry_kind = 'blue.catbird.chat.defs#inviteLinkRedemptionEntry'
                     AND transition.kind = 'inviteLinkRedeem'))
                AND transition.actor_did = participant_row.user_did
                OR (entry.entry_kind = 'blue.catbird.chat.defs#joinRequestApprovedEntry'
                    AND transition.kind = 'joinRequestApprove'
                    AND transition.actor_role = 'admin'
                    AND transition.actor_device_status = 'active'
                    AND EXISTS (
                        SELECT 1 FROM chat.chat_join_requests jr
                         WHERE jr.conversation_id = participant_row.conversation_id
                           AND jr.requester_did = participant_row.user_did
                           AND jr.status = 'approved'
                           AND jr.resolved_transition_id = transition.transition_id
                    ))
           )
    ) THEN
        RAISE EXCEPTION 'participant provenance mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF participant_row.removing_transition_id IS NOT NULL AND NOT EXISTS (
        SELECT 1
          FROM chat.entries entry
          JOIN chat.transitions transition
            ON transition.transition_id = entry.transition_id
           AND transition.conversation_id = entry.conversation_id
           AND transition.entry_seq = entry.seq
         WHERE entry.conversation_id = participant_row.conversation_id
           AND entry.seq = participant_row.removing_seq
           AND entry.transition_id = participant_row.removing_transition_id
           AND participant_row.removed_at = transition.accepted_at
           AND entry.received_at = transition.accepted_at
           AND (
                (transition.actor_did = participant_row.user_did
                 AND transition.kind = 'leavePolicy'
                 AND entry.entry_kind = 'blue.catbird.chat.defs#zeroLeafLeaveEntry')
                OR
                (transition.actor_did <> participant_row.user_did
                 AND transition.kind = 'leaveCommit'
                 AND entry.entry_kind = 'blue.catbird.chat.defs#leaveCommitFulfillmentEntry'
                 AND EXISTS (
                    SELECT 1 FROM chat.leave_requests leave_request
                     WHERE leave_request.conversation_id = participant_row.conversation_id
                       AND leave_request.requester_did = participant_row.user_did
                       AND leave_request.status = 'fulfilled'
                       AND leave_request.terminal_transition_id = transition.transition_id
                       AND leave_request.terminal_request_digest = transition.request_digest
                       AND leave_request.terminal_at = transition.accepted_at
                 ))
                OR
                (transition.kind = 'policy'
                 AND entry.entry_kind = 'blue.catbird.chat.defs#policyEntry'
                 AND (transition.actor_role = 'admin'
                      OR (transition.actor_role = 'moderator' AND conversation_kind = 'channel'))
                 AND transition.actor_device_status = 'active')
           )
    ) THEN
        RAISE EXCEPTION 'participant provenance mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM chat.transitions role_transition
          JOIN chat.entries role_entry
            ON role_entry.conversation_id = role_transition.conversation_id
           AND role_entry.seq = role_transition.entry_seq
           AND role_entry.transition_id = role_transition.transition_id
         WHERE role_transition.transition_id = participant_row.role_transition_id
           AND role_transition.conversation_id = participant_row.conversation_id
           AND role_transition.accepted_at = participant_row.role_changed_at
           AND ((role_transition.kind = 'creation'
                 AND role_entry.entry_kind = 'blue.catbird.chat.defs#creationEntry')
                OR (role_transition.kind = 'directRequestPublication'
                    AND role_entry.entry_kind = 'blue.catbird.chat.defs#directRequestEntry')
                OR (role_transition.kind = 'policy'
                    AND role_entry.entry_kind = 'blue.catbird.chat.defs#policyEntry')
                OR (role_transition.kind = 'inviteLinkRedeem'
                    AND role_entry.entry_kind = 'blue.catbird.chat.defs#inviteLinkRedemptionEntry')
                OR (role_transition.kind = 'joinRequestApprove'
                    AND role_entry.entry_kind = 'blue.catbird.chat.defs#joinRequestApprovedEntry'))
           AND (
                (participant_row.role_transition_id = participant_row.invitation_transition_id
                 AND role_transition.kind IN ('creation', 'policy', 'directRequestPublication'))
                OR (participant_row.role_transition_id = participant_row.acceptance_transition_id
                    AND role_transition.kind IN ('inviteLinkRedeem', 'joinRequestApprove'))
                OR (participant_row.invitation_transition_id IS NULL
                    AND role_transition.kind IN ('creation', 'directRequestPublication'))
                OR (role_transition.kind = 'policy'
                    AND role_transition.actor_role = 'admin'
                    AND role_transition.actor_device_status = 'active')
           )
    ) THEN
        RAISE EXCEPTION 'participant role transition provenance mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.validate_inventory_conversation_item_source()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE
    session_row chat.inventory_sessions%ROWTYPE;
    conversation_row chat.conversations%ROWTYPE;
BEGIN
    SELECT * INTO session_row
      FROM chat.inventory_sessions
     WHERE inventory_session_id = NEW.inventory_session_id
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'conversation inventory session source is absent'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.transport_inbox_delivery_id IS NOT NULL THEN
        IF NEW.item_kind <> 'blue.catbird.chat.defs#conversationInventoryState' THEN
            RAISE EXCEPTION 'remote transport conversation inventory item kind mismatch'
                USING ERRCODE = '23514';
        END IF;
        IF NOT EXISTS (
            SELECT 1
              FROM chat.direct_request_transport_inbox t
             WHERE t.delivery_id = NEW.transport_inbox_delivery_id
               AND t.conversation_id = NEW.conversation_id
               AND t.recipient_did = NEW.recipient_did
               AND t.recipient_device_id = NEW.recipient_device_id
               AND (t.status = 'accepted' OR
                    (t.status = 'pending' AND t.import_until > session_row.created_at))
        ) THEN
            RAISE EXCEPTION 'remote transport conversation inventory source mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    SELECT * INTO conversation_row
      FROM chat.conversations
     WHERE conversation_id = NEW.conversation_id
     FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'conversation inventory conversation source is absent'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.item_kind = 'blue.catbird.chat.defs#conversationCloseTombstone' THEN
        IF conversation_row.lifecycle <> 'superseded'
           OR conversation_row.created_at > session_row.created_at
           OR conversation_row.closed_at IS NULL
           OR conversation_row.closed_at > session_row.created_at
           OR NOT EXISTS (
                SELECT 1
                  FROM chat.application_schedule_terminal_proofs proof
                 WHERE proof.conversation_id = NEW.conversation_id
                   AND proof.recipient_did = NEW.recipient_did
                   AND proof.recipient_device_id = NEW.recipient_device_id
                   AND proof.terminal_seq = NEW.schedule_terminal_seq
                   AND proof.transition_id = NEW.schedule_terminal_transition_id
                   AND proof.outer_entry_fingerprint
                       = NEW.schedule_terminal_outer_entry_fingerprint
                   AND proof.received_at <= session_row.created_at
           ) THEN
            RAISE EXCEPTION 'conversation close inventory source or precedence mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.item_kind =
          'blue.catbird.chat.defs#conversationRemovalTombstone' THEN
        IF conversation_row.created_at > session_row.created_at
           OR (
                conversation_row.closed_at IS NOT NULL
                AND conversation_row.closed_at <= session_row.created_at
           )
           OR NEW.interval_removed_at > session_row.created_at
           OR NOT EXISTS (
                SELECT 1
                  FROM chat.application_intervals exact_interval
                 WHERE exact_interval.membership_interval_id =
                           NEW.membership_interval_id
                   AND exact_interval.conversation_id = NEW.conversation_id
                   AND exact_interval.recipient_did = NEW.recipient_did
                   AND exact_interval.recipient_device_id =
                           NEW.recipient_device_id
                   AND exact_interval.created_at <= session_row.created_at
                   AND exact_interval.removed_at <= session_row.created_at
           )
           OR NEW.membership_interval_id IS DISTINCT FROM (
                SELECT finite_interval.membership_interval_id
                  FROM chat.application_intervals finite_interval
                 WHERE finite_interval.conversation_id = NEW.conversation_id
                   AND finite_interval.recipient_did = NEW.recipient_did
                   AND finite_interval.recipient_device_id =
                           NEW.recipient_device_id
                   AND finite_interval.created_at <= session_row.created_at
                   AND finite_interval.removed_at <= session_row.created_at
                 ORDER BY finite_interval.start_seq DESC,
                          finite_interval.membership_interval_id DESC
                 LIMIT 1
           )
           OR EXISTS (
                SELECT 1
                  FROM chat.application_intervals exact_interval
                  JOIN chat.application_intervals later
                    ON later.conversation_id = exact_interval.conversation_id
                   AND later.recipient_did = exact_interval.recipient_did
                   AND later.recipient_device_id =
                           exact_interval.recipient_device_id
                 WHERE later.conversation_id = NEW.conversation_id
                   AND exact_interval.membership_interval_id =
                           NEW.membership_interval_id
                   AND later.created_at <= session_row.created_at
                   AND (
                        later.removed_at IS NULL
                        OR later.removed_at > session_row.created_at
                   )
                   AND ROW(
                        later.start_seq,
                        later.membership_interval_id
                   ) > ROW(
                        exact_interval.start_seq,
                        exact_interval.membership_interval_id
                   )
           ) THEN
            RAISE EXCEPTION 'conversation removal inventory source or precedence mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.item_kind =
          'blue.catbird.chat.defs#conversationInventoryState' THEN
        IF conversation_row.created_at > session_row.created_at
           OR (
                conversation_row.closed_at IS NOT NULL
                AND conversation_row.closed_at <= session_row.created_at
           )
           OR NOT EXISTS (
                SELECT 1
                  FROM chat.participants participant
                 WHERE participant.participant_period_id = NEW.participant_period_id
                   AND participant.conversation_id = NEW.conversation_id
                   AND participant.user_did = NEW.recipient_did
                   AND participant.created_at <= session_row.created_at
                   AND (
                        participant.invitation_transition_id IS NULL
                        OR participant.accepted_at <= session_row.created_at
                        OR (
                            participant.invitation_transition_id IS NOT NULL
                            AND (
                                participant.accepted_at IS NULL
                                OR participant.accepted_at >
                                   session_row.created_at
                            )
                            AND conversation_row.kind IN ('group', 'direct', 'channel')
                        )
                   )
                   AND (
                        participant.removed_at IS NULL
                        OR participant.removed_at > session_row.created_at
                   )
           )
           OR (
                NOT EXISTS (
                    SELECT 1
                      FROM chat.application_intervals open_interval
                     WHERE open_interval.conversation_id = NEW.conversation_id
                       AND open_interval.recipient_did = NEW.recipient_did
                       AND open_interval.recipient_device_id = NEW.recipient_device_id
                       AND open_interval.created_at <= session_row.created_at
                       AND (
                            open_interval.removed_at IS NULL
                            OR open_interval.removed_at > session_row.created_at
                       )
                )
                AND EXISTS (
                    SELECT 1
                      FROM chat.application_intervals finite_interval
                     WHERE finite_interval.conversation_id = NEW.conversation_id
                       AND finite_interval.recipient_did = NEW.recipient_did
                       AND finite_interval.recipient_device_id = NEW.recipient_device_id
                       AND finite_interval.removed_at <= session_row.created_at
                )
           ) THEN
            RAISE EXCEPTION 'conversation state inventory source or precedence mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'unknown conversation inventory arm'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$function$;
