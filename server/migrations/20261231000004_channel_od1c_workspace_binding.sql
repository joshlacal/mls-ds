-- Wave 4 Atmosphere Groups OD-1C: Workspace Binding & Linkless Channel Admission
--
-- 1. `chat.channel_workspace_bindings`:
--    Registers the `(group_did, channel_space_uri, channel_rkey)` binding on
--    `kind = 'channel'` conversations (set at `createConversation` or updated
--    by an active admin via `setWorkspaceBinding`). `group_did` is immutable
--    once registered; `channel_space_uri` and `channel_rkey` may move within
--    the same `group_did`.
-- 2. Extend `chat.generation_states`, `chat.transitions`, `chat.entries`,
--    `chat.operation_mutation_kind_from_transcript`, `chat.exact_wrapper_body_type`,
--    `chat.operation_mutation_kind_from_wrapper`, `chat.operation_endpoint_accepts_kind`,
--    `chat.assert_transition_state_outputs`, and `chat.assert_entry_transition_mapping`
--    with the admin-only coordinate-only `setWorkspaceBinding` transition and
--    `#setWorkspaceBindingEntry`.
-- 3. Allow linkless (`invite_link_id IS NULL`) `approvalRequired` knocks in
--    `chat.chat_join_requests` / `chat.remote_join_requests`, linkless `joinAdd`
--    recoveries in `chat.leaf_recovery_requests`, and linkless participant
--    provenance in `chat.assert_participant_provenance` strictly for
--    workspace-bound `kind = 'channel'` conversations under OD-1C.
-- 4. Extend `chat.wipe_closed_conversation_operational_rows` (`O7` / `I14`)
--    to wipe `chat.channel_workspace_bindings`.

-- ============================================================================
-- 1. `chat.channel_workspace_bindings`
-- ============================================================================

-- The foreign keys below already lock live tables, so the limit comes first.
SET LOCAL lock_timeout = '5s';

CREATE TABLE chat.channel_workspace_bindings (
    conversation_id UUID PRIMARY KEY,
    group_did TEXT NOT NULL,
    channel_space_uri TEXT NOT NULL,
    channel_rkey TEXT NOT NULL,
    channel_mode TEXT,
    history_policy TEXT,
    post_policy TEXT,
    predecessor_conversation_id UUID,
    bound_transition_id UUID NOT NULL,
    bound_by_did TEXT NOT NULL,
    bound_by_device_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT channel_workspace_bindings_conversation_fk
        FOREIGN KEY (conversation_id) REFERENCES chat.conversations(conversation_id),
    CONSTRAINT channel_workspace_bindings_transition_fk
        FOREIGN KEY (bound_transition_id) REFERENCES chat.transitions(transition_id),
    CONSTRAINT channel_workspace_bindings_id_check CHECK (
        chat.is_uuid_v4(conversation_id)
        AND chat.is_uuid_v4(bound_transition_id)
        AND chat.is_uuid_v4(bound_by_device_id)
        AND (predecessor_conversation_id IS NULL OR chat.is_uuid_v4(predecessor_conversation_id))
    ),
    CONSTRAINT channel_workspace_bindings_did_check CHECK (
        chat.is_bare_did(group_did)
        AND chat.is_bare_did(bound_by_did)
    ),
    CONSTRAINT channel_workspace_bindings_space_uri_check CHECK (
        octet_length(channel_space_uri) BETWEEN 16 AND 512
        AND channel_space_uri =
            'at:space/' || group_did || '/blue.catbird.chat.channels/'
            || split_part(channel_space_uri, '/blue.catbird.chat.channels/', 2)
        AND split_part(channel_space_uri, '/blue.catbird.chat.channels/', 2) ~ '^[A-Za-z0-9._:-]{1,64}$'
        AND split_part(channel_space_uri, '/blue.catbird.chat.channels/', 2) NOT IN ('.', '..')
    ),
    CONSTRAINT channel_workspace_bindings_rkey_check CHECK (
        octet_length(channel_rkey) BETWEEN 1 AND 64
        AND channel_rkey NOT IN ('.', '..')
        AND channel_rkey ~ '^[A-Za-z0-9._:~-]+$'
    ),
    CONSTRAINT channel_workspace_bindings_policy_check CHECK (
        (channel_mode IS NULL OR channel_mode IN ('mls'))
        AND (history_policy IS NULL OR history_policy IN ('shared', 'fromJoin'))
        AND (post_policy IS NULL OR post_policy IN ('allMembers', 'moderatorsAndAdmins', 'adminsOnly'))
    ),
    CONSTRAINT channel_workspace_bindings_time_check CHECK (
        updated_at >= created_at
    )
);

CREATE INDEX channel_workspace_bindings_group_space_idx
    ON chat.channel_workspace_bindings (group_did, channel_space_uri);

CREATE OR REPLACE FUNCTION chat.enforce_channel_workspace_binding_invariants()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    conversation_kind TEXT;
BEGIN
    SELECT kind INTO conversation_kind
      FROM chat.conversations
     WHERE conversation_id = NEW.conversation_id;
    IF conversation_kind IS DISTINCT FROM 'channel' THEN
        RAISE EXCEPTION 'workspace binding is only valid on channel conversations'
            USING ERRCODE = '23514';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
           OR NEW.group_did IS DISTINCT FROM OLD.group_did
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'channel workspace binding group_did is immutable'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.updated_at < OLD.updated_at THEN
            RAISE EXCEPTION 'channel workspace binding updated_at cannot regress'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NEW;
END
$$;

CREATE TRIGGER channel_workspace_bindings_invariants
    BEFORE INSERT OR UPDATE ON chat.channel_workspace_bindings
    FOR EACH ROW
    EXECUTE FUNCTION chat.enforce_channel_workspace_binding_invariants();

-- ============================================================================
-- 2. `setWorkspaceBinding` control-log constraints & SQL dispatchers
-- ============================================================================

ALTER TABLE chat.generation_states
    DROP CONSTRAINT generation_states_kind_check,
    ADD CONSTRAINT generation_states_kind_check CHECK (
        state_kind IN (
            'creation', 'commit', 'policy', 'acceptConversation', 'metadata', 'leavePolicy',
            'resetRetirement', 'resetSuccessor', 'closeConversation',
            'directRequestPublication', 'directRequestRetirement', 'directRequestAcceptance',
            'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove',
            'setWorkspaceBinding'
        )
    ) NOT VALID;

ALTER TABLE chat.transitions
    DROP CONSTRAINT transitions_kind_check,
    ADD CONSTRAINT transitions_kind_check CHECK (
        kind IN (
            'creation', 'commit', 'policy', 'acceptConversation', 'metadata', 'leafRecovery',
            'batchMembershipFulfillment', 'leaveCommit', 'leavePolicy', 'closeConversation',
            'resetActivation', 'directRequestPublication', 'directRequestAcceptance',
            'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove',
            'setWorkspaceBinding'
        )
    ) NOT VALID,
    DROP CONSTRAINT transitions_actor_authority_check,
    ADD CONSTRAINT transitions_actor_authority_check CHECK (
        actor_role IN ('member', 'moderator', 'admin') AND actor_device_status = 'active'
        AND (kind NOT IN (
                'creation', 'policy', 'metadata', 'resetActivation', 'closeConversation',
                'directRequestPublication', 'directRequestAcceptance',
                'inviteLinkCreate', 'inviteLinkRevoke', 'joinRequestApprove',
                'setWorkspaceBinding'
            )
            OR actor_role = 'admin'
            OR (kind IN ('policy', 'inviteLinkCreate', 'inviteLinkRevoke')
                AND actor_role = 'moderator'))
    ) NOT VALID,
    DROP CONSTRAINT transitions_kind_coordinate_shape_check,
    ADD CONSTRAINT transitions_kind_coordinate_shape_check CHECK ((
        (kind = 'creation'
            AND prior_generation IS NULL
            AND next_generation IS NOT NULL AND next_state_version IS NOT NULL
            AND next_generation = 0 AND next_state_version = 0
            AND retired_generation IS NULL AND successor_generation IS NULL
            AND reset_request_id IS NULL)
        OR (kind = 'resetActivation'
            AND prior_generation IS NOT NULL AND prior_state_version IS NOT NULL
            AND next_generation IS NOT NULL AND next_state_version IS NOT NULL
            AND retired_generation IS NOT NULL AND retired_state_version IS NOT NULL
            AND successor_generation IS NOT NULL AND successor_state_version IS NOT NULL
            AND retired_generation = prior_generation
            AND retired_state_version = prior_state_version + 1
            AND successor_generation = prior_generation + 1
            AND successor_state_version = 0
            AND next_generation = successor_generation
            AND next_state_version = successor_state_version
            AND reset_request_id IS NOT NULL)
        OR (kind IN (
                'commit', 'policy', 'acceptConversation', 'metadata', 'leafRecovery',
                'batchMembershipFulfillment', 'leaveCommit', 'leavePolicy',
                'closeConversation', 'directRequestAcceptance',
                'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove',
                'setWorkspaceBinding'
            )
            AND prior_generation IS NOT NULL AND prior_state_version IS NOT NULL
            AND next_generation IS NOT NULL AND next_state_version IS NOT NULL
            AND next_generation = prior_generation
            AND next_state_version = prior_state_version + 1
            AND retired_generation IS NULL AND successor_generation IS NULL
            AND reset_request_id IS NULL)
    ) OR (
        kind = 'directRequestPublication' AND next_generation IS NOT NULL AND next_state_version = 1
        AND reset_request_id IS NULL
        AND ((prior_generation IS NULL AND next_generation = 0
                AND retired_generation IS NULL AND successor_generation IS NULL)
             OR (prior_generation IS NOT NULL AND prior_state_version IS NOT NULL
                AND retired_generation IS NOT NULL AND successor_generation IS NOT NULL
                AND retired_generation = prior_generation AND retired_state_version = prior_state_version + 1
                AND successor_generation = prior_generation + 1 AND successor_state_version = 1
                AND next_generation = successor_generation))
    )) NOT VALID;

ALTER TABLE chat.entries
    DROP CONSTRAINT entries_kind_check,
    ADD CONSTRAINT entries_kind_check CHECK (entry_kind IN (
        'blue.catbird.chat.defs#applicationEntry',
        'blue.catbird.chat.defs#commitEntry',
        'blue.catbird.chat.defs#policyEntry',
        'blue.catbird.chat.defs#metadataEntry',
        'blue.catbird.chat.defs#creationEntry',
        'blue.catbird.chat.defs#participantAcceptanceEntry',
        'blue.catbird.chat.defs#conversationCloseEntry',
        'blue.catbird.chat.defs#resetRequestEntry',
        'blue.catbird.chat.defs#resetActivationEntry',
        'blue.catbird.chat.defs#leafRecoveryFulfillmentEntry',
        'blue.catbird.chat.defs#batchMembershipFulfillmentEntry',
        'blue.catbird.chat.defs#leaveRequestEntry',
        'blue.catbird.chat.defs#zeroLeafLeaveEntry',
        'blue.catbird.chat.defs#leaveCancellationEntry',
        'blue.catbird.chat.defs#leaveCommitFulfillmentEntry',
        'blue.catbird.chat.defs#directRequestEntry',
        'blue.catbird.chat.defs#directRequestAcceptanceEntry',
        'blue.catbird.chat.defs#accountDeletedEntry',
        'blue.catbird.chat.defs#inviteLinkCreatedEntry',
        'blue.catbird.chat.defs#inviteLinkRevokedEntry',
        'blue.catbird.chat.defs#inviteLinkRedemptionEntry',
        'blue.catbird.chat.defs#joinRequestApprovedEntry',
        'blue.catbird.chat.defs#setWorkspaceBindingEntry'
    )) NOT VALID;

CREATE OR REPLACE FUNCTION chat.operation_mutation_kind_from_transcript(transcript BYTEA)
RETURNS TEXT
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
    SELECT CASE
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-DEVICE-ENROLL') THEN 'blue.catbird.chat.defs#deviceEnrollmentBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-DEVICE-APPROVE') THEN 'blue.catbird.chat.defs#deviceApprovalBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-DEVICE-REPLENISH') THEN 'blue.catbird.chat.defs#keyPackageReplenishmentBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-DEVICE-REBIND') THEN 'blue.catbird.chat.defs#deviceAuthenticationRebindBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-DEVICE-REVOKE') THEN 'blue.catbird.chat.defs#deviceRevocationBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-BLOB-PREPARE') THEN 'blue.catbird.chat.defs#blobUploadPreparationBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-BLOB-DELETE') THEN 'blue.catbird.chat.defs#blobDeletionBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-CREATE') THEN 'blue.catbird.chat.defs#creationBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-COMMIT') THEN 'blue.catbird.chat.defs#commitTransitionBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-POLICY') THEN 'blue.catbird.chat.defs#policyTransitionBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-ACCEPT') THEN 'blue.catbird.chat.defs#participantAcceptanceBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-MESSAGE') THEN 'blue.catbird.chat.defs#applicationSendBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-TYPING') THEN 'blue.catbird.chat.defs#typingBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-METADATA') THEN 'blue.catbird.chat.defs#metadataTransitionBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-RESET-REQUEST') THEN 'blue.catbird.chat.defs#resetRequestBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-RESET-ACTIVATE') THEN 'blue.catbird.chat.defs#resetActivationBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAF-RECOVERY-REQUEST') THEN 'blue.catbird.chat.defs#leafRecoveryRequestBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAF-RECOVERY-CANCEL') THEN 'blue.catbird.chat.defs#leafRecoveryCancellationBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAF-RECOVERY-FULFILL') THEN 'blue.catbird.chat.defs#leafRecoveryFulfillmentBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL') THEN 'blue.catbird.chat.defs#batchMembershipFulfillmentBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-SET-WORKSPACE-BINDING') THEN 'blue.catbird.chat.defs#setWorkspaceBindingBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-CLOSE') THEN 'blue.catbird.chat.defs#conversationCloseBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAVE-REQUEST') THEN 'blue.catbird.chat.defs#leaveRequestBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAVE-ZERO-LEAF') THEN 'blue.catbird.chat.defs#zeroLeafLeaveBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAVE-CANCEL') THEN 'blue.catbird.chat.defs#leaveCancellationBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-LEAVE-FULFILL-COMMIT') THEN 'blue.catbird.chat.defs#leaveCommitFulfillmentBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-WELCOME-ACK') THEN 'blue.catbird.chat.defs#welcomeAcknowledgementBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-WELCOME-REJECT') THEN 'blue.catbird.chat.defs#welcomeRejectionBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-INVITE-LINK-CREATE') THEN 'blue.catbird.chat.defs#inviteLinkCreateBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-INVITE-LINK-REVOKE') THEN 'blue.catbird.chat.defs#inviteLinkRevokeBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-INVITE-LINK-REDEEM') THEN 'blue.catbird.chat.defs#inviteLinkRedemptionBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-JOIN-REQUEST-APPROVE') THEN 'blue.catbird.chat.defs#joinRequestApproveBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-JOIN-REQUEST-REJECT') THEN 'blue.catbird.chat.defs#joinRequestRejectBody'
        WHEN chat.transcript_has_exact_domain(transcript, 'CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW') THEN 'blue.catbird.chat.defs#joinRequestWithdrawBody'
        ELSE NULL
    END
$$;

CREATE OR REPLACE FUNCTION chat.exact_wrapper_body_type(wrapper BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    sanitized BYTEA := wrapper;
    cursor INTEGER := 0;
    length INTEGER := octet_length(wrapper);
    slash_start INTEGER;
    slash_count INTEGER;
    document JSON;
    body_value JSON;
    type_value JSON;
    body_count BIGINT;
    type_count BIGINT;
    outer_type_value JSON;
    outer_type_count BIGINT;
    root_field_count BIGINT;
    signature_count BIGINT;
    expected_type TEXT;
BEGIN
    WHILE cursor < length LOOP
        IF get_byte(wrapper,cursor) <> 92 THEN
            cursor := cursor + 1;
            CONTINUE;
        END IF;
        slash_start := cursor;
        WHILE cursor < length
          AND get_byte(wrapper,cursor) = 92 LOOP
            cursor := cursor + 1;
        END LOOP;
        slash_count := cursor - slash_start;
        IF (slash_count % 2) = 1
           AND cursor + 4 < length
           AND get_byte(wrapper,cursor) = 117
           AND get_byte(wrapper,cursor + 1) = 48
           AND get_byte(wrapper,cursor + 2) = 48
           AND get_byte(wrapper,cursor + 3) = 48
           AND get_byte(wrapper,cursor + 4) = 48 THEN
            sanitized := set_byte(sanitized,cursor + 4,49);
        END IF;
    END LOOP;

    document := convert_from(sanitized,'UTF8')::json;
    SELECT count(*), min(value::text)::json
      INTO body_count, body_value
      FROM json_each(document)
     WHERE key = 'body';
    IF body_count <> 1 OR json_typeof(body_value) <> 'object' THEN
        RETURN NULL;
    END IF;

    SELECT count(*), min(value::text)::json
      INTO type_count, type_value
      FROM json_each(body_value)
     WHERE key = '$type';
    SELECT count(*), min(value::text)::json
      INTO outer_type_count, outer_type_value
      FROM json_each(document)
     WHERE key = '$type';

    IF outer_type_count = 0 THEN
        IF type_count <> 1 OR json_typeof(type_value) <> 'string' THEN
            RETURN NULL;
        END IF;
        RETURN type_value #>> '{}';
    END IF;

    IF outer_type_count <> 1 OR json_typeof(outer_type_value) <> 'string' THEN
        RETURN NULL;
    END IF;
    SELECT count(*), count(*) FILTER (WHERE key = 'signature')
      INTO root_field_count, signature_count
      FROM json_each(document);
    IF root_field_count <> 3 OR signature_count <> 1 THEN
        RETURN NULL;
    END IF;

    expected_type := CASE outer_type_value #>> '{}'
        WHEN 'blue.catbird.chat.defs#signedCommitTransition' THEN 'blue.catbird.chat.defs#commitTransitionBody'
        WHEN 'blue.catbird.chat.defs#signedPolicyTransition' THEN 'blue.catbird.chat.defs#policyTransitionBody'
        WHEN 'blue.catbird.chat.defs#signedLeafRecoveryFulfillment' THEN 'blue.catbird.chat.defs#leafRecoveryFulfillmentBody'
        WHEN 'blue.catbird.chat.defs#signedBatchMembershipFulfillment' THEN 'blue.catbird.chat.defs#batchMembershipFulfillmentBody'
        WHEN 'blue.catbird.chat.defs#signedSetWorkspaceBinding' THEN 'blue.catbird.chat.defs#setWorkspaceBindingBody'
        WHEN 'blue.catbird.chat.defs#signedMetadataTransition' THEN 'blue.catbird.chat.defs#metadataTransitionBody'
        WHEN 'blue.catbird.chat.defs#signedLeaveCommitFulfillment' THEN 'blue.catbird.chat.defs#leaveCommitFulfillmentBody'
        WHEN 'blue.catbird.chat.defs#signedJoinRequestApprove' THEN 'blue.catbird.chat.defs#joinRequestApproveBody'
        WHEN 'blue.catbird.chat.defs#signedJoinRequestReject' THEN 'blue.catbird.chat.defs#joinRequestRejectBody'
        ELSE NULL
    END;
    IF expected_type IS NULL THEN
        RETURN NULL;
    END IF;

    IF type_count = 0 THEN
        RETURN expected_type;
    END IF;
    IF type_count <> 1
       OR json_typeof(type_value) <> 'string'
       OR (type_value #>> '{}') <> expected_type THEN
        RETURN NULL;
    END IF;
    RETURN expected_type;
EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION chat.operation_mutation_kind_from_wrapper(wrapper BYTEA)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
STRICT
AS $$
DECLARE
    exact_type TEXT := chat.exact_wrapper_body_type(wrapper);
BEGIN
    RETURN CASE
        WHEN exact_type = 'blue.catbird.chat.defs#deviceEnrollmentBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#deviceApprovalBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#keyPackageReplenishmentBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#deviceAuthenticationRebindBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#deviceRevocationBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#blobUploadPreparationBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#blobDeletionBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#creationBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#commitTransitionBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#policyTransitionBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#participantAcceptanceBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#applicationSendBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#typingBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#metadataTransitionBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#resetRequestBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#resetActivationBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#leafRecoveryRequestBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#leafRecoveryCancellationBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#leafRecoveryFulfillmentBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#batchMembershipFulfillmentBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#setWorkspaceBindingBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#conversationCloseBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#leaveRequestBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#zeroLeafLeaveBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#leaveCancellationBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#leaveCommitFulfillmentBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#welcomeAcknowledgementBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#welcomeRejectionBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#inviteLinkCreateBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#inviteLinkRevokeBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#inviteLinkRedemptionBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#joinRequestApproveBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#joinRequestRejectBody' THEN exact_type
        WHEN exact_type = 'blue.catbird.chat.defs#joinRequestWithdrawBody' THEN exact_type
        ELSE NULL
    END;
END
$$;

CREATE OR REPLACE FUNCTION chat.operation_endpoint_accepts_kind(endpoint TEXT, kind TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
    SELECT CASE endpoint
        WHEN 'blue.catbird.chat.acceptConversation' THEN kind = 'blue.catbird.chat.defs#participantAcceptanceBody'
        WHEN 'blue.catbird.chat.acknowledgeWelcome' THEN kind = 'blue.catbird.chat.defs#welcomeAcknowledgementBody'
        WHEN 'blue.catbird.chat.activateReset' THEN kind = 'blue.catbird.chat.defs#resetActivationBody'
        WHEN 'blue.catbird.chat.approveDevice' THEN kind = 'blue.catbird.chat.defs#deviceApprovalBody'
        WHEN 'blue.catbird.chat.cancelLeafRecovery' THEN kind = 'blue.catbird.chat.defs#leafRecoveryCancellationBody'
        WHEN 'blue.catbird.chat.cancelLeave' THEN kind = 'blue.catbird.chat.defs#leaveCancellationBody'
        WHEN 'blue.catbird.chat.closeConversation' THEN kind = 'blue.catbird.chat.defs#conversationCloseBody'
        WHEN 'blue.catbird.chat.createConversation' THEN kind = 'blue.catbird.chat.defs#creationBody'
        WHEN 'blue.catbird.chat.createInviteLink' THEN kind = 'blue.catbird.chat.defs#inviteLinkCreateBody'
        WHEN 'blue.catbird.chat.deleteBlob' THEN kind = 'blue.catbird.chat.defs#blobDeletionBody'
        WHEN 'blue.catbird.chat.enrollDevice' THEN kind = 'blue.catbird.chat.defs#deviceEnrollmentBody'
        WHEN 'blue.catbird.chat.prepareBlobUpload' THEN kind = 'blue.catbird.chat.defs#blobUploadPreparationBody'
        WHEN 'blue.catbird.chat.rebindDeviceAuthentication' THEN kind = 'blue.catbird.chat.defs#deviceAuthenticationRebindBody'
        WHEN 'blue.catbird.chat.redeemInviteLink' THEN kind = 'blue.catbird.chat.defs#inviteLinkRedemptionBody'
        WHEN 'blue.catbird.chat.rejectWelcome' THEN kind = 'blue.catbird.chat.defs#welcomeRejectionBody'
        WHEN 'blue.catbird.chat.replenishKeyPackages' THEN kind = 'blue.catbird.chat.defs#keyPackageReplenishmentBody'
        WHEN 'blue.catbird.chat.requestLeafRecovery' THEN kind = 'blue.catbird.chat.defs#leafRecoveryRequestBody'
        WHEN 'blue.catbird.chat.requestLeave' THEN kind = ANY (ARRAY[
            'blue.catbird.chat.defs#leaveRequestBody',
            'blue.catbird.chat.defs#zeroLeafLeaveBody'
        ])
        WHEN 'blue.catbird.chat.requestReset' THEN kind = 'blue.catbird.chat.defs#resetRequestBody'
        WHEN 'blue.catbird.chat.resolveJoinRequest' THEN kind = ANY (ARRAY[
            'blue.catbird.chat.defs#joinRequestApproveBody',
            'blue.catbird.chat.defs#joinRequestRejectBody'
        ])
        WHEN 'blue.catbird.chat.revokeDevice' THEN kind = 'blue.catbird.chat.defs#deviceRevocationBody'
        WHEN 'blue.catbird.chat.revokeInviteLink' THEN kind = 'blue.catbird.chat.defs#inviteLinkRevokeBody'
        WHEN 'blue.catbird.chat.sendMessage' THEN kind = 'blue.catbird.chat.defs#applicationSendBody'
        WHEN 'blue.catbird.chat.publishTyping' THEN kind = 'blue.catbird.chat.defs#typingBody'
        WHEN 'blue.catbird.chat.submitTransition' THEN kind = ANY (ARRAY[
            'blue.catbird.chat.defs#commitTransitionBody',
            'blue.catbird.chat.defs#policyTransitionBody',
            'blue.catbird.chat.defs#metadataTransitionBody',
            'blue.catbird.chat.defs#leafRecoveryFulfillmentBody',
            'blue.catbird.chat.defs#batchMembershipFulfillmentBody',
            'blue.catbird.chat.defs#setWorkspaceBindingBody',
            'blue.catbird.chat.defs#leaveCommitFulfillmentBody'
        ])
        WHEN 'blue.catbird.chat.withdrawJoinRequest' THEN kind = 'blue.catbird.chat.defs#joinRequestWithdrawBody'
        ELSE FALSE
    END
$$;

CREATE OR REPLACE FUNCTION chat.assert_transition_state_outputs(target_transition UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    transition_row chat.transitions%ROWTYPE;
    output_count BIGINT;
BEGIN
    SELECT * INTO transition_row
      FROM chat.transitions
     WHERE transition_id = target_transition;

    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.generation_states
             WHERE producing_transition_id = target_transition
        ) THEN
            RAISE EXCEPTION 'transition state output mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    PERFORM 1 FROM chat.conversations
     WHERE conversation_id = transition_row.conversation_id
     FOR UPDATE;

    SELECT count(*) INTO output_count
      FROM chat.generation_states
     WHERE producing_transition_id = target_transition;

    IF EXISTS (
        SELECT 1 FROM chat.generation_states state
         WHERE state.producing_transition_id = target_transition
           AND state.created_at <> transition_row.accepted_at
    ) THEN
        RAISE EXCEPTION 'generation state trusted time mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF transition_row.kind = 'directRequestPublication' THEN
        PERFORM chat.assert_direct_request_publication(target_transition);
        IF output_count <> (CASE WHEN transition_row.prior_generation IS NULL THEN 1 ELSE 2 END)
           OR NOT EXISTS (
             SELECT 1 FROM chat.generation_states s JOIN chat.generations g
               ON g.conversation_id = s.conversation_id AND g.generation = s.generation
             WHERE s.producing_transition_id = target_transition
               AND s.conversation_id = transition_row.conversation_id
               AND s.generation = transition_row.next_generation AND s.state_version = 1
               AND s.state_kind = 'directRequestPublication' AND s.lifecycle = 'active' AND s.epoch = 1
               AND s.leaf_count BETWEEN 2 AND 40
               AND g.activated_seq = transition_row.entry_seq AND g.activated_at = transition_row.accepted_at
           ) THEN RAISE EXCEPTION 'request publication state mismatch' USING ERRCODE = '23514'; END IF;
        IF transition_row.prior_generation IS NULL THEN
            IF NOT EXISTS (SELECT 1 FROM chat.conversations WHERE conversation_id = transition_row.conversation_id
                AND created_at = transition_row.accepted_at) THEN
                RAISE EXCEPTION 'request creation time mismatch' USING ERRCODE = '23514'; END IF;
        ELSIF NOT EXISTS (
            SELECT 1 FROM chat.generation_states retired
            JOIN chat.generation_states prior ON prior.conversation_id = transition_row.conversation_id
              AND prior.generation = transition_row.prior_generation AND prior.state_version = transition_row.prior_state_version
            JOIN chat.generation_states successor ON successor.conversation_id = prior.conversation_id
              AND successor.generation = transition_row.next_generation AND successor.state_version = transition_row.next_state_version
            JOIN chat.generations g ON g.conversation_id = retired.conversation_id AND g.generation = retired.generation
            WHERE retired.producing_transition_id = target_transition
              AND retired.conversation_id = prior.conversation_id AND retired.generation = prior.generation
              AND retired.state_version = prior.state_version + 1 AND retired.state_kind = 'directRequestRetirement'
              AND retired.lifecycle = 'superseded'
              AND (retired.group_id, retired.epoch, retired.group_context_hash, retired.confirmation_tag,
                   retired.public_snapshot_bytes, retired.tree_summary_bytes, retired.leaf_count)
                = (prior.group_id, prior.epoch, prior.group_context_hash, prior.confirmation_tag,
                   prior.public_snapshot_bytes, prior.tree_summary_bytes, prior.leaf_count)
              AND successor.group_id <> prior.group_id AND successor.group_context_hash <> prior.group_context_hash
              AND successor.confirmation_tag <> prior.confirmation_tag
              AND g.superseded_seq = transition_row.entry_seq AND g.superseded_at = transition_row.accepted_at
        ) THEN RAISE EXCEPTION 'request predecessor retirement mismatch' USING ERRCODE = '23514'; END IF;
    ELSIF transition_row.kind = 'creation' THEN
        IF output_count <> 1 OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states state
             WHERE state.producing_transition_id = target_transition
               AND state.conversation_id = transition_row.conversation_id
               AND state.generation = transition_row.next_generation
               AND state.state_version = transition_row.next_state_version
               AND state.state_kind = 'creation'
               AND state.lifecycle = 'active'
               AND state.epoch = 0
               AND EXISTS (
                    SELECT 1 FROM chat.conversations conversation
                     WHERE conversation.conversation_id = transition_row.conversation_id
                       AND conversation.created_at = transition_row.accepted_at
               )
               AND EXISTS (
                    SELECT 1 FROM chat.generations generation
                     WHERE generation.conversation_id = transition_row.conversation_id
                       AND generation.generation = transition_row.next_generation
                       AND generation.activated_seq = transition_row.entry_seq
                       AND generation.activated_at = transition_row.accepted_at
               )
        ) THEN
            RAISE EXCEPTION 'transition state output mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF transition_row.kind IN (
        'commit', 'leafRecovery', 'batchMembershipFulfillment', 'leaveCommit'
    ) THEN
        IF output_count <> 1 OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states state
              JOIN chat.generation_states prior
                ON prior.conversation_id = transition_row.conversation_id
               AND prior.generation = transition_row.prior_generation
               AND prior.state_version = transition_row.prior_state_version
             WHERE state.producing_transition_id = target_transition
               AND state.conversation_id = transition_row.conversation_id
               AND state.generation = transition_row.next_generation
               AND state.state_version = transition_row.next_state_version
               AND state.state_kind = 'commit'
               AND state.lifecycle = 'active'
               AND state.group_id = prior.group_id
               AND state.epoch = prior.epoch + 1
               AND state.group_context_hash <> prior.group_context_hash
               AND state.confirmation_tag <> prior.confirmation_tag
        ) THEN
            RAISE EXCEPTION 'transition state output mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF transition_row.kind IN (
        'policy', 'acceptConversation', 'metadata', 'leavePolicy', 'directRequestAcceptance',
        'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove',
        'setWorkspaceBinding'
    ) THEN
        IF output_count <> 1 OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states state
              JOIN chat.generation_states prior
                ON prior.conversation_id = transition_row.conversation_id
               AND prior.generation = transition_row.prior_generation
               AND prior.state_version = transition_row.prior_state_version
             WHERE state.producing_transition_id = target_transition
               AND state.conversation_id = transition_row.conversation_id
               AND state.generation = transition_row.next_generation
               AND state.state_version = transition_row.next_state_version
               AND state.state_kind = transition_row.kind
               AND state.lifecycle = 'active'
               AND state.group_id = prior.group_id
               AND state.epoch = prior.epoch
               AND state.group_context_hash = prior.group_context_hash
               AND state.confirmation_tag = prior.confirmation_tag
        ) THEN
            RAISE EXCEPTION 'transition state output mismatch'
                USING ERRCODE = '23514';
        END IF;

        IF transition_row.kind = 'directRequestAcceptance' AND NOT EXISTS (
            SELECT 1 FROM chat.direct_request_publications p
            JOIN chat.participants recipient ON recipient.conversation_id = p.conversation_id AND recipient.user_did = p.recipient_did
            JOIN chat.generation_states prior ON prior.conversation_id = p.conversation_id
              AND prior.generation = transition_row.prior_generation AND prior.state_version = transition_row.prior_state_version
            JOIN chat.generation_states successor ON successor.conversation_id = p.conversation_id
              AND successor.generation = transition_row.next_generation AND successor.state_version = transition_row.next_state_version
            WHERE p.conversation_id = transition_row.conversation_id AND p.generation = transition_row.prior_generation
              AND transition_row.actor_did = p.recipient_did AND recipient.status = 'active'
              AND recipient.acceptance_transition_id = target_transition AND recipient.accepted_at = transition_row.accepted_at
              AND successor.public_snapshot_bytes = prior.public_snapshot_bytes
              AND successor.tree_summary_bytes = prior.tree_summary_bytes AND successor.leaf_count = prior.leaf_count
        ) THEN RAISE EXCEPTION 'request acceptance proof mismatch' USING ERRCODE = '23514'; END IF;
    ELSIF transition_row.kind = 'closeConversation' THEN
        IF output_count <> 1 OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states state
              JOIN chat.generation_states prior
                ON prior.conversation_id = transition_row.conversation_id
               AND prior.generation = transition_row.prior_generation
               AND prior.state_version = transition_row.prior_state_version
             WHERE state.producing_transition_id = target_transition
               AND state.conversation_id = transition_row.conversation_id
               AND state.generation = transition_row.next_generation
               AND state.state_version = transition_row.next_state_version
               AND state.state_kind = 'closeConversation'
               AND state.lifecycle = 'superseded'
               AND state.group_id = prior.group_id
               AND state.epoch = prior.epoch
               AND state.group_context_hash = prior.group_context_hash
               AND state.confirmation_tag = prior.confirmation_tag
               AND EXISTS (
                    SELECT 1 FROM chat.generations generation
                     WHERE generation.conversation_id = transition_row.conversation_id
                       AND generation.generation = transition_row.next_generation
                       AND generation.superseded_seq = transition_row.entry_seq
                       AND generation.superseded_at = transition_row.accepted_at
               )
        ) THEN
            RAISE EXCEPTION 'transition state output mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF transition_row.kind = 'resetActivation' THEN
        IF output_count <> 2 OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states retired
              JOIN chat.generation_states prior
                ON prior.conversation_id = transition_row.conversation_id
               AND prior.generation = transition_row.prior_generation
               AND prior.state_version = transition_row.prior_state_version
             WHERE retired.producing_transition_id = target_transition
               AND retired.conversation_id = transition_row.conversation_id
               AND retired.generation = transition_row.retired_generation
               AND retired.state_version = transition_row.retired_state_version
               AND retired.state_kind = 'resetRetirement'
               AND retired.lifecycle = 'superseded'
               AND retired.group_id = prior.group_id
               AND retired.epoch = prior.epoch
               AND retired.group_context_hash = prior.group_context_hash
               AND retired.confirmation_tag = prior.confirmation_tag
               AND EXISTS (
                    SELECT 1 FROM chat.generations generation
                     WHERE generation.conversation_id = transition_row.conversation_id
                       AND generation.generation = transition_row.retired_generation
                       AND generation.superseded_seq = transition_row.entry_seq
                       AND generation.superseded_at = transition_row.accepted_at
               )
        ) OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states successor
              JOIN chat.generation_states prior
                ON prior.conversation_id = transition_row.conversation_id
               AND prior.generation = transition_row.prior_generation
               AND prior.state_version = transition_row.prior_state_version
             WHERE successor.producing_transition_id = target_transition
               AND successor.conversation_id = transition_row.conversation_id
               AND successor.generation = transition_row.successor_generation
               AND successor.state_version = transition_row.successor_state_version
               AND successor.state_kind = 'resetSuccessor'
               AND successor.lifecycle = 'active'
               AND successor.epoch = 0
               AND successor.group_id <> prior.group_id
               AND successor.group_context_hash <> prior.group_context_hash
               AND successor.confirmation_tag <> prior.confirmation_tag
               AND EXISTS (
                    SELECT 1 FROM chat.generations generation
                     WHERE generation.conversation_id = transition_row.conversation_id
                       AND generation.generation = transition_row.successor_generation
                       AND generation.activated_seq = transition_row.entry_seq
                       AND generation.activated_at = transition_row.accepted_at
               )
        ) THEN
            RAISE EXCEPTION 'transition state output mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'transition state output mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_entry_transition_mapping(target_transition UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    transition_row chat.transitions%ROWTYPE;
    mapped_entries BIGINT;
BEGIN
    SELECT * INTO transition_row
      FROM chat.transitions
     WHERE transition_id = target_transition;
    IF NOT FOUND THEN
        IF EXISTS (SELECT 1 FROM chat.entries WHERE transition_id = target_transition) THEN
            RAISE EXCEPTION 'entry transition mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    PERFORM 1 FROM chat.conversations
     WHERE conversation_id = transition_row.conversation_id
     FOR UPDATE;
    SELECT count(*) INTO mapped_entries
      FROM chat.entries
     WHERE transition_id = target_transition;

    IF mapped_entries <> 1 OR NOT EXISTS (
        SELECT 1
          FROM chat.entries entry
         WHERE entry.transition_id = target_transition
           AND entry.conversation_id = transition_row.conversation_id
           AND entry.seq = transition_row.entry_seq
           AND entry.generation IS NOT DISTINCT FROM transition_row.next_generation
           AND entry.state_version IS NOT DISTINCT FROM transition_row.next_state_version
           AND entry.signed_request_bytes IS NOT DISTINCT FROM transition_row.signed_request_bytes
           AND (entry.payload_pruned_at IS NULL) = (transition_row.payload_pruned_at IS NULL)
           AND entry.request_digest = transition_row.request_digest
           AND entry.signature = transition_row.signature
           AND entry.received_at = transition_row.accepted_at
           AND entry.entry_kind = CASE transition_row.kind
               WHEN 'creation' THEN 'blue.catbird.chat.defs#creationEntry'
               WHEN 'directRequestPublication' THEN 'blue.catbird.chat.defs#directRequestEntry'
               WHEN 'directRequestAcceptance' THEN 'blue.catbird.chat.defs#directRequestAcceptanceEntry'
               WHEN 'commit' THEN 'blue.catbird.chat.defs#commitEntry'
               WHEN 'policy' THEN 'blue.catbird.chat.defs#policyEntry'
               WHEN 'acceptConversation' THEN 'blue.catbird.chat.defs#participantAcceptanceEntry'
               WHEN 'metadata' THEN 'blue.catbird.chat.defs#metadataEntry'
               WHEN 'leafRecovery' THEN 'blue.catbird.chat.defs#leafRecoveryFulfillmentEntry'
               WHEN 'batchMembershipFulfillment' THEN 'blue.catbird.chat.defs#batchMembershipFulfillmentEntry'
               WHEN 'leaveCommit' THEN 'blue.catbird.chat.defs#leaveCommitFulfillmentEntry'
               WHEN 'leavePolicy' THEN 'blue.catbird.chat.defs#zeroLeafLeaveEntry'
               WHEN 'closeConversation' THEN 'blue.catbird.chat.defs#conversationCloseEntry'
               WHEN 'resetActivation' THEN 'blue.catbird.chat.defs#resetActivationEntry'
               WHEN 'inviteLinkCreate' THEN 'blue.catbird.chat.defs#inviteLinkCreatedEntry'
               WHEN 'inviteLinkRevoke' THEN 'blue.catbird.chat.defs#inviteLinkRevokedEntry'
               WHEN 'inviteLinkRedeem' THEN 'blue.catbird.chat.defs#inviteLinkRedemptionEntry'
               WHEN 'joinRequestApprove' THEN 'blue.catbird.chat.defs#joinRequestApprovedEntry'
               WHEN 'setWorkspaceBinding' THEN 'blue.catbird.chat.defs#setWorkspaceBindingEntry'
           END
    ) THEN
        RAISE EXCEPTION 'entry transition mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

-- ============================================================================
-- 3. Linkless OD-1C `approvalRequired` knocks & `joinAdd` recoveries
-- ============================================================================

ALTER TABLE chat.chat_join_requests
    ALTER COLUMN invite_link_id DROP NOT NULL,
    DROP CONSTRAINT chat_join_requests_invite_link_id_check,
    ADD CONSTRAINT chat_join_requests_invite_link_id_check CHECK (
        invite_link_id IS NULL OR chat.is_uuid_v4(invite_link_id)
    ) NOT VALID;

CREATE OR REPLACE FUNCTION chat.enforce_linkless_join_request_channel_binding()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.invite_link_id IS NULL THEN
        IF NOT EXISTS (
            SELECT 1
              FROM chat.conversations c
              JOIN chat.channel_workspace_bindings b
                ON b.conversation_id = c.conversation_id
             WHERE c.conversation_id = NEW.conversation_id
               AND c.kind = 'channel'
        ) THEN
            RAISE EXCEPTION 'linkless join request requires a workspace-bound channel'
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER chat_join_requests_linkless_binding
    BEFORE INSERT ON chat.chat_join_requests
    FOR EACH ROW
    EXECUTE FUNCTION chat.enforce_linkless_join_request_channel_binding();

ALTER TABLE chat.remote_join_requests
    ALTER COLUMN invite_link_id DROP NOT NULL,
    DROP CONSTRAINT remote_join_requests_id_check,
    ADD CONSTRAINT remote_join_requests_id_check CHECK (
        chat.is_uuid_v4(join_request_id)
        AND chat.is_uuid_v4(conversation_id)
        AND (invite_link_id IS NULL OR chat.is_uuid_v4(invite_link_id))
        AND chat.is_uuid_v4(requester_device_id)
    ) NOT VALID;

ALTER TABLE chat.leaf_recovery_requests
    DROP CONSTRAINT leaf_recovery_requests_kind_shape_check,
    ADD CONSTRAINT leaf_recovery_requests_kind_shape_check CHECK (
        (recovery_kind = 'add'
            AND replaced_leaf_period_id IS NULL
            AND invite_link_id IS NULL
            AND join_request_id IS NULL
            AND source IN ('requestLeafRecovery', 'acceptConversation'))
        OR (recovery_kind = 'replace'
            AND replaced_leaf_period_id IS NOT NULL
            AND invite_link_id IS NULL
            AND join_request_id IS NULL
            AND source = 'requestLeafRecovery')
        OR (recovery_kind = 'joinAdd'
            AND replaced_leaf_period_id IS NULL
            AND (invite_link_id IS NULL OR chat.is_uuid_v4(invite_link_id))
            AND ((source = 'redeemInviteLink' AND join_request_id IS NULL)
                 OR (source = 'resolveJoinRequest'
                     AND join_request_id IS NOT NULL
                     AND chat.is_uuid_v4(join_request_id))))
    ) NOT VALID;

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
                    OR (conversation_kind = 'channel'
                        AND entry.entry_kind = 'blue.catbird.chat.defs#inviteLinkRedemptionEntry'
                        AND transition.kind = 'inviteLinkRedeem'
                        AND transition.actor_did = participant_row.user_did
                        AND participant_row.created_at = transition.accepted_at
                        AND participant_row.accepted_at = transition.accepted_at
                        AND EXISTS (
                            SELECT 1 FROM chat.channel_workspace_bindings b
                             WHERE b.conversation_id = participant_row.conversation_id
                        ))
                    OR (conversation_kind = 'channel'
                        AND entry.entry_kind = 'blue.catbird.chat.defs#joinRequestApprovedEntry'
                        AND transition.kind = 'joinRequestApprove'
                        AND transition.actor_role = 'admin'
                        AND transition.actor_device_status = 'active'
                        AND participant_row.created_at = transition.accepted_at
                        AND participant_row.accepted_at = transition.accepted_at
                        AND EXISTS (
                            SELECT 1 FROM chat.channel_workspace_bindings b
                             WHERE b.conversation_id = participant_row.conversation_id
                        )
                        AND EXISTS (
                            SELECT 1 FROM chat.chat_join_requests jr
                             WHERE jr.conversation_id = participant_row.conversation_id
                               AND jr.requester_did = participant_row.user_did
                               AND jr.invite_link_id IS NULL
                               AND jr.status = 'approved'
                               AND jr.resolved_transition_id = transition.transition_id
                        ))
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
                 AND ((transition.kind = 'leaveCommit'
                       AND entry.entry_kind = 'blue.catbird.chat.defs#leaveCommitFulfillmentEntry')
                      OR (transition.kind = 'batchMembershipFulfillment'
                          AND entry.entry_kind = 'blue.catbird.chat.defs#batchMembershipFulfillmentEntry'))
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
                (((transition.kind = 'policy'
                   AND entry.entry_kind = 'blue.catbird.chat.defs#policyEntry')
                  OR (transition.kind = 'batchMembershipFulfillment'
                      AND entry.entry_kind = 'blue.catbird.chat.defs#batchMembershipFulfillmentEntry'))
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

-- ============================================================================
-- 4. Extend `chat.wipe_closed_conversation_operational_rows` (`O7` / `I14`)
-- ============================================================================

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

    -- O7 atomic wipe of channel operational event/cursor/push/workspace-binding rows.
    DELETE FROM chat.channel_workspace_bindings WHERE conversation_id = target_conversation;
    DELETE FROM chat.channel_events WHERE conversation_id = target_conversation;
    DELETE FROM chat.channel_device_cursors WHERE conversation_id = target_conversation;
    DELETE FROM chat.channel_push_subscriptions WHERE conversation_id = target_conversation;

    DELETE FROM chat.epoch_ratchet_trees WHERE conversation_id = target_conversation;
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
    DELETE FROM chat.welcome_shared_group_info WHERE conversation_id = target_conversation;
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
    DELETE FROM chat.conversation_roster_versions WHERE conversation_id = target_conversation;

    IF req_ids IS NOT NULL THEN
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
