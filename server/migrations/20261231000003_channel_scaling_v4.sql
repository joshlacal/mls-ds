-- Phase 2 Atmosphere Groups MLS Channels (W2-2):
-- 1. Raise `chat.generation_states` caps for `channel` (<= 2000 leaves, <= 32 MiB
--    `CBPGSNAP` v4 snapshot, <= 2 MiB `CBTSUM01` v2 tree summary).
-- 2. Track per-conversation `roster_version` in `chat.conversation_roster_versions`
--    for paginated `getConversationRoster` snapshot consistency (`409 SnapshotChanged`).
-- 3. Add `chat.epoch_ratchet_trees` for out-of-band `blue.catbird.chat.getRatchetTree`
--    with <= 24h Welcome-bound epoch tree retention.
-- 4. Add `chat.welcome_shared_group_info` and batch columns on `chat.welcome_bundles`
--    so `signedBatchMembershipFulfillment` stores `encrypted_group_info` ONCE per batch
--    while keeping 1:1 `welcome_deliveries` compatibility and `<= 24h` channel Welcome TTL.
-- 5. Add `batchMembershipFulfillment` transition/entry/operation-claim support,
--    generation-scoped `add`/`replace`/`requestLeave` on `channel`, 8-leaf/DID
--    budget on `channel` (20 on `direct`/`group`), and `getRatchetTree` /
--    `getConversationRoster` in `dpop_replays_lxm_check`.

-- ============================================================================
-- 1. Generation-state caps for large channels (2,000 leaves / 32 MiB snapshot)
-- ============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE chat.generation_states
    DROP CONSTRAINT generation_states_leaf_count_check,
    ADD CONSTRAINT generation_states_leaf_count_check CHECK (
        chat.is_safe_integer(leaf_count) AND leaf_count BETWEEN 1 AND 2000
    ) NOT VALID,
    DROP CONSTRAINT generation_states_snapshot_hash_check,
    ADD CONSTRAINT generation_states_snapshot_hash_check CHECK (
        octet_length(public_snapshot_bytes) BETWEEN 1 AND 33554432
        AND octet_length(snapshot_sha256) = 32
        AND snapshot_sha256 = digest(public_snapshot_bytes, 'sha256')
    ) NOT VALID,
    DROP CONSTRAINT generation_states_tree_hash_check,
    ADD CONSTRAINT generation_states_tree_hash_check CHECK (
        octet_length(tree_summary_bytes) BETWEEN 1 AND 2097152
        AND octet_length(tree_summary_sha256) = 32
        AND tree_summary_sha256 = digest(tree_summary_bytes, 'sha256')
    ) NOT VALID;

-- ============================================================================
-- 2. Monotonic roster_version tracking for paginated getConversationRoster
-- ============================================================================

CREATE TABLE chat.conversation_roster_versions (
    conversation_id UUID PRIMARY KEY,
    roster_version BIGINT NOT NULL DEFAULT 0,
    CONSTRAINT conversation_roster_versions_conversation_fk FOREIGN KEY (conversation_id)
        REFERENCES chat.conversations(conversation_id) ON DELETE CASCADE,
    CONSTRAINT conversation_roster_versions_conversation_id_check CHECK (
        chat.is_uuid_v4(conversation_id)
    ),
    CONSTRAINT conversation_roster_versions_version_check CHECK (
        chat.is_safe_integer(roster_version)
    )
);

INSERT INTO chat.conversation_roster_versions (conversation_id, roster_version)
SELECT conversation_id, 0
  FROM chat.conversations
ON CONFLICT (conversation_id) DO NOTHING;

CREATE OR REPLACE FUNCTION chat.bump_conversation_roster_version()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    target_conversation UUID;
BEGIN
    IF TG_OP = 'DELETE' AND chat.in_conversation_wipe_scope() THEN
        RETURN OLD;
    END IF;
    target_conversation := CASE
        WHEN TG_OP = 'DELETE' THEN OLD.conversation_id
        ELSE NEW.conversation_id
    END;
    IF EXISTS (
        SELECT 1 FROM chat.conversations
         WHERE conversation_id = target_conversation
    ) THEN
        INSERT INTO chat.conversation_roster_versions (conversation_id, roster_version)
        VALUES (target_conversation, 1)
        ON CONFLICT (conversation_id) DO UPDATE
           SET roster_version = chat.conversation_roster_versions.roster_version + 1;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS participants_bump_roster_version ON chat.participants;
CREATE TRIGGER participants_bump_roster_version
AFTER INSERT OR UPDATE OR DELETE ON chat.participants
FOR EACH ROW EXECUTE FUNCTION chat.bump_conversation_roster_version();

DROP TRIGGER IF EXISTS member_devices_bump_roster_version ON chat.member_devices;
CREATE TRIGGER member_devices_bump_roster_version
AFTER INSERT OR UPDATE OR DELETE ON chat.member_devices
FOR EACH ROW EXECUTE FUNCTION chat.bump_conversation_roster_version();

-- ============================================================================
-- 3. Out-of-band epoch RatchetTree storage (blue.catbird.chat.getRatchetTree)
-- ============================================================================

CREATE TABLE chat.epoch_ratchet_trees (
    conversation_id UUID NOT NULL,
    generation BIGINT NOT NULL,
    epoch BIGINT NOT NULL,
    tree_hash BYTEA NOT NULL,
    ratchet_tree_bytes BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (conversation_id, generation, epoch, tree_hash),
    CONSTRAINT epoch_ratchet_trees_conversation_fk FOREIGN KEY (conversation_id)
        REFERENCES chat.conversations(conversation_id) ON DELETE CASCADE,
    CONSTRAINT epoch_ratchet_trees_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT epoch_ratchet_trees_generation_check CHECK (chat.is_safe_integer(generation)),
    CONSTRAINT epoch_ratchet_trees_epoch_check CHECK (chat.is_safe_integer(epoch)),
    CONSTRAINT epoch_ratchet_trees_tree_hash_check CHECK (octet_length(tree_hash) = 32),
    CONSTRAINT epoch_ratchet_trees_bytes_check CHECK (
        octet_length(ratchet_tree_bytes) BETWEEN 1 AND 16777216
    ),
    CONSTRAINT epoch_ratchet_trees_expiry_check CHECK (expires_at >= created_at)
);

CREATE INDEX epoch_ratchet_trees_expires_at_idx
    ON chat.epoch_ratchet_trees (expires_at, conversation_id, generation, epoch);

-- ============================================================================
-- 4. Shared GroupInfo batch Welcome storage & <= 24h channel Welcome TTL
-- ============================================================================

CREATE TABLE chat.welcome_shared_group_info (
    bundle_welcome_id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL,
    transition_id UUID NOT NULL UNIQUE,
    ciphersuite SMALLINT NOT NULL,
    encrypted_group_info_bytes BYTEA NOT NULL,
    encrypted_group_info_sha256 BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT welcome_shared_group_info_conversation_fk FOREIGN KEY (conversation_id)
        REFERENCES chat.conversations(conversation_id),
    CONSTRAINT welcome_shared_group_info_transition_fk FOREIGN KEY (transition_id)
        REFERENCES chat.transitions(transition_id),
    CONSTRAINT welcome_shared_group_info_id_check CHECK (chat.is_uuid_v4(bundle_welcome_id)),
    CONSTRAINT welcome_shared_group_info_conversation_id_check CHECK (
        chat.is_uuid_v4(conversation_id)
    ),
    CONSTRAINT welcome_shared_group_info_transition_id_check CHECK (
        chat.is_uuid_v4(transition_id)
    ),
    CONSTRAINT welcome_shared_group_info_ciphersuite_check CHECK (ciphersuite = 16),
    CONSTRAINT welcome_shared_group_info_bytes_check CHECK (
        octet_length(encrypted_group_info_bytes) BETWEEN 1 AND 4194304
        AND octet_length(encrypted_group_info_sha256) = 32
        AND encrypted_group_info_sha256 = digest(encrypted_group_info_bytes, 'sha256')
    )
);

ALTER TABLE chat.welcome_bundles
    DROP CONSTRAINT IF EXISTS welcome_bundles_transition_id_key,
    ALTER COLUMN wrapper_bytes DROP NOT NULL,
    ADD COLUMN shared_group_info_id UUID REFERENCES chat.welcome_shared_group_info(bundle_welcome_id),
    ADD COLUMN encrypted_group_secrets_bytes BYTEA,
    ADD COLUMN encrypted_group_secrets_sha256 BYTEA,
    ADD COLUMN shared_encrypted_group_info_sha256 BYTEA,
    DROP CONSTRAINT welcome_bundles_artifact_hash_check,
    ADD CONSTRAINT welcome_bundles_artifact_hash_check CHECK (
        (
            shared_group_info_id IS NULL
            AND wrapper_bytes IS NOT NULL
            AND encrypted_group_secrets_bytes IS NULL
            AND encrypted_group_secrets_sha256 IS NULL
            AND shared_encrypted_group_info_sha256 IS NULL
            AND octet_length(wrapper_bytes) BETWEEN 8 AND 4194304
            AND octet_length(wrapper_sha256) = 32
            AND wrapper_sha256 = digest(wrapper_bytes, 'sha256')
        )
        OR (
            shared_group_info_id IS NOT NULL
            AND wrapper_bytes IS NULL
            AND encrypted_group_secrets_bytes IS NOT NULL
            AND octet_length(encrypted_group_secrets_bytes) BETWEEN 32 AND 1048576
            AND octet_length(encrypted_group_secrets_sha256) = 32
            AND encrypted_group_secrets_sha256 = digest(encrypted_group_secrets_bytes, 'sha256')
            AND octet_length(shared_encrypted_group_info_sha256) = 32
            AND octet_length(wrapper_sha256) = 32
        )
    ) NOT VALID;

CREATE UNIQUE INDEX welcome_bundles_single_transition_uq
    ON chat.welcome_bundles (transition_id)
    WHERE shared_group_info_id IS NULL;

CREATE INDEX welcome_bundles_shared_group_info_idx
    ON chat.welcome_bundles (shared_group_info_id)
    WHERE shared_group_info_id IS NOT NULL;

-- Relax the composite FK on `welcome_deliveries` so channel Welcomes can cap
-- `expires_at = LEAST(package.not_after, transition.accepted_at + INTERVAL '24 hours')`
-- while `chat.assert_welcome_mapping` continues enforcing the exact rule per kind.
ALTER TABLE chat.welcome_deliveries
    DROP CONSTRAINT welcome_deliveries_package_identity_fk,
    ADD CONSTRAINT welcome_deliveries_package_identity_fk
        FOREIGN KEY (key_package_ref, recipient_did, recipient_device_id)
        REFERENCES chat.key_packages(key_package_ref, owner_did, owner_device_id) NOT VALID;

-- Allow multi-recipient `signedBatchMembershipFulfillment` transitions to open
-- 1..=64 `application_intervals` rows per `opening_transition_id` by keying
-- each batched interval with its 1:1 `opening_leaf_period_id` (UUIDv4).
ALTER TABLE chat.application_intervals
    DROP CONSTRAINT application_intervals_id_check,
    ADD CONSTRAINT application_intervals_id_check CHECK (
        chat.is_uuid_v4(membership_interval_id)
        AND (
            membership_interval_id = opening_transition_id
            OR membership_interval_id = opening_leaf_period_id
            OR opening_kind = 'directRequest'
        )
    ) NOT VALID;

-- ============================================================================
-- 5. batchMembershipFulfillment transitions, entries, claims & DPoP allowlists
-- ============================================================================

ALTER TABLE chat.transitions
    DROP CONSTRAINT transitions_kind_check,
    ADD CONSTRAINT transitions_kind_check CHECK (
        kind IN (
            'creation', 'commit', 'policy', 'acceptConversation', 'metadata', 'leafRecovery',
            'batchMembershipFulfillment', 'leaveCommit', 'leavePolicy', 'closeConversation',
            'resetActivation', 'directRequestPublication', 'directRequestAcceptance',
            'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove'
        )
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
                'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove'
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
        'blue.catbird.chat.defs#joinRequestApprovedEntry'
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
            'blue.catbird.chat.defs#leaveCommitFulfillmentBody'
        ])
        WHEN 'blue.catbird.chat.withdrawJoinRequest' THEN kind = 'blue.catbird.chat.defs#joinRequestWithdrawBody'
        ELSE FALSE
    END
$$;

ALTER TABLE chat.dpop_replays
    DROP CONSTRAINT IF EXISTS dpop_replays_lxm_check,
    ADD CONSTRAINT dpop_replays_lxm_check CHECK (
        lxm = ANY (ARRAY[
            'blue.catbird.chat.acceptConversation',
            'blue.catbird.chat.acknowledgeWelcome',
            'blue.catbird.chat.activateReset',
            'blue.catbird.chat.approveDevice',
            'blue.catbird.chat.cancelLeafRecovery',
            'blue.catbird.chat.cancelLeave',
            'blue.catbird.chat.closeConversation',
            'blue.catbird.chat.createConversation',
            'blue.catbird.chat.createInviteLink',
            'blue.catbird.chat.deleteBlob',
            'blue.catbird.chat.enrollDevice',
            'blue.catbird.chat.getBlob',
            'blue.catbird.chat.getBlobUsage',
            'blue.catbird.chat.getConversationRoster',
            'blue.catbird.chat.getConversationState',
            'blue.catbird.chat.getConversations',
            'blue.catbird.chat.getDevices',
            'blue.catbird.chat.getEntries',
            'blue.catbird.chat.getLeafRecoveryInbox',
            'blue.catbird.chat.getOwnDevices',
            'blue.catbird.chat.getPendingWelcomes',
            'blue.catbird.chat.getRatchetTree',
            'blue.catbird.chat.getSubscriptionTicket',
            'blue.catbird.chat.listInviteLinks',
            'blue.catbird.chat.listJoinRequests',
            'blue.catbird.chat.listOwnJoinRequests',
            'blue.catbird.chat.prepareBlobUpload',
            'blue.catbird.chat.publishTyping',
            'blue.catbird.chat.rebindDeviceAuthentication',
            'blue.catbird.chat.redeemInviteLink',
            'blue.catbird.chat.rejectWelcome',
            'blue.catbird.chat.replenishKeyPackages',
            'blue.catbird.chat.requestLeafRecovery',
            'blue.catbird.chat.requestLeave',
            'blue.catbird.chat.requestReset',
            'blue.catbird.chat.resolveJoinRequest',
            'blue.catbird.chat.revokeDevice',
            'blue.catbird.chat.revokeInviteLink',
            'blue.catbird.chat.sendMessage',
            'blue.catbird.chat.submitTransition',
            'blue.catbird.chat.uploadBlob',
            'blue.catbird.chat.withdrawJoinRequest'
        ])
    ) NOT VALID;

-- ============================================================================
-- 6. Updated invariant & provenance triggers for Phase 2 channel scaling
-- ============================================================================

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
    max_roster BIGINT;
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
    max_roster := CASE WHEN conversation_kind = 'channel' THEN 2000 ELSE 100 END;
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
        IF current_count < 1 OR current_count > max_roster OR active_admin_count < 1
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

CREATE OR REPLACE FUNCTION chat.assert_leaf_invariants(target_conversation UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    conversation_kind TEXT;
    conversation_lifecycle TEXT;
    current_generation BIGINT;
    max_leaves BIGINT;
    max_leaves_per_did BIGINT;
    configured_channel_limit TEXT;
    active_leaf_count BIGINT;
    expected_leaf_count BIGINT;
    stale_active_leaf_count BIGINT;
    invalid_owner_count BIGINT;
    over_limit_dids BIGINT;
BEGIN
    PERFORM 1 FROM chat.conversations
     WHERE conversation_id = target_conversation
     FOR UPDATE;
    SELECT kind, lifecycle, c.current_generation
      INTO conversation_kind, conversation_lifecycle, current_generation
      FROM chat.conversations c WHERE c.conversation_id = target_conversation;
    max_leaves := CASE WHEN conversation_kind = 'channel' THEN 2000 ELSE 100 END;
    configured_channel_limit := NULLIF(current_setting('chat.channel_max_leaves_per_did', true), '');
    max_leaves_per_did := CASE
        WHEN conversation_kind = 'channel' THEN
            LEAST(GREATEST(COALESCE(configured_channel_limit::BIGINT, 8), 1), 20)
        ELSE 20
    END;
    SELECT s.leaf_count INTO expected_leaf_count
      FROM chat.conversations c
      JOIN chat.generation_states s
        ON s.conversation_id = c.conversation_id
       AND s.generation = c.current_generation
       AND s.state_version = c.current_state_version
     WHERE c.conversation_id = target_conversation;
    SELECT count(*) INTO active_leaf_count
      FROM chat.member_devices
     WHERE conversation_id = target_conversation
       AND generation = current_generation
       AND active;
    SELECT count(*) INTO stale_active_leaf_count
      FROM chat.member_devices
     WHERE conversation_id = target_conversation
       AND generation <> current_generation
       AND active;
    SELECT count(*) INTO invalid_owner_count
      FROM chat.member_devices m
      LEFT JOIN chat.participants p
        ON p.participant_period_id = m.participant_period_id
       AND p.conversation_id = m.conversation_id
     WHERE m.conversation_id = target_conversation
       AND m.generation = current_generation
       AND m.active
       AND ((p.status IS DISTINCT FROM 'active' AND NOT chat.is_authorized_pending_request_leaf(m.leaf_period_id))
            OR NOT p.current_membership
            OR p.user_did IS DISTINCT FROM m.user_did);
    SELECT count(*) INTO over_limit_dids FROM (
        SELECT user_did
          FROM chat.member_devices
         WHERE conversation_id = target_conversation
           AND generation = current_generation AND active
         GROUP BY user_did HAVING count(*) > max_leaves_per_did
    ) limits;
    IF conversation_lifecycle = 'active'
       AND (active_leaf_count < 1 OR active_leaf_count > max_leaves
            OR active_leaf_count IS DISTINCT FROM expected_leaf_count
            OR stale_active_leaf_count <> 0
            OR invalid_owner_count <> 0 OR over_limit_dids <> 0) THEN
        RAISE EXCEPTION 'MLS leaf invariant violated' USING ERRCODE = '23514';
    END IF;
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
        'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove'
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
           END
    ) THEN
        RAISE EXCEPTION 'entry transition mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_metadata_snapshot_mapping(target_transition UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    transition_row chat.transitions%ROWTYPE;
    snapshot_row chat.metadata_snapshots%ROWTYPE;
    prior_snapshot chat.metadata_snapshots%ROWTYPE;
    snapshot_count BIGINT;
    requires_snapshot BOOLEAN;
BEGIN
    SELECT * INTO transition_row
      FROM chat.transitions
     WHERE transition_id = target_transition;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.metadata_snapshots
             WHERE producing_transition_id = target_transition
        ) THEN
            RAISE EXCEPTION 'metadata snapshot transition mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    PERFORM 1 FROM chat.conversations
     WHERE conversation_id = transition_row.conversation_id
     FOR UPDATE;
    requires_snapshot := transition_row.kind IN (
        'creation','commit','metadata','leafRecovery','batchMembershipFulfillment',
        'leaveCommit','resetActivation','directRequestPublication'
    );
    SELECT count(*) INTO snapshot_count
      FROM chat.metadata_snapshots
     WHERE producing_transition_id = target_transition;

    IF NOT requires_snapshot THEN
        IF snapshot_count <> 0 OR transition_row.metadata_snapshot_id IS NOT NULL THEN
            RAISE EXCEPTION 'transition unexpectedly carries metadata snapshot'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    SELECT * INTO snapshot_row
      FROM chat.metadata_snapshots
     WHERE producing_transition_id = target_transition;
    IF snapshot_count <> 1 OR NOT FOUND
       OR transition_row.metadata_snapshot_id IS DISTINCT FROM snapshot_row.metadata_snapshot_id
       OR snapshot_row.conversation_id <> transition_row.conversation_id
       OR snapshot_row.generation <> transition_row.next_generation
       OR snapshot_row.state_version <> transition_row.next_state_version
       OR snapshot_row.created_at <> transition_row.accepted_at THEN
        RAISE EXCEPTION 'metadata snapshot transition mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM chat.transitions origin
          JOIN chat.devices device
            ON device.user_did = origin.actor_did
           AND device.device_id = origin.actor_device_id
           AND device.created_at <= origin.accepted_at
           AND (device.revoked_at IS NULL OR device.revoked_at >= origin.accepted_at)
         WHERE origin.transition_id = snapshot_row.origin_transition_id
           AND origin.conversation_id = snapshot_row.conversation_id
           AND origin.entry_seq = snapshot_row.author_origin_seq
           AND origin.actor_did = snapshot_row.author_did
           AND origin.actor_device_id = snapshot_row.author_device_id
           AND origin.actor_key_id = snapshot_row.author_key_id
           AND origin.actor_auth_generation = snapshot_row.author_auth_generation
           AND origin.actor_role = snapshot_row.author_role
           AND origin.actor_role = 'admin'
           AND origin.actor_device_status = snapshot_row.author_device_status
           AND origin.actor_device_status = 'active'
           AND origin.kind IN ('creation','metadata','resetActivation','directRequestPublication')
    ) THEN
        RAISE EXCEPTION 'metadata author proof mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF transition_row.kind IN ('creation','directRequestPublication') THEN
        IF snapshot_row.metadata_version <> 1
           OR snapshot_row.origin_transition_id <> target_transition
           OR (snapshot_row.avatar_blob_id IS NOT NULL AND (
                snapshot_row.avatar_binding_origin_transition_id <> target_transition
                OR snapshot_row.avatar_binding_metadata_version <> 1
                OR snapshot_row.avatar_binding_owner_did <> snapshot_row.author_did
                OR snapshot_row.avatar_binding_owner_device_id <> snapshot_row.author_device_id
           ))
           OR (snapshot_row.author_did, snapshot_row.author_device_id,
               snapshot_row.author_key_id, snapshot_row.author_auth_generation)
              IS DISTINCT FROM
              (transition_row.actor_did, transition_row.actor_device_id,
               transition_row.actor_key_id, transition_row.actor_auth_generation) THEN
            RAISE EXCEPTION 'creation metadata snapshot mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    SELECT snapshot.* INTO prior_snapshot
      FROM chat.metadata_snapshots snapshot
      JOIN chat.transitions producer
        ON producer.transition_id = snapshot.producing_transition_id
     WHERE snapshot.conversation_id = transition_row.conversation_id
       AND snapshot.generation = transition_row.prior_generation
       AND producer.entry_seq < transition_row.entry_seq
     ORDER BY producer.entry_seq DESC
     LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'metadata predecessor snapshot missing'
            USING ERRCODE = '23514';
    END IF;

    IF transition_row.kind = 'metadata' THEN
        IF snapshot_row.metadata_version <> prior_snapshot.metadata_version + 1
           OR snapshot_row.origin_transition_id <> target_transition
           OR (
                snapshot_row.avatar_blob_id IS NOT DISTINCT FROM prior_snapshot.avatar_blob_id
                AND (snapshot_row.avatar_binding_origin_transition_id,
                     snapshot_row.avatar_binding_metadata_version,
                     snapshot_row.avatar_binding_owner_did,
                     snapshot_row.avatar_binding_owner_device_id)
                    IS DISTINCT FROM
                    (prior_snapshot.avatar_binding_origin_transition_id,
                     prior_snapshot.avatar_binding_metadata_version,
                     prior_snapshot.avatar_binding_owner_did,
                     prior_snapshot.avatar_binding_owner_device_id)
           )
           OR (
                snapshot_row.avatar_blob_id IS DISTINCT FROM prior_snapshot.avatar_blob_id
                AND snapshot_row.avatar_blob_id IS NOT NULL
                AND (snapshot_row.avatar_binding_origin_transition_id,
                     snapshot_row.avatar_binding_metadata_version,
                     snapshot_row.avatar_binding_owner_did,
                     snapshot_row.avatar_binding_owner_device_id)
                    IS DISTINCT FROM
                    (target_transition, snapshot_row.metadata_version,
                     snapshot_row.author_did, snapshot_row.author_device_id)
           )
           OR (snapshot_row.author_did, snapshot_row.author_device_id,
               snapshot_row.author_key_id, snapshot_row.author_auth_generation)
              IS DISTINCT FROM
              (transition_row.actor_did, transition_row.actor_device_id,
               transition_row.actor_key_id, transition_row.actor_auth_generation) THEN
            RAISE EXCEPTION 'metadata update version or author mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF transition_row.kind IN (
        'commit','leafRecovery','batchMembershipFulfillment','leaveCommit'
    ) THEN
        IF (snapshot_row.metadata_version, snapshot_row.origin_transition_id,
            snapshot_row.ciphertext_size,
            snapshot_row.avatar_blob_id, snapshot_row.avatar_ciphertext_sha256,
            snapshot_row.avatar_ciphertext_size, snapshot_row.avatar_purpose,
            snapshot_row.avatar_binding_origin_transition_id,
            snapshot_row.avatar_binding_metadata_version,
            snapshot_row.avatar_binding_owner_did,
            snapshot_row.avatar_binding_owner_device_id,
            snapshot_row.author_did, snapshot_row.author_device_id,
            snapshot_row.author_key_id, snapshot_row.author_public_key,
            snapshot_row.author_auth_generation, snapshot_row.author_origin_seq,
            snapshot_row.author_role, snapshot_row.author_device_status)
           IS DISTINCT FROM
           (prior_snapshot.metadata_version, prior_snapshot.origin_transition_id,
            prior_snapshot.ciphertext_size,
            prior_snapshot.avatar_blob_id, prior_snapshot.avatar_ciphertext_sha256,
            prior_snapshot.avatar_ciphertext_size, prior_snapshot.avatar_purpose,
            prior_snapshot.avatar_binding_origin_transition_id,
            prior_snapshot.avatar_binding_metadata_version,
            prior_snapshot.avatar_binding_owner_did,
            prior_snapshot.avatar_binding_owner_device_id,
            prior_snapshot.author_did, prior_snapshot.author_device_id,
            prior_snapshot.author_key_id, prior_snapshot.author_public_key,
            prior_snapshot.author_auth_generation, prior_snapshot.author_origin_seq,
            prior_snapshot.author_role, prior_snapshot.author_device_status) THEN
            RAISE EXCEPTION 'epoch transition metadata provenance mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF transition_row.kind = 'resetActivation' THEN
        IF NOT (
            (snapshot_row.metadata_version, snapshot_row.origin_transition_id,
             snapshot_row.ciphertext_size,
             snapshot_row.avatar_blob_id, snapshot_row.avatar_ciphertext_sha256,
             snapshot_row.avatar_ciphertext_size, snapshot_row.avatar_purpose,
             snapshot_row.avatar_binding_origin_transition_id,
             snapshot_row.avatar_binding_metadata_version,
             snapshot_row.avatar_binding_owner_did,
             snapshot_row.avatar_binding_owner_device_id,
             snapshot_row.author_did, snapshot_row.author_device_id,
             snapshot_row.author_key_id, snapshot_row.author_public_key,
             snapshot_row.author_auth_generation, snapshot_row.author_origin_seq,
             snapshot_row.author_role, snapshot_row.author_device_status)
            IS NOT DISTINCT FROM
            (prior_snapshot.metadata_version, prior_snapshot.origin_transition_id,
             prior_snapshot.ciphertext_size,
             prior_snapshot.avatar_blob_id, prior_snapshot.avatar_ciphertext_sha256,
             prior_snapshot.avatar_ciphertext_size, prior_snapshot.avatar_purpose,
             prior_snapshot.avatar_binding_origin_transition_id,
             prior_snapshot.avatar_binding_metadata_version,
             prior_snapshot.avatar_binding_owner_did,
             prior_snapshot.avatar_binding_owner_device_id,
             prior_snapshot.author_did, prior_snapshot.author_device_id,
             prior_snapshot.author_key_id, prior_snapshot.author_public_key,
             prior_snapshot.author_auth_generation, prior_snapshot.author_origin_seq,
             prior_snapshot.author_role, prior_snapshot.author_device_status)
            OR (
                snapshot_row.metadata_version = prior_snapshot.metadata_version + 1
                AND snapshot_row.origin_transition_id = target_transition
                AND snapshot_row.avatar_blob_id IS NULL
                AND snapshot_row.author_did = transition_row.actor_did
                AND snapshot_row.author_device_id = transition_row.actor_device_id
                AND snapshot_row.author_key_id = transition_row.actor_key_id
                AND snapshot_row.author_auth_generation = transition_row.actor_auth_generation
            )
        ) THEN
            RAISE EXCEPTION 'reset metadata snapshot mismatch'
                USING ERRCODE = '23514';
        END IF;
    END IF;
END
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

CREATE OR REPLACE FUNCTION chat.assert_member_interval_mapping(target_leaf UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    member_row chat.member_devices%ROWTYPE;
    interval_row chat.application_intervals%ROWTYPE;
    opening_transition chat.transitions%ROWTYPE;
    closing_transition chat.transitions%ROWTYPE;
BEGIN
    SELECT * INTO member_row
      FROM chat.member_devices
     WHERE leaf_period_id = target_leaf;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.application_intervals
             WHERE opening_leaf_period_id = target_leaf
                OR closing_leaf_period_id = target_leaf
        ) THEN
            RAISE EXCEPTION 'leaf interval mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    PERFORM 1 FROM chat.conversations
     WHERE conversation_id = member_row.conversation_id
     FOR UPDATE;
    SELECT * INTO interval_row
      FROM chat.application_intervals
     WHERE opening_leaf_period_id = target_leaf;
    IF NOT FOUND
       OR (interval_row.conversation_id, interval_row.generation,
           interval_row.recipient_did, interval_row.recipient_device_id,
           interval_row.opening_state_version, interval_row.opening_transition_id,
           interval_row.start_seq)
          IS DISTINCT FROM
          (member_row.conversation_id, member_row.generation,
           member_row.user_did, member_row.device_id,
           member_row.joined_state_version, member_row.joined_transition_id,
           member_row.joined_seq)
       OR member_row.active IS DISTINCT FROM (interval_row.terminal_seq IS NULL)
       OR member_row.created_at <> interval_row.created_at THEN
        RAISE EXCEPTION 'leaf interval mapping mismatch'
            USING ERRCODE = '23514';
    END IF;

    SELECT * INTO opening_transition
      FROM chat.transitions
     WHERE transition_id = member_row.joined_transition_id;
    IF NOT FOUND
       OR opening_transition.conversation_id <> member_row.conversation_id
       OR opening_transition.entry_seq <> member_row.joined_seq
       OR member_row.created_at <> opening_transition.accepted_at
       OR NOT EXISTS (
            SELECT 1
              FROM chat.generation_states state
             WHERE state.conversation_id = member_row.conversation_id
               AND state.generation = member_row.generation
               AND state.state_version = member_row.joined_state_version
               AND state.producing_transition_id = member_row.joined_transition_id
       )
       OR NOT EXISTS (
            SELECT 1
              FROM chat.participants participant
             WHERE participant.participant_period_id = member_row.participant_period_id
               AND participant.conversation_id = member_row.conversation_id
               AND participant.user_did = member_row.user_did
               AND (participant.status = 'active'
                    OR chat.direct_request_leaf_has_provenance(member_row.leaf_period_id))
               AND participant.created_at <= opening_transition.accepted_at
               AND (participant.accepted_at IS NULL
                    OR participant.accepted_at <= opening_transition.accepted_at
                    OR chat.direct_request_leaf_has_provenance(member_row.leaf_period_id))
               AND (participant.removed_at IS NULL
                    OR participant.removed_at >= opening_transition.accepted_at)
       )
       OR NOT EXISTS (
            SELECT 1
              FROM chat.devices device
             WHERE device.user_did = member_row.user_did
               AND device.device_id = member_row.device_id
               AND device.created_at <= opening_transition.accepted_at
               AND (device.revoked_at IS NULL
                    OR device.revoked_at >= opening_transition.accepted_at)
       )
       OR NOT EXISTS (
            SELECT 1
              FROM chat.device_keys device_key
             WHERE device_key.user_did = member_row.user_did
               AND device_key.device_id = member_row.device_id
               AND device_key.key_id = member_row.leaf_key_id
               AND device_key.signing_public_key = member_row.leaf_signature_key
               AND device_key.created_at <= opening_transition.accepted_at
               AND (device_key.revoked_at IS NULL
                    OR device_key.revoked_at >= opening_transition.accepted_at)
       ) THEN
        RAISE EXCEPTION 'leaf opening provenance mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF opening_transition.kind = 'directRequestPublication' THEN
        IF interval_row.opening_kind <> 'directRequest'
           OR NOT chat.direct_request_leaf_has_provenance(member_row.leaf_period_id) THEN
            RAISE EXCEPTION 'request leaf opening provenance mismatch' USING ERRCODE = '23514';
        END IF;
    ELSIF member_row.origin = 'genesis' THEN
        IF member_row.join_key_package_ref IS NOT NULL
           OR interval_row.opening_kind NOT IN ('creation','reset')
           OR ((interval_row.opening_kind = 'creation')
               <> (opening_transition.kind = 'creation'))
           OR ((interval_row.opening_kind = 'reset')
               <> (opening_transition.kind = 'resetActivation'))
           OR (member_row.user_did, member_row.device_id)
              IS DISTINCT FROM
              (opening_transition.actor_did, opening_transition.actor_device_id)
           OR (member_row.leaf_key_id, member_row.leaf_auth_generation)
              IS DISTINCT FROM
              (opening_transition.actor_key_id, opening_transition.actor_auth_generation) THEN
            RAISE EXCEPTION 'genesis leaf provenance mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        IF interval_row.opening_kind <> 'add'
           OR opening_transition.kind NOT IN ('leafRecovery', 'batchMembershipFulfillment')
           OR NOT EXISTS (
                SELECT 1
                  FROM chat.key_packages package
                 WHERE package.key_package_ref = member_row.join_key_package_ref
                   AND package.owner_did = member_row.user_did
                   AND package.owner_device_id = member_row.device_id
                   AND package.owner_key_id = member_row.leaf_key_id
                   AND package.owner_auth_generation = member_row.leaf_auth_generation
                   AND package.status = 'consumed'
                   AND package.terminal_transition_id = member_row.joined_transition_id
           ) THEN
            RAISE EXCEPTION 'KeyPackage leaf provenance mismatch'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    IF NOT member_row.active THEN
        SELECT * INTO closing_transition
          FROM chat.transitions
         WHERE transition_id = member_row.removed_transition_id;
        IF NOT FOUND
           OR interval_row.closing_leaf_period_id <> member_row.leaf_period_id
           OR interval_row.closing_state_version <> member_row.removed_state_version
           OR interval_row.closing_transition_id <> member_row.removed_transition_id
           OR interval_row.terminal_seq <> member_row.removed_seq
           OR interval_row.removed_at <> member_row.removed_at
           OR member_row.removed_at <> closing_transition.accepted_at
           OR (
                interval_row.closing_kind IN ('reset','directRequest')
                AND NOT (
                    closing_transition.kind = CASE interval_row.closing_kind
                        WHEN 'reset' THEN 'resetActivation'
                        ELSE 'directRequestPublication'
                    END
                    AND closing_transition.retired_generation = member_row.generation
                    AND closing_transition.retired_state_version = member_row.removed_state_version
                )
           )
           OR (
                interval_row.closing_kind NOT IN ('reset','directRequest')
                AND NOT (
                    closing_transition.conversation_id = member_row.conversation_id
                    AND closing_transition.next_generation = member_row.generation
                    AND closing_transition.next_state_version = member_row.removed_state_version
                )
           )
           OR NOT EXISTS (
                SELECT 1
                  FROM chat.generation_states state
                 WHERE state.conversation_id = member_row.conversation_id
                   AND state.generation = member_row.generation
                   AND state.state_version = member_row.removed_state_version
                   AND state.producing_transition_id = member_row.removed_transition_id
           ) THEN
            RAISE EXCEPTION 'leaf closing provenance mismatch'
                USING ERRCODE = '23514';
        END IF;
    END IF;
END
$$;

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
                 AND transition.kind IN ('leafRecovery', 'batchMembershipFulfillment')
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
                 AND transition.kind IN ('commit', 'leaveCommit', 'batchMembershipFulfillment'))
                OR
                (interval_row.closing_kind = 'replace'
                 AND transition.kind IN ('leafRecovery', 'batchMembershipFulfillment'))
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
       AND interval_row.closing_kind IN ('remove','replace','reset','directRequest')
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

CREATE OR REPLACE FUNCTION chat.assert_welcome_mapping(target_welcome UUID)
RETURNS void
LANGUAGE plpgsql
-- The mapping check joins seven tables by key. Keep the written join order: searching
-- for another one costs hundreds of milliseconds per call and finds nothing better.
SET join_collapse_limit = 1
AS $$
DECLARE
    bundle_conversation UUID;
    conversation_kind TEXT;
BEGIN
    SELECT conversation_id INTO bundle_conversation
      FROM chat.welcome_bundles
     WHERE welcome_id = target_welcome;
    IF NOT FOUND THEN
        IF EXISTS (SELECT 1 FROM chat.welcome_deliveries WHERE welcome_id = target_welcome) THEN
            RAISE EXCEPTION 'Welcome recovery fulfillment mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    SELECT kind INTO conversation_kind
      FROM chat.conversations
     WHERE conversation_id = bundle_conversation
     FOR UPDATE;

    IF NOT EXISTS (
        SELECT 1
          FROM chat.welcome_bundles bundle
          JOIN chat.welcome_deliveries delivery
            ON delivery.welcome_id = bundle.welcome_id
          JOIN chat.leaf_recovery_requests request
            ON request.recovery_request_id = delivery.recovery_request_id
          JOIN chat.key_package_reservations reservation
            ON reservation.recovery_request_id = request.recovery_request_id
           AND reservation.key_package_ref = delivery.key_package_ref
           AND reservation.recipient_did = delivery.recipient_did
           AND reservation.recipient_device_id = delivery.recipient_device_id
          JOIN chat.key_packages package
            ON package.key_package_ref = delivery.key_package_ref
           AND package.owner_did = delivery.recipient_did
           AND package.owner_device_id = delivery.recipient_device_id
          JOIN chat.transitions transition
            ON transition.transition_id = bundle.transition_id
           AND transition.conversation_id = bundle.conversation_id
           AND transition.entry_seq = bundle.entry_seq
          JOIN chat.entries entry
            ON entry.conversation_id = transition.conversation_id
           AND entry.seq = transition.entry_seq
           AND entry.transition_id = transition.transition_id
         WHERE bundle.welcome_id = target_welcome
           AND (
                (transition.kind = 'leafRecovery'
                 AND entry.entry_kind = 'blue.catbird.chat.defs#leafRecoveryFulfillmentEntry'
                 AND bundle.shared_group_info_id IS NULL)
                OR
                (transition.kind = 'batchMembershipFulfillment'
                 AND entry.entry_kind = 'blue.catbird.chat.defs#batchMembershipFulfillmentEntry'
                 AND bundle.shared_group_info_id IS NOT NULL
                 AND EXISTS (
                     SELECT 1 FROM chat.welcome_shared_group_info sgi
                      WHERE sgi.bundle_welcome_id = bundle.shared_group_info_id
                        AND sgi.conversation_id = bundle.conversation_id
                        AND sgi.transition_id = bundle.transition_id
                        AND sgi.encrypted_group_info_sha256
                            = bundle.shared_encrypted_group_info_sha256
                 ))
           )
           AND request.conversation_id = bundle.conversation_id
           AND request.generation = transition.prior_generation
           AND (
                ((request.recovery_kind = 'joinAdd' OR conversation_kind = 'channel')
                 AND transition.prior_state_version >= request.bound_state_version)
                OR (request.recovery_kind <> 'joinAdd'
                    AND conversation_kind <> 'channel'
                    AND transition.prior_state_version = request.bound_state_version)
           )
           AND request.status = 'fulfilled'
           AND request.fulfilling_transition_id = bundle.transition_id
           AND request.terminal_at = transition.accepted_at
           AND transition.accepted_at < request.expires_at
           AND request.requester_did = delivery.recipient_did
           AND request.requester_device_id = delivery.recipient_device_id
           AND reservation.conversation_id = request.conversation_id
           AND reservation.generation = request.generation
           AND reservation.requester_did = request.requester_did
           AND reservation.requester_device_id = request.requester_device_id
           AND reservation.requester_key_id = request.requester_key_id
           AND reservation.requester_auth_generation = request.requester_auth_generation
           AND reservation.bound_state_version = request.bound_state_version
           AND reservation.bound_group_id = request.bound_group_id
           AND reservation.bound_epoch = request.bound_epoch
           AND reservation.bound_group_context_hash = request.bound_group_context_hash
           AND reservation.bound_confirmation_tag = request.bound_confirmation_tag
           AND reservation.expires_at = request.expires_at
           AND reservation.status = 'consumed'
           AND reservation.consumed_transition_id = bundle.transition_id
           AND reservation.terminal_at = transition.accepted_at
           AND package.status = 'consumed'
           AND package.terminal_transition_id = bundle.transition_id
           AND package.terminal_at = transition.accepted_at
           AND transition.accepted_at < package.not_after
           AND (
                (conversation_kind = 'channel'
                 AND delivery.expires_at = LEAST(
                     package.not_after,
                     transition.accepted_at + INTERVAL '24 hours'
                 ))
                OR (conversation_kind <> 'channel'
                    AND delivery.expires_at = package.not_after)
           )
           AND bundle.created_at = transition.accepted_at
           AND bundle.generation = transition.next_generation
           AND bundle.state_version = transition.next_state_version
    ) THEN
        RAISE EXCEPTION 'Welcome recovery fulfillment mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_recovery_fulfillment_mapping(target_request uuid)
RETURNS void
LANGUAGE plpgsql
AS $function$
DECLARE
    request_row chat.leaf_recovery_requests%ROWTYPE;
    reservation_row chat.key_package_reservations%ROWTYPE;
    package_row chat.key_packages%ROWTYPE;
    terminal_transition chat.transitions%ROWTYPE;
    conversation_kind TEXT;
    delivery_count BIGINT;
    linked_welcome UUID;
    expected_ttl INTERVAL;
BEGIN
    SELECT * INTO request_row
      FROM chat.leaf_recovery_requests
     WHERE recovery_request_id = target_request;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.welcome_deliveries
             WHERE recovery_request_id = target_request
        ) THEN
            RAISE EXCEPTION 'Welcome recovery fulfillment mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    SELECT kind INTO conversation_kind
      FROM chat.conversations
     WHERE conversation_id = request_row.conversation_id
     FOR UPDATE;
    SELECT * INTO reservation_row
      FROM chat.key_package_reservations
     WHERE recovery_request_id = target_request;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Welcome recovery fulfillment mismatch'
            USING ERRCODE = '23514';
    END IF;
    SELECT * INTO package_row
      FROM chat.key_packages
     WHERE key_package_ref = reservation_row.key_package_ref
       AND owner_did = reservation_row.recipient_did
       AND owner_device_id = reservation_row.recipient_device_id;
    expected_ttl := CASE
        WHEN request_row.recovery_kind = 'joinAdd' THEN INTERVAL '7 days'
        ELSE INTERVAL '5 minutes'
    END;
    IF NOT FOUND
       OR reservation_row.conversation_id <> request_row.conversation_id
       OR reservation_row.generation <> request_row.generation
       OR reservation_row.requester_did <> request_row.requester_did
       OR reservation_row.requester_device_id <> request_row.requester_device_id
       OR reservation_row.requester_key_id <> request_row.requester_key_id
       OR reservation_row.requester_auth_generation <> request_row.requester_auth_generation
       OR reservation_row.recipient_did <> request_row.requester_did
       OR reservation_row.recipient_device_id <> request_row.requester_device_id
       OR reservation_row.bound_state_version <> request_row.bound_state_version
       OR reservation_row.bound_group_id <> request_row.bound_group_id
       OR reservation_row.bound_epoch <> request_row.bound_epoch
       OR reservation_row.bound_group_context_hash <> request_row.bound_group_context_hash
       OR reservation_row.bound_confirmation_tag <> request_row.bound_confirmation_tag
       OR reservation_row.created_at <> request_row.requested_at
       OR reservation_row.expires_at <> request_row.expires_at
       OR reservation_row.expires_at
          <> LEAST(reservation_row.created_at + expected_ttl, package_row.not_after)
       OR NOT EXISTS (
            SELECT 1 FROM chat.participants participant
             WHERE participant.conversation_id = request_row.conversation_id
               AND participant.user_did = request_row.requester_did
               AND participant.status = 'active'
               AND participant.created_at <= request_row.requested_at
               AND (participant.accepted_at IS NULL
                    OR participant.accepted_at <= request_row.requested_at)
               AND (participant.removed_at IS NULL
                    OR participant.removed_at >= request_row.requested_at)
       )
       OR NOT EXISTS (
            SELECT 1
              FROM chat.devices device
              JOIN chat.device_keys device_key
                ON device_key.user_did = device.user_did
               AND device_key.device_id = device.device_id
               AND device_key.key_id = request_row.requester_key_id
             WHERE device.user_did = request_row.requester_did
               AND device.device_id = request_row.requester_device_id
               AND device.created_at <= request_row.requested_at
               AND (device.revoked_at IS NULL
                    OR device.revoked_at >= request_row.requested_at)
               AND device_key.created_at <= request_row.requested_at
               AND (device_key.revoked_at IS NULL
                    OR device_key.revoked_at >= request_row.requested_at)
       )
       OR NOT EXISTS (
            SELECT 1 FROM chat.generation_states state
             WHERE state.conversation_id = request_row.conversation_id
               AND state.generation = request_row.generation
               AND state.state_version = request_row.bound_state_version
               AND state.created_at <= request_row.requested_at
       )
       OR (
            request_row.recovery_kind = 'replace'
            AND NOT EXISTS (
                SELECT 1 FROM chat.member_devices member
                 WHERE member.leaf_period_id = request_row.replaced_leaf_period_id
                   AND member.conversation_id = request_row.conversation_id
                   AND member.generation = request_row.generation
                   AND member.user_did = request_row.requester_did
                   AND member.device_id = request_row.requester_device_id
                   AND member.joined_state_version <= request_row.bound_state_version
                   AND (member.removed_state_version IS NULL
                        OR member.removed_state_version > request_row.bound_state_version)
            )
       )
       OR (
            request_row.recovery_kind IN ('add', 'joinAdd')
            AND EXISTS (
                SELECT 1 FROM chat.member_devices member
                 WHERE member.conversation_id = request_row.conversation_id
                   AND member.generation = request_row.generation
                   AND member.user_did = request_row.requester_did
                   AND member.device_id = request_row.requester_device_id
                   AND member.joined_state_version <= request_row.bound_state_version
                   AND (member.removed_state_version IS NULL
                        OR member.removed_state_version > request_row.bound_state_version)
            )
       )
    THEN
        RAISE EXCEPTION 'recovery request reservation mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
    SELECT count(*) INTO delivery_count
      FROM chat.welcome_deliveries
     WHERE recovery_request_id = target_request;
    SELECT welcome_id INTO linked_welcome
      FROM chat.welcome_deliveries
     WHERE recovery_request_id = target_request
     LIMIT 1;

    IF request_row.status = 'fulfilled' THEN
        SELECT * INTO terminal_transition
          FROM chat.transitions
         WHERE transition_id = request_row.fulfilling_transition_id;
        IF delivery_count <> 1
           OR NOT FOUND
           OR terminal_transition.kind NOT IN ('leafRecovery', 'batchMembershipFulfillment')
           OR terminal_transition.conversation_id <> request_row.conversation_id
           OR terminal_transition.prior_generation <> request_row.generation
           OR NOT (
                ((request_row.recovery_kind = 'joinAdd' OR conversation_kind = 'channel')
                 AND terminal_transition.prior_state_version >= request_row.bound_state_version)
                OR (request_row.recovery_kind <> 'joinAdd'
                    AND conversation_kind <> 'channel'
                    AND terminal_transition.prior_state_version = request_row.bound_state_version)
           )
           OR terminal_transition.accepted_at <> request_row.terminal_at
           OR request_row.terminal_at >= request_row.expires_at
           OR reservation_row.status <> 'consumed'
           OR reservation_row.consumed_transition_id
              IS DISTINCT FROM request_row.fulfilling_transition_id
           OR reservation_row.terminal_at <> request_row.terminal_at
           OR reservation_row.terminal_transition_id IS NOT NULL
           OR reservation_row.terminal_revocation_id IS NOT NULL
           OR reservation_row.terminal_request_digest IS NOT NULL
           OR package_row.status <> 'consumed'
           OR package_row.terminal_transition_id
              IS DISTINCT FROM request_row.fulfilling_transition_id
           OR package_row.terminal_revocation_id IS NOT NULL
           OR package_row.terminal_at <> request_row.terminal_at
           OR request_row.terminal_at >= package_row.not_after THEN
            RAISE EXCEPTION 'Welcome recovery fulfillment mismatch'
                USING ERRCODE = '23514';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM chat.member_devices member
             WHERE member.conversation_id = request_row.conversation_id
               AND member.generation = request_row.generation
               AND member.user_did = request_row.requester_did
               AND member.device_id = request_row.requester_device_id
               AND member.origin = 'keyPackage'
               AND member.join_key_package_ref = reservation_row.key_package_ref
               AND member.joined_transition_id = request_row.fulfilling_transition_id
               AND (
                    (request_row.recovery_kind IN ('add', 'joinAdd'))
                    OR (request_row.recovery_kind = 'replace'
                        AND EXISTS (
                            SELECT 1 FROM chat.member_devices replaced
                             WHERE replaced.leaf_period_id = request_row.replaced_leaf_period_id
                               AND replaced.removed_transition_id
                                   = request_row.fulfilling_transition_id
                        ))
               )
        ) THEN
            RAISE EXCEPTION 'recovery fulfillment leaf kind mismatch'
                USING ERRCODE = '23514';
        END IF;
        PERFORM chat.assert_welcome_mapping(linked_welcome);
    ELSIF request_row.status = 'open' THEN
        IF delivery_count <> 0
           OR reservation_row.status <> 'active'
           OR reservation_row.consumed_transition_id IS NOT NULL
           OR reservation_row.terminal_transition_id IS NOT NULL
           OR reservation_row.terminal_revocation_id IS NOT NULL
           OR reservation_row.terminal_request_digest IS NOT NULL
           OR package_row.status <> 'reserved'
           OR package_row.terminal_transition_id IS NOT NULL
           OR package_row.terminal_revocation_id IS NOT NULL THEN
            RAISE EXCEPTION 'recovery request reservation mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF request_row.status = 'cancelled' THEN
        IF delivery_count <> 0
           OR reservation_row.status <> 'released'
           OR reservation_row.consumed_transition_id IS NOT NULL
           OR reservation_row.terminal_transition_id IS NOT NULL
           OR reservation_row.terminal_revocation_id IS NOT NULL
           OR reservation_row.terminal_request_digest
              IS DISTINCT FROM request_row.terminal_request_digest
           OR reservation_row.terminal_at <> request_row.terminal_at
           OR chat.recovery_released_package_has_valid_current_mapping(target_request) IS NOT TRUE THEN
            RAISE EXCEPTION 'recovery request reservation mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF request_row.status = 'superseded' THEN
        IF request_row.terminal_transition_id IS NOT NULL THEN
            SELECT * INTO terminal_transition
              FROM chat.transitions
             WHERE transition_id = request_row.terminal_transition_id;
            IF NOT FOUND
               OR terminal_transition.conversation_id <> request_row.conversation_id
               OR terminal_transition.prior_generation <> request_row.generation
               OR NOT (
                    ((request_row.recovery_kind = 'joinAdd' OR conversation_kind = 'channel')
                     AND terminal_transition.prior_state_version >= request_row.bound_state_version)
                    OR (request_row.recovery_kind <> 'joinAdd'
                        AND conversation_kind <> 'channel'
                        AND terminal_transition.prior_state_version = request_row.bound_state_version)
               )
               OR terminal_transition.accepted_at <> request_row.terminal_at THEN
                RAISE EXCEPTION 'recovery superseding transition mismatch'
                    USING ERRCODE = '23514';
            END IF;
        END IF;
        IF delivery_count <> 0
           OR reservation_row.status <> 'released'
           OR reservation_row.consumed_transition_id IS NOT NULL
           OR reservation_row.terminal_transition_id
              IS DISTINCT FROM request_row.terminal_transition_id
           OR reservation_row.terminal_revocation_id
              IS DISTINCT FROM request_row.terminal_revocation_id
           OR reservation_row.terminal_request_digest IS NOT NULL
           OR reservation_row.terminal_at <> request_row.terminal_at
           OR (
                request_row.terminal_revocation_id IS NOT NULL
                AND (
                    package_row.status <> 'revoked'
                    OR package_row.terminal_revocation_id
                       IS DISTINCT FROM request_row.terminal_revocation_id
                    OR package_row.terminal_at <> request_row.terminal_at
                )
           )
           OR (
                request_row.terminal_transition_id IS NOT NULL
                AND chat.recovery_released_package_has_valid_current_mapping(target_request) IS NOT TRUE
           ) THEN
            RAISE EXCEPTION 'recovery request reservation mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF request_row.status = 'expired' THEN
        IF delivery_count <> 0
           OR reservation_row.status <> 'expired'
           OR reservation_row.consumed_transition_id IS NOT NULL
           OR reservation_row.terminal_transition_id IS NOT NULL
           OR reservation_row.terminal_revocation_id IS NOT NULL
           OR reservation_row.terminal_request_digest IS NOT NULL
           OR reservation_row.terminal_at <> request_row.expires_at
           OR (
                (request_row.expires_at = package_row.not_after
                    AND (package_row.status <> 'expired'
                         OR package_row.terminal_at <> package_row.not_after))
                OR (request_row.expires_at < package_row.not_after
                    AND chat.recovery_released_package_has_valid_current_mapping(target_request) IS NOT TRUE)
           ) THEN
            RAISE EXCEPTION 'recovery request reservation mapping mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'Welcome recovery fulfillment mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$function$;

CREATE OR REPLACE FUNCTION chat.recovery_released_package_has_valid_current_mapping(target_request UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $released_package$
DECLARE
    retained chat.key_package_reservations%ROWTYPE;
    package_row chat.key_packages%ROWTYPE;
    active_count BIGINT;
    consumed_count BIGINT;
BEGIN
    SELECT * INTO retained FROM chat.key_package_reservations
     WHERE recovery_request_id = target_request;
    IF NOT FOUND OR retained.terminal_at IS NULL
       OR retained.status NOT IN ('released', 'expired')
       OR retained.consumed_transition_id IS NOT NULL
       OR retained.terminal_revocation_id IS NOT NULL THEN
        RETURN FALSE;
    END IF;
    SELECT * INTO package_row FROM chat.key_packages
     WHERE key_package_ref = retained.key_package_ref;
    IF NOT FOUND
       OR (package_row.owner_did, package_row.owner_device_id,
           package_row.owner_key_id, package_row.owner_auth_generation)
          IS DISTINCT FROM
          (retained.requester_did, retained.requester_device_id,
           retained.requester_key_id, retained.requester_auth_generation)
       OR (package_row.owner_did, package_row.owner_device_id)
          IS DISTINCT FROM (retained.recipient_did, retained.recipient_device_id)
       OR retained.terminal_at >= package_row.not_after THEN
        RETURN FALSE;
    END IF;

    SELECT count(*) FILTER (WHERE status = 'active'),
           count(*) FILTER (WHERE status = 'consumed'
                AND consumed_transition_id = package_row.terminal_transition_id)
      INTO active_count, consumed_count
      FROM chat.key_package_reservations
     WHERE key_package_ref = package_row.key_package_ref;
    IF (package_row.status = 'reserved' AND active_count <> 1)
       OR (package_row.status <> 'reserved' AND active_count <> 0)
       OR (package_row.status = 'consumed' AND consumed_count <> 1) THEN
        RETURN FALSE;
    END IF;

    IF package_row.status = 'available' THEN
        RETURN package_row.terminal_transition_id IS NULL
           AND package_row.terminal_revocation_id IS NULL
           AND package_row.terminal_at IS NULL;
    ELSIF package_row.status = 'expired' THEN
        RETURN package_row.terminal_transition_id IS NULL
           AND package_row.terminal_revocation_id IS NULL
           AND package_row.terminal_at IS NOT DISTINCT FROM package_row.not_after
           AND package_row.terminal_at >= retained.terminal_at;
    ELSIF package_row.status = 'revoked' THEN
        RETURN package_row.terminal_transition_id IS NULL
           AND package_row.terminal_revocation_id IS NOT NULL
           AND package_row.terminal_at >= retained.terminal_at
           AND package_row.terminal_at < package_row.not_after
           AND EXISTS (
                SELECT 1 FROM chat.device_revocations revocation
                 WHERE revocation.revocation_id = package_row.terminal_revocation_id
                   AND revocation.target_did = package_row.owner_did
                   AND revocation.target_device_id = package_row.owner_device_id
                   AND revocation.target_auth_generation = package_row.owner_auth_generation
                   AND revocation.accepted_at = package_row.terminal_at
           );
    ELSIF package_row.status NOT IN ('reserved', 'consumed') THEN
        RETURN FALSE;
    END IF;

    RETURN EXISTS (
        SELECT 1
          FROM chat.key_package_reservations current_reservation
          JOIN chat.leaf_recovery_requests current_request
            ON current_request.recovery_request_id = current_reservation.recovery_request_id
           AND current_request.reservation_request_id = current_reservation.recovery_request_id
          JOIN chat.conversations current_conv
            ON current_conv.conversation_id = current_request.conversation_id
         WHERE current_reservation.key_package_ref = package_row.key_package_ref
           AND current_reservation.recovery_request_id <> retained.recovery_request_id
           AND current_reservation.requester_did = package_row.owner_did
           AND current_reservation.requester_device_id = package_row.owner_device_id
           AND current_reservation.requester_key_id = package_row.owner_key_id
           AND current_reservation.requester_auth_generation = package_row.owner_auth_generation
           AND current_reservation.recipient_did = package_row.owner_did
           AND current_reservation.recipient_device_id = package_row.owner_device_id
           AND current_reservation.purpose = 'leafRecovery'
           AND current_reservation.created_at >= retained.terminal_at
           AND current_reservation.created_at < current_reservation.expires_at
           AND current_reservation.expires_at = LEAST(
                current_reservation.created_at + CASE
                    WHEN current_request.recovery_kind = 'joinAdd' THEN INTERVAL '7 days'
                    ELSE INTERVAL '5 minutes'
                END,
                package_row.not_after
           )
           AND (current_request.conversation_id, current_request.generation,
                current_request.requester_did, current_request.requester_device_id,
                current_request.requester_key_id, current_request.requester_auth_generation,
                current_request.bound_state_version, current_request.bound_group_id,
                current_request.bound_epoch, current_request.bound_group_context_hash,
                current_request.bound_confirmation_tag, current_request.requested_at,
                current_request.expires_at)
               = (current_reservation.conversation_id, current_reservation.generation,
                  current_reservation.requester_did, current_reservation.requester_device_id,
                  current_reservation.requester_key_id, current_reservation.requester_auth_generation,
                  current_reservation.bound_state_version, current_reservation.bound_group_id,
                  current_reservation.bound_epoch, current_reservation.bound_group_context_hash,
                  current_reservation.bound_confirmation_tag, current_reservation.created_at,
                  current_reservation.expires_at)
           AND current_reservation.terminal_transition_id IS NULL
           AND current_reservation.terminal_revocation_id IS NULL
           AND current_reservation.terminal_request_digest IS NULL
           AND current_request.terminal_transition_id IS NULL
           AND current_request.terminal_revocation_id IS NULL
           AND current_request.terminal_request_digest IS NULL
           AND (
                (package_row.status = 'reserved'
                    AND package_row.terminal_transition_id IS NULL
                    AND package_row.terminal_revocation_id IS NULL
                    AND package_row.terminal_at IS NULL
                    AND current_reservation.status = 'active'
                    AND current_reservation.consumed_transition_id IS NULL
                    AND current_reservation.terminal_at IS NULL
                    AND current_request.status = 'open'
                    AND current_request.fulfilling_transition_id IS NULL
                    AND current_request.terminal_at IS NULL)
                OR
                (package_row.status = 'consumed'
                    AND package_row.terminal_transition_id IS NOT NULL
                    AND package_row.terminal_revocation_id IS NULL
                    AND package_row.terminal_at >= retained.terminal_at
                    AND package_row.terminal_at < package_row.not_after
                    AND current_reservation.status = 'consumed'
                    AND current_reservation.consumed_transition_id = package_row.terminal_transition_id
                    AND current_reservation.terminal_at = package_row.terminal_at
                    AND current_reservation.terminal_at >= current_reservation.created_at
                    AND current_reservation.terminal_at < current_reservation.expires_at
                    AND current_request.status = 'fulfilled'
                    AND current_request.fulfilling_transition_id = package_row.terminal_transition_id
                    AND current_request.terminal_at = package_row.terminal_at
                    AND EXISTS (
                        SELECT 1 FROM chat.transitions transition
                         WHERE transition.transition_id = package_row.terminal_transition_id
                           AND transition.kind IN ('leafRecovery', 'batchMembershipFulfillment')
                           AND transition.conversation_id = current_reservation.conversation_id
                           AND transition.prior_generation = current_reservation.generation
                           AND (
                                ((current_request.recovery_kind = 'joinAdd'
                                  OR current_conv.kind = 'channel')
                                 AND transition.prior_state_version >= current_reservation.bound_state_version)
                                OR (current_request.recovery_kind <> 'joinAdd'
                                    AND current_conv.kind <> 'channel'
                                    AND transition.prior_state_version = current_reservation.bound_state_version)
                           )
                           AND transition.accepted_at = package_row.terminal_at
                    ))
           )
    );
END
$released_package$;

CREATE OR REPLACE FUNCTION chat.assert_recovery_work_integrity(target_welcome UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    disposition_row RECORD;
    work_row chat.recovery_work_items%ROWTYPE;
    source_count BIGINT;
    exact_count BIGINT;
BEGIN
    SELECT disposition.winner_kind,
           disposition.terminal_at AS disposition_terminal_at,
           delivery.recipient_did,
           delivery.recipient_device_id,
           bundle.conversation_id,
           bundle.generation,
           bundle.state_version,
           bundle.group_id,
           bundle.epoch,
           bundle.group_context_hash,
           bundle.confirmation_tag
      INTO disposition_row
      FROM chat.welcome_dispositions disposition
      JOIN chat.welcome_deliveries delivery
        ON delivery.welcome_id = disposition.welcome_id
      JOIN chat.welcome_bundles bundle
        ON bundle.welcome_id = delivery.welcome_id
     WHERE disposition.welcome_id = target_welcome
     FOR UPDATE OF delivery;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.recovery_work_items work
             WHERE work.source_id = target_welcome
        ) THEN
            RAISE EXCEPTION 'recovery work has no Welcome disposition source'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    SELECT count(*) INTO source_count
      FROM chat.recovery_work_items work
     WHERE work.source_id = target_welcome;

    IF disposition_row.winner_kind IN ('expired','rejected') THEN
        SELECT count(*) INTO exact_count
          FROM chat.recovery_work_items work
          JOIN chat.generation_states state
            ON state.conversation_id = work.conversation_id
           AND state.generation = work.generation
           AND state.state_version = work.state_version
         WHERE work.source_id = target_welcome
           AND work.source_kind = CASE disposition_row.winner_kind
                WHEN 'expired' THEN 'welcomeExpired'
                ELSE 'welcomeRejected'
           END
           AND work.recipient_did = disposition_row.recipient_did
           AND work.recipient_device_id = disposition_row.recipient_device_id
           AND work.conversation_id = disposition_row.conversation_id
           AND work.generation = disposition_row.generation
           AND work.state_version = disposition_row.state_version
           AND state.group_id = disposition_row.group_id
           AND state.epoch = disposition_row.epoch
           AND state.group_context_hash = disposition_row.group_context_hash
           AND state.confirmation_tag = disposition_row.confirmation_tag
           AND work.created_at = disposition_row.disposition_terminal_at;
        IF source_count <> 1 OR exact_count <> 1 THEN
            RAISE EXCEPTION 'terminal Welcome recovery work mismatch'
                USING ERRCODE = '23514';
        END IF;
    ELSIF source_count <> 0 THEN
        RAISE EXCEPTION 'non-recovery Welcome disposition has recovery work'
            USING ERRCODE = '23514';
    ELSE
        RETURN;
    END IF;

    SELECT * INTO work_row
      FROM chat.recovery_work_items work
     WHERE work.source_id = target_welcome;
    IF work_row.status = 'pending' THEN RETURN; END IF;

    IF work_row.terminal_transition_id IS NOT NULL
       AND NOT EXISTS (
            SELECT 1 FROM chat.transitions transition
             WHERE transition.transition_id = work_row.terminal_transition_id
               AND transition.conversation_id = work_row.conversation_id
               AND transition.accepted_at = work_row.terminal_at
       ) THEN
        RAISE EXCEPTION 'recovery work terminal transition mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF work_row.status = 'superseded'
       AND work_row.terminal_transition_id IS NOT NULL
       AND NOT EXISTS (
            SELECT 1 FROM chat.transitions transition
             WHERE transition.transition_id = work_row.terminal_transition_id
               AND transition.conversation_id = work_row.conversation_id
               AND transition.accepted_at = work_row.terminal_at
               AND transition.prior_generation = work_row.generation
               AND transition.prior_state_version = work_row.state_version
               AND (transition.next_generation, transition.next_state_version)
                   IS DISTINCT FROM (work_row.generation, work_row.state_version)
       ) THEN
        RAISE EXCEPTION 'recovery work superseding transition does not invalidate source coordinate'
            USING ERRCODE = '23514';
    END IF;

    IF work_row.terminal_revocation_id IS NOT NULL
       AND NOT EXISTS (
            SELECT 1 FROM chat.device_revocations revocation
             WHERE revocation.revocation_id = work_row.terminal_revocation_id
               AND revocation.target_did = work_row.recipient_did
               AND revocation.target_device_id = work_row.recipient_device_id
               AND revocation.accepted_at = work_row.terminal_at
       ) THEN
        RAISE EXCEPTION 'recovery work terminal revocation mismatch'
            USING ERRCODE = '23514';
    END IF;

    IF work_row.status = 'completed' AND NOT EXISTS (
        SELECT 1
          FROM chat.leaf_recovery_requests request
          JOIN chat.transitions transition
            ON transition.transition_id = request.fulfilling_transition_id
         WHERE request.conversation_id = work_row.conversation_id
           AND request.requester_did = work_row.recipient_did
           AND request.requester_device_id = work_row.recipient_device_id
           AND request.source = 'requestLeafRecovery'
           AND request.status = 'fulfilled'
           AND request.fulfilling_transition_id = work_row.terminal_transition_id
           AND request.terminal_at = work_row.terminal_at
           AND request.requested_at >= work_row.created_at
           AND transition.kind IN ('leafRecovery', 'batchMembershipFulfillment')
           AND transition.conversation_id = work_row.conversation_id
           AND transition.accepted_at = work_row.terminal_at
    ) THEN
        RAISE EXCEPTION 'completed recovery work has no matching leaf recovery fulfillment'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_welcome_disposition_cas(target_welcome UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    delivery_row chat.welcome_deliveries%ROWTYPE;
    disposition_count BIGINT;
BEGIN
    SELECT * INTO delivery_row
      FROM chat.welcome_deliveries
     WHERE welcome_id = target_welcome;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.welcome_dispositions
             WHERE welcome_id = target_welcome
        ) THEN
            RAISE EXCEPTION 'terminal Welcome disposition mismatch'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    PERFORM 1
      FROM chat.welcome_bundles bundle
      JOIN chat.conversations conversation
        ON conversation.conversation_id = bundle.conversation_id
     WHERE bundle.welcome_id = target_welcome
     FOR UPDATE OF conversation;
    SELECT count(*) INTO disposition_count
      FROM chat.welcome_dispositions
     WHERE welcome_id = target_welcome;

    IF delivery_row.status = 'pending' THEN
        IF disposition_count <> 0 THEN
            RAISE EXCEPTION 'pending Welcome has terminal disposition'
                USING ERRCODE = '23514';
        END IF;
    ELSIF disposition_count <> 1 OR NOT EXISTS (
        SELECT 1
          FROM chat.welcome_dispositions disposition
          JOIN chat.events event
            ON event.event_position = disposition.event_position
         WHERE disposition.welcome_id = target_welcome
           AND disposition.winner_kind = delivery_row.status
           AND disposition.terminal_at = delivery_row.terminal_at
           AND event.event_kind = 'welcomeDisposition'
           AND event.created_at = delivery_row.terminal_at
           AND EXISTS (
                SELECT 1
                  FROM chat.event_recipients recipient
                 WHERE recipient.event_position = event.event_position
                   AND recipient.user_did = delivery_row.recipient_did
                   AND recipient.device_id = delivery_row.recipient_device_id
                   AND recipient.entitlement_kind = 'welcome'
           )
           AND EXISTS (
                SELECT 1
                  FROM chat.outbox work
                 WHERE work.event_position = event.event_position
                   AND work.work_kind = 'stream'
           )
           AND (
                (disposition.winner_kind <> 'superseded'
                    AND disposition.terminal_transition_id IS NULL
                    AND disposition.terminal_revocation_id IS NULL)
                OR (
                    disposition.winner_kind = 'superseded'
                    AND disposition.terminal_transition_id IS NOT NULL
                    AND disposition.terminal_revocation_id IS NULL
                    AND EXISTS (
                        SELECT 1
                          FROM chat.welcome_bundles bundle
                          JOIN chat.conversations conv
                            ON conv.conversation_id = bundle.conversation_id
                          JOIN chat.transitions transition_row
                            ON transition_row.transition_id =
                                disposition.terminal_transition_id
                           AND transition_row.conversation_id =
                                bundle.conversation_id
                           AND transition_row.prior_generation =
                                bundle.generation
                           AND (
                                (conv.kind = 'channel'
                                 AND transition_row.prior_state_version >= bundle.state_version)
                                OR (conv.kind <> 'channel'
                                    AND transition_row.prior_state_version = bundle.state_version)
                           )
                           AND transition_row.entry_seq > bundle.entry_seq
                           AND transition_row.accepted_at =
                                disposition.terminal_at
                           AND (
                                transition_row.next_generation,
                                transition_row.next_state_version
                           ) IS DISTINCT FROM (
                                bundle.generation,
                                bundle.state_version
                           )
                         WHERE bundle.welcome_id = target_welcome
                    )
                )
                OR (
                    disposition.winner_kind = 'superseded'
                    AND disposition.terminal_transition_id IS NULL
                    AND disposition.terminal_revocation_id IS NOT NULL
                    AND EXISTS (
                        SELECT 1
                          FROM chat.device_revocations revocation
                         WHERE revocation.revocation_id =
                                disposition.terminal_revocation_id
                           AND revocation.target_did =
                                delivery_row.recipient_did
                           AND revocation.target_device_id =
                                delivery_row.recipient_device_id
                           AND revocation.accepted_at =
                                disposition.terminal_at
                    )
                )
           )
    ) THEN
        RAISE EXCEPTION 'terminal Welcome disposition mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE OR REPLACE FUNCTION chat.assert_leave_request_mapping(target_request UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    request_row chat.leave_requests%ROWTYPE;
    conversation_kind TEXT;
    request_entry_count BIGINT;
BEGIN
    SELECT * INTO request_row
      FROM chat.leave_requests
     WHERE leave_request_id = target_request;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT kind INTO conversation_kind
      FROM chat.conversations
     WHERE conversation_id = request_row.conversation_id
     FOR UPDATE;
    SELECT count(*) INTO request_entry_count
      FROM chat.entries entry
     WHERE entry.conversation_id = request_row.conversation_id
       AND entry.entry_kind = 'blue.catbird.chat.defs#leaveRequestEntry'
       AND entry.transition_id IS NULL
       AND entry.actor_did = request_row.requester_did
       AND entry.actor_device_id = request_row.requester_device_id
       AND entry.actor_key_id = request_row.requester_key_id
       AND entry.actor_auth_generation = request_row.requester_auth_generation
       AND entry.signed_request_bytes = request_row.signed_request_bytes
       AND entry.request_digest = request_row.request_digest
       AND entry.signature = request_row.signature
       AND entry.received_at = request_row.received_at;
    IF request_entry_count <> 1 THEN
        RAISE EXCEPTION 'leave request entry mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
    IF request_row.status IN ('fulfilled','stale') AND NOT EXISTS (
        SELECT 1 FROM chat.transitions transition
         WHERE transition.transition_id = request_row.terminal_transition_id
           AND transition.conversation_id = request_row.conversation_id
           AND transition.prior_generation = request_row.prior_generation
           AND (
                (conversation_kind = 'channel'
                 AND transition.prior_state_version >= request_row.prior_state_version)
                OR (conversation_kind <> 'channel'
                    AND transition.prior_state_version = request_row.prior_state_version)
           )
           AND transition.request_digest = request_row.terminal_request_digest
           AND transition.accepted_at = request_row.terminal_at
           AND (
                (request_row.status = 'fulfilled'
                    AND transition.kind IN (
                        'leaveCommit', 'leavePolicy', 'batchMembershipFulfillment'
                    ))
                OR request_row.status = 'stale'
           )
    ) THEN
        RAISE EXCEPTION 'terminal leave transition mapping mismatch'
            USING ERRCODE = '23514';
    ELSIF request_row.status = 'cancelled' AND NOT EXISTS (
        SELECT 1 FROM chat.entries entry
         WHERE entry.conversation_id = request_row.conversation_id
           AND entry.entry_kind = 'blue.catbird.chat.defs#leaveCancellationEntry'
           AND entry.transition_id IS NULL
           AND entry.actor_did = request_row.requester_did
           AND entry.actor_device_id = request_row.requester_device_id
           AND entry.actor_key_id = request_row.requester_key_id
           AND entry.actor_auth_generation = request_row.requester_auth_generation
           AND entry.request_digest = request_row.terminal_request_digest
           AND entry.received_at = request_row.terminal_at
    ) THEN
        RAISE EXCEPTION 'leave cancellation entry mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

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

    -- O7 atomic wipe of channel operational event/cursor/push rows (`§6.6 #5`).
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
