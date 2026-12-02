-- First-class zero-trust group invite links, off-coordinate approvalRequired
-- join requests, and generation-scoped `joinAdd` leaf recoveries
-- (`docs/superpowers/specs/2026-12-02-frictionless-group-creation-and-invite-links-design.md`).
--
-- Covers:
-- 1. `chat.chat_invite_links` with DB-enforced `O7`/`I14` atomic preview purge
--    (`encrypted_preview IS NULL AND preview_nonce IS NULL` whenever inactive).
-- 2. `chat.chat_join_requests` (sequencer-side off-coordinate knocks with
--    reserved KeyPackage tracking) and `chat.remote_join_requests` (home-DS
--    ledger for `D1` cross-home `listOwnJoinRequests` / `withdrawJoinRequest`).
-- 3. Generation-scoped `joinAdd` recovery kind on `chat.leaf_recovery_requests`
--    (TTL `min(requested_at + 7 days, kp.not_after)`, not superseded by
--    same-generation `stateVersion`/`epoch` steps) + updated recovery/welcome/KP
--    mapping triggers.
-- 4. Control-log support for the 4 new `#conversationEntry` arms:
--    `#inviteLinkCreatedEntry`, `#inviteLinkRevokedEntry`,
--    `#inviteLinkRedemptionEntry`, `#joinRequestApprovedEntry`, plus updated
--    `chat.assert_transition_state_outputs`, `chat.assert_entry_transition_mapping`,
--    and `chat.assert_participant_provenance`.
-- 5. Closed `#joinRequestEvent` event/recipient kinds on `chat.events` and
--    `chat.event_recipients`.
-- 6. Operation-claim / DPoP / idempotency allowlists for the 8 authenticated
--    invite-link/join-request endpoints (`getInviteLinkPreview` is public).
-- 7. `chat.wipe_closed_conversation_operational_rows` extended to wipe
--    `chat.chat_join_requests` and `chat.chat_invite_links` cleanly on close.

-- ============================================================================
-- 1. `chat.chat_invite_links`
-- ============================================================================

CREATE TABLE chat.chat_invite_links (
    invite_link_id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL,
    generation BIGINT NOT NULL,
    created_seq BIGINT NOT NULL,
    created_transition_id UUID NOT NULL,
    created_entry_id UUID NOT NULL,
    created_by_did TEXT NOT NULL,
    created_by_device_id UUID NOT NULL,
    invite_public_key BYTEA NOT NULL,
    invite_key_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    allowed_dids TEXT[],
    max_uses INTEGER,
    use_count INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'active',
    preview_sha256 BYTEA NOT NULL,
    encrypted_preview BYTEA,
    preview_nonce BYTEA,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_by_did TEXT,
    revoked_seq BIGINT,
    replaced_by_invite_link_id UUID,
    terminal_at TIMESTAMPTZ,
    CONSTRAINT chat_invite_links_conversation_fk
        FOREIGN KEY (conversation_id) REFERENCES chat.conversations(conversation_id),
    CONSTRAINT chat_invite_links_generation_fk
        FOREIGN KEY (conversation_id, generation) REFERENCES chat.generations(conversation_id, generation),
    CONSTRAINT chat_invite_links_creator_device_fk
        FOREIGN KEY (created_by_did, created_by_device_id) REFERENCES chat.devices(user_did, device_id),
    CONSTRAINT chat_invite_links_id_check CHECK (chat.is_uuid_v4(invite_link_id)),
    CONSTRAINT chat_invite_links_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT chat_invite_links_generation_check CHECK (chat.is_safe_integer(generation)),
    CONSTRAINT chat_invite_links_created_seq_check CHECK (
        chat.is_safe_integer(created_seq) AND created_seq >= 1
    ),
    CONSTRAINT chat_invite_links_created_refs_check CHECK (
        chat.is_uuid_v4(created_transition_id) AND chat.is_uuid_v4(created_entry_id)
    ),
    CONSTRAINT chat_invite_links_creator_check CHECK (
        chat.is_bare_did(created_by_did) AND chat.is_uuid_v4(created_by_device_id)
    ),
    CONSTRAINT chat_invite_links_key_check CHECK (
        octet_length(invite_public_key) = 32
        AND chat.is_base64url_sha256(invite_key_id)
    ),
    CONSTRAINT chat_invite_links_mode_check CHECK (mode IN ('open', 'approvalRequired')),
    CONSTRAINT chat_invite_links_allowed_dids_check CHECK (
        allowed_dids IS NULL
        OR (array_ndims(allowed_dids) = 1 AND array_length(allowed_dids, 1) BETWEEN 1 AND 99)
    ),
    CONSTRAINT chat_invite_links_uses_check CHECK (
        (max_uses IS NULL OR max_uses BETWEEN 1 AND 100)
        AND use_count >= 0
        AND (max_uses IS NULL OR use_count <= max_uses)
    ),
    CONSTRAINT chat_invite_links_expires_check CHECK (
        expires_at IS NULL OR expires_at > created_at
    ),
    CONSTRAINT chat_invite_links_status_check CHECK (
        status IN ('active', 'revoked', 'expired', 'exhausted', 'supersededByReset', 'closed')
    ),
    CONSTRAINT chat_invite_links_preview_sha256_check CHECK (
        octet_length(preview_sha256) = 32
    ),
    -- I14 / O7: encrypted_preview and preview_nonce exist ONLY while status = 'active'
    -- and MUST be purged atomically on every terminal transition.
    CONSTRAINT chat_invite_links_preview_o7_check CHECK (
        (status = 'active'
            AND encrypted_preview IS NOT NULL
            AND preview_nonce IS NOT NULL
            AND octet_length(encrypted_preview) BETWEEN 16 AND 4096
            AND digest(encrypted_preview, 'sha256') = preview_sha256
            AND octet_length(preview_nonce) = 12
            AND terminal_at IS NULL)
        OR (status <> 'active'
            AND encrypted_preview IS NULL
            AND preview_nonce IS NULL
            AND terminal_at IS NOT NULL
            AND terminal_at >= created_at)
    ),
    CONSTRAINT chat_invite_links_revocation_shape_check CHECK (
        (status = 'revoked'
            AND revoked_at IS NOT NULL
            AND revoked_at >= created_at
            AND chat.is_bare_did(revoked_by_did)
            AND chat.is_safe_integer(revoked_seq)
            AND revoked_seq > created_seq
            AND (replaced_by_invite_link_id IS NULL OR chat.is_uuid_v4(replaced_by_invite_link_id)))
        OR (status <> 'revoked'
            AND revoked_at IS NULL
            AND revoked_by_did IS NULL
            AND revoked_seq IS NULL
            AND replaced_by_invite_link_id IS NULL)
    )
);

CREATE INDEX chat_invite_links_convo_active_idx
    ON chat.chat_invite_links (conversation_id, created_at DESC)
    WHERE status = 'active';
CREATE INDEX chat_invite_links_convo_all_idx
    ON chat.chat_invite_links (conversation_id, created_at DESC);
CREATE INDEX chat_invite_links_active_expiry_idx
    ON chat.chat_invite_links (expires_at, invite_link_id)
    WHERE status = 'active' AND expires_at IS NOT NULL;

CREATE OR REPLACE FUNCTION chat.enforce_invite_link_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status <> 'active' THEN
        RAISE EXCEPTION 'terminal invite link cannot be modified' USING ERRCODE = '23514';
    END IF;
    IF NEW.invite_link_id IS DISTINCT FROM OLD.invite_link_id
       OR NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
       OR NEW.generation IS DISTINCT FROM OLD.generation
       OR NEW.created_seq IS DISTINCT FROM OLD.created_seq
       OR NEW.created_transition_id IS DISTINCT FROM OLD.created_transition_id
       OR NEW.created_entry_id IS DISTINCT FROM OLD.created_entry_id
       OR NEW.created_by_did IS DISTINCT FROM OLD.created_by_did
       OR NEW.created_by_device_id IS DISTINCT FROM OLD.created_by_device_id
       OR NEW.invite_public_key IS DISTINCT FROM OLD.invite_public_key
       OR NEW.invite_key_id IS DISTINCT FROM OLD.invite_key_id
       OR NEW.mode IS DISTINCT FROM OLD.mode
       OR NEW.allowed_dids IS DISTINCT FROM OLD.allowed_dids
       OR NEW.max_uses IS DISTINCT FROM OLD.max_uses
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.preview_sha256 IS DISTINCT FROM OLD.preview_sha256
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.use_count < OLD.use_count THEN
        RAISE EXCEPTION 'immutable invite link column modified' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER chat_invite_links_lifecycle
    BEFORE UPDATE ON chat.chat_invite_links
    FOR EACH ROW EXECUTE FUNCTION chat.enforce_invite_link_lifecycle();

-- ============================================================================
-- 2. `chat.chat_join_requests` (sequencer off-coordinate knocks) &
--    `chat.remote_join_requests` (home-DS ledger for D1 cross-home tracking)
-- ============================================================================

CREATE TABLE chat.chat_join_requests (
    join_request_id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL,
    invite_link_id UUID NOT NULL,
    requester_did TEXT NOT NULL,
    requester_device_id UUID NOT NULL,
    requester_key_id TEXT NOT NULL,
    requester_auth_generation BIGINT NOT NULL,
    requester_home_ds_did TEXT,
    recovery_request_id UUID NOT NULL,
    key_package_ref BYTEA NOT NULL,
    key_package_reserved BOOLEAN NOT NULL DEFAULT TRUE,
    redemption_digest BYTEA NOT NULL,
    signed_redemption_bytes BYTEA NOT NULL,
    signing_transcript_bytes BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ,
    resolved_by_did TEXT,
    resolved_transition_id UUID,
    CONSTRAINT chat_join_requests_conversation_fk
        FOREIGN KEY (conversation_id) REFERENCES chat.conversations(conversation_id),
    CONSTRAINT chat_join_requests_invite_link_fk
        FOREIGN KEY (invite_link_id) REFERENCES chat.chat_invite_links(invite_link_id),
    CONSTRAINT chat_join_requests_requester_key_fk
        FOREIGN KEY (requester_did, requester_device_id, requester_key_id)
        REFERENCES chat.device_keys(user_did, device_id, key_id),
    CONSTRAINT chat_join_requests_id_check CHECK (chat.is_uuid_v4(join_request_id)),
    CONSTRAINT chat_join_requests_conversation_id_check CHECK (chat.is_uuid_v4(conversation_id)),
    CONSTRAINT chat_join_requests_invite_link_id_check CHECK (chat.is_uuid_v4(invite_link_id)),
    CONSTRAINT chat_join_requests_requester_check CHECK (
        chat.is_bare_did(requester_did)
        AND chat.is_uuid_v4(requester_device_id)
        AND chat.is_base64url_sha256(requester_key_id)
        AND chat.is_safe_integer(requester_auth_generation)
        AND requester_auth_generation >= 1
        AND (requester_home_ds_did IS NULL OR chat.is_bare_did(requester_home_ds_did))
    ),
    CONSTRAINT chat_join_requests_recovery_ref_check CHECK (
        chat.is_uuid_v4(recovery_request_id)
        AND octet_length(key_package_ref) = 32
    ),
    CONSTRAINT chat_join_requests_signature_check CHECK (
        octet_length(signed_redemption_bytes) BETWEEN 1 AND 16777216
        AND octet_length(signing_transcript_bytes) BETWEEN 1 AND 16777216
        AND octet_length(redemption_digest) = 32
        AND redemption_digest = digest(signing_transcript_bytes, 'sha256')
        AND octet_length(signature) = 64
    ),
    CONSTRAINT chat_join_requests_status_check CHECK (
        status IN ('pending', 'approved', 'rejected', 'withdrawn', 'linkRevoked', 'expired')
    ),
    CONSTRAINT chat_join_requests_expiry_check CHECK (
        expires_at > requested_at AND expires_at <= requested_at + INTERVAL '7 days'
    ),
    CONSTRAINT chat_join_requests_resolution_shape_check CHECK (
        (status = 'pending'
            AND resolved_at IS NULL
            AND resolved_by_did IS NULL
            AND resolved_transition_id IS NULL)
        OR (status = 'approved'
            AND NOT key_package_reserved
            AND resolved_at IS NOT NULL
            AND resolved_at >= requested_at
            AND chat.is_bare_did(resolved_by_did)
            AND chat.is_uuid_v4(resolved_transition_id))
        OR (status = 'rejected'
            AND NOT key_package_reserved
            AND resolved_at IS NOT NULL
            AND resolved_at >= requested_at
            AND chat.is_bare_did(resolved_by_did)
            AND resolved_transition_id IS NULL)
        OR (status IN ('withdrawn', 'linkRevoked', 'expired')
            AND NOT key_package_reserved
            AND resolved_at IS NOT NULL
            AND resolved_at >= requested_at
            AND resolved_transition_id IS NULL
            AND (resolved_by_did IS NULL OR chat.is_bare_did(resolved_by_did)))
    )
);

CREATE UNIQUE INDEX chat_join_requests_one_pending_per_convo_user_uq
    ON chat.chat_join_requests (conversation_id, requester_did)
    WHERE status = 'pending';
CREATE UNIQUE INDEX chat_join_requests_reserved_kp_uq
    ON chat.chat_join_requests (key_package_ref)
    WHERE status = 'pending' AND key_package_reserved;
CREATE INDEX chat_join_requests_convo_pending_idx
    ON chat.chat_join_requests (conversation_id, requested_at ASC)
    WHERE status = 'pending';
CREATE INDEX chat_join_requests_requester_idx
    ON chat.chat_join_requests (requester_did, status, requested_at DESC);
CREATE INDEX chat_join_requests_link_pending_idx
    ON chat.chat_join_requests (invite_link_id)
    WHERE status = 'pending';
CREATE INDEX chat_join_requests_pending_expiry_idx
    ON chat.chat_join_requests (expires_at, join_request_id)
    WHERE status = 'pending';

CREATE OR REPLACE FUNCTION chat.enforce_join_request_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status <> 'pending' THEN
        RAISE EXCEPTION 'terminal join request cannot be modified' USING ERRCODE = '23514';
    END IF;
    IF NEW.join_request_id IS DISTINCT FROM OLD.join_request_id
       OR NEW.conversation_id IS DISTINCT FROM OLD.conversation_id
       OR NEW.invite_link_id IS DISTINCT FROM OLD.invite_link_id
       OR NEW.requester_did IS DISTINCT FROM OLD.requester_did
       OR NEW.requester_device_id IS DISTINCT FROM OLD.requester_device_id
       OR NEW.requester_key_id IS DISTINCT FROM OLD.requester_key_id
       OR NEW.requester_auth_generation IS DISTINCT FROM OLD.requester_auth_generation
       OR NEW.requester_home_ds_did IS DISTINCT FROM OLD.requester_home_ds_did
       OR NEW.recovery_request_id IS DISTINCT FROM OLD.recovery_request_id
       OR NEW.key_package_ref IS DISTINCT FROM OLD.key_package_ref
       OR NEW.redemption_digest IS DISTINCT FROM OLD.redemption_digest
       OR NEW.signed_redemption_bytes IS DISTINCT FROM OLD.signed_redemption_bytes
       OR NEW.signing_transcript_bytes IS DISTINCT FROM OLD.signing_transcript_bytes
       OR NEW.signature IS DISTINCT FROM OLD.signature
       OR NEW.requested_at IS DISTINCT FROM OLD.requested_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'immutable join request column modified' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER chat_join_requests_lifecycle
    BEFORE UPDATE ON chat.chat_join_requests
    FOR EACH ROW EXECUTE FUNCTION chat.enforce_join_request_lifecycle();

CREATE OR REPLACE FUNCTION chat.enforce_join_request_kp_mapping()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM chat.assert_key_package_reservation_mapping(OLD.key_package_ref);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        PERFORM chat.assert_key_package_reservation_mapping(NEW.key_package_ref);
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    ELSE
        RETURN NEW;
    END IF;
END
$$;

CREATE CONSTRAINT TRIGGER chat_join_requests_kp_mapping_deferred
    AFTER INSERT OR UPDATE OR DELETE ON chat.chat_join_requests
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION chat.enforce_join_request_kp_mapping();

-- Home-DS ledger for cross-home (`D1`) `listOwnJoinRequests` and `withdrawJoinRequest`
-- before any local `chat.conversations` or `chat.remote_group_memberships` row exists.
CREATE TABLE chat.remote_join_requests (
    join_request_id UUID PRIMARY KEY,
    conversation_id UUID NOT NULL,
    sequencer_did TEXT NOT NULL,
    invite_link_id UUID NOT NULL,
    requester_did TEXT NOT NULL,
    requester_device_id UUID NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    requested_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT remote_join_requests_id_check CHECK (
        chat.is_uuid_v4(join_request_id)
        AND chat.is_uuid_v4(conversation_id)
        AND chat.is_uuid_v4(invite_link_id)
        AND chat.is_uuid_v4(requester_device_id)
    ),
    CONSTRAINT remote_join_requests_did_check CHECK (
        chat.is_bare_did(sequencer_did) AND chat.is_bare_did(requester_did)
    ),
    CONSTRAINT remote_join_requests_status_check CHECK (
        status IN ('pending', 'approved', 'rejected', 'withdrawn', 'linkRevoked', 'expired')
    ),
    CONSTRAINT remote_join_requests_time_check CHECK (
        expires_at > requested_at
        AND (resolved_at IS NULL OR resolved_at >= requested_at)
    )
);

CREATE INDEX remote_join_requests_requester_idx
    ON chat.remote_join_requests (requester_did, status, requested_at DESC);
CREATE INDEX remote_join_requests_convo_requester_idx
    ON chat.remote_join_requests (conversation_id, requester_did);

-- A remote admin does not have a requester ledger row. Record accepted
-- deliveries separately so retry does not emit duplicate device events.
CREATE TABLE chat.remote_join_request_admin_receipts (
    conversation_id UUID NOT NULL,
    join_request_id UUID NOT NULL CHECK (chat.is_uuid_v4(join_request_id)),
    admin_did TEXT NOT NULL,
    event_kind TEXT NOT NULL CHECK (event_kind IN ('requested', 'withdrawn')),
    PRIMARY KEY (conversation_id, admin_did, join_request_id),
    FOREIGN KEY (conversation_id, admin_did)
        REFERENCES chat.remote_group_memberships (conversation_id, user_did)
        ON DELETE CASCADE
);

-- ============================================================================
-- 3. Generation-scoped `joinAdd` recovery kind & KP/Welcome/Recovery triggers
-- ============================================================================

ALTER TABLE chat.leaf_recovery_requests
    ADD COLUMN invite_link_id UUID,
    ADD COLUMN join_request_id UUID;

ALTER TABLE chat.leaf_recovery_requests
    DROP CONSTRAINT leaf_recovery_requests_kind_check,
    ADD CONSTRAINT leaf_recovery_requests_kind_check CHECK (
        recovery_kind IN ('add', 'replace', 'joinAdd')
    ),
    DROP CONSTRAINT leaf_recovery_requests_source_check,
    ADD CONSTRAINT leaf_recovery_requests_source_check CHECK (
        source IN ('requestLeafRecovery', 'acceptConversation', 'redeemInviteLink', 'resolveJoinRequest')
    ),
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
            AND invite_link_id IS NOT NULL
            AND chat.is_uuid_v4(invite_link_id)
            AND ((source = 'redeemInviteLink' AND join_request_id IS NULL)
                 OR (source = 'resolveJoinRequest'
                     AND join_request_id IS NOT NULL
                     AND chat.is_uuid_v4(join_request_id))))
    ),
    DROP CONSTRAINT leaf_recovery_requests_expiry_check,
    ADD CONSTRAINT leaf_recovery_requests_expiry_check CHECK (
        expires_at > requested_at
        AND (
            (recovery_kind = 'joinAdd' AND expires_at <= requested_at + INTERVAL '7 days')
            OR (recovery_kind <> 'joinAdd' AND expires_at <= requested_at + INTERVAL '5 minutes')
        )
    );

ALTER TABLE chat.key_package_reservations
    DROP CONSTRAINT key_package_reservations_expiry_check,
    ADD CONSTRAINT key_package_reservations_expiry_check CHECK (
        expires_at > created_at AND expires_at <= created_at + INTERVAL '7 days'
    );

-- Extend KP reservation mapping to also account for pending `approvalRequired`
-- join requests holding a reserved KeyPackage (`key_package_reserved = TRUE`).
CREATE OR REPLACE FUNCTION chat.assert_key_package_reservation_mapping(target_package BYTEA)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    package_row chat.key_packages%ROWTYPE;
    active_count BIGINT;
    consumed_count BIGINT;
    selected_count BIGINT;
    retired_count BIGINT;
    federated_count BIGINT;
    pending_join_count BIGINT;
BEGIN
    SELECT * INTO package_row FROM chat.key_packages WHERE key_package_ref = target_package;
    IF NOT FOUND THEN RETURN; END IF;
    PERFORM 1 FROM chat.principals WHERE user_did = package_row.owner_did FOR UPDATE;
    SELECT count(*) INTO federated_count FROM chat.federated_key_package_reservations
     WHERE key_package_ref = target_package;
    SELECT count(*) INTO pending_join_count FROM chat.chat_join_requests
     WHERE key_package_ref = target_package
       AND status = 'pending'
       AND key_package_reserved;
    IF package_row.usage_scope = 'direct-request' THEN
        IF EXISTS(SELECT 1 FROM chat.key_package_reservations WHERE key_package_ref = target_package)
           OR federated_count <> 0
           OR pending_join_count <> 0 THEN
            RAISE EXCEPTION 'request package cannot have recovery reservation' USING ERRCODE = '23514';
        END IF;
        SELECT count(*) INTO selected_count FROM chat.direct_request_selected_devices
         WHERE key_package_ref = target_package;
        SELECT count(*) INTO retired_count FROM chat.direct_request_retired_packages
         WHERE key_package_ref = target_package;
        IF (package_row.status = 'available' AND (selected_count <> 0 OR retired_count <> 0))
           OR (package_row.status = 'reserved' AND selected_count + retired_count <> 1)
           OR (package_row.status = 'consumed' AND NOT (
               (selected_count = 1 AND retired_count = 0 AND package_row.terminal_transition_id IS NOT NULL AND EXISTS(
                   SELECT 1 FROM chat.direct_request_selected_devices s JOIN chat.direct_request_attempts a USING(request_id)
                    WHERE s.key_package_ref = target_package AND s.request_id = package_row.terminal_transition_id
                      AND a.status = 'published' AND a.terminal_at = package_row.terminal_at
                      AND s.owner_did = package_row.owner_did AND s.owner_device_id = package_row.owner_device_id
                      AND s.owner_key_id = package_row.owner_key_id AND s.auth_generation = package_row.owner_auth_generation
               ))
               OR
               (selected_count = 0 AND retired_count = 0 AND package_row.terminal_remote_lease_id IS NOT NULL AND EXISTS(
                   SELECT 1 FROM chat.direct_request_remote_leases l
                    JOIN chat.direct_request_transport_inbox i
                      ON i.request_id = l.request_id AND i.recipient_device_id = l.owner_device_id
                    WHERE l.key_package_ref = target_package AND l.lease_id = package_row.terminal_remote_lease_id
                      AND l.finalized_at IS NOT NULL AND l.finalized_at = package_row.terminal_at
                      AND l.recipient_did = package_row.owner_did AND l.owner_device_id = package_row.owner_device_id
                      AND l.status = 'finalized'
               ))
           )) THEN
            RAISE EXCEPTION 'request key package reservation mapping mismatch' USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;
    SELECT count(*) FILTER(WHERE status = 'active'),
           count(*) FILTER(WHERE status = 'consumed' AND consumed_transition_id = package_row.terminal_transition_id)
      INTO active_count, consumed_count
      FROM chat.key_package_reservations
     WHERE key_package_ref = target_package;
    IF package_row.status = 'reserved' AND active_count + federated_count + pending_join_count <> 1 THEN
        RAISE EXCEPTION 'key package reservation mapping mismatch' USING ERRCODE = '23514';
    ELSIF package_row.status = 'consumed' AND (consumed_count <> 1 OR federated_count <> 0 OR pending_join_count <> 0) THEN
        RAISE EXCEPTION 'key package reservation mapping mismatch' USING ERRCODE = '23514';
    ELSIF package_row.status NOT IN ('reserved', 'consumed') AND (active_count <> 0 OR pending_join_count <> 0) THEN
        RAISE EXCEPTION 'key package reservation mapping mismatch' USING ERRCODE = '23514';
    ELSIF package_row.status = 'available' AND federated_count <> 0 THEN
        RAISE EXCEPTION 'federated key package cannot return to the pool' USING ERRCODE = '23514';
    END IF;
END $$;

-- Allow generation-scoped `joinAdd` fulfillment at any same-generation
-- `prior_state_version >= bound_state_version`.
CREATE OR REPLACE FUNCTION chat.assert_welcome_mapping(target_welcome UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    bundle_conversation UUID;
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

    PERFORM 1 FROM chat.conversations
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
           AND transition.kind = 'leafRecovery'
           AND entry.entry_kind = 'blue.catbird.chat.defs#leafRecoveryFulfillmentEntry'
           AND request.conversation_id = bundle.conversation_id
           AND request.generation = transition.prior_generation
           AND (
                (request.recovery_kind = 'joinAdd'
                 AND transition.prior_state_version >= request.bound_state_version)
                OR (request.recovery_kind <> 'joinAdd'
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
           AND delivery.expires_at = package.not_after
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

    PERFORM 1 FROM chat.conversations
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
           OR terminal_transition.kind <> 'leafRecovery'
           OR terminal_transition.conversation_id <> request_row.conversation_id
           OR terminal_transition.prior_generation <> request_row.generation
           OR NOT (
                (request_row.recovery_kind = 'joinAdd'
                 AND terminal_transition.prior_state_version >= request_row.bound_state_version)
                OR (request_row.recovery_kind <> 'joinAdd'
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
                    (request_row.recovery_kind = 'joinAdd'
                     AND terminal_transition.prior_state_version >= request_row.bound_state_version)
                    OR (request_row.recovery_kind <> 'joinAdd'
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

-- ============================================================================
-- 4. Control-log constraints & triggers for the 4 new `#conversationEntry` arms
-- ============================================================================

ALTER TABLE chat.generation_states
    DROP CONSTRAINT generation_states_kind_check,
    ADD CONSTRAINT generation_states_kind_check CHECK (
        state_kind IN (
            'creation', 'commit', 'policy', 'acceptConversation', 'metadata', 'leavePolicy',
            'resetRetirement', 'resetSuccessor', 'closeConversation',
            'directRequestPublication', 'directRequestRetirement', 'directRequestAcceptance',
            'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove'
        )
    );

ALTER TABLE chat.transitions
    DROP CONSTRAINT transitions_kind_check,
    ADD CONSTRAINT transitions_kind_check CHECK (
        kind IN (
            'creation', 'commit', 'policy', 'acceptConversation', 'metadata', 'leafRecovery',
            'leaveCommit', 'leavePolicy', 'closeConversation', 'resetActivation',
            'directRequestPublication', 'directRequestAcceptance',
            'inviteLinkCreate', 'inviteLinkRevoke', 'inviteLinkRedeem', 'joinRequestApprove'
        )
    ),
    DROP CONSTRAINT transitions_actor_authority_check,
    ADD CONSTRAINT transitions_actor_authority_check CHECK (
        actor_role IN ('member', 'admin') AND actor_device_status = 'active'
        AND (kind NOT IN (
                'creation', 'policy', 'metadata', 'resetActivation', 'closeConversation',
                'directRequestPublication', 'directRequestAcceptance',
                'inviteLinkCreate', 'inviteLinkRevoke', 'joinRequestApprove'
            )
            OR actor_role = 'admin')
    ),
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
                'leaveCommit', 'leavePolicy', 'closeConversation', 'directRequestAcceptance',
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
    ));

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
    ));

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
    ELSIF transition_row.kind IN ('commit', 'leafRecovery', 'leaveCommit') THEN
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

CREATE OR REPLACE FUNCTION chat.assert_participant_provenance(target_participant UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    participant_row chat.participants%ROWTYPE;
BEGIN
    SELECT * INTO participant_row
      FROM chat.participants
     WHERE participant_period_id = target_participant;
    IF NOT FOUND THEN RETURN; END IF;

    PERFORM 1 FROM chat.conversations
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
                        AND transition.actor_role = 'admin'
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
                 AND transition.actor_role = 'admin'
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
-- 5. `#joinRequestEvent` on `chat.events` and `chat.event_recipients`
-- ============================================================================

ALTER TABLE chat.events
    DROP CONSTRAINT events_kind_check,
    ADD CONSTRAINT events_kind_check CHECK (event_kind IN (
        'conversationChanged', 'conversationClosed', 'messageAvailable', 'welcomeAvailable',
        'welcomeDisposition', 'resetRequested', 'leafRecovery', 'leaveRequest',
        'accessEnded', 'watermark', 'joinRequest'
    ));

ALTER TABLE chat.event_recipients
    DROP CONSTRAINT event_recipients_kind_check,
    ADD CONSTRAINT event_recipients_kind_check CHECK (
        entitlement_kind IN ('participant', 'leaf', 'welcome', 'recovery', 'historicalSchedule', 'joinRequest')
    );

-- ============================================================================
-- 6. Operation claims, idempotency records, and DPoP replay endpoint allowlists
-- ============================================================================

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
        -- Native/legacy wrappers still require one explicit body discriminator.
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
            'blue.catbird.chat.getConversationState',
            'blue.catbird.chat.getConversations',
            'blue.catbird.chat.getDevices',
            'blue.catbird.chat.getEntries',
            'blue.catbird.chat.getLeafRecoveryInbox',
            'blue.catbird.chat.getOwnDevices',
            'blue.catbird.chat.getPendingWelcomes',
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
    );

ALTER TABLE chat.operation_claims
    DROP CONSTRAINT IF EXISTS operation_claims_endpoint_check,
    ADD CONSTRAINT operation_claims_endpoint_check CHECK (
        endpoint_nsid = ANY (ARRAY[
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
            'blue.catbird.chat.prepareBlobUpload',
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
            'blue.catbird.chat.withdrawJoinRequest'
        ])
    );

ALTER TABLE chat.idempotency_records
    DROP CONSTRAINT IF EXISTS idempotency_records_endpoint_check,
    ADD CONSTRAINT idempotency_records_endpoint_check CHECK (
        endpoint_nsid = ANY (ARRAY[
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
            'blue.catbird.chat.prepareBlobUpload',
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
            'blue.catbird.chat.withdrawJoinRequest'
        ])
    );

-- ============================================================================
-- 7. Extend `chat.wipe_closed_conversation_operational_rows` (`O7` / `I14`)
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
    DELETE FROM public.outbound_queue WHERE convo_id = target_conversation::text;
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

-- Exclude invite-link joiners from the rolling 24h direct-invitation creation quota
-- so an admin's open invite link cannot starve their own normal group invitations.
CREATE OR REPLACE FUNCTION chat.enforce_invitation_quota()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    pair_live_count BIGINT;
    inviter_recent_count BIGINT;
    recipient_live_count BIGINT;
BEGIN
    IF NOT (NEW.current_membership AND NEW.status = 'pending') THEN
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

-- If a requester device is revoked while holding a pending `approvalRequired` join
-- request's reserved KeyPackage, release `key_package_reserved` so device revocation
-- succeeds cleanly; if later approved, the requester enters active zero-leaf.
CREATE OR REPLACE FUNCTION chat.release_join_request_kp_on_revoke()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status = 'reserved' AND NEW.status = 'revoked' THEN
        UPDATE chat.chat_join_requests
           SET key_package_reserved = FALSE
         WHERE key_package_ref = NEW.key_package_ref
           AND status = 'pending'
           AND key_package_reserved;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER key_packages_release_join_request_on_revoke
    AFTER UPDATE OF status ON chat.key_packages
    FOR EACH ROW EXECUTE FUNCTION chat.release_join_request_kp_on_revoke();
