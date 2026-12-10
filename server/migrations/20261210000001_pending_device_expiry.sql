-- Server-authored expiry of abandoned `pending_approval` devices.
--
-- A device that enrolled into `pending_approval` and was then abandoned (app
-- reinstalled, signed out, local identity reset) used to stay pending forever.
-- The expiry sweep now revokes it through the ordinary terminal state:
-- `chat.devices.status = 'revoked'`, its current key revoked, its live key
-- packages retired, all bound to one immutable `chat.device_revocations` row.
--
-- Until now every revocation row was a sibling's signed `revokeDevice`, and the
-- deferred mapping proof required that signature and its idempotency receipt.
-- The sweep has no device signature to offer, so the row gains a kind:
--
--   * `signed`          the existing signed revocation, unchanged in every check;
--   * `pending_expiry`  server-authored, carrying no actor, request or signature.
--
-- A `pending_expiry` row may only end a device that never became active: the
-- device must leave `pending_approval` directly for `revoked`, it must carry its
-- pending notice, and no approval or recovery promotion may exist for it. It
-- must not leave any key package live, reservation active or recovery request
-- open, exactly as a signed revocation must not.

LOCK TABLE chat.device_revocations, chat.devices IN ACCESS EXCLUSIVE MODE;

ALTER TABLE chat.device_revocations
    ADD COLUMN IF NOT EXISTS revocation_kind TEXT NOT NULL DEFAULT 'signed',
    ALTER COLUMN actor_did DROP NOT NULL,
    ALTER COLUMN actor_device_id DROP NOT NULL,
    ALTER COLUMN actor_key_id DROP NOT NULL,
    ALTER COLUMN actor_auth_generation DROP NOT NULL,
    ALTER COLUMN accepted_request_bytes DROP NOT NULL,
    ALTER COLUMN signing_transcript_bytes DROP NOT NULL,
    ALTER COLUMN request_digest DROP NOT NULL,
    ALTER COLUMN signature DROP NOT NULL,
    ALTER COLUMN signed_at DROP NOT NULL,
    DROP CONSTRAINT device_revocations_same_principal_check,
    DROP CONSTRAINT device_revocations_device_check,
    DROP CONSTRAINT device_revocations_key_check,
    DROP CONSTRAINT device_revocations_generation_check,
    DROP CONSTRAINT device_revocations_signature_check,
    DROP CONSTRAINT device_revocations_time_check,
    ADD CONSTRAINT device_revocations_kind_check CHECK (
        revocation_kind IN ('signed', 'pending_expiry')
    ),
    ADD CONSTRAINT device_revocations_kind_shape_check CHECK (
        (revocation_kind = 'signed'
            AND num_nulls(
                actor_did, actor_device_id, actor_key_id, actor_auth_generation,
                accepted_request_bytes, signing_transcript_bytes, request_digest,
                signature, signed_at
            ) = 0)
        OR (revocation_kind = 'pending_expiry'
            AND num_nonnulls(
                actor_did, actor_device_id, actor_key_id, actor_auth_generation,
                accepted_request_bytes, signing_transcript_bytes, request_digest,
                signature, signed_at
            ) = 0)
    ),
    ADD CONSTRAINT device_revocations_same_principal_check CHECK (
        chat.is_bare_did(target_did)
        AND (revocation_kind = 'pending_expiry' OR actor_did = target_did)
    ),
    ADD CONSTRAINT device_revocations_device_check CHECK (
        chat.is_uuid_v4(target_device_id)
        AND (revocation_kind = 'pending_expiry' OR chat.is_uuid_v4(actor_device_id))
    ),
    ADD CONSTRAINT device_revocations_key_check CHECK (
        revocation_kind = 'pending_expiry' OR chat.is_base64url_sha256(actor_key_id)
    ),
    ADD CONSTRAINT device_revocations_generation_check CHECK (
        chat.is_safe_integer(target_auth_generation) AND target_auth_generation >= 1
        AND (revocation_kind = 'pending_expiry'
             OR (chat.is_safe_integer(actor_auth_generation) AND actor_auth_generation >= 1))
    ),
    ADD CONSTRAINT device_revocations_signature_check CHECK (
        revocation_kind = 'pending_expiry'
        OR (octet_length(accepted_request_bytes) BETWEEN 1 AND 16777216
            AND octet_length(signing_transcript_bytes) BETWEEN 1 AND 16777216
            AND octet_length(request_digest) = 32
            AND request_digest = digest(signing_transcript_bytes, 'sha256')
            AND octet_length(signature) = 64)
    ),
    ADD CONSTRAINT device_revocations_time_check CHECK (
        revocation_kind = 'pending_expiry'
        OR signed_at BETWEEN accepted_at - INTERVAL '5 minutes'
                         AND accepted_at + INTERVAL '60 seconds'
    );

-- A server-authored expiry may only end a device that is still pending at the
-- moment it is revoked. The expiry writes its revocation row before it revokes
-- the device, so the row is visible to this BEFORE trigger.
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

-- The target, key and work-terminal proof is shared by both kinds. A signed
-- row additionally proves its actor and receipt; an expiry row instead proves
-- that its target is a local device that was never approved or promoted.
CREATE OR REPLACE FUNCTION chat.assert_device_revocation_mapping(target_revocation UUID)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    revocation_row chat.device_revocations%ROWTYPE;
    target_key_count BIGINT;
BEGIN
    SELECT * INTO revocation_row
      FROM chat.device_revocations
     WHERE revocation_id = target_revocation;
    IF NOT FOUND THEN
        IF EXISTS (
            SELECT 1 FROM chat.devices WHERE revocation_id = target_revocation
            UNION ALL
            SELECT 1 FROM chat.device_keys WHERE revocation_id = target_revocation
            UNION ALL
            SELECT 1 FROM chat.key_packages WHERE terminal_revocation_id = target_revocation
            UNION ALL
            SELECT 1 FROM chat.key_package_reservations
             WHERE terminal_revocation_id = target_revocation
            UNION ALL
            SELECT 1 FROM chat.leaf_recovery_requests
             WHERE terminal_revocation_id = target_revocation
        ) THEN
            RAISE EXCEPTION 'device revocation provenance is missing'
                USING ERRCODE = '23514';
        END IF;
        RETURN;
    END IF;

    PERFORM 1 FROM chat.principals
     WHERE user_did = revocation_row.target_did
     FOR UPDATE;

    SELECT count(*) INTO target_key_count
      FROM chat.device_keys target_key
     WHERE target_key.user_did = revocation_row.target_did
       AND target_key.device_id = revocation_row.target_device_id
       AND target_key.enrollment_auth_generation <= revocation_row.target_auth_generation
       AND NOT EXISTS (
            SELECT 1 FROM chat.device_keys newer
             WHERE newer.user_did=target_key.user_did AND newer.device_id=target_key.device_id
               AND newer.enrollment_auth_generation>target_key.enrollment_auth_generation
               AND newer.enrollment_auth_generation<=revocation_row.target_auth_generation
       );

    IF target_key_count <> 1
       OR NOT EXISTS (
            SELECT 1
              FROM chat.devices target
             WHERE target.user_did = revocation_row.target_did
               AND target.device_id = revocation_row.target_device_id
               AND target.status = 'revoked'
               AND target.auth_generation = revocation_row.target_auth_generation
               AND target.revocation_id = revocation_row.revocation_id
               AND target.revoked_at = revocation_row.accepted_at
               AND target.updated_at = revocation_row.accepted_at
       )
       OR NOT EXISTS (
            SELECT 1
              FROM chat.device_keys target_key
             WHERE target_key.user_did = revocation_row.target_did
               AND target_key.device_id = revocation_row.target_device_id
               AND target_key.enrollment_auth_generation <= revocation_row.target_auth_generation
               AND NOT EXISTS (
                    SELECT 1 FROM chat.device_keys newer
                     WHERE newer.user_did=target_key.user_did AND newer.device_id=target_key.device_id
                       AND newer.enrollment_auth_generation>target_key.enrollment_auth_generation
                       AND newer.enrollment_auth_generation<=revocation_row.target_auth_generation
               )
               AND target_key.revocation_id = revocation_row.revocation_id
               AND target_key.revoked_at = revocation_row.accepted_at
       )
       OR (revocation_row.revocation_kind = 'signed' AND NOT EXISTS (
            SELECT 1
              FROM chat.devices actor
              JOIN chat.device_keys actor_key
                ON actor_key.user_did = actor.user_did
               AND actor_key.device_id = actor.device_id
               AND actor_key.key_id = revocation_row.actor_key_id
             WHERE actor.user_did = revocation_row.actor_did
               AND actor.device_id = revocation_row.actor_device_id
               AND actor.auth_generation = revocation_row.actor_auth_generation
               AND actor_key.enrollment_auth_generation <= revocation_row.actor_auth_generation
               AND NOT EXISTS (
                    SELECT 1 FROM chat.device_keys newer
                     WHERE newer.user_did=actor_key.user_did AND newer.device_id=actor_key.device_id
                       AND newer.enrollment_auth_generation>actor_key.enrollment_auth_generation
                       AND newer.enrollment_auth_generation<=revocation_row.actor_auth_generation
               )
               AND actor.created_at <= revocation_row.accepted_at
               AND (actor.revoked_at IS NULL
                    OR actor.revoked_at >= revocation_row.accepted_at)
               AND actor_key.created_at <= revocation_row.accepted_at
               AND (actor_key.revoked_at IS NULL
                    OR actor_key.revoked_at >= revocation_row.accepted_at)
       ))
       OR (revocation_row.revocation_kind = 'signed' AND NOT EXISTS (
            SELECT 1
              FROM chat.idempotency_records receipt
             WHERE receipt.principal_did = revocation_row.actor_did
               AND receipt.endpoint_nsid = 'blue.catbird.chat.revokeDevice'
               AND receipt.operation_id = revocation_row.revocation_id
               AND receipt.request_digest = revocation_row.request_digest
               AND receipt.accepted_request_bytes = revocation_row.accepted_request_bytes
               AND receipt.signing_transcript_bytes = revocation_row.signing_transcript_bytes
               AND receipt.signature = revocation_row.signature
               AND receipt.completed_status BETWEEN 200 AND 299
               AND receipt.completed_at = revocation_row.accepted_at
       ))
       OR (revocation_row.revocation_kind = 'pending_expiry' AND (
            NOT EXISTS (
                SELECT 1 FROM chat.devices target
                 WHERE target.user_did = revocation_row.target_did
                   AND target.device_id = revocation_row.target_device_id
                   AND target.device_origin = 'local'
            )
            OR NOT EXISTS (
                SELECT 1 FROM chat.device_promotion_audit notice
                 WHERE notice.user_did = revocation_row.target_did
                   AND notice.device_id = revocation_row.target_device_id
                   AND notice.event_kind = 'pending_notice'
                   AND notice.recorded_at <= revocation_row.accepted_at
            )
            OR EXISTS (
                SELECT 1 FROM chat.device_promotion_audit promoted
                 WHERE promoted.user_did = revocation_row.target_did
                   AND promoted.device_id = revocation_row.target_device_id
                   AND promoted.event_kind = 'recovery_promoted'
            )
            OR EXISTS (
                SELECT 1 FROM chat.device_approvals approval
                 WHERE approval.target_did = revocation_row.target_did
                   AND approval.target_device_id = revocation_row.target_device_id
            )
            OR EXISTS (
                SELECT 1 FROM chat.idempotency_records receipt
                 WHERE receipt.endpoint_nsid = 'blue.catbird.chat.revokeDevice'
                   AND receipt.operation_id = revocation_row.revocation_id
            )
       ))
       OR EXISTS (
            SELECT 1 FROM chat.key_packages package
             WHERE package.owner_did = revocation_row.target_did
               AND package.owner_device_id = revocation_row.target_device_id
               AND package.status IN ('available','reserved')
       )
       OR EXISTS (
            SELECT 1 FROM chat.key_packages package
             WHERE package.terminal_revocation_id = revocation_row.revocation_id
               AND (package.owner_did, package.owner_device_id, package.status,
                    package.terminal_at)
                   IS DISTINCT FROM
                   (revocation_row.target_did, revocation_row.target_device_id,
                    'revoked'::TEXT, revocation_row.accepted_at)
       )
       OR EXISTS (
            SELECT 1 FROM chat.leaf_recovery_requests request
             WHERE request.requester_did = revocation_row.target_did
               AND request.requester_device_id = revocation_row.target_device_id
               AND request.status = 'open'
       )
       OR EXISTS (
            SELECT 1 FROM chat.key_package_reservations reservation
             WHERE reservation.recipient_did = revocation_row.target_did
               AND reservation.recipient_device_id = revocation_row.target_device_id
               AND reservation.status = 'active'
       ) THEN
        RAISE EXCEPTION 'device revocation terminal mapping mismatch'
            USING ERRCODE = '23514';
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS devices_pending_expiry_idx
    ON chat.devices (last_active_at, user_did, device_id)
    WHERE status = 'pending_approval' AND device_origin = 'local';
