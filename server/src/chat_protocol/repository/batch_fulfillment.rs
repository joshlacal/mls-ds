//! Transactional repository boundary for `signedBatchMembershipFulfillment`
//! (`blue.catbird.chat.submitTransition`, Spec §6.3 / Review Focus #2).
//!
//! Commits 1 to 64 open recovery requests (`joinAdd`, OR `add`/`replace`),
//! optional voluntary `leaveRequestIds`, and/or admin/moderator leaf &
//! participant removals in a single OpenMLS Commit on a `channel` conversation.
//!
//! Key invariants enforced strictly under the sequencer lock:
//! 1. **MANDATORY Batch Composition Rule (Review Focus #2, D-2/O13):**
//!    Strictly REJECT with `StateMachineError::BatchMixedRecoveryKinds` any
//!    batch containing both a `joinAdd` and ANY `add` or `replace`.
//! 2. **Single-decode `CBPGSNAP` v4 + `CBTSUM01` v2:** loads `public_snapshot`
//!    without pre-decoding and runs `public_state::process_channel_commit`
//!    (1 decode + 1 merge + 1 encode).
//! 3. **Shared `encrypted_group_info` storage:** stores `encrypted_group_info`
//!    ONCE in `chat.welcome_shared_group_info`, stores per-recipient
//!    `EncryptedGroupSecrets` in `chat.welcome_bundles` (`wrapper_bytes = NULL`)
//!    with deterministic UUIDv4 `delivery_welcome_id`, enforces `<= 24h`
//!    channel Welcome TTL, and returns rebuilt canonical 1-recipient Welcomes
//!    with signed component hashes (`sharedEncryptedGroupInfoSha256` &
//!    `encryptedGroupSecretsSha256`).
//! 4. **Out-of-band `getRatchetTree`:** persists canonical TLS `RatchetTree`
//!    bytes in `chat.epoch_ratchet_trees`.
//! 5. **Generation-scoped `add`/`replace`/`requestLeave`:** resolves each
//!    `replace` requester's exact current active leaf under the lock; preserves
//!    unaffected sibling open requests, pending leaves, and pending Welcomes.
//! 6. **Per-DID active leaf budget = 8 (configurable via
//!    `CHAT_CHANNEL_MAX_LEAVES_PER_DID`)** and **2,000 total leaf cap**.
//! 7. **Auto-rotates active channel invite links** once distinct admin/mod
//!    denials since `link.created_seq` reach 100 (O7/I14 preview purge).

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_server::blue_catbird::chat as chat_dto;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};
use uuid::Uuid;

use crate::chat_protocol::{
    dpop::VerifiedChatDeviceRequest,
    public_state::{
        encode_public_tree_summary, load_persisted_channel_snapshot_for_commit,
        process_channel_commit, verify_batch_welcome,
    },
    snapshot::{
        encryption_key_commitment_matches, PublicGroupSnapshotCoordinate,
        PublicGroupSnapshotLifecycle, MAX_PROTOCOL_INTEGER,
    },
    state_machine::{
        channel_max_leaves_per_did, checked_artifact_bytes, closed_coordinate, commit_aad_bytes,
        derive_batch_delivery_welcome_id, enforce_batch_recovery_composition,
        metadata_coordinate_matches, parse_batch_membership_fulfillment_manifest,
        parse_metadata_snapshot, DeviceIdentity, LeafRecoveryKind, ManifestLeafChange,
        ManifestParticipantChange, PrincipalId, StateMachineError,
        DEFAULT_CHANNEL_MAX_LEAVES_PER_DID,
    },
    transcript::{
        build_verified_control_entry, decode_and_verify_signed_mutation,
        CanonicalControlEntryProducts, CanonicalControlServerFields, CanonicalValueRef,
        ControlEntryKind, SignedMutationKind, VerifiedMutationProjection, VerifiedSignedMutation,
    },
    validation::{CanonicalTimestamp, CanonicalUuidV4, TrustedRequestInstant},
    wire::{rebuild_single_recipient_welcome, trusted_unix_millis_to_seconds, MAX_CHANNEL_LEAVES},
};
use crate::federation::receipt::{I13ControlReceiptInput, I13ReceiptSigner};

use super::{
    auth::RepositoryAuthorityClass,
    coordinate::canonical_coordinate_json,
    delivery::{
        self as delivery, AppendEntry, ApplicationIntervalClose, EntryEntitlementKind,
        EntryRecipient, EventEntitlementKind, EventKind, IntervalCloseKind, IntervalOpeningKind,
        NewApplicationInterval, NewBatchWelcomeBundle, NewEvent, NewWelcomeDelivery,
        NewWelcomeSharedGroupInfo, OutboxWorkKind, WelcomeDisposition,
    },
    invite_links::auto_rotate_channel_invite_links_at_denial_cap,
    prelude::{
        complete_operation, discover_conversation_event_lock_scope,
        lock_signed_operation_replay_authority, prepare_identity_scope_prelude,
        release_signed_operation_replay, CanonicalDeviceIdentity, CanonicalLockScope,
        OperationReservationGuard, PreparedSignedOperation, PreparedSignedOperationState,
        ScopeBoundBusinessAuthority, SignedOperationReplayPostStateProof,
    },
    ratchet_tree::{
        cap_channel_welcome_expires_at, persist_epoch_ratchet_tree, CHANNEL_WELCOME_MAX_TTL_SECONDS,
    },
    submit_transition::{
        lock_submit_transition_replay_post_state, SubmitTransitionCanonicalResponse,
        SubmitTransitionFacadeError, SubmitTransitionTransactionOutcome,
    },
    transition::{
        self as transition, ConversationHeadCas, GenerationStateKind, GenerationStateLifecycle,
        GenerationStateVersionCas, LeafClose, LeafOrigin, LeafRecoveryTermination,
        LeaveRequestTermination, MetadataAvatarBinding, NewGenerationState, NewLeafPeriod,
        NewMetadataSnapshot, NewTransition, PackageStatus as RepoPackageStatus, PackageSuccessor,
        ParticipantTerminalization, ReservationTermination, TransitionActorRole,
        TransitionCoordinates, TransitionKind,
    },
};

const SUBMIT_TRANSITION_ENDPOINT: &str = "blue.catbird.chat.submitTransition";
const COMPLETED_STATUS: i32 = 200;

#[derive(FromRow)]
struct LockedChannelHead {
    kind: String,
    lifecycle: String,
    current_generation: i64,
    current_state_version: i64,
    next_entry_seq: i64,
    group_id: Vec<u8>,
    epoch: i64,
    group_context_hash: Vec<u8>,
    confirmation_tag: Vec<u8>,
    state_lifecycle: String,
    public_snapshot_bytes: Vec<u8>,
    snapshot_sha256: Vec<u8>,
    tree_summary_bytes: Vec<u8>,
    tree_summary_sha256: Vec<u8>,
}

#[derive(Clone, FromRow)]
struct ActiveParticipantRow {
    participant_period_id: Uuid,
    user_did: String,
    status: String,
    role: String,
}

#[derive(Clone, FromRow)]
struct ActiveLeafRow {
    leaf_period_id: Uuid,
    user_did: String,
    device_id: Uuid,
    leaf_index: i64,
    basic_credential: Vec<u8>,
    leaf_signature_key: Vec<u8>,
    leaf_key_id: String,
    leaf_auth_generation: i64,
}

#[derive(FromRow)]
struct LockedRecoveryRow {
    recovery_request_id: Uuid,
    conversation_id: Uuid,
    generation: i64,
    requester_did: String,
    requester_device_id: Uuid,
    requester_key_id: String,
    requester_auth_generation: i64,
    recovery_kind: String,
    bound_state_version: i64,
    replaced_leaf_period_id: Option<Uuid>,
    status: String,
    expires_at: DateTime<Utc>,
    reservation_status: String,
    reservation_expires_at: DateTime<Utc>,
    key_package_ref: Vec<u8>,
    package_status: String,
    package_not_before: DateTime<Utc>,
    package_not_after: DateTime<Utc>,
    device_status: String,
    device_revoked_at: Option<DateTime<Utc>>,
    device_auth_generation: i64,
    key_revoked_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct LockedLeaveRow {
    leave_request_id: Uuid,
    conversation_id: Uuid,
    requester_did: String,
    prior_generation: i64,
    prior_state_version: i64,
    status: String,
    expires_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct CurrentMetadataRow {
    origin_transition_id: Uuid,
    metadata_version: i64,
    nonce: Vec<u8>,
    ciphertext_size: i64,
    avatar_blob_id: Option<Uuid>,
    avatar_ciphertext_sha256: Option<Vec<u8>>,
    avatar_ciphertext_size: Option<i64>,
    avatar_binding_origin_transition_id: Option<Uuid>,
    avatar_binding_metadata_version: Option<i64>,
    avatar_binding_owner_did: Option<String>,
    avatar_binding_owner_device_id: Option<Uuid>,
    author_did: String,
    author_device_id: Uuid,
    author_key_id: String,
    author_public_key: Vec<u8>,
    author_auth_generation: i64,
    author_origin_seq: i64,
    author_role: String,
    author_device_status: String,
}

#[derive(FromRow)]
struct OpenIntervalRow {
    recipient_did: String,
    recipient_device_id: Uuid,
    opening_transition_id: Uuid,
}

/// Consume one globally arbitrated `signedBatchMembershipFulfillment` operation.
pub(crate) async fn execute_prepared_batch_fulfillment(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<SubmitTransitionTransactionOutcome, SubmitTransitionFacadeError> {
    match prepared.into_state() {
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => execute_first_batch_fulfillment(transaction, authority, reservation, i13_signer).await,
        PreparedSignedOperationState::Replay { authority, replay } => {
            let locked =
                lock_signed_operation_replay_authority(transaction, authority, replay).await?;
            let (proof, expected_response) =
                lock_submit_transition_replay_post_state(transaction, &locked).await?;
            let expected_sha256 = *proof.expected_response_sha256();
            let expected_status = proof.expected_status();
            let wrapped = SignedOperationReplayPostStateProof::SubmitTransition(proof);
            let completed = release_signed_operation_replay(transaction, locked, wrapped).await?;
            if completed.status() != expected_status
                || completed.response_sha256() != &expected_sha256
                || <[u8; 32]>::from(Sha256::digest(completed.response_bytes())) != expected_sha256
                || completed.response_bytes() != expected_response.as_bytes()
            {
                return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial);
            }
            Ok(SubmitTransitionTransactionOutcome::replay(completed))
        }
    }
}

async fn execute_first_batch_fulfillment(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<SubmitTransitionTransactionOutcome, SubmitTransitionFacadeError> {
    let admitted = authority
        .mutation()
        .ok_or(SubmitTransitionFacadeError::MissingMutation)?;
    if admitted.kind() != SignedMutationKind::BatchMembershipFulfillment {
        return Err(SubmitTransitionFacadeError::UnsupportedMutation);
    }

    let (transition_id, prior, next, manifest, commit_bytes, aad_bytes, metadata_binding) =
        extract_batch_fields(admitted)?;
    let conversation_id = Uuid::from_bytes(*prior.conversation_id());

    // Enforce prior -> next Commit coordinate edge before locking.
    if prior.lifecycle() != PublicGroupSnapshotLifecycle::Active
        || next.lifecycle() != PublicGroupSnapshotLifecycle::Active
        || next.conversation_id() != prior.conversation_id()
        || next.generation() != prior.generation()
        || prior.state_version().checked_add(1) != Some(next.state_version())
        || prior.epoch().checked_add(1) != Some(next.epoch())
        || next.group_id() != prior.group_id()
        || next.group_context_hash() == prior.group_context_hash()
        || next.confirmation_tag() == prior.confirmation_tag()
        || next.state_version() > MAX_PROTOCOL_INTEGER
        || next.epoch() > MAX_PROTOCOL_INTEGER
    {
        return Err(StateMachineError::InvalidTransition.into());
    }

    // 1. Discover and lock canonical identity scope.
    let scope = discover_batch_identity_scope(
        transaction,
        conversation_id,
        admitted.actor_did().as_str(),
        Uuid::from_bytes(*admitted.actor_device_id().as_bytes()),
        &manifest,
    )
    .await?;
    let prelude =
        prepare_identity_scope_prelude(transaction, &authority, reservation, scope).await?;
    let mutation = {
        let scope_authority = prelude.scope_authority();
        validate_batch_scope(scope_authority, admitted)?;
        reverify_batch_mutation(scope_authority, admitted)?
    };
    let (scope_authority, completion) = prelude.into_execution_parts();

    // 2. Lock conversation head + current active generation_state.
    let head: LockedChannelHead = sqlx::query_as(
        r#"
        SELECT c.kind, c.lifecycle, c.current_generation, c.current_state_version,
               c.next_entry_seq,
               gs.group_id, gs.epoch, gs.group_context_hash, gs.confirmation_tag,
               gs.lifecycle AS state_lifecycle,
               gs.public_snapshot_bytes, gs.snapshot_sha256,
               gs.tree_summary_bytes, gs.tree_summary_sha256
          FROM chat.conversations c
          JOIN chat.generation_states gs
            ON gs.conversation_id = c.conversation_id
           AND gs.generation = c.current_generation
           AND gs.state_version = c.current_state_version
         WHERE c.conversation_id = $1
         FOR UPDATE OF c
        "#,
    )
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(StateMachineError::NotParticipant)?;

    if head.lifecycle != "active" || head.state_lifecycle != "active" {
        return Err(StateMachineError::ConversationClosed.into());
    }
    if head.kind != "channel" {
        return Err(StateMachineError::InvalidTransition.into());
    }

    // Configure per-DID active leaf budget in PostgreSQL if overridden from default 8.
    let max_leaves_per_did = channel_max_leaves_per_did();
    if max_leaves_per_did != DEFAULT_CHANNEL_MAX_LEAVES_PER_DID {
        sqlx::query("SELECT set_config('chat.channel_max_leaves_per_did', $1, true)")
            .bind(max_leaves_per_did.to_string())
            .execute(&mut **transaction)
            .await?;
    }

    let prior_generation_i64 = i64::try_from(prior.generation())
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let prior_sv_i64 = i64::try_from(prior.state_version())
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let prior_epoch_i64 = i64::try_from(prior.epoch())
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    if head.current_generation != prior_generation_i64
        || head.current_state_version != prior_sv_i64
        || head.epoch != prior_epoch_i64
        || head.group_id.as_slice() != prior.group_id()
        || head.group_context_hash.as_slice() != prior.group_context_hash()
        || head.confirmation_tag.as_slice() != prior.confirmation_tag()
    {
        return Err(StateMachineError::StaleCoordinates.into());
    }

    let now_raw = crate::sim_hooks::current_utc();
    let accepted_at = DateTime::<Utc>::from_timestamp_millis(now_raw.timestamp_millis())
        .ok_or(StateMachineError::InvalidServerTime)?;
    let trusted_instant = TrustedRequestInstant::from_canonical(CanonicalTimestamp::parse(
        &accepted_at.to_rfc3339_opts(SecondsFormat::Millis, true),
    )?);
    let next_seq_u64 = u64::try_from(head.next_entry_seq)
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let next_sv_i64 = prior_sv_i64
        .checked_add(1)
        .ok_or(StateMachineError::CoordinateOverflow)?;
    let next_epoch_i64 = prior_epoch_i64
        .checked_add(1)
        .ok_or(StateMachineError::CoordinateOverflow)?;
    let next_entry_seq_i64 = head
        .next_entry_seq
        .checked_add(1)
        .ok_or(StateMachineError::CoordinateOverflow)?;

    // 3. Load current active participants and active leaves under the head lock.
    let participant_rows: Vec<ActiveParticipantRow> = sqlx::query_as(
        r#"
        SELECT participant_period_id, user_did, status, role
          FROM chat.participants
         WHERE conversation_id = $1
           AND current_membership
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;
    let participants_by_did: BTreeMap<String, ActiveParticipantRow> = participant_rows
        .into_iter()
        .map(|row| (row.user_did.clone(), row))
        .collect();

    let active_leaf_rows: Vec<ActiveLeafRow> = sqlx::query_as(
        r#"
        SELECT leaf_period_id, user_did, device_id, leaf_index,
               basic_credential, leaf_signature_key, leaf_key_id, leaf_auth_generation
          FROM chat.member_devices
         WHERE conversation_id = $1
           AND generation = $2
           AND removed_state_version IS NULL
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(prior_generation_i64)
    .fetch_all(&mut **transaction)
    .await?;
    let active_leaves_by_device: BTreeMap<(String, Uuid), ActiveLeafRow> = active_leaf_rows
        .iter()
        .map(|row| ((row.user_did.clone(), row.device_id), row.clone()))
        .collect();

    let actor_did = mutation.actor_did().as_str().to_owned();
    let actor_device_id = Uuid::from_bytes(*mutation.actor_device_id().as_bytes());
    let actor_participant = participants_by_did
        .get(&actor_did)
        .ok_or(StateMachineError::NotParticipant)?;
    if actor_participant.status != "active" {
        return Err(StateMachineError::NotMember.into());
    }
    let actor_role = match actor_participant.role.as_str() {
        "admin" => TransitionActorRole::Admin,
        "moderator" => TransitionActorRole::Moderator,
        "member" => TransitionActorRole::Member,
        _ => return Err(StateMachineError::InvalidHydrationAuthority.into()),
    };
    let actor_leaf = active_leaves_by_device
        .get(&(actor_did.clone(), actor_device_id))
        .ok_or(StateMachineError::InvalidCommitEffects)?;

    // 4. Lock and validate all recoveryRequestIds + enforce MANDATORY Batch Composition Rule.
    let mut recovery_uuids: Vec<Uuid> = manifest
        .recovery_request_ids
        .iter()
        .map(|bytes| Uuid::from_bytes(*bytes))
        .collect();
    recovery_uuids.sort();
    let mut locked_recoveries: BTreeMap<Uuid, LockedRecoveryRow> = BTreeMap::new();
    let mut recovery_kinds: Vec<LeafRecoveryKind> = Vec::with_capacity(recovery_uuids.len());
    let mut replaced_leaf_by_request: BTreeMap<Uuid, ActiveLeafRow> = BTreeMap::new();

    for req_id in &recovery_uuids {
        let row: LockedRecoveryRow = sqlx::query_as(
            r#"
            SELECT req.recovery_request_id, req.conversation_id, req.generation,
                   req.requester_did, req.requester_device_id, req.requester_key_id,
                   req.requester_auth_generation, req.recovery_kind,
                   req.bound_state_version, req.replaced_leaf_period_id,
                   req.status, req.expires_at,
                   res.status AS reservation_status,
                   res.expires_at AS reservation_expires_at,
                   res.key_package_ref,
                   kp.status AS package_status,
                   kp.not_before AS package_not_before,
                   kp.not_after AS package_not_after,
                   dev.status AS device_status,
                   dev.revoked_at AS device_revoked_at,
                   dev.auth_generation AS device_auth_generation,
                   dk.revoked_at AS key_revoked_at
              FROM chat.leaf_recovery_requests req
              JOIN chat.key_package_reservations res
                ON res.recovery_request_id = req.recovery_request_id
              JOIN chat.key_packages kp
                ON kp.key_package_ref = res.key_package_ref
              JOIN chat.devices dev
                ON dev.user_did = req.requester_did
               AND dev.device_id = req.requester_device_id
              JOIN chat.device_keys dk
                ON dk.user_did = req.requester_did
               AND dk.device_id = req.requester_device_id
               AND dk.key_id = req.requester_key_id
             WHERE req.recovery_request_id = $1
             FOR UPDATE OF req, res, kp
            "#,
        )
        .bind(req_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(StateMachineError::LeafRecoveryNotFound)?;

        if row.conversation_id != conversation_id || row.status != "open" {
            return Err(StateMachineError::LeafRecoveryNotFound.into());
        }
        // Generation-scoped matching on `channel`: same generation, bound_state_version <= prior.
        if row.generation != prior_generation_i64 || row.bound_state_version > prior_sv_i64 {
            return Err(StateMachineError::LeafRecoverySuperseded.into());
        }
        if accepted_at >= row.expires_at
            || accepted_at >= row.reservation_expires_at
            || accepted_at >= row.package_not_after
        {
            return Err(StateMachineError::WorkExpired.into());
        }
        if row.reservation_status != "active"
            || row.package_status != "reserved"
            || row.package_not_before > accepted_at
            || row.device_status != "active"
            || row.device_revoked_at.is_some()
            || row.device_auth_generation != row.requester_auth_generation
            || row.key_revoked_at.is_some()
        {
            return Err(StateMachineError::LeafRecoverySuperseded.into());
        }
        if row.requester_did == actor_did && row.requester_device_id == actor_device_id {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
        let target_participant = participants_by_did
            .get(&row.requester_did)
            .ok_or(StateMachineError::NotParticipant)?;
        if target_participant.status != "active" {
            return Err(StateMachineError::NotMember.into());
        }

        let kind = match row.recovery_kind.as_str() {
            "add" => LeafRecoveryKind::Add,
            "replace" => LeafRecoveryKind::Replace,
            "joinAdd" => LeafRecoveryKind::JoinAdd,
            _ => return Err(StateMachineError::InvalidHydrationAuthority.into()),
        };
        recovery_kinds.push(kind);

        let existing_leaf =
            active_leaves_by_device.get(&(row.requester_did.clone(), row.requester_device_id));
        match kind {
            LeafRecoveryKind::Add | LeafRecoveryKind::JoinAdd => {
                if existing_leaf.is_some() {
                    return Err(StateMachineError::RecoveryKindMismatch.into());
                }
            }
            LeafRecoveryKind::Replace => {
                let current_leaf = existing_leaf.ok_or(StateMachineError::RecoveryKindMismatch)?;
                if row.replaced_leaf_period_id != Some(current_leaf.leaf_period_id) {
                    return Err(StateMachineError::LeafRecoverySuperseded.into());
                }
                replaced_leaf_by_request.insert(*req_id, current_leaf.clone());
            }
        }
        locked_recoveries.insert(*req_id, row);
    }

    // MANDATORY Batch Composition Rule (Review Focus #2, D-2/O13):
    // Strictly reject any batch mixing `joinAdd` with `add` or `replace`!
    enforce_batch_recovery_composition(&recovery_kinds)?;

    // 5. Lock and validate all leaveRequestIds (generation-scoped on `channel`).
    let mut leave_uuids: Vec<Uuid> = manifest
        .leave_request_ids
        .iter()
        .map(|bytes| Uuid::from_bytes(*bytes))
        .collect();
    leave_uuids.sort();
    let mut locked_leaves: BTreeMap<Uuid, LockedLeaveRow> = BTreeMap::new();
    let mut leave_requester_dids: BTreeSet<String> = BTreeSet::new();

    for leave_id in &leave_uuids {
        let row: LockedLeaveRow = sqlx::query_as(
            r#"
            SELECT leave_request_id, conversation_id, requester_did,
                   prior_generation, prior_state_version, status, expires_at
              FROM chat.leave_requests
             WHERE leave_request_id = $1
             FOR UPDATE
            "#,
        )
        .bind(leave_id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(StateMachineError::LeaveRequestNotFound)?;
        if row.conversation_id != conversation_id
            || row.status != "pending"
            || row.prior_generation != prior_generation_i64
            || row.prior_state_version > prior_sv_i64
        {
            return Err(StateMachineError::LeaveRequestNotFound.into());
        }
        if accepted_at >= row.expires_at {
            return Err(StateMachineError::WorkExpired.into());
        }
        if row.requester_did == actor_did {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
        let requester_participant = participants_by_did
            .get(&row.requester_did)
            .ok_or(StateMachineError::NotParticipant)?;
        if requester_participant.status != "active" {
            return Err(StateMachineError::NotMember.into());
        }
        if !active_leaf_rows
            .iter()
            .any(|leaf| leaf.user_did == row.requester_did)
        {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
        if !leave_requester_dids.insert(row.requester_did.clone()) {
            return Err(StateMachineError::InvalidTransition.into());
        }
        locked_leaves.insert(*leave_id, row);
    }

    // 6. Validate manifest participantChanges & leafChanges authorization.
    let mut removed_participants: BTreeSet<String> = BTreeSet::new();
    let mut non_leave_kicked_participants: BTreeSet<String> = BTreeSet::new();
    for change in &manifest.participant_changes {
        match change {
            ManifestParticipantChange::Remove(principal) => {
                let did = std::str::from_utf8(principal.as_bytes())
                    .map_err(|_| StateMachineError::InvalidPrincipal)?
                    .to_owned();
                if did == actor_did {
                    return Err(StateMachineError::InvalidPolicyAuthority.into());
                }
                let target = participants_by_did
                    .get(&did)
                    .ok_or(StateMachineError::NotParticipant)?;
                if !leave_requester_dids.contains(&did) {
                    let allowed = match actor_role {
                        TransitionActorRole::Admin => true,
                        TransitionActorRole::Moderator => target.role != "admin",
                        TransitionActorRole::Member => false,
                    };
                    if !allowed {
                        return Err(StateMachineError::AdminRequired.into());
                    }
                    non_leave_kicked_participants.insert(did.clone());
                }
                removed_participants.insert(did);
            }
            ManifestParticipantChange::Add(_) | ManifestParticipantChange::ChangeRole(_, _) => {
                return Err(StateMachineError::InvalidTransition.into());
            }
        }
    }
    for did in &leave_requester_dids {
        if !removed_participants.contains(did) {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
    }
    // Never remove the last active administrator.
    let remaining_active_admins = participants_by_did
        .values()
        .filter(|p| {
            p.status == "active" && p.role == "admin" && !removed_participants.contains(&p.user_did)
        })
        .count();
    if remaining_active_admins == 0 {
        return Err(StateMachineError::LastAdminRequired.into());
    }

    let mut manifest_adds: BTreeMap<(String, Uuid), (Uuid, [u8; 32])> = BTreeMap::new();
    let mut manifest_removes: BTreeSet<(String, Uuid)> = BTreeSet::new();
    for change in &manifest.leaf_changes {
        match change {
            ManifestLeafChange::Add {
                device,
                recovery_request_id,
                key_package_ref,
            } => {
                let did = std::str::from_utf8(device.principal().as_bytes())
                    .map_err(|_| StateMachineError::InvalidPrincipal)?
                    .to_owned();
                let dev_id = Uuid::from_bytes(*device.device_id());
                let req_id = Uuid::from_bytes(*recovery_request_id);
                if removed_participants.contains(&did) {
                    return Err(StateMachineError::InvalidCommitEffects.into());
                }
                let rec = locked_recoveries
                    .get(&req_id)
                    .ok_or(StateMachineError::LeafRecoveryNotFound)?;
                if rec.requester_did != did
                    || rec.requester_device_id != dev_id
                    || rec.key_package_ref.as_slice() != key_package_ref.as_slice()
                {
                    return Err(StateMachineError::RecoveryDeviceMismatch.into());
                }
                if manifest_adds
                    .insert((did, dev_id), (req_id, *key_package_ref))
                    .is_some()
                {
                    return Err(StateMachineError::InvalidCommitEffects.into());
                }
            }
            ManifestLeafChange::Remove(device) => {
                let did = std::str::from_utf8(device.principal().as_bytes())
                    .map_err(|_| StateMachineError::InvalidPrincipal)?
                    .to_owned();
                let dev_id = Uuid::from_bytes(*device.device_id());
                if did == actor_did && dev_id == actor_device_id {
                    return Err(StateMachineError::InvalidCommitEffects.into());
                }
                if !active_leaves_by_device.contains_key(&(did.clone(), dev_id)) {
                    return Err(StateMachineError::InvalidCommitEffects.into());
                }
                if !manifest_removes.insert((did, dev_id)) {
                    return Err(StateMachineError::InvalidCommitEffects.into());
                }
            }
        }
    }

    // 1:1 check between locked recovery requests and manifest adds (+ replace removes).
    if manifest_adds.len() != locked_recoveries.len() {
        return Err(StateMachineError::InvalidCommitEffects.into());
    }
    let mut replaced_devices: BTreeSet<(String, Uuid)> = BTreeSet::new();
    for (req_id, rec) in &locked_recoveries {
        let key = (rec.requester_did.clone(), rec.requester_device_id);
        if manifest_adds.get(&key).map(|(id, _)| id) != Some(req_id) {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
        if rec.recovery_kind == "replace" {
            if !manifest_removes.contains(&key) {
                return Err(StateMachineError::InvalidCommitEffects.into());
            }
            replaced_devices.insert(key);
        } else if manifest_removes.contains(&key) {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
    }

    // Every removed participant MUST have ALL their active leaves removed.
    for removed_did in &removed_participants {
        for leaf in active_leaf_rows
            .iter()
            .filter(|leaf| &leaf.user_did == removed_did)
        {
            if !manifest_removes.contains(&(leaf.user_did.clone(), leaf.device_id)) {
                return Err(StateMachineError::InvalidCommitEffects.into());
            }
        }
    }

    // Every direct (non-replace, non-leave) leaf removal must be authorized
    // (same-DID self-removal, channel admin, or channel moderator on non-admin).
    for (rem_did, rem_dev) in &manifest_removes {
        if replaced_devices.contains(&(rem_did.clone(), *rem_dev))
            || leave_requester_dids.contains(rem_did)
        {
            continue;
        }
        if rem_did != &actor_did {
            let target = participants_by_did
                .get(rem_did)
                .ok_or(StateMachineError::NotParticipant)?;
            let allowed = match actor_role {
                TransitionActorRole::Admin => true,
                TransitionActorRole::Moderator => target.role != "admin",
                TransitionActorRole::Member => false,
            };
            if !allowed {
                return Err(StateMachineError::AdminRequired.into());
            }
        }
    }

    // Check post-batch total leaf count <= 2,000 AND per-DID active leaf budget <= max_leaves_per_did (default 8).
    let mut projected_leaves_per_did: BTreeMap<&str, usize> = BTreeMap::new();
    for leaf in &active_leaf_rows {
        if !manifest_removes.contains(&(leaf.user_did.clone(), leaf.device_id)) {
            *projected_leaves_per_did
                .entry(leaf.user_did.as_str())
                .or_insert(0) += 1;
        }
    }
    for (did, _) in manifest_adds.keys() {
        *projected_leaves_per_did.entry(did.as_str()).or_insert(0) += 1;
    }
    let projected_total_leaves: usize = projected_leaves_per_did.values().sum();
    if projected_total_leaves == 0 {
        return Err(StateMachineError::InvalidCommitEffects.into());
    }
    if projected_total_leaves > MAX_CHANNEL_LEAVES {
        return Err(StateMachineError::ConversationLeafLimitReached.into());
    }
    if projected_leaves_per_did
        .values()
        .any(|count| *count > max_leaves_per_did)
    {
        return Err(StateMachineError::ParticipantLeafLimitReached.into());
    }

    // 7. Single-decode `CBPGSNAP` v4 Commit verification (`process_channel_commit`).
    let prior_snapshot_sha: [u8; 32] = head
        .snapshot_sha256
        .as_slice()
        .try_into()
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let prior_tree_summary_sha: [u8; 32] = head
        .tree_summary_sha256
        .as_slice()
        .try_into()
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let prior_public_state = load_persisted_channel_snapshot_for_commit(
        prior,
        &head.public_snapshot_bytes,
        prior_snapshot_sha,
        &head.tree_summary_bytes,
        &prior_tree_summary_sha,
    )
    .map_err(StateMachineError::from)?;
    let now_unix_seconds = trusted_unix_millis_to_seconds(accepted_at.timestamp_millis())
        .ok_or(StateMachineError::InvalidServerTime)?;
    let verified_commit = process_channel_commit(
        &prior_public_state,
        &commit_bytes,
        &aad_bytes,
        next,
        now_unix_seconds,
        MAX_CHANNEL_LEAVES,
    )
    .map_err(StateMachineError::from)?;

    // Verify commit sender matches actor's current active leaf.
    let sender = verified_commit.sender_update();
    if i64::from(sender.leaf_index()) != actor_leaf.leaf_index
        || sender.basic_credential() != actor_leaf.basic_credential.as_slice()
        || sender.signature_key() != actor_leaf.leaf_signature_key.as_slice()
    {
        return Err(StateMachineError::InvalidCommitEffects.into());
    }
    if let Some(prior_tree_leaf) = prior_public_state
        .binding()
        .tree_summary()
        .leaves()
        .iter()
        .find(|leaf| leaf.leaf_index() == sender.leaf_index())
    {
        if !encryption_key_commitment_matches(
            prior_tree_leaf.encryption_key(),
            sender.prior_encryption_key(),
        ) {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
    }

    // Verify exact 1:1 bijection between MLS Commit Adds and manifest Adds.
    if verified_commit.adds().len() != manifest_adds.len() {
        return Err(StateMachineError::InvalidCommitEffects.into());
    }
    let mut commit_adds_by_device: BTreeMap<(String, Uuid), (u32, Vec<u8>, Vec<u8>, [u8; 32])> =
        BTreeMap::new();
    for add in verified_commit.adds() {
        let mut matched: Option<(String, Uuid)> = None;
        for ((did, dev_id), (_, kp_ref)) in &manifest_adds {
            let expected_cred = format!("{did}#{}", dev_id.hyphenated());
            if add.basic_credential() == expected_cred.as_bytes() && add.key_package_ref() == kp_ref
            {
                matched = Some((did.clone(), *dev_id));
                break;
            }
        }
        let key = matched.ok_or(StateMachineError::InvalidCommitEffects)?;
        if commit_adds_by_device
            .insert(
                key,
                (
                    add.leaf_index(),
                    add.basic_credential().to_vec(),
                    add.signature_key().to_vec(),
                    *add.key_package_ref(),
                ),
            )
            .is_some()
        {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
    }

    // Verify exact 1:1 bijection between MLS Commit Removes and manifest Removes.
    if verified_commit.removes().len() != manifest_removes.len() {
        return Err(StateMachineError::InvalidCommitEffects.into());
    }
    let mut removed_leaf_rows: Vec<(ActiveLeafRow, bool)> =
        Vec::with_capacity(manifest_removes.len());
    for remove in verified_commit.removes() {
        let matched = active_leaf_rows.iter().find(|leaf| {
            i64::from(remove.leaf_index()) == leaf.leaf_index
                && remove.basic_credential() == leaf.basic_credential.as_slice()
                && remove.signature_key() == leaf.leaf_signature_key.as_slice()
        });
        let Some(leaf) = matched else {
            return Err(StateMachineError::InvalidCommitEffects.into());
        };
        let key = (leaf.user_did.clone(), leaf.device_id);
        if !manifest_removes.contains(&key) {
            return Err(StateMachineError::InvalidCommitEffects.into());
        }
        let is_replace = replaced_devices.contains(&key);
        removed_leaf_rows.push((leaf.clone(), is_replace));
    }

    // 8. Validate multi-recipient `batchWelcomeBundle` & rebuild canonical 1-recipient Welcomes.
    struct RebuiltBatchDelivery {
        delivery_welcome_id: Uuid,
        recipient_did: String,
        recipient_device_id: Uuid,
        recovery_request_id: Uuid,
        key_package_ref: [u8; 32],
        encrypted_group_secrets_bytes: Vec<u8>,
        encrypted_group_secrets_sha256: [u8; 32],
        rebuilt_wrapper_bytes: Vec<u8>,
        rebuilt_wrapper_sha256: [u8; 32],
        expires_at: DateTime<Utc>,
    }
    struct ValidatedSharedBundle {
        bundle_welcome_id: Uuid,
        ciphersuite: i32,
        encrypted_group_info_bytes: Vec<u8>,
        encrypted_group_info_sha256: [u8; 32],
        deliveries: Vec<RebuiltBatchDelivery>,
    }

    let validated_welcome_bundle: Option<ValidatedSharedBundle> =
        match (&manifest.welcome_bundle, locked_recoveries.is_empty()) {
            (None, true) => None,
            (Some(_), true) | (None, false) => {
                return Err(StateMachineError::InvalidWelcomeMapping.into());
            }
            (Some(bundle), false) => {
                if bundle.deliveries.len() != locked_recoveries.len() {
                    return Err(StateMachineError::InvalidWelcomeMapping.into());
                }
                let mut expected_pairs: Vec<([u8; 32], [u8; 32])> =
                    Vec::with_capacity(bundle.deliveries.len());
                for d in &bundle.deliveries {
                    let req_id = Uuid::from_bytes(d.recovery_request_id);
                    let rec = locked_recoveries
                        .get(&req_id)
                        .ok_or(StateMachineError::InvalidWelcomeMapping)?;
                    let d_did = std::str::from_utf8(d.recipient.principal().as_bytes())
                        .map_err(|_| StateMachineError::InvalidPrincipal)?;
                    let d_dev = Uuid::from_bytes(*d.recipient.device_id());
                    if rec.requester_did != d_did
                        || rec.requester_device_id != d_dev
                        || rec.key_package_ref.as_slice() != d.key_package_ref.as_slice()
                    {
                        return Err(StateMachineError::InvalidWelcomeMapping.into());
                    }
                    expected_pairs.push((d.key_package_ref, d.encrypted_group_secrets_sha256));
                }
                let verified_bw = verify_batch_welcome(
                    &bundle.opaque_welcome,
                    &bundle.shared_encrypted_group_info_sha256,
                    &expected_pairs,
                    crate::chat_protocol::wire::MAX_PUBLIC_MESSAGE_WIRE_BYTES_CHANNEL,
                )
                .map_err(|_| StateMachineError::InvalidWelcomeMapping)?;

                let mut egs_by_ref: BTreeMap<[u8; 32], (Vec<u8>, [u8; 32])> = BTreeMap::new();
                for d in verified_bw.entries() {
                    egs_by_ref.insert(
                        *d.key_package_ref(),
                        (
                            d.encrypted_group_secrets_bytes().to_vec(),
                            *d.encrypted_group_secrets_sha256(),
                        ),
                    );
                }

                let mut deliveries = Vec::with_capacity(bundle.deliveries.len());
                for d in &bundle.deliveries {
                    let req_id = Uuid::from_bytes(d.recovery_request_id);
                    let rec = locked_recoveries
                        .get(&req_id)
                        .ok_or(StateMachineError::InvalidWelcomeMapping)?;
                    let (egs_bytes, egs_sha) = egs_by_ref
                        .remove(&d.key_package_ref)
                        .ok_or(StateMachineError::InvalidWelcomeMapping)?;
                    let rebuilt_wrapper_bytes = rebuild_single_recipient_welcome(
                        verified_bw.ciphersuite(),
                        &egs_bytes,
                        verified_bw.encrypted_group_info(),
                    )
                    .map_err(|_| StateMachineError::InvalidWelcomeMapping)?;
                    let rebuilt_wrapper_sha256: [u8; 32] =
                        Sha256::digest(&rebuilt_wrapper_bytes).into();
                    let delivery_welcome_id = Uuid::from_bytes(derive_batch_delivery_welcome_id(
                        &bundle.welcome_id,
                        &d.recovery_request_id,
                    ));
                    let expires_at = cap_channel_welcome_expires_at(
                        "channel",
                        accepted_at,
                        rec.package_not_after,
                    );
                    deliveries.push(RebuiltBatchDelivery {
                        delivery_welcome_id,
                        recipient_did: rec.requester_did.clone(),
                        recipient_device_id: rec.requester_device_id,
                        recovery_request_id: req_id,
                        key_package_ref: d.key_package_ref,
                        encrypted_group_secrets_bytes: egs_bytes,
                        encrypted_group_secrets_sha256: egs_sha,
                        rebuilt_wrapper_bytes,
                        rebuilt_wrapper_sha256,
                        expires_at,
                    });
                }
                deliveries.sort_by(|left, right| {
                    left.recipient_did
                        .as_bytes()
                        .cmp(right.recipient_did.as_bytes())
                        .then_with(|| {
                            left.recipient_device_id
                                .as_bytes()
                                .cmp(right.recipient_device_id.as_bytes())
                        })
                        .then_with(|| left.key_package_ref.cmp(&right.key_package_ref))
                        .then_with(|| {
                            left.delivery_welcome_id
                                .as_bytes()
                                .cmp(right.delivery_welcome_id.as_bytes())
                        })
                });
                Some(ValidatedSharedBundle {
                    bundle_welcome_id: Uuid::from_bytes(bundle.welcome_id),
                    ciphersuite: i32::from(verified_bw.ciphersuite()),
                    encrypted_group_info_bytes: verified_bw.encrypted_group_info().to_vec(),
                    encrypted_group_info_sha256: *verified_bw.shared_encrypted_group_info_sha256(),
                    deliveries,
                })
            }
        };

    // 9. Verify carry-forward metadata snapshot matches current active metadata row.
    if !metadata_coordinate_matches(&metadata_binding, &next) {
        return Err(StateMachineError::InvalidMetadataAuthority.into());
    }
    let current_meta: CurrentMetadataRow = sqlx::query_as(
        r#"
        SELECT snapshot.origin_transition_id, snapshot.metadata_version,
               snapshot.nonce, snapshot.ciphertext_size,
               snapshot.avatar_blob_id, snapshot.avatar_ciphertext_sha256,
               snapshot.avatar_ciphertext_size,
               snapshot.avatar_binding_origin_transition_id,
               snapshot.avatar_binding_metadata_version,
               snapshot.avatar_binding_owner_did,
               snapshot.avatar_binding_owner_device_id,
               snapshot.author_did, snapshot.author_device_id, snapshot.author_key_id,
               snapshot.author_public_key, snapshot.author_auth_generation,
               snapshot.author_origin_seq, snapshot.author_role,
               snapshot.author_device_status
          FROM chat.metadata_snapshots snapshot
          JOIN chat.transitions producer
            ON producer.transition_id = snapshot.producing_transition_id
         WHERE snapshot.conversation_id = $1
           AND snapshot.generation = $2
           AND producer.entry_seq < $3
         ORDER BY producer.entry_seq DESC
         LIMIT 1
         FOR SHARE OF snapshot
        "#,
    )
    .bind(conversation_id)
    .bind(prior_generation_i64)
    .bind(head.next_entry_seq)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(StateMachineError::InvalidMetadataAuthority)?;

    let meta_author_did = std::str::from_utf8(metadata_binding.author().principal().as_bytes())
        .map_err(|_| StateMachineError::InvalidMetadataAuthority)?;
    let meta_author_dev = Uuid::from_bytes(*metadata_binding.author().device_id());
    if metadata_binding.nonce() == current_meta.nonce.as_slice() {
        return Err(StateMachineError::InvalidMetadataAuthority.into());
    }
    if metadata_binding.origin_transition_id() != current_meta.origin_transition_id.as_bytes()
        || i64::try_from(metadata_binding.metadata_version()).ok()
            != Some(current_meta.metadata_version)
        || i64::try_from(metadata_binding.ciphertext().len()).ok()
            != Some(current_meta.ciphertext_size)
        || meta_author_did != current_meta.author_did
        || meta_author_dev != current_meta.author_device_id
        || metadata_binding.signature_public_key() != current_meta.author_public_key.as_slice()
        || i64::try_from(metadata_binding.author_auth_generation_at_origin()).ok()
            != Some(current_meta.author_auth_generation)
        || i64::try_from(metadata_binding.author_origin_seq()).ok()
            != Some(current_meta.author_origin_seq)
    {
        return Err(StateMachineError::InvalidMetadataAuthority.into());
    }
    let avatar_matches = match (
        metadata_binding.avatar_binding(),
        current_meta.avatar_blob_id,
    ) {
        (None, None) => true,
        (Some(av), Some(blob_id)) => {
            av.blob_id() == blob_id.as_bytes()
                && current_meta.avatar_ciphertext_sha256.as_deref()
                    == Some(av.ciphertext_sha256().as_slice())
                && current_meta.avatar_ciphertext_size == i64::try_from(av.ciphertext_size()).ok()
        }
        _ => false,
    };
    if !avatar_matches {
        return Err(StateMachineError::InvalidMetadataAuthority.into());
    }

    // 10. Build canonical control entry & optional I13 sequencer receipt.
    let verified_entry = build_verified_control_entry(
        mutation,
        authority.endpoint(),
        CanonicalUuidV4::parse(&transition_id.hyphenated().to_string())?,
        CanonicalUuidV4::parse(&conversation_id.hyphenated().to_string())?,
        next_seq_u64,
        &trusted_instant,
        CanonicalControlServerFields::empty(ControlEntryKind::BatchMembershipFulfillment)?,
    )?;
    let products = CanonicalControlEntryProducts::mint(&verified_entry)?;
    let durable_entry_bytes = products.durable_json().to_vec();
    let durable_entry_sha256: [u8; 32] = Sha256::digest(&durable_entry_bytes).into();
    let control_receipt = if let Some(signer) = i13_signer {
        let receipt_input = I13ControlReceiptInput::from_fields(
            &conversation_id.hyphenated().to_string(),
            &transition_id.hyphenated().to_string(),
            next_seq_u64,
            trusted_instant.as_canonical().as_str(),
            &actor_did,
            &actor_device_id.hyphenated().to_string(),
            *verified_entry.mutation().request_digest(),
        )
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
        Some(
            signer
                .sign_control_receipt(&receipt_input, &next)
                .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
        )
    } else {
        None
    };
    let response_entry_bytes = match control_receipt.as_ref() {
        Some(receipt) => {
            I13ReceiptSigner::attach_control_receipt(products.canonical_response_json(), receipt)
                .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?
        }
        None => products.canonical_response_json().to_vec(),
    };

    // 11. Encode successor `CBTSUM01` v2 tree summary & extract `RatchetTree` bytes.
    let exported_ratchet_tree = verified_commit
        .exported_ratchet_tree()
        .map(|bytes| bytes.to_vec());
    let next_public_state = verified_commit.into_next();
    let next_tree_summary = next_public_state.binding().tree_summary();
    let next_tree_hash = *next_tree_summary.tree_hash();
    let next_leaf_count = i64::try_from(next_tree_summary.leaves().len())
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let encoded_tree_summary =
        encode_public_tree_summary(next_tree_summary).map_err(StateMachineError::from)?;
    let (tree_summary_bytes, tree_summary_sha256) = encoded_tree_summary.into_parts();

    // =========================================================================
    // 12. Atomic PostgreSQL writes
    // =========================================================================

    // 12a. Conversation head CAS + generation state_version CAS + new generation_state row.
    transition::cas_conversation_head(
        transaction,
        &ConversationHeadCas {
            conversation_id,
            expected_generation: prior_generation_i64,
            expected_state_version: prior_sv_i64,
            expected_next_entry_seq: head.next_entry_seq,
            successor_generation: prior_generation_i64,
            successor_state_version: next_sv_i64,
            successor_next_entry_seq: next_entry_seq_i64,
            close: None,
        },
    )
    .await
    .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

    transition::cas_generation_state_version(
        transaction,
        &GenerationStateVersionCas {
            conversation_id,
            generation: prior_generation_i64,
            expected_state_version: prior_sv_i64,
            successor_state_version: next_sv_i64,
        },
    )
    .await
    .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

    transition::insert_generation_state_row(
        transaction,
        &NewGenerationState {
            conversation_id,
            generation: prior_generation_i64,
            state_version: next_sv_i64,
            group_id: next.group_id().to_vec(),
            epoch: next_epoch_i64,
            group_context_hash: next.group_context_hash().to_vec(),
            confirmation_tag: next.confirmation_tag().to_vec(),
            lifecycle: GenerationStateLifecycle::Active,
            state_kind: GenerationStateKind::Commit,
            producing_transition_id: transition_id,
            public_snapshot_bytes: next_public_state.snapshot().to_vec(),
            snapshot_sha256: next_public_state.snapshot_sha256().to_vec(),
            tree_summary_bytes,
            tree_summary_sha256: tree_summary_sha256.to_vec(),
            leaf_count: next_leaf_count,
            created_at: accepted_at,
        },
    )
    .await
    .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

    // 12b. Persist out-of-band TLS `RatchetTree` for `getRatchetTree`.
    if let Some(tree_bytes) = exported_ratchet_tree.as_deref() {
        let tree_expires_at = validated_welcome_bundle
            .as_ref()
            .and_then(|b| b.deliveries.iter().map(|d| d.expires_at).max())
            .unwrap_or_else(|| {
                accepted_at + chrono::Duration::seconds(CHANNEL_WELCOME_MAX_TTL_SECONDS)
            });
        persist_epoch_ratchet_tree(
            transaction,
            conversation_id,
            prior_generation_i64,
            next_epoch_i64,
            &next_tree_hash,
            tree_bytes,
            accepted_at,
            tree_expires_at,
        )
        .await?;
    }

    // 12c. Control entry (`batchMembershipFulfillmentEntry`) + I13 receipt.
    let server_fields_bytes = verified_entry.server_fields_dag_cbor()?;
    let outer_entry_fingerprint = verified_entry.outer_control_fingerprint().to_vec();
    let verified_mut = verified_entry.mutation();
    delivery::append_entry_at(
        transaction,
        &AppendEntry {
            conversation_id,
            entry_id: transition_id,
            entry_kind: ControlEntryKind::BatchMembershipFulfillment
                .type_id()
                .to_owned(),
            accepted_payload_bytes: durable_entry_bytes,
            accepted_payload_sha256: durable_entry_sha256.to_vec(),
            signed_request_bytes: verified_mut
                .accepted_wrapper_bytes()
                .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?
                .to_vec(),
            request_digest: verified_mut.request_digest().to_vec(),
            signature: verified_mut.signature().to_vec(),
            server_fields_bytes,
            outer_entry_fingerprint: outer_entry_fingerprint.clone(),
            actor_did: actor_did.clone(),
            actor_device_id,
            actor_key_id: verified_mut.key_id().as_str().to_owned(),
            actor_auth_generation: i64::try_from(verified_mut.auth_generation())
                .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
            generation: Some(prior_generation_i64),
            state_version: Some(next_sv_i64),
            transition_id: Some(transition_id),
            message_id: None,
            received_at: accepted_at,
        },
        next_seq_u64,
    )
    .await?;

    if let Some(receipt) = &control_receipt {
        let receipt_bytes = serde_json::to_vec(receipt)
            .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
        delivery::set_entry_sequencer_receipt(
            transaction,
            conversation_id,
            next_seq_u64,
            &receipt_bytes,
        )
        .await?;
    }

    // 12d. Transition row + re-encrypted metadata snapshot row.
    let metadata_snapshot_id = Uuid::new_v4();
    transition::insert_transition_row(
        transaction,
        &NewTransition {
            transition_id,
            conversation_id,
            kind: TransitionKind::BatchMembershipFulfillment,
            actor_did: actor_did.clone(),
            actor_device_id,
            actor_key_id: verified_mut.key_id().as_str().to_owned(),
            actor_auth_generation: i64::try_from(verified_mut.auth_generation())
                .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
            actor_role,
            actor_device_status: "active".to_owned(),
            signed_request_bytes: verified_mut
                .accepted_wrapper_bytes()
                .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?
                .to_vec(),
            unsigned_projection_bytes: verified_mut.canonical_projection().to_vec(),
            signing_transcript_bytes: verified_mut.transcript_bytes().to_vec(),
            request_digest: verified_mut.request_digest().to_vec(),
            signature: verified_mut.signature().to_vec(),
            coordinates: TransitionCoordinates {
                prior: Some((prior_generation_i64, prior_sv_i64)),
                next: Some((prior_generation_i64, next_sv_i64)),
                retired: None,
                successor: None,
            },
            reset_request_id: None,
            close_transition_id: None,
            metadata_snapshot_id: Some(metadata_snapshot_id),
            entry_seq: head.next_entry_seq,
            accepted_at,
        },
    )
    .await
    .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

    let avatar = metadata_binding
        .avatar_binding()
        .map(|av| {
            Ok::<MetadataAvatarBinding, SubmitTransitionFacadeError>(MetadataAvatarBinding {
                avatar_blob_id: Uuid::from_bytes(*av.blob_id()),
                avatar_ciphertext_sha256: av.ciphertext_sha256().to_vec(),
                avatar_ciphertext_size: i64::try_from(av.ciphertext_size())
                    .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
                avatar_binding_origin_transition_id: current_meta
                    .avatar_binding_origin_transition_id
                    .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
                avatar_binding_metadata_version: current_meta
                    .avatar_binding_metadata_version
                    .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
                avatar_binding_owner_did: current_meta
                    .avatar_binding_owner_did
                    .clone()
                    .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
                avatar_binding_owner_device_id: current_meta
                    .avatar_binding_owner_device_id
                    .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
            })
        })
        .transpose()?;
    transition::insert_metadata_snapshot(
        transaction,
        &NewMetadataSnapshot {
            metadata_snapshot_id,
            conversation_id,
            generation: prior_generation_i64,
            state_version: next_sv_i64,
            group_id: next.group_id().to_vec(),
            epoch: next_epoch_i64,
            group_context_hash: next.group_context_hash().to_vec(),
            confirmation_tag: next.confirmation_tag().to_vec(),
            producing_transition_id: transition_id,
            origin_transition_id: current_meta.origin_transition_id,
            metadata_version: current_meta.metadata_version,
            nonce: metadata_binding.nonce().to_vec(),
            ciphertext: metadata_binding.ciphertext().to_vec(),
            ciphertext_sha256: metadata_binding.ciphertext_sha256().to_vec(),
            ciphertext_size: i64::try_from(metadata_binding.ciphertext().len())
                .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
            avatar,
            author_did: current_meta.author_did,
            author_device_id: current_meta.author_device_id,
            author_key_id: current_meta.author_key_id,
            author_public_key: current_meta.author_public_key,
            author_auth_generation: current_meta.author_auth_generation,
            author_origin_seq: current_meta.author_origin_seq,
            author_role: current_meta.author_role,
            author_device_status: current_meta.author_device_status,
            created_at: accepted_at,
        },
    )
    .await
    .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

    // 12e. Close removed leaf periods + open application intervals.
    let open_intervals: Vec<OpenIntervalRow> = sqlx::query_as(
        r#"
        SELECT recipient_did, recipient_device_id, opening_transition_id
          FROM chat.application_intervals
         WHERE conversation_id = $1
           AND generation = $2
           AND terminal_seq IS NULL
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(prior_generation_i64)
    .fetch_all(&mut **transaction)
    .await?;
    let open_intervals_by_device: BTreeMap<(String, Uuid), Uuid> = open_intervals
        .into_iter()
        .map(|r| {
            (
                (r.recipient_did, r.recipient_device_id),
                r.opening_transition_id,
            )
        })
        .collect();

    let mut closed_interval_devices: BTreeSet<(String, Uuid)> = BTreeSet::new();
    for (leaf, is_replace) in &removed_leaf_rows {
        transition::close_leaf_period(
            transaction,
            &LeafClose {
                leaf_period_id: leaf.leaf_period_id,
                removed_state_version: next_sv_i64,
                removed_transition_id: transition_id,
                removed_seq: head.next_entry_seq,
                removed_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

        let key = (leaf.user_did.clone(), leaf.device_id);
        let opening_transition_id = *open_intervals_by_device
            .get(&key)
            .ok_or(StateMachineError::InvalidIntervalBoundary)?;
        delivery::close_application_interval(
            transaction,
            &ApplicationIntervalClose {
                conversation_id,
                recipient_did: leaf.user_did.clone(),
                recipient_device_id: leaf.device_id,
                opening_transition_id,
                terminal_seq: head.next_entry_seq,
                closing_state_version: next_sv_i64,
                closing_transition_id: transition_id,
                closing_outer_entry_fingerprint: outer_entry_fingerprint.clone(),
                closing_kind: if *is_replace {
                    IntervalCloseKind::Replace
                } else {
                    IntervalCloseKind::Remove
                },
                closing_leaf_period_id: leaf.leaf_period_id,
                removed_at: accepted_at,
            },
        )
        .await?;
        closed_interval_devices.insert(key);
    }

    // 12f. Insert newly added leaf periods + open application intervals.
    for ((did, dev_id), (leaf_idx, basic_cred, sig_key, kp_ref)) in &commit_adds_by_device {
        let (req_id, _) = manifest_adds
            .get(&(did.clone(), *dev_id))
            .ok_or(StateMachineError::InvalidCommitEffects)?;
        let rec = locked_recoveries
            .get(req_id)
            .ok_or(StateMachineError::LeafRecoveryNotFound)?;
        let participant = participants_by_did
            .get(did)
            .ok_or(StateMachineError::NotParticipant)?;
        let new_leaf_period_id = Uuid::new_v4();
        transition::insert_leaf_period(
            transaction,
            &NewLeafPeriod {
                leaf_period_id: new_leaf_period_id,
                participant_period_id: participant.participant_period_id,
                conversation_id,
                generation: prior_generation_i64,
                user_did: did.clone(),
                device_id: *dev_id,
                leaf_index: i64::from(*leaf_idx),
                basic_credential: basic_cred.clone(),
                leaf_signature_key: sig_key.clone(),
                leaf_key_id: rec.requester_key_id.clone(),
                leaf_auth_generation: rec.requester_auth_generation,
                origin: LeafOrigin::KeyPackage {
                    key_package_ref: kp_ref.to_vec(),
                },
                joined_state_version: next_sv_i64,
                joined_transition_id: transition_id,
                joined_seq: head.next_entry_seq,
                created_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;

        delivery::insert_application_interval(
            transaction,
            &NewApplicationInterval {
                membership_interval_id: new_leaf_period_id,
                conversation_id,
                generation: prior_generation_i64,
                recipient_did: did.clone(),
                recipient_device_id: *dev_id,
                start_seq: head.next_entry_seq,
                opening_kind: IntervalOpeningKind::Add,
                opening_transition_id: transition_id,
                opening_outer_entry_fingerprint: outer_entry_fingerprint.clone(),
                opening_state_version: next_sv_i64,
                opening_group_id: next.group_id().to_vec(),
                opening_epoch: next_epoch_i64,
                opening_group_context_hash: next.group_context_hash().to_vec(),
                opening_confirmation_tag: next.confirmation_tag().to_vec(),
                opening_leaf_period_id: new_leaf_period_id,
                created_at: accepted_at,
            },
        )
        .await?;
    }

    // 12g. Terminalize removed participants.
    for removed_did in &removed_participants {
        let participant = participants_by_did
            .get(removed_did)
            .ok_or(StateMachineError::NotParticipant)?;
        transition::terminalize_participant_period(
            transaction,
            &ParticipantTerminalization {
                participant_period_id: participant.participant_period_id,
                removing_transition_id: transition_id,
                removing_seq: head.next_entry_seq,
                removed_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
    }

    // 12h. Fulfill all batched recovery requests / reservations / packages (atomic consume-once CAS).
    for (req_id, rec) in &locked_recoveries {
        transition::terminalize_leaf_recovery_request(
            transaction,
            *req_id,
            &LeafRecoveryTermination::Fulfilled {
                fulfilling_transition_id: transition_id,
                terminal_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
        transition::terminalize_reservation(
            transaction,
            *req_id,
            &ReservationTermination::Consumed {
                consumed_transition_id: transition_id,
                terminal_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
        let kp_ref: [u8; 32] = rec
            .key_package_ref
            .as_slice()
            .try_into()
            .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
        transition::cas_key_package_status(
            transaction,
            &kp_ref,
            RepoPackageStatus::Reserved,
            &PackageSuccessor::Consume {
                terminal_transition_id: transition_id,
                terminal_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
    }

    // 12i. Fulfill all batched leave requests.
    for leave_id in &leave_uuids {
        transition::terminalize_leave_request(
            transaction,
            *leave_id,
            &LeaveRequestTermination::Fulfilled {
                terminal_request_digest: verified_mut.request_digest().to_vec(),
                terminal_transition_id: transition_id,
                terminal_at: accepted_at,
            },
        )
        .await
        .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
    }

    // 12j. Supersede/expire invalidated sibling work (open recoveries / pending leaves / pending Welcomes)
    // for removed participants or removed/replaced leaves. Unaffected sibling channel work survives!
    let mut final_active_leaves: BTreeSet<(String, Uuid)> = active_leaf_rows
        .iter()
        .map(|l| (l.user_did.clone(), l.device_id))
        .filter(|key| !manifest_removes.contains(key))
        .collect();
    for key in commit_adds_by_device.keys() {
        final_active_leaves.insert(key.clone());
    }
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
    )
    .fetch_one(&mut **transaction)
    .await?;

    // Clean up any other open recovery requests invalidated by expiry, participant removal, or leaf removal/addition.
    let other_open_recoveries: Vec<(
        Uuid,
        String,
        Uuid,
        String,
        DateTime<Utc>,
        Vec<u8>,
        DateTime<Utc>,
    )> = sqlx::query_as(
        r#"
            SELECT req.recovery_request_id, req.requester_did, req.requester_device_id,
                   req.recovery_kind, req.expires_at, res.key_package_ref, kp.not_after
              FROM chat.leaf_recovery_requests req
              JOIN chat.key_package_reservations res
                ON res.recovery_request_id = req.recovery_request_id
              JOIN chat.key_packages kp
                ON kp.key_package_ref = res.key_package_ref
             WHERE req.conversation_id = $1
               AND req.generation = $2
               AND req.status = 'open'
             ORDER BY req.recovery_request_id
             FOR UPDATE OF req, res, kp
            "#,
    )
    .bind(conversation_id)
    .bind(prior_generation_i64)
    .fetch_all(&mut **transaction)
    .await?;
    for (req_id, r_did, r_dev, r_kind, r_exp, kp_ref_vec, kp_not_after) in other_open_recoveries {
        let kp_ref: [u8; 32] = kp_ref_vec
            .as_slice()
            .try_into()
            .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
        if accepted_at >= r_exp {
            transition::terminalize_leaf_recovery_request(
                transaction,
                req_id,
                &LeafRecoveryTermination::Expired { terminal_at: r_exp },
            )
            .await
            .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
            transition::terminalize_reservation(
                transaction,
                req_id,
                &ReservationTermination::Expired { terminal_at: r_exp },
            )
            .await
            .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
            let pkg_succ = if r_exp >= kp_not_after {
                PackageSuccessor::Expire {
                    terminal_at: kp_not_after,
                }
            } else {
                PackageSuccessor::Reactivate
            };
            transition::cas_key_package_status(
                transaction,
                &kp_ref,
                RepoPackageStatus::Reserved,
                &pkg_succ,
            )
            .await
            .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
        } else {
            let participant_gone = removed_participants.contains(&r_did);
            let has_leaf = final_active_leaves.contains(&(r_did.clone(), r_dev));
            let leaf_incompatible = match r_kind.as_str() {
                "add" | "joinAdd" => has_leaf,
                "replace" => !has_leaf,
                _ => true,
            };
            if participant_gone || leaf_incompatible {
                transition::terminalize_leaf_recovery_request(
                    transaction,
                    req_id,
                    &LeafRecoveryTermination::SupersededByTransition {
                        terminal_transition_id: transition_id,
                        terminal_at: accepted_at,
                    },
                )
                .await
                .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
                transition::terminalize_reservation(
                    transaction,
                    req_id,
                    &ReservationTermination::ReleasedByTransition {
                        terminal_transition_id: transition_id,
                        terminal_at: accepted_at,
                    },
                )
                .await
                .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
                transition::cas_key_package_status(
                    transaction,
                    &kp_ref,
                    RepoPackageStatus::Reserved,
                    &PackageSuccessor::Reactivate,
                )
                .await
                .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
            }
        }
    }

    // Clean up any other pending leave requests invalidated by expiry, participant removal, or zero leaves.
    let other_pending_leaves: Vec<(Uuid, String, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT leave_request_id, requester_did, expires_at
          FROM chat.leave_requests
         WHERE conversation_id = $1
           AND prior_generation = $2
           AND status = 'pending'
         ORDER BY leave_request_id
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(prior_generation_i64)
    .fetch_all(&mut **transaction)
    .await?;
    for (leave_id, req_did, l_exp) in other_pending_leaves {
        if accepted_at >= l_exp {
            transition::terminalize_leave_request(
                transaction,
                leave_id,
                &LeaveRequestTermination::Expired { terminal_at: l_exp },
            )
            .await
            .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
        } else if removed_participants.contains(&req_did)
            || !final_active_leaves.iter().any(|(d, _)| d == &req_did)
        {
            transition::terminalize_leave_request(
                transaction,
                leave_id,
                &LeaveRequestTermination::Stale {
                    terminal_request_digest: verified_mut.request_digest().to_vec(),
                    terminal_transition_id: transition_id,
                    terminal_at: accepted_at,
                },
            )
            .await
            .map_err(crate::chat_protocol::state_machine::ExecutorError::from)?;
        }
    }

    // Supersede any pending prior-epoch Welcomes whose recipient lost their leaf (removed/replaced).
    let pending_welcomes_to_supersede: Vec<(Uuid, String, Uuid, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT wd.welcome_id, wd.recipient_did, wd.recipient_device_id, wd.expires_at
          FROM chat.welcome_bundles wb
          JOIN chat.welcome_deliveries wd ON wd.welcome_id = wb.welcome_id
         WHERE wb.conversation_id = $1
           AND wb.generation = $2
           AND wd.status = 'pending'
         ORDER BY wd.welcome_id
         FOR UPDATE OF wd
        "#,
    )
    .bind(conversation_id)
    .bind(prior_generation_i64)
    .fetch_all(&mut **transaction)
    .await?;
    for (old_welcome_id, w_did, w_dev, w_exp) in pending_welcomes_to_supersede {
        let key = (w_did.clone(), w_dev);
        if accepted_at < w_exp
            && (removed_participants.contains(&w_did)
                || manifest_removes.contains(&key)
                || !final_active_leaves.contains(&key))
        {
            let payload =
                delivery::canonical_welcome_disposition_event_payload(old_welcome_id, "superseded");
            let audience = vec![(w_did.clone(), w_dev)];
            let recipients = delivery::lock_event_recipients(
                transaction,
                &audience,
                EventEntitlementKind::Welcome,
            )
            .await?;
            let disp_pos = delivery::append_event(
                transaction,
                &NewEvent {
                    event_id: Uuid::new_v4(),
                    event_kind: EventKind::WelcomeDisposition,
                    payload_bytes: payload,
                    created_at: accepted_at,
                    protocol_instance_id,
                },
            )
            .await?;
            delivery::insert_event_recipients(transaction, disp_pos, &recipients).await?;
            delivery::enqueue_outbox(
                transaction,
                Uuid::new_v4(),
                disp_pos,
                OutboxWorkKind::Stream,
                accepted_at,
            )
            .await?;
            delivery::terminalize_welcome_delivery_for_supersession(
                transaction,
                old_welcome_id,
                &WelcomeDisposition::SupersededByTransition {
                    terminal_transition_id: transition_id,
                },
                accepted_at,
                disp_pos,
            )
            .await?;
        }
    }

    // 12k. Persist ONE `welcome_shared_group_info` + per-delivery `welcome_bundles` (`wrapper_bytes = NULL`)
    //      + `welcome_deliveries` (`<= 24h` channel TTL).
    let mut welcome_views: Vec<JsonValue> = Vec::new();
    let mut welcome_event_positions: Vec<i64> = Vec::new();
    if let Some(shared) = &validated_welcome_bundle {
        delivery::insert_welcome_shared_group_info(
            transaction,
            &NewWelcomeSharedGroupInfo {
                shared_group_info_id: shared.bundle_welcome_id,
                conversation_id,
                transition_id,
                ciphersuite: shared.ciphersuite,
                encrypted_group_info_bytes: shared.encrypted_group_info_bytes.clone(),
                encrypted_group_info_sha256: shared.encrypted_group_info_sha256.to_vec(),
                created_at: accepted_at,
            },
        )
        .await?;

        for d in &shared.deliveries {
            delivery::insert_batch_welcome_bundle(
                transaction,
                &NewBatchWelcomeBundle {
                    welcome_id: d.delivery_welcome_id,
                    conversation_id,
                    transition_id,
                    entry_seq: head.next_entry_seq,
                    generation: prior_generation_i64,
                    state_version: next_sv_i64,
                    group_id: next.group_id().to_vec(),
                    epoch: next_epoch_i64,
                    group_context_hash: next.group_context_hash().to_vec(),
                    confirmation_tag: next.confirmation_tag().to_vec(),
                    wrapper_sha256: d.rebuilt_wrapper_sha256.to_vec(),
                    shared_group_info_id: shared.bundle_welcome_id,
                    encrypted_group_secrets_bytes: d.encrypted_group_secrets_bytes.clone(),
                    encrypted_group_secrets_sha256: d.encrypted_group_secrets_sha256.to_vec(),
                    shared_encrypted_group_info_sha256: shared.encrypted_group_info_sha256.to_vec(),
                    created_at: accepted_at,
                },
            )
            .await?;

            delivery::insert_welcome_delivery(
                transaction,
                &NewWelcomeDelivery {
                    welcome_id: d.delivery_welcome_id,
                    recipient_did: d.recipient_did.clone(),
                    recipient_device_id: d.recipient_device_id,
                    recovery_request_id: d.recovery_request_id,
                    key_package_ref: d.key_package_ref.to_vec(),
                    expires_at: d.expires_at,
                },
            )
            .await?;

            let payload = delivery::canonical_welcome_available_event_payload(
                d.delivery_welcome_id,
                conversation_id,
            );
            let audience = vec![(d.recipient_did.clone(), d.recipient_device_id)];
            let recipients = delivery::lock_event_recipients(
                transaction,
                &audience,
                EventEntitlementKind::Welcome,
            )
            .await?;
            if !recipients.is_empty() {
                let pos = delivery::append_event(
                    transaction,
                    &NewEvent {
                        event_id: Uuid::new_v4(),
                        event_kind: EventKind::WelcomeAvailable,
                        payload_bytes: payload,
                        created_at: accepted_at,
                        protocol_instance_id,
                    },
                )
                .await?;
                delivery::insert_event_recipients(transaction, pos, &recipients).await?;
                delivery::enqueue_outbox(
                    transaction,
                    Uuid::new_v4(),
                    pos,
                    OutboxWorkKind::Stream,
                    accepted_at,
                )
                .await?;
                welcome_event_positions.push(pos);
            }

            welcome_views.push(json!({
                "welcomeId": d.delivery_welcome_id.hyphenated().to_string(),
                "conversationId": conversation_id.hyphenated().to_string(),
                "transitionSeq": head.next_entry_seq,
                "coordinates": canonical_coordinate_json(&next)
                    .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
                "status": "pending",
                "opaqueWelcome": {"$bytes": STANDARD.encode(&d.rebuilt_wrapper_bytes)},
                "sha256": {"$bytes": STANDARD.encode(d.rebuilt_wrapper_sha256)},
                "sharedEncryptedGroupInfoSha256": {
                    "$bytes": STANDARD.encode(shared.encrypted_group_info_sha256)
                },
                "encryptedGroupSecretsSha256": {
                    "$bytes": STANDARD.encode(d.encrypted_group_secrets_sha256)
                },
                "recipientDid": d.recipient_did,
                "recipientDeviceId": d.recipient_device_id.hyphenated().to_string(),
                "provenance": {
                    "recoveryRequestId": d.recovery_request_id.hyphenated().to_string(),
                    "keyPackageRef": {"$bytes": STANDARD.encode(d.key_package_ref)},
                },
                "expiresAt": d.expires_at.to_rfc3339_opts(SecondsFormat::Millis, true),
            }));
        }
    }

    // 12l. Insert entry_recipients (`IntervalClose` for every device whose interval closed at `seq`,
    //      `Control` for every other surviving/added active leaf).
    let mut entry_recipient_map: BTreeMap<(String, Uuid), EntryEntitlementKind> = BTreeMap::new();
    for key in &final_active_leaves {
        entry_recipient_map.insert(key.clone(), EntryEntitlementKind::Control);
    }
    for key in &closed_interval_devices {
        entry_recipient_map.insert(key.clone(), EntryEntitlementKind::IntervalClose);
    }
    let mut entry_recipients: Vec<EntryRecipient> = entry_recipient_map
        .into_iter()
        .map(|((user_did, device_id), entitlement_kind)| EntryRecipient {
            user_did,
            device_id,
            entitlement_kind,
        })
        .collect();
    entry_recipients.sort_by(|a, b| {
        a.user_did
            .as_bytes()
            .cmp(b.user_did.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });
    delivery::insert_entry_recipients(
        transaction,
        conversation_id,
        next_seq_u64,
        &entry_recipients,
    )
    .await?;

    // 12m. Emit `ConversationChanged` event to surviving active leaves (non-welcome recipients).
    let welcome_recipient_devices: BTreeSet<(String, Uuid)> = validated_welcome_bundle
        .as_ref()
        .map(|b| {
            b.deliveries
                .iter()
                .map(|d| (d.recipient_did.clone(), d.recipient_device_id))
                .collect()
        })
        .unwrap_or_default();
    let mut change_audience: Vec<(String, Uuid)> = final_active_leaves
        .iter()
        .filter(|key| !welcome_recipient_devices.contains(*key))
        .cloned()
        .collect();
    change_audience.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
    });
    let mut primary_event_position = welcome_event_positions.first().copied();
    if !change_audience.is_empty() {
        let change_payload = format!(
            r#"{{"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":"{}"}}"#,
            conversation_id.hyphenated(),
        )
        .into_bytes();
        let recipients = delivery::lock_event_recipients(
            transaction,
            &change_audience,
            EventEntitlementKind::Participant,
        )
        .await?;
        if !recipients.is_empty() {
            let pos = delivery::append_event(
                transaction,
                &NewEvent {
                    event_id: Uuid::new_v4(),
                    event_kind: EventKind::ConversationChanged,
                    payload_bytes: change_payload,
                    created_at: accepted_at,
                    protocol_instance_id,
                },
            )
            .await?;
            delivery::insert_event_recipients(transaction, pos, &recipients).await?;
            delivery::enqueue_outbox(
                transaction,
                Uuid::new_v4(),
                pos,
                OutboxWorkKind::Stream,
                accepted_at,
            )
            .await?;
            if primary_event_position.is_none() {
                primary_event_position = Some(pos);
            }
        }
    }

    // 12n. Auto-rotate active channel invite links if non-leave kicks hit the 100-denial cap.
    if !non_leave_kicked_participants.is_empty() {
        auto_rotate_channel_invite_links_at_denial_cap(
            transaction,
            conversation_id,
            &actor_did,
            accepted_at,
        )
        .await?;
    }

    // 13. Build canonical `submitTransition#Output` & complete operation claim.
    let entry_json: JsonValue = serde_json::from_slice(&response_entry_bytes)
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let output_value = json!({
        "coordinates": canonical_coordinate_json(&next)
            .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
        "entry": entry_json,
        "welcomes": welcome_views,
    });
    let output: chat_dto::submit_transition::Output =
        catbird_server::chat_protocol::retained_json::decode_output(
            SUBMIT_TRANSITION_ENDPOINT,
            output_value,
        )
        .map_err(|e| {
            tracing::error!(error = %e, "batch fulfillment output decode failed");
            SubmitTransitionFacadeError::InvalidCanonicalMaterial
        })?;
    let response_bytes = catbird_server::chat_protocol::retained_json::encode_output(
        SUBMIT_TRANSITION_ENDPOINT,
        &output,
    )
    .map_err(|e| {
        tracing::error!(error = %e, "batch fulfillment output encode failed");
        SubmitTransitionFacadeError::InvalidCanonicalMaterial
    })?;
    let canonical_response = SubmitTransitionCanonicalResponse::new(response_bytes)?;

    complete_operation(
        transaction,
        &authority,
        scope_authority,
        completion,
        COMPLETED_STATUS,
        canonical_response.as_bytes(),
        primary_event_position,
    )
    .await?;

    Ok(SubmitTransitionTransactionOutcome::first(
        canonical_response,
        primary_event_position,
    ))
}

#[allow(clippy::type_complexity)]
fn extract_batch_fields(
    mutation: &VerifiedSignedMutation,
) -> Result<
    (
        Uuid,
        PublicGroupSnapshotCoordinate,
        PublicGroupSnapshotCoordinate,
        crate::chat_protocol::state_machine::BatchMembershipFulfillmentManifestBinding,
        Vec<u8>,
        Vec<u8>,
        crate::chat_protocol::state_machine::MetadataSnapshotBinding,
    ),
    SubmitTransitionFacadeError,
> {
    let VerifiedMutationProjection::BatchMembershipFulfillment(value) = mutation.projection()
    else {
        return Err(SubmitTransitionFacadeError::UnsupportedMutation);
    };
    let transition_id = Uuid::from_bytes(*value.transition_id().as_bytes());
    let idempotency_key = match value.body().get("idempotencyKey") {
        Some(CanonicalValueRef::Uuid(id)) => Uuid::from_bytes(*id.as_bytes()),
        _ => return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial),
    };
    if transition_id.get_version_num() != 4
        || idempotency_key != transition_id
        || mutation.accepted_wrapper_bytes().is_none()
    {
        return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial);
    }
    let prior = closed_coordinate(&value.prior())?;
    let next = closed_coordinate(&value.next())?;
    let manifest = parse_batch_membership_fulfillment_manifest(&value.manifest())?;
    let commit_bytes = checked_artifact_bytes(&value.commit())?;
    let aad_bytes = commit_aad_bytes(&value.aad());
    let metadata_binding = parse_metadata_snapshot(&value.metadata_snapshot())?;
    Ok((
        transition_id,
        prior,
        next,
        manifest,
        commit_bytes,
        aad_bytes,
        metadata_binding,
    ))
}

async fn discover_batch_identity_scope(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    actor_did: &str,
    actor_device_id: Uuid,
    manifest: &crate::chat_protocol::state_machine::BatchMembershipFulfillmentManifestBinding,
) -> Result<CanonicalLockScope, SubmitTransitionFacadeError> {
    let mut extra_dids: Vec<String> = Vec::new();
    let mut extra_devices: Vec<(String, Uuid)> = Vec::new();
    for change in &manifest.leaf_changes {
        let device = match change {
            ManifestLeafChange::Add { device, .. } | ManifestLeafChange::Remove(device) => device,
        };
        if let Ok(did) = std::str::from_utf8(device.principal().as_bytes()) {
            extra_dids.push(did.to_owned());
            extra_devices.push((did.to_owned(), Uuid::from_bytes(*device.device_id())));
        }
    }
    for change in &manifest.participant_changes {
        let principal = match change {
            ManifestParticipantChange::Add(p)
            | ManifestParticipantChange::Remove(p)
            | ManifestParticipantChange::ChangeRole(p, _) => p,
        };
        if let Ok(did) = std::str::from_utf8(principal.as_bytes()) {
            extra_dids.push(did.to_owned());
        }
    }

    let mut principals: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT user_did
          FROM (
            SELECT p.user_did
              FROM chat.participants p
             WHERE p.conversation_id = $1 AND p.current_membership
            UNION
            SELECT $2::text
            UNION
            SELECT unnest($3::text[])
            UNION
            SELECT wd.recipient_did
              FROM chat.welcome_bundles wb
              JOIN chat.welcome_deliveries wd ON wd.welcome_id = wb.welcome_id
             WHERE wb.conversation_id = $1 AND wd.status = 'pending'
          ) candidate_principals
        "#,
    )
    .bind(conversation_id)
    .bind(actor_did)
    .bind(&extra_dids)
    .fetch_all(&mut **transaction)
    .await?;
    principals.extend(extra_dids);

    let mut devices: Vec<(String, Uuid)> = sqlx::query_as(
        r#"
        SELECT user_did, device_id
          FROM (
            SELECT DISTINCT p.user_did, d.device_id
              FROM chat.participants p
              JOIN chat.devices d ON d.user_did = p.user_did
             WHERE p.conversation_id = $1 AND p.current_membership
            UNION
            SELECT $2::text, $3::uuid
            UNION
            SELECT wd.recipient_did, wd.recipient_device_id
              FROM chat.welcome_bundles wb
              JOIN chat.welcome_deliveries wd ON wd.welcome_id = wb.welcome_id
             WHERE wb.conversation_id = $1 AND wd.status = 'pending'
          ) candidate_devices
        "#,
    )
    .bind(conversation_id)
    .bind(actor_did)
    .bind(actor_device_id)
    .fetch_all(&mut **transaction)
    .await?;
    devices.extend(extra_devices);

    let seed = CanonicalLockScope::new(
        principals,
        devices
            .into_iter()
            .map(|(did, device_id)| CanonicalDeviceIdentity::new(did, device_id))
            .collect(),
    )?;
    discover_conversation_event_lock_scope(transaction, conversation_id, &seed, &[], false)
        .await
        .map_err(SubmitTransitionFacadeError::from)
}

fn validate_batch_scope(
    scope: &ScopeBoundBusinessAuthority,
    mutation: &VerifiedSignedMutation,
) -> Result<(), SubmitTransitionFacadeError> {
    if scope.actor_class() != RepositoryAuthorityClass::ExistingDevice
        || scope.actor_did() != mutation.actor_did().as_str()
        || scope.actor_device_id() != Uuid::from_bytes(*mutation.actor_device_id().as_bytes())
        || scope.actor_key_id() != Some(mutation.key_id().as_str())
        || scope.actor_auth_generation() != i64::try_from(mutation.auth_generation()).ok()
        || scope.actor_signing_public_key().is_none()
    {
        return Err(SubmitTransitionFacadeError::CandidateScopeDrift);
    }
    Ok(())
}

fn reverify_batch_mutation(
    scope: &ScopeBoundBusinessAuthority,
    admitted: &VerifiedSignedMutation,
) -> Result<VerifiedSignedMutation, SubmitTransitionFacadeError> {
    let raw = admitted
        .accepted_wrapper_bytes()
        .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let key = scope
        .actor_signing_public_key()
        .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let verified = decode_and_verify_signed_mutation(raw, key)?;
    if verified.kind() != admitted.kind()
        || verified.canonical_projection() != admitted.canonical_projection()
        || verified.request_digest() != admitted.request_digest()
        || verified.signature() != admitted.signature()
    {
        return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial);
    }
    Ok(verified)
}
