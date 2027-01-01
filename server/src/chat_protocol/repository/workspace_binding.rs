//! Transactional repository boundary for `signedSetWorkspaceBinding`
//! (`blue.catbird.chat.submitTransition`) and initial channel `workspaceBinding`
//! persistence (`blue.catbird.chat.createConversation`).
//!
//! Invariants enforced here (backed by `20261231000004_channel_od1c_workspace_binding.sql`):
//! - Strictly `kind = 'channel'` conversations only (rejects `direct`/`group`).
//! - Strictly active **admin** actor only (`role = 'admin'`; moderators and
//!   members are rejected with `AdminRequired`).
//! - Coordinate-only transition: `next` equals `prior` except
//!   `next.stateVersion = prior.stateVersion + 1` (no MLS Commit, no epoch bump).
//! - Once registered, `workspaceBinding.groupDid` is immutable forever;
//!   `channelSpaceUri`, `channelRkey`, and optional channel policy metadata may
//!   move within the same `groupDid`.
//! - Unauthenticated `publicRead: false` probing happens BEFORE opening this
//!   PostgreSQL write transaction (invariant `O3`).

use catbird_server::blue_catbird::chat as chat_dto;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value as JsonValue};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgExecutor, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    chat_protocol::{
        channel_auth::ChannelWorkspaceBinding,
        dpop::VerifiedChatDeviceRequest,
        snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
        state_machine::{ExecutorError, StateMachineError},
        transcript::{
            build_verified_control_entry, decode_and_verify_signed_mutation,
            CanonicalControlEntryProducts, CanonicalControlServerFields, CanonicalValueRef,
            ClosedObjectRef, ControlEntryKind, SignedMutationKind, VerifiedMutationProjection,
            VerifiedSignedMutation,
        },
        validation::{CanonicalTimestamp, CanonicalUuidV4, TrustedRequestInstant},
    },
    federation::receipt::{I13ControlReceiptInput, I13ReceiptSigner},
};

use super::{
    auth::RepositoryAuthorityClass,
    coordinate::canonical_coordinate_json,
    delivery::{self, AppendEntry, EventKind, NewEvent, OutboxWorkKind},
    prelude::{
        complete_operation, lock_signed_operation_replay_authority, prepare_identity_scope_prelude,
        release_signed_operation_replay, CanonicalDeviceIdentity, CanonicalLockScope,
        OperationReservationGuard, PreparedSignedOperation, PreparedSignedOperationState,
        ScopeBoundBusinessAuthority, SignedOperationReplayPostStateProof,
    },
    submit_transition::{
        lock_submit_transition_replay_post_state, parse_coordinate,
        SubmitTransitionCanonicalResponse, SubmitTransitionFacadeError,
        SubmitTransitionTransactionOutcome,
    },
    transition::{
        self, ConversationHeadCas, GenerationStateKind, GenerationStateLifecycle,
        GenerationStateVersionCas, NewGenerationState, NewTransition, TransitionActorRole,
        TransitionCoordinates, TransitionKind,
    },
};

const SUBMIT_TRANSITION_ENDPOINT: &str = "blue.catbird.chat.submitTransition";
const COMPLETED_STATUS: i32 = 200;
const MAX_PROTOCOL_INTEGER: u64 = 9_007_199_254_740_991;

/// Parse and structurally validate a `blue.catbird.chat.defs#workspaceBinding`
/// canonical object from `creationBody` or `setWorkspaceBindingBody`.
pub(crate) fn parse_workspace_binding_object(
    obj: &ClosedObjectRef<'_>,
) -> Result<ChannelWorkspaceBinding, &'static str> {
    let group_did = match obj.get("groupDid") {
        Some(CanonicalValueRef::Did(did)) => did.as_str().to_owned(),
        Some(CanonicalValueRef::Text(did)) => (*did).to_owned(),
        _ => return Err("missing workspaceBinding.groupDid"),
    };
    let channel_space_uri = match obj.get("channelSpaceUri") {
        Some(CanonicalValueRef::Text(uri)) => (*uri).to_owned(),
        _ => return Err("missing workspaceBinding.channelSpaceUri"),
    };
    let channel_rkey = match obj.get("channelRkey") {
        Some(CanonicalValueRef::Text(rkey)) => (*rkey).to_owned(),
        _ => return Err("missing workspaceBinding.channelRkey"),
    };
    let channel_mode = match obj.get("channelMode") {
        Some(CanonicalValueRef::Text(v)) => Some((*v).to_owned()),
        None => None,
        _ => return Err("invalid workspaceBinding.channelMode"),
    };
    let history_policy = match obj.get("historyPolicy") {
        Some(CanonicalValueRef::Text(v)) => Some((*v).to_owned()),
        None => None,
        _ => return Err("invalid workspaceBinding.historyPolicy"),
    };
    let post_policy = match obj.get("postPolicy") {
        Some(CanonicalValueRef::Text(v)) => Some((*v).to_owned()),
        None => None,
        _ => return Err("invalid workspaceBinding.postPolicy"),
    };
    let predecessor_conversation_id = match obj.get("predecessorConversationId") {
        Some(CanonicalValueRef::Uuid(id)) => Some(Uuid::from_bytes(*id.as_bytes())),
        None => None,
        _ => return Err("invalid workspaceBinding.predecessorConversationId"),
    };
    let binding = ChannelWorkspaceBinding {
        group_did,
        channel_space_uri,
        channel_rkey,
        channel_mode,
        history_policy,
        post_policy,
        predecessor_conversation_id,
    };
    binding.validate()?;
    Ok(binding)
}

#[derive(FromRow)]
struct WorkspaceBindingRow {
    group_did: String,
    channel_space_uri: String,
    channel_rkey: String,
    channel_mode: Option<String>,
    history_policy: Option<String>,
    post_policy: Option<String>,
    predecessor_conversation_id: Option<Uuid>,
}

/// Load the registered `chat.channel_workspace_bindings` row for `conversation_id`, if any.
pub(crate) async fn load_channel_workspace_binding<'e, E>(
    executor: E,
    conversation_id: Uuid,
) -> Result<Option<ChannelWorkspaceBinding>, sqlx::Error>
where
    E: PgExecutor<'e>,
{
    let row: Option<WorkspaceBindingRow> = sqlx::query_as(
        r#"
        SELECT group_did, channel_space_uri, channel_rkey,
               channel_mode, history_policy, post_policy, predecessor_conversation_id
          FROM chat.channel_workspace_bindings
         WHERE conversation_id = $1
        "#,
    )
    .bind(conversation_id)
    .fetch_optional(executor)
    .await?;
    Ok(row.map(|r| ChannelWorkspaceBinding {
        group_did: r.group_did,
        channel_space_uri: r.channel_space_uri,
        channel_rkey: r.channel_rkey,
        channel_mode: r.channel_mode,
        history_policy: r.history_policy,
        post_policy: r.post_policy,
        predecessor_conversation_id: r.predecessor_conversation_id,
    }))
}

/// Insert initial `chat.channel_workspace_bindings` row during `createConversation`
/// for a `kind = 'channel'` conversation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn insert_initial_channel_workspace_binding(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    binding: &ChannelWorkspaceBinding,
    transition_id: Uuid,
    actor_did: &str,
    actor_device_id: Uuid,
    created_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO chat.channel_workspace_bindings(
            conversation_id, group_did, channel_space_uri, channel_rkey,
            channel_mode, history_policy, post_policy, predecessor_conversation_id,
            bound_transition_id, bound_by_did, bound_by_device_id,
            created_at, updated_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12
        )
        "#,
    )
    .bind(conversation_id)
    .bind(&binding.group_did)
    .bind(&binding.channel_space_uri)
    .bind(&binding.channel_rkey)
    .bind(binding.channel_mode.as_deref())
    .bind(binding.history_policy.as_deref())
    .bind(binding.post_policy.as_deref())
    .bind(binding.predecessor_conversation_id)
    .bind(transition_id)
    .bind(actor_did)
    .bind(actor_device_id)
    .bind(created_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Fast read-only pre-transaction eligibility result for `setWorkspaceBinding`
/// outbound probes (invariant O3).
pub(crate) struct WorkspaceBindingProbeEligibility {
    pub(crate) eligible_for_probe: bool,
    pub(crate) has_existing_binding: bool,
}

/// Check whether `actor_did` is an active admin of an active `channel`
/// conversation whose existing `group_did` (if any) matches `target_group_did`.
///
/// Ineligible callers skip all outbound DID/PLC and `authorizeSpaceSync` probes
/// and fall through to the locked transaction for canonical error mapping.
pub(crate) async fn check_set_workspace_binding_probe_eligibility<'e, E>(
    executor: E,
    conversation_id: Uuid,
    actor_did: &str,
    target_group_did: &str,
) -> Result<WorkspaceBindingProbeEligibility, sqlx::Error>
where
    E: PgExecutor<'e>,
{
    #[allow(clippy::type_complexity)]
    let eligibility: Option<(
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT c.kind, c.lifecycle, p.status, p.role, b.group_did \
           FROM chat.conversations c \
           LEFT JOIN chat.participants p \
             ON p.conversation_id = c.conversation_id \
            AND p.user_did = $2 \
            AND p.current_membership \
           LEFT JOIN chat.channel_workspace_bindings b \
             ON b.conversation_id = c.conversation_id \
          WHERE c.conversation_id = $1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(executor)
    .await?;
    let Some((kind, lifecycle, part_status, part_role, existing_group_did)) = eligibility else {
        return Ok(WorkspaceBindingProbeEligibility {
            eligible_for_probe: false,
            has_existing_binding: false,
        });
    };
    let eligible_for_probe = kind == "channel"
        && lifecycle == "active"
        && part_status.as_deref() == Some("active")
        && part_role.as_deref() == Some("admin")
        && existing_group_did
            .as_deref()
            .is_none_or(|current| current == target_group_did);
    Ok(WorkspaceBindingProbeEligibility {
        eligible_for_probe,
        has_existing_binding: existing_group_did.is_some(),
    })
}

/// Read-only pre-transaction check for whether a `submitTransition` mutation
/// requires a large-channel commit concurrency permit.
pub(crate) async fn requires_large_channel_commit_permit<'e, E>(
    executor: E,
    conversation_id: Uuid,
    mutation_kind: SignedMutationKind,
    leaf_threshold: usize,
) -> Result<bool, sqlx::Error>
where
    E: PgExecutor<'e>,
{
    if !matches!(
        mutation_kind,
        SignedMutationKind::CommitTransition
            | SignedMutationKind::LeafRecoveryFulfillment
            | SignedMutationKind::BatchMembershipFulfillment
            | SignedMutationKind::LeaveCommitFulfillment
    ) {
        return Ok(false);
    }
    sqlx::query_scalar(
        r#"
        SELECT COALESCE(
            (SELECT c.kind = 'channel' AND gs.leaf_count > $2
               FROM chat.conversations c
               JOIN chat.generation_states gs
                 ON gs.conversation_id = c.conversation_id
                AND gs.generation = c.current_generation
                AND gs.state_version = c.current_state_version
              WHERE c.conversation_id = $1),
            FALSE
        )
        "#,
    )
    .bind(conversation_id)
    .bind(leaf_threshold as i64)
    .fetch_one(executor)
    .await
}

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
    leaf_count: i64,
}

/// Consume one globally arbitrated `signedSetWorkspaceBinding` operation.
pub(crate) async fn execute_prepared_set_workspace_binding(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<SubmitTransitionTransactionOutcome, SubmitTransitionFacadeError> {
    match prepared.into_state() {
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            crate::chat_protocol::box_fut(|| {
                execute_first_set_workspace_binding(transaction, authority, reservation, i13_signer)
            })
            .await
        }
        PreparedSignedOperationState::Replay { authority, replay } => {
            let locked = crate::chat_protocol::box_fut(|| {
                lock_signed_operation_replay_authority(transaction, authority, replay)
            })
            .await?;
            let (proof, expected_response) = crate::chat_protocol::box_fut(|| {
                lock_submit_transition_replay_post_state(transaction, &locked)
            })
            .await?;
            let expected_sha256 = *proof.expected_response_sha256();
            let expected_status = proof.expected_status();
            let wrapped = SignedOperationReplayPostStateProof::SubmitTransition(proof);
            let completed = crate::chat_protocol::box_fut(|| {
                release_signed_operation_replay(transaction, locked, wrapped)
            })
            .await?;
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

async fn execute_first_set_workspace_binding(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<SubmitTransitionTransactionOutcome, SubmitTransitionFacadeError> {
    let admitted = authority
        .mutation()
        .ok_or(SubmitTransitionFacadeError::MissingMutation)?;
    if admitted.kind() != SignedMutationKind::SetWorkspaceBinding {
        return Err(SubmitTransitionFacadeError::UnsupportedMutation);
    }

    let (transition_id, prior, next, binding) = extract_set_workspace_binding_fields(admitted)?;
    let conversation_id = Uuid::from_bytes(*prior.conversation_id());

    // Enforce coordinate-only prior -> next edge (`stateVersion + 1`, identical epoch/MLS state).
    if prior.lifecycle() != PublicGroupSnapshotLifecycle::Active
        || next.lifecycle() != PublicGroupSnapshotLifecycle::Active
        || next.conversation_id() != prior.conversation_id()
        || next.generation() != prior.generation()
        || prior.state_version().checked_add(1) != Some(next.state_version())
        || next.epoch() != prior.epoch()
        || next.group_id() != prior.group_id()
        || next.group_context_hash() != prior.group_context_hash()
        || next.confirmation_tag() != prior.confirmation_tag()
        || next.state_version() > MAX_PROTOCOL_INTEGER
    {
        return Err(StateMachineError::InvalidTransition.into());
    }

    // 1. Lock canonical identity scope (actor principal + active device).
    let actor_did = admitted.actor_did().as_str().to_owned();
    let actor_device_id = Uuid::from_bytes(*admitted.actor_device_id().as_bytes());
    let scope = CanonicalLockScope::new(
        vec![actor_did.clone()],
        vec![CanonicalDeviceIdentity::new(&actor_did, actor_device_id)],
    )?;
    let prelude =
        prepare_identity_scope_prelude(transaction, &authority, reservation, scope).await?;
    let mutation = {
        let scope_authority = prelude.scope_authority();
        validate_scope(scope_authority, admitted)?;
        reverify_mutation(scope_authority, admitted)?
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
               gs.tree_summary_bytes, gs.tree_summary_sha256, gs.leaf_count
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
    if head.kind == "direct" {
        return Err(StateMachineError::DirectParticipantMutationForbidden.into());
    }
    if head.kind != "channel" {
        return Err(StateMachineError::InvalidTransition.into());
    }

    // 3. Enforce exact active ADMIN authority (moderators and plain members are rejected).
    let participant: Option<(String, String)> = sqlx::query_as(
        r#"
        SELECT status, role
          FROM chat.participants
         WHERE conversation_id = $1
           AND user_did = $2
           AND current_membership
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(&actor_did)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((part_status, part_role)) = participant else {
        return Err(StateMachineError::NotParticipant.into());
    };
    if part_status != "active" {
        return Err(StateMachineError::NotMember.into());
    }
    if part_role != "admin" {
        return Err(StateMachineError::AdminRequired.into());
    }

    // 4. Verify `prior` matches the locked active conversation head.
    let prior_generation_i64 = i64::try_from(prior.generation())
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let prior_sv_i64 = i64::try_from(prior.state_version())
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let next_sv_i64 = i64::try_from(next.state_version())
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

    // 5. Enforce immutable `groupDid` if a workspace binding already exists.
    let existing_group_did: Option<String> = sqlx::query_scalar(
        "SELECT group_did FROM chat.channel_workspace_bindings WHERE conversation_id = $1 FOR UPDATE",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some(ref current_group_did) = existing_group_did {
        if current_group_did != &binding.group_did {
            return Err(StateMachineError::InvalidTransition.into());
        }
    }

    let next_seq_u64 = u64::try_from(head.next_entry_seq)
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    if next_seq_u64 == 0 || next_seq_u64 > MAX_PROTOCOL_INTEGER {
        return Err(StateMachineError::CoordinateOverflow.into());
    }
    let next_entry_seq_i64 = head
        .next_entry_seq
        .checked_add(1)
        .ok_or(StateMachineError::CoordinateOverflow)?;
    if u64::try_from(next_entry_seq_i64).is_err_and(|_| true)
        || (next_entry_seq_i64 as u64) > MAX_PROTOCOL_INTEGER
    {
        return Err(StateMachineError::CoordinateOverflow.into());
    }

    let now_raw = crate::sim_hooks::current_utc();
    let accepted_at = DateTime::<Utc>::from_timestamp_millis(now_raw.timestamp_millis())
        .ok_or(StateMachineError::InvalidServerTime)?;
    let trusted_instant = TrustedRequestInstant::from_canonical(CanonicalTimestamp::parse(
        &accepted_at.to_rfc3339_opts(SecondsFormat::Millis, true),
    )?);
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
    )
    .fetch_one(&mut **transaction)
    .await?;

    // 6. Build canonical control entry (`#setWorkspaceBindingEntry`) & optional I13 receipt.
    let verified_entry = build_verified_control_entry(
        mutation,
        authority.endpoint(),
        CanonicalUuidV4::parse(&transition_id.hyphenated().to_string())?,
        CanonicalUuidV4::parse(&conversation_id.hyphenated().to_string())?,
        next_seq_u64,
        &trusted_instant,
        CanonicalControlServerFields::empty(ControlEntryKind::SetWorkspaceBinding)?,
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

    // 7. Atomic PostgreSQL writes (coordinate head, generation_state, entry, transition, binding).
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
    .map_err(ExecutorError::from)?;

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
    .map_err(ExecutorError::from)?;

    transition::insert_generation_state_row(
        transaction,
        &NewGenerationState {
            conversation_id,
            generation: prior_generation_i64,
            state_version: next_sv_i64,
            group_id: head.group_id,
            epoch: head.epoch,
            group_context_hash: head.group_context_hash,
            confirmation_tag: head.confirmation_tag,
            lifecycle: GenerationStateLifecycle::Active,
            state_kind: GenerationStateKind::SetWorkspaceBinding,
            producing_transition_id: transition_id,
            public_snapshot_bytes: head.public_snapshot_bytes,
            snapshot_sha256: head.snapshot_sha256,
            tree_summary_bytes: head.tree_summary_bytes,
            tree_summary_sha256: head.tree_summary_sha256,
            leaf_count: head.leaf_count,
            created_at: accepted_at,
        },
    )
    .await
    .map_err(ExecutorError::from)?;

    let server_fields_bytes = verified_entry.server_fields_dag_cbor()?;
    let outer_entry_fingerprint = verified_entry.outer_control_fingerprint().to_vec();
    let verified_mut = verified_entry.mutation();
    delivery::append_entry_at(
        transaction,
        &AppendEntry {
            conversation_id,
            entry_id: transition_id,
            entry_kind: ControlEntryKind::SetWorkspaceBinding.type_id().to_owned(),
            accepted_payload_bytes: durable_entry_bytes,
            accepted_payload_sha256: durable_entry_sha256.to_vec(),
            signed_request_bytes: verified_mut
                .accepted_wrapper_bytes()
                .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?
                .to_vec(),
            request_digest: verified_mut.request_digest().to_vec(),
            signature: verified_mut.signature().to_vec(),
            server_fields_bytes,
            outer_entry_fingerprint,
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

    transition::insert_transition_row(
        transaction,
        &NewTransition {
            transition_id,
            conversation_id,
            kind: TransitionKind::SetWorkspaceBinding,
            actor_did: actor_did.clone(),
            actor_device_id,
            actor_key_id: verified_mut.key_id().as_str().to_owned(),
            actor_auth_generation: i64::try_from(verified_mut.auth_generation())
                .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
            actor_role: TransitionActorRole::Admin,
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
            metadata_snapshot_id: None,
            entry_seq: head.next_entry_seq,
            accepted_at,
        },
    )
    .await
    .map_err(ExecutorError::from)?;

    // Upsert `chat.channel_workspace_bindings` (trigger re-checks channel-only & immutable group_did).
    if existing_group_did.is_some() {
        sqlx::query(
            r#"
            UPDATE chat.channel_workspace_bindings
               SET channel_space_uri = $2,
                   channel_rkey = $3,
                   channel_mode = $4,
                   history_policy = $5,
                   post_policy = $6,
                   predecessor_conversation_id = $7,
                   bound_transition_id = $8,
                   bound_by_did = $9,
                   bound_by_device_id = $10,
                   updated_at = $11
             WHERE conversation_id = $1
            "#,
        )
        .bind(conversation_id)
        .bind(&binding.channel_space_uri)
        .bind(&binding.channel_rkey)
        .bind(binding.channel_mode.as_deref())
        .bind(binding.history_policy.as_deref())
        .bind(binding.post_policy.as_deref())
        .bind(binding.predecessor_conversation_id)
        .bind(transition_id)
        .bind(&actor_did)
        .bind(actor_device_id)
        .bind(accepted_at)
        .execute(&mut **transaction)
        .await?;
    } else {
        insert_initial_channel_workspace_binding(
            transaction,
            conversation_id,
            &binding,
            transition_id,
            &actor_did,
            actor_device_id,
            accepted_at,
        )
        .await?;
    }

    // Supersede any coordinate-bound pending reset/leave requests at `prior_state_version`.
    super::invite_links::supersede_prior_coordinate_work_preserving_join_add(
        transaction,
        conversation_id,
        prior_generation_i64,
        prior_sv_i64,
        transition_id,
        verified_mut.request_digest(),
        accepted_at,
    )
    .await
    .map_err(|err| match err {
        super::invite_links::InviteLinkRepositoryError::Database(db) => {
            SubmitTransitionFacadeError::Database(db)
        }
        _ => SubmitTransitionFacadeError::InvalidCanonicalMaterial,
    })?;

    // Emit ONE channel-scoped `ConversationChanged` event in `chat.channel_events`.
    let change_payload = format!(
        r#"{{"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":"{}"}}"#,
        conversation_id.hyphenated(),
    )
    .into_bytes();
    delivery::acquire_channel_event_order_lock(transaction).await?;
    let event_pos = delivery::append_event(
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
    delivery::insert_channel_event(
        transaction,
        conversation_id,
        event_pos,
        prior_generation_i64,
        Some(head.next_entry_seq),
        accepted_at,
    )
    .await?;
    delivery::enqueue_outbox(
        transaction,
        Uuid::new_v4(),
        event_pos,
        OutboxWorkKind::Stream,
        accepted_at,
    )
    .await?;

    // 8. Build canonical `submitTransition#Output` & complete operation claim.
    let entry_json: JsonValue = serde_json::from_slice(&response_entry_bytes)
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let output_value = json!({
        "coordinates": canonical_coordinate_json(&next)
            .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?,
        "entry": entry_json,
        "welcomes": [],
    });
    let output: chat_dto::submit_transition::Output =
        catbird_server::chat_protocol::retained_json::decode_output(
            SUBMIT_TRANSITION_ENDPOINT,
            output_value,
        )
        .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let response_bytes = catbird_server::chat_protocol::retained_json::encode_output(
        SUBMIT_TRANSITION_ENDPOINT,
        &output,
    )
    .map_err(|_| SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let canonical_response = SubmitTransitionCanonicalResponse::new(response_bytes)?;

    complete_operation(
        transaction,
        &authority,
        scope_authority,
        completion,
        COMPLETED_STATUS,
        canonical_response.as_bytes(),
        Some(event_pos),
    )
    .await?;

    Ok(SubmitTransitionTransactionOutcome::first(
        canonical_response,
        Some(event_pos),
    ))
}

fn extract_set_workspace_binding_fields(
    admitted: &VerifiedSignedMutation,
) -> Result<
    (
        Uuid,
        PublicGroupSnapshotCoordinate,
        PublicGroupSnapshotCoordinate,
        ChannelWorkspaceBinding,
    ),
    SubmitTransitionFacadeError,
> {
    let VerifiedMutationProjection::SetWorkspaceBinding(proj) = admitted.projection() else {
        return Err(SubmitTransitionFacadeError::UnsupportedMutation);
    };
    let transition_id = Uuid::from_bytes(*proj.transition_id().as_bytes());
    let idempotency_key = match proj.body().get("idempotencyKey") {
        Some(CanonicalValueRef::Uuid(id)) => Uuid::from_bytes(*id.as_bytes()),
        _ => return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial),
    };
    if transition_id.get_version_num() != 4 || idempotency_key != transition_id {
        return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial);
    }
    let prior = parse_coordinate(&proj.prior())?;
    let next = parse_coordinate(&proj.next())?;
    let binding = parse_workspace_binding_object(&proj.workspace_binding())
        .map_err(|_| StateMachineError::InvalidTransition)?;
    Ok((transition_id, prior, next, binding))
}

fn validate_scope(
    scope: &ScopeBoundBusinessAuthority,
    admitted: &VerifiedSignedMutation,
) -> Result<(), SubmitTransitionFacadeError> {
    if scope.actor_class() != RepositoryAuthorityClass::ExistingDevice
        || scope.actor_did() != admitted.actor_did().as_str()
        || scope.actor_device_id() != Uuid::from_bytes(*admitted.actor_device_id().as_bytes())
        || scope.actor_key_id() != Some(admitted.key_id().as_str())
        || scope.actor_auth_generation() != i64::try_from(admitted.auth_generation()).ok()
        || scope.actor_signing_public_key().is_none()
    {
        return Err(SubmitTransitionFacadeError::CandidateScopeDrift);
    }
    Ok(())
}

fn reverify_mutation(
    scope: &ScopeBoundBusinessAuthority,
    admitted: &VerifiedSignedMutation,
) -> Result<VerifiedSignedMutation, SubmitTransitionFacadeError> {
    let key = scope
        .actor_signing_public_key()
        .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let wrapper = admitted
        .accepted_wrapper_bytes()
        .ok_or(SubmitTransitionFacadeError::InvalidCanonicalMaterial)?;
    let verified = decode_and_verify_signed_mutation(wrapper, key)?;
    if verified.kind() != admitted.kind()
        || verified.request_digest() != admitted.request_digest()
        || verified.signature() != admitted.signature()
    {
        return Err(SubmitTransitionFacadeError::InvalidCanonicalMaterial);
    }
    Ok(verified)
}
