//! PostgreSQL repository layer for first-class zero-trust group invite links,
//! off-coordinate `approvalRequired` join requests, generation-scoped `joinAdd`
//! leaf recoveries, and atomic `O7`/`I14` preview purge.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::chat_protocol::{
    direct_request_transcript::present_endpoint_output,
    dpop::VerifiedChatDeviceRequest,
    invite_link::{
        invite_redeem_archive_commitment_for_coordinate, validate_allowed_dids,
        validate_encrypted_preview, validate_invite_public_key, verify_link_proof, LinkProofInput,
        JOIN_ADD_MAX_TTL_SECONDS, MAX_ACTIVE_INVITE_LINKS_PER_CONVERSATION,
        MAX_PENDING_JOIN_REQUESTS_PER_CONVERSATION, MAX_PENDING_JOIN_REQUESTS_PER_REQUESTER,
    },
    model::AuthPrimitiveError,
    relationship_policy::{PublicTransport, RelationshipAuthority},
    snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
    transcript::{
        build_verified_control_entry_with_wire_fields, decode_and_verify_signed_mutation,
        CanonicalControlEntryProducts, CanonicalControlExtraWireFields,
        CanonicalControlServerFields, CanonicalValueRef, ClosedObjectRef, ControlEntryKind,
        SignedMutationKind, VerifiedMutationProjection, VerifiedSignedMutation,
    },
    validation::CanonicalUuidV4,
    wire::{self, KeyPackageValidationPolicy, CLEAN_CIPHERSUITE_NAME, MAX_KEY_PACKAGE_WIRE_BYTES},
};
use crate::federation::{
    group_relay::enqueue_join_request_events,
    receipt::{I13ControlReceiptInput, I13ReceiptSigner},
};

use super::{
    coordinate::canonical_active_coordinate_json,
    delivery::{
        self, AppendEntry, DeliveryRepositoryError, EntryEntitlementKind, EntryRecipient,
        EventEntitlementKind, EventKind, NewEvent, NewRecoveryWorkItem, OutboxWorkKind,
        RecoveryWorkSourceKind, WelcomeDisposition,
    },
    key_packages::{self, KeyPackageOwner, KeyPackageRepositoryError, NewKeyPackage},
    prelude::{
        complete_operation, discover_conversation_event_lock_scope,
        lock_signed_operation_replay_authority, prepare_identity_scope_prelude,
        release_signed_operation_replay, CanonicalDeviceIdentity, CanonicalLockScope,
        LockedSignedOperationReplayAuthority, OperationReservationGuard, PreludeError,
        PreparedSignedOperation, PreparedSignedOperationState, SignedOperationReplayPostStateProof,
    },
    relationship::{verify_invite_link_block_policy, RelationshipRepositoryError},
    transition::{
        self, ConversationHeadCas, GenerationStateKind, GenerationStateLifecycle,
        GenerationStateVersionCas, LeafRecoveryKind, LeafRecoverySource, LeafRecoveryTermination,
        LeaveRequestTermination, NewGenerationState, NewLeafRecoveryRequest, NewParticipantPeriod,
        NewReservation, NewTransition, ParticipantAcceptance, ParticipantAcceptanceCas,
        ParticipantInvitation, ParticipantRole, ParticipantStatus, ReservationTermination,
        ResetRequestTermination, TransitionActorRole, TransitionCoordinates, TransitionKind,
        TransitionRepositoryError,
    },
};

const REPLAY_SEAL_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-REPLAY-SEAL\0";
const MAX_PROTOCOL_INTEGER: u64 = 9_007_199_254_740_991;
const STATUS_OK: i32 = 200;
const MAX_PARTICIPANTS: i64 = 100;
const MAX_CHANNEL_PARTICIPANTS: i64 = 2_000;
/// Auto-rotate/revoke active channel invite links once distinct admin/moderator
/// removal denials since `link.created_seq` reach 100 (Spec §6.3 / W2-2).
pub(crate) const CHANNEL_INVITE_LINK_DENIAL_CAP: i64 = 100;
const RESOLVED_OWN_JOIN_REQUEST_RETENTION_DAYS: i64 = 7;

fn max_participants_for_kind(kind: &str) -> i64 {
    if kind == "channel" {
        MAX_CHANNEL_PARTICIPANTS
    } else {
        MAX_PARTICIPANTS
    }
}

#[derive(Debug)]
pub(crate) enum InviteLinkRepositoryError {
    ConversationNotFound,
    NotMember,
    AdminRequired,
    DirectParticipantMutationForbidden,
    StaleCoordinates,
    CoordinateOverflow,
    InvalidRequest,
    InvalidSignature,
    InvalidPreview,
    InvalidLinkProof,
    InvalidKeyPackage,
    InviteLinkNotFound,
    InviteLinkLimitReached,
    InviteLinkAlreadyRevoked,
    InviteLinkRevoked,
    InviteLinkExpired,
    InviteLinkExhausted,
    NotAllowedByInviteLink,
    RemovedFromConversation,
    GroupFull,
    KeyPackageUnavailable,
    BlockedRelationship,
    RelationshipPolicyUnavailable,
    StaleRelationshipProjection,
    JoinRequestNotFound,
    JoinRequestAlreadyPending,
    JoinRequestAlreadyResolved,
    JoinRequestExpired,
    JoinRequestLimitReached,
    ReceiptSignerUnavailable,
    InvalidCanonicalMaterial,
    Prelude(PreludeError),
    Database(sqlx::Error),
    #[expect(
        dead_code,
        reason = "invite_links schema or domain field preserved for deserialization and protocol invariants"
    )]
    Delivery(DeliveryRepositoryError),
    #[expect(
        dead_code,
        reason = "invite_links schema or domain field preserved for deserialization and protocol invariants"
    )]
    Transition(TransitionRepositoryError),
}

impl From<PreludeError> for InviteLinkRepositoryError {
    fn from(value: PreludeError) -> Self {
        Self::Prelude(value)
    }
}

impl From<sqlx::Error> for InviteLinkRepositoryError {
    fn from(value: sqlx::Error) -> Self {
        Self::Database(value)
    }
}

impl From<DeliveryRepositoryError> for InviteLinkRepositoryError {
    fn from(value: DeliveryRepositoryError) -> Self {
        Self::Delivery(value)
    }
}

impl From<TransitionRepositoryError> for InviteLinkRepositoryError {
    fn from(value: TransitionRepositoryError) -> Self {
        match value {
            TransitionRepositoryError::CompareAndSetConflict => Self::StaleCoordinates,
            other => Self::Transition(other),
        }
    }
}

impl From<AuthPrimitiveError> for InviteLinkRepositoryError {
    fn from(_: AuthPrimitiveError) -> Self {
        Self::InvalidSignature
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum JoinRequestEventKind {
    Requested,
    Approved,
    Rejected,
    Withdrawn,
    LinkRevoked,
}

impl JoinRequestEventKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::LinkRevoked => "linkRevoked",
        }
    }
}

/// Post-commit S2S delivery descriptor for `#joinRequestEvent` rows whose
/// target account is homed on a remote delivery service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct JoinRequestEventNotification {
    pub(crate) kind: JoinRequestEventKind,
    pub(crate) conversation_id: Uuid,
    pub(crate) sequencer_did: String,
    pub(crate) invite_link_id: Option<Uuid>,
    pub(crate) join_request_id: Uuid,
    pub(crate) requester_did: String,
    pub(crate) recipient_home_ds_did: Option<String>,
    pub(crate) admin_recipient_did: Option<String>,
    pub(crate) resolved_at: Option<DateTime<Utc>>,
}

/// Post-commit `PI-SEALED-WAKE-V2` wake descriptor emitted after commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum InviteLinkPushWake {
    GroupJoinFulfillmentNeeded {
        conversation_id: Uuid,
        generation: i64,
        seq: i64,
        exclude_did: String,
    },
    GroupJoinRequestPending {
        conversation_id: Uuid,
        generation: i64,
        seq: i64,
        admin_dids: Vec<String>,
    },
}

/// Outcome of a signed invite-link or join-request procedure.
#[derive(Debug)]
#[expect(
    dead_code,
    reason = "invite_links schema or domain field preserved for deserialization and protocol invariants"
)]
pub(crate) struct InviteLinkMutationOutcome {
    pub(crate) status: i32,
    pub(crate) response_bytes: Vec<u8>,
    pub(crate) event_position: Option<i64>,
    pub(crate) is_replay: bool,
    pub(crate) conversation_id: Option<Uuid>,
    pub(crate) join_request_events: Vec<JoinRequestEventNotification>,
    pub(crate) push_wake: Option<InviteLinkPushWake>,
}

/// Optional inline KeyPackage artifact carried on `redeemInviteLink`.
#[derive(Clone, Debug)]
pub(crate) struct InlineKeyPackageInput {
    pub(crate) wrapper_bytes: Vec<u8>,
    #[expect(
        dead_code,
        reason = "invite_links schema or domain field preserved for deserialization and protocol invariants"
    )]
    pub(crate) declared_sha256: [u8; 32],
    pub(crate) declared_ref: [u8; 32],
}

/// Closed replay post-state proof for invite-link and join-request endpoints.
pub(in crate::chat_protocol::repository) struct InviteLinkReplayPostStateProof {
    transaction_id: Box<str>,
    operation_id: Uuid,
    principal_did: Box<str>,
    endpoint_nsid: Box<str>,
    mutation_kind: SignedMutationKind,
    request_digest: [u8; 32],
    accepted_request_sha256: [u8; 32],
    signature: [u8; 64],
    post_state_digest: [u8; 32],
    expected_response_sha256: [u8; 32],
    expected_status: i32,
    seal: [u8; 32],
}

impl InviteLinkReplayPostStateProof {
    pub(in crate::chat_protocol::repository) fn transaction_id(&self) -> &str {
        &self.transaction_id
    }
    pub(in crate::chat_protocol::repository) fn operation_id(&self) -> Uuid {
        self.operation_id
    }
    pub(in crate::chat_protocol::repository) fn principal_did(&self) -> &str {
        &self.principal_did
    }
    pub(in crate::chat_protocol::repository) fn endpoint_nsid(&self) -> &str {
        &self.endpoint_nsid
    }
    pub(in crate::chat_protocol::repository) fn mutation_kind(&self) -> SignedMutationKind {
        self.mutation_kind
    }
    pub(in crate::chat_protocol::repository) fn request_digest(&self) -> &[u8; 32] {
        &self.request_digest
    }
    pub(in crate::chat_protocol::repository) fn accepted_request_sha256(&self) -> &[u8; 32] {
        &self.accepted_request_sha256
    }
    pub(in crate::chat_protocol::repository) fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
    pub(in crate::chat_protocol::repository) fn post_state_digest(&self) -> &[u8; 32] {
        &self.post_state_digest
    }
    pub(in crate::chat_protocol::repository) fn expected_response_sha256(&self) -> &[u8; 32] {
        &self.expected_response_sha256
    }
    pub(in crate::chat_protocol::repository) fn expected_status(&self) -> i32 {
        self.expected_status
    }
    pub(in crate::chat_protocol::repository) fn validates_seal(&self) -> bool {
        self.post_state_digest != [0; 32]
            && self.expected_response_sha256 != [0; 32]
            && (200..=599).contains(&self.expected_status)
            && self.seal == self.rederive_seal()
    }
    fn rederive_seal(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(REPLAY_SEAL_DOMAIN);
        bind_bytes(&mut digest, self.transaction_id.as_bytes());
        digest.update(self.operation_id.as_bytes());
        bind_bytes(&mut digest, self.principal_did.as_bytes());
        bind_bytes(&mut digest, self.endpoint_nsid.as_bytes());
        bind_bytes(&mut digest, self.mutation_kind.type_id().as_bytes());
        digest.update(self.request_digest);
        digest.update(self.accepted_request_sha256);
        digest.update(self.signature);
        digest.update(self.post_state_digest);
        digest.update(self.expected_response_sha256);
        digest.update(self.expected_status.to_be_bytes());
        digest.finalize().into()
    }
}

fn bind_bytes(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

/// Decode sibling binary fields on XRPC request envelopes, accepting both
/// ATProto lexicon `{"$bytes": "<std-b64>"}` and bare canonical standard
/// base64 `"<std-b64>"` strings.
pub(crate) fn decode_sibling_bytes(value: &Value) -> Result<Vec<u8>, InviteLinkRepositoryError> {
    let encoded = match value {
        Value::String(s) => s.as_str(),
        Value::Object(map) if map.len() == 1 => map
            .get("$bytes")
            .and_then(Value::as_str)
            .ok_or(InviteLinkRepositoryError::InvalidRequest)?,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| InviteLinkRepositoryError::InvalidRequest)?;
    if STANDARD.encode(&decoded) != encoded {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    }
    Ok(decoded)
}

pub(crate) fn parse_inline_key_package(
    value: &Value,
) -> Result<InlineKeyPackageInput, InviteLinkRepositoryError> {
    let map = value
        .as_object()
        .ok_or(InviteLinkRepositoryError::InvalidKeyPackage)?;
    if map.get("framing").and_then(Value::as_str) != Some("mlsMessage")
        || map.get("contentType").and_then(Value::as_str) != Some("keyPackage")
    {
        return Err(InviteLinkRepositoryError::InvalidKeyPackage);
    }
    let wrapper_bytes = map
        .get("bytes")
        .ok_or(InviteLinkRepositoryError::InvalidKeyPackage)
        .and_then(|v| {
            decode_sibling_bytes(v).map_err(|_| InviteLinkRepositoryError::InvalidKeyPackage)
        })?;
    let sha_vec = map
        .get("sha256")
        .ok_or(InviteLinkRepositoryError::InvalidKeyPackage)
        .and_then(|v| {
            decode_sibling_bytes(v).map_err(|_| InviteLinkRepositoryError::InvalidKeyPackage)
        })?;
    let ref_vec = map
        .get("keyPackageRef")
        .ok_or(InviteLinkRepositoryError::InvalidKeyPackage)
        .and_then(|v| {
            decode_sibling_bytes(v).map_err(|_| InviteLinkRepositoryError::InvalidKeyPackage)
        })?;
    let declared_sha256: [u8; 32] = sha_vec
        .try_into()
        .map_err(|_| InviteLinkRepositoryError::InvalidKeyPackage)?;
    let declared_ref: [u8; 32] = ref_vec
        .try_into()
        .map_err(|_| InviteLinkRepositoryError::InvalidKeyPackage)?;
    if <[u8; 32]>::from(Sha256::digest(&wrapper_bytes)) != declared_sha256 {
        return Err(InviteLinkRepositoryError::InvalidKeyPackage);
    }
    Ok(InlineKeyPackageInput {
        wrapper_bytes,
        declared_sha256,
        declared_ref,
    })
}

fn format_canonical_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn canonical_uuid(value: Uuid) -> Result<CanonicalUuidV4, InviteLinkRepositoryError> {
    CanonicalUuidV4::parse(&value.hyphenated().to_string())
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)
}

fn bytes32(bytes: &[u8]) -> Result<[u8; 32], InviteLinkRepositoryError> {
    bytes
        .try_into()
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)
}

fn safe_u64(value: i64) -> Result<u64, InviteLinkRepositoryError> {
    u64::try_from(value)
        .ok()
        .filter(|v| *v <= MAX_PROTOCOL_INTEGER)
        .ok_or(InviteLinkRepositoryError::CoordinateOverflow)
}

fn safe_i64(value: u64) -> Result<i64, InviteLinkRepositoryError> {
    if value > MAX_PROTOCOL_INTEGER {
        return Err(InviteLinkRepositoryError::CoordinateOverflow);
    }
    i64::try_from(value).map_err(|_| InviteLinkRepositoryError::CoordinateOverflow)
}

fn checked_next_u64(value: i64) -> Result<(u64, i64), InviteLinkRepositoryError> {
    let cur = safe_u64(value)?;
    let next = cur
        .checked_add(1)
        .ok_or(InviteLinkRepositoryError::CoordinateOverflow)?;
    let next_i64 = safe_i64(next)?;
    Ok((next, next_i64))
}

#[derive(FromRow)]
struct LockedHeadAndState {
    conversation_id: Uuid,
    kind: String,
    lifecycle: String,
    current_generation: i64,
    current_state_version: i64,
    next_entry_seq: i64,
    group_id: Vec<u8>,
    epoch: i64,
    group_context_hash: Vec<u8>,
    confirmation_tag: Vec<u8>,
    public_snapshot_bytes: Vec<u8>,
    snapshot_sha256: Vec<u8>,
    tree_summary_bytes: Vec<u8>,
    tree_summary_sha256: Vec<u8>,
    leaf_count: i64,
}

impl LockedHeadAndState {
    fn prior_coordinate(&self) -> Result<PublicGroupSnapshotCoordinate, InviteLinkRepositoryError> {
        Ok(PublicGroupSnapshotCoordinate::new(
            *self.conversation_id.as_bytes(),
            safe_u64(self.current_generation)?,
            safe_u64(self.current_state_version)?,
            bytes32(&self.group_id)?,
            safe_u64(self.epoch)?,
            bytes32(&self.group_context_hash)?,
            bytes32(&self.confirmation_tag)?,
            PublicGroupSnapshotLifecycle::Active,
        ))
    }

    fn next_coordinate_only(
        &self,
    ) -> Result<(PublicGroupSnapshotCoordinate, i64, u64), InviteLinkRepositoryError> {
        let (next_sv_u64, next_sv_i64) = checked_next_u64(self.current_state_version)?;
        let (_next_seq_u64, _) = checked_next_u64(self.next_entry_seq)?;
        let allocated_seq = safe_u64(self.next_entry_seq)?;
        let next = PublicGroupSnapshotCoordinate::new(
            *self.conversation_id.as_bytes(),
            safe_u64(self.current_generation)?,
            next_sv_u64,
            bytes32(&self.group_id)?,
            safe_u64(self.epoch)?,
            bytes32(&self.group_context_hash)?,
            bytes32(&self.confirmation_tag)?,
            PublicGroupSnapshotLifecycle::Active,
        );
        Ok((next, next_sv_i64, allocated_seq))
    }
}

async fn lock_active_group_head(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
) -> Result<LockedHeadAndState, InviteLinkRepositoryError> {
    let head: Option<LockedHeadAndState> = sqlx::query_as(
        r#"
        SELECT c.conversation_id,
               c.kind,
               c.lifecycle,
               c.current_generation,
               c.current_state_version,
               c.next_entry_seq,
               gs.group_id,
               gs.epoch,
               gs.group_context_hash,
               gs.confirmation_tag,
               gs.public_snapshot_bytes,
               gs.snapshot_sha256,
               gs.tree_summary_bytes,
               gs.tree_summary_sha256,
               gs.leaf_count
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
    .await?;
    let head = head.ok_or(InviteLinkRepositoryError::ConversationNotFound)?;
    if head.lifecycle != "active" {
        return Err(InviteLinkRepositoryError::ConversationNotFound);
    }
    if !matches!(head.kind.as_str(), "group" | "channel") {
        return Err(InviteLinkRepositoryError::DirectParticipantMutationForbidden);
    }
    Ok(head)
}

fn parse_signed_coordinate(
    coord: &ClosedObjectRef<'_>,
) -> Result<PublicGroupSnapshotCoordinate, InviteLinkRepositoryError> {
    let conversation_id = match coord.get("conversationId") {
        Some(CanonicalValueRef::Uuid(id)) => *id.as_bytes(),
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let generation = match coord.get("generation") {
        Some(CanonicalValueRef::Integer(v)) if v <= MAX_PROTOCOL_INTEGER => v,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let state_version = match coord.get("stateVersion") {
        Some(CanonicalValueRef::Integer(v)) if v <= MAX_PROTOCOL_INTEGER => v,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let group_id = match coord.get("groupId") {
        Some(CanonicalValueRef::Bytes(b)) if b.len() == 32 => bytes32(b)?,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let epoch = match coord.get("epoch") {
        Some(CanonicalValueRef::Integer(v)) if v <= MAX_PROTOCOL_INTEGER => v,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let group_context_hash = match coord.get("groupContextHash") {
        Some(CanonicalValueRef::Bytes(b)) if b.len() == 32 => bytes32(b)?,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let confirmation_tag = match coord.get("confirmationTag") {
        Some(CanonicalValueRef::Bytes(b)) if b.len() == 32 => bytes32(b)?,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let lifecycle = match coord.get("lifecycle") {
        Some(CanonicalValueRef::Text("active")) => PublicGroupSnapshotLifecycle::Active,
        Some(CanonicalValueRef::Text("superseded")) => PublicGroupSnapshotLifecycle::Superseded,
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    Ok(PublicGroupSnapshotCoordinate::new(
        conversation_id,
        generation,
        state_version,
        group_id,
        epoch,
        group_context_hash,
        confirmation_tag,
        lifecycle,
    ))
}

fn validate_prior_and_next_coordinates(
    head: &LockedHeadAndState,
    signed_prior: &ClosedObjectRef<'_>,
    signed_next: &ClosedObjectRef<'_>,
) -> Result<(PublicGroupSnapshotCoordinate, i64, u64), InviteLinkRepositoryError> {
    let expected_prior = head.prior_coordinate()?;
    let prior = parse_signed_coordinate(signed_prior)?;
    let next = parse_signed_coordinate(signed_next)?;
    if prior != expected_prior {
        return Err(InviteLinkRepositoryError::StaleCoordinates);
    }
    let (expected_next, next_sv_i64, allocated_seq) = head.next_coordinate_only()?;
    if next != expected_next {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    }
    Ok((expected_next, next_sv_i64, allocated_seq))
}

async fn require_active_group_admin(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    actor_did: &str,
) -> Result<(), InviteLinkRepositoryError> {
    let participant: Option<(String, String)> = sqlx::query_as(
        r#"
        SELECT status, role
          FROM chat.participants
         WHERE conversation_id = $1
           AND user_did = $2
           AND current_membership
         FOR SHARE
        "#,
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((status, role)) = participant else {
        return Err(InviteLinkRepositoryError::NotMember);
    };
    if status != "active" {
        return Err(InviteLinkRepositoryError::NotMember);
    }
    if role != "admin" {
        return Err(InviteLinkRepositoryError::AdminRequired);
    }
    Ok(())
}

/// Active `admin` on `group` or `channel`, OR active `moderator` on `channel` (§5.5, OQ-4B).
async fn require_invite_link_manager(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    conversation_kind: &str,
    actor_did: &str,
) -> Result<TransitionActorRole, InviteLinkRepositoryError> {
    let participant: Option<(String, String)> = sqlx::query_as(
        r#"
        SELECT status, role
          FROM chat.participants
         WHERE conversation_id = $1
           AND user_did = $2
           AND current_membership
         FOR SHARE
        "#,
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((status, role)) = participant else {
        return Err(InviteLinkRepositoryError::NotMember);
    };
    if status != "active" {
        return Err(InviteLinkRepositoryError::NotMember);
    }
    match role.as_str() {
        "admin" => Ok(TransitionActorRole::Admin),
        "moderator" if conversation_kind == "channel" => Ok(TransitionActorRole::Moderator),
        _ => Err(InviteLinkRepositoryError::AdminRequired),
    }
}

/// Kicked-member guard (Spec §5.3): blocks ONLY admin/moderator removals
/// (`t.kind = 'policy'`, or `t.kind = 'batchMembershipFulfillment'` NOT backed
/// by a fulfilled voluntary `leave_requests` row), never voluntary leaves, iff
/// `last_removed_seq >= link.created_seq`.
async fn check_kicked_member_guard(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    user_did: &str,
    link_created_seq: i64,
) -> Result<(), InviteLinkRepositoryError> {
    let last_admin_removed_seq: Option<i64> = sqlx::query_scalar(
        r#"
        SELECT MAX(p.removing_seq)
          FROM chat.participants p
          JOIN chat.transitions t
            ON t.transition_id = p.removing_transition_id
         WHERE p.conversation_id = $1
           AND p.user_did = $2
           AND NOT p.current_membership
           AND (
               t.kind = 'policy'
               OR (
                   t.kind = 'batchMembershipFulfillment'
                   AND NOT EXISTS (
                       SELECT 1
                         FROM chat.leave_requests lr
                        WHERE lr.conversation_id = p.conversation_id
                          AND lr.requester_did = p.user_did
                          AND lr.terminal_transition_id = p.removing_transition_id
                          AND lr.status = 'fulfilled'
                   )
               )
           )
        "#,
    )
    .bind(conversation_id)
    .bind(user_did)
    .fetch_one(&mut **transaction)
    .await?;
    if last_admin_removed_seq.is_some_and(|removed_seq| removed_seq >= link_created_seq) {
        return Err(InviteLinkRepositoryError::RemovedFromConversation);
    }
    Ok(())
}

/// Kicked-member guard for linkless OD-1C admission. There is no link whose
/// `created_seq` could postdate the removal, so workspace membership alone must
/// not undo an admin's decision: a person whose most recent participation ended
/// in an admin/moderator removal stays out until an admin invites them again
/// (which leaves a current participant row) or gives them a newer link.
/// Voluntary leaves never block.
async fn check_linkless_kicked_member_guard(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    user_did: &str,
) -> Result<(), InviteLinkRepositoryError> {
    let removed: bool = sqlx::query_scalar(
        r#"
        SELECT NOT EXISTS (
                   SELECT 1
                     FROM chat.participants current_period
                    WHERE current_period.conversation_id = $1
                      AND current_period.user_did = $2
                      AND current_period.current_membership
               )
           AND COALESCE((
                   SELECT t.kind = 'policy'
                          OR (
                              t.kind = 'batchMembershipFulfillment'
                              AND NOT EXISTS (
                                  SELECT 1
                                    FROM chat.leave_requests lr
                                   WHERE lr.conversation_id = p.conversation_id
                                     AND lr.requester_did = p.user_did
                                     AND lr.terminal_transition_id = p.removing_transition_id
                                     AND lr.status = 'fulfilled'
                              )
                          )
                     FROM chat.participants p
                     JOIN chat.transitions t
                       ON t.transition_id = p.removing_transition_id
                    WHERE p.conversation_id = $1
                      AND p.user_did = $2
                      AND NOT p.current_membership
                    ORDER BY p.removing_seq DESC
                    LIMIT 1
               ), FALSE)
        "#,
    )
    .bind(conversation_id)
    .bind(user_did)
    .fetch_one(&mut **transaction)
    .await?;
    if removed {
        return Err(InviteLinkRepositoryError::RemovedFromConversation);
    }
    Ok(())
}

/// Auto-rotate (revoke and atomically purge O7/I14 preview ciphertext) any
/// active invite links on a `channel` conversation whose distinct admin/mod
/// removal denial count since `link.created_seq` has reached
/// [`CHANNEL_INVITE_LINK_DENIAL_CAP`] (100).
pub(crate) async fn auto_rotate_channel_invite_links_at_denial_cap(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    actor_did: &str,
    now: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    let head: Option<(String, i64)> = sqlx::query_as(
        "SELECT kind, next_entry_seq - 1 FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((kind, current_seq)) = head else {
        return Ok(0);
    };
    if kind != "channel" || current_seq < 1 {
        return Ok(0);
    }
    let result = sqlx::query(
        r#"
        UPDATE chat.chat_invite_links AS link
           SET status = 'revoked',
               revoked_at = GREATEST($2, link.created_at),
               terminal_at = GREATEST($2, link.created_at),
               revoked_by_did = $3,
               revoked_seq = $4,
               encrypted_preview = NULL,
               preview_nonce = NULL
         WHERE link.conversation_id = $1
           AND link.status = 'active'
           AND link.created_seq < $4
           AND (
               SELECT count(DISTINCT p.user_did)
                 FROM chat.participants p
                 JOIN chat.transitions t
                   ON t.transition_id = p.removing_transition_id
                WHERE p.conversation_id = link.conversation_id
                  AND NOT p.current_membership
                  AND p.removing_seq >= link.created_seq
                  AND (
                      t.kind = 'policy'
                      OR (
                          t.kind = 'batchMembershipFulfillment'
                          AND NOT EXISTS (
                              SELECT 1
                                FROM chat.leave_requests lr
                               WHERE lr.conversation_id = p.conversation_id
                                 AND lr.requester_did = p.user_did
                                 AND lr.terminal_transition_id = p.removing_transition_id
                                 AND lr.status = 'fulfilled'
                          )
                      )
                  )
           ) >= $5
        "#,
    )
    .bind(conversation_id)
    .bind(now)
    .bind(actor_did)
    .bind(current_seq)
    .bind(CHANNEL_INVITE_LINK_DENIAL_CAP)
    .execute(&mut **transaction)
    .await?;
    Ok(result.rows_affected() as usize)
}

/// Release a reserved KeyPackage back to `available` (or `expired` if `not_after <= now`).
async fn release_reserved_key_package(
    transaction: &mut Transaction<'_, Postgres>,
    key_package_ref: &[u8],
    now: DateTime<Utc>,
) -> Result<(), InviteLinkRepositoryError> {
    let row: Option<(String, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT status, not_after
          FROM chat.key_packages
         WHERE key_package_ref = $1
         FOR UPDATE
        "#,
    )
    .bind(key_package_ref)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((status, not_after)) = row else {
        return Ok(());
    };
    if status != "reserved" {
        return Ok(());
    }
    if not_after <= now {
        sqlx::query(
            r#"
            UPDATE chat.key_packages
               SET status = 'expired',
                   terminal_at = not_after
             WHERE key_package_ref = $1
               AND status = 'reserved'
            "#,
        )
        .bind(key_package_ref)
        .execute(&mut **transaction)
        .await?;
    } else {
        sqlx::query(
            r#"
            UPDATE chat.key_packages
               SET status = 'available',
                   terminal_at = NULL
             WHERE key_package_ref = $1
               AND status = 'reserved'
            "#,
        )
        .bind(key_package_ref)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

/// Active devices of all current participants of `conversation_id`, in canonical
/// `(user_did UTF-8, device_id raw bytes)` order.
async fn current_participant_active_devices(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
) -> Result<Vec<(String, Uuid)>, InviteLinkRepositoryError> {
    let mut rows: Vec<(String, Uuid)> = sqlx::query_as(
        r#"
        SELECT d.user_did, d.device_id
          FROM chat.participants p
          JOIN chat.devices d
            ON d.user_did = p.user_did
         WHERE p.conversation_id = $1
           AND p.current_membership
           AND d.status = 'active'
           AND d.revoked_at IS NULL
        "#,
    )
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;
    canonical_sort_dedup_devices(&mut rows);
    Ok(rows)
}

/// Active devices of all active admins of `conversation_id`, in canonical order.
async fn active_admin_devices_and_dids(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    sequencer_did: &str,
) -> Result<(Vec<(String, Uuid)>, Vec<String>), InviteLinkRepositoryError> {
    let mut rows: Vec<(String, Uuid)> = sqlx::query_as(
        r#"
        SELECT d.user_did, d.device_id
          FROM chat.participants p
          JOIN chat.devices d
            ON d.user_did = p.user_did
         WHERE p.conversation_id = $1
           AND p.current_membership
           AND p.status = 'active'
           AND p.role = 'admin'
           AND (p.ds_did IS NULL OR split_part(p.ds_did, '#', 1) = $2)
           AND d.status = 'active'
           AND d.revoked_at IS NULL
        "#,
    )
    .bind(conversation_id)
    .bind(crate::identity::canonical_did(sequencer_did))
    .fetch_all(&mut **transaction)
    .await?;
    canonical_sort_dedup_devices(&mut rows);
    let mut admin_dids: Vec<String> = rows.iter().map(|(d, _)| d.clone()).collect();
    admin_dids.sort_unstable();
    admin_dids.dedup();
    Ok((rows, admin_dids))
}

async fn remote_admin_join_request_events(
    transaction: &mut Transaction<'_, Postgres>,
    notification: JoinRequestEventNotification,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    let recipients: Vec<(String, String)> = sqlx::query_as(
        "SELECT user_did, split_part(ds_did, '#', 1) FROM chat.participants \
         WHERE conversation_id = $1 AND current_membership AND status = 'active' \
           AND role = 'admin' AND ds_did IS NOT NULL AND split_part(ds_did, '#', 1) <> $2 \
         ORDER BY user_did",
    )
    .bind(notification.conversation_id)
    .bind(crate::identity::canonical_did(&notification.sequencer_did))
    .fetch_all(&mut **transaction)
    .await?;
    Ok(recipients
        .into_iter()
        .map(|(admin_did, home_did)| JoinRequestEventNotification {
            recipient_home_ds_did: Some(home_did),
            admin_recipient_did: Some(admin_did),
            ..notification.clone()
        })
        .collect())
}

/// Active devices for a specific DID (local devices only; foreign-homed users
/// receive `#joinRequestEvent` via S2S relay).
async fn active_devices_for_did(
    transaction: &mut Transaction<'_, Postgres>,
    user_did: &str,
) -> Result<Vec<(String, Uuid)>, InviteLinkRepositoryError> {
    let mut rows: Vec<(String, Uuid)> = sqlx::query_as(
        r#"
        SELECT user_did, device_id
          FROM chat.devices
         WHERE user_did = $1
           AND status = 'active'
           AND revoked_at IS NULL
        "#,
    )
    .bind(user_did)
    .fetch_all(&mut **transaction)
    .await?;
    canonical_sort_dedup_devices(&mut rows);
    Ok(rows)
}

fn canonical_sort_dedup_devices(rows: &mut Vec<(String, Uuid)>) {
    rows.sort_by(|left, right| {
        left.0
            .as_bytes()
            .cmp(right.0.as_bytes())
            .then_with(|| left.1.as_bytes().cmp(right.1.as_bytes()))
    });
    rows.dedup();
}

/// Append one `chat.events` row + canonical `chat.event_recipients` (locking
/// devices in canonical order and reading each device's latest predecessor) +
/// `chat.outbox` stream row. Returns `Some(event_position)` if audience is non-empty.
async fn emit_event_to_devices(
    transaction: &mut Transaction<'_, Postgres>,
    event_kind: EventKind,
    entitlement_kind: EventEntitlementKind,
    payload_bytes: Vec<u8>,
    mut audience: Vec<(String, Uuid)>,
    created_at: DateTime<Utc>,
) -> Result<Option<i64>, InviteLinkRepositoryError> {
    canonical_sort_dedup_devices(&mut audience);
    if audience.is_empty() {
        return Ok(None);
    }
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
    )
    .fetch_one(&mut **transaction)
    .await?;

    let recipients =
        delivery::lock_event_recipients(transaction, &audience, entitlement_kind).await?;
    if recipients.is_empty() {
        return Ok(None);
    }
    let event_position = delivery::append_event(
        transaction,
        &NewEvent {
            event_id: Uuid::new_v4(),
            event_kind,
            payload_bytes,
            created_at,
            protocol_instance_id,
        },
    )
    .await?;
    delivery::insert_event_recipients(transaction, event_position, &recipients).await?;
    delivery::enqueue_outbox(
        transaction,
        Uuid::new_v4(),
        event_position,
        OutboxWorkKind::Stream,
        created_at,
    )
    .await?;
    Ok(Some(event_position))
}

pub(crate) fn canonical_join_request_event_payload(
    kind: JoinRequestEventKind,
    conversation_id: Uuid,
    sequencer_did: &str,
    invite_link_id: Option<Uuid>,
    join_request_id: Uuid,
    requester_did: &str,
) -> Result<Vec<u8>, InviteLinkRepositoryError> {
    let mut map = Map::new();
    map.insert(
        "$type".into(),
        json!("blue.catbird.chat.defs#joinRequestEvent"),
    );
    map.insert("kind".into(), json!(kind.as_str()));
    map.insert(
        "conversationId".into(),
        json!(conversation_id.hyphenated().to_string()),
    );
    map.insert("sequencerDid".into(), json!(sequencer_did));
    if let Some(link_id) = invite_link_id {
        map.insert(
            "inviteLinkId".into(),
            json!(link_id.hyphenated().to_string()),
        );
    }
    map.insert(
        "joinRequestId".into(),
        json!(join_request_id.hyphenated().to_string()),
    );
    map.insert("requesterDid".into(), json!(requester_did));
    serde_json::to_vec(&Value::Object(map))
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)
}

/// Emit a `#joinRequestEvent` to the supplied local devices.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn emit_join_request_event_to_devices(
    transaction: &mut Transaction<'_, Postgres>,
    kind: JoinRequestEventKind,
    conversation_id: Uuid,
    sequencer_did: &str,
    invite_link_id: Option<Uuid>,
    join_request_id: Uuid,
    requester_did: &str,
    devices: Vec<(String, Uuid)>,
    created_at: DateTime<Utc>,
) -> Result<Option<i64>, InviteLinkRepositoryError> {
    let payload = canonical_join_request_event_payload(
        kind,
        conversation_id,
        sequencer_did,
        invite_link_id,
        join_request_id,
        requester_did,
    )?;
    emit_event_to_devices(
        transaction,
        EventKind::JoinRequest,
        EventEntitlementKind::JoinRequest,
        payload,
        devices,
        created_at,
    )
    .await
}

/// Emit `conversationChanged` event to all active devices of all current
/// participants, or as a single channel-scoped event row for `channel`
/// conversations (zero `chat.event_recipients`, zero audience device locks).
async fn emit_conversation_changed(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    created_at: DateTime<Utc>,
) -> Result<Option<i64>, InviteLinkRepositoryError> {
    let payload = format!(
        r#"{{"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":"{}"}}"#,
        conversation_id.hyphenated()
    )
    .into_bytes();
    let channel_head: Option<(String, i64)> = sqlx::query_as(
        "SELECT kind, current_generation FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some((kind, generation)) = channel_head {
        if kind == "channel" {
            let protocol_instance_id: Uuid = sqlx::query_scalar(
                "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
            )
            .fetch_one(&mut **transaction)
            .await?;
            delivery::acquire_channel_event_order_lock(transaction).await?;
            let event_position = delivery::append_event(
                transaction,
                &NewEvent {
                    event_id: Uuid::new_v4(),
                    event_kind: EventKind::ConversationChanged,
                    payload_bytes: payload,
                    created_at,
                    protocol_instance_id,
                },
            )
            .await?;
            // Entryless (`entry_seq = None`) so only currently active members
            // receive this event; removed devices with closed intervals never match.
            delivery::insert_channel_event(
                transaction,
                conversation_id,
                event_position,
                generation,
                None,
                created_at,
            )
            .await?;
            delivery::enqueue_outbox(
                transaction,
                Uuid::new_v4(),
                event_position,
                OutboxWorkKind::Stream,
                created_at,
            )
            .await?;
            return Ok(Some(event_position));
        }
    }
    let devices = current_participant_active_devices(transaction, conversation_id).await?;
    emit_event_to_devices(
        transaction,
        EventKind::ConversationChanged,
        EventEntitlementKind::Participant,
        payload,
        devices,
        created_at,
    )
    .await
}

/// Supersede prior-coordinate non-`joinAdd` work (and any past-due `joinAdd`s)
/// bound to `(conversation_id, generation, prior_state_version)` while
/// **preserving** all live same-generation `joinAdd` leaf-recovery requests.
pub(super) async fn supersede_prior_coordinate_work_preserving_join_add(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    generation: i64,
    prior_state_version: i64,
    transition_id: Uuid,
    staling_request_digest: &[u8],
    applied_at: DateTime<Utc>,
) -> Result<(), InviteLinkRepositoryError> {
    let is_channel: bool = sqlx::query_scalar(
        "SELECT COALESCE((SELECT kind = 'channel' FROM chat.conversations WHERE conversation_id = $1), FALSE)",
    )
    .bind(conversation_id)
    .fetch_one(&mut **transaction)
    .await?;

    // 1. Open leaf-recovery requests in this generation:
    //    - On `channel`, ALL recovery kinds (`joinAdd`, `add`, `replace`) are
    //      generation-scoped and survive same-generation `stateVersion` advances;
    //      ONLY expire if `applied_at >= expires_at`.
    //    - On `direct`/`group`, non-`joinAdd` at `prior_state_version` supersede
    //      while `joinAdd` only expires on `expires_at <= applied_at`.
    type RowTuple961 = (Uuid, String, Vec<u8>, DateTime<Utc>, DateTime<Utc>);
    let open_recoveries: Vec<RowTuple961> = sqlx::query_as(
        r#"
            SELECT r.recovery_request_id,
                   r.recovery_kind,
                   kr.key_package_ref,
                   r.expires_at,
                   kp.not_after
              FROM chat.leaf_recovery_requests r
              JOIN chat.key_package_reservations kr
                ON kr.recovery_request_id = r.recovery_request_id
              JOIN chat.key_packages kp
                ON kp.key_package_ref = kr.key_package_ref
             WHERE r.conversation_id = $1
               AND r.generation = $2
               AND r.status = 'open'
               AND (
                    (NOT $5 AND r.recovery_kind <> 'joinAdd' AND r.bound_state_version = $3)
                    OR (($5 OR r.recovery_kind = 'joinAdd') AND r.expires_at <= $4)
               )
             ORDER BY r.recovery_request_id
             FOR UPDATE OF r, kr, kp
            "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(prior_state_version)
    .bind(applied_at)
    .bind(is_channel)
    .fetch_all(&mut **transaction)
    .await?;

    for (req_id, _kind, kp_ref, expires_at, not_after) in open_recoveries {
        if applied_at >= expires_at {
            transition::terminalize_leaf_recovery_request(
                transaction,
                req_id,
                &LeafRecoveryTermination::Expired {
                    terminal_at: expires_at,
                },
            )
            .await?;
            transition::terminalize_reservation(
                transaction,
                req_id,
                &ReservationTermination::Expired {
                    terminal_at: expires_at,
                },
            )
            .await?;
            if expires_at == not_after {
                sqlx::query(
                    "UPDATE chat.key_packages SET status = 'expired', terminal_at = not_after \
                     WHERE key_package_ref = $1 AND status = 'reserved'",
                )
                .bind(&kp_ref)
                .execute(&mut **transaction)
                .await?;
            } else {
                release_reserved_key_package(transaction, &kp_ref, applied_at).await?;
            }
        } else {
            transition::terminalize_leaf_recovery_request(
                transaction,
                req_id,
                &LeafRecoveryTermination::SupersededByTransition {
                    terminal_transition_id: transition_id,
                    terminal_at: applied_at,
                },
            )
            .await?;
            transition::terminalize_reservation(
                transaction,
                req_id,
                &ReservationTermination::ReleasedByTransition {
                    terminal_transition_id: transition_id,
                    terminal_at: applied_at,
                },
            )
            .await?;
            release_reserved_key_package(transaction, &kp_ref, applied_at).await?;
        }
    }

    // 2. Pending reset requests bound to `prior_state_version`.
    let pending_resets: Vec<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT reset_request_id, expires_at
          FROM chat.reset_requests
         WHERE conversation_id = $1
           AND prior_generation = $2
           AND prior_state_version = $3
           AND status = 'pending'
         ORDER BY reset_request_id
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(prior_state_version)
    .fetch_all(&mut **transaction)
    .await?;
    for (reset_id, expires_at) in pending_resets {
        let term = if applied_at >= expires_at {
            ResetRequestTermination::Expired {
                terminal_at: expires_at,
            }
        } else {
            ResetRequestTermination::Stale {
                terminal_transition_id: transition_id,
                terminal_at: applied_at,
            }
        };
        transition::terminalize_reset_request(transaction, reset_id, &term).await?;
    }

    // 3. Pending leave requests: on `channel`, generation-scoped (only expire when due);
    //    on `direct`/`group`, stale any bound to `prior_state_version`.
    let pending_leaves: Vec<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT leave_request_id, expires_at
          FROM chat.leave_requests
         WHERE conversation_id = $1
           AND prior_generation = $2
           AND status = 'pending'
           AND (
                (NOT $5 AND prior_state_version = $3)
                OR ($5 AND expires_at <= $4)
           )
         ORDER BY leave_request_id
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(prior_state_version)
    .bind(applied_at)
    .bind(is_channel)
    .fetch_all(&mut **transaction)
    .await?;
    for (leave_id, expires_at) in pending_leaves {
        let term = if applied_at >= expires_at {
            LeaveRequestTermination::Expired {
                terminal_at: expires_at,
            }
        } else {
            LeaveRequestTermination::Stale {
                terminal_request_digest: staling_request_digest.to_vec(),
                terminal_transition_id: transition_id,
                terminal_at: applied_at,
            }
        };
        transition::terminalize_leave_request(transaction, leave_id, &term).await?;
    }

    // 4. Pending welcome deliveries: on `channel`, survive same-generation state advances
    //    (only expire when due); on `direct`/`group`, supersede bound to `prior_state_version`.
    let pending_welcomes: Vec<(Uuid, String, Uuid, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT wd.welcome_id, wd.recipient_did, wd.recipient_device_id, wd.expires_at
          FROM chat.welcome_deliveries wd
          JOIN chat.welcome_bundles wb
            ON wb.welcome_id = wd.welcome_id
         WHERE wb.conversation_id = $1
           AND wb.generation = $2
           AND wd.status = 'pending'
           AND (
                (NOT $5 AND wb.state_version = $3)
                OR ($5 AND wd.expires_at <= $4)
           )
         ORDER BY wd.welcome_id
         FOR UPDATE OF wd
        "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(prior_state_version)
    .bind(applied_at)
    .bind(is_channel)
    .fetch_all(&mut **transaction)
    .await?;
    for (welcome_id, recipient_did, recipient_device_id, expires_at) in pending_welcomes {
        if applied_at >= expires_at {
            let payload =
                delivery::canonical_welcome_disposition_event_payload(welcome_id, "expired");
            let event_pos = emit_event_to_devices(
                transaction,
                EventKind::WelcomeDisposition,
                EventEntitlementKind::Welcome,
                payload,
                vec![(recipient_did.clone(), recipient_device_id)],
                expires_at,
            )
            .await?
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
            sqlx::query(
                "UPDATE chat.welcome_deliveries SET status = 'expired', terminal_at = $2 \
                 WHERE welcome_id = $1 AND status = 'pending'",
            )
            .bind(welcome_id)
            .bind(expires_at)
            .execute(&mut **transaction)
            .await?;
            sqlx::query(
                "INSERT INTO chat.welcome_dispositions(welcome_id, winner_kind, terminal_at, event_position) \
                 VALUES ($1, 'expired', $2, $3)",
            )
            .bind(welcome_id)
            .bind(expires_at)
            .bind(event_pos)
            .execute(&mut **transaction)
            .await?;
            delivery::insert_recovery_work_item(
                transaction,
                &NewRecoveryWorkItem {
                    recovery_work_id: Uuid::new_v4(),
                    conversation_id,
                    recipient_did,
                    recipient_device_id,
                    source_kind: RecoveryWorkSourceKind::WelcomeExpired,
                    source_id: welcome_id,
                    generation,
                    state_version: prior_state_version,
                    created_at: expires_at,
                },
            )
            .await?;
        } else {
            let payload =
                delivery::canonical_welcome_disposition_event_payload(welcome_id, "superseded");
            let event_pos = emit_event_to_devices(
                transaction,
                EventKind::WelcomeDisposition,
                EventEntitlementKind::Welcome,
                payload,
                vec![(recipient_did, recipient_device_id)],
                applied_at,
            )
            .await?
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
            delivery::terminalize_welcome_delivery_for_supersession(
                transaction,
                welcome_id,
                &WelcomeDisposition::SupersededByTransition {
                    terminal_transition_id: transition_id,
                },
                applied_at,
                event_pos,
            )
            .await?;
        }
    }

    Ok(())
}

/// Cancel every pending `approvalRequired` join request referencing `invite_link_id`,
/// release their reserved KeyPackages, emit `#joinRequestEvent(linkRevoked)` to
/// local devices of each requester, and return S2S notifications for foreign requesters.
async fn cancel_pending_join_requests_for_link(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    invite_link_id: Uuid,
    sequencer_did: &str,
    resolved_by_did: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    type RowTuple1215 = (Uuid, String, Option<String>, Vec<u8>, bool);
    let pending: Vec<RowTuple1215> = sqlx::query_as(
        r#"
        SELECT join_request_id, requester_did, requester_home_ds_did, key_package_ref, key_package_reserved
          FROM chat.chat_join_requests
         WHERE invite_link_id = $1
           AND conversation_id = $2
           AND status = 'pending'
         ORDER BY join_request_id
         FOR UPDATE
        "#,
    )
    .bind(invite_link_id)
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;

    let mut notifications = Vec::with_capacity(pending.len());
    for (join_request_id, requester_did, requester_home_ds_did, kp_ref, kp_reserved) in pending {
        sqlx::query(
            r#"
            UPDATE chat.chat_join_requests
               SET status = 'linkRevoked',
                   key_package_reserved = FALSE,
                   resolved_at = $2,
                   resolved_by_did = $3
             WHERE join_request_id = $1
               AND status = 'pending'
            "#,
        )
        .bind(join_request_id)
        .bind(now)
        .bind(resolved_by_did)
        .execute(&mut **transaction)
        .await?;
        if kp_reserved {
            release_reserved_key_package(transaction, &kp_ref, now).await?;
        }
        let local_devices = active_devices_for_did(transaction, &requester_did).await?;
        let _ = emit_join_request_event_to_devices(
            transaction,
            JoinRequestEventKind::LinkRevoked,
            conversation_id,
            sequencer_did,
            Some(invite_link_id),
            join_request_id,
            &requester_did,
            local_devices,
            now,
        )
        .await?;
        notifications.push(JoinRequestEventNotification {
            kind: JoinRequestEventKind::LinkRevoked,
            conversation_id,
            sequencer_did: sequencer_did.to_owned(),
            invite_link_id: Some(invite_link_id),
            join_request_id,
            requester_did,
            recipient_home_ds_did: requester_home_ds_did,
            admin_recipient_did: None,
            resolved_at: Some(now),
        });
    }
    Ok(notifications)
}

/// Opportunistically expire any active invite links in `conversation_id` whose
/// `expires_at <= now` inside the caller's locked transaction (`O7` purge +
/// pending join-request cancellation).
async fn expire_due_links_in_conversation(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    sequencer_did: &str,
    now: DateTime<Utc>,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    let due_links: Vec<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT invite_link_id, expires_at
          FROM chat.chat_invite_links
         WHERE conversation_id = $1
           AND status = 'active'
           AND expires_at IS NOT NULL
           AND expires_at <= $2
         ORDER BY invite_link_id
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .bind(now)
    .fetch_all(&mut **transaction)
    .await?;

    let mut notifications = Vec::new();
    for (link_id, expires_at) in due_links {
        let terminal_at = expires_at.max(now);
        sqlx::query(
            r#"
            UPDATE chat.chat_invite_links
               SET status = 'expired',
                   encrypted_preview = NULL,
                   preview_nonce = NULL,
                   terminal_at = $2
             WHERE invite_link_id = $1
               AND status = 'active'
            "#,
        )
        .bind(link_id)
        .bind(terminal_at)
        .execute(&mut **transaction)
        .await?;
        let cancelled = cancel_pending_join_requests_for_link(
            transaction,
            conversation_id,
            link_id,
            sequencer_did,
            None,
            now,
        )
        .await?;
        notifications.extend(cancelled);
    }
    Ok(notifications)
}

#[derive(FromRow)]
struct InviteLinkRow {
    invite_link_id: Uuid,
    conversation_id: Uuid,
    generation: i64,
    created_seq: i64,
    created_transition_id: Uuid,
    created_entry_id: Uuid,
    created_by_did: String,
    created_by_device_id: Uuid,
    invite_public_key: Vec<u8>,
    invite_key_id: String,
    mode: String,
    allowed_dids: Option<Vec<String>>,
    max_uses: Option<i32>,
    use_count: i32,
    expires_at: Option<DateTime<Utc>>,
    status: String,
    preview_sha256: Vec<u8>,
    created_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    revoked_by_did: Option<String>,
    revoked_seq: Option<i64>,
    replaced_by_invite_link_id: Option<Uuid>,
}

fn invite_link_view_json(row: &InviteLinkRow, effective_status: Option<&str>) -> Value {
    let status = effective_status.unwrap_or(row.status.as_str());
    let mut map = Map::new();
    map.insert(
        "inviteLinkId".into(),
        json!(row.invite_link_id.hyphenated().to_string()),
    );
    map.insert(
        "conversationId".into(),
        json!(row.conversation_id.hyphenated().to_string()),
    );
    map.insert("generation".into(), json!(row.generation));
    map.insert("createdSeq".into(), json!(row.created_seq));
    map.insert("createdByDid".into(), json!(row.created_by_did));
    map.insert(
        "createdByDeviceId".into(),
        json!(row.created_by_device_id.hyphenated().to_string()),
    );
    map.insert(
        "invitePublicKey".into(),
        json!({ "$bytes": STANDARD.encode(&row.invite_public_key) }),
    );
    map.insert("inviteKeyId".into(), json!(row.invite_key_id));
    map.insert("mode".into(), json!(row.mode));
    if let Some(allowed) = &row.allowed_dids {
        map.insert("allowedDids".into(), json!(allowed));
    }
    if let Some(max_uses) = row.max_uses {
        map.insert("maxUses".into(), json!(max_uses));
    }
    map.insert("useCount".into(), json!(row.use_count));
    if let Some(expires_at) = row.expires_at {
        map.insert("expiresAt".into(), json!(format_canonical_ts(expires_at)));
    }
    map.insert("status".into(), json!(status));
    map.insert(
        "previewSha256".into(),
        json!({ "$bytes": STANDARD.encode(&row.preview_sha256) }),
    );
    map.insert(
        "createdAt".into(),
        json!(format_canonical_ts(row.created_at)),
    );
    if let Some(revoked_at) = row.revoked_at {
        map.insert("revokedAt".into(), json!(format_canonical_ts(revoked_at)));
    }
    if let Some(revoked_by_did) = &row.revoked_by_did {
        map.insert("revokedByDid".into(), json!(revoked_by_did));
    }
    if let Some(revoked_seq) = row.revoked_seq {
        map.insert("revokedSeq".into(), json!(revoked_seq));
    }
    if let Some(replaced_by) = row.replaced_by_invite_link_id {
        map.insert(
            "replacedByInviteLinkId".into(),
            json!(replaced_by.hyphenated().to_string()),
        );
    }
    Value::Object(map)
}

#[derive(FromRow)]
struct JoinRequestRow {
    join_request_id: Uuid,
    conversation_id: Uuid,
    invite_link_id: Option<Uuid>,
    requester_did: String,
    requester_device_id: Uuid,
    requester_key_id: String,
    requester_auth_generation: i64,
    requester_home_ds_did: Option<String>,
    recovery_request_id: Uuid,
    key_package_ref: Vec<u8>,
    key_package_reserved: bool,
    redemption_digest: Vec<u8>,
    signed_redemption_bytes: Vec<u8>,
    signing_transcript_bytes: Vec<u8>,
    signature: Vec<u8>,
    status: String,
    requested_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
    resolved_by_did: Option<String>,
}

fn join_request_view_json(row: &JoinRequestRow) -> Result<Value, InviteLinkRepositoryError> {
    let signed_redemption: Value = serde_json::from_slice(&row.signed_redemption_bytes)
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let mut map = Map::new();
    map.insert(
        "joinRequestId".into(),
        json!(row.join_request_id.hyphenated().to_string()),
    );
    map.insert(
        "conversationId".into(),
        json!(row.conversation_id.hyphenated().to_string()),
    );
    if let Some(link_id) = row.invite_link_id {
        map.insert(
            "inviteLinkId".into(),
            json!(link_id.hyphenated().to_string()),
        );
    }
    map.insert("requesterDid".into(), json!(row.requester_did));
    map.insert(
        "requesterDeviceId".into(),
        json!(row.requester_device_id.hyphenated().to_string()),
    );
    map.insert(
        "recoveryRequestId".into(),
        json!(row.recovery_request_id.hyphenated().to_string()),
    );
    map.insert(
        "keyPackageRef".into(),
        json!({ "$bytes": STANDARD.encode(&row.key_package_ref) }),
    );
    map.insert(
        "redemptionDigest".into(),
        json!({ "$bytes": STANDARD.encode(&row.redemption_digest) }),
    );
    map.insert("signedRedemption".into(), signed_redemption);
    map.insert("status".into(), json!(row.status));
    map.insert(
        "requestedAt".into(),
        json!(format_canonical_ts(row.requested_at)),
    );
    map.insert(
        "expiresAt".into(),
        json!(format_canonical_ts(row.expires_at)),
    );
    if let Some(resolved_at) = row.resolved_at {
        map.insert("resolvedAt".into(), json!(format_canonical_ts(resolved_at)));
    }
    if let Some(resolved_by_did) = &row.resolved_by_did {
        map.insert("resolvedByDid".into(), json!(resolved_by_did));
    }
    Ok(Value::Object(map))
}

fn own_join_request_view_json(
    join_request_id: Uuid,
    conversation_id: Uuid,
    sequencer_did: &str,
    invite_link_id: Option<Uuid>,
    status: &str,
    requested_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "joinRequestId".into(),
        json!(join_request_id.hyphenated().to_string()),
    );
    map.insert(
        "conversationId".into(),
        json!(conversation_id.hyphenated().to_string()),
    );
    map.insert("sequencerDid".into(), json!(sequencer_did));
    if let Some(link_id) = invite_link_id {
        map.insert(
            "inviteLinkId".into(),
            json!(link_id.hyphenated().to_string()),
        );
    }
    map.insert("status".into(), json!(status));
    map.insert(
        "requestedAt".into(),
        json!(format_canonical_ts(requested_at)),
    );
    if let Some(resolved) = resolved_at {
        map.insert("resolvedAt".into(), json!(format_canonical_ts(resolved)));
    }
    Value::Object(map)
}

#[allow(clippy::too_many_arguments)]
fn build_join_add_recovery_view_bare_json(
    recovery_request_id: Uuid,
    conversation_id: Uuid,
    bound_coordinate: &PublicGroupSnapshotCoordinate,
    requester_did: &str,
    requester_device_id: Uuid,
    requester_key_id: &str,
    requester_auth_generation: i64,
    key_package_ref: &[u8],
    wrapper_bytes: &[u8],
    wrapper_sha256: &[u8],
    requested_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    invite_link_id: Option<Uuid>,
    join_request_id: Option<Uuid>,
) -> Result<Value, InviteLinkRepositoryError> {
    let coord_json = canonical_active_coordinate_json(bound_coordinate)
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let kp_ref_b64 = STANDARD.encode(key_package_ref);
    let wrapper_b64 = STANDARD.encode(wrapper_bytes);
    let sha_b64 = STANDARD.encode(wrapper_sha256);
    let mut map = Map::new();
    map.insert(
        "recoveryRequestId".into(),
        json!(recovery_request_id.hyphenated().to_string()),
    );
    map.insert(
        "conversationId".into(),
        json!(conversation_id.hyphenated().to_string()),
    );
    map.insert("requesterDid".into(), json!(requester_did));
    map.insert(
        "requesterDeviceId".into(),
        json!(requester_device_id.hyphenated().to_string()),
    );
    map.insert("recoveryKind".into(), json!("joinAdd"));
    map.insert("boundCoordinate".into(), coord_json.clone());
    map.insert(
        "reservation".into(),
        json!({
            "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
            "conversationId": conversation_id.hyphenated().to_string(),
            "boundCoordinate": coord_json,
            "requesterDid": requester_did,
            "requesterDeviceId": requester_device_id.hyphenated().to_string(),
            "requesterKeyId": requester_key_id,
            "requesterAuthGeneration": requester_auth_generation,
            "keyPackageRef": kp_ref_b64,
            "cipherSuite": CLEAN_CIPHERSUITE_NAME,
            "purpose": "leafRecovery",
            "status": "active",
            "expiresAt": format_canonical_ts(expires_at),
            "keyPackage": {
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": wrapper_b64,
                "sha256": sha_b64,
                "keyPackageRef": kp_ref_b64,
            }
        }),
    );
    map.insert("status".into(), json!("open"));
    map.insert(
        "requestedAt".into(),
        json!(format_canonical_ts(requested_at)),
    );
    map.insert("expiresAt".into(), json!(format_canonical_ts(expires_at)));
    map.insert(
        "boundGeneration".into(),
        json!(bound_coordinate.generation()),
    );
    if let Some(link_id) = invite_link_id {
        map.insert(
            "inviteLinkId".into(),
            json!(link_id.hyphenated().to_string()),
        );
    }
    if let Some(jr_id) = join_request_id {
        map.insert(
            "joinRequestId".into(),
            json!(jr_id.hyphenated().to_string()),
        );
    }
    Ok(Value::Object(map))
}

fn finalize_canonical_output(
    endpoint_nsid: &str,
    value: &Value,
) -> Result<Vec<u8>, InviteLinkRepositoryError> {
    let raw = serde_json::to_vec(value)
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    present_endpoint_output(endpoint_nsid, raw).map_err(|err| {
        tracing::error!(
            endpoint = endpoint_nsid,
            ?err,
            "invite-link canonical output presentation failed"
        );
        InviteLinkRepositoryError::InvalidCanonicalMaterial
    })
}

/// Write the shared coordinate-only transition spine for the 4 new control-log arms:
/// conversation head CAS, generation state_version CAS, new `generation_states` row,
/// `chat.entries` + `sequencer_receipt_bytes`, `chat.transitions`, and `chat.entry_recipients`.
#[allow(clippy::too_many_arguments)]
async fn persist_coordinate_only_control_entry(
    transaction: &mut Transaction<'_, Postgres>,
    head: &LockedHeadAndState,
    next_coordinate: &PublicGroupSnapshotCoordinate,
    next_sv_i64: i64,
    allocated_seq: u64,
    transition_id: Uuid,
    transition_kind: TransitionKind,
    state_kind: GenerationStateKind,
    actor_role: TransitionActorRole,
    verified: &VerifiedSignedMutation,
    entry_kind: ControlEntryKind,
    server_fields_bytes: &[u8],
    outer_entry_fingerprint: &[u8; 32],
    products: &CanonicalControlEntryProducts,
    receipt_json: &Value,
    applied_at: DateTime<Utc>,
) -> Result<(), InviteLinkRepositoryError> {
    let seq_i64 = safe_i64(allocated_seq)?;
    let (_, next_entry_seq_i64) = checked_next_u64(head.next_entry_seq)?;
    transition::cas_conversation_head(
        transaction,
        &ConversationHeadCas {
            conversation_id: head.conversation_id,
            expected_generation: head.current_generation,
            expected_state_version: head.current_state_version,
            expected_next_entry_seq: head.next_entry_seq,
            successor_generation: head.current_generation,
            successor_state_version: next_sv_i64,
            successor_next_entry_seq: next_entry_seq_i64,
            close: None,
        },
    )
    .await?;
    transition::cas_generation_state_version(
        transaction,
        &GenerationStateVersionCas {
            conversation_id: head.conversation_id,
            generation: head.current_generation,
            expected_state_version: head.current_state_version,
            successor_state_version: next_sv_i64,
        },
    )
    .await?;
    transition::insert_generation_state_row(
        transaction,
        &NewGenerationState {
            conversation_id: head.conversation_id,
            generation: head.current_generation,
            state_version: next_sv_i64,
            group_id: next_coordinate.group_id().to_vec(),
            epoch: head.epoch,
            group_context_hash: next_coordinate.group_context_hash().to_vec(),
            confirmation_tag: next_coordinate.confirmation_tag().to_vec(),
            lifecycle: GenerationStateLifecycle::Active,
            state_kind,
            producing_transition_id: transition_id,
            public_snapshot_bytes: head.public_snapshot_bytes.clone(),
            snapshot_sha256: head.snapshot_sha256.clone(),
            tree_summary_bytes: head.tree_summary_bytes.clone(),
            tree_summary_sha256: head.tree_summary_sha256.clone(),
            leaf_count: head.leaf_count,
            created_at: applied_at,
        },
    )
    .await?;

    let durable_json = products.durable_json().to_vec();
    let durable_sha256 = Sha256::digest(&durable_json).to_vec();
    let signed_request_bytes = verified
        .accepted_wrapper_bytes()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?
        .to_vec();
    let actor_device_id = Uuid::from_bytes(*verified.actor_device_id().as_bytes());
    let actor_auth_generation = safe_i64(verified.auth_generation())?;

    delivery::append_entry_at(
        transaction,
        &AppendEntry {
            conversation_id: head.conversation_id,
            entry_id: transition_id,
            entry_kind: entry_kind.type_id().to_owned(),
            accepted_payload_bytes: durable_json,
            accepted_payload_sha256: durable_sha256,
            signed_request_bytes: signed_request_bytes.clone(),
            request_digest: verified.request_digest().to_vec(),
            signature: verified.signature().to_vec(),
            server_fields_bytes: server_fields_bytes.to_vec(),
            outer_entry_fingerprint: outer_entry_fingerprint.to_vec(),
            actor_did: verified.actor_did().as_str().to_owned(),
            actor_device_id,
            actor_key_id: verified.key_id().as_str().to_owned(),
            actor_auth_generation,
            generation: Some(head.current_generation),
            state_version: Some(next_sv_i64),
            transition_id: Some(transition_id),
            message_id: None,
            received_at: applied_at,
        },
        allocated_seq,
    )
    .await?;

    let receipt_bytes = serde_json::to_vec(receipt_json)
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    delivery::set_entry_sequencer_receipt(
        transaction,
        head.conversation_id,
        allocated_seq,
        &receipt_bytes,
    )
    .await?;

    transition::insert_transition_row(
        transaction,
        &NewTransition {
            transition_id,
            conversation_id: head.conversation_id,
            kind: transition_kind,
            actor_did: verified.actor_did().as_str().to_owned(),
            actor_device_id,
            actor_key_id: verified.key_id().as_str().to_owned(),
            actor_auth_generation,
            actor_role,
            actor_device_status: "active".to_owned(),
            signed_request_bytes,
            unsigned_projection_bytes: verified.canonical_projection().to_vec(),
            signing_transcript_bytes: verified.transcript_bytes().to_vec(),
            request_digest: verified.request_digest().to_vec(),
            signature: verified.signature().to_vec(),
            coordinates: TransitionCoordinates {
                prior: Some((head.current_generation, head.current_state_version)),
                next: Some((head.current_generation, next_sv_i64)),
                retired: None,
                successor: None,
            },
            reset_request_id: None,
            close_transition_id: None,
            metadata_snapshot_id: None,
            entry_seq: seq_i64,
            accepted_at: applied_at,
        },
    )
    .await?;

    Ok(())
}

async fn insert_control_entry_recipients_for_participants(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    seq: u64,
) -> Result<(), InviteLinkRepositoryError> {
    let conversation_kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(&mut **transaction)
            .await?;
    if conversation_kind.as_deref() == Some("channel") {
        // Channels write zero per-recipient `chat.entry_recipients` rows;
        // control visibility is authorized via membership intervals/participants.
        return Ok(());
    }
    let devices = current_participant_active_devices(transaction, conversation_id).await?;
    let recipients: Vec<EntryRecipient> = devices
        .into_iter()
        .map(|(user_did, device_id)| EntryRecipient {
            user_did,
            device_id,
            entitlement_kind: EntryEntitlementKind::Control,
        })
        .collect();
    delivery::insert_entry_recipients(transaction, conversation_id, seq, &recipients).await?;
    Ok(())
}

/// Shared replay verifier for the 5 signed invite-link/join-request endpoints.
async fn execute_replay_invite_link_op(
    transaction: &mut Transaction<'_, Postgres>,
    authority: crate::chat_protocol::repository::auth::SignedOperationReplayAuthority,
    replay: super::prelude::OperationReplayGuard,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    let locked = lock_signed_operation_replay_authority(transaction, authority, replay).await?;
    let proof = build_invite_link_replay_proof(transaction, &locked).await?;
    let completed = release_signed_operation_replay(
        transaction,
        locked,
        SignedOperationReplayPostStateProof::InviteLink(proof),
    )
    .await?;
    Ok(InviteLinkMutationOutcome {
        status: completed.status(),
        response_bytes: completed.response_bytes().to_vec(),
        event_position: completed.event_position(),
        is_replay: true,
        conversation_id: None,
        join_request_events: Vec::new(),
        push_wake: None,
    })
}

async fn build_invite_link_replay_proof(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &LockedSignedOperationReplayAuthority,
) -> Result<InviteLinkReplayPostStateProof, InviteLinkRepositoryError> {
    let authority = locked.authority();
    let mutation = authority.mutation();
    let endpoint_nsid = authority.endpoint().as_str();
    let principal_did = authority.subject().as_str();
    let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
    let accepted_bytes = mutation
        .accepted_wrapper_bytes()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let accepted_request_sha256: [u8; 32] = Sha256::digest(accepted_bytes).into();

    // Load the durable completion record and verify its post-state witness matches
    // the exact endpoint mutation that succeeded.
    type RowTuple1847 = (i32, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
    let row: Option<RowTuple1847> = sqlx::query_as(
        r#"
        SELECT response_status, response_bytes, response_sha256, request_digest, signature
          FROM chat.idempotency_records
         WHERE principal_did = $1
           AND endpoint_nsid = $2
           AND operation_id = $3
         FOR SHARE
        "#,
    )
    .bind(principal_did)
    .bind(endpoint_nsid)
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((status, response_bytes, response_sha256, stored_digest, stored_sig)) = row else {
        return Err(InviteLinkRepositoryError::InvalidCanonicalMaterial);
    };
    if stored_digest.as_slice() != mutation.request_digest()
        || stored_sig.as_slice() != mutation.signature()
        || response_sha256.as_slice() != Sha256::digest(&response_bytes).as_slice()
    {
        return Err(InviteLinkRepositoryError::InvalidCanonicalMaterial);
    }

    // Bind post-state witness per endpoint kind.
    let mut post_digest = Sha256::new();
    post_digest.update(b"CATBIRD-CHAT-INVITE-LINK-REPLAY-POST-STATE\0");
    post_digest.update(operation_id.as_bytes());
    match mutation.kind() {
        SignedMutationKind::InviteLinkCreate
        | SignedMutationKind::InviteLinkRevoke
        | SignedMutationKind::JoinRequestApprove => {
            let exists: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT request_digest FROM chat.transitions WHERE request_digest = $1 FOR SHARE",
            )
            .bind(mutation.request_digest().as_slice())
            .fetch_optional(&mut **transaction)
            .await?;
            let Some(tx_digest) = exists else {
                return Err(InviteLinkRepositoryError::InvalidCanonicalMaterial);
            };
            if tx_digest.as_slice() != mutation.request_digest() {
                return Err(InviteLinkRepositoryError::InvalidCanonicalMaterial);
            }
            post_digest.update(&tx_digest);
        }
        SignedMutationKind::InviteLinkRedemption => {
            // Could be open transition (`transitions`), `approvalRequired` knock
            // (`chat_join_requests`), or `alreadyParticipant` no-op.
            let tx_digest: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT request_digest FROM chat.transitions WHERE request_digest = $1 FOR SHARE",
            )
            .bind(mutation.request_digest().as_slice())
            .fetch_optional(&mut **transaction)
            .await?;
            if let Some(d) = tx_digest {
                post_digest.update(b"transition:");
                post_digest.update(&d);
            } else {
                let jr: Option<Uuid> = sqlx::query_scalar(
                    "SELECT join_request_id FROM chat.chat_join_requests WHERE redemption_digest = $1 FOR SHARE",
                )
                .bind(mutation.request_digest().as_slice())
                .fetch_optional(&mut **transaction)
                .await?;
                if let Some(jr_id) = jr {
                    post_digest.update(b"joinRequest:");
                    post_digest.update(jr_id.as_bytes());
                } else {
                    post_digest.update(b"alreadyParticipant:");
                    post_digest.update(&response_sha256);
                }
            }
        }
        SignedMutationKind::JoinRequestReject | SignedMutationKind::JoinRequestWithdraw => {
            post_digest.update(b"offCoordinate:");
            post_digest.update(&response_sha256);
        }
        _ => return Err(InviteLinkRepositoryError::InvalidCanonicalMaterial),
    }
    let post_state_digest: [u8; 32] = post_digest.finalize().into();
    let expected_response_sha256 = bytes32(&response_sha256)?;
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;

    let mut proof = InviteLinkReplayPostStateProof {
        transaction_id: transaction_id.into_boxed_str(),
        operation_id,
        principal_did: principal_did.to_owned().into_boxed_str(),
        endpoint_nsid: endpoint_nsid.to_owned().into_boxed_str(),
        mutation_kind: mutation.kind(),
        request_digest: *mutation.request_digest(),
        accepted_request_sha256,
        signature: *mutation.signature(),
        post_state_digest,
        expected_response_sha256,
        expected_status: status,
        seal: [0; 32],
    };
    proof.seal = proof.rederive_seal();
    Ok(proof)
}

// ============================================================================
// 1. `createInviteLink`
// ============================================================================

pub(crate) async fn execute_create_invite_link(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    encrypted_preview: Vec<u8>,
    sequencer_did: &str,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    match prepared.into_state() {
        PreparedSignedOperationState::Replay { authority, replay } => {
            execute_replay_invite_link_op(transaction, authority, replay).await
        }
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            execute_first_create_invite_link(
                transaction,
                authority,
                reservation,
                encrypted_preview,
                sequencer_did,
                i13_signer,
            )
            .await
        }
    }
}

async fn execute_first_create_invite_link(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    encrypted_preview: Vec<u8>,
    sequencer_did: &str,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    let i13_signer = i13_signer.ok_or(InviteLinkRepositoryError::ReceiptSignerUnavailable)?;
    let mutation = authority
        .mutation()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let VerifiedMutationProjection::InviteLinkCreate(proj) = mutation.projection() else {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    };
    let transition_id = Uuid::from_bytes(*proj.transition_id().as_bytes());
    let invite_link_id = Uuid::from_bytes(*proj.invite_link_id().as_bytes());
    let conversation_id = match proj.prior().get("conversationId") {
        Some(CanonicalValueRef::Uuid(id)) => Uuid::from_bytes(*id.as_bytes()),
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };
    let invite_public_key =
        validate_invite_public_key(proj.invite_public_key(), proj.invite_key_id().as_str())
            .map_err(|_| InviteLinkRepositoryError::InvalidRequest)?;
    let preview_sha256 = bytes32(proj.preview_sha256())?;
    let preview_nonce =
        validate_encrypted_preview(&encrypted_preview, proj.preview_nonce(), &preview_sha256)
            .map_err(|_| InviteLinkRepositoryError::InvalidPreview)?;
    let mode = proj.mode().to_owned();
    let allowed_dids = proj
        .allowed_dids()
        .map(|d| d.into_iter().map(str::to_owned).collect::<Vec<String>>());
    if let Some(dids) = &allowed_dids {
        validate_allowed_dids(dids).map_err(|_| InviteLinkRepositoryError::InvalidRequest)?;
    }
    let max_uses = proj
        .max_uses()
        .map(|v| i32::try_from(v).map_err(|_| InviteLinkRepositoryError::InvalidRequest))
        .transpose()?;
    let expires_at = proj.expires_at().map(|ts| ts.datetime());
    let replace_invite_link_id = proj
        .replace_invite_link_id()
        .map(|id| Uuid::from_bytes(*id.as_bytes()));
    if replace_invite_link_id == Some(invite_link_id) {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    }

    // Lock actor + conversation participants + any pending requesters on replaced link.
    let mut extra_principals: Vec<String> = Vec::new();
    if let Some(replace_id) = replace_invite_link_id {
        let pending_dids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT requester_did FROM chat.chat_join_requests \
             WHERE invite_link_id = $1 AND status = 'pending'",
        )
        .bind(replace_id)
        .fetch_all(&mut **transaction)
        .await?;
        extra_principals.extend(pending_dids);
    }
    let actor_device_id = Uuid::from_bytes(*authority.device_id().as_bytes());
    let base_scope = CanonicalLockScope::new(
        vec![authority.subject().as_str().to_owned()],
        vec![CanonicalDeviceIdentity::new(
            authority.subject().as_str(),
            actor_device_id,
        )],
    )?;
    let scope = discover_conversation_event_lock_scope(
        transaction,
        conversation_id,
        &base_scope,
        &extra_principals,
        false,
    )
    .await?;
    let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
    let prelude = prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
        .await?
        .verify_invite_link_operation(
            "blue.catbird.chat.createInviteLink",
            SignedMutationKind::InviteLinkCreate,
            operation_id,
            mutation,
        )?;
    let scope_authority = prelude.scope_authority();
    let now = scope_authority.trusted_instant();
    if let Some(exp) = expires_at {
        if exp <= now {
            return Err(InviteLinkRepositoryError::InvalidRequest);
        }
    }
    let verified = decode_and_verify_signed_mutation(
        mutation
            .accepted_wrapper_bytes()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
        scope_authority
            .actor_signing_public_key()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
    )?;

    let head = lock_active_group_head(transaction, conversation_id).await?;
    let actor_role = require_invite_link_manager(
        transaction,
        conversation_id,
        &head.kind,
        authority.subject().as_str(),
    )
    .await?;
    let max_allowed_uses = if head.kind == "channel" { 2000 } else { 100 };
    if let Some(m) = max_uses {
        if !(1..=max_allowed_uses).contains(&m) {
            return Err(InviteLinkRepositoryError::InvalidRequest);
        }
    }
    let (next_coordinate, next_sv_i64, allocated_seq) =
        validate_prior_and_next_coordinates(&head, &proj.prior(), &proj.next())?;

    // Opportunistically expire overdue links in this conversation before counting active links.
    let mut jr_notifications =
        expire_due_links_in_conversation(transaction, conversation_id, sequencer_did, now).await?;

    if let Some(replace_id) = replace_invite_link_id {
        let replace_status: Option<String> = sqlx::query_scalar(
            r#"
            SELECT status
              FROM chat.chat_invite_links
             WHERE invite_link_id = $1
               AND conversation_id = $2
             FOR UPDATE
            "#,
        )
        .bind(replace_id)
        .bind(conversation_id)
        .fetch_optional(&mut **transaction)
        .await?;
        if replace_status.as_deref() != Some("active") {
            return Err(InviteLinkRepositoryError::InviteLinkNotFound);
        }
    }

    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.chat_invite_links WHERE conversation_id = $1 AND status = 'active'",
    )
    .bind(conversation_id)
    .fetch_one(&mut **transaction)
    .await?;
    let effective_after = if replace_invite_link_id.is_some() {
        active_count
    } else {
        active_count + 1
    };
    if effective_after > MAX_ACTIVE_INVITE_LINKS_PER_CONVERSATION {
        return Err(InviteLinkRepositoryError::InviteLinkLimitReached);
    }

    let entry_id_canon = canonical_uuid(transition_id)?;
    let convo_id_canon = canonical_uuid(conversation_id)?;
    let receipt_input = I13ControlReceiptInput::from_fields(
        convo_id_canon.as_str(),
        entry_id_canon.as_str(),
        allocated_seq,
        authority.trusted_instant().as_str(),
        verified.actor_did().as_str(),
        verified.actor_device_id().as_str(),
        *verified.request_digest(),
    )
    .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let receipt_json = i13_signer
        .sign_control_receipt(&receipt_input, &next_coordinate)
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;

    let server_fields = CanonicalControlServerFields::empty(ControlEntryKind::InviteLinkCreated)?;
    let extra_wire_json = serde_json::to_vec(&json!({ "sequencerReceipt": receipt_json }))
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let extra_wire = CanonicalControlExtraWireFields::decode(
        ControlEntryKind::InviteLinkCreated,
        &extra_wire_json,
    )?;
    let entry = build_verified_control_entry_with_wire_fields(
        verified,
        authority.endpoint(),
        entry_id_canon,
        convo_id_canon,
        allocated_seq,
        authority.trusted_instant(),
        server_fields,
        extra_wire,
    )?;
    let products = CanonicalControlEntryProducts::mint(&entry)?;
    let server_fields_bytes = entry.server_fields_dag_cbor()?;

    persist_coordinate_only_control_entry(
        transaction,
        &head,
        &next_coordinate,
        next_sv_i64,
        allocated_seq,
        transition_id,
        TransitionKind::InviteLinkCreated,
        GenerationStateKind::InviteLinkCreated,
        actor_role,
        entry.mutation(),
        ControlEntryKind::InviteLinkCreated,
        &server_fields_bytes,
        entry.outer_control_fingerprint(),
        &products,
        &receipt_json,
        now,
    )
    .await?;

    let seq_i64 = safe_i64(allocated_seq)?;
    if let Some(replace_id) = replace_invite_link_id {
        sqlx::query(
            r#"
            UPDATE chat.chat_invite_links
               SET status = 'revoked',
                   encrypted_preview = NULL,
                   preview_nonce = NULL,
                   revoked_at = $2,
                   revoked_by_did = $3,
                   revoked_seq = $4,
                   replaced_by_invite_link_id = $5,
                   terminal_at = $2
             WHERE invite_link_id = $1
               AND status = 'active'
            "#,
        )
        .bind(replace_id)
        .bind(now)
        .bind(authority.subject().as_str())
        .bind(seq_i64)
        .bind(invite_link_id)
        .execute(&mut **transaction)
        .await?;
        let cancelled = cancel_pending_join_requests_for_link(
            transaction,
            conversation_id,
            replace_id,
            sequencer_did,
            Some(authority.subject().as_str()),
            now,
        )
        .await?;
        jr_notifications.extend(cancelled);
    }

    sqlx::query(
        r#"
        INSERT INTO chat.chat_invite_links(
            invite_link_id, conversation_id, generation, created_seq,
            created_transition_id, created_entry_id, created_by_did, created_by_device_id,
            invite_public_key, invite_key_id, mode, allowed_dids, max_uses, use_count,
            expires_at, status, preview_sha256, encrypted_preview, preview_nonce, created_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 0,
            $14, 'active', $15, $16, $17, $18
        )
        "#,
    )
    .bind(invite_link_id)
    .bind(conversation_id)
    .bind(head.current_generation)
    .bind(seq_i64)
    .bind(transition_id)
    .bind(transition_id)
    .bind(authority.subject().as_str())
    .bind(actor_device_id)
    .bind(invite_public_key.as_slice())
    .bind(proj.invite_key_id().as_str())
    .bind(&mode)
    .bind(&allowed_dids)
    .bind(max_uses)
    .bind(expires_at)
    .bind(preview_sha256.as_slice())
    .bind(&encrypted_preview)
    .bind(preview_nonce.as_slice())
    .bind(now)
    .execute(&mut **transaction)
    .await?;

    insert_control_entry_recipients_for_participants(transaction, conversation_id, allocated_seq)
        .await?;
    supersede_prior_coordinate_work_preserving_join_add(
        transaction,
        conversation_id,
        head.current_generation,
        head.current_state_version,
        transition_id,
        entry.mutation().request_digest(),
        now,
    )
    .await?;
    let event_position = emit_conversation_changed(transaction, conversation_id, now).await?;

    let link_row = InviteLinkRow {
        invite_link_id,
        conversation_id,
        generation: head.current_generation,
        created_seq: seq_i64,
        created_transition_id: transition_id,
        created_entry_id: transition_id,
        created_by_did: authority.subject().as_str().to_owned(),
        created_by_device_id: actor_device_id,
        invite_public_key: invite_public_key.to_vec(),
        invite_key_id: proj.invite_key_id().as_str().to_owned(),
        mode,
        allowed_dids,
        max_uses,
        use_count: 0,
        expires_at,
        status: "active".to_owned(),
        preview_sha256: preview_sha256.to_vec(),
        created_at: now,
        revoked_at: None,
        revoked_by_did: None,
        revoked_seq: None,
        replaced_by_invite_link_id: None,
    };
    let entry_value: Value = serde_json::from_slice(products.canonical_response_json())
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let response_value = json!({
        "coordinates": canonical_active_coordinate_json(&next_coordinate)
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
        "entry": entry_value,
        "inviteLink": invite_link_view_json(&link_row, None),
    });
    let response_bytes =
        finalize_canonical_output("blue.catbird.chat.createInviteLink", &response_value)?;

    let (scope_auth, completion) = prelude.into_execution_parts();
    complete_operation(
        transaction,
        &authority,
        scope_auth,
        completion,
        STATUS_OK,
        &response_bytes,
        event_position,
    )
    .await?;

    Ok(InviteLinkMutationOutcome {
        status: STATUS_OK,
        response_bytes,
        event_position,
        is_replay: false,
        conversation_id: Some(conversation_id),
        join_request_events: jr_notifications,
        push_wake: None,
    })
}

// ============================================================================
// 2. `revokeInviteLink`
// ============================================================================

pub(crate) async fn execute_revoke_invite_link(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    sequencer_did: &str,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    match prepared.into_state() {
        PreparedSignedOperationState::Replay { authority, replay } => {
            execute_replay_invite_link_op(transaction, authority, replay).await
        }
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            execute_first_revoke_invite_link(
                transaction,
                authority,
                reservation,
                sequencer_did,
                i13_signer,
            )
            .await
        }
    }
}

async fn execute_first_revoke_invite_link(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    sequencer_did: &str,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    let i13_signer = i13_signer.ok_or(InviteLinkRepositoryError::ReceiptSignerUnavailable)?;
    let mutation = authority
        .mutation()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let VerifiedMutationProjection::InviteLinkRevoke(proj) = mutation.projection() else {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    };
    let transition_id = Uuid::from_bytes(*proj.transition_id().as_bytes());
    let invite_link_id = Uuid::from_bytes(*proj.invite_link_id().as_bytes());
    let conversation_id = match proj.prior().get("conversationId") {
        Some(CanonicalValueRef::Uuid(id)) => Uuid::from_bytes(*id.as_bytes()),
        _ => return Err(InviteLinkRepositoryError::InvalidRequest),
    };

    let pending_dids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT requester_did FROM chat.chat_join_requests \
         WHERE invite_link_id = $1 AND status = 'pending'",
    )
    .bind(invite_link_id)
    .fetch_all(&mut **transaction)
    .await?;
    let actor_device_id = Uuid::from_bytes(*authority.device_id().as_bytes());
    let base_scope = CanonicalLockScope::new(
        vec![authority.subject().as_str().to_owned()],
        vec![CanonicalDeviceIdentity::new(
            authority.subject().as_str(),
            actor_device_id,
        )],
    )?;
    let scope = discover_conversation_event_lock_scope(
        transaction,
        conversation_id,
        &base_scope,
        &pending_dids,
        false,
    )
    .await?;
    let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
    let prelude = prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
        .await?
        .verify_invite_link_operation(
            "blue.catbird.chat.revokeInviteLink",
            SignedMutationKind::InviteLinkRevoke,
            operation_id,
            mutation,
        )?;
    let scope_authority = prelude.scope_authority();
    let now = scope_authority.trusted_instant();
    let verified = decode_and_verify_signed_mutation(
        mutation
            .accepted_wrapper_bytes()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
        scope_authority
            .actor_signing_public_key()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
    )?;

    let head = lock_active_group_head(transaction, conversation_id).await?;
    let actor_role = require_invite_link_manager(
        transaction,
        conversation_id,
        &head.kind,
        authority.subject().as_str(),
    )
    .await?;
    let (next_coordinate, next_sv_i64, allocated_seq) =
        validate_prior_and_next_coordinates(&head, &proj.prior(), &proj.next())?;

    let link_status: Option<String> = sqlx::query_scalar(
        r#"
        SELECT status
          FROM chat.chat_invite_links
         WHERE invite_link_id = $1
           AND conversation_id = $2
         FOR UPDATE
        "#,
    )
    .bind(invite_link_id)
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    match link_status.as_deref() {
        None => return Err(InviteLinkRepositoryError::InviteLinkNotFound),
        Some("active") => {}
        Some(_) => return Err(InviteLinkRepositoryError::InviteLinkAlreadyRevoked),
    }

    let entry_id_canon = canonical_uuid(transition_id)?;
    let convo_id_canon = canonical_uuid(conversation_id)?;
    let receipt_input = I13ControlReceiptInput::from_fields(
        convo_id_canon.as_str(),
        entry_id_canon.as_str(),
        allocated_seq,
        authority.trusted_instant().as_str(),
        verified.actor_did().as_str(),
        verified.actor_device_id().as_str(),
        *verified.request_digest(),
    )
    .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let receipt_json = i13_signer
        .sign_control_receipt(&receipt_input, &next_coordinate)
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;

    let server_fields = CanonicalControlServerFields::empty(ControlEntryKind::InviteLinkRevoked)?;
    let extra_wire_json = serde_json::to_vec(&json!({ "sequencerReceipt": receipt_json }))
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let extra_wire = CanonicalControlExtraWireFields::decode(
        ControlEntryKind::InviteLinkRevoked,
        &extra_wire_json,
    )?;
    let entry = build_verified_control_entry_with_wire_fields(
        verified,
        authority.endpoint(),
        entry_id_canon,
        convo_id_canon,
        allocated_seq,
        authority.trusted_instant(),
        server_fields,
        extra_wire,
    )?;
    let products = CanonicalControlEntryProducts::mint(&entry)?;
    let server_fields_bytes = entry.server_fields_dag_cbor()?;

    persist_coordinate_only_control_entry(
        transaction,
        &head,
        &next_coordinate,
        next_sv_i64,
        allocated_seq,
        transition_id,
        TransitionKind::InviteLinkRevoked,
        GenerationStateKind::InviteLinkRevoked,
        actor_role,
        entry.mutation(),
        ControlEntryKind::InviteLinkRevoked,
        &server_fields_bytes,
        entry.outer_control_fingerprint(),
        &products,
        &receipt_json,
        now,
    )
    .await?;

    let seq_i64 = safe_i64(allocated_seq)?;
    // O7 / I14 atomic purge of encrypted_preview and preview_nonce on revoke.
    sqlx::query(
        r#"
        UPDATE chat.chat_invite_links
           SET status = 'revoked',
               encrypted_preview = NULL,
               preview_nonce = NULL,
               revoked_at = $2,
               revoked_by_did = $3,
               revoked_seq = $4,
               terminal_at = $2
         WHERE invite_link_id = $1
           AND status = 'active'
        "#,
    )
    .bind(invite_link_id)
    .bind(now)
    .bind(authority.subject().as_str())
    .bind(seq_i64)
    .execute(&mut **transaction)
    .await?;

    let jr_notifications = cancel_pending_join_requests_for_link(
        transaction,
        conversation_id,
        invite_link_id,
        sequencer_did,
        Some(authority.subject().as_str()),
        now,
    )
    .await?;

    insert_control_entry_recipients_for_participants(transaction, conversation_id, allocated_seq)
        .await?;
    supersede_prior_coordinate_work_preserving_join_add(
        transaction,
        conversation_id,
        head.current_generation,
        head.current_state_version,
        transition_id,
        entry.mutation().request_digest(),
        now,
    )
    .await?;
    let event_position = emit_conversation_changed(transaction, conversation_id, now).await?;

    let entry_value: Value = serde_json::from_slice(products.canonical_response_json())
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let response_value = json!({
        "coordinates": canonical_active_coordinate_json(&next_coordinate)
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
        "entry": entry_value,
    });
    let response_bytes =
        finalize_canonical_output("blue.catbird.chat.revokeInviteLink", &response_value)?;

    let (scope_auth, completion) = prelude.into_execution_parts();
    complete_operation(
        transaction,
        &authority,
        scope_auth,
        completion,
        STATUS_OK,
        &response_bytes,
        event_position,
    )
    .await?;

    Ok(InviteLinkMutationOutcome {
        status: STATUS_OK,
        response_bytes,
        event_position,
        is_replay: false,
        conversation_id: Some(conversation_id),
        join_request_events: jr_notifications,
        push_wake: None,
    })
}

// ============================================================================
// 3. `getInviteLinkPreview` (public unauthenticated — zero DIDs/conversationId)
// ============================================================================

#[derive(FromRow)]
struct PublicPreviewRow {
    conversation_id: Uuid,
    conversation_lifecycle: String,
    mode: String,
    allowed_dids: Option<Vec<String>>,
    max_uses: Option<i32>,
    use_count: i32,
    expires_at: Option<DateTime<Utc>>,
    status: String,
    encrypted_preview: Option<Vec<u8>>,
    preview_nonce: Option<Vec<u8>>,
}

pub(crate) async fn query_invite_link_preview(
    pool: &PgPool,
    invite_link_id: Uuid,
    sequencer_did: &str,
    now: DateTime<Utc>,
) -> Result<(Vec<u8>, Vec<JoinRequestEventNotification>), InviteLinkRepositoryError> {
    let row: Option<PublicPreviewRow> = sqlx::query_as(
        r#"
        SELECT l.conversation_id,
               c.lifecycle AS conversation_lifecycle,
               l.mode,
               l.allowed_dids,
               l.max_uses,
               l.use_count,
               l.expires_at,
               l.status,
               l.encrypted_preview,
               l.preview_nonce
          FROM chat.chat_invite_links l
          JOIN chat.conversations c
            ON c.conversation_id = l.conversation_id
         WHERE l.invite_link_id = $1
        "#,
    )
    .bind(invite_link_id)
    .fetch_optional(pool)
    .await?;

    let id_str = invite_link_id.hyphenated().to_string();
    let mut expiry_events = Vec::new();
    let value = match row {
        None => json!({
            "inviteLinkId": id_str,
            "active": false,
            "inactiveReason": "unavailable",
        }),
        Some(row) if row.conversation_lifecycle != "active" => json!({
            "inviteLinkId": id_str,
            "active": false,
            "inactiveReason": "unavailable",
        }),
        Some(row) if row.status == "active" => {
            if row.expires_at.is_some_and(|exp| exp <= now) {
                expiry_events = expire_due_invite_link(pool, invite_link_id, sequencer_did, now)
                    .await?
                    .unwrap_or_default();
                json!({
                    "inviteLinkId": id_str,
                    "active": false,
                    "inactiveReason": "expired",
                })
            } else if row.max_uses.is_some_and(|m| row.use_count >= m) {
                json!({
                    "inviteLinkId": id_str,
                    "active": false,
                    "inactiveReason": "exhausted",
                })
            } else {
                let (Some(preview), Some(nonce)) = (row.encrypted_preview, row.preview_nonce)
                else {
                    return Err(InviteLinkRepositoryError::InvalidCanonicalMaterial);
                };
                let member_count: i64 = sqlx::query_scalar(
                    r#"
                    SELECT COUNT(*)
                      FROM chat.participants
                     WHERE conversation_id = $1
                       AND current_membership
                       AND status = 'active'
                    "#,
                )
                .bind(row.conversation_id)
                .fetch_one(pool)
                .await?;
                let mut map = Map::new();
                map.insert("inviteLinkId".into(), json!(id_str));
                map.insert("active".into(), json!(true));
                map.insert("mode".into(), json!(row.mode));
                map.insert(
                    "encryptedPreview".into(),
                    json!({ "$bytes": STANDARD.encode(&preview) }),
                );
                map.insert(
                    "previewNonce".into(),
                    json!({ "$bytes": STANDARD.encode(&nonce) }),
                );
                let convo_kind: String = sqlx::query_scalar(
                    "SELECT kind FROM chat.conversations WHERE conversation_id = $1",
                )
                .bind(row.conversation_id)
                .fetch_one(pool)
                .await?;
                map.insert(
                    "memberCount".into(),
                    json!(member_count.clamp(1, max_participants_for_kind(&convo_kind))),
                );
                if let Some(exp) = row.expires_at {
                    map.insert("expiresAt".into(), json!(format_canonical_ts(exp)));
                }
                map.insert(
                    "restrictedByAllowlist".into(),
                    json!(row.allowed_dids.is_some()),
                );
                Value::Object(map)
            }
        }
        Some(row) => {
            let reason = match row.status.as_str() {
                "revoked" => "revoked",
                "expired" => "expired",
                "exhausted" => "exhausted",
                _ => "unavailable",
            };
            json!({
                "inviteLinkId": id_str,
                "active": false,
                "inactiveReason": reason,
            })
        }
    };
    let bytes = finalize_canonical_output("blue.catbird.chat.getInviteLinkPreview", &value)?;
    Ok((bytes, expiry_events))
}

// ============================================================================
// 4. `listInviteLinks`
// ============================================================================

pub(crate) async fn query_list_invite_links(
    pool: &PgPool,
    conversation_id: Uuid,
    actor_did: &str,
    include_revoked: bool,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, InviteLinkRepositoryError> {
    let mut tx = pool.begin().await?;
    let convo: Option<(String, String)> =
        sqlx::query_as("SELECT kind, lifecycle FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((kind, lifecycle)) = convo else {
        return Err(InviteLinkRepositoryError::ConversationNotFound);
    };
    if lifecycle != "active" {
        return Err(InviteLinkRepositoryError::ConversationNotFound);
    }
    if !matches!(kind.as_str(), "group" | "channel") {
        return Err(InviteLinkRepositoryError::DirectParticipantMutationForbidden);
    }
    require_invite_link_manager(&mut tx, conversation_id, &kind, actor_did).await?;

    let rows: Vec<InviteLinkRow> = sqlx::query_as(
        r#"
        SELECT invite_link_id, conversation_id, generation, created_seq,
               created_transition_id, created_entry_id, created_by_did, created_by_device_id,
               invite_public_key, invite_key_id, mode, allowed_dids, max_uses, use_count,
               expires_at, status, preview_sha256, created_at,
               revoked_at, revoked_by_did, revoked_seq, replaced_by_invite_link_id
          FROM chat.chat_invite_links
         WHERE conversation_id = $1
           AND status <> 'closed'
         ORDER BY created_at DESC
         LIMIT 100
        "#,
    )
    .bind(conversation_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.rollback().await?;

    let mut links = Vec::new();
    for row in rows {
        let effectively_expired =
            row.status == "active" && row.expires_at.is_some_and(|exp| exp <= now);
        let effective_status = if effectively_expired {
            "expired"
        } else {
            row.status.as_str()
        };
        if !include_revoked && effective_status != "active" {
            continue;
        }
        links.push(invite_link_view_json(&row, Some(effective_status)));
    }
    finalize_canonical_output(
        "blue.catbird.chat.listInviteLinks",
        &json!({ "links": links }),
    )
}

// ============================================================================
// 5. `redeemInviteLink`
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_redeem_invite_link<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    inline_key_package: Option<InlineKeyPackageInput>,
    sequencer_did: &str,
    requester_home_ds_did: Option<&str>,
    min_block_projection_revision: i64,
    relationship_authority: &RelationshipAuthority<T>,
    i13_signer: Option<&I13ReceiptSigner>,
    od1c_enforced: bool,
    approval_required_hint: bool,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    match prepared.into_state() {
        PreparedSignedOperationState::Replay { authority, replay } => {
            execute_replay_invite_link_op(transaction, authority, replay).await
        }
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            execute_first_redeem_invite_link(
                transaction,
                authority,
                reservation,
                inline_key_package,
                sequencer_did,
                requester_home_ds_did,
                min_block_projection_revision,
                relationship_authority,
                i13_signer,
                od1c_enforced,
                approval_required_hint,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_first_redeem_invite_link<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    inline_key_package: Option<InlineKeyPackageInput>,
    sequencer_did: &str,
    requester_home_ds_did: Option<&str>,
    min_block_projection_revision: i64,
    relationship_authority: &RelationshipAuthority<T>,
    i13_signer: Option<&I13ReceiptSigner>,
    od1c_enforced: bool,
    approval_required_hint: bool,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    let mutation = authority
        .mutation()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let VerifiedMutationProjection::InviteLinkRedemption(proj) = mutation.projection() else {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    };
    let transition_id = Uuid::from_bytes(*proj.transition_id().as_bytes());
    let conversation_id = Uuid::from_bytes(*proj.conversation_id().as_bytes());
    let invite_link_id = proj
        .invite_link_id()
        .map(|id| Uuid::from_bytes(*id.as_bytes()));
    let recovery_request_id = Uuid::from_bytes(*proj.recovery_request_id().as_bytes());
    let signed_kp_ref = bytes32(proj.key_package_ref())?;
    let link_proof_sig: Option<[u8; 64]> = match (invite_link_id, proj.link_proof_signature()) {
        (Some(_), Some(raw)) => Some(
            raw.try_into()
                .map_err(|_| InviteLinkRepositoryError::InvalidLinkProof)?,
        ),
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(InviteLinkRepositoryError::InvalidLinkProof);
        }
    };
    if proj.sequencer_did().as_str() != sequencer_did {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    }

    let actor_did = authority.subject().as_str().to_owned();
    let actor_device_id = Uuid::from_bytes(*authority.device_id().as_bytes());
    let base_scope = CanonicalLockScope::new(
        vec![actor_did.clone()],
        vec![CanonicalDeviceIdentity::new(&actor_did, actor_device_id)],
    )?;
    let scope = discover_conversation_event_lock_scope(
        transaction,
        conversation_id,
        &base_scope,
        &[],
        false,
    )
    .await?;
    let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
    let prelude = prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
        .await?
        .verify_invite_link_operation(
            "blue.catbird.chat.redeemInviteLink",
            SignedMutationKind::InviteLinkRedemption,
            operation_id,
            mutation,
        )?;
    let scope_authority = prelude.scope_authority();
    let now = scope_authority.trusted_instant();
    let actor_signing_public_key = scope_authority
        .actor_signing_public_key()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let verified = decode_and_verify_signed_mutation(
        mutation
            .accepted_wrapper_bytes()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
        actor_signing_public_key,
    )?;

    let head = lock_active_group_head(transaction, conversation_id).await?;
    let (link_opt, linkless_approval_required) = match invite_link_id {
        Some(link_id) => {
            let link: Option<InviteLinkRow> = sqlx::query_as(
                r#"
                SELECT invite_link_id, conversation_id, generation, created_seq,
                       created_transition_id, created_entry_id, created_by_did, created_by_device_id,
                       invite_public_key, invite_key_id, mode, allowed_dids, max_uses, use_count,
                       expires_at, status, preview_sha256, created_at,
                       revoked_at, revoked_by_did, revoked_seq, replaced_by_invite_link_id
                  FROM chat.chat_invite_links
                 WHERE invite_link_id = $1
                   AND conversation_id = $2
                 FOR UPDATE
                "#,
            )
            .bind(link_id)
            .bind(conversation_id)
            .fetch_optional(&mut **transaction)
            .await?;
            let link = link.ok_or(InviteLinkRepositoryError::InviteLinkNotFound)?;

            match link.status.as_str() {
                "active" => {
                    if link.expires_at.is_some_and(|exp| exp <= now) {
                        return Err(InviteLinkRepositoryError::InviteLinkExpired);
                    }
                    if link.max_uses.is_some_and(|m| link.use_count >= m) {
                        return Err(InviteLinkRepositoryError::InviteLinkExhausted);
                    }
                }
                "revoked" | "supersededByReset" | "closed" => {
                    return Err(InviteLinkRepositoryError::InviteLinkRevoked);
                }
                "expired" => return Err(InviteLinkRepositoryError::InviteLinkExpired),
                "exhausted" => return Err(InviteLinkRepositoryError::InviteLinkExhausted),
                _ => return Err(InviteLinkRepositoryError::InviteLinkNotFound),
            }

            // Verify `sk_inv` proof of possession under stored `pk_inv`.
            let pk_inv = bytes32(&link.invite_public_key)?;
            let sig = link_proof_sig.ok_or(InviteLinkRepositoryError::InvalidLinkProof)?;
            verify_link_proof(
                &pk_inv,
                &LinkProofInput {
                    actor_device_id,
                    actor_did: actor_did.clone(),
                    conversation_id,
                    invite_link_id: link_id,
                    key_package_ref: signed_kp_ref,
                    recovery_request_id,
                    sequencer_did: sequencer_did.to_owned(),
                    transition_id,
                },
                &sig,
            )
            .map_err(|_| InviteLinkRepositoryError::InvalidLinkProof)?;

            // Allowlist check.
            if let Some(allowed) = &link.allowed_dids {
                if !allowed.iter().any(|d| d == &actor_did) {
                    return Err(InviteLinkRepositoryError::NotAllowedByInviteLink);
                }
            }

            // Kicked-member guard: admin removals ONLY (`t.kind = 'policy'`).
            check_kicked_member_guard(transaction, conversation_id, &actor_did, link.created_seq)
                .await?;
            (Some(link), false)
        }
        None => {
            // Linkless OD-1C channel admission / `approvalRequired` knock: strictly
            // refused unless OD-1C workspace enforcement is active and this channel
            // has a registered `chat.channel_workspace_bindings` row.
            if !od1c_enforced || head.kind != "channel" {
                return Err(InviteLinkRepositoryError::InvalidRequest);
            }
            let binding = super::workspace_binding::load_channel_workspace_binding(
                &mut **transaction,
                conversation_id,
            )
            .await?
            .ok_or(InviteLinkRepositoryError::InvalidRequest)?;
            check_linkless_kicked_member_guard(transaction, conversation_id, &actor_did).await?;
            let requires_approval = if !binding.is_default_channel_space() || approval_required_hint
            {
                true
            } else {
                let active_modes: Vec<String> = sqlx::query_scalar(
                    "SELECT DISTINCT mode FROM chat.chat_invite_links \
                      WHERE conversation_id = $1 AND status = 'active'",
                )
                .bind(conversation_id)
                .fetch_all(&mut **transaction)
                .await?;
                active_modes.iter().any(|m| m == "approvalRequired")
                    && !active_modes.iter().any(|m| m == "open")
            };
            (None, requires_approval)
        }
    };

    // Check current participation.
    let existing_participant: Option<(Uuid, String)> = sqlx::query_as(
        r#"
        SELECT participant_period_id, status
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

    if let Some((_, ref status)) = existing_participant {
        if status == "active" {
            // Idempotent no-op: no use_count++, no stateVersion++, no KP consumed.
            let response_value = json!({
                "outcome": "alreadyParticipant",
                "conversationId": conversation_id.hyphenated().to_string(),
            });
            let response_bytes =
                finalize_canonical_output("blue.catbird.chat.redeemInviteLink", &response_value)?;
            let (scope_auth, completion) = prelude.into_execution_parts();
            complete_operation(
                transaction,
                &authority,
                scope_auth,
                completion,
                STATUS_OK,
                &response_bytes,
                None,
            )
            .await?;
            return Ok(InviteLinkMutationOutcome {
                status: STATUS_OK,
                response_bytes,
                event_position: None,
                is_replay: false,
                conversation_id: Some(conversation_id),
                join_request_events: Vec::new(),
                push_wake: None,
            });
        }
    }
    let existing_pending_period = existing_participant.map(|(period_id, _)| period_id);

    // Every-pair block check across ALL current participants + joining account
    // (explicitly bypassing `allowIncoming`).
    let mut roster: Vec<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.participants WHERE conversation_id = $1 AND current_membership",
    )
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;
    let current_participant_count = roster.len() as i64;
    if existing_pending_period.is_none()
        && current_participant_count >= max_participants_for_kind(&head.kind)
    {
        return Err(InviteLinkRepositoryError::GroupFull);
    }
    if head.kind != "channel" {
        roster.push(actor_did.clone());
        let mut read_set_hasher = Sha256::new();
        read_set_hasher.update(conversation_id.as_bytes());
        if let Some(link_id) = invite_link_id {
            read_set_hasher.update(link_id.as_bytes());
        }
        read_set_hasher.update(head.current_state_version.to_be_bytes());
        let read_set_digest: [u8; 32] = read_set_hasher.finalize().into();
        let allowed_by_blocks = verify_invite_link_block_policy(
            transaction,
            roster,
            *verified.request_digest(),
            read_set_digest,
            min_block_projection_revision,
            relationship_authority,
        )
        .await
        .map_err(|err| match err {
            RelationshipRepositoryError::Database(db) => InviteLinkRepositoryError::Database(db),
            RelationshipRepositoryError::Blocked => InviteLinkRepositoryError::BlockedRelationship,
            RelationshipRepositoryError::StaleOrMissingProjection => {
                InviteLinkRepositoryError::StaleRelationshipProjection
            }
            RelationshipRepositoryError::Unavailable => {
                InviteLinkRepositoryError::RelationshipPolicyUnavailable
            }
            _ => InviteLinkRepositoryError::RelationshipPolicyUnavailable,
        })?;
        if !allowed_by_blocks {
            return Err(InviteLinkRepositoryError::BlockedRelationship);
        }
    }

    // Validate inline KeyPackage (if provided) and lock the referenced available KeyPackage.
    let actor_auth_generation = safe_i64(verified.auth_generation())?;
    let actor_key_id = verified.key_id().as_str().to_owned();
    let (kp_wrapper_bytes, kp_wrapper_sha256, kp_not_after) = validate_and_lock_redeem_key_package(
        transaction,
        &actor_did,
        actor_device_id,
        &actor_key_id,
        actor_auth_generation,
        actor_signing_public_key,
        &signed_kp_ref,
        inline_key_package,
        now,
    )
    .await?;

    let max_ttl_expiry = now + Duration::seconds(JOIN_ADD_MAX_TTL_SECONDS);
    let recovery_expires_at = max_ttl_expiry.min(kp_not_after);
    if recovery_expires_at <= now {
        return Err(InviteLinkRepositoryError::KeyPackageUnavailable);
    }

    let direct_admit = match &link_opt {
        Some(link) => link.mode == "open" || existing_pending_period.is_some(),
        None => !linkless_approval_required || existing_pending_period.is_some(),
    };
    if direct_admit {
        let i13_signer = i13_signer.ok_or(InviteLinkRepositoryError::ReceiptSignerUnavailable)?;
        let (next_coordinate, next_sv_i64, allocated_seq) = head.next_coordinate_only()?;

        let recovery_bare_json = build_join_add_recovery_view_bare_json(
            recovery_request_id,
            conversation_id,
            &next_coordinate,
            &actor_did,
            actor_device_id,
            &actor_key_id,
            actor_auth_generation,
            &signed_kp_ref,
            &kp_wrapper_bytes,
            &kp_wrapper_sha256,
            now,
            recovery_expires_at,
            invite_link_id,
            None,
        )?;
        let next_bare_json = canonical_active_coordinate_json(&next_coordinate)
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
        let server_fields_raw = serde_json::to_vec(&json!({
            "next": next_bare_json,
            "recovery": recovery_bare_json,
        }))
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
        let server_fields = CanonicalControlServerFields::decode(
            ControlEntryKind::InviteLinkRedemption,
            &server_fields_raw,
        )?;

        let archive_commitment = invite_redeem_archive_commitment_for_coordinate(
            verified.request_digest(),
            &next_coordinate,
        );
        let entry_id_canon = canonical_uuid(transition_id)?;
        let convo_id_canon = canonical_uuid(conversation_id)?;
        let receipt_input = I13ControlReceiptInput::from_fields(
            convo_id_canon.as_str(),
            entry_id_canon.as_str(),
            allocated_seq,
            authority.trusted_instant().as_str(),
            verified.actor_did().as_str(),
            verified.actor_device_id().as_str(),
            *verified.request_digest(),
        )
        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?
        .with_archive_commitment(archive_commitment);
        let receipt_json = i13_signer
            .sign_control_receipt(&receipt_input, &next_coordinate)
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;

        let extra_wire_json = serde_json::to_vec(&json!({ "sequencerReceipt": receipt_json }))
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
        let extra_wire = CanonicalControlExtraWireFields::decode(
            ControlEntryKind::InviteLinkRedemption,
            &extra_wire_json,
        )?;
        let entry = build_verified_control_entry_with_wire_fields(
            verified,
            authority.endpoint(),
            entry_id_canon,
            convo_id_canon,
            allocated_seq,
            authority.trusted_instant(),
            server_fields,
            extra_wire,
        )?;
        let products = CanonicalControlEntryProducts::mint(&entry)?;
        let server_fields_bytes = entry.server_fields_dag_cbor()?;

        persist_coordinate_only_control_entry(
            transaction,
            &head,
            &next_coordinate,
            next_sv_i64,
            allocated_seq,
            transition_id,
            TransitionKind::InviteLinkRedemption,
            GenerationStateKind::InviteLinkRedemption,
            TransitionActorRole::Member,
            entry.mutation(),
            ControlEntryKind::InviteLinkRedemption,
            &server_fields_bytes,
            entry.outer_control_fingerprint(),
            &products,
            &receipt_json,
            now,
        )
        .await?;

        // Update link use_count (and atomic O7 purge if max_uses exhausted).
        if let Some(link) = &link_opt {
            let new_use_count = link.use_count + 1;
            let exhausted = link.max_uses.is_some_and(|m| new_use_count >= m);
            if exhausted {
                sqlx::query(
                    r#"
                    UPDATE chat.chat_invite_links
                       SET use_count = $2,
                           status = 'exhausted',
                           encrypted_preview = NULL,
                           preview_nonce = NULL,
                           terminal_at = $3
                     WHERE invite_link_id = $1
                       AND status = 'active'
                    "#,
                )
                .bind(link.invite_link_id)
                .bind(new_use_count)
                .bind(now)
                .execute(&mut **transaction)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE chat.chat_invite_links SET use_count = $2 WHERE invite_link_id = $1 AND status = 'active'",
                )
                .bind(link.invite_link_id)
                .bind(new_use_count)
                .execute(&mut **transaction)
                .await?;
            }
        }

        // Admit participant (or promote existing pending participant).
        if let Some(pending_period_id) = existing_pending_period {
            transition::cas_participant_pending_to_active(
                transaction,
                &ParticipantAcceptanceCas {
                    participant_period_id: pending_period_id,
                    conversation_id,
                    user_did: actor_did.clone(),
                    acceptance: ParticipantAcceptance {
                        acceptance_transition_id: transition_id,
                        acceptance_entry_id: transition_id,
                        accepted_at: now,
                    },
                },
            )
            .await?;
        } else {
            let (created_by_did, created_by_device_id, invitation) = match &link_opt {
                Some(link) => (
                    link.created_by_did.clone(),
                    link.created_by_device_id,
                    ParticipantInvitation {
                        invitation_transition_id: link.created_transition_id,
                        invitation_entry_id: link.created_entry_id,
                        invited_at: link.created_at,
                    },
                ),
                None => (
                    actor_did.clone(),
                    actor_device_id,
                    ParticipantInvitation {
                        invitation_transition_id: transition_id,
                        invitation_entry_id: transition_id,
                        invited_at: now,
                    },
                ),
            };
            transition::insert_participant_period(
                transaction,
                &NewParticipantPeriod {
                    participant_period_id: Uuid::new_v4(),
                    conversation_id,
                    user_did: actor_did.clone(),
                    status: ParticipantStatus::Active,
                    role: ParticipantRole::Member,
                    role_transition_id: transition_id,
                    role_changed_at: now,
                    created_by_did,
                    created_by_device_id,
                    invitation: Some(invitation),
                    acceptance: Some(ParticipantAcceptance {
                        acceptance_transition_id: transition_id,
                        acceptance_entry_id: transition_id,
                        accepted_at: now,
                    }),
                    created_at: now,
                    ds_did: requester_home_ds_did.map(str::to_owned),
                },
            )
            .await?;
        }

        // Reserve KP + insert generation-scoped `joinAdd` recovery & reservation.
        let kp_reserved = sqlx::query(
            "UPDATE chat.key_packages SET status = 'reserved' WHERE key_package_ref = $1 AND status = 'available'",
        )
        .bind(signed_kp_ref.as_slice())
        .execute(&mut **transaction)
        .await?;
        if kp_reserved.rows_affected() != 1 {
            return Err(InviteLinkRepositoryError::KeyPackageUnavailable);
        }
        transition::insert_reservation(
            transaction,
            &NewReservation {
                recovery_request_id,
                key_package_ref: signed_kp_ref.to_vec(),
                conversation_id,
                generation: head.current_generation,
                requester_did: actor_did.clone(),
                requester_device_id: actor_device_id,
                requester_key_id: actor_key_id.to_owned(),
                requester_auth_generation: actor_auth_generation,
                recipient_did: actor_did.clone(),
                recipient_device_id: actor_device_id,
                bound_state_version: next_sv_i64,
                bound_group_id: next_coordinate.group_id().to_vec(),
                bound_epoch: head.epoch,
                bound_group_context_hash: next_coordinate.group_context_hash().to_vec(),
                bound_confirmation_tag: next_coordinate.confirmation_tag().to_vec(),
                expires_at: recovery_expires_at,
                created_at: now,
            },
        )
        .await?;
        transition::insert_leaf_recovery_request(
            transaction,
            &NewLeafRecoveryRequest {
                recovery_request_id,
                conversation_id,
                generation: head.current_generation,
                requester_did: actor_did.clone(),
                requester_device_id: actor_device_id,
                requester_key_id: actor_key_id.to_owned(),
                requester_auth_generation: actor_auth_generation,
                recovery_kind: LeafRecoveryKind::JoinAdd {
                    invite_link_id,
                    join_request_id: None,
                },
                source: LeafRecoverySource::RedeemInviteLink,
                bound_state_version: next_sv_i64,
                bound_group_id: next_coordinate.group_id().to_vec(),
                bound_epoch: head.epoch,
                bound_group_context_hash: next_coordinate.group_context_hash().to_vec(),
                bound_confirmation_tag: next_coordinate.confirmation_tag().to_vec(),
                reservation_request_id: recovery_request_id,
                signed_request_bytes: entry
                    .mutation()
                    .accepted_wrapper_bytes()
                    .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?
                    .to_vec(),
                signing_transcript_bytes: entry.mutation().transcript_bytes().to_vec(),
                request_digest: entry.mutation().request_digest().to_vec(),
                signature: entry.mutation().signature().to_vec(),
                requested_at: now,
                expires_at: recovery_expires_at,
                admission_proof: None,
            },
        )
        .await?;

        insert_control_entry_recipients_for_participants(
            transaction,
            conversation_id,
            allocated_seq,
        )
        .await?;
        supersede_prior_coordinate_work_preserving_join_add(
            transaction,
            conversation_id,
            head.current_generation,
            head.current_state_version,
            transition_id,
            entry.mutation().request_digest(),
            now,
        )
        .await?;
        let event_position = emit_conversation_changed(transaction, conversation_id, now).await?;

        let entry_value: Value = serde_json::from_slice(products.canonical_response_json())
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
        let recovery_value = entry_value
            .get("recovery")
            .cloned()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
        let response_value = json!({
            "outcome": "joinedAwaitingLeaf",
            "conversationId": conversation_id.hyphenated().to_string(),
            "coordinates": canonical_active_coordinate_json(&next_coordinate)
                .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
            "entry": entry_value,
            "recovery": recovery_value,
        });
        let response_bytes =
            finalize_canonical_output("blue.catbird.chat.redeemInviteLink", &response_value)?;

        let (scope_auth, completion) = prelude.into_execution_parts();
        complete_operation(
            transaction,
            &authority,
            scope_auth,
            completion,
            STATUS_OK,
            &response_bytes,
            event_position,
        )
        .await?;

        let seq_i64 = safe_i64(allocated_seq)?;
        Ok(InviteLinkMutationOutcome {
            status: STATUS_OK,
            response_bytes,
            event_position,
            is_replay: false,
            conversation_id: Some(conversation_id),
            join_request_events: Vec::new(),
            push_wake: Some(InviteLinkPushWake::GroupJoinFulfillmentNeeded {
                conversation_id,
                generation: head.current_generation,
                seq: seq_i64,
                exclude_did: actor_did,
            }),
        })
    } else {
        // `approvalRequired` non-pending knock: strictly OFF-COORDINATE!
        // ZERO `stateVersion` bump, ZERO `chat.entries`/`chat.transitions` writes.
        let existing_pending: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT join_request_id
              FROM chat.chat_join_requests
             WHERE conversation_id = $1
               AND requester_did = $2
               AND status = 'pending'
             FOR UPDATE
            "#,
        )
        .bind(conversation_id)
        .bind(&actor_did)
        .fetch_optional(&mut **transaction)
        .await?;
        if existing_pending.is_some() {
            return Err(InviteLinkRepositoryError::JoinRequestAlreadyPending);
        }
        let convo_pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM chat.chat_join_requests WHERE conversation_id = $1 AND status = 'pending'",
        )
        .bind(conversation_id)
        .fetch_one(&mut **transaction)
        .await?;
        if convo_pending >= MAX_PENDING_JOIN_REQUESTS_PER_CONVERSATION {
            return Err(InviteLinkRepositoryError::JoinRequestLimitReached);
        }
        let user_pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM chat.chat_join_requests WHERE requester_did = $1 AND status = 'pending'",
        )
        .bind(&actor_did)
        .fetch_one(&mut **transaction)
        .await?;
        if user_pending >= MAX_PENDING_JOIN_REQUESTS_PER_REQUESTER {
            return Err(InviteLinkRepositoryError::JoinRequestLimitReached);
        }

        let kp_reserved = sqlx::query(
            "UPDATE chat.key_packages SET status = 'reserved' WHERE key_package_ref = $1 AND status = 'available'",
        )
        .bind(signed_kp_ref.as_slice())
        .execute(&mut **transaction)
        .await?;
        if kp_reserved.rows_affected() != 1 {
            return Err(InviteLinkRepositoryError::KeyPackageUnavailable);
        }

        let join_request_id = Uuid::new_v4();
        let signed_redemption_bytes = verified
            .accepted_wrapper_bytes()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?
            .to_vec();
        sqlx::query(
            r#"
            INSERT INTO chat.chat_join_requests(
                join_request_id, conversation_id, invite_link_id,
                requester_did, requester_device_id, requester_key_id,
                requester_auth_generation, requester_home_ds_did,
                recovery_request_id, key_package_ref, key_package_reserved,
                redemption_digest, signed_redemption_bytes, signing_transcript_bytes,
                signature, status, requested_at, expires_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, TRUE,
                $11, $12, $13, $14, 'pending', $15, $16
            )
            "#,
        )
        .bind(join_request_id)
        .bind(conversation_id)
        .bind(invite_link_id)
        .bind(&actor_did)
        .bind(actor_device_id)
        .bind(&actor_key_id)
        .bind(actor_auth_generation)
        .bind(requester_home_ds_did)
        .bind(recovery_request_id)
        .bind(signed_kp_ref.as_slice())
        .bind(verified.request_digest().as_slice())
        .bind(&signed_redemption_bytes)
        .bind(verified.transcript_bytes())
        .bind(verified.signature().as_slice())
        .bind(now)
        .bind(recovery_expires_at)
        .execute(&mut **transaction)
        .await?;

        let (admin_devices, admin_dids) =
            active_admin_devices_and_dids(transaction, conversation_id, sequencer_did).await?;
        let join_request_events = remote_admin_join_request_events(
            transaction,
            JoinRequestEventNotification {
                kind: JoinRequestEventKind::Requested,
                conversation_id,
                sequencer_did: sequencer_did.to_owned(),
                invite_link_id,
                join_request_id,
                requester_did: actor_did.clone(),
                recipient_home_ds_did: None,
                admin_recipient_did: None,
                resolved_at: None,
            },
        )
        .await?;
        let event_position = emit_join_request_event_to_devices(
            transaction,
            JoinRequestEventKind::Requested,
            conversation_id,
            sequencer_did,
            invite_link_id,
            join_request_id,
            &actor_did,
            admin_devices,
            now,
        )
        .await?;

        let jr_row = JoinRequestRow {
            join_request_id,
            conversation_id,
            invite_link_id,
            requester_did: actor_did.clone(),
            requester_device_id: actor_device_id,
            requester_key_id: actor_key_id.to_owned(),
            requester_auth_generation: actor_auth_generation,
            requester_home_ds_did: requester_home_ds_did.map(str::to_owned),
            recovery_request_id,
            key_package_ref: signed_kp_ref.to_vec(),
            key_package_reserved: true,
            redemption_digest: verified.request_digest().to_vec(),
            signed_redemption_bytes,
            signing_transcript_bytes: verified.transcript_bytes().to_vec(),
            signature: verified.signature().to_vec(),
            status: "pending".to_owned(),
            requested_at: now,
            expires_at: recovery_expires_at,
            resolved_at: None,
            resolved_by_did: None,
        };
        let response_value = json!({
            "outcome": "joinRequested",
            "conversationId": conversation_id.hyphenated().to_string(),
            "joinRequest": join_request_view_json(&jr_row)?,
        });
        let response_bytes =
            finalize_canonical_output("blue.catbird.chat.redeemInviteLink", &response_value)?;

        let (scope_auth, completion) = prelude.into_execution_parts();
        complete_operation(
            transaction,
            &authority,
            scope_auth,
            completion,
            STATUS_OK,
            &response_bytes,
            event_position,
        )
        .await?;

        let head_seq = (head.next_entry_seq - 1).max(1);
        Ok(InviteLinkMutationOutcome {
            status: STATUS_OK,
            response_bytes,
            event_position,
            is_replay: false,
            conversation_id: Some(conversation_id),
            join_request_events,
            push_wake: Some(InviteLinkPushWake::GroupJoinRequestPending {
                conversation_id,
                generation: head.current_generation,
                seq: head_seq,
                admin_dids,
            }),
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn validate_and_lock_redeem_key_package(
    transaction: &mut Transaction<'_, Postgres>,
    actor_did: &str,
    actor_device_id: Uuid,
    actor_key_id: &str,
    actor_auth_generation: i64,
    actor_signing_public_key: &[u8],
    signed_kp_ref: &[u8; 32],
    inline_key_package: Option<InlineKeyPackageInput>,
    now: DateTime<Utc>,
) -> Result<(Vec<u8>, Vec<u8>, DateTime<Utc>), InviteLinkRepositoryError> {
    if let Some(inline) = inline_key_package {
        if &inline.declared_ref != signed_kp_ref {
            return Err(InviteLinkRepositoryError::InvalidKeyPackage);
        }
        let expected_credential = format!("{actor_did}#{}", actor_device_id.hyphenated());
        let now_secs = u64::try_from(now.timestamp())
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
        let validated = wire::validate_key_package(
            &inline.wrapper_bytes,
            KeyPackageValidationPolicy {
                expected_basic_credential: expected_credential.as_bytes(),
                expected_signature_key: actor_signing_public_key,
                now_unix_seconds: now_secs,
                max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
            },
        )
        .map_err(|_| InviteLinkRepositoryError::InvalidKeyPackage)?;
        if validated.key_package_ref() != signed_kp_ref {
            return Err(InviteLinkRepositoryError::InvalidKeyPackage);
        }
        // Check if already stored in `chat.key_packages`.
        let existing: Option<(String, Uuid, String, i64, String, Vec<u8>)> = sqlx::query_as(
            r#"
            SELECT owner_did, owner_device_id, owner_key_id, owner_auth_generation,
                   status, wrapper_bytes
              FROM chat.key_packages
             WHERE key_package_ref = $1
             FOR UPDATE
            "#,
        )
        .bind(signed_kp_ref.as_slice())
        .fetch_optional(&mut **transaction)
        .await?;
        match existing {
            Some((did, dev, kid, auth_gen, status, existing_bytes)) => {
                if did != actor_did
                    || dev != actor_device_id
                    || kid != actor_key_id
                    || auth_gen != actor_auth_generation
                    || status != "available"
                    || existing_bytes != inline.wrapper_bytes
                {
                    return Err(InviteLinkRepositoryError::InvalidKeyPackage);
                }
            }
            None => {
                let owner = KeyPackageOwner {
                    user_did: actor_did,
                    device_id: actor_device_id,
                    key_id: actor_key_id,
                    auth_generation: actor_auth_generation,
                };
                let pkg = NewKeyPackage {
                    key_package_ref: validated.key_package_ref(),
                    wrapper_bytes: &inline.wrapper_bytes,
                    init_key: validated.init_key(),
                    not_before_unix: validated.not_before(),
                    not_after_unix: validated.not_after(),
                };
                key_packages::publish_key_packages(transaction, &owner, &[pkg], now)
                    .await
                    .map_err(|err| match err {
                        KeyPackageRepositoryError::Database(db) => {
                            InviteLinkRepositoryError::Database(db)
                        }
                        _ => InviteLinkRepositoryError::InvalidKeyPackage,
                    })?;
            }
        }
    }

    type RowTuple3616 = (Vec<u8>, Vec<u8>, DateTime<Utc>, DateTime<Utc>);
    let kp: Option<RowTuple3616> = sqlx::query_as(
        r#"
        SELECT wrapper_bytes, wrapper_sha256, not_before, not_after
          FROM chat.key_packages
         WHERE key_package_ref = $1
           AND owner_did = $2
           AND owner_device_id = $3
           AND owner_key_id = $4
           AND owner_auth_generation = $5
           AND status = 'available'
           AND usage_scope = 'recovery'
         FOR UPDATE
        "#,
    )
    .bind(signed_kp_ref.as_slice())
    .bind(actor_did)
    .bind(actor_device_id)
    .bind(actor_key_id)
    .bind(actor_auth_generation)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((wrapper_bytes, wrapper_sha256, not_before, not_after)) = kp else {
        return Err(InviteLinkRepositoryError::KeyPackageUnavailable);
    };
    if not_before > now || not_after <= now {
        return Err(InviteLinkRepositoryError::KeyPackageUnavailable);
    }
    Ok((wrapper_bytes, wrapper_sha256, not_after))
}

// ============================================================================
// 6. `resolveJoinRequest` (`approve` or `reject`)
// ============================================================================

pub(crate) async fn execute_resolve_join_request<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    sequencer_did: &str,
    min_block_projection_revision: i64,
    relationship_authority: &RelationshipAuthority<T>,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    match prepared.into_state() {
        PreparedSignedOperationState::Replay { authority, replay } => {
            execute_replay_invite_link_op(transaction, authority, replay).await
        }
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            execute_first_resolve_join_request(
                transaction,
                authority,
                reservation,
                sequencer_did,
                min_block_projection_revision,
                relationship_authority,
                i13_signer,
            )
            .await
        }
    }
}

async fn execute_first_resolve_join_request<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    sequencer_did: &str,
    min_block_projection_revision: i64,
    relationship_authority: &RelationshipAuthority<T>,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    let mutation = authority
        .mutation()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;

    match mutation.projection() {
        VerifiedMutationProjection::JoinRequestReject(proj) => {
            let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
            let conversation_id = Uuid::from_bytes(*proj.conversation_id().as_bytes());
            let join_request_id = Uuid::from_bytes(*proj.join_request_id().as_bytes());

            let req_did: Option<String> = sqlx::query_scalar(
                "SELECT requester_did FROM chat.chat_join_requests WHERE join_request_id = $1",
            )
            .bind(join_request_id)
            .fetch_optional(&mut **transaction)
            .await?;
            let extra_dids: Vec<String> = req_did.into_iter().collect();
            let actor_device_id = Uuid::from_bytes(*authority.device_id().as_bytes());
            let base_scope = CanonicalLockScope::new(
                vec![authority.subject().as_str().to_owned()],
                vec![CanonicalDeviceIdentity::new(
                    authority.subject().as_str(),
                    actor_device_id,
                )],
            )?;
            let scope = discover_conversation_event_lock_scope(
                transaction,
                conversation_id,
                &base_scope,
                &extra_dids,
                false,
            )
            .await?;
            let prelude =
                prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
                    .await?
                    .verify_invite_link_operation(
                        "blue.catbird.chat.resolveJoinRequest",
                        SignedMutationKind::JoinRequestReject,
                        operation_id,
                        mutation,
                    )?;
            let scope_authority = prelude.scope_authority();
            let now = scope_authority.trusted_instant();
            let _verified = decode_and_verify_signed_mutation(
                mutation
                    .accepted_wrapper_bytes()
                    .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
                scope_authority
                    .actor_signing_public_key()
                    .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
            )?;

            let _head = lock_active_group_head(transaction, conversation_id).await?;
            require_active_group_admin(transaction, conversation_id, authority.subject().as_str())
                .await?;

            let jr =
                load_locked_join_request(transaction, join_request_id, conversation_id).await?;
            if jr.status != "pending" {
                return Err(InviteLinkRepositoryError::JoinRequestAlreadyResolved);
            }
            if now >= jr.expires_at {
                return Err(InviteLinkRepositoryError::JoinRequestExpired);
            }

            sqlx::query(
                r#"
                UPDATE chat.chat_join_requests
                   SET status = 'rejected',
                       key_package_reserved = FALSE,
                       resolved_at = $2,
                       resolved_by_did = $3
                 WHERE join_request_id = $1
                   AND status = 'pending'
                "#,
            )
            .bind(join_request_id)
            .bind(now)
            .bind(authority.subject().as_str())
            .execute(&mut **transaction)
            .await?;
            if jr.key_package_reserved {
                release_reserved_key_package(transaction, &jr.key_package_ref, now).await?;
            }

            let requester_devices = active_devices_for_did(transaction, &jr.requester_did).await?;
            let event_position = emit_join_request_event_to_devices(
                transaction,
                JoinRequestEventKind::Rejected,
                conversation_id,
                sequencer_did,
                jr.invite_link_id,
                join_request_id,
                &jr.requester_did,
                requester_devices,
                now,
            )
            .await?;

            let mut updated = jr;
            updated.status = "rejected".to_owned();
            updated.key_package_reserved = false;
            updated.resolved_at = Some(now);
            updated.resolved_by_did = Some(authority.subject().as_str().to_owned());

            let response_value = json!({
                "joinRequest": join_request_view_json(&updated)?,
            });
            let response_bytes =
                finalize_canonical_output("blue.catbird.chat.resolveJoinRequest", &response_value)?;

            let (scope_auth, completion) = prelude.into_execution_parts();
            complete_operation(
                transaction,
                &authority,
                scope_auth,
                completion,
                STATUS_OK,
                &response_bytes,
                event_position,
            )
            .await?;

            Ok(InviteLinkMutationOutcome {
                status: STATUS_OK,
                response_bytes,
                event_position,
                is_replay: false,
                conversation_id: Some(conversation_id),
                join_request_events: vec![JoinRequestEventNotification {
                    kind: JoinRequestEventKind::Rejected,
                    conversation_id,
                    sequencer_did: sequencer_did.to_owned(),
                    invite_link_id: updated.invite_link_id,
                    join_request_id,
                    requester_did: updated.requester_did,
                    recipient_home_ds_did: updated.requester_home_ds_did,
                    admin_recipient_did: None,
                    resolved_at: Some(now),
                }],
                push_wake: None,
            })
        }
        VerifiedMutationProjection::JoinRequestApprove(proj) => {
            let i13_signer =
                i13_signer.ok_or(InviteLinkRepositoryError::ReceiptSignerUnavailable)?;
            let transition_id = Uuid::from_bytes(*proj.transition_id().as_bytes());
            let join_request_id = Uuid::from_bytes(*proj.join_request_id().as_bytes());
            let expected_digest = bytes32(proj.join_request_digest())?;
            let conversation_id = match proj.prior().get("conversationId") {
                Some(CanonicalValueRef::Uuid(id)) => Uuid::from_bytes(*id.as_bytes()),
                _ => return Err(InviteLinkRepositoryError::InvalidRequest),
            };

            let req_did: Option<String> = sqlx::query_scalar(
                "SELECT requester_did FROM chat.chat_join_requests WHERE join_request_id = $1",
            )
            .bind(join_request_id)
            .fetch_optional(&mut **transaction)
            .await?;
            let extra_dids: Vec<String> = req_did.into_iter().collect();
            let actor_device_id = Uuid::from_bytes(*authority.device_id().as_bytes());
            let base_scope = CanonicalLockScope::new(
                vec![authority.subject().as_str().to_owned()],
                vec![CanonicalDeviceIdentity::new(
                    authority.subject().as_str(),
                    actor_device_id,
                )],
            )?;
            let scope = discover_conversation_event_lock_scope(
                transaction,
                conversation_id,
                &base_scope,
                &extra_dids,
                false,
            )
            .await?;
            let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
            let prelude =
                prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
                    .await?
                    .verify_invite_link_operation(
                        "blue.catbird.chat.resolveJoinRequest",
                        SignedMutationKind::JoinRequestApprove,
                        operation_id,
                        mutation,
                    )?;
            let scope_authority = prelude.scope_authority();
            let now = scope_authority.trusted_instant();
            let verified = decode_and_verify_signed_mutation(
                mutation
                    .accepted_wrapper_bytes()
                    .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
                scope_authority
                    .actor_signing_public_key()
                    .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
            )?;

            let head = lock_active_group_head(transaction, conversation_id).await?;
            require_active_group_admin(transaction, conversation_id, authority.subject().as_str())
                .await?;
            let (next_coordinate, next_sv_i64, allocated_seq) =
                validate_prior_and_next_coordinates(&head, &proj.prior(), &proj.next())?;

            let jr =
                load_locked_join_request(transaction, join_request_id, conversation_id).await?;
            if jr.status != "pending" {
                return Err(InviteLinkRepositoryError::JoinRequestAlreadyResolved);
            }
            if now >= jr.expires_at {
                return Err(InviteLinkRepositoryError::JoinRequestExpired);
            }
            if jr.redemption_digest.as_slice() != expected_digest {
                return Err(InviteLinkRepositoryError::InvalidRequest);
            }

            // Lock link and re-verify liveness, expiry, maxUses (if request originated
            // from an invite link; linkless OD-1C channel knocks verify workspace binding).
            let link_opt: Option<InviteLinkRow> = match jr.invite_link_id {
                Some(link_id) => {
                    let link: Option<InviteLinkRow> = sqlx::query_as(
                        r#"
                        SELECT invite_link_id, conversation_id, generation, created_seq,
                               created_transition_id, created_entry_id, created_by_did, created_by_device_id,
                               invite_public_key, invite_key_id, mode, allowed_dids, max_uses, use_count,
                               expires_at, status, preview_sha256, created_at,
                               revoked_at, revoked_by_did, revoked_seq, replaced_by_invite_link_id
                          FROM chat.chat_invite_links
                         WHERE invite_link_id = $1
                           AND conversation_id = $2
                         FOR UPDATE
                        "#,
                    )
                    .bind(link_id)
                    .bind(conversation_id)
                    .fetch_optional(&mut **transaction)
                    .await?;
                    let link = link.ok_or(InviteLinkRepositoryError::InviteLinkRevoked)?;
                    match link.status.as_str() {
                        "active" => {
                            if link.expires_at.is_some_and(|exp| exp <= now) {
                                return Err(InviteLinkRepositoryError::InviteLinkExpired);
                            }
                            if link.max_uses.is_some_and(|m| link.use_count >= m) {
                                return Err(InviteLinkRepositoryError::InviteLinkExhausted);
                            }
                        }
                        "expired" => return Err(InviteLinkRepositoryError::InviteLinkExpired),
                        "exhausted" => return Err(InviteLinkRepositoryError::InviteLinkExhausted),
                        _ => return Err(InviteLinkRepositoryError::InviteLinkRevoked),
                    }

                    // Re-check kicked-member guard for link-originated knocks.
                    check_kicked_member_guard(
                        transaction,
                        conversation_id,
                        &jr.requester_did,
                        link.created_seq,
                    )
                    .await?;
                    Some(link)
                }
                None => {
                    if head.kind != "channel" {
                        return Err(InviteLinkRepositoryError::InvalidRequest);
                    }
                    let has_binding = super::workspace_binding::load_channel_workspace_binding(
                        &mut **transaction,
                        conversation_id,
                    )
                    .await?
                    .is_some();
                    if !has_binding {
                        return Err(InviteLinkRepositoryError::InvalidRequest);
                    }
                    // The requester may have been removed since they asked. Live
                    // workspace membership needs the requester's own delegation
                    // token, so it is enforced when their device joins, not here.
                    check_linkless_kicked_member_guard(
                        transaction,
                        conversation_id,
                        &jr.requester_did,
                    )
                    .await?;
                    None
                }
            };

            let existing_participant: Option<(Uuid, String)> = sqlx::query_as(
                r#"
                SELECT participant_period_id, status
                  FROM chat.participants
                 WHERE conversation_id = $1
                   AND user_did = $2
                   AND current_membership
                 FOR UPDATE
                "#,
            )
            .bind(conversation_id)
            .bind(&jr.requester_did)
            .fetch_optional(&mut **transaction)
            .await?;
            if existing_participant
                .as_ref()
                .is_some_and(|(_, s)| s == "active")
            {
                return Err(InviteLinkRepositoryError::JoinRequestAlreadyResolved);
            }
            let existing_pending_period = existing_participant.map(|(id, _)| id);

            let mut roster: Vec<String> = sqlx::query_scalar(
                "SELECT user_did FROM chat.participants WHERE conversation_id = $1 AND current_membership",
            )
            .bind(conversation_id)
            .fetch_all(&mut **transaction)
            .await?;
            if existing_pending_period.is_none()
                && (roster.len() as i64) >= max_participants_for_kind(&head.kind)
            {
                return Err(InviteLinkRepositoryError::GroupFull);
            }
            if head.kind != "channel" {
                roster.push(jr.requester_did.clone());
                let mut read_set_hasher = Sha256::new();
                read_set_hasher.update(conversation_id.as_bytes());
                read_set_hasher.update(join_request_id.as_bytes());
                read_set_hasher.update(head.current_state_version.to_be_bytes());
                let read_set_digest: [u8; 32] = read_set_hasher.finalize().into();
                let allowed_by_blocks = verify_invite_link_block_policy(
                    transaction,
                    roster,
                    *verified.request_digest(),
                    read_set_digest,
                    min_block_projection_revision,
                    relationship_authority,
                )
                .await
                .map_err(|err| match err {
                    RelationshipRepositoryError::Database(db) => {
                        InviteLinkRepositoryError::Database(db)
                    }
                    RelationshipRepositoryError::Blocked => {
                        InviteLinkRepositoryError::BlockedRelationship
                    }
                    RelationshipRepositoryError::StaleOrMissingProjection => {
                        InviteLinkRepositoryError::StaleRelationshipProjection
                    }
                    RelationshipRepositoryError::Unavailable => {
                        InviteLinkRepositoryError::RelationshipPolicyUnavailable
                    }
                    _ => InviteLinkRepositoryError::RelationshipPolicyUnavailable,
                })?;
                if !allowed_by_blocks {
                    return Err(InviteLinkRepositoryError::BlockedRelationship);
                }
            }

            // Check whether requester's device+key and reserved KeyPackage are still valid
            // for immediate `joinAdd` promotion.
            let promotable_kp = check_promotable_join_request_kp(transaction, &jr, now).await?;
            let recovery_bare_json = match &promotable_kp {
                Some((wrapper_bytes, wrapper_sha256, not_after)) => {
                    let recovery_expires_at =
                        (now + Duration::seconds(JOIN_ADD_MAX_TTL_SECONDS)).min(*not_after);
                    Some((
                        build_join_add_recovery_view_bare_json(
                            jr.recovery_request_id,
                            conversation_id,
                            &next_coordinate,
                            &jr.requester_did,
                            jr.requester_device_id,
                            &jr.requester_key_id,
                            jr.requester_auth_generation,
                            &jr.key_package_ref,
                            wrapper_bytes,
                            wrapper_sha256,
                            now,
                            recovery_expires_at,
                            jr.invite_link_id,
                            Some(jr.join_request_id),
                        )?,
                        recovery_expires_at,
                    ))
                }
                None => None,
            };

            let server_fields = match &recovery_bare_json {
                Some((rec_json, _)) => {
                    let raw = serde_json::to_vec(&json!({ "recovery": rec_json }))
                        .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
                    CanonicalControlServerFields::decode(
                        ControlEntryKind::JoinRequestApproved,
                        &raw,
                    )?
                }
                None => CanonicalControlServerFields::empty(ControlEntryKind::JoinRequestApproved)?,
            };

            let entry_id_canon = canonical_uuid(transition_id)?;
            let convo_id_canon = canonical_uuid(conversation_id)?;
            let receipt_input = I13ControlReceiptInput::from_fields(
                convo_id_canon.as_str(),
                entry_id_canon.as_str(),
                allocated_seq,
                authority.trusted_instant().as_str(),
                verified.actor_did().as_str(),
                verified.actor_device_id().as_str(),
                *verified.request_digest(),
            )
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
            let receipt_json = i13_signer
                .sign_control_receipt(&receipt_input, &next_coordinate)
                .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;

            let redemption_request_val: Value = serde_json::from_slice(&jr.signed_redemption_bytes)
                .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
            let extra_wire_json = serde_json::to_vec(&json!({
                "redemptionRequest": redemption_request_val,
                "sequencerReceipt": receipt_json,
            }))
            .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
            let extra_wire = CanonicalControlExtraWireFields::decode(
                ControlEntryKind::JoinRequestApproved,
                &extra_wire_json,
            )?;
            let entry = build_verified_control_entry_with_wire_fields(
                verified,
                authority.endpoint(),
                entry_id_canon,
                convo_id_canon,
                allocated_seq,
                authority.trusted_instant(),
                server_fields,
                extra_wire,
            )?;
            let products = CanonicalControlEntryProducts::mint(&entry)?;
            let server_fields_bytes = entry.server_fields_dag_cbor()?;

            persist_coordinate_only_control_entry(
                transaction,
                &head,
                &next_coordinate,
                next_sv_i64,
                allocated_seq,
                transition_id,
                TransitionKind::JoinRequestApproved,
                GenerationStateKind::JoinRequestApproved,
                TransitionActorRole::Admin,
                entry.mutation(),
                ControlEntryKind::JoinRequestApproved,
                &server_fields_bytes,
                entry.outer_control_fingerprint(),
                &products,
                &receipt_json,
                now,
            )
            .await?;

            // Increment link use_count (and O7 purge if max_uses hit) when link-originated.
            if let Some(link) = &link_opt {
                let new_use_count = link.use_count + 1;
                let exhausted = link.max_uses.is_some_and(|m| new_use_count >= m);
                if exhausted {
                    sqlx::query(
                        r#"
                        UPDATE chat.chat_invite_links
                           SET use_count = $2,
                               status = 'exhausted',
                               encrypted_preview = NULL,
                               preview_nonce = NULL,
                               terminal_at = $3
                         WHERE invite_link_id = $1
                           AND status = 'active'
                        "#,
                    )
                    .bind(link.invite_link_id)
                    .bind(new_use_count)
                    .bind(now)
                    .execute(&mut **transaction)
                    .await?;
                } else {
                    sqlx::query(
                        "UPDATE chat.chat_invite_links SET use_count = $2 WHERE invite_link_id = $1 AND status = 'active'",
                    )
                    .bind(link.invite_link_id)
                    .bind(new_use_count)
                    .execute(&mut **transaction)
                    .await?;
                }
            }

            // Transition join request to `approved` (releasing KP ownership from `chat_join_requests`).
            sqlx::query(
                r#"
                UPDATE chat.chat_join_requests
                   SET status = 'approved',
                       key_package_reserved = FALSE,
                       resolved_at = $2,
                       resolved_by_did = $3,
                       resolved_transition_id = $4
                 WHERE join_request_id = $1
                   AND status = 'pending'
                "#,
            )
            .bind(join_request_id)
            .bind(now)
            .bind(authority.subject().as_str())
            .bind(transition_id)
            .execute(&mut **transaction)
            .await?;

            // Insert or promote participant.
            if let Some(pending_period_id) = existing_pending_period {
                transition::cas_participant_pending_to_active(
                    transaction,
                    &ParticipantAcceptanceCas {
                        participant_period_id: pending_period_id,
                        conversation_id,
                        user_did: jr.requester_did.clone(),
                        acceptance: ParticipantAcceptance {
                            acceptance_transition_id: transition_id,
                            acceptance_entry_id: transition_id,
                            accepted_at: now,
                        },
                    },
                )
                .await?;
            } else {
                let (created_by_did, created_by_device_id, invitation) = match &link_opt {
                    Some(link) => (
                        link.created_by_did.clone(),
                        link.created_by_device_id,
                        ParticipantInvitation {
                            invitation_transition_id: link.created_transition_id,
                            invitation_entry_id: link.created_entry_id,
                            invited_at: link.created_at,
                        },
                    ),
                    None => (
                        authority.subject().as_str().to_owned(),
                        actor_device_id,
                        ParticipantInvitation {
                            invitation_transition_id: transition_id,
                            invitation_entry_id: transition_id,
                            invited_at: now,
                        },
                    ),
                };
                transition::insert_participant_period(
                    transaction,
                    &NewParticipantPeriod {
                        participant_period_id: Uuid::new_v4(),
                        conversation_id,
                        user_did: jr.requester_did.clone(),
                        status: ParticipantStatus::Active,
                        role: ParticipantRole::Member,
                        role_transition_id: transition_id,
                        role_changed_at: now,
                        created_by_did,
                        created_by_device_id,
                        invitation: Some(invitation),
                        acceptance: Some(ParticipantAcceptance {
                            acceptance_transition_id: transition_id,
                            acceptance_entry_id: transition_id,
                            accepted_at: now,
                        }),
                        created_at: now,
                        ds_did: jr.requester_home_ds_did.clone(),
                    },
                )
                .await?;
            }

            // Either promote the reserved KP into a generation-scoped `joinAdd` recovery,
            // or release/expire the KP if the device/KP was no longer eligible.
            if let Some((_, recovery_expires_at)) = &recovery_bare_json {
                transition::insert_reservation(
                    transaction,
                    &NewReservation {
                        recovery_request_id: jr.recovery_request_id,
                        key_package_ref: jr.key_package_ref.clone(),
                        conversation_id,
                        generation: head.current_generation,
                        requester_did: jr.requester_did.clone(),
                        requester_device_id: jr.requester_device_id,
                        requester_key_id: jr.requester_key_id.clone(),
                        requester_auth_generation: jr.requester_auth_generation,
                        recipient_did: jr.requester_did.clone(),
                        recipient_device_id: jr.requester_device_id,
                        bound_state_version: next_sv_i64,
                        bound_group_id: next_coordinate.group_id().to_vec(),
                        bound_epoch: head.epoch,
                        bound_group_context_hash: next_coordinate.group_context_hash().to_vec(),
                        bound_confirmation_tag: next_coordinate.confirmation_tag().to_vec(),
                        expires_at: *recovery_expires_at,
                        created_at: now,
                    },
                )
                .await?;
                transition::insert_leaf_recovery_request(
                    transaction,
                    &NewLeafRecoveryRequest {
                        recovery_request_id: jr.recovery_request_id,
                        conversation_id,
                        generation: head.current_generation,
                        requester_did: jr.requester_did.clone(),
                        requester_device_id: jr.requester_device_id,
                        requester_key_id: jr.requester_key_id.clone(),
                        requester_auth_generation: jr.requester_auth_generation,
                        recovery_kind: LeafRecoveryKind::JoinAdd {
                            invite_link_id: jr.invite_link_id,
                            join_request_id: Some(jr.join_request_id),
                        },
                        source: LeafRecoverySource::ResolveJoinRequest,
                        bound_state_version: next_sv_i64,
                        bound_group_id: next_coordinate.group_id().to_vec(),
                        bound_epoch: head.epoch,
                        bound_group_context_hash: next_coordinate.group_context_hash().to_vec(),
                        bound_confirmation_tag: next_coordinate.confirmation_tag().to_vec(),
                        reservation_request_id: jr.recovery_request_id,
                        signed_request_bytes: jr.signed_redemption_bytes.clone(),
                        signing_transcript_bytes: jr.signing_transcript_bytes.clone(),
                        request_digest: jr.redemption_digest.clone(),
                        signature: jr.signature.clone(),
                        requested_at: now,
                        expires_at: *recovery_expires_at,
                        admission_proof: None,
                    },
                )
                .await?;
            } else if jr.key_package_reserved {
                release_reserved_key_package(transaction, &jr.key_package_ref, now).await?;
            }

            insert_control_entry_recipients_for_participants(
                transaction,
                conversation_id,
                allocated_seq,
            )
            .await?;
            supersede_prior_coordinate_work_preserving_join_add(
                transaction,
                conversation_id,
                head.current_generation,
                head.current_state_version,
                transition_id,
                entry.mutation().request_digest(),
                now,
            )
            .await?;
            // Emit `#joinRequestEvent(approved)` to requester's active devices.
            // Device rows are locked here, so this precedes the channel event
            // order lock taken by `emit_conversation_changed`.
            let requester_devices = active_devices_for_did(transaction, &jr.requester_did).await?;
            let _ = emit_join_request_event_to_devices(
                transaction,
                JoinRequestEventKind::Approved,
                conversation_id,
                sequencer_did,
                jr.invite_link_id,
                join_request_id,
                &jr.requester_did,
                requester_devices,
                now,
            )
            .await?;
            let event_position =
                emit_conversation_changed(transaction, conversation_id, now).await?;

            // If exhausting the link also left other pending join requests on that link,
            // leave or cancel them? Spec O7: exhausted link cannot approve further requests
            // (`InviteLinkExhausted`). Keep `linkRevoked` only for explicit revoke/reset/expire.
            let mut updated = jr;
            updated.status = "approved".to_owned();
            updated.key_package_reserved = false;
            updated.resolved_at = Some(now);
            updated.resolved_by_did = Some(authority.subject().as_str().to_owned());

            let entry_value: Value = serde_json::from_slice(products.canonical_response_json())
                .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
            let mut resp_map = Map::new();
            resp_map.insert("joinRequest".into(), join_request_view_json(&updated)?);
            resp_map.insert(
                "coordinates".into(),
                canonical_active_coordinate_json(&next_coordinate)
                    .map_err(|_| InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
            );
            if let Some(recovery_val) = entry_value.get("recovery").cloned() {
                resp_map.insert("recovery".into(), recovery_val);
            }
            resp_map.insert("entry".into(), entry_value);
            let response_bytes = finalize_canonical_output(
                "blue.catbird.chat.resolveJoinRequest",
                &Value::Object(resp_map),
            )?;

            let (scope_auth, completion) = prelude.into_execution_parts();
            complete_operation(
                transaction,
                &authority,
                scope_auth,
                completion,
                STATUS_OK,
                &response_bytes,
                event_position,
            )
            .await?;

            let seq_i64 = safe_i64(allocated_seq)?;
            let push_wake =
                recovery_bare_json.map(|_| InviteLinkPushWake::GroupJoinFulfillmentNeeded {
                    conversation_id,
                    generation: head.current_generation,
                    seq: seq_i64,
                    exclude_did: updated.requester_did.clone(),
                });

            Ok(InviteLinkMutationOutcome {
                status: STATUS_OK,
                response_bytes,
                event_position,
                is_replay: false,
                conversation_id: Some(conversation_id),
                join_request_events: vec![JoinRequestEventNotification {
                    kind: JoinRequestEventKind::Approved,
                    conversation_id,
                    sequencer_did: sequencer_did.to_owned(),
                    invite_link_id: updated.invite_link_id,
                    join_request_id,
                    requester_did: updated.requester_did,
                    recipient_home_ds_did: updated.requester_home_ds_did,
                    admin_recipient_did: None,
                    resolved_at: Some(now),
                }],
                push_wake,
            })
        }
        _ => Err(InviteLinkRepositoryError::InvalidRequest),
    }
}

async fn load_locked_join_request(
    transaction: &mut Transaction<'_, Postgres>,
    join_request_id: Uuid,
    conversation_id: Uuid,
) -> Result<JoinRequestRow, InviteLinkRepositoryError> {
    let row: Option<JoinRequestRow> = sqlx::query_as(
        r#"
        SELECT join_request_id, conversation_id, invite_link_id,
               requester_did, requester_device_id, requester_key_id,
               requester_auth_generation, requester_home_ds_did,
               recovery_request_id, key_package_ref, key_package_reserved,
               redemption_digest, signed_redemption_bytes, signing_transcript_bytes,
               signature, status, requested_at, expires_at, resolved_at, resolved_by_did
          FROM chat.chat_join_requests
         WHERE join_request_id = $1
           AND conversation_id = $2
         FOR UPDATE
        "#,
    )
    .bind(join_request_id)
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    row.ok_or(InviteLinkRepositoryError::JoinRequestNotFound)
}

async fn check_promotable_join_request_kp(
    transaction: &mut Transaction<'_, Postgres>,
    jr: &JoinRequestRow,
    now: DateTime<Utc>,
) -> Result<Option<(Vec<u8>, Vec<u8>, DateTime<Utc>)>, InviteLinkRepositoryError> {
    if !jr.key_package_reserved {
        return Ok(None);
    }
    let device_active: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
              FROM chat.devices d
              JOIN chat.device_keys k
                ON k.user_did = d.user_did AND k.device_id = d.device_id
             WHERE d.user_did = $1
               AND d.device_id = $2
               AND d.status = 'active'
               AND d.revoked_at IS NULL
               AND d.auth_generation = $3
               AND k.key_id = $4
               AND k.revoked_at IS NULL
        )
        "#,
    )
    .bind(&jr.requester_did)
    .bind(jr.requester_device_id)
    .bind(jr.requester_auth_generation)
    .bind(&jr.requester_key_id)
    .fetch_one(&mut **transaction)
    .await?;
    if !device_active {
        return Ok(None);
    }
    type RowTuple4429 = (Vec<u8>, Vec<u8>, DateTime<Utc>, DateTime<Utc>);
    let kp: Option<RowTuple4429> = sqlx::query_as(
        r#"
        SELECT wrapper_bytes, wrapper_sha256, not_before, not_after
          FROM chat.key_packages
         WHERE key_package_ref = $1
           AND owner_did = $2
           AND owner_device_id = $3
           AND owner_key_id = $4
           AND owner_auth_generation = $5
           AND status = 'reserved'
           AND usage_scope = 'recovery'
         FOR UPDATE
        "#,
    )
    .bind(&jr.key_package_ref)
    .bind(&jr.requester_did)
    .bind(jr.requester_device_id)
    .bind(&jr.requester_key_id)
    .bind(jr.requester_auth_generation)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((wrapper_bytes, wrapper_sha256, not_before, not_after)) = kp else {
        return Ok(None);
    };
    if not_before > now || not_after <= now {
        return Ok(None);
    }
    Ok(Some((wrapper_bytes, wrapper_sha256, not_after)))
}

// ============================================================================
// 7. `withdrawJoinRequest`
// ============================================================================

pub(crate) async fn execute_withdraw_join_request(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    sequencer_did: &str,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    match prepared.into_state() {
        PreparedSignedOperationState::Replay { authority, replay } => {
            execute_replay_invite_link_op(transaction, authority, replay).await
        }
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            execute_first_withdraw_join_request(transaction, authority, reservation, sequencer_did)
                .await
        }
    }
}

async fn execute_first_withdraw_join_request(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    sequencer_did: &str,
) -> Result<InviteLinkMutationOutcome, InviteLinkRepositoryError> {
    let mutation = authority
        .mutation()
        .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?;
    let VerifiedMutationProjection::JoinRequestWithdraw(proj) = mutation.projection() else {
        return Err(InviteLinkRepositoryError::InvalidRequest);
    };
    let operation_id = Uuid::from_bytes(*mutation.idempotency_key().as_bytes());
    let conversation_id = Uuid::from_bytes(*proj.conversation_id().as_bytes());
    let join_request_id = Uuid::from_bytes(*proj.join_request_id().as_bytes());
    let actor_did = authority.subject().as_str().to_owned();
    let actor_device_id = Uuid::from_bytes(*authority.device_id().as_bytes());

    let base_scope = CanonicalLockScope::new(
        vec![actor_did.clone()],
        vec![CanonicalDeviceIdentity::new(&actor_did, actor_device_id)],
    )?;
    let scope = discover_conversation_event_lock_scope(
        transaction,
        conversation_id,
        &base_scope,
        &[],
        false,
    )
    .await?;
    let prelude = prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
        .await?
        .verify_invite_link_operation(
            "blue.catbird.chat.withdrawJoinRequest",
            SignedMutationKind::JoinRequestWithdraw,
            operation_id,
            mutation,
        )?;
    let scope_authority = prelude.scope_authority();
    let now = scope_authority.trusted_instant();
    let _verified = decode_and_verify_signed_mutation(
        mutation
            .accepted_wrapper_bytes()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
        scope_authority
            .actor_signing_public_key()
            .ok_or(InviteLinkRepositoryError::InvalidCanonicalMaterial)?,
    )?;

    let jr = load_locked_join_request(transaction, join_request_id, conversation_id).await?;
    if jr.requester_did != actor_did {
        return Err(InviteLinkRepositoryError::JoinRequestNotFound);
    }
    if jr.status != "pending" {
        return Err(InviteLinkRepositoryError::JoinRequestAlreadyResolved);
    }

    sqlx::query(
        r#"
        UPDATE chat.chat_join_requests
           SET status = 'withdrawn',
               key_package_reserved = FALSE,
               resolved_at = $2,
               resolved_by_did = $3
         WHERE join_request_id = $1
           AND status = 'pending'
        "#,
    )
    .bind(join_request_id)
    .bind(now)
    .bind(&actor_did)
    .execute(&mut **transaction)
    .await?;
    if jr.key_package_reserved {
        release_reserved_key_package(transaction, &jr.key_package_ref, now).await?;
    }

    // Notify active admins + requester's active devices (including siblings).
    let (mut audience, _) =
        active_admin_devices_and_dids(transaction, conversation_id, sequencer_did).await?;
    let sibling_devices = active_devices_for_did(transaction, &actor_did).await?;
    audience.extend(sibling_devices);
    let event_position = emit_join_request_event_to_devices(
        transaction,
        JoinRequestEventKind::Withdrawn,
        conversation_id,
        sequencer_did,
        jr.invite_link_id,
        join_request_id,
        &actor_did,
        audience,
        now,
    )
    .await?;

    let response_value = json!({
        "joinRequest": own_join_request_view_json(
            jr.join_request_id,
            jr.conversation_id,
            sequencer_did,
            jr.invite_link_id,
            "withdrawn",
            jr.requested_at,
            Some(now),
        ),
    });
    let response_bytes =
        finalize_canonical_output("blue.catbird.chat.withdrawJoinRequest", &response_value)?;

    let requester_notification = JoinRequestEventNotification {
        kind: JoinRequestEventKind::Withdrawn,
        conversation_id,
        sequencer_did: sequencer_did.to_owned(),
        invite_link_id: jr.invite_link_id,
        join_request_id,
        requester_did: actor_did,
        recipient_home_ds_did: jr.requester_home_ds_did,
        admin_recipient_did: None,
        resolved_at: Some(now),
    };
    let mut join_request_events =
        remote_admin_join_request_events(transaction, requester_notification.clone()).await?;
    join_request_events.push(requester_notification);

    let (scope_auth, completion) = prelude.into_execution_parts();
    complete_operation(
        transaction,
        &authority,
        scope_auth,
        completion,
        STATUS_OK,
        &response_bytes,
        event_position,
    )
    .await?;

    Ok(InviteLinkMutationOutcome {
        status: STATUS_OK,
        response_bytes,
        event_position,
        is_replay: false,
        conversation_id: Some(conversation_id),
        join_request_events,
        push_wake: None,
    })
}

// ============================================================================
// 8. `listJoinRequests`
// ============================================================================

pub(crate) async fn query_list_join_requests(
    pool: &PgPool,
    conversation_id: Uuid,
    actor_did: &str,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, InviteLinkRepositoryError> {
    let mut tx = pool.begin().await?;
    let convo: Option<(String, String)> =
        sqlx::query_as("SELECT kind, lifecycle FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((kind, lifecycle)) = convo else {
        return Err(InviteLinkRepositoryError::ConversationNotFound);
    };
    if lifecycle != "active" {
        return Err(InviteLinkRepositoryError::ConversationNotFound);
    }
    if !matches!(kind.as_str(), "group" | "channel") {
        return Err(InviteLinkRepositoryError::DirectParticipantMutationForbidden);
    }
    require_active_group_admin(&mut tx, conversation_id, actor_did).await?;

    let rows: Vec<JoinRequestRow> = sqlx::query_as(
        r#"
        SELECT join_request_id, conversation_id, invite_link_id,
               requester_did, requester_device_id, requester_key_id,
               requester_auth_generation, requester_home_ds_did,
               recovery_request_id, key_package_ref, key_package_reserved,
               redemption_digest, signed_redemption_bytes, signing_transcript_bytes,
               signature, status, requested_at, expires_at, resolved_at, resolved_by_did
          FROM chat.chat_join_requests
         WHERE conversation_id = $1
           AND status = 'pending'
           AND expires_at > $2
         ORDER BY requested_at ASC
         LIMIT 100
        "#,
    )
    .bind(conversation_id)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;
    tx.rollback().await?;

    let mut requests = Vec::with_capacity(rows.len());
    for row in rows {
        requests.push(join_request_view_json(&row)?);
    }
    finalize_canonical_output(
        "blue.catbird.chat.listJoinRequests",
        &json!({ "requests": requests }),
    )
}

// ============================================================================
// 9. `listOwnJoinRequests`
// ============================================================================

#[derive(FromRow)]
struct OwnJoinRequestRow {
    join_request_id: Uuid,
    conversation_id: Uuid,
    sequencer_did: String,
    invite_link_id: Option<Uuid>,
    status: String,
    requested_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
}

pub(crate) async fn query_list_own_join_requests(
    pool: &PgPool,
    actor_did: &str,
    self_ds_did: &str,
    include_resolved: bool,
    now: DateTime<Utc>,
) -> Result<Vec<u8>, InviteLinkRepositoryError> {
    let resolved_cutoff = now - Duration::days(RESOLVED_OWN_JOIN_REQUEST_RETENTION_DAYS);

    let local_rows: Vec<OwnJoinRequestRow> = sqlx::query_as(
        r#"
        SELECT join_request_id,
               conversation_id,
               $4::text AS sequencer_did,
               invite_link_id,
               CASE WHEN status = 'pending' AND expires_at <= $2 THEN 'expired' ELSE status END AS status,
               requested_at,
               CASE WHEN status = 'pending' AND expires_at <= $2 THEN expires_at ELSE resolved_at END AS resolved_at
          FROM chat.chat_join_requests
         WHERE requester_did = $1
           AND (
                (status = 'pending' AND expires_at > $2)
                OR ($3 AND (
                    (status <> 'pending' AND resolved_at >= $5)
                    OR (status = 'pending' AND expires_at <= $2 AND expires_at >= $5)
                ))
           )
         ORDER BY requested_at DESC
         LIMIT 100
        "#,
    )
    .bind(actor_did)
    .bind(now)
    .bind(include_resolved)
    .bind(self_ds_did)
    .bind(resolved_cutoff)
    .fetch_all(pool)
    .await?;

    let remote_rows: Vec<OwnJoinRequestRow> = sqlx::query_as(
        r#"
        SELECT join_request_id,
               conversation_id,
               sequencer_did,
               invite_link_id,
               CASE WHEN status = 'pending' AND expires_at <= $2 THEN 'expired' ELSE status END AS status,
               requested_at,
               CASE WHEN status = 'pending' AND expires_at <= $2 THEN expires_at ELSE resolved_at END AS resolved_at
          FROM chat.remote_join_requests
         WHERE requester_did = $1
           AND (
                (status = 'pending' AND expires_at > $2)
                OR ($3 AND (
                    (status <> 'pending' AND resolved_at >= $4)
                    OR (status = 'pending' AND expires_at <= $2 AND expires_at >= $4)
                ))
           )
         ORDER BY requested_at DESC
         LIMIT 100
        "#,
    )
    .bind(actor_did)
    .bind(now)
    .bind(include_resolved)
    .bind(resolved_cutoff)
    .fetch_all(pool)
    .await?;

    let mut seen = std::collections::HashSet::new();
    let mut merged: Vec<OwnJoinRequestRow> =
        Vec::with_capacity(local_rows.len() + remote_rows.len());
    for row in local_rows.into_iter().chain(remote_rows) {
        if seen.insert(row.join_request_id) {
            merged.push(row);
        }
    }
    merged.sort_by_key(|a| std::cmp::Reverse(a.requested_at));
    merged.truncate(100);

    let requests: Vec<Value> = merged
        .into_iter()
        .map(|row| {
            own_join_request_view_json(
                row.join_request_id,
                row.conversation_id,
                &row.sequencer_did,
                row.invite_link_id,
                &row.status,
                row.requested_at,
                row.resolved_at,
            )
        })
        .collect();
    finalize_canonical_output(
        "blue.catbird.chat.listOwnJoinRequests",
        &json!({ "requests": requests }),
    )
}

// ============================================================================
// 10. Home-DS `remote_join_requests` ledger helpers (for `D1` cross-home relay)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) async fn upsert_remote_join_request<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    join_request_id: Uuid,
    conversation_id: Uuid,
    sequencer_did: &str,
    invite_link_id: Option<Uuid>,
    requester_did: &str,
    requester_device_id: Uuid,
    requested_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), InviteLinkRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.remote_join_requests(
            join_request_id, conversation_id, sequencer_did, invite_link_id,
            requester_did, requester_device_id, status, requested_at, expires_at,
            resolved_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, NULL, $9)
        ON CONFLICT (join_request_id) DO NOTHING
        "#,
    )
    .bind(join_request_id)
    .bind(conversation_id)
    .bind(sequencer_did)
    .bind(invite_link_id)
    .bind(requester_did)
    .bind(requester_device_id)
    .bind(requested_at)
    .bind(expires_at)
    .bind(now)
    .execute(executor)
    .await?;
    Ok(())
}

pub(crate) async fn update_remote_join_request_status<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    join_request_id: Uuid,
    status: &str,
    resolved_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<bool, InviteLinkRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.remote_join_requests
           SET status = $2,
               resolved_at = $3,
               updated_at = $4
         WHERE join_request_id = $1
           AND status = 'pending'
        "#,
    )
    .bind(join_request_id)
    .bind(status)
    .bind(resolved_at)
    .bind(now)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The sequencer that holds a requester's join request. A conversation recorded
/// here under another route outranks the ledger row.
pub(crate) async fn lookup_remote_join_request_sequencer(
    pool: &PgPool,
    join_request_id: Uuid,
    conversation_id: Uuid,
    requester_did: &str,
) -> Result<Option<String>, InviteLinkRepositoryError> {
    let seq: Option<String> = sqlx::query_scalar(
        r#"
        SELECT r.sequencer_did
          FROM chat.remote_join_requests r
         WHERE r.join_request_id = $1
           AND r.conversation_id = $2
           AND r.requester_did = $3
           AND NOT EXISTS (
                SELECT 1
                  FROM chat.conversations c
                 WHERE c.conversation_id = r.conversation_id
                   AND (NOT c.is_remote
                        OR split_part(c.sequencer_ds, '#', 1)
                           IS DISTINCT FROM split_part(r.sequencer_did, '#', 1))
           )
        "#,
    )
    .bind(join_request_id)
    .bind(conversation_id)
    .bind(requester_did)
    .fetch_optional(pool)
    .await?;
    Ok(seq)
}

// ============================================================================
// 11. O7 / I14 Atomic Purge Helpers (reset, close, background expiry sweep)
// ============================================================================

/// Atomic `O7`/`I14` purge on `activateReset`: marks all active invite links in
/// `conversation_id` as `supersededByReset`, clears `encrypted_preview` and
/// `preview_nonce`, cancels pending join requests (`linkRevoked`) + releases KPs,
/// and emits `#joinRequestEvent(linkRevoked)` to requesters.
pub(crate) async fn purge_invite_links_for_reset(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    sequencer_did: &str,
    now: DateTime<Utc>,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    let active_links: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT invite_link_id
          FROM chat.chat_invite_links
         WHERE conversation_id = $1
           AND status = 'active'
         ORDER BY invite_link_id
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;

    let mut notifications = Vec::new();
    for link_id in active_links {
        sqlx::query(
            r#"
            UPDATE chat.chat_invite_links
               SET status = 'supersededByReset',
                   encrypted_preview = NULL,
                   preview_nonce = NULL,
                   terminal_at = $2
             WHERE invite_link_id = $1
               AND status = 'active'
            "#,
        )
        .bind(link_id)
        .bind(now)
        .execute(&mut **transaction)
        .await?;
        let cancelled = cancel_pending_join_requests_for_link(
            transaction,
            conversation_id,
            link_id,
            sequencer_did,
            None,
            now,
        )
        .await?;
        notifications.extend(cancelled);
    }
    Ok(notifications)
}

/// Atomic `O7`/`I14` purge on `closeConversation` (runs inside the close tx
/// BEFORE `wipe_closed_conversation_operational_rows`): marks all active invite
/// links `closed` with NULL preview bytes, cancels pending join requests
/// (`linkRevoked`) + releases KPs, and emits `#joinRequestEvent(linkRevoked)`.
pub(crate) async fn purge_invite_links_for_close(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    sequencer_did: &str,
    now: DateTime<Utc>,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    let active_links: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT invite_link_id
          FROM chat.chat_invite_links
         WHERE conversation_id = $1
           AND status = 'active'
         ORDER BY invite_link_id
         FOR UPDATE
        "#,
    )
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;

    let mut notifications = Vec::new();
    for link_id in active_links {
        sqlx::query(
            r#"
            UPDATE chat.chat_invite_links
               SET status = 'closed',
                   encrypted_preview = NULL,
                   preview_nonce = NULL,
                   terminal_at = $2
             WHERE invite_link_id = $1
               AND status = 'active'
            "#,
        )
        .bind(link_id)
        .bind(now)
        .execute(&mut **transaction)
        .await?;
        let cancelled = cancel_pending_join_requests_for_link(
            transaction,
            conversation_id,
            link_id,
            sequencer_did,
            None,
            now,
        )
        .await?;
        notifications.extend(cancelled);
    }
    Ok(notifications)
}

/// Background expiry sweeper for active invite links past `expires_at` (`O7` purge
/// + pending join-request cancellation).
pub(crate) async fn expire_due_invite_links(
    pool: &PgPool,
    sequencer_did: &str,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<(usize, Vec<JoinRequestEventNotification>), InviteLinkRepositoryError> {
    let targets: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT invite_link_id
          FROM chat.chat_invite_links
         WHERE status = 'active'
           AND expires_at IS NOT NULL
           AND expires_at <= $1
         ORDER BY expires_at ASC, invite_link_id ASC
         LIMIT $2
        "#,
    )
    .bind(now)
    .bind(limit.clamp(1, 256))
    .fetch_all(pool)
    .await?;

    let mut expired = 0usize;
    let mut all_notifications = Vec::new();
    for link_id in targets {
        // One link that fails, for example on a deadlock with an admin's own change, must not
        // drop the notifications of links already committed. The next sweep retries it.
        match expire_due_invite_link(pool, link_id, sequencer_did, now).await {
            Ok(Some(cancelled)) => {
                expired += 1;
                all_notifications.extend(cancelled);
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(?error, "one invite link did not expire; will retry"),
        }
    }
    Ok((expired, all_notifications))
}

async fn expire_due_invite_link(
    pool: &PgPool,
    link_id: Uuid,
    sequencer_did: &str,
    now: DateTime<Utc>,
) -> Result<Option<Vec<JoinRequestEventNotification>>, InviteLinkRepositoryError> {
    let mut tx = pool.begin().await?;
    let conversation_id: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT conversation_id
          FROM chat.chat_invite_links
         WHERE invite_link_id = $1
           AND status = 'active'
           AND expires_at <= $2
         FOR UPDATE SKIP LOCKED
        "#,
    )
    .bind(link_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(conversation_id) = conversation_id else {
        tx.rollback().await?;
        return Ok(None);
    };
    sqlx::query(
        r#"
        UPDATE chat.chat_invite_links
           SET status = 'expired',
               encrypted_preview = NULL,
               preview_nonce = NULL,
               terminal_at = $2
         WHERE invite_link_id = $1
        "#,
    )
    .bind(link_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let cancelled = cancel_pending_join_requests_for_link(
        &mut tx,
        conversation_id,
        link_id,
        sequencer_did,
        None,
        now,
    )
    .await?;
    enqueue_join_request_events(&mut tx, sequencer_did, &cancelled, None, now).await?;
    tx.commit().await?;
    Ok(Some(cancelled))
}

/// Cancel pending join requests whose invite link ended without cancelling them.
///
/// Automatic rotation at the denial cap and a link reaching `max_uses` both end the link inside
/// another member's commit. An admin can no longer approve the requests left on it, so release
/// their KeyPackages and tell each requester instead of holding both until the request expires.
pub(crate) async fn cancel_join_requests_on_ended_links(
    pool: &PgPool,
    sequencer_did: &str,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    let targets: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT link.invite_link_id
          FROM chat.chat_invite_links link
         WHERE link.status IN ('revoked', 'exhausted')
           AND EXISTS (
               SELECT 1
                 FROM chat.chat_join_requests request
                WHERE request.invite_link_id = link.invite_link_id
                  AND request.status = 'pending'
           )
         ORDER BY link.terminal_at ASC, link.invite_link_id ASC
         LIMIT $1
        "#,
    )
    .bind(limit.clamp(1, 256))
    .fetch_all(pool)
    .await?;

    let mut all_notifications = Vec::new();
    for link_id in targets {
        match cancel_join_requests_on_ended_link(pool, link_id, sequencer_did, now).await {
            Ok(cancelled) => all_notifications.extend(cancelled),
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "one ended invite link kept its requests; will retry"
                );
            }
        }
    }
    Ok(all_notifications)
}

async fn cancel_join_requests_on_ended_link(
    pool: &PgPool,
    link_id: Uuid,
    sequencer_did: &str,
    now: DateTime<Utc>,
) -> Result<Vec<JoinRequestEventNotification>, InviteLinkRepositoryError> {
    let mut tx = pool.begin().await?;
    let conversation_id: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT conversation_id
          FROM chat.chat_invite_links
         WHERE invite_link_id = $1
           AND status IN ('revoked', 'exhausted')
         FOR UPDATE SKIP LOCKED
        "#,
    )
    .bind(link_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(conversation_id) = conversation_id else {
        tx.rollback().await?;
        return Ok(Vec::new());
    };
    let cancelled = cancel_pending_join_requests_for_link(
        &mut tx,
        conversation_id,
        link_id,
        sequencer_did,
        None,
        now,
    )
    .await?;
    enqueue_join_request_events(&mut tx, sequencer_did, &cancelled, None, now).await?;
    tx.commit().await?;
    Ok(cancelled)
}

/// Background expiry sweeper for pending `approvalRequired` join requests past
/// `expires_at` (`min(requested_at + 7d, kp.not_after)`): marks them `expired`
/// and releases/expires their reserved KeyPackage.
pub(crate) async fn expire_due_join_requests(
    pool: &PgPool,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<usize, InviteLinkRepositoryError> {
    let targets: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT join_request_id
          FROM chat.chat_join_requests
         WHERE status = 'pending'
           AND expires_at <= $1
         ORDER BY expires_at ASC, join_request_id ASC
         LIMIT $2
        "#,
    )
    .bind(now)
    .bind(limit.clamp(1, 256))
    .fetch_all(pool)
    .await?;

    let mut expired = 0usize;
    for join_request_id in targets {
        let mut tx = pool.begin().await?;
        let locked: Option<(Vec<u8>, bool, DateTime<Utc>)> = sqlx::query_as(
            r#"
            SELECT key_package_ref, key_package_reserved, expires_at
              FROM chat.chat_join_requests
             WHERE join_request_id = $1
               AND status = 'pending'
               AND expires_at <= $2
             FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(join_request_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((kp_ref, kp_reserved, expires_at)) = locked else {
            tx.rollback().await?;
            continue;
        };
        let resolved_at = expires_at.max(now);
        sqlx::query(
            r#"
            UPDATE chat.chat_join_requests
               SET status = 'expired',
                   key_package_reserved = FALSE,
                   resolved_at = $2,
                   resolved_by_did = NULL
             WHERE join_request_id = $1
               AND status = 'pending'
            "#,
        )
        .bind(join_request_id)
        .bind(resolved_at)
        .execute(&mut *tx)
        .await?;
        if kp_reserved {
            release_reserved_key_package(&mut tx, &kp_ref, now).await?;
        }
        tx.commit().await?;
        expired += 1;
    }
    Ok(expired)
}
