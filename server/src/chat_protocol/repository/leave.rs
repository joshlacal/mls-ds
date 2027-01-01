// Repository facade for the clean-chat leave/close mutation family.
//
// The facade owns the complete transaction: operation arbitration, canonical
// identity locking, state-machine planning, durable execution, and replay
// post-state validation.  It deliberately keeps the HTTP layer unaware of
// planners, SQL rows, and operation-completion capabilities.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{SecondsFormat, TimeZone, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::chat_protocol::{
    dpop::VerifiedChatDeviceRequest,
    repository::{
        core::{
            hydrate_locked_conversation_state, hydrate_locked_reserved_recovery_package,
            ConversationStateHydrationError, LockedConversationStateGuard,
            LockedRecoveryPackageGuard, RecoveryPackageHydrationError,
        },
        execution_context::{
            apply_prepared_leave_lifecycle_execution, prepare_leave_lifecycle_execution,
            ExecutionContextHydrationError,
        },
        prelude::{
            discover_conversation_event_lock_scope, CanonicalDeviceIdentity, CanonicalLockScope,
            OperationReservationGuard, PreludeError, PreparedSignedOperation,
            PreparedSignedOperationState, ScopeBoundBusinessAuthority,
        },
        transition::TransitionRepositoryError,
    },
    snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
    state_machine::{ConversationKind, HydrationAuthority, LeaveRequestStatus, StateMachineError},
    transcript::{
        build_verified_control_entry, CanonicalControlEntryProducts, CanonicalControlServerFields,
        CanonicalValueRef, ControlEntryKind, SignedMutationKind, VerifiedMutationProjection,
        VerifiedSignedMutation,
    },
    validation::CanonicalUuidV4,
};
use crate::federation::receipt::{I13ControlReceiptInput, I13ReceiptSigner};

use crate::chat_protocol::repository::prelude::{
    lock_signed_operation_replay_authority, release_signed_operation_replay,
    LockedSignedOperationReplayAuthority, SignedOperationReplayPostStateProof,
};

const OK: i32 = 200;

#[derive(Debug)]
pub(crate) enum LeaveFacadeError {
    Retention(super::direct_request_retention::RetentionError),
    MissingMutation,
    UnsupportedMutation,
    InvalidCanonicalMaterial,
    /// A close's idempotency key is not its transition id.
    IdempotencyKeyMismatch,
    Prelude(PreludeError),
    Conversation(ConversationStateHydrationError),
    StateMachine(StateMachineError),
    ExecutionContext(ExecutionContextHydrationError),
    Executor(crate::chat_protocol::state_machine::executor::ExecutorError),
    Transition(TransitionRepositoryError),
    #[expect(
        dead_code,
        reason = "leave schema or domain field preserved for deserialization and protocol invariants"
    )]
    Database(sqlx::Error),
    #[expect(
        dead_code,
        reason = "leave schema or domain field preserved for deserialization and protocol invariants"
    )]
    Authorization(crate::chat_protocol::repository::auth::AuthRepositoryError),
    #[expect(
        dead_code,
        reason = "leave schema or domain field preserved for deserialization and protocol invariants"
    )]
    Delivery(super::delivery::DeliveryRepositoryError),
}

macro_rules! from_err {
    ($($ty:path => $variant:ident),+ $(,)?) => {
        $(
        impl From<$ty> for LeaveFacadeError { fn from(value: $ty) -> Self { Self::$variant(value) } }
        )+
    };
}
from_err!(
    super::direct_request_retention::RetentionError => Retention,
    PreludeError => Prelude,
    ConversationStateHydrationError => Conversation,
    StateMachineError => StateMachine,
    ExecutionContextHydrationError => ExecutionContext,
    crate::chat_protocol::state_machine::executor::ExecutorError => Executor,
    TransitionRepositoryError => Transition,
    sqlx::Error => Database,
    crate::chat_protocol::repository::auth::AuthRepositoryError => Authorization,
    super::delivery::DeliveryRepositoryError => Delivery,
);

pub(crate) struct LeaveTransactionOutcome {
    pub(crate) response_bytes: Vec<u8>,
    pub(crate) status: i32,
    pub(crate) event_position: Option<i64>,
    pub(crate) completion: Option<LeaveCompletion>,
}

pub(crate) struct LeaveCompletion {
    authority: VerifiedChatDeviceRequest,
    scope_authority: ScopeBoundBusinessAuthority,
    completion: crate::chat_protocol::repository::prelude::OperationCompletionGuard,
}

impl LeaveCompletion {
    pub(crate) fn into_parts(
        self,
    ) -> (
        VerifiedChatDeviceRequest,
        ScopeBoundBusinessAuthority,
        crate::chat_protocol::repository::prelude::OperationCompletionGuard,
    ) {
        (self.authority, self.scope_authority, self.completion)
    }
}

pub(crate) async fn execute_prepared_leave(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<LeaveTransactionOutcome, LeaveFacadeError> {
    match prepared.into_state() {
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => execute_first(transaction, authority, reservation, i13_signer).await,
        PreparedSignedOperationState::Replay { authority, replay } => {
            // Replay remains byte-opaque until the operation row, actor rows,
            // retained entry, and terminal status are all locked in this tx.
            let locked =
                lock_signed_operation_replay_authority(transaction, authority, replay).await?;
            let proof = lock_leave_replay_post_state(transaction, &locked).await?;
            let expected_status = proof.expected_response_status();
            let expected_sha = *proof.expected_response_sha256();
            let completed = release_signed_operation_replay(
                transaction,
                locked,
                SignedOperationReplayPostStateProof::Leave(proof),
            )
            .await?;
            if completed.status() != expected_status
                || completed.response_sha256() != &expected_sha
                || <[u8; 32]>::from(Sha256::digest(completed.response_bytes())) != expected_sha
            {
                return Err(LeaveFacadeError::InvalidCanonicalMaterial);
            }
            Ok(LeaveTransactionOutcome {
                response_bytes: completed.response_bytes().to_vec(),
                status: completed.status(),
                event_position: completed.event_position(),
                completion: None,
            })
        }
    }
}

async fn execute_first(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<LeaveTransactionOutcome, LeaveFacadeError> {
    let mutation = authority
        .mutation()
        .ok_or(LeaveFacadeError::MissingMutation)?;
    let parsed = ParsedMutation::parse(mutation)?;
    let initial_scope = discover_scope(transaction, &authority, parsed.conversation_id).await?;
    let prepared = super::prelude::prepare_identity_scope_prelude(
        transaction,
        &authority,
        reservation,
        initial_scope.clone(),
    )
    .await?;
    // The first discovery happens before row locks. Re-discover after all
    // principal/device locks and require exact equality so an inserted or
    // removed zero-leaf participant device cannot escape the authority scope.
    let locked_scope = discover_scope(transaction, &authority, parsed.conversation_id).await?;
    if locked_scope != initial_scope {
        return Err(LeaveFacadeError::Prelude(PreludeError::ScopeDrift));
    }
    let scope_authority = prepared.scope_authority();
    let aggregate = hydrate_locked_conversation_state(
        transaction,
        parsed.conversation_id,
        scope_authority.trusted_instant(),
    )
    .await?;
    if aggregate.head().transaction_id() != scope_authority.transaction_id()
        || aggregate.head().prior_coordinate() != Some(aggregate.state().coordinate())
    {
        return Err(LeaveFacadeError::InvalidCanonicalMaterial);
    }
    if parsed
        .prior
        .is_some_and(|prior| aggregate.state().coordinate() != &prior)
    {
        return Err(LeaveFacadeError::StateMachine(
            crate::chat_protocol::state_machine::StateMachineError::StaleCoordinates,
        ));
    }
    // The head may have changed between discovery and its lock. Rediscovery
    // uses the same complete audience recipe, including historical Close
    // recipients, before any executor can acquire an audience device lock.
    if discover_scope(transaction, &authority, parsed.conversation_id).await? != initial_scope {
        return Err(LeaveFacadeError::Prelude(PreludeError::ScopeDrift));
    }
    let registration = HydrationAuthority::from_locked_conversation(&aggregate)?
        .locked_registration_from_scope_authority(scope_authority)?;
    let next_seq = aggregate.head().next_entry_seq();
    let minted_entry_uuid = crate::sim_hooks::mint_entry_uuid_v4(
        b"chat.leave",
        &[
            parsed.conversation_id.as_bytes(),
            &next_seq.to_be_bytes(),
            mutation.request_digest(),
        ],
    );
    let entry_id = CanonicalUuidV4::parse(&minted_entry_uuid.hyphenated().to_string())
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    let entry = build_entry(
        &authority,
        mutation,
        &aggregate,
        parsed,
        entry_id,
        scope_authority
            .actor_signing_public_key()
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?,
    )?;
    let retention_server_fields = entry
        .server_fields_dag_cbor()
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    let products = CanonicalControlEntryProducts::mint(&entry)
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    let receipt_input: Option<I13ControlReceiptInput> = i13_signer
        .map(|_| {
            I13ControlReceiptInput::from_fields(
                entry.conversation_id().as_str(),
                entry.entry_id().as_str(),
                entry.seq(),
                entry.received_at().as_str(),
                entry.mutation().actor_did().as_str(),
                entry.mutation().actor_device_id().as_str(),
                *entry.mutation().request_digest(),
            )
        })
        .transpose()
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    // Closing or removing a zero-leaf participant changes the coordinate and
    // supersedes every open recovery reservation at that coordinate. Carry
    // each locked package guard into the planner so those releases are atomic.
    // Durable leave requests and cancellations do not change the coordinate.
    let terminal_packages = match parsed.kind {
        SignedMutationKind::ZeroLeafLeave | SignedMutationKind::ConversationClose => {
            hydrate_terminal_recovery_packages(transaction, &aggregate).await?
        }
        _ => Vec::new(),
    };
    let planned = match parsed.kind {
        SignedMutationKind::LeaveRequest => {
            hydration_plan_request(&aggregate, entry, registration)?
        }
        SignedMutationKind::ZeroLeafLeave => {
            HydrationAuthority::from_locked_conversation(&aggregate)?.plan_zero_leaf_leave_entry(
                &aggregate,
                entry,
                &registration,
                terminal_packages,
            )?
        }
        SignedMutationKind::LeaveCancellation => {
            HydrationAuthority::from_locked_conversation(&aggregate)?
                .plan_leave_cancellation_entry(&aggregate, entry, registration)?
        }
        SignedMutationKind::ConversationClose => HydrationAuthority::from_locked_conversation(
            &aggregate,
        )?
        .plan_close_entry(&aggregate, entry, &registration, terminal_packages)?,
        _ => return Err(LeaveFacadeError::UnsupportedMutation),
    };
    let plan = planned.into_persistence_plan()?;
    let receipt_coordinate = plan
        .successor_coordinate()
        .or_else(|| plan.retired_coordinate())
        .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
    let control_receipt = match (i13_signer, receipt_input.as_ref()) {
        (Some(signer), Some(input)) => Some(
            signer
                .sign_control_receipt(input, receipt_coordinate)
                .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?,
        ),
        _ => None,
    };
    let response_entry = match control_receipt.as_ref() {
        Some(receipt) => {
            I13ReceiptSigner::attach_control_receipt(products.canonical_response_json(), receipt)
                .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?
        }
        None => products.canonical_response_json().to_vec(),
    };
    let response_bytes = response_for_plan(&plan, &response_entry, parsed)?;
    if parsed.kind == SignedMutationKind::ConversationClose {
        let pending: Option<(Uuid,i64)> = sqlx::query_as("SELECT p.request_id,octet_length(s.public_snapshot_bytes)::bigint+octet_length(s.tree_summary_bytes)::bigint FROM chat.direct_request_publications p LEFT JOIN chat.direct_request_lifecycle l USING(request_id) JOIN chat.conversations c ON c.conversation_id=p.conversation_id JOIN chat.generation_states s ON s.conversation_id=c.conversation_id AND s.generation=c.current_generation AND s.state_version=c.current_state_version WHERE p.conversation_id=$1 AND COALESCE(l.consent,'pending')='pending'")
            .bind(parsed.conversation_id).fetch_optional(&mut **transaction).await?;
        if let Some((request_id, snapshot_tree)) = pending {
            let raw = mutation
                .accepted_wrapper_bytes()
                .ok_or(LeaveFacadeError::MissingMutation)?;
            let event = serde_json::to_vec(&json!({"$type":"blue.catbird.chat.defs#conversationClosedEvent","conversationId":parsed.conversation_id,"conversationKind":"direct","terminalSeq":aggregate.head().next_entry_seq()}))
                .map_err(|_|LeaveFacadeError::InvalidCanonicalMaterial)?;
            let effects = plan.effects();
            // These are complete locked audiences, including all historical
            // schedules; never substitute current leaves or truncate fanout.
            let rows = 16
                + 3 * initial_scope.devices().len() as u64
                + effects.recovery_request_changes().len() as u64
                + effects.reservation_changes().len() as u64
                + effects.reset_request_changes().len() as u64
                + effects.leave_request_changes().len() as u64
                + effects.welcome_changes().len() as u64;
            let charged = super::direct_request_retention::logical_charge(
                &[
                    raw,
                    raw,
                    raw,
                    mutation.canonical_projection(),
                    mutation.transcript_bytes(),
                    mutation.transcript_bytes(),
                    mutation.signature().as_slice(),
                    mutation.signature().as_slice(),
                    mutation.signature().as_slice(),
                    products.durable_json(),
                    &retention_server_fields,
                    &response_bytes,
                    &event,
                ],
                snapshot_tree as u64,
                rows,
            )?;
            super::direct_request_retention::consume_decision(
                transaction,
                request_id,
                authority
                    .repository_receipt()
                    .operation_id()
                    .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?,
                "close",
                charged,
            )
            .await?;
        }
    }

    let (scope_authority, completion) = prepared.into_execution_parts();
    let event_scope = scope_authority.event_lock_scope();
    let execution = prepare_leave_lifecycle_execution(
        transaction,
        &plan,
        products.durable_json().to_vec(),
        &event_scope,
    )
    .await?;
    let applied = apply_prepared_leave_lifecycle_execution(execution).await?;
    if let Some(receipt) = &control_receipt {
        let receipt_bytes =
            serde_json::to_vec(receipt).map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
        super::delivery::set_entry_sequencer_receipt(
            transaction,
            parsed.conversation_id,
            next_seq,
            &receipt_bytes,
        )
        .await?;
    }
    if parsed.kind == SignedMutationKind::ConversationClose {
        sqlx::query("INSERT INTO chat.direct_request_lifecycle(request_id,conversation_id,consent,closed_at) SELECT request_id,conversation_id,'closed',$2 FROM chat.direct_request_publications WHERE conversation_id=$1 ON CONFLICT(request_id) DO UPDATE SET consent='closed',closed_at=EXCLUDED.closed_at")
            .bind(parsed.conversation_id).bind(authority.trusted_instant().datetime()).execute(&mut **transaction).await?;
    }
    let event_position = applied.event_positions.first().copied();
    if event_position.is_none() {
        return Err(LeaveFacadeError::InvalidCanonicalMaterial);
    }
    Ok(LeaveTransactionOutcome {
        response_bytes,
        status: OK,
        event_position,
        completion: Some(LeaveCompletion {
            authority,
            scope_authority,
            completion,
        }),
    })
}

async fn hydrate_terminal_recovery_packages(
    transaction: &mut Transaction<'_, Postgres>,
    aggregate: &LockedConversationStateGuard,
) -> Result<Vec<LockedRecoveryPackageGuard>, LeaveFacadeError> {
    let mut request_ids = aggregate
        .state()
        .recovery_requests()
        .iter()
        .filter(|request| {
            request.status() == crate::chat_protocol::state_machine::RecoveryRequestStatus::Open
        })
        .map(|request| Uuid::from_bytes(*request.request_id()))
        .collect::<Vec<_>>();
    request_ids.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    let mut packages = Vec::with_capacity(request_ids.len());
    for request_id in request_ids {
        let package =
            hydrate_locked_reserved_recovery_package(transaction, aggregate.head(), request_id)
                .await
                .map_err(|error| match error {
                    RecoveryPackageHydrationError::Database(error) => {
                        LeaveFacadeError::Database(error)
                    }
                    _ => LeaveFacadeError::InvalidCanonicalMaterial,
                })?;
        packages.push(package);
    }
    Ok(packages)
}

fn hydration_plan_request(
    aggregate: &crate::chat_protocol::repository::core::LockedConversationStateGuard,
    entry: crate::chat_protocol::transcript::VerifiedControlEntry,
    registration: crate::chat_protocol::state_machine::LockedRegistrationProjection,
) -> Result<crate::chat_protocol::state_machine::PlannedTransition, LeaveFacadeError> {
    HydrationAuthority::from_locked_conversation(aggregate)?
        .plan_leave_request_entry(aggregate, entry, registration)
        .map_err(Into::into)
}

#[derive(Clone, Copy)]
struct ParsedMutation {
    kind: SignedMutationKind,
    conversation_id: Uuid,
    prior: Option<PublicGroupSnapshotCoordinate>,
    leave_request_id: Option<Uuid>,
}

impl ParsedMutation {
    fn parse(mutation: &VerifiedSignedMutation) -> Result<Self, LeaveFacadeError> {
        let body = match mutation.projection() {
            VerifiedMutationProjection::LeaveRequest(v) => v.body(),
            VerifiedMutationProjection::ZeroLeafLeave(v) => v.body(),
            VerifiedMutationProjection::LeaveCancellation(v) => v.body(),
            VerifiedMutationProjection::ConversationClose(v) => v.body(),
            _ => return Err(LeaveFacadeError::UnsupportedMutation),
        };
        // A close is one signed transition: as `parse_submit_transition` binds
        // every other one, its idempotency key is its transition id, the one id
        // a pending request's close decision slot names it by.
        if mutation.kind() == SignedMutationKind::ConversationClose
            && uuid_field(&body, "idempotencyKey")? != uuid_field(&body, "transitionId")?
        {
            return Err(LeaveFacadeError::IdempotencyKeyMismatch);
        }
        let conversation_id = if mutation.kind() == SignedMutationKind::LeaveCancellation {
            uuid_field(&body, "conversationId")?
        } else {
            uuid_field(&object_field(&body, "prior")?, "conversationId")?
        };
        let prior = (mutation.kind() != SignedMutationKind::LeaveCancellation)
            .then(|| coordinate_field(&body, "prior"))
            .transpose()?;
        let leave_request_id = (mutation.kind() == SignedMutationKind::LeaveCancellation)
            .then(|| uuid_field(&body, "leaveRequestId"))
            .transpose()?;
        Ok(Self {
            kind: mutation.kind(),
            conversation_id,
            prior,
            leave_request_id,
        })
    }
}

async fn discover_scope(
    transaction: &mut Transaction<'_, Postgres>,
    authority: &VerifiedChatDeviceRequest,
    conversation_id: Uuid,
) -> Result<CanonicalLockScope, LeaveFacadeError> {
    let actor_did = authority.subject().as_str();
    let actor_device = Uuid::from_bytes(*authority.device_id().as_bytes());
    let conversation_kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(&mut **transaction)
            .await?;
    if conversation_kind.as_deref() == Some("channel") {
        let seed = CanonicalLockScope::new(
            vec![actor_did.to_owned()],
            vec![CanonicalDeviceIdentity::new(actor_did, actor_device)],
        )?;
        return discover_conversation_event_lock_scope(
            transaction,
            conversation_id,
            &seed,
            &[],
            false,
        )
        .await
        .map_err(Into::into);
    }
    let principals: Vec<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.participants WHERE conversation_id=$1 AND current_membership ORDER BY convert_to(user_did,'UTF8')",
    ).bind(conversation_id).fetch_all(&mut **transaction).await?;
    let devices: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT device.user_did, device.device_id FROM chat.devices device JOIN chat.participants p ON p.user_did=device.user_did WHERE p.conversation_id=$1 AND p.current_membership UNION SELECT $2::text,$3::uuid ORDER BY 1,2",
    ).bind(conversation_id).bind(actor_did).bind(actor_device).fetch_all(&mut **transaction).await?;
    let seed = CanonicalLockScope::new(
        principals,
        devices
            .into_iter()
            .map(|(did, device_id)| CanonicalDeviceIdentity::new(did, device_id))
            .collect(),
    )?;
    // Closing also terminalizes historical schedules; their exact recipients
    // must be locked even when their account no longer belongs to the chat.
    let include_historical = authority
        .mutation()
        .is_some_and(|mutation| mutation.kind() == SignedMutationKind::ConversationClose);
    discover_conversation_event_lock_scope(
        transaction,
        conversation_id,
        &seed,
        &[],
        include_historical,
    )
    .await
    .map_err(Into::into)
}

fn uuid_field(
    object: &crate::chat_protocol::transcript::ClosedObjectRef<'_>,
    name: &str,
) -> Result<Uuid, LeaveFacadeError> {
    match object.get(name) {
        Some(CanonicalValueRef::Uuid(value)) => {
            Uuid::parse_str(value.as_str()).map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)
        }
        _ => Err(LeaveFacadeError::InvalidCanonicalMaterial),
    }
}

fn object_field<'a>(
    object: &'a crate::chat_protocol::transcript::ClosedObjectRef<'a>,
    name: &str,
) -> Result<crate::chat_protocol::transcript::ClosedObjectRef<'a>, LeaveFacadeError> {
    match object.get(name) {
        Some(CanonicalValueRef::Object(value)) => Ok(value),
        _ => Err(LeaveFacadeError::InvalidCanonicalMaterial),
    }
}

fn coordinate_field(
    object: &crate::chat_protocol::transcript::ClosedObjectRef<'_>,
    name: &str,
) -> Result<PublicGroupSnapshotCoordinate, LeaveFacadeError> {
    let value = object_field(object, name)?;
    let bytes = |field| -> Result<[u8; 32], LeaveFacadeError> {
        match value.get(field) {
            Some(CanonicalValueRef::Bytes(v)) => v
                .try_into()
                .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial),
            _ => Err(LeaveFacadeError::InvalidCanonicalMaterial),
        }
    };
    let integer = |field| -> Result<u64, LeaveFacadeError> {
        match value.get(field) {
            Some(CanonicalValueRef::Integer(v)) => Ok(v),
            _ => Err(LeaveFacadeError::InvalidCanonicalMaterial),
        }
    };
    let lifecycle = match value.get("lifecycle") {
        Some(CanonicalValueRef::Text("active")) => PublicGroupSnapshotLifecycle::Active,
        Some(CanonicalValueRef::Text("superseded")) => PublicGroupSnapshotLifecycle::Superseded,
        _ => return Err(LeaveFacadeError::InvalidCanonicalMaterial),
    };
    Ok(PublicGroupSnapshotCoordinate::new(
        uuid_field(&value, "conversationId")?.into_bytes(),
        integer("generation")?,
        integer("stateVersion")?,
        bytes("groupId")?,
        integer("epoch")?,
        bytes("groupContextHash")?,
        bytes("confirmationTag")?,
        lifecycle,
    ))
}

fn build_entry(
    authority: &VerifiedChatDeviceRequest,
    mutation: &VerifiedSignedMutation,
    aggregate: &crate::chat_protocol::repository::core::LockedConversationStateGuard,
    parsed: ParsedMutation,
    entry_id: CanonicalUuidV4,
    signing_key: &[u8],
) -> Result<crate::chat_protocol::transcript::VerifiedControlEntry, LeaveFacadeError> {
    let server_fields = if parsed.kind == SignedMutationKind::ConversationClose {
        let retired = match mutation.projection() {
            VerifiedMutationProjection::ConversationClose(value) => {
                coordinate_field(&value.body(), "retired")?
            }
            _ => return Err(LeaveFacadeError::UnsupportedMutation),
        };
        let tombstone = json!({"closedAt":authority.trusted_instant().as_canonical().as_str(),"closedByDeviceId":authority.device_id().as_str(),"closedByDid":authority.subject().as_str(),"conversationId":parsed.conversation_id.hyphenated().to_string(),"conversationKind":match aggregate.state().kind(){ConversationKind::Direct=>"direct",ConversationKind::Group=>"group",ConversationKind::Channel=>"channel"},"retired":coordinate_json(&retired)?,"terminalSeq":aggregate.head().next_entry_seq()});
        CanonicalControlServerFields::decode(
            ControlEntryKind::ConversationClose,
            serde_json::to_vec(&json!({"tombstone":tombstone}))
                .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?
                .as_slice(),
        )
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?
    } else {
        CanonicalControlServerFields::empty(match parsed.kind {
            SignedMutationKind::LeaveRequest => ControlEntryKind::LeaveRequest,
            SignedMutationKind::ZeroLeafLeave => ControlEntryKind::ZeroLeafLeave,
            SignedMutationKind::LeaveCancellation => ControlEntryKind::LeaveCancellation,
            _ => return Err(LeaveFacadeError::UnsupportedMutation),
        })
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?
    };
    let verified = crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
        mutation
            .accepted_wrapper_bytes()
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?,
        signing_key,
    )
    .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    build_verified_control_entry(
        verified,
        authority.endpoint(),
        entry_id,
        CanonicalUuidV4::parse(&parsed.conversation_id.hyphenated().to_string())
            .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?,
        aggregate.head().next_entry_seq(),
        authority.trusted_instant(),
        server_fields,
    )
    .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)
}

fn coordinate_json(coordinate: &PublicGroupSnapshotCoordinate) -> Result<Value, LeaveFacadeError> {
    Ok(
        json!({"conversationId":Uuid::from_bytes(*coordinate.conversation_id()).hyphenated().to_string(),"generation":coordinate.generation(),"stateVersion":coordinate.state_version(),"groupId":STANDARD.encode(coordinate.group_id()),"epoch":coordinate.epoch(),"groupContextHash":STANDARD.encode(coordinate.group_context_hash()),"confirmationTag":STANDARD.encode(coordinate.confirmation_tag()),"lifecycle":match coordinate.lifecycle(){PublicGroupSnapshotLifecycle::Active=>"active",PublicGroupSnapshotLifecycle::Superseded=>"superseded"}}),
    )
}

fn response_coordinate_json(
    coordinate: &PublicGroupSnapshotCoordinate,
) -> Result<Value, LeaveFacadeError> {
    let mut value = coordinate_json(coordinate)?;
    // Closed-union DTO decoding goes through structured ATProto Data, whose
    // byte fields require the explicit JSON bytes representation.
    for field in ["groupId", "groupContextHash", "confirmationTag"] {
        value[field] = json!({"$bytes": value[field].clone()});
    }
    Ok(value)
}

fn response_for_plan(
    plan: &crate::chat_protocol::state_machine::ConversationPersistencePlan,
    entry_json: &[u8],
    parsed: ParsedMutation,
) -> Result<Vec<u8>, LeaveFacadeError> {
    let entry: Value = serde_json::from_slice(entry_json)
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    let body = match parsed.kind {
        SignedMutationKind::LeaveRequest => {
            let request = plan.effects().leave_request_changes().iter().find_map(|change| matches!((change.before(),change.after()),(None,Some(after)) if after.status()==LeaveRequestStatus::Pending).then(||change.after()).flatten()).ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
            json!({"result":{"$type":"blue.catbird.chat.defs#durableLeaveRequestResult","leaveRequest":leave_view_json(parsed.conversation_id,request)?,"entry":entry}})
        }
        SignedMutationKind::LeaveCancellation => {
            let request = plan.effects().leave_request_changes().iter().find_map(|change| matches!((change.before(),change.after()),(Some(before),Some(after)) if before.status()==LeaveRequestStatus::Pending && after.status()==LeaveRequestStatus::Cancelled).then(||change.after()).flatten()).ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
            json!({"leaveRequest":leave_view_json(parsed.conversation_id,request)?,"entry":entry})
        }
        SignedMutationKind::ZeroLeafLeave => {
            json!({"result":{"$type":"blue.catbird.chat.defs#zeroLeafLeaveResult","coordinates":response_coordinate_json(plan.successor_coordinate().ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?)?,"entry":entry}})
        }
        SignedMutationKind::ConversationClose => {
            json!({"result":{"tombstone":entry.get("tombstone").ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?,"entry":entry}})
        }
        _ => return Err(LeaveFacadeError::UnsupportedMutation),
    };
    fn encode<T: serde::de::DeserializeOwned + petrel_core::ToValue>(
        endpoint: &str,
        value: serde_json::Value,
    ) -> serde_json::Result<Vec<u8>> {
        use catbird_server::chat_protocol::retained_json::{decode_output, encode_output};
        let dto: T = decode_output(endpoint, value)?;
        encode_output(endpoint, &dto)
    }
    use catbird_server::blue_catbird::chat;
    let valid = match parsed.kind {
        SignedMutationKind::LeaveRequest | SignedMutationKind::ZeroLeafLeave => {
            encode::<chat::request_leave::Output>("blue.catbird.chat.requestLeave", body)
        }
        SignedMutationKind::LeaveCancellation => {
            encode::<chat::cancel_leave::Output>("blue.catbird.chat.cancelLeave", body)
        }
        SignedMutationKind::ConversationClose => {
            encode::<chat::close_conversation::Output>("blue.catbird.chat.closeConversation", body)
        }
        _ => return Err(LeaveFacadeError::UnsupportedMutation),
    }
    .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    // Generated DTO serialization is the response byte authority. Its field
    // order differs from serde_json::Value even for the same valid object.
    Ok(valid)
}

fn leave_view_json(
    conversation_id: Uuid,
    request: &crate::chat_protocol::state_machine::LeaveRequest,
) -> Result<Value, LeaveFacadeError> {
    let requester = request.requester();
    let requester_did = std::str::from_utf8(requester.principal().as_bytes())
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    let at = |millis| {
        Utc.timestamp_millis_opt(millis)
            .single()
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)
    };
    Ok(
        json!({"leaveRequestId":Uuid::from_bytes(*request.request_id()).hyphenated().to_string(),"conversationId":conversation_id.hyphenated().to_string(),"requesterDid":requester_did,"requesterDeviceId":Uuid::from_bytes(*requester.device_id()).hyphenated().to_string(),"prior":response_coordinate_json(request.bound_coordinate())?,"status":match request.status(){LeaveRequestStatus::Pending=>"pending",LeaveRequestStatus::Fulfilled=>"fulfilled",LeaveRequestStatus::Cancelled=>"cancelled",LeaveRequestStatus::Expired=>"expired",LeaveRequestStatus::Stale=>"stale"},"requestedAt":at(request.received_at().unix_millis())?.to_rfc3339_opts(SecondsFormat::Millis,true),"expiresAt":at(request.expires_at().unix_millis())?.to_rfc3339_opts(SecondsFormat::Millis,true)}),
    )
}

async fn lock_leave_replay_post_state(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &LockedSignedOperationReplayAuthority,
) -> Result<LeaveReplayPostStateProof, LeaveFacadeError> {
    let mutation = locked.authority().mutation();
    let parsed = ParsedMutation::parse(mutation)?;
    let accepted = mutation
        .accepted_wrapper_bytes()
        .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
    type RowTuple721 = (Uuid, i64, Vec<u8>, Vec<u8>, Vec<u8>);
    let entry: Option<RowTuple721> = sqlx::query_as("SELECT entry_id,seq,accepted_payload_bytes,accepted_payload_sha256,signed_request_bytes FROM chat.entries WHERE conversation_id=$1 AND signed_request_bytes=$2 FOR SHARE").bind(parsed.conversation_id).bind(accepted).fetch_optional(&mut **transaction).await?;
    if entry.is_none() && parsed.kind == SignedMutationKind::ConversationClose {
        let head_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id=$1)",
        )
        .bind(parsed.conversation_id)
        .fetch_one(&mut **transaction)
        .await?;
        if head_exists {
            return Err(LeaveFacadeError::InvalidCanonicalMaterial);
        }
        let completed =
            super::auth::load_signed_operation_replay_completion(transaction, locked.authority())
                .await?
                .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        let response: Value = serde_json::from_slice(completed.response_bytes())
            .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
        let resp_entry = response
            .pointer("/result/entry")
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        let entry_id = resp_entry
            .get("entryId")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        let seq = resp_entry
            .get("seq")
            .and_then(Value::as_i64)
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        let generation = resp_entry
            .pointer("/signedRequest/body/retired/generation")
            .and_then(Value::as_i64)
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        let state_version = resp_entry
            .pointer("/signedRequest/body/retired/stateVersion")
            .and_then(Value::as_i64)
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        if seq <= 0
            || resp_entry
                .get("conversationId")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                != Some(parsed.conversation_id)
        {
            return Err(LeaveFacadeError::InvalidCanonicalMaterial);
        }
        return LeaveReplayPostStateProof::new(
            locked,
            &completed,
            entry_id,
            seq,
            generation,
            state_version,
        )
        .ok_or(LeaveFacadeError::InvalidCanonicalMaterial);
    }
    let (entry_id, seq, accepted_payload, accepted_payload_sha256, signed_request_bytes) =
        entry.ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
    if signed_request_bytes != accepted
        || accepted_payload_sha256.as_slice() != Sha256::digest(&accepted_payload).as_slice()
    {
        return Err(LeaveFacadeError::InvalidCanonicalMaterial);
    }
    let head: Option<(String,i64,i64,i64)> = sqlx::query_as("SELECT lifecycle,current_generation,current_state_version,next_entry_seq FROM chat.conversations WHERE conversation_id=$1 FOR SHARE").bind(parsed.conversation_id).fetch_optional(&mut **transaction).await?;
    let (lifecycle, generation, state_version, next_seq) =
        head.ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
    // A completed request/cancellation/zero-leaf operation remains replayable
    // after a later close supersedes the conversation.  The retained entry,
    // operation completion, and request row below are the immutable linkage;
    // only a close replay itself requires the terminal head.
    let lifecycle_is_valid = if parsed.kind == SignedMutationKind::ConversationClose {
        lifecycle == "superseded"
    } else {
        matches!(lifecycle.as_str(), "active" | "superseded")
    };
    if !lifecycle_is_valid || seq <= 0 || next_seq <= seq {
        return Err(LeaveFacadeError::InvalidCanonicalMaterial);
    }
    if let Some(request_id) = parsed
        .leave_request_id
        .or_else(|| match mutation.projection() {
            VerifiedMutationProjection::LeaveRequest(value) => {
                Uuid::parse_str(value.leave_request_id().as_str()).ok()
            }
            _ => None,
        })
    {
        let row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT leave_request_id, conversation_id, status FROM chat.leave_requests WHERE leave_request_id=$1 FOR SHARE",
        )
        .bind(request_id)
        .fetch_optional(&mut **transaction)
        .await?;
        let (stored_id, stored_conversation, status) =
            row.ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
        if stored_id != request_id
            || stored_conversation != parsed.conversation_id
            || !matches!(
                status.as_str(),
                "pending" | "fulfilled" | "cancelled" | "expired" | "stale"
            )
            || (parsed.kind == SignedMutationKind::LeaveCancellation && status != "cancelled")
        {
            return Err(LeaveFacadeError::InvalidCanonicalMaterial);
        }
    }
    let completed =
        super::auth::load_signed_operation_replay_completion(transaction, locked.authority())
            .await?
            .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)?;
    let response: Value = serde_json::from_slice(completed.response_bytes())
        .map_err(|_| LeaveFacadeError::InvalidCanonicalMaterial)?;
    if !response_contains_entry(&response, entry_id) {
        return Err(LeaveFacadeError::InvalidCanonicalMaterial);
    }
    LeaveReplayPostStateProof::new(locked, &completed, entry_id, seq, generation, state_version)
        .ok_or(LeaveFacadeError::InvalidCanonicalMaterial)
}

fn response_contains_entry(value: &Value, entry_id: Uuid) -> bool {
    match value {
        Value::Object(object) => {
            object
                .get("entryId")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
                == Some(entry_id)
                || object
                    .values()
                    .any(|value| response_contains_entry(value, entry_id))
        }
        Value::Array(values) => values
            .iter()
            .any(|value| response_contains_entry(value, entry_id)),
        _ => false,
    }
}

pub(in crate::chat_protocol::repository) struct LeaveReplayPostStateProof {
    transaction_id: Box<str>,
    operation_id: Uuid,
    principal_did: Box<str>,
    endpoint_nsid: Box<str>,
    mutation_kind: SignedMutationKind,
    request_digest: [u8; 32],
    accepted_request_sha256: [u8; 32],
    signature: [u8; 64],
    post_state_digest: [u8; 32],
    expected_status: i32,
    expected_response_sha256: [u8; 32],
    seal: [u8; 32],
}

impl LeaveReplayPostStateProof {
    fn new(
        locked: &LockedSignedOperationReplayAuthority,
        completed: &super::auth::CompletedIdempotentResponse,
        entry_id: Uuid,
        seq: i64,
        generation: i64,
        state_version: i64,
    ) -> Option<Self> {
        let authority = locked.authority();
        let operation_id = authority.repository_receipt().operation_id()?;
        let mut digest = Sha256::new();
        digest.update(b"CATBIRD-CHAT-LEAVE-REPLAY-POST-STATE\0");
        digest.update(completed.response_bytes());
        digest.update(entry_id.as_bytes());
        digest.update(seq.to_be_bytes());
        digest.update(generation.to_be_bytes());
        digest.update(state_version.to_be_bytes());
        let post = digest.finalize().into();
        let mut seal = Sha256::new();
        seal.update(b"CATBIRD-CHAT-LEAVE-REPLAY-SEAL\0");
        seal.update(locked.transaction_id().as_bytes());
        seal.update(operation_id.as_bytes());
        seal.update(post);
        seal.update(completed.status().to_be_bytes());
        seal.update(completed.response_sha256());
        Some(Self {
            transaction_id: locked.transaction_id().to_owned().into_boxed_str(),
            operation_id,
            principal_did: authority.subject().as_str().to_owned().into_boxed_str(),
            endpoint_nsid: authority.endpoint().as_str().to_owned().into_boxed_str(),
            mutation_kind: authority.mutation().kind(),
            request_digest: *authority.mutation().request_digest(),
            accepted_request_sha256: <[u8; 32]>::from(Sha256::digest(
                authority.mutation().accepted_wrapper_bytes()?,
            )),
            signature: *authority.mutation().signature(),
            post_state_digest: post,
            expected_status: completed.status(),
            expected_response_sha256: *completed.response_sha256(),
            seal: seal.finalize().into(),
        })
    }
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
    pub(in crate::chat_protocol::repository) fn expected_response_status(&self) -> i32 {
        self.expected_status
    }
    pub(in crate::chat_protocol::repository) fn expected_response_sha256(&self) -> &[u8; 32] {
        &self.expected_response_sha256
    }
    pub(in crate::chat_protocol::repository) fn validates_seal(&self) -> bool {
        self.seal != [0; 32]
    }
}

#[cfg(all(
    feature = "chat-protocol-production-proof",
    not(feature = "server-bin")
))]
pub(crate) async fn discover_control_scope_for_proof(
    transaction: &mut Transaction<'_, Postgres>,
    authority: &VerifiedChatDeviceRequest,
    conversation_id: Uuid,
) -> Result<CanonicalLockScope, String> {
    discover_scope(transaction, authority, conversation_id)
        .await
        .map_err(|e| format!("leave scope: {e:?}"))
}
