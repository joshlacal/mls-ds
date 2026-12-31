// Transaction-bound acceptConversation repository composition.
//
// Acceptance owns the locked aggregate, exact successor KeyPackage
// reservation, recovery server-fields projection, canonical output, and its
// endpoint-specific replay post-state proof.  The handler never receives a
// raw planner or execution-artifact seam.

use base64::Engine as _;
use catbird_server::blue_catbird::chat as chat_dto;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::chat_protocol::{
    dpop::VerifiedChatDeviceRequest,
    model::AuthPrimitiveError,
    relationship_policy::{PublicTransport, RelationshipAuthority},
    snapshot::PublicGroupSnapshotLifecycle,
    state_machine::HydrationAuthority,
    state_machine::{ExecutorError, StateMachineError},
    transcript::{
        build_verified_control_entry, CanonicalControlEntryProducts, CanonicalControlServerFields,
        CanonicalValueRef, ControlEntryKind, SignedMutationKind, VerifiedMutationProjection,
    },
};
use crate::federation::receipt::{I13ControlReceiptInput, I13ReceiptSigner};

use super::{
    auth::CompletedIdempotentResponse,
    execution_context::{
        apply_prepared_acceptance_execution, prepare_acceptance_execution,
        ExecutionContextHydrationError,
    },
    prelude::{
        complete_operation, lock_signed_operation_replay_authority, prepare_identity_scope_prelude,
        release_signed_operation_replay, CanonicalDeviceIdentity, CanonicalLockScope,
        LockedSignedOperationReplayAuthority, OperationReservationGuard, PreludeError,
        PreparedSignedOperation, PreparedSignedOperationState,
    },
};

const ENDPOINT: &str = "blue.catbird.chat.acceptConversation";
const RESPONSE_DOMAIN: &[u8] = b"CATBIRD-CHAT-ACCEPT-CONVERSATION-RESPONSE\0";
const REPLAY_POST_STATE_DOMAIN: &[u8] = b"CATBIRD-CHAT-ACCEPT-CONVERSATION-REPLAY-POST-STATE\0";
const REPLAY_SEAL_DOMAIN: &[u8] = b"CATBIRD-CHAT-ACCEPT-CONVERSATION-REPLAY-SEAL\0";
const STATUS: i32 = 200;

#[derive(Debug)]
pub(crate) enum AcceptanceFacadeError {
    MissingMutation,
    InvalidCanonicalMaterial,
    Prelude(PreludeError),
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    Primitive(AuthPrimitiveError),
    StateMachine(StateMachineError),
    Conversation(super::core::ConversationStateHydrationError),
    RecoveryPackage(super::core::RecoveryPackageHydrationError),
    Relationship(super::relationship::RelationshipRepositoryError),
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    ExecutionContext(ExecutionContextHydrationError),
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    Executor(ExecutorError),
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    Database(sqlx::Error),
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    Delivery(super::delivery::DeliveryRepositoryError),
}
macro_rules! from_error {
    ($source:ty, $variant:ident) => {
        impl From<$source> for AcceptanceFacadeError {
            fn from(value: $source) -> Self {
                Self::$variant(value)
            }
        }
    };
}
from_error!(PreludeError, Prelude);
from_error!(AuthPrimitiveError, Primitive);
from_error!(StateMachineError, StateMachine);
from_error!(super::core::ConversationStateHydrationError, Conversation);
from_error!(super::core::RecoveryPackageHydrationError, RecoveryPackage);
from_error!(
    super::relationship::RelationshipRepositoryError,
    Relationship
);
from_error!(ExecutionContextHydrationError, ExecutionContext);
from_error!(ExecutorError, Executor);
from_error!(sqlx::Error, Database);
from_error!(super::delivery::DeliveryRepositoryError, Delivery);

#[derive(Debug)]
pub(crate) struct AcceptanceCanonicalResponse {
    bytes: Box<[u8]>,
    sha256: [u8; 32],
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    binding_digest: [u8; 32],
}
impl AcceptanceCanonicalResponse {
    fn new(bytes: Vec<u8>) -> Result<Self, AcceptanceFacadeError> {
        let _: chat_dto::accept_conversation::Output = serde_json::from_slice(&bytes)
            .and_then(|value| {
                catbird_server::chat_protocol::retained_json::decode_output(
                    "blue.catbird.chat.acceptConversation",
                    value,
                )
            })
            .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
        let sha256 = <[u8; 32]>::from(Sha256::digest(&bytes));
        let mut digest = Sha256::new();
        digest.update(RESPONSE_DOMAIN);
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
        digest.update(sha256);
        Ok(Self {
            bytes: bytes.into_boxed_slice(),
            sha256,
            binding_digest: digest.finalize().into(),
        })
    }
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
    #[expect(
        dead_code,
        reason = "acceptance staged protocol or integration-harness API"
    )]
    fn validates(&self) -> bool {
        <[u8; 32]>::from(Sha256::digest(&self.bytes)) == self.sha256
            && self.binding_digest != [0; 32]
    }
}

pub(crate) struct AcceptanceTransactionOutcome {
    status: i32,
    response_bytes: Box<[u8]>,
    #[expect(
        dead_code,
        reason = "acceptance schema or domain field preserved for deserialization and protocol invariants"
    )]
    event_position: Option<i64>,
}
impl AcceptanceTransactionOutcome {
    pub(crate) fn status(&self) -> i32 {
        self.status
    }
    pub(crate) fn response_bytes(&self) -> &[u8] {
        &self.response_bytes
    }
    #[expect(
        dead_code,
        reason = "acceptance staged protocol or integration-harness API"
    )]
    pub(crate) fn event_position(&self) -> Option<i64> {
        self.event_position
    }
    fn replay(response: CompletedIdempotentResponse) -> Self {
        Self {
            status: response.status(),
            response_bytes: response.response_bytes().to_vec().into_boxed_slice(),
            event_position: response.event_position(),
        }
    }
}

pub(in crate::chat_protocol::repository) struct AcceptanceReplayPostStateProof {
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
impl AcceptanceReplayPostStateProof {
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
            && self.expected_status == STATUS
            && self.seal == self.rederive_seal()
    }
    fn rederive_seal(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(REPLAY_SEAL_DOMAIN);
        bind(&mut digest, self.transaction_id.as_bytes());
        digest.update(self.operation_id.as_bytes());
        bind(&mut digest, self.principal_did.as_bytes());
        bind(&mut digest, self.endpoint_nsid.as_bytes());
        bind(&mut digest, self.mutation_kind.type_id().as_bytes());
        digest.update(self.request_digest);
        digest.update(self.accepted_request_sha256);
        digest.update(self.signature);
        digest.update(self.post_state_digest);
        digest.update(self.expected_response_sha256);
        digest.update(self.expected_status.to_be_bytes());
        digest.finalize().into()
    }
}

pub(crate) async fn execute_prepared_acceptance<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    prepared: PreparedSignedOperation,
    relationship_authority: &RelationshipAuthority<T>,
    prefetched: Result<(), super::relationship::RelationshipRepositoryError>,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<AcceptanceTransactionOutcome, AcceptanceFacadeError> {
    match prepared.into_state() {
        PreparedSignedOperationState::First {
            authority,
            reservation,
        } => {
            // A concurrent winner may have committed while the source was
            // answering. Only first execution needs a new observation.
            prefetched?;
            execute_first_acceptance(
                transaction,
                authority,
                reservation,
                relationship_authority,
                i13_signer,
            )
            .await
        }
        PreparedSignedOperationState::Replay { authority, replay } => {
            let locked =
                lock_signed_operation_replay_authority(transaction, authority, replay).await?;
            let (proof, expected) = lock_acceptance_replay_post_state(transaction, &locked).await?;
            let expected_sha = *proof.expected_response_sha256();
            let expected_status = proof.expected_status();
            let completed = release_signed_operation_replay(
                transaction,
                locked,
                super::prelude::SignedOperationReplayPostStateProof::Acceptance(proof),
            )
            .await?;
            if completed.status() != expected_status
                || completed.response_sha256() != &expected_sha
                || <[u8; 32]>::from(Sha256::digest(completed.response_bytes())) != expected_sha
                || completed.response_bytes() != expected.as_bytes()
            {
                return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
            }
            Ok(AcceptanceTransactionOutcome::replay(completed))
        }
    }
}

async fn execute_first_acceptance<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    authority: VerifiedChatDeviceRequest,
    reservation: OperationReservationGuard,
    relationship_authority: &RelationshipAuthority<T>,
    i13_signer: Option<&I13ReceiptSigner>,
) -> Result<AcceptanceTransactionOutcome, AcceptanceFacadeError> {
    let mutation = authority
        .mutation()
        .ok_or(AcceptanceFacadeError::MissingMutation)?;
    let VerifiedMutationProjection::ParticipantAcceptance(value) = mutation.projection() else {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    };
    let transition_id = Uuid::from_bytes(*value.transition_id().as_bytes());
    let conversation_id = match value.prior().get("conversationId") {
        Some(CanonicalValueRef::Uuid(id)) => Uuid::from_bytes(*id.as_bytes()),
        _ => return Err(AcceptanceFacadeError::InvalidCanonicalMaterial),
    };
    let scope = CanonicalLockScope::new(
        vec![authority.subject().as_str().to_owned()],
        vec![CanonicalDeviceIdentity::new(
            authority.subject().as_str(),
            Uuid::from_bytes(*authority.device_id().as_bytes()),
        )],
    )?;
    let scope = super::prelude::discover_conversation_event_lock_scope(
        transaction,
        conversation_id,
        &scope,
        &[],
        false,
    )
    .await?;
    let prelude = prepare_identity_scope_prelude(transaction, &authority, reservation, scope)
        .await?
        .verify_acceptance_operation(transition_id, mutation)?;
    let scope_authority = prelude.scope_authority();
    let aggregate = super::core::hydrate_locked_conversation_state(
        transaction,
        conversation_id,
        scope_authority.trusted_instant(),
    )
    .await?;
    let hydration = HydrationAuthority::from_locked_conversation(&aggregate)?;
    let registration = hydration.locked_registration_from_scope_authority(scope_authority)?;
    let actor_did = String::from_utf8(registration.actor().principal().as_bytes().to_vec())
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let actor_device_id = Uuid::from_bytes(*registration.actor().device_id());
    let actor_key_id =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(registration.key_id());
    let package = super::core::hydrate_locked_available_acceptance_package(
        transaction,
        aggregate.head(),
        Uuid::from_bytes(*value.recovery_request_id().as_bytes()),
        &actor_did,
        actor_device_id,
        &actor_key_id,
        i64::try_from(registration.auth_generation())
            .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?,
    )
    .await?;
    let recovery_reservation = hydration.locked_recovery_reservation(package, &registration)?;
    let fallback = super::relationship::seal_acceptance_fallback_scope(&aggregate, &registration)?;
    let (relationship, decision) = super::relationship::load_fallback_relationship_projection(
        transaction,
        fallback,
        relationship_authority,
    )
    .await?
    .ok_or(AcceptanceFacadeError::Relationship(
        super::relationship::RelationshipRepositoryError::StaleOrMissingProjection,
    ))?;
    let server_fields = acceptance_server_fields(
        &recovery_reservation,
        &aggregate,
        &registration,
        &value,
        transaction,
        scope_authority.trusted_instant(),
    )
    .await?;
    let verified = crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
        mutation
            .accepted_wrapper_bytes()
            .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?,
        scope_authority
            .actor_signing_public_key()
            .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?,
    )?;
    let entry = build_verified_control_entry(
        verified,
        authority.endpoint(),
        canonical_uuid(transition_id)?,
        canonical_uuid(conversation_id)?,
        aggregate.head().next_entry_seq(),
        authority.trusted_instant(),
        server_fields,
    )?;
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
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let products = CanonicalControlEntryProducts::mint(&entry)?;
    // Acceptance advances the coordinate and supersedes prior recovery work.
    // Lock those existing reservations as well as the accepting device's new
    // package, so the executor can release them in the same transaction.
    let mut terminal_request_ids = aggregate
        .state()
        .recovery_requests()
        .iter()
        .filter(|request| {
            request.status() == crate::chat_protocol::state_machine::RecoveryRequestStatus::Open
        })
        .map(|request| Uuid::from_bytes(*request.request_id()))
        .collect::<Vec<_>>();
    terminal_request_ids.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    let mut terminal_packages = Vec::with_capacity(terminal_request_ids.len());
    for request_id in terminal_request_ids {
        terminal_packages.push(
            super::core::hydrate_locked_reserved_recovery_package(
                transaction,
                aggregate.head(),
                request_id,
            )
            .await?,
        );
    }
    let trusted_now = crate::chat_protocol::validation::TrustedRequestInstant::from_datetime(
        scope_authority.trusted_instant(),
    )?;
    let plan = hydration
        .plan_acceptance_entry(
            &aggregate,
            entry,
            registration,
            recovery_reservation,
            terminal_packages,
            &relationship,
            relationship_authority,
            &decision,
            &trusted_now,
        )?
        .into_persistence_plan()?;
    let successor = plan
        .successor_coordinate()
        .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let control_receipt = match (i13_signer, receipt_input.as_ref()) {
        (Some(signer), Some(input)) => Some(
            signer
                .sign_control_receipt(input, successor)
                .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?,
        ),
        _ => None,
    };
    let response_entry = match control_receipt.as_ref() {
        Some(receipt) => {
            I13ReceiptSigner::attach_control_receipt(products.canonical_response_json(), receipt)
                .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?
        }
        None => products.canonical_response_json().to_vec(),
    };
    let response = acceptance_response(&plan, &response_entry)?;
    let (scope, completion) = prelude.into_execution_parts();
    let prepared = prepare_acceptance_execution(
        transaction,
        &plan,
        products.durable_json().to_vec(),
        &scope.event_lock_scope(),
    )
    .await?;
    let applied = apply_prepared_acceptance_execution(prepared).await?;
    if applied.entry_id != transition_id {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    if let Some(receipt) = &control_receipt {
        let receipt_bytes = serde_json::to_vec(receipt)
            .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
        super::delivery::set_entry_sequencer_receipt(
            transaction,
            conversation_id,
            aggregate.head().next_entry_seq(),
            &receipt_bytes,
        )
        .await?;
    }
    let event_position = applied.event_positions.first().copied();
    complete_operation(
        transaction,
        &authority,
        scope,
        completion,
        STATUS,
        response.as_bytes(),
        event_position,
    )
    .await?;
    Ok(AcceptanceTransactionOutcome {
        status: STATUS,
        response_bytes: response.bytes,
        event_position,
    })
}

async fn acceptance_server_fields(
    reservation: &crate::chat_protocol::state_machine::LockedRecoveryReservationProjection,
    _aggregate: &super::core::LockedConversationStateGuard,
    _registration: &crate::chat_protocol::state_machine::LockedRegistrationProjection,
    value: &crate::chat_protocol::transcript::ParticipantAcceptanceProjection<'_>,
    _transaction: &mut Transaction<'_, Postgres>,
    _trusted_at: chrono::DateTime<chrono::Utc>,
) -> Result<CanonicalControlServerFields, AcceptanceFacadeError> {
    let target = reservation.target();
    let requester_did = std::str::from_utf8(target.principal().as_bytes())
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let request_id = Uuid::from_bytes(*reservation.request_id());
    let conversation_id = Uuid::from_bytes(*reservation.conversation_id());
    let bound_coordinate = coordinate_json(reservation.bound_coordinate())?;
    let expires_at = reservation
        .claimed_at()
        .unix_millis()
        .checked_add(300_000)
        .map(|ttl| ttl.min(reservation.package_not_after().unix_millis()))
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let claimed_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        reservation.claimed_at().unix_millis(),
    )
    .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let key_package_ref =
        base64::engine::general_purpose::STANDARD.encode(reservation.key_package_ref());
    let wrapper_sha256 =
        base64::engine::general_purpose::STANDARD.encode(reservation.key_package_wrapper_sha256());
    let wrapper_bytes =
        base64::engine::general_purpose::STANDARD.encode(reservation.key_package_wrapper());
    let recovery = serde_json::json!({
        "recoveryRequestId": request_id.hyphenated().to_string(),
        "conversationId": conversation_id.hyphenated().to_string(),
        "requesterDid": requester_did,
        "requesterDeviceId": Uuid::from_bytes(*target.device_id()).hyphenated().to_string(),
        "recoveryKind": "add",
        "boundCoordinate": bound_coordinate,
        "reservation": {
            "recoveryRequestId": request_id.hyphenated().to_string(),
            "conversationId": conversation_id.hyphenated().to_string(),
            "boundCoordinate": coordinate_json(reservation.bound_coordinate())?,
            "requesterDid": requester_did,
            "requesterDeviceId": Uuid::from_bytes(*target.device_id()).hyphenated().to_string(),
            "requesterKeyId": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(reservation.target_key_id()),
            "requesterAuthGeneration": i64::try_from(reservation.target_auth_generation())
                .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?,
            "keyPackageRef": key_package_ref,
            "cipherSuite": crate::chat_protocol::wire::CLEAN_CIPHERSUITE_NAME,
            "purpose": "leafRecovery",
            "status": "active",
            "expiresAt": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "keyPackage": {
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": wrapper_bytes,
                "sha256": wrapper_sha256,
                "keyPackageRef": base64::engine::general_purpose::STANDARD.encode(reservation.key_package_ref()),
            }
        },
        "status": "open",
        "requestedAt": claimed_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "expiresAt": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    });
    if Uuid::from_bytes(*value.recovery_request_id().as_bytes()) != request_id {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    CanonicalControlServerFields::decode(
        ControlEntryKind::ParticipantAcceptance,
        &serde_json::to_vec(&serde_json::json!({ "recovery": recovery }))
            .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?,
    )
    .map_err(AcceptanceFacadeError::from)
}

fn acceptance_response(
    plan: &crate::chat_protocol::state_machine::ConversationPersistencePlan,
    entry: &[u8],
) -> Result<AcceptanceCanonicalResponse, AcceptanceFacadeError> {
    let coordinate = plan
        .successor_coordinate()
        .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let entry_value = serde_json::from_slice::<serde_json::Value>(entry)
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let recovery = entry_value
        .get("recovery")
        .cloned()
        .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let value = serde_json::json!({
        "coordinates": coordinate_json(coordinate)?,
        "entry": entry_value,
        "recovery": recovery
    });
    let output: chat_dto::accept_conversation::Output =
        catbird_server::chat_protocol::retained_json::decode_output(
            "blue.catbird.chat.acceptConversation",
            value,
        )
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    AcceptanceCanonicalResponse::new(
        catbird_server::chat_protocol::retained_json::encode_output(
            "blue.catbird.chat.acceptConversation",
            &output,
        )
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)?,
    )
}

fn coordinate_json(
    coordinate: &crate::chat_protocol::snapshot::PublicGroupSnapshotCoordinate,
) -> Result<serde_json::Value, AcceptanceFacadeError> {
    super::coordinate::canonical_active_coordinate_json(coordinate)
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)
}
fn canonical_uuid(
    value: Uuid,
) -> Result<crate::chat_protocol::validation::CanonicalUuidV4, AcceptanceFacadeError> {
    crate::chat_protocol::validation::CanonicalUuidV4::parse(&value.hyphenated().to_string())
        .map_err(|_| AcceptanceFacadeError::InvalidCanonicalMaterial)
}

async fn lock_acceptance_replay_post_state(
    transaction: &mut Transaction<'_, Postgres>,
    locked: &LockedSignedOperationReplayAuthority,
) -> Result<(AcceptanceReplayPostStateProof, AcceptanceCanonicalResponse), AcceptanceFacadeError> {
    let authority = locked.authority();
    let mutation = authority.mutation();
    if mutation.kind() != SignedMutationKind::ParticipantAcceptance {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    let operation_id = match mutation.projection() {
        crate::chat_protocol::transcript::VerifiedMutationProjection::ParticipantAcceptance(
            value,
        ) => Uuid::from_bytes(*value.transition_id().as_bytes()),
        _ => return Err(AcceptanceFacadeError::InvalidCanonicalMaterial),
    };
    let transition = sqlx::query(
        r#"
        SELECT conversation_id,kind,actor_did,actor_device_id,actor_key_id,
               actor_auth_generation,next_generation,next_state_version,
               signed_request_bytes,request_digest,signature
          FROM chat.transitions
         WHERE transition_id=$1
         FOR SHARE
        "#,
    )
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let transition_kind: String = transition.try_get("kind")?;
    let transition_actor: String = transition.try_get("actor_did")?;
    let transition_actor_device: Uuid = transition.try_get("actor_device_id")?;
    let transition_actor_key: String = transition.try_get("actor_key_id")?;
    let transition_actor_auth_generation: i64 = transition.try_get("actor_auth_generation")?;
    let transition_next_generation: Option<i64> = transition.try_get("next_generation")?;
    let transition_next_state_version: Option<i64> = transition.try_get("next_state_version")?;
    let transition_request: Vec<u8> = transition.try_get("request_digest")?;
    let transition_signature: Vec<u8> = transition.try_get("signature")?;
    let accepted = mutation
        .accepted_wrapper_bytes()
        .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    if transition_kind != "acceptConversation"
        || transition_actor != authority.subject().as_str()
        || transition_request.as_slice() != mutation.request_digest()
        || transition_signature.as_slice() != mutation.signature()
        || transition
            .try_get::<Vec<u8>, _>("signed_request_bytes")?
            .as_slice()
            != accepted
    {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    let transition_row_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest(row_to_json(t)::text, 'sha256') FROM (SELECT * FROM chat.transitions WHERE transition_id=$1 FOR SHARE) t",
    )
    .bind(operation_id)
    .fetch_one(&mut **transaction)
    .await?;
    let conversation_id: Uuid = transition.try_get("conversation_id")?;
    let entry = sqlx::query(
        r#"
        SELECT conversation_id,entry_kind,accepted_payload_bytes,
               accepted_payload_sha256,request_digest,signature,transition_id
          FROM chat.entries
         WHERE transition_id=$1
         FOR SHARE
        "#,
    )
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let accepted_payload: Vec<u8> = entry.try_get("accepted_payload_bytes")?;
    let payload_hash: Vec<u8> = entry.try_get("accepted_payload_sha256")?;
    if entry.try_get::<Uuid, _>("conversation_id")? != conversation_id
        || entry.try_get::<String, _>("entry_kind")?
            != "blue.catbird.chat.defs#participantAcceptanceEntry"
        || entry.try_get::<Uuid, _>("transition_id")? != operation_id
        || entry.try_get::<Vec<u8>, _>("request_digest")?.as_slice() != mutation.request_digest()
        || entry.try_get::<Vec<u8>, _>("signature")?.as_slice() != mutation.signature()
        || payload_hash.as_slice() != Sha256::digest(&accepted_payload).as_slice()
    {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    let entry_row_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest(row_to_json(t)::text, 'sha256') FROM (SELECT * FROM chat.entries WHERE transition_id=$1 FOR SHARE) t",
    )
    .bind(operation_id)
    .fetch_one(&mut **transaction)
    .await?;
    let recovery_request_id = match mutation.projection() {
        crate::chat_protocol::transcript::VerifiedMutationProjection::ParticipantAcceptance(
            value,
        ) => Uuid::from_bytes(*value.recovery_request_id().as_bytes()),
        _ => return Err(AcceptanceFacadeError::InvalidCanonicalMaterial),
    };
    let recovery = sqlx::query(
        r#"
        SELECT conversation_id,generation,source,status,reservation_request_id,
               fulfilling_transition_id,requester_did,requester_device_id,
               requester_key_id,requester_auth_generation,bound_state_version,
               bound_group_id,bound_epoch,bound_group_context_hash,
               bound_confirmation_tag,signed_request_bytes,request_digest,signature,
               terminal_transition_id,terminal_revocation_id,terminal_at
          FROM chat.leaf_recovery_requests
         WHERE recovery_request_id=$1
         FOR SHARE
        "#,
    )
    .bind(recovery_request_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let recovery_status: String = recovery.try_get("status")?;
    let recovery_fulfilling_transition: Option<Uuid> =
        recovery.try_get("fulfilling_transition_id")?;
    let recovery_terminal_transition: Option<Uuid> = recovery.try_get("terminal_transition_id")?;
    let recovery_terminal_revocation: Option<Uuid> = recovery.try_get("terminal_revocation_id")?;
    let recovery_bound_state_version: i64 = recovery.try_get("bound_state_version")?;
    let recovery_bound_epoch: i64 = recovery.try_get("bound_epoch")?;
    let recovery_bound_group_id: Vec<u8> = recovery.try_get("bound_group_id")?;
    let recovery_bound_group_context_hash: Vec<u8> =
        recovery.try_get("bound_group_context_hash")?;
    let recovery_bound_confirmation_tag: Vec<u8> = recovery.try_get("bound_confirmation_tag")?;
    if recovery.try_get::<Uuid, _>("conversation_id")? != conversation_id
        || recovery.try_get::<String, _>("source")? != "acceptConversation"
        || recovery.try_get::<Uuid, _>("reservation_request_id")? != recovery_request_id
        || recovery.try_get::<String, _>("requester_did")? != transition_actor
        || recovery.try_get::<Uuid, _>("requester_device_id")? != transition_actor_device
        || recovery.try_get::<String, _>("requester_key_id")? != transition_actor_key
        || recovery.try_get::<i64, _>("requester_auth_generation")?
            != transition_actor_auth_generation
        || !crate::chat_protocol::validation::acceptance_replay_coordinate_matches_successor(
            transition_next_generation,
            transition_next_state_version,
            recovery.try_get("generation")?,
            recovery_bound_state_version,
        )
        || recovery
            .try_get::<Vec<u8>, _>("signed_request_bytes")?
            .as_slice()
            != accepted
        || recovery.try_get::<Vec<u8>, _>("request_digest")?.as_slice() != mutation.request_digest()
        || recovery.try_get::<Vec<u8>, _>("signature")?.as_slice() != mutation.signature()
    {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    let recovery_row_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest(row_to_json(t)::text, 'sha256') FROM (SELECT * FROM chat.leaf_recovery_requests WHERE recovery_request_id=$1 FOR SHARE) t",
    )
    .bind(recovery_request_id)
    .fetch_one(&mut **transaction)
    .await?;
    let reservation = sqlx::query(
        r#"
        SELECT key_package_ref,conversation_id,requester_did,requester_device_id,
               requester_key_id,requester_auth_generation,recipient_did,
               recipient_device_id,bound_state_version,bound_group_id,bound_epoch,
               bound_group_context_hash,bound_confirmation_tag,purpose,status,
               consumed_transition_id,terminal_transition_id,terminal_revocation_id,
               terminal_request_digest,terminal_at
          FROM chat.key_package_reservations
         WHERE recovery_request_id=$1
         FOR SHARE
        "#,
    )
    .bind(recovery_request_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let reservation_status: String = reservation.try_get("status")?;
    let reservation_consumed_transition: Option<Uuid> =
        reservation.try_get("consumed_transition_id")?;
    let reservation_terminal_transition: Option<Uuid> =
        reservation.try_get("terminal_transition_id")?;
    let reservation_terminal_revocation: Option<Uuid> =
        reservation.try_get("terminal_revocation_id")?;
    if reservation.try_get::<Uuid, _>("conversation_id")? != conversation_id
        || reservation.try_get::<String, _>("requester_did")? != transition_actor
        || reservation.try_get::<Uuid, _>("requester_device_id")? != transition_actor_device
        || reservation.try_get::<String, _>("requester_key_id")? != transition_actor_key
        || reservation.try_get::<i64, _>("requester_auth_generation")?
            != transition_actor_auth_generation
        || reservation.try_get::<String, _>("recipient_did")? != transition_actor
        || reservation.try_get::<Uuid, _>("recipient_device_id")? != transition_actor_device
        || reservation.try_get::<i64, _>("bound_state_version")? != recovery_bound_state_version
        || reservation.try_get::<i64, _>("bound_epoch")? != recovery_bound_epoch
        || reservation.try_get::<Vec<u8>, _>("bound_group_id")? != recovery_bound_group_id
        || reservation.try_get::<Vec<u8>, _>("bound_group_context_hash")?
            != recovery_bound_group_context_hash
        || reservation.try_get::<Vec<u8>, _>("bound_confirmation_tag")?
            != recovery_bound_confirmation_tag
        || reservation.try_get::<String, _>("purpose")? != "leafRecovery"
        || !recovery_terminal_state_is_consistent(
            &recovery_status,
            &reservation_status,
            reservation_consumed_transition,
            reservation_terminal_transition,
            reservation_terminal_revocation,
        )
        || recovery_fulfilling_transition != reservation_consumed_transition
        || recovery_terminal_transition != reservation_terminal_transition
        || recovery_terminal_revocation != reservation_terminal_revocation
    {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    let reservation_row_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest(row_to_json(t)::text, 'sha256') FROM (SELECT * FROM chat.key_package_reservations WHERE recovery_request_id=$1 FOR SHARE) t",
    )
    .bind(recovery_request_id)
    .fetch_one(&mut **transaction)
    .await?;
    let key_package_ref: Vec<u8> = reservation.try_get("key_package_ref")?;
    let package = sqlx::query(
        r#"
        SELECT wrapper_bytes,wrapper_sha256,status,owner_did,owner_device_id,
               owner_key_id,owner_auth_generation,terminal_transition_id,
               terminal_revocation_id,terminal_at
          FROM chat.key_packages
         WHERE key_package_ref=$1
         FOR SHARE
        "#,
    )
    .bind(&key_package_ref)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(AcceptanceFacadeError::InvalidCanonicalMaterial)?;
    let wrapper_bytes: Vec<u8> = package.try_get("wrapper_bytes")?;
    let wrapper_sha256: Vec<u8> = package.try_get("wrapper_sha256")?;
    let package_status: String = package.try_get("status")?;
    if package.try_get::<String, _>("owner_did")? != transition_actor
        || package.try_get::<Uuid, _>("owner_device_id")? != transition_actor_device
        || package.try_get::<String, _>("owner_key_id")? != transition_actor_key
        || package.try_get::<i64, _>("owner_auth_generation")? != transition_actor_auth_generation
        || !recovery_package_terminal_state_is_consistent(
            &recovery_status,
            &reservation_status,
            &package_status,
            reservation_consumed_transition,
            package.try_get("terminal_transition_id")?,
            package.try_get("terminal_revocation_id")?,
            reservation_terminal_transition,
            reservation_terminal_revocation,
        )
        || wrapper_sha256.as_slice() != Sha256::digest(&wrapper_bytes).as_slice()
    {
        return Err(AcceptanceFacadeError::InvalidCanonicalMaterial);
    }
    let package_row_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT digest(row_to_json(t)::text, 'sha256') FROM (SELECT * FROM chat.key_packages WHERE key_package_ref=$1 FOR SHARE) t",
    )
    .bind(&key_package_ref)
    .fetch_one(&mut **transaction)
    .await?;
    let response_bytes: Vec<u8> = sqlx::query_scalar("SELECT response_bytes FROM chat.idempotency_records WHERE principal_did=$1 AND endpoint_nsid=$2 AND operation_id=$3 FOR SHARE").bind(authority.subject().as_str()).bind(ENDPOINT).bind(operation_id).fetch_one(&mut **transaction).await?;
    let response = AcceptanceCanonicalResponse::new(response_bytes)?;
    let mut post_state = Sha256::new();
    post_state.update(REPLAY_POST_STATE_DOMAIN);
    bind(&mut post_state, &operation_id.as_bytes()[..]);
    bind(&mut post_state, &accepted_payload);
    bind(&mut post_state, &wrapper_bytes);
    bind(&mut post_state, &wrapper_sha256);
    bind(&mut post_state, &key_package_ref);
    bind(&mut post_state, recovery_request_id.as_bytes());
    bind(&mut post_state, &transition_row_digest);
    bind(&mut post_state, &entry_row_digest);
    bind(&mut post_state, &recovery_row_digest);
    bind(&mut post_state, &reservation_row_digest);
    bind(&mut post_state, &package_row_digest);
    let post_state_digest = post_state.finalize().into();
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;
    let mut proof = AcceptanceReplayPostStateProof {
        transaction_id: transaction_id.into_boxed_str(),
        operation_id,
        principal_did: authority.subject().as_str().to_owned().into_boxed_str(),
        endpoint_nsid: ENDPOINT.into(),
        mutation_kind: mutation.kind(),
        request_digest: *mutation.request_digest(),
        accepted_request_sha256: Sha256::digest(accepted).into(),
        signature: *mutation.signature(),
        post_state_digest,
        expected_response_sha256: *response.sha256(),
        expected_status: STATUS,
        seal: [0; 32],
    };
    proof.seal = proof.rederive_seal();
    Ok((proof, response))
}

fn bind(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn recovery_terminal_state_is_consistent(
    recovery_status: &str,
    reservation_status: &str,
    consumed_transition_id: Option<Uuid>,
    terminal_transition_id: Option<Uuid>,
    terminal_revocation_id: Option<Uuid>,
) -> bool {
    let package_status = match recovery_status {
        "open" => "reserved",
        "fulfilled" => "consumed",
        "cancelled" => "available",
        "superseded" if terminal_revocation_id.is_some() => "revoked",
        "superseded" => "available",
        "expired" => "expired",
        _ => "invalid",
    };
    if !crate::chat_protocol::validation::acceptance_replay_terminal_state_allowed(
        recovery_status,
        reservation_status,
        package_status,
    ) {
        return false;
    }
    match recovery_status {
        "open" => {
            reservation_status == "active"
                && consumed_transition_id.is_none()
                && terminal_transition_id.is_none()
                && terminal_revocation_id.is_none()
        }
        "fulfilled" => {
            reservation_status == "consumed"
                && consumed_transition_id.is_some()
                && terminal_transition_id.is_none()
                && terminal_revocation_id.is_none()
        }
        "superseded" | "cancelled" => {
            reservation_status == "released"
                && consumed_transition_id.is_none()
                && if recovery_status == "superseded" {
                    terminal_transition_id.is_some() ^ terminal_revocation_id.is_some()
                } else {
                    terminal_transition_id.is_none() && terminal_revocation_id.is_none()
                }
        }
        "expired" => {
            reservation_status == "expired"
                && consumed_transition_id.is_none()
                && terminal_transition_id.is_none()
                && terminal_revocation_id.is_none()
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn recovery_package_terminal_state_is_consistent(
    recovery_status: &str,
    reservation_status: &str,
    package_status: &str,
    consumed_transition_id: Option<Uuid>,
    package_terminal_transition_id: Option<Uuid>,
    package_terminal_revocation_id: Option<Uuid>,
    reservation_terminal_transition_id: Option<Uuid>,
    reservation_terminal_revocation_id: Option<Uuid>,
) -> bool {
    if !crate::chat_protocol::validation::acceptance_replay_terminal_state_allowed(
        recovery_status,
        reservation_status,
        package_status,
    ) {
        return false;
    }
    match recovery_status {
        "open" => reservation_status == "active" && package_status == "reserved",
        "fulfilled" => {
            reservation_status == "consumed"
                && package_status == "consumed"
                && consumed_transition_id.is_some()
                && package_terminal_transition_id == consumed_transition_id
                && package_terminal_revocation_id.is_none()
        }
        "superseded" | "cancelled" => {
            reservation_status == "released"
                && if recovery_status == "cancelled" || reservation_terminal_transition_id.is_some()
                {
                    package_status == "available"
                        && package_terminal_transition_id.is_none()
                        && package_terminal_revocation_id.is_none()
                } else {
                    package_status == "revoked"
                        && package_terminal_transition_id.is_none()
                        && package_terminal_revocation_id == reservation_terminal_revocation_id
                }
        }
        "expired" => {
            reservation_status == "expired"
                && (package_status == "available" || package_status == "expired")
                && package_terminal_transition_id.is_none()
                && package_terminal_revocation_id.is_none()
        }
        _ => false,
    }
}

/// Protocol two acceptance commits recipient consent only. It never consumes a
/// recovery package, alters MLS leaves, or terminalizes bootstrap Welcomes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn accept_direct_request<T: PublicTransport>(
    tx: &mut Transaction<'_, Postgres>,
    principal: &crate::auth::VerifiedServicePrincipal,
    raw: &[u8],
    signer: &super::direct_request_receipts::DirectRequestReceiptSigner,
    i13_signer: Option<&I13ReceiptSigner>,
    policy: &RelationshipAuthority<T>,
    prefetched: Result<(), super::relationship::RelationshipRepositoryError>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>, DirectAcceptanceError> {
    use super::delivery;
    use crate::chat_protocol::direct_request_transcript::{
        direct_request_acceptance_entry_hash, DirectRequestKind,
    };
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{json, Value};
    // A lost lock wait or connection is a storage failure, never authentication.
    let actor = super::direct_request_preparation::admit_acceptance(tx, principal, raw, now)
        .await
        .map_err(|error| match error {
            super::direct_request_preparation::DirectRequestStoreError::Database(error) => {
                DirectAcceptanceError::Database(error)
            }
            _ => DirectAcceptanceError::InvalidSignature,
        })?;
    actor
        .require_transaction(tx)
        .await
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    if let Some(response) = actor.recorded_response() {
        return Ok(response.to_vec());
    }
    super::direct_request_retention::logical_charge(&[raw], 0, 0)?;
    let signed = actor.signed();
    let body = signed.body();
    let text = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .ok_or(DirectAcceptanceError::InvalidRequest)
    };
    let uuid =
        |v: &Value| Uuid::parse_str(&text(v)?).map_err(|_| DirectAcceptanceError::InvalidRequest);
    let conversation_id = uuid(&body["prior"]["conversationId"])?;
    let request_id = uuid(&body["requestId"])?;
    let transition_id = uuid(&body["transitionId"])?;
    if transition_id != actor.operation_id() {
        return Err(DirectAcceptanceError::Invariant);
    }
    let actor_device_id = uuid(&body["actorDeviceId"])?;
    let head = sqlx::query("SELECT c.current_generation,c.current_state_version,c.next_entry_seq,c.lifecycle,c.protocol_version,s.group_id,s.epoch,s.group_context_hash,s.confirmation_tag,(octet_length(s.public_snapshot_bytes)::bigint+octet_length(s.tree_summary_bytes)::bigint) AS snapshot_tree_bytes,p.actor_did,p.recipient_did,p.generation AS publication_generation FROM chat.conversations c JOIN chat.generation_states s ON s.conversation_id=c.conversation_id AND s.generation=c.current_generation AND s.state_version=c.current_state_version JOIN chat.direct_request_publications p ON p.conversation_id=c.conversation_id AND p.request_id=$2 WHERE c.conversation_id=$1 FOR UPDATE OF c")
        .bind(conversation_id).bind(request_id).fetch_optional(&mut **tx).await?.ok_or(DirectAcceptanceError::NotPending)?;
    if head.try_get::<String, _>("recipient_did")? != principal.did()
        || head.try_get::<String, _>("protocol_version")? != "2"
    {
        return Err(DirectAcceptanceError::NotPending);
    }
    type RowTuple1056 = (String, Option<Vec<u8>>, Option<Vec<u8>>);
    let existing: Option<RowTuple1056> = sqlx::query_as("SELECT consent,acceptance_digest,acceptance_proof FROM chat.direct_request_lifecycle WHERE request_id=$1")
        .bind(request_id).fetch_optional(&mut **tx).await?;
    if existing.is_some() {
        return Err(DirectAcceptanceError::NotPending);
    }
    if head.try_get::<String, _>("lifecycle")? != "active"
        || head.try_get::<i64, _>("publication_generation")?
            != head.try_get::<i64, _>("current_generation")?
    {
        return Err(DirectAcceptanceError::NotPending);
    }
    // A party's sequenced deletion ends the request: its acceptance would land
    // after the `accountDeletedEntry`, owed to the deleted party's home.
    let requester: String = head.try_get("actor_did")?;
    for did in [requester.as_str(), principal.did()] {
        if crate::federation::canonical_relay::account_deleted_in(&mut **tx, conversation_id, did)
            .await?
        {
            return Err(DirectAcceptanceError::NotPending);
        }
    }
    let mut now: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT date_trunc('milliseconds', $1::timestamptz)")
            .bind(crate::sim_hooks::current_utc())
            .fetch_one(&mut **tx)
            .await?;
    let signed_at = chrono::DateTime::parse_from_rfc3339(&text(&body["signedAt"])?)
        .map_err(|_| DirectAcceptanceError::InvalidRequest)?
        .with_timezone(&chrono::Utc);
    if signed_at > now + chrono::Duration::seconds(30)
        || signed_at < now - chrono::Duration::seconds(300)
    {
        return Err(DirectAcceptanceError::Expired);
    }
    let generation: i64 = head.try_get("current_generation")?;
    let version: i64 = head.try_get("current_state_version")?;
    let seq: i64 = head.try_get("next_entry_seq")?;
    let group_id: Vec<u8> = head.try_get("group_id")?;
    let epoch: i64 = head.try_get("epoch")?;
    let group_context_hash: Vec<u8> = head.try_get("group_context_hash")?;
    let confirmation_tag: Vec<u8> = head.try_get("confirmation_tag")?;
    let prior = json!({"conversationId":conversation_id,"generation":generation,"stateVersion":version,"groupId":STANDARD.encode(&group_id),"epoch":epoch,"groupContextHash":STANDARD.encode(&group_context_hash),"confirmationTag":STANDARD.encode(&confirmation_tag),"lifecycle":"active"});
    let next_version = version
        .checked_add(1)
        .ok_or(DirectAcceptanceError::Invariant)?;
    let mut next = prior.clone();
    next["stateVersion"] = json!(next_version);
    if body["prior"] != prior || body["next"] != next {
        return Err(DirectAcceptanceError::StaleCoordinates);
    }
    let invitation = sqlx::query("SELECT invitation_transition_id,created_by_did,created_by_device_id FROM chat.participants WHERE conversation_id=$1 AND user_did=$2 AND current_membership AND status='pending' FOR UPDATE")
        .bind(conversation_id).bind(principal.did()).fetch_optional(&mut **tx).await?.ok_or(DirectAcceptanceError::NotPending)?;
    let provenance = json!({"invitationTransitionId":invitation.try_get::<Uuid,_>("invitation_transition_id")?,"invitedByDid":invitation.try_get::<String,_>("created_by_did")?,"invitedByDeviceId":invitation.try_get::<Uuid,_>("created_by_device_id")?});
    if body["invitationProvenance"] != provenance {
        return Err(DirectAcceptanceError::InvalidRequest);
    }
    // Signed admission already resolved replay and conflict. Only a fresh
    // acceptance can fail on a relationship lookup made before taking locks.
    prefetched?;
    let allowed =
        super::relationship::verify_direct_request_acceptance_policy(tx, &actor, policy).await?;
    if !allowed {
        return Err(DirectAcceptanceError::Blocked);
    }
    // Policy resolution may perform I/O while the durable head remains locked.
    // Recheck first-execution freshness at the actual commit decision boundary.
    now = sqlx::query_scalar("SELECT date_trunc('milliseconds', $1::timestamptz)")
        .bind(crate::sim_hooks::current_utc())
        .fetch_one(&mut **tx)
        .await?;
    if signed_at > now + chrono::Duration::seconds(30)
        || signed_at < now - chrono::Duration::seconds(300)
    {
        return Err(DirectAcceptanceError::Expired);
    }
    let received_at = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let wrapper: Value = serde_json::from_slice(signed.accepted_wrapper_bytes())
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let entry = json!({"entryId":transition_id,"conversationId":conversation_id,"seq":seq,"signedRequest":wrapper,"receivedAt":received_at});
    let entry_bytes = serde_json::to_vec(&entry).map_err(|_| DirectAcceptanceError::Invariant)?;
    let entry_hash = direct_request_acceptance_entry_hash(&entry_bytes)
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let receipt_body = json!({"$type":"blue.catbird.chat.defs#directRequestAcceptanceCommitReceiptBody","signatureDomain":"CATBIRD-DIRECT-REQUEST-ACCEPTANCE-COMMIT\0","protocolVersion":"2","authorityDid":signer.authority_did(),"keyId":signer.key_id(),"requestId":request_id,"acceptanceDigest":STANDARD.encode(signed.request_digest()),"entryHash":STANDARD.encode(entry_hash),"prior":prior,"next":next,"recordedAt":received_at});
    let receipt_signature = signer
        .sign_acceptance(
            &serde_json::to_vec(&receipt_body).map_err(|_| DirectAcceptanceError::Invariant)?,
        )
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let receipt = json!({"body":receipt_body,"signature":STANDARD.encode(receipt_signature)});
    let control_receipt = if let Some(signer) = i13_signer {
        let input = I13ControlReceiptInput::from_fields(
            &conversation_id.to_string(),
            &transition_id.to_string(),
            u64::try_from(seq).map_err(|_| DirectAcceptanceError::Invariant)?,
            &received_at,
            principal.did(),
            &actor_device_id.to_string(),
            *signed.request_digest(),
        )
        .map_err(|_| DirectAcceptanceError::Invariant)?;
        let coordinate = crate::chat_protocol::snapshot::PublicGroupSnapshotCoordinate::new(
            *conversation_id.as_bytes(),
            u64::try_from(generation).map_err(|_| DirectAcceptanceError::Invariant)?,
            u64::try_from(next_version).map_err(|_| DirectAcceptanceError::Invariant)?,
            group_id
                .as_slice()
                .try_into()
                .map_err(|_| DirectAcceptanceError::Invariant)?,
            u64::try_from(epoch).map_err(|_| DirectAcceptanceError::Invariant)?,
            group_context_hash
                .as_slice()
                .try_into()
                .map_err(|_| DirectAcceptanceError::Invariant)?,
            confirmation_tag
                .as_slice()
                .try_into()
                .map_err(|_| DirectAcceptanceError::Invariant)?,
            PublicGroupSnapshotLifecycle::Active,
        );
        Some(
            signer
                .sign_control_receipt(&input, &coordinate)
                .map_err(|_| DirectAcceptanceError::Invariant)?,
        )
    } else {
        None
    };
    let control_receipt_bytes = control_receipt
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let mut proof_entry = entry.clone();
    let mut tagged_entry = entry;
    tagged_entry["$type"] = json!("blue.catbird.chat.defs#directRequestAcceptanceEntry");
    if let Some(receipt) = &control_receipt {
        proof_entry["sequencerReceipt"] = receipt.clone();
        tagged_entry["sequencerReceipt"] = receipt.clone();
    }
    let proof = json!({"entry":proof_entry,"receipt":receipt});
    let proof_bytes = serde_json::to_vec(&proof).map_err(|_| DirectAcceptanceError::Invariant)?;
    let server_fields =
        serde_json::to_vec(&receipt).map_err(|_| DirectAcceptanceError::Invariant)?;
    let tagged_bytes =
        serde_json::to_vec(&tagged_entry).map_err(|_| DirectAcceptanceError::Invariant)?;
    let devices: Vec<(String,Uuid)> = sqlx::query_as("SELECT d.user_did,d.device_id FROM chat.devices d JOIN chat.participants p ON p.user_did=d.user_did WHERE p.conversation_id=$1 AND p.current_membership AND d.status='active' ORDER BY convert_to(d.user_did,'UTF8'),uuid_send(d.device_id)")
        .bind(conversation_id).fetch_all(&mut **tx).await?;
    let response = serde_json::to_vec(&json!({"coordinates":next,"acceptanceProof":proof}))
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let event_payload = serde_json::to_vec(&json!({"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":conversation_id}))
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let signed_raw = signed.accepted_wrapper_bytes();
    let charged = super::direct_request_retention::logical_charge(
        &[
            signed_raw,
            signed_raw,
            signed_raw,
            signed.transcript_bytes(),
            signed.transcript_bytes(),
            signed.signature().as_slice(),
            signed.signature().as_slice(),
            signed.signature().as_slice(),
            &tagged_bytes,
            &server_fields,
            control_receipt_bytes.as_deref().unwrap_or_default(),
            &proof_bytes,
            &response,
            &event_payload,
        ],
        head.try_get::<i64, _>("snapshot_tree_bytes")? as u64,
        12 + 2 * devices.len() as u64,
    )?;
    super::direct_request_retention::consume_decision(
        tx,
        request_id,
        actor.operation_id(),
        "accept",
        charged,
    )
    .await?;
    let allocated = delivery::append_entry(
        tx,
        &delivery::AppendEntry {
            conversation_id,
            entry_id: transition_id,
            entry_kind: "blue.catbird.chat.defs#directRequestAcceptanceEntry".into(),
            accepted_payload_sha256: Sha256::digest(&tagged_bytes).to_vec(),
            accepted_payload_bytes: tagged_bytes,
            signed_request_bytes: signed.accepted_wrapper_bytes().to_vec(),
            request_digest: signed.request_digest().to_vec(),
            signature: signed.signature().to_vec(),
            server_fields_bytes: server_fields,
            outer_entry_fingerprint: entry_hash.to_vec(),
            actor_did: principal.did().into(),
            actor_device_id,
            actor_key_id: signed.key_id().into(),
            actor_auth_generation: signed
                .auth_generation()
                .ok_or(DirectAcceptanceError::Invariant)? as i64,
            generation: Some(generation),
            state_version: Some(version + 1),
            transition_id: Some(transition_id),
            message_id: None,
            received_at: now,
        },
    )
    .await
    .map_err(|_| DirectAcceptanceError::Invariant)?;
    if allocated != seq as u64 {
        return Err(DirectAcceptanceError::Invariant);
    }
    if let Some(receipt_bytes) = &control_receipt_bytes {
        delivery::set_entry_sequencer_receipt(tx, conversation_id, allocated, receipt_bytes)
            .await
            .map_err(|_| DirectAcceptanceError::Invariant)?;
    }
    sqlx::query("INSERT INTO chat.transitions(transition_id,conversation_id,kind,actor_did,actor_device_id,actor_key_id,actor_auth_generation,actor_role,actor_device_status,signed_request_bytes,unsigned_projection_bytes,signing_transcript_bytes,request_digest,signature,prior_generation,prior_state_version,next_generation,next_state_version,entry_seq,accepted_at) VALUES($1,$2,'directRequestAcceptance',$3,$4,$5,$6,'admin','active',$7,$8,$9,$10,$11,$12,$13,$12,$14,$15,$16)")
        .bind(transition_id).bind(conversation_id).bind(principal.did()).bind(actor_device_id).bind(signed.key_id()).bind(signed.auth_generation().unwrap() as i64)
        .bind(signed.accepted_wrapper_bytes()).bind(&signed.transcript_bytes()[DirectRequestKind::Accept.domain().len()..]).bind(signed.transcript_bytes()).bind(signed.request_digest().as_slice()).bind(signed.signature().as_slice())
        .bind(generation).bind(version).bind(version+1).bind(seq).bind(now).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO chat.generation_states(conversation_id,generation,state_version,group_id,epoch,group_context_hash,confirmation_tag,lifecycle,state_kind,producing_transition_id,public_snapshot_bytes,snapshot_sha256,tree_summary_bytes,tree_summary_sha256,leaf_count,created_at) SELECT conversation_id,generation,$4,group_id,epoch,group_context_hash,confirmation_tag,lifecycle,'directRequestAcceptance',$5,public_snapshot_bytes,snapshot_sha256,tree_summary_bytes,tree_summary_sha256,leaf_count,$6 FROM chat.generation_states WHERE conversation_id=$1 AND generation=$2 AND state_version=$3")
        .bind(conversation_id).bind(generation).bind(version).bind(version+1).bind(transition_id).bind(now).execute(&mut **tx).await?;
    sqlx::query("UPDATE chat.participants SET status='active',accepted_at=$3,acceptance_transition_id=$4,acceptance_entry_id=$4 WHERE conversation_id=$1 AND user_did=$2 AND current_membership AND status='pending'")
        .bind(conversation_id).bind(principal.did()).bind(now).bind(transition_id).execute(&mut **tx).await?;
    // Acceptance changes policy state without changing the MLS generation or
    // epoch. Both canonical pointers must advance to the same immutable state.
    let generation_updated = sqlx::query("UPDATE chat.generations SET current_state_version=$4 WHERE conversation_id=$1 AND generation=$2 AND current_state_version=$3 AND lifecycle='active'")
        .bind(conversation_id).bind(generation).bind(version).bind(version + 1)
        .execute(&mut **tx).await?;
    if generation_updated.rows_affected() != 1 {
        return Err(DirectAcceptanceError::Invariant);
    }
    let conversation_updated = sqlx::query("UPDATE chat.conversations SET current_state_version=$4 WHERE conversation_id=$1 AND current_generation=$2 AND current_state_version=$3 AND lifecycle='active'")
        .bind(conversation_id).bind(generation).bind(version).bind(version + 1)
        .execute(&mut **tx).await?;
    if conversation_updated.rows_affected() != 1 {
        return Err(DirectAcceptanceError::Invariant);
    }
    sqlx::query("INSERT INTO chat.direct_request_lifecycle(request_id,conversation_id,consent,acceptance_proof,acceptance_digest,accepted_at) VALUES($1,$2,'accepted',$3,$4,$5)")
        .bind(request_id).bind(conversation_id).bind(proof_bytes).bind(signed.request_digest().as_slice()).bind(now).execute(&mut **tx).await?;
    // The same account audience gets a policy refresh. No peer read receipt is
    // emitted when the recipient merely previews/imports the initial message.
    let recipients: Vec<_> = devices
        .iter()
        .map(|(did, id)| delivery::EntryRecipient {
            user_did: did.clone(),
            device_id: *id,
            entitlement_kind: delivery::EntryEntitlementKind::Control,
        })
        .collect();
    delivery::insert_entry_recipients(tx, conversation_id, allocated, &recipients)
        .await
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let protocol_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
    )
    .fetch_one(&mut **tx)
    .await?;
    let event = delivery::NewEvent {
        event_id: Uuid::new_v4(),
        event_kind: delivery::EventKind::ConversationChanged,
        payload_bytes: event_payload,
        created_at: now,
        protocol_instance_id: protocol_id,
    };
    let position = delivery::append_event(tx, &event)
        .await
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    let mut event_recipients = Vec::new();
    for (did, id) in devices {
        let predecessor: Option<i64> = sqlx::query_scalar("SELECT max(event_position) FROM chat.event_recipients WHERE user_did=$1 AND device_id=$2").bind(&did).bind(id).fetch_one(&mut **tx).await?;
        event_recipients.push(delivery::EventRecipient {
            user_did: did,
            device_id: id,
            entitlement_kind: delivery::EventEntitlementKind::Participant,
            audience_predecessor_position: predecessor,
        });
    }
    delivery::insert_event_recipients(tx, position, &event_recipients)
        .await
        .map_err(|_| DirectAcceptanceError::Invariant)?;
    delivery::enqueue_outbox(
        tx,
        Uuid::new_v4(),
        position,
        delivery::OutboxWorkKind::Stream,
        now,
    )
    .await
    .map_err(|_| DirectAcceptanceError::Invariant)?;

    sqlx::query("INSERT INTO chat.direct_request_acceptance_claims(operation_id,request_id,principal_did,request_digest,accepted_request,signature,response_bytes,response_sha256,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(actor.operation_id()).bind(request_id).bind(principal.did()).bind(signed.request_digest().as_slice())
        .bind(signed.accepted_wrapper_bytes()).bind(signed.signature().as_slice()).bind(&response)
        .bind(Sha256::digest(&response).to_vec()).bind(now).execute(&mut **tx).await?;
    Ok(response)
}

#[derive(Debug)]
pub(crate) enum DirectAcceptanceError {
    Retention(super::direct_request_retention::RetentionError),
    Database(sqlx::Error),
    InvalidSignature,
    InvalidRequest,
    NotPending,
    StaleCoordinates,
    Expired,
    /// The pair's current relationship evaluated to a block.
    Blocked,
    /// A relationship source could not answer now: nothing was decided.
    PolicySourceUnavailable,
    /// The relationship policy could not be evaluated from what its sources
    /// answered, or this DS's relationship authority is misconfigured.
    PolicyUnavailable,
    Invariant,
}
impl From<super::relationship::RelationshipRepositoryError> for DirectAcceptanceError {
    fn from(error: super::relationship::RelationshipRepositoryError) -> Self {
        use super::relationship::RelationshipRepositoryError as R;
        match error {
            R::Database(error) => Self::Database(error),
            R::Blocked => Self::Blocked,
            R::Unavailable | R::StaleOrMissingProjection => Self::PolicySourceUnavailable,
            R::InvalidProjection | R::InvalidAuthorityConfiguration(_) => Self::PolicyUnavailable,
        }
    }
}

impl From<sqlx::Error> for DirectAcceptanceError {
    fn from(value: sqlx::Error) -> Self {
        Self::Database(value)
    }
}

impl From<super::direct_request_retention::RetentionError> for DirectAcceptanceError {
    fn from(error: super::direct_request_retention::RetentionError) -> Self {
        Self::Retention(error)
    }
}
