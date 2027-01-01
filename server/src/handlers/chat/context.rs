//! Shared standard AppView authentication and admission spine for every
//! clean-chat handler.
//!
//! Handlers never re-implement service-auth/replay crypto. They call one `admit_*`
//! function per auth class, which:
//!   1. evaluates the global cutover gate (OQ-2),
//!   2. captures one trusted instant `T`,
//!   3. verifies exact standard service auth for the requested NSID,
//!   4. extracts the exact `signedRequest` bytes where the endpoint uses one
//!      (preserved
//!      verbatim via `RawValue` so the idempotency wrapper-byte contract holds)
//!      and decodes the canonical mutation, and
//!   5. returns an opaque operation-only admission. Endpoint composition locks
//!      the operation and validates durable post-state before replay bytes can
//!      escape (OQ-3).
//!
//! Every failure is mapped to a [`ChatFailure`] at the exact call site that
//! produced it, so account/session failures remain distinct from malformed
//! request bodies and device-signature failures,
//! while internal storage/invariant failures carry no protocol code.

use axum::{
    http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::auth::{self as service_auth, AuthError};
use crate::chat_protocol::{
    dpop::{self, VerifiedReadAdmission},
    error::{ChatEndpoint, ChatProtocolErrorCode},
    repository::auth::{
        self, AuthRepositoryError, CompletedIdempotentResponse, EnrollmentOperationAdmission,
        SignedOperationAdmission,
    },
    repository::prelude::PreludeError,
    transcript,
    validation::{CanonicalHttpMethod, TrustedRequestInstant},
};
use crate::storage::DbPool;

use super::errors::ChatFailure;
use super::runtime::ChatRuntime;

/// Authorize a self-initiated join/recovery request on a `channel` through
/// [`ChatRuntime::channel_authorizer`] (`OD-1A` / Wave 4 `OD-1C`) BEFORE any
/// PostgreSQL write transaction opens (invariant `O3`). No-op for `direct` and
/// `group` conversations.
pub(crate) async fn authorize_channel_join_if_channel(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    conversation_id: uuid::Uuid,
    actor_did: &str,
    actor_device_id: uuid::Uuid,
    delegation_token: Option<String>,
) -> Result<crate::chat_protocol::channel_auth::ChannelAuthDecision, ChatFailure> {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
    if kind.as_deref() != Some("channel") {
        return Ok(crate::chat_protocol::channel_auth::ChannelAuthDecision { stale_allow: false });
    }
    let workspace_binding =
        crate::chat_protocol::repository::workspace_binding::load_channel_workspace_binding(
            pool,
            conversation_id,
        )
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
    let ctx = crate::chat_protocol::channel_auth::ChannelJoinContext {
        conversation_id,
        actor_did: actor_did.to_owned(),
        actor_device_id,
        delegation_token,
        workspace_binding,
    };
    runtime
        .channel_authorizer()
        .authorize_join(&ctx)
        .await
        .map_err(|err| ChatFailure::channel_auth(endpoint, err))
}

/// Authorize a message send, typing indicator, or transition on a `channel`
/// through [`ChatRuntime::channel_authorizer`] (`OD-1A` / Wave 4 `OD-1C`)
/// BEFORE any PostgreSQL write transaction opens (invariant `O3`). No-op for
/// `direct` and `group` conversations.
pub(crate) async fn authorize_channel_send_if_channel(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    conversation_id: uuid::Uuid,
    actor_did: &str,
    actor_device_id: uuid::Uuid,
    delegation_token: Option<String>,
) -> Result<crate::chat_protocol::channel_auth::ChannelAuthDecision, ChatFailure> {
    authorize_channel_send_inner(
        pool,
        runtime,
        endpoint,
        conversation_id,
        actor_did,
        actor_device_id,
        None,
        delegation_token,
    )
    .await
}

/// Authorize a channel transition against an explicit target [`ChannelWorkspaceBinding`]
/// (e.g. `setWorkspaceBinding` re-binding an already-bound channel to a new private Space
/// within the same `groupDid` without being deadlocked by a poisoned old Space).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn authorize_channel_send_with_binding(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    conversation_id: uuid::Uuid,
    actor_did: &str,
    actor_device_id: uuid::Uuid,
    explicit_binding: crate::chat_protocol::channel_auth::ChannelWorkspaceBinding,
    delegation_token: Option<String>,
) -> Result<crate::chat_protocol::channel_auth::ChannelAuthDecision, ChatFailure> {
    authorize_channel_send_inner(
        pool,
        runtime,
        endpoint,
        conversation_id,
        actor_did,
        actor_device_id,
        Some(explicit_binding),
        delegation_token,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn authorize_channel_send_inner(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    conversation_id: uuid::Uuid,
    actor_did: &str,
    actor_device_id: uuid::Uuid,
    explicit_binding: Option<crate::chat_protocol::channel_auth::ChannelWorkspaceBinding>,
    delegation_token: Option<String>,
) -> Result<crate::chat_protocol::channel_auth::ChannelAuthDecision, ChatFailure> {
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT c.kind, \
                EXISTS( \
                    SELECT 1 FROM chat.member_devices md \
                     WHERE md.conversation_id = c.conversation_id \
                       AND md.generation = c.current_generation \
                       AND md.user_did = $2 \
                       AND md.device_id = $3 \
                       AND md.active \
                ) \
           FROM chat.conversations c \
          WHERE c.conversation_id = $1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .bind(actor_device_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    let Some((kind, has_active_leaf)) = row else {
        return Ok(crate::chat_protocol::channel_auth::ChannelAuthDecision { stale_allow: false });
    };
    if kind != "channel" {
        return Ok(crate::chat_protocol::channel_auth::ChannelAuthDecision { stale_allow: false });
    }
    let workspace_binding = match explicit_binding {
        Some(binding) => Some(binding),
        None => {
            crate::chat_protocol::repository::workspace_binding::load_channel_workspace_binding(
                pool,
                conversation_id,
            )
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?
        }
    };
    let ctx = crate::chat_protocol::channel_auth::ChannelSendContext {
        conversation_id,
        actor_did: actor_did.to_owned(),
        actor_device_id,
        has_active_leaf,
        allow_stale_grace: endpoint == ChatEndpoint::SendMessage,
        delegation_token,
        workspace_binding,
    };
    runtime
        .channel_authorizer()
        .authorize_send(&ctx)
        .await
        .map_err(|err| ChatFailure::channel_auth(endpoint, err))
}

/// Reject the request unless the global cutover flag is enabled for the
/// clean-chat protocol.
pub(crate) fn require_cutover(
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
) -> Result<(), ChatFailure> {
    if runtime.cutover_enabled() {
        Ok(())
    } else {
        Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::CutoverRequired,
        ))
    }
}

fn capture_instant(endpoint: ChatEndpoint) -> Result<TrustedRequestInstant, ChatFailure> {
    TrustedRequestInstant::capture().map_err(|error| {
        tracing::error!(
            endpoint = endpoint.nsid(),
            ?error,
            "clean-chat trusted instant capture failed"
        );
        ChatFailure::invariant(endpoint)
    })
}

pub(crate) async fn verify_service_principal(
    pool: &DbPool,
    endpoint: ChatEndpoint,
    headers: &HeaderMap,
) -> Result<crate::auth::VerifiedServicePrincipal, ChatFailure> {
    service_auth::verify_mls_service_principal(headers, pool, endpoint.nsid())
        .await
        .map_err(|error| service_auth_failure(endpoint, error))
}

fn service_auth_failure(endpoint: ChatEndpoint, error: AuthError) -> ChatFailure {
    tracing::warn!(
        endpoint = endpoint.nsid(),
        error = ?error,
        "service-auth principal verification failed"
    );
    match error {
        AuthError::TokenExpired => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::AccountSessionExpired)
        }
        AuthError::RateLimitExceeded { retry_after_secs } => ChatFailure::rate_limited(
            endpoint,
            std::num::NonZeroU64::new(retry_after_secs.max(1)).unwrap_or(std::num::NonZeroU64::MIN),
        ),
        AuthError::Internal(_) => ChatFailure::storage(endpoint),
        // The operator took this account down in Ozone.
        AuthError::AccountTakendown => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::AccountTakedown)
        }
        // The issuer's DID document could not be fetched now: nothing decided.
        AuthError::DidResolutionUnavailable(_) => ChatFailure::unavailable(endpoint),
        _ => ChatFailure::protocol(endpoint, ChatProtocolErrorCode::NotAuthorized),
    }
}

/// Classify a `COMMIT` error from `enrollDevice` / `approveDevice`: the
/// deferred `devices_active_limit_deferred` trigger raises SQLSTATE `23514`
/// with `'active device limit exceeded'` when `active_count > 20`. Any other
/// database error stays an opaque `StorageFailure` (HTTP 500).
pub(crate) fn device_limit_or_storage_failure(
    endpoint: ChatEndpoint,
    error: sqlx::Error,
) -> ChatFailure {
    if is_active_device_limit_error(&error) {
        ChatFailure::protocol(endpoint, ChatProtocolErrorCode::DeviceLimitReached)
    } else {
        ChatFailure::storage(endpoint)
    }
}

fn is_active_device_limit_error(error: &sqlx::Error) -> bool {
    error.as_database_error().is_some_and(|dbe| {
        dbe.code().as_deref() == Some("23514")
            && dbe.message().contains("active device limit exceeded")
    })
}

/// Extract the exact wire bytes of the `signedRequest` field, preserving them
/// verbatim (idempotency wrapper-byte contract). A missing or malformed
/// envelope is a client `InvalidRequest`.
pub(crate) fn signed_request_bytes(
    body: &[u8],
    endpoint: ChatEndpoint,
) -> Result<Vec<u8>, ChatFailure> {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        #[serde(rename = "signedRequest", borrow)]
        signed_request: &'a RawValue,
    }
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    Ok(envelope.signed_request.get().as_bytes().to_vec())
}

// Retained for test/feature-gated surfaces (tests, test-support, or sim).
#[allow(dead_code)]
pub(crate) fn actor_device_id_from_query(
    query: Option<&str>,
    endpoint: ChatEndpoint,
) -> Result<String, ChatFailure> {
    let values: Vec<String> = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .filter_map(|(key, value)| (key == "actorDeviceId").then(|| value.into_owned()))
        .collect();
    match values.as_slice() {
        [value] => Ok(value.clone()),
        _ => Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::InvalidRequest,
        )),
    }
}

/// Admit an ordinary unsigned (DPoP) read query and immediately seal the
/// committed authority into an opaque [`VerifiedReadAdmission`].
///
/// Unsigned requests never carry an idempotency record, so the repository
/// outcome is always a first-execution authority. That raw authority is
/// consumed in [`admit_principal_read`], the sole non-test
/// `dpop::seal_read_admission` callsite, and every seal failure becomes a
/// redacted endpoint invariant so no binding detail reaches the wire.
pub(crate) async fn admit_unsigned_read(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    method: CanonicalHttpMethod,
    headers: &HeaderMap,
    actor_device_id: &str,
) -> Result<VerifiedReadAdmission, ChatFailure> {
    admit_unsigned_read_for_subject(pool, runtime, endpoint, method, headers, actor_device_id)
        .await
        .map(|(admission, _)| admission)
}

/// [`admit_unsigned_read`] that also returns the authenticated account DID,
/// for reads that a remote group's sequencer must answer.
pub(crate) async fn admit_unsigned_read_for_subject(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    method: CanonicalHttpMethod,
    headers: &HeaderMap,
    actor_device_id: &str,
) -> Result<(VerifiedReadAdmission, String), ChatFailure> {
    require_cutover(runtime, endpoint)?;
    let principal = verify_service_principal(pool, endpoint, headers).await?;
    // Every GET read requires cryptographic device-key proof (`catbird-chat-read*`).
    // Non-GET read admissions (e.g. `POST getSubscriptionTicket`) verify device-signed
    // headers whenever supplied; unsigned calls NEVER stamp `last_active_at` or clear
    // `dormant_at`, so an account-only token cannot wake a dormant sibling device.
    let read_proof = if method.as_str() == "GET"
        || crate::chat_protocol::read_auth::has_any_read_auth_header(headers)
    {
        Some(
            crate::chat_protocol::read_auth::parse_and_validate_chat_read_headers(
                endpoint,
                principal.did(),
                actor_device_id,
                headers,
            )?,
        )
    } else {
        None
    };
    let subject = principal.did().to_owned();
    let (admission, device_activity) = admit_principal_read(
        pool,
        endpoint,
        method,
        principal,
        actor_device_id,
        read_proof.as_ref(),
    )
    .await?;
    if let (Some(proof), true) = (read_proof, device_activity.is_active) {
        let _ = crate::chat_protocol::device_activity::record_active_device_day_for_state(
            pool,
            &subject,
            proof.device_uuid,
            crate::sim_hooks::current_utc(),
            device_activity.is_dormant,
        )
        .await;
    }
    Ok((admission, subject))
}

/// Admit a GET read that the account's home DS relayed over authenticated
/// S2S. The home vouches for its device; this DS's read authority decides.
pub(crate) async fn admit_federated_read(
    pool: &DbPool,
    endpoint: ChatEndpoint,
    principal: crate::auth::VerifiedServicePrincipal,
    actor_device_id: &str,
) -> Result<VerifiedReadAdmission, ChatFailure> {
    let method = CanonicalHttpMethod::parse("GET").map_err(|_| ChatFailure::invariant(endpoint))?;
    let (admission, _) =
        admit_principal_read(pool, endpoint, method, principal, actor_device_id, None).await?;
    Ok(admission)
}

async fn admit_principal_read(
    pool: &DbPool,
    endpoint: ChatEndpoint,
    method: CanonicalHttpMethod,
    principal: crate::auth::VerifiedServicePrincipal,
    actor_device_id: &str,
    read_proof: Option<&crate::chat_protocol::read_auth::ParsedChatReadProof>,
) -> Result<(VerifiedReadAdmission, auth::AuthorizedDeviceActivity), ChatFailure> {
    let instant = capture_instant(endpoint)?;
    let pre_replay =
        dpop::standard_service_auth_evidence(principal, actor_device_id, method, instant, None)
            .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let (authority, device_activity) =
        auth::authorize_unsigned_request_with_read_proof(pool, pre_replay, read_proof)
            .await
            .map_err(|error| auth_repository_failure(endpoint, error))?;
    let sealed =
        dpop::seal_read_admission(authority).map_err(|_| ChatFailure::invariant(endpoint))?;
    Ok((sealed, device_activity))
}
/// Byte-opaque operation-only admission for an ordinary signed procedure.
/// Global operation arbitration in the caller-owned transaction decides
/// whether first-execution timestamp authority or completed-replay authority
/// may be opened.
pub(crate) async fn admit_signed_operation_only(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<SignedOperationAdmission, ChatFailure> {
    require_cutover(runtime, endpoint)?;
    let principal = verify_service_principal(pool, endpoint, headers).await?;
    let signed_bytes = signed_request_bytes(body, endpoint)?;
    let canonical = transcript::decode_canonical_signed_mutation(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let actor_device_id = canonical.actor_device_id().as_str().to_owned();
    let method =
        CanonicalHttpMethod::parse("POST").map_err(|_| ChatFailure::invariant(endpoint))?;
    let instant = capture_instant(endpoint)?;
    let principal_did = principal.did().to_owned();
    let pre_replay =
        dpop::standard_service_auth_evidence(principal, &actor_device_id, method, instant, None)
            .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let (admission, device_activity) =
        auth::authorize_signed_operation_only_with_activity(pool, pre_replay, canonical)
            .await
            .map_err(|error| auth_repository_failure(endpoint, error))?;
    if device_activity.is_active {
        if let Ok(device_uuid) = uuid::Uuid::parse_str(&actor_device_id) {
            let _ = crate::chat_protocol::device_activity::record_active_device_day_for_state(
                pool,
                &principal_did,
                device_uuid,
                crate::sim_hooks::current_utc(),
                device_activity.is_dormant,
            )
            .await;
        }
    }
    Ok(admission)
}

/// Refuse an operation that would otherwise be sequenced by a mirror or
/// transport-only home. Lifecycle operations call this only after an existing
/// coordinator relay declined to handle the mutation.
pub(crate) async fn refuse_remote_sequencing(
    pool: &DbPool,
    endpoint: ChatEndpoint,
    admission: &SignedOperationAdmission,
) -> Result<(), ChatFailure> {
    refuse_remote_sequencing_with_self_ds(pool, endpoint, admission, None).await
}

pub(crate) async fn refuse_remote_sequencing_with_self_ds(
    pool: &DbPool,
    endpoint: ChatEndpoint,
    admission: &SignedOperationAdmission,
    self_ds_did: Option<&str>,
) -> Result<(), ChatFailure> {
    let conversation_id =
        if admission.mutation_kind() == transcript::SignedMutationKind::LeafRecoveryCancellation {
            let request_id = admission
                .recovery_request_id()
                .map_err(|_| ChatFailure::invariant(endpoint))?;
            crate::chat_protocol::repository::recovery::recovery_conversation_id(pool, request_id)
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?
        } else {
            Some(
                admission
                    .conversation_id()
                    .map_err(|_| ChatFailure::invariant(endpoint))?,
            )
        };
    let Some(conversation_id) = conversation_id else {
        return Ok(());
    };
    let (remote_convo, transport_inbox, quarantined): (bool, bool, bool) = sqlx::query_as(
        "SELECT \
             EXISTS(SELECT 1 FROM chat.conversations \
                    WHERE conversation_id=$1 AND is_remote), \
             EXISTS(SELECT 1 FROM chat.direct_request_transport_inbox \
                    WHERE conversation_id=$1), \
             EXISTS(SELECT 1 FROM federation_sync_state \
                    WHERE convo_id=$2 AND status='quarantined')",
    )
    .bind(conversation_id)
    .bind(conversation_id.to_string())
    .fetch_one(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    if quarantined {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::StaleCoordinates,
        ));
    }
    if transport_inbox {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::ProtocolUpgradeRequired,
        ));
    }
    let allows_local_migration_takeover = matches!(
        (endpoint, admission.mutation_kind()),
        (
            ChatEndpoint::RequestReset,
            transcript::SignedMutationKind::ResetRequest
        ) | (
            ChatEndpoint::ActivateReset,
            transcript::SignedMutationKind::ResetActivation
        )
    ) && matches!(
        (admission.reset_new_sequencer_did(), self_ds_did),
        (Some(target), Some(self_did)) if crate::identity::dids_equivalent(target, self_did)
    );
    if remote_convo && !allows_local_migration_takeover {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::ProtocolUpgradeRequired,
        ));
    }
    Ok(())
}

/// Relay a lifecycle mutation from its member's strict home before any local
/// sequencing transaction is opened.
pub(crate) async fn try_relay_remote_lifecycle(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    admission: &SignedOperationAdmission,
    body: &[u8],
) -> Result<Option<Response>, ChatFailure> {
    use transcript::SignedMutationKind as K;
    let kind = admission.mutation_kind();
    let relayable = matches!(
        (endpoint, kind),
        (
            ChatEndpoint::RequestLeave,
            K::LeaveRequest | K::ZeroLeafLeave
        ) | (ChatEndpoint::CancelLeave, K::LeaveCancellation)
            | (ChatEndpoint::CloseConversation, K::ConversationClose)
            | (ChatEndpoint::RequestReset, K::ResetRequest)
            | (ChatEndpoint::ActivateReset, K::ResetActivation)
            | (ChatEndpoint::RequestLeafRecovery, K::LeafRecoveryRequest)
            | (
                ChatEndpoint::CancelLeafRecovery,
                K::LeafRecoveryCancellation
            )
            | (
                ChatEndpoint::SubmitTransition,
                K::LeafRecoveryFulfillment | K::BatchMembershipFulfillment | K::SetWorkspaceBinding
            )
    );
    if !relayable {
        return Ok(None);
    }
    let operation_id = admission
        .operation_id()
        .map_err(|_| ChatFailure::invariant(endpoint))?;
    let signed_request = signed_request_bytes(body, endpoint)?;
    let delegation_token = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .as_ref()
        .and_then(|v| crate::chat_protocol::channel_auth::extract_delegation_token(Some(v)));
    if let Some(response) = crate::federation::group_relay::replay_remote_lifecycle_operation(
        pool,
        endpoint.nsid(),
        admission.subject(),
        admission.device_id(),
        operation_id,
        &signed_request,
    )
    .await
    .map_err(|error| error.into_failure(endpoint))?
    {
        return Ok(Some(json_ok(response)));
    }
    let conversation_id = if kind == K::LeafRecoveryCancellation {
        let request_id = admission
            .recovery_request_id()
            .map_err(|_| ChatFailure::invariant(endpoint))?;
        if let Some(conversation_id) =
            crate::chat_protocol::repository::recovery::recovery_conversation_id(pool, request_id)
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?
        {
            conversation_id
        } else if let Some(conversation_id) = sqlx::query_scalar(
            "SELECT conversation_id FROM chat.remote_lifecycle_recovery_bindings \
             WHERE recovery_request_id=$1 AND actor_did=$2 AND actor_device_id=$3 \
               AND expires_at>$4",
        )
        .bind(request_id)
        .bind(crate::identity::canonical_did(admission.subject()))
        .bind(admission.device_id())
        .bind(crate::sim_hooks::current_utc())
        .fetch_optional(pool)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?
        {
            conversation_id
        } else {
            return Err(ChatFailure::protocol(
                endpoint,
                ChatProtocolErrorCode::LeafRecoveryNotFound,
            ));
        }
    } else {
        admission
            .conversation_id()
            .map_err(|_| ChatFailure::invariant(endpoint))?
    };
    let quarantined: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM federation_sync_state \
          WHERE convo_id=$1 AND status='quarantined')",
    )
    .bind(conversation_id.to_string())
    .fetch_one(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    if quarantined {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::StaleCoordinates,
        ));
    }
    if let Some(target_ds) = match (endpoint, kind) {
        (ChatEndpoint::RequestReset, K::ResetRequest)
        | (ChatEndpoint::ActivateReset, K::ResetActivation) => admission.reset_new_sequencer_did(),
        _ => None,
    } {
        if runtime
            .self_ds_did()
            .as_deref()
            .is_some_and(|self_did| crate::identity::dids_equivalent(self_did, target_ds))
        {
            // This DS is the explicit migration target; execute locally rather
            // than relaying to the dead/previous sequencer.
            return Ok(None);
        }
        let Some(resolver) = runtime.resolver() else {
            return Ok(None);
        };
        let response = crate::federation::group_relay::relay_remote_lifecycle_operation_to_target(
            pool,
            resolver,
            endpoint.nsid(),
            admission.subject(),
            admission.device_id(),
            operation_id,
            conversation_id,
            target_ds,
            signed_request,
            delegation_token,
        )
        .await
        .map_err(|error| error.into_failure(endpoint))?;
        return Ok(response.map(json_ok));
    }
    let Some(resolver) = runtime.resolver() else {
        return Ok(None);
    };
    let response = crate::federation::group_relay::relay_remote_lifecycle_operation(
        pool,
        resolver,
        endpoint.nsid(),
        admission.subject(),
        admission.device_id(),
        operation_id,
        conversation_id,
        signed_request,
        delegation_token,
    )
    .await
    .map_err(|error| error.into_failure(endpoint))?;
    Ok(response.map(json_ok))
}

fn is_retired_0x004d_enrollment_capability(signed_bytes: &[u8]) -> bool {
    if signed_bytes.len() > 16 * 1024 * 1024 {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(signed_bytes)
        .ok()
        .and_then(|value| {
            value
                .get("body")?
                .get("capability")?
                .get("cipherSuite")?
                .as_str()
                .map(|suite| {
                    suite == crate::chat_protocol::wire::RETIRED_XWING_0X004D_CIPHERSUITE_NAME
                })
        })
        .unwrap_or(false)
}

pub(crate) async fn admit_enrollment_operation_only(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<EnrollmentOperationAdmission, ChatFailure> {
    require_cutover(runtime, endpoint)?;
    let principal = verify_service_principal(pool, endpoint, headers).await?;
    let signed_bytes = signed_request_bytes(body, endpoint)?;
    let enrollment_body =
        transcript::decode_and_verify_enrollment_body(&signed_bytes).map_err(|_| {
            if is_retired_0x004d_enrollment_capability(&signed_bytes) {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::ProtocolUpgradeRequired)
            } else {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
            }
        })?;
    let device_id = enrollment_body.device_id().as_str().to_owned();
    let method =
        CanonicalHttpMethod::parse("POST").map_err(|_| ChatFailure::invariant(endpoint))?;
    let instant = capture_instant(endpoint)?;
    let pre_replay = dpop::standard_service_auth_evidence(
        principal,
        &device_id,
        method,
        instant,
        Some(enrollment_body),
    )
    .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    auth::authorize_enrollment_operation_only(pool, pre_replay)
        .await
        .map_err(|error| auth_repository_failure(endpoint, error))
}

/// Operation-only replenishment admission. The exact wrapper is decoded once
/// and replay response bytes remain opaque until the prelude re-locks the
/// current actor authority.
pub(crate) async fn admit_replenishment_operation_only(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<SignedOperationAdmission, ChatFailure> {
    require_cutover(runtime, endpoint)?;
    let principal = verify_service_principal(pool, endpoint, headers).await?;
    let signed_bytes = signed_request_bytes(body, endpoint)?;
    let canonical = transcript::decode_canonical_signed_mutation(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let actor_device_id = canonical.actor_device_id().as_str().to_owned();
    let method =
        CanonicalHttpMethod::parse("POST").map_err(|_| ChatFailure::invariant(endpoint))?;
    let instant = capture_instant(endpoint)?;
    let pre_replay =
        dpop::standard_service_auth_evidence(principal, &actor_device_id, method, instant, None)
            .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    auth::authorize_replenishment_operation_only(pool, pre_replay, canonical)
        .await
        .map_err(|error| auth_repository_failure(endpoint, error))
}

/// A fresh `200 OK` JSON response carrying the exact serialized output bytes.
/// The same bytes are the ones recorded for idempotent replay, so a later replay
/// is byte-identical.
pub(crate) fn json_ok(response_bytes: Vec<u8>) -> Response {
    let mut response = Response::new(axum::body::Body::from(response_bytes));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// Render facade-owned canonical JSON bytes at their exact validated status.
/// Endpoint facades use this for deterministic success and terminal-error
/// material; handlers must not deserialize and reserialize those bytes. The one
/// exception is the read-time lexicon `{"$bytes"}` presentation of a success
/// output, which never alters the retained bytes.
pub(crate) fn canonical_json_response(
    endpoint: ChatEndpoint,
    status: i32,
    response_bytes: Vec<u8>,
) -> Result<Response, ChatFailure> {
    let status = u16::try_from(status)
        .ok()
        .and_then(|value| StatusCode::from_u16(value).ok())
        .ok_or_else(|| ChatFailure::invariant(endpoint))?;
    if response_bytes.is_empty() {
        return Err(ChatFailure::invariant(endpoint));
    }
    let response_bytes = present_success(endpoint, status, response_bytes)?;
    let mut response = Response::new(axum::body::Body::from(response_bytes));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(response)
}

fn present_success(
    endpoint: ChatEndpoint,
    status: StatusCode,
    response_bytes: Vec<u8>,
) -> Result<Vec<u8>, ChatFailure> {
    if status != StatusCode::OK {
        return Ok(response_bytes);
    }
    crate::chat_protocol::direct_request_transcript::present_endpoint_output(
        endpoint.nsid(),
        response_bytes,
    )
    .map_err(|err| {
        tracing::error!(
            endpoint = endpoint.nsid(),
            ?err,
            "present_success canonical output failed"
        );
        ChatFailure::invariant(endpoint)
    })
}

/// Render a completed idempotency record (OQ-3): the stored status and stored
/// response bytes, with the same read-time `{"$bytes"}` presentation as the
/// first response, so a replay is byte-identical to it.
pub(crate) fn replay_response(
    endpoint: ChatEndpoint,
    completed: &CompletedIdempotentResponse,
) -> Result<Response, ChatFailure> {
    let status = u16::try_from(completed.status())
        .ok()
        .and_then(|value| StatusCode::from_u16(value).ok())
        .unwrap_or(StatusCode::OK);
    let bytes = present_success(endpoint, status, completed.response_bytes().to_vec())?;
    let mut response = Response::new(axum::body::Body::from(bytes));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(response)
}

/// Map a repository authorization failure to the endpoint's declared wire code
/// at the call site. Codes the endpoint does not declare are downgraded to an
/// internal invariant violation by [`ChatFailure::protocol`] (OQ-11); storage
/// and corrupt-record failures never carry a protocol code.
///
/// Reachable-code note (M-3): this is a SHARED superset used by every admit
/// class, so a given endpoint reaches only the subset its auth flow can produce
/// (e.g. `DeviceAlreadyExists` is reachable only from the enrollment bootstrap;
/// `RequestBindingMismatch`→`InvalidRequest` from a signed idempotency-key reuse
/// with a mutated body). Any pair the caller does not declare is downgraded by
/// `ChatFailure::protocol`, so this superset can never leak an undeclared code.
pub(crate) fn auth_repository_failure(
    endpoint: ChatEndpoint,
    error: AuthRepositoryError,
) -> ChatFailure {
    use AuthRepositoryError as E;
    use ChatProtocolErrorCode as C;
    let code = match error {
        E::Database(_) | E::CorruptIdempotencyRecord | E::InvalidCompletion => {
            // Redacted on the wire; the server log keeps the cause so an
            // internal 500 is never silent.
            tracing::error!(
                endpoint = endpoint.nsid(),
                error = ?error,
                "clean-chat authorization repository failure"
            );
            return if matches!(error, E::Database(_)) {
                ChatFailure::storage(endpoint)
            } else {
                ChatFailure::invariant(endpoint)
            };
        }
        E::ReplayDetected | E::ReadProofInvalid => C::NotAuthorized,
        E::DpopBindingMismatch => C::DeviceBindingMismatch,
        E::DeviceNotRegistered | E::DeviceKeyMissing => C::DeviceNotRegistered,
        E::DeviceAlreadyRegistered => C::DeviceAlreadyExists,
        E::DeviceRevoked | E::DeviceKeyRevoked => C::DeviceRevoked,
        E::DevicePendingApproval => {
            if endpoint.declares(C::DevicePendingApproval) {
                C::DevicePendingApproval
            } else if endpoint.declares(C::DeviceUnattested) {
                C::DeviceUnattested
            } else {
                C::NotAuthorized
            }
        }
        E::AuthenticationGenerationMismatch => {
            if endpoint.declares(C::AuthenticationGenerationConflict) {
                C::AuthenticationGenerationConflict
            } else {
                C::InvalidRequest
            }
        }
        E::IdempotencyConflict => {
            if endpoint.declares(C::IdempotencyConflict) {
                C::IdempotencyConflict
            } else {
                C::InvalidRequest
            }
        }
        E::RequestBindingMismatch
        | E::MissingAcceptedRequestBytes
        | E::UnsupportedAuthorizationShape => C::InvalidRequest,
        E::Primitive(_) => C::InvalidSignature,
    };
    ChatFailure::protocol(endpoint, code)
}

/// Map the shared operation-prelude failures without exposing repository
/// integrity detail. Only the exact endpoint-agnostic semantic failures cross
/// the wire; every lock/scope/claim invariant remains internal.
pub(crate) fn operation_prelude_failure(
    endpoint: ChatEndpoint,
    error: PreludeError,
) -> ChatFailure {
    use ChatProtocolErrorCode as C;
    use PreludeError as E;

    match error {
        // Pending request consent: the endpoint's own declared refusal.
        // Endpoints declaring neither code still downgrade (lexicon gap).
        E::DirectRequestConsentRequired => ChatFailure::protocol(
            endpoint,
            if endpoint.declares(C::ConversationNotAccepted) {
                C::ConversationNotAccepted
            } else if endpoint.declares(C::WelcomeSuperseded) {
                C::WelcomeSuperseded
            } else {
                C::NotParticipant
            },
        ),
        E::Database(db_err) => {
            tracing::error!(endpoint = endpoint.nsid(), error = ?db_err, "operation prelude database failure");
            ChatFailure::storage(endpoint)
        }
        E::Authorization(error) => auth_repository_failure(endpoint, error),
        E::MissingDevice | E::MissingDeviceKey => {
            ChatFailure::protocol(endpoint, C::DeviceNotRegistered)
        }
        E::OperationIdConflict => ChatFailure::protocol(endpoint, C::IdempotencyConflict),
        E::SignedOperationExpired if endpoint.declares(C::SignedOperationExpired) => {
            ChatFailure::protocol(endpoint, C::SignedOperationExpired)
        }
        E::SignedOperationExpired => ChatFailure::invariant(endpoint),
        E::ForeignTransaction
        | E::UnsupportedAuthority
        | E::NonCanonicalOperation
        | E::CanonicalScope
        | E::ScopeDrift
        | E::MissingPrincipal
        | E::AuthorityBindingMismatch
        | E::ClaimIntegrity => {
            tracing::error!(endpoint = endpoint.nsid(), error = ?error, "operation prelude invariant failure");
            ChatFailure::invariant(endpoint)
        }
    }
}

/// Routing or staging a remote member did not complete. This server's store
/// failing is storage; a closed federation gate, or a peer or resolver that
/// could not answer now, decided nothing ([`ChatFailure::unavailable`]). Every
/// other refusal (permanent resolution failure, invalid or unauthorized device
/// directory, binding conflict) stays `NotAuthorized`.
pub(crate) fn remote_member_failure(
    endpoint: ChatEndpoint,
    error: &crate::federation::FederationError,
) -> ChatFailure {
    match error {
        crate::federation::FederationError::Database(_) => ChatFailure::storage(endpoint),
        error if error.is_retryable() => ChatFailure::unavailable(endpoint),
        _ => ChatFailure::protocol(endpoint, ChatProtocolErrorCode::NotAuthorized),
    }
}

/// [`remote_member_failure`] for participant routing, including its outbound
/// peer policy: this store failing is storage, a policy refusing the peer
/// (`AuthFailed`) stays `NotAuthorized`; routing drift is refused.
pub(crate) fn routing_failure(
    endpoint: ChatEndpoint,
    error: &crate::chat_protocol::federation_routing::FederationRoutingError,
) -> ChatFailure {
    use crate::chat_protocol::federation_routing::FederationRoutingError;
    match error {
        FederationRoutingError::ResolutionFailed { source, .. }
        | FederationRoutingError::UntrustedPeer { source, .. } => {
            remote_member_failure(endpoint, source)
        }
        FederationRoutingError::DriftDetected { .. } => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::NotAuthorized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthError;
    use crate::chat_protocol::error::{ChatEndpoint, ChatProtocolErrorCode, ErrorExposure};
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    /// A closed federation gate refusing a participant this DS has no device
    /// for is permanent: NotAuthorized (401), never the retryable
    /// RelationshipPolicyUnavailable (503) a known-remote refusal keeps.
    #[test]
    fn closed_gate_routing_refusals_pin_wire_mapping() {
        use crate::chat_protocol::federation_routing::FederationRoutingError;
        use crate::federation::{FederationError, ResolutionFailureKind};
        let unknown = FederationRoutingError::ResolutionFailed {
            did: "did:plc:unknown".into(),
            source: FederationError::ResolutionFailed {
                did: "did:plc:unknown".into(),
                kind: ResolutionFailureKind::Permanent("not registered here".into()),
            },
        };
        let known_remote = FederationRoutingError::ResolutionFailed {
            did: "did:plc:remote".into(),
            source: FederationError::FederationDisabled {
                reason: "Federation mode is off".into(),
            },
        };
        for endpoint in [
            ChatEndpoint::CreateConversation,
            ChatEndpoint::SubmitTransition,
        ] {
            let failure = routing_failure(endpoint, &unknown);
            assert_eq!(failure.code(), Some(ChatProtocolErrorCode::NotAuthorized));
            assert_eq!(failure.into_response().status(), StatusCode::UNAUTHORIZED);
            let failure = routing_failure(endpoint, &known_remote);
            assert_eq!(
                failure.into_response().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }

    #[test]
    fn service_auth_failure_pins_wire_mapping_for_every_auth_error_variant() {
        let endpoint = ChatEndpoint::AcceptConversation;

        // 1. TokenExpired -> AccountSessionExpired (401)
        let failure = service_auth_failure(endpoint, AuthError::TokenExpired);
        assert_eq!(
            failure.code(),
            Some(ChatProtocolErrorCode::AccountSessionExpired)
        );
        let resp = failure.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. RateLimitExceeded -> RateLimited (429) + Retry-After header
        let failure = service_auth_failure(
            endpoint,
            AuthError::RateLimitExceeded {
                retry_after_secs: 30,
            },
        );
        assert_eq!(failure.code(), Some(ChatProtocolErrorCode::RateLimited));
        let resp = failure.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("30")
        );

        // 3. Internal -> StorageFailure (500, no public error code)
        let failure =
            service_auth_failure(endpoint, AuthError::Internal("db pool error".to_string()));
        assert_eq!(failure.code(), None);
        assert_eq!(failure.exposure(), ErrorExposure::StorageFailure);
        let resp = failure.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        // 3b. A DID document that could not be fetched now -> the endpoint's
        // retryable answer (503, Retry-After: 5), never a refusal
        let resp = service_auth_failure(
            endpoint,
            AuthError::DidResolutionUnavailable("PLC timeout".to_string()),
        )
        .into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );

        // 3c. An operator takedown -> AccountTakedown (403)
        let failure = service_auth_failure(endpoint, AuthError::AccountTakendown);
        assert_eq!(failure.code(), Some(ChatProtocolErrorCode::AccountTakedown));
        assert_eq!(failure.into_response().status(), StatusCode::FORBIDDEN);

        // 4. All other variants -> NotAuthorized (401)
        let not_authorized_variants = vec![
            AuthError::MissingAuthHeader,
            AuthError::InvalidAuthFormat,
            AuthError::InvalidToken("bad token format".to_string()),
            AuthError::InvalidDid("did:plc:invalid".to_string()),
            AuthError::DidResolutionFailed("timeout".to_string()),
            AuthError::InvalidSignature,
            AuthError::MissingVerificationMethod,
            AuthError::UnsupportedKeyType("Ed25519".to_string()),
            AuthError::MissingJti,
            AuthError::ReplayDetected,
            AuthError::MissingLxm,
            AuthError::LxmMismatch,
            AuthError::DeviceAuthorizationDenied,
        ];

        for error in not_authorized_variants {
            let desc = format!("{:?}", error);
            let failure = service_auth_failure(endpoint, error);
            assert_eq!(
                failure.code(),
                Some(ChatProtocolErrorCode::NotAuthorized),
                "variant {} did not map to NotAuthorized",
                desc
            );
            assert_eq!(
                failure.into_response().status(),
                StatusCode::UNAUTHORIZED,
                "variant {} did not produce 401 Unauthorized",
                desc
            );
        }
    }

    #[test]
    fn direct_request_consent_refusal_maps_to_conversation_not_accepted_for_all_endpoints() {
        use crate::chat_protocol::repository::prelude::PreludeError;

        let endpoints = [
            ChatEndpoint::SendMessage,
            ChatEndpoint::PublishTyping,
            ChatEndpoint::SubmitTransition,
            ChatEndpoint::RequestReset,
            ChatEndpoint::ActivateReset,
            ChatEndpoint::RequestLeave,
            ChatEndpoint::CancelLeave,
            ChatEndpoint::CancelLeafRecovery,
        ];

        for endpoint in endpoints {
            assert!(
                endpoint.declares(ChatProtocolErrorCode::ConversationNotAccepted),
                "endpoint {} must declare ConversationNotAccepted",
                endpoint.nsid()
            );
            let failure =
                operation_prelude_failure(endpoint, PreludeError::DirectRequestConsentRequired);
            assert_eq!(
                failure.code(),
                Some(ChatProtocolErrorCode::ConversationNotAccepted),
                "endpoint {} did not map DirectRequestConsentRequired to ConversationNotAccepted",
                endpoint.nsid()
            );
            let resp = failure.into_response();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "endpoint {} did not produce 400 Bad Request",
                endpoint.nsid()
            );
        }

        for endpoint in [
            ChatEndpoint::AcknowledgeWelcome,
            ChatEndpoint::RejectWelcome,
        ] {
            assert!(
                endpoint.declares(ChatProtocolErrorCode::WelcomeSuperseded),
                "endpoint {} must declare WelcomeSuperseded",
                endpoint.nsid()
            );
            let failure =
                operation_prelude_failure(endpoint, PreludeError::DirectRequestConsentRequired);
            assert_eq!(
                failure.code(),
                Some(ChatProtocolErrorCode::WelcomeSuperseded),
                "endpoint {} did not map DirectRequestConsentRequired to WelcomeSuperseded",
                endpoint.nsid()
            );
            let resp = failure.into_response();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "endpoint {} did not produce 400 Bad Request",
                endpoint.nsid()
            );
        }
    }

    #[test]
    fn retired_0x004d_enrollment_capability_triggers_protocol_upgrade_required_detection() {
        let retired = serde_json::json!({
            "body": {
                "capability": {
                    "cipherSuite": crate::chat_protocol::wire::RETIRED_XWING_0X004D_CIPHERSUITE_NAME
                }
            }
        });
        assert!(is_retired_0x004d_enrollment_capability(
            &serde_json::to_vec(&retired).unwrap()
        ));

        let active = serde_json::json!({
            "body": {
                "capability": {
                    "cipherSuite": crate::chat_protocol::wire::CLEAN_CIPHERSUITE_NAME
                }
            }
        });
        assert!(!is_retired_0x004d_enrollment_capability(
            &serde_json::to_vec(&active).unwrap()
        ));

        let unknown = serde_json::json!({
            "body": {
                "capability": {
                    "cipherSuite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
                }
            }
        });
        assert!(!is_retired_0x004d_enrollment_capability(
            &serde_json::to_vec(&unknown).unwrap()
        ));
        assert!(!is_retired_0x004d_enrollment_capability(b"not-json"));
    }

    #[derive(Debug)]
    struct FakeDbError {
        code: &'static str,
        message: &'static str,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.message)
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            self.message
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::CheckViolation
        }
    }

    #[tokio::test]
    async fn active_device_limit_commit_error_maps_to_400_device_limit_reached() {
        for endpoint in [ChatEndpoint::EnrollDevice, ChatEndpoint::ApproveDevice] {
            let db_err = sqlx::Error::Database(Box::new(FakeDbError {
                code: "23514",
                message: "active device limit exceeded",
            }));
            let failure = device_limit_or_storage_failure(endpoint, db_err);
            assert_eq!(
                failure.code(),
                Some(ChatProtocolErrorCode::DeviceLimitReached),
                "endpoint {} should classify 23514 active device limit as DeviceLimitReached",
                endpoint.nsid()
            );
            let resp = failure.into_response();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["error"], "DeviceLimitReached");

            let other_check = sqlx::Error::Database(Box::new(FakeDbError {
                code: "23514",
                message: "some other check constraint",
            }));
            let storage = device_limit_or_storage_failure(endpoint, other_check);
            assert_eq!(storage.code(), None);
            assert_eq!(
                storage.into_response().status(),
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }
    }
}
