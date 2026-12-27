//! `blue.catbird.chat.revokeDevice` — complete G6 device-revocation compositor.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};

use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::{
            core::LockedG6PreludeError,
            prelude,
            revocation::{self, DeviceRevocationFacadeError, DeviceRevocationTransactionOutcome},
        },
    },
    storage::DbPool,
};

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

const ENDPOINT: ChatEndpoint = ChatEndpoint::RevokeDevice;

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    revoke(&pool, &runtime, &headers, &body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn revoke(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    let admission =
        context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| ChatFailure::storage(ENDPOINT))?;
    let prepared = prelude::prepare_signed_operation(&mut transaction, admission)
        .await
        .map_err(|error| context::operation_prelude_failure(ENDPOINT, error))?;
    let outcome = revocation::prepare_device_revocation(&mut transaction, prepared)
        .await
        .map_err(revocation_failure)?;

    let mut revoked_ws_target = None;
    let response = match outcome {
        DeviceRevocationTransactionOutcome::Replay(replay) => {
            context::replay_response(ENDPOINT, replay.response())?
        }
        DeviceRevocationTransactionOutcome::First(mut first) => {
            let application = first
                .prepare_application(&mut transaction)
                .await
                .map_err(revocation_failure)?;
            let seal = application.apply().await.map_err(revocation_failure)?;
            let applied = first.finish(seal).map_err(revocation_failure)?;
            let completed = applied
                .complete(&mut transaction)
                .await
                .map_err(revocation_failure)?;
            let (did, device_id) = completed.revoked_target();
            revoked_ws_target = Some((did.to_owned(), device_id));
            let status = completed.status();
            context::canonical_json_response(ENDPOINT, status, completed.into_response_bytes())?
        }
    };

    transaction
        .commit()
        .await
        .map_err(|_| ChatFailure::storage(ENDPOINT))?;
    if let Some((did, device_id)) = revoked_ws_target {
        runtime.disconnect_device_ws(
            &did,
            device_id,
            super::runtime::WsCloseReason::DeviceRevoked,
        );
        runtime.spawn_post_commit_device_revoked(pool, &did);
        runtime.notify_events();
    }
    Ok(response)
}

/// A G6 refusal that names a transient condition rather than a broken
/// invariant. Everything else in the prelude stays an invariant violation.
fn awaits_retry(error: &LockedG6PreludeError) -> bool {
    use crate::chat_protocol::repository::core::RevocationScopeHydrationError as Scope;
    matches!(
        error,
        LockedG6PreludeError::DiscoveryDrift
            | LockedG6PreludeError::RecoveryRequestRequiresExpiry
            | LockedG6PreludeError::WelcomeRequiresExpiry
            | LockedG6PreludeError::RecoveryWorkPostdatesRevocation
            | LockedG6PreludeError::RevocationScope(Scope::PackageRequiresExpiry)
    )
}

fn revocation_failure(error: DeviceRevocationFacadeError) -> ChatFailure {
    use ChatProtocolErrorCode as C;
    use DeviceRevocationFacadeError as E;

    match error {
        E::Database(_) | E::DeviceViewDatabase(_) => ChatFailure::storage(ENDPOINT),
        E::Prelude(error) => context::operation_prelude_failure(ENDPOINT, error),
        E::TargetMissing => ChatFailure::protocol(ENDPOINT, C::DeviceNotFound),
        E::TargetRevoked => ChatFailure::protocol(ENDPOINT, C::DeviceRevoked),
        E::AuthenticationGenerationConflict => {
            ChatFailure::protocol(ENDPOINT, C::AuthenticationGenerationConflict)
        }
        E::Conversation(
            crate::chat_protocol::repository::core::ConversationStateHydrationError::ReadSetMismatch,
        ) => ChatFailure::protocol(ENDPOINT, C::IdempotencyConflict),
        // Each of these decided nothing and clears on its own: the scope kept
        // changing under the facade's own retries, or the target still holds a
        // row the expiry sweeper terminalizes on its next cycle (an overdue
        // recovery request with its reserved package, or an overdue Welcome).
        // The identical request succeeds afterwards, so answer with the
        // endpoint's declared retryable code instead of an uncoded 500.
        E::G6Prelude(error) if awaits_retry(&error) => {
            tracing::warn!(
                reason = %error,
                "revokeDevice deferred: the caller is asked to retry"
            );
            ChatFailure::unavailable(ENDPOINT)
        }
        E::G6Prelude(_)
        | E::Conversation(_)
        | E::TargetProjection
        | E::StateMachine(_)
        | E::Execution(_)
        | E::Integrity => ChatFailure::invariant(ENDPOINT),
    }
}
