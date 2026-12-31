//! `blue.catbird.chat.publishTyping` clean ephemeral procedure.

use axum::{
    body::Bytes,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use std::sync::Arc;

use super::{context, errors::ChatFailure, runtime::ChatRuntime};
use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::{
            message_delivery::{self, MessageDeliveryError},
            prelude::{self},
        },
    },
    storage::DbPool,
};

const ENDPOINT: ChatEndpoint = ChatEndpoint::PublishTyping;

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    publish(&pool, &runtime, &headers, &body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn publish(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    let mut admission =
        Some(context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?);
    let conversation_id = admission
        .as_ref()
        .expect("initial admission")
        .conversation_id()
        .ok();
    let actor_did = admission
        .as_ref()
        .expect("initial admission")
        .subject()
        .to_owned();
    let actor_device_id = admission.as_ref().expect("initial admission").device_id();
    let delegation_token = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .as_ref()
        .and_then(|v| crate::chat_protocol::channel_auth::extract_delegation_token(Some(v)));
    if let Some(conversation_id) = conversation_id {
        let _ = context::authorize_channel_send_if_channel(
            pool,
            runtime,
            ENDPOINT,
            conversation_id,
            &actor_did,
            actor_device_id,
            delegation_token,
        )
        .await?;
    }

    for attempt in 0..2 {
        let traffic_prefetch = if let Some(conversation_id) = conversation_id {
            crate::chat_protocol::repository::relationship::prefetch_conversation_traffic_projection(
                pool,
                conversation_id,
                &actor_did,
                runtime.relationship_authority().as_ref(),
            )
            .await
        } else {
            Ok(None)
        };
        let current_admission = if attempt == 0 {
            admission
                .as_ref()
                .expect("initial admission")
                .clone_for_rolled_back_retry()
        } else {
            admission
                .take()
                .expect("rolled-back retry preserves initial admission")
        };
        let mut tx = pool
            .begin()
            .await
            .map_err(|_| ChatFailure::storage(ENDPOINT))?;
        let prepared = prelude::prepare_typing_admission(&mut tx, current_admission)
            .await
            .map_err(|e| context::operation_prelude_failure(ENDPOINT, e))?;
        let (authority, scope) = prepared.into_execution_parts();
        let response_bytes = match message_delivery::typing(
            &mut tx,
            &authority,
            &scope,
            runtime.relationship_authority().as_ref(),
            traffic_prefetch,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(MessageDeliveryError::StaleRelationshipProjection) if attempt == 0 => {
                let _ = tx.rollback().await;
                continue;
            }
            Err(err) => return Err(map_failure(err)),
        };
        let response_value: serde_json::Value = serde_json::from_slice(&response_bytes)
            .map_err(|_| ChatFailure::invariant(ENDPOINT))?;
        let event = response_value
            .get("typing")
            .cloned()
            .ok_or_else(|| ChatFailure::invariant(ENDPOINT))?;
        let roundtrip: crate::blue_catbird::chat::publish_typing::Output =
            serde_json::from_value(response_value.clone())
                .map_err(|_| ChatFailure::invariant(ENDPOINT))?;
        let _ = serde_json::to_value(roundtrip).map_err(|_| ChatFailure::invariant(ENDPOINT))?;
        tx.rollback()
            .await
            .map_err(|_| ChatFailure::storage(ENDPOINT))?;
        runtime.publish_typing(event).await;
        return context::canonical_json_response(ENDPOINT, 200, response_bytes);
    }
    Err(ChatFailure::protocol(
        ENDPOINT,
        ChatProtocolErrorCode::RelationshipPolicyUnavailable,
    ))
}

fn map_failure(error: MessageDeliveryError) -> ChatFailure {
    use ChatProtocolErrorCode as C;
    match error {
        MessageDeliveryError::Database(_) => ChatFailure::storage(ENDPOINT),
        MessageDeliveryError::InvalidCoordinates => {
            ChatFailure::protocol(ENDPOINT, C::StaleCoordinates)
        }
        MessageDeliveryError::DeviceNotLeaf => ChatFailure::protocol(ENDPOINT, C::DeviceNotLeaf),
        MessageDeliveryError::RecipientNotReady => {
            ChatFailure::protocol(ENDPOINT, C::RecipientNotReady)
        }
        MessageDeliveryError::RelationshipPolicyUnavailable
        | MessageDeliveryError::StaleRelationshipProjection => {
            ChatFailure::protocol(ENDPOINT, C::RelationshipPolicyUnavailable)
        }
        MessageDeliveryError::RelationshipSourceUnavailable => ChatFailure::unavailable(ENDPOINT),
        MessageDeliveryError::BlockedRelationship => {
            ChatFailure::protocol(ENDPOINT, C::BlockedRelationship)
        }
        MessageDeliveryError::RateLimited => {
            ChatFailure::rate_limited(ENDPOINT, std::num::NonZeroU64::MIN)
        }
        MessageDeliveryError::ConversationNotFound => {
            ChatFailure::protocol(ENDPOINT, C::ConversationNotFound)
        }
        MessageDeliveryError::ConversationNotAccepted => {
            ChatFailure::protocol(ENDPOINT, C::ConversationNotAccepted)
        }
        MessageDeliveryError::NotAuthorized => ChatFailure::protocol(ENDPOINT, C::NotAuthorized),
        MessageDeliveryError::IdempotencyConflict => {
            ChatFailure::protocol(ENDPOINT, C::IdempotencyConflict)
        }
        MessageDeliveryError::InvalidApplicationMessage
        | MessageDeliveryError::BlobNotFound
        | MessageDeliveryError::BlobBindingConflict
        | MessageDeliveryError::StaleSend
        | MessageDeliveryError::Invariant => ChatFailure::invariant(ENDPOINT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first event on a conversation has no traffic fallback from a
    /// recent send. Typing binds its conversation through `coordinates`.
    #[cfg(all(feature = "sim", feature = "test-support"))]
    #[tokio::test]
    async fn first_typing_checks_the_signed_coordinates_before_publishing() {
        use crate::chat_protocol::{
            relationship_policy::{SimSourceFault, TransportError},
            test_support::{
                seed_clean_slate_application_fixture_unsealed, sign_mutation_json_for_test,
            },
        };
        use crate::common::{fresh_db::fresh_fully_migrated_db, http_acceptance as http};
        use crate::realtime::StreamEvent;
        use axum::http::StatusCode;
        use serde_json::json;

        let db = fresh_fully_migrated_db("clean_slate_").await;
        let pool = db.connect(4).await;
        http::ensure_fence(&pool).await;
        let fixture = seed_clean_slate_application_fixture_unsealed(
            &pool,
            false,
            "did:web:chat.catbird.blue",
            Some([0xac; 32]),
            None,
        )
        .await
        .unwrap();
        let fault = SimSourceFault::default();
        let (router, runtime) =
            http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), |runtime| {
                runtime
                    .with_sim_faulty_relationships(fault.clone())
                    .unwrap()
            })
            .await;
        let mut events = runtime
            .subscribe_typing(&fixture.conversation_id.to_string())
            .await;
        let signing = http::random_p256();
        let jwk = http::public_jwk(&signing);
        let sender = http::Device {
            did: fixture.sender_did.clone(),
            device_id: fixture.sender_device_id,
            jkt: http::jwk_thumbprint(&jwk),
            signing,
            jwk,
        };
        http::cache_device_did(&sender).await;

        let id = uuid::Uuid::new_v4().to_string();
        let signed = sign_mutation_json_for_test(
            &json!({
                "$type": "blue.catbird.chat.defs#typingBody",
                "signatureDomain": "CATBIRD-CHAT-TYPING\u{0}",
                "typingId": id,
                "actorDid": sender.did,
                "actorDeviceId": sender.device_id,
                "keyId": fixture.sender_key_id,
                "authGeneration": 1,
                "coordinates": fixture.signed_request["body"]["prior"],
                "isTyping": true,
                "signedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            }),
            &ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed),
        )
        .unwrap();
        let body = serde_json::to_vec(&json!({"signedRequest": signed})).unwrap();
        let request = || {
            http::unsigned_json_request(&sender, "blue.catbird.chat.publishTyping", body.clone())
        };
        *fault.lock().unwrap() = Some(Err(TransportError::Network));
        let (status, unavailable) = http::send(router.clone(), request()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{unavailable}");
        assert_eq!(unavailable["error"], "RelationshipPolicyUnavailable");
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));

        *fault.lock().unwrap() = None;
        let (status, published) = http::send(router, request()).await;
        assert_eq!(status, StatusCode::OK, "{published}");
        assert_eq!(published["typing"]["typingId"], id);
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(event, StreamEvent::CleanTypingEvent { typing_id, is_typing: true, .. }
            if typing_id == id)
        );
        let snapshots: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat.relationship_projection_snapshots WHERE operation_scope = 'traffic'",
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(snapshots, 1);
    }

    /// A typing check whose relationship source could not answer now is the
    /// declared retryable answer (503, `Retry-After: 5`).
    #[test]
    fn relationship_source_unavailable_is_retryable() {
        let failure = map_failure(MessageDeliveryError::RelationshipSourceUnavailable);
        assert_eq!(
            failure.code(),
            Some(ChatProtocolErrorCode::RelationshipPolicyUnavailable)
        );
        let response = failure.into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .unwrap(),
            "5"
        );
    }

    #[tokio::test]
    async fn rate_limited_returns_429_with_retry_after_and_cors_expose() {
        use axum::http::{header, StatusCode};

        let failure = map_failure(MessageDeliveryError::RateLimited);
        assert_eq!(failure.code(), Some(ChatProtocolErrorCode::RateLimited));
        let response = failure.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
                .and_then(|v| v.to_str().ok()),
            Some("Retry-After")
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "RateLimited");
    }
}
