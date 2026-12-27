//! XRPC compositor for createConversation.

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
            creation::{self, CreationFacadeError},
            prelude::PreludeError,
            relationship::RelationshipRepositoryError,
        },
        state_machine::StateMachineError,
    },
    storage::DbPool,
};

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let endpoint = ChatEndpoint::CreateConversation;
    handle_inner(&pool, &runtime, endpoint, &headers, &body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}
async fn handle_inner(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    let mut admission =
        Some(context::admit_signed_operation_only(pool, runtime, endpoint, headers, body).await?);
    let completed_preflight = crate::chat_protocol::repository::auth::preflight_completed_response(
        pool,
        admission.as_ref().expect("initial admission"),
    )
    .await
    .map_err(|e| context::auth_repository_failure(endpoint, e))?
    .is_some();
    // The preflight is advisory only. A hit suppresses the expensive routing
    // lookup, but the canonical operation prelude still owns replay locking,
    // post-state proof, and response release inside the normal transaction.
    let (creation_principals, routing_intent) = if completed_preflight {
        (None, None)
    } else {
        let principals = admission
            .as_ref()
            .expect("initial admission")
            .creation_participant_dids()
            .map_err(|e| context::auth_repository_failure(endpoint, e))?;
        let routes =
            crate::chat_protocol::federation_routing::resolve_participant_routing_authoritative(
                pool,
                runtime.resolver().map(|resolver| resolver.as_ref()),
                &principals,
            )
            .await
            .map_err(|err| {
                tracing::warn!(
                    ?err,
                    "createConversation participant routing resolution failed"
                );
                context::routing_failure(endpoint, &err)
            })?;
        crate::federation::group_relay::stage_remote_group_participants(pool, &routes)
            .await
            .map_err(|err| {
                tracing::warn!(?err, "createConversation remote participant staging failed");
                context::remote_member_failure(endpoint, &err)
            })?;
        (
            Some(principals),
            Some(
                crate::chat_protocol::federation_routing::ConversationRoutingIntent::local_creation(
                    routes,
                ),
            ),
        )
    };

    let creation_operation = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/signedRequest/body/kind")
                .and_then(serde_json::Value::as_str)
                .map(|kind| {
                    if kind == "direct" {
                        crate::chat_protocol::relationship_policy::AdmissionOperation::Direct
                    } else {
                        crate::chat_protocol::relationship_policy::AdmissionOperation::Group
                    }
                })
        })
        .unwrap_or(crate::chat_protocol::relationship_policy::AdmissionOperation::Group);

    for attempt in 0..2 {
        let current_admission = match admission.take() {
            Some(admitted) => admitted,
            None => {
                context::admit_signed_operation_only(pool, runtime, endpoint, headers, body).await?
            }
        };
        if let Some(principals) = creation_principals.as_ref() {
            let inviter = current_admission.subject().to_owned();
            let pending_recipients: Vec<String> = principals
                .iter()
                .filter(|did| did.as_str() != inviter.as_str())
                .cloned()
                .collect();
            if !pending_recipients.is_empty() {
                let mut roster = principals.clone();
                roster.sort();
                roster.dedup();
                let scope = crate::chat_protocol::relationship_policy::ProjectionScope::Admission(
                    crate::chat_protocol::relationship_policy::AdmissionRequest {
                        inviter,
                        roster,
                        pending_recipients,
                        operation: creation_operation,
                    },
                );
                crate::chat_protocol::repository::relationship::prefetch_relationship_projection(
                    pool,
                    crate::chat_protocol::relationship_policy::ProjectionOperationScope::Creation,
                    scope,
                    runtime.relationship_authority().as_ref(),
                )
                .await
                .map_err(|e| creation_failure(endpoint, CreationFacadeError::Relationship(e)))?;
            }
        }

        let mut transaction = pool
            .begin()
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
        let prepared = crate::chat_protocol::repository::prelude::prepare_signed_operation(
            &mut transaction,
            current_admission,
        )
        .await
        .map_err(|e| context::operation_prelude_failure(endpoint, e))?;
        let outcome = match creation::execute_prepared_creation(
            &mut transaction,
            prepared,
            runtime.relationship_authority().as_ref(),
            runtime.i13_receipt_signer(),
            routing_intent.clone(),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(CreationFacadeError::Relationship(
                RelationshipRepositoryError::StaleOrMissingProjection,
            )) if attempt == 0 => {
                drop(transaction);
                continue;
            }
            Err(e) => return Err(creation_failure(endpoint, e)),
        };
        let response = context::canonical_json_response(
            endpoint,
            outcome.status(),
            outcome.response_bytes().to_vec(),
        )?;
        let value = serde_json::from_slice(outcome.response_bytes())
            .map_err(|_| ChatFailure::invariant(endpoint))?;
        let fanout =
            crate::federation::group_fanout::prepare_group_entry_fanout(&mut transaction, &value)
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?;
        transaction
            .commit()
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
        // Committed with its queued fan-out; the queue retries a failed send.
        if let Some(fanout) = fanout {
            let _ = fanout.deliver(pool, None).await;
        }
        return Ok(response);
    }

    Err(ChatFailure::unavailable(endpoint))
}

fn creation_failure(endpoint: ChatEndpoint, error: CreationFacadeError) -> ChatFailure {
    use ChatProtocolErrorCode as C;
    use CreationFacadeError as E;
    use RelationshipRepositoryError as R;
    use StateMachineError as S;

    match error {
        E::Database(_) | E::Delivery(_) => ChatFailure::storage(endpoint),
        E::Prelude(PreludeError::Authorization(error)) => {
            context::auth_repository_failure(endpoint, error)
        }
        E::Prelude(error) => context::operation_prelude_failure(endpoint, error),
        E::Primitive(_) => ChatFailure::protocol(endpoint, C::InvalidSignature),
        E::CreationHead(error) => match error {
            crate::chat_protocol::repository::core::CreationHeadHydrationError::ConversationExists => {
                ChatFailure::protocol(endpoint, C::ConversationAlreadyExists)
            }
            crate::chat_protocol::repository::core::CreationHeadHydrationError::Database(_) => {
                ChatFailure::storage(endpoint)
            }
            _ => ChatFailure::invariant(endpoint),
        },
        E::StateMachine(S::ExistingConversationConflict) => {
            ChatFailure::protocol(endpoint, C::ConversationAlreadyExists)
        }
        E::InvitationQuota(error) => match error {
            crate::chat_protocol::repository::core::InvitationQuotaHydrationError::Database(_) => {
                ChatFailure::storage(endpoint)
            }
            _ => ChatFailure::protocol(endpoint, C::InvitationLimitReached),
        },
        E::Relationship(error) => match error {
            R::Database(_) => ChatFailure::storage(endpoint),
            // A relationship source that could not answer now decided nothing.
            R::Unavailable | R::StaleOrMissingProjection => ChatFailure::unavailable(endpoint),
            R::InvalidAuthorityConfiguration(_) => {
                ChatFailure::protocol(endpoint, C::RelationshipPolicyUnavailable)
            }
            // Unusable evidence or a drifted scope witness. The evaluated
            // refusal is `S::InvalidPolicyAuthority` (BlockedRelationship).
            R::InvalidProjection => ChatFailure::invariant(endpoint),
        },
        E::StateMachine(S::InvalidPolicyAuthority) => {
            ChatFailure::protocol(endpoint, C::BlockedRelationship)
        }
        E::StateMachine(S::InvalidMetadataAuthority) => {
            ChatFailure::protocol(endpoint, C::InvalidMetadataSnapshot)
        }
        E::StateMachine(S::CoordinateOverflow) => {
            ChatFailure::protocol(endpoint, C::UnsupportedMlsProfile)
        }
        E::StateMachine(S::InvalidPublicState) => {
            ChatFailure::protocol(endpoint, C::InvalidGenesisGroupInfo)
        }
        E::StateMachine(
            S::DirectParticipantMutationForbidden | S::InvalidCreation | S::InvalidTransition,
        ) => ChatFailure::protocol(endpoint, C::InvalidRequest),
        E::DirectLookup(error) => match error {
            crate::chat_protocol::repository::core::DirectConversationLookupError::Database(_) => {
                ChatFailure::storage(endpoint)
            }
            _ => ChatFailure::invariant(endpoint),
        },
        E::StateMachine(_) => {
            ChatFailure::invariant(endpoint)
        }
        E::MissingMutation
        | E::InvalidCanonicalMaterial
        | E::ExecutionContext(_)
        | E::Executor(_) => ChatFailure::invariant(endpoint),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat_protocol::error::ChatProtocolErrorCode;
    use crate::chat_protocol::relationship_policy::RelationshipPolicyConfigError;
    use crate::chat_protocol::repository::core::CreationHeadHydrationError;
    use axum::http::{header::RETRY_AFTER, StatusCode};
    use serde_json::json;

    #[tokio::test]
    async fn creation_failure_maps_conversation_exists_to_conversation_already_exists_wire_response(
    ) {
        let endpoint = ChatEndpoint::CreateConversation;
        let err = CreationFacadeError::CreationHead(CreationHeadHydrationError::ConversationExists);
        let failure = creation_failure(endpoint, err);

        assert_eq!(
            failure.code(),
            Some(ChatProtocolErrorCode::ConversationAlreadyExists)
        );
        let http_response = failure.into_response();
        assert_eq!(http_response.status(), StatusCode::BAD_REQUEST);

        let body_bytes = axum::body::to_bytes(http_response.into_body(), usize::MAX)
            .await
            .expect("read error response body");
        let body_json: serde_json::Value =
            serde_json::from_slice(&body_bytes).expect("parse error response json");
        assert_eq!(
            body_json,
            json!({
                "error": "ConversationAlreadyExists",
                "message": "ConversationAlreadyExists"
            })
        );
    }

    /// A relationship source that could not answer now decided nothing: 503
    /// with a retry hint. This server's store failing is a 500 and a fixed
    /// configuration fault keeps its unhinted code. Unusable evidence or a
    /// drifted witness is not the evaluated refusal and stays an invariant.
    #[test]
    fn relationship_failures_keep_outage_store_and_invariant_distinct() {
        use RelationshipRepositoryError as R;
        let wire = |error| {
            let failure = creation_failure(
                ChatEndpoint::CreateConversation,
                CreationFacadeError::Relationship(error),
            );
            let response = failure.into_response();
            (
                response.status().as_u16(),
                response.headers().contains_key(RETRY_AFTER),
                failure.code().map(ChatProtocolErrorCode::as_str),
            )
        };
        assert_eq!(
            wire(R::Unavailable),
            (503, true, Some("RelationshipPolicyUnavailable"))
        );
        assert_eq!(
            wire(R::Database(sqlx::Error::PoolTimedOut)),
            (500, false, None)
        );
        assert_eq!(
            wire(R::InvalidAuthorityConfiguration(
                RelationshipPolicyConfigError::InvalidLimit,
            )),
            (503, false, Some("RelationshipPolicyUnavailable"))
        );
        assert_eq!(wire(R::InvalidProjection), (500, false, None));
    }
}
