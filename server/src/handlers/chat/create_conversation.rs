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
    crate::chat_protocol::box_fut(|| handle_inner(&pool, &runtime, endpoint, &headers, &body))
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
    let mut admission = Some(
        crate::chat_protocol::box_fut(|| {
            context::admit_signed_operation_only(pool, runtime, endpoint, headers, body)
        })
        .await?,
    );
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
        let routes = crate::chat_protocol::box_fut(|| {
            crate::chat_protocol::federation_routing::resolve_participant_routing_authoritative(
                pool,
                runtime.resolver().map(|resolver| resolver.as_ref()),
                &principals,
            )
        })
        .await
        .map_err(|err| {
            tracing::warn!(
                ?err,
                "createConversation participant routing resolution failed"
            );
            context::routing_failure(endpoint, &err)
        })?;
        crate::chat_protocol::box_fut(|| {
            crate::federation::group_relay::stage_remote_group_participants(pool, &routes)
        })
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

    let creation_operation = admission
        .as_ref()
        .expect("initial admission")
        .creation_conversation_kind()
        .ok()
        .map(creation_admission_operation);

    // Pre-tx OD-1C workspace-binding validation & unauthenticated `publicRead: false`
    // probe (invariant `O3`: zero network I/O inside PostgreSQL write transactions).
    if !completed_preflight {
        let initial_adm = admission.as_ref().expect("initial admission");
        let parsed_binding = initial_adm
            .workspace_binding()
            .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
        if let Some(binding) = parsed_binding {
            if initial_adm.creation_conversation_kind().ok() != Some("channel") {
                return Err(ChatFailure::protocol(
                    endpoint,
                    ChatProtocolErrorCode::InvalidRequest,
                ));
            }
            crate::chat_protocol::box_fut(|| {
                runtime
                    .channel_authorizer()
                    .verify_workspace_binding(&binding)
            })
            .await
            .map_err(|err| ChatFailure::channel_auth(endpoint, err))?;
        }
    }

    for attempt in 0..2 {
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
        // A concurrent completion or existing direct pair takes precedence.
        // Only fresh admission consumes this result after the locked lookup.
        let scope = creation_principals
            .as_ref()
            .zip(creation_operation)
            .and_then(|(principals, operation)| {
                build_creation_admission_scope(current_admission.subject(), principals, operation)
            });
        let relationship_prefetch = if let Some(scope) = scope {
            crate::chat_protocol::box_fut(|| {
                crate::chat_protocol::repository::relationship::prefetch_relationship_projection(
                    pool,
                    crate::chat_protocol::relationship_policy::ProjectionOperationScope::Creation,
                    scope,
                    runtime.relationship_authority().as_ref(),
                )
            })
            .await
        } else {
            Ok(())
        };

        let mut transaction = pool
            .begin()
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
        let prepared = crate::chat_protocol::box_fut(|| {
            crate::chat_protocol::repository::prelude::prepare_signed_operation(
                &mut transaction,
                current_admission,
            )
        })
        .await
        .map_err(|e| context::operation_prelude_failure(endpoint, e))?;
        let outcome = match crate::chat_protocol::box_fut(|| {
            creation::execute_prepared_creation(
                &mut transaction,
                prepared,
                runtime.relationship_authority().as_ref(),
                runtime.i13_receipt_signer(),
                routing_intent.clone(),
                relationship_prefetch,
            )
        })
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
        let fanout = crate::chat_protocol::box_fut(|| {
            crate::federation::group_fanout::prepare_group_entry_fanout(&mut transaction, &value)
        })
        .await
        .map_err(|error| {
            tracing::error!(?error, "createConversation fanout preparation failed");
            ChatFailure::storage(endpoint)
        })?;
        transaction.commit().await.map_err(|error| {
            tracing::error!(?error, "createConversation transaction commit failed");
            ChatFailure::storage(endpoint)
        })?;
        // Committed with its queued fan-out; the queue retries a failed send.
        if let Some(fanout) = fanout {
            let _ = fanout.deliver(pool, None).await;
        }
        return Ok(response);
    }

    Err(ChatFailure::unavailable(endpoint))
}

fn creation_admission_operation(
    conversation_kind: &str,
) -> crate::chat_protocol::relationship_policy::AdmissionOperation {
    if conversation_kind == "direct" {
        crate::chat_protocol::relationship_policy::AdmissionOperation::Direct
    } else {
        crate::chat_protocol::relationship_policy::AdmissionOperation::Group
    }
}

fn build_creation_admission_scope(
    inviter: &str,
    principals: &[String],
    operation: crate::chat_protocol::relationship_policy::AdmissionOperation,
) -> Option<crate::chat_protocol::relationship_policy::ProjectionScope> {
    let mut pending_recipients: Vec<String> = principals
        .iter()
        .filter(|did| did.as_str() != inviter)
        .cloned()
        .collect();
    pending_recipients.sort();
    pending_recipients.dedup();
    if pending_recipients.is_empty() {
        return None;
    }
    let mut roster = principals.to_vec();
    roster.sort();
    roster.dedup();
    Some(
        crate::chat_protocol::relationship_policy::ProjectionScope::Admission(
            crate::chat_protocol::relationship_policy::AdmissionRequest {
                inviter: inviter.to_owned(),
                roster,
                pending_recipients,
                operation,
            },
        ),
    )
}

fn creation_failure(endpoint: ChatEndpoint, error: CreationFacadeError) -> ChatFailure {
    use ChatProtocolErrorCode as C;
    use CreationFacadeError as E;
    use RelationshipRepositoryError as R;
    use StateMachineError as S;

    match error {
        E::Database(ref db_err) => {
            tracing::error!(?db_err, "createConversation database error");
            ChatFailure::storage(endpoint)
        }
        E::Delivery(ref del_err) => {
            tracing::error!(?del_err, "createConversation delivery error");
            ChatFailure::storage(endpoint)
        }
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
            R::Blocked => ChatFailure::protocol(endpoint, C::BlockedRelationship),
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

    #[test]
    fn creation_admission_operation_maps_direct_and_group_and_sorts_pending_recipients() {
        use crate::chat_protocol::relationship_policy::{
            AdmissionOperation, AdmissionRequest, ProjectionScope,
        };

        assert_eq!(
            creation_admission_operation("direct"),
            AdmissionOperation::Direct
        );
        assert_eq!(
            creation_admission_operation("group"),
            AdmissionOperation::Group
        );

        let inviter = "did:plc:alicefixtureaaaaaaaaaaaa";
        // Unsorted participant list with duplicates must canonicalize both
        // `roster` and `pending_recipients` identically to `seal_creation_fallback_scope`.
        let principals = vec![
            "did:plc:charliefxtureaaaaaaaaaaa".to_string(),
            inviter.to_string(),
            "did:plc:bobfixtureaaaaaaaaaaaaaa".to_string(),
            "did:plc:charliefxtureaaaaaaaaaaa".to_string(),
        ];
        let scope = build_creation_admission_scope(inviter, &principals, AdmissionOperation::Group)
            .expect("non-empty pending recipients produce an admission scope");
        assert_eq!(
            scope,
            ProjectionScope::Admission(AdmissionRequest {
                inviter: inviter.to_string(),
                roster: vec![
                    "did:plc:alicefixtureaaaaaaaaaaaa".to_string(),
                    "did:plc:bobfixtureaaaaaaaaaaaaaa".to_string(),
                    "did:plc:charliefxtureaaaaaaaaaaa".to_string(),
                ],
                pending_recipients: vec![
                    "did:plc:bobfixtureaaaaaaaaaaaaaa".to_string(),
                    "did:plc:charliefxtureaaaaaaaaaaa".to_string(),
                ],
                operation: AdmissionOperation::Group,
            })
        );
    }

    #[test]
    fn direct_conversation_creation_canonical_mutation_selects_direct_admission_operation() {
        use crate::chat_protocol::relationship_policy::AdmissionOperation;
        use crate::chat_protocol::transcript::decode_canonical_signed_mutation;
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};

        let make_creation_wrapper = |conversation_kind: &str| {
            let b64_32 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
            let b64_hash =
                base64::engine::general_purpose::STANDARD.encode(Sha256::digest([0x42u8; 32]));
            let cid = "11111111-1111-4111-9111-111111111111";
            let tid = "22222222-2222-4222-9222-222222222222";
            let did_a = "did:plc:alicefixtureaaaaaaaaaaaa";
            let did_b = "did:plc:bobfixtureaaaaaaaaaaaaaa";
            let dev_a = "70707070-7070-4070-b070-707070707070";
            let key_id = "KQLZhgER2qO_IONmgFTzed9UBVZAelmChZDKQ-_gagQ";
            json!({
                "body": {
                    "$type": "blue.catbird.chat.defs#creationBody",
                    "signatureDomain": "CATBIRD-CHAT-CREATE\u{0000}",
                    "conversationId": cid,
                    "transitionId": tid,
                    "conversationKind": conversation_kind,
                    "absence": true,
                    "actorDid": did_a,
                    "actorDeviceId": dev_a,
                    "authGeneration": 1,
                    "idempotencyKey": "33333333-3333-4333-9333-333333333333",
                    "keyId": key_id,
                    "signedAt": "2026-07-22T14:05:09.123Z",
                    "manifest": {
                        "actorLeaf": {
                            "userDid": did_a,
                            "deviceId": dev_a,
                            "leafOrigin": "genesis"
                        },
                        "participants": [
                            { "userDid": did_a, "status": "active", "role": "admin" },
                            { "userDid": did_b, "status": "active", "role": "admin" }
                        ]
                    },
                    "genesisGroupInfo": {
                        "framing": "mlsMessage",
                        "contentType": "groupInfo",
                        "bytes": b64_32,
                        "sha256": b64_hash
                    },
                    "next": {
                        "conversationId": cid,
                        "generation": 0,
                        "stateVersion": 0,
                        "groupId": b64_32,
                        "epoch": 0,
                        "groupContextHash": b64_32,
                        "confirmationTag": b64_32,
                        "lifecycle": "active"
                    },
                    "metadataSnapshot": {
                        "coordinate": {
                            "conversationId": base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::parse_str(cid).unwrap().as_bytes()),
                            "generation": 0,
                            "groupId": b64_32,
                            "epoch": 0,
                            "groupContextHash": b64_32,
                            "confirmationTag": b64_32
                        },
                        "originTransitionId": tid,
                        "metadataVersion": 1,
                        "nonce": base64::engine::general_purpose::STANDARD.encode([0x73u8; 12]),
                        "ciphertext": b64_32,
                        "ciphertextSha256": b64_hash,
                        "ciphertextSize": 32,
                        "authorProof": {
                            "authorDid": did_a,
                            "authorDeviceId": dev_a,
                            "authorKeyId": key_id,
                            "signaturePublicKey": b64_32,
                            "authGenerationAtOrigin": 1,
                            "originTransitionId": tid,
                            "originSeq": 1,
                            "roleAtOrigin": "admin",
                            "deviceStatusAtOrigin": "active"
                        }
                    }
                },
                "signature": base64::engine::general_purpose::STANDARD.encode([0u8; 64])
            })
        };

        let direct_bytes = serde_json::to_vec(&make_creation_wrapper("direct")).unwrap();
        let direct_canonical = decode_canonical_signed_mutation(&direct_bytes).unwrap();
        assert_eq!(
            direct_canonical.creation_conversation_kind().unwrap(),
            "direct"
        );
        assert_eq!(
            creation_admission_operation(direct_canonical.creation_conversation_kind().unwrap()),
            AdmissionOperation::Direct
        );
        let cloned = direct_canonical.clone_for_rolled_back_retry();
        assert_eq!(cloned.creation_conversation_kind().unwrap(), "direct");
        assert_eq!(cloned.request_digest(), direct_canonical.request_digest());

        let group_bytes = serde_json::to_vec(&make_creation_wrapper("group")).unwrap();
        let group_canonical = decode_canonical_signed_mutation(&group_bytes).unwrap();
        assert_eq!(
            creation_admission_operation(group_canonical.creation_conversation_kind().unwrap()),
            AdmissionOperation::Group
        );
    }
}
