//! Single-transaction request publication transport. A success response is only
//! constructed after commit; no separate creation, Add or send endpoint runs.
use super::{context, errors::ChatFailure, runtime::ChatRuntime};
use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::{
            direct_request_preparation::DirectRequestStoreError,
            direct_request_publication::{self, PublicationError, PublicationPreparation},
        },
        validation::TrustedRequestInstant,
    },
    federation::FederationError,
    storage::DbPool,
};
use axum::{
    body::Bytes,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub(super) async fn handle(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    inner(&pool, &runtime, &headers, &body)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}
async fn inner(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    let endpoint = ChatEndpoint::PublishDirectRequest;
    context::require_cutover(runtime, endpoint)?;
    let signer = runtime
        .request_receipt_signer()
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::CutoverRequired))?;
    let principal = context::verify_service_principal(pool, endpoint, headers).await?;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope<'a> {
        #[serde(rename = "signedRequest", borrow)]
        signed_request: &'a serde_json::value::RawValue,
    }
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let now = TrustedRequestInstant::capture()
        .map_err(|_| ChatFailure::invariant(endpoint))?
        .datetime();
    let parsed_req: serde_json::Value = serde_json::from_str(envelope.signed_request.get())
        .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let recipient_did = parsed_req["body"]["recipientDid"]
        .as_str()
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let actor_did = principal.did();
    let actor_device_id = parsed_req["body"]["actorDeviceId"]
        .as_str()
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let key_id = parsed_req["body"]["keyId"]
        .as_str()
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let signer_key: Option<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT k.signing_public_key, d.auth_generation FROM chat.device_keys k \
         JOIN chat.devices d ON d.user_did=k.user_did AND d.device_id=k.device_id \
         WHERE k.user_did=$1 AND k.device_id=$2 AND k.key_id=$3 \
           AND k.revoked_at IS NULL AND d.revoked_at IS NULL AND d.status='active' \
           AND k.enrollment_auth_generation<=d.auth_generation \
           AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                WHERE newer.user_did=k.user_did AND newer.device_id=k.device_id \
                  AND newer.enrollment_auth_generation>k.enrollment_auth_generation \
                  AND newer.enrollment_auth_generation<=d.auth_generation)",
    )
    .bind(actor_did)
    .bind(actor_device_id)
    .bind(key_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    let (signer_key, auth_generation) = signer_key
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::NotAuthorized))?;
    let verified = crate::chat_protocol::direct_request_transcript::verify_signed_request(
        crate::chat_protocol::direct_request_transcript::DirectRequestKind::Publish,
        envelope.signed_request.get().as_bytes(),
        &signer_key,
    )
    .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidSignature))?;
    if verified.actor_did() != Some(actor_did)
        || verified.actor_device_id() != Some(actor_device_id.to_string().as_str())
        || verified.auth_generation() != Some(auth_generation as u64)
    {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::NotAuthorized,
        ));
    }

    let request_id = parsed_req["body"]["requestId"]
        .as_str()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;

    let existing_route: Option<(String, uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT actor_did, actor_device_id, recipient_did, coordinator_did \
           FROM chat.direct_request_outbound_routes WHERE request_id=$1",
    )
    .bind(request_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    if let Some((route_actor, route_device, route_recipient, route_coord_did)) = existing_route {
        if route_actor == actor_did
            && route_device == actor_device_id
            && route_recipient == recipient_did
            && !crate::identity::dids_equivalent(&route_coord_did, &crate::identity::service_did())
        {
            let recorded = crate::federation::canonical_relay::resolve_recorded_coordinator(
                pool,
                &route_coord_did,
            )
            .await
            .map_err(|error| lookup_failure(error, DirectRequestStoreError::PolicyDenied))?;
            return relay_and_materialize_publish(
                pool,
                &recorded.endpoint,
                &route_coord_did,
                actor_did,
                actor_device_id,
                recipient_did,
                request_id,
                &parsed_req,
                now,
                endpoint,
            )
            .await;
        }
    }

    let pinned_attempt = crate::federation::canonical_relay::load_pinned_attempt_pair_routing(
        pool,
        request_id,
        actor_did,
        recipient_did,
    )
    .await
    .map_err(|error| lookup_failure(error, DirectRequestStoreError::PolicyDenied))?;
    let coord = if let Some(pinned) = pinned_attempt {
        crate::federation::canonical_relay::resolve_pinned_pair_coordinator(
            pool,
            &pinned.coordinator_did,
            &pinned.sender_home_ds,
            &pinned.recipient_home_ds,
        )
        .await
        .map_err(|error| lookup_failure(error, DirectRequestStoreError::PolicyDenied))?
    } else {
        crate::federation::canonical_relay::resolve_pair_coordinator(pool, actor_did, recipient_did)
            .await
            .map_err(|error| lookup_failure(error, DirectRequestStoreError::PolicyDenied))?
    };
    if !coord.is_sender_home {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::NotAuthorized,
        ));
    }
    if !coord.is_coordinator {
        return relay_and_materialize_publish(
            pool,
            coord.coordinator_endpoint(),
            &coord.coordinator_did,
            actor_did,
            actor_device_id,
            recipient_did,
            request_id,
            &parsed_req,
            now,
            endpoint,
        )
        .await;
    }

    // M-F04 + C33-AUTH-002: Resolve actor and recipient PDS device keys BEFORE opening PostgreSQL transaction
    let http = crate::federation::resolver::build_resolver_http_client();
    let resolver = crate::federation::resolver::DsResolver::with_default_endpoint(
        pool.clone(),
        http,
        crate::identity::service_did(),
        crate::identity::self_endpoint(),
        std::env::var("DEFAULT_DS_ENDPOINT").ok(),
        3600,
    );
    let actor_authorized_keys = resolver
        .resolve_authorized_device_keys(actor_did)
        .await
        .map_err(|error| lookup_failure(error, DirectRequestStoreError::PolicyDenied))?;
    let actor_key_id = parsed_req
        .pointer("/body/keyId")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let actor_key_authorized = actor_authorized_keys.iter().any(|k| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(k))
            == actor_key_id
            || base64::engine::general_purpose::STANDARD.encode(k) == actor_key_id
            || crate::chat_protocol::validation::ed25519_key_id(k)
                .map(|id| id.as_str() == actor_key_id)
                .unwrap_or(false)
    });
    if !actor_key_authorized {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::NotAuthorized,
        ));
    }

    let recipient_authorized_keys = if coord.is_coordinator && !coord.is_recipient_home {
        let keys = resolver
            .resolve_authorized_device_keys(recipient_did)
            .await
            .map_err(|error| {
                lookup_failure(error, DirectRequestStoreError::RecipientKeysUnavailable)
            })?;
        if keys.is_empty() {
            return Err(failure(PublicationError::Store(crate::chat_protocol::repository::direct_request_preparation::DirectRequestStoreError::RecipientKeysUnavailable)));
        }
        Some(keys)
    } else {
        None
    };

    let policy_prefetch = direct_request_publication::prefetch_publication_policy(
        pool,
        request_id,
        actor_did,
        recipient_did,
        runtime.relationship_authority().as_ref(),
    )
    .await;
    let mut tx = pool.begin().await.map_err(|error| {
        tracing::error!(%error, "publish_direct_request pool.begin failed");
        ChatFailure::storage(endpoint)
    })?;

    let conversation_id = uuid::Uuid::parse_str(
        parsed_req["body"]["conversationId"]
            .as_str()
            .unwrap_or_default(),
    )
    .unwrap_or_default();
    let first_message_id = uuid::Uuid::parse_str(
        parsed_req["body"]["firstMessageId"]
            .as_str()
            .unwrap_or_default(),
    )
    .unwrap_or_default();
    let (p1, p2) = if actor_did <= recipient_did {
        (actor_did, recipient_did)
    } else {
        (recipient_did, actor_did)
    };
    let pair_lock_key = format!("chat-direct-request-pair:{p1}:{p2}");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&pair_lock_key)
        .execute(&mut *tx)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;

    if let Some(_conflict) = crate::federation::canonical_relay::check_pair_owner_fence(
        &mut tx,
        actor_did,
        recipient_did,
        request_id,
        Some(&coord.coordinator_did),
    )
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?
    {
        return Err(failure(PublicationError::Store(crate::chat_protocol::repository::direct_request_preparation::DirectRequestStoreError::IdentityConflict)));
    }

    if let Some(recipient_authorized_keys) = recipient_authorized_keys.as_ref() {
        let selected_recipient_keys: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT k.signing_public_key \
             FROM chat.direct_request_selected_devices s \
             JOIN chat.device_keys k ON k.user_did = s.owner_did AND k.device_id = s.owner_device_id AND k.key_id = s.owner_key_id \
             WHERE s.request_id = $1 AND s.owner_did = $2"
        )
        .bind(request_id)
        .bind(recipient_did)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;

        for pk in &selected_recipient_keys {
            if !recipient_authorized_keys.iter().any(|k| k == pk) {
                return Err(failure(PublicationError::Store(crate::chat_protocol::repository::direct_request_preparation::DirectRequestStoreError::RecipientKeysUnavailable)));
            }
        }
    }

    let prepared = direct_request_publication::prepare_publication(
        &mut tx,
        &principal,
        envelope.signed_request.get().as_bytes(),
        signer,
        runtime.relationship_authority().as_ref(),
        now,
        runtime.request_producers_enabled(),
        policy_prefetch,
    )
    .await
    .map_err(failure)?;
    let pair_routing = crate::federation::canonical_relay::PinnedPairRouting::from_canonical_pair(
        actor_did,
        recipient_did,
        &coord,
    );
    let bytes = match prepared {
        PublicationPreparation::Terminal(bytes) => bytes,
        PublicationPreparation::Ready(prepared) => {
            direct_request_publication::execute_publication_with_pair_routing(
                &mut tx,
                *prepared,
                signer,
                runtime.i13_receipt_signer(),
                runtime.relationship_authority().as_ref(),
                Some(&pair_routing),
            )
            .await
            .map_err(failure)?
        }
    };
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| ChatFailure::invariant(endpoint))?;
    receipt["$type"] = serde_json::json!("blue.catbird.chat.defs#signedDirectRequestReceipt");
    crate::chat_protocol::direct_request_transcript::present_read_presentation(
        "directRequestOutcome",
        &mut receipt,
    )
    .map_err(|_| ChatFailure::invariant(endpoint))?;
    let response = serde_json::to_vec(&serde_json::json!({"outcome":receipt}))
        .map_err(|_| ChatFailure::invariant(endpoint))?;

    let mut deliver_input_opt = None;
    let mut queue_id_opt = None;

    if coord.is_coordinator && !coord.is_recipient_home {
        // A pruned opening is never delivered again (O7): its bytes never return.
        let entry_row: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT accepted_payload_bytes FROM chat.entries \
              WHERE transition_id = $1 AND payload_pruned_at IS NULL",
        )
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;

        let pub_row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT full_welcome, signed_publication FROM chat.direct_request_publications \
              WHERE request_id = $1 AND opening_pruned_at IS NULL AND pruned_at IS NULL",
        )
        .bind(request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;

        if let (Some(entry_bytes), Some((welcome, signed_pub))) = (entry_row, pub_row) {
            let entry_val: serde_json::Value = serde_json::from_slice(&entry_bytes)
                .map_err(|_| ChatFailure::invariant(endpoint))?;
            let full_welcome_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&welcome));
            let signed_pub_val = Some(
                serde_json::from_slice(&signed_pub)
                    .map_err(|_| ChatFailure::invariant(endpoint))?,
            );
            let deliveries = parsed_req
                .pointer("/body/artifacts/welcome/deliveries")
                .or_else(|| parsed_req.pointer("/artifacts/welcome/deliveries"))
                .or_else(|| receipt.pointer("/receipt/artifacts/welcome/deliveries"))
                .or_else(|| receipt.pointer("/artifacts/welcome/deliveries"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            let deliver_input = crate::federation::canonical_relay::DeliverDirectRequestInput {
                request_id,
                conversation_id,
                first_message_id,
                entry: entry_val,
                deliveries,
                publication_receipt: receipt.clone(),
                coordinator_did: coord.coordinator_did.clone(),
                full_welcome_bytes: full_welcome_b64,
                signed_publication: signed_pub_val,
            };

            let queue_id = format!("direct-request-delivery-{request_id}");
            let payload_bytes =
                serde_json::to_vec(&deliver_input).map_err(|_| ChatFailure::invariant(endpoint))?;

            crate::federation::queue::enqueue_c33_in_tx(
                pool,
                &mut tx,
                &queue_id,
                &coord.recipient_home.did,
                &coord.recipient_home.endpoint,
                "blue.catbird.mlsDS.deliverDirectRequest",
                &payload_bytes,
                &conversation_id.to_string(),
                "",
            )
            .await
            .map_err(enqueue_failure)?;

            deliver_input_opt = Some(deliver_input);
            queue_id_opt = Some(queue_id);
        }
    }

    tx.commit().await.map_err(|error| {
        trace_database_failure("commit", &error);
        ChatFailure::storage(endpoint)
    })?;

    if let (Some(deliver_input), Some(queue_id)) = (deliver_input_opt, queue_id_opt) {
        if let Ok(()) = crate::federation::canonical_relay::deliver_direct_request_to_peer(
            &coord.recipient_home.endpoint,
            &coord.recipient_home.did,
            deliver_input,
        )
        .await
        {
            let _ = crate::federation::queue::mark_delivered_by_id(pool, &queue_id).await;
        }
    }

    Ok(context::json_ok(response))
}

#[allow(clippy::too_many_arguments)]
async fn relay_and_materialize_publish(
    pool: &DbPool,
    coordinator_endpoint: &str,
    coordinator_did: &str,
    actor_did: &str,
    actor_device_id: uuid::Uuid,
    recipient_did: &str,
    request_id: uuid::Uuid,
    parsed_req: &serde_json::Value,
    now: chrono::DateTime<chrono::Utc>,
    endpoint: ChatEndpoint,
) -> Result<Response, ChatFailure> {
    // Fast local idempotent replay check. A mirror whose opening ciphertext was
    // pruned (O7) keeps only its signed publication's digest to compare.
    type MirrorReplay = (Vec<u8>, Option<Vec<u8>>, Vec<u8>);
    let existing: Option<MirrorReplay> = sqlx::query_as(
        "SELECT publication_receipt, signed_publication, signed_publication_sha256 \
         FROM chat.direct_request_transport_inbox \
         WHERE request_id=$1 AND sender_did=$2 AND sender_device_id=$3 \
         LIMIT 1",
    )
    .bind(request_id)
    .bind(actor_did)
    .bind(actor_device_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    if let Some((receipt_bytes, signed_bytes, signed_sha256)) = existing {
        let same = match signed_bytes {
            Some(signed_bytes) => {
                &serde_json::from_slice::<serde_json::Value>(&signed_bytes)
                    .map_err(|_| ChatFailure::invariant(endpoint))?
                    == parsed_req
            }
            None => {
                use sha2::Digest as _;
                sha2::Sha256::digest(
                    serde_json::to_vec(parsed_req).map_err(|_| ChatFailure::invariant(endpoint))?,
                )
                .as_slice()
                    == signed_sha256.as_slice()
            }
        };
        if !same {
            return Err(ChatFailure::protocol(
                endpoint,
                ChatProtocolErrorCode::IdempotencyConflict,
            ));
        }
        return Ok(context::json_ok(super::direct_requests::output(
            crate::chat_protocol::repository::direct_request_preparation::DirectRequestResult::Terminal(
                receipt_bytes,
            ),
            endpoint,
        )?));
    }

    let relayed = crate::federation::canonical_relay::relay_publish_direct_request(
        coordinator_endpoint,
        coordinator_did,
        parsed_req,
    )
    .await;
    // Only a coordinator's answer records the route: answered, it binds the
    // pair permanently. Not reaching it decided nothing here; a coordinator
    // that did apply a timed-out relay replays its receipt to the identical
    // retry.
    if let Err(error) = &relayed {
        if error.is_retryable() {
            return Err(super::direct_requests::unavailable(endpoint, error));
        }
    }

    sqlx::query(
        "INSERT INTO chat.direct_request_outbound_routes \
            (request_id, actor_did, actor_device_id, recipient_did, coordinator_did, created_at, answered_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $6) \
         ON CONFLICT (request_id) DO UPDATE \
            SET answered_at=COALESCE(chat.direct_request_outbound_routes.answered_at, EXCLUDED.answered_at), \
                binding_expires_at=NULL \
         WHERE chat.direct_request_outbound_routes.actor_did=EXCLUDED.actor_did \
           AND chat.direct_request_outbound_routes.actor_device_id=EXCLUDED.actor_device_id \
           AND chat.direct_request_outbound_routes.recipient_did=EXCLUDED.recipient_did \
           AND chat.direct_request_outbound_routes.coordinator_did=EXCLUDED.coordinator_did",
    )
    .bind(request_id)
    .bind(actor_did)
    .bind(actor_device_id)
    .bind(recipient_did)
    .bind(coordinator_did)
    .bind(crate::sim_hooks::current_utc())
    .execute(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;

    let relayed = relayed.map_err(|e| {
        tracing::error!("relay_publish_direct_request failed: {e:?}");
        failure(PublicationError::Store(
            crate::chat_protocol::repository::direct_request_preparation::DirectRequestStoreError::PolicyDenied,
        ))
    })?;

    let receipt_val = relayed.get("outcome").unwrap_or(&relayed);
    let receipt_type = receipt_val
        .pointer("/receipt/$type")
        .or_else(|| receipt_val.pointer("/body/receipt/$type"))
        .or_else(|| receipt_val.get("$type"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let is_published = receipt_type == "blue.catbird.chat.defs#directRequestPublishedReceipt"
        || (receipt_type == "blue.catbird.chat.defs#signedDirectRequestReceipt"
            && receipt_val
                .pointer("/receipt/$type")
                .and_then(|v| v.as_str())
                == Some("blue.catbird.chat.defs#directRequestPublishedReceipt"));

    if !is_published {
        // A non-published outcome (e.g. rejection) has no published conversation.
        // Return the relayed receipt without writing phantom transport rows.
        let bytes = serde_json::to_vec(&relayed).map_err(|_| ChatFailure::invariant(endpoint))?;
        return Ok(context::json_ok(bytes));
    }

    let receipt = materialize_sender_home_published_mirror(
        pool,
        coordinator_did,
        actor_did,
        actor_device_id,
        recipient_did,
        request_id,
        receipt_val,
        relayed.get("entry"),
        Some(parsed_req),
        now,
        endpoint,
    )
    .await?;

    let resp_bytes = serde_json::to_vec(&serde_json::json!({ "outcome": receipt }))
        .map_err(|_| ChatFailure::invariant(endpoint))?;
    Ok(context::json_ok(resp_bytes))
}
#[path = "publish_direct_request_mirror.rs"]
mod sender_mirror;
pub(super) use sender_mirror::materialize_sender_home_published_mirror;
/// A dependency's failure, by type (see `direct_requests::dependency_failure`),
/// whose authoritative answer is the declared `refused`.
fn lookup_failure(error: FederationError, refused: DirectRequestStoreError) -> ChatFailure {
    super::direct_requests::dependency_failure(ChatEndpoint::PublishDirectRequest, error, |_| {
        failure(PublicationError::Store(refused))
    })
}
/// Queueing the publication's delivery to the recipient's home in its
/// transaction. This DS's peer policy refusing that home refuses the request;
/// a peer queue that is full now decides nothing; this DS's own store, or a
/// payload that contradicts the delivery already queued, fails here.
fn enqueue_failure(error: FederationError) -> ChatFailure {
    let endpoint = ChatEndpoint::PublishDirectRequest;
    match error {
        FederationError::OutboundQueuePeerCapExceeded { .. }
        | FederationError::OutboundQueueConvoPeerCapExceeded { .. } => {
            super::direct_requests::unavailable(endpoint, &error)
        }
        FederationError::AuthFailed { .. } => failure(PublicationError::Store(
            DirectRequestStoreError::PolicyDenied,
        )),
        error => {
            tracing::error!(%error, "publish_direct_request delivery enqueue failed");
            ChatFailure::storage(endpoint)
        }
    }
}
fn failure(error: PublicationError) -> ChatFailure {
    tracing::warn!(?error, "publish_direct_request failure");
    use crate::chat_protocol::repository::direct_request_preparation::DirectRequestStoreError as E;
    let endpoint = ChatEndpoint::PublishDirectRequest;
    match error {
        PublicationError::Disabled => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::CutoverRequired)
        }
        PublicationError::Database(error) | PublicationError::Store(E::Database(error)) => {
            trace_database_failure("prepare_or_execute", &error);
            ChatFailure::storage(endpoint)
        }
        PublicationError::Store(E::Unavailable) => {
            super::direct_requests::unavailable(endpoint, &error)
        }
        PublicationError::Store(E::InvalidSignature) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidSignature)
        }
        PublicationError::Store(E::IdentityConflict) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::PreparationConflict)
        }
        PublicationError::Store(E::Expired) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::PreparationExpired)
        }
        PublicationError::Store(E::IncludedAuthorityChanged) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::PreparationRevoked)
        }
        PublicationError::Store(E::PolicyDenied) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::RequestPolicyDenied)
        }
        PublicationError::Store(E::QuotaExceeded) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::CapacityUnavailable)
        }
        PublicationError::Store(E::RecipientKeysUnavailable) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::RecipientKeysUnavailable)
        }
        PublicationError::Store(E::RecipientAuthorityUnsupported) => ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::RecipientAuthorityUnsupported,
        ),
        PublicationError::Store(E::ProtocolUpgradeRequired) => {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::ProtocolUpgradeRequired)
        }
        // This DS's own receipt, snapshot and transaction invariants.
        PublicationError::Invariant
        | PublicationError::Store(E::ForeignTransaction | E::InvalidReceipt) => {
            ChatFailure::invariant(endpoint)
        }
    }
}

fn trace_database_failure(stage: &'static str, error: &sqlx::Error) {
    use sha2::{Digest, Sha256};
    // Database messages/details can interpolate a rejected row's contents.
    // A fingerprint identifies static migration exceptions without logging
    // signed envelopes, ciphertext, registration tokens, or SQL parameters.
    let database = error.as_database_error();
    tracing::error!(
        stage,
        code = database
            .and_then(|error| error.code())
            .as_deref()
            .unwrap_or("non_database"),
        constraint = database
            .and_then(|error| error.constraint())
            .unwrap_or("none"),
        message_fingerprint = database
            .map(|error| format!("{:x}", Sha256::digest(error.message().as_bytes())))
            .as_deref()
            .unwrap_or("none"),
        "encrypted request publication transaction failed"
    );
}

#[cfg(test)]
mod signature_error_tests {
    use super::*;
    use crate::chat_protocol::repository::direct_request_preparation::DirectRequestStoreError;

    #[tokio::test]
    async fn invalid_publication_signature_uses_declared_public_error() {
        let failure = failure(PublicationError::Store(
            DirectRequestStoreError::InvalidSignature,
        ));
        assert_eq!(
            failure.code(),
            Some(ChatProtocolErrorCode::InvalidSignature)
        );
        let response = failure.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"error":"InvalidSignature", "message":"InvalidSignature"})
        );
    }

    /// The status, `Retry-After` hint and error name `failure` reaches the
    /// client with.
    async fn answer(failure: ChatFailure) -> (axum::http::StatusCode, Option<String>, String) {
        let response = failure.into_response();
        let retry_after = response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .map(|value| value.to_str().unwrap().to_owned());
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (
            status,
            retry_after,
            body["error"].as_str().unwrap().to_owned(),
        )
    }

    /// Publication answers each failure by type: this DS's own store 500 with
    /// no retry hint, a key authority or peer queue that cannot take it now
    /// 503 `CapacityUnavailable` with one, an authoritative refusal its
    /// declared code, and this DS's own invariants 500.
    #[tokio::test]
    async fn publication_failures_are_answered_by_their_type() {
        use axum::http::StatusCode;
        let storage = (
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            "InternalServerError".to_owned(),
        );
        let unavailable = (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("5".to_owned()),
            "CapacityUnavailable".to_owned(),
        );
        let refused = |code: &str| (StatusCode::BAD_REQUEST, None, code.to_owned());
        let keys = || DirectRequestStoreError::RecipientKeysUnavailable;

        // The pair's, the actor's and the recipient's authorities.
        let failure_of =
            lookup_failure(FederationError::Database(sqlx::Error::PoolTimedOut), keys());
        assert_eq!(answer(failure_of).await, storage);
        let page_unavailable = FederationError::ResolutionFailed {
            did: "did:web:recipient.example.com".into(),
            kind: crate::federation::ResolutionFailureKind::HttpStatus {
                status: 503,
                message: "PDS device-record page returned status 503".into(),
            },
        };
        assert_eq!(
            answer(lookup_failure(page_unavailable, keys())).await,
            unavailable
        );
        let unauthorized =
            FederationError::Forbidden("recipient PDS authorizes no MLS device keys".into());
        assert_eq!(
            answer(lookup_failure(unauthorized, keys())).await,
            refused("RecipientKeysUnavailable")
        );
        let undeclared = FederationError::Unsupported("chat declaration record absent".into());
        assert_eq!(
            answer(lookup_failure(
                undeclared,
                DirectRequestStoreError::PolicyDenied
            ))
            .await,
            refused("RequestPolicyDenied")
        );

        // Queueing the delivery to the recipient's home in the transaction.
        let full = FederationError::OutboundQueuePeerCapExceeded {
            target_ds_did: "did:web:recipient-home.example.com".into(),
            pending: 10,
            limit: 10,
        };
        assert_eq!(answer(enqueue_failure(full)).await, unavailable);
        let suspended = FederationError::AuthFailed {
            reason: "Peer DS is suspended".into(),
        };
        assert_eq!(
            answer(enqueue_failure(suspended)).await,
            refused("RequestPolicyDenied")
        );
        let stored = FederationError::Database(sqlx::Error::PoolTimedOut);
        assert_eq!(answer(enqueue_failure(stored)).await, storage);

        // The publication's own refusal and invariants.
        let elsewhere =
            PublicationError::Store(DirectRequestStoreError::RecipientAuthorityUnsupported);
        assert_eq!(
            answer(failure(elsewhere)).await,
            refused("RecipientAuthorityUnsupported")
        );
        for invariant in [
            PublicationError::Invariant,
            PublicationError::Store(DirectRequestStoreError::InvalidReceipt),
            PublicationError::Store(DirectRequestStoreError::ForeignTransaction),
        ] {
            assert_eq!(answer(failure(invariant)).await, storage);
        }
    }
}
