//! Thin transport adapters. The repository owns signed admission, ordered locks,
//! attempt claims and commit-before-response behavior; feature activation is off
//! until the dedicated receipt authority has passed its durable startup check.
use super::{context, errors::ChatFailure, runtime::ChatRuntime};
use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::direct_request_preparation::{
            self as requests, DirectRequestResult, DirectRequestStoreError,
        },
    },
    storage::DbPool,
};
use axum::{
    body::Bytes,
    extract::{RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use base64::Engine;
use std::sync::Arc;

fn failure(endpoint: ChatEndpoint, error: DirectRequestStoreError) -> ChatFailure {
    tracing::warn!(%error, endpoint = endpoint.nsid(), "direct request repository failure");
    let code = match error {
        DirectRequestStoreError::Database(_) => return ChatFailure::storage(endpoint),
        DirectRequestStoreError::Unavailable => return unavailable(endpoint, &error),
        DirectRequestStoreError::ForeignTransaction | DirectRequestStoreError::InvalidReceipt => {
            return ChatFailure::invariant(endpoint)
        }
        DirectRequestStoreError::IdentityConflict => ChatProtocolErrorCode::PreparationConflict,
        DirectRequestStoreError::InvalidSignature => ChatProtocolErrorCode::InvalidSignature,
        DirectRequestStoreError::Expired => ChatProtocolErrorCode::PreparationExpired,
        DirectRequestStoreError::QuotaExceeded => ChatProtocolErrorCode::CapacityUnavailable,
        DirectRequestStoreError::RecipientKeysUnavailable => {
            ChatProtocolErrorCode::RecipientKeysUnavailable
        }
        DirectRequestStoreError::RecipientAuthorityUnsupported => {
            ChatProtocolErrorCode::RecipientAuthorityUnsupported
        }
        DirectRequestStoreError::IncludedAuthorityChanged => {
            ChatProtocolErrorCode::PreparationRevoked
        }
        DirectRequestStoreError::PolicyDenied => ChatProtocolErrorCode::RequestPolicyDenied,
        DirectRequestStoreError::ProtocolUpgradeRequired => {
            ChatProtocolErrorCode::ProtocolUpgradeRequired
        }
    };
    ChatFailure::protocol(endpoint, code)
}
/// A source the request depends on could not answer now: the pair
/// coordinator, the recipient's home, or a declaration, key or authority
/// lookup (closed federation gate, connect or timeout, 5xx, 429). That decides
/// nothing: the endpoint's declared retryable `CapacityUnavailable`, 503 with
/// a 5 s retry. Only an authoritative answer refuses.
pub(super) fn unavailable(endpoint: ChatEndpoint, error: &impl std::fmt::Debug) -> ChatFailure {
    tracing::warn!(
        ?error,
        endpoint = endpoint.nsid(),
        "direct request source unavailable"
    );
    ChatFailure::unavailable(endpoint)
}
/// A dependency's failure, by type. This DS's own store failing is a storage
/// failure, matched first: `FederationError::is_retryable` holds for
/// `Database`. A source that could not answer now is [`unavailable`]; only an
/// authoritative answer is `refused`.
pub(super) fn dependency_failure(
    endpoint: ChatEndpoint,
    error: crate::federation::FederationError,
    refused: impl FnOnce(&crate::federation::FederationError) -> ChatFailure,
) -> ChatFailure {
    match error {
        crate::federation::FederationError::Database(_)
        | crate::federation::FederationError::Storage(_) => {
            tracing::error!(%error, endpoint = endpoint.nsid(), "direct request dependency storage failure");
            ChatFailure::storage(endpoint)
        }
        error if error.is_retryable() => unavailable(endpoint, &error),
        error => {
            tracing::warn!(%error, endpoint = endpoint.nsid(), "direct request dependency refused");
            refused(&error)
        }
    }
}
/// The recipient home's key authority. Its refusal, or a recipient PDS that
/// authorizes no device key, is `RecipientKeysUnavailable`.
fn recipient_keys_failure(
    endpoint: ChatEndpoint,
    error: crate::federation::FederationError,
) -> ChatFailure {
    dependency_failure(endpoint, error, |_| {
        failure(endpoint, DirectRequestStoreError::RecipientKeysUnavailable)
    })
}
/// The pair's coordinator, or a home it is resolved from, for `prepare` and
/// the relayed `getDirectRequestOutcome`. Its authoritative refusal is
/// `RecipientAuthorityUnsupported` for an absent, unsupported or unauthorized
/// authority and `RequestPolicyDenied` otherwise.
fn coordinator_failure(
    endpoint: ChatEndpoint,
    error: crate::federation::FederationError,
) -> ChatFailure {
    dependency_failure(endpoint, error, |error| {
        failure(
            endpoint,
            match error {
                crate::federation::FederationError::Unsupported(_)
                | crate::federation::FederationError::AuthFailed { .. }
                | crate::federation::FederationError::EndpointNotFound { .. } => {
                    DirectRequestStoreError::RecipientAuthorityUnsupported
                }
                _ => DirectRequestStoreError::PolicyDenied,
            },
        )
    })
}
/// C33: a recipient whose home did not resolve is classified by its own
/// declaration. Absence keeps the canonical path (no keys there is
/// `RecipientKeysUnavailable`), a declared authority other than this one is
/// unsupported, and a malformed declaration is denied. A declaration that
/// could not be read now, or a declared home whose resolution failed
/// transiently, decides nothing: `Unavailable` records no refusal, and an
/// attempt already recorded still replays.
fn recipient_authority_refusal(
    declared: Result<Option<String>, crate::chat_protocol::relationship_policy::AuthorityError>,
    unresolved: &crate::federation::FederationError,
    self_did: &str,
) -> Option<DirectRequestStoreError> {
    match declared {
        Ok(None) => None,
        Ok(Some(authority)) if crate::identity::dids_equivalent(&authority, self_did) => None,
        Ok(Some(_)) if unresolved.is_retryable() => Some(DirectRequestStoreError::Unavailable),
        Ok(Some(_)) => Some(DirectRequestStoreError::RecipientAuthorityUnsupported),
        Err(error) if crate::chat_protocol::relationship_policy::source_unavailable(error) => {
            Some(DirectRequestStoreError::Unavailable)
        }
        Err(_) => Some(DirectRequestStoreError::PolicyDenied),
    }
}
pub(super) fn output(
    result: DirectRequestResult,
    endpoint: ChatEndpoint,
) -> Result<Vec<u8>, ChatFailure> {
    let mut payload = match result {
        DirectRequestResult::Keys(bytes) => return Ok(bytes),
        DirectRequestResult::Unknown(id) => {
            serde_json::json!({"$type":"blue.catbird.chat.defs#directRequestUnknownOutcome","requestId":id.to_string()})
        }
        DirectRequestResult::Prepared(bytes) => {
            serde_json::json!({"$type":"blue.catbird.chat.defs#directRequestPreparedOutcome","preparation":serde_json::from_slice::<serde_json::Value>(&bytes).map_err(|_|ChatFailure::invariant(endpoint))?})
        }
        DirectRequestResult::Terminal(bytes) => {
            let mut value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|_| ChatFailure::invariant(endpoint))?;
            value["$type"] = serde_json::json!("blue.catbird.chat.defs#signedDirectRequestReceipt");
            value
        }
    };
    payload = crate::chat_protocol::direct_request_transcript::normalize_read_presentation(
        &serde_json::to_vec(&payload).map_err(|_| ChatFailure::invariant(endpoint))?,
        "directRequestOutcome",
        true,
    )
    .map_err(|_| ChatFailure::invariant(endpoint))?;
    // Outcomes and mutation receipts echo retained bare-base64 signed bytes;
    // present them as lexicon `{"$bytes":…}` at response time only.
    crate::chat_protocol::direct_request_transcript::present_read_presentation(
        "directRequestOutcome",
        &mut payload,
    )
    .map_err(|_| ChatFailure::invariant(endpoint))?;
    let bytes = serde_json::to_vec(&serde_json::json!({"outcome":payload}))
        .map_err(|_| ChatFailure::invariant(endpoint))?;
    if bytes.len() > 8_388_608 {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::ArtifactTooLarge,
        ));
    }
    Ok(bytes)
}
async fn mutate(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
    endpoint: ChatEndpoint,
) -> Result<Response, ChatFailure> {
    let signer = runtime
        .request_receipt_signer()
        .ok_or_else(|| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::CutoverRequired))?;
    if !runtime.request_producers_enabled()
        && matches!(
            endpoint,
            ChatEndpoint::PrepareDirectRequest | ChatEndpoint::PublishDirectRequestKeys
        )
    {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::CutoverRequired,
        ));
    }
    let principal = context::verify_service_principal(pool, endpoint, headers).await?;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope<'a> {
        #[serde(rename = "signedRequest", borrow)]
        signed_request: &'a serde_json::value::RawValue,
    }
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
    let now = crate::chat_protocol::validation::TrustedRequestInstant::capture()
        .map_err(|_| ChatFailure::invariant(endpoint))?
        .datetime();

    if endpoint == ChatEndpoint::PrepareDirectRequest {
        let parsed_req: serde_json::Value = serde_json::from_str(envelope.signed_request.get())
            .map_err(|_| ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest))?;
        let body = parsed_req.get("body").ok_or_else(|| {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
        })?;

        let req_actor_did = body
            .get("actorDid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
            })?;
        if req_actor_did != principal.did() {
            tracing::warn!(
                claimed_actor = %req_actor_did,
                principal = %principal.did(),
                "signed prepare actorDid does not match authenticated principal"
            );
            return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict));
        }
        let actor_did = principal.did();

        let recipient_did = body
            .get("recipientDid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
            })?;
        if !crate::chat_protocol::is_bare_did(recipient_did) || recipient_did == actor_did {
            return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict));
        }

        let actor_device_id_str = body
            .get("actorDeviceId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
            })?;
        let actor_device_id = uuid::Uuid::parse_str(actor_device_id_str)
            .map_err(|_| failure(endpoint, DirectRequestStoreError::IdentityConflict))?;

        let key_id = body.get("keyId").and_then(|v| v.as_str()).ok_or_else(|| {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
        })?;

        let auth_generation = body
            .get("authGeneration")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
            })?;

        let request_id_str = body
            .get("requestId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
            })?;
        let request_id = uuid::Uuid::parse_str(request_id_str)
            .map_err(|_| failure(endpoint, DirectRequestStoreError::InvalidReceipt))?;

        let sender_key_row: Option<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT k.signing_public_key, d.auth_generation \
             FROM chat.device_keys k \
             JOIN chat.devices d ON d.user_did = k.user_did AND d.device_id = k.device_id \
             WHERE k.user_did = $1 \
               AND k.device_id = $2 \
               AND k.key_id = $3 \
               AND d.auth_generation = $4 \
               AND d.status = 'active' \
               AND d.revoked_at IS NULL \
               AND k.revoked_at IS NULL \
               AND k.enrollment_auth_generation<=d.auth_generation \
               AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                    WHERE newer.user_did=k.user_did AND newer.device_id=k.device_id \
                      AND newer.enrollment_auth_generation>k.enrollment_auth_generation \
                      AND newer.enrollment_auth_generation<=d.auth_generation)",
        )
        .bind(actor_did)
        .bind(actor_device_id)
        .bind(key_id)
        .bind(auth_generation)
        .fetch_optional(pool)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;

        let (signing_public_key, verified_auth_gen) = sender_key_row.ok_or_else(|| {
            tracing::warn!(
                actor_did,
                %actor_device_id,
                key_id,
                auth_generation,
                "sender active non-revoked device/key not found or generation mismatch"
            );
            failure(endpoint, DirectRequestStoreError::IdentityConflict)
        })?;

        let verified = crate::chat_protocol::direct_request_transcript::verify_signed_request(
            crate::chat_protocol::direct_request_transcript::DirectRequestKind::Prepare,
            envelope.signed_request.get().as_bytes(),
            &signing_public_key,
        )
        .map_err(|_| failure(endpoint, DirectRequestStoreError::InvalidSignature))?;

        let pinned_attempt = crate::federation::canonical_relay::load_pinned_attempt_pair_routing(
            pool,
            request_id,
            actor_did,
            recipient_did,
        )
        .await
        .map_err(|error| coordinator_failure(endpoint, error))?;
        let (coord, unresolved_recipient) = if let Some(pinned) = pinned_attempt {
            (
                crate::federation::canonical_relay::resolve_pinned_pair_coordinator(
                    pool,
                    &pinned.coordinator_did,
                    &pinned.sender_home_ds,
                    &pinned.recipient_home_ds,
                )
                .await
                .map_err(|error| coordinator_failure(endpoint, error))?,
                None,
            )
        } else {
            let existing_route: Option<(String, uuid::Uuid, String, String)> = sqlx::query_as(
                "SELECT actor_did, actor_device_id, recipient_did, coordinator_did \
                   FROM chat.direct_request_outbound_routes WHERE request_id=$1",
            )
            .bind(request_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
            if let Some((route_actor, route_device, route_recipient, route_coord_did)) =
                existing_route
            {
                if route_actor != actor_did
                    || route_device != actor_device_id
                    || route_recipient != recipient_did
                {
                    return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict));
                }
                if !crate::identity::dids_equivalent(
                    &route_coord_did,
                    &crate::identity::service_did(),
                ) {
                    let recorded =
                        crate::federation::canonical_relay::resolve_recorded_coordinator(
                            pool,
                            &route_coord_did,
                        )
                        .await
                        .map_err(|error| coordinator_failure(endpoint, error))?;
                    let self_did = crate::identity::service_did_base();
                    let self_home = crate::federation::DsEndpoint {
                        did: self_did,
                        endpoint: crate::identity::self_endpoint(),
                        supported_cipher_suites: None,
                        federation_capabilities: Some(
                            crate::federation::local_federation_capabilities(),
                        ),
                    };
                    let coordinator_did = recorded.did.clone();
                    (
                        crate::federation::canonical_relay::CanonicalPairCoordinator {
                            sender_home: self_home,
                            recipient_home: recorded,
                            coordinator_did,
                            is_coordinator: false,
                            is_sender_home: true,
                            is_recipient_home: false,
                        },
                        None,
                    )
                } else {
                    crate::federation::canonical_relay::resolve_prepare_pair_coordinator(
                        pool,
                        actor_did,
                        recipient_did,
                    )
                    .await
                    .map_err(|error| coordinator_failure(endpoint, error))?
                }
            } else {
                crate::federation::canonical_relay::resolve_prepare_pair_coordinator(
                    pool,
                    actor_did,
                    recipient_did,
                )
                .await
                .map_err(|error| coordinator_failure(endpoint, error))?
            }
        };
        let authority_refusal = match unresolved_recipient {
            // This DS's own store failing while resolving the recipient's home
            // decided nothing about it, whatever its declaration says.
            Some(
                error @ (crate::federation::FederationError::Database(_)
                | crate::federation::FederationError::Storage(_)),
            ) => return Err(coordinator_failure(endpoint, error)),
            Some(unresolved) => recipient_authority_refusal(
                runtime
                    .relationship_authority()
                    .recipient_chat_authority(recipient_did)
                    .await,
                &unresolved,
                &crate::identity::service_did(),
            ),
            None => None,
        };
        if !coord.is_sender_home {
            return Err(ChatFailure::protocol(
                endpoint,
                ChatProtocolErrorCode::NotAuthorized,
            ));
        }

        // This preflight is advisory; the pair-locked transaction rechecks the attempt.
        // An attempt recorded here (such as a durable refusal) replays here.
        let has_existing_attempt: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.direct_request_attempts WHERE request_id=$1)",
        )
        .bind(request_id)
        .fetch_one(pool)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
        if !coord.is_coordinator && !has_existing_attempt {
            let mut route_tx = pool
                .begin()
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?;
            let (p1, p2) = if actor_did <= recipient_did {
                (actor_did, recipient_did)
            } else {
                (recipient_did, actor_did)
            };
            let pair_lock_key = format!("chat-direct-request-pair:{p1}:{p2}");
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(&pair_lock_key)
                .execute(&mut *route_tx)
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?;

            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(format!("chat-direct-request-outbound:{actor_did}"))
                .execute(&mut *route_tx)
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?;
            let observed_at = crate::sim_hooks::current_utc();
            let (recent, existing): (i64, bool) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM chat.direct_request_outbound_routes WHERE actor_did=$1 AND created_at>$3::timestamptz-INTERVAL '1 hour'), \
                        EXISTS(SELECT 1 FROM chat.direct_request_outbound_routes WHERE request_id=$2 AND actor_did=$1)",
            )
            .bind(actor_did)
            .bind(request_id)
            .bind(observed_at)
            .fetch_one(&mut *route_tx)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
            if recent >= 20 && !existing {
                return Err(failure(endpoint, DirectRequestStoreError::QuotaExceeded));
            }
            if let Some(
                crate::federation::canonical_relay::PairFenceConflict::ForeignCoordinator {
                    ..
                },
            ) = crate::federation::canonical_relay::check_pair_owner_fence(
                &mut route_tx,
                actor_did,
                recipient_did,
                request_id,
                Some(&coord.coordinator_did),
            )
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?
            {
                return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict));
            }
            // An unanswered route binds the pair until no preparation made from
            // these signed bytes could still be live; an identical retry, which
            // derives the same instant, never moves it.
            let binding_expires_at = requests::latest_preparation_expiry(&verified)
                .map_err(|error| failure(endpoint, error))?;
            // `xmin` is the row version this transaction writes: inserting the
            // route or, for an identical concurrent prepare, rewriting it.
            let Some(route_version): Option<String> = sqlx::query_scalar(
                "INSERT INTO chat.direct_request_outbound_routes \
                    (request_id, actor_did, actor_device_id, recipient_did, coordinator_did, created_at, binding_expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (request_id) DO UPDATE SET request_id=EXCLUDED.request_id \
                 WHERE chat.direct_request_outbound_routes.actor_did=EXCLUDED.actor_did \
                   AND chat.direct_request_outbound_routes.actor_device_id=EXCLUDED.actor_device_id \
                   AND chat.direct_request_outbound_routes.recipient_did=EXCLUDED.recipient_did \
                   AND chat.direct_request_outbound_routes.coordinator_did=EXCLUDED.coordinator_did \
                 RETURNING xmin::text",
            )
            .bind(request_id)
            .bind(actor_did)
            .bind(actor_device_id)
            .bind(recipient_did)
            .bind(&coord.coordinator_did)
            .bind(observed_at)
            .bind(binding_expires_at)
            .fetch_optional(&mut *route_tx)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?
            else {
                return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict));
            };
            route_tx
                .commit()
                .await
                .map_err(|_| ChatFailure::storage(endpoint))?;
            let relay_payload = serde_json::json!({
                "signedRequest": parsed_req,
                "senderDeviceKey": {
                    "deviceId": actor_device_id.to_string(),
                    "keyId": key_id,
                    "signingPublicKey": base64::engine::general_purpose::STANDARD.encode(&signing_public_key),
                    "authGeneration": verified_auth_gen,
                }
            });

            let relayed = crate::federation::canonical_relay::relay_prepare_direct_request(
                coord.coordinator_endpoint(),
                &coord.coordinator_did,
                &relay_payload,
            )
            .await;
            if let Err(error) = &relayed {
                if error.is_retryable() {
                    // Withdraw the route (and quota slot) only if this attempt
                    // inserted it and no identical concurrent prepare has written
                    // it since: that prepare's relay may have been answered. The
                    // identical retry records it again, and a coordinator that did
                    // apply a timed-out relay replays its answer to that retry.
                    if !existing {
                        let mut cleanup_tx = pool
                            .begin()
                            .await
                            .map_err(|_| ChatFailure::storage(endpoint))?;
                        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                            .bind(&pair_lock_key)
                            .execute(&mut *cleanup_tx)
                            .await
                            .map_err(|_| ChatFailure::storage(endpoint))?;
                        sqlx::query(
                            "DELETE FROM chat.direct_request_outbound_routes \
                             WHERE request_id=$1 AND xmin::text=$2",
                        )
                        .bind(request_id)
                        .bind(&route_version)
                        .execute(&mut *cleanup_tx)
                        .await
                        .map_err(|_| ChatFailure::storage(endpoint))?;
                        cleanup_tx
                            .commit()
                            .await
                            .map_err(|_| ChatFailure::storage(endpoint))?;
                    }
                    return Err(unavailable(endpoint, error));
                }
            }
            // The coordinator answered, or the relay failed for a reason no
            // retry cures: from now on the route binds the pair permanently. The
            // upsert restores a route the sweep deleted while this relay was in
            // flight.
            sqlx::query(
                "INSERT INTO chat.direct_request_outbound_routes \
                    (request_id, actor_did, actor_device_id, recipient_did, coordinator_did, created_at, answered_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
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
            .bind(&coord.coordinator_did)
            .bind(observed_at)
            .bind(crate::sim_hooks::current_utc())
            .execute(pool)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
            let outcome = match relayed {
                Ok(outcome) => outcome,
                Err(crate::federation::FederationError::RemoteError { status: 409, .. }) => {
                    return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict))
                }
                Err(_) => return Err(failure(endpoint, DirectRequestStoreError::PolicyDenied)),
            };
            let bytes =
                serde_json::to_vec(&outcome).map_err(|_| ChatFailure::invariant(endpoint))?;
            return Ok(context::json_ok(bytes));
        } else {
            // Reservation and PDS authority resolution must not hold a pool connection.
            // A recipient home or key source that cannot answer now leaves the pending
            // reservation intent in place: the identical retry resumes that reservation.
            let remote_bootstrap = if !has_existing_attempt && !coord.is_recipient_home {
                let authorized_keys =
                    crate::federation::canonical_relay::resolve_remote_recipient_device_keys(
                        pool,
                        recipient_did,
                    )
                    .await
                    .map_err(|error| recipient_keys_failure(endpoint, error))?;
                let devices =
                    crate::federation::canonical_relay::reserve_remote_recipient_bootstrap(
                        pool,
                        &coord.recipient_home.endpoint,
                        &coord.recipient_home.did,
                        request_id,
                        actor_did,
                        recipient_did,
                        Some(parsed_req.clone()),
                    )
                    .await
                    .map_err(|error| recipient_keys_failure(endpoint, error))?;
                Some((devices, authorized_keys))
            } else {
                None
            };

            let mut authority_refusal = match authority_refusal {
                Some(refusal) => Some(refusal),
                None if !has_existing_attempt => {
                    requests::preflight_recipient_chat_authority(
                        runtime.relationship_authority().as_ref(),
                        recipient_did,
                    )
                    .await
                }
                None => None,
            };

            let mut operation = Err(ChatFailure::unavailable(endpoint));
            for attempt in 0..2 {
                let mut prefetch_failure = None;
                if !has_existing_attempt && authority_refusal.is_none() {
                    if let Err(error) =
                        crate::chat_protocol::repository::relationship::prefetch_direct_request_preparation_projection(
                            pool,
                            actor_did,
                            recipient_did,
                            runtime.relationship_authority().as_ref(),
                        )
                        .await
                    {
                        use crate::chat_protocol::repository::relationship::RelationshipRepositoryError as R;
                        match error {
                            R::Database(_) => {
                                prefetch_failure = Some(ChatFailure::storage(endpoint));
                            }
                            R::Unavailable | R::StaleOrMissingProjection => {
                                prefetch_failure = Some(unavailable(endpoint, &error));
                            }
                            R::Blocked
                            | R::InvalidAuthorityConfiguration(_)
                            | R::InvalidProjection => {
                                authority_refusal = Some(DirectRequestStoreError::PolicyDenied);
                            }
                        }
                    }
                }

                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|_| ChatFailure::storage(endpoint))?;
                let mut retry_stale = false;
                let prepared = async {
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
                    if crate::federation::canonical_relay::check_pair_owner_fence(
                        &mut tx,
                        actor_did,
                        recipient_did,
                        request_id,
                        Some(&coord.coordinator_did),
                    )
                    .await
                    .map_err(|_| ChatFailure::storage(endpoint))?
                    .is_some()
                    {
                        return Err(failure(endpoint, DirectRequestStoreError::IdentityConflict));
                    }
                    let existing: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM chat.direct_request_attempts WHERE request_id=$1)",
                    )
                    .bind(request_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| ChatFailure::storage(endpoint))?;
                    if !existing {
                        // The pair lock decides whether this is a new attempt.
                        // An identical prepare may have completed during prefetch.
                        if let Some(failure) = prefetch_failure {
                            return Err(failure);
                        }
                        if let Some((devices, authorized_keys)) = remote_bootstrap.as_ref() {
                            crate::federation::canonical_relay::stage_remote_recipient_devices(
                                &mut tx,
                                request_id,
                                devices,
                                authorized_keys,
                                now,
                            )
                            .await
                            .map_err(|error| recipient_keys_failure(endpoint, error))?;
                        }
                    }
                    let attempt_pair_routing = authority_refusal.is_none().then(|| {
                        crate::federation::canonical_relay::PinnedAttemptPairRouting::from_canonical_pair(
                            &coord,
                        )
                    });
                    let refusal_for_attempt = authority_refusal.as_ref().map(|err| match err {
                        DirectRequestStoreError::Unavailable => {
                            DirectRequestStoreError::Unavailable
                        }
                        DirectRequestStoreError::RecipientAuthorityUnsupported => {
                            DirectRequestStoreError::RecipientAuthorityUnsupported
                        }
                        _ => DirectRequestStoreError::PolicyDenied,
                    });
                    let result = match requests::prepare_direct_request_with_pair_routing(
                        &mut tx,
                        &principal,
                        envelope.signed_request.get().as_bytes(),
                        signer,
                        runtime.relationship_authority().as_ref(),
                        now,
                        refusal_for_attempt,
                        attempt_pair_routing.as_ref(),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(DirectRequestStoreError::Unavailable) if attempt == 0 => {
                            retry_stale = true;
                            return Err(failure(endpoint, DirectRequestStoreError::Unavailable));
                        }
                        Err(error) => return Err(failure(endpoint, error)),
                    };
                    let release_remote = !matches!(&result, DirectRequestResult::Prepared(_));
                    let bytes = output(result, endpoint)?;
                    Ok::<_, ChatFailure>((bytes, release_remote))
                }
                .await;
                match prepared {
                    Ok(result) => {
                        tx.commit()
                            .await
                            .map_err(|_| ChatFailure::storage(endpoint))?;
                        operation = Ok(result);
                        break;
                    }
                    Err(error) => {
                        tx.rollback()
                            .await
                            .map_err(|_| ChatFailure::storage(endpoint))?;
                        if retry_stale {
                            continue;
                        }
                        operation = Err(error);
                        break;
                    }
                }
            }

            // A concurrent Prepared replay shares the same idempotent remote lease.
            // Only terminal outcomes or refused new attempts release it, after tx
            // completion; a transient failure keeps it for the identical retry.
            let release_remote = match &operation {
                Ok((_, release)) => *release,
                Err(error) => remote_bootstrap.is_some() && !error.is_transient(),
            };
            if release_remote && !coord.is_recipient_home {
                crate::federation::canonical_relay::release_remote_recipient_bootstrap(
                    pool,
                    &coord.recipient_home.endpoint,
                    &coord.recipient_home.did,
                    request_id,
                    recipient_did,
                )
                .await
                // A home that could not answer now is retryable: the identical
                // retry replays this outcome and releases again.
                .map_err(|error| {
                    dependency_failure(endpoint, error, |_| ChatFailure::storage(endpoint))
                })?;
            }
            let (bytes, _) = operation?;
            return Ok(context::json_ok(bytes));
        }
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
    let result = match endpoint {
        ChatEndpoint::PublishDirectRequestKeys => {
            requests::publish_direct_request_keys(
                &mut tx,
                &principal,
                envelope.signed_request.get().as_bytes(),
                now,
            )
            .await
        }
        ChatEndpoint::CancelDirectRequestPreparation => {
            requests::cancel_direct_request(
                &mut tx,
                &principal,
                envelope.signed_request.get().as_bytes(),
                signer,
                now,
            )
            .await
        }
        _ => return Err(ChatFailure::invariant(endpoint)),
    }
    .map_err(|e| failure(endpoint, e))?;
    let bytes = output(result, endpoint)?;
    if bytes.len() > 8_388_608 {
        return Err(ChatFailure::protocol(
            endpoint,
            ChatProtocolErrorCode::ArtifactTooLarge,
        ));
    }
    tx.commit()
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
    Ok(context::json_ok(bytes))
}
macro_rules! handler {
    ($name:ident,$endpoint:ident) => {
        pub(super) async fn $name(
            State(pool): State<DbPool>,
            State(runtime): State<Arc<ChatRuntime>>,
            headers: HeaderMap,
            body: Bytes,
        ) -> Response {
            match mutate(&pool, &runtime, &headers, &body, ChatEndpoint::$endpoint).await {
                Ok(response) => response,
                Err(error) => error.into_response(),
            }
        }
    };
}
handler!(publish_keys, PublishDirectRequestKeys);
handler!(prepare, PrepareDirectRequest);
handler!(cancel, CancelDirectRequestPreparation);
pub(super) async fn outcome(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    async fn run(
        pool: &DbPool,
        runtime: &ChatRuntime,
        headers: &HeaderMap,
        query: Option<&str>,
    ) -> Result<Response, ChatFailure> {
        let endpoint = ChatEndpoint::GetDirectRequestOutcome;
        let signer = runtime.request_receipt_signer().ok_or_else(|| {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::CutoverRequired)
        })?;
        let principal = context::verify_service_principal(pool, endpoint, headers).await?;
        let mut device = None;
        let mut request = None;
        for (k, v) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            let value =
                crate::chat_protocol::validation::CanonicalUuidV4::parse(&v).map_err(|_| {
                    ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
                })?;
            let id = uuid::Uuid::from_bytes(*value.as_bytes());
            match k.as_ref() {
                "actorDeviceId" if device.is_none() => device = Some(id),
                "requestId" if request.is_none() => request = Some(id),
                _ => {
                    return Err(ChatFailure::protocol(
                        endpoint,
                        ChatProtocolErrorCode::InvalidRequest,
                    ))
                }
            }
        }
        let device = device.ok_or_else(|| {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
        })?;
        let request = request.ok_or_else(|| {
            ChatFailure::protocol(endpoint, ChatProtocolErrorCode::InvalidRequest)
        })?;
        crate::chat_protocol::read_auth::verify_chat_read_headers(
            pool,
            endpoint,
            principal.did(),
            &device.to_string(),
            headers,
        )
        .await?;
        let now = crate::chat_protocol::validation::TrustedRequestInstant::capture()
            .map_err(|_| ChatFailure::invariant(endpoint))?
            .datetime();
        let route: Option<(String, uuid::Uuid, String, String)> = sqlx::query_as(
            "SELECT actor_did, actor_device_id, recipient_did, coordinator_did \
             FROM chat.direct_request_outbound_routes WHERE request_id=$1",
        )
        .bind(request)
        .fetch_optional(pool)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
        if let Some((actor_did, actor_device_id, recipient_did, coordinator_did)) = route {
            if actor_did != principal.did() || actor_device_id != device {
                return Err(ChatFailure::protocol(
                    endpoint,
                    ChatProtocolErrorCode::NotAuthorized,
                ));
            }
            if crate::identity::dids_equivalent(&coordinator_did, &crate::identity::service_did()) {
                return Err(ChatFailure::invariant(endpoint));
            }

            // Fast local idempotent replay check: if mirror already exists on sender home
            let existing: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT publication_receipt FROM chat.direct_request_transport_inbox \
                 WHERE request_id=$1 AND sender_did=$2 AND sender_device_id=$3 LIMIT 1",
            )
            .bind(request)
            .bind(&actor_did)
            .bind(actor_device_id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
            if let Some(receipt_bytes) = existing {
                return Ok(context::json_ok(output(
                    DirectRequestResult::Terminal(receipt_bytes),
                    endpoint,
                )?));
            }

            let recorded = crate::federation::canonical_relay::resolve_recorded_coordinator(
                pool,
                &coordinator_did,
            )
            .await
            .map_err(|error| coordinator_failure(endpoint, error))?;

            let result = crate::federation::canonical_relay::relay_get_outcome(
                &recorded.endpoint,
                &coordinator_did,
                request,
                device,
            )
            .await
            .map_err(|error| coordinator_failure(endpoint, error))?;

            let outcome_val = result.get("outcome").unwrap_or(&result);
            let receipt_type = outcome_val
                .pointer("/receipt/$type")
                .or_else(|| outcome_val.pointer("/body/receipt/$type"))
                .or_else(|| outcome_val.get("$type"))
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let is_published = receipt_type
                == "blue.catbird.chat.defs#directRequestPublishedReceipt"
                || (receipt_type == "blue.catbird.chat.defs#signedDirectRequestReceipt"
                    && outcome_val
                        .pointer("/receipt/$type")
                        .and_then(|v| v.as_str())
                        == Some("blue.catbird.chat.defs#directRequestPublishedReceipt"));

            if is_published {
                let receipt = crate::handlers::chat::publish_direct_request::materialize_sender_home_published_mirror(
                    pool,
                    &coordinator_did,
                    &actor_did,
                    actor_device_id,
                    &recipient_did,
                    request,
                    outcome_val,
                    result.get("entry"),
                    None,
                    now,
                    endpoint,
                ).await?;
                let bytes = serde_json::to_vec(&serde_json::json!({"outcome": receipt}))
                    .map_err(|_| ChatFailure::invariant(endpoint))?;
                return Ok(context::json_ok(bytes));
            }

            let bytes =
                serde_json::to_vec(&result).map_err(|_| ChatFailure::invariant(endpoint))?;
            return Ok(context::json_ok(bytes));
        }
        let recipient_receipt: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT publication_receipt FROM chat.direct_request_transport_inbox \
             WHERE request_id=$1 AND recipient_did=$2 AND recipient_device_id=$3",
        )
        .bind(request)
        .bind(principal.did())
        .bind(device)
        .fetch_optional(pool)
        .await
        .map_err(|_| ChatFailure::storage(endpoint))?;
        if let Some(receipt) = recipient_receipt {
            return Ok(context::json_ok(output(
                DirectRequestResult::Terminal(receipt),
                endpoint,
            )?));
        }
        let mut tx = pool.begin().await.map_err(|error| {
            tracing::error!(%error, "get_direct_request_outcome pool.begin failed");
            ChatFailure::storage(endpoint)
        })?;
        let result =
            requests::get_direct_request_outcome(&mut tx, &principal, device, request, signer, now)
                .await
                .map_err(|e| failure(endpoint, e))?;
        let bytes = output(result, endpoint)?;
        tx.commit()
            .await
            .map_err(|_| ChatFailure::storage(endpoint))?;
        Ok(context::json_ok(bytes))
    }
    match run(&pool, &runtime, &headers, query.as_deref()).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{chat_protocol::relationship_policy::AuthorityError, federation::FederationError};

    /// Only the recipient's own authoritative answer refuses: a declaration
    /// that could not be read now, or a declared home whose resolution failed
    /// transiently, is the retryable `CapacityUnavailable` and records nothing.
    #[test]
    fn unresolved_recipient_is_refused_only_by_its_own_declaration() {
        const SELF: &str = "did:web:chat.catbird.blue";
        const PEER: &str = "did:web:chat.federated-peer.org";
        let absent = FederationError::Unsupported("chat declaration record absent".into());
        let unreachable = FederationError::RemoteError {
            status: 503,
            body: String::new(),
        };
        for unresolved in [&absent, &unreachable] {
            assert!(recipient_authority_refusal(Ok(None), unresolved, SELF).is_none());
            assert!(recipient_authority_refusal(Ok(Some(SELF.into())), unresolved, SELF).is_none());
            assert!(matches!(
                recipient_authority_refusal(Err(AuthorityError::Malformed), unresolved, SELF),
                Some(DirectRequestStoreError::PolicyDenied)
            ));
            for error in [AuthorityError::Unavailable, AuthorityError::Capacity] {
                assert!(matches!(
                    recipient_authority_refusal(Err(error), unresolved, SELF),
                    Some(DirectRequestStoreError::Unavailable)
                ));
            }
        }
        assert!(matches!(
            recipient_authority_refusal(Ok(Some(PEER.into())), &absent, SELF),
            Some(DirectRequestStoreError::RecipientAuthorityUnsupported)
        ));
        assert!(matches!(
            recipient_authority_refusal(Ok(Some(PEER.into())), &unreachable, SELF),
            Some(DirectRequestStoreError::Unavailable)
        ));

        let retry = failure(
            ChatEndpoint::PrepareDirectRequest,
            DirectRequestStoreError::Unavailable,
        );
        assert_eq!(
            retry.code(),
            Some(ChatProtocolErrorCode::CapacityUnavailable)
        );
        assert!(retry.is_transient());
        let response = retry.into_response();
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("5")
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

    /// A dependency of prepare, publish or outcome is answered by type. This
    /// DS's own store failing is 500 with no retry hint, though `Database` is
    /// `is_retryable`; a source that could not answer now is 503
    /// `CapacityUnavailable` with `Retry-After: 5`; only an authoritative
    /// answer refuses: the recipient's key authority with
    /// `RecipientKeysUnavailable`, the pair's coordinator with
    /// `RecipientAuthorityUnsupported` or `RequestPolicyDenied`.
    #[tokio::test]
    async fn a_dependency_failure_is_answered_by_its_type() {
        use crate::chat_protocol::error::ChatEndpoint::{
            GetDirectRequestOutcome, PrepareDirectRequest, PublishDirectRequest,
        };
        use crate::federation::ResolutionFailureKind;
        use axum::http::StatusCode;
        let storage = || {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                "InternalServerError".to_owned(),
            )
        };
        let unavailable = || {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("5".to_owned()),
                "CapacityUnavailable".to_owned(),
            )
        };
        let refused = |code: &str| (StatusCode::BAD_REQUEST, None, code.to_owned());
        let stored = || {
            [
                FederationError::Database(sqlx::Error::PoolTimedOut),
                FederationError::Storage("reservation intent check failed".into()),
            ]
        };
        let transient = || {
            [
                FederationError::FederationDisabled {
                    reason: "gate closed".into(),
                },
                FederationError::DsUnreachable {
                    endpoint: "https://coordinator.example.com".into(),
                    reason: "connection refused".into(),
                },
                FederationError::RemoteError {
                    status: 429,
                    body: String::new(),
                },
                FederationError::ResolutionFailed {
                    did: "did:web:peer.example.com".into(),
                    kind: ResolutionFailureKind::Timeout("deadline".into()),
                },
            ]
        };

        for endpoint in [
            PrepareDirectRequest,
            PublishDirectRequest,
            GetDirectRequestOutcome,
        ] {
            for error in stored() {
                let failure = dependency_failure(endpoint, error, |_| unreachable!());
                assert_eq!(answer(failure).await, storage(), "{endpoint:?}");
            }
            for error in transient() {
                let failure = dependency_failure(endpoint, error, |_| unreachable!());
                assert_eq!(answer(failure).await, unavailable(), "{endpoint:?}");
            }
        }

        for endpoint in [PrepareDirectRequest, GetDirectRequestOutcome] {
            for error in stored() {
                assert_eq!(
                    answer(coordinator_failure(endpoint, error)).await,
                    storage()
                );
            }
            for error in transient() {
                assert_eq!(
                    answer(coordinator_failure(endpoint, error)).await,
                    unavailable()
                );
            }
            for (error, code) in [
                (
                    FederationError::Unsupported("chat declaration record absent".into()),
                    "RecipientAuthorityUnsupported",
                ),
                (
                    FederationError::AuthFailed {
                        reason: "peer DS is not allowlisted".into(),
                    },
                    "RecipientAuthorityUnsupported",
                ),
                (
                    FederationError::RemoteError {
                        status: 401,
                        body: String::new(),
                    },
                    "RequestPolicyDenied",
                ),
                (
                    FederationError::ResolutionFailed {
                        did: "did:web:peer.example.com".into(),
                        kind: ResolutionFailureKind::InvalidDeclaration(
                            "no deliveryService".into(),
                        ),
                    },
                    "RequestPolicyDenied",
                ),
            ] {
                assert_eq!(
                    answer(coordinator_failure(endpoint, error)).await,
                    refused(code),
                    "{endpoint:?}"
                );
            }
        }

        for error in stored() {
            assert_eq!(
                answer(recipient_keys_failure(PrepareDirectRequest, error)).await,
                storage()
            );
        }
        for error in transient() {
            assert_eq!(
                answer(recipient_keys_failure(PrepareDirectRequest, error)).await,
                unavailable()
            );
        }
        for error in [
            FederationError::Forbidden("recipient PDS authorizes no MLS device keys".into()),
            FederationError::RemoteError {
                status: 404,
                body: String::new(),
            },
        ] {
            assert_eq!(
                answer(recipient_keys_failure(PrepareDirectRequest, error)).await,
                refused("RecipientKeysUnavailable")
            );
        }
    }
}
