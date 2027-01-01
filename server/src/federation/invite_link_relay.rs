//! `D1` Cross-Server Invite-Link & Join-Request S2S Relay (`blue.catbird.mlsDS.*`).
//!
//! Ensures every client communicates strictly with its own home `mls-ds`:
//! - `POST /xrpc/blue.catbird.mlsDS.relayInviteLinkMutation`: relays the 5 signed
//!   invite-link / join-request mutations (`createInviteLink`, `revokeInviteLink`,
//!   `redeemInviteLink`, `resolveJoinRequest`, `withdrawJoinRequest`) from the
//!   caller's home DS to the group's authoritative sequencer DS.
//! - `POST /xrpc/blue.catbird.mlsDS.getGroupInviteLinks`: relays admin
//!   `listInviteLinks` reads to the sequencer DS.
//! - `POST /xrpc/blue.catbird.mlsDS.getGroupJoinRequests`: relays admin
//!   `listJoinRequests` reads to the sequencer DS.
//! - `POST /xrpc/blue.catbird.mlsDS.deliverJoinRequestEvent`: delivers
//!   `#joinRequestEvent` updates from the sequencer to requester and admin homes.
//!   The requester home updates its ledger and ordered membership evidence, and
//!   both homes record and emit accepted device events atomically.

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::{
    attach_group_s2s_auth, configured_group_relay_hmac_secret, membership, remote_group_index,
    s2s_err, verify_s2s_caller, ClockScoped, GroupRelayError, GroupRelayState,
};
use crate::{
    chat_protocol::{
        dpop,
        error::ChatEndpoint,
        repository::{
            auth,
            invite_links::{
                emit_join_request_event_to_devices, update_remote_join_request_status,
                JoinRequestEventKind, JoinRequestEventNotification,
            },
        },
        transcript::{decode_canonical_signed_mutation, verify_ed25519_strict},
        validation::{CanonicalHttpMethod, TrustedRequestInstant},
    },
    federation::resolver::get_or_build_pinned_client,
    storage::DbPool,
    util::outbound_body::{collect_bounded, ResponseBodyBudget, ERROR_RESPONSE_MAX_BYTES},
    SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES,
};

pub(crate) const RELAY_INVITE_LINK_MUTATION_NSID: &str =
    "blue.catbird.mlsDS.relayInviteLinkMutation";
pub(crate) const GET_GROUP_INVITE_LINKS_NSID: &str = "blue.catbird.mlsDS.getGroupInviteLinks";
pub(crate) const GET_GROUP_JOIN_REQUESTS_NSID: &str = "blue.catbird.mlsDS.getGroupJoinRequests";
pub(crate) const DELIVER_JOIN_REQUEST_EVENT_NSID: &str =
    "blue.catbird.mlsDS.deliverJoinRequestEvent";

const INVITE_RELAY_RESPONSE_MAX_BYTES: usize =
    SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES + 2 * 1024 * 1024;
const INVITE_RELAY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RelayInviteLinkMutationRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) conversation_id: Option<Uuid>,
    pub(crate) endpoint: String,
    pub(crate) actor_did: String,
    pub(crate) actor_device_id: Uuid,
    pub(crate) signed_request: Value,
    /// Exact client-supplied JSON bytes of `signedRequest`, standard-base64-encoded.
    pub(crate) signed_request_bytes: String,
    /// Sibling `encryptedPreview` bytes for `createInviteLink`, standard-base64-encoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) encrypted_preview: Option<String>,
    /// Sibling or home-exported `#keyPackageArtifact` JSON for `redeemInviteLink`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_package: Option<Value>,
    /// Caller's active 32-byte Ed25519 device signing public key vouched by its home DS
    /// so the sequencer can stage an unseen foreign device after verifying home authority
    /// and the device's signature on `signed_request_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) actor_signing_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) delegation_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) approval_required: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupInviteLinksRequest {
    conversation_id: Uuid,
    actor_did: String,
    actor_device_id: Uuid,
    #[serde(default)]
    include_revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupJoinRequestsRequest {
    conversation_id: Uuid,
    actor_did: String,
    actor_device_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DeliverJoinRequestEventRequest {
    pub(crate) kind: String,
    pub(crate) conversation_id: Uuid,
    pub(crate) sequencer_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) invite_link_id: Option<Uuid>,
    pub(crate) join_request_id: Uuid,
    pub(crate) requester_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) admin_recipient_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resolved_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entry_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entry_id: Option<Uuid>,
}

impl DeliverJoinRequestEventRequest {
    pub(crate) fn queue_id(&self) -> String {
        let recipient = self
            .admin_recipient_did
            .as_deref()
            .unwrap_or(&self.requester_did);
        let recipient_hash = hex::encode(Sha256::digest(recipient.as_bytes()));
        format!(
            "invite-event-{}-{}-{recipient_hash}",
            self.join_request_id, self.kind
        )
    }
}

async fn enqueue_join_request_delivery(
    tx: &mut Transaction<'_, Postgres>,
    target_did: &str,
    request: &DeliverJoinRequestEventRequest,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let payload =
        serde_json::to_vec(request).map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
    sqlx::query(
        "INSERT INTO outbound_queue \
             (id, target_ds_did, target_endpoint, method, payload, convo_id, next_retry_at, created_at) \
         SELECT $1, $2, '', $3, $4, $5, $6, $6 \
         WHERE NOT EXISTS (SELECT 1 FROM outbound_queue WHERE id = $1) \
         ON CONFLICT DO NOTHING",
    )
    .bind(request.queue_id())
    .bind(crate::identity::canonical_did(target_did))
    .bind(DELIVER_JOIN_REQUEST_EVENT_NSID)
    .bind(payload)
    .bind(request.conversation_id.to_string())
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) fn join_request_event_deliveries(
    self_did: &str,
    notifications: &[JoinRequestEventNotification],
    approval_entry: Option<(i64, Uuid)>,
) -> Vec<(String, DeliverJoinRequestEventRequest)> {
    notifications
        .iter()
        .filter_map(|notification| {
            let home_ds = notification.recipient_home_ds_did.as_ref()?;
            if crate::identity::dids_equivalent(home_ds, self_did) {
                return None;
            }
            let entry =
                approval_entry.filter(|_| notification.kind == JoinRequestEventKind::Approved);
            Some((
                home_ds.clone(),
                DeliverJoinRequestEventRequest {
                    kind: notification.kind.as_str().to_owned(),
                    conversation_id: notification.conversation_id,
                    sequencer_did: notification.sequencer_did.clone(),
                    invite_link_id: notification.invite_link_id,
                    join_request_id: notification.join_request_id,
                    requester_did: notification.requester_did.clone(),
                    admin_recipient_did: notification.admin_recipient_did.clone(),
                    resolved_at: notification.resolved_at,
                    entry_seq: entry.map(|(seq, _)| seq),
                    entry_id: entry.map(|(_, id)| id),
                },
            ))
        })
        .collect()
}

pub(crate) async fn enqueue_join_request_events(
    tx: &mut Transaction<'_, Postgres>,
    self_did: &str,
    notifications: &[JoinRequestEventNotification],
    approval_entry: Option<(i64, Uuid)>,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    for (target_did, request) in
        join_request_event_deliveries(self_did, notifications, approval_entry)
    {
        enqueue_join_request_delivery(tx, &target_did, &request, now).await?;
    }
    Ok(())
}

pub(super) fn routes() -> Router<GroupRelayState> {
    Router::new()
        .route(
            "/xrpc/blue.catbird.mlsDS.relayInviteLinkMutation",
            post(ClockScoped(handle_relay_invite_link_mutation))
                .layer(DefaultBodyLimit::max(SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupInviteLinks",
            post(ClockScoped(handle_get_group_invite_links)).layer(DefaultBodyLimit::max(65_536)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getGroupJoinRequests",
            post(ClockScoped(handle_get_group_join_requests)).layer(DefaultBodyLimit::max(65_536)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.deliverJoinRequestEvent",
            post(ClockScoped(handle_deliver_join_request_event))
                .layer(DefaultBodyLimit::max(65_536)),
        )
}

/// Look up the authoritative remote sequencer DID for a group conversation on
/// this home DS: the `chat.conversations` row where one is recorded, otherwise
/// the immediate `chat.remote_group_memberships` index.
pub(crate) async fn lookup_remote_group_sequencer(
    pool: &DbPool,
    conversation_id: Uuid,
    actor_did: &str,
) -> Result<Option<String>, GroupRelayError> {
    let sequencer: Option<String> = sqlx::query_scalar(
        "SELECT sequencer_ds FROM chat.conversations \
          WHERE conversation_id = $1 AND kind IN ('group', 'channel') AND is_remote \
            AND sequencer_ds IS NOT NULL \
         UNION ALL \
         SELECT sequencer_did FROM chat.remote_group_memberships \
          WHERE conversation_id = $1 AND user_did = $2 \
            AND status IN ('pending', 'active') \
            AND NOT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id = $1) \
         LIMIT 1",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .fetch_optional(pool)
    .await
    .map_err(|e| GroupRelayError::Internal(e.to_string()))?;
    Ok(sequencer)
}

fn default_resolver(pool: &DbPool, self_did: &str) -> super::super::resolver::DsResolver {
    super::super::resolver::DsResolver::new(
        pool.clone(),
        super::super::resolver::build_resolver_http_client(),
        self_did.to_owned(),
        crate::identity::self_endpoint(),
        None,
        300,
    )
}

fn state_resolver(state: &GroupRelayState) -> super::super::resolver::DsResolver {
    if let Some(resolver) = state
        .chat_runtime
        .as_ref()
        .and_then(|rt| rt.resolver().cloned())
    {
        return (*resolver).clone();
    }
    default_resolver(&state.pool, &state.self_did)
}

async fn post_s2s_json<T: Serialize>(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    caller_did: &str,
    target_did: &str,
    lxm: &str,
    payload: &T,
) -> Result<Vec<u8>, GroupRelayError> {
    super::super::peer_policy::enforce_direct_call_peer_policy(pool, target_did)
        .await
        .map_err(GroupRelayError::from_local)?;
    let fallback_resolver;
    let resolver = match route_resolver {
        Some(r) => r,
        None => {
            fallback_resolver = default_resolver(pool, caller_did);
            &fallback_resolver
        }
    };
    let destination = resolver
        .resolve_ds_destination_uncached(target_did)
        .await
        .map_err(GroupRelayError::from_local)?;
    let body_bytes =
        serde_json::to_vec(payload).map_err(|e| GroupRelayError::Internal(e.to_string()))?;
    let secret = configured_group_relay_hmac_secret();
    let secret_bytes = secret.as_deref().map(str::as_bytes).unwrap_or(&[]);
    let caller_norm = crate::identity::canonical_did(caller_did);
    let target_norm = crate::identity::canonical_did(target_did);
    let url = format!(
        "{}/xrpc/{lxm}",
        destination.url.as_str().trim_end_matches('/')
    );
    let client = get_or_build_pinned_client(
        &destination.host,
        &destination.addrs,
        INVITE_RELAY_TIMEOUT,
        INVITE_RELAY_TIMEOUT,
    )
    .await
    .map_err(GroupRelayError::from_local)?;
    let mut req = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json");
    req = attach_group_s2s_auth(
        req,
        caller_norm,
        target_norm,
        lxm,
        secret_bytes,
        &body_bytes,
    )
    .map_err(GroupRelayError::from_local)?;
    let deadline = tokio::time::Instant::now() + INVITE_RELAY_TIMEOUT;
    let resp = crate::sim_hooks::send_reqwest(req.body(body_bytes))
        .await
        .map_err(|e| GroupRelayError::Unavailable(format!("{lxm} POST failed: {e}")))?;
    let status = resp.status();
    let retry_after_secs = GroupRelayError::parse_retry_after_header(resp.headers());
    let limit = if status.is_success() {
        INVITE_RELAY_RESPONSE_MAX_BYTES
    } else {
        ERROR_RESPONSE_MAX_BYTES
    };
    let resp_bytes = collect_bounded(resp, ResponseBodyBudget::new(limit, deadline))
        .await
        .map_err(|e| GroupRelayError::Unavailable(e.to_string()))?;
    if !status.is_success() {
        tracing::warn!(
            target = %target_norm,
            lxm = %lxm,
            status = status.as_u16(),
            body = %String::from_utf8_lossy(&resp_bytes),
            "invite-link S2S call returned non-success"
        );
        return Err(GroupRelayError::from_response_with_retry_after(
            status.as_u16(),
            retry_after_secs,
            &resp_bytes,
        ));
    }
    Ok(resp_bytes.to_vec())
}

/// Outbound home-DS -> sequencer S2S relay for any of the 5 signed invite-link
/// or join-request mutations.
pub(crate) async fn relay_invite_link_mutation_to_sequencer(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    caller_home_did: &str,
    sequencer_did: &str,
    request: &RelayInviteLinkMutationRequest,
) -> Result<Vec<u8>, GroupRelayError> {
    post_s2s_json(
        pool,
        route_resolver,
        caller_home_did,
        sequencer_did,
        RELAY_INVITE_LINK_MUTATION_NSID,
        request,
    )
    .await
}

/// Outbound home-DS -> sequencer S2S relay for `listInviteLinks`.
pub(crate) async fn try_relay_group_invite_links(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    caller_home_did: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    include_revoked: bool,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let Some(sequencer_did) =
        lookup_remote_group_sequencer(pool, conversation_id, actor_did).await?
    else {
        return Ok(None);
    };
    if crate::identity::dids_equivalent(&sequencer_did, caller_home_did) {
        return Ok(None);
    }
    let payload = GroupInviteLinksRequest {
        conversation_id,
        actor_did: actor_did.to_owned(),
        actor_device_id,
        include_revoked,
    };
    let bytes = post_s2s_json(
        pool,
        route_resolver,
        caller_home_did,
        &sequencer_did,
        GET_GROUP_INVITE_LINKS_NSID,
        &payload,
    )
    .await?;
    Ok(Some(bytes))
}

/// Outbound home-DS -> sequencer S2S relay for `listJoinRequests`.
pub(crate) async fn try_relay_group_join_requests(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    caller_home_did: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let Some(sequencer_did) =
        lookup_remote_group_sequencer(pool, conversation_id, actor_did).await?
    else {
        return Ok(None);
    };
    if crate::identity::dids_equivalent(&sequencer_did, caller_home_did) {
        return Ok(None);
    }
    let payload = GroupJoinRequestsRequest {
        conversation_id,
        actor_did: actor_did.to_owned(),
        actor_device_id,
    };
    let bytes = post_s2s_json(
        pool,
        route_resolver,
        caller_home_did,
        &sequencer_did,
        GET_GROUP_JOIN_REQUESTS_NSID,
        &payload,
    )
    .await?;
    Ok(Some(bytes))
}

/// Outbound S2S delivery of `#joinRequestEvent` to a requester or admin home.
pub(crate) async fn deliver_join_request_event_to_remote_home(
    pool: &DbPool,
    route_resolver: Option<&super::super::resolver::DsResolver>,
    sequencer_did: &str,
    target_home_did: &str,
    request: &DeliverJoinRequestEventRequest,
) -> Result<(), GroupRelayError> {
    super::super::peer_policy::ensure_federation_open().map_err(GroupRelayError::from_local)?;
    super::super::peer_policy::enforce_join_request_event_peer_policy(pool, target_home_did)
        .await
        .map_err(GroupRelayError::from_local)?;
    let response = post_s2s_json(
        pool,
        route_resolver,
        sequencer_did,
        target_home_did,
        DELIVER_JOIN_REQUEST_EVENT_NSID,
        request,
    )
    .await?;
    if serde_json::from_slice::<super::super::outbound::DsResponse>(&response)
        .is_ok_and(|response| response.accepted)
    {
        Ok(())
    } else {
        Err(GroupRelayError::Unavailable(
            "home did not acknowledge the join request event".into(),
        ))
    }
}

#[allow(clippy::result_large_err)]
async fn verify_caller_is_actor_home(
    state: &GroupRelayState,
    caller_ds: &str,
    actor_did: &str,
    conversation_id: Option<Uuid>,
) -> Result<(), Response> {
    if let Some(cid) = conversation_id {
        let recorded_home: Option<Option<String>> = sqlx::query_scalar(
            "SELECT ds_did FROM chat.participants \
              WHERE conversation_id = $1 AND user_did = $2 \
              ORDER BY created_at DESC LIMIT 1",
        )
        .bind(cid)
        .bind(actor_did)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;
        if recorded_home
            .flatten()
            .as_deref()
            .is_some_and(|home| crate::identity::dids_equivalent(home, caller_ds))
        {
            return Ok(());
        }
    }
    let resolver = state_resolver(state);
    match resolver.resolve_authoritative_ds(actor_did).await {
        Ok(home) if crate::identity::dids_equivalent(&home.did, caller_ds) => Ok(()),
        Ok(_) => Err(s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not the actor's authoritative home DS",
        )),
        Err(error) if error.is_retryable() => Err(s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            error.to_string(),
        )),
        Err(error) => Err(s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            error.to_string(),
        )),
    }
}

async fn handle_relay_invite_link_mutation(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_ds =
        match verify_s2s_caller(&state, &headers, RELAY_INVITE_LINK_MUTATION_NSID, &body).await {
            Ok(did) => did,
            Err(resp) => return resp,
        };
    let Some(runtime) = state.chat_runtime.as_deref() else {
        return s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "sequencer chat runtime is unavailable",
        );
    };
    let req: RelayInviteLinkMutationRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    let endpoint = match req.endpoint.as_str() {
        "blue.catbird.chat.createInviteLink" => ChatEndpoint::CreateInviteLink,
        "blue.catbird.chat.revokeInviteLink" => ChatEndpoint::RevokeInviteLink,
        "blue.catbird.chat.redeemInviteLink" => ChatEndpoint::RedeemInviteLink,
        "blue.catbird.chat.resolveJoinRequest" => ChatEndpoint::ResolveJoinRequest,
        "blue.catbird.chat.withdrawJoinRequest" => ChatEndpoint::WithdrawJoinRequest,
        _ => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("unsupported invite-link relay endpoint: {}", req.endpoint),
            )
        }
    };
    if let Err(resp) =
        verify_caller_is_actor_home(&state, &caller_ds, &req.actor_did, req.conversation_id).await
    {
        return resp;
    }

    let signed_bytes = match STANDARD.decode(&req.signed_request_bytes) {
        Ok(bytes) => bytes,
        Err(error) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("invalid signedRequestBytes: {error}"),
            )
        }
    };
    match serde_json::from_slice::<Value>(&signed_bytes) {
        Ok(value) if value == req.signed_request => {}
        Ok(_) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "signedRequest value does not match signedRequestBytes",
            )
        }
        Err(error) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("invalid signedRequest JSON: {error}"),
            )
        }
    }
    let canonical = match decode_canonical_signed_mutation(&signed_bytes) {
        Ok(c) => c,
        Err(error) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("invalid canonical signed mutation: {error}"),
            )
        }
    };
    if canonical.actor_did().as_str() != req.actor_did
        || canonical.actor_device_id().as_bytes() != req.actor_device_id.as_bytes()
    {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "relayed invite-link actor binding mismatch",
        );
    }

    // If the actor's home DS vouched for its device key (always true for a
    // foreign outsider redeeming an invite link or a newly enrolled sibling
    // device withdrawing a knock), verify the device signature against that key
    // and stage the remote device on this sequencer before admission.
    if let Some(pk_b64) = req.actor_signing_public_key.as_deref() {
        let pk_bytes = match STANDARD.decode(pk_b64) {
            Ok(b) if b.len() == 32 => b,
            _ => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "invalid actorSigningPublicKey",
                )
            }
        };
        let pk_arr: [u8; 32] = match pk_bytes.as_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "invalid actorSigningPublicKey length",
                )
            }
        };
        if verify_ed25519_strict(&pk_arr, canonical.transcript_bytes(), canonical.signature())
            .is_err()
        {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "InvalidSignature",
                "relayed device key does not verify signedRequest signature",
            );
        }
        let now = crate::sim_hooks::current_utc();
        let mut tx = match state.pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                )
            }
        };
        if let Err(error) = membership::stage_verified_remote_device(
            &mut tx,
            &req.actor_did,
            req.actor_device_id,
            canonical.key_id().as_str(),
            canonical.auth_generation() as i64,
            &pk_bytes,
            now,
        )
        .await
        {
            return match error {
                super::super::FederationError::Database(e) => s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                ),
                other => s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", other.to_string()),
            };
        }
        if let Err(e) = tx.commit().await {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            );
        }
    }

    let encrypted_preview = match req.encrypted_preview.as_deref() {
        Some(encoded) => match STANDARD.decode(encoded) {
            Ok(bytes) => Some(bytes),
            Err(_) => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidPreview",
                    "invalid base64 encryptedPreview",
                )
            }
        },
        None => None,
    };

    let principal =
        crate::auth::VerifiedServicePrincipal::for_federated_s2s(&req.actor_did, &req.endpoint);
    let method = match CanonicalHttpMethod::parse("POST") {
        Ok(m) => m,
        Err(e) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        }
    };
    let instant = match TrustedRequestInstant::capture() {
        Ok(i) => i,
        Err(e) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        }
    };
    let pre_replay = match dpop::standard_service_auth_evidence(
        principal,
        &req.actor_device_id.to_string(),
        method,
        instant,
        None,
    ) {
        Ok(e) => e,
        Err(e) => return s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", e.to_string()),
    };
    let admission =
        match auth::authorize_signed_operation_only(&state.pool, pre_replay, canonical).await {
            Ok(a) => a,
            Err(e) => return crate::handlers::chat::federated_admission_failure(endpoint, e),
        };

    crate::handlers::chat::execute_federated_invite_link(
        &state.pool,
        runtime,
        endpoint,
        admission,
        encrypted_preview,
        req.key_package.as_ref(),
        Some(&caller_ds),
        req.delegation_token,
        req.approval_required.unwrap_or(false),
    )
    .await
}

async fn handle_get_group_invite_links(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_ds =
        match verify_s2s_caller(&state, &headers, GET_GROUP_INVITE_LINKS_NSID, &body).await {
            Ok(did) => did,
            Err(resp) => return resp,
        };
    let req: GroupInviteLinksRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    if let Err(resp) = verify_caller_is_actor_home(
        &state,
        &caller_ds,
        &req.actor_did,
        Some(req.conversation_id),
    )
    .await
    {
        return resp;
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &req.actor_did,
        "blue.catbird.chat.listInviteLinks",
    );
    crate::handlers::chat::execute_federated_list_invite_links(
        &state.pool,
        principal,
        req.actor_device_id,
        req.conversation_id,
        req.include_revoked,
    )
    .await
}

async fn handle_get_group_join_requests(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_ds =
        match verify_s2s_caller(&state, &headers, GET_GROUP_JOIN_REQUESTS_NSID, &body).await {
            Ok(did) => did,
            Err(resp) => return resp,
        };
    let req: GroupJoinRequestsRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };
    if let Err(resp) = verify_caller_is_actor_home(
        &state,
        &caller_ds,
        &req.actor_did,
        Some(req.conversation_id),
    )
    .await
    {
        return resp;
    }
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &req.actor_did,
        "blue.catbird.chat.listJoinRequests",
    );
    crate::handlers::chat::execute_federated_list_join_requests(
        &state.pool,
        principal,
        req.actor_device_id,
        req.conversation_id,
    )
    .await
}

async fn handle_deliver_join_request_event(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_ds =
        match verify_s2s_caller(&state, &headers, DELIVER_JOIN_REQUEST_EVENT_NSID, &body).await {
            Ok(did) => did,
            Err(response) => return response,
        };
    let request: DeliverJoinRequestEventRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", error.to_string()),
    };
    if !crate::identity::dids_equivalent(&caller_ds, &request.sequencer_did) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller does not match sequencerDid",
        );
    }
    let kind = match request.kind.as_str() {
        "requested" => JoinRequestEventKind::Requested,
        "approved" => JoinRequestEventKind::Approved,
        "rejected" => JoinRequestEventKind::Rejected,
        "withdrawn" => JoinRequestEventKind::Withdrawn,
        "linkRevoked" => JoinRequestEventKind::LinkRevoked,
        _ => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "unknown join request event",
            )
        }
    };
    let now = crate::sim_hooks::current_utc();
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(error) => return join_request_delivery_storage(error),
    };
    // Share the lock order of close and ordered group entry delivery before
    // taking request, membership or device locks.
    if let Err(error) = crate::chat_protocol::repository::close_terminal::lock_remote_close(
        &mut tx,
        request.conversation_id,
    )
    .await
    {
        return join_request_delivery_storage(error);
    }
    let (recipient_did, first_delivery) = match request.admin_recipient_did.as_deref() {
        Some(admin_did) => (
            admin_did,
            accept_remote_admin_join_request_event(&mut tx, &caller_ds, &request, kind, admin_did)
                .await,
        ),
        None => (
            request.requester_did.as_str(),
            apply_remote_join_request_event(&mut tx, &caller_ds, &request, kind, now).await,
        ),
    };
    match first_delivery {
        Ok(true) => {}
        Ok(false) => return (StatusCode::OK, Json(json!({ "accepted": true }))).into_response(),
        Err(response) => return response,
    }

    let devices: Vec<(String, Uuid)> = match sqlx::query_as(
        "SELECT user_did, device_id FROM chat.devices \
          WHERE user_did = $1 AND status = 'active' AND revoked_at IS NULL \
          ORDER BY device_id",
    )
    .bind(recipient_did)
    .fetch_all(&mut *tx)
    .await
    {
        Ok(rows) => rows,
        Err(error) => return join_request_delivery_storage(error),
    };
    if let Err(error) = emit_join_request_event_to_devices(
        &mut tx,
        kind,
        request.conversation_id,
        &caller_ds,
        request.invite_link_id,
        request.join_request_id,
        &request.requester_did,
        devices,
        now,
    )
    .await
    {
        return join_request_delivery_storage(error);
    }
    if let Err(error) = tx.commit().await {
        return join_request_delivery_storage(error);
    }
    if let Some(runtime) = state.chat_runtime.as_deref() {
        runtime.notify_events();
    }
    (StatusCode::OK, Json(json!({ "accepted": true }))).into_response()
}

fn join_request_delivery_storage(error: impl std::fmt::Debug) -> Response {
    tracing::error!(?error, "could not persist join request event");
    s2s_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "InternalServerError",
        "could not persist join request event",
    )
}

fn join_request_delivery_not_found() -> Response {
    s2s_err(
        StatusCode::NOT_FOUND,
        "JoinRequestNotFound",
        "no matching invite state on this home",
    )
}

#[allow(clippy::result_large_err)]
async fn accept_remote_admin_join_request_event(
    tx: &mut Transaction<'_, Postgres>,
    caller_ds: &str,
    request: &DeliverJoinRequestEventRequest,
    kind: JoinRequestEventKind,
    admin_did: &str,
) -> Result<bool, Response> {
    if !matches!(
        kind,
        JoinRequestEventKind::Requested | JoinRequestEventKind::Withdrawn
    ) {
        return Err(s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid admin event kind",
        ));
    }
    // The sequencer is authoritative for the admin role. This home additionally
    // requires its own active membership for the same conversation and sequencer.
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM chat.remote_group_memberships \
         WHERE conversation_id = $1 AND user_did = $2 AND sequencer_did = $3 FOR SHARE",
    )
    .bind(request.conversation_id)
    .bind(admin_did)
    .bind(caller_ds)
    .fetch_optional(&mut **tx)
    .await
    .map_err(join_request_delivery_storage)?;
    match status.as_deref() {
        Some("active") => {}
        None => return Err(join_request_delivery_not_found()),
        _ => {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "admin membership is no longer active",
            ))
        }
    }
    let insert = sqlx::query(
        "INSERT INTO chat.remote_join_request_admin_receipts \
         (conversation_id, join_request_id, admin_did, event_kind) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (conversation_id, admin_did, join_request_id) DO UPDATE \
           SET event_kind = EXCLUDED.event_kind \
         WHERE chat.remote_join_request_admin_receipts.event_kind = 'requested' \
           AND EXCLUDED.event_kind = 'withdrawn'",
    )
    .bind(request.conversation_id)
    .bind(request.join_request_id)
    .bind(admin_did)
    .bind(kind.as_str())
    .execute(&mut **tx)
    .await
    .map_err(join_request_delivery_storage)?;
    Ok(insert.rows_affected() == 1)
}

#[allow(clippy::result_large_err)]
async fn apply_remote_join_request_event(
    tx: &mut Transaction<'_, Postgres>,
    caller_ds: &str,
    request: &DeliverJoinRequestEventRequest,
    kind: JoinRequestEventKind,
    now: DateTime<Utc>,
) -> Result<bool, Response> {
    if kind == JoinRequestEventKind::Requested {
        return Err(s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "requested event requires admin recipient",
        ));
    }
    let existing: Option<(Option<Uuid>, String)> = sqlx::query_as(
        "SELECT invite_link_id, status FROM chat.remote_join_requests \
         WHERE join_request_id = $1 AND conversation_id = $2 \
           AND requester_did = $3 AND sequencer_did = $4 FOR UPDATE",
    )
    .bind(request.join_request_id)
    .bind(request.conversation_id)
    .bind(&request.requester_did)
    .bind(caller_ds)
    .fetch_optional(&mut **tx)
    .await
    .map_err(join_request_delivery_storage)?;
    let Some((stored_link, status)) = existing else {
        return Err(join_request_delivery_not_found());
    };
    if stored_link != request.invite_link_id {
        return Err(s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "inviteLinkId does not match tracked request",
        ));
    }
    if status != "pending" {
        return Ok(false);
    }
    if kind == JoinRequestEventKind::Approved {
        let Some((seq, entry_id)) = request
            .entry_seq
            .zip(request.entry_id)
            .filter(|(seq, _)| *seq > 0)
        else {
            return Err(s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "approved event requires membership evidence",
            ));
        };
        let recorded = remote_group_index::upsert_direct_active_remote_membership(
            tx,
            request.conversation_id,
            &request.requester_did,
            caller_ds,
            seq,
            entry_id,
            now,
        )
        .await
        .map_err(join_request_delivery_storage)?;
        if !recorded {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "conversation is not sequenced by the caller",
            ));
        }
    }
    update_remote_join_request_status(
        &mut **tx,
        request.join_request_id,
        kind.as_str(),
        request.resolved_at.unwrap_or(now),
        now,
    )
    .await
    .map_err(join_request_delivery_storage)
}
