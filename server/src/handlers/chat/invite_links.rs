//! HTTP handlers for all 9 first-class invite-link and join-request endpoints:
//! - `blue.catbird.chat.createInviteLink` (POST)
//! - `blue.catbird.chat.revokeInviteLink` (POST)
//! - `blue.catbird.chat.getInviteLinkPreview` (GET + OPTIONS, public unauthenticated, CORS `*`, IP-rate-limited)
//! - `blue.catbird.chat.listInviteLinks` (GET)
//! - `blue.catbird.chat.redeemInviteLink` (POST, `D1` home-DS relay + `remote_group_memberships` bootstrap)
//! - `blue.catbird.chat.resolveJoinRequest` (POST)
//! - `blue.catbird.chat.withdrawJoinRequest` (POST, `D1` home-DS relay)
//! - `blue.catbird.chat.listJoinRequests` (GET)
//! - `blue.catbird.chat.listOwnJoinRequests` (GET)

use std::{net::SocketAddr, sync::Arc};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Extension, RawQuery, State},
    http::{
        header::{
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL,
        },
        HeaderMap, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::{
            auth::SignedOperationAdmission,
            invite_links::{
                self, decode_sibling_bytes, emit_join_request_event_to_devices,
                lookup_remote_join_request_sequencer, parse_inline_key_package,
                query_invite_link_preview, query_list_invite_links, query_list_join_requests,
                query_list_own_join_requests, update_remote_join_request_status,
                upsert_remote_join_request, InlineKeyPackageInput, InviteLinkMutationOutcome,
                InviteLinkPushWake, InviteLinkRepositoryError, JoinRequestEventKind,
                JoinRequestEventNotification,
            },
            prelude,
        },
        validation::{BareDid, CanonicalHttpMethod, CanonicalUuidV4},
    },
    federation::group_relay::{
        conversation_accepts_sequencer, enqueue_join_request_events, join_request_event_deliveries,
        lookup_remote_group_sequencer, relay_invite_link_mutation_to_sequencer,
        try_relay_group_invite_links, try_relay_group_join_requests,
        upsert_direct_active_remote_membership, verify_redemption_reply, RedemptionReply,
        RelayInviteLinkMutationRequest, RelayedRedemption,
    },
    federation::peer_policy::enforce_direct_call_peer_policy,
    federation::resolver::get_or_build_pinned_client,
    middleware::rate_limit::recovery_client_ip,
    push_gateway::client::{
        prepare_group_join_fulfillment_wake, prepare_group_join_request_pending_wake,
    },
    storage::DbPool,
    util::outbound_body::{collect_bounded, ResponseBodyBudget},
};

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

const PREVIEW_PROXY_MAX_BYTES: usize = 64 * 1024;
const PREVIEW_PROXY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

// ============================================================================
// 1. `createInviteLink`
// ============================================================================

pub(super) async fn create_invite_link(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::chat_protocol::box_fut(|| handle_create_invite_link(&pool, &runtime, &headers, &body))
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_create_invite_link(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::CreateInviteLink;
    context::require_cutover(runtime, ENDPOINT)?;
    let body_json: Value = serde_json::from_slice(body)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;
    let preview_val = body_json
        .get("encryptedPreview")
        .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidPreview))?;
    let encrypted_preview =
        decode_sibling_bytes(preview_val).map_err(|e| invite_link_failure(ENDPOINT, e))?;

    let admission =
        context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?;
    let signed_bytes = context::signed_request_bytes(body, ENDPOINT)?;
    let signed_value: Value = serde_json::from_slice(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;

    let self_did = runtime_self_did(runtime);
    if let Some(cid) = extract_signed_conversation_id(&signed_value) {
        if let Some(sequencer_did) = lookup_remote_group_sequencer(pool, cid, admission.subject())
            .await
            .map_err(|e| e.into_failure(ENDPOINT))?
        {
            if !crate::identity::dids_equivalent(&sequencer_did, &self_did) {
                let pk_b64 =
                    fetch_local_device_signing_key_b64(pool, ENDPOINT, &admission, &signed_value)
                        .await?;
                let req = RelayInviteLinkMutationRequest {
                    conversation_id: Some(cid),
                    endpoint: ENDPOINT.nsid().to_owned(),
                    actor_did: admission.subject().to_owned(),
                    actor_device_id: admission.device_id(),
                    signed_request: signed_value,
                    signed_request_bytes: STANDARD.encode(&signed_bytes),
                    encrypted_preview: Some(STANDARD.encode(&encrypted_preview)),
                    key_package: None,
                    actor_signing_public_key: pk_b64,
                    delegation_token: None,
                    approval_required: None,
                };
                let bytes = relay_invite_link_mutation_to_sequencer(
                    pool,
                    runtime.resolver().map(Arc::as_ref),
                    &self_did,
                    &sequencer_did,
                    &req,
                )
                .await
                .map_err(|e| e.into_failure(ENDPOINT))?;
                return context::canonical_json_response(ENDPOINT, 200, bytes);
            }
        }
    }

    execute_admitted_invite_link(
        pool,
        runtime,
        ENDPOINT,
        admission,
        Some(encrypted_preview),
        None,
        None,
        None,
        false,
    )
    .await
}

// ============================================================================
// 2. `revokeInviteLink`
// ============================================================================

pub(super) async fn revoke_invite_link(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::chat_protocol::box_fut(|| handle_revoke_invite_link(&pool, &runtime, &headers, &body))
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_revoke_invite_link(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::RevokeInviteLink;
    let admission =
        context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?;
    let signed_bytes = context::signed_request_bytes(body, ENDPOINT)?;
    let signed_value: Value = serde_json::from_slice(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;

    let self_did = runtime_self_did(runtime);
    if let Some(cid) = extract_signed_conversation_id(&signed_value) {
        if let Some(sequencer_did) = lookup_remote_group_sequencer(pool, cid, admission.subject())
            .await
            .map_err(|e| e.into_failure(ENDPOINT))?
        {
            if !crate::identity::dids_equivalent(&sequencer_did, &self_did) {
                let pk_b64 =
                    fetch_local_device_signing_key_b64(pool, ENDPOINT, &admission, &signed_value)
                        .await?;
                let req = RelayInviteLinkMutationRequest {
                    conversation_id: Some(cid),
                    endpoint: ENDPOINT.nsid().to_owned(),
                    actor_did: admission.subject().to_owned(),
                    actor_device_id: admission.device_id(),
                    signed_request: signed_value,
                    signed_request_bytes: STANDARD.encode(&signed_bytes),
                    encrypted_preview: None,
                    key_package: None,
                    actor_signing_public_key: pk_b64,
                    delegation_token: None,
                    approval_required: None,
                };
                let bytes = relay_invite_link_mutation_to_sequencer(
                    pool,
                    runtime.resolver().map(Arc::as_ref),
                    &self_did,
                    &sequencer_did,
                    &req,
                )
                .await
                .map_err(|e| e.into_failure(ENDPOINT))?;
                return context::canonical_json_response(ENDPOINT, 200, bytes);
            }
        }
    }

    execute_admitted_invite_link(
        pool, runtime, ENDPOINT, admission, None, None, None, None, false,
    )
    .await
}

// ============================================================================
// 3. `getInviteLinkPreview` (public unauthenticated GET + OPTIONS, CORS `*`)
// ============================================================================

pub(super) async fn get_preview_options() -> Response {
    with_preview_cors(StatusCode::NO_CONTENT.into_response())
}

pub(super) async fn get_preview(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let peer = peer.map(|Extension(ConnectInfo(socket))| socket);
    let response = handle_get_preview(&pool, &runtime, &headers, peer, query.as_deref())
        .await
        .unwrap_or_else(IntoResponse::into_response);
    with_preview_cors(response)
}

async fn handle_get_preview(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    query: Option<&str>,
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::GetInviteLinkPreview;
    if !runtime.cutover_enabled() {
        return Err(ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::FederationRelayUnavailable,
        ));
    }

    let client_ip = recovery_client_ip(headers, peer);
    if let Err(retry_after) = runtime.check_preview_rate_limit(&client_ip) {
        return Err(ChatFailure::rate_limited(
            ENDPOINT,
            std::num::NonZeroU64::new(retry_after.max(1)).unwrap_or(std::num::NonZeroU64::MIN),
        ));
    }

    let (invite_link_id, sequencer_did) = parse_preview_query(query)?;
    let self_did = runtime_self_did(runtime);
    if let Some(target_seq) = sequencer_did.as_deref() {
        if !crate::identity::dids_equivalent(target_seq, &self_did) {
            let bytes =
                proxy_remote_invite_preview(pool, runtime, target_seq, invite_link_id).await?;
            return Ok(context::json_ok(bytes));
        }
    }

    let now = crate::sim_hooks::current_utc();
    let (bytes, expiry_events) = query_invite_link_preview(pool, invite_link_id, &self_did, now)
        .await
        .map_err(|e| invite_link_failure(ENDPOINT, e))?;
    if !expiry_events.is_empty() {
        dispatch_join_request_events(pool, runtime, &self_did, expiry_events, None);
        runtime.notify_events();
    }
    Ok(context::json_ok(bytes))
}

async fn proxy_remote_invite_preview(
    pool: &DbPool,
    runtime: &ChatRuntime,
    sequencer_did: &str,
    invite_link_id: Uuid,
) -> Result<Vec<u8>, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::GetInviteLinkPreview;
    let Some(resolver) = runtime.resolver() else {
        return Err(ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::FederationRelayUnavailable,
        ));
    };
    enforce_direct_call_peer_policy(pool, sequencer_did)
        .await
        .map_err(|_| {
            tracing::warn!(
                endpoint = ENDPOINT.nsid(),
                sequencer_did = %crate::crypto::redact_for_log(sequencer_did),
                "invite preview proxy denied by federation peer policy"
            );
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::FederationRelayUnavailable)
        })?;
    let destination = resolver
        .resolve_ds_destination_uncached(sequencer_did)
        .await
        .map_err(|_| {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::FederationRelayUnavailable)
        })?;
    let url = format!(
        "{}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
        destination.url.as_str().trim_end_matches('/'),
        invite_link_id.hyphenated()
    );
    let client = get_or_build_pinned_client(
        &destination.host,
        &destination.addrs,
        PREVIEW_PROXY_TIMEOUT,
        PREVIEW_PROXY_TIMEOUT,
    )
    .await
    .map_err(|_| {
        ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::FederationRelayUnavailable)
    })?;
    fetch_remote_invite_preview(&client, &url).await
}

fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> std::num::NonZeroU64 {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .and_then(std::num::NonZeroU64::new)
        .unwrap_or(std::num::NonZeroU64::MIN)
}

async fn fetch_remote_invite_preview(
    client: &reqwest::Client,
    url: &str,
) -> Result<Vec<u8>, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::GetInviteLinkPreview;
    let deadline = tokio::time::Instant::now() + PREVIEW_PROXY_TIMEOUT;
    let resp = crate::sim_hooks::send_reqwest(client.get(url))
        .await
        .map_err(|_| {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::FederationRelayUnavailable)
        })?;
    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let retry_after = parse_retry_after_secs(resp.headers());
        return Err(ChatFailure::rate_limited(ENDPOINT, retry_after));
    }
    if status == reqwest::StatusCode::BAD_REQUEST {
        if let Ok(bytes) = collect_bounded(
            resp,
            ResponseBodyBudget::new(PREVIEW_PROXY_MAX_BYTES, deadline),
        )
        .await
        {
            if serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|val| val.get("error").and_then(Value::as_str).map(str::to_owned))
                .as_deref()
                == Some(ChatProtocolErrorCode::InvalidRequest.as_str())
            {
                return Err(ChatFailure::protocol(
                    ENDPOINT,
                    ChatProtocolErrorCode::InvalidRequest,
                ));
            }
        }
        return Err(ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::FederationRelayUnavailable,
        ));
    }
    if !status.is_success() {
        return Err(ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::FederationRelayUnavailable,
        ));
    }
    let bytes = collect_bounded(
        resp,
        ResponseBodyBudget::new(PREVIEW_PROXY_MAX_BYTES, deadline),
    )
    .await
    .map_err(|_| {
        ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::FederationRelayUnavailable)
    })?;
    // Ensure upstream returned valid JSON before forwarding.
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| {
        ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::FederationRelayUnavailable)
    })?;
    if !parsed.is_object() {
        return Err(ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::FederationRelayUnavailable,
        ));
    }
    Ok(bytes.to_vec())
}

fn with_preview_cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// ============================================================================
// 4. `listInviteLinks`
// ============================================================================

pub(super) async fn list_invite_links(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    handle_list_invite_links(&pool, &runtime, &headers, query.as_deref())
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_list_invite_links(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListInviteLinks;
    context::require_cutover(runtime, ENDPOINT)?;
    let (actor_device_id, conversation_id, include_revoked) = parse_list_invite_links_query(query)?;
    let method = CanonicalHttpMethod::parse("GET").map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    let (_admission, subject) = context::admit_unsigned_read_for_subject(
        pool,
        runtime,
        ENDPOINT,
        method,
        headers,
        &actor_device_id,
    )
    .await?;

    let self_did = runtime_self_did(runtime);
    if let Ok(device_uuid) = Uuid::parse_str(&actor_device_id) {
        if let Some(bytes) = try_relay_group_invite_links(
            pool,
            runtime.resolver().map(Arc::as_ref),
            &self_did,
            &subject,
            device_uuid,
            conversation_id,
            include_revoked,
        )
        .await
        .map_err(|e| e.into_failure(ENDPOINT))?
        {
            return Ok(context::json_ok(bytes));
        }
    }

    let now = crate::sim_hooks::current_utc();
    let bytes = query_list_invite_links(pool, conversation_id, &subject, include_revoked, now)
        .await
        .map_err(|e| invite_link_failure(ENDPOINT, e))?;
    Ok(context::json_ok(bytes))
}

// ============================================================================
// 5. `redeemInviteLink`
// ============================================================================

pub(super) async fn redeem_invite_link(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::chat_protocol::box_fut(|| handle_redeem_invite_link(&pool, &runtime, &headers, &body))
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_redeem_invite_link(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::RedeemInviteLink;
    let admission =
        context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?;
    let body_json: Value = serde_json::from_slice(body)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;
    let inline_kp_val = body_json.get("keyPackage").filter(|v| !v.is_null());
    let inline_kp_parsed = match inline_kp_val {
        Some(v) => Some(parse_inline_key_package(v).map_err(|e| invite_link_failure(ENDPOINT, e))?),
        None => None,
    };
    let signed_bytes = context::signed_request_bytes(body, ENDPOINT)?;
    let signed_value: Value = serde_json::from_slice(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;

    let sequencer_did = signed_value
        .pointer("/body/sequencerDid")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;
    let self_did = runtime_self_did(runtime);

    // `D1` cross-home relay: caller talks strictly to its own home DS; home DS
    // vouches for its active device, attaches the inline or home-stored
    // KeyPackage, relays over S2S to `sequencerDid`, and installs
    // `chat.remote_group_memberships` / `chat.remote_join_requests` atomically.
    if !crate::identity::dids_equivalent(&sequencer_did, &self_did) {
        let now = crate::sim_hooks::current_utc();
        let not_authorized =
            || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::NotAuthorized);
        let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
        let conversation_id = extract_signed_conversation_id(&signed_value).ok_or_else(invalid)?;
        let invite_link_id = signed_value
            .pointer("/body/inviteLinkId")
            .and_then(Value::as_str)
            .and_then(|id| Uuid::parse_str(id).ok());
        // Refuse a link that contradicts a conversation recorded here before
        // the sequencer can act on it. The write below checks again.
        let mut tx = pool
            .begin()
            .await
            .map_err(|_| ChatFailure::storage(ENDPOINT))?;
        let accepted = conversation_accepts_sequencer(&mut tx, conversation_id, &sequencer_did)
            .await
            .map_err(|_| ChatFailure::storage(ENDPOINT))?;
        drop(tx);
        if !accepted {
            return Err(not_authorized());
        }
        // Without a resolver or the key that admitted this request, no answer
        // can verify.
        let resolver = runtime
            .resolver()
            .ok_or_else(|| ChatFailure::unavailable(ENDPOINT))?;
        let pk_b64 = fetch_local_device_signing_key_b64(pool, ENDPOINT, &admission, &signed_value)
            .await?
            .ok_or_else(not_authorized)?;
        let signing_key = STANDARD
            .decode(&pk_b64)
            .map_err(|_| ChatFailure::invariant(ENDPOINT))?;
        let relay_kp_val = match inline_kp_val {
            Some(v) => Some(v.clone()),
            None => {
                let kp_ref_val = signed_value.pointer("/body/keyPackageRef").ok_or_else(|| {
                    ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest)
                })?;
                let kp_ref = decode_sibling_bytes(kp_ref_val)
                    .map_err(|e| invite_link_failure(ENDPOINT, e))?;
                let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
                    "SELECT wrapper_bytes, wrapper_sha256 \
                       FROM chat.key_packages \
                      WHERE key_package_ref = $1 \
                        AND owner_did = $2 \
                        AND owner_device_id = $3 \
                        AND status = 'available' \
                        AND not_before < $4 \
                        AND $4 < not_after",
                )
                .bind(&kp_ref)
                .bind(admission.subject())
                .bind(admission.device_id())
                .bind(now)
                .fetch_optional(pool)
                .await
                .map_err(|_| ChatFailure::storage(ENDPOINT))?;
                let Some((wrapper_bytes, wrapper_sha256)) = row else {
                    return Err(ChatFailure::protocol(
                        ENDPOINT,
                        ChatProtocolErrorCode::KeyPackageUnavailable,
                    ));
                };
                Some(json!({
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": { "$bytes": STANDARD.encode(&wrapper_bytes) },
                    "sha256": { "$bytes": STANDARD.encode(&wrapper_sha256) },
                    "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                }))
            }
        };

        let delegation_token =
            crate::chat_protocol::channel_auth::extract_delegation_token(Some(&body_json));
        let approval_required_hint = body_json
            .get("approvalRequired")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let req = RelayInviteLinkMutationRequest {
            conversation_id: None,
            endpoint: ENDPOINT.nsid().to_owned(),
            actor_did: admission.subject().to_owned(),
            actor_device_id: admission.device_id(),
            signed_request: signed_value,
            signed_request_bytes: STANDARD.encode(&signed_bytes),
            encrypted_preview: None,
            key_package: relay_kp_val,
            actor_signing_public_key: Some(pk_b64),
            delegation_token,
            approval_required: approval_required_hint.then_some(true),
        };
        let bytes = relay_invite_link_mutation_to_sequencer(
            pool,
            runtime.resolver().map(Arc::as_ref),
            &self_did,
            &sequencer_did,
            &req,
        )
        .await
        .map_err(|e| e.into_failure(ENDPOINT))?;

        let resp_val: Value =
            serde_json::from_slice(&bytes).map_err(|_| ChatFailure::invariant(ENDPOINT))?;
        let reply = verify_redemption_reply(
            resolver,
            &RelayedRedemption {
                sequencer_did: &sequencer_did,
                conversation_id,
                invite_link_id,
                signed_request: &signed_bytes,
                signing_key: &signing_key,
            },
            &resp_val,
        )
        .await
        .map_err(|e| e.into_failure(ENDPOINT))?;

        let mut tx = pool
            .begin()
            .await
            .map_err(|_| ChatFailure::storage(ENDPOINT))?;
        let recorded = match reply {
            RedemptionReply::Joined { .. } | RedemptionReply::AlreadyParticipant => {
                let (seq, entry_id) = match reply {
                    RedemptionReply::Joined { seq, entry_id } => (seq, entry_id),
                    // The answer carries no entry: any later evidence replaces this.
                    _ => (1, Uuid::new_v4()),
                };
                upsert_direct_active_remote_membership(
                    &mut tx,
                    conversation_id,
                    admission.subject(),
                    &sequencer_did,
                    seq,
                    entry_id,
                    now,
                )
                .await
                .map_err(|_| ChatFailure::storage(ENDPOINT))?
            }
            RedemptionReply::JoinRequested {
                join_request_id,
                requested_at,
                expires_at,
            } => {
                let accepted =
                    conversation_accepts_sequencer(&mut tx, conversation_id, &sequencer_did)
                        .await
                        .map_err(|_| ChatFailure::storage(ENDPOINT))?;
                if accepted {
                    let requested_at = requested_at.unwrap_or(now);
                    upsert_remote_join_request(
                        &mut *tx,
                        join_request_id,
                        conversation_id,
                        &sequencer_did,
                        invite_link_id,
                        admission.subject(),
                        admission.device_id(),
                        requested_at,
                        expires_at.unwrap_or_else(|| requested_at + chrono::Duration::days(7)),
                        now,
                    )
                    .await
                    .map_err(|e| invite_link_failure(ENDPOINT, e))?;
                }
                accepted
            }
        };
        if !recorded {
            return Err(not_authorized());
        }
        tx.commit()
            .await
            .map_err(|_| ChatFailure::storage(ENDPOINT))?;

        return context::canonical_json_response(ENDPOINT, 200, bytes);
    }

    let delegation_token =
        crate::chat_protocol::channel_auth::extract_delegation_token(Some(&body_json));
    let approval_required_hint = body_json
        .get("approvalRequired")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    execute_admitted_invite_link(
        pool,
        runtime,
        ENDPOINT,
        admission,
        None,
        inline_kp_parsed,
        None,
        delegation_token,
        approval_required_hint,
    )
    .await
}

// ============================================================================
// 6. `resolveJoinRequest`
// ============================================================================

pub(super) async fn resolve_join_request(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::chat_protocol::box_fut(|| handle_resolve_join_request(&pool, &runtime, &headers, &body))
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_resolve_join_request(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ResolveJoinRequest;
    let admission =
        context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?;
    let signed_bytes = context::signed_request_bytes(body, ENDPOINT)?;
    let signed_value: Value = serde_json::from_slice(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;

    let self_did = runtime_self_did(runtime);
    if let Some(cid) = extract_signed_conversation_id(&signed_value) {
        if let Some(sequencer_did) = lookup_remote_group_sequencer(pool, cid, admission.subject())
            .await
            .map_err(|e| e.into_failure(ENDPOINT))?
        {
            if !crate::identity::dids_equivalent(&sequencer_did, &self_did) {
                let pk_b64 =
                    fetch_local_device_signing_key_b64(pool, ENDPOINT, &admission, &signed_value)
                        .await?;
                let req = RelayInviteLinkMutationRequest {
                    conversation_id: Some(cid),
                    endpoint: ENDPOINT.nsid().to_owned(),
                    actor_did: admission.subject().to_owned(),
                    actor_device_id: admission.device_id(),
                    signed_request: signed_value,
                    signed_request_bytes: STANDARD.encode(&signed_bytes),
                    encrypted_preview: None,
                    key_package: None,
                    actor_signing_public_key: pk_b64,
                    delegation_token: None,
                    approval_required: None,
                };
                let bytes = relay_invite_link_mutation_to_sequencer(
                    pool,
                    runtime.resolver().map(Arc::as_ref),
                    &self_did,
                    &sequencer_did,
                    &req,
                )
                .await
                .map_err(|e| e.into_failure(ENDPOINT))?;
                return context::canonical_json_response(ENDPOINT, 200, bytes);
            }
        }
    }

    execute_admitted_invite_link(
        pool, runtime, ENDPOINT, admission, None, None, None, None, false,
    )
    .await
}

// ============================================================================
// 7. `withdrawJoinRequest`
// ============================================================================

pub(super) async fn withdraw_join_request(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::chat_protocol::box_fut(|| handle_withdraw_join_request(&pool, &runtime, &headers, &body))
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_withdraw_join_request(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::WithdrawJoinRequest;
    let admission =
        context::admit_signed_operation_only(pool, runtime, ENDPOINT, headers, body).await?;
    let signed_bytes = context::signed_request_bytes(body, ENDPOINT)?;
    let signed_value: Value = serde_json::from_slice(&signed_bytes)
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest))?;

    let cid = extract_signed_conversation_id(&signed_value);
    let jr_id = signed_value
        .pointer("/body/joinRequestId")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    let self_did = runtime_self_did(runtime);

    if let (Some(cid), Some(jr_id)) = (cid, jr_id) {
        if let Some(sequencer_did) =
            lookup_remote_join_request_sequencer(pool, jr_id, cid, admission.subject())
                .await
                .map_err(|e| invite_link_failure(ENDPOINT, e))?
        {
            if !crate::identity::dids_equivalent(&sequencer_did, &self_did) {
                let pk_b64 =
                    fetch_local_device_signing_key_b64(pool, ENDPOINT, &admission, &signed_value)
                        .await?;
                let req = RelayInviteLinkMutationRequest {
                    conversation_id: Some(cid),
                    endpoint: ENDPOINT.nsid().to_owned(),
                    actor_did: admission.subject().to_owned(),
                    actor_device_id: admission.device_id(),
                    signed_request: signed_value,
                    signed_request_bytes: STANDARD.encode(&signed_bytes),
                    encrypted_preview: None,
                    key_package: None,
                    actor_signing_public_key: pk_b64,
                    delegation_token: None,
                    approval_required: None,
                };
                let bytes = relay_invite_link_mutation_to_sequencer(
                    pool,
                    runtime.resolver().map(Arc::as_ref),
                    &self_did,
                    &sequencer_did,
                    &req,
                )
                .await
                .map_err(|e| e.into_failure(ENDPOINT))?;

                let now = crate::sim_hooks::current_utc();
                let response: Value =
                    serde_json::from_slice(&bytes).map_err(|_| ChatFailure::invariant(ENDPOINT))?;
                let link_id = response
                    .pointer("/joinRequest/inviteLinkId")
                    .and_then(Value::as_str)
                    .and_then(|id| Uuid::parse_str(id).ok());
                let resolved_at = response
                    .pointer("/joinRequest/resolvedAt")
                    .and_then(Value::as_str)
                    .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                    .map(|value| value.with_timezone(&Utc))
                    .ok_or_else(|| ChatFailure::invariant(ENDPOINT))?;
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|_| ChatFailure::storage(ENDPOINT))?;
                let changed = update_remote_join_request_status(
                    &mut *tx,
                    jr_id,
                    "withdrawn",
                    resolved_at,
                    now,
                )
                .await
                .map_err(|error| invite_link_failure(ENDPOINT, error))?;
                if changed {
                    let devices: Vec<(String, Uuid)> = sqlx::query_as(
                        "SELECT user_did, device_id FROM chat.devices \
                         WHERE user_did = $1 AND status = 'active' AND revoked_at IS NULL \
                         ORDER BY device_id",
                    )
                    .bind(admission.subject())
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|_| ChatFailure::storage(ENDPOINT))?;
                    emit_join_request_event_to_devices(
                        &mut tx,
                        JoinRequestEventKind::Withdrawn,
                        cid,
                        &sequencer_did,
                        link_id,
                        jr_id,
                        admission.subject(),
                        devices,
                        now,
                    )
                    .await
                    .map_err(|error| invite_link_failure(ENDPOINT, error))?;
                }
                tx.commit()
                    .await
                    .map_err(|_| ChatFailure::storage(ENDPOINT))?;
                if changed {
                    runtime.notify_events();
                }
                return context::canonical_json_response(ENDPOINT, 200, bytes);
            }
        }
    }

    execute_admitted_invite_link(
        pool, runtime, ENDPOINT, admission, None, None, None, None, false,
    )
    .await
}

// ============================================================================
// 8. `listJoinRequests`
// ============================================================================

pub(super) async fn list_join_requests(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    handle_list_join_requests(&pool, &runtime, &headers, query.as_deref())
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_list_join_requests(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListJoinRequests;
    context::require_cutover(runtime, ENDPOINT)?;
    let (actor_device_id, conversation_id) = parse_list_join_requests_query(query)?;
    let method = CanonicalHttpMethod::parse("GET").map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    let (_admission, subject) = context::admit_unsigned_read_for_subject(
        pool,
        runtime,
        ENDPOINT,
        method,
        headers,
        &actor_device_id,
    )
    .await?;

    let self_did = runtime_self_did(runtime);
    if let Ok(device_uuid) = Uuid::parse_str(&actor_device_id) {
        if let Some(bytes) = try_relay_group_join_requests(
            pool,
            runtime.resolver().map(Arc::as_ref),
            &self_did,
            &subject,
            device_uuid,
            conversation_id,
        )
        .await
        .map_err(|e| e.into_failure(ENDPOINT))?
        {
            return Ok(context::json_ok(bytes));
        }
    }

    let now = crate::sim_hooks::current_utc();
    let bytes = query_list_join_requests(pool, conversation_id, &subject, now)
        .await
        .map_err(|e| invite_link_failure(ENDPOINT, e))?;
    Ok(context::json_ok(bytes))
}

// ============================================================================
// 9. `listOwnJoinRequests`
// ============================================================================

pub(super) async fn list_own_join_requests(
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    handle_list_own_join_requests(&pool, &runtime, &headers, query.as_deref())
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn handle_list_own_join_requests(
    pool: &DbPool,
    runtime: &ChatRuntime,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Response, ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListOwnJoinRequests;
    context::require_cutover(runtime, ENDPOINT)?;
    let (actor_device_id, include_resolved) = parse_list_own_join_requests_query(query)?;
    let method = CanonicalHttpMethod::parse("GET").map_err(|_| ChatFailure::invariant(ENDPOINT))?;
    let (_admission, subject) = context::admit_unsigned_read_for_subject(
        pool,
        runtime,
        ENDPOINT,
        method,
        headers,
        &actor_device_id,
    )
    .await?;

    let self_did = runtime_self_did(runtime);
    let now = crate::sim_hooks::current_utc();
    let bytes = query_list_own_join_requests(pool, &subject, &self_did, include_resolved, now)
        .await
        .map_err(|e| invite_link_failure(ENDPOINT, e))?;
    Ok(context::json_ok(bytes))
}

// ============================================================================
// Federated S2S execution entrypoints (called by `federation/invite_link_relay.rs`)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_federated_invite_link(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    admission: SignedOperationAdmission,
    encrypted_preview: Option<Vec<u8>>,
    key_package_json: Option<&Value>,
    requester_home_ds_did: Option<&str>,
    delegation_token: Option<String>,
    approval_required_hint: bool,
) -> Response {
    let inline_kp = match key_package_json {
        Some(v) if !v.is_null() => match parse_inline_key_package(v) {
            Ok(parsed) => Some(parsed),
            Err(e) => return invite_link_failure(endpoint, e).into_response(),
        },
        _ => None,
    };
    execute_admitted_invite_link(
        pool,
        runtime,
        endpoint,
        admission,
        encrypted_preview,
        inline_kp,
        requester_home_ds_did,
        delegation_token,
        approval_required_hint,
    )
    .await
    .unwrap_or_else(IntoResponse::into_response)
}

pub(crate) async fn execute_federated_list_invite_links(
    pool: &DbPool,
    principal: crate::auth::VerifiedServicePrincipal,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    include_revoked: bool,
) -> Response {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListInviteLinks;
    let subject = principal.did().to_owned();
    if let Err(failure) =
        context::admit_federated_read(pool, ENDPOINT, principal, &actor_device_id.to_string()).await
    {
        return failure.into_response();
    }
    let now = crate::sim_hooks::current_utc();
    match query_list_invite_links(pool, conversation_id, &subject, include_revoked, now).await {
        Ok(bytes) => context::json_ok(bytes),
        Err(e) => invite_link_failure(ENDPOINT, e).into_response(),
    }
}

pub(crate) async fn execute_federated_list_join_requests(
    pool: &DbPool,
    principal: crate::auth::VerifiedServicePrincipal,
    actor_device_id: Uuid,
    conversation_id: Uuid,
) -> Response {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListJoinRequests;
    let subject = principal.did().to_owned();
    if let Err(failure) =
        context::admit_federated_read(pool, ENDPOINT, principal, &actor_device_id.to_string()).await
    {
        return failure.into_response();
    }
    let now = crate::sim_hooks::current_utc();
    match query_list_join_requests(pool, conversation_id, &subject, now).await {
        Ok(bytes) => context::json_ok(bytes),
        Err(e) => invite_link_failure(ENDPOINT, e).into_response(),
    }
}

// ============================================================================
// Shared local sequencing compositor + post-commit fanout / push / S2S events
// ============================================================================

enum InviteLinkExecError {
    StaleProjection,
    Failure(ChatFailure),
}

/// Bounded attempts for invite-link mutations whose lock-free block prefetch
/// went stale because a concurrent joiner mutated `chat.participants` before
/// this transaction acquired `lock_active_group_head`. A simultaneous K-way
/// burst of open redemptions commits K sequential roster additions, so the
/// last contender can observe up to `K - 1` stale-projection rollbacks before
/// converging on the current roster.
const MAX_INVITE_STALE_PROJECTION_ATTEMPTS: usize = 8;

#[allow(clippy::too_many_arguments)]
async fn execute_admitted_invite_link(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    admission: SignedOperationAdmission,
    encrypted_preview: Option<Vec<u8>>,
    inline_key_package: Option<InlineKeyPackageInput>,
    requester_home_ds_did: Option<&str>,
    delegation_token: Option<String>,
    approval_required_hint: bool,
) -> Result<Response, ChatFailure> {
    let mut pending_admission = Some(admission);
    for attempt in 0..MAX_INVITE_STALE_PROJECTION_ATTEMPTS {
        let has_more_attempts = attempt + 1 < MAX_INVITE_STALE_PROJECTION_ATTEMPTS;
        let current_admission = if has_more_attempts {
            pending_admission
                .as_ref()
                .expect("initial admission")
                .clone_for_rolled_back_retry()
        } else {
            pending_admission
                .take()
                .expect("rolled-back retry preserves initial admission")
        };
        match crate::chat_protocol::box_fut(|| {
            execute_admitted_invite_link_with_retry_signal(
                pool,
                runtime,
                endpoint,
                current_admission,
                encrypted_preview.clone(),
                inline_key_package.clone(),
                requester_home_ds_did,
                delegation_token.clone(),
                approval_required_hint,
            )
        })
        .await
        {
            Ok(response) => return Ok(response),
            Err(InviteLinkExecError::StaleProjection) if has_more_attempts => continue,
            Err(InviteLinkExecError::StaleProjection) => {
                return Err(ChatFailure::unavailable(endpoint));
            }
            Err(InviteLinkExecError::Failure(failure)) => return Err(failure),
        }
    }
    Err(ChatFailure::unavailable(endpoint))
}

fn invite_prefetch_failure(
    error: crate::chat_protocol::repository::relationship::RelationshipRepositoryError,
) -> InviteLinkRepositoryError {
    use crate::chat_protocol::repository::relationship::RelationshipRepositoryError as R;
    match error {
        R::Database(error) => InviteLinkRepositoryError::Database(error),
        R::Blocked => InviteLinkRepositoryError::BlockedRelationship,
        R::InvalidProjection
        | R::Unavailable
        | R::StaleOrMissingProjection
        | R::InvalidAuthorityConfiguration(_) => {
            InviteLinkRepositoryError::RelationshipPolicyUnavailable
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_admitted_invite_link_with_retry_signal(
    pool: &DbPool,
    runtime: &ChatRuntime,
    endpoint: ChatEndpoint,
    admission: SignedOperationAdmission,
    encrypted_preview: Option<Vec<u8>>,
    inline_key_package: Option<InlineKeyPackageInput>,
    requester_home_ds_did: Option<&str>,
    delegation_token: Option<String>,
    approval_required_hint: bool,
) -> Result<Response, InviteLinkExecError> {
    let self_did = runtime_self_did(runtime);
    let completed_preflight = matches!(
        endpoint,
        ChatEndpoint::RedeemInviteLink | ChatEndpoint::ResolveJoinRequest
    )
        && crate::chat_protocol::repository::auth::preflight_completed_response(pool, &admission)
            .await
            .map_err(|e| {
                InviteLinkExecError::Failure(context::auth_repository_failure(endpoint, e))
            })?
            .is_some();

    let mut min_block_projection_revision = i64::MAX;
    if !completed_preflight {
        match endpoint {
            ChatEndpoint::RedeemInviteLink => {
                if let Ok(conversation_id) = admission.conversation_id() {
                    let _ = crate::chat_protocol::box_fut(|| {
                        context::authorize_channel_join_if_channel(
                            pool,
                            runtime,
                            endpoint,
                            conversation_id,
                            admission.subject(),
                            admission.device_id(),
                            delegation_token,
                        )
                    })
                    .await
                    .map_err(InviteLinkExecError::Failure)?;
                    let already_active: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM chat.participants \
                          WHERE conversation_id = $1 AND user_did = $2 \
                            AND current_membership AND status = 'active')",
                    )
                    .bind(conversation_id)
                    .bind(admission.subject())
                    .fetch_one(pool)
                    .await
                    .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?;
                    if !already_active {
                        let extra = [admission.subject().to_owned()];
                        let fresh_rev =
                            crate::chat_protocol::repository::relationship::prefetch_fresh_conversation_block_projection(
                                pool,
                                conversation_id,
                                &extra,
                                crate::chat_protocol::relationship_policy::ProjectionOperationScope::RecoveryReservation,
                                runtime.relationship_authority().as_ref(),
                            )
                            .await
                            .map_err(|error| {
                                InviteLinkExecError::Failure(invite_link_failure(
                                    endpoint,
                                    invite_prefetch_failure(error),
                                ))
                            })?;
                        if let Some(rev) = fresh_rev {
                            min_block_projection_revision = rev;
                        }
                    }
                }
            }
            ChatEndpoint::ResolveJoinRequest
                if admission.mutation_kind()
                    == crate::chat_protocol::transcript::SignedMutationKind::JoinRequestApprove =>
            {
                if let (Ok(conversation_id), Ok(join_request_id)) =
                    (admission.conversation_id(), admission.join_request_id())
                {
                    let requester_did: Option<String> = sqlx::query_scalar(
                        "SELECT requester_did FROM chat.chat_join_requests \
                          WHERE join_request_id = $1 AND conversation_id = $2 AND status = 'pending'",
                    )
                    .bind(join_request_id)
                    .bind(conversation_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?;
                    if let Some(requester_did) = requester_did {
                        let fresh_rev =
                            crate::chat_protocol::repository::relationship::prefetch_fresh_conversation_block_projection(
                                pool,
                                conversation_id,
                                &[requester_did],
                                crate::chat_protocol::relationship_policy::ProjectionOperationScope::RecoveryReservation,
                                runtime.relationship_authority().as_ref(),
                            )
                            .await
                            .map_err(|error| {
                                InviteLinkExecError::Failure(invite_link_failure(
                                    endpoint,
                                    invite_prefetch_failure(error),
                                ))
                            })?;
                        if let Some(rev) = fresh_rev {
                            min_block_projection_revision = rev;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?;
    let prepared =
        crate::chat_protocol::box_fut(|| prelude::prepare_signed_operation(&mut tx, admission))
            .await
            .map_err(|e| {
                InviteLinkExecError::Failure(context::operation_prelude_failure(endpoint, e))
            })?;

    let outcome: InviteLinkMutationOutcome = match endpoint {
        ChatEndpoint::CreateInviteLink => {
            let preview = encrypted_preview.ok_or_else(|| {
                InviteLinkExecError::Failure(ChatFailure::protocol(
                    endpoint,
                    ChatProtocolErrorCode::InvalidPreview,
                ))
            })?;
            crate::chat_protocol::box_fut(|| {
                invite_links::execute_create_invite_link(
                    &mut tx,
                    prepared,
                    preview,
                    &self_did,
                    runtime.i13_receipt_signer(),
                )
            })
            .await
            .map_err(|e| InviteLinkExecError::Failure(invite_link_failure(endpoint, e)))?
        }
        ChatEndpoint::RevokeInviteLink => crate::chat_protocol::box_fut(|| {
            invite_links::execute_revoke_invite_link(
                &mut tx,
                prepared,
                &self_did,
                runtime.i13_receipt_signer(),
            )
        })
        .await
        .map_err(|e| InviteLinkExecError::Failure(invite_link_failure(endpoint, e)))?,
        ChatEndpoint::RedeemInviteLink => match crate::chat_protocol::box_fut(|| {
            invite_links::execute_redeem_invite_link(
                &mut tx,
                prepared,
                inline_key_package,
                &self_did,
                requester_home_ds_did,
                min_block_projection_revision,
                runtime.relationship_authority().as_ref(),
                runtime.i13_receipt_signer(),
                runtime.channel_authorizer().enforces_workspace_binding(),
                approval_required_hint,
            )
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(InviteLinkRepositoryError::StaleRelationshipProjection) => {
                drop(tx);
                return Err(InviteLinkExecError::StaleProjection);
            }
            Err(e) => {
                return Err(InviteLinkExecError::Failure(invite_link_failure(
                    endpoint, e,
                )))
            }
        },
        ChatEndpoint::ResolveJoinRequest => match crate::chat_protocol::box_fut(|| {
            invite_links::execute_resolve_join_request(
                &mut tx,
                prepared,
                &self_did,
                min_block_projection_revision,
                runtime.relationship_authority().as_ref(),
                runtime.i13_receipt_signer(),
            )
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(InviteLinkRepositoryError::StaleRelationshipProjection) => {
                drop(tx);
                return Err(InviteLinkExecError::StaleProjection);
            }
            Err(e) => {
                return Err(InviteLinkExecError::Failure(invite_link_failure(
                    endpoint, e,
                )))
            }
        },
        ChatEndpoint::WithdrawJoinRequest => crate::chat_protocol::box_fut(|| {
            invite_links::execute_withdraw_join_request(&mut tx, prepared, &self_did)
        })
        .await
        .map_err(|e| InviteLinkExecError::Failure(invite_link_failure(endpoint, e)))?,
        _ => {
            return Err(InviteLinkExecError::Failure(ChatFailure::invariant(
                endpoint,
            )))
        }
    };

    let response_value: Value = serde_json::from_slice(&outcome.response_bytes)
        .map_err(|_| InviteLinkExecError::Failure(ChatFailure::invariant(endpoint)))?;

    let group_fanout = if !outcome.is_replay && response_value.get("entry").is_some() {
        crate::chat_protocol::box_fut(|| {
            crate::federation::group_fanout::prepare_group_entry_fanout(&mut tx, &response_value)
        })
        .await
        .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?
    } else {
        None
    };

    let local_wake = if !outcome.is_replay {
        match &outcome.push_wake {
            Some(InviteLinkPushWake::GroupJoinFulfillmentNeeded {
                conversation_id,
                generation,
                seq,
                exclude_did,
            }) => {
                let epoch: i64 = sqlx::query_scalar(
                    "SELECT gs.epoch \
                       FROM chat.conversations c \
                       JOIN chat.generation_states gs \
                         ON gs.conversation_id = c.conversation_id \
                        AND gs.generation = c.current_generation \
                        AND gs.state_version = c.current_state_version \
                      WHERE c.conversation_id = $1",
                )
                .bind(conversation_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?
                .unwrap_or(0);
                prepare_group_join_fulfillment_wake(
                    &mut tx,
                    *conversation_id,
                    *generation,
                    *seq,
                    epoch,
                    exclude_did,
                )
                .await
                .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?
            }
            Some(InviteLinkPushWake::GroupJoinRequestPending {
                conversation_id,
                generation,
                seq,
                ..
            }) => {
                let epoch: i64 = sqlx::query_scalar(
                    "SELECT gs.epoch \
                       FROM chat.conversations c \
                       JOIN chat.generation_states gs \
                         ON gs.conversation_id = c.conversation_id \
                        AND gs.generation = c.current_generation \
                        AND gs.state_version = c.current_state_version \
                      WHERE c.conversation_id = $1",
                )
                .bind(conversation_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?
                .unwrap_or(0);
                prepare_group_join_request_pending_wake(
                    &mut tx,
                    *conversation_id,
                    *generation,
                    *seq,
                    epoch,
                )
                .await
                .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?
            }
            None => None,
        }
    } else {
        None
    };

    let approval_entry = response_value
        .pointer("/entry/seq")
        .and_then(Value::as_i64)
        .zip(
            response_value
                .pointer("/entry/entryId")
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok()),
        );
    if !outcome.is_replay {
        enqueue_join_request_events(
            &mut tx,
            &self_did,
            &outcome.join_request_events,
            approval_entry,
            crate::sim_hooks::current_utc(),
        )
        .await
        .map_err(|_| InviteLinkExecError::Failure(ChatFailure::storage(endpoint)))?;
    }
    tx.commit().await.map_err(|err| {
        tracing::error!(
            endpoint = endpoint.nsid(),
            ?err,
            "invite-link transaction commit failed"
        );
        InviteLinkExecError::Failure(ChatFailure::storage(endpoint))
    })?;

    if let Some(fanout) = group_fanout {
        runtime.spawn_post_commit_group_entry_fanout(pool, fanout);
    }
    if let Some(wake) = local_wake {
        runtime.spawn_post_commit_local_push(pool, wake);
    }

    if !outcome.is_replay && !outcome.join_request_events.is_empty() {
        dispatch_join_request_events(
            pool,
            runtime,
            &self_did,
            outcome.join_request_events,
            approval_entry,
        );
    }

    runtime.notify_events();
    context::canonical_json_response(endpoint, outcome.status, outcome.response_bytes)
        .map_err(InviteLinkExecError::Failure)
}

pub(super) fn dispatch_join_request_events(
    pool: &DbPool,
    runtime: &ChatRuntime,
    self_did: &str,
    notifications: Vec<JoinRequestEventNotification>,
    approval_entry: Option<(i64, Uuid)>,
) {
    let deliveries = join_request_event_deliveries(self_did, &notifications, approval_entry);
    runtime.spawn_post_commit_join_request_events(pool, self_did.to_owned(), deliveries);
}

// ============================================================================
// Helpers: error mapping, query parsing, local device key lookup
// ============================================================================

fn runtime_self_did(runtime: &ChatRuntime) -> String {
    runtime
        .self_ds_did()
        .unwrap_or_else(crate::identity::service_did_base)
}

fn extract_signed_conversation_id(signed_value: &Value) -> Option<Uuid> {
    signed_value
        .pointer("/body/prior/conversationId")
        .or_else(|| signed_value.pointer("/body/conversationId"))
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
}

async fn fetch_local_device_signing_key_b64(
    pool: &DbPool,
    endpoint: ChatEndpoint,
    admission: &SignedOperationAdmission,
    signed_value: &Value,
) -> Result<Option<String>, ChatFailure> {
    let Some(key_id) = signed_value.pointer("/body/keyId").and_then(Value::as_str) else {
        return Ok(None);
    };
    let pk: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT signing_public_key FROM chat.device_keys \
          WHERE user_did = $1 AND device_id = $2 AND key_id = $3 AND revoked_at IS NULL",
    )
    .bind(admission.subject())
    .bind(admission.device_id())
    .bind(key_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| ChatFailure::storage(endpoint))?;
    Ok(pk.map(|bytes| STANDARD.encode(bytes)))
}

fn invite_link_failure(endpoint: ChatEndpoint, error: InviteLinkRepositoryError) -> ChatFailure {
    use ChatProtocolErrorCode as C;
    use InviteLinkRepositoryError as E;

    match error {
        E::ConversationNotFound => ChatFailure::protocol(endpoint, C::ConversationNotFound),
        E::NotMember => ChatFailure::protocol(endpoint, C::NotMember),
        E::AdminRequired => ChatFailure::protocol(endpoint, C::AdminRequired),
        E::DirectParticipantMutationForbidden => {
            ChatFailure::protocol(endpoint, C::DirectParticipantMutationForbidden)
        }
        E::StaleCoordinates => ChatFailure::protocol(endpoint, C::StaleCoordinates),
        E::CoordinateOverflow => ChatFailure::protocol(endpoint, C::CoordinateOverflow),
        E::InvalidRequest => ChatFailure::protocol(endpoint, C::InvalidRequest),
        E::InvalidSignature => ChatFailure::protocol(endpoint, C::InvalidSignature),
        E::InvalidPreview => ChatFailure::protocol(endpoint, C::InvalidPreview),
        E::InvalidLinkProof => ChatFailure::protocol(endpoint, C::InvalidLinkProof),
        E::InvalidKeyPackage => ChatFailure::protocol(endpoint, C::InvalidKeyPackage),
        E::InviteLinkNotFound => ChatFailure::protocol(endpoint, C::InviteLinkNotFound),
        E::InviteLinkLimitReached => ChatFailure::protocol(endpoint, C::InviteLinkLimitReached),
        E::InviteLinkAlreadyRevoked => ChatFailure::protocol(endpoint, C::InviteLinkAlreadyRevoked),
        E::InviteLinkRevoked => ChatFailure::protocol(endpoint, C::InviteLinkRevoked),
        E::InviteLinkExpired => ChatFailure::protocol(endpoint, C::InviteLinkExpired),
        E::InviteLinkExhausted => ChatFailure::protocol(endpoint, C::InviteLinkExhausted),
        E::NotAllowedByInviteLink => ChatFailure::protocol(endpoint, C::NotAllowedByInviteLink),
        E::RemovedFromConversation => ChatFailure::protocol(endpoint, C::RemovedFromConversation),
        E::GroupFull => ChatFailure::protocol(endpoint, C::GroupFull),
        E::KeyPackageUnavailable => ChatFailure::protocol(endpoint, C::KeyPackageUnavailable),
        E::BlockedRelationship => ChatFailure::protocol(endpoint, C::BlockedRelationship),
        E::RelationshipPolicyUnavailable => {
            ChatFailure::protocol(endpoint, C::RelationshipPolicyUnavailable)
        }
        E::StaleRelationshipProjection => ChatFailure::unavailable(endpoint),
        E::JoinRequestNotFound => ChatFailure::protocol(endpoint, C::JoinRequestNotFound),
        E::JoinRequestAlreadyPending => {
            ChatFailure::protocol(endpoint, C::JoinRequestAlreadyPending)
        }
        E::JoinRequestAlreadyResolved => {
            ChatFailure::protocol(endpoint, C::JoinRequestAlreadyResolved)
        }
        E::JoinRequestExpired => ChatFailure::protocol(endpoint, C::JoinRequestExpired),
        E::JoinRequestLimitReached => ChatFailure::protocol(endpoint, C::JoinRequestLimitReached),
        E::Prelude(err) => context::operation_prelude_failure(endpoint, err),
        E::ReceiptSignerUnavailable
        | E::InvalidCanonicalMaterial
        | E::Database(_)
        | E::Delivery(_)
        | E::Transition(_) => {
            tracing::error!(
                endpoint = endpoint.nsid(),
                ?error,
                "invite-link repository internal error"
            );
            ChatFailure::storage(endpoint)
        }
    }
}

fn parse_preview_query(query: Option<&str>) -> Result<(Uuid, Option<String>), ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::GetInviteLinkPreview;
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    let mut invite_link_id: Option<Uuid> = None;
    let mut sequencer_did: Option<String> = None;

    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "inviteLinkId" if invite_link_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                invite_link_id = Some(Uuid::from_bytes(*canonical.as_bytes()));
            }
            "sequencerDid" if sequencer_did.is_none() => {
                let canonical = BareDid::parse(&value).map_err(|_| invalid())?;
                sequencer_did = Some(canonical.as_str().to_owned());
            }
            _ => return Err(invalid()),
        }
    }
    let invite_link_id = invite_link_id.ok_or_else(invalid)?;
    Ok((invite_link_id, sequencer_did))
}

fn parse_list_invite_links_query(query: Option<&str>) -> Result<(String, Uuid, bool), ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListInviteLinks;
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    let mut actor_device_id: Option<String> = None;
    let mut conversation_id: Option<Uuid> = None;
    let mut include_revoked: Option<bool> = None;

    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "actorDeviceId" if actor_device_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                actor_device_id = Some(canonical.as_str().to_owned());
            }
            "conversationId" if conversation_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                conversation_id = Some(Uuid::from_bytes(*canonical.as_bytes()));
            }
            "includeRevoked" if include_revoked.is_none() => {
                include_revoked = Some(parse_query_bool(&value).ok_or_else(invalid)?);
            }
            _ => return Err(invalid()),
        }
    }
    Ok((
        actor_device_id.ok_or_else(invalid)?,
        conversation_id.ok_or_else(invalid)?,
        include_revoked.unwrap_or(false),
    ))
}

fn parse_list_join_requests_query(query: Option<&str>) -> Result<(String, Uuid), ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListJoinRequests;
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    let mut actor_device_id: Option<String> = None;
    let mut conversation_id: Option<Uuid> = None;

    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "actorDeviceId" if actor_device_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                actor_device_id = Some(canonical.as_str().to_owned());
            }
            "conversationId" if conversation_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                conversation_id = Some(Uuid::from_bytes(*canonical.as_bytes()));
            }
            _ => return Err(invalid()),
        }
    }
    Ok((
        actor_device_id.ok_or_else(invalid)?,
        conversation_id.ok_or_else(invalid)?,
    ))
}

fn parse_list_own_join_requests_query(query: Option<&str>) -> Result<(String, bool), ChatFailure> {
    const ENDPOINT: ChatEndpoint = ChatEndpoint::ListOwnJoinRequests;
    let invalid = || ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidRequest);
    let mut actor_device_id: Option<String> = None;
    let mut include_resolved: Option<bool> = None;

    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "actorDeviceId" if actor_device_id.is_none() => {
                let canonical = CanonicalUuidV4::parse(&value).map_err(|_| invalid())?;
                actor_device_id = Some(canonical.as_str().to_owned());
            }
            "includeResolved" if include_resolved.is_none() => {
                include_resolved = Some(parse_query_bool(&value).ok_or_else(invalid)?);
            }
            _ => return Err(invalid()),
        }
    }
    Ok((
        actor_device_id.ok_or_else(invalid)?,
        include_resolved.unwrap_or(false),
    ))
}

fn parse_query_bool(raw: &str) -> Option<bool> {
    match raw {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::json;

    use crate::chat_protocol::transcript::{decode_canonical_signed_mutation, SignedMutationKind};

    #[test]
    fn malformed_invite_evidence_is_not_an_observed_block() {
        use super::{invite_prefetch_failure, InviteLinkRepositoryError as E};
        use crate::chat_protocol::repository::relationship::RelationshipRepositoryError as R;

        assert!(matches!(
            invite_prefetch_failure(R::InvalidProjection),
            E::RelationshipPolicyUnavailable
        ));
        assert!(matches!(
            invite_prefetch_failure(R::Blocked),
            E::BlockedRelationship
        ));
        assert!(matches!(
            invite_prefetch_failure(R::Database(sqlx::Error::PoolTimedOut)),
            E::Database(_)
        ));
    }

    #[test]
    fn join_request_resolution_extracts_exact_join_request_id_and_preserves_on_retry_clone() {
        let target_jr_id = "00000000-0000-4000-8000-000000000025";
        let approve_wrapper = json!({
            "body": {
                "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
                "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\u{0000}",
                "conversationId": "11111111-1111-4111-9111-111111111111",
                "joinRequestId": target_jr_id,
                "joinRequestDigest": "CowYXHAO+kDJdcrmVDkDZFeoyBKMVKU2BjDpaRhcM0E=",
                "decision": "approve",
                "transitionId": "00000000-0000-4000-8000-00000000002a",
                "idempotencyKey": "00000000-0000-4000-8000-00000000002b",
                "actorDid": "did:plc:alicefixtureaaaaaaaaaaaa",
                "actorDeviceId": "70707070-7070-4070-b070-707070707070",
                "keyId": "KQLZhgER2qO_IONmgFTzed9UBVZAelmChZDKQ-_gagQ",
                "authGeneration": 1,
                "signedAt": "2026-07-22T14:05:09.123Z",
                "prior": {
                    "conversationId": "11111111-1111-4111-9111-111111111111",
                    "generation": 1,
                    "stateVersion": 2,
                    "groupId": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=",
                    "epoch": 1,
                    "groupContextHash": "IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM=",
                    "confirmationTag": "JCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQ=",
                    "lifecycle": "active"
                },
                "next": {
                    "conversationId": "11111111-1111-4111-9111-111111111111",
                    "generation": 1,
                    "stateVersion": 3,
                    "groupId": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=",
                    "epoch": 1,
                    "groupContextHash": "IyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyM=",
                    "confirmationTag": "JCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQ=",
                    "lifecycle": "active"
                }
            },
            "signature": base64::engine::general_purpose::STANDARD.encode([0u8; 64])
        });
        let approve_bytes = serde_json::to_vec(&approve_wrapper).unwrap();
        let approve = decode_canonical_signed_mutation(&approve_bytes).unwrap();
        assert_eq!(approve.kind(), SignedMutationKind::JoinRequestApprove);
        assert_eq!(approve.join_request_id().unwrap().as_str(), target_jr_id);
        let cloned = approve.clone_for_rolled_back_retry();
        assert_eq!(cloned.join_request_id().unwrap().as_str(), target_jr_id);
        assert_eq!(cloned.request_digest(), approve.request_digest());

        let reject_wrapper = json!({
            "body": {
                "$type": "blue.catbird.chat.defs#joinRequestRejectBody",
                "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-REJECT\u{0000}",
                "conversationId": "11111111-1111-4111-9111-111111111111",
                "joinRequestId": target_jr_id,
                "decision": "reject",
                "transitionId": "00000000-0000-4000-8000-00000000002c",
                "idempotencyKey": "00000000-0000-4000-8000-00000000002d",
                "actorDid": "did:plc:alicefixtureaaaaaaaaaaaa",
                "actorDeviceId": "70707070-7070-4070-b070-707070707070",
                "keyId": "KQLZhgER2qO_IONmgFTzed9UBVZAelmChZDKQ-_gagQ",
                "authGeneration": 1,
                "signedAt": "2026-07-22T14:05:09.123Z"
            },
            "signature": base64::engine::general_purpose::STANDARD.encode([0u8; 64])
        });
        let reject_bytes = serde_json::to_vec(&reject_wrapper).unwrap();
        let reject = decode_canonical_signed_mutation(&reject_bytes).unwrap();
        assert_eq!(reject.kind(), SignedMutationKind::JoinRequestReject);
        assert_eq!(reject.join_request_id().unwrap().as_str(), target_jr_id);
    }

    #[tokio::test]
    async fn proxy_remote_invite_preview_preserves_rate_limited_invalid_request_and_relay_unavailable(
    ) {
        use super::*;
        use axum::{http::header::RETRY_AFTER, routing::get, Router};

        let app = Router::new()
            .route(
                "/rate-limited",
                get(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(RETRY_AFTER, "47")],
                        axum::Json(json!({ "error": "RateLimited", "message": "RateLimited" })),
                    )
                }),
            )
            .route(
                "/rate-limited-no-header",
                get(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        axum::Json(json!({ "error": "RateLimited", "message": "RateLimited" })),
                    )
                }),
            )
            .route(
                "/invalid-request",
                get(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        axum::Json(
                            json!({ "error": "InvalidRequest", "message": "InvalidRequest" }),
                        ),
                    )
                }),
            )
            .route(
                "/other-400",
                get(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        axum::Json(json!({ "error": "SomethingElse" })),
                    )
                }),
            )
            .route(
                "/upstream-503",
                get(|| async {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(json!({ "error": "ServiceUnavailable" })),
                    )
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();

        // Upstream 429 with valid Retry-After -> RateLimited with preserved Retry-After.
        let err = fetch_remote_invite_preview(&client, &format!("http://{addr}/rate-limited"))
            .await
            .expect_err("429 must fail with RateLimited");
        assert_eq!(err.code(), Some(ChatProtocolErrorCode::RateLimited));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("47")
        );

        // Upstream 429 without Retry-After -> RateLimited with 1s fallback.
        let err =
            fetch_remote_invite_preview(&client, &format!("http://{addr}/rate-limited-no-header"))
                .await
                .expect_err("429 without header must fail with RateLimited");
        assert_eq!(err.code(), Some(ChatProtocolErrorCode::RateLimited));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );

        // Upstream 400 InvalidRequest -> InvalidRequest.
        let err = fetch_remote_invite_preview(&client, &format!("http://{addr}/invalid-request"))
            .await
            .expect_err("400 InvalidRequest must preserve InvalidRequest");
        assert_eq!(err.code(), Some(ChatProtocolErrorCode::InvalidRequest));
        assert_eq!(err.into_response().status(), StatusCode::BAD_REQUEST);

        // Upstream 400 with unknown error code -> FederationRelayUnavailable.
        let err = fetch_remote_invite_preview(&client, &format!("http://{addr}/other-400"))
            .await
            .expect_err("non-InvalidRequest 400 must map to FederationRelayUnavailable");
        assert_eq!(
            err.code(),
            Some(ChatProtocolErrorCode::FederationRelayUnavailable)
        );

        // Upstream 5xx -> FederationRelayUnavailable.
        let err = fetch_remote_invite_preview(&client, &format!("http://{addr}/upstream-503"))
            .await
            .expect_err("5xx must map to FederationRelayUnavailable");
        assert_eq!(
            err.code(),
            Some(ChatProtocolErrorCode::FederationRelayUnavailable)
        );
        assert_eq!(
            err.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        server.abort();

        // Unreachable peer -> FederationRelayUnavailable.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let err = fetch_remote_invite_preview(&client, &format!("http://{closed_addr}/preview"))
            .await
            .expect_err("unreachable peer must map to FederationRelayUnavailable");
        assert_eq!(
            err.code(),
            Some(ChatProtocolErrorCode::FederationRelayUnavailable)
        );
    }
}
