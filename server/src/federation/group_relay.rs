//! `D1` Cross-Server Group Mutation Relay & Group Entry Fan-Out (`relayGroupMutation` / `deliverGroupEntry`).
//!
//! Ensures every client communicates strictly with its own home `mls-ds`:
//! - When a group member homed on `home_b` sends a group `sendMessage` (or transition), `home_b`
//!   relays the signed mutation over S2S (`blue.catbird.mlsDS.relayGroupMutation`) to the group's
//!   authoritative sequencing `mls-ds`.
//! - The sequencing `mls-ds` verifies the device's Ed25519 signature, sequences the entry at the
//!   authoritative `seq`, signs an `I13` ES256 `sequencerReceipt` when configured, and fans out
//!   `blue.catbird.mlsDS.deliverGroupEntry` to each remote member's home `mls-ds`.
//! - Each remote home `mls-ds` stores the replicated entry in `chat.direct_request_transport_entries`
//!   and wakes only its own local devices (`D2`).

use std::{collections::BTreeMap, future::Future, sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::SecondsFormat;
#[cfg(any(test, feature = "test-support"))]
use hmac::{Hmac, KeyInit as _, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use uuid::Uuid;

use super::{receipt::I13ReceiptSigner, resolver::ValidatedRemoteDestination};
use crate::chat_protocol::relationship_policy::ProductionRelationshipAuthority;
use crate::{
    push_gateway::client::{PushGatewayClient, PushWakeDispatch, PushWakeKind},
    storage::DbPool,
    util::outbound_body::{collect_bounded, ResponseBodyBudget, ERROR_RESPONSE_MAX_BYTES},
    SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES,
};

#[path = "group_membership.rs"]
mod membership;
pub(crate) use membership::{
    active_device_key, recovery_window_for_home, stage_remote_group_participants,
    stage_verified_remote_device, try_relay_group_channel_archive_token,
    try_relay_group_ratchet_tree, try_relay_group_roster, try_relay_group_state_page,
    try_relay_home_group_operation, try_relay_index_only_welcome, try_relay_recovery_entries,
};
#[cfg(feature = "compat-servers")]
pub(crate) use membership::{try_relay_labyrinth_directory, try_relay_labyrinth_member_devices};

#[path = "remote_group_index.rs"]
mod remote_group_index;
pub(crate) use remote_group_index::{
    append_relayed_inventory_items, conversation_accepts_sequencer, forget_pending_welcomes,
    upsert_direct_active_remote_membership, RemoteInventory,
};

#[path = "redemption_reply.rs"]
mod redemption_reply;
pub(crate) use redemption_reply::{verify_redemption_reply, RedemptionReply, RelayedRedemption};

#[path = "invite_link_relay.rs"]
mod invite_link_relay;
pub(crate) use invite_link_relay::{
    deliver_join_request_event_to_remote_home, enqueue_join_request_events,
    join_request_event_deliveries, lookup_remote_group_sequencer,
    relay_invite_link_mutation_to_sequencer, try_relay_group_invite_links,
    try_relay_group_join_requests, DeliverJoinRequestEventRequest, RelayInviteLinkMutationRequest,
    DELIVER_JOIN_REQUEST_EVENT_NSID,
};

#[path = "entry_ack_relay.rs"]
mod entry_ack_relay;
pub(crate) use entry_ack_relay::{
    account_deletion_relay::enqueue_account_deletion_relays,
    enqueue_entry_ack_relay,
    transport_control_entry::{
        enqueue_transport_control_entry, enqueue_transport_control_response,
    },
};
// The expiry sweep is also compiled into integration-test crates.
pub use entry_ack_relay::{
    enqueue_entries_pruned_notices, transport_control_entry::C33PeerHomes, SignedRelayError,
};

#[cfg(any(test, feature = "test-support"))]
type HmacSha256 = Hmac<Sha256>;

#[cfg(any(test, feature = "test-support"))]
pub const S2S_CALLER_DID_HEADER: &str = "x-catbird-s2s-caller-did";
#[cfg(any(test, feature = "test-support"))]
pub const S2S_TARGET_DID_HEADER: &str = "x-catbird-s2s-target-did";
#[cfg(any(test, feature = "test-support"))]
pub const S2S_MAC_HEADER: &str = "x-catbird-s2s-mac";

/// Relay fan-out and push wakes are awaited inline within the request's clock scope.
#[derive(Clone)]
pub struct GroupRelayState {
    pool: DbPool,
    self_did: String,
    #[cfg(any(test, feature = "test-support"))]
    s2s_shared_secret: Option<Arc<Vec<u8>>>,
    i13_receipt_signer: Option<Arc<I13ReceiptSigner>>,
    push_gateway_client: Option<Arc<PushGatewayClient>>,
    clock: Arc<dyn crate::sim_hooks::DsClock>,
    relationship_authority: Option<Arc<ProductionRelationshipAuthority>>,
    chat_runtime: Option<Arc<crate::handlers::chat::ChatRuntime>>,
    #[cfg(feature = "sim")]
    sim_hooks: Option<Arc<crate::sim_hooks::SimDsHooks>>,
}

impl GroupRelayState {
    pub fn new(
        pool: DbPool,
        self_did: String,
        i13_receipt_signer: Option<Arc<I13ReceiptSigner>>,
        push_gateway_client: Option<Arc<PushGatewayClient>>,
    ) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        let s2s_shared_secret =
            configured_group_relay_hmac_secret().map(|s| Arc::new(s.into_bytes()));
        Self {
            pool,
            self_did: crate::identity::canonical_did(&self_did).to_string(),
            #[cfg(any(test, feature = "test-support"))]
            s2s_shared_secret,
            i13_receipt_signer,
            push_gateway_client,
            clock: Arc::new(crate::sim_hooks::SystemDsClock),
            relationship_authority: None,
            chat_runtime: None,
            #[cfg(feature = "sim")]
            sim_hooks: crate::sim_hooks::active_sim_ds(),
        }
    }

    /// Construct the process router state with the lifecycle sequencer runtime
    /// wired in; production callers must not assemble these independently.
    pub fn for_production(
        pool: DbPool,
        self_did: String,
        i13_receipt_signer: Option<Arc<I13ReceiptSigner>>,
        push_gateway_client: Option<Arc<PushGatewayClient>>,
        runtime: Arc<crate::handlers::chat::ChatRuntime>,
    ) -> Self {
        Self::new(pool, self_did, i13_receipt_signer, push_gateway_client)
            .with_chat_runtime(runtime)
    }

    pub fn with_clock(mut self, clock: Arc<dyn crate::sim_hooks::DsClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn clock(&self) -> &Arc<dyn crate::sim_hooks::DsClock> {
        &self.clock
    }

    /// Admit relayed group operations under `runtime`'s relationship
    /// authority, the one this process's local chat handlers use.
    pub fn with_relationship_authority_of(
        mut self,
        runtime: &crate::handlers::chat::ChatRuntime,
    ) -> Self {
        self.relationship_authority = Some(Arc::clone(runtime.relationship_authority()));
        self
    }

    /// Use the same runtime as the member-facing handlers when sequencing a
    /// relayed lifecycle operation.
    pub fn with_chat_runtime(mut self, runtime: Arc<crate::handlers::chat::ChatRuntime>) -> Self {
        self.relationship_authority = Some(Arc::clone(runtime.relationship_authority()));
        self.chat_runtime = Some(runtime);
        self
    }

    /// The configured relationship authority; a state built without a chat
    /// runtime admits under the deterministic simulation authority or the
    /// fixed production one.
    fn relationship_authority(&self) -> Result<Arc<ProductionRelationshipAuthority>, String> {
        if let Some(authority) = &self.relationship_authority {
            return Ok(Arc::clone(authority));
        }
        if let Some(simulated) =
            ProductionRelationshipAuthority::for_deterministic_clock(self.clock.as_ref())
        {
            return simulated.map(Arc::new).map_err(|e| format!("{e:?}"));
        }
        crate::chat_protocol::repository::relationship::load_fixed_relationship_authority_startup_guard()
            .map(|guard| Arc::new(ProductionRelationshipAuthority::from_startup_guard(guard)))
            .map_err(|e| format!("{e:?}"))
    }
    pub(super) fn i13_receipt_signer(&self) -> Option<&I13ReceiptSigner> {
        self.i13_receipt_signer.as_deref()
    }

    #[cfg(feature = "sim")]
    pub fn with_sim_hooks(mut self, hooks: Arc<crate::sim_hooks::SimDsHooks>) -> Self {
        self.self_did = crate::identity::canonical_did(&hooks.service_did).to_string();
        #[cfg(any(test, feature = "test-support"))]
        {
            self.s2s_shared_secret = hooks
                .group_relay_hmac_secret
                .as_ref()
                .filter(|secret| !secret.is_empty())
                .map(|secret| Arc::new(secret.as_bytes().to_vec()));
        }
        self.sim_hooks = Some(hooks);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(
        pool: DbPool,
        self_did: String,
        s2s_secret: &[u8],
        i13_receipt_signer: Option<Arc<I13ReceiptSigner>>,
    ) -> Self {
        Self::for_test_with_push(pool, self_did, s2s_secret, i13_receipt_signer, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test_with_push(
        pool: DbPool,
        self_did: String,
        s2s_secret: &[u8],
        i13_receipt_signer: Option<Arc<I13ReceiptSigner>>,
        push_gateway_client: Option<Arc<PushGatewayClient>>,
    ) -> Self {
        Self {
            pool,
            self_did: crate::identity::canonical_did(&self_did).to_string(),
            s2s_shared_secret: Some(Arc::new(s2s_secret.to_vec())),
            i13_receipt_signer,
            push_gateway_client,
            clock: Arc::new(crate::sim_hooks::SystemDsClock),
            relationship_authority: None,
            chat_runtime: None,
            #[cfg(feature = "sim")]
            sim_hooks: crate::sim_hooks::active_sim_ds(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayGroupMutationRequest {
    pub conversation_id: Uuid,
    pub endpoint: String,
    pub actor_did: String,
    pub actor_device_id: Uuid,
    pub signed_request: Value,
    /// Exact member-supplied JSON bytes, base64-encoded for the S2S envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_request_bytes: Option<String>,
    /// Optional OD-1C workspace delegation token JWT forwarded from the member's
    /// home DS to the channel's authoritative sequencer DS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayGroupMutationOutput {
    pub entry: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinates: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcomes: Option<Value>,
    /// `Some(true)` when the sequencer accepted a channel `sendMessage` under
    /// OD-1C Policy B 15-min workspace-host outage grace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_host_stale_allow: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliverGroupEntryRequest {
    pub conversation_id: Uuid,
    pub generation: i64,
    pub space_uri: String,
    pub recipient_dids: Vec<String>,
    pub recipient_devices: Vec<(String, Uuid)>,
    pub entry: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_authority: Option<super::receipt::TerminalCloseAuthority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_reset_request_entry: Option<Value>,
    /// `D1` channel-events-v1 broadcast flag: when `Some(true)`, the receiving
    /// remote DS stores the transport entry with `channel_broadcast = TRUE`,
    /// writes zero `group_transport_entry_recipients` and zero `event_recipients`,
    /// emits one `chat.channel_events` row, and fans out local pushes by
    /// interval + push subscription level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_broadcast: Option<bool>,
    /// Total active leaf count on the sequencer, used by remote homes to strip
    /// inline ciphertext (>100 leaves -> content-free wake, Spec §6.6 item 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_leaf_count: Option<i64>,
    /// Total active member count on the sequencer, used by remote homes to apply
    /// the >50 member `mentions` default push level (Spec §6.6 item 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_member_count: Option<i64>,
}

#[derive(Clone, Copy)]
struct ClockScoped<H>(H);

impl<H, T> axum::handler::Handler<T, GroupRelayState> for ClockScoped<H>
where
    H: axum::handler::Handler<T, GroupRelayState>,
    T: 'static,
{
    type Future = std::pin::Pin<Box<dyn Future<Output = Response> + Send>>;

    fn call(self, req: axum::extract::Request, state: GroupRelayState) -> Self::Future {
        let clock = Arc::clone(state.clock());
        #[cfg(feature = "sim")]
        let sim_hooks = state.sim_hooks.clone();
        let inner = self.0.call(req, state);
        #[cfg(feature = "sim")]
        let inner = crate::sim_hooks::scope_optional_sim_ds(sim_hooks, inner);
        Box::pin(async move {
            let deterministic = clock.is_deterministic();
            let scoped = crate::sim_hooks::scope_ds_clock(clock, inner);
            if deterministic {
                crate::sim_hooks::drive_sim_io(scoped).await
            } else {
                scoped.await
            }
        })
    }
}

pub fn group_relay_router(state: GroupRelayState) -> Router {
    Router::new()
        .route(
            "/xrpc/blue.catbird.mlsDS.relayGroupMutation",
            post(ClockScoped(handle_relay_group_mutation))
                .layer(DefaultBodyLimit::max(SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES)),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.deliverGroupEntry",
            post(ClockScoped(handle_deliver_group_entry))
                .layer(DefaultBodyLimit::max(SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES)),
        )
        .merge(membership::routes())
        .merge(invite_link_relay::routes())
        .merge(entry_ack_relay::routes())
        .with_state(state)
}

/// Optional simulation-only HMAC configuration. Production builds never read
/// or accept a shared group-relay secret.
pub fn configured_group_relay_hmac_secret() -> Option<String> {
    #[cfg(any(test, feature = "test-support"))]
    {
        #[cfg(feature = "sim")]
        if let Some(hooks) = crate::sim_hooks::active_sim_ds() {
            return hooks
                .group_relay_hmac_secret
                .clone()
                .and_then(nonempty_group_relay_secret);
        }
        std::env::var("FEDERATION_GROUP_RELAY_HMAC_SECRET")
            .ok()
            .and_then(nonempty_group_relay_secret)
    }
    #[cfg(not(any(test, feature = "test-support")))]
    None
}

#[cfg(any(test, feature = "test-support"))]
fn nonempty_group_relay_secret(secret: String) -> Option<String> {
    (!secret.is_empty()).then_some(secret)
}

#[cfg(any(test, feature = "test-support"))]
pub fn compute_s2s_mac_for_test(
    secret: &[u8],
    caller_did: &str,
    target_did: &str,
    lxm: &str,
    body: &[u8],
) -> String {
    compute_s2s_mac(secret, caller_did, target_did, lxm, body)
}

#[cfg(any(test, feature = "test-support"))]
fn compute_s2s_mac(
    secret: &[u8],
    caller_did: &str,
    target_did: &str,
    lxm: &str,
    body: &[u8],
) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key");
    mac.update(b"CATBIRD-S2S-GROUP-RELAY\0");
    mac.update(caller_did.as_bytes());
    mac.update(&[0]);
    mac.update(target_did.as_bytes());
    mac.update(&[0]);
    mac.update(lxm.as_bytes());
    mac.update(&[0]);
    mac.update(body);
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

#[derive(Deserialize)]
struct ExactS2sScope<'a> {
    aud: &'a str,
    lxm: Option<&'a str>,
}

/// Reject every token not scoped to this exact DS and method before replay
/// admission. Signature and issuer-key verification still happen in
/// `verify_mls_service_principal` below.
fn require_exact_s2s_scope(
    headers: &HeaderMap,
    target_did: &str,
    lxm: &str,
) -> Result<(), crate::auth::AuthError> {
    use crate::auth::AuthError;

    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(AuthError::MissingAuthHeader)?;
    let token = authorization
        .strip_prefix("Bearer ")
        .ok_or(AuthError::InvalidAuthFormat)?;
    let mut segments = token.split('.');
    let (Some(header), Some(payload), Some(signature)) =
        (segments.next(), segments.next(), segments.next())
    else {
        return Err(AuthError::InvalidToken("malformed service JWT".into()));
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() || segments.next().is_some()
    {
        return Err(AuthError::InvalidToken("malformed service JWT".into()));
    }
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| AuthError::InvalidToken("malformed service JWT payload".into()))?;
    let claims: ExactS2sScope<'_> = serde_json::from_slice(&payload)
        .map_err(|_| AuthError::InvalidToken("malformed service JWT claims".into()))?;
    if claims.aud != target_did {
        return Err(AuthError::InvalidToken(
            "service JWT audience does not exactly match this DS".into(),
        ));
    }
    match claims.lxm {
        Some(method) if method == lxm => Ok(()),
        Some(_) => Err(AuthError::LxmMismatch),
        None => Err(AuthError::MissingLxm),
    }
}

#[allow(clippy::result_large_err)]
async fn verify_s2s_caller(
    state: &GroupRelayState,
    headers: &HeaderMap,
    lxm: &str,
    body: &[u8],
) -> Result<String, Response> {
    super::peer_policy::ensure_federation_open().map_err(IntoResponse::into_response)?;
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = body;
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref secret) = state.s2s_shared_secret {
        let caller = headers
            .get(S2S_CALLER_DID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or_default();
        let target = headers
            .get(S2S_TARGET_DID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or_default();
        let mac_hdr = headers
            .get(S2S_MAC_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or_default();
        if !caller.is_empty() && !mac_hdr.is_empty() {
            if crate::identity::canonical_did(target) != state.self_did {
                return Err(s2s_err(
                    StatusCode::UNAUTHORIZED,
                    "NotAuthorized",
                    "target DID mismatch",
                ));
            }
            let expected = compute_s2s_mac(secret, caller, &state.self_did, lxm, body);
            if mac_hdr == expected {
                return authorize_s2s_peer(state, caller).await;
            }
            return Err(s2s_err(
                StatusCode::UNAUTHORIZED,
                "NotAuthorized",
                "invalid S2S MAC",
            ));
        }
    }

    require_exact_s2s_scope(headers, &state.self_did, lxm).map_err(s2s_auth_failure)?;
    let principal = crate::auth::verify_mls_service_principal(headers, &state.pool, lxm)
        .await
        .map_err(s2s_auth_failure)?;
    authorize_s2s_peer(state, principal.did()).await
}

/// A caller's token checked against the issuer's DID document and this DS's
/// replay store. The store failing (`AuthError::Internal`) is this DS's own
/// failure (500); a document or rate limit that could not answer now
/// (`AuthError::is_retryable`) decided nothing (503). Either keeps the
/// caller's ordered delivery queued, where a 4xx ends it.
fn s2s_auth_failure(error: crate::auth::AuthError) -> Response {
    match error {
        crate::auth::AuthError::Internal(message) => s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            message,
        ),
        error if error.is_retryable() => s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            error.to_string(),
        ),
        error => s2s_err(StatusCode::UNAUTHORIZED, "NotAuthorized", error.to_string()),
    }
}

/// This DS's peer-policy store failing decided nothing (500); a policy that
/// refuses the authenticated caller is `403 NotAuthorized`.
#[allow(clippy::result_large_err)]
async fn authorize_s2s_peer(state: &GroupRelayState, caller: &str) -> Result<String, Response> {
    let caller = crate::identity::canonical_did(caller).to_string();
    super::peer_policy::enforce_inbound_peer_policy(&state.pool, &caller)
        .await
        .map_err(|error| match error {
            super::errors::FederationError::Database(_) => s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                error.to_string(),
            ),
            error => s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string()),
        })?;
    Ok(caller)
}

fn s2s_err(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "error": code,
            "message": msg.into(),
        })),
    )
        .into_response()
}

/// A key, home or device lookup that could not answer now
/// (`FederationError::is_retryable`) decided nothing: `503` keeps the caller's
/// ordered delivery queued, where a 4xx ends it. Anything else is a refusal.
fn lookup_failure(error: super::errors::FederationError) -> Response {
    if error.is_retryable() {
        s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            error.to_string(),
        )
    } else {
        s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string())
    }
}

/// A relayed add's new member could not be routed or staged. This store
/// failing, or a closed gate, member home or resolver that could not answer
/// now (`FederationError::is_retryable`), decided nothing: the caller's home
/// answers its client retryably. Every other refusal stays `NotAuthorized`.
fn added_member_failure(error: &super::errors::FederationError, message: String) -> Response {
    match error {
        super::errors::FederationError::Database(_) => s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            message,
        ),
        error if error.is_retryable() => s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "RelationshipPolicyUnavailable",
            message,
        ),
        _ => s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", message),
    }
}

/// Why a relayed group operation was not completed by its sequencer.
#[derive(Debug)]
pub enum GroupRelayError {
    /// The sequencer answered with a declared clean-chat protocol error, or
    /// the route to it is permanently refused here (`NotAuthorized`).
    Rejected(crate::chat_protocol::error::ChatProtocolErrorCode),
    /// The sequencer answered HTTP 429 `RateLimited` (e.g. OD-1C workspace-host
    /// 429 or per-caller redemption cap), carrying the `Retry-After` hint in seconds.
    RateLimited { retry_after_secs: u64 },
    /// The gate, the sequencer or its route could not answer now.
    Unavailable(String),
    /// This DS's own store or configuration failed.
    Internal(String),
}

impl GroupRelayError {
    /// Classify a non-success sequencer answer: a 5xx or 429 decided nothing;
    /// any other 4xx, or a refused redirect, is definitive.
    fn from_response(status: u16, body: &[u8]) -> Self {
        if status >= 500 || status == 429 {
            return Self::Unavailable(format!("HTTP {status}: {}", String::from_utf8_lossy(body)));
        }
        Self::Rejected(
            remote_protocol_code(body)
                .filter(|_| (400..500).contains(&status))
                .unwrap_or(crate::chat_protocol::error::ChatProtocolErrorCode::InvalidRequest),
        )
    }

    /// Classify a non-success sequencer answer while preserving explicit
    /// `429 RateLimited` + `Retry-After` responses from the sequencer (e.g. OD-1C
    /// workspace-host `429` or per-caller budget enforcement).
    pub(super) fn from_response_with_retry_after(
        status: u16,
        retry_after_secs: Option<u64>,
        body: &[u8],
    ) -> Self {
        if status == 429
            && remote_protocol_code(body)
                == Some(crate::chat_protocol::error::ChatProtocolErrorCode::RateLimited)
        {
            return Self::RateLimited {
                retry_after_secs: retry_after_secs.unwrap_or(5).max(1),
            };
        }
        Self::from_response(status, body)
    }

    /// Parse a positive integer `Retry-After` header (in seconds) from a reqwest
    /// response header map.
    pub(super) fn parse_retry_after_header(headers: &reqwest::header::HeaderMap) -> Option<u64> {
        headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&secs| secs > 0)
    }

    /// A failure on this side of the relay. `Database` is matched before
    /// `is_retryable`, which also holds for it; any other failure of this DS
    /// (`status_code` 5xx: configuration, signer) is internal; a permanently
    /// unroutable sequencer is refused like any unroutable participant.
    pub(crate) fn from_local(error: super::errors::FederationError) -> Self {
        match error {
            super::errors::FederationError::Database(error) => Self::Internal(error.to_string()),
            error if error.is_retryable() => Self::Unavailable(error.to_string()),
            error if error.status_code().is_server_error() => Self::Internal(error.to_string()),
            _ => Self::Rejected(crate::chat_protocol::error::ChatProtocolErrorCode::NotAuthorized),
        }
    }

    /// Whether this error represents a transport-level failure reaching the remote
    /// sequencer (rather than an HTTP 5xx/429 response returned by a reachable
    /// sequencer), warranting invalidation of the cached DS destination.
    pub(crate) fn is_destination_transport_failure(&self) -> bool {
        matches!(
            self,
            Self::Unavailable(reason) if reason.starts_with("relayGroupMutation POST failed:")
        )
    }

    /// A rejection keeps the sequencer's code; unavailability maps to the
    /// endpoint's declared retryable code; this DS failing is storage.
    pub(crate) fn into_failure(
        self,
        endpoint: crate::chat_protocol::error::ChatEndpoint,
    ) -> crate::handlers::chat::ChatFailure {
        use crate::handlers::chat::ChatFailure;
        match self {
            Self::Rejected(code) => ChatFailure::protocol(endpoint, code),
            Self::RateLimited { retry_after_secs } => ChatFailure::rate_limited(
                endpoint,
                std::num::NonZeroU64::new(retry_after_secs.max(1))
                    .unwrap_or(std::num::NonZeroU64::MIN),
            ),
            Self::Unavailable(error) => {
                tracing::error!(
                    endpoint = endpoint.nsid(),
                    %error,
                    "remote group relay source unavailable"
                );
                ChatFailure::unavailable(endpoint)
            }
            Self::Internal(error) => {
                tracing::error!(
                    endpoint = endpoint.nsid(),
                    %error,
                    "remote group relay failed locally"
                );
                ChatFailure::storage(endpoint)
            }
        }
    }
}

/// The protocol error name carried by a peer's JSON error body.
fn remote_protocol_code(body: &[u8]) -> Option<crate::chat_protocol::error::ChatProtocolErrorCode> {
    serde_json::from_slice::<Value>(body)
        .ok()?
        .get("error")?
        .as_str()?
        .parse()
        .ok()
}

/// Bound on a sequencer's `relayGroupMutation` answer: its echoed entry carries
/// at most the relayed request (`SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES`), and the
/// rest (one base64 Welcome of at most 1 MiB, coordinates, receipt) fits 2 MiB.
const RELAY_GROUP_MUTATION_RESPONSE_MAX_BYTES: usize =
    SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES + 2 * 1024 * 1024;
const GROUP_RELAY_TIMEOUT: Duration = Duration::from_secs(15);

async fn group_s2s_client(
    destination: &ValidatedRemoteDestination,
) -> Result<reqwest::Client, super::FederationError> {
    if destination.addrs.is_empty() || destination.url.host_str() != Some(destination.host.as_str())
    {
        return Err(super::FederationError::ConfigError {
            reason: "group relay destination is missing its validated host or addresses".to_owned(),
        });
    }
    super::resolver::get_or_build_pinned_client(
        &destination.host,
        &destination.addrs,
        Duration::from_secs(5),
        GROUP_RELAY_TIMEOUT,
    )
    .await
}

/// Outbound S2S client helper: relay a group mutation from the member's home `mls-ds` to `sequencer_ds`.
pub async fn relay_group_mutation_to_sequencer(
    destination: &ValidatedRemoteDestination,
    caller_home_did: &str,
    sequencer_did: &str,
    s2s_secret: &[u8],
    request: &RelayGroupMutationRequest,
) -> Result<RelayGroupMutationOutput, GroupRelayError> {
    let bytes = relay_group_mutation_bytes_to_sequencer(
        destination,
        caller_home_did,
        sequencer_did,
        s2s_secret,
        request,
    )
    .await?;
    serde_json::from_slice(&bytes).map_err(|error| GroupRelayError::Unavailable(error.to_string()))
}

async fn relay_group_mutation_bytes_to_sequencer(
    destination: &ValidatedRemoteDestination,
    caller_home_did: &str,
    sequencer_did: &str,
    s2s_secret: &[u8],
    request: &RelayGroupMutationRequest,
) -> Result<Vec<u8>, GroupRelayError> {
    let internal = |error: String| GroupRelayError::Internal(error);
    let unavailable = |error: String| GroupRelayError::Unavailable(error);
    let body_bytes = serde_json::to_vec(request).map_err(|e| internal(e.to_string()))?;
    let caller_norm = crate::identity::canonical_did(caller_home_did);
    let target_norm = crate::identity::canonical_did(sequencer_did);
    let url = format!(
        "{}/xrpc/blue.catbird.mlsDS.relayGroupMutation",
        destination.url.as_str().trim_end_matches('/')
    );
    let client = group_s2s_client(destination)
        .await
        .map_err(GroupRelayError::from_local)?;
    let req = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json");
    let req = attach_group_s2s_auth(
        req,
        caller_norm,
        target_norm,
        "blue.catbird.mlsDS.relayGroupMutation",
        s2s_secret,
        &body_bytes,
    )
    .map_err(GroupRelayError::from_local)?;
    let deadline = tokio::time::Instant::now() + GROUP_RELAY_TIMEOUT;
    let resp = crate::sim_hooks::send_reqwest(req.body(body_bytes))
        .await
        .map_err(|e| unavailable(format!("relayGroupMutation POST failed: {e}")))?;
    let status = resp.status();
    let retry_after_secs = GroupRelayError::parse_retry_after_header(resp.headers());
    let limit = if status.is_success() {
        RELAY_GROUP_MUTATION_RESPONSE_MAX_BYTES
    } else {
        ERROR_RESPONSE_MAX_BYTES
    };
    let resp_bytes = collect_bounded(resp, ResponseBodyBudget::new(limit, deadline))
        .await
        .map_err(|e| unavailable(e.to_string()))?;
    if !status.is_success() {
        return Err(GroupRelayError::from_response_with_retry_after(
            status.as_u16(),
            retry_after_secs,
            &resp_bytes,
        ));
    }
    Ok(resp_bytes.to_vec())
}

/// Relay a strict-home participant's transition to its sequencer.
///
/// This applies to a remote Group mirror and to an accepted C33 pair held only
/// in this home's transport inbox. `mailbox_commit` keeps only Group commits on
/// the `RemoteCommitSubmitter` path; C33 has no local mailbox to preflight.
/// The bytes are the sequencer's `submitTransition` output.
pub(crate) async fn relay_remote_group_submit_transition(
    pool: &DbPool,
    resolver: &super::DsResolver,
    actor_did: &str,
    actor_device_id: Uuid,
    mailbox_commit: bool,
    body: &[u8],
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let Some((signed_req, exact_bytes)) = exact_signed_request(body) else {
        return Ok(None);
    };
    let Some(conversation_id) = signed_conversation_id(&signed_req) else {
        return Ok(None);
    };
    let Some((sequencer, c33_transport)) =
        remote_sequence_target(pool, actor_did, actor_device_id, conversation_id).await?
    else {
        return Ok(None);
    };
    if mailbox_commit && !c33_transport {
        return Ok(None);
    }
    if configured_group_relay_hmac_secret().is_none()
        && super::canonical_relay::configured_s2s_signing_key_pem().is_err()
    {
        return Ok(None);
    }
    let delegation_token = serde_json::from_slice::<Value>(body)
        .ok()
        .as_ref()
        .and_then(|v| crate::chat_protocol::channel_auth::extract_delegation_token(Some(v)));
    let out = relay_remote_signed_operation(
        resolver,
        &sequencer,
        "blue.catbird.chat.submitTransition",
        actor_did,
        actor_device_id,
        conversation_id,
        signed_req.clone(),
        exact_bytes,
        delegation_token,
    )
    .await?;
    let out: RelayGroupMutationOutput = serde_json::from_slice(&out)
        .map_err(|error| GroupRelayError::Unavailable(error.to_string()))?;
    let output = json!({
        "coordinates": out.coordinates.unwrap_or_else(|| signed_req["body"]["next"].clone()),
        "entry": out.entry,
        "welcomes": out.welcomes.unwrap_or_else(|| json!([])),
    });
    serde_json::to_vec(&output)
        .map(Some)
        .map_err(|error| GroupRelayError::Internal(error.to_string()))
}

/// Relay an admitted lifecycle operation before the home opens a sequencing
/// transaction. The returned bytes are the sequencer's exact client response.
pub(crate) async fn replay_remote_lifecycle_operation(
    pool: &DbPool,
    endpoint: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    operation_id: Uuid,
    signed_request_bytes: &[u8],
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let request_digest: [u8; 32] = Sha256::digest(signed_request_bytes).into();
    let now =
        chrono::DateTime::from_timestamp_millis(crate::sim_hooks::current_utc().timestamp_millis())
            .ok_or_else(|| GroupRelayError::Internal("invalid replay instant".to_owned()))?;
    type RowTuple807 = (Vec<u8>, Vec<u8>, Vec<u8>, i16);
    let row: Option<RowTuple807> = sqlx::query_as(
        "SELECT signed_request_sha256,response_sha256,response_bytes,response_status \
         FROM chat.remote_lifecycle_operation_replays \
         WHERE actor_did=$1 AND actor_device_id=$2 AND endpoint_nsid=$3 \
           AND operation_id=$4 AND expires_at>$5",
    )
    .bind(crate::identity::canonical_did(actor_did))
    .bind(actor_device_id)
    .bind(endpoint)
    .bind(operation_id)
    .bind(now)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, %operation_id, "remote lifecycle replay lookup failed");
        GroupRelayError::Internal(error.to_string())
    })?;
    let Some((stored_request, stored_response, response, status)) = row else {
        return Ok(None);
    };
    if stored_request.as_slice() != request_digest
        || status != 200
        || stored_response.as_slice() != Sha256::digest(&response).as_slice()
    {
        return Err(GroupRelayError::Rejected(
            crate::chat_protocol::error::ChatProtocolErrorCode::IdempotencyConflict,
        ));
    }
    Ok(Some(response))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_remote_lifecycle_operation(
    pool: &DbPool,
    resolver: &super::DsResolver,
    endpoint: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    operation_id: Uuid,
    conversation_id: Uuid,
    signed_request_bytes: Vec<u8>,
    delegation_token: Option<String>,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let signed_request: Value = serde_json::from_slice(&signed_request_bytes)
        .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    let request_digest: [u8; 32] = Sha256::digest(&signed_request_bytes).into();
    let Some((sequencer, _)) =
        remote_sequence_target(pool, actor_did, actor_device_id, conversation_id).await?
    else {
        return Ok(None);
    };
    let response = relay_remote_signed_operation(
        resolver,
        &sequencer,
        endpoint,
        actor_did,
        actor_device_id,
        conversation_id,
        signed_request.clone(),
        signed_request_bytes,
        delegation_token,
    )
    .await?;
    retain_remote_lifecycle_result(
        pool,
        endpoint,
        actor_did,
        actor_device_id,
        operation_id,
        conversation_id,
        &sequencer,
        &signed_request,
        &request_digest,
        &response,
    )
    .await?;
    Ok(Some(response))
}

/// Relay a P2-5a sequencer migration `requestReset`/`activateReset` directly to
/// its explicit `newSequencerDid` target DS (bypassing the dead or superseded
/// previous sequencer). Verifies locally that the conversation exists on this DS
/// and `actor_did` is an active participant so this DS never acts as an open
/// SSRF relay.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_remote_lifecycle_operation_to_target(
    pool: &DbPool,
    resolver: &super::DsResolver,
    endpoint: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    operation_id: Uuid,
    conversation_id: Uuid,
    target_ds: &str,
    signed_request_bytes: Vec<u8>,
    delegation_token: Option<String>,
) -> Result<Option<Vec<u8>>, GroupRelayError> {
    let signed_request: Value = serde_json::from_slice(&signed_request_bytes)
        .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    let request_digest: [u8; 32] = Sha256::digest(&signed_request_bytes).into();

    let local_convo: Option<(String, String)> =
        sqlx::query_as("SELECT kind, lifecycle FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await
            .map_err(|error| GroupRelayError::Internal(error.to_string()))?;

    if let Some((_kind, lifecycle)) = local_convo {
        if lifecycle != "active" {
            return Err(GroupRelayError::Rejected(
                crate::chat_protocol::error::ChatProtocolErrorCode::StaleCoordinates,
            ));
        }
        let participant_status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM chat.participants \
              WHERE conversation_id = $1 AND user_did = $2 AND current_membership",
        )
        .bind(conversation_id)
        .bind(actor_did)
        .fetch_optional(pool)
        .await
        .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
        if participant_status.as_deref() != Some("active") {
            return Err(GroupRelayError::Rejected(
                crate::chat_protocol::error::ChatProtocolErrorCode::NotMember,
            ));
        }
    } else {
        let remote_member_active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.remote_group_memberships \
              WHERE conversation_id = $1 AND user_did = $2 AND status = 'active')",
        )
        .bind(conversation_id)
        .bind(actor_did)
        .fetch_one(pool)
        .await
        .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
        if !remote_member_active {
            let rows: Vec<TransportOpeningParty> = sqlx::query_as(
                "SELECT coordinator_did,sender_did,sender_device_id,recipient_did,recipient_device_id,status \
                   FROM chat.direct_request_transport_inbox WHERE conversation_id=$1 ORDER BY delivery_id",
            )
            .bind(conversation_id)
            .fetch_all(pool)
            .await
            .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
            if direct_sequence_target(&rows, actor_did, actor_device_id)?.is_none() {
                return Err(GroupRelayError::Rejected(
                    crate::chat_protocol::error::ChatProtocolErrorCode::ConversationNotFound,
                ));
            }
        }
    }

    let response = relay_remote_signed_operation(
        resolver,
        target_ds,
        endpoint,
        actor_did,
        actor_device_id,
        conversation_id,
        signed_request.clone(),
        signed_request_bytes,
        delegation_token,
    )
    .await?;
    retain_remote_lifecycle_result(
        pool,
        endpoint,
        actor_did,
        actor_device_id,
        operation_id,
        conversation_id,
        target_ds,
        &signed_request,
        &request_digest,
        &response,
    )
    .await?;
    Ok(Some(response))
}

#[allow(clippy::too_many_arguments)]
async fn retain_remote_lifecycle_result(
    pool: &DbPool,
    endpoint: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    operation_id: Uuid,
    conversation_id: Uuid,
    sequencer_did: &str,
    signed_request: &Value,
    request_digest: &[u8; 32],
    response: &[u8],
) -> Result<(), GroupRelayError> {
    let response_digest: [u8; 32] = Sha256::digest(response).into();
    let completed_at =
        chrono::DateTime::from_timestamp_millis(crate::sim_hooks::current_utc().timestamp_millis())
            .ok_or_else(|| GroupRelayError::Internal("invalid replay instant".to_owned()))?;
    let expires_at = completed_at + chrono::Duration::hours(24);
    let recovery_request_id = signed_request
        .pointer("/body/recoveryRequestId")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok());
    let recovery_expiry = if endpoint == "blue.catbird.chat.requestLeafRecovery" {
        let request_id = recovery_request_id
            .ok_or_else(|| GroupRelayError::Internal("invalid recovery request id".to_owned()))?;
        let output: Value = serde_json::from_slice(response)
            .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
        let output_request_id = output
            .pointer("/recovery/recoveryRequestId")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok());
        let output_conversation_id = output
            .pointer("/recovery/conversationId")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok());
        let expiry = output
            .pointer("/recovery/expiresAt")
            .and_then(Value::as_str)
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&chrono::Utc))
            .filter(|value| {
                value.timestamp_subsec_nanos() % 1_000_000 == 0 && *value > completed_at
            });
        if output_request_id != Some(request_id)
            || output_conversation_id != Some(conversation_id)
            || expiry.is_none()
        {
            return Err(GroupRelayError::Internal(
                "invalid recovery response binding".to_owned(),
            ));
        }
        expiry
    } else {
        None
    };

    let mut transaction = pool
        .begin()
        .await
        .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    match endpoint {
        "blue.catbird.chat.requestLeafRecovery" => {
            let request_id = recovery_request_id.expect("validated recovery request id");
            let binding_expiry = recovery_expiry.expect("validated recovery expiry");
            sqlx::query(
                "INSERT INTO chat.remote_lifecycle_recovery_bindings \
                    (recovery_request_id,conversation_id,sequencer_did,actor_did,actor_device_id, \
                     signed_request_sha256,response_sha256,response_bytes,bound_at,expires_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
                 ON CONFLICT(recovery_request_id) DO UPDATE SET \
                    conversation_id=EXCLUDED.conversation_id,sequencer_did=EXCLUDED.sequencer_did, \
                    actor_did=EXCLUDED.actor_did,actor_device_id=EXCLUDED.actor_device_id, \
                    signed_request_sha256=EXCLUDED.signed_request_sha256, \
                    response_sha256=EXCLUDED.response_sha256,response_bytes=EXCLUDED.response_bytes, \
                    bound_at=EXCLUDED.bound_at,expires_at=EXCLUDED.expires_at \
                 WHERE chat.remote_lifecycle_recovery_bindings.expires_at<=EXCLUDED.bound_at",
            )
            .bind(request_id)
            .bind(conversation_id)
            .bind(crate::identity::canonical_did(sequencer_did))
            .bind(crate::identity::canonical_did(actor_did))
            .bind(actor_device_id)
            .bind(request_digest.as_slice())
            .bind(response_digest.as_slice())
            .bind(response)
            .bind(completed_at)
            .bind(binding_expiry)
            .execute(&mut *transaction)
            .await
            .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
            let exact: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM chat.remote_lifecycle_recovery_bindings \
                  WHERE recovery_request_id=$1 AND conversation_id=$2 AND sequencer_did=$3 \
                    AND actor_did=$4 AND actor_device_id=$5 AND signed_request_sha256=$6 \
                    AND response_sha256=$7 AND response_bytes=$8 AND expires_at=$9)",
            )
            .bind(request_id)
            .bind(conversation_id)
            .bind(crate::identity::canonical_did(sequencer_did))
            .bind(crate::identity::canonical_did(actor_did))
            .bind(actor_device_id)
            .bind(request_digest.as_slice())
            .bind(response_digest.as_slice())
            .bind(response)
            .bind(binding_expiry)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
            if !exact {
                return Err(GroupRelayError::Rejected(
                    crate::chat_protocol::error::ChatProtocolErrorCode::IdempotencyConflict,
                ));
            }
        }
        "blue.catbird.chat.cancelLeafRecovery" => {
            if let Some(request_id) = recovery_request_id {
                sqlx::query(
                    "DELETE FROM chat.remote_lifecycle_recovery_bindings \
                     WHERE recovery_request_id=$1 AND actor_did=$2 AND actor_device_id=$3",
                )
                .bind(request_id)
                .bind(crate::identity::canonical_did(actor_did))
                .bind(actor_device_id)
                .execute(&mut *transaction)
                .await
                .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
            }
        }
        "blue.catbird.chat.submitTransition" => {
            if let Some(request_id) = recovery_request_id {
                sqlx::query(
                    "DELETE FROM chat.remote_lifecycle_recovery_bindings \
                     WHERE recovery_request_id=$1",
                )
                .bind(request_id)
                .execute(&mut *transaction)
                .await
                .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
            }
        }
        "blue.catbird.chat.closeConversation" => {
            sqlx::query(
                "DELETE FROM chat.remote_lifecycle_recovery_bindings WHERE conversation_id=$1",
            )
            .bind(conversation_id)
            .execute(&mut *transaction)
            .await
            .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
        }
        _ => {}
    }
    sqlx::query(
        "INSERT INTO chat.remote_lifecycle_operation_replays \
            (endpoint_nsid,actor_did,actor_device_id,operation_id,conversation_id,sequencer_did, \
             signed_request_sha256,response_status,response_sha256,response_bytes,completed_at,expires_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,200,$8,$9,$10,$11) \
         ON CONFLICT(actor_did,actor_device_id,endpoint_nsid,operation_id) DO UPDATE SET \
            conversation_id=EXCLUDED.conversation_id,sequencer_did=EXCLUDED.sequencer_did, \
            signed_request_sha256=EXCLUDED.signed_request_sha256,response_status=EXCLUDED.response_status, \
            response_sha256=EXCLUDED.response_sha256,response_bytes=EXCLUDED.response_bytes, \
            completed_at=EXCLUDED.completed_at,expires_at=EXCLUDED.expires_at \
         WHERE chat.remote_lifecycle_operation_replays.expires_at<=EXCLUDED.completed_at",
    )
    .bind(endpoint)
    .bind(crate::identity::canonical_did(actor_did))
    .bind(actor_device_id)
    .bind(operation_id)
    .bind(conversation_id)
    .bind(crate::identity::canonical_did(sequencer_did))
    .bind(request_digest.as_slice())
    .bind(response_digest.as_slice())
    .bind(response)
    .bind(completed_at)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await
    .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    let exact: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.remote_lifecycle_operation_replays \
          WHERE actor_did=$1 AND actor_device_id=$2 AND endpoint_nsid=$3 AND operation_id=$4 \
            AND conversation_id=$5 AND sequencer_did=$6 AND signed_request_sha256=$7 \
            AND response_status=200 AND response_sha256=$8 AND response_bytes=$9)",
    )
    .bind(crate::identity::canonical_did(actor_did))
    .bind(actor_device_id)
    .bind(endpoint)
    .bind(operation_id)
    .bind(conversation_id)
    .bind(crate::identity::canonical_did(sequencer_did))
    .bind(request_digest.as_slice())
    .bind(response_digest.as_slice())
    .bind(response)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    if !exact {
        return Err(GroupRelayError::Rejected(
            crate::chat_protocol::error::ChatProtocolErrorCode::IdempotencyConflict,
        ));
    }
    transaction
        .commit()
        .await
        .map_err(|error| GroupRelayError::Internal(error.to_string()))
}

#[allow(clippy::too_many_arguments)]
async fn relay_remote_signed_operation(
    resolver: &super::DsResolver,
    sequencer: &str,
    endpoint: &str,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
    signed_request: Value,
    signed_request_bytes: Vec<u8>,
    delegation_token: Option<String>,
) -> Result<Vec<u8>, GroupRelayError> {
    super::peer_policy::ensure_federation_open().map_err(GroupRelayError::from_local)?;
    let secret = configured_group_relay_hmac_secret();
    if signed_request
        .pointer("/body/actorDid")
        .and_then(Value::as_str)
        != Some(actor_did)
    {
        return Err(GroupRelayError::Rejected(
            crate::chat_protocol::error::ChatProtocolErrorCode::NotAuthorized,
        ));
    }
    let destination = resolver
        .resolve_ds_destination_uncached(sequencer)
        .await
        .map_err(GroupRelayError::from_local)?;
    let request = RelayGroupMutationRequest {
        conversation_id,
        endpoint: endpoint.to_owned(),
        actor_did: actor_did.to_owned(),
        actor_device_id,
        signed_request,
        signed_request_bytes: Some(STANDARD.encode(signed_request_bytes)),
        delegation_token,
    };
    let secret = secret.as_deref().map(str::as_bytes).unwrap_or(&[]);
    let caller_did = if resolver.self_did().is_empty() {
        crate::identity::service_did()
    } else {
        resolver.self_did().to_owned()
    };
    relay_group_mutation_bytes_to_sequencer(&destination, &caller_did, sequencer, secret, &request)
        .await
}

async fn remote_sequence_target(
    pool: &DbPool,
    actor_did: &str,
    actor_device_id: Uuid,
    conversation_id: Uuid,
) -> Result<Option<(String, bool)>, GroupRelayError> {
    let local_conversation: Option<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT kind,is_remote,sequencer_ds FROM chat.conversations WHERE conversation_id=$1",
    )
    .bind(conversation_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    if let Some((kind, true, Some(sequencer))) = local_conversation {
        if matches!(kind.as_str(), "group" | "channel") {
            return Ok(Some((sequencer, false)));
        }
    }
    let rows: Vec<TransportOpeningParty> = sqlx::query_as(
        "SELECT coordinator_did,sender_did,sender_device_id,recipient_did,recipient_device_id,status \
           FROM chat.direct_request_transport_inbox WHERE conversation_id=$1 ORDER BY delivery_id",
    )
    .bind(conversation_id)
    .fetch_all(pool)
    .await
    .map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    direct_sequence_target(&rows, actor_did, actor_device_id)
}

type TransportOpeningParty = (String, String, Uuid, String, Uuid, String);

fn direct_sequence_target(
    rows: &[TransportOpeningParty],
    actor_did: &str,
    actor_device_id: Uuid,
) -> Result<Option<(String, bool)>, GroupRelayError> {
    let Some((coordinator, sender, sender_device, recipient, _, _)) = rows.first() else {
        return Ok(None);
    };
    let consistent_pair = !rows.iter().any(|(candidate, s, sd, r, _, status)| {
        !crate::identity::dids_equivalent(candidate, coordinator)
            || s != sender
            || sd != sender_device
            || r != recipient
            || status != "accepted"
    });
    let actor_is_sender =
        crate::identity::dids_equivalent(actor_did, sender) && actor_device_id == *sender_device;
    let actor_is_recipient = crate::identity::dids_equivalent(actor_did, recipient)
        && rows
            .iter()
            .any(|(_, _, _, _, recipient_device, _)| actor_device_id == *recipient_device);
    if !consistent_pair || !(actor_is_sender || actor_is_recipient) {
        return Err(GroupRelayError::Rejected(
            crate::chat_protocol::error::ChatProtocolErrorCode::NotAuthorized,
        ));
    }
    Ok(Some((coordinator.clone(), true)))
}

fn exact_signed_request(body: &[u8]) -> Option<(Value, Vec<u8>)> {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        #[serde(rename = "signedRequest", borrow)]
        signed_request: &'a serde_json::value::RawValue,
    }
    if let Ok(envelope) = serde_json::from_slice::<Envelope<'_>>(body) {
        let bytes = envelope.signed_request.get().as_bytes().to_vec();
        return serde_json::from_slice(&bytes)
            .ok()
            .map(|value| (value, bytes));
    }
    serde_json::from_slice(body)
        .ok()
        .map(|value| (value, body.to_vec()))
}

/// The conversation a signed transition targets, from its canonical body.
fn signed_conversation_id(signed_req: &Value) -> Option<Uuid> {
    let uuid_bytes = |encoded: &str| {
        STANDARD
            .decode(encoded)
            .ok()
            .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
            .map(Uuid::from_bytes)
    };
    let parse = |value: &Value| match value.as_str() {
        Some(text) => Uuid::parse_str(text).ok().or_else(|| uuid_bytes(text)),
        None => value
            .pointer("/$bytes")
            .and_then(Value::as_str)
            .and_then(uuid_bytes),
    };
    signed_req
        .pointer("/body/prior/conversationId")
        .and_then(parse)
        .or_else(|| signed_req.pointer("/body/conversationId").and_then(parse))
        .or_else(|| {
            signed_req
                .pointer("/body/aad/conversationId")
                .and_then(parse)
        })
}

/// Outbound S2S client helper: fan out a sequenced group entry from the
/// sequencing `mls-ds` to a remote home `mls-ds`. A closed gate
/// (`FederationDisabled`) or a send that did not complete (`RequestFailed`) is
/// retryable; a non-2xx answer keeps its status and its declared `error` and
/// `reasonCode` identifiers (`RemoteError`); this DS failing to build the
/// request is `InvalidResponse`.
pub async fn deliver_group_entry_to_remote_home(
    destination: &ValidatedRemoteDestination,
    sequencer_did: &str,
    remote_home_did: &str,
    s2s_secret: &[u8],
    request: &DeliverGroupEntryRequest,
) -> Result<(), super::outbound::OutboundError> {
    use super::outbound::OutboundError;
    const METHOD: &str = "blue.catbird.mlsDS.deliverGroupEntry";
    let local = |reason: String| OutboundError::InvalidResponse { reason };
    let body_bytes = serde_json::to_vec(request).map_err(|e| local(e.to_string()))?;
    let caller_norm = crate::identity::canonical_did(sequencer_did);
    let target_norm = crate::identity::canonical_did(remote_home_did);
    let url = format!(
        "{}/xrpc/{METHOD}",
        destination.url.as_str().trim_end_matches('/')
    );
    let client = group_s2s_client(destination)
        .await
        .map_err(|err| local(err.to_string()))?;
    let req = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json");
    let req = attach_group_s2s_auth(
        req,
        caller_norm,
        target_norm,
        METHOD,
        s2s_secret,
        &body_bytes,
    )
    .map_err(|error| match error {
        super::errors::FederationError::FederationDisabled { reason } => {
            OutboundError::FederationDisabled { reason }
        }
        error => local(error.to_string()),
    })?;
    let deadline = tokio::time::Instant::now() + GROUP_RELAY_TIMEOUT;
    let resp = crate::sim_hooks::send_reqwest(req.body(body_bytes))
        .await
        .map_err(|reason| OutboundError::RequestFailed {
            endpoint: url.clone(),
            reason,
        })?;
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let (body, reason_code, error_name) =
        super::outbound::parse_error_response(resp, deadline).await;
    Err(OutboundError::RemoteError {
        status: status.as_u16(),
        error_name,
        reason_code,
        body,
        endpoint: url,
        method: METHOD.to_owned(),
    })
}

fn attach_group_s2s_auth(
    request: reqwest::RequestBuilder,
    caller_did: &str,
    target_did: &str,
    method: &str,
    s2s_secret: &[u8],
    body_bytes: &[u8],
) -> Result<reqwest::RequestBuilder, super::errors::FederationError> {
    // Every inline group S2S send (relayGroupMutation, deliverGroupEntry) is
    // built here; a closed federation gate stops it before the network.
    super::peer_policy::ensure_federation_open()?;
    #[cfg(any(test, feature = "test-support"))]
    if !s2s_secret.is_empty() {
        let mac = compute_s2s_mac(s2s_secret, caller_did, target_did, method, body_bytes);
        return Ok(request
            .header(S2S_CALLER_DID_HEADER, caller_did)
            .header(S2S_TARGET_DID_HEADER, target_did)
            .header(S2S_MAC_HEADER, mac));
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = (s2s_secret, body_bytes);
    let signing_key_pem = super::canonical_relay::configured_s2s_signing_key_pem()?;
    let client = super::service_auth::ServiceAuthClient::from_es256_pem(
        caller_did.to_string(),
        signing_key_pem.as_bytes(),
        Some("#atproto".to_string()),
    )?;
    let token = client.mint_token(target_did, method)?;
    Ok(request.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}")))
}

async fn handle_relay_group_mutation(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller_ds = match verify_s2s_caller(
        &state,
        &headers,
        "blue.catbird.mlsDS.relayGroupMutation",
        &body,
    )
    .await
    {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    let req: RelayGroupMutationRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    if matches!(
        req.endpoint.as_str(),
        "blue.catbird.chat.acceptConversation"
            | "blue.catbird.chat.acknowledgeWelcome"
            | "blue.catbird.chat.rejectWelcome"
    ) {
        return crate::chat_protocol::box_fut(|| {
            membership::relay_membership(&state, &caller_ds, &req)
        })
        .await;
    }
    let lifecycle = matches!(
        req.endpoint.as_str(),
        "blue.catbird.chat.requestLeave"
            | "blue.catbird.chat.cancelLeave"
            | "blue.catbird.chat.closeConversation"
            | "blue.catbird.chat.requestReset"
            | "blue.catbird.chat.activateReset"
            | "blue.catbird.chat.requestLeafRecovery"
            | "blue.catbird.chat.cancelLeafRecovery"
    ) || (req.endpoint == "blue.catbird.chat.submitTransition"
        && matches!(
            req.signed_request
                .pointer("/body/$type")
                .and_then(Value::as_str),
            Some(
                "blue.catbird.chat.defs#leafRecoveryFulfillmentBody"
                    | "blue.catbird.chat.defs#batchMembershipFulfillmentBody"
                    | "blue.catbird.chat.defs#setWorkspaceBindingBody"
            )
        ));
    if lifecycle {
        return crate::chat_protocol::box_fut(|| {
            sequence_relayed_lifecycle(&state, &caller_ds, &req)
        })
        .await;
    }
    let result = match req.endpoint.as_str() {
        "blue.catbird.chat.sendMessage" => {
            crate::chat_protocol::box_fut(|| {
                sequence_relayed_group_application_send(&state, &caller_ds, &req)
            })
            .await
        }
        "blue.catbird.chat.submitTransition" => {
            crate::chat_protocol::box_fut(|| {
                sequence_relayed_group_submit_transition(&state, &caller_ds, &req)
            })
            .await
        }
        _ => Err(s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            format!("unsupported relayed group endpoint: {}", req.endpoint),
        )),
    };
    match result {
        Ok(output) => (StatusCode::OK, Json(output)).into_response(),
        Err(response) => response,
    }
}

async fn sequence_relayed_lifecycle(
    state: &GroupRelayState,
    caller_ds: &str,
    request: &RelayGroupMutationRequest,
) -> Response {
    let Some(runtime) = state.chat_runtime.as_deref() else {
        return s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "sequencer lifecycle runtime is unavailable",
        );
    };
    let endpoint = match request.endpoint.as_str() {
        "blue.catbird.chat.requestLeave" => crate::chat_protocol::error::ChatEndpoint::RequestLeave,
        "blue.catbird.chat.cancelLeave" => crate::chat_protocol::error::ChatEndpoint::CancelLeave,
        "blue.catbird.chat.closeConversation" => {
            crate::chat_protocol::error::ChatEndpoint::CloseConversation
        }
        "blue.catbird.chat.requestReset" => crate::chat_protocol::error::ChatEndpoint::RequestReset,
        "blue.catbird.chat.activateReset" => {
            crate::chat_protocol::error::ChatEndpoint::ActivateReset
        }
        "blue.catbird.chat.requestLeafRecovery" => {
            crate::chat_protocol::error::ChatEndpoint::RequestLeafRecovery
        }
        "blue.catbird.chat.cancelLeafRecovery" => {
            crate::chat_protocol::error::ChatEndpoint::CancelLeafRecovery
        }
        "blue.catbird.chat.submitTransition" => {
            crate::chat_protocol::error::ChatEndpoint::SubmitTransition
        }
        _ => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "unsupported relayed lifecycle endpoint",
            )
        }
    };
    let Some(encoded) = request.signed_request_bytes.as_deref() else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "relayed lifecycle request lacks exact signed bytes",
        );
    };
    let signed_bytes = match STANDARD.decode(encoded) {
        Ok(bytes) => bytes,
        Err(error) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("invalid signed request bytes: {error}"),
            )
        }
    };
    let _signed_value: Value = match serde_json::from_slice(&signed_bytes) {
        Ok(value) if value == request.signed_request => value,
        Ok(_) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "signed request value does not match its exact bytes",
            )
        }
        Err(error) => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("invalid signed request: {error}"),
            )
        }
    };
    let canonical =
        match crate::chat_protocol::transcript::decode_canonical_signed_mutation(&signed_bytes) {
            Ok(canonical) => canonical,
            Err(error) => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    format!("invalid signed request: {error}"),
                )
            }
        };
    if canonical.actor_did().as_str() != request.actor_did
        || canonical.actor_device_id().as_bytes() != request.actor_device_id.as_bytes()
    {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "relayed lifecycle actor binding mismatch",
        );
    }
    let signed_conversation = if canonical.kind()
        == crate::chat_protocol::transcript::SignedMutationKind::LeafRecoveryCancellation
    {
        let recovery_request = match canonical.recovery_request_id() {
            Ok(id) => Uuid::from_bytes(*id.as_bytes()),
            Err(_) => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "recovery cancellation has no request id",
                )
            }
        };
        match sqlx::query_scalar::<_, Uuid>(
            "SELECT conversation_id FROM chat.leaf_recovery_requests WHERE recovery_request_id=$1",
        )
        .bind(recovery_request)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(conversation_id)) => conversation_id,
            Ok(None) => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "LeafRecoveryNotFound",
                    "recovery request is unknown",
                )
            }
            Err(error) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            }
        }
    } else {
        match canonical.conversation_id() {
            Ok(id) => Uuid::from_bytes(*id.as_bytes()),
            Err(_) => {
                return s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "signed lifecycle request has no conversation id",
                )
            }
        }
    };
    if signed_conversation != request.conversation_id {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "relayed conversation id does not match the signed request",
        );
    }
    let recovery_authority =
        (endpoint == crate::chat_protocol::error::ChatEndpoint::RequestLeafRecovery).then(|| {
            (
                canonical.key_id().as_str().to_owned(),
                canonical.auth_generation(),
                *canonical.request_digest(),
            )
        });
    let principal = crate::auth::VerifiedServicePrincipal::for_federated_s2s(
        &request.actor_did,
        &request.endpoint,
    );
    let method = match crate::chat_protocol::validation::CanonicalHttpMethod::parse("POST") {
        Ok(method) => method,
        Err(error) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                error.to_string(),
            )
        }
    };
    let trusted_instant = match crate::chat_protocol::validation::TrustedRequestInstant::capture() {
        Ok(instant) => instant,
        Err(error) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalError",
                error.to_string(),
            )
        }
    };
    let is_local_migration = matches!(
        endpoint,
        crate::chat_protocol::error::ChatEndpoint::RequestReset
            | crate::chat_protocol::error::ChatEndpoint::ActivateReset
    ) && canonical
        .reset_new_sequencer_did()
        .is_some_and(|target| crate::identity::dids_equivalent(target.as_str(), &state.self_did));
    if is_local_migration {
        let device_staged: bool = match sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.devices WHERE user_did=$1 AND device_id=$2)",
        )
        .bind(&request.actor_did)
        .bind(request.actor_device_id)
        .fetch_one(&state.pool)
        .await
        {
            Ok(staged) => staged,
            Err(error) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            }
        };
        if !device_staged {
            let routes = std::collections::BTreeMap::from([(
                request.actor_did.clone(),
                Some(caller_ds.to_owned()),
            )]);
            if let Err(error) =
                membership::stage_remote_group_participants(&state.pool, &routes).await
            {
                return membership::RelayFailure::federation(error).into_response();
            }
        }
    }
    if endpoint == crate::chat_protocol::error::ChatEndpoint::RequestLeafRecovery
        && canonical.kind()
            == crate::chat_protocol::transcript::SignedMutationKind::LeafRecoveryRequest
    {
        if let Err(error) = membership::prepare_first_group_recovery_device(
            state,
            caller_ds,
            request,
            &canonical,
            &trusted_instant,
        )
        .await
        {
            return error.into_response();
        }
    }
    let pre_replay = match crate::chat_protocol::dpop::standard_service_auth_evidence(
        principal,
        &request.actor_device_id.to_string(),
        method,
        trusted_instant,
        None,
    ) {
        Ok(evidence) => evidence,
        Err(error) => return s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string()),
    };
    let admission = match crate::chat_protocol::repository::auth::authorize_signed_operation_only(
        &state.pool,
        pre_replay,
        canonical,
    )
    .await
    {
        Ok(admission) => admission,
        Err(error) => return crate::handlers::chat::federated_admission_failure(endpoint, error),
    };
    let completed = match crate::chat_protocol::repository::auth::preflight_completed_response(
        &state.pool,
        &admission,
    )
    .await
    {
        Ok(completed) => completed,
        Err(error) => return crate::handlers::chat::federated_admission_failure(endpoint, error),
    };
    if let Some(completed) = completed {
        let recorded_home = match sqlx::query_scalar::<_, Option<String>>(
            "SELECT ds_did FROM chat.participants \
              WHERE conversation_id=$1 AND user_did=$2 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(request.conversation_id)
        .bind(&request.actor_did)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(Some(home)) => home,
            Ok(None) => None,
            Err(error) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            }
        };
        let caller_authorized = recorded_home
            .as_deref()
            .is_some_and(|home| crate::identity::dids_equivalent(home, caller_ds));
        let caller_authorized = if caller_authorized {
            true
        } else if !crate::identity::dids_equivalent(caller_ds, &state.self_did) {
            match super::canonical_relay::pinned_direct_home_ds(
                &state.pool,
                request.conversation_id,
                None,
                &request.actor_did,
            )
            .await
            {
                Ok(Some(pinned_home)) => crate::identity::dids_equivalent(&pinned_home, caller_ds),
                Ok(None) => {
                    let resolver = super::resolver::DsResolver::new(
                        state.pool.clone(),
                        super::resolver::build_resolver_http_client(),
                        state.self_did.clone(),
                        crate::identity::self_endpoint(),
                        None,
                        300,
                    );
                    match resolver.resolve_authoritative_ds(&request.actor_did).await {
                        Ok(home) => crate::identity::dids_equivalent(&home.did, caller_ds),
                        Err(error) if error.is_retryable() => {
                            return s2s_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "ServiceUnavailable",
                                error.to_string(),
                            )
                        }
                        Err(error) => {
                            return s2s_err(
                                StatusCode::FORBIDDEN,
                                "NotAuthorized",
                                error.to_string(),
                            )
                        }
                    }
                }
                Err(error) => {
                    return s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        error.to_string(),
                    )
                }
            }
        } else {
            false
        };
        if !caller_authorized {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the actor's authoritative home",
            );
        }
        return crate::handlers::chat::federated_completed_response(
            endpoint,
            completed.status,
            completed.response_bytes,
        );
    }
    let conversation: Option<(String, bool, Option<String>)> = match sqlx::query_as(
        "SELECT kind,is_remote,sequencer_ds FROM chat.conversations WHERE conversation_id=$1",
    )
    .bind(request.conversation_id)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(error) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                error.to_string(),
            )
        }
    };
    let Some((kind, is_remote, sequencer)) = conversation else {
        return s2s_err(
            StatusCode::NOT_FOUND,
            "ConversationNotFound",
            "conversation is not sequenced here",
        );
    };
    if is_local_migration {
        let (transport_inbox, quarantined): (bool, bool) = match sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM chat.direct_request_transport_inbox WHERE conversation_id=$1), \
                    EXISTS(SELECT 1 FROM federation_sync_state WHERE convo_id=$2 AND status='quarantined')",
        )
        .bind(request.conversation_id)
        .bind(request.conversation_id.to_string())
        .fetch_one(&state.pool)
        .await
        {
            Ok(row) => row,
            Err(error) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            }
        };
        if quarantined {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "StaleCoordinates",
                "conversation mirror is quarantined",
            );
        }
        if transport_inbox {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "ProtocolUpgradeRequired",
                "conversation exists only in transport inbox",
            );
        }
        if !is_remote
            || sequencer
                .as_deref()
                .is_none_or(|did| crate::identity::dids_equivalent(did, &state.self_did))
        {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "migration target is already the local sequencer",
            );
        }
    } else {
        if is_remote {
            return s2s_err(
                StatusCode::NOT_FOUND,
                "ConversationNotFound",
                "conversation is not sequenced here",
            );
        }
        if sequencer
            .as_deref()
            .is_some_and(|did| !crate::identity::dids_equivalent(did, &state.self_did))
        {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "conversation names another sequencer",
            );
        }
    }
    let participant: Option<(Option<String>,)> = match sqlx::query_as(
        "SELECT ds_did FROM chat.participants \
          WHERE conversation_id=$1 AND user_did=$2 AND current_membership",
    )
    .bind(request.conversation_id)
    .bind(&request.actor_did)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(error) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                error.to_string(),
            )
        }
    };
    let Some((participant_home,)) = participant else {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "actor is not a current participant",
        );
    };
    let c33_home = if matches!(kind.as_str(), "group" | "channel") {
        if !participant_home
            .as_deref()
            .is_some_and(|home| crate::identity::dids_equivalent(home, caller_ds))
        {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the member's recorded home",
            );
        }
        None
    } else if kind == "direct" && is_local_migration {
        let caller_matches_recorded = participant_home
            .as_deref()
            .is_some_and(|home| crate::identity::dids_equivalent(home, caller_ds));
        if !caller_matches_recorded {
            let pinned_or_resolved = match super::canonical_relay::pinned_direct_home_ds(
                &state.pool,
                request.conversation_id,
                None,
                &request.actor_did,
            )
            .await
            {
                Ok(Some(home)) => home,
                Ok(None) => {
                    let resolver = super::resolver::DsResolver::new(
                        state.pool.clone(),
                        super::resolver::build_resolver_http_client(),
                        state.self_did.clone(),
                        crate::identity::self_endpoint(),
                        None,
                        300,
                    );
                    match resolver.resolve_authoritative_ds(&request.actor_did).await {
                        Ok(home) => home.did,
                        Err(error) if error.is_retryable() => {
                            return s2s_err(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "ServiceUnavailable",
                                error.to_string(),
                            )
                        }
                        Err(error) => {
                            return s2s_err(
                                StatusCode::FORBIDDEN,
                                "NotAuthorized",
                                error.to_string(),
                            )
                        }
                    }
                }
                Err(error) => {
                    return s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        error.to_string(),
                    )
                }
            };
            if !crate::identity::dids_equivalent(&pinned_or_resolved, caller_ds) {
                return s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "caller is not the participant's authoritative home",
                );
            }
        }
        None
    } else if kind == "direct" {
        if crate::identity::dids_equivalent(caller_ds, &state.self_did) {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "the coordinator is not a transport-only home",
            );
        }
        let peer = match C33PeerHomes::transition_peer(
            &state.pool,
            request.conversation_id,
            &request.actor_did,
        )
        .await
        {
            Ok(Some(peer)) => peer,
            Ok(None) => {
                return s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "direct conversation is not an active C33 pair",
                )
            }
            Err(error) if error.is_retryable() => {
                return s2s_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ServiceUnavailable",
                    error.to_string(),
                )
            }
            Err(error) => {
                return s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string())
            }
        };
        if peer
            .home
            .as_deref()
            .is_some_and(|home| !crate::identity::dids_equivalent(home, &state.self_did))
        {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "direct conversation is not an accepted C33 pair",
            );
        }
        let actor_home_did = match super::canonical_relay::pinned_direct_home_ds(
            &state.pool,
            request.conversation_id,
            None,
            &request.actor_did,
        )
        .await
        {
            Ok(Some(pinned_home)) => pinned_home,
            Ok(None) => {
                let resolver = super::resolver::DsResolver::new(
                    state.pool.clone(),
                    super::resolver::build_resolver_http_client(),
                    state.self_did.clone(),
                    crate::identity::self_endpoint(),
                    None,
                    300,
                );
                match resolver.resolve_authoritative_ds(&request.actor_did).await {
                    Ok(home) => home.did,
                    Err(error) if error.is_retryable() => {
                        return s2s_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "ServiceUnavailable",
                            error.to_string(),
                        )
                    }
                    Err(error) => {
                        return s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string())
                    }
                }
            }
            Err(error) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            }
        };
        if !crate::identity::dids_equivalent(&actor_home_did, caller_ds) {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the actor's authoritative home",
            );
        }
        (!peer.deleted).then(|| caller_ds.to_owned())
    } else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "unsupported conversation kind",
        );
    };
    let mut channel_join_preauthorized = false;
    if endpoint == crate::chat_protocol::error::ChatEndpoint::RequestLeafRecovery
        && kind == "channel"
    {
        if let Err(failure) = crate::handlers::chat::authorize_relayed_channel_join(
            &state.pool,
            runtime,
            endpoint,
            request.conversation_id,
            &request.actor_did,
            request.actor_device_id,
            request.delegation_token.clone(),
        )
        .await
        {
            return failure.into_response();
        }
        channel_join_preauthorized = true;
    }
    if let Some((key_id, generation, digest)) = recovery_authority {
        let recovery_home_did = match super::canonical_relay::pinned_direct_home_ds(
            &state.pool,
            request.conversation_id,
            None,
            &request.actor_did,
        )
        .await
        {
            Ok(Some(pinned_home)) => pinned_home,
            Ok(None) => {
                let resolved = if let Some(resolver) = runtime.resolver() {
                    resolver.resolve_authoritative_ds(&request.actor_did).await
                } else {
                    let resolver = super::resolver::DsResolver::new(
                        state.pool.clone(),
                        super::resolver::build_resolver_http_client(),
                        state.self_did.clone(),
                        crate::identity::self_endpoint(),
                        None,
                        300,
                    );
                    resolver.resolve_authoritative_ds(&request.actor_did).await
                };
                match resolved {
                    Ok(home) => home.did,
                    Err(error) => {
                        return membership::RelayFailure::federation(error).into_response()
                    }
                }
            }
            Err(error) => return membership::RelayFailure::federation(error).into_response(),
        };
        if !crate::identity::dids_equivalent(&recovery_home_did, caller_ds) {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the recovery device's authoritative home",
            );
        }
        if let Err(error) = membership::stage_home_package(
            state,
            caller_ds,
            request,
            &key_id,
            generation,
            Some(&digest),
        )
        .await
        {
            return error.into_response();
        }
    }
    let mut body = b"{\"signedRequest\":".to_vec();
    body.extend_from_slice(&signed_bytes);
    if let Some(ref jwt) = request.delegation_token {
        let jwt_json = match serde_json::to_vec(jwt) {
            Ok(bytes) => bytes,
            Err(error) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            }
        };
        body.extend_from_slice(b",\"delegationToken\":{\"jwt\":");
        body.extend_from_slice(&jwt_json);
        body.push(b'}');
    }
    body.push(b'}');
    crate::handlers::chat::execute_federated_lifecycle(
        &state.pool,
        runtime,
        endpoint,
        admission,
        &body,
        c33_home.as_deref(),
        channel_join_preauthorized,
    )
    .await
}

#[allow(clippy::result_large_err)]
async fn sequence_relayed_group_submit_transition(
    state: &GroupRelayState,
    caller_ds: &str,
    req: &RelayGroupMutationRequest,
) -> Result<RelayGroupMutationOutput, Response> {
    let body_actor = req
        .signed_request
        .pointer("/body/actorDid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let body_device = req
        .signed_request
        .pointer("/body/actorDeviceId")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    if body_actor != req.actor_did {
        return Err(s2s_err(
            StatusCode::UNAUTHORIZED,
            "NotAuthorized",
            "actor DID mismatch",
        ));
    }
    if body_device != Some(req.actor_device_id) {
        return Err(s2s_err(
            StatusCode::UNAUTHORIZED,
            "NotAuthorized",
            "actor device mismatch",
        ));
    }
    let conversation: Option<(String, bool)> =
        sqlx::query_as("SELECT kind,is_remote FROM chat.conversations WHERE conversation_id=$1")
            .bind(req.conversation_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|error| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    error.to_string(),
                )
            })?;
    let is_local_channel = matches!(&conversation, Some((kind, false)) if kind == "channel");
    let c33_control_home = match conversation {
        Some((kind, false)) if kind == "direct" => {
            if crate::identity::dids_equivalent(caller_ds, &state.self_did) {
                return Err(s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "the coordinator is not a transport-only home",
                ));
            }
            let peer = C33PeerHomes::transition_peer(&state.pool, req.conversation_id, body_actor)
                .await
                .map_err(|error| {
                    s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        error.to_string(),
                    )
                })?;
            if peer
                .as_ref()
                .and_then(|peer| peer.home.as_deref())
                .is_some_and(|home| !crate::identity::dids_equivalent(home, &state.self_did))
            {
                return Err(s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "direct conversation is not an accepted C33 pair",
                ));
            }
            let actor_home_did = match super::canonical_relay::pinned_direct_home_ds(
                &state.pool,
                req.conversation_id,
                None,
                body_actor,
            )
            .await
            {
                Ok(Some(pinned_home)) => pinned_home,
                Ok(None) => {
                    let resolver = super::resolver::DsResolver::new(
                        state.pool.clone(),
                        super::resolver::build_resolver_http_client(),
                        state.self_did.clone(),
                        crate::identity::self_endpoint(),
                        None,
                        300,
                    );
                    resolver
                        .resolve_authoritative_ds(body_actor)
                        .await
                        .map_err(|error| {
                            if error.is_retryable() {
                                s2s_err(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "ServiceUnavailable",
                                    error.to_string(),
                                )
                            } else {
                                s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string())
                            }
                        })?
                        .did
                }
                Err(error) => {
                    return Err(s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        error.to_string(),
                    ))
                }
            };
            if !crate::identity::dids_equivalent(&actor_home_did, caller_ds) {
                return Err(s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "caller is not the transition actor's authoritative home",
                ));
            }
            if state.i13_receipt_signer().is_none() {
                return Err(s2s_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "SignerUnavailable",
                    "C33 control relay requires the coordinator's I13 signer",
                ));
            }
            (!peer.as_ref().is_some_and(|peer| peer.deleted)).then_some(caller_ds)
        }
        Some((kind, false)) if matches!(kind.as_str(), "group" | "channel") => None,
        Some((kind, _)) if kind == "direct" => {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "direct conversation is not an accepted C33 pair",
            ));
        }
        _ => None,
    };
    let signed_bytes = serde_json::to_vec(&req.signed_request)
        .map_err(|e| s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()))?;
    let canonical = crate::chat_protocol::transcript::decode_canonical_signed_mutation(
        &signed_bytes,
    )
    .map_err(|e| {
        s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            format!("invalid signedRequest: {e}"),
        )
    })?;
    let add_principals = canonical.policy_addition_dids().unwrap_or_default();
    let has_existing_claim: bool = match canonical.operation_id() {
        Ok(op_id) => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.operation_claims WHERE operation_id = $1)",
        )
        .bind(Uuid::from_bytes(*op_id.as_bytes()))
        .fetch_one(&state.pool)
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?,
        Err(_) => false,
    };
    if !has_existing_claim && is_local_channel {
        let key_id = canonical.key_id().as_str();
        let active_caller: Option<(Option<String>, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT p.ds_did, k.signing_public_key, d.auth_generation \
               FROM chat.conversations c \
               JOIN chat.participants p \
                 ON p.conversation_id = c.conversation_id \
                AND p.user_did = $2 \
                AND p.current_membership \
                AND p.status = 'active' \
               JOIN chat.devices d \
                 ON d.user_did = p.user_did \
                AND d.device_id = $3 \
               JOIN chat.device_keys k \
                 ON k.user_did = d.user_did \
                AND k.device_id = d.device_id \
              WHERE c.conversation_id = $1 \
                AND c.lifecycle = 'active' \
                AND d.status = 'active' \
                AND d.revoked_at IS NULL \
                AND k.key_id = $4 \
                AND k.revoked_at IS NULL \
                AND k.enrollment_auth_generation <= d.auth_generation \
                AND NOT EXISTS (SELECT 1 FROM chat.device_keys newer \
                     WHERE newer.user_did = d.user_did AND newer.device_id = d.device_id \
                       AND newer.enrollment_auth_generation <= d.auth_generation \
                       AND newer.enrollment_auth_generation > k.enrollment_auth_generation)",
        )
        .bind(req.conversation_id)
        .bind(body_actor)
        .bind(req.actor_device_id)
        .bind(key_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;
        let caller_verified = active_caller.is_some_and(|(home, pubkey, auth_gen)| {
            home.as_deref()
                .is_some_and(|h| crate::identity::dids_equivalent(h, caller_ds))
                && crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
                    &signed_bytes,
                    &pubkey,
                )
                .is_ok_and(|verified| verified.auth_generation() == auth_gen as u64)
        });
        // Sequencing a channel mutation without the workspace check would let a
        // peer act for a member homed here, so an unverified caller stops here.
        if !caller_verified {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the verified home of the channel transition's actor",
            ));
        }
        let _ = authorize_relayed_channel_mutation(
            state,
            crate::chat_protocol::error::ChatEndpoint::SubmitTransition,
            req.conversation_id,
            body_actor,
            req.actor_device_id,
            req.delegation_token.clone(),
        )
        .await?;
    }
    let routing_intent = if !has_existing_claim && !add_principals.is_empty() {
        let http = super::resolver::build_resolver_http_client();
        let resolver = super::resolver::DsResolver::new(
            state.pool.clone(),
            http,
            state.self_did.clone(),
            crate::identity::self_endpoint(),
            None,
            300,
        );
        let routes =
            crate::chat_protocol::federation_routing::resolve_participant_routing_authoritative(
                &state.pool,
                Some(&resolver),
                &add_principals,
            )
            .await
            .map_err(|e| {
                use crate::chat_protocol::federation_routing::FederationRoutingError;
                let message = format!("participant routing failed: {e}");
                match &e {
                    FederationRoutingError::ResolutionFailed { source, .. }
                    | FederationRoutingError::UntrustedPeer { source, .. } => {
                        added_member_failure(source, message)
                    }
                    FederationRoutingError::DriftDetected { .. } => {
                        s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", message)
                    }
                }
            })?;
        stage_remote_group_participants(&state.pool, &routes)
            .await
            .map_err(|e| added_member_failure(&e, e.to_string()))?;
        Some(crate::chat_protocol::federation_routing::ParticipantRoutingIntent::new(routes))
    } else {
        None
    };
    let relationship_authority = state.relationship_authority().map_err(|e| {
        s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "RelationshipPolicyUnavailable",
            e,
        )
    })?;
    let mut retried_projection = false;
    let (mut tx, out_bytes) = loop {
        let prefetched_pending_add = if !has_existing_claim && !add_principals.is_empty() {
            crate::chat_protocol::repository::relationship::collect_conversation_pending_add_projection(
            &state.pool,
            req.conversation_id,
            &req.actor_did,
            &add_principals,
            relationship_authority.as_ref(),
        )
        .await
        } else {
            Ok(None)
        };
        let mut tx = state.pool.begin().await.map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;
        let outcome =
            crate::chat_protocol::repository::federation::sequence_relayed_group_transition(
                &mut tx,
                caller_ds,
                req.conversation_id,
                &signed_bytes,
                routing_intent.clone(),
                relationship_authority.as_ref(),
                prefetched_pending_add,
                state.i13_receipt_signer(),
            )
            .await
            .map_err(|err| match err {
                super::errors::FederationError::CommitConflict { .. }
                | super::errors::FederationError::DeliveryConflict { .. }
                | super::errors::FederationError::SequenceConflict { .. } => {
                    s2s_err(StatusCode::CONFLICT, "StaleCoordinates", err.to_string())
                }
                super::errors::FederationError::UnauthorizedParticipantDs { .. }
                | super::errors::FederationError::AuthFailed { .. } => {
                    s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", err.to_string())
                }
                super::errors::FederationError::ConversationNotFound { .. } => s2s_err(
                    StatusCode::NOT_FOUND,
                    "ConversationNotFound",
                    err.to_string(),
                ),
                // This store failing decided nothing: a 5xx keeps the caller's
                // answer retryable, where a 4xx would be its client's terminal one.
                super::errors::FederationError::Database(_) => s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    err.to_string(),
                ),
                // The new member's relationship source could not answer now, as
                // this sequencer's own authority being unavailable above.
                super::errors::FederationError::RelationshipPolicyUnavailable { .. } => s2s_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "RelationshipPolicyUnavailable",
                    err.to_string(),
                ),
                // A relationship policy refusal, as the local transition answers
                // it: neither an invalid request nor an authentication failure.
                super::errors::FederationError::BlockedRelationship => s2s_err(
                    StatusCode::BAD_REQUEST,
                    "BlockedRelationship",
                    "BlockedRelationship",
                ),
                other => s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", other.to_string()),
            })?;
        if let Some(bytes) = outcome {
            break (tx, bytes);
        }
        tx.rollback().await.map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;
        if retried_projection {
            return Err(s2s_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "RelationshipPolicyUnavailable",
                "stale or missing relationship projection",
            ));
        }
        retried_projection = true;
    };
    let out_val: Value = serde_json::from_slice(&out_bytes).map_err(|e| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            e.to_string(),
        )
    })?;
    if let Some(home) = c33_control_home {
        let entry = out_val
            .get("entry")
            .filter(|entry| entry["sequencerReceipt"].is_object())
            .ok_or_else(|| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "C33 transition response has no I13 receipt",
                )
            })?;
        enqueue_transport_control_entry(&mut tx, home, entry, crate::sim_hooks::current_utc())
            .await
            .map_err(|error| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    format!("queue C33 control entry: {error:?}"),
                )
            })?;
    }
    let fanout = super::group_fanout::prepare_group_entry_fanout(&mut tx, &out_val)
        .await
        .map_err(|e| s2s_err(StatusCode::INTERNAL_SERVER_ERROR, "InternalServerError", e))?;
    let local_wake = match &state.push_gateway_client {
        Some(_) => crate::push_gateway::client::prepare_local_entry_wake(&mut tx, &out_val)
            .await
            .map_err(|e| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                )
            })?,
        None => None,
    };
    tx.commit().await.map_err(|e| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            e.to_string(),
        )
    })?;
    if let Some(fanout) = fanout {
        let _ = fanout.deliver(&state.pool, None).await;
    }
    if let (Some(wake), Some(client)) = (local_wake, &state.push_gateway_client) {
        let _ = wake.dispatch(&state.pool, client).await;
    }
    Ok(RelayGroupMutationOutput {
        entry: out_val["entry"].clone(),
        coordinates: out_val.get("coordinates").cloned(),
        welcomes: out_val.get("welcomes").cloned(),
        workspace_host_stale_allow: None,
    })
}

/// A relayed application send's traffic relationship check failed, answered
/// as a local send answers it: a block is the declared `BlockedRelationship`
/// refusal, never an authentication failure; a source that could not answer
/// now, or a policy this DS could not evaluate, decided nothing (503); this
/// store failing is 500.
fn relayed_traffic_failure(
    error: crate::chat_protocol::repository::message_delivery::MessageDeliveryError,
) -> Response {
    use crate::chat_protocol::repository::message_delivery::MessageDeliveryError as E;
    let (status, code) = match error {
        E::BlockedRelationship => (StatusCode::BAD_REQUEST, "BlockedRelationship"),
        E::RelationshipSourceUnavailable
        | E::RelationshipPolicyUnavailable
        | E::StaleRelationshipProjection => (
            StatusCode::SERVICE_UNAVAILABLE,
            "RelationshipPolicyUnavailable",
        ),
        error => {
            tracing::error!(?error, "relayed send traffic check failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "InternalServerError")
        }
    };
    s2s_err(status, code, code)
}

/// Pre-tx classification for a relayed group/channel application send.
enum RelayedSendPreflight {
    /// Replay, non-member, invalid signature, or caller-home mismatch: skip all
    /// outbound calls and let the locked transaction replay or reject cleanly.
    Skip,
    /// Active `group` send: prefetch pairwise traffic relationship projection.
    GroupPrefetch,
    /// Active `channel` send: skip pairwise traffic checks, enforce OD-1C channel
    /// membership authorization pre-tx (`O3`).
    ChannelAuthorize,
}

/// Enforce `ChannelMembershipAuthorizer::authorize_send` pre-tx on a relayed
/// `channel` mutation (`sendMessage` or `submitTransition`). Fails closed with
/// `503 ServiceUnavailable` if `state.chat_runtime` is absent on a workspace-bound
/// channel so no misconfigured sequencer can bypass OD-1C.
#[allow(clippy::result_large_err)]
async fn authorize_relayed_channel_mutation(
    state: &GroupRelayState,
    endpoint: crate::chat_protocol::error::ChatEndpoint,
    conversation_id: Uuid,
    actor_did: &str,
    actor_device_id: Uuid,
    delegation_token: Option<String>,
) -> Result<bool, Response> {
    if let Some(runtime) = state.chat_runtime.as_deref() {
        let decision = crate::handlers::chat::authorize_relayed_channel_send(
            &state.pool,
            runtime,
            endpoint,
            conversation_id,
            actor_did,
            actor_device_id,
            delegation_token,
        )
        .await
        .map_err(IntoResponse::into_response)?;
        return Ok(decision.stale_allow);
    }
    let binding =
        crate::chat_protocol::repository::workspace_binding::load_channel_workspace_binding(
            &state.pool,
            conversation_id,
        )
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;
    if binding.is_some() {
        return Err(s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            "sequencer channel authorizer runtime is unavailable",
        ));
    }
    Ok(false)
}

/// Lock-free precheck confirming a relayed group/channel application send is a
/// genuinely new, caller-home-authorized, validly signed send before performing
/// outbound relationship prefetch (groups) or OD-1C authorization (channels).
/// Replays, conflicts, unauthorized callers, and invalid signatures return `Skip`
/// so they neither invoke external sources nor persist snapshots before the locked
/// transaction rejects or replays them.
#[allow(clippy::result_large_err, clippy::too_many_arguments)]
async fn preflight_relayed_group_application_send(
    pool: &DbPool,
    caller_ds: &str,
    conversation_id: Uuid,
    actor_did: &str,
    actor_device_id: Uuid,
    key_id: &str,
    message_id: Uuid,
    signed_request: &Value,
) -> Result<RelayedSendPreflight, Response> {
    let existing_send: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.message_sends WHERE conversation_id = $1 AND message_id = $2)",
    )
    .bind(conversation_id)
    .bind(message_id)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            e.to_string(),
        )
    })?;
    if existing_send {
        return Ok(RelayedSendPreflight::Skip);
    }
    type RelayedSendAuthRow = (bool, String, String, Option<String>, Vec<u8>, i64);
    let auth_row: Option<RelayedSendAuthRow> = sqlx::query_as(
        "SELECT c.is_remote, c.lifecycle, c.kind, p.ds_did, k.signing_public_key, d.auth_generation \
           FROM chat.conversations c \
           JOIN chat.participants p \
             ON p.conversation_id = c.conversation_id AND p.user_did = $2 \
            AND p.current_membership AND p.status = 'active' \
           JOIN chat.member_devices m \
             ON m.conversation_id = c.conversation_id AND m.user_did = p.user_did \
            AND m.generation = c.current_generation AND m.device_id = $3 AND m.active \
           JOIN chat.devices d ON d.user_did = m.user_did AND d.device_id = m.device_id \
           JOIN chat.device_keys k ON k.user_did = d.user_did AND k.device_id = d.device_id \
          WHERE c.conversation_id = $1 \
            AND d.status = 'active' AND d.revoked_at IS NULL \
            AND k.key_id = $4 AND k.revoked_at IS NULL \
            AND k.enrollment_auth_generation <= d.auth_generation \
            AND NOT EXISTS (SELECT 1 FROM chat.device_keys newer \
                 WHERE newer.user_did = d.user_did AND newer.device_id = d.device_id \
                   AND newer.enrollment_auth_generation <= d.auth_generation \
                   AND newer.enrollment_auth_generation > k.enrollment_auth_generation)",
    )
    .bind(conversation_id)
    .bind(actor_did)
    .bind(actor_device_id)
    .bind(key_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            e.to_string(),
        )
    })?;
    let Some((is_remote, lifecycle, kind, actor_home, signing_public_key, auth_generation)) =
        auth_row
    else {
        return Ok(RelayedSendPreflight::Skip);
    };
    if is_remote
        || lifecycle != "active"
        || !matches!(kind.as_str(), "group" | "channel")
        || actor_home
            .as_deref()
            .is_none_or(|home| !crate::identity::dids_equivalent(home, caller_ds))
    {
        return Ok(RelayedSendPreflight::Skip);
    }
    let Ok(signed_bytes) = serde_json::to_vec(signed_request) else {
        return Ok(RelayedSendPreflight::Skip);
    };
    let Ok(verified) = crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
        &signed_bytes,
        &signing_public_key,
    ) else {
        return Ok(RelayedSendPreflight::Skip);
    };
    if verified.auth_generation() != auth_generation as u64
        || !matches!(
            verified.projection(),
            crate::chat_protocol::transcript::VerifiedMutationProjection::ApplicationSend(_)
        )
    {
        return Ok(RelayedSendPreflight::Skip);
    }
    Ok(if kind == "channel" {
        RelayedSendPreflight::ChannelAuthorize
    } else {
        RelayedSendPreflight::GroupPrefetch
    })
}

#[allow(clippy::result_large_err)]
async fn sequence_relayed_group_application_send(
    state: &GroupRelayState,
    caller_ds: &str,
    req: &RelayGroupMutationRequest,
) -> Result<RelayGroupMutationOutput, Response> {
    let actor_did = req.actor_did.as_str();
    let actor_device_id = req.actor_device_id;
    let conversation_id = req.conversation_id;

    let body_actor = req
        .signed_request
        .pointer("/body/actorDid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let body_device = req
        .signed_request
        .pointer("/body/actorDeviceId")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    let key_id = req
        .signed_request
        .pointer("/body/keyId")
        .and_then(Value::as_str)
        .ok_or_else(|| s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing keyId"))?;
    let message_id = req
        .signed_request
        .pointer("/body/messageId")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid messageId",
            )
        })?;

    if body_actor != actor_did || body_device != Some(actor_device_id) {
        return Err(s2s_err(
            StatusCode::UNAUTHORIZED,
            "NotAuthorized",
            "actor identity mismatch",
        ));
    }

    let relationship_authority = state.relationship_authority().map_err(|error| {
        tracing::error!(%error, "relayed send relationship authority unavailable");
        s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "RelationshipPolicyUnavailable",
            "RelationshipPolicyUnavailable",
        )
    })?;
    for attempt in 0..2 {
        let preflight = preflight_relayed_group_application_send(
            &state.pool,
            caller_ds,
            conversation_id,
            actor_did,
            actor_device_id,
            key_id,
            message_id,
            &req.signed_request,
        )
        .await?;

        let channel_stale_allow = if matches!(preflight, RelayedSendPreflight::ChannelAuthorize) {
            authorize_relayed_channel_mutation(
                state,
                crate::chat_protocol::error::ChatEndpoint::SendMessage,
                conversation_id,
                actor_did,
                actor_device_id,
                req.delegation_token.clone(),
            )
            .await?
        } else {
            false
        };

        let traffic_prefetch = if matches!(preflight, RelayedSendPreflight::GroupPrefetch) {
            crate::chat_protocol::repository::relationship::prefetch_conversation_traffic_projection(
                &state.pool,
                conversation_id,
                actor_did,
                relationship_authority.as_ref(),
            )
            .await
        } else {
            Ok(None)
        };

        let mut tx = state.pool.begin().await.map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;

        let head_row = sqlx::query(
            "SELECT c.next_entry_seq, c.current_generation, c.current_state_version, \
                g.group_id, s.epoch, s.group_context_hash, s.confirmation_tag, \
                c.lifecycle, c.kind, c.is_remote \
           FROM chat.conversations c \
           JOIN chat.generations g \
             ON g.conversation_id = c.conversation_id AND g.generation = c.current_generation \
           JOIN chat.generation_states s \
             ON s.conversation_id = c.conversation_id \
            AND s.generation = c.current_generation \
            AND s.state_version = c.current_state_version \
          WHERE c.conversation_id = $1 FOR UPDATE",
        )
        .bind(conversation_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?
        .ok_or_else(|| {
            s2s_err(
                StatusCode::NOT_FOUND,
                "ConversationNotFound",
                "conversation not found",
            )
        })?;

        let is_remote: bool = head_row.try_get("is_remote").unwrap_or(true);
        let lifecycle: String = head_row.try_get("lifecycle").unwrap_or_default();
        let kind: String = head_row.try_get("kind").unwrap_or_default();
        if is_remote || lifecycle != "active" || !matches!(kind.as_str(), "group" | "channel") {
            return Err(s2s_err(
                StatusCode::UNAUTHORIZED,
                "NotAuthorized",
                "local DS is not the active sequencer for this conversation",
            ));
        }
        let key_row: Option<(Option<String>, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT p.ds_did, k.signing_public_key, d.auth_generation \
           FROM chat.participants p \
           JOIN chat.conversations c USING (conversation_id) \
           JOIN chat.member_devices m \
             ON m.conversation_id = p.conversation_id AND m.user_did = p.user_did \
            AND m.generation = c.current_generation AND m.device_id = $3 AND m.active \
           JOIN chat.devices d ON d.user_did = m.user_did AND d.device_id = m.device_id \
           JOIN chat.device_keys k ON k.user_did = d.user_did AND k.device_id = d.device_id \
          WHERE p.conversation_id = $1 AND p.user_did = $2 \
            AND p.current_membership AND p.status = 'active' \
            AND d.status = 'active' AND d.revoked_at IS NULL \
            AND k.key_id = $4 AND k.revoked_at IS NULL \
            AND k.enrollment_auth_generation <= d.auth_generation \
            AND NOT EXISTS (SELECT 1 FROM chat.device_keys newer \
                 WHERE newer.user_did = d.user_did AND newer.device_id = d.device_id \
                   AND newer.enrollment_auth_generation <= d.auth_generation \
                   AND newer.enrollment_auth_generation > k.enrollment_auth_generation) \
          FOR SHARE OF p, m, d, k",
        )
        .bind(conversation_id)
        .bind(actor_did)
        .bind(actor_device_id)
        .bind(key_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                error.to_string(),
            )
        })?;
        let Some((actor_home, signing_public_key, auth_generation)) = key_row else {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "actor is not an active group leaf with a current signing key",
            ));
        };
        if actor_home
            .as_deref()
            .is_none_or(|home| !crate::identity::dids_equivalent(home, caller_ds))
        {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the participant's home DS",
            ));
        }

        let signed_bytes = serde_json::to_vec(&req.signed_request)
            .map_err(|e| s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()))?;
        let verified = crate::chat_protocol::transcript::decode_and_verify_signed_mutation(
            &signed_bytes,
            &signing_public_key,
        )
        .map_err(|e| {
            s2s_err(
                StatusCode::UNAUTHORIZED,
                "InvalidSignature",
                format!("{e:?}"),
            )
        })?;
        if verified.auth_generation() != auth_generation as u64 {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "signed mutation does not match the current device generation",
            ));
        }

        let projection = match verified.projection() {
            crate::chat_protocol::transcript::VerifiedMutationProjection::ApplicationSend(p) => p,
            _ => {
                return Err(s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "mutation is not applicationSendBody",
                ))
            }
        };
        if !matches!(
            projection.prior().get("conversationId"),
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Uuid(value))
                if value.as_bytes() == conversation_id.as_bytes()
        ) {
            return Err(s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "signed application conversationId mismatch",
            ));
        }

        let app_msg = projection.application_message();
        let msg_bytes = match app_msg.get("bytes") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Bytes(b)) => b.to_vec(),
            _ => {
                return Err(s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidApplicationMessage",
                    "missing applicationMessage.bytes",
                ))
            }
        };
        let msg_sha256: [u8; 32] = match app_msg.get("sha256") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Bytes(b))
                if b.len() == 32 =>
            {
                b.try_into().unwrap()
            }
            _ => {
                return Err(s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidApplicationMessage",
                    "missing applicationMessage.sha256",
                ))
            }
        };
        if Sha256::digest(&msg_bytes).as_slice() != msg_sha256.as_slice() {
            return Err(s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidApplicationMessage",
                "applicationMessage sha256 mismatch",
            ));
        }

        // Idempotent replay check
        let existing_send: Option<(String, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT status, request_digest, outcome_bytes \
           FROM chat.message_sends \
          WHERE conversation_id = $1 AND message_id = $2",
        )
        .bind(conversation_id)
        .bind(message_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;

        if let Some((status, stored_digest, outcome_bytes)) = existing_send {
            if stored_digest != verified.request_digest() {
                return Err(s2s_err(
                    StatusCode::CONFLICT,
                    "IdempotencyConflict",
                    "message_id digest conflict",
                ));
            }
            if status == "accepted" {
                // A pruned send (O7) replays as its entry exactly as `getEntries`
                // serves it, `payloadPruned`: the accepted outcome, with no
                // ciphertext left to fan out.
                let Some(outcome_bytes) = outcome_bytes else {
                    let entry =
                        crate::chat_protocol::repository::entry_read::sent_application_entry(
                            &mut tx,
                            conversation_id,
                            message_id,
                            &stored_digest,
                        )
                        .await
                        .map_err(|e| {
                            s2s_err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "InternalServerError",
                                e.to_string(),
                            )
                        })?
                        .ok_or_else(|| {
                            s2s_err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "InternalServerError",
                                "accepted message entry is missing",
                            )
                        })?;
                    return Ok(RelayGroupMutationOutput {
                        entry,
                        coordinates: None,
                        welcomes: None,
                        workspace_host_stale_allow: None,
                    });
                };
                let resp_val: Value = serde_json::from_slice(&outcome_bytes).map_err(|e| {
                    s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        e.to_string(),
                    )
                })?;
                let replay_entry = resp_val["entry"].clone();
                let prepared_fanout =
                    super::group_fanout::prepare_group_entry_fanout(&mut tx, &replay_entry)
                        .await
                        .map_err(|e| {
                            s2s_err(StatusCode::INTERNAL_SERVER_ERROR, "InternalServerError", e)
                        })?;
                tx.commit().await.map_err(|e| {
                    s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        e.to_string(),
                    )
                })?;
                if let Some(fanout) = prepared_fanout {
                    let _ = fanout.deliver(&state.pool, None).await;
                }
                return Ok(RelayGroupMutationOutput {
                    entry: replay_entry,
                    coordinates: None,
                    welcomes: None,
                    workspace_host_stale_allow: None,
                });
            }
        }

        let head_generation: i64 = head_row.try_get("current_generation").unwrap();
        let head_state_version: i64 = head_row.try_get("current_state_version").unwrap();
        let head_group_id: Vec<u8> = head_row.try_get("group_id").unwrap();
        let head_epoch: i64 = head_row.try_get("epoch").unwrap();
        let head_gch: Vec<u8> = head_row.try_get("group_context_hash").unwrap();
        let head_confirm_tag: Vec<u8> = head_row.try_get("confirmation_tag").unwrap();
        let next_seq: i64 = head_row.try_get("next_entry_seq").unwrap();

        let prior = projection.prior();
        let prior_gen = match prior.get("generation") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Integer(v)) => {
                i64::try_from(v).ok()
            }
            _ => None,
        };
        let prior_ver = match prior.get("stateVersion") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Integer(v)) => {
                i64::try_from(v).ok()
            }
            _ => None,
        };
        let prior_epoch = match prior.get("epoch") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Integer(v)) => {
                i64::try_from(v).ok()
            }
            _ => None,
        };
        let prior_group_id = match prior.get("groupId") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Bytes(v)) => Some(v),
            _ => None,
        };
        let prior_gch = match prior.get("groupContextHash") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Bytes(v)) => Some(v),
            _ => None,
        };
        let prior_tag = match prior.get("confirmationTag") {
            Some(crate::chat_protocol::transcript::CanonicalValueRef::Bytes(v)) => Some(v),
            _ => None,
        };
        if prior_gen != Some(head_generation)
            || prior_ver != Some(head_state_version)
            || prior_epoch != Some(head_epoch)
            || prior_group_id != Some(head_group_id.as_slice())
            || prior_gch != Some(head_gch.as_slice())
            || prior_tag != Some(head_confirm_tag.as_slice())
        {
            return Err(s2s_err(
                StatusCode::CONFLICT,
                "StaleCoordinates",
                "group coordinates stale",
            ));
        }
        let send_counter = i64::try_from(projection.send_counter()).map_err(|_| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid sendCounter",
            )
        })?;

        let trusted_instant = crate::chat_protocol::validation::TrustedRequestInstant::capture()
            .map_err(|_| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "instant",
                )
            })?;
        let trusted_now = trusted_instant.datetime();
        let canonical_now_str = trusted_now.to_rfc3339_opts(SecondsFormat::Millis, true);

        let entry_id = crate::sim_hooks::mint_entry_uuid_v4(
            b"mlsDS.relayGroupMutation",
            &[conversation_id.as_bytes(), &signed_bytes],
        );
        let entry_id_str = entry_id.to_string();
        let canon_entry_id = crate::chat_protocol::validation::CanonicalUuidV4::parse(
            &entry_id_str,
        )
        .map_err(|_| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "entry_id",
            )
        })?;
        let canon_convo_id =
            crate::chat_protocol::validation::CanonicalUuidV4::parse(&conversation_id.to_string())
                .map_err(|_| {
                    s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        "convo_id",
                    )
                })?;

        // The traffic relationship check a local send runs, for the actor this
        // verified signature and home binding admitted, under this transaction's
        // head and device locks; nothing is written before it passes.
        // Channels (§6.1) skip pairwise traffic relationship checks.
        if kind != "channel" {
            use crate::chat_protocol::repository::message_delivery::{
                require_relayed_traffic_policy, MessageDeliveryError,
            };
            match require_relayed_traffic_policy(
                &mut tx,
                conversation_id,
                caller_ds,
                &verified,
                message_id,
                entry_id,
                &signed_bytes,
                trusted_now,
                relationship_authority.as_ref(),
                traffic_prefetch,
            )
            .await
            {
                Ok(()) => {}
                Err(MessageDeliveryError::StaleRelationshipProjection) if attempt == 0 => {
                    let _ = tx.rollback().await;
                    continue;
                }
                Err(error) => return Err(relayed_traffic_failure(error)),
            }
        }

        let archive = crate::chat_protocol::transcript::verify_application_archive_attestation(
            projection.aad(),
            actor_did,
            actor_device_id,
            &signing_public_key,
            conversation_id,
            message_id,
        )
        .map_err(|error| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidApplicationMessage",
                error.to_string(),
            )
        })?;

        let entry_product = crate::chat_protocol::transcript::build_verified_application_entry(
            verified,
            canon_entry_id,
            canon_convo_id,
            next_seq as u64,
            &trusted_instant,
        )
        .map_err(|e| s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", format!("{e:?}")))?;

        let accepted_payload_bytes = entry_product.canonical_entry_bytes().to_vec();
        let accepted_payload_sha256 = entry_product.accepted_payload_sha256().to_vec();
        let request_digest = entry_product.mutation().request_digest().to_vec();
        let signature = entry_product.mutation().signature().to_vec();
        let fingerprint = entry_product.outer_application_fingerprint().to_vec();
        let server_fields = serde_ipld_dagcbor::to_vec(&BTreeMap::<String, String>::new())
            .map_err(|_| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "cbor",
                )
            })?;

        let receipt_json = match (archive, state.i13_receipt_signer.as_ref()) {
            (Some(archive), Some(signer)) => {
                let signed_rcpt = signer
                    .sign_application_receipt(
                        &conversation_id.to_string(),
                        &head_group_id,
                        head_epoch as u64,
                        actor_did,
                        &actor_device_id.to_string(),
                        &entry_id_str,
                        archive.commitment(),
                        next_seq as u64,
                        trusted_now.timestamp_millis(),
                    )
                    .map_err(|e| {
                        s2s_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "InternalServerError",
                            e.to_string(),
                        )
                    })?;
                Some(I13ReceiptSigner::receipt_wire_json(
                    &signed_rcpt,
                    head_generation as u64,
                    actor_did,
                    &actor_device_id.to_string(),
                ))
            }
            (None, Some(_)) => {
                return Err(s2s_err(
                    StatusCode::BAD_REQUEST,
                    "InvalidApplicationMessage",
                    "archive commitment required",
                ))
            }
            (_, None) => None,
        };

        let mut entry_json = json!({
            "$type": "blue.catbird.chat.defs#applicationEntry",
            "entryId": entry_id_str,
            "conversationId": conversation_id.to_string(),
            "seq": next_seq,
            "signedRequest": req.signed_request,
            "receivedAt": canonical_now_str,
        });
        if let Some(ref rcpt) = receipt_json {
            entry_json["sequencerReceipt"] = rcpt.clone();
        }
        let outcome_json = json!({ "entry": entry_json });
        let outcome_bytes = serde_json::to_vec(&outcome_json).map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;

        let append_entry = crate::chat_protocol::repository::delivery::AppendEntry {
            conversation_id,
            entry_id,
            entry_kind: "blue.catbird.chat.defs#applicationEntry".to_string(),
            accepted_payload_bytes,
            accepted_payload_sha256,
            signed_request_bytes: signed_bytes,
            request_digest,
            signature,
            server_fields_bytes: server_fields,
            outer_entry_fingerprint: fingerprint,
            actor_did: actor_did.to_string(),
            actor_device_id,
            actor_key_id: key_id.to_string(),
            actor_auth_generation: auth_generation,
            generation: Some(head_generation),
            state_version: Some(head_state_version),
            transition_id: None,
            message_id: Some(message_id),
            received_at: trusted_now,
        };

        let app_send = crate::chat_protocol::repository::delivery::ApplicationSend {
            entry: append_entry,
            signing_transcript_bytes: entry_product.mutation().transcript_bytes().to_vec(),
            outcome_bytes,
            epoch: head_epoch,
            send_counter,
        };

        let send_outcome = crate::chat_protocol::repository::delivery::resolve_application_send(
            &mut tx,
            &app_send,
            crate::chat_protocol::repository::delivery::ApplicationSendDisposition::Accept,
        )
        .await
        .map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                format!("{e:?}"),
            )
        })?;

        let seq = match send_outcome {
            crate::chat_protocol::repository::delivery::ApplicationSendOutcome::Accepted {
                seq,
            } => seq,
            crate::chat_protocol::repository::delivery::ApplicationSendOutcome::Stale => {
                return Err(s2s_err(
                    StatusCode::CONFLICT,
                    "StaleCoordinates",
                    "stale application coordinates",
                ));
            }
            // The member's home answers its client this declared code.
            crate::chat_protocol::repository::delivery::ApplicationSendOutcome::StaleSend => {
                return Err(s2s_err(
                    StatusCode::CONFLICT,
                    "StaleSend",
                    "send is not newer than the device's last accepted send",
                ));
            }
        };

        if let Some(ref rcpt) = receipt_json {
            let rcpt_bytes = serde_json::to_vec(rcpt).map_err(|e| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                )
            })?;
            crate::chat_protocol::repository::delivery::set_entry_sequencer_receipt(
                &mut tx,
                conversation_id,
                seq as u64,
                &rcpt_bytes,
            )
            .await
            .map_err(|e| {
                s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    format!("{e:?}"),
                )
            })?;
        }

        let _ = crate::chat_protocol::repository::message_event::append_message_available_event(
            &mut tx,
            conversation_id,
            head_generation,
            seq,
            trusted_now,
        )
        .await;

        entry_json["seq"] = json!(seq);
        let prepared_fanout = super::group_fanout::prepare_group_entry_fanout(&mut tx, &entry_json)
            .await
            .map_err(|e| s2s_err(StatusCode::INTERNAL_SERVER_ERROR, "InternalServerError", e))?;
        let local_wake = match &state.push_gateway_client {
            Some(_) => crate::push_gateway::client::prepare_local_entry_wake(&mut tx, &entry_json)
                .await
                .map_err(|e| {
                    s2s_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        e.to_string(),
                    )
                })?,
            None => None,
        };
        tx.commit().await.map_err(|e| {
            s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        })?;
        if let Some(fanout) = prepared_fanout {
            let _ = fanout.deliver(&state.pool, None).await;
        }
        if let (Some(wake), Some(client)) = (local_wake, &state.push_gateway_client) {
            let _ = wake.dispatch(&state.pool, client).await;
        }

        return Ok(RelayGroupMutationOutput {
            entry: entry_json,
            coordinates: None,
            welcomes: None,
            workspace_host_stale_allow: channel_stale_allow.then_some(true),
        });
    }
    Err(s2s_err(
        StatusCode::SERVICE_UNAVAILABLE,
        "RelationshipPolicyUnavailable",
        "RelationshipPolicyUnavailable",
    ))
}

async fn handle_deliver_group_entry(
    State(state): State<GroupRelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sequencer_ds = match verify_s2s_caller(
        &state,
        &headers,
        "blue.catbird.mlsDS.deliverGroupEntry",
        &body,
    )
    .await
    {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    let req: DeliverGroupEntryRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    let Some(seq) = req.entry.get("seq").and_then(Value::as_i64) else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing entry.seq",
        );
    };
    let Some(entry_id) = req
        .entry
        .get("entryId")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing entry.entryId",
        );
    };
    if req.conversation_id.get_version_num() != 4
        || req.generation < 0
        || seq < 1
        || entry_id.get_version_num() != 4
        || req
            .entry
            .get("conversationId")
            .and_then(Value::as_str)
            .and_then(|value| Uuid::parse_str(value).ok())
            != Some(req.conversation_id)
    {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "entry identity or conversation binding is invalid",
        );
    }

    let entry_bytes = match serde_json::to_vec(&req.entry) {
        Ok(b) => b,
        Err(e) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", e.to_string()),
    };

    let entry_type = req.entry.get("$type").and_then(Value::as_str);
    let body_type = req
        .entry
        .pointer("/signedRequest/body/$type")
        .and_then(Value::as_str);
    let is_close_entry = entry_type == Some("blue.catbird.chat.defs#conversationCloseEntry")
        || body_type == Some("blue.catbird.chat.defs#conversationCloseBody");

    if is_close_entry {
        // Boxed, like the catch-up and evidence futures below: inline, these
        // would size every await of this handler (and every caller holding it).
        let close_recipients = match Box::pin(verify_and_wipe_remote_closed_conversation(
            &state,
            &sequencer_ds,
            &req,
            &entry_bytes,
        ))
        .await
        {
            Ok(recipients) => recipients,
            Err(response) => return response,
        };
        if let Some(push_client) = &state.push_gateway_client {
            let epoch = req
                .entry
                .pointer("/signedRequest/body/prior/epoch")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let _ = push_client
                .dispatch_for_local_recipients(
                    &state.pool,
                    &close_recipients,
                    PushWakeDispatch {
                        wake_kind: PushWakeKind::ControlTransition,
                        conversation_id: req.conversation_id,
                        generation: req.generation,
                        seq,
                        epoch,
                        ciphertext: None,
                    },
                )
                .await;
        }
        return (StatusCode::OK, Json(json!({ "accepted": true }))).into_response();
    }
    if entry_type == Some("blue.catbird.chat.defs#accountDeletedEntry") {
        if let Err(response) = verify_account_deletion(&state, &sequencer_ds, &req).await {
            return response;
        }
    }

    let is_reset_activation_migration = (entry_type
        == Some("blue.catbird.chat.defs#resetActivationEntry")
        || body_type == Some("blue.catbird.chat.defs#resetActivationBody"))
        && req
            .entry
            .pointer("/signedRequest/body/newSequencerDid")
            .and_then(Value::as_str)
            .is_some();
    if is_reset_activation_migration {
        return Box::pin(verify_and_apply_remote_sequencer_migration(
            &state,
            &sequencer_ds,
            &req,
            &entry_bytes,
            seq,
            entry_id,
        ))
        .await;
    }

    let membership_entry = matches!(
        body_type,
        Some("blue.catbird.chat.defs#creationBody")
            | Some("blue.catbird.chat.defs#conversationCreationBody")
            | Some("blue.catbird.chat.defs#policyTransitionBody")
            | Some("blue.catbird.chat.defs#participantAcceptanceBody")
            | Some("blue.catbird.chat.defs#leafRecoveryFulfillmentBody")
            | Some("blue.catbird.chat.defs#inviteLinkRedemptionBody")
            | Some("blue.catbird.chat.defs#joinRequestApproveBody")
    ) || matches!(
        entry_type,
        Some("blue.catbird.chat.defs#creationEntry")
            | Some("blue.catbird.chat.defs#policyEntry")
            | Some("blue.catbird.chat.defs#participantAcceptanceEntry")
            | Some("blue.catbird.chat.defs#leafRecoveryFulfillmentEntry")
            | Some("blue.catbird.chat.defs#inviteLinkRedemptionEntry")
            | Some("blue.catbird.chat.defs#joinRequestApprovedEntry")
    );
    if membership_entry {
        // Mirror membership only while a local participant still awaits a
        // leaf or the entry names a local recipient the mirror lacks; joined
        // members consume replicated entries directly.
        let recipient_dids: Vec<&str> = req
            .recipient_devices
            .iter()
            .map(|(did, _)| did.as_str())
            .collect();
        let catch_up: Result<(bool, bool), sqlx::Error> = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id = $1), \
                    EXISTS(SELECT 1 FROM chat.participants p \
                            WHERE p.conversation_id = $1 AND p.current_membership \
                              AND p.ds_did IS NULL \
                              AND NOT EXISTS(SELECT 1 FROM chat.member_devices m \
                                              WHERE m.conversation_id = p.conversation_id \
                                                AND m.user_did = p.user_did AND m.active)) \
                 OR EXISTS(SELECT 1 FROM unnest($2::text[]) AS r(user_did) \
                            WHERE NOT EXISTS(SELECT 1 FROM chat.participants p \
                                              WHERE p.conversation_id = $1 \
                                                AND p.user_did = r.user_did \
                                                AND p.current_membership))",
        )
        .bind(req.conversation_id)
        .bind(&recipient_dids)
        .fetch_one(&state.pool)
        .await;
        let (mirrored, awaiting_leaf) = match catch_up {
            Ok(row) => row,
            Err(e) => {
                return s2s_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    e.to_string(),
                )
            }
        };
        if !mirrored || awaiting_leaf {
            use membership::RelayFailure;
            match Box::pin(membership::bootstrap_home_group(
                &state.pool,
                req.conversation_id,
                &sequencer_ds,
            ))
            .await
            {
                Ok(()) => {}
                // This store failing decided nothing: the sequencer keeps the
                // ordered delivery queued for the identical retry.
                Err(failure @ RelayFailure::Storage(_)) => return failure.into_response(),
                // Without a mirror the entry has nowhere to land: the catch-up
                // is required, so its answer is the entry's.
                Err(failure) if !mirrored => return failure.into_response(),
                // A mirror whose catch-up could not complete now, or whose
                // clean graph cannot replay the group's history, still takes
                // the entry: the remote-group index tracks accounts homed here
                // and their grants, and their reads relay to the sequencer.
                Err(failure) => tracing::warn!(
                    conversation_id = %crate::crypto::redact_for_log(&req.conversation_id.to_string()),
                    ?failure,
                    "remote group membership catch-up failed; the remote-group index tracks it"
                ),
            }
        }
    }
    let route: Result<(bool, bool), sqlx::Error> = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id = $1), \
                EXISTS(SELECT 1 FROM chat.conversations \
                        WHERE conversation_id = $1 AND kind IN ('group', 'channel') AND is_remote \
                          AND sequencer_ds = $2)",
    )
    .bind(req.conversation_id)
    .bind(&sequencer_ds)
    .fetch_one(&state.pool)
    .await;
    let (mirrored, routed) = match route {
        Ok(route) => route,
        Err(e) => {
            return s2s_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                e.to_string(),
            )
        }
    };
    if !routed {
        // No mirror yet means the membership entry that provisions it has not
        // arrived: a gap the sequencer retries in order, never invented here.
        if !mirrored {
            return s2s_err(
                StatusCode::CONFLICT,
                super::errors::PREDECESSOR_MISSING_ERROR,
                "group mirror is not provisioned: predecessor membership entry missing",
            );
        }
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "caller is not the group's sequencer",
        );
    }
    // Membership the stored sequencer proves for accounts homed here; key and
    // home resolution complete before the persisting transaction.
    let evidence = match Box::pin(remote_group_index::verify_membership_evidence(
        &state,
        &req,
        &entry_bytes,
        seq,
        entry_id,
    ))
    .await
    {
        Ok(evidence) => evidence,
        Err(response) => return response,
    };

    let is_channel_broadcast = req.channel_broadcast == Some(true);
    let is_application_entry = entry_type == Some("blue.catbird.chat.defs#applicationEntry")
        || body_type == Some("blue.catbird.chat.defs#applicationSendBody");
    let persist = async {
        let mut tx = state.pool.begin().await?;
        // Close and invite approval use the same ordering fence before they
        // touch conversation or device rows.
        crate::chat_protocol::repository::close_terminal::lock_remote_close(
            &mut tx,
            req.conversation_id,
        )
        .await?;
        // Readers lock their device row before any conversation head. The
        // grants and Welcome markers below reference local device rows (their
        // foreign keys take `FOR KEY SHARE`), so take those locks first, in
        // canonical order, or a reader holding one deadlocks on this head.
        // For `channel_broadcast`, skip per-recipient device locking (zero
        // per-recipient grants are written); only lock Welcome marker targets.
        let (dids, devices): (Vec<String>, Vec<Uuid>) = if is_channel_broadcast {
            evidence
                .iter()
                .flat_map(|e| e.welcome_devices())
                .unzip()
        } else {
            req.recipient_devices
                .iter()
                .cloned()
                .chain(evidence.iter().flat_map(|e| e.welcome_devices()))
                .unzip()
        };
        if !dids.is_empty() {
            sqlx::query(
                "SELECT 1 FROM chat.devices d \
                   JOIN unnest($1::text[], $2::uuid[]) AS r(user_did, device_id) \
                     USING (user_did, device_id) \
                  ORDER BY convert_to(d.user_did, 'UTF8'), uuid_send(d.device_id) \
                    FOR KEY SHARE OF d",
            )
            .bind(&dids)
            .bind(&devices)
            .fetch_all(&mut *tx)
            .await?;
        }
        let routed_kind: Option<String> = sqlx::query_scalar(
            "SELECT kind FROM chat.conversations \
              WHERE conversation_id = $1 AND kind IN ('group', 'channel') AND is_remote AND sequencer_ds = $2 \
              FOR UPDATE",
        )
        .bind(req.conversation_id)
        .bind(&sequencer_ds)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(routed_kind) = routed_kind else {
            return Err(sqlx::Error::Protocol("remote group authority changed".into()));
        };
        let effective_channel_broadcast = is_channel_broadcast && routed_kind == "channel";
        use crate::chat_protocol::repository::delivery::{
            append_channel_message_available_event, append_event, enqueue_outbox,
            insert_channel_event, insert_transport_entry_with_broadcast, EventKind, NewEvent,
            OutboxWorkKind, TransportEntryInsert,
        };
        let now = crate::sim_hooks::current_utc();
        let inserted = match insert_transport_entry_with_broadcast(
            &mut tx,
            req.conversation_id,
            seq,
            entry_id,
            &entry_bytes,
            now,
            effective_channel_broadcast,
        )
        .await?
        {
            TransportEntryInsert::Inserted => true,
            TransportEntryInsert::Duplicate => false,
            TransportEntryInsert::Conflict => {
                return Err(sqlx::Error::Protocol("conflicting replicated group entry".into()));
            }
        };
        if let Some(evidence) = &evidence {
            remote_group_index::apply_membership_evidence(
                &mut tx,
                req.conversation_id,
                &sequencer_ds,
                evidence,
                now,
            )
            .await?;
        }
        if inserted {
            if effective_channel_broadcast {
                // D1 channel broadcast: zero `group_transport_entry_recipients`
                // and zero `event_recipients`; append 1 `chat.channel_events` row.
                if is_application_entry {
                    append_channel_message_available_event(
                        &mut tx,
                        req.conversation_id,
                        req.generation,
                        seq as u64,
                        now,
                    )
                    .await
                    .map_err(|err| sqlx::Error::Protocol(format!("{err:?}")))?;
                } else {
                    let protocol_instance_id: Uuid = sqlx::query_scalar(
                        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
                    )
                    .fetch_one(&mut *tx)
                    .await?;
                    let payload_bytes = format!(
                        r#"{{"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":"{}"}}"#,
                        req.conversation_id.hyphenated()
                    )
                    .into_bytes();
                    crate::chat_protocol::repository::delivery::acquire_channel_event_order_lock(
                        &mut tx,
                    )
                    .await?;
                    let event_position = append_event(
                        &mut tx,
                        &NewEvent {
                            event_id: Uuid::new_v4(),
                            event_kind: EventKind::ConversationChanged,
                            payload_bytes,
                            created_at: now,
                            protocol_instance_id,
                        },
                    )
                    .await
                    .map_err(|err| sqlx::Error::Protocol(format!("{err:?}")))?;
                    insert_channel_event(
                        &mut tx,
                        req.conversation_id,
                        event_position,
                        req.generation,
                        Some(seq),
                        now,
                    )
                    .await
                    .map_err(|err| sqlx::Error::Protocol(format!("{err:?}")))?;
                    enqueue_outbox(
                        &mut tx,
                        Uuid::new_v4(),
                        event_position,
                        OutboxWorkKind::Stream,
                        now,
                    )
                    .await
                    .map_err(|err| sqlx::Error::Protocol(format!("{err:?}")))?;
                }
            } else {
                // The sequencer's frozen audience, limited to active local devices
                // of members this home knows: a clean-graph leaf or a pending or
                // active index member. A removed account is granted nothing.
                let (dids, devices): (Vec<_>, Vec<_>) =
                    req.recipient_devices.iter().cloned().unzip();
                sqlx::query(
                    "INSERT INTO chat.group_transport_entry_recipients (conversation_id, seq, user_did, device_id) \
                     SELECT DISTINCT $1, $2, d.user_did, d.device_id \
                       FROM unnest($3::text[], $4::uuid[]) AS r(user_did, device_id) \
                       JOIN chat.devices d USING (user_did, device_id) \
                      WHERE d.status = 'active' AND d.revoked_at IS NULL \
                        AND (EXISTS(SELECT 1 FROM chat.member_devices m \
                                  WHERE m.conversation_id = $1 AND m.user_did = d.user_did \
                                    AND m.device_id = d.device_id) \
                             OR EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                                  WHERE rm.conversation_id = $1 AND rm.user_did = d.user_did \
                                    AND rm.status IN ('pending', 'active'))) \
                        AND NOT EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                             WHERE rm.conversation_id = $1 AND rm.user_did = d.user_did \
                               AND rm.status = 'removed')",
                )
                .bind(req.conversation_id)
                .bind(seq)
                .bind(&dids)
                .bind(&devices)
                .execute(&mut *tx)
                .await?;
            }
        }
        if body_type == Some("blue.catbird.chat.defs#leafRecoveryFulfillmentBody") {
            if let Some(request_id) = req
                .entry
                .pointer("/signedRequest/body/recoveryRequestId")
                .and_then(Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok())
            {
                sqlx::query(
                    "DELETE FROM chat.remote_lifecycle_recovery_bindings \
                     WHERE recovery_request_id=$1",
                )
                .bind(request_id)
                .execute(&mut *tx)
                .await?;
            }
        } else if body_type == Some("blue.catbird.chat.defs#batchMembershipFulfillmentBody") {
            if let Some(ids) = req
                .entry
                .pointer("/signedRequest/body/manifest/recoveryRequestIds")
                .and_then(Value::as_array)
            {
                let request_ids: Vec<Uuid> = ids
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|value| Uuid::parse_str(value).ok())
                    .collect();
                if !request_ids.is_empty() {
                    sqlx::query(
                        "DELETE FROM chat.remote_lifecycle_recovery_bindings \
                         WHERE recovery_request_id = ANY($1::uuid[])",
                    )
                    .bind(&request_ids)
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }
        tx.commit().await
    }
    .await;
    if let Err(e) = persist {
        return s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            e.to_string(),
        );
    }

    if let Some(push_client) = &state.push_gateway_client {
        let is_application = entry_type == Some("blue.catbird.chat.defs#applicationEntry")
            || body_type == Some("blue.catbird.chat.defs#applicationSendBody");
        let is_invite_redemption = entry_type
            == Some("blue.catbird.chat.defs#inviteLinkRedemptionEntry")
            || body_type == Some("blue.catbird.chat.defs#inviteLinkRedemptionBody");
        let ct = is_application
            .then(|| {
                req.entry
                    .pointer("/signedRequest/body/applicationMessage/bytes")
                    .and_then(|v| {
                        v.as_str()
                            .or_else(|| v.get("$bytes").and_then(Value::as_str))
                    })
                    .and_then(|s| {
                        STANDARD
                            .decode(s)
                            .or_else(|_| URL_SAFE_NO_PAD.decode(s))
                            .ok()
                    })
            })
            .flatten();
        let epoch = req
            .entry
            .pointer("/next/epoch")
            .or_else(|| req.entry.pointer("/signedRequest/body/prior/epoch"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let redeemer_did = is_invite_redemption
            .then(|| {
                req.entry
                    .pointer("/signedRequest/body/actorDid")
                    .and_then(Value::as_str)
            })
            .flatten();
        let sender_did = req
            .entry
            .pointer("/signedRequest/body/actorDid")
            .or_else(|| req.entry.get("actorDid"))
            .or_else(|| req.entry.get("senderDid"))
            .and_then(Value::as_str);
        let sender_device_id = req
            .entry
            .pointer("/signedRequest/body/actorDeviceId")
            .or_else(|| req.entry.get("actorDeviceId"))
            .or_else(|| req.entry.get("senderDeviceId"))
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok());
        let (wake_recipients, effective_ct): (Vec<(String, Uuid)>, Option<Vec<u8>>) =
            if is_channel_broadcast {
                let default_level = crate::push_gateway::client::default_channel_push_level(
                    req.channel_member_count.unwrap_or(0),
                )
                .as_str();
                let local_channel_targets: Vec<(String, Uuid)> = sqlx::query_as(
                    "SELECT DISTINCT d.user_did, d.device_id \
                       FROM chat.devices d \
                       JOIN chat.push_gateway_bindings b \
                         ON b.user_did = d.user_did AND b.device_id = d.device_id \
                       LEFT JOIN chat.channel_push_subscriptions sub \
                         ON sub.user_did = d.user_did \
                        AND sub.device_id = d.device_id \
                        AND sub.conversation_id = $1 \
                      WHERE d.status = 'active' AND d.revoked_at IS NULL \
                        AND COALESCE(sub.level, $2) = 'all' \
                        AND (EXISTS(SELECT 1 FROM chat.application_intervals ai \
                                     WHERE ai.conversation_id = $1 AND ai.generation = $3 \
                                       AND ai.recipient_did = d.user_did \
                                       AND ai.recipient_device_id = d.device_id \
                                       AND ai.start_seq <= $4 \
                                       AND (ai.terminal_seq IS NULL OR $4 <= ai.terminal_seq)) \
                             OR EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                                        WHERE rm.conversation_id = $1 \
                                          AND rm.user_did = d.user_did \
                                          AND rm.status = 'active')) \
                        AND NOT EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                                        WHERE rm.conversation_id = $1 \
                                          AND rm.user_did = d.user_did \
                                          AND rm.status = 'removed') \
                        AND NOT ($5::text IS NOT NULL AND $6::uuid IS NOT NULL \
                                 AND d.user_did = $5 AND d.device_id = $6) \
                      ORDER BY 1, 2",
                )
                .bind(req.conversation_id)
                .bind(default_level)
                .bind(req.generation)
                .bind(seq)
                .bind(sender_did)
                .bind(sender_device_id)
                .fetch_all(&state.pool)
                .await
                .unwrap_or_default();
                let filtered = if let Some(redeemer) = redeemer_did {
                    local_channel_targets
                        .into_iter()
                        .filter(|(did, _)| did != redeemer)
                        .collect()
                } else {
                    local_channel_targets
                };
                let stripped_ct = crate::push_gateway::client::channel_wake_ciphertext(
                    "channel",
                    req.channel_leaf_count.unwrap_or(0),
                    ct,
                );
                (filtered, stripped_ct)
            } else {
                let recipients = if let Some(redeemer) = redeemer_did {
                    req.recipient_devices
                        .iter()
                        .filter(|(did, _)| did != redeemer)
                        .cloned()
                        .collect()
                } else {
                    req.recipient_devices.clone()
                };
                (recipients, ct)
            };
        let _ = push_client
            .dispatch_for_local_recipients(
                &state.pool,
                &wake_recipients,
                PushWakeDispatch {
                    wake_kind: if is_application {
                        PushWakeKind::ApplicationMessage
                    } else if is_invite_redemption {
                        PushWakeKind::GroupJoinFulfillmentNeeded
                    } else {
                        PushWakeKind::ControlTransition
                    },
                    conversation_id: req.conversation_id,
                    generation: req.generation,
                    seq,
                    epoch,
                    ciphertext: effective_ct,
                },
            )
            .await;
    }

    (StatusCode::OK, Json(json!({ "accepted": true }))).into_response()
}

/// A replicated `accountDeletedEntry` is its sequencer's signed evidence: only the exact
/// entry, bound to this conversation and signed with the calling sequencer's retained
/// receipt method its authority names, is stored, verbatim. Resolution completes before
/// any transaction.
#[allow(clippy::result_large_err)]
async fn verify_account_deletion(
    state: &GroupRelayState,
    sequencer_ds: &str,
    req: &DeliverGroupEntryRequest,
) -> Result<(), Response> {
    let forbidden = |error: String| s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error);
    let (deletion, authority) =
        super::receipt::AccountDeletion::from_entry(&req.entry).map_err(forbidden)?;
    if deletion.conversation_id != req.conversation_id
        || !crate::identity::dids_equivalent(&deletion.sequencer_did, sequencer_ds)
    {
        return Err(forbidden(
            "account deletion is not this conversation's sequencer's".to_string(),
        ));
    }
    let key_bytes = super::resolver::DsResolver::new(
        state.pool.clone(),
        super::resolver::build_resolver_http_client(),
        state.self_did.clone(),
        crate::identity::self_endpoint(),
        None,
        300,
    )
    .resolve_i13_receipt_key(sequencer_ds, &authority.key_id)
    .await
    .map_err(lookup_failure)?;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key_bytes)
        .map_err(|error| forbidden(error.to_string()))?;
    authority.verify(&key, &deletion).map_err(forbidden)
}

/// Verify and atomically ingest an admin-signed P2-5a `generation + 1`
/// sequencer migration (`resetActivationEntry` carrying `newSequencerDid` +
/// `newSequencerTerm` and a `sequencerReceipt` signed by `sender_ds`).
///
/// Fails closed with ZERO database mutation if ANY of the following fail:
/// 1. Full `decode_and_verify_control_entry` + Ed25519 signature verification
///    against `actorDid`'s registered active device key.
/// 2. `actorDid` is an active admin (for groups) or active participant (for
///    1:1 direct) in this DS's local `chat.participants`.
/// 3. `body.newSequencerDid == Some(sender_ds)`, `body.newSequencerTerm >
///    local_sequencer_term` within `SequencerFailoverPolicy`,
///    `body.prior.generation == local_generation`, and
///    `body.successor.generation == local_generation + 1`.
/// 4. `entry.sequencerReceipt` verifies under `sender_ds`'s DID-doc
///    `#mls-receipt-N` verifying key (`I13`).
async fn verify_and_apply_remote_sequencer_migration(
    state: &GroupRelayState,
    sender_ds: &str,
    req: &DeliverGroupEntryRequest,
    entry_bytes: &[u8],
    seq: i64,
    entry_id: Uuid,
) -> Response {
    use sqlx::Acquire as _;

    let storage = |error: sqlx::Error| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            error.to_string(),
        )
    };
    let sender_canonical = crate::identity::canonical_did(sender_ds).to_owned();

    // Extract required fields from the outer entry before any DB writes.
    let Some(body_new_seq_did) = req
        .entry
        .pointer("/signedRequest/body/newSequencerDid")
        .and_then(Value::as_str)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "migration entry missing newSequencerDid",
        );
    };
    let Some(new_term_u64) = req
        .entry
        .pointer("/signedRequest/body/newSequencerTerm")
        .and_then(Value::as_u64)
        .filter(|term| *term >= 1)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "migration entry missing valid newSequencerTerm",
        );
    };
    let Ok(new_term_i64) = i64::try_from(new_term_u64) else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "newSequencerTerm out of range",
        );
    };
    let Some(actor_did) = req
        .entry
        .pointer("/signedRequest/body/actorDid")
        .and_then(Value::as_str)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing actorDid",
        );
    };
    let Some(actor_device_id) = req
        .entry
        .pointer("/signedRequest/body/actorDeviceId")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid actorDeviceId",
        );
    };
    let Some(key_id) = req
        .entry
        .pointer("/signedRequest/body/keyId")
        .and_then(Value::as_str)
    else {
        return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing keyId");
    };
    let Some(auth_generation) = req
        .entry
        .pointer("/signedRequest/body/authGeneration")
        .and_then(Value::as_i64)
        .filter(|value| *value >= 1)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "invalid authGeneration",
        );
    };
    let Some(conversation_kind) = req
        .entry
        .pointer("/signedRequest/body/conversationKind")
        .and_then(Value::as_str)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing conversationKind",
        );
    };
    let Some(prior_gen) = req
        .entry
        .pointer("/signedRequest/body/prior/generation")
        .and_then(Value::as_i64)
    else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing prior.generation",
        );
    };
    let Some(successor_coord) = req.entry.pointer("/signedRequest/body/successor") else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing successor coordinates",
        );
    };
    let Some(successor_gen) = successor_coord.get("generation").and_then(Value::as_i64) else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "missing successor.generation",
        );
    };

    // Inspect local conversation head (read-only precheck).
    type RowTuple3833 = (String, String, bool, Option<String>, i64, i64, bool);
    let head_row: Option<RowTuple3833> = match sqlx::query_as(
        "SELECT c.kind, c.lifecycle, c.is_remote, c.sequencer_ds, c.sequencer_term, \
                    c.current_generation, \
                    EXISTS(SELECT 1 FROM federation_sync_state \
                            WHERE convo_id = $2 AND status = 'quarantined') \
               FROM chat.conversations c \
              WHERE c.conversation_id = $1",
    )
    .bind(req.conversation_id)
    .bind(req.conversation_id.to_string())
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(error) => return storage(error),
    };

    let Some((
        local_kind,
        local_lifecycle,
        local_is_remote,
        local_sequencer_ds,
        local_sequencer_term,
        local_generation,
        quarantined,
    )) = head_row
    else {
        return s2s_err(
            StatusCode::CONFLICT,
            super::errors::PREDECESSOR_MISSING_ERROR,
            "conversation mirror is not provisioned",
        );
    };
    if quarantined {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "StaleCoordinates",
            "conversation mirror is quarantined",
        );
    }
    if local_lifecycle != "active" {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "conversation is not active",
        );
    }

    // Idempotent redelivery check: if this DS already ingested this exact
    // migration entry from `sender_ds` at `new_term_i64`, succeed cleanly.
    if local_is_remote
        && local_sequencer_ds
            .as_deref()
            .is_some_and(|ds| crate::identity::dids_equivalent(ds, &sender_canonical))
        && local_sequencer_term == new_term_i64
    {
        let already_stored: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.direct_request_transport_entries \
                            WHERE conversation_id = $1 AND seq = $2 AND entry_id = $3 AND entry_bytes = $4) \
                 OR EXISTS(SELECT 1 FROM chat.entries \
                            WHERE conversation_id = $1 AND seq = $2 AND entry_id = $3)",
        )
        .bind(req.conversation_id)
        .bind(seq)
        .bind(entry_id)
        .bind(entry_bytes)
        .fetch_one(&state.pool)
        .await;
        match already_stored {
            Ok(true) => {
                return (StatusCode::OK, Json(json!({ "accepted": true }))).into_response();
            }
            Ok(false) => {}
            Err(error) => return storage(error),
        }
    }

    // Check 3: exact target, strictly increasing term within policy, and generation + 1.
    if !crate::identity::dids_equivalent(body_new_seq_did, &sender_canonical) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "newSequencerDid does not match authenticated sender DS",
        );
    }
    let Ok(local_term_u64) = u64::try_from(local_sequencer_term) else {
        return s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "negative local sequencer_term",
        );
    };
    if new_term_u64 <= local_term_u64 {
        return s2s_err(
            StatusCode::CONFLICT,
            "StaleCoordinates",
            "migration newSequencerTerm is stale",
        );
    }
    let failover_policy = super::transfer::SequencerFailoverPolicy::from_env();
    if !failover_policy.transfer_term_jump_allowed(local_term_u64, new_term_u64) {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "migration newSequencerTerm exceeds allowed failover term jump",
        );
    }
    if conversation_kind != local_kind
        || prior_gen != local_generation
        || successor_gen != local_generation.saturating_add(1)
        || req.generation != successor_gen
        || successor_coord.get("stateVersion").and_then(Value::as_i64) != Some(0)
        || successor_coord.get("epoch").and_then(Value::as_i64) != Some(0)
        || successor_coord.get("lifecycle").and_then(Value::as_str) != Some("active")
    {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "StaleCoordinates",
            "migration generation or conversation coordinates do not advance strictly by +1",
        );
    }

    // Check 2: actorDid must be an active admin (groups) or active participant (direct)
    // in this DS's local `chat.participants`.
    let participant: Option<(String, String)> = match sqlx::query_as(
        "SELECT status, role FROM chat.participants \
          WHERE conversation_id = $1 AND user_did = $2 AND current_membership",
    )
    .bind(req.conversation_id)
    .bind(actor_did)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(error) => return storage(error),
    };
    match participant {
        Some((status, role))
            if status == "active"
                && (!matches!(local_kind.as_str(), "group" | "channel") || role == "admin") => {}
        _ => {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "migration actor is not an authorized active admin/participant",
            );
        }
    }

    // Check 1: Full `decode_and_verify_control_entry` + Ed25519 signature verification
    // against `actorDid`'s registered active device key.
    let mut actor_entry_value = req.entry.clone();
    let Some(actor_entry_obj) = actor_entry_value.as_object_mut() else {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "entry is not a JSON object",
        );
    };
    let receipt_value = match actor_entry_obj.remove("sequencerReceipt") {
        Some(value) => value,
        None => {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "InvalidSignature",
                "migration resetActivationEntry lacks sequencerReceipt",
            );
        }
    };
    let actor_entry_bytes = match serde_json::to_vec(&actor_entry_value) {
        Ok(bytes) => bytes,
        Err(error) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", error.to_string()),
    };

    let local_device_key: Option<Vec<u8>> = match sqlx::query_scalar(
        "SELECT k.signing_public_key \
           FROM chat.devices d \
           JOIN chat.device_keys k \
             ON k.user_did = d.user_did AND k.device_id = d.device_id \
          WHERE d.user_did = $1 \
            AND d.device_id = $2 \
            AND k.key_id = $3 \
            AND d.status = 'active' \
            AND d.revoked_at IS NULL \
            AND k.revoked_at IS NULL \
            AND d.auth_generation = $4 \
            AND k.enrollment_auth_generation <= d.auth_generation",
    )
    .bind(actor_did)
    .bind(actor_device_id)
    .bind(key_id)
    .bind(auth_generation)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(error) => return storage(error),
    };
    let signing_public_key = match local_device_key {
        Some(key) => key,
        None => {
            match membership::active_device_key(&state.pool, actor_did, actor_device_id, key_id)
                .await
            {
                Ok((key, resolved_gen)) if resolved_gen == auth_generation => key,
                Ok(_) => {
                    return s2s_err(
                        StatusCode::FORBIDDEN,
                        "InvalidSignature",
                        "migration actor device authGeneration mismatch",
                    );
                }
                Err(error) if error.is_retryable() => {
                    return s2s_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "ServiceUnavailable",
                        error.to_string(),
                    );
                }
                Err(error) => {
                    return s2s_err(StatusCode::FORBIDDEN, "InvalidSignature", error.to_string());
                }
            }
        }
    };
    let verified_entry = match crate::chat_protocol::transcript::decode_and_verify_control_entry(
        &actor_entry_bytes,
        &signing_public_key,
    ) {
        Ok(entry) => entry,
        Err(error) => {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "InvalidSignature",
                format!("migration resetActivationEntry verification failed: {error}"),
            );
        }
    };
    if verified_entry.kind() != crate::chat_protocol::transcript::ControlEntryKind::ResetActivation
        || verified_entry.conversation_id().as_bytes() != req.conversation_id.as_bytes()
        || verified_entry.entry_id().as_bytes() != entry_id.as_bytes()
        || u64::try_from(seq).ok() != Some(verified_entry.seq())
    {
        return s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "migration entry header does not match verified signed body",
        );
    }
    match verified_entry.mutation().projection() {
        crate::chat_protocol::transcript::VerifiedMutationProjection::ResetActivation(act) => {
            if act.new_sequencer_did().is_none_or(|did| {
                !crate::identity::dids_equivalent(did.as_str(), &sender_canonical)
            }) || act.new_sequencer_term() != Some(new_term_u64)
            {
                return s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "verified migration body target/term mismatch",
                );
            }
        }
        _ => {
            return s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "migration entry is not a resetActivationEntry",
            );
        }
    }

    // Check 4: Verify `sequencerReceipt` under `sender_ds`'s own DID-doc `#mls-receipt-N` key (I13).
    let Some(receipt_kid) = receipt_value.get("kid").and_then(Value::as_str) else {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "InvalidSignature",
            "migration sequencerReceipt missing kid",
        );
    };
    let resolver = super::resolver::DsResolver::new(
        state.pool.clone(),
        super::resolver::build_resolver_http_client(),
        state.self_did.clone(),
        crate::identity::self_endpoint(),
        None,
        300,
    );
    let receipt_key_bytes = match resolver
        .resolve_i13_receipt_key(&sender_canonical, receipt_kid)
        .await
    {
        Ok(bytes) => bytes,
        Err(error) if error.is_retryable() => {
            return s2s_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                error.to_string(),
            );
        }
        Err(error) => {
            return s2s_err(StatusCode::FORBIDDEN, "InvalidSignature", error.to_string());
        }
    };
    let receipt_verifying_key = match p256::ecdsa::VerifyingKey::from_sec1_bytes(&receipt_key_bytes)
    {
        Ok(key) => key,
        Err(error) => {
            return s2s_err(
                StatusCode::FORBIDDEN,
                "InvalidSignature",
                format!("invalid I13 receipt key: {error}"),
            );
        }
    };
    let receipt_input = match super::receipt::I13ControlReceiptInput::from_fields(
        verified_entry.conversation_id().as_str(),
        verified_entry.entry_id().as_str(),
        verified_entry.seq(),
        verified_entry.received_at().as_str(),
        verified_entry.mutation().actor_did().as_str(),
        verified_entry.mutation().actor_device_id().as_str(),
        *verified_entry.mutation().request_digest(),
    ) {
        Ok(input) => input,
        Err(error) => {
            return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", error);
        }
    };
    if let Err(error) = super::receipt::verify_control_receipt(
        &receipt_value,
        &receipt_verifying_key,
        &sender_canonical,
        &receipt_input,
        successor_coord,
    ) {
        return s2s_err(
            StatusCode::FORBIDDEN,
            "InvalidSignature",
            format!("migration I13 receipt verification failed: {error}"),
        );
    }

    let sequencer_receipt_bytes = match serde_json::to_vec(&receipt_value) {
        Ok(bytes) => bytes,
        Err(error) => return s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", error.to_string()),
    };
    let stripped_req_entry_bytes: Option<Vec<u8>> = req
        .migration_reset_request_entry
        .as_ref()
        .and_then(|value| {
            let mut stripped = value.clone();
            if let Some(obj) = stripped.as_object_mut() {
                obj.remove("sequencerReceipt");
            }
            serde_json::to_vec(&stripped).ok()
        });

    let now = crate::sim_hooks::current_utc();
    let last_digest_hex = hex::encode(Sha256::digest(entry_bytes));

    // All 4 security checks passed: atomically update the local mirror.
    let persist = async {
        let mut tx = state.pool.begin().await?;
        crate::chat_protocol::repository::close_terminal::lock_remote_close(
            &mut tx,
            req.conversation_id,
        )
        .await?;

        // Acquire the conversation event scope BEFORE locking `chat.conversations`
        // to preserve canonical principal -> device -> head lock order.
        let mut seed_principals = vec![actor_did.to_owned()];
        let mut seed_devices = vec![
            crate::chat_protocol::repository::prelude::CanonicalDeviceIdentity::new(
                actor_did,
                actor_device_id,
            ),
        ];
        if let Some(req_val) = req.migration_reset_request_entry.as_ref() {
            if let (Some(req_did), Some(req_dev)) = (
                req_val
                    .pointer("/signedRequest/body/actorDid")
                    .and_then(Value::as_str),
                req_val
                    .pointer("/signedRequest/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::parse_str(s).ok()),
            ) {
                seed_principals.push(req_did.to_owned());
                seed_devices.push(
                    crate::chat_protocol::repository::prelude::CanonicalDeviceIdentity::new(
                        req_did, req_dev,
                    ),
                );
            }
        }
        for (did, dev) in &req.recipient_devices {
            seed_principals.push(did.clone());
            seed_devices.push(
                crate::chat_protocol::repository::prelude::CanonicalDeviceIdentity::new(
                    did.clone(),
                    *dev,
                ),
            );
        }
        let seed_scope = crate::chat_protocol::repository::prelude::CanonicalLockScope::new(
            seed_principals,
            seed_devices,
        )
        .map_err(|_| sqlx::Error::Protocol("migration lock scope non-canonical".into()))?;
        let discovered_scope =
            crate::chat_protocol::repository::prelude::discover_conversation_event_lock_scope(
                &mut tx,
                req.conversation_id,
                &seed_scope,
                &[],
                false,
            )
            .await
            .map_err(|e| sqlx::Error::Protocol(format!("migration scope discovery failed: {e:?}")))?;
        let event_scope =
            crate::chat_protocol::repository::prelude::lock_conversation_event_scope(
                &mut tx,
                &discovered_scope,
            )
            .await
            .map_err(|e| sqlx::Error::Protocol(format!("migration scope lock failed: {e:?}")))?;

        let locked_head: Option<(String, bool, Option<String>, i64, i64)> = sqlx::query_as(
            "SELECT lifecycle, is_remote, sequencer_ds, sequencer_term, current_generation \
               FROM chat.conversations \
              WHERE conversation_id = $1 \
              FOR UPDATE",
        )
        .bind(req.conversation_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((
            locked_lifecycle,
            locked_is_remote,
            locked_seq_ds,
            locked_seq_term,
            locked_gen,
        )) = locked_head
        else {
            return Err(sqlx::Error::Protocol("conversation vanished".into()));
        };
        if locked_lifecycle != "active" {
            return Err(sqlx::Error::Protocol("conversation not active".into()));
        }
        if locked_is_remote
            && locked_seq_ds
                .as_deref()
                .is_some_and(|ds| crate::identity::dids_equivalent(ds, &sender_canonical))
            && locked_seq_term == new_term_i64
        {
            tx.commit().await?;
            return Ok(());
        }
        if locked_seq_term >= new_term_i64 || locked_gen != prior_gen {
            return Err(sqlx::Error::Protocol("stale migration term or generation".into()));
        }

        // Path 1: Try full clean-graph advancement inside a savepoint so
        // `current_generation`, `chat.generations`, `chat.entries`, and
        // `chat.transitions` advance atomically to `g + 1`.
        let mut clean_graph_advanced = false;
        {
            let mut sp = tx.begin().await?;
            match crate::chat_protocol::repository::remote_prefix::apply_remote_migrated_reset_clean_graph(
                &mut sp,
                req.conversation_id,
                &sender_canonical,
                locked_seq_term,
                stripped_req_entry_bytes.as_deref(),
                &actor_entry_bytes,
                &sequencer_receipt_bytes,
                &event_scope,
            )
            .await
            {
                Ok(()) => {
                    sp.commit().await?;
                    clean_graph_advanced = true;
                }
                Err(err) => {
                    tracing::warn!(
                        conversation_id = %crate::crypto::redact_for_log(&req.conversation_id.to_string()),
                        ?err,
                        "remote migration clean-graph apply fell back to transport mirror update"
                    );
                    sp.rollback().await?;
                }
            }
        }

        // Path 2 fallback: if the local clean graph was behind `prior` or lacked
        // the companion `resetRequestEntry`, atomically flip sequencer ownership
        // (`is_remote`, `sequencer_ds`, `sequencer_term`) while preserving DB FK
        // invariants, and persist the verified `resetActivationEntry` in transport
        // storage + `federation_sync_state`.
        if !clean_graph_advanced {
            let updated = sqlx::query(
                "UPDATE chat.conversations \
                    SET is_remote = TRUE, \
                        sequencer_ds = $2, \
                        sequencer_term = $3 \
                  WHERE conversation_id = $1 \
                    AND lifecycle = 'active' \
                    AND sequencer_term < $3",
            )
            .bind(req.conversation_id)
            .bind(&sender_canonical)
            .bind(new_term_i64)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if updated != 1 {
                return Err(sqlx::Error::Protocol(
                    "migration fallback conversation head CAS conflict".into(),
                ));
            }
        }

        // Update remote-group membership index pointer to the new sequencer.
        sqlx::query(
            "UPDATE chat.remote_group_memberships \
                SET sequencer_did = $2, updated_at = $3 \
              WHERE conversation_id = $1",
        )
        .bind(req.conversation_id)
        .bind(&sender_canonical)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Upsert healthy `federation_sync_state` for the new sequencer.
        sqlx::query(
            "INSERT INTO federation_sync_state \
                (convo_id, sequencer_ds_did, sequencer_term, last_seq, last_epoch, \
                 last_digest, last_reconciled_at, drift_count, updated_at, status) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $7, 'healthy') \
             ON CONFLICT (convo_id, sequencer_ds_did) DO UPDATE SET \
                sequencer_term = EXCLUDED.sequencer_term, \
                last_seq = EXCLUDED.last_seq, \
                last_epoch = EXCLUDED.last_epoch, \
                last_digest = EXCLUDED.last_digest, \
                last_reconciled_at = EXCLUDED.last_reconciled_at, \
                updated_at = EXCLUDED.updated_at \
             WHERE federation_sync_state.status = 'healthy'",
        )
        .bind(req.conversation_id.to_string())
        .bind(&sender_canonical)
        .bind(new_term_i64)
        .bind(seq)
        .bind(successor_gen)
        .bind(&last_digest_hex)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Persist the receipted `resetActivationEntry` into replicated transport
        // storage + recipient grants so local members immediately observe it via
        // `getEntries` whether Path 1 or Path 2 ran.
        use crate::chat_protocol::repository::delivery::{
            insert_transport_entry, TransportEntryInsert,
        };
        let inserted = match insert_transport_entry(
            &mut tx,
            req.conversation_id,
            seq,
            entry_id,
            entry_bytes,
            now,
        )
        .await?
        {
            TransportEntryInsert::Inserted => true,
            TransportEntryInsert::Duplicate => false,
            TransportEntryInsert::Conflict => {
                return Err(sqlx::Error::Protocol(
                    "conflicting replicated migration entry".into(),
                ));
            }
        };
        if inserted {
            let (dids, devices): (Vec<_>, Vec<_>) = req.recipient_devices.iter().cloned().unzip();
            sqlx::query(
                "INSERT INTO chat.group_transport_entry_recipients (conversation_id, seq, user_did, device_id) \
                 SELECT DISTINCT $1, $2, d.user_did, d.device_id \
                   FROM unnest($3::text[], $4::uuid[]) AS r(user_did, device_id) \
                   JOIN chat.devices d USING (user_did, device_id) \
                  WHERE d.status = 'active' AND d.revoked_at IS NULL \
                    AND (EXISTS(SELECT 1 FROM chat.participants p \
                              WHERE p.conversation_id = $1 AND p.user_did = d.user_did \
                                AND p.current_membership AND p.status IN ('pending', 'active')) \
                         OR EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                              WHERE rm.conversation_id = $1 AND rm.user_did = d.user_did \
                                AND rm.status IN ('pending', 'active'))) \
                    AND NOT EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                         WHERE rm.conversation_id = $1 AND rm.user_did = d.user_did \
                           AND rm.status = 'removed')",
            )
            .bind(req.conversation_id)
            .bind(seq)
            .bind(&dids)
            .bind(&devices)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await
    }
    .await;

    if let Err(error) = persist {
        return s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            error.to_string(),
        );
    }

    if let Some(push_client) = &state.push_gateway_client {
        let _ = push_client
            .dispatch_for_local_recipients(
                &state.pool,
                &req.recipient_devices,
                PushWakeDispatch {
                    wake_kind: PushWakeKind::ControlTransition,
                    conversation_id: req.conversation_id,
                    generation: successor_gen,
                    seq,
                    epoch: 0,
                    ciphertext: None,
                },
            )
            .await;
    }

    (StatusCode::OK, Json(json!({ "accepted": true }))).into_response()
}

#[allow(clippy::result_large_err)]
async fn verify_and_wipe_remote_closed_conversation(
    state: &GroupRelayState,
    sequencer_ds: &str,
    req: &DeliverGroupEntryRequest,
    entry_bytes: &[u8],
) -> Result<Vec<(String, Uuid)>, Response> {
    let storage = |error: sqlx::Error| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            error.to_string(),
        )
    };
    let actor_did = req
        .entry
        .pointer("/signedRequest/body/actorDid")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "missing actorDid",
            )
        })?;
    let actor_device_id = req
        .entry
        .pointer("/signedRequest/body/actorDeviceId")
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid actorDeviceId",
            )
        })?;
    let key_id = req
        .entry
        .pointer("/signedRequest/body/keyId")
        .and_then(Value::as_str)
        .ok_or_else(|| s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", "missing keyId"))?;
    let conversation_kind = req
        .entry
        .pointer("/signedRequest/body/conversationKind")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "missing conversationKind",
            )
        })?;
    let terminal_seq = req
        .entry
        .get("seq")
        .and_then(Value::as_i64)
        .filter(|seq| *seq > 0)
        .ok_or_else(|| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid close seq",
            )
        })?;
    // M-F04: DID and device-key resolution needs HTTP and other pooled connections, so it
    // completes before the terminal transaction. Its outcome is consulted only after the
    // retained-redelivery check inside that transaction.
    let resolver = super::resolver::DsResolver::new(
        state.pool.clone(),
        super::resolver::build_resolver_http_client(),
        state.self_did.clone(),
        crate::identity::self_endpoint(),
        None,
        300,
    );
    let proof_check: Result<(), Response> = async {
        if !matches!(conversation_kind, "group" | "channel") {
            return Ok(());
        }
        let proof = req.close_authority.as_ref().ok_or_else(|| {
            s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "group close lacks terminal final-admin authority",
            )
        })?;
        let key_bytes = resolver
            .resolve_i13_receipt_key(sequencer_ds, &proof.key_id)
            .await
            .map_err(lookup_failure)?;
        let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key_bytes)
            .map_err(|error| s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error.to_string()))?;
        proof
            .verify(&key, sequencer_ds, req.conversation_id, &req.entry)
            .map_err(|error| s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error))
    }
    .await;
    // `None`: the actor is homed here and its current key is read under the transaction lock.
    let remote_actor_key: Result<Option<(Vec<u8>, i64)>, Response> = async {
        let actor_home = resolver
            .resolve_authoritative_ds(actor_did)
            .await
            .map_err(lookup_failure)?;
        if crate::identity::dids_equivalent(&actor_home.did, &state.self_did) {
            return Ok(None);
        }
        membership::active_device_key(&state.pool, actor_did, actor_device_id, key_id)
            .await
            .map(Some)
            .map_err(lookup_failure)
    }
    .await;
    let mut tx = state.pool.begin().await.map_err(storage)?;
    crate::chat_protocol::repository::close_terminal::lock_remote_close(
        &mut tx,
        req.conversation_id,
    )
    .await
    .map_err(storage)?;

    let terminal_schema_ready: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_attribute \
          WHERE attrelid = to_regclass('chat.conversation_close_terminal_entries') \
            AND attname = 'source_ds_did' AND NOT attisdropped)",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(storage)?;
    if !terminal_schema_ready {
        return Err(s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "MailboxNotProvisioned",
            "remote terminal authority storage is not provisioned",
        ));
    }
    let recorded: Option<(Vec<u8>, Option<String>)> = sqlx::query_as(
        "SELECT terminal.entry_bytes, terminal.source_ds_did \
           FROM chat.conversation_close_terminal_entries terminal \
           JOIN chat.events event USING (event_position) \
          WHERE event.event_kind = 'conversationClosed' \
            AND convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId' = $1 \
          ORDER BY event.event_position DESC LIMIT 1",
    )
    .bind(req.conversation_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(storage)?;
    if let Some((recorded_entry, recorded_source)) = recorded {
        if recorded_entry == entry_bytes
            && recorded_source
                .as_deref()
                .is_some_and(|source| crate::identity::dids_equivalent(source, sequencer_ds))
        {
            // An identical redelivery has no append, wipe, or repeated push effects.
            return Ok(Vec::new());
        }
        return Err(s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "terminal close differs from this home's retained authority",
        ));
    }

    let convo_row: Option<(bool, Option<String>, i64, i64, String)> = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, current_generation, current_state_version, kind \
           FROM chat.conversations WHERE conversation_id = $1 FOR UPDATE",
    )
    .bind(req.conversation_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(storage)?;
    if let Some((is_remote, stored_sequencer, _, _, kind)) = &convo_row {
        if !is_remote
            || kind != conversation_kind
            || stored_sequencer
                .as_deref()
                .is_none_or(|source| !crate::identity::dids_equivalent(source, sequencer_ds))
        {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller is not the stored sequencer of this remote conversation",
            ));
        }
        if kind == "direct" {
            let active_participant: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM chat.participants \
                  WHERE conversation_id = $1 AND user_did = $2 \
                    AND current_membership AND status IN ('pending', 'active'))",
            )
            .bind(req.conversation_id)
            .bind(actor_did)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
            if !active_participant {
                return Err(s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "close actor is not a current direct participant",
                ));
            }
        }
    } else {
        // Transport-only C33 homes have no conversation row. Their retained pair
        // and coordinator are the authority; a terminal event cannot create it.
        let inboxes: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT coordinator_did, sender_did, recipient_did, status \
               FROM chat.direct_request_transport_inbox \
              WHERE conversation_id = $1 ORDER BY delivery_id FOR UPDATE",
        )
        .bind(req.conversation_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage)?;
        if inboxes.is_empty() {
            return Err(s2s_err(
                StatusCode::NOT_FOUND,
                "ConversationNotFound",
                "close has no retained conversation or direct-request authority",
            ));
        }
        if conversation_kind != "direct"
            || inboxes
                .iter()
                .any(|(coordinator, sender, recipient, status)| {
                    !crate::identity::dids_equivalent(coordinator, sequencer_ds)
                        || (actor_did != sender && actor_did != recipient)
                        || !matches!(status.as_str(), "pending" | "accepted")
                })
        {
            return Err(s2s_err(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                "caller or actor is outside the retained C33 pair",
            ));
        }
    }

    proof_check?;
    let (signing_public_key, auth_generation) = match remote_actor_key? {
        Some(remote) => remote,
        None => {
            let key: Option<(Vec<u8>, i64)> = sqlx::query_as(
                "SELECT k.signing_public_key, d.auth_generation \
                   FROM chat.devices d JOIN chat.device_keys k USING (user_did, device_id) \
                  WHERE d.user_did = $1 AND d.device_id = $2 AND k.key_id = $3 \
                    AND d.status = 'active' AND d.revoked_at IS NULL AND k.revoked_at IS NULL \
                    AND k.enrollment_auth_generation <= d.auth_generation \
                    AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                         WHERE newer.user_did = d.user_did AND newer.device_id = d.device_id \
                           AND newer.enrollment_auth_generation <= d.auth_generation \
                           AND newer.enrollment_auth_generation > k.enrollment_auth_generation) \
                  FOR SHARE OF d, k",
            )
            .bind(actor_did)
            .bind(actor_device_id)
            .bind(key_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage)?;
            key.ok_or_else(|| {
                s2s_err(
                    StatusCode::FORBIDDEN,
                    "NotAuthorized",
                    "close actor device or key is inactive, revoked, or superseded",
                )
            })?
        }
    };
    let mut actor_entry: Value = serde_json::from_slice(entry_bytes).map_err(|error| {
        s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            format!("invalid close entry JSON: {error}"),
        )
    })?;
    let actor_fields = actor_entry.as_object_mut().ok_or_else(|| {
        s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "close entry is not an object",
        )
    })?;
    if actor_fields
        .remove("sequencerReceipt")
        .is_some_and(|receipt| !receipt.is_object())
    {
        return Err(s2s_err(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "close sequencerReceipt is not an object",
        ));
    }
    let actor_entry_bytes = serde_json::to_vec(&actor_entry).map_err(|error| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            error.to_string(),
        )
    })?;
    let control_entry = crate::chat_protocol::transcript::decode_and_verify_control_entry(
        &actor_entry_bytes,
        &signing_public_key,
    )
    .map_err(|error| {
        s2s_err(
            StatusCode::UNAUTHORIZED,
            "InvalidSignature",
            format!("invalid close: {error:?}"),
        )
    })?;
    let verified_close = control_entry.mutation();
    let close = match verified_close.projection() {
        crate::chat_protocol::transcript::VerifiedMutationProjection::ConversationClose(close) => {
            close
        }
        _ => {
            return Err(s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "expected conversationClose",
            ))
        }
    };
    let prior = crate::chat_protocol::state_machine::closed_coordinate(&close.prior()).map_err(
        |error| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("{error:?}"),
            )
        },
    )?;
    let retired = crate::chat_protocol::state_machine::closed_coordinate(&close.retired())
        .map_err(|error| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("{error:?}"),
            )
        })?;
    let expected_retired = crate::chat_protocol::state_machine::retired_coordinate(&prior)
        .map_err(|error| {
            s2s_err(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                format!("{error:?}"),
            )
        })?;
    if prior.conversation_id() != req.conversation_id.as_bytes()
        || retired.conversation_id() != req.conversation_id.as_bytes()
        || prior.generation() != req.generation as u64
        || verified_close.auth_generation() != auth_generation as u64
        || prior.lifecycle() != crate::chat_protocol::snapshot::PublicGroupSnapshotLifecycle::Active
        || retired != expected_retired
    {
        return Err(s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "close coordinates or device generation are not current authority",
        ));
    }
    if let Some((_, _, generation, state_version, _)) = &convo_row {
        if prior.generation() < *generation as u64
            || (prior.generation() == *generation as u64
                && prior.state_version() < *state_version as u64)
        {
            return Err(s2s_err(
                StatusCode::CONFLICT,
                "StaleCoordinates",
                "close predates the mirror",
            ));
        }
    }

    let (recipient_dids, recipient_devices): (Vec<_>, Vec<_>) =
        req.recipient_devices.iter().cloned().unzip();
    let audience: Vec<(String, Uuid)> = if convo_row.is_some() {
        sqlx::query_as(
            "SELECT DISTINCT r.user_did, r.device_id \
               FROM unnest($2::text[], $3::uuid[]) r(user_did, device_id) \
               JOIN chat.devices d USING (user_did, device_id) \
              WHERE d.status = 'active' AND d.revoked_at IS NULL \
                AND ((EXISTS(SELECT 1 FROM chat.participants p \
                       WHERE p.conversation_id = $1 AND p.user_did = r.user_did \
                         AND p.ds_did IS NULL) \
                      AND (EXISTS(SELECT 1 FROM chat.member_devices m \
                            WHERE m.conversation_id = $1 AND m.user_did = r.user_did \
                              AND m.device_id = r.device_id) \
                           OR EXISTS(SELECT 1 FROM chat.participants p \
                            WHERE p.conversation_id = $1 AND p.user_did = r.user_did \
                              AND p.current_membership))) \
                     OR EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                          WHERE rm.conversation_id = $1 AND rm.user_did = r.user_did \
                            AND rm.status IN ('pending', 'active'))) \
                AND NOT EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                     WHERE rm.conversation_id = $1 AND rm.user_did = r.user_did \
                       AND rm.status = 'removed') \
              ORDER BY r.user_did, r.device_id",
        )
        .bind(req.conversation_id)
        .bind(&recipient_dids)
        .bind(&recipient_devices)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage)?
    } else {
        sqlx::query_as(
            "SELECT DISTINCT r.user_did, r.device_id \
               FROM unnest($2::text[], $3::uuid[]) r(user_did, device_id) \
               JOIN chat.devices d USING (user_did, device_id) \
              WHERE d.status = 'active' AND d.revoked_at IS NULL \
                AND EXISTS(SELECT 1 FROM chat.direct_request_transport_inbox inbox \
                     WHERE inbox.conversation_id = $1 \
                       AND ((inbox.recipient_did = r.user_did AND inbox.recipient_device_id = r.device_id) \
                         OR (inbox.sender_did = r.user_did AND inbox.sender_device_id = r.device_id))) \
              ORDER BY r.user_did, r.device_id",
        )
        .bind(req.conversation_id)
        .bind(&recipient_dids)
        .bind(&recipient_devices)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage)?
    };
    let audience: Vec<(String, Uuid)> = if conversation_kind == "channel"
        && req.channel_broadcast == Some(true)
        && audience.is_empty()
    {
        let default_level = crate::push_gateway::client::default_channel_push_level(
            req.channel_member_count.unwrap_or(0),
        )
        .as_str();
        sqlx::query_as(
            "SELECT DISTINCT d.user_did, d.device_id \
                   FROM chat.devices d \
                   LEFT JOIN chat.channel_push_subscriptions sub \
                     ON sub.user_did = d.user_did \
                    AND sub.device_id = d.device_id \
                    AND sub.conversation_id = $1 \
                  WHERE d.status = 'active' AND d.revoked_at IS NULL \
                    AND COALESCE(sub.level, $2) = 'all' \
                    AND (EXISTS(SELECT 1 FROM chat.application_intervals ai \
                                 WHERE ai.conversation_id = $1 \
                                   AND ai.recipient_did = d.user_did \
                                   AND ai.recipient_device_id = d.device_id) \
                         OR EXISTS(SELECT 1 FROM chat.remote_group_memberships rm \
                                    WHERE rm.conversation_id = $1 \
                                      AND rm.user_did = d.user_did \
                                      AND rm.status IN ('pending', 'active'))) \
                  ORDER BY 1, 2",
        )
        .bind(req.conversation_id)
        .bind(default_level)
        .fetch_all(&mut *tx)
        .await
        .map_err(storage)?
    } else {
        audience
    };
    let proof_bytes = req
        .close_authority
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|error| s2s_err(StatusCode::BAD_REQUEST, "InvalidRequest", error.to_string()))?;
    crate::chat_protocol::repository::close_terminal::append_remote_close_event(
        &mut tx,
        req.conversation_id,
        sequencer_ds,
        proof_bytes.as_deref(),
        conversation_kind,
        terminal_seq,
        &audience,
        &req.entry,
        crate::sim_hooks::current_utc(),
    )
    .await
    .map_err(|error| {
        s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            format!("{error:?}"),
        )
    })?;
    if let Some((_, _, generation, state_version, _)) = convo_row {
        sqlx::query("SELECT chat.open_conversation_wipe_scope()")
            .execute(&mut *tx)
            .await
            .map_err(storage)?;
        sqlx::query(
            "UPDATE chat.conversations SET lifecycle = 'superseded', close_transition_id = $2, \
                    close_generation = $3, close_state_version = $4, close_seq = $5, closed_at = $6 \
              WHERE conversation_id = $1",
        )
        .bind(req.conversation_id)
        .bind(Uuid::from_bytes(*close.transition_id().as_bytes()))
        .bind(generation)
        .bind(state_version)
        .bind(terminal_seq)
        .bind(crate::sim_hooks::current_utc())
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    }
    let wiped: bool =
        sqlx::query_scalar("SELECT chat.wipe_closed_conversation_operational_rows($1)")
            .bind(req.conversation_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(storage)?;
    if !wiped {
        return Err(s2s_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "authorized close was not wiped",
        ));
    }
    // The remote-group index ends with the conversation; Welcome markers cascade.
    sqlx::query("DELETE FROM chat.remote_group_memberships WHERE conversation_id = $1")
        .bind(req.conversation_id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    sqlx::query("DELETE FROM chat.remote_lifecycle_recovery_bindings WHERE conversation_id=$1")
        .bind(req.conversation_id)
        .execute(&mut *tx)
        .await
        .map_err(storage)?;
    tx.commit().await.map_err(storage)?;
    Ok(audience)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim_hooks::{scope_ds_clock, ManualDsClock};
    use axum::{body::Body, http::Request};

    #[test]
    fn group_relay_secret_rejects_an_empty_configuration() {
        assert_eq!(
            nonempty_group_relay_secret("relay-secret".to_owned()).as_deref(),
            Some("relay-secret")
        );
        assert_eq!(nonempty_group_relay_secret(String::new()), None);
    }

    #[tokio::test]
    async fn production_constructor_wires_the_lifecycle_runtime() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/group_relay_wiring_test")
            .unwrap();
        let runtime = Arc::new(
            crate::handlers::chat::ChatRuntime::from_env(Arc::new(crate::realtime::SseState::new(
                8,
            )))
            .unwrap(),
        );
        let state = GroupRelayState::for_production(
            pool,
            "did:web:sequencer.example".to_owned(),
            None,
            None,
            Arc::clone(&runtime),
        );
        assert!(Arc::ptr_eq(
            state.chat_runtime.as_ref().expect("lifecycle runtime"),
            &runtime
        ));
        assert!(
            include_str!("../main.rs").contains("GroupRelayState::for_production("),
            "the process router must use the constructor that wires lifecycle sequencing"
        );
    }

    /// MLS-R3-04: a sequencer's `relayGroupMutation` answer is collected within
    /// its budget whether it declares an oversized length or streams one
    /// chunked, and an error body within 16 KiB. Each oversized body is
    /// otherwise valid, so the unbounded read accepted it.
    #[tokio::test]
    async fn an_oversized_sequencer_answer_is_refused_before_it_is_buffered() {
        fn padded_entry(pad: usize) -> String {
            format!(r#"{{"entry":{{"pad":"{}"}}}}"#, "a".repeat(pad))
        }
        const METHOD: &str = "/xrpc/blue.catbird.mlsDS.relayGroupMutation";
        crate::federation::open_federation_for_test();
        let router = Router::new()
            .route(
                &format!("/small{METHOD}"),
                post(|| async { padded_entry(0) }),
            )
            .route(
                &format!("/declared{METHOD}"),
                post(|| async { padded_entry(RELAY_GROUP_MUTATION_RESPONSE_MAX_BYTES) }),
            )
            .route(
                &format!("/chunked{METHOD}"),
                post(|| async {
                    let mebibyte = Bytes::from(vec![b'a'; 1 << 20]);
                    let chunks = std::iter::once(Bytes::from_static(br#"{"entry":{"pad":""#))
                        .chain(std::iter::repeat_n(mebibyte, 17))
                        .chain(std::iter::once(Bytes::from_static(br#""}}"#)));
                    Body::from_stream(futures::stream::iter(chunks.map(Ok::<_, std::io::Error>)))
                }),
            )
            .route(
                &format!("/error{METHOD}"),
                post(|| async {
                    let pad = "a".repeat(ERROR_RESPONSE_MAX_BYTES);
                    let body = format!(r#"{{"error":"BlockedRelationship","message":"{pad}"}}"#);
                    (StatusCode::FORBIDDEN, body)
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://relay-mutation.invalid:{}", addr.port());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let request = RelayGroupMutationRequest {
            conversation_id: Uuid::new_v4(),
            endpoint: "blue.catbird.chat.sendMessage".to_owned(),
            actor_did: "did:web:relay-actor.example.com".to_owned(),
            actor_device_id: Uuid::new_v4(),
            signed_request: json!({}),
            signed_request_bytes: None,
            delegation_token: None,
        };
        let relay = |path: &str| {
            let destination = ValidatedRemoteDestination {
                url: format!("{base}/{path}").parse().unwrap(),
                host: "relay-mutation.invalid".to_owned(),
                addrs: vec![addr],
            };
            let request = request.clone();
            async move {
                relay_group_mutation_to_sequencer(
                    &destination,
                    "did:web:relay-home.example.com",
                    "did:web:relay-sequencer.example.com",
                    b"relay-budget-secret",
                    &request,
                )
                .await
            }
        };

        assert!(relay("small").await.is_ok());
        for path in ["declared", "chunked", "error"] {
            match relay(path).await {
                Err(GroupRelayError::Unavailable(message)) => {
                    assert!(message.contains("exceeding limit"), "{path}: {message}")
                }
                other => panic!("{path}: {other:?}"),
            }
        }
        server.abort();
    }

    /// A sequencer that rate-limits (429) or fails (5xx) a relayed operation
    /// decided nothing: the client gets its endpoint's declared retryable 503
    /// with `Retry-After: 5`, and an accept's exported package is kept. Any
    /// other 4xx is the sequencer's definitive refusal.
    #[test]
    fn a_sequencer_429_or_5xx_is_unavailable_and_its_4xx_definitive() {
        use crate::chat_protocol::error::{ChatEndpoint, ChatProtocolErrorCode};
        let body = br#"{"error":"RateLimited","message":"slow down"}"#;
        for status in [429, 500, 503] {
            let failure = GroupRelayError::from_response(status, body);
            assert!(
                matches!(failure, GroupRelayError::Unavailable(_)),
                "{status}: {failure:?}"
            );
            assert!(
                !failure.is_destination_transport_failure(),
                "HTTP {status} from a reachable sequencer must not invalidate its cached destination"
            );
            let response = failure
                .into_failure(ChatEndpoint::SubmitTransition)
                .into_response();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
                Some("5")
            );
        }
        assert!(
            GroupRelayError::Unavailable(
                "relayGroupMutation POST failed: connection refused".to_owned()
            )
            .is_destination_transport_failure(),
            "transport POST failure should invalidate cached sequencer destination"
        );
        assert!(
            !GroupRelayError::Internal("db error".to_owned()).is_destination_transport_failure()
        );
        assert!(matches!(
            GroupRelayError::from_response(403, br#"{"error":"NotAuthorized"}"#),
            GroupRelayError::Rejected(ChatProtocolErrorCode::NotAuthorized)
        ));
        assert!(matches!(
            GroupRelayError::from_response(302, b""),
            GroupRelayError::Rejected(ChatProtocolErrorCode::InvalidRequest)
        ));
    }

    #[tokio::test]
    async fn another_peer_hmac_cannot_forge_the_caller_did() {
        crate::federation::open_federation_for_test();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/group_hmac_forgery_test")
            .unwrap();
        let state = GroupRelayState::for_test(
            pool,
            "did:web:target.example".to_string(),
            b"target-test-secret",
            None,
        );
        let body = b"{}";
        let caller = "did:web:trusted-sequencer.example";
        let method = "blue.catbird.mlsDS.deliverGroupEntry";
        let mut headers = HeaderMap::new();
        headers.insert(S2S_CALLER_DID_HEADER, caller.parse().unwrap());
        headers.insert(
            S2S_TARGET_DID_HEADER,
            "did:web:target.example".parse().unwrap(),
        );
        headers.insert(
            S2S_MAC_HEADER,
            compute_s2s_mac(
                b"another-peer-test-secret",
                caller,
                "did:web:target.example",
                method,
                body,
            )
            .parse()
            .unwrap(),
        );

        let response = verify_s2s_caller(&state, &headers, method, body)
            .await
            .expect_err("another peer's secret must not authenticate a forged caller DID");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    use tower::ServiceExt;

    #[tokio::test]
    async fn group_relay_handler_keeps_state_clock_across_awaits() {
        let now = chrono::DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/group_clock_test")
            .unwrap();
        let state = GroupRelayState::for_test(
            pool,
            "did:web:group-clock.test".to_string(),
            b"group-clock-secret",
            None,
        )
        .with_clock(Arc::new(ManualDsClock::new(now)));
        let router = Router::new()
            .route(
                "/clock",
                post(ClockScoped(|| async {
                    let before = crate::sim_hooks::current_utc();
                    tokio::task::yield_now().await;
                    assert_eq!(crate::sim_hooks::current_utc(), before);
                    before.timestamp_millis().to_string()
                })),
            )
            .with_state(state);
        let request = Request::builder()
            .method("POST")
            .uri("/clock")
            .body(Body::empty())
            .unwrap();
        let ambient = Arc::new(ManualDsClock::new(now + chrono::Duration::days(1)));
        let response = scope_ds_clock(ambient, router.oneshot(request))
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            bytes.as_ref(),
            now.timestamp_millis().to_string().as_bytes()
        );
    }
}

#[cfg(all(test, feature = "test-support", feature = "sim"))]
#[path = "group_relay_security_tests.rs"]
mod security_tests;

#[cfg(all(test, feature = "test-support", feature = "sim"))]
#[path = "s2s_stream_tests.rs"]
mod s2s_stream_tests;
