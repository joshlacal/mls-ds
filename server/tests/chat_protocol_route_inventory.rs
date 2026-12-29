//! Database-free route inventory for the frozen `blue.catbird.chat.*` surface.
//!
//! This target is intentionally an integration test: the library is compiled
//! without `cfg(test)`, so the routes that are already backed by production
//! compositors exercise those handlers rather than the unit-test-only stub
//! branch in `handlers/chat/mod.rs`.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, Once},
};

use axum::{
    body::Body,
    extract::{ConnectInfo, FromRef},
    http::{Request, StatusCode},
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use catbird_server::{
    chat_protocol::error::ChatEndpoint,
    handlers::chat::{chat_router, ChatRuntime},
    realtime::SseState,
    storage::DbPool,
};
use p256::ecdsa::SigningKey;
use serde_json::Value;
use tower::ServiceExt;

#[derive(Clone)]
struct TestState {
    pool: DbPool,
    runtime: Arc<ChatRuntime>,
}

impl FromRef<TestState> for DbPool {
    fn from_ref(state: &TestState) -> Self {
        state.pool.clone()
    }
}

impl FromRef<TestState> for Arc<ChatRuntime> {
    fn from_ref(state: &TestState) -> Self {
        state.runtime.clone()
    }
}

fn runtime(cutover_enabled: bool) -> Arc<ChatRuntime> {
    static INIT: Once = Once::new();
    static LOCK: Mutex<()> = Mutex::new(());
    INIT.call_once(|| {
        let key = SigningKey::from_bytes((&[0x5a_u8; 32]).into()).expect("signing key");
        std::env::set_var("CHAT_NEST_ISSUER", "did:web:api.catbird.blue");
        std::env::set_var("CHAT_NEST_AUDIENCE", "did:web:chat.catbird.blue");
        std::env::set_var("CHAT_NEST_KEY_ID", "route-inventory");
        std::env::set_var(
            "CHAT_NEST_VERIFYING_KEY",
            STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()),
        );
        std::env::set_var("CHAT_INSTANCE_ID", "018f3f6a-7b2c-4d91-8a5e-0f123456789a");
        std::env::set_var("CHAT_EXTERNAL_BASE", "https://chat.example.net");
        std::env::set_var("CHAT_CURSOR_KEY_ID", URL_SAFE_NO_PAD.encode([0x11_u8; 32]));
        std::env::set_var(
            "CHAT_CURSOR_SEALING_SECRET",
            URL_SAFE_NO_PAD.encode([0x22_u8; 32]),
        );
        std::env::set_var(
            "CHAT_SUBSCRIPTION_ENDPOINT",
            "wss://chat.example.net/xrpc/blue.catbird.chat.subscribeEvents",
        );
    });
    let _guard = LOCK.lock().expect("runtime env lock");
    std::env::set_var(
        "CHAT_CUTOVER_ENABLED",
        if cutover_enabled { "true" } else { "false" },
    );
    let runtime = ChatRuntime::from_env(Arc::new(SseState::new(64)));
    std::env::remove_var("CHAT_CUTOVER_ENABLED");
    Arc::new(runtime.expect("clean-chat runtime"))
}

fn router(cutover_enabled: bool) -> Router {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://127.0.0.1/clean_chat_route_inventory")
        .expect("lazy pool");
    chat_router::<TestState>().with_state(TestState {
        pool,
        runtime: runtime(cutover_enabled),
    })
}

fn is_get(endpoint: ChatEndpoint) -> bool {
    matches!(
        endpoint,
        ChatEndpoint::GetConversationState
            | ChatEndpoint::GetConversations
            | ChatEndpoint::GetDeviceKey
            | ChatEndpoint::GetDevices
            | ChatEndpoint::GetDirectRequestOutcome
            | ChatEndpoint::GetEntries
            | ChatEndpoint::GetInviteLinkPreview
            | ChatEndpoint::GetLeafRecoveryInbox
            | ChatEndpoint::GetOwnDevices
            | ChatEndpoint::GetPendingWelcomes
            | ChatEndpoint::GetRatchetTree
            | ChatEndpoint::GetConversationRoster
            | ChatEndpoint::GetChannelArchiveToken
            | ChatEndpoint::ListInviteLinks
            | ChatEndpoint::ListJoinRequests
            | ChatEndpoint::ListOwnJoinRequests
            | ChatEndpoint::SubscribeEvents
    )
}

#[tokio::test]
async fn every_clean_endpoint_is_registered_and_cutover_gated() {
    for endpoint in ChatEndpoint::ALL {
        let method = if is_get(*endpoint) { "GET" } else { "POST" };
        let body = if *endpoint == ChatEndpoint::GetSubscriptionTicket {
            Body::from(
                r#"{"inventorySessionId":"00000000-0000-4000-8000-000000000001","eventCursor":"route-test"}"#,
            )
        } else {
            Body::empty()
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("/xrpc/{}", endpoint.nsid()))
            .header("content-type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 1], 12345))));
        let request = request.body(body).expect("request");
        let response = router(false)
            .oneshot(request)
            .await
            .expect("route response");
        let (status, expected_error) = match endpoint {
            ChatEndpoint::AcceptConversation => (StatusCode::BAD_REQUEST, "InvalidRequest"),
            ChatEndpoint::GetInviteLinkPreview => (
                StatusCode::SERVICE_UNAVAILABLE,
                "FederationRelayUnavailable",
            ),
            ChatEndpoint::RequestWorkspaceAdmission => {
                (StatusCode::SERVICE_UNAVAILABLE, "AdmissionUnavailable")
            }
            _ => (StatusCode::BAD_REQUEST, "CutoverRequired"),
        };
        assert_eq!(
            response.status(),
            status,
            "{} must be reachable with its declared method",
            endpoint.nsid()
        );
        if *endpoint == ChatEndpoint::SubscribeEvents {
            continue;
        }
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!(
                "{} returned non-JSON body {:?}: {error}",
                endpoint.nsid(),
                bytes
            )
        });
        assert_eq!(body["error"], expected_error, "{}", endpoint.nsid());
    }
}

#[tokio::test]
async fn clean_endpoint_method_mismatch_is_not_silently_accepted() {
    for endpoint in ChatEndpoint::ALL {
        let method = if is_get(*endpoint) { "POST" } else { "GET" };
        let request = Request::builder()
            .method(method)
            .uri(format!("/xrpc/{}", endpoint.nsid()))
            .body(Body::empty())
            .expect("request");
        let response = router(false)
            .oneshot(request)
            .await
            .expect("route response");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{} must reject the opposite HTTP method",
            endpoint.nsid()
        );
    }
}

#[tokio::test]
async fn invite_preview_validates_query_without_authentication() {
    let request = Request::builder()
        .method("GET")
        .uri("/xrpc/blue.catbird.chat.getInviteLinkPreview")
        .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 1], 12345))))
        .body(Body::empty())
        .expect("request");
    let response = router(true).oneshot(request).await.expect("route response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    let body: Value = serde_json::from_slice(&bytes).expect("XRPC error body");
    assert_eq!(body["error"], "InvalidRequest");
}

#[tokio::test]
async fn leave_and_invite_list_routes_require_authentication_before_database_work() {
    use ChatEndpoint::{ListInviteLinks, ListJoinRequests, ListOwnJoinRequests, RequestLeave};

    let device_query = "?actorDeviceId=00000000-0000-4000-8000-000000000001";
    let room_query = format!("{device_query}&conversationId=00000000-0000-4000-8000-000000000002");
    let router = router(true);
    for (method, endpoint, query) in [
        ("POST", RequestLeave, ""),
        ("GET", ListInviteLinks, &room_query),
        ("GET", ListJoinRequests, &room_query),
        ("GET", ListOwnJoinRequests, device_query),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("/xrpc/{}{query}", endpoint.nsid()))
            .body(Body::empty())
            .expect("request");
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("route response");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{}",
            endpoint.nsid()
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let body: Value = serde_json::from_slice(&bytes).expect("XRPC error body");
        assert_eq!(body["error"], "NotAuthorized", "{}", endpoint.nsid());
    }
}
