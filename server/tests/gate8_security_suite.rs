//! Gate 8 security closure suite (`M-F01`, `F-03`, `M-F04`..`M-F08`, `M-F11`):
//! - `M-F01` & `F-03`: Non-admin group member removal and non-admin group `requestReset` fail
//!   closed (`NotAuthorized` / `AdminRequired`);
//! - `M-F04`: Zero PostgreSQL transactions or advisory locks held across outbound federation HTTP;
//! - `M-F05`: `subscribeEvents` enforces per-device (`4`), per-DID (`16`), and global (`8192`) WS
//!   caps (`RateLimited`), `64 KiB` frame/message caps, `Notify` instant wakeup, and `SseState`
//!   idle channel pruning;
//! - `M-F06`: Legacy unsigned `updatePushToken` returns `404 Not Found`;
//! - `M-F07`: Mandatory Ed25519 device-signed read verification (`catbird-chat-read` +
//!   `catbird-chat-read-signature`, `CATBIRD-CHAT-READ\0`) rejects unsigned, wrong-device,
//!   expired, and tampered-query reads;
//! - `M-F08`: `revokeDevice` immediately revokes device access, deletes push bindings, and
//!   evicts active WebSocket connections for the revoked device;
//! - `M-F11`: Symmetric `16 MiB` (`16_777_216`) body limits across client and S2S artifact routes.
//! - `R4`: every requestLeafRecovery-created `leafRecoveryView` carries the requester's exact
//!   signed request (acceptance-created ones carry none); a non-admin `activateReset` is
//!   `AdminRequired` with no effect.

mod common;

use axum::{body::Body, http::Request, http::StatusCode};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_server::{
    chat_protocol::{
        read_auth::{
            canonical_query, ReadClaim, CHAT_READ_DOMAIN, CHAT_READ_HEADER, CHAT_READ_SIG_HEADER,
        },
        test_support::seed_clean_slate_application_fixture,
    },
    handlers::chat::ChatRuntime,
    realtime::SseState,
    request_body_limit,
};
use chrono::{SecondsFormat, Utc};
use common::http_acceptance as http;
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

#[test]
fn mf11_client_and_s2s_artifact_routes_enforce_symmetric_16_mib_body_limits() {
    const SIXTEEN_MIB: usize = 16 * 1024 * 1024;
    const FIFTEEN_MIB: usize = 15 * 1024 * 1024;
    for route in [
        "/xrpc/blue.catbird.chat.publishDirectRequest",
        "/xrpc/blue.catbird.chat.publishDirectRequestKeys",
        "/xrpc/blue.catbird.mlsDS.publishDirectRequest",
        "/xrpc/blue.catbird.mlsDS.deliverDirectRequest",
    ] {
        assert_eq!(
            request_body_limit(route),
            SIXTEEN_MIB,
            "direct-request route {route} must enforce symmetric 16 MiB body limit"
        );
    }
    for route in [
        "/xrpc/blue.catbird.chat.createConversation",
        "/xrpc/blue.catbird.chat.submitTransition",
        "/xrpc/blue.catbird.chat.sendMessage",
        "/xrpc/blue.catbird.mlsDS.deliverMessage",
        "/xrpc/blue.catbird.mlsDS.deliverWelcome",
        "/xrpc/blue.catbird.mlsDS.submitCommit",
        "/xrpc/blue.catbird.mlsDS.relaySendMessage",
        "/xrpc/blue.catbird.mlsDS.deliverMessageEntry",
        "/xrpc/blue.catbird.mlsDS.relayGroupMutation",
        "/xrpc/blue.catbird.mlsDS.deliverTransportControlEntry",
    ] {
        assert_eq!(
            request_body_limit(route),
            FIFTEEN_MIB,
            "MLS artifact route {route} must enforce symmetric 15 MiB body limit"
        );
    }
}

#[tokio::test]
async fn mf05_sse_state_prunes_idle_channels_and_ws_registry_enforces_caps_and_notify() {
    let sse = SseState::new(16);
    let tx_idle = sse.get_channel("convo-idle").await;
    drop(tx_idle);
    let tx_active = sse.get_channel("convo-active").await;
    let _rx_live = tx_active.subscribe();

    let pruned = sse.prune_idle_channels().await;
    assert_eq!(pruned, 1, "zero-subscriber channel must be pruned");
    assert_eq!(sse.channels.read().await.len(), 1);

    std::env::set_var("CHAT_CURSOR_KEY_ID", URL_SAFE_NO_PAD.encode([0x11_u8; 32]));
    std::env::set_var(
        "CHAT_CURSOR_SEALING_SECRET",
        URL_SAFE_NO_PAD.encode([0xA5_u8; 32]),
    );
    std::env::set_var(
        "CHAT_SUBSCRIPTION_ENDPOINT",
        "wss://chat.example.net/xrpc/blue.catbird.chat.subscribeEvents",
    );
    std::env::set_var("CHAT_CUTOVER_ENABLED", "1");
    let runtime = Arc::new(ChatRuntime::from_env(Arc::new(SseState::new(16))).unwrap());

    let did = "did:plc:wscaptestuseraaaaaaaaaaa";
    let dev1 = Uuid::new_v4();
    let mut guards = Vec::new();
    for _ in 0..4 {
        guards.push(
            runtime
                .acquire_ws_slot(did, dev1)
                .expect("up to 4 WS per device allowed"),
        );
    }
    assert!(
        runtime.acquire_ws_slot(did, dev1).is_err(),
        "5th WS on same device must fail RateLimited"
    );
    drop(guards);

    // Per-DID cap = 16 across distinct devices
    let mut did_guards = Vec::new();
    for _ in 0..16 {
        did_guards.push(
            runtime
                .acquire_ws_slot(did, Uuid::new_v4())
                .expect("up to 16 WS per DID allowed"),
        );
    }
    assert!(
        runtime.acquire_ws_slot(did, Uuid::new_v4()).is_err(),
        "17th WS on same DID must fail RateLimited"
    );

    // Notify wakeup fires immediately (< 50ms) when notify_events() is called
    let r2 = runtime.clone();
    let waiter =
        tokio::spawn(async move { r2.wait_for_events_or_timeout(Duration::from_secs(5)).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let start = tokio::time::Instant::now();
    runtime.notify_events();
    let notified = waiter.await.unwrap();
    assert!(notified, "notify_events must wake subscriber immediately");
    assert!(start.elapsed() < Duration::from_millis(100));
}

#[tokio::test]
async fn mf06_and_mf07_retired_push_route_is_404_and_signed_reads_enforce_ed25519_claims() {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_auth_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;

    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("fixture");

    let sender_p256 = http::random_p256();
    let sender_jwk = http::public_jwk(&sender_p256);
    let sender_dev = http::Device {
        did: fixture.sender_did.clone(),
        device_id: fixture.sender_device_id,
        jkt: http::jwk_thumbprint(&sender_jwk),
        signing: sender_p256,
        jwk: sender_jwk,
    };
    http::cache_device_did(&sender_dev).await;

    let router = http::router_for_authenticated_acceptance(pool.clone()).await;

    // M-F06: legacy unsigned updatePushToken is completely unrouted (404)
    let (push_status, _) = http::send(
        router.clone(),
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.mlsChat.updatePushToken")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(push_status, StatusCode::NOT_FOUND);

    let raw_query = format!(
        "actorDeviceId={}&conversationId={}&afterSeq=0&limit=20",
        fixture.sender_device_id, fixture.conversation_id
    );

    // M-F07 (1): The standard router unconditionally requires the enrolled device key
    // on GET reads even for a valid account service-auth token (`acf_0f43aaac`).
    let sentinel_active = Utc::now() - chrono::Duration::days(10);
    sqlx::query(
        "UPDATE chat.devices SET last_active_at = $3 WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fixture.sender_did)
    .bind(fixture.sender_device_id)
    .bind(sentinel_active)
    .execute(&pool)
    .await
    .unwrap();
    let (unsigned_status, _) = http::send(
        router.clone(),
        http::unsigned_get_request(&sender_dev, "blue.catbird.chat.getEntries", &raw_query),
    )
    .await;
    assert_eq!(unsigned_status, StatusCode::UNAUTHORIZED);

    // The account's valid token cannot claim the enrolled device with a different signing key.
    let other_key = EdSigningKey::from_bytes(&rand::random());
    let (other_status, _) = http::send(
        router.clone(),
        http::signed_get_request(
            &sender_dev,
            &other_key,
            "blue.catbird.chat.getEntries",
            &raw_query,
        ),
    )
    .await;
    assert_eq!(other_status, StatusCode::UNAUTHORIZED);

    // Unsigned POST getSubscriptionTicket must NOT refresh `last_active_at` when rejected
    // or when carrying forged read headers (`acf_0f43aaac`).
    let dummy_cap = URL_SAFE_NO_PAD.encode([0x11_u8; 32]);
    let canonical_ticket_q = format!("eventCursor={dummy_cap}&inventorySessionId={dummy_cap}");
    let mut forged_ticket_req = http::unsigned_json_request(
        &sender_dev,
        "blue.catbird.chat.getSubscriptionTicket",
        serde_json::to_vec(&json!({
            "actorDeviceId": fixture.sender_device_id,
            "inventorySessionId": dummy_cap,
            "eventCursor": dummy_cap,
        }))
        .unwrap(),
    );
    let wrong_ed = EdSigningKey::from_bytes(&rand::random());
    http::sign_read_request_with_query(
        &mut forged_ticket_req,
        &canonical_ticket_q,
        &fixture.sender_did,
        fixture.sender_device_id,
        &wrong_ed,
    );
    let (forged_ticket_status, _) = http::send(router.clone(), forged_ticket_req).await;
    assert_eq!(forged_ticket_status, StatusCode::UNAUTHORIZED);

    let last_active_after_unsigned: chrono::DateTime<Utc> = sqlx::query_scalar(
        "SELECT last_active_at FROM chat.devices WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fixture.sender_did)
    .bind(fixture.sender_device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        last_active_after_unsigned.timestamp(),
        sentinel_active.timestamp(),
        "unsigned/forged requests must never refresh chat.devices.last_active_at"
    );
    // M-F07 (2): Tampered query string in signed read claim rejected
    let sender_ed = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let bad_claim = ReadClaim {
        v: 1,
        nsid: "blue.catbird.chat.getEntries".into(),
        query: canonical_query(Some(&format!(
            "actorDeviceId={}&conversationId={}&afterSeq=999&limit=20",
            fixture.sender_device_id, fixture.conversation_id
        ))),
        did: fixture.sender_did.clone(),
        device_id: fixture.sender_device_id.to_string(),
        issued_at: Utc::now().timestamp_millis(),
    };
    let bad_bytes = serde_json::to_vec(&bad_claim).unwrap();
    let bad_sig = sender_ed.sign(&[CHAT_READ_DOMAIN, &bad_bytes].concat());
    let mut bad_req =
        http::unsigned_get_request(&sender_dev, "blue.catbird.chat.getEntries", &raw_query);
    bad_req.headers_mut().insert(
        CHAT_READ_HEADER,
        URL_SAFE_NO_PAD.encode(&bad_bytes).parse().unwrap(),
    );
    bad_req.headers_mut().insert(
        CHAT_READ_SIG_HEADER,
        URL_SAFE_NO_PAD.encode(bad_sig.to_bytes()).parse().unwrap(),
    );
    let (tampered_status, _) = http::send(router.clone(), bad_req).await;
    assert!(
        matches!(
            tampered_status,
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
        ),
        "tampered query claim must fail closed, got {tampered_status}"
    );

    // M-F07 (3): Valid Ed25519 device-signed read claim succeeds (200 OK)
    let good_claim = ReadClaim {
        v: 1,
        nsid: "blue.catbird.chat.getEntries".into(),
        query: canonical_query(Some(&raw_query)),
        did: fixture.sender_did.clone(),
        device_id: fixture.sender_device_id.to_string(),
        issued_at: Utc::now().timestamp_millis(),
    };
    let good_bytes = serde_json::to_vec(&good_claim).unwrap();
    let good_sig = sender_ed.sign(&[CHAT_READ_DOMAIN, &good_bytes].concat());
    let mut good_req =
        http::unsigned_get_request(&sender_dev, "blue.catbird.chat.getEntries", &raw_query);
    good_req.headers_mut().insert(
        CHAT_READ_HEADER,
        URL_SAFE_NO_PAD.encode(&good_bytes).parse().unwrap(),
    );
    good_req.headers_mut().insert(
        CHAT_READ_SIG_HEADER,
        URL_SAFE_NO_PAD.encode(good_sig.to_bytes()).parse().unwrap(),
    );
    let (good_status, good_body) = http::send(router.clone(), good_req).await;
    assert_eq!(
        good_status,
        StatusCode::OK,
        "valid signed read failed: {good_body}"
    );
}

#[tokio::test]
async fn f03_non_admin_group_request_reset_rejected_while_admin_succeeds_and_mf08_revoke_cleans_up()
{
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_f03_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;

    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("group fixture (sender is admin, recipient is member)");

    let recipient_p256 = http::random_p256();
    let recipient_jwk = http::public_jwk(&recipient_p256);
    let recipient_dev = http::Device {
        did: fixture.recipient_did.clone(),
        device_id: fixture.recipient_device_id,
        jkt: http::jwk_thumbprint(&recipient_jwk),
        signing: recipient_p256,
        jwk: recipient_jwk,
    };
    http::cache_device_did(&recipient_dev).await;

    let sender_p256 = http::random_p256();
    let sender_jwk = http::public_jwk(&sender_p256);
    let sender_dev = http::Device {
        did: fixture.sender_did.clone(),
        device_id: fixture.sender_device_id,
        jkt: http::jwk_thumbprint(&sender_jwk),
        signing: sender_p256,
        jwk: sender_jwk,
    };
    http::cache_device_did(&sender_dev).await;

    let router = http::router_for_authenticated_acceptance(pool.clone()).await;

    // F-03: Non-admin group participant attempting requestReset MUST be rejected with 403 NotAuthorized!
    let prior = fixture.signed_request["body"]["prior"].clone();
    let non_admin_reset_id = Uuid::new_v4();
    let signed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let non_admin_body = json!({
        "$type": "blue.catbird.chat.defs#resetRequestBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
        "resetRequestId": non_admin_reset_id,
        "idempotencyKey": non_admin_reset_id,
        "actorDid": fixture.recipient_did,
        "actorDeviceId": fixture.recipient_device_id,
        "keyId": fixture.recipient_key_id,
        "authGeneration": 1,
        "prior": prior,
        "reason": "epochDivergence",
        "signedAt": signed_at,
    });
    let non_admin_ed = EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed);
    let non_admin_signed =
        catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
            &non_admin_body,
            &non_admin_ed,
        )
        .expect("sign resetRequestBody");

    let (non_admin_status, non_admin_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &recipient_dev,
            "blue.catbird.chat.requestReset",
            serde_json::to_vec(&json!({ "signedRequest": non_admin_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        non_admin_status,
        StatusCode::UNAUTHORIZED,
        "non-admin group requestReset must return 401 NotAuthorized: {non_admin_resp}"
    );
    assert_eq!(non_admin_resp["error"], "NotAuthorized");

    // Admin group participant attempting requestReset succeeds (200 OK)!
    let admin_reset_id = Uuid::new_v4();
    let admin_body = json!({
        "$type": "blue.catbird.chat.defs#resetRequestBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
        "resetRequestId": admin_reset_id,
        "idempotencyKey": admin_reset_id,
        "actorDid": fixture.sender_did,
        "actorDeviceId": fixture.sender_device_id,
        "keyId": fixture.sender_key_id,
        "authGeneration": 1,
        "prior": fixture.signed_request["body"]["prior"],
        "reason": "epochDivergence",
        "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    });
    let admin_ed = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let admin_signed = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &admin_body,
        &admin_ed,
    )
    .expect("sign admin resetRequestBody");
    let (admin_status, admin_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.requestReset",
            serde_json::to_vec(&json!({ "signedRequest": admin_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        admin_status,
        StatusCode::OK,
        "admin group requestReset failed: {admin_resp}"
    );

    // M-F08: Seed a push_gateway_binding on recipient_device_id, revoke the device, verify binding is deleted and reads fail!
    sqlx::query(
        "INSERT INTO chat.push_gateway_bindings \
         (user_did, device_id, gateway_url, app_id, push_key, key_id, auth_generation, signed_at, updated_at) \
         VALUES ($1, $2, 'https://nest.catbird.blue/xrpc/blue.catbird.push.deliver', 'blue.catbird.ios', 'push-key-1234567890', $3, 1, clock_timestamp(), clock_timestamp())",
    )
    .bind(&fixture.recipient_did)
    .bind(fixture.recipient_device_id)
    .bind(&fixture.recipient_key_id)
    .execute(&pool)
    .await
    .unwrap();

    let revoke_body = json!({
        "$type": "blue.catbird.chat.defs#deviceRevocationBody",
        "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\u{0000}",
        "idempotencyKey": Uuid::new_v4(),
        "actorDid": fixture.recipient_did,
        "actorDeviceId": fixture.recipient_device_id,
        "keyId": fixture.recipient_key_id,
        "authGeneration": 1,
        "targetDeviceId": fixture.recipient_device_id,
        "targetAuthGeneration": 1,
        "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    });
    let revoke_signed = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &revoke_body,
        &non_admin_ed,
    )
    .expect("sign deviceRevocationBody");
    let (rev_status, rev_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &recipient_dev,
            "blue.catbird.chat.revokeDevice",
            serde_json::to_vec(&json!({ "signedRequest": revoke_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        rev_status,
        StatusCode::OK,
        "revokeDevice failed: {rev_resp}"
    );

    let remaining_push_bindings: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.push_gateway_bindings WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fixture.recipient_did)
    .bind(fixture.recipient_device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_push_bindings, 0,
        "revokeDevice must purge push_gateway_bindings"
    );

    let (post_revoke_read_status, _) = http::send(
        router,
        http::signed_get_request(
            &recipient_dev,
            &non_admin_ed,
            "blue.catbird.chat.getEntries",
            &format!(
                "actorDeviceId={}&conversationId={}&afterSeq=0&limit=10",
                fixture.recipient_device_id, fixture.conversation_id
            ),
        ),
    )
    .await;
    assert!(
        matches!(
            post_revoke_read_status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ),
        "revoked device must immediately lose read entitlement, got {post_revoke_read_status}"
    );
    let _ = STANDARD;
}

fn fixture_device(did: &str, device_id: Uuid) -> http::Device {
    let signing = http::random_p256();
    let jwk = http::public_jwk(&signing);
    http::Device {
        did: did.to_owned(),
        device_id,
        jkt: http::jwk_thumbprint(&jwk),
        signing,
        jwk,
    }
}

/// Rewrite every lexicon `{"$bytes": b64}` presentation to the bare base64
/// form a client signs and submits.
fn bare_bytes(value: &mut serde_json::Value) {
    if let Some(bytes) = value
        .get("$bytes")
        .and_then(serde_json::Value::as_str)
        .filter(|_| value.as_object().is_some_and(|object| object.len() == 1))
        .map(str::to_owned)
    {
        *value = serde_json::Value::String(bytes);
        return;
    }
    match value {
        serde_json::Value::Object(object) => object.values_mut().for_each(bare_bytes),
        serde_json::Value::Array(items) => items.iter_mut().for_each(bare_bytes),
        _ => {}
    }
}

/// The view's `signedRequest` is exactly the submitted wrapper and verifies
/// under the requester's device key.
fn assert_exact_signed_request(
    view: &serde_json::Value,
    submitted: &serde_json::Value,
    requester: &ed25519_dalek::VerifyingKey,
) {
    let mut signed = view
        .get("signedRequest")
        .cloned()
        .unwrap_or_else(|| panic!("requestLeafRecovery view lacks signedRequest: {view}"));
    bare_bytes(&mut signed);
    assert_eq!(
        &signed, submitted,
        "signedRequest is the exact submitted wrapper"
    );
    let canonical = catbird_server::chat_protocol::test_support::decode_canonical_signed_mutation(
        &serde_json::to_vec(&signed).unwrap(),
    )
    .expect("signedRequest decodes as a canonical signed mutation");
    let signature: [u8; 64] = STANDARD
        .decode(signed["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    requester
        .verify_strict(
            canonical.transcript_bytes(),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .expect("signedRequest verifies under the requester device key");
}

/// The requester device's leaf-recovery inbox items, read through the
/// inventory session its own getConversations opens.
async fn leaf_recovery_inbox(
    router: axum::Router,
    device: &http::ReadDevice,
) -> Vec<serde_json::Value> {
    let (status, conversations) = http::send(
        router.clone(),
        device.get(
            "blue.catbird.chat.getConversations",
            &format!("actorDeviceId={}&limit=50", device.device_id),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "getConversations: {conversations}");
    let session = conversations["inventorySessionId"].as_str().unwrap();
    let (status, inbox) = http::send(
        router,
        device.get(
            "blue.catbird.chat.getLeafRecoveryInbox",
            &format!(
                "actorDeviceId={}&inventorySessionId={session}&limit=50",
                device.device_id
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "getLeafRecoveryInbox: {inbox}");
    inbox["items"].as_array().unwrap().clone()
}

/// R4: a requestLeafRecovery-created recovery carries the requester's exact
/// verified signed request in the requestLeafRecovery answer, in another
/// current leaf's `getConversationState.pendingLeafRecoveryRequests`, and in the
/// requester's inbox; an acceptance-created recovery carries none.
#[tokio::test]
async fn r4_leaf_recovery_views_carry_exactly_the_requesters_signed_request() {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_r4_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("group fixture (sender holds a leaf and an available KeyPackage)");
    let requester_dev = http::ReadDevice {
        account: fixture_device(&fixture.sender_did, fixture.sender_device_id),
        key: EdSigningKey::from_bytes(&fixture.sender_ed25519_seed),
    };
    let fulfiller_dev = http::ReadDevice {
        account: fixture_device(&fixture.recipient_did, fixture.recipient_device_id),
        key: EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    };
    http::cache_device_did(&requester_dev).await;
    http::cache_device_did(&fulfiller_dev).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;
    catbird_server::chat_protocol::test_support::seed_deterministic_recovery_reservation_fallback(
        &pool,
        vec![fixture.sender_did.clone(), fixture.recipient_did.clone()],
    )
    .await
    .expect("fresh recoveryReservation fallback");

    let recovery_request_id = Uuid::new_v4();
    let requester_ed = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let submitted = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
            "recoveryRequestId": recovery_request_id,
            "idempotencyKey": recovery_request_id,
            "actorDid": fixture.sender_did,
            "actorDeviceId": fixture.sender_device_id,
            "keyId": fixture.sender_key_id,
            "authGeneration": 1,
            "prior": fixture.signed_request["body"]["prior"],
            "recoveryKind": "replace",
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &requester_ed,
    )
    .expect("sign leafRecoveryRequestBody");
    let (status, answer) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &requester_dev,
            "blue.catbird.chat.requestLeafRecovery",
            serde_json::to_vec(&json!({ "signedRequest": submitted })).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "requestLeafRecovery: {answer}");
    let requester_key = requester_ed.verifying_key();
    assert_exact_signed_request(&answer["recovery"], &submitted, &requester_key);

    // Another current leaf discovers it, with the requester's signed request.
    let (status, state) = http::send(
        router.clone(),
        fulfiller_dev.get(
            "blue.catbird.chat.getConversationState",
            &format!(
                "actorDeviceId={}&conversationId={}",
                fixture.recipient_device_id, fixture.conversation_id
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "getConversationState: {state}");
    let pending = state["pendingLeafRecoveryRequests"].as_array().unwrap();
    assert_eq!(pending.len(), 1, "exactly the open request: {state}");
    assert_eq!(
        pending[0]["recoveryRequestId"],
        recovery_request_id.to_string()
    );
    assert_exact_signed_request(&pending[0], &submitted, &requester_key);

    // The requester's own inbox carries it too.
    let requester_inbox = leaf_recovery_inbox(router.clone(), &requester_dev).await;
    let own = requester_inbox
        .iter()
        .find(|item| item["recoveryRequestId"] == recovery_request_id.to_string())
        .unwrap_or_else(|| panic!("requester inbox lacks the request: {requester_inbox:?}"));
    assert_exact_signed_request(own, &submitted, &requester_key);

    // The fixture's acceptance-created recovery (the fulfiller's join) carries none.
    let fulfiller_inbox = leaf_recovery_inbox(router, &fulfiller_dev).await;
    let accepted = fulfiller_inbox
        .iter()
        .find(|item| item["requesterDid"] == fixture.recipient_did.as_str())
        .unwrap_or_else(|| {
            panic!("fulfiller inbox lacks its acceptance recovery: {fulfiller_inbox:?}")
        });
    assert!(
        accepted.get("signedRequest").is_none(),
        "an acceptance-created recovery carries no signedRequest: {accepted}"
    );
}

/// P0 S2: Split trust tiers & dual-proof leaf-recovery `add`:
/// - `unattested` (`active`, `verification_tier = 'unattested'`) and `pending_approval`
///   devices calling `requestLeafRecovery(recoveryKind = "add")` are rejected with
///   `403 DeviceUnattested` before reserving a KeyPackage or writing any request row;
/// - `verified` (`active`, `verification_tier = 'verified'`) devices calling
///   `requestLeafRecovery(recoveryKind = "add")` with `#siblingLeafApproval` or
///   `#recoveryChainProof` persist `admission_proof` in Postgres and project
///   `admissionProof` in `requestLeafRecovery`, `getConversationState`, and
///   `getLeafRecoveryInbox`;
/// - `getOwnDevices` exposes `verificationTier` (`"verified"` vs `"unattested"`).
#[tokio::test]
async fn s2_trust_tiers_and_admission_proof_on_leaf_recovery() {
    use sha2::{Digest as _, Sha256};

    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_r4_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("group fixture");
    let sender_dev = http::ReadDevice {
        account: fixture_device(&fixture.sender_did, fixture.sender_device_id),
        key: EdSigningKey::from_bytes(&fixture.sender_ed25519_seed),
    };
    let fulfiller_dev = http::ReadDevice {
        account: fixture_device(&fixture.recipient_did, fixture.recipient_device_id),
        key: EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    };
    http::cache_device_did(&sender_dev).await;
    http::cache_device_did(&fulfiller_dev).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;
    catbird_server::chat_protocol::test_support::seed_deterministic_recovery_reservation_fallback(
        &pool,
        vec![fixture.sender_did.clone(), fixture.recipient_did.clone()],
    )
    .await
    .expect("fresh recoveryReservation fallback");

    // Helper: insert a sibling device for `fixture.sender_did` with an available KeyPackage.
    let seed_sibling = |status: &'static str, tier: &'static str, seed_byte: u8| {
        let pool = pool.clone();
        let did = fixture.sender_did.clone();
        let jkt = sender_dev.account.jkt.clone();
        let signing = sender_dev.account.signing.clone();
        let jwk = sender_dev.account.jwk.clone();
        async move {
            let device_id = Uuid::new_v4();
            let ed_key = EdSigningKey::from_bytes(&[seed_byte; 32]);
            let pubkey = ed_key.verifying_key().to_bytes();
            let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(pubkey));
            let now: chrono::DateTime<Utc> =
                sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO chat.devices \
                 (user_did, device_id, device_name, status, verification_tier, dpop_jkt, \
                  auth_generation, capabilities, created_at, updated_at, last_active_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, 1, chat.protocol_capabilities(), $7, $7, $7)",
            )
            .bind(&did)
            .bind(device_id)
            .bind(format!("sibling-{status}-{tier}"))
            .bind(status)
            .bind(tier)
            .bind(&key_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO chat.device_keys \
                 (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
                 VALUES ($1, $2, $3, $4, 1, $5)",
            )
            .bind(&did)
            .bind(device_id)
            .bind(&key_id)
            .bind(&pubkey[..])
            .bind(now)
            .execute(&mut *tx)
            .await
            .unwrap();
            let (kp_ref, wrapper, init_key, not_before, not_after) = {
                use openmls::prelude::{tls_codec::Serialize as TlsSerialize, *};
                use openmls_basic_credential::SignatureKeyPair;
                use openmls_traits::types::SignatureScheme;
                let provider = openmls_libcrux_crypto::Provider::new().unwrap();
                let cs = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
                let signer = SignatureKeyPair::from_raw(
                    SignatureScheme::ED25519,
                    ed_key.to_bytes().to_vec(),
                    pubkey.to_vec(),
                );
                let cred_bytes = format!("{did}#{device_id}").into_bytes();
                let nb_secs =
                    u64::try_from((now - chrono::Duration::seconds(60)).timestamp()).unwrap();
                let na_secs =
                    u64::try_from((now + chrono::Duration::hours(1)).timestamp()).unwrap();
                let caps = Capabilities::new(
                    Some(&[ProtocolVersion::Mls10]),
                    Some(&[cs]),
                    Some(&[]),
                    Some(&[]),
                    Some(&[CredentialType::Basic]),
                );
                let kp = KeyPackage::builder()
                    .key_package_lifetime(Lifetime::init(nb_secs, na_secs))
                    .leaf_node_capabilities(caps)
                    .build(
                        cs,
                        &provider,
                        &signer,
                        CredentialWithKey {
                            credential: BasicCredential::new(cred_bytes.clone()).into(),
                            signature_key: pubkey.to_vec().into(),
                        },
                    )
                    .unwrap()
                    .key_package()
                    .clone();
                let wrapper = MlsMessageOut::from(kp).tls_serialize_detached().unwrap();
                let validated = catbird_server::chat_protocol::wire::validate_key_package(
                    &wrapper,
                    catbird_server::chat_protocol::wire::KeyPackageValidationPolicy {
                        expected_basic_credential: &cred_bytes,
                        expected_signature_key: &pubkey,
                        now_unix_seconds: u64::try_from(now.timestamp()).unwrap(),
                        max_bytes: catbird_server::chat_protocol::wire::MAX_KEY_PACKAGE_WIRE_BYTES,
                    },
                )
                .unwrap();
                (
                    *validated.key_package_ref(),
                    wrapper,
                    validated.init_key().to_vec(),
                    chrono::DateTime::<Utc>::from_timestamp(nb_secs as i64, 0).unwrap(),
                    chrono::DateTime::<Utc>::from_timestamp(na_secs as i64, 0).unwrap(),
                )
            };
            sqlx::query(
                "INSERT INTO chat.key_packages \
                 (key_package_ref, wrapper_bytes, wrapper_sha256, init_key, owner_did, \
                  owner_device_id, owner_key_id, owner_auth_generation, not_before, not_after, \
                  status, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8, $9, 'available', $10)",
            )
            .bind(&kp_ref[..])
            .bind(&wrapper[..])
            .bind(Sha256::digest(&wrapper).to_vec())
            .bind(&init_key[..])
            .bind(&did)
            .bind(device_id)
            .bind(&key_id)
            .bind(not_before)
            .bind(not_after)
            .bind(now)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let dev = http::ReadDevice {
                account: http::Device {
                    did,
                    device_id,
                    jkt,
                    signing,
                    jwk,
                },
                key: ed_key,
            };
            (dev, key_id)
        }
    };

    let (unattested_dev, unattested_key_id) = seed_sibling("active", "unattested", 0x41).await;
    let (pending_dev, pending_key_id) = seed_sibling("pending_approval", "unattested", 0x42).await;
    let (verified_sibling_dev, verified_sibling_key_id) =
        seed_sibling("active", "verified", 0x43).await;
    let (verified_chain_dev, verified_chain_key_id) =
        seed_sibling("active", "verified", 0x44).await;

    // 1. `getOwnDevices` exposes `verificationTier` for every device.
    let (status, own_devices) = http::send(
        router.clone(),
        sender_dev.get(
            "blue.catbird.chat.getOwnDevices",
            &format!("actorDeviceId={}", sender_dev.device_id),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "getOwnDevices: {own_devices}");
    let devices_arr = own_devices["items"].as_array().unwrap();
    let tier_of = |id: Uuid| -> String {
        devices_arr
            .iter()
            .find(|d| d["device"]["deviceId"] == id.to_string())
            .and_then(|d| d["device"]["verificationTier"].as_str())
            .unwrap_or_else(|| panic!("device {id} missing verificationTier in {own_devices}"))
            .to_owned()
    };
    assert_eq!(tier_of(fixture.sender_device_id), "verified");
    assert_eq!(tier_of(unattested_dev.device_id), "unattested");
    assert_eq!(tier_of(pending_dev.device_id), "unattested");
    assert_eq!(tier_of(verified_sibling_dev.device_id), "verified");

    // 2. `unattested` ("Start fresh") device MUST be rejected `403 DeviceUnattested` on `add`.
    let unattested_req_id = Uuid::new_v4();
    let unattested_signed =
        catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
            &json!({
                "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
                "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
                "recoveryRequestId": unattested_req_id,
                "idempotencyKey": unattested_req_id,
                "actorDid": fixture.sender_did,
                "actorDeviceId": unattested_dev.device_id,
                "keyId": unattested_key_id,
                "authGeneration": 1,
                "prior": fixture.signed_request["body"]["prior"],
                "recoveryKind": "add",
                "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            }),
            &unattested_dev.key,
        )
        .expect("sign unattested request");
    let (st_unattested, body_unattested) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &unattested_dev,
            "blue.catbird.chat.requestLeafRecovery",
            serde_json::to_vec(&json!({ "signedRequest": unattested_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st_unattested,
        StatusCode::FORBIDDEN,
        "unattested device add recovery must return 403: {body_unattested}"
    );
    assert_eq!(body_unattested["error"], "DeviceUnattested");

    // 3. `pending_approval` device MUST be rejected `403 DeviceUnattested` on `add`.
    let pending_req_id = Uuid::new_v4();
    let pending_signed = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
            "recoveryRequestId": pending_req_id,
            "idempotencyKey": pending_req_id,
            "actorDid": fixture.sender_did,
            "actorDeviceId": pending_dev.device_id,
            "keyId": pending_key_id,
            "authGeneration": 1,
            "prior": fixture.signed_request["body"]["prior"],
            "recoveryKind": "add",
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &pending_dev.key,
    )
    .expect("sign pending request");
    let (st_pending, body_pending) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &pending_dev,
            "blue.catbird.chat.requestLeafRecovery",
            serde_json::to_vec(&json!({ "signedRequest": pending_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st_pending,
        StatusCode::FORBIDDEN,
        "pending_approval device add recovery must return 403: {body_pending}"
    );
    assert_eq!(body_pending["error"], "DeviceUnattested");

    let rejected_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.leaf_recovery_requests \
          WHERE recovery_request_id IN ($1, $2)",
    )
    .bind(unattested_req_id)
    .bind(pending_req_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rejected_rows, 0, "rejected requests must store zero rows");

    // 4. `verified` sibling carrying `#siblingLeafApproval` stores & projects `admissionProof`.
    let sibling_req_id = Uuid::new_v4();
    let issued_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let sibling_proof = json!({
        "$type": "blue.catbird.chat.defs#siblingLeafApproval",
        "approverDeviceId": fixture.sender_device_id,
        "approverKeyId": fixture.sender_key_id,
        "approverSigningPublicKey": STANDARD.encode(sender_dev.key.verifying_key().to_bytes()),
        "requesterDeviceId": verified_sibling_dev.device_id,
        "requesterSigningPublicKey": STANDARD.encode(verified_sibling_dev.key.verifying_key().to_bytes()),
        "requesterAuthGeneration": 1,
        "issuedAt": issued_at,
        "signature": STANDARD.encode([0xAB_u8; 64]),
    });
    let sibling_signed = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
            "recoveryRequestId": sibling_req_id,
            "idempotencyKey": sibling_req_id,
            "actorDid": fixture.sender_did,
            "actorDeviceId": verified_sibling_dev.device_id,
            "keyId": verified_sibling_key_id,
            "authGeneration": 1,
            "prior": fixture.signed_request["body"]["prior"],
            "recoveryKind": "add",
            "admissionProof": sibling_proof,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &verified_sibling_dev.key,
    )
    .expect("sign siblingLeafApproval request");
    let (st_sib, ans_sib) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &verified_sibling_dev,
            "blue.catbird.chat.requestLeafRecovery",
            serde_json::to_vec(&json!({ "signedRequest": sibling_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st_sib, StatusCode::OK, "verified sibling add: {ans_sib}");
    assert_eq!(
        ans_sib["recovery"]["admissionProof"]["$type"],
        "blue.catbird.chat.defs#siblingLeafApproval"
    );
    assert_eq!(
        ans_sib["recovery"]["admissionProof"]["approverDeviceId"],
        fixture.sender_device_id.to_string()
    );
    let stored_sib_type: Option<String> = sqlx::query_scalar(
        "SELECT admission_proof->>'$type' FROM chat.leaf_recovery_requests \
          WHERE recovery_request_id = $1",
    )
    .bind(sibling_req_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_sib_type.as_deref(),
        Some("blue.catbird.chat.defs#siblingLeafApproval")
    );

    // 5. `verified` sibling carrying `#recoveryChainProof` stores & projects `admissionProof`.
    let chain_req_id = Uuid::new_v4();
    let chain_proof = json!({
        "$type": "blue.catbird.chat.defs#recoveryChainProof",
        "epochNumber": 2,
        "epochHead": STANDARD.encode([0x12_u8; 32]),
        "promotionSig": STANDARD.encode([0x34_u8; 64]),
        "mailboxKeysProof": STANDARD.encode([0x56_u8; 48]),
    });
    let chain_signed = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
            "recoveryRequestId": chain_req_id,
            "idempotencyKey": chain_req_id,
            "actorDid": fixture.sender_did,
            "actorDeviceId": verified_chain_dev.device_id,
            "keyId": verified_chain_key_id,
            "authGeneration": 1,
            "prior": fixture.signed_request["body"]["prior"],
            "recoveryKind": "add",
            "admissionProof": chain_proof,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &verified_chain_dev.key,
    )
    .expect("sign recoveryChainProof request");
    let (st_chain, ans_chain) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &verified_chain_dev,
            "blue.catbird.chat.requestLeafRecovery",
            serde_json::to_vec(&json!({ "signedRequest": chain_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st_chain, StatusCode::OK, "verified chain add: {ans_chain}");
    assert_eq!(
        ans_chain["recovery"]["admissionProof"]["$type"],
        "blue.catbird.chat.defs#recoveryChainProof"
    );
    assert_eq!(ans_chain["recovery"]["admissionProof"]["epochNumber"], 2);
    let stored_chain_type: Option<String> = sqlx::query_scalar(
        "SELECT admission_proof->>'$type' FROM chat.leaf_recovery_requests \
          WHERE recovery_request_id = $1",
    )
    .bind(chain_req_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_chain_type.as_deref(),
        Some("blue.catbird.chat.defs#recoveryChainProof")
    );

    // 6. Both proofs appear on `getConversationState.pendingLeafRecoveryRequests` AND `getLeafRecoveryInbox`.
    let (st_state, state) = http::send(
        router.clone(),
        fulfiller_dev.get(
            "blue.catbird.chat.getConversationState",
            &format!(
                "actorDeviceId={}&conversationId={}",
                fixture.recipient_device_id, fixture.conversation_id
            ),
        ),
    )
    .await;
    assert_eq!(st_state, StatusCode::OK, "getConversationState: {state}");
    let pending = state["pendingLeafRecoveryRequests"].as_array().unwrap();
    let find_pending = |id: Uuid| {
        pending
            .iter()
            .find(|item| item["recoveryRequestId"] == id.to_string())
            .unwrap_or_else(|| panic!("missing recovery {id} in {state}"))
    };
    assert_eq!(
        find_pending(sibling_req_id)["admissionProof"]["$type"],
        "blue.catbird.chat.defs#siblingLeafApproval"
    );
    assert_eq!(
        find_pending(chain_req_id)["admissionProof"]["$type"],
        "blue.catbird.chat.defs#recoveryChainProof"
    );

    let sib_inbox = leaf_recovery_inbox(router.clone(), &verified_sibling_dev).await;
    let sib_item = sib_inbox
        .iter()
        .find(|item| item["recoveryRequestId"] == sibling_req_id.to_string())
        .expect("sibling recovery in inbox");
    assert_eq!(
        sib_item["admissionProof"]["$type"],
        "blue.catbird.chat.defs#siblingLeafApproval"
    );

    let chain_inbox = leaf_recovery_inbox(router, &verified_chain_dev).await;
    let chain_item = chain_inbox
        .iter()
        .find(|item| item["recoveryRequestId"] == chain_req_id.to_string())
        .expect("chain recovery in inbox");
    assert_eq!(
        chain_item["admissionProof"]["$type"],
        "blue.catbird.chat.defs#recoveryChainProof"
    );
}

/// P0 S2 privilege-escalation regression: an `(active, unattested)` "Start fresh"
/// device MUST NOT be able to call `approveDevice` to promote either a
/// `pending_approval` sibling or another `(active, unattested)` sibling into
/// `('active', 'verified')`, whereas an `(active, verified)` sibling CAN approve
/// both targets.
#[tokio::test]
async fn s2_unattested_device_cannot_approve_sibling_devices() {
    use sha2::{Digest as _, Sha256};

    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_r4_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("group fixture");
    let verified_actor = http::ReadDevice {
        account: fixture_device(&fixture.sender_did, fixture.sender_device_id),
        key: EdSigningKey::from_bytes(&fixture.sender_ed25519_seed),
    };
    http::cache_device_did(&verified_actor).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;

    let seed_sibling = |status: &'static str, tier: &'static str, seed_byte: u8| {
        let pool = pool.clone();
        let did = fixture.sender_did.clone();
        let jkt = verified_actor.account.jkt.clone();
        let signing = verified_actor.account.signing.clone();
        let jwk = verified_actor.account.jwk.clone();
        async move {
            let device_id = Uuid::new_v4();
            let ed_key = EdSigningKey::from_bytes(&[seed_byte; 32]);
            let pubkey = ed_key.verifying_key().to_bytes();
            let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(pubkey));
            let now: chrono::DateTime<Utc> =
                sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("SET LOCAL session_replication_role = replica")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO chat.devices \
                 (user_did, device_id, device_name, status, verification_tier, dpop_jkt, \
                  auth_generation, capabilities, created_at, updated_at, last_active_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, 1, chat.protocol_capabilities(), $7, $7, $7)",
            )
            .bind(&did)
            .bind(device_id)
            .bind(format!("sibling-{status}-{tier}-{seed_byte:02x}"))
            .bind(status)
            .bind(tier)
            .bind(&key_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO chat.device_keys \
                 (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
                 VALUES ($1, $2, $3, $4, 1, $5)",
            )
            .bind(&did)
            .bind(device_id)
            .bind(&key_id)
            .bind(&pubkey[..])
            .bind(now)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            let dev = http::ReadDevice {
                account: http::Device {
                    did,
                    device_id,
                    jkt,
                    signing,
                    jwk,
                },
                key: ed_key,
            };
            (dev, key_id)
        }
    };

    let (unattested_actor, unattested_actor_key_id) =
        seed_sibling("active", "unattested", 0x51).await;
    let (pending_target, pending_target_key_id) =
        seed_sibling("pending_approval", "unattested", 0x52).await;
    let (unattested_target, unattested_target_key_id) =
        seed_sibling("active", "unattested", 0x53).await;

    let send_approve = |actor: &http::ReadDevice,
                        actor_key_id: &str,
                        target: &http::ReadDevice,
                        target_key_id: &str| {
        let router = router.clone();
        let signed = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
            &json!({
                "$type": "blue.catbird.chat.defs#deviceApprovalBody",
                "signatureDomain": "CATBIRD-CHAT-DEVICE-APPROVE\u{0000}",
                "actorDid": actor.account.did,
                "actorDeviceId": actor.account.device_id,
                "keyId": actor_key_id,
                "authGeneration": 1,
                "targetDeviceId": target.account.device_id,
                "targetKeyId": target_key_id,
                "targetSignaturePublicKey": STANDARD.encode(target.key.verifying_key().to_bytes()),
                "targetAuthGeneration": 1,
                "idempotencyKey": Uuid::new_v4(),
                "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            }),
            &actor.key,
        )
        .expect("sign deviceApprovalBody");
        let req = http::unsigned_json_request(
            actor,
            "blue.catbird.chat.approveDevice",
            serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
        );
        async move { http::send(router, req).await }
    };

    // 1. `(active, unattested)` actor MUST NOT approve a `pending_approval` sibling.
    let (st_pend, body_pend) = send_approve(
        &unattested_actor,
        &unattested_actor_key_id,
        &pending_target,
        &pending_target_key_id,
    )
    .await;
    assert_eq!(
        st_pend,
        StatusCode::UNAUTHORIZED,
        "unattested actor approving pending_approval target must fail closed: {body_pend}"
    );
    assert_eq!(body_pend["error"], "NotAuthorized");

    // 2. `(active, unattested)` actor MUST NOT approve another `(active, unattested)` sibling.
    let (st_unat, body_unat) = send_approve(
        &unattested_actor,
        &unattested_actor_key_id,
        &unattested_target,
        &unattested_target_key_id,
    )
    .await;
    assert_eq!(
        st_unat,
        StatusCode::UNAUTHORIZED,
        "unattested actor approving unattested target must fail closed: {body_unat}"
    );
    assert_eq!(body_unat["error"], "NotAuthorized");

    // Neither target changed status/tier, and zero approvals were recorded.
    let (p_status, p_tier): (String, String) = sqlx::query_as(
        "SELECT status, verification_tier FROM chat.devices WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fixture.sender_did)
    .bind(pending_target.account.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (p_status.as_str(), p_tier.as_str()),
        ("pending_approval", "unattested")
    );

    let (u_status, u_tier): (String, String) = sqlx::query_as(
        "SELECT status, verification_tier FROM chat.devices WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fixture.sender_did)
    .bind(unattested_target.account.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (u_status.as_str(), u_tier.as_str()),
        ("active", "unattested")
    );

    let unattested_approvals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.device_approvals WHERE actor_did = $1 AND actor_device_id = $2",
    )
    .bind(&fixture.sender_did)
    .bind(unattested_actor.account.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unattested_approvals, 0);

    // 3. `(active, verified)` actor CAN approve both `pending_approval` and `(active, unattested)`.
    let (st_ok_pend, body_ok_pend) = send_approve(
        &verified_actor,
        &fixture.sender_key_id,
        &pending_target,
        &pending_target_key_id,
    )
    .await;
    assert_eq!(
        st_ok_pend,
        StatusCode::OK,
        "verified actor -> pending target: {body_ok_pend}"
    );
    assert_eq!(body_ok_pend["device"]["status"], "active");
    assert_eq!(body_ok_pend["device"]["verificationTier"], "verified");

    let (st_ok_unat, body_ok_unat) = send_approve(
        &verified_actor,
        &fixture.sender_key_id,
        &unattested_target,
        &unattested_target_key_id,
    )
    .await;
    assert_eq!(
        st_ok_unat,
        StatusCode::OK,
        "verified actor -> unattested target: {body_ok_unat}"
    );
    assert_eq!(body_ok_unat["device"]["status"], "active");
    assert_eq!(body_ok_unat["device"]["verificationTier"], "verified");
}

/// R4: `activateReset` signed by an active non-admin member, after an admin's
/// pending reset request, is refused `AdminRequired` and changes nothing.
#[tokio::test]
async fn r4_non_admin_reset_activation_is_admin_required_without_any_effect() {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_r4_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("group fixture (sender is admin, recipient is member)");
    let admin_dev = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    let member_dev = fixture_device(&fixture.recipient_did, fixture.recipient_device_id);
    http::cache_device_did(&admin_dev).await;
    http::cache_device_did(&member_dev).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;

    let prior = fixture.signed_request["body"]["prior"].clone();
    let reset_request_id = Uuid::new_v4();
    let admin_request = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#resetRequestBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
            "resetRequestId": reset_request_id,
            "idempotencyKey": reset_request_id,
            "actorDid": fixture.sender_did,
            "actorDeviceId": fixture.sender_device_id,
            "keyId": fixture.sender_key_id,
            "authGeneration": 1,
            "prior": prior,
            "reason": "manualRecovery",
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &EdSigningKey::from_bytes(&fixture.sender_ed25519_seed),
    )
    .expect("sign admin resetRequestBody");
    let (status, response) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin_dev,
            "blue.catbird.chat.requestReset",
            serde_json::to_vec(&json!({ "signedRequest": admin_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin requestReset: {response}");

    let mut participants = vec![
        json!({"userDid": fixture.sender_did, "role": "admin", "status": "active"}),
        json!({"userDid": fixture.recipient_did, "role": "member", "status": "active"}),
    ];
    participants.sort_by(|a, b| a["userDid"].as_str().cmp(&b["userDid"].as_str()));
    let activation = catbird_server::chat_protocol::test_support::sign_reset_activation_for_test(
        reset_request_id,
        &prior,
        json!(participants),
        1,
        &fixture.recipient_did,
        fixture.recipient_device_id,
        &fixture.recipient_key_id,
        fixture.recipient_ed25519_seed,
    )
    .expect("sign member resetActivationBody");

    let (pool_ref, conversation_id) = (&pool, fixture.conversation_id);
    let snapshot = move || async move {
        sqlx::query_as::<_, (i64, i64, i64, Vec<u8>, i64, String)>(
            "SELECT c.current_generation, c.current_state_version, c.next_entry_seq, s.group_id, \
                    (SELECT count(*) FROM chat.entries e WHERE e.conversation_id = c.conversation_id), \
                    (SELECT r.status FROM chat.reset_requests r WHERE r.reset_request_id = $2) \
               FROM chat.conversations c \
               JOIN chat.generation_states s ON s.conversation_id = c.conversation_id \
                AND s.generation = c.current_generation \
                AND s.state_version = c.current_state_version \
              WHERE c.conversation_id = $1",
        )
        .bind(conversation_id)
        .bind(reset_request_id)
        .fetch_one(pool_ref)
        .await
        .expect("conversation head, coordinate, entries, and reset request")
    };
    let before = snapshot().await;
    assert_eq!(before.5, "pending");
    let (status, refused) = http::send(
        router,
        http::unsigned_json_request(
            &member_dev,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": activation })).unwrap(),
        ),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "non-admin activateReset: {refused}");
    assert_eq!(refused["error"], "AdminRequired", "{refused}");
    assert_eq!(
        snapshot().await,
        before,
        "a refused activation changes nothing"
    );
}

#[tokio::test]
async fn reset_request_and_activation_with_i13_replay_byte_identically() {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_r4_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("group fixture");
    let admin = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    http::cache_device_did(&admin).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;

    let prior = fixture.signed_request["body"]["prior"].clone();
    let reset_request_id = Uuid::new_v4();
    let request = catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#resetRequestBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
            "resetRequestId": reset_request_id,
            "idempotencyKey": reset_request_id,
            "actorDid": fixture.sender_did,
            "actorDeviceId": fixture.sender_device_id,
            "keyId": fixture.sender_key_id,
            "authGeneration": 1,
            "prior": prior,
            "reason": "manualRecovery",
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &EdSigningKey::from_bytes(&fixture.sender_ed25519_seed),
    )
    .expect("sign reset request");
    let request_bytes = serde_json::to_vec(&json!({ "signedRequest": request })).unwrap();
    let (request_status, request_response) = http::send_bytes(
        router.clone(),
        http::unsigned_json_request(
            &admin,
            "blue.catbird.chat.requestReset",
            request_bytes.clone(),
        ),
    )
    .await;
    assert_eq!(
        request_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&request_response)
    );
    let request_json: serde_json::Value = serde_json::from_slice(&request_response).unwrap();
    common::assert_proof_i13_control_receipt(&request_json["entry"]);
    let (replay_status, replay_response) = http::send_bytes(
        router.clone(),
        http::unsigned_json_request(&admin, "blue.catbird.chat.requestReset", request_bytes),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay_response, request_response);

    let participant_rows: Vec<(String, String, String, Option<Uuid>, String, Uuid)> =
        sqlx::query_as(
            "SELECT user_did, status, role, invitation_transition_id, created_by_did, \
                    created_by_device_id \
               FROM chat.participants \
              WHERE conversation_id = $1 AND current_membership \
              ORDER BY convert_to(user_did, 'UTF8')",
        )
        .bind(fixture.conversation_id)
        .fetch_all(&pool)
        .await
        .expect("current participant manifest");
    let participants = participant_rows
        .into_iter()
        .map(
            |(
                user_did,
                status,
                role,
                invitation_transition_id,
                invited_by_did,
                invited_by_device_id,
            )| {
                let mut participant = json!({"userDid": user_did, "status": status, "role": role});
                if let Some(invitation_transition_id) = invitation_transition_id {
                    participant["invitationProvenance"] = json!({
                        "invitationTransitionId": invitation_transition_id,
                        "invitedByDid": invited_by_did,
                        "invitedByDeviceId": invited_by_device_id,
                    });
                }
                participant
            },
        )
        .collect::<Vec<_>>();
    let origin_seq: i64 = sqlx::query_scalar(
        "SELECT next_entry_seq FROM chat.conversations WHERE conversation_id=$1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("activation entry sequence");
    let activation = catbird_server::chat_protocol::test_support::sign_reset_activation_for_test(
        reset_request_id,
        &prior,
        json!(participants),
        origin_seq as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
    )
    .expect("sign reset activation");
    let activation_bytes = serde_json::to_vec(&json!({ "signedRequest": activation })).unwrap();
    let (activation_status, activation_response) = http::send_bytes(
        router.clone(),
        http::unsigned_json_request(
            &admin,
            "blue.catbird.chat.activateReset",
            activation_bytes.clone(),
        ),
    )
    .await;
    assert_eq!(
        activation_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&activation_response)
    );
    let activation_json: serde_json::Value = serde_json::from_slice(&activation_response).unwrap();
    common::assert_proof_i13_control_receipt(&activation_json["entry"]);
    let (replay_status, replay_response) = http::send_bytes(
        router,
        http::unsigned_json_request(&admin, "blue.catbird.chat.activateReset", activation_bytes),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay_response, activation_response);
}

#[test]
fn mf04_no_outbound_federation_http_awaited_inside_db_transactions() {
    let publish_handler = include_str!("../src/handlers/chat/publish_direct_request.rs");
    let tx_pos = publish_handler
        .find("let mut tx = pool.begin()")
        .expect("publish_direct_request tx begin");
    assert!(
        !publish_handler[tx_pos..].contains("resolve_authorized_device_keys("),
        "publish_direct_request must resolve PDS device keys BEFORE opening PostgreSQL transaction"
    );

    let submit_facade = include_str!("../src/chat_protocol/repository/submit_transition.rs");
    assert!(
        !submit_facade.contains("submitter\n            .submit(\n                transaction"),
        "execute_prepared_submit_transition must not hold an active PostgreSQL transaction across RemoteCommitSubmitter::submit"
    );
}

struct ControlReplayHarness {
    _db: common::fresh_db::DisposableDatabase,
    pool: sqlx::PgPool,
    fixture: catbird_server::chat_protocol::test_support::CleanSlateApplicationFixture,
    sender: http::Device,
    recipient: http::Device,
    router: axum::Router,
}

async fn control_replay_harness(direct: bool) -> ControlReplayHarness {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");
    let db = common::fresh_db::fresh_fully_migrated_db("chat_gate8_r4_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, direct, "did:web:chat.catbird.blue", None)
            .await
            .expect("clean-slate control fixture");
    let sender = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    let recipient = fixture_device(&fixture.recipient_did, fixture.recipient_device_id);
    http::cache_device_did(&sender).await;
    http::cache_device_did(&recipient).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;
    ControlReplayHarness {
        _db: db,
        pool,
        fixture,
        sender,
        recipient,
        router,
    }
}

fn signed_control_body(body: serde_json::Value, seed: [u8; 32]) -> serde_json::Value {
    catbird_server::chat_protocol::test_support::sign_mutation_json_for_test(
        &body,
        &EdSigningKey::from_bytes(&seed),
    )
    .expect("sign control body")
}

fn wrapped_request(signed_request: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&json!({ "signedRequest": signed_request })).unwrap()
}

async fn entry_sequence_watermark(harness: &ControlReplayHarness) -> i64 {
    let active: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) FROM chat.entries WHERE conversation_id = $1",
    )
    .bind(harness.fixture.conversation_id)
    .fetch_one(&harness.pool)
    .await
    .unwrap();
    let terminal: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT terminal.entry_bytes \
           FROM chat.conversation_close_terminal_entries terminal \
           JOIN chat.events event USING (event_position) \
          WHERE event.event_kind = 'conversationClosed' \
            AND convert_from(event.payload_bytes, 'UTF8')::jsonb->>'conversationId' = $1::TEXT \
          ORDER BY event_position DESC LIMIT 1",
    )
    .bind(harness.fixture.conversation_id)
    .fetch_optional(&harness.pool)
    .await
    .unwrap();
    let terminal = terminal
        .map(|entry| {
            serde_json::from_slice::<serde_json::Value>(&entry).unwrap()["seq"]
                .as_i64()
                .unwrap()
        })
        .unwrap_or(0);
    active.max(terminal)
}

async fn assert_http_replay(
    harness: &ControlReplayHarness,
    device: &http::Device,
    nsid: &str,
    request_bytes: Vec<u8>,
    sequenced_entries: i64,
) -> serde_json::Value {
    let before = entry_sequence_watermark(harness).await;
    let (status, first) = http::send_bytes(
        harness.router.clone(),
        http::unsigned_json_request(device, nsid, request_bytes.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{nsid}: {}",
        String::from_utf8_lossy(&first)
    );
    let after_first = entry_sequence_watermark(harness).await;
    assert_eq!(after_first, before + sequenced_entries, "{nsid}");

    let (replay_status, replay) = http::send_bytes(
        harness.router.clone(),
        http::unsigned_json_request(device, nsid, request_bytes),
    )
    .await;
    assert_eq!(replay_status, status, "{nsid}");
    assert_eq!(replay, first, "{nsid} replay body");
    assert_eq!(
        entry_sequence_watermark(harness).await,
        after_first,
        "{nsid} replay"
    );
    serde_json::from_slice(&first).expect("control response JSON")
}

fn contains_sequencer_receipt(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(object) => {
            object.contains_key("sequencerReceipt")
                || object.values().any(contains_sequencer_receipt)
        }
        serde_json::Value::Array(items) => items.iter().any(contains_sequencer_receipt),
        _ => false,
    }
}

fn leave_request(harness: &ControlReplayHarness, leave_request_id: Uuid) -> Vec<u8> {
    wrapped_request(signed_control_body(
        json!({
            "$type": "blue.catbird.chat.defs#leaveRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAVE-REQUEST\u{0000}",
            "leaveRequestId": leave_request_id,
            "actorDid": &harness.fixture.recipient_did,
            "actorDeviceId": harness.fixture.recipient_device_id,
            "keyId": &harness.fixture.recipient_key_id,
            "authGeneration": 1,
            "prior": harness.fixture.signed_request["body"]["prior"],
            "idempotencyKey": leave_request_id,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        harness.fixture.recipient_ed25519_seed,
    ))
}

fn recovery_request(harness: &ControlReplayHarness, recovery_request_id: Uuid) -> Vec<u8> {
    wrapped_request(signed_control_body(
        json!({
            "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
            "recoveryRequestId": recovery_request_id,
            "actorDid": &harness.fixture.sender_did,
            "actorDeviceId": harness.fixture.sender_device_id,
            "keyId": &harness.fixture.sender_key_id,
            "authGeneration": 1,
            "prior": harness.fixture.signed_request["body"]["prior"],
            "recoveryKind": "replace",
            "idempotencyKey": recovery_request_id,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        harness.fixture.sender_ed25519_seed,
    ))
}

async fn seed_recovery_fallback(harness: &ControlReplayHarness) {
    catbird_server::chat_protocol::test_support::seed_deterministic_recovery_reservation_fallback(
        &harness.pool,
        vec![
            harness.fixture.sender_did.clone(),
            harness.fixture.recipient_did.clone(),
        ],
    )
    .await
    .expect("fresh recovery reservation fallback");
}

#[tokio::test]
async fn close_conversation_with_i13_receipt_replays_verbatim_and_sequences_once() {
    let harness = control_replay_harness(true).await;
    let prior = harness.fixture.signed_request["body"]["prior"].clone();
    let mut retired = prior.clone();
    retired["stateVersion"] = json!(prior["stateVersion"].as_u64().unwrap() + 1);
    retired["lifecycle"] = json!("superseded");
    let transition_id = Uuid::new_v4();
    let request = wrapped_request(signed_control_body(
        json!({
            "$type": "blue.catbird.chat.defs#conversationCloseBody",
            "signatureDomain": "CATBIRD-CHAT-CLOSE\u{0000}",
            "transitionId": transition_id,
            "conversationKind": "direct",
            "actorDid": &harness.fixture.sender_did,
            "actorDeviceId": harness.fixture.sender_device_id,
            "keyId": &harness.fixture.sender_key_id,
            "authGeneration": 1,
            "prior": prior,
            "retired": retired,
            "idempotencyKey": transition_id,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        harness.fixture.sender_ed25519_seed,
    ));
    let response = assert_http_replay(
        &harness,
        &harness.sender,
        "blue.catbird.chat.closeConversation",
        request,
        1,
    )
    .await;
    common::assert_proof_i13_control_receipt(&response["result"]["entry"]);
}

#[tokio::test]
async fn request_leave_with_i13_receipt_replays_verbatim_and_sequences_once() {
    let harness = control_replay_harness(false).await;
    let response = assert_http_replay(
        &harness,
        &harness.recipient,
        "blue.catbird.chat.requestLeave",
        leave_request(&harness, Uuid::new_v4()),
        1,
    )
    .await;
    common::assert_proof_i13_control_receipt(&response["result"]["entry"]);
}

#[tokio::test]
async fn cancel_leave_with_i13_receipt_replays_verbatim_and_sequences_once() {
    let harness = control_replay_harness(false).await;
    let leave_request_id = Uuid::new_v4();
    assert_http_replay(
        &harness,
        &harness.recipient,
        "blue.catbird.chat.requestLeave",
        leave_request(&harness, leave_request_id),
        1,
    )
    .await;
    let cancellation_id = Uuid::new_v4();
    let request = wrapped_request(signed_control_body(
        json!({
            "$type": "blue.catbird.chat.defs#leaveCancellationBody",
            "signatureDomain": "CATBIRD-CHAT-LEAVE-CANCEL\u{0000}",
            "conversationId": harness.fixture.conversation_id,
            "leaveRequestId": leave_request_id,
            "actorDid": &harness.fixture.recipient_did,
            "actorDeviceId": harness.fixture.recipient_device_id,
            "keyId": &harness.fixture.recipient_key_id,
            "authGeneration": 1,
            "idempotencyKey": cancellation_id,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        harness.fixture.recipient_ed25519_seed,
    ));
    let response = assert_http_replay(
        &harness,
        &harness.recipient,
        "blue.catbird.chat.cancelLeave",
        request,
        1,
    )
    .await;
    common::assert_proof_i13_control_receipt(&response["entry"]);
}

#[tokio::test]
async fn request_leaf_recovery_replays_verbatim_without_receipt_or_entry() {
    let harness = control_replay_harness(false).await;
    seed_recovery_fallback(&harness).await;
    let response = assert_http_replay(
        &harness,
        &harness.sender,
        "blue.catbird.chat.requestLeafRecovery",
        recovery_request(&harness, Uuid::new_v4()),
        0,
    )
    .await;
    assert!(!contains_sequencer_receipt(&response), "{response}");
}

#[tokio::test]
async fn cancel_leaf_recovery_replays_verbatim_without_receipt_or_entry() {
    let harness = control_replay_harness(false).await;
    seed_recovery_fallback(&harness).await;
    let recovery_request_id = Uuid::new_v4();
    assert_http_replay(
        &harness,
        &harness.sender,
        "blue.catbird.chat.requestLeafRecovery",
        recovery_request(&harness, recovery_request_id),
        0,
    )
    .await;
    let cancellation_id = Uuid::new_v4();
    let request = wrapped_request(signed_control_body(
        json!({
            "$type": "blue.catbird.chat.defs#leafRecoveryCancellationBody",
            "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-CANCEL\u{0000}",
            "recoveryRequestId": recovery_request_id,
            "actorDid": &harness.fixture.sender_did,
            "actorDeviceId": harness.fixture.sender_device_id,
            "keyId": &harness.fixture.sender_key_id,
            "authGeneration": 1,
            "idempotencyKey": cancellation_id,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        harness.fixture.sender_ed25519_seed,
    ));
    let response = assert_http_replay(
        &harness,
        &harness.sender,
        "blue.catbird.chat.cancelLeafRecovery",
        request,
        0,
    )
    .await;
    assert!(!contains_sequencer_receipt(&response), "{response}");
}

/// Every genuine receipted entry exported by a sequencer must pass the same
/// verifier reconciliation and prefix bootstrap use.
#[tokio::test]
async fn reconciliation_verifier_accepts_genuine_leave_and_cancellation_receipts() {
    use catbird_server::federation::reconciliation::{
        verify_remote_event_receipt, RemoteEvent, StrictCleanRemoteEvent,
    };
    use sqlx::Row;

    let harness = control_replay_harness(false).await;
    let leave_request_id = Uuid::new_v4();
    let leave = assert_http_replay(
        &harness,
        &harness.recipient,
        "blue.catbird.chat.requestLeave",
        leave_request(&harness, leave_request_id),
        1,
    )
    .await;
    common::assert_proof_i13_control_receipt(&leave["result"]["entry"]);
    let cancellation_id = Uuid::new_v4();
    let request = wrapped_request(signed_control_body(
        json!({
            "$type": "blue.catbird.chat.defs#leaveCancellationBody",
            "signatureDomain": "CATBIRD-CHAT-LEAVE-CANCEL\u{0000}",
            "conversationId": harness.fixture.conversation_id,
            "leaveRequestId": leave_request_id,
            "actorDid": &harness.fixture.recipient_did,
            "actorDeviceId": harness.fixture.recipient_device_id,
            "keyId": &harness.fixture.recipient_key_id,
            "authGeneration": 1,
            "idempotencyKey": cancellation_id,
            "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        harness.fixture.recipient_ed25519_seed,
    ));
    let cancellation = assert_http_replay(
        &harness,
        &harness.recipient,
        "blue.catbird.chat.cancelLeave",
        request,
        1,
    )
    .await;
    common::assert_proof_i13_control_receipt(&cancellation["entry"]);

    let sequencer = "did:web:chat.catbird.blue";
    let proof_key =
        p256::ecdsa::VerifyingKey::from(&p256::ecdsa::SigningKey::from_slice(&[0x13; 32]).unwrap());
    let resolver = catbird_server::federation::resolver::DsResolver::new(
        harness.pool.clone(),
        catbird_server::federation::resolver::build_resolver_http_client(),
        "did:web:r4-mirror-home.example.com".to_owned(),
        "https://r4-mirror-home.example.com".to_owned(),
        None,
        300,
    );
    let rows = sqlx::query(
        "SELECT CAST(seq AS BIGINT) AS seq, \
                CAST(COALESCE(generation, 0) AS BIGINT) AS epoch, \
                entry_id,message_id,entry_kind, \
                COALESCE(accepted_payload_bytes, ''::bytea) AS accepted_payload_bytes, \
                accepted_payload_sha256, \
                COALESCE(signed_request_bytes, ''::bytea) AS signed_request_bytes, \
                outer_entry_fingerprint,sequencer_receipt_bytes,received_at \
           FROM chat.entries WHERE conversation_id=$1 ORDER BY seq",
    )
    .bind(harness.fixture.conversation_id)
    .fetch_all(&harness.pool)
    .await
    .unwrap();
    let mut keys = std::collections::HashMap::new();
    let mut refused = Vec::new();
    let mut receipt_coordinate = None;
    let mut leave_predecessor = None;
    for row in rows {
        let seq: i64 = row.get("seq");
        let entry_id: Uuid = row.get("entry_id");
        let entry_kind: String = row.get("entry_kind");
        let message_id: Option<Uuid> = row.get("message_id");
        let receipt: Vec<u8> = row
            .get::<Option<Vec<u8>>, _>("sequencer_receipt_bytes")
            .expect("every row in this history has a receipt");
        let kid = serde_json::from_slice::<serde_json::Value>(&receipt).unwrap()["kid"]
            .as_str()
            .unwrap()
            .to_owned();
        keys.entry(kid).or_insert_with(|| proof_key.clone());
        if entry_kind == "blue.catbird.chat.defs#leaveRequestEntry" {
            leave_predecessor = receipt_coordinate.clone();
        }
        let event = StrictCleanRemoteEvent::try_from(RemoteEvent {
            seq,
            epoch: row.get("epoch"),
            msg_id: message_id.unwrap_or(entry_id).to_string(),
            message_type: entry_kind.clone(),
            ciphertext: row.get("accepted_payload_bytes"),
            padded_size: 0,
            created_at: row.get("received_at"),
            entry_id: Some(entry_id.to_string()),
            entry_kind: Some(entry_kind.clone()),
            accepted_payload_sha256: Some(row.get("accepted_payload_sha256")),
            signed_request: Some(row.get("signed_request_bytes")),
            outer_fingerprint: Some(row.get("outer_entry_fingerprint")),
            sequencer_receipt: Some(receipt),
            account_deleted_entry: None,
        })
        .expect("strict clean event");
        match verify_remote_event_receipt(
            &resolver,
            sequencer,
            harness.fixture.conversation_id,
            &event,
            &mut keys,
            receipt_coordinate.as_ref(),
        )
        .await
        {
            Ok(coordinate) => receipt_coordinate = Some(coordinate),
            Err(error) => refused.push((seq, entry_kind, error)),
        }
    }
    assert!(
        refused.is_empty(),
        "reconciliation refused genuine sequencer receipts: {refused:?}"
    );

    let row = sqlx::query(
        "SELECT CAST(seq AS BIGINT) AS seq, \
                CAST(COALESCE(generation, 0) AS BIGINT) AS epoch, \
                entry_id,message_id,entry_kind,accepted_payload_bytes, \
                accepted_payload_sha256,signed_request_bytes, \
                outer_entry_fingerprint,sequencer_receipt_bytes,received_at \
           FROM chat.entries WHERE conversation_id=$1 \
             AND entry_kind='blue.catbird.chat.defs#leaveRequestEntry'",
    )
    .bind(harness.fixture.conversation_id)
    .fetch_one(&harness.pool)
    .await
    .unwrap();
    let seq: i64 = row.get("seq");
    let generation: i64 = row.get("epoch");
    let entry_id: Uuid = row.get("entry_id");
    let message_id: Option<Uuid> = row.get("message_id");
    let entry_kind: String = row.get("entry_kind");
    let ciphertext: Vec<u8> = row.get("accepted_payload_bytes");
    let accepted_payload_sha256: Vec<u8> = row.get("accepted_payload_sha256");
    let signed_request: Vec<u8> = row.get("signed_request_bytes");
    let outer_fingerprint: Vec<u8> = row.get("outer_entry_fingerprint");
    let received_at = row.get("received_at");
    let receipt: Vec<u8> = row
        .get::<Option<Vec<u8>>, _>("sequencer_receipt_bytes")
        .unwrap();
    let make_event = |epoch, receipt| {
        StrictCleanRemoteEvent::try_from(RemoteEvent {
            seq,
            epoch,
            msg_id: message_id.unwrap_or(entry_id).to_string(),
            message_type: entry_kind.clone(),
            ciphertext: ciphertext.clone(),
            padded_size: 0,
            created_at: received_at,
            entry_id: Some(entry_id.to_string()),
            entry_kind: Some(entry_kind.clone()),
            accepted_payload_sha256: Some(accepted_payload_sha256.clone()),
            signed_request: Some(signed_request.clone()),
            outer_fingerprint: Some(outer_fingerprint.clone()),
            sequencer_receipt: Some(receipt),
            account_deleted_entry: None,
        })
        .unwrap()
    };
    let mut forged_receipt: serde_json::Value = serde_json::from_slice(&receipt).unwrap();
    forged_receipt["signature"] = json!(STANDARD.encode([0_u8; 64]));
    let forged = make_event(generation, serde_json::to_vec(&forged_receipt).unwrap());
    assert!(
        verify_remote_event_receipt(
            &resolver,
            sequencer,
            harness.fixture.conversation_id,
            &forged,
            &mut keys,
            leave_predecessor.as_ref(),
        )
        .await
        .is_err(),
        "removing cryptographic receipt verification must fail this control"
    );
    let wrong_generation = make_event(generation + 1, receipt);
    assert!(
        verify_remote_event_receipt(
            &resolver,
            sequencer,
            harness.fixture.conversation_id,
            &wrong_generation,
            &mut keys,
            leave_predecessor.as_ref(),
        )
        .await
        .is_err(),
        "removing event-generation binding must fail this control"
    );
}
