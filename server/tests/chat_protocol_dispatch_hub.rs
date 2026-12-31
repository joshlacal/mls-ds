//! Integration tests verifying the device-targeted WebSocket dispatch hub,
//! batched 128-event receipt delivery, zero idle DB polling, cross-instance
//! revocation and retention-floor eviction, and both inline delivery and lean
//! notice paths under entry-read authority changes.
#![cfg(feature = "test-support")]

mod common;

use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_server::chat_protocol::test_support::{
    seed_clean_slate_application_fixture, sign_mutation_json_for_test,
};
use chrono::Utc;
use common::fresh_db::{fresh_fully_migrated_db, DisposableDatabase};
use common::http_acceptance as http;
use ed25519_dalek::SigningKey as EdSigningKey;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::time::Duration as StdDuration;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Error as WsError, Message},
    MaybeTlsStream, WebSocketStream,
};
use uuid::Uuid;

type ClientSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct SessionFixture {
    inventory_session_id_token: String,
    initial_cursor: String,
}

struct RunningServer {
    address: std::net::SocketAddr,
    router: axum::Router,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl RunningServer {
    async fn start(pool: PgPool) -> Self {
        let router = http::router_for_authenticated_acceptance(pool).await;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local listener");
        let address = listener.local_addr().unwrap();
        let (shutdown, stopped) = oneshot::channel();
        let serve_router = router.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, serve_router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .expect("serve router");
        });
        Self {
            address,
            router,
            shutdown: Some(shutdown),
            task,
        }
    }

    async fn bootstrap_session(&self, device: &http::ReadDevice) -> SessionFixture {
        let (status, convos) = http::send(
            self.router.clone(),
            device.get(
                "blue.catbird.chat.getConversations",
                &format!("actorDeviceId={}&limit=50", device.account.device_id),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "getConversations: {convos}");
        let session_token = convos["inventorySessionId"]
            .as_str()
            .expect("inventorySessionId")
            .to_string();
        let initial_cursor = convos["snapshotEventCursor"]
            .as_str()
            .or_else(|| convos["eventCursor"].as_str())
            .unwrap_or(&session_token)
            .to_string();

        let (status, welcomes) = http::send(
            self.router.clone(),
            device.get(
                "blue.catbird.chat.getPendingWelcomes",
                &format!(
                    "actorDeviceId={}&inventorySessionId={session_token}&limit=50",
                    device.account.device_id
                ),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "getPendingWelcomes: {welcomes}");

        let (status, recovery) = http::send(
            self.router.clone(),
            device.get(
                "blue.catbird.chat.getLeafRecoveryInbox",
                &format!(
                    "actorDeviceId={}&inventorySessionId={session_token}&limit=50",
                    device.account.device_id
                ),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "getLeafRecoveryInbox: {recovery}");

        SessionFixture {
            inventory_session_id_token: session_token,
            initial_cursor,
        }
    }

    async fn connect_ws(
        &self,
        device: &http::ReadDevice,
        session: &SessionFixture,
        cursor: &str,
    ) -> ClientSocket {
        let (status, ticket_json) = http::send(
            self.router.clone(),
            http::unsigned_json_request(
                &device.account,
                "blue.catbird.chat.getSubscriptionTicket",
                serde_json::to_vec(&json!({
                    "actorDeviceId": device.account.device_id,
                    "inventorySessionId": session.inventory_session_id_token,
                    "eventCursor": cursor,
                }))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "mint ticket: {ticket_json}");
        let ticket = ticket_json["ticket"].as_str().expect("ticket string");
        let (socket, response) = connect_async(format!(
            "ws://{}/xrpc/blue.catbird.chat.subscribeEvents?cursor={cursor}&ticket={ticket}",
            self.address
        ))
        .await
        .expect("connect ws");
        assert_eq!(response.status().as_u16(), 101);
        socket
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = timeout(StdDuration::from_secs(3), &mut self.task).await;
    }
}

async fn insert_direct_event_for_device(
    pool: &PgPool,
    device: &http::Device,
    issued_at: &str,
) -> (i64, String) {
    let event_id = Uuid::new_v4();
    let payload = serde_json::to_vec(&json!({
        "$type": "blue.catbird.chat.defs#watermarkEvent",
        "issuedAt": issued_at,
    }))
    .unwrap();
    let payload_sha256 = Sha256::digest(&payload).to_vec();
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton = TRUE",
    )
    .fetch_one(pool)
    .await
    .expect("protocol_instance_id");
    let mut tx = pool.begin().await.expect("begin event tx");
    let pos: i64 = sqlx::query_scalar(
        r#"INSERT INTO chat.events(event_id, event_kind, payload_bytes, payload_sha256, created_at, protocol_instance_id)
           VALUES ($1, 'watermark', $2, $3, clock_timestamp(), $4)
           RETURNING event_position"#,
    )
    .bind(event_id)
    .bind(&payload)
    .bind(&payload_sha256)
    .bind(protocol_instance_id)
    .fetch_one(&mut *tx)
    .await
    .expect("insert event");
    let predecessor: Option<i64> = sqlx::query_scalar(
        "SELECT max(event_position) FROM chat.event_recipients WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device.did)
    .bind(device.device_id)
    .fetch_one(&mut *tx)
    .await
    .expect("predecessor position");
    sqlx::query(
        r#"INSERT INTO chat.event_recipients(
               event_position, user_did, device_id, entitlement_kind, audience_predecessor_position
           ) VALUES ($1, $2, $3, 'participant', $4)"#,
    )
    .bind(pos)
    .bind(&device.did)
    .bind(device.device_id)
    .bind(predecessor)
    .execute(&mut *tx)
    .await
    .expect("insert recipient");
    tx.commit().await.expect("commit event");
    (pos, issued_at.to_string())
}

async fn recv_event_frame(socket: &mut ClientSocket, wait: StdDuration) -> Value {
    timeout(wait, async {
        loop {
            match socket
                .next()
                .await
                .expect("socket still open")
                .expect("valid ws frame")
            {
                Message::Binary(bytes) => {
                    let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(bytes.as_slice());
                    let _header: serde_json::Value =
                        serde::Deserialize::deserialize(&mut de).expect("decode cbor header");
                    let body: serde_json::Value =
                        serde::Deserialize::deserialize(&mut de).expect("decode cbor body");
                    return body;
                }
                Message::Ping(payload) => {
                    socket.send(Message::Pong(payload)).await.unwrap();
                }
                Message::Pong(_) => {}
                other => panic!("unexpected ws frame: {other:?}"),
            }
        }
    })
    .await
    .expect("timed out waiting for event frame")
}

async fn expect_socket_closed(socket: &mut ClientSocket, wait: StdDuration) {
    timeout(wait, async {
        loop {
            match socket.next().await {
                None | Some(Ok(Message::Close(_))) => return,
                Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => return,
                Some(Ok(Message::Ping(p))) => {
                    let _ = socket.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(other) => panic!("expected socket closure, got {other:?}"),
            }
        }
    })
    .await
    .expect("socket did not close within invalidation bound");
}

async fn owned_db(prefix: &str) -> (PgPool, DisposableDatabase) {
    let db = fresh_fully_migrated_db(prefix).await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    (pool, db)
}

async fn recv_message_available(
    socket: &mut ClientSocket,
    expected_seq: i64,
    wait: StdDuration,
) -> (
    catbird_server::blue_catbird::chat::MessageAvailableEvent,
    String,
) {
    timeout(wait, async {
        loop {
            match socket
                .next()
                .await
                .expect("socket still open")
                .expect("valid ws frame")
            {
                Message::Binary(bin) => {
                    let decoded = petrel_core::subscription::decode_subscription_frame::<
                        catbird_server::blue_catbird::chat::subscribe_events::SubscribeEvents,
                    >(&bin)
                    .expect("decode ATProto subscription frame");
                    if let petrel_core::subscription::DecodedSubscriptionFrame::Message {
                        message:
                            catbird_server::blue_catbird::chat::SubscriptionMessage::EventEnvelope(
                                env,
                            ),
                        ..
                    } = decoded
                    {
                        if let catbird_server::blue_catbird::chat::ProtocolEventPayload::MessageAvailableEvent(
                            ev,
                        ) = env.payload
                        {
                            if ev.seq == expected_seq {
                                return (*ev, env.cursor.to_string());
                            }
                        }
                    }
                }
                Message::Ping(payload) => {
                    socket.send(Message::Pong(payload)).await.unwrap();
                }
                Message::Pong(_) => {}
                other => panic!("unexpected ws frame: {other:?}"),
            }
        }
    })
    .await
    .expect("timed out waiting for messageAvailableEvent")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_delivery_and_lean_notice_paths_follow_entry_read_authority() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let (pool, _db) = owned_db("clean_slate_").await;
    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("seed clean-slate application fixture");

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
    let sender_ed = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);
    http::register_read_key(sender_dev.device_id, &sender_ed);

    let recip_p256 = http::random_p256();
    let recip_jwk = http::public_jwk(&recip_p256);
    let recip_account = http::Device {
        did: fixture.recipient_did.clone(),
        device_id: fixture.recipient_device_id,
        jkt: http::jwk_thumbprint(&recip_jwk),
        signing: recip_p256,
        jwk: recip_jwk,
    };
    http::cache_device_did(&recip_account).await;
    let recip_ed = EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed);
    http::register_read_key(recip_account.device_id, &recip_ed);
    let recip_dev = http::ReadDevice {
        account: recip_account,
        key: recip_ed,
    };

    let router = http::router_for_authenticated_acceptance_without_i13(pool.clone()).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local listener");
    let address = listener.local_addr().unwrap();
    let (shutdown, stopped) = oneshot::channel();
    let serve_router = router.clone();
    let task = tokio::spawn(async move {
        axum::serve(listener, serve_router)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .expect("serve router");
    });
    let server = RunningServer {
        address,
        router,
        shutdown: Some(shutdown),
        task,
    };

    let session = server.bootstrap_session(&recip_dev).await;
    let mut live_ws = server
        .connect_ws(&recip_dev, &session, &session.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(150)).await;

    let template_body = fixture.signed_request["body"].clone();
    let send_msg = |counter: u64| {
        let router = server.router.clone();
        let sender_dev = &sender_dev;
        let sender_ed = &sender_ed;
        let template_body = &template_body;
        async move {
            let msg_id = Uuid::new_v4();
            let mut body = template_body.clone();
            body["messageId"] = json!(msg_id.to_string());
            body["sendCounter"] = json!(counter);
            body["signedAt"] =
                json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
            body["aad"]["messageId"] = json!(STANDARD.encode(msg_id.as_bytes()));
            let signed = sign_mutation_json_for_test(&body, sender_ed).unwrap();
            let (status, resp) = http::send(
                router,
                http::unsigned_json_request(
                    sender_dev,
                    "blue.catbird.chat.sendMessage",
                    serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "sendMessage #{counter}: {resp}");
            resp["entry"]["seq"].as_i64().unwrap()
        }
    };

    // 1. Inline delivery path: active open-leaf recipient receives inline entry.
    let seq_inline = send_msg(1).await;
    let (delivered, cursor_inline) =
        recv_message_available(&mut live_ws, seq_inline, StdDuration::from_secs(5)).await;
    let entry = delivered
        .entry
        .expect("entitled open-leaf device must receive inline ApplicationEntry");
    assert_eq!(entry.seq, seq_inline);
    assert_eq!(
        entry.conversation_id.as_ref(),
        fixture.conversation_id.to_string()
    );
    let _ = live_ws.close(None).await;

    // 2. Lean notice path: send a second message while disconnected, then
    // withhold current entry-read authority via quarantine before delivering it.
    let seq_notice = send_msg(2).await;
    sqlx::query(
        "INSERT INTO federation_sync_state
         (convo_id, sequencer_ds_did, status, quarantined_at, quarantine_reason, first_mismatch_seq)
         VALUES ($1, $2, 'quarantined', now(), 'prefix_mismatch', 1)",
    )
    .bind(fixture.conversation_id.to_string())
    .bind("did:web:chat.catbird.blue")
    .execute(&pool)
    .await
    .unwrap();

    // 2a. Connect from the snapshot cursor while quarantined:
    // - seq_inline replays its previously sealed cursor with inline entry stripped.
    // - seq_notice is delivered for the first time while quarantined, emitting a
    //   lean notice and sealing its new cursor receipt cleanly.
    let mut catchup_ws = server
        .connect_ws(&recip_dev, &session, &session.initial_cursor)
        .await;
    let (replayed_first, replayed_cursor_first) =
        recv_message_available(&mut catchup_ws, seq_inline, StdDuration::from_secs(5)).await;
    assert_eq!(replayed_cursor_first, cursor_inline);
    assert!(
        replayed_first.entry.is_none(),
        "quarantined replay must strip inline entry"
    );
    assert!(
        replayed_first.sequencer_receipt.is_none(),
        "quarantined replay must strip sequencer receipt"
    );
    let (first_notice, cursor_notice) =
        recv_message_available(&mut catchup_ws, seq_notice, StdDuration::from_secs(5)).await;
    assert_eq!(first_notice.seq, seq_notice);
    assert!(
        first_notice.entry.is_none(),
        "quarantined first-time delivery must omit inline entry"
    );
    assert!(
        first_notice.sequencer_receipt.is_none(),
        "quarantined first-time delivery must omit sequencer receipt"
    );
    let _ = catchup_ws.close(None).await;

    // 2b. Replaying again from the snapshot cursor while quarantined preserves
    // both sealed cursors (including the lean notice's receipt) with no inline entries.
    let mut replay_ws = server
        .connect_ws(&recip_dev, &session, &session.initial_cursor)
        .await;
    let (replayed_again_first, replayed_again_cursor_first) =
        recv_message_available(&mut replay_ws, seq_inline, StdDuration::from_secs(5)).await;
    assert_eq!(replayed_again_cursor_first, cursor_inline);
    assert!(replayed_again_first.entry.is_none());
    assert!(replayed_again_first.sequencer_receipt.is_none());
    let (replayed_second, replayed_cursor_second) =
        recv_message_available(&mut replay_ws, seq_notice, StdDuration::from_secs(5)).await;
    assert_eq!(replayed_cursor_second, cursor_notice);
    assert!(replayed_second.entry.is_none());
    assert!(replayed_second.sequencer_receipt.is_none());

    // 3. Clearing quarantine restores inline delivery for subsequent messages.
    sqlx::query("DELETE FROM federation_sync_state WHERE convo_id = $1")
        .bind(fixture.conversation_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let seq_restored = send_msg(3).await;
    let (restored, _) =
        recv_message_available(&mut replay_ws, seq_restored, StdDuration::from_secs(5)).await;
    let restored_entry = restored
        .entry
        .expect("clearing quarantine must restore inline entry delivery");
    assert_eq!(restored_entry.seq, seq_restored);

    let _ = replay_ws.close(None).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_socket_does_not_poll_db_and_unrelated_writes_wake_only_target_device() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("clean_slate_").await;
    let device_a = http::seed_read_device(&pool).await;
    let device_b = http::seed_read_device(&pool).await;

    let server = RunningServer::start(pool.clone()).await;
    let session_a = server.bootstrap_session(&device_a).await;
    let session_b = server.bootstrap_session(&device_b).await;

    let mut socket_a = server
        .connect_ws(&device_a, &session_a, &session_a.initial_cursor)
        .await;
    let mut socket_b = server
        .connect_ws(&device_b, &session_b, &session_b.initial_cursor)
        .await;

    // Allow initial catch-up to settle, then verify zero active DB queries while idle.
    sleep(StdDuration::from_millis(400)).await;
    let active_queries_before: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM pg_stat_activity WHERE datname = current_database() AND state = 'active' AND pid <> pg_backend_pid()",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        active_queries_before, 0,
        "idle sockets must not hold active DB queries"
    );

    // Emit an event exclusively for device A.
    let (_pos, issued_a) =
        insert_direct_event_for_device(&pool, &device_a.account, "2026-09-27T08:31:28.000001Z")
            .await;

    // Device A receives the event promptly via DeviceDispatchHub.
    let frame = recv_event_frame(&mut socket_a, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame["payload"]["issuedAt"].as_str(),
        Some(issued_a.as_str()),
        "device A must receive its targeted event: {frame}"
    );

    // Device B must receive NO frame at all.
    let b_frame = timeout(StdDuration::from_millis(700), socket_b.next()).await;
    assert!(
        b_frame.is_err(),
        "unrelated device B must not receive any frame on write to device A"
    );

    // Verify zero event cursor receipts were written for device B.
    let b_receipts: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM chat.event_cursor_receipts WHERE user_did = $1 AND device_id = $2 AND event_position > 0",
    )
    .bind(&device_b.account.did)
    .bind(device_b.account.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(b_receipts, 0);

    let _ = socket_a.close(None).await;
    let _ = socket_b.close(None).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batched_delivery_128_events_seals_receipts_and_replays_idempotently() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("clean_slate_").await;
    let device = http::seed_read_device(&pool).await;

    let server = RunningServer::start(pool.clone()).await;
    let session = server.bootstrap_session(&device).await;
    let mut socket = server
        .connect_ws(&device, &session, &session.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(200)).await;

    // Insert 128 events in one transaction so the device receives a full BATCH_SIZE burst.
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton = TRUE",
    )
    .fetch_one(&pool)
    .await
    .expect("protocol_instance_id");
    let mut expected_issued = Vec::with_capacity(128);
    let mut tx = pool.begin().await.expect("begin 128-event burst");
    let mut predecessor: Option<i64> = sqlx::query_scalar(
        "SELECT max(event_position) FROM chat.event_recipients WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device.account.did)
    .bind(device.account.device_id)
    .fetch_one(&mut *tx)
    .await
    .expect("predecessor position");
    for idx in 0..128_u32 {
        let event_id = Uuid::new_v4();
        let issued_at = format!("2026-09-27T08:31:28.{idx:06}Z");
        expected_issued.push(issued_at.clone());
        let payload = serde_json::to_vec(&json!({
            "$type": "blue.catbird.chat.defs#watermarkEvent",
            "issuedAt": issued_at,
        }))
        .unwrap();
        let payload_sha256 = Sha256::digest(&payload).to_vec();
        let pos: i64 = sqlx::query_scalar(
            r#"INSERT INTO chat.events(event_id, event_kind, payload_bytes, payload_sha256, created_at, protocol_instance_id)
               VALUES ($1, 'watermark', $2, $3, clock_timestamp(), $4)
               RETURNING event_position"#,
        )
        .bind(event_id)
        .bind(&payload)
        .bind(&payload_sha256)
        .bind(protocol_instance_id)
        .fetch_one(&mut *tx)
        .await
        .expect("insert burst event");
        sqlx::query(
            "INSERT INTO chat.event_recipients(event_position, user_did, device_id, entitlement_kind, audience_predecessor_position) VALUES ($1, $2, $3, 'participant', $4)",
        )
        .bind(pos)
        .bind(&device.account.did)
        .bind(device.account.device_id)
        .bind(predecessor)
        .execute(&mut *tx)
        .await
        .expect("insert burst recipient");
        predecessor = Some(pos);
    }
    tx.commit().await.expect("commit 128-event burst");

    let mut received_cursors = Vec::with_capacity(128);
    for (idx, expected_ts) in expected_issued.iter().enumerate() {
        let frame = recv_event_frame(&mut socket, StdDuration::from_secs(5)).await;
        assert_eq!(
            frame["payload"]["issuedAt"].as_str(),
            Some(expected_ts.as_str()),
            "burst event {idx} must arrive in exact order: {frame}"
        );
        let cursor = frame["cursor"]
            .as_str()
            .expect("sealed cursor on emitted frame")
            .to_string();
        received_cursors.push(cursor);
    }

    let receipt_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM chat.event_cursor_receipts WHERE user_did = $1 AND device_id = $2 AND event_position > 0",
    )
    .bind(&device.account.did)
    .bind(device.account.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        receipt_count, 128,
        "all 128 events must have persisted sealed cursor receipts"
    );

    let _ = socket.close(None).await;
    sleep(StdDuration::from_millis(150)).await;

    // Reconnect from the session's snapshot cursor and verify exact idempotent replay
    // of all 128 events reusing the persisted sealed cursor receipts in one batch.
    let mut replay_socket = server
        .connect_ws(&device, &session, &session.initial_cursor)
        .await;
    for (idx, expected_ts) in expected_issued.iter().enumerate() {
        let frame = recv_event_frame(&mut replay_socket, StdDuration::from_secs(5)).await;
        assert_eq!(
            frame["payload"]["issuedAt"].as_str(),
            Some(expected_ts.as_str()),
            "replayed event {idx} must match exact order",
        );
        assert_eq!(
            frame["cursor"].as_str(),
            Some(received_cursors[idx].as_str()),
            "replayed event {idx} must reuse persisted sealed cursor"
        );
    }

    let receipt_count_after: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM chat.event_cursor_receipts WHERE user_did = $1 AND device_id = $2 AND event_position > 0",
    )
    .bind(&device.account.did)
    .bind(device.account.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        receipt_count_after, 128,
        "replay must not create duplicate receipts"
    );

    let _ = replay_socket.close(None).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_instance_revocation_and_retention_floor_evict_affected_sockets_promptly() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("clean_slate_").await;
    let device_a = http::seed_read_device(&pool).await;
    let device_b = http::seed_read_device(&pool).await;

    let server = RunningServer::start(pool.clone()).await;
    let session_a = server.bootstrap_session(&device_a).await;
    let session_b = server.bootstrap_session(&device_b).await;

    let mut socket_a = server
        .connect_ws(&device_a, &session_a, &session_a.initial_cursor)
        .await;
    let mut socket_b = server
        .connect_ws(&device_b, &session_b, &session_b.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(300)).await;

    // Simulate another server instance revoking device A directly in PostgreSQL.
    sqlx::query(
        "UPDATE chat.devices SET status = 'revoked', revoked_at = clock_timestamp() WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device_a.account.did)
    .bind(device_a.account.device_id)
    .execute(&pool)
    .await
    .expect("revoke device A directly in PG");

    // Device A must disconnect promptly via the shared coordinator (well below the 60s safety interval).
    expect_socket_closed(&mut socket_a, StdDuration::from_secs(3)).await;

    // Device B must remain connected and able to receive events!
    let (_pos_b, issued_b) =
        insert_direct_event_for_device(&pool, &device_b.account, "2026-09-27T08:31:29.000001Z")
            .await;
    let frame_b = recv_event_frame(&mut socket_b, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_b["payload"]["issuedAt"].as_str(),
        Some(issued_b.as_str())
    );

    // Now simulate another server instance advancing chat.event_retention.retained_floor
    // past device B's cursor position. Drop the disposable DB's session-pin FK so we can
    // exercise retention-floor eviction while socket B is live.
    let mut ret_tx = pool.begin().await.expect("begin retention advance");
    sqlx::query(
        "ALTER TABLE chat.inventory_sessions DROP CONSTRAINT inventory_sessions_retention_binding_fk",
    )
    .execute(&mut *ret_tx)
    .await
    .expect("drop test FK to advance retained_floor");
    sqlx::query(
        "UPDATE chat.event_retention SET retained_floor = retained_floor + 100, updated_at = clock_timestamp()",
    )
    .execute(&mut *ret_tx)
    .await
    .expect("advance retained_floor");
    ret_tx.commit().await.expect("commit retention advance");

    // Device B must now disconnect promptly via the shared coordinator's cached fence update.
    expect_socket_closed(&mut socket_b, StdDuration::from_secs(3)).await;

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_instance_revocation_and_retention_floor_evict_under_sustained_commit_wakeups() {
    use std::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    };

    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");

    let (pool, _db) = owned_db("clean_slate_").await;
    let device_a = http::seed_read_device(&pool).await;
    let device_b = http::seed_read_device(&pool).await;
    let unrelated_device = http::seed_read_device(&pool).await;

    let (router, runtime) =
        http::router_and_runtime_for_authenticated_acceptance(pool.clone()).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local listener");
    let address = listener.local_addr().unwrap();
    let (shutdown, stopped) = oneshot::channel();
    let serve_router = router.clone();
    let task = tokio::spawn(async move {
        axum::serve(listener, serve_router)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .expect("serve router");
    });
    let server = RunningServer {
        address,
        router,
        shutdown: Some(shutdown),
        task,
    };

    let session_a = server.bootstrap_session(&device_a).await;
    let session_b = server.bootstrap_session(&device_b).await;

    let mut socket_a = server
        .connect_ws(&device_a, &session_a, &session_a.initial_cursor)
        .await;
    let mut socket_b = server
        .connect_ws(&device_b, &session_b, &session_b.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(300)).await;

    // Drive durable commits and coordinator wakeups faster than SHARED_POLL_INTERVAL (250ms)
    // so coordinator_wake.notified() fires continuously throughout both eviction windows.
    let stop_driver = Arc::new(AtomicBool::new(false));
    let commit_count = Arc::new(AtomicU64::new(0));
    let driver_stop = Arc::clone(&stop_driver);
    let driver_commits = Arc::clone(&commit_count);
    let driver_pool = pool.clone();
    let driver_runtime = Arc::clone(&runtime);
    let driver_device = unrelated_device.account;
    let driver_task = tokio::spawn(async move {
        let mut counter = 1_u64;
        while !driver_stop.load(Ordering::Relaxed) {
            let issued_at = format!(
                "2026-09-27T08:34:{:02}.{:06}Z",
                (counter / 1000) % 60,
                counter % 1_000_000
            );
            insert_direct_event_for_device(&driver_pool, &driver_device, &issued_at).await;
            driver_runtime.notify_events();
            driver_commits.fetch_add(1, Ordering::Relaxed);
            counter += 1;
            sleep(StdDuration::from_millis(50)).await;
        }
    });

    // Wait until the commit driver is actively waking the coordinator.
    timeout(StdDuration::from_secs(3), async {
        while commit_count.load(Ordering::Relaxed) < 5 {
            sleep(StdDuration::from_millis(25)).await;
        }
    })
    .await
    .expect("commit driver should start committing promptly");

    let commits_before_revoke = commit_count.load(Ordering::Relaxed);

    // Simulate another server instance revoking device A directly in PostgreSQL.
    sqlx::query(
        "UPDATE chat.devices SET status = 'revoked', revoked_at = clock_timestamp() WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device_a.account.did)
    .bind(device_a.account.device_id)
    .execute(&pool)
    .await
    .expect("revoke device A directly in PG");

    // Device A must still disconnect promptly despite continuous commit wakeups.
    expect_socket_closed(&mut socket_a, StdDuration::from_secs(3)).await;

    // Device B must remain connected and able to receive events while commits continue.
    let (_pos_b, issued_b) =
        insert_direct_event_for_device(&pool, &device_b.account, "2026-09-27T08:35:00.000001Z")
            .await;
    let frame_b = recv_event_frame(&mut socket_b, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_b["payload"]["issuedAt"].as_str(),
        Some(issued_b.as_str())
    );

    // Advance chat.event_retention.retained_floor past device B's cursor position while
    // the background commit driver continues waking the coordinator.
    let mut ret_tx = pool.begin().await.expect("begin retention advance");
    sqlx::query(
        "ALTER TABLE chat.inventory_sessions DROP CONSTRAINT inventory_sessions_retention_binding_fk",
    )
    .execute(&mut *ret_tx)
    .await
    .expect("drop test FK to advance retained_floor");
    sqlx::query(
        "UPDATE chat.event_retention SET retained_floor = retained_floor + 100, updated_at = clock_timestamp()",
    )
    .execute(&mut *ret_tx)
    .await
    .expect("advance retained_floor");
    ret_tx.commit().await.expect("commit retention advance");

    // Device B must now disconnect promptly via the shared coordinator's cached fence update.
    expect_socket_closed(&mut socket_b, StdDuration::from_secs(3)).await;

    stop_driver.store(true, Ordering::Relaxed);
    driver_task
        .await
        .expect("background commit driver exited cleanly");
    assert!(
        commit_count.load(Ordering::Relaxed) > commits_before_revoke,
        "background commit driver must have continued committing during eviction"
    );

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_order_commits_across_devices_do_not_skip_earlier_event() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("clean_slate_").await;
    let device_a = http::seed_read_device(&pool).await;
    let device_b = http::seed_read_device(&pool).await;

    let server = RunningServer::start(pool.clone()).await;
    let session_a = server.bootstrap_session(&device_a).await;
    let session_b = server.bootstrap_session(&device_b).await;

    let mut socket_a = server
        .connect_ws(&device_a, &session_a, &session_a.initial_cursor)
        .await;
    let mut socket_b = server
        .connect_ws(&device_b, &session_b, &session_b.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(300)).await;

    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton = TRUE",
    )
    .fetch_one(&pool)
    .await
    .expect("protocol_instance_id");

    // Start transaction A (allocates position N) and hold it uncommitted.
    let issued_a = "2026-09-27T08:40:00.000001Z";
    let payload_a = serde_json::to_vec(&json!({
        "$type": "blue.catbird.chat.defs#watermarkEvent",
        "issuedAt": issued_a,
    }))
    .unwrap();
    let payload_a_sha256 = Sha256::digest(&payload_a).to_vec();
    let mut tx_a = pool.begin().await.expect("begin tx_a");
    let pos_a: i64 = sqlx::query_scalar(
        r#"INSERT INTO chat.events(event_id, event_kind, payload_bytes, payload_sha256, created_at, protocol_instance_id)
           VALUES ($1, 'watermark', $2, $3, clock_timestamp(), $4)
           RETURNING event_position"#,
    )
    .bind(Uuid::new_v4())
    .bind(&payload_a)
    .bind(&payload_a_sha256)
    .bind(protocol_instance_id)
    .fetch_one(&mut *tx_a)
    .await
    .expect("insert event A");
    let pred_a: Option<i64> = sqlx::query_scalar(
        "SELECT max(event_position) FROM chat.event_recipients WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device_a.account.did)
    .bind(device_a.account.device_id)
    .fetch_one(&mut *tx_a)
    .await
    .expect("predecessor A");
    sqlx::query(
        r#"INSERT INTO chat.event_recipients(
               event_position, user_did, device_id, entitlement_kind, audience_predecessor_position
           ) VALUES ($1, $2, $3, 'participant', $4)"#,
    )
    .bind(pos_a)
    .bind(&device_a.account.did)
    .bind(device_a.account.device_id)
    .bind(pred_a)
    .execute(&mut *tx_a)
    .await
    .expect("insert recipient A");

    // Start transaction B (allocates position N+1 > N) and commit it BEFORE tx_a commits.
    let (pos_b, issued_b) =
        insert_direct_event_for_device(&pool, &device_b.account, "2026-09-27T08:40:00.000002Z")
            .await;
    assert!(
        pos_b > pos_a,
        "transaction B must allocate a higher event_position than uncommitted transaction A"
    );

    // Wait for device B to receive event N+1 so the coordinator has definitely processed N+1.
    let frame_b = recv_event_frame(&mut socket_b, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_b["payload"]["issuedAt"].as_str(),
        Some(issued_b.as_str()),
        "device B must receive event N+1 promptly: {frame_b}"
    );

    // Now commit transaction A (position N < N+1).
    tx_a.commit().await.expect("commit tx_a");

    // Device A must receive event N promptly without waiting for the 60s safety_reconcile fallback.
    let frame_a = recv_event_frame(&mut socket_a, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_a["payload"]["issuedAt"].as_str(),
        Some(issued_a),
        "device A must receive out-of-order committed event N promptly: {frame_a}"
    );

    let _ = socket_a.close(None).await;
    let _ = socket_b.close(None).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiple_sockets_for_same_device_deliver_all_events_without_drops() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("clean_slate_").await;
    let device = http::seed_read_device(&pool).await;

    let server = RunningServer::start(pool.clone()).await;
    let session = server.bootstrap_session(&device).await;

    let mut socket_1 = server
        .connect_ws(&device, &session, &session.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(200)).await;

    // Advance socket_1 ahead with a first event before socket_2 connects from the earlier cursor.
    let (_pos_1, issued_1) =
        insert_direct_event_for_device(&pool, &device.account, "2026-09-27T08:41:00.000001Z").await;
    let frame_1 = recv_event_frame(&mut socket_1, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_1["payload"]["issuedAt"].as_str(),
        Some(issued_1.as_str())
    );

    // Connect a second socket for the same device starting from the earlier initial cursor.
    let mut socket_2 = server
        .connect_ws(&device, &session, &session.initial_cursor)
        .await;
    let frame_2_replay = recv_event_frame(&mut socket_2, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_2_replay["payload"]["issuedAt"].as_str(),
        Some(issued_1.as_str())
    );

    // Emit a new live event and verify BOTH sockets receive it promptly.
    let (_pos_2, issued_2) =
        insert_direct_event_for_device(&pool, &device.account, "2026-09-27T08:41:00.000002Z").await;
    let frame_1_live = recv_event_frame(&mut socket_1, StdDuration::from_secs(3)).await;
    let frame_2_live = recv_event_frame(&mut socket_2, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame_1_live["payload"]["issuedAt"].as_str(),
        Some(issued_2.as_str())
    );
    assert_eq!(
        frame_2_live["payload"]["issuedAt"].as_str(),
        Some(issued_2.as_str())
    );

    let _ = socket_1.close(None).await;
    let _ = socket_2.close(None).await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_after_idle_background_writes_delivers_only_new_events() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("clean_slate_").await;
    let device_a = http::seed_read_device(&pool).await;
    let device_b = http::seed_read_device(&pool).await;

    let server = RunningServer::start(pool.clone()).await;
    let session_a1 = server.bootstrap_session(&device_a).await;

    // Connect once to start the shared coordinator, then disconnect all sockets.
    let mut socket_a1 = server
        .connect_ws(&device_a, &session_a1, &session_a1.initial_cursor)
        .await;
    sleep(StdDuration::from_millis(200)).await;
    let _ = socket_a1.close(None).await;
    sleep(StdDuration::from_millis(200)).await;

    // Commit background events while zero sockets are connected.
    for idx in 0..10_u32 {
        let ts = format!("2026-09-27T08:42:00.{idx:06}Z");
        insert_direct_event_for_device(&pool, &device_b.account, &ts).await;
    }
    insert_direct_event_for_device(&pool, &device_a.account, "2026-09-27T08:42:01.000000Z").await;

    // Reconnect device A from a fresh session snapshot after the idle period.
    let session_a2 = server.bootstrap_session(&device_a).await;
    let mut socket_a2 = server
        .connect_ws(&device_a, &session_a2, &session_a2.initial_cursor)
        .await;

    // No historical events should be delivered on the fresh snapshot cursor.
    let unexpected = timeout(StdDuration::from_millis(600), socket_a2.next()).await;
    assert!(
        unexpected.is_err(),
        "reconnected socket must not receive historical background events"
    );

    // Subsequent events above the bound scan_position must arrive promptly.
    let (_pos_new, issued_new) =
        insert_direct_event_for_device(&pool, &device_a.account, "2026-09-27T08:42:02.000000Z")
            .await;
    let frame = recv_event_frame(&mut socket_a2, StdDuration::from_secs(3)).await;
    assert_eq!(
        frame["payload"]["issuedAt"].as_str(),
        Some(issued_new.as_str()),
        "new event after idle reconnect must arrive promptly: {frame}"
    );

    let _ = socket_a2.close(None).await;
    server.stop().await;
}
