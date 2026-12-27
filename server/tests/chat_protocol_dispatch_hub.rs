//! Integration tests verifying the device-targeted WebSocket dispatch hub,
//! indexed `visible_events` query plan, batched 128-event receipt delivery,
//! zero idle DB polling, and cross-instance PostgreSQL LISTEN/NOTIFY
//! revocation and retention-floor eviction.
#![cfg(feature = "test-support")]

mod common;

use axum::http::StatusCode;
use common::fresh_db::{fresh_fully_migrated_db, DisposableDatabase};
use common::http_acceptance as http;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn visible_events_query_plan_uses_indexed_columns_without_jsonb_or_regex() {
    let (pool, _db) = owned_db("chat_dispatch_hub_").await;
    let device = http::seed_device(&pool).await;
    let convo_id = Uuid::new_v4();
    let event_id = Uuid::new_v4();
    let payload = serde_json::to_vec(&json!({
        "$type": "blue.catbird.chat.subscribeEvents#messageAvailable",
        "conversationId": convo_id.to_string(),
    }))
    .unwrap();
    let payload_sha256 = Sha256::digest(&payload).to_vec();
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton = TRUE",
    )
    .fetch_one(&pool)
    .await
    .expect("protocol_instance_id");

    // Insert without explicit conversation_id to verify the BEFORE INSERT trigger populates it.
    let (pos, stored_convo_id): (i64, Option<Uuid>) = sqlx::query_as(
        r#"INSERT INTO chat.events(event_id, event_kind, payload_bytes, payload_sha256, created_at, protocol_instance_id)
           VALUES ($1, 'messageAvailable', $2, $3, clock_timestamp(), $4)
           RETURNING event_position, conversation_id"#,
    )
    .bind(event_id)
    .bind(&payload)
    .bind(&payload_sha256)
    .bind(protocol_instance_id)
    .fetch_one(&pool)
    .await
    .expect("insert event");
    assert_eq!(
        stored_convo_id,
        Some(convo_id),
        "chat.events.conversation_id must be populated structurally"
    );

    sqlx::query(
        "INSERT INTO chat.event_recipients(event_position, user_did, device_id, entitlement_kind, audience_predecessor_position) VALUES ($1, $2, $3, 'participant', NULL)",
    )
    .bind(pos)
    .bind(&device.did)
    .bind(device.device_id)
    .execute(&pool)
    .await
    .expect("insert recipient");

    let plan_rows: Vec<(String,)> = sqlx::query_as(
        r#"EXPLAIN (FORMAT TEXT)
           SELECT event.event_position, event.payload_bytes,
                  event.payload_sha256, event.created_at
             FROM chat.event_recipients recipient
             JOIN chat.events event USING (event_position)
            WHERE recipient.user_did = $1
              AND recipient.device_id = $2
              AND event.protocol_instance_id = $3
              AND event.event_position > $4
              AND event.event_position <= $5
              AND (event.event_kind IN ('watermark', 'conversationClosed', 'joinRequest')
                   OR EXISTS (SELECT 1 FROM chat.conversations c
                       WHERE c.conversation_id = COALESCE(
                           event.conversation_id,
                           (SELECT w.conversation_id FROM chat.welcome_bundles w
                             WHERE w.welcome_id = event.welcome_id))
                         AND c.protocol_version = ANY($6::text[])))
            ORDER BY event.event_position
            LIMIT $7"#,
    )
    .bind(&device.did)
    .bind(device.device_id)
    .bind(protocol_instance_id)
    .bind(0_i64)
    .bind(pos)
    .bind(vec!["1.0".to_string()])
    .bind(128_i64)
    .fetch_all(&pool)
    .await
    .expect("explain visible_events");

    let plan = plan_rows
        .into_iter()
        .map(|(line,)| line)
        .collect::<Vec<_>>()
        .join("\n");
    let lower = plan.to_lowercase();
    assert!(
        !lower.contains("convert_from"),
        "visible_events plan must not call convert_from:\n{plan}"
    );
    assert!(
        !lower.contains("jsonb"),
        "visible_events plan must not cast to jsonb:\n{plan}"
    );
    assert!(
        !lower.contains("~*"),
        "visible_events plan must not use regex operators:\n{plan}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_socket_does_not_poll_db_and_unrelated_writes_wake_only_target_device() {
    std::env::set_var("CHAT_WS_SAFETY_RECONCILE_MS", "60000");
    let (pool, _db) = owned_db("chat_dispatch_hub_").await;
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

    // Device A receives the event promptly via PG LISTEN/NOTIFY + DeviceDispatchHub.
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
    let (pool, _db) = owned_db("chat_dispatch_hub_").await;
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
    let (pool, _db) = owned_db("chat_dispatch_hub_").await;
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

    // Device A must disconnect promptly via PG LISTEN/NOTIFY (well below the 60s safety interval).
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
    // exercise the real AFTER UPDATE ON chat.event_retention trigger while socket B is live.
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

    // Device B must now disconnect promptly via PG LISTEN/NOTIFY.
    expect_socket_closed(&mut socket_b, StdDuration::from_secs(3)).await;

    server.stop().await;
}
