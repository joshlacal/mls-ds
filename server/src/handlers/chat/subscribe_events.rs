//! `blue.catbird.chat.subscribeEvents` ticket-only WebSocket compositor.

use std::{collections::HashMap, num::NonZeroU64, sync::Arc, time::Duration};

use crate::blue_catbird::chat::SubscriptionMessage;
use axum::{
    extract::{
        ws::{close_code, CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade},
        RawQuery, State,
    },
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures::StreamExt;
use serde::Deserialize;

use crate::realtime::StreamEvent;
use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::{
            subscription::{
                ensure_initial_receipt, flush_channel_device_cursors, materialize_channel_envelope,
                materialize_envelope_with_durable_predecessor, replay_high_water, visible_events,
                CHANNEL_CURSOR_FLUSH_BATCH_THRESHOLD, CHANNEL_CURSOR_FLUSH_INTERVAL,
            },
            ticket::{
                consume_subscription_ticket, ticket_hash, ConsumedTicket, TicketRepositoryError,
                SUBSCRIBE_EVENTS_PATH,
            },
        },
    },
    storage::DbPool,
};

use super::{context, errors::ChatFailure, runtime::ChatRuntime};

const ENDPOINT: ChatEndpoint = ChatEndpoint::SubscribeEvents;
const BATCH_SIZE: i64 = 128;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const RECONCILE_INTERVAL: Duration = Duration::from_millis(250);
const MAX_INBOUND_FRAMES_PER_SECOND: u32 = 32;
const WS_SLOT_RETRY_AFTER_SECS: NonZeroU64 = match NonZeroU64::new(5) {
    Some(secs) => secs,
    None => unreachable!(),
};

/// RFC 6455 close code for cursor/ticket expiry during an active stream.
const CLOSE_CODE_CURSOR_EXPIRED: u16 = 4003;

/// Internal reason a `stream()` / `send_through()` step terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamCloseError {
    /// Transport already closed or errored; no close frame can be delivered.
    TransportClosed,
    /// Explicit server-initiated RFC 6455 close frame `(code, reason)`.
    CloseFrame(u16, &'static str),
}

async fn send_close_frame(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: Utf8Bytes::from_static(reason),
        })))
        .await;
}

fn ticket_error_close_code_and_reason(error: &TicketRepositoryError) -> (u16, &'static str) {
    match error {
        TicketRepositoryError::CursorExpired | TicketRepositoryError::TicketExpired => {
            (CLOSE_CODE_CURSOR_EXPIRED, "CursorExpired")
        }
        TicketRepositoryError::DeviceBindingMismatch => {
            super::runtime::WsCloseReason::DeviceRevoked.close_code_and_reason()
        }
        TicketRepositoryError::Database(_) => (close_code::ERROR, "StorageError"),
        _ => (close_code::ERROR, "CursorError"),
    }
}

/// ATProto subscriptions carry two consecutive DAG-CBOR maps in one binary
/// WebSocket message. Serialize the generated inner DTO directly: this moves
/// only the outer union discriminator to the header and preserves nested union
/// tags and byte strings without a JSON intermediate.
fn encode_subscription_frame(message: &SubscriptionMessage) -> Result<Vec<u8>, ()> {
    petrel_core::subscription::encode_subscription_message::<
        crate::blue_catbird::chat::subscribe_events::SubscribeEvents,
    >(message)
    .map_err(|_| ())
}

// Validate the ticket and cursor, including duplicate and size checks,
// before the one-use ticket is consumed.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct SubscribeEventsQuery {
    pub cursor: String,
    pub ticket: String,
}

pub(super) async fn handle(
    RawQuery(query): RawQuery,
    ws: WebSocketUpgrade,
    State(pool): State<DbPool>,
    State(runtime): State<Arc<ChatRuntime>>,
) -> Response {
    if let Err(failure) = context::require_cutover(&runtime, ENDPOINT) {
        return failure.into_response();
    }
    let parsed = match parse_query(query.as_deref()) {
        Ok(parsed) => parsed,
        Err(failure) => return failure.into_response(),
    };
    match authorize(&pool, &runtime, &parsed).await {
        Ok((ticket, replay_through, ws_guard)) => ws
            .max_message_size(65_536)
            .max_frame_size(65_536)
            .on_upgrade(move |socket| {
                // Axum polls the upgraded connection in a separate task.
                let clock = Arc::clone(runtime.clock());
                crate::sim_hooks::scope_ds_clock(
                    clock,
                    stream(
                        socket,
                        pool,
                        runtime,
                        ticket,
                        parsed.cursor,
                        replay_through,
                        ws_guard,
                    ),
                )
            })
            .into_response(),
        Err(failure) => failure.into_response(),
    }
}

pub fn parse_query(query: Option<&str>) -> Result<SubscribeEventsQuery, ChatFailure> {
    let mut cursor = None;
    let mut ticket = None;
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (raw_key, raw_value) = pair
            .split_once('=')
            .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket))?;
        let key = percent_decode(raw_key)
            .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket))?;
        let value = percent_decode(raw_value)
            .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket))?;
        match key.as_str() {
            "cursor" if cursor.is_none() => {
                if value.is_empty() || value.len() > 512 {
                    return Err(ChatFailure::protocol(
                        ENDPOINT,
                        ChatProtocolErrorCode::CursorExpired,
                    ));
                }
                cursor = Some(value);
            }
            "ticket" if ticket.is_none() => {
                if value.len() < 32 || value.len() > 4096 {
                    return Err(ChatFailure::protocol(
                        ENDPOINT,
                        ChatProtocolErrorCode::InvalidTicket,
                    ));
                }
                ticket = Some(value);
            }
            _ => {
                return Err(ChatFailure::protocol(
                    ENDPOINT,
                    ChatProtocolErrorCode::InvalidTicket,
                ));
            }
        }
    }
    let cursor = cursor
        .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket))?;
    let ticket = ticket
        .ok_or_else(|| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket))?;
    Ok(SubscribeEventsQuery { cursor, ticket })
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hi = (bytes[index + 1] as char).to_digit(16)?;
                let lo = (bytes[index + 2] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                index += 3;
            }
            byte if byte.is_ascii() => {
                out.push(byte);
                index += 1;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

async fn authorize(
    pool: &DbPool,
    runtime: &ChatRuntime,
    query: &SubscribeEventsQuery,
) -> Result<(ConsumedTicket, i64, super::runtime::WsSlotGuard), ChatFailure> {
    context::require_cutover(runtime, ENDPOINT)?;
    runtime
        .cursor_sealer()
        .ok_or_else(|| ChatFailure::invariant(ENDPOINT))?;
    let opaque = URL_SAFE_NO_PAD
        .decode(query.ticket.as_bytes())
        .map_err(|_| ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket))?;
    if opaque.len() != 32 || URL_SAFE_NO_PAD.encode(&opaque) != query.ticket {
        return Err(ChatFailure::protocol(
            ENDPOINT,
            ChatProtocolErrorCode::InvalidTicket,
        ));
    }
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| ChatFailure::storage(ENDPOINT))?;
    let now = crate::sim_hooks::current_utc();
    let ticket = consume_subscription_ticket(
        &mut transaction,
        &ticket_hash(&opaque),
        query.cursor.as_ref(),
        SUBSCRIBE_EVENTS_PATH,
        now,
    )
    .await
    .map_err(map_ticket_error)?;
    ensure_initial_receipt(&mut transaction, &ticket)
        .await
        .map_err(map_ticket_error)?;
    let replay_through = replay_high_water(&mut transaction, &ticket)
        .await
        .map_err(map_ticket_error)?;
    // Acquire the in-memory WebSocket slot while the ticket-consumption
    // transaction is still open so slot exhaustion rolls back cleanly without
    // burning the one-use ticket.
    let ws_guard = match runtime.acquire_ws_slot(&ticket.user_did, ticket.device_id) {
        Ok(guard) => guard,
        Err(()) => {
            let _ = transaction.rollback().await;
            return Err(ChatFailure::rate_limited(
                ENDPOINT,
                WS_SLOT_RETRY_AFTER_SECS,
            ));
        }
    };
    transaction
        .commit()
        .await
        .map_err(|_| ChatFailure::storage(ENDPOINT))?;
    Ok((ticket, replay_through, ws_guard))
}

async fn stream(
    mut socket: WebSocket,
    pool: DbPool,
    runtime: Arc<ChatRuntime>,
    ticket: ConsumedTicket,
    initial_cursor: String,
    replay_through: i64,
    mut ws_guard: super::runtime::WsSlotGuard,
) {
    let mut pending_channel_cursors: HashMap<uuid::Uuid, (i64, Option<i64>)> = HashMap::new();
    let mut pending_channel_event_count: usize = 0;

    stream_inner(
        &mut socket,
        &pool,
        &runtime,
        &ticket,
        initial_cursor,
        replay_through,
        &mut ws_guard,
        &mut pending_channel_cursors,
        &mut pending_channel_event_count,
    )
    .await;

    // Flush any remaining in-memory channel cursor progress on every exit path
    // (normal close, disconnect, error, or revocation).
    if !pending_channel_cursors.is_empty() {
        let _ = flush_channel_device_cursors(&pool, &ticket, &mut pending_channel_cursors).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_inner(
    socket: &mut WebSocket,
    pool: &DbPool,
    runtime: &Arc<ChatRuntime>,
    ticket: &ConsumedTicket,
    initial_cursor: String,
    replay_through: i64,
    ws_guard: &mut super::runtime::WsSlotGuard,
    pending_channel_cursors: &mut HashMap<uuid::Uuid, (i64, Option<i64>)>,
    pending_channel_event_count: &mut usize,
) {
    let Some(sealer) = runtime.cursor_sealer() else {
        send_close_frame(socket, close_code::ERROR, "InternalError").await;
        return;
    };
    let mut scan_position = ticket.event_position;
    let mut previous_cursor = initial_cursor.clone();
    // Track the durable `chat.event_cursor_receipts` predecessor cursor & hash
    // separately from the wire `previous_cursor`: channel events advance
    // `previous_cursor` deterministically in memory without inserting receipt
    // rows, while non-channel (`direct`/`group`) receipts chain and seal over
    // `last_receipt_cursor` / `last_receipt_cursor_hash` so same-session
    // reconnects replay cleanly even if an intervening channel event vanishes.
    let mut last_receipt_cursor = initial_cursor;
    let mut last_receipt_cursor_hash = ticket.event_cursor_hash;

    // Replay to the transaction-frozen high-water first. New commits can race
    // this phase safely: they are strictly above `replay_through` and are read
    // by the immediate reconciliation pass below.
    if let Err(err) = send_through(
        socket,
        pool,
        ticket,
        sealer,
        &mut scan_position,
        &mut previous_cursor,
        &mut last_receipt_cursor,
        &mut last_receipt_cursor_hash,
        pending_channel_cursors,
        pending_channel_event_count,
        replay_through,
    )
    .await
    {
        if let StreamCloseError::CloseFrame(code, reason) = err {
            send_close_frame(socket, code, reason).await;
        }
        return;
    }
    let mut typing_receivers = HashMap::new();
    let mut last_typing_refresh: Option<(i64, tokio::time::Instant)> = None;
    // Keep one transport timer across polling and incoming control frames.
    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
        HEARTBEAT_INTERVAL,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut channel_cursor_flush = tokio::time::interval_at(
        tokio::time::Instant::now() + CHANNEL_CURSOR_FLUSH_INTERVAL,
        CHANNEL_CURSOR_FLUSH_INTERVAL,
    );
    channel_cursor_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut frame_window = tokio::time::Instant::now();
    let mut frames_in_window = 0;

    loop {
        // Reconcile the replay/live race before waiting. Subsequent passes use
        // the same monotonic predicate, so durable events are neither missed
        // nor duplicated even though PostgreSQL is the live notification
        // authority rather than the legacy socket store.
        let mut transaction = match pool.begin().await {
            Ok(transaction) => transaction,
            Err(_) => {
                send_close_frame(socket, close_code::ERROR, "StorageError").await;
                return;
            }
        };
        let through = match replay_high_water(&mut transaction, ticket).await {
            Ok(value) => value,
            Err(error) => {
                let (code, reason) = ticket_error_close_code_and_reason(&error);
                send_close_frame(socket, code, reason).await;
                return;
            }
        };
        if transaction.commit().await.is_err() {
            send_close_frame(socket, close_code::ERROR, "StorageError").await;
            return;
        }
        if let Err(err) = send_through(
            socket,
            pool,
            ticket,
            sealer,
            &mut scan_position,
            &mut previous_cursor,
            &mut last_receipt_cursor,
            &mut last_receipt_cursor_hash,
            pending_channel_cursors,
            pending_channel_event_count,
            through,
        )
        .await
        {
            if let StreamCloseError::CloseFrame(code, reason) = err {
                send_close_frame(socket, code, reason).await;
            }
            return;
        }

        let should_refresh_typing = match last_typing_refresh {
            Some((last_through, refreshed_at)) => {
                through != last_through || refreshed_at.elapsed() >= Duration::from_secs(2)
            }
            None => true,
        };
        if should_refresh_typing {
            if refresh_typing_receivers(pool, runtime, ticket, &mut typing_receivers)
                .await
                .is_err()
            {
                send_close_frame(socket, close_code::ERROR, "StorageError").await;
                return;
            }
            last_typing_refresh = Some((through, tokio::time::Instant::now()));
        }
        for receiver in typing_receivers.values_mut() {
            loop {
                match receiver.try_recv() {
                    Ok(event @ StreamEvent::CleanTypingEvent { .. }) => {
                        let Some(typing) = event.clean_typing_payload() else {
                            send_close_frame(socket, close_code::ERROR, "EncodingError").await;
                            return;
                        };
                        let message = SubscriptionMessage::TypingEvent(Box::new(typing));
                        let Ok(frame) = encode_subscription_frame(&message) else {
                            send_close_frame(socket, close_code::ERROR, "EncodingError").await;
                            return;
                        };
                        if socket.send(Message::Binary(frame.into())).await.is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                    Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
                }
            }
        }

        // Register once so transport traffic cannot restart the timeout or
        // trigger another database reconciliation. Notify and expiry win over
        // incoming frames when both are ready.
        let reconcile = runtime.wait_for_events_or_timeout(RECONCILE_INTERVAL);
        tokio::pin!(reconcile);
        loop {
            tokio::select! {
                biased;
                reason = ws_guard.cancelled() => {
                    let (code, reason_text) = reason.close_code_and_reason();
                    send_close_frame(socket, code, reason_text).await;
                    return;
                }
                _ = &mut reconcile => break,
                _ = channel_cursor_flush.tick() => {
                    if !pending_channel_cursors.is_empty() {
                        let _ = flush_channel_device_cursors(pool, ticket, pending_channel_cursors).await;
                        *pending_channel_event_count = 0;
                    }
                }
                _ = heartbeat.tick() => {
                    if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                        return;
                    }
                }
                incoming = socket.next() => {
                    let Some(Ok(frame)) = incoming else { return };
                    if !admit_inbound_frame(&mut frame_window, &mut frames_in_window, tokio::time::Instant::now()) {
                        send_close_frame(socket, close_code::POLICY, "InboundFrameRateExceeded").await;
                        return;
                    }
                    match frame {
                        Message::Close(_) => return,
                        Message::Ping(payload) => {
                            if socket.send(Message::Pong(payload)).await.is_err() { return; }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn admit_inbound_frame(
    window: &mut tokio::time::Instant,
    frames: &mut u32,
    now: tokio::time::Instant,
) -> bool {
    if now.duration_since(*window) >= Duration::from_secs(1) {
        *window = now;
        *frames = 0;
    }
    if *frames >= MAX_INBOUND_FRAMES_PER_SECOND {
        return false;
    }
    *frames += 1;
    true
}

#[cfg(test)]
mod frame_tests {
    use super::*;

    #[test]
    fn inbound_frame_budget_reopens_at_the_window_boundary() {
        let start = tokio::time::Instant::now();
        let mut window = start;
        let mut frames = 0;
        for _ in 0..MAX_INBOUND_FRAMES_PER_SECOND {
            assert!(admit_inbound_frame(&mut window, &mut frames, start));
        }
        assert!(!admit_inbound_frame(
            &mut window,
            &mut frames,
            start + Duration::from_millis(999)
        ));
        assert!(admit_inbound_frame(
            &mut window,
            &mut frames,
            start + Duration::from_secs(1)
        ));
    }

    #[test]
    fn ticket_errors_map_to_non_empty_rfc6455_close_frames() {
        for (error, expected_code, expected_reason) in [
            (
                TicketRepositoryError::CursorExpired,
                CLOSE_CODE_CURSOR_EXPIRED,
                "CursorExpired",
            ),
            (
                TicketRepositoryError::TicketExpired,
                CLOSE_CODE_CURSOR_EXPIRED,
                "CursorExpired",
            ),
            (
                TicketRepositoryError::DeviceBindingMismatch,
                4001,
                "DeviceRevoked",
            ),
            (
                TicketRepositoryError::Database(sqlx::Error::PoolTimedOut),
                close_code::ERROR,
                "StorageError",
            ),
            (
                TicketRepositoryError::InvalidReceipt,
                close_code::ERROR,
                "CursorError",
            ),
        ] {
            let (code, reason) = ticket_error_close_code_and_reason(&error);
            assert_eq!(code, expected_code);
            assert_eq!(reason, expected_reason);
            assert!(!reason.is_empty());
        }
    }
}

async fn refresh_typing_receivers(
    pool: &DbPool,
    runtime: &ChatRuntime,
    ticket: &ConsumedTicket,
    receivers: &mut HashMap<String, tokio::sync::broadcast::Receiver<StreamEvent>>,
) -> Result<(), sqlx::Error> {
    let conversations: Vec<uuid::Uuid> = sqlx::query_scalar(
        r#"SELECT DISTINCT conversation_id
             FROM chat.application_intervals
            WHERE recipient_did=$1 AND recipient_device_id=$2
              AND terminal_seq IS NULL
            ORDER BY conversation_id"#,
    )
    .bind(&ticket.user_did)
    .bind(ticket.device_id)
    .fetch_all(pool)
    .await?;
    let entitled: std::collections::HashSet<String> =
        conversations.into_iter().map(|id| id.to_string()).collect();
    receivers.retain(|conversation_id, _| entitled.contains(conversation_id));
    for conversation_id in entitled {
        if !receivers.contains_key(&conversation_id) {
            receivers.insert(
                conversation_id.clone(),
                runtime.subscribe_typing(&conversation_id).await,
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_through(
    socket: &mut WebSocket,
    pool: &DbPool,
    ticket: &ConsumedTicket,
    sealer: &crate::chat_protocol::CursorSealer,
    scan_position: &mut i64,
    previous_cursor: &mut String,
    last_receipt_cursor: &mut String,
    last_receipt_cursor_hash: &mut [u8; 32],
    pending_channel_cursors: &mut HashMap<uuid::Uuid, (i64, Option<i64>)>,
    pending_channel_event_count: &mut usize,
    through_position: i64,
) -> Result<(), StreamCloseError> {
    while *scan_position < through_position {
        let mut transaction = pool
            .begin()
            .await
            .map_err(|_| StreamCloseError::CloseFrame(close_code::ERROR, "StorageError"))?;
        let events = visible_events(
            &mut transaction,
            ticket,
            *scan_position,
            through_position,
            BATCH_SIZE,
        )
        .await
        .map_err(|error| {
            let (code, reason) = ticket_error_close_code_and_reason(&error);
            StreamCloseError::CloseFrame(code, reason)
        })?;
        if events.is_empty() {
            transaction
                .commit()
                .await
                .map_err(|_| StreamCloseError::CloseFrame(close_code::ERROR, "StorageError"))?;
            *scan_position = through_position;
            break;
        }

        let mut frames = Vec::with_capacity(events.len());
        let mut batch_channel_updates: Vec<(uuid::Uuid, i64, Option<i64>)> = Vec::new();
        for event in events {
            *scan_position = event.event_position;
            if event.is_channel_event {
                let channel_conv = event.channel_conversation_id;
                let ev_pos = event.event_position;
                let ev_seq = event.channel_entry_seq;
                let (message, cursor) =
                    materialize_channel_envelope(ticket, event, previous_cursor).map_err(
                        |error| {
                            let (code, reason) = ticket_error_close_code_and_reason(&error);
                            StreamCloseError::CloseFrame(code, reason)
                        },
                    )?;
                let frame = encode_subscription_frame(&message).map_err(|()| {
                    StreamCloseError::CloseFrame(close_code::ERROR, "EncodingError")
                })?;
                *previous_cursor = cursor;
                if let Some(cid) = channel_conv {
                    batch_channel_updates.push((cid, ev_pos, ev_seq));
                }
                frames.push(frame);
            } else {
                let (message, cursor, cursor_hash) = materialize_envelope_with_durable_predecessor(
                    &mut transaction,
                    ticket,
                    event,
                    previous_cursor,
                    last_receipt_cursor,
                    *last_receipt_cursor_hash,
                    sealer,
                )
                .await
                .map_err(|error| {
                    let (code, reason) = ticket_error_close_code_and_reason(&error);
                    StreamCloseError::CloseFrame(code, reason)
                })?;
                let frame = encode_subscription_frame(&message).map_err(|()| {
                    StreamCloseError::CloseFrame(close_code::ERROR, "EncodingError")
                })?;
                *previous_cursor = cursor.clone();
                *last_receipt_cursor = cursor;
                *last_receipt_cursor_hash = cursor_hash;
                frames.push(frame);
            }
        }
        transaction
            .commit()
            .await
            .map_err(|_| StreamCloseError::CloseFrame(close_code::ERROR, "StorageError"))?;
        // Receipt commit precedes each frame. A lost response is replayed from
        // the sealed receipt; the client never observes an uncommitted cursor.
        for frame in frames {
            if socket.send(Message::Binary(frame.into())).await.is_err() {
                return Err(StreamCloseError::TransportClosed);
            }
        }
        for (cid, ev_pos, ev_seq) in batch_channel_updates {
            let entry = pending_channel_cursors
                .entry(cid)
                .or_insert((ev_pos, ev_seq));
            if ev_pos > entry.0 {
                entry.0 = ev_pos;
            }
            if let Some(seq) = ev_seq {
                entry.1 = Some(entry.1.map_or(seq, |prev| prev.max(seq)));
            }
            *pending_channel_event_count += 1;
        }
        if *pending_channel_event_count >= CHANNEL_CURSOR_FLUSH_BATCH_THRESHOLD {
            let _ = flush_channel_device_cursors(pool, ticket, pending_channel_cursors).await;
            *pending_channel_event_count = 0;
        }
    }
    Ok(())
}

fn map_ticket_error(error: TicketRepositoryError) -> ChatFailure {
    use TicketRepositoryError as E;
    match error {
        E::CursorExpired | E::TicketExpired => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::CursorExpired)
        }
        E::DeviceBindingMismatch => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::DeviceRevoked)
        }
        E::InvalidCapability
        | E::CapabilityMismatch
        | E::InvalidTicketHash
        | E::CursorMismatch
        | E::PathMismatch
        | E::TicketNotFound
        | E::TicketAlreadyConsumed
        | E::SessionMissing
        | E::SessionBindingMismatch
        | E::SessionIncomplete => {
            ChatFailure::protocol(ENDPOINT, ChatProtocolErrorCode::InvalidTicket)
        }
        E::Database(_) => ChatFailure::storage(ENDPOINT),
        E::InvalidReceipt => ChatFailure::invariant(ENDPOINT),
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "../../../tests/common/chat_protocol_atproto_stream_fixtures.rs"]
mod atproto_stream_fixture_tests;
