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
use tokio_stream::{
    wrappers::{errors::BroadcastStreamRecvError, BroadcastStream},
    StreamMap,
};

use crate::realtime::StreamEvent;
use crate::{
    chat_protocol::{
        error::{ChatEndpoint, ChatProtocolErrorCode},
        repository::{
            subscription::{
                device_replay_high_water, ensure_initial_receipt, flush_channel_device_cursors,
                materialize_channel_envelope, materialize_envelopes_batch_with_durable_predecessor,
                visible_events_with_fence, DeviceReplayHighWater,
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
// Staggered slightly past HEARTBEAT_INTERVAL so safety reconciliation does not
// fire on the exact same tick as transport Ping frames.
const DEFAULT_SAFETY_RECONCILE_INTERVAL: Duration = Duration::from_millis(30_500);
const MAX_INBOUND_FRAMES_PER_SECOND: u32 = 32;
const WS_SLOT_RETRY_AFTER_SECS: NonZeroU64 = match NonZeroU64::new(5) {
    Some(secs) => secs,
    None => unreachable!(),
};

/// RFC 6455 close code for cursor/ticket expiry during an active stream.
const CLOSE_CODE_CURSOR_EXPIRED: u16 = 4003;

/// Closed, low-cardinality outcome describing why a `subscribeEvents`
/// WebSocket stream terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsStreamExitReason {
    /// Client sent an explicit RFC 6455 Close frame.
    ClientClose,
    /// Underlying WebSocket transport closed or failed during read/write.
    TransportClosed,
    /// Failed to deliver a periodic server Ping or Pong response.
    HeartbeatSendFailed,
    /// Ticket, event cursor, or protocol retention floor expired (`4003`).
    CursorExpired,
    /// Device was revoked or device binding mismatched (`4001`).
    DeviceRevoked,
    /// Pending device expired without approval (`4002`).
    DeviceExpired,
    /// PostgreSQL pool or transaction error (`1011`).
    StorageError,
    /// Durable cursor/receipt invariant failure (`1011`).
    CursorError,
    /// Outbound DAG-CBOR subscription frame encoding failure (`1011`).
    EncodingError,
    /// Client exceeded `MAX_INBOUND_FRAMES_PER_SECOND` (`1008`).
    InboundRateExceeded,
    /// Server runtime missing cursor sealer (`1011`).
    InternalError,
}

impl WsStreamExitReason {
    const fn metric_label(self) -> &'static str {
        match self {
            Self::ClientClose => "client_close",
            Self::TransportClosed => "transport_closed",
            Self::HeartbeatSendFailed => "heartbeat_send_failed",
            Self::CursorExpired => "cursor_expired",
            Self::DeviceRevoked => "device_revoked",
            Self::DeviceExpired => "device_expired",
            Self::StorageError => "storage_error",
            Self::CursorError => "cursor_error",
            Self::EncodingError => "encoding_error",
            Self::InboundRateExceeded => "inbound_rate_exceeded",
            Self::InternalError => "internal_error",
        }
    }

    const fn close_frame(self) -> Option<(u16, &'static str)> {
        match self {
            Self::ClientClose | Self::TransportClosed | Self::HeartbeatSendFailed => None,
            Self::CursorExpired => Some((CLOSE_CODE_CURSOR_EXPIRED, "CursorExpired")),
            Self::DeviceRevoked => Some((4001, "DeviceRevoked")),
            Self::DeviceExpired => Some((4002, "DeviceExpired")),
            Self::StorageError => Some((close_code::ERROR, "StorageError")),
            Self::CursorError => Some((close_code::ERROR, "CursorError")),
            Self::EncodingError => Some((close_code::ERROR, "EncodingError")),
            Self::InboundRateExceeded => Some((close_code::POLICY, "InboundFrameRateExceeded")),
            Self::InternalError => Some((close_code::ERROR, "InternalError")),
        }
    }

    const fn is_server_error(self) -> bool {
        matches!(
            self,
            Self::StorageError | Self::CursorError | Self::EncodingError | Self::InternalError
        )
    }

    const fn from_ws_close_reason(reason: super::runtime::WsCloseReason) -> Self {
        match reason {
            super::runtime::WsCloseReason::DeviceRevoked => Self::DeviceRevoked,
            super::runtime::WsCloseReason::DeviceExpired => Self::DeviceExpired,
            super::runtime::WsCloseReason::CursorExpired => Self::CursorExpired,
        }
    }
}

async fn send_close_frame(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: Utf8Bytes::from_static(reason),
        })))
        .await;
}

fn ticket_error_exit_reason(error: &TicketRepositoryError) -> WsStreamExitReason {
    match error {
        TicketRepositoryError::CursorExpired | TicketRepositoryError::TicketExpired => {
            WsStreamExitReason::CursorExpired
        }
        TicketRepositoryError::DeviceBindingMismatch => WsStreamExitReason::DeviceRevoked,
        TicketRepositoryError::Database(_) => WsStreamExitReason::StorageError,
        _ => WsStreamExitReason::CursorError,
    }
}

#[cfg(test)]
fn ticket_error_close_code_and_reason(error: &TicketRepositoryError) -> (u16, &'static str) {
    ticket_error_exit_reason(error)
        .close_frame()
        .expect("ticket repository errors map to explicit RFC 6455 close frames")
}

fn resolve_safety_reconcile_interval(env_override: Option<&str>) -> Duration {
    env_override
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_SAFETY_RECONCILE_INTERVAL)
}

fn safety_reconcile_interval() -> Duration {
    let env_override = std::env::var("CHAT_WS_SAFETY_RECONCILE_MS").ok();
    resolve_safety_reconcile_interval(env_override.as_deref())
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
        Ok((ticket, replay_through, ws_guard)) => {
            runtime.ensure_event_coordinator_started(&pool);
            ws.max_message_size(65_536)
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
                .into_response()
        }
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
) -> Result<
    (
        ConsumedTicket,
        DeviceReplayHighWater,
        super::runtime::WsSlotGuard,
    ),
    ChatFailure,
> {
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
    let cached_fence = runtime.cached_protocol_fence();
    let replay_through = device_replay_high_water(
        &mut transaction,
        &ticket,
        ticket.event_position,
        ticket.event_position,
        cached_fence.as_ref(),
    )
    .await
    .map_err(map_ticket_error)?;
    // Acquire the in-memory WebSocket slot while the ticket-consumption
    // transaction is still open so slot exhaustion rolls back cleanly without
    // burning the one-use ticket.
    let ws_guard = match runtime.acquire_ws_slot(&ticket.user_did, ticket.device_id) {
        Ok(guard) => guard,
        Err(crate::handlers::chat::runtime::WsSlotExhausted) => {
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
    replay_through: DeviceReplayHighWater,
    mut ws_guard: super::runtime::WsSlotGuard,
) {
    let connected_at = std::time::Instant::now();
    let mut direct_scan_position = ticket.event_position;
    let mut channel_scan_position = ticket.event_position;
    let mut pending_channel_cursors: HashMap<uuid::Uuid, (i64, Option<i64>)> = HashMap::new();
    let mut pending_channel_event_count: usize = 0;

    let exit_reason = stream_inner(
        &mut socket,
        &pool,
        &runtime,
        &ticket,
        initial_cursor,
        replay_through,
        &mut ws_guard,
        &mut direct_scan_position,
        &mut channel_scan_position,
        &mut pending_channel_cursors,
        &mut pending_channel_event_count,
    )
    .await;

    if let Some((code, reason)) = exit_reason.close_frame() {
        send_close_frame(&mut socket, code, reason).await;
    }

    // Flush any remaining in-memory channel cursor progress on every exit path
    // (normal close, disconnect, error, or revocation).
    if !pending_channel_cursors.is_empty() {
        let _ = flush_channel_device_cursors(&pool, &ticket, &mut pending_channel_cursors).await;
    }

    crate::metrics::record_ws_close(exit_reason.metric_label());
    let close_code = exit_reason.close_frame().map(|(code, _)| code);
    let duration_ms = u64::try_from(connected_at.elapsed().as_millis()).unwrap_or(u64::MAX);
    if exit_reason.is_server_error() {
        tracing::warn!(
            close_reason = exit_reason.metric_label(),
            close_code = ?close_code,
            duration_ms,
            direct_pos = direct_scan_position,
            channel_pos = channel_scan_position,
            "subscribeEvents stream closed with server error"
        );
    } else {
        tracing::info!(
            close_reason = exit_reason.metric_label(),
            close_code = ?close_code,
            duration_ms,
            direct_pos = direct_scan_position,
            channel_pos = channel_scan_position,
            "subscribeEvents stream closed"
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_inner(
    socket: &mut WebSocket,
    pool: &DbPool,
    runtime: &Arc<ChatRuntime>,
    ticket: &ConsumedTicket,
    initial_cursor: String,
    replay_through: DeviceReplayHighWater,
    ws_guard: &mut super::runtime::WsSlotGuard,
    direct_scan_position: &mut i64,
    channel_scan_position: &mut i64,
    pending_channel_cursors: &mut HashMap<uuid::Uuid, (i64, Option<i64>)>,
    pending_channel_event_count: &mut usize,
) -> WsStreamExitReason {
    let Some(sealer) = runtime.cursor_sealer() else {
        return WsStreamExitReason::InternalError;
    };
    *direct_scan_position = ticket.event_position;
    *channel_scan_position = ticket.event_position;
    let mut previous_cursor = initial_cursor.clone();
    // Track the durable `chat.event_cursor_receipts` predecessor cursor & hash
    // separately from the wire `previous_cursor`: channel events advance
    // `previous_cursor` deterministically in memory without inserting receipt
    // rows, while non-channel (`direct`/`group`) receipts chain and seal over
    // `last_receipt_cursor` / `last_receipt_cursor_hash` so same-session
    // reconnects replay cleanly even if an intervening channel event vanishes.
    let mut last_receipt_cursor = initial_cursor;
    let mut last_receipt_cursor_hash = ticket.event_cursor_hash;

    ws_guard.bind_stream(
        *direct_scan_position,
        ticket.protocol_instance_id,
        ticket.cursor_key_id.clone(),
    );

    // Replay to the transaction-frozen high-waters first. New commits can race
    // this phase safely: they are strictly above `replay_through` and are read
    // by the immediate post-replay reconciliation pass below.
    if let Err(exit_reason) = send_through(
        socket,
        pool,
        runtime,
        ticket,
        sealer,
        ws_guard,
        direct_scan_position,
        channel_scan_position,
        &mut previous_cursor,
        &mut last_receipt_cursor,
        &mut last_receipt_cursor_hash,
        pending_channel_cursors,
        pending_channel_event_count,
        replay_through,
        true,
    )
    .await
    {
        return exit_reason;
    }

    // Reconcile the window between authorize() and acquire_ws_slot() once
    // before entering the idle event-driven wait loop.
    {
        let Ok(mut transaction) = pool.begin().await else {
            return WsStreamExitReason::StorageError;
        };
        let cached_fence = runtime.cached_protocol_fence();
        let through = match device_replay_high_water(
            &mut transaction,
            ticket,
            *direct_scan_position,
            *channel_scan_position,
            cached_fence.as_ref(),
        )
        .await
        {
            Ok(value) => value,
            Err(error) => return ticket_error_exit_reason(&error),
        };
        if transaction.commit().await.is_err() {
            return WsStreamExitReason::StorageError;
        }
        if through.direct > *direct_scan_position || through.channel > *channel_scan_position {
            if let Err(exit_reason) = send_through(
                socket,
                pool,
                runtime,
                ticket,
                sealer,
                ws_guard,
                direct_scan_position,
                channel_scan_position,
                &mut previous_cursor,
                &mut last_receipt_cursor,
                &mut last_receipt_cursor_hash,
                pending_channel_cursors,
                pending_channel_event_count,
                through,
                true,
            )
            .await
            {
                return exit_reason;
            }
        }
    }

    let mut typing_streams: StreamMap<String, BroadcastStream<StreamEvent>> = StreamMap::new();
    if refresh_typing_receivers(pool, runtime, ticket, &mut typing_streams)
        .await
        .is_err()
    {
        return WsStreamExitReason::StorageError;
    }
    let mut last_typing_version = ws_guard.current_wake_state().typing_version;

    // Keep one transport heartbeat timer, one coarse safety-net reconciliation
    // timer, and one periodic channel cursor flush timer.
    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
        HEARTBEAT_INTERVAL,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let safety_interval = safety_reconcile_interval();
    let mut safety_reconcile = tokio::time::interval_at(
        tokio::time::Instant::now() + safety_interval,
        safety_interval,
    );
    safety_reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut channel_cursor_flush = tokio::time::interval_at(
        tokio::time::Instant::now() + CHANNEL_CURSOR_FLUSH_INTERVAL,
        CHANNEL_CURSOR_FLUSH_INTERVAL,
    );
    channel_cursor_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut frame_window = tokio::time::Instant::now();
    let mut frames_in_window = 0;

    let now = crate::sim_hooks::current_utc();
    if now >= ticket.expires_at {
        return WsStreamExitReason::CursorExpired;
    }
    let until_expiry = (ticket.expires_at - now).to_std().unwrap_or(Duration::ZERO);
    let ticket_expiry = tokio::time::sleep(until_expiry);
    tokio::pin!(ticket_expiry);

    loop {
        if crate::sim_hooks::current_utc() >= ticket.expires_at {
            return WsStreamExitReason::CursorExpired;
        }

        tokio::select! {
            biased;
            signal = ws_guard.next_signal() => {
                match signal {
                    super::dispatch::WsSignal::Cancelled(reason) => {
                        return WsStreamExitReason::from_ws_close_reason(reason);
                    }
                    super::dispatch::WsSignal::Wakeup(wake) => {
                        let through = DeviceReplayHighWater {
                            direct: wake.target_position.max(*direct_scan_position),
                            channel: wake.channel_target_position.max(*channel_scan_position),
                        };
                        if through.direct > *direct_scan_position
                            || through.channel > *channel_scan_position
                        {
                            if let Err(exit_reason) = send_through(
                                socket,
                                pool,
                                runtime,
                                ticket,
                                sealer,
                                ws_guard,
                                direct_scan_position,
                                channel_scan_position,
                                &mut previous_cursor,
                                &mut last_receipt_cursor,
                                &mut last_receipt_cursor_hash,
                                pending_channel_cursors,
                                pending_channel_event_count,
                                through,
                                true,
                            )
                            .await
                            {
                                return exit_reason;
                            }
                        }
                        if wake.typing_version != last_typing_version {
                            last_typing_version = wake.typing_version;
                            if refresh_typing_receivers(pool, runtime, ticket, &mut typing_streams)
                                .await
                                .is_err()
                            {
                                return WsStreamExitReason::StorageError;
                            }
                        }
                    }
                }
            }
            _ = &mut ticket_expiry => {
                return WsStreamExitReason::CursorExpired;
            }
            _ = safety_reconcile.tick() => {
                // Coarse safety-net reconciliation: verify device, ticket, and
                // protocol/retention fence directly against PostgreSQL and drain
                // any durable events or typing membership changes independently
                // of `typing_version` wakeups.
                let reconcile_result = run_safety_reconcile_pass(
                    DeviceReplayHighWater {
                        direct: *direct_scan_position,
                        channel: *channel_scan_position,
                    },
                    |current: DeviceReplayHighWater| async move {
                        let mut transaction = pool
                            .begin()
                            .await
                            .map_err(|_| WsStreamExitReason::StorageError)?;
                        let through = device_replay_high_water(
                            &mut transaction,
                            ticket,
                            current.direct,
                            current.channel,
                            None,
                        )
                        .await
                        .map_err(|error| ticket_error_exit_reason(&error))?;
                        transaction
                            .commit()
                            .await
                            .map_err(|_| WsStreamExitReason::StorageError)?;
                        Ok(through)
                    },
                    |through| {
                        send_through(
                            socket,
                            pool,
                            runtime,
                            ticket,
                            sealer,
                            ws_guard,
                            direct_scan_position,
                            channel_scan_position,
                            &mut previous_cursor,
                            &mut last_receipt_cursor,
                            &mut last_receipt_cursor_hash,
                            pending_channel_cursors,
                            pending_channel_event_count,
                            through,
                            false,
                        )
                    },
                    || async {
                        refresh_typing_receivers(pool, runtime, ticket, &mut typing_streams)
                            .await
                            .map_err(|_| WsStreamExitReason::StorageError)
                    },
                )
                .await;
                if let Err(exit_reason) = reconcile_result {
                    return exit_reason;
                }
            }
            Some((conversation_id, item)) = typing_streams.next(), if !typing_streams.is_empty() => {
                let event = match item {
                    Ok(event) => event,
                    Err(BroadcastStreamRecvError::Lagged(skipped)) => {
                        tracing::debug!(
                            convo = %crate::crypto::redact_for_log(&conversation_id),
                            skipped,
                            "typing broadcast stream lagged"
                        );
                        continue;
                    }
                };
                if crate::sim_hooks::current_utc() >= ticket.expires_at {
                    return WsStreamExitReason::CursorExpired;
                }
                match event {
                    event @ StreamEvent::CleanTypingEvent { .. } => {
                        let Some(typing) = event.clean_typing_payload() else {
                            return WsStreamExitReason::EncodingError;
                        };
                        let message = SubscriptionMessage::TypingEvent(Box::new(typing));
                        let Ok(frame) = encode_subscription_frame(&message) else {
                            return WsStreamExitReason::EncodingError;
                        };
                        if socket.send(Message::Binary(frame.into())).await.is_err() {
                            return WsStreamExitReason::TransportClosed;
                        }
                    }
                }
            }
            _ = channel_cursor_flush.tick() => {
                if !pending_channel_cursors.is_empty() {
                    let _ = flush_channel_device_cursors(pool, ticket, pending_channel_cursors).await;
                    *pending_channel_event_count = 0;
                }
            }
            _ = heartbeat.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return WsStreamExitReason::HeartbeatSendFailed;
                }
            }
            incoming = socket.next() => {
                let Some(Ok(frame)) = incoming else {
                    return WsStreamExitReason::TransportClosed;
                };
                if !admit_inbound_frame(&mut frame_window, &mut frames_in_window, tokio::time::Instant::now()) {
                    return WsStreamExitReason::InboundRateExceeded;
                }
                match frame {
                    Message::Close(_) => return WsStreamExitReason::ClientClose,
                    Message::Ping(payload) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            return WsStreamExitReason::HeartbeatSendFailed;
                        }
                    }
                    _ => {}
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

async fn run_safety_reconcile_pass<
    E,
    HighWaterF,
    HighWaterFut,
    DrainF,
    DrainFut,
    RefreshF,
    RefreshFut,
>(
    scan_position: DeviceReplayHighWater,
    fetch_high_water: HighWaterF,
    drain_through: DrainF,
    refresh_membership: RefreshF,
) -> Result<(), E>
where
    HighWaterF: FnOnce(DeviceReplayHighWater) -> HighWaterFut,
    HighWaterFut: std::future::Future<Output = Result<DeviceReplayHighWater, E>>,
    DrainF: FnOnce(DeviceReplayHighWater) -> DrainFut,
    DrainFut: std::future::Future<Output = Result<(), E>>,
    RefreshF: FnOnce() -> RefreshFut,
    RefreshFut: std::future::Future<Output = Result<(), E>>,
{
    let through = fetch_high_water(scan_position).await?;
    if through.direct > scan_position.direct || through.channel > scan_position.channel {
        drain_through(through).await?;
    }
    refresh_membership().await
}

async fn sync_typing_stream_map<F, Fut>(
    typing_streams: &mut StreamMap<String, BroadcastStream<StreamEvent>>,
    entitled: &std::collections::HashSet<String>,
    mut subscribe: F,
) where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = tokio::sync::broadcast::Receiver<StreamEvent>>,
{
    let stale: Vec<String> = typing_streams
        .keys()
        .filter(|conversation_id| !entitled.contains(*conversation_id))
        .cloned()
        .collect();
    for conversation_id in stale {
        typing_streams.remove(&conversation_id);
    }
    for conversation_id in entitled {
        if !typing_streams.contains_key(conversation_id) {
            let rx = subscribe(conversation_id.clone()).await;
            typing_streams.insert(conversation_id.clone(), BroadcastStream::new(rx));
        }
    }
}

async fn refresh_typing_receivers(
    pool: &DbPool,
    runtime: &ChatRuntime,
    ticket: &ConsumedTicket,
    typing_streams: &mut StreamMap<String, BroadcastStream<StreamEvent>>,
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
    sync_typing_stream_map(typing_streams, &entitled, |conversation_id| async move {
        runtime.subscribe_typing(&conversation_id).await
    })
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_through(
    socket: &mut WebSocket,
    pool: &DbPool,
    runtime: &ChatRuntime,
    ticket: &ConsumedTicket,
    sealer: &crate::chat_protocol::CursorSealer,
    ws_guard: &super::runtime::WsSlotGuard,
    direct_scan_position: &mut i64,
    channel_scan_position: &mut i64,
    previous_cursor: &mut String,
    last_receipt_cursor: &mut String,
    last_receipt_cursor_hash: &mut [u8; 32],
    pending_channel_cursors: &mut HashMap<uuid::Uuid, (i64, Option<i64>)>,
    pending_channel_event_count: &mut usize,
    through: DeviceReplayHighWater,
    use_cached_fence: bool,
) -> Result<(), WsStreamExitReason> {
    while *direct_scan_position < through.direct || *channel_scan_position < through.channel {
        let mut transaction = pool
            .begin()
            .await
            .map_err(|_| WsStreamExitReason::StorageError)?;
        let cached_fence = if use_cached_fence {
            runtime.cached_protocol_fence()
        } else {
            None
        };
        let events = visible_events_with_fence(
            &mut transaction,
            ticket,
            *direct_scan_position,
            *channel_scan_position,
            through.direct,
            through.channel,
            BATCH_SIZE,
            cached_fence.as_ref(),
        )
        .await
        .map_err(|error| ticket_error_exit_reason(&error))?;
        if events.is_empty() {
            transaction
                .commit()
                .await
                .map_err(|_| WsStreamExitReason::StorageError)?;
            // Direct recipient rows are serialized per device, so advancing
            // `direct_scan_position` on an empty batch is safe. Never blindly
            // advance `channel_scan_position` to `through.channel` so an
            // in-flight lower-positioned channel event is never skipped.
            *direct_scan_position = through.direct;
            ws_guard.set_scan_positions(*direct_scan_position, *channel_scan_position);
            break;
        }

        let batch_last_direct = events
            .iter()
            .filter(|event| !event.is_channel_event)
            .map(|event| event.event_position)
            .max();
        let batch_last_channel = events
            .iter()
            .filter(|event| event.is_channel_event)
            .map(|event| event.event_position)
            .max();
        let mut frames = Vec::with_capacity(events.len());
        let mut batch_channel_updates: Vec<(uuid::Uuid, i64, Option<i64>)> = Vec::new();
        let mut next_cursor = previous_cursor.clone();
        let mut next_receipt_cursor = last_receipt_cursor.clone();
        let mut next_receipt_hash = *last_receipt_cursor_hash;

        // Partition `events` into contiguous runs of channel vs non-channel
        // events so durable non-channel runs keep batch materialization
        // (one `inventory_sessions FOR UPDATE` lock + one receipt query/insert
        // per run) while channel events materialize purely in memory with zero
        // receipt rows and zero session locks.
        let mut events_iter = events.into_iter().peekable();
        while let Some(first) = events_iter.next() {
            if first.is_channel_event {
                let mut channel_run = vec![first];
                while events_iter.peek().is_some_and(|e| e.is_channel_event) {
                    channel_run.push(events_iter.next().expect("peeked Some"));
                }
                for event in channel_run {
                    let channel_conv = event.channel_conversation_id;
                    let ev_pos = event.event_position;
                    let ev_seq = event.channel_entry_seq;
                    let (message, cursor) =
                        materialize_channel_envelope(ticket, event, &next_cursor)
                            .map_err(|error| ticket_error_exit_reason(&error))?;
                    let frame = encode_subscription_frame(&message)
                        .map_err(|()| WsStreamExitReason::EncodingError)?;
                    next_cursor = cursor;
                    if let Some(cid) = channel_conv {
                        batch_channel_updates.push((cid, ev_pos, ev_seq));
                    }
                    frames.push(frame);
                }
            } else {
                let mut durable_run = vec![first];
                while events_iter.peek().is_some_and(|e| !e.is_channel_event) {
                    durable_run.push(events_iter.next().expect("peeked Some"));
                }
                let materialized = materialize_envelopes_batch_with_durable_predecessor(
                    &mut transaction,
                    ticket,
                    durable_run,
                    &next_cursor,
                    &next_receipt_cursor,
                    next_receipt_hash,
                    sealer,
                )
                .await
                .map_err(|error| ticket_error_exit_reason(&error))?;
                for (message, cursor, cursor_hash) in materialized {
                    let frame = encode_subscription_frame(&message)
                        .map_err(|()| WsStreamExitReason::EncodingError)?;
                    next_cursor = cursor.clone();
                    next_receipt_cursor = cursor;
                    next_receipt_hash = cursor_hash;
                    frames.push(frame);
                }
            }
        }
        transaction
            .commit()
            .await
            .map_err(|_| WsStreamExitReason::StorageError)?;
        if let Some(pos) = batch_last_direct {
            *direct_scan_position = (*direct_scan_position).max(pos);
        }
        if let Some(pos) = batch_last_channel {
            *channel_scan_position = (*channel_scan_position).max(pos);
        }
        *previous_cursor = next_cursor;
        *last_receipt_cursor = next_receipt_cursor;
        *last_receipt_cursor_hash = next_receipt_hash;
        ws_guard.set_scan_positions(*direct_scan_position, *channel_scan_position);
        // Receipt commit precedes each frame. A lost response is replayed from
        // the sealed receipt; the client never observes an uncommitted cursor.
        for frame in frames {
            if socket.send(Message::Binary(frame.into())).await.is_err() {
                return Err(WsStreamExitReason::TransportClosed);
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

    #[test]
    fn safety_reconcile_interval_preserves_default_and_honors_env_override() {
        assert_eq!(
            resolve_safety_reconcile_interval(Some("15000")),
            Duration::from_millis(15_000)
        );
        assert_eq!(
            resolve_safety_reconcile_interval(Some(" 0 ")),
            Duration::from_millis(30_500)
        );
        assert_eq!(
            resolve_safety_reconcile_interval(None),
            Duration::from_millis(30_500)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn safety_reconcile_converges_membership_and_queued_events_after_lost_notification_without_wake(
    ) {
        let hub = Arc::new(super::super::dispatch::DeviceDispatchHub::new());
        let device_id = uuid::Uuid::new_v4();
        let mut ws_guard = hub
            .acquire_ws_slot("did:plc:alice", device_id)
            .expect("slot should be available");
        let mut scan_position = 10_i64;
        ws_guard.bind_stream(scan_position, uuid::Uuid::new_v4(), "key-1".to_owned());
        let last_typing_version = ws_guard.current_wake_state().typing_version;

        let sse = Arc::new(crate::realtime::SseState::new(16));
        let mut typing_streams: StreamMap<String, BroadcastStream<StreamEvent>> = StreamMap::new();
        let initial_entitled = std::collections::HashSet::from(["convo-old".to_owned()]);
        sync_typing_stream_map(&mut typing_streams, &initial_entitled, |conversation_id| {
            let sse = Arc::clone(&sse);
            async move { sse.get_channel(&conversation_id).await.subscribe() }
        })
        .await;
        assert!(typing_streams.contains_key("convo-old"));

        let safety_interval = resolve_safety_reconcile_interval(None);
        assert_eq!(safety_interval, Duration::from_millis(30_500));
        let mut safety_reconcile = tokio::time::interval_at(
            tokio::time::Instant::now() + safety_interval,
            safety_interval,
        );
        safety_reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Simulate a lost notification: durable events are queued and typing membership
        // changes, but `DeviceDispatchHub::notify_device_event` is never called so
        // `target_position` and `typing_version` remain unchanged.
        let durable_events = [11_i64, 12_i64];
        let updated_entitled = std::collections::HashSet::from(["convo-new".to_owned()]);

        // Just before the 30.5s safety interval, neither a wake nor a safety tick has fired.
        tokio::time::advance(Duration::from_millis(30_499)).await;
        tokio::select! {
            biased;
            signal = ws_guard.next_signal() => panic!("unexpected wakeup signal: {signal:?}"),
            _ = safety_reconcile.tick() => panic!("safety_reconcile fired before 30.5s"),
            _ = tokio::task::yield_now() => {}
        }

        // At 30.5s, safety_reconcile fires without any new wake signal.
        tokio::time::advance(Duration::from_millis(1)).await;
        let safety_tick_fired = tokio::select! {
            biased;
            signal = ws_guard.next_signal() => panic!("unexpected wakeup signal: {signal:?}"),
            _ = safety_reconcile.tick() => true,
        };
        assert!(safety_tick_fired);
        assert_eq!(
            ws_guard.current_wake_state().typing_version,
            last_typing_version,
            "typing_version must remain unchanged when notification was lost"
        );
        assert_eq!(ws_guard.current_wake_state().target_position, 0);

        let mut drained = Vec::new();
        run_safety_reconcile_pass::<(), _, _, _, _, _, _>(
            DeviceReplayHighWater {
                direct: scan_position,
                channel: 5,
            },
            |current| async move {
                Ok(DeviceReplayHighWater {
                    direct: *durable_events.last().unwrap_or(&current.direct),
                    channel: current.channel,
                })
            },
            |through| {
                assert_eq!(through.channel, 5);
                let through = through.direct;
                let pending: Vec<i64> = durable_events
                    .iter()
                    .copied()
                    .filter(|&pos| pos > scan_position && pos <= through)
                    .collect();
                drained.extend(pending);
                scan_position = through;
                ws_guard.set_scan_position(scan_position);
                async { Ok(()) }
            },
            || async {
                sync_typing_stream_map(&mut typing_streams, &updated_entitled, |conversation_id| {
                    let sse = Arc::clone(&sse);
                    async move { sse.get_channel(&conversation_id).await.subscribe() }
                })
                .await;
                Ok(())
            },
        )
        .await
        .expect("safety reconcile pass should succeed");

        assert_eq!(drained, vec![11, 12]);
        assert_eq!(scan_position, 12);
        assert!(!typing_streams.contains_key("convo-old"));
        assert!(typing_streams.contains_key("convo-new"));

        let make_typing = |conversation_id: &str, typing_id: &str| -> StreamEvent {
            serde_json::from_value(serde_json::json!({
                "$type": "blue.catbird.chat.defs#typingEvent",
                "actorDeviceId": "device-a",
                "actorDid": "did:plc:bob",
                "conversationId": conversation_id,
                "expiresAt": "2026-08-16T12:00:08.000Z",
                "isTyping": true,
                "typingId": typing_id,
            }))
            .expect("valid test typing event")
        };

        sse.emit("convo-old", make_typing("convo-old", "typing-old"))
            .await
            .expect("emit on old convo should succeed");
        sse.emit("convo-new", make_typing("convo-new", "typing-new"))
            .await
            .expect("emit on new convo should succeed");

        let (convo_id, item) = typing_streams
            .next()
            .await
            .expect("new conversation typing event should be delivered");
        assert_eq!(convo_id, "convo-new");
        let StreamEvent::CleanTypingEvent { typing_id, .. } =
            item.expect("broadcast item should succeed");
        assert_eq!(typing_id.as_str(), "typing-new");
    }

    #[tokio::test]
    async fn typing_stream_map_handles_lag_and_removes_closed_streams_in_place() {
        let (tx_a, rx_a) = tokio::sync::broadcast::channel::<u32>(1);
        let (tx_b, rx_b) = tokio::sync::broadcast::channel::<u32>(4);
        let mut map: StreamMap<String, BroadcastStream<u32>> = StreamMap::new();
        map.insert("convo-a".to_owned(), BroadcastStream::new(rx_a));
        map.insert("convo-b".to_owned(), BroadcastStream::new(rx_b));

        // Overflow convo-a so its receiver lags while convo-b stays live.
        let _ = tx_a.send(1);
        let _ = tx_a.send(2);
        let _ = tx_b.send(42);

        let mut saw_lagged = false;
        let mut saw_a_val = false;
        let mut saw_b = false;
        while !(saw_lagged && saw_a_val && saw_b) {
            let (convo_id, item) = map.next().await.expect("streams should yield events");
            match (convo_id.as_str(), item) {
                ("convo-a", Err(BroadcastStreamRecvError::Lagged(1))) => {
                    saw_lagged = true;
                }
                ("convo-a", Ok(2)) => {
                    saw_a_val = true;
                }
                ("convo-b", Ok(42)) => {
                    saw_b = true;
                }
                other => panic!("unexpected stream item: {other:?}"),
            }
        }

        // Close convo-a and poll the map with convo-b idle so StreamMap removes convo-a in place.
        drop(tx_a);
        assert!(tokio::time::timeout(Duration::from_millis(20), map.next())
            .await
            .is_err());
        assert!(!map.contains_key("convo-a"));
        assert!(map.contains_key("convo-b"));

        let _ = tx_b.send(99);
        let next = map.next().await.expect("convo-b should still be active");
        assert_eq!(next.0, "convo-b");
        assert_eq!(next.1, Ok(99));
    }

    #[test]
    fn ws_stream_exit_reasons_have_closed_low_cardinality_labels_and_active_gauge_lifecycle() {
        let all_reasons = [
            WsStreamExitReason::ClientClose,
            WsStreamExitReason::TransportClosed,
            WsStreamExitReason::HeartbeatSendFailed,
            WsStreamExitReason::CursorExpired,
            WsStreamExitReason::DeviceRevoked,
            WsStreamExitReason::DeviceExpired,
            WsStreamExitReason::StorageError,
            WsStreamExitReason::CursorError,
            WsStreamExitReason::EncodingError,
            WsStreamExitReason::InboundRateExceeded,
            WsStreamExitReason::InternalError,
        ];
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let hub = Arc::new(super::super::dispatch::DeviceDispatchHub::new());
        let dev_id = uuid::Uuid::new_v4();

        metrics::with_local_recorder(&recorder, || {
            for reason in all_reasons {
                let label = reason.metric_label();
                assert!(!label.is_empty());
                assert!(label.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
                crate::metrics::record_ws_close(label);
            }
            let g1 = hub.acquire_ws_slot("did:plc:alice", dev_id).unwrap();
            let g2 = hub.acquire_ws_slot("did:plc:alice", dev_id).unwrap();
            assert_eq!(
                WsStreamExitReason::from_ws_close_reason(
                    crate::handlers::chat::WsCloseReason::DeviceRevoked
                ),
                WsStreamExitReason::DeviceRevoked
            );
            assert_eq!(
                WsStreamExitReason::from_ws_close_reason(
                    crate::handlers::chat::WsCloseReason::DeviceExpired
                ),
                WsStreamExitReason::DeviceExpired
            );
            assert_eq!(
                WsStreamExitReason::from_ws_close_reason(
                    crate::handlers::chat::WsCloseReason::CursorExpired
                ),
                WsStreamExitReason::CursorExpired
            );
            drop(g1);
            let mid_render = recorder.handle().render();
            assert!(
                mid_render.contains("chat_active_websocket_connections 1"),
                "active WS gauge must reflect remaining live guard:\n{mid_render}"
            );
            drop(g2);
        });

        let rendered = recorder.handle().render();
        assert!(
            rendered.contains("chat_active_websocket_connections 0"),
            "active WS gauge must return to 0 on final guard drop:\n{rendered}"
        );
        for reason in all_reasons {
            let expected = format!(
                "chat_websocket_closes_total{{reason=\"{}\"}} 1",
                reason.metric_label()
            );
            assert!(
                rendered.contains(&expected),
                "missing {expected} in:\n{rendered}"
            );
        }
        assert!(!rendered.contains("did:plc:alice"), "{rendered}");
    }
}

#[cfg(all(test, feature = "test-support"))]
#[path = "../../../tests/common/chat_protocol_atproto_stream_fixtures.rs"]
mod atproto_stream_fixture_tests;
