//! Per-device WebSocket dispatch hub and single shared PostgreSQL event coordinator.
//!
//! Replaces process-wide `events_notify` fanout and per-socket 250ms polling with:
//! 1. A per-device `(user_did, device_id)` notification registry enforcing bounded
//!    WebSocket slots (`MAX_WS_PER_DEVICE`, `MAX_WS_PER_DID`, `MAX_WS_GLOBAL`).
//! 2. One shared event coordinator per server process receiving PostgreSQL
//!    `LISTEN`/`NOTIFY` commit wakeups (`chat_dispatch_events`, `chat_dispatch_control`)
//!    with a single shared fallback poll on a dedicated PostgreSQL connection.
//! 3. An in-memory `CachedProtocolFence` invalidated on `chat.protocol_instances`
//!    or `chat.event_retention` updates, immediately evicting affected live sockets.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::Duration,
};

use sqlx::{
    postgres::{PgConnection, PgListener},
    Connection, Row,
};
use uuid::Uuid;

use crate::{
    chat_protocol::repository::ticket::CachedProtocolFence,
    db::DbPool,
    sim_hooks::{DsClock, TaskSpawner},
};

pub const MAX_WS_PER_DEVICE: usize = 4;
pub const MAX_WS_PER_DID: usize = 16;
pub const MAX_WS_GLOBAL: usize = 8_192;

pub(crate) const CHANNEL_EVENTS: &str = "chat_dispatch_events";
pub(crate) const CHANNEL_CONTROL: &str = "chat_dispatch_control";

const FALLBACK_POLL_HEALTHY: Duration = Duration::from_secs(2);
const FALLBACK_POLL_DEGRADED: Duration = Duration::from_millis(250);
const LISTENER_RECONNECT_BACKOFF: Duration = Duration::from_millis(500);
const DISPATCH_EVENT_PAGE_SIZE: i64 = 256;

/// Typed reason for server-initiated WebSocket eviction on `subscribeEvents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsCloseReason {
    /// The device was explicitly revoked (`revokeDevice`).
    DeviceRevoked,
    /// A pending device expired without approval.
    DeviceExpired,
    /// The protocol instance, cursor key, or retained event floor advanced past this socket.
    CursorExpired,
}

impl WsCloseReason {
    /// RFC 6455 close code (4000-4999 private application range) and short
    /// UTF-8 reason string.
    pub fn close_code_and_reason(self) -> (u16, &'static str) {
        match self {
            Self::DeviceRevoked => (4001, "DeviceRevoked"),
            Self::DeviceExpired => (4002, "DeviceExpired"),
            Self::CursorExpired => (4003, "CursorExpired"),
        }
    }
}

/// Per-device monotonic wakeup state routed by the shared coordinator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DeviceWakeState {
    pub(crate) target_position: i64,
    pub(crate) typing_version: u64,
}

struct ConnectionSlot {
    conn_id: u64,
    cancel_tx: tokio::sync::watch::Sender<Option<WsCloseReason>>,
    wake_tx: tokio::sync::watch::Sender<DeviceWakeState>,
    scan_position: Arc<AtomicI64>,
    fence_binding: Arc<Mutex<Option<(Uuid, String)>>>,
}

#[derive(Default)]
struct WsRegistryState {
    total: usize,
    per_did: HashMap<String, usize>,
    per_device: HashMap<(String, Uuid), Vec<ConnectionSlot>>,
    next_conn_id: u64,
}

/// RAII guard for an active `subscribeEvents` WebSocket connection (`M-F05`, `M-F08`).
pub struct WsSlotGuard {
    hub: Arc<DeviceDispatchHub>,
    did: String,
    device_id: Uuid,
    conn_id: u64,
    cancel_rx: tokio::sync::watch::Receiver<Option<WsCloseReason>>,
    wake_rx: tokio::sync::watch::Receiver<DeviceWakeState>,
    scan_position: Arc<AtomicI64>,
    fence_binding: Arc<Mutex<Option<(Uuid, String)>>>,
}

/// Signal delivered to a live `subscribeEvents` WebSocket connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WsSignal {
    Cancelled(WsCloseReason),
    Wakeup(DeviceWakeState),
}

impl WsSlotGuard {
    pub async fn cancelled(&mut self) -> WsCloseReason {
        loop {
            if let Some(reason) = *self.cancel_rx.borrow() {
                return reason;
            }
            if self.cancel_rx.changed().await.is_err() {
                return WsCloseReason::DeviceRevoked;
            }
        }
    }

    pub(crate) fn bind_stream(
        &self,
        scan_position: i64,
        protocol_instance_id: Uuid,
        cursor_key_id: String,
    ) {
        self.scan_position.store(scan_position, Ordering::Release);
        *self.fence_binding.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((protocol_instance_id, cursor_key_id));
    }

    pub(crate) fn set_scan_position(&self, scan_position: i64) {
        self.scan_position.store(scan_position, Ordering::Release);
    }

    pub(crate) fn current_wake_state(&self) -> DeviceWakeState {
        *self.wake_rx.borrow()
    }

    pub(crate) async fn wait_for_wakeup(&mut self) -> Option<DeviceWakeState> {
        self.wake_rx
            .changed()
            .await
            .ok()
            .map(|()| *self.wake_rx.borrow())
    }

    /// Wait for either connection eviction (`Cancelled`) or a targeted
    /// per-device wakeup (`Wakeup`). Eviction always takes priority.
    pub(crate) async fn next_signal(&mut self) -> WsSignal {
        if let Some(reason) = *self.cancel_rx.borrow() {
            return WsSignal::Cancelled(reason);
        }
        let cancel_rx = &mut self.cancel_rx;
        let wake_rx = &mut self.wake_rx;
        loop {
            tokio::select! {
                biased;
                res = cancel_rx.changed() => match res {
                    Ok(()) => {
                        if let Some(reason) = *cancel_rx.borrow() {
                            return WsSignal::Cancelled(reason);
                        }
                    }
                    Err(_) => return WsSignal::Cancelled(WsCloseReason::DeviceRevoked),
                },
                res = wake_rx.changed() => match res {
                    Ok(()) => return WsSignal::Wakeup(*wake_rx.borrow()),
                    Err(_) => return WsSignal::Cancelled(WsCloseReason::DeviceRevoked),
                }
            }
        }
    }
}

impl Drop for WsSlotGuard {
    fn drop(&mut self) {
        let mut guard = self.hub.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.total = guard.total.saturating_sub(1);
        if let Some(count) = guard.per_did.get_mut(&self.did) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.per_did.remove(&self.did);
            }
        }
        let key = (self.did.clone(), self.device_id);
        if let Some(entries) = guard.per_device.get_mut(&key) {
            entries.retain(|slot| slot.conn_id != self.conn_id);
            if entries.is_empty() {
                guard.per_device.remove(&key);
            }
        }
    }
}

/// Process-wide per-device notification registry and protocol-fence cache.
pub(crate) struct DeviceDispatchHub {
    state: Mutex<WsRegistryState>,
    protocol_fence: RwLock<Option<CachedProtocolFence>>,
    coordinator_wake: Arc<tokio::sync::Notify>,
    coordinator_started: AtomicBool,
}

impl DeviceDispatchHub {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(WsRegistryState::default()),
            protocol_fence: RwLock::new(None),
            coordinator_wake: Arc::new(tokio::sync::Notify::new()),
            coordinator_started: AtomicBool::new(false),
        }
    }

    /// Acquire a bounded WebSocket slot (`<= 4` per device, `<= 16` per DID,
    /// `<= 8192` global) or fail closed for `RateLimited` (`M-F05`).
    pub(crate) fn acquire_ws_slot(
        self: &Arc<Self>,
        did: &str,
        device_id: Uuid,
    ) -> Result<WsSlotGuard, ()> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let did_count = guard.per_did.get(did).copied().unwrap_or(0);
        let key = (did.to_owned(), device_id);
        let dev_count = guard.per_device.get(&key).map(Vec::len).unwrap_or(0);
        if guard.total >= MAX_WS_GLOBAL
            || did_count >= MAX_WS_PER_DID
            || dev_count >= MAX_WS_PER_DEVICE
        {
            return Err(());
        }
        guard.total += 1;
        *guard.per_did.entry(did.to_owned()).or_insert(0) += 1;
        guard.next_conn_id += 1;
        let conn_id = guard.next_conn_id;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(None);
        let (wake_tx, wake_rx) = tokio::sync::watch::channel(DeviceWakeState::default());
        let scan_position = Arc::new(AtomicI64::new(0));
        let fence_binding = Arc::new(Mutex::new(None));
        guard
            .per_device
            .entry(key)
            .or_default()
            .push(ConnectionSlot {
                conn_id,
                cancel_tx,
                wake_tx,
                scan_position: Arc::clone(&scan_position),
                fence_binding: Arc::clone(&fence_binding),
            });
        Ok(WsSlotGuard {
            hub: Arc::clone(self),
            did: did.to_owned(),
            device_id,
            conn_id,
            cancel_rx,
            wake_rx,
            scan_position,
            fence_binding,
        })
    }

    /// Evict all active WebSocket connections for `(did, device_id)` (`M-F08`)
    /// with a typed close reason.
    pub(crate) fn disconnect_device_ws(
        &self,
        did: &str,
        device_id: Uuid,
        reason: WsCloseReason,
    ) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.per_device.get(&(did.to_owned(), device_id)) else {
            return 0;
        };
        for slot in entries {
            let _ = slot.cancel_tx.send(Some(reason));
        }
        entries.len()
    }

    /// Route a durable event wakeup (and optional typing-membership refresh)
    /// exclusively to active WebSocket connections for `(did, device_id)`.
    pub(crate) fn notify_device_event(
        &self,
        did: &str,
        device_id: Uuid,
        event_position: i64,
        typing_dirty: bool,
    ) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.per_device.get(&(did.to_owned(), device_id)) else {
            return 0;
        };
        for slot in entries {
            slot.wake_tx.send_if_modified(|state| {
                let mut changed = false;
                if event_position > state.target_position {
                    state.target_position = event_position;
                    changed = true;
                }
                if typing_dirty {
                    state.typing_version = state.typing_version.wrapping_add(1);
                    changed = true;
                }
                changed
            });
        }
        entries.len()
    }

    /// Route a typing-membership refresh exclusively to active WebSocket
    /// connections for `(did, device_id)`.
    pub(crate) fn notify_device_typing(&self, did: &str, device_id: Uuid) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.per_device.get(&(did.to_owned(), device_id)) else {
            return 0;
        };
        for slot in entries {
            slot.wake_tx.send_modify(|state| {
                state.typing_version = state.typing_version.wrapping_add(1);
            });
        }
        entries.len()
    }

    /// Update the cached protocol/retention fence and immediately evict any
    /// live WebSocket whose protocol binding mismatches or whose `scan_position`
    /// has fallen behind `retained_floor`.
    pub(crate) fn apply_protocol_fence_update(
        &self,
        new_fence: Option<CachedProtocolFence>,
    ) -> usize {
        {
            let mut fence_guard = self
                .protocol_fence
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if *fence_guard == new_fence {
                return 0;
            }
            *fence_guard = new_fence.clone();
        }
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut evicted = 0;
        for slots in guard.per_device.values() {
            for slot in slots {
                let binding = slot
                    .fence_binding
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let Some((protocol_instance_id, cursor_key_id)) = binding else {
                    continue;
                };
                let should_evict = match &new_fence {
                    None => true,
                    Some(fence) => {
                        protocol_instance_id != fence.protocol_instance_id
                            || cursor_key_id != fence.cursor_key_id
                            || slot.scan_position.load(Ordering::Acquire) < fence.retained_floor
                    }
                };
                if should_evict {
                    let _ = slot.cancel_tx.send(Some(WsCloseReason::CursorExpired));
                    evicted += 1;
                }
            }
        }
        evicted
    }

    pub(crate) fn cached_protocol_fence(&self) -> Option<CachedProtocolFence> {
        self.protocol_fence
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn set_protocol_fence(&self, fence: CachedProtocolFence) {
        let _ = self.apply_protocol_fence_update(Some(fence));
    }

    pub(crate) fn invalidate_protocol_fence(&self) {
        *self
            .protocol_fence
            .write()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Nudge the single shared coordinator after a local durable commit.
    pub(crate) fn wake_coordinator(&self) {
        self.coordinator_wake.notify_waiters();
    }

    /// Wait for either `wake_coordinator()` or `timeout_dur`.
    pub(crate) async fn wait_for_coordinator_wake_or_timeout(&self, timeout_dur: Duration) -> bool {
        tokio::time::timeout(timeout_dur, self.coordinator_wake.notified())
            .await
            .is_ok()
    }

    pub(crate) fn has_connected_devices(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.total > 0
    }

    pub(crate) fn connected_devices(&self) -> Vec<(String, Uuid)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.per_device.keys().cloned().collect()
    }

    /// Ensure the single shared event coordinator task is running for this hub.
    pub(crate) fn ensure_coordinator_started(
        self: &Arc<Self>,
        pool: &DbPool,
        spawner: &Arc<dyn TaskSpawner>,
        clock: &Arc<dyn DsClock>,
    ) {
        if self
            .coordinator_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let weak_hub = Arc::downgrade(self);
        let pool = pool.clone();
        let clock = Arc::clone(clock);
        spawner.spawn_box(
            "chat.dispatch_coordinator",
            Box::pin(async move {
                crate::sim_hooks::scope_ds_clock(clock, run_coordinator_loop(weak_hub, pool)).await;
            }),
        );
    }
}

fn event_kind_affects_typing(event_kind: &str) -> bool {
    matches!(
        event_kind,
        "conversationChanged" | "conversationClosed" | "accessEnded" | "welcomeDisposition"
    )
}

async fn connect_dedicated_poll_conn(pool: &DbPool) -> Option<PgConnection> {
    let options = (*pool.connect_options()).clone();
    PgConnection::connect_with(&options).await.ok()
}

async fn connect_listener(pool: &DbPool) -> Option<PgListener> {
    let mut listener = PgListener::connect_with(pool).await.ok()?;
    listener
        .listen_all([CHANNEL_EVENTS, CHANNEL_CONTROL])
        .await
        .ok()?;
    Some(listener)
}

async fn load_protocol_fence_from_conn(
    conn: &mut PgConnection,
) -> Result<Option<CachedProtocolFence>, sqlx::Error> {
    let row: Option<(Uuid, String, i64)> = sqlx::query_as(
        r#"SELECT protocol.protocol_instance_id, protocol.cursor_key_id,
                  retention.retained_floor
             FROM chat.protocol_instances protocol
             JOIN chat.event_retention retention USING (protocol_instance_id)
            WHERE protocol.singleton = TRUE"#,
    )
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map(
        |(protocol_instance_id, cursor_key_id, retained_floor)| CachedProtocolFence {
            protocol_instance_id,
            cursor_key_id,
            retained_floor,
        },
    ))
}

async fn load_max_event_position(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT coalesce(max(event_position), 0)::bigint FROM chat.events")
        .fetch_one(&mut *conn)
        .await
}

async fn dispatch_events_range(
    hub: &DeviceDispatchHub,
    conn: &mut PgConnection,
    min_position_inclusive: i64,
    max_position_inclusive: i64,
) -> Result<(), sqlx::Error> {
    if !hub.has_connected_devices() || min_position_inclusive > max_position_inclusive {
        return Ok(());
    }
    let rows = sqlx::query(
        r#"SELECT e.event_position, e.event_kind, r.user_did, r.device_id
             FROM chat.events e
             JOIN chat.event_recipients r USING (event_position)
            WHERE e.event_position >= $1
              AND e.event_position <= $2
            ORDER BY e.event_position ASC"#,
    )
    .bind(min_position_inclusive)
    .bind(max_position_inclusive)
    .fetch_all(&mut *conn)
    .await?;

    for row in rows {
        let event_position: i64 = row.try_get("event_position")?;
        let event_kind: String = row.try_get("event_kind")?;
        let user_did: String = row.try_get("user_did")?;
        let device_id: Uuid = row.try_get("device_id")?;
        hub.notify_device_event(
            &user_did,
            device_id,
            event_position,
            event_kind_affects_typing(&event_kind),
        );
    }
    Ok(())
}

async fn dispatch_new_events(
    hub: &DeviceDispatchHub,
    conn: &mut PgConnection,
    last_dispatched_position: &mut i64,
    notified_min_pos: Option<i64>,
) -> Result<(), sqlx::Error> {
    // Handle out-of-order PostgreSQL IDENTITY commits where a lower position
    // commits after a higher position was already observed.
    if let Some(min_pos) = notified_min_pos {
        if min_pos > 0 && min_pos <= *last_dispatched_position {
            dispatch_events_range(hub, conn, min_pos, *last_dispatched_position).await?;
        }
    }

    if !hub.has_connected_devices() {
        return Ok(());
    }

    loop {
        let rows = sqlx::query(
            r#"WITH latest AS (
                   SELECT event_position, event_kind
                     FROM chat.events
                    WHERE event_position > $1
                    ORDER BY event_position ASC
                    LIMIT $2
               )
               SELECT l.event_position, l.event_kind, r.user_did, r.device_id
                 FROM latest l
                 LEFT JOIN chat.event_recipients r USING (event_position)
                ORDER BY l.event_position ASC"#,
        )
        .bind(*last_dispatched_position)
        .bind(DISPATCH_EVENT_PAGE_SIZE)
        .fetch_all(&mut *conn)
        .await?;

        if rows.is_empty() {
            break;
        }

        let mut distinct_events = 0_i64;
        let mut prev_pos: Option<i64> = None;
        for row in rows {
            let event_position: i64 = row.try_get("event_position")?;
            if prev_pos != Some(event_position) {
                distinct_events += 1;
                prev_pos = Some(event_position);
            }
            if event_position > *last_dispatched_position {
                *last_dispatched_position = event_position;
            }
            let user_did: Option<String> = row.try_get("user_did")?;
            let device_id: Option<Uuid> = row.try_get("device_id")?;
            if let (Some(user_did), Some(device_id)) = (user_did, device_id) {
                let event_kind: String = row.try_get("event_kind")?;
                hub.notify_device_event(
                    &user_did,
                    device_id,
                    event_position,
                    event_kind_affects_typing(&event_kind),
                );
            }
        }

        if distinct_events < DISPATCH_EVENT_PAGE_SIZE {
            break;
        }
    }

    Ok(())
}

async fn evict_revoked_connected_devices(
    hub: &DeviceDispatchHub,
    conn: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    let devices = hub.connected_devices();
    if devices.is_empty() {
        return Ok(());
    }
    let user_dids: Vec<&str> = devices.iter().map(|(d, _)| d.as_str()).collect();
    let device_ids: Vec<Uuid> = devices.iter().map(|(_, id)| *id).collect();
    let revoked: Vec<(String, Uuid)> = sqlx::query_as(
        r#"SELECT u.user_did, u.device_id
             FROM unnest($1::text[], $2::uuid[]) AS u(user_did, device_id)
            WHERE NOT EXISTS (
                SELECT 1
                  FROM chat.devices d
                 WHERE d.user_did = u.user_did
                   AND d.device_id = u.device_id
                   AND d.status = 'active'
                   AND d.revoked_at IS NULL
            )"#,
    )
    .bind(&user_dids)
    .bind(&device_ids)
    .fetch_all(&mut *conn)
    .await?;

    for (user_did, device_id) in revoked {
        hub.disconnect_device_ws(&user_did, device_id, WsCloseReason::DeviceRevoked);
    }
    Ok(())
}

fn parse_device_target(rest: &str) -> Option<(&str, Uuid)> {
    let (did, uuid_str) = rest.split_once('|')?;
    let device_id = Uuid::parse_str(uuid_str).ok()?;
    Some((did, device_id))
}

async fn handle_control_payload(
    hub: &DeviceDispatchHub,
    poll_conn: &mut Option<PgConnection>,
    payload: &str,
) {
    if let Some(rest) = payload.strip_prefix("d:") {
        if let Some((did, device_id)) = parse_device_target(rest) {
            hub.disconnect_device_ws(did, device_id, WsCloseReason::DeviceRevoked);
        }
    } else if let Some(rest) = payload.strip_prefix("t:") {
        if let Some((did, device_id)) = parse_device_target(rest) {
            hub.notify_device_typing(did, device_id);
        }
    } else if payload.starts_with("r:") || payload == "p" {
        if let Some(conn) = poll_conn.as_mut() {
            match load_protocol_fence_from_conn(conn).await {
                Ok(fence) => {
                    hub.apply_protocol_fence_update(fence);
                }
                Err(_) => {
                    hub.invalidate_protocol_fence();
                    *poll_conn = None;
                }
            }
        } else {
            hub.invalidate_protocol_fence();
        }
    }
}

async fn run_coordinator_loop(weak_hub: Weak<DeviceDispatchHub>, pool: DbPool) {
    let mut poll_conn = connect_dedicated_poll_conn(&pool).await;
    let mut listener = connect_listener(&pool).await;
    let mut last_dispatched_position = match poll_conn.as_mut() {
        Some(conn) => load_max_event_position(conn).await.unwrap_or(0),
        None => 0,
    };

    if let (Some(hub), Some(conn)) = (weak_hub.upgrade(), poll_conn.as_mut()) {
        if let Ok(Some(fence)) = load_protocol_fence_from_conn(conn).await {
            hub.set_protocol_fence(fence);
        }
    }

    let mut next_reconnect_at = tokio::time::Instant::now();

    loop {
        let Some(hub) = weak_hub.upgrade() else {
            break;
        };
        if pool.is_closed() {
            break;
        }

        if poll_conn.is_none() {
            poll_conn = connect_dedicated_poll_conn(&pool).await;
        }

        if listener.is_none() && tokio::time::Instant::now() >= next_reconnect_at {
            if let Some(reconnected) = connect_listener(&pool).await {
                listener = Some(reconnected);
                if let Some(conn) = poll_conn.as_mut() {
                    if let Ok(fence) = load_protocol_fence_from_conn(conn).await {
                        hub.apply_protocol_fence_update(fence);
                    }
                    let _ = evict_revoked_connected_devices(&hub, conn).await;
                    let _ =
                        dispatch_new_events(&hub, conn, &mut last_dispatched_position, None).await;
                }
            } else {
                next_reconnect_at = tokio::time::Instant::now() + LISTENER_RECONNECT_BACKOFF;
            }
        }

        let poll_interval = if listener.is_some() {
            FALLBACK_POLL_HEALTHY
        } else {
            FALLBACK_POLL_DEGRADED
        };

        let coordinator_wake = Arc::clone(&hub.coordinator_wake);
        let sleep_fut = tokio::time::sleep(poll_interval);
        tokio::pin!(sleep_fut);

        if let Some(active_listener) = listener.as_mut() {
            tokio::select! {
                biased;
                notif = active_listener.recv() => {
                    match notif {
                        Ok(notification) => {
                            let channel = notification.channel();
                            let payload = notification.payload();
                            if channel == CHANNEL_EVENTS {
                                let min_pos = payload.parse::<i64>().ok();
                                if let Some(conn) = poll_conn.as_mut() {
                                    if dispatch_new_events(
                                        &hub,
                                        conn,
                                        &mut last_dispatched_position,
                                        min_pos,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        poll_conn = None;
                                    }
                                }
                            } else if channel == CHANNEL_CONTROL {
                                handle_control_payload(&hub, &mut poll_conn, payload).await;
                            }
                        }
                        Err(_) => {
                            tracing::warn!("chat dispatch PG listener disconnected; falling back to shared poll");
                            listener = None;
                            next_reconnect_at = tokio::time::Instant::now() + LISTENER_RECONNECT_BACKOFF;
                        }
                    }
                }
                _ = coordinator_wake.notified() => {
                    if let Some(conn) = poll_conn.as_mut() {
                        if dispatch_new_events(
                            &hub,
                            conn,
                            &mut last_dispatched_position,
                            None,
                        )
                        .await
                        .is_err()
                        {
                            poll_conn = None;
                        }
                    }
                }
                _ = &mut sleep_fut => {
                    if let Some(conn) = poll_conn.as_mut() {
                        match load_protocol_fence_from_conn(conn).await {
                            Ok(fence) => {
                                hub.apply_protocol_fence_update(fence);
                            }
                            Err(_) => {
                                poll_conn = None;
                                continue;
                            }
                        }
                        if dispatch_new_events(
                            &hub,
                            conn,
                            &mut last_dispatched_position,
                            None,
                        )
                        .await
                        .is_err()
                        {
                            poll_conn = None;
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = coordinator_wake.notified() => {
                    if let Some(conn) = poll_conn.as_mut() {
                        if dispatch_new_events(
                            &hub,
                            conn,
                            &mut last_dispatched_position,
                            None,
                        )
                        .await
                        .is_err()
                        {
                            poll_conn = None;
                        }
                    }
                }
                _ = &mut sleep_fut => {
                    if let Some(conn) = poll_conn.as_mut() {
                        match load_protocol_fence_from_conn(conn).await {
                            Ok(fence) => {
                                hub.apply_protocol_fence_update(fence);
                            }
                            Err(_) => {
                                poll_conn = None;
                                continue;
                            }
                        }
                        if evict_revoked_connected_devices(&hub, conn).await.is_err() {
                            poll_conn = None;
                            continue;
                        }
                        if dispatch_new_events(
                            &hub,
                            conn,
                            &mut last_dispatched_position,
                            None,
                        )
                        .await
                        .is_err()
                        {
                            poll_conn = None;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn notify_device_event_wakes_only_targeted_device() {
        let hub = Arc::new(DeviceDispatchHub::new());
        let did_a = "did:plc:targetdeviceaaaaaaaaaaaa";
        let did_b = "did:plc:otherdevicebbbbbbbbbbbbb";
        let dev_a = Uuid::new_v4();
        let dev_b = Uuid::new_v4();

        let mut guard_a = hub.acquire_ws_slot(did_a, dev_a).unwrap();
        let mut guard_b = hub.acquire_ws_slot(did_b, dev_b).unwrap();

        let woke = hub.notify_device_event(did_a, dev_a, 42, false);
        assert_eq!(woke, 1);

        let state_a = tokio::time::timeout(Duration::from_millis(50), guard_a.wait_for_wakeup())
            .await
            .expect("target device must wake immediately")
            .expect("channel open");
        assert_eq!(state_a.target_position, 42);
        assert_eq!(state_a.typing_version, 0);

        let res_b =
            tokio::time::timeout(Duration::from_millis(50), guard_b.wait_for_wakeup()).await;
        assert!(res_b.is_err(), "unrelated device must NOT wake");
    }

    #[tokio::test]
    async fn retention_floor_advance_evicts_only_expired_sockets() {
        let hub = Arc::new(DeviceDispatchHub::new());
        let pid = Uuid::new_v4();
        let key_id = "test-key".to_owned();

        let mut guard_stale = hub
            .acquire_ws_slot("did:plc:staleaaaaaaaaaaaaaaaaaaa", Uuid::new_v4())
            .unwrap();
        guard_stale.bind_stream(10, pid, key_id.clone());

        let mut guard_fresh = hub
            .acquire_ws_slot("did:plc:freshaaaaaaaaaaaaaaaaaaa", Uuid::new_v4())
            .unwrap();
        guard_fresh.bind_stream(50, pid, key_id.clone());

        let evicted = hub.apply_protocol_fence_update(Some(CachedProtocolFence {
            protocol_instance_id: pid,
            cursor_key_id: key_id,
            retained_floor: 25,
        }));
        assert_eq!(evicted, 1);

        tokio::time::timeout(Duration::from_millis(50), guard_stale.cancelled())
            .await
            .expect("stale socket must be evicted");

        let fresh_res =
            tokio::time::timeout(Duration::from_millis(50), guard_fresh.cancelled()).await;
        assert!(
            fresh_res.is_err(),
            "socket ahead of retained_floor must remain connected"
        );
    }
}
