//! Per-device WebSocket dispatch hub and single shared PostgreSQL event coordinator.
//!
//! Replaces process-wide `events_notify` fanout and per-socket 250ms polling with:
//! 1. A per-device `(user_did, device_id)` notification registry enforcing bounded
//!    WebSocket slots (`MAX_WS_PER_DEVICE`, `MAX_WS_PER_DID`, `MAX_WS_GLOBAL`).
//! 2. One shared event coordinator per server process using a single dedicated
//!    PostgreSQL connection for local commit wakeups and shared cross-instance
//!    reconciliation.
//! 3. An in-memory `CachedProtocolFence` refreshed by the shared coordinator,
//!    immediately evicting affected live sockets on protocol/retention updates.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::Duration,
};

use sqlx::{postgres::PgConnection, Connection};
use uuid::Uuid;

use crate::{
    chat_protocol::repository::ticket::CachedProtocolFence,
    db::DbPool,
    sim_hooks::{DsClock, TaskSpawner},
};

pub const MAX_WS_PER_DEVICE: usize = 4;
pub const MAX_WS_PER_DID: usize = 16;
pub const MAX_WS_GLOBAL: usize = 8_192;

const SHARED_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DISPATCH_DEVICE_BATCH_SIZE: usize = 256;
const TYPING_AFFECTING_EVENT_KINDS: &[&str] = &[
    "conversationChanged",
    "conversationClosed",
    "accessEnded",
    "welcomeDisposition",
];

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
    pub(crate) channel_target_position: i64,
    pub(crate) typing_version: u64,
}

struct ConnectionSlot {
    conn_id: u64,
    cancel_tx: tokio::sync::watch::Sender<Option<WsCloseReason>>,
    wake_tx: tokio::sync::watch::Sender<DeviceWakeState>,
    scan_position: Arc<AtomicI64>,
    channel_scan_position: Arc<AtomicI64>,
    /// Highest channel position the coordinator has already checked for this device. The socket
    /// itself never reads it, so events in other channels cannot move its own position.
    channel_examined_position: AtomicI64,
    stream_bound: Arc<AtomicBool>,
    fence_binding: Arc<Mutex<Option<(Uuid, String)>>>,
}

impl ConnectionSlot {
    fn channel_high_water(&self) -> i64 {
        self.channel_scan_position
            .load(Ordering::Acquire)
            .max(self.wake_tx.borrow().channel_target_position)
            .max(self.channel_examined_position.load(Ordering::Acquire))
    }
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
    channel_scan_position: Arc<AtomicI64>,
    stream_bound: Arc<AtomicBool>,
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
        self.channel_scan_position
            .store(scan_position, Ordering::Release);
        self.stream_bound.store(true, Ordering::Release);
        *self.fence_binding.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((protocol_instance_id, cursor_key_id));
    }

    #[allow(dead_code)]
    pub(crate) fn set_scan_position(&self, scan_position: i64) {
        self.scan_position.store(scan_position, Ordering::Release);
        self.channel_scan_position
            .store(scan_position, Ordering::Release);
        self.stream_bound.store(true, Ordering::Release);
    }

    pub(crate) fn set_scan_positions(&self, direct_scan_position: i64, channel_scan_position: i64) {
        self.scan_position
            .store(direct_scan_position, Ordering::Release);
        self.channel_scan_position
            .store(channel_scan_position, Ordering::Release);
        self.stream_bound.store(true, Ordering::Release);
    }

    pub(crate) fn current_wake_state(&self) -> DeviceWakeState {
        *self.wake_rx.borrow()
    }

    #[cfg(test)]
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
        let remaining_total = guard.total;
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
        drop(guard);
        crate::metrics::record_active_ws_connections(remaining_total);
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
        if guard.total >= MAX_WS_GLOBAL {
            drop(guard);
            crate::metrics::record_ws_slot_rejection("global");
            return Err(());
        }
        if did_count >= MAX_WS_PER_DID {
            drop(guard);
            crate::metrics::record_ws_slot_rejection("did");
            return Err(());
        }
        if dev_count >= MAX_WS_PER_DEVICE {
            drop(guard);
            crate::metrics::record_ws_slot_rejection("device");
            return Err(());
        }
        guard.total += 1;
        let active_total = guard.total;
        *guard.per_did.entry(did.to_owned()).or_insert(0) += 1;
        guard.next_conn_id += 1;
        let conn_id = guard.next_conn_id;
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(None);
        let (wake_tx, wake_rx) = tokio::sync::watch::channel(DeviceWakeState::default());
        let scan_position = Arc::new(AtomicI64::new(0));
        let channel_scan_position = Arc::new(AtomicI64::new(0));
        let stream_bound = Arc::new(AtomicBool::new(false));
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
                channel_scan_position: Arc::clone(&channel_scan_position),
                channel_examined_position: AtomicI64::new(0),
                stream_bound: Arc::clone(&stream_bound),
                fence_binding: Arc::clone(&fence_binding),
            });
        drop(guard);
        crate::metrics::record_active_ws_connections(active_total);
        Ok(WsSlotGuard {
            hub: Arc::clone(self),
            did: did.to_owned(),
            device_id,
            conn_id,
            cancel_rx,
            wake_rx,
            scan_position,
            channel_scan_position,
            stream_bound,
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
    #[allow(dead_code)]
    pub(crate) fn notify_device_event(
        &self,
        did: &str,
        device_id: Uuid,
        event_position: i64,
        typing_dirty: bool,
    ) -> usize {
        self.notify_device_events_split(did, device_id, event_position, 0, typing_dirty)
    }

    pub(crate) fn notify_device_events_split(
        &self,
        did: &str,
        device_id: Uuid,
        direct_event_position: i64,
        channel_event_position: i64,
        typing_dirty: bool,
    ) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = guard.per_device.get(&(did.to_owned(), device_id)) else {
            return 0;
        };
        for slot in entries {
            slot.wake_tx.send_if_modified(|state| {
                let mut changed = false;
                if direct_event_position > state.target_position {
                    state.target_position = direct_event_position;
                    changed = true;
                }
                if channel_event_position > state.channel_target_position {
                    state.channel_target_position = channel_event_position;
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
                            || slot
                                .scan_position
                                .load(Ordering::Acquire)
                                .min(slot.channel_scan_position.load(Ordering::Acquire))
                                < fence.retained_floor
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
    ///
    /// Uses `notify_one()` so a commit finishing while the coordinator awaits
    /// PostgreSQL I/O stores a wakeup permit and triggers an immediate follow-up
    /// dispatch pass once the current pass completes.
    pub(crate) fn wake_coordinator(&self) {
        self.coordinator_wake.notify_one();
    }

    /// Wait for either `wake_coordinator()` or `timeout_dur`.
    pub(crate) async fn wait_for_coordinator_wake_or_timeout(&self, timeout_dur: Duration) -> bool {
        tokio::time::timeout(timeout_dur, self.coordinator_wake.notified())
            .await
            .is_ok()
    }

    /// Return the per-device dispatch cursor `(user_did, device_id, after_position)`
    /// for every connected device with at least one bound stream.
    ///
    /// For each bound socket, the high-water mark is `max(scan_position, target_position)`
    /// so an already-notified position is not re-scanned while the socket drains it.
    /// Across multiple bound sockets for the same device, the minimum high-water mark
    /// is used so slower sockets never miss events.
    #[cfg(test)]
    pub(crate) fn connected_device_cursors(&self) -> Vec<(String, Uuid, i64)> {
        self.connected_device_cursors_split()
            .into_iter()
            .map(|(did, dev, direct, _channel)| (did, dev, direct))
            .collect()
    }

    pub(crate) fn connected_device_cursors_split(&self) -> Vec<(String, Uuid, i64, i64)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut cursors = Vec::with_capacity(guard.per_device.len());
        for ((did, device_id), slots) in &guard.per_device {
            let mut min_direct: Option<i64> = None;
            let mut min_channel: Option<i64> = None;
            for slot in slots {
                if !slot.stream_bound.load(Ordering::Acquire) {
                    continue;
                }
                let wake = *slot.wake_tx.borrow();
                let direct_hw = slot
                    .scan_position
                    .load(Ordering::Acquire)
                    .max(wake.target_position);
                let channel_hw = slot.channel_high_water();
                min_direct = Some(match min_direct {
                    Some(current) => current.min(direct_hw),
                    None => direct_hw,
                });
                min_channel = Some(match min_channel {
                    Some(current) => current.min(channel_hw),
                    None => channel_hw,
                });
            }
            if let (Some(d), Some(c)) = (min_direct, min_channel) {
                cursors.push((did.clone(), *device_id, d, c));
            }
        }
        cursors
    }

    /// Record that every channel event up to `floor` was checked for the devices in `scanned`,
    /// so the next scan starts there instead of re-reading other channels' events.
    fn raise_channel_examined(&self, scanned: &[(String, Uuid, i64, i64)], floor: i64) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for (did, device_id, _, after_channel) in scanned {
            if floor <= *after_channel {
                continue;
            }
            let Some(slots) = guard.per_device.get(&(did.clone(), *device_id)) else {
                continue;
            };
            for slot in slots {
                // A socket bound after the scan may start below what the scan covered.
                if slot.stream_bound.load(Ordering::Acquire)
                    && slot.channel_high_water() >= *after_channel
                {
                    slot.channel_examined_position
                        .fetch_max(floor, Ordering::AcqRel);
                }
            }
        }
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

async fn connect_dedicated_poll_conn(pool: &DbPool) -> Option<PgConnection> {
    let options = (*pool.connect_options()).clone();
    PgConnection::connect_with(&options).await.ok()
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

async fn dispatch_new_events(
    hub: &DeviceDispatchHub,
    conn: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    let device_cursors = hub.connected_device_cursors_split();
    if device_cursors.is_empty() {
        return Ok(());
    }

    let has_channel_events: bool = sqlx::query_scalar(
        "SELECT to_regclass('chat.channel_events') IS NOT NULL \
            AND to_regclass('chat.channel_close_memberships') IS NOT NULL",
    )
    .fetch_one(&mut *conn)
    .await?;

    // Channel positions commit in order, so everything up to this floor is visible to the scans
    // below. The delay leaves room for a membership row that arrives after the event it covers.
    let channel_floor: Option<i64> = if has_channel_events {
        sqlx::query_scalar(
            "SELECT event_position FROM chat.channel_events \
              WHERE created_at <= clock_timestamp() - interval '60 seconds' \
              ORDER BY event_position DESC LIMIT 1",
        )
        .fetch_optional(&mut *conn)
        .await?
    } else {
        None
    };

    let sql = if has_channel_events {
        r#"SELECT u.user_did,
                  u.device_id,
                  agg.max_direct_position,
                  agg.max_channel_position,
                  agg.typing_dirty
             FROM unnest($1::text[], $2::uuid[], $3::bigint[], $4::bigint[])
                  AS u(user_did, device_id, after_direct_position, after_channel_position)
            CROSS JOIN LATERAL (
                  SELECT max(CASE WHEN NOT ev.is_channel THEN ev.event_position END) AS max_direct_position,
                         max(CASE WHEN ev.is_channel THEN ev.event_position END) AS max_channel_position,
                         coalesce(bool_or(ev.event_kind = ANY($5::text[])), false) AS typing_dirty
                    FROM (
                        SELECT r.event_position, e.event_kind, FALSE AS is_channel
                          FROM chat.event_recipients r
                          JOIN chat.events e ON e.event_position = r.event_position
                         WHERE r.user_did = u.user_did
                           AND r.device_id = u.device_id
                           AND r.event_position > u.after_direct_position
                        UNION ALL
                        SELECT ce.event_position, e.event_kind, TRUE AS is_channel
                          FROM chat.channel_events ce
                          JOIN chat.events e ON e.event_position = ce.event_position
                         WHERE ce.event_position > u.after_channel_position
                           AND (
                               EXISTS (
                                   SELECT 1
                                     FROM chat.application_intervals ai
                                    WHERE ai.conversation_id = ce.conversation_id
                                      AND ai.recipient_did = u.user_did
                                      AND ai.recipient_device_id = u.device_id
                                      AND (
                                          (e.event_kind = 'messageAvailable'
                                              AND ai.generation = ce.generation
                                              AND ce.entry_seq IS NOT NULL
                                              AND ai.start_seq <= ce.entry_seq
                                              AND (ai.terminal_seq IS NULL OR ce.entry_seq <= ai.terminal_seq))
                                          OR (e.event_kind <> 'messageAvailable'
                                              AND ((ce.entry_seq IS NULL AND ai.terminal_seq IS NULL)
                                                  OR (ce.entry_seq IS NOT NULL
                                                      AND ai.start_seq <= ce.entry_seq
                                                      AND (ai.terminal_seq IS NULL OR ce.entry_seq <= ai.terminal_seq))))
                                      )
                               )
                               OR (e.event_kind <> 'messageAvailable' AND (
                                   EXISTS (
                                       SELECT 1
                                         FROM chat.application_schedule_terminal_proofs tp
                                        WHERE tp.conversation_id = ce.conversation_id
                                          AND tp.recipient_did = u.user_did
                                          AND tp.recipient_device_id = u.device_id
                                          AND ce.entry_seq IS NOT NULL
                                          AND ce.entry_seq <= tp.terminal_seq
                                   )
                                   OR EXISTS (
                                       SELECT 1
                                         FROM chat.participants p
                                        WHERE p.conversation_id = ce.conversation_id
                                          AND p.user_did = u.user_did
                                          AND p.current_membership
                                          AND e.created_at >= p.created_at
                                   )
                               ))
                               OR EXISTS (
                                   SELECT 1
                                     FROM chat.conversations rc
                                     JOIN chat.remote_group_memberships rm
                                       ON rm.conversation_id = rc.conversation_id
                                    WHERE rc.conversation_id = ce.conversation_id
                                      AND rc.kind = 'channel'
                                      AND rc.is_remote
                                      AND rm.user_did = u.user_did
                                      AND rm.status = 'active'
                                      AND (
                                          e.event_kind <> 'messageAvailable'
                                          OR ce.entry_seq IS NULL
                                          OR ce.entry_seq >= rm.evidence_seq
                                      )
                               )
                           )
                        UNION ALL
                        SELECT ccm.event_position, e.event_kind, TRUE AS is_channel
                          FROM chat.channel_close_memberships ccm
                          JOIN chat.events e ON e.event_position = ccm.event_position
                         WHERE ccm.user_did = u.user_did
                           AND ccm.device_id = u.device_id
                           AND ccm.event_position > u.after_channel_position
                           AND e.event_kind = 'conversationClosed'
                    ) ev
            ) agg
            WHERE agg.max_direct_position IS NOT NULL OR agg.max_channel_position IS NOT NULL"#
    } else {
        r#"SELECT u.user_did,
                  u.device_id,
                  agg.max_direct_position,
                  NULL::bigint AS max_channel_position,
                  agg.typing_dirty
             FROM unnest($1::text[], $2::uuid[], $3::bigint[], $4::bigint[])
                  AS u(user_did, device_id, after_direct_position, after_channel_position)
            CROSS JOIN LATERAL (
                  SELECT max(r.event_position) AS max_direct_position,
                         coalesce(bool_or(e.event_kind = ANY($5::text[])), false) AS typing_dirty
                    FROM chat.event_recipients r
                    JOIN chat.events e ON e.event_position = r.event_position
                   WHERE r.user_did = u.user_did
                     AND r.device_id = u.device_id
                     AND r.event_position > u.after_direct_position
            ) agg
            WHERE agg.max_direct_position IS NOT NULL"#
    };

    for chunk in device_cursors.chunks(DISPATCH_DEVICE_BATCH_SIZE) {
        let user_dids: Vec<&str> = chunk.iter().map(|(did, _, _, _)| did.as_str()).collect();
        let device_ids: Vec<Uuid> = chunk
            .iter()
            .map(|(_, device_id, _, _)| *device_id)
            .collect();
        let after_direct: Vec<i64> = chunk.iter().map(|(_, _, d, _)| *d).collect();
        let after_channel: Vec<i64> = chunk.iter().map(|(_, _, _, c)| *c).collect();

        type DispatchUpdateRow = (String, Uuid, Option<i64>, Option<i64>, bool);
        let updates: Vec<DispatchUpdateRow> = sqlx::query_as(sql)
            .bind(&user_dids)
            .bind(&device_ids)
            .bind(&after_direct)
            .bind(&after_channel)
            .bind(TYPING_AFFECTING_EVENT_KINDS)
            .fetch_all(&mut *conn)
            .await?;

        for (user_did, device_id, max_direct, max_channel, typing_dirty) in updates {
            hub.notify_device_events_split(
                &user_did,
                device_id,
                max_direct.unwrap_or(0),
                max_channel.unwrap_or(0),
                typing_dirty,
            );
        }
        if let Some(floor) = channel_floor {
            hub.raise_channel_examined(chunk, floor);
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
    for chunk in devices.chunks(DISPATCH_DEVICE_BATCH_SIZE) {
        let user_dids: Vec<&str> = chunk.iter().map(|(d, _)| d.as_str()).collect();
        let device_ids: Vec<Uuid> = chunk.iter().map(|(_, id)| *id).collect();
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
    }
    Ok(())
}

async fn run_coordinator_loop(weak_hub: Weak<DeviceDispatchHub>, pool: DbPool) {
    let mut poll_conn = connect_dedicated_poll_conn(&pool).await;

    if let (Some(hub), Some(conn)) = (weak_hub.upgrade(), poll_conn.as_mut()) {
        if let Ok(Some(fence)) = load_protocol_fence_from_conn(conn).await {
            hub.set_protocol_fence(fence);
        }
    }

    let mut maintenance_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + SHARED_POLL_INTERVAL,
        SHARED_POLL_INTERVAL,
    );
    maintenance_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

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

        let coordinator_wake = Arc::clone(&hub.coordinator_wake);

        tokio::select! {
            biased;
            _ = maintenance_interval.tick() => {
                if let Some(conn) = poll_conn.as_mut() {
                    match load_protocol_fence_from_conn(conn).await {
                        Ok(fence) => {
                            hub.apply_protocol_fence_update(fence);
                        }
                        Err(_) => {
                            hub.invalidate_protocol_fence();
                            poll_conn = None;
                            continue;
                        }
                    }
                    if evict_revoked_connected_devices(&hub, conn).await.is_err() {
                        poll_conn = None;
                        continue;
                    }
                    if dispatch_new_events(&hub, conn).await.is_err() {
                        poll_conn = None;
                    }
                }
            }
            _ = coordinator_wake.notified() => {
                if let Some(conn) = poll_conn.as_mut() {
                    if dispatch_new_events(&hub, conn).await.is_err() {
                        poll_conn = None;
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

    #[tokio::test]
    async fn wake_coordinator_stores_permit_for_next_await() {
        let hub = Arc::new(DeviceDispatchHub::new());

        // Trigger a wakeup while no task is awaiting `notified()`.
        hub.wake_coordinator();

        let woke = hub
            .wait_for_coordinator_wake_or_timeout(Duration::from_millis(50))
            .await;
        assert!(
            woke,
            "stored permit from wake_coordinator() must wake the next await immediately"
        );

        // Subsequent await with no new wakeup must time out (only one permit stored).
        let second = hub
            .wait_for_coordinator_wake_or_timeout(Duration::from_millis(20))
            .await;
        assert!(!second, "permit must be consumed by the first await");
    }

    #[tokio::test]
    async fn connected_device_cursors_uses_min_high_water_across_bound_sockets() {
        let hub = Arc::new(DeviceDispatchHub::new());
        let did = "did:plc:multisocketdeviceaaaaaaa";
        let dev = Uuid::new_v4();
        let pid = Uuid::new_v4();

        // Unbound socket must not appear in connected_device_cursors.
        let guard_fast = hub.acquire_ws_slot(did, dev).unwrap();
        assert!(hub.connected_device_cursors().is_empty());

        // Bind first socket at position 100.
        guard_fast.bind_stream(100, pid, "k1".to_owned());
        assert_eq!(
            hub.connected_device_cursors(),
            vec![(did.to_owned(), dev, 100)]
        );

        // Notifying device advances target_position to 120 even before scan_position moves.
        hub.notify_device_event(did, dev, 120, false);
        assert_eq!(
            hub.connected_device_cursors(),
            vec![(did.to_owned(), dev, 120)]
        );

        // A second, slower socket binds at position 60: device cursor drops to min(120, 60) = 60
        // so the slower socket does not miss events in (60, 120].
        let guard_slow = hub.acquire_ws_slot(did, dev).unwrap();
        // While unbound, it does not pull the cursor down to 0.
        assert_eq!(
            hub.connected_device_cursors(),
            vec![(did.to_owned(), dev, 120)]
        );
        guard_slow.bind_stream(60, pid, "k1".to_owned());
        assert_eq!(
            hub.connected_device_cursors(),
            vec![(did.to_owned(), dev, 60)]
        );

        // Once the slower socket is notified to 120 (or advances scan_position), cursor reaches 120.
        hub.notify_device_event(did, dev, 120, false);
        assert_eq!(
            hub.connected_device_cursors(),
            vec![(did.to_owned(), dev, 120)]
        );

        // Dropping all sockets leaves connected_device_cursors empty.
        drop(guard_fast);
        drop(guard_slow);
        assert!(hub.connected_device_cursors().is_empty());
    }

    #[tokio::test]
    async fn direct_and_channel_cursors_advance_independently() {
        let hub = Arc::new(DeviceDispatchHub::new());
        let did = "did:plc:splitcursordeviceaaaaaaa";
        let dev = Uuid::new_v4();
        let pid = Uuid::new_v4();
        let guard = hub.acquire_ws_slot(did, dev).unwrap();
        guard.bind_stream(50, pid, "k1".to_owned());

        // Direct event at 120 must NOT advance channel cursor past 50.
        hub.notify_device_events_split(did, dev, 120, 0, false);
        assert_eq!(
            hub.connected_device_cursors_split(),
            vec![(did.to_owned(), dev, 120, 50)]
        );
        guard.set_scan_positions(120, 50);
        assert_eq!(
            hub.connected_device_cursors_split(),
            vec![(did.to_owned(), dev, 120, 50)]
        );

        // Delayed channel event at 80 is still strictly > 50 and surfaces independently.
        hub.notify_device_events_split(did, dev, 0, 80, false);
        assert_eq!(
            hub.connected_device_cursors_split(),
            vec![(did.to_owned(), dev, 120, 80)]
        );
    }

    #[tokio::test]
    async fn checked_channel_positions_advance_without_moving_the_socket() {
        let hub = Arc::new(DeviceDispatchHub::new());
        let did = "did:plc:examinedchanneldeviceaaa";
        let dev = Uuid::new_v4();
        let pid = Uuid::new_v4();
        let guard = hub.acquire_ws_slot(did, dev).unwrap();
        guard.bind_stream(50, pid, "k1".to_owned());

        let scanned = hub.connected_device_cursors_split();
        hub.raise_channel_examined(&scanned, 900);
        assert_eq!(
            hub.connected_device_cursors_split(),
            vec![(did.to_owned(), dev, 50, 900)]
        );
        assert_eq!(guard.channel_scan_position.load(Ordering::Acquire), 50);

        // A second socket that starts below the scanned range still gets its own scan.
        let scanned = hub.connected_device_cursors_split();
        let late = hub.acquire_ws_slot(did, dev).unwrap();
        late.bind_stream(20, pid, "k1".to_owned());
        hub.raise_channel_examined(&scanned, 950);
        assert_eq!(
            hub.connected_device_cursors_split(),
            vec![(did.to_owned(), dev, 20, 20)]
        );
    }
}
