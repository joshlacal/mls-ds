use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use super::envelope::{
    verify_receipt, DELIVER_MESSAGE_NSID, DELIVER_WELCOME_NSID, SUBMIT_COMMIT_NSID,
};
use super::errors::{FederationError, PREDECESSOR_MISSING_ERROR, PREDECESSOR_MISSING_REASON};
use super::group_relay::{
    deliver_join_request_event_to_remote_home, DeliverJoinRequestEventRequest, GroupRelayError,
    DELIVER_JOIN_REQUEST_EVENT_NSID,
};
use super::outbound::{OutboundClient, OutboundError};
use super::peer_policy;
use super::receipt::result_bytes_for_receipt;
use super::resolver::{DsResolver, ValidatedRemoteDestination};
use crate::auth::AuthMiddleware;
use crate::blue_catbird::mls_ds::FederationReceiptV1;
use crate::chat_protocol::repository::delivery::QUEUED_COPY_OF_PRUNED_ENTRY_SQL;
use crate::identity::{canonical_did, dids_equivalent, service_did_base};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use uuid::Uuid;
/// Callback used by outbound queue and reconciliation workers to mint service-auth tokens.
pub type OutboundAuthSignFn = Arc<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>;

pub const OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_ENV: &str =
    "FEDERATION_OUTBOUND_QUEUE_PER_PEER_PENDING_CAP";
pub const OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_ENV: &str =
    "FEDERATION_OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP";
pub const OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_DEFAULT: i64 = 500;
pub const OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_DEFAULT: i64 = 100;
pub const OUTBOUND_QUEUE_PENDING_CAP_MAX: i64 = 100_000;

const OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP_ENV: &str =
    "FEDERATION_OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP";
const OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP_ENV: &str =
    "FEDERATION_OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP";
const OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP_DEFAULT: i64 = 50 * 1024 * 1024; // 50 MiB
const OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP_DEFAULT: i64 = 10 * 1024 * 1024; // 10 MiB
const OUTBOUND_QUEUE_PENDING_BYTES_CAP_MAX: i64 = 1024 * 1024 * 1024; // 1 GiB

pub fn parse_pending_cap(raw: Option<&str>, default: i64) -> i64 {
    raw.and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(1, OUTBOUND_QUEUE_PENDING_CAP_MAX)
}

pub fn pending_cap_from_env(var_name: &str, default: i64) -> i64 {
    parse_pending_cap(std::env::var(var_name).ok().as_deref(), default)
}

pub fn current_pending_caps_from_env() -> (i64, i64) {
    let per_peer = pending_cap_from_env(
        OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_ENV,
        OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_DEFAULT,
    );
    let per_convo = pending_cap_from_env(
        OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_ENV,
        OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_DEFAULT,
    );
    (per_peer, per_convo)
}

fn parse_pending_bytes_cap(raw: Option<&str>, default: i64) -> i64 {
    raw.and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(1, OUTBOUND_QUEUE_PENDING_BYTES_CAP_MAX)
}

fn pending_bytes_cap_from_env(var_name: &str, default: i64) -> i64 {
    parse_pending_bytes_cap(std::env::var(var_name).ok().as_deref(), default)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveCaps {
    pub peer_row_cap: i64,
    pub convo_row_cap: i64,
    pub peer_bytes_cap: i64,
    pub convo_bytes_cap: i64,
}

pub fn compute_adaptive_caps(
    base_peer_rows: i64,
    base_convo_rows: i64,
    base_peer_bytes: i64,
    base_convo_bytes: i64,
    policy: &peer_policy::PeerPolicy,
) -> AdaptiveCaps {
    let cap_ratio = policy
        .configured_max_requests_per_minute
        .zip(policy.max_requests_per_minute)
        .map(|(configured, effective)| {
            (effective as f64 / configured.max(1) as f64).clamp(0.05, 1.0)
        })
        .unwrap_or_else(|| match policy.risk_tier {
            peer_policy::RiskTier::Low => 1.0,
            peer_policy::RiskTier::Medium => 0.75,
            peer_policy::RiskTier::High => 0.5,
            peer_policy::RiskTier::Critical => 0.25,
        });

    let peer_row_cap = ((base_peer_rows as f64) * cap_ratio).floor().max(1.0) as i64;
    let convo_row_cap = ((base_convo_rows as f64) * cap_ratio).floor().max(1.0) as i64;
    let peer_bytes_cap = ((base_peer_bytes as f64) * cap_ratio).floor().max(1.0) as i64;
    let convo_bytes_cap = ((base_convo_bytes as f64) * cap_ratio).floor().max(1.0) as i64;

    AdaptiveCaps {
        peer_row_cap,
        convo_row_cap,
        peer_bytes_cap,
        convo_bytes_cap,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnqueueBinding<'a> {
    pub target_ds_did: &'a str,
    pub target_endpoint: &'a str,
    pub method: &'a str,
    pub payload: &'a [u8],
    pub convo_id: &'a str,
}

pub fn check_idempotent_replay(
    id: &str,
    existing: Option<&EnqueueBinding<'_>>,
    requested: &EnqueueBinding<'_>,
) -> Result<bool, FederationError> {
    match existing {
        Some(existing) => {
            if existing.target_ds_did == requested.target_ds_did
                && existing.target_endpoint == requested.target_endpoint
                && existing.method == requested.method
                && existing.payload == requested.payload
                && existing.convo_id == requested.convo_id
            {
                Ok(true)
            } else {
                Err(FederationError::InvalidRequest(format!(
                    "Outbound queue item '{id}' already exists with conflicting binding or payload"
                )))
            }
        }
        None => Ok(false),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn check_capacity_bounds(
    target_ds_did: &str,
    convo_id: &str,
    payload_len: usize,
    peer_pending_rows: i64,
    peer_pending_bytes: i64,
    convo_peer_pending_rows: i64,
    convo_peer_pending_bytes: i64,
    caps: &AdaptiveCaps,
    policy: &peer_policy::PeerPolicy,
) -> Result<(), FederationError> {
    let payload_bytes = payload_len as i64;

    if peer_pending_rows >= caps.peer_row_cap {
        crate::metrics::record_federation_queue_capacity_rejection(
            "peer",
            policy.risk_tier.as_str(),
        );
        crate::metrics::record_federation_rejection_reason("queue_capacity_exceeded");
        warn!(
            event = "federation_outbound_queue_enqueue_rejected",
            scope = "peer",
            target_ds = %crate::crypto::redact_for_log(target_ds_did),
            convo_id = %crate::crypto::redact_for_log(convo_id),
            risk_tier = %policy.risk_tier.as_str(),
            pending = peer_pending_rows,
            cap = caps.peer_row_cap,
            "Rejected outbound queue enqueue: per-peer pending cap exceeded"
        );
        if peer_policy::federation_alerts_enabled() {
            error!(
                event = "federation_alert_hook",
                alert_type = "queue_capacity_rejection",
                scope = "peer",
                target_ds = %crate::crypto::redact_for_log(target_ds_did),
                risk_tier = %policy.risk_tier.as_str(),
                pending = peer_pending_rows,
                cap = caps.peer_row_cap,
                "Federation alert hook emitted"
            );
        }
        return Err(FederationError::OutboundQueuePeerCapExceeded {
            target_ds_did: target_ds_did.to_string(),
            pending: peer_pending_rows,
            limit: caps.peer_row_cap,
        });
    }

    if peer_pending_bytes.saturating_add(payload_bytes) > caps.peer_bytes_cap {
        crate::metrics::record_federation_queue_capacity_rejection(
            "peer_bytes",
            policy.risk_tier.as_str(),
        );
        crate::metrics::record_federation_rejection_reason("queue_capacity_exceeded");
        warn!(
            event = "federation_outbound_queue_enqueue_rejected",
            scope = "peer_bytes",
            target_ds = %crate::crypto::redact_for_log(target_ds_did),
            convo_id = %crate::crypto::redact_for_log(convo_id),
            risk_tier = %policy.risk_tier.as_str(),
            pending_bytes = peer_pending_bytes,
            incoming_bytes = payload_bytes,
            cap = caps.peer_bytes_cap,
            "Rejected outbound queue enqueue: per-peer pending bytes cap exceeded"
        );
        if peer_policy::federation_alerts_enabled() {
            error!(
                event = "federation_alert_hook",
                alert_type = "queue_capacity_rejection",
                scope = "peer_bytes",
                target_ds = %crate::crypto::redact_for_log(target_ds_did),
                risk_tier = %policy.risk_tier.as_str(),
                pending = peer_pending_bytes,
                cap = caps.peer_bytes_cap,
                "Federation alert hook emitted"
            );
        }
        return Err(FederationError::OutboundQueuePeerCapExceeded {
            target_ds_did: target_ds_did.to_string(),
            pending: peer_pending_bytes.saturating_add(payload_bytes),
            limit: caps.peer_bytes_cap,
        });
    }

    if !convo_id.is_empty() {
        if convo_peer_pending_rows >= caps.convo_row_cap {
            crate::metrics::record_federation_queue_capacity_rejection(
                "conversation_peer",
                policy.risk_tier.as_str(),
            );
            crate::metrics::record_federation_rejection_reason("queue_capacity_exceeded");
            warn!(
                event = "federation_outbound_queue_enqueue_rejected",
                scope = "conversation_peer",
                target_ds = %crate::crypto::redact_for_log(target_ds_did),
                convo_id = %crate::crypto::redact_for_log(convo_id),
                risk_tier = %policy.risk_tier.as_str(),
                pending = convo_peer_pending_rows,
                cap = caps.convo_row_cap,
                "Rejected outbound queue enqueue: per-conversation per-peer pending cap exceeded"
            );
            if peer_policy::federation_alerts_enabled() {
                error!(
                    event = "federation_alert_hook",
                    alert_type = "queue_capacity_rejection",
                    scope = "conversation_peer",
                    target_ds = %crate::crypto::redact_for_log(target_ds_did),
                    convo_id = %crate::crypto::redact_for_log(convo_id),
                    risk_tier = %policy.risk_tier.as_str(),
                    pending = convo_peer_pending_rows,
                    cap = caps.convo_row_cap,
                    "Federation alert hook emitted"
                );
            }
            return Err(FederationError::OutboundQueueConvoPeerCapExceeded {
                target_ds_did: target_ds_did.to_string(),
                convo_id: convo_id.to_string(),
                pending: convo_peer_pending_rows,
                limit: caps.convo_row_cap,
            });
        }

        if convo_peer_pending_bytes.saturating_add(payload_bytes) > caps.convo_bytes_cap {
            crate::metrics::record_federation_queue_capacity_rejection(
                "conversation_peer_bytes",
                policy.risk_tier.as_str(),
            );
            crate::metrics::record_federation_rejection_reason("queue_capacity_exceeded");
            warn!(
                event = "federation_outbound_queue_enqueue_rejected",
                scope = "conversation_peer_bytes",
                target_ds = %crate::crypto::redact_for_log(target_ds_did),
                convo_id = %crate::crypto::redact_for_log(convo_id),
                risk_tier = %policy.risk_tier.as_str(),
                pending_bytes = convo_peer_pending_bytes,
                incoming_bytes = payload_bytes,
                cap = caps.convo_bytes_cap,
                "Rejected outbound queue enqueue: per-conversation per-peer pending bytes cap exceeded"
            );
            if peer_policy::federation_alerts_enabled() {
                error!(
                    event = "federation_alert_hook",
                    alert_type = "queue_capacity_rejection",
                    scope = "conversation_peer_bytes",
                    target_ds = %crate::crypto::redact_for_log(target_ds_did),
                    convo_id = %crate::crypto::redact_for_log(convo_id),
                    risk_tier = %policy.risk_tier.as_str(),
                    pending = convo_peer_pending_bytes,
                    cap = caps.convo_bytes_cap,
                    "Federation alert hook emitted"
                );
            }
            return Err(FederationError::OutboundQueueConvoPeerCapExceeded {
                target_ds_did: target_ds_did.to_string(),
                convo_id: convo_id.to_string(),
                pending: convo_peer_pending_bytes.saturating_add(payload_bytes),
                limit: caps.convo_bytes_cap,
            });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Queue item
// ---------------------------------------------------------------------------

/// A single row from the `outbound_queue` table.
#[derive(Debug, Clone)]
pub struct QueueItem {
    pub id: String,
    pub target_ds_did: String,
    /// Pinned target endpoint URL (e.g. `https://ds.example.com`).
    /// If empty (`""`), the endpoint is dynamically resolved and pinned from `target_ds_did` at attempt/send time via `DsResolver`.
    pub target_endpoint: String,
    pub method: String,
    pub payload: Vec<u8>,
    pub convo_id: String,
    pub retry_count: i32,
    pub max_retries: i32,
    pub payload_sha256: Option<Vec<u8>>,
    pub envelope_version: i32,
    pub claim_token: Option<Uuid>,
}
// ---------------------------------------------------------------------------
// Queue stats (monitoring)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct QueueStats {
    pub pending: i64,
    pub delivered: i64,
    pub failed: i64,
    pub total: i64,
}

// ---------------------------------------------------------------------------
// OutboundQueue
// ---------------------------------------------------------------------------

/// Manages the persistent outbound delivery retry queue backed by PostgreSQL.
pub struct OutboundQueue {
    pool: PgPool,
    auth_middleware: AuthMiddleware,
    resolver: Arc<DsResolver>,
    per_peer_pending_cap: i64,
    per_convo_peer_pending_cap: i64,
    per_peer_pending_bytes_cap: i64,
    per_convo_peer_pending_bytes_cap: i64,
    /// Sim drains reconcile on the production interval of DS-clock time.
    #[cfg(feature = "sim")]
    sim_reconciled_at: std::sync::Mutex<Option<DateTime<Utc>>>,
}

impl OutboundQueue {
    pub fn new(pool: PgPool, auth_middleware: AuthMiddleware, resolver: Arc<DsResolver>) -> Self {
        let per_peer_pending_cap = pending_cap_from_env(
            OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_ENV,
            OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_DEFAULT,
        );
        let per_convo_peer_pending_cap = pending_cap_from_env(
            OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_ENV,
            OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_DEFAULT,
        );
        let per_peer_pending_bytes_cap = pending_bytes_cap_from_env(
            OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP_ENV,
            OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP_DEFAULT,
        );
        let per_convo_peer_pending_bytes_cap = pending_bytes_cap_from_env(
            OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP_ENV,
            OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP_DEFAULT,
        );
        info!(
            per_peer_pending_cap,
            per_convo_peer_pending_cap,
            per_peer_pending_bytes_cap,
            per_convo_peer_pending_bytes_cap,
            "Outbound queue resource fencing configured"
        );
        Self {
            pool,
            auth_middleware,
            resolver,
            per_peer_pending_cap,
            per_convo_peer_pending_cap,
            per_peer_pending_bytes_cap,
            per_convo_peer_pending_bytes_cap,
            #[cfg(feature = "sim")]
            sim_reconciled_at: std::sync::Mutex::new(None),
        }
    }

    pub fn resolver(&self) -> &Arc<DsResolver> {
        &self.resolver
    }

    /// Claim a sim reconciliation pass: the first call, then once per `interval`
    /// of DS-clock time, matching the production worker's first-tick cadence.
    #[cfg(feature = "sim")]
    pub(crate) fn claim_sim_reconciliation(
        &self,
        now: DateTime<Utc>,
        interval: chrono::Duration,
    ) -> bool {
        let mut last = self
            .sim_reconciled_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if matches!(*last, Some(at) if now - at < interval) {
            return false;
        }
        *last = Some(now);
        true
    }

    // -- Enqueue ----------------------------------------------------------------

    /// Enqueue a failed delivery for later retry.
    ///
    /// Pass an empty string `""` for `target_endpoint` to dynamically resolve and pin the endpoint
    /// from `target_ds_did` at attempt time via `DsResolver`.
    pub async fn enqueue(
        &self,
        target_ds_did: &str,
        target_endpoint: &str,
        method: &str,
        payload: &[u8],
        convo_id: &str,
        error_msg: &str,
    ) -> Result<String, FederationError> {
        let canonical_target_ds_did = canonical_did(target_ds_did).to_string();
        let policy =
            peer_policy::enforce_outbound_peer_policy(&self.pool, &canonical_target_ds_did).await?;
        self.enforce_pending_caps(&canonical_target_ds_did, convo_id, payload.len(), &policy)
            .await?;

        let id = crate::sim_hooks::mint_outbound_queue_ulid(&[
            canonical_target_ds_did.as_bytes(),
            method.as_bytes(),
            convo_id.as_bytes(),
            payload,
        ])
        .to_string();
        let initial_delay_secs: f64 = 5.0;

        sqlx::query(
            "INSERT INTO outbound_queue \
               (id, target_ds_did, target_endpoint, method, payload, convo_id, last_error, next_retry_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $9 + make_interval(secs => $8))",
        )
        .bind(&id)
        .bind(&canonical_target_ds_did)
        .bind(target_endpoint)
        .bind(method)
        .bind(payload)
        .bind(convo_id)
        .bind(error_msg)
        .bind(initial_delay_secs)
        .bind(crate::sim_hooks::current_utc())
        .execute(&self.pool)
        .await
        .map_err(FederationError::Database)?;

        debug!(
            queue_id = %id,
            target_ds_did = %canonical_target_ds_did,
            method,
            convo_id,
            "Enqueued for retry"
        );
        Ok(id)
    }

    async fn enforce_pending_caps(
        &self,
        target_ds_did: &str,
        convo_id: &str,
        payload_len: usize,
        policy: &peer_policy::PeerPolicy,
    ) -> Result<(), FederationError> {
        let caps = compute_adaptive_caps(
            self.per_peer_pending_cap,
            self.per_convo_peer_pending_cap,
            self.per_peer_pending_bytes_cap,
            self.per_convo_peer_pending_bytes_cap,
            policy,
        );
        let (peer_pending_rows, peer_pending_bytes, convo_peer_pending_rows, convo_peer_pending_bytes): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*)::BIGINT AS peer_pending_rows, \
                    COALESCE(SUM(octet_length(payload)), 0)::BIGINT AS peer_pending_bytes, \
                    COUNT(*) FILTER (WHERE convo_id = $2)::BIGINT AS convo_peer_pending_rows, \
                    COALESCE(SUM(octet_length(payload)) FILTER (WHERE convo_id = $2), 0)::BIGINT AS convo_peer_pending_bytes \
             FROM outbound_queue \
             WHERE status = 'pending' AND target_ds_did = $1",
        )
        .bind(target_ds_did)
        .bind(convo_id)
        .fetch_one(&self.pool)
        .await
        .map_err(FederationError::Database)?;

        check_capacity_bounds(
            target_ds_did,
            convo_id,
            payload_len,
            peer_pending_rows,
            peer_pending_bytes,
            convo_peer_pending_rows,
            convo_peer_pending_bytes,
            &caps,
            policy,
        )
    }

    // -- Background worker ------------------------------------------------------

    /// Run the background retry worker. Call from server startup; it returns
    /// when `shutdown` is cancelled.
    pub async fn run_worker(
        &self,
        outbound: Arc<OutboundClient>,
        auth_sign: OutboundAuthSignFn,
        shutdown: CancellationToken,
    ) {
        let tick_ms: u64 = std::env::var("OUTBOUND_QUEUE_TICK_INTERVAL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000);
        self.run_worker_with_intervals(
            outbound,
            auth_sign,
            Duration::from_millis(tick_ms),
            Duration::from_secs(300),
            crate::workers::DEAD_ROWS_MAX_AGE,
            168,
            shutdown,
        )
        .await;
    }

    /// Run the background retry worker with configurable intervals and retention limits.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_worker_with_intervals(
        &self,
        outbound: Arc<OutboundClient>,
        auth_sign: OutboundAuthSignFn,
        poll_interval: Duration,
        cleanup_interval: Duration,
        dead_rows_max_age: Duration,
        old_rows_max_age_hours: i64,
        shutdown: CancellationToken,
    ) {
        let mut interval = tokio::time::interval(poll_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut cleanup_timer = tokio::time::interval(cleanup_interval);
        cleanup_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        info!("Outbound queue worker started");

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    match self.process_pending_batch(&outbound, auth_sign.as_ref()).await {
                        Ok(0) => {}
                        Ok(n) => debug!(processed = n, "Processed outbound queue items"),
                        Err(e) => error!(error = %e, "Outbound queue worker error"),
                    }
                }
                _ = cleanup_timer.tick() => {
                    let old_rows_max_age =
                        Duration::from_secs(old_rows_max_age_hours.max(1) as u64 * 3600);
                    let retention = dead_rows_max_age.max(old_rows_max_age);
                    match self.maintain_terminal_partitions(retention).await {
                        Ok(n) if n > 0 => info!(
                            partitions_dropped = n,
                            "Dropped expired outbound queue history partitions"
                        ),
                        Ok(_) => {}
                        Err(e) => error!(
                            error = %e,
                            "Outbound queue partition maintenance failed"
                        ),
                    }
                }
                _ = shutdown.cancelled() => {
                    info!("Outbound queue worker shutting down");
                    break;
                }
            }
        }
    }

    // -- Batch processing -------------------------------------------------------

    pub async fn claim_due_batch(&self, limit: i64) -> Result<Vec<QueueItem>, sqlx::Error> {
        claim_due_heads(&self.pool, limit, None).await
    }

    pub async fn reclaim_stuck_in_flight(&self) -> Result<u64, sqlx::Error> {
        let result = sqlx::query(
            "UPDATE outbound_queue \
             SET status = 'pending', claim_token = NULL, claim_expires_at = NULL \
             WHERE status = 'in_flight' \
               AND (claim_expires_at <= $1 OR (claim_expires_at IS NULL AND created_at < $1 - make_interval(secs => 120)))",
        )
        .bind(crate::sim_hooks::current_utc())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn process_pending_batch(
        &self,
        outbound: &OutboundClient,
        auth_sign: &(dyn Fn(&str, &str) -> Result<String, String> + Send + Sync),
    ) -> Result<usize, sqlx::Error> {
        // A closed federation gate pauses dispatch before any claim or send:
        // due rows keep their status, retry count and due time.
        if peer_policy::ensure_federation_open().is_err() {
            return Ok(0);
        }
        let _ = self.reclaim_stuck_in_flight().await;
        use futures::StreamExt;
        let items = self.claim_due_batch(10).await?;
        let count = items.len();
        let concurrency = super::queue_concurrency();
        futures::stream::iter(items)
            .for_each_concurrent(Some(concurrency), |item| async move {
                self.process_item(&item, outbound, auth_sign).await;
            })
            .await;
        Ok(count)
    }

    // -- Single item processing -------------------------------------------------

    /// Settle a failed attempt. One that decided nothing (a peer, transport or
    /// resolver that could not answer now, or this DS's own storage) is
    /// retried with backoff however often it recurs: an ordered successor
    /// would otherwise overtake a lost item, and a lost relay is never resent.
    /// A permanent refusal ends the item now.
    async fn handle_failure(&self, item: &QueueItem, error_msg: &str, is_transient: bool) {
        if is_transient {
            let delay = backoff_delay(item.retry_count);
            warn!(
                queue_id = %item.id,
                retry = item.retry_count + 1,
                next_retry_secs = delay.as_secs(),
                error = %error_msg,
                "Transient failure, scheduling next attempt"
            );
            let _ = self
                .schedule_retry(
                    &item.id,
                    item.claim_token,
                    item.retry_count + 1,
                    error_msg,
                    delay,
                )
                .await;
        } else {
            warn!(
                queue_id = %item.id,
                error = %error_msg,
                "Permanent failure, marking dead immediately (no resend)"
            );
            let _ = self.mark_dead(&item.id, item.claim_token, error_msg).await;
        }
    }

    /// Recheck `item`'s outbound peer policy immediately before a send. A
    /// denial cancels delivery; this DS's own peer table failing decided
    /// nothing, so the item is retried.
    async fn peer_policy_allows(&self, item: &QueueItem) -> bool {
        match peer_policy::enforce_outbound_peer_policy(&self.pool, &item.target_ds_did).await {
            Ok(_) => true,
            Err(FederationError::Database(error)) => {
                self.handle_failure(item, &format!("Peer policy lookup failed: {error}"), true)
                    .await;
                false
            }
            Err(error) => {
                warn!(
                    queue_id = %item.id,
                    target_ds = %item.target_ds_did,
                    %error,
                    "Peer policy denied outbound delivery for queued item; cancelling delivery"
                );
                let _ = self
                    .mark_failed(
                        &item.id,
                        item.claim_token,
                        &format!("Peer policy denied: {error}"),
                    )
                    .await;
                false
            }
        }
    }

    /// Why a legacy delivery ACK does not prove `item` delivered, and whether
    /// that is transient. Only a receiver key lookup that could not answer now
    /// is retried; a mismatched binding, a missing key or an invalid signature
    /// is a permanent answer.
    async fn legacy_ack_failure(
        &self,
        item: &QueueItem,
        ack: &super::ack::DeliveryAck,
        expected_sequencer_term: Option<u64>,
    ) -> Option<(String, bool)> {
        if !dids_equivalent(&ack.receiver_ds_did, &item.target_ds_did)
            || ack.convo_id != item.convo_id
            || expected_sequencer_term.is_some_and(|term| ack.sequencer_term != term)
        {
            return Some((
                format!(
                    "Delivery ACK field mismatch: receiverDsDid {}, convoId {}, sequencerTerm {}",
                    ack.receiver_ds_did, ack.convo_id, ack.sequencer_term
                ),
                false,
            ));
        }
        let did_doc = match self.auth_middleware.resolve_did(&ack.receiver_ds_did).await {
            Ok(doc) => doc,
            Err(error) => {
                return Some((
                    format!("DID resolution failed for {}: {error}", ack.receiver_ds_did),
                    error.is_retryable(),
                ))
            }
        };
        match crate::auth::extract_p256_key(&did_doc) {
            Some(key) if ack.verify(&key) => None,
            Some(_) => Some(("Delivery ACK signature invalid".to_string(), false)),
            None => Some((
                format!("No P-256 verification key for {}", ack.receiver_ds_did),
                false,
            )),
        }
    }

    /// A closed federation gate is not a delivery attempt: the claimed item
    /// goes back to pending with its retry count unchanged.
    async fn defer_for_closed_gate(&self, item: &QueueItem, reason: &str) {
        let delay = backoff_delay(item.retry_count);
        warn!(
            queue_id = %item.id,
            next_retry_secs = delay.as_secs(),
            reason,
            "Federation gate closed; deferring without consuming an attempt"
        );
        let _ = self
            .schedule_retry(&item.id, item.claim_token, item.retry_count, reason, delay)
            .await;
    }

    pub async fn process_item(
        &self,
        item: &QueueItem,
        outbound: &OutboundClient,
        auth_sign: &(dyn Fn(&str, &str) -> Result<String, String> + Send + Sync),
    ) {
        if let Err(e) = peer_policy::ensure_federation_open() {
            self.defer_for_closed_gate(item, &e.to_string()).await;
            return;
        }
        // Join request replies recheck their peer policy in their shared
        // immediate/retry transport, including previously admitted pending peers.
        if item.method == DELIVER_JOIN_REQUEST_EVENT_NSID {
            self.process_join_request_event(item).await;
            return;
        }

        // 1. Recheck peer policy immediately before send; denial stops/cancels delivery
        if !self.peer_policy_allows(item).await {
            return;
        }

        // 2. Revalidate and resolve pinned destination on every retry
        let destination = match self.resolve_target_destination(item).await {
            Ok(dest) => dest,
            Err(e) if e.is_retryable() => {
                self.handle_failure(item, &e.to_string(), true).await;
                return;
            }
            Err(e) => {
                error!(
                    queue_id = %item.id,
                    target_ds = %item.target_ds_did,
                    error = %e,
                    "Non-retryable destination resolution failure"
                );
                let _ = self
                    .mark_failed(&item.id, item.claim_token, &e.to_string())
                    .await;
                return;
            }
        };

        let token = match auth_sign(&item.target_ds_did, &item.method) {
            Ok(t) => t,
            Err(e) => {
                error!(queue_id = %item.id, error = %e, "Failed to sign outbound request");
                let _ = self
                    .mark_failed(
                        &item.id,
                        item.claim_token,
                        &format!("Auth signing failed: {e}"),
                    )
                    .await;
                return;
            }
        };

        let body: serde_json::Value = match serde_json::from_slice(&item.payload) {
            Ok(v) => v,
            Err(e) => {
                error!(queue_id = %item.id, error = %e, "Invalid payload in queue");
                let _ = self
                    .mark_failed(&item.id, item.claim_token, &format!("Invalid payload: {e}"))
                    .await;
                return;
            }
        };
        let expected_sequencer_term = extract_expected_sequencer_term(&item.method, &body);

        // 3. Recheck peer policy immediately before call_procedure_pinned after resolution and token prep
        if !self.peer_policy_allows(item).await {
            return;
        }

        match outbound
            .call_procedure_pinned(&destination, &item.method, &token, &body)
            .await
        {
            Ok(resp) => {
                let is_clean_endpoint = matches!(
                    item.method.as_str(),
                    DELIVER_MESSAGE_NSID | DELIVER_WELCOME_NSID | SUBMIT_COMMIT_NSID
                );

                if is_clean_endpoint {
                    // A clean endpoint's success carries its signed receipt; an
                    // answer without one (or with one that does not parse) is
                    // malformed, and resending it gets the same answer.
                    let Some(receipt) = resp.clean_receipt() else {
                        warn!(
                            queue_id = %item.id,
                            target_ds = %item.target_ds_did,
                            method = %item.method,
                            "Clean federation response missing FederationReceiptV1"
                        );
                        self.handle_failure(
                            item,
                            "Clean federation response missing FederationReceiptV1",
                            false,
                        )
                        .await;
                        return;
                    };

                    // Resolve receiver DS DID document
                    let did_doc = match self
                        .auth_middleware
                        .resolve_did(receipt.receiver_ds_did.as_str())
                        .await
                    {
                        Ok(doc) => doc,
                        Err(e) => {
                            let is_transient = e.is_retryable();
                            warn!(queue_id = %item.id, error = %e, "Failed to resolve receiver DID");
                            self.handle_failure(
                                item,
                                &format!(
                                    "DID resolution failed for {}: {e}",
                                    receipt.receiver_ds_did.as_str()
                                ),
                                is_transient,
                            )
                            .await;
                            return;
                        }
                    };

                    let verifying_key = match crate::auth::select_verification_method(
                        &did_doc,
                        Some("#atproto"),
                    )
                    .and_then(crate::auth::extract_p256_key_from_vm)
                    {
                        Ok(key) => key,
                        Err(error) => {
                            let error_msg = format!(
                                "Invalid service-auth verification method for {}: {error}",
                                receipt.receiver_ds_did.as_str()
                            );
                            warn!(queue_id = %item.id, error = %error_msg, "Invalid service-auth key in DID doc");
                            self.handle_failure(item, &error_msg, false).await;
                            return;
                        }
                    };

                    // Verify cryptographic signature of receipt
                    match verify_receipt(&receipt, &verifying_key) {
                        Ok(true) => {}
                        Ok(false) => {
                            let error_msg =
                                "Receipt signature verification FAILED — invalid signature"
                                    .to_string();
                            warn!(queue_id = %item.id, remote_ds = %receipt.receiver_ds_did.as_str(), "Receipt signature verification FAILED");
                            self.handle_failure(item, &error_msg, false).await;
                            return;
                        }
                        Err(e) => {
                            let error_msg = format!("Receipt verification error: {e}");
                            warn!(queue_id = %item.id, error = %error_msg, "Receipt verification error");
                            self.handle_failure(item, &error_msg, false).await;
                            return;
                        }
                    }

                    // Receipt signature is cryptographically valid.
                    // Validate receipt fields against outbound item.
                    // Any field mismatch on a signed receipt is permanent hostile -> dead immediately, no resend.
                    if receipt.endpoint.as_str() != item.method {
                        let error_msg = format!(
                            "Receipt endpoint mismatch: expected {}, got {}",
                            item.method,
                            receipt.endpoint.as_str()
                        );
                        warn!(queue_id = %item.id, error = %error_msg, "Delivery ACK field mismatch — possible forgery");
                        self.handle_failure(item, &error_msg, false).await;
                        return;
                    }

                    if receipt.delivery_id.as_str() != item.id {
                        let error_msg = format!(
                            "Receipt deliveryId mismatch: expected {}, got {}",
                            item.id,
                            receipt.delivery_id.as_str()
                        );
                        warn!(queue_id = %item.id, error = %error_msg, "Delivery ACK field mismatch — possible forgery");
                        self.handle_failure(item, &error_msg, false).await;
                        return;
                    }

                    if receipt.conversation_id.as_str() != item.convo_id {
                        let error_msg = format!(
                            "Receipt conversationId mismatch: expected {}, got {}",
                            item.convo_id,
                            receipt.conversation_id.as_str()
                        );
                        warn!(queue_id = %item.id, error = %error_msg, "Delivery ACK field mismatch — possible forgery");
                        self.handle_failure(item, &error_msg, false).await;
                        return;
                    }

                    if !dids_equivalent(receipt.receiver_ds_did.as_str(), &item.target_ds_did) {
                        let error_msg = format!(
                            "Receipt receiverDsDid mismatch: expected {}, got {}",
                            item.target_ds_did,
                            receipt.receiver_ds_did.as_str()
                        );
                        warn!(queue_id = %item.id, error = %error_msg, "Delivery ACK field mismatch — possible forgery");
                        self.handle_failure(item, &error_msg, false).await;
                        return;
                    }

                    if let Some(expected_term) = expected_sequencer_term {
                        if receipt.sequencer_term as u64 != expected_term {
                            let error_msg = format!(
                                "Receipt sequencerTerm mismatch: expected {}, got {}",
                                expected_term, receipt.sequencer_term
                            );
                            warn!(queue_id = %item.id, error = %error_msg, "Delivery ACK field mismatch — possible forgery");
                            self.handle_failure(item, &error_msg, false).await;
                            return;
                        }
                    }

                    // Recompute endpoint envelope digest from item.payload and compare against receipt.envelope_sha256
                    let expected_envelope_digest = match recompute_envelope_digest_from_payload(
                        &item.method,
                        &item.payload,
                    ) {
                        Ok(digest) => digest,
                        Err(e) => {
                            let error_msg =
                                format!("Failed to recompute envelope digest from payload: {e}");
                            warn!(queue_id = %item.id, error = %error_msg, "Payload in queue could not be parsed for envelope digest");
                            self.handle_failure(item, &error_msg, false).await;
                            return;
                        }
                    };

                    if receipt.envelope_sha256.0.as_slice() != &expected_envelope_digest[..] {
                        let error_msg = format!(
                            "Receipt envelope_sha256 mismatch: expected {}, got {}",
                            hex::encode(expected_envelope_digest),
                            hex::encode(receipt.envelope_sha256.0.as_slice()),
                        );
                        warn!(queue_id = %item.id, error = %error_msg, "Receipt envelope digest mismatch — possible forgery");
                        self.handle_failure(item, &error_msg, false).await;
                        return;
                    }
                    let result_bytes = match result_bytes_for_receipt(
                        &item.method,
                        &resp.response_bytes,
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            let error_msg =
                                format!("Failed to reconstruct result bytes for receipt: {e}");
                            warn!(queue_id = %item.id, error = %error_msg, "Response could not be parsed for result verification");
                            self.handle_failure(item, &error_msg, false).await;
                            return;
                        }
                    };
                    let result_sha256: [u8; 32] = sha2::Sha256::digest(&result_bytes).into();
                    if receipt.result_sha256.0.as_slice() != &result_sha256[..] {
                        let error_msg = format!(
                            "Receipt result_sha256 mismatch: expected {}, got {}",
                            hex::encode(result_sha256),
                            hex::encode(receipt.result_sha256.0.as_slice()),
                        );
                        warn!(queue_id = %item.id, error = %error_msg, "Receipt result digest mismatch — possible forgery / permanent hostile response");
                        self.handle_failure(item, &error_msg, false).await;
                        return;
                    }

                    debug!(queue_id = %item.id, "Receipt signature, fields, envelope digest, and result digest verified successfully");
                    match self
                        .persist_receipt_and_mark_delivered(item, &receipt, &resp.response_bytes)
                        .await
                    {
                        Ok(true) => {
                            debug!(queue_id = %item.id, "Receipt persisted and queue item marked delivered atomically");
                        }
                        Ok(false) => {
                            warn!(queue_id = %item.id, "Queue item claim lost before marking delivered; skipping");
                        }
                        Err(e) => {
                            error!(queue_id = %item.id, error = %e, "Failed to persist verified receipt or mark delivered in DB");
                            self.handle_failure(
                                item,
                                &format!("Receipt DB persistence failure: {e}"),
                                true,
                            )
                            .await;
                        }
                    }
                } else if resp.accepted {
                    // A legacy delivery ACK, when present, must bind to this
                    // item and verify before the item counts as delivered.
                    if let Some(ack) = &resp.ack {
                        if let Some((error_msg, is_transient)) = self
                            .legacy_ack_failure(item, ack, expected_sequencer_term)
                            .await
                        {
                            warn!(queue_id = %item.id, error = %error_msg, "Delivery ACK rejected");
                            self.handle_failure(item, &error_msg, is_transient).await;
                            return;
                        }
                    }
                    let _ = self.mark_delivered(&item.id, item.claim_token).await;
                } else if is_predecessor_gap(resp.error.as_deref(), resp.reason_code.as_deref()) {
                    let reason = resp
                        .reason_code
                        .as_deref()
                        .or(resp.message.as_deref())
                        .unwrap_or(PREDECESSOR_MISSING_REASON);
                    let delay = backoff_delay(item.retry_count);
                    warn!(
                        queue_id = %item.id,
                        retry = item.retry_count,
                        next_retry_secs = delay.as_secs(),
                        reason = %reason,
                        "Predecessor missing for queued item; scheduling retry without exhausting"
                    );
                    let _ = self
                        .schedule_retry(&item.id, item.claim_token, item.retry_count, reason, delay)
                        .await;
                } else {
                    let rejection_category = classify_remote_rejection_category(
                        resp.reason_code.as_deref(),
                        resp.error.as_deref(),
                        resp.message.as_deref(),
                    );
                    crate::metrics::record_federation_rejection_reason(rejection_category);
                    let reason = resp
                        .reason_code
                        .or(resp.message)
                        .unwrap_or_else(|| "rejected".to_string());
                    warn!(
                        queue_id = %item.id,
                        reason = %reason,
                        rejection_category,
                        "Remote DS rejected delivery"
                    );
                    let _ = self.mark_failed(&item.id, item.claim_token, &reason).await;
                }
            }
            Err(e) if is_outbound_predecessor_gap(&e) => {
                let delay = backoff_delay(item.retry_count);
                warn!(
                    queue_id = %item.id,
                    retry = item.retry_count,
                    next_retry_secs = delay.as_secs(),
                    error = %e,
                    "Predecessor missing on remote DS; scheduling retry without exhausting"
                );
                let _ = self
                    .schedule_retry(
                        &item.id,
                        item.claim_token,
                        item.retry_count,
                        &format!("{PREDECESSOR_MISSING_ERROR}: {e}"),
                        delay,
                    )
                    .await;
            }
            Err(OutboundError::RemoteError {
                status: 404,
                error_name,
                ..
            }) if is_signed_relay(&item.method) || is_c33_close(&item.method, &body) => {
                // A home's ACK or account-deletion relay targets the
                // conversation's sequencer, its authority: that sequencer
                // declaring ConversationNotFound at its DID-resolved endpoint
                // is authenticated absence. A prune notice, C33 control entry
                // or C33 close targets a home, whose declared absence counts
                // only when this DS's own records show it never exchanged an
                // entry of the conversation with that home. Any other 404 is
                // retried.
                let declared_absent = error_name.as_deref() == Some("ConversationNotFound");
                let absence_authenticated = if matches!(
                    item.method.as_str(),
                    RELAY_ENTRY_ACK_NSID | RELAY_ACCOUNT_DELETION_NSID
                ) {
                    declared_absent
                        && item.target_endpoint.is_empty()
                        && self.target_sequences_conversation(item).await
                } else {
                    declared_absent && !self.exchanged_entries_with_target(item).await
                };
                if absence_authenticated {
                    warn!(
                        queue_id = %item.id,
                        target_ds = %item.target_ds_did,
                        "Target authenticated its absence; signed relay is moot"
                    );
                    let _ = self
                        .mark_failed(
                            &item.id,
                            item.claim_token,
                            "ConversationNotFound: authenticated absence",
                        )
                        .await;
                } else {
                    let error = format!(
                        "HTTP 404 ({}) from a target that may hold the conversation",
                        error_name.as_deref().unwrap_or("undeclared")
                    );
                    self.handle_failure(item, &error, true).await;
                }
            }
            Err(OutboundError::FederationDisabled { reason }) => {
                self.defer_for_closed_gate(item, &reason).await;
            }
            Err(e) if e.is_retryable() => {
                self.handle_failure(item, &e.to_string(), true).await;
            }
            Err(e) => {
                self.handle_failure(item, &e.to_string(), false).await;
            }
        }
    }
    /// Resolve and pin target remote destination for a queue item.
    ///
    /// If `target_endpoint` is empty (`""`), resolves and pins dynamically from `target_ds_did` via `DsResolver`.
    /// If `target_endpoint` is present, attempts `resolve_ds_destination` first, falling back to resolving from the endpoint.
    async fn resolve_target_destination(
        &self,
        item: &QueueItem,
    ) -> Result<ValidatedRemoteDestination, OutboundError> {
        let canonical_target_ds_did = canonical_did(&item.target_ds_did).to_string();

        if is_c33_method(&item.method) {
            // Encrypted first contact targets the recipient's declared home
            // authority exactly; never the cached/default actor mapping.
            let endpoint_info = match self
                .resolver
                .resolve_authority_ds_endpoint(&canonical_target_ds_did)
                .await
            {
                Ok(ep) => ep,
                Err(primary) => match self
                    .resolver
                    .resolve_authoritative_ds(&canonical_target_ds_did)
                    .await
                {
                    Ok(ep) => ep,
                    Err(fallback) => {
                        return Err(Self::outbound_error_from_federation_error(
                            &undecided_lookup(primary, fallback),
                            &item.target_ds_did,
                        ))
                    }
                },
            };
            if canonical_did(&endpoint_info.did) != canonical_target_ds_did {
                return Err(OutboundError::AuthorityResolutionFailed {
                    endpoint: endpoint_info.endpoint,
                    reason: format!(
                        "Resolved authority DID mismatch: expected {canonical_target_ds_did}, got {}",
                        endpoint_info.did
                    ),
                    retryable: false,
                });
            }
            return self
                .resolver
                .resolve_endpoint_destination(&endpoint_info.endpoint)
                .await
                .map_err(|error| {
                    Self::outbound_error_from_federation_error(&error, &item.target_ds_did)
                });
        }

        let mut last_error = None;
        if !canonical_target_ds_did.is_empty() {
            match self
                .resolver
                .resolve_ds_destination(&canonical_target_ds_did)
                .await
            {
                Ok(dest) => return Ok(dest),
                Err(e) => {
                    debug!(
                        queue_id = %item.id,
                        target_ds = %item.target_ds_did,
                        error = %e,
                        "resolve_ds_destination failed, attempting stored endpoint"
                    );
                    last_error = Some(e);
                }
            }
        }

        if !item.target_endpoint.is_empty() {
            match self
                .resolver
                .resolve_endpoint_destination(&item.target_endpoint)
                .await
            {
                Ok(dest) => return Ok(dest),
                Err(e) => {
                    debug!(
                        queue_id = %item.id,
                        target_endpoint = %item.target_endpoint,
                        error = %e,
                        "resolve_endpoint_destination failed"
                    );
                    last_error = Some(match last_error {
                        Some(first) => undecided_lookup(first, e),
                        None => e,
                    });
                }
            }
        }

        let err = last_error.unwrap_or_else(|| FederationError::ResolutionFailed {
            did: canonical_target_ds_did.clone(),
            kind: crate::federation::ResolutionFailureKind::Permanent(
                "Could not resolve target DS DID to pinned destination".to_string(),
            ),
        });

        Err(Self::outbound_error_from_federation_error(
            &err,
            &item.target_ds_did,
        ))
    }

    async fn process_join_request_event(&self, item: &QueueItem) {
        use crate::chat_protocol::error::ChatProtocolErrorCode;

        let Ok(request) = serde_json::from_slice::<DeliverJoinRequestEventRequest>(&item.payload)
        else {
            self.handle_failure(item, "Invalid queued join request event", false)
                .await;
            return;
        };
        let self_did = service_did_base();
        if !dids_equivalent(&request.sequencer_did, &self_did)
            || request.conversation_id.to_string() != item.convo_id
        {
            self.handle_failure(item, "Queued join request event binding mismatch", false)
                .await;
            return;
        }
        match deliver_join_request_event_to_remote_home(
            &self.pool,
            Some(self.resolver.as_ref()),
            &self_did,
            &item.target_ds_did,
            &request,
        )
        .await
        {
            Ok(()) => {
                let _ = self.mark_delivered(&item.id, item.claim_token).await;
            }
            Err(error) => {
                let retry = matches!(
                    &error,
                    GroupRelayError::Unavailable(_)
                        | GroupRelayError::RateLimited { .. }
                        | GroupRelayError::Internal(_)
                        | GroupRelayError::Rejected(ChatProtocolErrorCode::JoinRequestNotFound)
                );
                self.handle_failure(item, &format!("{error:?}"), retry)
                    .await;
            }
        }
    }

    /// Map a resolution failure onto the outbound error the queue classifies.
    pub(crate) fn outbound_error_from_federation_error(
        err: &FederationError,
        target_ds: &str,
    ) -> OutboundError {
        match err {
            FederationError::DsUnreachable { endpoint, reason } => {
                OutboundError::ConnectionFailed {
                    endpoint: endpoint.clone(),
                    reason: reason.clone(),
                }
            }
            FederationError::RemoteError { status, body } => OutboundError::RemoteError {
                status: *status,
                body: body.clone(),
                endpoint: target_ds.to_string(),
                method: "resolve".to_string(),
                reason_code: None,
                error_name: None,
            },
            FederationError::Http(e) => {
                if e.is_timeout() {
                    OutboundError::Timeout {
                        endpoint: target_ds.to_string(),
                        method: "resolve".to_string(),
                    }
                } else if e.is_connect() {
                    OutboundError::ConnectionFailed {
                        endpoint: target_ds.to_string(),
                        reason: e.to_string(),
                    }
                } else if let Some(status) = e.status() {
                    OutboundError::RemoteError {
                        status: status.as_u16(),
                        body: e.to_string(),
                        endpoint: target_ds.to_string(),
                        method: "resolve".to_string(),
                        reason_code: None,
                        error_name: None,
                    }
                } else {
                    OutboundError::RequestFailed {
                        endpoint: target_ds.to_string(),
                        reason: e.to_string(),
                    }
                }
            }
            FederationError::ResolutionFailed { did, kind } => OutboundError::ResolutionFailed {
                did: did.clone(),
                kind: kind.clone(),
            },
            other => {
                if other.is_retryable() {
                    OutboundError::RequestFailed {
                        endpoint: target_ds.to_string(),
                        reason: other.to_string(),
                    }
                } else {
                    OutboundError::InvalidResponse {
                        reason: format!("Non-retryable resolution error for {target_ds}: {other}"),
                    }
                }
            }
        }
    }

    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    pub(crate) async fn resolve_target_endpoint(
        &self,
        item: &QueueItem,
    ) -> Result<String, OutboundError> {
        let dest = self.resolve_target_destination(item).await?;
        Ok(dest.url.as_str().trim_end_matches('/').to_string())
    }
    // -- Status mutations -------------------------------------------------------

    pub async fn mark_delivered(
        &self,
        id: &str,
        claim_token: Option<Uuid>,
    ) -> Result<bool, sqlx::Error> {
        mark_item_delivered(&self.pool, id, claim_token).await
    }

    /// Whether this DS's durable records show it exchanged an entry of `item`'s
    /// conversation with its target: a participant homed there, or a mirror or
    /// C33 inbox that target sequences. Unreadable records count as an exchange.
    async fn exchanged_entries_with_target(&self, item: &QueueItem) -> bool {
        let Ok(conversation_id) = Uuid::parse_str(&item.convo_id) else {
            return true;
        };
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.participants \
                            WHERE conversation_id = $1 AND split_part(ds_did, '#', 1) = $2) \
                 OR EXISTS(SELECT 1 FROM chat.conversations \
                            WHERE conversation_id = $1 AND split_part(sequencer_ds, '#', 1) = $2) \
                 OR EXISTS(SELECT 1 FROM chat.direct_request_transport_inbox \
                            WHERE conversation_id = $1 \
                              AND split_part(coordinator_did, '#', 1) = $2)",
        )
        .bind(conversation_id)
        .bind(canonical_did(&item.target_ds_did))
        .fetch_one(&self.pool)
        .await
        .unwrap_or(true)
    }

    /// Whether this DS's durable records name `item`'s target as the sequencer
    /// of its conversation: a remote mirror's sequencer or a C33 inbox's
    /// coordinator. Unreadable records name no sequencer.
    async fn target_sequences_conversation(&self, item: &QueueItem) -> bool {
        let Ok(conversation_id) = Uuid::parse_str(&item.convo_id) else {
            return false;
        };
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM chat.conversations \
                            WHERE conversation_id = $1 AND is_remote \
                              AND split_part(sequencer_ds, '#', 1) = $2) \
                 OR EXISTS(SELECT 1 FROM chat.direct_request_transport_inbox \
                            WHERE conversation_id = $1 \
                              AND split_part(coordinator_did, '#', 1) = $2)",
        )
        .bind(conversation_id)
        .bind(canonical_did(&item.target_ds_did))
        .fetch_one(&self.pool)
        .await
        .unwrap_or(false)
    }
    pub async fn persist_receipt_and_mark_delivered(
        &self,
        item: &QueueItem,
        receipt: &FederationReceiptV1,
        response_bytes: &[u8],
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;

        store_federation_receipt_conn(&mut tx, receipt, response_bytes).await?;

        if !settle_item(&mut *tx, &item.id, item.claim_token, "delivered", None).await? {
            return Ok(false);
        }

        tx.commit().await?;
        Ok(true)
    }

    pub async fn mark_failed(
        &self,
        id: &str,
        claim_token: Option<Uuid>,
        error_msg: &str,
    ) -> Result<bool, sqlx::Error> {
        settle_item(&self.pool, id, claim_token, "failed", Some(error_msg)).await
    }

    pub async fn mark_dead(
        &self,
        id: &str,
        claim_token: Option<Uuid>,
        error_msg: &str,
    ) -> Result<bool, sqlx::Error> {
        mark_item_dead(&self.pool, id, claim_token, error_msg).await
    }

    pub async fn schedule_retry(
        &self,
        id: &str,
        claim_token: Option<Uuid>,
        new_count: i32,
        error_msg: &str,
        delay: Duration,
    ) -> Result<bool, sqlx::Error> {
        schedule_item_retry(&self.pool, id, claim_token, new_count, error_msg, delay).await
    }
    // -- Maintenance ------------------------------------------------------------

    /// Maintain monthly terminal-history partitions and return the number of
    /// whole expired partitions dropped. Active rows remain in DEFAULT.
    async fn maintain_terminal_partitions(&self, max_age: Duration) -> Result<u64, sqlx::Error> {
        let dropped: i64 = sqlx::query_scalar(
            "SELECT public.maintain_transport_partitions( \
                 'public.outbound_queue'::regclass, \
                 make_interval(secs => $1), $2)",
        )
        .bind(max_age.as_secs() as f64)
        .bind(crate::sim_hooks::current_utc())
        .fetch_one(&self.pool)
        .await?;
        Ok(dropped as u64)
    }

    /// Compatibility entry point for callers configured in hours.
    pub async fn cleanup_old(&self, max_age_hours: i64) -> Result<u64, sqlx::Error> {
        self.maintain_terminal_partitions(Duration::from_secs(max_age_hours.max(1) as u64 * 3600))
            .await
    }

    /// Compatibility entry point for callers configured with a duration.
    pub async fn cleanup_dead(&self, max_age: Duration) -> Result<u64, sqlx::Error> {
        self.maintain_terminal_partitions(max_age).await
    }

    /// Queue statistics for monitoring / health endpoints.
    pub async fn stats(&self) -> Result<QueueStats, sqlx::Error> {
        let row: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT \
                COUNT(*) FILTER (WHERE status = 'pending'), \
                COUNT(*) FILTER (WHERE status = 'delivered'), \
                COUNT(*) FILTER (WHERE status = 'failed'), \
                COUNT(*) \
             FROM outbound_queue",
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(QueueStats {
            pending: row.0,
            delivered: row.1,
            failed: row.2,
            total: row.3,
        })
    }
}

const DELIVER_GROUP_ENTRY_NSID: &str = "blue.catbird.mlsDS.deliverGroupEntry";
const RELAY_ENTRY_ACK_NSID: &str = "blue.catbird.mlsDS.relayEntryAck";
const RELAY_ACCOUNT_DELETION_NSID: &str = "blue.catbird.mlsDS.relayAccountDeletion";
const DELIVER_TRANSPORT_CONTROL_ENTRY_NSID: &str =
    "blue.catbird.mlsDS.deliverTransportControlEntry";

/// Signed home relays, prune notices and C33 control entries: a 404 drops them
/// only on authenticated absence.
fn is_signed_relay(method: &str) -> bool {
    matches!(
        method,
        RELAY_ENTRY_ACK_NSID
            | RELAY_ACCOUNT_DELETION_NSID
            | DELIVER_TRANSPORT_CONTROL_ENTRY_NSID
            | "blue.catbird.mlsDS.notifyEntriesPruned"
    )
}

/// A C33 pair's close for the peer's transport-only home. Only a close reaches
/// a direct pair's home through `deliverGroupEntry`.
fn is_c33_close(method: &str, body: &serde_json::Value) -> bool {
    method == DELIVER_GROUP_ENTRY_NSID
        && body
            .pointer("/entry/signedRequest/body/conversationKind")
            .and_then(serde_json::Value::as_str)
            == Some("direct")
}

/// One `(conversation, target DS)` stream whose head may be claimed when it
/// carries `method`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StreamHead<'a> {
    pub(crate) convo_id: &'a str,
    pub(crate) target_ds_did: &'a str,
    pub(crate) method: &'a str,
}

/// [`claim_due_heads`]'s candidate select: `$1` limit, `$2` now, `$3`/`$4` an
/// optional stream (conversation, target DS), `$5` its method. `heads` is the
/// statement's snapshot, but the row lock rechecks only `q`'s own predicates
/// against a row a rival claim committed since: `q` itself must still be
/// pending and due, or a head already in flight is claimed and sent again.
/// A pending Welcome handoff fences its whole stream. Once handed off, the
/// Welcome heads controls copied from its source entry.
/// Join request notices have their own idempotent delivery lane so an offline
/// requester cannot block sequencing of the conversation's MLS entries.
pub(crate) const CLAIM_DUE_HEADS_SQL: &str = "WITH heads AS ( \
         SELECT DISTINCT ON (CASE WHEN convo_id = '' OR method = 'blue.catbird.mlsDS.deliverJoinRequestEvent' THEN id ELSE convo_id END, target_ds_did) \
             id, status, next_retry_at, method \
         FROM outbound_queue \
         WHERE status IN ('pending', 'in_flight') \
           AND ($3::text IS NULL OR (convo_id = $3 AND target_ds_did = $4)) \
           AND NOT EXISTS ( \
               SELECT 1 FROM federation_outbox bootstrap \
                WHERE bootstrap.conversation_id = outbound_queue.convo_id \
                  AND bootstrap.target_service_did = outbound_queue.target_ds_did \
                  AND bootstrap.method = 'blue.catbird.mlsDS.deliverWelcome' \
                  AND bootstrap.status IN ('pending', 'in_flight') \
           ) \
         ORDER BY (CASE WHEN convo_id = '' OR method = 'blue.catbird.mlsDS.deliverJoinRequestEvent' THEN id ELSE convo_id END), target_ds_did, \
             CASE \
                 WHEN method = 'blue.catbird.mlsDS.deliverDirectRequest' THEN 1 \
                 WHEN method = 'blue.catbird.mlsDS.deliverAcceptanceEntry' THEN 2 \
                 WHEN method IN ('blue.catbird.mlsDS.deliverMessageEntry', \
                                 'blue.catbird.mlsDS.deliverMessage', \
                                 'blue.catbird.mlsDS.deliverWelcome') THEN \
                     COALESCE( \
                         (substring(encode(payload, 'escape') from '\"seq\"[[:space:]]*:[[:space:]]*([0-9]+)'))::bigint, \
                         (substring(id from '-([0-9]+)$'))::bigint, \
                         9223372036854775807 \
                     ) \
                 WHEN method = 'blue.catbird.mlsDS.deliverGroupEntry' THEN \
                     COALESCE( \
                         (substring(id from '^group-entry-[0-9a-f-]{36}-([0-9]+)-'))::bigint, \
                         9223372036854775807 \
                     ) \
                 WHEN method = 'blue.catbird.mlsDS.deliverTransportControlEntry' THEN \
                     COALESCE( \
                         (substring(id from '-([0-9]+)$'))::bigint, \
                         9223372036854775807 \
                     ) \
                 ELSE NULL \
             END ASC NULLS LAST, \
             CASE WHEN method = 'blue.catbird.mlsDS.deliverWelcome' THEN 0 ELSE 1 END ASC, \
             created_at ASC, id ASC \
     ) \
     SELECT q.id FROM outbound_queue q \
     WHERE q.status = 'pending' AND q.next_retry_at <= $2 \
       AND q.id IN (SELECT id FROM heads WHERE status = 'pending' AND next_retry_at <= $2 \
                      AND ($5::text IS NULL OR method = $5)) \
     ORDER BY q.next_retry_at ASC, q.id ASC \
     LIMIT $1 \
     FOR UPDATE SKIP LOCKED";

/// Claim due heads of every stream, or only `stream`'s head.
///
/// Head-of-line ordering from the encrypted-requests line: at most one live item
/// per (conversation, target DS) is eligible, and an in-flight head blocks its
/// successors so claim fencing cannot reorder delivery. A pending outbox
/// Welcome fences the stream through its atomic handoff; then sequenced items
/// order by `seq`, with that Welcome before a same-seq control.
pub(crate) async fn claim_due_heads(
    pool: &PgPool,
    limit: i64,
    stream: Option<StreamHead<'_>>,
) -> Result<Vec<QueueItem>, sqlx::Error> {
    let now = crate::sim_hooks::current_utc();
    let mut tx = pool.begin().await?;
    let candidates: Vec<(String,)> = sqlx::query_as(CLAIM_DUE_HEADS_SQL)
        .bind(limit)
        .bind(now)
        .bind(stream.map(|s| s.convo_id))
        .bind(stream.map(|s| s.target_ds_did))
        .bind(stream.map(|s| s.method))
        .fetch_all(&mut *tx)
        .await?;

    if candidates.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }

    let ids: Vec<String> = candidates.into_iter().map(|(id,)| id).collect();
    let claim_token =
        crate::sim_hooks::mint_entry_uuid_v4(b"outbound_queue.claim", &[ids[0].as_bytes()]);
    let lease_secs = 120.0;

    type RowTuple1682 = (
        String,
        String,
        String,
        String,
        Vec<u8>,
        String,
        i32,
        i32,
        Option<Vec<u8>>,
        i32,
        Option<Uuid>,
    );
    let rows: Vec<RowTuple1682> = sqlx::query_as(
        // Neither `RETURNING` nor `ANY` keeps the candidates' order: carry it.
        "WITH claimed AS ( \
             UPDATE outbound_queue q \
                SET status = 'in_flight', \
                    claim_token = $2, \
                    claim_expires_at = $4 + make_interval(secs => $3) \
               FROM unnest($1::text[]) WITH ORDINALITY AS c(id, ord) \
              WHERE q.id = c.id \
             RETURNING c.ord, q.id, q.target_ds_did, q.target_endpoint, q.method, q.payload, \
                       q.convo_id, q.retry_count, q.max_retries, q.payload_sha256, \
                       q.envelope_version, q.claim_token \
         ) \
         SELECT id, target_ds_did, target_endpoint, method, payload, convo_id, \
                retry_count, max_retries, payload_sha256, envelope_version, claim_token \
         FROM claimed ORDER BY ord",
    )
    .bind(&ids)
    .bind(claim_token)
    .bind(lease_secs)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                target_ds_did,
                target_endpoint,
                method,
                payload,
                convo_id,
                retry_count,
                max_retries,
                payload_sha256,
                envelope_version,
                claim_token,
            )| QueueItem {
                id,
                target_ds_did,
                target_endpoint,
                method,
                payload,
                convo_id,
                retry_count,
                max_retries,
                payload_sha256,
                envelope_version,
                claim_token,
            },
        )
        .collect())
}

/// Complete a claimed item. A delivered group entry leaves no row behind: its
/// ciphertext stays only where ACK, expiry and close pruning reach it.
pub(crate) async fn mark_item_delivered(
    pool: &PgPool,
    id: &str,
    claim_token: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    settle_item(pool, id, claim_token, "delivered", None).await
}

/// End a claimed item that met a permanent refusal; nothing resends it.
pub(crate) async fn mark_item_dead(
    pool: &PgPool,
    id: &str,
    claim_token: Option<Uuid>,
    error_msg: &str,
) -> Result<bool, sqlx::Error> {
    settle_item(pool, id, claim_token, "dead", Some(error_msg)).await
}

/// Settle claimed row `id` as `status` (`delivered`, `failed` or `dead`),
/// recording `last_error` when given; returns whether its claim matched. A
/// delivered group entry leaves no row behind, and nor does any copy of an
/// entry whose payload is already pruned: nothing sends it again, and its prune
/// kept it whole only because it was still to be sent (O7,
/// [`QUEUED_COPY_OF_PRUNED_ENTRY_SQL`]).
async fn settle_item<'e, E>(
    executor: E,
    id: &str,
    claim_token: Option<Uuid>,
    status: &str,
    last_error: Option<&str>,
) -> Result<bool, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let dropped =
        format!("(($3 = 'delivered' AND q.method = $5) OR {QUEUED_COPY_OF_PRUNED_ENTRY_SQL})");
    let completed: i64 = sqlx::query_scalar(&format!(
        "WITH gone AS ( \
             DELETE FROM outbound_queue q \
              WHERE q.id = $1 AND ($2::uuid IS NULL OR q.claim_token = $2) AND {dropped} \
             RETURNING 1 \
         ), kept AS ( \
             UPDATE outbound_queue q \
                SET status = $3, last_error = COALESCE($4, q.last_error), \
                    claim_token = NULL, claim_expires_at = NULL \
              WHERE q.id = $1 AND ($2::uuid IS NULL OR q.claim_token = $2) AND NOT {dropped} \
             RETURNING 1 \
         ) \
         SELECT (SELECT count(*) FROM gone) + (SELECT count(*) FROM kept)"
    ))
    .bind(id)
    .bind(claim_token)
    .bind(status)
    .bind(last_error)
    .bind(DELIVER_GROUP_ENTRY_NSID)
    .fetch_one(executor)
    .await?;
    Ok(completed > 0)
}

pub(crate) async fn schedule_item_retry(
    pool: &PgPool,
    id: &str,
    claim_token: Option<Uuid>,
    new_count: i32,
    error_msg: &str,
    delay: Duration,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE outbound_queue \
         SET status = 'pending', retry_count = $2, last_error = $3, \
             next_retry_at = $6 + make_interval(secs => $4), \
             claim_token = NULL, claim_expires_at = NULL \
         WHERE id = $1 AND ($5::uuid IS NULL OR claim_token = $5)",
    )
    .bind(id)
    .bind(new_count)
    .bind(error_msg)
    .bind(delay.as_secs() as f64)
    .bind(claim_token)
    .bind(crate::sim_hooks::current_utc())
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Shared by direct admission and the durable outbox worker. Both count
/// pending rows in the same outbound queue.
pub(crate) fn outbound_peer_lock_key(canonical_did: &str) -> String {
    format!("federation-outbound-peer:{canonical_did}")
}

/// Enqueue a C33 delivery item within an existing PostgreSQL transaction.
///
/// Enforces:
/// 1. Outbound peer policy (rejecting non-allowlisted, blocked, or pending peers).
/// 2. Peer-scoped advisory transaction lock (`pg_advisory_xact_lock`) ensuring
///    serialized, race-free capacity accounting and insertion per target peer.
/// 3. Deterministic-id idempotency: if an entry with `id` already exists:
///    - If the stored payload exactly matches `payload`, returns `Ok(())` (idempotent replay at cap).
///    - If the stored payload differs, returns `Err(FederationError::InvalidRequest(...))`
///      to preserve exact payload integrity.
/// 4. Atomic row and byte capacity limits:
///    - Per-peer pending rows and pending bytes limits.
///    - Per-conversation pending rows and pending bytes limits (when `convo_id` is non-empty).
///      Both scaled adaptively by the peer's policy risk tier and rate limits.
/// 5. Shared-transaction admission: runs inside caller's `tx`, guaranteeing that a full
///    queue rolls back the caller's transaction and never strands already committed work.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_c33_in_tx(
    _pool: &PgPool,
    tx: &mut sqlx::Transaction<'_, Postgres>,
    id: &str,
    target_ds_did: &str,
    target_endpoint: &str,
    method: &str,
    payload: &[u8],
    convo_id: &str,
    error_msg: &str,
) -> Result<(), FederationError> {
    let canonical_target_ds_did = canonical_did(target_ds_did).to_string();
    let policy = peer_policy::enforce_outbound_peer_policy_tx(tx, &canonical_target_ds_did).await?;
    // Peer-scoped advisory transaction lock to serialize queue operations for this peer
    let lock_key = outbound_peer_lock_key(&canonical_target_ds_did);
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(&lock_key)
        .execute(&mut **tx)
        .await
        .map_err(FederationError::Database)?;

    // Check if ID already exists (under peer advisory lock)
    let existing: Option<(String, String, String, Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT target_ds_did, target_endpoint, method, payload, convo_id, status FROM outbound_queue WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(FederationError::Database)?;

    let requested_binding = EnqueueBinding {
        target_ds_did: &canonical_target_ds_did,
        target_endpoint,
        method,
        payload,
        convo_id,
    };

    let existing_binding = existing
        .as_ref()
        .map(|(ds, ep, m, p, c, _)| EnqueueBinding {
            target_ds_did: ds.as_str(),
            target_endpoint: ep.as_str(),
            method: m.as_str(),
            payload: p.as_slice(),
            convo_id: c.as_str(),
        });

    let is_replay = check_idempotent_replay(id, existing_binding.as_ref(), &requested_binding)?;

    if is_replay {
        debug!(
            queue_id = %id,
            target_ds_did = %canonical_target_ds_did,
            "Idempotent C33 replay of exact binding and payload accepted"
        );
        return Ok(());
    }

    // New item: enforce capacity bounds
    let base_peer_rows = pending_cap_from_env(
        OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_ENV,
        OUTBOUND_QUEUE_PER_PEER_PENDING_CAP_DEFAULT,
    );
    let base_convo_rows = pending_cap_from_env(
        OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_ENV,
        OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_CAP_DEFAULT,
    );
    let base_peer_bytes = pending_bytes_cap_from_env(
        OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP_ENV,
        OUTBOUND_QUEUE_PER_PEER_PENDING_BYTES_CAP_DEFAULT,
    );
    let base_convo_bytes = pending_bytes_cap_from_env(
        OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP_ENV,
        OUTBOUND_QUEUE_PER_CONVO_PEER_PENDING_BYTES_CAP_DEFAULT,
    );

    let caps = compute_adaptive_caps(
        base_peer_rows,
        base_convo_rows,
        base_peer_bytes,
        base_convo_bytes,
        &policy,
    );

    let (peer_pending_rows, peer_pending_bytes, convo_peer_pending_rows, convo_peer_pending_bytes): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT AS peer_pending_rows, \
                COALESCE(SUM(octet_length(payload)), 0)::BIGINT AS peer_pending_bytes, \
                COUNT(*) FILTER (WHERE convo_id = $2)::BIGINT AS convo_peer_pending_rows, \
                COALESCE(SUM(octet_length(payload)) FILTER (WHERE convo_id = $2), 0)::BIGINT AS convo_peer_pending_bytes \
         FROM outbound_queue \
         WHERE status = 'pending' AND target_ds_did = $1",
    )
    .bind(&canonical_target_ds_did)
    .bind(convo_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(FederationError::Database)?;

    check_capacity_bounds(
        &canonical_target_ds_did,
        convo_id,
        payload.len(),
        peer_pending_rows,
        peer_pending_bytes,
        convo_peer_pending_rows,
        convo_peer_pending_bytes,
        &caps,
        &policy,
    )?;

    sqlx::query(
        "INSERT INTO outbound_queue \
           (id, target_ds_did, target_endpoint, method, payload, convo_id, last_error, next_retry_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8 + INTERVAL '5 seconds', $8)",
    )
    .bind(id)
    .bind(&canonical_target_ds_did)
    .bind(target_endpoint)
    .bind(method)
    .bind(payload)
    .bind(convo_id)
    .bind(error_msg)
    .bind(crate::sim_hooks::current_utc())
    .execute(&mut **tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(db_err) if db_err.code().as_deref() == Some("23505") => {
            FederationError::InvalidRequest(format!(
                "Outbound queue item '{id}' already exists with conflicting binding"
            ))
        }
        other => FederationError::Database(other),
    })?;

    debug!(
        queue_id = %id,
        target_ds_did = %canonical_target_ds_did,
        method,
        convo_id,
        "C33 delivery enqueued in transaction"
    );

    Ok(())
}

/// Mark an outbound queue item as delivered by ID using a connection pool.
pub async fn mark_delivered_by_id(pool: &PgPool, id: &str) -> Result<(), FederationError> {
    settle_item(pool, id, None, "delivered", None)
        .await
        .map_err(FederationError::Database)?;
    Ok(())
}

fn extract_expected_sequencer_term(method: &str, body: &serde_json::Value) -> Option<u64> {
    match method {
        DELIVER_MESSAGE_NSID | DELIVER_WELCOME_NSID | SUBMIT_COMMIT_NSID => body
            .get("header")
            .and_then(|h| h.get("sequencerTerm"))
            .and_then(serde_json::Value::as_u64)
            .or_else(|| {
                body.get("sequencerTerm")
                    .and_then(serde_json::Value::as_u64)
            }),
        _ => None,
    }
}

pub fn recompute_envelope_digest_from_payload(
    method: &str,
    payload_bytes: &[u8],
) -> Result<[u8; 32], FederationError> {
    use super::envelope::{
        compute_commit_envelope_digest, compute_message_envelope_digest,
        compute_welcome_envelope_digest, validate_entry_locator, validate_envelope_header,
    };
    use crate::blue_catbird::mls_ds::{
        deliver_message::Input as DeliverMessage, deliver_welcome::Input as DeliverWelcome,
        submit_commit::Input as SubmitCommit,
    };

    match method {
        DELIVER_MESSAGE_NSID => {
            let msg: DeliverMessage =
                serde_json::from_slice(payload_bytes).map_err(FederationError::Json)?;
            let header = validate_envelope_header(&msg.header)?;
            let locator = validate_entry_locator(&msg.entry_locator)?;
            compute_message_envelope_digest(
                &header,
                msg.recipient_did.as_str(),
                &locator,
                msg.entry_bytes.0.as_slice(),
                msg.signed_request_bytes.0.as_slice(),
            )
        }
        DELIVER_WELCOME_NSID => {
            let msg: DeliverWelcome =
                serde_json::from_slice(payload_bytes).map_err(FederationError::Json)?;
            let header = validate_envelope_header(&msg.header)?;
            let locator = validate_entry_locator(&msg.entry_locator)?;
            let recipient_device_id =
                Uuid::from_str(msg.recipient_device_id.as_str()).map_err(|_| {
                    FederationError::InvalidEnvelope {
                        reason: "invalid recipientDeviceId".to_string(),
                    }
                })?;
            let welcome_id = Uuid::from_str(msg.welcome_id.as_str()).map_err(|_| {
                FederationError::InvalidEnvelope {
                    reason: "invalid welcomeId".to_string(),
                }
            })?;
            let recovery_request_id =
                Uuid::from_str(msg.recovery_request_id.as_str()).map_err(|_| {
                    FederationError::InvalidEnvelope {
                        reason: "invalid recoveryRequestId".to_string(),
                    }
                })?;
            if msg.key_package_ref.0.len() != 32
                || msg.welcome_sha256.0.len() != 32
                || msg.public_snapshot_sha256.0.len() != 32
                || msg.tree_summary_sha256.0.len() != 32
            {
                return Err(FederationError::InvalidEnvelope {
                    reason: "invalid crypto byte array length in deliverWelcome payload"
                        .to_string(),
                });
            }
            let mut key_package_ref = [0u8; 32];
            key_package_ref.copy_from_slice(&msg.key_package_ref.0);
            let mut welcome_sha256 = [0u8; 32];
            welcome_sha256.copy_from_slice(&msg.welcome_sha256.0);
            let mut public_snapshot_sha256 = [0u8; 32];
            public_snapshot_sha256.copy_from_slice(&msg.public_snapshot_sha256.0);
            let mut tree_summary_sha256 = [0u8; 32];
            tree_summary_sha256.copy_from_slice(&msg.tree_summary_sha256.0);

            compute_welcome_envelope_digest(
                &header,
                msg.recipient_did.as_str(),
                recipient_device_id,
                welcome_id,
                recovery_request_id,
                &key_package_ref,
                msg.welcome_bytes.0.as_slice(),
                &welcome_sha256,
                msg.entry_bytes.0.as_slice(),
                msg.signed_request_bytes.0.as_slice(),
                &locator,
                &msg.coordinates,
                &public_snapshot_sha256,
                &tree_summary_sha256,
            )
        }
        SUBMIT_COMMIT_NSID => {
            let msg: SubmitCommit =
                serde_json::from_slice(payload_bytes).map_err(FederationError::Json)?;
            let header = validate_envelope_header(&msg.header)?;
            compute_commit_envelope_digest(&header, msg.signed_request_bytes.0.as_slice())
        }
        _ => Err(FederationError::InvalidEnvelope {
            reason: format!("unsupported clean federation method: {method}"),
        }),
    }
}

pub async fn store_federation_receipt_conn(
    conn: &mut sqlx::PgConnection,
    receipt: &FederationReceiptV1,
    response_bytes: &[u8],
) -> Result<(), sqlx::Error> {
    let delivery_id = match Uuid::from_str(receipt.delivery_id.as_str()) {
        Ok(u) => u,
        Err(e) => {
            return Err(sqlx::Error::Protocol(format!(
                "invalid delivery_id in receipt: {e}"
            )))
        }
    };
    let conversation_id = match Uuid::from_str(receipt.conversation_id.as_str()) {
        Ok(u) => u,
        Err(e) => {
            return Err(sqlx::Error::Protocol(format!(
                "invalid conversation_id in receipt: {e}"
            )))
        }
    };
    let source_entry_id = match Uuid::from_str(receipt.source_locator.entry_id.as_str()) {
        Ok(u) => u,
        Err(e) => {
            return Err(sqlx::Error::Protocol(format!(
                "invalid source_entry_id in receipt: {e}"
            )))
        }
    };
    let completed_at = match DateTime::parse_from_rfc3339(receipt.completed_at.as_str()) {
        Ok(dt) => dt.with_timezone(&Utc),
        Err(e) => {
            return Err(sqlx::Error::Protocol(format!(
                "invalid completed_at in receipt: {e}"
            )))
        }
    };
    let response_sha256: [u8; 32] = Sha256::digest(response_bytes).into();

    type RowTuple2164 = (
        String,
        Uuid,
        String,
        String,
        String,
        i64,
        Vec<u8>,
        Vec<u8>,
        Uuid,
        i64,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    );
    let existing: Option<RowTuple2164> = sqlx::query_as(
        "SELECT endpoint_nsid, conversation_id, sender_ds_did, receiver_ds_did, \
                sequencer_did, sequencer_term, envelope_sha256, result_sha256, \
                source_entry_id, source_entry_seq, source_entry_fingerprint, \
                response_bytes, response_sha256, receipt_signature \
           FROM chat.federation_delivery_receipts \
          WHERE delivery_id = $1",
    )
    .bind(delivery_id)
    .fetch_optional(&mut *conn)
    .await?;

    if let Some((
        stored_endpoint,
        stored_convo,
        stored_sender,
        stored_receiver,
        stored_sequencer,
        stored_term,
        stored_envelope_sha256,
        stored_result_sha256,
        stored_source_entry_id,
        stored_source_entry_seq,
        stored_source_entry_fingerprint,
        stored_response_bytes,
        stored_response_sha256,
        stored_signature,
    )) = existing
    {
        if stored_endpoint != receipt.endpoint.as_str()
            || stored_convo != conversation_id
            || stored_sender != receipt.sender_ds_did.as_str()
            || stored_receiver != receipt.receiver_ds_did.as_str()
            || stored_sequencer != receipt.sequencer_did.as_str()
            || stored_term != receipt.sequencer_term
            || stored_envelope_sha256 != receipt.envelope_sha256.0.as_slice()
            || stored_result_sha256 != receipt.result_sha256.0.as_slice()
            || stored_source_entry_id != source_entry_id
            || stored_source_entry_seq != receipt.source_locator.seq
            || stored_source_entry_fingerprint
                != receipt.source_locator.outer_entry_fingerprint.0.as_slice()
            || stored_response_bytes != response_bytes
            || stored_response_sha256 != response_sha256[..]
            || stored_signature != receipt.signature.0.as_slice()
        {
            return Err(sqlx::Error::Protocol(format!(
                "Receipt conflict for delivery_id {delivery_id}: existing receipt bytes or metadata differ"
            )));
        }
        return Ok(());
    }

    let insert_res = sqlx::query(
        "INSERT INTO chat.federation_delivery_receipts ( \
            delivery_id, endpoint_nsid, conversation_id, sender_ds_did, receiver_ds_did, \
            sequencer_did, sequencer_term, envelope_sha256, result_sha256, \
            source_entry_id, source_entry_seq, source_entry_fingerprint, \
            response_bytes, response_sha256, receipt_signature, completed_at \
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(delivery_id)
    .bind(receipt.endpoint.as_str())
    .bind(conversation_id)
    .bind(receipt.sender_ds_did.as_str())
    .bind(receipt.receiver_ds_did.as_str())
    .bind(receipt.sequencer_did.as_str())
    .bind(receipt.sequencer_term)
    .bind(receipt.envelope_sha256.0.as_slice())
    .bind(receipt.result_sha256.0.as_slice())
    .bind(source_entry_id)
    .bind(receipt.source_locator.seq)
    .bind(receipt.source_locator.outer_entry_fingerprint.0.as_slice())
    .bind(response_bytes)
    .bind(&response_sha256[..])
    .bind(receipt.signature.0.as_slice())
    .bind(completed_at)
    .execute(&mut *conn)
    .await;

    match insert_res {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
            type RowTuple2261 = (
                String,
                Uuid,
                String,
                String,
                String,
                i64,
                Vec<u8>,
                Vec<u8>,
                Uuid,
                i64,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
            );
            let row: Option<RowTuple2261> = sqlx::query_as(
                "SELECT endpoint_nsid, conversation_id, sender_ds_did, receiver_ds_did, \
                        sequencer_did, sequencer_term, envelope_sha256, result_sha256, \
                        source_entry_id, source_entry_seq, source_entry_fingerprint, \
                        response_bytes, response_sha256, receipt_signature \
                   FROM chat.federation_delivery_receipts \
                  WHERE delivery_id = $1",
            )
            .bind(delivery_id)
            .fetch_optional(&mut *conn)
            .await?;

            if let Some((
                stored_endpoint,
                stored_convo,
                stored_sender,
                stored_receiver,
                stored_sequencer,
                stored_term,
                stored_envelope_sha256,
                stored_result_sha256,
                stored_source_entry_id,
                stored_source_entry_seq,
                stored_source_entry_fingerprint,
                stored_response_bytes,
                stored_response_sha256,
                stored_signature,
            )) = row
            {
                if stored_endpoint != receipt.endpoint.as_str()
                    || stored_convo != conversation_id
                    || stored_sender != receipt.sender_ds_did.as_str()
                    || stored_receiver != receipt.receiver_ds_did.as_str()
                    || stored_sequencer != receipt.sequencer_did.as_str()
                    || stored_term != receipt.sequencer_term
                    || stored_envelope_sha256 != receipt.envelope_sha256.0.as_slice()
                    || stored_result_sha256 != receipt.result_sha256.0.as_slice()
                    || stored_source_entry_id != source_entry_id
                    || stored_source_entry_seq != receipt.source_locator.seq
                    || stored_source_entry_fingerprint
                        != receipt.source_locator.outer_entry_fingerprint.0.as_slice()
                    || stored_response_bytes != response_bytes
                    || stored_response_sha256 != response_sha256[..]
                    || stored_signature != receipt.signature.0.as_slice()
                {
                    return Err(sqlx::Error::Protocol(format!(
                        "Receipt conflict on concurrent insert for delivery_id {delivery_id}"
                    )));
                }
                Ok(())
            } else {
                Err(sqlx::Error::Database(db_err))
            }
        }
        Err(e) => Err(e),
    }
}
pub async fn store_federation_receipt(
    pool: &PgPool,
    receipt: &FederationReceiptV1,
    response_bytes: &[u8],
) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    store_federation_receipt_conn(&mut conn, receipt, response_bytes).await
}

fn classify_remote_rejection_category(
    reason_code: Option<&str>,
    error: Option<&str>,
    message: Option<&str>,
) -> &'static str {
    if let Some(code) = reason_code {
        return match code {
            "rate_limited" => "rate_limited",
            "auth_failed" => "auth_failed",
            "not_sequencer" | "term_stale" | "conflict" => "conflict",
            "queue_capacity_exceeded" => "queue_capacity_exceeded",
            "invalid_payload" => "invalid_payload",
            _ => "remote_rejected",
        };
    }

    let context = error.or(message).unwrap_or_default().to_ascii_lowercase();
    if context.contains("rate") && context.contains("limit") {
        "rate_limited"
    } else if context.contains("auth") || context.contains("token") {
        "auth_failed"
    } else if context.contains("queue") || context.contains("capacity") {
        "queue_capacity_exceeded"
    } else if context.contains("conflict") || context.contains("stale") {
        "conflict"
    } else if context.contains("invalid") || context.contains("payload") {
        "invalid_payload"
    } else {
        "remote_rejected"
    }
}

// ---------------------------------------------------------------------------
// Backoff
// ---------------------------------------------------------------------------

/// Exponential backoff: 5 s → 10 s → 20 s → 40 s → 80 s (capped at 5 min).
fn is_c33_method(method: &str) -> bool {
    matches!(
        method,
        "blue.catbird.mlsDS.deliverDirectRequest"
            | "blue.catbird.mlsDS.deliverAcceptanceEntry"
            | "blue.catbird.mlsDS.deliverMessageEntry"
            | DELIVER_TRANSPORT_CONTROL_ENTRY_NSID
    )
}

/// A receiver still missing an earlier entry of the stream answers a typed
/// gap: error `PredecessorMissing` (a lexicon-less ordered S2S delivery) or
/// reasonCode `predecessor_missing` (`deliverMessage`'s `SequenceConflict`).
/// It is retried in order without consuming an attempt; no message text is
/// read.
pub(crate) fn is_predecessor_gap(error_name: Option<&str>, reason_code: Option<&str>) -> bool {
    error_name == Some(PREDECESSOR_MISSING_ERROR) || reason_code == Some(PREDECESSOR_MISSING_REASON)
}

/// [`is_predecessor_gap`] of a peer's non-success answer.
pub(crate) fn is_outbound_predecessor_gap(error: &OutboundError) -> bool {
    matches!(
        error,
        OutboundError::RemoteError { error_name, reason_code, .. }
            if is_predecessor_gap(error_name.as_deref(), reason_code.as_deref())
    )
}

/// Two lookups of one destination both failed. One that could not answer now
/// decided nothing, so the destination stays undecided (retried) instead of
/// refused by the other's permanent answer.
fn undecided_lookup(first: FederationError, fallback: FederationError) -> FederationError {
    if first.is_retryable() && !fallback.is_retryable() {
        first
    } else {
        fallback
    }
}

pub(crate) fn backoff_delay(retry_count: i32) -> Duration {
    let base = 5u64;
    let delay = base.saturating_mul(2u64.saturating_pow(retry_count as u32));
    Duration::from_secs(delay.min(300))
}

/// Shared pending caps enforcement helper using a connection/pool.
pub async fn enforce_pending_caps_with_pool(
    pool: &PgPool,
    target_ds_did: &str,
    convo_id: &str,
    policy: &peer_policy::PeerPolicy,
    per_peer_pending_cap: i64,
    per_convo_peer_pending_cap: i64,
) -> Result<(), FederationError> {
    enforce_pending_caps_with_executor(
        pool,
        target_ds_did,
        convo_id,
        policy,
        per_peer_pending_cap,
        per_convo_peer_pending_cap,
    )
    .await
}

pub(crate) fn check_pending_caps_counts(
    target_ds_did: &str,
    convo_id: &str,
    policy: &peer_policy::PeerPolicy,
    per_peer_pending_cap: i64,
    per_convo_peer_pending_cap: i64,
    peer_pending: i64,
    convo_peer_pending: i64,
) -> Result<(), FederationError> {
    let cap_ratio = policy
        .configured_max_requests_per_minute
        .zip(policy.max_requests_per_minute)
        .map(|(configured, effective)| {
            (effective as f64 / configured.max(1) as f64).clamp(0.05, 1.0)
        })
        .unwrap_or_else(|| match policy.risk_tier {
            peer_policy::RiskTier::Low => 1.0,
            peer_policy::RiskTier::Medium => 0.75,
            peer_policy::RiskTier::High => 0.5,
            peer_policy::RiskTier::Critical => 0.25,
        });
    let adaptive_peer_cap = ((per_peer_pending_cap as f64) * cap_ratio).floor().max(1.0) as i64;
    let adaptive_convo_peer_cap = ((per_convo_peer_pending_cap as f64) * cap_ratio)
        .floor()
        .max(1.0) as i64;

    if peer_pending >= adaptive_peer_cap {
        crate::metrics::record_federation_queue_capacity_rejection(
            "peer",
            policy.risk_tier.as_str(),
        );
        crate::metrics::record_federation_rejection_reason("queue_capacity_exceeded");
        warn!(
            event = "federation_outbound_queue_enqueue_rejected",
            scope = "peer",
            target_ds = %crate::crypto::redact_for_log(target_ds_did),
            convo_id = %crate::crypto::redact_for_log(convo_id),
            risk_tier = %policy.risk_tier.as_str(),
            pending = peer_pending,
            cap = adaptive_peer_cap,
            configured_cap = per_peer_pending_cap,
            "Rejected outbound queue enqueue: per-peer pending cap exceeded"
        );
        if peer_policy::federation_alerts_enabled() {
            error!(
                event = "federation_alert_hook",
                alert_type = "queue_capacity_rejection",
                scope = "peer",
                target_ds = %crate::crypto::redact_for_log(target_ds_did),
                risk_tier = %policy.risk_tier.as_str(),
                pending = peer_pending,
                cap = adaptive_peer_cap,
                "Federation alert hook emitted"
            );
        }
        return Err(FederationError::OutboundQueuePeerCapExceeded {
            target_ds_did: target_ds_did.to_string(),
            pending: peer_pending,
            limit: adaptive_peer_cap,
        });
    }

    if convo_peer_pending >= adaptive_convo_peer_cap {
        crate::metrics::record_federation_queue_capacity_rejection(
            "conversation_peer",
            policy.risk_tier.as_str(),
        );
        crate::metrics::record_federation_rejection_reason("queue_capacity_exceeded");
        warn!(
            event = "federation_outbound_queue_enqueue_rejected",
            scope = "conversation_peer",
            target_ds = %crate::crypto::redact_for_log(target_ds_did),
            convo_id = %crate::crypto::redact_for_log(convo_id),
            risk_tier = %policy.risk_tier.as_str(),
            pending = convo_peer_pending,
            cap = adaptive_convo_peer_cap,
            configured_cap = per_convo_peer_pending_cap,
            "Rejected outbound queue enqueue: per-conversation per-peer pending cap exceeded"
        );
        if peer_policy::federation_alerts_enabled() {
            error!(
                event = "federation_alert_hook",
                alert_type = "queue_capacity_rejection",
                scope = "conversation_peer",
                target_ds = %crate::crypto::redact_for_log(target_ds_did),
                convo_id = %crate::crypto::redact_for_log(convo_id),
                risk_tier = %policy.risk_tier.as_str(),
                pending = convo_peer_pending,
                cap = adaptive_convo_peer_cap,
                "Federation alert hook emitted"
            );
        }
        return Err(FederationError::OutboundQueueConvoPeerCapExceeded {
            target_ds_did: target_ds_did.to_string(),
            convo_id: convo_id.to_string(),
            pending: convo_peer_pending,
            limit: adaptive_convo_peer_cap,
        });
    }

    Ok(())
}

pub(crate) async fn enforce_pending_caps_with_executor<'e, E>(
    executor: E,
    target_ds_did: &str,
    convo_id: &str,
    policy: &peer_policy::PeerPolicy,
    per_peer_pending_cap: i64,
    per_convo_peer_pending_cap: i64,
) -> Result<(), FederationError>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let (peer_pending, convo_peer_pending): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*)::BIGINT AS peer_pending, \
                COUNT(*) FILTER (WHERE convo_id = $2)::BIGINT AS convo_peer_pending \
         FROM outbound_queue \
         WHERE status = 'pending' AND target_ds_did = $1",
    )
    .bind(target_ds_did)
    .bind(convo_id)
    .fetch_one(executor)
    .await
    .map_err(FederationError::Database)?;

    check_pending_caps_counts(
        target_ds_did,
        convo_id,
        policy,
        per_peer_pending_cap,
        per_convo_peer_pending_cap,
        peer_pending,
        convo_peer_pending,
    )
}

#[cfg(test)]
mod tests {
    mod fresh_db {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/test_support/fresh_db.rs"
        ));
    }
    use super::*;

    #[test]
    fn pending_cap_uses_default_for_invalid_or_missing_values() {
        assert_eq!(parse_pending_cap(None, 123), 123);
        assert_eq!(parse_pending_cap(Some("invalid"), 123), 123);
    }

    #[test]
    fn pending_cap_is_clamped_to_safe_range() {
        assert_eq!(parse_pending_cap(Some("0"), 123), 1);
        assert_eq!(
            parse_pending_cap(Some("999999999"), 123),
            OUTBOUND_QUEUE_PENDING_CAP_MAX
        );
    }

    #[test]
    fn c33_method_matching() {
        assert!(is_c33_method("blue.catbird.mlsDS.deliverDirectRequest"));
        assert!(is_c33_method("blue.catbird.mlsDS.deliverAcceptanceEntry"));
        assert!(is_c33_method("blue.catbird.mlsDS.deliverMessageEntry"));
        assert!(is_c33_method(DELIVER_TRANSPORT_CONTROL_ENTRY_NSID));
        assert!(is_signed_relay(DELIVER_TRANSPORT_CONTROL_ENTRY_NSID));
        assert!(!is_c33_method("blue.catbird.mlsDS.deliverMessage"));
        assert!(!is_c33_method("blue.catbird.mls.sendMessage"));
    }

    /// Only the typed fields mark a predecessor gap: a permanent conflict whose
    /// text mentions a predecessor is no gap (DQ.G6).
    #[test]
    fn predecessor_gaps_are_classified_by_typed_fields_only() {
        fn remote(error_name: &str, reason_code: &str, body: &str) -> OutboundError {
            OutboundError::RemoteError {
                status: 409,
                body: body.into(),
                endpoint: "remote DS".into(),
                method: DELIVER_MESSAGE_NSID.into(),
                reason_code: Some(reason_code.into()),
                error_name: Some(error_name.into()),
            }
        }
        assert!(is_outbound_predecessor_gap(&remote(
            PREDECESSOR_MISSING_ERROR,
            "x",
            ""
        )));
        assert!(is_outbound_predecessor_gap(&remote(
            "SequenceConflict",
            PREDECESSOR_MISSING_REASON,
            ""
        )));
        assert!(!is_outbound_predecessor_gap(&remote(
            "SequenceConflict",
            "sequence_conflict",
            "predecessor entry missing"
        )));
        assert!(!is_outbound_predecessor_gap(&remote(
            "InvalidRequest",
            "invalid_request",
            "missing signed predecessor entry"
        )));
        assert!(!is_outbound_predecessor_gap(
            &OutboundError::InvalidResponse {
                reason: "predecessor".into()
            }
        ));
        assert!(is_predecessor_gap(None, Some(PREDECESSOR_MISSING_REASON)));
        assert!(!is_predecessor_gap(
            Some("NotAuthorized"),
            Some("predecessor")
        ));
    }

    /// A permanent fallback answer never overwrites a lookup that could not
    /// answer now (DQ.G5): the destination stays undecided and is retried.
    #[test]
    fn an_undecided_lookup_survives_a_permanent_fallback() {
        let transient = || FederationError::ResolutionFailed {
            did: "did:web:peer.example".into(),
            kind: crate::federation::ResolutionFailureKind::DnsTemporary("later".into()),
        };
        let permanent = || FederationError::Unsupported("no declaration".into());
        assert!(undecided_lookup(transient(), permanent()).is_retryable());
        assert!(undecided_lookup(permanent(), transient()).is_retryable());
        assert!(matches!(
            undecided_lookup(permanent(), FederationError::NotFound("fallback".into())),
            FederationError::NotFound(_)
        ));
    }

    #[test]
    fn pending_bytes_cap_uses_default_for_invalid_or_missing_values() {
        assert_eq!(parse_pending_bytes_cap(None, 52_428_800), 52_428_800);
        assert_eq!(
            parse_pending_bytes_cap(Some("invalid"), 52_428_800),
            52_428_800
        );
    }

    #[test]
    fn pending_bytes_cap_is_clamped_to_safe_range() {
        assert_eq!(parse_pending_bytes_cap(Some("0"), 52_428_800), 1);
        assert_eq!(
            parse_pending_bytes_cap(Some("999999999999"), 52_428_800),
            OUTBOUND_QUEUE_PENDING_BYTES_CAP_MAX
        );
    }

    #[test]
    fn compute_adaptive_caps_scales_by_risk_tier() {
        let base_peer_rows = 500;
        let base_convo_rows = 100;
        let base_peer_bytes = 50 * 1024 * 1024;
        let base_convo_bytes = 10 * 1024 * 1024;

        let low_policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Low,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 100,
        };
        let caps = compute_adaptive_caps(
            base_peer_rows,
            base_convo_rows,
            base_peer_bytes,
            base_convo_bytes,
            &low_policy,
        );
        assert_eq!(caps.peer_row_cap, 500);
        assert_eq!(caps.convo_row_cap, 100);
        assert_eq!(caps.peer_bytes_cap, 50 * 1024 * 1024);
        assert_eq!(caps.convo_bytes_cap, 10 * 1024 * 1024);

        let med_policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Medium,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 75,
        };
        let caps = compute_adaptive_caps(
            base_peer_rows,
            base_convo_rows,
            base_peer_bytes,
            base_convo_bytes,
            &med_policy,
        );
        assert_eq!(caps.peer_row_cap, 375);
        assert_eq!(caps.convo_row_cap, 75);

        let high_policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::High,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 50,
        };
        let caps = compute_adaptive_caps(
            base_peer_rows,
            base_convo_rows,
            base_peer_bytes,
            base_convo_bytes,
            &high_policy,
        );
        assert_eq!(caps.peer_row_cap, 250);
        assert_eq!(caps.convo_row_cap, 50);

        let crit_policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Critical,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 10,
        };
        let caps = compute_adaptive_caps(
            base_peer_rows,
            base_convo_rows,
            base_peer_bytes,
            base_convo_bytes,
            &crit_policy,
        );
        assert_eq!(caps.peer_row_cap, 125);
        assert_eq!(caps.convo_row_cap, 25);
    }

    #[test]
    fn compute_adaptive_caps_scales_by_rate_limit_ratio() {
        let policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Low,
            max_requests_per_minute: Some(30),
            configured_max_requests_per_minute: Some(60),
            trust_score: 100,
        };
        let caps = compute_adaptive_caps(100, 20, 1000, 200, &policy);
        assert_eq!(caps.peer_row_cap, 50);
        assert_eq!(caps.convo_row_cap, 10);
        assert_eq!(caps.peer_bytes_cap, 500);
        assert_eq!(caps.convo_bytes_cap, 100);
    }

    #[test]
    fn check_capacity_bounds_peer_row_quota_boundary() {
        let caps = AdaptiveCaps {
            peer_row_cap: 10,
            convo_row_cap: 5,
            peer_bytes_cap: 1000,
            convo_bytes_cap: 500,
        };
        let policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Low,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 100,
        };

        // At cap - 1: succeeds
        assert!(check_capacity_bounds(
            "did:web:peer",
            "convo-1",
            50,
            9,
            400,
            2,
            100,
            &caps,
            &policy
        )
        .is_ok());

        // At cap: fails
        let err = check_capacity_bounds(
            "did:web:peer",
            "convo-1",
            50,
            10,
            400,
            2,
            100,
            &caps,
            &policy,
        )
        .unwrap_err();
        match err {
            FederationError::OutboundQueuePeerCapExceeded { pending, limit, .. } => {
                assert_eq!(pending, 10);
                assert_eq!(limit, 10);
            }
            other => panic!("expected OutboundQueuePeerCapExceeded, got {other:?}"),
        }
    }

    #[test]
    fn check_capacity_bounds_peer_bytes_quota_boundary() {
        let caps = AdaptiveCaps {
            peer_row_cap: 100,
            convo_row_cap: 50,
            peer_bytes_cap: 1000,
            convo_bytes_cap: 500,
        };
        let policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Low,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 100,
        };

        // Exactly at cap (950 + 50 = 1000): succeeds
        assert!(check_capacity_bounds(
            "did:web:peer",
            "convo-1",
            50,
            5,
            950,
            1,
            50,
            &caps,
            &policy
        )
        .is_ok());

        // 1 byte over cap (951 + 50 = 1001): fails
        let err =
            check_capacity_bounds("did:web:peer", "convo-1", 50, 5, 951, 1, 50, &caps, &policy)
                .unwrap_err();
        match err {
            FederationError::OutboundQueuePeerCapExceeded { pending, limit, .. } => {
                assert_eq!(pending, 1001);
                assert_eq!(limit, 1000);
            }
            other => panic!("expected OutboundQueuePeerCapExceeded, got {other:?}"),
        }
    }

    #[test]
    fn check_capacity_bounds_convo_quotas_and_empty_convo_bypass() {
        let caps = AdaptiveCaps {
            peer_row_cap: 100,
            convo_row_cap: 5,
            peer_bytes_cap: 10000,
            convo_bytes_cap: 500,
        };
        let policy = peer_policy::PeerPolicy {
            status: peer_policy::PeerStatus::Allow,
            risk_tier: peer_policy::RiskTier::Low,
            max_requests_per_minute: None,
            configured_max_requests_per_minute: None,
            trust_score: 100,
        };

        // Convo row cap exceeded
        let err = check_capacity_bounds(
            "did:web:peer",
            "convo-1",
            50,
            10,
            500,
            5,
            200,
            &caps,
            &policy,
        )
        .unwrap_err();
        match err {
            FederationError::OutboundQueueConvoPeerCapExceeded { pending, limit, .. } => {
                assert_eq!(pending, 5);
                assert_eq!(limit, 5);
            }
            other => panic!("expected OutboundQueueConvoPeerCapExceeded, got {other:?}"),
        }

        // Convo byte cap exceeded
        let err = check_capacity_bounds(
            "did:web:peer",
            "convo-1",
            100,
            10,
            500,
            2,
            450,
            &caps,
            &policy,
        )
        .unwrap_err();
        match err {
            FederationError::OutboundQueueConvoPeerCapExceeded { pending, limit, .. } => {
                assert_eq!(pending, 550);
                assert_eq!(limit, 500);
            }
            other => panic!("expected OutboundQueueConvoPeerCapExceeded, got {other:?}"),
        }

        // Empty convo_id bypasses convo limits even if values exceed convo caps
        assert!(
            check_capacity_bounds("did:web:peer", "", 100, 10, 500, 999, 9999, &caps, &policy)
                .is_ok()
        );
    }

    #[test]
    fn check_idempotent_replay_semantics() {
        let binding_a = EnqueueBinding {
            target_ds_did: "did:web:ds1.example.com",
            target_endpoint: "https://ds1.example.com/rpc",
            method: "blue.catbird.mlsDS.deliverMessageEntry",
            payload: b"serialized-entry-content-alpha",
            convo_id: "convo-123",
        };
        let binding_same = EnqueueBinding {
            target_ds_did: "did:web:ds1.example.com",
            target_endpoint: "https://ds1.example.com/rpc",
            method: "blue.catbird.mlsDS.deliverMessageEntry",
            payload: b"serialized-entry-content-alpha",
            convo_id: "convo-123",
        };
        let binding_diff_payload = EnqueueBinding {
            payload: b"serialized-entry-content-beta",
            ..binding_a.clone()
        };
        let binding_diff_peer = EnqueueBinding {
            target_ds_did: "did:web:ds2.example.com",
            ..binding_a.clone()
        };
        let binding_diff_method = EnqueueBinding {
            method: "blue.catbird.mlsDS.deliverAcceptanceEntry",
            ..binding_a.clone()
        };
        let binding_diff_endpoint = EnqueueBinding {
            target_endpoint: "https://ds2.example.com/rpc",
            ..binding_a.clone()
        };
        let binding_diff_convo = EnqueueBinding {
            convo_id: "convo-456",
            ..binding_a.clone()
        };

        // New item (no prior row) -> Ok(false)
        assert!(!check_idempotent_replay("queue-id-1", None, &binding_a).unwrap());

        // Same ID + exact same binding and payload -> Ok(true) (idempotent replay)
        assert!(check_idempotent_replay("queue-id-1", Some(&binding_a), &binding_same).unwrap());

        // Same ID + conflicting payload -> Err(InvalidRequest)
        let err = check_idempotent_replay("queue-id-1", Some(&binding_a), &binding_diff_payload)
            .unwrap_err();
        match err {
            FederationError::InvalidRequest(reason) => {
                assert!(reason.contains("queue-id-1"));
                assert!(reason.contains("conflicting"));
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }

        // Same ID + conflicting peer -> Err(InvalidRequest)
        let err = check_idempotent_replay("queue-id-1", Some(&binding_a), &binding_diff_peer)
            .unwrap_err();
        match err {
            FederationError::InvalidRequest(reason) => {
                assert!(reason.contains("queue-id-1"));
                assert!(reason.contains("conflicting"));
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }

        // Same ID + conflicting method -> Err(InvalidRequest)
        let err = check_idempotent_replay("queue-id-1", Some(&binding_a), &binding_diff_method)
            .unwrap_err();
        match err {
            FederationError::InvalidRequest(reason) => {
                assert!(reason.contains("queue-id-1"));
                assert!(reason.contains("conflicting"));
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }

        // Same ID + conflicting endpoint -> Err(InvalidRequest)
        let err = check_idempotent_replay("queue-id-1", Some(&binding_a), &binding_diff_endpoint)
            .unwrap_err();
        match err {
            FederationError::InvalidRequest(reason) => {
                assert!(reason.contains("queue-id-1"));
                assert!(reason.contains("conflicting"));
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }

        // Same ID + conflicting convo -> Err(InvalidRequest)
        let err = check_idempotent_replay("queue-id-1", Some(&binding_a), &binding_diff_convo)
            .unwrap_err();
        match err {
            FederationError::InvalidRequest(reason) => {
                assert!(reason.contains("queue-id-1"));
                assert!(reason.contains("conflicting"));
            }
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
    }

    #[test]
    fn backoff_values() {
        assert_eq!(backoff_delay(0), Duration::from_secs(5));
        assert_eq!(backoff_delay(1), Duration::from_secs(10));
        assert_eq!(backoff_delay(2), Duration::from_secs(20));
        assert_eq!(backoff_delay(3), Duration::from_secs(40));
        assert_eq!(backoff_delay(4), Duration::from_secs(80));
        assert_eq!(backoff_delay(5), Duration::from_secs(160));
        assert_eq!(backoff_delay(6), Duration::from_secs(300)); // capped
        assert_eq!(backoff_delay(10), Duration::from_secs(300)); // still capped
    }

    #[tokio::test]
    async fn outbound_queue_resolves_target_endpoint_via_injected_resolver() {
        std::env::set_var("FEDERATION_ALLOW_INSECURE_HTTP", "true");
        std::env::set_var("APP_ENV", "test");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1/unused")
            .unwrap();
        let http = reqwest::Client::new();
        let resolver = Arc::new(DsResolver::new(
            pool.clone(),
            http,
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        ));
        let queue = OutboundQueue::new(pool, AuthMiddleware::new(), resolver);

        let item = QueueItem {
            id: "item-1".to_string(),
            target_ds_did: "did:web:127.0.0.1%3A3001".to_string(),
            target_endpoint: String::new(),
            method: "blue.catbird.mlsDS.deliverMessage".to_string(),
            payload: vec![],
            convo_id: "convo-1".to_string(),
            retry_count: 0,
            max_retries: 5,
            payload_sha256: None,
            envelope_version: 1,
            claim_token: None,
        };
        let endpoint = queue.resolve_target_endpoint(&item).await.unwrap();
        assert_eq!(endpoint, "https://127.0.0.1:3001");
    }

    #[tokio::test]
    async fn test_outbound_queue_stops_delivery_when_peer_policy_revoked_after_enqueue() {
        crate::federation::open_federation_for_test();
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let peer_did = format!(
            "did:web:revoked-{}.example.com",
            uuid::Uuid::new_v4().as_simple()
        );

        // 1. Peer is initially allowed in federation_peers
        sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, created_at, updated_at) \
             VALUES ($1, 'allow', 100, NOW(), NOW()) \
             ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
        )
        .bind(&peer_did)
        .execute(&pool)
        .await
        .unwrap();

        let http = reqwest::Client::new();
        let resolver = Arc::new(DsResolver::new(
            pool.clone(),
            http,
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        ));
        let queue = OutboundQueue::new(pool.clone(), AuthMiddleware::new(), resolver);

        let item_id = format!("queue-item-{}", uuid::Uuid::new_v4().as_simple());
        let payload = serde_json::to_vec(&serde_json::json!({"test": "value"})).unwrap();

        // 2. Insert item into outbound_queue
        sqlx::query(
            "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, convo_id, status, retry_count, max_retries, next_retry_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, 5, NOW() - INTERVAL '1 second')",
        )
        .bind(&item_id)
        .bind(&peer_did)
        .bind("https://revoked.example.com")
        .bind("blue.catbird.mlsDS.deliverMessage")
        .bind(&payload)
        .bind("convo-test-revocation")
        .execute(&pool)
        .await
        .unwrap();

        // 3. Revoke peer policy in database after enqueue
        sqlx::query("UPDATE federation_peers SET status = 'block' WHERE ds_did = $1")
            .bind(&peer_did)
            .execute(&pool)
            .await
            .unwrap();

        // 4. Process pending batch with OutboundClient
        let outbound = OutboundClient::new(5, 5);
        let auth_sign = Arc::new(|_target: &str, _method: &str| Ok("test-jwt".to_string()));

        let processed = queue
            .process_pending_batch(&outbound, auth_sign.as_ref())
            .await
            .unwrap();
        assert!(processed >= 1);

        // 5. Verify the item status is now 'failed' with peer policy denial
        let (status, last_error): (String, Option<String>) =
            sqlx::query_as("SELECT status, last_error FROM outbound_queue WHERE id = $1")
                .bind(&item_id)
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(status, "failed");
        assert!(last_error
            .unwrap_or_default()
            .contains("Peer policy denied"));
    }

    #[tokio::test]
    async fn test_outbound_queue_retries_on_injected_dns_temporary_and_timeout() {
        crate::federation::open_federation_for_test();
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;

        let peer_did = format!(
            "did:web:injected-dns-{}.example.com",
            uuid::Uuid::new_v4().as_simple()
        );

        // Peer is allowed in federation_peers
        sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, created_at, updated_at) \
             VALUES ($1, 'allow', 100, NOW(), NOW()) \
             ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
        )
        .bind(&peer_did)
        .execute(&pool)
        .await
        .unwrap();

        let http = reqwest::Client::new();
        let resolver = Arc::new(
            DsResolver::new(
                pool.clone(),
                http,
                "did:web:self.example.com".to_string(),
                "https://self.example.com".to_string(),
                None,
                3600,
            )
            .with_destination_resolver_hook(Arc::new(|_endpoint| {
                Some(Box::pin(async {
                    Err(FederationError::ResolutionFailed {
                        did: "injected-peer".to_string(),
                        kind: crate::federation::ResolutionFailureKind::DnsTemporary(
                            "Injected EAI_AGAIN temporary DNS failure".to_string(),
                        ),
                    })
                }))
            })),
        );
        let queue = OutboundQueue::new(pool.clone(), AuthMiddleware::new(), resolver);

        let item_id = format!("queue-item-dns-temp-{}", uuid::Uuid::new_v4().as_simple());
        let payload = serde_json::to_vec(&serde_json::json!({"test": "dns-temp-retry"})).unwrap();

        sqlx::query(
            "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, convo_id, status, retry_count, max_retries, next_retry_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, 5, NOW() - INTERVAL '1 second')",
        )
        .bind(&item_id)
        .bind(&peer_did)
        .bind("https://injected.example.com")
        .bind("blue.catbird.mlsDS.deliverMessage")
        .bind(&payload)
        .bind("convo-test-dns-temp")
        .execute(&pool)
        .await
        .unwrap();

        let item = QueueItem {
            id: item_id.clone(),
            target_ds_did: peer_did.clone(),
            target_endpoint: "https://injected.example.com".to_string(),
            method: "blue.catbird.mlsDS.deliverMessage".to_string(),
            payload: payload.clone(),
            convo_id: "convo-test-dns-temp".to_string(),
            retry_count: 0,
            max_retries: 5,
            payload_sha256: None,
            envelope_version: 1,
            claim_token: None,
        };
        let outbound = OutboundClient::new(1, 1);
        let auth_sign = Arc::new(|_target: &str, _method: &str| Ok("test-jwt".to_string()));

        queue
            .process_item(&item, &outbound, auth_sign.as_ref())
            .await;
        // Verify item status is STILL 'pending', retry_count is 1, and next_retry_at is scheduled in future
        let (status, retry_count, next_retry_at, last_error): (String, i32, chrono::DateTime<chrono::Utc>, Option<String>) = sqlx::query_as(
            "SELECT status, retry_count, next_retry_at, last_error FROM outbound_queue WHERE id = $1",
        )
        .bind(&item_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            status, "pending",
            "Transient DNS failure must remain pending for retry"
        );
        assert_eq!(retry_count, 1, "Retry count must increment to 1");
        assert!(
            next_retry_at > chrono::Utc::now(),
            "next_retry_at must be in the future"
        );
        let err_msg = last_error.unwrap_or_default();
        assert!(err_msg.contains("Injected EAI_AGAIN") || err_msg.contains("temporary"));
    }

    #[tokio::test]
    async fn test_outbound_queue_fails_immediately_on_injected_dns_nxdomain_permanent() {
        crate::federation::open_federation_for_test();
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;

        let peer_did = format!(
            "did:web:nxdomain-{}.example.com",
            uuid::Uuid::new_v4().as_simple()
        );

        sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, created_at, updated_at) \
             VALUES ($1, 'allow', 100, NOW(), NOW()) \
             ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
        )
        .bind(&peer_did)
        .execute(&pool)
        .await
        .unwrap();

        let http = reqwest::Client::new();
        let resolver = Arc::new(
            DsResolver::new(
                pool.clone(),
                http,
                "did:web:self.example.com".to_string(),
                "https://self.example.com".to_string(),
                None,
                3600,
            )
            .with_destination_resolver_hook(Arc::new(|_endpoint| {
                Some(Box::pin(async {
                    Err(FederationError::ResolutionFailed {
                        did: "nxdomain-peer".to_string(),
                        kind: crate::federation::ResolutionFailureKind::DnsNxdomain(
                            "Injected host not found (NXDOMAIN)".to_string(),
                        ),
                    })
                }))
            })),
        );
        let queue = OutboundQueue::new(pool.clone(), AuthMiddleware::new(), resolver);

        let item_id = format!("queue-item-nxdomain-{}", uuid::Uuid::new_v4().as_simple());
        let payload = serde_json::to_vec(&serde_json::json!({"test": "nxdomain"})).unwrap();

        sqlx::query(
            "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, convo_id, status, retry_count, max_retries, next_retry_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, 5, NOW() - INTERVAL '1 second')",
        )
        .bind(&item_id)
        .bind(&peer_did)
        .bind("https://nxdomain.example.com")
        .bind("blue.catbird.mlsDS.deliverMessage")
        .bind(&payload)
        .bind("convo-test-nxdomain")
        .execute(&pool)
        .await
        .unwrap();

        let item = QueueItem {
            id: item_id.clone(),
            target_ds_did: peer_did.clone(),
            target_endpoint: "https://nxdomain.example.com".to_string(),
            method: "blue.catbird.mlsDS.deliverMessage".to_string(),
            payload: payload.clone(),
            convo_id: "convo-test-nxdomain".to_string(),
            retry_count: 0,
            max_retries: 5,
            payload_sha256: None,
            envelope_version: 1,
            claim_token: None,
        };
        let outbound = OutboundClient::new(1, 1);
        let auth_sign = Arc::new(|_target: &str, _method: &str| Ok("test-jwt".to_string()));

        queue
            .process_item(&item, &outbound, auth_sign.as_ref())
            .await;
        let (status, retry_count, last_error): (String, i32, Option<String>) = sqlx::query_as(
            "SELECT status, retry_count, last_error FROM outbound_queue WHERE id = $1",
        )
        .bind(&item_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(
            status, "failed",
            "NXDOMAIN resolution error must be marked failed immediately"
        );
        assert_eq!(retry_count, 0, "Retry count must remain 0");
        let err_msg = last_error.unwrap_or_default();
        assert!(err_msg.contains("NXDOMAIN") || err_msg.contains("not found"));
    }

    #[tokio::test]
    async fn test_outbound_queue_distinguishes_injected_http_status_codes() {
        crate::federation::open_federation_for_test();
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;

        let peer_did = format!(
            "did:web:status-{}.example.com",
            uuid::Uuid::new_v4().as_simple()
        );

        sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, created_at, updated_at) \
             VALUES ($1, 'allow', 100, NOW(), NOW()) \
             ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
        )
        .bind(&peer_did)
        .execute(&pool)
        .await
        .unwrap();

        let http = reqwest::Client::new();
        // 1. Resolver returning HTTP 503 (transient / retryable)
        let resolver_503 = Arc::new(
            DsResolver::new(
                pool.clone(),
                http.clone(),
                "did:web:self.example.com".to_string(),
                "https://self.example.com".to_string(),
                None,
                3600,
            )
            .with_destination_resolver_hook(Arc::new(|_endpoint| {
                Some(Box::pin(async {
                    Err(FederationError::ResolutionFailed {
                        did: "status-503-peer".to_string(),
                        kind: crate::federation::ResolutionFailureKind::HttpStatus {
                            status: 503,
                            message: "Service Unavailable".to_string(),
                        },
                    })
                }))
            })),
        );
        let queue_503 = OutboundQueue::new(pool.clone(), AuthMiddleware::new(), resolver_503);

        let item_503_id = format!("queue-item-503-{}", uuid::Uuid::new_v4().as_simple());
        let payload = serde_json::to_vec(&serde_json::json!({"test": "503"})).unwrap();

        sqlx::query(
            "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, convo_id, status, retry_count, max_retries, next_retry_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, 5, NOW() - INTERVAL '1 second')",
        )
        .bind(&item_503_id)
        .bind(&peer_did)
        .bind("https://status503.example.com")
        .bind("blue.catbird.mlsDS.deliverMessage")
        .bind(&payload)
        .bind("convo-test-503")
        .execute(&pool)
        .await
        .unwrap();

        let item_503 = QueueItem {
            id: item_503_id.clone(),
            target_ds_did: peer_did.clone(),
            target_endpoint: "https://status503.example.com".to_string(),
            method: "blue.catbird.mlsDS.deliverMessage".to_string(),
            payload: payload.clone(),
            convo_id: "convo-test-503".to_string(),
            retry_count: 0,
            max_retries: 5,
            payload_sha256: None,
            envelope_version: 1,
            claim_token: None,
        };
        let outbound = OutboundClient::new(1, 1);
        let auth_sign = Arc::new(|_target: &str, _method: &str| Ok("test-jwt".to_string()));

        queue_503
            .process_item(&item_503, &outbound, auth_sign.as_ref())
            .await;
        let (status_503, retry_count_503, next_retry_503): (
            String,
            i32,
            chrono::DateTime<chrono::Utc>,
        ) = sqlx::query_as(
            "SELECT status, retry_count, next_retry_at FROM outbound_queue WHERE id = $1",
        )
        .bind(&item_503_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(status_503, "pending", "503 must remain pending for retry");
        assert_eq!(
            retry_count_503, 1,
            "Retry count must increment to 1 for 503"
        );
        assert!(
            next_retry_503 > chrono::Utc::now(),
            "next_retry_at must be in the future"
        );

        // 2. Resolver returning HTTP 404 (permanent / non-retryable)
        let resolver_404 = Arc::new(
            DsResolver::new(
                pool.clone(),
                http,
                "did:web:self.example.com".to_string(),
                "https://self.example.com".to_string(),
                None,
                3600,
            )
            .with_destination_resolver_hook(Arc::new(|_endpoint| {
                Some(Box::pin(async {
                    Err(FederationError::ResolutionFailed {
                        did: "status-404-peer".to_string(),
                        kind: crate::federation::ResolutionFailureKind::HttpStatus {
                            status: 404,
                            message: "Not Found".to_string(),
                        },
                    })
                }))
            })),
        );
        let queue_404 = OutboundQueue::new(pool.clone(), AuthMiddleware::new(), resolver_404);

        let item_404_id = format!("queue-item-404-{}", uuid::Uuid::new_v4().as_simple());
        sqlx::query(
            "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, convo_id, status, retry_count, max_retries, next_retry_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, 5, NOW() - INTERVAL '1 second')",
        )
        .bind(&item_404_id)
        .bind(&peer_did)
        .bind("https://status404.example.com")
        .bind("blue.catbird.mlsDS.deliverMessage")
        .bind(&payload)
        .bind("convo-test-404")
        .execute(&pool)
        .await
        .unwrap();

        let item_404 = QueueItem {
            id: item_404_id.clone(),
            target_ds_did: peer_did.clone(),
            target_endpoint: "https://status404.example.com".to_string(),
            method: "blue.catbird.mlsDS.deliverMessage".to_string(),
            payload: payload.clone(),
            convo_id: "convo-test-404".to_string(),
            retry_count: 0,
            max_retries: 5,
            payload_sha256: None,
            envelope_version: 1,
            claim_token: None,
        };
        queue_404
            .process_item(&item_404, &outbound, auth_sign.as_ref())
            .await;
        let (status_404, retry_count_404): (String, i32) =
            sqlx::query_as("SELECT status, retry_count FROM outbound_queue WHERE id = $1")
                .bind(&item_404_id)
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(status_404, "failed", "404 must fail immediately");
        assert_eq!(retry_count_404, 0, "Retry count must remain 0 for 404");
    }

    /// A direct conversation's `deliverMessage` stream is a seq-ordered head
    /// stream: whatever its ids' text order, only the lowest pending seq is
    /// claimable, its successor waits behind it, and a receiver's
    /// predecessor-gap 409 retries without ever dead-lettering the stream.
    #[tokio::test]
    async fn deliver_message_streams_claim_their_lowest_seq_and_retry_gaps() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let target = format!(
            "did:web:ordered-{}.example.com",
            uuid::Uuid::new_v4().as_simple()
        );
        let convo = uuid::Uuid::new_v4().to_string();
        // The later seq has the smaller id and both share one created_at.
        for (id, seq) in [("message-b", 9), ("message-a", 10)] {
            let payload = serde_json::to_vec(&serde_json::json!({
                "header": {"sequencerTerm": 1},
                "recipientDid": "did:plc:orderedrecipientaaaaaaaa",
                "entryLocator": {"entryId": uuid::Uuid::new_v4(), "seq": seq},
            }))
            .unwrap();
            sqlx::query(
                "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, \
                     convo_id, status, retry_count, max_retries, next_retry_at, created_at) \
                 VALUES ($1, $2, '', $3, $4, $5, 'pending', 0, 5, \
                         NOW() - INTERVAL '1 second', NOW() - INTERVAL '1 second')",
            )
            .bind(id)
            .bind(&target)
            .bind(DELIVER_MESSAGE_NSID)
            .bind(&payload)
            .bind(&convo)
            .execute(&pool)
            .await
            .unwrap();
        }
        let ids = |items: Vec<QueueItem>| items.into_iter().map(|item| item.id).collect::<Vec<_>>();
        let first = claim_due_heads(&pool, 10, None).await.unwrap();
        assert_eq!(ids(first.clone()), ["message-b"], "seq 9 heads the stream");
        assert!(
            claim_due_heads(&pool, 10, None).await.unwrap().is_empty(),
            "seq 10 waits behind in-flight 9"
        );
        assert!(
            mark_item_delivered(&pool, &first[0].id, first[0].claim_token)
                .await
                .unwrap()
        );
        assert_eq!(
            ids(claim_due_heads(&pool, 10, None).await.unwrap()),
            ["message-a"]
        );

        // A receiver still missing the predecessor answers a typed gap
        // (`FederationError::PredecessorMissing`).
        let gap = OutboundError::RemoteError {
            status: 409,
            body: "Federation predecessor missing".into(),
            endpoint: "x".into(),
            method: DELIVER_MESSAGE_NSID.into(),
            reason_code: Some(PREDECESSOR_MISSING_REASON.into()),
            error_name: Some("SequenceConflict".into()),
        };
        assert!(is_outbound_predecessor_gap(&gap));
    }

    /// A pending Welcome handoff fences its two-home stream; once handed off,
    /// that Welcome heads controls copied from the same source entry. Otherwise
    /// a control's retryable 404 blocks the Welcome and every later item.
    #[tokio::test]
    async fn bootstrap_welcome_heads_same_seq_control_then_later_entries() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let conversation_id = Uuid::new_v4();
        let convo = conversation_id.to_string();
        let target = format!(
            "did:web:bootstrap-home-{}.example.com",
            Uuid::new_v4().simple()
        );
        let welcome_id = Uuid::new_v4().to_string();
        let welcome_payload =
            serde_json::to_vec(&serde_json::json!({"entryLocator": {"seq": 3}})).unwrap();
        let due = Utc::now() - chrono::TimeDelta::seconds(1);
        for (id, method, payload) in [
            (
                format!("transport-control-{conversation_id}-3"),
                DELIVER_TRANSPORT_CONTROL_ENTRY_NSID,
                serde_json::json!({"entry": {"seq": 3}}),
            ),
            (
                format!("message-{conversation_id}-4"),
                DELIVER_MESSAGE_NSID,
                serde_json::json!({"entryLocator": {"seq": 4}}),
            ),
        ] {
            sqlx::query(
                "INSERT INTO outbound_queue (id,target_ds_did,target_endpoint,method,payload, \
                     convo_id,next_retry_at,created_at) VALUES($1,$2,'',$3,$4,$5,$6,$6)",
            )
            .bind(id)
            .bind(&target)
            .bind(method)
            .bind(serde_json::to_vec(&payload).unwrap())
            .bind(&convo)
            .bind(due)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO federation_outbox \
                 (id,conversation_id,target_service_did,method,payload,next_attempt_at,created_at,updated_at) \
             VALUES($1,$2,$3,$4,$5,$6,$6,$6)",
        )
        .bind(&welcome_id)
        .bind(&convo)
        .bind(&target)
        .bind(DELIVER_WELCOME_NSID)
        .bind(&welcome_payload)
        .bind(due)
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            claim_due_heads(&pool, 10, None).await.unwrap().is_empty(),
            "a stream escaped while its bootstrap Welcome awaited handoff"
        );
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO outbound_queue (id,target_ds_did,target_endpoint,method,payload, \
                 convo_id,next_retry_at,created_at) VALUES($1,$2,'',$3,$4,$5,$6,$6)",
        )
        .bind(&welcome_id)
        .bind(&target)
        .bind(DELIVER_WELCOME_NSID)
        .bind(&welcome_payload)
        .bind(&convo)
        .bind(due)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query("UPDATE federation_outbox SET status='done',updated_at=$2 WHERE id=$1")
            .bind(&welcome_id)
            .bind(due)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        for expected in [
            DELIVER_WELCOME_NSID,
            DELIVER_TRANSPORT_CONTROL_ENTRY_NSID,
            DELIVER_MESSAGE_NSID,
        ] {
            let claimed = claim_due_heads(&pool, 10, None).await.unwrap();
            assert_eq!(claimed.len(), 1);
            assert_eq!(claimed[0].method, expected);
            assert!(
                mark_item_delivered(&pool, &claimed[0].id, claimed[0].claim_token)
                    .await
                    .unwrap()
            );
        }
    }

    async fn insert_due_message(
        pool: &PgPool,
        id: &str,
        convo: &str,
        seq: i64,
        due: DateTime<Utc>,
    ) {
        let payload =
            serde_json::to_vec(&serde_json::json!({"entryLocator": {"seq": seq}})).unwrap();
        sqlx::query(
            "INSERT INTO outbound_queue (id, target_ds_did, target_endpoint, method, payload, \
                 convo_id, next_retry_at, created_at) \
             VALUES ($1, 'did:web:ordered.example.com', '', $2, $3, $4, $5, $5)",
        )
        .bind(id)
        .bind(DELIVER_MESSAGE_NSID)
        .bind(payload)
        .bind(convo)
        .bind(due)
        .execute(pool)
        .await
        .unwrap();
    }

    /// Streams due at one instant claim, and so dispatch, in `(next_retry_at,
    /// id)` order whatever their rows' history. Retry resets here write the
    /// tied heads in reverse id order, their stream keys sort the same way, and
    /// the head due first holds the largest id: a tie broken by physical order,
    /// or claimed rows handed back in `RETURNING` order, fails. A claim takes
    /// only unclaimed heads (a locked head is skipped, its successor waits),
    /// and an expired lease re-claims the same order under a new token.
    #[tokio::test]
    async fn equal_deadline_streams_claim_in_deadline_then_id_order_across_reset_history() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(crate::sim_hooks::ManualDsClock::new(t0));
        crate::sim_hooks::scope_ds_clock(clock.clone(), async {
            let ids =
                |items: &[QueueItem]| items.iter().map(|item| item.id.clone()).collect::<Vec<_>>();
            // Four streams' heads, and a successor behind `item-a`.
            for (id, convo, seq) in [
                ("item-a", "stream-4", 1),
                ("item-b", "stream-3", 1),
                ("item-c", "stream-2", 1),
                ("item-d", "stream-1", 1),
                ("item-0", "stream-4", 2),
            ] {
                insert_due_message(&pool, id, convo, seq, t0).await;
            }
            let first = claim_due_heads(&pool, 10, None).await.unwrap();
            assert_eq!(ids(&first), ["item-a", "item-b", "item-c", "item-d"]);
            // Each fails at once and backs off one step, the last first: equal
            // deadlines, written in reverse id order.
            for item in first.iter().rev() {
                assert!(schedule_item_retry(
                    &pool,
                    &item.id,
                    item.claim_token,
                    1,
                    "transient",
                    backoff_delay(0),
                )
                .await
                .unwrap());
            }
            // A fifth stream falls due first, under the largest id, written last.
            insert_due_message(
                &pool,
                "item-z",
                "stream-5",
                1,
                t0 + chrono::TimeDelta::seconds(4),
            )
            .await;
            clock.advance(chrono::TimeDelta::seconds(5));
            let now = crate::sim_hooks::current_utc();

            // A rival claim locks the first two candidates...
            let mut rival = pool.begin().await.unwrap();
            let locked: Vec<(String,)> = sqlx::query_as(CLAIM_DUE_HEADS_SQL)
                .bind(2_i64)
                .bind(now)
                .bind(None::<&str>)
                .bind(None::<&str>)
                .bind(None::<&str>)
                .fetch_all(&mut *rival)
                .await
                .unwrap();
            assert_eq!(locked, [("item-z".to_owned(),), ("item-a".to_owned(),)]);
            // ...so a claim skips them, and `item-0` still waits behind `item-a`.
            let rest = claim_due_heads(&pool, 10, None).await.unwrap();
            assert_eq!(ids(&rest), ["item-b", "item-c", "item-d"]);
            rival.rollback().await.unwrap();
            let held = claim_due_heads(&pool, 10, None).await.unwrap();
            assert_eq!(ids(&held), ["item-z", "item-a"]);
            assert!(
                claim_due_heads(&pool, 10, None).await.unwrap().is_empty(),
                "every head is in flight"
            );

            // Each claim leases its heads for 120 s under one token of its own.
            let (h, r) = (held[0].claim_token, rest[0].claim_token);
            assert!(h.is_some() && r.is_some() && h != r);
            let lease = Some(now + chrono::TimeDelta::seconds(120));
            #[allow(clippy::type_complexity)]
            let leases: Vec<(String, String, Option<Uuid>, Option<DateTime<Utc>>)> =
                sqlx::query_as(
                    "SELECT id, status, claim_token, claim_expires_at FROM outbound_queue \
                     ORDER BY id",
                )
                .fetch_all(&pool)
                .await
                .unwrap();
            let in_flight = |id: &str, token| (id.to_owned(), "in_flight".to_owned(), token, lease);
            assert_eq!(
                leases,
                [
                    ("item-0".to_owned(), "pending".to_owned(), None, None),
                    in_flight("item-a", h),
                    in_flight("item-b", r),
                    in_flight("item-c", r),
                    in_flight("item-d", r),
                    in_flight("item-z", h),
                ]
            );

            // The leases expire together and reset every head once more.
            let queue = OutboundQueue::new(
                pool.clone(),
                AuthMiddleware::new(),
                Arc::new(DsResolver::new(
                    pool.clone(),
                    reqwest::Client::new(),
                    "did:web:self.example.com".to_string(),
                    "https://self.example.com".to_string(),
                    None,
                    3600,
                )),
            );
            clock.advance(chrono::TimeDelta::seconds(119));
            assert_eq!(queue.reclaim_stuck_in_flight().await.unwrap(), 0);
            clock.advance(chrono::TimeDelta::seconds(1));
            assert_eq!(queue.reclaim_stuck_in_flight().await.unwrap(), 5);
            let replayed = claim_due_heads(&pool, 10, None).await.unwrap();
            assert_eq!(
                ids(&replayed),
                ["item-z", "item-a", "item-b", "item-c", "item-d"]
            );
            let token = replayed[0].claim_token;
            assert!(replayed.iter().all(|item| item.claim_token == token));
            assert!(token != h && token != r);

            // An expired claim settles nothing; the live one frees `item-0`.
            assert!(!mark_item_delivered(&pool, "item-a", h).await.unwrap());
            assert!(mark_item_delivered(&pool, "item-a", token).await.unwrap());
            assert_eq!(
                ids(&claim_due_heads(&pool, 10, None).await.unwrap()),
                ["item-0"]
            );
        })
        .await;
    }
}
