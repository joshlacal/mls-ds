//! Background expiry sweeper for the clean-chat protocol.
//!
//! Two clean-chat work families plus direct-request preparations/publications
//! terminalize on deterministic deadlines:
//!   * OPEN `chat.leaf_recovery_requests` past `expires_at` (~5 min TTL)
//!   * PENDING `chat.welcome_deliveries` past consumed KeyPackage `not_after`
//!   * C33 direct-request preparations and published requests (`30d` expiry)
//!   * sender-home outbound routes no pair coordinator answered (`1h`)
//!
//! It also deletes records nothing needs any more: one-use service-auth
//! admissions an hour after their token expired, and expired inventory sessions.

use std::{sync::Arc, time::Duration};

use tokio::time::interval;

use super::runtime::ChatRuntime;
use crate::chat_protocol::repository::expiry_sweep::{
    delete_expired_remote_lifecycle_state, delete_expired_service_auth_admissions,
    delete_unanswered_outbound_routes, due_leaf_recovery_targets, due_welcome_delivery_targets,
    reclaim_expired_device_inventory_sessions, reclaim_expired_inventory_sessions,
    sweep_one_welcome, ExpirySweepError, WelcomeSweepOutcome,
};
use crate::handlers::chat::recovery_scheduler::{expire_one, RecoveryExpiryServiceOutcome};
use crate::storage::DbPool;

const DEFAULT_SWEEP_INTERVAL_SECS: u64 = 60;
const DEFAULT_SWEEP_BATCH: i64 = 128;
/// Nearly every request records an admission, so these are deleted in larger
/// batches than other work: at most 20,000 a cycle, each batch in its own short
/// transaction.
const ADMISSION_BATCH: i64 = 1_000;
const ADMISSION_BATCHES_PER_CYCLE: usize = 20;
const INVENTORY_SESSION_BATCH: i32 = 100;

/// Sweep cadence and batch size, read once at worker start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChatExpirySweepConfig {
    pub interval_secs: u64,
    pub batch: i64,
}

impl Default for ChatExpirySweepConfig {
    fn default() -> Self {
        Self {
            interval_secs: DEFAULT_SWEEP_INTERVAL_SECS,
            batch: DEFAULT_SWEEP_BATCH,
        }
    }
}

impl ChatExpirySweepConfig {
    pub fn from_env() -> Self {
        let defaults = Self::default();
        Self {
            interval_secs: std::env::var("CHAT_EXPIRY_SWEEP_INTERVAL_SECS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 0)
                .unwrap_or(defaults.interval_secs),
            batch: std::env::var("CHAT_EXPIRY_SWEEP_BATCH")
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0)
                .unwrap_or(defaults.batch),
        }
    }
}

/// Per-cycle tallies, emitted as one structured log line per cycle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SweepCycleCounts {
    pub(crate) recovery_due: usize,
    pub(crate) recovery_expired: usize,
    pub(crate) recovery_retained: usize,
    pub(crate) recovery_errors: usize,
    pub(crate) welcome_due: usize,
    pub(crate) welcome_expired: usize,
    pub(crate) welcome_skipped: usize,
    pub(crate) welcome_errors: usize,
}

impl SweepCycleCounts {
    fn swept_anything(&self) -> bool {
        self.recovery_due > 0 || self.welcome_due > 0
    }

    fn had_errors(&self) -> bool {
        self.recovery_errors > 0 || self.welcome_errors > 0
    }
}

/// Run the clean-chat expiry sweeper until the process exits.
pub async fn run_chat_expiry_sweeper(pool: DbPool, runtime: Arc<ChatRuntime>) {
    if !runtime.cutover_enabled() {
        tracing::info!(
            "clean-chat expiry sweeper not running: CHAT_CUTOVER_ENABLED is off (no chat.* access)"
        );
        return;
    }
    let config = ChatExpirySweepConfig::from_env();
    tracing::info!(
        interval_secs = config.interval_secs,
        batch = config.batch,
        "clean-chat expiry sweeper started"
    );

    let mut timer = interval(Duration::from_secs(config.interval_secs));
    loop {
        timer.tick().await;
        let sequencer_did = runtime
            .self_ds_did()
            .unwrap_or_else(|| "did:web:localhost".to_owned());
        let counts = run_sweep_cycle_with_did(&pool, config, &sequencer_did, Some(&runtime)).await;
        if let Some(signer) = runtime.request_receipt_signer() {
            match crate::chat_protocol::repository::direct_request_preparation::expire_due_preparations(
                &pool,
                signer,
                config.batch,
            )
            .await
            {
                Ok(expired) if expired > 0 => {
                    tracing::info!(expired, "expired direct request preparations")
                }
                Ok(_) => {}
                Err(_) => tracing::warn!("direct request preparation expiry failed"),
            }
            match crate::chat_protocol::repository::expiry_sweep::expire_due_published_requests(
                &pool,
                signer,
                config.batch,
            )
            .await
            {
                Ok(expired) if expired > 0 => {
                    tracing::info!(expired, "expired published direct requests")
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "published direct request expiry failed"),
            }
        }
        match crate::chat_protocol::repository::expiry_sweep::prune_terminal_request_artifacts(
            &pool,
            config.batch,
        )
        .await
        {
            Ok(pruned) if pruned > 0 => {
                tracing::info!(pruned, "pruned terminal direct request artifacts")
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "terminal direct request artifact pruning failed"),
        }
        let now = crate::sim_hooks::current_utc();
        let retention = crate::config::ChatRetentionConfig::from_env();
        match crate::chat_protocol::repository::expiry_sweep::mark_inactive_devices(&pool, now)
            .await
        {
            Ok(marked) if marked > 0 => {
                tracing::info!(
                    marked,
                    dormant_after_hours = retention.device_dormant_after_hours,
                    "marked inactive devices dormant"
                )
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "device dormancy sweep failed"),
        }
        match crate::chat_protocol::repository::expiry_sweep::expire_abandoned_pending_devices(
            &pool,
            now,
            chrono::Duration::hours(retention.pending_device_expiry_hours),
            config.batch,
        )
        .await
        {
            Ok(outcome) => {
                for expired in &outcome.expired {
                    runtime.disconnect_device_ws(
                        &expired.user_did,
                        expired.device_id,
                        super::runtime::WsCloseReason::DeviceExpired,
                    );
                    runtime.spawn_post_commit_device_revoked(&pool, &expired.user_did);
                }
                if !outcome.expired.is_empty() {
                    runtime.notify_events();
                    tracing::info!(
                        expired = outcome.expired.len(),
                        expire_after_hours = retention.pending_device_expiry_hours,
                        "revoked abandoned pending devices"
                    );
                }
                if outcome.errors > 0 {
                    tracing::warn!(
                        errors = outcome.errors,
                        skipped = outcome.skipped,
                        "pending device expiry completed with errors"
                    );
                }
            }
            Err(error) => tracing::warn!(%error, "pending device expiry sweep failed"),
        }
        match crate::chat_protocol::repository::expiry_sweep::prune_expired_application_payloads(
            &pool, now,
        )
        .await
        {
            Ok(pruned) if pruned > 0 => {
                tracing::info!(
                    pruned,
                    ttl_hours = retention.application_payload_ttl_hours,
                    "pruned expired application payloads"
                )
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "application payload ceiling pruning failed"),
        }
        match crate::chat_protocol::repository::expiry_sweep::prune_expired_epoch_ratchet_trees(
            &pool,
            now,
            config.batch,
        )
        .await
        {
            Ok(pruned) if pruned > 0 => {
                tracing::info!(pruned, "pruned expired epoch ratchet trees")
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "epoch ratchet tree pruning failed"),
        }
        let _ = runtime.sse_state().prune_idle_channels().await;
        if counts.had_errors() {
            tracing::warn!(
                recovery_due = counts.recovery_due,
                recovery_expired = counts.recovery_expired,
                recovery_retained = counts.recovery_retained,
                recovery_errors = counts.recovery_errors,
                welcome_due = counts.welcome_due,
                welcome_expired = counts.welcome_expired,
                welcome_skipped = counts.welcome_skipped,
                welcome_errors = counts.welcome_errors,
                "clean-chat expiry sweep cycle completed with errors"
            );
        } else if counts.swept_anything() {
            tracing::info!(
                recovery_due = counts.recovery_due,
                recovery_expired = counts.recovery_expired,
                recovery_retained = counts.recovery_retained,
                welcome_due = counts.welcome_due,
                welcome_expired = counts.welcome_expired,
                welcome_skipped = counts.welcome_skipped,
                "clean-chat expiry sweep cycle completed"
            );
        } else {
            tracing::debug!("clean-chat expiry sweep cycle found nothing due");
        }
    }
}

// Retained for test/feature-gated surfaces (tests, test-support, or sim).
#[allow(dead_code)]
pub(crate) async fn run_sweep_cycle(
    pool: &DbPool,
    config: ChatExpirySweepConfig,
) -> SweepCycleCounts {
    let sequencer_did =
        crate::identity::service_did_base_opt().unwrap_or_else(|| "did:web:localhost".to_owned());
    run_sweep_cycle_with_did(pool, config, &sequencer_did, None).await
}

pub(crate) async fn run_sweep_cycle_with_did(
    pool: &DbPool,
    config: ChatExpirySweepConfig,
    sequencer_did: &str,
    runtime: Option<&ChatRuntime>,
) -> SweepCycleCounts {
    let mut counts = SweepCycleCounts::default();

    match due_leaf_recovery_targets(pool, config.batch).await {
        Ok(due) => {
            counts.recovery_due = due.len();
            for request in due {
                match expire_one(pool, request.recovery_request_id).await {
                    Ok(RecoveryExpiryServiceOutcome::Applied) => {
                        counts.recovery_expired += 1;
                        tracing::info!(
                            recovery_request_id = %request.recovery_request_id,
                            conversation_id = %crate::crypto::redact_for_log(&request.conversation_id.to_string()),
                            expires_at = %request.expires_at,
                            "clean-chat expiry sweeper expired an overdue leaf-recovery request"
                        );
                    }
                    Ok(RecoveryExpiryServiceOutcome::RetainedTerminal) => {
                        counts.recovery_retained += 1;
                    }
                    Err(error) => {
                        counts.recovery_errors += 1;
                        tracing::warn!(
                            recovery_request_id = %request.recovery_request_id,
                            conversation_id = %crate::crypto::redact_for_log(&request.conversation_id.to_string()),
                            error = ?error,
                            "clean-chat expiry sweeper could not expire a leaf-recovery request"
                        );
                    }
                }
            }
        }
        Err(error) => {
            counts.recovery_errors += 1;
            tracing::warn!(
                error = ?error,
                "clean-chat expiry sweeper could not enumerate due leaf-recovery requests"
            );
        }
    }

    match due_welcome_delivery_targets(pool, config.batch).await {
        Ok(due) => {
            counts.welcome_due = due.len();
            for (conversation_id, welcome_id, expires_at) in due {
                match sweep_one_welcome(pool, conversation_id, welcome_id).await {
                    Ok(WelcomeSweepOutcome::Expired) => {
                        counts.welcome_expired += 1;
                        tracing::info!(
                            welcome_id = %welcome_id,
                            conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()),
                            expires_at = %expires_at,
                            "clean-chat expiry sweeper expired an overdue Welcome delivery"
                        );
                    }
                    Ok(outcome) => {
                        counts.welcome_skipped += 1;
                        tracing::debug!(
                            welcome_id = %welcome_id,
                            conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()),
                            outcome = ?outcome,
                            "clean-chat expiry sweeper skipped a Welcome delivery"
                        );
                    }
                    Err(error) => {
                        counts.welcome_errors += 1;
                        tracing::warn!(
                            welcome_id = %welcome_id,
                            conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()),
                            error = ?error,
                            "clean-chat expiry sweeper could not expire a Welcome delivery"
                        );
                    }
                }
            }
        }
        Err(error) => {
            counts.welcome_errors += 1;
            tracing::warn!(
                error = ?error,
                "clean-chat expiry sweeper could not enumerate due Welcome deliveries"
            );
        }
    }

    let now = crate::sim_hooks::current_utc();
    match delete_unanswered_outbound_routes(pool, now, config.batch).await {
        Ok(deleted) if deleted > 0 => {
            tracing::info!(deleted, "deleted unanswered direct request routes")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "unanswered direct request route sweep failed"),
    }

    match delete_expired_remote_lifecycle_state(pool, now, config.batch).await {
        Ok(deleted) if deleted > 0 => {
            tracing::info!(deleted, "deleted expired remote lifecycle state")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "remote lifecycle expiry sweep failed"),
    }

    match drain_expired_admissions(pool, now).await {
        Ok(deleted) if deleted > 0 => {
            tracing::info!(deleted, "deleted expired service-auth admissions")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "service-auth admission sweep failed"),
    }

    match reclaim_expired_inventory_sessions(pool, INVENTORY_SESSION_BATCH).await {
        Ok(reclaimed) if reclaimed > 0 => {
            tracing::info!(reclaimed, "reclaimed expired inventory sessions")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "inventory session sweep failed"),
    }

    match reclaim_expired_device_inventory_sessions(pool, INVENTORY_SESSION_BATCH).await {
        Ok(reclaimed) if reclaimed > 0 => {
            tracing::info!(reclaimed, "reclaimed expired own-device inventory sessions")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "own-device inventory session sweep failed"),
    }

    match crate::chat_protocol::repository::invite_links::expire_due_invite_links(
        pool,
        sequencer_did,
        now,
        config.batch,
    )
    .await
    {
        Ok((expired, notifications)) if expired > 0 => {
            tracing::info!(expired, "expired overdue invite links and purged previews");
            if let Some(runtime) = runtime.filter(|_| !notifications.is_empty()) {
                super::invite_links::dispatch_join_request_events(
                    pool,
                    runtime,
                    sequencer_did,
                    notifications,
                    None,
                );
                runtime.notify_events();
            }
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(?error, "invite link expiry sweep failed"),
    }

    match crate::chat_protocol::repository::invite_links::cancel_join_requests_on_ended_links(
        pool,
        sequencer_did,
        now,
        config.batch,
    )
    .await
    {
        Ok(notifications) if !notifications.is_empty() => {
            tracing::info!(
                cancelled = notifications.len(),
                "cancelled join requests left on ended invite links"
            );
            if let Some(runtime) = runtime {
                super::invite_links::dispatch_join_request_events(
                    pool,
                    runtime,
                    sequencer_did,
                    notifications,
                    None,
                );
                runtime.notify_events();
            }
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(?error, "ended invite link join request sweep failed"),
    }

    match crate::chat_protocol::repository::invite_links::expire_due_join_requests(
        pool,
        now,
        config.batch,
    )
    .await
    {
        Ok(expired) if expired > 0 => {
            tracing::info!(expired, "expired overdue join requests and released KPs")
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(?error, "join request expiry sweep failed"),
    }

    counts
}

async fn drain_expired_admissions(
    pool: &DbPool,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<u64, ExpirySweepError> {
    let mut total = 0;
    for _ in 0..ADMISSION_BATCHES_PER_CYCLE {
        let deleted = delete_expired_service_auth_admissions(pool, now, ADMISSION_BATCH).await?;
        total += deleted;
        if deleted < ADMISSION_BATCH as u64 {
            break;
        }
    }
    Ok(total)
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use crate::sim_hooks::{scope_ds_clock, ManualDsClock};
    use chrono::{DateTime, Utc};
    use uuid::Uuid;

    /// One cycle of the worker deletes a sender-home route no pair coordinator
    /// answered once it is an hour old, and keeps an answered route however old
    /// and an unanswered route younger than an hour.
    #[tokio::test]
    async fn one_cycle_deletes_only_routes_left_unanswered_for_an_hour() {
        let database =
            crate::common::fresh_db::fresh_fully_migrated_db("chat_expiry_worker_").await;
        let pool = database.connect(2).await;
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let hour = chrono::Duration::hours(1);
        // An unanswered route binds its pair until 600 s after its prepare was
        // signed, here when it was recorded; an answered one binds permanently.
        let binding = chrono::Duration::seconds(600);
        let (stale, answered, younger) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let young = now - hour + chrono::Duration::milliseconds(1);
        for (request_id, created_at, answered_at, binding_expires_at) in [
            (stale, now - hour, None, Some(now - hour + binding)),
            (answered, now - hour * 2, Some(now - hour * 2), None),
            (younger, young, None, Some(young + binding)),
        ] {
            sqlx::query(
                "INSERT INTO chat.direct_request_outbound_routes (request_id, actor_did, \
                     actor_device_id, recipient_did, coordinator_did, created_at, answered_at, \
                     binding_expires_at) \
                 VALUES ($1, 'did:web:sender.example.com', $2, 'did:web:recipient.example.com', \
                     'did:web:coordinator.example.com', $3, $4, $5)",
            )
            .bind(request_id)
            .bind(Uuid::new_v4())
            .bind(created_at)
            .bind(answered_at)
            .bind(binding_expires_at)
            .execute(&pool)
            .await
            .unwrap();
        }

        let clock = Arc::new(ManualDsClock::new(now));
        let config = ChatExpirySweepConfig::default();
        scope_ds_clock(clock, run_sweep_cycle(&pool, config)).await;

        let kept: Vec<Uuid> = sqlx::query_scalar(
            "SELECT request_id FROM chat.direct_request_outbound_routes ORDER BY created_at",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(kept, [answered, younger]);
    }

    /// Record `count` accepted service-auth tokens that expired at `token_exp`,
    /// with ids `{label}-1` to `{label}-{count}`.
    async fn record_admissions(
        pool: &DbPool,
        label: &str,
        count: i32,
        token_exp: DateTime<Utc>,
    ) -> Result<u64, sqlx::Error> {
        sqlx::query(
            "INSERT INTO chat.service_auth_admissions (admission_id, issuer_did, endpoint_nsid, \
                 device_id, jti_sha256, token_sha256, token_iat, token_exp, consumed_at) \
             SELECT gen_random_uuid(), 'did:web:sender.example.com', \
                    'blue.catbird.chat.getEntries', gen_random_uuid(), \
                    sha256(convert_to($1 || '-' || n, 'UTF8')), \
                    sha256(convert_to('token-' || $1 || '-' || n, 'UTF8')), \
                    $3 - INTERVAL '60 seconds', $3, $3 - INTERVAL '59 seconds' \
               FROM generate_series(1, $2) AS n",
        )
        .bind(label)
        .bind(count)
        .bind(token_exp)
        .execute(pool)
        .await
        .map(|result| result.rows_affected())
    }

    async fn admission_expiries(pool: &DbPool) -> Vec<DateTime<Utc>> {
        sqlx::query_scalar("SELECT token_exp FROM chat.service_auth_admissions ORDER BY token_exp")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    /// One cycle of the worker forgets a service-auth token an hour after it
    /// expired. A younger record stays, and its token is still refused twice.
    #[tokio::test]
    async fn one_cycle_deletes_only_admissions_expired_for_an_hour() {
        let database =
            crate::common::fresh_db::fresh_fully_migrated_db("chat_expiry_worker_").await;
        let pool = database.connect(2).await;
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let hour = chrono::Duration::hours(1);
        let just_kept = now - hour + chrono::Duration::milliseconds(1);
        let live = now + chrono::Duration::seconds(30);
        for (label, token_exp) in [
            ("old", now - hour),
            ("just-kept", just_kept),
            ("live", live),
        ] {
            record_admissions(&pool, label, 1, token_exp).await.unwrap();
        }

        let clock = Arc::new(ManualDsClock::new(now));
        let config = ChatExpirySweepConfig::default();
        scope_ds_clock(clock, run_sweep_cycle(&pool, config)).await;

        assert_eq!(admission_expiries(&pool).await, [just_kept, live]);
        let replay = record_admissions(&pool, "live", 1, live).await.unwrap_err();
        assert_eq!(
            replay
                .as_database_error()
                .and_then(|error| error.constraint()),
            Some("service_auth_admissions_jti_once")
        );
    }

    /// A backlog drains over several cycles: each one deletes the oldest
    /// records, up to its ceiling, whatever `CHAT_EXPIRY_SWEEP_BATCH` says.
    #[tokio::test]
    async fn a_cycle_drains_an_admission_backlog_up_to_its_ceiling() {
        let database =
            crate::common::fresh_db::fresh_fully_migrated_db("chat_expiry_worker_").await;
        let pool = database.connect(2).await;
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let oldest = now - chrono::Duration::days(2);
        let newest = now - chrono::Duration::days(1);
        record_admissions(&pool, "newest", 1, newest).await.unwrap();
        record_admissions(&pool, "oldest", 20_000, oldest)
            .await
            .unwrap();

        let clock = Arc::new(ManualDsClock::new(now));
        let config = ChatExpirySweepConfig::default();
        scope_ds_clock(clock.clone(), run_sweep_cycle(&pool, config)).await;
        assert_eq!(admission_expiries(&pool).await, [newest]);

        scope_ds_clock(clock, run_sweep_cycle(&pool, config)).await;
        assert!(admission_expiries(&pool).await.is_empty());
    }
}
