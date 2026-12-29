//! Day-granular device activity stamps.
//!
//! `chat.devices.last_active_at` and `chat.device_entry_acks.updated_at` exist for
//! one purpose: the dormancy sweep that stops an abandoned device from stalling
//! ACK-based ciphertext pruning. Neither needs to say *when* in a day a device was
//! online, and a wall-clock stamp on every request turns the table into a
//! per-device online log for anyone who later reads the database. Writers therefore
//! store the UTC day only.

use chrono::{DateTime, Duration, DurationRound, Utc};
use moka::future::Cache;
use sqlx::PgConnection;
use std::future::Future;
use std::sync::LazyLock;
use uuid::Uuid;

const DAILY_ACTIVITY_CACHE_MAX_ENTRIES: u64 = 100_000;

type DailyActivityKey = (String, Uuid, DateTime<Utc>);

/// Bounded in-process cache keyed by `(user_did, device_id, coarse_activity_day)`
/// that deduplicates daily `UPDATE chat.devices SET last_active_at` round-trips
/// within a server instance.
///
/// Uses `moka::future::Cache::try_get_with` so overlapping first requests for
/// the same `(user_did, device_id, coarse_activity_day)` coalesce onto a single
/// in-flight database `UPDATE`, while unrelated devices or days execute
/// concurrently without serializing on one another.
///
/// Limits:
/// - **Per-process scope**: Each server instance maintains its own cache, and a
///   process restart starts cold.
/// - **Bounded capacity & eviction**: Capped at `DAILY_ACTIVITY_CACHE_MAX_ENTRIES`
///   (100,000 entries) with a 24-hour TTL. If distinct active device-days on one
///   instance exceed capacity within a UTC day, eviction can cause a subsequent
///   request for an evicted key to execute another idempotent `UPDATE` round-trip.
/// - **Retry after failure**: Failed `UPDATE` attempts are not cached, so a
///   subsequent request retries the database write.
/// - **Dormancy wake-up**: `mark_inactive_devices` evicts newly dormant devices
///   from this cache, and callers that observe `dormant_at IS NOT NULL` on the
///   locked `chat.devices` row force-refresh the entry so the next valid device
///   request always clears `dormant_at` even if the same UTC day was cached
///   before dormancy (or marked dormant by another process).
static DAILY_ACTIVITY_CACHE: LazyLock<Cache<DailyActivityKey, ()>> = LazyLock::new(|| {
    Cache::builder()
        .max_capacity(DAILY_ACTIVITY_CACHE_MAX_ENTRIES)
        .time_to_live(std::time::Duration::from_secs(24 * 60 * 60))
        .build()
});

async fn record_active_device_day_with<F, Fut, E>(
    cache: &Cache<DailyActivityKey, ()>,
    user_did: &str,
    device_id: Uuid,
    at: DateTime<Utc>,
    force_refresh: bool,
    update: F,
) -> bool
where
    F: FnOnce(DateTime<Utc>) -> Fut,
    Fut: Future<Output = Result<(), E>>,
    E: Send + Sync + 'static,
{
    let day = coarse_activity_day(at);
    let key = (user_did.to_owned(), device_id, day);
    if force_refresh {
        cache.invalidate(&key).await;
    }
    let mut executed = false;
    let res = cache
        .try_get_with(key, async {
            update(day).await?;
            executed = true;
            Ok::<(), E>(())
        })
        .await;
    res.is_ok() && executed
}

/// Record that an active device was authenticated on the UTC day of `at`,
/// coalescing overlapping first requests for the same
/// `(user_did, device_id, coarse_activity_day)` and skipping subsequent
/// `UPDATE chat.devices` round-trips while the key remains resident in the
/// bounded in-process cache.
///
/// When `device_is_dormant` is `true` (observed on the locked `chat.devices`
/// row), any warm cache entry for `(user_did, device_id, coarse_activity_day)`
/// is invalidated first so the wake-up `UPDATE` always executes and clears
/// `dormant_at`.
///
/// Unrelated devices or UTC days run concurrently without serializing on each
/// other. Failed updates are not cached so subsequent requests retry. Because
/// the cache is process-local, bounded to 100,000 entries, and expires entries
/// after 24 hours, cache eviction, process restarts, or multi-instance routing
/// can still cause an additional idempotent `UPDATE` round-trip.
///
/// Returns `true` for the call that executed and succeeded on the database
/// `UPDATE`, or `false` if skipped via the in-process cache, coalesced onto an
/// in-flight update for the same key, or if the update failed.
pub(crate) async fn record_active_device_day_for_state(
    pool: &sqlx::PgPool,
    user_did: &str,
    device_id: Uuid,
    at: DateTime<Utc>,
    device_is_dormant: bool,
) -> bool {
    record_active_device_day_with(
        &DAILY_ACTIVITY_CACHE,
        user_did,
        device_id,
        at,
        device_is_dormant,
        |day| async move {
            sqlx::query(
                "UPDATE chat.devices \
             SET last_active_at = $3, dormant_at = NULL \
             WHERE user_did = $1 AND device_id = $2 AND status = 'active' \
               AND (last_active_at IS DISTINCT FROM $3 OR dormant_at IS NOT NULL)",
            )
            .bind(user_did)
            .bind(device_id)
            .bind(day)
            .execute(pool)
            .await
            .map(|_| ())
        },
    )
    .await
}

/// Record that a non-dormant active device was authenticated on the UTC day of
/// `at`. See [`record_active_device_day_for_state`] for dormancy wake-up
/// semantics.
#[cfg(test)]
pub(crate) async fn record_active_device_day(
    pool: &sqlx::PgPool,
    user_did: &str,
    device_id: Uuid,
    at: DateTime<Utc>,
) -> bool {
    record_active_device_day_for_state(pool, user_did, device_id, at, false).await
}

/// Evict cached daily-activity entries for devices that just transitioned to
/// dormancy so the next authenticated read or signed operation wakes them up
/// even if the cache already held the same UTC day.
pub(crate) async fn invalidate_dormant_devices(devices: &[(String, Uuid)], at: DateTime<Utc>) {
    let sweep_day = coarse_activity_day(at);
    let now_day = coarse_activity_day(Utc::now());
    for (user_did, device_id) in devices {
        DAILY_ACTIVITY_CACHE
            .invalidate(&(user_did.clone(), *device_id, sweep_day))
            .await;
        if now_day != sweep_day {
            DAILY_ACTIVITY_CACHE
                .invalidate(&(user_did.clone(), *device_id, now_day))
                .await;
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn clear_daily_activity_cache() {
    DAILY_ACTIVITY_CACHE.invalidate_all();
}

/// Truncate `instant` to the start of its UTC day.
///
/// Every writer of a device activity or ACK timestamp binds this value, never the
/// raw request instant.
pub fn coarse_activity_day(instant: DateTime<Utc>) -> DateTime<Utc> {
    instant.duration_trunc(Duration::days(1)).unwrap_or(instant)
}

/// The deny window when all local siblings are dormant or absent: a pending
/// device without a recovery secret may promote itself (as `unattested`) only
/// after its sibling-visible pending notice is this many hours old.
pub const PENDING_DEVICE_HOLD_FLOOR_HOURS: i64 = 1;

/// The deny window when at least one active, non-dormant local sibling exists:
/// unproven genesis ("Start fresh") requires a full 24-hour sibling-visible
/// deny window so active siblings can detect and revoke an unauthorized device.
pub const PENDING_DEVICE_ACTIVE_SIBLING_HOLD_FLOOR_HOURS: i64 = 24;

/// Recovery promotion hold (in hours) when all local siblings are dormant or
/// absent. Operators may extend the hold via `CHAT_PENDING_DEVICE_HOLD_HOURS`,
/// but cannot shorten below the 1-hour security floor.
pub fn pending_device_hold_hours() -> i64 {
    std::env::var("CHAT_PENDING_DEVICE_HOLD_HOURS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= PENDING_DEVICE_HOLD_FLOOR_HOURS)
        .unwrap_or(PENDING_DEVICE_HOLD_FLOOR_HOURS)
}

/// Recovery promotion hold (in hours) when any active, non-dormant local
/// sibling exists. Operators may extend via
/// `CHAT_PENDING_DEVICE_ACTIVE_SIBLING_HOLD_HOURS` (or a larger
/// `CHAT_PENDING_DEVICE_HOLD_HOURS`), but cannot shorten below the 24-hour
/// security floor.
pub fn pending_device_active_sibling_hold_hours() -> i64 {
    let base = pending_device_hold_hours().max(PENDING_DEVICE_ACTIVE_SIBLING_HOLD_FLOOR_HOURS);
    std::env::var("CHAT_PENDING_DEVICE_ACTIVE_SIBLING_HOLD_HOURS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= PENDING_DEVICE_ACTIVE_SIBLING_HOLD_FLOOR_HOURS)
        .unwrap_or(base)
        .max(base)
}

/// A `pending_approval` device that no sibling approved and that was never
/// promoted is revoked by the expiry sweep after this many hours without
/// activity. Pending devices do not stamp activity on authentication, so in
/// practice the window runs from enrollment.
pub const PENDING_DEVICE_EXPIRY_DEFAULT_HOURS: i64 = 7 * 24;

/// The expiry window always leaves a full day after the longest recovery-promotion
/// hold, so a device can never be expired before its owner could promote it.
pub const PENDING_DEVICE_EXPIRY_HOLD_MARGIN_HOURS: i64 = 24;

/// Hours an abandoned pending device waits before the sweep revokes it, from
/// `CHAT_PENDING_DEVICE_EXPIRY_HOURS`. A missing, unparsable or non-positive
/// value falls back to seven days; any value is raised to the active-sibling
/// recovery hold plus one day.
pub fn pending_device_expiry_hours() -> i64 {
    let floor =
        pending_device_active_sibling_hold_hours() + PENDING_DEVICE_EXPIRY_HOLD_MARGIN_HOURS;
    std::env::var("CHAT_PENDING_DEVICE_EXPIRY_HOURS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(PENDING_DEVICE_EXPIRY_DEFAULT_HOURS)
        .max(floor)
}

/// A successfully device-signed Labyrinth request is activity even when the
/// device uses no chat endpoint. Wake only a still-active device, and retain the
/// same coarse UTC-day privacy bound as chat reads and ACKs. Callers must invoke
/// this only AFTER verifying the device signature.
pub async fn mark_authenticated_labyrinth_activity(
    conn: &mut PgConnection,
    did: &str,
    device_id: Uuid,
    at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let day = coarse_activity_day(at);
    sqlx::query(
        "UPDATE chat.devices \
            SET last_active_at = GREATEST(last_active_at, $3), dormant_at = NULL \
          WHERE user_did = $1 AND device_id = $2 \
            AND status = 'active' AND revoked_at IS NULL \
            AND (last_active_at < $3 OR dormant_at IS NOT NULL)",
    )
    .bind(did)
    .bind(device_id)
    .bind(day)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{coarse_activity_day, record_active_device_day_with, DailyActivityKey};
    use chrono::{Duration, TimeZone, Utc};
    use moka::future::Cache;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::sync::Notify;
    use uuid::Uuid;

    #[test]
    fn truncates_to_the_utc_day_start() {
        let instant = Utc.with_ymd_and_hms(2026, 11, 9, 23, 59, 58).unwrap()
            + chrono::Duration::milliseconds(321);
        assert_eq!(
            coarse_activity_day(instant),
            Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 0).unwrap()
        );
    }

    #[test]
    fn is_idempotent_and_stable_within_one_day() {
        let morning = Utc.with_ymd_and_hms(2026, 11, 9, 0, 0, 1).unwrap();
        let evening = Utc.with_ymd_and_hms(2026, 11, 9, 22, 0, 0).unwrap();
        assert_eq!(coarse_activity_day(morning), coarse_activity_day(evening));
        assert_eq!(
            coarse_activity_day(coarse_activity_day(evening)),
            coarse_activity_day(evening)
        );
    }

    #[tokio::test]
    async fn coalesces_overlapping_first_requests_and_retries_after_failure() {
        let cache: Arc<Cache<DailyActivityKey, ()>> = Arc::new(
            Cache::builder()
                .max_capacity(64)
                .time_to_live(std::time::Duration::from_secs(24 * 60 * 60))
                .build(),
        );
        let did = "did:plc:coalesce-test";
        let device_id = Uuid::new_v4();
        let day1 = Utc.with_ymd_and_hms(2026, 11, 9, 12, 0, 0).unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));

        // Wave 1: 4 overlapping first requests where the single attempted update fails.
        let started_fail = Arc::new(Notify::new());
        let release_fail = Arc::new(Notify::new());
        let mut fail_tasks = Vec::new();
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            let attempts = Arc::clone(&attempts);
            let started = Arc::clone(&started_fail);
            let release = Arc::clone(&release_fail);
            fail_tasks.push(tokio::spawn(async move {
                record_active_device_day_with(&cache, did, device_id, day1, false, |_| async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    release.notified().await;
                    Err::<(), &'static str>("simulated transient db error")
                })
                .await
            }));
        }
        started_fail.notified().await;
        // Let the other tasks attach to the in-flight waiter.
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        release_fail.notify_waiters();
        for task in fail_tasks {
            assert!(!task.await.expect("failed wave task"));
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "overlapping failed first requests must attempt only one update"
        );

        // Wave 2: 4 overlapping retry requests after failure; exactly one updates and caches.
        let started_ok = Arc::new(Notify::new());
        let release_ok = Arc::new(Notify::new());
        let mut retry_tasks = Vec::new();
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            let attempts = Arc::clone(&attempts);
            let started = Arc::clone(&started_ok);
            let release = Arc::clone(&release_ok);
            retry_tasks.push(tokio::spawn(async move {
                record_active_device_day_with(&cache, did, device_id, day1, false, |_| async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    release.notified().await;
                    Ok::<(), &'static str>(())
                })
                .await
            }));
        }
        started_ok.notified().await;
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        release_ok.notify_waiters();
        let mut executed_count = 0usize;
        for task in retry_tasks {
            if task.await.expect("retry wave task") {
                executed_count += 1;
            }
        }
        assert_eq!(executed_count, 1);
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "overlapping retry requests must attempt only one update"
        );

        // Subsequent request on same UTC day hits the cache without running the updater.
        let hit = record_active_device_day_with(&cache, did, device_id, day1, false, |_| async {
            attempts.fetch_add(1, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })
        .await;
        assert!(!hit);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        // If the device transitioned to dormant on the same UTC day, force_refresh
        // bypasses the warm cache entry and runs the wake-up update, then re-caches.
        let woke = record_active_device_day_with(&cache, did, device_id, day1, true, |_| async {
            attempts.fetch_add(1, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })
        .await;
        assert!(woke);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Subsequent non-dormant request on the same UTC day hits the cache again.
        let after_wake =
            record_active_device_day_with(&cache, did, device_id, day1, false, |_| async {
                attempts.fetch_add(1, Ordering::SeqCst);
                Ok::<(), &'static str>(())
            })
            .await;
        assert!(!after_wake);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // Next UTC day runs a fresh update.
        let day2 = day1 + Duration::days(1);
        let next_day =
            record_active_device_day_with(&cache, did, device_id, day2, false, |_| async {
                attempts.fetch_add(1, Ordering::SeqCst);
                Ok::<(), &'static str>(())
            })
            .await;
        assert!(next_day);
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn unrelated_devices_do_not_serialize() {
        let cache: Arc<Cache<DailyActivityKey, ()>> = Arc::new(
            Cache::builder()
                .max_capacity(64)
                .time_to_live(std::time::Duration::from_secs(24 * 60 * 60))
                .build(),
        );
        let day = Utc.with_ymd_and_hms(2026, 11, 9, 12, 0, 0).unwrap();
        let device_a = Uuid::new_v4();
        let device_b = Uuid::new_v4();

        let started_a = Arc::new(Notify::new());
        let release_a = Arc::new(Notify::new());
        let task_a = {
            let cache = Arc::clone(&cache);
            let started = Arc::clone(&started_a);
            let release = Arc::clone(&release_a);
            tokio::spawn(async move {
                record_active_device_day_with(
                    &cache,
                    "did:plc:device-a",
                    device_a,
                    day,
                    false,
                    |_| async move {
                        started.notify_one();
                        release.notified().await;
                        Ok::<(), &'static str>(())
                    },
                )
                .await
            })
        };

        started_a.notified().await;

        let device_b_ran = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            record_active_device_day_with(
                &cache,
                "did:plc:device-b",
                device_b,
                day,
                false,
                |_| async { Ok::<(), &'static str>(()) },
            ),
        )
        .await
        .expect("unrelated device must not block on device A");
        assert!(device_b_ran);
        assert!(!task_a.is_finished());

        release_a.notify_one();
        assert!(task_a.await.expect("device A task"));
    }
}
