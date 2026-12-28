//! Day-granular device activity stamps.
//!
//! `chat.devices.last_active_at` and `chat.device_entry_acks.updated_at` exist for
//! one purpose: the dormancy sweep that stops an abandoned device from stalling
//! ACK-based ciphertext pruning. Neither needs to say *when* in a day a device was
//! online, and a wall-clock stamp on every request turns the table into a
//! per-device online log for anyone who later reads the database. Writers therefore
//! store the UTC day only.

use chrono::{DateTime, Duration, DurationRound, Utc};
use moka::sync::Cache;
use sqlx::PgConnection;
use std::sync::LazyLock;
use uuid::Uuid;

const DAILY_ACTIVITY_CACHE_MAX_ENTRIES: u64 = 100_000;

/// Bounded in-process cache keyed by `(user_did, device_id, coarse_activity_day)`
/// so active devices execute the daily `UPDATE chat.devices SET last_active_at`
/// round-trip at most once per UTC day per server instance.
static DAILY_ACTIVITY_CACHE: LazyLock<Cache<(String, Uuid, DateTime<Utc>), ()>> =
    LazyLock::new(|| {
        Cache::builder()
            .max_capacity(DAILY_ACTIVITY_CACHE_MAX_ENTRIES)
            .time_to_live(std::time::Duration::from_secs(24 * 60 * 60))
            .build()
    });

/// Record that an active device was authenticated on the UTC day of `at`,
/// executing the `UPDATE chat.devices` round-trip at most once per
/// `(user_did, device_id, coarse_activity_day)` per server instance.
///
/// Returns `true` if a database `UPDATE` was executed, or `false` if skipped
/// via the in-process cache (or if the update failed).
pub(crate) async fn record_active_device_day(
    pool: &crate::storage::DbPool,
    user_did: &str,
    device_id: Uuid,
    at: DateTime<Utc>,
) -> bool {
    let day = coarse_activity_day(at);
    let key = (user_did.to_owned(), device_id, day);
    if DAILY_ACTIVITY_CACHE.get(&key).is_some() {
        return false;
    }
    let res = sqlx::query(
        "UPDATE chat.devices \
         SET last_active_at = $3, dormant_at = NULL \
         WHERE user_did = $1 AND device_id = $2 AND status = 'active' \
           AND (last_active_at IS DISTINCT FROM $3 OR dormant_at IS NOT NULL)",
    )
    .bind(user_did)
    .bind(device_id)
    .bind(day)
    .execute(pool)
    .await;
    if res.is_ok() {
        DAILY_ACTIVITY_CACHE.insert(key, ());
        true
    } else {
        false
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
    use super::coarse_activity_day;
    use chrono::{TimeZone, Utc};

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
}
