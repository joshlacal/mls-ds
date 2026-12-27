//! Retention for the clean-slate `labyrinth` directory (`purgeMailbox`, `deleteAccountData`,
//! and 7-day idempotency GC on `partridge.operations`).

use chrono::{DateTime, Duration, Utc};
use sqlx::PgConnection;

use crate::labyrinth::error::{LabyrinthError, LabyrinthResult};
use crate::storage::DbPool;

pub use crate::account_erasure::{
    delete_account_data_with_conversations, delete_account_data_with_evidence, purge_account,
    purge_account_with_recovery, resolve_c33_peer_homes, sequence_account_deleted_entry,
};
#[cfg(any(test, feature = "test-support"))]
pub use crate::account_erasure::delete_account_data_with_fixture_authority;

/// Idempotency records in `partridge.operations` are kept for 7 days.
pub const OPERATION_RETENTION_DAYS: i64 = 7;

/// `purgeMailbox`: raise `partridge.epoch_head_floors` to `MAX(epoch_number)` and delete
/// `partridge.epoch_heads` for `did` so any reset must restart strictly at `floor + 1` (`L-F01`).
pub async fn purge_mailbox(conn: &mut PgConnection, did: &str) -> LabyrinthResult<u64> {
    super::advisory_lock(conn, &format!("partridge.epoch_heads:{did}")).await?;
    sqlx::query("SELECT partridge.purge_mailbox($1)")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    let floor: Option<i64> = sqlx::query_scalar(
        "SELECT max_epoch_number FROM partridge.epoch_head_floors WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(&mut *conn)
    .await?;
    match floor {
        None => Ok(0),
        Some(floor) => u64::try_from(floor)
            .ok()
            .and_then(|floor| floor.checked_add(1))
            .ok_or_else(LabyrinthError::internal),
    }
}

/// Counts removed by one retention GC pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcCounts {
    pub operations: i64,
    pub account_deletion_receipts: i64,
}

/// Expire `partridge.operations` and `chat.account_deletion_receipts` older than
/// [`OPERATION_RETENTION_DAYS`], up to `batch` rows of each.
pub async fn run_gc(pool: &DbPool, now: DateTime<Utc>, batch: i32) -> LabyrinthResult<GcCounts> {
    let mut tx = pool.begin().await?;
    let operations: i32 = sqlx::query_scalar("SELECT partridge.gc_operations($1, $2)")
        .bind(now - Duration::days(OPERATION_RETENTION_DAYS))
        .bind(batch)
        .fetch_one(&mut *tx)
        .await?;
    let receipts = sqlx::query(
        "DELETE FROM chat.account_deletion_receipts
          WHERE ctid IN (
            SELECT ctid FROM chat.account_deletion_receipts
             WHERE created_at < $1
             ORDER BY created_at
             LIMIT $2
             FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - Duration::days(OPERATION_RETENTION_DAYS))
    .bind(i64::from(batch))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(GcCounts {
        operations: i64::from(operations),
        account_deletion_receipts: i64::try_from(receipts.rows_affected()).unwrap_or(i64::MAX),
    })
}

/// Run [`run_gc`] every `interval` for the life of the process.
pub async fn gc_worker(pool: DbPool, interval: std::time::Duration) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        match run_gc(&pool, Utc::now(), 500).await {
            Ok(counts) if counts != GcCounts::default() => {
                tracing::info!(?counts, "labyrinth retention pass");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "labyrinth retention pass failed"),
        }
    }
}
