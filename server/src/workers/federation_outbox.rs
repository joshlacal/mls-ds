//! Phase 3 — federation outbox worker.
//!
//! Drains `federation_outbox` rows that the chokepoint wrote in the same
//! Postgres tx as a `delivery_events` INSERT. Each row represents one
//! "this delivery event must be replayed to peer DS X" job.
//!
//! Federation in this plan is intentionally limited: this plan does NOT
//! redesign federated routing or remote sequencer ownership (see
//! locked-decision #2 in `docs/plans (let-me-look-at-abstract-castle.md)`).
//! We persist the rows so the outbox is the durable source of truth, and
//! ship a placeholder dispatcher that logs + marks `done`. Hooking the
//! dispatcher to the existing `federation/outbound.rs` queue is a
//! follow-up — the chokepoint contract is unchanged.
//!
//! ## Why a stub dispatcher
//!
//! The plan acceptance test only requires:
//! "SIGKILL after `delivery_event` commits but before fanout — outbox
//! worker completes the fanout on restart."
//!
//! That test is satisfied by the *worker* completing the row, not by the
//! row reaching a real federation peer. The actual peer dispatch already
//! has its own queue (`federation::outbound::OutboundQueue`); wiring the
//! outbox to that queue is straightforward but out of scope here. We
//! mark the dispatch path with TODO(phase-3-federation-wire) so it shows
//! up in `git grep`.

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgPool};
use tokio::time::interval;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use super::{
    maintain_federation_outbox_partitions, record_failure, try_reclaim, CLAIM_BATCH_SIZE,
    DEAD_ROWS_MAX_AGE, PARTITION_MAINTENANCE_INTERVAL, POLL_INTERVAL,
};
use crate::chat_protocol::repository::delivery::QUEUED_COPY_OF_PRUNED_ENTRY_SQL;
use crate::federation::FederationError;
use crate::identity::canonical_did;
const TABLE_NAME: &str = "federation_outbox";

#[derive(Debug, Clone, FromRow)]
pub struct FederationOutboxRow {
    pub id: String,
    pub conversation_id: String,
    pub delivery_event_id: Option<String>,
    pub target_service_did: String,
    pub method: String,
    pub payload: Vec<u8>,
    pub payload_sha256: Option<Vec<u8>>,
    pub envelope_version: i32,
    pub attempts: i32,
    pub created_at: DateTime<Utc>,
    pub claim_token: Option<Uuid>,
}
/// Worker entry point. Spawned at server startup from `main.rs`.
///
/// Claims work every [`POLL_INTERVAL`] and maintains monthly terminal-history
/// partitions every [`PARTITION_MAINTENANCE_INTERVAL`].
pub async fn run_federation_outbox_worker(pool: PgPool) {
    info!(
        poll_interval_secs = POLL_INTERVAL.as_secs(),
        batch_size = CLAIM_BATCH_SIZE,
        "starting federation_outbox worker"
    );

    let mut ticker = interval(POLL_INTERVAL);
    let mut maintenance = interval(PARTITION_MAINTENANCE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if let Err(e) = process_federation_outbox_tick(&pool, CLAIM_BATCH_SIZE).await {
                    error!(error = ?e, "federation_outbox: claim batch failed");
                }
            }
            _ = maintenance.tick() => {
                match maintain_federation_outbox_partitions(&pool, DEAD_ROWS_MAX_AGE).await {
                    Ok(n) if n > 0 => info!(
                        partitions_dropped = n,
                        "federation_outbox: dropped expired terminal-history partitions"
                    ),
                    Ok(_) => {}
                    Err(e) => error!(
                        error = ?e,
                        "federation_outbox: partition maintenance failed"
                    ),
                }
            }
        }
    }
}

/// Execute one production `federation_outbox` handoff iteration:
/// reclaim stuck `in_flight` leases, claim up to `limit` due `pending` rows,
/// and atomically hand accepted rows off to `outbound_queue` in one batched
/// transaction (recording retry backoff or `dead` separately for rejected or
/// cap-exceeded rows without rolling back accepted rows).
pub async fn process_federation_outbox_tick(
    pool: &PgPool,
    limit: i64,
) -> Result<usize, sqlx::Error> {
    let (per_peer_cap, per_convo_cap) = crate::federation::queue::current_pending_caps_from_env();
    process_federation_outbox_tick_with_caps(pool, limit, per_peer_cap, per_convo_cap).await
}

async fn process_federation_outbox_tick_with_caps(
    pool: &PgPool,
    limit: i64,
    per_peer_cap: i64,
    per_convo_cap: i64,
) -> Result<usize, sqlx::Error> {
    try_reclaim(pool, TABLE_NAME).await;
    let claimed = claim_due_rows(pool, limit).await?;
    if claimed.is_empty() {
        return Ok(0);
    }

    debug!(count = claimed.len(), "federation_outbox: claimed batch");
    let count = claimed.len();

    let outcome = match handoff_batch_to_outbound_queue_with_caps(
        pool,
        &claimed,
        per_peer_cap,
        per_convo_cap,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            log_batch_db_error("handoff_batch", count, &e);
            let err_msg = format!("{e:#}");
            for row in &claimed {
                record_handoff_failure(pool, row, &err_msg, false).await;
            }
            return Ok(count);
        }
    };

    for row in &outcome.accepted {
        debug!(
            row_id = %row.id,
            target_did = %crate::crypto::redact_for_log(&row.target_service_did),
            method = %row.method,
            "federation_outbox: atomic handoff completed, source marked done"
        );
    }

    for row in outcome.deferred {
        release_deferred_row(pool, row).await;
    }

    for (row, err) in outcome.rejected {
        let err_msg = format!("{err:#}");
        // A peer-policy denial is permanent. This DS's own storage
        // failing, or the peer's queue being full now, decided
        // nothing: the job is retried however long that takes.
        let permanent = !(err.is_retryable()
            || matches!(
                err,
                FederationError::OutboundQueuePeerCapExceeded { .. }
                    | FederationError::OutboundQueueConvoPeerCapExceeded { .. }
            ));
        record_handoff_failure(pool, row, &err_msg, permanent).await;
    }

    Ok(count)
}

async fn record_handoff_failure(
    pool: &PgPool,
    row: &FederationOutboxRow,
    err_msg: &str,
    permanent: bool,
) {
    match record_failure(
        pool,
        TABLE_NAME,
        &row.id,
        row.claim_token,
        row.attempts,
        err_msg,
        permanent,
    )
    .await
    {
        Ok(stored_status) => {
            warn!(
                row_id = %row.id,
                target_did = %crate::crypto::redact_for_log(&row.target_service_did),
                attempts = row.attempts + 1,
                stored_status,
                error_tag = %crate::crypto::redact_for_log(err_msg),
                "federation_outbox: handoff failed; row transitioned"
            );
        }
        Err(db_err) => {
            error!(
                row_id = %row.id,
                error = ?db_err,
                "federation_outbox: record_failure DB write failed"
            );
        }
    }
}

struct BatchHandoffOutcome<'a> {
    accepted: Vec<&'a FederationOutboxRow>,
    rejected: Vec<(&'a FederationOutboxRow, FederationError)>,
    /// Not attempted: the peer's admission lock was taken, or an earlier row of
    /// the same stream is still waiting for it.
    deferred: Vec<&'a FederationOutboxRow>,
}

/// The claimed rows with each stream's own rows oldest first, in the places that
/// stream held. A deferred row comes due after newer ones, and must still be
/// first to the remaining capacity.
fn in_stream_order(rows: &[FederationOutboxRow]) -> Vec<&FederationOutboxRow> {
    let stream = |row: &FederationOutboxRow| {
        (
            row.conversation_id.clone(),
            canonical_did(&row.target_service_did).to_string(),
        )
    };
    let mut streams: HashMap<(String, String), Vec<&FederationOutboxRow>> = HashMap::new();
    for row in rows {
        streams.entry(stream(row)).or_default().push(row);
    }
    for queued in streams.values_mut() {
        // Newest first, so that `pop` yields the oldest.
        queued.sort_by(|a, b| (b.created_at, &b.id).cmp(&(a.created_at, &a.id)));
    }
    rows.iter()
        .filter_map(|row| streams.get_mut(&stream(row)).and_then(Vec::pop))
        .collect()
}

/// How long a row waits after finding its peer's admission lock taken.
const PEER_BUSY_RETRY: std::time::Duration = std::time::Duration::from_secs(2);
/// `last_error` of a deferred row. Later rows of its stream wait behind it.
const PEER_BUSY_MARKER: &str = "outbound peer admission busy";

/// Format a `sqlx::Error` into operator-readable fields without leaking row
/// values (PostgreSQL's `DETAIL` field is omitted so DIDs or conversation IDs
/// from constraint violations never appear in logs).
fn format_sanitized_db_error(err: &sqlx::Error) -> (&'static str, Option<String>, String) {
    match err {
        sqlx::Error::Database(db_err) => {
            let sqlstate = db_err.code().map(|code| code.into_owned());
            // Data exceptions and raised messages quote row values.
            let mut summary = match sqlstate.as_deref() {
                Some(code) if code.starts_with("22") || code == "P0001" => {
                    crate::crypto::redact_for_log(db_err.message()).to_string()
                }
                _ => db_err.message().to_string(),
            };
            if let Some(table) = db_err.table() {
                summary.push_str(" [table=");
                summary.push_str(table);
                summary.push(']');
            }
            if let Some(constraint) = db_err.constraint() {
                summary.push_str(" [constraint=");
                summary.push_str(constraint);
                summary.push(']');
            }
            ("database", sqlstate, summary)
        }
        sqlx::Error::PoolTimedOut => ("pool_timed_out", None, err.to_string()),
        sqlx::Error::PoolClosed => ("pool_closed", None, err.to_string()),
        sqlx::Error::Io(_) => ("io", None, err.to_string()),
        sqlx::Error::Tls(_) => ("tls", None, err.to_string()),
        sqlx::Error::Protocol(text) => (
            "protocol",
            None,
            crate::crypto::redact_for_log(text).to_string(),
        ),
        sqlx::Error::RowNotFound => ("row_not_found", None, err.to_string()),
        _ => (
            "other",
            None,
            crate::crypto::redact_for_log(&err.to_string()).to_string(),
        ),
    }
}

fn log_batch_db_error(phase: &'static str, batch_size: usize, err: &sqlx::Error) {
    let (error_kind, sqlstate, db_error) = format_sanitized_db_error(err);
    error!(
        phase,
        batch_size,
        error_kind,
        sqlstate = sqlstate.as_deref().unwrap_or(""),
        db_error = %db_error,
        "federation_outbox: database error during batched handoff"
    );
}

fn log_batch_fallback_warning(phase: &'static str, batch_size: usize, err: &sqlx::Error) {
    let (error_kind, sqlstate, db_error) = format_sanitized_db_error(err);
    warn!(
        phase,
        batch_size,
        error_kind,
        sqlstate = sqlstate.as_deref().unwrap_or(""),
        db_error = %db_error,
        "federation_outbox: batched write failed; falling back to per-row handoff"
    );
}

/// Return a deferred row to `pending` without counting an attempt.
async fn release_deferred_row(pool: &PgPool, row: &FederationOutboxRow) {
    let now = crate::sim_hooks::current_utc();
    let released = sqlx::query(
        "UPDATE federation_outbox \
            SET status = 'pending', claim_token = NULL, claim_expires_at = NULL, \
                next_attempt_at = $3 + make_interval(secs => $4), last_error = $5, \
                updated_at = $3 \
          WHERE id = $1 AND status = 'in_flight' AND ($2::uuid IS NULL OR claim_token = $2)",
    )
    .bind(&row.id)
    .bind(row.claim_token)
    .bind(now)
    .bind(PEER_BUSY_RETRY.as_secs_f64())
    .bind(PEER_BUSY_MARKER)
    .execute(pool)
    .await;
    if let Err(db_err) = released {
        // The claim lease expires and the row is reclaimed.
        log_batch_db_error("release_deferred", 1, &db_err);
    }
}

/// After the policy locks and before counting pending rows, reserve capacity
/// accounting for each peer through commit. A busy peer must not delay other
/// peers in this batch. Take the same transaction locks as enqueue_c33_in_tx.
async fn try_lock_outbound_peers(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    allowed_dids: &[String],
) -> Result<HashSet<String>, sqlx::Error> {
    if allowed_dids.is_empty() {
        return Ok(HashSet::new());
    }
    let keys: Vec<String> = allowed_dids
        .iter()
        .map(|did| crate::federation::queue::outbound_peer_lock_key(did))
        .collect();
    let locked: Vec<String> = sqlx::query_scalar(
        "SELECT p.did FROM unnest($1::text[], $2::text[]) AS p(did, lock_key) \
         WHERE pg_try_advisory_xact_lock(hashtextextended(p.lock_key, 0))",
    )
    .bind(allowed_dids)
    .bind(&keys)
    .fetch_all(&mut **tx)
    .await?;
    Ok(locked.into_iter().collect())
}

fn peer_admission_busy() -> FederationError {
    FederationError::Database(sqlx::Error::Protocol(PEER_BUSY_MARKER.into()))
}

async fn handoff_batch_to_outbound_queue_with_caps<'a>(
    pool: &PgPool,
    rows: &'a [FederationOutboxRow],
    per_peer_cap: i64,
    per_convo_cap: i64,
) -> Result<BatchHandoffOutcome<'a>, sqlx::Error> {
    if rows.is_empty() {
        return Ok(BatchHandoffOutcome {
            accepted: Vec::new(),
            rejected: Vec::new(),
            deferred: Vec::new(),
        });
    }

    let mut tx = pool.begin().await?;

    // 1. Bulk-check existing `outbound_queue` IDs before policy and caps.
    let all_ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let mut existing_ids: HashSet<String> =
        sqlx::query_scalar("SELECT id FROM outbound_queue WHERE id = ANY($1::text[])")
            .bind(&all_ids)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();

    // 2. Lock distinct `federation_peers` rows in sorted canonical DID order to
    //    prevent lock-order deadlocks across worker replicas.
    let distinct_dids: BTreeSet<String> = rows
        .iter()
        .filter(|row| !existing_ids.contains(&row.id))
        .map(|row| canonical_did(&row.target_service_did).to_string())
        .collect();
    let sorted_dids: Vec<String> = distinct_dids.into_iter().collect();

    let peer_policies =
        crate::federation::peer_policy::enforce_outbound_peer_policies_tx(&mut tx, &sorted_dids)
            .await
            .map_err(|err| match err {
                FederationError::Database(db_err) => db_err,
                other => sqlx::Error::Protocol(other.to_string()),
            })?;

    // 3. Load current pending counts for allowed peers and conversations once,
    //    then track in-memory increments as rows are accepted in claimed order.
    let mut allowed_dids: Vec<String> = sorted_dids
        .iter()
        .filter(|did| matches!(peer_policies.get(*did), Some(Ok(_))))
        .cloned()
        .collect();

    // Welcomes bypass the caps the lock protects, so they never wait for it.
    let capped_dids: BTreeSet<String> = rows
        .iter()
        .filter(|row| row.method != crate::federation::envelope::DELIVER_WELCOME_NSID)
        .map(|row| canonical_did(&row.target_service_did).to_string())
        .collect();
    allowed_dids.retain(|did| capped_dids.contains(did));
    let locked_peers = try_lock_outbound_peers(&mut tx, &allowed_dids).await?;
    allowed_dids.retain(|did| locked_peers.contains(did));

    // Streams with an earlier row still to be admitted: one deferred for a busy
    // peer, or one another worker has claimed and may be about to defer.
    let convo_ids: Vec<&str> = rows.iter().map(|r| r.conversation_id.as_str()).collect();
    let held: HashMap<(String, String), (DateTime<Utc>, String)> =
        sqlx::query_as::<_, (String, String, DateTime<Utc>, String)>(
            "SELECT DISTINCT ON (conversation_id, target_service_did) \
                    conversation_id, target_service_did, created_at, id \
             FROM federation_outbox \
             WHERE conversation_id = ANY($2::text[]) AND method <> $4 \
               AND ((status = 'pending' AND last_error = $1) \
                    OR (status = 'in_flight' AND id <> ALL($3::text[]))) \
             ORDER BY conversation_id, target_service_did, created_at, id",
        )
        .bind(PEER_BUSY_MARKER)
        .bind(&convo_ids)
        .bind(&all_ids)
        .bind(crate::federation::envelope::DELIVER_WELCOME_NSID)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|(convo, did, at, id)| ((convo, canonical_did(&did).to_string()), (at, id)))
        .collect();

    let mut peer_counts: HashMap<String, i64> = HashMap::new();
    let mut convo_peer_counts: HashMap<(String, String), i64> = HashMap::new();
    if !allowed_dids.is_empty() {
        let peer_rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT target_ds_did, COUNT(*)::BIGINT \
             FROM outbound_queue \
             WHERE status = 'pending' AND target_ds_did = ANY($1::text[]) \
             GROUP BY target_ds_did",
        )
        .bind(&allowed_dids)
        .fetch_all(&mut *tx)
        .await?;
        for (did, count) in peer_rows {
            peer_counts.insert(did, count);
        }

        let mut pair_dids: Vec<String> = Vec::new();
        let mut pair_convos: Vec<String> = Vec::new();
        let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
        for row in rows {
            if existing_ids.contains(&row.id) {
                continue;
            }
            let did = canonical_did(&row.target_service_did).to_string();
            if locked_peers.contains(&did)
                && seen_pairs.insert((did.clone(), row.conversation_id.clone()))
            {
                pair_dids.push(did);
                pair_convos.push(row.conversation_id.clone());
            }
        }
        if !pair_dids.is_empty() {
            let convo_rows: Vec<(String, String, i64)> = sqlx::query_as(
                "SELECT oq.target_ds_did, oq.convo_id, COUNT(*)::BIGINT \
                 FROM outbound_queue oq \
                 JOIN unnest($1::text[], $2::text[]) AS p(target_ds_did, convo_id) \
                   ON oq.target_ds_did = p.target_ds_did AND oq.convo_id = p.convo_id \
                 WHERE oq.status = 'pending' \
                 GROUP BY oq.target_ds_did, oq.convo_id",
            )
            .bind(&pair_dids)
            .bind(&pair_convos)
            .fetch_all(&mut *tx)
            .await?;
            for (did, convo_id, count) in convo_rows {
                convo_peer_counts.insert((did, convo_id), count);
            }
        }
    }

    // Fence handoff through settlement. A token match in the INSERT alone
    // could race a reclaim before the source UPDATE. Lock in stable ID order
    // after the peer locks, then check expiry after any wait. A superseded or
    // expired claim must neither consume capacity nor charge a retry.
    let tokens: Vec<Option<Uuid>> = rows.iter().map(|row| row.claim_token).collect();
    let locked: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT q.id, q.claim_expires_at FROM federation_outbox q \
         JOIN unnest($1::text[], $2::uuid[]) AS t(id, claim_token) \
           ON q.id = t.id AND q.claim_token = t.claim_token \
         WHERE q.status = 'in_flight' AND q.claim_expires_at IS NOT NULL \
         ORDER BY q.id FOR UPDATE OF q",
    )
    .bind(&all_ids)
    .bind(&tokens)
    .fetch_all(&mut *tx)
    .await?;
    let now = crate::sim_hooks::current_utc();
    let live: HashSet<String> = locked
        .into_iter()
        .filter_map(|(id, deadline)| (deadline > now).then_some(id))
        .collect();
    let mut to_insert: Vec<(&'a FederationOutboxRow, String)> = Vec::new();
    let mut accepted_candidates: Vec<&'a FederationOutboxRow> = Vec::new();
    let mut rejected: Vec<(&'a FederationOutboxRow, FederationError)> = Vec::new();
    let mut deferred: Vec<&'a FederationOutboxRow> = Vec::new();

    for row in in_stream_order(rows) {
        if !live.contains(&row.id) {
            continue;
        }
        if existing_ids.contains(&row.id) {
            accepted_candidates.push(row);
            continue;
        }

        let canonical_target_ds_did = canonical_did(&row.target_service_did).to_string();
        let policy = match peer_policies.get(&canonical_target_ds_did) {
            Some(Ok(policy)) => policy,
            Some(Err(err)) => {
                rejected.push((
                    row,
                    FederationError::AuthFailed {
                        reason: err.to_string(),
                    },
                ));
                continue;
            }
            None => {
                rejected.push((
                    row,
                    FederationError::AuthFailed {
                        reason: format!("Peer DS '{}' is not allowlisted", canonical_target_ds_did),
                    },
                ));
                continue;
            }
        };

        let is_welcome = row.method == crate::federation::envelope::DELIVER_WELCOME_NSID;
        let stream = (row.conversation_id.clone(), canonical_target_ds_did.clone());
        if !is_welcome
            && (!locked_peers.contains(&canonical_target_ds_did)
                || held
                    .get(&stream)
                    .is_some_and(|(at, id)| (at, id) < (&row.created_at, &row.id)))
        {
            deferred.push(row);
            continue;
        }

        // Welcome is the ordering fence for this direct stream. Let its one
        // stable outbox row cross a full pending cap; otherwise the rows held
        // behind that fence can never drain and free capacity.
        if !is_welcome {
            let peer_pending = peer_counts
                .get(&canonical_target_ds_did)
                .copied()
                .unwrap_or(0);
            let convo_peer_pending = convo_peer_counts
                .get(&(canonical_target_ds_did.clone(), row.conversation_id.clone()))
                .copied()
                .unwrap_or(0);
            if let Err(err) = crate::federation::queue::check_pending_caps_counts(
                &canonical_target_ds_did,
                &row.conversation_id,
                policy,
                per_peer_cap,
                per_convo_cap,
                peer_pending,
                convo_peer_pending,
            ) {
                rejected.push((row, err));
                continue;
            }
        }

        existing_ids.insert(row.id.clone());
        *peer_counts
            .entry(canonical_target_ds_did.clone())
            .or_insert(0) += 1;
        *convo_peer_counts
            .entry((canonical_target_ds_did.clone(), row.conversation_id.clone()))
            .or_insert(0) += 1;
        to_insert.push((row, canonical_target_ds_did));
        accepted_candidates.push(row);
    }

    if accepted_candidates.is_empty() {
        tx.commit().await?;
        return Ok(BatchHandoffOutcome {
            accepted: Vec::new(),
            rejected,
            deferred,
        });
    }

    // 4. Bulk-insert accepted non-replayed rows into `outbound_queue`, fenced by
    //    matching live `federation_outbox.claim_token` so stale claims never
    //    enqueue rows.
    let mut write_err: Option<(&'static str, sqlx::Error)> = None;
    if !to_insert.is_empty() {
        let mut ids: Vec<&str> = Vec::with_capacity(to_insert.len());
        let mut target_dids: Vec<&str> = Vec::with_capacity(to_insert.len());
        let mut methods: Vec<&str> = Vec::with_capacity(to_insert.len());
        let mut payloads: Vec<&[u8]> = Vec::with_capacity(to_insert.len());
        let mut convo_ids: Vec<&str> = Vec::with_capacity(to_insert.len());
        let mut payload_sha256s: Vec<Option<&[u8]>> = Vec::with_capacity(to_insert.len());
        let mut envelope_versions: Vec<i32> = Vec::with_capacity(to_insert.len());
        let mut claim_tokens: Vec<Option<Uuid>> = Vec::with_capacity(to_insert.len());

        for (row, target_did) in &to_insert {
            ids.push(row.id.as_str());
            target_dids.push(target_did.as_str());
            methods.push(row.method.as_str());
            payloads.push(row.payload.as_slice());
            convo_ids.push(row.conversation_id.as_str());
            payload_sha256s.push(row.payload_sha256.as_deref());
            envelope_versions.push(row.envelope_version);
            claim_tokens.push(row.claim_token);
        }

        if let Err(err) = sqlx::query(
            "INSERT INTO outbound_queue \
               (id, target_ds_did, target_endpoint, method, payload, convo_id, payload_sha256, envelope_version, status, next_retry_at, retry_count, max_retries, created_at) \
             SELECT r.id, r.target_ds_did, '', r.method, r.payload, r.convo_id, r.payload_sha256, r.envelope_version, 'pending', $9, 0, 5, $9 \
               FROM unnest($1::text[], $2::text[], $3::text[], $4::bytea[], $5::text[], $6::bytea[], $7::int4[], $8::uuid[]) \
                    AS r(id, target_ds_did, method, payload, convo_id, payload_sha256, envelope_version, claim_token) \
               JOIN federation_outbox q \
                 ON q.id = r.id AND (r.claim_token IS NULL OR q.claim_token = r.claim_token) \
              WHERE NOT EXISTS (SELECT 1 FROM outbound_queue oq WHERE oq.id = r.id) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&ids)
        .bind(&target_dids)
        .bind(&methods)
        .bind(&payloads)
        .bind(&convo_ids)
        .bind(&payload_sha256s)
        .bind(&envelope_versions)
        .bind(&claim_tokens)
        .bind(now)
        .execute(&mut *tx)
        .await
        {
            write_err = Some(("bulk_insert", err));
        }
    }

    // 5. Mark or delete accepted `federation_outbox` rows in the SAME transaction,
    //    preserving O7 pruned-entry deletion and `claim_token` fencing.
    let settled_ids: HashSet<String> = if write_err.is_none() {
        let done_ids: Vec<&str> = accepted_candidates.iter().map(|r| r.id.as_str()).collect();
        let done_tokens: Vec<Option<Uuid>> =
            accepted_candidates.iter().map(|r| r.claim_token).collect();
        match sqlx::query_scalar(&format!(
            "WITH targets AS ( \
                 SELECT id, claim_token \
                   FROM unnest($1::text[], $2::uuid[]) AS t(id, claim_token) \
             ), gone AS ( \
                 DELETE FROM federation_outbox q \
                  USING targets t \
                  WHERE q.id = t.id AND (t.claim_token IS NULL OR q.claim_token = t.claim_token) \
                    AND {QUEUED_COPY_OF_PRUNED_ENTRY_SQL} \
                 RETURNING q.id \
             ), kept AS ( \
                 UPDATE federation_outbox q \
                    SET status = 'done', updated_at = $3, last_error = NULL \
                   FROM targets t \
                  WHERE q.id = t.id AND (t.claim_token IS NULL OR q.claim_token = t.claim_token) \
                    AND NOT {QUEUED_COPY_OF_PRUNED_ENTRY_SQL} \
                 RETURNING q.id \
             ) \
             SELECT id FROM gone \
             UNION ALL \
             SELECT id FROM kept"
        ))
        .bind(&done_ids)
        .bind(&done_tokens)
        .bind(now)
        .fetch_all(&mut *tx)
        .await
        {
            Ok(ids) => ids.into_iter().collect(),
            Err(err) => {
                write_err = Some(("bulk_settle", err));
                HashSet::new()
            }
        }
    } else {
        HashSet::new()
    };

    if write_err.is_none() && settled_ids.len() != accepted_candidates.len() {
        write_err = Some(("bulk_settle_count", sqlx::Error::RowNotFound));
    }
    if let Some((phase, err)) = write_err {
        let _ = tx.rollback().await;
        log_batch_fallback_warning(phase, accepted_candidates.len(), &err);
        let accepted = fallback_handoff_accepted_individually(
            pool,
            &accepted_candidates,
            per_peer_cap,
            per_convo_cap,
            &mut deferred,
            &mut rejected,
        )
        .await;
        return Ok(BatchHandoffOutcome {
            accepted,
            deferred,
            rejected,
        });
    }

    if let Err(err) = tx.commit().await {
        log_batch_fallback_warning("bulk_commit", accepted_candidates.len(), &err);
        let accepted = fallback_handoff_accepted_individually(
            pool,
            &accepted_candidates,
            per_peer_cap,
            per_convo_cap,
            &mut deferred,
            &mut rejected,
        )
        .await;
        return Ok(BatchHandoffOutcome {
            accepted,
            deferred,
            rejected,
        });
    }

    Ok(BatchHandoffOutcome {
        accepted: accepted_candidates,
        rejected,
        deferred,
    })
}

enum SingleHandoffOutcome {
    Accepted,
    Deferred,
    Stale,
    Rejected(FederationError),
}

async fn fallback_handoff_accepted_individually<'a>(
    pool: &PgPool,
    candidates: &[&'a FederationOutboxRow],
    per_peer_cap: i64,
    per_convo_cap: i64,
    deferred: &mut Vec<&'a FederationOutboxRow>,
    rejected: &mut Vec<(&'a FederationOutboxRow, FederationError)>,
) -> Vec<&'a FederationOutboxRow> {
    let mut accepted = Vec::new();
    let mut held: HashSet<(&str, &str)> = HashSet::new();
    for (idx, row) in candidates.iter().enumerate() {
        let stream = (
            row.conversation_id.as_str(),
            canonical_did(&row.target_service_did),
        );
        let is_welcome = row.method == crate::federation::envelope::DELIVER_WELCOME_NSID;
        if !is_welcome && held.contains(&stream) {
            deferred.push(*row);
            continue;
        }
        match handoff_single_row_with_caps(pool, row, per_peer_cap, per_convo_cap).await {
            Ok(SingleHandoffOutcome::Accepted) => accepted.push(*row),
            Ok(SingleHandoffOutcome::Deferred) => {
                held.insert(stream);
                deferred.push(*row);
            }
            Ok(SingleHandoffOutcome::Stale) => {}
            Ok(SingleHandoffOutcome::Rejected(err)) => {
                held.insert(stream);
                rejected.push((*row, err));
            }
            Err(begin_err) => {
                // If opening a transaction itself fails (e.g. pool closed or DB
                // unreachable), fail remaining candidates without repeating
                // connection timeouts for every row in the batch.
                let remaining = &candidates[idx..];
                log_batch_db_error("single_fallback_begin", remaining.len(), &begin_err);
                let err_msg = begin_err.to_string();
                for rem in remaining {
                    rejected.push((
                        *rem,
                        FederationError::Database(sqlx::Error::Protocol(err_msg.clone())),
                    ));
                }
                break;
            }
        }
    }
    accepted
}

async fn handoff_single_row_with_caps(
    pool: &PgPool,
    row: &FederationOutboxRow,
    per_peer_cap: i64,
    per_convo_cap: i64,
) -> Result<SingleHandoffOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;

    let already_enqueued: bool =
        match sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM outbound_queue WHERE id = $1)")
            .bind(&row.id)
            .fetch_one(&mut *tx)
            .await
        {
            Ok(exists) => exists,
            Err(err) => {
                let _ = tx.rollback().await;
                log_batch_db_error("single_replay_check", 1, &err);
                return Ok(SingleHandoffOutcome::Rejected(FederationError::Database(
                    err,
                )));
            }
        };

    let canonical_target_ds_did = canonical_did(&row.target_service_did).to_string();
    if !already_enqueued {
        let policy = match crate::federation::peer_policy::enforce_outbound_peer_policy_tx(
            &mut tx,
            &canonical_target_ds_did,
        )
        .await
        {
            Ok(policy) => policy,
            Err(err) => {
                let _ = tx.rollback().await;
                if let FederationError::Database(ref db_err) = err {
                    log_batch_db_error("single_peer_policy", 1, db_err);
                }
                return Ok(SingleHandoffOutcome::Rejected(err));
            }
        };

        if row.method != crate::federation::envelope::DELIVER_WELCOME_NSID {
            let locked = match try_lock_outbound_peers(
                &mut tx,
                std::slice::from_ref(&canonical_target_ds_did),
            )
            .await
            {
                Ok(locked) => locked,
                Err(err) => {
                    let _ = tx.rollback().await;
                    log_batch_db_error("single_peer_lock", 1, &err);
                    return Ok(SingleHandoffOutcome::Rejected(FederationError::Database(
                        err,
                    )));
                }
            };
            if !locked.contains(&canonical_target_ds_did) {
                let _ = tx.rollback().await;
                return Ok(SingleHandoffOutcome::Deferred);
            }

            if let Err(err) = crate::federation::queue::enforce_pending_caps_with_executor(
                &mut *tx,
                &canonical_target_ds_did,
                &row.conversation_id,
                &policy,
                per_peer_cap,
                per_convo_cap,
            )
            .await
            {
                let _ = tx.rollback().await;
                if let FederationError::Database(ref db_err) = err {
                    log_batch_db_error("single_pending_caps", 1, db_err);
                }
                return Ok(SingleHandoffOutcome::Rejected(err));
            }
        }
    }

    let deadline: Option<DateTime<Utc>> = match sqlx::query_scalar(
        "SELECT claim_expires_at FROM federation_outbox \
         WHERE id = $1 AND status = 'in_flight' \
           AND ($2::uuid IS NULL OR claim_token = $2) \
           AND claim_expires_at IS NOT NULL \
         FOR UPDATE",
    )
    .bind(&row.id)
    .bind(row.claim_token)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(deadline) => deadline,
        Err(err) => {
            let _ = tx.rollback().await;
            log_batch_db_error("single_claim_lock", 1, &err);
            return Ok(SingleHandoffOutcome::Rejected(FederationError::Database(
                err,
            )));
        }
    };
    let now = crate::sim_hooks::current_utc();
    if !deadline.is_some_and(|d| d > now) {
        let _ = tx.rollback().await;
        return Ok(SingleHandoffOutcome::Stale);
    }

    if !already_enqueued {
        if let Err(err) = sqlx::query(
            "INSERT INTO outbound_queue \
               (id, target_ds_did, target_endpoint, method, payload, convo_id, payload_sha256, envelope_version, status, next_retry_at, retry_count, max_retries, created_at) \
             SELECT $1, $2, '', $3, $4, $5, $6, $7, 'pending', $8, 0, 5, $8 \
              WHERE NOT EXISTS (SELECT 1 FROM outbound_queue WHERE id = $1) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&row.id)
        .bind(&canonical_target_ds_did)
        .bind(&row.method)
        .bind(&row.payload)
        .bind(&row.conversation_id)
        .bind(&row.payload_sha256)
        .bind(row.envelope_version)
        .bind(now)
        .execute(&mut *tx)
        .await
        {
            let _ = tx.rollback().await;
            log_batch_db_error("single_insert", 1, &err);
            return Ok(SingleHandoffOutcome::Rejected(FederationError::Database(
                err,
            )));
        }
    }

    let updated: i64 = match sqlx::query_scalar(&format!(
        "WITH gone AS ( \
             DELETE FROM federation_outbox q \
              WHERE q.id = $1 AND ($2::uuid IS NULL OR q.claim_token = $2) \
                AND {QUEUED_COPY_OF_PRUNED_ENTRY_SQL} \
             RETURNING 1 \
         ), kept AS ( \
             UPDATE federation_outbox q SET status = 'done', updated_at = $3, last_error = NULL \
              WHERE q.id = $1 AND ($2::uuid IS NULL OR q.claim_token = $2) \
                AND NOT {QUEUED_COPY_OF_PRUNED_ENTRY_SQL} \
             RETURNING 1 \
         ) \
         SELECT (SELECT count(*) FROM gone) + (SELECT count(*) FROM kept)"
    ))
    .bind(&row.id)
    .bind(row.claim_token)
    .bind(now)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(updated) => updated,
        Err(err) => {
            let _ = tx.rollback().await;
            log_batch_db_error("single_settle", 1, &err);
            return Ok(SingleHandoffOutcome::Rejected(FederationError::Database(
                err,
            )));
        }
    };

    if updated == 0 {
        let _ = tx.rollback().await;
        return Ok(SingleHandoffOutcome::Stale);
    }

    if let Err(err) = tx.commit().await {
        log_batch_db_error("single_commit", 1, &err);
        return Ok(SingleHandoffOutcome::Rejected(FederationError::Database(
            err,
        )));
    }

    Ok(SingleHandoffOutcome::Accepted)
}

/// Claim up to `limit` due `pending` rows, flipping them to `in_flight`
/// in the same transaction. Returns the claimed rows, in `(next_attempt_at,
/// id)` order, for the caller to dispatch in that order.
///
/// Uses `FOR UPDATE SKIP LOCKED` so that horizontally-scaled workers
/// don't double-claim a row. Without `SKIP LOCKED`, two replicas calling
/// this concurrently would deadlock or block.
pub async fn claim_due_rows(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<FederationOutboxRow>, sqlx::Error> {
    let now = crate::sim_hooks::current_utc();
    let mut tx = pool.begin().await?;

    let candidates: Vec<(String,)> = sqlx::query_as(
        "SELECT id FROM federation_outbox \
         WHERE status = 'pending' AND next_attempt_at <= $2 \
         ORDER BY next_attempt_at, id \
         LIMIT $1 \
         FOR UPDATE SKIP LOCKED",
    )
    .bind(limit)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    if candidates.is_empty() {
        tx.commit().await?;
        return Ok(Vec::new());
    }

    let ids: Vec<String> = candidates.into_iter().map(|(id,)| id).collect();
    let claim_token =
        crate::sim_hooks::mint_entry_uuid_v4(b"federation_outbox.claim", &[ids[0].as_bytes()]);

    // Neither `RETURNING` nor `ANY` keeps the candidates' order: carry it.
    let rows: Vec<FederationOutboxRow> = sqlx::query_as(
        "WITH claimed AS ( \
             UPDATE federation_outbox q \
                SET status = 'in_flight', \
                    claim_token = $2, \
                    claim_expires_at = $4 + make_interval(secs => $3), \
                    updated_at = $4 \
               FROM unnest($1::text[]) WITH ORDINALITY AS c(id, ord) \
              WHERE q.id = c.id \
             RETURNING c.ord, q.id, q.conversation_id, q.delivery_event_id, \
                       q.target_service_did, q.method, q.payload, q.payload_sha256, \
                       q.envelope_version, q.attempts, q.created_at, q.claim_token \
         ) \
         SELECT id, conversation_id, delivery_event_id, target_service_did, method, payload, \
                payload_sha256, envelope_version, attempts, created_at, claim_token \
         FROM claimed ORDER BY ord",
    )
    .bind(&ids)
    .bind(claim_token)
    .bind(super::IN_FLIGHT_VISIBILITY_TIMEOUT.as_secs() as f64)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(rows)
}

/// Atomically hand off one federation outbox row to `outbound_queue` and mark the source row `done`.
pub async fn handoff_to_outbound_queue(
    pool: &PgPool,
    row: &FederationOutboxRow,
) -> Result<(), FederationError> {
    let now = crate::sim_hooks::current_utc();
    let mut tx = pool.begin().await?;

    // 1. Replay check before caps: if outbound_queue already contains this stable ID,
    //    skip insertion and mark source done immediately.
    let already_enqueued: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM outbound_queue WHERE id = $1)")
            .bind(&row.id)
            .fetch_one(&mut *tx)
            .await?;

    if !already_enqueued {
        let canonical_target_ds_did = canonical_did(&row.target_service_did).to_string();
        let policy = crate::federation::peer_policy::enforce_outbound_peer_policy_tx(
            &mut tx,
            &canonical_target_ds_did,
        )
        .await?;

        // Welcome is the ordering fence for this direct stream. Let its one
        // stable outbox row cross a full pending cap; otherwise the rows held
        // behind that fence can never drain and free capacity.
        if row.method != crate::federation::envelope::DELIVER_WELCOME_NSID {
            if !try_lock_outbound_peers(&mut tx, std::slice::from_ref(&canonical_target_ds_did))
                .await?
                .contains(&canonical_target_ds_did)
            {
                return Err(peer_admission_busy());
            }
            let (per_peer_cap, per_convo_cap) =
                crate::federation::queue::current_pending_caps_from_env();
            crate::federation::queue::enforce_pending_caps_with_executor(
                &mut *tx,
                &canonical_target_ds_did,
                &row.conversation_id,
                &policy,
                per_peer_cap,
                per_convo_cap,
            )
            .await?;
        }

        sqlx::query(
            "INSERT INTO outbound_queue \
               (id, target_ds_did, target_endpoint, method, payload, convo_id, payload_sha256, envelope_version, status, next_retry_at, retry_count, max_retries, created_at) \
             SELECT $1, $2, '', $3, $4, $5, $6, $7, 'pending', $8, 0, 5, $8 \
              WHERE NOT EXISTS (SELECT 1 FROM outbound_queue WHERE id = $1) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&row.id)
        .bind(&canonical_target_ds_did)
        .bind(&row.method)
        .bind(&row.payload)
        .bind(&row.conversation_id)
        .bind(&row.payload_sha256)
        .bind(row.envelope_version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    // 2. Mark source federation_outbox row as 'done' in the SAME transaction!
    //    A job of an entry already pruned leaves no row behind: its
    //    `outbound_queue` copy is the one still to be sent (O7).
    let updated: i64 = sqlx::query_scalar(&format!(
        "WITH gone AS ( \
             DELETE FROM federation_outbox q \
              WHERE q.id = $1 AND ($2::uuid IS NULL OR q.claim_token = $2) \
                AND {QUEUED_COPY_OF_PRUNED_ENTRY_SQL} \
             RETURNING 1 \
         ), kept AS ( \
             UPDATE federation_outbox q SET status = 'done', updated_at = $3, last_error = NULL \
              WHERE q.id = $1 AND ($2::uuid IS NULL OR q.claim_token = $2) \
                AND NOT {QUEUED_COPY_OF_PRUNED_ENTRY_SQL} \
             RETURNING 1 \
         ) \
         SELECT (SELECT count(*) FROM gone) + (SELECT count(*) FROM kept)"
    ))
    .bind(&row.id)
    .bind(row.claim_token)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;

    if updated == 0 {
        return Err(FederationError::Database(sqlx::Error::RowNotFound));
    }

    tx.commit().await?;
    Ok(())
}

/// Execute a single bounded federation outbox + outbound queue dispatch step
/// for one DS under the caller's active `scope_ds_clock` and `scope_sim_ds`.
///
/// Reuses the exact production `process_federation_outbox_tick` handoff and
/// `OutboundQueue::process_pending_batch` signed `OutboundClient` dispatch
/// (including `deliverWelcome`, `deliverMessage`, `deliverDirectRequest`,
/// `deliverAcceptanceEntry`, `deliverMessageEntry`, receipt verification, and
/// retry backoff). Reconciliation runs on the production interval of DS-clock time.
#[cfg(feature = "sim")]
pub async fn step_federation_outbox(
    pool: &PgPool,
    queue: &crate::federation::queue::OutboundQueue,
    outbound: &crate::federation::outbound::OutboundClient,
    service_auth: &crate::federation::ServiceAuthClient,
) -> Result<usize, String> {
    // Paused sim time must not advance pool timers while sqlx releases the
    // single connection through real PostgreSQL I/O.
    crate::sim_hooks::drive_sim_io(async {
        let handed_off = process_federation_outbox_tick(pool, CLAIM_BATCH_SIZE)
            .await
            .map_err(|e| format!("federation_outbox tick failed: {e}"))?;
        let auth_sign = |target_did: &str, method: &str| {
            service_auth
                .sign_request(target_did, method)
                .map_err(|e| e.to_string())
        };
        let dispatched = queue
            .process_pending_batch(outbound, &auth_sign)
            .await
            .map_err(|e| format!("outbound_queue batch failed: {e}"))?;
        let interval = chrono::Duration::seconds(
            crate::federation::reconciliation::reconciliation_interval_secs() as i64,
        );
        if queue.claim_sim_reconciliation(crate::sim_hooks::current_utc(), interval) {
            let _ = crate::federation::reconciliation::run_reconciliation_once_for_sim(
                pool,
                queue.resolver(),
                outbound,
                &auth_sign,
                service_auth.self_did(),
            )
            .await;
        }
        Ok::<_, String>(handed_off.saturating_add(dispatched))
    })
    .await
}

/// Bounded, deterministic drain of due `federation_outbox` + `outbound_queue`
/// items for one DS under the caller's active `scope_ds_clock` and `scope_sim_ds`.
/// Never spins forever: runs at most `max_rounds` iterations and stops early once
/// neither `federation_outbox` nor `outbound_queue` claims any due item.
#[cfg(feature = "sim")]
pub async fn drain_federation_outbox(
    pool: &PgPool,
    queue: &crate::federation::queue::OutboundQueue,
    outbound: &crate::federation::outbound::OutboundClient,
    service_auth: &crate::federation::ServiceAuthClient,
    max_rounds: usize,
) -> Result<usize, String> {
    let mut total = 0_usize;
    for _ in 0..max_rounds {
        let progressed = step_federation_outbox(pool, queue, outbound, service_auth).await?;
        total = total.saturating_add(progressed);
        if progressed == 0 {
            break;
        }
    }
    Ok(total)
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
    use crate::sim_hooks::{current_utc, scope_ds_clock, ManualDsClock};
    use crate::workers::reclaim_stuck_in_flight;
    use std::sync::Arc;

    async fn insert_job(pool: &PgPool, id: &str, due: DateTime<Utc>) {
        sqlx::query(
            "INSERT INTO federation_outbox (id, conversation_id, target_service_did, payload, \
                 status, next_attempt_at, created_at, updated_at) \
             VALUES ($1, $1, 'did:web:peer.example.com', $2, 'pending', $3, $3, $3)",
        )
        .bind(id)
        .bind(b"{}".as_slice())
        .bind(due)
        .execute(pool)
        .await
        .unwrap();
    }

    /// Jobs due at one instant claim, and so hand off, in `(next_attempt_at,
    /// id)` order whatever their rows' history. Retry resets here write the
    /// tied jobs in reverse id order and the job due first holds the largest
    /// id: claimed rows handed back in `RETURNING` order fail. A claim takes
    /// only unclaimed jobs (a locked one is skipped), and an expired lease
    /// re-claims the same order under a new token.
    #[tokio::test]
    async fn equal_deadline_jobs_claim_in_deadline_then_id_order_across_reset_history() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            let ids = |rows: &[FederationOutboxRow]| {
                rows.iter().map(|row| row.id.clone()).collect::<Vec<_>>()
            };
            for id in ["job-a", "job-b", "job-c"] {
                insert_job(&pool, id, t0).await;
            }
            let first = claim_due_rows(&pool, 10).await.unwrap();
            assert_eq!(ids(&first), ["job-a", "job-b", "job-c"]);
            // Each handoff fails at once, the last first: equal deadlines,
            // written in reverse id order.
            for row in first.iter().rev() {
                let stored = record_failure(
                    &pool,
                    TABLE_NAME,
                    &row.id,
                    row.claim_token,
                    row.attempts,
                    "transient",
                    false,
                )
                .await
                .unwrap();
                assert_eq!(stored, "pending");
            }
            // A job falls due first, under the largest id, written last.
            insert_job(&pool, "job-z", t0 + chrono::TimeDelta::seconds(4)).await;
            clock.advance(chrono::TimeDelta::seconds(5));
            let now = current_utc();

            // A rival worker holds `job-a`: a claim skips it.
            let mut rival = pool.begin().await.unwrap();
            sqlx::query("SELECT 1 FROM federation_outbox WHERE id = 'job-a' FOR UPDATE")
                .execute(&mut *rival)
                .await
                .unwrap();
            let skipped = claim_due_rows(&pool, 2).await.unwrap();
            assert_eq!(ids(&skipped), ["job-z", "job-b"]);
            rival.rollback().await.unwrap();
            let rest = claim_due_rows(&pool, 10).await.unwrap();
            assert_eq!(ids(&rest), ["job-a", "job-c"]);
            assert!(
                claim_due_rows(&pool, 10).await.unwrap().is_empty(),
                "every job is in flight"
            );

            // Each claim leases its jobs for 120 s under one token of its own.
            let (s, r) = (skipped[0].claim_token, rest[0].claim_token);
            assert!(s.is_some() && r.is_some() && s != r);
            let lease = Some(now + chrono::TimeDelta::seconds(120));
            #[allow(clippy::type_complexity)]
            let leases: Vec<(String, String, Option<Uuid>, Option<DateTime<Utc>>)> =
                sqlx::query_as(
                    "SELECT id, status, claim_token, claim_expires_at FROM federation_outbox \
                     ORDER BY id",
                )
                .fetch_all(&pool)
                .await
                .unwrap();
            let in_flight = |id: &str, token| (id.to_owned(), "in_flight".to_owned(), token, lease);
            assert_eq!(
                leases,
                [
                    in_flight("job-a", r),
                    in_flight("job-b", s),
                    in_flight("job-c", r),
                    in_flight("job-z", s),
                ]
            );

            // The leases expire together and reset every job once more.
            clock.advance(chrono::TimeDelta::seconds(119));
            assert_eq!(reclaim_stuck_in_flight(&pool, TABLE_NAME).await.unwrap(), 0);
            clock.advance(chrono::TimeDelta::seconds(1));
            assert_eq!(reclaim_stuck_in_flight(&pool, TABLE_NAME).await.unwrap(), 4);
            let replayed = claim_due_rows(&pool, 10).await.unwrap();
            assert_eq!(ids(&replayed), ["job-z", "job-a", "job-b", "job-c"]);
            let token = replayed[0].claim_token;
            assert!(replayed.iter().all(|row| row.claim_token == token));
            assert!(token != s && token != r);

            // An expired claim settles nothing.
            let late = &skipped[0];
            let stored = record_failure(
                &pool,
                TABLE_NAME,
                &late.id,
                late.claim_token,
                late.attempts,
                "late",
                false,
            )
            .await
            .unwrap();
            assert_eq!(stored, "stale");
        })
        .await;
    }

    async fn wait_for_source_lock(pool: &PgPool, blocker: i32) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(blocker)
                .fetch_one(pool)
                .await
                .unwrap();
                if waiting {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the worker must wait on the rival's source row");
    }

    #[tokio::test]
    async fn concurrent_batches_share_capacity_without_stalling_an_unrelated_peer() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            sqlx::query(
                "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
                 VALUES ('did:web:peer.example.com', 'allow', 1000, 60, $1, $1), \
                        ('did:web:unrelated.example.com', 'allow', 1000, 60, $1, $1)",
            )
            .bind(t0)
            .execute(&pool)
            .await
            .unwrap();
            for id in ["job-a", "job-b", "job-c", "job-d", "job-e"] {
                insert_job(&pool, id, t0).await;
            }
            sqlx::query(
                "UPDATE federation_outbox SET target_service_did = 'did:web:unrelated.example.com' \
                 WHERE id = 'job-e'",
            )
            .execute(&pool)
            .await
            .unwrap();

            // Stop A just after counting capacity, before either of its two
            // jobs is visible in outbound_queue. B competes for the same two
            // slots and also has work for another peer.
            let first = claim_due_rows(&pool, 2).await.unwrap();
            let mut fence = pool.begin().await.unwrap();
            let blocker: i32 = sqlx::query_scalar(
                "SELECT pg_backend_pid() FROM federation_outbox WHERE id = 'job-a' FOR UPDATE",
            )
            .fetch_one(&mut *fence)
            .await
            .unwrap();
            let compete = async {
                wait_for_source_lock(&pool, blocker).await;
                let count = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    process_federation_outbox_tick_with_caps(&pool, 3, 2, 2),
                )
                .await
                .expect("a busy peer must not block the rest of the batch")
                .unwrap();
                assert_eq!(count, 3);
                fence.commit().await.unwrap();
            };
            let handoff = handoff_batch_to_outbound_queue_with_caps(&pool, &first, 2, 2);
            let (outcome, ()) = tokio::join!(handoff, compete);
            assert_eq!(outcome.unwrap().accepted.len(), 2);
            let enqueued: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM outbound_queue WHERE status = 'pending' ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(enqueued, ["job-a", "job-b", "job-e"]);
            let retryable: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM federation_outbox \
                 WHERE status='pending' AND attempts=0 AND next_attempt_at > $1 ORDER BY id",
            )
            .bind(t0)
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(retryable, ["job-c", "job-d"]);

            // Free the first peer's capacity. Both deferred jobs are admitted
            // on retry, without duplicating the other peer's accepted job.
            sqlx::query("UPDATE outbound_queue SET status='delivered' WHERE id IN ('job-a', 'job-b')")
                .execute(&pool)
                .await
                .unwrap();
            clock.advance(chrono::TimeDelta::minutes(1));
            assert_eq!(
                process_federation_outbox_tick_with_caps(&pool, 3, 2, 2)
                    .await
                    .unwrap(),
                2
            );
            let pending: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM outbound_queue WHERE status = 'pending' ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(pending, ["job-c", "job-d", "job-e"]);
        })
        .await;
    }

    /// Holds a peer's admission lock, as a direct admission does until it commits.
    async fn hold_peer_lock(
        pool: &PgPool,
        peer: &str,
    ) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(crate::federation::queue::outbound_peer_lock_key(peer))
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    }

    async fn allow_peer(pool: &PgPool, at: DateTime<Utc>) {
        sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
             VALUES ('did:web:peer.example.com', 'allow', 1000, 60, $1, $1)",
        )
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn insert_stream_job(pool: &PgPool, id: &str, method: &str, at: DateTime<Utc>) {
        sqlx::query(
            "INSERT INTO federation_outbox (id, conversation_id, target_service_did, method, payload, \
                 status, next_attempt_at, created_at, updated_at) \
             VALUES ($1, 'convo-stream', 'did:web:peer.example.com', $2, $3, 'pending', $4, $4, $4)",
        )
        .bind(id)
        .bind(method)
        .bind(b"{}".as_slice())
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn queued_ids(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT id FROM outbound_queue ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    async fn source_state(pool: &PgPool, id: &str) -> (String, i32) {
        sqlx::query_as("SELECT status, attempts FROM federation_outbox WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    const MESSAGE_METHOD: &str = "blue.catbird.mlsDS.deliverMessage";

    #[tokio::test]
    async fn repeated_peer_contention_charges_no_attempt_and_delivers_once_free() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            allow_peer(&pool, t0).await;
            insert_stream_job(&pool, "job-a", MESSAGE_METHOD, t0).await;
            let busy = hold_peer_lock(&pool, "did:web:peer.example.com").await;
            for _ in 0..12 {
                process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                    .await
                    .unwrap();
                assert_eq!(
                    source_state(&pool, "job-a").await,
                    ("pending".to_string(), 0)
                );
                clock.advance(chrono::TimeDelta::seconds(5));
            }
            assert!(queued_ids(&pool).await.is_empty());

            busy.rollback().await.unwrap();
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert_eq!(queued_ids(&pool).await, ["job-a"]);
        })
        .await;
    }

    #[tokio::test]
    async fn a_welcome_is_admitted_while_its_peer_is_busy() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            allow_peer(&pool, t0).await;
            insert_stream_job(
                &pool,
                "job-welcome",
                crate::federation::envelope::DELIVER_WELCOME_NSID,
                t0,
            )
            .await;
            let busy = hold_peer_lock(&pool, "did:web:peer.example.com").await;
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert_eq!(queued_ids(&pool).await, ["job-welcome"]);
            busy.rollback().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn a_row_deferred_for_a_busy_peer_is_not_overtaken_in_its_stream() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            allow_peer(&pool, t0).await;
            insert_stream_job(&pool, "job-1", MESSAGE_METHOD, t0).await;
            let busy = hold_peer_lock(&pool, "did:web:peer.example.com").await;
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            busy.rollback().await.unwrap();

            // A later entry becomes due before the deferred one does.
            clock.advance(chrono::TimeDelta::seconds(1));
            insert_stream_job(&pool, "job-2", MESSAGE_METHOD, current_utc()).await;
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert!(queued_ids(&pool).await.is_empty());
            assert_eq!(
                source_state(&pool, "job-2").await,
                ("pending".to_string(), 0)
            );

            clock.advance(chrono::TimeDelta::seconds(2));
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert_eq!(queued_ids(&pool).await, ["job-1", "job-2"]);
        })
        .await;
    }

    #[tokio::test]
    async fn a_row_waits_while_another_worker_holds_an_earlier_one_of_its_stream() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            allow_peer(&pool, t0).await;
            insert_stream_job(&pool, "job-1", MESSAGE_METHOD, t0).await;
            let other_worker = claim_due_rows(&pool, 1).await.unwrap();

            clock.advance(chrono::TimeDelta::seconds(1));
            insert_stream_job(&pool, "job-2", MESSAGE_METHOD, current_utc()).await;
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert!(queued_ids(&pool).await.is_empty());
            assert_eq!(
                source_state(&pool, "job-2").await,
                ("pending".to_string(), 0)
            );

            handoff_batch_to_outbound_queue_with_caps(&pool, &other_worker, 10, 10)
                .await
                .unwrap();
            clock.advance(chrono::TimeDelta::seconds(3));
            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert_eq!(queued_ids(&pool).await, ["job-1", "job-2"]);
        })
        .await;
    }

    #[tokio::test]
    async fn a_deferred_row_keeps_its_place_for_the_last_cap_slot() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            allow_peer(&pool, t0).await;
            insert_stream_job(&pool, "job-1", MESSAGE_METHOD, t0).await;
            let busy = hold_peer_lock(&pool, "did:web:peer.example.com").await;
            process_federation_outbox_tick_with_caps(&pool, 10, 1, 1)
                .await
                .unwrap();
            busy.rollback().await.unwrap();

            // The newer row is due first, so it is claimed ahead of job-1.
            clock.advance(chrono::TimeDelta::seconds(1));
            insert_stream_job(&pool, "job-2", MESSAGE_METHOD, current_utc()).await;
            clock.advance(chrono::TimeDelta::seconds(2));
            process_federation_outbox_tick_with_caps(&pool, 10, 1, 1)
                .await
                .unwrap();
            assert_eq!(queued_ids(&pool).await, ["job-1"]);
            assert_eq!(
                source_state(&pool, "job-2").await,
                ("pending".to_string(), 1)
            );
        })
        .await;
    }

    #[tokio::test]
    async fn batch_rechecks_ownership_and_expiry_after_waiting_for_claim_locks() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 3, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            sqlx::query(
                "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
                 VALUES ('did:web:peer.example.com', 'allow', 1000, 60, $1, $1)",
            )
            .bind(t0)
            .execute(&pool)
            .await
            .unwrap();
            for id in ["job-a", "job-b", "job-c"] {
                insert_job(&pool, id, t0).await;
            }
            let rows = claim_due_rows(&pool, 3).await.unwrap();
            assert_eq!(rows.len(), 3);
            let wait = chrono::TimeDelta::seconds(5);
            sqlx::query("UPDATE federation_outbox SET claim_expires_at = $1 WHERE id = 'job-b'")
                .bind(t0 + wait)
                .execute(&pool)
                .await
                .unwrap();

            // A rival has replaced A's token but has not committed. B expires
            // while this worker waits. Only C may take the last queue slot.
            let mut rival = pool.begin().await.unwrap();
            let replacement = Uuid::new_v4();
            let blocker: i32 = sqlx::query_scalar(
                "UPDATE federation_outbox SET claim_token = $1 WHERE id = 'job-a' RETURNING pg_backend_pid()",
            )
            .bind(replacement)
            .fetch_one(&mut *rival)
            .await
            .unwrap();
            let release = async {
                wait_for_source_lock(&pool, blocker).await;
                clock.advance(wait);
                rival.commit().await.unwrap();
            };
            let handoff = handoff_batch_to_outbound_queue_with_caps(&pool, &rows, 1, 1);
            let (outcome, ()) = tokio::join!(handoff, release);
            let outcome = outcome.unwrap();
            assert_eq!(outcome.accepted.len(), 1);
            assert_eq!(outcome.accepted[0].id, "job-c");
            assert!(outcome.rejected.is_empty());
            let enqueued: Vec<String> = sqlx::query_scalar("SELECT id FROM outbound_queue")
                .fetch_all(&pool)
                .await
                .unwrap();
            assert_eq!(enqueued, ["job-c"]);
            let owner: Uuid = sqlx::query_scalar(
                "SELECT claim_token FROM federation_outbox \
                 WHERE id = 'job-a' AND status = 'in_flight' AND attempts = 0",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(owner, replacement);
            assert_eq!(reclaim_stuck_in_flight(&pool, TABLE_NAME).await.unwrap(), 1);
            let reclaimed = claim_due_rows(&pool, 3).await.unwrap();
            assert_eq!(reclaimed.len(), 1);
            assert_eq!(reclaimed[0].id, "job-b");
            assert_eq!(reclaimed[0].attempts, 0);
        })
        .await;
    }

    #[tokio::test]
    async fn batched_handoff_commits_accepted_rows_and_transitions_rejected_rows_independently() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            let peer_allowed = "did:web:peer-a.example.com";
            let peer_blocked = "did:web:peer-b.example.com";
            let peer_unlisted = "did:web:peer-c.example.com";

            sqlx::query(
                "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
                 VALUES ($1, 'allow', 1000, 60, $3, $3), \
                        ($2, 'block', 0, 60, $3, $3)",
            )
            .bind(peer_allowed)
            .bind(peer_blocked)
            .bind(t0)
            .execute(&pool)
            .await
            .unwrap();

            // Pre-existing outbound_queue row for replay test (targets blocked peer,
            // proving replay short-circuits before peer policy).
            sqlx::query(
                "INSERT INTO outbound_queue \
                   (id, target_ds_did, target_endpoint, method, payload, convo_id, status, next_retry_at, retry_count, max_retries, created_at) \
                 VALUES ('job-01-replay', $1, '', 'blue.catbird.mlsDS.deliverMessage', $2, 'convo-replay', 'delivered', $3, 0, 5, $3)",
            )
            .bind(peer_blocked)
            .bind(b"{}".as_slice())
            .bind(t0)
            .execute(&pool)
            .await
            .unwrap();

            let jobs = [
                (
                    "job-01-replay",
                    "convo-replay",
                    peer_blocked,
                    "blue.catbird.mlsDS.deliverMessage",
                ),
                (
                    "job-02-ok",
                    "convo-1",
                    peer_allowed,
                    "blue.catbird.mlsDS.deliverMessage",
                ),
                (
                    "job-03-convo-cap",
                    "convo-1",
                    peer_allowed,
                    "blue.catbird.mlsDS.deliverMessage",
                ),
                (
                    "job-04-welcome-bypass",
                    "convo-1",
                    peer_allowed,
                    crate::federation::envelope::DELIVER_WELCOME_NSID,
                ),
                (
                    "job-05-peer-cap",
                    "convo-2",
                    peer_allowed,
                    "blue.catbird.mlsDS.deliverMessage",
                ),
                (
                    "job-06-blocked",
                    "convo-3",
                    peer_blocked,
                    "blue.catbird.mlsDS.deliverMessage",
                ),
                (
                    "job-07-unlisted",
                    "convo-4",
                    peer_unlisted,
                    "blue.catbird.mlsDS.deliverMessage",
                ),
            ];

            for (id, convo_id, peer, method) in jobs {
                sqlx::query(
                    "INSERT INTO federation_outbox \
                       (id, conversation_id, target_service_did, method, payload, status, next_attempt_at, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, 'pending', $6, $6, $6)",
                )
                .bind(id)
                .bind(convo_id)
                .bind(peer)
                .bind(method)
                .bind(b"{}".as_slice())
                .bind(t0)
                .execute(&pool)
                .await
                .unwrap();
            }

            // per_peer_cap = 2, per_convo_cap = 1:
            // - job-01-replay: already in outbound_queue -> done
            // - job-02-ok: accepted (peer=1, convo-1=1) -> done + enqueued
            // - job-03-convo-cap: convo-1 at cap 1 -> pending (attempts=1)
            // - job-04-welcome-bypass: DELIVER_WELCOME_NSID bypasses cap -> done + enqueued (peer=2, convo-1=2)
            // - job-05-peer-cap: peer at cap 2 -> pending (attempts=1)
            // - job-06-blocked: peer policy denial -> dead (attempts=1)
            // - job-07-unlisted: peer policy denial -> dead (attempts=1)
            let processed = process_federation_outbox_tick_with_caps(&pool, 20, 2, 1)
                .await
                .unwrap();
            assert_eq!(processed, 7);

            let outbox_states: Vec<(String, String, i32)> = sqlx::query_as(
                "SELECT id, status, attempts FROM federation_outbox ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(
                outbox_states,
                vec![
                    ("job-01-replay".into(), "done".into(), 0),
                    ("job-02-ok".into(), "done".into(), 0),
                    ("job-03-convo-cap".into(), "pending".into(), 1),
                    ("job-04-welcome-bypass".into(), "done".into(), 0),
                    ("job-05-peer-cap".into(), "pending".into(), 1),
                    ("job-06-blocked".into(), "dead".into(), 1),
                    ("job-07-unlisted".into(), "dead".into(), 1),
                ]
            );

            let enqueued_ids: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM outbound_queue WHERE status = 'pending' ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(enqueued_ids, vec!["job-02-ok", "job-04-welcome-bypass"]);

            let backoff_due: Vec<(String, bool)> = sqlx::query_as(
                "SELECT id, next_attempt_at > $1 FROM federation_outbox \
                 WHERE id IN ('job-03-convo-cap', 'job-05-peer-cap') ORDER BY id",
            )
            .bind(t0)
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(
                backoff_due,
                vec![
                    ("job-03-convo-cap".into(), true),
                    ("job-05-peer-cap".into(), true),
                ]
            );
        })
        .await;
    }

    #[tokio::test]
    async fn failed_insert_or_settlement_falls_back_to_single_row_without_rolling_back_healthy_rows(
    ) {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            sqlx::query(
                "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
                 VALUES ('did:web:peer.example.com', 'allow', 1000, 60, $1, $1)",
            )
            .bind(t0)
            .execute(&pool)
            .await
            .unwrap();

            // Part 1: poison row fails on INSERT into outbound_queue.
            sqlx::query(
                "CREATE OR REPLACE FUNCTION fail_poison_insert() RETURNS trigger AS $$ \
                 BEGIN \
                   IF NEW.id = 'job-poison-insert' THEN \
                     RAISE EXCEPTION 'simulated insert failure'; \
                   END IF; \
                   RETURN NEW; \
                 END; \
                 $$ LANGUAGE plpgsql",
            )
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "CREATE TRIGGER trg_fail_poison_insert \
                 BEFORE INSERT ON outbound_queue \
                 FOR EACH ROW EXECUTE FUNCTION fail_poison_insert()",
            )
            .execute(&pool)
            .await
            .unwrap();

            for id in ["job-good-1", "job-poison-insert", "job-good-2"] {
                insert_job(&pool, id, t0).await;
            }

            let processed = process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert_eq!(processed, 3);

            let states: Vec<(String, String, i32)> = sqlx::query_as(
                "SELECT id, status, attempts FROM federation_outbox ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(
                states,
                vec![
                    ("job-good-1".into(), "done".into(), 0),
                    ("job-good-2".into(), "done".into(), 0),
                    ("job-poison-insert".into(), "pending".into(), 1),
                ]
            );
            let enqueued: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM outbound_queue WHERE status = 'pending' ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(enqueued, ["job-good-1", "job-good-2"]);

            sqlx::query("DROP TRIGGER trg_fail_poison_insert ON outbound_queue")
                .execute(&pool)
                .await
                .unwrap();

            // Part 2: poison row fails on settlement UPDATE in federation_outbox.
            sqlx::query(
                "CREATE OR REPLACE FUNCTION fail_poison_settle() RETURNS trigger AS $$ \
                 BEGIN \
                   IF NEW.id = 'job-poison-settle' AND NEW.status = 'done' THEN \
                     RAISE EXCEPTION 'simulated settlement failure'; \
                   END IF; \
                   RETURN NEW; \
                 END; \
                 $$ LANGUAGE plpgsql",
            )
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "CREATE TRIGGER trg_fail_poison_settle \
                 BEFORE UPDATE ON federation_outbox \
                 FOR EACH ROW EXECUTE FUNCTION fail_poison_settle()",
            )
            .execute(&pool)
            .await
            .unwrap();

            for id in ["job-good-3", "job-poison-settle", "job-good-4"] {
                insert_job(&pool, id, t0).await;
            }

            let processed = process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();
            assert_eq!(processed, 3);

            let settle_states: Vec<(String, String, i32)> = sqlx::query_as(
                "SELECT id, status, attempts FROM federation_outbox \
                 WHERE id IN ('job-good-3', 'job-poison-settle', 'job-good-4') \
                 ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(
                settle_states,
                vec![
                    ("job-good-3".into(), "done".into(), 0),
                    ("job-good-4".into(), "done".into(), 0),
                    ("job-poison-settle".into(), "pending".into(), 1),
                ]
            );
            let enqueued: Vec<String> = sqlx::query_scalar(
                "SELECT id FROM outbound_queue WHERE status = 'pending' ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(
                enqueued,
                ["job-good-1", "job-good-2", "job-good-3", "job-good-4"]
            );
        })
        .await;
    }

    #[tokio::test]
    async fn sanitized_db_error_exposes_sqlstate_without_leaking_row_values() {
        let (kind, sqlstate, msg) = format_sanitized_db_error(&sqlx::Error::PoolTimedOut);
        assert_eq!(kind, "pool_timed_out");
        assert_eq!(sqlstate, None);
        assert!(!msg.is_empty());

        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 1, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let secret_did = "did:web:secret-peer-value.example.com";
        sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
             VALUES ($1, 'allow', 1000, 60, $2, $2)",
        )
        .bind(secret_did)
        .bind(t0)
        .execute(&pool)
        .await
        .unwrap();

        let err = sqlx::query(
            "INSERT INTO federation_peers (ds_did, status, trust_score, max_requests_per_minute, created_at, updated_at) \
             VALUES ($1, 'allow', 1000, 60, $2, $2)",
        )
        .bind(secret_did)
        .bind(t0)
        .execute(&pool)
        .await
        .unwrap_err();

        let (kind, sqlstate, summary) = format_sanitized_db_error(&err);
        assert_eq!(kind, "database");
        assert_eq!(sqlstate.as_deref(), Some("23505"));
        assert!(summary.contains("[table=federation_peers]"));
        assert!(
            !summary.contains(secret_did),
            "sanitized DB error summary must not leak row values from DETAIL: {summary}"
        );
    }

    #[tokio::test]
    async fn the_per_row_fallback_keeps_a_stream_behind_its_failed_row() {
        let (pool, _db) = fresh_db::fresh_legacy_pool("fed_queue_", 2, 1).await;
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(clock.clone(), async {
            allow_peer(&pool, t0).await;
            sqlx::query(
                "CREATE FUNCTION fail_first_insert() RETURNS trigger AS $$ \
                 BEGIN \
                   IF NEW.id = 'job-1' THEN RAISE EXCEPTION 'simulated insert failure'; END IF; \
                   RETURN NEW; \
                 END; \
                 $$ LANGUAGE plpgsql",
            )
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "CREATE TRIGGER trg_fail_first_insert BEFORE INSERT ON outbound_queue \
                 FOR EACH ROW EXECUTE FUNCTION fail_first_insert()",
            )
            .execute(&pool)
            .await
            .unwrap();
            insert_stream_job(&pool, "job-1", MESSAGE_METHOD, t0).await;
            insert_stream_job(
                &pool,
                "job-2",
                MESSAGE_METHOD,
                t0 + chrono::TimeDelta::milliseconds(1),
            )
            .await;
            insert_job(&pool, "job-other", t0).await;
            clock.advance(chrono::TimeDelta::seconds(1));

            process_federation_outbox_tick_with_caps(&pool, 10, 10, 10)
                .await
                .unwrap();

            assert_eq!(queued_ids(&pool).await, ["job-other"]);
            assert_eq!(
                source_state(&pool, "job-1").await,
                ("pending".to_string(), 1)
            );
            assert_eq!(
                source_state(&pool, "job-2").await,
                ("pending".to_string(), 0)
            );
        })
        .await;
    }
}
