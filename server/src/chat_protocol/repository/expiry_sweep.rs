// Server-authored expiry sweep seams for the clean-chat protocol.
//
// Two prior-bound work families terminalize on a deterministic deadline that no
// client request is guaranteed to reach: an OPEN `chat.leaf_recovery_requests`
// row past its `expires_at`, and a PENDING `chat.welcome_deliveries` row past
// the `not_after` of the Add KeyPackage it consumed. Both hold scarce state
// while they sit due — the recovery request holds its
// `chat.key_package_reservations` row (and therefore a reserved key package),
// and the pending Welcome holds the same for its recipient — and both block the
// owner's re-request through a partial unique index
// (`leaf_recovery_requests_one_open_uq`). On a quiet conversation nothing else
// advances the coordinate, so nothing releases them.
//
// This module is the *scheduler-side input* for those two families. It owns no
// new authority and no new SQL writer:
//
//   1. `claim_due_leaf_recovery_requests` is a read-only enumeration of due OPEN
//      recovery requests. It takes no row lock: the terminalization itself
//      (`handlers::chat::recovery_scheduler::expire_one`) re-locks the exact
//      request under its own advisory lock in a fresh transaction and re-derives
//      every authoritative fact there, so a stale id from this read can only
//      produce a no-op, never a wrong write.
//
//   2. `expire_due_welcome_delivery` composes the ALREADY-BUILT welcome-expiry
//      route — `hydrate_locked_conversation_state` -> `lock_welcome_terminal` ->
//      `HydrationAuthority::plan_welcome_expiry_entry` ->
//      `prepare_welcome_terminal_execution` -> the sealed executor arm — in the
//      canonical lock order (exact recipient principal/device/key,
//      conversation aggregate, then the exact Welcome), which is exactly the order
//      `state_machine::plan_welcome_expiry_entry` documents for an expiry worker
//      and exactly the order the client acknowledge/reject facade uses. Nothing
//      here bypasses the CAS bindings, the head verify, or the plan seal: a due
//      classification is the *only* thing that produces a `PendingDue` guard, and
//      the guard is the only way into the planner.
//
// The observed instant is never caller-invented in production: `sweep_one_welcome`
// reads `date_trunc('milliseconds', transaction_timestamp())` inside its own
// transaction and rejects a non-whole-millisecond value, mirroring
// `recovery::prepare_recovery_expiry_authority`. `expire_due_welcome_delivery`
// takes the instant as a parameter for exactly the same reason the client facade
// does (the trusted instant is an input to aggregate hydration, not something the
// hydrator can invent), and the dueness gate downstream of it —
// `plan_welcome_expiry_entry`'s `observed_at < expires_at => WorkExpired` — is
// unchanged and unconditional.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    core::{
        hydrate_locked_conversation_state, lock_welcome_terminal, ConversationStateHydrationError,
        LockedWelcomeTerminal, WelcomeLockError,
    },
    execution_context::{
        apply_prepared_welcome_terminal_execution, prepare_welcome_terminal_execution,
        ExecutionContextHydrationError,
    },
};
use crate::chat_protocol::state_machine::{ExecutorError, HydrationAuthority, StateMachineError};

/// Failures the sweep seams can surface. Each stays typed so the worker's
/// retry/logging policy can distinguish "the database said no" from "this exact
/// row is not sweepable", and none is translated into an XRPC code here.
#[derive(Debug, thiserror::Error)]
#[allow(private_interfaces)]
pub enum ExpirySweepError {
    #[error("clean-chat expiry sweep database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("clean-chat expiry sweep identity lock failed: {0}")]
    Prelude(#[from] super::prelude::PreludeError),
    #[error("clean-chat expiry sweep observed a non-whole-millisecond server instant")]
    TrustedInstantMismatch,
    #[error("clean-chat expiry sweep aggregate hydration failed: {0}")]
    Aggregate(#[from] ConversationStateHydrationError),
    #[error("clean-chat expiry sweep Welcome lock failed: {0}")]
    WelcomeLock(#[from] WelcomeLockError),
    #[error("clean-chat expiry sweep planning failed: {0}")]
    StateMachine(#[from] StateMachineError),
    #[error("clean-chat expiry sweep execution hydration failed: {0}")]
    ExecutionHydration(#[from] ExecutionContextHydrationError),
    #[error("clean-chat expiry sweep execution failed: {0:?}")]
    Execution(ExecutorError),
    #[error("clean-chat expiry sweep direct request error: {0}")]
    DirectRequest(String),
    #[error("clean-chat pending device expiry error: {0}")]
    PendingDeviceExpiry(String),
}

impl From<ExecutorError> for ExpirySweepError {
    fn from(value: ExecutorError) -> Self {
        Self::Execution(value)
    }
}

// ===========================================================================
// Part 1 — due OPEN leaf-recovery requests (the input for `expire_one`).
// ===========================================================================

/// One due OPEN leaf-recovery request, carrying only the advisory identity the
/// scheduler needs to re-lock it plus the conversation id for structured logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, sqlx::FromRow)]
pub(crate) struct DueLeafRecoveryRequest {
    pub(crate) recovery_request_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) expires_at: DateTime<Utc>,
}

/// Enumerate up to `limit` OPEN leaf-recovery requests whose `expires_at` has
/// passed `observed_at`, in the deterministic global order
/// `(expires_at, recovery_request_id)`.
///
/// The read takes **no** row lock and performs no mutation. Locking here would be
/// actively wrong: `expire_one` opens its own transaction and takes the canonical
/// `pg_advisory_xact_lock` on the request's operation key, so a row lock held
/// across this read would either be released before that transaction starts (no
/// protection) or deadlock against it. Two schedulers racing on the same id
/// serialize on that advisory lock, and the loser observes a retained terminal
/// row and writes nothing.
pub(crate) async fn claim_due_leaf_recovery_requests(
    transaction: &mut Transaction<'_, Postgres>,
    observed_at: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<DueLeafRecoveryRequest>, ExpirySweepError> {
    let rows = sqlx::query_as::<_, DueLeafRecoveryRequest>(
        r#"
        SELECT lrr.recovery_request_id,
               lrr.conversation_id,
               lrr.expires_at
          FROM chat.leaf_recovery_requests lrr
         WHERE lrr.status = 'open'
           AND lrr.expires_at <= $1
         ORDER BY lrr.expires_at, lrr.recovery_request_id
         LIMIT $2
        "#,
    )
    .bind(observed_at)
    .bind(limit)
    .fetch_all(&mut **transaction)
    .await?;
    Ok(rows)
}

// ===========================================================================
// Part 2 — server-authored Welcome expiry (composition, not new authority).
// ===========================================================================

/// Durable result of one Welcome sweep attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WelcomeSweepOutcome {
    /// The exact pending-due delivery was terminalized `expired` by the sealed
    /// executor arm, and its `welcomeExpired` recovery-work item was created.
    Expired,
    /// The delivery is still pending but not yet due at `observed_at`. Nothing
    /// was written.
    NotDue,
    /// The delivery is already in a retained terminal state (acknowledged,
    /// rejected, expired, or superseded). Nothing was written.
    RetainedTerminal,
    /// The delivery is absent from the locked conversation. Nothing was written.
    Missing,
}

/// Terminalize one exact due pending Welcome delivery inside the caller's
/// transaction, in the canonical lock order.
///
/// `observed_at` must be the caller's trusted whole-millisecond server instant;
/// it becomes the aggregate's `locked_at` and therefore the guard's, and the
/// planner rejects the plan outright when it is earlier than the delivery's
/// `expires_at`. The terminal instant written is the delivery's OWN `expires_at`
/// (immutable, DB-checked), never `observed_at`, so a sweep that runs late writes
/// exactly what a sweep that ran on time would have written.
pub(crate) async fn expire_due_welcome_delivery(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    welcome_id: Uuid,
    observed_at: DateTime<Utc>,
) -> Result<WelcomeSweepOutcome, ExpirySweepError> {
    if !observed_at
        .timestamp_subsec_nanos()
        .is_multiple_of(1_000_000)
    {
        return Err(ExpirySweepError::TrustedInstantMismatch);
    }
    // Discovery grants no authority. Lock the exact stored recipient before the
    // head, then retain the existing aggregate/Welcome CAS and dueness gates.
    let recipient: Option<(String, Uuid)> = sqlx::query_as(
        "SELECT wd.recipient_did,wd.recipient_device_id FROM chat.welcome_bundles wb JOIN chat.welcome_deliveries wd USING(welcome_id) WHERE wb.conversation_id=$1 AND wb.welcome_id=$2",
    ).bind(conversation_id).bind(welcome_id).fetch_optional(&mut **transaction).await?;
    let Some((did, device_id)) = recipient else {
        return Ok(WelcomeSweepOutcome::Missing);
    };
    let scope = super::prelude::CanonicalLockScope::new(
        vec![did.clone()],
        vec![super::prelude::CanonicalDeviceIdentity::new(did, device_id)],
    )?;
    let event_scope = super::prelude::lock_conversation_event_scope(transaction, &scope).await?;
    let aggregate =
        hydrate_locked_conversation_state(transaction, conversation_id, observed_at).await?;
    let welcome_guard = match lock_welcome_terminal(transaction, &aggregate, welcome_id).await {
        Ok(LockedWelcomeTerminal::PendingDue(guard)) => guard,
        Ok(LockedWelcomeTerminal::PendingNotDue(_)) => return Ok(WelcomeSweepOutcome::NotDue),
        Ok(_) => return Ok(WelcomeSweepOutcome::RetainedTerminal),
        Err(WelcomeLockError::Missing) => return Ok(WelcomeSweepOutcome::Missing),
        Err(error) => return Err(error.into()),
    };

    let hydration = HydrationAuthority::from_locked_conversation(&aggregate)?;
    let plan = hydration
        .plan_welcome_expiry_entry(&aggregate, welcome_guard)?
        .into_persistence_plan()?;
    let prepared = prepare_welcome_terminal_execution(transaction, &plan, &event_scope).await?;
    apply_prepared_welcome_terminal_execution(prepared).await?;
    Ok(WelcomeSweepOutcome::Expired)
}

/// The trusted server instant one sweep transaction observes: the transaction's
/// own start timestamp truncated to whole milliseconds. Read from the database,
/// never from the process clock, so it is the same instant every CAS in the
/// transaction is stamped against.
pub(crate) async fn trusted_sweep_instant(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<DateTime<Utc>, ExpirySweepError> {
    let instant: DateTime<Utc> =
        sqlx::query_scalar("SELECT date_trunc('milliseconds', transaction_timestamp())")
            .fetch_one(&mut **transaction)
            .await?;
    if !instant.timestamp_subsec_nanos().is_multiple_of(1_000_000) {
        return Err(ExpirySweepError::TrustedInstantMismatch);
    }
    Ok(instant)
}

/// Enumerate the due pending Welcome deliveries a sweep cycle should attempt, in
/// a short read-only transaction of its own.
///
/// This wraps the already-built `welcome::claim_due_welcome_deliveries` claim and
/// deliberately drops its transaction (and therefore its `FOR UPDATE ... SKIP
/// LOCKED` row locks) before any terminalization runs: holding the delivery row
/// lock while `expire_due_welcome_delivery` then locks the conversation aggregate
/// would invert the canonical lock order that every client path takes
/// (conversation first, Welcome second) and risk a deadlock against live traffic.
/// Losing the claim's partitioning is harmless — a second sweeper that reaches the
/// same delivery finds it already terminal and writes nothing.
pub(crate) async fn due_welcome_delivery_targets(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<(Uuid, Uuid, DateTime<Utc>)>, ExpirySweepError> {
    let mut transaction = pool.begin().await?;
    let observed_at = trusted_sweep_instant(&mut transaction).await?;
    let due = super::welcome::claim_due_welcome_deliveries(&mut transaction, observed_at, limit)
        .await
        .map_err(|error| match error {
            super::welcome::WelcomeRepositoryError::Database(inner) => {
                ExpirySweepError::Database(inner)
            }
            _ => ExpirySweepError::TrustedInstantMismatch,
        })?;
    let targets = due
        .into_iter()
        .map(|delivery| {
            (
                delivery.conversation_id,
                delivery.welcome_id,
                delivery.expires_at,
            )
        })
        .collect();
    transaction.rollback().await?;
    Ok(targets)
}

/// Enumerate the due OPEN leaf-recovery requests a sweep cycle should attempt, in
/// a short read-only transaction of its own.
pub(crate) async fn due_leaf_recovery_targets(
    pool: &PgPool,
    limit: i64,
) -> Result<Vec<DueLeafRecoveryRequest>, ExpirySweepError> {
    let mut transaction = pool.begin().await?;
    let observed_at = trusted_sweep_instant(&mut transaction).await?;
    let due = claim_due_leaf_recovery_requests(&mut transaction, observed_at, limit).await?;
    transaction.rollback().await?;
    Ok(due)
}

/// Terminalize one exact due pending Welcome in a fresh, caller-free transaction.
/// The trusted instant is read from the database inside that transaction; no
/// caller supplies it.
pub(crate) async fn sweep_one_welcome(
    pool: &PgPool,
    conversation_id: Uuid,
    welcome_id: Uuid,
) -> Result<WelcomeSweepOutcome, ExpirySweepError> {
    let mut transaction = pool.begin().await?;
    let observed_at = trusted_sweep_instant(&mut transaction).await?;
    let outcome =
        expire_due_welcome_delivery(&mut transaction, conversation_id, welcome_id, observed_at)
            .await?;
    if matches!(outcome, WelcomeSweepOutcome::Expired) {
        transaction.commit().await?;
    } else {
        transaction.rollback().await?;
    }
    Ok(outcome)
}

/// Expire published unanswered direct requests older than 30 days.
pub async fn expire_due_published_requests(
    pool: &PgPool,
    signer: &super::direct_request_receipts::DirectRequestReceiptSigner,
    limit: i64,
) -> Result<usize, ExpirySweepError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT p.request_id
          FROM chat.direct_request_publications p
          LEFT JOIN chat.direct_request_lifecycle l USING(request_id)
         WHERE l.request_id IS NULL
           AND p.created_at <= clock_timestamp() - INTERVAL '30 days'
         ORDER BY p.created_at, p.request_id
         LIMIT $1
        "#,
    )
    .bind(limit.clamp(1, 100))
    .fetch_all(pool)
    .await?;

    let mut count = 0;
    for id in ids {
        let mut tx = pool.begin().await?;
        sqlx::query("SET LOCAL lock_timeout = '1s'")
            .execute(&mut *tx)
            .await?;
        let _operation = match super::prelude::try_lock_direct_request_operation_only(&mut tx, id)
            .await
        {
            Ok(Some(op)) => op,
            Ok(None) => {
                tx.rollback().await?;
                continue;
            }
            Err(error) => {
                let is_timeout = matches!(&error, sqlx::Error::Database(d) if d.code().as_deref() == Some("55P03"));
                if !is_timeout {
                    tracing::warn!(%error, request_id = %id, "expire_due_published_requests operation lock failed, sweep skipped");
                }
                tx.rollback().await?;
                continue;
            }
        };
        type RowTuple347 = (
            Uuid,
            String,
            Uuid,
            String,
            i64,
            String,
            Vec<u8>,
            Vec<u8>,
            i64,
        );
        let row: Option<RowTuple347> = sqlx::query_as(
            r#"
            SELECT p.conversation_id, a.actor_did, a.actor_device_id, a.actor_key_id,
                   a.actor_auth_generation, a.recipient_did, a.prepare_digest,
                   a.publication_digest, r.decision_bytes
              FROM chat.direct_request_publications p
              JOIN chat.direct_request_attempts a USING(request_id)
              JOIN chat.direct_request_lifecycle_reserves r USING(request_id)
              LEFT JOIN chat.direct_request_lifecycle l USING(request_id)
             WHERE p.request_id = $1
               AND a.status = 'published'
               AND l.request_id IS NULL
               AND p.created_at <= clock_timestamp() - INTERVAL '30 days'
            "#,
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((
            conversation_id,
            actor_did,
            actor_device_id,
            actor_key_id,
            actor_auth_generation,
            recipient_did,
            prepare_digest,
            publication_digest,
            decision_bytes,
        )) = row
        else {
            tx.rollback().await?;
            continue;
        };

        if let Err(error) = super::prelude::lock_direct_request_identity_scope(
            &mut tx,
            &[actor_did.clone(), recipient_did.clone()],
        )
        .await
        {
            let is_timeout =
                matches!(&error, sqlx::Error::Database(d) if d.code().as_deref() == Some("55P03"));
            if !is_timeout {
                tracing::warn!(%error, request_id = %id, "expire_due_published_requests identity scope lock failed, sweep skipped");
            }
            tx.rollback().await?;
            continue;
        }

        let now: DateTime<Utc> =
            sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
                .fetch_one(&mut *tx)
                .await?;

        use base64::Engine as _;
        use sha2::Digest as _;
        let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        // Lexicon: directRequestExpiredReceipt.requestKind is const "expiry"
        // and has no expiredAt. A published-request expiry binds requestDigest
        // to the publication digest; a preparation-lease expiry binds it to the
        // preparation digest. recordedAt is the expiry instant.
        let receipt_body = serde_json::json!({
            "$type": "blue.catbird.chat.defs#directRequestReceiptBody",
            "signatureDomain": "CATBIRD-DIRECT-REQUEST-OUTCOME\0",
            "protocolVersion": "2",
            "authorityDid": signer.authority_did(),
            "keyId": signer.key_id(),
            "receipt": {
                "$type": "blue.catbird.chat.defs#directRequestExpiredReceipt",
                "requestId": id.to_string(),
                "requestDigest": b64(&publication_digest),
                "preparationRequestDigest": b64(&prepare_digest),
                "actorDid": actor_did,
                "actorDeviceId": actor_device_id.to_string(),
                "actorKeyId": actor_key_id,
                "authGeneration": actor_auth_generation,
                "requestKind": "expiry",
                "recordedAt": now_str,
            }
        });

        let signed_receipt = signer
            .seal_outcome(receipt_body)
            .map_err(|e| ExpirySweepError::DirectRequest(format!("seal expired receipt: {e}")))?;
        let signed_bytes = signed_receipt.bytes();
        let receipt_sha256 = sha2::Sha256::digest(signed_bytes).to_vec();
        let operation_id = Uuid::new_v4();
        let charged_bytes = signed_bytes.len() as i64;
        if charged_bytes > decision_bytes {
            tx.rollback().await?;
            continue;
        }

        sqlx::query(
            "INSERT INTO chat.direct_request_lifecycle(request_id, conversation_id, consent, expired_at) VALUES ($1, $2, 'expired', $3)"
        )
        .bind(id)
        .bind(conversation_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO chat.direct_request_expiry_receipts(request_id, operation_id, signed_receipt, receipt_sha256, expired_at) VALUES ($1, $2, $3, $4, $5)"
        )
        .bind(id)
        .bind(operation_id)
        .bind(signed_bytes)
        .bind(&receipt_sha256)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO chat.direct_request_decision_slots(request_id, operation_id, decision_kind, charged_bytes) VALUES ($1, $2, 'expire', $3)"
        )
        .bind(id)
        .bind(operation_id)
        .bind(charged_bytes)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE chat.generations \
                SET lifecycle = 'superseded', \
                    superseded_seq = (SELECT next_entry_seq - 1 FROM chat.conversations WHERE conversation_id = $1), \
                    superseded_at = $2 \
              WHERE conversation_id = $1 \
                AND lifecycle = 'active'",
        )
        .bind(conversation_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE chat.conversations \
                SET lifecycle = 'superseded' \
              WHERE conversation_id = $1 \
                AND kind = 'direct' \
                AND protocol_version = '2' \
                AND lifecycle = 'active'",
        )
        .bind(conversation_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE chat.direct_request_transport_inbox \
                SET status = 'expired', updated_at = $2 \
              WHERE request_id = $1 \
                AND status = 'pending'",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // O7: an expired request's opening can never be imported, so every
        // coordinator copy of its ciphertext goes in the expiry transaction.
        let opening_seq: Option<i64> = sqlx::query_scalar(
            "SELECT seq FROM chat.entries WHERE transition_id = $1 AND entry_kind = $2",
        )
        .bind(id)
        .bind(super::direct_request_opening::DIRECT_REQUEST_ENTRY_KIND)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(seq) = opening_seq {
            super::direct_request_opening::prune_coordinator_opening(
                &mut tx,
                conversation_id,
                seq,
                now,
            )
            .await?;
        }

        tx.commit().await?;
        count += 1;
    }
    Ok(count)
}

/// Deterministic test entrypoint for sweeping overdue published `C33` direct requests.
#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "expiry_sweep helper exercised by unit or test-support suites"
    )
)]
pub async fn sweep_expired_published_direct_requests_for_test(
    pool: &PgPool,
    signer: &super::direct_request_receipts::DirectRequestReceiptSigner,
) -> Result<usize, ExpirySweepError> {
    expire_due_published_requests(pool, signer, 100).await
}

/// Mark devices after the 60-day inactivity window. Coarse UTC-day timestamps
/// need a one-day allowance to avoid expiring activity early.
pub async fn mark_inactive_devices(
    pool: &PgPool,
    now: DateTime<Utc>,
) -> Result<u64, ExpirySweepError> {
    let dormancy = chrono::Duration::days(crate::config::DEVICE_DORMANCY_DAYS);
    // `last_active_at` is coarse-bucketed to UTC midnight (`00:00:00Z`), which can lag
    // a late-UTC-day interaction (`23:59:59Z`) by up to 24h; add a +24h margin so the
    // dormancy threshold reflects at least 60 days of true inactivity.
    let cutoff = now - dormancy - chrono::Duration::days(1);
    let mut tx = pool.begin().await?;

    // Rows classified under the former 48-hour policy must become eligible for
    // the new quorum again. No activity timestamp is invented by the repair.
    sqlx::query(
        "UPDATE chat.devices d SET dormant_at = NULL \
          WHERE (d.user_did, d.device_id) IN ( \
              SELECT cand.user_did, cand.device_id FROM chat.devices cand \
               WHERE cand.status = 'active' AND cand.dormant_at IS NOT NULL \
                 AND cand.last_active_at > $1 \
               ORDER BY cand.user_did, cand.device_id \
               LIMIT 500 FOR UPDATE SKIP LOCKED \
          )",
    )
    .bind(cutoff)
    .execute(&mut *tx)
    .await?;

    let marked: Vec<(String, Uuid)> = sqlx::query_as(
        "UPDATE chat.devices d \
            SET dormant_at = $1 \
          WHERE (d.user_did, d.device_id) IN ( \
              SELECT cand.user_did, cand.device_id \
                FROM chat.devices cand \
               WHERE cand.status = 'active' \
                 AND cand.dormant_at IS NULL \
                 AND cand.last_active_at <= $2 \
                 AND cand.device_origin = 'local' \
               ORDER BY cand.last_active_at ASC, cand.user_did ASC, cand.device_id ASC \
               LIMIT 500 \
                 FOR UPDATE SKIP LOCKED \
          ) \
          RETURNING d.user_did, d.device_id",
    )
    .bind(now)
    .bind(cutoff)
    .fetch_all(&mut *tx)
    .await?;
    let marked_count = marked.len() as u64;
    if !marked.is_empty() {
        let user_dids: Vec<String> = marked.iter().map(|(did, _)| did.clone()).collect();
        let device_ids: Vec<Uuid> = marked.iter().map(|(_, id)| *id).collect();
        let conversations: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT ai.conversation_id \
               FROM chat.application_intervals ai \
               JOIN unnest($1::text[], $2::uuid[]) AS m(user_did, device_id) \
                 ON ai.recipient_did = m.user_did \
                AND ai.recipient_device_id = m.device_id \
              ORDER BY ai.conversation_id ASC",
        )
        .bind(&user_dids)
        .bind(&device_ids)
        .fetch_all(&mut *tx)
        .await?;
        for conversation_id in conversations {
            let _ = sqlx::query_scalar::<_, Uuid>(
                "SELECT conversation_id FROM chat.conversations WHERE conversation_id = $1 FOR UPDATE",
            )
            .bind(conversation_id)
            .fetch_optional(&mut *tx)
            .await?;
            super::delivery::prune_unblocked_for_conversation_and_notify(
                &mut tx,
                conversation_id,
                now,
            )
            .await
            .map_err(|e| match e {
                super::delivery::DeliveryRepositoryError::Database(db) => {
                    ExpirySweepError::Database(db)
                }
                other => ExpirySweepError::DirectRequest(format!(
                    "prune dormant-unblocked payloads: {other:?}"
                )),
            })?;
        }
    }
    tx.commit().await?;
    if !marked.is_empty() {
        crate::chat_protocol::device_activity::invalidate_dormant_devices(&marked, now).await;
    }
    Ok(marked_count)
}

// ===========================================================================
// Pending-device expiry — abandoned `pending_approval` devices.
// ===========================================================================

/// One pending device the sweep revoked. The worker uses it for the same
/// post-commit effects a signed `revokeDevice` triggers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpiredPendingDevice {
    pub user_did: String,
    pub device_id: Uuid,
    pub revocation_id: Uuid,
}

/// Tallies of one pending-device expiry pass.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PendingDeviceExpiryOutcome {
    /// Devices revoked and committed in this pass.
    pub expired: Vec<ExpiredPendingDevice>,
    /// Candidates left alone: busy (locked by a concurrent request), no longer
    /// eligible under the lock, or holding conversation work a server-authored
    /// revocation cannot release.
    pub skipped: usize,
    /// Candidates whose transaction failed; each was rolled back.
    pub errors: usize,
}

/// Outcome of one candidate's transaction.
enum PendingDeviceExpiry {
    Expired(ExpiredPendingDevice),
    Skipped,
}

/// Revoke up to `limit` local `pending_approval` devices that were never
/// approved or promoted and have shown no activity for `expire_after`.
///
/// A pending device's activity is its enrollment: request authentication does
/// not stamp `last_active_at` while a device is pending, so the clock runs from
/// the later of its coarse `last_active_at` day (given the same one-day margin
/// as the dormancy sweep) and its precise pending notice.
///
/// Each device is revoked in its own transaction through the ordinary terminal
/// state: an immutable `pending_expiry` row in `chat.device_revocations`, the
/// device and its current key `revoked`, every live key package retired
/// (`revoked`, or `expired` at its own `not_after` once that has passed), its
/// push-gateway binding deleted and its unblocked application payloads pruned,
/// exactly as `revokeDevice` completes. The principal row and then the device
/// row are locked `SKIP LOCKED`, the order enrollment, approval and sibling
/// revocation use, so the sweep never waits on live traffic: a busy device is
/// left for the next pass. Every eligibility fact is re-read under those
/// locks, so an approval or recovery promotion that commits first leaves the
/// device active and untouched, and one that commits after finds it revoked and
/// fails (`DeviceRevoked`, or the promotion's status compare-and-set).
///
/// A pending device that holds conversation work (a leaf, a Welcome, a direct
/// request delivery, a reservation, a reserved package, or an open leaf
/// recovery request) is never expired here: releasing that work needs the
/// signed G6 revocation planner, and a sibling can still revoke it. Chat
/// admission refuses every signed conversation mutation from a pending device,
/// so it cannot originate a membership request that would outlive it.
///
/// Those lasting exclusions are also applied before the `limit`, so a batch of
/// held devices at the head of the queue never hides eligible devices behind
/// it. They are re-read under the locks before anything is revoked.
pub async fn expire_abandoned_pending_devices(
    pool: &PgPool,
    now: DateTime<Utc>,
    expire_after: chrono::Duration,
    limit: i64,
) -> Result<PendingDeviceExpiryOutcome, ExpirySweepError> {
    let accepted_at = DateTime::from_timestamp_millis(now.timestamp_millis())
        .ok_or(ExpirySweepError::TrustedInstantMismatch)?;
    let notice_cutoff = accepted_at - expire_after;
    let activity_cutoff = notice_cutoff - chrono::Duration::days(1);
    let candidates: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT d.user_did, d.device_id \
           FROM chat.devices d \
           JOIN chat.device_promotion_audit notice \
             ON notice.user_did = d.user_did AND notice.device_id = d.device_id \
            AND notice.event_kind = 'pending_notice' \
          WHERE d.status = 'pending_approval' AND d.revoked_at IS NULL \
            AND d.device_origin = 'local' \
            AND d.last_active_at <= $1 \
            AND notice.recorded_at <= $2 \
            AND NOT EXISTS (SELECT 1 FROM chat.device_promotion_audit p \
                             WHERE p.user_did = d.user_did AND p.device_id = d.device_id \
                               AND p.event_kind = 'recovery_promoted') \
            AND NOT EXISTS (SELECT 1 FROM chat.device_approvals a \
                             WHERE a.target_did = d.user_did \
                               AND a.target_device_id = d.device_id) \
            AND NOT EXISTS (SELECT 1 FROM chat.member_devices m \
                             WHERE m.user_did = d.user_did AND m.device_id = d.device_id) \
            AND NOT EXISTS (SELECT 1 FROM chat.welcome_deliveries w \
                             WHERE w.recipient_did = d.user_did \
                               AND w.recipient_device_id = d.device_id) \
            AND NOT EXISTS (SELECT 1 FROM chat.direct_request_device_deliveries r \
                             WHERE r.owner_did = d.user_did AND r.owner_device_id = d.device_id) \
            AND NOT EXISTS (SELECT 1 FROM chat.key_package_reservations kr \
                             WHERE kr.status = 'active' \
                               AND ((kr.recipient_did = d.user_did \
                                     AND kr.recipient_device_id = d.device_id) \
                                 OR (kr.requester_did = d.user_did \
                                     AND kr.requester_device_id = d.device_id))) \
            AND NOT EXISTS (SELECT 1 FROM chat.leaf_recovery_requests lr \
                             WHERE lr.requester_did = d.user_did \
                               AND lr.requester_device_id = d.device_id \
                               AND lr.status = 'open') \
            AND NOT EXISTS (SELECT 1 FROM chat.key_packages kp \
                             WHERE kp.owner_did = d.user_did AND kp.owner_device_id = d.device_id \
                               AND kp.status = 'reserved') \
          ORDER BY d.last_active_at ASC, d.user_did ASC, d.device_id ASC \
          LIMIT $3",
    )
    .bind(activity_cutoff)
    .bind(notice_cutoff)
    .bind(limit)
    .fetch_all(pool)
    .await?;

    let mut outcome = PendingDeviceExpiryOutcome::default();
    for (user_did, device_id) in candidates {
        match expire_one_pending_device(
            pool,
            &user_did,
            device_id,
            accepted_at,
            activity_cutoff,
            notice_cutoff,
        )
        .await
        {
            Ok(PendingDeviceExpiry::Expired(expired)) => outcome.expired.push(expired),
            Ok(PendingDeviceExpiry::Skipped) => outcome.skipped += 1,
            Err(error) => {
                outcome.errors += 1;
                tracing::warn!(
                    user_did = %crate::crypto::redact_for_log(&user_did),
                    device_id = %device_id,
                    %error,
                    "pending device expiry failed; the device stays pending"
                );
            }
        }
    }
    Ok(outcome)
}

#[derive(sqlx::FromRow)]
struct LockedPendingDevice {
    status: String,
    device_origin: String,
    auth_generation: i64,
    last_active_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    notice_at: Option<DateTime<Utc>>,
    ever_approved: bool,
    holds_conversation_work: bool,
}

async fn expire_one_pending_device(
    pool: &PgPool,
    user_did: &str,
    device_id: Uuid,
    accepted_at: DateTime<Utc>,
    activity_cutoff: DateTime<Utc>,
    notice_cutoff: DateTime<Utc>,
) -> Result<PendingDeviceExpiry, ExpirySweepError> {
    let mut tx = pool.begin().await?;
    let principal: Option<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.principals WHERE user_did = $1 FOR UPDATE SKIP LOCKED",
    )
    .bind(user_did)
    .fetch_optional(&mut *tx)
    .await?;
    if principal.is_none() {
        tx.rollback().await?;
        return Ok(PendingDeviceExpiry::Skipped);
    }
    let device: Option<LockedPendingDevice> = sqlx::query_as(
        "SELECT d.status, d.device_origin, d.auth_generation, d.last_active_at, d.updated_at, \
                (SELECT n.recorded_at FROM chat.device_promotion_audit n \
                  WHERE n.user_did = d.user_did AND n.device_id = d.device_id \
                    AND n.event_kind = 'pending_notice') AS notice_at, \
                (EXISTS (SELECT 1 FROM chat.device_promotion_audit p \
                          WHERE p.user_did = d.user_did AND p.device_id = d.device_id \
                            AND p.event_kind = 'recovery_promoted') \
                 OR EXISTS (SELECT 1 FROM chat.device_approvals a \
                             WHERE a.target_did = d.user_did \
                               AND a.target_device_id = d.device_id)) AS ever_approved, \
                (EXISTS (SELECT 1 FROM chat.member_devices m \
                          WHERE m.user_did = d.user_did AND m.device_id = d.device_id) \
                 OR EXISTS (SELECT 1 FROM chat.welcome_deliveries w \
                             WHERE w.recipient_did = d.user_did \
                               AND w.recipient_device_id = d.device_id) \
                 OR EXISTS (SELECT 1 FROM chat.direct_request_device_deliveries r \
                             WHERE r.owner_did = d.user_did AND r.owner_device_id = d.device_id) \
                 OR EXISTS (SELECT 1 FROM chat.key_package_reservations kr \
                             WHERE kr.status = 'active' \
                               AND ((kr.recipient_did = d.user_did \
                                     AND kr.recipient_device_id = d.device_id) \
                                 OR (kr.requester_did = d.user_did \
                                     AND kr.requester_device_id = d.device_id))) \
                 OR EXISTS (SELECT 1 FROM chat.leaf_recovery_requests lr \
                             WHERE lr.requester_did = d.user_did \
                               AND lr.requester_device_id = d.device_id \
                               AND lr.status = 'open')) AS holds_conversation_work \
           FROM chat.devices d \
          WHERE d.user_did = $1 AND d.device_id = $2 \
          FOR UPDATE OF d SKIP LOCKED",
    )
    .bind(user_did)
    .bind(device_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(device) = device else {
        tx.rollback().await?;
        return Ok(PendingDeviceExpiry::Skipped);
    };
    let eligible = device.status == "pending_approval"
        && device.device_origin == "local"
        && device.last_active_at <= activity_cutoff
        && device
            .notice_at
            .is_some_and(|notice| notice <= notice_cutoff)
        && !device.ever_approved
        && !device.holds_conversation_work
        && device.updated_at <= accepted_at;
    if !eligible {
        tx.rollback().await?;
        return Ok(PendingDeviceExpiry::Skipped);
    }
    let packages: Vec<(Vec<u8>, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT key_package_ref, status, not_after FROM chat.key_packages \
          WHERE owner_did = $1 AND owner_device_id = $2 \
            AND status IN ('available', 'reserved') \
          ORDER BY key_package_ref \
          FOR UPDATE",
    )
    .bind(user_did)
    .bind(device_id)
    .fetch_all(&mut *tx)
    .await?;
    if packages.iter().any(|(_, status, _)| status != "available") {
        tx.rollback().await?;
        return Ok(PendingDeviceExpiry::Skipped);
    }

    let revocation_id = Uuid::new_v4();
    super::transition::insert_pending_device_expiry_revocation(
        &mut tx,
        revocation_id,
        user_did,
        device_id,
        device.auth_generation,
        accepted_at,
    )
    .await
    .map_err(pending_expiry_write_error)?;
    super::transition::cas_registration_revoke(
        &mut tx,
        &super::transition::RegistrationRevoke {
            target_did: user_did.to_owned(),
            target_device_id: device_id,
            expected_auth_generation: device.auth_generation,
            revocation_id,
            revoked_at: accepted_at,
        },
    )
    .await
    .map_err(pending_expiry_write_error)?;
    for (key_package_ref, _, not_after) in &packages {
        let successor = if *not_after <= accepted_at {
            super::transition::PackageSuccessor::Expire {
                terminal_at: *not_after,
            }
        } else {
            super::transition::PackageSuccessor::Revoke {
                terminal_revocation_id: revocation_id,
                terminal_at: accepted_at,
            }
        };
        super::transition::cas_key_package_status(
            &mut tx,
            key_package_ref,
            super::transition::PackageStatus::Available,
            &successor,
        )
        .await
        .map_err(pending_expiry_write_error)?;
    }
    sqlx::query("DELETE FROM chat.push_gateway_bindings WHERE user_did = $1 AND device_id = $2")
        .bind(user_did)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    super::delivery::prune_unblocked_for_device_and_notify(
        &mut tx,
        user_did,
        device_id,
        accepted_at,
    )
    .await
    .map_err(|error| match error {
        super::delivery::DeliveryRepositoryError::Database(db) => ExpirySweepError::Database(db),
        other => ExpirySweepError::PendingDeviceExpiry(format!(
            "prune expired pending device payloads: {other:?}"
        )),
    })?;
    tx.commit().await?;
    tracing::info!(
        user_did = %crate::crypto::redact_for_log(user_did),
        device_id = %device_id,
        revocation_id = %revocation_id,
        "expired abandoned pending chat device"
    );
    Ok(PendingDeviceExpiry::Expired(ExpiredPendingDevice {
        user_did: user_did.to_owned(),
        device_id,
        revocation_id,
    }))
}

fn pending_expiry_write_error(
    error: super::transition::TransitionRepositoryError,
) -> ExpirySweepError {
    match error {
        super::transition::TransitionRepositoryError::Database(db) => {
            ExpirySweepError::Database(db)
        }
        other => ExpirySweepError::PendingDeviceExpiry(format!("{other:?}")),
    }
}

/// Delete up to `limit` outbound routes no pair coordinator answered, an hour
/// after they were recorded. Identical prepares that all failed transiently
/// leave such a route; by then the hourly route quota no longer counts it, and
/// the pair owner fence binds it only until its `binding_expires_at`. Answered
/// routes, and every receipt, inbox and idempotency row, stay.
pub async fn delete_unanswered_outbound_routes(
    pool: &PgPool,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, ExpirySweepError> {
    let result = sqlx::query(
        "DELETE FROM chat.direct_request_outbound_routes \
          WHERE answered_at IS NULL \
            AND request_id IN ( \
                SELECT request_id FROM chat.direct_request_outbound_routes \
                 WHERE answered_at IS NULL AND created_at <= $1 \
                 ORDER BY created_at, request_id \
                 LIMIT $2 \
                   FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - chrono::Duration::hours(1))
    .bind(limit)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// How long an accepted service-auth token is remembered after it expires. The
/// verifier refuses an expired token outright, so the record stops mattering at
/// `token_exp`; the hour only absorbs clock differences between server hosts.
const SERVICE_AUTH_ADMISSION_RETENTION: chrono::Duration = chrono::Duration::hours(1);

/// Delete up to `limit` one-use service-auth records, oldest first, once their
/// token has been expired for [`SERVICE_AUTH_ADMISSION_RETENTION`]. Each record
/// names an account, a device, an endpoint and a time, so keeping them longer
/// would leave a history of who used chat and when.
pub async fn delete_expired_service_auth_admissions(
    pool: &PgPool,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, ExpirySweepError> {
    let result = sqlx::query(
        "DELETE FROM chat.service_auth_admissions \
          WHERE admission_id IN ( \
                SELECT admission_id FROM chat.service_auth_admissions \
                 WHERE token_exp <= $1 \
                 ORDER BY token_exp, admission_id \
                 LIMIT $2 \
                   FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - SERVICE_AUTH_ADMISSION_RETENTION)
    .bind(limit)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Reclaim up to `limit` expired inventory sessions of any device, with their
/// items, tickets and receipts. The request path targets only the device that
/// came back; leaving the target settings unset selects every device.
pub async fn reclaim_expired_inventory_sessions(
    pool: &PgPool,
    limit: i32,
) -> Result<i64, ExpirySweepError> {
    Ok(
        sqlx::query_scalar("SELECT chat.gc_expired_inventory_sessions($1)")
            .bind(limit)
            .fetch_one(pool)
            .await?,
    )
}

/// [`reclaim_expired_inventory_sessions`] for the separate own-device lists.
pub async fn reclaim_expired_device_inventory_sessions(
    pool: &PgPool,
    limit: i32,
) -> Result<i64, ExpirySweepError> {
    Ok(
        sqlx::query_scalar("SELECT chat.gc_expired_device_inventory_sessions($1)")
            .bind(limit)
            .fetch_one(pool)
            .await?,
    )
}

/// Delete expired member-home recovery routes and completed lifecycle replays.
/// Active recovery bindings use the sequencer's deadline; exact response
/// replays use the direct API's fixed 24-hour idempotency retention.
pub async fn delete_expired_remote_lifecycle_state(
    pool: &PgPool,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, ExpirySweepError> {
    let mut transaction = pool.begin().await?;
    let bindings = sqlx::query(
        "DELETE FROM chat.remote_lifecycle_recovery_bindings \
          WHERE recovery_request_id IN ( \
              SELECT recovery_request_id FROM chat.remote_lifecycle_recovery_bindings \
               WHERE expires_at <= $1 ORDER BY expires_at,recovery_request_id \
               LIMIT $2 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now)
    .bind(limit)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    let replays = sqlx::query(
        "DELETE FROM chat.remote_lifecycle_operation_replays \
          WHERE (actor_did,actor_device_id,endpoint_nsid,operation_id) IN ( \
              SELECT actor_did,actor_device_id,endpoint_nsid,operation_id \
                FROM chat.remote_lifecycle_operation_replays \
               WHERE expires_at <= $1 \
               ORDER BY expires_at,actor_did,actor_device_id,endpoint_nsid,operation_id \
               LIMIT $2 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now)
    .bind(limit)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    transaction.commit().await?;
    Ok(bindings + replays)
}

/// Hard ceiling sweep (30 days):
/// prune application ciphertext at 30 days while archive-content qualification
/// remains fail-closed, keeping contiguous `seq` skeletons,
/// `sequencer_receipt_bytes`, and all `#commitEntry` / control ratchet entries
/// intact (`#directRequestEntry` openings keep the same 30-day ceiling).
/// A sequencer queues the same signed entries-pruned notices as an ACK prune in
/// the same transaction; without its S2S signer it prunes nothing it must notify.
pub async fn prune_expired_application_payloads(
    pool: &PgPool,
    now: DateTime<Utc>,
) -> Result<u64, ExpirySweepError> {
    let app_cutoff = now - chrono::Duration::days(crate::config::APPLICATION_RETENTION_DAYS);
    let opening_cutoff = now - chrono::Duration::days(30);
    let channel_default_days = crate::config::channel_retention_days_from_env();
    let has_channel_retention: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 \
               FROM pg_attribute a \
               JOIN pg_class c ON c.oid = a.attrelid \
               JOIN pg_namespace n ON n.oid = c.relnamespace \
              WHERE n.nspname = 'chat' \
                AND c.relname = 'conversations' \
                AND a.attname = 'channel_retention_days' \
                AND a.attnum > 0 \
                AND NOT a.attisdropped \
         )",
    )
    .fetch_one(pool)
    .await?;
    let targets: Vec<(Uuid, i64, i64)> = if has_channel_retention {
        sqlx::query_as(
            "SELECT e.conversation_id, e.generation, e.seq \
               FROM chat.entries e \
               JOIN chat.conversations c ON c.conversation_id = e.conversation_id \
              WHERE e.entry_kind = 'blue.catbird.chat.defs#applicationEntry' \
                AND e.payload_pruned_at IS NULL \
                AND ( \
                    (c.kind <> 'channel' AND e.received_at <= $1) \
                    OR (c.kind = 'channel' \
                        AND e.received_at <= ($2 - make_interval(days => COALESCE(c.channel_retention_days, $3)::int))) \
                ) \
              ORDER BY e.received_at ASC, e.conversation_id ASC, e.seq ASC \
              LIMIT 256",
        )
        .bind(app_cutoff)
        .bind(now)
        .bind(channel_default_days as i32)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as(
            "SELECT e.conversation_id, e.generation, e.seq \
               FROM chat.entries e \
              WHERE e.entry_kind = 'blue.catbird.chat.defs#applicationEntry' \
                AND e.payload_pruned_at IS NULL \
                AND e.received_at <= $1 \
              ORDER BY e.received_at ASC, e.conversation_id ASC, e.seq ASC \
              LIMIT 256",
        )
        .bind(app_cutoff)
        .fetch_all(pool)
        .await?
    };
    let mut batches: std::collections::BTreeMap<(Uuid, i64), Vec<i64>> = Default::default();
    for (conversation_id, generation, seq) in targets {
        batches
            .entry((conversation_id, generation))
            .or_default()
            .push(seq);
    }

    let mut pruned = 0_u64;
    for ((conversation_id, generation), mut seqs) in batches {
        seqs.sort_unstable();
        let mut tx = pool.begin().await?;
        let mut erased = Vec::with_capacity(seqs.len());
        for seq in seqs {
            if super::delivery::prune_application_entry_payload(&mut tx, conversation_id, seq, now)
                .await
                .map_err(|e| ExpirySweepError::DirectRequest(format!("prune ttl payload: {e:?}")))?
            {
                erased.push(seq);
            }
        }
        match crate::federation::group_relay::enqueue_entries_pruned_notices(
            &mut tx,
            conversation_id,
            generation,
            &erased,
            now,
        )
        .await
        {
            Ok(()) => {}
            Err(crate::federation::group_relay::SignedRelayError::SignerUnavailable) => {
                tracing::error!(
                    conversation_id = %crate::crypto::redact_for_log(&conversation_id.hyphenated().to_string()),
                    "ttl prune refused: no S2S signing key for its entries-pruned notice"
                );
                tx.rollback().await?;
                continue;
            }
            Err(crate::federation::group_relay::SignedRelayError::Storage(error)) => {
                return Err(ExpirySweepError::DirectRequest(format!(
                    "queue ttl entries-pruned notice: {error}"
                )));
            }
        }
        tx.commit().await?;
        pruned += erased.len() as u64;
    }

    // ponytail: 256 legacy rows per cycle; loop here if a large pre-migration backlog exists.
    let legacy: Vec<(Uuid, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT conversation_id, seq, entry_bytes FROM chat.direct_request_transport_entries \
          WHERE evidence_pending ORDER BY created_at, conversation_id, seq LIMIT 256",
    )
    .fetch_all(pool)
    .await?;
    let mut connection = pool.acquire().await?;
    for (conversation_id, seq, entry_bytes) in legacy {
        if let Err(error) = super::delivery::classify_legacy_transport_entry(
            &mut connection,
            conversation_id,
            seq,
            &entry_bytes,
        )
        .await
        {
            // A malformed legacy row keeps its bytes rather than gaining false evidence.
            tracing::warn!(
                conversation_id = %crate::crypto::redact_for_log(&conversation_id.hyphenated().to_string()),
                seq,
                %error,
                "legacy transport entry left unclassified"
            );
        }
    }
    drop(connection);

    let transport: Vec<(Uuid, i64, DateTime<Utc>)> = if has_channel_retention {
        sqlx::query_as(
            "SELECT te.conversation_id, te.seq, \
                    CASE WHEN c.kind = 'channel' OR te.channel_broadcast \
                         THEN $2 - make_interval(days => COALESCE(c.channel_retention_days, $3)::int) \
                         ELSE $1 \
                    END AS effective_cutoff \
               FROM chat.direct_request_transport_entries te \
               LEFT JOIN chat.conversations c ON c.conversation_id = te.conversation_id \
              WHERE te.application_message_id IS NOT NULL \
                AND te.payload_pruned_at IS NULL \
                AND chat.transport_application_retention_start(te.pruned_entry_bytes, te.created_at, te.conversation_id, te.entry_id, te.seq) \
                    <= CASE WHEN c.kind = 'channel' OR te.channel_broadcast \
                            THEN $2 - make_interval(days => COALESCE(c.channel_retention_days, $3)::int) \
                            ELSE $1 \
                       END \
              ORDER BY chat.transport_application_retention_start(te.pruned_entry_bytes, te.created_at, te.conversation_id, te.entry_id, te.seq), \
                       te.conversation_id, te.seq \
              LIMIT 256",
        )
        .bind(app_cutoff)
        .bind(now)
        .bind(channel_default_days as i32)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, (Uuid, i64)>(
            "SELECT conversation_id, seq FROM chat.direct_request_transport_entries \
              WHERE application_message_id IS NOT NULL AND payload_pruned_at IS NULL \
                AND chat.transport_application_retention_start(pruned_entry_bytes, created_at, conversation_id, entry_id, seq) <= $1 \
              ORDER BY chat.transport_application_retention_start(pruned_entry_bytes, created_at, conversation_id, entry_id, seq), conversation_id, seq \
              LIMIT 256",
        )
        .bind(app_cutoff)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(cid, seq)| (cid, seq, app_cutoff))
        .collect()
    };
    for (conversation_id, seq, effective_cutoff) in transport {
        let mut tx = pool.begin().await?;
        let did_prune = super::delivery::prune_expired_transport_application_payload(
            &mut tx,
            conversation_id,
            seq,
            effective_cutoff,
            now,
        )
        .await
        .map_err(|e| ExpirySweepError::DirectRequest(format!("prune ttl transport: {e:?}")))?;
        if did_prune {
            tx.commit().await?;
            pruned += 1;
        } else {
            tx.rollback().await?;
        }
    }

    // O7: no `sendMessage` receipt keeps its ciphertext past the ceiling either,
    // including one whose entry a close wiped or an earlier release pruned. Not
    // application payloads here; not counted.
    let mut tx = pool.begin().await?;
    super::delivery::erase_idempotency_payloads(
        &mut tx,
        super::delivery::ReceiptErasure::CompletedBy(app_cutoff),
        now,
    )
    .await?;
    tx.commit().await?;

    // O7: openings follow their 30-day ceiling on both homes. They are not
    // application payloads and are not counted here.
    super::direct_request_opening::prune_expired_coordinator_openings(pool, opening_cutoff, now)
        .await?;
    super::direct_request_opening::prune_due_transport_openings(pool, opening_cutoff, now).await?;
    Ok(pruned)
}

/// Prune heavy artifacts of requests terminal (closed or expired) for >14 days
/// and release their retained charge. The retained charge is additive over
/// independently stored blobs plus the precharged lifecycle reserve, so the
/// released amount is exactly (a) the bytes of the pruned publication and
/// delivery-provenance columns, each of which the charge counted once, including
/// the opening columns an earlier O7 prune cleared (`opening_pruned_bytes`), plus
/// (b) the unconsumed lifecycle reserve: a terminal request can record no
/// further decision, and every Welcome import window closed before this
/// horizon (import_until <= publication + 7 days < terminal + 14 days).
/// Transition/entry copies, rows, the attempt tombstone and consumed
/// decision/Welcome slots stay charged.
pub async fn prune_terminal_request_artifacts(
    pool: &PgPool,
    limit: i64,
) -> Result<usize, ExpirySweepError> {
    let candidates: Vec<(Uuid, String)> = sqlx::query_as(
        r#"
        SELECT l.request_id, l.consent
          FROM chat.direct_request_lifecycle l
          JOIN chat.direct_request_publications p USING(request_id)
         WHERE l.consent IN ('closed', 'expired')
           AND COALESCE(l.closed_at, l.expired_at) <= clock_timestamp() - INTERVAL '14 days'
           AND p.pruned_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM chat.direct_request_retained_releases r WHERE r.request_id = l.request_id)
         ORDER BY COALESCE(l.closed_at, l.expired_at), l.request_id
         LIMIT $1
        "#
    )
    .bind(limit.clamp(1, 100))
    .fetch_all(pool)
    .await?;

    let mut count = 0;
    for (id, _consent) in candidates {
        let mut tx = pool.begin().await?;
        sqlx::query("SET LOCAL lock_timeout = '1s'")
            .execute(&mut *tx)
            .await?;
        let _operation = match super::prelude::try_lock_direct_request_operation_only(&mut tx, id)
            .await
        {
            Ok(Some(op)) => op,
            Ok(None) => {
                tx.rollback().await?;
                continue;
            }
            Err(error) => {
                let is_timeout = matches!(&error, sqlx::Error::Database(d) if d.code().as_deref() == Some("55P03"));
                if !is_timeout {
                    tracing::warn!(%error, request_id = %id, "prune_terminal_request_artifacts operation lock failed, sweep skipped");
                }
                tx.rollback().await?;
                continue;
            }
        };

        let row: Option<(String, i64, i64, i64)> = sqlx::query_as(
            r#"
            SELECT l.consent,
                   c.charged_bytes,
                   (COALESCE(octet_length(p.signed_publication), 0)
                    + COALESCE(octet_length(p.request_entry), 0)
                    + COALESCE(octet_length(p.final_group_info), 0)
                    + COALESCE(octet_length(p.full_welcome), 0)
                    + COALESCE(octet_length(p.initial_ciphertext), 0)
                    + COALESCE(octet_length(p.metadata_snapshot), 0)
                    + COALESCE((SELECT sum(octet_length(d.provenance)) FROM chat.direct_request_device_deliveries d WHERE d.request_id = $1), 0)
                    + COALESCE((to_jsonb(p) ->> 'opening_pruned_bytes')::bigint, 0))::bigint AS pruned_bytes,
                   GREATEST(0, r.decision_bytes + r.welcome_bytes_per_delivery * r.delivery_count
                    - COALESCE((SELECT sum(s.charged_bytes) FROM chat.direct_request_decision_slots s WHERE s.request_id = $1), 0)
                    - COALESCE((SELECT sum(w.charged_bytes) FROM chat.direct_request_welcome_slots w WHERE w.request_id = $1), 0))::bigint AS unused_reserve
              FROM chat.direct_request_lifecycle l
              JOIN chat.direct_request_publications p USING(request_id)
              JOIN chat.direct_request_retained_charges c USING(request_id)
              JOIN chat.direct_request_lifecycle_reserves r USING(request_id)
             WHERE l.request_id = $1
               AND l.consent IN ('closed', 'expired')
               AND COALESCE(l.closed_at, l.expired_at) <= clock_timestamp() - INTERVAL '14 days'
               AND p.pruned_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM chat.direct_request_retained_releases x WHERE x.request_id = l.request_id)
            "#
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((actual_consent, charged_bytes, pruned_bytes, unused_reserve)) = row else {
            tx.rollback().await?;
            continue;
        };
        let released_bytes = (pruned_bytes + unused_reserve).min(charged_bytes);
        if released_bytes < 1 {
            tx.rollback().await?;
            continue;
        }
        let reason = if actual_consent == "closed" {
            "closed_pruned"
        } else {
            "expired_pruned"
        };

        let now: DateTime<Utc> =
            sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
                .fetch_one(&mut *tx)
                .await?;

        sqlx::query(
            "INSERT INTO chat.direct_request_retained_releases(request_id, released_bytes, released_at, reason) VALUES ($1, $2, $3, $4)"
        )
        .bind(id)
        .bind(released_bytes)
        .bind(now)
        .bind(reason)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            UPDATE chat.direct_request_publications
                SET signed_publication = NULL,
                    request_entry = NULL,
                    final_group_info = NULL,
                    full_welcome = NULL,
                    initial_ciphertext = NULL,
                    metadata_snapshot = NULL,
                    pruned_at = $2
              WHERE request_id = $1
            "#,
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE chat.direct_request_device_deliveries SET provenance = NULL WHERE request_id = $1"
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        count += 1;
    }
    Ok(count)
}

/// Delete expired out-of-band channel epoch ratchet trees (`chat.epoch_ratchet_trees`)
/// past their retention window (`<= 24h` Welcome TTL).
pub async fn prune_expired_epoch_ratchet_trees(
    pool: &PgPool,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<usize, ExpirySweepError> {
    let result = sqlx::query(
        r#"
        DELETE FROM chat.epoch_ratchet_trees
         WHERE (conversation_id, generation, epoch, tree_hash) IN (
             SELECT conversation_id, generation, epoch, tree_hash
               FROM chat.epoch_ratchet_trees
              WHERE expires_at <= $1
              ORDER BY expires_at, conversation_id, generation, epoch
              LIMIT $2
         )
        "#,
    )
    .bind(now)
    .bind(limit.clamp(1, 512))
    .execute(pool)
    .await?;
    Ok(result.rows_affected() as usize)
}
