//! MLS account deletion sequencing (`accountDeletedEntry`), federated deletion
//! relay enqueueing, and held application ciphertext / receipt erasure.

use axum::http::StatusCode;
use chrono::{DateTime, Duration, SecondsFormat, SubsecRound as _, Utc};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::{Connection as _, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::chat_protocol::repository::{delivery, entry_read::AccountDeletedServerFields};
use crate::federation::group_relay::{
    enqueue_entries_pruned_notices, enqueue_transport_control_entry, C33PeerHomes, SignedRelayError,
};
use crate::federation::receipt::{AccountDeletion, AccountDeletionEvidence, I13ReceiptSigner};
use crate::federation::FederationError;
use crate::storage::DbPool;

/// Days a completed deletion's response stays replayable.
pub const OPERATION_RETENTION_DAYS: i64 = 7;

const ACCOUNT_DELETED_ENTRY_KIND: &str = "blue.catbird.chat.defs#accountDeletedEntry";

#[derive(Debug, Clone)]
pub struct AccountDeletionError {
    status: StatusCode,
    name: &'static str,
    message: String,
    retry_after: Option<u64>,
}

impl AccountDeletionError {
    pub fn new(status: StatusCode, name: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            name,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "InvalidRequest", message)
    }

    pub fn not_authorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "NotAuthorized", message)
    }

    pub fn device_revoked() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "DeviceRevoked",
            "the calling chat device is not current",
        )
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "internal server error",
        )
    }

    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn retry_after(&self) -> Option<u64> {
        self.retry_after
    }
}

impl std::fmt::Display for AccountDeletionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status, self.name, self.message)
    }
}

impl axum::response::IntoResponse for AccountDeletionError {
    fn into_response(self) -> axum::response::Response {
        let mut response = (
            self.status,
            axum::Json(serde_json::json!({
                "error": self.name,
                "message": self.message,
            })),
        )
            .into_response();
        if let Some(secs) = self.retry_after {
            if let Ok(value) = axum::http::HeaderValue::from_str(&secs.to_string()) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        response
    }
}

impl std::error::Error for AccountDeletionError {}

impl From<sqlx::Error> for AccountDeletionError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "account deletion database query failed");
        Self::internal()
    }
}

/// The home records no bare account identifier in the queue erasure tag.
fn account_erasure_digest(did: &str, operation: &[u8; 16]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"CATBIRD-LABYRINTH-ACCOUNT-ERASURE-V1\0")
        .chain_update(operation)
        .chain_update(did.as_bytes())
        .finalize()
        .into()
}

/// A positive match is evidence of pending work. An empty queue cannot establish
/// the account's lifetime home history or transitive completion at other servers.
pub(crate) async fn has_pending_peer_erasure(
    pool: &DbPool,
    did: &str,
    operation: &[u8; 16],
) -> Result<bool, AccountDeletionError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.outbound_queue
          WHERE erasure_operation_digest=$1 AND status IN ('pending', 'in_flight'))",
    )
    .bind(account_erasure_digest(did, operation).as_slice())
    .fetch_one(pool)
    .await?)
}

/// `deleteAccountData`: sequence `blue.catbird.chat.defs#accountDeletedEntry`, signed by
/// `receipt_signer`, across every active conversation this DS sequences where `did`
/// currently holds active membership, queueing each C33 pair's entry to the peer's
/// transport-only home `c33_peers` names, and queue the deletion's signed relay to the
/// sequencer of every group mirror or C33 transport-only conversation `did` takes or took
/// part in, which applies it there; a mirror is never written here. Prune the ciphertext
/// of every application message `did` sent through a conversation this DS sequences, and
/// of every direct-request opening `did` sent that this DS holds as the pair's coordinator
/// or transport-only home, and erase the payload of every `sendMessage` receipt `did`
/// completed here, purge push gateway bindings for `did`, and clear the rows this server
/// still holds from its time as a Partridge and Space host. The run-once claim and the
/// 7-day `chat.account_deletion_receipts` idempotency record stay. A DS that cannot sign
/// an owed entry or relay refuses the whole deletion (`SignerUnavailable`), as does a C33
/// pair `c33_peers` did not resolve (`PeerHomeUnavailable`).
pub async fn purge_account(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> Result<usize, AccountDeletionError> {
    let mut tx = conn.begin().await?;
    if let Some(evidence) = evidence {
        let operation = evidence
            .operation_id()
            .map_err(AccountDeletionError::invalid)?;
        let operation_digest = account_erasure_digest(did, &operation);
        // Preserves idempotency after the response expires, without retaining the erased
        // account identifier or a per-account history in the home ledger.
        let claimed = sqlx::query(
            "INSERT INTO chat.account_erasure_claims(operation_digest, cutoff)
             VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(operation_digest.as_slice())
        .bind(at)
        .execute(&mut *tx)
        .await?;
        if claimed.rows_affected() == 0 {
            return Ok(0);
        }
        // Every nested fan-out, relay and prune notice inherits this transaction-local tag.
        // No unrelated request can share it, even on a reused pool connection.
        sqlx::query("SELECT set_config('catbird.erasure_operation', $1, true)")
            .bind(hex::encode(operation_digest))
            .execute(&mut *tx)
            .await?;
    }
    let sequenced =
        purge_new_account_operation(&mut tx, did, at, receipt_signer, c33_peers, evidence).await?;
    tx.commit().await?;
    Ok(sequenced)
}

async fn purge_new_account_operation(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> Result<usize, AccountDeletionError> {
    let mut tx = conn.begin().await?;
    lock_account_conversations(&mut tx, did).await?;
    let sequenced = sequence_account_deleted_entries(
        &mut tx,
        did,
        at,
        receipt_signer,
        c33_peers,
        evidence,
        DeletionPhase::DirectAndGroups,
    )
    .await?;
    crate::federation::group_relay::enqueue_account_deletion_relays(&mut tx, did, at, evidence)
        .await
        .map_err(relay_failure)?;
    tx.commit().await?;
    prune_application_ciphertext(conn, did, at).await?;
    let mut tx = conn.begin().await?;
    crate::chat_protocol::repository::direct_request_opening::prune_held_transport_openings_sent_by(
        &mut tx, did, at,
    )
    .await?;
    delivery::prune_held_transport_applications_sent_by(&mut tx, did, at)
        .await
        .map_err(|error| {
            tracing::error!(?error, "prune held transport application payloads");
            AccountDeletionError::internal()
        })?;
    delivery::erase_idempotency_payloads(&mut tx, delivery::ReceiptErasure::Principal(did), at)
        .await?;
    tx.commit().await?;
    sqlx::query("DELETE FROM chat.push_gateway_bindings WHERE user_did = $1")
        .bind(did)
        .execute(&mut *conn)
        .await?;
    // `chat.channel_workspace_bindings` keeps who bound a channel: that repeats the signed control
    // entry every member already holds, like the actor on any other transition.
    for statement in [
        "DELETE FROM chat.channel_push_subscriptions WHERE user_did = $1",
        "DELETE FROM chat.channel_device_cursors WHERE user_did = $1",
        "DELETE FROM chat.channel_close_memberships WHERE user_did = $1",
    ] {
        sqlx::query(statement).bind(did).execute(&mut *conn).await?;
    }
    purge_former_host_rows(conn, did, at).await?;
    // Channels come last: see `sequence_channel_account_deletions`.
    let channels =
        sequence_channel_account_deletions(conn, did, at, receipt_signer, c33_peers, evidence)
            .await?;
    Ok(sequenced + channels)
}

/// Pool-level helper that resolves `did`'s C33 peer homes, then atomically sequences
/// `accountDeletedEntry` across active conversations, queues the relays for
/// remote-sequenced ones and the C33 peers' entries, prunes the account's application
/// ciphertext, and deletes `push_gateway_bindings`.
pub async fn delete_account_data_with_conversations(
    pool: &DbPool,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
) -> Result<usize, AccountDeletionError> {
    delete_account_data_with_evidence(pool, did, at, receipt_signer, None).await
}

/// Exercise the same proven evidence used by a device without requiring a separate PDS process.
#[cfg(any(test, feature = "test-support"))]
pub async fn delete_account_data_with_fixture_authority(
    pool: &DbPool,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
) -> Result<usize, AccountDeletionError> {
    use crate::federation::device_repo_proof::test_car_builder::{
        cache_deletion_repository, local_deletion_evidence,
    };
    cache_deletion_repository(did).await;
    let evidence = local_deletion_evidence(did, at);
    delete_account_data_with_evidence(pool, did, at, receipt_signer, Some(&evidence)).await
}

/// [`delete_account_data_with_conversations`] for a deletion its device signed.
pub async fn delete_account_data_with_evidence(
    pool: &DbPool,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    evidence: Option<&AccountDeletionEvidence>,
) -> Result<usize, AccountDeletionError> {
    let c33_peers = resolve_c33_peer_homes(pool, did).await?;
    let mut tx = pool.begin().await?;
    let sequenced = purge_account(&mut tx, did, at, receipt_signer, &c33_peers, evidence).await?;
    tx.commit().await?;
    Ok(sequenced)
}

pub async fn resolve_c33_peer_homes(
    pool: &DbPool,
    did: &str,
) -> Result<C33PeerHomes, AccountDeletionError> {
    C33PeerHomes::resolve(pool, did)
        .await
        .map_err(|error| match error {
            FederationError::Database(error) => AccountDeletionError::from(error),
            FederationError::Storage(error) => {
                tracing::error!(%error, "account deletion: C33 peer home lookup failed in storage");
                AccountDeletionError::internal()
            }
            error if error.is_retryable() => {
                tracing::warn!(%error, "account deletion refused: a C33 peer's home cannot answer now");
                peer_home_unavailable().with_retry_after(5)
            }
            error => {
                tracing::warn!(%error, "account deletion refused: a C33 peer's home did not resolve");
                peer_home_unavailable()
            }
        })
}

fn peer_home_unavailable() -> AccountDeletionError {
    AccountDeletionError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "PeerHomeUnavailable",
        "the home of a direct conversation's peer could not be resolved; retry the deletion",
    )
}

fn receipt_signer_unavailable() -> AccountDeletionError {
    tracing::error!("accountDeletedEntry refused: no #mls-receipt-1 signer");
    AccountDeletionError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "SignerUnavailable",
        "this DS cannot sign the accountDeletedEntry a conversation it sequences requires",
    )
}

fn relay_failure(error: SignedRelayError) -> AccountDeletionError {
    match error {
        SignedRelayError::SignerUnavailable => {
            tracing::error!(
                "account deletion refused: no S2S signing key for its account-deletion relay"
            );
            AccountDeletionError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "SignerUnavailable",
                "this DS cannot sign the account-deletion relay a remote conversation requires",
            )
        }
        SignedRelayError::Storage(error) => {
            tracing::error!(%error, "queue account-deletion relays");
            AccountDeletionError::internal()
        }
    }
}

async fn prune_application_ciphertext(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
) -> Result<(), AccountDeletionError> {
    let held: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT e.conversation_id \
           FROM chat.entries e \
           JOIN chat.conversations c ON c.conversation_id = e.conversation_id \
          WHERE e.conversation_id IN \
                (SELECT conversation_id FROM chat.participants WHERE user_did = $1) \
            AND NOT c.is_remote \
            AND e.actor_did = $1 \
            AND e.entry_kind IN ($2, 'blue.catbird.chat.defs#directRequestEntry') \
            AND e.payload_pruned_at IS NULL \
          ORDER BY e.conversation_id",
    )
    .bind(did)
    .bind(delivery::APPLICATION_ENTRY_KIND)
    .fetch_all(&mut *conn)
    .await?;
    for conversation_id in held {
        let mut savepoint = conn.begin().await?;
        match prune_account_ciphertext(&mut savepoint, conversation_id, did, at).await {
            Ok(_) => savepoint.commit().await?,
            Err(SignedRelayError::SignerUnavailable) => {
                tracing::error!(
                    conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()),
                    "deleted account prune refused: no S2S signing key for its entries-pruned notice"
                );
                savepoint.rollback().await?;
            }
            Err(SignedRelayError::Storage(error)) => {
                tracing::error!(%error, conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "deleted account prune failed");
                return Err(AccountDeletionError::internal());
            }
        }
    }
    Ok(())
}

/// Prune `did`'s held application ciphertext in one conversation this DS sequences exactly
/// as an ACK prune does: the `seq` skeleton, digests and I13 receipt stay, and every home
/// the entries were fanned out to is queued its signed entries-pruned notice in `tx`.
pub(crate) async fn prune_account_ciphertext(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    did: &str,
    at: DateTime<Utc>,
) -> Result<usize, SignedRelayError> {
    prune_account_ciphertext_before(tx, conversation_id, did, i64::MAX, at, at).await
}

pub(crate) async fn prune_account_ciphertext_before(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    did: &str,
    before_seq: i64,
    cutoff: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<usize, SignedRelayError> {
    let held: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT e.generation, e.seq \
           FROM chat.entries e \
           JOIN chat.conversations c ON c.conversation_id = e.conversation_id \
          WHERE e.conversation_id = $1 \
            AND NOT c.is_remote \
            AND e.actor_did = $2 \
            AND e.entry_kind = $3 AND e.seq < $4 AND e.received_at <= $5 \
            AND e.payload_pruned_at IS NULL \
          ORDER BY e.generation, e.seq",
    )
    .bind(conversation_id)
    .bind(did)
    .bind(delivery::APPLICATION_ENTRY_KIND)
    .bind(before_seq)
    .bind(cutoff)
    .fetch_all(&mut **tx)
    .await?;
    let mut pruned_count = 0;
    for generation_held in held.chunk_by(|a, b| a.0 == b.0) {
        let generation = generation_held[0].0;
        let mut pruned = Vec::with_capacity(generation_held.len());
        for &(_, seq) in generation_held {
            if delivery::prune_application_entry_payload(tx, conversation_id, seq, at)
                .await
                .map_err(|error| SignedRelayError::Storage(format!("{error:?}")))?
            {
                pruned.push(seq);
            }
        }
        enqueue_entries_pruned_notices(tx, conversation_id, generation, &pruned, at).await?;
        pruned_count += pruned.len();
    }
    crate::chat_protocol::repository::direct_request_opening::prune_coordinator_openings_sent_by(
        tx,
        conversation_id,
        did,
        before_seq,
        cutoff,
        at,
    )
    .await?;
    Ok(pruned_count)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DeletionPhase {
    DirectAndGroups,
    Channels,
}

/// Sequence the deletion in the account's channels, as the last step of the erasure.
///
/// The first channel entry takes the server-wide channel event order lock, and PostgreSQL holds it
/// until the whole erasure commits. Every message in every channel waits for that lock, so nothing
/// slow may run after this.
async fn sequence_channel_account_deletions(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
) -> Result<usize, AccountDeletionError> {
    let mut tx = conn.begin().await?;
    let sequenced = sequence_account_deleted_entries(
        &mut tx,
        did,
        at,
        receipt_signer,
        c33_peers,
        evidence,
        DeletionPhase::Channels,
    )
    .await?;
    tx.commit().await?;
    Ok(sequenced)
}

/// Lock every conversation row the erasure needs, channels included, in one order.
///
/// A sender locks its conversation row before the channel event order lock, so the erasure must
/// hold these rows before it takes that lock.
async fn lock_account_conversations(
    tx: &mut Transaction<'_, Postgres>,
    did: &str,
) -> Result<(), AccountDeletionError> {
    sqlx::query(
        "SELECT 1 FROM chat.conversations \
          WHERE conversation_id IN \
                (SELECT conversation_id FROM chat.participants WHERE user_did = $1) \
          ORDER BY conversation_id \
          FOR UPDATE",
    )
    .bind(did)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Direct and group entries lock audience devices, which must not happen while the channel event
/// order lock is held, so channels are a phase of their own and come last.
async fn sequence_account_deleted_entries(
    tx: &mut Transaction<'_, Postgres>,
    did: &str,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    c33_peers: &C33PeerHomes,
    evidence: Option<&AccountDeletionEvidence>,
    phase: DeletionPhase,
) -> Result<usize, AccountDeletionError> {
    let active_convos: Vec<(Uuid, bool)> = sqlx::query_as(
        "SELECT c.conversation_id, c.kind = 'direct' AND NOT c.is_remote \
           FROM chat.conversations c \
          WHERE c.lifecycle = 'active' \
            AND (c.kind = 'channel') = $2 \
            AND EXISTS (SELECT 1 FROM chat.participants p \
                         WHERE p.conversation_id = c.conversation_id \
                           AND p.user_did = $1 \
                           AND p.current_membership \
                           AND p.status = 'active') \
          ORDER BY c.conversation_id",
    )
    .bind(did)
    .bind(phase == DeletionPhase::Channels)
    .fetch_all(&mut **tx)
    .await?;

    let mut sequenced = 0_usize;
    for (conversation_id, coordinated) in active_convos {
        let entry = sequence_account_deleted_entry(
            tx,
            conversation_id,
            did,
            at,
            at,
            receipt_signer,
            evidence,
        )
        .await?;
        let home = if coordinated {
            c33_peers
                .home(conversation_id)
                .ok_or_else(|| peer_home_unavailable().with_retry_after(5))?
        } else {
            None
        };
        if let (Some(entry), Some(home)) = (&entry, home) {
            enqueue_transport_control_entry(tx, home, entry, at)
                .await
                .map_err(relay_failure)?;
        }
        sequenced += usize::from(entry.is_some());
    }
    Ok(sequenced)
}

/// Sequence `accountDeletedEntry(did)` in one active conversation this DS sequences where
/// `did` still holds active membership, with `receipt_signer`'s `sequencerAuthority`, and
/// queue its ordered delivery to every remote home in `tx`. The entry id derives from the
/// verified operation, falling back to the original deletion instant for legacy entries.
/// The sequencer's own `at` stamps the entry. Returns the exact signed entry it sequenced; one
/// it owes but cannot sign is refused (`SignerUnavailable`) before any write.
///
/// Public only so the erasure-read test in `chat_protocol/repository/recovery_erasure_read.rs`
/// can call it from the integration-test harness, which compiles that file in its own crate.
pub async fn sequence_account_deleted_entry(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    did: &str,
    deleted_at: DateTime<Utc>,
    at: DateTime<Utc>,
    receipt_signer: Option<&I13ReceiptSigner>,
    evidence: Option<&AccountDeletionEvidence>,
) -> Result<Option<Value>, AccountDeletionError> {
    let head: Option<(i64, i64, i64, String)> = sqlx::query_as(
        "SELECT current_generation, current_state_version, next_entry_seq, kind \
           FROM chat.conversations \
          WHERE conversation_id = $1 AND lifecycle = 'active' AND NOT is_remote \
          FOR UPDATE",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((generation, state_version, seq, conversation_kind)) = head else {
        return Ok(None);
    };
    let legacy_id = account_deleted_entry_id(conversation_id, did, deleted_at);
    let entry_id = match evidence {
        Some(evidence) => {
            let operation = evidence
                .operation_id()
                .map_err(AccountDeletionError::invalid)?;
            let mut hash = Sha256::new();
            hash.update(b"CATBIRD-CHAT-ACCOUNT-DELETION-OPERATION-ID-V1\0");
            hash.update(conversation_id.as_bytes());
            hash.update(operation);
            hash.update(did.as_bytes());
            let mut id = [0; 16];
            id.copy_from_slice(&hash.finalize()[..16]);
            uuid::Builder::from_random_bytes(id).into_uuid()
        }
        None => legacy_id,
    };
    let (member, already_sequenced, legacy_fields): (bool, bool, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM chat.participants \
                        WHERE conversation_id = $1 AND user_did = $2 \
                          AND current_membership AND status = 'active'), \
                EXISTS(SELECT 1 FROM chat.entries \
                        WHERE entry_id = $3), \
                (SELECT server_fields_bytes FROM chat.entries WHERE entry_id = $4 AND entry_id <> $3)",
    )
    .bind(conversation_id)
    .bind(did)
    .bind(entry_id)
    .bind(legacy_id)
    .fetch_one(&mut **tx)
    .await?;
    if !member || already_sequenced {
        return Ok(None);
    }
    if let (Some(bytes), Some(evidence)) = (legacy_fields, evidence) {
        let fields: AccountDeletedServerFields =
            serde_ipld_dagcbor::from_slice(&bytes).map_err(|_| AccountDeletionError::internal())?;
        if fields.actor_write.as_ref() == Some(&evidence.actor_write)
            && fields.key_proof == evidence.key_proof
            && fields.revocation_proof == evidence.revocation_proof
        {
            return Ok(None);
        }
    }
    let actor_leaf: Option<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT md.device_id, md.leaf_key_id, md.leaf_auth_generation \
           FROM chat.member_devices md \
          WHERE md.conversation_id = $1 AND md.generation = $2 AND md.user_did = $3 \
          ORDER BY md.active DESC, md.joined_seq DESC \
          LIMIT 1",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(did)
    .fetch_optional(&mut **tx)
    .await?;
    let actor_info: Option<(Uuid, String, i64)> = match actor_leaf {
        Some(v) => Some(v),
        None => {
            sqlx::query_as(
                "SELECT k.device_id,k.key_id,d.auth_generation \
                   FROM chat.device_keys k JOIN chat.devices d USING(user_did,device_id) \
                  WHERE k.user_did=$1 AND k.enrollment_auth_generation<=d.auth_generation \
                    AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                        WHERE newer.user_did=k.user_did AND newer.device_id=k.device_id \
                          AND newer.enrollment_auth_generation>k.enrollment_auth_generation \
                          AND newer.enrollment_auth_generation<=d.auth_generation) \
                  ORDER BY k.revoked_at IS NULL DESC,k.created_at DESC LIMIT 1",
            )
            .bind(did)
            .fetch_optional(&mut **tx)
            .await?
        }
    };
    let Some((actor_device_id, actor_key_id, actor_auth_generation)) = actor_info else {
        return Ok(None);
    };

    let signer = receipt_signer.ok_or_else(receipt_signer_unavailable)?;
    let at = at.trunc_subsecs(3);
    let received_at = at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let deletion = AccountDeletion {
        sequencer_did: signer.sequencer_did().to_owned(),
        conversation_id,
        deleted_did: did.to_owned(),
        seq,
        entry_id,
        deleted_at: at,
        evidence: evidence.cloned(),
    };
    let sequencer_authority = signer.sign_account_deletion(&deletion).map_err(|error| {
        tracing::error!(%error, conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "sign accountDeletedEntry");
        AccountDeletionError::internal()
    })?;
    let entry = deletion.entry(&sequencer_authority);
    let (actor_write, key_proof, revocation_proof) =
        deletion.evidence.map_or((None, None, None), |evidence| {
            (
                Some(evidence.actor_write),
                evidence.key_proof,
                evidence.revocation_proof,
            )
        });
    let server_fields_bytes = serde_ipld_dagcbor::to_vec(&AccountDeletedServerFields {
        deleted_did: deletion.deleted_did,
        sequencer_did: deletion.sequencer_did,
        sequencer_authority,
        actor_write,
        key_proof,
        revocation_proof,
    })
    .map_err(|_| AccountDeletionError::internal())?;

    let accepted_payload_bytes = serde_json::to_vec(&serde_json::json!({
        "$type": ACCOUNT_DELETED_ENTRY_KIND,
        "entryId": entry_id,
        "conversationId": conversation_id,
        "seq": seq,
        "generation": generation,
        "stateVersion": state_version,
        "deletedDid": did,
        "sequencerDid": signer.sequencer_did(),
        "receivedAt": received_at,
    }))
    .map_err(|_| AccountDeletionError::internal())?;
    let accepted_payload_sha256 = Sha256::digest(&accepted_payload_bytes).to_vec();
    let request_digest = accepted_payload_sha256.clone();
    let zero_signature = vec![0_u8; 64];
    let outer_entry_fingerprint = Sha256::digest(
        [
            b"CATBIRD-CHAT-ACCOUNT-DELETED-ENTRY\0".as_slice(),
            conversation_id.as_bytes().as_slice(),
            &seq.to_be_bytes(),
            &server_fields_bytes,
        ]
        .concat(),
    )
    .to_vec();

    sqlx::query(
        "UPDATE chat.conversations \
            SET next_entry_seq = $2 \
          WHERE conversation_id = $1 AND next_entry_seq = $3",
    )
    .bind(conversation_id)
    .bind(seq + 1)
    .bind(seq)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO chat.entries ( \
             conversation_id, seq, entry_id, entry_kind, \
             accepted_payload_bytes, accepted_payload_sha256, \
             signed_request_bytes, request_digest, signature, \
             server_fields_bytes, outer_entry_fingerprint, \
             actor_did, actor_device_id, actor_key_id, actor_auth_generation, \
             generation, state_version, received_at \
         ) VALUES ( \
             $1, $2, $3, 'blue.catbird.chat.defs#accountDeletedEntry', \
             $4, $5, $4, $6, $7, $8, $9, \
             $10, $11, $12, $13, \
             $14, $15, $16 \
         )",
    )
    .bind(conversation_id)
    .bind(seq)
    .bind(entry_id)
    .bind(&accepted_payload_bytes)
    .bind(&accepted_payload_sha256)
    .bind(&request_digest)
    .bind(&zero_signature)
    .bind(&server_fields_bytes)
    .bind(&outer_entry_fingerprint)
    .bind(did)
    .bind(actor_device_id)
    .bind(&actor_key_id)
    .bind(actor_auth_generation)
    .bind(generation)
    .bind(state_version)
    .bind(at)
    .execute(&mut **tx)
    .await?;

    if conversation_kind == "channel" {
        // Channel retention/account-deletion control events write zero per-recipient
        // `chat.entry_recipients` / `chat.event_recipients` rows and append one
        // `chat.channel_events` row instead (Spec §6.6 item 3).
        let protocol_instance_id: Uuid = sqlx::query_scalar(
            "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton FOR SHARE",
        )
        .fetch_one(&mut **tx)
        .await?;
        let payload_bytes = format!(
            r#"{{"$type":"blue.catbird.chat.defs#conversationChangedEvent","conversationId":"{}"}}"#,
            conversation_id.hyphenated()
        )
        .into_bytes();
        crate::chat_protocol::repository::delivery::acquire_channel_event_order_lock(tx).await?;
        let event_position = crate::chat_protocol::repository::delivery::append_event(
            tx,
            &crate::chat_protocol::repository::delivery::NewEvent {
                event_id: Uuid::new_v4(),
                event_kind:
                    crate::chat_protocol::repository::delivery::EventKind::ConversationChanged,
                payload_bytes,
                created_at: at,
                protocol_instance_id,
            },
        )
        .await
        .map_err(|_| AccountDeletionError::internal())?;
        crate::chat_protocol::repository::delivery::insert_channel_event(
            tx,
            conversation_id,
            event_position,
            generation,
            Some(seq),
            at,
        )
        .await
        .map_err(|_| AccountDeletionError::internal())?;
        crate::chat_protocol::repository::delivery::enqueue_outbox(
            tx,
            Uuid::new_v4(),
            event_position,
            crate::chat_protocol::repository::delivery::OutboxWorkKind::Stream,
            at,
        )
        .await
        .map_err(|_| AccountDeletionError::internal())?;
    } else {
        sqlx::query(
            "INSERT INTO chat.entry_recipients (conversation_id, seq, user_did, device_id, entitlement_kind) \
             SELECT DISTINCT m.conversation_id, $2, m.user_did, m.device_id, 'control' \
               FROM chat.member_devices m \
              WHERE m.conversation_id = $1 AND m.generation = $3 AND m.active \
             ON CONFLICT DO NOTHING",
        )
        .bind(conversation_id)
        .bind(seq)
        .bind(generation)
        .execute(&mut **tx)
        .await?;
    }

    crate::federation::group_fanout::prepare_group_entry_fanout(tx, &entry)
        .await
        .map_err(|error| {
            tracing::error!(%error, conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "queue accountDeletedEntry fan-out");
            AccountDeletionError::internal()
        })?;
    Ok(Some(entry))
}

fn account_deleted_entry_id(conversation_id: Uuid, did: &str, deleted_at: DateTime<Utc>) -> Uuid {
    let digest = Sha256::digest(
        [
            b"CATBIRD-CHAT-ACCOUNT-DELETED-ENTRY-ID\0".as_slice(),
            conversation_id.as_bytes().as_slice(),
            &deleted_at.timestamp_millis().to_be_bytes(),
            did.as_bytes(),
        ]
        .concat(),
    );
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

/// Counts removed by one retention GC pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GcCounts {
    pub account_deletion_receipts: u64,
}

/// Expire `chat.account_deletion_receipts` older than [`OPERATION_RETENTION_DAYS`], up to
/// `batch` rows. The run-once claims in `chat.account_erasure_claims` never expire.
pub async fn run_gc(
    pool: &DbPool,
    now: DateTime<Utc>,
    batch: i32,
) -> Result<GcCounts, AccountDeletionError> {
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
    .execute(pool)
    .await?;
    Ok(GcCounts {
        account_deletion_receipts: receipts.rows_affected(),
    })
}

/// Run [`run_gc`] every `interval` for the life of the process.
pub async fn gc_worker(pool: DbPool, interval: std::time::Duration) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        match run_gc(&pool, Utc::now(), 500).await {
            Ok(counts) if counts != GcCounts::default() => {
                tracing::info!(?counts, "account deletion retention pass");
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "account deletion retention pass failed"),
        }
    }
}

/// Clear `did`'s rows in the tables this server filled while it hosted Partridge and the
/// conversation Spaces. Nothing here writes to them any more, but until they are dropped
/// they hold the account's encrypted backups. Tables that are already gone are skipped.
///
/// A recovery share row stays as a tombstone: the schema refuses to delete it and clears
/// every secret-bearing column instead.
async fn purge_former_host_rows(
    conn: &mut PgConnection,
    did: &str,
    at: DateTime<Utc>,
) -> Result<(), AccountDeletionError> {
    let mut tx = conn.begin().await?;
    for (table, statement) in [
        (
            "chat.conversation_space_records",
            "DELETE FROM chat.conversation_space_records WHERE writer_did = $1",
        ),
        (
            "chat.managed_space_members",
            "DELETE FROM chat.managed_space_members WHERE member_did = $1",
        ),
        (
            "chat.conversation_space_writers",
            "DELETE FROM chat.conversation_space_writers WHERE writer_did = $1",
        ),
    ] {
        if table_exists(&mut tx, table).await? {
            sqlx::query(statement).bind(did).execute(&mut *tx).await?;
        }
    }
    if table_exists(&mut tx, "chat.space_credential_jtis").await? {
        sqlx::query(
            "UPDATE chat.space_credential_jtis
                SET revoked_at = COALESCE(revoked_at, $2)
              WHERE writer_did = $1",
        )
        .bind(did)
        .bind(at)
        .execute(&mut *tx)
        .await?;
    }
    if table_exists(&mut tx, "partridge.recovery_shares").await? {
        sqlx::query(
            "WITH erased AS (
                UPDATE partridge.recovery_shares
                   SET encrypted_share = NULL, nonce = NULL, kek_key_id = NULL,
                       fetch_verifier = NULL,
                       deleted_at = GREATEST($2, created_at, verified_at, last_fetched_at)
                 WHERE owner_did = $1 AND deleted_at IS NULL
                RETURNING owner_did, vdevice_id, deleted_at)
             INSERT INTO partridge.recovery_share_events
                 (owner_did, vdevice_id, kind, actor_device_id, at)
             SELECT owner_did, vdevice_id, 'purge', NULL, deleted_at FROM erased",
        )
        .bind(did)
        .bind(at)
        .execute(&mut *tx)
        .await?;
    }
    if table_exists(&mut tx, "partridge.epoch_heads").await? {
        sqlx::query("SELECT partridge.purge_mailbox($1)")
            .bind(did)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn table_exists(conn: &mut PgConnection, table: &str) -> Result<bool, AccountDeletionError> {
    Ok(sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(table)
        .fetch_one(&mut *conn)
        .await?)
}
