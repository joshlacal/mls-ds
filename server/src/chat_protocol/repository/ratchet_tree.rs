//! Repository boundary for out-of-band channel epoch ratchet trees
//! (`blue.catbird.chat.getRatchetTree`, Spec §6.2 / §6.3).
//!
//! Welcome-encrypted `GroupInfo` on scalable channels omits RFC 9420 extension
//! `2` (`ratchet_tree`) and keeps `[4, 0xFF01, optional 0xFF03]`. The sequencer
//! persists the exact canonical TLS `RatchetTree` bytes in
//! `chat.epoch_ratchet_trees` indexed by `(conversation_id, generation, epoch,
//! tree_hash)` with `expires_at` bounded by the channel's `<= 24h` Welcome TTL.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use thiserror::Error;
use uuid::Uuid;

use super::super::{
    dpop::VerifiedReadAdmission,
    read_authority::{
        into_single_read_admission, lock_read_device_authority_once, OrdinaryReadEndpoint,
        ReadAuthorityError,
    },
};

/// Maximum Welcome TTL for `channel` conversations (24 hours, Spec §6.2).
pub const CHANNEL_WELCOME_MAX_TTL_SECONDS: i64 = 24 * 60 * 60;

/// Compute the channel-capped Welcome expiry: `min(package_not_after, accepted_at + 24h)`.
pub fn cap_channel_welcome_expires_at(
    conversation_kind: &str,
    accepted_at: DateTime<Utc>,
    package_not_after: DateTime<Utc>,
) -> DateTime<Utc> {
    if conversation_kind != "channel" {
        return package_not_after;
    }
    let cap = accepted_at + chrono::Duration::seconds(CHANNEL_WELCOME_MAX_TTL_SECONDS);
    package_not_after.min(cap)
}

/// Parse `treeHash` query parameter accepting either:
/// - canonical 64-char lowercase hex, or
/// - 43-char base64url without padding (32 raw bytes).
pub fn parse_tree_hash_param(raw: &str) -> Option<[u8; 32]> {
    if raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(raw.as_bytes()[i * 2])?;
            let lo = hex_nibble(raw.as_bytes()[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        return Some(out);
    }
    if raw.len() == 43 {
        let decoded = URL_SAFE_NO_PAD.decode(raw).ok()?;
        if decoded.len() == 32 && URL_SAFE_NO_PAD.encode(&decoded) == raw {
            return decoded.try_into().ok();
        }
    }
    None
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Format a 32-byte tree hash as canonical 64-char lowercase hex.
pub fn format_tree_hash_hex(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in hash {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[derive(Debug, Error)]
pub(crate) enum RatchetTreeReadError {
    #[error("conversation not found")]
    ConversationNotFound,
    #[error("ratchet tree not found")]
    RatchetTreeNotFound,
    #[error("ratchet tree expired")]
    RatchetTreeExpired,
    #[error("not entitled")]
    NotEntitled,
    #[error("outside membership interval")]
    AccessOutsideMembershipInterval,
    #[error("device revoked")]
    DeviceRevoked,
    #[error("storage failure")]
    Storage,
    #[error("internal invariant")]
    Invariant,
}

/// Persist or extend retention of an immutable epoch `RatchetTree` blob.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_epoch_ratchet_tree(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: &[u8; 32],
    ratchet_tree_bytes: &[u8],
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    if ratchet_tree_bytes.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO chat.epoch_ratchet_trees (
            conversation_id, generation, epoch, tree_hash,
            ratchet_tree_bytes, created_at, expires_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (conversation_id, generation, epoch, tree_hash) DO UPDATE
           SET expires_at = GREATEST(chat.epoch_ratchet_trees.expires_at, EXCLUDED.expires_at)
        "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(epoch)
    .bind(tree_hash.as_slice())
    .bind(ratchet_tree_bytes)
    .bind(created_at)
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Authorize and fetch one exact `(conversation_id, generation, epoch, tree_hash)`
/// TLS `RatchetTree` without hydrating `CBPGSNAP` or write-locking the head.
pub(crate) async fn read_ratchet_tree_for_admission(
    pool: &sqlx::PgPool,
    admission: VerifiedReadAdmission,
    conversation_id: Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: [u8; 32],
) -> Result<Vec<u8>, RatchetTreeReadError> {
    let attempt = into_single_read_admission(admission, OrdinaryReadEndpoint::GetRatchetTree)
        .map_err(|_| RatchetTreeReadError::Invariant)?
        .into_attempt();

    let mut tx = pool
        .begin()
        .await
        .map_err(|_| RatchetTreeReadError::Storage)?;
    let result = read_ratchet_tree_in_tx(
        &mut tx,
        attempt,
        conversation_id,
        generation,
        epoch,
        tree_hash,
    )
    .await;
    let _ = tx.rollback().await;
    result
}

async fn read_ratchet_tree_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    attempt: super::super::dpop::ReadAdmissionAttempt,
    conversation_id: Uuid,
    generation: i64,
    epoch: i64,
    tree_hash: [u8; 32],
) -> Result<Vec<u8>, RatchetTreeReadError> {
    let device = lock_read_device_authority_once(tx, attempt)
        .await
        .map_err(map_authority_error)?;
    let requester_did = device.user_did().to_owned();
    let requester_device_id = device.device_id();

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.conversations WHERE conversation_id = $1)",
    )
    .bind(conversation_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| RatchetTreeReadError::Storage)?;
    if !exists {
        return Err(RatchetTreeReadError::ConversationNotFound);
    }

    // Authorize: either caller's exact device holds a Welcome for this exact
    // `(conversation_id, generation, epoch)` OR caller is a current participant
    // (without a superseding terminal removal on this exact device).
    let has_epoch_welcome: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
              FROM chat.welcome_bundles wb
              JOIN chat.welcome_deliveries wd ON wd.welcome_id = wb.welcome_id
             WHERE wb.conversation_id = $1
               AND wb.generation = $2
               AND wb.epoch = $3
               AND wd.recipient_did = $4
               AND wd.recipient_device_id = $5
               AND wd.status IN ('pending', 'acknowledged')
        )
        "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(epoch)
    .bind(&requester_did)
    .bind(requester_device_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| RatchetTreeReadError::Storage)?;

    if !has_epoch_welcome {
        authorize_non_welcome_reader(tx, conversation_id, &requester_did, requester_device_id)
            .await?;
    }

    let row: Option<(Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        r#"
        SELECT ratchet_tree_bytes, expires_at
          FROM chat.epoch_ratchet_trees
         WHERE conversation_id = $1
           AND generation = $2
           AND epoch = $3
           AND tree_hash = $4
        "#,
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(epoch)
    .bind(tree_hash.as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| RatchetTreeReadError::Storage)?;

    let Some((tree_bytes, expires_at)) = row else {
        return Err(RatchetTreeReadError::RatchetTreeNotFound);
    };
    let now = crate::sim_hooks::current_utc();
    if expires_at <= now {
        return Err(RatchetTreeReadError::RatchetTreeExpired);
    }
    if tree_bytes.is_empty() {
        return Err(RatchetTreeReadError::Invariant);
    }
    Ok(tree_bytes)
}

async fn authorize_non_welcome_reader(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    requester_did: &str,
    requester_device_id: Uuid,
) -> Result<(), RatchetTreeReadError> {
    let current_participant: Option<String> = sqlx::query_scalar(
        r#"
        SELECT status
          FROM chat.participants
         WHERE conversation_id = $1
           AND user_did = $2
           AND current_membership
         LIMIT 1
        "#,
    )
    .bind(conversation_id)
    .bind(requester_did)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| RatchetTreeReadError::Storage)?;

    if current_participant.is_some() {
        let active_open_leaf: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1
                  FROM chat.member_devices
                 WHERE conversation_id = $1
                   AND user_did = $2
                   AND device_id = $3
                   AND active
            )
            "#,
        )
        .bind(conversation_id)
        .bind(requester_did)
        .bind(requester_device_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| RatchetTreeReadError::Storage)?;
        if active_open_leaf {
            return Ok(());
        }
        // Check if this exact device was removed and the account has not left and come back since (BREAD-05).
        let blocked_by_removal: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1
                  FROM chat.application_intervals i
                 WHERE i.conversation_id = $1
                   AND i.recipient_did = $2
                   AND i.recipient_device_id = $3
                   AND i.closing_kind IN ('remove', 'terminal')
                   AND NOT EXISTS (
                       SELECT 1
                         FROM chat.participants past
                        WHERE past.conversation_id = $1
                          AND past.user_did = $2
                          AND NOT past.current_membership
                          AND past.removing_seq >= i.terminal_seq
                   )
            )
            "#,
        )
        .bind(conversation_id)
        .bind(requester_did)
        .bind(requester_device_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| RatchetTreeReadError::Storage)?;
        if blocked_by_removal {
            return Err(RatchetTreeReadError::AccessOutsideMembershipInterval);
        }
        return Ok(());
    }

    let had_relationship: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM chat.participants WHERE conversation_id = $1 AND user_did = $2
        ) OR EXISTS(
            SELECT 1 FROM chat.application_intervals
             WHERE conversation_id = $1 AND recipient_did = $2 AND recipient_device_id = $3
        )
        "#,
    )
    .bind(conversation_id)
    .bind(requester_did)
    .bind(requester_device_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| RatchetTreeReadError::Storage)?;
    if had_relationship {
        Err(RatchetTreeReadError::AccessOutsideMembershipInterval)
    } else {
        Err(RatchetTreeReadError::NotEntitled)
    }
}

fn map_authority_error(error: ReadAuthorityError) -> RatchetTreeReadError {
    match error {
        ReadAuthorityError::ConversationNotFound => RatchetTreeReadError::ConversationNotFound,
        ReadAuthorityError::NotEntitled => RatchetTreeReadError::NotEntitled,
        ReadAuthorityError::AccessOutsideMembershipInterval => {
            RatchetTreeReadError::AccessOutsideMembershipInterval
        }
        ReadAuthorityError::DeviceRevoked => RatchetTreeReadError::DeviceRevoked,
        ReadAuthorityError::Storage | ReadAuthorityError::SerializationConflict => {
            RatchetTreeReadError::Storage
        }
        ReadAuthorityError::Invariant => RatchetTreeReadError::Invariant,
    }
}
