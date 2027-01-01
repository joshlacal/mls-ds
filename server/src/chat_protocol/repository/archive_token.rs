//! Repository authorization boundary for `blue.catbird.chat.getChannelArchiveToken`
//! (Spec §7.2 / Dec 28 §5.1).
//!
//! Verifies that the authenticated caller holds an active membership interval in
//! the requested `channel` conversation and generation without hydrating `CBPGSNAP`.
//! Rejects non-channel conversations, non-members, pending invitees, and kicked or
//! removed members immediately.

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizedArchiveTokenGrant {
    pub member_did: String,
    pub actor_device_id: Uuid,
    pub conversation_id: Uuid,
    pub generation: u64,
}

#[derive(Debug, Error)]
pub(crate) enum ArchiveTokenAuthError {
    #[error("conversation not found")]
    ConversationNotFound,
    #[error("conversation kind does not support Partridge v2 channel archives")]
    UnsupportedConversationKind,
    #[error("caller is not a member of this channel")]
    NotMember,
    #[error("caller does not hold an active membership interval")]
    AccessOutsideMembershipInterval,
    #[error("invalid archive token generation request")]
    InvalidRequest,
    #[error("device revoked")]
    DeviceRevoked,
    #[error("storage failure")]
    Storage,
    #[error("internal invariant")]
    Invariant,
}

/// Authorize a `getChannelArchiveToken` request under `BREAD-06` lock order
/// (exact device row -> exact device key row -> conversation & membership interval check).
pub(crate) async fn authorize_channel_archive_token_for_admission(
    pool: &sqlx::PgPool,
    admission: VerifiedReadAdmission,
    conversation_id: Uuid,
    generation: i64,
) -> Result<AuthorizedArchiveTokenGrant, ArchiveTokenAuthError> {
    let gen_u64 = u64::try_from(generation).map_err(|_| ArchiveTokenAuthError::InvalidRequest)?;
    let attempt =
        into_single_read_admission(admission, OrdinaryReadEndpoint::GetChannelArchiveToken)
            .map_err(|_| ArchiveTokenAuthError::Invariant)?
            .into_attempt();

    let mut tx = pool
        .begin()
        .await
        .map_err(|_| ArchiveTokenAuthError::Storage)?;
    let result = authorize_in_tx(&mut tx, attempt, conversation_id, generation, gen_u64).await;
    let _ = tx.rollback().await;
    result
}

async fn authorize_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    attempt: super::super::dpop::ReadAdmissionAttempt,
    conversation_id: Uuid,
    generation: i64,
    gen_u64: u64,
) -> Result<AuthorizedArchiveTokenGrant, ArchiveTokenAuthError> {
    let device = lock_read_device_authority_once(tx, attempt)
        .await
        .map_err(map_authority_error)?;
    let requester_did = device.user_did().to_owned();
    let requester_device_id = device.device_id();

    let convo: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT kind, lifecycle, current_generation
           FROM chat.conversations
          WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| ArchiveTokenAuthError::Storage)?;

    let Some((kind, lifecycle, current_generation)) = convo else {
        return Err(ArchiveTokenAuthError::ConversationNotFound);
    };
    if kind != "channel" {
        return Err(ArchiveTokenAuthError::UnsupportedConversationKind);
    }

    if lifecycle != "active" {
        return Err(classify_non_active_denial(
            tx,
            conversation_id,
            &requester_did,
            requester_device_id,
        )
        .await?);
    }

    let is_current_active_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1
              FROM chat.participants
             WHERE conversation_id = $1
               AND user_did = $2
               AND current_membership
               AND status = 'active'
        )",
    )
    .bind(conversation_id)
    .bind(&requester_did)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ArchiveTokenAuthError::Storage)?;

    if !is_current_active_member {
        return Err(classify_non_active_denial(
            tx,
            conversation_id,
            &requester_did,
            requester_device_id,
        )
        .await?);
    }

    let gen_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1
              FROM chat.generations
             WHERE conversation_id = $1
               AND generation = $2
        )",
    )
    .bind(conversation_id)
    .bind(generation)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ArchiveTokenAuthError::Storage)?;
    if !gen_exists {
        return Err(ArchiveTokenAuthError::InvalidRequest);
    }

    // Caller's exact device must hold an open (active) membership interval in the
    // requested generation, OR (for a superseded pre-reset generation) hold an open
    // active membership interval in `current_generation` without a removal closure.
    let has_open_interval_in_requested_gen: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1
              FROM chat.application_intervals i
             WHERE i.conversation_id = $1
               AND i.generation = $2
               AND i.recipient_did = $3
               AND i.recipient_device_id = $4
               AND i.terminal_seq IS NULL
        )",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(&requester_did)
    .bind(requester_device_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ArchiveTokenAuthError::Storage)?;

    let authorized = if has_open_interval_in_requested_gen {
        true
    } else if generation < current_generation {
        sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1
                  FROM chat.application_intervals i
                 WHERE i.conversation_id = $1
                   AND i.generation = $2
                   AND i.recipient_did = $3
                   AND i.recipient_device_id = $4
                   AND i.terminal_seq IS NULL
            )",
        )
        .bind(conversation_id)
        .bind(current_generation)
        .bind(&requester_did)
        .bind(requester_device_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| ArchiveTokenAuthError::Storage)?
    } else {
        false
    };

    if !authorized {
        return Err(classify_non_active_denial(
            tx,
            conversation_id,
            &requester_did,
            requester_device_id,
        )
        .await?);
    }

    Ok(AuthorizedArchiveTokenGrant {
        member_did: requester_did,
        actor_device_id: requester_device_id,
        conversation_id,
        generation: gen_u64,
    })
}

async fn classify_non_active_denial(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    requester_did: &str,
    requester_device_id: Uuid,
) -> Result<ArchiveTokenAuthError, ArchiveTokenAuthError> {
    let had_relationship: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM chat.participants
             WHERE conversation_id = $1 AND user_did = $2
        ) OR EXISTS(
            SELECT 1 FROM chat.application_intervals
             WHERE conversation_id = $1
               AND recipient_did = $2
               AND recipient_device_id = $3
        )",
    )
    .bind(conversation_id)
    .bind(requester_did)
    .bind(requester_device_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| ArchiveTokenAuthError::Storage)?;

    if had_relationship {
        Ok(ArchiveTokenAuthError::AccessOutsideMembershipInterval)
    } else {
        Ok(ArchiveTokenAuthError::NotMember)
    }
}

fn map_authority_error(error: ReadAuthorityError) -> ArchiveTokenAuthError {
    match error {
        ReadAuthorityError::ConversationNotFound => ArchiveTokenAuthError::ConversationNotFound,
        ReadAuthorityError::NotEntitled => ArchiveTokenAuthError::NotMember,
        ReadAuthorityError::AccessOutsideMembershipInterval => {
            ArchiveTokenAuthError::AccessOutsideMembershipInterval
        }
        ReadAuthorityError::DeviceRevoked => ArchiveTokenAuthError::DeviceRevoked,
        ReadAuthorityError::Storage | ReadAuthorityError::SerializationConflict => {
            ArchiveTokenAuthError::Storage
        }
        ReadAuthorityError::Invariant => ArchiveTokenAuthError::Invariant,
    }
}
