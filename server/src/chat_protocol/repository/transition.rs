// Row-level state-family writers for the clean-chat transition executor.
//
// This module is the dumb, exact SQL layer for the migration-1
// (`20260722000001_chat_protocol_core.sql`) state families. Each function owns
// exactly one write shape against one `chat.*` table and carries a param struct
// derived column-for-column from the sealed DDL. Nothing here re-derives,
// validates, or "fixes up" a value: the caller (the transition executor that
// composes these inside one caller-owned transaction, task E2b — which lives in
// `state_machine.rs` where the private plan-evidence types are readable) hands
// down the exact bytes, and the database's own CHECK / FK / UNIQUE / partial-
// index constraints remain the ultimate authority. The row-lock-serialized head
// CAS, entry append, audience, and event writes are owned elsewhere
// (`repository/delivery.rs`); this module owns only the migration-1 side-row
// deltas the planner emits.
//
// CAS discipline: every update that terminalizes or advances a row's status is a
// compare-and-set. The `UPDATE ... WHERE <expected pre-state>` matches exactly
// the row in the expected state; `rows_affected() == 1` is required, and any
// other count (a drifted row, a wrong status, an already-terminalized row) is a
// typed `CompareAndSetConflict`, never a silent no-op or blind overwrite. Insert
// helpers write append-only rows and rely on the DDL primary keys / partial
// unique indexes to reject a duplicate current period.
//
// Every applier is transaction-scoped (`&mut Transaction`); it never commits and
// never opens its own transaction. Change lists apply in caller order.

use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::recovery::RecoverySqlAuthoritySeal;

/// Failures the state-family row writers can surface to the composing executor.
#[derive(Debug)]
pub(crate) enum TransitionRepositoryError {
    /// A database error escaped the transaction (including CHECK / FK / UNIQUE
    /// violations the caller did not specifically expect). The row shape
    /// authority is the schema; an unexpected violation propagates verbatim.
    Database(sqlx::Error),
    /// A compare-and-set matched no row: the stored row's compared columns did
    /// not equal the expected pre-state — drift, a wrong status, or an already
    /// terminalized period. The caller changed nothing, which is a conflict,
    /// not a silent success.
    CompareAndSetConflict,
    /// A metadata snapshot reused a `(conversation_id, generation, epoch, nonce)`
    /// tuple (unique `metadata_snapshots_nonce_uq`). Reusing an AEAD nonce under
    /// one epoch is a crypto-safety violation, surfaced as its own typed
    /// variant rather than an opaque unique-violation.
    MetadataNonceReuse,
}

impl From<sqlx::Error> for TransitionRepositoryError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// True when `error` is a unique-violation (SQLSTATE 23505) raised by the named
/// constraint. Used to map an expected uniqueness collision to a typed variant
/// while letting every other database error propagate unchanged.
fn is_unique_violation(error: &sqlx::Error, constraint: &str) -> bool {
    error
        .as_database_error()
        .filter(|db| db.code().as_deref() == Some("23505"))
        .and_then(|db| db.constraint())
        == Some(constraint)
}

// ===========================================================================
// Family 1 — chat.participants periods.
// ===========================================================================

/// Participant lifecycle status for a newly inserted period. Mirrors the
/// `participants_status_check` domain exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParticipantStatus {
    Pending,
    Active,
}

impl ParticipantStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }
}

/// Participant role. Mirrors the `participants_role_check` domain exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParticipantRole {
    Member,
    Moderator,
    Admin,
}

impl ParticipantRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Moderator => "moderator",
            Self::Admin => "admin",
        }
    }
}

/// Immutable invitation provenance for a pending or accepted participant period.
/// Present iff the participant joined by invitation (a genesis admin has none).
#[derive(Clone, Debug)]
pub(crate) struct ParticipantInvitation {
    pub(crate) invitation_transition_id: Uuid,
    pub(crate) invitation_entry_id: Uuid,
    pub(crate) invited_at: DateTime<Utc>,
}

/// Immutable acceptance provenance recorded when a pending period becomes active.
#[derive(Clone, Debug)]
pub(crate) struct ParticipantAcceptance {
    pub(crate) acceptance_transition_id: Uuid,
    pub(crate) acceptance_entry_id: Uuid,
    pub(crate) accepted_at: DateTime<Utc>,
}

/// One new **current** participant period. Every column is carried verbatim; the
/// insert always writes `current_membership = true` with NULL removal provenance
/// (a new period is never born terminalized). The optional invitation /
/// acceptance provenance select the legal shape enforced by
/// `participants_membership_provenance_check`.
#[derive(Clone, Debug)]
pub(crate) struct NewParticipantPeriod {
    pub(crate) participant_period_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) user_did: String,
    pub(crate) status: ParticipantStatus,
    pub(crate) role: ParticipantRole,
    pub(crate) role_transition_id: Uuid,
    pub(crate) role_changed_at: DateTime<Utc>,
    pub(crate) created_by_did: String,
    pub(crate) created_by_device_id: Uuid,
    pub(crate) invitation: Option<ParticipantInvitation>,
    pub(crate) acceptance: Option<ParticipantAcceptance>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) ds_did: Option<String>,
}

/// Insert one new current participant period.
///
/// The `participants_one_current_uq` partial unique index rejects a second
/// current period for the same `(conversation_id, user_did)`; the membership /
/// invitation / acceptance shape checks reject an illegal provenance
/// combination. This helper writes exactly what the plan says and leaves those
/// guards to the database.
pub(crate) async fn insert_participant_period(
    transaction: &mut Transaction<'_, Postgres>,
    period: &NewParticipantPeriod,
) -> Result<(), TransitionRepositoryError> {
    let (invitation_transition_id, invitation_entry_id, invited_at) = match &period.invitation {
        Some(invitation) => (
            Some(invitation.invitation_transition_id),
            Some(invitation.invitation_entry_id),
            Some(invitation.invited_at),
        ),
        None => (None, None, None),
    };
    let (acceptance_transition_id, acceptance_entry_id, accepted_at) = match &period.acceptance {
        Some(acceptance) => (
            Some(acceptance.acceptance_transition_id),
            Some(acceptance.acceptance_entry_id),
            Some(acceptance.accepted_at),
        ),
        None => (None, None, None),
    };

    sqlx::query(
        r#"
        INSERT INTO chat.participants(
            participant_period_id, conversation_id, user_did, status, role,
            role_transition_id, role_changed_at, created_by_did, created_by_device_id,
            invitation_transition_id, invitation_entry_id, invited_at,
            acceptance_transition_id, acceptance_entry_id, accepted_at,
            removing_transition_id, removing_seq, removed_at,
            current_membership, created_at, ds_did
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9,
            $10, $11, $12, $13, $14, $15,
            NULL, NULL, NULL, TRUE, $16, $17
        )
        "#,
    )
    .bind(period.participant_period_id)
    .bind(period.conversation_id)
    .bind(&period.user_did)
    .bind(period.status.as_str())
    .bind(period.role.as_str())
    .bind(period.role_transition_id)
    .bind(period.role_changed_at)
    .bind(&period.created_by_did)
    .bind(period.created_by_device_id)
    .bind(invitation_transition_id)
    .bind(invitation_entry_id)
    .bind(invited_at)
    .bind(acceptance_transition_id)
    .bind(acceptance_entry_id)
    .bind(accepted_at)
    .bind(period.created_at)
    .bind(&period.ds_did)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Compare-and-set that promotes a pending participant period to active with its
/// acceptance provenance. Matches only a row that is still exactly
/// `pending`, current, invited, and un-accepted; a drifted row (already active,
/// terminalized, or never pending) matches nothing and is a typed conflict.
#[derive(Clone, Debug)]
pub(crate) struct ParticipantAcceptanceCas {
    pub(crate) participant_period_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) user_did: String,
    pub(crate) acceptance: ParticipantAcceptance,
}

pub(crate) async fn cas_participant_pending_to_active(
    transaction: &mut Transaction<'_, Postgres>,
    cas: &ParticipantAcceptanceCas,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.participants
           SET status = 'active',
               acceptance_transition_id = $4,
               acceptance_entry_id = $5,
               accepted_at = $6
         WHERE participant_period_id = $1
           AND conversation_id = $2
           AND user_did = $3
           AND status = 'pending'
           AND current_membership = TRUE
           AND invitation_transition_id IS NOT NULL
           AND acceptance_transition_id IS NULL
        "#,
    )
    .bind(cas.participant_period_id)
    .bind(cas.conversation_id)
    .bind(&cas.user_did)
    .bind(cas.acceptance.acceptance_transition_id)
    .bind(cas.acceptance.acceptance_entry_id)
    .bind(cas.acceptance.accepted_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Compare-and-set one current active participant's durable role provenance.
///
/// The conversation head is already serialized by the composing executor. This
/// narrower row CAS still matches the exact principal, active/current state, and
/// old role so independently drifted membership becomes a typed conflict. Only
/// the role triplet is updated; every other participant-period column remains
/// untouched.
#[derive(Clone, Debug)]
pub(crate) struct ParticipantRoleCas {
    pub(crate) conversation_id: Uuid,
    pub(crate) user_did: String,
    pub(crate) expected_role: ParticipantRole,
    pub(crate) successor_role: ParticipantRole,
    pub(crate) role_transition_id: Uuid,
    pub(crate) role_changed_at: DateTime<Utc>,
}

pub(crate) async fn cas_participant_active_role(
    transaction: &mut Transaction<'_, Postgres>,
    cas: &ParticipantRoleCas,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.participants
           SET role = $3,
               role_transition_id = $4,
               role_changed_at = $5
         WHERE conversation_id = $1
           AND user_did = $2
           AND current_membership = TRUE
           AND status = 'active'
           AND role = $6
        "#,
    )
    .bind(cas.conversation_id)
    .bind(&cas.user_did)
    .bind(cas.successor_role.as_str())
    .bind(cas.role_transition_id)
    .bind(cas.role_changed_at)
    .bind(cas.expected_role.as_str())
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Terminalize the current participant period: clear the current flag and record
/// the removing transition / seq / timestamp. Matches only a still-current,
/// un-removed period; a repeat attempt matches nothing (typed conflict).
#[derive(Clone, Debug)]
pub(crate) struct ParticipantTerminalization {
    pub(crate) participant_period_id: Uuid,
    pub(crate) removing_transition_id: Uuid,
    pub(crate) removing_seq: i64,
    pub(crate) removed_at: DateTime<Utc>,
}

pub(crate) async fn terminalize_participant_period(
    transaction: &mut Transaction<'_, Postgres>,
    termination: &ParticipantTerminalization,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.participants
           SET current_membership = FALSE,
               removing_transition_id = $2,
               removing_seq = $3,
               removed_at = $4
         WHERE participant_period_id = $1
           AND current_membership = TRUE
           AND removing_transition_id IS NULL
        "#,
    )
    .bind(termination.participant_period_id)
    .bind(termination.removing_transition_id)
    .bind(termination.removing_seq)
    .bind(termination.removed_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

// ===========================================================================
// Family 2 — chat.member_devices leaf periods.
// ===========================================================================

/// Leaf origin, carrying the join KeyPackage ref for the `keyPackage` arm.
/// Mirrors `member_devices_origin_shape_check`: a `genesis` leaf has no join
/// package; a `keyPackage` leaf binds the 32-byte ref it consumed.
#[derive(Clone, Debug)]
pub(crate) enum LeafOrigin {
    Genesis,
    KeyPackage { key_package_ref: Vec<u8> },
}

impl LeafOrigin {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Genesis => "genesis",
            Self::KeyPackage { .. } => "keyPackage",
        }
    }

    fn key_package_ref(&self) -> Option<&[u8]> {
        match self {
            Self::Genesis => None,
            Self::KeyPackage { key_package_ref } => Some(key_package_ref),
        }
    }
}

/// One new **active** member-device leaf period with its full join provenance.
/// The insert always writes `active = true` with NULL removal provenance.
#[derive(Clone, Debug)]
pub(crate) struct NewLeafPeriod {
    pub(crate) leaf_period_id: Uuid,
    pub(crate) participant_period_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) user_did: String,
    pub(crate) device_id: Uuid,
    pub(crate) leaf_index: i64,
    pub(crate) basic_credential: Vec<u8>,
    pub(crate) leaf_signature_key: Vec<u8>,
    pub(crate) leaf_key_id: String,
    pub(crate) leaf_auth_generation: i64,
    pub(crate) origin: LeafOrigin,
    pub(crate) joined_state_version: i64,
    pub(crate) joined_transition_id: Uuid,
    pub(crate) joined_seq: i64,
    pub(crate) created_at: DateTime<Utc>,
}

/// Insert one new active leaf period.
///
/// The `member_devices_current_device_uq` / `_current_credential_uq` /
/// `_current_leaf_index_uq` partial unique indexes reject a duplicate active
/// device, credential, or leaf index; the origin shape and credential-format
/// checks reject an illegal join. Written verbatim.
pub(crate) async fn insert_leaf_period(
    transaction: &mut Transaction<'_, Postgres>,
    leaf: &NewLeafPeriod,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.member_devices(
            leaf_period_id, participant_period_id, conversation_id, generation,
            user_did, device_id, leaf_index, basic_credential, leaf_signature_key,
            leaf_key_id, leaf_auth_generation, origin, join_key_package_ref,
            joined_state_version, joined_transition_id, joined_seq,
            removed_state_version, removed_transition_id, removed_seq, removed_at,
            active, created_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
            $14, $15, $16, NULL, NULL, NULL, NULL, TRUE, $17
        )
        "#,
    )
    .bind(leaf.leaf_period_id)
    .bind(leaf.participant_period_id)
    .bind(leaf.conversation_id)
    .bind(leaf.generation)
    .bind(&leaf.user_did)
    .bind(leaf.device_id)
    .bind(leaf.leaf_index)
    .bind(&leaf.basic_credential)
    .bind(&leaf.leaf_signature_key)
    .bind(&leaf.leaf_key_id)
    .bind(leaf.leaf_auth_generation)
    .bind(leaf.origin.as_str())
    .bind(leaf.origin.key_package_ref())
    .bind(leaf.joined_state_version)
    .bind(leaf.joined_transition_id)
    .bind(leaf.joined_seq)
    .bind(leaf.created_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Close (deactivate) a leaf period, recording the removing state version /
/// transition / seq / timestamp. Matches only a still-active, un-removed period.
#[derive(Clone, Debug)]
pub(crate) struct LeafClose {
    pub(crate) leaf_period_id: Uuid,
    pub(crate) removed_state_version: i64,
    pub(crate) removed_transition_id: Uuid,
    pub(crate) removed_seq: i64,
    pub(crate) removed_at: DateTime<Utc>,
}

/// Exact durable identity expected for one active leaf period that an executor
/// is about to close.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ActiveLeafPeriodBinding {
    pub(crate) leaf_period_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) user_did: String,
    pub(crate) device_id: Uuid,
}

/// Lock the named leaf periods in deterministic UUID order and verify that
/// every row is still the exact active conversation/generation/device tuple
/// supplied by the caller. Missing, inactive, or mismatched rows return
/// `Ok(false)` so the executor can surface its typed plan-contract error; SQL
/// failures remain repository errors. The later close CAS and deferred schema
/// constraints remain independent backstops.
pub(crate) async fn lock_active_leaf_period_bindings(
    transaction: &mut Transaction<'_, Postgres>,
    expected: &[ActiveLeafPeriodBinding],
) -> Result<bool, TransitionRepositoryError> {
    let mut ordered = expected.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|binding| binding.leaf_period_id);

    let mut locked = Vec::with_capacity(ordered.len());
    for binding in &ordered {
        let row: Option<(Uuid, i64, String, Uuid, bool)> = sqlx::query_as(
            r#"
            SELECT conversation_id, generation, user_did, device_id, active
              FROM chat.member_devices
             WHERE leaf_period_id = $1
             FOR UPDATE
            "#,
        )
        .bind(binding.leaf_period_id)
        .fetch_optional(&mut **transaction)
        .await?;
        locked.push(row);
    }

    Ok(ordered.iter().zip(locked).all(|(expected, row)| {
        matches!(
            row,
            Some((conversation_id, generation, user_did, device_id, true))
                if conversation_id == expected.conversation_id
                    && generation == expected.generation
                    && user_did == expected.user_did
                    && device_id == expected.device_id
        )
    }))
}

pub(crate) async fn close_leaf_period(
    transaction: &mut Transaction<'_, Postgres>,
    close: &LeafClose,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.member_devices
           SET active = FALSE,
               removed_state_version = $2,
               removed_transition_id = $3,
               removed_seq = $4,
               removed_at = $5
         WHERE leaf_period_id = $1
           AND active = TRUE
           AND removed_transition_id IS NULL
        "#,
    )
    .bind(close.leaf_period_id)
    .bind(close.removed_state_version)
    .bind(close.removed_transition_id)
    .bind(close.removed_seq)
    .bind(close.removed_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

// ===========================================================================
// Family 3 — chat.metadata_snapshots (append-only, nonce-unique).
// ===========================================================================

/// Optional avatar binding block. All avatar columns are present together or
/// absent together (`metadata_snapshots_avatar_shape_check`); `avatar_purpose`
/// is always `'metadata'` for a present binding, written verbatim below.
#[derive(Clone, Debug)]
pub(crate) struct MetadataAvatarBinding {
    pub(crate) avatar_blob_id: Uuid,
    pub(crate) avatar_ciphertext_sha256: Vec<u8>,
    pub(crate) avatar_ciphertext_size: i64,
    pub(crate) avatar_binding_origin_transition_id: Uuid,
    pub(crate) avatar_binding_metadata_version: i64,
    pub(crate) avatar_binding_owner_did: String,
    pub(crate) avatar_binding_owner_device_id: Uuid,
}

/// One append-only encrypted metadata snapshot, carried column-for-column. The
/// caller supplies `ciphertext_sha256` / `ciphertext_size` and every digest; the
/// database's `= digest(...)` and `octet_length(...)` CHECKs re-verify them.
#[derive(Clone, Debug)]
pub(crate) struct NewMetadataSnapshot {
    pub(crate) metadata_snapshot_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) state_version: i64,
    pub(crate) group_id: Vec<u8>,
    pub(crate) epoch: i64,
    pub(crate) group_context_hash: Vec<u8>,
    pub(crate) confirmation_tag: Vec<u8>,
    pub(crate) producing_transition_id: Uuid,
    pub(crate) origin_transition_id: Uuid,
    pub(crate) metadata_version: i64,
    pub(crate) nonce: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) ciphertext_sha256: Vec<u8>,
    pub(crate) ciphertext_size: i64,
    pub(crate) avatar: Option<MetadataAvatarBinding>,
    pub(crate) author_did: String,
    pub(crate) author_device_id: Uuid,
    pub(crate) author_key_id: String,
    pub(crate) author_public_key: Vec<u8>,
    pub(crate) author_auth_generation: i64,
    pub(crate) author_origin_seq: i64,
    pub(crate) author_role: String,
    pub(crate) author_device_status: String,
    pub(crate) created_at: DateTime<Utc>,
}

/// Insert one metadata snapshot. A `(conversation_id, generation, epoch, nonce)`
/// collision (unique `metadata_snapshots_nonce_uq`) maps to the typed
/// `MetadataNonceReuse`; every other constraint violation propagates verbatim.
pub(crate) async fn insert_metadata_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    snapshot: &NewMetadataSnapshot,
) -> Result<(), TransitionRepositoryError> {
    let (
        avatar_blob_id,
        avatar_ciphertext_sha256,
        avatar_ciphertext_size,
        avatar_purpose,
        avatar_binding_origin_transition_id,
        avatar_binding_metadata_version,
        avatar_binding_owner_did,
        avatar_binding_owner_device_id,
    ) = match &snapshot.avatar {
        Some(avatar) => (
            Some(avatar.avatar_blob_id),
            Some(avatar.avatar_ciphertext_sha256.clone()),
            Some(avatar.avatar_ciphertext_size),
            Some("metadata"),
            Some(avatar.avatar_binding_origin_transition_id),
            Some(avatar.avatar_binding_metadata_version),
            Some(avatar.avatar_binding_owner_did.clone()),
            Some(avatar.avatar_binding_owner_device_id),
        ),
        None => (None, None, None, None, None, None, None, None),
    };

    let result = sqlx::query(
        r#"
        INSERT INTO chat.metadata_snapshots(
            metadata_snapshot_id, conversation_id, generation, state_version,
            group_id, epoch, group_context_hash, confirmation_tag,
            producing_transition_id, origin_transition_id, metadata_version,
            nonce, ciphertext, ciphertext_sha256, ciphertext_size,
            avatar_blob_id, avatar_ciphertext_sha256, avatar_ciphertext_size,
            avatar_purpose, avatar_binding_origin_transition_id,
            avatar_binding_metadata_version, avatar_binding_owner_did,
            avatar_binding_owner_device_id,
            author_did, author_device_id, author_key_id, author_public_key,
            author_auth_generation, author_origin_seq, author_role,
            author_device_status, created_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
            $16, $17, $18, $19, $20, $21, $22, $23,
            $24, $25, $26, $27, $28, $29, $30, $31, $32
        )
        "#,
    )
    .bind(snapshot.metadata_snapshot_id)
    .bind(snapshot.conversation_id)
    .bind(snapshot.generation)
    .bind(snapshot.state_version)
    .bind(&snapshot.group_id)
    .bind(snapshot.epoch)
    .bind(&snapshot.group_context_hash)
    .bind(&snapshot.confirmation_tag)
    .bind(snapshot.producing_transition_id)
    .bind(snapshot.origin_transition_id)
    .bind(snapshot.metadata_version)
    .bind(&snapshot.nonce)
    .bind(&snapshot.ciphertext)
    .bind(&snapshot.ciphertext_sha256)
    .bind(snapshot.ciphertext_size)
    .bind(avatar_blob_id)
    .bind(avatar_ciphertext_sha256)
    .bind(avatar_ciphertext_size)
    .bind(avatar_purpose)
    .bind(avatar_binding_origin_transition_id)
    .bind(avatar_binding_metadata_version)
    .bind(avatar_binding_owner_did)
    .bind(avatar_binding_owner_device_id)
    .bind(&snapshot.author_did)
    .bind(snapshot.author_device_id)
    .bind(&snapshot.author_key_id)
    .bind(&snapshot.author_public_key)
    .bind(snapshot.author_auth_generation)
    .bind(snapshot.author_origin_seq)
    .bind(&snapshot.author_role)
    .bind(&snapshot.author_device_status)
    .bind(snapshot.created_at)
    .execute(&mut **transaction)
    .await;

    match result {
        Ok(_) => Ok(()),
        Err(error) if is_unique_violation(&error, "metadata_snapshots_nonce_uq") => {
            Err(TransitionRepositoryError::MetadataNonceReuse)
        }
        Err(error) => Err(TransitionRepositoryError::Database(error)),
    }
}

// ===========================================================================
// Family 4a — chat.reset_requests.
// ===========================================================================

/// Reason a reset was requested. Mirrors `reset_requests_reason_check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResetReason {
    LocalStateLost,
    PoisonedState,
    EpochDivergence,
    ManualRecovery,
}

impl ResetReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::LocalStateLost => "localStateLost",
            Self::PoisonedState => "poisonedState",
            Self::EpochDivergence => "epochDivergence",
            Self::ManualRecovery => "manualRecovery",
        }
    }
}

/// One signed, pending reset request, carried column-for-column. `expires_at`
/// must equal `received_at + 24h` (DB CHECK); `request_digest` must equal
/// `digest(signing_transcript_bytes)` (DB CHECK). Written verbatim.
#[derive(Clone, Debug)]
pub(crate) struct NewResetRequest {
    pub(crate) reset_request_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) requester_did: String,
    pub(crate) requester_device_id: Uuid,
    pub(crate) requester_key_id: String,
    pub(crate) requester_auth_generation: i64,
    pub(crate) prior_generation: i64,
    pub(crate) prior_state_version: i64,
    pub(crate) prior_group_id: Vec<u8>,
    pub(crate) prior_epoch: i64,
    pub(crate) prior_group_context_hash: Vec<u8>,
    pub(crate) prior_confirmation_tag: Vec<u8>,
    pub(crate) reason: ResetReason,
    pub(crate) new_sequencer_did: Option<String>,
    pub(crate) signed_request_bytes: Vec<u8>,
    pub(crate) signing_transcript_bytes: Vec<u8>,
    pub(crate) request_digest: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) received_at: DateTime<Utc>,
    pub(crate) expires_at: DateTime<Utc>,
}

pub(crate) async fn insert_reset_request(
    transaction: &mut Transaction<'_, Postgres>,
    request: &NewResetRequest,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.reset_requests(
            reset_request_id, conversation_id, requester_did, requester_device_id,
            requester_key_id, requester_auth_generation, prior_generation,
            prior_state_version, prior_group_id, prior_epoch,
            prior_group_context_hash, prior_confirmation_tag, reason, status,
            signed_request_bytes, signing_transcript_bytes, request_digest,
            signature, received_at, expires_at, terminal_transition_id, terminal_at,
            new_sequencer_did
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending',
            $14, $15, $16, $17, $18, $19, NULL, NULL, $20
        )
        "#,
    )
    .bind(request.reset_request_id)
    .bind(request.conversation_id)
    .bind(&request.requester_did)
    .bind(request.requester_device_id)
    .bind(&request.requester_key_id)
    .bind(request.requester_auth_generation)
    .bind(request.prior_generation)
    .bind(request.prior_state_version)
    .bind(&request.prior_group_id)
    .bind(request.prior_epoch)
    .bind(&request.prior_group_context_hash)
    .bind(&request.prior_confirmation_tag)
    .bind(request.reason.as_str())
    .bind(&request.signed_request_bytes)
    .bind(&request.signing_transcript_bytes)
    .bind(&request.request_digest)
    .bind(&request.signature)
    .bind(request.received_at)
    .bind(request.expires_at)
    .bind(&request.new_sequencer_did)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The exact terminal edge a pending reset request takes. Each arm carries only
/// the provenance columns its `reset_requests_terminal_shape_check` arm allows:
/// `stale`/`consumed` bind a terminal transition + timestamp; `expired` records
/// only the timestamp (which the DB requires to equal `expires_at`).
#[derive(Clone, Debug)]
pub(crate) enum ResetRequestTermination {
    Stale {
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Consumed {
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Expired {
        terminal_at: DateTime<Utc>,
    },
    /// A revocation of the requester's own device supersedes the request. Binds
    /// the revocation rather than a transition, because a revocation performs
    /// none; the composite FK guarantees the revocation targets THIS requester.
    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "transition variant exercised by test-support recovery terminal triple suite"
        )
    )]
    SupersededByRevocation {
        terminal_revocation_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
}

/// Terminalize a pending reset request. CAS on `status = 'pending'`; a repeat or
/// wrong-state attempt matches nothing (typed conflict).
pub(crate) async fn terminalize_reset_request(
    transaction: &mut Transaction<'_, Postgres>,
    reset_request_id: Uuid,
    termination: &ResetRequestTermination,
) -> Result<(), TransitionRepositoryError> {
    let (status, terminal_transition_id, terminal_revocation_id, terminal_at) = match termination {
        ResetRequestTermination::Stale {
            terminal_transition_id,
            terminal_at,
        } => ("stale", Some(*terminal_transition_id), None, *terminal_at),
        ResetRequestTermination::Consumed {
            terminal_transition_id,
            terminal_at,
        } => (
            "consumed",
            Some(*terminal_transition_id),
            None,
            *terminal_at,
        ),
        ResetRequestTermination::Expired { terminal_at } => ("expired", None, None, *terminal_at),
        ResetRequestTermination::SupersededByRevocation {
            terminal_revocation_id,
            terminal_at,
        } => ("revoked", None, Some(*terminal_revocation_id), *terminal_at),
    };

    let result = sqlx::query(
        r#"
        UPDATE chat.reset_requests
           SET status = $2,
               terminal_transition_id = $3,
               terminal_at = $4,
               terminal_revocation_id = $5
         WHERE reset_request_id = $1
           AND status = 'pending'
        "#,
    )
    .bind(reset_request_id)
    .bind(status)
    .bind(terminal_transition_id)
    .bind(terminal_at)
    .bind(terminal_revocation_id)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Terminalize every pending reset request signed by a device that is being
/// revoked, device-globally, and report how many rows moved.
///
/// Deliberately NOT a CAS on an expected row count: zero is the ordinary case
/// (most revoked devices have no pending reset), and the `status = 'pending'`
/// predicate makes a replayed revocation idempotent rather than conflicting.
pub(crate) async fn terminalize_reset_requests_for_revoked_device(
    transaction: &mut Transaction<'_, Postgres>,
    requester_did: &str,
    requester_device_id: Uuid,
    terminal_revocation_id: Uuid,
    terminal_at: DateTime<Utc>,
) -> Result<u64, TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.reset_requests
           SET status = 'revoked',
               terminal_transition_id = NULL,
               terminal_at = $4,
               terminal_revocation_id = $3
         WHERE requester_did = $1
           AND requester_device_id = $2
           AND status = 'pending'
        "#,
    )
    .bind(requester_did)
    .bind(requester_device_id)
    .bind(terminal_revocation_id)
    .bind(terminal_at)
    .execute(&mut **transaction)
    .await?;

    Ok(result.rows_affected())
}

// ===========================================================================
// Family 4b — chat.leave_requests.
// ===========================================================================

/// One signed, pending leave request, carried column-for-column.
#[derive(Clone, Debug)]
pub(crate) struct NewLeaveRequest {
    pub(crate) leave_request_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) requester_did: String,
    pub(crate) requester_device_id: Uuid,
    pub(crate) requester_key_id: String,
    pub(crate) requester_auth_generation: i64,
    pub(crate) prior_generation: i64,
    pub(crate) prior_state_version: i64,
    pub(crate) prior_group_id: Vec<u8>,
    pub(crate) prior_epoch: i64,
    pub(crate) prior_group_context_hash: Vec<u8>,
    pub(crate) prior_confirmation_tag: Vec<u8>,
    pub(crate) signed_request_bytes: Vec<u8>,
    pub(crate) signing_transcript_bytes: Vec<u8>,
    pub(crate) request_digest: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) received_at: DateTime<Utc>,
    pub(crate) expires_at: DateTime<Utc>,
}

pub(crate) async fn insert_leave_request(
    transaction: &mut Transaction<'_, Postgres>,
    request: &NewLeaveRequest,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.leave_requests(
            leave_request_id, conversation_id, requester_did, requester_device_id,
            requester_key_id, requester_auth_generation, prior_generation,
            prior_state_version, prior_group_id, prior_epoch,
            prior_group_context_hash, prior_confirmation_tag, status,
            signed_request_bytes, signing_transcript_bytes, request_digest,
            signature, terminal_request_digest, terminal_transition_id,
            received_at, expires_at, terminal_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending',
            $13, $14, $15, $16, NULL, NULL, $17, $18, NULL
        )
        "#,
    )
    .bind(request.leave_request_id)
    .bind(request.conversation_id)
    .bind(&request.requester_did)
    .bind(request.requester_device_id)
    .bind(&request.requester_key_id)
    .bind(request.requester_auth_generation)
    .bind(request.prior_generation)
    .bind(request.prior_state_version)
    .bind(&request.prior_group_id)
    .bind(request.prior_epoch)
    .bind(&request.prior_group_context_hash)
    .bind(&request.prior_confirmation_tag)
    .bind(&request.signed_request_bytes)
    .bind(&request.signing_transcript_bytes)
    .bind(&request.request_digest)
    .bind(&request.signature)
    .bind(request.received_at)
    .bind(request.expires_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The exact terminal edge a pending leave request takes, per
/// `leave_requests_terminal_shape_check`: `fulfilled`/`stale` bind a terminal
/// request digest + transition + timestamp; `cancelled` binds a terminal request
/// digest + timestamp (no transition); `expired` records only the timestamp
/// (which the DB requires to equal `expires_at`).
#[derive(Clone, Debug)]
pub(crate) enum LeaveRequestTermination {
    Fulfilled {
        terminal_request_digest: Vec<u8>,
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Stale {
        terminal_request_digest: Vec<u8>,
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Cancelled {
        terminal_request_digest: Vec<u8>,
        terminal_at: DateTime<Utc>,
    },
    Expired {
        terminal_at: DateTime<Utc>,
    },
}

pub(crate) async fn terminalize_leave_request(
    transaction: &mut Transaction<'_, Postgres>,
    leave_request_id: Uuid,
    termination: &LeaveRequestTermination,
) -> Result<(), TransitionRepositoryError> {
    let (status, terminal_request_digest, terminal_transition_id, terminal_at) = match termination {
        LeaveRequestTermination::Fulfilled {
            terminal_request_digest,
            terminal_transition_id,
            terminal_at,
        } => (
            "fulfilled",
            Some(terminal_request_digest.clone()),
            Some(*terminal_transition_id),
            *terminal_at,
        ),
        LeaveRequestTermination::Stale {
            terminal_request_digest,
            terminal_transition_id,
            terminal_at,
        } => (
            "stale",
            Some(terminal_request_digest.clone()),
            Some(*terminal_transition_id),
            *terminal_at,
        ),
        LeaveRequestTermination::Cancelled {
            terminal_request_digest,
            terminal_at,
        } => (
            "cancelled",
            Some(terminal_request_digest.clone()),
            None,
            *terminal_at,
        ),
        LeaveRequestTermination::Expired { terminal_at } => ("expired", None, None, *terminal_at),
    };

    let result = sqlx::query(
        r#"
        UPDATE chat.leave_requests
           SET status = $2,
               terminal_request_digest = $3,
               terminal_transition_id = $4,
               terminal_at = $5
         WHERE leave_request_id = $1
           AND status = 'pending'
        "#,
    )
    .bind(leave_request_id)
    .bind(status)
    .bind(terminal_request_digest)
    .bind(terminal_transition_id)
    .bind(terminal_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

// ===========================================================================
// Family 4c — chat.leaf_recovery_requests.
// ===========================================================================

/// Recovery kind, carrying the replaced leaf period for the `replace` arm
/// and invite-link provenance for the generation-scoped `joinAdd` arm
/// (`leaf_recovery_requests_kind_shape_check`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LeafRecoveryKind {
    Add,
    Replace {
        replaced_leaf_period_id: Uuid,
    },
    JoinAdd {
        invite_link_id: Option<Uuid>,
        join_request_id: Option<Uuid>,
    },
}

#[expect(
    dead_code,
    reason = "transition staged protocol or integration-harness API"
)]
impl LeafRecoveryKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Replace { .. } => "replace",
            Self::JoinAdd { .. } => "joinAdd",
        }
    }

    fn replaced_leaf_period_id(&self) -> Option<Uuid> {
        match self {
            Self::Add | Self::JoinAdd { .. } => None,
            Self::Replace {
                replaced_leaf_period_id,
            } => Some(*replaced_leaf_period_id),
        }
    }

    fn invite_link_id(&self) -> Option<Uuid> {
        match self {
            Self::JoinAdd { invite_link_id, .. } => *invite_link_id,
            Self::Add | Self::Replace { .. } => None,
        }
    }

    fn join_request_id(&self) -> Option<Uuid> {
        match self {
            Self::JoinAdd {
                join_request_id, ..
            } => *join_request_id,
            Self::Add | Self::Replace { .. } => None,
        }
    }
}

/// Origin of a leaf-recovery request. Mirrors `leaf_recovery_requests_source_check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LeafRecoverySource {
    RequestLeafRecovery,
    AcceptConversation,
    RedeemInviteLink,
    ResolveJoinRequest,
}

impl LeafRecoverySource {
    fn as_str(self) -> &'static str {
        match self {
            Self::RequestLeafRecovery => "requestLeafRecovery",
            Self::AcceptConversation => "acceptConversation",
            Self::RedeemInviteLink => "redeemInviteLink",
            Self::ResolveJoinRequest => "resolveJoinRequest",
        }
    }
}

/// One signed, open leaf-recovery request, carried column-for-column.
/// `reservation_request_id` must equal `recovery_request_id` (DB CHECK), and the
/// paired `chat.key_package_reservations` row must be inserted in the same
/// transaction (both directions are `DEFERRABLE INITIALLY DEFERRED`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NewLeafRecoveryRequest {
    pub(crate) recovery_request_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) requester_did: String,
    pub(crate) requester_device_id: Uuid,
    pub(crate) requester_key_id: String,
    pub(crate) requester_auth_generation: i64,
    pub(crate) recovery_kind: LeafRecoveryKind,
    pub(crate) source: LeafRecoverySource,
    pub(crate) bound_state_version: i64,
    pub(crate) bound_group_id: Vec<u8>,
    pub(crate) bound_epoch: i64,
    pub(crate) bound_group_context_hash: Vec<u8>,
    pub(crate) bound_confirmation_tag: Vec<u8>,
    pub(crate) reservation_request_id: Uuid,
    pub(crate) signed_request_bytes: Vec<u8>,
    pub(crate) signing_transcript_bytes: Vec<u8>,
    pub(crate) request_digest: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) requested_at: DateTime<Utc>,
    pub(crate) expires_at: DateTime<Utc>,
    /// Optional serialized JSON object (`blue.catbird.chat.defs#siblingLeafApproval`
    /// or `blue.catbird.chat.defs#recoveryChainProof`) extracted from the verified
    /// signed `requestLeafRecovery` wrapper and stored in
    /// `chat.leaf_recovery_requests.admission_proof` (JSONB).
    pub(crate) admission_proof: Option<String>,
}

/// Extract the optional `body.admissionProof` JSON object from a verified
/// signed `requestLeafRecovery` wrapper for storage in
/// `chat.leaf_recovery_requests.admission_proof` (JSONB).
pub(crate) fn extract_admission_proof_json(signed_request_bytes: &[u8]) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_slice(signed_request_bytes).ok()?;
    let proof = parsed.get("body")?.get("admissionProof")?;
    if !proof.is_object() {
        return None;
    }
    let proof_type = proof.get("$type").and_then(serde_json::Value::as_str)?;
    if matches!(
        proof_type,
        "blue.catbird.chat.defs#siblingLeafApproval" | "blue.catbird.chat.defs#recoveryChainProof"
    ) {
        serde_json::to_string(proof).ok()
    } else {
        None
    }
}

pub(crate) async fn insert_leaf_recovery_request(
    transaction: &mut Transaction<'_, Postgres>,
    request: &NewLeafRecoveryRequest,
) -> Result<(), TransitionRepositoryError> {
    if let LeafRecoveryKind::JoinAdd {
        invite_link_id,
        join_request_id,
    } = request.recovery_kind
    {
        sqlx::query(
            r#"
            INSERT INTO chat.leaf_recovery_requests(
                recovery_request_id, conversation_id, generation, requester_did,
                requester_device_id, requester_key_id, requester_auth_generation,
                recovery_kind, source, bound_state_version, bound_group_id,
                bound_epoch, bound_group_context_hash, bound_confirmation_tag,
                reservation_request_id, replaced_leaf_period_id, status,
                signed_request_bytes, signing_transcript_bytes, request_digest,
                signature, requested_at, expires_at, fulfilling_transition_id,
                terminal_transition_id, terminal_revocation_id,
                terminal_signed_request_bytes, terminal_signing_transcript_bytes,
                terminal_request_digest, terminal_signature, terminal_at,
                invite_link_id, join_request_id, admission_proof
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                $16, 'open', $17, $18, $19, $20, $21, $22,
                NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                $23, $24, $25::jsonb
            )
            "#,
        )
        .bind(request.recovery_request_id)
        .bind(request.conversation_id)
        .bind(request.generation)
        .bind(&request.requester_did)
        .bind(request.requester_device_id)
        .bind(&request.requester_key_id)
        .bind(request.requester_auth_generation)
        .bind(request.recovery_kind.as_str())
        .bind(request.source.as_str())
        .bind(request.bound_state_version)
        .bind(&request.bound_group_id)
        .bind(request.bound_epoch)
        .bind(&request.bound_group_context_hash)
        .bind(&request.bound_confirmation_tag)
        .bind(request.reservation_request_id)
        .bind(request.recovery_kind.replaced_leaf_period_id())
        .bind(&request.signed_request_bytes)
        .bind(&request.signing_transcript_bytes)
        .bind(&request.request_digest)
        .bind(&request.signature)
        .bind(request.requested_at)
        .bind(request.expires_at)
        .bind(invite_link_id)
        .bind(join_request_id)
        .bind(&request.admission_proof)
        .execute(&mut **transaction)
        .await?;
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO chat.leaf_recovery_requests(
            recovery_request_id, conversation_id, generation, requester_did,
            requester_device_id, requester_key_id, requester_auth_generation,
            recovery_kind, source, bound_state_version, bound_group_id,
            bound_epoch, bound_group_context_hash, bound_confirmation_tag,
            reservation_request_id, replaced_leaf_period_id, status,
            signed_request_bytes, signing_transcript_bytes, request_digest,
            signature, requested_at, expires_at, fulfilling_transition_id,
            terminal_transition_id, terminal_revocation_id,
            terminal_signed_request_bytes, terminal_signing_transcript_bytes,
            terminal_request_digest, terminal_signature, terminal_at,
            admission_proof
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
            $16, 'open', $17, $18, $19, $20, $21, $22,
            NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
            $23::jsonb
        )
        "#,
    )
    .bind(request.recovery_request_id)
    .bind(request.conversation_id)
    .bind(request.generation)
    .bind(&request.requester_did)
    .bind(request.requester_device_id)
    .bind(&request.requester_key_id)
    .bind(request.requester_auth_generation)
    .bind(request.recovery_kind.as_str())
    .bind(request.source.as_str())
    .bind(request.bound_state_version)
    .bind(&request.bound_group_id)
    .bind(request.bound_epoch)
    .bind(&request.bound_group_context_hash)
    .bind(&request.bound_confirmation_tag)
    .bind(request.reservation_request_id)
    .bind(request.recovery_kind.replaced_leaf_period_id())
    .bind(&request.signed_request_bytes)
    .bind(&request.signing_transcript_bytes)
    .bind(&request.request_digest)
    .bind(&request.signature)
    .bind(request.requested_at)
    .bind(request.expires_at)
    .bind(&request.admission_proof)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The exact terminal edge an open leaf-recovery request takes, per
/// `leaf_recovery_requests_terminal_shape_check`:
/// * `fulfilled` binds the fulfilling transition + timestamp;
/// * `cancelled` binds a full terminal signed request (bytes, transcript,
///   digest, signature) + timestamp;
/// * `expired` records only the timestamp (DB requires it to equal `expires_at`);
/// * `superseded` binds exactly one of a terminal transition **or** a terminal
///   revocation + timestamp.
#[derive(Clone, Debug)]
pub(crate) enum LeafRecoveryTermination {
    Fulfilled {
        fulfilling_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "transition enum variant exercised by unit or test-support suites"
        )
    )]
    Cancelled {
        terminal_signed_request_bytes: Vec<u8>,
        terminal_signing_transcript_bytes: Vec<u8>,
        terminal_request_digest: Vec<u8>,
        terminal_signature: Vec<u8>,
        terminal_at: DateTime<Utc>,
    },
    Expired {
        terminal_at: DateTime<Utc>,
    },
    SupersededByTransition {
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    SupersededByRevocation {
        terminal_revocation_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
}

pub(crate) async fn terminalize_leaf_recovery_request(
    transaction: &mut Transaction<'_, Postgres>,
    recovery_request_id: Uuid,
    termination: &LeafRecoveryTermination,
) -> Result<(), TransitionRepositoryError> {
    // (status, fulfilling_transition_id, terminal_transition_id,
    //  terminal_revocation_id, terminal_signed_request_bytes,
    //  terminal_signing_transcript_bytes, terminal_request_digest,
    //  terminal_signature, terminal_at)
    let (
        status,
        fulfilling_transition_id,
        terminal_transition_id,
        terminal_revocation_id,
        terminal_signed_request_bytes,
        terminal_signing_transcript_bytes,
        terminal_request_digest,
        terminal_signature,
        terminal_at,
    ) = match termination {
        LeafRecoveryTermination::Fulfilled {
            fulfilling_transition_id,
            terminal_at,
        } => (
            "fulfilled",
            Some(*fulfilling_transition_id),
            None,
            None,
            None,
            None,
            None,
            None,
            *terminal_at,
        ),
        LeafRecoveryTermination::Cancelled {
            terminal_signed_request_bytes,
            terminal_signing_transcript_bytes,
            terminal_request_digest,
            terminal_signature,
            terminal_at,
        } => (
            "cancelled",
            None,
            None,
            None,
            Some(terminal_signed_request_bytes.clone()),
            Some(terminal_signing_transcript_bytes.clone()),
            Some(terminal_request_digest.clone()),
            Some(terminal_signature.clone()),
            *terminal_at,
        ),
        LeafRecoveryTermination::Expired { terminal_at } => (
            "expired",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            *terminal_at,
        ),
        LeafRecoveryTermination::SupersededByTransition {
            terminal_transition_id,
            terminal_at,
        } => (
            "superseded",
            None,
            Some(*terminal_transition_id),
            None,
            None,
            None,
            None,
            None,
            *terminal_at,
        ),
        LeafRecoveryTermination::SupersededByRevocation {
            terminal_revocation_id,
            terminal_at,
        } => (
            "superseded",
            None,
            None,
            Some(*terminal_revocation_id),
            None,
            None,
            None,
            None,
            *terminal_at,
        ),
    };

    let result = sqlx::query(
        r#"
        UPDATE chat.leaf_recovery_requests
           SET status = $2,
               fulfilling_transition_id = $3,
               terminal_transition_id = $4,
               terminal_revocation_id = $5,
               terminal_signed_request_bytes = $6,
               terminal_signing_transcript_bytes = $7,
               terminal_request_digest = $8,
               terminal_signature = $9,
               terminal_at = $10
         WHERE recovery_request_id = $1
           AND status = 'open'
        "#,
    )
    .bind(recovery_request_id)
    .bind(status)
    .bind(fulfilling_transition_id)
    .bind(terminal_transition_id)
    .bind(terminal_revocation_id)
    .bind(terminal_signed_request_bytes)
    .bind(terminal_signing_transcript_bytes)
    .bind(terminal_request_digest)
    .bind(terminal_signature)
    .bind(terminal_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

// ===========================================================================
// Family 5 — chat.key_package_reservations.
// ===========================================================================

/// One active KeyPackage reservation, carried column-for-column. `purpose` is
/// always `'leafRecovery'` (written verbatim). The requester and recipient are
/// the same device (`key_package_reservations_request_recipient_check`); the
/// caller supplies both explicitly rather than the layer deriving one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NewReservation {
    pub(crate) recovery_request_id: Uuid,
    pub(crate) key_package_ref: Vec<u8>,
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) requester_did: String,
    pub(crate) requester_device_id: Uuid,
    pub(crate) requester_key_id: String,
    pub(crate) requester_auth_generation: i64,
    pub(crate) recipient_did: String,
    pub(crate) recipient_device_id: Uuid,
    pub(crate) bound_state_version: i64,
    pub(crate) bound_group_id: Vec<u8>,
    pub(crate) bound_epoch: i64,
    pub(crate) bound_group_context_hash: Vec<u8>,
    pub(crate) bound_confirmation_tag: Vec<u8>,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) created_at: DateTime<Utc>,
}

pub(crate) async fn insert_reservation(
    transaction: &mut Transaction<'_, Postgres>,
    reservation: &NewReservation,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.key_package_reservations(
            recovery_request_id, key_package_ref, conversation_id, generation,
            requester_did, requester_device_id, requester_key_id,
            requester_auth_generation, recipient_did, recipient_device_id,
            bound_state_version, bound_group_id, bound_epoch,
            bound_group_context_hash, bound_confirmation_tag, purpose, expires_at,
            status, consumed_transition_id, terminal_transition_id,
            terminal_revocation_id, terminal_request_digest, terminal_at, created_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
            'leafRecovery', $16, 'active', NULL, NULL, NULL, NULL, NULL, $17
        )
        "#,
    )
    .bind(reservation.recovery_request_id)
    .bind(&reservation.key_package_ref)
    .bind(reservation.conversation_id)
    .bind(reservation.generation)
    .bind(&reservation.requester_did)
    .bind(reservation.requester_device_id)
    .bind(&reservation.requester_key_id)
    .bind(reservation.requester_auth_generation)
    .bind(&reservation.recipient_did)
    .bind(reservation.recipient_device_id)
    .bind(reservation.bound_state_version)
    .bind(&reservation.bound_group_id)
    .bind(reservation.bound_epoch)
    .bind(&reservation.bound_group_context_hash)
    .bind(&reservation.bound_confirmation_tag)
    .bind(reservation.expires_at)
    .bind(reservation.created_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The exact terminal edge an active reservation takes, per
/// `key_package_reservations_terminal_shape_check`:
/// * `consumed` binds the consuming transition + timestamp;
/// * `expired` records only the timestamp (DB requires it to equal `expires_at`);
/// * `released` binds exactly one of a terminal transition, revocation, **or**
///   request digest + timestamp.
#[derive(Clone, Debug)]
pub(crate) enum ReservationTermination {
    Consumed {
        consumed_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Expired {
        terminal_at: DateTime<Utc>,
    },
    ReleasedByTransition {
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    ReleasedByRevocation {
        terminal_revocation_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "transition enum variant exercised by unit or test-support suites"
        )
    )]
    ReleasedByRequestDigest {
        terminal_request_digest: Vec<u8>,
        terminal_at: DateTime<Utc>,
    },
}

pub(crate) async fn terminalize_reservation(
    transaction: &mut Transaction<'_, Postgres>,
    recovery_request_id: Uuid,
    termination: &ReservationTermination,
) -> Result<(), TransitionRepositoryError> {
    // (status, consumed_transition_id, terminal_transition_id,
    //  terminal_revocation_id, terminal_request_digest, terminal_at)
    let (
        status,
        consumed_transition_id,
        terminal_transition_id,
        terminal_revocation_id,
        terminal_request_digest,
        terminal_at,
    ) = match termination {
        ReservationTermination::Consumed {
            consumed_transition_id,
            terminal_at,
        } => (
            "consumed",
            Some(*consumed_transition_id),
            None,
            None,
            None,
            *terminal_at,
        ),
        ReservationTermination::Expired { terminal_at } => {
            ("expired", None, None, None, None, *terminal_at)
        }
        ReservationTermination::ReleasedByTransition {
            terminal_transition_id,
            terminal_at,
        } => (
            "released",
            None,
            Some(*terminal_transition_id),
            None,
            None,
            *terminal_at,
        ),
        ReservationTermination::ReleasedByRevocation {
            terminal_revocation_id,
            terminal_at,
        } => (
            "released",
            None,
            None,
            Some(*terminal_revocation_id),
            None,
            *terminal_at,
        ),
        ReservationTermination::ReleasedByRequestDigest {
            terminal_request_digest,
            terminal_at,
        } => (
            "released",
            None,
            None,
            None,
            Some(terminal_request_digest.clone()),
            *terminal_at,
        ),
    };

    let result = sqlx::query(
        r#"
        UPDATE chat.key_package_reservations
           SET status = $2,
               consumed_transition_id = $3,
               terminal_transition_id = $4,
               terminal_revocation_id = $5,
               terminal_request_digest = $6,
               terminal_at = $7
         WHERE recovery_request_id = $1
           AND status = 'active'
        "#,
    )
    .bind(recovery_request_id)
    .bind(status)
    .bind(consumed_transition_id)
    .bind(terminal_transition_id)
    .bind(terminal_revocation_id)
    .bind(terminal_request_digest)
    .bind(terminal_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

// ===========================================================================
// Family 6 — chat.key_packages status compare-and-set.
// ===========================================================================

/// Live KeyPackage status for the CAS `from` guard. Mirrors
/// `key_packages_status_check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PackageStatus {
    Available,
    Reserved,
    Consumed,
    Expired,
    Revoked,
}

impl PackageStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Reserved => "reserved",
            Self::Consumed => "consumed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// The exact successor edge a KeyPackage status CAS applies, carrying only the
/// terminal provenance the target `key_packages_terminal_shape_check` arm
/// allows:
/// * `Reserve` — `available` → `reserved`, no terminal columns;
/// * `Reactivate` — `reserved` → `available`, terminal columns cleared (a
///   cancelled / released reservation returns the package to the pool). The
///   `key_packages_lifecycle_monotonic` trigger permits `reserved → available`,
///   and `status`/`terminal_*` are the row's mutable lifecycle columns, so the
///   `key_packages_terminal_shape_check` `available` arm (all terminal columns
///   NULL) is satisfied.
/// * `Consume` — → `consumed`, binds the consuming transition + timestamp;
/// * `Expire` — → `expired`, records only the timestamp (DB requires it to
///   equal `not_after`);
/// * `Revoke` — → `revoked`, binds the revocation id + timestamp.
#[derive(Clone, Debug)]
pub(crate) enum PackageSuccessor {
    Reserve,
    Reactivate,
    Consume {
        terminal_transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Expire {
        terminal_at: DateTime<Utc>,
    },
    Revoke {
        terminal_revocation_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
}

/// Compare-and-set one KeyPackage's status from `expected_status` to the
/// successor edge, writing exactly the terminal provenance that edge carries.
/// Matches only a row whose `status = expected_status`; a wrong-`from` status
/// (already reserved / consumed / revoked / expired) matches nothing and is a
/// typed conflict.
pub(crate) async fn cas_key_package_status(
    transaction: &mut Transaction<'_, Postgres>,
    key_package_ref: &[u8],
    expected_status: PackageStatus,
    successor: &PackageSuccessor,
) -> Result<(), TransitionRepositoryError> {
    let (successor_status, terminal_transition_id, terminal_revocation_id, terminal_at) =
        match successor {
            PackageSuccessor::Reserve => (PackageStatus::Reserved, None, None, None),
            PackageSuccessor::Reactivate => (PackageStatus::Available, None, None, None),
            PackageSuccessor::Consume {
                terminal_transition_id,
                terminal_at,
            } => (
                PackageStatus::Consumed,
                Some(*terminal_transition_id),
                None,
                Some(*terminal_at),
            ),
            PackageSuccessor::Expire { terminal_at } => {
                (PackageStatus::Expired, None, None, Some(*terminal_at))
            }
            PackageSuccessor::Revoke {
                terminal_revocation_id,
                terminal_at,
            } => (
                PackageStatus::Revoked,
                None,
                Some(*terminal_revocation_id),
                Some(*terminal_at),
            ),
        };

    let result = sqlx::query(
        r#"
        UPDATE chat.key_packages
           SET status = $3,
               terminal_transition_id = $4,
               terminal_revocation_id = $5,
               terminal_at = $6
         WHERE key_package_ref = $1
           AND status = $2
        "#,
    )
    .bind(key_package_ref)
    .bind(expected_status.as_str())
    .bind(successor_status.as_str())
    .bind(terminal_transition_id)
    .bind(terminal_revocation_id)
    .bind(terminal_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Full locked authority for releasing one prior-bound recovery package during
/// a coordinate-changing transition. Unlike the generic semantic status CAS,
/// this binds the transaction, immutable package row, requesting device/key,
/// exact request/reservation pair, and every coordinate column.
pub(crate) struct ReservedRecoveryPackageReleaseCas<'a> {
    pub(crate) transaction_id: &'a str,
    pub(crate) conversation_id: Uuid,
    pub(crate) request_id: Uuid,
    pub(crate) target_did: &'a str,
    pub(crate) target_device_id: Uuid,
    pub(crate) target_key_id: &'a str,
    pub(crate) target_auth_generation: i64,
    pub(crate) generation: i64,
    pub(crate) state_version: i64,
    pub(crate) group_id: &'a [u8],
    pub(crate) epoch: i64,
    pub(crate) group_context_hash: &'a [u8],
    pub(crate) confirmation_tag: &'a [u8],
    pub(crate) key_package_ref: &'a [u8],
    pub(crate) wrapper_sha256: &'a [u8],
    pub(crate) package_not_after: DateTime<Utc>,
    pub(crate) claimed_at: DateTime<Utc>,
    pub(crate) locked_row_digest: &'a [u8],
    pub(crate) authority_digest: &'a [u8],
    pub(crate) successor_status: PackageStatus,
    pub(crate) terminal_at: Option<DateTime<Utc>>,
}

/// Release a reserved package only while the exact locked Open-request /
/// Active-reservation / Reserved-package triple still exists. The caller's
/// authority seal is checked before the head CAS; this terminal writer consumes
/// that same full binding rather than falling back to `(ref,status)`.
pub(crate) async fn release_reserved_recovery_package(
    transaction: &mut Transaction<'_, Postgres>,
    binding: &ReservedRecoveryPackageReleaseCas<'_>,
) -> Result<(), TransitionRepositoryError> {
    if binding.locked_row_digest == [0; 32] || binding.authority_digest == [0; 32] {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    let valid_successor = match (binding.successor_status, binding.terminal_at) {
        (PackageStatus::Available, None) => true,
        (PackageStatus::Expired, Some(terminal_at)) => terminal_at == binding.package_not_after,
        _ => false,
    };
    if !valid_successor {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    let result = sqlx::query(
        r#"
        UPDATE chat.key_packages AS kp
           SET status = $18,
               terminal_transition_id = NULL,
               terminal_revocation_id = NULL,
               terminal_at = $19
         WHERE txid_current()::text = $1
           AND kp.key_package_ref = $2
           AND kp.wrapper_sha256 = $3
           AND kp.owner_did = $4
           AND kp.owner_device_id = $5
           AND kp.owner_key_id = $6
           AND kp.owner_auth_generation = $7
           AND kp.not_after = $8
           AND kp.status = 'reserved'
           AND kp.terminal_transition_id IS NULL
           AND kp.terminal_revocation_id IS NULL
           AND kp.terminal_at IS NULL
           AND EXISTS (
                SELECT 1
                  FROM chat.leaf_recovery_requests AS rr
                  JOIN chat.key_package_reservations AS kr
                    ON kr.recovery_request_id = rr.recovery_request_id
                 WHERE rr.recovery_request_id = $9
                   AND rr.conversation_id = $10
                   AND rr.generation = $11
                   AND rr.bound_state_version = $12
                   AND rr.bound_group_id = $13
                   AND rr.bound_epoch = $14
                   AND rr.bound_group_context_hash = $15
                   AND rr.bound_confirmation_tag = $16
                   AND rr.requester_did = $4
                   AND rr.requester_device_id = $5
                   AND rr.requester_key_id = $6
                   AND rr.requester_auth_generation = $7
                   AND rr.reservation_request_id = $9
                   AND rr.requested_at = $17
                   AND rr.status = 'open'
                   AND rr.fulfilling_transition_id IS NULL
                   AND rr.terminal_transition_id IS NULL
                   AND rr.terminal_revocation_id IS NULL
                   AND rr.terminal_at IS NULL
                   AND kr.key_package_ref = $2
                   AND kr.conversation_id = $10
                   AND kr.generation = $11
                   AND kr.bound_state_version = $12
                   AND kr.bound_group_id = $13
                   AND kr.bound_epoch = $14
                   AND kr.bound_group_context_hash = $15
                   AND kr.bound_confirmation_tag = $16
                   AND kr.requester_did = $4
                   AND kr.requester_device_id = $5
                   AND kr.requester_key_id = $6
                   AND kr.requester_auth_generation = $7
                   AND kr.recipient_did = $4
                   AND kr.recipient_device_id = $5
                   AND kr.created_at = $17
                   AND kr.status = 'active'
                   AND kr.consumed_transition_id IS NULL
                   AND kr.terminal_transition_id IS NULL
                   AND kr.terminal_revocation_id IS NULL
                   AND kr.terminal_request_digest IS NULL
                   AND kr.terminal_at IS NULL
           )
        "#,
    )
    .bind(binding.transaction_id)
    .bind(binding.key_package_ref)
    .bind(binding.wrapper_sha256)
    .bind(binding.target_did)
    .bind(binding.target_device_id)
    .bind(binding.target_key_id)
    .bind(binding.target_auth_generation)
    .bind(binding.package_not_after)
    .bind(binding.request_id)
    .bind(binding.conversation_id)
    .bind(binding.generation)
    .bind(binding.state_version)
    .bind(binding.group_id)
    .bind(binding.epoch)
    .bind(binding.group_context_hash)
    .bind(binding.confirmation_tag)
    .bind(binding.claimed_at)
    .bind(binding.successor_status.as_str())
    .bind(binding.terminal_at)
    .execute(&mut **transaction)
    .await?;
    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Complete immutable KeyPackage row supplied to recovery SQL primitives.
///
/// Fields are private so callers cannot construct a partial semantic
/// `(key_package_ref,status)` guard. Both the available->reserved edge and the
/// terminal recovery triple compare every field represented here, plus the
/// exact live status and all-null terminal provenance. This is deliberately a
/// SQL-layer value, not a sealed protocol-authority token: the future recovery
/// repository must consume its own lock witness before calling this constructor.
#[derive(Debug)]
pub(crate) struct RecoveryKeyPackageRowCas<'a> {
    _authority: &'a RecoverySqlAuthoritySeal,
    key_package_ref: &'a [u8],
    wrapper_bytes: &'a [u8],
    wrapper_sha256: &'a [u8],
    init_key: &'a [u8],
    owner_did: &'a str,
    owner_device_id: Uuid,
    owner_key_id: &'a str,
    owner_auth_generation: i64,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

impl<'a> RecoveryKeyPackageRowCas<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        authority: &'a RecoverySqlAuthoritySeal,
        key_package_ref: &'a [u8],
        wrapper_bytes: &'a [u8],
        wrapper_sha256: &'a [u8],
        init_key: &'a [u8],
        owner_did: &'a str,
        owner_device_id: Uuid,
        owner_key_id: &'a str,
        owner_auth_generation: i64,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        created_at: DateTime<Utc>,
    ) -> Self {
        Self {
            _authority: authority,
            key_package_ref,
            wrapper_bytes,
            wrapper_sha256,
            init_key,
            owner_did,
            owner_device_id,
            owner_key_id,
            owner_auth_generation,
            not_before,
            not_after,
            created_at,
        }
    }
}

/// Full-row SQL binding for the available->reserved package edge.
///
/// This prevents accidental partial CAS inside the transition adapter; it does
/// not by itself prove that a repository lock witness was consumed.
#[derive(Debug)]
pub(crate) struct AvailableRecoveryPackageReservationCas<'a> {
    _authority: &'a RecoverySqlAuthoritySeal,
    transaction_id: &'a str,
    package: RecoveryKeyPackageRowCas<'a>,
}

impl<'a> AvailableRecoveryPackageReservationCas<'a> {
    pub(crate) fn new(
        authority: &'a RecoverySqlAuthoritySeal,
        transaction_id: &'a str,
        package: RecoveryKeyPackageRowCas<'a>,
    ) -> Self {
        Self {
            _authority: authority,
            transaction_id,
            package,
        }
    }
}

pub(crate) const AVAILABLE_RECOVERY_PACKAGE_RESERVATION_SQL: &str = r#"
    UPDATE chat.key_packages AS kp
       SET status = 'reserved'
     WHERE txid_current()::text = $1
       AND kp.key_package_ref = $2
       AND kp.wrapper_bytes = $3
       AND kp.wrapper_sha256 = $4
       AND kp.init_key = $5
       AND kp.owner_did = $6
       AND kp.owner_device_id = $7
       AND kp.owner_key_id = $8
       AND kp.owner_auth_generation = $9
       AND kp.not_before = $10
       AND kp.not_after = $11
       AND kp.created_at = $12
       AND kp.status = 'available'
       AND kp.terminal_transition_id IS NULL
       AND kp.terminal_revocation_id IS NULL
       AND kp.terminal_at IS NULL
"#;

/// Reserve an available package only if its complete locked durable row still
/// matches. No request/reservation row is inserted here; the composing
/// transaction owns those writes and their deferred exact-pair constraints.
pub(crate) async fn reserve_available_recovery_package(
    transaction: &mut Transaction<'_, Postgres>,
    binding: &AvailableRecoveryPackageReservationCas<'_>,
) -> Result<(), TransitionRepositoryError> {
    let package = &binding.package;
    let result = sqlx::query(AVAILABLE_RECOVERY_PACKAGE_RESERVATION_SQL)
        .bind(binding.transaction_id)
        .bind(package.key_package_ref)
        .bind(package.wrapper_bytes)
        .bind(package.wrapper_sha256)
        .bind(package.init_key)
        .bind(package.owner_did)
        .bind(package.owner_device_id)
        .bind(package.owner_key_id)
        .bind(package.owner_auth_generation)
        .bind(package.not_before)
        .bind(package.not_after)
        .bind(package.created_at)
        .execute(&mut **transaction)
        .await?;
    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// The only legal terminal shapes for an Open/Active/Reserved recovery triple.
///
/// A single transition id is reused by the request, reservation and package
/// consumed arms. A single cancellation digest/evidence tuple is reused by the
/// request and reservation cancellation arms. All three rows use the same
/// terminal instant.
#[derive(Debug)]
pub(crate) enum RecoveryTerminalTripleTermination<'a> {
    Fulfilled {
        #[expect(
            dead_code,
            reason = "transition schema or domain field preserved for deserialization and protocol invariants"
        )]
        authority: &'a RecoverySqlAuthoritySeal,
        transition_id: Uuid,
        terminal_at: DateTime<Utc>,
    },
    Cancelled {
        #[expect(
            dead_code,
            reason = "transition schema or domain field preserved for deserialization and protocol invariants"
        )]
        authority: &'a RecoverySqlAuthoritySeal,
        terminal_signed_request_bytes: &'a [u8],
        terminal_signing_transcript_bytes: &'a [u8],
        terminal_request_digest: &'a [u8],
        terminal_signature: &'a [u8],
        terminal_at: DateTime<Utc>,
    },
    Expired {
        #[expect(
            dead_code,
            reason = "transition schema or domain field preserved for deserialization and protocol invariants"
        )]
        authority: &'a RecoverySqlAuthoritySeal,
        terminal_at: DateTime<Utc>,
    },
}

type RecoverySqlBindings<'a> = (
    &'static str,
    Option<Uuid>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    DateTime<Utc>,
);

impl RecoveryTerminalTripleTermination<'_> {
    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "transition API exercised by test-support recovery terminal triple suite"
        )
    )]
    pub(crate) fn sql_projection(&self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Fulfilled { .. } => ("fulfilled", "consumed", "consumed"),
            Self::Cancelled { .. } => ("cancelled", "released", "available"),
            Self::Expired { .. } => ("expired", "expired", "availableOrExpired"),
        }
    }

    fn sql_bindings(&self) -> RecoverySqlBindings<'_> {
        match self {
            Self::Fulfilled {
                transition_id,
                terminal_at,
                ..
            } => (
                "fulfilled",
                Some(*transition_id),
                None,
                None,
                None,
                None,
                *terminal_at,
            ),
            Self::Cancelled {
                terminal_signed_request_bytes,
                terminal_signing_transcript_bytes,
                terminal_request_digest,
                terminal_signature,
                terminal_at,
                ..
            } => (
                "cancelled",
                None,
                Some(*terminal_signed_request_bytes),
                Some(*terminal_signing_transcript_bytes),
                Some(*terminal_request_digest),
                Some(*terminal_signature),
                *terminal_at,
            ),
            Self::Expired { terminal_at, .. } => {
                ("expired", None, None, None, None, None, *terminal_at)
            }
        }
    }
}

/// Complete SQL binding for terminalizing one recovery request, reservation and
/// reserved KeyPackage together.
///
/// The request and reservation inputs are the full insertion-shaped immutable
/// rows. The SQL additionally requires every terminal column to remain NULL.
/// Holding references prevents either row witness from being mutated while the
/// binding is live. This type deliberately makes no sealed-authority claim:
/// minting remains available to the future recovery repository after it has
/// consumed its private lock witness.
#[derive(Debug)]
pub(crate) struct RecoveryTerminalTripleCas<'a> {
    _authority: &'a RecoverySqlAuthoritySeal,
    transaction_id: &'a str,
    request: &'a NewLeafRecoveryRequest,
    reservation: &'a NewReservation,
    package: RecoveryKeyPackageRowCas<'a>,
    termination: RecoveryTerminalTripleTermination<'a>,
}

impl<'a> RecoveryTerminalTripleCas<'a> {
    pub(crate) fn new(
        authority: &'a RecoverySqlAuthoritySeal,
        transaction_id: &'a str,
        request: &'a NewLeafRecoveryRequest,
        reservation: &'a NewReservation,
        package: RecoveryKeyPackageRowCas<'a>,
        termination: RecoveryTerminalTripleTermination<'a>,
    ) -> Self {
        Self {
            _authority: authority,
            transaction_id,
            request,
            reservation,
            package,
            termination,
        }
    }
}

/// One statement owns all three terminal writes. The final integer division is
/// deliberate: any count other than exactly `(1,1,1)` raises SQLSTATE 22012,
/// which rolls back the whole statement before it is mapped to a typed CAS
/// conflict. Returning counts to Rust and checking afterward would be unsafe
/// because successful earlier CTE updates would remain visible.
pub(crate) const RECOVERY_TERMINAL_TRIPLE_SQL: &str = r#"
    WITH request_terminal AS (
        UPDATE chat.leaf_recovery_requests AS rr
           SET status = CASE $52
                            WHEN 'fulfilled' THEN 'fulfilled'
                            WHEN 'cancelled' THEN 'cancelled'
                            WHEN 'expired' THEN 'expired'
                        END,
               fulfilling_transition_id =
                   CASE WHEN $52 = 'fulfilled' THEN $53 ELSE NULL END,
               terminal_signed_request_bytes =
                   CASE WHEN $52 = 'cancelled' THEN $54 ELSE NULL END,
               terminal_signing_transcript_bytes =
                   CASE WHEN $52 = 'cancelled' THEN $55 ELSE NULL END,
               terminal_request_digest =
                   CASE WHEN $52 = 'cancelled' THEN $56 ELSE NULL END,
               terminal_signature =
                   CASE WHEN $52 = 'cancelled' THEN $57 ELSE NULL END,
               terminal_at = $58
         WHERE txid_current()::text = $1
           AND rr.recovery_request_id = $2
           AND rr.conversation_id = $3
           AND rr.generation = $4
           AND rr.requester_did = $5
           AND rr.requester_device_id = $6
           AND rr.requester_key_id = $7
           AND rr.requester_auth_generation = $8
           AND rr.recovery_kind = $9
           AND rr.source = $10
           AND rr.bound_state_version = $11
           AND rr.bound_group_id = $12
           AND rr.bound_epoch = $13
           AND rr.bound_group_context_hash = $14
           AND rr.bound_confirmation_tag = $15
           AND rr.reservation_request_id = $16
           AND rr.replaced_leaf_period_id IS NOT DISTINCT FROM $17
           AND rr.signed_request_bytes = $18
           AND rr.signing_transcript_bytes = $19
           AND rr.request_digest = $20
           AND rr.signature = $21
           AND rr.requested_at = $22
           AND rr.expires_at = $23
           AND rr.status = 'open'
           AND rr.fulfilling_transition_id IS NULL
           AND rr.terminal_transition_id IS NULL
           AND rr.terminal_revocation_id IS NULL
           AND rr.terminal_signed_request_bytes IS NULL
           AND rr.terminal_signing_transcript_bytes IS NULL
           AND rr.terminal_request_digest IS NULL
           AND rr.terminal_signature IS NULL
           AND rr.terminal_at IS NULL
           AND (
                ($52 = 'fulfilled' AND $53 IS NOT NULL
                    AND $54 IS NULL AND $55 IS NULL
                    AND $56 IS NULL AND $57 IS NULL
                    AND $58 >= rr.requested_at AND $58 < rr.expires_at)
                OR
                ($52 = 'cancelled' AND $53 IS NULL
                    AND $54 IS NOT NULL AND $55 IS NOT NULL
                    AND $56 IS NOT NULL AND $57 IS NOT NULL
                    AND $58 >= rr.requested_at AND $58 < rr.expires_at)
                OR
                ($52 = 'expired' AND $53 IS NULL
                    AND $54 IS NULL AND $55 IS NULL
                    AND $56 IS NULL AND $57 IS NULL
                    AND $58 = rr.expires_at)
           )
        RETURNING rr.recovery_request_id
    ),
    reservation_terminal AS (
        UPDATE chat.key_package_reservations AS kr
           SET status = CASE $52
                            WHEN 'fulfilled' THEN 'consumed'
                            WHEN 'cancelled' THEN 'released'
                            WHEN 'expired' THEN 'expired'
                        END,
               consumed_transition_id =
                   CASE WHEN $52 = 'fulfilled' THEN $53 ELSE NULL END,
               terminal_request_digest =
                   CASE WHEN $52 = 'cancelled' THEN $56 ELSE NULL END,
               terminal_at = $58
          FROM request_terminal AS request_match
         WHERE kr.recovery_request_id = $24
           AND request_match.recovery_request_id = kr.recovery_request_id
           AND $24 = $2
           AND $24 = $16
           AND kr.key_package_ref = $25
           AND kr.conversation_id = $26
           AND $26 = $3
           AND kr.generation = $27
           AND $27 = $4
           AND kr.requester_did = $28
           AND $28 = $5
           AND kr.requester_device_id = $29
           AND $29 = $6
           AND kr.requester_key_id = $30
           AND $30 = $7
           AND kr.requester_auth_generation = $31
           AND $31 = $8
           AND kr.recipient_did = $32
           AND kr.recipient_device_id = $33
           AND kr.bound_state_version = $34
           AND $34 = $11
           AND kr.bound_group_id = $35
           AND $35 = $12
           AND kr.bound_epoch = $36
           AND $36 = $13
           AND kr.bound_group_context_hash = $37
           AND $37 = $14
           AND kr.bound_confirmation_tag = $38
           AND $38 = $15
           AND kr.purpose = 'leafRecovery'
           AND kr.expires_at = $39
           AND $39 = $23
           AND kr.created_at = $40
           AND kr.status = 'active'
           AND kr.consumed_transition_id IS NULL
           AND kr.terminal_transition_id IS NULL
           AND kr.terminal_revocation_id IS NULL
           AND kr.terminal_request_digest IS NULL
           AND kr.terminal_at IS NULL
           AND (
                ($52 IN ('fulfilled','cancelled')
                    AND $58 >= kr.created_at AND $58 < kr.expires_at)
                OR ($52 = 'expired' AND $58 = kr.expires_at)
           )
        RETURNING kr.recovery_request_id, kr.key_package_ref
    ),
    package_terminal AS (
        UPDATE chat.key_packages AS kp
           SET status = CASE
                            WHEN $52 = 'fulfilled' THEN 'consumed'
                            WHEN $52 = 'expired' AND kp.not_after = $58
                                THEN 'expired'
                            ELSE 'available'
                        END,
               terminal_transition_id =
                   CASE WHEN $52 = 'fulfilled' THEN $53 ELSE NULL END,
               terminal_revocation_id = NULL,
               terminal_at = CASE
                   WHEN $52 = 'fulfilled'
                       OR ($52 = 'expired' AND kp.not_after = $58)
                   THEN $58
                   ELSE NULL
               END
          FROM reservation_terminal AS reservation_match
         WHERE kp.key_package_ref = $41
           AND reservation_match.recovery_request_id = $24
           AND reservation_match.key_package_ref = kp.key_package_ref
           AND $41 = $25
           AND kp.wrapper_bytes = $42
           AND kp.wrapper_sha256 = $43
           AND kp.init_key = $44
           AND kp.owner_did = $45
           AND $45 = $32
           AND kp.owner_device_id = $46
           AND $46 = $33
           AND kp.owner_key_id = $47
           AND $47 = $30
           AND kp.owner_auth_generation = $48
           AND $48 = $31
           AND kp.not_before = $49
           AND kp.not_after = $50
           AND $39 <= $50
           AND kp.created_at = $51
           AND kp.status = 'reserved'
           AND kp.terminal_transition_id IS NULL
           AND kp.terminal_revocation_id IS NULL
           AND kp.terminal_at IS NULL
           AND (
                ($52 IN ('fulfilled','cancelled') AND $58 < kp.not_after)
                OR ($52 = 'expired' AND $58 <= kp.not_after)
           )
        RETURNING kp.key_package_ref
    ),
    exact_counts AS (
        SELECT
            (SELECT count(*) FROM request_terminal) AS request_count,
            (SELECT count(*) FROM reservation_terminal) AS reservation_count,
            (SELECT count(*) FROM package_terminal) AS package_count
    )
    SELECT 1 / CASE
        WHEN request_count = 1
         AND reservation_count = 1
         AND package_count = 1
        THEN 1 ELSE 0 END
      FROM exact_counts
"#;

/// Atomically terminalize the exact Open/Active/Reserved recovery triple.
///
/// On any full-row drift the in-statement exact-count guard aborts all three
/// writes and this returns `CompareAndSetConflict`.
pub(crate) async fn terminalize_recovery_triple(
    transaction: &mut Transaction<'_, Postgres>,
    binding: &RecoveryTerminalTripleCas<'_>,
) -> Result<(), TransitionRepositoryError> {
    let request = binding.request;
    let reservation = binding.reservation;
    let package = &binding.package;
    let (mode, transition_id, signed, transcript, digest, signature, terminal_at) =
        binding.termination.sql_bindings();
    let result = sqlx::query_scalar::<_, i32>(RECOVERY_TERMINAL_TRIPLE_SQL)
        .bind(binding.transaction_id)
        .bind(request.recovery_request_id)
        .bind(request.conversation_id)
        .bind(request.generation)
        .bind(&request.requester_did)
        .bind(request.requester_device_id)
        .bind(&request.requester_key_id)
        .bind(request.requester_auth_generation)
        .bind(request.recovery_kind.as_str())
        .bind(request.source.as_str())
        .bind(request.bound_state_version)
        .bind(&request.bound_group_id)
        .bind(request.bound_epoch)
        .bind(&request.bound_group_context_hash)
        .bind(&request.bound_confirmation_tag)
        .bind(request.reservation_request_id)
        .bind(request.recovery_kind.replaced_leaf_period_id())
        .bind(&request.signed_request_bytes)
        .bind(&request.signing_transcript_bytes)
        .bind(&request.request_digest)
        .bind(&request.signature)
        .bind(request.requested_at)
        .bind(request.expires_at)
        .bind(reservation.recovery_request_id)
        .bind(&reservation.key_package_ref)
        .bind(reservation.conversation_id)
        .bind(reservation.generation)
        .bind(&reservation.requester_did)
        .bind(reservation.requester_device_id)
        .bind(&reservation.requester_key_id)
        .bind(reservation.requester_auth_generation)
        .bind(&reservation.recipient_did)
        .bind(reservation.recipient_device_id)
        .bind(reservation.bound_state_version)
        .bind(&reservation.bound_group_id)
        .bind(reservation.bound_epoch)
        .bind(&reservation.bound_group_context_hash)
        .bind(&reservation.bound_confirmation_tag)
        .bind(reservation.expires_at)
        .bind(reservation.created_at)
        .bind(package.key_package_ref)
        .bind(package.wrapper_bytes)
        .bind(package.wrapper_sha256)
        .bind(package.init_key)
        .bind(package.owner_did)
        .bind(package.owner_device_id)
        .bind(package.owner_key_id)
        .bind(package.owner_auth_generation)
        .bind(package.not_before)
        .bind(package.not_after)
        .bind(package.created_at)
        .bind(mode)
        .bind(transition_id)
        .bind(signed)
        .bind(transcript)
        .bind(digest)
        .bind(signature)
        .bind(terminal_at)
        .fetch_one(&mut **transaction)
        .await;
    match result {
        Ok(1) => Ok(()),
        Ok(_) => Err(TransitionRepositoryError::CompareAndSetConflict),
        Err(error)
            if error
                .as_database_error()
                .and_then(|database| database.code())
                .as_deref()
                == Some("22012") =>
        {
            Err(TransitionRepositoryError::CompareAndSetConflict)
        }
        Err(error) => Err(TransitionRepositoryError::Database(error)),
    }
}

// ===========================================================================
// Family 6b — chat.device_revocations + the target-registration revoke.
//
// A device revocation is a global authority op: one signed `revokeDevice`
// inserts an immutable `chat.device_revocations` row and revokes the target's
// registration (`chat.devices` active -> revoked + its current `chat.device_keys`
// row). The `terminal_revocation_id` FKs on the work tables
// (`key_packages` / `key_package_reservations` / `leaf_recovery_requests`) point
// at the `device_revocations` row, and the DEFERRED
// `enforce_device_revocation_mapping` COMMIT trigger requires the full target
// footprint (revoked registration + exactly one revoked device key + a
// `revokeDevice` idempotency receipt + no live/available/reserved target
// packages, no open target requests, no active target reservations). These two
// writers own the registration side; the work-row terminalizations reuse the
// `SupersededByRevocation` / `ReleasedByRevocation` / `Revoke` arms above.
// ===========================================================================

/// The immutable `chat.device_revocations` row a signed `revokeDevice` accepts,
/// carried column-for-column from the sealed DDL (all 14 columns). The
/// `request_digest = sha256(signing_transcript_bytes)` and time-window CHECKs are
/// the DB's authority; the caller hands down the exact signed bytes.
#[derive(Clone, Debug)]
pub(crate) struct NewDeviceRevocation {
    pub(crate) revocation_id: Uuid,
    pub(crate) actor_did: String,
    pub(crate) actor_device_id: Uuid,
    pub(crate) actor_key_id: String,
    pub(crate) actor_auth_generation: i64,
    pub(crate) target_did: String,
    pub(crate) target_device_id: Uuid,
    pub(crate) target_auth_generation: i64,
    pub(crate) accepted_request_bytes: Vec<u8>,
    pub(crate) signing_transcript_bytes: Vec<u8>,
    pub(crate) request_digest: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) signed_at: DateTime<Utc>,
    pub(crate) accepted_at: DateTime<Utc>,
}

/// Insert the immutable revocation row. A duplicate `revocation_id` (PK) or a
/// second revocation of the same target (`device_revocations_one_per_target_uq`)
/// propagates as a `Database` error — the row is append-only and a replay is a
/// conflict, not a silent overwrite.
pub(crate) async fn insert_device_revocation(
    transaction: &mut Transaction<'_, Postgres>,
    revocation: &NewDeviceRevocation,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.device_revocations(
            revocation_id, actor_did, actor_device_id, actor_key_id,
            actor_auth_generation, target_did, target_device_id,
            target_auth_generation, accepted_request_bytes,
            signing_transcript_bytes, request_digest, signature,
            signed_at, accepted_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
        "#,
    )
    .bind(revocation.revocation_id)
    .bind(&revocation.actor_did)
    .bind(revocation.actor_device_id)
    .bind(&revocation.actor_key_id)
    .bind(revocation.actor_auth_generation)
    .bind(&revocation.target_did)
    .bind(revocation.target_device_id)
    .bind(revocation.target_auth_generation)
    .bind(&revocation.accepted_request_bytes)
    .bind(&revocation.signing_transcript_bytes)
    .bind(&revocation.request_digest)
    .bind(&revocation.signature)
    .bind(revocation.signed_at)
    .bind(revocation.accepted_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Insert the immutable, server-authored revocation row that ends an abandoned
/// `pending_approval` device (`revocation_kind = 'pending_expiry'`). It carries
/// no actor, request or signature; the deferred mapping proof instead requires
/// that the target is a local device that was never approved or promoted, and
/// the device lifecycle trigger refuses it for any device that is not pending.
/// The caller must then revoke the registration with [`cas_registration_revoke`]
/// and retire every live key package, exactly as a signed revocation does.
pub(crate) async fn insert_pending_device_expiry_revocation(
    transaction: &mut Transaction<'_, Postgres>,
    revocation_id: Uuid,
    target_did: &str,
    target_device_id: Uuid,
    target_auth_generation: i64,
    accepted_at: DateTime<Utc>,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.device_revocations(
            revocation_id, revocation_kind, target_did, target_device_id,
            target_auth_generation, accepted_at
        ) VALUES ($1,'pending_expiry',$2,$3,$4,$5)
        "#,
    )
    .bind(revocation_id)
    .bind(target_did)
    .bind(target_device_id)
    .bind(target_auth_generation)
    .bind(accepted_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The target-registration revoke a `device_revocations` insert authorizes. The
/// `devices` row goes `active -> revoked` and both it and the single
/// `device_keys` row bind `(revocation_id, revoked_at)`; the deferred
/// `devices_revocation_fk` / `device_keys_revocation_fk` require these to equal
/// the revocation row's `(revocation_id, target_auth_generation, accepted_at)`,
/// so `revoked_at` MUST be the revocation's `accepted_at` and the device's
/// `auth_generation` is left unchanged (it equals `expected_auth_generation`).
#[derive(Clone, Debug)]
pub(crate) struct RegistrationRevoke {
    pub(crate) target_did: String,
    pub(crate) target_device_id: Uuid,
    pub(crate) expected_auth_generation: i64,
    pub(crate) revocation_id: Uuid,
    pub(crate) revoked_at: DateTime<Utc>,
}

/// Revoke the target device + its key. Two compare-and-sets: the `devices` row
/// must be `active` at `expected_auth_generation`, and the `device_keys` row
/// must be un-revoked; each must match exactly one row or the whole edge is a
/// typed `CompareAndSetConflict`.
pub(crate) async fn cas_registration_revoke(
    transaction: &mut Transaction<'_, Postgres>,
    revoke: &RegistrationRevoke,
) -> Result<(), TransitionRepositoryError> {
    let device = sqlx::query(
        r#"
        UPDATE chat.devices
           SET status = 'revoked',
               revoked_at = $4,
               revocation_id = $5,
               updated_at = $4
         WHERE user_did = $1
           AND device_id = $2
           AND status IN ('active', 'pending_approval')
           AND auth_generation = $3
        "#,
    )
    .bind(&revoke.target_did)
    .bind(revoke.target_device_id)
    .bind(revoke.expected_auth_generation)
    .bind(revoke.revoked_at)
    .bind(revoke.revocation_id)
    .execute(&mut **transaction)
    .await?;
    if device.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }

    let key = sqlx::query(
        r#"
        UPDATE chat.device_keys
           SET revoked_at = $3,
               revocation_id = $4
         WHERE user_did = $1
           AND device_id = $2
           AND revoked_at IS NULL
           AND enrollment_auth_generation <= $5
           AND NOT EXISTS (
               SELECT 1 FROM chat.device_keys newer
                WHERE newer.user_did=chat.device_keys.user_did
                  AND newer.device_id=chat.device_keys.device_id
                  AND newer.enrollment_auth_generation>chat.device_keys.enrollment_auth_generation
                  AND newer.enrollment_auth_generation<=$5
           )
        "#,
    )
    .bind(&revoke.target_did)
    .bind(revoke.target_device_id)
    .bind(revoke.revoked_at)
    .bind(revoke.revocation_id)
    .bind(revoke.expected_auth_generation)
    .execute(&mut **transaction)
    .await?;
    if key.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

// ===========================================================================
// Family 7 — append-only coordinate-spine rows the executor needs:
// chat.generation_states and chat.transitions.
// ===========================================================================

/// Generation-state lifecycle. Mirrors `generation_states_lifecycle_check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GenerationStateLifecycle {
    Active,
    Superseded,
}

impl GenerationStateLifecycle {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Superseded => "superseded",
        }
    }
}

/// The producing state kind. Mirrors `generation_states_kind_check` exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GenerationStateKind {
    Creation,
    Commit,
    Policy,
    AcceptConversation,
    Metadata,
    LeavePolicy,
    ResetRetirement,
    ResetSuccessor,
    CloseConversation,
    InviteLinkCreated,
    InviteLinkRevoked,
    InviteLinkRedemption,
    JoinRequestApproved,
    SetWorkspaceBinding,
}

impl GenerationStateKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Creation => "creation",
            Self::Commit => "commit",
            Self::Policy => "policy",
            Self::AcceptConversation => "acceptConversation",
            Self::Metadata => "metadata",
            Self::LeavePolicy => "leavePolicy",
            Self::ResetRetirement => "resetRetirement",
            Self::ResetSuccessor => "resetSuccessor",
            Self::CloseConversation => "closeConversation",
            Self::InviteLinkCreated => "inviteLinkCreate",
            Self::InviteLinkRevoked => "inviteLinkRevoke",
            Self::InviteLinkRedemption => "inviteLinkRedeem",
            Self::JoinRequestApproved => "joinRequestApprove",
            Self::SetWorkspaceBinding => "setWorkspaceBinding",
        }
    }
}

/// One append-only `chat.generation_states` row (the public coordinate spine),
/// carried column-for-column. The caller supplies the snapshot / tree bytes and
/// their digests; the DB's `= digest(...)` CHECKs re-verify them.
#[derive(Clone, Debug)]
pub(crate) struct NewGenerationState {
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) state_version: i64,
    pub(crate) group_id: Vec<u8>,
    pub(crate) epoch: i64,
    pub(crate) group_context_hash: Vec<u8>,
    pub(crate) confirmation_tag: Vec<u8>,
    pub(crate) lifecycle: GenerationStateLifecycle,
    pub(crate) state_kind: GenerationStateKind,
    pub(crate) producing_transition_id: Uuid,
    pub(crate) public_snapshot_bytes: Vec<u8>,
    pub(crate) snapshot_sha256: Vec<u8>,
    pub(crate) tree_summary_bytes: Vec<u8>,
    pub(crate) tree_summary_sha256: Vec<u8>,
    pub(crate) leaf_count: i64,
    pub(crate) created_at: DateTime<Utc>,
}

pub(crate) async fn insert_generation_state_row(
    transaction: &mut Transaction<'_, Postgres>,
    state: &NewGenerationState,
) -> Result<(), TransitionRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.generation_states(
            conversation_id, generation, state_version, group_id, epoch,
            group_context_hash, confirmation_tag, lifecycle, state_kind,
            producing_transition_id, public_snapshot_bytes, snapshot_sha256,
            tree_summary_bytes, tree_summary_sha256, leaf_count, created_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
        )
        "#,
    )
    .bind(state.conversation_id)
    .bind(state.generation)
    .bind(state.state_version)
    .bind(&state.group_id)
    .bind(state.epoch)
    .bind(&state.group_context_hash)
    .bind(&state.confirmation_tag)
    .bind(state.lifecycle.as_str())
    .bind(state.state_kind.as_str())
    .bind(state.producing_transition_id)
    .bind(&state.public_snapshot_bytes)
    .bind(&state.snapshot_sha256)
    .bind(&state.tree_summary_bytes)
    .bind(&state.tree_summary_sha256)
    .bind(state.leaf_count)
    .bind(state.created_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Transition kind. Mirrors `transitions_kind_check` exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransitionKind {
    Creation,
    Commit,
    Policy,
    AcceptConversation,
    Metadata,
    LeafRecovery,
    BatchMembershipFulfillment,
    LeaveCommit,
    LeavePolicy,
    CloseConversation,
    ResetActivation,
    InviteLinkCreated,
    InviteLinkRevoked,
    InviteLinkRedemption,
    JoinRequestApproved,
    SetWorkspaceBinding,
}

impl TransitionKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Creation => "creation",
            Self::Commit => "commit",
            Self::Policy => "policy",
            Self::AcceptConversation => "acceptConversation",
            Self::Metadata => "metadata",
            Self::LeafRecovery => "leafRecovery",
            Self::BatchMembershipFulfillment => "batchMembershipFulfillment",
            Self::LeaveCommit => "leaveCommit",
            Self::LeavePolicy => "leavePolicy",
            Self::CloseConversation => "closeConversation",
            Self::ResetActivation => "resetActivation",
            Self::InviteLinkCreated => "inviteLinkCreate",
            Self::InviteLinkRevoked => "inviteLinkRevoke",
            Self::InviteLinkRedemption => "inviteLinkRedeem",
            Self::JoinRequestApproved => "joinRequestApprove",
            Self::SetWorkspaceBinding => "setWorkspaceBinding",
        }
    }
}

/// Actor role recorded on a transition. Mirrors the `member`/`admin` arm of
/// `transitions_actor_authority_check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransitionActorRole {
    Member,
    Moderator,
    Admin,
}

impl TransitionActorRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Moderator => "moderator",
            Self::Admin => "admin",
        }
    }
}

/// The four optional `(generation, state_version)` coordinate pairs a transition
/// may carry, grouped so a generation is never present without its state version
/// (`transitions_coordinate_pairs_check`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct TransitionCoordinates {
    pub(crate) prior: Option<(i64, i64)>,
    pub(crate) next: Option<(i64, i64)>,
    pub(crate) retired: Option<(i64, i64)>,
    pub(crate) successor: Option<(i64, i64)>,
}

/// One append-only accepted `chat.transitions` row, carried column-for-column.
/// The caller supplies the coordinate pairs, optional reset / close / metadata
/// ids, and the signed request material verbatim; the DB's kind-coordinate
/// shape, signature, and identity constraints remain the authority.
#[derive(Clone, Debug)]
pub(crate) struct NewTransition {
    pub(crate) transition_id: Uuid,
    pub(crate) conversation_id: Uuid,
    pub(crate) kind: TransitionKind,
    pub(crate) actor_did: String,
    pub(crate) actor_device_id: Uuid,
    pub(crate) actor_key_id: String,
    pub(crate) actor_auth_generation: i64,
    pub(crate) actor_role: TransitionActorRole,
    pub(crate) actor_device_status: String,
    pub(crate) signed_request_bytes: Vec<u8>,
    pub(crate) unsigned_projection_bytes: Vec<u8>,
    pub(crate) signing_transcript_bytes: Vec<u8>,
    pub(crate) request_digest: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) coordinates: TransitionCoordinates,
    pub(crate) reset_request_id: Option<Uuid>,
    pub(crate) close_transition_id: Option<Uuid>,
    pub(crate) metadata_snapshot_id: Option<Uuid>,
    pub(crate) entry_seq: i64,
    pub(crate) accepted_at: DateTime<Utc>,
}

pub(crate) async fn insert_transition_row(
    transaction: &mut Transaction<'_, Postgres>,
    transition: &NewTransition,
) -> Result<(), TransitionRepositoryError> {
    let (prior_generation, prior_state_version) = split_coordinate(transition.coordinates.prior);
    let (next_generation, next_state_version) = split_coordinate(transition.coordinates.next);
    let (retired_generation, retired_state_version) =
        split_coordinate(transition.coordinates.retired);
    let (successor_generation, successor_state_version) =
        split_coordinate(transition.coordinates.successor);

    sqlx::query(
        r#"
        INSERT INTO chat.transitions(
            transition_id, conversation_id, kind, actor_did, actor_device_id,
            actor_key_id, actor_auth_generation, actor_role, actor_device_status,
            signed_request_bytes, unsigned_projection_bytes,
            signing_transcript_bytes, request_digest, signature,
            prior_generation, prior_state_version, next_generation,
            next_state_version, retired_generation, retired_state_version,
            successor_generation, successor_state_version, reset_request_id,
            close_transition_id, metadata_snapshot_id, entry_seq, accepted_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
            $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27
        )
        "#,
    )
    .bind(transition.transition_id)
    .bind(transition.conversation_id)
    .bind(transition.kind.as_str())
    .bind(&transition.actor_did)
    .bind(transition.actor_device_id)
    .bind(&transition.actor_key_id)
    .bind(transition.actor_auth_generation)
    .bind(transition.actor_role.as_str())
    .bind(&transition.actor_device_status)
    .bind(&transition.signed_request_bytes)
    .bind(&transition.unsigned_projection_bytes)
    .bind(&transition.signing_transcript_bytes)
    .bind(&transition.request_digest)
    .bind(&transition.signature)
    .bind(prior_generation)
    .bind(prior_state_version)
    .bind(next_generation)
    .bind(next_state_version)
    .bind(retired_generation)
    .bind(retired_state_version)
    .bind(successor_generation)
    .bind(successor_state_version)
    .bind(transition.reset_request_id)
    .bind(transition.close_transition_id)
    .bind(transition.metadata_snapshot_id)
    .bind(transition.entry_seq)
    .bind(transition.accepted_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// Split an optional `(generation, state_version)` coordinate pair into two
/// separately-bound `Option<i64>` columns, keeping the "both present or both
/// absent" invariant the DDL's `transitions_coordinate_pairs_check` enforces.
fn split_coordinate(pair: Option<(i64, i64)>) -> (Option<i64>, Option<i64>) {
    match pair {
        Some((generation, state_version)) => (Some(generation), Some(state_version)),
        None => (None, None),
    }
}

// ===========================================================================
// Family 8 — the conversation-head and generation spine the executor owns.
//
// No writer previously existed for `chat.conversations` (the head) or
// `chat.generations`; the transition executor (task E2b) is their first
// in-crate consumer. They are added here in the same dumb-SQL / closed-enum
// E2a style: the head write is the single authority that advances
// `next_entry_seq` (the seq seam), and the generation writers own the
// per-generation lifecycle spine the deferred pointer-agreement triggers check.
// ===========================================================================

/// Conversation kind for a freshly created head row. Mirrors
/// `conversations_kind_check` / `conversations_kind_shape_check`: a `direct`
/// head carries the canonical unordered DID pair; a `group` head carries none.
#[derive(Clone, Debug)]
pub(crate) enum ConversationHeadKind {
    Direct {
        direct_did_low: String,
        direct_did_high: String,
    },
    Group,
    Channel,
}

impl ConversationHeadKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::Group => "group",
            Self::Channel => "channel",
        }
    }

    fn direct_pair(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::Direct {
                direct_did_low,
                direct_did_high,
            } => (Some(direct_did_low), Some(direct_did_high)),
            Self::Group | Self::Channel => (None, None),
        }
    }
}

/// One freshly created `chat.conversations` head row. The insert always writes
/// `lifecycle = 'active'` with NULL close provenance and the caller-chosen
/// `next_entry_seq` (which the executor sets to the plan's
/// `successor_next_entry_seq`, since the genesis entry consumes the allocated
/// seq). The deferred `conversations_current_state_fk` and the pointer-agreement
/// triggers remain the DB's authority.
#[derive(Clone, Debug)]
pub(crate) struct NewConversationHead {
    pub(crate) conversation_id: Uuid,
    pub(crate) kind: ConversationHeadKind,
    pub(crate) current_generation: i64,
    pub(crate) current_state_version: i64,
    pub(crate) next_entry_seq: i64,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) is_remote: bool,
    pub(crate) sequencer_ds: Option<String>,
    pub(crate) sequencer_term: i64,
}

pub(crate) async fn insert_conversation_head(
    transaction: &mut Transaction<'_, Postgres>,
    head: &NewConversationHead,
) -> Result<(), TransitionRepositoryError> {
    let (direct_did_low, direct_did_high) = head.kind.direct_pair();
    sqlx::query(
        r#"
        INSERT INTO chat.conversations(
            conversation_id, kind, lifecycle, current_generation,
            current_state_version, next_entry_seq, direct_did_low, direct_did_high,
            created_at, close_transition_id, close_generation, close_state_version,
            close_seq, closed_at, is_remote, sequencer_ds, sequencer_term
        ) VALUES (
            $1, $2, 'active', $3, $4, $5, $6, $7, $8, NULL, NULL, NULL, NULL, NULL,
            $9, $10, $11
        )
        "#,
    )
    .bind(head.conversation_id)
    .bind(head.kind.as_str())
    .bind(head.current_generation)
    .bind(head.current_state_version)
    .bind(head.next_entry_seq)
    .bind(direct_did_low)
    .bind(direct_did_high)
    .bind(head.created_at)
    .bind(head.is_remote)
    .bind(&head.sequencer_ds)
    .bind(head.sequencer_term)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The optional terminal close block a head compare-and-set may carry. Present
/// only for `closeConversation`, which flips the head to `superseded` and
/// records the exact close coordinate (`conversations_close_shape_check`).
#[derive(Clone, Debug)]
pub(crate) struct ConversationHeadClose {
    pub(crate) close_transition_id: Uuid,
    pub(crate) close_generation: i64,
    pub(crate) close_state_version: i64,
    pub(crate) close_seq: i64,
    pub(crate) closed_at: DateTime<Utc>,
}

/// Compare-and-set the conversation head across one legal coordinate edge.
///
/// Matches only a head whose `(current_generation, current_state_version,
/// next_entry_seq, lifecycle)` all equal the expected prior; a stale or drifted
/// head (a concurrent edge already advanced it, or it was already closed)
/// matches nothing and is a typed `CompareAndSetConflict`. This is the seq
/// seam's single counter authority for an existing conversation: it advances
/// `next_entry_seq` from `expected_next_entry_seq` (= the plan's `allocated_seq`)
/// to `successor_next_entry_seq`. The `close` block, when present, additionally
/// flips `lifecycle` to `superseded` and records the close coordinate.
#[derive(Clone, Debug)]
pub(crate) struct ConversationHeadCas {
    pub(crate) conversation_id: Uuid,
    pub(crate) expected_generation: i64,
    pub(crate) expected_state_version: i64,
    pub(crate) expected_next_entry_seq: i64,
    pub(crate) successor_generation: i64,
    pub(crate) successor_state_version: i64,
    pub(crate) successor_next_entry_seq: i64,
    pub(crate) close: Option<ConversationHeadClose>,
}

pub(crate) async fn cas_conversation_head(
    transaction: &mut Transaction<'_, Postgres>,
    cas: &ConversationHeadCas,
) -> Result<(), TransitionRepositoryError> {
    let (
        successor_lifecycle,
        close_transition_id,
        close_generation,
        close_state_version,
        close_seq,
        closed_at,
    ) = match &cas.close {
        Some(close) => (
            "superseded",
            Some(close.close_transition_id),
            Some(close.close_generation),
            Some(close.close_state_version),
            Some(close.close_seq),
            Some(close.closed_at),
        ),
        None => ("active", None, None, None, None, None),
    };

    let result = sqlx::query(
        r#"
        UPDATE chat.conversations
           SET current_generation = $5,
               current_state_version = $6,
               next_entry_seq = $7,
               lifecycle = $8,
               close_transition_id = $9,
               close_generation = $10,
               close_state_version = $11,
               close_seq = $12,
               closed_at = $13
         WHERE conversation_id = $1
           AND current_generation = $2
           AND current_state_version = $3
           AND next_entry_seq = $4
           AND lifecycle = 'active'
        "#,
    )
    .bind(cas.conversation_id)
    .bind(cas.expected_generation)
    .bind(cas.expected_state_version)
    .bind(cas.expected_next_entry_seq)
    .bind(cas.successor_generation)
    .bind(cas.successor_state_version)
    .bind(cas.successor_next_entry_seq)
    .bind(successor_lifecycle)
    .bind(close_transition_id)
    .bind(close_generation)
    .bind(close_state_version)
    .bind(close_seq)
    .bind(closed_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Atomic head + sequencer ownership CAS for P2-5a admin-signed `generation + 1`
/// sequencer migration. Updates `(current_generation, current_state_version,
/// next_entry_seq, is_remote, sequencer_ds, sequencer_term)` in a single
/// `UPDATE` fenced by either exact `sequencer_term = expected_sequencer_term`
/// (local takeover) or strictly increasing `sequencer_term < successor_sequencer_term`
/// (remote mirror catch-up).
#[derive(Clone, Debug)]
pub(crate) struct SequencerMigrationHeadCas {
    pub(crate) conversation_id: Uuid,
    pub(crate) expected_generation: i64,
    pub(crate) expected_state_version: i64,
    pub(crate) expected_next_entry_seq: i64,
    pub(crate) expected_sequencer_term: i64,
    pub(crate) exact_term_cas: bool,
    pub(crate) successor_generation: i64,
    pub(crate) successor_state_version: i64,
    pub(crate) successor_next_entry_seq: i64,
    pub(crate) successor_is_remote: bool,
    pub(crate) successor_sequencer_ds: Option<String>,
    pub(crate) successor_sequencer_term: i64,
}

pub(crate) async fn cas_conversation_head_with_sequencer_migration(
    transaction: &mut Transaction<'_, Postgres>,
    cas: &SequencerMigrationHeadCas,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.conversations
           SET current_generation = $7,
               current_state_version = $8,
               next_entry_seq = $9,
               is_remote = $10,
               sequencer_ds = $11,
               sequencer_term = $12
         WHERE conversation_id = $1
           AND current_generation = $2
           AND current_state_version = $3
           AND next_entry_seq = $4
           AND lifecycle = 'active'
           AND (
               ($5 AND sequencer_term = $6)
               OR (NOT $5 AND sequencer_term < $12)
           )
        "#,
    )
    .bind(cas.conversation_id)
    .bind(cas.expected_generation)
    .bind(cas.expected_state_version)
    .bind(cas.expected_next_entry_seq)
    .bind(cas.exact_term_cas)
    .bind(cas.expected_sequencer_term)
    .bind(cas.successor_generation)
    .bind(cas.successor_state_version)
    .bind(cas.successor_next_entry_seq)
    .bind(cas.successor_is_remote)
    .bind(&cas.successor_sequencer_ds)
    .bind(cas.successor_sequencer_term)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Derive pinned 1:1 pair routing for a migrated successor generation (`g + 1`)
/// so `pair_coordinator_did` pins to `target_sequencer_did` while preserving
/// both participant home DS DIDs (and keeping `pair_coordinator_did IN
/// (direct_low_home_ds, direct_high_home_ds)` valid).
pub(crate) async fn derive_migrated_direct_pair_routing(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    prior_generation: i64,
    target_sequencer_did: &str,
    actor_did: &str,
) -> Result<
    Option<catbird_server::federation::canonical_relay::PinnedPairRouting>,
    TransitionRepositoryError,
> {
    let pair: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT direct_did_low, direct_did_high \
           FROM chat.conversations \
          WHERE conversation_id = $1 AND kind = 'direct'",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((Some(direct_did_low), Some(direct_did_high))) = pair else {
        return Ok(None);
    };

    let target = target_sequencer_did
        .split('#')
        .next()
        .unwrap_or(target_sequencer_did)
        .trim_end_matches('/')
        .to_owned();

    let prior_pinned: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT direct_low_home_ds, direct_high_home_ds \
           FROM chat.generations \
          WHERE conversation_id = $1 AND generation <= $2 \
          ORDER BY generation DESC \
          LIMIT 1",
    )
    .bind(conversation_id)
    .bind(prior_generation)
    .fetch_optional(&mut **transaction)
    .await?;

    let lookup_participant_home = |raw: Option<String>| -> Option<String> {
        raw.map(|value| {
            value
                .split('#')
                .next()
                .unwrap_or(&value)
                .trim_end_matches('/')
                .to_owned()
        })
        .filter(|value| !value.is_empty())
    };

    let participant_low: Option<String> = sqlx::query_scalar(
        "SELECT ds_did FROM chat.participants \
          WHERE conversation_id = $1 AND user_did = $2 \
          ORDER BY current_membership DESC, created_at DESC LIMIT 1",
    )
    .bind(conversation_id)
    .bind(&direct_did_low)
    .fetch_optional(&mut **transaction)
    .await?
    .flatten();

    let participant_high: Option<String> = sqlx::query_scalar(
        "SELECT ds_did FROM chat.participants \
          WHERE conversation_id = $1 AND user_did = $2 \
          ORDER BY current_membership DESC, created_at DESC LIMIT 1",
    )
    .bind(conversation_id)
    .bind(&direct_did_high)
    .fetch_optional(&mut **transaction)
    .await?
    .flatten();

    let prior_space_authority: Option<String> = sqlx::query_scalar(
        "SELECT authority_did FROM chat.conversation_spaces \
          WHERE conversation_id = $1 AND generation = $2 \
          LIMIT 1",
    )
    .bind(conversation_id)
    .bind(prior_generation)
    .fetch_optional(&mut **transaction)
    .await?;

    let prior_authority = lookup_participant_home(prior_space_authority);
    let mut low_home = prior_pinned
        .as_ref()
        .and_then(|(low, _)| lookup_participant_home(low.clone()))
        .or_else(|| lookup_participant_home(participant_low))
        .unwrap_or_else(|| {
            if actor_did == direct_did_low {
                target.clone()
            } else {
                prior_authority.clone().unwrap_or_else(|| target.clone())
            }
        });
    let mut high_home = prior_pinned
        .as_ref()
        .and_then(|(_, high)| lookup_participant_home(high.clone()))
        .or_else(|| lookup_participant_home(participant_high))
        .unwrap_or_else(|| {
            if actor_did == direct_did_high {
                target.clone()
            } else {
                prior_authority.clone().unwrap_or_else(|| target.clone())
            }
        });

    if target != low_home && target != high_home {
        if actor_did == direct_did_low {
            low_home = target.clone();
        } else {
            high_home = target.clone();
        }
    }

    Ok(Some(
        catbird_server::federation::canonical_relay::PinnedPairRouting {
            coordinator_did: target,
            direct_low_home_ds: low_home,
            direct_high_home_ds: high_home,
        },
    ))
}

/// One freshly activated `chat.generations` row (creation or reset successor).
/// The insert always writes `lifecycle = 'active'` with NULL supersede
/// provenance; `activated_seq` equals the producing transition's entry seq and
/// `activated_at` equals its accepted instant (both checked by the deferred
/// state-output trigger). `current_state_version` starts at the successor's
/// state version (0 for a fresh generation).
#[derive(Clone, Debug)]
pub(crate) struct NewGeneration {
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) group_id: Vec<u8>,
    pub(crate) genesis_group_info_bytes: Vec<u8>,
    pub(crate) genesis_group_info_sha256: Vec<u8>,
    pub(crate) current_state_version: i64,
    pub(crate) activated_seq: i64,
    pub(crate) activated_at: DateTime<Utc>,
    pub(crate) pair_routing: Option<catbird_server::federation::canonical_relay::PinnedPairRouting>,
}

/// `local_authority_did` is this DS's base DID, the Space authority of a local
/// conversation; a remote mirror's Space belongs to its sequencer.
pub(crate) async fn insert_generation(
    transaction: &mut Transaction<'_, Postgres>,
    generation: &NewGeneration,
    local_authority_did: Option<&str>,
) -> Result<(), TransitionRepositoryError> {
    // When inserting a successor generation (e.g. `activateReset`), carry
    // forward the prior generation's immutably pinned 1:1 pair routing unless
    // the caller supplied explicit routing.
    let pair_routing = if let Some(explicit) = &generation.pair_routing {
        Some(explicit.clone())
    } else if generation.generation > 0 {
        let inherited: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT pair_coordinator_did, direct_low_home_ds, direct_high_home_ds \
               FROM chat.generations \
              WHERE conversation_id = $1 AND generation < $2 \
              ORDER BY generation DESC \
              LIMIT 1",
        )
        .bind(generation.conversation_id)
        .bind(generation.generation)
        .fetch_optional(&mut **transaction)
        .await?;
        match inherited {
            Some((Some(coordinator_did), Some(direct_low_home_ds), Some(direct_high_home_ds))) => {
                Some(
                    catbird_server::federation::canonical_relay::PinnedPairRouting {
                        coordinator_did,
                        direct_low_home_ds,
                        direct_high_home_ds,
                    },
                )
            }
            _ => None,
        }
    } else {
        None
    };

    sqlx::query(
        r#"
        INSERT INTO chat.generations(
            conversation_id, generation, group_id, lifecycle,
            genesis_group_info_bytes, genesis_group_info_sha256,
            current_state_version, activated_seq, activated_at,
            superseded_seq, superseded_at,
            pair_coordinator_did, direct_low_home_ds, direct_high_home_ds
        ) VALUES (
            $1, $2, $3, 'active', $4, $5, $6, $7, $8, NULL, NULL,
            $9, $10, $11
        )
        "#,
    )
    .bind(generation.conversation_id)
    .bind(generation.generation)
    .bind(&generation.group_id)
    .bind(&generation.genesis_group_info_bytes)
    .bind(&generation.genesis_group_info_sha256)
    .bind(generation.current_state_version)
    .bind(generation.activated_seq)
    .bind(generation.activated_at)
    .bind(pair_routing.as_ref().map(|p| p.coordinator_did.as_str()))
    .bind(pair_routing.as_ref().map(|p| p.direct_low_home_ds.as_str()))
    .bind(
        pair_routing
            .as_ref()
            .map(|p| p.direct_high_home_ds.as_str()),
    )
    .execute(&mut **transaction)
    .await?;
    register_conversation_space_if_migrated(
        transaction,
        generation.conversation_id,
        generation.generation,
        generation.activated_at,
        local_authority_did,
    )
    .await?;
    Ok(())
}

/// Register the Option A conversation Space (`at:space/{authorityDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`)
/// in `chat.conversation_spaces` when the clean-slate migration is present.
/// A local conversation's authority is `local_authority_did` (this DS); a
/// remote mirror's is its sequencer.
pub(crate) async fn register_conversation_space_if_migrated(
    conn: &mut sqlx::PgConnection,
    conversation_id: Uuid,
    generation: i64,
    created_at: DateTime<Utc>,
    local_authority_did: Option<&str>,
) -> Result<(), sqlx::Error> {
    let table_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('chat.conversation_spaces') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if !table_exists {
        return Ok(());
    }
    let row: Option<(bool, Option<String>)> = sqlx::query_as(
        "SELECT is_remote, sequencer_ds FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((is_remote, sequencer_ds)) = row else {
        return Ok(());
    };
    let canonicalize_did = |raw: &str| -> String {
        raw.split('#')
            .next()
            .unwrap_or(raw)
            .trim_end_matches('/')
            .to_owned()
    };
    let authority_did = if is_remote {
        let Some(ds) = sequencer_ds else {
            return Ok(());
        };
        canonicalize_did(&ds)
    } else {
        local_authority_did
            .map(canonicalize_did)
            .filter(|did| !did.is_empty())
            .unwrap_or_else(|| "did:web:localhost".to_owned())
    };
    let space_uri = catbird_server::space_primitives::conversation_space_ref(
        &authority_did,
        &format!("{conversation_id}-{generation}"),
    )
    .map_err(|e| sqlx::Error::Protocol(format!("invalid conversation Space URI: {e}")))?
    .to_string();
    sqlx::query(
        "INSERT INTO chat.conversation_spaces \
            (conversation_id, generation, space_uri, authority_did, created_at) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (conversation_id, generation) DO NOTHING",
    )
    .bind(conversation_id)
    .bind(generation)
    .bind(&space_uri)
    .bind(&authority_did)
    .bind(created_at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Advance an active generation's `current_state_version` pointer within the
/// same generation (policy / acceptConversation / metadata / leavePolicy — every
/// same-generation `stateVersion+1` edge). Matches only a still-active
/// generation whose `current_state_version` equals the expected prior; a drifted
/// pointer matches nothing and is a typed conflict. The deferred
/// generation-pointer-agreement trigger requires the new pointer to equal the
/// max produced state version and to point at an active state row.
#[derive(Clone, Debug)]
pub(crate) struct GenerationStateVersionCas {
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) expected_state_version: i64,
    pub(crate) successor_state_version: i64,
}

pub(crate) async fn cas_generation_state_version(
    transaction: &mut Transaction<'_, Postgres>,
    cas: &GenerationStateVersionCas,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.generations
           SET current_state_version = $4
         WHERE conversation_id = $1
           AND generation = $2
           AND current_state_version = $3
           AND lifecycle = 'active'
        "#,
    )
    .bind(cas.conversation_id)
    .bind(cas.generation)
    .bind(cas.expected_state_version)
    .bind(cas.successor_state_version)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}

/// Supersede an active generation, recording the superseding seq/instant and its
/// final `current_state_version` pointer. Used by `closeConversation` (the
/// generation goes terminal with the conversation) and by reset retirement (the
/// old generation is superseded as its successor activates). Matches only a
/// still-active generation whose `current_state_version` equals the expected
/// prior; a drifted or already-superseded generation is a typed conflict.
#[derive(Clone, Debug)]
pub(crate) struct GenerationSupersede {
    pub(crate) conversation_id: Uuid,
    pub(crate) generation: i64,
    pub(crate) expected_state_version: i64,
    pub(crate) successor_state_version: i64,
    pub(crate) superseded_seq: i64,
    pub(crate) superseded_at: DateTime<Utc>,
}

pub(crate) async fn supersede_generation(
    transaction: &mut Transaction<'_, Postgres>,
    supersede: &GenerationSupersede,
) -> Result<(), TransitionRepositoryError> {
    let result = sqlx::query(
        r#"
        UPDATE chat.generations
           SET lifecycle = 'superseded',
               current_state_version = $4,
               superseded_seq = $5,
               superseded_at = $6
         WHERE conversation_id = $1
           AND generation = $2
           AND current_state_version = $3
           AND lifecycle = 'active'
        "#,
    )
    .bind(supersede.conversation_id)
    .bind(supersede.generation)
    .bind(supersede.expected_state_version)
    .bind(supersede.successor_state_version)
    .bind(supersede.superseded_seq)
    .bind(supersede.superseded_at)
    .execute(&mut **transaction)
    .await?;

    if result.rows_affected() != 1 {
        return Err(TransitionRepositoryError::CompareAndSetConflict);
    }
    Ok(())
}
