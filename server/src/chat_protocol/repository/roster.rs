//! Repository boundary for snapshot-committed paginated roster reads
//! (`blue.catbird.chat.getConversationRoster`, Spec §6.2 / §6.4) and canonical
//! 32-byte `rosterHash` computation matching Welcome extension `0xFF01`.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use petrel_catbird::generated::blue::catbird::chat::defs::{
    DeviceLeafView, DeviceStatus, InvitationProvenance, LeafOrigin, MemberRole, ParticipantStatus,
    ParticipantView, PartridgeHead,
};
use petrel_core::{Bytes as PetrelBytes, Did};
use serde::{Deserialize, Serialize};
use serde_ipld_dagcbor::to_vec as dagcbor_to_vec;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};
use thiserror::Error;
use uuid::Uuid;

use super::super::{
    dpop::VerifiedReadAdmission,
    read_authority::{
        into_single_read_admission, lock_read_device_authority_once, OrdinaryReadEndpoint,
        ReadAuthorityError,
    },
};

/// Domain separator for the canonical 32-byte `rosterHash` attested in `0xFF01`
/// and returned by `blue.catbird.chat.getConversationRoster`.
pub const ROSTER_HASH_DOMAIN: &[u8] = b"CATBIRD-CHAT-ROSTER-HASH-V1\0";

/// Maximum participants returned in a single `getConversationRoster` page.
pub const MAX_ROSTER_PAGE_LIMIT: i64 = 100;

/// Participant projection input to canonical `rosterHash` computation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterHashParticipant<'a> {
    pub user_did: &'a str,
    pub role: &'a str,
    pub status: &'a str,
    pub invitation_provenance: Option<RosterHashInvitationProvenance<'a>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterHashInvitationProvenance<'a> {
    pub invitation_transition_id: &'a str,
    pub invited_by_did: &'a str,
    pub invited_by_device_id: &'a str,
}

#[derive(Serialize)]
struct CanonicalRosterEntry<'a> {
    #[serde(
        rename = "invitationProvenance",
        skip_serializing_if = "Option::is_none"
    )]
    invitation_provenance: Option<CanonicalRosterProvenance<'a>>,
    role: &'a str,
    status: &'a str,
    #[serde(rename = "userDid")]
    user_did: &'a str,
}

#[derive(Serialize)]
struct CanonicalRosterProvenance<'a> {
    #[serde(rename = "invitationTransitionId")]
    invitation_transition_id: &'a str,
    #[serde(rename = "invitedByDeviceId")]
    invited_by_device_id: &'a str,
    #[serde(rename = "invitedByDid")]
    invited_by_did: &'a str,
}

/// Compute the canonical 32-byte `rosterHash`:
/// `SHA256(b"CATBIRD-CHAT-ROSTER-HASH-V1\0" || canonical-DAG-CBOR(sorted_participants))`
///
/// Participants are sorted strictly ascending by `userDid` UTF-8 bytes.
/// Each participant map carries `{ "userDid", "role", "status" }` plus optional
/// `"invitationProvenance": { "invitationTransitionId", "invitedByDid", "invitedByDeviceId" }`
/// iff `status == "pending"` and provenance is present.
pub fn compute_roster_hash(participants: &[RosterHashParticipant<'_>]) -> Result<[u8; 32], String> {
    let mut sorted: Vec<&RosterHashParticipant<'_>> = participants.iter().collect();
    sorted.sort_by(|a, b| a.user_did.as_bytes().cmp(b.user_did.as_bytes()));
    let entries: Vec<CanonicalRosterEntry<'_>> = sorted
        .into_iter()
        .map(|p| CanonicalRosterEntry {
            invitation_provenance: if p.status == "pending" {
                p.invitation_provenance
                    .as_ref()
                    .map(|prov| CanonicalRosterProvenance {
                        invitation_transition_id: prov.invitation_transition_id,
                        invited_by_device_id: prov.invited_by_device_id,
                        invited_by_did: prov.invited_by_did,
                    })
            } else {
                None
            },
            role: p.role,
            status: p.status,
            user_did: p.user_did,
        })
        .collect();
    let cbor = dagcbor_to_vec(&entries).map_err(|e| format!("rosterHash DAG-CBOR encode: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(ROSTER_HASH_DOMAIN);
    hasher.update(&cbor);
    Ok(hasher.finalize().into())
}

#[derive(Debug, Error)]
pub(crate) enum RosterReadError {
    #[error("conversation not found")]
    ConversationNotFound,
    #[error("roster snapshot changed concurrently")]
    SnapshotChanged,
    #[error("invalid roster query parameter or cursor")]
    InvalidRequest,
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

#[derive(Debug, Serialize, Deserialize)]
struct RosterCursorPayload {
    /// Pinned `rosterVersion`.
    v: i64,
    /// Last `userDid` returned on the previous page.
    d: String,
}

fn encode_cursor(roster_version: i64, last_user_did: &str) -> Result<String, RosterReadError> {
    let json = serde_json::to_vec(&RosterCursorPayload {
        v: roster_version,
        d: last_user_did.to_owned(),
    })
    .map_err(|_| RosterReadError::Invariant)?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

fn decode_cursor(raw: &str) -> Result<RosterCursorPayload, RosterReadError> {
    if raw.is_empty() || raw.len() > 1024 {
        return Err(RosterReadError::InvalidRequest);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| RosterReadError::InvalidRequest)?;
    let payload: RosterCursorPayload =
        serde_json::from_slice(&decoded).map_err(|_| RosterReadError::InvalidRequest)?;
    if payload.v < 0 || payload.d.is_empty() || payload.d.len() > 261 {
        return Err(RosterReadError::InvalidRequest);
    }
    Ok(payload)
}

#[derive(Debug, FromRow)]
struct RosterParticipantRow {
    user_did: String,
    status: String,
    role: String,
    leaf_count: i64,
    invitation_transition_id: Option<Uuid>,
    created_by_did: String,
    created_by_device_id: Uuid,
}

#[derive(Debug, FromRow)]
struct RosterLeafRow {
    user_did: String,
    device_id: Uuid,
    origin: String,
    leaf_key_id: String,
    device_status: String,
    is_dormant: bool,
    join_key_package_ref: Option<Vec<u8>>,
}

/// Read one snapshot-committed roster page for `blue.catbird.chat.getConversationRoster`.
///
/// Runs inside `REPEATABLE READ` so `rosterVersion`, `rosterHash`, `memberCount`,
/// `leafCount`, `participants`, and `leaves` all observe one consistent point-in-time
/// snapshot without taking a `FOR UPDATE` write lock on `chat.conversations` or
/// loading `CBPGSNAP`.
pub(crate) async fn read_conversation_roster_for_admission(
    pool: &sqlx::PgPool,
    admission: VerifiedReadAdmission,
    conversation_id: Uuid,
    pinned_roster_version: Option<i64>,
    cursor: Option<&str>,
    limit: i64,
) -> Result<Vec<u8>, RosterReadError> {
    if !(1..=MAX_ROSTER_PAGE_LIMIT).contains(&limit) {
        return Err(RosterReadError::InvalidRequest);
    }
    let decoded_cursor = cursor.map(decode_cursor).transpose()?;
    if let (Some(pinned), Some(cur)) = (pinned_roster_version, decoded_cursor.as_ref()) {
        if pinned != cur.v {
            return Err(RosterReadError::InvalidRequest);
        }
    }
    let expected_version = pinned_roster_version.or_else(|| decoded_cursor.as_ref().map(|c| c.v));
    let after_did = decoded_cursor.map(|c| c.d);

    let attempt =
        into_single_read_admission(admission, OrdinaryReadEndpoint::GetConversationRoster)
            .map_err(|_| RosterReadError::Invariant)?
            .into_attempt();

    let mut tx = pool.begin().await.map_err(|_| RosterReadError::Storage)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .map_err(|_| RosterReadError::Storage)?;

    let result = read_roster_in_tx(
        &mut tx,
        attempt,
        conversation_id,
        expected_version,
        after_did.as_deref(),
        limit as usize,
    )
    .await;
    let _ = tx.rollback().await;
    result
}

async fn read_roster_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    attempt: super::super::dpop::ReadAdmissionAttempt,
    conversation_id: Uuid,
    expected_version: Option<i64>,
    after_did: Option<&str>,
    limit: usize,
) -> Result<Vec<u8>, RosterReadError> {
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
    .map_err(|_| RosterReadError::Storage)?;
    if !exists {
        return Err(RosterReadError::ConversationNotFound);
    }

    authorize_roster_reader(tx, conversation_id, &requester_did, requester_device_id).await?;

    let current_roster_version: i64 = sqlx::query_scalar(
        r#"
        SELECT COALESCE(
            (SELECT roster_version
               FROM chat.conversation_roster_versions
              WHERE conversation_id = $1),
            0::bigint
        )
        "#,
    )
    .bind(conversation_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| RosterReadError::Storage)?;

    if let Some(expected) = expected_version {
        if expected != current_roster_version {
            return Err(RosterReadError::SnapshotChanged);
        }
    }

    let all_participants: Vec<RosterParticipantRow> = sqlx::query_as(
        r#"
        SELECT p.user_did,
               p.status,
               p.role,
               (SELECT count(*)
                  FROM chat.member_devices l
                 WHERE l.participant_period_id = p.participant_period_id
                   AND l.active) AS leaf_count,
               p.invitation_transition_id,
               p.created_by_did,
               p.created_by_device_id
          FROM chat.participants p
         WHERE p.conversation_id = $1
           AND p.current_membership
         ORDER BY convert_to(p.user_did, 'UTF8')
        "#,
    )
    .bind(conversation_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| RosterReadError::Storage)?;

    let member_count = all_participants.len() as i64;
    let total_leaf_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.member_devices WHERE conversation_id = $1 AND active",
    )
    .bind(conversation_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| RosterReadError::Storage)?;

    let transition_id_strings: Vec<Option<String>> = all_participants
        .iter()
        .map(|row| row.invitation_transition_id.map(|id| id.to_string()))
        .collect();
    let device_id_strings: Vec<String> = all_participants
        .iter()
        .map(|row| row.created_by_device_id.to_string())
        .collect();
    let hash_inputs: Vec<RosterHashParticipant<'_>> = all_participants
        .iter()
        .enumerate()
        .map(|(idx, row)| RosterHashParticipant {
            user_did: &row.user_did,
            role: &row.role,
            status: &row.status,
            invitation_provenance: transition_id_strings[idx].as_deref().map(|tid| {
                RosterHashInvitationProvenance {
                    invitation_transition_id: tid,
                    invited_by_did: &row.created_by_did,
                    invited_by_device_id: &device_id_strings[idx],
                }
            }),
        })
        .collect();
    let roster_hash = compute_roster_hash(&hash_inputs).map_err(|_| RosterReadError::Invariant)?;

    let start_idx = match after_did {
        Some(cursor_did) => all_participants
            .iter()
            .position(|row| row.user_did.as_bytes() > cursor_did.as_bytes())
            .unwrap_or(all_participants.len()),
        None => 0,
    };
    let end_idx = (start_idx + limit).min(all_participants.len());
    let has_more = end_idx < all_participants.len();
    let page_rows = &all_participants[start_idx..end_idx];

    let next_cursor = if has_more {
        page_rows
            .last()
            .map(|row| encode_cursor(current_roster_version, &row.user_did))
            .transpose()?
    } else {
        None
    };

    let page_dids: Vec<String> = page_rows.iter().map(|row| row.user_did.clone()).collect();
    let partridge_heads = load_partridge_heads(tx, &page_dids)
        .await
        .map_err(|_| RosterReadError::Storage)?;

    let mut participants = Vec::with_capacity(page_rows.len());
    for (offset, row) in page_rows.iter().enumerate() {
        let idx = start_idx + offset;
        let user_did = Did::parse(row.user_did.clone()).map_err(|_| RosterReadError::Invariant)?;
        let role = match row.role.as_str() {
            "admin" => MemberRole::Admin,
            "moderator" => MemberRole::Moderator,
            "member" => MemberRole::Member,
            other => MemberRole::Unknown(other.to_owned()),
        };
        let status = match row.status.as_str() {
            "active" => ParticipantStatus::Active,
            "pending" => ParticipantStatus::Pending,
            other => ParticipantStatus::Unknown(other.to_owned()),
        };
        let invitation_provenance = match transition_id_strings[idx].as_ref() {
            Some(tid) => Some(Box::new(InvitationProvenance {
                invitation_transition_id: tid.clone(),
                invited_by_did: Did::parse(row.created_by_did.clone())
                    .map_err(|_| RosterReadError::Invariant)?,
                invited_by_device_id: device_id_strings[idx].clone(),
                extra_data: None,
            })),
            None => None,
        };
        participants.push(ParticipantView {
            user_did,
            role,
            status,
            invitation_provenance,
            leaf_count: row.leaf_count,
            partridge_head: partridge_heads.get(&row.user_did).cloned().map(Box::new),
            extra_data: None,
        });
    }

    let leaf_rows: Vec<RosterLeafRow> = if page_dids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            r#"
            SELECT leaf.user_did,
                   leaf.device_id,
                   leaf.origin,
                   leaf.leaf_key_id,
                   device.status AS device_status,
                   (device.dormant_at IS NOT NULL
                    OR device.last_active_at <= clock_timestamp() - make_interval(days => $3)) AS is_dormant,
                   leaf.join_key_package_ref
              FROM chat.member_devices AS leaf
              JOIN chat.devices AS device
                ON device.user_did = leaf.user_did
               AND device.device_id = leaf.device_id
             WHERE leaf.conversation_id = $1
               AND leaf.active
               AND leaf.user_did = ANY($2)
             ORDER BY convert_to(leaf.user_did, 'UTF8'), uuid_send(leaf.device_id)
            "#,
        )
        .bind(conversation_id)
        .bind(&page_dids)
        // `last_active_at` is rounded down to the day, so allow one more day, as
        // `mark_inactive_devices` does.
        .bind((crate::config::DEVICE_DORMANCY_DAYS + 1) as i32)
        .fetch_all(&mut **tx)
        .await
        .map_err(|_| RosterReadError::Storage)?
    };

    let mut leaves = Vec::with_capacity(leaf_rows.len());
    for row in leaf_rows {
        let user_did = Did::parse(row.user_did).map_err(|_| RosterReadError::Invariant)?;
        let leaf_origin = match row.origin.as_str() {
            "genesis" => LeafOrigin::Genesis,
            "keyPackage" => LeafOrigin::KeyPackage,
            other => LeafOrigin::Unknown(other.to_owned()),
        };
        // Expose 60-day dormant active devices with `deviceStatus: "dormant"`
        // for batch maintenance removal (Spec §6.4 / OQ-6).
        let device_status = match (row.device_status.as_str(), row.is_dormant) {
            ("active", true) => DeviceStatus::Unknown("dormant".to_owned()),
            ("active", false) => DeviceStatus::Active,
            ("pending_approval", _) => DeviceStatus::PendingApproval,
            ("revoked", _) => DeviceStatus::Revoked,
            (other, _) => DeviceStatus::Unknown(other.to_owned()),
        };
        leaves.push(DeviceLeafView {
            user_did,
            device_id: row.device_id.to_string(),
            leaf_origin,
            join_key_package_ref: row.join_key_package_ref.map(PetrelBytes),
            key_id: row.leaf_key_id,
            device_status,
            extra_data: None,
        });
    }

    let output = catbird_server::blue_catbird::chat::get_conversation_roster::Output {
        conversation_id: conversation_id.to_string(),
        roster_version: current_roster_version,
        roster_hash: PetrelBytes(roster_hash.to_vec()),
        member_count,
        leaf_count: total_leaf_count,
        participants,
        leaves,
        cursor: next_cursor,
    };
    catbird_server::atproto_conv::wire_json_bytes(&output).map_err(|_| RosterReadError::Invariant)
}

async fn authorize_roster_reader(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    requester_did: &str,
    requester_device_id: Uuid,
) -> Result<(), RosterReadError> {
    let current_participant: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1
              FROM chat.participants
             WHERE conversation_id = $1
               AND user_did = $2
               AND current_membership
        )
        "#,
    )
    .bind(conversation_id)
    .bind(requester_did)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| RosterReadError::Storage)?;

    if current_participant {
        let active_leaf: bool = sqlx::query_scalar(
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
        .map_err(|_| RosterReadError::Storage)?;
        if active_leaf {
            return Ok(());
        }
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
        .map_err(|_| RosterReadError::Storage)?;
        if blocked_by_removal {
            return Err(RosterReadError::AccessOutsideMembershipInterval);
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
    .map_err(|_| RosterReadError::Storage)?;
    if had_relationship {
        Err(RosterReadError::AccessOutsideMembershipInterval)
    } else {
        Err(RosterReadError::NotEntitled)
    }
}

async fn load_partridge_heads(
    tx: &mut Transaction<'_, Postgres>,
    dids: &[String],
) -> Result<BTreeMap<String, PartridgeHead>, sqlx::Error> {
    if dids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let installed: bool =
        sqlx::query_scalar("SELECT to_regclass('partridge.epoch_heads') IS NOT NULL")
            .fetch_one(&mut **tx)
            .await?;
    if !installed {
        return Ok(BTreeMap::new());
    }
    let rows: Vec<(String, i64, Vec<u8>, String)> = sqlx::query_as(
        "SELECT DISTINCT ON (did) did, epoch_number, epoch_head, attestation_key_id \
           FROM partridge.epoch_heads WHERE did = ANY($1) \
          ORDER BY did, epoch_number DESC",
    )
    .bind(dids)
    .fetch_all(&mut **tx)
    .await?;
    let mut map = BTreeMap::new();
    for (did, epoch_number, head, key_id) in rows {
        map.insert(
            did,
            PartridgeHead {
                attestation_key_id: key_id,
                epoch_head: PetrelBytes(head),
                epoch_number,
                extra_data: None,
            },
        );
    }
    Ok(map)
}

fn map_authority_error(error: ReadAuthorityError) -> RosterReadError {
    match error {
        ReadAuthorityError::ConversationNotFound => RosterReadError::ConversationNotFound,
        ReadAuthorityError::NotEntitled => RosterReadError::NotEntitled,
        ReadAuthorityError::AccessOutsideMembershipInterval => {
            RosterReadError::AccessOutsideMembershipInterval
        }
        ReadAuthorityError::DeviceRevoked => RosterReadError::DeviceRevoked,
        ReadAuthorityError::Storage | ReadAuthorityError::SerializationConflict => {
            RosterReadError::Storage
        }
        ReadAuthorityError::Invariant => RosterReadError::Invariant,
    }
}
