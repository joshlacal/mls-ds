//! A home DS's sequencer-authenticated membership index for remote groups
//! (`chat.remote_group_memberships`, migration `20261104000001`).
//!
//! The clean mirror graph replays only the historical prefix grammar. Once a
//! group's history holds a generic Commit, a metadata change or a removal, an
//! account homed here that joins later can never enter that graph. The index
//! records only what the group's stored sequencer proves about accounts homed
//! here: each row comes from a `deliverGroupEntry` the mirror's sequencer
//! authenticated, whose control entry verifies under its actor's key at the
//! exact signed authentication generation, applied in sequence order.
//!
//! An index member whose clean graph lacks it is served by relaying its
//! conversation-state and pending-Welcome reads to the sequencer; its
//! replicated entries are readable through their per-entry device grants. A
//! removed member reads nothing.

use chrono::{DateTime, Utc};

use super::*;
use crate::chat_protocol::state_machine::derive_batch_delivery_welcome_id;
use crate::chat_protocol::transcript::{
    decode_and_verify_control_entry, decode_control_entry_mutation_unverified,
};

const ADD_PARTICIPANT: &str = "blue.catbird.chat.defs#addParticipant";
const REMOVE_PARTICIPANT: &str = "blue.catbird.chat.defs#removeParticipant";
const CREATION_BODY: &str = "blue.catbird.chat.defs#creationBody";
const ACCEPTANCE_BODY: &str = "blue.catbird.chat.defs#participantAcceptanceBody";
const INVITE_LINK_REDEMPTION_BODY: &str = "blue.catbird.chat.defs#inviteLinkRedemptionBody";
const JOIN_REQUEST_APPROVE_BODY: &str = "blue.catbird.chat.defs#joinRequestApproveBody";
const ZERO_LEAF_LEAVE_BODY: &str = "blue.catbird.chat.defs#zeroLeafLeaveBody";
const BATCH_FULFILLMENT_BODY: &str = "blue.catbird.chat.defs#batchMembershipFulfillmentBody";
const ACCOUNT_DELETED_ENTRY: &str = "blue.catbird.chat.defs#accountDeletedEntry";
const CONVERSATION_INVENTORY_STATE: &str = "blue.catbird.chat.defs#conversationInventoryState";
/// `getConversations` / `getPendingWelcomes` lexicon `items.maxLength`.
const MAX_INVENTORY_ITEMS: usize = 100;

/// What one verified entry proves about the membership of accounts homed here.
#[derive(Debug, Default)]
pub(super) struct MembershipEvidence {
    seq: i64,
    entry_id: Uuid,
    invited: Vec<String>,
    direct_active: Vec<String>,
    active: Vec<String>,
    removed: Vec<String>,
    /// `(recipient DID, recipient device, Welcome ID)` of a recovery fulfilment.
    welcomes: Vec<(String, Uuid, Uuid)>,
}

impl MembershipEvidence {
    fn is_empty(&self) -> bool {
        self.invited.is_empty()
            && self.direct_active.is_empty()
            && self.active.is_empty()
            && self.removed.is_empty()
            && self.welcomes.is_empty()
    }

    /// `(recipient DID, recipient device)` of each recorded Welcome.
    pub(super) fn welcome_devices(&self) -> impl Iterator<Item = (String, Uuid)> + '_ {
        self.welcomes
            .iter()
            .map(|(did, device, _)| (did.clone(), *device))
    }
}

/// The membership effects an entry's signed body claims, before any check.
fn claimed_evidence(entry: &Value, body: &Value, seq: i64, entry_id: Uuid) -> MembershipEvidence {
    let text = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let mut claimed = MembershipEvidence {
        seq,
        entry_id,
        ..MembershipEvidence::default()
    };
    match body.get("$type").and_then(Value::as_str) {
        Some(CREATION_BODY) => {
            for participant in body
                .pointer("/manifest/participants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if participant.get("status").and_then(Value::as_str) == Some("pending") {
                    claimed.invited.extend(text(participant, "userDid"));
                }
            }
        }
        Some(ACCEPTANCE_BODY) => claimed.active.extend(text(body, "actorDid")),
        // A leafless member's own leave names no participant change.
        Some(ZERO_LEAF_LEAVE_BODY) => claimed.removed.extend(text(body, "actorDid")),
        Some(INVITE_LINK_REDEMPTION_BODY) => claimed.direct_active.extend(text(body, "actorDid")),
        Some(JOIN_REQUEST_APPROVE_BODY) => {
            claimed.direct_active.extend(
                entry
                    .pointer("/redemptionRequest/body/actorDid")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            );
        }
        _ => {}
    }
    for change in body
        .get("participantChanges")
        .or_else(|| body.pointer("/manifest/participantChanges"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match change.get("$type").and_then(Value::as_str) {
            Some(ADD_PARTICIPANT) => claimed.invited.extend(text(change, "userDid")),
            Some(REMOVE_PARTICIPANT) => claimed.removed.extend(text(change, "userDid")),
            _ => {}
        }
    }
    if let Some(bundle) = body.pointer("/manifest/welcomeBundle") {
        let uuid = |value: &Value, key: &str| Uuid::parse_str(value.get(key)?.as_str()?).ok();
        let bundle_welcome = uuid(bundle, "welcomeId");
        let is_batch = body.get("$type").and_then(Value::as_str) == Some(BATCH_FULFILLMENT_BODY);
        for delivery in bundle
            .get("deliveries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let device = uuid(delivery, "recipientDeviceId");
            // Every recipient of a batch gets its own Welcome ID, derived from
            // the shared bundle and the recipient's recovery request.
            let welcome = if is_batch {
                bundle_welcome
                    .zip(uuid(delivery, "recoveryRequestId"))
                    .map(|(bundle, request)| {
                        Uuid::from_bytes(derive_batch_delivery_welcome_id(
                            bundle.as_bytes(),
                            request.as_bytes(),
                        ))
                    })
            } else {
                bundle_welcome
            };
            if let (Some(did), Some(device), Some(welcome)) =
                (text(delivery, "recipientDid"), device, welcome)
            {
                claimed.welcomes.push((did, device, welcome));
            }
        }
    }
    claimed
}

/// Reduce `req`'s claimed membership effects to accounts homed here and, when
/// any remain, verify the control entry under its actor's key at the exact
/// signed authentication generation. Runs before the persisting transaction:
/// resolution and key directory reads are HTTP.
///
/// The caller has already authenticated the stored sequencer as the caller and,
/// for an `accountDeletedEntry`, verified its sequencer authority.
/// The actor signs the closed control-entry projection; the sequencer appends I13 evidence after
/// sequencing. Verify the former without teaching the closed actor transcript about server fields.
fn actor_signed_control_entry_bytes(
    entry_bytes: &[u8],
) -> Result<Vec<u8>, (StatusCode, &'static str, String)> {
    let mut entry: serde_json::Value = serde_json::from_slice(entry_bytes).map_err(|error| {
        (
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            format!("membership evidence JSON: {error}"),
        )
    })?;
    let fields = entry.as_object_mut().ok_or_else(|| {
        (
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "membership evidence is not an object".to_owned(),
        )
    })?;
    let keeps_sequencer_receipt = matches!(
        fields.get("$type").and_then(Value::as_str),
        Some(
            "blue.catbird.chat.defs#inviteLinkCreatedEntry"
                | "blue.catbird.chat.defs#inviteLinkRevokedEntry"
                | "blue.catbird.chat.defs#inviteLinkRedemptionEntry"
                | "blue.catbird.chat.defs#joinRequestApprovedEntry"
        )
    );
    if !keeps_sequencer_receipt
        && fields
            .remove("sequencerReceipt")
            .is_some_and(|receipt| !receipt.is_object())
    {
        return Err((
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "membership evidence sequencerReceipt is not an object".to_owned(),
        ));
    }
    serde_json::to_vec(&entry).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            error.to_string(),
        )
    })
}

#[allow(clippy::result_large_err)]
pub(super) async fn verify_membership_evidence(
    state: &GroupRelayState,
    req: &DeliverGroupEntryRequest,
    entry_bytes: &[u8],
    seq: i64,
    entry_id: Uuid,
) -> Result<Option<MembershipEvidence>, Response> {
    let unavailable =
        |error: String| s2s_err(StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", error);
    let storage = |error: sqlx::Error| unavailable(error.to_string());
    let tracked = |dids: Vec<String>| async move {
        if dids.is_empty() {
            return Ok(dids);
        }
        sqlx::query_scalar::<_, String>(
            "SELECT user_did FROM chat.remote_group_memberships \
              WHERE conversation_id = $1 AND user_did = ANY($2) ORDER BY user_did",
        )
        .bind(req.conversation_id)
        .bind(&dids)
        .fetch_all(&state.pool)
        .await
    };

    if req.entry.get("$type").and_then(Value::as_str) == Some(ACCOUNT_DELETED_ENTRY) {
        let deleted = req
            .entry
            .get("deletedDid")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .into_iter()
            .collect();
        let removed = tracked(deleted).await.map_err(storage)?;
        let evidence = MembershipEvidence {
            seq,
            entry_id,
            removed,
            ..MembershipEvidence::default()
        };
        return Ok((!evidence.is_empty()).then_some(evidence));
    }
    let Some(body) = req.entry.pointer("/signedRequest/body") else {
        return Ok(None);
    };
    let claimed = claimed_evidence(&req.entry, body, seq, entry_id);
    if claimed.is_empty() {
        return Ok(None);
    }

    // Only accounts homed here enter the index; acceptances, removals and
    // Welcomes only ever touch rows an earlier invitation created (while
    // invite-link redemptions / approved join requests admit homed accounts directly).
    let resolver = super::super::resolver::DsResolver::new(
        state.pool.clone(),
        super::super::resolver::build_resolver_http_client(),
        state.self_did.clone(),
        crate::identity::self_endpoint(),
        None,
        300,
    );
    let mut invited = Vec::new();
    for did in claimed.invited {
        let home = resolver
            .resolve_authoritative_ds(&did)
            .await
            .map_err(lookup_failure)?;
        if crate::identity::dids_equivalent(&home.did, &state.self_did) {
            invited.push(did);
        }
    }
    let mut direct_active = Vec::new();
    for did in claimed.direct_active {
        let home = resolver
            .resolve_authoritative_ds(&did)
            .await
            .map_err(lookup_failure)?;
        if crate::identity::dids_equivalent(&home.did, &state.self_did) {
            direct_active.push(did);
        }
    }
    let known = tracked(
        claimed
            .active
            .iter()
            .chain(&claimed.removed)
            .chain(claimed.welcomes.iter().map(|(did, _, _)| did))
            .cloned()
            .collect(),
    )
    .await
    .map_err(storage)?;
    let is_known =
        |did: &String| known.contains(did) || invited.contains(did) || direct_active.contains(did);
    let evidence = MembershipEvidence {
        seq,
        entry_id,
        active: claimed.active.into_iter().filter(is_known).collect(),
        removed: claimed.removed.into_iter().filter(is_known).collect(),
        welcomes: claimed
            .welcomes
            .into_iter()
            .filter(|(did, _, _)| is_known(did))
            .collect(),
        invited,
        direct_active,
    };
    if evidence.is_empty() {
        return Ok(None);
    }

    let forbidden = |error: String| s2s_err(StatusCode::FORBIDDEN, "NotAuthorized", error);
    let actor_entry_bytes = actor_signed_control_entry_bytes(entry_bytes)
        .map_err(|(status, code, message)| s2s_err(status, code, message))?;
    let mutation = decode_control_entry_mutation_unverified(&actor_entry_bytes)
        .map_err(|error| forbidden(format!("membership evidence: {error:?}")))?;
    let generation = i64::try_from(mutation.auth_generation())
        .map_err(|_| forbidden("membership evidence generation".into()))?;
    let actor = mutation.actor_did().as_str().to_owned();
    let device = Uuid::from_bytes(*mutation.actor_device_id().as_bytes());
    let key_id = mutation.key_id().as_str().to_owned();
    let key = actor_signing_key(state, &actor, device, &key_id, generation).await?;
    let verified = decode_and_verify_control_entry(&actor_entry_bytes, &key).map_err(|error| {
        s2s_err(
            StatusCode::UNAUTHORIZED,
            "InvalidSignature",
            format!("membership evidence: {error:?}"),
        )
    })?;
    if verified.seq() != seq as u64
        || verified.entry_id().as_bytes() != entry_id.as_bytes()
        || verified.conversation_id().as_bytes() != req.conversation_id.as_bytes()
    {
        return Err(forbidden(
            "membership evidence is bound to another entry".into(),
        ));
    }
    Ok(Some(evidence))
}

/// The actor key that was current at `generation`: retained here, or vouched
/// for by the actor's home when this DS never staged that device.
#[allow(clippy::result_large_err)]
async fn actor_signing_key(
    state: &GroupRelayState,
    actor: &str,
    device: Uuid,
    key_id: &str,
    generation: i64,
) -> Result<Vec<u8>, Response> {
    let retained: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT k.signing_public_key FROM chat.device_keys k \
           JOIN chat.devices d USING (user_did, device_id) \
          WHERE k.user_did = $1 AND k.device_id = $2 AND k.key_id = $3 \
            AND k.revoked_at IS NULL AND d.status = 'active' AND d.revoked_at IS NULL \
            AND k.enrollment_auth_generation <= $4 AND $4 <= d.auth_generation \
            AND NOT EXISTS(SELECT 1 FROM chat.device_keys newer \
                 WHERE newer.user_did = k.user_did AND newer.device_id = k.device_id \
                   AND newer.enrollment_auth_generation > k.enrollment_auth_generation \
                   AND newer.enrollment_auth_generation <= $4)",
    )
    .bind(actor)
    .bind(device)
    .bind(key_id)
    .bind(generation)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| {
        s2s_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ServiceUnavailable",
            error.to_string(),
        )
    })?;
    if let Some(key) = retained {
        return Ok(key);
    }
    let (key, current) = membership::active_device_key(&state.pool, actor, device, key_id)
        .await
        .map_err(|error| {
            s2s_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                error.to_string(),
            )
        })?;
    if current != generation {
        return Err(s2s_err(
            StatusCode::FORBIDDEN,
            "NotAuthorized",
            "membership evidence actor generation is not current",
        ));
    }
    Ok(key)
}

/// Apply verified `evidence` from `sequencer_did` in the transaction that
/// persists its entry. An older entry never overwrites newer evidence.
pub(super) async fn apply_membership_evidence(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    sequencer_did: &str,
    evidence: &MembershipEvidence,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    if !evidence.invited.is_empty() {
        sqlx::query(
            "INSERT INTO chat.remote_group_memberships AS m \
                 (conversation_id, user_did, sequencer_did, status, evidence_seq, \
                  evidence_entry_id, updated_at) \
             SELECT $1, invited, $3, 'pending', $4, $5, $6 FROM unnest($2::text[]) AS invited \
             ON CONFLICT (conversation_id, user_did) DO UPDATE \
                SET status = 'pending', evidence_seq = EXCLUDED.evidence_seq, \
                    evidence_entry_id = EXCLUDED.evidence_entry_id, updated_at = EXCLUDED.updated_at \
              WHERE m.sequencer_did = EXCLUDED.sequencer_did \
                AND m.evidence_seq < EXCLUDED.evidence_seq",
        )
        .bind(conversation_id)
        .bind(&evidence.invited)
        .bind(sequencer_did)
        .bind(evidence.seq)
        .bind(evidence.entry_id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    if !evidence.direct_active.is_empty() {
        sqlx::query(
            "INSERT INTO chat.remote_group_memberships AS m \
                 (conversation_id, user_did, sequencer_did, status, evidence_seq, \
                  evidence_entry_id, updated_at) \
             SELECT $1, member, $3, 'active', $4, $5, $6 FROM unnest($2::text[]) AS member \
             ON CONFLICT (conversation_id, user_did) DO UPDATE \
                SET status = 'active', evidence_seq = EXCLUDED.evidence_seq, \
                    evidence_entry_id = EXCLUDED.evidence_entry_id, updated_at = EXCLUDED.updated_at \
              WHERE m.sequencer_did = EXCLUDED.sequencer_did \
                AND m.evidence_seq < EXCLUDED.evidence_seq",
        )
        .bind(conversation_id)
        .bind(&evidence.direct_active)
        .bind(sequencer_did)
        .bind(evidence.seq)
        .bind(evidence.entry_id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    for (status, dids) in [("active", &evidence.active), ("removed", &evidence.removed)] {
        if dids.is_empty() {
            continue;
        }
        sqlx::query(
            "UPDATE chat.remote_group_memberships \
                SET status = $4, evidence_seq = $5, evidence_entry_id = $6, updated_at = $7 \
              WHERE conversation_id = $1 AND user_did = ANY($2) AND sequencer_did = $3 \
                AND evidence_seq < $5",
        )
        .bind(conversation_id)
        .bind(dids)
        .bind(sequencer_did)
        .bind(status)
        .bind(evidence.seq)
        .bind(evidence.entry_id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    if !evidence.removed.is_empty() {
        sqlx::query(
            "DELETE FROM chat.remote_group_pending_welcomes \
              WHERE conversation_id = $1 AND user_did = ANY($2)",
        )
        .bind(conversation_id)
        .bind(&evidence.removed)
        .execute(&mut **tx)
        .await?;
    }
    for (did, device, welcome) in &evidence.welcomes {
        sqlx::query(
            "INSERT INTO chat.remote_group_pending_welcomes \
                 (conversation_id, user_did, device_id, welcome_id, evidence_seq, created_at) \
             SELECT $1, $2, $3, $4, $5, $6 \
              WHERE EXISTS(SELECT 1 FROM chat.remote_group_memberships m \
                     WHERE m.conversation_id = $1 AND m.user_did = $2 AND m.sequencer_did = $7 \
                       AND m.status IN ('pending', 'active')) \
                AND EXISTS(SELECT 1 FROM chat.devices d \
                     WHERE d.user_did = $2 AND d.device_id = $3 \
                       AND d.status = 'active' AND d.revoked_at IS NULL) \
             ON CONFLICT DO NOTHING",
        )
        .bind(conversation_id)
        .bind(did)
        .bind(device)
        .bind(welcome)
        .bind(evidence.seq)
        .bind(now)
        .bind(sequencer_did)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Which inventory read a final page belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteInventory {
    Conversations,
    Welcomes,
}

/// Append, to a final inventory page, the sequencer-relayed items of the
/// device's index-only remote groups (`getConversations`) or of the pending
/// Welcomes a verified fulfilment addressed to it (`getPendingWelcomes`).
/// Relays run after the inventory transaction; an unreachable sequencer only
/// omits its items from this read.
pub(crate) async fn append_relayed_inventory_items(
    pool: &DbPool,
    user_did: &str,
    device_id: Uuid,
    inventory: RemoteInventory,
    response: Vec<u8>,
) -> Vec<u8> {
    let Ok(mut page) = serde_json::from_slice::<Value>(&response) else {
        return response;
    };
    if page.get("hasMore") != Some(&Value::Bool(false)) {
        return response;
    }
    let appended = match inventory {
        RemoteInventory::Conversations => {
            relayed_conversations(pool, user_did, device_id, &page).await
        }
        RemoteInventory::Welcomes => relayed_welcomes(pool, user_did, device_id, &page).await,
    };
    let Some(items) = page.get_mut("items").and_then(Value::as_array_mut) else {
        return response;
    };
    let room = MAX_INVENTORY_ITEMS.saturating_sub(items.len());
    if appended.len() > room {
        tracing::warn!(
            omitted = appended.len() - room,
            "final inventory page is full; relayed remote-group items omitted"
        );
    }
    if appended.is_empty() || room == 0 {
        return response;
    }
    items.extend(appended.into_iter().take(room));
    serde_json::to_vec(&page).unwrap_or(response)
}

async fn relayed_conversations(
    pool: &DbPool,
    user_did: &str,
    device_id: Uuid,
    page: &Value,
) -> Vec<Value> {
    let listed: Vec<&str> = page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.pointer("/state/coordinates/conversationId")?.as_str())
        .collect();
    let groups: Vec<Uuid> = match sqlx::query_scalar(
        "SELECT m.conversation_id FROM chat.remote_group_memberships m \
           LEFT JOIN chat.conversations c \
             ON c.conversation_id = m.conversation_id \
          WHERE m.user_did = $1 AND m.status IN ('pending', 'active') \
            AND (c.conversation_id IS NULL \
                 OR (c.kind IN ('group', 'channel') AND c.is_remote AND c.sequencer_ds = m.sequencer_did)) \
            AND NOT EXISTS(SELECT 1 FROM chat.participants p \
                 WHERE p.conversation_id = m.conversation_id AND p.user_did = m.user_did \
                   AND p.current_membership) \
          ORDER BY m.conversation_id",
    )
    .bind(user_did)
    .fetch_all(pool)
    .await
    {
        Ok(groups) => groups,
        Err(error) => {
            tracing::warn!(%error, "remote group index read failed");
            return Vec::new();
        }
    };
    use futures::stream::{self, StreamExt};

    let to_fetch: Vec<Uuid> = groups
        .into_iter()
        .filter(|conversation_id| !listed.contains(&conversation_id.to_string().as_str()))
        .collect();
    let concurrency = crate::federation::fanout_concurrency();
    let mut items = Vec::new();
    let mut relays = stream::iter(to_fetch)
        .map(|conversation_id| async move {
            let outcome =
                membership::try_relay_group_state(pool, user_did, device_id, conversation_id).await;
            (conversation_id, outcome)
        })
        .buffered(concurrency);
    while let Some((conversation_id, outcome)) = relays.next().await {
        match outcome {
            Ok(Some(bytes)) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(mut body) if body.get("state").is_some() => items.push(json!({
                    "$type": CONVERSATION_INVENTORY_STATE,
                    "state": body["state"].take(),
                })),
                _ => {
                    tracing::warn!(conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), "relayed group state is malformed")
                }
            },
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), ?error, "relayed group state unavailable")
            }
        }
    }
    items
}

async fn relayed_welcomes(
    pool: &DbPool,
    user_did: &str,
    device_id: Uuid,
    page: &Value,
) -> Vec<Value> {
    let listed: Vec<String> = page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("welcomeId")?.as_str().map(str::to_owned))
        .collect();
    let markers: Vec<(Uuid, Vec<Uuid>)> = match sqlx::query_as(
        "SELECT w.conversation_id, array_agg(w.welcome_id ORDER BY w.welcome_id) \
           FROM chat.remote_group_pending_welcomes w \
           JOIN chat.remote_group_memberships m \
             ON m.conversation_id = w.conversation_id AND m.user_did = w.user_did \
            AND m.status IN ('pending', 'active') \
          WHERE w.user_did = $1 AND w.device_id = $2 \
          GROUP BY w.conversation_id ORDER BY w.conversation_id",
    )
    .bind(user_did)
    .bind(device_id)
    .fetch_all(pool)
    .await
    {
        Ok(markers) => markers,
        Err(error) => {
            tracing::warn!(%error, "remote group Welcome index read failed");
            return Vec::new();
        }
    };
    let mut items = Vec::new();
    for (conversation_id, welcomes) in markers {
        let views = match membership::try_relay_group_pending_welcomes(
            pool,
            user_did,
            device_id,
            conversation_id,
        )
        .await
        {
            Ok(Some(views)) => views,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), ?error, "relayed pending Welcomes unavailable");
                continue;
            }
        };
        let pending: Vec<Uuid> = views
            .iter()
            .filter_map(|view| view.get("welcomeId")?.as_str()?.parse().ok())
            .collect();
        // The sequencer no longer holds the rest pending: acknowledged,
        // rejected, superseded or expired.
        let settled: Vec<Uuid> = welcomes
            .into_iter()
            .filter(|welcome| !pending.contains(welcome))
            .collect();
        if !settled.is_empty() {
            if let Err(error) =
                forget_pending_welcomes(pool, conversation_id, user_did, device_id, &settled).await
            {
                tracing::warn!(conversation_id = %crate::crypto::redact_for_log(&conversation_id.to_string()), %error, "settled Welcome markers were not cleared");
            }
        }
        for view in views {
            let new = view
                .get("welcomeId")
                .and_then(Value::as_str)
                .is_some_and(|id| !listed.iter().any(|listed| listed == id));
            if new {
                items.push(view);
            }
        }
    }
    items
}

/// Drop Welcome markers the sequencer settled or the device answered.
pub(crate) async fn forget_pending_welcomes(
    pool: &DbPool,
    conversation_id: Uuid,
    user_did: &str,
    device_id: Uuid,
    welcomes: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM chat.remote_group_pending_welcomes \
          WHERE conversation_id = $1 AND user_did = $2 AND device_id = $3 \
            AND welcome_id = ANY($4)",
    )
    .bind(conversation_id)
    .bind(user_did)
    .bind(device_id)
    .bind(welcomes)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Whether this server may record `sequencer_did` as the sequencer of
/// `conversation_id`: it holds no such conversation, or it mirrors that
/// sequencer's group. Takes the remote close lock and keeps a recorded
/// conversation's row locked until the transaction ends, so its route cannot
/// change before the caller's write commits. A conversation first recorded after
/// this check still wins: every route lookup prefers it to the caller's row.
pub(crate) async fn conversation_accepts_sequencer(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    sequencer_did: &str,
) -> Result<bool, sqlx::Error> {
    crate::chat_protocol::repository::close_terminal::lock_remote_close(
        transaction,
        conversation_id,
    )
    .await?;
    let recorded: Option<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT kind, is_remote, sequencer_ds FROM chat.conversations \
          WHERE conversation_id = $1 FOR SHARE",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **transaction)
    .await?;
    Ok(match recorded {
        None => true,
        Some((kind, is_remote, sequencer)) => {
            matches!(kind.as_str(), "group" | "channel")
                && is_remote
                && sequencer
                    .is_some_and(|did| crate::identity::dids_equivalent(&did, sequencer_did))
        }
    })
}

/// Atomically install or upgrade a home-DS remote group membership row after a
/// sequencer-authenticated `redeemInviteLink` (`joinedAwaitingLeaf` /
/// `alreadyParticipant`) or `#joinRequestEvent(approved)` handoff (`D1`).
/// The existing row can advance only with newer sequencer evidence. A retained
/// terminal close ends membership even after its index row has been wiped.
/// `false`, with nothing written, when this server records the conversation
/// under another sequencer ([`conversation_accepts_sequencer`]).
pub(crate) async fn upsert_direct_active_remote_membership(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    conversation_id: Uuid,
    user_did: &str,
    sequencer_did: &str,
    evidence_seq: i64,
    evidence_entry_id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    use crate::chat_protocol::repository::close_terminal;

    if !conversation_accepts_sequencer(transaction, conversation_id, sequencer_did).await? {
        return Ok(false);
    }
    if close_terminal::has_retained_close(transaction, conversation_id).await? {
        return Ok(true);
    }

    let seq = evidence_seq.max(1);
    sqlx::query(
        "INSERT INTO chat.remote_group_memberships AS m \
             (conversation_id, user_did, sequencer_did, status, evidence_seq, \
              evidence_entry_id, updated_at) \
         VALUES ($1, $2, $3, 'active', $4, $5, $6) \
         ON CONFLICT (conversation_id, user_did) DO UPDATE \
            SET status = 'active', \
                evidence_seq = EXCLUDED.evidence_seq, \
                evidence_entry_id = EXCLUDED.evidence_entry_id, \
                updated_at = EXCLUDED.updated_at \
          WHERE m.sequencer_did = EXCLUDED.sequencer_did \
            AND m.evidence_seq < EXCLUDED.evidence_seq",
    )
    .bind(conversation_id)
    .bind(crate::identity::canonical_did(user_did))
    .bind(crate::identity::canonical_did(sequencer_did))
    .bind(seq)
    .bind(evidence_entry_id)
    .bind(now)
    .execute(&mut **transaction)
    .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITEE: &str = "did:plc:inviteeaaaaaaaaaaaaaaaaa";

    #[cfg(feature = "test-support")]
    #[sqlx::test]
    async fn direct_membership_updates_respect_sequencer_order(pool: DbPool) {
        let conversation = Uuid::new_v4();
        let sequencer = "did:web:sequencer.example.com";
        let other_sequencer = "did:web:other.example";
        let first_entry = Uuid::new_v4();
        let removed_entry = Uuid::new_v4();
        let fresh_entry = Uuid::new_v4();
        let first_time = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let removed_time = first_time + chrono::Duration::seconds(1);
        let retry_time = first_time + chrono::Duration::seconds(2);
        let fresh_time = first_time + chrono::Duration::seconds(3);

        let membership = || {
            sqlx::query_as::<_, (String, String, i64, Uuid, DateTime<Utc>)>(
                "SELECT sequencer_did, status, evidence_seq, evidence_entry_id, updated_at \
                 FROM chat.remote_group_memberships \
                 WHERE conversation_id = $1 AND user_did = $2",
            )
            .bind(conversation)
            .bind(INVITEE)
            .fetch_optional(&pool)
        };

        let install = |source: &'static str, seq, entry, at| {
            let pool = pool.clone();
            async move {
                let mut tx = pool.begin().await.unwrap();
                upsert_direct_active_remote_membership(
                    &mut tx,
                    conversation,
                    INVITEE,
                    source,
                    seq,
                    entry,
                    at,
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
        };

        install(sequencer, 2, first_entry, first_time).await;
        assert_eq!(
            membership().await.unwrap().unwrap(),
            (
                sequencer.into(),
                "active".into(),
                2,
                first_entry,
                first_time
            )
        );

        let mut tx = pool.begin().await.unwrap();
        let removal = MembershipEvidence {
            seq: 4,
            entry_id: removed_entry,
            removed: vec![INVITEE.into()],
            ..MembershipEvidence::default()
        };
        apply_membership_evidence(&mut tx, conversation, sequencer, &removal, removed_time)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        for (source, seq) in [(sequencer, 2), (sequencer, 4), (other_sequencer, 5)] {
            install(source, seq, first_entry, retry_time).await;
            assert_eq!(
                membership().await.unwrap().unwrap(),
                (
                    sequencer.into(),
                    "removed".into(),
                    4,
                    removed_entry,
                    removed_time
                )
            );
        }

        install(sequencer, 5, fresh_entry, fresh_time).await;
        assert_eq!(
            membership().await.unwrap().unwrap(),
            (
                sequencer.into(),
                "active".into(),
                5,
                fresh_entry,
                fresh_time
            )
        );

        let closed_at = fresh_time + chrono::Duration::seconds(1);
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO chat.protocol_instances (protocol_instance_id, cursor_key_id) \
             VALUES ($1, chat.ed25519_key_id($2))",
        )
        .bind(Uuid::new_v4())
        .bind([0x51_u8; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        crate::chat_protocol::repository::close_terminal::append_remote_close_event(
            &mut tx,
            conversation,
            sequencer,
            None,
            "group",
            6,
            &[],
            &serde_json::json!({ "entryId": Uuid::new_v4() }),
            closed_at,
        )
        .await
        .unwrap();
        sqlx::query("DELETE FROM chat.remote_group_memberships WHERE conversation_id = $1")
            .bind(conversation)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        // The home may receive a pre-close approval after processing the close.
        install(sequencer, 5, fresh_entry, closed_at).await;
        assert!(membership().await.unwrap().is_none());
    }

    #[test]
    fn sequencer_receipt_is_not_part_of_the_actor_signed_projection() {
        let entry = json!({
            "$type": "blue.catbird.chat.defs#commitEntry",
            "entryId": Uuid::new_v4(),
            "signedRequest": {"body": {"actorDid": MEMBER}},
            "sequencerReceipt": {"seq": 3, "signature": {"$bytes": "AA=="}},
        });
        let projected =
            actor_signed_control_entry_bytes(&serde_json::to_vec(&entry).unwrap()).unwrap();
        let projected: serde_json::Value = serde_json::from_slice(&projected).unwrap();
        assert!(projected.get("sequencerReceipt").is_none());
        assert_eq!(projected["signedRequest"], entry["signedRequest"]);
    }

    const MEMBER: &str = "did:plc:memberaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn every_membership_body_claims_exactly_its_accounts() {
        let entry = Uuid::new_v4();
        let empty = json!({});
        let creation = claimed_evidence(
            &empty,
            &json!({
                "$type": CREATION_BODY,
                "actorDid": MEMBER,
                "manifest": {"participants": [
                    {"userDid": MEMBER, "role": "admin", "status": "active"},
                    {"userDid": INVITEE, "role": "member", "status": "pending"},
                ]},
            }),
            1,
            entry,
        );
        assert_eq!(creation.invited, [INVITEE]);
        assert!(creation.active.is_empty() && creation.removed.is_empty());

        let acceptance = claimed_evidence(
            &empty,
            &json!({"$type": ACCEPTANCE_BODY, "actorDid": INVITEE}),
            2,
            entry,
        );
        assert_eq!(acceptance.active, [INVITEE]);
        assert!(acceptance.invited.is_empty() && acceptance.welcomes.is_empty());

        let redeem = claimed_evidence(
            &empty,
            &json!({"$type": INVITE_LINK_REDEMPTION_BODY, "actorDid": INVITEE}),
            2,
            entry,
        );
        assert_eq!(redeem.direct_active, [INVITEE]);

        let approved_entry = json!({
            "redemptionRequest": { "body": { "actorDid": INVITEE } }
        });
        let approved = claimed_evidence(
            &approved_entry,
            &json!({"$type": JOIN_REQUEST_APPROVE_BODY, "actorDid": MEMBER}),
            2,
            entry,
        );
        assert_eq!(approved.direct_active, [INVITEE]);

        let device = Uuid::new_v4();
        let welcome = Uuid::new_v4();
        let fulfilment = claimed_evidence(
            &empty,
            &json!({
                "$type": "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                "actorDid": MEMBER,
                "manifest": {
                    "participantChanges": [],
                    "leafChanges": [],
                    "welcomeBundle": {
                        "welcomeId": welcome,
                        "deliveries": [{"recipientDid": INVITEE, "recipientDeviceId": device}],
                    },
                },
            }),
            3,
            entry,
        );
        assert_eq!(fulfilment.welcomes, [(INVITEE.to_owned(), device, welcome)]);
        assert!(fulfilment.invited.is_empty() && fulfilment.active.is_empty());

        let (request, other_request) = (Uuid::new_v4(), Uuid::new_v4());
        let other_device = Uuid::new_v4();
        let batch = claimed_evidence(
            &empty,
            &json!({
                "$type": BATCH_FULFILLMENT_BODY,
                "actorDid": MEMBER,
                "manifest": {
                    "participantChanges": [],
                    "leafChanges": [],
                    "recoveryRequestIds": [request, other_request],
                    "welcomeBundle": {
                        "welcomeId": welcome,
                        "deliveries": [
                            {"recipientDid": INVITEE, "recipientDeviceId": device,
                             "recoveryRequestId": request},
                            {"recipientDid": INVITEE, "recipientDeviceId": other_device,
                             "recoveryRequestId": other_request},
                        ],
                    },
                },
            }),
            3,
            entry,
        );
        let delivery_id = |request: Uuid| {
            Uuid::from_bytes(derive_batch_delivery_welcome_id(
                welcome.as_bytes(),
                request.as_bytes(),
            ))
        };
        assert_eq!(
            batch.welcomes,
            [
                (INVITEE.to_owned(), device, delivery_id(request)),
                (INVITEE.to_owned(), other_device, delivery_id(other_request)),
            ]
        );
        assert!(batch.welcomes.iter().all(|(_, _, id)| *id != welcome));

        let leafless_leave = claimed_evidence(
            &empty,
            &json!({"$type": ZERO_LEAF_LEAVE_BODY, "actorDid": INVITEE}),
            4,
            entry,
        );
        assert_eq!(leafless_leave.removed, [INVITEE]);

        let policy = claimed_evidence(
            &empty,
            &json!({
                "$type": "blue.catbird.chat.defs#policyTransitionBody",
                "participantChanges": [
                    {"$type": ADD_PARTICIPANT, "userDid": INVITEE},
                    {"$type": REMOVE_PARTICIPANT, "userDid": MEMBER},
                    {"$type": "blue.catbird.chat.defs#changeParticipantRole", "userDid": MEMBER},
                ],
            }),
            4,
            entry,
        );
        assert_eq!(
            (policy.invited, policy.removed),
            (vec![INVITEE.to_owned()], vec![MEMBER.to_owned()])
        );

        let leave = claimed_evidence(
            &empty,
            &json!({
                "$type": "blue.catbird.chat.defs#leaveCommitFulfillmentBody",
                "manifest": {"participantChanges": [{"$type": REMOVE_PARTICIPANT, "userDid": MEMBER}]},
            }),
            5,
            entry,
        );
        assert_eq!(leave.removed, [MEMBER]);

        for body in [
            json!({"$type": "blue.catbird.chat.defs#metadataTransitionBody"}),
            json!({"$type": "blue.catbird.chat.defs#applicationSendBody"}),
            json!({"$type": "blue.catbird.chat.defs#commitTransitionBody", "manifest": {"participantChanges": [], "leafChanges": []}}),
        ] {
            assert!(
                claimed_evidence(&empty, &body, 6, entry).is_empty(),
                "{body}"
            );
        }
    }
}
