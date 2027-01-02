//! Account consent remains independent from MLS leaf membership. Every ordinary
//! conversation mutation passes this gate before claiming first execution.
use super::prelude::PreludeError;
use crate::chat_protocol::{
    dpop::VerifiedChatDeviceRequest,
    transcript::{
        CanonicalValueRef, ClosedObjectRef, SignedMutationKind, VerifiedMutationProjection,
    },
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[path = "direct_request_permissions.rs"]
mod permissions;
use permissions::allowed_while_pending;

fn conversation_id(body: &ClosedObjectRef<'_>) -> Option<Uuid> {
    if let Some(CanonicalValueRef::Uuid(id)) = body.get("conversationId") {
        return Some(Uuid::from_bytes(*id.as_bytes()));
    }
    for key in [
        "prior",
        "coordinate",
        "coordinates",
        "boundCoordinate",
        "context",
    ] {
        if let Some(CanonicalValueRef::Object(nested)) = body.get(key) {
            if let Some(id) = conversation_id(&nested) {
                return Some(id);
            }
        }
    }
    None
}

pub(crate) async fn enforce_ordinary_mutation(
    tx: &mut Transaction<'_, Postgres>,
    authority: &VerifiedChatDeviceRequest,
) -> Result<(), PreludeError> {
    let Some(mutation) = authority.mutation() else {
        return Ok(());
    };
    use VerifiedMutationProjection::*;
    let body = match mutation.projection() {
        DirectRequestPublication(_) | DirectRequestAcceptance(_) => {
            return Err(PreludeError::DirectRequestConsentRequired)
        }
        DeviceEnrollment(p) => p.body(),
        KeyPackageReplenishment(p) => p.body(),
        DeviceRevocation(p) => p.body(),
        DeviceApproval(p) => p.body(),
        BlobUploadPreparation(p) => p.body(),
        BlobDeletion(p) => p.body(),
        Creation(p) => p.body(),
        CommitTransition(p) => p.body(),
        PolicyTransition(p) => p.body(),
        ParticipantAcceptance(p) => p.body(),
        ApplicationSend(p) => p.body(),
        Typing(p) => p.body(),
        MetadataTransition(p) => p.body(),
        ResetRequest(p) => p.body(),
        ResetActivation(p) => p.body(),
        LeafRecoveryRequest(p) => p.body(),
        LeafRecoveryCancellation(p) => p.body(),
        LeafRecoveryFulfillment(p) => p.body(),
        BatchMembershipFulfillment(p) => p.body(),
        SetWorkspaceBinding(p) => p.body(),
        ConversationClose(p) => p.body(),
        LeaveRequest(p) => p.body(),
        ZeroLeafLeave(p) => p.body(),
        LeaveCancellation(p) => p.body(),
        LeaveCommitFulfillment(p) => p.body(),
        WelcomeAcknowledgement(p) => p.body(),
        WelcomeRejection(p) => p.body(),
        InviteLinkCreate(p) => p.body(),
        InviteLinkRevoke(p) => p.body(),
        InviteLinkRedemption(p) => p.body(),
        JoinRequestApprove(p) => p.body(),
        JoinRequestReject(p) => p.body(),
        JoinRequestWithdraw(p) => p.body(),
    };
    let id = match conversation_id(&body) {
        Some(id) => Some(id),
        None if mutation.kind() == SignedMutationKind::BlobDeletion => None,
        None if mutation.kind() == SignedMutationKind::LeafRecoveryCancellation => {
            match body.get("recoveryRequestId") {
                Some(CanonicalValueRef::Uuid(id)) => sqlx::query_scalar("SELECT conversation_id FROM chat.leaf_recovery_requests WHERE recovery_request_id=$1")
                    .bind(Uuid::from_bytes(*id.as_bytes())).fetch_optional(&mut **tx).await?,
                _ => return Err(PreludeError::DirectRequestConsentRequired),
            }
        }
        None => None,
    };
    let Some(id) = id else {
        return Ok(());
    };
    // Canonical principal locks are already held. Lock the conversation head
    // before looking at consent so acceptance/close cannot race this decision.
    let protocol: Option<String> = sqlx::query_scalar(
        "SELECT protocol_version FROM chat.conversations WHERE conversation_id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    if protocol.as_deref() != Some("2") {
        return Ok(());
    }
    let consent: Option<String> = sqlx::query_scalar("SELECT COALESCE(l.consent,'pending') FROM chat.direct_request_publications p LEFT JOIN chat.direct_request_lifecycle l USING(request_id) WHERE p.conversation_id=$1 ORDER BY p.generation DESC LIMIT 1")
        .bind(id).fetch_optional(&mut **tx).await?;
    match consent.as_deref() {
        Some("accepted") => Ok(()),
        Some("pending") if allowed_while_pending(mutation.kind()) => Ok(()),
        _ => Err(PreludeError::DirectRequestConsentRequired),
    }
}

/// Reconstruct the v2 request view only from retained signed publication and
/// signed acceptance proof. Neither current membership nor a device leaf can
/// upgrade account consent. Returns the signed publication body, verified or,
/// once its opening ciphertext was pruned, the retained redacted body.
pub(crate) async fn load_request_projection(
    tx: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    requester_did: &str,
) -> Result<
    Option<(
        serde_json::Value,
        catbird_server::blue_catbird::chat::DirectRequestState,
    )>,
    super::inventory::InventoryRepositoryError,
> {
    use super::inventory::InventoryRepositoryError as E;
    use crate::chat_protocol::direct_request_transcript::{
        verify_received_direct_request_acceptance_proof_with_i13_for_authority,
        verify_signed_request, DirectRequestKind,
    };
    use serde_json::{json, Value};
    use sqlx::Row;
    let protocol: Option<String> = sqlx::query_scalar(
        "SELECT protocol_version FROM chat.conversations WHERE conversation_id=$1",
    )
    .bind(conversation_id)
    .fetch_optional(&mut **tx)
    .await?;
    if protocol.as_deref() != Some("2") {
        return Ok(None);
    }
    let row = sqlx::query("SELECT p.signed_publication,p.request_id,p.recipient_did,k.signing_public_key,l.consent,l.acceptance_proof,CASE WHEN p.signed_publication IS NULL AND p.pruned_at IS NULL THEN (SELECT e.pruned_payload_bytes FROM chat.entries e WHERE e.conversation_id=p.conversation_id AND e.transition_id=p.request_id) END AS pruned_opening FROM chat.direct_request_publications p JOIN chat.device_keys k ON k.user_did=p.actor_did AND k.device_id=p.actor_device_id AND k.key_id=p.actor_key_id LEFT JOIN chat.direct_request_lifecycle l USING(request_id) WHERE p.conversation_id=$1 ORDER BY p.generation DESC LIMIT 1")
        .bind(conversation_id).fetch_optional(&mut **tx).await?.ok_or(E::InvalidMaterialization)?;
    let signed: Option<Vec<u8>> = row.try_get("signed_publication")?;
    let pruned: Option<Vec<u8>> = row.try_get("pruned_opening")?;
    let body = match (signed, pruned) {
        (Some(signed), _) => {
            let key: Vec<u8> = row.try_get("signing_public_key")?;
            verify_signed_request(DirectRequestKind::Publish, &signed, &key)
                .map_err(|_| E::InvalidMaterialization)?
                .body()
                .clone()
        }
        // A pruned opening's retained entry keeps every signed field but the
        // erased ciphertext (O7); hydration binds it to the signed receipts.
        (None, Some(redacted)) => serde_json::from_slice::<Value>(&redacted)
            .map_err(|_| E::InvalidMaterialization)?["signedRequest"]["body"]
            .clone(),
        (None, None) => return Ok(None),
    };
    let body = &body;
    if body["conversationId"].as_str() != Some(conversation_id.to_string().as_str())
        || body["requestId"].as_str()
            != Some(row.try_get::<Uuid, _>("request_id")?.to_string().as_str())
    {
        return Err(E::InvalidMaterialization);
    }
    let recipient: String = row.try_get("recipient_did")?;
    let consent: Option<String> = row.try_get("consent")?;
    let proof: Option<Vec<u8>> = row.try_get("acceptance_proof")?;
    let acceptance_proof = match proof {
        Some(bytes) => {
            let proof: Value =
                serde_json::from_slice(&bytes).map_err(|_| E::InvalidMaterialization)?;
            let device = Uuid::parse_str(
                proof["entry"]["signedRequest"]["body"]["actorDeviceId"]
                    .as_str()
                    .ok_or(E::InvalidMaterialization)?,
            )
            .map_err(|_| E::InvalidMaterialization)?;
            let key_id = proof["entry"]["signedRequest"]["body"]["keyId"]
                .as_str()
                .ok_or(E::InvalidMaterialization)?;
            let recipient_key: Vec<u8> = sqlx::query_scalar("SELECT signing_public_key FROM chat.device_keys WHERE user_did=$1 AND device_id=$2 AND key_id=$3")
                .bind(&recipient).bind(device).bind(key_id).fetch_one(&mut **tx).await?;
            let (authority_did, authority_key): (String, Vec<u8>) = sqlx::query_as(
                "SELECT authority_did, public_key FROM chat.direct_request_receipt_keys WHERE key_id=$1",
            )
            .bind(
                proof["receipt"]["body"]["keyId"]
                    .as_str()
                    .ok_or(E::InvalidMaterialization)?,
            )
            .fetch_one(&mut **tx)
            .await?;
            let verified = verify_received_direct_request_acceptance_proof_with_i13_for_authority(
                &authority_did,
                &bytes,
                &authority_key,
                &recipient_key,
            )
            .map_err(|_| E::InvalidMaterialization)?;
            if verified["entry"]["signedRequest"]["body"]["actorDid"] != recipient
                || verified["receipt"]["body"]["requestId"] != body["requestId"]
            {
                return Err(E::InvalidMaterialization);
            }
            Some(verified)
        }
        None => None,
    };
    let consent = match consent.as_deref() {
        None if requester_did == recipient => "incomingPending",
        None => "outgoingPending",
        Some("accepted") if acceptance_proof.is_some() => "accepted",
        Some("closed") => "closed",
        // Server-driven 30-day expiry is terminal like close. The wire
        // directRequestState.consent knownValues have no "expired" arm, so it
        // projects as "closed"; the signed publishedExpiry receipt (outcome
        // query) carries the distinction.
        Some("expired") => "closed",
        _ => return Err(E::InvalidMaterialization),
    };
    let mut value = json!({"requestId":body["requestId"],"senderDid":body["actorDid"],"recipientDid":body["recipientDid"],"firstMessageId":body["firstMessageId"],"contextHash":body["contextHash"],"preparationDigest":body["preparationDigest"],"importUntil":body["importUntil"],"consent":consent});
    if let Some(proof) = acceptance_proof {
        value["acceptanceProof"] = proof;
    }
    let view = crate::chat_protocol::transcript::decode_direct_request_generated_view(
        &serde_json::to_vec(&value).map_err(|_| E::InvalidMaterialization)?,
        "directRequestState",
        false,
    )
    .map_err(|_| E::InvalidMaterialization)?;
    Ok(Some((body.clone(), view)))
}

/// Batched equivalent of [`load_request_projection`] for a set of protocol v2
/// conversation IDs. Produces byte-identical `DirectRequestState` views using
/// constant set-based queries (`= ANY($1)` / `UNNEST`).
pub(crate) async fn load_request_projections_batch(
    tx: &mut Transaction<'_, Postgres>,
    conversation_ids: &[Uuid],
    requester_did: &str,
) -> Result<
    std::collections::HashMap<
        Uuid,
        (
            serde_json::Value,
            catbird_server::blue_catbird::chat::DirectRequestState,
        ),
    >,
    super::inventory::InventoryRepositoryError,
> {
    use super::inventory::InventoryRepositoryError as E;
    use crate::chat_protocol::direct_request_transcript::{
        verify_received_direct_request_acceptance_proof_with_i13_for_authority,
        verify_signed_request, DirectRequestKind,
    };
    use serde_json::{json, Value};
    use sqlx::Row;
    use std::collections::HashMap;

    if conversation_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let rows = sqlx::query(
        "SELECT DISTINCT ON (p.conversation_id) \
                p.conversation_id, p.signed_publication, p.request_id, p.recipient_did, \
                k.signing_public_key, l.consent, l.acceptance_proof, \
                CASE WHEN p.signed_publication IS NULL AND p.pruned_at IS NULL THEN \
                    (SELECT e.pruned_payload_bytes FROM chat.entries e \
                      WHERE e.conversation_id = p.conversation_id \
                        AND e.transition_id = p.request_id) \
                END AS pruned_opening \
           FROM chat.direct_request_publications p \
           JOIN chat.device_keys k \
             ON k.user_did = p.actor_did \
            AND k.device_id = p.actor_device_id \
            AND k.key_id = p.actor_key_id \
           LEFT JOIN chat.direct_request_lifecycle l USING(request_id) \
          WHERE p.conversation_id = ANY($1) \
          ORDER BY p.conversation_id, p.generation DESC",
    )
    .bind(conversation_ids)
    .fetch_all(&mut **tx)
    .await?;

    struct PendingProjection {
        conversation_id: Uuid,
        body: Value,
        recipient: String,
        consent: Option<String>,
        proof: Option<(Vec<u8>, Uuid, String, String)>,
    }

    let mut seen = std::collections::HashSet::with_capacity(rows.len());
    let mut pending = Vec::with_capacity(rows.len());
    let mut key_user_dids: Vec<String> = Vec::new();
    let mut key_device_ids: Vec<Uuid> = Vec::new();
    let mut key_ids: Vec<String> = Vec::new();
    let mut authority_key_ids: Vec<String> = Vec::new();

    for row in rows {
        let conversation_id: Uuid = row.try_get("conversation_id")?;
        seen.insert(conversation_id);
        let signed: Option<Vec<u8>> = row.try_get("signed_publication")?;
        let pruned: Option<Vec<u8>> = row.try_get("pruned_opening")?;
        let body = match (signed, pruned) {
            (Some(signed), _) => {
                let key: Vec<u8> = row.try_get("signing_public_key")?;
                verify_signed_request(DirectRequestKind::Publish, &signed, &key)
                    .map_err(|_| E::InvalidMaterialization)?
                    .body()
                    .clone()
            }
            (None, Some(redacted)) => serde_json::from_slice::<Value>(&redacted)
                .map_err(|_| E::InvalidMaterialization)?["signedRequest"]["body"]
                .clone(),
            (None, None) => continue,
        };
        let request_id: Uuid = row.try_get("request_id")?;
        if body["conversationId"].as_str() != Some(conversation_id.to_string().as_str())
            || body["requestId"].as_str() != Some(request_id.to_string().as_str())
        {
            return Err(E::InvalidMaterialization);
        }
        let recipient: String = row.try_get("recipient_did")?;
        let consent: Option<String> = row.try_get("consent")?;
        let proof_bytes: Option<Vec<u8>> = row.try_get("acceptance_proof")?;
        let proof = match proof_bytes {
            Some(bytes) => {
                let parsed: Value =
                    serde_json::from_slice(&bytes).map_err(|_| E::InvalidMaterialization)?;
                let device = Uuid::parse_str(
                    parsed["entry"]["signedRequest"]["body"]["actorDeviceId"]
                        .as_str()
                        .ok_or(E::InvalidMaterialization)?,
                )
                .map_err(|_| E::InvalidMaterialization)?;
                let key_id = parsed["entry"]["signedRequest"]["body"]["keyId"]
                    .as_str()
                    .ok_or(E::InvalidMaterialization)?
                    .to_owned();
                let authority_key_id = parsed["receipt"]["body"]["keyId"]
                    .as_str()
                    .ok_or(E::InvalidMaterialization)?
                    .to_owned();
                key_user_dids.push(recipient.clone());
                key_device_ids.push(device);
                key_ids.push(key_id.clone());
                authority_key_ids.push(authority_key_id.clone());
                Some((bytes, device, key_id, authority_key_id))
            }
            None => None,
        };
        pending.push(PendingProjection {
            conversation_id,
            body,
            recipient,
            consent,
            proof,
        });
    }

    if conversation_ids.iter().any(|id| !seen.contains(id)) {
        return Err(E::InvalidMaterialization);
    }

    let mut recipient_keys: HashMap<(String, Uuid, String), Vec<u8>> = HashMap::new();
    if !key_user_dids.is_empty() {
        let key_rows: Vec<(String, Uuid, String, Vec<u8>)> = sqlx::query_as(
            "SELECT k.user_did, k.device_id, k.key_id, k.signing_public_key \
               FROM chat.device_keys k \
               JOIN UNNEST($1::text[], $2::uuid[], $3::text[]) AS req(user_did, device_id, key_id) \
                 ON k.user_did = req.user_did \
                AND k.device_id = req.device_id \
                AND k.key_id = req.key_id",
        )
        .bind(&key_user_dids)
        .bind(&key_device_ids)
        .bind(&key_ids)
        .fetch_all(&mut **tx)
        .await?;
        for (user_did, device_id, key_id, signing_public_key) in key_rows {
            recipient_keys.insert((user_did, device_id, key_id), signing_public_key);
        }
    }

    let mut authority_keys: HashMap<String, (String, Vec<u8>)> = HashMap::new();
    if !authority_key_ids.is_empty() {
        let auth_rows: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
            "SELECT key_id, authority_did, public_key \
               FROM chat.direct_request_receipt_keys \
              WHERE key_id = ANY($1)",
        )
        .bind(&authority_key_ids)
        .fetch_all(&mut **tx)
        .await?;
        for (key_id, authority_did, public_key) in auth_rows {
            authority_keys.insert(key_id, (authority_did, public_key));
        }
    }

    let mut result = HashMap::with_capacity(pending.len());
    for item in pending {
        let acceptance_proof = match item.proof {
            Some((bytes, device, key_id, authority_key_id)) => {
                let recipient_key = recipient_keys
                    .get(&(item.recipient.clone(), device, key_id))
                    .ok_or(E::Database(sqlx::Error::RowNotFound))?;
                let (authority_did, authority_key) = authority_keys
                    .get(&authority_key_id)
                    .ok_or(E::Database(sqlx::Error::RowNotFound))?;
                let verified =
                    verify_received_direct_request_acceptance_proof_with_i13_for_authority(
                        authority_did,
                        &bytes,
                        authority_key,
                        recipient_key,
                    )
                    .map_err(|_| E::InvalidMaterialization)?;
                if verified["entry"]["signedRequest"]["body"]["actorDid"] != item.recipient
                    || verified["receipt"]["body"]["requestId"] != item.body["requestId"]
                {
                    return Err(E::InvalidMaterialization);
                }
                Some(verified)
            }
            None => None,
        };
        let consent = match item.consent.as_deref() {
            None if requester_did == item.recipient => "incomingPending",
            None => "outgoingPending",
            Some("accepted") if acceptance_proof.is_some() => "accepted",
            Some("closed") => "closed",
            Some("expired") => "closed",
            _ => return Err(E::InvalidMaterialization),
        };
        let mut value = json!({
            "requestId": item.body["requestId"],
            "senderDid": item.body["actorDid"],
            "recipientDid": item.body["recipientDid"],
            "firstMessageId": item.body["firstMessageId"],
            "contextHash": item.body["contextHash"],
            "preparationDigest": item.body["preparationDigest"],
            "importUntil": item.body["importUntil"],
            "consent": consent
        });
        if let Some(proof) = acceptance_proof {
            value["acceptanceProof"] = proof;
        }
        let view = crate::chat_protocol::transcript::decode_direct_request_generated_view(
            &serde_json::to_vec(&value).map_err(|_| E::InvalidMaterialization)?,
            "directRequestState",
            false,
        )
        .map_err(|_| E::InvalidMaterialization)?;
        result.insert(item.conversation_id, (item.body, view));
    }

    Ok(result)
}

pub(crate) async fn pending_request_welcomes(
    tx: &mut Transaction<'_, Postgres>,
    user_did: &str,
    device_id: Uuid,
) -> Result<Vec<(Uuid, Vec<u8>, Option<Uuid>)>, super::inventory::InventoryRepositoryError> {
    use super::inventory::InventoryRepositoryError as E;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::{json, Value};
    use sqlx::Row;
    let observed_at = crate::sim_hooks::current_utc();
    let rows=sqlx::query("SELECT p.request_id,p.conversation_id,COALESCE(p.request_entry,(SELECT e.pruned_payload_bytes FROM chat.entries e WHERE e.conversation_id=p.conversation_id AND e.transition_id=p.request_id)) AS request_entry,p.full_welcome,p.full_welcome_sha256,d.provenance FROM chat.direct_request_device_deliveries d JOIN chat.direct_request_publications p USING(request_id) JOIN chat.conversations c ON c.conversation_id=p.conversation_id LEFT JOIN chat.direct_request_welcome_outcomes o ON o.request_id=d.request_id AND o.recipient_did=d.owner_did AND o.recipient_device_id=d.owner_device_id WHERE d.owner_did=$1 AND d.owner_device_id=$2 AND d.import_until>$3 AND o.request_id IS NULL AND c.lifecycle='active' AND c.current_generation=p.generation ORDER BY p.request_id")
        .bind(user_did).bind(device_id).bind(observed_at).fetch_all(&mut **tx).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let request_id: Uuid = row.try_get("request_id")?;
        // The opening entry, or once its ciphertext was pruned its redacted entry:
        // seq and signed coordinates are the same in both.
        let entry: Value = serde_json::from_slice(&row.try_get::<Vec<u8>, _>("request_entry")?)
            .map_err(|_| E::InvalidMaterialization)?;
        let publication = &entry["signedRequest"];
        let provenance: Value = serde_json::from_slice(&row.try_get::<Vec<u8>, _>("provenance")?)
            .map_err(|_| E::InvalidMaterialization)?;
        let view = json!({"$type":"blue.catbird.chat.defs#directRequestWelcomeView","welcomeId":request_id,"conversationId":row.try_get::<Uuid,_>("conversation_id")?,"transitionSeq":entry["seq"],"coordinates":publication["body"]["next"],"status":"pending","opaqueWelcome":STANDARD.encode(row.try_get::<Vec<u8>,_>("full_welcome")?),"sha256":STANDARD.encode(row.try_get::<Vec<u8>,_>("full_welcome_sha256")?),"recipientDid":user_did,"recipientDeviceId":device_id,"provenance":provenance});
        let typed: catbird_server::blue_catbird::chat::get_pending_welcomes::OutputItems =
            crate::chat_protocol::transcript::decode_direct_request_generated_view(
                &serde_json::to_vec(&view).map_err(|_| E::InvalidMaterialization)?,
                "directRequestWelcomeView",
                true,
            )
            .map_err(|_| E::InvalidMaterialization)?;
        items.push((
            request_id,
            serde_json::to_vec(
                &crate::chat_protocol::transcript::direct_request_generated_view_wire(
                    &typed,
                    "directRequestWelcomeView",
                    true,
                )
                .map_err(|_| E::InvalidMaterialization)?,
            )
            .map_err(|_| E::InvalidMaterialization)?,
            None,
        ));
    }
    let inbox_rows = sqlx::query(
        "SELECT delivery_id, request_id, conversation_id, \
                COALESCE(request_entry, redacted_request_entry) AS request_entry, \
                full_welcome, full_welcome_sha256, provenance \
         FROM chat.direct_request_transport_inbox \
         WHERE recipient_did = $1 AND recipient_device_id = $2 \
           AND status = 'pending' \
           AND import_until > $3 \
         ORDER BY request_id",
    )
    .bind(user_did)
    .bind(device_id)
    .bind(observed_at)
    .fetch_all(&mut **tx)
    .await?;
    for row in inbox_rows {
        let request_id: Uuid = row.try_get("request_id")?;
        let entry: Value = serde_json::from_slice(&row.try_get::<Vec<u8>, _>("request_entry")?)
            .map_err(|_| E::InvalidMaterialization)?;
        let publication = &entry["signedRequest"];
        let provenance: Value = serde_json::from_slice(&row.try_get::<Vec<u8>, _>("provenance")?)
            .map_err(|_| E::InvalidMaterialization)?;
        let view = json!({"$type":"blue.catbird.chat.defs#directRequestWelcomeView","welcomeId":request_id,"conversationId":row.try_get::<Uuid,_>("conversation_id")?,"transitionSeq":entry["seq"],"coordinates":publication["body"]["next"],"status":"pending","opaqueWelcome":STANDARD.encode(row.try_get::<Vec<u8>,_>("full_welcome")?),"sha256":STANDARD.encode(row.try_get::<Vec<u8>,_>("full_welcome_sha256")?),"recipientDid":user_did,"recipientDeviceId":device_id,"provenance":provenance});
        let typed: catbird_server::blue_catbird::chat::get_pending_welcomes::OutputItems =
            crate::chat_protocol::transcript::decode_direct_request_generated_view(
                &serde_json::to_vec(&view).map_err(|_| E::InvalidMaterialization)?,
                "directRequestWelcomeView",
                true,
            )
            .map_err(|_| E::InvalidMaterialization)?;
        items.push((
            request_id,
            serde_json::to_vec(
                &crate::chat_protocol::transcript::direct_request_generated_view_wire(
                    &typed,
                    "directRequestWelcomeView",
                    true,
                )
                .map_err(|_| E::InvalidMaterialization)?,
            )
            .map_err(|_| E::InvalidMaterialization)?,
            Some(row.try_get("delivery_id")?),
        ));
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_creator_and_recipient_cannot_bypass_first_message_limit() {
        use SignedMutationKind::*;
        for kind in [
            ApplicationSend,
            Typing,
            BlobUploadPreparation,
            BlobDeletion,
            CommitTransition,
            PolicyTransition,
            ParticipantAcceptance,
            MetadataTransition,
            ResetRequest,
            ResetActivation,
            LeafRecoveryRequest,
            LeafRecoveryFulfillment,
        ] {
            assert!(!allowed_while_pending(kind), "{kind:?}");
        }
        for kind in [ConversationClose, WelcomeAcknowledgement, WelcomeRejection] {
            assert!(allowed_while_pending(kind), "{kind:?}");
        }
    }
}
