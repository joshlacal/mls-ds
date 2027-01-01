//! What this home may store from a remote sequencer's `redeemInviteLink`
//! answer. Every fact is bound to the redemption the member signed, and a join
//! must carry its control entry with the member's signature and the
//! sequencer's receipt.
//!
//! An `alreadyParticipant` answer must name the redeemed conversation, and a
//! `joinRequested` answer its conversation, link and redemption digest.

use chrono::{DateTime, Utc};

use super::*;
use crate::chat_protocol::transcript::{
    decode_and_verify_control_entry, decode_canonical_signed_mutation, ControlEntryKind,
};
use crate::federation::receipt::{control_receipt_input, verify_control_receipt};

/// The redemption this home relayed.
pub(crate) struct RelayedRedemption<'a> {
    pub(crate) sequencer_did: &'a str,
    pub(crate) conversation_id: Uuid,
    pub(crate) invite_link_id: Option<Uuid>,
    /// The exact signed request bytes the member submitted.
    pub(crate) signed_request: &'a [u8],
    /// The member's device key that signed them.
    pub(crate) signing_key: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RedemptionReply {
    Joined {
        seq: i64,
        entry_id: Uuid,
    },
    AlreadyParticipant,
    JoinRequested {
        join_request_id: Uuid,
        requested_at: Option<DateTime<Utc>>,
        expires_at: Option<DateTime<Utc>>,
    },
}

/// The sequencer's answer does not prove what it claims.
fn unproven(reason: &str) -> GroupRelayError {
    tracing::warn!(reason, "remote redemption answer refused");
    GroupRelayError::Rejected(crate::chat_protocol::error::ChatProtocolErrorCode::NotAuthorized)
}

fn uuid_at(value: &Value, path: &str) -> Option<Uuid> {
    Uuid::parse_str(value.pointer(path)?.as_str()?).ok()
}

fn time_at(value: &Value, path: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value.pointer(path)?.as_str()?)
        .ok()
        .map(|time| time.with_timezone(&Utc))
}

/// Check `reply` against `redemption`. A receipt key that could not be resolved
/// now is retryable; anything the answer fails to prove is a refusal.
pub(crate) async fn verify_redemption_reply(
    resolver: &crate::federation::DsResolver,
    redemption: &RelayedRedemption<'_>,
    reply: &Value,
) -> Result<RedemptionReply, GroupRelayError> {
    if uuid_at(reply, "/conversationId") != Some(redemption.conversation_id) {
        return Err(unproven("conversationId is not the redeemed conversation"));
    }
    match reply.get("outcome").and_then(Value::as_str) {
        Some("joinedAwaitingLeaf") => verify_joined(resolver, redemption, reply).await,
        Some("alreadyParticipant") => Ok(RedemptionReply::AlreadyParticipant),
        Some("joinRequested") => verify_join_requested(redemption, reply),
        _ => Err(unproven("unknown outcome")),
    }
}

fn relayed_digest(redemption: &RelayedRedemption<'_>) -> Result<[u8; 32], GroupRelayError> {
    decode_canonical_signed_mutation(redemption.signed_request)
        .map(|signed| *signed.request_digest())
        .map_err(|error| GroupRelayError::Internal(error.to_string()))
}

async fn verify_joined(
    resolver: &crate::federation::DsResolver,
    redemption: &RelayedRedemption<'_>,
    reply: &Value,
) -> Result<RedemptionReply, GroupRelayError> {
    let entry = reply
        .get("entry")
        .filter(|entry| entry.is_object())
        .ok_or_else(|| unproven("a join has no entry"))?;
    let bytes =
        serde_json::to_vec(entry).map_err(|error| GroupRelayError::Internal(error.to_string()))?;
    let verified = decode_and_verify_control_entry(&bytes, redemption.signing_key)
        .map_err(|_| unproven("the join entry does not verify"))?;
    if verified.kind() != ControlEntryKind::InviteLinkRedemption
        || verified.conversation_id().as_bytes() != redemption.conversation_id.as_bytes()
        || *verified.mutation().request_digest() != relayed_digest(redemption)?
    {
        return Err(unproven("the join entry is not for this redemption"));
    }

    let sequencer = crate::identity::canonical_did(redemption.sequencer_did);
    let receipt = &entry["sequencerReceipt"];
    let key_id = receipt["kid"]
        .as_str()
        .ok_or_else(|| unproven("the join receipt has no kid"))?;
    let key = resolver
        .resolve_i13_receipt_key(sequencer, key_id)
        .await
        .map_err(GroupRelayError::from_local)?;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key)
        .map_err(|_| unproven("the sequencer receipt key is not P-256"))?;
    let input = control_receipt_input(&verified)
        .map_err(|_| unproven("the join entry has no receipt input"))?;
    verify_control_receipt(receipt, &key, sequencer, &input, &entry["next"])
        .map_err(|_| unproven("the join receipt does not verify"))?;

    let seq = i64::try_from(verified.seq())
        .map_err(|_| unproven("the join entry sequence is out of range"))?;
    Ok(RedemptionReply::Joined {
        seq,
        entry_id: Uuid::from_bytes(*verified.entry_id().as_bytes()),
    })
}

fn verify_join_requested(
    redemption: &RelayedRedemption<'_>,
    reply: &Value,
) -> Result<RedemptionReply, GroupRelayError> {
    let digest = reply
        .pointer("/joinRequest/redemptionDigest/$bytes")
        .and_then(Value::as_str)
        .and_then(|encoded| STANDARD.decode(encoded).ok());
    if uuid_at(reply, "/joinRequest/conversationId") != Some(redemption.conversation_id)
        || uuid_at(reply, "/joinRequest/inviteLinkId") != redemption.invite_link_id
        || digest.as_deref() != Some(relayed_digest(redemption)?.as_slice())
    {
        return Err(unproven("the join request is not for this redemption"));
    }
    Ok(RedemptionReply::JoinRequested {
        join_request_id: uuid_at(reply, "/joinRequest/joinRequestId")
            .ok_or_else(|| unproven("the join request has no id"))?,
        requested_at: time_at(reply, "/joinRequest/requestedAt"),
        expires_at: time_at(reply, "/joinRequest/expiresAt"),
    })
}
