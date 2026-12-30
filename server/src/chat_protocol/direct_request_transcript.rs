//! Strict protocol-two direct-request transcripts.
//!
//! Shared codec items are re-exported from [`catbird_chat_protocol::direct_request`].
//! Server-only DTO presentation, endpoint `$bytes` wrapping, and I13 helpers
//! remain in this module.

pub use catbird_chat_protocol::direct_request::*;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

fn error(value: impl std::fmt::Display) -> DirectRequestTranscriptError {
    DirectRequestTranscriptError(value.to_string())
}
type Result<T> = std::result::Result<T, DirectRequestTranscriptError>;

fn read_definition(name: &str) -> Result<&'static Value> {
    catbird_chat_protocol::contract::definition(name).map_err(error)
}

fn strict_document(raw: &[u8]) -> Result<()> {
    catbird_chat_protocol::strict_json::decode_strict_json(raw).map_err(error)?;
    Ok(())
}

/// Verify the independent I13 proof and its exact sender-signed opening binding.
/// The signed publication outcome also authenticates the receipt's generation.
pub fn verify_direct_request_opening_receipt(
    publication: &VerifiedDirectRequest,
    entry: &Value,
    outcome: &VerifiedDirectRequest,
    sequencer_did: &str,
    receipt_public_key: &[u8],
) -> Result<()> {
    if publication.kind() != DirectRequestKind::Publish
        || outcome.kind() != DirectRequestKind::Outcome
    {
        return Err(error("opening proof kind"));
    }
    let entry = normalize_read_presentation(
        &serde_json::to_vec(entry).map_err(error)?,
        "directRequestEntry",
        true,
    )?;
    let body = publication.body();
    let published = &outcome.body()["receipt"];
    let receipt = &entry["sequencerReceipt"];
    let instant = chrono::DateTime::parse_from_rfc3339(
        entry["receivedAt"]
            .as_str()
            .ok_or_else(|| error("opening receivedAt"))?,
    )
    .map_err(error)?;
    if published["$type"] != "blue.catbird.chat.defs#directRequestPublishedReceipt"
        || published["sequencerReceipt"] != *receipt
        || entry["publicationReceipt"]["body"] != *outcome.body()
        || entry["publicationReceipt"]["signature"] != STANDARD.encode(outcome.signature())
        || published["preparationRequestDigest"] != body["preparationRequestDigest"]
        || published["requestKind"] != "publish"
        || published["coordinates"] != body["next"]
        || published["requestId"] != body["requestId"]
        || published["requestDigest"] != STANDARD.encode(publication.request_digest())
        || published["conversationId"] != body["conversationId"]
        || published["firstMessageId"] != body["firstMessageId"]
        || published["actorDid"] != body["actorDid"]
        || published["actorDeviceId"] != body["actorDeviceId"]
        || published["actorKeyId"] != body["keyId"]
        || published["authGeneration"] != body["authGeneration"]
        || published["recordedAt"] != entry["receivedAt"]
        || entry["conversationId"] != body["conversationId"]
        || entry["entryId"] != body["firstMessageId"]
        || entry["signedRequest"]["body"] != *publication.body()
        || entry["signedRequest"]["signature"] != STANDARD.encode(publication.signature())
        || receipt["conversationId"] != entry["conversationId"]
        || receipt["entryId"] != entry["entryId"]
        || receipt["seq"] != entry["seq"]
        || receipt["groupId"] != body["next"]["groupId"]
        || receipt["epoch"] != body["next"]["epoch"]
        || receipt["generation"] != body["next"]["generation"]
        || receipt["senderDid"] != body["actorDid"]
        || receipt["senderDeviceId"] != body["actorDeviceId"]
        || receipt["archiveCommitment"] != body["archiveCommitment"]
        || receipt["issuedAtMs"].as_i64() != Some(instant.timestamp_millis())
        || receipt["sequencerDid"].as_str() != Some(sequencer_did)
        || outcome.body()["authorityDid"].as_str() != Some(sequencer_did)
    {
        return Err(error("opening sequencer receipt binding"));
    }
    let text = |field: &str| receipt[field].as_str().ok_or_else(|| error("receipt text"));
    let binary = |field: &str| STANDARD.decode(text(field)?).map_err(error);
    let number = |field: &str| {
        receipt[field]
            .as_u64()
            .ok_or_else(|| error("receipt integer"))
    };
    let signed = labyrinth_protocol::receipt::SignedSequencerReceipt {
        payload: labyrinth_protocol::receipt::SequencerReceiptPayload {
            sequencer_did: text("sequencerDid")?.to_owned(),
            conversation_id: text("conversationId")?.to_owned(),
            group_id: binary("groupId")?,
            epoch: number("epoch")?,
            sender_device_did_url: format!("{}#{}", text("senderDid")?, text("senderDeviceId")?),
            entry_id: text("entryId")?.to_owned(),
            archive_commitment: binary("archiveCommitment")?
                .try_into()
                .map_err(|_| error("commitment length"))?,
            seq: number("seq")?,
            issued_at_ms: instant.timestamp_millis(),
        },
        key_id: text("kid")?.to_owned(),
        signature: binary("signature")?
            .try_into()
            .map_err(|_| error("receipt signature length"))?,
    };
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(receipt_public_key).map_err(error)?;
    labyrinth_protocol::receipt::verify_sequencer_receipt(&key, sequencer_did, &signed)
        .map_err(error)
}

#[cfg(test)]
pub(crate) fn signed_opening_entry_for_test(
    publication: &Value,
    seq: u64,
    received_at: &str,
) -> Value {
    use p256::ecdsa::signature::Signer;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    let body = &publication["body"];
    let authority = "did:web:chat.catbird.blue";
    let outcome_key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
    let i13_key = p256::ecdsa::SigningKey::from_slice(&[11; 32]).unwrap();
    let group = STANDARD
        .decode(body["next"]["groupId"].as_str().unwrap())
        .unwrap();
    let commitment: [u8; 32] = STANDARD
        .decode(body["archiveCommitment"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signed = labyrinth_protocol::receipt::sign_sequencer_receipt(
        &i13_key,
        &labyrinth_protocol::receipt::expected_receipt_key_id(authority),
        &labyrinth_protocol::receipt::SequencerReceiptPayload {
            sequencer_did: authority.into(),
            conversation_id: body["conversationId"].as_str().unwrap().into(),
            group_id: group,
            epoch: body["next"]["epoch"].as_u64().unwrap(),
            sender_device_did_url: format!(
                "{}#{}",
                body["actorDid"].as_str().unwrap(),
                body["actorDeviceId"].as_str().unwrap()
            ),
            entry_id: body["firstMessageId"].as_str().unwrap().into(),
            archive_commitment: commitment,
            seq,
            issued_at_ms: chrono::DateTime::parse_from_rfc3339(received_at)
                .unwrap()
                .timestamp_millis(),
        },
    )
    .unwrap();
    let receipt = json!({"conversationId":signed.payload.conversation_id,"generation":body["next"]["generation"],"groupId":STANDARD.encode(&signed.payload.group_id),"epoch":signed.payload.epoch,"entryId":signed.payload.entry_id,"seq":signed.payload.seq,"senderDid":body["actorDid"],"senderDeviceId":body["actorDeviceId"],"archiveCommitment":STANDARD.encode(signed.payload.archive_commitment),"issuedAtMs":signed.payload.issued_at_ms,"sequencerDid":signed.payload.sequencer_did,"kid":signed.key_id,"signature":STANDARD.encode(signed.signature)});
    let digest = Sha256::digest(
        direct_request_signing_bytes(
            DirectRequestKind::Publish,
            &serde_json::to_vec(body).unwrap(),
        )
        .unwrap(),
    );
    let key_id = direct_request_receipt_key_id(
        outcome_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes(),
    )
    .unwrap();
    let outcome = json!({"$type":"blue.catbird.chat.defs#directRequestReceiptBody","signatureDomain":"CATBIRD-DIRECT-REQUEST-OUTCOME\u{0}","protocolVersion":"2","authorityDid":authority,"keyId":key_id,"receipt":{"$type":"blue.catbird.chat.defs#directRequestPublishedReceipt","requestId":body["requestId"],"requestDigest":STANDARD.encode(digest),"recordedAt":received_at,"conversationId":body["conversationId"],"firstMessageId":body["firstMessageId"],"coordinates":body["next"],"preparationRequestDigest":body["preparationRequestDigest"],"actorDid":body["actorDid"],"actorDeviceId":body["actorDeviceId"],"actorKeyId":body["keyId"],"authGeneration":body["authGeneration"],"requestKind":"publish","sequencerReceipt":receipt}});
    let bytes = direct_request_signing_bytes(
        DirectRequestKind::Outcome,
        &serde_json::to_vec(&outcome).unwrap(),
    )
    .unwrap();
    let signature: p256::ecdsa::Signature = outcome_key.sign(&bytes);
    let signature = signature.normalize_s().unwrap_or(signature);
    let outcome = json!({"$type":"blue.catbird.chat.defs#signedDirectRequestReceipt","body":outcome,"signature":STANDARD.encode(signature.to_bytes())});
    json!({"$type":"blue.catbird.chat.defs#directRequestEntry","entryId":body["firstMessageId"],"conversationId":body["conversationId"],"seq":seq,"signedRequest":publication,"receivedAt":received_at,"sequencerReceipt":receipt,"publicationReceipt":outcome})
}

/// Convert schema-declared bytes fields of a `blue.catbird.chat.defs`
/// definition to `{"$bytes": <canonical-base64>}` objects, as required by the
/// lexicon and generated DTOs. Read-time only: retained signed bytes are never
/// rewritten. Existing `$bytes` objects are kept, so this is idempotent.
pub fn present_read_presentation(name: &str, value: &mut Value) -> Result<()> {
    present_read_schema(read_definition(name)?, value, 0)
}

macro_rules! endpoint_lexicons {
    ($($name:literal),+ $(,)?) => {
        [$((
            concat!("blue.catbird.chat.", $name),
            include_str!(concat!("../../../lexicon/blue/catbird/chat/blue.catbird.chat.", $name, ".json")),
        )),+]
    };
}

/// Every chat endpoint whose output (or subscription message) schema reaches a
/// bytes field.
pub(super) fn endpoint_output_schema(nsid: &str) -> Option<&'static Value> {
    static SCHEMAS: std::sync::OnceLock<std::collections::HashMap<&'static str, Value>> =
        std::sync::OnceLock::new();
    SCHEMAS
        .get_or_init(|| {
            endpoint_lexicons![
                "acceptConversation",
                "acknowledgeEntries",
                "acknowledgeWelcome",
                "activateReset",
                "approveDevice",
                "authFull",
                "cancelDirectRequestPreparation",
                "cancelLeafRecovery",
                "cancelLeave",
                "closeConversation",
                "createConversation",
                "createInviteLink",
                "deleteAccountData",
                "enrollDevice",
                "getConversationState",
                "getConversations",
                "getDeviceKey",
                "getDevices",
                "getDirectRequestOutcome",
                "getEntries",
                "getInviteLinkPreview",
                "getLeafRecoveryInbox",
                "getOwnDevices",
                "getPendingWelcomes",
                "getSubscriptionTicket",
                "listInviteLinks",
                "listJoinRequests",
                "listOwnJoinRequests",
                "prepareDirectRequest",
                "publishDirectRequest",
                "publishDirectRequestKeys",
                "publishTyping",
                "redeemInviteLink",
                "registerPushGateway",
                "rejectWelcome",
                "relaySpaceCredential",
                "relaySpaceRead",
                "replenishKeyPackages",
                "requestLeafRecovery",
                "requestLeave",
                "requestReset",
                "resolveJoinRequest",
                "revokeDevice",
                "revokeInviteLink",
                "sendMessage",
                "submitTransition",
                "subscribeEvents",
                "withdrawJoinRequest",
            ]
            .into_iter()
            .map(|(nsid, raw)| {
                let mut doc: Value = serde_json::from_str(raw).expect("embedded chat lexicon");
                let main = doc["defs"]["main"].take();
                let schema = match main["output"]["schema"].is_null() {
                    true => main["message"]["schema"].clone(),
                    false => main["output"]["schema"].clone(),
                };
                (nsid, schema)
            })
            .collect()
        })
        .get(nsid)
}

/// Present a successful endpoint output with lexicon `{"$bytes"}` byte fields.
/// Endpoints without bytes in their output are returned unchanged.
pub fn present_endpoint_output(nsid: &str, raw: Vec<u8>) -> Result<Vec<u8>> {
    let Some(schema) = endpoint_output_schema(nsid) else {
        return Ok(raw);
    };
    let mut value: Value = serde_json::from_slice(&raw).map_err(error)?;
    present_read_schema(schema, &mut value, 0)?;
    serde_json::to_vec(&value).map_err(error)
}

/// Endpoint lexicons reference `blue.catbird.chat.defs#x`; defs use `#x`.
pub(super) fn read_ref_name(reference: &str) -> Option<&str> {
    reference
        .strip_prefix("blue.catbird.chat.defs")
        .unwrap_or(reference)
        .strip_prefix('#')
}

fn present_read_schema(schema: &Value, value: &mut Value, depth: usize) -> Result<()> {
    if depth > 128 {
        return Err(error("read presentation nesting cap"));
    }
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema["ref"]
                .as_str()
                .and_then(read_ref_name)
                .ok_or_else(|| error("unsupported read schema reference"))?;
            present_read_schema(read_definition(name)?, value, depth + 1)?;
        }
        Some("bytes") => {
            if let Some(encoded) = value.as_str() {
                let bytes = STANDARD.decode(encoded).map_err(error)?;
                if STANDARD.encode(&bytes) != encoded {
                    return Err(error("noncanonical bytes presentation"));
                }
                *value = serde_json::json!({ "$bytes": encoded });
            } else if let Some(encoded) = value.get_mut("$bytes") {
                let text = encoded
                    .as_str()
                    .ok_or_else(|| error("invalid bytes presentation"))?;
                *encoded = Value::String(
                    catbird_server::atproto_conv::padded_chat_bytes(text).map_err(error)?,
                );
            }
        }
        Some("object") => {
            if let Some(object) = value.as_object_mut() {
                let properties = schema["properties"]
                    .as_object()
                    .ok_or_else(|| error("invalid object schema"))?;
                for (field, value) in object {
                    if let Some(property) = properties.get(field) {
                        present_read_schema(property, value, depth + 1)?;
                    }
                }
            }
        }
        Some("array") => {
            if let Some(values) = value.as_array_mut() {
                for value in values {
                    present_read_schema(&schema["items"], value, depth + 1)?;
                }
            }
        }
        Some("union") => {
            if let Some(type_str) = value.get("$type").and_then(Value::as_str) {
                let name = type_str
                    .strip_prefix("blue.catbird.chat.defs#")
                    .ok_or_else(|| error("invalid read union tag"))?;
                let allowed = schema["refs"]
                    .as_array()
                    .ok_or_else(|| error("invalid union schema"))?
                    .iter()
                    .any(|r| r.as_str().and_then(read_ref_name) == Some(name));
                if !allowed {
                    return Err(error("unknown read union tag"));
                }
                present_read_schema(read_definition(name)?, value, depth + 1)?;
            }
        }
        Some("string" | "integer" | "boolean") => {}
        _ => return Err(error("unsupported read schema type")),
    }
    Ok(())
}

/// Validate a stored acceptance entry while keeping the I13 receipt outside the
/// legacy entry whose hash the acceptance-commit receipt signed.
pub fn normalize_direct_request_acceptance_entry_with_i13(
    value: &Value,
) -> Result<(Value, Option<Value>)> {
    let mut entry = value.clone();
    let fields = entry
        .as_object_mut()
        .ok_or_else(|| error("acceptance entry"))?;
    fields.remove("$type");
    let receipt = fields.remove("sequencerReceipt");
    if receipt.as_ref().is_some_and(|value| !value.is_object()) {
        return Err(error("acceptance sequencer receipt"));
    }
    let entry = normalize_read_presentation(
        &serde_json::to_vec(&entry).map_err(error)?,
        "directRequestAcceptanceEntry",
        false,
    )?;
    let receipt = receipt
        .map(|receipt| {
            normalize_read_presentation(
                &serde_json::to_vec(&receipt).map_err(error)?,
                "sequencerReceipt",
                false,
            )
        })
        .transpose()?;
    Ok((entry, receipt))
}

/// Validate a stored receipt-bearing proof as two closed contracts. The I13
/// extension is not part of the legacy acceptance-entry inclusion hash.
pub fn normalize_direct_request_acceptance_proof_with_i13(
    value: &Value,
) -> Result<(Value, Option<Value>)> {
    let mut proof = value.clone();
    let (entry, receipt) = normalize_direct_request_acceptance_entry_with_i13(&proof["entry"])?;
    proof["entry"] = entry;
    let proof = normalize_read_presentation(
        &serde_json::to_vec(&proof).map_err(error)?,
        "directRequestAcceptanceProof",
        false,
    )?;
    Ok((proof, receipt))
}

/// Verify the unchanged legacy proof against an explicit trusted authority,
/// then restore its separately validated I13 receipt for read presentation.
pub fn verify_received_direct_request_acceptance_proof_with_i13_for_authority(
    expected_authority: &str,
    raw_proof: &[u8],
    trusted_authority_key: &[u8],
    recipient_device_key: &[u8],
) -> Result<Value> {
    strict_document(raw_proof)?;
    let presented: Value = serde_json::from_slice(raw_proof).map_err(error)?;
    let (legacy, receipt) = normalize_direct_request_acceptance_proof_with_i13(&presented)?;
    let mut verified = verify_direct_request_acceptance_proof_for_authority(
        expected_authority,
        &serde_json::to_vec(&legacy).map_err(error)?,
        trusted_authority_key,
        recipient_device_key,
    )?;
    if let Some(receipt) = receipt {
        verified["entry"]["sequencerReceipt"] = receipt;
    }
    Ok(verified)
}

/// Verify the unchanged legacy proof against the canonical authority, then
/// restore its separately validated I13 receipt for read presentation.
pub fn verify_received_direct_request_acceptance_proof_with_i13(
    raw_proof: &[u8],
    trusted_authority_key: &[u8],
    recipient_device_key: &[u8],
) -> Result<Value> {
    verify_received_direct_request_acceptance_proof_with_i13_for_authority(
        CANONICAL_DIRECT_REQUEST_AUTHORITY,
        raw_proof,
        trusted_authority_key,
        recipient_device_key,
    )
}

#[cfg(test)]
mod server_direct_request_tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use sha2::{Digest, Sha256};

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/direct_request_vectors.json"
        ))
        .unwrap()
    }

    fn body(kind: DirectRequestKind) -> Value {
        vectors()["signed"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == format!("{kind:?}"))
            .unwrap()["body"]
            .clone()
    }

    fn signed(kind: DirectRequestKind, mut body: Value) -> (Value, Vec<u8>) {
        let device = SigningKey::from_bytes(&[7; 32]);
        let authority = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let is_receipt = matches!(
            kind,
            DirectRequestKind::Outcome | DirectRequestKind::AcceptanceCommit
        );
        let public = if is_receipt {
            authority
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .to_vec()
        } else {
            device.verifying_key().as_bytes().to_vec()
        };
        body["keyId"] = json!(if is_receipt {
            direct_request_receipt_key_id(&public).unwrap()
        } else {
            URL_SAFE_NO_PAD.encode(Sha256::digest(&public))
        });
        let bytes =
            direct_request_signing_bytes(kind, &serde_json::to_vec(&body).unwrap()).unwrap();
        let signature = if is_receipt {
            let signature: p256::ecdsa::Signature =
                p256::ecdsa::signature::Signer::sign(&authority, &bytes);
            STANDARD.encode(signature.normalize_s().unwrap_or(signature).to_bytes())
        } else {
            STANDARD.encode(device.sign(&bytes).to_bytes())
        };
        (json!({"body": body, "signature": signature}), public)
    }

    #[test]
    fn c33_opening_receipt_and_v2_introduction_envelope_match_vectors() {
        let fixture = vectors();
        let oracle = &fixture["openingArchiveFixture"];
        let nonce: [u8; 32] = STANDARD
            .decode(oracle["frameNonceBase64"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let expected_frame = oracle["canonicalPayloadUtf8"].as_str().unwrap().as_bytes();
        let payload: Value = serde_json::from_slice(expected_frame).unwrap();
        let (plaintext, opening) = encode_direct_request_introduction(
            &serde_json::to_vec(&json!({"text": payload["text"]})).unwrap(),
            &nonce,
        )
        .unwrap();
        assert_eq!(opening.canonical_payload_bytes, expected_frame);
        assert_eq!(
            opening.archive_commitment,
            labyrinth_protocol::receipt::compute_archive_commitment(&nonce, expected_frame)
        );
        assert_eq!(decode_direct_request_opening(&plaintext).unwrap(), opening);

        let (publication, pub_key) =
            signed(DirectRequestKind::Publish, body(DirectRequestKind::Publish));
        let verified = verify_signed_request(
            DirectRequestKind::Publish,
            &serde_json::to_vec(&publication).unwrap(),
            &pub_key,
        )
        .unwrap();
        let entry = signed_opening_entry_for_test(&publication, 1, "2026-09-19T12:00:00.000Z");
        let receipt_key = STANDARD
            .decode(oracle["sequencerPublicKeyBase64"].as_str().unwrap())
            .unwrap();
        let outcome_key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let outcome = verify_signed_request(
            DirectRequestKind::Outcome,
            &serde_json::to_vec(&entry["publicationReceipt"]).unwrap(),
            outcome_key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes(),
        )
        .unwrap();
        let authority = "did:web:chat.catbird.blue";
        verify_direct_request_opening_receipt(&verified, &entry, &outcome, authority, &receipt_key)
            .unwrap();
        let mut presented = entry.clone();
        present_read_presentation("directRequestEntry", &mut presented).unwrap();
        verify_direct_request_opening_receipt(
            &verified,
            &presented,
            &outcome,
            authority,
            &receipt_key,
        )
        .unwrap();
    }

    #[test]
    fn acceptance_proof_with_i13_and_generated_view_round_trip() {
        let mut consent = body(DirectRequestKind::Accept);
        consent["next"]["stateVersion"] =
            json!(consent["prior"]["stateVersion"].as_u64().unwrap() + 1);
        let (acceptance, recipient) = signed(DirectRequestKind::Accept, consent);
        let checked = verify_signed_request(
            DirectRequestKind::Accept,
            &serde_json::to_vec(&acceptance).unwrap(),
            &recipient,
        )
        .unwrap();
        let entry = json!({"entryId":"12345678-1234-4234-8234-123456789abc","conversationId":checked.body()["prior"]["conversationId"],"seq":1,"signedRequest":acceptance,"receivedAt":"2026-09-19T12:00:00.000Z"});
        let mut receipt = body(DirectRequestKind::AcceptanceCommit);
        for field in ["requestId", "prior", "next"] {
            receipt[field] = checked.body()[field].clone();
        }
        receipt["acceptanceDigest"] = json!(STANDARD.encode(checked.request_digest()));
        receipt["entryHash"] = json!(STANDARD.encode(
            direct_request_acceptance_entry_hash(&serde_json::to_vec(&entry).unwrap()).unwrap()
        ));
        let (receipt, authority) = signed(DirectRequestKind::AcceptanceCommit, receipt);
        let bare = json!({"entry": entry, "receipt": receipt});
        let expected = verify_direct_request_acceptance_proof(
            &serde_json::to_vec(&bare).unwrap(),
            &authority,
            &recipient,
        )
        .unwrap();
        let i13 = json!({
            "archiveCommitment": STANDARD.encode(checked.request_digest()),
            "conversationId": checked.body()["prior"]["conversationId"],
            "entryId": bare["entry"]["entryId"],
            "epoch": checked.body()["next"]["epoch"],
            "generation": checked.body()["next"]["generation"],
            "groupId": checked.body()["next"]["groupId"],
            "issuedAtMs": 1_758_283_200_000_i64,
            "kid": "did:web:chat.catbird.blue#mls-receipt-1",
            "senderDeviceId": checked.body()["actorDeviceId"],
            "senderDid": checked.body()["actorDid"],
            "seq": 1,
            "sequencerDid": "did:web:chat.catbird.blue",
            "signature": STANDARD.encode([0_u8; 64]),
        });
        let mut extended = bare.clone();
        extended["entry"]["sequencerReceipt"] = i13.clone();
        assert!(verify_direct_request_acceptance_proof(
            &serde_json::to_vec(&extended).unwrap(),
            &authority,
            &recipient
        )
        .is_err());
        let mut verified = verify_received_direct_request_acceptance_proof_with_i13(
            &serde_json::to_vec(&extended).unwrap(),
            &authority,
            &recipient,
        )
        .unwrap();
        assert_eq!(
            verified["entry"]
                .as_object_mut()
                .unwrap()
                .remove("sequencerReceipt"),
            Some(i13)
        );
        assert_eq!(verified, expected);
        let state = json!({
            "acceptanceProof": extended.clone(),
            "consent": "accepted",
            "contextHash": STANDARD.encode([1_u8; 32]),
            "firstMessageId": "22345678-1234-4234-8234-123456789abc",
            "importUntil": "2026-09-19T12:00:00.000Z",
            "preparationDigest": STANDARD.encode([2_u8; 32]),
            "recipientDid": checked.body()["actorDid"],
            "requestId": checked.body()["requestId"],
            "senderDid": checked.body()["actorDid"],
        });
        let _: catbird_server::blue_catbird::chat::DirectRequestState =
            crate::chat_protocol::transcript::decode_direct_request_generated_view(
                &serde_json::to_vec(&state).unwrap(),
                "directRequestState",
                false,
            )
            .unwrap();

        extended["entry"]["sequencerReceipt"]["unknown"] = json!(true);
        assert!(verify_received_direct_request_acceptance_proof_with_i13(
            &serde_json::to_vec(&extended).unwrap(),
            &authority,
            &recipient,
        )
        .is_err());
    }

    #[test]
    fn acceptance_proof_with_i13_for_authority_enforces_expected_authority() {
        let authority_did = "did:web:node-a.chat.catbird.blue";
        let mut consent = body(DirectRequestKind::Accept);
        consent["next"]["stateVersion"] =
            json!(consent["prior"]["stateVersion"].as_u64().unwrap() + 1);
        let (acceptance, recipient) = signed(DirectRequestKind::Accept, consent);
        let checked = verify_signed_request(
            DirectRequestKind::Accept,
            &serde_json::to_vec(&acceptance).unwrap(),
            &recipient,
        )
        .unwrap();
        let entry = json!({"entryId":"12345678-1234-4234-8234-123456789abc","conversationId":checked.body()["prior"]["conversationId"],"seq":1,"signedRequest":acceptance,"receivedAt":"2026-09-19T12:00:00.000Z"});
        let mut receipt_body = body(DirectRequestKind::AcceptanceCommit);
        for field in ["requestId", "prior", "next"] {
            receipt_body[field] = checked.body()[field].clone();
        }
        receipt_body["authorityDid"] = json!(authority_did);
        receipt_body["acceptanceDigest"] = json!(STANDARD.encode(checked.request_digest()));
        receipt_body["entryHash"] = json!(STANDARD.encode(
            direct_request_acceptance_entry_hash(&serde_json::to_vec(&entry).unwrap()).unwrap()
        ));
        let authority_key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let authority_pub = authority_key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        receipt_body["keyId"] =
            json!(
                direct_request_receipt_key_id_for_authority(authority_did, &authority_pub).unwrap()
            );
        let bytes = direct_request_signing_bytes(
            DirectRequestKind::AcceptanceCommit,
            &serde_json::to_vec(&receipt_body).unwrap(),
        )
        .unwrap();
        let signature: p256::ecdsa::Signature =
            p256::ecdsa::signature::Signer::sign(&authority_key, &bytes);
        let signature = signature.normalize_s().unwrap_or(signature);
        let receipt = json!({
            "body": receipt_body,
            "signature": STANDARD.encode(signature.to_bytes()),
        });
        let i13 = json!({
            "archiveCommitment": STANDARD.encode(checked.request_digest()),
            "conversationId": checked.body()["prior"]["conversationId"],
            "entryId": entry["entryId"],
            "epoch": checked.body()["next"]["epoch"],
            "generation": checked.body()["next"]["generation"],
            "groupId": checked.body()["next"]["groupId"],
            "issuedAtMs": 1_758_283_200_000_i64,
            "kid": format!("{authority_did}#mls-receipt-1"),
            "senderDeviceId": checked.body()["actorDeviceId"],
            "senderDid": checked.body()["actorDid"],
            "seq": 1,
            "sequencerDid": authority_did,
            "signature": STANDARD.encode([0_u8; 64]),
        });
        let mut extended = json!({"entry": entry, "receipt": receipt});
        extended["entry"]["sequencerReceipt"] = i13;
        let raw = serde_json::to_vec(&extended).unwrap();

        // Explicit authority succeeds
        let verified = verify_received_direct_request_acceptance_proof_with_i13_for_authority(
            authority_did,
            &raw,
            &authority_pub,
            &recipient,
        )
        .unwrap();
        assert_eq!(verified["receipt"]["body"]["authorityDid"], authority_did);

        // Canonical default rejects non-canonical authority
        assert!(verify_received_direct_request_acceptance_proof_with_i13(
            &raw,
            &authority_pub,
            &recipient,
        )
        .is_err());

        // Wrong expected authority is rejected
        assert!(
            verify_received_direct_request_acceptance_proof_with_i13_for_authority(
                "did:web:node-b.chat.catbird.blue",
                &raw,
                &authority_pub,
                &recipient,
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod receipt_rotation_tests {
    use super::*;
    use serde_json::json;

    fn method_for_authority(authority: &str, key: &p256::ecdsa::SigningKey) -> Value {
        let point = key.verifying_key().to_encoded_point(true);
        let mut multikey = vec![0x80, 0x24];
        multikey.extend_from_slice(point.as_bytes());
        json!({
            "id": direct_request_receipt_key_id_for_authority(authority, point.as_bytes()).unwrap(),
            "controller": authority,
            "type": "Multikey",
            "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, multikey)
        })
    }

    fn method(key: &p256::ecdsa::SigningKey) -> Value {
        method_for_authority("did:web:chat.catbird.blue", key)
    }

    #[test]
    fn rotation_retains_old_method_and_rejects_untrusted_shapes() {
        let old = p256::ecdsa::SigningKey::from_slice(&[8; 32]).unwrap();
        let new = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
        let old_method = method(&old);
        let new_method = method(&new);
        let id = old_method["id"].as_str().unwrap();
        let mut doc = json!({
            "id": "did:web:chat.catbird.blue",
            "verificationMethod": [old_method, new_method]
        });
        assert_eq!(
            resolve_direct_request_receipt_key(&serde_json::to_vec(&doc).unwrap(), id).unwrap(),
            old.verifying_key().to_encoded_point(true).as_bytes()
        );
        let baseline = doc.clone();
        doc["verificationMethod"][0]["controller"] = json!("did:web:attacker.example");
        assert!(
            resolve_direct_request_receipt_key(&serde_json::to_vec(&doc).unwrap(), id).is_err()
        );
        doc = baseline.clone();
        doc["verificationMethod"][0]["publicKeyMultibase"] =
            doc["verificationMethod"][1]["publicKeyMultibase"].clone();
        assert!(
            resolve_direct_request_receipt_key(&serde_json::to_vec(&doc).unwrap(), id).is_err()
        );
        doc = baseline.clone();
        doc["verificationMethod"][1] = doc["verificationMethod"][0].clone();
        assert!(
            resolve_direct_request_receipt_key(&serde_json::to_vec(&doc).unwrap(), id).is_err()
        );
        doc = baseline;
        doc["verificationMethod"].as_array_mut().unwrap().remove(0);
        assert!(
            resolve_direct_request_receipt_key(&serde_json::to_vec(&doc).unwrap(), id).is_err()
        );
    }

    #[test]
    fn variable_authority_passes_and_mismatches_are_rejected() {
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let auth_a = "did:web:node-a.chat.catbird.blue";
        let auth_b = "did:web:node-b.chat.catbird.blue";
        let method_a = method_for_authority(auth_a, &key);
        let id_a = method_a["id"].as_str().unwrap();
        let doc_a = json!({"id": auth_a, "verificationMethod": [method_a]});
        let raw_doc_a = serde_json::to_vec(&doc_a).unwrap();

        // Explicit variable authority passes
        let resolved =
            resolve_direct_request_receipt_key_for_authority(auth_a, &raw_doc_a, id_a).unwrap();
        assert_eq!(
            resolved,
            key.verifying_key().to_encoded_point(true).as_bytes()
        );

        // Canonical default rejects non-canonical authority
        assert!(resolve_direct_request_receipt_key(&raw_doc_a, id_a).is_err());

        // Mismatched expected authority rejected
        assert!(
            resolve_direct_request_receipt_key_for_authority(auth_b, &raw_doc_a, id_a).is_err()
        );

        // Mismatched document owner vs method id authority rejected
        let mut mismatched_doc = doc_a.clone();
        mismatched_doc["id"] = json!(auth_b);
        assert!(resolve_direct_request_receipt_key_for_authority(
            auth_a,
            &serde_json::to_vec(&mismatched_doc).unwrap(),
            id_a
        )
        .is_err());

        // Mismatched controller rejected
        let mut mismatched_controller = doc_a.clone();
        mismatched_controller["verificationMethod"][0]["controller"] = json!(auth_b);
        assert!(resolve_direct_request_receipt_key_for_authority(
            auth_a,
            &serde_json::to_vec(&mismatched_controller).unwrap(),
            id_a
        )
        .is_err());

        // Tampered public key fingerprint mismatch rejected
        let other_key = p256::ecdsa::SigningKey::from_slice(&[6; 32]).unwrap();
        let mut tampered_key = doc_a.clone();
        let other_point = other_key.verifying_key().to_encoded_point(true);
        let mut other_multikey = vec![0x80, 0x24];
        other_multikey.extend_from_slice(other_point.as_bytes());
        tampered_key["verificationMethod"][0]["publicKeyMultibase"] = json!(multibase::encode(
            multibase::Base::Base58Btc,
            other_multikey
        ));
        assert!(resolve_direct_request_receipt_key_for_authority(
            auth_a,
            &serde_json::to_vec(&tampered_key).unwrap(),
            id_a
        )
        .is_err());
    }
}

#[cfg(test)]
mod introduction_cbor_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn worst_case_json_escape_text_and_invitation_fit_unchanged_ciphertext_budget() {
        let text = "\0".repeat(MAX_REQUEST_TEXT_UTF8_BYTES);
        let value = json!({
            "text": text,
            "invitation": {
                "authorityDid": "did:web:chat.catbird.blue",
                "conversationId": "12345678-1234-4234-8234-123456789abc",
                "invitationTransitionId": "22345678-1234-4234-8234-123456789abc",
                "invitedByDid": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
                "invitedByDeviceId": "32345678-1234-4234-8234-123456789abc",
                "recipientDid": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
            }
        });
        let host = serde_json::to_vec(&value).unwrap();
        assert!(host.len() > MAX_INITIAL_APPLICATION_CIPHERTEXT_BYTES);
        let nonce = [0x42_u8; 32];
        let (encrypted_plaintext, opening) =
            encode_direct_request_introduction(&host, &nonce).unwrap();
        assert!(encrypted_plaintext.len() < MAX_REQUEST_TEXT_UTF8_BYTES + 1024);
        assert_eq!(
            decode_direct_request_introduction(&encrypted_plaintext).unwrap(),
            value
        );
        assert_eq!(
            decode_direct_request_opening(&encrypted_plaintext).unwrap(),
            opening
        );
        assert_eq!(
            opening.archive_commitment,
            labyrinth_protocol::receipt::compute_archive_commitment(
                &nonce,
                &opening.canonical_payload_bytes,
            )
        );
    }

    #[test]
    fn duplicates_unknowns_and_noncanonical_encodings_fail_closed() {
        let nonce = [0x24_u8; 32];
        // Two text keys in a map, even if a generic decoder would choose one.
        assert!(decode_direct_request_introduction(b"\xa2\x64text\x61a\x64text\x61b").is_err());
        assert!(decode_direct_request_introduction(b"\xbf\x64text\x61a\xff").is_err());
        let unknown =
            serde_ipld_dagcbor::to_vec(&json!({"text":"hello","attachment":"forbidden"})).unwrap();
        assert!(decode_direct_request_introduction(&unknown).is_err());
        let mut invalid = json!({
            "text": "hello",
            "invitation": {
                "authorityDid": "did:web:chat.catbird.blue",
                "conversationId": "NOT-A-UUID",
                "invitationTransitionId": "22345678-1234-4234-8234-123456789abc",
                "invitedByDid": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
                "invitedByDeviceId": "32345678-1234-4234-8234-123456789abc",
                "recipientDid": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
            }
        });
        assert!(
            encode_direct_request_introduction(&serde_json::to_vec(&invalid).unwrap(), &nonce)
                .is_err()
        );
        invalid["invitation"] = Value::Null;
        assert!(
            encode_direct_request_introduction(&serde_json::to_vec(&invalid).unwrap(), &nonce)
                .is_err()
        );
    }
}
