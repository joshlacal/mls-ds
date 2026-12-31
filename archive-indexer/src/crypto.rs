//! Cryptographic verification primitives for `archive-indexer`:
//! 1. Sequencer-signed 300 s low-S ES256 channel-membership JWTs (`typ = "catbird-channel-archive-token+jwt"`).
//! 2. Canonical `batchSha256` computation & strict Ed25519 writer signature verification.
//! 3. Cheap `I13` sequencer receipt + original-sender archive attestation pre-filter.
//! 4. Signed `authorRedaction` (Ed25519) & `accountDeletedEntry` (sequencer `#mls-receipt-N` low-S ES256) verification.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use petrel_catbird::generated::blue::catbird::partridge::{
    defs::{SealedMessage, SequencerReceipt},
    put_channel_archive_batch::IndexedEraLink,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::{Uuid, Variant, Version};

use crate::{
    config::{validate_bare_did, Config, MAX_SIGNED_ENC_MESSAGE_BYTES},
    error::IndexerError,
    keys::SequencerKeyResolver,
};

pub const CHANNEL_ARCHIVE_TOKEN_JWT_TYP: &str = "catbird-channel-archive-token+jwt";
pub const CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS: i64 = 300;
pub const CHANNEL_ARCHIVE_TOKEN_MAX_LEN: usize = 4096;
pub const CHANNEL_ARCHIVE_TOKEN_LEAD_SKEW_SECS: i64 = 5;

pub const BATCH_ITEMS_HASH_DOMAIN_V1: &[u8] = b"CATBIRD-PARTRIDGE-CHANNEL-ARCHIVE-ITEMS-V1\0";
pub const BATCH_WRITER_SIG_DOMAIN_V1: &[u8] = b"CATBIRD-PARTRIDGE-CHANNEL-ARCHIVE-BATCH-V1\0";

const ACCOUNT_DELETED_ENTRY_TYPE: &str = "blue.catbird.chat.defs#accountDeletedEntry";
const ACCOUNT_DELETION_DOMAIN_V1: &[u8] = b"catbird-mls-account-deletion-v1\0";
const ACCOUNT_DELETION_AUTHORITY_DOMAIN_V2: &[u8] = b"catbird-mls-account-deletion-authority-v2\0";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ArchiveTokenHeader {
    pub alg: String,
    pub typ: String,
    pub kid: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveTokenClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub gen: u64,
    pub did: String,
    pub device_id: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedArchiveToken {
    pub sequencer_did: String,
    pub full_kid: String,
    pub conversation_id: Uuid,
    pub generation: i64,
    pub member_did: String,
    pub actor_device_id: Uuid,
    pub verifying_key: P256VerifyingKey,
}

/// Validate canonical lowercase hyphenated RFC 4122 UUIDv4 string.
pub fn parse_canonical_uuid_v4(raw: &str) -> Result<Uuid, IndexerError> {
    if raw.len() != 36 {
        return Err(IndexerError::InvalidRequest(
            "expected canonical UUIDv4".into(),
        ));
    }
    let uuid =
        Uuid::parse_str(raw).map_err(|_| IndexerError::InvalidRequest("malformed UUID".into()))?;
    if uuid.get_version() != Some(Version::Random)
        || uuid.get_variant() != Variant::RFC4122
        || uuid.hyphenated().to_string() != raw
    {
        return Err(IndexerError::InvalidRequest(
            "expected canonical lowercase UUIDv4".into(),
        ));
    }
    Ok(uuid)
}

/// Verify a `Bearer` channel-membership JWT against the sequencer's `#mls-receipt-N` key.
pub async fn verify_archive_bearer_token(
    auth_header: Option<&str>,
    config: &Config,
    resolver: &dyn SequencerKeyResolver,
    expected_conversation_id: Uuid,
    expected_generation: i64,
    now_unix_secs: i64,
) -> Result<VerifiedArchiveToken, IndexerError> {
    let raw_auth = auth_header
        .ok_or_else(|| IndexerError::InvalidArchiveToken("missing Authorization header".into()))?;
    let jwt = raw_auth
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IndexerError::InvalidArchiveToken("Authorization must use Bearer scheme".into())
        })?;
    verify_archive_token_jwt(
        jwt,
        config,
        resolver,
        expected_conversation_id,
        expected_generation,
        now_unix_secs,
    )
    .await
}

pub async fn verify_archive_token_jwt(
    jwt: &str,
    config: &Config,
    resolver: &dyn SequencerKeyResolver,
    expected_conversation_id: Uuid,
    expected_generation: i64,
    now_unix_secs: i64,
) -> Result<VerifiedArchiveToken, IndexerError> {
    if jwt.is_empty() || jwt.len() > CHANNEL_ARCHIVE_TOKEN_MAX_LEN {
        return Err(IndexerError::InvalidArchiveToken(
            "token length out of bounds".into(),
        ));
    }
    let (signing_input, sig_b64) = jwt
        .rsplit_once('.')
        .ok_or_else(|| IndexerError::InvalidArchiveToken("malformed JWT segments".into()))?;
    let (hdr_b64, payload_b64) = signing_input
        .split_once('.')
        .ok_or_else(|| IndexerError::InvalidArchiveToken("malformed JWT segments".into()))?;
    if hdr_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
        || payload_b64.contains('.')
    {
        return Err(IndexerError::InvalidArchiveToken(
            "malformed JWT structure".into(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid header base64url".into()))?;
    let hdr_obj: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid header JSON".into()))?;
    for forbidden in ["jwk", "crit", "b64", "x5c", "jku"] {
        if hdr_obj.contains_key(forbidden) {
            return Err(IndexerError::InvalidArchiveToken(format!(
                "forbidden JWT header parameter '{forbidden}'"
            )));
        }
    }
    let header: ArchiveTokenHeader = serde_json::from_value(serde_json::Value::Object(hdr_obj))
        .map_err(|_| {
            IndexerError::InvalidArchiveToken("missing required JWT header fields".into())
        })?;
    if header.alg != "ES256" {
        return Err(IndexerError::InvalidArchiveToken(
            "JWT alg must be ES256".into(),
        ));
    }
    if header.typ != CHANNEL_ARCHIVE_TOKEN_JWT_TYP {
        return Err(IndexerError::InvalidArchiveToken(
            "unexpected JWT typ".into(),
        ));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid payload base64url".into()))?;
    let claims: ArchiveTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid claims JSON".into()))?;

    validate_bare_did(&claims.iss)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid iss DID".into()))?;
    validate_bare_did(&claims.did)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid did claim".into()))?;
    let conversation_id = parse_canonical_uuid_v4(&claims.sub)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid sub UUIDv4".into()))?;
    let actor_device_id = parse_canonical_uuid_v4(&claims.device_id)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid deviceId UUIDv4".into()))?;

    if claims.aud != config.service_did {
        return Err(IndexerError::InvalidArchiveToken(
            "token aud mismatch".into(),
        ));
    }
    if claims.exp <= claims.iat || (claims.exp - claims.iat) > CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS {
        return Err(IndexerError::InvalidArchiveToken(
            "invalid token TTL".into(),
        ));
    }
    if claims.iat > now_unix_secs.saturating_add(CHANNEL_ARCHIVE_TOKEN_LEAD_SKEW_SECS) {
        return Err(IndexerError::InvalidArchiveToken(
            "token issued in future".into(),
        ));
    }
    if now_unix_secs >= claims.exp {
        return Err(IndexerError::ArchiveTokenExpired);
    }

    let full_kid = normalize_receipt_kid(&claims.iss, &header.kid)?;

    if !config.trusted_sequencers.contains(&claims.iss) {
        return Err(IndexerError::NotAuthorized(
            "sequencer DID is not trusted".into(),
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid signature base64url".into()))?;
    if sig_bytes.len() != 64 {
        return Err(IndexerError::InvalidArchiveToken(
            "ES256 signature must be 64 bytes".into(),
        ));
    }
    let sig = P256Signature::from_slice(&sig_bytes)
        .map_err(|_| IndexerError::InvalidArchiveToken("malformed ES256 signature".into()))?;
    if sig.normalize_s() != sig {
        return Err(IndexerError::InvalidArchiveToken(
            "ES256 signature must be canonical low-S".into(),
        ));
    }

    let verifying_key = resolver.resolve_receipt_key(&claims.iss, &full_kid).await?;
    verifying_key
        .verify(signing_input.as_bytes(), &sig)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid ES256 signature".into()))?;

    let generation = i64::try_from(claims.gen)
        .map_err(|_| IndexerError::InvalidArchiveToken("generation overflow".into()))?;
    if conversation_id != expected_conversation_id || generation != expected_generation {
        return Err(IndexerError::NotAuthorized(
            "token scope does not match requested conversationId/generation".into(),
        ));
    }

    Ok(VerifiedArchiveToken {
        sequencer_did: claims.iss,
        full_kid,
        conversation_id,
        generation,
        member_did: claims.did,
        actor_device_id,
        verifying_key,
    })
}

/// Normalize `#mls-receipt-N` or `{iss}#mls-receipt-N` to the full verification method ID
/// and reject any other key ID (e.g., `#atproto`, other DID's key, leading zeros).
pub fn normalize_receipt_kid(sequencer_did: &str, raw_kid: &str) -> Result<String, IndexerError> {
    let full = if raw_kid.starts_with('#') {
        format!("{sequencer_did}{raw_kid}")
    } else {
        raw_kid.to_owned()
    };
    labyrinth_protocol::receipt::receipt_key_generation(sequencer_did, &full).map_err(|_| {
        IndexerError::InvalidArchiveToken("kid must be sequencer's #mls-receipt-N".into())
    })?;
    Ok(full)
}

/// Verify `writerKeyId == base64url_no_pad(SHA256(writerTransportPubkey))`.
pub fn verify_writer_key_id(
    pubkey: &[u8],
    expected_key_id: &str,
) -> Result<[u8; 32], IndexerError> {
    let key_arr: [u8; 32] = pubkey.try_into().map_err(|_| {
        IndexerError::InvalidRequest("writerTransportPubkey must be 32 bytes".into())
    })?;
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(key_arr));
    if computed != expected_key_id {
        return Err(IndexerError::InvalidSignature(
            "writerKeyId does not match writerTransportPubkey thumbprint".into(),
        ));
    }
    Ok(key_arr)
}

pub fn ed25519_key_id(pubkey: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(pubkey))
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field fits in u32");
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

/// Compute the deterministic `batchSha256` covering all items and optional `eraLink`
/// in a `blue.catbird.partridge.putChannelArchiveBatch` payload.
pub fn compute_batch_sha256(
    items: &[SealedMessage],
    era_link: Option<&IndexedEraLink>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BATCH_ITEMS_HASH_DOMAIN_V1);
    let count = u32::try_from(items.len()).expect("item count fits in u32");
    hasher.update(count.to_be_bytes());
    for item in items {
        hash_len_prefixed(&mut hasher, item.message_id.as_bytes());
        let seq_u64 = item
            .seq
            .or_else(|| item.sequencer_receipt.as_ref().map(|r| r.seq))
            .unwrap_or(0) as u64;
        hasher.update(seq_u64.to_be_bytes());
        hasher.update(item.timestamp.to_be_bytes());
        hash_len_prefixed(&mut hasher, item.mek_id.0.as_slice());
        hash_len_prefixed(&mut hasher, item.sender_transport_pubkey.0.as_slice());
        hash_len_prefixed(&mut hasher, item.signed_enc_message.0.as_slice());
    }
    match era_link {
        Some(link) => {
            hasher.update([1u8]);
            hasher.update((link.era_id as u64).to_be_bytes());
            hasher.update((link.opening_epoch as u64).to_be_bytes());
            hash_len_prefixed(&mut hasher, link.ciphertext.0.as_slice());
        }
        None => {
            hasher.update([0u8]);
        }
    }
    hasher.finalize().into()
}

/// Build the domain-separated signing transcript for `writerSignature` on
/// `blue.catbird.partridge.putChannelArchiveBatch`.
#[allow(clippy::too_many_arguments)]
pub fn writer_batch_signing_bytes(
    conversation_id: &str,
    generation: i64,
    era_id: i64,
    epoch: i64,
    first_seq: i64,
    writer_did: &str,
    writer_device_id: &str,
    is_witness: bool,
    batch_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(BATCH_WRITER_SIG_DOMAIN_V1);
    push_len_prefixed(&mut out, conversation_id.as_bytes());
    out.extend_from_slice(&(generation as u64).to_be_bytes());
    out.extend_from_slice(&(era_id as u64).to_be_bytes());
    out.extend_from_slice(&(epoch as u64).to_be_bytes());
    out.extend_from_slice(&(first_seq as u64).to_be_bytes());
    push_len_prefixed(&mut out, writer_did.as_bytes());
    push_len_prefixed(&mut out, writer_device_id.as_bytes());
    out.push(u8::from(is_witness));
    out.extend_from_slice(batch_sha256);
    out
}

/// Strict Ed25519 verification rejecting small-order / malleable signatures.
pub fn verify_ed25519_strict(
    pubkey: &[u8; 32],
    transcript: &[u8],
    sig_bytes: &[u8],
) -> Result<(), IndexerError> {
    let vk = Ed25519VerifyingKey::from_bytes(pubkey)
        .map_err(|_| IndexerError::InvalidSignature("invalid Ed25519 public key".into()))?;
    let sig = Ed25519Signature::from_slice(sig_bytes)
        .map_err(|_| IndexerError::InvalidSignature("Ed25519 signature must be 64 bytes".into()))?;
    vk.verify_strict(transcript, &sig)
        .map_err(|_| IndexerError::InvalidSignature("Ed25519 signature verification failed".into()))
}

/// Cheap structural + cryptographic `I13` receipt pre-filter for one `SealedMessage`
/// pushed in `putChannelArchiveBatch`.
///
/// Remember (Spec §7.2): `archiveCommitment` binds plaintext inside the AEAD frame,
/// so the keyless Indexer CANNOT verify ciphertext-to-receipt binding; instead this
/// verifies:
/// 1. Receipt `(conversationId, generation, epoch, seq, sequencerDid)` exactly matches
///    the batch coordinates and authenticated sequencer token.
/// 2. `isWitness == false` requires `receipt.senderDid == writerDid`; `isWitness == true`
///    requires `receipt.senderDid != writerDid` (Spec §7.3).
/// 3. `sequencerReceipt` ES256 signature verifies under `sequencerDid`'s `#mls-receipt-N` key.
/// 4. `originalSenderAttestation` fields match receipt and its Ed25519 signature verifies
///    under `originalSenderAttestation.senderTransportPubkey` (`osa_pk`).
/// 5. For `isWitness == true`, `labyrinth::channel_archive::seal_channel_message` seals the
///    item under the witness's Ed25519 key (`item.senderTransportPubkey == writer_pk`) while
///    `osa_pk` carries the original author's Ed25519 key; for `isWitness == false`,
///    `item.senderTransportPubkey == osa_pk`.
///
/// Returns `(seq, author_did, original_author_transport_pubkey)` so author redactions bind
/// to the original author's key and purge both sender and witness copies.
#[allow(clippy::too_many_arguments)]
pub async fn verify_item_i13_prefilter(
    item: &SealedMessage,
    conversation_id: &str,
    generation: i64,
    epoch: i64,
    writer_did: &str,
    writer_pk: &[u8; 32],
    is_witness: bool,
    token: &VerifiedArchiveToken,
    resolver: &dyn SequencerKeyResolver,
) -> Result<(i64, String, [u8; 32]), IndexerError> {
    if item.message_id.is_empty() || item.message_id.len() > 128 {
        return Err(IndexerError::InvalidRequest(
            "invalid item.messageId".into(),
        ));
    }
    if item.timestamp < 0 {
        return Err(IndexerError::InvalidRequest(
            "negative item.timestamp".into(),
        ));
    }
    if item.mek_id.0.as_slice().len() != 12 {
        return Err(IndexerError::InvalidRequest(
            "item.mekId must be 12 bytes".into(),
        ));
    }
    let item_sealer_pk: [u8; 32] = item
        .sender_transport_pubkey
        .0
        .as_slice()
        .try_into()
        .map_err(|_| {
            IndexerError::InvalidRequest("item.senderTransportPubkey must be 32 bytes".into())
        })?;
    if item.signed_enc_message.0.as_slice().len() < 64 {
        return Err(IndexerError::InvalidRequest(
            "non-redacted item.signedEncMessage must carry Ed25519 sig + AEAD ciphertext".into(),
        ));
    }

    if item.signed_enc_message.0.as_slice().len() > MAX_SIGNED_ENC_MESSAGE_BYTES {
        return Err(IndexerError::InvalidRequest(
            "item.signedEncMessage is too large".into(),
        ));
    }

    let receipt = item
        .sequencer_receipt
        .as_deref()
        .ok_or_else(|| IndexerError::InvalidReceipt("missing sequencerReceipt".into()))?;

    let original_author_pk = verify_receipt_struct_and_sig(
        receipt,
        item,
        &item_sealer_pk,
        conversation_id,
        generation,
        epoch,
        writer_did,
        writer_pk,
        is_witness,
        token,
        resolver,
    )
    .await?;

    Ok((
        receipt.seq,
        receipt.sender_did.as_str().to_owned(),
        original_author_pk,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn verify_receipt_struct_and_sig(
    receipt: &SequencerReceipt,
    item: &SealedMessage,
    item_sealer_pk: &[u8; 32],
    conversation_id: &str,
    generation: i64,
    epoch: i64,
    writer_did: &str,
    writer_pk: &[u8; 32],
    is_witness: bool,
    token: &VerifiedArchiveToken,
    resolver: &dyn SequencerKeyResolver,
) -> Result<[u8; 32], IndexerError> {
    if receipt.conversation_id != conversation_id
        || receipt.generation != generation
        || receipt.epoch != epoch
        || receipt.seq < 1
        || receipt.issued_at_ms < 0
    {
        return Err(IndexerError::InvalidReceipt(
            "receipt coordinates do not match batch".into(),
        ));
    }
    if let Some(item_seq) = item.seq {
        if item_seq != receipt.seq {
            return Err(IndexerError::InvalidReceipt(
                "item.seq disagrees with sequencerReceipt.seq".into(),
            ));
        }
    }
    if receipt.sequencer_did.as_str() != token.sequencer_did {
        return Err(IndexerError::InvalidReceipt(
            "receipt sequencerDid does not match channel token issuer".into(),
        ));
    }
    if !is_witness && receipt.sender_did.as_str() != writer_did {
        return Err(IndexerError::InvalidReceipt(
            "non-witness writerDid must equal receipt.senderDid".into(),
        ));
    }
    if is_witness && receipt.sender_did.as_str() == writer_did {
        return Err(IndexerError::InvalidReceipt(
            "witness writerDid must differ from receipt.senderDid".into(),
        ));
    }

    let archive_commitment: [u8; 32] = receipt
        .archive_commitment
        .0
        .as_slice()
        .try_into()
        .map_err(|_| IndexerError::InvalidReceipt("archiveCommitment must be 32 bytes".into()))?;
    let sig_arr: [u8; 64] =
        receipt.signature.0.as_slice().try_into().map_err(|_| {
            IndexerError::InvalidReceipt("receipt signature must be 64 bytes".into())
        })?;
    if receipt.group_id.0.as_slice().len() != 32 {
        return Err(IndexerError::InvalidReceipt(
            "receipt groupId must be 32 bytes".into(),
        ));
    }

    // Verify originalSenderAttestation consistency + Ed25519 signature under `osa_pk`.
    // For witness copies (`is_witness == true`), `item.senderTransportPubkey` is the witness's
    // own `writer_transport_pubkey` (per `labyrinth::channel_archive::seal_channel_message`),
    // whereas `osa.senderTransportPubkey` is the original author's Ed25519 key.
    let osa = &receipt.original_sender_attestation;
    let osa_pk: [u8; 32] = osa
        .sender_transport_pubkey
        .0
        .as_slice()
        .try_into()
        .map_err(|_| {
            IndexerError::InvalidReceipt(
                "originalSenderAttestation.senderTransportPubkey must be 32 bytes".into(),
            )
        })?;
    if osa.sender_did.as_str() != receipt.sender_did.as_str()
        || osa.sender_device_id != receipt.sender_device_id
    {
        return Err(IndexerError::InvalidReceipt(
            "originalSenderAttestation disagrees with receipt".into(),
        ));
    }
    if is_witness {
        if item_sealer_pk != writer_pk {
            return Err(IndexerError::InvalidReceipt(
                "witness item senderTransportPubkey must equal writerTransportPubkey".into(),
            ));
        }
    } else if osa_pk != *item_sealer_pk {
        return Err(IndexerError::InvalidReceipt(
            "non-witness originalSenderAttestation disagrees with item.senderTransportPubkey"
                .into(),
        ));
    }
    let osa_transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
        osa.sender_did.as_str(),
        &osa.sender_device_id,
        &osa_pk,
        conversation_id,
        &item.message_id,
        &archive_commitment,
    );
    verify_ed25519_strict(&osa_pk, &osa_transcript, osa.signature.0.as_slice()).map_err(|_| {
        IndexerError::InvalidReceipt("invalid originalSenderAttestation signature".into())
    })?;

    // Resolve receipt verifying key (fast path when kid == token.full_kid).
    let receipt_full_kid = normalize_receipt_kid(&token.sequencer_did, &receipt.kid)
        .map_err(|_| IndexerError::InvalidReceipt("invalid receipt kid".into()))?;
    let vk = if receipt_full_kid == token.full_kid {
        token.verifying_key
    } else {
        resolver
            .resolve_receipt_key(&token.sequencer_did, &receipt_full_kid)
            .await
            .map_err(|_| IndexerError::InvalidReceipt("unable to resolve receipt key".into()))?
    };

    let signed = labyrinth_protocol::receipt::SignedSequencerReceipt {
        payload: labyrinth_protocol::receipt::SequencerReceiptPayload {
            sequencer_did: token.sequencer_did.clone(),
            conversation_id: receipt.conversation_id.clone(),
            group_id: receipt.group_id.0.as_slice().to_vec(),
            epoch: receipt.epoch as u64,
            sender_device_did_url: format!(
                "{}#{}",
                receipt.sender_did.as_str(),
                receipt.sender_device_id
            ),
            entry_id: receipt.entry_id.clone(),
            archive_commitment,
            seq: receipt.seq as u64,
            issued_at_ms: receipt.issued_at_ms,
        },
        key_id: receipt_full_kid,
        signature: sig_arr,
    };
    labyrinth_protocol::receipt::verify_sequencer_receipt(&vk, &token.sequencer_did, &signed)
        .map_err(|_| {
            IndexerError::InvalidReceipt("I13 sequencer receipt signature invalid".into())
        })?;
    Ok(osa_pk)
}

/// Build the canonical author-redaction signing transcript:
/// `"catbird.labyrinth.redaction:did=" || author_did || ";message_id=" || message_id || ";thread_id=" || hex(utf8(conversation_id))`.
pub fn author_redaction_transcript(
    author_did: &str,
    conversation_id: &str,
    message_id: &str,
) -> Vec<u8> {
    format!(
        "{}did={author_did};message_id={message_id};thread_id={}",
        labyrinth_protocol::transcripts::AUTHOR_REDACTION_PREFIX,
        hex::encode(conversation_id.as_bytes())
    )
    .into_bytes()
}

/// Verify an author-signed `authorRedaction` Ed25519 signature.
pub fn verify_author_redaction_signature(
    author_did: &str,
    conversation_id: &str,
    message_id: &str,
    transport_pubkey: &[u8],
    sig: &[u8],
) -> Result<[u8; 32], IndexerError> {
    let pk: [u8; 32] = transport_pubkey.try_into().map_err(|_| {
        IndexerError::InvalidSignature("redaction transportPubkey must be 32 bytes".into())
    })?;
    let transcript = author_redaction_transcript(author_did, conversation_id, message_id);
    verify_ed25519_strict(&pk, &transcript, sig)?;
    Ok(pk)
}

/// Verified `blue.catbird.chat.defs#accountDeletedEntry` signed by the channel's
/// canonical `sequencerDid` `#mls-receipt-N` key.
#[derive(Debug, Clone)]
pub struct VerifiedAccountDeletionNotice {
    pub sequencer_did: String,
    pub conversation_id: Uuid,
    pub deleted_did: String,
    pub seq: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountDeletionAuthorityWire {
    sequencer_did: String,
    key_id: String,
    signature: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountDeletedEntryWire {
    #[serde(rename = "$type")]
    kind: String,
    conversation_id: String,
    deleted_did: String,
    entry_id: String,
    received_at: String,
    seq: i64,
    sequencer_authority: AccountDeletionAuthorityWire,
    sequencer_did: String,
}

/// Verify a sequencer-signed `blue.catbird.chat.defs#accountDeletedEntry` JSON value
/// using the exact `catbird-mls-account-deletion-authority-v2\0` +
/// `catbird-mls-account-deletion-v1\0` transcript from `mls-ds`.
pub async fn verify_account_deleted_entry(
    entry: &serde_json::Value,
    config: &Config,
    resolver: &dyn SequencerKeyResolver,
) -> Result<VerifiedAccountDeletionNotice, IndexerError> {
    let wire: AccountDeletedEntryWire = serde_json::from_value(entry.clone())
        .map_err(|e| IndexerError::InvalidRequest(format!("malformed accountDeletedEntry: {e}")))?;
    if wire.kind != ACCOUNT_DELETED_ENTRY_TYPE || wire.seq < 1 {
        return Err(IndexerError::InvalidRequest(
            "invalid accountDeletedEntry kind or seq".into(),
        ));
    }
    let conversation_id = parse_canonical_uuid_v4(&wire.conversation_id)?;
    let _entry_id = parse_canonical_uuid_v4(&wire.entry_id)?;
    validate_bare_did(&wire.sequencer_did)
        .map_err(|_| IndexerError::InvalidRequest("invalid sequencerDid".into()))?;
    validate_bare_did(&wire.deleted_did)
        .map_err(|_| IndexerError::InvalidRequest("invalid deletedDid".into()))?;

    if wire.sequencer_authority.sequencer_did != wire.sequencer_did {
        return Err(IndexerError::InvalidSignature(
            "accountDeletedEntry sequencerAuthority DID mismatch".into(),
        ));
    }
    if !config.trusted_sequencers.contains(&wire.sequencer_did) {
        return Err(IndexerError::NotAuthorized(
            "accountDeletedEntry sequencerDid is not trusted".into(),
        ));
    }

    let full_kid = normalize_receipt_kid(&wire.sequencer_did, &wire.sequencer_authority.key_id)
        .map_err(|_| IndexerError::InvalidSignature("invalid accountDeletedEntry keyId".into()))?;

    let sig_bytes =
        decode_atproto_bytes_value(&wire.sequencer_authority.signature).ok_or_else(|| {
            IndexerError::InvalidSignature("invalid accountDeletedEntry signature bytes".into())
        })?;
    let sig = P256Signature::from_slice(&sig_bytes)
        .ok()
        .filter(|s| s.normalize_s() == *s)
        .ok_or_else(|| {
            IndexerError::InvalidSignature(
                "accountDeletedEntry signature is not low-S ES256".into(),
            )
        })?;

    let dt = DateTime::parse_from_rfc3339(&wire.received_at)
        .map_err(|_| IndexerError::InvalidRequest("invalid receivedAt RFC3339".into()))?
        .with_timezone(&Utc);
    let deleted_at_text = dt.to_rfc3339_opts(SecondsFormat::Millis, true);
    let seq_text = wire.seq.to_string();

    let mut deletion_bytes = ACCOUNT_DELETION_DOMAIN_V1.to_vec();
    for field in [
        wire.sequencer_did.as_str(),
        wire.conversation_id.as_str(),
        wire.deleted_did.as_str(),
        seq_text.as_str(),
        wire.entry_id.as_str(),
        deleted_at_text.as_str(),
    ] {
        push_len_prefixed(&mut deletion_bytes, field.as_bytes());
    }
    let mut authority_bytes = Vec::with_capacity(
        ACCOUNT_DELETION_AUTHORITY_DOMAIN_V2.len() + 4 + full_kid.len() + deletion_bytes.len(),
    );
    authority_bytes.extend_from_slice(ACCOUNT_DELETION_AUTHORITY_DOMAIN_V2);
    push_len_prefixed(&mut authority_bytes, full_kid.as_bytes());
    authority_bytes.extend_from_slice(&deletion_bytes);

    let vk = resolver
        .resolve_receipt_key(&wire.sequencer_did, &full_kid)
        .await
        .map_err(|_| {
            IndexerError::InvalidSignature("unable to resolve sequencer receipt key".into())
        })?;
    vk.verify(&authority_bytes, &sig).map_err(|_| {
        IndexerError::InvalidSignature("invalid accountDeletedEntry authority signature".into())
    })?;

    Ok(VerifiedAccountDeletionNotice {
        sequencer_did: wire.sequencer_did,
        conversation_id,
        deleted_did: wire.deleted_did,
        seq: wire.seq,
    })
}

pub fn decode_atproto_bytes_value(val: &serde_json::Value) -> Option<Vec<u8>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const DECODER: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let b64 = val
        .as_str()
        .or_else(|| val.get("$bytes").and_then(serde_json::Value::as_str))?;
    DECODER.decode(b64).ok()
}
