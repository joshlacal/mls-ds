//! Zero-trust cryptographic primitives and validation for `blue.catbird.chat`
//! invite links (Design Spec §5.1, §5.2, §5.4, §5.5).
//!
//! `mls-ds` NEVER receives `inviteSecret`, `sk_inv`, `invitePreviewKey`, or
//! plaintext preview fields in production. The key-derivation, fragment-codec,
//! and preview-AEAD helpers are included here so `mls-ds` verifies the
//! cross-language golden test vectors (`chat-invite-link-v1/manifest.json`)
//! identically to Rust/Swift/TypeScript clients.

use std::collections::BTreeMap;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;

use super::{
    snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
    transcript::verify_ed25519_strict,
    validation::{ed25519_key_id, BareDid, CanonicalUuidV4},
};

/// HKDF-SHA256 `info` (exact UTF-8, no trailing NUL) for `inviteSigningSeed` (32 B).
pub const INVITE_SIGNING_KEY_HKDF_INFO: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-SIGNING-KEY-V1";
/// HKDF-SHA256 `info` (exact UTF-8, no trailing NUL) for `invitePreviewKey` (32 B).
pub const INVITE_PREVIEW_KEY_HKDF_INFO: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-PREVIEW-KEY-V1";
/// AAD prefix (NUL-terminated) for `encryptedPreview` AES-256-GCM.
pub const INVITE_PREVIEW_AAD_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-PREVIEW\0";
/// Signing transcript prefix (NUL-terminated) for `sk_inv` `linkProofSignature`.
pub const INVITE_LINK_PROOF_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-LINK-PROOF\0";
/// `I13` `sequencerReceipt.archiveCommitment` domain (NUL-terminated) for open `#inviteLinkRedemptionEntry`.
pub const INVITE_REDEEM_COMMITMENT_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-REDEEM-COMMITMENT\0";
/// Domain prefix (NUL-terminated) for hashed kicked-after-create DIDs in `0xff01` Welcome attestation.
pub const INVITE_DENIED_DID_DOMAIN: &[u8] = b"CATBIRD-CHAT-INVITE-DENIED-DID\0";

pub const INVITE_PREVIEW_PROTOCOL: &str = "blue.catbird.chat.invitePreview";
pub const INVITE_PREVIEW_VERSION: u64 = 1;
pub const INVITE_FRAGMENT_VERSION: u64 = 1;

/// Maximum `encryptedPreview` size (ciphertext + 16-byte GCM tag, `I14`).
pub const MAX_ENCRYPTED_PREVIEW_BYTES: usize = 4_096;
/// Minimum `encryptedPreview` size (AES-256-GCM 16-byte authentication tag, matching lexicon minLength=16).
pub const MIN_ENCRYPTED_PREVIEW_BYTES: usize = 16;
/// Maximum canonical DAG-CBOR plaintext size for `encryptedPreview`.
pub const MAX_PREVIEW_PLAINTEXT_BYTES: usize = 2_048;

/// Protocol operational ceilings (Spec §5.6).
pub const MAX_ACTIVE_INVITE_LINKS_PER_CONVERSATION: i64 = 10;
pub const MAX_ALLOWED_DIDS_PER_INVITE_LINK: usize = 99;
pub const MAX_INVITE_LINK_USES: i32 = 100;
pub const MAX_PENDING_JOIN_REQUESTS_PER_CONVERSATION: i64 = 100;
pub const MAX_PENDING_JOIN_REQUESTS_PER_REQUESTER: i64 = 50;
/// Maximum generation-scoped `joinAdd` recovery & pending join-request TTL: 7 days.
pub const JOIN_ADD_MAX_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum InviteLinkError {
    #[error("invalid invite link input: {0}")]
    Invalid(&'static str),
    #[error("invalid invite link proof signature")]
    InvalidProofSignature,
    #[error("invite link preview decryption failed")]
    PreviewDecryptionFailed,
}

type HmacSha256 = Hmac<Sha256>;

/// RFC 5869 HKDF-SHA256 with empty salt (32 zero bytes per RFC 5869 §2.2), 32-byte OKM.
pub fn hkdf_sha256_empty_salt(ikm: &[u8; 32], info: &[u8]) -> [u8; 32] {
    // Extract: PRK = HMAC-SHA256(salt = 0^32, IKM)
    let mut extract =
        <HmacSha256 as Mac>::new_from_slice(&[0u8; 32]).expect("HMAC accepts 32-byte key");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    // Expand (L = 32 = HashLen => N = 1): T(1) = HMAC-SHA256(PRK, info || 0x01)
    let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC accepts 32-byte PRK");
    expand.update(info);
    expand.update(&[0x01]);
    expand.finalize().into_bytes().into()
}

/// Keys deterministically derived from a 32-byte `inviteSecret` (Spec §5.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivedInviteKeys {
    pub signing_seed: [u8; 32],
    pub public_key: [u8; 32],
    pub invite_key_id: String,
    pub preview_key: [u8; 32],
}

pub fn derive_invite_keys(invite_secret: &[u8; 32]) -> Result<DerivedInviteKeys, InviteLinkError> {
    let signing_seed = hkdf_sha256_empty_salt(invite_secret, INVITE_SIGNING_KEY_HKDF_INFO);
    let preview_key = hkdf_sha256_empty_salt(invite_secret, INVITE_PREVIEW_KEY_HKDF_INFO);
    let signing_key = SigningKey::from_bytes(&signing_seed);
    let public_key = signing_key.verifying_key().to_bytes();
    let invite_key_id = ed25519_key_id(&public_key)
        .map_err(|_| InviteLinkError::Invalid("derived invite public key"))?
        .as_str()
        .to_owned();
    Ok(DerivedInviteKeys {
        signing_seed,
        public_key,
        invite_key_id,
        preview_key,
    })
}

/// Validate a client-supplied `(invitePublicKey, inviteKeyId)` pair.
pub fn validate_invite_public_key(
    public_key: &[u8],
    invite_key_id: &str,
) -> Result<[u8; 32], InviteLinkError> {
    let pk: [u8; 32] = public_key
        .try_into()
        .map_err(|_| InviteLinkError::Invalid("invitePublicKey must be 32 bytes"))?;
    VerifyingKey::from_bytes(&pk)
        .map_err(|_| InviteLinkError::Invalid("invitePublicKey is not a valid Ed25519 key"))?;
    let expected = ed25519_key_id(&pk)
        .map_err(|_| InviteLinkError::Invalid("inviteKeyId derivation failed"))?;
    if expected.as_str() != invite_key_id {
        return Err(InviteLinkError::Invalid(
            "inviteKeyId does not match invitePublicKey SHA-256 thumbprint",
        ));
    }
    Ok(pk)
}

/// Validate sibling `encryptedPreview`, `previewNonce`, and `previewSha256` (`I14`).
pub fn validate_encrypted_preview(
    ciphertext: &[u8],
    nonce: &[u8],
    expected_sha256: &[u8; 32],
) -> Result<[u8; 12], InviteLinkError> {
    if !(MIN_ENCRYPTED_PREVIEW_BYTES..=MAX_ENCRYPTED_PREVIEW_BYTES).contains(&ciphertext.len()) {
        return Err(InviteLinkError::Invalid(
            "encryptedPreview length out of bounds (17..=4096)",
        ));
    }
    let nonce_arr: [u8; 12] = nonce
        .try_into()
        .map_err(|_| InviteLinkError::Invalid("previewNonce must be 12 bytes"))?;
    let actual_sha256: [u8; 32] = Sha256::digest(ciphertext).into();
    if &actual_sha256 != expected_sha256 {
        return Err(InviteLinkError::Invalid(
            "encryptedPreview SHA-256 mismatch",
        ));
    }
    Ok(nonce_arr)
}

/// Validate optional `allowedDids` (`1..=99`, canonical bare DIDs, strictly sorted & unique).
pub fn validate_allowed_dids(dids: &[String]) -> Result<(), InviteLinkError> {
    if dids.is_empty() || dids.len() > MAX_ALLOWED_DIDS_PER_INVITE_LINK {
        return Err(InviteLinkError::Invalid(
            "allowedDids must contain 1..=99 DIDs",
        ));
    }
    let mut prev: Option<&[u8]> = None;
    for did in dids {
        BareDid::parse(did)
            .map_err(|_| InviteLinkError::Invalid("invalid bare DID in allowlist"))?;
        if prev.is_some_and(|p| p >= did.as_bytes()) {
            return Err(InviteLinkError::Invalid(
                "allowedDids must be strictly sorted and unique",
            ));
        }
        prev = Some(did.as_bytes());
    }
    Ok(())
}

/// Closed `#fragment` v1 payload (Spec §5.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteLinkFragmentPayload {
    pub invite_link_id: Uuid,
    pub invite_secret: [u8; 32],
    pub sequencer_did: String,
    pub version: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFragmentPayload {
    i: ByteBuf,
    k: ByteBuf,
    s: String,
    v: u64,
}

/// Encode `#fragment` v1 payload as canonical DAG-CBOR bytes.
pub fn encode_fragment_cbor(
    payload: &InviteLinkFragmentPayload,
) -> Result<Vec<u8>, InviteLinkError> {
    if payload.version != INVITE_FRAGMENT_VERSION {
        return Err(InviteLinkError::Invalid("unsupported fragment version"));
    }
    let canonical_id = payload.invite_link_id.hyphenated().to_string();
    CanonicalUuidV4::parse(&canonical_id)
        .map_err(|_| InviteLinkError::Invalid("inviteLinkId must be UUIDv4"))?;
    BareDid::parse(&payload.sequencer_did)
        .map_err(|_| InviteLinkError::Invalid("sequencerDid must be canonical bare DID"))?;
    let wire = WireFragmentPayload {
        i: ByteBuf::from(payload.invite_link_id.as_bytes().to_vec()),
        k: ByteBuf::from(payload.invite_secret.to_vec()),
        s: payload.sequencer_did.clone(),
        v: payload.version,
    };
    serde_ipld_dagcbor::to_vec(&wire)
        .map_err(|_| InviteLinkError::Invalid("fragment DAG-CBOR encoding"))
}

/// Encode `#fragment` v1 payload as base64url-without-padding string.
pub fn encode_fragment_base64url(
    payload: &InviteLinkFragmentPayload,
) -> Result<String, InviteLinkError> {
    Ok(URL_SAFE_NO_PAD.encode(encode_fragment_cbor(payload)?))
}

/// Decode and strictly validate a `#fragment` v1 base64url string (fail-closed).
pub fn decode_fragment_base64url(
    encoded: &str,
) -> Result<InviteLinkFragmentPayload, InviteLinkError> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| InviteLinkError::Invalid("invalid fragment base64url"))?;
    if URL_SAFE_NO_PAD.encode(&raw) != encoded {
        return Err(InviteLinkError::Invalid("non-canonical fragment base64url"));
    }
    decode_fragment_cbor(&raw)
}

/// Decode and strictly validate canonical DAG-CBOR `#fragment` bytes (fail-closed).
pub fn decode_fragment_cbor(raw: &[u8]) -> Result<InviteLinkFragmentPayload, InviteLinkError> {
    let wire: WireFragmentPayload = serde_ipld_dagcbor::from_slice(raw)
        .map_err(|_| InviteLinkError::Invalid("invalid fragment DAG-CBOR"))?;
    if wire.v != INVITE_FRAGMENT_VERSION {
        return Err(InviteLinkError::Invalid("unsupported fragment version"));
    }
    let id_bytes: [u8; 16] = wire
        .i
        .as_ref()
        .try_into()
        .map_err(|_| InviteLinkError::Invalid("fragment inviteLinkId must be 16 bytes"))?;
    let invite_link_id = Uuid::from_bytes(id_bytes);
    CanonicalUuidV4::parse(&invite_link_id.hyphenated().to_string())
        .map_err(|_| InviteLinkError::Invalid("fragment inviteLinkId must be UUIDv4"))?;
    let invite_secret: [u8; 32] = wire
        .k
        .as_ref()
        .try_into()
        .map_err(|_| InviteLinkError::Invalid("fragment inviteSecret must be 32 bytes"))?;
    BareDid::parse(&wire.s)
        .map_err(|_| InviteLinkError::Invalid("fragment sequencerDid must be bare DID"))?;
    let payload = InviteLinkFragmentPayload {
        invite_link_id,
        invite_secret,
        sequencer_did: wire.s,
        version: wire.v,
    };
    let canonical = encode_fragment_cbor(&payload)?;
    if canonical != raw {
        return Err(InviteLinkError::Invalid("non-canonical fragment DAG-CBOR"));
    }
    Ok(payload)
}

/// Plaintext payload encrypted inside `encryptedPreview` (Spec §5.2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitePreviewPlaintext {
    pub conversation_id: Uuid,
    pub title: String,
    pub description: Option<String>,
    pub inviter_handle: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WirePreviewAad {
    invite_link_id: ByteBuf,
    sequencer_did: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WirePreviewPlaintext {
    protocol: String,
    version: u64,
    conversation_id: ByteBuf,
    title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inviter_handle: Option<String>,
}

/// Construct `encryptedPreview` AAD:
/// `UTF8("CATBIRD-CHAT-INVITE-PREVIEW\0") || canonical-DAG-CBOR({ "inviteLinkId": bytes16, "sequencerDid": text })`.
pub fn preview_aad(invite_link_id: Uuid, sequencer_did: &str) -> Result<Vec<u8>, InviteLinkError> {
    CanonicalUuidV4::parse(&invite_link_id.hyphenated().to_string())
        .map_err(|_| InviteLinkError::Invalid("inviteLinkId must be UUIDv4"))?;
    BareDid::parse(sequencer_did)
        .map_err(|_| InviteLinkError::Invalid("sequencerDid must be canonical bare DID"))?;
    let cbor = serde_ipld_dagcbor::to_vec(&WirePreviewAad {
        invite_link_id: ByteBuf::from(invite_link_id.as_bytes().to_vec()),
        sequencer_did: sequencer_did.to_owned(),
    })
    .map_err(|_| InviteLinkError::Invalid("preview AAD DAG-CBOR encoding"))?;
    let mut aad = Vec::with_capacity(INVITE_PREVIEW_AAD_DOMAIN.len() + cbor.len());
    aad.extend_from_slice(INVITE_PREVIEW_AAD_DOMAIN);
    aad.extend_from_slice(&cbor);
    Ok(aad)
}

/// Encrypt a preview payload using AES-256-GCM (primarily for golden vectors & tests).
pub fn encrypt_preview(
    preview_key: &[u8; 32],
    nonce: &[u8; 12],
    invite_link_id: Uuid,
    sequencer_did: &str,
    plaintext: &InvitePreviewPlaintext,
) -> Result<Vec<u8>, InviteLinkError> {
    if plaintext.title.is_empty() || plaintext.title.chars().count() > 100 {
        return Err(InviteLinkError::Invalid("preview title length"));
    }
    if let Some(desc) = &plaintext.description {
        if desc.is_empty() || desc.chars().count() > 240 {
            return Err(InviteLinkError::Invalid("preview description length"));
        }
    }
    if let Some(handle) = &plaintext.inviter_handle {
        if handle.is_empty() || handle.len() > 253 || !handle.is_ascii() {
            return Err(InviteLinkError::Invalid("preview inviterHandle"));
        }
    }
    CanonicalUuidV4::parse(&plaintext.conversation_id.hyphenated().to_string())
        .map_err(|_| InviteLinkError::Invalid("preview conversationId must be UUIDv4"))?;
    let cbor = serde_ipld_dagcbor::to_vec(&WirePreviewPlaintext {
        protocol: INVITE_PREVIEW_PROTOCOL.to_owned(),
        version: INVITE_PREVIEW_VERSION,
        conversation_id: ByteBuf::from(plaintext.conversation_id.as_bytes().to_vec()),
        title: plaintext.title.clone(),
        description: plaintext.description.clone(),
        inviter_handle: plaintext.inviter_handle.clone(),
    })
    .map_err(|_| InviteLinkError::Invalid("preview plaintext DAG-CBOR encoding"))?;
    if cbor.len() > MAX_PREVIEW_PLAINTEXT_BYTES {
        return Err(InviteLinkError::Invalid(
            "preview plaintext exceeds 2048 bytes",
        ));
    }
    let aad = preview_aad(invite_link_id, sequencer_did)?;
    let cipher = Aes256Gcm::new_from_slice(preview_key)
        .map_err(|_| InviteLinkError::Invalid("preview key"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &cbor,
                aad: &aad,
            },
        )
        .map_err(|_| InviteLinkError::Invalid("preview encryption failed"))?;
    if ciphertext.len() > MAX_ENCRYPTED_PREVIEW_BYTES {
        return Err(InviteLinkError::Invalid(
            "encryptedPreview exceeds 4096 bytes",
        ));
    }
    Ok(ciphertext)
}

/// Decrypt and strictly validate an `encryptedPreview` blob (for golden vectors & tests).
pub fn decrypt_preview(
    preview_key: &[u8; 32],
    nonce: &[u8; 12],
    invite_link_id: Uuid,
    sequencer_did: &str,
    ciphertext: &[u8],
) -> Result<InvitePreviewPlaintext, InviteLinkError> {
    if !(MIN_ENCRYPTED_PREVIEW_BYTES..=MAX_ENCRYPTED_PREVIEW_BYTES).contains(&ciphertext.len()) {
        return Err(InviteLinkError::PreviewDecryptionFailed);
    }
    let aad = preview_aad(invite_link_id, sequencer_did)?;
    let cipher = Aes256Gcm::new_from_slice(preview_key)
        .map_err(|_| InviteLinkError::PreviewDecryptionFailed)?;
    let raw = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| InviteLinkError::PreviewDecryptionFailed)?;
    if raw.len() > MAX_PREVIEW_PLAINTEXT_BYTES {
        return Err(InviteLinkError::PreviewDecryptionFailed);
    }
    let wire: WirePreviewPlaintext = serde_ipld_dagcbor::from_slice(&raw)
        .map_err(|_| InviteLinkError::PreviewDecryptionFailed)?;
    if wire.protocol != INVITE_PREVIEW_PROTOCOL || wire.version != INVITE_PREVIEW_VERSION {
        return Err(InviteLinkError::PreviewDecryptionFailed);
    }
    let cid_bytes: [u8; 16] = wire
        .conversation_id
        .as_ref()
        .try_into()
        .map_err(|_| InviteLinkError::PreviewDecryptionFailed)?;
    let conversation_id = Uuid::from_bytes(cid_bytes);
    CanonicalUuidV4::parse(&conversation_id.hyphenated().to_string())
        .map_err(|_| InviteLinkError::PreviewDecryptionFailed)?;
    let canonical =
        serde_ipld_dagcbor::to_vec(&wire).map_err(|_| InviteLinkError::PreviewDecryptionFailed)?;
    if canonical != raw {
        return Err(InviteLinkError::PreviewDecryptionFailed);
    }
    Ok(InvitePreviewPlaintext {
        conversation_id,
        title: wire.title,
        description: wire.description,
        inviter_handle: wire.inviter_handle,
    })
}

/// Inputs bound into the `sk_inv` proof-of-possession signature (`CATBIRD-CHAT-INVITE-LINK-PROOF\0`, Spec §5.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkProofInput {
    pub actor_device_id: Uuid,
    pub actor_did: String,
    pub conversation_id: Uuid,
    pub invite_link_id: Uuid,
    pub key_package_ref: [u8; 32],
    pub recovery_request_id: Uuid,
    pub sequencer_did: String,
    pub transition_id: Uuid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireLinkProofBody<'a> {
    actor_device_id: ByteBuf,
    actor_did: &'a str,
    conversation_id: ByteBuf,
    invite_link_id: ByteBuf,
    key_package_ref: ByteBuf,
    recovery_request_id: ByteBuf,
    sequencer_did: &'a str,
    transition_id: ByteBuf,
}

/// Construct the exact `sk_inv` proof-of-possession signing transcript:
/// `UTF8("CATBIRD-CHAT-INVITE-LINK-PROOF\0") || canonical-DAG-CBOR(...)`.
pub fn link_proof_transcript(input: &LinkProofInput) -> Result<Vec<u8>, InviteLinkError> {
    BareDid::parse(&input.actor_did)
        .map_err(|_| InviteLinkError::Invalid("actorDid must be bare DID"))?;
    BareDid::parse(&input.sequencer_did)
        .map_err(|_| InviteLinkError::Invalid("sequencerDid must be bare DID"))?;
    for id in [
        input.actor_device_id,
        input.conversation_id,
        input.invite_link_id,
        input.recovery_request_id,
        input.transition_id,
    ] {
        CanonicalUuidV4::parse(&id.hyphenated().to_string())
            .map_err(|_| InviteLinkError::Invalid("link proof UUID must be UUIDv4"))?;
    }
    let cbor = serde_ipld_dagcbor::to_vec(&WireLinkProofBody {
        actor_device_id: ByteBuf::from(input.actor_device_id.as_bytes().to_vec()),
        actor_did: &input.actor_did,
        conversation_id: ByteBuf::from(input.conversation_id.as_bytes().to_vec()),
        invite_link_id: ByteBuf::from(input.invite_link_id.as_bytes().to_vec()),
        key_package_ref: ByteBuf::from(input.key_package_ref.to_vec()),
        recovery_request_id: ByteBuf::from(input.recovery_request_id.as_bytes().to_vec()),
        sequencer_did: &input.sequencer_did,
        transition_id: ByteBuf::from(input.transition_id.as_bytes().to_vec()),
    })
    .map_err(|_| InviteLinkError::Invalid("link proof DAG-CBOR encoding"))?;
    let mut transcript = Vec::with_capacity(INVITE_LINK_PROOF_DOMAIN.len() + cbor.len());
    transcript.extend_from_slice(INVITE_LINK_PROOF_DOMAIN);
    transcript.extend_from_slice(&cbor);
    Ok(transcript)
}

/// Strictly verify `linkProofSignature` under stored 32-byte `pk_inv` (Byzantine-safe `O8`).
pub fn verify_link_proof(
    invite_public_key: &[u8; 32],
    input: &LinkProofInput,
    signature: &[u8; 64],
) -> Result<(), InviteLinkError> {
    let transcript = link_proof_transcript(input)?;
    verify_ed25519_strict(invite_public_key, &transcript, signature)
        .map_err(|_| InviteLinkError::InvalidProofSignature)
}

/// Sign a `linkProofSignature` using `sk_inv` seed (used by golden vector & integration tests).
pub fn sign_link_proof(
    signing_seed: &[u8; 32],
    input: &LinkProofInput,
) -> Result<[u8; 64], InviteLinkError> {
    let transcript = link_proof_transcript(input)?;
    let signing_key = SigningKey::from_bytes(signing_seed);
    Ok(signing_key.sign(&transcript).to_bytes())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireCoordinate<'a> {
    confirmation_tag: ByteBuf,
    conversation_id: ByteBuf,
    epoch: u64,
    generation: u64,
    group_context_hash: ByteBuf,
    group_id: ByteBuf,
    lifecycle: &'a str,
    state_version: u64,
}

/// Canonical DAG-CBOR encoding of `#conversationCoordinates` matching `transcript.rs` (`DagValue`).
pub fn canonical_coordinate_dag_cbor(coord: &PublicGroupSnapshotCoordinate) -> Vec<u8> {
    let lifecycle = match coord.lifecycle() {
        PublicGroupSnapshotLifecycle::Active => "active",
        PublicGroupSnapshotLifecycle::Superseded => "superseded",
    };
    serde_ipld_dagcbor::to_vec(&WireCoordinate {
        confirmation_tag: ByteBuf::from(coord.confirmation_tag().to_vec()),
        conversation_id: ByteBuf::from(coord.conversation_id().to_vec()),
        epoch: coord.epoch(),
        generation: coord.generation(),
        group_context_hash: ByteBuf::from(coord.group_context_hash().to_vec()),
        group_id: ByteBuf::from(coord.group_id().to_vec()),
        lifecycle,
        state_version: coord.state_version(),
    })
    .expect("closed conversationCoordinates always encodes to DAG-CBOR")
}

/// Compute the `I13` `sequencerReceipt.archiveCommitment` for `#inviteLinkRedemptionEntry` (Spec §5.4):
/// `SHA256("CATBIRD-CHAT-INVITE-REDEEM-COMMITMENT\0" || requestDigest || canonical-DAG-CBOR(serverFields.next))`.
pub fn invite_redeem_archive_commitment(
    request_digest: &[u8; 32],
    server_next_dag_cbor: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(INVITE_REDEEM_COMMITMENT_DOMAIN);
    digest.update(request_digest);
    digest.update(server_next_dag_cbor);
    digest.finalize().into()
}

/// Convenience wrapper computing `invite_redeem_archive_commitment` directly from a `PublicGroupSnapshotCoordinate`.
pub fn invite_redeem_archive_commitment_for_coordinate(
    request_digest: &[u8; 32],
    next: &PublicGroupSnapshotCoordinate,
) -> [u8; 32] {
    let next_cbor = canonical_coordinate_dag_cbor(next);
    invite_redeem_archive_commitment(request_digest, &next_cbor)
}

/// Compute the hashed denied-DID entry for `0xff01` Welcome attestation (Spec §5.5):
/// `SHA256("CATBIRD-CHAT-INVITE-DENIED-DID\0" || inviteLinkId_bytes16 || removedDid)`.
pub fn denied_did_hash(
    invite_link_id: Uuid,
    removed_did: &str,
) -> Result<[u8; 32], InviteLinkError> {
    CanonicalUuidV4::parse(&invite_link_id.hyphenated().to_string())
        .map_err(|_| InviteLinkError::Invalid("inviteLinkId must be UUIDv4"))?;
    BareDid::parse(removed_did)
        .map_err(|_| InviteLinkError::Invalid("removedDid must be bare DID"))?;
    let mut digest = Sha256::new();
    digest.update(INVITE_DENIED_DID_DOMAIN);
    digest.update(invite_link_id.as_bytes());
    digest.update(removed_did.as_bytes());
    Ok(digest.finalize().into())
}

/// Map `PublicGroupSnapshotCoordinate` to a JSON object matching `blue.catbird.chat.defs#conversationCoordinates`
/// (bare standard base64 for raw-JSON transcript projection, or `$bytes` via `read_projection`).
pub fn coordinate_to_raw_json(coord: &PublicGroupSnapshotCoordinate) -> serde_json::Value {
    use base64::engine::general_purpose::STANDARD;
    let lifecycle = match coord.lifecycle() {
        PublicGroupSnapshotLifecycle::Active => "active",
        PublicGroupSnapshotLifecycle::Superseded => "superseded",
    };
    serde_json::json!({
        "conversationId": Uuid::from_bytes(*coord.conversation_id()).hyphenated().to_string(),
        "generation": coord.generation(),
        "stateVersion": coord.state_version(),
        "groupId": STANDARD.encode(coord.group_id()),
        "epoch": coord.epoch(),
        "groupContextHash": STANDARD.encode(coord.group_context_hash()),
        "confirmationTag": STANDARD.encode(coord.confirmation_tag()),
        "lifecycle": lifecycle,
    })
}

/// Canonical DAG-CBOR key-ordering sanity helper: maps serialized via `serde_ipld_dagcbor`
/// always sort keys by RFC 8949 / DAG-CBOR bytewise encoded-key order (length-first, then lexicographic).
#[cfg(test)]
fn _cbor_map_key_order_check(map: &BTreeMap<String, u64>) -> Vec<u8> {
    serde_ipld_dagcbor::to_vec(map).expect("map encodes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_and_fragment_roundtrip_and_fail_closed() {
        let secret = [0x42u8; 32];
        let keys = derive_invite_keys(&secret).expect("derive keys");
        assert_eq!(
            validate_invite_public_key(&keys.public_key, &keys.invite_key_id).unwrap(),
            keys.public_key
        );
        assert!(validate_invite_public_key(&keys.public_key, "wrong").is_err());

        let link_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let frag = InviteLinkFragmentPayload {
            invite_link_id: link_id,
            invite_secret: secret,
            sequencer_did: "did:web:chat.catbird.blue".to_owned(),
            version: 1,
        };
        let encoded = encode_fragment_base64url(&frag).unwrap();
        assert!(!encoded.contains('='));
        assert_eq!(decode_fragment_base64url(&encoded).unwrap(), frag);

        // Wrong version must fail closed.
        let mut bad = frag.clone();
        bad.version = 2;
        assert!(encode_fragment_cbor(&bad).is_err());
        let bad_cbor = serde_ipld_dagcbor::to_vec(&WireFragmentPayload {
            i: ByteBuf::from(link_id.as_bytes().to_vec()),
            k: ByteBuf::from(secret.to_vec()),
            s: "did:web:chat.catbird.blue".to_owned(),
            v: 2,
        })
        .unwrap();
        assert!(decode_fragment_cbor(&bad_cbor).is_err());
    }

    #[test]
    fn preview_encrypt_decrypt_and_aad_binding() {
        let secret = [0x7Au8; 32];
        let keys = derive_invite_keys(&secret).unwrap();
        let nonce = [0x11u8; 12];
        let link_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let convo_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let pt = InvitePreviewPlaintext {
            conversation_id: convo_id,
            title: "Weekend Trip".to_owned(),
            description: Some("Packing list & flights".to_owned()),
            inviter_handle: Some("alice.bsky.social".to_owned()),
        };
        let ct = encrypt_preview(
            &keys.preview_key,
            &nonce,
            link_id,
            "did:web:chat.catbird.blue",
            &pt,
        )
        .unwrap();
        let sha: [u8; 32] = Sha256::digest(&ct).into();
        validate_encrypted_preview(&ct, &nonce, &sha).unwrap();

        let dec = decrypt_preview(
            &keys.preview_key,
            &nonce,
            link_id,
            "did:web:chat.catbird.blue",
            &ct,
        )
        .unwrap();
        assert_eq!(dec, pt);

        // Wrong sequencerDid in AAD fails authentication.
        assert!(decrypt_preview(
            &keys.preview_key,
            &nonce,
            link_id,
            "did:web:evil.example",
            &ct
        )
        .is_err());
    }

    #[test]
    fn link_proof_sign_and_verify_binds_every_field() {
        let secret = [0x55u8; 32];
        let keys = derive_invite_keys(&secret).unwrap();
        let input = LinkProofInput {
            actor_device_id: Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap(),
            actor_did: "did:plc:abcdefghijklmnopqrstuvwx".to_owned(),
            conversation_id: Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap(),
            invite_link_id: Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap(),
            key_package_ref: [0x99u8; 32],
            recovery_request_id: Uuid::parse_str("77777777-7777-4777-8777-777777777777").unwrap(),
            sequencer_did: "did:web:chat.catbird.blue".to_owned(),
            transition_id: Uuid::parse_str("88888888-8888-4888-8888-888888888888").unwrap(),
        };
        let sig = sign_link_proof(&keys.signing_seed, &input).unwrap();
        verify_link_proof(&keys.public_key, &input, &sig).unwrap();

        // Tampering with keyPackageRef or actorDid breaks verification.
        let mut tampered = input.clone();
        tampered.key_package_ref[0] ^= 0x01;
        assert!(verify_link_proof(&keys.public_key, &tampered, &sig).is_err());

        let mut tampered_did = input;
        tampered_did.actor_did = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz".to_owned();
        assert!(verify_link_proof(&keys.public_key, &tampered_did, &sig).is_err());
    }

    #[test]
    fn redeem_archive_commitment_and_denied_did_hash_are_deterministic() {
        let coord = PublicGroupSnapshotCoordinate::new(
            *Uuid::parse_str("55555555-5555-4555-8555-555555555555")
                .unwrap()
                .as_bytes(),
            0,
            2,
            [0xAAu8; 32],
            1,
            [0xBBu8; 32],
            [0xCCu8; 32],
            PublicGroupSnapshotLifecycle::Active,
        );
        let req_digest = [0x12u8; 32];
        let c1 = invite_redeem_archive_commitment_for_coordinate(&req_digest, &coord);
        let c2 =
            invite_redeem_archive_commitment(&req_digest, &canonical_coordinate_dag_cbor(&coord));
        assert_eq!(c1, c2);

        let link_id = Uuid::parse_str("66666666-6666-4666-8666-666666666666").unwrap();
        let h1 = denied_did_hash(link_id, "did:plc:abcdefghijklmnopqrstuvwx").unwrap();
        let h2 = denied_did_hash(link_id, "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn allowed_dids_validation_enforces_sort_uniqueness_and_cap() {
        assert!(validate_allowed_dids(&[]).is_err());
        assert!(validate_allowed_dids(&[
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        ])
        .is_ok());
        // Unsorted
        assert!(validate_allowed_dids(&[
            "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        ])
        .is_err());
        // Duplicate
        assert!(validate_allowed_dids(&[
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        ])
        .is_err());
    }

    #[test]
    fn matches_chat_invite_link_v1_golden_vectors() {
        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/generated-artifacts/chat-invite-link-v1/manifest.json");
        let raw = std::fs::read_to_string(&manifest_path).unwrap_or_else(|e| {
            panic!(
                "failed to read golden manifest {}: {e}",
                manifest_path.display()
            )
        });
        let manifest: serde_json::Value =
            serde_json::from_str(&raw).expect("golden manifest must be valid JSON");

        // 1. HKDF vectors
        for v in manifest["hkdfVectors"].as_array().unwrap() {
            let secret: [u8; 32] = hex::decode(v["inviteSecretHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let keys = derive_invite_keys(&secret).unwrap();
            assert_eq!(
                hex::encode(keys.signing_seed),
                v["inviteSigningSeedHex"].as_str().unwrap(),
                "hkdf signing seed mismatch for {}",
                v["id"]
            );
            assert_eq!(
                hex::encode(keys.public_key),
                v["invitePublicKeyHex"].as_str().unwrap(),
                "hkdf public key mismatch for {}",
                v["id"]
            );
            assert_eq!(
                hex::encode(Sha256::digest(keys.public_key)),
                v["invitePublicKeySha256Hex"].as_str().unwrap(),
                "hkdf pk sha256 mismatch for {}",
                v["id"]
            );
            assert_eq!(
                keys.invite_key_id,
                v["inviteKeyId"].as_str().unwrap(),
                "hkdf inviteKeyId mismatch for {}",
                v["id"]
            );
            assert_eq!(
                hex::encode(keys.preview_key),
                v["invitePreviewKeyHex"].as_str().unwrap(),
                "hkdf preview key mismatch for {}",
                v["id"]
            );
        }

        // 2. Fragment encode/decode vectors
        for v in manifest["fragmentVectors"].as_array().unwrap() {
            let payload = InviteLinkFragmentPayload {
                invite_link_id: Uuid::parse_str(v["inviteLinkId"].as_str().unwrap()).unwrap(),
                invite_secret: hex::decode(v["inviteSecretHex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                sequencer_did: v["sequencerDid"].as_str().unwrap().to_owned(),
                version: v["v"].as_u64().unwrap(),
            };
            let cbor = encode_fragment_cbor(&payload).unwrap();
            assert_eq!(
                hex::encode(&cbor),
                v["canonicalDagCborHex"].as_str().unwrap(),
                "fragment CBOR mismatch for {}",
                v["id"]
            );
            let b64 = encode_fragment_base64url(&payload).unwrap();
            assert_eq!(
                b64,
                v["fragmentBase64Url"].as_str().unwrap(),
                "fragment base64url mismatch for {}",
                v["id"]
            );
            assert_eq!(decode_fragment_base64url(&b64).unwrap(), payload);
        }

        // 3. Fragment negative rejection vectors
        for v in manifest["fragmentRejectionVectors"].as_array().unwrap() {
            let b64 = v["fragmentBase64Url"].as_str().unwrap();
            assert!(
                decode_fragment_base64url(b64).is_err(),
                "fragment rejection vector {} MUST fail base64url decode",
                v["id"]
            );
            if let Some(cbor_hex) = v.get("cborHex").and_then(|x| x.as_str()) {
                let raw = hex::decode(cbor_hex).unwrap();
                assert!(
                    decode_fragment_cbor(&raw).is_err(),
                    "fragment rejection vector {} MUST fail CBOR decode",
                    v["id"]
                );
            }
        }

        // 4. Preview AEAD vectors
        for v in manifest["previewVectors"].as_array().unwrap() {
            let preview_key: [u8; 32] = hex::decode(v["invitePreviewKeyHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let nonce: [u8; 12] = hex::decode(v["previewNonceHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let invite_link_id = Uuid::parse_str(v["inviteLinkId"].as_str().unwrap()).unwrap();
            let sequencer_did = v["sequencerDid"].as_str().unwrap();
            let aad = preview_aad(invite_link_id, sequencer_did).unwrap();
            assert_eq!(
                hex::encode(&aad),
                v["aadBytesHex"].as_str().unwrap(),
                "preview AAD mismatch for {}",
                v["id"]
            );
            let fields = &v["plaintextFields"];
            let plaintext = InvitePreviewPlaintext {
                conversation_id: Uuid::parse_str(fields["conversationId"].as_str().unwrap())
                    .unwrap(),
                title: fields["title"].as_str().unwrap().to_owned(),
                description: fields
                    .get("description")
                    .and_then(|x| x.as_str())
                    .map(str::to_owned),
                inviter_handle: fields
                    .get("inviterHandle")
                    .and_then(|x| x.as_str())
                    .map(str::to_owned),
            };
            let ct = encrypt_preview(
                &preview_key,
                &nonce,
                invite_link_id,
                sequencer_did,
                &plaintext,
            )
            .unwrap();
            assert_eq!(
                hex::encode(&ct),
                v["encryptedPreviewHex"].as_str().unwrap(),
                "preview ciphertext mismatch for {}",
                v["id"]
            );
            assert_eq!(
                hex::encode(Sha256::digest(&ct)),
                v["previewSha256Hex"].as_str().unwrap(),
                "preview sha256 mismatch for {}",
                v["id"]
            );
            let dec =
                decrypt_preview(&preview_key, &nonce, invite_link_id, sequencer_did, &ct).unwrap();
            assert_eq!(dec, plaintext);
        }

        // 5. Link proof vectors
        for v in manifest["linkProofVectors"].as_array().unwrap() {
            let seed: [u8; 32] = hex::decode(v["inviteSigningSeedHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let pk: [u8; 32] = hex::decode(v["invitePublicKeyHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let f = &v["fields"];
            let input = LinkProofInput {
                actor_device_id: Uuid::parse_str(f["actorDeviceId"].as_str().unwrap()).unwrap(),
                actor_did: f["actorDid"].as_str().unwrap().to_owned(),
                conversation_id: Uuid::parse_str(f["conversationId"].as_str().unwrap()).unwrap(),
                invite_link_id: Uuid::parse_str(f["inviteLinkId"].as_str().unwrap()).unwrap(),
                key_package_ref: hex::decode(f["keyPackageRefHex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                recovery_request_id: Uuid::parse_str(f["recoveryRequestId"].as_str().unwrap())
                    .unwrap(),
                sequencer_did: f["sequencerDid"].as_str().unwrap().to_owned(),
                transition_id: Uuid::parse_str(f["transitionId"].as_str().unwrap()).unwrap(),
            };
            let transcript = link_proof_transcript(&input).unwrap();
            assert_eq!(
                hex::encode(&transcript),
                v["transcriptHex"].as_str().unwrap(),
                "link proof transcript mismatch for {}",
                v["id"]
            );
            let sig = sign_link_proof(&seed, &input).unwrap();
            assert_eq!(
                hex::encode(sig),
                v["linkProofSignatureHex"].as_str().unwrap(),
                "link proof signature mismatch for {}",
                v["id"]
            );
            verify_link_proof(&pk, &input, &sig).unwrap();
        }

        // 6. Redeem commitment vectors (frozen I13 archiveCommitment)
        for v in manifest["redeemCommitmentVectors"].as_array().unwrap() {
            let req_digest: [u8; 32] = hex::decode(v["requestDigestHex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let n = &v["serverFieldsNext"];
            let lifecycle = match n["lifecycle"].as_str().unwrap() {
                "active" => PublicGroupSnapshotLifecycle::Active,
                "superseded" => PublicGroupSnapshotLifecycle::Superseded,
                other => panic!("unexpected lifecycle {other}"),
            };
            let coord = PublicGroupSnapshotCoordinate::new(
                *Uuid::parse_str(n["conversationId"].as_str().unwrap())
                    .unwrap()
                    .as_bytes(),
                n["generation"].as_u64().unwrap(),
                n["stateVersion"].as_u64().unwrap(),
                hex::decode(n["groupIdHex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                n["epoch"].as_u64().unwrap(),
                hex::decode(n["groupContextHashHex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                hex::decode(n["confirmationTagHex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                lifecycle,
            );
            let next_cbor = canonical_coordinate_dag_cbor(&coord);
            assert_eq!(
                hex::encode(&next_cbor),
                v["serverFieldsNextDagCborHex"].as_str().unwrap(),
                "serverFields.next CBOR mismatch for {}",
                v["id"]
            );
            let commitment = invite_redeem_archive_commitment_for_coordinate(&req_digest, &coord);
            assert_eq!(
                hex::encode(commitment),
                v["archiveCommitmentHex"].as_str().unwrap(),
                "archiveCommitment mismatch for {}",
                v["id"]
            );
        }

        // 7. Denied DID vectors
        for v in manifest["deniedDidVectors"].as_array().unwrap() {
            let link_id = Uuid::parse_str(v["inviteLinkId"].as_str().unwrap()).unwrap();
            let removed_did = v["removedDid"].as_str().unwrap();
            let hash = denied_did_hash(link_id, removed_did).unwrap();
            assert_eq!(
                hex::encode(hash),
                v["deniedDidHashHex"].as_str().unwrap(),
                "deniedDid hash mismatch for {}",
                v["id"]
            );
        }
    }
}
