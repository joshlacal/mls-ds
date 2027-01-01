//! Phase 1 Atmosphere Groups MLS Channel integration tests (real PostgreSQL).
//!
//! Exercises:
//! 1. `channel_skips_pairwise_blocks_on_join_keeps_on_admin_invite`
//! 2. `channel_moderator_rotates_invite_links`
//! 3. `channel_multi_member_admin_close_wipes_and_delivers_tombstone`
//! 4. `channel_kind_remains_immutable_across_reset`
//! 5. `channel_authorizer_seam_gates_join_and_send`

mod common;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use async_trait::async_trait;
use axum::{http::StatusCode, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use openmls::prelude::{
    tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, GroupId, KeyPackage,
    LeafNodeIndex, Lifetime, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, ProcessedMessageContent, ProtocolVersion, StagedWelcome,
    MIXED_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tls_codec::VLBytes;
use uuid::Uuid;

use catbird_server::{
    chat_protocol::{
        channel_auth::{
            ChannelAuthDecision, ChannelAuthError, ChannelJoinContext, ChannelMembershipAuthorizer,
            ChannelSendContext,
        },
        invite_link::{
            derive_invite_keys, encrypt_preview, sign_link_proof, InvitePreviewPlaintext,
            LinkProofInput,
        },
        relationship_policy::SimRelationshipRules,
        snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
        test_support::{
            sign_conversation_creation_for_test, sign_mutation_json_for_test,
            sign_reset_activation_with_migration_for_test,
        },
        wire::{
            validate_group_info, validate_key_package, GroupInfoValidationPolicy,
            KeyPackageValidationPolicy, MAX_GROUP_INFO_WIRE_BYTES, MAX_KEY_PACKAGE_WIRE_BYTES,
            XWING_CIPHERSUITE,
        },
    },
    federation::receipt::I13ReceiptSigner,
    storage::DbPool,
};
use common::{fresh_db::fresh_fully_migrated_db, http_acceptance as http};

const DEFAULT_DS_DID: &str = "did:web:chat.catbird.blue";

static SERVICE_DID_INIT: std::sync::Once = std::sync::Once::new();

fn ensure_test_env() {
    SERVICE_DID_INIT.call_once(|| {
        std::env::set_var("SERVICE_DID", DEFAULT_DS_DID);
    });
}

async fn send_post_json(
    router: &Router,
    device: &http::Device,
    nsid: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    http::cache_device_did(device).await;
    http::send(
        router.clone(),
        http::unsigned_json_request(device, nsid, body),
    )
    .await
}

async fn send_signed_get(
    router: &Router,
    ident: &Identity,
    nsid: &str,
    query: &str,
) -> (StatusCode, Value) {
    http::cache_device_did(&ident.device).await;
    http::send(
        router.clone(),
        http::signed_get_request(&ident.device, &ident.ed25519, nsid, query),
    )
    .await
}

struct Identity {
    device: http::Device,
    ed25519: Ed25519SigningKey,
    key_id: String,
    auth_generation: i64,
}

impl Identity {
    async fn enroll(pool: &DbPool) -> Self {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let ed25519 = Ed25519SigningKey::from_bytes(&seed);
        let pk = ed25519.verifying_key().to_bytes();

        let signing = http::random_p256();
        let jwk = http::public_jwk(&signing);
        let jkt = http::jwk_thumbprint(&jwk);
        let did = http::random_did();
        let device_id = Uuid::new_v4();
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await
            .expect("clock");

        sqlx::query("INSERT INTO chat.principals(user_did, created_at) VALUES($1, $2)")
            .bind(&did)
            .bind(now)
            .execute(pool)
            .await
            .expect("principal");
        let key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
            .bind(pk.as_slice())
            .fetch_one(pool)
            .await
            .expect("key_id");
        sqlx::query(
            "INSERT INTO chat.devices \
                (user_did, device_id, device_name, status, dpop_jkt, auth_generation, capabilities, created_at, updated_at) \
             VALUES ($1, $2, 'channel-test', 'active', NULL, 1, chat.protocol_capabilities(), $3, $3)",
        )
        .bind(&did)
        .bind(device_id)
        .bind(now)
        .execute(pool)
        .await
        .expect("device");
        sqlx::query(
            "INSERT INTO chat.device_keys \
                (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
             VALUES ($1, $2, $3, $4, 1, $5)",
        )
        .bind(&did)
        .bind(device_id)
        .bind(&key_id)
        .bind(pk.as_slice())
        .bind(now)
        .execute(pool)
        .await
        .expect("device_key");

        let device = http::Device {
            did,
            device_id,
            signing,
            jwk,
            jkt,
        };
        http::cache_device_did(&device).await;
        http::register_read_key(device.device_id, &ed25519);
        Self {
            device,
            ed25519,
            key_id,
            auth_generation: 1,
        }
    }

    fn credential_bytes(&self) -> Vec<u8> {
        format!("{}#{}", self.device.did, self.device.device_id).into_bytes()
    }

    fn mls_signer(&self, provider: &openmls_libcrux_crypto::Provider) -> SignatureKeyPair {
        let signer = SignatureKeyPair::from_raw(
            XWING_CIPHERSUITE.signature_algorithm(),
            self.ed25519.to_bytes().to_vec(),
            self.ed25519.verifying_key().to_bytes().to_vec(),
        );
        signer.store(provider.storage()).expect("store signer");
        signer
    }

    fn mint_key_package(
        &self,
        provider: &openmls_libcrux_crypto::Provider,
        signer: &SignatureKeyPair,
        at: DateTime<Utc>,
        lifetime_hours: i64,
    ) -> MintedKeyPackage {
        let credential = self.credential_bytes();
        let lifetime = Lifetime::init(
            (at - Duration::minutes(1)).timestamp() as u64,
            (at + Duration::hours(lifetime_hours)).timestamp() as u64,
        );
        let capabilities = mls_capabilities();
        let kp = KeyPackage::builder()
            .key_package_lifetime(lifetime)
            .leaf_node_capabilities(capabilities)
            .build(
                XWING_CIPHERSUITE,
                provider,
                signer,
                CredentialWithKey {
                    credential: BasicCredential::new(credential.clone()).into(),
                    signature_key: self.ed25519.verifying_key().to_bytes().to_vec().into(),
                },
            )
            .expect("build key package")
            .key_package()
            .clone();
        let wrapper = MlsMessageOut::from(kp.clone())
            .tls_serialize_detached()
            .expect("serialize key package");
        let validated = validate_key_package(
            &wrapper,
            KeyPackageValidationPolicy {
                expected_basic_credential: &credential,
                expected_signature_key: self.ed25519.verifying_key().as_bytes(),
                now_unix_seconds: at.timestamp() as u64,
                max_bytes: MAX_KEY_PACKAGE_WIRE_BYTES,
            },
        )
        .expect("validate key package");
        let sha256: [u8; 32] = Sha256::digest(&wrapper).into();
        let kp_ref = *validated.key_package_ref();
        MintedKeyPackage {
            key_package: kp,
            wrapper,
            sha256,
            kp_ref,
        }
    }
}

struct MintedKeyPackage {
    key_package: KeyPackage,
    wrapper: Vec<u8>,
    sha256: [u8; 32],
    kp_ref: [u8; 32],
}

impl MintedKeyPackage {
    fn artifact_json(&self) -> Value {
        json!({
            "framing": "mlsMessage",
            "contentType": "keyPackage",
            "bytes": { "$bytes": STANDARD.encode(&self.wrapper) },
            "sha256": { "$bytes": STANDARD.encode(self.sha256) },
            "keyPackageRef": { "$bytes": STANDARD.encode(self.kp_ref) },
        })
    }
}

fn mls_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[XWING_CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

fn ts_ms(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn load_head_coord(
    pool: &DbPool,
    conversation_id: Uuid,
) -> (PublicGroupSnapshotCoordinate, Value) {
    let row = sqlx::query(
        "SELECT c.current_generation, c.current_state_version, gs.group_id, \
                gs.epoch, gs.group_context_hash, gs.confirmation_tag \
           FROM chat.conversations c \
           JOIN chat.generation_states gs \
             ON gs.conversation_id = c.conversation_id \
            AND gs.generation = c.current_generation \
            AND gs.state_version = c.current_state_version \
          WHERE c.conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_one(pool)
    .await
    .expect("load head");
    let generation: i64 = row.get("current_generation");
    let state_version: i64 = row.get("current_state_version");
    let group_id: Vec<u8> = row.get("group_id");
    let epoch: i64 = row.get("epoch");
    let gch: Vec<u8> = row.get("group_context_hash");
    let ctag: Vec<u8> = row.get("confirmation_tag");
    let group_id_arr: [u8; 32] = group_id.clone().try_into().expect("group_id 32");
    let gch_arr: [u8; 32] = gch.clone().try_into().expect("gch 32");
    let ctag_arr: [u8; 32] = ctag.clone().try_into().expect("ctag 32");
    let coord = PublicGroupSnapshotCoordinate::new(
        *conversation_id.as_bytes(),
        generation as u64,
        state_version as u64,
        group_id_arr,
        epoch as u64,
        gch_arr,
        ctag_arr,
        PublicGroupSnapshotLifecycle::Active,
    );
    let val = json!({
        "conversationId": conversation_id.hyphenated().to_string(),
        "generation": generation,
        "stateVersion": state_version,
        "groupId": STANDARD.encode(&group_id),
        "epoch": epoch,
        "groupContextHash": STANDARD.encode(&gch),
        "confirmationTag": STANDARD.encode(&ctag),
        "lifecycle": "active",
    });
    (coord, val)
}

fn next_state_version_coord(prior: &Value) -> Value {
    let mut next = prior.clone();
    next["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap() + 1);
    next
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PriorAad<'a> {
    #[serde(with = "serde_bytes")]
    confirmation_tag: &'a [u8],
    #[serde(with = "serde_bytes")]
    conversation_id: &'a [u8],
    epoch: u64,
    generation: u64,
    #[serde(with = "serde_bytes")]
    group_context_hash: &'a [u8],
    #[serde(with = "serde_bytes")]
    group_id: &'a [u8],
    lifecycle: &'a str,
    state_version: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CommitAad<'a> {
    #[serde(with = "serde_bytes")]
    conversation_id: &'a [u8],
    generation: u64,
    prior: PriorAad<'a>,
    protocol_version: &'a str,
    #[serde(with = "serde_bytes")]
    transition_id: &'a [u8],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OriginalSenderAttestationAad<'a> {
    sender_did: &'a str,
    #[serde(with = "serde_bytes")]
    sender_device_id: &'a [u8],
    #[serde(with = "serde_bytes")]
    sender_transport_pubkey: &'a [u8],
    #[serde(with = "serde_bytes")]
    signature: &'a [u8],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MessageAad<'a> {
    #[serde(with = "serde_bytes")]
    archive_commitment: &'a [u8],
    #[serde(with = "serde_bytes")]
    conversation_id: &'a [u8],
    generation: u64,
    #[serde(with = "serde_bytes")]
    message_id: &'a [u8],
    original_sender_attestation: OriginalSenderAttestationAad<'a>,
    prior: PriorAad<'a>,
    protocol_version: &'a str,
}

fn commit_aad_bytes(
    conversation_id: Uuid,
    transition_id: Uuid,
    prior: &PublicGroupSnapshotCoordinate,
) -> Vec<u8> {
    let canonical = serde_ipld_dagcbor::to_vec(&CommitAad {
        protocol_version: "1",
        conversation_id: conversation_id.as_bytes(),
        generation: prior.generation(),
        transition_id: transition_id.as_bytes(),
        prior: PriorAad {
            conversation_id: conversation_id.as_bytes(),
            generation: prior.generation(),
            state_version: prior.state_version(),
            group_id: prior.group_id(),
            epoch: prior.epoch(),
            group_context_hash: prior.group_context_hash(),
            confirmation_tag: prior.confirmation_tag(),
            lifecycle: "active",
        },
    })
    .expect("commit aad cbor");
    let mut out = b"CATBIRD-CHAT-MLS-AAD-COMMIT\0".to_vec();
    out.extend_from_slice(&canonical);
    out
}

fn message_aad_bytes(
    prior: &PublicGroupSnapshotCoordinate,
    message_id: Uuid,
    archive_commitment: &[u8; 32],
    sender_did: &str,
    sender_device_id: &[u8; 16],
    sender_public_key: &[u8; 32],
    signature: &[u8; 64],
) -> Vec<u8> {
    let canonical = serde_ipld_dagcbor::to_vec(&MessageAad {
        protocol_version: "1",
        conversation_id: prior.conversation_id(),
        generation: prior.generation(),
        message_id: message_id.as_bytes(),
        archive_commitment,
        original_sender_attestation: OriginalSenderAttestationAad {
            sender_did,
            sender_device_id,
            sender_transport_pubkey: sender_public_key,
            signature,
        },
        prior: PriorAad {
            conversation_id: prior.conversation_id(),
            generation: prior.generation(),
            state_version: prior.state_version(),
            group_id: prior.group_id(),
            epoch: prior.epoch(),
            group_context_hash: prior.group_context_hash(),
            confirmation_tag: prior.confirmation_tag(),
            lifecycle: "active",
        },
    })
    .expect("message aad cbor");
    let mut out = b"CATBIRD-CHAT-MLS-AAD-MESSAGE\0".to_vec();
    out.extend_from_slice(&canonical);
    out
}

/// Create a `"group"` or `"channel"` conversation via `POST /xrpc/blue.catbird.chat.createConversation`
/// backed by a live OpenMLS `MlsGroup` so tests can issue genuine Commits & application messages.
async fn create_live_conversation(
    router: &Router,
    kind: &str,
    creator: &Identity,
) -> (
    Uuid,
    openmls_libcrux_crypto::Provider,
    SignatureKeyPair,
    MlsGroup,
) {
    let conversation_id = Uuid::new_v4();
    let now = Utc::now();
    let provider = openmls_libcrux_crypto::Provider::new().expect("provider");
    let signer = creator.mls_signer(&provider);
    let lifetime = Lifetime::init(
        (now - Duration::minutes(1)).timestamp() as u64,
        (now + Duration::hours(24)).timestamp() as u64,
    );
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(XWING_CIPHERSUITE)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(mls_capabilities())
        .lifetime(lifetime)
        .build();
    let group_id: [u8; 32] = Sha256::digest(conversation_id.as_bytes()).into();
    let group = MlsGroup::new_with_group_id(
        &provider,
        &signer,
        &config,
        GroupId::from_slice(&group_id),
        CredentialWithKey {
            credential: BasicCredential::new(creator.credential_bytes()).into(),
            signature_key: creator.ed25519.verifying_key().to_bytes().to_vec().into(),
        },
    )
    .expect("create openmls group");
    let group_info_bytes = group
        .export_group_info(provider.crypto(), &signer, true)
        .expect("export group info")
        .tls_serialize_detached()
        .expect("serialize group info");
    let validated_gi = validate_group_info(
        &group_info_bytes,
        GroupInfoValidationPolicy {
            expected_basic_credential: &creator.credential_bytes(),
            expected_signature_key: creator.ed25519.verifying_key().as_bytes(),
            now_unix_seconds: now.timestamp() as u64,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_members: 100,
        },
    )
    .expect("genesis group info must verify");
    let gch: [u8; 32] = *validated_gi.group_context_hash();
    let ctag: [u8; 32] = *validated_gi.confirmation_tag();

    let transition_id = Uuid::new_v4();
    let ciphertext = [0x99_u8; 16];
    let body = json!({
        "$type": "blue.catbird.chat.defs#creationBody",
        "signatureDomain": "CATBIRD-CHAT-CREATE\u{0000}",
        "conversationId": conversation_id,
        "transitionId": transition_id,
        "conversationKind": kind,
        "absence": true,
        "actorDid": creator.device.did,
        "actorDeviceId": creator.device.device_id,
        "keyId": creator.key_id,
        "authGeneration": 1,
        "idempotencyKey": transition_id,
        "signedAt": ts_ms(now),
        "next": {
            "conversationId": conversation_id,
            "generation": 0,
            "stateVersion": 0,
            "groupId": STANDARD.encode(group_id),
            "epoch": 0,
            "groupContextHash": STANDARD.encode(gch),
            "confirmationTag": STANDARD.encode(ctag),
            "lifecycle": "active",
        },
        "manifest": {
            "participants": [{
                "userDid": creator.device.did,
                "status": "active",
                "role": "admin",
            }],
            "actorLeaf": {
                "userDid": creator.device.did,
                "deviceId": creator.device.device_id,
                "leafOrigin": "genesis",
            },
        },
        "genesisGroupInfo": {
            "framing": "mlsMessage",
            "contentType": "groupInfo",
            "bytes": STANDARD.encode(&group_info_bytes),
            "sha256": STANDARD.encode(Sha256::digest(&group_info_bytes)),
        },
        "metadataSnapshot": {
            "coordinate": {
                "conversationId": STANDARD.encode(conversation_id.as_bytes()),
                "generation": 0,
                "groupId": STANDARD.encode(group_id),
                "epoch": 0,
                "groupContextHash": STANDARD.encode(gch),
                "confirmationTag": STANDARD.encode(ctag),
            },
            "originTransitionId": transition_id,
            "metadataVersion": 1,
            "nonce": STANDARD.encode([0x73_u8; 12]),
            "ciphertext": STANDARD.encode(ciphertext),
            "ciphertextSha256": STANDARD.encode(Sha256::digest(ciphertext)),
            "ciphertextSize": ciphertext.len(),
            "authorProof": {
                "authorDid": creator.device.did,
                "authorDeviceId": creator.device.device_id,
                "authorKeyId": creator.key_id,
                "signaturePublicKey": STANDARD.encode(creator.ed25519.verifying_key().to_bytes()),
                "authGenerationAtOrigin": 1,
                "originTransitionId": transition_id,
                "originSeq": 1,
                "roleAtOrigin": "admin",
                "deviceStatusAtOrigin": "active",
            },
        },
    });
    let signed = sign_mutation_json_for_test(&body, &creator.ed25519).expect("sign create");
    let (status, resp) = send_post_json(
        router,
        &creator.device,
        "blue.catbird.chat.createConversation",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "createConversation({kind})={resp}");
    (conversation_id, provider, signer, group)
}

#[allow(clippy::too_many_arguments)]
async fn create_invite_link(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    mode: &str,
    max_uses: Option<i64>,
    replace_invite_link_id: Option<Uuid>,
) -> (StatusCode, Value, Uuid, [u8; 32]) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let next = next_state_version_coord(&prior);
    let invite_link_id = Uuid::new_v4();
    let transition_id = Uuid::new_v4();
    let mut invite_secret = [0u8; 32];
    invite_secret[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    invite_secret[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let derived = derive_invite_keys(&invite_secret).expect("derive keys");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&Uuid::new_v4().as_bytes()[..12]);
    let encrypted_preview = encrypt_preview(
        &derived.preview_key,
        &nonce,
        invite_link_id,
        DEFAULT_DS_DID,
        &InvitePreviewPlaintext {
            conversation_id,
            title: "#general".to_owned(),
            description: Some("Workspace channel".to_owned()),
            inviter_handle: None,
        },
    )
    .expect("encrypt preview");
    let preview_sha256: [u8; 32] = Sha256::digest(&encrypted_preview).into();
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkCreateBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-CREATE\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior,
        "next": next,
        "inviteLinkId": invite_link_id.hyphenated().to_string(),
        "invitePublicKey": STANDARD.encode(derived.public_key),
        "inviteKeyId": derived.invite_key_id,
        "mode": mode,
        "previewSha256": STANDARD.encode(preview_sha256),
        "previewNonce": STANDARD.encode(nonce),
        "signedAt": ts_ms(Utc::now()),
    });
    if let Some(m) = max_uses {
        body["maxUses"] = json!(m);
    }
    if let Some(rep) = replace_invite_link_id {
        body["replaceInviteLinkId"] = json!(rep.hyphenated().to_string());
    }
    let signed_req = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign create link");
    let req_payload = json!({
        "signedRequest": signed_req,
        "encryptedPreview": { "$bytes": STANDARD.encode(&encrypted_preview) },
    });
    let (status, resp) = send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.createInviteLink",
        serde_json::to_vec(&req_payload).unwrap(),
    )
    .await;
    (status, resp, invite_link_id, invite_secret)
}

async fn revoke_invite_link(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    invite_link_id: Uuid,
) -> (StatusCode, Value) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let next = next_state_version_coord(&prior);
    let transition_id = Uuid::new_v4();
    let body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior,
        "next": next,
        "inviteLinkId": invite_link_id.hyphenated().to_string(),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_req = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign revoke");
    send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.revokeInviteLink",
        serde_json::to_vec(&json!({ "signedRequest": signed_req })).unwrap(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn redeem_invite_link(
    router: &Router,
    redeemer: &Identity,
    conversation_id: Uuid,
    invite_link_id: Uuid,
    invite_secret: &[u8; 32],
    kp: &MintedKeyPackage,
    delegation_token: Option<&str>,
) -> (StatusCode, Value, Uuid) {
    let derived = derive_invite_keys(invite_secret).expect("derive keys");
    let recovery_request_id = Uuid::new_v4();
    let transition_id = Uuid::new_v4();
    let link_proof = sign_link_proof(
        &derived.signing_seed,
        &LinkProofInput {
            actor_device_id: redeemer.device.device_id,
            actor_did: redeemer.device.did.clone(),
            conversation_id,
            invite_link_id,
            key_package_ref: kp.kp_ref,
            recovery_request_id,
            sequencer_did: DEFAULT_DS_DID.to_owned(),
            transition_id,
        },
    )
    .expect("sign link proof");
    let body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "sequencerDid": DEFAULT_DS_DID,
        "inviteLinkId": invite_link_id.hyphenated().to_string(),
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": redeemer.device.did,
        "actorDeviceId": redeemer.device.device_id.hyphenated().to_string(),
        "keyId": redeemer.key_id,
        "authGeneration": redeemer.auth_generation,
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "keyPackageRef": STANDARD.encode(kp.kp_ref),
        "linkProofSignature": STANDARD.encode(link_proof),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_req = sign_mutation_json_for_test(&body, &redeemer.ed25519).expect("sign redeem");
    let mut payload = json!({
        "signedRequest": signed_req,
        "keyPackage": kp.artifact_json(),
    });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    let (status, resp) = send_post_json(
        router,
        &redeemer.device,
        "blue.catbird.chat.redeemInviteLink",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await;
    (status, resp, recovery_request_id)
}

/// Fulfill an open `joinAdd` recovery request via real OpenMLS `add_members` + `submitTransition`,
/// returning the newly joined member's live `MlsGroup` AND the raw Commit bytes so other live
/// `MlsGroup` instances in the test can process it.
#[allow(clippy::too_many_arguments)]
async fn fulfill_join_add(
    pool: &DbPool,
    router: &Router,
    fulfiller: &Identity,
    fulfiller_provider: &openmls_libcrux_crypto::Provider,
    fulfiller_signer: &SignatureKeyPair,
    fulfiller_group: &mut MlsGroup,
    joiner: &Identity,
    joiner_provider: &openmls_libcrux_crypto::Provider,
    joiner_kp: &MintedKeyPackage,
    conversation_id: Uuid,
    recovery_request_id: Uuid,
) -> (MlsGroup, Vec<u8>) {
    let (prior_coord, prior_json) = load_head_coord(pool, conversation_id).await;
    let transition_id = Uuid::new_v4();
    let welcome_id = Uuid::new_v4();
    let aad = commit_aad_bytes(conversation_id, transition_id, &prior_coord);
    fulfiller_group.set_aad(aad.clone());
    let (commit_out, welcome_out, add_group_info) = fulfiller_group
        .add_members(
            fulfiller_provider,
            fulfiller_signer,
            &[joiner_kp.key_package.clone()],
        )
        .expect("openmls add_members");
    let commit_bytes = commit_out.tls_serialize_detached().expect("commit bytes");
    let welcome_bytes = welcome_out.tls_serialize_detached().expect("welcome bytes");
    fulfiller_group
        .merge_pending_commit(fulfiller_provider)
        .expect("merge add commit");

    let add_gc = add_group_info
        .expect("add group info")
        .group_context()
        .tls_serialize_detached()
        .expect("serialize group context");
    let next_gch: [u8; 32] = Sha256::digest(&add_gc).into();
    let encoded_ctag = fulfiller_group
        .confirmation_tag()
        .tls_serialize_detached()
        .expect("serialize ctag");
    assert_eq!(encoded_ctag.first(), Some(&32));
    let next_ctag: [u8; 32] = encoded_ctag[1..33].try_into().expect("next ctag");
    let next_sv = prior_coord.state_version() + 1;
    let next_epoch = fulfiller_group.epoch().as_u64();

    // Load current metadata snapshot so we re-bind its coordinate cleanly.
    let state_resp = send_signed_get(
        router,
        fulfiller,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            fulfiller.device.device_id, conversation_id
        ),
    )
    .await;
    assert_eq!(state_resp.0, StatusCode::OK, "state={}", state_resp.1);
    let mut meta = state_resp.1["state"]["metadataSnapshot"].clone();
    let mut fresh_nonce = [0u8; 12];
    fresh_nonce.copy_from_slice(&Uuid::new_v4().as_bytes()[..12]);
    meta["nonce"] = json!(STANDARD.encode(fresh_nonce));
    meta["coordinate"]["epoch"] = json!(next_epoch);
    meta["coordinate"]["groupContextHash"] = json!(STANDARD.encode(next_gch));
    meta["coordinate"]["confirmationTag"] = json!(STANDARD.encode(next_ctag));
    // Flatten {"$bytes": ...} inside metadataSnapshot to bare base64 for canonical signing.
    flatten_bytes_in_value(&mut meta);
    let mut aad_prior_json = prior_json.clone();
    aad_prior_json["conversationId"] = json!(STANDARD.encode(conversation_id.as_bytes()));

    let body = json!({
        "$type": "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
        "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\u{0000}",
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": fulfiller.device.did,
        "actorDeviceId": fulfiller.device.device_id.hyphenated().to_string(),
        "keyId": fulfiller.key_id,
        "authGeneration": fulfiller.auth_generation,
        "prior": prior_json,
        "next": {
            "conversationId": conversation_id.hyphenated().to_string(),
            "generation": prior_coord.generation(),
            "stateVersion": next_sv,
            "groupId": STANDARD.encode(prior_coord.group_id()),
            "epoch": next_epoch,
            "groupContextHash": STANDARD.encode(next_gch),
            "confirmationTag": STANDARD.encode(next_ctag),
            "lifecycle": "active",
        },
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "commit": {
            "framing": "mlsMessage",
            "contentType": "publicMessageCommit",
            "bytes": STANDARD.encode(&commit_bytes),
            "sha256": STANDARD.encode(Sha256::digest(&commit_bytes)),
        },
        "aad": {
            "protocolVersion": "1",
            "conversationId": STANDARD.encode(conversation_id.as_bytes()),
            "generation": prior_coord.generation(),
            "transitionId": STANDARD.encode(transition_id.as_bytes()),
            "prior": aad_prior_json,
        },
        "manifest": {
            "participantChanges": [],
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                "userDid": joiner.device.did,
                "deviceId": joiner.device.device_id.hyphenated().to_string(),
                "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
                "keyPackageRef": STANDARD.encode(joiner_kp.kp_ref),
            }],
            "leafRecoveryRequestId": recovery_request_id.hyphenated().to_string(),
            "welcomeBundle": {
                "welcomeId": welcome_id.hyphenated().to_string(),
                "framing": "mlsMessage",
                "contentType": "welcome",
                "opaqueWelcome": STANDARD.encode(&welcome_bytes),
                "sha256": STANDARD.encode(Sha256::digest(&welcome_bytes)),
                "deliveries": [{
                    "recipientDid": joiner.device.did,
                    "recipientDeviceId": joiner.device.device_id.hyphenated().to_string(),
                    "provenance": {
                        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
                        "keyPackageRef": STANDARD.encode(joiner_kp.kp_ref),
                    },
                }],
            },
        },
        "metadataSnapshot": meta,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed = sign_mutation_json_for_test(&body, &fulfiller.ed25519).expect("sign fulfill");
    signed["$type"] = json!("blue.catbird.chat.defs#signedLeafRecoveryFulfillment");
    let (status, resp) = send_post_json(
        router,
        &fulfiller.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "fulfill_join_add={resp}");

    let welcome_in = match MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
        .expect("decode welcome")
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected Welcome"),
    };
    let join_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let staged = StagedWelcome::new_from_welcome(joiner_provider, &join_config, welcome_in, None)
        .expect("stage welcome");
    let joiner_group = staged.into_group(joiner_provider).expect("into group");
    (joiner_group, commit_bytes)
}

fn process_commit_on_group(
    provider: &openmls_libcrux_crypto::Provider,
    group: &mut MlsGroup,
    commit_bytes: &[u8],
) {
    let msg_in = MlsMessageIn::tls_deserialize_exact(commit_bytes).expect("decode commit");
    let protocol_msg = msg_in.try_into_protocol_message().expect("protocol msg");
    let processed = group
        .process_message(provider, protocol_msg)
        .expect("process commit");
    if let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() {
        group
            .merge_staged_commit(provider, *staged)
            .expect("merge staged commit");
    } else {
        panic!("expected staged commit");
    }
}

fn flatten_bytes_in_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(Value::String(s)) = map.get("$bytes") {
                    *value = Value::String(s.clone());
                    return;
                }
            }
            for v in map.values_mut() {
                flatten_bytes_in_value(v);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                flatten_bytes_in_value(item);
            }
        }
        _ => {}
    }
}

async fn submit_policy_transition(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    mut changes: Value,
) -> (StatusCode, Value) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let tid = Uuid::new_v4();
    if let Some(items) = changes.as_array_mut() {
        for item in items {
            if item.get("$type").and_then(Value::as_str)
                == Some("blue.catbird.chat.defs#addParticipant")
            {
                if let Some(obj) = item.as_object_mut() {
                    obj.entry("status").or_insert_with(|| json!("pending"));
                    obj.entry("role").or_insert_with(|| json!("member"));
                    obj.entry("invitationProvenance").or_insert_with(|| {
                        json!({
                            "invitedByDid": actor.device.did,
                            "invitedByDeviceId": actor.device.device_id.hyphenated().to_string(),
                            "invitationTransitionId": tid.hyphenated().to_string(),
                        })
                    });
                }
            }
        }
    }
    let body = json!({
        "$type": "blue.catbird.chat.defs#policyTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-POLICY\u{0000}",
        "transitionId": tid.hyphenated().to_string(),
        "idempotencyKey": tid.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "participantChanges": changes,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign policy");
    signed["$type"] = json!("blue.catbird.chat.defs#signedPolicyTransition");
    send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_channel_message(
    pool: &DbPool,
    router: &Router,
    sender: &Identity,
    sender_provider: &openmls_libcrux_crypto::Provider,
    sender_signer: &SignatureKeyPair,
    sender_group: &mut MlsGroup,
    conversation_id: Uuid,
    plaintext: &[u8],
    delegation_token: Option<&str>,
) -> (StatusCode, Value) {
    let (prior_coord, prior_json) = load_head_coord(pool, conversation_id).await;
    let message_id = Uuid::new_v4();
    let archive_commitment: [u8; 32] = Sha256::digest(plaintext).into();
    let sender_pubkey = sender.ed25519.verifying_key().to_bytes();
    let original_sender_signature = sender
        .ed25519
        .sign(
            &catbird_server::federation::receipt::original_sender_archive_transcript_v2(
                &sender.device.did,
                &sender.device.device_id.to_string(),
                &sender_pubkey,
                &conversation_id.to_string(),
                &message_id.to_string(),
                &archive_commitment,
            ),
        )
        .to_bytes();
    let aad = message_aad_bytes(
        &prior_coord,
        message_id,
        &archive_commitment,
        &sender.device.did,
        sender.device.device_id.as_bytes(),
        &sender_pubkey,
        &original_sender_signature,
    );
    sender_group.set_aad(aad);
    let msg_out = sender_group
        .create_message(sender_provider, sender_signer, plaintext)
        .expect("openmls create_message");
    let msg_bytes = msg_out.tls_serialize_detached().expect("msg bytes");
    let mut aad_prior_json = prior_json.clone();
    aad_prior_json["conversationId"] = json!(STANDARD.encode(conversation_id.as_bytes()));
    let body = json!({
        "$type": "blue.catbird.chat.defs#applicationSendBody",
        "signatureDomain": "CATBIRD-CHAT-MESSAGE\u{0000}",
        "messageId": message_id.hyphenated().to_string(),
        "actorDid": sender.device.did,
        "actorDeviceId": sender.device.device_id.hyphenated().to_string(),
        "keyId": sender.key_id,
        "authGeneration": sender.auth_generation,
        "sendCounter": 1,
        "prior": prior_json,
        "aad": {
            "protocolVersion": "1",
            "conversationId": STANDARD.encode(conversation_id.as_bytes()),
            "generation": prior_coord.generation(),
            "messageId": STANDARD.encode(message_id.as_bytes()),
            "archiveCommitment": STANDARD.encode(archive_commitment),
            "originalSenderAttestation": {
                "senderDid": sender.device.did,
                "senderDeviceId": sender.device.device_id.hyphenated().to_string(),
                "senderTransportPubkey": STANDARD.encode(sender_pubkey),
                "signature": STANDARD.encode(original_sender_signature),
            },
            "prior": aad_prior_json,
        },
        "applicationMessage": {
            "framing": "mlsMessage",
            "contentType": "privateMessageApplication",
            "bytes": STANDARD.encode(&msg_bytes),
            "sha256": STANDARD.encode(Sha256::digest(&msg_bytes)),
        },
        "blobBindings": [],
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&body, &sender.ed25519).expect("sign sendMessage");
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    send_post_json(
        router,
        &sender.device,
        "blue.catbird.chat.sendMessage",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestExtension {
    extension_type: u16,
    extension_data: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestGroupContext {
    protocol_version: u16,
    ciphersuite: u16,
    group_id: VLBytes,
    epoch: u64,
    tree_hash: VLBytes,
    confirmed_transcript_hash: VLBytes,
    extensions: Vec<TestExtension>,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestGroupInfo {
    context: TestGroupContext,
    extensions: Vec<TestExtension>,
    confirmation_tag: VLBytes,
    signer: u32,
    signature: VLBytes,
}

#[derive(Clone, Debug, tls_codec::TlsSerialize, tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct TestGroupInfoEnvelope {
    version: u16,
    wire_format: u16,
    group_info: TestGroupInfo,
}

fn exported_group_coordinate(
    group: &MlsGroup,
    provider: &openmls_libcrux_crypto::Provider,
    signer: &SignatureKeyPair,
) -> ([u8; 32], [u8; 32]) {
    let encoded = group
        .export_group_info(provider.crypto(), signer, true)
        .expect("export coordinate GroupInfo")
        .tls_serialize_detached()
        .expect("serialize coordinate GroupInfo");
    let envelope =
        TestGroupInfoEnvelope::tls_deserialize_exact(&encoded).expect("parse coordinate GroupInfo");
    let context_hash = Sha256::digest(
        envelope
            .group_info
            .context
            .tls_serialize_detached()
            .expect("serialize coordinate GroupContext"),
    )
    .into();
    let confirmation_tag = envelope
        .group_info
        .confirmation_tag
        .as_slice()
        .try_into()
        .expect("32-byte confirmation tag");
    (context_hash, confirmation_tag)
}

#[allow(clippy::too_many_arguments)]
async fn submit_remove_leaf_commit(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    actor_provider: &openmls_libcrux_crypto::Provider,
    actor_signer: &SignatureKeyPair,
    actor_group: &mut MlsGroup,
    target: &Identity,
    conversation_id: Uuid,
) -> (StatusCode, Value) {
    let (prior_coord, prior_json) = load_head_coord(pool, conversation_id).await;
    let target_cred = target.credential_bytes();
    let target_idx: LeafNodeIndex = actor_group
        .members()
        .find(|m| m.credential.serialized_content() == target_cred.as_slice())
        .expect("target leaf in group")
        .index;
    let transition_id = Uuid::new_v4();
    let aad = commit_aad_bytes(conversation_id, transition_id, &prior_coord);
    actor_group.set_aad(aad);
    let (commit_out, _welcome, _remove_group_info) = actor_group
        .remove_members(actor_provider, actor_signer, &[target_idx])
        .expect("openmls remove_members");
    let commit_bytes = commit_out.tls_serialize_detached().expect("commit bytes");
    actor_group
        .merge_pending_commit(actor_provider)
        .expect("merge remove commit");

    let (next_gch, next_ctag) =
        exported_group_coordinate(actor_group, actor_provider, actor_signer);
    let next_sv = prior_coord.state_version() + 1;
    let next_epoch = actor_group.epoch().as_u64();

    let state_resp = send_signed_get(
        router,
        actor,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            actor.device.device_id, conversation_id
        ),
    )
    .await;
    assert_eq!(state_resp.0, StatusCode::OK, "state={}", state_resp.1);
    let mut meta = state_resp.1["state"]["metadataSnapshot"].clone();
    let mut fresh_nonce = [0u8; 12];
    fresh_nonce.copy_from_slice(&Uuid::new_v4().as_bytes()[..12]);
    meta["nonce"] = json!(STANDARD.encode(fresh_nonce));
    meta["coordinate"]["epoch"] = json!(next_epoch);
    meta["coordinate"]["groupContextHash"] = json!(STANDARD.encode(next_gch));
    meta["coordinate"]["confirmationTag"] = json!(STANDARD.encode(next_ctag));
    flatten_bytes_in_value(&mut meta);
    let mut aad_prior_json = prior_json.clone();
    aad_prior_json["conversationId"] = json!(STANDARD.encode(conversation_id.as_bytes()));

    let body = json!({
        "$type": "blue.catbird.chat.defs#commitTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-COMMIT\u{0000}",
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior_json,
        "next": {
            "conversationId": conversation_id.hyphenated().to_string(),
            "generation": prior_coord.generation(),
            "stateVersion": next_sv,
            "groupId": STANDARD.encode(prior_coord.group_id()),
            "epoch": next_epoch,
            "groupContextHash": STANDARD.encode(next_gch),
            "confirmationTag": STANDARD.encode(next_ctag),
            "lifecycle": "active",
        },
        "commit": {
            "framing": "mlsMessage",
            "contentType": "publicMessageCommit",
            "bytes": STANDARD.encode(&commit_bytes),
            "sha256": STANDARD.encode(Sha256::digest(&commit_bytes)),
        },
        "aad": {
            "protocolVersion": "1",
            "conversationId": STANDARD.encode(conversation_id.as_bytes()),
            "generation": prior_coord.generation(),
            "transitionId": STANDARD.encode(transition_id.as_bytes()),
            "prior": aad_prior_json,
        },
        "manifest": {
            "participantChanges": [],
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#removeLeaf",
                "userDid": target.device.did,
                "deviceId": target.device.device_id.hyphenated().to_string(),
            }],
        },
        "metadataSnapshot": meta,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign remove leaf");
    signed["$type"] = json!("blue.catbird.chat.defs#signedCommitTransition");
    send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await
}

async fn close_conversation_via_http(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    conversation_kind: &str,
) -> (StatusCode, Value) {
    let (_, prior_close) = load_head_coord(pool, conversation_id).await;
    let mut retired = next_state_version_coord(&prior_close);
    retired["lifecycle"] = json!("superseded");
    let close_tid = Uuid::new_v4();
    let close_body = json!({
        "$type": "blue.catbird.chat.defs#conversationCloseBody",
        "signatureDomain": "CATBIRD-CHAT-CLOSE\u{0000}",
        "transitionId": close_tid.hyphenated().to_string(),
        "conversationKind": conversation_kind,
        "idempotencyKey": close_tid.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior_close,
        "retired": retired,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_close = sign_mutation_json_for_test(&close_body, &actor.ed25519).unwrap();
    send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.closeConversation",
        serde_json::to_vec(&json!({ "signedRequest": signed_close })).unwrap(),
    )
    .await
}

// ============================================================================
// TEST 1: Policy Split (§6.1)
// ============================================================================

#[tokio::test]
async fn channel_skips_pairwise_blocks_on_join_keeps_on_admin_invite() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p1_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let charlie = Identity::enroll(&pool).await;
    let dave = Identity::enroll(&pool).await;
    let eve = Identity::enroll(&pool).await;

    // Pairwise block between Bob and Charlie, plus Charlie disables incoming DMs/group invites.
    rules.block_pair(&bob.device.did, &charlie.device.did);
    rules.set_allow_incoming(&charlie.device.did, "none");
    rules.set_allow_group_invites(&charlie.device.did, "none");
    // Dave blocks Alice; Eve sets allowIncoming = "none".
    rules.block_pair(&dave.device.did, &alice.device.did);
    rules.set_allow_incoming(&eve.device.did, "none");

    // 1. Alice creates a `channel` conversation (zero relationship calls).
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_conversation(&router, "channel", &alice).await;
    assert_eq!(rules.graph_call_count(), 0);
    assert_eq!(rules.declaration_call_count(), 0);

    // 2. Alice creates an unbounded channel invite link (`maxUses` omitted).
    let (st, link_resp, link_id, link_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None, None).await;
    assert_eq!(st, StatusCode::OK, "channel createInviteLink={link_resp}");
    assert!(link_resp["inviteLink"].get("maxUses").is_none());

    // 3. Bob joins the channel via invite link and Alice fulfills Bob's `joinAdd`.
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, resp, bob_rr) = redeem_invite_link(
        &router,
        &bob,
        channel_id,
        link_id,
        &link_secret,
        &bob_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bob redeem={resp}");
    let (mut bob_group, bob_commit) = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        &bob,
        &bob_prov,
        &bob_kp,
        channel_id,
        bob_rr,
    )
    .await;
    let _ = bob_commit;

    // 4. Charlie (blocked by Bob, and `allowIncoming = "none"`) self-joins the channel via invite link!
    rules.reset_counts();
    let charlie_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let charlie_signer = charlie.mls_signer(&charlie_prov);
    let charlie_kp = charlie.mint_key_package(&charlie_prov, &charlie_signer, Utc::now(), 24);
    let (st, charlie_redeem, charlie_rr) = redeem_invite_link(
        &router,
        &charlie,
        channel_id,
        link_id,
        &link_secret,
        &charlie_kp,
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "charlie channel redeem={charlie_redeem}"
    );
    assert_eq!(charlie_redeem["outcome"], "joinedAwaitingLeaf");
    let (mut charlie_group, charlie_commit) = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        &charlie,
        &charlie_prov,
        &charlie_kp,
        channel_id,
        charlie_rr,
    )
    .await;
    process_commit_on_group(&bob_prov, &mut bob_group, &charlie_commit);
    // ZERO pairwise `getRelationships` or `declaration` calls occurred on channel self-join + fulfillment!
    assert_eq!(
        rules.graph_call_count(),
        0,
        "channel join + joinAdd fulfillment must make zero getRelationships calls"
    );
    assert_eq!(
        rules.declaration_call_count(),
        0,
        "channel join + joinAdd fulfillment must make zero declaration calls"
    );

    // 5. Charlie sends a message in the channel despite Bob's block -> 200 OK with ZERO relationship calls!
    let (st, send_resp) = send_channel_message(
        &pool,
        &router,
        &charlie,
        &charlie_prov,
        &charlie_signer,
        &mut charlie_group,
        channel_id,
        b"hello channel despite pairwise block",
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "charlie channel sendMessage={send_resp}"
    );
    assert_eq!(
        rules.graph_call_count(),
        0,
        "channel sendMessage must make zero getRelationships calls"
    );
    assert_eq!(
        rules.declaration_call_count(),
        0,
        "channel sendMessage must make zero declaration calls"
    );

    // 6. Admin-initiated `addParticipant` on the SAME `channel` STILL enforces blocks AND `allowIncoming`!
    let (st_blocked, resp_blocked) = submit_policy_transition(
        &pool,
        &router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#addParticipant",
            "userDid": dave.device.did,
        }]),
    )
    .await;
    assert_eq!(
        st_blocked,
        StatusCode::BAD_REQUEST,
        "blocked admin addParticipant={resp_blocked}"
    );
    assert_eq!(resp_blocked["error"], "BlockedRelationship");
    assert!(
        rules.graph_call_count() > 0,
        "admin addParticipant on channel MUST consult relationship policy"
    );

    rules.reset_counts();
    let (st_no_inc, resp_no_inc) = submit_policy_transition(
        &pool,
        &router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#addParticipant",
            "userDid": eve.device.did,
        }]),
    )
    .await;
    assert_eq!(
        st_no_inc,
        StatusCode::BAD_REQUEST,
        "allowIncoming=none admin addParticipant={resp_no_inc}"
    );
    assert!(
        matches!(
            resp_no_inc["error"].as_str(),
            Some("BlockedRelationship" | "MessagesDisabled" | "GroupInvitesDisabled")
        ),
        "expected BlockedRelationship/MessagesDisabled/GroupInvitesDisabled, got {resp_no_inc}"
    );
    assert!(rules.declaration_call_count() > 0);

    // 7. Regression control: a `group` conversation STILL enforces pairwise blocks on `redeemInviteLink`!
    let (group_id, g_alice_prov, g_alice_signer, mut g_alice_group) =
        create_live_conversation(&router, "group", &alice).await;
    let (st, g_link_resp, g_link_id, g_link_secret) =
        create_invite_link(&pool, &router, &alice, group_id, "open", Some(10), None).await;
    assert_eq!(st, StatusCode::OK, "group link={g_link_resp}");
    let g_bob_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, resp, g_bob_rr) = redeem_invite_link(
        &router,
        &bob,
        group_id,
        g_link_id,
        &g_link_secret,
        &g_bob_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bob group redeem={resp}");
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &g_alice_prov,
        &g_alice_signer,
        &mut g_alice_group,
        &bob,
        &bob_prov,
        &g_bob_kp,
        group_id,
        g_bob_rr,
    )
    .await;
    let g_charlie_kp = charlie.mint_key_package(&charlie_prov, &charlie_signer, Utc::now(), 24);
    let (st_g_blk, resp_g_blk, _) = redeem_invite_link(
        &router,
        &charlie,
        group_id,
        g_link_id,
        &g_link_secret,
        &g_charlie_kp,
        None,
    )
    .await;
    assert_eq!(
        st_g_blk,
        StatusCode::BAD_REQUEST,
        "group redeem with pairwise block must fail: {resp_g_blk}"
    );
    assert_eq!(resp_g_blk["error"], "BlockedRelationship");
}

// ============================================================================
// TEST 2: Channel Moderator Role & Invite-Link Rotation (§5.5, OQ-4B)
// ============================================================================

#[tokio::test]
async fn channel_moderator_rotates_invite_links() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p1_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let moderator = Identity::enroll(&pool).await;
    let member = Identity::enroll(&pool).await;
    let outsider = Identity::enroll(&pool).await;

    let (channel_id, admin_prov, admin_signer, mut admin_group) =
        create_live_conversation(&router, "channel", &admin).await;

    // Group negative control: promoting to `moderator` on a `group` MUST be rejected.
    let (group_id, g_admin_prov, g_admin_signer, mut g_admin_group) =
        create_live_conversation(&router, "group", &admin).await;
    let (st, _, g_link_id, g_link_secret) =
        create_invite_link(&pool, &router, &admin, group_id, "open", Some(10), None).await;
    assert_eq!(st, StatusCode::OK);
    // Group invite link maxUses > 100 MUST still be rejected on `group`, while allowed on `channel` (up to 2000).
    let (st_over, resp_over, _, _) =
        create_invite_link(&pool, &router, &admin, group_id, "open", Some(500), None).await;
    assert_eq!(
        st_over,
        StatusCode::BAD_REQUEST,
        "group maxUses=500={resp_over}"
    );

    let mod_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let mod_signer = moderator.mls_signer(&mod_prov);
    let mod_g_kp = moderator.mint_key_package(&mod_prov, &mod_signer, Utc::now(), 24);
    let (st, _, g_mod_rr) = redeem_invite_link(
        &router,
        &moderator,
        group_id,
        g_link_id,
        &g_link_secret,
        &mod_g_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _ = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &g_admin_prov,
        &g_admin_signer,
        &mut g_admin_group,
        &moderator,
        &mod_prov,
        &mod_g_kp,
        group_id,
        g_mod_rr,
    )
    .await;
    let (st_g_mod, resp_g_mod) = submit_policy_transition(
        &pool,
        &router,
        &admin,
        group_id,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": moderator.device.did,
            "role": "moderator",
        }]),
    )
    .await;
    assert_eq!(
        st_g_mod,
        StatusCode::BAD_REQUEST,
        "group cannot have moderator role: {resp_g_mod}"
    );

    // Now on the `channel`: admin creates an initial link (with maxUses = 500 allowed on channel).
    let (st, link1_resp, link1_id, link1_secret) =
        create_invite_link(&pool, &router, &admin, channel_id, "open", Some(500), None).await;
    assert_eq!(st, StatusCode::OK, "channel maxUses=500={link1_resp}");

    // Moderator and Member join the channel via link1.
    let mod_kp = moderator.mint_key_package(&mod_prov, &mod_signer, Utc::now(), 24);
    let (st, _, mod_rr) = redeem_invite_link(
        &router,
        &moderator,
        channel_id,
        link1_id,
        &link1_secret,
        &mod_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (mut mod_group, mod_commit) = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &moderator,
        &mod_prov,
        &mod_kp,
        channel_id,
        mod_rr,
    )
    .await;
    let _ = mod_commit;

    let mem_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let mem_signer = member.mls_signer(&mem_prov);
    let mem_kp = member.mint_key_package(&mem_prov, &mem_signer, Utc::now(), 24);
    let (st, _, mem_rr) = redeem_invite_link(
        &router,
        &member,
        channel_id,
        link1_id,
        &link1_secret,
        &mem_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_mem_group, mem_commit) = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &member,
        &mem_prov,
        &mem_kp,
        channel_id,
        mem_rr,
    )
    .await;
    process_commit_on_group(&mod_prov, &mut mod_group, &mem_commit);

    // Ordinary `member` CANNOT create/rotate invite links.
    let (st_mem_link, resp_mem_link, _, _) = create_invite_link(
        &pool,
        &router,
        &member,
        channel_id,
        "open",
        None,
        Some(link1_id),
    )
    .await;
    assert_eq!(st_mem_link, StatusCode::BAD_REQUEST, "{resp_mem_link}");
    assert_eq!(resp_mem_link["error"], "AdminRequired");

    // Admin promotes `moderator` to role `"moderator"` on the `channel`.
    let (st_promo, resp_promo) = submit_policy_transition(
        &pool,
        &router,
        &admin,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": moderator.device.did,
            "role": "moderator",
        }]),
    )
    .await;
    assert_eq!(st_promo, StatusCode::OK, "promote moderator={resp_promo}");

    // Moderator CAN list invite links on the channel.
    let (st_list, list_resp) = send_signed_get(
        &router,
        &moderator,
        "blue.catbird.chat.listInviteLinks",
        &format!(
            "actorDeviceId={}&conversationId={}",
            moderator.device.device_id, channel_id
        ),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK, "mod listInviteLinks={list_resp}");
    assert_eq!(list_resp["links"].as_array().unwrap().len(), 1);

    // Moderator CAN remove a non-admin member's leaf AND remove that participant!
    let (st_rm_leaf, resp_rm_leaf) = submit_remove_leaf_commit(
        &pool,
        &router,
        &moderator,
        &mod_prov,
        &mod_signer,
        &mut mod_group,
        &member,
        channel_id,
    )
    .await;
    assert_eq!(st_rm_leaf, StatusCode::OK, "mod removeLeaf={resp_rm_leaf}");
    let (st_rm_part, resp_rm_part) = submit_policy_transition(
        &pool,
        &router,
        &moderator,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": member.device.did,
        }]),
    )
    .await;
    assert_eq!(
        st_rm_part,
        StatusCode::OK,
        "mod removeParticipant={resp_rm_part}"
    );

    // Moderator CAN rotate the channel's invite link (creating link2 replacing link1) AND revoke link2!
    let (st_rot, rot_resp, link2_id, link2_secret) = create_invite_link(
        &pool,
        &router,
        &moderator,
        channel_id,
        "open",
        None,
        Some(link1_id),
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK, "mod rotate invite link={rot_resp}");
    assert_eq!(rot_resp["inviteLink"]["inviteLinkId"], link2_id.to_string());

    // Verify old link1 is revoked and new link2 works for outsider (and moderator-created link provenance passes DB triggers!).
    let out_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let out_signer = outsider.mls_signer(&out_prov);
    let out_kp = outsider.mint_key_package(&out_prov, &out_signer, Utc::now(), 24);
    let (st_old, resp_old, _) = redeem_invite_link(
        &router,
        &outsider,
        channel_id,
        link1_id,
        &link1_secret,
        &out_kp,
        None,
    )
    .await;
    assert_eq!(st_old, StatusCode::BAD_REQUEST, "old link={resp_old}");
    assert_eq!(resp_old["error"], "InviteLinkRevoked");

    let (st_new, resp_new, _) = redeem_invite_link(
        &router,
        &outsider,
        channel_id,
        link2_id,
        &link2_secret,
        &out_kp,
        None,
    )
    .await;
    assert_eq!(
        st_new,
        StatusCode::OK,
        "redeem moderator-created link2={resp_new}"
    );

    // Moderator CAN revoke link2 directly.
    let (st_rev, resp_rev) =
        revoke_invite_link(&pool, &router, &moderator, channel_id, link2_id).await;
    assert_eq!(st_rev, StatusCode::OK, "mod revoke link2={resp_rev}");

    // Moderator CANNOT addParticipant, changeParticipantRole, remove admin, or close channel!
    let extra = Identity::enroll(&pool).await;
    let (st_add, resp_add) = submit_policy_transition(
        &pool,
        &router,
        &moderator,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#addParticipant",
            "userDid": extra.device.did,
        }]),
    )
    .await;
    assert_eq!(
        st_add,
        StatusCode::BAD_REQUEST,
        "mod addParticipant={resp_add}"
    );
    assert_eq!(resp_add["error"], "AdminRequired");

    let (st_role, resp_role) = submit_policy_transition(
        &pool,
        &router,
        &moderator,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": outsider.device.did,
            "role": "moderator",
        }]),
    )
    .await;
    assert_eq!(
        st_role,
        StatusCode::BAD_REQUEST,
        "mod changeRole={resp_role}"
    );
    assert_eq!(resp_role["error"], "AdminRequired");

    let (st_rm_admin, resp_rm_admin) = submit_remove_leaf_commit(
        &pool,
        &router,
        &moderator,
        &mod_prov,
        &mod_signer,
        &mut mod_group,
        &admin,
        channel_id,
    )
    .await;
    assert_eq!(
        st_rm_admin,
        StatusCode::BAD_REQUEST,
        "mod cannot remove admin leaf: {resp_rm_admin}"
    );
    assert_eq!(resp_rm_admin["error"], "AdminRequired");

    let (st_mod_close, resp_mod_close) =
        close_conversation_via_http(&pool, &router, &moderator, channel_id, "channel").await;
    assert_eq!(
        st_mod_close,
        StatusCode::BAD_REQUEST,
        "mod cannot close channel: {resp_mod_close}"
    );
    assert_eq!(resp_mod_close["error"], "ConversationCloseNotAllowed");

    // Moderator CANNOT removeParticipant on admin, and CANNOT requestReset.
    let (st_rm_admin_p, resp_rm_admin_p) = submit_policy_transition(
        &pool,
        &router,
        &moderator,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": admin.device.did,
        }]),
    )
    .await;
    assert_eq!(
        st_rm_admin_p,
        StatusCode::BAD_REQUEST,
        "mod cannot removeParticipant admin: {resp_rm_admin_p}"
    );
    assert_eq!(resp_rm_admin_p["error"], "AdminRequired");

    let (_, mod_prior_reset) = load_head_coord(&pool, channel_id).await;
    let mod_rr_id = Uuid::new_v4();
    let mod_rr_body = json!({
        "$type": "blue.catbird.chat.defs#resetRequestBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
        "resetRequestId": mod_rr_id.hyphenated().to_string(),
        "idempotencyKey": mod_rr_id.hyphenated().to_string(),
        "actorDid": moderator.device.did,
        "actorDeviceId": moderator.device.device_id.hyphenated().to_string(),
        "keyId": moderator.key_id,
        "authGeneration": moderator.auth_generation,
        "prior": mod_prior_reset,
        "reason": "manualRecovery",
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_mod_rr = sign_mutation_json_for_test(&mod_rr_body, &moderator.ed25519).unwrap();
    let (st_mod_rr, resp_mod_rr) = send_post_json(
        &router,
        &moderator.device,
        "blue.catbird.chat.requestReset",
        serde_json::to_vec(&json!({ "signedRequest": signed_mod_rr })).unwrap(),
    )
    .await;
    assert_eq!(
        st_mod_rr,
        StatusCode::UNAUTHORIZED,
        "mod cannot requestReset: {resp_mod_rr}"
    );
    assert_eq!(resp_mod_rr["error"], "NotAuthorized");

    // Sole admin CANNOT demote self to `moderator` (last-admin protection).
    let (st_demote, resp_demote) = submit_policy_transition(
        &pool,
        &router,
        &admin,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": admin.device.did,
            "role": "moderator",
        }]),
    )
    .await;
    assert_eq!(
        st_demote,
        StatusCode::BAD_REQUEST,
        "sole admin cannot demote to moderator: {resp_demote}"
    );
    assert_eq!(resp_demote["error"], "LastAdminRequired");
}

// ============================================================================
// TEST 3: Multi-Member Admin Close on Channel (§6.4 #3)
// ============================================================================

#[tokio::test]
async fn channel_multi_member_admin_close_wipes_and_delivers_tombstone() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p1_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let (router, runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), |rt| {
            rt.with_sim_allow_all_relationships().unwrap()
        })
        .await;

    let admin = Identity::enroll(&pool).await;
    let member_b = Identity::enroll(&pool).await;
    let former_c = Identity::enroll(&pool).await;

    let (channel_id, admin_prov, admin_signer, mut admin_group) =
        create_live_conversation(&router, "channel", &admin).await;

    // Create invite link & join both member_b and former_c as active leaves.
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &admin, channel_id, "open", None, None).await;
    assert_eq!(st, StatusCode::OK);

    let b_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let b_signer = member_b.mls_signer(&b_prov);
    let b_kp = member_b.mint_key_package(&b_prov, &b_signer, Utc::now(), 24);
    let (st, _, b_rr) = redeem_invite_link(
        &router,
        &member_b,
        channel_id,
        link_id,
        &link_secret,
        &b_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (mut b_group, _) = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &member_b,
        &b_prov,
        &b_kp,
        channel_id,
        b_rr,
    )
    .await;

    let c_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let c_signer = former_c.mls_signer(&c_prov);
    let c_kp = former_c.mint_key_package(&c_prov, &c_signer, Utc::now(), 24);
    let (st, _, c_rr) = redeem_invite_link(
        &router,
        &former_c,
        channel_id,
        link_id,
        &link_secret,
        &c_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_c_group, c_commit) = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &former_c,
        &c_prov,
        &c_kp,
        channel_id,
        c_rr,
    )
    .await;
    process_commit_on_group(&b_prov, &mut b_group, &c_commit);

    // Send an application message from member_b before removing former_c so O7 wipe clears real
    // ciphertext and active/historical device intervals exist prior to close.
    let (st_msg, resp_msg) = send_channel_message(
        &pool,
        &router,
        &member_b,
        &b_prov,
        &b_signer,
        &mut b_group,
        channel_id,
        b"ciphertext to be wiped on channel close",
        None,
    )
    .await;
    assert_eq!(st_msg, StatusCode::OK, "member_b pre-close send={resp_msg}");
    let pre_close_app_entries: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.entries \
          WHERE conversation_id = $1 AND entry_kind = 'blue.catbird.chat.defs#applicationEntry'",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        pre_close_app_entries >= 1,
        "expected >=1 application entry prior to close"
    );
    let pre_close_open_intervals: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.application_intervals \
          WHERE conversation_id = $1 AND terminal_seq IS NULL",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        pre_close_open_intervals >= 3,
        "expected >=3 active device intervals prior to close, got {pre_close_open_intervals}"
    );

    // Remove former_c's leaf so former_c is a historical (former) device while member_b stays active!
    let (st_rm_c, resp_rm_c) = submit_remove_leaf_commit(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &former_c,
        channel_id,
    )
    .await;
    assert_eq!(st_rm_c, StatusCode::OK, "remove former_c leaf={resp_rm_c}");
    let (st_rm_cp, resp_rm_cp) = submit_policy_transition(
        &pool,
        &router,
        &admin,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": former_c.device.did,
        }]),
    )
    .await;
    assert_eq!(st_rm_cp, StatusCode::OK, "remove former_c={resp_rm_cp}");

    // Non-admin member_b cannot close the channel.
    let (st_b_close, resp_b_close) =
        close_conversation_via_http(&pool, &router, &member_b, channel_id, "channel").await;
    assert_eq!(st_b_close, StatusCode::BAD_REQUEST, "{resp_b_close}");
    assert_eq!(resp_b_close["error"], "ConversationCloseNotAllowed");

    // Active admin closes the multi-member channel (>1 active participant: admin + member_b)!
    let (st_close, close_resp) =
        close_conversation_via_http(&pool, &router, &admin, channel_id, "channel").await;
    assert_eq!(
        st_close,
        StatusCode::OK,
        "multi-member channel close={close_resp}"
    );
    assert_eq!(
        close_resp["result"]["tombstone"]["conversationKind"],
        "channel"
    );
    let terminal_seq = close_resp["result"]["tombstone"]["terminalSeq"]
        .as_i64()
        .expect("terminalSeq");
    assert!(terminal_seq > 1);

    // Verify signed `TerminalCloseAuthority` can be minted & verified for the channel close entry
    // (proving remote-home terminal close authority works for `channel`).
    let signer: &I13ReceiptSigner = runtime.i13_receipt_signer().expect("i13 signer");
    let close_entry = &close_resp["result"]["entry"];
    let close_auth = signer
        .sign_terminal_close_authority(channel_id, close_entry)
        .expect("sign channel terminal close authority");
    close_auth
        .verify(
            &signer.verifying_key(),
            signer.sequencer_did(),
            channel_id,
            close_entry,
        )
        .expect("verify channel terminal close authority");

    // Verify O7 operational wipe ran atomically.
    for table in [
        "chat.conversations",
        "chat.participants",
        "chat.member_devices",
        "chat.application_intervals",
        "chat.entries",
        "chat.chat_invite_links",
        "chat.chat_join_requests",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT COUNT(*) FROM {table} WHERE conversation_id = $1"
        ))
        .bind(channel_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "O7 wipe must clear {table}");
    }

    // Verify `conversationClosed` terminal event was authorized via `chat.channel_close_memberships`
    // (zero `chat.event_recipients` rows per Wave 2 §6.6 #5) for ALL active (admin, member_b)
    // AND former (former_c) devices!
    for (label, ident) in [
        ("admin", &admin),
        ("member_b", &member_b),
        ("former_c", &former_c),
    ] {
        let delivered: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                SELECT 1 FROM chat.events e \
                JOIN chat.channel_close_memberships m USING (event_position) \
                JOIN chat.conversation_close_terminal_entries t USING (event_position) \
               WHERE e.event_kind = 'conversationClosed' \
                 AND m.conversation_id = $3 \
                 AND m.user_did = $1 AND m.device_id = $2 \
                 AND convert_from(e.payload_bytes, 'UTF8')::jsonb->>'conversationId' = $4 \
                 AND convert_from(e.payload_bytes, 'UTF8')::jsonb->>'conversationKind' = 'channel' \
             )",
        )
        .bind(&ident.device.did)
        .bind(ident.device.device_id)
        .bind(channel_id)
        .bind(channel_id.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            delivered,
            "channel close tombstone event must be delivered to {label}"
        );
    }

    // Regression control: a 2-member `group` STILL rejects multi-member admin close!
    let (group_id, g_admin_prov, g_admin_signer, mut g_admin_group) =
        create_live_conversation(&router, "group", &admin).await;
    let (st, _, g_link_id, g_link_secret) =
        create_invite_link(&pool, &router, &admin, group_id, "open", Some(5), None).await;
    assert_eq!(st, StatusCode::OK);
    let b_g_kp = member_b.mint_key_package(&b_prov, &b_signer, Utc::now(), 24);
    let (st, _, g_b_rr) = redeem_invite_link(
        &router,
        &member_b,
        group_id,
        g_link_id,
        &g_link_secret,
        &b_g_kp,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _ = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &g_admin_prov,
        &g_admin_signer,
        &mut g_admin_group,
        &member_b,
        &b_prov,
        &b_g_kp,
        group_id,
        g_b_rr,
    )
    .await;
    let (st_g_close, resp_g_close) =
        close_conversation_via_http(&pool, &router, &admin, group_id, "group").await;
    assert_eq!(
        st_g_close,
        StatusCode::BAD_REQUEST,
        "2-member group close must remain forbidden: {resp_g_close}"
    );
    assert_eq!(resp_g_close["error"], "ConversationCloseNotAllowed");
}

// ============================================================================
// TEST 4: `conversationKind` Immutable Across Reset (No `group -> channel` Promotion)
// ============================================================================

#[tokio::test]
async fn channel_kind_remains_immutable_across_reset() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p1_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let admin = Identity::enroll(&pool).await;

    // 1. Create a `channel` conversation.
    let channel_id = Uuid::new_v4();
    let signed_create = sign_conversation_creation_for_test(
        "channel",
        channel_id,
        &admin.device.did,
        admin.device.device_id,
        &admin.key_id,
        admin.ed25519.to_bytes(),
    )
    .expect("sign channel create");
    let (st, resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.createConversation",
            serde_json::to_vec(&json!({ "signedRequest": signed_create })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create channel={resp}");

    // 2. Request a reset on the channel.
    let (_, prior_reset) = load_head_coord(&pool, channel_id).await;
    let reset_req_id = Uuid::new_v4();
    let req_reset_body = json!({
        "$type": "blue.catbird.chat.defs#resetRequestBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
        "resetRequestId": reset_req_id.hyphenated().to_string(),
        "idempotencyKey": reset_req_id.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior_reset,
        "reason": "manualRecovery",
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_rr = sign_mutation_json_for_test(&req_reset_body, &admin.ed25519).unwrap();
    let (st, rr_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.requestReset",
            serde_json::to_vec(&json!({ "signedRequest": signed_rr })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "channel requestReset={rr_resp}");

    let participants = json!([{
        "userDid": admin.device.did,
        "status": "active",
        "role": "admin",
    }]);
    let origin_seq: i64 = sqlx::query_scalar(
        "SELECT next_entry_seq FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // 3. Attempting to downgrade `channel -> group` via activateReset MUST be rejected!
    let (_, prior_act) = load_head_coord(&pool, channel_id).await;
    let bad_downgrade = sign_reset_activation_with_migration_for_test(
        "group",
        reset_req_id,
        &prior_act,
        participants.clone(),
        origin_seq as u64,
        &admin.device.did,
        admin.device.device_id,
        &admin.key_id,
        admin.ed25519.to_bytes(),
        None,
        None,
    )
    .expect("sign bad downgrade");
    let (st_bad, resp_bad) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": bad_downgrade })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st_bad,
        StatusCode::BAD_REQUEST,
        "channel->group reset must be rejected: {resp_bad}"
    );

    // 4. Valid `channel` reset activation succeeds and keeps `kind = 'channel'` at generation 1!
    let good_act = sign_reset_activation_with_migration_for_test(
        "channel",
        reset_req_id,
        &prior_act,
        participants.clone(),
        origin_seq as u64,
        &admin.device.did,
        admin.device.device_id,
        &admin.key_id,
        admin.ed25519.to_bytes(),
        None,
        None,
    )
    .expect("sign channel activateReset");
    let (st_ok, resp_ok) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": good_act })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "channel activateReset={resp_ok}");
    let (stored_kind, stored_gen): (String, i64) = sqlx::query_as(
        "SELECT kind, current_generation FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_kind, "channel");
    assert_eq!(stored_gen, 1);

    // 5. Attempting to promote `group -> channel` via activateReset MUST be rejected!
    let group_id = Uuid::new_v4();
    let signed_g_create = sign_conversation_creation_for_test(
        "group",
        group_id,
        &admin.device.did,
        admin.device.device_id,
        &admin.key_id,
        admin.ed25519.to_bytes(),
    )
    .expect("sign group create");
    let (st, resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.createConversation",
            serde_json::to_vec(&json!({ "signedRequest": signed_g_create })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create group={resp}");

    let (_, g_prior_reset) = load_head_coord(&pool, group_id).await;
    let g_reset_req_id = Uuid::new_v4();
    let g_req_body = json!({
        "$type": "blue.catbird.chat.defs#resetRequestBody",
        "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
        "resetRequestId": g_reset_req_id.hyphenated().to_string(),
        "idempotencyKey": g_reset_req_id.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": g_prior_reset,
        "reason": "manualRecovery",
        "signedAt": ts_ms(Utc::now()),
    });
    let g_signed_rr = sign_mutation_json_for_test(&g_req_body, &admin.ed25519).unwrap();
    let (st, rr_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.requestReset",
            serde_json::to_vec(&json!({ "signedRequest": g_signed_rr })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "group requestReset={rr_resp}");

    let (_, g_prior_act) = load_head_coord(&pool, group_id).await;
    let g_origin_seq: i64 = sqlx::query_scalar(
        "SELECT next_entry_seq FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(group_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let bad_promote = sign_reset_activation_with_migration_for_test(
        "channel",
        g_reset_req_id,
        &g_prior_act,
        participants,
        g_origin_seq as u64,
        &admin.device.did,
        admin.device.device_id,
        &admin.key_id,
        admin.ed25519.to_bytes(),
        None,
        None,
    )
    .expect("sign bad promote");
    let (st_promote, resp_promote) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": bad_promote })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st_promote,
        StatusCode::BAD_REQUEST,
        "group->channel promotion must be forbidden: {resp_promote}"
    );
    let g_kind: String =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(g_kind, "group");
}

// ============================================================================
// TEST 5: `ChannelMembershipAuthorizer` Seam Wired Into Channel Join & Send
// ============================================================================

struct ConfigurableChannelAuthorizer {
    join_result: Mutex<Result<ChannelAuthDecision, ChannelAuthError>>,
    send_result: Mutex<Result<ChannelAuthDecision, ChannelAuthError>>,
    join_calls: AtomicUsize,
    send_calls: AtomicUsize,
    last_token: Mutex<Option<String>>,
}

impl ConfigurableChannelAuthorizer {
    fn allowing() -> Self {
        Self {
            join_result: Mutex::new(Ok(ChannelAuthDecision { stale_allow: false })),
            send_result: Mutex::new(Ok(ChannelAuthDecision { stale_allow: false })),
            join_calls: AtomicUsize::new(0),
            send_calls: AtomicUsize::new(0),
            last_token: Mutex::new(None),
        }
    }
}

#[async_trait]
impl ChannelMembershipAuthorizer for ConfigurableChannelAuthorizer {
    async fn authorize_join(
        &self,
        ctx: &ChannelJoinContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError> {
        self.join_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_token.lock().unwrap() = ctx.delegation_token.clone();
        *self.join_result.lock().unwrap()
    }

    async fn authorize_send(
        &self,
        ctx: &ChannelSendContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        *self.last_token.lock().unwrap() = ctx.delegation_token.clone();
        *self.send_result.lock().unwrap()
    }

    fn mode_name(&self) -> &'static str {
        "test-configurable"
    }
}

#[tokio::test]
async fn channel_authorizer_seam_gates_join_and_send() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p1_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let authorizer = Arc::new(ConfigurableChannelAuthorizer::allowing());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let joiner = Identity::enroll(&pool).await;
    let (channel_id, admin_prov, admin_signer, mut admin_group) =
        create_live_conversation(&router, "channel", &admin).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &admin, channel_id, "open", None, None).await;
    assert_eq!(st, StatusCode::OK);

    // Deny channel join with `ChannelAuthorizationRequired` -> handler returns exact Wave 0 error.
    *authorizer.join_result.lock().unwrap() = Err(ChannelAuthError::AuthorizationRequired);
    let joiner_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let joiner_signer = joiner.mls_signer(&joiner_prov);
    let joiner_kp = joiner.mint_key_package(&joiner_prov, &joiner_signer, Utc::now(), 24);
    let (st, resp, _) = redeem_invite_link(
        &router,
        &joiner,
        channel_id,
        link_id,
        &link_secret,
        &joiner_kp,
        Some("tok-join-1"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "denied join={resp}");
    assert_eq!(resp["error"], "ChannelAuthorizationRequired");
    assert_eq!(authorizer.join_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        authorizer.last_token.lock().unwrap().as_deref(),
        Some("tok-join-1")
    );

    // Allow join & fulfill `joinAdd`.
    *authorizer.join_result.lock().unwrap() = Ok(ChannelAuthDecision { stale_allow: false });
    let (st, resp, join_rr) = redeem_invite_link(
        &router,
        &joiner,
        channel_id,
        link_id,
        &link_secret,
        &joiner_kp,
        Some("tok-join-2"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "allowed join={resp}");
    let (mut joiner_group, _) = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &joiner,
        &joiner_prov,
        &joiner_kp,
        channel_id,
        join_rr,
    )
    .await;

    // Deny channel send with `ChannelAccessDenied` -> handler refuses before sequencing!
    *authorizer.send_result.lock().unwrap() = Err(ChannelAuthError::AccessDenied);
    let (st, resp) = send_channel_message(
        &pool,
        &router,
        &joiner,
        &joiner_prov,
        &joiner_signer,
        &mut joiner_group,
        channel_id,
        b"should be denied",
        Some("tok-send-1"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "denied send={resp}");
    assert_eq!(resp["error"], "ChannelAccessDenied");
    assert!(authorizer.send_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        authorizer.last_token.lock().unwrap().as_deref(),
        Some("tok-send-1")
    );
}
