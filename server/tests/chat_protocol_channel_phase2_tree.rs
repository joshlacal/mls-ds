//! Phase 2 Atmosphere Groups MLS Channel scaling & tree/batch integration tests (W2-2, real PostgreSQL).
//!
//! Exercises:
//! 1. `test_batch_welcome_rejects_mixing_join_add_and_sibling_replace` (Review Focus #2 pinned test)
//! 2. `test_cbpgsnap_v4_1000_leaf_roundtrip_single_decode_and_semaphore`
//! 3. `test_get_ratchet_tree_local_formats_ttl_and_expiry_sweep`
//! 4. `test_get_conversation_roster_pagination_hash_snapshot_changed_dormant_and_state_truncation`
//! 5. `test_channel_8_leaf_per_did_budget_and_dormant_maintenance_removal`
//! 6. `test_channel_generation_scoped_add_replace_leave_and_batch_welcome_rebuild`
//! 7. `test_channel_invite_link_auto_rotates_at_100_denials`

mod common;

use std::sync::Arc;

use axum::{http::StatusCode, Router};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use openmls::{
    prelude::{
        tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
        BasicCredential, Capabilities, CredentialType, CredentialWithKey, GroupId, KeyPackage,
        LeafNodeIndex, Lifetime, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
        MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessageContent, ProtocolVersion,
        StagedWelcome, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY,
    },
    treesync::RatchetTreeIn,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use catbird_server::{
    chat_protocol::{
        invite_link::{
            derive_invite_keys, encrypt_preview, sign_link_proof, InvitePreviewPlaintext,
            LinkProofInput,
        },
        public_state::{decode_public_tree_summary, encode_public_tree_summary},
        repository::{
            expiry_sweep::prune_expired_epoch_ratchet_trees,
            roster::{compute_roster_hash, RosterHashInvitationProvenance, RosterHashParticipant},
        },
        snapshot::{
            decode_public_group_snapshot, encode_and_bind_public_group_snapshot,
            PublicGroupSnapshotCoordinate, PublicGroupSnapshotLeaf, PublicGroupSnapshotLifecycle,
            PublicGroupSnapshotTreeSummary,
        },
        test_support::sign_mutation_json_for_test,
        wire::{
            process_public_commit_owned, validate_batch_welcome, validate_group_info,
            validate_key_package, validate_public_commit_with_limits, GroupInfoValidationPolicy,
            KeyPackageValidationPolicy, PublicCommitValidationPolicy, MAX_CHANNEL_LEAVES,
            MAX_COMMIT_PROPOSALS_CHANNEL, MAX_GROUP_INFO_WIRE_BYTES, MAX_KEY_PACKAGE_WIRE_BYTES,
            MAX_PUBLIC_MESSAGE_WIRE_BYTES_CHANNEL, MAX_WELCOME_WIRE_BYTES_CHANNEL,
            XWING_CIPHERSUITE,
        },
    },
    handlers::chat::ChatRuntime,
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

async fn send_post_json_raw(
    router: &Router,
    device: &http::Device,
    nsid: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    http::cache_device_did(device).await;
    http::send_bytes(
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

async fn send_signed_get_bytes(
    router: &Router,
    ident: &Identity,
    nsid: &str,
    query: &str,
) -> (StatusCode, Vec<u8>) {
    http::cache_device_did(&ident.device).await;
    http::send_bytes(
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
        let did = http::random_did();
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
        Self::enroll_device_for_did(pool, &did, "verified").await
    }

    async fn enroll_device_for_did(pool: &DbPool, did: &str, verification_tier: &str) -> Self {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let ed25519 = Ed25519SigningKey::from_bytes(&seed);
        let pk = ed25519.verifying_key().to_bytes();

        let signing = http::random_p256();
        let jwk = http::public_jwk(&signing);
        let jkt = http::jwk_thumbprint(&jwk);
        let device_id = Uuid::new_v4();
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await
            .expect("clock");

        let key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
            .bind(pk.as_slice())
            .fetch_one(pool)
            .await
            .expect("key_id");
        sqlx::query(
            "INSERT INTO chat.devices \
                (user_did, device_id, device_name, status, verification_tier, dpop_jkt, \
                 auth_generation, capabilities, created_at, updated_at, last_active_at) \
             VALUES ($1, $2, 'channel-p2-test', 'active', $3, NULL, 1, \
                     chat.protocol_capabilities(), $4, $4, $4)",
        )
        .bind(did)
        .bind(device_id)
        .bind(verification_tier)
        .bind(now)
        .execute(pool)
        .await
        .expect("device");
        sqlx::query(
            "INSERT INTO chat.device_keys \
                (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
             VALUES ($1, $2, $3, $4, 1, $5)",
        )
        .bind(did)
        .bind(device_id)
        .bind(&key_id)
        .bind(pk.as_slice())
        .bind(now)
        .execute(pool)
        .await
        .expect("device_key");

        let device = http::Device {
            did: did.to_owned(),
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
        let init_key = validated.init_key().to_vec();
        let not_before = DateTime::<Utc>::from_timestamp(validated.not_before() as i64, 0)
            .expect("valid not_before");
        let not_after = DateTime::<Utc>::from_timestamp(validated.not_after() as i64, 0)
            .expect("valid not_after");
        MintedKeyPackage {
            key_package: kp,
            wrapper,
            sha256,
            kp_ref,
            init_key,
            not_before,
            not_after,
        }
    }

    async fn seed_key_package(&self, pool: &DbPool, kp: &MintedKeyPackage) {
        let raw_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await
            .expect("clock");
        let now = DateTime::<Utc>::from_timestamp_millis(raw_now.timestamp_millis())
            .expect("whole-ms timestamp");
        sqlx::query(
            "INSERT INTO chat.key_packages \
                (key_package_ref, wrapper_bytes, wrapper_sha256, init_key, owner_did, \
                 owner_device_id, owner_key_id, owner_auth_generation, not_before, not_after, \
                 status, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'available', $11)",
        )
        .bind(kp.kp_ref.as_slice())
        .bind(&kp.wrapper)
        .bind(kp.sha256.as_slice())
        .bind(&kp.init_key)
        .bind(&self.device.did)
        .bind(self.device.device_id)
        .bind(&self.key_id)
        .bind(self.auth_generation)
        .bind(kp.not_before)
        .bind(kp.not_after)
        .bind(now)
        .execute(pool)
        .await
        .expect("insert available key package");
    }
}

struct MintedKeyPackage {
    key_package: KeyPackage,
    wrapper: Vec<u8>,
    sha256: [u8; 32],
    kp_ref: [u8; 32],
    init_key: Vec<u8>,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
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

/// Create a `"channel"` (with `use_ratchet_tree_extension(false)` so Welcomes omit ext `2`
/// while genesis GroupInfo keeps `[2, 4]`) or `"group"` via `createConversation`.
async fn create_live_channel(
    router: &Router,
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
        // Channel Welcomes omit ext 2 (served out-of-band via getRatchetTree);
        // genesis GroupInfo below explicitly embeds ext 2 with `with_ratchet_tree = true`.
        .use_ratchet_tree_extension(false)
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
    .expect("create openmls channel group");
    let group_info_bytes = group
        .export_group_info(provider.crypto(), &signer, true)
        .expect("export genesis group info")
        .tls_serialize_detached()
        .expect("serialize genesis group info");
    let validated_gi = validate_group_info(
        &group_info_bytes,
        GroupInfoValidationPolicy {
            expected_basic_credential: &creator.credential_bytes(),
            expected_signature_key: creator.ed25519.verifying_key().as_bytes(),
            now_unix_seconds: now.timestamp() as u64,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_members: MAX_CHANNEL_LEAVES,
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
        "conversationKind": "channel",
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
    assert_eq!(status, StatusCode::OK, "createConversation(channel)={resp}");
    (conversation_id, provider, signer, group)
}

async fn create_invite_link(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
) -> (Uuid, [u8; 32]) {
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
            title: "#scaling".to_owned(),
            description: Some("Phase 2 channel".to_owned()),
            inviter_handle: None,
        },
    )
    .expect("encrypt preview");
    let preview_sha256: [u8; 32] = Sha256::digest(&encrypted_preview).into();
    let body = json!({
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
        "mode": "open",
        "previewSha256": STANDARD.encode(preview_sha256),
        "previewNonce": STANDARD.encode(nonce),
        "signedAt": ts_ms(Utc::now()),
    });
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
    assert_eq!(status, StatusCode::OK, "createInviteLink={resp}");
    (invite_link_id, invite_secret)
}

async fn redeem_invite_link(
    router: &Router,
    redeemer: &Identity,
    conversation_id: Uuid,
    invite_link_id: Uuid,
    invite_secret: &[u8; 32],
    kp: &MintedKeyPackage,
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
    let payload = json!({
        "signedRequest": signed_req,
        "keyPackage": kp.artifact_json(),
    });
    let (status, resp) = send_post_json(
        router,
        &redeemer.device,
        "blue.catbird.chat.redeemInviteLink",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await;
    (status, resp, recovery_request_id)
}

async fn request_leaf_recovery(
    pool: &DbPool,
    router: &Router,
    requester: &Identity,
    conversation_id: Uuid,
    recovery_kind: &str,
    approver: Option<&Identity>,
) -> (StatusCode, Value, Uuid) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let recovery_request_id = Uuid::new_v4();
    let now = Utc::now();
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
        "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "idempotencyKey": recovery_request_id.hyphenated().to_string(),
        "actorDid": requester.device.did,
        "actorDeviceId": requester.device.device_id.hyphenated().to_string(),
        "keyId": requester.key_id,
        "authGeneration": requester.auth_generation,
        "prior": prior,
        "recoveryKind": recovery_kind,
        "signedAt": ts_ms(now),
    });
    if let Some(app) = approver {
        body["admissionProof"] = json!({
            "$type": "blue.catbird.chat.defs#siblingLeafApproval",
            "approverDeviceId": app.device.device_id.hyphenated().to_string(),
            "approverKeyId": app.key_id,
            "approverSigningPublicKey": STANDARD.encode(app.ed25519.verifying_key().to_bytes()),
            "requesterDeviceId": requester.device.device_id.hyphenated().to_string(),
            "requesterSigningPublicKey": STANDARD.encode(requester.ed25519.verifying_key().to_bytes()),
            "requesterAuthGeneration": requester.auth_generation,
            "issuedAt": ts_ms(now),
            "signature": STANDARD.encode([0xAB_u8; 64]),
        });
    }
    let signed = sign_mutation_json_for_test(&body, &requester.ed25519).expect("sign recovery req");
    let (status, resp) = send_post_json(
        router,
        &requester.device,
        "blue.catbird.chat.requestLeafRecovery",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    (status, resp, recovery_request_id)
}

async fn request_leave(
    pool: &DbPool,
    router: &Router,
    requester: &Identity,
    conversation_id: Uuid,
) -> (StatusCode, Value, Uuid) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let leave_request_id = Uuid::new_v4();
    let body = json!({
        "$type": "blue.catbird.chat.defs#leaveRequestBody",
        "signatureDomain": "CATBIRD-CHAT-LEAVE-REQUEST\u{0000}",
        "leaveRequestId": leave_request_id.hyphenated().to_string(),
        "idempotencyKey": leave_request_id.hyphenated().to_string(),
        "actorDid": requester.device.did,
        "actorDeviceId": requester.device.device_id.hyphenated().to_string(),
        "keyId": requester.key_id,
        "authGeneration": requester.auth_generation,
        "prior": prior,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&body, &requester.ed25519).expect("sign leave req");
    let (status, resp) = send_post_json(
        router,
        &requester.device,
        "blue.catbird.chat.requestLeave",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    (status, resp, leave_request_id)
}

struct BatchAddTarget<'a> {
    identity: &'a Identity,
    recovery_request_id: Uuid,
    kp: &'a MintedKeyPackage,
    is_replace: bool,
}

struct BatchCommitResult {
    status: StatusCode,
    response: Value,
    raw_response: Vec<u8>,
    raw_request_body: Vec<u8>,
    transition_id: Uuid,
    commit_bytes: Vec<u8>,
    next_epoch: u64,
    next_tree_hash: [u8; 32],
    shared_group_info_sha256: Option<[u8; 32]>,
    egs_sha256_by_kp_ref: std::collections::BTreeMap<[u8; 32], [u8; 32]>,
}

/// Build and submit a real OpenMLS `signedBatchMembershipFulfillment` Commit covering
/// any combination of `adds` (including `replace` removes), `extra_leaf_removes`,
/// `remove_participant_dids`, and `leave_request_ids`.
///
/// Only merges `committer_group` when the server accepts with HTTP 200; on non-200
/// rolls back the pending commit cleanly via `clear_pending_commit`.
#[allow(clippy::too_many_arguments)]
async fn submit_batch_fulfillment(
    pool: &DbPool,
    router: &Router,
    committer: &Identity,
    committer_provider: &openmls_libcrux_crypto::Provider,
    committer_signer: &SignatureKeyPair,
    committer_group: &mut MlsGroup,
    conversation_id: Uuid,
    adds: &[BatchAddTarget<'_>],
    extra_leaf_removes: &[&Identity],
    remove_participant_dids: &[&str],
    leave_request_ids: &[Uuid],
) -> BatchCommitResult {
    let (prior_coord, prior_json) = load_head_coord(pool, conversation_id).await;
    let transition_id = Uuid::new_v4();
    let aad = commit_aad_bytes(conversation_id, transition_id, &prior_coord);

    // Collect every leaf index to remove (deduplicated): replaced devices + extra leaf removes.
    let mut remove_devices: Vec<&Identity> = Vec::new();
    for a in adds {
        if a.is_replace {
            remove_devices.push(a.identity);
        }
    }
    for rem in extra_leaf_removes {
        if !remove_devices
            .iter()
            .any(|d| d.device.did == rem.device.did && d.device.device_id == rem.device.device_id)
        {
            remove_devices.push(*rem);
        }
    }

    let mut remove_indices: Vec<LeafNodeIndex> = Vec::with_capacity(remove_devices.len());
    for rem in &remove_devices {
        let cred = rem.credential_bytes();
        let idx = committer_group
            .members()
            .find(|m| m.credential.serialized_content() == cred.as_slice())
            .unwrap_or_else(|| {
                panic!(
                    "expected leaf for {}#{} in OpenMLS group",
                    rem.device.did, rem.device.device_id
                )
            })
            .index;
        remove_indices.push(idx);
    }
    let add_kps: Vec<KeyPackage> = adds.iter().map(|a| a.kp.key_package.clone()).collect();

    committer_group.set_aad(aad);
    let bundle = committer_group
        .commit_builder()
        .force_self_update(true)
        .propose_adds(add_kps)
        .propose_removals(remove_indices)
        .load_psks(committer_provider.storage())
        .expect("load psks")
        .create_group_info(true)
        .build(
            committer_provider.rand(),
            committer_provider.crypto(),
            committer_signer,
            |_| true,
        )
        .expect("build batch commit")
        .stage_commit(committer_provider)
        .expect("stage batch commit");

    let commit_bytes = bundle
        .commit()
        .tls_serialize_detached()
        .expect("serialize commit");
    let welcome_bytes_opt = bundle
        .to_welcome_msg()
        .map(|w| w.tls_serialize_detached().expect("serialize batch welcome"));
    let gi = bundle
        .group_info()
        .expect("create_group_info(true) produces GroupInfo");
    let next_epoch = gi.group_context().epoch().as_u64();
    let gc_bytes = gi
        .group_context()
        .tls_serialize_detached()
        .expect("serialize group context");
    let next_gch: [u8; 32] = Sha256::digest(&gc_bytes).into();
    let next_tree_hash: [u8; 32] = gi
        .group_context()
        .tree_hash()
        .try_into()
        .expect("32-byte tree_hash");
    let next_ctag: [u8; 32] = match MlsMessageIn::tls_deserialize_exact(&commit_bytes)
        .expect("parse commit")
        .extract()
    {
        MlsMessageBodyIn::PublicMessage(pm) => {
            let encoded = pm
                .confirmation_tag()
                .expect("commit confirmation tag")
                .tls_serialize_detached()
                .expect("serialize ctag");
            assert_eq!(encoded.first(), Some(&32));
            encoded[1..33].try_into().expect("32-byte confirmation tag")
        }
        _ => panic!("expected PublicMessage commit"),
    };
    let next_sv = prior_coord.state_version() + 1;

    // Fetch current metadataSnapshot to re-bind coordinate with a fresh nonce.
    let (st_state, state_resp) = send_signed_get(
        router,
        committer,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            committer.device.device_id, conversation_id
        ),
    )
    .await;
    assert_eq!(
        st_state,
        StatusCode::OK,
        "getConversationState={state_resp}"
    );
    let mut meta = state_resp["state"]["metadataSnapshot"].clone();
    let mut fresh_nonce = [0u8; 12];
    fresh_nonce.copy_from_slice(&Uuid::new_v4().as_bytes()[..12]);
    meta["nonce"] = json!(STANDARD.encode(fresh_nonce));
    meta["coordinate"]["epoch"] = json!(next_epoch);
    meta["coordinate"]["groupContextHash"] = json!(STANDARD.encode(next_gch));
    meta["coordinate"]["confirmationTag"] = json!(STANDARD.encode(next_ctag));
    flatten_bytes_in_value(&mut meta);

    let mut aad_prior_json = prior_json.clone();
    aad_prior_json["conversationId"] = json!(STANDARD.encode(conversation_id.as_bytes()));

    let mut participant_changes_sorted: Vec<&str> = remove_participant_dids.to_vec();
    participant_changes_sorted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let participant_changes: Vec<Value> = participant_changes_sorted
        .into_iter()
        .map(|did| {
            json!({
                "$type": "blue.catbird.chat.defs#removeParticipant",
                "userDid": did,
            })
        })
        .collect();

    let mut keyed_leaf_changes: Vec<(String, [u8; 16], u8, Value)> = Vec::new();
    for rem in &remove_devices {
        keyed_leaf_changes.push((
            rem.device.did.clone(),
            *rem.device.device_id.as_bytes(),
            0,
            json!({
                "$type": "blue.catbird.chat.defs#removeLeaf",
                "userDid": rem.device.did,
                "deviceId": rem.device.device_id.hyphenated().to_string(),
            }),
        ));
    }
    for a in adds {
        keyed_leaf_changes.push((
            a.identity.device.did.clone(),
            *a.identity.device.device_id.as_bytes(),
            1,
            json!({
                "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                "userDid": a.identity.device.did,
                "deviceId": a.identity.device.device_id.hyphenated().to_string(),
                "recoveryRequestId": a.recovery_request_id.hyphenated().to_string(),
                "keyPackageRef": STANDARD.encode(a.kp.kp_ref),
            }),
        ));
    }
    keyed_leaf_changes.sort_by(|l, r| {
        l.0.as_bytes()
            .cmp(r.0.as_bytes())
            .then_with(|| l.1.cmp(&r.1))
            .then_with(|| l.2.cmp(&r.2))
    });
    let leaf_changes: Vec<Value> = keyed_leaf_changes
        .into_iter()
        .map(|(_, _, _, v)| v)
        .collect();

    let mut manifest = json!({
        "participantChanges": participant_changes,
        "leafChanges": leaf_changes,
    });
    if !adds.is_empty() {
        manifest["recoveryRequestIds"] = json!(adds
            .iter()
            .map(|a| a.recovery_request_id.hyphenated().to_string())
            .collect::<Vec<_>>());
    }
    if !leave_request_ids.is_empty() {
        manifest["leaveRequestIds"] = json!(leave_request_ids
            .iter()
            .map(|id| id.hyphenated().to_string())
            .collect::<Vec<_>>());
    }

    let mut shared_group_info_sha256 = None;
    let mut egs_sha256_by_kp_ref = std::collections::BTreeMap::new();
    if let Some(welcome_bytes) = &welcome_bytes_opt {
        let validated_bw = validate_batch_welcome(welcome_bytes, MAX_WELCOME_WIRE_BYTES_CHANNEL)
            .expect("validate batch welcome");
        let shared_hash = *validated_bw.shared_encrypted_group_info_sha256();
        shared_group_info_sha256 = Some(shared_hash);
        for entry in validated_bw.entries() {
            egs_sha256_by_kp_ref.insert(
                *entry.key_package_ref(),
                *entry.encrypted_group_secrets_sha256(),
            );
        }
        let deliveries: Vec<Value> = adds
            .iter()
            .map(|a| {
                let egs_hash = egs_sha256_by_kp_ref
                    .get(&a.kp.kp_ref)
                    .expect("egs hash for added kp");
                json!({
                    "recipientDid": a.identity.device.did,
                    "recipientDeviceId": a.identity.device.device_id.hyphenated().to_string(),
                    "recoveryRequestId": a.recovery_request_id.hyphenated().to_string(),
                    "keyPackageRef": STANDARD.encode(a.kp.kp_ref),
                    "encryptedGroupSecretsSha256": STANDARD.encode(egs_hash),
                })
            })
            .collect();
        let bundle_welcome_id = Uuid::new_v4();
        manifest["welcomeBundle"] = json!({
            "welcomeId": bundle_welcome_id.hyphenated().to_string(),
            "framing": "mlsMessage",
            "contentType": "welcome",
            "opaqueWelcome": STANDARD.encode(welcome_bytes),
            "sharedEncryptedGroupInfoSha256": STANDARD.encode(shared_hash),
            "deliveries": deliveries,
        });
    }

    let body = json!({
        "$type": "blue.catbird.chat.defs#batchMembershipFulfillmentBody",
        "signatureDomain": "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\u{0000}",
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": committer.device.did,
        "actorDeviceId": committer.device.device_id.hyphenated().to_string(),
        "keyId": committer.key_id,
        "authGeneration": committer.auth_generation,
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
        "manifest": manifest,
        "metadataSnapshot": meta,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed = sign_mutation_json_for_test(&body, &committer.ed25519).expect("sign batch");
    signed["$type"] = json!("blue.catbird.chat.defs#signedBatchMembershipFulfillment");
    let raw_request_body = serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap();
    let (status, raw_response) = send_post_json_raw(
        router,
        &committer.device,
        "blue.catbird.chat.submitTransition",
        raw_request_body.clone(),
    )
    .await;
    let response: Value = serde_json::from_slice(&raw_response).unwrap_or(Value::Null);

    if status == StatusCode::OK {
        committer_group
            .merge_pending_commit(committer_provider)
            .expect("merge accepted batch commit");
    } else {
        committer_group
            .clear_pending_commit(committer_provider.storage())
            .expect("clear rejected pending commit");
    }

    BatchCommitResult {
        status,
        response,
        raw_response,
        raw_request_body,
        transition_id,
        commit_bytes,
        next_epoch,
        next_tree_hash,
        shared_group_info_sha256,
        egs_sha256_by_kp_ref,
    }
}

/// Fetch rebuilt single-recipient Welcome from `getPendingWelcomes` and out-of-band
/// `RatchetTree` from `getRatchetTree`, then join the real OpenMLS group.
async fn fetch_pending_welcomes(router: &Router, joiner: &Identity) -> Value {
    let (st_inv, inv_resp) = send_signed_get(
        router,
        joiner,
        "blue.catbird.chat.getConversations",
        &format!("actorDeviceId={}&limit=50", joiner.device.device_id),
    )
    .await;
    assert_eq!(st_inv, StatusCode::OK, "getConversations={inv_resp}");
    let inv_session_id = inv_resp["inventorySessionId"]
        .as_str()
        .expect("inventorySessionId");
    let (st_w, welcomes_resp) = send_signed_get(
        router,
        joiner,
        "blue.catbird.chat.getPendingWelcomes",
        &format!(
            "actorDeviceId={}&inventorySessionId={inv_session_id}&limit=50",
            joiner.device.device_id
        ),
    )
    .await;
    assert_eq!(st_w, StatusCode::OK, "getPendingWelcomes={welcomes_resp}");
    welcomes_resp
}

async fn join_from_pending_welcome_and_oob_tree(
    router: &Router,
    joiner: &Identity,
    joiner_provider: &openmls_libcrux_crypto::Provider,
    conversation_id: Uuid,
    generation: u64,
    epoch: u64,
    tree_hash: &[u8; 32],
) -> (MlsGroup, Value) {
    let welcomes_resp = fetch_pending_welcomes(router, joiner).await;
    let welcome_view = welcomes_resp["welcomes"]
        .as_array()
        .or_else(|| welcomes_resp["items"].as_array())
        .expect("welcomes array")
        .iter()
        .find(|w| {
            w["conversationId"] == conversation_id.hyphenated().to_string()
                && w["coordinates"]["epoch"] == json!(epoch)
        })
        .unwrap_or_else(|| panic!("expected pending welcome for epoch {epoch}: {welcomes_resp}"))
        .clone();
    let opaque_b64 = welcome_view["opaqueWelcome"]["$bytes"]
        .as_str()
        .expect("opaqueWelcome.$bytes");
    let welcome_bytes = STANDARD.decode(opaque_b64).expect("decode welcome b64");

    // Fetch raw binary TLS RatchetTree out-of-band via getRatchetTree.
    let query = format!(
        "actorDeviceId={}&conversationId={}&generation={}&epoch={}&treeHash={}",
        joiner.device.device_id,
        conversation_id,
        generation,
        epoch,
        hex::encode(tree_hash),
    );
    let (st_rt, rt_bytes) =
        send_signed_get_bytes(router, joiner, "blue.catbird.chat.getRatchetTree", &query).await;
    assert_eq!(
        st_rt,
        StatusCode::OK,
        "getRatchetTree failed: {:?}",
        String::from_utf8_lossy(&rt_bytes)
    );
    let ratchet_tree =
        RatchetTreeIn::tls_deserialize_exact(&rt_bytes).expect("deserialize OOB RatchetTree");

    let welcome_in = match MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
        .expect("parse rebuilt single-recipient Welcome")
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected MLSMessage(Welcome)"),
    };
    let join_config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .build();
    let staged = StagedWelcome::new_from_welcome(
        joiner_provider,
        &join_config,
        welcome_in,
        Some(ratchet_tree),
    )
    .expect("stage welcome with out-of-band ratchet tree");
    let group = staged.into_group(joiner_provider).expect("into_group");
    (group, welcome_view)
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

async fn send_channel_message(
    pool: &DbPool,
    router: &Router,
    sender: &Identity,
    sender_provider: &openmls_libcrux_crypto::Provider,
    sender_signer: &SignatureKeyPair,
    sender_group: &mut MlsGroup,
    conversation_id: Uuid,
    plaintext: &[u8],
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
    send_post_json(
        router,
        &sender.device,
        "blue.catbird.chat.sendMessage",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await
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

// ============================================================================
// Test 1 (PINNED — Review Focus #2, D-2 / O13):
// Strictly reject any batch Welcome mixing `joinAdd` with `replace` or sibling `add`.
// ============================================================================

#[tokio::test]
async fn test_batch_welcome_rejects_mixing_join_add_and_sibling_replace() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let charlie = Identity::enroll(&pool).await;
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;

    // 1. Bob joins channel via invite link + single-recipient batch joinAdd.
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp1 = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, _, bob_join_rr) =
        redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &bob_kp1).await;
    assert_eq!(st, StatusCode::OK);
    let res_bob = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[BatchAddTarget {
            identity: &bob,
            recovery_request_id: bob_join_rr,
            kp: &bob_kp1,
            is_replace: false,
        }],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        res_bob.status,
        StatusCode::OK,
        "bob join={}",
        res_bob.response
    );

    // 2. Bob opens a `replace` recovery request, Bob's verified sibling device opens an `add`,
    //    AND Charlie opens a `joinAdd` via invite link.
    let bob_replace_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    bob.seed_key_package(&pool, &bob_replace_kp).await;
    let (st_rep, resp_rep, bob_replace_rr) =
        request_leaf_recovery(&pool, &router, &bob, channel_id, "replace", None).await;
    assert_eq!(st_rep, StatusCode::OK, "bob replace req={resp_rep}");

    let bob_dev2 = Identity::enroll_device_for_did(&pool, &bob.device.did, "verified").await;
    let bob_dev2_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_dev2_signer = bob_dev2.mls_signer(&bob_dev2_prov);
    let bob_dev2_kp = bob_dev2.mint_key_package(&bob_dev2_prov, &bob_dev2_signer, Utc::now(), 24);
    bob_dev2.seed_key_package(&pool, &bob_dev2_kp).await;
    let (st_add, resp_add, bob_add_rr) =
        request_leaf_recovery(&pool, &router, &bob_dev2, channel_id, "add", Some(&bob)).await;
    assert_eq!(st_add, StatusCode::OK, "bob sibling add req={resp_add}");

    let charlie_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let charlie_signer = charlie.mls_signer(&charlie_prov);
    let charlie_kp = charlie.mint_key_package(&charlie_prov, &charlie_signer, Utc::now(), 24);
    let (st_ch, resp_ch, charlie_join_rr) = redeem_invite_link(
        &router,
        &charlie,
        channel_id,
        link_id,
        &link_secret,
        &charlie_kp,
    )
    .await;
    assert_eq!(st_ch, StatusCode::OK, "charlie redeem={resp_ch}");

    let (head_before, _) = load_head_coord(&pool, channel_id).await;

    // 3A. MIXED BATCH (`joinAdd` + `replace`) MUST BE STRICTLY REJECTED (HTTP 400 BatchMixedRecoveryKinds).
    let mixed_replace = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &charlie,
                recovery_request_id: charlie_join_rr,
                kp: &charlie_kp,
                is_replace: false,
            },
            BatchAddTarget {
                identity: &bob,
                recovery_request_id: bob_replace_rr,
                kp: &bob_replace_kp,
                is_replace: true,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        mixed_replace.status,
        StatusCode::BAD_REQUEST,
        "mixed joinAdd+replace must fail 400: {}",
        mixed_replace.response
    );
    assert_eq!(
        mixed_replace.response["error"], "BatchMixedRecoveryKinds",
        "must return exact BatchMixedRecoveryKinds error: {}",
        mixed_replace.response
    );

    // 3B. MIXED BATCH (`joinAdd` + sibling `add`) MUST ALSO BE STRICTLY REJECTED.
    let mixed_add = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &charlie,
                recovery_request_id: charlie_join_rr,
                kp: &charlie_kp,
                is_replace: false,
            },
            BatchAddTarget {
                identity: &bob_dev2,
                recovery_request_id: bob_add_rr,
                kp: &bob_dev2_kp,
                is_replace: false,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        mixed_add.status,
        StatusCode::BAD_REQUEST,
        "mixed joinAdd+add must fail 400: {}",
        mixed_add.response
    );
    assert_eq!(mixed_add.response["error"], "BatchMixedRecoveryKinds");

    // Verify zero DB side effects from either rejected batch.
    let (head_after_reject, _) = load_head_coord(&pool, channel_id).await;
    assert_eq!(head_after_reject, head_before);
    let open_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.leaf_recovery_requests \
          WHERE recovery_request_id IN ($1, $2, $3) AND status = 'open'",
    )
    .bind(charlie_join_rr)
    .bind(bob_replace_rr)
    .bind(bob_add_rr)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        open_count, 3,
        "all three requests must stay open after rejection"
    );

    // 4. Splitting cleanly into Batch A (joinAdd-only) and Batch B (add+replace) MUST SUCCEED.
    let batch_a = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[BatchAddTarget {
            identity: &charlie,
            recovery_request_id: charlie_join_rr,
            kp: &charlie_kp,
            is_replace: false,
        }],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        batch_a.status,
        StatusCode::OK,
        "batch A={}",
        batch_a.response
    );
    let (_charlie_group, _) = join_from_pending_welcome_and_oob_tree(
        &router,
        &charlie,
        &charlie_prov,
        channel_id,
        0,
        batch_a.next_epoch,
        &batch_a.next_tree_hash,
    )
    .await;

    // Batch B fulfills BOTH Bob's `replace` AND Bob's sibling `add` AFTER Batch A advanced sv/epoch!
    let batch_b = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &bob,
                recovery_request_id: bob_replace_rr,
                kp: &bob_replace_kp,
                is_replace: true,
            },
            BatchAddTarget {
                identity: &bob_dev2,
                recovery_request_id: bob_add_rr,
                kp: &bob_dev2_kp,
                is_replace: false,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        batch_b.status,
        StatusCode::OK,
        "batch B={}",
        batch_b.response
    );
    let (_bob_new_group, _) = join_from_pending_welcome_and_oob_tree(
        &router,
        &bob,
        &bob_prov,
        channel_id,
        0,
        batch_b.next_epoch,
        &batch_b.next_tree_hash,
    )
    .await;
    let (_bob_dev2_group, _) = join_from_pending_welcome_and_oob_tree(
        &router,
        &bob_dev2,
        &bob_dev2_prov,
        channel_id,
        0,
        batch_b.next_epoch,
        &batch_b.next_tree_hash,
    )
    .await;
}

// ============================================================================
// Test 2: Binary TLS `CBPGSNAP` v4 + `CBTSUM01` v2 1,000-leaf roundtrip,
// single-decode commit, 4-way large_commit_semaphore, and `sendMessage`
// never loading `CBPGSNAP`.
// ============================================================================

#[tokio::test]
async fn test_cbpgsnap_v4_1000_leaf_roundtrip_single_decode_and_semaphore() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();

    // 2A. 1,000-leaf `CBTSUM01` v2 roundtrip (compact 32-byte SHA-256 encryption-key commitments).
    let mut synthetic_leaves = Vec::with_capacity(1_000);
    for i in 0..1_000_u32 {
        let cred = format!("did:plc:leaf{:020}#{}", i, Uuid::new_v4()).into_bytes();
        let sig_key = Sha256::digest(format!("sig-{i}").as_bytes()).to_vec();
        let mut enc_key = vec![0u8; 1216];
        enc_key[..4].copy_from_slice(&i.to_be_bytes());
        synthetic_leaves.push(PublicGroupSnapshotLeaf::new(i, cred, sig_key, enc_key));
    }
    let tree_hash: [u8; 32] = Sha256::digest(b"1000-leaf-tree-hash").into();
    let summary_1k = PublicGroupSnapshotTreeSummary::new(tree_hash, synthetic_leaves);
    let encoded_1k =
        encode_public_tree_summary(&summary_1k).expect("encode 1,000-leaf CBTSUM01 v2");
    assert_eq!(&encoded_1k.bytes()[..8], b"CBTSUM01");
    assert_eq!(
        u16::from_be_bytes([encoded_1k.bytes()[8], encoded_1k.bytes()[9]]),
        2,
        "must encode schema v2"
    );
    assert!(
        encoded_1k.bytes().len() < 200_000,
        "1,000-leaf CBTSUM01 v2 must be compact (<200 KiB), got {} bytes",
        encoded_1k.bytes().len()
    );
    let decoded_1k = decode_public_tree_summary(encoded_1k.bytes(), encoded_1k.sha256())
        .expect("decode 1,000-leaf CBTSUM01 v2");
    assert_eq!(decoded_1k.leaves().len(), 1_000);
    assert_eq!(decoded_1k.tree_hash(), &tree_hash);
    assert_eq!(
        decoded_1k.leaves()[999].encryption_key().len(),
        32,
        "v2 stores 32-byte SHA-256 encryption key commitment"
    );

    // 2B. Real 1,000-leaf XWing `0x0010` OpenMLS `CBPGSNAP` v4 + single-decode
    //     `process_public_commit_owned` roundtrip (16 batches of 64 adds -> 1,000 leaves).
    let prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let now = Utc::now();
    let now_unix = now.timestamp() as u64;
    let lifetime = Lifetime::init(
        (now - Duration::minutes(1)).timestamp() as u64,
        (now + Duration::hours(24)).timestamp() as u64,
    );
    let creator_signer =
        SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm()).expect("creator signer");
    creator_signer.store(prov.storage()).unwrap();
    let creator_cred = format!("did:plc:creator0000000000000000#{}", Uuid::new_v4()).into_bytes();
    let conv_id = Uuid::new_v4();
    let gid: [u8; 32] = Sha256::digest(conv_id.as_bytes()).into();
    let mut big_group = MlsGroup::new_with_group_id(
        &prov,
        &creator_signer,
        &MlsGroupCreateConfig::builder()
            .ciphersuite(XWING_CIPHERSUITE)
            .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .capabilities(mls_capabilities())
            .lifetime(lifetime)
            .build(),
        GroupId::from_slice(&gid),
        CredentialWithKey {
            credential: BasicCredential::new(creator_cred.clone()).into(),
            signature_key: creator_signer.to_public_vec().into(),
        },
    )
    .expect("create 1k group");

    let genesis_gi = big_group
        .export_group_info(prov.crypto(), &creator_signer, true)
        .expect("export genesis gi")
        .tls_serialize_detached()
        .expect("serialize genesis gi");
    let validated_genesis = validate_group_info(
        &genesis_gi,
        GroupInfoValidationPolicy {
            expected_basic_credential: &creator_cred,
            expected_signature_key: &creator_signer.to_public_vec(),
            now_unix_seconds: now_unix,
            max_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_ratchet_tree_bytes: MAX_GROUP_INFO_WIRE_BYTES,
            max_members: MAX_CHANNEL_LEAVES,
        },
    )
    .expect("validate genesis gi");
    let mut cur_coord = PublicGroupSnapshotCoordinate::new(
        *conv_id.as_bytes(),
        0,
        0,
        gid,
        0,
        *validated_genesis.group_context_hash(),
        *validated_genesis.confirmation_tag(),
        PublicGroupSnapshotLifecycle::Active,
    );
    let mut cur_state = validated_genesis.into_public_state();
    let (mut cur_snap, mut cur_binding, mut cur_rt) =
        encode_and_bind_public_group_snapshot(&cur_state, &cur_coord).expect("encode genesis v4");

    // Step 16 batches of <=64 real XWing 0x0010 leaves directly through `process_public_commit_owned`.
    let mut added = 0usize;
    while added < 999 {
        let batch_size = (999 - added).min(64);
        let mut kps = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            let member_signer = SignatureKeyPair::new(XWING_CIPHERSUITE.signature_algorithm())
                .expect("member signer");
            let cred =
                format!("did:plc:m{:023}#{}", added, Uuid::new_v4().hyphenated()).into_bytes();
            let kp = KeyPackage::builder()
                .key_package_lifetime(lifetime)
                .leaf_node_capabilities(mls_capabilities())
                .build(
                    XWING_CIPHERSUITE,
                    &prov,
                    &member_signer,
                    CredentialWithKey {
                        credential: BasicCredential::new(cred).into(),
                        signature_key: member_signer.to_public_vec().into(),
                    },
                )
                .expect("build member kp")
                .key_package()
                .clone();
            kps.push(kp);
            added += 1;
        }
        let tid = Uuid::new_v4();
        let aad = commit_aad_bytes(conv_id, tid, &cur_coord);
        big_group.set_aad(aad.clone());
        let bundle = big_group
            .commit_builder()
            .force_self_update(true)
            .propose_adds(kps)
            .load_psks(prov.storage())
            .expect("load psks")
            .create_group_info(true)
            .build(prov.rand(), prov.crypto(), &creator_signer, |_| true)
            .expect("build batch commit")
            .stage_commit(&prov)
            .expect("stage batch commit");
        let commit_bytes = bundle
            .commit()
            .tls_serialize_detached()
            .expect("commit tls");
        let gi = bundle.group_info().expect("gi");
        let next_epoch = gi.group_context().epoch().as_u64();
        let next_gch: [u8; 32] =
            Sha256::digest(gi.group_context().tls_serialize_detached().expect("gc tls")).into();
        let next_ctag: [u8; 32] = match MlsMessageIn::tls_deserialize_exact(&commit_bytes)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::PublicMessage(pm) => {
                let encoded = pm
                    .confirmation_tag()
                    .unwrap()
                    .tls_serialize_detached()
                    .unwrap();
                encoded[1..33].try_into().unwrap()
            }
            _ => panic!("expected PublicMessage"),
        };
        big_group.merge_pending_commit(&prov).expect("merge batch");

        let next_coord = PublicGroupSnapshotCoordinate::new(
            *conv_id.as_bytes(),
            0,
            cur_coord.state_version() + 1,
            gid,
            next_epoch,
            next_gch,
            next_ctag,
            PublicGroupSnapshotLifecycle::Active,
        );
        let validated_commit = validate_public_commit_with_limits(
            &commit_bytes,
            MAX_PUBLIC_MESSAGE_WIRE_BYTES_CHANNEL,
            MAX_PUBLIC_MESSAGE_WIRE_BYTES_CHANNEL,
            MAX_COMMIT_PROPOSALS_CHANNEL,
        )
        .expect("validate public commit");
        let processed = process_public_commit_owned(
            cur_state,
            validated_commit,
            PublicCommitValidationPolicy {
                expected_aad: &aad,
                trusted_prior_binding: &cur_binding,
                expected_next_coordinate: &next_coord,
                now_unix_seconds: now_unix,
                max_members: MAX_CHANNEL_LEAVES,
            },
            7 * 24 * 3600,
            MAX_CHANNEL_LEAVES,
            MAX_COMMIT_PROPOSALS_CHANNEL,
        )
        .expect("process_public_commit_owned single-decode/merge/encode");
        let (next_state, next_snap, next_binding, next_rt, adds, _, _) = processed.into_parts();
        assert_eq!(adds.len(), batch_size);
        cur_state = next_state;
        cur_snap = next_snap;
        cur_binding = next_binding;
        cur_rt = next_rt;
        cur_coord = next_coord;
    }
    assert_eq!(big_group.members().count(), 1_000);
    assert_eq!(&cur_snap[..8], b"CBPGSNAP");
    assert_eq!(
        u16::from_be_bytes([cur_snap[8], cur_snap[9]]),
        4,
        "must emit binary TLS CBPGSNAP schema 4"
    );
    assert!(
        cur_snap.len() < 4 * 1024 * 1024,
        "1,000-leaf binary CBPGSNAP v4 must be compact (<4 MiB), got {} bytes",
        cur_snap.len()
    );
    assert_eq!(cur_binding.tree_summary().leaves().len(), 1_000);
    assert!(!cur_rt.is_empty());

    let decoded_1k_state = decode_public_group_snapshot(&cur_snap, &cur_binding)
        .expect("decode 1,000-leaf CBPGSNAP v4");
    let (reencoded_v4, rebinding_1k, _) =
        encode_and_bind_public_group_snapshot(&decoded_1k_state, &cur_coord)
            .expect("re-encode 1,000-leaf CBPGSNAP v4");
    assert_eq!(reencoded_v4, cur_snap, "CBPGSNAP v4 must be deterministic");
    assert_eq!(
        rebinding_1k.snapshot_sha256(),
        cur_binding.snapshot_sha256()
    );

    let ts_1k =
        encode_public_tree_summary(cur_binding.tree_summary()).expect("encode real 1k CBTSUM01 v2");
    let ts_1k_dec = decode_public_tree_summary(ts_1k.bytes(), ts_1k.sha256())
        .expect("decode real 1k CBTSUM01 v2");
    assert_eq!(ts_1k_dec.leaves().len(), 1_000);

    // 2C. Live PostgreSQL channel persists CBPGSNAP v4 + CBTSUM01 v2, sendMessage works
    //     without loading CBPGSNAP, and large_commit_semaphore bounds concurrency to 4.
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let runtime = Arc::new(
        ChatRuntime::from_env(Arc::new(catbird_server::realtime::SseState::new(8)))
            .expect("runtime from env"),
    );
    // Verify 4-way large_commit_semaphore bound.
    let sem = runtime.large_commit_semaphore();
    let p1 = sem.try_acquire().expect("permit 1");
    let p2 = sem.try_acquire().expect("permit 2");
    let p3 = sem.try_acquire().expect("permit 3");
    let p4 = sem.try_acquire().expect("permit 4");
    assert!(
        sem.try_acquire().is_err(),
        "5th concurrent large commit must block (max_concurrent_large_commits = 4)"
    );
    drop((p1, p2, p3, p4));

    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;
    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st_red, _, bob_rr) =
        redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &bob_kp).await;
    assert_eq!(st_red, StatusCode::OK);
    let bob_join = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[BatchAddTarget {
            identity: &bob,
            recovery_request_id: bob_rr,
            kp: &bob_kp,
            is_replace: false,
        }],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        bob_join.status,
        StatusCode::OK,
        "bob join={}",
        bob_join.response
    );

    let row = sqlx::query(
        "SELECT gs.public_snapshot_bytes, gs.tree_summary_bytes \
           FROM chat.conversations c \
           JOIN chat.generation_states gs \
             ON gs.conversation_id = c.conversation_id \
            AND gs.generation = c.current_generation \
            AND gs.state_version = c.current_state_version \
          WHERE c.conversation_id = $1",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let snap: Vec<u8> = row.get("public_snapshot_bytes");
    let tsum: Vec<u8> = row.get("tree_summary_bytes");
    assert_eq!(&snap[..8], b"CBPGSNAP");
    assert_eq!(u16::from_be_bytes([snap[8], snap[9]]), 4);
    assert_eq!(&tsum[..8], b"CBTSUM01");
    assert_eq!(u16::from_be_bytes([tsum[8], tsum[9]]), 2);

    let (st_msg, resp_msg) = send_channel_message(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        b"fast-path channel message",
    )
    .await;
    assert_eq!(st_msg, StatusCode::OK, "sendMessage={resp_msg}");
}

// ============================================================================
// Test 3: Out-of-band `blue.catbird.chat.getRatchetTree` (hex + base64url,
// `<= 24h` Welcome TTL cap, unauthorized rejection, expiry + cleanup sweep).
// ============================================================================

#[tokio::test]
async fn test_get_ratchet_tree_local_formats_ttl_and_expiry_sweep() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let carol = Identity::enroll(&pool).await;
    let outsider = Identity::enroll(&pool).await;
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;

    // Bob and Carol use 30-day KeyPackages so we prove channel Welcome TTL is strictly capped <= 24h.
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24 * 30);
    let (st, _, bob_rr) =
        redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &bob_kp).await;
    assert_eq!(st, StatusCode::OK);

    let carol_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let carol_signer = carol.mls_signer(&carol_prov);
    let carol_kp = carol.mint_key_package(&carol_prov, &carol_signer, Utc::now(), 24 * 30);
    let (st_c, _, carol_rr) = redeem_invite_link(
        &router,
        &carol,
        channel_id,
        link_id,
        &link_secret,
        &carol_kp,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);

    let batch = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &bob,
                recovery_request_id: bob_rr,
                kp: &bob_kp,
                is_replace: false,
            },
            BatchAddTarget {
                identity: &carol,
                recovery_request_id: carol_rr,
                kp: &carol_kp,
                is_replace: false,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(batch.status, StatusCode::OK, "batch={}", batch.response);

    // Verify channel Welcome TTL is capped at <= 24 hours even though KP not_after is +30 days.
    let ttl_rows = sqlx::query(
        "SELECT wd.expires_at, t.accepted_at, kp.not_after \
           FROM chat.welcome_deliveries wd \
           JOIN chat.welcome_bundles wb ON wb.welcome_id = wd.welcome_id \
           JOIN chat.transitions t ON t.transition_id = wb.transition_id \
           JOIN chat.key_packages kp ON kp.key_package_ref = wd.key_package_ref \
          WHERE wb.transition_id = $1",
    )
    .bind(batch.transition_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(ttl_rows.len(), 2);
    for ttl_row in ttl_rows {
        let w_exp: DateTime<Utc> = ttl_row.get("expires_at");
        let accepted_at: DateTime<Utc> = ttl_row.get("accepted_at");
        let kp_not_after: DateTime<Utc> = ttl_row.get("not_after");
        assert_eq!(w_exp, accepted_at + Duration::hours(24));
        assert!(w_exp < kp_not_after, "Welcome TTL must cap 30d KP to <=24h");
    }

    // Verify Carol's Welcome omitted ext 2 (fails when joining with `None` instead of OOB tree).
    let carol_welcomes = fetch_pending_welcomes(&router, &carol).await;
    let carol_list = carol_welcomes["welcomes"]
        .as_array()
        .or_else(|| carol_welcomes["items"].as_array())
        .expect("carol welcomes list");
    let carol_welcome_bytes = STANDARD
        .decode(carol_list[0]["opaqueWelcome"]["$bytes"].as_str().unwrap())
        .unwrap();
    let carol_welcome_in = match MlsMessageIn::tls_deserialize_exact(&carol_welcome_bytes)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected Welcome"),
    };
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .build();
    assert!(
        StagedWelcome::new_from_welcome(&carol_prov, &join_cfg, carol_welcome_in, None).is_err(),
        "channel Welcome omits ext 2 and MUST require out-of-band RatchetTree"
    );

    // Fetch Bob's Welcome separately so Bob's KeyPackage remains intact for the OOB join below.
    let welcomes_resp = fetch_pending_welcomes(&router, &bob).await;
    let welcome_list = welcomes_resp["welcomes"]
        .as_array()
        .or_else(|| welcomes_resp["items"].as_array())
        .expect("welcomes list");
    let welcome_bytes = STANDARD
        .decode(welcome_list[0]["opaqueWelcome"]["$bytes"].as_str().unwrap())
        .unwrap();

    // Fetch via 64-char hex treeHash.
    let q_hex = format!(
        "actorDeviceId={}&conversationId={}&generation=0&epoch={}&treeHash={}",
        bob.device.device_id,
        channel_id,
        batch.next_epoch,
        hex::encode(batch.next_tree_hash),
    );
    let (st_hex, bytes_hex) =
        send_signed_get_bytes(&router, &bob, "blue.catbird.chat.getRatchetTree", &q_hex).await;
    assert_eq!(st_hex, StatusCode::OK);
    assert!(!bytes_hex.is_empty());

    // Fetch via 43-char base64url treeHash -> byte-identical.
    let q_b64u = format!(
        "actorDeviceId={}&conversationId={}&generation=0&epoch={}&treeHash={}",
        bob.device.device_id,
        channel_id,
        batch.next_epoch,
        URL_SAFE_NO_PAD.encode(batch.next_tree_hash),
    );
    let (st_b64u, bytes_b64u) =
        send_signed_get_bytes(&router, &bob, "blue.catbird.chat.getRatchetTree", &q_b64u).await;
    assert_eq!(st_b64u, StatusCode::OK);
    assert_eq!(bytes_hex, bytes_b64u);

    // Bob joins real OpenMLS group using OOB RatchetTree!
    let welcome_in = match MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected Welcome"),
    };
    let rt_in = RatchetTreeIn::tls_deserialize_exact(&bytes_hex).expect("valid TLS RatchetTree");
    let _bob_group = StagedWelcome::new_from_welcome(&bob_prov, &join_cfg, welcome_in, Some(rt_in))
        .expect("stage welcome with OOB tree")
        .into_group(&bob_prov)
        .expect("bob group joined");

    // Wrong treeHash -> 404 RatchetTreeNotFound.
    let q_wrong = format!(
        "actorDeviceId={}&conversationId={}&generation=0&epoch={}&treeHash={}",
        bob.device.device_id,
        channel_id,
        batch.next_epoch,
        hex::encode([0x55_u8; 32]),
    );
    let (st_wrong, resp_wrong) =
        send_signed_get(&router, &bob, "blue.catbird.chat.getRatchetTree", &q_wrong).await;
    assert_eq!(st_wrong, StatusCode::NOT_FOUND, "wrong hash={resp_wrong}");
    assert_eq!(resp_wrong["error"], "RatchetTreeNotFound");

    // Unauthorized non-member -> 400 NotEntitled (standard XRPC read error mapping).
    let q_out = format!(
        "actorDeviceId={}&conversationId={}&generation=0&epoch={}&treeHash={}",
        outsider.device.device_id,
        channel_id,
        batch.next_epoch,
        hex::encode(batch.next_tree_hash),
    );
    let (st_out, resp_out) = send_signed_get(
        &router,
        &outsider,
        "blue.catbird.chat.getRatchetTree",
        &q_out,
    )
    .await;
    assert_eq!(st_out, StatusCode::BAD_REQUEST, "outsider={resp_out}");
    assert_eq!(resp_out["error"], "NotEntitled");

    // Expire the epoch ratchet tree -> 410 RatchetTreeExpired, then sweep deletes it -> 404.
    sqlx::query(
        "UPDATE chat.epoch_ratchet_trees \
            SET expires_at = created_at \
          WHERE conversation_id = $1 AND generation = 0 AND epoch = $2",
    )
    .bind(channel_id)
    .bind(batch.next_epoch as i64)
    .execute(&pool)
    .await
    .unwrap();
    let (st_exp, resp_exp) =
        send_signed_get(&router, &bob, "blue.catbird.chat.getRatchetTree", &q_hex).await;
    assert_eq!(st_exp, StatusCode::GONE, "expired tree={resp_exp}");
    assert_eq!(resp_exp["error"], "RatchetTreeExpired");

    let pruned = prune_expired_epoch_ratchet_trees(&pool, Utc::now() + Duration::seconds(5), 64)
        .await
        .expect("prune expired trees");
    assert_eq!(pruned, 1);

    let (st_gone, resp_gone) =
        send_signed_get(&router, &bob, "blue.catbird.chat.getRatchetTree", &q_hex).await;
    assert_eq!(st_gone, StatusCode::NOT_FOUND, "pruned tree={resp_gone}");
}

// ============================================================================
// Test 4: Paginated `getConversationRoster`, canonical `rosterHash`,
// `409 SnapshotChanged`, 60d dormant `deviceStatus`, and `getConversationState`
// >100 truncation.
// ============================================================================

#[tokio::test]
async fn test_get_conversation_roster_pagination_hash_snapshot_changed_dormant_and_state_truncation(
) {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let charlie = Identity::enroll(&pool).await;
    let dave = Identity::enroll(&pool).await;
    let eve = Identity::enroll(&pool).await;
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;

    // Join Bob, Charlie, and Dave in one batch!
    let mut targets_kps = Vec::new();
    let mut rrs = Vec::new();
    for m in [&bob, &charlie, &dave] {
        let p = openmls_libcrux_crypto::Provider::new().unwrap();
        let s = m.mls_signer(&p);
        let kp = m.mint_key_package(&p, &s, Utc::now(), 24);
        let (st, _, rr) =
            redeem_invite_link(&router, m, channel_id, link_id, &link_secret, &kp).await;
        assert_eq!(st, StatusCode::OK);
        targets_kps.push(kp);
        rrs.push(rr);
    }
    let join_batch = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &bob,
                recovery_request_id: rrs[0],
                kp: &targets_kps[0],
                is_replace: false,
            },
            BatchAddTarget {
                identity: &charlie,
                recovery_request_id: rrs[1],
                kp: &targets_kps[1],
                is_replace: false,
            },
            BatchAddTarget {
                identity: &dave,
                recovery_request_id: rrs[2],
                kp: &targets_kps[2],
                is_replace: false,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        join_batch.status,
        StatusCode::OK,
        "join batch={}",
        join_batch.response
    );

    // Mark Dave's device 65 days dormant (`last_seen_at` > 60d ago).
    sqlx::query(
        "UPDATE chat.devices \
            SET last_active_at = NOW() - INTERVAL '65 days', \
                dormant_at = NOW() - INTERVAL '5 days' \
          WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&dave.device.did)
    .bind(dave.device.device_id)
    .execute(&pool)
    .await
    .unwrap();

    // Paginate `getConversationRoster` with `limit=2` across 4 members.
    let (st1, page1) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getConversationRoster",
        &format!(
            "actorDeviceId={}&conversationId={}&limit=2",
            alice.device.device_id, channel_id
        ),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "page1={page1}");
    assert_eq!(page1["memberCount"], 4);
    assert_eq!(page1["leafCount"], 4);
    assert_eq!(page1["participants"].as_array().unwrap().len(), 2);
    let roster_version = page1["rosterVersion"].as_i64().unwrap();
    assert!(roster_version >= 1);
    let cursor1 = page1["cursor"].as_str().expect("page1 cursor").to_owned();
    let hash1_b64 = page1["rosterHash"]["$bytes"]
        .as_str()
        .expect("page1 rosterHash");
    let hash1 = STANDARD.decode(hash1_b64).unwrap();
    assert_eq!(hash1.len(), 32);

    let (st2, page2) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getConversationRoster",
        &format!(
            "actorDeviceId={}&conversationId={}&rosterVersion={}&cursor={}&limit=2",
            alice.device.device_id,
            channel_id,
            roster_version,
            urlencoding::encode(&cursor1),
        ),
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "page2={page2}");
    assert_eq!(page2["participants"].as_array().unwrap().len(), 2);
    assert!(page2.get("cursor").is_none() || page2["cursor"].is_null());
    assert_eq!(
        page2["rosterHash"]["$bytes"].as_str(),
        Some(hash1_b64),
        "rosterHash must match across pages"
    );

    // Concatenate all pages and verify canonical `compute_roster_hash` + Dave's `dormant` status!
    let mut all_participants = page1["participants"].as_array().unwrap().clone();
    all_participants.extend(page2["participants"].as_array().unwrap().iter().cloned());
    let mut all_leaves = page1["leaves"].as_array().unwrap().clone();
    all_leaves.extend(page2["leaves"].as_array().unwrap().iter().cloned());
    assert_eq!(all_participants.len(), 4);
    assert_eq!(all_leaves.len(), 4);

    let dave_leaf = all_leaves
        .iter()
        .find(|l| l["userDid"] == dave.device.did)
        .expect("dave leaf in roster");
    assert_eq!(dave_leaf["deviceStatus"], "dormant");
    let alice_leaf = all_leaves
        .iter()
        .find(|l| l["userDid"] == alice.device.did)
        .expect("alice leaf in roster");
    assert_eq!(alice_leaf["deviceStatus"], "active");

    // `last_active_at` is rounded down to the day, so a device that the sweep has
    // not marked yet counts as dormant only once a full extra day has passed.
    for (idle_hours, expected) in [(60 * 24 + 12, "active"), (61 * 24 + 1, "dormant")] {
        sqlx::query(
            "UPDATE chat.devices \
                SET last_active_at = NOW() - make_interval(hours => $3), \
                    dormant_at = NULL \
              WHERE user_did = $1 AND device_id = $2",
        )
        .bind(&dave.device.did)
        .bind(dave.device.device_id)
        .bind(idle_hours)
        .execute(&pool)
        .await
        .unwrap();
        let (status, roster) = send_signed_get(
            &router,
            &alice,
            "blue.catbird.chat.getConversationRoster",
            &format!(
                "actorDeviceId={}&conversationId={}&limit=10",
                alice.device.device_id, channel_id
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "roster={roster}");
        let leaf = roster["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["userDid"] == dave.device.did)
            .expect("dave leaf in roster");
        assert_eq!(
            leaf["deviceStatus"], expected,
            "idle for {idle_hours} hours"
        );
    }

    let hash_inputs: Vec<RosterHashParticipant<'_>> = all_participants
        .iter()
        .map(|p| RosterHashParticipant {
            user_did: p["userDid"].as_str().unwrap(),
            role: p["role"].as_str().unwrap(),
            status: p["status"].as_str().unwrap(),
            invitation_provenance: p.get("invitationProvenance").and_then(|ip| {
                if ip.is_null() {
                    None
                } else {
                    Some(RosterHashInvitationProvenance {
                        invitation_transition_id: ip["invitationTransitionId"].as_str().unwrap(),
                        invited_by_did: ip["invitedByDid"].as_str().unwrap(),
                        invited_by_device_id: ip["invitedByDeviceId"].as_str().unwrap(),
                    })
                }
            }),
        })
        .collect();
    let expected_hash = compute_roster_hash(&hash_inputs).expect("compute_roster_hash");
    assert_eq!(
        hash1.as_slice(),
        expected_hash.as_slice(),
        "getConversationRoster rosterHash must match canonical 0xFF01 hash"
    );

    // Concurrent roster drift (Eve joins) -> replaying stale cursor/rosterVersion returns 409 SnapshotChanged!
    let eve_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let eve_signer = eve.mls_signer(&eve_prov);
    let eve_kp = eve.mint_key_package(&eve_prov, &eve_signer, Utc::now(), 24);
    let (st_eve, _, _) =
        redeem_invite_link(&router, &eve, channel_id, link_id, &link_secret, &eve_kp).await;
    assert_eq!(st_eve, StatusCode::OK);

    let (st_drift, resp_drift) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getConversationRoster",
        &format!(
            "actorDeviceId={}&conversationId={}&rosterVersion={}&cursor={}&limit=2",
            alice.device.device_id,
            channel_id,
            roster_version,
            urlencoding::encode(&cursor1),
        ),
    )
    .await;
    assert_eq!(st_drift, StatusCode::CONFLICT, "stale roster={resp_drift}");
    assert_eq!(resp_drift["error"], "SnapshotChanged");

    // Self-join 96 more participants via channel invite link -> total 101 participants (> 100 threshold).
    let join_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    for _ in 0..96 {
        let member = Identity::enroll(&pool).await;
        let ms = member.mls_signer(&join_prov);
        let mkp = member.mint_key_package(&join_prov, &ms, Utc::now(), 24);
        let (st_m, resp_m, _) =
            redeem_invite_link(&router, &member, channel_id, link_id, &link_secret, &mkp).await;
        assert_eq!(st_m, StatusCode::OK, "invite redeem={resp_m}");
    }

    // `getConversationState` MUST truncate participants[]/leaves[] when participantCount > 100!
    let (st_big, big_state) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            alice.device.device_id, channel_id
        ),
    )
    .await;
    assert_eq!(st_big, StatusCode::OK, "big state={big_state}");
    assert_eq!(big_state["memberCount"], 101);
    assert_eq!(big_state["leafCount"], 4);
    assert!(big_state["rosterVersion"].as_i64().unwrap() > roster_version);
    assert_eq!(big_state["state"]["rosterTruncated"], json!(true));
    let returned_participants = big_state["state"]["participants"].as_array().unwrap();
    assert_eq!(
        returned_participants.len(),
        1,
        "truncated getConversationState must return ONLY caller's own participant row"
    );
    assert_eq!(returned_participants[0]["userDid"], alice.device.did);
    let returned_leaves = big_state["state"]["leaves"].as_array().unwrap();
    assert_eq!(
        returned_leaves.len(),
        1,
        "truncated getConversationState must return ONLY caller's own leaves"
    );
    assert_eq!(returned_leaves[0]["userDid"], alice.device.did);
}

// ============================================================================
// Test 5: 8-leaf/DID active budget on `channel` (OQ-6) + 60-day dormant-leaf
// maintenance removal frees a slot.
// ============================================================================

#[tokio::test]
async fn test_channel_8_leaf_per_did_budget_and_dormant_maintenance_removal() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob1 = Identity::enroll(&pool).await;
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;

    // 1. Bob joins with leaf #1.
    let p1 = openmls_libcrux_crypto::Provider::new().unwrap();
    let s1 = bob1.mls_signer(&p1);
    let kp1 = bob1.mint_key_package(&p1, &s1, Utc::now(), 24);
    let (st, _, rr1) =
        redeem_invite_link(&router, &bob1, channel_id, link_id, &link_secret, &kp1).await;
    assert_eq!(st, StatusCode::OK);
    let r1 = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[BatchAddTarget {
            identity: &bob1,
            recovery_request_id: rr1,
            kp: &kp1,
            is_replace: false,
        }],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(r1.status, StatusCode::OK);

    // 2. Enroll 7 more verified sibling devices for Bob (devices #2..=#8) and add all 7 in ONE batch.
    let mut siblings = Vec::new();
    let mut sib_kps = Vec::new();
    let mut sib_rrs = Vec::new();
    for _ in 0..7 {
        let sib = Identity::enroll_device_for_did(&pool, &bob1.device.did, "verified").await;
        let sp = openmls_libcrux_crypto::Provider::new().unwrap();
        let ss = sib.mls_signer(&sp);
        let skp = sib.mint_key_package(&sp, &ss, Utc::now(), 24);
        sib.seed_key_package(&pool, &skp).await;
        let (st_add, resp_add, rr) =
            request_leaf_recovery(&pool, &router, &sib, channel_id, "add", Some(&bob1)).await;
        assert_eq!(st_add, StatusCode::OK, "sib add req={resp_add}");
        siblings.push(sib);
        sib_kps.push(skp);
        sib_rrs.push(rr);
    }
    let add_targets: Vec<BatchAddTarget<'_>> = (0..7)
        .map(|i| BatchAddTarget {
            identity: &siblings[i],
            recovery_request_id: sib_rrs[i],
            kp: &sib_kps[i],
            is_replace: false,
        })
        .collect();
    let r_8 = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &add_targets,
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        r_8.status,
        StatusCode::OK,
        "reaching 8 leaves={}",
        r_8.response
    );

    // 3. 9th device under Bob's DID MUST be rejected by the 8-leaf/DID channel budget!
    let bob9 = Identity::enroll_device_for_did(&pool, &bob1.device.did, "verified").await;
    let p9 = openmls_libcrux_crypto::Provider::new().unwrap();
    let s9 = bob9.mls_signer(&p9);
    let kp9 = bob9.mint_key_package(&p9, &s9, Utc::now(), 24);
    bob9.seed_key_package(&pool, &kp9).await;
    let (st_9_req, resp_9_req, rr9) =
        request_leaf_recovery(&pool, &router, &bob9, channel_id, "add", Some(&bob1)).await;
    if st_9_req == StatusCode::OK {
        // If recovery request opens, batch fulfillment MUST reject the 9th active leaf.
        let r_9 = submit_batch_fulfillment(
            &pool,
            &router,
            &alice,
            &alice_prov,
            &alice_signer,
            &mut alice_group,
            channel_id,
            &[BatchAddTarget {
                identity: &bob9,
                recovery_request_id: rr9,
                kp: &kp9,
                is_replace: false,
            }],
            &[],
            &[],
            &[],
        )
        .await;
        assert_eq!(
            r_9.status,
            StatusCode::BAD_REQUEST,
            "9th leaf on channel must be rejected 400 ParticipantLeafLimitReached: {}",
            r_9.response
        );
        assert_eq!(r_9.response["error"], "ParticipantLeafLimitReached");
    } else {
        assert_eq!(
            st_9_req,
            StatusCode::BAD_REQUEST,
            "9th leaf request must reject 400: {resp_9_req}"
        );
    }

    // 4. Mark Bob's sibling #0 (`siblings[0]`) dormant (>60 days), verify roster surfaces
    //    `deviceStatus: "dormant"`, and remove that dormant leaf in a maintenance batch Commit.
    sqlx::query(
        "UPDATE chat.devices \
            SET last_active_at = NOW() - INTERVAL '65 days', \
                dormant_at = NOW() - INTERVAL '5 days' \
          WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&siblings[0].device.did)
    .bind(siblings[0].device.device_id)
    .execute(&pool)
    .await
    .unwrap();

    let (st_r, roster_resp) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getConversationRoster",
        &format!(
            "actorDeviceId={}&conversationId={}&limit=100",
            alice.device.device_id, channel_id
        ),
    )
    .await;
    assert_eq!(st_r, StatusCode::OK);
    let dormant_leaf = roster_resp["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["deviceId"] == siblings[0].device.device_id.hyphenated().to_string())
        .expect("dormant sibling leaf in roster");
    assert_eq!(dormant_leaf["deviceStatus"], "dormant");

    let rem_dormant = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[],
        &[&siblings[0]],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        rem_dormant.status,
        StatusCode::OK,
        "dormant removal={}",
        rem_dormant.response
    );

    // The removed device belongs to a current participant, but nobody invited Bob
    // again after its removal: both current-state reads refuse exactly that device.
    let (st_removed, removed_roster) = send_signed_get(
        &router,
        &siblings[0],
        "blue.catbird.chat.getConversationRoster",
        &format!(
            "actorDeviceId={}&conversationId={}&limit=100",
            siblings[0].device.device_id, channel_id
        ),
    )
    .await;
    assert_eq!(st_removed, StatusCode::BAD_REQUEST, "{removed_roster}");
    assert_eq!(removed_roster["error"], "AccessOutsideMembershipInterval");
    let (st_removed, removed_tree) = send_signed_get(
        &router,
        &siblings[0],
        "blue.catbird.chat.getRatchetTree",
        &format!(
            "actorDeviceId={}&conversationId={}&generation=0&epoch={}&treeHash={}",
            siblings[0].device.device_id,
            channel_id,
            rem_dormant.next_epoch,
            hex::encode(rem_dormant.next_tree_hash),
        ),
    )
    .await;
    assert_eq!(st_removed, StatusCode::BAD_REQUEST, "{removed_tree}");
    assert_eq!(removed_tree["error"], "AccessOutsideMembershipInterval");

    // 5. Now Bob has 7 active leaves -> Bob's 9th device CAN be added to reach 8 again!
    let rr9_final = if st_9_req == StatusCode::OK {
        rr9
    } else {
        let (st_ok, resp_ok, new_rr) =
            request_leaf_recovery(&pool, &router, &bob9, channel_id, "add", Some(&bob1)).await;
        assert_eq!(st_ok, StatusCode::OK, "bob9 retry req={resp_ok}");
        new_rr
    };
    let r_bob9 = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[BatchAddTarget {
            identity: &bob9,
            recovery_request_id: rr9_final,
            kp: &kp9,
            is_replace: false,
        }],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        r_bob9.status,
        StatusCode::OK,
        "adding 9th device after dormant cleanup={}",
        r_bob9.response
    );
}

// ============================================================================
// Test 6: Generation-scoped `replace` + `requestLeave`, shared `encrypted_group_info`
// stored ONCE across multi-recipient batch, canonical 1-recipient Welcome rebuild +
// signed component hashes + consume-once CAS + idempotent replay.
// ============================================================================

#[tokio::test]
async fn test_channel_generation_scoped_add_replace_leave_and_batch_welcome_rebuild() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let dave = Identity::enroll(&pool).await;
    let frank = Identity::enroll(&pool).await;
    let grace = Identity::enroll(&pool).await;
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;

    // 1. Bob and Dave join first.
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp1 = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, _, bob_rr1) =
        redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &bob_kp1).await;
    assert_eq!(st, StatusCode::OK);

    let dave_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let dave_signer = dave.mls_signer(&dave_prov);
    let dave_kp1 = dave.mint_key_package(&dave_prov, &dave_signer, Utc::now(), 24);
    let (st, _, dave_rr1) =
        redeem_invite_link(&router, &dave, channel_id, link_id, &link_secret, &dave_kp1).await;
    assert_eq!(st, StatusCode::OK);

    let initial_batch = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &bob,
                recovery_request_id: bob_rr1,
                kp: &bob_kp1,
                is_replace: false,
            },
            BatchAddTarget {
                identity: &dave,
                recovery_request_id: dave_rr1,
                kp: &dave_kp1,
                is_replace: false,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(initial_batch.status, StatusCode::OK);

    // 2. Bob opens `replace` and Dave opens `requestLeave` at `sv = S`.
    let bob_kp2 = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    bob.seed_key_package(&pool, &bob_kp2).await;
    let (st_br, resp_br, bob_replace_rr) =
        request_leaf_recovery(&pool, &router, &bob, channel_id, "replace", None).await;
    assert_eq!(st_br, StatusCode::OK, "bob replace={resp_br}");
    let (st_dl, resp_dl, dave_leave_id) = request_leave(&pool, &router, &dave, channel_id).await;
    assert_eq!(st_dl, StatusCode::OK, "dave leave={resp_dl}");

    // 3. Intervening 2-recipient `joinAdd` batch (`[Frank, Grace]`) advances sv/epoch!
    let frank_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let frank_signer = frank.mls_signer(&frank_prov);
    let frank_kp = frank.mint_key_package(&frank_prov, &frank_signer, Utc::now(), 24);
    let (st, _, frank_rr) = redeem_invite_link(
        &router,
        &frank,
        channel_id,
        link_id,
        &link_secret,
        &frank_kp,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let grace_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let grace_signer = grace.mls_signer(&grace_prov);
    let grace_kp = grace.mint_key_package(&grace_prov, &grace_signer, Utc::now(), 24);
    let (st, _, grace_rr) = redeem_invite_link(
        &router,
        &grace,
        channel_id,
        link_id,
        &link_secret,
        &grace_kp,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let fg_batch = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[
            BatchAddTarget {
                identity: &frank,
                recovery_request_id: frank_rr,
                kp: &frank_kp,
                is_replace: false,
            },
            BatchAddTarget {
                identity: &grace,
                recovery_request_id: grace_rr,
                kp: &grace_kp,
                is_replace: false,
            },
        ],
        &[],
        &[],
        &[],
    )
    .await;
    assert_eq!(
        fg_batch.status,
        StatusCode::OK,
        "fg_batch={}",
        fg_batch.response
    );
    assert_eq!(fg_batch.response["welcomes"].as_array().unwrap().len(), 2);

    // Verify ONE shared `welcome_shared_group_info` row and TWO `wrapper_bytes IS NULL` rows!
    let shared_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.welcome_shared_group_info WHERE transition_id = $1",
    )
    .bind(fg_batch.transition_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        shared_rows, 1,
        "encrypted_group_info must be stored ONCE per batch"
    );
    let null_wrapper_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.welcome_bundles \
          WHERE transition_id = $1 AND wrapper_bytes IS NULL",
    )
    .bind(fg_batch.transition_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        null_wrapper_rows, 2,
        "batch welcome_bundles rows must omit duplicated wrapper_bytes"
    );
    let batch_entry_seq = fg_batch.response["entry"]["seq"].as_i64().unwrap();
    let batch_entry_recipients: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.entry_recipients WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(channel_id)
    .bind(batch_entry_seq)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        batch_entry_recipients, 0,
        "channel signedBatchMembershipFulfillment must write ZERO entry_recipients rows"
    );
    let batch_channel_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.channel_events \
          WHERE conversation_id = $1 AND entry_seq = $2",
    )
    .bind(channel_id)
    .bind(batch_entry_seq)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        batch_channel_events, 1,
        "channel signedBatchMembershipFulfillment must emit ONE channel_events row"
    );
    let batch_broadcast_event_recipients: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.event_recipients er \
          JOIN chat.channel_events ce ON ce.event_position = er.event_position \
         WHERE ce.conversation_id = $1 AND ce.entry_seq = $2",
    )
    .bind(channel_id)
    .bind(batch_entry_seq)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        batch_broadcast_event_recipients, 0,
        "channel batch ConversationChanged must write ZERO broadcast event_recipients rows"
    );

    // Exact idempotent replay of `signedBatchMembershipFulfillment` returns byte-identical 200!
    let (st_replay, raw_replay) = send_post_json_raw(
        &router,
        &alice.device,
        "blue.catbird.chat.submitTransition",
        fg_batch.raw_request_body.clone(),
    )
    .await;
    assert_eq!(st_replay, StatusCode::OK);
    assert_eq!(
        raw_replay, fg_batch.raw_response,
        "idempotent batch fulfillment replay must return byte-identical response"
    );

    // Frank retrieves rebuilt single-recipient Welcome, verifies signed component hashes,
    // joins real OpenMLS group using OOB getRatchetTree, and acknowledges Welcome (consume-once CAS).
    let (mut frank_group, frank_welcome_view) = join_from_pending_welcome_and_oob_tree(
        &router,
        &frank,
        &frank_prov,
        channel_id,
        0,
        fg_batch.next_epoch,
        &fg_batch.next_tree_hash,
    )
    .await;
    assert_eq!(
        frank_welcome_view["sharedEncryptedGroupInfoSha256"]["$bytes"].as_str(),
        Some(
            STANDARD
                .encode(fg_batch.shared_group_info_sha256.unwrap())
                .as_str()
        ),
        "rebuilt Welcome must surface exact signed sharedEncryptedGroupInfoSha256"
    );
    assert_eq!(
        frank_welcome_view["encryptedGroupSecretsSha256"]["$bytes"].as_str(),
        Some(
            STANDARD
                .encode(fg_batch.egs_sha256_by_kp_ref.get(&frank_kp.kp_ref).unwrap())
                .as_str()
        ),
        "rebuilt Welcome must surface exact signed encryptedGroupSecretsSha256"
    );

    // Consume-once CAS via `acknowledgeWelcome`.
    let ack_op_id = Uuid::new_v4();
    let mut ack_coords = frank_welcome_view["coordinates"].clone();
    flatten_bytes_in_value(&mut ack_coords);
    let ack_body = json!({
        "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
        "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\u{0000}",
        "welcomeId": frank_welcome_view["welcomeId"].as_str().unwrap(),
        "transitionSeq": frank_welcome_view["transitionSeq"].as_i64().unwrap(),
        "coordinates": ack_coords,
        "actorDid": frank.device.did,
        "actorDeviceId": frank.device.device_id.hyphenated().to_string(),
        "keyId": frank.key_id,
        "authGeneration": frank.auth_generation,
        "idempotencyKey": ack_op_id.hyphenated().to_string(),
        "signedAt": ts_ms(Utc::now()),
    });
    let ack_signed = sign_mutation_json_for_test(&ack_body, &frank.ed25519).expect("sign ack");
    let (st_ack1, resp_ack1) = send_post_json(
        &router,
        &frank.device,
        "blue.catbird.chat.acknowledgeWelcome",
        serde_json::to_vec(&json!({ "signedRequest": ack_signed })).unwrap(),
    )
    .await;
    assert_eq!(st_ack1, StatusCode::OK, "ack1={resp_ack1}");

    // Second acknowledge with fresh idempotencyKey MUST fail (already consumed).
    let mut ack_body2 = ack_body.clone();
    ack_body2["idempotencyKey"] = json!(Uuid::new_v4().hyphenated().to_string());
    let ack_signed2 = sign_mutation_json_for_test(&ack_body2, &frank.ed25519).expect("sign ack2");
    let (st_ack2, _resp_ack2) = send_post_json(
        &router,
        &frank.device,
        "blue.catbird.chat.acknowledgeWelcome",
        serde_json::to_vec(&json!({ "signedRequest": ack_signed2 })).unwrap(),
    )
    .await;
    assert_ne!(st_ack2, StatusCode::OK, "second Welcome ack must fail CAS");

    // 4. Verify BOTH Bob's `replace` AND Dave's `requestLeave` survived the intervening
    //    `[Frank, Grace]` batch commit (generation-scoped on `channel`), AND fulfill both together!
    let rep_leave_batch = submit_batch_fulfillment(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        &[BatchAddTarget {
            identity: &bob,
            recovery_request_id: bob_replace_rr,
            kp: &bob_kp2,
            is_replace: true,
        }],
        &[&dave],
        &[dave.device.did.as_str()],
        &[dave_leave_id],
    )
    .await;
    assert_eq!(
        rep_leave_batch.status,
        StatusCode::OK,
        "generation-scoped replace + leave batch={}",
        rep_leave_batch.response
    );
    // Frank processes Alice's Commit and verifies the group stays in lockstep!
    process_commit_on_group(&frank_prov, &mut frank_group, &rep_leave_batch.commit_bytes);
    assert_eq!(frank_group.epoch().as_u64(), rep_leave_batch.next_epoch);

    let leave_status: String =
        sqlx::query_scalar("SELECT status FROM chat.leave_requests WHERE leave_request_id = $1")
            .bind(dave_leave_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leave_status, "fulfilled");

    // 5. Dave comes back through the link. His device's closed interval predates the
    //    new invitation, so he can read the roster and the tree before his leaf is
    //    added, which is what a joining client needs to verify its Welcome.
    let dave_kp2 = dave.mint_key_package(&dave_prov, &dave_signer, Utc::now(), 24);
    let (st, rejoin, _) =
        redeem_invite_link(&router, &dave, channel_id, link_id, &link_secret, &dave_kp2).await;
    assert_eq!(st, StatusCode::OK, "dave rejoin={rejoin}");
    let (st, dave_roster) = send_signed_get(
        &router,
        &dave,
        "blue.catbird.chat.getConversationRoster",
        &format!(
            "actorDeviceId={}&conversationId={}&limit=100",
            dave.device.device_id, channel_id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "dave roster={dave_roster}");
    let (st, dave_tree) = send_signed_get_bytes(
        &router,
        &dave,
        "blue.catbird.chat.getRatchetTree",
        &format!(
            "actorDeviceId={}&conversationId={}&generation=0&epoch={}&treeHash={}",
            dave.device.device_id,
            channel_id,
            rep_leave_batch.next_epoch,
            hex::encode(rep_leave_batch.next_tree_hash),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!dave_tree.is_empty());
}

// ============================================================================
// Test 7: Channel invite link auto-rotates at 100 distinct admin/mod denials
// and purges O7/I14 `encrypted_preview` + `preview_nonce`.
// ============================================================================

#[tokio::test]
async fn test_channel_invite_link_auto_rotates_at_100_denials() {
    ensure_test_env();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db("chat_channel_p2t_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let (channel_id, _alice_prov, _alice_signer, _alice_group) =
        create_live_channel(&router, &alice).await;
    let (link_id, link_secret) = create_invite_link(&pool, &router, &alice, channel_id).await;

    // 100 distinct users self-join via the channel invite link (zero pairwise block projection).
    let join_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let mut dids: Vec<String> = Vec::with_capacity(100);
    for _ in 0..100 {
        let member = Identity::enroll(&pool).await;
        let ms = member.mls_signer(&join_prov);
        let mkp = member.mint_key_package(&join_prov, &ms, Utc::now(), 24);
        let (st_m, resp_m, _) =
            redeem_invite_link(&router, &member, channel_id, link_id, &link_secret, &mkp).await;
        assert_eq!(st_m, StatusCode::OK, "invite redeem={resp_m}");
        dids.push(member.device.did);
    }
    dids.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    // Kick 99 distinct members -> link MUST still be active (99 < 100).
    let rem_99: Vec<Value> = dids[..99]
        .iter()
        .map(|did| {
            json!({
                "$type": "blue.catbird.chat.defs#removeParticipant",
                "userDid": did,
            })
        })
        .collect();
    let (st_99, resp_99) =
        submit_policy_transition(&pool, &router, &alice, channel_id, Value::Array(rem_99)).await;
    assert_eq!(st_99, StatusCode::OK, "remove 99={resp_99}");

    let row_99 = sqlx::query(
        "SELECT status, encrypted_preview, preview_nonce \
           FROM chat.chat_invite_links WHERE invite_link_id = $1",
    )
    .bind(link_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row_99.get::<String, _>("status"), "active");
    assert!(row_99
        .get::<Option<Vec<u8>>, _>("encrypted_preview")
        .is_some());
    assert!(row_99.get::<Option<Vec<u8>>, _>("preview_nonce").is_some());

    // Kick the 100th distinct member -> link MUST auto-rotate (`status = 'revoked'`)
    // and atomically purge O7/I14 `encrypted_preview` + `preview_nonce`!
    let (st_100, resp_100) = submit_policy_transition(
        &pool,
        &router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": dids[99],
        }]),
    )
    .await;
    assert_eq!(st_100, StatusCode::OK, "remove 100th={resp_100}");

    let row_100 = sqlx::query(
        "SELECT status, encrypted_preview, preview_nonce \
           FROM chat.chat_invite_links WHERE invite_link_id = $1",
    )
    .bind(link_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row_100.get::<String, _>("status"), "revoked");
    assert!(
        row_100
            .get::<Option<Vec<u8>>, _>("encrypted_preview")
            .is_none(),
        "O7/I14: encrypted_preview MUST be purged on auto-rotation"
    );
    assert!(
        row_100.get::<Option<Vec<u8>>, _>("preview_nonce").is_none(),
        "O7/I14: preview_nonce MUST be purged on auto-rotation"
    );
}
