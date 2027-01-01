#![cfg(feature = "test-support")]
//! Wave 2 Task W2-1 integration tests (real PostgreSQL) for channel-scoped events
//! and all 9 §6.6 per-recipient dependents (`docs/superpowers/specs/2026-12-25-atmosphere-groups-mls-channels-design.md`).
//!
//! Exercises:
//! 1. `channel_send_and_control_events_write_zero_event_and_entry_recipients`
//!    (§6.6 #3, #4, #9 + direct/group zero-regression)
//! 2. `channel_subscribe_events_union_reader_and_batched_cursors`
//!    (§6.6 #1, #2 — union reader, membership-interval gating, zero per-event
//!    `event_cursor_receipts`, batched `channel_device_cursors`)
//! 3. `channel_close_tombstone_authorized_via_final_membership_and_o7_wipes_channel_tables`
//!    (§6.6 #5 — retained close tombstone read via `channel_close_memberships`,
//!    atomic `O7` wipe of `channel_events`, `channel_device_cursors`,
//!    `channel_push_subscriptions`, zero `event_recipients`)
//! 4. `channel_push_fanout_intervals_levels_and_content_free_over_100_leaves`
//!    (§6.6 #6 + `OQ-7` `7A` — membership-interval push selection,
//!    `setConversationPushLevel` / `getConversationPushLevel`, default `mentions`
//!    >50 members, zero mention hints, content-free wake >100 leaves)
//! 5. `channel_rolling_ttl_prunes_without_waiting_for_acks`
//!    (§6.6 #7 + `Y-7` — 7d/14d configurable rolling TTL, skipping ack-quorum prune,
//!    leaving `group` on 30d ceiling unchanged)
//! 6. `channel_s2s_federation_relays_once_per_remote_home_ds_with_capability_negotiation`
//!    (§6.6 #8 + `D1` — 1 compact broadcast relay per distinct remote home DS,
//!    zero `group_transport_entry_recipients` / `event_recipients`, remote read
//!    & stream delivery, capability fallback for legacy & absent-cap peers, and
//!    sole-remote-member removal fanout)
//! 7. `channel_mixed_stream_same_session_reconnect_replays_cleanly_before_and_after_close`
//!    (§6.6 #1, #2 — deterministic channel cursors + durable-predecessor receipt
//!    sealing so mixed channel+group streams replay cleanly on same-session WS
//!    reconnect both while channel events exist and after `O7` close wipe)
//! 8. `channel_removed_device_cannot_receive_future_entryless_events`
//!    (§6.6 #1 — removed device with closed `application_intervals` and
//!    `application_schedule_terminal_proofs` never receives post-removal
//!    `entry_seq IS NULL` channel events while active members still do)

mod common;

use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::{http::StatusCode, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use futures::StreamExt as _;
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
        invite_link::{
            derive_invite_keys, encrypt_preview, sign_link_proof, InvitePreviewPlaintext,
            LinkProofInput,
        },
        relationship_policy::SimRelationshipRules,
        snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
        test_support::sign_mutation_json_for_test,
        wire::{
            validate_group_info, validate_key_package, GroupInfoValidationPolicy,
            KeyPackageValidationPolicy, MAX_GROUP_INFO_WIRE_BYTES, MAX_KEY_PACKAGE_WIRE_BYTES,
            XWING_CIPHERSUITE,
        },
    },
    federation::{
        group_fanout::prepare_group_entry_fanout_for_sequencer,
        group_relay::{group_relay_router, GroupRelayState},
        CAPABILITY_BASELINE,
    },
    push_gateway::client::prepare_local_entry_wake,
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

async fn send_service_get(
    router: &Router,
    device: &http::Device,
    nsid: &str,
    query: &str,
) -> (StatusCode, Value) {
    http::cache_device_did(device).await;
    http::send(
        router.clone(),
        http::unsigned_get_request(device, nsid, query),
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
             VALUES ($1, $2, 'channel-w2-test', 'active', NULL, 1, chat.protocol_capabilities(), $3, $3)",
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
    create_live_conversation_with_id(router, kind, creator, Uuid::new_v4()).await
}

async fn create_live_conversation_with_id(
    router: &Router,
    kind: &str,
    creator: &Identity,
    conversation_id: Uuid,
) -> (
    Uuid,
    openmls_libcrux_crypto::Provider,
    SignatureKeyPair,
    MlsGroup,
) {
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

async fn create_invite_link(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    mode: &str,
    max_uses: Option<i64>,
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
            title: "#w2-channel".to_owned(),
            description: Some("W2 events channel".to_owned()),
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
    fulfiller_group.set_aad(aad);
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
    let next_ctag: [u8; 32] = encoded_ctag[1..33].try_into().expect("next ctag");
    let next_sv = prior_coord.state_version() + 1;
    let next_epoch = fulfiller_group.epoch().as_u64();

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

async fn submit_policy_transition(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    changes: Value,
) -> (StatusCode, Value) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let tid = Uuid::new_v4();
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
async fn submit_remove_leaf_commit(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    actor_provider: &openmls_libcrux_crypto::Provider,
    actor_signer: &SignatureKeyPair,
    actor_group: &mut MlsGroup,
    target: &Identity,
    conversation_id: Uuid,
) -> (StatusCode, Value, Vec<u8>) {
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
    let mut signed = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign remove");
    signed["$type"] = json!("blue.catbird.chat.defs#signedCommitTransition");
    let (status, resp) = send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    (status, resp, commit_bytes)
}

#[allow(clippy::too_many_arguments)]
async fn send_app_message(
    pool: &DbPool,
    router: &Router,
    sender: &Identity,
    sender_provider: &openmls_libcrux_crypto::Provider,
    sender_signer: &SignatureKeyPair,
    sender_group: &mut MlsGroup,
    conversation_id: Uuid,
    plaintext: &[u8],
    send_counter: u64,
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
        "sendCounter": send_counter,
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

async fn close_conversation(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    conversation_kind: &str,
) -> (StatusCode, Value) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let mut retired = next_state_version_coord(&prior);
    retired["lifecycle"] = json!("superseded");
    let transition_id = Uuid::new_v4();
    let body = json!({
        "$type": "blue.catbird.chat.defs#conversationCloseBody",
        "signatureDomain": "CATBIRD-CHAT-CLOSE\u{0000}",
        "conversationKind": conversation_kind,
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior,
        "retired": retired,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign close");
    send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.closeConversation",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await
}

async fn open_subscribe_events_ws_with_session(
    router: &Router,
    ws_addr: std::net::SocketAddr,
    ident: &Identity,
) -> (
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    String,
    String,
) {
    let (st, inv_resp) = send_signed_get(
        router,
        ident,
        "blue.catbird.chat.getConversations",
        &format!("actorDeviceId={}&limit=50", ident.device.device_id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "getConversations={inv_resp}");
    let inv_session_id = inv_resp["inventorySessionId"].as_str().unwrap().to_owned();
    let event_cursor = inv_resp["snapshotEventCursor"].as_str().unwrap().to_owned();
    for ep in [
        "blue.catbird.chat.getPendingWelcomes",
        "blue.catbird.chat.getLeafRecoveryInbox",
    ] {
        let (st, resp) = send_signed_get(
            router,
            ident,
            ep,
            &format!(
                "actorDeviceId={}&inventorySessionId={inv_session_id}&limit=50",
                ident.device.device_id
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ep}={resp}");
    }
    let ws_stream =
        reconnect_subscribe_events_ws(router, ws_addr, ident, &inv_session_id, &event_cursor).await;
    (ws_stream, inv_session_id, event_cursor)
}

async fn reconnect_subscribe_events_ws(
    router: &Router,
    ws_addr: std::net::SocketAddr,
    ident: &Identity,
    inv_session_id: &str,
    event_cursor: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let (t_st, t_resp) = send_post_json(
        router,
        &ident.device,
        "blue.catbird.chat.getSubscriptionTicket",
        serde_json::to_vec(&json!({
            "actorDeviceId": ident.device.device_id,
            "inventorySessionId": inv_session_id,
            "eventCursor": event_cursor,
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(t_st, StatusCode::OK, "getSubscriptionTicket={t_resp}");
    let ticket = t_resp["ticket"].as_str().unwrap();
    let ws_url = format!(
        "ws://{ws_addr}/xrpc/blue.catbird.chat.subscribeEvents?ticket={ticket}&cursor={event_cursor}"
    );
    let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect subscribeEvents WS");
    ws_stream
}

async fn open_subscribe_events_ws(
    router: &Router,
    ws_addr: std::net::SocketAddr,
    ident: &Identity,
) -> (
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Uuid,
) {
    let (ws_stream, _, _) = open_subscribe_events_ws_with_session(router, ws_addr, ident).await;
    (ws_stream, Uuid::nil())
}

async fn next_envelope(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    timeout_secs: u64,
) -> Option<catbird_server::blue_catbird::chat::EventEnvelope> {
    tokio::time::timeout(StdDuration::from_secs(timeout_secs), async {
        while let Some(Ok(msg)) = ws.next().await {
            if let tokio_tungstenite::tungstenite::Message::Binary(bin) = msg {
                let decoded = petrel_core::subscription::decode_subscription_frame::<
                    catbird_server::blue_catbird::chat::subscribe_events::SubscribeEvents,
                >(&bin)
                .expect("decode ATProto subscription frame");
                if let petrel_core::subscription::DecodedSubscriptionFrame::Message {
                    message:
                        catbird_server::blue_catbird::chat::SubscriptionMessage::EventEnvelope(env),
                    ..
                } = decoded
                {
                    return Some(*env);
                }
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

// ============================================================================
// TEST 1: Zero event_recipients & entry_recipients on channel + group regression
// ============================================================================

#[tokio::test]
async fn channel_send_and_control_events_write_zero_event_and_entry_recipients() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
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

    // 1. Create channel + invite link + Bob & Charlie join.
    let (channel_id, alice_prov, alice_signer, mut alice_group) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);

    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, _, bob_rr) =
        redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &bob_kp).await;
    assert_eq!(st, StatusCode::OK);
    let (mut bob_group, _) = fulfill_join_add(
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

    let charlie_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let charlie_signer = charlie.mls_signer(&charlie_prov);
    let charlie_kp = charlie.mint_key_package(&charlie_prov, &charlie_signer, Utc::now(), 24);
    let (st, _, charlie_rr) = redeem_invite_link(
        &router,
        &charlie,
        channel_id,
        link_id,
        &link_secret,
        &charlie_kp,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_charlie_group, charlie_commit) = fulfill_join_add(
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

    // 2. Application send + Policy role promotion + RemoveLeaf commit.
    let (st, msg1) = send_app_message(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        b"hello channel w2",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "channel sendMessage={msg1}");
    let msg1_seq = msg1["entry"]["seq"].as_i64().unwrap();

    let (st, pol) = submit_policy_transition(
        &pool,
        &router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": bob.device.did,
            "role": "moderator",
        }]),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "channel policy={pol}");

    let (st, rm_resp, rm_commit) = submit_remove_leaf_commit(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        &charlie,
        channel_id,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "channel remove={rm_resp}");
    let rm_seq = rm_resp["entry"]["seq"].as_i64().unwrap();
    process_commit_on_group(&bob_prov, &mut bob_group, &rm_commit);

    let (st, msg2) = send_app_message(
        &pool,
        &router,
        &alice,
        &alice_prov,
        &alice_signer,
        &mut alice_group,
        channel_id,
        b"after charlie removed",
        2,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "channel msg2={msg2}");
    let msg2_seq = msg2["entry"]["seq"].as_i64().unwrap();

    // Assert ZERO `chat.event_recipients` and ZERO `chat.entry_recipients` rows for the channel!
    let chan_event_recips: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.event_recipients er \
           JOIN chat.events e USING (event_position) \
          WHERE convert_from(e.payload_bytes, 'UTF8')::jsonb->>'conversationId' = $1",
    )
    .bind(channel_id.hyphenated().to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        chan_event_recips, 0,
        "channel must write ZERO chat.event_recipients rows"
    );

    let chan_entry_recips: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.entry_recipients WHERE conversation_id = $1")
            .bind(channel_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        chan_entry_recips, 0,
        "channel must write ZERO chat.entry_recipients rows"
    );

    let chan_events_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.channel_events WHERE conversation_id = $1")
            .bind(channel_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        chan_events_count >= 7,
        "expected >=7 channel_events rows (create, link, 2x redeem, 2x fulfill, 2x msg, policy, remove), got {chan_events_count}"
    );

    // Bob reads all entries since joining (including control entries & both app messages).
    let (st, bob_entries) = send_signed_get(
        &router,
        &bob,
        "blue.catbird.chat.getEntries",
        &format!(
            "actorDeviceId={}&conversationId={channel_id}&afterSeq=0&limit=50",
            bob.device.device_id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bob getEntries={bob_entries}");
    let bob_seqs: Vec<i64> = bob_entries["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert!(bob_seqs.contains(&msg1_seq), "bob must see msg1");
    assert!(bob_seqs.contains(&rm_seq), "bob must see removal commit");
    assert!(bob_seqs.contains(&msg2_seq), "bob must see msg2");

    // Charlie (removed at rm_seq) sees his terminal control interval up to rm_seq, NEVER msg2!
    let (st, charlie_entries) = send_signed_get(
        &router,
        &charlie,
        "blue.catbird.chat.getEntries",
        &format!(
            "actorDeviceId={}&conversationId={channel_id}&afterSeq=0&limit=50",
            charlie.device.device_id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "charlie getEntries={charlie_entries}");
    let charlie_seqs: Vec<i64> = charlie_entries["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect();
    assert!(
        charlie_seqs.contains(&rm_seq),
        "removed charlie must see his removal commit entry"
    );
    assert!(
        !charlie_seqs.contains(&msg2_seq),
        "removed charlie must NEVER see post-removal msg2"
    );

    // Zero regression on `group`: `group` STILL writes `chat.event_recipients` and `chat.entry_recipients`!
    let (group_id, grp_prov, grp_signer, mut grp) =
        create_live_conversation(&router, "group", &alice).await;
    let (st, _, glink_id, glink_secret) =
        create_invite_link(&pool, &router, &alice, group_id, "open", Some(5)).await;
    assert_eq!(st, StatusCode::OK);
    let bob_gkp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, _, bob_grr) =
        redeem_invite_link(&router, &bob, group_id, glink_id, &glink_secret, &bob_gkp).await;
    assert_eq!(st, StatusCode::OK);
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &grp_prov,
        &grp_signer,
        &mut grp,
        &bob,
        &bob_prov,
        &bob_gkp,
        group_id,
        bob_grr,
    )
    .await;
    let (st, gmsg) = send_app_message(
        &pool,
        &router,
        &alice,
        &grp_prov,
        &grp_signer,
        &mut grp,
        group_id,
        b"group msg",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "group send={gmsg}");

    let grp_event_recips: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.event_recipients er \
           JOIN chat.events e USING (event_position) \
          WHERE convert_from(e.payload_bytes, 'UTF8')::jsonb->>'conversationId' = $1",
    )
    .bind(group_id.hyphenated().to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        grp_event_recips >= 2,
        "group must keep per-recipient event_recipients rows"
    );
    let grp_entry_recips: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.entry_recipients WHERE conversation_id = $1")
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        grp_entry_recips >= 2,
        "group must keep per-recipient entry_recipients rows"
    );
    let grp_channel_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.channel_events WHERE conversation_id = $1")
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        grp_channel_events, 0,
        "group must write ZERO chat.channel_events rows"
    );
}

// ============================================================================
// TEST 2: subscribeEvents union reader & batched channel_device_cursors
// ============================================================================

#[tokio::test]
async fn channel_subscribe_events_union_reader_and_batched_cursors() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_router = router.clone();
    let ws_server = tokio::spawn(async move {
        axum::serve(ws_listener, ws_router).await.unwrap();
    });

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let charlie = Identity::enroll(&pool).await;

    // Create both a `channel` (Alice, Bob, Charlie) and a `group` (Alice, Bob).
    let (channel_id, a_c_prov, a_c_signer, mut a_c_grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);
    let bob_kp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (_, _, bob_rr) =
        redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &bob_kp).await;
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        &bob,
        &bob_prov,
        &bob_kp,
        channel_id,
        bob_rr,
    )
    .await;

    let charlie_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let charlie_signer = charlie.mls_signer(&charlie_prov);
    let charlie_kp = charlie.mint_key_package(&charlie_prov, &charlie_signer, Utc::now(), 24);
    let (_, _, charlie_rr) = redeem_invite_link(
        &router,
        &charlie,
        channel_id,
        link_id,
        &link_secret,
        &charlie_kp,
    )
    .await;
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        &charlie,
        &charlie_prov,
        &charlie_kp,
        channel_id,
        charlie_rr,
    )
    .await;

    let (group_id, a_g_prov, a_g_signer, mut a_g_grp) =
        create_live_conversation(&router, "group", &alice).await;
    let (st, _, glink_id, glink_secret) =
        create_invite_link(&pool, &router, &alice, group_id, "open", Some(5)).await;
    assert_eq!(st, StatusCode::OK);
    let bob_gkp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (_, _, bob_grr) =
        redeem_invite_link(&router, &bob, group_id, glink_id, &glink_secret, &bob_gkp).await;
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        &bob,
        &bob_prov,
        &bob_gkp,
        group_id,
        bob_grr,
    )
    .await;

    // Bob & Charlie both connect subscribeEvents WebSockets.
    let (mut bob_ws, _) = open_subscribe_events_ws(&router, ws_addr, &bob).await;
    let (mut charlie_ws, _) = open_subscribe_events_ws(&router, ws_addr, &charlie).await;

    // Count Bob's initial receipts (just the 1 snapshot receipt).
    let receipts_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.event_cursor_receipts WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(receipts_before, 1);

    // Send 1 channel message, then 1 group message, then remove Charlie, then 2 more channel messages.
    let (st, c_msg1) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        channel_id,
        b"chan 1",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c_seq1 = c_msg1["entry"]["seq"].as_i64().unwrap();

    let (st, g_msg1) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        group_id,
        b"grp 1",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let g_seq1 = g_msg1["entry"]["seq"].as_i64().unwrap();

    let (st, _, _) = submit_remove_leaf_commit(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        &charlie,
        channel_id,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, c_msg2) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        channel_id,
        b"chan 2 post-remove",
        2,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c_seq2 = c_msg2["entry"]["seq"].as_i64().unwrap();

    let (st, c_msg3) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        channel_id,
        b"chan 3 post-remove",
        3,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let c_seq3 = c_msg3["entry"]["seq"].as_i64().unwrap();

    // Collect 5 events on Bob's stream (chan1, grp1, remove-commit, chan2, chan3) and verify wire cursor chain!
    let mut bob_got_chan_seqs = Vec::new();
    let mut bob_got_group_seq = None;
    let mut prev_cursor: Option<String> = None;
    for _ in 0..5 {
        let env = next_envelope(&mut bob_ws, 5)
            .await
            .expect("expected 5 union events on Bob's stream");
        if let Some(ref prev) = prev_cursor {
            assert_eq!(
                env.previous_cursor.as_str(),
                prev.as_str(),
                "wire cursor chain must remain contiguous across mixed group+channel events"
            );
        }
        prev_cursor = Some(env.cursor.to_string());
        if let catbird_server::blue_catbird::chat::ProtocolEventPayload::MessageAvailableEvent(m) =
            env.payload
        {
            if m.conversation_id.as_ref() == channel_id.hyphenated().to_string() {
                bob_got_chan_seqs.push(m.seq);
            } else if m.conversation_id.as_ref() == group_id.hyphenated().to_string() {
                bob_got_group_seq = Some(m.seq);
            }
        }
    }
    assert_eq!(bob_got_chan_seqs, vec![c_seq1, c_seq2, c_seq3]);
    assert_eq!(bob_got_group_seq, Some(g_seq1));

    // Close Bob's WS so batched `chat.channel_device_cursors` flushes on disconnect.
    let _ = bob_ws.close(None).await;
    tokio::time::sleep(StdDuration::from_millis(150)).await;

    // Bob's `chat.event_cursor_receipts` MUST have ONLY 2 rows (1 snapshot + 1 group event; 0 for the 4 channel events!).
    let receipts_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.event_cursor_receipts WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        receipts_after, 2,
        "channel events must NOT write per-event chat.event_cursor_receipts rows (expected 1 snapshot + 1 group = 2)"
    );

    // Bob's `chat.channel_device_cursors` MUST record his channel progress.
    let cursor_row: Option<(i64, Option<i64>)> = sqlx::query_as(
        "SELECT last_event_position, last_entry_seq FROM chat.channel_device_cursors \
          WHERE user_did = $1 AND device_id = $2 AND conversation_id = $3",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .bind(channel_id)
    .fetch_optional(&pool)
    .await
    .unwrap();
    let (last_pos, last_seq) =
        cursor_row.expect("channel_device_cursors must be flushed for Bob's channel");
    assert!(last_pos > 0);
    assert_eq!(last_seq, Some(c_seq3));

    // Charlie MUST receive chan1 + removal event, and MUST NOT receive chan2 or chan3!
    let mut charlie_seqs = Vec::new();
    let mut charlie_saw_changed = false;
    while let Some(env) = next_envelope(&mut charlie_ws, 1).await {
        match env.payload {
            catbird_server::blue_catbird::chat::ProtocolEventPayload::MessageAvailableEvent(m) => {
                charlie_seqs.push(m.seq);
            }
            catbird_server::blue_catbird::chat::ProtocolEventPayload::ConversationChangedEvent(
                _,
            ) => {
                charlie_saw_changed = true;
            }
            _ => {}
        }
    }
    assert_eq!(
        charlie_seqs,
        vec![c_seq1],
        "removed Charlie must only receive channel messages within his membership interval"
    );
    assert!(
        charlie_saw_changed,
        "removed Charlie must receive his own removal conversationChangedEvent"
    );
    let _ = charlie_ws.close(None).await;
    ws_server.abort();
}

/// Account deletion tells every channel the account was in and leaves none of its rows in
/// the per-account channel tables, including for a channel that is already closed.
#[tokio::test]
async fn account_deletion_is_sequenced_in_channels_and_clears_the_accounts_channel_rows() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;
    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;

    let mut channels = Vec::new();
    for _ in 0..2 {
        let (channel_id, a_prov, a_signer, mut a_grp) =
            create_live_conversation(&router, "channel", &alice).await;
        let (st, _, link_id, link_secret) =
            create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
        assert_eq!(st, StatusCode::OK);
        let prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let signer = bob.mls_signer(&prov);
        let kp = bob.mint_key_package(&prov, &signer, Utc::now(), 24);
        let (st, _, rr) =
            redeem_invite_link(&router, &bob, channel_id, link_id, &link_secret, &kp).await;
        assert_eq!(st, StatusCode::OK);
        let _ = fulfill_join_add(
            &pool, &router, &alice, &a_prov, &a_signer, &mut a_grp, &bob, &prov, &kp, channel_id,
            rr,
        )
        .await;
        channels.push(channel_id);
    }
    let [open, closed] = channels[..] else {
        unreachable!()
    };
    let (st, body) = close_conversation(&pool, &router, &alice, closed, "channel").await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let now = Utc::now();
    for sql in [
        "INSERT INTO chat.channel_device_cursors \
            (user_did, device_id, conversation_id, last_event_position, last_entry_seq, updated_at) \
         VALUES ($1, $2, $3, 1, 1, $4)",
        "INSERT INTO chat.channel_push_subscriptions \
            (user_did, device_id, conversation_id, level, updated_at) \
         VALUES ($1, $2, $3, 'all', $4)",
    ] {
        for member in [&alice, &bob] {
            sqlx::query(sql)
                .bind(&member.device.did)
                .bind(member.device.device_id)
                .bind(open)
                .bind(now)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
    let rows = |did: String| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (i64, i64, i64)>(
                "SELECT (SELECT count(*) FROM chat.channel_device_cursors WHERE user_did = $1), \
                        (SELECT count(*) FROM chat.channel_push_subscriptions WHERE user_did = $1), \
                        (SELECT count(*) FROM chat.channel_close_memberships WHERE user_did = $1)",
            )
            .bind(did)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let alice_rows = rows(alice.device.did.clone()).await;
    assert_eq!(rows(bob.device.did.clone()).await, (1, 1, 1));

    let sequenced =
        catbird_server::federation::account_deletion::delete_account_data_with_conversations(
            &pool,
            &bob.device.did,
            Utc::now(),
            Some(&common::proof_i13_signer()),
        )
        .await
        .unwrap();
    assert_eq!(sequenced, 1, "only the open channel is told");

    let deletions: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT e.conversation_id, count(ce.event_position) FROM chat.entries e \
           LEFT JOIN chat.channel_events ce \
             ON ce.conversation_id = e.conversation_id AND ce.entry_seq = e.seq \
          WHERE e.entry_kind = 'blue.catbird.chat.defs#accountDeletedEntry' \
          GROUP BY e.conversation_id, e.seq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(deletions, vec![(open, 1)]);
    assert_eq!(rows(bob.device.did.clone()).await, (0, 0, 0));
    assert_eq!(rows(alice.device.did.clone()).await, alice_rows);
}

// ============================================================================
// TEST 3: Terminal close tombstone + atomic O7 wipe of channel tables
// ============================================================================

#[tokio::test]
async fn channel_close_tombstone_authorized_via_final_membership_and_o7_wipes_channel_tables() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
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
    let dave = Identity::enroll(&pool).await; // outsider

    let (channel_id, a_prov, a_signer, mut a_grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);

    for member in [&bob, &charlie] {
        let prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let signer = member.mls_signer(&prov);
        let kp = member.mint_key_package(&prov, &signer, Utc::now(), 24);
        let (st, _, rr) =
            redeem_invite_link(&router, member, channel_id, link_id, &link_secret, &kp).await;
        assert_eq!(st, StatusCode::OK);
        let _ = fulfill_join_add(
            &pool, &router, &alice, &a_prov, &a_signer, &mut a_grp, member, &prov, &kp, channel_id,
            rr,
        )
        .await;
    }

    // Remove Charlie before close so we verify BOTH active (Bob) and former (Charlie) schedules.
    let (st, _, _) = submit_remove_leaf_commit(
        &pool, &router, &alice, &a_prov, &a_signer, &mut a_grp, &charlie, channel_id,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Seed a channel cursor and push subscription row for Bob so we prove O7 wipes both!
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO chat.channel_device_cursors \
            (user_did, device_id, conversation_id, last_event_position, last_entry_seq, updated_at) \
         VALUES ($1, $2, $3, 1, 1, $4)",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .bind(channel_id)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.channel_push_subscriptions \
            (user_did, device_id, conversation_id, level, updated_at) \
         VALUES ($1, $2, $3, 'all', $4)",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .bind(channel_id)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    // Open a WebSocket for Bob BEFORE close so we verify Bob also receives `conversationClosedEvent`!
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_router = router.clone();
    let ws_server = tokio::spawn(async move {
        axum::serve(ws_listener, ws_router).await.unwrap();
    });
    let (mut bob_ws, _) = open_subscribe_events_ws(&router, ws_addr, &bob).await;

    // Close channel!
    let (st, close_resp) = close_conversation(&pool, &router, &alice, channel_id, "channel").await;
    assert_eq!(st, StatusCode::OK, "closeConversation={close_resp}");
    let close_seq = close_resp["result"]["entry"]["seq"].as_i64().unwrap();

    // Assert atomic O7 wipe of operational channel tables!
    let ce_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.channel_events WHERE conversation_id = $1")
            .bind(channel_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let cursors_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.channel_device_cursors WHERE conversation_id = $1",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let push_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.channel_push_subscriptions WHERE conversation_id = $1",
    )
    .bind(channel_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let er_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.event_recipients er \
           JOIN chat.events e USING (event_position) \
          WHERE convert_from(e.payload_bytes, 'UTF8')::jsonb->>'conversationId' = $1",
    )
    .bind(channel_id.hyphenated().to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ce_left, 0, "O7 wipe must clear chat.channel_events");
    assert_eq!(
        cursors_left, 0,
        "O7 wipe must clear chat.channel_device_cursors"
    );
    assert_eq!(
        push_left, 0,
        "O7 wipe must clear chat.channel_push_subscriptions"
    );
    assert_eq!(
        er_left, 0,
        "closed channel must have ZERO chat.event_recipients rows"
    );

    // Bob receives `conversationClosedEvent` over subscribeEvents via `channel_close_memberships`!
    let close_env = next_envelope(&mut bob_ws, 5)
        .await
        .expect("Bob must receive conversationClosedEvent");
    match close_env.payload {
        catbird_server::blue_catbird::chat::ProtocolEventPayload::ConversationClosedEvent(ev) => {
            assert_eq!(
                ev.conversation_id.as_ref(),
                channel_id.hyphenated().to_string()
            );
            assert_eq!(ev.terminal_seq, close_seq);
        }
        other => panic!("expected ConversationClosedEvent, got {other:?}"),
    }
    let _ = bob_ws.close(None).await;
    ws_server.abort();

    // Bob (active at close) & Charlie (removed earlier) both read retained close tombstone via getEntries!
    for (label, ident) in [("bob", &bob), ("charlie", &charlie)] {
        let (st, resp) = send_signed_get(
            &router,
            ident,
            "blue.catbird.chat.getEntries",
            &format!(
                "actorDeviceId={}&conversationId={channel_id}&afterSeq=0&limit=50",
                ident.device.device_id
            ),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "{label} close tombstone getEntries={resp}"
        );
        let entries = resp["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{label} should see retained close entry");
        assert_eq!(entries[0]["seq"].as_i64(), Some(close_seq));
        assert_eq!(
            entries[0]["$type"].as_str(),
            Some("blue.catbird.chat.defs#conversationCloseEntry")
        );
    }

    // Outsider Dave gets 400 ConversationNotFound (ATProto XRPC error mapping).
    let (st, dave_resp) = send_signed_get(
        &router,
        &dave,
        "blue.catbird.chat.getEntries",
        &format!(
            "actorDeviceId={}&conversationId={channel_id}&afterSeq=0&limit=50",
            dave.device.device_id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "outsider dave={dave_resp}");
    assert_eq!(dave_resp["error"], "ConversationNotFound");
}

// ============================================================================
// TEST 4: Push fan-out intervals, all|mentions|muted (7A), >50 default, >100 content-free
// ============================================================================

#[tokio::test]
async fn channel_push_fanout_intervals_levels_and_content_free_over_100_leaves() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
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

    let (channel_id, a_prov, a_signer, mut a_grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);

    let now = Utc::now();
    for member in [&bob, &charlie, &dave] {
        let prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let signer = member.mls_signer(&prov);
        let kp = member.mint_key_package(&prov, &signer, now, 24);
        let (st, _, rr) =
            redeem_invite_link(&router, member, channel_id, link_id, &link_secret, &kp).await;
        assert_eq!(st, StatusCode::OK);
        let _ = fulfill_join_add(
            &pool, &router, &alice, &a_prov, &a_signer, &mut a_grp, member, &prov, &kp, channel_id,
            rr,
        )
        .await;
        // Register push gateway binding for each member.
        sqlx::query(
            "INSERT INTO chat.push_gateway_bindings \
                (user_did, device_id, gateway_url, app_id, push_key, key_id, auth_generation, signed_at, updated_at) \
             VALUES ($1, $2, 'https://push.example/xrpc/blue.catbird.push.deliver', 'blue.catbird', 'push-key-1234567890', $3, 1, $4, $4)",
        )
        .bind(&member.device.did)
        .bind(member.device.device_id)
        .bind(&member.key_id)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Default push level on a small (<=50 member) channel is `all` (isExplicit = false).
    let (st, get_def) = send_service_get(
        &router,
        &bob.device,
        "blue.catbird.chat.getConversationPushLevel",
        &format!(
            "conversationId={channel_id}&deviceId={}",
            bob.device.device_id
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "getConversationPushLevel={get_def}");
    assert_eq!(get_def["level"], "all");
    assert_eq!(get_def["isExplicit"], false);

    // Bob sets `all`, Charlie sets `mentions`, Dave sets `muted`.
    for (member, level) in [(&bob, "all"), (&charlie, "mentions"), (&dave, "muted")] {
        let (st, resp) = send_post_json(
            &router,
            &member.device,
            "blue.catbird.chat.setConversationPushLevel",
            serde_json::to_vec(&json!({
                "conversationId": channel_id,
                "deviceId": member.device.device_id,
                "level": level,
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "setConversationPushLevel({level})={resp}"
        );
        assert_eq!(resp["level"], level);
    }

    // Send a channel application message and inspect `prepare_local_entry_wake`.
    let (st, msg1) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_prov,
        &a_signer,
        &mut a_grp,
        channel_id,
        b"push level filter test",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "send msg1={msg1}");

    let mut tx = pool.begin().await.unwrap();
    let prepared = prepare_local_entry_wake(&mut tx, &msg1)
        .await
        .unwrap()
        .expect("Bob (`all`) must be woken");
    tx.rollback().await.unwrap();
    assert_eq!(
        prepared.candidates,
        vec![(bob.device.did.clone(), bob.device.device_id)],
        "only `all` devices receive background wakes; `mentions` (7A) & `muted` skip"
    );
    assert!(
        prepared.wake.ciphertext.is_some(),
        "small channel (<=100 leaves) keeps inline ciphertext <=2200B"
    );

    // Verify control entry wake on channel selects from intervals (NOT empty `entry_recipients`)!
    let (st, pol) = submit_policy_transition(
        &pool,
        &router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": bob.device.did,
            "role": "moderator",
        }]),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "policy={pol}");
    let mut tx = pool.begin().await.unwrap();
    let ctrl_wake = prepare_local_entry_wake(&mut tx, &pol)
        .await
        .unwrap()
        .expect("channel control wake must select from intervals when entry_recipients is empty");
    tx.rollback().await.unwrap();
    assert_eq!(
        ctrl_wake.candidates,
        vec![(bob.device.did.clone(), bob.device.device_id)]
    );

    // Verify default push level flips to `mentions` when active member count > 50,
    // and content-free wake (`ciphertext == None`) fires when active leaf count > 100!
    // Use pure helper assertions PLUS verify via SQL check on `prepare_local_entry_wake`!
    assert_eq!(
        catbird_server::push_gateway::client::default_channel_push_level(50),
        catbird_server::push_gateway::client::ChannelPushLevel::All
    );
    assert_eq!(
        catbird_server::push_gateway::client::default_channel_push_level(51),
        catbird_server::push_gateway::client::ChannelPushLevel::Mentions
    );
    assert!(
        catbird_server::push_gateway::client::channel_wake_ciphertext(
            "channel",
            100,
            Some(vec![1, 2, 3])
        )
        .is_some()
    );
    assert!(
        catbird_server::push_gateway::client::channel_wake_ciphertext(
            "channel",
            101,
            Some(vec![1, 2, 3])
        )
        .is_none(),
        "channel >100 leaves MUST emit content-free wake (ciphertext: None)"
    );
    assert!(
        catbird_server::push_gateway::client::channel_wake_ciphertext(
            "group",
            101,
            Some(vec![1, 2, 3])
        )
        .is_some(),
        "non-channel groups must stay unchanged"
    );
}

// ============================================================================
// TEST 5: Rolling transport TTL pruning (7d / 14d configurable, Y-7)
// ============================================================================

#[tokio::test]
async fn channel_rolling_ttl_prunes_without_waiting_for_acks() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);

    // Helper to create a 2-member conversation and send 1 unacked message.
    let setup_and_send = |kind: &'static str| {
        let pool = pool.clone();
        let router = router.clone();
        let alice = &alice;
        let bob = &bob;
        let bob_prov = &bob_prov;
        let bob_signer = &bob_signer;
        async move {
            let (cid, prov, signer, mut grp) = create_live_conversation(&router, kind, alice).await;
            let (st, _, lid, lsec) =
                create_invite_link(&pool, &router, alice, cid, "open", Some(5)).await;
            assert_eq!(st, StatusCode::OK);
            let kp = bob.mint_key_package(bob_prov, bob_signer, Utc::now(), 24);
            let (st, _, rr) = redeem_invite_link(&router, bob, cid, lid, &lsec, &kp).await;
            assert_eq!(st, StatusCode::OK);
            let _ = fulfill_join_add(
                &pool, &router, alice, &prov, &signer, &mut grp, bob, bob_prov, &kp, cid, rr,
            )
            .await;
            let (st, resp) = send_app_message(
                &pool,
                &router,
                alice,
                &prov,
                &signer,
                &mut grp,
                cid,
                b"ttl payload",
                1,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "send {kind}={resp}");
            let seq = resp["entry"]["seq"].as_i64().unwrap();
            (cid, seq)
        }
    };

    let (chan_7d, seq_7d) = setup_and_send("channel").await;
    let (chan_14d, seq_14d) = setup_and_send("channel").await;
    let (group_30d, seq_30d) = setup_and_send("group").await;

    // Configure second channel for 14-day rolling TTL.
    sqlx::query(
        "UPDATE chat.conversations SET channel_retention_days = 14 WHERE conversation_id = $1",
    )
    .bind(chan_14d)
    .execute(&pool)
    .await
    .unwrap();

    // Advance sweep clock to +8 days (ZERO acks recorded anywhere!).
    let now_plus_8d = Utc::now() + Duration::days(8);
    let pruned_8d =
        catbird_server::chat_protocol::repository::expiry_sweep::prune_expired_application_payloads(
            &pool,
            now_plus_8d,
        )
        .await
        .unwrap();
    assert_eq!(
        pruned_8d, 1,
        "at +8d, ONLY the 7d channel entry should prune without waiting for acks"
    );

    let is_pruned = |cid: Uuid, seq: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT payload_pruned_at IS NOT NULL AND signed_request_bytes IS NULL \
                   FROM chat.entries WHERE conversation_id = $1 AND seq = $2",
            )
            .bind(cid)
            .bind(seq)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert!(is_pruned(chan_7d, seq_7d).await, "7d channel pruned at +8d");
    assert!(
        !is_pruned(chan_14d, seq_14d).await,
        "14d channel NOT pruned at +8d"
    );
    assert!(
        !is_pruned(group_30d, seq_30d).await,
        "group (30d ceiling) NOT pruned at +8d"
    );

    // At +15 days: 14d channel prunes; group STILL unpruned!
    let now_plus_15d = Utc::now() + Duration::days(15);
    let pruned_15d =
        catbird_server::chat_protocol::repository::expiry_sweep::prune_expired_application_payloads(
            &pool,
            now_plus_15d,
        )
        .await
        .unwrap();
    assert_eq!(pruned_15d, 1, "at +15d, 14d channel entry should prune");
    assert!(
        is_pruned(chan_14d, seq_14d).await,
        "14d channel pruned at +15d"
    );
    assert!(
        !is_pruned(group_30d, seq_30d).await,
        "group STILL NOT pruned at +15d"
    );
}

// ============================================================================
// TEST 6: D1 S2S federation 1 relay per distinct remote home DS + negotiation
// ============================================================================

#[tokio::test]
async fn channel_s2s_federation_relays_once_per_remote_home_ds_with_capability_negotiation() {
    ensure_test_env();
    catbird_server::federation::open_federation_for_test();
    let seq_db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let seq_pool = seq_db.connect(8).await;
    http::ensure_fence(&seq_pool).await;

    let remote_db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let remote_pool = remote_db.connect(8).await;
    http::ensure_fence(&remote_pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let seq_router = http::router_for_authenticated_acceptance_with(seq_pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let alice = Identity::enroll(&seq_pool).await;
    let bob = Identity::enroll(&seq_pool).await;
    let charlie = Identity::enroll(&seq_pool).await;
    let dave = Identity::enroll(&seq_pool).await;

    let (channel_id, a_prov, a_signer, mut a_grp) =
        create_live_conversation(&seq_router, "channel", &alice).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&seq_pool, &seq_router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);

    for member in [&bob, &charlie, &dave] {
        let prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let signer = member.mls_signer(&prov);
        let kp = member.mint_key_package(&prov, &signer, Utc::now(), 24);
        let (st, _, rr) =
            redeem_invite_link(&seq_router, member, channel_id, link_id, &link_secret, &kp).await;
        assert_eq!(st, StatusCode::OK);
        let _ = fulfill_join_add(
            &seq_pool,
            &seq_router,
            &alice,
            &a_prov,
            &a_signer,
            &mut a_grp,
            member,
            &prov,
            &kp,
            channel_id,
            rr,
        )
        .await;
    }

    // Mark Bob & Charlie on remote home DS A, Dave on legacy DS B (test fixture setup
    // mutating immutable `ds_did` provenance on the isolated disposable DB).
    let remote_ds_a = "did:web:remotea.catbird.blue";
    let legacy_ds_b = "did:web:legacyb.catbird.blue";
    sqlx::query("ALTER TABLE chat.participants DISABLE TRIGGER participants_identity_immutable")
        .execute(&seq_pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.participants SET ds_did = $2 WHERE conversation_id = $1 AND user_did = ANY($3)",
    )
    .bind(channel_id)
    .bind(remote_ds_a)
    .bind(vec![bob.device.did.clone(), charlie.device.did.clone()])
    .execute(&seq_pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.participants SET ds_did = $2 WHERE conversation_id = $1 AND user_did = $3",
    )
    .bind(channel_id)
    .bind(legacy_ds_b)
    .bind(&dave.device.did)
    .execute(&seq_pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE chat.participants ENABLE TRIGGER participants_identity_immutable")
        .execute(&seq_pool)
        .await
        .unwrap();

    // Send an application message and prepare fanout!
    let (st, msg1) = send_app_message(
        &seq_pool,
        &seq_router,
        &alice,
        &a_prov,
        &a_signer,
        &mut a_grp,
        channel_id,
        b"federated channel message",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "msg1={msg1}");
    let msg1_seq = msg1["entry"]["seq"].as_i64().unwrap();

    // Clear any rows enqueued by send_message so we assert directly on `prepare_group_entry_fanout_for_sequencer`.
    sqlx::query("DELETE FROM outbound_queue WHERE convo_id = $1")
        .bind(channel_id.to_string())
        .execute(&seq_pool)
        .await
        .unwrap();
    let mut tx = seq_pool.begin().await.unwrap();
    let fanout = prepare_group_entry_fanout_for_sequencer(&mut tx, &msg1, Some(DEFAULT_DS_DID))
        .await
        .unwrap()
        .expect("fanout must be prepared for 2 distinct remote DSes");
    tx.commit().await.unwrap();
    let _ = fanout;

    // Inspect queued outbound_queue rows: MUST be exactly 2 rows (1 for remote_ds_a, 1 for legacy_ds_b)!
    let queued: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT target_ds_did, payload FROM outbound_queue \
          WHERE convo_id = $1 AND method = 'blue.catbird.mlsDS.deliverGroupEntry' \
          ORDER BY target_ds_did ASC",
    )
    .bind(channel_id.to_string())
    .fetch_all(&seq_pool)
    .await
    .unwrap();
    assert_eq!(
        queued.len(),
        2,
        "must queue exactly 1 relay per distinct remote home DS (not 1 per recipient)"
    );
    let (ds_b, payload_b) = &queued[0];
    let (ds_a, payload_a) = &queued[1];
    assert_eq!(ds_b, legacy_ds_b);
    assert_eq!(ds_a, remote_ds_a);
    let req_a: Value = serde_json::from_slice(payload_a).unwrap();
    assert_eq!(
        req_a["channelBroadcast"],
        json!(true),
        "channel relay must set channelBroadcast=true"
    );
    assert_eq!(
        req_a["recipientDevices"].as_array().unwrap().len(),
        0,
        "channel broadcast relay must NOT carry per-recipient device lists"
    );
    assert_eq!(
        req_a["recipientDids"].as_array().unwrap().len(),
        0,
        "channel broadcast relay must NOT carry per-recipient DID lists"
    );
    assert!(
        catbird_server::federation::local_supports_capability(
            catbird_server::federation::CAPABILITY_CHANNEL_EVENTS_V1
        ),
        "local DS must advertise channel-events-v1 capability"
    );
    assert!(
        !catbird_server::federation::target_supports_capability(
            catbird_server::federation::CAPABILITY_CHANNEL_EVENTS_V1,
            Some(&[CAPABILITY_BASELINE.to_string()]),
            None
        ),
        "legacy peer advertising only baseline must NOT match channel-events-v1"
    );

    // Provision Alice, Bob, Charlie and a valid remote channel mirror on `remote_pool`.
    let remote_chat_router =
        http::router_for_authenticated_acceptance_with(remote_pool.clone(), |rt| {
            rt.with_sim_relationship_rules(rules.clone()).unwrap()
        })
        .await;
    let now = Utc::now();
    for member in [&alice, &bob, &charlie] {
        sqlx::query("INSERT INTO chat.principals(user_did, created_at) VALUES($1, $2)")
            .bind(&member.device.did)
            .bind(now)
            .execute(&remote_pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO chat.devices \
                (user_did, device_id, device_name, status, dpop_jkt, auth_generation, capabilities, created_at, updated_at) \
             VALUES ($1, $2, 'remote-dev', 'active', NULL, 1, chat.protocol_capabilities(), $3, $3)",
        )
        .bind(&member.device.did)
        .bind(member.device.device_id)
        .bind(now)
        .execute(&remote_pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.device_keys \
                (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
             VALUES ($1, $2, $3, $4, 1, $5)",
        )
        .bind(&member.device.did)
        .bind(member.device.device_id)
        .bind(&member.key_id)
        .bind(member.ed25519.verifying_key().as_bytes().as_slice())
        .bind(now)
        .execute(&remote_pool)
        .await
        .unwrap();
    }
    let _ =
        create_live_conversation_with_id(&remote_chat_router, "channel", &alice, channel_id).await;
    sqlx::query(
        "UPDATE chat.conversations \
            SET is_remote = TRUE, sequencer_ds = $2, sequencer_term = 1 \
          WHERE conversation_id = $1",
    )
    .bind(channel_id)
    .bind(DEFAULT_DS_DID)
    .execute(&remote_pool)
    .await
    .unwrap();
    // Clear the local creation channel_events row on the remote fixture so we
    // assert strictly on the single channel_events row written by `deliverGroupEntry`.
    sqlx::query("DELETE FROM chat.channel_events WHERE conversation_id = $1")
        .bind(channel_id)
        .execute(&remote_pool)
        .await
        .unwrap();
    for member in [&bob, &charlie] {
        sqlx::query(
            "INSERT INTO chat.remote_group_memberships \
                (conversation_id, user_did, sequencer_did, status, evidence_seq, evidence_entry_id, updated_at) \
             VALUES ($1, $2, $3, 'active', 1, $4, $5)",
        )
        .bind(channel_id)
        .bind(&member.device.did)
        .bind(DEFAULT_DS_DID)
        .bind(Uuid::new_v4())
        .bind(now)
        .execute(&remote_pool)
        .await
        .unwrap();
    }

    // Verify D1 capability negotiation: v1 peer preserves compact broadcast,
    // legacy peer (`baseline` only) downgrades to populated per-recipient list!
    let parsed_a: catbird_server::federation::group_relay::DeliverGroupEntryRequest =
        serde_json::from_slice(payload_a).unwrap();
    let adapted_v1 =
        catbird_server::federation::group_fanout::adapt_channel_relay_for_peer_capabilities(
            &seq_pool,
            remote_ds_a,
            Some(&[
                CAPABILITY_BASELINE.to_string(),
                catbird_server::federation::CAPABILITY_CHANNEL_EVENTS_V1.to_string(),
            ]),
            parsed_a,
        )
        .await
        .unwrap();
    assert_eq!(adapted_v1.channel_broadcast, Some(true));
    assert!(adapted_v1.recipient_devices.is_empty());

    let parsed_b: catbird_server::federation::group_relay::DeliverGroupEntryRequest =
        serde_json::from_slice(payload_b).unwrap();
    let adapted_legacy =
        catbird_server::federation::group_fanout::adapt_channel_relay_for_peer_capabilities(
            &seq_pool,
            legacy_ds_b,
            Some(&[CAPABILITY_BASELINE.to_string()]),
            parsed_b.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        adapted_legacy.channel_broadcast, None,
        "legacy peer lacking channel-events-v1 must downgrade to legacy per-recipient format"
    );
    assert_eq!(
        adapted_legacy.recipient_devices,
        vec![(dave.device.did.clone(), dave.device.device_id)],
        "legacy peer downgrade must populate that home DS's recipient devices"
    );

    // Absent peer capabilities (`None`) must ALSO fail closed to legacy per-recipient
    // expansion, matching `target_supports_channel_events_v1(None, None) == false`.
    let adapted_absent_caps =
        catbird_server::federation::group_fanout::adapt_channel_relay_for_peer_capabilities(
            &seq_pool,
            legacy_ds_b,
            None,
            parsed_b,
        )
        .await
        .unwrap();
    assert_eq!(
        adapted_absent_caps.channel_broadcast, None,
        "absent peer capabilities (`None`) must fail closed to legacy per-recipient format"
    );
    assert_eq!(
        adapted_absent_caps.recipient_devices,
        vec![(dave.device.did.clone(), dave.device.device_id)],
        "absent peer capabilities downgrade must populate that home DS's recipient devices"
    );

    // Allow sequencer DID in remote DS peer policy table.
    sqlx::query(
        "INSERT INTO federation_peers(ds_did, status) VALUES ($1, 'allow') \
         ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
    )
    .bind(DEFAULT_DS_DID)
    .execute(&remote_pool)
    .await
    .unwrap();

    // Invoke `deliverGroupEntry` handler on `remote_pool` with HMAC test auth.
    let hmac_secret = b"test-channel-w2-relay-secret";
    let relay_router = group_relay_router(GroupRelayState::for_test(
        remote_pool.clone(),
        remote_ds_a.to_owned(),
        hmac_secret,
        None,
    ));
    let raw_body = payload_a.clone();
    let mac = catbird_server::federation::group_relay::compute_s2s_mac_for_test(
        hmac_secret,
        DEFAULT_DS_DID,
        remote_ds_a,
        "blue.catbird.mlsDS.deliverGroupEntry",
        &raw_body,
    );
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.mlsDS.deliverGroupEntry")
        .header("content-type", "application/json")
        .header(
            catbird_server::federation::group_relay::S2S_CALLER_DID_HEADER,
            DEFAULT_DS_DID,
        )
        .header(
            catbird_server::federation::group_relay::S2S_TARGET_DID_HEADER,
            remote_ds_a,
        )
        .header(catbird_server::federation::group_relay::S2S_MAC_HEADER, mac)
        .body(axum::body::Body::from(raw_body))
        .unwrap();
    let (status, resp) = http::send(relay_router, req).await;
    assert_eq!(status, StatusCode::OK, "remote deliverGroupEntry={resp}");

    // Remote DS MUST have written ZERO `group_transport_entry_recipients` and ZERO `event_recipients`!
    let remote_grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.group_transport_entry_recipients WHERE conversation_id = $1",
    )
    .bind(channel_id)
    .fetch_one(&remote_pool)
    .await
    .unwrap();
    assert_eq!(
        remote_grants, 0,
        "remote channel broadcast must write ZERO group_transport_entry_recipients"
    );
    let remote_er: i64 = sqlx::query_scalar("SELECT count(*) FROM chat.event_recipients")
        .fetch_one(&remote_pool)
        .await
        .unwrap();
    assert_eq!(
        remote_er, 0,
        "remote channel broadcast must write ZERO event_recipients"
    );
    let remote_ce: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.channel_events WHERE conversation_id = $1")
            .bind(channel_id)
            .fetch_one(&remote_pool)
            .await
            .unwrap();
    assert_eq!(
        remote_ce, 1,
        "remote channel broadcast must insert 1 chat.channel_events row"
    );
    let is_broadcast: bool = sqlx::query_scalar(
        "SELECT channel_broadcast FROM chat.direct_request_transport_entries \
          WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(channel_id)
    .bind(msg1_seq)
    .fetch_one(&remote_pool)
    .await
    .unwrap();
    assert!(is_broadcast);

    // Both Bob and Charlie on remote DS A read the replicated channel entry via `getEntries`!
    for member in [&bob, &charlie] {
        let (st, resp) = send_signed_get(
            &remote_chat_router,
            member,
            "blue.catbird.chat.getEntries",
            &format!(
                "actorDeviceId={}&conversationId={channel_id}&afterSeq=0&limit=50",
                member.device.device_id
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "remote getEntries={resp}");
        let entries = resp["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["seq"].as_i64(), Some(msg1_seq));
    }

    // Removing Dave (the SOLE member on `legacy_ds_b`) must STILL fan out both the
    // `removeLeaf` commit (closing Dave's interval at `rm_leaf_seq`) AND the subsequent
    // `removeParticipant` policy transition (setting `p.current_membership = FALSE` and
    // `p.removing_seq = rm_part_seq`) to `legacy_ds_b` so Dave's home DS receives them.
    let (st, rm_leaf_resp, _) = submit_remove_leaf_commit(
        &seq_pool,
        &seq_router,
        &alice,
        &a_prov,
        &a_signer,
        &mut a_grp,
        &dave,
        channel_id,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "removeLeaf(dave)={rm_leaf_resp}");
    sqlx::query("DELETE FROM outbound_queue WHERE convo_id = $1")
        .bind(channel_id.to_string())
        .execute(&seq_pool)
        .await
        .unwrap();
    let mut tx = seq_pool.begin().await.unwrap();
    let rm_leaf_fanout =
        prepare_group_entry_fanout_for_sequencer(&mut tx, &rm_leaf_resp, Some(DEFAULT_DS_DID))
            .await
            .unwrap()
            .expect("removeLeaf fanout must include both remote_ds_a and legacy_ds_b");
    tx.commit().await.unwrap();
    let _ = rm_leaf_fanout;
    let rm_leaf_queued: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT target_ds_did, payload FROM outbound_queue \
          WHERE convo_id = $1 AND method = 'blue.catbird.mlsDS.deliverGroupEntry' \
          ORDER BY target_ds_did ASC",
    )
    .bind(channel_id.to_string())
    .fetch_all(&seq_pool)
    .await
    .unwrap();
    assert_eq!(
        rm_leaf_queued.len(),
        2,
        "removeLeaf of sole member on legacy_ds_b must still target both remote homes"
    );
    assert_eq!(rm_leaf_queued[0].0, legacy_ds_b);
    assert_eq!(rm_leaf_queued[1].0, remote_ds_a);

    let (st, rm_part_resp) = submit_policy_transition(
        &seq_pool,
        &seq_router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": dave.device.did,
        }]),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "removeParticipant(dave)={rm_part_resp}");
    let dave_current: bool = sqlx::query_scalar(
        "SELECT current_membership FROM chat.participants \
          WHERE conversation_id = $1 AND user_did = $2",
    )
    .bind(channel_id)
    .bind(&dave.device.did)
    .fetch_one(&seq_pool)
    .await
    .unwrap();
    assert!(
        !dave_current,
        "removeParticipant must set Dave's current_membership = FALSE"
    );

    sqlx::query("DELETE FROM outbound_queue WHERE convo_id = $1")
        .bind(channel_id.to_string())
        .execute(&seq_pool)
        .await
        .unwrap();
    let mut tx = seq_pool.begin().await.unwrap();
    let rm_part_fanout =
        prepare_group_entry_fanout_for_sequencer(&mut tx, &rm_part_resp, Some(DEFAULT_DS_DID))
            .await
            .unwrap()
            .expect("removeParticipant fanout must include legacy_ds_b");
    tx.commit().await.unwrap();
    let _ = rm_part_fanout;
    let rm_part_queued: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT target_ds_did, payload FROM outbound_queue \
          WHERE convo_id = $1 AND method = 'blue.catbird.mlsDS.deliverGroupEntry' \
          ORDER BY target_ds_did ASC",
    )
    .bind(channel_id.to_string())
    .fetch_all(&seq_pool)
    .await
    .unwrap();
    assert_eq!(
        rm_part_queued.len(),
        2,
        "sole remote member's home DS MUST still receive the removeParticipant transition"
    );
    assert_eq!(rm_part_queued[0].0, legacy_ds_b);
    assert_eq!(rm_part_queued[1].0, remote_ds_a);
    let rm_part_req_b: catbird_server::federation::group_relay::DeliverGroupEntryRequest =
        serde_json::from_slice(&rm_part_queued[0].1).unwrap();
    let rm_part_adapted_b =
        catbird_server::federation::group_fanout::adapt_channel_relay_for_peer_capabilities(
            &seq_pool,
            legacy_ds_b,
            None,
            rm_part_req_b,
        )
        .await
        .unwrap();
    assert_eq!(
        rm_part_adapted_b.channel_broadcast, None,
        "legacy downgrade on removeParticipant must clear channelBroadcast"
    );
    assert_eq!(
        rm_part_adapted_b.recipient_devices,
        vec![(dave.device.did.clone(), dave.device.device_id)],
        "legacy downgrade on removeParticipant must still address removed sole member Dave"
    );
}

// ============================================================================
// TEST 7: Mixed-stream same-session WS reconnect replay before & after O7 close
// ============================================================================

#[tokio::test]
async fn channel_mixed_stream_same_session_reconnect_replays_cleanly_before_and_after_close() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_router = router.clone();
    let ws_server = tokio::spawn(async move {
        axum::serve(ws_listener, ws_router).await.unwrap();
    });

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);

    // Create a channel (Alice + Bob) and a group (Alice + Bob).
    let (channel_id, a_c_prov, a_c_signer, mut a_c_grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, clink_id, clink_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);
    let bob_ckp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (_, _, bob_crr) =
        redeem_invite_link(&router, &bob, channel_id, clink_id, &clink_secret, &bob_ckp).await;
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        &bob,
        &bob_prov,
        &bob_ckp,
        channel_id,
        bob_crr,
    )
    .await;

    let (group_id, a_g_prov, a_g_signer, mut a_g_grp) =
        create_live_conversation(&router, "group", &alice).await;
    let (st, _, glink_id, glink_secret) =
        create_invite_link(&pool, &router, &alice, group_id, "open", Some(5)).await;
    assert_eq!(st, StatusCode::OK);
    let bob_gkp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (_, _, bob_grr) =
        redeem_invite_link(&router, &bob, group_id, glink_id, &glink_secret, &bob_gkp).await;
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        &bob,
        &bob_prov,
        &bob_gkp,
        group_id,
        bob_grr,
    )
    .await;

    // Connection 1: open inventory session and snapshot cursor C0.
    let (mut bob_ws1, inv_session_id, snapshot_cursor) =
        open_subscribe_events_ws_with_session(&router, ws_addr, &bob).await;

    // Interleave: channel msg 1 -> group msg 1 -> channel msg 2 -> group msg 2.
    let (st, c1) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        channel_id,
        b"mixed chan 1",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "c1={c1}");
    let (st, g1) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        group_id,
        b"mixed grp 1",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "g1={g1}");
    let (st, c2) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        channel_id,
        b"mixed chan 2",
        2,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "c2={c2}");
    let (st, g2) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        group_id,
        b"mixed grp 2",
        2,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "g2={g2}");

    let mut conn1_cursors = Vec::new();
    let mut expected_prev = snapshot_cursor.clone();
    for i in 0..4 {
        let env = next_envelope(&mut bob_ws1, 5)
            .await
            .unwrap_or_else(|| panic!("conn1 expected event {i}"));
        assert_eq!(
            env.previous_cursor.as_str(),
            expected_prev.as_str(),
            "conn1 event {i} previous_cursor must chain contiguously"
        );
        expected_prev = env.cursor.to_string();
        conn1_cursors.push(env.cursor.to_string());
    }
    let _ = bob_ws1.close(None).await;

    // Connection 2: same-session reconnect from snapshot_cursor C0 while channel events still exist.
    let mut bob_ws2 =
        reconnect_subscribe_events_ws(&router, ws_addr, &bob, &inv_session_id, &snapshot_cursor)
            .await;
    let mut conn2_cursors = Vec::new();
    let mut expected_prev = snapshot_cursor.clone();
    for i in 0..4 {
        let env = next_envelope(&mut bob_ws2, 5)
            .await
            .unwrap_or_else(|| panic!("conn2 replay expected event {i} without InvalidReceipt"));
        assert_eq!(
            env.previous_cursor.as_str(),
            expected_prev.as_str(),
            "conn2 replay event {i} previous_cursor must chain contiguously"
        );
        expected_prev = env.cursor.to_string();
        conn2_cursors.push(env.cursor.to_string());
    }
    assert_eq!(
        conn2_cursors, conn1_cursors,
        "same-session replay must reproduce identical channel and durable cursors"
    );
    let _ = bob_ws2.close(None).await;

    // Close channel (O7 wipes chat.channel_events, removing c1 & c2, and appends conversationClosed).
    let (st, close_resp) = close_conversation(&pool, &router, &alice, channel_id, "channel").await;
    assert_eq!(st, StatusCode::OK, "close={close_resp}");
    let close_seq = close_resp["result"]["entry"]["seq"].as_i64().unwrap();

    // Connection 3: same-session reconnect from C0 AFTER O7 close wipe deleted c1 & c2!
    let mut bob_ws3 =
        reconnect_subscribe_events_ws(&router, ws_addr, &bob, &inv_session_id, &snapshot_cursor)
            .await;
    let env_g1 = next_envelope(&mut bob_ws3, 5)
        .await
        .expect("conn3 post-wipe replay must deliver g1 without InvalidReceipt");
    assert_eq!(env_g1.previous_cursor.as_str(), snapshot_cursor.as_str());
    assert_eq!(env_g1.cursor.as_str(), conn1_cursors[1].as_str());

    let env_g2 = next_envelope(&mut bob_ws3, 5)
        .await
        .expect("conn3 post-wipe replay must deliver g2 without InvalidReceipt");
    assert_eq!(env_g2.previous_cursor.as_str(), env_g1.cursor.as_str());
    assert_eq!(env_g2.cursor.as_str(), conn1_cursors[3].as_str());

    let env_close = next_envelope(&mut bob_ws3, 5)
        .await
        .expect("conn3 post-wipe replay must deliver conversationClosedEvent");
    assert_eq!(env_close.previous_cursor.as_str(), env_g2.cursor.as_str());
    match env_close.payload {
        catbird_server::blue_catbird::chat::ProtocolEventPayload::ConversationClosedEvent(ev) => {
            assert_eq!(
                ev.conversation_id.as_ref(),
                channel_id.hyphenated().to_string()
            );
            assert_eq!(ev.terminal_seq, close_seq);
        }
        other => panic!("expected ConversationClosedEvent, got {other:?}"),
    }

    // Send one more group message g3 AFTER the channel close event, then verify
    // a fourth same-session reconnect replays g1 -> g2 -> conversationClosed -> g3 cleanly.
    let (st, g3) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        group_id,
        b"mixed grp 3 post-close",
        3,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "g3={g3}");
    let env_g3 = next_envelope(&mut bob_ws3, 5)
        .await
        .expect("conn3 live must deliver g3 after conversationClosedEvent");
    assert_eq!(env_g3.previous_cursor.as_str(), env_close.cursor.as_str());
    let g3_cursor = env_g3.cursor.to_string();
    let close_cursor = env_close.cursor.to_string();
    let _ = bob_ws3.close(None).await;

    let mut bob_ws4 =
        reconnect_subscribe_events_ws(&router, ws_addr, &bob, &inv_session_id, &snapshot_cursor)
            .await;
    let mut conn4_cursors = Vec::new();
    let mut expected_prev = snapshot_cursor.clone();
    for i in 0..4 {
        let env = next_envelope(&mut bob_ws4, 5)
            .await
            .unwrap_or_else(|| panic!("conn4 replay expected event {i} without InvalidReceipt"));
        assert_eq!(
            env.previous_cursor.as_str(),
            expected_prev.as_str(),
            "conn4 replay event {i} previous_cursor must chain contiguously"
        );
        expected_prev = env.cursor.to_string();
        conn4_cursors.push(env.cursor.to_string());
    }
    assert_eq!(
        conn4_cursors,
        vec![
            conn1_cursors[1].clone(),
            conn1_cursors[3].clone(),
            close_cursor,
            g3_cursor,
        ],
        "post-close same-session replay must reproduce identical durable + close cursors"
    );

    let _ = bob_ws4.close(None).await;
    ws_server.abort();
}

// ============================================================================
// TEST 8: Removed device never receives future entryless channel events
// ============================================================================

#[tokio::test]
async fn channel_removed_device_cannot_receive_future_entryless_events() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_router = router.clone();
    let ws_server = tokio::spawn(async move {
        axum::serve(ws_listener, ws_router).await.unwrap();
    });

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let charlie = Identity::enroll(&pool).await;

    let (channel_id, a_prov, a_signer, mut a_grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, link_id, link_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);

    for member in [&bob, &charlie] {
        let prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let signer = member.mls_signer(&prov);
        let kp = member.mint_key_package(&prov, &signer, Utc::now(), 24);
        let (st, _, rr) =
            redeem_invite_link(&router, member, channel_id, link_id, &link_secret, &kp).await;
        assert_eq!(st, StatusCode::OK);
        let _ = fulfill_join_add(
            &pool, &router, &alice, &a_prov, &a_signer, &mut a_grp, member, &prov, &kp, channel_id,
            rr,
        )
        .await;
    }

    // Remove Charlie's leaf AND remove Charlie as a participant so Charlie has:
    // - a closed `chat.application_intervals` row (`terminal_seq IS NOT NULL`),
    // - a `chat.application_schedule_terminal_proofs` row, and
    // - `chat.participants.current_membership = FALSE`.
    let (st, rm_leaf, _) = submit_remove_leaf_commit(
        &pool, &router, &alice, &a_prov, &a_signer, &mut a_grp, &charlie, channel_id,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "removeLeaf={rm_leaf}");
    let rm_seq = rm_leaf["entry"]["seq"].as_i64().unwrap();

    let (st, rm_part) = submit_policy_transition(
        &pool,
        &router,
        &alice,
        channel_id,
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": charlie.device.did,
        }]),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "removeParticipant={rm_part}");

    // Ensure Charlie has a closed `chat.application_intervals` row (`terminal_seq = rm_seq`)
    // and `current_membership = FALSE`. (`chat.application_schedule_terminal_proofs` is
    // trigger-restricted to closed/superseded conversations; its branch in `visible_events`
    // likewise requires `ce.entry_seq IS NOT NULL`.)
    let closed_intervals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.application_intervals \
          WHERE conversation_id = $1 AND recipient_did = $2 AND recipient_device_id = $3 \
            AND terminal_seq = $4",
    )
    .bind(channel_id)
    .bind(&charlie.device.did)
    .bind(charlie.device.device_id)
    .bind(rm_seq)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        closed_intervals, 1,
        "Charlie must have a closed application_intervals row"
    );

    // Open fresh WS subscriptions for both active Bob and removed Charlie AFTER removal.
    let (mut bob_ws, _) = open_subscribe_events_ws(&router, ws_addr, &bob).await;
    let (mut charlie_ws, _) = open_subscribe_events_ws(&router, ws_addr, &charlie).await;

    // 1. Emit a real entryless (`entry_seq IS NULL`) `conversationChangedEvent` by creating a new invite link.
    let (st, link2_resp, _, _) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK, "link2={link2_resp}");

    // 2. Emit a real entryless (`entry_seq IS NULL`) `leafRecoveryEvent` in `chat.events` + `chat.channel_events`.
    let recovery_request_id = Uuid::new_v4();
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let lr_payload = format!(
        r#"{{"$type":"blue.catbird.chat.defs#leafRecoveryEvent","recoveryRequestId":"{}","conversationId":"{}","status":"pending"}}"#,
        recovery_request_id.hyphenated(),
        channel_id.hyphenated(),
    )
    .into_bytes();
    let lr_sha: [u8; 32] = Sha256::digest(&lr_payload).into();
    let now = Utc::now();
    let lr_pos: i64 = sqlx::query_scalar(
        "INSERT INTO chat.events \
            (event_id, event_kind, payload_bytes, payload_sha256, created_at, protocol_instance_id) \
         VALUES ($1, 'leafRecovery', $2, $3, $4, $5) \
         RETURNING event_position",
    )
    .bind(Uuid::new_v4())
    .bind(&lr_payload)
    .bind(lr_sha.as_slice())
    .bind(now)
    .bind(protocol_instance_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.channel_events \
            (conversation_id, event_position, generation, entry_seq, created_at) \
         VALUES ($1, $2, 0, NULL, $3)",
    )
    .bind(channel_id)
    .bind(lr_pos)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.outbox \
            (outbox_id, event_position, work_kind, status, attempt_count, next_attempt_at, created_at) \
         VALUES ($1, $2, 'stream', 'pending', 0, $3, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(lr_pos)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("SELECT pg_notify('chat_events', $1)")
        .bind(lr_pos.to_string())
        .execute(&pool)
        .await
        .unwrap();

    // Active Bob MUST receive BOTH the entryless `conversationChangedEvent` AND `leafRecoveryEvent`!
    let mut bob_saw_changed = false;
    let mut bob_saw_recovery = false;
    for _ in 0..2 {
        let env = next_envelope(&mut bob_ws, 5)
            .await
            .expect("active Bob must receive both post-removal entryless channel events");
        match env.payload {
            catbird_server::blue_catbird::chat::ProtocolEventPayload::ConversationChangedEvent(
                ev,
            ) => {
                assert_eq!(
                    ev.conversation_id.as_ref(),
                    channel_id.hyphenated().to_string()
                );
                bob_saw_changed = true;
            }
            catbird_server::blue_catbird::chat::ProtocolEventPayload::LeafRecoveryEvent(ev) => {
                assert_eq!(
                    ev.conversation_id.as_ref(),
                    channel_id.hyphenated().to_string()
                );
                assert_eq!(
                    ev.recovery_request_id.as_ref(),
                    recovery_request_id.hyphenated().to_string()
                );
                bob_saw_recovery = true;
            }
            other => panic!("unexpected event for Bob: {other:?}"),
        }
    }
    assert!(
        bob_saw_changed,
        "active Bob must see entryless conversationChangedEvent"
    );
    assert!(
        bob_saw_recovery,
        "active Bob must see entryless leafRecoveryEvent"
    );

    // Removed Charlie MUST receive ZERO post-removal entryless events!
    let leaked = next_envelope(&mut charlie_ws, 1).await;
    assert!(
        leaked.is_none(),
        "removed Charlie must NOT receive post-removal entryless channel events, got {leaked:?}"
    );

    let _ = bob_ws.close(None).await;
    let _ = charlie_ws.close(None).await;
    ws_server.abort();
}

#[tokio::test]
async fn channel_late_commit_lower_position_not_skipped_by_higher_direct_event() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let rules = Arc::new(SimRelationshipRules::default());
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_relationship_rules(rules.clone()).unwrap()
    })
    .await;

    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_router = router.clone();
    let ws_server = tokio::spawn(async move {
        axum::serve(ws_listener, ws_router).await.unwrap();
    });

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let bob_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_signer = bob.mls_signer(&bob_prov);

    // Create a channel (Alice + Bob) and a group (Alice + Bob).
    let (channel_id, a_c_prov, a_c_signer, mut a_c_grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (st, _, clink_id, clink_secret) =
        create_invite_link(&pool, &router, &alice, channel_id, "open", None).await;
    assert_eq!(st, StatusCode::OK);
    let bob_ckp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, _, bob_crr) =
        redeem_invite_link(&router, &bob, channel_id, clink_id, &clink_secret, &bob_ckp).await;
    assert_eq!(st, StatusCode::OK);
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_c_prov,
        &a_c_signer,
        &mut a_c_grp,
        &bob,
        &bob_prov,
        &bob_ckp,
        channel_id,
        bob_crr,
    )
    .await;

    let (group_id, a_g_prov, a_g_signer, mut a_g_grp) =
        create_live_conversation(&router, "group", &alice).await;
    let (st, _, glink_id, glink_secret) =
        create_invite_link(&pool, &router, &alice, group_id, "open", Some(5)).await;
    assert_eq!(st, StatusCode::OK);
    let bob_gkp = bob.mint_key_package(&bob_prov, &bob_signer, Utc::now(), 24);
    let (st, _, bob_grr) =
        redeem_invite_link(&router, &bob, group_id, glink_id, &glink_secret, &bob_gkp).await;
    assert_eq!(st, StatusCode::OK);
    let _ = fulfill_join_add(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        &bob,
        &bob_prov,
        &bob_gkp,
        group_id,
        bob_grr,
    )
    .await;

    // Open Bob's live subscription at the current head.
    let (mut bob_ws, _) = open_subscribe_events_ws(&router, ws_addr, &bob).await;
    while next_envelope(&mut bob_ws, 1).await.is_some() {}

    // Hold an uncommitted channel event at a lower `event_position`.
    let protocol_instance_id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let recovery_request_id = Uuid::new_v4();
    let lr_payload = format!(
        r#"{{"$type":"blue.catbird.chat.defs#leafRecoveryEvent","recoveryRequestId":"{}","conversationId":"{}","status":"pending"}}"#,
        recovery_request_id.hyphenated(),
        channel_id.hyphenated(),
    )
    .into_bytes();
    let lr_sha: [u8; 32] = Sha256::digest(&lr_payload).into();
    let now = Utc::now();

    let mut tx_channel = pool.begin().await.unwrap();
    let p_channel: i64 = sqlx::query_scalar(
        "INSERT INTO chat.events \
            (event_id, event_kind, payload_bytes, payload_sha256, created_at, protocol_instance_id) \
         VALUES ($1, 'leafRecovery', $2, $3, $4, $5) \
         RETURNING event_position",
    )
    .bind(Uuid::new_v4())
    .bind(&lr_payload)
    .bind(lr_sha.as_slice())
    .bind(now)
    .bind(protocol_instance_id)
    .fetch_one(&mut *tx_channel)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.channel_events \
            (conversation_id, event_position, generation, entry_seq, created_at) \
         VALUES ($1, $2, 0, NULL, $3)",
    )
    .bind(channel_id)
    .bind(p_channel)
    .bind(now)
    .execute(&mut *tx_channel)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.outbox \
            (outbox_id, event_position, work_kind, status, attempt_count, next_attempt_at, created_at) \
         VALUES ($1, $2, 'stream', 'pending', 0, $3, $3)",
    )
    .bind(Uuid::new_v4())
    .bind(p_channel)
    .bind(now)
    .execute(&mut *tx_channel)
    .await
    .unwrap();

    // While the channel transaction is still open, commit a higher-positioned
    // non-channel (group) event targeting Bob.
    let (st, g1) = send_app_message(
        &pool,
        &router,
        &alice,
        &a_g_prov,
        &a_g_signer,
        &mut a_g_grp,
        group_id,
        b"higher direct event",
        1,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "g1={g1}");
    let p_direct: i64 = sqlx::query_scalar(
        "SELECT max(event_position) FROM chat.event_recipients \
          WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        p_direct > p_channel,
        "expected p_direct ({p_direct}) > p_channel ({p_channel})"
    );

    // Wait for Bob to receive the higher-positioned group event, advancing
    // `direct_scan_position` past `p_channel`.
    let group_env = next_envelope(&mut bob_ws, 5)
        .await
        .expect("Bob must receive the higher-positioned group event");
    match group_env.payload {
        catbird_server::blue_catbird::chat::ProtocolEventPayload::MessageAvailableEvent(ev) => {
            assert_eq!(
                ev.conversation_id.as_ref(),
                group_id.hyphenated().to_string()
            );
        }
        other => panic!("expected group MessageAvailableEvent, got {other:?}"),
    }

    // Now commit the earlier lower-positioned channel event and notify.
    tx_channel.commit().await.unwrap();
    sqlx::query("SELECT pg_notify('chat_events', $1)")
        .bind(p_channel.to_string())
        .execute(&pool)
        .await
        .unwrap();

    // Because `channel_scan_position` is tracked separately from
    // `direct_scan_position`, the late-committed channel event must still be
    // delivered immediately on the live stream.
    let chan_env = next_envelope(&mut bob_ws, 5)
        .await
        .expect("late-committed lower-position channel event must not be skipped");
    match chan_env.payload {
        catbird_server::blue_catbird::chat::ProtocolEventPayload::LeafRecoveryEvent(ev) => {
            assert_eq!(
                ev.conversation_id.as_ref(),
                channel_id.hyphenated().to_string()
            );
            assert_eq!(
                ev.recovery_request_id.as_ref(),
                recovery_request_id.hyphenated().to_string()
            );
        }
        other => panic!("expected late-committed LeafRecoveryEvent, got {other:?}"),
    }

    let _ = bob_ws.close(None).await;
    ws_server.abort();
}

#[tokio::test]
async fn channel_migrations_leave_zero_unvalidated_constraints() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w2_").await;
    let pool = db.connect(4).await;

    // The one constraint left out is NOT VALID on purpose: 20260728000004 enforces it only on
    // rows written after the operation-claim cutover.
    let unvalidated: Vec<(String, String)> = sqlx::query_as(
        "SELECT conrelid::regclass::text, conname \
           FROM pg_constraint \
          WHERE connamespace = 'chat'::regnamespace \
            AND NOT convalidated \
            AND conname <> 'idempotency_records_operation_claim_required_after_cutover' \
          ORDER BY 1, 2",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        unvalidated.is_empty(),
        "expected zero unvalidated constraints in schema chat, found {unvalidated:?}"
    );
}
