//! Wave 3 Task W3-2: `blue.catbird.chat.getChannelArchiveToken` integration tests (real PostgreSQL).
//!
//! Exercises:
//! 1. Active channel member receives a 300s low-S ES256 JWT signed by the canonical
//!    `sequencerDid`'s `#mls-receipt-N` key (`typ = "catbird-channel-archive-token+jwt"`),
//!    for both explicit and default `archiveIndexerDid`.
//! 2. Non-channel (`group`) conversations return `UnsupportedConversationKind`, missing
//!    conversations return `404 ConversationNotFound`, non-members return `403 NotMember`,
//!    and kicked/removed members are rejected immediately with `403 AccessOutsideMembershipInterval`.
//! 3. 2-DS `D1` S2S federation relay: a remote member calls ONLY their own home DS, which relays
//!    to the canonical `sequencerDid` so the returned token is ALWAYS signed by `sequencerDid`'s
//!    `#mls-receipt-N` key (never the remote home DS's key), and kicks on the sequencer take
//!    effect immediately across the relay.

mod common;

use std::sync::Arc;

use axum::{http::StatusCode, Router};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use openmls::prelude::{
    tls_codec::{self, Deserialize as TlsDeserialize, Serialize as TlsSerialize, VLBytes},
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, GroupId, KeyPackage,
    LeafNodeIndex, Lifetime, MlsGroup, MlsGroupCreateConfig, MlsMessageOut, ProtocolVersion,
    MIXED_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, SigningKey as P256SigningKey,
    VerifyingKey as P256VerifyingKey,
};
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
        snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
        test_support::sign_mutation_json_for_test,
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
        Self::enroll_device_for_did(pool, &did).await
    }

    async fn enroll_device_for_did(pool: &DbPool, did: &str) -> Self {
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
             VALUES ($1, $2, 'archive-token-test', 'active', 'verified', NULL, 1, \
                     chat.protocol_capabilities(), $3, $3, $3)",
        )
        .bind(did)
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
    ) -> MintedKeyPackage {
        let credential = self.credential_bytes();
        let lifetime = Lifetime::init(
            (at - Duration::minutes(1)).timestamp() as u64,
            (at + Duration::hours(24)).timestamp() as u64,
        );
        let kp = KeyPackage::builder()
            .key_package_lifetime(lifetime)
            .leaf_node_capabilities(mls_capabilities())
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
        MintedKeyPackage {
            key_package: kp,
            wrapper: wrapper.clone(),
            sha256: Sha256::digest(&wrapper).into(),
            kp_ref: *validated.key_package_ref(),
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
    let coord = PublicGroupSnapshotCoordinate::new(
        *conversation_id.as_bytes(),
        generation as u64,
        state_version as u64,
        group_id.clone().try_into().expect("group_id 32"),
        epoch as u64,
        gch.clone().try_into().expect("gch 32"),
        ctag.clone().try_into().expect("ctag 32"),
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

#[allow(clippy::too_many_arguments)]
async fn join_member_via_invite_link(
    pool: &DbPool,
    router: &Router,
    sequencer_did: &str,
    admin: &Identity,
    admin_provider: &openmls_libcrux_crypto::Provider,
    admin_signer: &SignatureKeyPair,
    admin_group: &mut MlsGroup,
    joiner: &Identity,
    conversation_id: Uuid,
) {
    // 1. Admin creates an open invite link.
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let next = next_state_version_coord(&prior);
    let invite_link_id = Uuid::new_v4();
    let link_tid = Uuid::new_v4();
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
        sequencer_did,
        &InvitePreviewPlaintext {
            conversation_id,
            title: "#archive-test".to_owned(),
            description: None,
            inviter_handle: None,
        },
    )
    .expect("encrypt preview");
    let preview_sha256: [u8; 32] = Sha256::digest(&encrypted_preview).into();
    let create_body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkCreateBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-CREATE\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "transitionId": link_tid.hyphenated().to_string(),
        "idempotencyKey": link_tid.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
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
    let signed_create = sign_mutation_json_for_test(&create_body, &admin.ed25519).unwrap();
    let (st, resp) = send_post_json(
        router,
        &admin.device,
        "blue.catbird.chat.createInviteLink",
        serde_json::to_vec(&json!({
            "signedRequest": signed_create,
            "encryptedPreview": { "$bytes": STANDARD.encode(&encrypted_preview) },
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "createInviteLink={resp}");

    // 2. Joiner mints KeyPackage and redeems invite link.
    let joiner_prov = openmls_libcrux_crypto::Provider::new().expect("joiner prov");
    let joiner_signer = joiner.mls_signer(&joiner_prov);
    let joiner_kp = joiner.mint_key_package(&joiner_prov, &joiner_signer, Utc::now());
    let recovery_request_id = Uuid::new_v4();
    let redeem_tid = Uuid::new_v4();
    let link_proof = sign_link_proof(
        &derived.signing_seed,
        &LinkProofInput {
            actor_device_id: joiner.device.device_id,
            actor_did: joiner.device.did.clone(),
            conversation_id,
            invite_link_id,
            key_package_ref: joiner_kp.kp_ref,
            recovery_request_id,
            sequencer_did: sequencer_did.to_owned(),
            transition_id: redeem_tid,
        },
    )
    .expect("sign link proof");
    let redeem_body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "sequencerDid": sequencer_did,
        "inviteLinkId": invite_link_id.hyphenated().to_string(),
        "transitionId": redeem_tid.hyphenated().to_string(),
        "idempotencyKey": redeem_tid.hyphenated().to_string(),
        "actorDid": joiner.device.did,
        "actorDeviceId": joiner.device.device_id.hyphenated().to_string(),
        "keyId": joiner.key_id,
        "authGeneration": joiner.auth_generation,
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "keyPackageRef": STANDARD.encode(joiner_kp.kp_ref),
        "linkProofSignature": STANDARD.encode(link_proof),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_redeem = sign_mutation_json_for_test(&redeem_body, &joiner.ed25519).unwrap();
    let (st, resp) = send_post_json(
        router,
        &joiner.device,
        "blue.catbird.chat.redeemInviteLink",
        serde_json::to_vec(&json!({
            "signedRequest": signed_redeem,
            "keyPackage": joiner_kp.artifact_json(),
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "redeemInviteLink={resp}");

    // 3. Admin fulfills the joinAdd recovery request via real OpenMLS add_members.
    let (prior_coord, prior_json) = load_head_coord(pool, conversation_id).await;
    let fulfill_tid = Uuid::new_v4();
    let welcome_id = Uuid::new_v4();
    let aad = commit_aad_bytes(conversation_id, fulfill_tid, &prior_coord);
    admin_group.set_aad(aad);
    let (commit_out, welcome_out, add_group_info) = admin_group
        .add_members(
            admin_provider,
            admin_signer,
            &[joiner_kp.key_package.clone()],
        )
        .expect("openmls add_members");
    let commit_bytes = commit_out.tls_serialize_detached().unwrap();
    let welcome_bytes = welcome_out.tls_serialize_detached().unwrap();
    admin_group
        .merge_pending_commit(admin_provider)
        .expect("merge add commit");
    let add_gc = add_group_info
        .expect("add group info")
        .group_context()
        .tls_serialize_detached()
        .unwrap();
    let next_gch: [u8; 32] = Sha256::digest(&add_gc).into();
    let encoded_ctag = admin_group
        .confirmation_tag()
        .tls_serialize_detached()
        .unwrap();
    let next_ctag: [u8; 32] = encoded_ctag[1..33].try_into().unwrap();
    let next_sv = prior_coord.state_version() + 1;
    let next_epoch = admin_group.epoch().as_u64();

    let state_resp = send_signed_get(
        router,
        admin,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, conversation_id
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

    let fulfill_body = json!({
        "$type": "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
        "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\u{0000}",
        "transitionId": fulfill_tid.hyphenated().to_string(),
        "idempotencyKey": fulfill_tid.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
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
            "transitionId": STANDARD.encode(fulfill_tid.as_bytes()),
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
    let mut signed_fulfill = sign_mutation_json_for_test(&fulfill_body, &admin.ed25519).unwrap();
    signed_fulfill["$type"] = json!("blue.catbird.chat.defs#signedLeafRecoveryFulfillment");
    let (st, resp) = send_post_json(
        router,
        &admin.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed_fulfill })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "fulfill_join_add={resp}");
}

#[allow(clippy::too_many_arguments)]
async fn remove_member_leaf_via_commit(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    actor_provider: &openmls_libcrux_crypto::Provider,
    actor_signer: &SignatureKeyPair,
    actor_group: &mut MlsGroup,
    target: &Identity,
    conversation_id: Uuid,
) {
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
    let (commit_out, _welcome, _remove_gi) = actor_group
        .remove_members(actor_provider, actor_signer, &[target_idx])
        .expect("openmls remove_members");
    let commit_bytes = commit_out.tls_serialize_detached().unwrap();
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
    let mut signed = sign_mutation_json_for_test(&body, &actor.ed25519).unwrap();
    signed["$type"] = json!("blue.catbird.chat.defs#signedCommitTransition");
    let (st, resp) = send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "removeLeaf={resp}");
}

async fn remove_participant_via_policy(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    target_did: &str,
    conversation_id: Uuid,
) {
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
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": target_did,
        }],
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed = sign_mutation_json_for_test(&body, &actor.ed25519).unwrap();
    signed["$type"] = json!("blue.catbird.chat.defs#signedPolicyTransition");
    let (st, resp) = send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "removeParticipant={resp}");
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
    send_signed_get_with_pds(router, ident, nsid, query, None).await
}

async fn send_signed_get_with_pds(
    router: &Router,
    ident: &Identity,
    nsid: &str,
    query: &str,
    pds_endpoint: Option<&str>,
) -> (StatusCode, Value) {
    let mut doc_json = json!({
        "id": ident.device.did,
        "verificationMethod": [{
            "id": format!("{}#atproto", ident.device.did),
            "type": "JsonWebKey2020",
            "controller": ident.device.did,
            "publicKeyJwk": ident.device.jwk,
        }],
    });
    if let Some(endpoint) = pds_endpoint {
        doc_json["service"] = json!([{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": endpoint,
        }]);
    }
    let parsed_doc: catbird_server::auth::DidDocument =
        serde_json::from_value(doc_json).expect("device DidDocument");
    catbird_server::auth::cache_test_did_document(parsed_doc).await;
    http::send(
        router.clone(),
        http::signed_get_request(&ident.device, &ident.ed25519, nsid, query),
    )
    .await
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
fn verify_archive_jwt(
    token: &str,
    verifying_key: &P256VerifyingKey,
    expected_iss: &str,
    expected_kid_fragment: &str,
    expected_aud: &str,
    expected_convo: Uuid,
    expected_gen: i64,
    expected_did: &str,
    expected_device_id: Uuid,
) -> (Value, Value) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWT must have 3 segments");
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("hdr b64"))
        .expect("hdr json");
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("claims b64"))
            .expect("claims json");
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig b64");
    assert_eq!(sig_bytes.len(), 64, "ES256 sig must be 64 bytes");
    let sig = P256Signature::from_slice(&sig_bytes).expect("valid P256 signature");
    assert_eq!(
        sig.normalize_s(),
        sig,
        "archive token signature MUST be canonical low-S ES256"
    );
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verifying_key
        .verify(signing_input.as_bytes(), &sig)
        .expect("ES256 signature must verify under sequencer #mls-receipt-N key");

    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "catbird-channel-archive-token+jwt");
    let kid = header["kid"].as_str().expect("kid in JWT header");
    assert!(
        kid == expected_kid_fragment || kid == format!("{expected_iss}{expected_kid_fragment}"),
        "unexpected JWT header kid: {kid}"
    );
    assert_eq!(claims["iss"], expected_iss);
    assert_eq!(claims["aud"], expected_aud);
    assert_eq!(claims["sub"], expected_convo.hyphenated().to_string());
    assert_eq!(claims["gen"], expected_gen);
    assert_eq!(claims["did"], expected_did);
    assert_eq!(
        claims["deviceId"],
        expected_device_id.hyphenated().to_string()
    );
    let iat = claims["iat"].as_i64().expect("iat");
    let exp = claims["exp"].as_i64().expect("exp");
    assert_eq!(exp - iat, 300, "token TTL must be exactly 300 seconds");
    (header, claims)
}

#[tokio::test]
async fn test_get_channel_archive_token_active_member_defaults_and_non_channel_rejection() {
    ensure_test_env();
    let _db = fresh_fully_migrated_db("chat_channel_w3_").await;
    let pool = _db.connect(8).await;
    http::ensure_fence(&pool).await;

    let receipt_sk = P256SigningKey::from_bytes((&[0x37_u8; 32]).into()).expect("receipt sk");
    let receipt_vk = *receipt_sk.verifying_key();
    let signer = I13ReceiptSigner::new(receipt_sk, DEFAULT_DS_DID.to_owned());

    let (router, _runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(signer)
        })
        .await;

    let alice = Identity::enroll(&pool).await;
    let (channel_id, _prov, _sig, _grp) =
        create_live_conversation(&router, "channel", &alice).await;
    let (group_id, _gprov, _gsig, _ggrp) = create_live_conversation(&router, "group", &alice).await;

    // 1. Active channel member with default archiveIndexerDid.
    let q_default = format!(
        "actorDeviceId={}&conversationId={}&generation=0",
        alice.device.device_id, channel_id
    );
    let (status, body) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_default,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "default audience response={body}");
    assert_eq!(body["sequencerDid"], DEFAULT_DS_DID);
    assert_eq!(body["kid"], format!("{DEFAULT_DS_DID}#mls-receipt-1"));
    assert_eq!(body["audience"], "did:web:archive.catbird.blue");
    assert!(body["expiresAt"].as_str().is_some());
    verify_archive_jwt(
        body["token"].as_str().expect("token"),
        &receipt_vk,
        DEFAULT_DS_DID,
        "#mls-receipt-1",
        "did:web:archive.catbird.blue",
        channel_id,
        0,
        &alice.device.did,
        alice.device.device_id,
    );

    // 2. Active channel member with explicit custom archiveIndexerDid.
    let custom_indexer = "did:web:archive.custom-community.org";
    let q_custom = format!(
        "actorDeviceId={}&conversationId={}&generation=0&archiveIndexerDid={}",
        alice.device.device_id, channel_id, custom_indexer
    );
    let (status, body) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_custom,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "custom audience response={body}");
    assert_eq!(body["audience"], custom_indexer);
    verify_archive_jwt(
        body["token"].as_str().expect("token"),
        &receipt_vk,
        DEFAULT_DS_DID,
        "#mls-receipt-1",
        custom_indexer,
        channel_id,
        0,
        &alice.device.did,
        alice.device.device_id,
    );

    // 3. Non-channel (`group`) conversation must be rejected with UnsupportedConversationKind.
    let q_group = format!(
        "actorDeviceId={}&conversationId={}&generation=0",
        alice.device.device_id, group_id
    );
    let (status, body) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_group,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "group rejection={body}");
    assert_eq!(body["error"], "UnsupportedConversationKind");

    // 4. Non-existent conversation returns 404 ConversationNotFound.
    let q_missing = format!(
        "actorDeviceId={}&conversationId={}&generation=0",
        alice.device.device_id,
        Uuid::new_v4()
    );
    let (status, body) = send_signed_get(
        &router,
        &alice,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_missing,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "missing convo={body}");
    assert_eq!(body["error"], "ConversationNotFound");

    pool.close().await;
}

#[tokio::test]
async fn test_get_channel_archive_token_rejects_non_member_and_kicked_member_immediately() {
    ensure_test_env();
    let _db = fresh_fully_migrated_db("chat_channel_w3_").await;
    let pool = _db.connect(8).await;
    http::ensure_fence(&pool).await;

    let receipt_sk = P256SigningKey::from_bytes((&[0x48_u8; 32]).into()).expect("receipt sk");
    let receipt_vk = *receipt_sk.verifying_key();
    let signer = I13ReceiptSigner::new(receipt_sk, DEFAULT_DS_DID.to_owned());

    let (router, _runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(signer)
        })
        .await;

    let alice = Identity::enroll(&pool).await;
    let bob = Identity::enroll(&pool).await;
    let charlie = Identity::enroll(&pool).await;

    let (channel_id, a_prov, a_sig, mut a_grp) =
        create_live_conversation(&router, "channel", &alice).await;

    // Non-member Charlie is immediately rejected (403 NotMember).
    let q_charlie = format!(
        "actorDeviceId={}&conversationId={}&generation=0",
        charlie.device.device_id, channel_id
    );
    let (status, body) = send_signed_get(
        &router,
        &charlie,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_charlie,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "non-member={body}");
    assert_eq!(body["error"], "NotMember");

    // Join Bob into the channel via real invite link + OpenMLS Add commit!
    join_member_via_invite_link(
        &pool,
        &router,
        DEFAULT_DS_DID,
        &alice,
        &a_prov,
        &a_sig,
        &mut a_grp,
        &bob,
        channel_id,
    )
    .await;

    // Active Bob receives a valid 300s token.
    let q_bob = format!(
        "actorDeviceId={}&conversationId={}&generation=0",
        bob.device.device_id, channel_id
    );
    let (status, body) = send_signed_get(
        &router,
        &bob,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_bob,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "active bob={body}");
    verify_archive_jwt(
        body["token"].as_str().unwrap(),
        &receipt_vk,
        DEFAULT_DS_DID,
        "#mls-receipt-1",
        "did:web:archive.catbird.blue",
        channel_id,
        0,
        &bob.device.did,
        bob.device.device_id,
    );

    // Stage 1 kick: remove Bob's leaf via real OpenMLS Remove commit -> interval closed -> IMMEDIATELY refused!
    remove_member_leaf_via_commit(
        &pool, &router, &alice, &a_prov, &a_sig, &mut a_grp, &bob, channel_id,
    )
    .await;
    let (status, body) = send_signed_get(
        &router,
        &bob,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_bob,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "removed-leaf bob={body}");
    assert_eq!(body["error"], "AccessOutsideMembershipInterval");

    // Stage 2 kick: removeParticipant policy transition -> IMMEDIATELY refused as AccessOutsideMembershipInterval (former member)!
    remove_participant_via_policy(&pool, &router, &alice, &bob.device.did, channel_id).await;
    let (status, body) = send_signed_get(
        &router,
        &bob,
        "blue.catbird.chat.getChannelArchiveToken",
        &q_bob,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "removed-participant bob={body}"
    );
    assert_eq!(body["error"], "AccessOutsideMembershipInterval");

    pool.close().await;
}

#[cfg(feature = "sim")]
#[tokio::test]
async fn test_get_channel_archive_token_d1_s2s_relay_to_canonical_sequencer() {
    use catbird_server::{
        federation::{
            group_relay::{group_relay_router, GroupRelayState},
            FederationMode,
        },
        sim_hooks::{scope_sim_ds, SimDsHooks, SimHttpRequest},
    };
    use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
    use tower::ServiceExt as _;

    const SEQ_DID: &str = "did:web:seq-archive.catbird.org";
    const HOME_DID: &str = "did:web:home-archive.catbird.org";
    const INDEXER_DID: &str = "did:web:archive.catbird.blue";

    ensure_test_env();
    FederationMode::set_runtime_override(Some(FederationMode::OpenIntelligent));

    let _seq_db = fresh_fully_migrated_db("chat_channel_w3_").await;
    let _home_db = fresh_fully_migrated_db("chat_channel_w3_").await;
    let seq_pool = _seq_db.connect(8).await;
    let home_pool = _home_db.connect(8).await;
    http::ensure_fence(&seq_pool).await;
    http::ensure_fence(&home_pool).await;

    // Distinct #mls-receipt-1 keys on sequencer vs remote home!
    let seq_receipt_sk = P256SigningKey::from_bytes((&[0x61_u8; 32]).into()).unwrap();
    let seq_receipt_vk = *seq_receipt_sk.verifying_key();
    let seq_signer = Arc::new(I13ReceiptSigner::new(seq_receipt_sk, SEQ_DID.to_owned()));

    let home_receipt_sk = P256SigningKey::from_bytes((&[0x62_u8; 32]).into()).unwrap();
    let home_receipt_vk = *home_receipt_sk.verifying_key();
    let home_signer = I13ReceiptSigner::new(home_receipt_sk, HOME_DID.to_owned());

    // S2S service-auth keys + canonical DID documents for HOME_DID and SEQ_DID.
    let home_s2s_sk = P256SigningKey::from_bytes((&[0x63_u8; 32]).into()).unwrap();
    let home_s2s_pem = home_s2s_sk
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .to_string();
    let seq_s2s_sk = P256SigningKey::from_bytes((&[0x64_u8; 32]).into()).unwrap();
    let home_did_doc = catbird_server::identity::did_doc::build_service_did_document(
        HOME_DID,
        "https://home-archive.catbird.org",
        home_s2s_sk.verifying_key(),
        Some(&home_receipt_vk),
    );
    let seq_did_doc = catbird_server::identity::did_doc::build_service_did_document(
        SEQ_DID,
        "https://seq-archive.catbird.org",
        seq_s2s_sk.verifying_key(),
        Some(&seq_receipt_vk),
    );

    // Allow peer DSes on both databases so allowlist / open-intelligent checks admit S2S calls.
    sqlx::query(
        "INSERT INTO federation_peers (ds_did, status) VALUES ($1, 'allow') \
         ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
    )
    .bind(HOME_DID)
    .execute(&seq_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO federation_peers (ds_did, status) VALUES ($1, 'allow') \
         ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
    )
    .bind(SEQ_DID)
    .execute(&home_pool)
    .await
    .unwrap();

    // Build sequencer chat router (to create the channel) and sequencer S2S group relay router.
    let (seq_chat_router, seq_runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(seq_pool.clone(), {
            let s = (*seq_signer).clone();
            move |rt| rt.with_i13_receipt_signer(s)
        })
        .await;
    let seq_relay_state = GroupRelayState::for_production(
        seq_pool.clone(),
        SEQ_DID.to_owned(),
        Some(Arc::clone(&seq_signer)),
        None,
        seq_runtime,
    );
    let seq_relay_router = group_relay_router(seq_relay_state);

    // Build remote home chat router.
    let (home_chat_router, _home_runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(home_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(home_signer)
        })
        .await;

    // Enroll Alice on sequencer, Bob on remote home (and mirror Bob's active membership on sequencer).
    let alice = Identity::enroll(&seq_pool).await;
    let bob = Identity::enroll(&home_pool).await;

    // Seed Bob's shadow device & principal on sequencer, and Bob's remote membership on home_pool.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&seq_pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO chat.principals(user_did, created_at) VALUES($1, $2)")
        .bind(&bob.device.did)
        .bind(now)
        .execute(&seq_pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices \
            (user_did, device_id, device_name, status, verification_tier, dpop_jkt, \
             auth_generation, capabilities, created_at, updated_at, last_active_at, device_origin) \
         VALUES ($1, $2, 'bob-remote', 'active', 'verified', NULL, 1, \
                 chat.protocol_capabilities(), $3, $3, $3, 'federated')",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .bind(now)
    .execute(&seq_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.device_keys \
            (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
         VALUES ($1, $2, $3, $4, 1, $5)",
    )
    .bind(&bob.device.did)
    .bind(bob.device.device_id)
    .bind(&bob.key_id)
    .bind(bob.ed25519.verifying_key().as_bytes().as_slice())
    .bind(now)
    .execute(&seq_pool)
    .await
    .unwrap();

    // Pre-cache HOME_DID's DID document for S2S auth verification on sequencer.
    let parsed_home_doc: catbird_server::auth::DidDocument =
        serde_json::from_value(home_did_doc.clone()).expect("DidDocument");
    catbird_server::auth::cache_test_did_document(parsed_home_doc).await;

    // Build sequencer SimDsHooks so sequencer resolves Bob's PDS declaration -> HOME_DID
    // and knows its own service DID is SEQ_DID.
    let bob_did_for_seq = bob.device.did.clone();
    let seq_hooks = Arc::new(SimDsHooks {
        service_did: SEQ_DID.to_owned(),
        self_endpoint: "https://seq-archive.catbird.org".to_owned(),
        signing_key_pem: None,
        group_relay_hmac_secret: None,
        dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.36".parse().unwrap()])),
        http_transport: Arc::new(move |request: SimHttpRequest| {
            let home_doc = home_did_doc.clone();
            let bob_did = bob_did_for_seq.clone();
            Box::pin(async move {
                let path = request.url.path();
                if path == /* did-web-test */ "/.well-known/did.json" {
                    return Ok(::http::Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&home_doc).unwrap())
                        .unwrap());
                }
                if path.ends_with("/xrpc/com.atproto.repo.getRecord") {
                    let body = json!({
                        "uri": format!("at://{bob_did}/blue.catbird.chat.declaration/self"),
                        "value": {
                            "$type": "blue.catbird.chat.declaration",
                            "protocolVersion": "1",
                            "allowIncoming": "all",
                            "deliveryService": HOME_DID,
                            "createdAt": "2026-12-28T00:00:00Z",
                        }
                    });
                    return Ok(::http::Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&body).unwrap())
                        .unwrap());
                }
                let plc_doc = json!({
                    "id": bob_did,
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": "https://pds.catbird.org",
                    }],
                });
                Ok(::http::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(serde_json::to_vec(&plc_doc).unwrap())
                    .unwrap())
            })
        }),
        retain_application_ciphertext: false,
    });

    // Create channel on sequencer and join Bob via real invite link + OpenMLS Add commit!
    let (channel_id, a_prov, a_sig, mut a_grp) = scope_sim_ds(Arc::clone(&seq_hooks), async {
        let (channel_id, a_prov, a_sig, mut a_grp) =
            create_live_conversation(&seq_chat_router, "channel", &alice).await;
        join_member_via_invite_link(
            &seq_pool,
            &seq_chat_router,
            SEQ_DID,
            &alice,
            &a_prov,
            &a_sig,
            &mut a_grp,
            &bob,
            channel_id,
        )
        .await;
        (channel_id, a_prov, a_sig, a_grp)
    })
    .await;

    // Seed did_ds_mappings on sequencer so sequencer recognizes HOME_DID as Bob's authoritative home!
    sqlx::query(
        "INSERT INTO did_ds_mappings (actor_did, ds_did, resolved_at, expires_at) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (actor_did) DO UPDATE SET ds_did = EXCLUDED.ds_did, expires_at = EXCLUDED.expires_at",
    )
    .bind(&bob.device.did)
    .bind(HOME_DID)
    .bind(now)
    .bind(now + Duration::hours(1))
    .execute(&seq_pool)
    .await
    .unwrap();

    // Register Bob's remote membership on HOME_DID pointing to SEQ_DID!
    sqlx::query(
        "INSERT INTO chat.remote_group_memberships \
            (conversation_id, user_did, sequencer_did, status, evidence_seq, evidence_entry_id, updated_at) \
         VALUES ($1, $2, $3, 'active', 1, $4, $5)",
    )
    .bind(channel_id)
    .bind(&bob.device.did)
    .bind(SEQ_DID)
    .bind(Uuid::new_v4())
    .bind(now)
    .execute(&home_pool)
    .await
    .unwrap();

    // Wire HOME_DID's SimDsHooks so S2S POSTs to SEQ_DID hit the real `seq_relay_router`!
    let seq_hooks_for_home = Arc::clone(&seq_hooks);
    let home_hooks = Arc::new(SimDsHooks {
        service_did: HOME_DID.to_owned(),
        self_endpoint: "https://home-archive.catbird.org".to_owned(),
        signing_key_pem: Some(home_s2s_pem),
        group_relay_hmac_secret: None,
        dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.37".parse().unwrap()])),
        http_transport: Arc::new(move |request: SimHttpRequest| {
            let seq_doc = seq_did_doc.clone();
            let seq_router = seq_relay_router.clone();
            let seq_hooks = Arc::clone(&seq_hooks_for_home);
            Box::pin(async move {
                let path = request.url.path().to_owned();
                if path == /* did-web-test */ "/.well-known/did.json" {
                    return Ok(::http::Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(serde_json::to_vec(&seq_doc).unwrap())
                        .unwrap());
                }
                let mut builder = axum::http::Request::builder()
                    .method(request.method)
                    .uri(&path);
                for (name, value) in request.headers.iter() {
                    builder = builder.header(name, value);
                }
                let axum_req = builder.body(axum::body::Body::from(request.body)).unwrap();
                let resp = scope_sim_ds(seq_hooks, async move {
                    seq_router.oneshot(axum_req).await.unwrap()
                })
                .await;
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .unwrap();
                Ok(::http::Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(bytes.to_vec())
                    .unwrap())
            })
        }),
        retain_application_ciphertext: false,
    });

    // Bob calls ONLY his home DS (`home_chat_router`)!
    let query = format!(
        "actorDeviceId={}&conversationId={}&generation=0&archiveIndexerDid={}",
        bob.device.device_id, channel_id, INDEXER_DID
    );
    let (status, body) = scope_sim_ds(Arc::clone(&home_hooks), async {
        send_signed_get_with_pds(
            &home_chat_router,
            &bob,
            "blue.catbird.chat.getChannelArchiveToken",
            &query,
            Some("https://pds.catbird.org"),
        )
        .await
    })
    .await;
    assert_eq!(status, StatusCode::OK, "relayed archive token={body}");
    assert_eq!(body["sequencerDid"], SEQ_DID);
    assert_eq!(body["kid"], format!("{SEQ_DID}#mls-receipt-1"));
    assert_eq!(body["audience"], INDEXER_DID);

    let token = body["token"].as_str().expect("token");
    verify_archive_jwt(
        token,
        &seq_receipt_vk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        channel_id,
        0,
        &bob.device.did,
        bob.device.device_id,
    );
    // Confirm the remote home DS's receipt key CANNOT verify the token!
    let parts: Vec<&str> = token.split('.').collect();
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let sig = P256Signature::from_slice(&sig_bytes).unwrap();
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    assert!(
        home_receipt_vk
            .verify(signing_input.as_bytes(), &sig)
            .is_err(),
        "remote home DS must NEVER sign the channel archive token"
    );

    // Kick Bob on the sequencer via real OpenMLS Remove commit -> Bob's relayed request through HOME_DID is IMMEDIATELY refused!
    scope_sim_ds(Arc::clone(&seq_hooks), async {
        remove_member_leaf_via_commit(
            &seq_pool,
            &seq_chat_router,
            &alice,
            &a_prov,
            &a_sig,
            &mut a_grp,
            &bob,
            channel_id,
        )
        .await;
    })
    .await;

    let (status, body) = scope_sim_ds(Arc::clone(&home_hooks), async {
        send_signed_get_with_pds(
            &home_chat_router,
            &bob,
            "blue.catbird.chat.getChannelArchiveToken",
            &query,
            Some("https://pds.catbird.org"),
        )
        .await
    })
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "kicked relayed bob={body}");
    assert_eq!(body["error"], "AccessOutsideMembershipInterval");

    // Stage 2: removeParticipant policy transition on sequencer -> relayed request returns 403 AccessOutsideMembershipInterval!
    scope_sim_ds(Arc::clone(&seq_hooks), async {
        remove_participant_via_policy(
            &seq_pool,
            &seq_chat_router,
            &alice,
            &bob.device.did,
            channel_id,
        )
        .await;
    })
    .await;

    let (status, body) = scope_sim_ds(Arc::clone(&home_hooks), async {
        send_signed_get_with_pds(
            &home_chat_router,
            &bob,
            "blue.catbird.chat.getChannelArchiveToken",
            &query,
            Some("https://pds.catbird.org"),
        )
        .await
    })
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "removed-participant relayed bob={body}"
    );
    assert_eq!(body["error"], "AccessOutsideMembershipInterval");

    seq_pool.close().await;
    home_pool.close().await;
}
