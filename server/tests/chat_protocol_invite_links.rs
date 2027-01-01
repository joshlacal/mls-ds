//! Real-PostgreSQL integration & adversarial test suite for first-class group
//! invite links, off-coordinate join requests, generation-scoped `joinAdd`
//! recovery, `O7`/`I14` preview purges, kicked-member guards, relationship
//! policy enforcement, public `getInviteLinkPreview` CORS/rate-limiting, and
//! `D1` cross-home S2S federation relay.

mod common;
#[cfg(feature = "sim")]
#[path = "invite_links/remote_sequencer.rs"]
mod remote_sequencer;

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use openmls::prelude::{
    tls_codec::Serialize as TlsSerialize, BasicCredential, Capabilities, CredentialType,
    CredentialWithKey, KeyPackage, Lifetime, MlsMessageOut, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tower::ServiceExt;
use uuid::Uuid;

use catbird_server::{
    chat_protocol::{
        invite_link::{
            derive_invite_keys, encrypt_preview, invite_redeem_archive_commitment_for_coordinate,
            sign_link_proof, InvitePreviewPlaintext, LinkProofInput,
        },
        relationship_policy::{SimSourceFault, TransportError},
        snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
        test_support::{
            seed_clean_slate_application_fixture, sign_mutation_json_for_test,
            sign_reset_activation_for_test, CleanSlateApplicationFixture,
        },
        wire::{
            validate_key_package, KeyPackageValidationPolicy, MAX_KEY_PACKAGE_WIRE_BYTES,
            XWING_CIPHERSUITE,
        },
    },
    federation::{
        group_relay::{group_relay_router, GroupRelayState},
        resolver::{DsEndpoint, DsResolver, ValidatedRemoteDestination},
        FederationMode,
    },
    handlers::chat::ChatRuntime,
    storage::DbPool,
};
use common::{
    fresh_db::{fresh_fully_migrated_db, DisposableDatabase},
    http_acceptance as http,
};

const DEFAULT_DS_DID: &str = "did:web:chat.catbird.blue";

/// Serialize tests that mutate process-wide environment variables (`FEDERATION_MODE`, etc.).
static FED_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Identity {
    device: http::Device,
    ed25519: Ed25519SigningKey,
    key_id: String,
    auth_generation: i64,
}

impl Identity {
    async fn enroll(pool: &DbPool, status: &str) -> Self {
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
             VALUES ($1, $2, 'invite-test', $3, NULL, 1, chat.protocol_capabilities(), $4, $4)",
        )
        .bind(&did)
        .bind(device_id)
        .bind(status)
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

    async fn enroll_sibling(&self, pool: &DbPool) -> Self {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let ed25519 = Ed25519SigningKey::from_bytes(&seed);
        let pk = ed25519.verifying_key().to_bytes();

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
                (user_did, device_id, device_name, status, dpop_jkt, auth_generation, capabilities, created_at, updated_at) \
             VALUES ($1, $2, 'invite-sibling', 'active', NULL, 1, chat.protocol_capabilities(), $3, $3)",
        )
        .bind(&self.device.did)
        .bind(device_id)
        .bind(now)
        .execute(pool)
        .await
        .expect("sibling device");
        sqlx::query(
            "INSERT INTO chat.device_keys \
                (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
             VALUES ($1, $2, $3, $4, 1, $5)",
        )
        .bind(&self.device.did)
        .bind(device_id)
        .bind(&key_id)
        .bind(pk.as_slice())
        .bind(now)
        .execute(pool)
        .await
        .expect("sibling device_key");

        let device = http::Device {
            did: self.device.did.clone(),
            device_id,
            signing: self.device.signing.clone(),
            jwk: self.device.jwk.clone(),
            jkt: self.device.jkt.clone(),
        };
        http::register_read_key(device.device_id, &ed25519);
        Self {
            device,
            ed25519,
            key_id,
            auth_generation: 1,
        }
    }

    async fn from_fixture_party(
        did: &str,
        device_id: Uuid,
        key_id: &str,
        ed25519_seed: &[u8; 32],
    ) -> Self {
        let signing = http::random_p256();
        let jwk = http::public_jwk(&signing);
        let jkt = http::jwk_thumbprint(&jwk);
        let device = http::Device {
            did: did.to_owned(),
            device_id,
            signing,
            jwk,
            jkt,
        };
        http::cache_device_did(&device).await;
        http::register_read_key(
            device.device_id,
            &Ed25519SigningKey::from_bytes(ed25519_seed),
        );
        Self {
            device,
            ed25519: Ed25519SigningKey::from_bytes(ed25519_seed),
            key_id: key_id.to_owned(),
            auth_generation: 1,
        }
    }

    fn mint_key_package(&self, at: DateTime<Utc>, lifetime_hours: i64) -> MintedKeyPackage {
        let provider = openmls_libcrux_crypto::Provider::default();
        let signer = SignatureKeyPair::from_raw(
            XWING_CIPHERSUITE.signature_algorithm(),
            self.ed25519.to_bytes().to_vec(),
            self.ed25519.verifying_key().to_bytes().to_vec(),
        );
        signer.store(provider.storage()).expect("store signer");
        let credential = format!("{}#{}", self.device.did, self.device.device_id).into_bytes();
        let lifetime = Lifetime::init(
            (at - Duration::minutes(1)).timestamp() as u64,
            (at + Duration::hours(lifetime_hours)).timestamp() as u64,
        );
        let capabilities = Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[XWING_CIPHERSUITE]),
            Some(&[]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        );
        let kp = KeyPackage::builder()
            .key_package_lifetime(lifetime)
            .leaf_node_capabilities(capabilities)
            .build(
                XWING_CIPHERSUITE,
                &provider,
                &signer,
                CredentialWithKey {
                    credential: BasicCredential::new(credential.clone()).into(),
                    signature_key: self.ed25519.verifying_key().to_bytes().to_vec().into(),
                },
            )
            .expect("build key package")
            .key_package()
            .clone();
        let wrapper = MlsMessageOut::from(kp)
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
        let not_after = DateTime::from_timestamp(validated.not_after() as i64, 0).expect("ts");
        MintedKeyPackage {
            wrapper,
            sha256,
            kp_ref,
            not_after,
            init_key: validated.init_key().to_vec(),
        }
    }
}

struct MintedKeyPackage {
    wrapper: Vec<u8>,
    sha256: [u8; 32],
    kp_ref: [u8; 32],
    not_after: DateTime<Utc>,
    init_key: Vec<u8>,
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

    async fn insert_available_in_db(&self, pool: &DbPool, owner: &Identity, now: DateTime<Utc>) {
        sqlx::query(
            "INSERT INTO chat.key_packages \
                (key_package_ref, wrapper_bytes, wrapper_sha256, init_key, \
                 owner_did, owner_device_id, owner_key_id, owner_auth_generation, \
                 not_before, not_after, status, created_at, usage_scope) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'available', $11, 'recovery')",
        )
        .bind(self.kp_ref.as_slice())
        .bind(&self.wrapper)
        .bind(self.sha256.as_slice())
        .bind(&self.init_key)
        .bind(&owner.device.did)
        .bind(owner.device.device_id)
        .bind(&owner.key_id)
        .bind(owner.auth_generation)
        .bind(now - Duration::minutes(1))
        .bind(self.not_after)
        .bind(now)
        .execute(pool)
        .await
        .expect("insert available key package");
    }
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

struct CreatedLinkFixture {
    invite_link_id: Uuid,
    invite_secret: [u8; 32],
    response: Value,
}

#[allow(clippy::too_many_arguments)]
async fn create_invite_link_via_http(
    pool: &DbPool,
    router: &Router,
    admin: &Identity,
    conversation_id: Uuid,
    sequencer_did: &str,
    mode: &str,
    max_uses: Option<i64>,
    expires_at: Option<DateTime<Utc>>,
    allowed_dids: Option<Vec<String>>,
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
    let plaintext = InvitePreviewPlaintext {
        conversation_id,
        title: "Catbird Secret Group".to_owned(),
        description: Some("Private invite preview".to_owned()),
        inviter_handle: None,
    };
    let encrypted_preview = encrypt_preview(
        &derived.preview_key,
        &nonce,
        invite_link_id,
        sequencer_did,
        &plaintext,
    )
    .expect("encrypt preview");
    let preview_sha256: [u8; 32] = Sha256::digest(&encrypted_preview).into();
    let now = Utc::now();

    let mut body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkCreateBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-CREATE\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior,
        "next": next,
        "inviteLinkId": invite_link_id.hyphenated().to_string(),
        "invitePublicKey": STANDARD.encode(derived.public_key),
        "inviteKeyId": derived.invite_key_id,
        "mode": mode,
        "previewSha256": STANDARD.encode(preview_sha256),
        "previewNonce": STANDARD.encode(nonce),
        "signedAt": ts_ms(now),
    });
    if let Some(m) = max_uses {
        body["maxUses"] = json!(m);
    }
    if let Some(exp) = expires_at {
        body["expiresAt"] = json!(ts_ms(exp));
    }
    if let Some(dids) = allowed_dids {
        body["allowedDids"] = json!(dids);
    }
    if let Some(rep) = replace_invite_link_id {
        body["replaceInviteLinkId"] = json!(rep.hyphenated().to_string());
    }

    let signed_req = sign_mutation_json_for_test(&body, &admin.ed25519).expect("sign create");
    let req_payload = json!({
        "signedRequest": signed_req,
        "encryptedPreview": { "$bytes": STANDARD.encode(&encrypted_preview) },
    });
    let req = http::unsigned_json_request(
        &admin.device,
        "blue.catbird.chat.createInviteLink",
        serde_json::to_vec(&req_payload).unwrap(),
    );
    let (status, resp) = http::send(router.clone(), req).await;
    (status, resp, invite_link_id, invite_secret)
}

#[allow(clippy::too_many_arguments)]
async fn create_invite_link_ok(
    pool: &DbPool,
    router: &Router,
    admin: &Identity,
    conversation_id: Uuid,
    sequencer_did: &str,
    mode: &str,
    max_uses: Option<i64>,
    expires_at: Option<DateTime<Utc>>,
    allowed_dids: Option<Vec<String>>,
) -> CreatedLinkFixture {
    let (status, response, invite_link_id, invite_secret) = create_invite_link_via_http(
        pool,
        router,
        admin,
        conversation_id,
        sequencer_did,
        mode,
        max_uses,
        expires_at,
        allowed_dids,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "createInviteLink failed: {response}"
    );
    CreatedLinkFixture {
        invite_link_id,
        invite_secret,
        response,
    }
}

#[allow(clippy::too_many_arguments)]
async fn redeem_invite_link_via_http(
    router: &Router,
    redeemer: &Identity,
    conversation_id: Uuid,
    invite_link_id: Uuid,
    invite_secret: &[u8; 32],
    sequencer_did: &str,
    kp: &MintedKeyPackage,
    attach_inline_kp: bool,
    corrupt_link_proof: bool,
) -> (StatusCode, Value) {
    let derived = derive_invite_keys(invite_secret).expect("derive keys");
    let now = Utc::now();
    let signed_at_str = ts_ms(now);
    let recovery_request_id = Uuid::new_v4();
    let transition_id = Uuid::new_v4();
    let proof_input = LinkProofInput {
        actor_device_id: redeemer.device.device_id,
        actor_did: redeemer.device.did.clone(),
        conversation_id,
        invite_link_id,
        key_package_ref: kp.kp_ref,
        recovery_request_id,
        sequencer_did: sequencer_did.to_owned(),
        transition_id,
    };
    let mut link_proof =
        sign_link_proof(&derived.signing_seed, &proof_input).expect("sign link proof");
    if corrupt_link_proof {
        link_proof[0] ^= 0xFF;
    }
    let body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "sequencerDid": sequencer_did,
        "inviteLinkId": invite_link_id.hyphenated().to_string(),
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": redeemer.device.did,
        "actorDeviceId": redeemer.device.device_id.hyphenated().to_string(),
        "keyId": redeemer.key_id,
        "authGeneration": redeemer.auth_generation,
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "keyPackageRef": STANDARD.encode(kp.kp_ref),
        "linkProofSignature": STANDARD.encode(link_proof),
        "signedAt": signed_at_str,
    });
    let signed_req = sign_mutation_json_for_test(&body, &redeemer.ed25519).expect("sign redeem");
    let mut payload = json!({ "signedRequest": signed_req });
    if attach_inline_kp {
        payload["keyPackage"] = kp.artifact_json();
    }
    let req = http::unsigned_json_request(
        &redeemer.device,
        "blue.catbird.chat.redeemInviteLink",
        serde_json::to_vec(&payload).unwrap(),
    );
    http::send(router.clone(), req).await
}

async fn reset_group(pool: &DbPool, router: &Router, admin: &Identity, cid: Uuid) {
    let (_, prior_reset) = load_head_coord(pool, cid).await;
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
    assert_eq!(st, StatusCode::OK, "requestReset={rr_resp}");

    let (_, prior_act) = load_head_coord(pool, cid).await;
    let participant_rows: Vec<(
        String,
        String,
        String,
        Option<Uuid>,
        Option<String>,
        Option<Uuid>,
    )> = sqlx::query_as(
        "SELECT user_did, status, role, invitation_transition_id, created_by_did, created_by_device_id \
           FROM chat.participants WHERE conversation_id = $1 AND current_membership \
          ORDER BY convert_to(user_did, 'UTF8')",
    )
    .bind(cid)
    .fetch_all(pool)
    .await
    .unwrap();
    let participants: Vec<Value> = participant_rows
        .into_iter()
        .map(
            |(did, status, role, invitation, invited_by, invited_device)| {
                let mut value = json!({"userDid": did, "status": status, "role": role});
                if let Some(invitation) = invitation {
                    value["invitationProvenance"] = json!({
                        "invitationTransitionId": invitation,
                        "invitedByDid": invited_by,
                        "invitedByDeviceId": invited_device,
                    });
                }
                value
            },
        )
        .collect();
    let origin_seq: i64 = sqlx::query_scalar(
        "SELECT next_entry_seq FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(cid)
    .fetch_one(pool)
    .await
    .unwrap();
    let signed_act = sign_reset_activation_for_test(
        reset_req_id,
        &prior_act,
        json!(participants),
        origin_seq as u64,
        &admin.device.did,
        admin.device.device_id,
        &admin.key_id,
        admin.ed25519.to_bytes(),
    )
    .expect("sign activateReset");
    let (st, act_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": signed_act })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "activateReset={act_resp}");
}

async fn close_group(pool: &DbPool, router: &Router, admin: &Identity, cid: Uuid) {
    let mut others_to_remove: Vec<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.participants \
          WHERE conversation_id = $1 AND current_membership AND user_did <> $2 \
          ORDER BY convert_to(user_did, 'UTF8')",
    )
    .bind(cid)
    .bind(&admin.device.did)
    .fetch_all(pool)
    .await
    .unwrap();
    others_to_remove.sort();
    for other_did in others_to_remove {
        let (_, prior_rm) = load_head_coord(pool, cid).await;
        let rm_tid = Uuid::new_v4();
        let rm_body = json!({
            "$type": "blue.catbird.chat.defs#policyTransitionBody",
            "signatureDomain": "CATBIRD-CHAT-POLICY\u{0000}",
            "transitionId": rm_tid.hyphenated().to_string(),
            "idempotencyKey": rm_tid.hyphenated().to_string(),
            "actorDid": admin.device.did,
            "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
            "keyId": admin.key_id,
            "authGeneration": admin.auth_generation,
            "prior": prior_rm,
            "next": next_state_version_coord(&prior_rm),
            "participantChanges": [{
                "$type": "blue.catbird.chat.defs#removeParticipant",
                "userDid": other_did,
            }],
            "signedAt": ts_ms(Utc::now()),
        });
        let mut signed_rm = sign_mutation_json_for_test(&rm_body, &admin.ed25519).unwrap();
        signed_rm["$type"] = json!("blue.catbird.chat.defs#signedPolicyTransition");
        let (st, rm_resp) = http::send(
            router.clone(),
            http::unsigned_json_request(
                &admin.device,
                "blue.catbird.chat.submitTransition",
                serde_json::to_vec(&json!({ "signedRequest": signed_rm })).unwrap(),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "remove before close={rm_resp}");
    }
    let (_, prior_close) = load_head_coord(pool, cid).await;
    let mut retired = next_state_version_coord(&prior_close);
    retired["lifecycle"] = json!("superseded");
    let close_tid = Uuid::new_v4();
    let close_body = json!({
        "$type": "blue.catbird.chat.defs#conversationCloseBody",
        "signatureDomain": "CATBIRD-CHAT-CLOSE\u{0000}",
        "transitionId": close_tid.hyphenated().to_string(),
        "conversationKind": "group",
        "idempotencyKey": close_tid.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior_close,
        "retired": retired,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_close = sign_mutation_json_for_test(&close_body, &admin.ed25519).unwrap();
    let (st, close_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.closeConversation",
            serde_json::to_vec(&json!({ "signedRequest": signed_close })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "closeConversation={close_resp}");
}

async fn seed_group_env(
    db_prefix: &str,
) -> (
    DisposableDatabase,
    DbPool,
    Router,
    Arc<ChatRuntime>,
    CleanSlateApplicationFixture,
    Identity,
    Identity,
) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let db = fresh_fully_migrated_db(db_prefix).await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, DEFAULT_DS_DID, None)
        .await
        .expect("seed group fixture");
    let (router, runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), |rt| {
            rt.with_sim_allow_all_relationships()
                .expect("allow-all relationships")
        })
        .await;
    let admin = Identity::from_fixture_party(
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        &fixture.sender_ed25519_seed,
    )
    .await;
    let member = Identity::from_fixture_party(
        &fixture.recipient_did,
        fixture.recipient_device_id,
        &fixture.recipient_key_id,
        &fixture.recipient_ed25519_seed,
    )
    .await;
    sqlx::query("UPDATE chat.devices SET dpop_jkt = NULL WHERE user_did IN ($1, $2)")
        .bind(&admin.device.did)
        .bind(&member.device.did)
        .execute(&pool)
        .await
        .expect("clear jkt");
    (db, pool, router, runtime, fixture, admin, member)
}

// ============================================================================
// TEST 1: Full open invite-link lifecycle, preview privacy/CORS, I13 commitment,
//         DevicePendingApproval rejection, alreadyParticipant, revoke & O7 purge
// ============================================================================
#[tokio::test]
async fn invite_link_open_lifecycle_preview_and_i13_commitment() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("error")
        .with_test_writer()
        .try_init();
    let (_db, pool, router, _runtime, fixture, admin, member) =
        seed_group_env("chat_invite_links_").await;
    let cid = fixture.conversation_id;

    // 1. Non-admin member cannot create invite links -> 403 AdminRequired.
    let (status, resp, _, _) = create_invite_link_via_http(
        &pool,
        &router,
        &member,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        Some(Utc::now() + Duration::days(3)),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "resp={resp}");
    assert_eq!(resp["error"], "AdminRequired");

    // 2. Admin creates an open invite link.
    let link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(10),
        Some(Utc::now() + Duration::days(3)),
        None,
    )
    .await;
    assert_eq!(
        link.response["inviteLink"]["inviteLinkId"],
        link.invite_link_id.to_string()
    );
    assert_eq!(link.response["inviteLink"]["mode"], "open");
    assert_eq!(link.response["inviteLink"]["status"], "active");
    assert!(link.response["entry"]["sequencerReceipt"].is_object());

    // 3. listInviteLinks: Admin sees 1 active link; non-admin gets AdminRequired.
    let list_req = http::unsigned_get_request(
        &admin.device,
        "blue.catbird.chat.listInviteLinks",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, cid
        ),
    );
    let (st, list_val) = http::send(router.clone(), list_req).await;
    assert_eq!(st, StatusCode::OK, "list={list_val}");
    assert_eq!(list_val["links"].as_array().unwrap().len(), 1);

    let member_list_req = http::unsigned_get_request(
        &member.device,
        "blue.catbird.chat.listInviteLinks",
        &format!(
            "actorDeviceId={}&conversationId={}",
            member.device.device_id, cid
        ),
    );
    let (st, member_list_val) = http::send(router.clone(), member_list_req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "member list={member_list_val}");
    assert_eq!(member_list_val["error"], "AdminRequired");

    // 4. Public unauthenticated OPTIONS & GET getInviteLinkPreview: CORS `*`, zero DIDs/convoId/plaintext.
    let opt_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri(format!(
                    "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                    link.invite_link_id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        opt_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );

    let prev_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                    link.invite_link_id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prev_resp.status(), StatusCode::OK);
    assert_eq!(
        prev_resp
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
    assert_eq!(
        prev_resp.headers().get("cache-control").unwrap(),
        "no-store"
    );
    let prev_bytes = axum::body::to_bytes(prev_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let prev_text = String::from_utf8(prev_bytes.to_vec()).unwrap();
    assert!(
        !prev_text.contains("did:"),
        "preview leaked DID: {prev_text}"
    );
    assert!(
        !prev_text.contains(&cid.to_string()),
        "preview leaked conversationId: {prev_text}"
    );
    assert!(
        !prev_text.contains("Catbird Secret Group"),
        "preview leaked plaintext: {prev_text}"
    );
    let prev_json: Value = serde_json::from_str(&prev_text).unwrap();
    assert_eq!(prev_json["active"], true);
    assert_eq!(prev_json["mode"], "open");
    assert_eq!(prev_json["restrictedByAllowlist"], false);
    assert!(prev_json["encryptedPreview"]["$bytes"].is_string());
    assert!(prev_json["previewNonce"]["$bytes"].is_string());

    // Unknown UUID returns active=false, inactiveReason="unavailable".
    let unk_id = Uuid::new_v4();
    let (st, unk_json) = http::send(
        router.clone(),
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={unk_id}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(unk_json["active"], false);
    assert_eq!(unk_json["inactiveReason"], "unavailable");

    // 5. Device with status='pending_approval' is rejected with 403 DevicePendingApproval.
    let pending_user = Identity::enroll(&pool, "pending_approval").await;
    let pending_kp = pending_user.mint_key_package(Utc::now(), 24);
    let (st, pend_resp) = redeem_invite_link_via_http(
        &router,
        &pending_user,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &pending_kp,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "pending resp={pend_resp}");
    assert_eq!(pend_resp["error"], "DevicePendingApproval");

    // 6. Active outsider with invalid `sk_inv` proof gets InvalidLinkProof.
    let outsider = Identity::enroll(&pool, "active").await;
    let outsider_kp = outsider.mint_key_package(Utc::now(), 24 * 14);
    let (st, bad_proof) = redeem_invite_link_via_http(
        &router,
        &outsider,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &outsider_kp,
        true,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "bad proof={bad_proof}");
    assert_eq!(bad_proof["error"], "InvalidLinkProof");

    // 7. Valid open redemption with inline KeyPackage -> joinedAwaitingLeaf + I13 archiveCommitment check!
    let (st, redeem_resp) = redeem_invite_link_via_http(
        &router,
        &outsider,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &outsider_kp,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "redeem failed: {redeem_resp}");
    assert_eq!(redeem_resp["outcome"], "joinedAwaitingLeaf");
    assert_eq!(redeem_resp["recovery"]["recoveryKind"], "joinAdd");
    assert_eq!(redeem_resp["recovery"]["boundGeneration"], 0);
    assert_eq!(
        redeem_resp["recovery"]["inviteLinkId"],
        link.invite_link_id.to_string()
    );
    // Verify I13 `sequencerReceipt.archiveCommitment` matches `CATBIRD-CHAT-INVITE-REDEEM-COMMITMENT\0`.
    let (post_coord, _) = load_head_coord(&pool, cid).await;
    let redeem_entry_id =
        Uuid::parse_str(redeem_resp["entry"]["entryId"].as_str().unwrap()).unwrap();
    let request_digest_bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT request_digest FROM chat.entries WHERE conversation_id = $1 AND entry_id = $2",
    )
    .bind(cid)
    .bind(redeem_entry_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let request_digest: [u8; 32] = request_digest_bytes.try_into().expect("32-byte digest");
    let expected_commitment =
        invite_redeem_archive_commitment_for_coordinate(&request_digest, &post_coord);
    let receipt_commitment_b64 = redeem_resp["entry"]["sequencerReceipt"]["archiveCommitment"]
        ["$bytes"]
        .as_str()
        .expect("archiveCommitment on #inviteLinkRedemptionEntry receipt");
    assert_eq!(
        STANDARD.decode(receipt_commitment_b64).unwrap(),
        expected_commitment.to_vec()
    );

    // 8. Re-redeeming as an already-active participant -> alreadyParticipant no-op (no stateVersion/use_count bump).
    let sv_before = post_coord.state_version();
    let kp2 = outsider.mint_key_package(Utc::now(), 24);
    let (st, already_resp) = redeem_invite_link_via_http(
        &router,
        &outsider,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp2,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "alreadyParticipant={already_resp}");
    assert_eq!(already_resp["outcome"], "alreadyParticipant");
    assert_eq!(already_resp["conversationId"], cid.to_string());
    let (sv_after_coord, _) = load_head_coord(&pool, cid).await;
    assert_eq!(sv_after_coord.state_version(), sv_before);
    let use_count: i32 = sqlx::query_scalar(
        "SELECT use_count FROM chat.chat_invite_links WHERE invite_link_id = $1",
    )
    .bind(link.invite_link_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(use_count, 1);

    // 9. Admin revokes link -> O7 atomic purge of encrypted_preview + preview_nonce.
    let (_, prior) = load_head_coord(&pool, cid).await;
    let revoke_body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "inviteLinkId": link.invite_link_id.hyphenated().to_string(),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_revoke = sign_mutation_json_for_test(&revoke_body, &admin.ed25519).unwrap();
    let req = http::unsigned_json_request(
        &admin.device,
        "blue.catbird.chat.revokeInviteLink",
        serde_json::to_vec(&json!({ "signedRequest": signed_revoke })).unwrap(),
    );
    let (st, revoke_resp) = http::send(router.clone(), req).await;
    assert_eq!(st, StatusCode::OK, "revoke={revoke_resp}");
    assert!(revoke_resp["entry"]["sequencerReceipt"].is_object());
    assert!(revoke_resp["coordinates"]["stateVersion"].is_number());

    // Verify O7 DB invariant directly in PostgreSQL.
    let (db_status, db_preview, db_nonce): (String, Option<Vec<u8>>, Option<Vec<u8>>) =
        sqlx::query_as(
            "SELECT status, encrypted_preview, preview_nonce \
               FROM chat.chat_invite_links WHERE invite_link_id = $1",
        )
        .bind(link.invite_link_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(db_status, "revoked");
    assert!(
        db_preview.is_none(),
        "O7 violation: encrypted_preview not purged on revoke"
    );
    assert!(
        db_nonce.is_none(),
        "O7 violation: preview_nonce not purged on revoke"
    );

    // Preview now reports revoked; listInviteLinks hides revoked unless includeRevoked=true.
    let (st, prev_after) = http::send(
        router.clone(),
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                link.invite_link_id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(prev_after["active"], false);
    assert_eq!(prev_after["inactiveReason"], "revoked");

    let (st, active_list) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.listInviteLinks",
            &format!(
                "actorDeviceId={}&conversationId={}",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(active_list["links"].as_array().unwrap().len(), 0);

    let (st, full_list) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.listInviteLinks",
            &format!(
                "actorDeviceId={}&conversationId={}&includeRevoked=true",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(full_list["links"].as_array().unwrap().len(), 1);
    assert_eq!(full_list["links"][0]["status"], "revoked");

    // Double revoke -> InviteLinkAlreadyRevoked.
    let (_, prior2) = load_head_coord(&pool, cid).await;
    let revoke2_body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior2,
        "next": next_state_version_coord(&prior2),
        "inviteLinkId": link.invite_link_id.hyphenated().to_string(),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_r2 = sign_mutation_json_for_test(&revoke2_body, &admin.ed25519).unwrap();
    let (st, r2_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.revokeInviteLink",
            serde_json::to_vec(&json!({ "signedRequest": signed_r2 })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "double revoke={r2_resp}");
    assert_eq!(r2_resp["error"], "InviteLinkAlreadyRevoked");
}

// ============================================================================
// TEST 2: 5-way burst open redemptions + generation-scoped `joinAdd` survival
//         + O7 purge on `maxUses` exhaustion
// ============================================================================
#[tokio::test]
async fn five_way_burst_open_redemption_and_join_add_survival() {
    let (_db, pool, router, _runtime, fixture, admin, _member) =
        seed_group_env("chat_invite_links_").await;
    let cid = fixture.conversation_id;

    let link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        None,
    )
    .await;

    let mut joiners = Vec::new();
    for _ in 0..5 {
        let user = Identity::enroll(&pool, "active").await;
        let kp = user.mint_key_package(Utc::now(), 24 * 10);
        joiners.push((user, kp));
    }

    // Fire all 5 redemptions in parallel (true simultaneous burst!) to prove
    // zero `StaleCoordinates` conflicts under head locking + zero sibling supersession.
    let mut tasks = Vec::new();
    for (user, kp) in joiners {
        let r = router.clone();
        let link_id = link.invite_link_id;
        let secret = link.invite_secret;
        tasks.push(tokio::spawn(async move {
            redeem_invite_link_via_http(
                &r,
                &user,
                cid,
                link_id,
                &secret,
                DEFAULT_DS_DID,
                &kp,
                true,
                false,
            )
            .await
        }));
    }
    for (idx, task) in tasks.into_iter().enumerate() {
        let (st, resp) = task.await.expect("join burst task");
        assert_eq!(st, StatusCode::OK, "burst joiner {idx} failed: {resp}");
        assert_eq!(resp["outcome"], "joinedAwaitingLeaf");
    }

    // All 5 `joinAdd` rows MUST still be `open` (zero supersession by sibling stateVersion steps!).
    let open_join_adds: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.leaf_recovery_requests \
          WHERE conversation_id = $1 AND recovery_kind = 'joinAdd' AND status = 'open'",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        open_join_adds, 5,
        "sibling open redemptions must not supersede earlier joinAdd rows"
    );

    // 5th use exhausted the link and O7-purged its preview atomically.
    let (status, prev, nonce): (String, Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT status, encrypted_preview, preview_nonce \
           FROM chat.chat_invite_links WHERE invite_link_id = $1",
    )
    .bind(link.invite_link_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "exhausted");
    assert!(prev.is_none());
    assert!(nonce.is_none());

    // 6th outsider gets InviteLinkExhausted.
    let sixth = Identity::enroll(&pool, "active").await;
    let sixth_kp = sixth.mint_key_package(Utc::now(), 24);
    let (st, sixth_resp) = redeem_invite_link_via_http(
        &router,
        &sixth,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &sixth_kp,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "6th={sixth_resp}");
    assert_eq!(sixth_resp["error"], "InviteLinkExhausted");

    // Even after an intervening policy transition bumps stateVersion, all 5 `joinAdd` rows survive!
    let extra_member = Identity::enroll(&pool, "active").await;
    let (_, prior) = load_head_coord(&pool, cid).await;
    let policy_tid = Uuid::new_v4();
    let policy_body = json!({
        "$type": "blue.catbird.chat.defs#policyTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-POLICY\u{0000}",
        "transitionId": policy_tid.hyphenated().to_string(),
        "idempotencyKey": policy_tid.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#addParticipant",
            "userDid": extra_member.device.did,
            "role": "member",
            "status": "pending",
            "invitationProvenance": {
                "invitationTransitionId": policy_tid.hyphenated().to_string(),
                "invitedByDid": admin.device.did,
                "invitedByDeviceId": admin.device.device_id.hyphenated().to_string(),
            }
        }],
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed_pol = sign_mutation_json_for_test(&policy_body, &admin.ed25519).unwrap();
    signed_pol["$type"] = json!("blue.catbird.chat.defs#signedPolicyTransition");
    let (st, pol_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.submitTransition",
            serde_json::to_vec(&json!({ "signedRequest": signed_pol })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "policy transition={pol_resp}");

    let surviving_join_adds: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.leaf_recovery_requests \
          WHERE conversation_id = $1 AND recovery_kind = 'joinAdd' AND status = 'open'",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        surviving_join_adds, 5,
        "joinAdd rows must survive same-generation stateVersion transitions"
    );

    // Verify getConversationState.pendingLeafRecoveryRequests surfaces all 5 open
    // `joinAdd` items for active fulfillers (with `boundGeneration` and `inviteLinkId`)
    // even AFTER the intervening PolicyTransition bumped `stateVersion`!
    let (st, admin_state) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.getConversationState",
            &format!(
                "actorDeviceId={}&conversationId={}",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "getConversationState={admin_state}");
    let items = admin_state["pendingLeafRecoveryRequests"]
        .as_array()
        .expect("pendingLeafRecoveryRequests array");
    assert_eq!(
        items.len(),
        5,
        "all 5 joinAdd recoveries must remain visible to fulfillers across same-generation stateVersion bumps: {admin_state}"
    );
    for item in items {
        assert_eq!(item["recoveryKind"], "joinAdd");
        assert_eq!(item["boundGeneration"], 0);
        assert_eq!(item["inviteLinkId"], link.invite_link_id.to_string());
    }
}

// ============================================================================
// TEST 3: approvalRequired knocks, outsider coordinate-DoS defense,
//         sibling-device withdraw, reject (3-field tagged), approve (2-field),
//         getConversationState.pendingJoinRequestCount visibility, listOwnJoinRequests
// ============================================================================
#[tokio::test]
async fn approval_required_knocks_outsider_dos_defense_and_resolution() {
    let (_db, pool, router, _runtime, fixture, admin, member) =
        seed_group_env("chat_invite_links_").await;
    let cid = fixture.conversation_id;

    let link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "approvalRequired",
        Some(10),
        None,
        None,
    )
    .await;

    let (sv_before_coord, _) = load_head_coord(&pool, cid).await;
    let next_seq_before: i64 = sqlx::query_scalar(
        "SELECT next_entry_seq FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Outsider C knocks using a pre-uploaded KeyPackage (testing the non-inline KP path too!).
    let outsider_c = Identity::enroll(&pool, "active").await;
    let outsider_c_sibling = outsider_c.enroll_sibling(&pool).await;
    let kp_c = outsider_c.mint_key_package(Utc::now(), 24 * 10);
    kp_c.insert_available_in_db(&pool, &outsider_c, Utc::now())
        .await;

    let (st, knock_resp) = redeem_invite_link_via_http(
        &router,
        &outsider_c,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp_c,
        false,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "knock={knock_resp}");
    assert_eq!(knock_resp["outcome"], "joinRequested");
    let jr_c_id =
        Uuid::parse_str(knock_resp["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();

    // ZERO coordinate bump on outsider knock!
    let (sv_after_knock, _) = load_head_coord(&pool, cid).await;
    let next_seq_after: i64 = sqlx::query_scalar(
        "SELECT next_entry_seq FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        sv_after_knock.state_version(),
        sv_before_coord.state_version()
    );
    assert_eq!(next_seq_after, next_seq_before);

    // getConversationState shows pendingJoinRequestCount=1 ONLY for active admin, omitted for non-admin member.
    let (st, admin_state) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.getConversationState",
            &format!(
                "actorDeviceId={}&conversationId={}",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "admin state={admin_state}");
    assert_eq!(admin_state["pendingJoinRequestCount"], 1);

    let (st, member_state) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &member.device,
            "blue.catbird.chat.getConversationState",
            &format!(
                "actorDeviceId={}&conversationId={}",
                member.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "member state={member_state}");
    assert!(member_state.get("pendingJoinRequestCount").is_none());

    // listJoinRequests (admin) & listOwnJoinRequests (outsider C's sibling device).
    let (st, jr_list) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.listJoinRequests",
            &format!(
                "actorDeviceId={}&conversationId={}",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "listJoinRequests={jr_list}");
    assert_eq!(jr_list["requests"].as_array().unwrap().len(), 1);

    let (st, own_list) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &outsider_c_sibling.device,
            "blue.catbird.chat.listOwnJoinRequests",
            &format!("actorDeviceId={}", outsider_c_sibling.device.device_id),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "listOwnJoinRequests={own_list}");
    assert_eq!(own_list["requests"].as_array().unwrap().len(), 1);
    assert_eq!(own_list["requests"][0]["status"], "pending");

    // Duplicate knock by same requester -> JoinRequestAlreadyPending.
    let kp_c_dup = outsider_c.mint_key_package(Utc::now(), 24);
    let (st, dup_resp) = redeem_invite_link_via_http(
        &router,
        &outsider_c,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp_c_dup,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "dup={dup_resp}");
    assert_eq!(dup_resp["error"], "JoinRequestAlreadyPending");

    // Sibling device withdraws the pending join request -> off-coordinate, releases KP back to 'available'.
    let withdraw_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "sequencerDid": DEFAULT_DS_DID,
        "joinRequestId": jr_c_id.hyphenated().to_string(),
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": outsider_c_sibling.device.did,
        "actorDeviceId": outsider_c_sibling.device.device_id.hyphenated().to_string(),
        "keyId": outsider_c_sibling.key_id,
        "authGeneration": outsider_c_sibling.auth_generation,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_withdraw =
        sign_mutation_json_for_test(&withdraw_body, &outsider_c_sibling.ed25519).unwrap();
    let (st, wd_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &outsider_c_sibling.device,
            "blue.catbird.chat.withdrawJoinRequest",
            serde_json::to_vec(&json!({ "signedRequest": signed_withdraw })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "withdraw={wd_resp}");
    assert_eq!(wd_resp["joinRequest"]["status"], "withdrawn");
    let kp_status: String =
        sqlx::query_scalar("SELECT status FROM chat.key_packages WHERE key_package_ref = $1")
            .bind(kp_c.kp_ref.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kp_status, "available", "withdraw must release reserved KP");

    // Knock again -> Admin rejects using 3-field tagged signed wrapper -> off-coordinate!
    let kp_c2 = outsider_c.mint_key_package(Utc::now(), 24 * 10);
    let (st, knock2) = redeem_invite_link_via_http(
        &router,
        &outsider_c,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp_c2,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "knock2={knock2}");
    let jr_c2_id =
        Uuid::parse_str(knock2["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();
    let reject_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestRejectBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-REJECT\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "joinRequestId": jr_c2_id.hyphenated().to_string(),
        "decision": "reject",
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed_reject = sign_mutation_json_for_test(&reject_body, &admin.ed25519).unwrap();
    signed_reject["$type"] = json!("blue.catbird.chat.defs#signedJoinRequestReject");
    let (st, rej_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.resolveJoinRequest",
            serde_json::to_vec(&json!({ "signedRequest": signed_reject })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reject={rej_resp}");
    assert_eq!(rej_resp["joinRequest"]["status"], "rejected");
    assert!(rej_resp.get("coordinates").is_none());
    assert!(rej_resp.get("entry").is_none());
    let (sv_after_reject, _) = load_head_coord(&pool, cid).await;
    assert_eq!(
        sv_after_reject.state_version(),
        sv_before_coord.state_version(),
        "reject MUST NOT bump stateVersion"
    );

    // Outsider D knocks -> Admin approves (2-field wrapper) -> advances stateVersion + creates joinAdd recovery!
    let outsider_d = Identity::enroll(&pool, "active").await;
    let kp_d = outsider_d.mint_key_package(Utc::now(), 24 * 10);
    let (st, knock_d) = redeem_invite_link_via_http(
        &router,
        &outsider_d,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp_d,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "knock_d={knock_d}");
    let jr_d_id =
        Uuid::parse_str(knock_d["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();
    let digest_d_b64 = knock_d["joinRequest"]["redemptionDigest"]["$bytes"]
        .as_str()
        .expect("redemptionDigest");

    let (_, prior) = load_head_coord(&pool, cid).await;
    let approve_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "joinRequestId": jr_d_id.hyphenated().to_string(),
        "joinRequestDigest": digest_d_b64,
        "decision": "approve",
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_approve = sign_mutation_json_for_test(&approve_body, &admin.ed25519).unwrap();
    let (st, app_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.resolveJoinRequest",
            serde_json::to_vec(&json!({ "signedRequest": signed_approve })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve={app_resp}");
    assert_eq!(app_resp["joinRequest"]["status"], "approved");
    assert_eq!(app_resp["recovery"]["recoveryKind"], "joinAdd");
    assert_eq!(app_resp["recovery"]["joinRequestId"], jr_d_id.to_string());
    assert!(app_resp["entry"]["sequencerReceipt"].is_object());

    // listOwnJoinRequests?includeResolved=true shows resolved history for Outsider C.
    let (st, own_c_resolved) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &outsider_c.device,
            "blue.catbird.chat.listOwnJoinRequests",
            &format!(
                "actorDeviceId={}&includeResolved=true",
                outsider_c.device.device_id
            ),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "own_c_resolved={own_c_resolved}");
    assert_eq!(own_c_resolved["requests"].as_array().unwrap().len(), 2);

    // Verify closed `#joinRequestEvent` rows were emitted in `chat.events`.
    let jr_event_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM chat.events WHERE event_kind = 'joinRequest'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        jr_event_count >= 5,
        "expected requested/withdrawn/rejected/approved events, got {jr_event_count}"
    );
}

#[tokio::test]
async fn preview_expiry_cancels_pending_join_request_and_releases_key_package() {
    let (_db, pool, router, _runtime, fixture, admin, _) =
        seed_group_env("chat_invite_links_").await;
    let expires_at = Utc::now() + Duration::minutes(10);
    let link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        fixture.conversation_id,
        DEFAULT_DS_DID,
        "approvalRequired",
        None,
        Some(expires_at),
        None,
    )
    .await;
    let requester = Identity::enroll(&pool, "active").await;
    let package = requester.mint_key_package(Utc::now(), 24);
    let (status, response) = redeem_invite_link_via_http(
        &router,
        &requester,
        fixture.conversation_id,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &package,
        true,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["outcome"], "joinRequested");

    let clock = Arc::new(catbird_server::sim_hooks::ManualDsClock::new(
        expires_at + Duration::seconds(1),
    ));
    let (preview_router, _runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), |runtime| {
            runtime.with_clock(clock)
        })
        .await;
    let (status, preview) = http::send(
        preview_router,
        Request::builder()
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                link.invite_link_id
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["inactiveReason"], "expired");

    let (request_status, reserved, package_status): (String, bool, String) = sqlx::query_as(
        "SELECT r.status, r.key_package_reserved, p.status \
         FROM chat.chat_join_requests r \
         JOIN chat.key_packages p ON p.key_package_ref = r.key_package_ref \
         WHERE r.invite_link_id = $1",
    )
    .bind(link.invite_link_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(request_status, "linkRevoked");
    assert!(!reserved);
    assert_eq!(package_status, "available");
}

#[tokio::test]
async fn sweeper_cancels_join_requests_left_on_links_that_already_ended() {
    let (_db, pool, router, runtime, fixture, admin, _) =
        seed_group_env("chat_invite_links_").await;
    let mut links = Vec::new();
    for _ in 0..3 {
        let link = create_invite_link_ok(
            &pool,
            &router,
            &admin,
            fixture.conversation_id,
            DEFAULT_DS_DID,
            "approvalRequired",
            Some(5),
            None,
            None,
        )
        .await;
        let requester = Identity::enroll(&pool, "active").await;
        let package = requester.mint_key_package(Utc::now(), 24);
        let (status, response) = redeem_invite_link_via_http(
            &router,
            &requester,
            fixture.conversation_id,
            link.invite_link_id,
            &link.invite_secret,
            DEFAULT_DS_DID,
            &package,
            true,
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(response["outcome"], "joinRequested");
        links.push(link.invite_link_id);
    }
    let [rotated, exhausted, active] = links[..] else {
        unreachable!()
    };

    // The state automatic rotation and a final use leave behind: link ended, request pending.
    sqlx::query(
        "UPDATE chat.chat_invite_links \
            SET status = 'revoked', revoked_at = clock_timestamp(), \
                terminal_at = clock_timestamp(), revoked_by_did = $2, \
                revoked_seq = created_seq + 1, encrypted_preview = NULL, preview_nonce = NULL \
          WHERE invite_link_id = $1",
    )
    .bind(rotated)
    .bind(&admin.device.did)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.chat_invite_links \
            SET status = 'exhausted', use_count = max_uses, terminal_at = clock_timestamp(), \
                encrypted_preview = NULL, preview_nonce = NULL \
          WHERE invite_link_id = $1",
    )
    .bind(exhausted)
    .execute(&pool)
    .await
    .unwrap();

    let sweeper = tokio::spawn(catbird_server::handlers::chat::run_chat_expiry_sweeper(
        pool.clone(),
        runtime,
    ));
    let request_state = |link_id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (String, bool, String)>(
                "SELECT r.status, r.key_package_reserved, p.status \
                   FROM chat.chat_join_requests r \
                   JOIN chat.key_packages p ON p.key_package_ref = r.key_package_ref \
                  WHERE r.invite_link_id = $1",
            )
            .bind(link_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while request_state(rotated).await.0 == "pending"
            || request_state(exhausted).await.0 == "pending"
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("sweeper cancels both requests");
    sweeper.abort();

    for link_id in [rotated, exhausted] {
        assert_eq!(
            request_state(link_id).await,
            ("linkRevoked".to_owned(), false, "available".to_owned())
        );
    }
    let (status, reserved, _) = request_state(active).await;
    assert_eq!((status.as_str(), reserved), ("pending", true));
}

// ============================================================================
// TEST 4: Kicked-member guard (admin kick vs voluntary leave), allowlist,
//         max 10 active links + replaceInviteLinkId, preview IP rate limit,
//         and O7 purge across expiry, activateReset, and closeConversation
// ============================================================================
#[tokio::test]
async fn kicked_member_guard_allowlist_limit_rate_limit_and_o7_purges() {
    let db = fresh_fully_migrated_db("chat_invite_links_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, DEFAULT_DS_DID, None)
        .await
        .expect("seed group fixture");
    let (router, _runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), |rt| {
            rt.with_sim_allow_all_relationships()
                .expect("allow-all")
                .with_preview_rate_limit(3)
        })
        .await;
    let cid = fixture.conversation_id;
    let admin = Identity::from_fixture_party(
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        &fixture.sender_ed25519_seed,
    )
    .await;
    let member = Identity::from_fixture_party(
        &fixture.recipient_did,
        fixture.recipient_device_id,
        &fixture.recipient_key_id,
        &fixture.recipient_ed25519_seed,
    )
    .await;
    sqlx::query("UPDATE chat.devices SET dpop_jkt = NULL WHERE user_did IN ($1, $2)")
        .bind(&admin.device.did)
        .bind(&member.device.did)
        .execute(&pool)
        .await
        .unwrap();

    // 1. Preview per-IP rate limiter (configured to 3/min): 4th request returns 429 RateLimited + CORS `*`.
    let probe_id = Uuid::new_v4();
    for i in 0..4 {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={probe_id}"
                    ))
                    .extension(ConnectInfo(SocketAddr::from(([203, 0, 113, 42], 12345))))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "*"
        );
        if i < 3 {
            assert_eq!(resp.status(), StatusCode::OK);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(resp.headers().get("retry-after").is_some());
        }
    }

    // 2. Allowlist check (`allowedDids`).
    let allowed_user = Identity::enroll(&pool, "active").await;
    let disallowed_user = Identity::enroll(&pool, "active").await;
    let allowlist_link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        Some(vec![allowed_user.device.did.clone()]),
    )
    .await;
    let kp_dis = disallowed_user.mint_key_package(Utc::now(), 24);
    let (st, resp) = redeem_invite_link_via_http(
        &router,
        &disallowed_user,
        cid,
        allowlist_link.invite_link_id,
        &allowlist_link.invite_secret,
        DEFAULT_DS_DID,
        &kp_dis,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "disallowed={resp}");
    assert_eq!(resp["error"], "NotAllowedByInviteLink");

    let kp_all = allowed_user.mint_key_package(Utc::now(), 24);
    let (st, resp) = redeem_invite_link_via_http(
        &router,
        &allowed_user,
        cid,
        allowlist_link.invite_link_id,
        &allowlist_link.invite_secret,
        DEFAULT_DS_DID,
        &kp_all,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "allowed={resp}");

    // 3. Kicked-member guard:
    //    - Link L1 exists BEFORE `allowed_user` is kicked by admin `#policyEntry(removeParticipant)`.
    //    - After admin kick, redeeming pre-kick L1 fails with `RemovedFromConversation`.
    //    - Minting post-kick Link L2 succeeds and lets `allowed_user` rejoin!
    //    - Voluntary zero-leaf leave of `allowed_user` does NOT block re-redeeming L2!
    let pre_kick_link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        None,
    )
    .await;

    let (_, prior) = load_head_coord(&pool, cid).await;
    let rm_tid = Uuid::new_v4();
    let remove_body = json!({
        "$type": "blue.catbird.chat.defs#policyTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-POLICY\u{0000}",
        "transitionId": rm_tid.hyphenated().to_string(),
        "idempotencyKey": rm_tid.hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": allowed_user.device.did,
        }],
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed_rm = sign_mutation_json_for_test(&remove_body, &admin.ed25519).unwrap();
    signed_rm["$type"] = json!("blue.catbird.chat.defs#signedPolicyTransition");
    let (st, rm_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.submitTransition",
            serde_json::to_vec(&json!({ "signedRequest": signed_rm })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "admin kick={rm_resp}");

    let kp_kicked = allowed_user.mint_key_package(Utc::now(), 24);
    let (st, kicked_resp) = redeem_invite_link_via_http(
        &router,
        &allowed_user,
        cid,
        pre_kick_link.invite_link_id,
        &pre_kick_link.invite_secret,
        DEFAULT_DS_DID,
        &kp_kicked,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "kicked pre-kick={kicked_resp}");
    assert_eq!(kicked_resp["error"], "RemovedFromConversation");

    let post_kick_link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        None,
    )
    .await;
    let kp_rejoin = allowed_user.mint_key_package(Utc::now(), 24);
    let (st, rejoin_resp) = redeem_invite_link_via_http(
        &router,
        &allowed_user,
        cid,
        post_kick_link.invite_link_id,
        &post_kick_link.invite_secret,
        DEFAULT_DS_DID,
        &kp_rejoin,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "post-kick rejoin={rejoin_resp}");

    // Voluntary leave (`zeroLeafLeaveBody` since `allowed_user` has 0 active leaves):
    let (_, prior_leave) = load_head_coord(&pool, cid).await;
    let leave_tid = Uuid::new_v4();
    let leave_body = json!({
        "$type": "blue.catbird.chat.defs#zeroLeafLeaveBody",
        "signatureDomain": "CATBIRD-CHAT-LEAVE-ZERO-LEAF\u{0000}",
        "transitionId": leave_tid.hyphenated().to_string(),
        "idempotencyKey": leave_tid.hyphenated().to_string(),
        "actorDid": allowed_user.device.did,
        "actorDeviceId": allowed_user.device.device_id.hyphenated().to_string(),
        "keyId": allowed_user.key_id,
        "authGeneration": allowed_user.auth_generation,
        "prior": prior_leave,
        "next": next_state_version_coord(&prior_leave),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_leave = sign_mutation_json_for_test(&leave_body, &allowed_user.ed25519).unwrap();
    let (st, lv_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &allowed_user.device,
            "blue.catbird.chat.requestLeave",
            serde_json::to_vec(&json!({ "signedRequest": signed_leave })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "voluntary zeroLeafLeave={lv_resp}");

    // Voluntary leave MUST NOT block re-redeeming `post_kick_link` (which predates the leave)!
    let kp_vol = allowed_user.mint_key_package(Utc::now(), 24);
    let (st, vol_rejoin) = redeem_invite_link_via_http(
        &router,
        &allowed_user,
        cid,
        post_kick_link.invite_link_id,
        &post_kick_link.invite_secret,
        DEFAULT_DS_DID,
        &kp_vol,
        true,
        false,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "voluntary leave must not trigger kicked guard: {vol_rejoin}"
    );

    // 4. Max 10 active links + `replaceInviteLinkId` atomic rotation.
    // Currently 3 active links (`allowlist_link`, `pre_kick_link`, `post_kick_link`).
    let mut created_ids = vec![
        allowlist_link.invite_link_id,
        pre_kick_link.invite_link_id,
        post_kick_link.invite_link_id,
    ];
    for _ in 0..7 {
        let l = create_invite_link_ok(
            &pool,
            &router,
            &admin,
            cid,
            DEFAULT_DS_DID,
            "open",
            None,
            None,
            None,
        )
        .await;
        created_ids.push(l.invite_link_id);
    }
    // 11th active link -> InviteLinkLimitReached.
    let (st, limit_resp, _, _) = create_invite_link_via_http(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        None,
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "11th={limit_resp}");
    assert_eq!(limit_resp["error"], "InviteLinkLimitReached");

    // `replaceInviteLinkId` at cap (10) succeeds and O7-purges the replaced link!
    let victim_id = created_ids[0];
    let (st, rep_resp, new_id, _) = create_invite_link_via_http(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        None,
        Some(Utc::now() + Duration::seconds(2)),
        None,
        Some(victim_id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "replace at cap={rep_resp}");
    let (victim_status, victim_prev, victim_replaced_by): (String, Option<Vec<u8>>, Option<Uuid>) =
        sqlx::query_as(
            "SELECT status, encrypted_preview, replaced_by_invite_link_id \
               FROM chat.chat_invite_links WHERE invite_link_id = $1",
        )
        .bind(victim_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(victim_status, "revoked");
    assert!(victim_prev.is_none());
    assert_eq!(victim_replaced_by, Some(new_id));

    // 5. O7 purge on observed expiry: wait for `new_id` (2s TTL) to naturally expire,
    //    then inspect via public preview!
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    let (st, exp_prev) = http::send(
        router.clone(),
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={new_id}"
            ))
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 10], 12345))))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exp_prev["active"], false);
    assert_eq!(exp_prev["inactiveReason"], "expired");
    let (exp_status, exp_blob, exp_nonce): (String, Option<Vec<u8>>, Option<Vec<u8>>) =
        sqlx::query_as(
            "SELECT status, encrypted_preview, preview_nonce \
               FROM chat.chat_invite_links WHERE invite_link_id = $1",
        )
        .bind(new_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(exp_status, "expired");
    assert!(exp_blob.is_none());
    assert!(exp_nonce.is_none());

    // 6. O7 purge on `activateReset`: requestReset + activateReset supersedes ALL active links!
    reset_group(&pool, &router, &admin, cid).await;

    let remaining_active_after_reset: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.chat_invite_links \
          WHERE conversation_id = $1 AND (status = 'active' OR encrypted_preview IS NOT NULL)",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_active_after_reset, 0,
        "O7 violation: activateReset must supersede all active invite links and purge previews"
    );

    // 7. Create one link in the post-reset generation, remove the other
    //    zero-leaf participants so `admin` is sole active admin (required for
    //    group `closeConversation`), then call `closeConversation` -> O7 full
    //    wipe + `unavailable` preview!
    let gen2_link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        None,
        None,
        None,
    )
    .await;
    close_group(&pool, &router, &admin, cid).await;

    let remaining_links_after_close: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chat.chat_invite_links WHERE conversation_id = $1",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        remaining_links_after_close, 0,
        "closeConversation must wipe invite links"
    );

    let (st, closed_prev) = http::send(
        router.clone(),
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                gen2_link.invite_link_id
            ))
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 11], 12345))))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(closed_prev["active"], false);
    assert_eq!(
        closed_prev["inactiveReason"], "unavailable",
        "closed conversation link preview must be indistinguishable from unknown UUID"
    );
}

// ============================================================================
// TEST 5: Relationship authority fail-closed (`RelationshipPolicyUnavailable`)
// ============================================================================
#[tokio::test]
async fn relationship_authority_fail_closed_on_redeem() {
    let db = fresh_fully_migrated_db("chat_invite_links_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, DEFAULT_DS_DID, None)
        .await
        .expect("seed group fixture");
    let cid = fixture.conversation_id;

    let admin = Identity::from_fixture_party(
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        &fixture.sender_ed25519_seed,
    )
    .await;
    sqlx::query("UPDATE chat.devices SET dpop_jkt = NULL WHERE user_did = $1")
        .bind(&admin.device.did)
        .execute(&pool)
        .await
        .unwrap();

    // Create link with allow-all authority first.
    let router_ok = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;
    let link = create_invite_link_ok(
        &pool,
        &router_ok,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        None,
    )
    .await;

    // Now test redemption through a router whose relationship authority returns transient outage.
    let fault = SimSourceFault::default();
    *fault.lock().unwrap() = Some(Err(TransportError::Network));
    let router_faulty = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_faulty_relationships(fault.clone()).unwrap()
    })
    .await;
    let outsider = Identity::enroll(&pool, "active").await;
    let kp = outsider.mint_key_package(Utc::now(), 24);
    let (st, resp) = redeem_invite_link_via_http(
        &router_faulty,
        &outsider,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "faulty rel={resp}");
    assert_eq!(resp["error"], "RelationshipPolicyUnavailable");

    // Once outage clears, redemption succeeds!
    *fault.lock().unwrap() = None;
    let (st, resp2) = redeem_invite_link_via_http(
        &router_faulty,
        &outsider,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "recovered rel={resp2}");
    assert_eq!(resp2["outcome"], "joinedAwaitingLeaf");
}

#[cfg(feature = "sim")]
async fn wait_for_remote_admin_invite_event(
    pool: &DbPool,
    request_id: Uuid,
    admin_did: &str,
    kind: &str,
) {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let present: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM chat.remote_join_request_admin_receipts \
                    WHERE join_request_id = $1 AND admin_did = $2 AND event_kind = $3) \
                 AND EXISTS(SELECT 1 FROM chat.events e JOIN chat.event_recipients r USING (event_position) \
                    WHERE e.event_kind = 'joinRequest' AND r.user_did = $2 \
                      AND convert_from(e.payload_bytes, 'UTF8')::jsonb ->> 'joinRequestId' = $1::text \
                      AND convert_from(e.payload_bytes, 'UTF8')::jsonb ->> 'kind' = $3)",
            )
            .bind(request_id).bind(admin_did).bind(kind).fetch_one(pool).await.unwrap();
            if present {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the remote admin's home persisted and emitted the request event");
}

#[cfg(feature = "sim")]
async fn set_remote_admin_fixture(pool: &DbPool, conversation_id: Uuid, did: &str, role: &str) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE chat.participants SET role = $3 WHERE conversation_id = $1 AND user_did = $2 AND current_membership")
        .bind(conversation_id).bind(did).bind(role).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

// ============================================================================
// TEST 6: `D1` Cross-Home S2S Relay End-to-End (two live `mls-ds` servers)
//         - Open redemption: `ds_b` -> `ds_a` -> installs `remote_group_memberships`
//         - Approval redemption: `ds_b` -> `ds_a` -> `remote_join_requests` ->
//           `listOwnJoinRequests` -> `resolveJoinRequest(approve)` on `ds_a` ->
//           S2S `deliverJoinRequestEvent` back to `ds_b` -> updates status + installs membership
//         - Cross-home `withdrawJoinRequest` on `ds_b` -> relays to `ds_a`
// ============================================================================
#[cfg(feature = "sim")]
#[tokio::test]
async fn d1_cross_home_s2s_relay_end_to_end() {
    use catbird_server::{
        auth::AuthMiddleware,
        federation::{outbound::OutboundClient, queue::OutboundQueue},
        sim_hooks::{scope_sim_ds, SimDsHooks, SimHttpRequest},
    };
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex as StdMutex, OnceLock,
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn")
        .with_test_writer()
        .try_init();
    let _env_guard = FED_ENV_LOCK.lock().await;
    let ds_a_did = "did:web:ds-a.invite.example.com";
    let ds_b_did = "did:web:ds-b.invite.example.com";
    let host_a = "ds-a.invite.example.com";
    let host_b = "ds-b.invite.example.com";
    let url_a = format!("https://{host_a}");
    let url_b = format!("https://{host_b}");
    let s2s_secret = "invite-links-d1-test-hmac-secret";
    std::env::set_var("FEDERATION_MODE", "open_intelligent");
    std::env::set_var("FEDERATION_GROUP_RELAY_HMAC_SECRET", s2s_secret);
    assert!(FederationMode::effective().allows_remote_traffic());

    let db_a = fresh_fully_migrated_db("chat_invite_links_").await;
    let pool_a = db_a.connect(8).await;
    http::ensure_fence(&pool_a).await;

    let db_b = fresh_fully_migrated_db("chat_invite_links_").await;
    let pool_b = db_b.connect(8).await;
    http::ensure_fence(&pool_b).await;

    // Seed group on `ds_a` (sequencer).
    let fixture_a = seed_clean_slate_application_fixture(&pool_a, false, ds_a_did, None)
        .await
        .expect("seed ds_a group");
    let cid = fixture_a.conversation_id;
    let admin_a = Identity::from_fixture_party(
        &fixture_a.sender_did,
        fixture_a.sender_device_id,
        &fixture_a.sender_key_id,
        &fixture_a.sender_ed25519_seed,
    )
    .await;
    sqlx::query("UPDATE chat.devices SET dpop_jkt = NULL WHERE user_did = $1")
        .bind(&admin_a.device.did)
        .execute(&pool_a)
        .await
        .unwrap();

    // Enroll Bob, Carol, Dave on `ds_b` (foreign home DS).
    let bob = Identity::enroll(&pool_b, "active").await;
    let carol = Identity::enroll(&pool_b, "active").await;
    let dave = Identity::enroll(&pool_b, "active").await;

    let mut user_homes: BTreeMap<String, (String, String)> = BTreeMap::new();
    user_homes.insert(
        admin_a.device.did.clone(),
        (ds_a_did.to_owned(), url_a.clone()),
    );
    user_homes.insert(bob.device.did.clone(), (ds_b_did.to_owned(), url_b.clone()));
    user_homes.insert(
        carol.device.did.clone(),
        (ds_b_did.to_owned(), url_b.clone()),
    );
    user_homes.insert(
        dave.device.did.clone(),
        (ds_b_did.to_owned(), url_b.clone()),
    );
    let user_homes = Arc::new(user_homes);

    let fake_addr: std::net::SocketAddr = "93.184.216.36:443".parse().unwrap();
    let make_resolver = |pool: DbPool, self_did: &str, self_url: &str| {
        let ds_a_url = url_a.clone();
        let ds_b_url = url_b.clone();
        let uh = Arc::clone(&user_homes);
        DsResolver::new(
            pool,
            reqwest::Client::new(),
            self_did.to_owned(),
            self_url.to_owned(),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |target: &str| {
            let url_str = if target == ds_a_did || target == ds_a_url {
                ds_a_url.clone()
            } else if target == ds_b_did || target == ds_b_url {
                ds_b_url.clone()
            } else {
                return None;
            };
            let url = url::Url::parse(&url_str).unwrap();
            let host = url.host_str().unwrap().to_owned();
            Some(Box::pin(async move {
                Ok(ValidatedRemoteDestination {
                    url,
                    host,
                    addrs: vec![fake_addr],
                })
            }))
        }))
        .with_user_did_resolver_hook(Arc::new(move |did: &str| {
            uh.get(did).map(|(ds_did, ep)| {
                Ok(DsEndpoint {
                    did: ds_did.clone(),
                    endpoint: ep.clone(),
                    supported_cipher_suites: None,
                    federation_capabilities: None,
                })
            })
        }))
    };

    type RoutedTarget = (Router, Arc<SimDsHooks>);
    let router_a_cell: Arc<OnceLock<RoutedTarget>> = Arc::new(OnceLock::new());
    let router_b_cell: Arc<OnceLock<RoutedTarget>> = Arc::new(OnceLock::new());
    let hold_approval = Arc::new(AtomicBool::new(false));
    let held_attempts = Arc::new(AtomicUsize::new(0));
    let held_revocation = Arc::new(StdMutex::new(None::<Uuid>));
    let revocation_attempted = Arc::new(AtomicBool::new(false));

    let make_hooks = |self_did: &'static str,
                      self_url: String,
                      a_cell: Arc<OnceLock<RoutedTarget>>,
                      b_cell: Arc<OnceLock<RoutedTarget>>| {
        let hold_approval = Arc::clone(&hold_approval);
        let held_attempts = Arc::clone(&held_attempts);
        let held_revocation = Arc::clone(&held_revocation);
        let revocation_attempted = Arc::clone(&revocation_attempted);
        Arc::new(SimDsHooks {
            service_did: self_did.to_owned(),
            self_endpoint: self_url,
            signing_key_pem: None,
            group_relay_hmac_secret: Some(s2s_secret.to_owned()),
            http_transport: Arc::new(move |request: SimHttpRequest| {
                let a_cell = Arc::clone(&a_cell);
                let b_cell = Arc::clone(&b_cell);
                let hold_approval = Arc::clone(&hold_approval);
                let held_attempts = Arc::clone(&held_attempts);
                let held_revocation = Arc::clone(&held_revocation);
                let revocation_attempted = Arc::clone(&revocation_attempted);
                Box::pin(async move {
                    if request.url.path() == catbird_server::identity::DID_WEB_WELL_KNOWN_PATH {
                        let host = request.url.host_str().unwrap_or_default();
                        let document = remote_sequencer::sequencer_did_document(
                            &format!("did:web:{host}"),
                            host,
                        );
                        return ::http::Response::builder()
                            .status(StatusCode::OK)
                            .body(serde_json::to_vec(&document).unwrap())
                            .map_err(|error| error.to_string());
                    }
                    if request.url.path().ends_with("deliverJoinRequestEvent") {
                        let held_request_id = *held_revocation.lock().unwrap();
                        if held_request_id.is_some_and(|id| {
                            serde_json::from_slice::<Value>(&request.body).is_ok_and(|body| {
                                body["kind"] == "linkRevoked"
                                    && body["joinRequestId"]
                                        .as_str()
                                        .and_then(|id| Uuid::parse_str(id).ok())
                                        == Some(id)
                            })
                        }) {
                            revocation_attempted.store(true, Ordering::SeqCst);
                            return ::http::Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(br#"{"error":"InternalServerError"}"#.to_vec())
                                .map_err(|error| error.to_string());
                        }
                    }
                    if hold_approval.load(Ordering::SeqCst)
                        && request.url.path().ends_with("deliverJoinRequestEvent")
                        && serde_json::from_slice::<Value>(&request.body)
                            .is_ok_and(|body| body["kind"] == "approved")
                    {
                        held_attempts.fetch_add(1, Ordering::SeqCst);
                        return ::http::Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(br#"{"error":"JoinRequestNotFound"}"#.to_vec())
                            .map_err(|error| error.to_string());
                    }
                    let (target_router, target_hooks) = match request.url.host_str() {
                        Some(h) if h == host_a => a_cell.get().cloned().ok_or("router_a unset")?,
                        Some(h) if h == host_b => b_cell.get().cloned().ok_or("router_b unset")?,
                        other => return Err(format!("unexpected host {other:?}")),
                    };
                    let uri = match request.url.query() {
                        Some(q) => format!("{}?{q}", request.url.path()),
                        None => request.url.path().to_owned(),
                    };
                    let mut relayed = axum::http::Request::new(Body::from(request.body));
                    *relayed.method_mut() = request.method;
                    *relayed.uri_mut() = uri.parse().map_err(|e| format!("uri: {e}"))?;
                    *relayed.headers_mut() = request.headers;
                    let (parts, body) = scope_sim_ds(target_hooks, async move {
                        target_router
                            .oneshot(relayed)
                            .await
                            .map_err(|e| format!("oneshot: {e}"))
                    })
                    .await?
                    .into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX)
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut resp = ::http::Response::builder().status(parts.status);
                    for (k, v) in parts.headers.iter() {
                        resp = resp.header(k, v);
                    }
                    resp.body(body.to_vec()).map_err(|e| e.to_string())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.36".parse().unwrap()])),
            retain_application_ciphertext: false,
        })
    };

    let hooks_a = make_hooks(
        ds_a_did,
        url_a.clone(),
        Arc::clone(&router_a_cell),
        Arc::clone(&router_b_cell),
    );
    let hooks_b = make_hooks(
        ds_b_did,
        url_b.clone(),
        Arc::clone(&router_a_cell),
        Arc::clone(&router_b_cell),
    );

    let resolver_a = Arc::new(make_resolver(pool_a.clone(), ds_a_did, &url_a));
    let resolver_b = Arc::new(make_resolver(pool_b.clone(), ds_b_did, &url_b));

    let (chat_a, rt_a) = scope_sim_ds(Arc::clone(&hooks_a), async {
        http::router_and_runtime_for_authenticated_acceptance_with(pool_a.clone(), |rt| {
            rt.with_sim_allow_all_relationships()
                .unwrap()
                .with_i13_receipt_signer(http::proof_i13_signer_for(ds_a_did))
                .with_resolver(Arc::clone(&resolver_a))
                .with_sim_hooks(Arc::clone(&hooks_a))
        })
        .await
    })
    .await;
    let relay_state_a = GroupRelayState::for_test(
        pool_a.clone(),
        ds_a_did.to_owned(),
        s2s_secret.as_bytes(),
        Some(Arc::new(http::proof_i13_signer_for(ds_a_did))),
    )
    .with_chat_runtime(Arc::clone(&rt_a))
    .with_sim_hooks(Arc::clone(&hooks_a));
    let app_a = chat_a.clone().merge(group_relay_router(relay_state_a));
    let _ = router_a_cell.set((app_a.clone(), Arc::clone(&hooks_a)));

    let (chat_b, rt_b) = scope_sim_ds(Arc::clone(&hooks_b), async {
        http::router_and_runtime_for_authenticated_acceptance_with(pool_b.clone(), |rt| {
            rt.with_sim_allow_all_relationships()
                .unwrap()
                .with_i13_receipt_signer(http::proof_i13_signer_for(ds_b_did))
                .with_resolver(Arc::clone(&resolver_b))
                .with_sim_hooks(Arc::clone(&hooks_b))
        })
        .await
    })
    .await;
    let relay_state_b = GroupRelayState::for_test(
        pool_b.clone(),
        ds_b_did.to_owned(),
        s2s_secret.as_bytes(),
        Some(Arc::new(http::proof_i13_signer_for(ds_b_did))),
    )
    .with_chat_runtime(Arc::clone(&rt_b))
    .with_sim_hooks(Arc::clone(&hooks_b));
    let app_b = chat_b.clone().merge(group_relay_router(relay_state_b));
    let _ = router_b_cell.set((app_b.clone(), Arc::clone(&hooks_b)));

    // 1. Admin on `ds_a` creates BOTH an open link and an approvalRequired link.
    let open_link = scope_sim_ds(Arc::clone(&hooks_a), async {
        create_invite_link_ok(
            &pool_a,
            &chat_a,
            &admin_a,
            cid,
            ds_a_did,
            "open",
            Some(10),
            None,
            None,
        )
        .await
    })
    .await;
    let approval_link = scope_sim_ds(Arc::clone(&hooks_a), async {
        create_invite_link_ok(
            &pool_a,
            &chat_a,
            &admin_a,
            cid,
            ds_a_did,
            "approvalRequired",
            Some(10),
            None,
            None,
        )
        .await
    })
    .await;

    // 2. Bob (homed on `ds_b`) redeems the OPEN link on HIS OWN HOME DS (`chat_b`)!
    let kp_bob = bob.mint_key_package(Utc::now(), 24 * 7);
    let (st, bob_resp) = scope_sim_ds(Arc::clone(&hooks_b), async {
        redeem_invite_link_via_http(
            &chat_b,
            &bob,
            cid,
            open_link.invite_link_id,
            &open_link.invite_secret,
            ds_a_did,
            &kp_bob,
            true,
            false,
        )
        .await
    })
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "D1 open redeem via ds_b failed: {bob_resp}"
    );
    assert_eq!(bob_resp["outcome"], "joinedAwaitingLeaf");

    // Verify `ds_b` atomically installed `chat.remote_group_memberships` for Bob!
    let bob_membership: Option<(String, String)> = sqlx::query_as(
        "SELECT sequencer_did, status FROM chat.remote_group_memberships \
          WHERE conversation_id = $1 AND user_did = $2",
    )
    .bind(cid)
    .bind(&bob.device.did)
    .fetch_optional(&pool_b)
    .await
    .unwrap();
    assert_eq!(
        bob_membership,
        Some((ds_a_did.to_owned(), "active".to_owned())),
        "D1 home DS must install remote_group_memberships immediately on open join"
    );

    // Verify `ds_a` recorded Bob with `ds_did = ds_b_did` and active membership!
    let bob_on_a: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT status, ds_did FROM chat.participants \
          WHERE conversation_id = $1 AND user_did = $2 AND current_membership",
    )
    .bind(cid)
    .bind(&bob.device.did)
    .fetch_optional(&pool_a)
    .await
    .unwrap();
    assert_eq!(
        bob_on_a,
        Some(("active".to_owned(), Some(ds_b_did.to_owned())))
    );

    // Model an existing admin homed on B. The memberships installed by the
    // real join above are retained, with the sequencer-side role adjusted only
    // in this disposable fixture.
    set_remote_admin_fixture(&pool_a, cid, &bob.device.did, "admin").await;

    // 3. Carol (homed on `ds_b`) knocks on the APPROVAL link via `chat_b`!
    let kp_carol = carol.mint_key_package(Utc::now(), 24 * 7);
    let (st, carol_resp) = scope_sim_ds(Arc::clone(&hooks_b), async {
        redeem_invite_link_via_http(
            &chat_b,
            &carol,
            cid,
            approval_link.invite_link_id,
            &approval_link.invite_secret,
            ds_a_did,
            &kp_carol,
            true,
            false,
        )
        .await
    })
    .await;
    assert_eq!(st, StatusCode::OK, "D1 knock via ds_b failed: {carol_resp}");
    assert_eq!(carol_resp["outcome"], "joinRequested");
    let jr_carol_id =
        Uuid::parse_str(carol_resp["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();
    wait_for_remote_admin_invite_event(&pool_b, jr_carol_id, &bob.device.did, "requested").await;
    let carol_digest_b64 = carol_resp["joinRequest"]["redemptionDigest"]["$bytes"]
        .as_str()
        .unwrap()
        .to_owned();

    // Carol sees her pending remote knock via `listOwnJoinRequests` on `ds_b`!
    let (st, carol_own) = scope_sim_ds(Arc::clone(&hooks_b), async {
        http::send(
            chat_b.clone(),
            http::unsigned_get_request(
                &carol.device,
                "blue.catbird.chat.listOwnJoinRequests",
                &format!("actorDeviceId={}", carol.device.device_id),
            ),
        )
        .await
    })
    .await;
    assert_eq!(st, StatusCode::OK, "carol own={carol_own}");
    assert_eq!(carol_own["requests"].as_array().unwrap().len(), 1);
    assert_eq!(carol_own["requests"][0]["sequencerDid"], ds_a_did);
    assert_eq!(carol_own["requests"][0]["status"], "pending");

    // Admin on `ds_a` approves Carol's knock -> triggers S2S `deliverJoinRequestEvent(approved)` to `ds_b`!
    let (_, prior_a) = load_head_coord(&pool_a, cid).await;
    let approve_carol_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "joinRequestId": jr_carol_id.hyphenated().to_string(),
        "joinRequestDigest": carol_digest_b64,
        "decision": "approve",
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin_a.device.did,
        "actorDeviceId": admin_a.device.device_id.hyphenated().to_string(),
        "keyId": admin_a.key_id,
        "authGeneration": admin_a.auth_generation,
        "prior": prior_a,
        "next": next_state_version_coord(&prior_a),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_app_carol =
        sign_mutation_json_for_test(&approve_carol_body, &admin_a.ed25519).unwrap();
    hold_approval.store(true, Ordering::SeqCst);
    let (st, app_carol_resp) = scope_sim_ds(Arc::clone(&hooks_a), async {
        http::send(
            chat_a.clone(),
            http::unsigned_json_request(
                &admin_a.device,
                "blue.catbird.chat.resolveJoinRequest",
                serde_json::to_vec(&json!({ "signedRequest": signed_app_carol })).unwrap(),
            ),
        )
        .await
    })
    .await;
    assert_eq!(st, StatusCode::OK, "approve carol={app_carol_resp}");

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while held_attempts.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("immediate approval delivery reached the temporarily unavailable home");
    let peer_status: String =
        sqlx::query_scalar("SELECT status FROM federation_peers WHERE ds_did = $1")
            .bind(ds_b_did)
            .fetch_one(&pool_a)
            .await
            .unwrap();
    assert_eq!(peer_status, "pending", "open-intelligent admitted the peer");
    let queue = OutboundQueue::new(
        pool_a.clone(),
        AuthMiddleware::new(),
        Arc::clone(&resolver_a),
    );
    let outbound = OutboundClient::new(5, 10);
    let auth_sign = |_: &str, _: &str| Err("only the join request relay should be sent".to_owned());
    let queue_id_prefix = format!("invite-event-{jr_carol_id}-approved-");
    let claim_approval = || async {
        queue
            .claim_due_batch(256)
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.id.starts_with(&queue_id_prefix))
            .expect("approval was queued with its local transaction")
    };
    let item = scope_sim_ds(Arc::clone(&hooks_a), claim_approval()).await;
    let queue_id = item.id.clone();
    scope_sim_ds(
        Arc::clone(&hooks_a),
        queue.process_item(&item, &outbound, &auth_sign),
    )
    .await;
    let (status, retries): (String, i32) =
        sqlx::query_as("SELECT status, retry_count FROM outbound_queue WHERE id = $1")
            .bind(&queue_id)
            .fetch_one(&pool_a)
            .await
            .unwrap();
    assert_eq!((status.as_str(), retries), ("pending", 1));
    assert_eq!(held_attempts.load(Ordering::SeqCst), 2);
    hold_approval.store(false, Ordering::SeqCst);
    sqlx::query(
        "UPDATE outbound_queue SET next_retry_at = $2 WHERE id = $1 AND status = 'pending'",
    )
    .bind(&queue_id)
    .bind(Utc::now())
    .execute(&pool_a)
    .await
    .unwrap();
    let item = scope_sim_ds(Arc::clone(&hooks_a), claim_approval()).await;
    scope_sim_ds(
        Arc::clone(&hooks_a),
        queue.process_item(&item, &outbound, &auth_sign),
    )
    .await;

    let delivered: String = sqlx::query_scalar("SELECT status FROM outbound_queue WHERE id = $1")
        .bind(&queue_id)
        .fetch_one(&pool_a)
        .await
        .unwrap();
    assert_eq!(
        delivered, "delivered",
        "the queue recorded the retry acknowledgement"
    );

    // Wait briefly for post-commit S2S `deliverJoinRequestEvent` to land on `ds_b`.
    let mut carol_remote_status = String::new();
    for _ in 0..40 {
        carol_remote_status = sqlx::query_scalar(
            "SELECT status FROM chat.remote_join_requests WHERE join_request_id = $1",
        )
        .bind(jr_carol_id)
        .fetch_one(&pool_b)
        .await
        .unwrap();
        if carol_remote_status == "approved" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        carol_remote_status, "approved",
        "post-commit S2S deliverJoinRequestEvent(approved) must update remote_join_requests on ds_b"
    );
    let carol_membership: Option<(String, String)> = sqlx::query_as(
        "SELECT sequencer_did, status FROM chat.remote_group_memberships \
          WHERE conversation_id = $1 AND user_did = $2",
    )
    .bind(cid)
    .bind(&carol.device.did)
    .fetch_optional(&pool_b)
    .await
    .unwrap();
    assert_eq!(
        carol_membership,
        Some((ds_a_did.to_owned(), "active".to_owned())),
        "deliverJoinRequestEvent(approved) must install remote_group_memberships on ds_b"
    );

    // 4. Dave (homed on `ds_b`) knocks via `ds_b`, then withdraws via `ds_b` -> S2S relay to `ds_a`!
    let kp_dave = dave.mint_key_package(Utc::now(), 24 * 7);
    let (st, dave_knock) = scope_sim_ds(Arc::clone(&hooks_b), async {
        redeem_invite_link_via_http(
            &chat_b,
            &dave,
            cid,
            approval_link.invite_link_id,
            &approval_link.invite_secret,
            ds_a_did,
            &kp_dave,
            true,
            false,
        )
        .await
    })
    .await;
    assert_eq!(st, StatusCode::OK, "dave knock={dave_knock}");
    let jr_dave_id =
        Uuid::parse_str(dave_knock["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();

    let wd_dave_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "sequencerDid": ds_a_did,
        "joinRequestId": jr_dave_id.hyphenated().to_string(),
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": dave.device.did,
        "actorDeviceId": dave.device.device_id.hyphenated().to_string(),
        "keyId": dave.key_id,
        "authGeneration": dave.auth_generation,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_wd_dave = sign_mutation_json_for_test(&wd_dave_body, &dave.ed25519).unwrap();
    let (st, wd_dave_resp) = scope_sim_ds(Arc::clone(&hooks_b), async {
        http::send(
            chat_b.clone(),
            http::unsigned_json_request(
                &dave.device,
                "blue.catbird.chat.withdrawJoinRequest",
                serde_json::to_vec(&json!({ "signedRequest": signed_wd_dave })).unwrap(),
            ),
        )
        .await
    })
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "D1 withdraw via ds_b failed: {wd_dave_resp}"
    );
    assert_eq!(wd_dave_resp["joinRequest"]["status"], "withdrawn");

    let dave_on_a_status: String =
        sqlx::query_scalar("SELECT status FROM chat.chat_join_requests WHERE join_request_id = $1")
            .bind(jr_dave_id)
            .fetch_one(&pool_a)
            .await
            .unwrap();
    assert_eq!(dave_on_a_status, "withdrawn");

    let dave_on_b_status: String = sqlx::query_scalar(
        "SELECT status FROM chat.remote_join_requests WHERE join_request_id = $1",
    )
    .bind(jr_dave_id)
    .fetch_one(&pool_b)
    .await
    .unwrap();
    assert_eq!(dave_on_b_status, "withdrawn");
    wait_for_remote_admin_invite_event(&pool_b, jr_dave_id, &bob.device.did, "withdrawn").await;
    set_remote_admin_fixture(&pool_a, cid, &bob.device.did, "member").await;

    // Close sends new cancellations and retains earlier undelivered terminal notices.
    let mut reset_delivery_id = None;
    for close in [false, true] {
        let link = scope_sim_ds(Arc::clone(&hooks_a), async {
            create_invite_link_ok(
                &pool_a,
                &chat_a,
                &admin_a,
                cid,
                ds_a_did,
                "approvalRequired",
                None,
                None,
                None,
            )
            .await
        })
        .await;
        let kp = dave.mint_key_package(Utc::now(), 24 * 7);
        let (status, knock) = scope_sim_ds(Arc::clone(&hooks_b), async {
            redeem_invite_link_via_http(
                &chat_b,
                &dave,
                cid,
                link.invite_link_id,
                &link.invite_secret,
                ds_a_did,
                &kp,
                true,
                false,
            )
            .await
        })
        .await;
        assert_eq!(status, StatusCode::OK, "terminal transition knock={knock}");
        let request_id = knock["joinRequest"]["joinRequestId"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .unwrap();
        let request_status = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM chat.remote_join_requests WHERE join_request_id = $1",
            )
            .bind(request_id)
            .fetch_one(&pool_b)
            .await
            .unwrap()
        };
        assert_eq!(request_status().await, "pending");
        if !close {
            *held_revocation.lock().unwrap() = Some(request_id);
        }

        scope_sim_ds(Arc::clone(&hooks_a), async {
            if close {
                close_group(&pool_a, &chat_a, &admin_a, cid).await;
            } else {
                reset_group(&pool_a, &chat_a, &admin_a, cid).await;
            }
        })
        .await;

        if !close {
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while !revocation_attempted.load(Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the reset tried to notify the temporarily unavailable home");
            let delivery_id: String = sqlx::query_scalar(
                "SELECT id FROM outbound_queue WHERE id LIKE $1 AND status = 'pending'",
            )
            .bind(format!("invite-event-{request_id}-linkRevoked-%"))
            .fetch_one(&pool_a)
            .await
            .unwrap();
            assert_eq!(request_status().await, "pending");
            reset_delivery_id = Some((delivery_id, request_id));
            continue;
        }

        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while request_status().await != "linkRevoked" {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            let transition = if close {
                "closeConversation"
            } else {
                "activateReset"
            };
            panic!("{transition} must update the requester's remote ledger to linkRevoked");
        });
    }

    let (reset_delivery_id, reset_request_id) = reset_delivery_id.unwrap();
    *held_revocation.lock().unwrap() = None;
    scope_sim_ds(Arc::clone(&hooks_a), async {
        let item = queue
            .claim_due_batch(256)
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.id == reset_delivery_id)
            .expect("close preserved the previous terminal notice for retry");
        queue.process_item(&item, &outbound, &auth_sign).await;
    })
    .await;
    let reset_request_status: String = sqlx::query_scalar(
        "SELECT status FROM chat.remote_join_requests WHERE join_request_id = $1",
    )
    .bind(reset_request_id)
    .fetch_one(&pool_b)
    .await
    .unwrap();
    assert_eq!(reset_request_status, "linkRevoked");

    std::env::remove_var("FEDERATION_MODE");
    std::env::remove_var("FEDERATION_GROUP_RELAY_HMAC_SECRET");
}

#[tokio::test]
async fn closed_group_returns_unavailable_preview_and_conversation_not_found_across_invite_endpoints(
) {
    let (_db, pool, router, _runtime, fixture, admin, _member) =
        seed_group_env("chat_invite_links_").await;
    let cid = fixture.conversation_id;

    let link = create_invite_link_ok(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        None,
    )
    .await;
    let (_, pre_close_prior) = load_head_coord(&pool, cid).await;

    let outsider = Identity::enroll(&pool, "active").await;
    let kp = outsider.mint_key_package(Utc::now(), 24);

    // Simulate a closed (`superseded`) conversation whose invite link row is still present
    // (before operational wipe): closed and unknown previews must both return
    // inactiveReason = "unavailable" with zero metadata disclosure.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.conversations \
            SET lifecycle = 'superseded', \
                close_transition_id = $2, \
                close_generation = current_generation, \
                close_state_version = current_state_version, \
                close_seq = next_entry_seq, \
                closed_at = clock_timestamp() \
          WHERE conversation_id = $1",
    )
    .bind(cid)
    .bind(Uuid::new_v4())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (st, closed_preview) = http::send(
        router.clone(),
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                link.invite_link_id
            ))
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 31], 12345))))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "closed preview={closed_preview}");
    assert_eq!(closed_preview["active"], false);
    assert_eq!(closed_preview["inactiveReason"], "unavailable");
    assert!(closed_preview.get("encryptedPreview").is_none());
    assert!(closed_preview.get("conversationId").is_none());

    let unknown_id = Uuid::new_v4();
    let (st, unknown_preview) = http::send(
        router.clone(),
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={unknown_id}"
            ))
            .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 32], 12345))))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "unknown preview={unknown_preview}");
    assert_eq!(unknown_preview["active"], false);
    assert_eq!(unknown_preview["inactiveReason"], "unavailable");
    assert!(unknown_preview.get("encryptedPreview").is_none());
    assert!(unknown_preview.get("conversationId").is_none());
    assert_eq!(closed_preview["active"], unknown_preview["active"]);
    assert_eq!(
        closed_preview["inactiveReason"],
        unknown_preview["inactiveReason"]
    );

    // All six authenticated invite/join endpoints operating on the closed group must follow the
    // existing ConversationNotFound contract.
    let (st, create_resp, _, _) = create_invite_link_via_http(
        &pool,
        &router,
        &admin,
        cid,
        DEFAULT_DS_DID,
        "open",
        Some(5),
        None,
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "create={create_resp}");
    assert_eq!(create_resp["error"], "ConversationNotFound");

    let revoke_body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "prior": pre_close_prior,
        "next": next_state_version_coord(&pre_close_prior),
        "inviteLinkId": link.invite_link_id.hyphenated().to_string(),
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_revoke = sign_mutation_json_for_test(&revoke_body, &admin.ed25519).unwrap();
    let (st, revoke_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.revokeInviteLink",
            serde_json::to_vec(&json!({ "signedRequest": signed_revoke })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "revoke={revoke_resp}");
    assert_eq!(revoke_resp["error"], "ConversationNotFound");

    let (st, list_links_resp) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.listInviteLinks",
            &format!(
                "actorDeviceId={}&conversationId={}",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "listInviteLinks={list_links_resp}"
    );
    assert_eq!(list_links_resp["error"], "ConversationNotFound");

    let (st, redeem_resp) = redeem_invite_link_via_http(
        &router,
        &outsider,
        cid,
        link.invite_link_id,
        &link.invite_secret,
        DEFAULT_DS_DID,
        &kp,
        true,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "redeem={redeem_resp}");
    assert_eq!(redeem_resp["error"], "ConversationNotFound");

    let reject_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestRejectBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-REJECT\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "joinRequestId": Uuid::new_v4().hyphenated().to_string(),
        "decision": "reject",
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": admin.device.did,
        "actorDeviceId": admin.device.device_id.hyphenated().to_string(),
        "keyId": admin.key_id,
        "authGeneration": admin.auth_generation,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed_reject = sign_mutation_json_for_test(&reject_body, &admin.ed25519).unwrap();
    signed_reject["$type"] = json!("blue.catbird.chat.defs#signedJoinRequestReject");
    let (st, resolve_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &admin.device,
            "blue.catbird.chat.resolveJoinRequest",
            serde_json::to_vec(&json!({ "signedRequest": signed_reject })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "resolveJoinRequest={resolve_resp}"
    );
    assert_eq!(resolve_resp["error"], "ConversationNotFound");

    let (st, list_requests_resp) = http::send(
        router.clone(),
        http::unsigned_get_request(
            &admin.device,
            "blue.catbird.chat.listJoinRequests",
            &format!(
                "actorDeviceId={}&conversationId={}",
                admin.device.device_id, cid
            ),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "listJoinRequests={list_requests_resp}"
    );
    assert_eq!(list_requests_resp["error"], "ConversationNotFound");
}
