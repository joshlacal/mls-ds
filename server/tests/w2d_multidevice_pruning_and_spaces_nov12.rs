//! Wave-2 (`W2-D`) unified integration suite covering:
//! 1. `D-2` Multi-device sibling enrollment approval (`pending_approval` -> `approveDevice`,
//!    `CATBIRD-CHAT-DEVICE-APPROVE\0`, `#deviceView` `deviceName` / coarse UTC-day `lastActiveAt` /
//!    `dormantAt`, fail-closed admission on unapproved devices, `getDevices` exclusion vs
//!    `getOwnDevices` inclusion, idempotent replay, `DeviceAlreadyActive`, and direct
//!    `pending_approval -> revoked` sibling revocation).
//! 2. `Y-7` & `PI-META-MIN` ephemeral `#applicationEntry` pruning (recipient ACK
//!    quorum after the 72-hour floor, no vacuous revoke/dormancy pruning, federated
//!    `notifyEntriesPruned` on eligible prunes, and the 30-day ceiling while preserving
//!    control entries).

mod common;

use catbird_server::chat_protocol;

use std::sync::Arc;

use axum::{
    body::Body,
    extract::FromRef,
    http::{Request, StatusCode},
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_server::{
    chat_protocol::{
        repository::expiry_sweep::{mark_inactive_devices, prune_expired_application_payloads},
        test_support::{
            seed_clean_slate_application_fixture_unsealed, sign_mutation_json_for_test,
            sign_reset_activation_for_test,
        },
    },
    federation::{outbound::OutboundClient, resolver::DsResolver, ServiceAuthClient},
    handlers::chat::{chat_router, ChatRuntime},
    realtime::SseState,
    storage::DbPool,
};
use chrono::{Duration, SecondsFormat, Utc};
use common::http_acceptance as http;
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use p256::{
    ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey as P256SigningKey},
    pkcs8::EncodePrivateKey as _,
    SecretKey as P256Secret,
};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

static W2D_ENV_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

#[derive(Clone)]
struct UnifiedState {
    pool: DbPool,
    runtime: Arc<ChatRuntime>,
    resolver: Arc<DsResolver>,
    outbound: Arc<OutboundClient>,
    service_auth: Option<Arc<ServiceAuthClient>>,
}

impl FromRef<UnifiedState> for DbPool {
    fn from_ref(state: &UnifiedState) -> Self {
        state.pool.clone()
    }
}

impl FromRef<UnifiedState> for Arc<ChatRuntime> {
    fn from_ref(state: &UnifiedState) -> Self {
        state.runtime.clone()
    }
}

impl FromRef<UnifiedState> for Arc<DsResolver> {
    fn from_ref(state: &UnifiedState) -> Self {
        state.resolver.clone()
    }
}

impl FromRef<UnifiedState> for Arc<OutboundClient> {
    fn from_ref(state: &UnifiedState) -> Self {
        state.outbound.clone()
    }
}

impl FromRef<UnifiedState> for Option<Arc<ServiceAuthClient>> {
    fn from_ref(state: &UnifiedState) -> Self {
        state.service_auth.clone()
    }
}

async fn build_unified_router(pool: DbPool, resolver: Option<Arc<DsResolver>>) -> Router {
    http::ensure_fence(&pool).await;
    let r_for_runtime = resolver.clone();
    let resolver_arc = resolver.unwrap_or_else(|| {
        Arc::new(DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            "did:web:chat.catbird.blue".to_owned(),
            "https://chat.example.net".to_owned(),
            None,
            300,
        ))
    });
    let (_chat_only, runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(pool.clone(), move |rt| {
            if let Some(r) = r_for_runtime {
                rt.with_resolver(r)
            } else {
                rt
            }
        })
        .await;
    let state = UnifiedState {
        pool,
        runtime,
        resolver: resolver_arc,
        outbound: Arc::new(OutboundClient::new(2, 10)),
        service_auth: None,
    };
    chat_router::<UnifiedState>().with_state(state)
}

struct MlsKeyPackageFixture {
    wrapped: Vec<u8>,
    key_package_ref: Vec<u8>,
}

fn build_key_package(
    device_signing: &Ed25519SigningKey,
    credential: &[u8],
    not_before: u64,
    not_after: u64,
) -> MlsKeyPackageFixture {
    use openmls::prelude::{tls_codec::Serialize as TlsSerialize, *};
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::OpenMlsProvider;

    let provider = openmls_libcrux_crypto::Provider::new().expect("libcrux provider");
    let ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
    let signer = SignatureKeyPair::from_raw(
        ciphersuite.signature_algorithm(),
        device_signing.to_bytes().to_vec(),
        device_signing.verifying_key().to_bytes().to_vec(),
    );
    signer.store(provider.storage()).expect("store signer");

    let capabilities = Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[ciphersuite]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    );
    let bundle = KeyPackage::builder()
        .key_package_lifetime(Lifetime::init(not_before, not_after))
        .leaf_node_capabilities(capabilities)
        .build(
            ciphersuite,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(credential.to_vec()).into(),
                signature_key: signer.to_public_vec().into(),
            },
        )
        .expect("build XWing KeyPackage");
    let wrapped = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .expect("serialize wire-format-5 MLSMessage");
    let key_package_ref = bundle
        .key_package()
        .hash_ref(provider.crypto())
        .expect("hash_ref")
        .as_slice()
        .to_vec();
    MlsKeyPackageFixture {
        wrapped,
        key_package_ref,
    }
}

fn capability_profile() -> Value {
    json!({
        "protocolVersion": "1",
        "mlsVersion": "1.0",
        "cipherSuite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
        "credentialType": "basic",
        "addByValue": "supported",
        "updatePath": "supported",
        "removeByValue": "supported",
        "ratchetTreeGroupInfo": "supported",
        "externalPubGroupInfo": "presentButExternalCommitsForbidden",
        "applicationFrameProfile": "dagCborApplication1",
        "controlProfile": "publicGroup1",
        "attachmentProfile": "aes256GcmBlob1",
        "metadataProfile": "exporterAes256Gcm1",
        "typingProfile": "signedClearEphemeral1"
    })
}

fn sign_chat_body(body: Value, key: &Ed25519SigningKey) -> Vec<u8> {
    use chat_protocol::transcript::decode_canonical_signed_mutation;
    let mut wrapper = json!({
        "body": body,
        "signature": STANDARD.encode([0_u8; 64]),
    });
    let unsigned = serde_json::to_vec(&wrapper).unwrap();
    let canonical = decode_canonical_signed_mutation(&unsigned).expect("canonical signed body");
    let signature = key.sign(canonical.transcript_bytes());
    wrapper["signature"] = json!(STANDARD.encode(signature.to_bytes()));
    serde_json::to_vec(&wrapper).unwrap()
}

fn sign_es256_jwt(header: Value, claims: Value, key: &P256SigningKey) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let input = format!("{h}.{c}");
    let sig: P256Signature = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn dpop_proof(
    key: &P256SigningKey,
    jwk: &Value,
    htm: &str,
    htu: &str,
    access_token: &str,
    iat: i64,
) -> String {
    sign_es256_jwt(
        json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}),
        json!({
            "htm": htm,
            "htu": htu,
            "ath": URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes())),
            "iat": iat,
            "jti": URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes()),
        }),
        key,
    )
}

fn htu_for(nsid: &str) -> String {
    format!("{}/xrpc/{nsid}", http::EXTERNAL_BASE)
}

struct AccountIdentity {
    did: String,
    atproto_signing: P256SigningKey,
}

impl AccountIdentity {
    async fn create() -> Self {
        let did = http::random_did();
        let atproto_signing = http::random_p256();
        let jwk_val = http::public_jwk(&atproto_signing);
        let jwk: catbird_server::auth::PublicKeyJwk = serde_json::from_value(jwk_val).unwrap();
        catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
            id: did.clone(),
            verification_method: vec![catbird_server::auth::VerificationMethod {
                id: format!("{did}#atproto"),
                key_type: "JsonWebKey2020".to_string(),
                controller: did.clone(),
                public_key_jwk: Some(jwk),
                public_key_multibase: None,
            }],
            service: None,
        })
        .await;
        Self {
            did,
            atproto_signing,
        }
    }
}

struct DeviceIdentity {
    did: String,
    account_signing: P256SigningKey,
    dpop_signing: P256SigningKey,
    dpop_jwk: Value,
    dpop_jkt: String,
    device_signing: Ed25519SigningKey,
    device_id: Uuid,
    #[allow(dead_code)]
    device_name: String,
    key_id: String,
    signing_key_hash: [u8; 32],
    transcript_hash: [u8; 32],
    enrollment_raw: Vec<u8>,
}

impl DeviceIdentity {
    fn build(account: &AccountIdentity, device_name: &str, package_count: usize) -> Self {
        use chat_protocol::{
            transcript::decode_and_verify_enrollment_body, validation::ed25519_key_id,
        };

        let mut seed = [0_u8; 32];
        seed[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let device_signing = Ed25519SigningKey::from_bytes(&seed);

        let dpop_signing = http::random_p256();
        let dpop_jwk = http::public_jwk(&dpop_signing);
        let dpop_jkt = http::jwk_thumbprint(&dpop_jwk);

        let device_id = Uuid::new_v4();
        let credential = format!("{}#{device_id}", account.did);
        let now = Utc::now().timestamp();
        let key_id = ed25519_key_id(device_signing.verifying_key().as_bytes())
            .expect("key_id")
            .as_str()
            .to_owned();

        let mut built: Vec<MlsKeyPackageFixture> = (0..package_count)
            .map(|idx| {
                build_key_package(
                    &device_signing,
                    credential.as_bytes(),
                    (now - 300) as u64,
                    (now + 3_600 + idx as i64) as u64,
                )
            })
            .collect();
        built.sort_by(|a, b| a.key_package_ref.cmp(&b.key_package_ref));
        let packages: Vec<Value> = built
            .iter()
            .map(|kp| {
                json!({
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": STANDARD.encode(&kp.wrapped),
                    "sha256": STANDARD.encode(Sha256::digest(&kp.wrapped)),
                    "keyPackageRef": STANDARD.encode(&kp.key_package_ref),
                })
            })
            .collect();

        let signed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let body = json!({
            "$type": "blue.catbird.chat.defs#deviceEnrollmentBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-ENROLL\u{0}",
            "actorDid": account.did,
            "deviceId": device_id.to_string(),
            "deviceName": device_name,
            "keyId": key_id,
            "signaturePublicKey": STANDARD.encode(device_signing.verifying_key().as_bytes()),
            "expectedAuthGeneration": 0,
            "capability": capability_profile(),
            "keyPackages": packages,
            "idempotencyKey": Uuid::new_v4().to_string(),
            "signedAt": signed_at,
        });
        let enrollment_raw = sign_chat_body(body, &device_signing);
        let verified =
            decode_and_verify_enrollment_body(&enrollment_raw).expect("verify enrollment body");

        Self {
            did: account.did.clone(),
            account_signing: account.atproto_signing.clone(),
            dpop_signing,
            dpop_jwk,
            dpop_jkt,
            device_signing,
            device_id,
            device_name: device_name.to_owned(),
            key_id: verified.key_id().as_str().to_owned(),
            signing_key_hash: *verified.signing_key_sha256(),
            transcript_hash: *verified.enrollment_transcript_sha256(),
            enrollment_raw,
        }
    }

    fn enroll_request(&self) -> Request<Body> {
        let nsid = "blue.catbird.chat.enrollDevice";
        let now = Utc::now().timestamp();
        let token = sign_es256_jwt(
            json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", self.did)}),
            json!({
                "iss": self.did,
                "sub": self.did,
                "aud": http::AUDIENCE,
                "lxm": nsid,
                "iat": now,
                "exp": now + 60,
                "jti": Uuid::new_v4().to_string(),
                "cnf": {"jkt": self.dpop_jkt},
                "device_id": self.device_id.to_string(),
                "chat_instance": http::CHAT_INSTANCE,
                "key_id": self.key_id,
                "signing_key_sha256": URL_SAFE_NO_PAD.encode(self.signing_key_hash),
                "enrollment_transcript_sha256": URL_SAFE_NO_PAD.encode(self.transcript_hash),
                "auth_time": now,
                "auth_txn": Uuid::new_v4().to_string(),
            }),
            &self.account_signing,
        );
        let proof = dpop_proof(
            &self.dpop_signing,
            &self.dpop_jwk,
            "POST",
            &htu_for(nsid),
            &token,
            now,
        );
        let wrapper: Value = serde_json::from_slice(&self.enrollment_raw).unwrap();
        let body_bytes = serde_json::to_vec(&json!({ "signedRequest": wrapper })).unwrap();
        Request::builder()
            .method("POST")
            .uri(format!("/xrpc/{nsid}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("dpop", proof)
            .body(Body::from(body_bytes))
            .expect("enroll request")
    }

    fn dpop_get_request(&self, nsid: &str, extra_query: &str) -> Request<Body> {
        let now = Utc::now().timestamp();
        let token = sign_es256_jwt(
            json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", self.did)}),
            json!({
                "iss": self.did,
                "sub": self.did,
                "aud": http::AUDIENCE,
                "lxm": nsid,
                "iat": now,
                "exp": now + 60,
                "jti": Uuid::new_v4().to_string(),
                "cnf": {"jkt": self.dpop_jkt},
                "device_id": self.device_id.to_string(),
                "chat_instance": http::CHAT_INSTANCE,
            }),
            &self.account_signing,
        );
        let proof = dpop_proof(
            &self.dpop_signing,
            &self.dpop_jwk,
            "GET",
            &htu_for(nsid),
            &token,
            now,
        );
        let suffix = extra_query.strip_prefix('?').unwrap_or(extra_query);
        let query = if suffix.is_empty() {
            format!("?actorDeviceId={}", self.device_id)
        } else {
            format!("?actorDeviceId={}&{suffix}", self.device_id)
        };
        let mut request = Request::builder()
            .method("GET")
            .uri(format!("/xrpc/{nsid}{query}"))
            .header("authorization", format!("Bearer {token}"))
            .header("dpop", proof)
            .body(Body::empty())
            .expect("dpop GET request");
        http::sign_read_request(
            &mut request,
            &self.did,
            self.device_id,
            &self.device_signing,
        );
        request
    }

    fn dpop_signed_post_request(&self, nsid: &str, signed_wrapper: &[u8]) -> Request<Body> {
        let now = Utc::now().timestamp();
        let token = sign_es256_jwt(
            json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", self.did)}),
            json!({
                "iss": self.did,
                "sub": self.did,
                "aud": http::AUDIENCE,
                "lxm": nsid,
                "iat": now,
                "exp": now + 60,
                "jti": Uuid::new_v4().to_string(),
                "cnf": {"jkt": self.dpop_jkt},
                "device_id": self.device_id.to_string(),
                "chat_instance": http::CHAT_INSTANCE,
            }),
            &self.account_signing,
        );
        let proof = dpop_proof(
            &self.dpop_signing,
            &self.dpop_jwk,
            "POST",
            &htu_for(nsid),
            &token,
            now,
        );
        let wrapper: Value = serde_json::from_slice(signed_wrapper).unwrap();
        let body_bytes = serde_json::to_vec(&json!({ "signedRequest": wrapper })).unwrap();
        Request::builder()
            .method("POST")
            .uri(format!("/xrpc/{nsid}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("dpop", proof)
            .body(Body::from(body_bytes))
            .expect("dpop POST request")
    }

    fn bearer_get_request(&self, nsid: &str, raw_query: &str) -> Request<Body> {
        let now = Utc::now().timestamp();
        let aud = catbird_server::auth::expected_mls_service_ref();
        let token = sign_es256_jwt(
            json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", self.did)}),
            json!({
                "iss": self.did,
                "aud": aud,
                "lxm": nsid,
                "iat": now,
                "exp": now + 60,
                "jti": Uuid::new_v4().to_string(),
            }),
            &self.account_signing,
        );
        let mut request = Request::builder()
            .method("GET")
            .uri(format!("/xrpc/{nsid}?{raw_query}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("bearer GET request");
        http::sign_read_request(
            &mut request,
            &self.did,
            self.device_id,
            &self.device_signing,
        );
        request
    }

    fn bearer_post_request(&self, nsid: &str, payload: &Value) -> Request<Body> {
        let now = Utc::now().timestamp();
        let aud = catbird_server::auth::expected_mls_service_ref();
        let token = sign_es256_jwt(
            json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", self.did)}),
            json!({
                "iss": self.did,
                "aud": aud,
                "lxm": nsid,
                "iat": now,
                "exp": now + 60,
                "jti": Uuid::new_v4().to_string(),
            }),
            &self.account_signing,
        );
        Request::builder()
            .method("POST")
            .uri(format!("/xrpc/{nsid}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(payload).unwrap()))
            .expect("bearer POST request")
    }

    fn approval_wrapper(
        &self,
        target: &DeviceIdentity,
        target_auth_generation: u64,
        idempotency_key: Uuid,
    ) -> Vec<u8> {
        let signed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let body = json!({
            "$type": "blue.catbird.chat.defs#deviceApprovalBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-APPROVE\u{0}",
            "actorDid": self.did,
            "actorDeviceId": self.device_id.to_string(),
            "keyId": self.key_id,
            "authGeneration": 1,
            "targetDeviceId": target.device_id.to_string(),
            "targetKeyId": target.key_id,
            "targetSignaturePublicKey": STANDARD.encode(target.device_signing.verifying_key().as_bytes()),
            "targetAuthGeneration": target_auth_generation,
            "idempotencyKey": idempotency_key.to_string(),
            "signedAt": signed_at,
        });
        sign_chat_body(body, &self.device_signing)
    }

    fn revocation_wrapper(&self, target_device_id: Uuid, target_auth_generation: u64) -> Vec<u8> {
        let signed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let body = json!({
            "$type": "blue.catbird.chat.defs#deviceRevocationBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\u{0}",
            "actorDid": self.did,
            "actorDeviceId": self.device_id.to_string(),
            "keyId": self.key_id,
            "authGeneration": 1,
            "targetDeviceId": target_device_id.to_string(),
            "targetAuthGeneration": target_auth_generation,
            "idempotencyKey": Uuid::new_v4().to_string(),
            "signedAt": signed_at,
        });
        sign_chat_body(body, &self.device_signing)
    }
}

fn sign_ack_entries_request(
    actor_device_id: Uuid,
    key_id: &str,
    auth_generation: i64,
    signing_key: &Ed25519SigningKey,
    conversation_id: Uuid,
    generation: i64,
    up_to_seq: i64,
) -> Value {
    #[derive(serde::Serialize)]
    struct AckTranscriptPayload<'a> {
        #[serde(rename = "keyId")]
        key_id: &'a str,
        #[serde(rename = "upToSeq")]
        up_to_seq: i64,
        #[serde(rename = "signedAt")]
        signed_at: &'a str,
        generation: i64,
        #[serde(rename = "actorDeviceId")]
        actor_device_id: String,
        #[serde(rename = "authGeneration")]
        auth_generation: i64,
        #[serde(rename = "conversationId")]
        conversation_id: String,
    }
    let signed_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let payload = AckTranscriptPayload {
        key_id,
        up_to_seq,
        signed_at: &signed_at,
        generation,
        actor_device_id: actor_device_id.to_string(),
        auth_generation,
        conversation_id: conversation_id.to_string(),
    };
    let cbor = serde_ipld_dagcbor::to_vec(&payload).expect("ack cbor");
    let mut transcript = b"CATBIRD-CHAT-ACK-ENTRIES\0".to_vec();
    transcript.extend_from_slice(&cbor);
    let sig = signing_key.sign(&transcript);
    json!({
        "conversationId": conversation_id,
        "generation": generation,
        "actorDeviceId": actor_device_id,
        "keyId": key_id,
        "authGeneration": auth_generation,
        "upToSeq": up_to_seq,
        "signedAt": signed_at,
        "signature": { "$bytes": STANDARD.encode(sig.to_bytes()) }
    })
}

async fn age_entry_past_prune_floor(pool: &sqlx::PgPool, conversation_id: Uuid, seq: i64) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.entries SET received_at = clock_timestamp() - INTERVAL '73 hours' \
          WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(conversation_id)
    .bind(seq)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.message_sends send \
            SET received_at = entry.received_at \
           FROM chat.entries entry \
          WHERE entry.conversation_id = $1 AND entry.seq = $2 \
            AND send.conversation_id = entry.conversation_id \
            AND send.message_id = entry.message_id",
    )
    .bind(conversation_id)
    .bind(seq)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

// =============================================================================
// 1. D-2 Multi-Device Sibling Approval & #deviceView End-to-End
// =============================================================================

#[tokio::test]
async fn historical_device_origin_preserves_local_enrollment_after_revocation() {
    let _env_guard = W2D_ENV_LOCK.lock().await;
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");
    let db = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool = db.connect(4).await;
    let router = build_unified_router(pool.clone(), None).await;
    let account = AccountIdentity::create().await;
    let local = DeviceIdentity::build(&account, "federated-group-device", 1);
    let (status, body) = http::send(router.clone(), local.enroll_request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let revoke = local.revocation_wrapper(local.device_id, 1);
    let (status, body) = http::send(
        router.clone(),
        local.dpop_signed_post_request("blue.catbird.chat.revokeDevice", &revoke),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Recreate the pre-migration device table in this disposable database.
    // An older row with the importer display name and no enrollment receipt
    // must still count as local when affirmative remote import evidence is gone.
    let ambiguous = Uuid::new_v4();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE chat.devices DROP COLUMN device_origin")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices(user_did,device_id,device_name,status,dpop_jkt,auth_generation,capabilities,created_at,updated_at) \
         VALUES($1,$2,'federated-group-device','active',NULL,1,chat.protocol_capabilities(),now(),now())",
    )
    .bind(&account.did)
    .bind(ambiguous)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!(
        "../migrations/20261203000002_chat_device_origin.sql"
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    let origins: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT device_id, device_origin FROM chat.devices WHERE user_did=$1 AND dpop_jkt IS NULL",
    )
    .bind(&account.did)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(origins.contains(&(local.device_id, "local".to_owned())));
    assert!(origins.contains(&(ambiguous, "local".to_owned())));
    tx.commit().await.unwrap();
    let edit = sqlx::query("UPDATE chat.devices SET device_origin='federated' WHERE device_id=$1")
        .bind(ambiguous)
        .execute(&pool)
        .await;
    assert_eq!(
        edit.unwrap_err()
            .as_database_error()
            .unwrap()
            .code()
            .as_deref(),
        Some("23514"),
        "device provenance must stay immutable"
    );

    let replacement = DeviceIdentity::build(&account, "Replacement", 1);
    let (status, body) = http::send(router, replacement.enroll_request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device"]["status"], "pending_approval");
}

#[tokio::test]
async fn pending_enrollment_alerts_only_the_accounts_other_active_devices() {
    let _env_guard = W2D_ENV_LOCK.lock().await;
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");
    let db = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool = db.connect(4).await;
    let router = build_unified_router(pool.clone(), None).await;
    let account = AccountIdentity::create().await;
    let other_account = AccountIdentity::create().await;

    let phone = DeviceIdentity::build(&account, "Phone", 1);
    let laptop = DeviceIdentity::build(&account, "Laptop", 1);
    let stranger = DeviceIdentity::build(&other_account, "Stranger", 1);
    for device in [&phone, &laptop, &stranger] {
        let (status, body) = http::send(router.clone(), device.enroll_request()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // The laptop enrolled second, so it waits for approval. Promote it so the
    // account has two active devices; only the phone gets a push binding.
    sqlx::query("UPDATE chat.devices SET status = 'active' WHERE device_id = $1")
        .bind(laptop.device_id)
        .execute(&pool)
        .await
        .unwrap();
    for device in [&phone, &stranger] {
        sqlx::query(
            "INSERT INTO chat.push_gateway_bindings \
                (user_did, device_id, gateway_url, app_id, push_key, key_id, auth_generation, signed_at, updated_at) \
             VALUES ($1, $2, 'https://nest.catbird.blue/xrpc/blue.catbird.push.deliver', 'blue.catbird.ios', $3, $4, 1, clock_timestamp(), clock_timestamp())",
        )
        .bind(&device.did)
        .bind(device.device_id)
        .bind(format!("pk_{}", device.device_id.simple()))
        .bind(&device.key_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let tablet = DeviceIdentity::build(&account, "Tablet", 1);
    let (status, body) = http::send(router.clone(), tablet.enroll_request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["device"]["status"], "pending_approval");

    // The phone is woken. The laptop has no binding, the tablet is the new
    // device itself, and the stranger belongs to another account.
    let mut tx = pool.begin().await.unwrap();
    let wake = catbird_server::push_gateway::client::prepare_device_added_wake(
        &mut tx,
        &account.did,
        tablet.device_id,
    )
    .await
    .unwrap()
    .expect("the phone must be alerted");
    tx.rollback().await.unwrap();
    assert_eq!(wake.candidates(), &[(account.did.clone(), phone.device_id)]);

    // A second new device alerts the phone again but not the tablet, which is
    // itself still waiting for approval.
    let watch = DeviceIdentity::build(&account, "Watch", 1);
    let (status, body) = http::send(router.clone(), watch.enroll_request()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sqlx::query(
        "INSERT INTO chat.push_gateway_bindings \
            (user_did, device_id, gateway_url, app_id, push_key, key_id, auth_generation, signed_at, updated_at) \
         VALUES ($1, $2, 'https://nest.catbird.blue/xrpc/blue.catbird.push.deliver', 'blue.catbird.ios', $3, $4, 1, clock_timestamp(), clock_timestamp())",
    )
    .bind(&tablet.did)
    .bind(tablet.device_id)
    .bind(format!("pk_{}", tablet.device_id.simple()))
    .bind(&tablet.key_id)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let wake = catbird_server::push_gateway::client::prepare_device_added_wake(
        &mut tx,
        &account.did,
        watch.device_id,
    )
    .await
    .unwrap()
    .expect("the phone must be alerted");
    tx.rollback().await.unwrap();
    assert_eq!(wake.candidates(), &[(account.did.clone(), phone.device_id)]);
}

#[tokio::test]
async fn d2_multidevice_enrollment_approval_and_device_view_end_to_end() {
    let _env_guard = W2D_ENV_LOCK.lock().await;
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool = db.connect(6).await;
    let router = build_unified_router(pool.clone(), None).await;

    let alice_acct = AccountIdentity::create().await;
    let bob_acct = AccountIdentity::create().await;

    // A display name used by federated imports is also a valid local name.
    let alice_d1 = DeviceIdentity::build(&alice_acct, "federated-group-device", 2);
    let alice_d2 = DeviceIdentity::build(&alice_acct, "Alice MacBook", 2);
    let alice_d3 = DeviceIdentity::build(&alice_acct, "Alice iPad", 1);
    let bob_d1 = DeviceIdentity::build(&bob_acct, "Bob Pixel", 2);

    // 1. First device on Alice and Bob bootstrap directly to `status == "active"`.
    let (s_a1, b_a1) = http::send(router.clone(), alice_d1.enroll_request()).await;
    assert_eq!(s_a1, StatusCode::OK, "Alice d1 enroll failed: {b_a1}");
    assert_eq!(b_a1["device"]["status"], "active");
    assert_eq!(b_a1["device"]["deviceName"], "federated-group-device");
    assert!(
        b_a1["device"]["lastActiveAt"]
            .as_str()
            .expect("lastActiveAt string")
            .ends_with("T00:00:00.000000Z"),
        "PI-META-MIN: lastActiveAt must be truncated to coarse UTC day: {}",
        b_a1["device"]["lastActiveAt"]
    );
    assert!(
        b_a1["device"].get("dormantAt").is_none(),
        "active device must omit dormantAt"
    );

    let (s_b1, b_b1) = http::send(router.clone(), bob_d1.enroll_request()).await;
    assert_eq!(s_b1, StatusCode::OK, "Bob d1 enroll failed: {b_b1}");
    assert_eq!(b_b1["device"]["status"], "active");

    // 2. Second device on Alice enrolls into `pending_approval`.
    let (s_a2, b_a2) = http::send(router.clone(), alice_d2.enroll_request()).await;
    assert_eq!(s_a2, StatusCode::OK, "Alice d2 enroll failed: {b_a2}");
    assert_eq!(b_a2["device"]["status"], "pending_approval");
    assert_eq!(b_a2["device"]["deviceName"], "Alice MacBook");
    assert!(b_a2["device"]["lastActiveAt"]
        .as_str()
        .unwrap()
        .ends_with("T00:00:00.000000Z"));

    // 3. Unapproved Device 2 CAN read its own sibling inventory (`getOwnDevices`),
    //    while remaining fail-closed (`401 NotAuthorized`) on chat conversations
    //    and public `getDevices`!
    let (pending_own_status, pending_own_body) = http::send(
        router.clone(),
        alice_d2.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(
        pending_own_status,
        StatusCode::OK,
        "pending_approval getOwnDevices must succeed for recovery/enrollment inspection: {pending_own_body}"
    );
    assert_eq!(pending_own_body["items"].as_array().unwrap().len(), 2);

    let (unauth_dir_status, unauth_dir_body) = http::send(
        router.clone(),
        alice_d2.dpop_get_request(
            "blue.catbird.chat.getDevices",
            &format!("userDids={}", bob_acct.did),
        ),
    )
    .await;
    assert_eq!(unauth_dir_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_dir_body["error"], "NotAuthorized");

    let (unauth_convos_status, unauth_convos_body) = http::send(
        router.clone(),
        alice_d2.bearer_get_request(
            "blue.catbird.chat.getConversations",
            &format!("actorDeviceId={}", alice_d2.device_id),
        ),
    )
    .await;
    assert_eq!(unauth_convos_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_convos_body["error"], "NotAuthorized");

    // Self-approval by unapproved Device 2 is rejected at authority admission (`NotAuthorized`).
    let self_by_d2 = alice_d2.approval_wrapper(&alice_d2, 1, Uuid::new_v4());
    let (self_d2_status, self_d2_body) = http::send(
        router.clone(),
        alice_d2.dpop_signed_post_request("blue.catbird.chat.approveDevice", &self_by_d2),
    )
    .await;
    assert_eq!(self_d2_status, StatusCode::UNAUTHORIZED);
    assert_eq!(self_d2_body["error"], "NotAuthorized");

    // 4. Public `getDevices` (queried by Bob) excludes `pending_approval` Device 2, while
    //    Alice's own `getOwnDevices` includes BOTH Device 1 (`active`) and Device 2 (`pending_approval`)!
    let (pub_dir_status, pub_dir_body) = http::send(
        router.clone(),
        bob_d1.dpop_get_request(
            "blue.catbird.chat.getDevices",
            &format!("userDids={}", alice_acct.did),
        ),
    )
    .await;
    assert_eq!(
        pub_dir_status,
        StatusCode::OK,
        "getDevices failed: {pub_dir_body}"
    );
    let pub_items = pub_dir_body["devices"]
        .as_array()
        .expect("getDevices devices");
    assert_eq!(
        pub_items.len(),
        1,
        "pending_approval device must be excluded from public getDevices"
    );
    assert_eq!(pub_items[0]["deviceId"], alice_d1.device_id.to_string());

    let (own_status, own_body) = http::send(
        router.clone(),
        alice_d1.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(
        own_status,
        StatusCode::OK,
        "getOwnDevices failed: {own_body}"
    );
    let own_items = own_body["items"].as_array().expect("getOwnDevices items");
    assert_eq!(
        own_items.len(),
        2,
        "getOwnDevices must include pending sibling"
    );
    let d2_in_own = own_items
        .iter()
        .find(|item| item["device"]["deviceId"] == alice_d2.device_id.to_string())
        .expect("d2 visible in getOwnDevices");
    assert_eq!(d2_in_own["device"]["status"], "pending_approval");
    assert_eq!(d2_in_own["device"]["deviceName"], "Alice MacBook");

    // 5. Self-approval by active Device 1 (`actorDeviceId == targetDeviceId`) is rejected (`InvalidRequest`).
    let self_by_d1 = alice_d1.approval_wrapper(&alice_d1, 1, Uuid::new_v4());
    let (self_d1_status, self_d1_body) = http::send(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.approveDevice", &self_by_d1),
    )
    .await;
    assert_eq!(self_d1_status, StatusCode::BAD_REQUEST);
    assert_eq!(self_d1_body["error"], "InvalidRequest");

    // Wrong `targetAuthGeneration` is rejected with `400 AuthenticationGenerationConflict` (XRPC default 400).
    let bad_gen = alice_d1.approval_wrapper(&alice_d2, 2, Uuid::new_v4());
    let (bad_gen_status, bad_gen_body) = http::send(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.approveDevice", &bad_gen),
    )
    .await;
    assert_eq!(bad_gen_status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_gen_body["error"], "AuthenticationGenerationConflict");

    // 6. Active sibling Device 1 approves Device 2 -> promotes to `active`, records `chat.device_approvals`,
    //    replays byte-for-byte on retry, and rejects a fresh approval of already-active Device 2 with `409 DeviceAlreadyActive`.
    let approve_idem = Uuid::new_v4();
    let approve_wrap = alice_d1.approval_wrapper(&alice_d2, 1, approve_idem);
    let (app_status_1, app_bytes_1) = http::send_bytes(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.approveDevice", &approve_wrap),
    )
    .await;
    assert_eq!(
        app_status_1,
        StatusCode::OK,
        "approveDevice failed: {}",
        String::from_utf8_lossy(&app_bytes_1)
    );
    let app_json_1: Value = serde_json::from_slice(&app_bytes_1).unwrap();
    assert_eq!(
        app_json_1["device"]["deviceId"],
        alice_d2.device_id.to_string()
    );
    assert_eq!(app_json_1["device"]["status"], "active");
    assert_eq!(app_json_1["device"]["deviceName"], "Alice MacBook");

    let approval_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.device_approvals WHERE target_did = $1 AND target_device_id = $2 AND actor_device_id = $3",
    )
    .bind(&alice_acct.did)
    .bind(alice_d2.device_id)
    .bind(alice_d1.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        approval_rows, 1,
        "chat.device_approvals audit row must be committed"
    );

    // Idempotent replay returns verbatim stored response bytes.
    let (app_status_2, app_bytes_2) = http::send_bytes(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.approveDevice", &approve_wrap),
    )
    .await;
    assert_eq!(app_status_2, StatusCode::OK);
    assert_eq!(
        app_bytes_1, app_bytes_2,
        "approveDevice idempotent replay must return byte-identical response"
    );

    // Fresh approval against already-active Device 2 returns `400 DeviceAlreadyActive`.
    let dup_approve = alice_d1.approval_wrapper(&alice_d2, 1, Uuid::new_v4());
    let (dup_status, dup_body) = http::send(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.approveDevice", &dup_approve),
    )
    .await;
    assert_eq!(dup_status, StatusCode::BAD_REQUEST);
    assert_eq!(dup_body["error"], "DeviceAlreadyActive");

    // 7. Newly approved Device 2 now passes auth across chat and appears in public `getDevices`!
    let (d2_own_status, d2_own_body) = http::send(
        router.clone(),
        alice_d2.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(
        d2_own_status,
        StatusCode::OK,
        "approved d2 getOwnDevices: {d2_own_body}"
    );

    let (pub_after_status, pub_after_body) = http::send(
        router.clone(),
        bob_d1.dpop_get_request(
            "blue.catbird.chat.getDevices",
            &format!("userDids={}", alice_acct.did),
        ),
    )
    .await;
    assert_eq!(pub_after_status, StatusCode::OK);
    assert_eq!(
        pub_after_body["devices"].as_array().unwrap().len(),
        2,
        "approved Device 2 must appear in public getDevices"
    );

    // Verify `DeviceView.status == "dormant"` over HTTP (`getOwnDevices` from active sibling `alice_d1`)
    // when `alice_d2` crosses `60d` inactivity, and wake-up back to `"active"` when `alice_d2` authenticates!
    let dorm_ref = Utc::now();
    sqlx::query(
        "UPDATE chat.devices SET last_active_at = $3 WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&alice_acct.did)
    .bind(alice_d1.device_id)
    .bind(dorm_ref)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.devices SET last_active_at = $3 WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&alice_acct.did)
    .bind(alice_d2.device_id)
    .bind(dorm_ref - Duration::days(61))
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(mark_inactive_devices(&pool, dorm_ref).await.unwrap(), 1);
    let (dorm_own_status, dorm_own_body) = http::send(
        router.clone(),
        alice_d1.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(dorm_own_status, StatusCode::OK);
    let d2_dorm_view = dorm_own_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["device"]["deviceId"] == alice_d2.device_id.to_string())
        .expect("d2 in getOwnDevices");
    assert_eq!(d2_dorm_view["device"]["status"], "dormant");

    // `alice_d2` authenticates -> wakes from dormancy (`status == "active"`)!
    let (wake_status, wake_body) = http::send(
        router.clone(),
        alice_d2.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(wake_status, StatusCode::OK);
    let d2_wake_view = wake_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["device"]["deviceId"] == alice_d2.device_id.to_string())
        .expect("woken d2 in getOwnDevices");
    assert_eq!(d2_wake_view["device"]["status"], "active");

    // 8. Enrolling a 3rd device (`pending_approval`) and calling `revokeDevice` from active sibling
    //    Device 1 transitions Device 3 directly `pending_approval -> revoked`!
    let (s_a3, b_a3) = http::send(router.clone(), alice_d3.enroll_request()).await;
    assert_eq!(s_a3, StatusCode::OK);
    assert_eq!(b_a3["device"]["status"], "pending_approval");

    let revoke_d3 = alice_d1.revocation_wrapper(alice_d3.device_id, 1);
    let (rev_status, rev_body) = http::send(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.revokeDevice", &revoke_d3),
    )
    .await;
    assert_eq!(
        rev_status,
        StatusCode::OK,
        "revoke pending_approval d3: {rev_body}"
    );
    assert_eq!(rev_body["device"]["status"], "revoked");

    let approve_revoked = alice_d1.approval_wrapper(&alice_d3, 1, Uuid::new_v4());
    let (app_rev_status, app_rev_body) = http::send(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.approveDevice", &approve_revoked),
    )
    .await;
    assert_eq!(
        app_rev_status,
        StatusCode::UNAUTHORIZED,
        "revoked target status: {app_rev_body}"
    );
    assert_eq!(app_rev_body["error"], "DeviceRevoked");

    pool.close().await;
}

// =============================================================================
// 2. Y-7 Ephemeral Pruning, Recipient ACK floor, 30-day ceiling, and 60-day dormancy
// =============================================================================

#[tokio::test]
async fn y7_pruning_requires_recipient_quorum_after_72h_or_the_30d_ceiling() {
    let _env_guard = W2D_ENV_LOCK.lock().await;
    let self_did = "did:web:chat.catbird.blue";
    let s2s_secret = P256Secret::from_slice(&[0x59_u8; 32]).unwrap();
    let s2s_pem = s2s_secret
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap()
        .to_string();
    std::env::set_var("SERVICE_DID", self_did);
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");
    std::env::set_var("SIGNING_KEY_PEM", s2s_pem);
    std::env::set_var("APP_ENV", "test");
    std::env::set_var("FEDERATION_TEST_ALLOW_ALL_RELATIONSHIPS", "true");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool = db.connect(6).await;
    let router = build_unified_router(pool.clone(), None).await;

    let fixture = seed_clean_slate_application_fixture_unsealed(
        &pool,
        false,
        self_did,
        Some([0x51; 32]),
        None,
    )
    .await
    .expect("application fixture");
    let remote_ds_did = "did:web:remote-peer-ds.catbird.blue";

    let sender_p256 = http::random_p256();
    let sender_jwk = http::public_jwk(&sender_p256);
    let sender_jkt = http::jwk_thumbprint(&sender_jwk);
    let recipient_p256 = http::random_p256();
    let recipient_jwk = http::public_jwk(&recipient_p256);
    let recipient_jkt = http::jwk_thumbprint(&recipient_jwk);
    {
        let mut dtx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *dtx)
            .await
            .unwrap();
        sqlx::query("UPDATE chat.devices SET dpop_jkt = $3 WHERE user_did = $1 AND device_id = $2")
            .bind(&fixture.sender_did)
            .bind(fixture.sender_device_id)
            .bind(&sender_jkt)
            .execute(&mut *dtx)
            .await
            .unwrap();
        sqlx::query("UPDATE chat.devices SET dpop_jkt = $3 WHERE user_did = $1 AND device_id = $2")
            .bind(&fixture.recipient_did)
            .bind(fixture.recipient_device_id)
            .bind(&recipient_jkt)
            .execute(&mut *dtx)
            .await
            .unwrap();
        dtx.commit().await.unwrap();
    }
    let sender_dev = http::Device {
        did: fixture.sender_did.clone(),
        device_id: fixture.sender_device_id,
        jkt: sender_jkt,
        signing: sender_p256,
        jwk: sender_jwk,
    };
    http::cache_device_did(&sender_dev).await;
    let recipient_dev = http::Device {
        did: fixture.recipient_did.clone(),
        device_id: fixture.recipient_device_id,
        jkt: recipient_jkt.clone(),
        signing: recipient_p256.clone(),
        jwk: recipient_jwk.clone(),
    };
    http::cache_device_did(&recipient_dev).await;

    // 1. Send `#applicationEntry` (`seq = app_seq`) on the real 2-leaf conversation.
    let (send_status, send_body) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": fixture.signed_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        send_status,
        StatusCode::OK,
        "sendMessage failed: {send_body}"
    );
    let app_seq = send_body["entry"]["seq"].as_i64().unwrap();

    // 2. `sender_d1` acknowledges `app_seq` -> NOT pruned because `recipient_d1` is active & unacked!
    let sender_ed = Ed25519SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let ack_s1 = sign_ack_entries_request(
        fixture.sender_device_id,
        &fixture.sender_key_id,
        1,
        &sender_ed,
        fixture.conversation_id,
        0,
        app_seq,
    );
    let (s_ack1, b_ack1) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&ack_s1).unwrap(),
        ),
    )
    .await;
    assert_eq!(s_ack1, StatusCode::OK);
    assert_eq!(b_ack1["prunedCount"], 0);

    let recipient_ed = Ed25519SigningKey::from_bytes(&fixture.recipient_ed25519_seed);

    // Mark `sender_did`'s participant home DS as `remote_ds_did` so when `recipient_d1` is revoked
    // below, `enqueue_entries_pruned_notices` signs and enqueues a federated S2S
    // `blue.catbird.mlsDS.notifyEntriesPruned` notice into `outbound_queue`!
    {
        let mut rtx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *rtx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE chat.participants SET ds_did = $3 WHERE conversation_id = $1 AND user_did = $2",
        )
        .bind(fixture.conversation_id)
        .bind(&fixture.sender_did)
        .bind(remote_ds_did)
        .execute(&mut *rtx)
        .await
        .unwrap();
        rtx.commit().await.unwrap();
    }

    // 3. `recipient_d1` self-revokes. With no remaining non-sender recipient
    // device ACK and no verified archive, revocation must not turn the recipient
    // quorum into an empty set or enqueue a false prune notice.
    let revoke_body = json!({
        "$type": "blue.catbird.chat.defs#deviceRevocationBody",
        "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\u{0}",
        "actorDid": fixture.recipient_did,
        "actorDeviceId": fixture.recipient_device_id.to_string(),
        "keyId": fixture.recipient_key_id,
        "authGeneration": 1,
        "targetDeviceId": fixture.recipient_device_id.to_string(),
        "targetAuthGeneration": 1,
        "idempotencyKey": Uuid::new_v4().to_string(),
        "signedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    });
    let revoke_wrapper = sign_chat_body(revoke_body, &recipient_ed);
    let now_ts = Utc::now().timestamp();
    let rev_token = sign_es256_jwt(
        json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", fixture.recipient_did)}),
        json!({
            "iss": fixture.recipient_did,
            "sub": fixture.recipient_did,
            "aud": http::AUDIENCE,
            "lxm": "blue.catbird.chat.revokeDevice",
            "iat": now_ts,
            "exp": now_ts + 60,
            "jti": Uuid::new_v4().to_string(),
            "cnf": {"jkt": recipient_jkt},
            "device_id": fixture.recipient_device_id.to_string(),
            "chat_instance": http::CHAT_INSTANCE,
        }),
        &recipient_p256,
    );
    let rev_proof = dpop_proof(
        &recipient_p256,
        &recipient_jwk,
        "POST",
        &htu_for("blue.catbird.chat.revokeDevice"),
        &rev_token,
        now_ts,
    );
    let rev_req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.chat.revokeDevice")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {rev_token}"))
        .header("dpop", rev_proof)
        .body(Body::from(
            serde_json::to_vec(&json!({
                "signedRequest": serde_json::from_slice::<Value>(&revoke_wrapper).unwrap()
            }))
            .unwrap(),
        ))
        .unwrap();
    let (rev_status, rev_resp) = http::send(router.clone(), rev_req).await;
    assert_eq!(
        rev_status,
        StatusCode::OK,
        "revokeDevice failed: {rev_resp}"
    );

    let (app_pruned, ctrl_pruned): (bool, bool) = sqlx::query_as(
        "SELECT \
            (SELECT payload_pruned_at IS NOT NULL AND accepted_payload_bytes IS NULL AND signed_request_bytes IS NULL \
             FROM chat.entries WHERE conversation_id = $1 AND seq = $2), \
            (SELECT payload_pruned_at IS NOT NULL \
             FROM chat.entries WHERE conversation_id = $1 AND seq = 1)",
    )
    .bind(fixture.conversation_id)
    .bind(app_seq)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !app_pruned,
        "revoking the only unacked recipient must retain the unarchived payload"
    );
    assert!(!ctrl_pruned, "control entry at seq=1 must NEVER be pruned");

    let outbox_prune_notices: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbound_queue \
         WHERE convo_id = $1 AND target_ds_did = $2 AND method = 'blue.catbird.mlsDS.notifyEntriesPruned'",
    )
    .bind(fixture.conversation_id.to_string())
    .bind(remote_ds_did)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        outbox_prune_notices, 0,
        "no entriesPruned notice may be emitted for a retained payload"
    );

    // 3b. One non-dormant enrolled leaf ACK per non-sender participant is the
    // recipient quorum. A second active sibling on the same DID does not expand
    // that participant-level quorum, but the 72-hour floor still applies.
    let db_m = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool_m = db_m.connect(4).await;
    let router_m = build_unified_router(pool_m.clone(), None).await;
    let fix_m = seed_clean_slate_application_fixture_unsealed(
        &pool_m,
        false,
        self_did,
        Some([0x54; 32]),
        None,
    )
    .await
    .expect("multi fixture");
    let sm_p256 = http::random_p256();
    let sm_jwk = http::public_jwk(&sm_p256);
    let sm_dev = http::Device {
        did: fix_m.sender_did.clone(),
        device_id: fix_m.sender_device_id,
        jkt: http::jwk_thumbprint(&sm_jwk),
        signing: sm_p256,
        jwk: sm_jwk,
    };
    http::cache_device_did(&sm_dev).await;
    let rm1_p256 = http::random_p256();
    let rm1_jwk = http::public_jwk(&rm1_p256);
    let rm1_dev = http::Device {
        did: fix_m.recipient_did.clone(),
        device_id: fix_m.recipient_device_id,
        jkt: http::jwk_thumbprint(&rm1_jwk),
        signing: rm1_p256,
        jwk: rm1_jwk,
    };
    http::cache_device_did(&rm1_dev).await;

    let (stm, sbm) = http::send(
        router_m.clone(),
        http::unsigned_json_request(
            &sm_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": fix_m.signed_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(stm, StatusCode::OK);
    let seq_m = sbm["entry"]["seq"].as_i64().unwrap();
    age_entry_past_prune_floor(&pool_m, fix_m.conversation_id, seq_m).await;

    // Add active sibling leaf `rm2` + open `chat.application_intervals` row on `fix_m.recipient_did`.
    let rm2_id = Uuid::new_v4();
    let rm2_ed = Ed25519SigningKey::from_bytes(&[0x63; 32]);
    let rm2_pub = rm2_ed.verifying_key().to_bytes();
    let rm2_key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
        .bind(rm2_pub.as_slice())
        .fetch_one(&pool_m)
        .await
        .unwrap();
    let rm2_p256 = http::random_p256();
    let rm2_jwk = http::public_jwk(&rm2_p256);
    let rm2_jkt = http::jwk_thumbprint(&rm2_jwk);
    let now_m: chrono::DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool_m)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices (user_did, device_id, device_name, status, dpop_jkt, auth_generation, capabilities, created_at, updated_at, last_active_at) \
         VALUES ($1, $2, 'Recipient Sibling', 'active', $3, 1, chat.protocol_capabilities(), $4, $4, $4)",
    )
    .bind(&fix_m.recipient_did)
    .bind(rm2_id)
    .bind(&rm2_jkt)
    .bind(now_m)
    .execute(&pool_m)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.device_keys (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
         VALUES ($1, $2, $3, $4, 1, $5)",
    )
    .bind(&fix_m.recipient_did)
    .bind(rm2_id)
    .bind(&rm2_key_id)
    .bind(rm2_pub.as_slice())
    .bind(now_m)
    .execute(&pool_m)
    .await
    .unwrap();
    let rm_period_id: Uuid = sqlx::query_scalar(
        "SELECT participant_period_id FROM chat.participants WHERE conversation_id = $1 AND user_did = $2 AND current_membership = TRUE",
    )
    .bind(fix_m.conversation_id)
    .bind(&fix_m.recipient_did)
    .fetch_one(&pool_m)
    .await
    .unwrap();
    let rm2_leaf_id = Uuid::new_v4();
    let rm2_transition_id = Uuid::new_v4();
    {
        let mut mtx = pool_m.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *mtx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO chat.member_devices (leaf_period_id, participant_period_id, conversation_id, generation, user_did, device_id, leaf_index, basic_credential, leaf_signature_key, leaf_key_id, leaf_auth_generation, origin, joined_state_version, joined_transition_id, joined_seq, active, created_at) \
             VALUES ($1, $2, $3, 0, $4, $5, 99, $6, $7, $8, 1, 'genesis', 1, $9, 1, TRUE, $10)",
        )
        .bind(rm2_leaf_id)
        .bind(rm_period_id)
        .bind(fix_m.conversation_id)
        .bind(&fix_m.recipient_did)
        .bind(rm2_id)
        .bind(format!("{}#{rm2_id}", fix_m.recipient_did).into_bytes())
        .bind(rm2_pub.as_slice())
        .bind(&rm2_key_id)
        .bind(rm2_transition_id)
        .bind(now_m)
        .execute(&mut *mtx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.application_intervals ( \
                 membership_interval_id, conversation_id, generation, recipient_did, \
                 recipient_device_id, start_seq, opening_kind, opening_transition_id, \
                 opening_outer_entry_fingerprint, opening_state_version, opening_group_id, \
                 opening_epoch, opening_group_context_hash, opening_confirmation_tag, \
                 opening_leaf_period_id, created_at \
             ) \
             SELECT $1, conversation_id, generation, recipient_did, \
                    $2, start_seq, opening_kind, $1, \
                    opening_outer_entry_fingerprint, opening_state_version, opening_group_id, \
                    opening_epoch, opening_group_context_hash, opening_confirmation_tag, \
                    $3, created_at \
               FROM chat.application_intervals \
              WHERE conversation_id = $4 AND recipient_did = $5 AND recipient_device_id = $6",
        )
        .bind(rm2_transition_id)
        .bind(rm2_id)
        .bind(rm2_leaf_id)
        .bind(fix_m.conversation_id)
        .bind(&fix_m.recipient_did)
        .bind(fix_m.recipient_device_id)
        .execute(&mut *mtx)
        .await
        .unwrap();
        mtx.commit().await.unwrap();
    }
    let rm2_dev = http::Device {
        did: fix_m.recipient_did.clone(),
        device_id: rm2_id,
        jkt: rm2_jkt,
        signing: rm2_p256,
        jwk: rm2_jwk,
    };

    let sm_ed = Ed25519SigningKey::from_bytes(&fix_m.sender_ed25519_seed);
    let rm1_ed = Ed25519SigningKey::from_bytes(&fix_m.recipient_ed25519_seed);
    let (st_m_s, bm_s) = http::send(
        router_m.clone(),
        http::unsigned_json_request(
            &sm_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&sign_ack_entries_request(
                fix_m.sender_device_id,
                &fix_m.sender_key_id,
                1,
                &sm_ed,
                fix_m.conversation_id,
                0,
                seq_m,
            ))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_m_s, StatusCode::OK, "sender ACK failed: {bm_s}");
    assert_eq!(bm_s["prunedCount"], 0);

    let (st_m_r1, bm_r1) = http::send(
        router_m.clone(),
        http::unsigned_json_request(
            &rm1_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&sign_ack_entries_request(
                fix_m.recipient_device_id,
                &fix_m.recipient_key_id,
                1,
                &rm1_ed,
                fix_m.conversation_id,
                0,
                seq_m,
            ))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_m_r1, StatusCode::OK, "recipient ACK failed: {bm_r1}");
    assert_eq!(
        bm_r1["prunedCount"], 1,
        "one awake recipient leaf ACK satisfies its participant after the 72-hour floor"
    );

    // The test DID cache holds one document per DID. Switch it to the sibling's
    // service-auth key only after the first leaf has finished authenticating.
    http::cache_device_did(&rm2_dev).await;
    let (st_r2, bm_r2) = http::send(
        router_m.clone(),
        http::unsigned_json_request(
            &rm2_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&sign_ack_entries_request(
                rm2_id,
                &rm2_key_id,
                1,
                &rm2_ed,
                fix_m.conversation_id,
                0,
                seq_m,
            ))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st_r2, StatusCode::OK);
    assert_eq!(
        bm_r2["prunedCount"], 0,
        "a later sibling ACK cannot prune the already-retained skeleton twice"
    );
    pool_m.close().await;

    // 4. Now test the 60-day dormancy threshold and 30-day application ceiling!
    let db2 = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool2 = db2.connect(4).await;
    let router2 = build_unified_router(pool2.clone(), None).await;
    let fix2 = seed_clean_slate_application_fixture_unsealed(
        &pool2,
        false,
        self_did,
        Some([0x52; 32]),
        None,
    )
    .await
    .expect("fixture 2");

    let s2_p256 = http::random_p256();
    let s2_jwk = http::public_jwk(&s2_p256);
    let s2_dev = http::Device {
        did: fix2.sender_did.clone(),
        device_id: fix2.sender_device_id,
        jkt: http::jwk_thumbprint(&s2_jwk),
        signing: s2_p256,
        jwk: s2_jwk,
    };
    http::cache_device_did(&s2_dev).await;

    let (st2, sb2) = http::send(
        router2.clone(),
        http::unsigned_json_request(
            &s2_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": fix2.signed_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let seq_a = sb2["entry"]["seq"].as_i64().unwrap();

    // Sender acks `seq_a`, recipient does NOT ack.
    let s2_ed = Ed25519SigningKey::from_bytes(&fix2.sender_ed25519_seed);
    let ack_s2 = sign_ack_entries_request(
        fix2.sender_device_id,
        &fix2.sender_key_id,
        1,
        &s2_ed,
        fix2.conversation_id,
        0,
        seq_a,
    );
    let (st_ack, _) = http::send(
        router2.clone(),
        http::unsigned_json_request(
            &s2_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&ack_s2).unwrap(),
        ),
    )
    .await;
    assert_eq!(st_ack, StatusCode::OK);

    // Keep sender fresh, set recipient just inside the 60-day inactivity window plus its UTC-day allowance -> NOT dormant yet!
    let ref_now = Utc::now();
    sqlx::query(
        "UPDATE chat.devices SET last_active_at = $3 WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fix2.sender_did)
    .bind(fix2.sender_device_id)
    .bind(ref_now)
    .execute(&pool2)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.devices SET last_active_at = $3 WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fix2.recipient_did)
    .bind(fix2.recipient_device_id)
    .bind(ref_now - Duration::days(61) + Duration::minutes(1))
    .execute(&pool2)
    .await
    .unwrap();
    assert_eq!(mark_inactive_devices(&pool2, ref_now).await.unwrap(), 0);

    // Just past the 61-day coarse cutoff marks the recipient
    // dormant, but neither an empty ACK quorum nor an unqualified archive
    // watermark may prune the payload.
    sqlx::query(
        "UPDATE chat.devices SET last_active_at = $3 WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&fix2.recipient_did)
    .bind(fix2.recipient_device_id)
    .bind(ref_now - Duration::days(61) - Duration::minutes(1))
    .execute(&pool2)
    .await
    .unwrap();
    assert_eq!(mark_inactive_devices(&pool2, ref_now).await.unwrap(), 1);

    let (rec_status, rec_dormant_set, seq_a_pruned_unarchived): (String, bool, bool) =
        sqlx::query_as(
            "SELECT d.status, d.dormant_at IS NOT NULL, \
                (SELECT payload_pruned_at IS NOT NULL FROM chat.entries WHERE conversation_id = $3 AND seq = $4) \
             FROM chat.devices d WHERE d.user_did = $1 AND d.device_id = $2",
        )
        .bind(&fix2.recipient_did)
        .bind(fix2.recipient_device_id)
        .bind(fix2.conversation_id)
        .bind(seq_a)
        .fetch_one(&pool2)
        .await
        .unwrap();
    assert_eq!(rec_status, "active");
    assert!(
        rec_dormant_set,
        "dormant_at must be populated on dormancy transition"
    );
    assert!(
        !seq_a_pruned_unarchived,
        "B1(a–b): 60-day dormancy transition must NOT prune un-archived conversation when all recipient devices are dormant"
    );

    // Verify the fail-closed `720h` (`30d`) application ceiling.
    let db3 = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool3 = db3.connect(4).await;
    let router3 = build_unified_router(pool3.clone(), None).await;
    let fix3 = seed_clean_slate_application_fixture_unsealed(
        &pool3,
        false,
        self_did,
        Some([0x53; 32]),
        None,
    )
    .await
    .expect("fixture 3");
    let s3_p256 = http::random_p256();
    let s3_jwk = http::public_jwk(&s3_p256);
    let s3_dev = http::Device {
        did: fix3.sender_did.clone(),
        device_id: fix3.sender_device_id,
        jkt: http::jwk_thumbprint(&s3_jwk),
        signing: s3_p256,
        jwk: s3_jwk,
    };
    http::cache_device_did(&s3_dev).await;
    let (st3, sb3) = http::send(
        router3.clone(),
        http::unsigned_json_request(
            &s3_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": fix3.signed_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    let unacked_seq = sb3["entry"]["seq"].as_i64().unwrap();

    // Un-archived at +73h and +719h: NOT pruned (`< 720h` 30d default I14 TTL)!
    assert_eq!(
        prune_expired_application_payloads(&pool3, Utc::now() + Duration::hours(73))
            .await
            .unwrap(),
        0,
        "B1(d): un-archived conversation must NOT expire at 73h"
    );
    assert_eq!(
        prune_expired_application_payloads(&pool3, Utc::now() + Duration::hours(719))
            .await
            .unwrap(),
        0,
        "B1(d): un-archived conversation must NOT expire before 720h (30d)"
    );
    // At +721h (`> 720h` 30d default TTL): pruned, while genesis control entry at `seq = 1` stays intact!
    assert_eq!(
        prune_expired_application_payloads(&pool3, Utc::now() + Duration::hours(721))
            .await
            .unwrap(),
        1
    );
    let (unacked_pruned, ctrl3_pruned): (bool, bool) = sqlx::query_as(
        "SELECT \
            (SELECT payload_pruned_at IS NOT NULL FROM chat.entries WHERE conversation_id = $1 AND seq = $2), \
            (SELECT payload_pruned_at IS NOT NULL FROM chat.entries WHERE conversation_id = $1 AND seq = 1)",
    )
    .bind(fix3.conversation_id)
    .bind(unacked_seq)
    .fetch_one(&pool3)
    .await
    .unwrap();
    assert!(
        unacked_pruned,
        "unacked applicationEntry > 720h (30d) must be pruned"
    );
    assert!(
        !ctrl3_pruned,
        "control entry at seq=1 must survive TTL sweep"
    );

    pool.close().await;
    pool2.close().await;
    pool3.close().await;
    std::env::remove_var("FEDERATION_TEST_ALLOW_ALL_RELATIONSHIPS");
    std::env::remove_var("APP_ENV");
}

// =============================================================================
// 6. Wave-2 R2 Remediation (`B1`, `B10`, `A6`) End-to-End Regression Suite
// =============================================================================

#[tokio::test]
async fn b1_b10_a6_r2_remediation_end_to_end() {
    let _env_guard = W2D_ENV_LOCK.lock().await;
    let authority_did = "did:web:chat.catbird.blue";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");
    std::env::set_var("FEDERATION_TEST_ALLOW_ALL_RELATIONSHIPS", "true");
    std::env::set_var("APP_ENV", "test");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool = db.connect(6).await;
    let router = build_unified_router(pool.clone(), None).await;

    let fix = seed_clean_slate_application_fixture_unsealed(
        &pool,
        false,
        authority_did,
        Some([0x81; 32]),
        None,
    )
    .await
    .expect("seed B1/B10/A6 fixture");

    let s_p256 = http::random_p256();
    let s_jwk = http::public_jwk(&s_p256);
    let s_dev = http::Device {
        did: fix.sender_did.clone(),
        device_id: fix.sender_device_id,
        jkt: http::jwk_thumbprint(&s_jwk),
        signing: s_p256,
        jwk: s_jwk,
    };
    http::cache_device_did(&s_dev).await;

    let r1_p256 = http::random_p256();
    let r1_jwk = http::public_jwk(&r1_p256);
    let r1_dev = http::Device {
        did: fix.recipient_did.clone(),
        device_id: fix.recipient_device_id,
        jkt: http::jwk_thumbprint(&r1_jwk),
        signing: r1_p256,
        jwk: r1_jwk,
    };
    http::cache_device_did(&r1_dev).await;

    // Publish an `#applicationEntry` (`seq_app`).
    let (st_send, sb_send) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &s_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": fix.signed_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(st_send, StatusCode::OK, "sendMessage failed: {sb_send}");
    let seq_app = sb_send["entry"]["seq"].as_i64().unwrap();
    let real_msg_id: Uuid = sqlx::query_scalar(
        "SELECT message_id FROM chat.entries WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(fix.conversation_id)
    .bind(seq_app)
    .fetch_one(&pool)
    .await
    .unwrap();
    let high_signed_request = fix.next_sender_signed_request();
    let (st_high, sb_high) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &s_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": high_signed_request })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st_high,
        StatusCode::OK,
        "second sendMessage failed: {sb_high}"
    );
    let seq_high = sb_high["entry"]["seq"].as_i64().unwrap();
    assert!(seq_high > seq_app);
    let high_msg_id: Uuid = sqlx::query_scalar(
        "SELECT message_id FROM chat.entries WHERE conversation_id = $1 AND seq = $2",
    )
    .bind(fix.conversation_id)
    .bind(seq_high)
    .fetch_one(&pool)
    .await
    .unwrap();

    // -------------------------------------------------------------------------
    // Part A (`A6`): `prepare_local_entry_wake` queries `(actor_did, actor_device_id)`
    // from `chat.entries` inside `tx` and excludes the producing sender device
    // even when `signedRequest` has been stripped from the outbound entry JSON!
    // -------------------------------------------------------------------------
    for (did, dev_id, key_id, push_key) in [
        (
            &fix.sender_did,
            fix.sender_device_id,
            &fix.sender_key_id,
            "pk_sender_0123456789abcdef",
        ),
        (
            &fix.recipient_did,
            fix.recipient_device_id,
            &fix.recipient_key_id,
            "pk_recip_0123456789abcdef0",
        ),
    ] {
        sqlx::query(
            "INSERT INTO chat.push_gateway_bindings \
                (user_did, device_id, gateway_url, app_id, push_key, key_id, auth_generation, signed_at, updated_at) \
             VALUES ($1, $2, 'https://nest.catbird.blue/xrpc/blue.catbird.push.deliver', 'blue.catbird.ios', $3, $4, 1, clock_timestamp(), clock_timestamp())",
        )
        .bind(did)
        .bind(dev_id)
        .bind(push_key)
        .bind(key_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    let stripped_entry = json!({
        "$type": "blue.catbird.chat.defs#applicationEntry",
        "conversationId": fix.conversation_id.to_string(),
        "seq": seq_app,
        "generation": 0,
    });
    let mut wake_tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *wake_tx)
        .await
        .unwrap();
    sqlx::query("UPDATE chat.participants SET ds_did = NULL WHERE conversation_id = $1")
        .bind(fix.conversation_id)
        .execute(&mut *wake_tx)
        .await
        .unwrap();
    let prepared_wake = catbird_server::push_gateway::client::prepare_local_entry_wake(
        &mut wake_tx,
        &stripped_entry,
    )
    .await
    .expect("prepare_local_entry_wake")
    .expect("must return wake for recipient");
    wake_tx.rollback().await.unwrap();
    assert_eq!(
        prepared_wake.candidates(),
        &[(fix.recipient_did.clone(), fix.recipient_device_id)],
        "A6: stripped entry JSON must still exclude producing sender device and wake only recipient"
    );

    // -------------------------------------------------------------------------
    // Part B (`B1(c)`): Un-archived conversation with active `R1` (acked) +
    // dormant `R2` (unacked) must NOT prune before `received_at <= now - 72h`,
    // and prunes once `received_at` ages past the `72h` minimum retention floor!
    // -------------------------------------------------------------------------
    let r2_id = Uuid::new_v4();
    let r2_ed = Ed25519SigningKey::from_bytes(&[0x82; 32]);
    let r2_pub = r2_ed.verifying_key().to_bytes();
    let r2_key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
        .bind(r2_pub.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
    let r2_p256 = http::random_p256();
    let r2_jwk = http::public_jwk(&r2_p256);
    let r2_jkt = http::jwk_thumbprint(&r2_jwk);
    let now_ts: chrono::DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let dormant_ts = now_ts - Duration::days(62);
    sqlx::query(
        "INSERT INTO chat.devices (user_did, device_id, device_name, status, dpop_jkt, auth_generation, capabilities, created_at, updated_at, last_active_at, dormant_at) \
         VALUES ($1, $2, 'Recipient Dormant iPad', 'active', $3, 1, chat.protocol_capabilities(), $4, $4, $4, $4)",
    )
    .bind(&fix.recipient_did)
    .bind(r2_id)
    .bind(&r2_jkt)
    .bind(dormant_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.device_keys (user_did, device_id, key_id, signing_public_key, enrollment_auth_generation, created_at) \
         VALUES ($1, $2, $3, $4, 1, $5)",
    )
    .bind(&fix.recipient_did)
    .bind(r2_id)
    .bind(&r2_key_id)
    .bind(r2_pub.as_slice())
    .bind(dormant_ts)
    .execute(&pool)
    .await
    .unwrap();
    let r_period_id: Uuid = sqlx::query_scalar(
        "SELECT participant_period_id FROM chat.participants WHERE conversation_id = $1 AND user_did = $2 AND current_membership = TRUE",
    )
    .bind(fix.conversation_id)
    .bind(&fix.recipient_did)
    .fetch_one(&pool)
    .await
    .unwrap();
    let r2_leaf_id = Uuid::new_v4();
    let r2_tx_id = Uuid::new_v4();
    {
        let mut mtx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *mtx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO chat.member_devices (leaf_period_id, participant_period_id, conversation_id, generation, user_did, device_id, leaf_index, basic_credential, leaf_signature_key, leaf_key_id, leaf_auth_generation, origin, joined_state_version, joined_transition_id, joined_seq, active, created_at) \
             VALUES ($1, $2, $3, 0, $4, $5, 98, $6, $7, $8, 1, 'genesis', 1, $9, 1, TRUE, $10)",
        )
        .bind(r2_leaf_id)
        .bind(r_period_id)
        .bind(fix.conversation_id)
        .bind(&fix.recipient_did)
        .bind(r2_id)
        .bind(format!("{}#{r2_id}", fix.recipient_did).into_bytes())
        .bind(r2_pub.as_slice())
        .bind(&r2_key_id)
        .bind(r2_tx_id)
        .bind(dormant_ts)
        .execute(&mut *mtx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.application_intervals ( \
                 membership_interval_id, conversation_id, generation, recipient_did, \
                 recipient_device_id, start_seq, opening_kind, opening_transition_id, \
                 opening_outer_entry_fingerprint, opening_state_version, opening_group_id, \
                 opening_epoch, opening_group_context_hash, opening_confirmation_tag, \
                 opening_leaf_period_id, created_at \
             ) \
             SELECT $1, conversation_id, generation, recipient_did, \
                    $2, start_seq, opening_kind, $1, \
                    opening_outer_entry_fingerprint, opening_state_version, opening_group_id, \
                    opening_epoch, opening_group_context_hash, opening_confirmation_tag, \
                    $3, created_at \
               FROM chat.application_intervals \
              WHERE conversation_id = $4 AND recipient_did = $5 AND recipient_device_id = $6",
        )
        .bind(r2_tx_id)
        .bind(r2_id)
        .bind(r2_leaf_id)
        .bind(fix.conversation_id)
        .bind(&fix.recipient_did)
        .bind(fix.recipient_device_id)
        .execute(&mut *mtx)
        .await
        .unwrap();
        mtx.commit().await.unwrap();
    }

    let s_ed = Ed25519SigningKey::from_bytes(&fix.sender_ed25519_seed);
    let r1_ed = Ed25519SigningKey::from_bytes(&fix.recipient_ed25519_seed);
    let (_, ack_s) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &s_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&sign_ack_entries_request(
                fix.sender_device_id,
                &fix.sender_key_id,
                1,
                &s_ed,
                fix.conversation_id,
                0,
                seq_app,
            ))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(ack_s["prunedCount"], 0);

    // Active `R1` acks while `received_at` is fresh and `R2` is dormant & unacked -> must hold (`0` pruned)!
    let (_, ack_r1_fresh) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &r1_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&sign_ack_entries_request(
                fix.recipient_device_id,
                &fix.recipient_key_id,
                1,
                &r1_ed,
                fix.conversation_id,
                0,
                seq_app,
            ))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        ack_r1_fresh["prunedCount"], 0,
        "B1(c): fresh un-archived entry must NOT prune while dormant sibling R2 has not acked"
    );

    // -------------------------------------------------------------------------
    // Part C (`B1` 30d ceiling):
    // Dormant sibling R2 keeps unacked entries past 73h; only the 30-day ceiling
    // prunes them when R2 never acks.
    // -------------------------------------------------------------------------
    sqlx::query("DELETE FROM chat.device_entry_acks WHERE conversation_id = $1")
        .bind(fix.conversation_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        prune_expired_application_payloads(&pool, Utc::now() + Duration::hours(73))
            .await
            .unwrap(),
        0,
        "unacked entry must not prune at 73h"
    );
    assert_eq!(
        prune_expired_application_payloads(&pool, Utc::now() + Duration::hours(721))
            .await
            .unwrap(),
        2,
        "the 30-day ceiling still prunes both application payloads"
    );

    // -------------------------------------------------------------------------
    // Part D (`B10`):
    // 1) A federated device aged 90d is NOT marked dormant by `mark_inactive_devices`.
    // 2) Aging a pending sibling never auto-promotes it on auth or sweep. Its
    //    active sibling can see and deny it even after the old 72h boundary.
    // -------------------------------------------------------------------------
    let fed_dev_id = Uuid::new_v4();
    let aged_90d = Utc::now() - Duration::days(90);
    sqlx::query("INSERT INTO chat.principals (user_did, created_at) VALUES ('did:web:r2-fed-peer.catbird.blue', $1) ON CONFLICT DO NOTHING")
        .bind(aged_90d)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices (user_did, device_id, device_name, status, dpop_jkt, device_origin, auth_generation, capabilities, created_at, updated_at, last_active_at, dormant_at) \
         VALUES ('did:web:r2-fed-peer.catbird.blue', $1, 'remote phone', 'active', NULL, 'federated', 1, chat.protocol_capabilities(), $2, $2, $2, NULL)",
    )
    .bind(fed_dev_id)
    .bind(aged_90d)
    .execute(&pool)
    .await
    .unwrap();
    let _ = mark_inactive_devices(&pool, Utc::now()).await.unwrap();
    let fed_dormant: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        "SELECT dormant_at FROM chat.devices WHERE user_did = 'did:web:r2-fed-peer.catbird.blue' AND device_id = $1",
    )
    .bind(fed_dev_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        fed_dormant.is_none(),
        "B10: an imported federated device must never be marked dormant by local inactivity sweep"
    );

    let alice_acct = AccountIdentity::create().await;
    let alice_d1 = DeviceIdentity::build(&alice_acct, "Alice Primary", 2);
    let alice_d2 = DeviceIdentity::build(&alice_acct, "Alice Hold Sibling", 2);
    let (st_d1, _) = http::send(router.clone(), alice_d1.enroll_request()).await;
    assert_eq!(st_d1, StatusCode::OK);
    let (st_d2, b_d2) = http::send(router.clone(), alice_d2.enroll_request()).await;
    assert_eq!(st_d2, StatusCode::OK);
    assert_eq!(b_d2["device"]["status"], "pending_approval");

    // At 71h (`< 72h` hold): still `pending_approval` (`401 NotAuthorized`).
    {
        let mut tx71 = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx71)
            .await
            .unwrap();
        sqlx::query("UPDATE chat.devices SET created_at = clock_timestamp() - interval '71 hours' WHERE user_did = $1 AND device_id = $2")
            .bind(&alice_acct.did)
            .bind(alice_d2.device_id)
            .execute(&mut *tx71)
            .await
            .unwrap();
        tx71.commit().await.unwrap();
    }
    let (st_71h, _) = http::send(
        router.clone(),
        alice_d2.dpop_get_request(
            "blue.catbird.chat.getDevices",
            &format!("userDids={}", fix.recipient_did),
        ),
    )
    .await;
    assert_eq!(
        st_71h,
        StatusCode::UNAUTHORIZED,
        "B10: pending_approval sibling < 72h must stay gated"
    );

    // At 73h the pending device still has no authority. Neither a background
    // sweep nor ordinary authentication is a recovery approval action.
    {
        let mut tx73 = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx73)
            .await
            .unwrap();
        sqlx::query("UPDATE chat.devices SET created_at = clock_timestamp() - interval '73 hours' WHERE user_did = $1 AND device_id = $2")
            .bind(&alice_acct.did)
            .bind(alice_d2.device_id)
            .execute(&mut *tx73)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE chat.device_promotion_audit \
                SET recorded_at = clock_timestamp() - interval '73 hours' \
              WHERE user_did = $1 AND device_id = $2 AND event_kind = 'pending_notice'",
        )
        .bind(&alice_acct.did)
        .bind(alice_d2.device_id)
        .execute(&mut *tx73)
        .await
        .unwrap();
        tx73.commit().await.unwrap();
    }
    let _ = mark_inactive_devices(&pool, Utc::now()).await.unwrap();
    let still_pending: String = sqlx::query_scalar(
        "SELECT status FROM chat.devices WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&alice_acct.did)
    .bind(alice_d2.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(still_pending, "pending_approval");
    let (st_73h_dir, _) = http::send(
        router.clone(),
        alice_d2.dpop_get_request(
            "blue.catbird.chat.getDevices",
            &format!("userDids={}", fix.recipient_did),
        ),
    )
    .await;
    assert_eq!(
        st_73h_dir,
        StatusCode::UNAUTHORIZED,
        "pending sibling must not silently promote on DPoP auth after 72h"
    );
    let (st_73h_convos, _) = http::send(
        router.clone(),
        alice_d2.bearer_get_request(
            "blue.catbird.chat.getConversations",
            &format!("actorDeviceId={}", alice_d2.device_id),
        ),
    )
    .await;
    assert_eq!(
        st_73h_convos,
        StatusCode::UNAUTHORIZED,
        "pending sibling must not silently promote on Bearer read authority"
    );

    let (own_status, own_body) = http::send(
        router.clone(),
        alice_d1.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(own_status, StatusCode::OK);
    assert!(own_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |item| item["device"]["deviceId"] == alice_d2.device_id.to_string()
                && item["device"]["status"] == "pending_approval"
        ));
    let pending_notice_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.device_promotion_audit \
          WHERE user_did = $1 AND device_id = $2 AND event_kind = 'pending_notice'",
    )
    .bind(&alice_acct.did)
    .bind(alice_d2.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        pending_notice_count, 1,
        "pending enrollment must be audited"
    );

    let deny = alice_d1.revocation_wrapper(alice_d2.device_id, 1);
    let (deny_status, deny_body) = http::send(
        router.clone(),
        alice_d1.dpop_signed_post_request("blue.catbird.chat.revokeDevice", &deny),
    )
    .await;
    assert_eq!(deny_status, StatusCode::OK, "{deny_body}");
    assert_eq!(deny_body["device"]["status"], "revoked");
    let promoted_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.device_promotion_audit \
          WHERE user_did = $1 AND device_id = $2 AND event_kind = 'recovery_promoted'",
    )
    .bind(&alice_acct.did)
    .bind(alice_d2.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(promoted_count, 0, "a denied device must not be promoted");

    pool.close().await;
    std::env::remove_var("FEDERATION_TEST_ALLOW_ALL_RELATIONSHIPS");
    std::env::remove_var("APP_ENV");
}

/// Move a pending device's enrollment back by `days`: both its coarse
/// `last_active_at` day and its precise pending notice, which are the two
/// clocks the pending-device expiry sweep reads.
async fn age_pending_enrollment(pool: &sqlx::PgPool, device: &DeviceIdentity, days: i64) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.devices \
            SET last_active_at = date_trunc('day', clock_timestamp() AT TIME ZONE 'UTC') \
                                 AT TIME ZONE 'UTC' - make_interval(days => $3::int), \
                created_at = created_at - make_interval(days => $3::int), \
                updated_at = updated_at - make_interval(days => $3::int) \
          WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&device.did)
    .bind(device.device_id)
    .bind(days as i32)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.device_promotion_audit \
            SET recorded_at = recorded_at - make_interval(days => $3::int) \
          WHERE user_did = $1 AND device_id = $2 AND event_kind = 'pending_notice'",
    )
    .bind(&device.did)
    .bind(device.device_id)
    .bind(days as i32)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn device_status(pool: &sqlx::PgPool, device: &DeviceIdentity) -> String {
    sqlx::query_scalar("SELECT status FROM chat.devices WHERE user_did = $1 AND device_id = $2")
        .bind(&device.did)
        .bind(device.device_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn insert_push_binding(pool: &sqlx::PgPool, device: &DeviceIdentity) {
    sqlx::query(
        "INSERT INTO chat.push_gateway_bindings \
            (user_did, device_id, gateway_url, app_id, push_key, key_id, auth_generation, signed_at, updated_at) \
         VALUES ($1, $2, 'https://nest.catbird.blue/xrpc/blue.catbird.push.deliver', 'blue.catbird.ios', $3, $4, 1, clock_timestamp(), clock_timestamp())",
    )
    .bind(&device.did)
    .bind(device.device_id)
    .bind(format!("pk_{}", device.device_id.simple()))
    .bind(&device.key_id)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn abandoned_pending_devices_expire_through_the_revoked_state() {
    use catbird_server::chat_protocol::repository::expiry_sweep::expire_abandoned_pending_devices;

    let _env_guard = W2D_ENV_LOCK.lock().await;
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.example.net");
    let db = common::fresh_db::fresh_fully_migrated_db("chat_w2d_").await;
    let pool = db.connect(6).await;
    let resolver = Arc::new(
        DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            "did:web:chat.catbird.blue".to_owned(),
            "https://chat.example.net".to_owned(),
            None,
            300,
        )
        .with_user_did_resolver_hook(Arc::new(|_did| {
            Some(Ok(catbird_server::federation::resolver::DsEndpoint {
                did: "did:web:chat.catbird.blue".to_owned(),
                endpoint: "https://chat.example.net".to_owned(),
                supported_cipher_suites: None,
                federation_capabilities: None,
            }))
        })),
    );
    let router = build_unified_router(pool.clone(), Some(resolver)).await;
    let window = Duration::days(7);

    let alice = AccountIdentity::create().await;
    let bob = AccountIdentity::create().await;
    let phone = DeviceIdentity::build(&alice, "Phone", 2);
    let laptop = DeviceIdentity::build(&alice, "Laptop", 2);
    let tablet = DeviceIdentity::build(&alice, "Tablet", 1);
    let bob_phone = DeviceIdentity::build(&bob, "Bob Phone", 1);
    let bob_spare = DeviceIdentity::build(&bob, "Bob Spare", 1);
    for (device, expected) in [
        (&phone, "active"),
        (&laptop, "pending_approval"),
        (&tablet, "pending_approval"),
        (&bob_phone, "active"),
        (&bob_spare, "pending_approval"),
    ] {
        let (status, body) = http::send(router.clone(), device.enroll_request()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["device"]["status"], expected);
    }
    insert_push_binding(&pool, &phone).await;
    insert_push_binding(&pool, &laptop).await;

    // The laptop and Bob's spare were abandoned eight days ago. One of the
    // laptop's packages has also outlived its own lifetime, so it retires as
    // `expired` at that lifetime rather than `revoked`. The phone is an active
    // device last seen 30 days ago, and the tablet enrolled today.
    age_pending_enrollment(&pool, &laptop, 8).await;
    age_pending_enrollment(&pool, &bob_spare, 8).await;
    let lapsed_package: Vec<u8> = {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *tx)
            .await
            .unwrap();
        let lapsed: Vec<u8> = sqlx::query_scalar(
            "UPDATE chat.key_packages \
                SET not_before = clock_timestamp() - interval '4 hours', \
                    created_at = clock_timestamp() - interval '3 hours', \
                    not_after = date_trunc('milliseconds', clock_timestamp() - interval '1 hour') \
              WHERE key_package_ref = ( \
                    SELECT key_package_ref FROM chat.key_packages \
                     WHERE owner_did = $1 AND owner_device_id = $2 \
                     ORDER BY key_package_ref LIMIT 1) \
          RETURNING key_package_ref",
        )
        .bind(&laptop.did)
        .bind(laptop.device_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE chat.devices SET last_active_at = last_active_at - interval '30 days' \
              WHERE user_did = $1 AND device_id = $2",
        )
        .bind(&phone.did)
        .bind(phone.device_id)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        lapsed
    };

    // 1. A request that holds Bob's principal lock (enrollment, approval, a
    //    sibling revocation) makes the sweep skip his spare instead of waiting.
    let mut bob_lock = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM chat.principals WHERE user_did = $1 FOR UPDATE")
        .bind(&bob.did)
        .execute(&mut *bob_lock)
        .await
        .unwrap();
    let first = expire_abandoned_pending_devices(&pool, Utc::now(), window, 100)
        .await
        .unwrap();
    bob_lock.rollback().await.unwrap();
    assert_eq!(first.errors, 0, "{first:?}");
    assert_eq!(first.skipped, 1, "{first:?}");
    assert_eq!(first.expired.len(), 1, "{first:?}");
    assert_eq!(first.expired[0].user_did, alice.did);
    assert_eq!(first.expired[0].device_id, laptop.device_id);
    assert_eq!(device_status(&pool, &bob_spare).await, "pending_approval");

    // 2. The laptop is revoked through the ordinary terminal state: a
    //    server-authored `pending_expiry` revocation with no signer, its key
    //    revoked, every package retired, its push binding gone.
    let (status, revoked_at, revocation_id): (String, Option<chrono::DateTime<Utc>>, Option<Uuid>) =
        sqlx::query_as(
            "SELECT status, revoked_at, revocation_id FROM chat.devices \
              WHERE user_did = $1 AND device_id = $2",
        )
        .bind(&laptop.did)
        .bind(laptop.device_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "revoked");
    assert_eq!(revocation_id, Some(first.expired[0].revocation_id));
    let (kind, actor_did, signature_present): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT revocation_kind, actor_did, signature IS NOT NULL \
           FROM chat.device_revocations WHERE revocation_id = $1",
    )
    .bind(first.expired[0].revocation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kind, "pending_expiry");
    assert_eq!(actor_did, None);
    assert!(!signature_present);
    let live_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.device_keys \
          WHERE user_did = $1 AND device_id = $2 AND revoked_at IS NULL",
    )
    .bind(&laptop.did)
    .bind(laptop.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_keys, 0);
    let packages: Vec<(Vec<u8>, String, Option<Uuid>, Option<chrono::DateTime<Utc>>)> =
        sqlx::query_as(
            "SELECT key_package_ref, status, terminal_revocation_id, terminal_at \
               FROM chat.key_packages WHERE owner_did = $1 AND owner_device_id = $2 \
              ORDER BY key_package_ref",
        )
        .bind(&laptop.did)
        .bind(laptop.device_id)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(packages.len(), 2);
    for (package_ref, status, terminal_revocation_id, terminal_at) in &packages {
        if *package_ref == lapsed_package {
            assert_eq!(status, "expired");
            assert_eq!(*terminal_revocation_id, None);
        } else {
            assert_eq!(status, "revoked");
            assert_eq!(*terminal_revocation_id, revocation_id);
            assert_eq!(*terminal_at, revoked_at);
        }
    }
    let bindings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.push_gateway_bindings WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&laptop.did)
    .bind(laptop.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bindings, 0);

    // 3. Active and recently enrolled devices are never touched, however long
    //    an active device has been quiet.
    assert_eq!(device_status(&pool, &phone).await, "active");
    assert_eq!(device_status(&pool, &tablet).await, "pending_approval");
    let phone_bindings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.push_gateway_bindings WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&phone.did)
    .bind(phone.device_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(phone_bindings, 1);

    // 4. Approving the expired laptop fails cleanly: it is revoked.
    let approve = phone.approval_wrapper(&laptop, 1, Uuid::new_v4());
    let (approve_status, approve_body) = http::send(
        router.clone(),
        phone.dpop_signed_post_request("blue.catbird.chat.approveDevice", &approve),
    )
    .await;
    assert_eq!(approve_status, StatusCode::UNAUTHORIZED, "{approve_body}");
    assert_eq!(approve_body["error"], "DeviceRevoked");
    assert_eq!(device_status(&pool, &laptop).await, "revoked");

    // 5. Once the lock is released the next pass expires Bob's spare, and
    //    subsequent requests from Bob's spare fail with DeviceRevoked.
    let second = expire_abandoned_pending_devices(&pool, Utc::now(), window, 100)
        .await
        .unwrap();
    assert_eq!(second.errors, 0, "{second:?}");
    assert_eq!(second.expired.len(), 1, "{second:?}");
    assert_eq!(second.expired[0].device_id, bob_spare.device_id);
    let (spare_status, spare_body) = http::send(
        router.clone(),
        bob_spare.dpop_get_request("blue.catbird.chat.getOwnDevices", ""),
    )
    .await;
    assert_eq!(spare_status, StatusCode::UNAUTHORIZED, "{spare_body}");
    assert_eq!(device_status(&pool, &bob_spare).await, "revoked");

    // 6. The pass is idempotent: nothing is left to expire.
    let third = expire_abandoned_pending_devices(&pool, Utc::now(), window, 100)
        .await
        .unwrap();
    assert!(third.expired.is_empty(), "{third:?}");
    assert_eq!(third.errors, 0);

    // 7. A device that was approved is never expired, even with an aged notice.
    let approve_tablet = phone.approval_wrapper(&tablet, 1, Uuid::new_v4());
    let (approve_status, approve_body) = http::send(
        router.clone(),
        phone.dpop_signed_post_request("blue.catbird.chat.approveDevice", &approve_tablet),
    )
    .await;
    assert_eq!(approve_status, StatusCode::OK, "{approve_body}");
    age_pending_enrollment(&pool, &tablet, 30).await;
    let fourth = expire_abandoned_pending_devices(&pool, Utc::now(), window, 100)
        .await
        .unwrap();
    assert!(fourth.expired.is_empty(), "{fourth:?}");
    assert_eq!(device_status(&pool, &tablet).await, "active");

    // 8. The database refuses a server-authored expiry of an active device,
    //    whatever writes it.
    let mut tx = pool.begin().await.unwrap();
    let forged = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO chat.device_revocations \
            (revocation_id, revocation_kind, target_did, target_device_id, \
             target_auth_generation, accepted_at) \
         VALUES ($1, 'pending_expiry', $2, $3, 1, date_trunc('milliseconds', clock_timestamp()))",
    )
    .bind(forged)
    .bind(&phone.did)
    .bind(phone.device_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    let forged_revoke = sqlx::query(
        "UPDATE chat.devices SET status = 'revoked', \
                revoked_at = date_trunc('milliseconds', clock_timestamp()), \
                revocation_id = $3, updated_at = clock_timestamp() \
          WHERE user_did = $1 AND device_id = $2",
    )
    .bind(&phone.did)
    .bind(phone.device_id)
    .bind(forged)
    .execute(&mut *tx)
    .await;
    let error = forged_revoke.expect_err("an active device must not be expired");
    assert!(
        error
            .to_string()
            .contains("pending device expiry may only revoke a pending device"),
        "{error}"
    );
    tx.rollback().await.unwrap();
    assert_eq!(device_status(&pool, &phone).await, "active");
}
