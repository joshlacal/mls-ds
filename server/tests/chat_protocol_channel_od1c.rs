//! Wave 4 Task W4-1: OD-1C `Od1cDelegationAuthorizer` + `setWorkspaceBinding` +
//! linkless OD-1C `approvalRequired` knocks integration tests (real PostgreSQL 16 +
//! real Axum chat router + real loopback mock `group-host` over `SsrfGuardedOd1cTransport`).
//!
//! Pinned Review Focus #4 scenarios covered end-to-end:
//! 1. `test_od1c_set_workspace_binding_and_create_conversation_initial_binding`
//! 2. `test_od1c_public_read_space_rejected`
//! 3. `test_od1c_429_never_grants_stale_allow_and_respects_per_caller_budget`
//! 4. `test_od1c_ejection_blocks_join_immediately_and_send_after_cache`
//! 5. `test_od1c_unreachable_host_15min_send_grace_refuses_join`
//! 6. `test_od1c_approval_required_knock_without_invite_link_id`

mod common;

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use axum::{
    extract::State as AxumState,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use openmls::prelude::{
    tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, GroupId, KeyPackage,
    Lifetime, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, ProtocolVersion, StagedWelcome, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use p256::ecdsa::{signature::Signer as _, Signature as P256Signature};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tower::ServiceExt;
use uuid::Uuid;

use catbird_server::{
    chat_protocol::{
        channel_auth::{
            od1c::{
                ManualOd1cClock, Od1cClock, Od1cConfig, Od1cDelegationAuthorizer,
                OD1C_SHARD_IP_HEADER,
            },
            WORKSPACE_HOST_STALE_ALLOW_HEADER,
        },
        snapshot::{PublicGroupSnapshotCoordinate, PublicGroupSnapshotLifecycle},
        test_support::sign_mutation_json_for_test,
        wire::{
            validate_group_info, validate_key_package, GroupInfoValidationPolicy,
            KeyPackageValidationPolicy, MAX_GROUP_INFO_WIRE_BYTES, MAX_KEY_PACKAGE_WIRE_BYTES,
            XWING_CIPHERSUITE,
        },
    },
    storage::DbPool,
};
use common::{fresh_db::fresh_fully_migrated_db, http_acceptance as http};

const DEFAULT_DS_DID: &str = "did:web:chat.catbird.blue";
const TEST_GROUP_DID: &str = "did:web:team.groups.catbird.blue";
const TEST_OTHER_GROUP_DID: &str = "did:web:other.groups.catbird.blue";
const DEFAULT_SPACE_URI: &str =
    "at:space/did:web:team.groups.catbird.blue/blue.catbird.chat.channels/default";
const OFFICERS_SPACE_URI: &str =
    "at:space/did:web:team.groups.catbird.blue/blue.catbird.chat.channels/officers";

static SERVICE_DID_INIT: std::sync::Once = std::sync::Once::new();

fn ensure_test_env() {
    SERVICE_DID_INIT.call_once(|| {
        std::env::set_var("SERVICE_DID", DEFAULT_DS_DID);
        let _ = tracing_subscriber::fmt()
            .with_env_filter("error")
            .with_test_writer()
            .try_init();
    });
}

// ============================================================================
// Real loopback mock `group-host` (`POST /xrpc/com.atproto.space.authorizeSpaceSync`)
// ============================================================================

#[derive(Clone, Debug)]
struct RecordedAuthSyncCall {
    space: String,
    credential_key: String,
    delegation_token: Option<String>,
    shard_ip_header: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MockHostOverride {
    Unreachable503,
    RateLimited429(u64),
    TokenRejected400,
}

#[derive(Default)]
struct MockGroupHostState {
    public_read_spaces: HashSet<String>,
    ejected_dids: HashSet<String>,
    host_override: Option<MockHostOverride>,
    calls: Vec<RecordedAuthSyncCall>,
}

struct MockGroupHostHandle {
    base_url: String,
    state: Arc<Mutex<MockGroupHostState>>,
    _server_task: tokio::task::JoinHandle<()>,
}

impl MockGroupHostHandle {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockGroupHostState::default()));
        let app = Router::new()
            .route(
                "/xrpc/com.atproto.space.authorizeSpaceSync",
                post(mock_authorize_space_sync),
            )
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock group-host");
        let addr = listener.local_addr().expect("local addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base_url: format!("http://{addr}"),
            state,
            _server_task: server_task,
        }
    }

    fn set_public_read(&self, space_uri: &str, public_read: bool) {
        let mut st = self.state.lock().unwrap();
        if public_read {
            st.public_read_spaces.insert(space_uri.to_owned());
        } else {
            st.public_read_spaces.remove(space_uri);
        }
    }

    fn set_ejected(&self, did: &str, ejected: bool) {
        let mut st = self.state.lock().unwrap();
        if ejected {
            st.ejected_dids.insert(did.to_owned());
        } else {
            st.ejected_dids.remove(did);
        }
    }

    fn set_override(&self, ov: Option<MockHostOverride>) {
        self.state.lock().unwrap().host_override = ov;
    }

    fn calls(&self) -> Vec<RecordedAuthSyncCall> {
        self.state.lock().unwrap().calls.clone()
    }

    fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    fn authenticated_call_count(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.delegation_token.is_some())
            .count()
    }
}

async fn mock_authorize_space_sync(
    AxumState(state): AxumState<Arc<Mutex<MockGroupHostState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let space = body
        .get("space")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let credential_key = body
        .get("credentialKey")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let delegation_token = body
        .get("delegationToken")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let shard_ip_header = headers
        .get(OD1C_SHARD_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let (is_public, is_ejected, host_override) = {
        let mut st = state.lock().unwrap();
        st.calls.push(RecordedAuthSyncCall {
            space: space.clone(),
            credential_key,
            delegation_token: delegation_token.clone(),
            shard_ip_header,
        });
        let iss = delegation_token
            .as_deref()
            .and_then(extract_jwt_iss_unverified);
        let is_ejected = iss
            .as_deref()
            .is_some_and(|did| st.ejected_dids.contains(did));
        (
            st.public_read_spaces.contains(&space),
            is_ejected,
            st.host_override,
        )
    };

    if matches!(host_override, Some(MockHostOverride::Unreachable503)) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "ServiceUnavailable" })),
        )
            .into_response();
    }

    // Unauthenticated `publicRead` probe path (no `delegationToken`).
    if delegation_token.is_none() {
        return if is_public {
            (
                StatusCode::OK,
                Json(json!({ "credential": "public-read-space-sync-credential" })),
            )
                .into_response()
        } else {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "SpaceNotFound" })),
            )
                .into_response()
        };
    }

    if let Some(MockHostOverride::RateLimited429(retry_after)) = host_override {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "RateLimitExceeded" })),
        )
            .into_response();
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from_str(&retry_after.to_string()).unwrap(),
        );
        return resp;
    }
    if matches!(host_override, Some(MockHostOverride::TokenRejected400)) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "InvalidDelegationToken" })),
        )
            .into_response();
    }
    if is_ejected {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "SpaceNotFound" })),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        Json(json!({ "credential": "ephemeral-space-sync-cred-discard-immediately" })),
    )
        .into_response()
}

fn extract_jwt_iss_unverified(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.get("iss").and_then(Value::as_str).map(str::to_owned)
}

fn mint_delegation_jwt(
    issuer: &Identity,
    group_did: &str,
    space_uri: &str,
    now: DateTime<Utc>,
    exp_offset_secs: i64,
) -> String {
    mint_custom_delegation_jwt(
        issuer,
        "atproto-space-delegation+jwt",
        "#atproto",
        &issuer.device.did,
        space_uri,
        &format!("{group_did}#atproto_pds"),
        now.timestamp(),
        now.timestamp() + exp_offset_secs,
    )
}

#[allow(clippy::too_many_arguments)]
fn mint_custom_delegation_jwt(
    signer: &Identity,
    typ: &str,
    kid: &str,
    iss: &str,
    sub: &str,
    aud: &str,
    iat: i64,
    exp: i64,
) -> String {
    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "typ": typ,
            "alg": "ES256",
            "kid": kid,
        }))
        .unwrap(),
    );
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": iss,
            "sub": sub,
            "aud": aud,
            "iat": iat,
            "exp": exp,
            "jti": Uuid::new_v4().hyphenated().to_string(),
        }))
        .unwrap(),
    );
    let input = format!("{header}.{claims}");
    let sig: P256Signature = signer.device.signing.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn build_od1c_authorizer(
    mock_host: &MockGroupHostHandle,
    clock: Arc<ManualOd1cClock>,
) -> Arc<Od1cDelegationAuthorizer> {
    let mut overrides = HashMap::new();
    overrides.insert(TEST_GROUP_DID.to_owned(), mock_host.base_url.clone());
    overrides.insert(TEST_OTHER_GROUP_DID.to_owned(), mock_host.base_url.clone());
    let cfg = Od1cConfig {
        local_origin_overrides: overrides,
        ..Od1cConfig::default()
    };
    Arc::new(
        Od1cDelegationAuthorizer::with_http_transport_and_clock(cfg, clock)
            .expect("build OD-1C authorizer"),
    )
}

// ============================================================================
// HTTP + Identity + MLS Helpers
// ============================================================================

async fn send_post_json_with_headers(
    router: &Router,
    device: &http::Device,
    nsid: &str,
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Value) {
    http::cache_device_did(device).await;
    let resp = router
        .clone()
        .oneshot(http::unsigned_json_request(device, nsid, body))
        .await
        .expect("response");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    let json_val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json_val)
}

async fn send_post_json(
    router: &Router,
    device: &http::Device,
    nsid: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let (st, _, val) = send_post_json_with_headers(router, device, nsid, body).await;
    (st, val)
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
        let did = http::random_did();
        Self::enroll_for_did(pool, &did, true).await
    }

    async fn enroll_sibling(pool: &DbPool, existing: &Identity) -> Self {
        Self::enroll_for_did(pool, &existing.device.did, false).await
    }

    async fn enroll_for_did(pool: &DbPool, did: &str, create_principal: bool) -> Self {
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

        if create_principal {
            sqlx::query("INSERT INTO chat.principals(user_did, created_at) VALUES($1, $2)")
                .bind(did)
                .bind(now)
                .execute(pool)
                .await
                .expect("principal");
        }
        let key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
            .bind(pk.as_slice())
            .fetch_one(pool)
            .await
            .expect("key_id");
        sqlx::query(
            "INSERT INTO chat.devices \
                (user_did, device_id, device_name, status, dpop_jkt, auth_generation, capabilities, created_at, updated_at) \
             VALUES ($1, $2, 'od1c-test', 'active', NULL, 1, chat.protocol_capabilities(), $3, $3)",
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
        lifetime_hours: i64,
    ) -> MintedKeyPackage {
        let credential = self.credential_bytes();
        let lifetime = Lifetime::init(
            (at - Duration::minutes(1)).timestamp() as u64,
            (at + Duration::hours(lifetime_hours)).timestamp() as u64,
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
    let coord = PublicGroupSnapshotCoordinate::new(
        *conversation_id.as_bytes(),
        generation as u64,
        state_version as u64,
        group_id.clone().try_into().unwrap(),
        epoch as u64,
        gch.clone().try_into().unwrap(),
        ctag.clone().try_into().unwrap(),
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

async fn try_create_live_conversation(
    router: &Router,
    kind: &str,
    creator: &Identity,
    workspace_binding: Option<Value>,
) -> (
    StatusCode,
    Value,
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
    let mut body = json!({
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
    if let Some(binding) = workspace_binding {
        body["workspaceBinding"] = binding;
    }
    let signed = sign_mutation_json_for_test(&body, &creator.ed25519).expect("sign create");
    let (status, resp) = send_post_json(
        router,
        &creator.device,
        "blue.catbird.chat.createConversation",
        serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap(),
    )
    .await;
    (status, resp, conversation_id, provider, signer, group)
}

async fn create_bound_channel(
    router: &Router,
    creator: &Identity,
    space_uri: &str,
    channel_rkey: &str,
) -> (
    Uuid,
    openmls_libcrux_crypto::Provider,
    SignatureKeyPair,
    MlsGroup,
) {
    let binding = json!({
        "groupDid": TEST_GROUP_DID,
        "channelSpaceUri": space_uri,
        "channelRkey": channel_rkey,
        "channelMode": "mls",
        "historyPolicy": "shared",
        "postPolicy": "allMembers",
    });
    let (status, resp, cid, provider, signer, group) =
        try_create_live_conversation(router, "channel", creator, Some(binding)).await;
    assert_eq!(status, StatusCode::OK, "create_bound_channel={resp}");
    (cid, provider, signer, group)
}

async fn submit_set_workspace_binding(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    workspace_binding: Value,
    delegation_token: Option<&str>,
) -> (StatusCode, Value, Vec<u8>) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let tid = Uuid::new_v4();
    let body = json!({
        "$type": "blue.catbird.chat.defs#setWorkspaceBindingBody",
        "signatureDomain": "CATBIRD-CHAT-SET-WORKSPACE-BINDING\u{0000}",
        "transitionId": tid.hyphenated().to_string(),
        "idempotencyKey": tid.hyphenated().to_string(),
        "actorDid": actor.device.did,
        "actorDeviceId": actor.device.device_id.hyphenated().to_string(),
        "keyId": actor.key_id,
        "authGeneration": actor.auth_generation,
        "prior": prior,
        "next": next_state_version_coord(&prior),
        "workspaceBinding": workspace_binding,
        "signedAt": ts_ms(Utc::now()),
    });
    let mut signed = sign_mutation_json_for_test(&body, &actor.ed25519).expect("sign binding");
    signed["$type"] = json!("blue.catbird.chat.defs#signedSetWorkspaceBinding");
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let (status, resp) = send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        payload_bytes.clone(),
    )
    .await;
    (status, resp, payload_bytes)
}

async fn submit_policy_transition(
    pool: &DbPool,
    router: &Router,
    actor: &Identity,
    conversation_id: Uuid,
    changes: Value,
    delegation_token: Option<&str>,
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
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    send_post_json(
        router,
        &actor.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await
}

async fn redeem_linkless_od1c(
    router: &Router,
    redeemer: &Identity,
    conversation_id: Uuid,
    kp: &MintedKeyPackage,
    delegation_token: Option<&str>,
    approval_required: Option<bool>,
) -> (StatusCode, Value, Uuid) {
    let recovery_request_id = Uuid::new_v4();
    let transition_id = Uuid::new_v4();
    let body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\u{0000}",
        "conversationId": conversation_id.hyphenated().to_string(),
        "sequencerDid": DEFAULT_DS_DID,
        "transitionId": transition_id.hyphenated().to_string(),
        "idempotencyKey": transition_id.hyphenated().to_string(),
        "actorDid": redeemer.device.did,
        "actorDeviceId": redeemer.device.device_id.hyphenated().to_string(),
        "keyId": redeemer.key_id,
        "authGeneration": redeemer.auth_generation,
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "keyPackageRef": STANDARD.encode(kp.kp_ref),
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
    if let Some(ar) = approval_required {
        payload["approvalRequired"] = json!(ar);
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
    fulfiller_delegation_token: Option<&str>,
) -> MlsGroup {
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
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = fulfiller_delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    let (status, resp) = send_post_json(
        router,
        &fulfiller.device,
        "blue.catbird.chat.submitTransition",
        serde_json::to_vec(&payload).unwrap(),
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
    staged.into_group(joiner_provider).expect("into group")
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
    send_counter: u64,
    plaintext: &[u8],
    delegation_token: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let (prior_coord, prior_json) = load_head_coord(pool, conversation_id).await;
    let message_id = Uuid::new_v4();
    let archive_commitment: [u8; 32] = Sha256::digest(plaintext).into();
    let sender_pubkey = sender.ed25519.verifying_key().to_bytes();
    let original_sender_signature = sender
        .ed25519
        .sign(
            &labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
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
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    send_post_json_with_headers(
        router,
        &sender.device,
        "blue.catbird.chat.sendMessage",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await
}

async fn send_request_leaf_recovery(
    pool: &DbPool,
    router: &Router,
    requester: &Identity,
    conversation_id: Uuid,
    delegation_token: Option<&str>,
) -> (StatusCode, Value) {
    let (_, prior) = load_head_coord(pool, conversation_id).await;
    let recovery_request_id = Uuid::new_v4();
    let body = json!({
        "$type": "blue.catbird.chat.defs#leafRecoveryRequestBody",
        "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\u{0000}",
        "recoveryRequestId": recovery_request_id.hyphenated().to_string(),
        "idempotencyKey": recovery_request_id.hyphenated().to_string(),
        "actorDid": requester.device.did,
        "actorDeviceId": requester.device.device_id.hyphenated().to_string(),
        "keyId": requester.key_id,
        "authGeneration": requester.auth_generation,
        "prior": prior,
        "recoveryKind": "add",
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&body, &requester.ed25519).expect("sign recovery");
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    send_post_json(
        router,
        &requester.device,
        "blue.catbird.chat.requestLeafRecovery",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await
}

async fn send_publish_typing(
    pool: &DbPool,
    router: &Router,
    sender: &Identity,
    conversation_id: Uuid,
    delegation_token: Option<&str>,
) -> (StatusCode, Value) {
    let (_, coords) = load_head_coord(pool, conversation_id).await;
    let body = json!({
        "$type": "blue.catbird.chat.defs#typingBody",
        "signatureDomain": "CATBIRD-CHAT-TYPING\u{0000}",
        "typingId": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": sender.device.did,
        "actorDeviceId": sender.device.device_id.hyphenated().to_string(),
        "keyId": sender.key_id,
        "authGeneration": sender.auth_generation,
        "coordinates": coords,
        "isTyping": true,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed = sign_mutation_json_for_test(&body, &sender.ed25519).expect("sign typing");
    let mut payload = json!({ "signedRequest": signed });
    if let Some(tok) = delegation_token {
        payload["delegationToken"] = json!({ "jwt": tok });
    }
    send_post_json(
        router,
        &sender.device,
        "blue.catbird.chat.publishTyping",
        serde_json::to_vec(&payload).unwrap(),
    )
    .await
}

// ============================================================================
// Test 1: `setWorkspaceBinding` + `createConversation` initial binding
// ============================================================================

#[tokio::test]
async fn test_od1c_set_workspace_binding_and_create_conversation_initial_binding() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w4_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let mock_host = MockGroupHostHandle::start().await;
    let clock = Arc::new(ManualOd1cClock::new(Utc::now()));
    let authorizer = build_od1c_authorizer(&mock_host, Arc::clone(&clock));
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let moderator = Identity::enroll(&pool).await;
    let member = Identity::enroll(&pool).await;

    // 1. `group` conversation rejects `workspaceBinding` on `createConversation`.
    let initial_binding = json!({
        "groupDid": TEST_GROUP_DID,
        "channelSpaceUri": DEFAULT_SPACE_URI,
        "channelRkey": "3l7xgeneral01",
        "channelMode": "mls",
        "historyPolicy": "shared",
        "postPolicy": "allMembers",
    });
    let (st, resp, _, _, _, _) =
        try_create_live_conversation(&router, "group", &admin, Some(initial_binding.clone())).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "group w/ binding={resp}");
    assert_eq!(resp["error"], "InvalidRequest");

    // 2. `channel` creation WITH initial `workspaceBinding` succeeds & surfaces in `getConversationState`.
    let (bound_cid, _, _, _) =
        create_bound_channel(&router, &admin, DEFAULT_SPACE_URI, "3l7xinitial01").await;
    let (st, state_resp) = send_signed_get(
        &router,
        &admin,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, bound_cid
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "getConversationState={state_resp}");
    assert_eq!(
        state_resp["state"]["workspaceBinding"]["groupDid"],
        TEST_GROUP_DID
    );
    assert_eq!(
        state_resp["state"]["workspaceBinding"]["channelSpaceUri"],
        DEFAULT_SPACE_URI
    );
    assert_eq!(
        state_resp["state"]["workspaceBinding"]["channelRkey"],
        "3l7xinitial01"
    );

    // 3. `channel` creation WITHOUT initial binding -> admin registers via `setWorkspaceBinding`.
    let (st, resp, cid, admin_prov, admin_signer, mut admin_group) =
        try_create_live_conversation(&router, "channel", &admin, None).await;
    assert_eq!(st, StatusCode::OK, "create unbound channel={resp}");
    let (st, unbound_state) = send_signed_get(
        &router,
        &admin,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, cid
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(unbound_state["state"].get("workspaceBinding").is_none());

    let (st, bind_resp, bind_payload_bytes) =
        submit_set_workspace_binding(&pool, &router, &admin, cid, initial_binding.clone(), None)
            .await;
    assert_eq!(st, StatusCode::OK, "setWorkspaceBinding={bind_resp}");
    assert_eq!(bind_resp["coordinates"]["stateVersion"], 1);
    assert_eq!(
        bind_resp["entry"]["$type"],
        "blue.catbird.chat.defs#setWorkspaceBindingEntry"
    );
    assert!(bind_resp["entry"]["sequencerReceipt"].is_object());

    // Exact idempotent replay returns byte-equivalent canonical response.
    let (st, replay_resp) = send_post_json(
        &router,
        &admin.device,
        "blue.catbird.chat.submitTransition",
        bind_payload_bytes,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "idempotent replay={replay_resp}");
    assert_eq!(replay_resp, bind_resp);

    // `getConversationState` now surfaces `workspaceBinding`.
    let (st, after_bind_state) = send_signed_get(
        &router,
        &admin,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, cid
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        after_bind_state["state"]["workspaceBinding"]["groupDid"],
        TEST_GROUP_DID
    );
    assert_eq!(
        after_bind_state["state"]["workspaceBinding"]["channelSpaceUri"],
        DEFAULT_SPACE_URI
    );

    // 4. Add moderator & plain member via linkless OD-1C join on `channels/default`, then promote moderator.
    let mod_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let mod_signer = moderator.mls_signer(&mod_prov);
    let mod_kp = moderator.mint_key_package(&mod_prov, &mod_signer, Utc::now(), 24);
    let mod_tok = mint_delegation_jwt(
        &moderator,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, mod_join_resp, mod_rr) =
        redeem_linkless_od1c(&router, &moderator, cid, &mod_kp, Some(&mod_tok), None).await;
    assert_eq!(st, StatusCode::OK, "mod linkless join={mod_join_resp}");
    assert_eq!(mod_join_resp["outcome"], "joinedAwaitingLeaf");

    let admin_tok = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let _mod_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &moderator,
        &mod_prov,
        &mod_kp,
        cid,
        mod_rr,
        Some(&admin_tok),
    )
    .await;

    // Promote `moderator` to role `"moderator"` via `policyTransition` (also verifies
    // post-`setWorkspaceBinding` state hydration!).
    let (st, promote_resp) = submit_policy_transition(
        &pool,
        &router,
        &admin,
        cid,
        json!([{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": moderator.device.did,
            "role": "moderator",
        }]),
        None, // admin cache is already warm from fulfill_join_add
    )
    .await;
    assert_eq!(st, StatusCode::OK, "promote moderator={promote_resp}");

    // Join plain `member` too.
    let mem_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let mem_signer = member.mls_signer(&mem_prov);
    let mem_kp = member.mint_key_package(&mem_prov, &mem_signer, Utc::now(), 24);
    let mem_tok = mint_delegation_jwt(&member, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, mem_join_resp, mem_rr) =
        redeem_linkless_od1c(&router, &member, cid, &mem_kp, Some(&mem_tok), None).await;
    assert_eq!(st, StatusCode::OK, "member linkless join={mem_join_resp}");
    let _mem_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &member,
        &mem_prov,
        &mem_kp,
        cid,
        mem_rr,
        None,
    )
    .await;

    // 5. Moderator AND plain member MUST be rejected with `AdminRequired` on `setWorkspaceBinding`!
    let moved_binding = json!({
        "groupDid": TEST_GROUP_DID,
        "channelSpaceUri": OFFICERS_SPACE_URI,
        "channelRkey": "3l7xofficers01",
        "channelMode": "mls",
        "historyPolicy": "fromJoin",
        "postPolicy": "moderatorsAndAdmins",
    });
    let mod_tok_2 = mint_delegation_jwt(
        &moderator,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, mod_bind_resp, _) = submit_set_workspace_binding(
        &pool,
        &router,
        &moderator,
        cid,
        moved_binding.clone(),
        Some(&mod_tok_2),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "mod setWorkspaceBinding={mod_bind_resp}"
    );
    assert_eq!(mod_bind_resp["error"], "AdminRequired");

    let mem_tok_2 =
        mint_delegation_jwt(&member, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, mem_bind_resp, _) = submit_set_workspace_binding(
        &pool,
        &router,
        &member,
        cid,
        moved_binding.clone(),
        Some(&mem_tok_2),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "member setWorkspaceBinding={mem_bind_resp}"
    );
    assert_eq!(mem_bind_resp["error"], "AdminRequired");

    // 6. Admin attempting to mutate immutable `groupDid` MUST be rejected!
    let wrong_group_binding = json!({
        "groupDid": TEST_OTHER_GROUP_DID,
        "channelSpaceUri": format!("at:space/{TEST_OTHER_GROUP_DID}/blue.catbird.chat.channels/default"),
        "channelRkey": "3l7xother01",
    });
    let (st, wrong_grp_resp, _) =
        submit_set_workspace_binding(&pool, &router, &admin, cid, wrong_group_binding, None).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "immutable groupDid={wrong_grp_resp}"
    );
    assert_eq!(wrong_grp_resp["error"], "InvalidRequest");

    // 7. Admin moving `channelSpaceUri` & `channelRkey` within the SAME `groupDid` succeeds!
    let (st, move_resp, _) =
        submit_set_workspace_binding(&pool, &router, &admin, cid, moved_binding, None).await;
    assert_eq!(st, StatusCode::OK, "move within same groupDid={move_resp}");
    let (st, moved_state) = send_signed_get(
        &router,
        &admin,
        "blue.catbird.chat.getConversationState",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, cid
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        moved_state["state"]["workspaceBinding"]["channelSpaceUri"],
        OFFICERS_SPACE_URI
    );
    assert_eq!(
        moved_state["state"]["workspaceBinding"]["channelRkey"],
        "3l7xofficers01"
    );
    assert_eq!(
        moved_state["state"]["workspaceBinding"]["postPolicy"],
        "moderatorsAndAdmins"
    );
}

// ============================================================================
// Test 2 (Pinned #3): `test_od1c_public_read_space_rejected`
// ============================================================================

#[tokio::test]
async fn test_od1c_public_read_space_rejected() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w4_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let mock_host = MockGroupHostHandle::start().await;
    let clock = Arc::new(ManualOd1cClock::new(Utc::now()));
    let authorizer = build_od1c_authorizer(&mock_host, Arc::clone(&clock));
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;

    // Mark target Space as `publicRead: true` -> unauthenticated `authorizeSpaceSync` returns 200 OK.
    mock_host.set_public_read(DEFAULT_SPACE_URI, true);

    let binding = json!({
        "groupDid": TEST_GROUP_DID,
        "channelSpaceUri": DEFAULT_SPACE_URI,
        "channelRkey": "3l7xpub01",
    });

    // 1. `createConversation` with `publicRead: true` Space fails closed!
    let (st, create_resp, _, _, _, _) =
        try_create_live_conversation(&router, "channel", &admin, Some(binding.clone())).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "create publicRead={create_resp}"
    );
    assert_eq!(create_resp["error"], "InvalidRequest");

    // 2. Unbound channel + `setWorkspaceBinding` to `publicRead: true` Space fails closed with `PublicReadSpaceForbidden`!
    let (st, resp, cid, admin_prov, admin_signer, mut admin_group) =
        try_create_live_conversation(&router, "channel", &admin, None).await;
    assert_eq!(st, StatusCode::OK, "create unbound={resp}");
    let (st, bind_resp, _) =
        submit_set_workspace_binding(&pool, &router, &admin, cid, binding.clone(), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "bind publicRead={bind_resp}");
    assert_eq!(bind_resp["error"], "PublicReadSpaceForbidden");

    // 3. Flip Space to private (`publicRead: false`), advance past 5m probe cache, bind succeeds.
    mock_host.set_public_read(DEFAULT_SPACE_URI, false);
    clock.advance_secs(305);
    let (st, bind_ok, _) =
        submit_set_workspace_binding(&pool, &router, &admin, cid, binding, None).await;
    assert_eq!(st, StatusCode::OK, "bind after private={bind_ok}");

    // Join a second active member so `sendMessage` satisfies recipient readiness,
    // then advance past setup cache & grace so the test starts cold.
    let peer = Identity::enroll(&pool).await;
    let peer_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let peer_signer = peer.mls_signer(&peer_prov);
    let peer_kp = peer.mint_key_package(&peer_prov, &peer_signer, Utc::now(), 24);
    let peer_tok = mint_delegation_jwt(&peer, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, p_join, p_rr) =
        redeem_linkless_od1c(&router, &peer, cid, &peer_kp, Some(&peer_tok), None).await;
    assert_eq!(st, StatusCode::OK, "peer join={p_join}");
    let admin_setup_tok =
        mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let _peer_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &peer,
        &peer_prov,
        &peer_kp,
        cid,
        p_rr,
        Some(&admin_setup_tok),
    )
    .await;
    clock.advance_secs(1000);
    mock_host.clear_calls();

    // Warm positive cache via `sendMessage`.
    let tok1 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, _, send_ok) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        1,
        b"private space ok",
        Some(&tok1),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "send private={send_ok}");

    // 4. Flip Space back to `publicRead: true` at runtime -> caught after 5-min probe TTL & evicts cache!
    mock_host.set_public_read(DEFAULT_SPACE_URI, true);
    clock.advance_secs(305);
    let tok2 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, _, send_denied) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        2,
        b"must fail closed on publicRead",
        Some(&tok2),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "send publicRead={send_denied}");
    assert_eq!(send_denied["error"], "ChannelAccessDenied");
}

// ============================================================================
// Test 3 (Pinned #1): `test_od1c_429_never_grants_stale_allow_and_respects_per_caller_budget`
// ============================================================================

#[tokio::test]
async fn test_od1c_429_never_grants_stale_allow_and_respects_per_caller_budget() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w4_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let mock_host = MockGroupHostHandle::start().await;
    let clock = Arc::new(ManualOd1cClock::new(Utc::now()));
    let authorizer = build_od1c_authorizer(&mock_host, Arc::clone(&clock));
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let peer = Identity::enroll(&pool).await;
    let (cid, admin_prov, admin_signer, mut admin_group) =
        create_bound_channel(&router, &admin, DEFAULT_SPACE_URI, "3l7x429test01").await;
    let peer_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let peer_signer = peer.mls_signer(&peer_prov);
    let peer_kp = peer.mint_key_package(&peer_prov, &peer_signer, Utc::now(), 24);
    let peer_tok = mint_delegation_jwt(&peer, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, p_join, p_rr) =
        redeem_linkless_od1c(&router, &peer, cid, &peer_kp, Some(&peer_tok), None).await;
    assert_eq!(st, StatusCode::OK, "peer join={p_join}");
    let admin_setup_tok =
        mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let _peer_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &peer,
        &peer_prov,
        &peer_kp,
        cid,
        p_rr,
        Some(&admin_setup_tok),
    )
    .await;
    clock.advance_secs(1000);
    mock_host.clear_calls();

    // 1. Local JWT mismatch (wrong `aud`) MUST fail with `DelegationTokenRejected` and ZERO outbound calls!
    let auth_calls_before = mock_host.authenticated_call_count();
    let bad_aud_jwt = mint_custom_delegation_jwt(
        &admin,
        "atproto-space-delegation+jwt",
        "#atproto",
        &admin.device.did,
        DEFAULT_SPACE_URI,
        &format!("{TEST_OTHER_GROUP_DID}#atproto_pds"),
        clock.now().timestamp(),
        clock.now().timestamp() + 60,
    );
    let (st, _, bad_resp) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        1,
        b"bad aud",
        Some(&bad_aud_jwt),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "bad aud={bad_resp}");
    assert_eq!(bad_resp["error"], "DelegationTokenRejected");
    assert_eq!(
        mock_host.authenticated_call_count(),
        auth_calls_before,
        "local JWT mismatch must reject before touching mock group-host"
    );

    // 2. Warm positive cache with a valid delegation JWT.
    let tok1 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers1, resp1) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        1,
        b"warm cache",
        Some(&tok1),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "warm send={resp1}");
    assert!(headers1.get(WORKSPACE_HOST_STALE_ALLOW_HEADER).is_none());
    assert!(resp1.get("workspaceHostStaleAllow").is_none());

    // Verify loopback override attached `X-Catbird-OD1C-Shard-IP` in RFC 6598 `100.64.0.0/10`
    // and used a throwaway P-256 `did:key:zDn...`.
    let auth_calls: Vec<_> = mock_host
        .calls()
        .into_iter()
        .filter(|c| c.delegation_token.is_some())
        .collect();
    assert_eq!(auth_calls.len(), 1);
    assert!(
        auth_calls[0].credential_key.starts_with("did:key:zDn"),
        "expected P-256 did:key, got {}",
        auth_calls[0].credential_key
    );
    let shard_ip = auth_calls[0]
        .shard_ip_header
        .as_deref()
        .expect("loopback override must attach X-Catbird-OD1C-Shard-IP");
    assert!(
        shard_ip.starts_with("100."),
        "expected RFC 6598 100.64/10 shard IP, got {shard_ip}"
    );

    // 3. Advance past 6-min positive cache (still well inside 15-min stale-allow grace!),
    //    then make `group-host` return `429 RateLimitExceeded` with `Retry-After: 17`.
    clock.advance_secs(365);
    mock_host.set_override(Some(MockHostOverride::RateLimited429(17)));

    let tok2 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers2, resp2) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        2,
        b"429 must never stale allow",
        Some(&tok2),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "429 must NEVER grant stale-allow! resp={resp2}"
    );
    assert_eq!(resp2["error"], "RateLimited");
    assert_eq!(
        headers2
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("17"),
        "429 must honor upstream Retry-After"
    );
    assert!(
        headers2.get(WORKSPACE_HOST_STALE_ALLOW_HEADER).is_none(),
        "429 must NEVER set stale-allow header"
    );
    assert!(resp2.get("workspaceHostStaleAllow").is_none());

    // 4. Verify throwaway P-256 `credentialKey` was fresh and distinct from call #1.
    let auth_calls_after_429: Vec<_> = mock_host
        .calls()
        .into_iter()
        .filter(|c| c.delegation_token.is_some())
        .collect();
    assert_eq!(auth_calls_after_429.len(), 2);
    assert_ne!(
        auth_calls_after_429[0].credential_key, auth_calls_after_429[1].credential_key,
        "throwaway P-256 credentialKey MUST NOT be reused"
    );

    // 5. Immediate retry within 1-minute per-(callerDid, spaceUri) budget MUST be rejected
    //    locally with HTTP 429 WITHOUT hitting mock `group-host` again!
    let calls_before_budget_retry = mock_host.authenticated_call_count();
    clock.advance_secs(5);
    let tok3 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers3, resp3) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        3,
        b"per caller 1/min budget",
        Some(&tok3),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "budget retry={resp3}");
    assert_eq!(resp3["error"], "RateLimited");
    assert!(headers3.get(axum::http::header::RETRY_AFTER).is_some());
    assert_eq!(
        mock_host.authenticated_call_count(),
        calls_before_budget_retry,
        "per-(callerDid, spaceUri) 1/min cap must block locally before outbound redemption"
    );
}

// ============================================================================
// Test 4 (Pinned #2): `test_od1c_ejection_blocks_join_immediately_and_send_after_cache`
// ============================================================================

#[tokio::test]
async fn test_od1c_ejection_blocks_join_immediately_and_send_after_cache() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w4_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let mock_host = MockGroupHostHandle::start().await;
    let clock = Arc::new(ManualOd1cClock::new(Utc::now()));
    let authorizer = build_od1c_authorizer(&mock_host, Arc::clone(&clock));
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let member = Identity::enroll(&pool).await;
    let member_device_2 = Identity::enroll_sibling(&pool, &member).await;
    let outsider = Identity::enroll(&pool).await;

    let (cid, admin_prov, admin_signer, mut admin_group) =
        create_bound_channel(&router, &admin, DEFAULT_SPACE_URI, "3l7xeject01").await;

    // Member joins `channels/default` and gets active MLS leaf.
    let mem_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let mem_signer = member.mls_signer(&mem_prov);
    let mem_kp = member.mint_key_package(&mem_prov, &mem_signer, Utc::now(), 24);
    let mem_join_tok =
        mint_delegation_jwt(&member, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, join_resp, mem_rr) =
        redeem_linkless_od1c(&router, &member, cid, &mem_kp, Some(&mem_join_tok), None).await;
    assert_eq!(st, StatusCode::OK, "member join={join_resp}");

    let admin_tok = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let mut member_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &member,
        &mem_prov,
        &mem_kp,
        cid,
        mem_rr,
        Some(&admin_tok),
    )
    .await;

    // Advance 65s (past 1/min per-caller cap), send message #1 to warm member's positive cache.
    clock.advance_secs(65);
    let mem_send_tok =
        mint_delegation_jwt(&member, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, _, send1) = send_channel_message(
        &pool,
        &router,
        &member,
        &mem_prov,
        &mem_signer,
        &mut member_group,
        cid,
        1,
        b"msg before ejection",
        Some(&mem_send_tok),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "send1={send1}");

    // Eject BOTH `outsider` and `member` from workspace Space!
    mock_host.set_ejected(&outsider.device.did, true);
    mock_host.set_ejected(&member.device.did, true);

    // 1. Ejected outsider trying `redeemInviteLink` is blocked IMMEDIATELY (`ChannelAccessDenied`).
    let out_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let out_signer = outsider.mls_signer(&out_prov);
    let out_kp = outsider.mint_key_package(&out_prov, &out_signer, Utc::now(), 24);
    let out_tok = mint_delegation_jwt(
        &outsider,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, out_resp, _) =
        redeem_linkless_od1c(&router, &outsider, cid, &out_kp, Some(&out_tok), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "ejected outsider={out_resp}");
    assert_eq!(out_resp["error"], "ChannelAccessDenied");

    // 2. Member's already-cached active leaf STILL succeeds on `sendMessage` at t+65s (within 4-6m cache)!
    clock.advance_secs(65);
    let (st, _, send2) = send_channel_message(
        &pool,
        &router,
        &member,
        &mem_prov,
        &mem_signer,
        &mut member_group,
        cid,
        2,
        b"msg inside positive cache",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "cached send before expiry={send2}");

    // 3. Ejected member's second device trying `requestLeafRecovery` (join path) bypasses cache
    //    and is blocked IMMEDIATELY (`ChannelAccessDenied`)!
    let mem_rec_tok = mint_delegation_jwt(
        &member_device_2,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, rec_resp) =
        send_request_leaf_recovery(&pool, &router, &member_device_2, cid, Some(&mem_rec_tok)).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "ejected sibling join={rec_resp}"
    );
    assert_eq!(rec_resp["error"], "ChannelAccessDenied");

    // 4. Advance past 6-min positive cache (and past 5-min negative cache) -> member's `sendMessage`
    //    re-checks `group-host` and is IMMEDIATELY blocked with `ChannelAccessDenied` (NO stale-allow)!
    clock.advance_secs(365);
    let mem_send_tok_after =
        mint_delegation_jwt(&member, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers3, send3) = send_channel_message(
        &pool,
        &router,
        &member,
        &mem_prov,
        &mem_signer,
        &mut member_group,
        cid,
        3,
        b"msg after cache expiry must fail",
        Some(&mem_send_tok_after),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "ejected send after cache={send3}"
    );
    assert_eq!(send3["error"], "ChannelAccessDenied");
    assert!(headers3.get(WORKSPACE_HOST_STALE_ALLOW_HEADER).is_none());
}

// ============================================================================
// Test 5 (Pinned #4): `test_od1c_unreachable_host_15min_send_grace_refuses_join`
// ============================================================================

#[tokio::test]
async fn test_od1c_unreachable_host_15min_send_grace_refuses_join() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w4_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let mock_host = MockGroupHostHandle::start().await;
    let clock = Arc::new(ManualOd1cClock::new(Utc::now()));
    let authorizer = build_od1c_authorizer(&mock_host, Arc::clone(&clock));
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let peer = Identity::enroll(&pool).await;
    let admin_device_2 = Identity::enroll_sibling(&pool, &admin).await;
    let outsider = Identity::enroll(&pool).await;

    let (cid, admin_prov, admin_signer, mut admin_group) =
        create_bound_channel(&router, &admin, DEFAULT_SPACE_URI, "3l7xgrace01").await;
    let peer_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let peer_signer = peer.mls_signer(&peer_prov);
    let peer_kp = peer.mint_key_package(&peer_prov, &peer_signer, Utc::now(), 24);
    let peer_tok = mint_delegation_jwt(&peer, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, p_join, p_rr) =
        redeem_linkless_od1c(&router, &peer, cid, &peer_kp, Some(&peer_tok), None).await;
    assert_eq!(st, StatusCode::OK, "peer join={p_join}");
    let admin_setup_tok =
        mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let _peer_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &peer,
        &peer_prov,
        &peer_kp,
        cid,
        p_rr,
        Some(&admin_setup_tok),
    )
    .await;
    clock.advance_secs(1000);
    mock_host.clear_calls();

    // 1. Warm admin's positive cache via `sendMessage` at t = 0.
    let tok1 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers1, resp1) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        1,
        b"before outage",
        Some(&tok1),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "warm send={resp1}");
    assert!(headers1.get(WORKSPACE_HOST_STALE_ALLOW_HEADER).is_none());
    assert!(resp1.get("workspaceHostStaleAllow").is_none());

    // 2. Group-host becomes unreachable (503) and positive cache expires (t + 365s, inside 15m/900s grace).
    mock_host.set_override(Some(MockHostOverride::Unreachable503));
    clock.advance_secs(365);

    // 3. `sendMessage` by active leaf gets Policy B stale-allow + BOTH JSON flag and HTTP header!
    let tok2 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers2, resp2) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        2,
        b"during outage inside 15m grace",
        Some(&tok2),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "stale-allow send={resp2}");
    assert_eq!(
        resp2["workspaceHostStaleAllow"],
        json!(true),
        "JSON response must surface workspaceHostStaleAllow=true: {resp2}"
    );
    assert_eq!(
        headers2
            .get(WORKSPACE_HOST_STALE_ALLOW_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "HTTP response must include X-Catbird-Workspace-Host-Stale-Allow: true"
    );
    let exposed = headers2
        .get(axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        exposed
            .to_ascii_lowercase()
            .contains(&WORKSPACE_HOST_STALE_ALLOW_HEADER.to_ascii_lowercase()),
        "CORS expose headers must include stale-allow header, got: {exposed}"
    );

    // 4. `redeemInviteLink` MUST ALWAYS fail closed during outage (503)!
    let out_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let out_signer = outsider.mls_signer(&out_prov);
    let out_kp = outsider.mint_key_package(&out_prov, &out_signer, Utc::now(), 24);
    let out_tok = mint_delegation_jwt(
        &outsider,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, out_resp, _) =
        redeem_linkless_od1c(&router, &outsider, cid, &out_kp, Some(&out_tok), None).await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "joinAdd during outage must fail closed: {out_resp}"
    );

    // 5. `requestLeafRecovery` MUST ALWAYS fail closed during outage (503)!
    let rec_tok = mint_delegation_jwt(
        &admin_device_2,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, rec_resp) =
        send_request_leaf_recovery(&pool, &router, &admin_device_2, cid, Some(&rec_tok)).await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "requestLeafRecovery during outage must fail closed: {rec_resp}"
    );

    // 6. `publishTyping` does NOT receive Policy B stale-allow (sendMessage ONLY)!
    clock.advance_secs(65);
    let typing_tok =
        mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, typing_resp) =
        send_publish_typing(&pool, &router, &admin, cid, Some(&typing_tok)).await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "publishTyping must fail closed during outage: {typing_resp}"
    );

    // 7. Advance past 15-minute (900s) grace from initial verification (365 + 65 + 475 = 905s):
    //    `sendMessage` MUST now fail closed with 503!
    clock.advance_secs(475);
    let tok3 = mint_delegation_jwt(&admin, TEST_GROUP_DID, DEFAULT_SPACE_URI, clock.now(), 60);
    let (st, headers3, resp3) = send_channel_message(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        cid,
        3,
        b"after 15m grace must fail closed",
        Some(&tok3),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "send past 15m grace must fail closed: {resp3}"
    );
    assert!(headers3.get(WORKSPACE_HOST_STALE_ALLOW_HEADER).is_none());
}

// ============================================================================
// Test 6: Linkless OD-1C `approvalRequired` knocks without `inviteLinkId`
// ============================================================================

#[tokio::test]
async fn test_od1c_approval_required_knock_without_invite_link_id() {
    ensure_test_env();
    let db = fresh_fully_migrated_db("chat_channel_w4_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let mock_host = MockGroupHostHandle::start().await;
    let clock = Arc::new(ManualOd1cClock::new(Utc::now()));
    let authorizer = build_od1c_authorizer(&mock_host, Arc::clone(&clock));
    let router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships()
            .unwrap()
            .with_channel_authorizer(authorizer.clone())
    })
    .await;

    let admin = Identity::enroll(&pool).await;
    let outsider_c = Identity::enroll(&pool).await;
    let outsider_d = Identity::enroll(&pool).await;

    // 1. Create unlisted/role-gated channel (`channels/officers` != `default`) -> linkless redemption
    //    automatically creates an `approvalRequired` knock keyed by `(conversationId, requesterDid)`.
    let (cid, admin_prov, admin_signer, mut admin_group) =
        create_bound_channel(&router, &admin, OFFICERS_SPACE_URI, "3l7xofficers01").await;

    // Outsider C knocks WITHOUT `inviteLinkId` or `linkProofSignature`.
    let c_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let c_signer = outsider_c.mls_signer(&c_prov);
    let kp_c = outsider_c.mint_key_package(&c_prov, &c_signer, Utc::now(), 24 * 10);
    let c_tok = mint_delegation_jwt(
        &outsider_c,
        TEST_GROUP_DID,
        OFFICERS_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, knock_c, _) =
        redeem_linkless_od1c(&router, &outsider_c, cid, &kp_c, Some(&c_tok), None).await;
    assert_eq!(st, StatusCode::OK, "linkless knock C={knock_c}");
    assert_eq!(knock_c["outcome"], "joinRequested");
    assert_eq!(knock_c["joinRequest"]["status"], "pending");
    assert!(
        knock_c["joinRequest"].get("inviteLinkId").is_none(),
        "linkless knock MUST omit inviteLinkId: {knock_c}"
    );
    let jr_c_id =
        Uuid::parse_str(knock_c["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();

    // Duplicate linkless knock by same `(conversationId, requesterDid)` -> `JoinRequestAlreadyPending`!
    clock.advance_secs(65);
    let kp_c_dup = outsider_c.mint_key_package(&c_prov, &c_signer, Utc::now(), 24 * 10);
    let c_tok_dup = mint_delegation_jwt(
        &outsider_c,
        TEST_GROUP_DID,
        OFFICERS_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, dup_resp, _) =
        redeem_linkless_od1c(&router, &outsider_c, cid, &kp_c_dup, Some(&c_tok_dup), None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "duplicate knock={dup_resp}");
    assert_eq!(dup_resp["error"], "JoinRequestAlreadyPending");

    // `listJoinRequests` (admin) & `listOwnJoinRequests` (outsider C) both omit `inviteLinkId`.
    let (st, jr_list) = send_signed_get(
        &router,
        &admin,
        "blue.catbird.chat.listJoinRequests",
        &format!(
            "actorDeviceId={}&conversationId={}",
            admin.device.device_id, cid
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "listJoinRequests={jr_list}");
    assert_eq!(jr_list["requests"].as_array().unwrap().len(), 1);
    assert!(jr_list["requests"][0].get("inviteLinkId").is_none());

    let (st, own_list) = send_signed_get(
        &router,
        &outsider_c,
        "blue.catbird.chat.listOwnJoinRequests",
        &format!("actorDeviceId={}", outsider_c.device.device_id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "listOwnJoinRequests={own_list}");
    assert_eq!(own_list["requests"].as_array().unwrap().len(), 1);
    assert!(own_list["requests"][0].get("inviteLinkId").is_none());

    // Outsider C withdraws linkless knock -> off-coordinate, status `"withdrawn"`.
    let withdraw_body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\u{0000}",
        "conversationId": cid.hyphenated().to_string(),
        "sequencerDid": DEFAULT_DS_DID,
        "joinRequestId": jr_c_id.hyphenated().to_string(),
        "transitionId": Uuid::new_v4().hyphenated().to_string(),
        "idempotencyKey": Uuid::new_v4().hyphenated().to_string(),
        "actorDid": outsider_c.device.did,
        "actorDeviceId": outsider_c.device.device_id.hyphenated().to_string(),
        "keyId": outsider_c.key_id,
        "authGeneration": outsider_c.auth_generation,
        "signedAt": ts_ms(Utc::now()),
    });
    let signed_withdraw = sign_mutation_json_for_test(&withdraw_body, &outsider_c.ed25519).unwrap();
    let (st, wd_resp) = send_post_json(
        &router,
        &outsider_c.device,
        "blue.catbird.chat.withdrawJoinRequest",
        serde_json::to_vec(&json!({ "signedRequest": signed_withdraw })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "withdraw linkless={wd_resp}");
    assert_eq!(wd_resp["joinRequest"]["status"], "withdrawn");
    assert!(wd_resp["joinRequest"].get("inviteLinkId").is_none());

    // Outsider C knocks again -> Admin rejects (off-coordinate, `stateVersion` unchanged).
    clock.advance_secs(65);
    let kp_c2 = outsider_c.mint_key_package(&c_prov, &c_signer, Utc::now(), 24 * 10);
    let c_tok2 = mint_delegation_jwt(
        &outsider_c,
        TEST_GROUP_DID,
        OFFICERS_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, knock_c2, _) =
        redeem_linkless_od1c(&router, &outsider_c, cid, &kp_c2, Some(&c_tok2), None).await;
    assert_eq!(st, StatusCode::OK, "knock C2={knock_c2}");
    let jr_c2_id =
        Uuid::parse_str(knock_c2["joinRequest"]["joinRequestId"].as_str().unwrap()).unwrap();
    let (sv_before_reject, _) = load_head_coord(&pool, cid).await;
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
    let (st, rej_resp) = send_post_json(
        &router,
        &admin.device,
        "blue.catbird.chat.resolveJoinRequest",
        serde_json::to_vec(&json!({ "signedRequest": signed_reject })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reject linkless={rej_resp}");
    assert_eq!(rej_resp["joinRequest"]["status"], "rejected");
    let (sv_after_reject, _) = load_head_coord(&pool, cid).await;
    assert_eq!(
        sv_after_reject.state_version(),
        sv_before_reject.state_version()
    );

    // 2. Outsider D knocks linkless -> Admin approves -> creates linkless `joinAdd` recovery ->
    //    Admin fulfills `joinAdd` -> Outsider D sends encrypted message in channel!
    let d_prov = openmls_libcrux_crypto::Provider::new().unwrap();
    let d_signer = outsider_d.mls_signer(&d_prov);
    let kp_d = outsider_d.mint_key_package(&d_prov, &d_signer, Utc::now(), 24 * 10);
    let d_tok = mint_delegation_jwt(
        &outsider_d,
        TEST_GROUP_DID,
        OFFICERS_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, knock_d, d_rr) =
        redeem_linkless_od1c(&router, &outsider_d, cid, &kp_d, Some(&d_tok), None).await;
    assert_eq!(st, StatusCode::OK, "knock D={knock_d}");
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
    let (st, app_resp) = send_post_json(
        &router,
        &admin.device,
        "blue.catbird.chat.resolveJoinRequest",
        serde_json::to_vec(&json!({ "signedRequest": signed_approve })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve linkless={app_resp}");
    assert_eq!(app_resp["joinRequest"]["status"], "approved");
    assert!(app_resp["joinRequest"].get("inviteLinkId").is_none());
    assert_eq!(app_resp["recovery"]["recoveryKind"], "joinAdd");
    assert_eq!(app_resp["recovery"]["joinRequestId"], jr_d_id.to_string());
    assert!(app_resp["recovery"].get("inviteLinkId").is_none());

    let admin_tok =
        mint_delegation_jwt(&admin, TEST_GROUP_DID, OFFICERS_SPACE_URI, clock.now(), 60);
    let mut d_group = fulfill_join_add(
        &pool,
        &router,
        &admin,
        &admin_prov,
        &admin_signer,
        &mut admin_group,
        &outsider_d,
        &d_prov,
        &kp_d,
        cid,
        d_rr,
        Some(&admin_tok),
    )
    .await;

    clock.advance_secs(65);
    let d_send_tok = mint_delegation_jwt(
        &outsider_d,
        TEST_GROUP_DID,
        OFFICERS_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, _, d_msg_resp) = send_channel_message(
        &pool,
        &router,
        &outsider_d,
        &d_prov,
        &d_signer,
        &mut d_group,
        cid,
        1,
        b"welcome to officers channel",
        Some(&d_send_tok),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approved D send={d_msg_resp}");

    // 3. Explicit `approvalRequired: true` on `channels/default` ALSO creates a linkless knock.
    let (default_cid, _, _, _) =
        create_bound_channel(&router, &admin, DEFAULT_SPACE_URI, "3l7xdefault01").await;
    let kp_c_def = outsider_c.mint_key_package(&c_prov, &c_signer, Utc::now(), 24 * 10);
    let c_def_tok = mint_delegation_jwt(
        &outsider_c,
        TEST_GROUP_DID,
        DEFAULT_SPACE_URI,
        clock.now(),
        60,
    );
    let (st, def_knock, _) = redeem_linkless_od1c(
        &router,
        &outsider_c,
        default_cid,
        &kp_c_def,
        Some(&c_def_tok),
        Some(true),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "explicit approvalRequired knock={def_knock}"
    );
    assert_eq!(def_knock["outcome"], "joinRequested");

    // 4. OD-1A fallback (`ServerBlindAuthorizer`, default) MUST REJECT linkless redemption!
    let od1a_router = http::router_for_authenticated_acceptance_with(pool.clone(), |rt| {
        rt.with_sim_allow_all_relationships().unwrap()
    })
    .await;
    let (st, _, od1a_cid, _, _, _) =
        try_create_live_conversation(&od1a_router, "channel", &admin, None).await;
    assert_eq!(st, StatusCode::OK);
    let kp_c_od1a = outsider_c.mint_key_package(&c_prov, &c_signer, Utc::now(), 24);
    let (st, od1a_resp, _) =
        redeem_linkless_od1c(&od1a_router, &outsider_c, od1a_cid, &kp_c_od1a, None, None).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "OD-1A must reject linkless redemption: {od1a_resp}"
    );
    assert_eq!(od1a_resp["error"], "InvalidRequest");
}
