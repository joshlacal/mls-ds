#![allow(dead_code)]

use std::future::Future;
use std::sync::{Arc, Mutex};

use axum::{body::Body, extract::FromRef, http::Request, Router};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_server::{
    handlers::chat::{chat_router, ChatRuntime},
    realtime::SseState,
    storage::DbPool,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

pub const ISSUER: &str = "did:web:api.catbird.blue";
pub const AUDIENCE: &str = "did:web:chat.catbird.blue#atproto_mls";
pub const CHAT_INSTANCE: &str = "018f3f6a-7b2c-4d91-8a5e-0f123456789a";
pub const EXTERNAL_BASE: &str = "https://chat.example.net";
pub const NEST_KEY_ID: &str = "http-acceptance";
include!("proof_i13.rs");

#[derive(Clone)]
pub struct TestState {
    pub pool: DbPool,
    pub runtime: Arc<ChatRuntime>,
}

impl FromRef<TestState> for DbPool {
    fn from_ref(state: &TestState) -> Self {
        state.pool.clone()
    }
}
impl FromRef<TestState> for Arc<ChatRuntime> {
    fn from_ref(state: &TestState) -> Self {
        state.runtime.clone()
    }
}

pub struct Device {
    pub did: String,
    pub device_id: Uuid,
    pub signing: SigningKey,
    pub jwk: Value,
    pub jkt: String,
}

pub struct ReadDevice {
    pub account: Device,
    pub key: ed25519_dalek::SigningKey,
}

impl std::ops::Deref for ReadDevice {
    type Target = Device;
    fn deref(&self) -> &Device {
        &self.account
    }
}

impl ReadDevice {
    pub fn get(&self, nsid: &str, query: &str) -> Request<Body> {
        signed_get_request(&self.account, &self.key, nsid, query)
    }
}

pub fn random_did() -> String {
    let bytes = [
        Uuid::new_v4().as_bytes().to_vec(),
        Uuid::new_v4().as_bytes().to_vec(),
    ]
    .concat();
    let suffix: String = bytes
        .iter()
        .take(24)
        .map(|b| b"abcdefghijklmnopqrstuvwxyz234567"[(*b as usize) % 32] as char)
        .collect();
    format!("did:plc:{suffix}")
}

pub fn random_p256() -> SigningKey {
    loop {
        let seed = [
            Uuid::new_v4().as_bytes().to_vec(),
            Uuid::new_v4().as_bytes().to_vec(),
        ]
        .concat();
        if let Ok(key) = SigningKey::from_slice(&seed) {
            return key;
        }
    }
}

pub fn public_jwk(key: &SigningKey) -> Value {
    let point = key.verifying_key().to_encoded_point(false);
    serde_json::json!({"kty":"EC","crv":"P-256","x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),"y":URL_SAFE_NO_PAD.encode(point.y().unwrap())})
}

pub fn jwk_thumbprint(jwk: &Value) -> String {
    let canonical = format!(
        "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

fn nest_key() -> SigningKey {
    SigningKey::from_bytes((&[0x5a_u8; 32]).into()).expect("nest key")
}

fn sign_jwt(header: Value, claims: Value, key: &SigningKey) -> String {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let input = format!("{h}.{c}");
    let sig: Signature = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn dpop_proof(
    key: &SigningKey,
    jwk: &Value,
    method: &str,
    htu: &str,
    token: &str,
    now: i64,
) -> String {
    sign_jwt(
        serde_json::json!({"typ":"dpop+jwt","alg":"ES256","jwk":jwk}),
        serde_json::json!({"htm":method,"htu":htu,"ath":URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())),"iat":now,"jti":URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes())}),
        key,
    )
}

fn htu(nsid: &str) -> String {
    format!("{EXTERNAL_BASE}/xrpc/{nsid}")
}

pub async fn seed_device(pool: &DbPool) -> Device {
    seed_read_device(pool).await.account
}

pub fn seed_read_device(pool: &DbPool) -> impl Future<Output = ReadDevice> + '_ {
    async move {
        let signing = random_p256();
        let jwk = public_jwk(&signing);
        let jkt = jwk_thumbprint(&jwk);
        let did = random_did();
        let device_id = Uuid::new_v4();
        let read_key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
        let key = read_key.verifying_key().to_bytes().to_vec();
        let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(pool)
            .await
            .expect("clock");
        sqlx::query("INSERT INTO chat.principals(user_did,created_at) VALUES($1,$2)")
            .bind(&did)
            .bind(now)
            .execute(pool)
            .await
            .expect("principal");
        let key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
            .bind(&key)
            .fetch_one(pool)
            .await
            .expect("key id");
        sqlx::query("INSERT INTO chat.devices(user_did,device_id,device_name,status,dpop_jkt,auth_generation,capabilities,created_at,updated_at) VALUES($1,$2,'http-test','active',$3,1,chat.protocol_capabilities(),$4,$4)").bind(&did).bind(device_id).bind(&jkt).bind(now).execute(pool).await.expect("device");
        sqlx::query("INSERT INTO chat.device_keys(user_did,device_id,key_id,signing_public_key,enrollment_auth_generation,created_at) VALUES($1,$2,$3,$4,1,$5)").bind(&did).bind(device_id).bind(&key_id).bind(&key).bind(now).execute(pool).await.expect("device key");

        let device = Device {
            did,
            device_id,
            signing,
            jwk,
            jkt,
        };
        cache_device_did(&device).await;
        SEEDED_READ_KEYS
            .lock()
            .unwrap()
            .insert(device.device_id, read_key.clone());
        ReadDevice {
            account: device,
            key: read_key,
        }
    }
}

/// Cache the test DID document that lets `device`'s service-auth JWTs verify.
pub async fn cache_device_did(device: &Device) {
    let public_key_jwk: catbird_server::auth::PublicKeyJwk =
        serde_json::from_value(device.jwk.clone()).expect("device auth JWK");
    catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
        id: device.did.clone(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{}#atproto", device.did),
            key_type: "JsonWebKey2020".to_string(),
            controller: device.did.clone(),
            public_key_jwk: Some(public_key_jwk),
            public_key_multibase: None,
        }],
        service: None,
    })
    .await;
}

pub async fn ensure_fence(pool: &DbPool) {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS auth_jti_nonce (
            issuer_did TEXT NOT NULL,
            jti TEXT NOT NULL,
            endpoint_nsid TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (issuer_did, jti)
        )",
    )
    .execute(pool)
    .await
    .expect("auth_jti_nonce table");
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS chat.service_auth_admissions (
            admission_id UUID PRIMARY KEY,
            issuer_did TEXT NOT NULL,
            endpoint_nsid TEXT NOT NULL,
            device_id UUID NOT NULL,
            jti_sha256 BYTEA NOT NULL,
            token_sha256 BYTEA NOT NULL,
            token_iat TIMESTAMPTZ NOT NULL,
            token_exp TIMESTAMPTZ NOT NULL,
            consumed_at TIMESTAMPTZ NOT NULL,
            CONSTRAINT service_auth_admissions_jti_once UNIQUE (issuer_did, jti_sha256)
        )",
    )
    .execute(pool)
    .await
    .expect("service_auth_admissions table");
    let key: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
        .bind(vec![0x51_u8; 32])
        .fetch_one(pool)
        .await
        .expect("cursor key");
    sqlx::query("INSERT INTO chat.protocol_instances(singleton,protocol_version,protocol_instance_id,cursor_key_id) VALUES(TRUE,'1',$1,$2) ON CONFLICT DO NOTHING").bind(Uuid::new_v4()).bind(&key).execute(pool).await.expect("protocol fence");
    let id: Uuid = sqlx::query_scalar(
        "SELECT protocol_instance_id FROM chat.protocol_instances WHERE singleton=TRUE",
    )
    .fetch_one(pool)
    .await
    .expect("instance");
    sqlx::query("INSERT INTO chat.event_retention(protocol_instance_id,retained_floor,updated_at) VALUES($1,0,clock_timestamp()) ON CONFLICT DO NOTHING").bind(id).execute(pool).await.expect("retention");
}

/// Build the route harness with the pre-cutover fence held by default.
pub async fn router(pool: DbPool) -> Router {
    build_router_with_options(pool, false, true, |runtime| runtime).await
}

/// The named authenticated acceptance cases exercise routes gated behind the
/// chat cutover. The environment override is scoped to runtime construction;
/// the process-level value is restored to the explicit pre-cutover value
/// immediately afterward.
pub async fn router_for_authenticated_acceptance(pool: DbPool) -> Router {
    build_router_with_options(pool, true, true, |runtime| runtime).await
}

pub async fn router_and_runtime_for_authenticated_acceptance(
    pool: DbPool,
) -> (Router, Arc<ChatRuntime>) {
    let state = acceptance_state(pool, true, true, |runtime| runtime).await;
    let runtime = Arc::clone(&state.runtime);
    (chat_router::<TestState>().with_state(state), runtime)
}

pub async fn router_and_runtime_for_authenticated_acceptance_with(
    pool: DbPool,
    customize: impl FnOnce(ChatRuntime) -> ChatRuntime,
) -> (Router, Arc<ChatRuntime>) {
    let state = acceptance_state(pool, true, true, customize).await;
    let runtime = Arc::clone(&state.runtime);
    (chat_router::<TestState>().with_state(state), runtime)
}

/// [`router_for_authenticated_acceptance`] serving the runtime `customize` returns.
pub async fn router_for_authenticated_acceptance_with(
    pool: DbPool,
    customize: impl FnOnce(ChatRuntime) -> ChatRuntime,
) -> Router {
    build_router_with_options(pool, true, true, customize).await
}

/// [`router_for_authenticated_acceptance`] without an I13 signer, for
/// historical-migration fixtures that intentionally preserve signer-less sends.
pub async fn router_for_authenticated_acceptance_without_i13(pool: DbPool) -> Router {
    build_router_with_options(pool, true, false, |runtime| runtime).await
}

/// [`router_for_authenticated_acceptance_with`] after the runtime's startup
/// check, which readies a configured direct-request receipt authority.
pub async fn router_for_validated_acceptance_with(
    pool: DbPool,
    customize: impl FnOnce(ChatRuntime) -> ChatRuntime,
) -> Router {
    let state = acceptance_state(pool, true, true, customize).await;
    state
        .runtime
        .validate_protocol_fence(&state.pool)
        .await
        .expect("clean-chat startup check");
    chat_router::<TestState>().with_state(state)
}

async fn build_router_with_options(
    pool: DbPool,
    cutover_enabled: bool,
    with_i13_receipt_signer: bool,
    customize: impl FnOnce(ChatRuntime) -> ChatRuntime,
) -> Router {
    chat_router::<TestState>().with_state(
        acceptance_state(pool, cutover_enabled, with_i13_receipt_signer, customize).await,
    )
}

async fn acceptance_state(
    pool: DbPool,
    cutover_enabled: bool,
    with_i13_receipt_signer: bool,
    customize: impl FnOnce(ChatRuntime) -> ChatRuntime,
) -> TestState {
    let key_id: String = sqlx::query_scalar(
        "SELECT cursor_key_id FROM chat.protocol_instances WHERE singleton=TRUE",
    )
    .fetch_one(&pool)
    .await
    .expect("cursor key");
    let point = nest_key().verifying_key().to_encoded_point(false);
    let jwk_val = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    });
    let jwk: catbird_server::auth::PublicKeyJwk = serde_json::from_value(jwk_val).unwrap();
    let doc = catbird_server::auth::DidDocument {
        id: ISSUER.to_string(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{ISSUER}#atproto"),
            key_type: "JsonWebKey2020".to_string(),
            controller: ISSUER.to_string(),
            public_key_jwk: Some(jwk),
            public_key_multibase: None,
        }],
        service: None,
    };
    catbird_server::auth::cache_test_did_document(doc).await;

    // Every call re-sets the whole environment the runtime reads: other tests in
    // the same process (e.g. adversarial_challenger_m4_tests) set different Nest
    // keys or remove the cursor secret after building their own runtime, so a
    // set-once environment made every later runtime here fail or verify the
    // wrong key. A panic in one caller must not poison the lock for the rest.
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    std::env::set_var("CHAT_NEST_ISSUER", ISSUER);
    std::env::set_var("CHAT_NEST_AUDIENCE", AUDIENCE);
    std::env::set_var("CHAT_NEST_KEY_ID", NEST_KEY_ID);
    std::env::set_var("CHAT_NEST_VERIFYING_KEY", STANDARD.encode(point.as_bytes()));
    std::env::set_var("CHAT_INSTANCE_ID", CHAT_INSTANCE);
    std::env::set_var("CHAT_EXTERNAL_BASE", EXTERNAL_BASE);
    std::env::set_var(
        "CHAT_CURSOR_SEALING_SECRET",
        URL_SAFE_NO_PAD.encode([0xA5_u8; 32]),
    );
    std::env::set_var("CHAT_CURSOR_KEY_ID", key_id);
    std::env::set_var(
        "CHAT_SUBSCRIPTION_ENDPOINT",
        "wss://chat.example.net/xrpc/blue.catbird.chat.subscribeEvents",
    );
    std::env::set_var(
        "CHAT_CUTOVER_ENABLED",
        if cutover_enabled { "1" } else { "0" },
    );
    let runtime = ChatRuntime::from_env(Arc::new(SseState::new(64))).expect("runtime");
    let runtime = if with_i13_receipt_signer {
        runtime.with_i13_receipt_signer(proof_i13_signer())
    } else {
        runtime
    };
    let runtime = Arc::new(customize(runtime));
    std::env::set_var("CHAT_CUTOVER_ENABLED", "0");
    TestState { pool, runtime }
}

/// The audience the server under test verifies (`SERVICE_DID` when set).
fn current_audience() -> String {
    catbird_server::auth::expected_mls_service_ref()
}

/// Read keys of the devices [`seed_read_device`] enrolled, by device id.
static SEEDED_READ_KEYS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<Uuid, ed25519_dalek::SigningKey>>,
> = std::sync::LazyLock::new(Default::default);

/// Record the read key of a device a test enrolled itself, so its GETs are
/// signed like those of a [`seed_read_device`] device.
pub fn register_read_key(device_id: Uuid, key: &ed25519_dalek::SigningKey) {
    SEEDED_READ_KEYS
        .lock()
        .unwrap()
        .insert(device_id, key.clone());
}

/// A service-auth request without DPoP. Every chat GET needs the enrolled
/// device's read signature, so a GET for a device [`seed_device`] or
/// [`seed_read_device`] enrolled, or whose key [`register_read_key`] recorded,
/// is signed with that key. Any other device stays unsigned here: use
/// [`signed_get_request`] with its key, or rely on the missing signature to
/// exercise the rejection.
pub fn unsigned_request(device: &Device, nsid: &str, method: &str, query: &str) -> Request<Body> {
    let mut request = unsigned_request_as(
        device,
        nsid,
        method,
        query,
        &device.did,
        device.device_id,
        &device.jkt,
        &device.signing,
        &device.jwk,
    );
    if method == "GET" {
        let key = SEEDED_READ_KEYS
            .lock()
            .unwrap()
            .get(&device.device_id)
            .cloned();
        if let Some(key) = key {
            sign_read_request(&mut request, &device.did, device.device_id, &key);
        }
    }
    request
}

pub fn unsigned_request_as(
    device: &Device,
    nsid: &str,
    method: &str,
    query: &str,
    subject: &str,
    _device_id: Uuid,
    _token_jkt: &str,
    _proof_key: &SigningKey,
    _proof_jwk: &Value,
) -> Request<Body> {
    let now = chrono::Utc::now().timestamp();
    let aud = current_audience();
    let token = sign_jwt(
        serde_json::json!({"alg":"ES256","typ":"JWT","kid":format!("{subject}#atproto")}),
        serde_json::json!({"iss":subject,"aud":aud,"lxm":nsid,"iat":now,"exp":now+60,"jti":Uuid::new_v4().to_string()}),
        &device.signing,
    );
    Request::builder()
        .method(method)
        .uri(format!("/xrpc/{nsid}{query}"))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request")
}

pub fn unsigned_get_request(device: &Device, nsid: &str, raw_query: &str) -> Request<Body> {
    let suffix = if raw_query.is_empty() || raw_query.starts_with('?') {
        raw_query.to_string()
    } else {
        format!("?{raw_query}")
    };
    unsigned_request(device, nsid, "GET", &suffix)
}

pub fn signed_get_request(
    device: &Device,
    key: &ed25519_dalek::SigningKey,
    nsid: &str,
    query: &str,
) -> Request<Body> {
    let mut request = unsigned_get_request(device, nsid, query);
    sign_read_request(&mut request, &device.did, device.device_id, key);
    request
}

pub fn sign_read_request(
    request: &mut Request<Body>,
    did: &str,
    device_id: Uuid,
    key: &ed25519_dalek::SigningKey,
) {
    sign_read_request_with_query(
        request,
        &catbird_server::chat_protocol::read_auth::canonical_query(request.uri().query()),
        did,
        device_id,
        key,
    );
}

pub fn sign_read_request_with_query(
    request: &mut Request<Body>,
    canonical_query_str: &str,
    did: &str,
    device_id: Uuid,
    key: &ed25519_dalek::SigningKey,
) {
    use catbird_server::chat_protocol::read_auth::{
        ReadClaim, CHAT_READ_DOMAIN, CHAT_READ_HEADER, CHAT_READ_SIG_HEADER,
    };
    let claim = ReadClaim {
        v: 1,
        nsid: request.uri().path().strip_prefix("/xrpc/").unwrap().into(),
        query: canonical_query_str.to_owned(),
        did: did.to_owned(),
        device_id: device_id.to_string(),
        issued_at: catbird_server::sim_hooks::current_utc().timestamp_millis(),
    };
    let bytes = serde_json::to_vec(&claim).unwrap();
    let signature = ed25519_dalek::Signer::sign(key, &[CHAT_READ_DOMAIN, &bytes].concat());
    request.headers_mut().insert(
        CHAT_READ_HEADER,
        URL_SAFE_NO_PAD.encode(bytes).parse().unwrap(),
    );
    request.headers_mut().insert(
        CHAT_READ_SIG_HEADER,
        URL_SAFE_NO_PAD
            .encode(signature.to_bytes())
            .parse()
            .unwrap(),
    );
}
pub fn unsigned_json_request(device: &Device, nsid: &str, body: Vec<u8>) -> Request<Body> {
    // A scoped DS clock is the server's clock: mint the token against it.
    let now = catbird_server::sim_hooks::current_utc().timestamp();
    let aud = current_audience();
    let token = sign_jwt(
        serde_json::json!({"alg":"ES256","typ":"JWT","kid":format!("{}#atproto", device.did)}),
        serde_json::json!({"iss":device.did,"aud":aud,"lxm":nsid,"iat":now,"exp":now+60,"jti":Uuid::new_v4().to_string()}),
        &device.signing,
    );
    Request::builder()
        .method("POST")
        .uri(format!("/xrpc/{nsid}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body))
        .expect("JSON request")
}
pub fn websocket_request(nsid: &str, query: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(format!("/xrpc/{nsid}{query}"))
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "x3JJHMbDL1EzLkh9GBhXDw==")
        .header("sec-websocket-version", "13")
        .body(Body::empty())
        .expect("websocket request")
}

pub async fn send(router: Router, request: Request<Body>) -> (axum::http::StatusCode, Value) {
    let response = router.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
pub async fn send_bytes(
    router: Router,
    request: Request<Body>,
) -> (axum::http::StatusCode, Vec<u8>) {
    let response = router.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, bytes.to_vec())
}
