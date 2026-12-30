//! Option A Conversation `SpaceHost` & Revocation Fan-Out integration tests (Nov-12 Spaces).
//!
//! Pins the Nov-12 Conversation Space Authority contract:
//! 1. `authorizeSpaceSync` & `notifyRepoUpdate` require `status = 'active'` with ZERO `NOT c.is_remote`
//!    local-only blocks, 60s single-use delegation `jti` replay cache, 10m credential `jti` ledger,
//!    and synchronous `confirmRegistration` challenge verification when `notify` is supplied.
//! 2. `listWriters` includes writers with `status IN ('active', 'left', 'removed')` in ascending
//!    `spaceRev` order (`#repoWrite` with `"repo"`, plus `#repoRemoved` tombstones for `removeWriter`)
//!    while strictly excluding `'pending'` / declined `C33` direct-request targets.
//! 3. Member removal or device revocation immediately marks credential `jti`s revoked (`401`
//!    `CredentialRevoked` on subsequent reads) AND fans out `com.atproto.space.notifyCredentialsRevoked`
//!    (string JTI array) to ALL writers' PDSes (after DB commit — never inside an open SQL transaction, `M-F04`).
//! 4. Account deletion (`delete_account_data_with_conversations`) removes the deleted DID from
//!    `listWriters`, `removeWriter` emits `#repoRemoved` + fans out `notifySpaceUpdate`, and
//!    generation close fans out `com.atproto.space.notifySpaceUpdate` (`#spaceDeleted`) to confirmed
//!    subscribers, after which Space calls (including unauthenticated `authorizeSpaceSync` probes)
//!    return `410 SpaceDeleted`.

mod common;

#[path = "common/space_fixtures.rs"]
mod space_fixtures;
use petrel_spaces::{encapsulate_p256, format_accept_signature, MacProfile};
use space_fixtures::{did_key, signed_headers};

use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    response::Response,
    routing::post,
    Json, Router,
};
use base64::Engine as _;
use catbird_server::{
    chat_protocol::{
        repository::direct_request_receipts::DirectRequestReceiptSigner,
        test_support::{
            seed_clean_slate_active_zero_leaf_member_for_test,
            seed_clean_slate_application_fixture, seed_clean_slate_expired_direct_request_fixture,
            seed_clean_slate_remove_zero_leaf_member_for_test,
        },
    },
    labyrinth::repo::retention::delete_account_data_with_conversations,
    space_host::{
        revocation_fanout::{
            fan_out_space_deleted_for_conversation,
            revoke_inactive_space_credentials_for_conversation,
            revoke_user_space_credentials_across_conversations,
        },
        space_host_router, SpaceHostConfig, SpaceHostLimits, SpaceHostRuntime,
    },
};
use chrono::{DateTime, Utc};
use p256::elliptic_curve::rand_core::OsRng;
use p256::{
    ecdsa::SigningKey as P256SigningKey, pkcs8::EncodePrivateKey, PublicKey as P256PublicKey,
    SecretKey as P256Secret,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

fn p256_pem(sk: &P256SigningKey) -> String {
    let secret = P256Secret::from_slice(&sk.to_bytes()).expect("p256 secret");
    secret
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .expect("pkcs8 pem")
        .to_string()
}

fn build_signed_space_headers(
    pop_key: &P256SigningKey,
    cred_jwt: &str,
    authority_did: &str,
    now_sec: u64,
    nonce: &str,
) -> HeaderMap {
    let secret = P256Secret::from_slice(&pop_key.to_bytes()).expect("p256 secret");
    let mut headers = HeaderMap::new();
    signed_headers(&secret, cred_jwt, authority_did, now_sec, nonce)
        .unwrap()
        .apply_to_header_map(&mut headers)
        .unwrap();
    headers
}

async fn inventory_page(
    app: &Router,
    pop_key: &P256SigningKey,
    credential: &str,
    authority_did: &str,
    authority_key: &P256SigningKey,
    now_sec: u64,
    space: &str,
    cursor: Option<&str>,
    limit: usize,
) -> (Response, [u8; 32], String) {
    let authority_kem = did_key(&P256PublicKey::from(authority_key.verifying_key()));
    let encapsulation = encapsulate_p256(&authority_kem).expect("encapsulate inventory MAC key");
    let accept_sig = format_accept_signature(MacProfile::Commit, &encapsulation.key_share).unwrap();
    let mut headers = build_signed_space_headers(
        pop_key,
        credential,
        authority_did,
        now_sec,
        &Uuid::new_v4().to_string(),
    );
    headers.insert(
        "accept-signature",
        HeaderValue::from_str(&accept_sig).unwrap(),
    );
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("space", space);
    query.append_pair("limit", &limit.to_string());
    if let Some(cursor) = cursor {
        query.append_pair("cursor", cursor);
    }
    let mut request = Request::builder()
        .uri(format!(
            "/xrpc/com.atproto.space.listWriters?{}",
            query.finish()
        ))
        .body(Body::empty())
        .unwrap();
    *request.headers_mut() = headers;
    (
        app.clone().oneshot(request).await.unwrap(),
        *encapsulation.shared_secret,
        encapsulation.key_share,
    )
}

#[derive(Clone, Default)]
struct RecordedNotice {
    path: String,
    auth: Option<String>,
    body: Value,
}

async fn start_mock_pds_and_syncer() -> (String, Arc<Mutex<Vec<RecordedNotice>>>) {
    let notices: Arc<Mutex<Vec<RecordedNotice>>> = Arc::new(Mutex::new(Vec::new()));
    let state = notices.clone();
    let app = Router::new()
        .route(
            "/xrpc/com.atproto.space.confirmRegistration",
            post(
                |State(log): State<Arc<Mutex<Vec<RecordedNotice>>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    let challenge = body["challenge"].as_str().unwrap_or_default().to_owned();
                    log.lock().unwrap().push(RecordedNotice {
                        path: "/xrpc/com.atproto.space.confirmRegistration".into(),
                        auth: headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned),
                        body,
                    });
                    (StatusCode::OK, Json(json!({ "challenge": challenge })))
                },
            ),
        )
        .route(
            "/xrpc/com.atproto.space.notifyCredentialsRevoked",
            post(
                |State(log): State<Arc<Mutex<Vec<RecordedNotice>>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    log.lock().unwrap().push(RecordedNotice {
                        path: "/xrpc/com.atproto.space.notifyCredentialsRevoked".into(),
                        auth: headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned),
                        body,
                    });
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/xrpc/com.atproto.space.notifySpaceUpdate",
            post(
                |State(log): State<Arc<Mutex<Vec<RecordedNotice>>>>,
                 headers: HeaderMap,
                 Json(body): Json<Value>| async move {
                    log.lock().unwrap().push(RecordedNotice {
                        path: "/xrpc/com.atproto.space.notifySpaceUpdate".into(),
                        auth: headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned),
                        body,
                    });
                    StatusCode::OK
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), notices)
}

fn mint_delegation(
    user_did: &str,
    user_pds_key: &P256SigningKey,
    space_uri: &str,
    cnf_kid: &str,
    jti: &str,
    now_sec: u64,
) -> String {
    let _ = cnf_kid;
    space_fixtures::delegation(user_pds_key, user_did, space_uri, jti, now_sec)
}

fn mint_service_jwt_es256(issuer_did: &str, key: &P256SigningKey, aud: &str, lxm: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature};
    let now = Utc::now().timestamp();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": issuer_did,
            "aud": aud,
            "lxm": lxm,
            "iat": now,
            "exp": now + 60,
            "jti": Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let signing_input = format!("{header}.{claims}");
    let sig: Signature = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn verified_denial(body: &[u8], authority_key: &P256SigningKey) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::{signature::Verifier as _, Signature};
    let body: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(body["error"], "NotAuthorized");
    let jws = body["denial"].as_str().expect("a signed denial");
    let (input, signature) = jws.rsplit_once('.').unwrap();
    let (header, claims) = input.split_once('.').unwrap();
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&decode(header)).unwrap(),
        json!({"alg": "ES256", "typ": "catbird-space-denial+jwt", "kid": "#atproto"})
    );
    let signature = Signature::from_slice(&decode(signature)).unwrap();
    authority_key
        .verifying_key()
        .verify(input.as_bytes(), &signature)
        .expect("signed by the Space authority");
    serde_json::from_slice(&decode(claims)).unwrap()
}

static SPACE_HOST_ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn space_host_enforces_active_vs_historical_rosters_replay_revocation_and_deletion() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");

    // Flip `is_remote = true` to prove remote flag never blocks SpaceHost!
    sqlx::query(
        "UPDATE chat.conversations SET is_remote = TRUE, sequencer_ds = $2 WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .bind(authority_did)
    .execute(&pool)
    .await
    .unwrap();

    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let (mock_url, recorded_notices) = start_mock_pds_and_syncer().await;
    let syncer_token = "syncer-subscriber-token-0123456789abcdef";

    let authority_key = P256SigningKey::from_bytes((&[0x31u8; 32]).into()).unwrap();
    let sender_pds_key = P256SigningKey::from_bytes((&[0x32u8; 32]).into()).unwrap();
    let recipient_pds_key = P256SigningKey::from_bytes((&[0x33u8; 32]).into()).unwrap();
    let pending_pds_key = P256SigningKey::from_bytes((&[0x34u8; 32]).into()).unwrap();

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key.clone()),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_pds_key.verifying_key(),
        &mock_url,
    );
    host_runtime.register_test_did_endpoint(
        &fixture.recipient_did,
        recipient_pds_key.verifying_key(),
        &mock_url,
    );

    let app = space_host_router(host_runtime.clone());
    let now_sec = Utc::now().timestamp() as u64;

    // 1. Active sender & active recipient both mint Space credentials via authorizeSpaceSync
    //    (including synchronous confirmRegistration when `notify` is supplied)!
    let sender_pop = P256SigningKey::from_bytes((&[0x41u8; 32]).into()).unwrap();
    let sender_kid = did_key(&P256PublicKey::from(sender_pop.verifying_key()));
    let sender_del = mint_delegation(
        &fixture.sender_did,
        &sender_pds_key,
        &space_uri,
        &sender_kid,
        "del-jti-sender-1",
        now_sec,
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": sender_kid,
                        "delegationToken": sender_del,
                        "notify": {
                            "endpoint": mock_url,
                            "token": syncer_token,
                        },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "active member must mint credential and confirm notify subscriber"
    );
    let sender_cred_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 65536).await.unwrap())
            .unwrap();
    assert!(sender_cred_json.get("expiresAt").is_none());
    let sender_cred = sender_cred_json["credential"].as_str().unwrap().to_string();

    {
        let log = recorded_notices.lock().unwrap();
        assert!(
            log.iter().any(|n| {
                n.path == "/xrpc/com.atproto.space.confirmRegistration"
                    && n.body["space"] == space_uri
                    && n.body["token"] == syncer_token
            }),
            "confirmRegistration must run synchronously during authorizeSpaceSync"
        );
    }

    // Replaying the exact same delegation jti MUST fail closed!
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": sender_kid,
                        "delegationToken": sender_del,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            replay_resp.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
        ),
        "replayed delegation jti must fail closed, got {}",
        replay_resp.status()
    );

    // Mint credential for recipient too
    let recip_pop = P256SigningKey::from_bytes((&[0x42u8; 32]).into()).unwrap();
    let recip_kid = did_key(&P256PublicKey::from(recip_pop.verifying_key()));
    let recip_del = mint_delegation(
        &fixture.recipient_did,
        &recipient_pds_key,
        &space_uri,
        &recip_kid,
        "del-jti-recip-1",
        now_sec,
    );
    let recip_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": recip_kid,
                        "delegationToken": recip_del,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recip_resp.status(), StatusCode::OK);
    let recip_cred_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(recip_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let recip_cred = recip_cred_json["credential"].as_str().unwrap().to_string();

    // 2. Pending / unaccepted C33 direct-request target MUST be denied authorizeSpaceSync & excluded from listWriters!
    let receipt_key = P256SigningKey::random(&mut OsRng);
    let service_key = P256SigningKey::random(&mut OsRng);
    let receipt_doc = catbird_server::identity::did_doc::build_direct_request_receipt_did_document(
        authority_did,
        receipt_key.verifying_key(),
    );
    let dr_signer = DirectRequestReceiptSigner::configured(
        &p256_pem(&receipt_key),
        &p256_pem(&service_key),
        &serde_json::to_string(&receipt_doc).unwrap(),
    )
    .expect("direct request receipt signer");
    let expired_seeded = seed_clean_slate_expired_direct_request_fixture(&pool, &dr_signer)
        .await
        .expect("seed C33 fixture");
    let pending_space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1",
    )
    .bind(expired_seeded.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("C33 conversation_spaces row");
    let pending_target_did = expired_seeded.recipient_did.clone();
    host_runtime.register_test_did_endpoint(
        &pending_target_did,
        pending_pds_key.verifying_key(),
        &mock_url,
    );
    let pending_del = mint_delegation(
        &pending_target_did,
        &pending_pds_key,
        &pending_space_uri,
        &recip_kid,
        "del-jti-pending-1",
        now_sec,
    );
    let pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": pending_space_uri,
                        "credentialKey": recip_kid,
                        "delegationToken": pending_del,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        pending_resp.status(),
        StatusCode::FORBIDDEN,
        "pending C33 target must be denied Space credential"
    );

    // 3. Both sender and recipient call notifyRepoUpdate -> fans out notifySpaceUpdate (#repoWrite) to subscriber!
    for (did, key, rev_str, fill) in [
        (
            &fixture.sender_did,
            &sender_pds_key,
            "3k2aaaaaaaaaa",
            0x11u8,
        ),
        (
            &fixture.recipient_did,
            &recipient_pds_key,
            "3k2aaaaaaaaab",
            0x22u8,
        ),
    ] {
        let jwt = mint_service_jwt_es256(
            did,
            key,
            &format!("{authority_did}#atproto_mls"),
            "com.atproto.space.notifyRepoUpdate",
        );
        let nw_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "space": space_uri,
                            "repo": did,
                            "repoRev": rev_str,
                            "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([fill; 32]) },
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            nw_resp.status(),
            StatusCode::OK,
            "notifyRepoUpdate for {did} failed"
        );
    }

    host_runtime.drain_webhooks().await;

    {
        let log = recorded_notices.lock().unwrap();
        assert!(
            log.iter().any(|n| {
                n.path == "/xrpc/com.atproto.space.notifySpaceUpdate"
                    && n.auth.is_none()
                    && n.body["token"] == syncer_token
                    && n.body["update"]["$type"] == "com.atproto.space.defs#repoWrite"
            }),
            "notifyRepoUpdate must fan out unauthenticated notifySpaceUpdate #repoWrite"
        );
    }

    // 4. Add a 3rd active member (charlie_did), mint credential + notifyRepoUpdate, then remove charlie_did:
    let charlie_did = "did:web:charlie-member.routing.example.com";
    let charlie_pds_key = P256SigningKey::from_bytes((&[0x35u8; 32]).into()).unwrap();
    host_runtime.register_test_did_endpoint(
        charlie_did,
        charlie_pds_key.verifying_key(),
        &mock_url,
    );
    seed_clean_slate_active_zero_leaf_member_for_test(
        &pool,
        fixture.conversation_id,
        &fixture.sender_did,
        charlie_did,
    )
    .await
    .expect("seed active charlie");

    let charlie_pop = P256SigningKey::from_bytes((&[0x43u8; 32]).into()).unwrap();
    let charlie_kid = did_key(&P256PublicKey::from(charlie_pop.verifying_key()));
    let charlie_del = mint_delegation(
        charlie_did,
        &charlie_pds_key,
        &space_uri,
        &charlie_kid,
        "del-jti-charlie-1",
        now_sec,
    );
    let charlie_cred_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": charlie_kid,
                        "delegationToken": charlie_del,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(charlie_cred_resp.status(), StatusCode::OK);
    let charlie_cred_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(charlie_cred_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let charlie_cred = charlie_cred_json["credential"]
        .as_str()
        .unwrap()
        .to_string();

    let charlie_nw_jwt = mint_service_jwt_es256(
        charlie_did,
        &charlie_pds_key,
        &format!("{authority_did}#atproto_mls"),
        "com.atproto.space.notifyRepoUpdate",
    );
    let charlie_nw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {charlie_nw_jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "repo": charlie_did,
                        "repoRev": "3k2aaaaaaaaac",
                        "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]) },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        charlie_nw_resp.status(),
        StatusCode::OK,
        "notifyRepoUpdate for charlie failed"
    );

    seed_clean_slate_remove_zero_leaf_member_for_test(
        &pool,
        fixture.conversation_id,
        &fixture.sender_did,
        charlie_did,
    )
    .await
    .expect("remove charlie via committed policy transition");

    revoke_inactive_space_credentials_for_conversation(&host_runtime, fixture.conversation_id, 0)
        .await
        .expect("revoke inactive credentials and fan out");

    // Removed member MUST be denied new authorizeSpaceSync (403 Forbidden with signed denial)!
    let charlie_del_after = mint_delegation(
        charlie_did,
        &charlie_pds_key,
        &space_uri,
        &charlie_kid,
        "del-jti-charlie-after-rem",
        now_sec,
    );
    let charlie_after_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": charlie_kid,
                        "delegationToken": charlie_del_after,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        charlie_after_resp.status(),
        StatusCode::FORBIDDEN,
        "removed member must be denied authorizeSpaceSync"
    );
    let group_id: Vec<u8> = sqlx::query_scalar(
        "SELECT group_id FROM chat.generations WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let claims = verified_denial(
        &axum::body::to_bytes(charlie_after_resp.into_body(), 65536)
            .await
            .unwrap(),
        &authority_key,
    );
    let iat = claims["iat"].as_u64().unwrap();
    assert!(claims["jti"].as_str().is_some_and(|jti| !jti.is_empty()));
    assert_eq!(
        claims,
        json!({
            "iss": authority_did, "sub": space_uri, "aud": charlie_did,
            "iat": iat, "exp": iat + 60, "jti": claims["jti"], "cnf": {"kid": charlie_kid},
            "conversationId": fixture.conversation_id, "generation": 0,
            "groupId": hex::encode(group_id), "reason": "notActiveMember",
        })
    );

    // Charlie's previously-minted credential MUST now fail with 401 CredentialRevoked on listWriters!
    let revoked_headers = build_signed_space_headers(
        &charlie_pop,
        &charlie_cred,
        authority_did,
        now_sec,
        "rev-list-1",
    );
    let mut rev_list_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/com.atproto.space.listWriters?space={}",
            urlencoding::encode(&space_uri)
        ))
        .body(Body::empty())
        .unwrap();
    *rev_list_req.headers_mut() = revoked_headers;
    let rev_list_resp = app.clone().oneshot(rev_list_req).await.unwrap();
    assert_eq!(
        rev_list_resp.status(),
        StatusCode::UNAUTHORIZED,
        "revoked credential jti must be rejected immediately"
    );

    // Sender's credential still works AND listWriters returns ALL THREE writers with `"repo"`!
    let sender_list_headers = build_signed_space_headers(
        &sender_pop,
        &sender_cred,
        authority_did,
        now_sec,
        "sender-list-1",
    );
    let mut list_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/com.atproto.space.listWriters?space={}",
            urlencoding::encode(&space_uri)
        ))
        .body(Body::empty())
        .unwrap();
    *list_req.headers_mut() = sender_list_headers;
    let list_resp = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    assert_eq!(list_resp.headers()["vary"], "Accept-Signature");
    let list_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let repo_dids: Vec<&str> = list_json["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            assert_eq!(r["$type"], "com.atproto.space.defs#repoWrite");
            r["repo"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        repo_dids,
        vec![
            fixture.sender_did.as_str(),
            fixture.recipient_did.as_str(),
            charlie_did
        ],
        "listWriters must preserve historical removed writer alongside active writers in ascending spaceRev order"
    );

    // Verify notifyCredentialsRevoked was fanned out to ALL 3 writers' PDSes with string JTI array!
    {
        let log = recorded_notices.lock().unwrap();
        let rev_calls: Vec<&RecordedNotice> = log
            .iter()
            .filter(|n| n.path == "/xrpc/com.atproto.space.notifyCredentialsRevoked")
            .collect();
        assert!(
            rev_calls.len() >= 3,
            "notifyCredentialsRevoked must fan out to all writers' PDSes, got {}",
            rev_calls.len()
        );
        assert!(rev_calls[0]
            .auth
            .as_deref()
            .unwrap_or("")
            .starts_with("Bearer "));
        assert_eq!(rev_calls[0].body["space"], space_uri);
        let creds = rev_calls[0].body["credentials"].as_array().unwrap();
        assert_eq!(creds.len(), 1);
        assert!(
            creds[0].is_string(),
            "Nov-12 credentials array holds string JTIs"
        );
    }

    // Device revocation across conversations also revokes recipient's credential!
    revoke_user_space_credentials_across_conversations(&host_runtime, &fixture.recipient_did)
        .await
        .expect("revoke device credentials across conversations");
    let recip_rev_headers = build_signed_space_headers(
        &recip_pop,
        &recip_cred,
        authority_did,
        now_sec,
        "recip-rev-1",
    );
    let mut recip_rev_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/com.atproto.space.listWriters?space={}",
            urlencoding::encode(&space_uri)
        ))
        .body(Body::empty())
        .unwrap();
    *recip_rev_req.headers_mut() = recip_rev_headers;
    let recip_rev_resp = app.clone().oneshot(recip_rev_req).await.unwrap();
    assert_eq!(recip_rev_resp.status(), StatusCode::UNAUTHORIZED);

    // 5. Account deletion (delete_account_data_with_conversations) removes writer from Space!
    delete_account_data_with_conversations(
        &pool,
        charlie_did,
        Utc::now(),
        Some(&catbird_server::federation::receipt::I13ReceiptSigner::new(
            P256SigningKey::random(&mut OsRng),
            authority_did.to_owned(),
        )),
    )
    .await
    .unwrap();

    let list_after_del_headers = build_signed_space_headers(
        &sender_pop,
        &sender_cred,
        authority_did,
        now_sec,
        "sender-list-2",
    );
    let mut list_after_del_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/com.atproto.space.listWriters?space={}",
            urlencoding::encode(&space_uri)
        ))
        .body(Body::empty())
        .unwrap();
    *list_after_del_req.headers_mut() = list_after_del_headers;
    let list_after_del_resp = app.clone().oneshot(list_after_del_req).await.unwrap();
    assert_eq!(list_after_del_resp.status(), StatusCode::OK);
    let list_after_del_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_after_del_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let remaining_dids: Vec<&str> = list_after_del_json["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["repo"].as_str().unwrap())
        .collect();
    assert_eq!(
        remaining_dids,
        vec![fixture.sender_did.as_str(), fixture.recipient_did.as_str()],
        "account deletion must remove deleted DID from listWriters"
    );

    // 6. Generation close fans out notifySpaceUpdate (#spaceDeleted) to subscribers, and subsequent
    //    listWriters + unauthenticated authorizeSpaceSync probes return 410 Gone (SpaceDeleted)!
    fan_out_space_deleted_for_conversation(&host_runtime, fixture.conversation_id, 0)
        .await
        .expect("fan out notifySpaceUpdate #spaceDeleted");

    {
        let log = recorded_notices.lock().unwrap();
        assert!(
            log.iter().any(|n| {
                n.path == "/xrpc/com.atproto.space.notifySpaceUpdate"
                    && n.auth.is_none()
                    && n.body["token"] == syncer_token
                    && n.body["update"]["$type"]
                        == "com.atproto.space.notifySpaceUpdate#spaceDeleted"
            }),
            "notifySpaceUpdate#spaceDeleted must be delivered to confirmed subscribers"
        );
    }

    let unauth_probe_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": sender_kid,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        unauth_probe_resp.status(),
        StatusCode::GONE,
        "unauthenticated authorizeSpaceSync probe on deleted Space must return 410 SpaceDeleted"
    );

    let list_closed_headers = build_signed_space_headers(
        &sender_pop,
        &sender_cred,
        authority_did,
        now_sec,
        "sender-list-3",
    );
    let mut closed_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/com.atproto.space.listWriters?space={}",
            urlencoding::encode(&space_uri)
        ))
        .body(Body::empty())
        .unwrap();
    *closed_req.headers_mut() = list_closed_headers;
    let closed_resp = app.oneshot(closed_req).await.unwrap();
    assert_eq!(
        closed_resp.status(),
        StatusCode::GONE,
        "closed generation Space must return 410 Gone (SpaceDeleted)"
    );

    pool.close().await;
}

#[tokio::test]
async fn archive_inventory_pages_over_one_hundred_writers_with_one_snapshot_commit() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:archive-inventory.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://archive-inventory.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed inventory conversation");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (creator_did, creator_device, roster_transition, roster_changed_at): (
        String,
        Uuid,
        Uuid,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT created_by_did, created_by_device_id, role_transition_id, role_changed_at \
           FROM chat.participants \
          WHERE conversation_id = $1 \
          ORDER BY created_at ASC \
          LIMIT 1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let authority_key = P256SigningKey::from_bytes((&[0x51u8; 32]).into()).unwrap();
    let sender_pds_key = P256SigningKey::from_bytes((&[0x52u8; 32]).into()).unwrap();
    let runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_owned(), authority_key.clone()),
    ));
    runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_pds_key.verifying_key(),
        "https://sender-pds.example.com",
    );

    let now = Utc::now();
    let now_sec = now.timestamp() as u64;
    let mut previous_rev: Option<String> = sqlx::query_scalar(
        "SELECT latest_space_rev FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut expected = Vec::new();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *tx)
        .await
        .unwrap();
    for index in 0..105u16 {
        let did = format!("did:web:writer-{index:03}.archive.example.com");
        let rev = runtime.next_monotonic_tid(now_sec, previous_rev.as_deref());
        let data = vec![index as u8; 32];
        sqlx::query(
            "INSERT INTO chat.principals (user_did, created_at) VALUES ($1, $2) \
             ON CONFLICT (user_did) DO NOTHING",
        )
        .bind(&did)
        .bind(now)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.participants ( \
                 participant_period_id, conversation_id, user_did, status, role, \
                 role_transition_id, role_changed_at, created_by_did, created_by_device_id, \
                 current_membership, created_at \
             ) VALUES ($1, $2, $3, 'active', 'admin', $4, $5, $6, $7, TRUE, $5)",
        )
        .bind(Uuid::new_v4())
        .bind(fixture.conversation_id)
        .bind(&did)
        .bind(roster_transition)
        .bind(roster_changed_at)
        .bind(&creator_did)
        .bind(creator_device)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.conversation_space_writers \
                 (space_uri, writer_did, repo_rev, space_rev, data_cid, updated_at) \
             VALUES ($1, $2, $3, $3, $4, $5)",
        )
        .bind(&space_uri)
        .bind(&did)
        .bind(&rev)
        .bind(&data)
        .bind(now)
        .execute(&mut *tx)
        .await
        .unwrap();
        expected.push((did, rev.clone(), data));
        previous_rev = Some(rev);
    }
    sqlx::query("UPDATE chat.conversation_spaces SET latest_space_rev = $2 WHERE space_uri = $1")
        .bind(&space_uri)
        .bind(previous_rev.as_deref())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("SET LOCAL session_replication_role = 'origin'")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let sender_pop = P256SigningKey::from_bytes((&[0x61u8; 32]).into()).unwrap();
    let sender_kid = did_key(&P256PublicKey::from(sender_pop.verifying_key()));
    let delegation = mint_delegation(
        &fixture.sender_did,
        &sender_pds_key,
        &space_uri,
        &sender_kid,
        "archive-inventory-delegation",
        now_sec,
    );
    let app = space_host_router(runtime.clone());
    let credential_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": &space_uri,
                        "credentialKey": &sender_kid,
                        "delegationToken": delegation,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(credential_response.status(), StatusCode::OK);
    let credential_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(credential_response.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    let credential = credential_body["credential"].as_str().unwrap();

    let (first_response, first_secret, first_key_share) = inventory_page(
        &app,
        &sender_pop,
        credential,
        authority_did,
        &authority_key,
        now_sec,
        &space_uri,
        None,
        100,
    )
    .await;
    assert_eq!(first_response.status(), StatusCode::OK);
    let first_headers = first_response.headers().clone();
    let first: Value = serde_json::from_slice(
        &axum::body::to_bytes(first_response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(first["repos"].as_array().unwrap().len(), 100);
    assert_eq!(first["complete"], false);
    let cursor = first["cursor"].as_str().expect("non-terminal cursor");
    let first_commit = first["commit"].clone();
    let commitment: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(first_commit["data"]["$bytes"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signed = space_fixtures::verified_commit(
        &first_secret,
        &first_key_share,
        &first_headers,
        &space_uri,
        authority_did,
    )
    .unwrap();
    assert_eq!(signed.rev.as_str(), first_commit["rev"].as_str().unwrap());
    assert_eq!(&signed.data, &commitment);

    let (second_response, second_secret, second_key_share) = inventory_page(
        &app,
        &sender_pop,
        credential,
        authority_did,
        &authority_key,
        now_sec,
        &space_uri,
        Some(cursor),
        100,
    )
    .await;
    assert_eq!(second_response.status(), StatusCode::OK);
    let second_headers = second_response.headers().clone();
    let second: Value = serde_json::from_slice(
        &axum::body::to_bytes(second_response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(second["repos"].as_array().unwrap().len(), 5);
    assert_eq!(second["complete"], true);
    assert!(second.get("cursor").is_none());
    assert_eq!(second["commit"], first_commit);
    let signed = space_fixtures::verified_commit(
        &second_secret,
        &second_key_share,
        &second_headers,
        &space_uri,
        authority_did,
    )
    .unwrap();
    assert_eq!(
        signed.rev.as_str(),
        second["commit"]["rev"].as_str().unwrap()
    );
    assert_eq!(&signed.data, &commitment);

    let rows: Vec<&Value> = first["repos"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["repos"].as_array().unwrap())
        .collect();
    assert_eq!(rows.len(), expected.len());
    let mut inventory_hash = [0u8; 2048];
    for (row, (expected_did, expected_rev, expected_data)) in rows.iter().zip(&expected) {
        assert_eq!(row["$type"], "com.atproto.space.defs#repoWrite");
        assert_eq!(row["repo"], expected_did.as_str());
        assert_eq!(row["repoRev"], expected_rev.as_str());
        assert_eq!(row["spaceRev"], expected_rev.as_str());
        let data: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(row["data"]["$bytes"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(data.as_slice(), expected_data.as_slice());
        catbird_server::space_host::add_inventory_entry(
            &mut inventory_hash,
            expected_did,
            expected_rev,
            expected_rev,
            &data,
        )
        .unwrap();
    }
    assert_eq!(
        <sha2::Sha256 as sha2::Digest>::digest(inventory_hash).as_slice(),
        commitment
    );

    let mut tampered_cursor = cursor.as_bytes().to_vec();
    let midpoint = tampered_cursor.len() / 2;
    tampered_cursor[midpoint] = if tampered_cursor[midpoint] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered_cursor = std::str::from_utf8(&tampered_cursor).unwrap();
    let (tampered_response, _, _) = inventory_page(
        &app,
        &sender_pop,
        credential,
        authority_did,
        &authority_key,
        now_sec,
        &space_uri,
        Some(tampered_cursor),
        100,
    )
    .await;
    assert_eq!(tampered_response.status(), StatusCode::BAD_REQUEST);

    let changed_rev =
        runtime.next_monotonic_tid(now_sec.saturating_add(1), previous_rev.as_deref());
    let mut change = pool.begin().await.unwrap();
    sqlx::query(
        "UPDATE chat.conversation_space_writers \
            SET repo_rev = $3, space_rev = $3, data_cid = $4, updated_at = $5 \
          WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(&space_uri)
    .bind(&expected[0].0)
    .bind(&changed_rev)
    .bind(vec![0xffu8; 32])
    .bind(now)
    .execute(&mut *change)
    .await
    .unwrap();
    sqlx::query("UPDATE chat.conversation_spaces SET latest_space_rev = $2 WHERE space_uri = $1")
        .bind(&space_uri)
        .bind(&changed_rev)
        .execute(&mut *change)
        .await
        .unwrap();
    change.commit().await.unwrap();
    let (changed_response, _, _) = inventory_page(
        &app,
        &sender_pop,
        credential,
        authority_did,
        &authority_key,
        now_sec,
        &space_uri,
        Some(cursor),
        100,
    )
    .await;
    assert_eq!(changed_response.status(), StatusCode::CONFLICT);
    let changed: Value = serde_json::from_slice(
        &axum::body::to_bytes(changed_response.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(changed["error"], "SnapshotChanged");
}

fn reader_subscription(
    app: Router,
    space: &str,
    reader: &str,
    did_keypair: &P256SigningKey,
    pop: &P256SigningKey,
    endpoint: &str,
    token: &str,
) -> impl std::future::Future<Output = Response> {
    let kid = did_key(&P256PublicKey::from(pop.verifying_key()));
    let delegation = mint_delegation(
        reader,
        did_keypair,
        space,
        &kid,
        &Uuid::new_v4().to_string(),
        Utc::now().timestamp() as u64,
    );
    let request = Request::builder()
        .method("POST")
        .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "space": space, "credentialKey": kid, "delegationToken": delegation,
                "notify": {"endpoint": endpoint, "token": token},
            }))
            .unwrap(),
        ))
        .unwrap();
    async move { app.oneshot(request).await.unwrap() }
}

#[tokio::test]
async fn grant_removed_during_callback_confirmation_cannot_issue_a_credential() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority = "did:web:ds-space.example.com";
    std::env::set_var("SERVICE_DID", authority);
    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority, None)
        .await
        .unwrap();
    let space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0"
    ).bind(fixture.conversation_id).fetch_one(&pool).await.unwrap();
    let reader = "did:web:managed-reader.example.com";
    sqlx::query("INSERT INTO chat.managed_space_members
                 (space_uri, member_did, can_read, can_write, updated_at) VALUES ($1,$2,true,false,now())")
        .bind(&space).bind(reader).execute(&pool).await.unwrap();

    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let callback = Router::new().route(
        "/xrpc/com.atproto.space.confirmRegistration",
        post({
            let entered = entered.clone();
            let resume = resume.clone();
            move |Json(body): Json<Value>| async move {
                entered.notify_one();
                resume.notified().await;
                Json(json!({"challenge": body["challenge"]}))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, callback).await.unwrap() });
    let authority_key = P256SigningKey::random(&mut OsRng);
    let reader_key = P256SigningKey::random(&mut OsRng);
    let pop = P256SigningKey::random(&mut OsRng);
    let host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key.clone()),
    ));
    host.register_test_did_endpoint(reader, reader_key.verifying_key(), &endpoint);
    let pending = tokio::spawn(reader_subscription(
        space_host_router(host),
        &space,
        reader,
        &reader_key,
        &pop,
        &endpoint,
        "security-registration-race",
    ));
    tokio::time::timeout(std::time::Duration::from_secs(10), entered.notified())
        .await
        .unwrap();
    sqlx::query("DELETE FROM chat.managed_space_members WHERE space_uri=$1 AND member_did=$2")
        .bind(&space)
        .bind(reader)
        .execute(&pool)
        .await
        .unwrap();
    resume.notify_one();
    let response = pending.await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .unwrap();
    verified_denial(&bytes, &authority_key);
    let (credentials, callbacks): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM chat.space_credential_jtis WHERE writer_did = $1),
                (SELECT count(*) FROM chat.conversation_space_subscribers WHERE grantee_did = $1)",
    )
    .bind(reader)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((credentials, callbacks), (0, 0));
    server.abort();
}

#[tokio::test]
async fn shared_callback_retains_only_independently_authorized_readers() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority = "did:web:ds-space.example.com";
    std::env::set_var("SERVICE_DID", authority);
    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority, None)
        .await
        .unwrap();
    let space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0"
    ).bind(fixture.conversation_id).fetch_one(&pool).await.unwrap();
    let (endpoint, notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::random(&mut OsRng);
    let key = P256SigningKey::random(&mut OsRng);
    let pop = P256SigningKey::random(&mut OsRng);
    let host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key),
    ));
    let app = space_host_router(host.clone());
    let guest = "did:web:managed-reader.example.com";
    let managed = "INSERT INTO chat.managed_space_members
            (space_uri, member_did, can_read, can_write, updated_at) VALUES ($1,$2,true,false,now())";
    let mut credentials = std::collections::HashMap::new();
    for reader in [guest, fixture.sender_did.as_str()] {
        sqlx::query(managed)
            .bind(&space)
            .bind(reader)
            .execute(&pool)
            .await
            .unwrap();
        host.register_test_did_endpoint(reader, key.verifying_key(), &endpoint);
        let response = reader_subscription(
            app.clone(),
            &space,
            reader,
            &key,
            &pop,
            &endpoint,
            "shared-confirmed-registration",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65_536)
                .await
                .unwrap(),
        )
        .unwrap();
        credentials.insert(reader, body["credential"].as_str().unwrap().to_owned());
    }
    revoke_inactive_space_credentials_for_conversation(&host, fixture.conversation_id, 0)
        .await
        .unwrap();
    // Neither deleting a second grant nor an unrelated membership sweep may revoke
    // the sender's continuous participant grant. The guest loses their only grant.
    sqlx::query("DELETE FROM chat.managed_space_members WHERE space_uri=$1")
        .bind(&space)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(managed)
        .bind(&space)
        .bind(guest)
        .execute(&pool)
        .await
        .unwrap();
    // Check the HTTP read before post-commit fanout. Rejoining must not undo withdrawal.
    for (reader, expected) in [
        (guest, StatusCode::UNAUTHORIZED),
        (fixture.sender_did.as_str(), StatusCode::OK),
    ] {
        let mut req = Request::builder()
            .uri(format!(
                "/xrpc/com.atproto.space.getSpace?space={}",
                urlencoding::encode(&space)
            ))
            .body(Body::empty())
            .unwrap();
        *req.headers_mut() = build_signed_space_headers(
            &pop,
            &credentials[reader],
            authority,
            Utc::now().timestamp() as u64,
            &Uuid::new_v4().to_string(),
        );
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), expected);
    }
    revoke_inactive_space_credentials_for_conversation(&host, fixture.conversation_id, 0)
        .await
        .unwrap();
    // A fresh grant never resurrects the guest's earlier credential or callback.
    let readers: Vec<String> = sqlx::query_scalar(
        "SELECT grantee_did FROM chat.authorized_space_subscribers WHERE space_uri=$1",
    )
    .bind(&space)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(readers, vec![fixture.sender_did.clone()]);
    let (withdrawn, revoked): (bool, bool) = sqlx::query_as(
        "SELECT grant_withdrawn, revoked_at IS NOT NULL FROM chat.space_credential_jtis
         WHERE space_uri=$1 AND writer_did=$2",
    )
    .bind(&space)
    .bind(guest)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((withdrawn, revoked), (true, true));

    // A renewed guest subscription shares the receiving endpoint. Ordinary
    // expiration disqualifies the sender's separate token from terminal dispatch.
    for (reader, token) in [
        (guest, "shared-confirmed-registration"),
        (
            fixture.sender_did.as_str(),
            "expired-confirmed-registration",
        ),
    ] {
        assert_eq!(
            reader_subscription(app.clone(), &space, reader, &key, &pop, &endpoint, token)
                .await
                .status(),
            StatusCode::OK
        );
    }
    sqlx::query(
        "UPDATE chat.conversation_space_subscribers SET expires_at=now()-interval '1 second'
                 WHERE token='expired-confirmed-registration'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.conversation_space_subscribers
                    (space_uri, endpoint_url, token, updated_at, expires_at)
                 VALUES ($1,$2,'legacy-ownerless-registration',now(),now()+interval '10 minutes')",
    )
    .bind(&space)
    .bind(&endpoint)
    .execute(&pool)
    .await
    .unwrap();
    fan_out_space_deleted_for_conversation(&host, fixture.conversation_id, 0)
        .await
        .unwrap();
    let updates: Vec<Value> = notices
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.body["update"]["$type"] == "com.atproto.space.notifySpaceUpdate#spaceDeleted")
        .map(|n| n.body["token"].clone())
        .collect();
    assert_eq!(updates, vec![json!("shared-confirmed-registration")]);
}

#[tokio::test]
async fn put_record_enforces_writer_and_space_quotas_and_net_overwrite_delta() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority = "did:web:ds-space.example.com";
    std::env::set_var("SERVICE_DID", authority);
    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority, None)
        .await
        .unwrap();
    let space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let authority_key = P256SigningKey::random(&mut OsRng);
    let sender_key = P256SigningKey::random(&mut OsRng);
    let recipient_key = P256SigningKey::random(&mut OsRng);

    // Measure the encoded CBOR size of a small payload (~120 bytes) so our byte quotas are exact.
    let limits = SpaceHostLimits {
        max_writer_records: 2,
        max_writer_bytes: 320,
        max_space_records: 3,
        max_space_bytes: 430,
        ..SpaceHostLimits::default()
    };
    let host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key.clone()).with_limits(limits),
    ));
    host.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        "https://sender.example.test",
    );
    host.register_test_did_endpoint(
        &fixture.recipient_did,
        recipient_key.verifying_key(),
        "https://recipient.example.test",
    );
    let app = space_host_router(host.clone());

    let put_record = |writer_did: &str, writer_key: &P256SigningKey, rkey: &str, pad: usize| {
        let app = app.clone();
        let space = space.clone();
        let writer_did = writer_did.to_owned();
        let rkey = rkey.to_owned();
        let jwt = mint_service_jwt_es256(
            &writer_did,
            writer_key,
            &format!("{authority}#atproto_mls"),
            "com.atproto.space.putRecord",
        );
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.putRecord")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space,
                        "repo": writer_did,
                        "collection": "blue.catbird.partridge.test",
                        "rkey": rkey,
                        "record": {
                            "$type": "blue.catbird.partridge.test",
                            "payload": "x".repeat(pad),
                        },
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 65_536)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            (status, body)
        }
    };

    // 1. Writer 1 writes 2 records (~115 bytes each, total ~230 bytes <= 320).
    let (status, _) = put_record(&fixture.sender_did, &sender_key, "3k2quota0001", 60).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put_record(&fixture.sender_did, &sender_key, "3k2quota0002", 60).await;
    assert_eq!(status, StatusCode::OK);

    // 2. Third distinct record for writer 1 exceeds max_writer_records (2).
    let (status, body) = put_record(&fixture.sender_did, &sender_key, "3k2quota0003", 10).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "QuotaExceeded");

    // 3. Overwriting an existing record at the writer record cap is allowed when net byte delta fits.
    //    Record 1 grows from 60 -> 120 bytes (+60 net, total ~290 <= 320).
    let (status, _) = put_record(&fixture.sender_did, &sender_key, "3k2quota0001", 120).await;
    assert_eq!(status, StatusCode::OK);

    // 4. Overwriting an existing record that pushes net writer bytes over max_writer_bytes (320) is rejected.
    let (status, body) = put_record(&fixture.sender_did, &sender_key, "3k2quota0001", 200).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "QuotaExceeded");

    // 5. Writer 2 tries to write a record that fits writer 2's own byte cap (320),
    //    but pushes total Space bytes (~290 + ~210 = ~500) above max_space_bytes (430).
    let (status, body) =
        put_record(&fixture.recipient_did, &recipient_key, "3k2quota000a", 160).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "QuotaExceeded");

    // 6. Writer 2 writes a smaller record (~95 bytes, Space total ~385 <= 430, Space records = 3).
    let (status, _) = put_record(&fixture.recipient_did, &recipient_key, "3k2quota000a", 40).await;
    assert_eq!(status, StatusCode::OK);

    // 7. Writer 2 writes a second record: fits writer 2's record cap (2) and byte cap,
    //    but exceeds max_space_records (3).
    let (status, body) =
        put_record(&fixture.recipient_did, &recipient_key, "3k2quota000b", 10).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"], "QuotaExceeded");
}

#[tokio::test]
async fn get_repo_enforces_export_concurrency_and_size_caps() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority = "did:web:ds-space.example.com";
    std::env::set_var("SERVICE_DID", authority);
    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority, None)
        .await
        .unwrap();
    let space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    let (endpoint, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::random(&mut OsRng);
    let sender_key = P256SigningKey::random(&mut OsRng);
    let pop_key = P256SigningKey::random(&mut OsRng);

    let host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key.clone()).with_limits(
            SpaceHostLimits {
                max_export_concurrency: 1,
                max_export_records: 10,
                max_export_bytes: 16 * 1024,
                ..SpaceHostLimits::default()
            },
        ),
    ));
    host.register_test_did_endpoint(&fixture.sender_did, sender_key.verifying_key(), &endpoint);
    let app = space_host_router(host.clone());

    // Authorize a Space read credential for sender_did.
    let auth_resp = reader_subscription(
        app.clone(),
        &space,
        &fixture.sender_did,
        &sender_key,
        &pop_key,
        &endpoint,
        "export-cap-test-token",
    )
    .await;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(auth_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    let credential = auth_body["credential"].as_str().unwrap().to_owned();

    // Seed two hosted records for sender_did via putRecord.
    for (rkey, pad) in [("3k2exp000001", 80), ("3k2exp000002", 80)] {
        let jwt = mint_service_jwt_es256(
            &fixture.sender_did,
            &sender_key,
            &format!("{authority}#atproto_mls"),
            "com.atproto.space.putRecord",
        );
        let req = Request::builder()
            .method("POST")
            .uri("/xrpc/com.atproto.space.putRecord")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {jwt}"))
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "space": space,
                    "repo": fixture.sender_did,
                    "collection": "blue.catbird.partridge.test",
                    "rkey": rkey,
                    "record": {
                        "$type": "blue.catbird.partridge.test",
                        "payload": "z".repeat(pad),
                    },
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let call_get_repo = |router: &Router| {
        let router = router.clone();
        let space = space.clone();
        let repo = fixture.sender_did.clone();
        let credential = credential.clone();
        let pop_key = pop_key.clone();
        async move {
            let mut req = Request::builder()
                .uri(format!(
                    "/xrpc/com.atproto.space.getRepo?space={}&repo={}",
                    urlencoding::encode(&space),
                    urlencoding::encode(&repo),
                ))
                .body(Body::empty())
                .unwrap();
            *req.headers_mut() = build_signed_space_headers(
                &pop_key,
                &credential,
                authority,
                Utc::now().timestamp() as u64,
                &Uuid::new_v4().to_string(),
            );
            router.oneshot(req).await.unwrap()
        }
    };

    // 1. Concurrency cap: saturate the single export permit -> 503 ExportOverloaded with Retry-After.
    let held_permit = host
        .try_acquire_export_permit()
        .expect("single export permit available");
    let overloaded = call_get_repo(&app).await;
    assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(overloaded.headers().contains_key("retry-after"));
    let overloaded_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(overloaded.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(overloaded_body["error"], "ExportOverloaded");
    drop(held_permit);

    // 2. Once permit is released, get_repo returns 200 OK with a valid .star archive.
    let ok_resp = call_get_repo(&app).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp.headers().get("content-type").unwrap(),
        "application/vnd.dasl.star"
    );
    let star_bytes = axum::body::to_bytes(ok_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(petrel_spaces::read_star_metadata(&star_bytes).is_ok());

    // 3. Export row cap: max_export_records = 1 rejects a 2-record repo before buffering.
    let row_capped_host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key.clone()).with_limits(
            SpaceHostLimits {
                max_export_records: 1,
                max_export_bytes: 16 * 1024,
                ..SpaceHostLimits::default()
            },
        ),
    ));
    row_capped_host.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &endpoint,
    );
    let row_capped_resp = call_get_repo(&space_host_router(row_capped_host)).await;
    assert_eq!(row_capped_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let row_capped_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(row_capped_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(row_capped_body["error"], "RepoTooLarge");

    // 4. Export byte cap: max_export_bytes = 64 rejects the ~260-byte repo before buffering.
    let byte_capped_host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key).with_limits(
            SpaceHostLimits {
                max_export_records: 10,
                max_export_bytes: 64,
                ..SpaceHostLimits::default()
            },
        ),
    ));
    byte_capped_host.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &endpoint,
    );
    let byte_capped_resp = call_get_repo(&space_host_router(byte_capped_host)).await;
    assert_eq!(byte_capped_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let byte_capped_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(byte_capped_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(byte_capped_body["error"], "RepoTooLarge");
}

fn sign_custom_service_jwt_es256(key: &P256SigningKey, claims: Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature};
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{header}.{payload}");
    let sig: Signature = key.sign(signing_input.as_bytes());
    let norm = sig.normalize_s().unwrap_or(sig);
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(norm.to_bytes())
    )
}

#[tokio::test]
async fn space_host_unifies_service_jwt_auth_and_guards_check_access() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space-auth-guard.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space-auth-guard.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed active conversation");
    let deleted_fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed conversation to delete");

    let active_space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let deleted_space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(deleted_fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE chat.conversation_spaces SET deleted_at = NOW() WHERE space_uri = $1")
        .bind(&deleted_space)
        .execute(&pool)
        .await
        .unwrap();
    let nonexistent_space = format!(
        "at:space/{authority_did}/blue.catbird.partridge.conversation/{}-0",
        Uuid::new_v4()
    );

    let authority_key = P256SigningKey::from_bytes((&[0x61u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x62u8; 32]).into()).unwrap();
    let outsider_key = P256SigningKey::from_bytes((&[0x63u8; 32]).into()).unwrap();
    let outsider_did = "did:web:outsider-prober.example.com";

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key.clone()),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        "https://sender.example.test",
    );
    host_runtime.register_test_did_endpoint(
        outsider_did,
        outsider_key.verifying_key(),
        "https://outsider.example.test",
    );
    let app = space_host_router(host_runtime);
    let aud = format!("{authority_did}#atproto_mls");

    let call_check_access = |space: &str, repo: &str, jwt: String| {
        let app = app.clone();
        let uri = format!(
            "/xrpc/com.atproto.managedspace.checkAccess?space={}&repo={}",
            urlencoding::encode(space),
            urlencoding::encode(repo)
        );
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri)
                        .header("authorization", format!("Bearer {jwt}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            (status, body)
        }
    };

    // 1. Authenticated non-member gets uniform 403 NotAuthorized for active, deleted, and nonexistent Spaces.
    let mut outsider_bodies = Vec::new();
    for space in [&active_space, &deleted_space, &nonexistent_space] {
        let jwt = mint_service_jwt_es256(
            outsider_did,
            &outsider_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        );
        let (status, body) = call_check_access(space, &fixture.sender_did, jwt).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "non-member must receive 403 for {space}, got {body}"
        );
        assert_eq!(body["error"], "NotAuthorized");
        outsider_bodies.push(body);
    }
    assert_eq!(
        outsider_bodies[0], outsider_bodies[1],
        "active and deleted Space errors must be indistinguishable to non-members"
    );
    assert_eq!(
        outsider_bodies[0], outsider_bodies[2],
        "active and nonexistent Space errors must be indistinguishable to non-members"
    );

    // 2. Space authority and active Space reader get 200 OK with accurate read/write flags.
    let (auth_status, auth_body) = call_check_access(
        &active_space,
        &fixture.sender_did,
        mint_service_jwt_es256(
            authority_did,
            &authority_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(auth_status, StatusCode::OK);
    assert_eq!(auth_body, json!({ "read": true, "write": true }));

    let (auth_outsider_status, auth_outsider_body) = call_check_access(
        &active_space,
        outsider_did,
        mint_service_jwt_es256(
            authority_did,
            &authority_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(auth_outsider_status, StatusCode::OK);
    assert_eq!(auth_outsider_body, json!({ "read": false, "write": false }));

    let member_status_pds = call_check_access(
        &active_space,
        &fixture.recipient_did,
        mint_service_jwt_es256(
            &fixture.sender_did,
            &sender_key,
            &format!("{authority_did}#atproto_pds"),
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(member_status_pds.0, StatusCode::OK);
    assert_eq!(member_status_pds.1, json!({ "read": true, "write": true }));

    for wrong_aud in [
        "did:web:foreign-authority.example.com#atproto_pds".to_string(),
        format!("{authority_did}#bsky_appview"),
    ] {
        let (bad_aud_status, bad_aud_body) = call_check_access(
            &active_space,
            &fixture.sender_did,
            mint_service_jwt_es256(
                &fixture.sender_did,
                &sender_key,
                &wrong_aud,
                "com.atproto.managedspace.checkAccess",
            ),
        )
        .await;
        assert_eq!(bad_aud_status, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_aud_body["error"], "InvalidToken");
    }

    let (member_status, member_body) = call_check_access(
        &active_space,
        &fixture.recipient_did,
        mint_service_jwt_es256(
            &fixture.sender_did,
            &sender_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(member_status, StatusCode::OK);
    assert_eq!(member_body, json!({ "read": true, "write": true }));

    // Authority still sees 404 SpaceNotFound and 410 SpaceDeleted.
    let (auth_missing_status, auth_missing_body) = call_check_access(
        &nonexistent_space,
        &fixture.sender_did,
        mint_service_jwt_es256(
            authority_did,
            &authority_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(auth_missing_status, StatusCode::NOT_FOUND);
    assert_eq!(auth_missing_body["error"], "SpaceNotFound");

    let (auth_deleted_status, auth_deleted_body) = call_check_access(
        &deleted_space,
        &fixture.sender_did,
        mint_service_jwt_es256(
            authority_did,
            &authority_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(auth_deleted_status, StatusCode::GONE);
    assert_eq!(auth_deleted_body["error"], "SpaceDeleted");

    // 3. Replaying the same service JWT `jti` returns 401 ReplayDetected on the second request.
    let replay_jwt = mint_service_jwt_es256(
        &fixture.sender_did,
        &sender_key,
        &aud,
        "com.atproto.managedspace.checkAccess",
    );
    let (first_status, _) =
        call_check_access(&active_space, &fixture.sender_did, replay_jwt.clone()).await;
    assert_eq!(first_status, StatusCode::OK);
    let (second_status, second_body) =
        call_check_access(&active_space, &fixture.sender_did, replay_jwt).await;
    assert_eq!(second_status, StatusCode::UNAUTHORIZED);
    assert_eq!(second_body["error"], "ReplayDetected");

    // 4. Missing `iat`, lifetime > 60s, and future `iat` > now + 60s are all rejected with 401.
    let now = Utc::now().timestamp();
    let missing_iat_jwt = sign_custom_service_jwt_es256(
        &sender_key,
        json!({
            "iss": fixture.sender_did,
            "aud": aud,
            "lxm": "com.atproto.managedspace.checkAccess",
            "exp": now + 60,
            "jti": Uuid::new_v4().to_string(),
        }),
    );
    let (status, body) =
        call_check_access(&active_space, &fixture.sender_did, missing_iat_jwt).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "InvalidToken");

    let overlong_lifetime_jwt = sign_custom_service_jwt_es256(
        &sender_key,
        json!({
            "iss": fixture.sender_did,
            "aud": aud,
            "lxm": "com.atproto.managedspace.checkAccess",
            "iat": now,
            "exp": now + 61,
            "jti": Uuid::new_v4().to_string(),
        }),
    );
    let (status, body) =
        call_check_access(&active_space, &fixture.sender_did, overlong_lifetime_jwt).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "InvalidToken");

    let future_iat_jwt = sign_custom_service_jwt_es256(
        &sender_key,
        json!({
            "iss": fixture.sender_did,
            "aud": aud,
            "lxm": "com.atproto.managedspace.checkAccess",
            "iat": now + 120,
            "exp": now + 150,
            "jti": Uuid::new_v4().to_string(),
        }),
    );
    let (status, body) =
        call_check_access(&active_space, &fixture.sender_did, future_iat_jwt).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "InvalidToken");

    // 5. Taken-down accounts are rejected with 403 AccountTakedown on SpaceHost endpoints.
    struct ModerationEnforcementReset(bool);
    impl Drop for ModerationEnforcementReset {
        fn drop(&mut self) {
            catbird_server::moderation::set_enforcement_enabled(self.0);
        }
    }
    let _reset = ModerationEnforcementReset(catbird_server::moderation::enforcement_enabled());
    catbird_server::moderation::set_enforcement_enabled(true);

    catbird_server::moderation::apply_label_event(
        &pool,
        &catbird_server::moderation::labels::AccountLabelEvent {
            src: "did:web:ozone.example.com".to_string(),
            did: fixture.sender_did.clone(),
            val: "!takedown".to_string(),
            neg: false,
            cts: Utc::now(),
            exp: None,
        },
    )
    .await
    .unwrap();

    let (takedown_status, takedown_body) = call_check_access(
        &active_space,
        &fixture.sender_did,
        mint_service_jwt_es256(
            &fixture.sender_did,
            &sender_key,
            &aud,
            "com.atproto.managedspace.checkAccess",
        ),
    )
    .await;
    assert_eq!(takedown_status, StatusCode::FORBIDDEN);
    assert_eq!(takedown_body["error"], "AccountTakedown");

    // Also verify another SpaceHost endpoint (`listMembers`) rejects the taken-down account.
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/com.atproto.memberspace.listMembers?space={}",
                    urlencoding::encode(&active_space)
                ))
                .header(
                    "authorization",
                    format!(
                        "Bearer {}",
                        mint_service_jwt_es256(
                            &fixture.sender_did,
                            &sender_key,
                            &aud,
                            "com.atproto.memberspace.listMembers",
                        )
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::FORBIDDEN);
    let list_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(list_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list_body["error"], "AccountTakedown");
}

#[tokio::test]
async fn notify_repo_update_serializes_concurrent_writes_monotonically() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space-concurrency.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space-concurrency.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(16).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let charlie_did = "did:web:charlie-concurrent.routing.example.com".to_string();
    seed_clean_slate_active_zero_leaf_member_for_test(
        &pool,
        fixture.conversation_id,
        &fixture.sender_did,
        &charlie_did,
    )
    .await
    .expect("seed charlie member");

    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let (mock_url, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::from_bytes((&[0x51u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x52u8; 32]).into()).unwrap();
    let recipient_key = P256SigningKey::from_bytes((&[0x53u8; 32]).into()).unwrap();
    let charlie_key = P256SigningKey::from_bytes((&[0x54u8; 32]).into()).unwrap();

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &mock_url,
    );
    host_runtime.register_test_did_endpoint(
        &fixture.recipient_did,
        recipient_key.verifying_key(),
        &mock_url,
    );
    host_runtime.register_test_did_endpoint(&charlie_did, charlie_key.verifying_key(), &mock_url);

    let app = space_host_router(host_runtime.clone());
    let aud = format!("{authority_did}#atproto_mls");

    // 1. Concurrent same-writer requests (including first-time insert race and duplicate repoRev).
    let same_writer_revs = [
        ("3k2aaaaaaaaaa", 0x10u8),
        ("3k2aaaaaaaaab", 0x11u8),
        ("3k2aaaaaaaaab", 0x12u8), // duplicate repoRev
        ("3k2aaaaaaaaac", 0x13u8),
        ("3k2aaaaaaaaad", 0x14u8),
        ("3k2aaaaaaaaae", 0x15u8),
    ];
    let barrier = Arc::new(tokio::sync::Barrier::new(same_writer_revs.len()));
    let mut handles = Vec::with_capacity(same_writer_revs.len());
    for (repo_rev, fill) in same_writer_revs {
        let app = app.clone();
        let barrier = barrier.clone();
        let did = fixture.sender_did.clone();
        let key = sender_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        handles.push(tokio::spawn(async move {
            let jwt =
                mint_service_jwt_es256(&did, &key, &aud, "com.atproto.space.notifyRepoUpdate");
            let payload = serde_json::to_vec(&json!({
                "space": space_uri,
                "repo": did,
                "repoRev": repo_rev,
                "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([fill; 32]) },
            }))
            .unwrap();
            barrier.wait().await;
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                        .header("authorization", format!("Bearer {jwt}"))
                        .header("content-type", "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            (repo_rev.to_string(), status, body)
        }));
    }

    let mut succeeded_revs = Vec::new();
    let mut succeeded_space_revs = std::collections::BTreeSet::new();
    let mut dup_ok_count = 0usize;
    for h in handles {
        let (repo_rev, status, body) = h.await.unwrap();
        if status == StatusCode::OK {
            if repo_rev == "3k2aaaaaaaaab" {
                dup_ok_count += 1;
            }
            let space_rev = body["spaceRev"]
                .as_str()
                .expect("200 OK must include spaceRev")
                .to_string();
            assert!(
                succeeded_space_revs.insert(space_rev),
                "concurrent same-writer notifyRepoUpdate produced duplicate spaceRev"
            );
            succeeded_revs.push(repo_rev);
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected status: {body}");
            assert_eq!(body["error"], "FutureRev", "unexpected error body: {body}");
        }
    }
    assert!(
        !succeeded_revs.is_empty(),
        "at least one concurrent notifyRepoUpdate must succeed"
    );
    assert!(
        dup_ok_count <= 1,
        "duplicate repoRev must succeed at most once"
    );

    let max_succeeded_repo_rev = succeeded_revs.iter().max().unwrap().clone();
    let max_succeeded_space_rev = succeeded_space_revs.iter().next_back().unwrap().clone();
    let db_writer_rev: String = sqlx::query_scalar(
        "SELECT repo_rev FROM chat.conversation_space_writers \
          WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(&space_uri)
    .bind(&fixture.sender_did)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        db_writer_rev, max_succeeded_repo_rev,
        "persisted repo_rev must match the highest committed revision"
    );
    let db_latest_space_rev: String = sqlx::query_scalar(
        "SELECT latest_space_rev FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        db_latest_space_rev, max_succeeded_space_rev,
        "latest_space_rev must match the highest committed spaceRev"
    );

    // 2. Concurrent distinct writers on the same Space must all receive unique, strictly monotonic spaceRevs.
    let writers = [
        (
            fixture.sender_did.clone(),
            sender_key.clone(),
            "3k2aaaaaaaab",
        ),
        (
            fixture.recipient_did.clone(),
            recipient_key.clone(),
            "3k2aaaaaaaab",
        ),
        (charlie_did.clone(), charlie_key.clone(), "3k2aaaaaaaab"),
    ];
    let mut all_space_revs = succeeded_space_revs;
    for (round_idx, suffix) in ['a', 'b', 'c', 'd'].into_iter().enumerate() {
        let round_barrier = Arc::new(tokio::sync::Barrier::new(writers.len()));
        let mut round_handles = Vec::with_capacity(writers.len());
        for (writer_idx, (did, key, prefix)) in writers.iter().enumerate() {
            let app = app.clone();
            let round_barrier = round_barrier.clone();
            let did = did.clone();
            let key = key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            let repo_rev = format!("{prefix}{suffix}");
            let fill = ((round_idx * 10 + writer_idx + 1) as u8).max(1);
            round_handles.push(tokio::spawn(async move {
                let jwt =
                    mint_service_jwt_es256(&did, &key, &aud, "com.atproto.space.notifyRepoUpdate");
                let payload = serde_json::to_vec(&json!({
                    "space": space_uri,
                    "repo": did,
                    "repoRev": repo_rev,
                    "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([fill; 32]) },
                }))
                .unwrap();
                round_barrier.wait().await;
                let resp = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                            .header("authorization", format!("Bearer {jwt}"))
                            .header("content-type", "application/json")
                            .body(Body::from(payload))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let body: Value = serde_json::from_slice(
                    &axum::body::to_bytes(resp.into_body(), 65536)
                        .await
                        .unwrap(),
                )
                .unwrap();
                (status, body)
            }));
        }
        for h in round_handles {
            let (status, body) = h.await.unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "distinct-writer concurrent notifyRepoUpdate failed: {body}"
            );
            let space_rev = body["spaceRev"]
                .as_str()
                .expect("spaceRev string")
                .to_string();
            assert!(
                all_space_revs.insert(space_rev),
                "concurrent distinct-writer notifyRepoUpdate produced colliding spaceRev"
            );
        }
    }

    let final_latest_space_rev: String = sqlx::query_scalar(
        "SELECT latest_space_rev FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    let expected_max_space_rev = all_space_revs.iter().next_back().unwrap().clone();
    assert_eq!(
        final_latest_space_rev, expected_max_space_rev,
        "latest_space_rev must equal the maximum spaceRev across all concurrent writers"
    );

    // 3. Concurrent putRecord and notifyRepoUpdate on the same Space must share lock order without deadlocking.
    for (round, notify_rev) in [
        (0usize, "3k2aaaaaaaac2"),
        (1usize, "3k2aaaaaaaac3"),
        (2usize, "3k2aaaaaaaac4"),
    ] {
        let mix_barrier = Arc::new(tokio::sync::Barrier::new(2));

        let put_app = app.clone();
        let put_barrier = mix_barrier.clone();
        let put_did = fixture.sender_did.clone();
        let put_key = sender_key.clone();
        let put_aud = aud.clone();
        let put_space = space_uri.clone();
        let put_handle = tokio::spawn(async move {
            let jwt =
                mint_service_jwt_es256(&put_did, &put_key, &put_aud, "com.atproto.space.putRecord");
            let payload = serde_json::to_vec(&json!({
                "space": put_space,
                "repo": put_did,
                "collection": "blue.catbird.partridge.testRecord",
                "rkey": format!("concurrent-rkey-{round}"),
                "record": { "$type": "blue.catbird.partridge.testRecord", "round": round },
            }))
            .unwrap();
            put_barrier.wait().await;
            let resp = put_app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/xrpc/com.atproto.space.putRecord")
                        .header("authorization", format!("Bearer {jwt}"))
                        .header("content-type", "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            (status, body)
        });

        let notify_app = app.clone();
        let notify_barrier = mix_barrier.clone();
        let notify_did = fixture.recipient_did.clone();
        let notify_key = recipient_key.clone();
        let notify_aud = aud.clone();
        let notify_space = space_uri.clone();
        let notify_handle = tokio::spawn(async move {
            let jwt = mint_service_jwt_es256(
                &notify_did,
                &notify_key,
                &notify_aud,
                "com.atproto.space.notifyRepoUpdate",
            );
            let payload = serde_json::to_vec(&json!({
                "space": notify_space,
                "repo": notify_did,
                "repoRev": notify_rev,
                "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([0x77u8; 32]) },
            }))
            .unwrap();
            notify_barrier.wait().await;
            let resp = notify_app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                        .header("authorization", format!("Bearer {jwt}"))
                        .header("content-type", "application/json")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            (status, body)
        });

        let (put_status, put_body) = put_handle.await.unwrap();
        let (notify_status, notify_body) = notify_handle.await.unwrap();
        assert_eq!(
            put_status,
            StatusCode::OK,
            "concurrent putRecord failed: {put_body}"
        );
        assert_eq!(
            notify_status,
            StatusCode::OK,
            "concurrent notifyRepoUpdate failed: {notify_body}"
        );
    }
}

#[tokio::test]
async fn space_host_storage_errors_are_sanitized() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space-sanitize.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space-sanitize.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let (mock_url, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::from_bytes((&[0x61u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x62u8; 32]).into()).unwrap();

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &mock_url,
    );

    let app = space_host_router(host_runtime);
    let aud = format!("{authority_did}#atproto_mls");

    // 1. Trigger a PostgreSQL error inside notifyRepoUpdate's transaction via a trigger
    //    referencing internal table and constraint names.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION chat.fail_space_writer_upsert() RETURNS trigger AS $$ \
         BEGIN \
             RAISE EXCEPTION 'simulated violation on chat.conversation_space_writers_pkey'; \
         END; \
         $$ LANGUAGE plpgsql",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_space_writer_upsert_trig \
         BEFORE INSERT OR UPDATE ON chat.conversation_space_writers \
         FOR EACH ROW EXECUTE FUNCTION chat.fail_space_writer_upsert()",
    )
    .execute(&pool)
    .await
    .unwrap();

    let notify_jwt = mint_service_jwt_es256(
        &fixture.sender_did,
        &sender_key,
        &aud,
        "com.atproto.space.notifyRepoUpdate",
    );
    let notify_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {notify_jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "repo": fixture.sender_did,
                        "repoRev": "3k2aaaaaaaaaa",
                        "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([0x44u8; 32]) },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(notify_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let notify_bytes = axum::body::to_bytes(notify_resp.into_body(), 65536)
        .await
        .unwrap();
    let notify_text = String::from_utf8(notify_bytes.to_vec()).unwrap();
    let notify_body: Value = serde_json::from_str(&notify_text).unwrap();
    assert_eq!(
        notify_body,
        json!({
            "error": "InternalServerError",
            "message": "internal storage error",
        })
    );
    for forbidden in [
        "conversation_space_writers",
        "pkey",
        "simulated violation",
        "chat.",
    ] {
        assert!(
            !notify_text.contains(forbidden),
            "notifyRepoUpdate 500 body leaked `{forbidden}`: {notify_text}"
        );
    }

    // 2. Drop the Space table in this disposable DB so `load_active_space_status` hits a raw
    //    PostgreSQL `relation ... does not exist` error and verify it is also sanitized.
    sqlx::query("DROP TABLE chat.conversation_spaces CASCADE")
        .execute(&pool)
        .await
        .unwrap();

    let list_jwt = mint_service_jwt_es256(
        &fixture.sender_did,
        &sender_key,
        &aud,
        "com.atproto.memberspace.listMembers",
    );
    let list_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/com.atproto.memberspace.listMembers?space={}",
                    urlencoding::encode(&space_uri)
                ))
                .header("authorization", format!("Bearer {list_jwt}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let list_bytes = axum::body::to_bytes(list_resp.into_body(), 65536)
        .await
        .unwrap();
    let list_text = String::from_utf8(list_bytes.to_vec()).unwrap();
    let list_body: Value = serde_json::from_str(&list_text).unwrap();
    assert_eq!(
        list_body,
        json!({
            "error": "InternalServerError",
            "message": "internal storage error",
        })
    );
    for forbidden in ["conversation_spaces", "relation", "does not exist", "chat."] {
        assert!(
            !list_text.contains(forbidden),
            "listMembers 500 body leaked `{forbidden}`: {list_text}"
        );
    }
}

#[tokio::test]
async fn incremental_lthash_counters_watermark_and_sql_snapshot_pagination() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority = "did:web:ds-incremental.example.com";
    std::env::set_var("SERVICE_DID", authority);
    std::env::set_var("SELF_ENDPOINT", "https://ds-incremental.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority, None)
        .await
        .unwrap();
    let space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Verify GIN index on chat.conversation_space_records (archived_seqs).
    let gin_index_am: Option<String> = sqlx::query_scalar(
        "SELECT am.amname \
           FROM pg_index i \
           JOIN pg_class idx ON idx.oid = i.indexrelid \
           JOIN pg_namespace ns ON ns.oid = idx.relnamespace \
           JOIN pg_am am ON am.oid = idx.relam \
          WHERE ns.nspname = 'chat' \
            AND idx.relname = 'conversation_space_records_archived_seqs_gin_idx'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(gin_index_am.as_deref(), Some("gin"));

    let (endpoint, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::random(&mut OsRng);
    let sender_key = P256SigningKey::random(&mut OsRng);
    let peer_key = P256SigningKey::random(&mut OsRng);
    let third_did = "did:web:writer003.incremental.example.com";
    let third_key = P256SigningKey::random(&mut OsRng);
    let pop_key = P256SigningKey::random(&mut OsRng);

    let host = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority.to_owned(), authority_key.clone()),
    ));
    host.register_test_did_endpoint(&fixture.sender_did, sender_key.verifying_key(), &endpoint);
    host.register_test_did_endpoint(&fixture.recipient_did, peer_key.verifying_key(), &endpoint);
    host.register_test_did_endpoint(third_did, third_key.verifying_key(), &endpoint);
    let app = space_host_router(host.clone());

    // Grant managed write access to third_did via putMembers.
    let aud = format!("{authority}#atproto_mls");
    let put_members_jwt = mint_service_jwt_es256(
        authority,
        &authority_key,
        &aud,
        "com.atproto.memberspace.putMembers",
    );
    let pm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.memberspace.putMembers")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {put_members_jwt}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space,
                        "members": [{ "did": third_did, "read": true, "write": true }],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pm_resp.status(), StatusCode::OK);

    let put_rec = |writer_did: &str, writer_key: &P256SigningKey, rkey: &str, payload: &str| {
        let app = app.clone();
        let space = space.clone();
        let writer_did = writer_did.to_owned();
        let rkey = rkey.to_owned();
        let payload = payload.to_owned();
        let jwt =
            mint_service_jwt_es256(&writer_did, writer_key, &aud, "com.atproto.space.putRecord");
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.putRecord")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {jwt}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space,
                        "repo": writer_did,
                        "collection": "blue.catbird.partridge.test",
                        "rkey": rkey,
                        "record": {
                            "$type": "blue.catbird.partridge.test",
                            "payload": payload,
                        },
                    }))
                    .unwrap(),
                ))
                .unwrap();
            app.oneshot(req).await.unwrap()
        }
    };

    // Helper: assert stored counters, writer LtHash, and Space inventory_lthash_state
    // exactly match full recomputation from PostgreSQL rows.
    let assert_all_invariants = |pool: &sqlx::PgPool, space: &str| {
        let pool = pool.clone();
        let space = space.to_owned();
        async move {
            let (stored_space_recs, stored_space_bytes, stored_inv_state): (
                i64,
                i64,
                Option<Vec<u8>>,
            ) = sqlx::query_as(
                "SELECT record_count, total_bytes, inventory_lthash_state \
                   FROM chat.conversation_spaces \
                  WHERE space_uri = $1",
            )
            .bind(&space)
            .fetch_one(&pool)
            .await
            .unwrap();

            let (actual_space_recs, actual_space_bytes): (i64, i64) = sqlx::query_as(
                "SELECT COUNT(*)::BIGINT, COALESCE(SUM(octet_length(record_cbor)), 0)::BIGINT \
                   FROM chat.conversation_space_records \
                  WHERE space_uri = $1",
            )
            .bind(&space)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(stored_space_recs, actual_space_recs);
            assert_eq!(stored_space_bytes, actual_space_bytes);

            let writers: Vec<(
                String,
                Option<String>,
                String,
                Option<Vec<u8>>,
                Option<DateTime<Utc>>,
                i64,
                i64,
                Option<Vec<u8>>,
            )> = sqlx::query_as(
                "SELECT writer_did, repo_rev, space_rev, data_cid, removed_at, \
                        record_count, total_bytes, lt_hash_state \
                   FROM chat.conversation_space_writers \
                  WHERE space_uri = $1 \
                  ORDER BY writer_did ASC",
            )
            .bind(&space)
            .fetch_all(&pool)
            .await
            .unwrap();

            let mut recomputed_inv = [0u8; 2048];
            for (did, repo_rev, space_rev, data_cid, removed_at, w_recs, w_bytes, lt_state) in
                &writers
            {
                let records: Vec<(String, String, String, i64)> = sqlx::query_as(
                    "SELECT collection, rkey, cid, octet_length(record_cbor)::BIGINT \
                       FROM chat.conversation_space_records \
                      WHERE space_uri = $1 AND writer_did = $2 \
                      ORDER BY collection ASC, rkey ASC",
                )
                .bind(&space)
                .bind(did)
                .fetch_all(&pool)
                .await
                .unwrap();

                let actual_w_recs = records.len() as i64;
                let actual_w_bytes: i64 = records.iter().map(|(_, _, _, b)| *b).sum();
                assert_eq!(*w_recs, actual_w_recs);
                assert_eq!(*w_bytes, actual_w_bytes);

                if removed_at.is_none() {
                    let mut lt = petrel_spaces::LtHash::new();
                    for (col, rk, cid_s, _) in &records {
                        let parsed: cid::Cid = cid_s.parse().unwrap();
                        lt.add_entry(&format!("{col}/{rk}"), &parsed.to_string());
                    }
                    assert_eq!(data_cid.as_deref(), Some(lt.digest().as_slice()));
                    assert_eq!(lt_state.as_deref(), Some(lt.state().as_slice()));

                    let data_32: [u8; 32] = data_cid.as_deref().unwrap().try_into().unwrap();
                    catbird_server::space_host::add_inventory_entry(
                        &mut recomputed_inv,
                        did,
                        repo_rev.as_deref().unwrap(),
                        space_rev,
                        &data_32,
                    )
                    .unwrap();
                } else {
                    assert!(lt_state.is_none());
                    assert_eq!(*w_recs, 0);
                    assert_eq!(*w_bytes, 0);
                }
            }

            let inv_state = stored_inv_state.expect("inventory_lthash_state should be populated");
            assert_eq!(inv_state.as_slice(), recomputed_inv.as_slice());
        }
    };

    // 1. Inserts across 3 writers.
    assert_eq!(
        put_rec(&fixture.sender_did, &sender_key, "3k2inc000001", "hello-1")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_rec(
            &fixture.sender_did,
            &sender_key,
            "3k2inc000002",
            "hello-2222"
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_rec(
            &fixture.recipient_did,
            &peer_key,
            "3k2inc000001",
            "peer-payload"
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_rec(third_did, &third_key, "3k2inc000001", "third-payload")
            .await
            .status(),
        StatusCode::OK
    );
    assert_all_invariants(&pool, &space).await;

    // 2. Overwrite (both growing and shrinking) updates counters, LtHash, and inventory_lthash_state.
    assert_eq!(
        put_rec(
            &fixture.sender_did,
            &sender_key,
            "3k2inc000001",
            &"x".repeat(256)
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_all_invariants(&pool, &space).await;
    assert_eq!(
        put_rec(&fixture.sender_did, &sender_key, "3k2inc000001", "tiny")
            .await
            .status(),
        StatusCode::OK
    );
    assert_all_invariants(&pool, &space).await;

    // 3. Simulate a pre-migration writer whose lt_hash_state is NULL -> automatic one-time rebuild.
    sqlx::query(
        "UPDATE chat.conversation_space_writers \
            SET lt_hash_state = NULL \
          WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(&space)
    .bind(&fixture.sender_did)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        put_rec(&fixture.sender_did, &sender_key, "3k2inc000003", "rebuilt")
            .await
            .status(),
        StatusCode::OK
    );
    assert_all_invariants(&pool, &space).await;

    // 4. Watermark recomputation when another record has trusted archived_seqs vs overwrite clearing it.
    sqlx::query(
        "UPDATE chat.conversation_space_records \
            SET archived_seqs = ARRAY[1::BIGINT] \
          WHERE space_uri = $1 AND writer_did = $2 AND rkey = '3k2inc000003'",
    )
    .bind(&space)
    .bind(&fixture.sender_did)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        put_rec(
            &fixture.sender_did,
            &sender_key,
            "3k2inc000004",
            "no-archive"
        )
        .await
        .status(),
        StatusCode::OK
    );
    let watermark_after_other_record_write: i64 = sqlx::query_scalar(
        "SELECT archived_through_seq FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(&space)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        watermark_after_other_record_write, 1,
        "putRecord on another record must recompute space-wide archived_through_seq"
    );

    assert_eq!(
        put_rec(
            &fixture.sender_did,
            &sender_key,
            "3k2inc000003",
            "overwrite-archived"
        )
        .await
        .status(),
        StatusCode::OK
    );
    let watermark_after_overwrite: i64 = sqlx::query_scalar(
        "SELECT archived_through_seq FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(&space)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        watermark_after_overwrite, 0,
        "overwriting a record that had archived_seqs must recompute archived_through_seq"
    );

    // 5. Multi-page SQL snapshot pagination using persisted inventory_lthash_state + SnapshotChanged.
    let auth_resp = reader_subscription(
        app.clone(),
        &space,
        &fixture.sender_did,
        &sender_key,
        &pop_key,
        &endpoint,
        "inc-snapshot-token",
    )
    .await;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(auth_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    let credential = auth_body["credential"].as_str().unwrap().to_owned();
    let now_sec = Utc::now().timestamp() as u64;

    let (page1_resp, _, _) = inventory_page(
        &app,
        &pop_key,
        &credential,
        authority,
        &authority_key,
        now_sec,
        &space,
        None,
        2,
    )
    .await;
    assert_eq!(page1_resp.status(), StatusCode::OK);
    let page1: Value = serde_json::from_slice(
        &axum::body::to_bytes(page1_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(page1["repos"].as_array().unwrap().len(), 2);
    assert_eq!(page1["complete"], false);
    let cursor1 = page1["cursor"].as_str().unwrap().to_owned();

    let (page2_resp, _, _) = inventory_page(
        &app,
        &pop_key,
        &credential,
        authority,
        &authority_key,
        now_sec,
        &space,
        Some(&cursor1),
        2,
    )
    .await;
    assert_eq!(page2_resp.status(), StatusCode::OK);
    let page2: Value = serde_json::from_slice(
        &axum::body::to_bytes(page2_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(page2["repos"].as_array().unwrap().len(), 1);
    assert_eq!(page2["complete"], true);
    assert_eq!(page2["commit"], page1["commit"]);

    // Mutate Space via removeWriter -> counters & inventory_lthash_state stay exact,
    // and old cursor returns 409 SnapshotChanged.
    let remove_jwt = mint_service_jwt_es256(
        authority,
        &authority_key,
        &aud,
        "com.atproto.space.removeWriter",
    );
    let remove_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.removeWriter")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {remove_jwt}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space,
                        "repo": third_did,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(remove_resp.status(), StatusCode::OK);
    assert_all_invariants(&pool, &space).await;

    let (stale_resp, _, _) = inventory_page(
        &app,
        &pop_key,
        &credential,
        authority,
        &authority_key,
        now_sec,
        &space,
        Some(&cursor1),
        2,
    )
    .await;
    assert_eq!(stale_resp.status(), StatusCode::CONFLICT);
    let stale_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(stale_resp.into_body(), 65_536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stale_body["error"], "SnapshotChanged");

    // Re-inserting a record for the previously removed writer restores exact state.
    assert_eq!(
        put_rec(third_did, &third_key, "3k2inc000099", "reborn")
            .await
            .status(),
        StatusCode::OK
    );
    assert_all_invariants(&pool, &space).await;
}

#[tokio::test]
async fn migration_20261230000001_backfills_counters_and_creates_gin_index() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority = "did:web:ds-backfill.example.com";
    std::env::set_var("SERVICE_DID", authority);

    let _migration_guard = common::fresh_db::acquire_migration_lock().await;
    let db = common::fresh_db::DisposableDatabase::mint("chat_space_host_").await;
    let pool = db.connect(4).await;
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("SET chat.operation_claim_activation_approved = 'handlers-and-legacy-apis-sealed'")
        .execute(&mut *conn)
        .await
        .unwrap();

    // Apply all migrations strictly BEFORE 20261230000001.
    let prior_entries: Vec<sqlx::migrate::Migration> = sqlx::migrate!("./migrations")
        .migrations
        .iter()
        .filter(|m| m.version < 20261230000001)
        .cloned()
        .collect();
    #[derive(Debug)]
    struct SliceSource(Vec<sqlx::migrate::Migration>);
    impl<'s> sqlx::migrate::MigrationSource<'s> for SliceSource {
        fn resolve(
            self,
        ) -> futures::future::BoxFuture<
            's,
            Result<Vec<sqlx::migrate::Migration>, sqlx::error::BoxDynError>,
        > {
            Box::pin(async move { Ok(self.0) })
        }
    }
    let prior_migrator = sqlx::migrate::Migrator::new(SliceSource(prior_entries))
        .await
        .unwrap();
    prior_migrator.run_direct(&mut *conn).await.unwrap();
    sqlx::query("RESET chat.operation_claim_activation_approved")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority, None)
        .await
        .unwrap();
    let space: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Seed pre-migration writers and records.
    let now = Utc::now();
    for (writer, recs) in [
        (
            &fixture.sender_did,
            vec![("r1", vec![1u8; 10]), ("r2", vec![2u8; 25])],
        ),
        (&fixture.recipient_did, vec![("r3", vec![3u8; 40])]),
    ] {
        sqlx::query(
            "INSERT INTO chat.conversation_space_writers \
                 (space_uri, writer_did, repo_rev, space_rev, data_cid, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&space)
        .bind(writer)
        .bind("3k2bf00000001")
        .bind(if writer == &fixture.sender_did {
            "3k2bf00000001"
        } else {
            "3k2bf00000002"
        })
        .bind(vec![0xabu8; 32])
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        for (rkey, bytes) in recs {
            sqlx::query(
                "INSERT INTO chat.conversation_space_records \
                     (space_uri, writer_did, collection, rkey, cid, record_cbor, repo_rev, updated_at) \
                 VALUES ($1, $2, 'blue.catbird.partridge.test', $3, 'bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', $4, '3k2bf00000001', $5)",
            )
            .bind(&space)
            .bind(writer)
            .bind(rkey)
            .bind(bytes)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        }
    }

    // Apply the forward migration on top of the populated database.
    let mut conn = pool.acquire().await.unwrap();
    sqlx::migrate!("./migrations")
        .run_direct(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    let (space_recs, space_bytes, inv_state): (i64, i64, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT record_count, total_bytes, inventory_lthash_state \
           FROM chat.conversation_spaces \
          WHERE space_uri = $1",
    )
    .bind(&space)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(space_recs, 3);
    assert_eq!(space_bytes, 75);
    assert!(inv_state.is_none());

    let (sender_recs, sender_bytes, sender_lt): (i64, i64, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT record_count, total_bytes, lt_hash_state \
           FROM chat.conversation_space_writers \
          WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(&space)
    .bind(&fixture.sender_did)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sender_recs, 2);
    assert_eq!(sender_bytes, 35);
    assert!(sender_lt.is_none());

    let (peer_recs, peer_bytes, peer_lt): (i64, i64, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT record_count, total_bytes, lt_hash_state \
           FROM chat.conversation_space_writers \
          WHERE space_uri = $1 AND writer_did = $2",
    )
    .bind(&space)
    .bind(&fixture.recipient_did)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(peer_recs, 1);
    assert_eq!(peer_bytes, 40);
    assert!(peer_lt.is_none());
}

async fn wait_for_pg_lock_waiter(pool: &sqlx::PgPool, query_sql: &str, timeout_secs: u64) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        let waiting: i64 = sqlx::query_scalar(query_sql)
            .fetch_one(pool)
            .await
            .expect("query pg_locks");
        if waiting > 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for PostgreSQL lock waiter ({query_sql})"
        );
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
}

async fn wait_for_advisory_grant_lock_waiter(pool: &sqlx::PgPool, conversation_id: Uuid) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) \
               FROM pg_locks \
              WHERE locktype = 'advisory' \
                AND NOT granted \
                AND ((classid::bigint << 32) | (objid::bigint & x'ffffffff'::bigint)) = chat.space_grant_lock_key($1)",
        )
        .bind(conversation_id)
        .fetch_one(pool)
        .await
        .expect("query advisory pg_locks");
        if waiting > 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for advisory grant lock waiter for conversation {conversation_id}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
}

async fn send_notify_repo_update(
    app: &Router,
    writer_did: &str,
    writer_key: &P256SigningKey,
    aud: &str,
    space_uri: &str,
    repo_rev: &str,
    fill: u8,
) -> (StatusCode, Value) {
    let jwt = mint_service_jwt_es256(
        writer_did,
        writer_key,
        aud,
        "com.atproto.space.notifyRepoUpdate",
    );
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "repo": writer_did,
        "repoRev": repo_rev,
        "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([fill; 32]) },
    }))
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 65536).await.unwrap())
            .unwrap();
    (status, body)
}

async fn send_put_record(
    app: &Router,
    writer_did: &str,
    writer_key: &P256SigningKey,
    aud: &str,
    space_uri: &str,
    rkey: &str,
) -> (StatusCode, Value) {
    let jwt = mint_service_jwt_es256(writer_did, writer_key, aud, "com.atproto.space.putRecord");
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "repo": writer_did,
        "collection": "blue.catbird.mls.archiveBatch",
        "rkey": rkey,
        "record": {
            "$type": "blue.catbird.mls.archiveBatch",
            "seq": 1,
        },
    }))
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.putRecord")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body: Value =
        serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 65536).await.unwrap())
            .unwrap();
    (status, body)
}

async fn send_remove_writer(
    app: &Router,
    caller_did: &str,
    caller_key: &P256SigningKey,
    aud: &str,
    space_uri: &str,
    writer_did: &str,
) -> (StatusCode, Value) {
    let jwt = mint_service_jwt_es256(
        caller_did,
        caller_key,
        aud,
        "com.atproto.space.removeWriter",
    );
    let payload = serde_json::to_vec(&json!({
        "space": space_uri,
        "repo": writer_did,
    }))
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.removeWriter")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    let body: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

#[tokio::test]
async fn concurrent_remove_writer_and_writes_preserve_monotonic_rev_and_list_writers() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space-remove-race.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space-remove-race.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(16).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let charlie_did = "did:web:charlie-remove-race.routing.example.com".to_string();
    seed_clean_slate_active_zero_leaf_member_for_test(
        &pool,
        fixture.conversation_id,
        &fixture.sender_did,
        &charlie_did,
    )
    .await
    .expect("seed charlie member");

    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let (mock_url, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::from_bytes((&[0x61u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x62u8; 32]).into()).unwrap();
    let recipient_key = P256SigningKey::from_bytes((&[0x63u8; 32]).into()).unwrap();
    let charlie_key = P256SigningKey::from_bytes((&[0x64u8; 32]).into()).unwrap();
    let pop_key = P256SigningKey::from_bytes((&[0x65u8; 32]).into()).unwrap();

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key.clone()),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &mock_url,
    );
    host_runtime.register_test_did_endpoint(
        &fixture.recipient_did,
        recipient_key.verifying_key(),
        &mock_url,
    );
    host_runtime.register_test_did_endpoint(&charlie_did, charlie_key.verifying_key(), &mock_url);

    let app = space_host_router(host_runtime.clone());
    let aud = format!("{authority_did}#atproto_mls");

    // Issue a read credential for `sender_did` so we can verify `listWriters`.
    let now_sec = Utc::now().timestamp() as u64;
    let pop_did_key = did_key(&P256PublicKey::from(pop_key.verifying_key()));
    let del = mint_delegation(
        &fixture.sender_did,
        &sender_key,
        &space_uri,
        &pop_did_key,
        "remove-race-cred-1",
        now_sec,
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": pop_did_key,
                        "delegationToken": del,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(auth_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    let credential = auth_body["credential"].as_str().unwrap().to_string();

    // Seed initial writes for all three writers.
    let (st, _) = send_notify_repo_update(
        &app,
        &charlie_did,
        &charlie_key,
        &aud,
        &space_uri,
        "3k2aaaaaaaaaa",
        0x10,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_put_record(
        &app,
        &fixture.sender_did,
        &sender_key,
        &aud,
        &space_uri,
        "rec-init",
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Phase A: Concurrent barrier-synchronized `remove_writer`, `put_record`, and `notify_repo_update`.
    let barrier = Arc::new(tokio::sync::Barrier::new(5));
    let h_remove = {
        let app = app.clone();
        let barrier = barrier.clone();
        let authority_key = authority_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        let charlie_did = charlie_did.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            send_remove_writer(
                &app,
                authority_did,
                &authority_key,
                &aud,
                &space_uri,
                &charlie_did,
            )
            .await
        })
    };
    let h_put_1 = {
        let app = app.clone();
        let barrier = barrier.clone();
        let sender_did = fixture.sender_did.clone();
        let sender_key = sender_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            send_put_record(&app, &sender_did, &sender_key, &aud, &space_uri, "rec-c1").await
        })
    };
    let h_put_2 = {
        let app = app.clone();
        let barrier = barrier.clone();
        let sender_did = fixture.sender_did.clone();
        let sender_key = sender_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            send_put_record(&app, &sender_did, &sender_key, &aud, &space_uri, "rec-c2").await
        })
    };
    let h_notify_1 = {
        let app = app.clone();
        let barrier = barrier.clone();
        let recipient_did = fixture.recipient_did.clone();
        let recipient_key = recipient_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            send_notify_repo_update(
                &app,
                &recipient_did,
                &recipient_key,
                &aud,
                &space_uri,
                "3k2aaaaaaaaab",
                0x21,
            )
            .await
        })
    };
    let h_notify_2 = {
        let app = app.clone();
        let barrier = barrier.clone();
        let recipient_did = fixture.recipient_did.clone();
        let recipient_key = recipient_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            send_notify_repo_update(
                &app,
                &recipient_did,
                &recipient_key,
                &aud,
                &space_uri,
                "3k2aaaaaaaaac",
                0x22,
            )
            .await
        })
    };

    let (st_rem, body_rem) = h_remove.await.unwrap();
    assert_eq!(st_rem, StatusCode::OK, "removeWriter failed: {body_rem}");
    let (st_p1, body_p1) = h_put_1.await.unwrap();
    assert_eq!(st_p1, StatusCode::OK, "putRecord 1 failed: {body_p1}");
    let (st_p2, body_p2) = h_put_2.await.unwrap();
    assert_eq!(st_p2, StatusCode::OK, "putRecord 2 failed: {body_p2}");
    let (st_n1, body_n1) = h_notify_1.await.unwrap();
    assert!(
        st_n1 == StatusCode::OK
            || (st_n1 == StatusCode::BAD_REQUEST && body_n1["error"] == "FutureRev"),
        "unexpected notifyRepoUpdate 1 result: {st_n1} {body_n1}"
    );
    let (st_n2, body_n2) = h_notify_2.await.unwrap();
    assert!(
        st_n2 == StatusCode::OK
            || (st_n2 == StatusCode::BAD_REQUEST && body_n2["error"] == "FutureRev"),
        "unexpected notifyRepoUpdate 2 result: {st_n2} {body_n2}"
    );

    // Verify `latest_space_rev >= max(writer.space_rev)` and `listWriters` returns 200 OK.
    let (latest_space_rev, max_writer_rev): (String, String) = sqlx::query_as(
        "SELECT s.latest_space_rev, \
                (SELECT MAX(w.space_rev) FROM chat.conversation_space_writers w WHERE w.space_uri = s.space_uri) \
           FROM chat.conversation_spaces s \
          WHERE s.space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        latest_space_rev >= max_writer_rev,
        "latest_space_rev ({latest_space_rev}) regressed behind max writer space_rev ({max_writer_rev})"
    );
    let (list_resp, _, _) = inventory_page(
        &app,
        &pop_key,
        &credential,
        authority_did,
        &authority_key,
        Utc::now().timestamp() as u64,
        &space_uri,
        None,
        50,
    )
    .await;
    assert_eq!(list_resp.status(), StatusCode::OK);

    // Phase B: Deterministic race where `remove_writer` reads `status.latest_space_rev`
    // before an in-flight writer commits a newer `latest_space_rev`.
    let (st, _) = send_notify_repo_update(
        &app,
        &charlie_did,
        &charlie_key,
        &aud,
        &space_uri,
        "3k2aaaaaaaaad",
        0x33,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let mut holder_tx = pool.begin().await.unwrap();
    let held_rev: String = sqlx::query_scalar(
        "SELECT latest_space_rev FROM chat.conversation_spaces WHERE space_uri = $1 FOR UPDATE",
    )
    .bind(&space_uri)
    .fetch_one(&mut *holder_tx)
    .await
    .unwrap();

    let pending_remove = {
        let app = app.clone();
        let authority_key = authority_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        let charlie_did = charlie_did.clone();
        tokio::spawn(async move {
            send_remove_writer(
                &app,
                authority_did,
                &authority_key,
                &aud,
                &space_uri,
                &charlie_did,
            )
            .await
        })
    };

    // Wait until `remove_writer` has passed pre-tx `load_active_space_status` and is
    // blocked waiting on the `FOR UPDATE` row lock on `chat.conversation_spaces`.
    wait_for_pg_lock_waiter(
        &pool,
        "SELECT count(*) FROM pg_locks WHERE locktype = 'transactionid' AND NOT granted",
        10,
    )
    .await;

    // Advance `latest_space_rev` inside the holding tx to simulate a concurrent write committing first.
    let newer_rev = host_runtime.next_monotonic_tid(
        (Utc::now().timestamp() as u64).saturating_add(5),
        Some(&held_rev),
    );
    sqlx::query(
        "UPDATE chat.conversation_space_writers \
            SET space_rev = $2, prev_space_rev = $3 \
          WHERE space_uri = $1 AND writer_did = $4",
    )
    .bind(&space_uri)
    .bind(&newer_rev)
    .bind(&held_rev)
    .bind(&fixture.sender_did)
    .execute(&mut *holder_tx)
    .await
    .unwrap();
    sqlx::query("UPDATE chat.conversation_spaces SET latest_space_rev = $2 WHERE space_uri = $1")
        .bind(&space_uri)
        .bind(&newer_rev)
        .execute(&mut *holder_tx)
        .await
        .unwrap();
    holder_tx.commit().await.unwrap();

    let (st_rem2, body_rem2) = pending_remove.await.unwrap();
    assert_eq!(
        st_rem2,
        StatusCode::OK,
        "removeWriter phase B failed: {body_rem2}"
    );

    let final_latest_rev: String = sqlx::query_scalar(
        "SELECT latest_space_rev FROM chat.conversation_spaces WHERE space_uri = $1",
    )
    .bind(&space_uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        final_latest_rev > newer_rev,
        "removeWriter must advance latest_space_rev ({final_latest_rev}) strictly past newer_rev ({newer_rev})"
    );

    let (list_resp2, _, _) = inventory_page(
        &app,
        &pop_key,
        &credential,
        authority_did,
        &authority_key,
        Utc::now().timestamp() as u64,
        &space_uri,
        None,
        50,
    )
    .await;
    assert_eq!(list_resp2.status(), StatusCode::OK);
}

#[tokio::test]
async fn participant_and_managed_member_write_revocation_blocks_concurrent_writes() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space-write-revoke.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space-write-revoke.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(16).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let charlie_did = "did:web:charlie-revoke-race.routing.example.com".to_string();
    seed_clean_slate_active_zero_leaf_member_for_test(
        &pool,
        fixture.conversation_id,
        &fixture.sender_did,
        &charlie_did,
    )
    .await
    .expect("seed charlie member");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let rw_member = "did:web:managed-rw.example.com";
    let write_only_member = "did:web:managed-write-only.example.com";
    sqlx::query(
        "INSERT INTO chat.managed_space_members (space_uri, member_did, can_read, can_write, updated_at) \
         VALUES ($1, $2, TRUE, TRUE, now()), ($1, $3, FALSE, TRUE, now())",
    )
    .bind(&space_uri)
    .bind(rw_member)
    .bind(write_only_member)
    .execute(&pool)
    .await
    .unwrap();

    let (mock_url, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::from_bytes((&[0x71u8; 32]).into()).unwrap();
    let charlie_key = P256SigningKey::from_bytes((&[0x72u8; 32]).into()).unwrap();
    let rw_key = P256SigningKey::from_bytes((&[0x73u8; 32]).into()).unwrap();
    let write_only_key = P256SigningKey::from_bytes((&[0x74u8; 32]).into()).unwrap();
    let rw_pop_key = P256SigningKey::from_bytes((&[0x75u8; 32]).into()).unwrap();

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key.clone()),
    ));
    host_runtime.register_test_did_endpoint(&charlie_did, charlie_key.verifying_key(), &mock_url);
    host_runtime.register_test_did_endpoint(rw_member, rw_key.verifying_key(), &mock_url);
    host_runtime.register_test_did_endpoint(
        write_only_member,
        write_only_key.verifying_key(),
        &mock_url,
    );

    let app = space_host_router(host_runtime.clone());
    let aud = format!("{authority_did}#atproto_mls");

    // Issue a read credential for `rw_member` so we can confirm `can_write`-only revocation
    // does not withdraw read credentials while still serializing writes.
    let now_sec = Utc::now().timestamp() as u64;
    let rw_pop_did_key = did_key(&P256PublicKey::from(rw_pop_key.verifying_key()));
    let del = mint_delegation(
        rw_member,
        &rw_key,
        &space_uri,
        &rw_pop_did_key,
        "rw-member-read-cred",
        now_sec,
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "credentialKey": rw_pop_did_key,
                        "delegationToken": del,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);

    // Seed each writer row and remove it so `removed_at IS NOT NULL` before the race.
    for (did, key) in [
        (charlie_did.as_str(), &charlie_key),
        (rw_member, &rw_key),
        (write_only_member, &write_only_key),
    ] {
        let (st, _) =
            send_notify_repo_update(&app, did, key, &aud, &space_uri, "3k2aaaaaaaaaa", 0x01).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) =
            send_remove_writer(&app, authority_did, &authority_key, &aud, &space_uri, did).await;
        assert_eq!(st, StatusCode::OK);
    }

    // 1. Participant revocation racing with concurrent `notifyRepoUpdate` and `putRecord`.
    //    Uses the real `seed_clean_slate_remove_zero_leaf_member_for_test` transaction
    //    (which fires `space_reader_participant_withdrawn` and acquires the exclusive
    //    advisory grant lock at commit) behind a barrier so there are zero deadlocks and
    //    any write serialized after revocation fails with 403 `NotAuthorized`.
    {
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let h_revoke = {
            let pool = pool.clone();
            let barrier = barrier.clone();
            let conversation_id = fixture.conversation_id;
            let sender_did = fixture.sender_did.clone();
            let charlie_did = charlie_did.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                seed_clean_slate_remove_zero_leaf_member_for_test(
                    &pool,
                    conversation_id,
                    &sender_did,
                    &charlie_did,
                )
                .await
                .expect("remove charlie participant");
            })
        };
        let h_notify = {
            let app = app.clone();
            let barrier = barrier.clone();
            let did = charlie_did.clone();
            let key = charlie_key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                send_notify_repo_update(&app, &did, &key, &aud, &space_uri, "3k2aaaaaaaaab", 0x11)
                    .await
            })
        };
        let h_put = {
            let app = app.clone();
            let barrier = barrier.clone();
            let did = charlie_did.clone();
            let key = charlie_key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                send_put_record(
                    &app,
                    &did,
                    &key,
                    &aud,
                    &space_uri,
                    "revoked-participant-rec",
                )
                .await
            })
        };

        h_revoke.await.unwrap();
        let (st_n, body_n) = h_notify.await.unwrap();
        assert!(
            st_n == StatusCode::OK
                || (st_n == StatusCode::FORBIDDEN && body_n["error"] == "NotAuthorized")
                || (st_n == StatusCode::BAD_REQUEST && body_n["error"] == "FutureRev"),
            "unexpected concurrent notifyRepoUpdate result: {st_n} {body_n}"
        );
        let (st_p, body_p) = h_put.await.unwrap();
        assert!(
            st_p == StatusCode::OK
                || (st_p == StatusCode::FORBIDDEN && body_p["error"] == "NotAuthorized"),
            "unexpected concurrent putRecord result: {st_p} {body_p}"
        );

        // Ensure writer is removed and confirm subsequent writes fail with 403 `NotAuthorized`
        // without clearing `removed_at` or writing records.
        let (st_rem, _) = send_remove_writer(
            &app,
            authority_did,
            &authority_key,
            &aud,
            &space_uri,
            &charlie_did,
        )
        .await;
        assert_eq!(st_rem, StatusCode::OK);

        let (st_n2, body_n2) = send_notify_repo_update(
            &app,
            &charlie_did,
            &charlie_key,
            &aud,
            &space_uri,
            "3k2aaaaaaaaac",
            0x12,
        )
        .await;
        assert_eq!(
            st_n2,
            StatusCode::FORBIDDEN,
            "post-revoke notify should fail: {body_n2}"
        );
        assert_eq!(body_n2["error"], "NotAuthorized");

        let (st_p2, body_p2) = send_put_record(
            &app,
            &charlie_did,
            &charlie_key,
            &aud,
            &space_uri,
            "post-revoke-participant-rec",
        )
        .await;
        assert_eq!(
            st_p2,
            StatusCode::FORBIDDEN,
            "post-revoke put should fail: {body_p2}"
        );
        assert_eq!(body_p2["error"], "NotAuthorized");

        let removed_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT removed_at FROM chat.conversation_space_writers WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(&charlie_did)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            removed_at.is_some(),
            "revoked participant write must not clear removed_at"
        );
        let record_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat.conversation_space_records WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(&charlie_did)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(record_count, 0);
    }

    // 2. Managed-member `can_write`-only revocation (keeping `can_read = TRUE`) racing with
    //    in-flight `putRecord` and `notifyRepoUpdate`.
    {
        let mut revoke_tx = pool.begin().await.unwrap();
        sqlx::query("SET CONSTRAINTS chat.space_reader_managed_grant_withdrawn IMMEDIATE")
            .execute(&mut *revoke_tx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE chat.managed_space_members \
                SET can_write = FALSE, updated_at = now() \
              WHERE space_uri = $1 AND member_did = $2",
        )
        .bind(&space_uri)
        .bind(rw_member)
        .execute(&mut *revoke_tx)
        .await
        .unwrap();

        let h_put = {
            let app = app.clone();
            let key = rw_key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            tokio::spawn(async move {
                send_put_record(&app, rw_member, &key, &aud, &space_uri, "revoked-rw-rec").await
            })
        };
        let h_notify = {
            let app = app.clone();
            let key = rw_key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            tokio::spawn(async move {
                send_notify_repo_update(
                    &app,
                    rw_member,
                    &key,
                    &aud,
                    &space_uri,
                    "3k2aaaaaaaaab",
                    0x22,
                )
                .await
            })
        };

        wait_for_advisory_grant_lock_waiter(&pool, fixture.conversation_id).await;
        revoke_tx.commit().await.unwrap();

        let (st_p, body_p) = h_put.await.unwrap();
        assert_eq!(
            st_p,
            StatusCode::FORBIDDEN,
            "putRecord should fail: {body_p}"
        );
        assert_eq!(body_p["error"], "NotAuthorized");
        let (st_n, body_n) = h_notify.await.unwrap();
        assert_eq!(
            st_n,
            StatusCode::FORBIDDEN,
            "notifyRepoUpdate should fail: {body_n}"
        );
        assert_eq!(body_n["error"], "NotAuthorized");

        let removed_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT removed_at FROM chat.conversation_space_writers WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(rw_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            removed_at.is_some(),
            "can_write-revoked managed member must not clear removed_at"
        );
        let record_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat.conversation_space_records WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(rw_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(record_count, 0);
        let read_withdrawn: bool = sqlx::query_scalar(
            "SELECT grant_withdrawn FROM chat.space_credential_jtis WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(rw_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !read_withdrawn,
            "can_write-only revocation must preserve existing read grant credentials"
        );
    }

    // 3. Write-only managed-member deletion (`can_read = FALSE, can_write = TRUE`) racing with
    //    in-flight `notifyRepoUpdate` and `putRecord` (exercises `lock_deleted_managed_grants`).
    {
        let mut delete_tx = pool.begin().await.unwrap();
        sqlx::query(
            "DELETE FROM chat.managed_space_members WHERE space_uri = $1 AND member_did = $2",
        )
        .bind(&space_uri)
        .bind(write_only_member)
        .execute(&mut *delete_tx)
        .await
        .unwrap();

        let h_notify = {
            let app = app.clone();
            let key = write_only_key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            tokio::spawn(async move {
                send_notify_repo_update(
                    &app,
                    write_only_member,
                    &key,
                    &aud,
                    &space_uri,
                    "3k2aaaaaaaaab",
                    0x33,
                )
                .await
            })
        };
        let h_put = {
            let app = app.clone();
            let key = write_only_key.clone();
            let aud = aud.clone();
            let space_uri = space_uri.clone();
            tokio::spawn(async move {
                send_put_record(
                    &app,
                    write_only_member,
                    &key,
                    &aud,
                    &space_uri,
                    "deleted-wo-rec",
                )
                .await
            })
        };

        wait_for_advisory_grant_lock_waiter(&pool, fixture.conversation_id).await;
        delete_tx.commit().await.unwrap();

        let (st_n, body_n) = h_notify.await.unwrap();
        assert_eq!(
            st_n,
            StatusCode::FORBIDDEN,
            "notifyRepoUpdate should fail: {body_n}"
        );
        assert_eq!(body_n["error"], "NotAuthorized");
        let (st_p, body_p) = h_put.await.unwrap();
        assert_eq!(
            st_p,
            StatusCode::FORBIDDEN,
            "putRecord should fail: {body_p}"
        );
        assert_eq!(body_p["error"], "NotAuthorized");

        let removed_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT removed_at FROM chat.conversation_space_writers WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(write_only_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            removed_at.is_some(),
            "deleted write-only managed member must not clear removed_at"
        );
        let record_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM chat.conversation_space_records WHERE space_uri = $1 AND writer_did = $2",
        )
        .bind(&space_uri)
        .bind(write_only_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(record_count, 0);
    }
}

#[tokio::test]
async fn closing_generation_returns_space_deleted_for_inflight_space_mutations() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:ds-space-close-race.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var("SELF_ENDPOINT", "https://ds-space-close-race.example.com");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(16).await;
    common::http_acceptance::ensure_fence(&pool).await;

    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let (mock_url, _notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::from_bytes((&[0x81u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x82u8; 32]).into()).unwrap();
    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key.clone()),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &mock_url,
    );
    let app = space_host_router(host_runtime.clone());
    let aud = format!("{authority_did}#atproto_mls");

    let (st, _) = send_notify_repo_update(
        &app,
        &fixture.sender_did,
        &sender_key,
        &aud,
        &space_uri,
        "3k2aaaaaaaaaa",
        0x01,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Lock and close the conversation and generation without setting
    // `conversation_spaces.deleted_at` yet to verify `lock_active_space_for_write`
    // enforces conversation and generation lifecycles inside the tx.
    let mut close_tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = 'replica'")
        .execute(&mut *close_tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.conversations \
            SET lifecycle = 'superseded', \
                close_transition_id = $2, \
                close_generation = 0, \
                close_state_version = current_state_version, \
                close_seq = next_entry_seq, \
                closed_at = now() \
          WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .bind(Uuid::new_v4())
    .execute(&mut *close_tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.generations \
            SET lifecycle = 'superseded', superseded_seq = 1, superseded_at = now() \
          WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .execute(&mut *close_tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.generation_states \
            SET lifecycle = 'superseded' \
          WHERE conversation_id = $1 AND generation = 0 AND lifecycle = 'active'",
    )
    .bind(fixture.conversation_id)
    .execute(&mut *close_tx)
    .await
    .unwrap();

    let h_notify = {
        let app = app.clone();
        let did = fixture.sender_did.clone();
        let key = sender_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        tokio::spawn(async move {
            send_notify_repo_update(&app, &did, &key, &aud, &space_uri, "3k2aaaaaaaaab", 0x11).await
        })
    };
    let h_put = {
        let app = app.clone();
        let did = fixture.sender_did.clone();
        let key = sender_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        tokio::spawn(async move {
            send_put_record(&app, &did, &key, &aud, &space_uri, "closed-gen-rec").await
        })
    };
    let h_remove = {
        let app = app.clone();
        let key = authority_key.clone();
        let aud = aud.clone();
        let space_uri = space_uri.clone();
        let sender_did = fixture.sender_did.clone();
        tokio::spawn(async move {
            send_remove_writer(&app, authority_did, &key, &aud, &space_uri, &sender_did).await
        })
    };

    wait_for_pg_lock_waiter(
        &pool,
        "SELECT count(*) FROM pg_locks WHERE locktype = 'transactionid' AND NOT granted",
        10,
    )
    .await;
    close_tx.commit().await.unwrap();

    for (label, (status, body)) in [
        ("notifyRepoUpdate", h_notify.await.unwrap()),
        ("putRecord", h_put.await.unwrap()),
        ("removeWriter", h_remove.await.unwrap()),
    ] {
        assert_eq!(
            status,
            StatusCode::GONE,
            "{label} should return 410: {body}"
        );
        assert_eq!(body["error"], "SpaceDeleted", "{label} body: {body}");
    }
}

#[tokio::test]
async fn space_host_write_handlers_return_immediately_when_webhook_server_stalls() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:stall-authority.routing.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var(
        "SELF_ENDPOINT",
        "https://stall-authority.routing.example.com",
    );

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    // Mock server that answers confirmRegistration immediately, but stalls all
    // notifySpaceUpdate and notifyCredentialsRevoked calls for 15 seconds.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = listener.local_addr().unwrap();
    let stall_url = format!("http://{stall_addr}");
    let stall_router = Router::new()
        .route(
            "/xrpc/com.atproto.space.confirmRegistration",
            post(|Json(body): Json<Value>| async move {
                Json(json!({ "challenge": body["challenge"] }))
            }),
        )
        .route(
            "/xrpc/com.atproto.space.notifySpaceUpdate",
            post(|| async {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                StatusCode::OK
            }),
        )
        .route(
            "/xrpc/com.atproto.space.notifyCredentialsRevoked",
            post(|| async {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                StatusCode::OK
            }),
        );
    let stall_server = tokio::spawn(async move {
        let _ = axum::serve(listener, stall_router).await;
    });

    let authority_key = P256SigningKey::from_bytes((&[0x71u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x72u8; 32]).into()).unwrap();
    let outsider_did = "did:web:stall-outsider.routing.example.com";
    let outsider_key = P256SigningKey::from_bytes((&[0x73u8; 32]).into()).unwrap();

    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key.clone()),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &stall_url,
    );
    host_runtime.register_test_did_endpoint(outsider_did, outsider_key.verifying_key(), &stall_url);
    let app = space_host_router(Arc::clone(&host_runtime));
    let aud = format!("{authority_did}#atproto_mls");

    // Register a confirmed subscriber pointing at the stalled server.
    let now_sec = Utc::now().timestamp().max(0) as u64;
    let sender_pop = P256SigningKey::from_bytes((&[0x74u8; 32]).into()).unwrap();
    let sender_kid = did_key(&P256PublicKey::from(sender_pop.verifying_key()));
    let sender_del = mint_delegation(
        &fixture.sender_did,
        &sender_key,
        &space_uri,
        &sender_kid,
        "stall-del-sender",
        now_sec,
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "delegationToken": sender_del,
                        "credentialKey": sender_kid,
                        "notify": {
                            "endpoint": stall_url,
                            "token": "stall-syncer-token",
                        },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);

    // Grant outsider read+write via putMembers, mint a credential so withdrawals have active JTIs.
    let put_grant_jwt = mint_service_jwt_es256(
        authority_did,
        &authority_key,
        &aud,
        "com.atproto.memberspace.putMembers",
    );
    let grant_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.memberspace.putMembers")
                .header("authorization", format!("Bearer {put_grant_jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "members": [{ "did": outsider_did, "read": true, "write": true }],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grant_resp.status(), StatusCode::OK);

    let outsider_pop = P256SigningKey::from_bytes((&[0x75u8; 32]).into()).unwrap();
    let outsider_kid = did_key(&P256PublicKey::from(outsider_pop.verifying_key()));
    let outsider_del = mint_delegation(
        outsider_did,
        &outsider_key,
        &space_uri,
        &outsider_kid,
        "stall-del-outsider",
        now_sec,
    );
    let out_auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "delegationToken": outsider_del,
                        "credentialKey": outsider_kid,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(out_auth_resp.status(), StatusCode::OK);

    let max_write_latency = std::time::Duration::from_secs(2);

    // 1. notifyRepoUpdate
    let t0 = std::time::Instant::now();
    let jwt = mint_service_jwt_es256(
        &fixture.sender_did,
        &sender_key,
        &aud,
        "com.atproto.space.notifyRepoUpdate",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "repo": fixture.sender_did,
                        "repoRev": "3k2staaaaaaaa",
                        "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]) },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        t0.elapsed() < max_write_latency,
        "notifyRepoUpdate blocked on stalled webhook: {:?}",
        t0.elapsed()
    );

    // 2. putRecord
    let t0 = std::time::Instant::now();
    let jwt = mint_service_jwt_es256(
        &fixture.sender_did,
        &sender_key,
        &aud,
        "com.atproto.space.putRecord",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.putRecord")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "repo": fixture.sender_did,
                        "collection": "blue.catbird.partridge.archive",
                        "rkey": "3k2starecaaaa",
                        "record": { "$type": "blue.catbird.partridge.archive", "epoch": 1 },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        t0.elapsed() < max_write_latency,
        "putRecord blocked on stalled webhook: {:?}",
        t0.elapsed()
    );

    // 3. putMembers (withdrawing read grant)
    let t0 = std::time::Instant::now();
    let jwt = mint_service_jwt_es256(
        authority_did,
        &authority_key,
        &aud,
        "com.atproto.memberspace.putMembers",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.memberspace.putMembers")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "members": [{ "did": outsider_did, "read": false, "write": false }],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        t0.elapsed() < max_write_latency,
        "putMembers blocked on stalled webhook: {:?}",
        t0.elapsed()
    );

    // 4. removeMembers
    let t0 = std::time::Instant::now();
    let jwt = mint_service_jwt_es256(
        authority_did,
        &authority_key,
        &aud,
        "com.atproto.memberspace.removeMembers",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.memberspace.removeMembers")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "dids": [outsider_did],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        t0.elapsed() < max_write_latency,
        "removeMembers blocked on stalled webhook: {:?}",
        t0.elapsed()
    );

    // 5. removeWriter
    let t0 = std::time::Instant::now();
    let jwt = mint_service_jwt_es256(
        authority_did,
        &authority_key,
        &aud,
        "com.atproto.space.removeWriter",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.removeWriter")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "repo": fixture.sender_did,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        t0.elapsed() < max_write_latency,
        "removeWriter blocked on stalled webhook: {:?}",
        t0.elapsed()
    );

    stall_server.abort();
}

#[tokio::test]
async fn space_host_concurrent_fanout_delivers_to_17_healthy_subscribers_without_waiting_on_3_stalled(
) {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:concurrent-authority.routing.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var(
        "SELF_ENDPOINT",
        "https://concurrent-authority.routing.example.com",
    );

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let healthy_tokens = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let healthy_tokens_clone = Arc::clone(&healthy_tokens);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mock_url = format!("http://{mock_addr}");

    let mock_router = Router::new()
        .route(
            "/xrpc/com.atproto.space.confirmRegistration",
            post(|Json(body): Json<Value>| async move {
                Json(json!({ "challenge": body["challenge"] }))
            }),
        )
        .route(
            "/xrpc/com.atproto.space.notifySpaceUpdate",
            post(
                move |State(recorded): State<Arc<Mutex<Vec<(String, String)>>>>,
                      Json(body): Json<Value>| async move {
                    let token = body["token"].as_str().unwrap_or_default().to_string();
                    let update_type = body["update"]["$type"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    if token.starts_with("stalled-") {
                        tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                        return StatusCode::OK;
                    }
                    recorded.lock().unwrap().push((token, update_type));
                    StatusCode::OK
                },
            ),
        )
        .with_state(healthy_tokens_clone);
    let mock_server = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let authority_key = P256SigningKey::from_bytes((&[0x81u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x82u8; 32]).into()).unwrap();
    let host_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key),
    ));
    host_runtime.register_test_did_endpoint(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &mock_url,
    );
    let app = space_host_router(Arc::clone(&host_runtime));

    // Mint one valid credential for sender_did to attach 20 subscribers (3 stalled + 17 healthy),
    // plus 1 expired subscriber and 1 withdrawn subscriber to exercise the batched auth check.
    let now_sec = Utc::now().timestamp().max(0) as u64;
    let sender_pop = P256SigningKey::from_bytes((&[0x83u8; 32]).into()).unwrap();
    let sender_kid = did_key(&P256PublicKey::from(sender_pop.verifying_key()));
    let sender_del = mint_delegation(
        &fixture.sender_did,
        &sender_key,
        &space_uri,
        &sender_kid,
        "conc-del-sender",
        now_sec,
    );
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.authorizeSpaceSync")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "delegationToken": sender_del,
                        "credentialKey": sender_kid,
                        "notify": {
                            "endpoint": mock_url,
                            "token": "stalled-syncer-token-00",
                        },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);

    let cred_jti: String = sqlx::query_scalar(
        "SELECT jti FROM chat.space_credential_jtis WHERE space_uri = $1 AND writer_did = $2 LIMIT 1",
    )
    .bind(&space_uri)
    .bind(&fixture.sender_did)
    .fetch_one(&pool)
    .await
    .unwrap();

    let now = Utc::now();
    let future_exp = now + chrono::Duration::minutes(10);
    let past_exp = now - chrono::Duration::minutes(1);

    // Insert the remaining 2 stalled subscribers (stalled-1, stalled-2) and 17 healthy subscribers.
    for idx in 1..3 {
        sqlx::query(
            "INSERT INTO chat.conversation_space_subscribers \
                (space_uri, endpoint_url, token, grantee_did, credential_jti, confirmed, expires_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7)",
        )
        .bind(&space_uri)
        .bind(&mock_url)
        .bind(format!("stalled-syncer-token-{idx:02}"))
        .bind(&fixture.sender_did)
        .bind(&cred_jti)
        .bind(future_exp)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }
    for idx in 0..17 {
        sqlx::query(
            "INSERT INTO chat.conversation_space_subscribers \
                (space_uri, endpoint_url, token, grantee_did, credential_jti, confirmed, expires_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7)",
        )
        .bind(&space_uri)
        .bind(&mock_url)
        .bind(format!("healthy-syncer-token-{idx:02}"))
        .bind(&fixture.sender_did)
        .bind(&cred_jti)
        .bind(future_exp)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Insert 1 expired subscriber (should receive #registrationExpired).
    sqlx::query(
        "INSERT INTO chat.conversation_space_subscribers \
            (space_uri, endpoint_url, token, grantee_did, credential_jti, confirmed, expires_at, updated_at) \
         VALUES ($1, $2, 'expired-syncer-token-01', $3, $4, TRUE, $5, $6)",
    )
    .bind(&space_uri)
    .bind(&mock_url)
    .bind(&fixture.sender_did)
    .bind(&cred_jti)
    .bind(past_exp)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    // Trigger notifyRepoUpdate; all 17 healthy + 1 expired should arrive concurrently in < 2s
    // while the 3 stalled targets are still hanging on their 15s sleep.
    let t0 = std::time::Instant::now();
    let aud = format!("{authority_did}#atproto_mls");
    let jwt = mint_service_jwt_es256(
        &fixture.sender_did,
        &sender_key,
        &aud,
        "com.atproto.space.notifyRepoUpdate",
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/xrpc/com.atproto.space.notifyRepoUpdate")
                .header("authorization", format!("Bearer {jwt}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "space": space_uri,
                        "repo": fixture.sender_did,
                        "repoRev": "3k2concaaaaaa",
                        "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode([0x22u8; 32]) },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "notifyRepoUpdate must return immediately: {:?}",
        t0.elapsed()
    );

    // Wait up to 3 seconds for all 17 healthy + 1 expired deliveries to arrive concurrently
    // (proving we did NOT wait serially on the 3 stalled endpoints which take 10s each).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let count = healthy_tokens.lock().unwrap().len();
        if count >= 18 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "expected 17 healthy + 1 expired deliveries concurrently within 3s, got {count}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    {
        let log = healthy_tokens.lock().unwrap();
        let healthy_count = log
            .iter()
            .filter(|(tok, ty)| {
                tok.starts_with("healthy-syncer-token-") && ty == "com.atproto.space.defs#repoWrite"
            })
            .count();
        let expired_count = log
            .iter()
            .filter(|(tok, ty)| {
                tok == "expired-syncer-token-01"
                    && ty == "com.atproto.space.notifySpaceUpdate#registrationExpired"
            })
            .count();
        assert_eq!(
            healthy_count, 17,
            "all 17 healthy targets must receive #repoWrite"
        );
        assert_eq!(
            expired_count, 1,
            "expired subscriber must receive #registrationExpired"
        );
    }

    mock_server.abort();
}

#[tokio::test]
async fn chat_runtime_post_commit_hooks_reuse_shared_space_host_runtime_did_cache() {
    let _env = SPACE_HOST_ENV.lock().await;
    let authority_did = "did:web:shared-rt-authority.routing.example.com";
    std::env::set_var("SERVICE_DID", authority_did);
    std::env::set_var(
        "SELF_ENDPOINT",
        "https://shared-rt-authority.routing.example.com",
    );

    let db = common::fresh_db::fresh_fully_migrated_db("chat_space_host_").await;
    let pool = db.connect(4).await;
    common::http_acceptance::ensure_fence(&pool).await;
    let fixture = seed_clean_slate_application_fixture(&pool, false, authority_did, None)
        .await
        .expect("seed group conversation");
    let space_uri: String = sqlx::query_scalar(
        "SELECT space_uri FROM chat.conversation_spaces WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .expect("conversation_spaces row");

    let (mock_url, recorded_notices) = start_mock_pds_and_syncer().await;
    let authority_key = P256SigningKey::from_bytes((&[0x91u8; 32]).into()).unwrap();
    let sender_key = P256SigningKey::from_bytes((&[0x92u8; 32]).into()).unwrap();

    let shared_space_runtime = Arc::new(SpaceHostRuntime::new(
        pool.clone(),
        SpaceHostConfig::for_test(authority_did.to_string(), authority_key),
    ));
    // Seed directly into `did_cache` (NOT test_did_overrides) so repeated revocations prove
    // warm `did_cache` hits on the shared `SpaceHostRuntime`.
    shared_space_runtime.seed_did_cache_entry(
        &fixture.sender_did,
        sender_key.verifying_key(),
        &mock_url,
    );

    let spawner = Arc::new(catbird_server::sim_hooks::QueuedTaskSpawner::new());
    let sse_state = Arc::new(catbird_server::realtime::SseState::new(16));
    let chat_runtime = catbird_server::handlers::chat::ChatRuntime::from_env(sse_state)
        .expect("build ChatRuntime from env")
        .with_spawner(Arc::clone(&spawner) as _)
        .with_space_host_runtime(Arc::clone(&shared_space_runtime));

    assert!(
        Arc::ptr_eq(
            chat_runtime
                .space_host_runtime()
                .expect("shared space host runtime attached"),
            &shared_space_runtime
        ),
        "ChatRuntime must hold the exact shared Arc<SpaceHostRuntime>"
    );

    // Seed sender as a writer in the Space.
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO chat.conversation_space_writers (space_uri, writer_did, repo_rev, space_rev, data_cid, updated_at) \
         VALUES ($1, $2, '3k2shared0001', '3k2shared0001', $3, $4) \
         ON CONFLICT (space_uri, writer_did) DO NOTHING",
    )
    .bind(&space_uri)
    .bind(&fixture.sender_did)
    .bind(&[0x33u8; 32][..])
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    // Run two post-commit device revocation hooks with fresh active JTIs each time.
    for round in 1..=2 {
        sqlx::query(
            "INSERT INTO chat.space_credential_jtis (jti, space_uri, writer_did, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(format!("shared-cache-jti-{round}"))
        .bind(&space_uri)
        .bind(&fixture.sender_did)
        .bind(now + chrono::Duration::minutes(10))
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        chat_runtime.spawn_post_commit_device_revoked(&pool, &fixture.sender_did);
        spawner.drain_all().await;
    }

    assert!(
        shared_space_runtime.did_cache_hits() >= 2,
        "post-commit hooks must reuse shared SpaceHostRuntime and hit did_cache on repeated revocations, got {}",
        shared_space_runtime.did_cache_hits()
    );
    let rev_count = recorded_notices
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.path == "/xrpc/com.atproto.space.notifyCredentialsRevoked")
        .count();
    assert_eq!(
        rev_count, 2,
        "both post-commit revocations must deliver notifyCredentialsRevoked"
    );
}
