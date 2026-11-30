//! Deterministic latency benchmarks for `mls-ds` hot paths:
//! 1. `AuthMiddleware::verify_jwt_for_audience` cached DID verification (`ES256` JWK + `ES256K` Multikey).
//! 2. `SseState` concurrent typing fanout + `get_channel` across 32 conversations x 16 tasks.
//! 3. Full-stack HTTP + PostgreSQL `POST /xrpc/blue.catbird.chat.sendMessage` and
//!    `GET /xrpc/blue.catbird.chat.getEntries`.
#![cfg(feature = "test-support")]

mod common;

use std::sync::Arc;
use std::time::Instant;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_server::{
    auth::{AuthMiddleware, DidDocument, PublicKeyJwk, VerificationMethod},
    chat_protocol::test_support::{
        seed_clean_slate_application_fixture, sign_mutation_json_for_test,
    },
    realtime::{SseState, StreamEvent},
};
use chrono::Utc;
use common::http_acceptance as http;
use ed25519_dalek::SigningKey as EdSigningKey;
use k256::ecdsa::{
    signature::Signer as _, Signature as K256Signature, SigningKey as K256SigningKey,
};
use p256::ecdsa::{
    signature::Signer as _, Signature as P256Signature, SigningKey as P256SigningKey,
};
use serde_json::json;
use uuid::Uuid;

fn percentiles_us(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let p50 = samples[n / 2];
    let p95 = samples[(n * 95) / 100];
    let mean = samples.iter().sum::<f64>() / (n as f64);
    (p50, p95, mean)
}

#[tokio::test]
async fn bench_mls_ds_auth_jwt_cached_did_verify() {
    let auth = AuthMiddleware::new();
    let aud = "did:web:chat.catbird.blue#atproto_mls";
    let now = Utc::now().timestamp();

    // 1. ES256 (P-256 JWK)
    let p256_did = "did:plc:benchp256useraaaaaaaaaaa";
    let p256_sk = P256SigningKey::from_bytes((&[0x33u8; 32]).into()).unwrap();
    let p256_pt = p256_sk.verifying_key().to_encoded_point(false);
    let p256_jwk: PublicKeyJwk = serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(p256_pt.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(p256_pt.y().unwrap()),
    }))
    .unwrap();
    auth.cache_did_document(DidDocument {
        id: p256_did.into(),
        verification_method: vec![VerificationMethod {
            id: format!("{p256_did}#atproto"),
            key_type: "JsonWebKey2020".into(),
            controller: p256_did.into(),
            public_key_jwk: Some(p256_jwk),
            public_key_multibase: None,
        }],
        service: None,
    })
    .await;

    let es256_h = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(
            &json!({"alg": "ES256", "typ": "JWT", "kid": format!("{p256_did}#atproto")}),
        )
        .unwrap(),
    );
    let es256_c = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": p256_did,
            "aud": aud,
            "lxm": "blue.catbird.chat.sendMessage",
            "iat": now,
            "exp": now + 60,
            "jti": Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let es256_input = format!("{es256_h}.{es256_c}");
    let es256_sig: P256Signature = p256_sk.sign(es256_input.as_bytes());
    let es256_jwt = format!(
        "{es256_input}.{}",
        URL_SAFE_NO_PAD.encode(es256_sig.to_bytes())
    );

    // 2. ES256K (secp256k1 Multikey — standard Bluesky PLC `#atproto` format)
    let k256_did = "did:plc:benchk256useraaaaaaaaaaa";
    let k256_sk = K256SigningKey::from_bytes((&[0x44u8; 32]).into()).unwrap();
    let k256_compressed = k256_sk.verifying_key().to_encoded_point(true);
    let mut multicodec_bytes = vec![0xe7, 0x01];
    multicodec_bytes.extend_from_slice(k256_compressed.as_bytes());
    let k256_multibase = multibase::encode(multibase::Base::Base58Btc, &multicodec_bytes);
    auth.cache_did_document(DidDocument {
        id: k256_did.into(),
        verification_method: vec![VerificationMethod {
            id: "#atproto".into(),
            key_type: "Multikey".into(),
            controller: k256_did.into(),
            public_key_jwk: None,
            public_key_multibase: Some(k256_multibase),
        }],
        service: None,
    })
    .await;

    let es256k_h = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(
            &json!({"alg": "ES256K", "typ": "JWT", "kid": format!("{k256_did}#atproto")}),
        )
        .unwrap(),
    );
    let es256k_c = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": k256_did,
            "aud": aud,
            "lxm": "blue.catbird.chat.sendMessage",
            "iat": now,
            "exp": now + 60,
            "jti": Uuid::new_v4().to_string(),
        }))
        .unwrap(),
    );
    let es256k_input = format!("{es256k_h}.{es256k_c}");
    let es256k_sig: K256Signature = k256_sk.sign(es256k_input.as_bytes());
    let es256k_jwt = format!(
        "{es256k_input}.{}",
        URL_SAFE_NO_PAD.encode(es256k_sig.to_bytes())
    );

    let iters = 600usize;
    for (label, token) in [("ES256-JWK", &es256_jwt), ("ES256K-Multikey", &es256k_jwt)] {
        for _ in 0..20 {
            auth.verify_jwt_for_audience(token, Some(aud))
                .await
                .unwrap();
        }
        let mut samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let claims = auth
                .verify_jwt_for_audience(std::hint::black_box(token), Some(aud))
                .await
                .unwrap();
            std::hint::black_box(claims);
            samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
        }
        let (p50, p95, mean) = percentiles_us(&mut samples);
        println!(
            "[BENCH mls-ds::verify_jwt_for_audience {label}] p50={p50:.2}us p95={p95:.2}us mean={mean:.2}us (n={iters})"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_mls_ds_sse_typing_fanout_contention() {
    let sse = Arc::new(SseState::new(256));
    let convos: Vec<String> = (0..32).map(|i| Uuid::new_v4().to_string()).collect();
    let mut receivers = Vec::with_capacity(32);
    for c in &convos {
        let tx = sse.get_channel(c).await;
        receivers.push(tx.subscribe());
    }

    let sample_event: StreamEvent = serde_json::from_value(json!({
        "$type": "blue.catbird.chat.defs#typingEvent",
        "actorDeviceId": "018f3f6a-7b2c-4d91-8a5e-0f123456789a",
        "actorDid": "did:plc:benchtypinguseraaaaaaaaa",
        "conversationId": convos[0],
        "expiresAt": "2027-01-01T00:00:00.000Z",
        "isTyping": true,
        "typingId": "018f3f6a-7b2c-4d91-8a5e-0f123456789b"
    }))
    .unwrap();

    let tasks = 16usize;
    let ops_per_task = 200usize;
    let t_start = Instant::now();
    let mut handles = Vec::with_capacity(tasks);
    for t in 0..tasks {
        let sse = Arc::clone(&sse);
        let convos = convos.clone();
        let ev = sample_event.clone();
        handles.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(ops_per_task);
            for i in 0..ops_per_task {
                let convo = &convos[(t + i) % convos.len()];
                let t0 = Instant::now();
                let _ = sse.get_channel(convo).await;
                sse.emit(convo, ev.clone()).await.unwrap();
                local.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
            }
            local
        }));
    }

    let mut samples = Vec::with_capacity(tasks * ops_per_task);
    for h in handles {
        samples.extend(h.await.unwrap());
    }
    let total_ms = t_start.elapsed().as_secs_f64() * 1_000.0;
    let (p50, p95, mean) = percentiles_us(&mut samples);
    drop(receivers);
    println!(
        "[BENCH mls-ds::sse_typing_fanout 16x200] total={total_ms:.2}ms p50={p50:.2}us p95={p95:.2}us mean={mean:.2}us"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_mls_ds_http_send_message_and_get_entries_e2e() {
    if std::env::var("TEST_DATABASE_URL").is_err() {
        eprintln!("Skipping DB benchmark: TEST_DATABASE_URL not set");
        return;
    }
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(8).await;
    http::ensure_fence(&pool).await;

    let fixture =
        seed_clean_slate_application_fixture(&pool, false, "did:web:chat.catbird.blue", None)
            .await
            .expect("seed clean-slate application fixture");

    let sender_p256 = http::random_p256();
    let sender_jwk = http::public_jwk(&sender_p256);
    let sender_dev = http::Device {
        did: fixture.sender_did.clone(),
        device_id: fixture.sender_device_id,
        jkt: http::jwk_thumbprint(&sender_jwk),
        signing: sender_p256,
        jwk: sender_jwk,
    };
    http::cache_device_did(&sender_dev).await;

    let router = http::router_for_authenticated_acceptance_without_i13(pool.clone()).await;
    let sender_ed = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let template_body = fixture.signed_request["body"].clone();

    let total_sends = 35usize;
    let warmup_sends = 5usize;
    let mut send_samples = Vec::with_capacity(total_sends - warmup_sends);

    for i in 0..total_sends {
        let msg_id = Uuid::new_v4();
        let mut body = template_body.clone();
        body["messageId"] = json!(msg_id.to_string());
        body["sendCounter"] = json!((i + 1) as u64);
        body["signedAt"] = json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        body["aad"]["messageId"] = json!(STANDARD.encode(msg_id.as_bytes()));
        let signed = sign_mutation_json_for_test(&body, &sender_ed).expect("sign sendMessage");
        let payload = serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap();
        let req =
            http::unsigned_json_request(&sender_dev, "blue.catbird.chat.sendMessage", payload);

        let t0 = Instant::now();
        let (status, resp_val) = http::send(router.clone(), req).await;
        let elapsed_us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "sendMessage #{i} failed: {resp_val}"
        );
        if i >= warmup_sends {
            send_samples.push(elapsed_us);
        }
    }

    let (send_p50, send_p95, send_mean) = percentiles_us(&mut send_samples);
    println!(
        "[BENCH mls-ds::sendMessage HTTP+PG 2-devices] p50={send_p50:.1}us p95={send_p95:.1}us mean={send_mean:.1}us (n={})",
        total_sends - warmup_sends
    );

    // Benchmark GET /xrpc/blue.catbird.chat.getEntries (reading 35 entries)
    let get_query = format!(
        "actorDeviceId={}&conversationId={}&afterSeq=0&limit=50",
        fixture.sender_device_id, fixture.conversation_id
    );
    for _ in 0..5 {
        let req =
            http::unsigned_get_request(&sender_dev, "blue.catbird.chat.getEntries", &get_query);
        let (status, _) = http::send(router.clone(), req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
    }

    let get_iters = 40usize;
    let mut get_samples = Vec::with_capacity(get_iters);
    for _ in 0..get_iters {
        let req =
            http::unsigned_get_request(&sender_dev, "blue.catbird.chat.getEntries", &get_query);
        let t0 = Instant::now();
        let (status, _) = http::send(router.clone(), req).await;
        let elapsed_us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        assert_eq!(status, axum::http::StatusCode::OK);
        get_samples.push(elapsed_us);
    }
    let (get_p50, get_p95, get_mean) = percentiles_us(&mut get_samples);
    println!(
        "[BENCH mls-ds::getEntries HTTP+PG 35-entries] p50={get_p50:.1}us p95={get_p95:.1}us mean={get_mean:.1}us (n={get_iters})"
    );
}
