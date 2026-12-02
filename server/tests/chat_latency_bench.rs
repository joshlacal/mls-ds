//! Deterministic latency benchmarks for `mls-ds` hot paths:
//! 1. `AuthMiddleware::verify_jwt_for_audience` cached DID verification (`ES256` JWK + `ES256K` Multikey).
//! 2. `SseState` concurrent typing fanout + `get_channel` across 32 conversations x 16 tasks.
//! 3. Full-stack HTTP + PostgreSQL `POST /xrpc/blue.catbird.chat.sendMessage` and
//!    `GET /xrpc/blue.catbird.chat.getEntries`.
#![cfg(feature = "test-support")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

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
    http::register_read_key(
        sender_dev.device_id,
        &ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed),
    );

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
    let sender_read_ed = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let get_query = format!(
        "actorDeviceId={}&conversationId={}&afterSeq=0&limit=50",
        fixture.sender_device_id, fixture.conversation_id
    );
    for _ in 0..5 {
        let req = http::signed_get_request(
            &sender_dev,
            &sender_read_ed,
            "blue.catbird.chat.getEntries",
            &get_query,
        );
        let (status, _) = http::send(router.clone(), req).await;
        assert_eq!(status, axum::http::StatusCode::OK);
    }

    let get_iters = 40usize;
    let mut get_samples = Vec::with_capacity(get_iters);
    for _ in 0..get_iters {
        let req = http::signed_get_request(
            &sender_dev,
            &sender_read_ed,
            "blue.catbird.chat.getEntries",
            &get_query,
        );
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

    // WP-2 Benchmark: 2-RTT (getConversationState + getEntries) vs 1-RTT (getEntries?includeState=true)
    let state_query = format!(
        "actorDeviceId={}&conversationId={}&deletionsAfter=0",
        fixture.sender_device_id, fixture.conversation_id
    );
    let combined_query = format!("{get_query}&includeState=true&deletionsAfter=0");
    let wp2_iters = 20usize;
    let mut two_rtt_samples = Vec::with_capacity(wp2_iters);
    for _ in 0..wp2_iters {
        let t0 = Instant::now();
        let (s1, st_val) = http::send(
            router.clone(),
            http::signed_get_request(
                &sender_dev,
                &sender_read_ed,
                "blue.catbird.chat.getConversationState",
                &state_query,
            ),
        )
        .await;
        assert_eq!(s1, axum::http::StatusCode::OK);
        assert_eq!(
            st_val["state"]["coordinates"]["conversationId"],
            fixture.conversation_id.to_string()
        );
        let (s2, _) = http::send(
            router.clone(),
            http::signed_get_request(
                &sender_dev,
                &sender_read_ed,
                "blue.catbird.chat.getEntries",
                &get_query,
            ),
        )
        .await;
        assert_eq!(s2, axum::http::StatusCode::OK);
        two_rtt_samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
    }
    let (two_p50, two_p95, two_mean) = percentiles_us(&mut two_rtt_samples);
    println!(
        "[BENCH mls-ds::WP2 separate getConversationState+getEntries (2-RTT)] p50={two_p50:.1}us p95={two_p95:.1}us mean={two_mean:.1}us (n={wp2_iters})"
    );

    let mut one_rtt_samples = Vec::with_capacity(wp2_iters);
    for _ in 0..wp2_iters {
        let t0 = Instant::now();
        let (status, page_val) = http::send(
            router.clone(),
            http::signed_get_request(
                &sender_dev,
                &sender_read_ed,
                "blue.catbird.chat.getEntries",
                &combined_query,
            ),
        )
        .await;
        let elapsed_us = t0.elapsed().as_nanos() as f64 / 1_000.0;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(
            page_val["conversationState"]["state"]["coordinates"]["conversationId"],
            fixture.conversation_id.to_string(),
            "WP-2 getEntries?includeState=true must inline conversationStateSnapshot"
        );
        one_rtt_samples.push(elapsed_us);
    }
    let (one_p50, one_p95, one_mean) = percentiles_us(&mut one_rtt_samples);
    println!(
        "[BENCH mls-ds::WP2 combined getEntries?includeState=true (1-RTT)] p50={one_p50:.1}us p95={one_p95:.1}us mean={one_mean:.1}us (n={wp2_iters})"
    );

    // WP-3 Verification & Benchmark: sendMessage with piggybackedEntryAck + O7 pruning
    let recip_p256 = http::random_p256();
    let recip_jwk = http::public_jwk(&recip_p256);
    let recip_dev = http::Device {
        did: fixture.recipient_did.clone(),
        device_id: fixture.recipient_device_id,
        jkt: http::jwk_thumbprint(&recip_jwk),
        signing: recip_p256,
        jwk: recip_jwk,
    };
    http::cache_device_did(&recip_dev).await;
    http::register_read_key(
        recip_dev.device_id,
        &ed25519_dalek::SigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    );
    let recip_ed = EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed);

    let sign_ack =
        |dev_id: Uuid, key_id: &str, ed: &EdSigningKey, up_to_seq: i64| -> serde_json::Value {
            use ed25519_dalek::Signer as _;
            #[derive(serde::Serialize)]
            struct AckPayload<'a> {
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
            let signed_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let cbor = serde_ipld_dagcbor::to_vec(&AckPayload {
                key_id,
                up_to_seq,
                signed_at: &signed_at,
                generation: 0,
                actor_device_id: dev_id.to_string(),
                auth_generation: 1,
                conversation_id: fixture.conversation_id.to_string(),
            })
            .unwrap();
            let mut transcript = b"CATBIRD-CHAT-ACK-ENTRIES\0".to_vec();
            transcript.extend_from_slice(&cbor);
            let sig = ed.sign(&transcript);
            json!({
                "$type": "blue.catbird.chat.defs#piggybackedEntryAck",
                "conversationId": fixture.conversation_id,
                "generation": 0,
                "actorDeviceId": dev_id,
                "keyId": key_id,
                "authGeneration": 1,
                "upToSeq": up_to_seq,
                "signedAt": signed_at,
                "signature": { "$bytes": STANDARD.encode(sig.to_bytes()) }
            })
        };

    // Recipient ACKs through seq 10 first.
    let recip_ack_10 = sign_ack(
        fixture.recipient_device_id,
        &fixture.recipient_key_id,
        &recip_ed,
        10,
    );
    let mut recip_ack_clean = recip_ack_10.clone();
    recip_ack_clean.as_object_mut().unwrap().remove("$type");
    let (ack_st, ack_out) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &recip_dev,
            "blue.catbird.chat.acknowledgeEntries",
            serde_json::to_vec(&recip_ack_clean).unwrap(),
        ),
    )
    .await;
    assert_eq!(ack_st, axum::http::StatusCode::OK, "recip ack: {ack_out}");
    assert_eq!(ack_out["acknowledgedSeq"], 10);

    // 3a. Fresh entries (< 72h O7 floor): WP-3 piggybacked ACK records `acknowledgedSeq: 5`
    // while strictly honoring the 72-hour retention floor (`prunedCount == 0`).
    let msg_id_fresh = Uuid::new_v4();
    let mut body_fresh = template_body.clone();
    body_fresh["messageId"] = json!(msg_id_fresh.to_string());
    body_fresh["sendCounter"] = json!(36_u64);
    body_fresh["signedAt"] = json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    body_fresh["aad"]["messageId"] = json!(STANDARD.encode(msg_id_fresh.as_bytes()));
    let signed_fresh = sign_mutation_json_for_test(&body_fresh, &sender_ed).unwrap();
    let sender_ack_5 = sign_ack(
        fixture.sender_device_id,
        &fixture.sender_key_id,
        &sender_ed,
        5,
    );
    let (fresh_st, fresh_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({
                "signedRequest": signed_fresh,
                "acknowledge": sender_ack_5,
            }))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        fresh_st,
        axum::http::StatusCode::OK,
        "fresh WP-3: {fresh_resp}"
    );
    assert_eq!(fresh_resp["acknowledgedSeq"], 5);
    assert_eq!(
        fresh_resp["prunedCount"], 0,
        "WP-3 must preserve the 72-hour O7 floor on fresh entries"
    );

    // 3b. Age entries `seq <= 10` past the 72-hour O7 floor (matching entry_payload_pruning_and_contiguity.rs),
    // then send WP-3 `sendMessage` with piggybacked ACK `10` -> prunes in the SAME 1-RTT SQL transaction!
    let mut age_tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *age_tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.entries SET received_at = clock_timestamp() - INTERVAL '73 hours' \
          WHERE conversation_id = $1 AND seq <= 10 \
            AND entry_kind = 'blue.catbird.chat.defs#applicationEntry'",
    )
    .bind(fixture.conversation_id)
    .execute(&mut *age_tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE chat.message_sends send \
            SET received_at = entry.received_at \
           FROM chat.entries entry \
          WHERE entry.conversation_id = $1 AND entry.seq <= 10 \
            AND entry.entry_kind = 'blue.catbird.chat.defs#applicationEntry' \
            AND send.conversation_id = entry.conversation_id \
            AND send.message_id = entry.message_id",
    )
    .bind(fixture.conversation_id)
    .execute(&mut *age_tx)
    .await
    .unwrap();
    age_tx.commit().await.unwrap();

    let msg_id_wp3 = Uuid::new_v4();
    let mut body_wp3 = template_body.clone();
    body_wp3["messageId"] = json!(msg_id_wp3.to_string());
    body_wp3["sendCounter"] = json!(37_u64);
    body_wp3["signedAt"] = json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    body_wp3["aad"]["messageId"] = json!(STANDARD.encode(msg_id_wp3.as_bytes()));
    let signed_wp3 = sign_mutation_json_for_test(&body_wp3, &sender_ed).unwrap();
    let sender_ack_10 = sign_ack(
        fixture.sender_device_id,
        &fixture.sender_key_id,
        &sender_ed,
        10,
    );
    let wp3_payload = serde_json::to_vec(&json!({
        "signedRequest": signed_wp3,
        "acknowledge": sender_ack_10,
    }))
    .unwrap();
    let t_wp3 = Instant::now();
    let (wp3_status, wp3_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.sendMessage",
            wp3_payload.clone(),
        ),
    )
    .await;
    let wp3_us = t_wp3.elapsed().as_nanos() as f64 / 1_000.0;
    assert_eq!(
        wp3_status,
        axum::http::StatusCode::OK,
        "WP-3 sendMessage failed: {wp3_resp}"
    );
    assert_eq!(wp3_resp["acknowledgedSeq"], 10);
    assert!(
        wp3_resp["prunedCount"].as_u64().unwrap_or(0) >= 1,
        "WP-3 piggybacked ack must prune mutually acknowledged aged entries in same RTT: {wp3_resp}"
    );
    println!("[BENCH mls-ds::WP3 sendMessage+piggybackedAck+prune (1-RTT)] elapsed={wp3_us:.1}us");

    // Verify idempotent replay of the exact same WP-3 sendMessage succeeds cleanly
    let (replay_status, replay_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(&sender_dev, "blue.catbird.chat.sendMessage", wp3_payload),
    )
    .await;
    assert_eq!(replay_status, axum::http::StatusCode::OK);
    assert_eq!(replay_resp["entry"]["seq"], wp3_resp["entry"]["seq"]);
    assert_eq!(replay_resp["acknowledgedSeq"], 10);

    // The accepted message remains replayable when the separately signed ACK
    // names a sequence this server has not yet recorded.
    let future_ack = sign_ack(
        fixture.sender_device_id,
        &fixture.sender_key_id,
        &sender_ed,
        wp3_resp["entry"]["seq"].as_i64().unwrap() + 1,
    );
    let (status, replay) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": signed_wp3, "acknowledge": future_ack }))
                .unwrap(),
        ),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_eq!(replay["entry"], wp3_resp["entry"]);
    assert_eq!(replay["sequencerReceipt"], wp3_resp["sequencerReceipt"]);
    assert!(replay.get("acknowledgedSeq").is_none());
    assert!(replay.get("prunedCount").is_none());

    // WP-1 Verification: `chat.events` holds zero ciphertext while `subscribeEvents`
    // hydrates inline `entry` on unpruned `<= 32 KiB` messages and omits `entry` on pruned seqs!
    let recip_read_ed = EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed);
    let (inv_status, inv_resp) = http::send(
        router.clone(),
        http::signed_get_request(
            &recip_dev,
            &recip_read_ed,
            "blue.catbird.chat.getConversations",
            &format!("actorDeviceId={}&limit=50", fixture.recipient_device_id),
        ),
    )
    .await;
    assert_eq!(
        inv_status,
        axum::http::StatusCode::OK,
        "getConversations: {inv_resp}"
    );
    let raw_events: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT payload_bytes FROM chat.events WHERE event_kind = 'messageAvailable' ORDER BY event_position DESC LIMIT 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let latest_raw = String::from_utf8(raw_events[0].clone()).unwrap();
    assert!(
        !latest_raw.contains("signedRequest"),
        "chat.events.payload_bytes must never retain ciphertext (O7/I14): {latest_raw}"
    );

    // Live WebSocket WP-1 0-RTT Push Verification:
    // Complete the 3-stream inventory barrier (conversations + welcomes + recovery inbox),
    // mint a real one-use subscription ticket, connect WebSocket, send message #37,
    // and verify the binary event frame carries inline `entry` (`seq` + `signedRequest`).
    let inv_session_id = inv_resp["inventorySessionId"].as_str().unwrap();
    let event_cursor = inv_resp["snapshotEventCursor"].as_str().unwrap();
    for inv_endpoint in [
        "blue.catbird.chat.getPendingWelcomes",
        "blue.catbird.chat.getLeafRecoveryInbox",
    ] {
        let (st, resp) = http::send(
            router.clone(),
            http::signed_get_request(
                &recip_dev,
                &recip_read_ed,
                inv_endpoint,
                &format!(
                    "actorDeviceId={}&inventorySessionId={inv_session_id}&limit=50",
                    fixture.recipient_device_id
                ),
            ),
        )
        .await;
        assert_eq!(st, axum::http::StatusCode::OK, "{inv_endpoint}: {resp}");
        assert_eq!(resp["hasMore"], false);
    }
    let ticket_body = serde_json::to_vec(&json!({
        "actorDeviceId": fixture.recipient_device_id,
        "inventorySessionId": inv_session_id,
        "eventCursor": event_cursor,
    }))
    .unwrap();
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_router = router.clone();
    let ws_server = tokio::spawn(async move {
        axum::serve(ws_listener, ws_router).await.unwrap();
    });

    let connect = || async {
        let (t_st, t_resp) = http::send(
            router.clone(),
            http::unsigned_json_request(
                &recip_dev,
                "blue.catbird.chat.getSubscriptionTicket",
                ticket_body.clone(),
            ),
        )
        .await;
        assert_eq!(t_st, axum::http::StatusCode::OK, "ticket: {t_resp}");
        let ticket_str = t_resp["ticket"].as_str().unwrap();

        let ws_url = format!(
            "ws://{ws_addr}/xrpc/blue.catbird.chat.subscribeEvents?ticket={ticket_str}&cursor={event_cursor}"
        );
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect subscribeEvents WS");

        ws_stream
    };
    let mut ws_stream = connect().await;

    let msg_id_wp1 = Uuid::new_v4();
    let mut body_wp1 = template_body.clone();
    body_wp1["messageId"] = json!(msg_id_wp1.to_string());
    body_wp1["sendCounter"] = json!(38_u64);
    body_wp1["signedAt"] = json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    body_wp1["aad"]["messageId"] = json!(STANDARD.encode(msg_id_wp1.as_bytes()));
    let signed_wp1 = sign_mutation_json_for_test(&body_wp1, &sender_ed).unwrap();
    let (wp1_st, wp1_send_resp) = http::send(
        router.clone(),
        http::unsigned_json_request(
            &sender_dev,
            "blue.catbird.chat.sendMessage",
            serde_json::to_vec(&json!({ "signedRequest": signed_wp1 })).unwrap(),
        ),
    )
    .await;
    assert_eq!(wp1_st, axum::http::StatusCode::OK);
    let expected_wp1_seq = wp1_send_resp["entry"]["seq"].as_i64().unwrap();

    let (ws_frame, cursor) = next_message_available(&mut ws_stream, expected_wp1_seq).await;
    let inline_entry = ws_frame
        .entry
        .expect("WP-1 messageAvailableEvent <= 32KiB must carry inline ApplicationEntry");
    assert_eq!(inline_entry.seq, expected_wp1_seq);
    assert_eq!(
        inline_entry.conversation_id.as_ref(),
        fixture.conversation_id.to_string()
    );
    ws_stream.close(None).await.unwrap();

    // Replay the same receipt with the current entry-read authority withheld.
    sqlx::query(
        "INSERT INTO federation_sync_state
         (convo_id, sequencer_ds_did, status, quarantined_at, quarantine_reason, first_mismatch_seq)
         VALUES ($1, $2, 'quarantined', now(), 'prefix_mismatch', 1)",
    )
    .bind(fixture.conversation_id.to_string())
    .bind("did:web:chat.catbird.blue")
    .execute(&pool)
    .await
    .unwrap();
    let mut replay = connect().await;
    let (notice, replay_cursor) = next_message_available(&mut replay, expected_wp1_seq).await;
    assert_eq!(replay_cursor, cursor);
    assert!(notice.entry.is_none());
    assert!(notice.sequencer_receipt.is_none());
    ws_server.abort();
}

async fn next_message_available(
    ws_stream: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    expected_seq: i64,
) -> (
    catbird_server::blue_catbird::chat::MessageAvailableEvent,
    String,
) {
    use futures::StreamExt as _;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(msg)) = ws_stream.next().await {
            if let tokio_tungstenite::tungstenite::Message::Binary(bin) = msg {
                let decoded = petrel_core::subscription::decode_subscription_frame::<
                    catbird_server::blue_catbird::chat::subscribe_events::SubscribeEvents,
                >(&bin)
                .expect("decode ATProto subscription frame");
                if let petrel_core::subscription::DecodedSubscriptionFrame::Message {
                    message: catbird_server::blue_catbird::chat::SubscriptionMessage::EventEnvelope(env),
                    ..
                } = decoded
                {
                    if let catbird_server::blue_catbird::chat::ProtocolEventPayload::MessageAvailableEvent(
                        ev,
                    ) = env.payload
                    {
                        if ev.seq == expected_seq {
                            return (*ev, env.cursor.to_string());
                        }
                    }
                }
            }
        }
        panic!("WebSocket closed before delivering WP-1 messageAvailableEvent");
    })
    .await
    .expect("timed out waiting for WP-1 messageAvailableEvent")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_mls_ds_space_read_relay_keepalive() {
    use axum::{routing::get, Router};
    use catbird_server::federation::space_read_relay::{
        register_test_space_relay_target, relay_space_read_with_headers,
    };

    let target_did = "did:web:bench-space-writer.example";
    let blob_bytes = std::sync::Arc::new(vec![0xABu8; 65_536]);
    let upstream_router = Router::new().route(
        "/xrpc/com.atproto.space.getBlob",
        get({
            let blob = std::sync::Arc::clone(&blob_bytes);
            move || {
                let body = (*blob).clone();
                async move {
                    (
                        axum::http::StatusCode::OK,
                        [
                            ("content-type", "application/octet-stream"),
                            ("atproto-space-mac", "mac-v1"),
                            ("atproto-space-commit", "commit-v1"),
                            ("atproto-space-record", "record-v1"),
                            (
                                "signature-input",
                                "sig1=(\"atproto-space-commit\");created=1700000000",
                            ),
                            ("signature", "sig1=:YWJj:"),
                            ("vary", "Accept-Signature"),
                        ],
                        body,
                    )
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    register_test_space_relay_target(target_did, &base_url);
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream_router).await.unwrap();
    });

    for _ in 0..5 {
        let out = relay_space_read_with_headers(
            target_did,
            "com.atproto.space.getBlob",
            Some("space=at%3Aspace%2Fdid%3Aweb%3Abench-space-writer.example%2Fblue.catbird.labyrinth.conversation%2Fc-0&cid=bafkreia"),
            "cred-jwt",
            target_did,
            Some("hmac-sha256"),
            Some("sig1=(\"atproto-space-commit\")"),
            "sig1=(\"@method\")",
            "sig1=:YWJj:",
        )
        .await
        .unwrap();
        assert_eq!(out.status, 200);
        assert_eq!(out.body.len(), 65_536);
        assert_eq!(out.space_mac.as_deref(), Some("mac-v1"));
        assert_eq!(out.space_commit.as_deref(), Some("commit-v1"));
    }

    let iters = 60usize;
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let out = relay_space_read_with_headers(
            target_did,
            "com.atproto.space.getBlob",
            Some("space=at%3Aspace%2Fdid%3Aweb%3Abench-space-writer.example%2Fblue.catbird.labyrinth.conversation%2Fc-0&cid=bafkreia"),
            "cred-jwt",
            target_did,
            Some("hmac-sha256"),
            Some("sig1=(\"atproto-space-commit\")"),
            "sig1=(\"@method\")",
            "sig1=:YWJj:",
        )
        .await
        .unwrap();
        assert_eq!(out.status, 200);
        samples.push(t0.elapsed().as_nanos() as f64 / 1_000.0);
    }
    server.abort();
    let (p50, p95, mean) = percentiles_us(&mut samples);
    println!(
        "[BENCH mls-ds::relaySpaceRead 64KiB-blob keepalive] p50={p50:.1}us p95={p95:.1}us mean={mean:.1}us (n={iters})"
    );
}
