//! Workstream C P0 + P1 server resilience regression tests:
//!
//! - P1-3: Dedicated per-conversation cooldown, per-conversation rolling window,
//!   and per-actor rolling window rate limits on `blue.catbird.chat.activateReset`,
//!   returning HTTP `429 Too Many Requests` + `Retry-After` + `RateLimited`,
//!   preserving idempotent replays, and continuing to reject non-admin members
//!   (`403 AdminRequired`) and non-members (`403 NotMember`) without burning quota.
//! - P0-2: Immutability of pinned `(pair_coordinator_did, direct_low_home_ds,
//!   direct_high_home_ds)` on `chat.generations` and carry-forward across
//!   `activateReset` generation bumps.

mod common;

use std::sync::Arc;

use axum::http::{header::RETRY_AFTER, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_server::{
    chat_protocol::{
        repository::reset::ActivateResetRateLimit,
        test_support::{
            seed_clean_slate_application_fixture, sign_direct_reset_activation_for_test,
            sign_group_creation_for_test, sign_mutation_json_for_test,
            sign_reset_activation_for_test,
        },
    },
    sim_hooks::{scope_ds_clock, ManualDsClock},
};
use chrono::{Duration, SecondsFormat, Utc};
use common::http_acceptance as http;
use ed25519_dalek::SigningKey as EdSigningKey;
use serde_json::{json, Value};
use tower_util::ServiceExt as _;
use uuid::Uuid;

fn fixture_device(did: &str, device_id: Uuid) -> http::Device {
    let signing = http::random_p256();
    let jwk = http::public_jwk(&signing);
    http::Device {
        did: did.to_owned(),
        device_id,
        jkt: http::jwk_thumbprint(&jwk),
        jwk,
        signing,
    }
}

async fn send_with_headers(
    router: axum::Router,
    request: axum::http::Request<axum::body::Body>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let response = router.oneshot(request).await.expect("response");
    let status = response.status();
    let retry_after = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, retry_after, bytes.to_vec())
}

async fn current_prior_and_participants(
    pool: &catbird_server::storage::DbPool,
    conversation_id: Uuid,
) -> (Value, Value, i64) {
    let (
        generation,
        state_version,
        group_id,
        epoch,
        group_context_hash,
        confirmation_tag,
        next_seq,
    ): (i64, i64, Vec<u8>, i64, Vec<u8>, Vec<u8>, i64) = sqlx::query_as(
        "SELECT c.current_generation, c.current_state_version, \
                s.group_id, s.epoch, s.group_context_hash, s.confirmation_tag, \
                c.next_entry_seq \
           FROM chat.conversations c \
           JOIN chat.generation_states s \
             ON s.conversation_id = c.conversation_id \
            AND s.generation = c.current_generation \
            AND s.state_version = c.current_state_version \
          WHERE c.conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_one(pool)
    .await
    .expect("load current conversation prior");

    let prior = json!({
        "conversationId": conversation_id,
        "generation": generation,
        "stateVersion": state_version,
        "groupId": STANDARD.encode(group_id),
        "epoch": epoch,
        "groupContextHash": STANDARD.encode(group_context_hash),
        "confirmationTag": STANDARD.encode(confirmation_tag),
        "lifecycle": "active",
    });

    let participant_rows: Vec<(String, String, String, Option<Uuid>, String, Uuid)> =
        sqlx::query_as(
            "SELECT user_did, status, role, invitation_transition_id, created_by_did, \
                    created_by_device_id \
               FROM chat.participants \
              WHERE conversation_id = $1 AND current_membership \
              ORDER BY convert_to(user_did, 'UTF8')",
        )
        .bind(conversation_id)
        .fetch_all(pool)
        .await
        .expect("load current participants");

    let participants = participant_rows
        .into_iter()
        .map(
            |(
                user_did,
                status,
                role,
                invitation_transition_id,
                invited_by_did,
                invited_by_device_id,
            )| {
                let mut participant = json!({"userDid": user_did, "status": status, "role": role});
                if let Some(invitation_transition_id) = invitation_transition_id {
                    participant["invitationProvenance"] = json!({
                        "invitationTransitionId": invitation_transition_id,
                        "invitedByDid": invited_by_did,
                        "invitedByDeviceId": invited_by_device_id,
                    });
                }
                participant
            },
        )
        .collect::<Vec<_>>();

    (prior, json!(participants), next_seq)
}

async fn submit_request_reset(
    router: &axum::Router,
    actor: &http::Device,
    actor_key_id: &str,
    actor_seed: [u8; 32],
    prior: &Value,
) -> (Uuid, StatusCode, Value) {
    let reset_request_id = Uuid::new_v4();
    let req_body = sign_mutation_json_for_test(
        &json!({
            "$type": "blue.catbird.chat.defs#resetRequestBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
            "resetRequestId": reset_request_id,
            "idempotencyKey": reset_request_id,
            "actorDid": actor.did,
            "actorDeviceId": actor.device_id,
            "keyId": actor_key_id,
            "authGeneration": 1,
            "prior": prior,
            "reason": "manualRecovery",
            "signedAt": catbird_server::sim_hooks::current_utc()
                .to_rfc3339_opts(SecondsFormat::Millis, true),
        }),
        &EdSigningKey::from_bytes(&actor_seed),
    )
    .expect("sign resetRequestBody");
    let (status, _, bytes) = send_with_headers(
        router.clone(),
        http::unsigned_json_request(
            actor,
            "blue.catbird.chat.requestReset",
            serde_json::to_vec(&json!({ "signedRequest": req_body })).unwrap(),
        ),
    )
    .await;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (reset_request_id, status, body)
}

#[tokio::test]
async fn p1_3_activate_reset_rate_limit_enforces_cooldown_windows_replay_and_auth_403() {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;

    let clock = Arc::new(ManualDsClock::new(Utc::now() + Duration::seconds(5)));
    let policy = ActivateResetRateLimit {
        convo_cooldown_secs: 60,
        convo_window_max: 2,
        convo_window_secs: 600,
        actor_window_max: 3,
        actor_window_secs: 900,
    };

    let router = {
        let clock_clone = Arc::clone(&clock);
        http::router_for_authenticated_acceptance_with(pool.clone(), move |runtime| {
            runtime
                .with_clock(clock_clone)
                .with_activate_reset_rate_limit(policy)
        })
        .await
    };

    scope_ds_clock(
        Arc::clone(&clock) as Arc<dyn catbird_server::sim_hooks::DsClock>,
        async {
            // Conversation A: group where sender is admin and recipient is non-admin member.
            let convo_a = seed_clean_slate_application_fixture(
                &pool,
                false,
                "did:web:chat.catbird.blue",
                None,
            )
            .await
            .expect("seed convo A");

            let admin = fixture_device(&convo_a.sender_did, convo_a.sender_device_id);
            let member = fixture_device(&convo_a.recipient_did, convo_a.recipient_device_id);
            http::cache_device_did(&admin).await;
            http::cache_device_did(&member).await;

            // Seed an unrelated active outsider device (not a member of convo A).
            let outsider_read = http::seed_read_device(&pool).await;
            let outsider_did = outsider_read.account.did.clone();
            let outsider_device_id = outsider_read.account.device_id;
            let outsider_seed = outsider_read.key.to_bytes();
            let outsider_key_id = catbird_server::chat_protocol::validation::ed25519_key_id(
                &outsider_read.key.verifying_key().to_bytes(),
            )
            .expect("outsider key id")
            .as_str()
            .to_owned();
            let outsider = outsider_read.account;

            // Step 1: Request reset on convo A (gen 0).
            let (prior0, participants, origin_seq0) =
                current_prior_and_participants(&pool, convo_a.conversation_id).await;
            let (req_id_1, st, body) = submit_request_reset(
                &router,
                &admin,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
                &prior0,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "requestReset 1: {body}");

            // Step 2: Non-admin member MUST be rejected with 403 AdminRequired and NOT consume quota.
            let member_act = sign_reset_activation_for_test(
                req_id_1,
                &prior0,
                participants.clone(),
                (origin_seq0 + 1) as u64,
                &convo_a.recipient_did,
                convo_a.recipient_device_id,
                &convo_a.recipient_key_id,
                convo_a.recipient_ed25519_seed,
            )
            .expect("sign member activation");
            let (st, retry, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &member,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": member_act })).unwrap(),
                ),
            )
            .await;
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(st, StatusCode::FORBIDDEN, "non-admin status: {body}");
            assert_eq!(body["error"], "AdminRequired", "{body}");
            assert!(retry.is_none());

            // Step 3: Non-member outsider MUST be rejected with 403 NotMember and NOT consume quota.
            let outsider_act = sign_reset_activation_for_test(
                req_id_1,
                &prior0,
                participants.clone(),
                (origin_seq0 + 1) as u64,
                &outsider_did,
                outsider_device_id,
                &outsider_key_id,
                outsider_seed,
            )
            .expect("sign outsider activation");
            let (st, retry, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &outsider,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": outsider_act })).unwrap(),
                ),
            )
            .await;
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(st, StatusCode::FORBIDDEN, "outsider status: {body}");
            assert_eq!(body["error"], "NotMember", "{body}");
            assert!(retry.is_none());

            // Step 4: Admin activates reset #1 (gen 0 -> gen 1) -> 200 OK.
            let (_, _, origin_seq_act1) =
                current_prior_and_participants(&pool, convo_a.conversation_id).await;
            let act1 = sign_reset_activation_for_test(
                req_id_1,
                &prior0,
                participants.clone(),
                origin_seq_act1 as u64,
                &convo_a.sender_did,
                convo_a.sender_device_id,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
            )
            .expect("sign admin activation 1");
            let act1_bytes = serde_json::to_vec(&json!({ "signedRequest": act1 })).unwrap();
            let (st, retry, act1_resp) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &admin,
                    "blue.catbird.chat.activateReset",
                    act1_bytes.clone(),
                ),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "activateReset 1: {}",
                String::from_utf8_lossy(&act1_resp)
            );
            assert!(retry.is_none());

            // Step 5: Exact idempotent replay inside cooldown MUST still return 200 OK with identical bytes.
            clock.advance(Duration::seconds(5));
            let (st, retry, replay_resp) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(&admin, "blue.catbird.chat.activateReset", act1_bytes),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "replay inside cooldown must succeed");
            assert!(retry.is_none());
            assert_eq!(replay_resp, act1_resp);

            // Step 6: Second reset attempt inside 60s cooldown (at +10s) MUST return 429 + Retry-After: 50.
            clock.advance(Duration::seconds(5));
            let (prior1, participants1, _) =
                current_prior_and_participants(&pool, convo_a.conversation_id).await;
            assert_eq!(prior1["generation"], 1);
            let (req_id_2, st, body) = submit_request_reset(
                &router,
                &admin,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
                &prior1,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "requestReset 2: {body}");

            let (_, _, origin_seq_act2) =
                current_prior_and_participants(&pool, convo_a.conversation_id).await;
            let act2_early = sign_reset_activation_for_test(
                req_id_2,
                &prior1,
                participants1.clone(),
                origin_seq_act2 as u64,
                &convo_a.sender_did,
                convo_a.sender_device_id,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
            )
            .expect("sign admin activation 2 early");
            let (st, retry, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &admin,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": act2_early })).unwrap(),
                ),
            )
            .await;
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "cooldown 429: {body}");
            assert_eq!(body["error"], "RateLimited", "{body}");
            assert_eq!(retry.as_deref(), Some("50"), "expected Retry-After=50");

            let gen_after_cooldown_reject: i64 = sqlx::query_scalar(
                "SELECT current_generation FROM chat.conversations WHERE conversation_id = $1",
            )
            .bind(convo_a.conversation_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(gen_after_cooldown_reject, 1);

            // Step 7: Advance past cooldown (total +61s since act1) -> activation #2 succeeds (gen 1 -> 2).
            clock.advance(Duration::seconds(51));
            let act2_ok = sign_reset_activation_for_test(
                req_id_2,
                &prior1,
                participants1.clone(),
                origin_seq_act2 as u64,
                &convo_a.sender_did,
                convo_a.sender_device_id,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
            )
            .expect("sign admin activation 2");
            let (st, retry, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &admin,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": act2_ok })).unwrap(),
                ),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "activateReset 2 after cooldown: {}",
                String::from_utf8_lossy(&bytes)
            );
            assert!(retry.is_none());

            // Step 8: Advance past cooldown (+64s -> total +125s since act1), still inside 600s convo
            // window (max 2). Third activation on convo A MUST return 429 with Retry-After=475.
            clock.advance(Duration::seconds(64));
            let (prior2, participants2, _) =
                current_prior_and_participants(&pool, convo_a.conversation_id).await;
            assert_eq!(prior2["generation"], 2);
            let (req_id_3, st, body) = submit_request_reset(
                &router,
                &admin,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
                &prior2,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "requestReset 3: {body}");

            let (_, _, origin_seq_act3) =
                current_prior_and_participants(&pool, convo_a.conversation_id).await;
            let act3_window = sign_reset_activation_for_test(
                req_id_3,
                &prior2,
                participants2,
                origin_seq_act3 as u64,
                &convo_a.sender_did,
                convo_a.sender_device_id,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
            )
            .expect("sign admin activation 3");
            let (st, retry, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &admin,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": act3_window })).unwrap(),
                ),
            )
            .await;
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "convo window 429: {body}"
            );
            assert_eq!(body["error"], "RateLimited", "{body}");
            assert_eq!(retry.as_deref(), Some("475"), "expected Retry-After=475");

            // Step 9: Per-actor rolling window cap across separate conversations (max 3 per 900s).
            // Admin already has 2 resets on convo A. Create two fresh group conversations B and C
            // owned by the SAME admin via the real `createConversation` endpoint: the 3rd total
            // reset (on convo B) succeeds, while the 4th (on brand-new convo C) is rejected with 429!
            let convo_b_id = Uuid::new_v4();
            let convo_c_id = Uuid::new_v4();
            for cid in [convo_b_id, convo_c_id] {
                let create = sign_group_creation_for_test(
                    cid,
                    &convo_a.sender_did,
                    convo_a.sender_device_id,
                    &convo_a.sender_key_id,
                    convo_a.sender_ed25519_seed,
                )
                .expect("sign createConversation");
                let (st, _, bytes) = send_with_headers(
                    router.clone(),
                    http::unsigned_json_request(
                        &admin,
                        "blue.catbird.chat.createConversation",
                        serde_json::to_vec(&json!({ "signedRequest": create })).unwrap(),
                    ),
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::OK,
                    "createConversation {cid}: {}",
                    String::from_utf8_lossy(&bytes)
                );
            }

            // Convo B reset #1 succeeds -> brings admin's actor-window count to 3/3.
            let (prior_b, participants_b, _) =
                current_prior_and_participants(&pool, convo_b_id).await;
            let (req_b, st, body) = submit_request_reset(
                &router,
                &admin,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
                &prior_b,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "requestReset B: {body}");
            let (_, _, origin_seq_b) = current_prior_and_participants(&pool, convo_b_id).await;
            let act_b = sign_reset_activation_for_test(
                req_b,
                &prior_b,
                participants_b,
                origin_seq_b as u64,
                &convo_a.sender_did,
                convo_a.sender_device_id,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
            )
            .expect("sign admin activation B");
            let (st, _, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &admin,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": act_b })).unwrap(),
                ),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "activateReset B (3rd total for actor): {}",
                String::from_utf8_lossy(&bytes)
            );

            // Convo C is fresh (0 prior resets), but admin already has 3 resets in the 900s actor window.
            let (prior_c, participants_c, _) =
                current_prior_and_participants(&pool, convo_c_id).await;
            let (req_c, st, body) = submit_request_reset(
                &router,
                &admin,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
                &prior_c,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "requestReset C: {body}");
            let (_, _, origin_seq_c) = current_prior_and_participants(&pool, convo_c_id).await;
            let act_c = sign_reset_activation_for_test(
                req_c,
                &prior_c,
                participants_c,
                origin_seq_c as u64,
                &convo_a.sender_did,
                convo_a.sender_device_id,
                &convo_a.sender_key_id,
                convo_a.sender_ed25519_seed,
            )
            .expect("sign admin activation C");
            let (st, retry, bytes) = send_with_headers(
                router.clone(),
                http::unsigned_json_request(
                    &admin,
                    "blue.catbird.chat.activateReset",
                    serde_json::to_vec(&json!({ "signedRequest": act_c })).unwrap(),
                ),
            )
            .await;
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "actor window 429 on fresh convo C: {body}"
            );
            assert_eq!(body["error"], "RateLimited", "{body}");
            let retry_secs: u64 = retry
                .as_deref()
                .expect("Retry-After header present")
                .parse()
                .expect("numeric Retry-After");
            assert!(retry_secs > 0, "Retry-After must be positive");
        },
    )
    .await;
}

#[tokio::test]
async fn p0_2_direct_generation_pair_pinning_is_immutable_and_preserved_across_activate_reset() {
    std::env::set_var("SERVICE_DID", "did:web:chat.catbird.blue");
    std::env::set_var("SELF_ENDPOINT", "https://chat.catbird.blue");

    let db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let pool = db.connect(4).await;
    http::ensure_fence(&pool).await;

    let fixture =
        seed_clean_slate_application_fixture(&pool, true, "did:web:chat.catbird.blue", None)
            .await
            .expect("seed direct conversation fixture");

    let actor = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    http::cache_device_did(&actor).await;
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;

    // Pin distinct federated pair homes on generation 0 (as genesis C33 publication writes):
    // coordinator = did:web:chat.catbird.blue, low party = did:web:peer-home.example.com,
    // high party = did:web:chat.catbird.blue.
    let expected_pin = (
        Some("did:web:chat.catbird.blue".to_owned()),
        Some("did:web:peer-home.example.com".to_owned()),
        Some("did:web:chat.catbird.blue".to_owned()),
    );
    sqlx::query("ALTER TABLE chat.generations DISABLE TRIGGER generations_identity_immutable")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.generations \
            SET pair_coordinator_did = $2, \
                direct_low_home_ds = $3, \
                direct_high_home_ds = $4 \
          WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .bind(expected_pin.0.as_deref())
    .bind(expected_pin.1.as_deref())
    .bind(expected_pin.2.as_deref())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE chat.generations ENABLE TRIGGER generations_identity_immutable")
        .execute(&pool)
        .await
        .unwrap();

    let gen0_pin: (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT pair_coordinator_did, direct_low_home_ds, direct_high_home_ds \
           FROM chat.generations \
          WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(gen0_pin, expected_pin);

    // Immutability trigger rejects updating any pinned routing column on generation 0.
    let update_err = sqlx::query(
        "UPDATE chat.generations \
            SET pair_coordinator_did = 'did:web:other.example.com' \
          WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(fixture.conversation_id)
    .execute(&pool)
    .await
    .expect_err("generations_identity_immutable must block updating pair_coordinator_did");
    assert!(
        update_err.to_string().contains("immutable"),
        "unexpected trigger error: {update_err}"
    );

    // Trigger an `activateReset` (gen 0 -> gen 1) and verify generation 1 carries forward the pin!
    let (prior0, participants, _) =
        current_prior_and_participants(&pool, fixture.conversation_id).await;
    let (req_id, st, body) = submit_request_reset(
        &router,
        &actor,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        &prior0,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "direct requestReset: {body}");

    let (_, _, origin_seq) = current_prior_and_participants(&pool, fixture.conversation_id).await;
    let activation = sign_direct_reset_activation_for_test(
        req_id,
        &prior0,
        participants,
        origin_seq as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
    )
    .expect("sign direct activateReset");
    let (st, _, bytes) = send_with_headers(
        router,
        http::unsigned_json_request(
            &actor,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": activation })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "direct activateReset: {}",
        String::from_utf8_lossy(&bytes)
    );

    let gen1_pin: (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT pair_coordinator_did, direct_low_home_ds, direct_high_home_ds \
           FROM chat.generations \
          WHERE conversation_id = $1 AND generation = 1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        gen1_pin, gen0_pin,
        "successor generation after activateReset must preserve pinned pair routing"
    );
}
