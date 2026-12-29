//! Workstream C P0 + P1 + P2-5a server resilience regression tests:
//!
//! - P1-3: Dedicated per-conversation cooldown, per-conversation rolling window,
//!   and per-actor rolling window rate limits on `blue.catbird.chat.activateReset`,
//!   returning HTTP `429 Too Many Requests` + `Retry-After` + `RateLimited`,
//!   preserving idempotent replays, and continuing to reject non-admin members
//!   (`403 AdminRequired`) and non-members (`403 NotMember`) without burning quota.
//! - P0-2: Immutability of pinned `(pair_coordinator_did, direct_low_home_ds,
//!   direct_high_home_ds)` on `chat.generations` and carry-forward across
//!   `activateReset` generation bumps.
//! - P2-5a: Admin-signed `generation + 1` sequencer migration via `newSequencerDid`
//!   and `newSequencerTerm`: dead-sequencer local takeover on target DS (`beta.ds`),
//!   1:1 direct pair-coordinator repinning, third-member mirror ingestion (`charlie.ds`),
//!   target-DS relay bypassing dead `alpha.ds` (and live old-sequencer handoff),
//!   and fail-closed security negatives with zero DB mutation.

mod common;

use std::{collections::BTreeMap, sync::Arc};

use axum::http::{header::RETRY_AFTER, StatusCode};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_server::{
    auth::{cache_test_did_document, DidDocument, PublicKeyJwk, VerificationMethod},
    chat_protocol::{
        repository::{
            remote_prefix::test_support::test_apply_remote_clean_prefix,
            reset::ActivateResetRateLimit,
        },
        test_support::{
            seed_clean_slate_application_fixture,
            seed_clean_slate_application_fixture_with_sender_home,
            sign_direct_reset_activation_for_test, sign_group_creation_for_test,
            sign_mutation_json_for_test, sign_reset_activation_for_test,
            sign_reset_activation_with_migration_for_test,
        },
        transcript::decode_and_verify_control_entry,
    },
    federation::{
        bootstrap::{
            RemoteDigestAnchor, RemotePrefixApplyOutcome, RemotePrefixBootstrapSelector,
            VerifiedRemotePrefixAdmission,
        },
        group_relay::{
            deliver_group_entry_to_remote_home, group_relay_router, DeliverGroupEntryRequest,
            GroupRelayState,
        },
        outbound::OutboundError,
        receipt::{verify_control_receipt, I13ControlReceiptInput, I13ReceiptSigner},
        reconciliation::{RemoteEvent, StrictCleanRemoteEvent},
        resolver::{build_resolver_http_client, DsResolver, ValidatedRemoteDestination},
    },
    handlers::ds::get_convo_digest::CleanConvoDigestHasher,
    sim_hooks::{scope_ds_clock, ManualDsClock},
};
use chrono::{Duration, SecondsFormat, Utc};
use common::http_acceptance as http;
use ed25519_dalek::SigningKey as EdSigningKey;
use serde_json::{json, Value};
use sqlx::Row as _;
use tokio::net::TcpListener;
use tower::ServiceExt as _;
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

const ALPHA_DS: &str = "did:web:alpha.p2-5a.example.com";
const BETA_DS: &str = "did:web:beta.p2-5a.example.com";
const CHARLIE_DS: &str = "did:web:charlie.p2-5a.example.com";
const EVIL_DS: &str = "did:web:evil.p2-5a.example.com";
const P2_5A_S2S_SECRET: &[u8] = b"workstream-c-p2-5a-s2s-secret";

fn i13_signer_for(
    sequencer_did: &str,
    scalar_byte: u8,
) -> (I13ReceiptSigner, p256::ecdsa::VerifyingKey) {
    let key =
        p256::ecdsa::SigningKey::from_slice(&[scalar_byte; 32]).expect("valid P-256 test scalar");
    let verifying = *key.verifying_key();
    (
        I13ReceiptSigner::new(key, sequencer_did.to_owned()),
        verifying,
    )
}

async fn cache_ds_did_document(did: &str, receipt_key: &p256::ecdsa::VerifyingKey) {
    let mut multikey = vec![0x80, 0x24];
    multikey.extend_from_slice(receipt_key.to_encoded_point(true).as_bytes());
    let public_key_multibase = multibase::encode(multibase::Base::Base58Btc, multikey);
    let point = receipt_key.to_encoded_point(false);
    let jwk: PublicKeyJwk = serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
    }))
    .unwrap();
    cache_test_did_document(DidDocument {
        id: did.to_owned(),
        verification_method: vec![
            VerificationMethod {
                id: format!("{did}#mls-receipt-1"),
                key_type: "Multikey".to_owned(),
                controller: did.to_owned(),
                public_key_multibase: Some(public_key_multibase),
                public_key_jwk: None,
            },
            VerificationMethod {
                id: format!("{did}#atproto"),
                key_type: "JsonWebKey2020".to_owned(),
                controller: did.to_owned(),
                public_key_jwk: Some(jwk),
                public_key_multibase: None,
            },
        ],
        service: None,
    })
    .await;
}

async fn allow_federation_peers(pool: &sqlx::PgPool, peers: &[&str]) {
    for peer in peers {
        sqlx::query(
            "INSERT INTO federation_peers(ds_did, status, trust_score, max_requests_per_minute) \
             VALUES ($1, 'allow', 100, 1000) \
             ON CONFLICT (ds_did) DO UPDATE SET status = 'allow'",
        )
        .bind(peer)
        .execute(pool)
        .await
        .unwrap();
    }
}

async fn mirror_prefix_from_sequencer(
    sequencer: &sqlx::PgPool,
    home: &sqlx::PgPool,
    conversation_id: Uuid,
    sequencer_did: &str,
    expected_len: usize,
    participant_routes: BTreeMap<String, Option<String>>,
) {
    allow_federation_peers(home, &[sequencer_did]).await;
    for table in ["principals", "devices", "device_keys"] {
        let rows: Value = sqlx::query_scalar(&format!(
            "SELECT jsonb_agg(to_jsonb(r)) FROM chat.{table} r"
        ))
        .fetch_one(sequencer)
        .await
        .unwrap();
        sqlx::query(&format!(
            "INSERT INTO chat.{table} SELECT * FROM \
             jsonb_populate_recordset(NULL::chat.{table}, $1) ON CONFLICT DO NOTHING"
        ))
        .bind(rows)
        .execute(home)
        .await
        .unwrap();
    }
    let packages: Value = sqlx::query_scalar(
        "SELECT jsonb_agg(to_jsonb(kp) || jsonb_build_object( \
         'status','available','terminal_transition_id',NULL, \
         'terminal_revocation_id',NULL,'terminal_at',NULL)) \
         FROM chat.key_packages kp",
    )
    .fetch_one(sequencer)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.key_packages \
         SELECT * FROM jsonb_populate_recordset(NULL::chat.key_packages, $1) \
         ON CONFLICT DO NOTHING",
    )
    .bind(packages)
    .execute(home)
    .await
    .unwrap();

    let rows = sqlx::query(
        "SELECT seq, generation, entry_id, entry_kind, accepted_payload_bytes, \
                accepted_payload_sha256, signed_request_bytes, outer_entry_fingerprint, \
                sequencer_receipt_bytes, received_at \
           FROM chat.entries \
          WHERE conversation_id = $1 AND seq <= $2 \
          ORDER BY seq",
    )
    .bind(conversation_id)
    .bind(expected_len as i64)
    .fetch_all(sequencer)
    .await
    .unwrap();
    assert_eq!(rows.len(), expected_len);
    let mut events = Vec::with_capacity(rows.len());
    let mut hasher = CleanConvoDigestHasher::new();
    let mut material_bytes = 0;
    for row in rows {
        let entry_id: Uuid = row.get("entry_id");
        let entry_kind: String = row.get("entry_kind");
        let event = StrictCleanRemoteEvent::try_from(RemoteEvent {
            seq: row.get("seq"),
            epoch: row.get("generation"),
            msg_id: entry_id.to_string(),
            message_type: entry_kind.clone(),
            ciphertext: row.get("accepted_payload_bytes"),
            padded_size: 0,
            created_at: row.get("received_at"),
            entry_id: Some(entry_id.to_string()),
            entry_kind: Some(entry_kind.clone()),
            accepted_payload_sha256: Some(row.get("accepted_payload_sha256")),
            signed_request: Some(row.get("signed_request_bytes")),
            outer_fingerprint: Some(row.get("outer_entry_fingerprint")),
            sequencer_receipt: Some(row.get("sequencer_receipt_bytes")),
            account_deleted_entry: None,
        })
        .unwrap();
        hasher.update_event(
            event.seq(),
            event.generation(),
            event.entry_id(),
            &entry_kind,
            event.accepted_payload_bytes(),
            event.signed_request(),
            event.outer_fingerprint(),
            event.received_at(),
        );
        material_bytes += event.accepted_payload_bytes().len()
            + event.signed_request().len()
            + event.sequencer_receipt().len();
        events.push(event);
    }
    let last = events.last().unwrap();
    let expected_last_seq = last.seq();
    let digest = RemoteDigestAnchor::new_for_test(
        conversation_id,
        sequencer_did.to_owned(),
        0,
        last.seq(),
        events.len() as i64,
        last.generation(),
        hex::decode(hasher.finalize()).unwrap().try_into().unwrap(),
    );
    let dummy_dest = ValidatedRemoteDestination {
        url: "http://127.0.0.1:9".parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        addrs: vec!["127.0.0.1:9".parse().unwrap()],
    };
    let admission = VerifiedRemotePrefixAdmission::new_for_test(
        RemotePrefixBootstrapSelector::new(conversation_id, sequencer_did.to_owned(), 0).unwrap(),
        dummy_dest,
        digest,
        events,
        participant_routes,
        material_bytes,
    );
    let mut tx = home.begin().await.unwrap();
    assert!(matches!(
        test_apply_remote_clean_prefix(&mut tx, admission)
            .await
            .expect("bootstrap clean mirror"),
        RemotePrefixApplyOutcome::Applied { last_seq, .. } if last_seq == expected_last_seq
    ));
    tx.commit().await.unwrap();
}

async fn submit_request_reset_with_migration(
    router: &axum::Router,
    actor: &http::Device,
    actor_key_id: &str,
    actor_seed: [u8; 32],
    prior: &Value,
    new_sequencer_did: Option<&str>,
) -> (Uuid, StatusCode, Vec<u8>, Value, Vec<u8>) {
    let reset_request_id = Uuid::new_v4();
    let mut body_json = json!({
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
    });
    if let Some(target_ds) = new_sequencer_did {
        body_json["newSequencerDid"] = json!(target_ds);
    }
    let signed = sign_mutation_json_for_test(&body_json, &EdSigningKey::from_bytes(&actor_seed))
        .expect("sign resetRequestBody");
    let raw_req = serde_json::to_vec(&json!({ "signedRequest": signed })).unwrap();
    let (status, _, bytes) = send_with_headers(
        router.clone(),
        http::unsigned_json_request(actor, "blue.catbird.chat.requestReset", raw_req.clone()),
    )
    .await;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (reset_request_id, status, bytes, body, raw_req)
}

fn assert_i13_receipt_verifies(
    entry: &Value,
    actor_seed: [u8; 32],
    expected_sequencer_did: &str,
    verifying_key: &p256::ecdsa::VerifyingKey,
) {
    let mut stripped = entry.clone();
    let receipt = stripped
        .as_object_mut()
        .expect("entry object")
        .remove("sequencerReceipt")
        .expect("entry carries sequencerReceipt");
    assert_eq!(receipt["sequencerDid"], expected_sequencer_did);
    let actor_pk = EdSigningKey::from_bytes(&actor_seed)
        .verifying_key()
        .to_bytes();
    let stripped_bytes = serde_json::to_vec(&stripped).unwrap();
    let verified = decode_and_verify_control_entry(&stripped_bytes, &actor_pk)
        .expect("verify outer control entry");
    let input = I13ControlReceiptInput::from_fields(
        verified.conversation_id().as_str(),
        verified.entry_id().as_str(),
        verified.seq(),
        verified.received_at().as_str(),
        verified.mutation().actor_did().as_str(),
        verified.mutation().actor_device_id().as_str(),
        *verified.mutation().request_digest(),
    )
    .expect("receipt input");
    let successor = entry
        .pointer("/signedRequest/body/successor")
        .expect("successor coordinate");
    verify_control_receipt(
        &receipt,
        verifying_key,
        expected_sequencer_did,
        &input,
        successor,
    )
    .expect("I13 receipt must verify under target DS #mls-receipt-1 key");
}

async fn queued_deliveries_for(
    pool: &sqlx::PgPool,
    conversation_id: Uuid,
    target_ds_did: &str,
) -> Vec<DeliverGroupEntryRequest> {
    let payloads: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT payload FROM outbound_queue \
          WHERE convo_id = $1 AND target_ds_did = $2 \
            AND method = 'blue.catbird.mlsDS.deliverGroupEntry' \
          ORDER BY id",
    )
    .bind(conversation_id.to_string())
    .bind(target_ds_did)
    .fetch_all(pool)
    .await
    .unwrap();
    payloads
        .into_iter()
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
        .collect()
}

type ConvoSnapshot = (
    bool,
    Option<String>,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    Vec<(String, i64, i64, String)>,
);

async fn snapshot_convo_state(pool: &sqlx::PgPool, conversation_id: Uuid) -> ConvoSnapshot {
    let (is_remote, seq_ds, seq_term, cur_gen, cur_sv, next_seq): (
        bool,
        Option<String>,
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, sequencer_term, current_generation, \
                current_state_version, next_entry_seq \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_one(pool)
    .await
    .unwrap();
    let entries_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.entries WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let generations_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.generations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let reset_requests_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.reset_requests WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let transport_entries_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.direct_request_transport_entries WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_one(pool)
    .await
    .unwrap();
    let sync_states: Vec<(String, i64, i64, String)> = sqlx::query_as(
        "SELECT sequencer_ds_did, sequencer_term, last_epoch, status \
           FROM federation_sync_state \
          WHERE convo_id = $1 \
          ORDER BY sequencer_ds_did",
    )
    .bind(conversation_id.to_string())
    .fetch_all(pool)
    .await
    .unwrap();
    (
        is_remote,
        seq_ds,
        seq_term,
        cur_gen,
        cur_sv,
        next_seq,
        entries_count,
        generations_count,
        reset_requests_count,
        transport_entries_count,
        sync_states,
    )
}

#[tokio::test]
async fn p2_5a_dead_sequencer_takeover_advances_generation_term_receipt_and_fanout() {
    std::env::set_var("SERVICE_DID", ALPHA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://alpha.p2-5a.example.com");
    catbird_server::federation::open_federation_for_test();

    let alpha_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let beta_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let alpha_pool = alpha_db.connect(4).await;
    let beta_pool = beta_db.connect(4).await;
    http::ensure_fence(&alpha_pool).await;
    http::ensure_fence(&beta_pool).await;

    // Seed genuine 2-home group on alpha.ds (bob = active admin on beta.ds, charlie = active member on charlie.ds).
    let fixture = seed_clean_slate_application_fixture_with_sender_home(
        &alpha_pool,
        false,
        CHARLIE_DS,
        Some([0x91; 32]),
        Some(BETA_DS),
    )
    .await
    .expect("seed alpha group fixture");

    // Mirror onto beta.ds via real remote-prefix bootstrap (leaves historical_bootstrap_last_seq = 3,
    // exercising migration 20261215000002's constraint update during local takeover!).
    mirror_prefix_from_sequencer(
        &alpha_pool,
        &beta_pool,
        fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (fixture.sender_did.clone(), None),
            (fixture.recipient_did.clone(), Some(CHARLIE_DS.to_owned())),
        ]),
    )
    .await;

    // Now alpha.ds is completely dead / unreachable; switch active router to beta.ds.
    std::env::set_var("SERVICE_DID", BETA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://beta.p2-5a.example.com");
    let (beta_signer, beta_verifying) = i13_signer_for(BETA_DS, 0x22);
    cache_ds_did_document(BETA_DS, &beta_verifying).await;

    let bob = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    http::cache_device_did(&bob).await;
    let bob_ed_key = EdSigningKey::from_bytes(&fixture.sender_ed25519_seed);

    let beta_resolver = DsResolver::new(
        beta_pool.clone(),
        build_resolver_http_client(),
        BETA_DS.to_owned(),
        "https://beta.p2-5a.example.com".to_owned(),
        None,
        300,
    )
    .with_destination_resolver_hook(Arc::new(|target| {
        if target == ALPHA_DS {
            Some(Box::pin(async {
                Err(catbird_server::federation::FederationError::DsUnreachable {
                    endpoint: ALPHA_DS.to_owned(),
                    reason: "alpha.ds is dead".to_owned(),
                })
            }))
        } else {
            None
        }
    }));

    let beta_router =
        http::router_for_authenticated_acceptance_with(beta_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(beta_signer)
                .with_resolver(Arc::new(beta_resolver))
        })
        .await;

    // Step 1: Bob submits requestReset(newSequencerDid = BETA_DS) directly on beta.ds.
    let (prior0, participants, _) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;
    let (req_id, st, first_req_bytes, req_body, raw_req) = submit_request_reset_with_migration(
        &beta_router,
        &bob,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        &prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "migration requestReset: {req_body}");
    assert_eq!(req_body["resetRequest"]["newSequencerDid"], BETA_DS);

    let stored_req_target: Option<String> = sqlx::query_scalar(
        "SELECT new_sequencer_did FROM chat.reset_requests WHERE reset_request_id = $1",
    )
    .bind(req_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(stored_req_target.as_deref(), Some(BETA_DS));

    // Exact idempotent replay returns byte-identical 200 OK.
    let (replay_st, _, replay_req_bytes) = send_with_headers(
        beta_router.clone(),
        http::unsigned_json_request(&bob, "blue.catbird.chat.requestReset", raw_req),
    )
    .await;
    assert_eq!(replay_st, StatusCode::OK);
    assert_eq!(replay_req_bytes, first_req_bytes);

    // getConversationState projects pendingResetRequests[0].newSequencerDid == BETA_DS.
    let (state_st, state_val) = http::send(
        beta_router.clone(),
        http::signed_get_request(
            &bob,
            &bob_ed_key,
            "blue.catbird.chat.getConversationState",
            &format!(
                "actorDeviceId={}&conversationId={}",
                bob.device_id, fixture.conversation_id
            ),
        ),
    )
    .await;
    assert_eq!(
        state_st,
        StatusCode::OK,
        "getConversationState: {state_val}"
    );
    assert_eq!(
        state_val["pendingResetRequests"][0]["newSequencerDid"],
        BETA_DS
    );

    // Step 2: Bob submits activateReset(newSequencerDid = BETA_DS, newSequencerTerm = 1).
    let (_, _, origin_seq) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;
    let act_signed = sign_reset_activation_with_migration_for_test(
        "group",
        req_id,
        &prior0,
        participants,
        origin_seq as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .expect("sign migration activateReset");
    let raw_act = serde_json::to_vec(&json!({ "signedRequest": act_signed })).unwrap();
    let (act_st, _, first_act_bytes) = send_with_headers(
        beta_router.clone(),
        http::unsigned_json_request(&bob, "blue.catbird.chat.activateReset", raw_act.clone()),
    )
    .await;
    assert_eq!(
        act_st,
        StatusCode::OK,
        "migration activateReset: {}",
        String::from_utf8_lossy(&first_act_bytes)
    );
    let act_body: Value = serde_json::from_slice(&first_act_bytes).unwrap();

    // Verify beta.ds head flipped cleanly to local sequencer at gen 1, term 1, sv 0.
    let head: (bool, Option<String>, i64, i64, i64) = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, sequencer_term, current_generation, current_state_version \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(head, (false, None, 1, 1, 0));

    let space_authority: String = sqlx::query_scalar(
        "SELECT authority_did FROM chat.conversation_spaces \
          WHERE conversation_id = $1 AND generation = 1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(space_authority, BETA_DS);

    // Verify beta.ds-signed I13 receipt cryptographically.
    assert_i13_receipt_verifies(
        &act_body["entry"],
        fixture.sender_ed25519_seed,
        BETA_DS,
        &beta_verifying,
    );

    // Verify outbound_queue enqueued deliverGroupEntry to CHARLIE_DS with companion resetRequestEntry.
    let deliveries = queued_deliveries_for(&beta_pool, fixture.conversation_id, CHARLIE_DS).await;
    assert_eq!(
        deliveries.len(),
        1,
        "expected exactly 1 migration fanout delivery to charlie.ds"
    );
    assert_eq!(deliveries[0].generation, 1);
    assert_eq!(deliveries[0].entry, act_body["entry"]);
    assert!(
        deliveries[0].migration_reset_request_entry.is_some(),
        "migration fanout must attach companion resetRequestEntry"
    );

    // Idempotent replay of activateReset returns byte-identical 200 OK without duplicating fanout.
    let (replay_st, _, replay_act_bytes) = send_with_headers(
        beta_router.clone(),
        http::unsigned_json_request(&bob, "blue.catbird.chat.activateReset", raw_act),
    )
    .await;
    assert_eq!(replay_st, StatusCode::OK);
    assert_eq!(replay_act_bytes, first_act_bytes);
    assert_eq!(
        queued_deliveries_for(&beta_pool, fixture.conversation_id, CHARLIE_DS)
            .await
            .len(),
        1
    );

    // Step 3: 1:1 direct migration pins pair_coordinator_did = BETA_DS on generation 1 while
    // preserving both participant home DS DIDs and queueing fanout to the remote peer's home DS.
    let direct_fixture = seed_clean_slate_application_fixture(&beta_pool, true, ALPHA_DS, None)
        .await
        .expect("seed direct fixture");
    let direct_actor = fixture_device(&direct_fixture.sender_did, direct_fixture.sender_device_id);
    http::cache_device_did(&direct_actor).await;

    // Configure generation 0 as a remote direct mirror coordinated by ALPHA_DS with pinned homes.
    sqlx::query("ALTER TABLE chat.generations DISABLE TRIGGER generations_identity_immutable")
        .execute(&beta_pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.generations \
            SET pair_coordinator_did = $2, \
                direct_low_home_ds = $2, \
                direct_high_home_ds = $3 \
          WHERE conversation_id = $1 AND generation = 0",
    )
    .bind(direct_fixture.conversation_id)
    .bind(ALPHA_DS)
    .bind(BETA_DS)
    .execute(&beta_pool)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE chat.generations ENABLE TRIGGER generations_identity_immutable")
        .execute(&beta_pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE chat.conversations \
            SET is_remote = TRUE, sequencer_ds = $2, sequencer_term = 0 \
          WHERE conversation_id = $1",
    )
    .bind(direct_fixture.conversation_id)
    .bind(ALPHA_DS)
    .execute(&beta_pool)
    .await
    .unwrap();

    let (d_prior0, d_participants, _) =
        current_prior_and_participants(&beta_pool, direct_fixture.conversation_id).await;
    let (d_req_id, d_req_st, _, d_req_body, _) = submit_request_reset_with_migration(
        &beta_router,
        &direct_actor,
        &direct_fixture.sender_key_id,
        direct_fixture.sender_ed25519_seed,
        &d_prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(
        d_req_st,
        StatusCode::OK,
        "direct migration request: {d_req_body}"
    );

    let (_, _, d_origin_seq) =
        current_prior_and_participants(&beta_pool, direct_fixture.conversation_id).await;
    let d_act = sign_reset_activation_with_migration_for_test(
        "direct",
        d_req_id,
        &d_prior0,
        d_participants,
        d_origin_seq as u64,
        &direct_fixture.sender_did,
        direct_fixture.sender_device_id,
        &direct_fixture.sender_key_id,
        direct_fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .expect("sign direct migration activateReset");
    let (d_act_st, _, d_act_bytes) = send_with_headers(
        beta_router,
        http::unsigned_json_request(
            &direct_actor,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": d_act })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        d_act_st,
        StatusCode::OK,
        "direct migration activateReset: {}",
        String::from_utf8_lossy(&d_act_bytes)
    );

    let d_gen1_pin: (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT pair_coordinator_did, direct_low_home_ds, direct_high_home_ds \
           FROM chat.generations \
          WHERE conversation_id = $1 AND generation = 1",
    )
    .bind(direct_fixture.conversation_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(
        d_gen1_pin,
        (
            Some(BETA_DS.to_owned()),
            Some(ALPHA_DS.to_owned()),
            Some(BETA_DS.to_owned()),
        ),
        "1:1 direct migration must repin pair_coordinator_did to target DS while preserving homes"
    );
    let direct_fanout =
        queued_deliveries_for(&beta_pool, direct_fixture.conversation_id, ALPHA_DS).await;
    assert_eq!(
        direct_fanout.len(),
        1,
        "1:1 direct migration must enqueue fanout to peer home DS"
    );
}

#[tokio::test]
async fn p2_5a_remote_member_ds_ingests_admin_signed_migration_and_updates_mirror() {
    std::env::set_var("SERVICE_DID", ALPHA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://alpha.p2-5a.example.com");
    catbird_server::federation::open_federation_for_test();

    let alpha_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let beta_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let charlie_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let delta_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let alpha_pool = alpha_db.connect(4).await;
    let beta_pool = beta_db.connect(4).await;
    let charlie_pool = charlie_db.connect(4).await;
    let delta_pool = delta_db.connect(4).await;
    for p in [&alpha_pool, &beta_pool, &charlie_pool, &delta_pool] {
        http::ensure_fence(p).await;
    }
    allow_federation_peers(&charlie_pool, &[ALPHA_DS, BETA_DS]).await;
    allow_federation_peers(&delta_pool, &[ALPHA_DS, BETA_DS]).await;

    let fixture = seed_clean_slate_application_fixture_with_sender_home(
        &alpha_pool,
        false,
        CHARLIE_DS,
        Some([0x91; 32]),
        Some(BETA_DS),
    )
    .await
    .expect("seed alpha group fixture");

    // Mirror onto beta.ds, charlie.ds, and delta.ds (all pointing at dead alpha.ds at term 0, gen 0).
    mirror_prefix_from_sequencer(
        &alpha_pool,
        &beta_pool,
        fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (fixture.sender_did.clone(), None),
            (fixture.recipient_did.clone(), Some(CHARLIE_DS.to_owned())),
        ]),
    )
    .await;
    for mirror_pool in [&charlie_pool, &delta_pool] {
        mirror_prefix_from_sequencer(
            &alpha_pool,
            mirror_pool,
            fixture.conversation_id,
            ALPHA_DS,
            3,
            BTreeMap::from([
                (fixture.sender_did.clone(), Some(BETA_DS.to_owned())),
                (fixture.recipient_did.clone(), None),
            ]),
        )
        .await;
    }

    // Execute admin-signed migration on beta.ds.
    std::env::set_var("SERVICE_DID", BETA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://beta.p2-5a.example.com");
    let (beta_signer, beta_verifying) = i13_signer_for(BETA_DS, 0x22);
    cache_ds_did_document(BETA_DS, &beta_verifying).await;

    let bob = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    let charlie = fixture_device(&fixture.recipient_did, fixture.recipient_device_id);
    http::cache_device_did(&bob).await;
    http::cache_device_did(&charlie).await;
    let charlie_ed_key = EdSigningKey::from_bytes(&fixture.recipient_ed25519_seed);

    let beta_router =
        http::router_for_authenticated_acceptance_with(beta_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(beta_signer)
        })
        .await;

    let (prior0, participants, _) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;
    let (req_id, st, _, body, _) = submit_request_reset_with_migration(
        &beta_router,
        &bob,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        &prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "beta requestReset: {body}");

    let (_, _, origin_seq) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;
    let act_signed = sign_reset_activation_with_migration_for_test(
        "group",
        req_id,
        &prior0,
        participants,
        origin_seq as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .expect("sign migration activateReset");
    let (st, _, bytes) = send_with_headers(
        beta_router,
        http::unsigned_json_request(
            &bob,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": act_signed })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "beta activateReset: {}",
        String::from_utf8_lossy(&bytes)
    );

    let deliveries = queued_deliveries_for(&beta_pool, fixture.conversation_id, CHARLIE_DS).await;
    assert_eq!(deliveries.len(), 1);
    let delivery = deliveries[0].clone();

    // Start charlie.ds S2S group_relay_router and deliver beta.ds's exact queued migration entry.
    let charlie_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let charlie_addr = charlie_listener.local_addr().unwrap();
    let charlie_relay_state = GroupRelayState::for_test(
        charlie_pool.clone(),
        CHARLIE_DS.to_owned(),
        P2_5A_S2S_SECRET,
        None,
    );
    tokio::spawn(async move {
        axum::serve(charlie_listener, group_relay_router(charlie_relay_state))
            .await
            .unwrap();
    });
    let charlie_dest = ValidatedRemoteDestination {
        url: format!("http://{charlie_addr}").parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        addrs: vec![charlie_addr],
    };

    deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &delivery,
    )
    .await
    .expect("charlie.ds must accept beta.ds admin-signed migration");

    // Path 1 clean-graph verification on charlie.ds:
    let charlie_head: (bool, Option<String>, i64, i64, i64) = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, sequencer_term, current_generation, current_state_version \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&charlie_pool)
    .await
    .unwrap();
    assert_eq!(charlie_head, (true, Some(BETA_DS.to_owned()), 1, 1, 0));

    let gen_statuses: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT generation, superseded_at IS NOT NULL \
           FROM chat.generations WHERE conversation_id = $1 ORDER BY generation",
    )
    .bind(fixture.conversation_id)
    .fetch_all(&charlie_pool)
    .await
    .unwrap();
    assert_eq!(gen_statuses, vec![(0, true), (1, false)]);

    let has_receipted_entry: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.entries \
          WHERE conversation_id = $1 \
            AND entry_kind = 'blue.catbird.chat.defs#resetActivationEntry' \
            AND generation = 1 \
            AND sequencer_receipt_bytes IS NOT NULL)",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&charlie_pool)
    .await
    .unwrap();
    assert!(
        has_receipted_entry,
        "charlie.ds must persist receipted resetActivationEntry"
    );

    let sync_row: (i64, i64, String) = sqlx::query_as(
        "SELECT sequencer_term, last_epoch, status \
           FROM federation_sync_state \
          WHERE convo_id = $1 AND sequencer_ds_did = $2",
    )
    .bind(fixture.conversation_id.to_string())
    .bind(BETA_DS)
    .fetch_one(&charlie_pool)
    .await
    .unwrap();
    assert_eq!(sync_row, (1, 1, "healthy".to_owned()));

    // Charlie sees the migrated resetActivationEntry via getEntries.
    std::env::set_var("SERVICE_DID", CHARLIE_DS);
    std::env::set_var("SELF_ENDPOINT", "https://charlie.p2-5a.example.com");
    let (charlie_signer, _) = i13_signer_for(CHARLIE_DS, 0x23);
    let charlie_chat =
        http::router_for_authenticated_acceptance_with(charlie_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(charlie_signer)
        })
        .await;
    let (entries_st, entries_val) = http::send(
        charlie_chat,
        http::signed_get_request(
            &charlie,
            &charlie_ed_key,
            "blue.catbird.chat.getEntries",
            &format!(
                "actorDeviceId={}&conversationId={}&afterSeq=0",
                charlie.device_id, fixture.conversation_id
            ),
        ),
    )
    .await;
    assert_eq!(
        entries_st,
        StatusCode::OK,
        "charlie getEntries: {entries_val}"
    );
    let entries_arr = entries_val["entries"].as_array().expect("entries array");
    assert!(
        entries_arr.iter().any(|e| {
            e.pointer("/signedRequest/body/$type")
                .and_then(Value::as_str)
                == Some("blue.catbird.chat.defs#resetActivationBody")
                && e.pointer("/signedRequest/body/newSequencerDid")
                    .and_then(Value::as_str)
                    == Some(BETA_DS)
        }),
        "charlie getEntries must surface migrated resetActivationEntry: {entries_val}"
    );

    // Idempotent redelivery succeeds with 200 OK and leaves state unchanged.
    let before_redelivery = snapshot_convo_state(&charlie_pool, fixture.conversation_id).await;
    deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &delivery,
    )
    .await
    .expect("idempotent redelivery must succeed");
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        before_redelivery
    );

    // Path 2 fallback verification on delta.ds (deliver WITHOUT migration_reset_request_entry).
    let delta_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let delta_addr = delta_listener.local_addr().unwrap();
    let delta_relay_state = GroupRelayState::for_test(
        delta_pool.clone(),
        CHARLIE_DS.to_owned(),
        P2_5A_S2S_SECRET,
        None,
    );
    tokio::spawn(async move {
        axum::serve(delta_listener, group_relay_router(delta_relay_state))
            .await
            .unwrap();
    });
    let delta_dest = ValidatedRemoteDestination {
        url: format!("http://{delta_addr}").parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        addrs: vec![delta_addr],
    };
    let mut delivery_without_req = delivery.clone();
    delivery_without_req.migration_reset_request_entry = None;
    deliver_group_entry_to_remote_home(
        &delta_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &delivery_without_req,
    )
    .await
    .expect("delta.ds transport fallback must accept valid migration");
    let delta_head: (bool, Option<String>, i64) = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, sequencer_term \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&delta_pool)
    .await
    .unwrap();
    assert_eq!(delta_head, (true, Some(BETA_DS.to_owned()), 1));
    let delta_transport_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.direct_request_transport_entries WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&delta_pool)
    .await
    .unwrap();
    assert_eq!(delta_transport_count, 1);
}

#[tokio::test]
async fn p2_5a_relay_from_charlie_ds_and_live_alpha_ds_to_target_beta_ds() {
    std::env::set_var("SERVICE_DID", ALPHA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://alpha.p2-5a.example.com");
    std::env::set_var(
        "FEDERATION_GROUP_RELAY_HMAC_SECRET",
        std::str::from_utf8(P2_5A_S2S_SECRET).unwrap(),
    );
    catbird_server::federation::open_federation_for_test();

    // Part A: Dead alpha.ds; surviving admin Charlie on charlie.ds submits migration targeting beta.ds.
    let alpha_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let beta_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let charlie_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let alpha_pool = alpha_db.connect(4).await;
    let beta_pool = beta_db.connect(4).await;
    let charlie_pool = charlie_db.connect(4).await;
    for p in [&alpha_pool, &beta_pool, &charlie_pool] {
        http::ensure_fence(p).await;
    }
    allow_federation_peers(&beta_pool, &[ALPHA_DS, CHARLIE_DS]).await;

    // Seed group on alpha.ds with charlie (active admin, homed on CHARLIE_DS) and bob (homed on BETA_DS).
    let fixture = seed_clean_slate_application_fixture_with_sender_home(
        &alpha_pool,
        false,
        BETA_DS,
        Some([0x91; 32]),
        Some(CHARLIE_DS),
    )
    .await
    .expect("seed relay group fixture");

    mirror_prefix_from_sequencer(
        &alpha_pool,
        &beta_pool,
        fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (fixture.sender_did.clone(), Some(CHARLIE_DS.to_owned())),
            (fixture.recipient_did.clone(), None),
        ]),
    )
    .await;
    mirror_prefix_from_sequencer(
        &alpha_pool,
        &charlie_pool,
        fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (fixture.sender_did.clone(), None),
            (fixture.recipient_did.clone(), Some(BETA_DS.to_owned())),
        ]),
    )
    .await;

    // Spin up live beta.ds S2S server wired with beta.ds's ChatRuntime + I13ReceiptSigner.
    let (beta_signer, beta_verifying) = i13_signer_for(BETA_DS, 0x22);
    cache_ds_did_document(BETA_DS, &beta_verifying).await;
    let beta_signer_for_relay = Arc::new(beta_signer.clone());
    let beta_resolver = DsResolver::new(
        beta_pool.clone(),
        build_resolver_http_client(),
        BETA_DS.to_owned(),
        "https://beta.p2-5a.example.com".to_owned(),
        None,
        300,
    );
    let (_beta_chat, beta_runtime) =
        http::router_and_runtime_for_authenticated_acceptance_with(beta_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(beta_signer)
                .with_resolver(Arc::new(beta_resolver))
        })
        .await;
    let beta_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let beta_addr = beta_listener.local_addr().unwrap();
    let beta_relay_state = GroupRelayState::for_test(
        beta_pool.clone(),
        BETA_DS.to_owned(),
        P2_5A_S2S_SECRET,
        Some(beta_signer_for_relay),
    )
    .with_chat_runtime(beta_runtime);
    tokio::spawn(async move {
        axum::serve(beta_listener, group_relay_router(beta_relay_state))
            .await
            .unwrap();
    });
    let beta_dest = ValidatedRemoteDestination {
        url: format!("http://{beta_addr}").parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        addrs: vec![beta_addr],
    };

    // Configure charlie.ds router: contacting dead ALPHA_DS fails hard, contacting BETA_DS reaches live beta.ds!
    std::env::set_var("SERVICE_DID", CHARLIE_DS);
    std::env::set_var("SELF_ENDPOINT", "https://charlie.p2-5a.example.com");
    let beta_dest_for_charlie = beta_dest.clone();
    let charlie_resolver = DsResolver::new(
        charlie_pool.clone(),
        build_resolver_http_client(),
        CHARLIE_DS.to_owned(),
        "https://charlie.p2-5a.example.com".to_owned(),
        None,
        300,
    )
    .with_destination_resolver_hook(Arc::new(move |target| {
        if target == BETA_DS {
            let dest = beta_dest_for_charlie.clone();
            return Some(Box::pin(async move { Ok(dest) }));
        }
        if target == ALPHA_DS {
            return Some(Box::pin(async {
                Err(catbird_server::federation::FederationError::DsUnreachable {
                    endpoint: ALPHA_DS.to_owned(),
                    reason: "dead alpha.ds must not be contacted during migration relay".to_owned(),
                })
            }));
        }
        None
    }));
    let (charlie_signer, _) = i13_signer_for(CHARLIE_DS, 0x23);
    let charlie_router =
        http::router_for_authenticated_acceptance_with(charlie_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(charlie_signer)
                .with_resolver(Arc::new(charlie_resolver))
        })
        .await;

    let charlie_admin = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    http::cache_device_did(&charlie_admin).await;

    let (prior0, participants, _) =
        current_prior_and_participants(&charlie_pool, fixture.conversation_id).await;
    let (req_id, req_st, req_bytes, req_body, raw_req) = submit_request_reset_with_migration(
        &charlie_router,
        &charlie_admin,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        &prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(req_st, StatusCode::OK, "relayed requestReset: {req_body}");
    assert_eq!(req_body["resetRequest"]["newSequencerDid"], BETA_DS);

    // Replay of relayed requestReset matches byte-for-byte.
    let (rep_st, _, rep_bytes) = send_with_headers(
        charlie_router.clone(),
        http::unsigned_json_request(&charlie_admin, "blue.catbird.chat.requestReset", raw_req),
    )
    .await;
    assert_eq!(rep_st, StatusCode::OK);
    assert_eq!(rep_bytes, req_bytes);

    let (_, _, beta_origin_seq) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;
    let act_signed = sign_reset_activation_with_migration_for_test(
        "group",
        req_id,
        &prior0,
        participants,
        beta_origin_seq as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .expect("sign relayed migration activateReset");
    let raw_act = serde_json::to_vec(&json!({ "signedRequest": act_signed })).unwrap();
    let (act_st, _, act_bytes) = send_with_headers(
        charlie_router.clone(),
        http::unsigned_json_request(
            &charlie_admin,
            "blue.catbird.chat.activateReset",
            raw_act.clone(),
        ),
    )
    .await;
    assert_eq!(
        act_st,
        StatusCode::OK,
        "relayed activateReset: {}",
        String::from_utf8_lossy(&act_bytes)
    );
    let act_val: Value = serde_json::from_slice(&act_bytes).unwrap();
    assert_i13_receipt_verifies(
        &act_val["entry"],
        fixture.sender_ed25519_seed,
        BETA_DS,
        &beta_verifying,
    );

    // Replay of relayed activateReset matches byte-for-byte.
    let (rep_act_st, _, rep_act_bytes) = send_with_headers(
        charlie_router,
        http::unsigned_json_request(&charlie_admin, "blue.catbird.chat.activateReset", raw_act),
    )
    .await;
    assert_eq!(rep_act_st, StatusCode::OK);
    assert_eq!(rep_act_bytes, act_bytes);

    let beta_head: (bool, Option<String>, i64, i64) = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, sequencer_term, current_generation \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(beta_head, (false, None, 1, 1));

    // Part B: Live old local sequencer alpha.ds (`is_remote = FALSE`) relays migration targeting beta.ds!
    std::env::set_var("SERVICE_DID", ALPHA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://alpha.p2-5a.example.com");
    let live_fixture = seed_clean_slate_application_fixture_with_sender_home(
        &alpha_pool,
        false,
        BETA_DS,
        Some([0x92; 32]),
        None,
    )
    .await
    .expect("seed live handoff fixture");
    mirror_prefix_from_sequencer(
        &alpha_pool,
        &beta_pool,
        live_fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (live_fixture.sender_did.clone(), Some(ALPHA_DS.to_owned())),
            (live_fixture.recipient_did.clone(), None),
        ]),
    )
    .await;

    let beta_dest_for_alpha = beta_dest.clone();
    let alpha_resolver = DsResolver::new(
        alpha_pool.clone(),
        build_resolver_http_client(),
        ALPHA_DS.to_owned(),
        "https://alpha.p2-5a.example.com".to_owned(),
        None,
        300,
    )
    .with_destination_resolver_hook(Arc::new(move |target| {
        if target == BETA_DS {
            let dest = beta_dest_for_alpha.clone();
            return Some(Box::pin(async move { Ok(dest) }));
        }
        None
    }));
    let (alpha_signer, _) = i13_signer_for(ALPHA_DS, 0x21);
    let alpha_router =
        http::router_for_authenticated_acceptance_with(alpha_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(alpha_signer)
                .with_resolver(Arc::new(alpha_resolver))
        })
        .await;
    let alice = fixture_device(&live_fixture.sender_did, live_fixture.sender_device_id);
    http::cache_device_did(&alice).await;

    let (l_prior0, l_participants, _) =
        current_prior_and_participants(&alpha_pool, live_fixture.conversation_id).await;
    let (l_req_id, l_req_st, _, l_req_body, _) = submit_request_reset_with_migration(
        &alpha_router,
        &alice,
        &live_fixture.sender_key_id,
        live_fixture.sender_ed25519_seed,
        &l_prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(
        l_req_st,
        StatusCode::OK,
        "live alpha relay requestReset: {l_req_body}"
    );

    let (_, _, l_beta_seq) =
        current_prior_and_participants(&beta_pool, live_fixture.conversation_id).await;
    let l_act = sign_reset_activation_with_migration_for_test(
        "group",
        l_req_id,
        &l_prior0,
        l_participants,
        l_beta_seq as u64,
        &live_fixture.sender_did,
        live_fixture.sender_device_id,
        &live_fixture.sender_key_id,
        live_fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .expect("sign live handoff activateReset");
    let (l_act_st, _, l_act_bytes) = send_with_headers(
        alpha_router,
        http::unsigned_json_request(
            &alice,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": l_act })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        l_act_st,
        StatusCode::OK,
        "live alpha relay activateReset: {}",
        String::from_utf8_lossy(&l_act_bytes)
    );
    let beta_live_head: (bool, Option<String>, i64, i64) = sqlx::query_as(
        "SELECT is_remote, sequencer_ds, sequencer_term, current_generation \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(live_fixture.conversation_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(beta_live_head, (false, None, 1, 1));
    assert_eq!(
        queued_deliveries_for(&beta_pool, live_fixture.conversation_id, ALPHA_DS)
            .await
            .len(),
        1,
        "beta.ds must enqueue fanout back to alpha.ds after live handoff"
    );
}

#[tokio::test]
async fn p2_5a_security_negatives_reject_non_admin_half_pair_mismatch_stale_and_forged_takeover() {
    std::env::set_var("SERVICE_DID", ALPHA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://alpha.p2-5a.example.com");
    catbird_server::federation::open_federation_for_test();

    let alpha_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let beta_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let charlie_db = common::fresh_db::fresh_fully_migrated_db("chat_wsc_resilience_").await;
    let alpha_pool = alpha_db.connect(4).await;
    let beta_pool = beta_db.connect(4).await;
    let charlie_pool = charlie_db.connect(4).await;
    for p in [&alpha_pool, &beta_pool, &charlie_pool] {
        http::ensure_fence(p).await;
    }
    allow_federation_peers(&charlie_pool, &[ALPHA_DS, BETA_DS, EVIL_DS]).await;

    let fixture = seed_clean_slate_application_fixture_with_sender_home(
        &alpha_pool,
        false,
        CHARLIE_DS,
        Some([0x93; 32]),
        Some(BETA_DS),
    )
    .await
    .expect("seed negative test fixture");

    mirror_prefix_from_sequencer(
        &alpha_pool,
        &beta_pool,
        fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (fixture.sender_did.clone(), None),
            (fixture.recipient_did.clone(), Some(CHARLIE_DS.to_owned())),
        ]),
    )
    .await;
    mirror_prefix_from_sequencer(
        &alpha_pool,
        &charlie_pool,
        fixture.conversation_id,
        ALPHA_DS,
        3,
        BTreeMap::from([
            (fixture.sender_did.clone(), Some(BETA_DS.to_owned())),
            (fixture.recipient_did.clone(), None),
        ]),
    )
    .await;

    let (beta_signer, beta_verifying) = i13_signer_for(BETA_DS, 0x22);
    let (evil_signer, evil_verifying) = i13_signer_for(EVIL_DS, 0x24);
    let (wrong_beta_signer, _) = i13_signer_for(BETA_DS, 0x25);
    cache_ds_did_document(BETA_DS, &beta_verifying).await;
    cache_ds_did_document(EVIL_DS, &evil_verifying).await;

    let bob_admin = fixture_device(&fixture.sender_did, fixture.sender_device_id);
    let charlie_member = fixture_device(&fixture.recipient_did, fixture.recipient_device_id);
    http::cache_device_did(&bob_admin).await;
    http::cache_device_did(&charlie_member).await;

    // --- Local takeover negatives on beta.ds ---
    std::env::set_var("SERVICE_DID", BETA_DS);
    std::env::set_var("SELF_ENDPOINT", "https://beta.p2-5a.example.com");
    let beta_router = http::router_for_authenticated_acceptance_with(beta_pool.clone(), {
        let signer = beta_signer.clone();
        move |rt| rt.with_i13_receipt_signer(signer)
    })
    .await;

    let (prior0, participants, origin_seq0) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;

    // 1. Non-admin migration requestReset -> 403 NotAuthorized, 0 rows in chat.reset_requests.
    let (_, st, _, body, _) = submit_request_reset_with_migration(
        &beta_router,
        &charlie_member,
        &fixture.recipient_key_id,
        fixture.recipient_ed25519_seed,
        &prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "non-admin migration requestReset: {body}"
    );
    assert_eq!(body["error"], "NotAuthorized");
    let req_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.reset_requests WHERE conversation_id = $1")
            .bind(fixture.conversation_id)
            .fetch_one(&beta_pool)
            .await
            .unwrap();
    assert_eq!(req_count, 0);

    // 2. Migrating to already-local sequencer (on alpha.ds where is_remote = FALSE) -> 400 InvalidRequest.
    std::env::set_var("SERVICE_DID", ALPHA_DS);
    let (alpha_signer, _) = i13_signer_for(ALPHA_DS, 0x21);
    let alpha_router =
        http::router_for_authenticated_acceptance_with(alpha_pool.clone(), move |rt| {
            rt.with_i13_receipt_signer(alpha_signer)
        })
        .await;
    let (_, st, _, body, _) = submit_request_reset_with_migration(
        &alpha_router,
        &bob_admin,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        &prior0,
        Some(ALPHA_DS),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "migrating to already-local sequencer must fail 400: {body}"
    );
    assert_eq!(body["error"], "InvalidRequest");

    // Back to beta.ds: Bob creates a valid pending migration reset request targeting BETA_DS.
    std::env::set_var("SERVICE_DID", BETA_DS);
    let (valid_req_id, st, _, body, _) = submit_request_reset_with_migration(
        &beta_router,
        &bob_admin,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        &prior0,
        Some(BETA_DS),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid migration requestReset: {body}");

    // 3. Non-admin migration activateReset -> 403 AdminRequired.
    let non_admin_act = sign_reset_activation_with_migration_for_test(
        "group",
        valid_req_id,
        &prior0,
        participants.clone(),
        (origin_seq0 + 1) as u64,
        &fixture.recipient_did,
        fixture.recipient_device_id,
        &fixture.recipient_key_id,
        fixture.recipient_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .expect("sign non-admin activation");
    let (st, _, bytes) = send_with_headers(
        beta_router.clone(),
        http::unsigned_json_request(
            &charlie_member,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": non_admin_act })).unwrap(),
        ),
    )
    .await;
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(st, StatusCode::FORBIDDEN, "non-admin activateReset: {body}");
    assert_eq!(body["error"], "AdminRequired");

    // 4. Half-present (Some(BETA_DS), None) and (None, Some(1)) on activateReset -> 400 InvalidRequest.
    for (did_opt, term_opt) in [(Some(BETA_DS), None), (None, Some(1))] {
        let mut raw_body = sign_reset_activation_with_migration_for_test(
            "group",
            valid_req_id,
            &prior0,
            participants.clone(),
            (origin_seq0 + 1) as u64,
            &fixture.sender_did,
            fixture.sender_device_id,
            &fixture.sender_key_id,
            fixture.sender_ed25519_seed,
            Some(BETA_DS),
            Some(1),
        )
        .unwrap();
        let obj = raw_body["body"].as_object_mut().unwrap();
        if did_opt.is_none() {
            obj.remove("newSequencerDid");
        }
        if term_opt.is_none() {
            obj.remove("newSequencerTerm");
        }
        let (st, _, bytes) = send_with_headers(
            beta_router.clone(),
            http::unsigned_json_request(
                &bob_admin,
                "blue.catbird.chat.activateReset",
                serde_json::to_vec(&json!({ "signedRequest": raw_body })).unwrap(),
            ),
        )
        .await;
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "half-pair ({did_opt:?}, {term_opt:?}) must return 400: {body}"
        );
        assert_eq!(body["error"], "InvalidRequest");
    }

    // 5. Mismatched newSequencerDid: pending request has BETA_DS, activation omits newSequencerDid -> rejected!
    let mismatch_no_did = sign_reset_activation_with_migration_for_test(
        "group",
        valid_req_id,
        &prior0,
        participants.clone(),
        (origin_seq0 + 1) as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        None,
        None,
    )
    .unwrap();
    let (st, _, bytes) = send_with_headers(
        beta_router.clone(),
        http::unsigned_json_request(
            &bob_admin,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": mismatch_no_did })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "omitting newSequencerDid on remote mirror must fail 400: {}",
        String::from_utf8_lossy(&bytes)
    );

    // 6. Wrong/stale newSequencerTerm on local takeover: term = 2 (when current = 0) -> 400 StaleCoordinates.
    let stale_term_act = sign_reset_activation_with_migration_for_test(
        "group",
        valid_req_id,
        &prior0,
        participants.clone(),
        (origin_seq0 + 1) as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(2),
    )
    .unwrap();
    let (st, _, bytes) = send_with_headers(
        beta_router.clone(),
        http::unsigned_json_request(
            &bob_admin,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": stale_term_act })).unwrap(),
        ),
    )
    .await;
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST, "term=2 when current=0: {body}");
    assert_eq!(body["error"], "StaleCoordinates");

    // Confirm beta.ds head is STILL remote at term 0, gen 0 before executing the real migration.
    let beta_still_remote: (bool, i64, i64) = sqlx::query_as(
        "SELECT is_remote, sequencer_term, current_generation \
           FROM chat.conversations WHERE conversation_id = $1",
    )
    .bind(fixture.conversation_id)
    .fetch_one(&beta_pool)
    .await
    .unwrap();
    assert_eq!(beta_still_remote, (true, 0, 0));

    // Complete genuine takeover on beta.ds so we have a valid baseline DeliverGroupEntryRequest to tamper with.
    let (_, _, beta_seq) =
        current_prior_and_participants(&beta_pool, fixture.conversation_id).await;
    let good_act = sign_reset_activation_with_migration_for_test(
        "group",
        valid_req_id,
        &prior0,
        participants.clone(),
        beta_seq as u64,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(1),
    )
    .unwrap();
    let (st, _, bytes) = send_with_headers(
        beta_router,
        http::unsigned_json_request(
            &bob_admin,
            "blue.catbird.chat.activateReset",
            serde_json::to_vec(&json!({ "signedRequest": good_act })).unwrap(),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "baseline takeover: {}",
        String::from_utf8_lossy(&bytes)
    );
    let good_delivery = queued_deliveries_for(&beta_pool, fixture.conversation_id, CHARLIE_DS)
        .await
        .remove(0);

    // --- Remote takeover negatives delivered to charlie.ds (ZERO DB mutation on every single one!) ---
    let charlie_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let charlie_addr = charlie_listener.local_addr().unwrap();
    let charlie_relay_state = GroupRelayState::for_test(
        charlie_pool.clone(),
        CHARLIE_DS.to_owned(),
        P2_5A_S2S_SECRET,
        None,
    );
    tokio::spawn(async move {
        axum::serve(charlie_listener, group_relay_router(charlie_relay_state))
            .await
            .unwrap();
    });
    let charlie_dest = ValidatedRemoteDestination {
        url: format!("http://{charlie_addr}").parse().unwrap(),
        host: "127.0.0.1".to_owned(),
        addrs: vec![charlie_addr],
    };

    let baseline_snapshot = snapshot_convo_state(&charlie_pool, fixture.conversation_id).await;

    // Helper to build a custom signed resetActivationEntry + I13 receipt for forged remote attacks.
    let build_forged_delivery = |signed_req: Value,
                                 signer: &I13ReceiptSigner,
                                 seq_num: u64,
                                 gen_num: i64|
     -> DeliverGroupEntryRequest {
        let entry_id = Uuid::new_v4();
        let received_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut entry = json!({
            "$type": "blue.catbird.chat.defs#resetActivationEntry",
            "conversationId": fixture.conversation_id,
            "entryId": entry_id,
            "seq": seq_num,
            "receivedAt": received_at,
            "signedRequest": signed_req,
        });
        let signed_bytes = serde_json::to_vec(&entry["signedRequest"]).unwrap();
        let canonical =
            catbird_server::chat_protocol::transcript::decode_canonical_signed_mutation(
                &signed_bytes,
            )
            .expect("canonical mutation");
        let input = I13ControlReceiptInput::from_fields(
            &fixture.conversation_id.to_string(),
            &entry_id.to_string(),
            seq_num,
            &received_at,
            canonical.actor_did().as_str(),
            canonical.actor_device_id().as_str(),
            *canonical.request_digest(),
        )
        .unwrap();
        let successor = entry["signedRequest"]["body"]["successor"].clone();
        let succ_gen = successor["generation"].as_u64().unwrap();
        let succ_epoch = successor["epoch"].as_u64().unwrap();
        let succ_gid = STANDARD
            .decode(
                successor["groupId"]
                    .as_str()
                    .or_else(|| successor["groupId"]["$bytes"].as_str())
                    .unwrap(),
            )
            .unwrap();
        let receipt = signer
            .sign_control_receipt_at(
                &input,
                &fixture.conversation_id.to_string(),
                succ_gen,
                &succ_gid,
                succ_epoch,
            )
            .unwrap();
        entry["sequencerReceipt"] = receipt;
        DeliverGroupEntryRequest {
            conversation_id: fixture.conversation_id,
            generation: gen_num,
            space_uri: good_delivery.space_uri.clone(),
            recipient_dids: good_delivery.recipient_dids.clone(),
            recipient_devices: good_delivery.recipient_devices.clone(),
            entry,
            close_authority: None,
            migration_reset_request_entry: None,
            channel_broadcast: None,
            channel_leaf_count: None,
            channel_member_count: None,
        }
    };

    // Neg A: Forged Ed25519 actor signature -> 403 InvalidSignature, 0 DB mutation.
    let mut forged_sig = good_delivery.clone();
    let sig_field = &forged_sig.entry["signedRequest"]["signature"];
    let (is_bytes_obj, sig_b64) = match sig_field.as_str() {
        Some(s) => (false, s),
        None => (
            true,
            sig_field
                .get("$bytes")
                .and_then(Value::as_str)
                .expect("signature base64"),
        ),
    };
    let mut sig_bytes = STANDARD.decode(sig_b64).unwrap();
    sig_bytes[0] ^= 0xff;
    let mutated_b64 = STANDARD.encode(sig_bytes);
    forged_sig.entry["signedRequest"]["signature"] = if is_bytes_obj {
        json!({ "$bytes": mutated_b64 })
    } else {
        json!(mutated_b64)
    };
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &forged_sig,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 403, .. }),
        "forged actor signature must be rejected 403, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        baseline_snapshot
    );

    // Neg B: Non-admin member signs migration even with valid beta.ds I13 receipt -> 403 NotAuthorized, 0 DB mutation.
    let non_admin_remote = build_forged_delivery(non_admin_act, &beta_signer, 5, 1);
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &non_admin_remote,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 403, .. }),
        "non-admin remote takeover must be rejected 403, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        baseline_snapshot
    );

    // Neg C: Sender DS mismatch (EVIL_DS delivers entry claiming newSequencerDid = BETA_DS) -> 403 NotAuthorized, 0 DB mutation.
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        EVIL_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &good_delivery,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 403, .. }),
        "sender DS mismatch must be rejected 403, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        baseline_snapshot
    );

    // Neg D: Bad / wrong-key I13 sequencerReceipt -> 403 InvalidSignature, 0 DB mutation.
    let bad_receipt_delivery = build_forged_delivery(good_act.clone(), &wrong_beta_signer, 5, 1);
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &bad_receipt_delivery,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 403, .. }),
        "forged I13 receipt must be rejected 403, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        baseline_snapshot
    );

    // Neg E: Excessive term jump (term = 999 > SequencerFailoverPolicy max jump) -> 400 InvalidRequest, 0 DB mutation.
    let jump_act = sign_reset_activation_with_migration_for_test(
        "group",
        valid_req_id,
        &prior0,
        participants.clone(),
        5,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(BETA_DS),
        Some(999),
    )
    .unwrap();
    let jump_delivery = build_forged_delivery(jump_act, &beta_signer, 5, 1);
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &jump_delivery,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 400, .. }),
        "excessive term jump must be rejected 400, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        baseline_snapshot
    );

    // Neg F: Wrong successor generation (gen = 2 when local is 0) -> 400 StaleCoordinates, 0 DB mutation.
    let mut wrong_gen_delivery = good_delivery.clone();
    wrong_gen_delivery.generation = 2;
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &wrong_gen_delivery,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 400, .. }),
        "wrong generation must be rejected 400, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        baseline_snapshot
    );

    // Neg G: Stale term after a genuine migration (charlie.ds advances to term 1, then EVIL_DS tries term 1 -> 409 StaleCoordinates, 0 DB mutation).
    deliver_group_entry_to_remote_home(
        &charlie_dest,
        BETA_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &good_delivery,
    )
    .await
    .expect("legitimate migration to term 1 succeeds");
    let post_migration_snapshot =
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await;
    assert_eq!(post_migration_snapshot.1.as_deref(), Some(BETA_DS));
    assert_eq!(post_migration_snapshot.2, 1);

    let (prior1, participants1, _) =
        current_prior_and_participants(&charlie_pool, fixture.conversation_id).await;
    let stale_evil_act = sign_reset_activation_with_migration_for_test(
        "group",
        Uuid::new_v4(),
        &prior1,
        participants1,
        7,
        &fixture.sender_did,
        fixture.sender_device_id,
        &fixture.sender_key_id,
        fixture.sender_ed25519_seed,
        Some(EVIL_DS),
        Some(1),
    )
    .unwrap();
    let stale_evil_delivery = build_forged_delivery(stale_evil_act, &evil_signer, 7, 2);
    let err = deliver_group_entry_to_remote_home(
        &charlie_dest,
        EVIL_DS,
        CHARLIE_DS,
        P2_5A_S2S_SECRET,
        &stale_evil_delivery,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OutboundError::RemoteError { status: 409, .. }),
        "stale term remote takeover must be rejected 409, got {err:?}"
    );
    assert_eq!(
        snapshot_convo_state(&charlie_pool, fixture.conversation_id).await,
        post_migration_snapshot
    );
}
