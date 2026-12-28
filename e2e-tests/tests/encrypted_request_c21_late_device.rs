//! C21: late, new, or reinstalled device versus a published direct request.
//!
//! Live shipping router and guarded database. Account acceptance must not
//! hand an unaddressed device the request's keys; the device's app-facing
//! projection (`MLSOrchestrator::refresh_request_preview`, see
//! `support/live_orchestrator.rs`: app-metadata storage and credentials are
//! the core-test mocks, crypto/projection/HTTP are real) reports the truthful
//! unavailable state. After acceptance the late device uses the allowed
//! recovery path: the core publishes its recovery KeyPackage and signs
//! `requestLeafRecovery` (`join_or_rejoin`), a current leaf (the addressed
//! recipient device) fulfills it with `fulfill_leaf_recovery`
//! (`submitTransition#signedLeafRecoveryFulfillment`), and the late device
//! joins at the successor epoch without ever gaining the introduction.
//! Authorized device keys for the mock credential store come from the live
//! `getDeviceKey` RPC.

#![allow(dead_code, unused_imports)]
#[path = "support/encrypted_requests.rs"]
mod encrypted_requests;

use anyhow::Context as _;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_mls::{
    chat_v2::transcript::{
        decode_strict_json,
        direct_request::{self as protocol, DirectRequestKind},
        project_signed_body, SignedMutationKind, SigningTranscript,
    },
    direct_request_bootstrap::{
        metadata_coordinate, DirectRequestBootstrapInput, DirectRequestIntroductionResult,
        DirectRequestWelcomeInput,
    },
    metadata::GroupMetadataV1,
    RequestConsent, RequestCrypto, RequestPreview,
};
use encrypted_requests::{
    canonical_future, canonical_now, connect_guarded_request_database, request_database_snapshot,
    reviewed_request_migrations, seed_service_device, signed_mls_request,
    validate_request_test_database_url, HttpsDidFixture, ServiceIdentity, ShippingServerFixture,
    REQUEST_TEST_DATABASE_URL,
};
use mls_e2e_tests::mls_engine::MlsEngine;
use petrel_catbird::generated::blue::catbird::chat::{
    get_conversations::Output as GetConversationsOutput,
    get_pending_welcomes::Output as GetPendingWelcomesOutput,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[path = "support/live_direct_request.rs"]
mod live_direct_request;
#[path = "support/live_orchestrator.rs"]
mod live_orchestrator;

use live_direct_request::directory_key;
use live_orchestrator::LiveClient;

/// Read-only JSON query against the routed guarded database.
fn db_json(sql: &str) -> anyhow::Result<Value> {
    let output = std::process::Command::new("psql")
        .args([
            encrypted_requests::request_database_url(),
            "-X",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            sql,
        ])
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "guarded read failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn recovery_rows(conversation: &str) -> anyhow::Result<Value> {
    db_json(&format!(
        "SELECT COALESCE(json_agg(json_build_object('device',requester_device_id,'kind',recovery_kind,'status',status,'source',source) ORDER BY requested_at),'[]') FROM chat.leaf_recovery_requests WHERE conversation_id='{conversation}'"
    ))
}

fn entry_kinds(conversation: &str) -> anyhow::Result<Value> {
    db_json(&format!(
        "SELECT COALESCE(json_object_agg(k,n),'{{}}') FROM (SELECT entry_kind k,count(*) n FROM chat.entries WHERE conversation_id='{conversation}' GROUP BY 1) e"
    ))
}

fn sign_mutation(
    engine: &MlsEngine,
    identity: &str,
    kind: SignedMutationKind,
    body: Value,
) -> anyhow::Result<Value> {
    let strict = decode_strict_json(&serde_json::to_vec(&body)?)?;
    let transcript = SigningTranscript::build_for(kind, &project_signed_body(kind, &strict)?)?;
    let signature = engine.sign_identity(identity, transcript.bytes().to_vec())?;
    Ok(json!({"body": body, "signature": STANDARD.encode(signature)}))
}

/// Real inventory read for one device: open a scoped session, then return the
/// pending-Welcome items that name this request.
async fn request_welcomes(
    f: &live_direct_request::PublishedRequestFixture,
    service: &ServiceIdentity,
) -> anyhow::Result<Vec<Value>> {
    let mut params = vec![
        ("limit".to_owned(), "100".to_owned()),
        ("supportedProtocolVersions".to_owned(), "1".to_owned()),
        ("supportedProtocolVersions".to_owned(), "2".to_owned()),
    ];
    let (status, body) = service
        .get(
            &f.client,
            &f.server.base_url,
            "blue.catbird.chat.getConversations",
            &params,
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "getConversations {status}"
    );
    let conversations: Value = serde_json::from_slice(&body)?;
    params.push((
        "inventorySessionId".to_owned(),
        conversations["inventorySessionId"]
            .as_str()
            .context("inventorySessionId")?
            .to_owned(),
    ));
    let (status, body) = service
        .get(
            &f.client,
            &f.server.base_url,
            "blue.catbird.chat.getPendingWelcomes",
            &params,
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "getPendingWelcomes {status}"
    );
    let welcomes: Value = serde_json::from_slice(&body)?;
    Ok(welcomes["items"]
        .as_array()
        .context("items")?
        .iter()
        .filter(|item| item["welcomeId"] == f.request_id.to_string())
        .cloned()
        .collect())
}

fn group_id(f: &live_direct_request::PublishedRequestFixture) -> anyhow::Result<Vec<u8>> {
    Ok(STANDARD.decode(
        f.welcome_input.bootstrap.coordinates["groupId"]
            .as_str()
            .context("groupId")?,
    )?)
}

fn input_for(
    f: &live_direct_request::PublishedRequestFixture,
    identity: &str,
    package_ref: &[u8],
) -> DirectRequestWelcomeInput {
    let mut input = f.welcome_input.clone();
    input.local_identity = identity.as_bytes().to_vec();
    input.local_package_ref = package_ref.to_vec();
    input
}

#[tokio::test(flavor = "multi_thread")]
async fn c21_late_and_reinstalled_devices_get_no_request_keys_and_show_unavailable(
) -> anyhow::Result<()> {
    let f = live_direct_request::publish_request(false).await?;
    let conversation = f.conversation_id.to_string();
    let group = group_id(&f)?;

    // A new device of the recipient enrolls only after publication committed.
    let late = live_direct_request::siblings::enroll(&f.bob, &f.client, &f.server.base_url).await?;
    assert_ne!(late.service.device_id, f.bob.device_id);

    // Account consent through the real signed acceptance.
    live_direct_request::accept_existing_fixture(&f).await?;

    // 1. Acceptance handed the late device nothing: no Welcome offered, a
    //    typed refusal on claiming one, no group state, no readable intro.
    assert!(
        request_welcomes(&f, &late.service).await?.is_empty(),
        "late device must not be offered the request Welcome"
    );
    let key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(
        late.engine.identity_public_key(&late.identity)?,
    ));
    let claim = sign_mutation(
        &late.engine,
        &late.identity,
        SignedMutationKind::WelcomeAcknowledgement,
        json!({
            "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
            "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
            "welcomeId": f.request_id.to_string(),
            "transitionSeq": 1,
            "coordinates": f.publication["body"]["next"],
            "actorDid": late.service.did,
            "actorDeviceId": late.service.device_id.to_string(),
            "keyId": key_id,
            "authGeneration": 1,
            "idempotencyKey": Uuid::new_v4().to_string(),
            "signedAt": canonical_now()
        }),
    )?;
    let (status, body) = late
        .service
        .post(
            &f.client,
            &f.server.base_url,
            "blue.catbird.chat.acknowledgeWelcome",
            &json!({"signedRequest": claim}),
            true,
        )
        .await?;
    let refusal: Value = serde_json::from_slice(&body)?;
    assert!(
        status.is_client_error(),
        "late claim must fail: {status} {refusal}"
    );
    assert_eq!(
        refusal["error"], "WelcomeNotFound",
        "typed refusal: {refusal}"
    );
    let late_input = input_for(&f, &late.identity, &late.package_ref);
    assert!(
        late.engine.epoch(&group).is_err(),
        "no group keys by acceptance"
    );
    assert!(
        late.engine.decrypt_direct_request(&late_input).is_err(),
        "no intro readable by acceptance"
    );

    // 2. The projection the app renders for the late device is truthful.
    let late_client = LiveClient::open_temp(
        "c21-late",
        &late.service,
        &f.client,
        &f.server.base_url,
        Some(f.server.receipt_document.clone()),
    )
    .await?;
    let _ = late_client.sync().await;
    let late_requests = late_client.list_requests().await?;
    println!("C21 late device requests: {late_requests:?}");
    assert!(
        late.engine.epoch(&group).is_err(),
        "projection refresh imported nothing"
    );

    // 3. Reinstalled addressed device: the native store is wiped, while the
    //    device UUID and full signing identity survive in the keychain and
    //    are re-imported. The fresh store holds none of the request's KeyPackage secrets.
    let bob_identity = format!("{}#{}", f.bob.did, f.bob.device_id);
    let surviving_identity = f.bob_engine.export_identity_key(&bob_identity)?;
    let reinstalled = MlsEngine::new("c21-bob-reinstalled")?;
    reinstalled.import_identity_key(&bob_identity, surviving_identity)?;
    assert!(reinstalled.epoch(&group).is_err());
    let reinstalled_client = LiveClient::open_temp(
        "c21-reinstalled",
        &f.bob,
        &f.client,
        &f.server.base_url,
        Some(f.server.receipt_document.clone()),
    )
    .await?;
    let _ = reinstalled_client.sync().await;
    let reinstalled_requests = reinstalled_client.list_requests().await?;
    println!("C21 reinstalled device requests: {reinstalled_requests:?}");
    assert!(
        reinstalled.epoch(&group).is_err(),
        "fresh store gained no group keys"
    );
    assert!(
        reinstalled
            .decrypt_direct_request(&input_for(
                &f,
                &bob_identity,
                &f.welcome_input.local_package_ref
            ))
            .is_err(),
        "fresh store cannot decrypt the introduction"
    );

    // 4. Allowed post-acceptance recovery for the late device via CatbirdMlsClient.
    let introductions_before = entry_kinds(&conversation)?;
    assert_eq!(
        recovery_rows(&conversation)?,
        json!([]),
        "no recovery work yet"
    );

    // 4a. The late device's own CatbirdMlsClient publishes a recovery-scope KeyPackage
    //     and requests leaf recovery during sync.
    late_client.replenish_key_packages(1).await?;
    let _ = late_client.sync().await;
    assert!(
        late.engine.epoch(&group).is_err(),
        "request alone grants no keys"
    );

    // 4b. A current leaf fulfills it via CatbirdMlsClient sync.
    let bob_leaf = LiveClient::open_temp(
        "c21-bob-leaf",
        &f.bob,
        &f.client,
        &f.server.base_url,
        Some(f.server.receipt_document.clone()),
    )
    .await?;
    let _ = bob_leaf.sync().await;

    // 4c. The late device syncs again after fulfillment.
    let _ = late_client.sync().await;

    // 4d. No fabricated introduction: the introduction ciphertext from the
    //     bootstrap epoch stays unreadable.
    assert!(
        late.engine
            .decrypt(&group, &f.welcome_input.bootstrap.initial_ciphertext)
            .is_err(),
        "recovered device cannot decrypt the bootstrap-epoch introduction"
    );
    assert!(
        late.engine.decrypt_direct_request(&late_input).is_err(),
        "recovered device cannot open the request introduction"
    );
    // The late device's server-visible entries history starts at its fulfillment:
    let (entries_status, entries_body) = late
        .service
        .get(
            &f.client,
            &f.server.base_url,
            "blue.catbird.chat.getEntries",
            &[
                ("conversationId".into(), conversation.clone()),
                ("afterSeq".into(), "0".into()),
                ("limit".into(), "100".into()),
            ],
        )
        .await?;
    assert_eq!(entries_status, reqwest::StatusCode::OK);
    let entries_val: Value = serde_json::from_slice(&entries_body)?;
    let items = entries_val["entries"].as_array().context("entries array")?;
    println!(
        "C21 recovered device visible entries: {:?}",
        items
            .iter()
            .map(|e| (&e["seq"], &e["$type"]))
            .collect::<Vec<_>>()
    );
    assert!(
        items
            .iter()
            .all(|e| e["$type"] != "blue.catbird.chat.defs#directRequestEntry"),
        "recovered device history must contain no directRequestEntry: {items:?}"
    );
    assert!(
        items
            .iter()
            .any(|e| e["$type"] == "blue.catbird.chat.defs#leafRecoveryFulfillmentEntry"),
        "recovered device history must include its fulfillment: {items:?}"
    );
    let mut expected_kinds = introductions_before.clone();
    expected_kinds["blue.catbird.chat.defs#leafRecoveryFulfillmentEntry"] = json!(1);
    assert_eq!(
        entry_kinds(&conversation)?,
        expected_kinds,
        "recovery added exactly one fulfillment entry and no introduction"
    );
    assert_eq!(
        introductions_before["blue.catbird.chat.defs#directRequestEntry"],
        1
    );
    drop(late_client);
    drop(bob_leaf);

    Ok(())
}
