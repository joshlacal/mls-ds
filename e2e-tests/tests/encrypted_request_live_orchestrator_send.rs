//! F37: an ordinary send through the real `CatbirdMlsClient` against the live
//! shipping router. The router echoes the accepted signed request with lexicon
//! `{"$bytes"}` byte fields while the client submitted some declared bytes as
//! bare base64 (the identifierBytes AAD fields). The send must succeed, keep
//! its submitted form, record its own-echo proof and read back through the
//! generated types.
#![allow(dead_code)]

#[path = "support/encrypted_requests.rs"]
mod encrypted_requests;
#[path = "support/live_orchestrator.rs"]
mod live_orchestrator;

use anyhow::Context as _;
use encrypted_requests::{
    connect_guarded_request_database, reviewed_request_migrations, HttpsDidFixture,
    ServiceIdentity, ShippingServerFixture,
};
use live_orchestrator::{LiveClient, LivePlatformTransport};
use petrel_catbird::generated::blue::catbird::chat::{
    accept_conversation::Output as AcceptConversationOutput,
    activate_reset::Output as ActivateResetOutput,
    create_conversation::Output as CreateConversationOutput, defs::ConversationEntry,
    get_entries::Output as GetEntriesOutput,
    get_subscription_ticket::Output as GetSubscriptionTicketOutput,
    request_reset::Output as RequestResetOutput, send_message::Output as SendMessageOutput,
    submit_transition::Output as SubmitTransitionOutput,
};
use serde_json::Value;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn live_orchestrator_send_accepts_the_presented_echo_of_its_signed_request(
) -> anyhow::Result<()> {
    let authority = connect_guarded_request_database(5).await?;
    anyhow::ensure!(authority.additive_migrations == reviewed_request_migrations().len());
    let run = Uuid::new_v4().simple().to_string();
    let alice = ServiceIdentity::new(format!(
        "did:web:f37-alice-{run}.request-fixture.catbird.blue"
    ));
    let bob = ServiceIdentity::new(format!(
        "did:web:f37-bob-{run}.request-fixture.catbird.blue"
    ));
    let https = HttpsDidFixture::start(
        HttpsDidFixture::reserve_port()?,
        &[
            (alice.did.clone(), alice.did_document()),
            (bob.did.clone(), bob.did_document()),
        ],
    )?;
    // The client admits only the canonical subscription authority.
    let server = ShippingServerFixture::start_with_client_runtime(
        &https,
        "wss://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents",
    )?;
    let client = reqwest::Client::builder().build()?;

    let alice_client = LiveClient::open_temp(
        "f37-alice",
        &alice,
        &client,
        &server.base_url,
        Some(server.receipt_document.clone()),
    )
    .await?;
    alice_client.enroll("f37-alice").await?;

    let bob_client = LiveClient::open_temp(
        "f37-bob",
        &bob,
        &client,
        &server.base_url,
        Some(server.receipt_document.clone()),
    )
    .await?;
    bob_client.enroll("f37-bob").await?;

    let cid = Uuid::new_v4().to_string();
    let created = alice_client
        .create_group(&cid, vec![], Some("F37 live send".into()), None)
        .await
        .context("live create_group")?;
    assert_eq!(created.conversation_id, cid);

    alice_client
        .add_group_members(&cid, vec![bob.did.clone()])
        .await
        .context("live add_group_members through submitTransition")?;

    bob_client
        .replenish_key_packages(1)
        .await
        .context("live replenishKeyPackages")?;
    bob_client.sync().await.context("bob initial sync")?;
    bob_client
        .accept_direct_request(&cid)
        .await
        .context("live accept_direct_request")?;

    // Alice's native CatbirdMlsClient fulfills Bob's acceptance-created leaf recovery during sync.
    alice_client
        .sync()
        .await
        .context("live leaf recovery fulfillment via sync")?;

    // F41 replay regression: re-submitting the exact fulfillment mutation request
    // returns 200 and decodes into SubmitTransitionOutput with presented $bytes.
    let fulfillment_req = alice_client
        .transport()
        .last_request_body("blue.catbird.chat.submitTransition")
        .context("fulfillment request body")?;
    let (replay_status, replay_body) = alice
        .forward_exact_service_request(
            &client,
            &server.base_url,
            reqwest::Method::POST,
            "blue.catbird.chat.submitTransition",
            None,
            Some(&fulfillment_req),
        )
        .await
        .context("replay fulfillment request")?;
    anyhow::ensure!(
        replay_status == reqwest::StatusCode::OK,
        "replay fulfillment status {replay_status}: {}",
        String::from_utf8_lossy(&replay_body)
    );
    let replayed: SubmitTransitionOutput = serde_json::from_slice(&replay_body)
        .context("replayed fulfillment must decode into generated SubmitTransitionOutput")?;
    assert_eq!(replayed.welcomes.len(), 1, "replayed welcomes count");
    let replay_raw: Value = serde_json::from_slice(&replay_body)?;
    assert!(
        replay_raw["welcomes"][0]["opaqueWelcome"]["$bytes"].is_string(),
        "replayed opaqueWelcome must be $bytes: {replay_raw}"
    );
    assert!(
        replay_raw["welcomes"][0]["sha256"]["$bytes"].is_string(),
        "replayed sha256 must be $bytes: {replay_raw}"
    );
    assert!(
        replay_raw["welcomes"][0]["provenance"]["keyPackageRef"]["$bytes"].is_string(),
        "replayed keyPackageRef must be $bytes: {replay_raw}"
    );
    assert!(
        replay_raw["coordinates"]["groupId"]["$bytes"].is_string(),
        "replayed groupId must be $bytes: {replay_raw}"
    );

    let sent = alice_client
        .send_message(&cid, "F37 live send through CatbirdMlsClient")
        .await
        .context("live send_message")?;
    assert_eq!(sent.conversation_id, cid);
    println!(
        "F37 live send accepted: conversation={cid} message={}",
        sent.message_id
    );
    assert_eq!(sent.sender_did, alice.did);

    // The router presented the echoed signed request with lexicon bytes.
    let raw =
        live_orchestrator::fetch_entries_page(&alice, &client, &server.base_url, &cid, 0, 100)
            .await?;
    let application = raw["entries"]
        .as_array()
        .context("entries")?
        .iter()
        .find(|entry| entry["$type"] == "blue.catbird.chat.defs#applicationEntry")
        .context("application entry")?;
    let aad = &application["signedRequest"]["body"]["aad"];
    assert!(
        aad["conversationId"]["$bytes"].is_string(),
        "presented identifierBytes: {aad}"
    );
    assert!(
        aad["messageId"]["$bytes"].is_string(),
        "presented identifierBytes: {aad}"
    );
    let page: GetEntriesOutput =
        serde_json::from_value(raw).context("getEntries does not decode into generated types")?;
    assert!(page
        .entries
        .iter()
        .any(|entry| matches!(entry, ConversationEntry::ApplicationEntry(_))));

    // Reset success path: requestReset then activateReset from the admin.
    let cid_reset = cid.clone();
    alice_client
        .run(move |c| c.reset_conversation(&cid_reset))
        .await
        .context("live reset_conversation (requestReset + activateReset)")?;

    // Subscription ticket success path over the authenticated inventory scope.
    let ticket = match alice_client.prepare_subscription_ticket().await {
        Ok(ticket) => ticket,
        Err(error) => {
            let responses = alice_client
                .transport()
                .responses("blue.catbird.chat.getSubscriptionTicket");
            let body = responses
                .last()
                .map(|(status, body)| format!("{status}: {}", String::from_utf8_lossy(body)));
            anyhow::bail!("live prepare_subscription_ticket: {error}; {body:?}");
        }
    };
    anyhow::ensure!(!ticket.is_empty(), "subscription ticket");

    // Every mutation/ticket SUCCESS response the real client consumed is 200
    // and decodes into its generated output type.
    fn typed<T: serde::de::DeserializeOwned>(
        transport: &LivePlatformTransport,
        nsid: &str,
    ) -> anyhow::Result<T> {
        let responses = transport.responses(nsid);
        let (status, body) = responses
            .last()
            .with_context(|| format!("no {nsid} exchange"))?;
        anyhow::ensure!(
            *status == 200,
            "{nsid} {status}: {}",
            String::from_utf8_lossy(body)
        );
        serde_json::from_slice(body)
            .with_context(|| format!("{nsid} success body does not decode into generated types"))
    }
    let api = alice_client.transport();
    let _: CreateConversationOutput = typed(api, "blue.catbird.chat.createConversation")?;
    let _: SubmitTransitionOutput = typed(api, "blue.catbird.chat.submitTransition")?;
    let _: SendMessageOutput = typed(api, "blue.catbird.chat.sendMessage")?;
    let _: RequestResetOutput = typed(api, "blue.catbird.chat.requestReset")?;
    let _: ActivateResetOutput = typed(api, "blue.catbird.chat.activateReset")?;
    let _: GetSubscriptionTicketOutput = typed(api, "blue.catbird.chat.getSubscriptionTicket")?;
    let _: AcceptConversationOutput = typed(
        bob_client.transport(),
        "blue.catbird.chat.acceptConversation",
    )?;
    println!("F37 live typed success: createConversation submitTransition sendMessage acceptConversation requestReset activateReset getSubscriptionTicket");

    Ok(())
}
