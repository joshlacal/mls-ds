//! Account deletion on the MLS sequencer prunes the deleted account's application
//! ciphertext and sequences `accountDeletedEntry` signed evidence with I13 authority,
//! serving it to every device of a current member DID and paging past 100 entries.
#![cfg(feature = "test-support")]

mod common;

use axum::{http::StatusCode, Router};
use catbird_server::{
    chat_protocol::test_support::{
        seed_clean_slate_application_fixture, seed_remote_clean_slate_application_fixture,
        CleanSlateApplicationFixture,
    },
    federation::account_deletion::{
        delete_account_data_with_conversations, delete_account_data_with_evidence,
    },
    federation::receipt::{AccountDeletion, AccountDeletionEvidence, I13ReceiptSigner},
};
use chrono::{DateTime, Utc};
use common::http_acceptance as http;
use serde_json::{json, Value};
use uuid::Uuid;

const ACCOUNT_DELETED: &str = "blue.catbird.chat.defs#accountDeletedEntry";

const SELF_DID: &str = "did:web:ds-deletion.selfhost.example.com";
const SELF_ENDPOINT: &str = "https://ds-deletion.selfhost.example.com";

static ENV_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// `(payload_pruned_at, ciphertext held, send payload held, I13 receipt held)` of an entry.
type Held = (Option<DateTime<Utc>>, bool, bool, bool);
const HELD: Held = (None, true, true, true);

fn pruned(at: DateTime<Utc>) -> Held {
    (Some(at), false, false, true)
}

struct Sequencer {
    pool: sqlx::PgPool,
    router: Router,
    signer: I13ReceiptSigner,
    _db: common::fresh_db::DisposableDatabase,
}

async fn sequencer() -> Sequencer {
    std::env::set_var("SERVICE_DID", SELF_DID);
    std::env::set_var("SELF_ENDPOINT", SELF_ENDPOINT);
    let db = common::fresh_db::fresh_fully_migrated_db("chat_acct_del_").await;
    let pool = db.connect(6).await;
    http::ensure_fence(&pool).await;
    let signer = common::proof_i13_signer();
    let router = http::router_for_authenticated_acceptance(pool.clone()).await;
    Sequencer {
        pool,
        router,
        signer,
        _db: db,
    }
}

async fn device(did: &str, device_id: Uuid) -> http::Device {
    let signing = http::random_p256();
    let jwk = http::public_jwk(&signing);
    let device = http::Device {
        did: did.to_owned(),
        device_id,
        jkt: http::jwk_thumbprint(&jwk),
        signing,
        jwk,
    };
    catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
        id: did.to_owned(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{did}#atproto"),
            key_type: "Multikey".to_owned(),
            controller: did.to_owned(),
            public_key_jwk: None,
            public_key_multibase: Some(catbird_server::identity::did_doc::encode_p256_multikey(
                device.signing.verifying_key(),
            )),
        }],
        service: Some(Vec::new()),
    })
    .await;
    device
}

async fn send(s: &Sequencer, fixture: &CleanSlateApplicationFixture) -> i64 {
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let body = serde_json::to_vec(&json!({ "signedRequest": fixture.signed_request })).unwrap();
    let (status, reply) = http::send(
        s.router.clone(),
        http::unsigned_json_request(&sender, "blue.catbird.chat.sendMessage", body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sendMessage: {reply}");
    reply["entry"]["seq"].as_i64().expect("entry seq")
}

async fn held(pool: &sqlx::PgPool, conversation_id: Uuid, seq: i64) -> Held {
    sqlx::query_as(
        "SELECT e.payload_pruned_at, e.accepted_payload_bytes IS NOT NULL, \
                EXISTS(SELECT 1 FROM chat.message_sends s \
                        WHERE s.conversation_id = e.conversation_id \
                          AND s.accepted_entry_seq = e.seq \
                          AND s.signed_request_bytes IS NOT NULL), \
                e.sequencer_receipt_bytes IS NOT NULL \
           FROM chat.entries e WHERE e.conversation_id = $1 AND e.seq = $2",
    )
    .bind(conversation_id)
    .bind(seq)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn now(pool: &sqlx::PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT date_trunc('milliseconds', clock_timestamp())")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn read(
    s: &Sequencer,
    reader: &http::ReadDevice,
    nsid: &str,
    cid: Uuid,
) -> (StatusCode, Value) {
    http::cache_device_did(reader).await;
    let mut query = format!("actorDeviceId={}&conversationId={cid}", reader.device_id);
    if nsid == "blue.catbird.chat.getEntries" {
        query.push_str("&afterSeq=0&limit=50");
    }
    http::send(s.router.clone(), reader.get(nsid, &query)).await
}

async fn fresh_device(pool: &sqlx::PgPool, did: &str) -> http::ReadDevice {
    let fresh = device(did, Uuid::new_v4()).await;
    let read_key = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let key = read_key.verifying_key().to_bytes().to_vec();
    let key_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
        .bind(&key)
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices(user_did,device_id,device_name,status,dpop_jkt,auth_generation, \
             capabilities,created_at,updated_at) \
         VALUES($1,$2,'fresh-recovery','active',$3,1,chat.protocol_capabilities(), \
             clock_timestamp(),clock_timestamp())",
    )
    .bind(did)
    .bind(fresh.device_id)
    .bind(&fresh.jkt)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.device_keys(user_did,device_id,key_id,signing_public_key, \
             enrollment_auth_generation,created_at) \
         VALUES($1,$2,$3,$4,1,clock_timestamp())",
    )
    .bind(did)
    .bind(fresh.device_id)
    .bind(&key_id)
    .bind(&key)
    .execute(pool)
    .await
    .unwrap();
    http::ReadDevice {
        account: fresh,
        key: read_key,
    }
}

fn evidence(entry: &Value) -> Value {
    let mut evidence = entry.clone();
    evidence.as_object_mut().unwrap().remove("$type");
    evidence
}

async fn account_deletions(s: &Sequencer, readers: &[&http::ReadDevice], cid: Uuid) -> Value {
    let mut served = Vec::new();
    for reader in readers {
        let (status, state) = read(s, reader, "blue.catbird.chat.getConversationState", cid).await;
        assert_eq!(status, StatusCode::OK, "{state}");
        served.push(state["accountDeletions"].clone());
    }
    assert!(
        served.windows(2).all(|pair| pair[0] == pair[1]),
        "{served:?}"
    );
    served.remove(0)
}

#[tokio::test]
async fn deleting_an_account_prunes_only_its_application_ciphertext() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let deleted = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x41; 32]))
        .await
        .unwrap();
    let kept = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x42; 32]))
        .await
        .unwrap();
    let deleted_seq = send(&s, &deleted).await;
    let kept_seq = send(&s, &kept).await;
    assert_eq!(
        held(&s.pool, deleted.conversation_id, deleted_seq).await,
        HELD
    );

    let at = now(&s.pool).await;
    let sequenced =
        delete_account_data_with_conversations(&s.pool, &deleted.sender_did, at, Some(&s.signer))
            .await
            .unwrap();
    assert_eq!(sequenced, 1);
    assert_eq!(
        held(&s.pool, deleted.conversation_id, deleted_seq).await,
        pruned(at)
    );
    assert_eq!(held(&s.pool, kept.conversation_id, kept_seq).await, HELD);

    let recipient = http::ReadDevice {
        account: device(&deleted.recipient_did, deleted.recipient_device_id).await,
        key: ed25519_dalek::SigningKey::from_bytes(&deleted.recipient_ed25519_seed),
    };
    let (status, page) = http::send(
        s.router.clone(),
        recipient.get(
            "blue.catbird.chat.getEntries",
            &format!(
                "actorDeviceId={}&conversationId={}&afterSeq=0&limit=50",
                deleted.recipient_device_id, deleted.conversation_id
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "getEntries: {page}");
    let entries = page["entries"].as_array().expect("entries");
    let message = entries
        .iter()
        .find(|entry| entry["seq"] == deleted_seq)
        .expect("the pruned message keeps its seq");
    assert_eq!(message["payloadPruned"], true);
    assert!(message.get("signedRequest").is_none(), "{message}");
    assert_eq!(message["sequencerReceipt"]["sequencerDid"], SELF_DID);
    assert!(entries.iter().any(|entry| {
        entry["$type"] == "blue.catbird.chat.defs#accountDeletedEntry"
            && entry["deletedDid"] == deleted.sender_did.as_str()
    }));

    delete_account_data_with_conversations(
        &s.pool,
        &deleted.sender_did,
        now(&s.pool).await,
        Some(&s.signer),
    )
    .await
    .unwrap();
    assert_eq!(
        held(&s.pool, deleted.conversation_id, deleted_seq).await,
        pruned(at)
    );
    assert_eq!(held(&s.pool, kept.conversation_id, kept_seq).await, HELD);
}

#[cfg(feature = "sim")]
#[tokio::test]
async fn a_federated_audience_is_told_of_the_prune_and_nothing_is_pruned_without_a_signer() {
    use catbird_server::sim_hooks::{scope_sim_ds, SimDsHooks, SimHttpRequest};
    use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
    use std::{future::Future, pin::Pin, sync::Arc};

    const HOME: &str = "did:web:deletion-home.example.com";

    type Reply = Pin<Box<dyn Future<Output = Result<::http::Response<Vec<u8>>, String>> + Send>>;
    fn offline(_: SimHttpRequest) -> Reply {
        Box::pin(async { Err("offline".to_owned()) })
    }
    fn hooks(signing_key_pem: Option<String>) -> Arc<SimDsHooks> {
        Arc::new(SimDsHooks {
            service_did: SELF_DID.to_owned(),
            self_endpoint: SELF_ENDPOINT.to_owned(),
            signing_key_pem,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(offline),
            dns_resolver: Arc::new(|_: &str| -> Result<Vec<std::net::IpAddr>, String> {
                Err("offline".to_owned())
            }),
            retain_application_ciphertext: false,
        })
    }
    async fn notices(pool: &sqlx::PgPool, conversation_id: Uuid) -> Vec<(String, String, Vec<u8>)> {
        sqlx::query_as(
            "SELECT id, target_ds_did, payload FROM outbound_queue \
              WHERE convo_id = $1 AND starts_with(id, 'entries-pruned-') ORDER BY id",
        )
        .bind(conversation_id.to_string())
        .fetch_all(pool)
        .await
        .unwrap()
    }

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, HOME, Some([0x43; 32]))
        .await
        .unwrap();
    let seq = send(&s, &fixture).await;
    let cid = fixture.conversation_id;
    let delete = |signing_key_pem: Option<String>, at: DateTime<Utc>| {
        scope_sim_ds(
            hooks(signing_key_pem),
            delete_account_data_with_conversations(
                &s.pool,
                &fixture.sender_did,
                at,
                Some(&s.signer),
            ),
        )
    };

    std::env::remove_var("SIGNING_KEY_PEM");
    delete(None, now(&s.pool).await).await.unwrap();
    assert_eq!(held(&s.pool, cid, seq).await, HELD);
    assert!(notices(&s.pool, cid).await.is_empty());
    let fanned_out: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT payload FROM outbound_queue \
          WHERE convo_id = $1 AND target_ds_did = $2 \
            AND method = 'blue.catbird.mlsDS.deliverGroupEntry'",
    )
    .bind(cid.to_string())
    .bind(HOME)
    .fetch_all(&s.pool)
    .await
    .unwrap();
    let deletions: Vec<serde_json::Value> = fanned_out
        .iter()
        .map(|payload| {
            serde_json::from_slice::<serde_json::Value>(payload).unwrap()["entry"].clone()
        })
        .filter(|entry| entry["$type"] == "blue.catbird.chat.defs#accountDeletedEntry")
        .collect();
    assert_eq!(deletions.len(), 1, "HOME is queued the accountDeletedEntry");
    assert_eq!(deletions[0]["deletedDid"], fixture.sender_did.as_str());
    assert!(deletions[0]["seq"].as_i64() > Some(seq));

    let pem = http::random_p256()
        .to_pkcs8_pem(LineEnding::LF)
        .unwrap()
        .to_string();
    let at = now(&s.pool).await;
    delete(Some(pem.clone()), at).await.unwrap();
    assert_eq!(held(&s.pool, cid, seq).await, pruned(at));
    let queued = notices(&s.pool, cid).await;
    assert_eq!(queued.len(), 1, "one notice for HOME");
    let (id, target, payload) = &queued[0];
    assert_eq!(id, &format!("entries-pruned-{cid}-{seq:020}-{HOME}"));
    assert_eq!(target, HOME);
    let notice: serde_json::Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(
        (&notice["sequencerDid"], &notice["homeDid"], &notice["seqs"]),
        (&json!(SELF_DID), &json!(HOME), &json!([seq]))
    );

    delete(Some(pem), now(&s.pool).await).await.unwrap();
    assert_eq!(held(&s.pool, cid, seq).await, pruned(at));
    assert_eq!(notices(&s.pool, cid).await.len(), 1);
}

#[tokio::test]
async fn an_account_deletion_is_signed_evidence_every_member_device_reads_and_no_one_else() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x44; 32]))
        .await
        .unwrap();
    let cid = fixture.conversation_id;
    let deleted = fixture.sender_did.as_str();
    let deletion_rows = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM chat.entries WHERE conversation_id = $1 AND entry_kind = $2",
        )
        .bind(cid)
        .bind(ACCOUNT_DELETED)
        .fetch_one(&s.pool)
        .await
        .unwrap()
    };

    let refused =
        delete_account_data_with_conversations(&s.pool, deleted, now(&s.pool).await, None)
            .await
            .expect_err("an unsigned accountDeletedEntry is never sequenced");
    assert_eq!(
        (refused.status(), refused.name()),
        (StatusCode::SERVICE_UNAVAILABLE, "SignerUnavailable")
    );
    assert_eq!(deletion_rows().await, 0);

    let at = now(&s.pool).await;
    assert_eq!(
        delete_account_data_with_conversations(&s.pool, deleted, at, Some(&s.signer))
            .await
            .unwrap(),
        1
    );

    let member = http::ReadDevice {
        account: device(&fixture.recipient_did, fixture.recipient_device_id).await,
        key: ed25519_dalek::SigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    };
    let (status, page) = read(&s, &member, "blue.catbird.chat.getEntries", cid).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let entry = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["$type"] == ACCOUNT_DELETED)
        .cloned()
        .expect("the accountDeletedEntry");
    let (deletion, authority) = AccountDeletion::from_entry(&entry).expect("the exact entry");
    authority
        .verify(&s.signer.verifying_key(), &deletion)
        .expect("signed by the sequencer's #mls-receipt-1 key");
    assert_eq!(
        (
            deletion.sequencer_did.as_str(),
            deletion.conversation_id,
            deletion.deleted_did.as_str(),
            deletion.deleted_at,
        ),
        (SELF_DID, cid, deleted, at)
    );
    assert_eq!(authority.key_id, format!("{SELF_DID}#mls-receipt-1"));

    let fresh = fresh_device(&s.pool, &fixture.recipient_did).await;
    assert_eq!(
        account_deletions(&s, &[&member, &fresh], cid).await,
        json!([evidence(&entry)])
    );
    let (status, page) = read(&s, &fresh, "blue.catbird.chat.getEntries", cid).await;
    assert_ne!(status, StatusCode::OK, "{page}");

    let stranger = http::seed_read_device(&s.pool).await;
    let (status, body) = read(&s, &stranger, "blue.catbird.chat.getConversationState", cid).await;
    assert_ne!(status, StatusCode::OK, "{body}");
    assert!(body.get("accountDeletions").is_none(), "{body}");
}

#[tokio::test]
async fn a_group_mirror_serves_its_stored_deletion_evidence_to_every_member_device() {
    const SEQ: &str = "did:web:ds-deletion-sequencer.example.com";
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let mirror = seed_remote_clean_slate_application_fixture(&s.pool, SELF_DID, SEQ, None)
        .await
        .unwrap();
    let cid = mirror.conversation_id;
    let member = http::ReadDevice {
        account: device(&mirror.recipient_did, mirror.recipient_device_id).await,
        key: ed25519_dalek::SigningKey::from_bytes(&mirror.recipient_ed25519_seed),
    };
    assert_eq!(account_deletions(&s, &[&member], cid).await, json!([]));

    let signer = I13ReceiptSigner::new(http::random_p256(), SEQ.to_owned());
    let deletion = AccountDeletion {
        sequencer_did: SEQ.to_owned(),
        conversation_id: cid,
        deleted_did: mirror.sender_did.clone(),
        seq: 9,
        entry_id: Uuid::new_v4(),
        deleted_at: now(&s.pool).await,
        evidence: None,
    };
    let entry = deletion.entry(&signer.sign_account_deletion(&deletion).unwrap());
    catbird_server::chat_protocol::repository::delivery::insert_transport_entry(
        &mut s.pool.acquire().await.unwrap(),
        cid,
        deletion.seq,
        deletion.entry_id,
        &serde_json::to_vec(&entry).unwrap(),
        Utc::now(),
    )
    .await
    .unwrap();

    let fresh = fresh_device(&s.pool, &mirror.recipient_did).await;
    let served = account_deletions(&s, &[&member, &fresh], cid).await;
    assert_eq!(served, json!([evidence(&entry)]));
    let mut union_entry = served[0].clone();
    union_entry["$type"] = json!(ACCOUNT_DELETED);
    let (verified, authority) = AccountDeletion::from_entry(&union_entry).unwrap();
    authority
        .verify(&signer.verifying_key(), &verified)
        .expect("served exactly as signed");
    assert_eq!(verified, deletion);
}

#[tokio::test]
async fn deletion_inventory_pages_past_one_hundred_entries_without_omission() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x53; 32]))
        .await
        .unwrap();
    let cid = fixture.conversation_id;
    let at = now(&s.pool).await;
    let key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    for n in 0..101_u128 {
        let evidence = AccountDeletionEvidence::signed_for_test(
            &key,
            fixture.sender_device_id,
            n.to_be_bytes(),
            at,
            0,
            None,
        );
        delete_account_data_with_evidence(
            &s.pool,
            &fixture.sender_did,
            at,
            Some(&s.signer),
            Some(&evidence),
        )
        .await
        .unwrap();
    }
    let reader = http::ReadDevice {
        account: device(&fixture.recipient_did, fixture.recipient_device_id).await,
        key: ed25519_dalek::SigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    };
    let nsid = "blue.catbird.chat.getConversationState";
    let (_, legacy) = read(&s, &reader, nsid, cid).await;
    assert_eq!(legacy["error"], "ProtocolUpgradeRequired", "{legacy}");
    let mut after = 0;
    let mut seqs = Vec::new();
    for count in [100, 1] {
        let query = format!(
            "actorDeviceId={}&conversationId={cid}&deletionsAfter={after}",
            reader.device_id
        );
        let (status, page) = http::send(s.router.clone(), reader.get(nsid, &query)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let entries = page["accountDeletions"].as_array().unwrap();
        assert_eq!(entries.len(), count);
        for entry in entries {
            seqs.push(entry["seq"].as_i64().unwrap());
        }
        if count == 100 {
            after = page["deletionsCursor"].as_i64().unwrap();
            assert_eq!(Some(&after), seqs.last());
        } else {
            assert!(page.get("deletionsCursor").is_none());
        }
    }
    assert_eq!(seqs.len(), 101);
    assert!(seqs.windows(2).all(|s| s[0] < s[1]));

    let wp2_query = format!(
        "actorDeviceId={}&conversationId={cid}&afterSeq=0&limit=50&includeState=true",
        reader.device_id
    );
    let (wp2_status, wp2_page) = http::send(
        s.router.clone(),
        reader.get("blue.catbird.chat.getEntries", &wp2_query),
    )
    .await;
    assert_eq!(wp2_status, StatusCode::OK, "WP-2 getEntries: {wp2_page}");
    let inline_deletions = wp2_page["conversationState"]["accountDeletions"]
        .as_array()
        .expect("WP-2 inline conversationState.accountDeletions");
    assert_eq!(inline_deletions.len(), 100);
    assert_eq!(
        wp2_page["conversationState"]["deletionsCursor"].as_i64(),
        Some(seqs[99]),
        "WP-2 inline conversationState must expose deletionsCursor for >100 deletions"
    );
}
