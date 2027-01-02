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
    federation::device_repo_proof::test_car_builder::build_signed_repo_car,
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

const DELETE_ACCOUNT_DATA: &str = "blue.catbird.chat.deleteAccountData";
/// The endpoint that ran this deletion before. This server no longer serves it.
const FORMER_DELETE_ACCOUNT_DATA: &str = "blue.catbird.partridge.deleteAccountData";

/// A service-auth token `device`'s DID signs for `nsid`, issued at `iat` and
/// valid for `lifetime` seconds.
fn service_token(device: &http::Device, nsid: &str, iat: i64, lifetime: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Signer as _, Signature};
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).unwrap());
    let input = format!(
        "{}.{}",
        encode(json!({"alg": "ES256", "typ": "JWT", "kid": format!("{}#atproto", device.did)})),
        encode(json!({
            "iss": device.did,
            "aud": catbird_server::auth::expected_mls_service_ref(),
            "lxm": nsid,
            "iat": iat,
            "exp": iat + lifetime,
            "jti": Uuid::new_v4().to_string(),
        })),
    );
    let signature: Signature = device.signing.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

/// One signed `deleteAccountData`: the device's write body and signature,
/// plus optional base64url key and revocation proofs. Each request carries a fresh service-auth token.
struct SignedDeletion {
    endpoint: &'static str,
    write_body: Vec<u8>,
    signature: Vec<u8>,
    signed_at: DateTime<Utc>,
    operation_id: [u8; 16],
    key_proof: Option<String>,
    revocation_proof: Option<String>,
}

impl SignedDeletion {
    fn new(
        device: &http::Device,
        chat_key: &ed25519_dalek::SigningKey,
        operation_id: [u8; 16],
        key_proof: Option<String>,
    ) -> Self {
        Self::new_with_proofs(device, chat_key, operation_id, key_proof, None)
    }

    fn new_with_proofs(
        device: &http::Device,
        chat_key: &ed25519_dalek::SigningKey,
        operation_id: [u8; 16],
        key_proof: Option<String>,
        revocation_proof: Option<String>,
    ) -> Self {
        Self::new_for(
            DELETE_ACCOUNT_DATA,
            device,
            chat_key,
            operation_id,
            key_proof,
            revocation_proof,
        )
    }

    /// A deletion signed for, and sent to, `endpoint`.
    fn new_for(
        endpoint: &'static str,
        device: &http::Device,
        chat_key: &ed25519_dalek::SigningKey,
        operation_id: [u8; 16],
        key_proof: Option<String>,
        revocation_proof: Option<String>,
    ) -> Self {
        use chrono::SubsecRound as _;
        use ed25519_dalek::Signer as _;
        use sha2::{Digest as _, Sha256};
        let signed_at = Utc::now().trunc_subsecs(3);
        let write_body = serde_json::to_vec(&json!({
            "operationId": hex::encode(operation_id),
            "actorDeviceId": device.device_id.to_string(),
            "endpointNsid": endpoint,
            "payloadSha256": hex::encode(Sha256::digest(b"{}")),
            "signedAt": signed_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        }))
        .unwrap();
        let signature = chat_key
            .sign(&[b"CATBIRD-PARTRIDGE-WRITE\0".as_slice(), &write_body].concat())
            .to_bytes()
            .to_vec();
        Self {
            endpoint,
            write_body,
            signature,
            signed_at,
            operation_id,
            key_proof,
            revocation_proof,
        }
    }

    fn request(&self, device: &http::Device) -> axum::http::Request<axum::body::Body> {
        self.request_with(&service_token(
            device,
            self.endpoint,
            Utc::now().timestamp(),
            60,
        ))
    }

    fn request_with(&self, token: &str) -> axum::http::Request<axum::body::Body> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let mut request = axum::http::Request::post(format!("/xrpc/{}", self.endpoint))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header(
                "catbird-partridge-write",
                URL_SAFE_NO_PAD.encode(&self.write_body),
            )
            .header(
                "catbird-partridge-write-signature",
                URL_SAFE_NO_PAD.encode(&self.signature),
            );
        if let Some(key_proof) = &self.key_proof {
            request = request.header("catbird-partridge-key-proof", key_proof);
        }
        if let Some(revocation_proof) = &self.revocation_proof {
            request = request.header("catbird-partridge-revocation-proof", revocation_proof);
        }
        request.body(axum::body::Body::from("{}")).unwrap()
    }
}

/// The real chat router over `s`'s database, with the sequencer's receipt signer.
async fn app(s: &Sequencer) -> Router {
    let resolver = std::sync::Arc::new(catbird_server::federation::DsResolver::new(
        s.pool.clone(),
        reqwest::Client::new(),
        SELF_DID.to_owned(),
        SELF_ENDPOINT.to_owned(),
        None,
        300,
    ));
    app_with_resolver(s, resolver).await
}

async fn app_with_resolver(
    s: &Sequencer,
    resolver: std::sync::Arc<catbird_server::federation::DsResolver>,
) -> Router {
    let (_, runtime) = http::router_and_runtime_for_authenticated_acceptance_with(
        s.pool.clone(),
        move |runtime| runtime.with_resolver(resolver),
    )
    .await;
    catbird_server::handlers::chat::chat_router::<http::TestState>().with_state(http::TestState {
        pool: s.pool.clone(),
        runtime,
    })
}

fn signed_device_record_car(
    device: &http::Device,
    chat_key: &ed25519_dalek::SigningKey,
) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let secret = p256::SecretKey::from_slice(&device.signing.to_bytes()).unwrap();
    let record = json!({
        "$type": "blue.catbird.chat.device",
        "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(chat_key.verifying_key().to_bytes()) },
        "algorithm": "ed25519",
        "createdAt": "2026-11-16T00:00:00Z",
    });
    let key = format!("blue.catbird.chat.device/{}", device.device_id);
    build_signed_repo_car(
        &device.did,
        "3l2aaaaaaaaaa",
        &secret,
        &[(key.as_str(), &record)],
    )
    .0
}

fn signed_device_revocation_car(
    target_device: &http::Device,
    actor_device_id: &str,
    signer_chat_key: &ed25519_dalek::SigningKey,
    reason: &str,
    created_at: DateTime<Utc>,
) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ed25519_dalek::Signer as _;
    #[derive(serde::Serialize)]
    struct TranscriptPayload<'a> {
        #[serde(rename = "repoDid")]
        repo_did: &'a str,
        #[serde(rename = "createdAt")]
        created_at: &'a str,
        #[serde(rename = "actorDeviceId")]
        actor_device_id: &'a str,
        #[serde(rename = "targetDeviceId")]
        target_device_id: &'a str,
    }
    let secret = p256::SecretKey::from_slice(&target_device.signing.to_bytes()).unwrap();
    let target_id = target_device.device_id.to_string();
    let created_at_str = created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let cbor = serde_ipld_dagcbor::to_vec(&TranscriptPayload {
        repo_did: &target_device.did,
        created_at: &created_at_str,
        actor_device_id,
        target_device_id: &target_id,
    })
    .unwrap();
    let transcript = [
        b"CATBIRD-CHAT-PDS-DEVICE-REVOCATION-V1\0".as_slice(),
        cbor.as_slice(),
    ]
    .concat();
    let sig = signer_chat_key.sign(&transcript).to_bytes();
    let record = json!({
        "$type": "blue.catbird.chat.deviceRevocation",
        "targetDeviceId": target_id,
        "actorDeviceId": actor_device_id,
        "signerPublicKey": { "$bytes": STANDARD.encode(signer_chat_key.verifying_key().to_bytes()) },
        "signature": { "$bytes": STANDARD.encode(sig) },
        "algorithm": "ed25519",
        "reason": reason,
        "createdAt": created_at_str,
    });
    let key = format!(
        "blue.catbird.chat.deviceRevocation/{}",
        target_device.device_id
    );
    build_signed_repo_car(
        &target_device.did,
        "3l2aaaaaaaaab",
        &secret,
        &[(key.as_str(), &record)],
    )
    .0
}

/// The `accountDeletedEntry` rows of `cid`.
async fn deletion_rows(pool: &sqlx::PgPool, cid: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM chat.entries WHERE conversation_id = $1 AND entry_kind = $2",
    )
    .bind(cid)
    .bind(ACCOUNT_DELETED)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_signed_deletion_carries_the_devices_exact_write_and_key_proof_and_replays_once() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x45; 32]))
        .await
        .unwrap();
    let cid = fixture.conversation_id;
    let router = app(&s).await;
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let key_proof = signed_device_record_car(&sender, &chat_key);

    // A key or revocation proof that is not base64url, or longer than the lexicon
    // admits, is refused before anything is sequenced.
    for bad in [
        "not base64url!".to_owned(),
        URL_SAFE_NO_PAD.encode(vec![0_u8; 16_385]),
    ] {
        let refused = SignedDeletion::new_for(
            DELETE_ACCOUNT_DATA,
            &sender,
            &chat_key,
            [0xB0; 16],
            Some(bad.clone()),
            None,
        );
        let (status, body) = http::send(router.clone(), refused.request(&sender)).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
            "{body}"
        );
        let refused_rev = SignedDeletion::new_for(
            DELETE_ACCOUNT_DATA,
            &sender,
            &chat_key,
            [0xB1; 16],
            Some(URL_SAFE_NO_PAD.encode(&key_proof)),
            Some(bad),
        );
        let (status, body) = http::send(router.clone(), refused_rev.request(&sender)).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
            "{body}"
        );
        assert_eq!(deletion_rows(&s.pool, cid).await, 0);
    }

    let op_id = [0xDA; 16];
    let mut signed = SignedDeletion::new_for(
        DELETE_ACCOUNT_DATA,
        &sender,
        &chat_key,
        op_id,
        Some(URL_SAFE_NO_PAD.encode(&key_proof)),
        None,
    );
    let revocation_proof = signed_device_revocation_car(
        &sender,
        &sender.device_id.to_string(),
        &chat_key,
        &format!("deleteAccountData:{}", hex::encode(op_id)),
        signed.signed_at,
    );
    signed.revocation_proof = Some(URL_SAFE_NO_PAD.encode(&revocation_proof));
    let (status, body) = http::send(router.clone(), signed.request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, cid).await, 1);

    // Every member read serves the exact bytes the device signed and sent.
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
    let carried = deletion.evidence.expect("the device's evidence");
    assert_eq!(carried.actor_write.write_body, signed.write_body);
    assert_eq!(carried.actor_write.signature, signed.signature);
    assert_eq!(carried.key_proof, Some(key_proof));
    assert_eq!(carried.revocation_proof, Some(revocation_proof));
    assert_eq!(
        account_deletions(&s, &[&member], cid).await,
        json!([evidence(&entry)])
    );

    // The identical request replays its recorded answer and sequences nothing more.
    let (status, body) = http::send(router.clone(), signed.request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, cid).await, 1);
    let (_, again) = read(&s, &member, "blue.catbird.chat.getEntries", cid).await;
    assert_eq!(
        again["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["$type"] == ACCOUNT_DELETED)
            .collect::<Vec<_>>(),
        [&entry]
    );
}

#[tokio::test]
async fn hosted_deletion_keeps_the_pds_when_peer_jobs_are_pending_failed_or_gone() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::pkcs8::{EncodePrivateKey, LineEnding};

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let f = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x45; 32]))
        .await
        .unwrap();
    let router = app(&s).await;
    let sender = device(&f.sender_did, f.sender_device_id).await;
    let key = ed25519_dalek::SigningKey::from_bytes(&f.sender_ed25519_seed);
    let op = [0x38; 16];
    let mut signed = SignedDeletion::new_for(
        DELETE_ACCOUNT_DATA,
        &sender,
        &key,
        op,
        Some(URL_SAFE_NO_PAD.encode(signed_device_record_car(&sender, &key))),
        None,
    );
    let revocation = signed_device_revocation_car(
        &sender,
        &sender.device_id.to_string(),
        &key,
        &format!("deleteAccountData:{}", hex::encode(op)),
        signed.signed_at,
    );
    signed.revocation_proof = Some(URL_SAFE_NO_PAD.encode(revocation));
    let hosted = || {
        let mut request = signed.request(&sender);
        request
            .headers_mut()
            .insert("catbird-require-erasure-completion", "1".parse().unwrap());
        request
    };
    // The home also retains a removed membership in another sequencer's history.
    let remote_group = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO chat.remote_group_memberships
        (conversation_id,user_did,sequencer_did,status,evidence_seq,evidence_entry_id,updated_at)
        VALUES($1,$2,'did:web:former-home.example.com','removed',9,$3,now())",
    )
    .bind(remote_group)
    .bind(&sender.did)
    .bind(Uuid::new_v4())
    .execute(&s.pool)
    .await
    .unwrap();
    let previous = std::env::var_os("SIGNING_KEY_PEM");
    std::env::set_var(
        "SIGNING_KEY_PEM",
        http::random_p256()
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_str(),
    );
    let (status, reply) = http::send(router.clone(), hosted()).await;
    if let Some(previous) = previous {
        std::env::set_var("SIGNING_KEY_PEM", previous);
    } else {
        std::env::remove_var("SIGNING_KEY_PEM");
    }
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{reply}");
    assert_eq!(reply["error"], "PeerErasurePending", "{reply}");
    assert_eq!(deletion_rows(&s.pool, f.conversation_id).await, 1);

    // The locally completed standalone contract remains idempotent; its cached reply
    // must never be replayed as permission for the stronger hosted operation.
    let (status, reply) = http::send(router.clone(), signed.request(&sender)).await;
    assert_eq!((status, reply), (StatusCode::OK, json!({})));
    let (status, reply) = http::send(router.clone(), hosted()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply["error"], "PeerErasurePending");
    let id = format!(
        "account-deletion-{remote_group}-{}-{}",
        sender.did,
        hex::encode(op)
    );
    let count = sqlx::query("UPDATE public.outbound_queue SET status='dead' WHERE id=$1")
        .bind(&id)
        .execute(&s.pool)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(count, 1);
    let (_, reply) = http::send(router.clone(), hosted()).await;
    assert_eq!(reply["error"], "PeerErasureUnverified", "{reply}");
    // Even a first-hop success would not prove that its downstream mirrors erased data.
    sqlx::query("UPDATE public.outbound_queue SET status='delivered' WHERE id=$1")
        .bind(&id)
        .execute(&s.pool)
        .await
        .unwrap();
    let (_, reply) = http::send(router.clone(), hosted()).await;
    assert_eq!(reply["error"], "PeerErasureUnverified", "{reply}");
    sqlx::query("DELETE FROM public.outbound_queue WHERE id=$1")
        .bind(&id)
        .execute(&s.pool)
        .await
        .unwrap();
    let (status, reply) = http::send(router, hosted()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply["error"], "PeerErasureUnverified", "{reply}");
    assert_eq!(deletion_rows(&s.pool, f.conversation_id).await, 1);
}

/// A request counts only for the name it signs and its token carries, and a finished
/// deletion never runs again, even after its stored answer expired.
#[tokio::test]
async fn a_deletion_counts_only_for_its_own_name_and_never_runs_twice() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x45; 32]))
        .await
        .unwrap();
    let cid = fixture.conversation_id;
    let router = app(&s).await;
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let key_proof = URL_SAFE_NO_PAD.encode(signed_device_record_car(&sender, &chat_key));
    let op = [0x5C; 16];
    let signed_for = |endpoint| {
        let mut signed = SignedDeletion::new_for(
            endpoint,
            &sender,
            &chat_key,
            op,
            Some(key_proof.clone()),
            None,
        );
        signed.revocation_proof = Some(URL_SAFE_NO_PAD.encode(signed_device_revocation_car(
            &sender,
            &sender.device_id.to_string(),
            &chat_key,
            &format!("deleteAccountData:{}", hex::encode(op)),
            signed.signed_at,
        )));
        signed
    };
    let minted_for = |endpoint| service_token(&sender, endpoint, Utc::now().timestamp(), 60);

    // The signature names the endpoint that ran this deletion before.
    let mut foreign_signature = signed_for(FORMER_DELETE_ACCOUNT_DATA);
    foreign_signature.endpoint = DELETE_ACCOUNT_DATA;
    let request = foreign_signature.request_with(&minted_for(DELETE_ACCOUNT_DATA));
    let (status, body) = http::send(router.clone(), request).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
        "{body}"
    );
    // The service token names it.
    let request =
        signed_for(DELETE_ACCOUNT_DATA).request_with(&minted_for(FORMER_DELETE_ACCOUNT_DATA));
    let (status, body) = http::send(router.clone(), request).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("NotAuthorized")),
        "{body}"
    );
    assert_eq!(deletion_rows(&s.pool, cid).await, 0);

    let signed = signed_for(DELETE_ACCOUNT_DATA);
    let (status, body) = http::send(router.clone(), signed.request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, cid).await, 1);
    let records = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM chat.account_deletion_receipts WHERE owner_did = $1",
        )
        .bind(&sender.did)
        .fetch_one(&s.pool)
        .await
        .unwrap()
    };
    assert_eq!(records().await, 1);

    // The same operation under a new signature replays the stored answer.
    let request = signed_for(DELETE_ACCOUNT_DATA).request(&sender);
    let (status, body) = http::send(router.clone(), request).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, cid).await, 1);

    // The stored answer lasts 7 days.
    let run_gc = catbird_server::federation::account_deletion::run_gc;
    let now = now(&s.pool).await;
    run_gc(&s.pool, now + chrono::Duration::days(6), 500)
        .await
        .unwrap();
    assert_eq!(records().await, 1);
    let swept = run_gc(&s.pool, now + chrono::Duration::days(8), 500)
        .await
        .unwrap();
    assert!(swept.account_deletion_receipts >= 1, "{swept:?}");
    assert_eq!(records().await, 0);

    // Without it, the claim still stops the same operation.
    let (status, body) = http::send(router, signed_for(DELETE_ACCOUNT_DATA).request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, cid).await, 1);
}

#[tokio::test]
async fn deletion_fetches_a_missing_device_proof_before_purge_and_replays_without_pds() {
    use axum::{extract::Query, http::HeaderMap, response::IntoResponse as _, routing::get};
    use catbird_server::federation::resolver::ValidatedRemoteDestination;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x46; 32]))
        .await
        .unwrap();
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let car = signed_device_record_car(&sender, &chat_key);
    let signed = SignedDeletion::new(&sender, &chat_key, [0xDB; 16], None);
    let rev_car = signed_device_revocation_car(
        &sender,
        &sender.device_id.to_string(),
        &chat_key,
        &format!("deleteAccountData:{}", hex::encode(signed.operation_id)),
        signed.signed_at,
    );
    let did = sender.did.clone();
    catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
        id: did.clone(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{did}#atproto"),
            key_type: "Multikey".to_owned(),
            controller: did.clone(),
            public_key_jwk: None,
            public_key_multibase: Some(catbird_server::identity::did_doc::encode_p256_multikey(
                sender.signing.verifying_key(),
            )),
        }],
        service: Some(vec![catbird_server::auth::Service {
            id: "#atproto_pds".to_owned(),
            service_type: "AtprotoPersonalDataServer".to_owned(),
            service_endpoint: "https://device-proof-pds.example".to_owned(),
        }]),
    })
    .await;

    let hits = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Router::new().route(
        "/xrpc/com.atproto.sync.getRecord",
        get({
            let hits = Arc::clone(&hits);
            let car = Arc::new(car.clone());
            let rev_car = Arc::new(rev_car.clone());
            let did = did.clone();
            let device_id = sender.device_id.to_string();
            move |Query(query): Query<std::collections::BTreeMap<String, String>>,
                  headers: HeaderMap| {
                let hits = Arc::clone(&hits);
                let car = Arc::clone(&car);
                let rev_car = Arc::clone(&rev_car);
                let did = did.clone();
                let device_id = device_id.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(query.get("did"), Some(&did));
                    assert_eq!(query.get("rkey"), Some(&device_id));
                    assert!(headers.get("authorization").is_none());
                    let bytes = match query.get("collection").map(String::as_str) {
                        Some("blue.catbird.chat.device") => car.as_ref().clone(),
                        Some("blue.catbird.chat.deviceRevocation") => rev_car.as_ref().clone(),
                        other => panic!("unexpected collection: {other:?}"),
                    };
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/vnd.ipld.car")],
                        bytes,
                    )
                        .into_response()
                }
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    let resolver = Arc::new(
        catbird_server::federation::DsResolver::new(
            s.pool.clone(),
            reqwest::Client::new(),
            SELF_DID.to_owned(),
            SELF_ENDPOINT.to_owned(),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |target_url: &str| {
            let remote = url::Url::parse(target_url).unwrap();
            let mut local = url::Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
            local.set_path(remote.path());
            local.set_query(remote.query());
            Some(Box::pin(async move {
                Ok(ValidatedRemoteDestination {
                    url: local,
                    host: "127.0.0.1".to_owned(),
                    addrs: vec![addr],
                })
            }))
        })),
    );
    let router = app_with_resolver(&s, resolver).await;
    let (status, body) = http::send(router.clone(), signed.request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let member = http::ReadDevice {
        account: device(&fixture.recipient_did, fixture.recipient_device_id).await,
        key: ed25519_dalek::SigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    };
    let (read_status, page) = read(
        &s,
        &member,
        "blue.catbird.chat.getEntries",
        fixture.conversation_id,
    )
    .await;
    assert_eq!(read_status, StatusCode::OK, "{page}");
    let entry = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["$type"] == ACCOUNT_DELETED)
        .unwrap();
    let (deletion, _) = AccountDeletion::from_entry(entry).unwrap();
    let ev = deletion.evidence.unwrap();
    assert_eq!(ev.key_proof, Some(car));
    assert_eq!(ev.revocation_proof, Some(rev_car));

    let (status, body) = http::send(router, signed.request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "idempotent replay must not contact the PDS"
    );
}

#[tokio::test]
async fn a_never_enrolled_account_deletion_fails_closed_without_spending_the_nonce() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let router = app(&s).await;
    // A DID whose DID document resolves but that never enrolled a chat device.
    let never = device(&http::random_did(), Uuid::new_v4()).await;
    let bare = |token: String| {
        axum::http::Request::post(format!("/xrpc/{DELETE_ACCOUNT_DATA}"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::from("{}"))
            .unwrap()
    };
    for _ in 0..2 {
        let token = service_token(&never, DELETE_ACCOUNT_DATA, Utc::now().timestamp(), 60);
        let (status, body) = http::send(router.clone(), bare(token)).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("NotAuthorized")),
            "{body}"
        );
    }
    // A client that believes it enrolled signs with a key this DS never saw.
    let unknown_key = ed25519_dalek::SigningKey::from_bytes(&[0x7E; 32]);
    let signed = SignedDeletion::new(&never, &unknown_key, [0x7E; 16], None);
    let (status, body) = http::send(router.clone(), signed.request(&never)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("NotAuthorized")),
        "{body}"
    );
    // Without a valid service-auth token nothing is admitted.
    let (status, _) = http::send(router.clone(), bare("not-a-token".to_owned())).await;
    assert_ne!(status, StatusCode::OK);
    let principal_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.principals WHERE user_did = $1")
            .bind(&never.did)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(principal_rows, 0, "deletion must not create an account row");
    let spent_nonces: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_jti_nonce WHERE issuer_did = $1")
            .bind(&never.did)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(spent_nonces, 0);

    // An enrolled account still needs its device's signed write.
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x46; 32]))
        .await
        .unwrap();
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let token = service_token(&sender, DELETE_ACCOUNT_DATA, Utc::now().timestamp(), 60);
    let (status, body) = http::send(router.clone(), bare(token)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
        "{body}"
    );
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 0);

    // Rejection does not create a terminal tombstone: later enrollment remains
    // possible, and the caller can then retry with a device-signed write.
    let at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO chat.principals (user_did, created_at) VALUES ($1, $2)")
        .bind(&never.did)
        .bind(at)
        .execute(&s.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices \
         (user_did, device_id, device_name, status, dpop_jkt, auth_generation, \
          capabilities, created_at, updated_at) \
         VALUES ($1, $2, 'later-enrollment', 'active', $3, 1, \
                 chat.protocol_capabilities(), $4, $4)",
    )
    .bind(&never.did)
    .bind(never.device_id)
    .bind(&never.jkt)
    .bind(at)
    .execute(&s.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_principal_without_a_device_cannot_claim_empty_account_deletion() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let never = device(&http::random_did(), Uuid::new_v4()).await;
    sqlx::query(
        "INSERT INTO chat.principals (user_did, created_at) \
         VALUES ($1, clock_timestamp())",
    )
    .bind(&never.did)
    .execute(&s.pool)
    .await
    .unwrap();
    let token = service_token(&never, DELETE_ACCOUNT_DATA, Utc::now().timestamp(), 60);
    let request = axum::http::Request::post(format!("/xrpc/{DELETE_ACCOUNT_DATA}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let (status, body) = http::send(app(&s).await, request).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("NotAuthorized")),
        "{body}"
    );
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.principals WHERE user_did = $1")
            .bind(&never.did)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 1);
}

#[tokio::test]
async fn a_device_less_remote_group_member_cannot_emit_unsigned_deletion_relay() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let never = device(&http::random_did(), Uuid::new_v4()).await;
    let conversation_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO chat.remote_group_memberships \
         (conversation_id, user_did, sequencer_did, status, evidence_seq, \
          evidence_entry_id, updated_at) \
         VALUES ($1, $2, $3, 'active', 1, $4, clock_timestamp())",
    )
    .bind(conversation_id)
    .bind(&never.did)
    .bind(SELF_DID)
    .bind(Uuid::new_v4())
    .execute(&s.pool)
    .await
    .unwrap();
    let token = service_token(&never, DELETE_ACCOUNT_DATA, Utc::now().timestamp(), 60);
    let request = axum::http::Request::post(format!("/xrpc/{DELETE_ACCOUNT_DATA}"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::from("{}"))
        .unwrap();
    let (status, body) = http::send(app(&s).await, request).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("NotAuthorized")),
        "{body}"
    );
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.remote_group_memberships \
         WHERE conversation_id = $1 AND user_did = $2",
    )
    .bind(conversation_id)
    .bind(&never.did)
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(remaining, 1);
}

#[tokio::test]
async fn service_auth_admits_a_pre_minted_token_after_the_pds_repo_is_deleted() {
    use base64::Engine as _;
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let router = app(&s).await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x47; 32]))
        .await
        .unwrap();
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    // Its DID document still names the PDS, which no longer answers at all.
    catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
        id: sender.did.clone(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{}#atproto", sender.did),
            key_type: "JsonWebKey2020".to_string(),
            controller: sender.did.clone(),
            public_key_jwk: Some(serde_json::from_value(sender.jwk.clone()).unwrap()),
            public_key_multibase: None,
        }],
        service: Some(vec![catbird_server::auth::Service {
            id: "#atproto_pds".to_string(),
            service_type: "AtprotoPersonalDataServer".to_string(),
            service_endpoint: "http://127.0.0.1:9".to_string(),
        }]),
    })
    .await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let without_proof = SignedDeletion::new(&sender, &chat_key, [0x9C; 16], None);
    // This is the only token the client captured before removing its PDS
    // account. A transient proof failure must not strand the deletion.
    let pre_minted = service_token(
        &sender,
        DELETE_ACCOUNT_DATA,
        Utc::now().timestamp() - 30,
        60,
    );
    let (status, body) = http::send(router.clone(), without_proof.request_with(&pre_minted)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("ServiceUnavailable")),
        "{body}"
    );
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 0);
    let key_proof = signed_device_record_car(&sender, &chat_key);
    let proof_header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&key_proof);
    let rev_car = signed_device_revocation_car(
        &sender,
        &sender.device_id.to_string(),
        &chat_key,
        &format!(
            "deleteAccountData:{}",
            hex::encode(without_proof.operation_id)
        ),
        without_proof.signed_at,
    );
    let rev_header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&rev_car);
    let changed_intent = SignedDeletion::new_with_proofs(
        &sender,
        &chat_key,
        [0x9D; 16],
        Some(proof_header.clone()),
        Some(rev_header.clone()),
    );
    let (status, body) = http::send(router.clone(), changed_intent.request_with(&pre_minted)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("NotAuthorized")),
        "{body}"
    );
    let signed = SignedDeletion {
        endpoint: DELETE_ACCOUNT_DATA,
        write_body: without_proof.write_body,
        signature: without_proof.signature,
        signed_at: without_proof.signed_at,
        operation_id: without_proof.operation_id,
        key_proof: Some(proof_header),
        revocation_proof: Some(rev_header),
    };
    let (status, body) = http::send(router.clone(), signed.request_with(&pre_minted)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 1);
    let (status, body) = http::send(router, signed.request_with(&pre_minted)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 1);
}

#[tokio::test]
async fn deletion_missing_device_revocation_fails_retryably_without_purge() {
    use axum::{extract::Query, response::IntoResponse as _, routing::get};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use catbird_server::federation::resolver::ValidatedRemoteDestination;
    use std::sync::Arc;

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x48; 32]))
        .await
        .unwrap();
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let key_proof = signed_device_record_car(&sender, &chat_key);
    let did = sender.did.clone();
    catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
        id: did.clone(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{did}#atproto"),
            key_type: "Multikey".to_owned(),
            controller: did.clone(),
            public_key_jwk: None,
            public_key_multibase: Some(catbird_server::identity::did_doc::encode_p256_multikey(
                sender.signing.verifying_key(),
            )),
        }],
        service: Some(vec![catbird_server::auth::Service {
            id: "#atproto_pds".to_owned(),
            service_type: "AtprotoPersonalDataServer".to_owned(),
            service_endpoint: "https://missing-rev-pds.example".to_owned(),
        }]),
    })
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Router::new().route(
        "/xrpc/com.atproto.sync.getRecord",
        get(
            |Query(_): Query<std::collections::BTreeMap<String, String>>| async move {
                (
                    StatusCode::NOT_FOUND,
                    json!({"error": "RecordNotFound"}).to_string(),
                )
                    .into_response()
            },
        ),
    );
    tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    let resolver = Arc::new(
        catbird_server::federation::DsResolver::new(
            s.pool.clone(),
            reqwest::Client::new(),
            SELF_DID.to_owned(),
            SELF_ENDPOINT.to_owned(),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |target_url: &str| {
            let remote = url::Url::parse(target_url).unwrap();
            let mut local = url::Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
            local.set_path(remote.path());
            local.set_query(remote.query());
            Some(Box::pin(async move {
                Ok(ValidatedRemoteDestination {
                    url: local,
                    host: "127.0.0.1".to_owned(),
                    addrs: vec![addr],
                })
            }))
        })),
    );
    let router = app_with_resolver(&s, resolver).await;
    let signed = SignedDeletion::new(
        &sender,
        &chat_key,
        [0x88; 16],
        Some(URL_SAFE_NO_PAD.encode(&key_proof)),
    );
    let (status, body) = http::send(router, signed.request(&sender)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("ServiceUnavailable")),
        "{body}"
    );
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 0);
}

#[tokio::test]
async fn deletion_rejects_sibling_revoked_device_non_retryably_without_purge() {
    use axum::{extract::Query, response::IntoResponse as _, routing::get};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use catbird_server::federation::resolver::ValidatedRemoteDestination;
    use std::sync::Arc;

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x49; 32]))
        .await
        .unwrap();
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let key_proof = signed_device_record_car(&sender, &chat_key);
    let sibling_id = Uuid::new_v4().to_string();
    let sibling_key = ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]);
    let signed = SignedDeletion::new(
        &sender,
        &chat_key,
        [0x89; 16],
        Some(URL_SAFE_NO_PAD.encode(&key_proof)),
    );
    let sibling_rev_car = signed_device_revocation_car(
        &sender,
        &sibling_id,
        &sibling_key,
        "revoked_by_sibling",
        signed.signed_at,
    );
    let did = sender.did.clone();
    catbird_server::auth::cache_test_did_document(catbird_server::auth::DidDocument {
        id: did.clone(),
        verification_method: vec![catbird_server::auth::VerificationMethod {
            id: format!("{did}#atproto"),
            key_type: "Multikey".to_owned(),
            controller: did.clone(),
            public_key_jwk: None,
            public_key_multibase: Some(catbird_server::identity::did_doc::encode_p256_multikey(
                sender.signing.verifying_key(),
            )),
        }],
        service: Some(vec![catbird_server::auth::Service {
            id: "#atproto_pds".to_owned(),
            service_type: "AtprotoPersonalDataServer".to_owned(),
            service_endpoint: "https://sibling-rev-pds.example".to_owned(),
        }]),
    })
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rev_bytes = Arc::new(sibling_rev_car.clone());
    let server = Router::new().route(
        "/xrpc/com.atproto.sync.getRecord",
        get(
            move |Query(query): Query<std::collections::BTreeMap<String, String>>| {
                let rev_bytes = Arc::clone(&rev_bytes);
                async move {
                    assert_eq!(
                        query.get("collection").map(String::as_str),
                        Some("blue.catbird.chat.deviceRevocation")
                    );
                    (
                        [(axum::http::header::CONTENT_TYPE, "application/vnd.ipld.car")],
                        rev_bytes.as_ref().clone(),
                    )
                        .into_response()
                }
            },
        ),
    );
    tokio::spawn(async move {
        axum::serve(listener, server).await.unwrap();
    });
    let resolver = Arc::new(
        catbird_server::federation::DsResolver::new(
            s.pool.clone(),
            reqwest::Client::new(),
            SELF_DID.to_owned(),
            SELF_ENDPOINT.to_owned(),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |target_url: &str| {
            let remote = url::Url::parse(target_url).unwrap();
            let mut local = url::Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
            local.set_path(remote.path());
            local.set_query(remote.query());
            Some(Box::pin(async move {
                Ok(ValidatedRemoteDestination {
                    url: local,
                    host: "127.0.0.1".to_owned(),
                    addrs: vec![addr],
                })
            }))
        })),
    );
    let router = app_with_resolver(&s, resolver).await;
    let (status, body) = http::send(router, signed.request(&sender)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("DeviceRevoked")),
        "{body}"
    );
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 0);
}

#[tokio::test]
async fn supplied_malformed_proofs_return_400_and_retry_past_300s_with_prior_created_at_succeeds() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let router = app(&s).await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x51; 32]))
        .await
        .unwrap();
    let sender = device(&fixture.sender_did, fixture.sender_device_id).await;
    let chat_key = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let key_proof = signed_device_record_car(&sender, &chat_key);
    let op_id = [0xEE; 16];
    let reason = format!("deleteAccountData:{}", hex::encode(op_id));
    let created_at = Utc::now() - chrono::TimeDelta::seconds(600);
    let rev_proof = signed_device_revocation_car(
        &sender,
        &sender.device_id.to_string(),
        &chat_key,
        &reason,
        created_at,
    );

    // Caller-supplied malformed CBOR/CAR proof returns 400 InvalidRequest, not 503.
    let bad_key = SignedDeletion::new_with_proofs(
        &sender,
        &chat_key,
        [0xE1; 16],
        Some(URL_SAFE_NO_PAD.encode(b"not-a-car-archive")),
        None,
    );
    let (status, body) = http::send(router.clone(), bad_key.request(&sender)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
        "malformed keyProof must be 400 InvalidRequest: {body}"
    );
    let bad_rev = SignedDeletion::new_with_proofs(
        &sender,
        &chat_key,
        [0xE2; 16],
        Some(URL_SAFE_NO_PAD.encode(&key_proof)),
        Some(URL_SAFE_NO_PAD.encode(b"not-a-car-archive")),
    );
    let (status, body) = http::send(router.clone(), bad_rev.request(&sender)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
        "malformed revocationProof must be 400 InvalidRequest: {body}"
    );
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 0);

    // A deviceRevocation createdAt > signedAt is rejected as DeviceRevoked.
    let future_rev_car = signed_device_revocation_car(
        &sender,
        &sender.device_id.to_string(),
        &chat_key,
        &reason,
        Utc::now() + chrono::TimeDelta::seconds(60),
    );
    let future_rev = SignedDeletion::new_with_proofs(
        &sender,
        &chat_key,
        op_id,
        Some(URL_SAFE_NO_PAD.encode(&key_proof)),
        Some(URL_SAFE_NO_PAD.encode(&future_rev_car)),
    );
    let (status, body) = http::send(router.clone(), future_rev.request(&sender)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("DeviceRevoked")),
        "postdated createdAt must be rejected: {body}"
    );
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 0);

    // A retry >300s later reuses the earlier createdAt (-600s) + same operationId with a fresh signedAt.
    let retried = SignedDeletion::new_with_proofs(
        &sender,
        &chat_key,
        op_id,
        Some(URL_SAFE_NO_PAD.encode(&key_proof)),
        Some(URL_SAFE_NO_PAD.encode(&rev_proof)),
    );
    let (status, body) = http::send(router, retried.request(&sender)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, fixture.conversation_id).await, 1);
}

#[tokio::test]
async fn second_device_with_a_distinct_deletion_sequences_a_new_cutoff() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let router = app(&s).await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x53; 32]))
        .await
        .unwrap();
    let cid = fixture.conversation_id;
    let sender1 = device(&fixture.sender_did, fixture.sender_device_id).await;
    let key1 = ed25519_dalek::SigningKey::from_bytes(&fixture.sender_ed25519_seed);
    let kp1 = signed_device_record_car(&sender1, &key1);
    let op1 = [0xD1; 16];
    let mut del1 = SignedDeletion::new_with_proofs(
        &sender1,
        &key1,
        op1,
        Some(URL_SAFE_NO_PAD.encode(&kp1)),
        None,
    );
    let rp1 = signed_device_revocation_car(
        &sender1,
        &sender1.device_id.to_string(),
        &key1,
        &format!("deleteAccountData:{}", hex::encode(op1)),
        del1.signed_at,
    );
    del1.revocation_proof = Some(URL_SAFE_NO_PAD.encode(&rp1));

    // Enroll a second device of the same user with its own admitted Ed25519 key while sharing
    // the account's `#atproto` identity signing key for service auth + CAR proofs.
    let jwk2 = http::public_jwk(&http::random_p256());
    let sender2 = http::Device {
        did: fixture.sender_did.clone(),
        device_id: Uuid::new_v4(),
        signing: sender1.signing.clone(),
        jkt: http::jwk_thumbprint(&jwk2),
        jwk: jwk2,
    };
    let key2 = ed25519_dalek::SigningKey::from_bytes(&[0x54; 32]);
    let pk2 = key2.verifying_key().to_bytes().to_vec();
    let key2_id: String = sqlx::query_scalar("SELECT chat.ed25519_key_id($1)")
        .bind(&pk2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO chat.devices(user_did,device_id,device_name,status,dpop_jkt,auth_generation, \
             capabilities,created_at,updated_at) \
         VALUES($1,$2,'second-device','active',$3,1,chat.protocol_capabilities(), \
             clock_timestamp(),clock_timestamp())",
    )
    .bind(&fixture.sender_did)
    .bind(sender2.device_id)
    .bind(&sender2.jkt)
    .execute(&s.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO chat.device_keys(user_did,device_id,key_id,signing_public_key, \
             enrollment_auth_generation,created_at) \
         VALUES($1,$2,$3,$4,1,clock_timestamp())",
    )
    .bind(&fixture.sender_did)
    .bind(sender2.device_id)
    .bind(&key2_id)
    .bind(&pk2)
    .execute(&s.pool)
    .await
    .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let kp2 = signed_device_record_car(&sender2, &key2);
    let op2 = [0xD2; 16];
    let mut del2 = SignedDeletion::new_with_proofs(
        &sender2,
        &key2,
        op2,
        Some(URL_SAFE_NO_PAD.encode(&kp2)),
        None,
    );
    let rp2 = signed_device_revocation_car(
        &sender2,
        &sender2.device_id.to_string(),
        &key2,
        &format!("deleteAccountData:{}", hex::encode(op2)),
        del2.signed_at,
    );
    del2.revocation_proof = Some(URL_SAFE_NO_PAD.encode(&rp2));

    let (status, body) = http::send(router.clone(), del1.request(&sender1)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(deletion_rows(&s.pool, cid).await, 1);

    let (status, body) = http::send(router, del2.request(&sender2)).await;
    assert_eq!((status, &body), (StatusCode::OK, &json!({})));
    assert_eq!(
        deletion_rows(&s.pool, cid).await,
        2,
        "a second device-authorized erasure advances the deletion boundary"
    );

    let member = http::ReadDevice {
        account: device(&fixture.recipient_did, fixture.recipient_device_id).await,
        key: ed25519_dalek::SigningKey::from_bytes(&fixture.recipient_ed25519_seed),
    };
    let (status, page) = read(&s, &member, "blue.catbird.chat.getEntries", cid).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["$type"] == ACCOUNT_DELETED)
            .count(),
        2
    );
}

/// A backup and Space records that this server kept before those services moved out are
/// erased with the account, and the recovery share leaves a tombstone. The erasure also
/// works once those tables are gone.
#[tokio::test]
async fn a_deletion_erases_what_the_former_hosts_left_here() {
    let _env = ENV_LOCK.lock().await;
    let s = sequencer().await;
    let fixture = seed_clean_slate_application_fixture(&s.pool, false, SELF_DID, Some([0x4A; 32]))
        .await
        .unwrap();
    let (did, other) = (&fixture.sender_did, &fixture.recipient_did);
    let space = "at:space/former-host/test";
    // Only this account's rows matter here, not the Space around them.
    let mut tx = s.pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    for (n, owner) in [(1_u8, did), (2, other)] {
        sqlx::query(
            "INSERT INTO partridge.recovery_shares \
               (owner_did, vdevice_id, mechanism, encrypted_share, nonce, kek_key_id, \
                fetch_verifier, created_by_device_id, created_at) \
             VALUES ($1, $2, 'passkey', $3, $4, 'test-kek-1', $5, $6, now())",
        )
        .bind(owner)
        .bind([n; 16].as_slice())
        .bind([0x66_u8; 48].as_slice())
        .bind([0x77_u8; 12].as_slice())
        .bind([0x55_u8; 32].as_slice())
        .bind(Uuid::new_v4())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO partridge.epoch_heads \
               (did, epoch_number, epoch_head, previous_epoch_head, epoch_public, \
                epoch_public_bytes, attestation_key_id, received_at) \
             VALUES ($1, 0, $2, NULL, '{\"epochNumber\":0}'::jsonb, 17, 'test-key', now())",
        )
        .bind(owner)
        .bind([n; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.managed_space_members \
               (space_uri, member_did, can_read, can_write, updated_at) \
             VALUES ($1, $2, true, false, now())",
        )
        .bind(space)
        .bind(owner)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.conversation_space_writers \
               (space_uri, writer_did, repo_rev, space_rev, data_cid, updated_at) \
             VALUES ($1, $2, '3l2aaaaaaaaaa', $3, $4, now())",
        )
        .bind(space)
        .bind(owner)
        .bind(format!("3l2aaaaaaaaa{}", char::from(b'a' + n)))
        .bind([n; 32].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.conversation_space_records \
               (space_uri, writer_did, collection, rkey, cid, record_cbor, repo_rev, updated_at) \
             VALUES ($1, $2, 'blue.catbird.partridge.batch', 'self', 'test-cid', $3, \
                     '3l2aaaaaaaaaa', now())",
        )
        .bind(space)
        .bind(owner)
        .bind([0xA0_u8].as_slice())
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO chat.space_credential_jtis \
               (jti, space_uri, writer_did, expires_at, created_at) \
             VALUES ($1, $2, $3, now() + interval '1 hour', now())",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(space)
        .bind(owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query("SET LOCAL session_replication_role = 'origin'")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let at = now(&s.pool).await;
    delete_account_data_with_conversations(&s.pool, did, at, Some(&s.signer))
        .await
        .unwrap();
    let left = |owner: String| {
        let pool = s.pool.clone();
        async move {
            sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64)>(
                "SELECT (SELECT count(*) FROM partridge.recovery_shares \
                          WHERE owner_did = $1 AND encrypted_share IS NOT NULL), \
                        (SELECT count(*) FROM partridge.epoch_heads WHERE did = $1), \
                        (SELECT count(*) FROM chat.managed_space_members WHERE member_did = $1), \
                        (SELECT count(*) FROM chat.conversation_space_writers \
                          WHERE writer_did = $1 AND space_uri = 'at:space/former-host/test'), \
                        (SELECT count(*) FROM chat.conversation_space_records WHERE writer_did = $1), \
                        (SELECT count(*) FROM chat.space_credential_jtis \
                          WHERE writer_did = $1 AND revoked_at IS NULL)",
            )
            .bind(owner)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(left(did.clone()).await, (0, 0, 0, 0, 0, 0));
    assert_eq!(
        left(other.clone()).await,
        (1, 1, 1, 1, 1, 1),
        "others keep theirs"
    );
    let tombstones: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM partridge.recovery_shares s \
           JOIN partridge.recovery_share_events e USING (owner_did, vdevice_id) \
          WHERE s.owner_did = $1 AND s.deleted_at IS NOT NULL AND e.kind = 'purge'",
    )
    .bind(did)
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(tombstones, 1);

    for statement in [
        "DROP SCHEMA partridge CASCADE",
        "DROP TABLE chat.conversation_space_records, chat.managed_space_members, \
                    chat.conversation_space_writers, chat.space_credential_jtis CASCADE",
    ] {
        sqlx::query(statement).execute(&s.pool).await.unwrap();
    }
    delete_account_data_with_conversations(&s.pool, other, at, Some(&s.signer))
        .await
        .unwrap();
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
