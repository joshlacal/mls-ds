//! Integration tests and 1,000-writer scrollback benchmark for `archive-indexer`.
//!
//! Covers:
//! 1. `/health` liveness endpoint matching `catbird-archive-indexer.service` (`:3050`).
//! 2. Happy-path `putChannelArchiveBatch` + `getChannelArchivePage` (backward `beforeSeq`,
//!    forward `afterSeq`, `eraId` filtering, deterministic `eraLink` delivery).
//! 3. Junk-write refusal (missing/expired/wrong-aud/wrong-convo/wrong-did/untrusted-sequencer/
//!    high-S tokens; forged writerSignature; mismatched batchSha256 & writerKeyId; forged/wrong-
//!    epoch/wrong-sender I13 receipts).
//! 4. Kicked-member immediate read & write refusal + cross-sequencer spoofing refusal.
//! 5. Multi-writer (sender + up to 2 witness copies per seq) & strict per-writer entry/byte quota
//!    enforcement (`QuotaExceeded`).
//! 6. Signed `authorRedaction` (inline & standalone) and sequencer-signed `accountDeletedEntry`
//!    immediate purge across sender + witness rows + stale witness re-insertion prevention.
//! 7. 1,000-writer scrollback benchmark verifying **< 250 ms p95** for 50-message page reads!

use std::{sync::Arc, time::Instant};

use archive_indexer::{
    config::{Config, MAX_ERA_LINKS_PER_WRITER},
    crypto::{
        author_redaction_transcript, compute_batch_sha256, ed25519_key_id,
        writer_batch_signing_bytes, CHANNEL_ARCHIVE_TOKEN_JWT_TYP,
    },
    http::{build_router, wire_json_bytes, AppState},
    keys::StaticKeyResolver,
    store::ArchiveStore,
};
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use petrel_catbird::generated::blue::catbird::partridge::{
    defs::{
        OriginalSenderArchiveAttestation, Redaction, SealedMessage, SequencerReceipt,
        SpaceBatchRedaction,
    },
    put_channel_archive_batch::{IndexedEraLink, Input as PutBatchInput},
};
use petrel_core::{Bytes as PetrelBytes, Did};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tower::ServiceExt as _;
use uuid::Uuid;

const SEQ_DID: &str = "did:web:chat.catbird.blue";
const SEQ_KID_FULL: &str = "did:web:chat.catbird.blue#mls-receipt-1";
const INDEXER_DID: &str = "did:web:archive.catbird.blue";

struct MemberDevice {
    did: String,
    device_id: Uuid,
    ed25519: Ed25519SigningKey,
}

impl MemberDevice {
    fn new(index: u32) -> Self {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&index.to_be_bytes());
        seed[4..20].copy_from_slice(Uuid::new_v4().as_bytes());
        seed[20..].copy_from_slice(&[0x55; 12]);
        let ed25519 = Ed25519SigningKey::from_bytes(&seed);
        let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
        let hash = Sha256::digest(format!("member-{index}-{}", Uuid::new_v4()).as_bytes());
        let suffix: String = hash
            .iter()
            .take(24)
            .map(|b| alphabet[(*b as usize) % 32] as char)
            .collect();
        Self {
            did: format!("did:plc:{suffix}"),
            device_id: Uuid::new_v4(),
            ed25519,
        }
    }

    fn pubkey(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }

    fn key_id(&self) -> String {
        ed25519_key_id(&self.pubkey())
    }
}

#[allow(clippy::too_many_arguments)]
fn mint_channel_archive_jwt(
    seq_sk: &P256SigningKey,
    iss: &str,
    kid: &str,
    aud: &str,
    conversation_id: Uuid,
    generation: u64,
    member_did: &str,
    device_id: Uuid,
    iat: i64,
    exp: i64,
) -> String {
    let header = json!({
        "alg": "ES256",
        "typ": CHANNEL_ARCHIVE_TOKEN_JWT_TYP,
        "kid": kid,
    });
    let claims = json!({
        "iss": iss,
        "aud": aud,
        "sub": conversation_id.hyphenated().to_string(),
        "gen": generation,
        "did": member_did,
        "deviceId": device_id.hyphenated().to_string(),
        "iat": iat,
        "exp": exp,
        "jti": Uuid::new_v4().hyphenated().to_string(),
    });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig: P256Signature = seq_sk.sign(signing_input.as_bytes());
    let low_s = sig.normalize_s();
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(low_s.to_bytes())
    )
}

#[allow(clippy::too_many_arguments)]
fn build_sealed_message(
    seq_sk: &P256SigningKey,
    sequencer_did: &str,
    sequencer_kid: &str,
    conversation_id: Uuid,
    generation: i64,
    epoch: i64,
    seq: i64,
    sender: &MemberDevice,
    ciphertext_len: usize,
) -> SealedMessage {
    let convo_str = conversation_id.hyphenated().to_string();
    let entry_id = Uuid::new_v4().hyphenated().to_string();
    let message_id = format!("msg-{seq}-{}", &entry_id[..8]);
    let group_id = [0x42_u8; 32];
    let archive_commitment: [u8; 32] = Sha256::digest(format!("commit-{seq}").as_bytes()).into();
    let issued_at_ms = Utc::now().timestamp_millis();

    let sender_pk = sender.pubkey();
    let sender_dev_str = sender.device_id.hyphenated().to_string();
    let osa_transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
        &sender.did,
        &sender_dev_str,
        &sender_pk,
        &convo_str,
        &message_id,
        &archive_commitment,
    );
    let osa_sig = sender.ed25519.sign(&osa_transcript).to_bytes();

    let receipt_payload = labyrinth_protocol::receipt::SequencerReceiptPayload {
        sequencer_did: sequencer_did.to_owned(),
        conversation_id: convo_str.clone(),
        group_id: group_id.to_vec(),
        epoch: epoch as u64,
        sender_device_did_url: format!("{}#{}", sender.did, sender_dev_str),
        entry_id: entry_id.clone(),
        archive_commitment,
        seq: seq as u64,
        issued_at_ms,
    };
    let signed_receipt = labyrinth_protocol::receipt::sign_sequencer_receipt(
        seq_sk,
        sequencer_kid,
        &receipt_payload,
    )
    .expect("sign I13 receipt");

    let receipt_dto = SequencerReceipt::new(
        convo_str,
        generation,
        PetrelBytes(group_id.to_vec()),
        epoch,
        entry_id,
        seq,
        Did::parse(&sender.did).unwrap(),
        sender_dev_str.clone(),
        PetrelBytes(archive_commitment.to_vec()),
        issued_at_ms,
        Did::parse(sequencer_did).unwrap(),
        sequencer_kid.to_owned(),
        PetrelBytes(signed_receipt.signature.to_vec()),
        OriginalSenderArchiveAttestation::new(
            Did::parse(&sender.did).unwrap(),
            sender_dev_str,
            PetrelBytes(sender_pk.to_vec()),
            PetrelBytes(osa_sig.to_vec()),
        ),
    );

    let mut ciphertext = vec![0xAB_u8; ciphertext_len.max(80)];
    ciphertext[..8].copy_from_slice(&(seq as u64).to_be_bytes());
    let mut item = SealedMessage::new(
        message_id,
        issued_at_ms,
        PetrelBytes(vec![0x11_u8; 12]),
        PetrelBytes(sender_pk.to_vec()),
        PetrelBytes(ciphertext),
    );
    item.seq = Some(seq);
    item.sequencer_receipt = Some(Box::new(receipt_dto));
    item
}

#[allow(clippy::too_many_arguments)]
fn build_signed_put_batch(
    conversation_id: Uuid,
    generation: i64,
    era_id: i64,
    epoch: i64,
    writer: &MemberDevice,
    is_witness: bool,
    mut items: Vec<SealedMessage>,
    era_link: Option<IndexedEraLink>,
    redactions: Option<Vec<SpaceBatchRedaction>>,
) -> PutBatchInput {
    // Match `labyrinth::channel_archive::seal_channel_message`: witness copies seal
    // `signedEncMessage` under the witness's own Ed25519 key while leaving
    // `receipt.originalSenderAttestation.senderTransportPubkey` as the original author's key.
    if is_witness {
        for item in &mut items {
            item.sender_transport_pubkey = PetrelBytes(writer.pubkey().to_vec());
        }
    }
    let first_seq = items.iter().map(|i| i.seq.unwrap_or(1)).min().unwrap_or(1);
    let batch_sha = compute_batch_sha256(&items, era_link.as_ref());
    let convo_str = conversation_id.hyphenated().to_string();
    let dev_str = writer.device_id.hyphenated().to_string();
    let transcript = writer_batch_signing_bytes(
        &convo_str,
        generation,
        era_id,
        epoch,
        first_seq,
        &writer.did,
        &dev_str,
        is_witness,
        &batch_sha,
    );
    let sig = writer.ed25519.sign(&transcript).to_bytes();
    let mut input = PutBatchInput::new(
        convo_str,
        generation,
        era_id,
        epoch,
        first_seq,
        Did::parse(&writer.did).unwrap(),
        dev_str,
        writer.key_id(),
        PetrelBytes(writer.pubkey().to_vec()),
        PetrelBytes(batch_sha.to_vec()),
        PetrelBytes(sig.to_vec()),
        items,
    );
    input.is_witness = Some(is_witness);
    input.era_link = era_link;
    input.redactions = redactions;
    input
}

fn sign_account_deleted_entry(
    seq_sk: &P256SigningKey,
    sequencer_did: &str,
    full_kid: &str,
    conversation_id: Uuid,
    deleted_did: &str,
    seq: i64,
) -> Value {
    let entry_id = Uuid::new_v4();
    let now = Utc::now();
    let deleted_at_text = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let convo_str = conversation_id.hyphenated().to_string();
    let entry_str = entry_id.hyphenated().to_string();
    let seq_str = seq.to_string();

    let mut deletion_bytes = b"catbird-mls-account-deletion-v1\0".to_vec();
    for field in [
        sequencer_did,
        &convo_str,
        deleted_did,
        &seq_str,
        &entry_str,
        &deleted_at_text,
    ] {
        deletion_bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        deletion_bytes.extend_from_slice(field.as_bytes());
    }
    let mut auth_bytes = b"catbird-mls-account-deletion-authority-v2\0".to_vec();
    auth_bytes.extend_from_slice(&(full_kid.len() as u32).to_be_bytes());
    auth_bytes.extend_from_slice(full_kid.as_bytes());
    auth_bytes.extend_from_slice(&deletion_bytes);

    let sig: P256Signature = seq_sk.sign(&auth_bytes);
    let low_s = sig.normalize_s();

    json!({
        "$type": "blue.catbird.chat.defs#accountDeletedEntry",
        "conversationId": convo_str,
        "deletedDid": deleted_did,
        "entryId": entry_str,
        "receivedAt": deleted_at_text,
        "seq": seq,
        "sequencerDid": sequencer_did,
        "sequencerAuthority": {
            "sequencerDid": sequencer_did,
            "keyId": full_kid,
            "signature": { "$bytes": STANDARD.encode(low_s.to_bytes()) },
        }
    })
}

async fn send_json(router: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn setup_test_app(
    customize_config: impl FnOnce(&mut Config),
) -> (TempDir, Router, P256SigningKey, Arc<StaticKeyResolver>) {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = Config::for_test(INDEXER_DID, dir.path().to_path_buf());
    cfg.trusted_sequencers.insert(SEQ_DID.to_owned());
    customize_config(&mut cfg);

    let store = ArchiveStore::open(&cfg.sqlite_path(), cfg.max_conns)
        .await
        .expect("open store");
    let seq_sk = P256SigningKey::from_bytes((&[0x29_u8; 32]).into()).unwrap();
    let resolver = Arc::new(StaticKeyResolver::new());
    resolver.insert(SEQ_KID_FULL, *seq_sk.verifying_key());

    let state = AppState::new(cfg, store, resolver.clone());
    let router = build_router(state);
    (dir, router, seq_sk, resolver)
}

#[tokio::test]
async fn test_health_endpoint_ok() {
    let (_dir, router, _seq_sk, _res) = setup_test_app(|_| {}).await;
    let req = Request::builder()
        .method("GET")
        .uri("/health")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(body["serviceDid"], INDEXER_DID);
}

#[tokio::test]
async fn test_put_and_get_page_happy_path_with_era_link_and_pagination() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|_| {}).await;
    let convo = Uuid::new_v4();
    let alice = MemberDevice::new(1);
    let now = Utc::now().timestamp();
    let token = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &alice.did,
        alice.device_id,
        now,
        now + 300,
    );

    // Push era 0 (seqs 1..=3) and era 1 (seqs 4..=5) with an eraLink.
    let items_era0: Vec<SealedMessage> = (1..=3)
        .map(|s| build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, s, &alice, 128))
        .collect();
    let batch0 = build_signed_put_batch(convo, 0, 0, 0, &alice, false, items_era0, None, None);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(wire_json_bytes(&batch0).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK, "batch0={body}");
    assert_eq!(body["stored"], true);
    assert_eq!(body["itemCount"], 3);

    let items_era1: Vec<SealedMessage> = (4..=5)
        .map(|s| build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 1, s, &alice, 128))
        .collect();
    let era_link = IndexedEraLink::new(1, 1, PetrelBytes(vec![0xEE_u8; 64]));
    let batch1 = build_signed_put_batch(
        convo,
        0,
        1,
        1,
        &alice,
        false,
        items_era1,
        Some(era_link),
        None,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(wire_json_bytes(&batch1).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK, "batch1={body}");
    assert_eq!(body["itemCount"], 2);

    // Backward scrollback page 1 (limit=2 -> seqs 5, 4, hasMore=true, nextBeforeSeq=4, eraLinks present).
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0&limit=2"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, page1) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK, "page1={page1}");
    assert_eq!(page1["hasMore"], true);
    assert_eq!(page1["nextBeforeSeq"], 4);
    let seqs1: Vec<i64> = page1["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["item"]["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs1, vec![5, 4]);
    assert_eq!(page1["eraLinks"].as_array().unwrap().len(), 1);
    assert_eq!(page1["eraLinks"][0]["eraId"], 1);

    // Page 2 with beforeSeq=4 & eraId=0 -> seqs 3, 2, 1.
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0&beforeSeq=4&eraId=0&limit=10"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, page2) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK, "page2={page2}");
    assert_eq!(page2["hasMore"], false);
    let seqs2: Vec<i64> = page2["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["item"]["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs2, vec![3, 2, 1]);

    // Forward catch-up with afterSeq=2 -> seqs 3, 4, 5.
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0&afterSeq=2&limit=10"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, fwd) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK, "fwd={fwd}");
    let seqs_fwd: Vec<i64> = fwd["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["item"]["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs_fwd, vec![3, 4, 5]);
}

#[tokio::test]
async fn test_junk_write_refusal() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|_| {}).await;
    let convo = Uuid::new_v4();
    let alice = MemberDevice::new(10);
    let bob = MemberDevice::new(11);
    let now = Utc::now().timestamp();

    let valid_token = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &alice.did,
        alice.device_id,
        now,
        now + 300,
    );
    let valid_item =
        build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, 1, &alice, 128);
    let valid_batch = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &alice,
        false,
        vec![valid_item.clone()],
        None,
        None,
    );

    // 1. Missing Authorization header -> 401 InvalidArchiveToken.
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(wire_json_bytes(&valid_batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "InvalidArchiveToken");

    // 2. Wrong aud -> 401 InvalidArchiveToken.
    let wrong_aud = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        "did:web:evil-indexer.org",
        convo,
        0,
        &alice.did,
        alice.device_id,
        now,
        now + 300,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {wrong_aud}"))
        .body(Body::from(wire_json_bytes(&valid_batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "InvalidArchiveToken");

    // 3. Token signed for Bob used to push Alice's writerDid -> 403 NotAuthorized.
    let bob_token = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &bob.did,
        bob.device_id,
        now,
        now + 300,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bob_token}"))
        .body(Body::from(wire_json_bytes(&valid_batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "NotAuthorized");

    // 4. Tampered batchSha256 -> 400 BatchHashMismatch.
    let mut bad_hash = valid_batch.clone();
    bad_hash.batch_sha256 = PetrelBytes(vec![0xFF_u8; 32]);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {valid_token}"))
        .body(Body::from(wire_json_bytes(&bad_hash).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "BatchHashMismatch");

    // 5. Forged writerSignature -> 400 InvalidSignature.
    let mut bad_sig = valid_batch.clone();
    let mut flipped = bad_sig.writer_signature.0.as_slice().to_vec();
    flipped[0] ^= 0xFF;
    bad_sig.writer_signature = PetrelBytes(flipped);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {valid_token}"))
        .body(Body::from(wire_json_bytes(&bad_sig).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "InvalidSignature");

    // 6. Forged I13 receipt signature -> 400 InvalidReceipt.
    let mut forged_item = valid_item.clone();
    let receipt = forged_item.sequencer_receipt.as_mut().unwrap();
    let mut r_sig = receipt.signature.0.as_slice().to_vec();
    r_sig[0] ^= 0xAA;
    receipt.signature = PetrelBytes(r_sig);
    let forged_batch =
        build_signed_put_batch(convo, 0, 0, 0, &alice, false, vec![forged_item], None, None);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {valid_token}"))
        .body(Body::from(wire_json_bytes(&forged_batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "InvalidReceipt");

    // 7. Untrusted rogue sequencer key -> 403 NotAuthorized.
    let rogue_sk = P256SigningKey::from_bytes((&[0x77_u8; 32]).into()).unwrap();
    let rogue_token = mint_channel_archive_jwt(
        &rogue_sk,
        "did:web:rogue-ds.org",
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &alice.did,
        alice.device_id,
        now,
        now + 300,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {rogue_token}"))
        .body(Body::from(wire_json_bytes(&valid_batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "NotAuthorized");

    // 8. Witness item whose senderTransportPubkey != writerTransportPubkey -> 400 InvalidReceipt.
    let witness_bob = MemberDevice::new(11);
    let bob_tok = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &witness_bob.did,
        witness_bob.device_id,
        now,
        now + 300,
    );
    let mismatched_witness_item = valid_item.clone(); // still carries Alice's pubkey, not Bob's
    let batch_sha = compute_batch_sha256(std::slice::from_ref(&mismatched_witness_item), None);
    let convo_str = convo.hyphenated().to_string();
    let bob_dev_str = witness_bob.device_id.hyphenated().to_string();
    let transcript = writer_batch_signing_bytes(
        &convo_str,
        0,
        0,
        0,
        1,
        &witness_bob.did,
        &bob_dev_str,
        true,
        &batch_sha,
    );
    let mut bad_witness_batch = PutBatchInput::new(
        convo_str,
        0,
        0,
        0,
        1,
        Did::parse(&witness_bob.did).unwrap(),
        bob_dev_str,
        witness_bob.key_id(),
        PetrelBytes(witness_bob.pubkey().to_vec()),
        PetrelBytes(batch_sha.to_vec()),
        PetrelBytes(witness_bob.ed25519.sign(&transcript).to_bytes().to_vec()),
        vec![mismatched_witness_item],
    );
    bad_witness_batch.is_witness = Some(true);
    let req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
        .body(Body::from(wire_json_bytes(&bad_witness_batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "InvalidReceipt");

    // Verify ZERO junk rows were stored!
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {valid_token}"))
        .body(Body::empty())
        .unwrap();
    let (status, page) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["entries"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_kicked_member_immediate_read_and_write_refusal() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|_| {}).await;
    let convo = Uuid::new_v4();
    let other_convo = Uuid::new_v4();
    let kicked_bob = MemberDevice::new(20);
    let now = Utc::now().timestamp();

    // Expired token (kicked member cannot renew from mls-ds) -> immediate 401 ArchiveTokenExpired.
    let expired_token = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &kicked_bob.did,
        kicked_bob.device_id,
        now - 301,
        now - 1,
    );
    let item = build_sealed_message(
        &seq_sk,
        SEQ_DID,
        SEQ_KID_FULL,
        convo,
        0,
        0,
        1,
        &kicked_bob,
        96,
    );
    let batch = build_signed_put_batch(convo, 0, 0, 0, &kicked_bob, false, vec![item], None, None);

    let put_req = Request::builder()
        .method("POST")
        .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {expired_token}"))
        .body(Body::from(wire_json_bytes(&batch).unwrap()))
        .unwrap();
    let (status, body) = send_json(&router, put_req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "ArchiveTokenExpired");

    let get_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {expired_token}"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send_json(&router, get_req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "ArchiveTokenExpired");

    // Token minted for another channel `other_convo` cannot read or write `convo` -> 403 NotAuthorized.
    let wrong_convo_token = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        other_convo,
        0,
        &kicked_bob.did,
        kicked_bob.device_id,
        now,
        now + 300,
    );
    let get_req = Request::builder()
        .method("GET")
        .uri(format!(
            "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {wrong_convo_token}"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send_json(&router, get_req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "NotAuthorized");
}

#[tokio::test]
async fn test_multi_writer_sender_plus_two_witnesses_and_quota_enforcement() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|cfg| {
        cfg.max_entries_per_writer_per_convo = 3;
        cfg.max_bytes_per_writer_per_convo = 100_000;
    })
    .await;

    let convo = Uuid::new_v4();
    let sender = MemberDevice::new(30);
    let w1 = MemberDevice::new(31);
    let w2 = MemberDevice::new(32);
    let w3 = MemberDevice::new(33);
    let now = Utc::now().timestamp();

    let item_seq1 =
        build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, 1, &sender, 128);

    // 1. Original sender pushes seq 1.
    let s_tok = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &sender.did,
        sender.device_id,
        now,
        now + 300,
    );
    let b_sender = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &sender,
        false,
        vec![item_seq1.clone()],
        None,
        None,
    );
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {s_tok}"))
            .body(Body::from(wire_json_bytes(&b_sender).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "sender={resp}");
    assert_eq!(resp["itemCount"], 1);

    // 2. Witnesses w1, w2, w3 all attempt to push witness copies of seq 1.
    // Only w1 and w2 are stored; w3 is capped by MAX_WITNESSES_PER_SEQ = 2!
    for (idx, w) in [&w1, &w2, &w3].into_iter().enumerate() {
        let tok = mint_channel_archive_jwt(
            &seq_sk,
            SEQ_DID,
            "#mls-receipt-1",
            INDEXER_DID,
            convo,
            0,
            &w.did,
            w.device_id,
            now,
            now + 300,
        );
        let batch =
            build_signed_put_batch(convo, 0, 0, 0, w, true, vec![item_seq1.clone()], None, None);
        let (st, resp) = send_json(
            &router,
            Request::builder()
                .method("POST")
                .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .body(Body::from(wire_json_bytes(&batch).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "witness {idx}={resp}");
        if idx < 2 {
            assert_eq!(resp["itemCount"], 1);
        } else {
            assert_eq!(resp["itemCount"], 0, "3rd witness copy must be dropped");
        }
    }

    // Page returns exactly 3 entries for seq 1: sender first, then 2 witnesses.
    let (st, page) = send_json(
        &router,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {s_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let entries = page["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["writerDid"], sender.did);
    assert_eq!(entries[0]["isWitness"], false);
    assert_eq!(entries[1]["isWitness"], true);
    assert_eq!(entries[2]["isWitness"], true);

    // 3. Quota enforcement: sender already has 1 entry (limit=3); adding 3 more -> QuotaExceeded!
    let extra_items: Vec<SealedMessage> = (2..=4)
        .map(|s| build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, s, &sender, 128))
        .collect();
    let over_batch =
        build_signed_put_batch(convo, 0, 0, 0, &sender, false, extra_items, None, None);
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {s_tok}"))
            .body(Body::from(wire_json_bytes(&over_batch).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "quota={resp}");
    assert_eq!(resp["error"], "QuotaExceeded");
}

#[tokio::test]
async fn test_signed_author_redaction_and_account_deleted_entry_purge() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|_| {}).await;
    let convo = Uuid::new_v4();
    let convo_str = convo.hyphenated().to_string();
    let alice = MemberDevice::new(40);
    let bob = MemberDevice::new(41);
    let carol = MemberDevice::new(42);
    let now = Utc::now().timestamp();

    let alice_tok = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &alice.did,
        alice.device_id,
        now,
        now + 300,
    );
    let bob_tok = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &bob.did,
        bob.device_id,
        now,
        now + 300,
    );
    let carol_tok = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &carol.did,
        carol.device_id,
        now,
        now + 300,
    );

    // Alice sends seq 1 & seq 2; Bob witnesses seq 1 & sends seq 3.
    let alice_m1 =
        build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, 1, &alice, 128);
    let alice_m2 =
        build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, 2, &alice, 128);
    let bob_m3 = build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, 3, &bob, 128);

    let b_alice = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &alice,
        false,
        vec![alice_m1.clone(), alice_m2.clone()],
        None,
        None,
    );
    let (st, _) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {alice_tok}"))
            .body(Body::from(wire_json_bytes(&b_alice).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Bob witnesses alice_m1 and pushes his own bob_m3.
    let b_bob_w = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &bob,
        true,
        vec![alice_m1.clone()],
        None,
        None,
    );
    let (st, _) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
            .body(Body::from(wire_json_bytes(&b_bob_w).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let b_bob = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &bob,
        false,
        vec![bob_m3.clone()],
        None,
        None,
    );
    let (st, _) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
            .body(Body::from(wire_json_bytes(&b_bob).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Forged authorRedaction (Bob trying to redact Alice's m1 with Bob's key) -> rejected!
    let forged_tx = author_redaction_transcript(&alice.did, &convo_str, &alice_m1.message_id);
    let forged_sig = bob.ed25519.sign(&forged_tx).to_bytes();
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.purgeChannelArchive")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "authorRedaction": {
                        "conversationId": convo_str,
                        "authorDid": alice.did,
                        "messageId": alice_m1.message_id,
                        "transportPubkey": { "$bytes": STANDARD.encode(bob.pubkey()) },
                        "sig": { "$bytes": STANDARD.encode(forged_sig) },
                    }
                }))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "forged redaction={resp}");

    // 2. Valid Alice-signed authorRedaction for m1 purges BOTH Alice's copy AND Bob's witness copy!
    let valid_tx = author_redaction_transcript(&alice.did, &convo_str, &alice_m1.message_id);
    let valid_sig = alice.ed25519.sign(&valid_tx).to_bytes();
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.purgeChannelArchive")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "authorRedaction": {
                        "conversationId": convo_str,
                        "authorDid": alice.did,
                        "messageId": alice_m1.message_id,
                        "transportPubkey": { "$bytes": STANDARD.encode(alice.pubkey()) },
                        "sig": { "$bytes": STANDARD.encode(valid_sig) },
                    }
                }))
                .unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid authorRedaction={resp}");
    assert_eq!(resp["purgedCount"], 2, "must purge sender + witness copies");

    // Late witness Carol attempting to re-insert redacted m1 is silently skipped!
    let b_carol_late = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &carol,
        true,
        vec![alice_m1.clone()],
        None,
        None,
    );
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {carol_tok}"))
            .body(Body::from(wire_json_bytes(&b_carol_late).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        resp["itemCount"], 0,
        "redacted item must never be re-inserted"
    );

    // 3. Forged accountDeletedEntry (wrong key) -> rejected!
    let wrong_sk = P256SigningKey::from_bytes((&[0x88_u8; 32]).into()).unwrap();
    let forged_del =
        sign_account_deleted_entry(&wrong_sk, SEQ_DID, SEQ_KID_FULL, convo, &alice.did, 10);
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.purgeChannelArchive")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "accountDeletedEntry": forged_del })).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "forged accountDeleted={resp}");
    assert_eq!(resp["error"], "InvalidSignature");

    // 4. Valid sequencer-signed accountDeletedEntry for Alice purges Alice's remaining m2
    //    while preserving Bob's m3!
    let valid_del =
        sign_account_deleted_entry(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, &alice.did, 10);
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.purgeChannelArchive")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "accountDeletedEntry": valid_del })).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid accountDeleted={resp}");
    assert_eq!(resp["purgedCount"], 1);

    // Remaining page contains ONLY Bob's seq 3!
    let (st, page) = send_json(
        &router,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let entries = page["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["writerDid"], bob.did);
    assert_eq!(entries[0]["item"]["seq"], 3);

    // Also test inline redaction on putChannelArchiveBatch for Bob's own message.
    let bob_red_tx = author_redaction_transcript(&bob.did, &convo_str, &bob_m3.message_id);
    let bob_red_sig = bob.ed25519.sign(&bob_red_tx).to_bytes();
    let mut red_obj = Redaction::new();
    red_obj.transport_pubkey = Some(PetrelBytes(bob.pubkey().to_vec()));
    red_obj.sig = Some(PetrelBytes(bob_red_sig.to_vec()));
    let bob_m4 = build_sealed_message(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, 0, 0, 4, &bob, 128);
    let b_inline_red = build_signed_put_batch(
        convo,
        0,
        0,
        0,
        &bob,
        false,
        vec![bob_m4],
        None,
        Some(vec![SpaceBatchRedaction::new(
            bob_m3.message_id.clone(),
            bob_m3.timestamp,
            red_obj,
        )]),
    );
    let (st, resp) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {bob_tok}"))
            .body(Body::from(wire_json_bytes(&b_inline_red).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "inline redaction={resp}");
    assert_eq!(resp["purgedCount"], 1);
}

#[tokio::test]
async fn test_1000_writer_scrollback_benchmark_under_250ms_p95() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|cfg| {
        cfg.max_conns = 16;
        cfg.max_writes_per_minute_per_writer = 100_000;
    })
    .await;

    let convo = Uuid::new_v4();
    let convo_str = convo.hyphenated().to_string();
    let now = Utc::now();
    let now_ts = now.timestamp();

    // Populate real SQLite WAL with 1,000 distinct writers, 3,000 distinct seqs
    // (3 messages per writer across 3 eras, plus 1 witness copy on every 3rd seq = 4,000 rows)
    // and deterministic eraLinks!
    let writers: Vec<MemberDevice> = (0..1_000).map(MemberDevice::new).collect();
    let mut seq_counter: i64 = 1;

    for (w_idx, writer) in writers.iter().enumerate() {
        let era_id = (w_idx % 3) as i64;
        let epoch = era_id;
        let items: Vec<SealedMessage> = (0..3)
            .map(|_| {
                let s = seq_counter;
                seq_counter += 1;
                build_sealed_message(
                    &seq_sk,
                    SEQ_DID,
                    SEQ_KID_FULL,
                    convo,
                    0,
                    epoch,
                    s,
                    writer,
                    512,
                )
            })
            .collect();
        let era_link = if w_idx == 1 || w_idx == 2 {
            Some(IndexedEraLink::new(
                w_idx as i64,
                w_idx as i64,
                PetrelBytes(vec![0xCD_u8; 64]),
            ))
        } else {
            None
        };
        let batch = build_signed_put_batch(
            convo,
            0,
            era_id,
            epoch,
            writer,
            false,
            items.clone(),
            era_link,
            None,
        );
        let tok = mint_channel_archive_jwt(
            &seq_sk,
            SEQ_DID,
            "#mls-receipt-1",
            INDEXER_DID,
            convo,
            0,
            &writer.did,
            writer.device_id,
            now_ts,
            now_ts + 300,
        );
        let (st, resp) = send_json(
            &router,
            Request::builder()
                .method("POST")
                .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .body(Body::from(wire_json_bytes(&batch).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "writer {w_idx} put failed: {resp}");

        // Every 3rd writer also gets a deterministic witness copy from the next writer.
        if w_idx % 3 == 0 {
            let witness = &writers[(w_idx + 1) % writers.len()];
            let w_tok = mint_channel_archive_jwt(
                &seq_sk,
                SEQ_DID,
                "#mls-receipt-1",
                INDEXER_DID,
                convo,
                0,
                &witness.did,
                witness.device_id,
                now_ts,
                now_ts + 300,
            );
            let w_batch = build_signed_put_batch(
                convo,
                0,
                era_id,
                epoch,
                witness,
                true,
                vec![items[0].clone()],
                None,
                None,
            );
            let (st, resp) = send_json(
                &router,
                Request::builder()
                    .method("POST")
                    .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {w_tok}"))
                    .body(Body::from(wire_json_bytes(&w_batch).unwrap()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "witness {w_idx} put failed: {resp}");
        }
    }

    // Measure 120 real 50-message scrollback HTTP reads (including full ES256 JWT verification,
    // SQLite WAL query across 1,000 distinct writers, and full JSON response encoding).
    let reader = &writers[0];
    let reader_tok = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &reader.did,
        reader.device_id,
        now_ts,
        now_ts + 300,
    );

    let mut latencies_us = Vec::with_capacity(120);
    for iter in 0..120usize {
        let uri = if iter % 3 == 0 {
            format!(
                "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo_str}&generation=0&limit=50"
            )
        } else if iter % 3 == 1 {
            let before = 2950 - ((iter as i64 * 17) % 2400);
            format!(
                "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo_str}&generation=0&beforeSeq={before}&limit=50"
            )
        } else {
            let era = (iter % 3) as i64;
            format!(
                "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo_str}&generation=0&eraId={era}&limit=50"
            )
        };
        let t0 = Instant::now();
        let (st, page) = send_json(
            &router,
            Request::builder()
                .method("GET")
                .uri(&uri)
                .header(header::AUTHORIZATION, format!("Bearer {reader_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let elapsed_us = t0.elapsed().as_micros();
        assert_eq!(st, StatusCode::OK, "scrollback iter {iter}: {page}");
        let entries = page["entries"].as_array().unwrap();
        assert!(
            entries.len() >= 50,
            "expected >=50 entries (sender + witnesses), got {}",
            entries.len()
        );
        latencies_us.push(elapsed_us);
    }

    latencies_us.sort_unstable();
    let p50_ms = latencies_us[latencies_us.len() / 2] as f64 / 1000.0;
    let p95_idx = ((latencies_us.len() as f64) * 0.95).ceil() as usize - 1;
    let p95_ms = latencies_us[p95_idx.min(latencies_us.len() - 1)] as f64 / 1000.0;
    let p99_idx = ((latencies_us.len() as f64) * 0.99).ceil() as usize - 1;
    let p99_ms = latencies_us[p99_idx.min(latencies_us.len() - 1)] as f64 / 1000.0;
    let max_ms = *latencies_us.last().unwrap() as f64 / 1000.0;

    eprintln!(
        "[archive-indexer benchmark] 1,000 writers / 3,000 seqs (3,334 indexed rows), 120x 50-msg page reads: p50={p50_ms:.2}ms p95={p95_ms:.2}ms p99={p99_ms:.2}ms max={max_ms:.2}ms"
    );
    assert!(
        p95_ms < 250.0,
        "1,000-writer scrollback p95 latency {p95_ms:.2}ms exceeded 250ms budget!"
    );
}

const SECOND_SEQ_DID: &str = "did:web:ds.example.com";
const SECOND_SEQ_KID_FULL: &str = "did:web:ds.example.com#mls-receipt-1";

/// Conversation whose generation 0 is sequenced by `SEQ_DID` and generation 1 by
/// `SECOND_SEQ_DID`, with one message from `author` archived in each generation.
struct MigratedConversation {
    _dir: TempDir,
    router: Router,
    convo: Uuid,
    author: MemberDevice,
    second_sk: P256SigningKey,
    first_sk: P256SigningKey,
    messages: [SealedMessage; 2],
}

impl MigratedConversation {
    async fn new() -> Self {
        let (dir, router, first_sk, resolver) = setup_test_app(|cfg| {
            cfg.trusted_sequencers.insert(SECOND_SEQ_DID.to_owned());
        })
        .await;
        let second_sk = P256SigningKey::from_bytes((&[0x31_u8; 32]).into()).unwrap();
        resolver.insert(SECOND_SEQ_KID_FULL, *second_sk.verifying_key());
        let convo = Uuid::new_v4();
        let author = MemberDevice::new(70);
        let messages = [
            build_sealed_message(
                &first_sk,
                SEQ_DID,
                SEQ_KID_FULL,
                convo,
                0,
                0,
                1,
                &author,
                128,
            ),
            build_sealed_message(
                &second_sk,
                SECOND_SEQ_DID,
                SECOND_SEQ_KID_FULL,
                convo,
                1,
                0,
                1,
                &author,
                128,
            ),
        ];
        let app = Self {
            _dir: dir,
            router,
            convo,
            author,
            second_sk,
            first_sk,
            messages,
        };
        for generation in [0, 1] {
            let batch = build_signed_put_batch(
                convo,
                generation,
                0,
                0,
                &app.author,
                false,
                vec![app.messages[generation as usize].clone()],
                None,
                None,
            );
            let (status, body) = app.put(generation, &app.author, &batch).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["itemCount"], 1);
        }
        app
    }

    fn token(&self, issuer: &str, generation: i64, member: &MemberDevice) -> String {
        let key = if issuer == SEQ_DID {
            &self.first_sk
        } else {
            &self.second_sk
        };
        let now = Utc::now().timestamp();
        mint_channel_archive_jwt(
            key,
            issuer,
            "#mls-receipt-1",
            INDEXER_DID,
            self.convo,
            generation as u64,
            &member.did,
            member.device_id,
            now,
            now + 300,
        )
    }

    fn sequencer_of(generation: i64) -> &'static str {
        [SEQ_DID, SECOND_SEQ_DID][generation as usize]
    }

    async fn put(
        &self,
        generation: i64,
        writer: &MemberDevice,
        batch: &PutBatchInput,
    ) -> (StatusCode, Value) {
        let token = self.token(Self::sequencer_of(generation), generation, writer);
        send_json(
            &self.router,
            Request::builder()
                .method("POST")
                .uri("/xrpc/blue.catbird.partridge.putChannelArchiveBatch")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(wire_json_bytes(batch).unwrap()))
                .unwrap(),
        )
        .await
    }

    async fn purge(&self, token: Option<String>, body: Value) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.purgeChannelArchive")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        send_json(
            &self.router,
            request
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
    }

    /// Redaction of `message_id` for the author, signed with `signer`'s transport key.
    fn redaction(&self, generation: i64, message_id: &str, signer: &MemberDevice) -> Value {
        let convo = self.convo.hyphenated().to_string();
        let transcript = author_redaction_transcript(&self.author.did, &convo, message_id);
        json!({
            "authorRedaction": {
                "conversationId": convo,
                "authorDid": self.author.did,
                "messageId": message_id,
                "generation": generation,
                "transportPubkey": { "$bytes": STANDARD.encode(signer.pubkey()) },
                "sig": { "$bytes": STANDARD.encode(signer.ed25519.sign(&transcript).to_bytes()) },
            }
        })
    }

    async fn stored(&self, generation: i64) -> usize {
        self.page(generation, "").await["entries"]
            .as_array()
            .unwrap()
            .len()
    }

    async fn page(&self, generation: i64, extra_query: &str) -> Value {
        let token = self.token(Self::sequencer_of(generation), generation, &self.author);
        let (status, page) = send_json(
            &self.router,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={}&generation={generation}{extra_query}",
                    self.convo
                ))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page
    }

    /// Archive one era-1 message at `seq` by `writer`, carrying `link` as the era link.
    async fn put_era_one(
        &self,
        seq: i64,
        writer: &MemberDevice,
        link: IndexedEraLink,
    ) -> (StatusCode, Value) {
        let item = build_sealed_message(
            &self.first_sk,
            SEQ_DID,
            SEQ_KID_FULL,
            self.convo,
            0,
            1,
            seq,
            writer,
            128,
        );
        let batch = build_signed_put_batch(
            self.convo,
            0,
            1,
            1,
            writer,
            false,
            vec![item],
            Some(link),
            None,
        );
        self.put(0, writer, &batch).await
    }
}

#[tokio::test]
async fn test_account_deletion_purges_only_the_signing_sequencers_generations() {
    let app = MigratedConversation::new().await;
    let notice = sign_account_deleted_entry(
        &app.first_sk,
        SEQ_DID,
        SEQ_KID_FULL,
        app.convo,
        &app.author.did,
        10,
    );
    let (status, body) = app
        .purge(None, json!({ "accountDeletedEntry": notice }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["purgedCount"], 1);
    assert_eq!(app.stored(0).await, 0);
    assert_eq!(app.stored(1).await, 1);

    // The tombstone blocks later copies only under the sequencer that signed the notice.
    let witness = MemberDevice::new(71);
    for (generation, expected) in [(0, 0), (1, 1)] {
        let batch = build_signed_put_batch(
            app.convo,
            generation,
            0,
            0,
            &witness,
            true,
            vec![app.messages[generation as usize].clone()],
            None,
            None,
        );
        let (status, body) = app.put(generation, &witness, &batch).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["itemCount"], expected, "generation {generation}");
    }
}

#[tokio::test]
async fn test_token_backed_redaction_requires_the_generations_pinned_sequencer() {
    let app = MigratedConversation::new().await;
    // A key the archive has never seen, so the purge rests on the membership token alone.
    let other_device = MemberDevice {
        did: app.author.did.clone(),
        device_id: Uuid::new_v4(),
        ed25519: Ed25519SigningKey::from_bytes(&[0x61; 32]),
    };
    let second_message = &app.messages[1].message_id;

    // The first sequencer is trusted, but it does not hold generation 1.
    let (status, body) = app
        .purge(
            Some(app.token(SEQ_DID, 1, &other_device)),
            app.redaction(1, second_message, &other_device),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("pinned sequencer"),
        "{body}"
    );
    assert_eq!(app.stored(1).await, 1);

    // Its token for its own generation 0 reaches nothing in generation 1.
    let (status, body) = app
        .purge(
            Some(app.token(SEQ_DID, 0, &other_device)),
            app.redaction(0, second_message, &other_device),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["purgedCount"], 0);
    assert_eq!(app.stored(1).await, 1);

    // The pinned sequencer's token purges it.
    let (status, body) = app
        .purge(
            Some(app.token(SECOND_SEQ_DID, 1, &other_device)),
            app.redaction(1, second_message, &other_device),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["purgedCount"], 1);
    assert_eq!(app.stored(1).await, 0);
    assert_eq!(app.stored(0).await, 1);
}

#[tokio::test]
async fn test_empty_sequencer_allowlist_trusts_nobody() {
    let (_dir, router, seq_sk, _res) = setup_test_app(|cfg| cfg.trusted_sequencers.clear()).await;
    let convo = Uuid::new_v4();
    let member = MemberDevice::new(72);
    let now = Utc::now().timestamp();
    let token = mint_channel_archive_jwt(
        &seq_sk,
        SEQ_DID,
        "#mls-receipt-1",
        INDEXER_DID,
        convo,
        0,
        &member.did,
        member.device_id,
        now,
        now + 300,
    );
    let (status, body) = send_json(
        &router,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/xrpc/blue.catbird.partridge.getChannelArchivePage?conversationId={convo}&generation=0"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let notice = sign_account_deleted_entry(&seq_sk, SEQ_DID, SEQ_KID_FULL, convo, &member.did, 10);
    let (status, body) = send_json(
        &router,
        Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.partridge.purgeChannelArchive")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({ "accountDeletedEntry": notice })).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

fn era_one_link(fill: u8) -> IndexedEraLink {
    IndexedEraLink::new(1, 1, PetrelBytes(vec![fill; 64]))
}

fn returned_links(page: &Value) -> Vec<(i64, Vec<u8>)> {
    page["eraLinks"]
        .as_array()
        .map(|links| {
            links
                .iter()
                .map(|link| {
                    (
                        link["eraId"].as_i64().unwrap(),
                        STANDARD
                            .decode(link["ciphertext"]["$bytes"].as_str().unwrap())
                            .or_else(|_| {
                                base64::engine::general_purpose::STANDARD_NO_PAD
                                    .decode(link["ciphertext"]["$bytes"].as_str().unwrap())
                            })
                            .unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn test_unusable_first_era_link_does_not_hide_the_link_others_agree_on() {
    let app = MigratedConversation::new().await;
    // The first writer's link is junk; the next two derive the same real one.
    for (seq, seed, fill) in [(2, 80, 0x01), (3, 81, 0xEE), (4, 82, 0xEE)] {
        let (status, body) = app
            .put_era_one(seq, &MemberDevice::new(seed), era_one_link(fill))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(
        returned_links(&app.page(0, "").await),
        vec![(1, vec![0xEE; 64]), (1, vec![0x01; 64])]
    );
}

#[tokio::test]
async fn test_era_link_alternatives_stay_bounded_and_keep_the_agreed_one() {
    let app = MigratedConversation::new().await;
    for n in 0..6_u8 {
        let writer = MemberDevice::new(u32::from(90 + n));
        let (status, body) = app
            .put_era_one(2 + i64::from(n), &writer, era_one_link(n + 1))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    for n in 0..2_u8 {
        let writer = MemberDevice::new(u32::from(100 + n));
        let (status, body) = app
            .put_era_one(20 + i64::from(n), &writer, era_one_link(0xEE))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let links = returned_links(&app.page(0, "").await);
    assert_eq!(links.len(), 4);
    assert_eq!(links[0], (1, vec![0xEE; 64]));
}

#[tokio::test]
async fn test_era_links_stop_at_the_writer_limit_but_known_eras_still_update() {
    let app = MigratedConversation::new().await;
    let known = MemberDevice::new(110);
    let (status, body) = app.put_era_one(2, &known, era_one_link(0x01)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let full = MemberDevice::new(111);

    let path = Config::for_test(INDEXER_DID, app._dir.path().to_path_buf()).sqlite_path();
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .busy_timeout(std::time::Duration::from_secs(5)),
    )
    .await
    .unwrap();
    // `known` reaches the limit with era 1 included, `full` without it.
    for (writer, last_era) in [
        (&known, MAX_ERA_LINKS_PER_WRITER),
        (&full, MAX_ERA_LINKS_PER_WRITER + 1),
    ] {
        sqlx::query(
            "WITH RECURSIVE eras(era_id) AS (
                 SELECT 2 UNION ALL SELECT era_id + 1 FROM eras WHERE era_id < ?3
             )
             INSERT INTO era_links
                 (conversation_id, generation, writer_did, era_id, opening_epoch, ciphertext, received_at)
             SELECT ?1, 0, ?2, era_id, era_id, x'00', '2026-01-01T00:00:00Z' FROM eras",
        )
        .bind(app.convo.hyphenated().to_string())
        .bind(&writer.did)
        .bind(last_era)
        .execute(&db)
        .await
        .unwrap();
    }

    for (seq, writer) in [(3, &known), (4, &full)] {
        let (status, body) = app.put_era_one(seq, writer, era_one_link(0xEE)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["itemCount"], 1, "the messages are still archived");
    }
    let stored: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT writer_did, ciphertext FROM era_links WHERE era_id = 1")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(stored, vec![(known.did.clone(), vec![0xEE; 64])]);
}

#[tokio::test]
async fn test_era_link_must_belong_to_the_batch_era() {
    let app = MigratedConversation::new().await;
    let writer = MemberDevice::new(80);
    for link in [
        IndexedEraLink::new(2, 1, PetrelBytes(vec![0xEE; 64])),
        IndexedEraLink::new(1, 2, PetrelBytes(vec![0xEE; 64])),
    ] {
        let (status, body) = app.put_era_one(2, &writer, link).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(returned_links(&app.page(0, "").await).is_empty());
}

#[tokio::test]
async fn test_account_deletion_keeps_era_links_and_refuses_new_ones_from_that_account() {
    let app = MigratedConversation::new().await;
    let (status, body) = app.put_era_one(2, &app.author, era_one_link(0xEE)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let notice = sign_account_deleted_entry(
        &app.first_sk,
        SEQ_DID,
        SEQ_KID_FULL,
        app.convo,
        &app.author.did,
        10,
    );
    let (status, body) = app
        .purge(None, json!({ "accountDeletedEntry": notice }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = app.put_era_one(3, &app.author, era_one_link(0x01)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["stored"], false);

    let page = app.page(0, "").await;
    assert!(page["entries"].as_array().unwrap().is_empty());
    assert_eq!(returned_links(&page), vec![(1, vec![0xEE; 64])]);
}

#[tokio::test]
async fn test_page_ends_early_on_size_and_paging_still_reaches_everything() {
    const LARGE_CIPHERTEXT: usize = 200_000;
    let app = MigratedConversation::new().await;
    let writer = MemberDevice::new(80);
    let large = |seq: i64, size: usize| {
        build_sealed_message(
            &app.first_sk,
            SEQ_DID,
            SEQ_KID_FULL,
            app.convo,
            0,
            0,
            seq,
            &writer,
            size,
        )
    };
    for start in (2..=22).step_by(3) {
        let items = (start..start + 3)
            .map(|seq| large(seq, LARGE_CIPHERTEXT))
            .collect();
        let batch = build_signed_put_batch(app.convo, 0, 0, 0, &writer, false, items, None, None);
        let (status, body) = app.put(0, &writer, &batch).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let mut seqs = Vec::new();
    let mut cursor = String::new();
    let mut pages = 0;
    loop {
        let page = app.page(0, &format!("&limit=100{cursor}")).await;
        pages += 1;
        let entries = page["entries"].as_array().unwrap();
        assert!(!entries.is_empty());
        assert!(serde_json::to_vec(&page).unwrap().len() < 5 * 1024 * 1024);
        seqs.extend(entries.iter().map(|e| e["item"]["seq"].as_i64().unwrap()));
        if !page["hasMore"].as_bool().unwrap() {
            break;
        }
        cursor = format!("&beforeSeq={}", page["nextBeforeSeq"].as_i64().unwrap());
    }
    assert!(pages > 1);
    assert_eq!(seqs, (1..=22).rev().collect::<Vec<_>>());

    // An item above the lexicon's ciphertext limit is refused.
    let batch = build_signed_put_batch(
        app.convo,
        0,
        0,
        0,
        &writer,
        false,
        vec![large(40, 300_000)],
        None,
        None,
    );
    let (status, body) = app.put(0, &writer, &batch).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}
