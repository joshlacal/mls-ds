//! Known-answer vectors for the six invite-link and join-request signing domains.
//!
//! Invite links added six signed-mutation kinds. Four of them also have a
//! control entry (`inviteLinkCreate`, `inviteLinkRevoke`, `inviteLinkRedemption`,
//! `joinRequestApprove`); two do not (`joinRequestReject`,
//! `joinRequestWithdraw`). None is in the thirteen-case control-fingerprint
//! corpus, and that corpus is not extended here: the bytes of
//! `mls_chat_contract_vectors.json` are hashed into frozen generated-artifact
//! provenance. The eleven-case `mls_chat_signing_domain_vectors.json` is left
//! byte-identical as well, because clients vendor it verbatim. The six vectors
//! therefore live in a sibling fixture, the same way the two direct-request
//! control domains do.
//!
//! The cases are produced exactly as the eleven are: each body goes through
//! `decode_canonical_signed_mutation`, the resulting transcript is signed with
//! the fixed test-only seed, and the wrapper re-enters through
//! `decode_and_verify_signed_mutation`. What a case pins is the signing
//! preimage of the signed body. It does not pin the control-entry fingerprint,
//! and `linkProofSignature` is fixed filler: the link proof has its own domain
//! (`CATBIRD-CHAT-INVITE-LINK-PROOF\0`) and its own tests.
//!
//! Regenerate deliberately, after reviewing the provenance pins:
//!
//! ```text
//! CATBIRD_REGENERATE_INVITE_LINK_SIGNING_VECTORS=1 cargo test --test \
//!   chat_protocol_signing_domain_vectors
//! ```

use super::*;

const INVITE_FIXTURE: &str = include_str!("../fixtures/mls_chat_invite_link_signing_vectors.json");
const INVITE_REGENERATE_ENV: &str = "CATBIRD_REGENERATE_INVITE_LINK_SIGNING_VECTORS";

/// The fixed, test-only seed of the invite key (`sk_inv`) whose public half
/// and thumbprint the create body carries. Distinct from [`SIGNING_SEED`].
const INVITE_KEY_SEED: [u8; 32] = [0x1e; 32];
const SEQUENCER_DID: &str = "did:web:chat.catbird.blue";
const INVITE_LINK_ID: &str = "00000000-0000-4000-8000-000000000021";
const JOIN_REQUEST_ID: &str = "00000000-0000-4000-8000-000000000022";

fn invite_fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mls_chat_invite_link_signing_vectors.json")
}

pub(super) const fn is_invite_link_kind(kind: SignedMutationKind) -> bool {
    matches!(
        kind,
        SignedMutationKind::InviteLinkCreate
            | SignedMutationKind::InviteLinkRevoke
            | SignedMutationKind::InviteLinkRedemption
            | SignedMutationKind::JoinRequestApprove
            | SignedMutationKind::JoinRequestReject
            | SignedMutationKind::JoinRequestWithdraw
    )
}

/// The six body names in enum order, derived rather than transcribed.
fn invite_link_body_names() -> Vec<&'static str> {
    SignedMutationKind::ALL
        .into_iter()
        .filter(|kind| is_invite_link_kind(*kind))
        .map(SignedMutationKind::body_name)
        .collect()
}

/// The body names the frozen invite-link fixture pins.
pub(super) fn invite_link_fixture_body_names() -> BTreeSet<String> {
    let fixture: Value = serde_json::from_str(INVITE_FIXTURE).expect("the invite fixture parses");
    fixture["cases"]
        .as_array()
        .expect("six cases")
        .iter()
        .map(|case| case["bodyName"].as_str().expect("body name").to_owned())
        .collect()
}

/// The coordinates one state version after [`bodies::coordinates`]: a
/// non-commit transition advances `stateVersion` and nothing else.
fn next_coordinates() -> Value {
    let mut next = bodies::coordinates();
    next["stateVersion"] = json!(3);
    next
}

fn actor(body: &mut Value, key_id: &str) {
    body["actorDid"] = json!(bodies::ACTOR_DID);
    body["actorDeviceId"] = json!(bodies::ACTOR_DEVICE_ID);
    body["keyId"] = json!(key_id);
    body["authGeneration"] = json!(1);
    body["signedAt"] = json!(bodies::SIGNED_AT);
}

fn invite_link_create(key_id: &str) -> Value {
    let invite_public_key = *SigningKey::from_bytes(&INVITE_KEY_SEED)
        .verifying_key()
        .as_bytes();
    let invite_key_id = ed25519_key_id(&invite_public_key).expect("a valid invite key");
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkCreateBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-CREATE\u{0}",
        "conversationId": bodies::CONVERSATION_ID,
        "transitionId": "00000000-0000-4000-8000-000000000023",
        "prior": bodies::coordinates(),
        "next": next_coordinates(),
        "inviteLinkId": INVITE_LINK_ID,
        "invitePublicKey": STANDARD.encode(invite_public_key),
        "inviteKeyId": invite_key_id.as_str(),
        "mode": "approvalRequired",
        "maxUses": 5,
        "expiresAt": "2026-08-22T14:05:09.123Z",
        "previewSha256": STANDARD.encode(Sha256::digest(b"invite link preview fixture")),
        "previewNonce": STANDARD.encode([0x2a_u8; 12]),
        "idempotencyKey": "00000000-0000-4000-8000-000000000024"
    });
    actor(&mut body, key_id);
    body
}

fn invite_link_revoke(key_id: &str) -> Value {
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\u{0}",
        "conversationId": bodies::CONVERSATION_ID,
        "inviteLinkId": INVITE_LINK_ID,
        "transitionId": "00000000-0000-4000-8000-000000000025",
        "prior": bodies::coordinates(),
        "next": next_coordinates(),
        "idempotencyKey": "00000000-0000-4000-8000-000000000026"
    });
    actor(&mut body, key_id);
    body
}

fn invite_link_redemption(key_id: &str) -> Value {
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\u{0}",
        "conversationId": bodies::CONVERSATION_ID,
        "sequencerDid": SEQUENCER_DID,
        "inviteLinkId": INVITE_LINK_ID,
        "transitionId": "00000000-0000-4000-8000-000000000027",
        "recoveryRequestId": "00000000-0000-4000-8000-000000000028",
        "keyPackageRef": STANDARD.encode([0x31_u8; 32]),
        "linkProofSignature": STANDARD.encode([0x2b_u8; 64]),
        "idempotencyKey": "00000000-0000-4000-8000-000000000029"
    });
    actor(&mut body, key_id);
    body
}

fn join_request_approve(key_id: &str) -> Value {
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\u{0}",
        "conversationId": bodies::CONVERSATION_ID,
        "joinRequestId": JOIN_REQUEST_ID,
        "joinRequestDigest": STANDARD.encode(Sha256::digest(b"join request fixture")),
        "decision": "approve",
        "transitionId": "00000000-0000-4000-8000-00000000002a",
        "prior": bodies::coordinates(),
        "next": next_coordinates(),
        "idempotencyKey": "00000000-0000-4000-8000-00000000002b"
    });
    actor(&mut body, key_id);
    body
}

fn join_request_reject(key_id: &str) -> Value {
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestRejectBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-REJECT\u{0}",
        "conversationId": bodies::CONVERSATION_ID,
        "joinRequestId": JOIN_REQUEST_ID,
        "decision": "reject",
        "transitionId": "00000000-0000-4000-8000-00000000002c",
        "idempotencyKey": "00000000-0000-4000-8000-00000000002d"
    });
    actor(&mut body, key_id);
    body
}

fn join_request_withdraw(key_id: &str) -> Value {
    let mut body = json!({
        "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
        "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\u{0}",
        "conversationId": bodies::CONVERSATION_ID,
        "sequencerDid": SEQUENCER_DID,
        "joinRequestId": JOIN_REQUEST_ID,
        "transitionId": "00000000-0000-4000-8000-00000000002e",
        "idempotencyKey": "00000000-0000-4000-8000-00000000002f"
    });
    actor(&mut body, key_id);
    body
}

/// `(bodyName, the string field the negative case flips, body)`, in enum order.
fn invite_link_bodies(key_id: &str) -> Vec<(&'static str, &'static str, Value)> {
    vec![
        (
            "inviteLinkCreateBody",
            "inviteLinkId",
            invite_link_create(key_id),
        ),
        (
            "inviteLinkRevokeBody",
            "inviteLinkId",
            invite_link_revoke(key_id),
        ),
        (
            "inviteLinkRedemptionBody",
            "inviteLinkId",
            invite_link_redemption(key_id),
        ),
        (
            "joinRequestApproveBody",
            "joinRequestId",
            join_request_approve(key_id),
        ),
        (
            "joinRequestRejectBody",
            "joinRequestId",
            join_request_reject(key_id),
        ),
        (
            "joinRequestWithdrawBody",
            "joinRequestId",
            join_request_withdraw(key_id),
        ),
    ]
}

fn generate_invite_links() -> Value {
    let key = signing_key();
    let public_key = *key.verifying_key().as_bytes();
    let key_id = ed25519_key_id(&public_key).expect("a valid key has a thumbprint");

    let built = invite_link_bodies(key_id.as_str());
    let actual: Vec<&str> = built.iter().map(|(name, _, _)| *name).collect();
    assert_eq!(
        actual,
        invite_link_body_names(),
        "the generated set must be exactly the invite-link and join-request kinds"
    );

    let cases: Vec<Value> = built
        .into_iter()
        .map(|(body_name, mutation_field, body)| case(body_name, mutation_field, body))
        .collect();

    json!({
        "schemaVersion": 1,
        "purpose": "Known-answer signing vectors for the six invite-link and join-request \
                    signed-mutation kinds. Produced by the server's own transcript code; see \
                    tests/common/invite_link_signing_vectors.rs. Each case pins the signing \
                    preimage of a signed body, not a control-entry fingerprint.",
        "regenerateCommand": format!(
            "{INVITE_REGENERATE_ENV}=1 cargo test --test chat_protocol_signing_domain_vectors"
        ),
        "signatureAlgorithm": "Ed25519",
        "publicKeyHex": hex::encode(public_key),
        "keyId": key_id.as_str(),
        "provenance": {
            "sourceLexicon": CANONICAL_SOURCE_LEXICON_PATH,
            "sourceLexiconMirror": CANONICAL_LEXICON_PATH,
            "sourceLexiconRevision": CURRENT_SOURCE_LEXICON_REVISION,
            "sourceCorpusRevision": CURRENT_SOURCE_CORPUS_REVISION,
            "sourceLexiconSha256": canonical_lexicon_sha256()
        },
        "cases": cases,
    })
}

#[test]
fn the_six_invite_link_signing_vectors_are_server_products_and_match_the_fixture() {
    let document = generate_invite_links();

    if std::env::var_os(INVITE_REGENERATE_ENV).is_some() {
        assert_eq!(
            canonical_lexicon_sha256(),
            CURRENT_SOURCE_LEXICON_SHA256,
            "review current provenance pins before regenerating a fixture"
        );
        fs::write(invite_fixture_path(), rendered(&document)).expect("the fixture is writable");
        return;
    }

    let frozen: Value = serde_json::from_str(INVITE_FIXTURE).expect("the frozen fixture parses");
    assert_eq!(
        document, frozen,
        "the frozen invite-link vectors no longer match what the server produces; regenerate \
         with `{INVITE_REGENERATE_ENV}=1` only after explaining why a signing product moved"
    );
}

#[test]
fn each_frozen_invite_link_case_verifies_and_its_mutation_breaks_the_signature() {
    use ed25519_dalek::{Signature, VerifyingKey};

    let fixture: Value = serde_json::from_str(INVITE_FIXTURE).expect("the fixture parses");
    let cases = fixture["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 6);

    let public_key: [u8; 32] = hex::decode(fixture["publicKeyHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let verifier = VerifyingKey::from_bytes(&public_key).unwrap();

    for case in cases {
        let name = case["bodyName"].as_str().unwrap();
        let domain = case["signingDomain"].as_str().unwrap().as_bytes();
        let transcript = hex::decode(case["transcriptHex"].as_str().unwrap()).unwrap();
        let mutated = hex::decode(case["mutatedTranscriptHex"].as_str().unwrap()).unwrap();
        let signature =
            Signature::from_slice(&hex::decode(case["signatureHex"].as_str().unwrap()).unwrap())
                .unwrap();

        assert_eq!(&transcript[..domain.len()], domain, "{name}: domain prefix");
        assert_eq!(domain.last(), Some(&0), "{name}: domain is NUL-terminated");
        assert_eq!(
            hex::encode(Sha256::digest(&transcript)),
            case["canonicalRequestDigestHex"],
            "{name}: the request digest is the SHA-256 of the transcript"
        );
        verifier
            .verify_strict(&transcript, &signature)
            .unwrap_or_else(|error| panic!("{name}: frozen transcript must verify: {error}"));
        assert!(
            verifier.verify_strict(&mutated, &signature).is_err(),
            "{name}: the declared mutation must break the signature"
        );
        assert_ne!(
            transcript, mutated,
            "{name}: the mutation must change bytes"
        );

        // The frozen wrapper, exactly as stored, is one the live verifier accepts.
        let wrapper_bytes = hex::decode(case["wrapperJsonHex"].as_str().unwrap()).unwrap();
        let verified = decode_and_verify_signed_mutation(&wrapper_bytes, &public_key)
            .unwrap_or_else(|error| panic!("{name}: the frozen wrapper must verify: {error:?}"));
        assert_eq!(verified.kind().body_name(), name);
        assert_eq!(
            hex::encode(verified.transcript_bytes()),
            case["transcriptHex"]
        );
    }
}

#[test]
fn the_invite_link_domains_are_the_servers_and_collide_with_no_other_vector() {
    let fixture: Value = serde_json::from_str(INVITE_FIXTURE).unwrap();
    let eleven: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut seen: BTreeSet<String> = eleven["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["signingDomain"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(seen.len(), 11);

    for case in fixture["cases"].as_array().unwrap() {
        let domain = case["signingDomain"].as_str().unwrap();
        assert!(seen.insert(domain.to_owned()), "{domain} pinned twice");
        let kind = SignedMutationKind::ALL
            .into_iter()
            .find(|kind| kind.body_name() == case["bodyName"].as_str().unwrap())
            .expect("the body name names a live kind");
        assert!(is_invite_link_kind(kind));
        assert_eq!(
            kind.domain(),
            domain.as_bytes(),
            "the fixture's domain must be the server's, NUL included"
        );
    }
    assert_eq!(seen.len(), 17);
    assert_eq!(
        fixture["publicKeyHex"], eleven["publicKeyHex"],
        "both server-produced fixtures sign under the same test-only key"
    );
}

#[test]
fn the_invite_link_fixture_records_the_current_lexicon_provenance() {
    let fixture: Value = serde_json::from_str(INVITE_FIXTURE).expect("the fixture parses");
    assert_eq!(
        fixture["provenance"],
        json!({
            "sourceLexicon": CANONICAL_SOURCE_LEXICON_PATH,
            "sourceLexiconMirror": CANONICAL_LEXICON_PATH,
            "sourceLexiconRevision": CURRENT_SOURCE_LEXICON_REVISION,
            "sourceCorpusRevision": CURRENT_SOURCE_CORPUS_REVISION,
            "sourceLexiconSha256": CURRENT_SOURCE_LEXICON_SHA256
        }),
        "the invite-link vectors were produced from the lexicon the server mirror carries now"
    );
}
