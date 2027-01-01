//! Adversarial Challenger M4: Empirical Verification Suite for Cryptographic & Security Gates
//!
//! Verifies:
//! 1. Standard ATProto service-auth evidence validation (subject DID, device ID, endpoint NSID, enrollment actor/device binding, `signedAt` window)
//! 2. Enrollment grant expiry formula `exp == min(iat + 120, auth_time + 300)` with edge cases and arithmetic overflow
//! 3. 32 `blue.catbird.chat.*` endpoints cutover rejection (`CHAT_CUTOVER_ENABLED=false`)

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    extract::FromRef,
    http::{Request, StatusCode},
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::{
    auth::{VerifiedServicePrincipal, MLS_APPVIEW_SERVICE_REF},
    chat_protocol::{
        dpop::standard_service_auth_evidence,
        error::ChatEndpoint,
        transcript::{decode_and_verify_enrollment_body, decode_canonical_signed_mutation},
        validation::{
            self, ed25519_key_id, enrollment_grant_expiry, CanonicalHttpMethod, CanonicalTimestamp,
            NumericDate, TrustedRequestInstant,
        },
    },
    handlers::chat::{chat_router, ChatRuntime},
    realtime::SseState,
    storage::DbPool,
};

const DID: &str = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const OTHER_DID: &str = "did:plc:z72i7hdynmk6r22z27h6tvur";
const DEVICE_ID: &str = "3b241101-e2bb-4255-8caf-4136c566a962";
const OTHER_DEVICE_ID: &str = "11111111-1111-4111-8111-111111111111";
const CHAT_INSTANCE: &str = "018f3f6a-7b2c-4d91-8a5e-0f123456789a";

fn sign_chat_body(body: Value, key: &Ed25519SigningKey) -> Vec<u8> {
    let mut wrapper = json!({
        "body": body,
        "signature": STANDARD.encode([0_u8; 64]),
    });
    let unsigned = serde_json::to_vec(&wrapper).unwrap();
    if let Ok(canonical) = decode_canonical_signed_mutation(&unsigned) {
        let signature = ed25519_dalek::Signer::sign(key, canonical.transcript_bytes());
        wrapper["signature"] = json!(STANDARD.encode(signature.to_bytes()));
    }
    serde_json::to_vec(&wrapper).unwrap()
}

fn enrollment_body(signing_key: &Ed25519SigningKey, package_refs: &[u8]) -> Value {
    let key_id = ed25519_key_id(signing_key.verifying_key().as_bytes()).unwrap();
    let key_packages: Vec<_> = package_refs
        .iter()
        .map(|fill| {
            let bytes = [*fill; 8];
            json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": STANDARD.encode(bytes),
                "sha256": STANDARD.encode(Sha256::digest(bytes)),
                "keyPackageRef": STANDARD.encode([*fill; 32]),
            })
        })
        .collect();
    json!({
        "$type": "blue.catbird.chat.defs#deviceEnrollmentBody",
        "signatureDomain": "CATBIRD-CHAT-DEVICE-ENROLL\u{0}",
        "actorDid": DID,
        "deviceId": DEVICE_ID,
        "deviceName": "Alice's iPhone",
        "keyId": key_id.as_str(),
        "signaturePublicKey": STANDARD.encode(signing_key.verifying_key().as_bytes()),
        "expectedAuthGeneration": 0,
        "capability": {
            "protocolVersion": "1",
            "mlsVersion": "1.0",
            "cipherSuite": "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
            "credentialType": "basic",
            "addByValue": "supported",
            "updatePath": "supported",
            "removeByValue": "supported",
            "ratchetTreeGroupInfo": "supported",
            "externalPubGroupInfo": "presentButExternalCommitsForbidden",
            "applicationFrameProfile": "dagCborApplication1",
            "controlProfile": "publicGroup1",
            "attachmentProfile": "aes256GcmBlob1",
            "metadataProfile": "exporterAes256Gcm1",
            "typingProfile": "signedClearEphemeral1"
        },
        "keyPackages": key_packages,
        "idempotencyKey": CHAT_INSTANCE,
        "signedAt": "2023-11-14T22:18:15.000Z"
    })
}

// ---------------------------------------------------------------------------
// Challenge 1: Standard ATProto Service-Auth Evidence Validation
// ---------------------------------------------------------------------------

#[test]
fn challenge_1_standard_service_auth_evidence_validates_inputs() {
    let method = CanonicalHttpMethod::parse("GET").unwrap();
    let now = TrustedRequestInstant::from_canonical_for_test(
        CanonicalTimestamp::parse("2023-11-14T22:14:20.000Z").unwrap(),
    );

    let principal =
        VerifiedServicePrincipal::for_federated_s2s(DID, "blue.catbird.chat.getEntries");
    let verified =
        standard_service_auth_evidence(principal, DEVICE_ID, method.clone(), now.clone(), None)
            .unwrap();
    assert!(verified.is_standard_service_auth());
    assert!(verified.standard_service_evidence().is_some());
    assert!(verified.dpop_jkt().is_none());
    assert!(verified.chat_instance().is_none());
    assert_eq!(verified.subject().as_str(), DID);
    assert_eq!(verified.device_id().as_str(), DEVICE_ID);
    assert_eq!(verified.endpoint().as_str(), "blue.catbird.chat.getEntries");
    assert_eq!(verified.audience(), MLS_APPVIEW_SERVICE_REF);
    assert_eq!(verified.method().as_str(), "GET");
    assert!(verified.requires_atomic_replay_consumption());

    // Invalid device ID must be rejected
    let bad_device_principal =
        VerifiedServicePrincipal::for_federated_s2s(DID, "blue.catbird.chat.getEntries");
    assert!(
        standard_service_auth_evidence(
            bad_device_principal,
            "not-a-uuid",
            method.clone(),
            now.clone(),
            None
        )
        .is_err(),
        "Must reject malformed device ID"
    );

    // Invalid subject DID must be rejected
    let bad_did_principal =
        VerifiedServicePrincipal::for_federated_s2s("not-a-did", "blue.catbird.chat.getEntries");
    assert!(
        standard_service_auth_evidence(
            bad_did_principal,
            DEVICE_ID,
            method.clone(),
            now.clone(),
            None
        )
        .is_err(),
        "Must reject malformed subject DID"
    );

    // Non-chat endpoint NSID must be rejected
    let bad_nsid_principal =
        VerifiedServicePrincipal::for_federated_s2s(DID, "com.atproto.server.getSession");
    assert!(
        standard_service_auth_evidence(bad_nsid_principal, DEVICE_ID, method, now, None).is_err(),
        "Must reject non-chat endpoint NSID"
    );
}

#[test]
fn challenge_1_standard_service_auth_enrollment_binding_and_signed_at_window() {
    let body_signing = Ed25519SigningKey::from_bytes(&[23_u8; 32]);
    let method = CanonicalHttpMethod::parse("POST").unwrap();
    let now = TrustedRequestInstant::from_canonical_for_test(
        CanonicalTimestamp::parse("2023-11-14T22:18:20.000Z").unwrap(),
    );
    let enrollment_raw = sign_chat_body(enrollment_body(&body_signing, &[1_u8]), &body_signing);

    // Matching principal + device succeeds and passes signedAt freshness check
    let principal =
        VerifiedServicePrincipal::for_federated_s2s(DID, "blue.catbird.chat.enrollDevice");
    let verified = standard_service_auth_evidence(
        principal,
        DEVICE_ID,
        method.clone(),
        now.clone(),
        Some(decode_and_verify_enrollment_body(&enrollment_raw).unwrap()),
    )
    .unwrap();
    assert!(verified.is_standard_service_auth());
    assert!(verified.enrollment_body().is_some());
    verified
        .validate_enrollment_first_execution_signed_at()
        .unwrap();

    // Mismatched actor DID between service principal and enrollment body must fail
    let wrong_actor_principal =
        VerifiedServicePrincipal::for_federated_s2s(OTHER_DID, "blue.catbird.chat.enrollDevice");
    assert!(
        standard_service_auth_evidence(
            wrong_actor_principal,
            DEVICE_ID,
            method.clone(),
            now.clone(),
            Some(decode_and_verify_enrollment_body(&enrollment_raw).unwrap()),
        )
        .is_err(),
        "Must reject enrollment when actor DID does not match service principal"
    );

    // Mismatched device ID between request and enrollment body must fail
    let wrong_device_principal =
        VerifiedServicePrincipal::for_federated_s2s(DID, "blue.catbird.chat.enrollDevice");
    assert!(
        standard_service_auth_evidence(
            wrong_device_principal,
            OTHER_DEVICE_ID,
            method.clone(),
            now,
            Some(decode_and_verify_enrollment_body(&enrollment_raw).unwrap()),
        )
        .is_err(),
        "Must reject enrollment when device ID does not match enrollment body"
    );

    // Stale signedAt outside 5-minute window must fail first-execution check
    let stale_instant = TrustedRequestInstant::from_canonical_for_test(
        CanonicalTimestamp::parse("2023-11-14T22:23:16.000Z").unwrap(),
    );
    let stale_principal =
        VerifiedServicePrincipal::for_federated_s2s(DID, "blue.catbird.chat.enrollDevice");
    let stale_verified = standard_service_auth_evidence(
        stale_principal,
        DEVICE_ID,
        method,
        stale_instant,
        Some(decode_and_verify_enrollment_body(&enrollment_raw).unwrap()),
    )
    .unwrap();
    assert!(
        stale_verified
            .validate_enrollment_first_execution_signed_at()
            .is_err(),
        "Must reject enrollment whose signedAt is older than 300s"
    );
}

// ---------------------------------------------------------------------------
// Challenge 2: Enrollment Grant Expiry Formula & Arithmetic Overflow
// ---------------------------------------------------------------------------

#[test]
fn challenge_2_enrollment_grant_expiry_formula_and_overflow_invariants() {
    // Formula: exp == min(iat + 120, auth_time + 300)
    // 1. iat + 120 is strictly smaller
    let iat = NumericDate::new(1_000).unwrap();
    let auth_time = NumericDate::new(1_000).unwrap();
    assert_eq!(
        enrollment_grant_expiry(iat, auth_time).unwrap().get(),
        1_120
    );

    // 2. auth_time + 300 is strictly smaller
    let iat = NumericDate::new(1_200).unwrap();
    let auth_time = NumericDate::new(1_000).unwrap();
    assert_eq!(
        enrollment_grant_expiry(iat, auth_time).unwrap().get(),
        1_300
    );

    // 3. Exact boundary equality (1180 + 120 == 1000 + 300 == 1300)
    let iat = NumericDate::new(1_180).unwrap();
    let auth_time = NumericDate::new(1_000).unwrap();
    assert_eq!(
        enrollment_grant_expiry(iat, auth_time).unwrap().get(),
        1_300
    );

    // 4. Arithmetic overflow safety: MAX_SAFE_INTEGER = 9_007_199_254_740_991
    let max_safe = NumericDate::new(validation::MAX_SAFE_INTEGER).unwrap();
    assert!(
        max_safe.checked_add(1).is_err(),
        "checked_add past MAX_SAFE_INTEGER must fail"
    );

    let overflow_iat = NumericDate::new(validation::MAX_SAFE_INTEGER - 50).unwrap();
    assert!(
        enrollment_grant_expiry(overflow_iat, auth_time).is_err(),
        "enrollment_grant_expiry with overflowing iat must error safely"
    );

    let overflow_auth = NumericDate::new(validation::MAX_SAFE_INTEGER - 150).unwrap();
    assert!(
        enrollment_grant_expiry(iat, overflow_auth).is_err(),
        "enrollment_grant_expiry with overflowing auth_time must error safely"
    );

    // 5. Negative numbers and i64::MAX reject at construction
    assert!(
        NumericDate::new(-1).is_err(),
        "Negative NumericDate must error"
    );
    assert!(NumericDate::new(i64::MIN).is_err(), "i64::MIN must error");
    assert!(
        NumericDate::new(i64::MAX).is_err(),
        "i64::MAX past MAX_SAFE_INTEGER must error"
    );
}

// ---------------------------------------------------------------------------
// Challenge 4: 32 `blue.catbird.chat.*` Endpoints Cutover Rejection
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RouteTestState {
    pool: DbPool,
    runtime: Arc<ChatRuntime>,
}

impl FromRef<RouteTestState> for DbPool {
    fn from_ref(state: &RouteTestState) -> Self {
        state.pool.clone()
    }
}

impl FromRef<RouteTestState> for Arc<ChatRuntime> {
    fn from_ref(state: &RouteTestState) -> Self {
        state.runtime.clone()
    }
}

fn test_runtime(cutover_enabled: bool) -> Arc<ChatRuntime> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().expect("runtime env lock");
    let key = SigningKey::from_bytes((&[0x5a_u8; 32]).into()).expect("signing key");
    std::env::set_var("CHAT_NEST_ISSUER", "did:web:api.catbird.blue");
    std::env::set_var("CHAT_NEST_AUDIENCE", "did:web:chat.catbird.blue");
    std::env::set_var("CHAT_NEST_KEY_ID", "route-inventory");
    std::env::set_var(
        "CHAT_NEST_VERIFYING_KEY",
        STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes()),
    );
    std::env::set_var("CHAT_INSTANCE_ID", "018f3f6a-7b2c-4d91-8a5e-0f123456789a");
    std::env::set_var("CHAT_EXTERNAL_BASE", "https://chat.example.net");
    std::env::set_var("CHAT_CURSOR_KEY_ID", URL_SAFE_NO_PAD.encode([0x11_u8; 32]));
    std::env::set_var(
        "CHAT_CURSOR_SEALING_SECRET",
        URL_SAFE_NO_PAD.encode([0x22_u8; 32]),
    );
    std::env::set_var(
        "CHAT_SUBSCRIPTION_ENDPOINT",
        "wss://chat.example.net/xrpc/blue.catbird.chat.subscribeEvents",
    );
    if cutover_enabled {
        std::env::set_var("CHAT_CUTOVER_ENABLED", "true");
    } else {
        std::env::remove_var("CHAT_CUTOVER_ENABLED");
    }
    let rt =
        Arc::new(ChatRuntime::from_env(Arc::new(SseState::new(64))).expect("clean-chat runtime"));
    for var in [
        "CHAT_CUTOVER_ENABLED",
        "CHAT_CURSOR_KEY_ID",
        "CHAT_CURSOR_SEALING_SECRET",
        "CHAT_SUBSCRIPTION_ENDPOINT",
    ] {
        std::env::remove_var(var);
    }
    rt
}

fn test_router(cutover_enabled: bool) -> Router {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://127.0.0.1/clean_chat_route_inventory")
        .expect("lazy pool");
    chat_router::<RouteTestState>().with_state(RouteTestState {
        pool,
        runtime: test_runtime(cutover_enabled),
    })
}

/// The HTTP method each chat endpoint's published schema calls for, keyed by
/// NSID. Reading the schemas keeps this list from falling behind the router.
fn published_endpoint_methods() -> std::collections::BTreeMap<String, &'static str> {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lexicon/blue/catbird/chat");
    std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("read {}: {error}", directory.display()))
        .filter_map(|entry| {
            let path = entry.expect("lexicon directory entry").path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                return None;
            }
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            let lexicon: Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
            let method = match lexicon["defs"]["main"]["type"].as_str()? {
                "query" | "subscription" => "GET",
                "procedure" => "POST",
                _ => return None,
            };
            let nsid = lexicon["id"].as_str().expect("lexicon id").to_owned();
            Some((nsid, method))
        })
        .collect()
}

/// Relays whose published schemas remain for released clients, although this
/// service no longer serves them: conversation Space reads go to the Space host.
const RETIRED_SPACE_RELAYS: [&str; 2] = [
    "blue.catbird.chat.relaySpaceCredential",
    "blue.catbird.chat.relaySpaceRead",
];

#[test]
fn challenge_4_endpoint_inventory_matches_published_schemas() {
    let endpoints: std::collections::BTreeSet<String> = ChatEndpoint::ALL
        .iter()
        .map(|endpoint| endpoint.nsid().to_owned())
        .collect();
    let mut published: std::collections::BTreeSet<String> =
        published_endpoint_methods().into_keys().collect();
    for retired in RETIRED_SPACE_RELAYS {
        assert!(
            published.remove(retired),
            "{retired} no longer has a published schema; drop it from this list"
        );
    }
    assert_eq!(endpoints, published);
}

#[tokio::test]
async fn challenge_4_all_endpoints_cutover_disabled_rejection() {
    let methods = published_endpoint_methods();
    for endpoint in ChatEndpoint::ALL {
        let method = methods[endpoint.nsid()];
        let body = if *endpoint == ChatEndpoint::GetSubscriptionTicket {
            Body::from(
                r#"{"inventorySessionId":"00000000-0000-4000-8000-000000000001","eventCursor":"route-test"}"#,
            )
        } else {
            Body::empty()
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("/xrpc/{}", endpoint.nsid()))
            .header("content-type", "application/json")
            .body(body)
            .expect("request");

        let response = test_router(false)
            .oneshot(request)
            .await
            .expect("route response");
        // The public invite preview and workspace admission endpoints have no
        // CutoverRequired in their published error sets; they report service
        // unavailability instead.
        let is_public_preview = *endpoint == ChatEndpoint::GetInviteLinkPreview;
        let is_workspace_admission = *endpoint == ChatEndpoint::RequestWorkspaceAdmission;
        let expected_status = if is_public_preview || is_workspace_admission {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(
            response.status(),
            expected_status,
            "Endpoint {} must return {expected_status} when cutover is disabled",
            endpoint.nsid()
        );

        if *endpoint == ChatEndpoint::SubscribeEvents {
            continue;
        }

        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        let body: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|err| panic!("Non-JSON body from {}: {err}", endpoint.nsid()));

        // AcceptConversation classifies the v1-vs-v2 acceptance envelope before
        // the cutover gate; an empty body is rejected as InvalidRequest without
        // any database work. Every other endpoint (UploadBlob included) is
        // cutover-gated first.
        let expected_error = if *endpoint == ChatEndpoint::AcceptConversation {
            "InvalidRequest"
        } else if is_public_preview {
            "FederationRelayUnavailable"
        } else if is_workspace_admission {
            "AdmissionUnavailable"
        } else {
            "CutoverRequired"
        };
        assert_eq!(
            body["error"],
            expected_error,
            "Endpoint {} must reject with error '{}' before database work",
            endpoint.nsid(),
            expected_error
        );
    }
}

#[tokio::test]
async fn challenge_4_all_endpoints_method_enforcement() {
    let methods = published_endpoint_methods();
    for endpoint in ChatEndpoint::ALL {
        // Send opposite method
        let wrong_method = if methods[endpoint.nsid()] == "GET" {
            "POST"
        } else {
            "GET"
        };
        let request = Request::builder()
            .method(wrong_method)
            .uri(format!("/xrpc/{}", endpoint.nsid()))
            .body(Body::empty())
            .expect("request");

        let response = test_router(false)
            .oneshot(request)
            .await
            .expect("route response");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "Endpoint {} must return 405 Method Not Allowed when accessed with wrong method {}",
            endpoint.nsid(),
            wrong_method
        );
    }
}
