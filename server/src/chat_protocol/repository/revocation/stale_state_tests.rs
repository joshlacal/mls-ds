//! `revokeDevice` must still remove a device that carries state nothing else
//! retires: KeyPackages that outlived their own lifetime. Each test drives the
//! real handler on the fully migrated schema.

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use super::key_package_federated_reservation_tests::{fetch, seed_owner_with_packages};
use crate::common::{executor_seed::clock_now, http_acceptance as http};

/// One `revokeDevice` call in which the device signs its own removal, sent
/// through the real router. Returns the status, the retry hint and the body.
pub(crate) async fn revoke_own_device(
    pool: &PgPool,
    did: &str,
    device_id: Uuid,
    key_id: &str,
    signing_key: &SigningKey,
) -> (StatusCode, Option<String>, Value) {
    use tower_util::ServiceExt as _;

    http::ensure_fence(pool).await;
    let auth_key = http::random_p256();
    let jwk = http::public_jwk(&auth_key);
    let device = http::Device {
        did: did.to_owned(),
        device_id,
        jkt: http::jwk_thumbprint(&jwk),
        signing: auth_key,
        jwk,
    };
    http::cache_device_did(&device).await;
    let revocation = serde_json::json!({
        "$type": "blue.catbird.chat.defs#deviceRevocationBody",
        "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\u{0000}",
        "idempotencyKey": Uuid::new_v4(),
        "actorDid": did,
        "actorDeviceId": device_id,
        "keyId": key_id,
        "authGeneration": 1,
        "targetDeviceId": device_id,
        "targetAuthGeneration": 1,
        "signedAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    });
    let signed =
        crate::chat_protocol::test_support::sign_mutation_json_for_test(&revocation, signing_key)
            .unwrap();
    let response = http::router_for_authenticated_acceptance(pool.clone())
        .await
        .oneshot(http::unsigned_json_request(
            &device,
            "blue.catbird.chat.revokeDevice",
            serde_json::to_vec(&serde_json::json!({ "signedRequest": signed })).unwrap(),
        ))
        .await
        .expect("revokeDevice response");
    let status = response.status();
    let retry_after = response
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("revokeDevice body");
    (
        status,
        retry_after,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub(crate) async fn device_status(pool: &PgPool, did: &str, device_id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM chat.devices WHERE user_did = $1 AND device_id = $2")
        .bind(did)
        .bind(device_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Move one of the owner's live packages past its own lifetime, as it would
/// be about a month after upload, and return its reference.
async fn lapse_one_package(pool: &PgPool, owner_did: &str, status: &str) -> Vec<u8> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    let lapsed: Vec<u8> = sqlx::query_scalar(
        "UPDATE chat.key_packages \
            SET not_before = clock_timestamp() - interval '4 hours', \
                created_at = clock_timestamp() - interval '3 hours', \
                not_after = date_trunc('milliseconds', clock_timestamp() - interval '1 hour') \
          WHERE key_package_ref = ( \
                SELECT key_package_ref FROM chat.key_packages \
                 WHERE owner_did = $1 AND status = $2 \
                 ORDER BY key_package_ref LIMIT 1) \
      RETURNING key_package_ref",
    )
    .bind(owner_did)
    .bind(status)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    lapsed
}

type PackageRow = (
    Vec<u8>,
    String,
    Option<Uuid>,
    Option<DateTime<Utc>>,
    DateTime<Utc>,
);

async fn package_rows(pool: &PgPool, owner_did: &str) -> Vec<PackageRow> {
    sqlx::query_as(
        "SELECT key_package_ref, status, terminal_revocation_id, terminal_at, not_after \
           FROM chat.key_packages WHERE owner_did = $1 ORDER BY key_package_ref",
    )
    .bind(owner_did)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The lapsed package retires as `expired` at its own end date and every other
/// package as `revoked` by this revocation.
async fn assert_retired(pool: &PgPool, owner_did: &str, lapsed: &[u8], expected_rows: usize) {
    let rows = package_rows(pool, owner_did).await;
    assert_eq!(rows.len(), expected_rows);
    for (reference, status, terminal_revocation_id, terminal_at, not_after) in rows {
        if reference == lapsed {
            assert_eq!(status, "expired");
            assert_eq!(terminal_revocation_id, None);
            assert_eq!(terminal_at, Some(not_after));
        } else {
            assert_eq!(status, "revoked");
            assert!(terminal_revocation_id.is_some());
        }
    }
}

#[tokio::test]
async fn revoking_a_device_retires_an_unused_key_package_past_its_lifetime() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("chat_kpfetch_").await;
    let pool = db.connect(4).await;
    let owner = seed_owner_with_packages(&pool, 2).await;
    let lapsed = lapse_one_package(&pool, &owner.did, "available").await;

    let (status, _, body) = revoke_own_device(
        &pool,
        &owner.did,
        owner.device_id,
        &owner.key_id,
        &owner.signing_key,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "revokeDevice with a lapsed package: {body}"
    );
    assert_eq!(
        device_status(&pool, &owner.did, owner.device_id).await,
        "revoked"
    );
    assert_retired(&pool, &owner.did, &lapsed, 2).await;
}

/// A package another server fetched and never used is held as `reserved` with
/// no conversation. Once it lapses it must not keep its owner device alive.
#[tokio::test]
async fn revoking_a_device_retires_a_fetched_key_package_past_its_lifetime() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("chat_kpfetch_").await;
    let pool = db.connect(4).await;
    let owner = seed_owner_with_packages(&pool, 2).await;
    let now = clock_now(&pool).await;
    assert!(fetch(
        pool.clone(),
        owner.did.clone(),
        owner.signing_public_key.clone(),
        now
    )
    .await
    .unwrap()
    .is_some());
    let lapsed = lapse_one_package(&pool, &owner.did, "reserved").await;

    let (status, _, body) = revoke_own_device(
        &pool,
        &owner.did,
        owner.device_id,
        &owner.key_id,
        &owner.signing_key,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "revokeDevice with a lapsed fetched package: {body}"
    );
    assert_eq!(
        device_status(&pool, &owner.did, owner.device_id).await,
        "revoked"
    );
    assert_retired(&pool, &owner.did, &lapsed, 2).await;
}
