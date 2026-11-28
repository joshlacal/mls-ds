//! Federation OFF with no seeded routes or mappings: the 2026-12-01 prod
//! failure where every createConversation returned a retryable 503.
mod fresh_db {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/test_support/fresh_db.rs"
    ));
}
use super::federation_routing::*;
use crate::federation::resolver::DsResolver;
use crate::federation::{FederationError, ResolutionFailureKind};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use uuid::Uuid;

const SELF_DS: &str = "did:web:home.ds.test";
const REMOTE_DS: &str = "did:web:remote.ds.test";

fn closed() -> Result<(), FederationError> {
    Err(FederationError::FederationDisabled {
        reason: "Federation mode is off".into(),
    })
}

/// A resolver whose live-authority hook counts every lookup and answers
/// "this DS" (so a gate-open run routes local through the hook).
fn resolver(pool: &PgPool, lookups: Arc<AtomicUsize>) -> DsResolver {
    DsResolver::new(
        pool.clone(),
        reqwest::Client::new(),
        SELF_DS.into(),
        "https://home.ds.test".into(),
        None,
        3600,
    )
    .with_user_did_resolver_hook(Arc::new(move |_did| {
        lookups.fetch_add(1, Ordering::SeqCst);
        Some(Ok(crate::federation::resolver::DsEndpoint {
            did: SELF_DS.into(),
            endpoint: "https://home.ds.test".into(),
            supported_cipher_suites: None,
            federation_capabilities: None,
        }))
    }))
}

fn did(tag: &str) -> String {
    let suffix: String = Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .map(|c| match c {
            '0' | '1' | '8' | '9' => 'a',
            c => c,
        })
        .take(24)
        .collect();
    format!("did:plc:{}{}", tag, &suffix[tag.len()..])
}

async fn device(pool: &PgPool, user_did: &str, name: &str, status: &str) {
    sqlx::query("INSERT INTO chat.principals(user_did, created_at) VALUES ($1, NOW()) ON CONFLICT DO NOTHING")
        .bind(user_did)
        .execute(pool)
        .await
        .unwrap();
    // Revoked rows need a signed `chat.device_revocations` chain; the
    // predicate shares `status = 'active' AND revoked_at IS NULL` with
    // enrollment, and `pending_approval` exercises the non-active branch.
    sqlx::query(
        "INSERT INTO chat.devices(user_did, device_id, device_name, status, dpop_jkt, \
             device_origin, auth_generation, capabilities, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, NULL, \
             CASE WHEN $3 = 'federated-group-device' THEN 'federated' ELSE 'local' END, \
             1, chat.protocol_capabilities(), NOW(), NOW())",
    )
    .bind(user_did)
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

async fn mapping(pool: &PgPool, actor: &str, ds_did: &str, expired: bool) {
    let expires = if expired {
        "NOW() - INTERVAL '30 days'"
    } else {
        "NOW() + INTERVAL '1 hour'"
    };
    sqlx::query(&format!(
        "INSERT INTO ds_endpoints(did, endpoint, resolved_at, expires_at) \
         VALUES ($1, 'https://x.test', NOW(), {expires}) \
         ON CONFLICT (did) DO UPDATE SET expires_at = EXCLUDED.expires_at"
    ))
    .bind(ds_did)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "INSERT INTO did_ds_mappings(actor_did, ds_did, resolved_at, expires_at) \
         VALUES ($1, $2, NOW(), {expires})"
    ))
    .bind(actor)
    .bind(ds_did)
    .execute(pool)
    .await
    .unwrap();
}

async fn route_closed(
    pool: &PgPool,
    resolver: &DsResolver,
    dids: &[String],
) -> Result<BTreeMap<String, Option<String>>, FederationRoutingError> {
    resolve_participant_routing_gated(
        pool,
        Some(resolver),
        dids.iter(),
        RoutingResolution::Authoritative,
        closed(),
    )
    .await
}

fn assert_not_authorized(error: &FederationRoutingError, expected_did: &str) {
    let FederationRoutingError::ResolutionFailed { did, source } = error else {
        panic!("expected ResolutionFailed, got {error:?}");
    };
    assert_eq!(did, expected_did);
    assert!(matches!(
        source,
        FederationError::ResolutionFailed {
            kind: ResolutionFailureKind::Permanent(_),
            ..
        }
    ));
    // Non-retryable, non-database: `handlers/chat/context.rs`
    // `routing_failure` maps it to NotAuthorized (pinned there).
    assert!(!source.is_retryable());
}

fn assert_gate_closed_rejection(error: &FederationRoutingError, expected_did: &str) {
    let FederationRoutingError::ResolutionFailed { did, source } = error else {
        panic!("expected ResolutionFailed, got {error:?}");
    };
    assert_eq!(did, expected_did);
    assert!(matches!(source, FederationError::FederationDisabled { .. }));
}

#[tokio::test]
async fn closed_gate_routes_registered_creator_and_recipient_local_without_lookup() {
    let (pool, _db) = fresh_db::fresh_full_catalog_pool("fed_resolver_", 2).await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver = resolver(&pool, lookups.clone());
    let (creator, recipient) = (did("cr"), did("rc"));
    device(&pool, &creator, "phone", "active").await;
    device(&pool, &recipient, "laptop", "active").await;

    let routes = route_closed(&pool, &resolver, &[creator.clone(), recipient.clone()])
        .await
        .expect("registered participants route local");
    assert_eq!(routes.get(&creator), Some(&None));
    assert_eq!(routes.get(&recipient), Some(&None));
    assert_eq!(lookups.load(Ordering::SeqCst), 0, "no outbound lookup");
    let mapped: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM did_ds_mappings")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(mapped, 0, "no mapping needed or written");
}

#[tokio::test]
async fn closed_gate_rejects_unknown_recipient_as_not_authorized() {
    let (pool, _db) = fresh_db::fresh_full_catalog_pool("fed_resolver_", 2).await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver = resolver(&pool, lookups.clone());
    let creator = did("cr");
    device(&pool, &creator, "phone", "active").await;
    let unknown = did("un");
    let shadow = did("sh");
    device(&pool, &shadow, "federated-group-device", "active").await;
    let pending = did("pd");
    device(&pool, &pending, "phone", "pending_approval").await;

    for stranger in [&unknown, &shadow, &pending] {
        let error = route_closed(&pool, &resolver, &[creator.clone(), stranger.clone()])
            .await
            .expect_err("participant not registered here is refused");
        assert_not_authorized(&error, stranger);
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn closed_gate_rejects_known_remote_even_with_local_device() {
    let (pool, _db) = fresh_db::fresh_full_catalog_pool("fed_resolver_", 2).await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver = resolver(&pool, lookups.clone());
    let creator = did("cr");
    device(&pool, &creator, "phone", "active").await;
    let fresh_remote = did("fr");
    mapping(&pool, &fresh_remote, REMOTE_DS, false).await;
    let stale_remote = did("st");
    mapping(&pool, &stale_remote, REMOTE_DS, true).await;
    device(&pool, &stale_remote, "phone", "active").await;

    for remote in [&fresh_remote, &stale_remote] {
        let error = route_closed(&pool, &resolver, &[creator.clone(), remote.clone()])
            .await
            .expect_err("known-remote participant is refused while closed");
        assert_gate_closed_rejection(&error, remote);
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn closed_gate_routes_expired_self_mapping_with_registration_local() {
    let (pool, _db) = fresh_db::fresh_full_catalog_pool("fed_resolver_", 2).await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver = resolver(&pool, lookups.clone());
    let (creator, recipient) = (did("cr"), did("rc"));
    for user in [&creator, &recipient] {
        mapping(&pool, user, SELF_DS, true).await;
        device(&pool, user, "phone", "active").await;
    }

    let routes = route_closed(&pool, &resolver, &[creator.clone(), recipient.clone()])
        .await
        .expect("expired self mapping does not strand a registered account");
    assert_eq!(routes.get(&creator), Some(&None));
    assert_eq!(routes.get(&recipient), Some(&None));
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn open_gate_still_resolves_every_participant_authoritatively() {
    let (pool, _db) = fresh_db::fresh_full_catalog_pool("fed_resolver_", 2).await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver = resolver(&pool, lookups.clone());
    let (registered, unknown) = (did("cr"), did("un"));
    device(&pool, &registered, "phone", "active").await;

    let routes = resolve_participant_routing_gated(
        &pool,
        Some(&resolver),
        [registered.clone(), unknown.clone()].iter(),
        RoutingResolution::Authoritative,
        Ok(()),
    )
    .await
    .expect("open gate resolves through the live authority");
    assert_eq!(routes.len(), 2);
    assert_eq!(
        lookups.load(Ordering::SeqCst),
        2,
        "no local shortcut when open"
    );
}
