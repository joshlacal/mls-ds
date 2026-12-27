use super::{
    application_routing_fixture::FixtureIdentity, seed_genuine_publication,
    DeterministicTestTransport,
};
use crate::{
    auth::VerifiedServicePrincipal,
    chat_protocol::{
        relationship_policy::{fixed_production_relationship_policy_config, RelationshipAuthority},
        repository::{
            direct_request_publication::{prepare_publication, PublicationPreparation},
            relationship::RelationshipRepositoryError,
        },
    },
    common::fresh_db::fresh_fully_migrated_db,
    sim_hooks::{current_utc, scope_ds_clock, ManualDsClock},
};
use chrono::{Duration, Utc};
use std::sync::Arc;

#[tokio::test]
async fn publication_refreshes_expired_evidence_and_replays_despite_failed_prefetch() {
    let db = fresh_fully_migrated_db("chat_concurrency_").await;
    let pool = db.connect(4).await;
    let clock = Arc::new(ManualDsClock::new(Utc::now()));
    scope_ds_clock(clock.clone(), async {
        // The preparation still has 239 seconds to run when its fallback expires.
        let (request, signer) = seed_genuine_publication(
            &pool,
            FixtureIdentity::fresh(b"delayed-publication-sender").unwrap(),
            FixtureIdentity::fresh(b"delayed-publication-recipient").unwrap(),
            || clock.advance(Duration::seconds(61)),
        )
        .await
        .expect("publish within the signed preparation lease");
        let refreshed: bool = sqlx::query_scalar(
            "SELECT count(DISTINCT scope_digest) = 1 AND \
                    max(completed_at) - min(completed_at) > interval '60 seconds' \
             FROM chat.relationship_projection_snapshots \
             WHERE operation_scope = 'directRequestPreparation' AND evidence_kind = 'fallback'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            refreshed,
            "publication must collect new evidence for the same pair"
        );

        let (sender, raw, receipt): (String, Vec<u8>, Vec<u8>) = sqlx::query_as(
            "SELECT p.actor_did, p.signed_publication, a.terminal_response \
             FROM chat.direct_request_publications p \
             JOIN chat.direct_request_attempts a USING (request_id) WHERE p.request_id = $1",
        )
        .bind(request.request_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let principal = VerifiedServicePrincipal::for_federated_s2s(
            &sender,
            "blue.catbird.chat.publishDirectRequest",
        );
        let policy = RelationshipAuthority::new(
            fixed_production_relationship_policy_config().unwrap(),
            DeterministicTestTransport,
        );
        // Model another writer completing while this request's prefetch failed.
        for failed in [
            RelationshipRepositoryError::Unavailable,
            RelationshipRepositoryError::Blocked,
        ] {
            let mut tx = pool.begin().await.unwrap();
            let result = prepare_publication(
                &mut tx,
                &principal,
                &raw,
                &signer,
                &policy,
                current_utc(),
                true,
                Err(failed),
            )
            .await
            .expect("the committed result takes precedence");
            let PublicationPreparation::Terminal(bytes) = result else {
                panic!("a replay must never execute publication again")
            };
            assert_eq!(bytes, receipt);
            tx.rollback().await.unwrap();
        }
    })
    .await;
}
