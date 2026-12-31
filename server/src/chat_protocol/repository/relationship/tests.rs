use crate::chat_protocol::relationship_policy;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::chat_protocol::relationship_policy::{
    AdmissionOperation, AdmissionRequest, AllocatedProjectionRevisionGuard, HttpRelationshipSource,
    PolicyDenial, ProductionRelationshipAuthority, ProjectionClock, ProjectionOperationScope,
    ProjectionScope, PublicGet, PublicResponse, PublicTransport, RelationshipPolicyConfig,
    RelationshipPolicyConfigInput, SimSourceFault, TrafficGraphScope, TransportError,
    TrustedRelationshipPersistenceInstant, HARD_MAX_REQUEST_BURST, HARD_MAX_REQUEST_RATE,
    MAX_ADMISSION_GRAPH_CALLS, MAX_ADMISSION_SOURCE_CALLS, MAX_DECLARATION_HTTP_CALLS,
    MAX_TRAFFIC_GRAPH_CALLS,
};
use crate::chat_protocol::repository::core::{
    LockedConversationHeadGuard, LockedConversationStateGuard, LockedDirectConversationLookupGuard,
    LockedDirectLookupOutcome, LockedInvitationQuotaGuard,
};
use crate::chat_protocol::repository::relationship::{
    allocate_projection_revision, collect_federated_send_projection, collect_transition_projection,
    load_fallback_relationship_projection, load_fallback_traffic_projection,
    load_transition_projection, persist_relationship_projection, persist_traffic_projection,
    prefetch_block_projection, prefetch_fresh_block_projection, prefetch_relationship_projection,
    prefetch_traffic_projection, seal_acceptance_fallback_scope,
    seal_direct_creation_fallback_scope, seal_group_creation_fallback_scope,
    seal_pending_add_fallback_scope, seal_recovery_fallback_scope, seal_traffic_fallback_scope,
    verify_direct_request_wake_policy, verify_federated_send_policy,
    verify_invite_link_block_policy, LockedRelationshipFallbackScope, LockedTrafficFallbackScope,
    RelationshipRepositoryError,
};
use crate::chat_protocol::state_machine::{
    ConversationKind, ConversationState, DeviceIdentity, LockedRegistrationProjection,
    ParticipantRecord, ParticipantStatus, PersistedRegistrationStatus,
};
use crate::chat_protocol::validation::{CanonicalTimestamp, TrustedRequestInstant};

#[expect(
    dead_code,
    reason = "shared tests fixture helper used by a subset of test or proof suites"
)]
fn observe_relationship_persistence() -> TrustedRelationshipPersistenceInstant {
    TrustedRelationshipPersistenceInstant::for_test(chrono::Utc::now())
}

#[test]
fn repository_source_seals_projection_and_scope_authority() {
    let source = include_str!("../relationship.rs");
    let policy_source = include_str!("../../relationship_policy.rs");

    for constraint in [
        "chat.relationship_projection_snapshots_complete_deferred",
        "chat.relationship_projection_relationships_complete_deferred",
        "chat.relationship_projection_declarations_complete_deferred",
    ] {
        assert_eq!(
            source.matches(constraint).count(),
            2,
            "both SET CONSTRAINTS statements must schema-qualify {constraint}"
        );
    }

    assert!(source.contains("projection: SealedRelationshipProjection"));
    assert!(source.contains("projection: SealedTrafficProjection"));
    assert!(!source.contains("projection: PersistedRelationshipProjection"));
    assert!(!source.contains("projection: PersistedTrafficProjection"));
    assert!(policy_source.contains("pub(crate) struct PersistedRelationshipProjection"));
    assert!(policy_source.contains("pub(crate) struct PersistedTrafficProjection"));
    let raw_projection_region = policy_source
        .split_once("pub(crate) struct PersistedRelationshipProjection")
        .expect("raw relationship DTO exists")
        .1
        .split_once("pub(crate) struct SealedRelationshipProjection")
        .expect("sealed projection follows raw DTOs")
        .0;
    assert!(raw_projection_region.contains("$field_visibility projection_id"));
    assert!(!raw_projection_region.contains("pub(crate) projection_id"));
    assert!(policy_source
        .contains("#[cfg(not(test))]\ndefine_persisted_projection_types!(pub(super));"));
    assert!(policy_source.contains("#[cfg(test)]\ndefine_persisted_projection_types!(pub(crate));"));

    let relationship_loader = source
        .split_once("pub(crate) async fn load_fallback_relationship_projection")
        .expect("relationship fallback loader exists")
        .1
        .split_once("pub(crate) async fn load_fallback_traffic_projection")
        .expect("traffic fallback loader follows relationship loader")
        .0;
    assert!(relationship_loader.contains("LockedRelationshipFallbackScope"));
    assert!(!relationship_loader.contains("scope: ProjectionScope"));
    assert!(!relationship_loader.contains("operation_scope: ProjectionOperationScope"));

    let traffic_loader = source
        .split_once("pub(crate) async fn load_fallback_traffic_projection")
        .expect("traffic fallback loader exists")
        .1
        .split_once("async fn insert_snapshot")
        .expect("snapshot insert follows traffic loader")
        .0;
    assert!(traffic_loader.contains("LockedTrafficFallbackScope"));
    assert!(!traffic_loader.contains("scope: TrafficGraphScope"));
    for loader in [relationship_loader, traffic_loader] {
        let child_lock = loader.find("lock_projection_children(").unwrap();
        let decision = loader.find("observe_post_lock_time(").unwrap();
        assert!(
            child_lock < decision,
            "a blocked child read can outlive the projection"
        );
    }

    let direct_creation = source
        .split_once("pub(crate) fn seal_direct_creation_fallback_scope")
        .expect("direct creation scope sealer exists")
        .1
        .split_once("pub(crate) fn seal_pending_add_fallback_scope")
        .expect("pending-add sealer follows creation sealers")
        .0;
    assert!(
        direct_creation.contains("direct_lookup.durable_row_digest()"),
        "direct lookup row must participate in the durable read-set digest"
    );

    let acceptance = source
        .split_once("pub(crate) fn seal_acceptance_fallback_scope")
        .expect("acceptance scope sealer exists")
        .1
        .split_once("pub(crate) fn seal_recovery_fallback_scope")
        .expect("recovery sealer follows acceptance")
        .0;
    assert!(acceptance.contains("registration: &LockedRegistrationProjection"));
    assert!(!acceptance.contains("inviter: String"));
    assert!(!acceptance.contains("accepting_principal: String"));

    let traffic = source
        .split_once("pub(crate) fn seal_traffic_fallback_scope")
        .expect("traffic scope sealer exists")
        .1
        .split_once("fn locked_state_roster")
        .expect("locked roster helper follows traffic sealer")
        .0;
    assert!(traffic.contains("registration: &LockedRegistrationProjection"));
    assert!(!traffic.contains("actor: String"));
    assert!(
        traffic.contains("registration.durable_row_digest()"),
        "traffic witness must bind the authenticated actor row"
    );
}

fn did(index: usize) -> String {
    const DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut suffix = [b'a'; 24];
    let mut value = index;
    for slot in suffix.iter_mut().rev().take(4) {
        *slot = DIGITS[value % DIGITS.len()];
        value /= DIGITS.len();
    }
    format!("did:plc:{}", String::from_utf8(suffix.to_vec()).unwrap())
}

fn roster(size: usize) -> Vec<String> {
    let mut values = (0..size).map(did).collect::<Vec<_>>();
    values.sort();
    values
}

fn locked_scope_state(
    transaction_id: &str,
    conversation_id: [u8; 16],
    kind: ConversationKind,
    participants: Vec<ParticipantRecord>,
    head_digest: [u8; 32],
    graph_digest: [u8; 32],
) -> LockedConversationStateGuard {
    LockedConversationStateGuard::for_scope_test(
        ConversationState::for_relationship_scope_test(kind, conversation_id, participants),
        LockedConversationHeadGuard::for_scope_test(
            transaction_id,
            conversation_id,
            true,
            2,
            head_digest,
        ),
        graph_digest,
    )
}

#[test]
fn production_scope_sealers_bind_transaction_actor_roster_and_every_locked_digest() {
    let transaction_id = "41";
    let other_transaction_id = "42";
    let conversation_id = [0x41; 16];
    let alice = did(0);
    let bob = did(1);
    let carol = did(2);

    let creation_head = LockedConversationHeadGuard::for_scope_test(
        transaction_id,
        conversation_id,
        false,
        1,
        [0x11; 32],
    );
    // The creation sealers now authenticate the inviter against a locked
    // registration bound to the same transaction + conversation coordinate.
    let creation_registration = LockedRegistrationProjection::for_scope_test(
        transaction_id,
        conversation_id,
        &alice,
        PersistedRegistrationStatus::Active,
        [0x2a; 32],
    );
    let group_quota = LockedInvitationQuotaGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        vec![bob.clone(), carol.clone()],
        [0x12; 32],
    );
    let group_scope =
        seal_group_creation_fallback_scope(&creation_head, &group_quota, &creation_registration)
            .expect("group scope");
    let (transaction, operation, scope, _authenticated_actor_digest, digest) =
        group_scope.parts_for_test();
    assert_eq!(transaction, transaction_id);
    assert_eq!(operation, ProjectionOperationScope::Creation);
    assert_ne!(digest, &[0; 32]);
    let ProjectionScope::Admission(request) = scope else {
        panic!("group creation must produce admission scope");
    };
    assert_eq!(request.inviter, alice);
    assert_eq!(request.roster, vec![alice.clone(), bob.clone(), carol]);
    assert_eq!(request.pending_recipients, vec![bob.clone(), did(2)]);
    assert_eq!(request.operation, AdmissionOperation::Group);

    let wrong_transaction_quota = LockedInvitationQuotaGuard::for_scope_test(
        other_transaction_id,
        alice.clone(),
        vec![bob.clone()],
        [0x12; 32],
    );
    assert!(seal_group_creation_fallback_scope(
        &creation_head,
        &wrong_transaction_quota,
        &creation_registration,
    )
    .is_err());
    let zero_digest_quota = LockedInvitationQuotaGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        vec![bob.clone()],
        [0; 32],
    );
    assert!(seal_group_creation_fallback_scope(
        &creation_head,
        &zero_digest_quota,
        &creation_registration,
    )
    .is_err());

    let direct_quota = LockedInvitationQuotaGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        vec![bob.clone()],
        [0x13; 32],
    );
    let direct_lookup = LockedDirectConversationLookupGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        bob.clone(),
        LockedDirectLookupOutcome::Absent,
        [0x14; 32],
    );
    let direct_scope = seal_direct_creation_fallback_scope(
        &creation_head,
        &direct_quota,
        &direct_lookup,
        &creation_registration,
    )
    .expect("direct scope");
    let direct_digest = *direct_scope.parts_for_test().4;
    let changed_direct_lookup = LockedDirectConversationLookupGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        bob.clone(),
        LockedDirectLookupOutcome::Absent,
        [0x15; 32],
    );
    let changed_direct_scope = seal_direct_creation_fallback_scope(
        &creation_head,
        &direct_quota,
        &changed_direct_lookup,
        &creation_registration,
    )
    .expect("changed direct scope");
    assert_ne!(direct_digest, *changed_direct_scope.parts_for_test().4);
    let wrong_transaction_lookup = LockedDirectConversationLookupGuard::for_scope_test(
        other_transaction_id,
        alice.clone(),
        bob.clone(),
        LockedDirectLookupOutcome::Absent,
        [0x14; 32],
    );
    assert!(seal_direct_creation_fallback_scope(
        &creation_head,
        &direct_quota,
        &wrong_transaction_lookup,
        &creation_registration,
    )
    .is_err());
    let existing_lookup = LockedDirectConversationLookupGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        bob.clone(),
        LockedDirectLookupOutcome::Existing {
            conversation_id: Uuid::from_bytes([0x12; 16]),
            coordinate: crate::chat_protocol::snapshot::PublicGroupSnapshotCoordinate::new(
                [0x12; 16],
                1,
                1,
                [0; 32],
                0,
                [0; 32],
                [0; 32],
                crate::chat_protocol::snapshot::PublicGroupSnapshotLifecycle::Active,
            ),
            locked_head_digest: [1; 32],
        },
        [0x14; 32],
    );
    assert!(seal_direct_creation_fallback_scope(
        &creation_head,
        &direct_quota,
        &existing_lookup,
        &creation_registration,
    )
    .is_err());

    let inviter = DeviceIdentity::from_did_for_test(&alice);
    let pending_locked = locked_scope_state(
        transaction_id,
        conversation_id,
        ConversationKind::Group,
        vec![
            ParticipantRecord::for_relationship_scope_test(&alice, ParticipantStatus::Active, None),
            ParticipantRecord::for_relationship_scope_test(
                &bob,
                ParticipantStatus::Pending,
                Some(inviter.clone()),
            ),
        ],
        [0x21; 32],
        [0x22; 32],
    );
    let add_quota = LockedInvitationQuotaGuard::for_scope_test(
        transaction_id,
        alice.clone(),
        vec![did(2)],
        [0x23; 32],
    );
    let pending_add =
        seal_pending_add_fallback_scope(&pending_locked, &add_quota, &creation_registration)
            .expect("pending-add scope");
    assert_eq!(
        pending_add.parts_for_test().1,
        ProjectionOperationScope::PendingAdd
    );

    let accepting_registration = LockedRegistrationProjection::for_scope_test(
        transaction_id,
        conversation_id,
        &bob,
        PersistedRegistrationStatus::Active,
        [0x24; 32],
    );
    let acceptance = seal_acceptance_fallback_scope(&pending_locked, &accepting_registration)
        .expect("retained inviter and pending actor derive acceptance");
    let (_, acceptance_operation, acceptance_scope, _acceptance_actor_digest, acceptance_digest) =
        acceptance.parts_for_test();
    assert_eq!(acceptance_operation, ProjectionOperationScope::Acceptance);
    let ProjectionScope::Admission(acceptance_request) = acceptance_scope else {
        panic!("acceptance must produce admission scope");
    };
    assert_eq!(acceptance_request.inviter, alice);
    assert_eq!(acceptance_request.pending_recipients, vec![bob.clone()]);
    assert_eq!(acceptance_request.roster, vec![alice.clone(), bob.clone()]);

    let changed_registration = LockedRegistrationProjection::for_scope_test(
        transaction_id,
        conversation_id,
        &bob,
        PersistedRegistrationStatus::Active,
        [0x25; 32],
    );
    let changed_acceptance = seal_acceptance_fallback_scope(&pending_locked, &changed_registration)
        .expect("changed actor row remains structurally valid");
    assert_ne!(*acceptance_digest, *changed_acceptance.parts_for_test().4);
    let wrong_actor_registration = LockedRegistrationProjection::for_scope_test(
        transaction_id,
        conversation_id,
        &alice,
        PersistedRegistrationStatus::Active,
        [0x24; 32],
    );
    assert!(seal_acceptance_fallback_scope(&pending_locked, &wrong_actor_registration).is_err());
    let wrong_transaction_registration = LockedRegistrationProjection::for_scope_test(
        other_transaction_id,
        conversation_id,
        &bob,
        PersistedRegistrationStatus::Active,
        [0x24; 32],
    );
    assert!(
        seal_acceptance_fallback_scope(&pending_locked, &wrong_transaction_registration).is_err()
    );
    let revoked_registration = LockedRegistrationProjection::for_scope_test(
        transaction_id,
        conversation_id,
        &bob,
        PersistedRegistrationStatus::Revoked,
        [0x24; 32],
    );
    assert!(seal_acceptance_fallback_scope(&pending_locked, &revoked_registration).is_err());
    let zero_digest_registration = LockedRegistrationProjection::for_scope_test(
        transaction_id,
        conversation_id,
        &bob,
        PersistedRegistrationStatus::Active,
        [0; 32],
    );
    assert!(seal_acceptance_fallback_scope(&pending_locked, &zero_digest_registration).is_err());

    for operation in [
        ProjectionOperationScope::RecoveryReservation,
        ProjectionOperationScope::RecoveryFulfillment,
    ] {
        let recovery =
            seal_recovery_fallback_scope(&pending_locked, &creation_registration, operation)
                .expect("recovery scope");
        assert_eq!(recovery.parts_for_test().1, operation);
    }
    assert!(seal_recovery_fallback_scope(
        &pending_locked,
        &creation_registration,
        ProjectionOperationScope::Traffic,
    )
    .is_err());

    assert!(
        seal_traffic_fallback_scope(&pending_locked, &accepting_registration).is_err(),
        "pending participant cannot choose the traffic actor"
    );
    let active_locked = locked_scope_state(
        transaction_id,
        conversation_id,
        ConversationKind::Group,
        vec![
            ParticipantRecord::for_relationship_scope_test(&alice, ParticipantStatus::Active, None),
            ParticipantRecord::for_relationship_scope_test(&bob, ParticipantStatus::Active, None),
        ],
        [0x31; 32],
        [0x32; 32],
    );
    let traffic = seal_traffic_fallback_scope(&active_locked, &accepting_registration)
        .expect("authenticated active actor derives traffic scope");
    let (_, traffic_scope, _traffic_actor_digest, traffic_digest) = traffic.parts_for_test();
    assert_eq!(traffic_scope.actor, bob);
    assert_eq!(traffic_scope.members, vec![alice, bob]);
    let changed_traffic =
        seal_traffic_fallback_scope(&active_locked, &changed_registration).expect("traffic scope");
    assert_ne!(*traffic_digest, *changed_traffic.parts_for_test().3);
    assert!(seal_traffic_fallback_scope(&active_locked, &wrong_transaction_registration).is_err());
    assert!(seal_traffic_fallback_scope(&active_locked, &zero_digest_registration).is_err());
}

fn admission_request() -> AdmissionRequest {
    let members = roster(3);
    AdmissionRequest {
        inviter: members[0].clone(),
        roster: members.clone(),
        pending_recipients: members[1..].to_vec(),
        operation: AdmissionOperation::Group,
    }
}

fn fixed_test_config() -> RelationshipPolicyConfig {
    RelationshipPolicyConfig::new(RelationshipPolicyConfigInput {
        appview_origin: "https://public.api.bsky.app".into(),
        plc_directory_origin: "https://plc.directory".into(),
        max_concurrency: 16,
        request_rate_per_second: HARD_MAX_REQUEST_RATE,
        request_burst: HARD_MAX_REQUEST_BURST,
        total_deadline: Duration::from_secs(20),
        max_response_bytes: 256 * 1024,
        max_dns_answers: 8,
        admission_graph_capacity: MAX_ADMISSION_GRAPH_CALLS,
        declaration_http_capacity: MAX_DECLARATION_HTTP_CALLS,
        admission_source_capacity: MAX_ADMISSION_SOURCE_CALLS,
        traffic_graph_capacity: MAX_TRAFFIC_GRAPH_CALLS,
    })
    .unwrap()
}

fn trusted_at(value: DateTime<Utc>) -> TrustedRequestInstant {
    let submillisecond_nanos = value.timestamp_subsec_nanos() % 1_000_000;
    let canonical_value = if submillisecond_nanos == 0 {
        value
    } else {
        value + TimeDelta::nanoseconds(i64::from(1_000_000 - submillisecond_nanos))
    };
    let canonical = canonical_value.to_rfc3339_opts(SecondsFormat::Millis, true);
    TrustedRequestInstant::from_canonical_for_test(CanonicalTimestamp::parse(&canonical).unwrap())
}

fn persistence_at(value: DateTime<Utc>) -> TrustedRelationshipPersistenceInstant {
    TrustedRelationshipPersistenceInstant::for_test(value)
}

struct StepClock {
    base: DateTime<Utc>,
    calls: AtomicUsize,
}

impl StepClock {
    /// Anchor to a near-`now` instant rather than a fixed calendar date: the
    /// fallback loader's freshness guard rejects snapshots whose `completed_at`
    /// is more than 60s older than its own wall-clock observation, so a
    /// hardcoded past base would make the after-restart hydration tests fail
    /// whenever the suite runs.
    fn new() -> Self {
        Self::anchored(Utc::now())
    }

    /// Anchor `seconds` before now, used to seed a snapshot the loader's
    /// freshness guard must reject as stale (see the backdated-scope witness in
    /// `traffic_fallback_hydrates_exact_scope_and_freshness_after_restart`).
    fn backdated(seconds: i64) -> Self {
        Self::anchored(Utc::now() - TimeDelta::seconds(seconds))
    }

    /// Truncate the base to whole milliseconds for determinism within a run;
    /// per-call millisecond stepping preserves canonical ordering.
    fn anchored(instant: DateTime<Utc>) -> Self {
        let submillisecond_nanos = instant.timestamp_subsec_nanos() % 1_000_000;
        Self {
            base: instant - TimeDelta::nanoseconds(i64::from(submillisecond_nanos)),
            calls: AtomicUsize::new(0),
        }
    }
}

impl ProjectionClock for StepClock {
    fn now(&self) -> DateTime<Utc> {
        self.base + TimeDelta::milliseconds(self.calls.fetch_add(1, Ordering::SeqCst) as i64)
    }
}

#[derive(Clone, Copy)]
struct DeterministicPublicTransport;

fn query_values(url: &url::Url, key: &str) -> Vec<String> {
    url.query_pairs()
        .filter(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
        .collect()
}

#[async_trait]
impl PublicTransport for DeterministicPublicTransport {
    async fn get(&self, request: PublicGet) -> Result<PublicResponse, TransportError> {
        match request.url.path() {
            path if path.starts_with("/did:plc:") => {
                let actor = path.trim_start_matches('/');
                Ok(PublicResponse::json(
                    200,
                    json!({
                        "id": actor,
                        "service": [{
                            "id": format!("{actor}#atproto_pds"),
                            "type": "AtprotoPersonalDataServer",
                            "serviceEndpoint": "https://pds.example.net"
                        }]
                    }),
                ))
            }
            "/xrpc/com.atproto.repo.getRecord" => {
                let actor = query_values(&request.url, "repo").remove(0);
                Ok(PublicResponse::json(
                    200,
                    json!({
                        "uri": format!("at://{actor}/blue.catbird.chat.declaration/self"),
                        "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                        "value": {
                            "$type": "blue.catbird.chat.declaration",
                            "allowIncoming": "all",
                            "deliveryService": "did:web:chat.catbird.blue",
                            "protocolVersion": "1",
                            "createdAt": "2026-08-29T00:00:00Z"
                        }
                    }),
                ))
            }
            "/xrpc/app.bsky.graph.getRelationships" => {
                let actor = query_values(&request.url, "actor").remove(0);
                let relationships = query_values(&request.url, "others")
                    .into_iter()
                    .map(|target| {
                        json!({
                            "$type": "app.bsky.graph.defs#relationship",
                            "did": target,
                            "following": format!("at://{actor}/app.bsky.graph.follow/repositorytest")
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(PublicResponse::json(
                    200,
                    json!({"actor": actor, "relationships": relationships}),
                ))
            }
            _ => panic!(
                "unexpected relationship repository request: {}",
                request.url
            ),
        }
    }
}

fn authority() -> HttpRelationshipSource<DeterministicPublicTransport> {
    HttpRelationshipSource::new(fixed_test_config(), DeterministicPublicTransport)
}

#[derive(Clone, Copy)]
struct BlockedTrafficTransport;

#[async_trait]
impl PublicTransport for BlockedTrafficTransport {
    async fn get(&self, request: PublicGet) -> Result<PublicResponse, TransportError> {
        if request.url.path() == "/xrpc/app.bsky.graph.getRelationships" {
            let actor = query_values(&request.url, "actor").remove(0);
            let relationships = query_values(&request.url, "others")
                .into_iter()
                .map(|target| {
                    json!({
                        "$type": "app.bsky.graph.defs#relationship",
                        "did": target,
                        "blocking": format!("at://{actor}/app.bsky.graph.block/repositorytest")
                    })
                })
                .collect::<Vec<_>>();
            return Ok(PublicResponse::json(
                200,
                json!({"actor": actor, "relationships": relationships}),
            ));
        }
        DeterministicPublicTransport.get(request).await
    }
}

fn blocked_authority() -> HttpRelationshipSource<BlockedTrafficTransport> {
    HttpRelationshipSource::new(fixed_test_config(), BlockedTrafficTransport)
}

async fn allocated_revision(pool: &sqlx::PgPool) -> AllocatedProjectionRevisionGuard {
    let mut transaction = pool.begin().await.unwrap();
    let guard = allocate_projection_revision(&mut transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    guard
}

async fn persist_principal_read_set(pool: &sqlx::PgPool, dids: &[String]) {
    let mut canonical = dids.to_vec();
    canonical.sort();
    canonical.dedup();
    assert_eq!(canonical.len(), dids.len(), "scope DIDs must be unique");
    sqlx::query(
        r#"
        INSERT INTO chat.principals(user_did, created_at)
        SELECT user_did, clock_timestamp()
          FROM unnest($1::text[]) AS input(user_did)
        ON CONFLICT (user_did) DO NOTHING
        "#,
    )
    .bind(&canonical)
    .execute(pool)
    .await
    .unwrap();
}

async fn lock_principal_read_set(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    dids: &[String],
    domain: &[u8],
) -> (String, Vec<String>, [u8; 32]) {
    let mut expected = dids.to_vec();
    expected.sort();
    expected.dedup();
    assert_eq!(expected.len(), dids.len(), "scope DIDs must be unique");

    let locked: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT user_did
          FROM chat.principals
         WHERE user_did = ANY($1::text[])
         ORDER BY user_did COLLATE "C"
         FOR UPDATE
        "#,
    )
    .bind(&expected)
    .fetch_all(&mut **transaction)
    .await
    .unwrap();
    assert_eq!(
        locked, expected,
        "the exact durable scope read set must exist"
    );

    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await
        .unwrap();
    let mut digest = Sha256::new();
    digest.update(b"CATBIRD-CHAT-TEST-LOCKED-SCOPE\0");
    digest.update((domain.len() as u64).to_be_bytes());
    digest.update(domain);
    digest.update((transaction_id.len() as u64).to_be_bytes());
    digest.update(transaction_id.as_bytes());
    digest.update((locked.len() as u64).to_be_bytes());
    for did in &locked {
        digest.update((did.len() as u64).to_be_bytes());
        digest.update(did.as_bytes());
    }
    (transaction_id, locked, digest.finalize().into())
}

async fn lock_creation_scope(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    dids: &[String],
) -> (LockedRelationshipFallbackScope, AdmissionRequest) {
    let (transaction_id, roster, read_set_digest) =
        lock_principal_read_set(transaction, dids, b"creation").await;
    let request = AdmissionRequest {
        inviter: roster[0].clone(),
        pending_recipients: roster[1..].to_vec(),
        roster,
        operation: AdmissionOperation::Group,
    };
    let witness = LockedRelationshipFallbackScope::from_locked_read_set_for_test(
        transaction_id,
        ProjectionOperationScope::Creation,
        ProjectionScope::Admission(request.clone()),
        read_set_digest,
    );
    (witness, request)
}

async fn lock_transition_scope(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operation: ProjectionOperationScope,
    scope: ProjectionScope,
) -> LockedRelationshipFallbackScope {
    let members = match &scope {
        ProjectionScope::Admission(request) => &request.roster,
        ProjectionScope::BlockOnly(graph) => &graph.members,
    };
    let (transaction_id, _, digest) = lock_principal_read_set(tx, members, b"transition").await;
    LockedRelationshipFallbackScope::from_locked_read_set_for_test(
        transaction_id,
        operation,
        scope,
        digest,
    )
}

#[tokio::test]
async fn recovery_refusal_requires_the_same_locked_roster_and_rolls_back() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;
    let members = roster(3);
    persist_principal_read_set(&pool, &members).await;
    let blocked = blocked_authority();
    let graph = |roster: &[String]| {
        ProjectionScope::BlockOnly(
            relationship_policy::plan_block_only_graph(roster)
                .unwrap()
                .scope,
        )
    };
    for operation in [
        ProjectionOperationScope::RecoveryReservation,
        ProjectionOperationScope::RecoveryFulfillment,
    ] {
        let original = &members[..2];
        let replacement = [members[0].clone(), members[2].clone()];
        let pending =
            collect_transition_projection(&pool, operation, graph(original), &blocked).await;
        let mut tx = pool.begin().await.unwrap();
        let witness = lock_transition_scope(&mut tx, operation, graph(&replacement)).await;
        assert!(matches!(
            load_transition_projection(&mut tx, witness, &blocked, pending).await,
            Err(RelationshipRepositoryError::StaleOrMissingProjection)
        ));
        tx.rollback().await.unwrap();

        let pending =
            collect_transition_projection(&pool, operation, graph(original), &blocked).await;
        let mut tx = pool.begin().await.unwrap();
        let witness = lock_transition_scope(&mut tx, operation, graph(original)).await;
        let (projection, decision) =
            load_transition_projection(&mut tx, witness, &blocked, pending)
                .await
                .unwrap();
        assert_eq!(
            relationship_policy::consume_block_projection(
                &projection,
                operation,
                original,
                &blocked,
                &decision
            ),
            Err(PolicyDenial::BlockedRelationship),
        );
        tx.rollback().await.unwrap();
    }
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn pending_add_reuses_exact_warm_evidence_and_retries_expiry_before_and_after_lock() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;
    let request = admission_request();
    persist_principal_read_set(&pool, &request.roster).await;
    let scope = ProjectionScope::Admission(request);
    let operation = ProjectionOperationScope::PendingAdd;
    let source = authority();
    let clock = Arc::new(crate::sim_hooks::ManualDsClock::new(
        trusted_at(Utc::now()).datetime(),
    ));
    crate::sim_hooks::scope_ds_clock(clock.clone(), async {
        let collect = || collect_transition_projection(&pool, operation, scope.clone(), &source);
        let (first, second) = tokio::join!(collect(), collect());
        let shared = first.unwrap().unwrap();
        assert!(
            Arc::ptr_eq(&shared, &second.unwrap().unwrap()),
            "concurrent preflights share a single observation"
        );
        let expired = Ok(Some(shared));
        clock.advance(TimeDelta::milliseconds(60_001));
        let mut tx = pool.begin().await.unwrap();
        let witness = lock_transition_scope(&mut tx, operation, scope.clone()).await;
        assert!(matches!(
            load_transition_projection(&mut tx, witness, &source, expired).await,
            Err(RelationshipRepositoryError::StaleOrMissingProjection)
        ));
        tx.rollback().await.unwrap();

        let retry = collect().await;
        let mut tx = pool.begin().await.unwrap();
        let witness = lock_transition_scope(&mut tx, operation, scope.clone()).await;
        let (fresh, _) = load_transition_projection(&mut tx, witness, &source, retry)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        clock.advance(TimeDelta::seconds(60));
        let warm = collect().await;
        assert!(matches!(warm, Ok(None)), "warm PendingAdd must skip HTTPS");
        let mut tx = pool.begin().await.unwrap();
        let witness = lock_transition_scope(&mut tx, operation, scope.clone()).await;
        let (loaded, _) = load_transition_projection(&mut tx, witness, &source, warm)
            .await
            .unwrap();
        assert_eq!(loaded.projection_id(), fresh.projection_id());
        tx.commit().await.unwrap();

        let warming = collect().await;
        assert!(matches!(warming, Ok(None)));
        clock.advance(TimeDelta::milliseconds(1));
        let mut tx = pool.begin().await.unwrap();
        let witness = lock_transition_scope(&mut tx, operation, scope.clone()).await;
        assert!(matches!(
            load_transition_projection(&mut tx, witness, &source, warming).await,
            Err(RelationshipRepositoryError::StaleOrMissingProjection)
        ));
        tx.rollback().await.unwrap();
        assert!(collect().await.unwrap().is_some(), "refresh after expiry");
    })
    .await;
}

async fn lock_traffic_scope(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    dids: &[String],
) -> (LockedTrafficFallbackScope, TrafficGraphScope) {
    let (transaction_id, members, read_set_digest) =
        lock_principal_read_set(transaction, dids, b"traffic").await;
    let scope = TrafficGraphScope {
        actor: members[0].clone(),
        members,
    };
    let witness = LockedTrafficFallbackScope::from_locked_read_set_for_test(
        transaction_id,
        scope.clone(),
        read_set_digest,
    );
    (witness, scope)
}

async fn relationship_fallback(
    pool: &sqlx::PgPool,
) -> (
    HttpRelationshipSource<DeterministicPublicTransport>,
    AdmissionRequest,
    TrustedRequestInstant,
    relationship_policy::SealedRelationshipProjection,
) {
    let authority = authority();
    let request = admission_request();
    let live = relationship_policy::collect_admission_projection(
        &authority,
        &StepClock::new(),
        allocated_revision(pool).await,
        ProjectionOperationScope::Creation,
        request.clone(),
    )
    .await
    .unwrap();
    let trusted_now = trusted_at(live.completed_at());
    let persisted = live
        .export_persisted_fallback(
            allocated_revision(pool).await,
            &authority,
            &persistence_at(live.completed_at()),
        )
        .unwrap();
    (authority, request, trusted_now, persisted)
}

async fn traffic_fallback(
    pool: &sqlx::PgPool,
) -> (
    HttpRelationshipSource<DeterministicPublicTransport>,
    TrafficGraphScope,
    TrustedRequestInstant,
    relationship_policy::SealedTrafficProjection,
) {
    let authority = authority();
    let members = roster(32);
    let live = relationship_policy::collect_traffic_projection(
        &authority,
        &StepClock::new(),
        allocated_revision(pool).await,
        members[0].clone(),
        members,
    )
    .await
    .unwrap();
    let scope = live.scope().clone();
    let trusted_now = trusted_at(live.completed_at());
    let persisted = live
        .export_persisted_fallback(
            allocated_revision(pool).await,
            &authority,
            &persistence_at(live.completed_at()),
        )
        .unwrap();
    (authority, scope, trusted_now, persisted)
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn relationship_snapshot_is_atomic_and_hydrates_after_pool_restart() {
    let (pool, database) =
        crate::common::fresh_db::fresh_clean_protocol_db("chat_freshdb_", 4).await;
    let (authority, request, _trusted_now, mut persisted) = relationship_fallback(&pool).await;
    let projection_id = uuid::Uuid::parse_str(&persisted.projection_id).unwrap();
    let expected_revision = persisted.projection_revision;

    // Persist in deliberately noncanonical vector order. SQL does not promise
    // row order, so the loader must rebuild canonical batches itself.
    persisted.declarations.reverse();
    persisted.relationships.reverse();
    let mut transaction = pool.begin().await.unwrap();
    persist_relationship_projection(&mut transaction, persisted)
        .await
        .unwrap();
    transaction.commit().await.unwrap();

    let counts: (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
          (SELECT count(*) FROM chat.relationship_projection_snapshots WHERE projection_id=$1),
          (SELECT count(*) FROM chat.relationship_projection_declarations WHERE projection_id=$1),
          (SELECT count(*) FROM chat.relationship_projection_relationships WHERE projection_id=$1)
        "#,
    )
    .bind(projection_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counts, (1, 2, 3));

    let forbidden_columns: i64 = sqlx::query_scalar(
        r#"
        SELECT count(*)
          FROM information_schema.columns
         WHERE table_schema='chat'
           AND table_name LIKE 'relationship_projection_%'
           AND column_name IN ('raw_body','response_body','did_document','graph_response')
        "#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        forbidden_columns, 0,
        "raw public response bodies reached SQL"
    );

    persist_principal_read_set(&pool, &request.roster).await;
    let wrong_roster = (100..103).map(did).collect::<Vec<_>>();
    persist_principal_read_set(&pool, &wrong_roster).await;
    pool.close().await;
    let restarted = database.connect(2).await;

    let mut stale_transaction = restarted.begin().await.unwrap();
    let (stale_witness, stale_request) =
        lock_creation_scope(&mut stale_transaction, &request.roster).await;
    assert_eq!(stale_request, request);
    stale_transaction.rollback().await.unwrap();

    let mut load_transaction = restarted.begin().await.unwrap();
    assert!(load_fallback_relationship_projection(
        &mut load_transaction,
        stale_witness,
        &authority,
    )
    .await
    .is_err());

    let (wrong_witness, wrong_request) =
        lock_creation_scope(&mut load_transaction, &wrong_roster).await;
    assert!(load_fallback_relationship_projection(
        &mut load_transaction,
        wrong_witness,
        &authority,
    )
    .await
    .unwrap()
    .is_none());
    assert_ne!(wrong_request, request);

    let (exact_witness, exact_request) =
        lock_creation_scope(&mut load_transaction, &request.roster).await;
    assert_eq!(exact_request, request);
    let (loaded, decision) =
        load_fallback_relationship_projection(&mut load_transaction, exact_witness, &authority)
            .await
            .unwrap()
            .expect("exact fresh fallback survives pool restart");
    assert_eq!(loaded.projection_id(), projection_id);
    assert_eq!(loaded.projection_revision(), expected_revision);
    assert_eq!(loaded.scope(), &ProjectionScope::Admission(request.clone()));
    assert_eq!(
        relationship_policy::consume_admission_projection(
            &loaded,
            ProjectionOperationScope::Creation,
            &request,
            &authority,
            &decision,
            false,
        ),
        Ok(())
    );
    load_transaction.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn failed_child_insert_leaves_no_partial_projection() {
    let pool = crate::common::chat_protocol::setup_chat_protocol_db(2).await;
    let (_authority, _request, _trusted_now, mut persisted) = relationship_fallback(&pool).await;
    let projection_id = uuid::Uuid::parse_str(&persisted.projection_id).unwrap();
    persisted.declarations[0].recipient = "not-a-did".into();

    let mut transaction = pool.begin().await.unwrap();
    assert!(persist_relationship_projection(&mut transaction, persisted)
        .await
        .is_err());
    transaction.rollback().await.unwrap();

    let residue: i64 = sqlx::query_scalar(
        r#"
        SELECT
          (SELECT count(*) FROM chat.relationship_projection_snapshots WHERE projection_id=$1)
        + (SELECT count(*) FROM chat.relationship_projection_declarations WHERE projection_id=$1)
        + (SELECT count(*) FROM chat.relationship_projection_relationships WHERE projection_id=$1)
        "#,
    )
    .bind(projection_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(residue, 0);
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn traffic_fallback_hydrates_exact_scope_and_freshness_after_restart() {
    let (pool, database) =
        crate::common::fresh_db::fresh_clean_protocol_db("chat_freshdb_", 4).await;
    let (authority, scope, _trusted_now, mut persisted) = traffic_fallback(&pool).await;
    let projection_id = uuid::Uuid::parse_str(&persisted.projection_id).unwrap();
    let expected_revision = persisted.projection_revision;
    persisted.relationships.reverse();

    let mut transaction = pool.begin().await.unwrap();
    persist_traffic_projection(&mut transaction, persisted)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    persist_principal_read_set(&pool, &scope.members).await;
    let wrong_members = (200..232).map(did).collect::<Vec<_>>();
    persist_principal_read_set(&pool, &wrong_members).await;

    // Seed a second traffic snapshot under a DISTINCT scope whose `completed_at`
    // is backdated 61s so the loader's post-lock freshness guard
    // (`observed_at - completed_at > 60s`) must reject it as stale. This gives
    // the freshness-rejection assertion below a genuinely stale row to drop,
    // replacing the unsatisfiable `stale_time_witness` block left over from the
    // removed injectable-now loader signature.
    let mut backdated_members = (300..332).map(did).collect::<Vec<_>>();
    backdated_members.sort();
    let backdated_live = relationship_policy::collect_traffic_projection(
        &authority,
        &StepClock::backdated(61),
        allocated_revision(&pool).await,
        backdated_members[0].clone(),
        backdated_members,
    )
    .await
    .unwrap();
    let backdated_scope = backdated_live.scope().clone();
    let backdated_persisted = backdated_live
        .export_persisted_fallback(
            allocated_revision(&pool).await,
            &authority,
            &persistence_at(backdated_live.completed_at()),
        )
        .unwrap();
    let mut backdated_transaction = pool.begin().await.unwrap();
    persist_traffic_projection(&mut backdated_transaction, backdated_persisted)
        .await
        .unwrap();
    backdated_transaction.commit().await.unwrap();
    persist_principal_read_set(&pool, &backdated_scope.members).await;

    let mut future_members = (400..432).map(did).collect::<Vec<_>>();
    future_members.sort();
    let future_live = relationship_policy::collect_traffic_projection(
        &authority,
        &StepClock::anchored(Utc::now() + TimeDelta::seconds(120)),
        allocated_revision(&pool).await,
        future_members[0].clone(),
        future_members,
    )
    .await
    .unwrap();
    let future_scope = future_live.scope().clone();
    let future_persisted = future_live
        .export_persisted_fallback(
            allocated_revision(&pool).await,
            &authority,
            &persistence_at(future_live.completed_at()),
        )
        .unwrap();
    let mut future_transaction = pool.begin().await.unwrap();
    persist_traffic_projection(&mut future_transaction, future_persisted)
        .await
        .unwrap();
    future_transaction.commit().await.unwrap();
    persist_principal_read_set(&pool, &future_scope.members).await;

    pool.close().await;

    let restarted = database.connect(2).await;
    let mut stale_transaction = restarted.begin().await.unwrap();
    let (stale_witness, stale_scope) =
        lock_traffic_scope(&mut stale_transaction, &scope.members).await;
    assert_eq!(stale_scope, scope);
    stale_transaction.rollback().await.unwrap();

    let mut load_transaction = restarted.begin().await.unwrap();
    assert!(
        load_fallback_traffic_projection(&mut load_transaction, stale_witness, &authority,)
            .await
            .is_err()
    );

    let (wrong_witness, wrong_scope) =
        lock_traffic_scope(&mut load_transaction, &wrong_members).await;
    assert!(
        load_fallback_traffic_projection(&mut load_transaction, wrong_witness, &authority)
            .await
            .unwrap()
            .is_none(),
        "missing traffic snapshot must return Ok(None) inside a locked transaction"
    );
    assert_ne!(wrong_scope, scope);

    // Freshness is enforced from the loader's own post-lock observation clock
    // (`observed_at - completed_at > 60s`); the loader no longer accepts an
    // injected instant. Exercise the rejection path by locking the distinct
    // scope seeded above whose `completed_at` is backdated 61s: the guard must
    // drop it even though its scope, read-set, and witness transaction are all
    // exact.
    let (backdated_witness, backdated_lock_scope) =
        lock_traffic_scope(&mut load_transaction, &backdated_scope.members).await;
    assert_eq!(backdated_lock_scope, backdated_scope);
    assert!(
        load_fallback_traffic_projection(&mut load_transaction, backdated_witness, &authority)
            .await
            .unwrap()
            .is_none(),
        "stale traffic snapshot must return Ok(None) inside a locked transaction"
    );

    let (future_witness, future_lock_scope) =
        lock_traffic_scope(&mut load_transaction, &future_scope.members).await;
    assert_eq!(future_lock_scope, future_scope);
    assert!(
        load_fallback_traffic_projection(&mut load_transaction, future_witness, &authority)
            .await
            .is_err(),
        "future-dated traffic evidence must never be classified as fresh"
    );

    let (exact_witness, exact_scope) =
        lock_traffic_scope(&mut load_transaction, &scope.members).await;
    assert_eq!(exact_scope, scope);
    let (loaded, decision) =
        load_fallback_traffic_projection(&mut load_transaction, exact_witness, &authority)
            .await
            .unwrap()
            .expect("exact fresh traffic fallback survives pool restart");
    assert_eq!(loaded.projection_id(), projection_id);
    assert_eq!(loaded.projection_revision(), expected_revision);
    assert_eq!(loaded.scope(), &scope);
    assert_eq!(
        relationship_policy::consume_traffic_projection(&loaded, &authority, &decision,),
        Ok(())
    );
    load_transaction.commit().await.unwrap();

    // Prefetching the missing and stale scopes outside any write transaction
    // refreshes the durable cache so subsequent locked loads succeed.
    // The fixture emits base32 IDs in numeric order. The locked actor is
    // the first ID in byte order, which may be a different principal.
    prefetch_traffic_projection(&restarted, &wrong_scope.actor, &wrong_members, &authority)
        .await
        .unwrap();
    prefetch_traffic_projection(
        &restarted,
        &backdated_scope.actor,
        &backdated_scope.members,
        &authority,
    )
    .await
    .unwrap();
    let mut refreshed_tx = restarted.begin().await.unwrap();
    let (wrong_witness, _) = lock_traffic_scope(&mut refreshed_tx, &wrong_members).await;
    let (wrong_recollected, wrong_decision) =
        load_fallback_traffic_projection(&mut refreshed_tx, wrong_witness, &authority)
            .await
            .unwrap()
            .expect("prefetched traffic snapshot loads from cache");
    assert_eq!(wrong_recollected.scope(), &wrong_scope);
    assert_eq!(
        relationship_policy::consume_traffic_projection(
            &wrong_recollected,
            &authority,
            &wrong_decision,
        ),
        Ok(())
    );
    let (backdated_witness, _) =
        lock_traffic_scope(&mut refreshed_tx, &backdated_scope.members).await;
    let (refreshed, refreshed_decision) =
        load_fallback_traffic_projection(&mut refreshed_tx, backdated_witness, &authority)
            .await
            .unwrap()
            .expect("prefetched replacement for stale traffic snapshot loads from cache");
    assert_eq!(refreshed.scope(), &backdated_scope);
    assert_ne!(refreshed.projection_id(), backdated_live.projection_id());
    assert_eq!(
        relationship_policy::consume_traffic_projection(
            &refreshed,
            &authority,
            &refreshed_decision,
        ),
        Ok(())
    );
    refreshed_tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn missing_traffic_fallback_recollection_preserves_block_denial() {
    let pool = crate::common::chat_protocol::setup_chat_protocol_db(2).await;
    let members = roster(2);
    persist_principal_read_set(&pool, &members).await;
    let authority = blocked_authority();
    let mut transaction = pool.begin().await.unwrap();
    let (witness, _expected_scope) = lock_traffic_scope(&mut transaction, &members).await;
    assert!(
        load_fallback_traffic_projection(&mut transaction, witness, &authority)
            .await
            .unwrap()
            .is_none(),
        "cold cache returns Ok(None) inside a transaction"
    );
    transaction.rollback().await.unwrap();

    let block = prefetch_traffic_projection(&pool, &members[0], &members, &authority)
        .await
        .unwrap()
        .expect("blocked traffic prefetch must retain an in-memory block");
    let mut transaction = pool.begin().await.unwrap();
    let (witness, _) = lock_traffic_scope(&mut transaction, &members).await;
    assert!(matches!(
        block
            .under_lock(&mut transaction, witness, &authority)
            .await,
        RelationshipRepositoryError::Blocked
    ));
    transaction.rollback().await.unwrap();
    let persisted_after_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        persisted_after_block, 0,
        "blocked traffic prefetch must not persist any snapshot row"
    );
    let allocations_after_block: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM chat.relationship_projection_revision_allocations",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        allocations_after_block, 0,
        "blocked traffic prefetch must not leave unconsumed revision allocations"
    );

    // Persisting a blocked snapshot directly still evaluates as BlockedRelationship.
    let live = relationship_policy::collect_traffic_projection(
        &authority,
        &StepClock::new(),
        allocated_revision(&pool).await,
        members[0].clone(),
        members.clone(),
    )
    .await
    .unwrap();
    let sealed = live
        .export_persisted_fallback(
            allocated_revision(&pool).await,
            &authority,
            &persistence_at(live.completed_at()),
        )
        .unwrap();
    let mut seed_tx = pool.begin().await.unwrap();
    persist_traffic_projection(&mut seed_tx, sealed)
        .await
        .unwrap();
    seed_tx.commit().await.unwrap();

    let mut transaction = pool.begin().await.unwrap();
    let (witness, expected_scope) = lock_traffic_scope(&mut transaction, &members).await;
    let (projection, decision) =
        load_fallback_traffic_projection(&mut transaction, witness, &authority)
            .await
            .unwrap()
            .expect("seeded blocked traffic scope loads from cache");
    assert_eq!(projection.scope(), &expected_scope);
    assert_eq!(
        relationship_policy::consume_traffic_projection(&projection, &authority, &decision,),
        Err(PolicyDenial::BlockedRelationship)
    );
    transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn zero_call_traffic_fallback_hydrates_after_restart() {
    let (pool, database) =
        crate::common::fresh_db::fresh_clean_protocol_db("chat_freshdb_", 2).await;
    let authority = authority();
    let actor = did(0);
    let live = relationship_policy::collect_traffic_projection(
        &authority,
        &StepClock::new(),
        allocated_revision(&pool).await,
        actor.clone(),
        vec![actor.clone()],
    )
    .await
    .unwrap();
    let persisted = live
        .export_persisted_fallback(
            allocated_revision(&pool).await,
            &authority,
            &persistence_at(live.completed_at()),
        )
        .unwrap();
    assert_eq!(persisted.source_call_count, 0);
    assert!(persisted.relationships.is_empty());

    let mut transaction = pool.begin().await.unwrap();
    persist_traffic_projection(&mut transaction, persisted)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    persist_principal_read_set(&pool, std::slice::from_ref(&actor)).await;
    pool.close().await;

    let restarted = database.connect(2).await;
    let mut load_transaction = restarted.begin().await.unwrap();
    let (witness, scope) =
        lock_traffic_scope(&mut load_transaction, std::slice::from_ref(&actor)).await;
    let (loaded, decision) =
        load_fallback_traffic_projection(&mut load_transaction, witness, &authority)
            .await
            .unwrap()
            .expect("zero-call traffic fallback survives pool restart");
    assert_eq!(loaded.scope(), &scope);
    relationship_policy::consume_traffic_projection(&loaded, &authority, &decision).unwrap();
    load_transaction.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn sequence_is_unique_across_concurrency_restarts_and_rollback_gaps() {
    let (pool, database) =
        crate::common::fresh_db::fresh_clean_protocol_db("chat_freshdb_", 8).await;
    let authority = Arc::new(authority());
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let pool = pool.clone();
        let authority = Arc::clone(&authority);
        tasks.push(tokio::spawn(async move {
            let guard = allocated_revision(&pool).await;
            let actor = did(0);
            let live = relationship_policy::collect_traffic_projection(
                authority.as_ref(),
                &StepClock::new(),
                guard,
                actor.clone(),
                vec![actor],
            )
            .await
            .unwrap();
            let revision = live.projection_revision();
            let persisted = live
                .export_persisted(authority.as_ref(), &persistence_at(live.completed_at()))
                .unwrap();
            let mut transaction = pool.begin().await.unwrap();
            persist_traffic_projection(&mut transaction, persisted)
                .await
                .unwrap();
            transaction.commit().await.unwrap();
            revision
        }));
    }
    let mut revisions = BTreeSet::new();
    for task in tasks {
        assert!(
            revisions.insert(task.await.unwrap()),
            "sequence revision reused"
        );
    }
    assert_eq!(revisions.len(), 16);

    let before_gap: i64 = sqlx::query_scalar(
        "SELECT last_value::bigint FROM chat.relationship_projection_revision_seq",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut rolled_back = pool.begin().await.unwrap();
    let burned = allocate_projection_revision(&mut rolled_back)
        .await
        .unwrap();
    let _ = burned;
    rolled_back.rollback().await.unwrap();
    pool.close().await;

    let mut previous = u64::try_from(before_gap).unwrap();
    for _ in 0..3 {
        let restarted = database.connect(2).await;
        let guard = allocated_revision(&restarted).await;
        let actor = did(0);
        let live = relationship_policy::collect_traffic_projection(
            authority.as_ref(),
            &StepClock::new(),
            guard,
            actor.clone(),
            vec![actor],
        )
        .await
        .unwrap();
        assert!(live.projection_revision() > previous);
        previous = live.projection_revision();
        restarted.close().await;
    }
    assert!(
        previous >= u64::try_from(before_gap).unwrap() + 4,
        "rolled-back nextval did not leave the required sequence gap"
    );
}

#[tokio::test]
#[ignore = "root fresh-database authorization required"]
async fn burned_unused_revision_below_high_water_cannot_be_persisted() {
    let pool = crate::common::chat_protocol::setup_chat_protocol_db(2).await;

    let mut burned_tx = pool.begin().await.unwrap();
    let (burned_allocation_id, burned_revision): (uuid::Uuid, i64) = sqlx::query_as(
        "SELECT allocation_id, projection_revision FROM chat.allocate_relationship_projection_revision()",
    )
    .fetch_one(&mut *burned_tx)
    .await
    .unwrap();
    burned_tx.rollback().await.unwrap();

    let (_later_allocation_id, later_revision): (uuid::Uuid, i64) = sqlx::query_as(
        "SELECT allocation_id, projection_revision FROM chat.allocate_relationship_projection_revision()",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        burned_revision < later_revision,
        "negative case must exercise a burned revision below sequence high-water"
    );

    let projection_id = uuid::Uuid::new_v4();
    let error = sqlx::query(
        r#"
        INSERT INTO chat.relationship_projection_snapshots(
            projection_id, projection_allocation_id, projection_revision,
            operation_scope, canonical_did_set_bytes, canonical_did_set_sha256,
            scope_digest, appview_base, configuration_fingerprint,
            aggregate_evidence_bytes, aggregate_evidence_sha256,
            source_call_count, evidence_kind, started_at, completed_at
        ) VALUES(
            $1, $2, $3, 'traffic', $4, digest($4, 'sha256'),
            digest('burned-scope', 'sha256'), 'https://public.api.bsky.app',
            digest('fixed-config', 'sha256'), $5, digest($5, 'sha256'),
            0, 'fallback', clock_timestamp(), clock_timestamp()
        )
        "#,
    )
    .bind(projection_id)
    .bind(burned_allocation_id)
    .bind(burned_revision)
    .bind(b"CBDID001\0\0".as_slice())
    .bind(b"burned-allocation-evidence".as_slice())
    .execute(&pool)
    .await
    .expect_err("a rolled-back allocation identity must not be revived below high-water");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );
    assert!(
        error
            .as_database_error()
            .map(|error| error.message().contains("allocation"))
            .unwrap_or(false),
        "unexpected burned-allocation error: {error}"
    );

    let residue: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM chat.relationship_projection_snapshots WHERE projection_id=$1)",
    )
    .bind(projection_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!residue);
}

/// What a live relationship source answers every public request: a source
/// that could not answer now decided nothing; a malformed answer is unusable.
fn live_source_answers() -> [(Result<PublicResponse, TransportError>, bool, &'static str); 4] {
    [
        (Err(TransportError::Network), true, "unreachable"),
        (
            Ok(PublicResponse::new(503, b"<html>busy</html>".to_vec())),
            true,
            "answering 503",
        ),
        (
            Ok(PublicResponse::new(429, Vec::new())),
            true,
            "answering 429",
        ),
        (
            Ok(PublicResponse::new(200, b"{}".to_vec())),
            false,
            "answering a malformed body",
        ),
    ]
}

fn assert_classified(error: Option<RelationshipRepositoryError>, unavailable: bool, what: &str) {
    let error = error.expect("a failed source never yields usable evidence");
    let classified = if unavailable {
        matches!(error, RelationshipRepositoryError::Unavailable)
    } else {
        matches!(error, RelationshipRepositoryError::InvalidProjection)
    };
    assert!(classified, "{what}: {error:?}");
}

/// Block-only and traffic collection classify their sources exactly like
/// admission, so a repository caller can tell an outage from a refusal.
#[tokio::test]
async fn live_collection_failures_convert_to_typed_repository_errors() {
    let fault = SimSourceFault::default();
    let authority = ProductionRelationshipAuthority::sim_fault(fault.clone()).unwrap();
    let members = roster(3);
    for (answer, unavailable, how) in live_source_answers() {
        *fault.lock().unwrap() = Some(answer);
        let admission = relationship_policy::collect_admission_projection(
            &authority,
            &StepClock::new(),
            AllocatedProjectionRevisionGuard::for_test(7),
            ProjectionOperationScope::Creation,
            admission_request(),
        )
        .await
        .err();
        assert_classified(
            admission.map(Into::into),
            unavailable,
            &format!("admission source {how}"),
        );
        let block = relationship_policy::collect_block_projection(
            &authority,
            &StepClock::new(),
            AllocatedProjectionRevisionGuard::for_test(7),
            ProjectionOperationScope::RecoveryReservation,
            members.clone(),
        )
        .await
        .err();
        assert_classified(
            block.map(Into::into),
            unavailable,
            &format!("block-only source {how}"),
        );
        let traffic = relationship_policy::collect_traffic_projection(
            &authority,
            &StepClock::new(),
            AllocatedProjectionRevisionGuard::for_test(7),
            members[0].clone(),
            members.clone(),
        )
        .await
        .err();
        assert_classified(
            traffic.map(Into::into),
            unavailable,
            &format!("traffic source {how}"),
        );
    }
    // A DID document its directory does not know is an authoritative answer.
    *fault.lock().unwrap() = Some(Ok(PublicResponse::new(404, Vec::new())));
    let unknown = relationship_policy::collect_admission_projection(
        &authority,
        &StepClock::new(),
        AllocatedProjectionRevisionGuard::for_test(7),
        ProjectionOperationScope::Creation,
        admission_request(),
    )
    .await
    .err();
    assert_classified(unknown.map(Into::into), false, "unknown DID document");
}

/// Every repository caller that collects live relationship evidence answers a
/// source outage as `Unavailable` and a malformed answer as unusable evidence,
/// while locked in-transaction loaders/verifiers remain strictly cache-only.
#[tokio::test]
async fn repository_callers_answer_a_live_source_outage_as_unavailable() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;
    let members = roster(3);
    persist_principal_read_set(&pool, &members).await;
    let fault = SimSourceFault::default();
    let authority = ProductionRelationshipAuthority::sim_fault(fault.clone()).unwrap();
    let creation_scope = ProjectionScope::Admission(AdmissionRequest {
        inviter: members[0].clone(),
        pending_recipients: members[1..].to_vec(),
        roster: members.clone(),
        operation: AdmissionOperation::Group,
    });
    let recovery_scope = ProjectionScope::BlockOnly(
        relationship_policy::plan_block_only_graph(&members)
            .unwrap()
            .scope,
    );
    for (answer, unavailable, how) in live_source_answers() {
        *fault.lock().unwrap() = Some(answer);
        let error = prefetch_relationship_projection(
            &pool,
            ProjectionOperationScope::Creation,
            creation_scope.clone(),
            &authority,
        )
        .await
        .err();
        assert_classified(error, unavailable, &format!("admission prefetch, {how}"));
        let error = prefetch_relationship_projection(
            &pool,
            ProjectionOperationScope::RecoveryReservation,
            recovery_scope.clone(),
            &authority,
        )
        .await
        .err();
        assert_classified(error, unavailable, &format!("block-only prefetch, {how}"));
        let error = prefetch_traffic_projection(&pool, &members[0], &members, &authority)
            .await
            .err();
        assert_classified(error, unavailable, &format!("traffic prefetch, {how}"));
        let error = prefetch_fresh_block_projection(
            &pool,
            ProjectionOperationScope::DirectRequestPushEligibility,
            &members[..2],
            &authority,
        )
        .await
        .err();
        assert_classified(error, unavailable, &format!("wake policy prefetch, {how}"));
        let error = collect_federated_send_projection(
            &pool,
            &members[0],
            &members[1],
            [0x33; 32],
            &authority,
        )
        .await
        .err();
        assert_classified(
            error,
            unavailable,
            &format!("federated send prefetch, {how}"),
        );

        // Locked in-transaction loaders and verifiers must never invoke the
        // faulty live source; they report a cold cache cleanly.
        let mut tx = pool.begin().await.unwrap();
        let (creation, _) = lock_creation_scope(&mut tx, &members).await;
        assert!(
            load_fallback_relationship_projection(&mut tx, creation, &authority)
                .await
                .unwrap()
                .is_none()
        );
        let (traffic, _) = lock_traffic_scope(&mut tx, &members).await;
        assert!(
            load_fallback_traffic_projection(&mut tx, traffic, &authority)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            verify_direct_request_wake_policy(
                &mut tx,
                &members[0],
                &members[1],
                [0x11; 32],
                [0x22; 32],
                &authority,
            )
            .await,
            Err(RelationshipRepositoryError::StaleOrMissingProjection)
        ));
        assert!(matches!(
            verify_federated_send_policy(
                &mut tx,
                &members[0],
                &members[1],
                [0x33; 32],
                [0x44; 32],
                None,
                &authority,
            )
            .await,
            Err(RelationshipRepositoryError::StaleOrMissingProjection)
        ));
        tx.rollback().await.unwrap();
    }
}

/// The live-evidence verifiers keep an allowed pair (`Ok(true)`), an evaluated
/// block (`Ok(false)`) and this server's own store failing distinct.
#[tokio::test]
async fn policy_verifiers_keep_allow_block_and_store_failure_distinct() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;
    let members = roster(2);
    let blocked_members = vec![did(2), did(3)];
    let allow_auth = authority();
    let block_auth = blocked_authority();

    prefetch_fresh_block_projection(
        &pool,
        ProjectionOperationScope::DirectRequestPushEligibility,
        &members,
        &allow_auth,
    )
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let allowed = verify_direct_request_wake_policy(
        &mut tx,
        &members[0],
        &members[1],
        [0x11; 32],
        [0x22; 32],
        &allow_auth,
    )
    .await;
    assert!(matches!(allowed, Ok(true)), "wake: {allowed:?}");
    tx.rollback().await.unwrap();

    let snapshots_before_wake_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        matches!(
            prefetch_fresh_block_projection(
                &pool,
                ProjectionOperationScope::DirectRequestPushEligibility,
                &members,
                &block_auth,
            )
            .await,
            Err(RelationshipRepositoryError::Blocked)
        ),
        "blocked wake prefetch must return Blocked without persisting"
    );
    let snapshots_after_wake_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        snapshots_after_wake_block, snapshots_before_wake_block,
        "blocked wake prefetch must not persist any snapshot"
    );

    // Seed a blocked snapshot directly to confirm verify_direct_request_wake_policy
    // also evaluates persisted blocked evidence as Ok(false).
    let blocked_wake_live = relationship_policy::collect_block_projection(
        &block_auth,
        &StepClock::new(),
        allocated_revision(&pool).await,
        ProjectionOperationScope::DirectRequestPushEligibility,
        members.clone(),
    )
    .await
    .unwrap();
    let blocked_wake_sealed = blocked_wake_live
        .export_persisted_fallback(
            allocated_revision(&pool).await,
            &block_auth,
            &persistence_at(blocked_wake_live.completed_at()),
        )
        .unwrap();
    let mut seed_tx = pool.begin().await.unwrap();
    persist_relationship_projection(&mut seed_tx, blocked_wake_sealed)
        .await
        .unwrap();
    seed_tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let blocked = verify_direct_request_wake_policy(
        &mut tx,
        &members[0],
        &members[1],
        [0x11; 32],
        [0x22; 32],
        &block_auth,
    )
    .await;
    assert!(matches!(blocked, Ok(false)), "wake: {blocked:?}");
    tx.rollback().await.unwrap();

    let allowed_live =
        collect_federated_send_projection(&pool, &members[0], &members[1], [0x33; 32], &allow_auth)
            .await
            .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let allowed = verify_federated_send_policy(
        &mut tx,
        &members[0],
        &members[1],
        [0x33; 32],
        [0x44; 32],
        Some(allowed_live),
        &allow_auth,
    )
    .await;
    assert!(matches!(allowed, Ok(true)), "federated send: {allowed:?}");
    tx.rollback().await.unwrap();

    let snapshots_before_traffic_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    persist_principal_read_set(&pool, &blocked_members).await;
    let block =
        prefetch_traffic_projection(&pool, &blocked_members[0], &blocked_members, &block_auth)
            .await
            .unwrap()
            .expect("blocked traffic stays in memory until its scope is locked");
    let mut tx = pool.begin().await.unwrap();
    let (witness, _) = lock_traffic_scope(&mut tx, &blocked_members).await;
    assert!(matches!(
        block.under_lock(&mut tx, witness, &block_auth).await,
        RelationshipRepositoryError::Blocked
    ));
    tx.rollback().await.unwrap();
    let snapshots_after_traffic_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        snapshots_after_traffic_block, snapshots_before_traffic_block,
        "blocked traffic prefetch must not persist any snapshot"
    );

    let blocked_traffic_live = collect_federated_send_projection(
        &pool,
        &blocked_members[0],
        &blocked_members[1],
        [0x33; 32],
        &block_auth,
    )
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let blocked = verify_federated_send_policy(
        &mut tx,
        &blocked_members[0],
        &blocked_members[1],
        [0x33; 32],
        [0x44; 32],
        Some(blocked_traffic_live),
        &block_auth,
    )
    .await;
    assert!(matches!(blocked, Ok(false)), "federated send: {blocked:?}");
    tx.rollback().await.unwrap();

    let live =
        collect_federated_send_projection(&pool, &members[0], &members[1], [0x33; 32], &allow_auth)
            .await
            .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT 1/0")
        .execute(&mut *tx)
        .await
        .expect_err("abort the transaction");
    let failed = verify_federated_send_policy(
        &mut tx,
        &members[0],
        &members[1],
        [0x33; 32],
        [0x44; 32],
        Some(live),
        &allow_auth,
    )
    .await;
    assert!(
        matches!(failed, Err(RelationshipRepositoryError::Database(_))),
        "federated send: {failed:?}"
    );
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn federated_send_uses_only_its_own_live_projection() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;
    let members = roster(2);
    let (actor, peer) = (&members[0], &members[1]);
    let fault = SimSourceFault::default();
    let authority = ProductionRelationshipAuthority::sim_fault(fault.clone()).unwrap();

    // The same pair already has a fresh allow in the ordinary traffic cache.
    prefetch_traffic_projection(&pool, actor, &members, &authority)
        .await
        .unwrap();
    let first = collect_federated_send_projection(&pool, actor, peer, [1; 32], &authority)
        .await
        .unwrap();
    *fault.lock().unwrap() = Some(Ok(PublicResponse::json(
        200,
        json!({"relationships": [{
            "$type": "app.bsky.graph.defs#relationship",
            "did": peer,
            "blocking": format!("at://{actor}/app.bsky.graph.block/direct")
        }]}),
    )));
    let blocked = collect_federated_send_projection(&pool, actor, peer, [2; 32], &authority)
        .await
        .unwrap();

    // The locked decision uses the matching observation, even after the
    // source changes again. The earlier allow cannot satisfy this request.
    *fault.lock().unwrap() = Some(Err(TransportError::Deadline));
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        verify_federated_send_policy(
            &mut tx,
            actor,
            peer,
            [2; 32],
            [3; 32],
            Some(first),
            &authority
        )
        .await,
        Err(RelationshipRepositoryError::InvalidProjection)
    ));
    assert!(matches!(
        verify_federated_send_policy(
            &mut tx,
            actor,
            peer,
            [2; 32],
            [3; 32],
            Some(blocked),
            &authority
        )
        .await,
        Ok(false)
    ));
    tx.rollback().await.unwrap();

    assert!(matches!(
        collect_federated_send_projection(&pool, actor, peer, [4; 32], &authority).await,
        Err(RelationshipRepositoryError::Unavailable)
    ));
    *fault.lock().unwrap() = Some(Ok(PublicResponse::json(200, json!({"relationships": []}))));
    assert!(matches!(
        collect_federated_send_projection(&pool, actor, peer, [5; 32], &authority).await,
        Err(RelationshipRepositoryError::InvalidProjection)
    ));
    let snapshots: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        snapshots, 1,
        "only the ordinary traffic fallback was stored"
    );
}

/// Static source audit verifying that no function holding a PostgreSQL
/// `Transaction` in `relationship.rs` or `direct_request_preparation.rs`
/// invokes any outbound HTTPS collection or `FOR UPDATE` on projection cache
/// snapshot rows.
#[test]
fn no_transactional_function_in_relationship_repository_performs_live_http_collection() {
    let relationship_source = include_str!("../relationship.rs");
    let direct_prep_source = include_str!("../direct_request_preparation.rs");

    // Verify lock_fallback_snapshot and lock_projection_children use FOR SHARE.
    let lock_snapshot_body = relationship_source
        .split_once("async fn lock_fallback_snapshot")
        .expect("lock_fallback_snapshot exists")
        .1
        .split_once("async fn lock_projection_children")
        .expect("lock_projection_children follows lock_fallback_snapshot")
        .0;
    assert!(lock_snapshot_body.contains("FOR SHARE"));
    assert!(!lock_snapshot_body.contains("FOR UPDATE"));

    let lock_children_body = relationship_source
        .split_once("async fn lock_projection_children")
        .expect("lock_projection_children exists")
        .1
        .split_once("fn relationship_values")
        .expect("relationship_values follows lock_projection_children")
        .0;
    assert!(lock_children_body.contains("FOR SHARE"));
    assert!(!lock_children_body.contains("FOR UPDATE"));

    // Split relationship.rs by top-level `fn` declarations and assert no
    // function accepting `&mut Transaction<` calls any `collect_*_projection(`
    // or `PublicTransport::get`.
    let forbidden_calls = [
        "collect_admission_projection(",
        "collect_block_projection(",
        "collect_traffic_projection(",
        "PublicTransport::get",
    ];
    let lines: Vec<&str> = relationship_source.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("pub(crate) async fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("async fn ")
        {
            let start = i;
            let mut sig = String::new();
            let mut j = i;
            while j < lines.len() {
                sig.push_str(lines[j]);
                sig.push('\n');
                if lines[j].contains('{') {
                    break;
                }
                j += 1;
            }
            let mut end = j + 1;
            while end < lines.len() {
                let next = lines[end];
                if next.starts_with('}') {
                    end += 1;
                    break;
                }
                end += 1;
            }
            if sig.contains("&mut Transaction<") {
                let body = lines[start..end].join("\n");
                for forbidden in forbidden_calls {
                    assert!(
                        !body.contains(forbidden),
                        "transactional function at line {} must not call {forbidden}:\n{sig}",
                        start + 1
                    );
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }

    // Verify prepare_direct_request_with_pair_routing no longer performs live
    // recipient_chat_authority HTTPS resolution inside its PostgreSQL transaction.
    let prepare_fn = direct_prep_source
        .split_once("pub(crate) async fn prepare_direct_request_with_pair_routing")
        .expect("prepare_direct_request_with_pair_routing exists")
        .1
        .split_once("async fn load_acceptance_replay")
        .expect("load_acceptance_replay follows")
        .0;
    assert!(
        !prepare_fn.contains(".recipient_chat_authority("),
        "prepare_direct_request_with_pair_routing must not call recipient_chat_authority inside its DB transaction"
    );

    // Verify PR #135 handler invariants:
    // 1. Direct-DM creation reads canonical `conversationKind`, never `/signedRequest/body/kind`.
    let create_src = include_str!("../../../handlers/chat/create_conversation.rs");
    assert!(
        !create_src.contains("/signedRequest/body/kind"),
        "create_conversation.rs must read canonical conversationKind, never /signedRequest/body/kind"
    );
    assert!(create_src.contains("creation_conversation_kind"));

    // 2. Invite-link redemption and join-request approval always run fresh
    //    block prefetches (never 60s cached `prefetch_conversation_block_projection`)
    //    and target exact `join_request_id` (never `LIMIT 20`).
    let invite_src = include_str!("../../../handlers/chat/invite_links.rs");
    assert!(invite_src.contains("prefetch_fresh_conversation_block_projection"));
    assert!(
        !invite_src.contains("prefetch_conversation_block_projection("),
        "invite_links.rs must never downgrade block checks to 60s cached prefetch_conversation_block_projection"
    );
    assert!(
        !invite_src.contains("LIMIT 20"),
        "invite_links.rs must target exact join_request_id rather than LIMIT 20"
    );

    // 3. No handler retry loop may re-call `admit_signed_operation_only`, which
    //    would double-consume the one-shot `auth_jti_nonce` and return 401.
    for (name, src) in [
        ("create_conversation.rs", create_src),
        (
            "accept_conversation.rs",
            include_str!("../../../handlers/chat/accept_conversation.rs"),
        ),
        ("invite_links.rs", invite_src),
        (
            "publish_typing.rs",
            include_str!("../../../handlers/chat/publish_typing.rs"),
        ),
        (
            "recovery.rs",
            include_str!("../../../handlers/chat/recovery.rs"),
        ),
        (
            "send_message.rs",
            include_str!("../../../handlers/chat/send_message.rs"),
        ),
        (
            "submit_transition.rs",
            include_str!("../../../handlers/chat/submit_transition.rs"),
        ),
    ] {
        let non_test = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            non_test.matches("clone_for_rolled_back_retry").count() >= 1,
            "{name} retry loop must reuse admission via clone_for_rolled_back_retry"
        );
        // Each `for attempt in` retry block must never re-admit via `admit_signed_operation_only`.
        for retry_segment in non_test.split("for attempt in").skip(1) {
            let mut depth = 0usize;
            let mut seen_open = false;
            let mut end_idx = retry_segment.len();
            for (idx, ch) in retry_segment.char_indices() {
                match ch {
                    '{' => {
                        depth += 1;
                        seen_open = true;
                    }
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if seen_open && depth == 0 {
                            end_idx = idx + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let segment = &retry_segment[..end_idx];
            assert!(
                !segment.contains("admit_signed_operation_only"),
                "{name} must not call admit_signed_operation_only inside retry loop"
            );
        }
    }

    // 4. Prefetch must never autocommit unconsumed revision allocations or
    //    persist blocked snapshots (which would violate "refused requests write
    //    nothing" and keep users blocked for 60s after unblocking).
    assert!(
        !relationship_source.contains("allocate_projection_revision_on_pool"),
        "relationship.rs must use allocate_ephemeral_live_revision + transactional allocate_projection_revision"
    );
    assert!(
        relationship_source.matches("if live.has_block()").count() >= 3,
        "all three prefetch functions must decline blocked live projections without persisting"
    );

    // 5. Relayed group application sends must run lock-free auth/replay precheck
    //    before traffic prefetch, and relayed PendingAdd must persist inside its
    //    business transaction so rolled-back transitions leave zero projection rows.
    let group_relay_src = include_str!("../../../federation/group_relay.rs");
    assert!(
        group_relay_src.contains("should_prefetch_relayed_group_application_send"),
        "group_relay.rs must precheck auth/replay before traffic prefetch"
    );
    assert!(
        group_relay_src.contains("collect_conversation_pending_add_projection"),
        "group_relay.rs must collect PendingAdd projection in-memory and persist inside the transition tx"
    );
}

#[derive(Clone)]
struct CountingDelayedPublicTransport {
    delay: Duration,
    calls: Arc<AtomicUsize>,
    started: Option<Arc<tokio::sync::Notify>>,
}

impl CountingDelayedPublicTransport {
    fn new(delay: Duration) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                delay,
                calls: Arc::clone(&calls),
                started: None,
            },
            calls,
        )
    }

    fn with_start_notify(delay: Duration) -> (Self, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(tokio::sync::Notify::new());
        (
            Self {
                delay,
                calls: Arc::clone(&calls),
                started: Some(Arc::clone(&started)),
            },
            calls,
            started,
        )
    }
}

#[async_trait]
impl PublicTransport for CountingDelayedPublicTransport {
    async fn get(&self, request: PublicGet) -> Result<PublicResponse, TransportError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(notify) = &self.started {
            notify.notify_waiters();
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        DeterministicPublicTransport.get(request).await
    }
}

/// A 3-second artificial delay on `PublicTransport` during a cold-cache
/// prefetch for conversation A must not block or stall concurrent PostgreSQL
/// transactions on conversation B.
#[tokio::test]
async fn delayed_public_transport_prefetch_does_not_block_concurrent_db_queries() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;

    let convo_a_members = vec![did(10), did(11)];
    let convo_b_members = vec![did(20), did(21)];
    persist_principal_read_set(&pool, &convo_a_members).await;
    persist_principal_read_set(&pool, &convo_b_members).await;

    // Warm the cache for conversation B using a fast authority.
    let fast_authority = authority();
    prefetch_traffic_projection(
        &pool,
        &convo_b_members[0],
        &convo_b_members,
        &fast_authority,
    )
    .await
    .unwrap();

    // Start a cold-cache prefetch for conversation A with a 3-second HTTP delay.
    let (slow_transport, slow_calls, started) =
        CountingDelayedPublicTransport::with_start_notify(Duration::from_secs(3));
    let slow_authority = Arc::new(HttpRelationshipSource::new(
        fixed_test_config(),
        slow_transport,
    ));

    let pool_a = pool.clone();
    let members_a = convo_a_members.clone();
    let auth_a = Arc::clone(&slow_authority);
    let prefetch_task = tokio::spawn(async move {
        prefetch_traffic_projection(&pool_a, &members_a[0], &members_a, auth_a.as_ref()).await
    });

    // Wait until the 3-second HTTP request for conversation A is actively in flight.
    started.notified().await;
    assert_eq!(slow_calls.load(Ordering::SeqCst), 1);

    // While conversation A's 3s HTTPS request is in flight, run multiple
    // concurrent DB transactions on conversation B across the 2-connection pool.
    // If conversation A held a DB connection or transaction during the 3s sleep,
    // these would stall or exhaust the pool.
    let elapsed = std::time::Instant::now();
    let (r1, r2) = tokio::join!(
        async {
            let mut tx = pool.begin().await.unwrap();
            let (witness, _) = lock_traffic_scope(&mut tx, &convo_b_members).await;
            let (loaded, decision) =
                load_fallback_traffic_projection(&mut tx, witness, &fast_authority)
                    .await
                    .unwrap()
                    .expect("conversation B cache hit during conversation A 3s HTTP delay");
            relationship_policy::consume_traffic_projection(&loaded, &fast_authority, &decision)
                .unwrap();
            tx.commit().await.unwrap();
        },
        async {
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert!(count >= 1);
        }
    );
    let _ = (r1, r2);
    let concurrent_duration = elapsed.elapsed();
    assert!(
        concurrent_duration < Duration::from_secs(1),
        "concurrent DB queries on conversation B stalled for {concurrent_duration:?} during 3s HTTP delay"
    );

    // Conversation A's prefetch finishes cleanly and persists its projection.
    prefetch_task.await.unwrap().unwrap();
    let mut tx_a = pool.begin().await.unwrap();
    let (witness_a, _) = lock_traffic_scope(&mut tx_a, &convo_a_members).await;
    let (loaded_a, decision_a) =
        load_fallback_traffic_projection(&mut tx_a, witness_a, slow_authority.as_ref())
            .await
            .unwrap()
            .expect("conversation A projection persisted after delayed prefetch");
    relationship_policy::consume_traffic_projection(
        &loaded_a,
        slow_authority.as_ref(),
        &decision_a,
    )
    .unwrap();
    tx_a.commit().await.unwrap();
    assert_eq!(
        slow_calls.load(Ordering::SeqCst),
        1,
        "locked load after prefetch must not trigger any additional HTTP requests"
    );
}

/// Simultaneous cold-cache sends for the same conversation coalesce into a
/// single upstream HTTPS collection and all commit cleanly.
#[tokio::test]
async fn concurrent_cold_cache_prefetches_coalesce_to_single_upstream_collection() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(8).await;
    let members = vec![did(30), did(31)];
    persist_principal_read_set(&pool, &members).await;

    let (transport, calls) = CountingDelayedPublicTransport::new(Duration::from_millis(150));
    let auth = Arc::new(HttpRelationshipSource::new(fixed_test_config(), transport));

    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        let members = members.clone();
        let auth = Arc::clone(&auth);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            prefetch_traffic_projection(&pool, &members[0], &members, auth.as_ref())
                .await
                .unwrap();
            let mut tx = pool.begin().await.unwrap();
            let (witness, _) = lock_traffic_scope(&mut tx, &members).await;
            let (loaded, decision) =
                load_fallback_traffic_projection(&mut tx, witness, auth.as_ref())
                    .await
                    .unwrap()
                    .expect("coalesced prefetch must be visible to all concurrent senders");
            relationship_policy::consume_traffic_projection(&loaded, auth.as_ref(), &decision)
                .unwrap();
            tx.commit().await.unwrap();
        }));
    }

    for task in tasks {
        task.await.unwrap();
    }

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "8 simultaneous cold-cache sends for one conversation must coalesce into 1 upstream HTTPS collection"
    );
}

/// A typing event hitting an expired traffic cache refreshes and persists the
/// projection in its own standalone transaction so an immediately following
/// message send hits the cache with zero additional upstream HTTPS calls.
#[tokio::test]
async fn expired_traffic_cache_refreshed_by_typing_hits_cache_on_subsequent_send() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(4).await;
    let members = vec![did(40), did(41)];
    persist_principal_read_set(&pool, &members).await;

    let (transport, calls) = CountingDelayedPublicTransport::new(Duration::ZERO);
    let auth = HttpRelationshipSource::new(fixed_test_config(), transport);

    // Seed an expired (61s old) traffic projection snapshot.
    let stale_live = relationship_policy::collect_traffic_projection(
        &auth,
        &StepClock::backdated(61),
        allocated_revision(&pool).await,
        members[0].clone(),
        members.clone(),
    )
    .await
    .unwrap();
    let stale_persisted = stale_live
        .export_persisted_fallback(
            allocated_revision(&pool).await,
            &auth,
            &persistence_at(stale_live.completed_at()),
        )
        .unwrap();
    let mut seed_tx = pool.begin().await.unwrap();
    persist_traffic_projection(&mut seed_tx, stale_persisted)
        .await
        .unwrap();
    seed_tx.commit().await.unwrap();

    // Reset counter after seeding the expired row.
    calls.store(0, Ordering::SeqCst);

    // 1. Typing event: preflight refreshes the expired cache in a standalone
    //    committed transaction, then verifies inside a read-only/rolled-back tx.
    prefetch_traffic_projection(&pool, &members[0], &members, &auth)
        .await
        .unwrap();
    let calls_after_typing = calls.load(Ordering::SeqCst);
    assert_eq!(
        calls_after_typing, 1,
        "typing event on expired cache should perform exactly 1 upstream collection"
    );
    let mut typing_tx = pool.begin().await.unwrap();
    let (typing_witness, _) = lock_traffic_scope(&mut typing_tx, &members).await;
    let (typing_proj, typing_decision) =
        load_fallback_traffic_projection(&mut typing_tx, typing_witness, &auth)
            .await
            .unwrap()
            .expect("typing verification hits the freshly persisted projection");
    relationship_policy::consume_traffic_projection(&typing_proj, &auth, &typing_decision).unwrap();
    typing_tx.rollback().await.unwrap();

    // 2. Subsequent message send: preflight sees the persisted fresh projection
    //    and skips HTTPS; the write transaction loads from cache and commits.
    prefetch_traffic_projection(&pool, &members[0], &members, &auth)
        .await
        .unwrap();
    let mut send_tx = pool.begin().await.unwrap();
    let (send_witness, _) = lock_traffic_scope(&mut send_tx, &members).await;
    let (send_proj, send_decision) =
        load_fallback_traffic_projection(&mut send_tx, send_witness, &auth)
            .await
            .unwrap()
            .expect("message send after typing event must hit the persisted cache");
    assert_eq!(send_proj.projection_id(), typing_proj.projection_id());
    relationship_policy::consume_traffic_projection(&send_proj, &auth, &send_decision).unwrap();
    send_tx.commit().await.unwrap();

    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_after_typing,
        "message send immediately after typing event must trigger 0 additional upstream HTTPS calls"
    );
}

/// If the conversation roster changes between lock-free preflight and the
/// write transaction acquiring its lock, the locked cache-only loader returns
/// `Ok(None)` without calling HTTPS, and a single bounded retry prefetches the
/// updated roster and commits cleanly.
#[tokio::test]
async fn concurrent_roster_change_misses_cache_and_recovers_on_single_retry() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(4).await;
    let initial_roster = vec![did(50), did(51)];
    let updated_roster = vec![did(50), did(51), did(52)];
    persist_principal_read_set(&pool, &updated_roster).await;

    let (transport, calls) = CountingDelayedPublicTransport::new(Duration::ZERO);
    let auth = HttpRelationshipSource::new(fixed_test_config(), transport);

    // Preflight for the initial 2-member roster.
    prefetch_traffic_projection(&pool, &initial_roster[0], &initial_roster, &auth)
        .await
        .unwrap();
    let calls_after_initial = calls.load(Ordering::SeqCst);
    assert_eq!(calls_after_initial, 1);

    // Before the write transaction locks, a 3rd member joins. The locked
    // transaction observes the 3-member roster and misses the cache without
    // making any HTTPS call.
    let mut tx1 = pool.begin().await.unwrap();
    let (witness1, _) = lock_traffic_scope(&mut tx1, &updated_roster).await;
    assert!(
        load_fallback_traffic_projection(&mut tx1, witness1, &auth)
            .await
            .unwrap()
            .is_none(),
        "roster drift between preflight and lock must return Ok(None) without calling HTTPS"
    );
    assert_eq!(calls.load(Ordering::SeqCst), calls_after_initial);
    tx1.rollback().await.unwrap();

    // Bounded single retry: prefetch the updated 3-member roster outside any
    // transaction, then re-acquire the lock and commit cleanly.
    prefetch_traffic_projection(&pool, &updated_roster[0], &updated_roster, &auth)
        .await
        .unwrap();
    let mut tx2 = pool.begin().await.unwrap();
    let (witness2, _) = lock_traffic_scope(&mut tx2, &updated_roster).await;
    let (loaded, decision) = load_fallback_traffic_projection(&mut tx2, witness2, &auth)
        .await
        .unwrap()
        .expect("single retry after roster drift hits the refreshed cache");
    relationship_policy::consume_traffic_projection(&loaded, &auth, &decision).unwrap();
    tx2.commit().await.unwrap();
}

/// Two sends can share a blocked prefetch. Only the one whose locked
/// participants still match can conclude that a block applies.
#[tokio::test]
async fn blocked_traffic_is_rechecked_under_lock_before_rejecting_or_retrying() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(2).await;
    let members = roster(3);
    persist_principal_read_set(&pool, &members).await;
    let original = &members[..2];
    let changed = [members[0].clone(), members[2].clone()];
    let blocked = blocked_authority();
    let pending = prefetch_traffic_projection(&pool, &members[0], original, &blocked)
        .await
        .unwrap()
        .expect("a live block must be carried to the business transaction");

    // Even an exact roster is insufficient if its lock belonged to an
    // earlier transaction. This is an invalid check, not a confirmed block.
    let mut tx = pool.begin().await.unwrap();
    let (expired, _) = lock_traffic_scope(&mut tx, original).await;
    tx.rollback().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        pending.clone().under_lock(&mut tx, expired, &blocked).await,
        RelationshipRepositoryError::InvalidProjection
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let (witness, _) = lock_traffic_scope(&mut tx, &changed).await;
    assert!(matches!(
        pending.clone().under_lock(&mut tx, witness, &blocked).await,
        RelationshipRepositoryError::StaleOrMissingProjection
    ));
    tx.rollback().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    let (witness, _) = lock_traffic_scope(&mut tx, original).await;
    assert!(matches!(
        pending.under_lock(&mut tx, witness, &blocked).await,
        RelationshipRepositoryError::Blocked
    ));
    tx.rollback().await.unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0, "a possible block must leave no durable fallback");

    // Only evidence collected for the new roster may authorize a retry.
    let allowed = authority();
    assert!(
        prefetch_traffic_projection(&pool, &members[0], &changed, &allowed)
            .await
            .unwrap()
            .is_none()
    );
    let mut tx = pool.begin().await.unwrap();
    let (witness, _) = lock_traffic_scope(&mut tx, &changed).await;
    let (projection, decision) = load_fallback_traffic_projection(&mut tx, witness, &allowed)
        .await
        .unwrap()
        .expect("fresh retry used the replacement participant");
    relationship_policy::consume_traffic_projection(&projection, &allowed, &decision).unwrap();
    tx.commit().await.unwrap();
}

/// Invite-link redemption / join-request approval must never downgrade block
/// checks to a 60-second cached snapshot: `verify_invite_link_block_policy`
/// rejects any snapshot older than `min_projection_revision`, and
/// `prefetch_fresh_block_projection` always fetches live over HTTPS even when
/// a <60s cached allow snapshot exists, so a newly added block is observed
/// immediately.
#[tokio::test]
async fn invite_link_block_policy_rejects_60s_cached_snapshot_and_observes_fresh_block() {
    let db = crate::common::fresh_db::fresh_fully_migrated_db("clean_slate_").await;
    let pool = db.connect(4).await;
    let members = vec![did(60), did(61)];
    persist_principal_read_set(&pool, &members).await;

    let (allow_transport, allow_calls) = CountingDelayedPublicTransport::new(Duration::ZERO);
    let allow_auth = HttpRelationshipSource::new(fixed_test_config(), allow_transport);

    // 1. Warm a <60s cached allow snapshot under RecoveryReservation.
    prefetch_block_projection(
        &pool,
        ProjectionOperationScope::RecoveryReservation,
        &members,
        &allow_auth,
    )
    .await
    .unwrap();
    assert_eq!(allow_calls.load(Ordering::SeqCst), 1);

    let cached_rev: i64 = sqlx::query_scalar(
        "SELECT max(projection_revision) FROM chat.relationship_projection_snapshots",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    // 2. Passing a required min_projection_revision newer than the 60s cache
    //    must reject the stale cached snapshot with StaleOrMissingProjection.
    let mut tx_stale = pool.begin().await.unwrap();
    let stale_res = verify_invite_link_block_policy(
        &mut tx_stale,
        members.clone(),
        [0x11; 32],
        [0x22; 32],
        cached_rev + 1,
        &allow_auth,
    )
    .await;
    assert!(
        matches!(
            stale_res,
            Err(RelationshipRepositoryError::StaleOrMissingProjection)
        ),
        "verify_invite_link_block_policy must reject snapshots older than min_projection_revision, got: {stale_res:?}"
    );
    tx_stale.rollback().await.unwrap();

    // 3. Even though a <60s cached allow snapshot already exists, calling
    //    `prefetch_fresh_block_projection` (as invite-link redemption and
    //    join-request approval do) MUST perform a fresh live fetch and observe
    //    a newly placed block immediately without persisting a blocked snapshot.
    let snapshots_before_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    let block_auth = blocked_authority();
    let blocked_res = prefetch_fresh_block_projection(
        &pool,
        ProjectionOperationScope::RecoveryReservation,
        &members,
        &block_auth,
    )
    .await;
    assert!(
        matches!(blocked_res, Err(RelationshipRepositoryError::Blocked)),
        "fresh block added within 60s must deny invite-link prefetch immediately, got: {blocked_res:?}"
    );
    let snapshots_after_block: i64 =
        sqlx::query_scalar("SELECT count(*) FROM chat.relationship_projection_snapshots")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        snapshots_after_block, snapshots_before_block,
        "blocked fresh prefetch must not persist a blocked snapshot"
    );

    // 4. Once unblocked, a subsequent fresh prefetch immediately collects a
    //    newer revision (> cached_rev) and passes `verify_invite_link_block_policy`.
    let fresh_rev = prefetch_fresh_block_projection(
        &pool,
        ProjectionOperationScope::RecoveryReservation,
        &members,
        &allow_auth,
    )
    .await
    .unwrap()
    .expect("non-empty roster yields persisted fresh projection revision");
    assert!(fresh_rev > cached_rev);

    let mut tx_fresh = pool.begin().await.unwrap();
    let decision = verify_invite_link_block_policy(
        &mut tx_fresh,
        members.clone(),
        [0x11; 32],
        [0x22; 32],
        fresh_rev,
        &allow_auth,
    )
    .await
    .expect("fresh allow snapshot loads and evaluates cleanly");
    assert!(
        decision,
        "fresh allow after unblock must pass invite-link block policy"
    );
    tx_fresh.rollback().await.unwrap();
}
