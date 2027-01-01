// One-shot startup seam for the hardened public relationship authority.
//
// The SQL implementation that lands here must expose only these consuming
// repository operations:
// - allocate a projection revision with `nextval(...)` and return an
//   `AllocatedProjectionRevisionGuard`;
// - atomically insert one snapshot and every declaration/relationship child;
// - while holding the durable operation row lock, load fallback evidence by
//   exact operation scope, scope digest, evidence kind, configuration
//   fingerprint, and freshness, then mint the corresponding load guard;
// - provide separate relationship and traffic fallback loaders so live rows
//   can never be promoted to restart authority.
//
// Persisted rows intentionally do not reconstruct caller scope. The loader
// must derive the exact scope from locked durable state and pass it through
// these guards to the evidence-kind-specific hydrator.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
use std::ops::Deref;

use chrono::{DateTime, TimeDelta, Utc};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool, Postgres, QueryBuilder, Transaction};
use tokio::sync::watch;
use uuid::{Uuid, Variant, Version};

use super::super::relationship_policy::{
    consume_admission_projection, consume_block_projection, consume_traffic_projection,
    fixed_production_relationship_policy_config,
    hydrate_persisted_fallback_relationship_projection,
    hydrate_persisted_fallback_traffic_projection, AdmissionOperation, AdmissionRequest,
    DatabaseAnchoredProjectionClock, DeclarationRecordEvidenceKind, EvidenceKind, IncomingPolicy,
    PersistedDeclarationEvidence, PersistedGraphRelationshipEvidence,
    PersistedRelationshipProjection, PersistedTrafficProjection, ProductionRelationshipTransport,
    ProjectionOperationScope, ProjectionRefreshFailure, ProjectionScope, PublicTransport,
    RelationshipAuthority, RelationshipPolicyConfig, RelationshipPolicyConfigError,
    RelationshipProjection, ReqwestPinnedTransport, SealedRelationshipProjection,
    SealedTrafficProjection, SystemDnsResolver, TrafficGraphScope, TrafficProjection,
    TransportError, TransportSecurityProfile, HARDENED_SOURCE_PROFILE_V1,
};
#[cfg(feature = "test-support")]
use super::super::relationship_policy::{
    installed_test_https_relationship_transport, TEST_HTTPS_SOURCE_PROFILE_V1,
};
use super::core::AllocatedProjectionRevisionGuard;

use super::super::relationship_policy::{plan_block_only_graph, plan_traffic_graph};
use super::super::state_machine::{
    ConversationKind, LockedRegistrationProjection, ParticipantStatus, PersistedRegistrationStatus,
};
use super::core::{
    LockedConversationHeadGuard, LockedConversationStateGuard, LockedDirectConversationLookupGuard,
    LockedDirectLookupOutcome, LockedInvitationQuotaGuard,
};

const MAX_PROTOCOL_INTEGER: u64 = 9_007_199_254_740_991;
const INSERT_CHUNK_ROWS: usize = 256;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum RelationshipAuthorityStartupError {
    InvalidConfiguration(RelationshipPolicyConfigError),
    InvalidTransport(TransportError),
    InsecureTransportProfile,
}

#[derive(Debug)]
pub(crate) enum RelationshipRepositoryError {
    Database(sqlx::Error),
    InvalidProjection,
    InvalidAuthorityConfiguration(RelationshipPolicyConfigError),
    /// Live relationship evidence could not be collected because a source
    /// could not answer now. Nothing was decided; the identical request may
    /// retry.
    Unavailable,
    /// Live relationship evidence observed an active block between participants.
    /// No projection snapshot is persisted for a refused block check so that
    /// refused requests write nothing and unblocks take effect immediately.
    Blocked,
    /// No fresh (<= 60s) persisted fallback projection matched the locked
    /// scope (e.g. cold cache, TTL expiry, or concurrent roster drift during
    /// preflight). Callers may roll back and retry lock-free preflight once.
    StaleOrMissingProjection,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum RelationshipConsumptionError {
    InvalidWitness,
    PolicyDenied,
}

impl From<sqlx::Error> for RelationshipRepositoryError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// A refresh that failed only because its sources could not answer now
/// decided nothing; any other failed refresh left the evidence unusable.
impl From<ProjectionRefreshFailure> for RelationshipRepositoryError {
    fn from(failure: ProjectionRefreshFailure) -> Self {
        if failure.is_unavailable() {
            Self::Unavailable
        } else {
            Self::InvalidProjection
        }
    }
}

/// Non-Clone witness that startup loaded the one fixed relationship authority
/// configuration and constructed the audited transport internally. Its fields
pub struct RelationshipAuthorityStartupGuard {
    config: RelationshipPolicyConfig,
    transport: ProductionRelationshipTransport,
    source_profile: &'static [u8],
}

/// Exact durable operation/scope witness for a relationship snapshot load.
#[derive(Debug)]
pub struct RelationshipProjectionLoadGuard {
    operation_scope: ProjectionOperationScope,
    scope: ProjectionScope,
}

/// Exact durable traffic scope witness for a traffic snapshot load.
#[derive(Debug)]
pub struct TrafficProjectionLoadGuard {
    scope: TrafficGraphScope,
}

/// One exact relationship fallback scope derived from a durable business
/// read-set already locked by the current PostgreSQL transaction. The fields
/// and constructors are private to this repository boundary, and the witness
/// is consumed by the loader.
pub(crate) struct LockedRelationshipFallbackScope {
    transaction_id: String,
    operation_scope: ProjectionOperationScope,
    scope: ProjectionScope,
    authenticated_actor_digest: [u8; 32],
    durable_read_set_digest: [u8; 32],
}

/// Traffic equivalent of `LockedRelationshipFallbackScope`.
pub(crate) struct LockedTrafficFallbackScope {
    transaction_id: String,
    scope: TrafficGraphScope,
    authenticated_actor_digest: [u8; 32],
    durable_read_set_digest: [u8; 32],
}

/// The projection and its decision clock may leave the repository together,
/// but their transaction/read-set binding remains repository-owned. Consumers
/// must present the current durable guards again; the repository re-seals the
/// scope and rejects any cross-transaction or stale-read-set pairing before
/// invoking the pure relationship policy.
pub(crate) struct LockedRelationshipDecisionGuard {
    transaction_id: String,
    operation_scope: ProjectionOperationScope,
    scope: ProjectionScope,
    authenticated_actor_digest: [u8; 32],
    durable_read_set_digest: [u8; 32],
    decision: TrustedRelationshipDecisionInstant,
}

/// Traffic analogue of `LockedRelationshipDecisionGuard`.
pub(crate) struct LockedTrafficDecisionGuard {
    transaction_id: String,
    scope: TrafficGraphScope,
    authenticated_actor_digest: [u8; 32],
    durable_read_set_digest: [u8; 32],
    decision: TrustedRelationshipDecisionInstant,
}

// Existing repository-policy tests intentionally exercise the pure consumer.
// Deref keeps that test seam available without exposing a raw decision from
// production state-machine APIs.
#[cfg(test)]
impl Deref for LockedRelationshipDecisionGuard {
    type Target = TrustedRelationshipDecisionInstant;

    fn deref(&self) -> &Self::Target {
        &self.decision
    }
}

#[cfg(test)]
impl Deref for LockedTrafficDecisionGuard {
    type Target = TrustedRelationshipDecisionInstant;

    fn deref(&self) -> &Self::Target {
        &self.decision
    }
}

/// Closed authority for the exact branch where a signed Creation or Policy
/// mutation introduces no pending participant and therefore requires no
/// external declaration/relationship reads.
pub(crate) struct LockedNoPendingAdmissionGuard {
    transaction_id: String,
    operation_scope: ProjectionOperationScope,
    conversation_id: [u8; 16],
    inviter_did: String,
    head_digest: [u8; 32],
    graph_digest: Option<[u8; 32]>,
    quota_digest: [u8; 32],
    registration_digest: [u8; 32],
    durable_read_set_digest: [u8; 32],
}

#[expect(
    dead_code,
    reason = "relationship staged protocol or integration-harness API"
)]
impl LockedNoPendingAdmissionGuard {
    pub(crate) fn transaction_id(&self) -> &str {
        &self.transaction_id
    }

    pub(crate) fn operation_scope(&self) -> ProjectionOperationScope {
        self.operation_scope
    }

    pub(crate) fn conversation_id(&self) -> &[u8; 16] {
        &self.conversation_id
    }

    pub(crate) fn inviter_did(&self) -> &str {
        &self.inviter_did
    }

    pub(crate) fn evidence_digest(&self) -> [u8; 32] {
        self.durable_read_set_digest
    }

    pub(crate) fn authorizes_creation(
        &self,
        head: &LockedConversationHeadGuard,
        quota: &LockedInvitationQuotaGuard,
        registration: &LockedRegistrationProjection,
    ) -> bool {
        self.binding_is_valid()
            && self.operation_scope == ProjectionOperationScope::Creation
            && self.graph_digest.is_none()
            && self.matches_common(head, quota, registration)
    }

    pub(crate) fn authorizes_non_add_policy(
        &self,
        locked: &LockedConversationStateGuard,
        quota: &LockedInvitationQuotaGuard,
        registration: &LockedRegistrationProjection,
    ) -> bool {
        self.binding_is_valid()
            && self.operation_scope == ProjectionOperationScope::PendingAdd
            && self.graph_digest == Some(*locked.locked_graph_digest())
            && self.matches_common(locked.head(), quota, registration)
    }

    fn matches_common(
        &self,
        head: &LockedConversationHeadGuard,
        quota: &LockedInvitationQuotaGuard,
        registration: &LockedRegistrationProjection,
    ) -> bool {
        self.transaction_id == head.transaction_id()
            && self.transaction_id == quota.transaction_id()
            && self.transaction_id == registration.transaction_id()
            && self.conversation_id == *head.conversation_id().as_bytes()
            && self.conversation_id == *registration.conversation_id()
            && self.inviter_did == quota.inviter_did()
            && registration.actor().principal().as_bytes() == self.inviter_did.as_bytes()
            && quota.new_recipient_dids().is_empty()
            && self.head_digest == *head.durable_row_digest()
            && self.quota_digest == *quota.durable_row_digest()
            && self.registration_digest == *registration.durable_row_digest()
            && self.durable_read_set_digest
                == no_pending_admission_digest(
                    &self.transaction_id,
                    self.operation_scope,
                    &self.conversation_id,
                    &self.inviter_did,
                    &self.head_digest,
                    self.graph_digest.as_ref(),
                    &self.quota_digest,
                    &self.registration_digest,
                )
    }

    fn binding_is_valid(&self) -> bool {
        canonical_transaction_id(&self.transaction_id)
            && self.head_digest != [0; 32]
            && self.quota_digest != [0; 32]
            && self.registration_digest != [0; 32]
            && self.durable_read_set_digest != [0; 32]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrustedRelationshipDecisionScope {
    Relationship {
        operation_scope: ProjectionOperationScope,
        scope: ProjectionScope,
    },
    Traffic(TrafficGraphScope),
}

/// Opaque post-lock clock authority for one exact transaction-bound business
/// read-set.
#[derive(Debug)]
pub struct TrustedRelationshipDecisionInstant {
    transaction_id: String,
    scope: TrustedRelationshipDecisionScope,
    authenticated_actor_digest: [u8; 32],
    durable_read_set_digest: [u8; 32],
    observed_at: DateTime<Utc>,
}

/// Opaque wall-clock observation captured only after network collection.
#[derive(Debug)]
pub struct TrustedRelationshipPersistenceInstant(pub(crate) DateTime<Utc>);

impl TrustedRelationshipPersistenceInstant {
    #[cfg(test)]
    pub fn for_test(observed_at: DateTime<Utc>) -> Self {
        Self(observed_at)
    }

    pub fn datetime(&self) -> DateTime<Utc> {
        self.0
    }
}

#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "relationship helper exercised by unit or test-support suites"
    )
)]
const TEST_AUTHENTICATED_ACTOR_DIGEST: [u8; 32] = [0x11; 32];
impl TrustedRelationshipDecisionInstant {
    #[cfg(test)]
    pub(crate) fn for_test_relationship(
        transaction_id: String,
        operation_scope: ProjectionOperationScope,
        scope: ProjectionScope,
        durable_read_set_digest: [u8; 32],
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            transaction_id,
            scope: TrustedRelationshipDecisionScope::Relationship {
                operation_scope,
                scope,
            },
            authenticated_actor_digest: TEST_AUTHENTICATED_ACTOR_DIGEST,
            durable_read_set_digest,
            observed_at,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_traffic(
        transaction_id: String,
        scope: TrafficGraphScope,
        durable_read_set_digest: [u8; 32],
        observed_at: DateTime<Utc>,
    ) -> Self {
        Self {
            transaction_id,
            scope: TrustedRelationshipDecisionScope::Traffic(scope),
            authenticated_actor_digest: TEST_AUTHENTICATED_ACTOR_DIGEST,
            durable_read_set_digest,
            observed_at,
        }
    }

    fn from_locked_relationship_scope(
        transaction_id: String,
        operation_scope: ProjectionOperationScope,
        scope: ProjectionScope,
        authenticated_actor_digest: [u8; 32],
        durable_read_set_digest: [u8; 32],
        observed_at: DateTime<Utc>,
    ) -> Option<Self> {
        if !canonical_transaction_id(&transaction_id)
            || authenticated_actor_digest == [0; 32]
            || durable_read_set_digest == [0; 32]
            || !relationship_operation_matches_scope(operation_scope, &scope)
        {
            return None;
        }
        Some(Self {
            transaction_id,
            scope: TrustedRelationshipDecisionScope::Relationship {
                operation_scope,
                scope,
            },
            authenticated_actor_digest,
            durable_read_set_digest,
            observed_at,
        })
    }

    fn from_locked_traffic_scope(
        transaction_id: String,
        scope: TrafficGraphScope,
        authenticated_actor_digest: [u8; 32],
        durable_read_set_digest: [u8; 32],
        observed_at: DateTime<Utc>,
    ) -> Option<Self> {
        if !canonical_transaction_id(&transaction_id)
            || authenticated_actor_digest == [0; 32]
            || durable_read_set_digest == [0; 32]
            || plan_traffic_graph(&scope.actor, &scope.members).is_err()
        {
            return None;
        }
        Some(Self {
            transaction_id,
            scope: TrustedRelationshipDecisionScope::Traffic(scope),
            authenticated_actor_digest,
            durable_read_set_digest,
            observed_at,
        })
    }

    pub(crate) fn relationship_scope_matches(
        &self,
        operation_scope: ProjectionOperationScope,
        scope: &ProjectionScope,
    ) -> bool {
        self.binding_is_valid()
            && matches!(
                &self.scope,
                TrustedRelationshipDecisionScope::Relationship {
                    operation_scope: actual_operation_scope,
                    scope: actual_scope,
                } if *actual_operation_scope == operation_scope && actual_scope == scope
            )
    }

    pub(crate) fn traffic_scope(&self) -> Option<&TrafficGraphScope> {
        if !self.binding_is_valid() {
            return None;
        }
        match &self.scope {
            TrustedRelationshipDecisionScope::Traffic(scope) => Some(scope),
            TrustedRelationshipDecisionScope::Relationship { .. } => None,
        }
    }

    pub(crate) fn traffic_scope_matches(&self, scope: &TrafficGraphScope) -> bool {
        self.traffic_scope() == Some(scope)
    }

    pub(crate) fn datetime(&self) -> DateTime<Utc> {
        self.observed_at
    }

    fn binding_is_valid(&self) -> bool {
        canonical_transaction_id(&self.transaction_id)
            && self.authenticated_actor_digest != [0; 32]
            && self.durable_read_set_digest != [0; 32]
    }
}

/// Capture persistence time after collection. Export rejects observations
/// before `completed_at`, so capturing this before collection cannot authorize
/// a projection that finishes later. Read from the same database-anchored
/// clock that stamped the collection window, because the persisted window is
/// later judged against post-lock `clock_timestamp()` decisions.
pub(crate) fn observe_relationship_persistence(
    clock: &DatabaseAnchoredProjectionClock,
) -> TrustedRelationshipPersistenceInstant {
    use super::super::relationship_policy::ProjectionClock as _;
    TrustedRelationshipPersistenceInstant(clock.now())
}

/// Anchor a live projection's clock on PostgreSQL immediately before
/// collection, so collection stamps share the decision clock's timebase.
pub(crate) async fn anchor_projection_clock<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
) -> Result<DatabaseAnchoredProjectionClock, sqlx::Error> {
    if crate::sim_hooks::is_deterministic_clock_active() {
        return Ok(DatabaseAnchoredProjectionClock::from_database_sample(
            crate::sim_hooks::current_utc(),
        ));
    }
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(executor)
        .await?;
    Ok(DatabaseAnchoredProjectionClock::from_database_sample(now))
}

/// Load the production relationship authority. This intentionally accepts no
/// arguments: changing the AppView, PLC directory, or transport profile is a
/// startup/configuration code change that must pass the authority validation
/// suite, not a request- or repository-call choice.
pub(crate) fn load_fixed_relationship_authority_startup_guard(
) -> Result<RelationshipAuthorityStartupGuard, RelationshipAuthorityStartupError> {
    let config = fixed_production_relationship_policy_config()
        .map_err(RelationshipAuthorityStartupError::InvalidConfiguration)?;
    #[cfg(feature = "test-support")]
    if let Some(transport) = installed_test_https_relationship_transport() {
        return Ok(RelationshipAuthorityStartupGuard {
            config,
            transport: ProductionRelationshipTransport::TestHttps(transport),
            source_profile: TEST_HTTPS_SOURCE_PROFILE_V1,
        });
    }
    let transport = ReqwestPinnedTransport::new(SystemDnsResolver, config.max_dns_answers())
        .map_err(RelationshipAuthorityStartupError::InvalidTransport)?;
    if ReqwestPinnedTransport::<SystemDnsResolver>::security_profile()
        != (TransportSecurityProfile {
            no_proxy: true,
            reject_redirects: true,
            dns_pinned: true,
            public_only: true,
            credential_free: true,
        })
    {
        return Err(RelationshipAuthorityStartupError::InsecureTransportProfile);
    }
    Ok(RelationshipAuthorityStartupGuard {
        config,
        transport: ProductionRelationshipTransport::Public(transport),
        source_profile: HARDENED_SOURCE_PROFILE_V1,
    })
}

impl RelationshipAuthorityStartupGuard {
    pub(crate) fn into_parts(
        self,
    ) -> (
        RelationshipPolicyConfig,
        ProductionRelationshipTransport,
        &'static [u8],
    ) {
        (self.config, self.transport, self.source_profile)
    }
}

impl RelationshipProjectionLoadGuard {
    #[cfg(test)]
    pub(crate) fn for_test(
        operation_scope: ProjectionOperationScope,
        scope: ProjectionScope,
    ) -> Self {
        Self {
            operation_scope,
            scope,
        }
    }

    pub(crate) fn into_parts(self) -> (ProjectionOperationScope, ProjectionScope) {
        (self.operation_scope, self.scope)
    }
}

impl TrafficProjectionLoadGuard {
    #[cfg(test)]
    pub(crate) fn for_test(scope: TrafficGraphScope) -> Self {
        Self { scope }
    }

    pub(crate) fn into_scope(self) -> TrafficGraphScope {
        self.scope
    }
}

impl LockedRelationshipFallbackScope {
    fn from_locked_read_set(
        transaction_id: String,
        operation_scope: ProjectionOperationScope,
        scope: ProjectionScope,
        authenticated_actor_digest: [u8; 32],
        durable_read_set_digest: [u8; 32],
    ) -> Result<Self, RelationshipRepositoryError> {
        if !canonical_transaction_id(&transaction_id)
            || authenticated_actor_digest == [0; 32]
            || durable_read_set_digest == [0; 32]
            || !relationship_operation_matches_scope(operation_scope, &scope)
        {
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
        Ok(Self {
            transaction_id,
            operation_scope,
            scope,
            authenticated_actor_digest,
            durable_read_set_digest,
        })
    }

    fn into_parts(
        self,
    ) -> (
        String,
        ProjectionOperationScope,
        ProjectionScope,
        [u8; 32],
        [u8; 32],
    ) {
        (
            self.transaction_id,
            self.operation_scope,
            self.scope,
            self.authenticated_actor_digest,
            self.durable_read_set_digest,
        )
    }

    #[cfg(test)]
    pub(crate) fn from_locked_read_set_for_test(
        transaction_id: String,
        operation_scope: ProjectionOperationScope,
        scope: ProjectionScope,
        durable_read_set_digest: [u8; 32],
    ) -> Self {
        Self::from_locked_read_set(
            transaction_id,
            operation_scope,
            scope,
            [0xA1; 32],
            durable_read_set_digest,
        )
        .expect("valid test relationship read-set witness")
    }

    #[cfg(test)]
    pub(crate) fn parts_for_test(
        &self,
    ) -> (
        &str,
        ProjectionOperationScope,
        &ProjectionScope,
        &[u8; 32],
        &[u8; 32],
    ) {
        (
            &self.transaction_id,
            self.operation_scope,
            &self.scope,
            &self.authenticated_actor_digest,
            &self.durable_read_set_digest,
        )
    }
}

impl LockedTrafficFallbackScope {
    fn from_locked_read_set(
        transaction_id: String,
        scope: TrafficGraphScope,
        authenticated_actor_digest: [u8; 32],
        durable_read_set_digest: [u8; 32],
    ) -> Result<Self, RelationshipRepositoryError> {
        if !canonical_transaction_id(&transaction_id)
            || authenticated_actor_digest == [0; 32]
            || durable_read_set_digest == [0; 32]
            || traffic_scope_digest(&scope) == [0; 32]
        {
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
        Ok(Self {
            transaction_id,
            scope,
            authenticated_actor_digest,
            durable_read_set_digest,
        })
    }

    fn into_parts(self) -> (String, TrafficGraphScope, [u8; 32], [u8; 32]) {
        (
            self.transaction_id,
            self.scope,
            self.authenticated_actor_digest,
            self.durable_read_set_digest,
        )
    }

    #[cfg(test)]
    pub(crate) fn from_locked_read_set_for_test(
        transaction_id: String,
        scope: TrafficGraphScope,
        durable_read_set_digest: [u8; 32],
    ) -> Self {
        Self::from_locked_read_set(transaction_id, scope, [0xA2; 32], durable_read_set_digest)
            .expect("valid test traffic read-set witness")
    }

    #[cfg(test)]
    pub(crate) fn parts_for_test(&self) -> (&str, &TrafficGraphScope, &[u8; 32], &[u8; 32]) {
        (
            &self.transaction_id,
            &self.scope,
            &self.authenticated_actor_digest,
            &self.durable_read_set_digest,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn no_pending_admission_digest(
    transaction_id: &str,
    operation_scope: ProjectionOperationScope,
    conversation_id: &[u8; 16],
    inviter_did: &str,
    head_digest: &[u8; 32],
    graph_digest: Option<&[u8; 32]>,
    quota_digest: &[u8; 32],
    registration_digest: &[u8; 32],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"CATBIRD-CHAT-NO-PENDING-ADMISSION\0");
    digest.update((transaction_id.len() as u64).to_be_bytes());
    digest.update(transaction_id.as_bytes());
    digest.update([match operation_scope {
        ProjectionOperationScope::Creation => 0,
        ProjectionOperationScope::PendingAdd => 1,
        _ => u8::MAX,
    }]);
    digest.update(conversation_id);
    digest.update((inviter_did.len() as u64).to_be_bytes());
    digest.update(inviter_did.as_bytes());
    digest.update(head_digest);
    match graph_digest {
        Some(value) => {
            digest.update([1]);
            digest.update(value);
        }
        None => digest.update([0]),
    }
    digest.update(quota_digest);
    digest.update(registration_digest);
    digest.finalize().into()
}

pub(crate) fn seal_group_creation_no_pending_admission(
    head: &LockedConversationHeadGuard,
    quota: &LockedInvitationQuotaGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedNoPendingAdmissionGuard, RelationshipRepositoryError> {
    if head.prior_coordinate().is_some()
        || head.next_entry_seq() != 1
        || head.transaction_id() != quota.transaction_id()
        || !quota.new_recipient_dids().is_empty()
        || head.durable_row_digest() == &[0; 32]
        || quota.durable_row_digest() == &[0; 32]
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let inviter_did = authenticated_registration_actor(
        registration,
        head.transaction_id(),
        head.conversation_id().as_bytes(),
    )?;
    if inviter_did != quota.inviter_did() {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let operation_scope = ProjectionOperationScope::Creation;
    let conversation_id = *head.conversation_id().as_bytes();
    let head_digest = *head.durable_row_digest();
    let quota_digest = *quota.durable_row_digest();
    let registration_digest = *registration.durable_row_digest();
    let durable_read_set_digest = no_pending_admission_digest(
        head.transaction_id(),
        operation_scope,
        &conversation_id,
        &inviter_did,
        &head_digest,
        None,
        &quota_digest,
        &registration_digest,
    );
    let guard = LockedNoPendingAdmissionGuard {
        transaction_id: head.transaction_id().to_owned(),
        operation_scope,
        conversation_id,
        inviter_did,
        head_digest,
        graph_digest: None,
        quota_digest,
        registration_digest,
        durable_read_set_digest,
    };
    if !guard.authorizes_creation(head, quota, registration) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(guard)
}

pub(crate) fn seal_non_add_policy_no_pending_admission(
    locked: &LockedConversationStateGuard,
    quota: &LockedInvitationQuotaGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedNoPendingAdmissionGuard, RelationshipRepositoryError> {
    let head = locked.head();
    if head.transaction_id() != quota.transaction_id()
        || !quota.new_recipient_dids().is_empty()
        || head.durable_row_digest() == &[0; 32]
        || locked.locked_graph_digest() == &[0; 32]
        || quota.durable_row_digest() == &[0; 32]
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let inviter_did = authenticated_registration_actor(
        registration,
        head.transaction_id(),
        locked.state().coordinate().conversation_id(),
    )?;
    if inviter_did != quota.inviter_did() || !locked_state_has_active_member(locked, &inviter_did)?
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let operation_scope = ProjectionOperationScope::PendingAdd;
    let conversation_id = *head.conversation_id().as_bytes();
    let head_digest = *head.durable_row_digest();
    let graph_digest = Some(*locked.locked_graph_digest());
    let quota_digest = *quota.durable_row_digest();
    let registration_digest = *registration.durable_row_digest();
    let durable_read_set_digest = no_pending_admission_digest(
        head.transaction_id(),
        operation_scope,
        &conversation_id,
        &inviter_did,
        &head_digest,
        graph_digest.as_ref(),
        &quota_digest,
        &registration_digest,
    );
    let guard = LockedNoPendingAdmissionGuard {
        transaction_id: head.transaction_id().to_owned(),
        operation_scope,
        conversation_id,
        inviter_did,
        head_digest,
        graph_digest,
        quota_digest,
        registration_digest,
        durable_read_set_digest,
    };
    if !guard.authorizes_non_add_policy(locked, quota, registration) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(guard)
}

pub(crate) fn seal_group_creation_fallback_scope(
    head: &LockedConversationHeadGuard,
    quota: &LockedInvitationQuotaGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    seal_creation_fallback_scope(head, quota, registration, AdmissionOperation::Group, None)
}

pub(crate) fn seal_direct_creation_fallback_scope(
    head: &LockedConversationHeadGuard,
    quota: &LockedInvitationQuotaGuard,
    direct_lookup: &LockedDirectConversationLookupGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    seal_creation_fallback_scope(
        head,
        quota,
        registration,
        AdmissionOperation::Direct,
        Some(direct_lookup),
    )
}

fn seal_creation_fallback_scope(
    head: &LockedConversationHeadGuard,
    quota: &LockedInvitationQuotaGuard,
    registration: &LockedRegistrationProjection,
    operation: AdmissionOperation,
    direct_lookup: Option<&LockedDirectConversationLookupGuard>,
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    if head.prior_coordinate().is_some()
        || head.next_entry_seq() != 1
        || head.transaction_id() != quota.transaction_id()
        || head.durable_row_digest() == &[0; 32]
        || quota.durable_row_digest() == &[0; 32]
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let authenticated_actor = authenticated_registration_actor(
        registration,
        head.transaction_id(),
        head.conversation_id().as_bytes(),
    )?;
    if authenticated_actor != quota.inviter_did() {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let mut roster = quota.new_recipient_dids().to_vec();
    if roster.iter().any(|did| did == quota.inviter_did()) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    roster.push(quota.inviter_did().to_owned());
    roster.sort();
    if roster.windows(2).any(|pair| pair[0] == pair[1])
        || (operation == AdmissionOperation::Direct && roster.len() != 2)
        || (operation == AdmissionOperation::Group && roster.len() < 2)
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    if operation == AdmissionOperation::Direct {
        let lookup = direct_lookup.ok_or(RelationshipRepositoryError::InvalidProjection)?;
        if lookup.transaction_id() != head.transaction_id()
            || lookup.did_low() != roster[0]
            || lookup.did_high() != roster[1]
            || !matches!(lookup.outcome(), LockedDirectLookupOutcome::Absent)
            || lookup.durable_row_digest() == &[0; 32]
        {
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
    } else if direct_lookup.is_some() {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let scope = ProjectionScope::Admission(super::super::relationship_policy::AdmissionRequest {
        inviter: quota.inviter_did().to_owned(),
        roster,
        pending_recipients: quota.new_recipient_dids().to_vec(),
        operation,
    });
    let mut durable_row_digests = vec![
        head.durable_row_digest(),
        quota.durable_row_digest(),
        registration.durable_row_digest(),
    ];
    if let Some(direct_lookup) = direct_lookup {
        durable_row_digests.push(direct_lookup.durable_row_digest());
    }
    let durable_read_set_digest = locked_scope_witness_digest(
        b"creation",
        head.transaction_id(),
        &relationship_scope_digest(&scope),
        &durable_row_digests,
    );
    LockedRelationshipFallbackScope::from_locked_read_set(
        head.transaction_id().to_owned(),
        ProjectionOperationScope::Creation,
        scope,
        *registration.durable_row_digest(),
        durable_read_set_digest,
    )
}

pub(crate) fn seal_pending_add_fallback_scope(
    locked: &LockedConversationStateGuard,
    quota: &LockedInvitationQuotaGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    let head = locked.head();
    if head.transaction_id() != quota.transaction_id()
        || head.durable_row_digest() == &[0; 32]
        || locked.locked_graph_digest() == &[0; 32]
        || quota.durable_row_digest() == &[0; 32]
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let authenticated_actor = authenticated_registration_actor(
        registration,
        head.transaction_id(),
        locked.state().coordinate().conversation_id(),
    )?;
    if authenticated_actor != quota.inviter_did() {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let mut roster = locked_state_roster(locked, false)?;
    if quota
        .new_recipient_dids()
        .iter()
        .any(|did| roster.binary_search(did).is_ok())
        || !locked_state_has_active_member(locked, quota.inviter_did())?
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    roster.extend_from_slice(quota.new_recipient_dids());
    roster.sort();
    let scope = ProjectionScope::Admission(super::super::relationship_policy::AdmissionRequest {
        inviter: quota.inviter_did().to_owned(),
        roster,
        pending_recipients: quota.new_recipient_dids().to_vec(),
        operation: AdmissionOperation::Group,
    });
    let durable_read_set_digest = locked_scope_witness_digest(
        b"pending-add",
        head.transaction_id(),
        &relationship_scope_digest(&scope),
        &[
            head.durable_row_digest(),
            locked.locked_graph_digest(),
            quota.durable_row_digest(),
            registration.durable_row_digest(),
        ],
    );
    LockedRelationshipFallbackScope::from_locked_read_set(
        head.transaction_id().to_owned(),
        ProjectionOperationScope::PendingAdd,
        scope,
        *registration.durable_row_digest(),
        durable_read_set_digest,
    )
}

pub(crate) fn seal_acceptance_fallback_scope(
    locked: &LockedConversationStateGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    let head = locked.head();
    let accepting_principal = authenticated_registration_actor(
        registration,
        head.transaction_id(),
        locked.state().coordinate().conversation_id(),
    )?;
    let accepting_participant = match locked.state().participant(registration.actor().principal()) {
        Some(p) => {
            tracing::info!(
                "seal_acceptance_fallback_scope: found participant status={:?}",
                p.status()
            );
            if p.status() != ParticipantStatus::Pending {
                tracing::error!(
                    "seal_acceptance_fallback_scope: participant not pending, is {:?}",
                    p.status()
                );
                return Err(RelationshipRepositoryError::InvalidProjection);
            }
            p
        }
        None => {
            tracing::error!(
                "seal_acceptance_fallback_scope: participant not found for {:?}",
                registration.actor().principal()
            );
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
    };
    let inviter = match accepting_participant.invitation_inviter() {
        Some(inv) => inv,
        None => {
            tracing::error!("seal_acceptance_fallback_scope: invitation_inviter is None");
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
    };
    let inviter = String::from_utf8(inviter.principal().as_bytes().to_vec())
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
    if !locked_state_has_active_member(locked, &inviter)? {
        tracing::error!(
            "seal_acceptance_fallback_scope: inviter {} is not active member",
            inviter
        );
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let operation = match locked.state().kind() {
        ConversationKind::Direct => AdmissionOperation::Direct,
        ConversationKind::Group | ConversationKind::Channel => AdmissionOperation::Group,
    };
    let scope = ProjectionScope::Admission(super::super::relationship_policy::AdmissionRequest {
        inviter,
        roster: locked_state_roster(locked, false)?,
        pending_recipients: vec![accepting_principal],
        operation,
    });
    seal_locked_conversation_relationship_scope(
        locked,
        ProjectionOperationScope::Acceptance,
        scope,
        b"acceptance",
        *registration.durable_row_digest(),
        &[registration.durable_row_digest()],
    )
}

pub(crate) fn seal_recovery_fallback_scope(
    locked: &LockedConversationStateGuard,
    registration: &LockedRegistrationProjection,
    operation_scope: ProjectionOperationScope,
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    if !matches!(
        operation_scope,
        ProjectionOperationScope::RecoveryReservation
            | ProjectionOperationScope::RecoveryFulfillment
    ) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let authenticated_actor = authenticated_registration_actor(
        registration,
        locked.head().transaction_id(),
        locked.state().coordinate().conversation_id(),
    )?;
    if !locked_state_has_active_member(locked, &authenticated_actor)? {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let roster = locked_state_roster(locked, false)?;
    let scope = ProjectionScope::BlockOnly(
        plan_block_only_graph(&roster)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
            .scope,
    );
    seal_locked_conversation_relationship_scope(
        locked,
        operation_scope,
        scope,
        b"recovery",
        *registration.durable_row_digest(),
        &[registration.durable_row_digest()],
    )
}

fn seal_locked_conversation_relationship_scope(
    locked: &LockedConversationStateGuard,
    operation_scope: ProjectionOperationScope,
    scope: ProjectionScope,
    domain: &[u8],
    authenticated_actor_digest: [u8; 32],
    additional_row_digests: &[&[u8; 32]],
) -> Result<LockedRelationshipFallbackScope, RelationshipRepositoryError> {
    let head = locked.head();
    if head.durable_row_digest() == &[0; 32] || locked.locked_graph_digest() == &[0; 32] {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let mut durable_row_digests = vec![head.durable_row_digest(), locked.locked_graph_digest()];
    durable_row_digests.extend_from_slice(additional_row_digests);
    let durable_read_set_digest = locked_scope_witness_digest(
        domain,
        head.transaction_id(),
        &relationship_scope_digest(&scope),
        &durable_row_digests,
    );
    LockedRelationshipFallbackScope::from_locked_read_set(
        head.transaction_id().to_owned(),
        operation_scope,
        scope,
        authenticated_actor_digest,
        durable_read_set_digest,
    )
}

#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "relationship helper exercised by unit or test-support suites"
    )
)]
pub(crate) fn seal_traffic_fallback_scope(
    locked: &LockedConversationStateGuard,
    registration: &LockedRegistrationProjection,
) -> Result<LockedTrafficFallbackScope, RelationshipRepositoryError> {
    let head = locked.head();
    if head.durable_row_digest() == &[0; 32] || locked.locked_graph_digest() == &[0; 32] {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let actor = authenticated_registration_actor(
        registration,
        head.transaction_id(),
        locked.state().coordinate().conversation_id(),
    )?;
    if !locked_state_has_active_member(locked, &actor)? {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let scope = TrafficGraphScope {
        actor,
        members: locked_state_roster(locked, true)?,
    };
    let durable_read_set_digest = locked_scope_witness_digest(
        b"traffic",
        head.transaction_id(),
        &traffic_scope_digest(&scope),
        &[
            head.durable_row_digest(),
            locked.locked_graph_digest(),
            registration.durable_row_digest(),
        ],
    );
    LockedTrafficFallbackScope::from_locked_read_set(
        head.transaction_id().to_owned(),
        scope,
        *registration.durable_row_digest(),
        durable_read_set_digest,
    )
}

fn authenticated_registration_actor(
    registration: &LockedRegistrationProjection,
    expected_transaction_id: &str,
    expected_conversation_id: &[u8; 16],
) -> Result<String, RelationshipRepositoryError> {
    if registration.transaction_id() != expected_transaction_id
        || registration.conversation_id() != expected_conversation_id
        || registration.status() != PersistedRegistrationStatus::Active
        || registration.durable_row_digest() == &[0; 32]
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    String::from_utf8(registration.actor().principal().as_bytes().to_vec())
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)
}

fn locked_state_roster(
    locked: &LockedConversationStateGuard,
    active_only: bool,
) -> Result<Vec<String>, RelationshipRepositoryError> {
    let mut roster = locked
        .state()
        .participants()
        .iter()
        .filter(|participant| !active_only || participant.status() == ParticipantStatus::Active)
        .map(|participant| {
            String::from_utf8(participant.principal().as_bytes().to_vec())
                .map_err(|_| RelationshipRepositoryError::InvalidProjection)
        })
        .collect::<Result<Vec<_>, _>>()?;
    roster.sort();
    if roster.is_empty() || roster.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(roster)
}

fn locked_state_has_active_member(
    locked: &LockedConversationStateGuard,
    did: &str,
) -> Result<bool, RelationshipRepositoryError> {
    locked_state_has_member_with_status(locked, did, ParticipantStatus::Active)
}

fn locked_state_has_member_with_status(
    locked: &LockedConversationStateGuard,
    did: &str,
    status: ParticipantStatus,
) -> Result<bool, RelationshipRepositoryError> {
    for participant in locked.state().participants() {
        let participant_did = String::from_utf8(participant.principal().as_bytes().to_vec())
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
        if participant_did == did {
            return Ok(participant.status() == status);
        }
    }
    Ok(false)
}

fn locked_scope_witness_digest(
    domain: &[u8],
    transaction_id: &str,
    scope_digest: &[u8; 32],
    durable_row_digests: &[&[u8; 32]],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"CATBIRD-CHAT-LOCKED-RELATIONSHIP-SCOPE\0");
    digest.update((domain.len() as u64).to_be_bytes());
    digest.update(domain);
    digest.update((transaction_id.len() as u64).to_be_bytes());
    digest.update(transaction_id.as_bytes());
    digest.update(scope_digest);
    for row_digest in durable_row_digests {
        digest.update(*row_digest);
    }
    digest.finalize().into()
}

#[derive(Debug, FromRow)]
struct SnapshotRow {
    projection_id: Uuid,
    projection_revision: i64,
    operation_scope: String,
    canonical_did_set_bytes: Vec<u8>,
    canonical_did_set_sha256: Vec<u8>,
    scope_digest: Vec<u8>,
    appview_base: String,
    configuration_fingerprint: Vec<u8>,
    aggregate_evidence_bytes: Vec<u8>,
    aggregate_evidence_sha256: Vec<u8>,
    source_call_count: i64,
    evidence_kind: String,
    started_at: DateTime<Utc>,
    completed_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct DeclarationRow {
    projection_id: Uuid,
    recipient_did: String,
    resolved_pds_origin: String,
    service_id: String,
    fetch_revision: i64,
    did_request_digest: Vec<u8>,
    did_document_digest: Vec<u8>,
    record_request_digest: Vec<u8>,
    record_response_digest: Vec<u8>,
    record_cid: Option<String>,
    record_evidence_kind: String,
    incoming_policy: String,
    allow_group_invites: Option<String>,
    resolved_group_policy: String,
    evidence_kind: String,
    fetched_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct RelationshipRow {
    projection_id: Uuid,
    actor_did: String,
    other_did: String,
    blocking: bool,
    blocked_by: bool,
    blocking_by_list: bool,
    blocked_by_list: bool,
    following: bool,
    followed_by: bool,
    batch_ordinal: i64,
    fetch_revision: i64,
    request_digest: Vec<u8>,
    response_digest: Vec<u8>,
    evidence_kind: String,
    fetched_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct ProjectionAllocationRow {
    allocation_id: Uuid,
    projection_revision: i64,
}

/// Allocate exactly one non-reusable projection revision from PostgreSQL.
/// Sequence values intentionally survive transaction rollback.
pub(crate) async fn allocate_projection_revision(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<AllocatedProjectionRevisionGuard, RelationshipRepositoryError> {
    let allocation = sqlx::query_as::<_, ProjectionAllocationRow>(
        "SELECT allocation_id, projection_revision FROM chat.allocate_relationship_projection_revision()",
    )
    .fetch_one(&mut **transaction)
    .await?;
    AllocatedProjectionRevisionGuard::from_database_allocation(
        allocation.allocation_id,
        allocation.projection_revision,
    )
    .ok_or(RelationshipRepositoryError::InvalidProjection)
}

/// Insert a sealed relationship projection and all of its evidence into the
/// caller-owned transaction. Deferred cross-row constraints are forced before
/// returning, so callers never receive a false success for an incomplete set.
pub(crate) async fn persist_relationship_projection(
    transaction: &mut Transaction<'_, Postgres>,
    projection: SealedRelationshipProjection,
) -> Result<(), RelationshipRepositoryError> {
    let (allocation_id, projection) = projection.into_parts();
    validate_relationship_projection_for_insert(&projection)?;
    let projection_id = parse_projection_id(&projection.projection_id)?;
    insert_snapshot(
        transaction,
        projection_id,
        allocation_id,
        projection.projection_revision,
        projection.operation_scope,
        &projection.canonical_did_set_bytes,
        &projection.canonical_did_set_sha256,
        &projection.scope_digest,
        &projection.appview_base,
        &projection.configuration_fingerprint,
        &projection.aggregate_evidence_bytes,
        &projection.aggregate_evidence_sha256,
        projection.source_call_count,
        projection.evidence_kind,
        projection.started_at,
        projection.completed_at,
    )
    .await?;
    insert_declarations(transaction, projection_id, &projection.declarations).await?;
    insert_relationships(transaction, projection_id, &projection.relationships).await?;
    force_projection_constraints(transaction).await
}

/// Insert a sealed traffic projection and every graph evidence row into the
/// caller-owned transaction.
pub(crate) async fn persist_traffic_projection(
    transaction: &mut Transaction<'_, Postgres>,
    projection: SealedTrafficProjection,
) -> Result<(), RelationshipRepositoryError> {
    let (allocation_id, projection) = projection.into_parts();
    validate_traffic_projection_for_insert(&projection)?;
    let projection_id = parse_projection_id(&projection.projection_id)?;
    insert_snapshot(
        transaction,
        projection_id,
        allocation_id,
        projection.projection_revision,
        projection.operation_scope,
        &projection.canonical_did_set_bytes,
        &projection.canonical_did_set_sha256,
        &projection.scope_digest,
        &projection.appview_base,
        &projection.configuration_fingerprint,
        &projection.aggregate_evidence_bytes,
        &projection.aggregate_evidence_sha256,
        projection.source_call_count,
        projection.evidence_kind,
        projection.started_at,
        projection.completed_at,
    )
    .await?;
    insert_relationships(transaction, projection_id, &projection.relationships).await?;
    force_projection_constraints(transaction).await
}

/// Mint the post-lock decision clock from one exact relationship scope. The
/// scope witness is consumed, the PostgreSQL transaction identity is checked,
/// and `clock_timestamp()` is sampled only after the caller's business locks.
#[expect(
    dead_code,
    reason = "relationship staged protocol or integration-harness API"
)]
pub(crate) async fn observe_locked_relationship_decision(
    transaction: &mut Transaction<'_, Postgres>,
    locked_scope: LockedRelationshipFallbackScope,
) -> Result<LockedRelationshipDecisionGuard, RelationshipRepositoryError> {
    let (
        transaction_id,
        operation_scope,
        scope,
        authenticated_actor_digest,
        durable_read_set_digest,
    ) = locked_scope.into_parts();
    require_witness_transaction(transaction, &transaction_id).await?;
    let observed_at = observe_post_lock_time(transaction).await?;
    let decision = TrustedRelationshipDecisionInstant::from_locked_relationship_scope(
        transaction_id.clone(),
        operation_scope,
        scope.clone(),
        authenticated_actor_digest,
        durable_read_set_digest,
        observed_at,
    )
    .ok_or(RelationshipRepositoryError::InvalidProjection)?;
    Ok(LockedRelationshipDecisionGuard {
        transaction_id,
        operation_scope,
        scope,
        authenticated_actor_digest,
        durable_read_set_digest,
        decision,
    })
}

/// Traffic equivalent of `observe_locked_relationship_decision`.
pub(crate) async fn observe_locked_traffic_decision(
    transaction: &mut Transaction<'_, Postgres>,
    locked_scope: LockedTrafficFallbackScope,
) -> Result<LockedTrafficDecisionGuard, RelationshipRepositoryError> {
    let (transaction_id, scope, authenticated_actor_digest, durable_read_set_digest) =
        locked_scope.into_parts();
    require_witness_transaction(transaction, &transaction_id).await?;
    let observed_at = observe_post_lock_time(transaction).await?;
    let decision = TrustedRelationshipDecisionInstant::from_locked_traffic_scope(
        transaction_id.clone(),
        scope.clone(),
        authenticated_actor_digest,
        durable_read_set_digest,
        observed_at,
    )
    .ok_or(RelationshipRepositoryError::InvalidProjection)?;
    Ok(LockedTrafficDecisionGuard {
        transaction_id,
        scope,
        authenticated_actor_digest,
        durable_read_set_digest,
        decision,
    })
}

/// Load only persisted fallback evidence for one exact operation and structural
/// scope. The snapshot and child rows are read with `FOR SHARE` in the
/// caller-owned business transaction; this function never performs outbound
/// HTTPS calls. Returns `Ok(None)` when no fresh (<= 60s) fallback snapshot
/// exists for the locked scope.
pub(crate) async fn load_fallback_relationship_projection<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    locked_scope: LockedRelationshipFallbackScope,
    authority: &RelationshipAuthority<T>,
) -> Result<
    Option<(RelationshipProjection, LockedRelationshipDecisionGuard)>,
    RelationshipRepositoryError,
> {
    load_fallback_relationship_projection_with_min_revision(
        transaction,
        locked_scope,
        authority,
        None,
    )
    .await
}

async fn load_fallback_relationship_projection_with_min_revision<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    locked_scope: LockedRelationshipFallbackScope,
    authority: &RelationshipAuthority<T>,
    min_projection_revision: Option<i64>,
) -> Result<
    Option<(RelationshipProjection, LockedRelationshipDecisionGuard)>,
    RelationshipRepositoryError,
> {
    let (
        transaction_id,
        operation_scope,
        scope,
        authenticated_actor_digest,
        durable_read_set_digest,
    ) = locked_scope.into_parts();
    require_witness_transaction(transaction, &transaction_id).await?;
    if durable_read_set_digest == [0; 32] {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let scope_digest = relationship_scope_digest(&scope);
    let fingerprint = fixed_configuration_fingerprint()?;
    let Some(snapshot) = lock_fallback_snapshot(
        transaction,
        operation_scope.as_persisted_str(),
        &scope_digest,
        &fingerprint,
    )
    .await?
    else {
        return Ok(None);
    };
    if let Some(min_revision) = min_projection_revision {
        if snapshot.projection_revision < min_revision {
            return Ok(None);
        }
    }
    // Child rows may be contended. Judge freshness after the last lock.
    let (declarations, relationships) =
        lock_projection_children(transaction, snapshot.projection_id).await?;
    let observed_at = observe_post_lock_time(transaction).await?;
    if observed_at < snapshot.completed_at {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    if observed_at - snapshot.completed_at > TimeDelta::seconds(60) {
        return Ok(None);
    }
    let decision = TrustedRelationshipDecisionInstant::from_locked_relationship_scope(
        transaction_id.clone(),
        operation_scope,
        scope.clone(),
        authenticated_actor_digest,
        durable_read_set_digest,
        observed_at,
    )
    .ok_or(RelationshipRepositoryError::InvalidProjection)?;
    let values = relationship_values(snapshot, scope.clone(), declarations, relationships)?;
    let load_guard = relationship_load_guard(operation_scope, scope.clone());
    hydrate_persisted_fallback_relationship_projection(values, load_guard, authority, &decision)
        .map(|projection| {
            Some((
                projection,
                LockedRelationshipDecisionGuard {
                    transaction_id,
                    operation_scope,
                    scope,
                    authenticated_actor_digest,
                    durable_read_set_digest,
                    decision,
                },
            ))
        })
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)
}

/// Traffic equivalent of `load_fallback_relationship_projection`. Cache-only:
/// reads only persisted fallback snapshots without outbound HTTPS calls.
pub(crate) async fn load_fallback_traffic_projection<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    locked_scope: LockedTrafficFallbackScope,
    authority: &RelationshipAuthority<T>,
) -> Result<Option<(TrafficProjection, LockedTrafficDecisionGuard)>, RelationshipRepositoryError> {
    let (transaction_id, scope, authenticated_actor_digest, durable_read_set_digest) =
        locked_scope.into_parts();
    require_witness_transaction(transaction, &transaction_id).await?;
    if durable_read_set_digest == [0; 32] {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let scope_digest = traffic_scope_digest(&scope);
    let fingerprint = fixed_configuration_fingerprint()?;
    let Some(snapshot) = lock_fallback_snapshot(
        transaction,
        ProjectionOperationScope::Traffic.as_persisted_str(),
        &scope_digest,
        &fingerprint,
    )
    .await?
    else {
        return Ok(None);
    };
    // Child rows may be contended. Judge freshness after the last lock.
    let (declarations, relationships) =
        lock_projection_children(transaction, snapshot.projection_id).await?;
    let observed_at = observe_post_lock_time(transaction).await?;
    if observed_at < snapshot.completed_at {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    if observed_at - snapshot.completed_at > TimeDelta::seconds(60) {
        return Ok(None);
    }
    if !declarations.is_empty() {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let decision = TrustedRelationshipDecisionInstant::from_locked_traffic_scope(
        transaction_id.clone(),
        scope.clone(),
        authenticated_actor_digest,
        durable_read_set_digest,
        observed_at,
    )
    .ok_or(RelationshipRepositoryError::InvalidProjection)?;
    let values = traffic_values(snapshot, scope.clone(), relationships)?;
    let load_guard = traffic_load_guard(scope.clone());
    hydrate_persisted_fallback_traffic_projection(values, load_guard, authority, &decision)
        .map(|projection| {
            Some((
                projection,
                LockedTrafficDecisionGuard {
                    transaction_id,
                    scope,
                    authenticated_actor_digest,
                    durable_read_set_digest,
                    decision,
                },
            ))
        })
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)
}

fn consume_resealed_relationship_projection<T: PublicTransport>(
    projection: &RelationshipProjection,
    decision_guard: &LockedRelationshipDecisionGuard,
    current_scope: LockedRelationshipFallbackScope,
    expected_scope: &ProjectionScope,
    authority: &RelationshipAuthority<T>,
    quota_would_exceed: bool,
) -> Result<(), RelationshipConsumptionError> {
    if decision_guard.transaction_id != current_scope.transaction_id
        || decision_guard.operation_scope != current_scope.operation_scope
        || decision_guard.scope != current_scope.scope
        || decision_guard.authenticated_actor_digest != current_scope.authenticated_actor_digest
        || decision_guard.durable_read_set_digest != current_scope.durable_read_set_digest
        || &current_scope.scope != expected_scope
        || !decision_guard
            .decision
            .relationship_scope_matches(current_scope.operation_scope, &current_scope.scope)
    {
        return Err(RelationshipConsumptionError::InvalidWitness);
    }
    match &current_scope.scope {
        ProjectionScope::Admission(request) => consume_admission_projection(
            projection,
            current_scope.operation_scope,
            request,
            authority,
            &decision_guard.decision,
            quota_would_exceed,
        ),
        ProjectionScope::BlockOnly(scope) => consume_block_projection(
            projection,
            current_scope.operation_scope,
            &scope.members,
            authority,
            &decision_guard.decision,
        ),
    }
    .map_err(|_| RelationshipConsumptionError::PolicyDenied)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn consume_locked_creation_projection<T: PublicTransport>(
    projection: &RelationshipProjection,
    decision_guard: &LockedRelationshipDecisionGuard,
    head: &LockedConversationHeadGuard,
    quota: &LockedInvitationQuotaGuard,
    direct_lookup: Option<&LockedDirectConversationLookupGuard>,
    registration: &LockedRegistrationProjection,
    expected_request: &AdmissionRequest,
    quota_would_exceed: bool,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipConsumptionError> {
    let current_scope = seal_creation_fallback_scope(
        head,
        quota,
        registration,
        expected_request.operation,
        direct_lookup,
    )
    .map_err(|_| RelationshipConsumptionError::InvalidWitness)?;
    consume_resealed_relationship_projection(
        projection,
        decision_guard,
        current_scope,
        &ProjectionScope::Admission(expected_request.clone()),
        authority,
        quota_would_exceed,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn consume_locked_pending_add_projection<T: PublicTransport>(
    projection: &RelationshipProjection,
    decision_guard: &LockedRelationshipDecisionGuard,
    locked: &LockedConversationStateGuard,
    quota: &LockedInvitationQuotaGuard,
    registration: &LockedRegistrationProjection,
    expected_request: &AdmissionRequest,
    quota_would_exceed: bool,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipConsumptionError> {
    let current_scope = seal_pending_add_fallback_scope(locked, quota, registration)
        .map_err(|_| RelationshipConsumptionError::InvalidWitness)?;
    consume_resealed_relationship_projection(
        projection,
        decision_guard,
        current_scope,
        &ProjectionScope::Admission(expected_request.clone()),
        authority,
        quota_would_exceed,
    )
}

pub(crate) fn consume_locked_acceptance_projection<T: PublicTransport>(
    projection: &RelationshipProjection,
    decision_guard: &LockedRelationshipDecisionGuard,
    locked: &LockedConversationStateGuard,
    registration: &LockedRegistrationProjection,
    expected_request: &AdmissionRequest,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipConsumptionError> {
    let current_scope = seal_acceptance_fallback_scope(locked, registration)
        .map_err(|_| RelationshipConsumptionError::InvalidWitness)?;
    consume_resealed_relationship_projection(
        projection,
        decision_guard,
        current_scope,
        &ProjectionScope::Admission(expected_request.clone()),
        authority,
        false,
    )
}

pub(crate) fn consume_locked_recovery_projection<T: PublicTransport>(
    projection: &RelationshipProjection,
    decision_guard: &LockedRelationshipDecisionGuard,
    locked: &LockedConversationStateGuard,
    registration: &LockedRegistrationProjection,
    operation_scope: ProjectionOperationScope,
    expected_roster: &[String],
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipConsumptionError> {
    let current_scope = seal_recovery_fallback_scope(locked, registration, operation_scope)
        .map_err(|_| RelationshipConsumptionError::InvalidWitness)?;
    consume_resealed_relationship_projection(
        projection,
        decision_guard,
        current_scope,
        &ProjectionScope::BlockOnly(
            plan_block_only_graph(expected_roster)
                .map_err(|_| RelationshipConsumptionError::InvalidWitness)?
                .scope,
        ),
        authority,
        false,
    )
}

#[expect(
    dead_code,
    reason = "relationship staged protocol or integration-harness API"
)]
pub(crate) fn consume_locked_traffic_projection<T: PublicTransport>(
    projection: &TrafficProjection,
    decision_guard: &LockedTrafficDecisionGuard,
    locked: &LockedConversationStateGuard,
    registration: &LockedRegistrationProjection,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipConsumptionError> {
    let current_scope = seal_traffic_fallback_scope(locked, registration)
        .map_err(|_| RelationshipConsumptionError::InvalidWitness)?;
    if decision_guard.transaction_id != current_scope.transaction_id
        || decision_guard.scope != current_scope.scope
        || decision_guard.authenticated_actor_digest != current_scope.authenticated_actor_digest
        || decision_guard.durable_read_set_digest != current_scope.durable_read_set_digest
        || !decision_guard
            .decision
            .traffic_scope_matches(&current_scope.scope)
    {
        return Err(RelationshipConsumptionError::InvalidWitness);
    }
    consume_traffic_projection(projection, authority, &decision_guard.decision)
        .map_err(|_| RelationshipConsumptionError::PolicyDenied)
}

/// Minimal locked participant-scope sealer for hot-path traffic checks (sends
/// and typing) where the caller already holds the `FOR UPDATE` lock on
/// `chat.conversations`. Reads only active participants from `chat.participants`
/// instead of hydrating full MLS public state, leaves, intervals, and work items.
pub(crate) async fn seal_minimal_traffic_fallback_scope(
    transaction: &mut Transaction<'_, Postgres>,
    conversation_id: Uuid,
    actor_did: &str,
    authenticated_actor_digest: [u8; 32],
    locked_head_digest: [u8; 32],
) -> Result<LockedTrafficFallbackScope, RelationshipRepositoryError> {
    if authenticated_actor_digest == [0; 32] || locked_head_digest == [0; 32] {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;
    let mut roster: Vec<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.participants \
          WHERE conversation_id = $1 AND current_membership AND status = 'active'",
    )
    .bind(conversation_id)
    .fetch_all(&mut **transaction)
    .await?;
    roster.sort();
    if roster.is_empty()
        || roster.windows(2).any(|pair| pair[0] == pair[1])
        || !roster.iter().any(|did| did == actor_did)
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let scope = TrafficGraphScope {
        actor: actor_did.to_owned(),
        members: roster,
    };
    let durable_read_set_digest = locked_scope_witness_digest(
        b"traffic-minimal",
        &transaction_id,
        &traffic_scope_digest(&scope),
        &[&locked_head_digest, &authenticated_actor_digest],
    );
    LockedTrafficFallbackScope::from_locked_read_set(
        transaction_id,
        scope,
        authenticated_actor_digest,
        durable_read_set_digest,
    )
}

/// Consume a loaded traffic projection against a resealed minimal traffic scope
/// witness within the same locked PostgreSQL transaction.
pub(crate) fn consume_resealed_traffic_projection<T: PublicTransport>(
    projection: &TrafficProjection,
    decision_guard: &LockedTrafficDecisionGuard,
    current_scope: LockedTrafficFallbackScope,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipConsumptionError> {
    if decision_guard.transaction_id != current_scope.transaction_id
        || decision_guard.scope != current_scope.scope
        || decision_guard.authenticated_actor_digest != current_scope.authenticated_actor_digest
        || decision_guard.durable_read_set_digest != current_scope.durable_read_set_digest
        || !decision_guard
            .decision
            .traffic_scope_matches(&current_scope.scope)
    {
        return Err(RelationshipConsumptionError::InvalidWitness);
    }
    consume_traffic_projection(projection, authority, &decision_guard.decision)
        .map_err(|_| RelationshipConsumptionError::PolicyDenied)
}

async fn require_witness_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    expected_transaction_id: &str,
) -> Result<(), RelationshipRepositoryError> {
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;
    if transaction_id != expected_transaction_id {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(())
}

async fn observe_post_lock_time(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<DateTime<Utc>, RelationshipRepositoryError> {
    if crate::sim_hooks::is_deterministic_clock_active() {
        return Ok(crate::sim_hooks::current_utc());
    }
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **transaction)
        .await?)
}

#[allow(clippy::too_many_arguments)]
async fn insert_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    projection_id: Uuid,
    projection_allocation_id: Uuid,
    projection_revision: u64,
    operation_scope: ProjectionOperationScope,
    canonical_did_set_bytes: &[u8],
    canonical_did_set_sha256: &[u8; 32],
    scope_digest: &[u8; 32],
    appview_base: &str,
    configuration_fingerprint: &[u8; 32],
    aggregate_evidence_bytes: &[u8],
    aggregate_evidence_sha256: &[u8; 32],
    source_call_count: u64,
    evidence_kind: EvidenceKind,
    started_at: DateTime<Utc>,
    completed_at: DateTime<Utc>,
) -> Result<(), RelationshipRepositoryError> {
    sqlx::query(
        r#"
        INSERT INTO chat.relationship_projection_snapshots (
            projection_id, projection_allocation_id, projection_revision, operation_scope,
            canonical_did_set_bytes, canonical_did_set_sha256, scope_digest,
            appview_base, configuration_fingerprint, aggregate_evidence_bytes,
            aggregate_evidence_sha256, source_call_count, evidence_kind,
            started_at, completed_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
        "#,
    )
    .bind(projection_id)
    .bind(projection_allocation_id)
    .bind(to_i64(projection_revision)?)
    .bind(operation_scope.as_persisted_str())
    .bind(canonical_did_set_bytes)
    .bind(canonical_did_set_sha256.as_slice())
    .bind(scope_digest.as_slice())
    .bind(appview_base)
    .bind(configuration_fingerprint.as_slice())
    .bind(aggregate_evidence_bytes)
    .bind(aggregate_evidence_sha256.as_slice())
    .bind(to_i64(source_call_count)?)
    .bind(evidence_kind.as_persisted_str())
    .bind(started_at)
    .bind(completed_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn insert_declarations(
    transaction: &mut Transaction<'_, Postgres>,
    projection_id: Uuid,
    declarations: &[PersistedDeclarationEvidence],
) -> Result<(), RelationshipRepositoryError> {
    for chunk in declarations.chunks(INSERT_CHUNK_ROWS) {
        let mut query = QueryBuilder::<Postgres>::new(
            r#"
            INSERT INTO chat.relationship_projection_declarations (
                projection_id, recipient_did, resolved_pds_origin, service_id,
                fetch_revision, did_request_digest, did_document_digest,
                record_request_digest, record_response_digest, record_cid,
                record_evidence_kind, incoming_policy, allow_group_invites,
                resolved_group_policy, evidence_kind, fetched_at
            )
            "#,
        );
        query.push_values(chunk, |mut values, row| {
            values
                .push_bind(projection_id)
                .push_bind(&row.recipient)
                .push_bind(&row.resolved_pds_origin)
                .push_bind(&row.service_id)
                .push_bind(i64::try_from(row.fetch_revision).expect("prevalidated revision"))
                .push_bind(row.did_request_digest.as_slice())
                .push_bind(row.did_document_digest.as_slice())
                .push_bind(row.record_request_digest.as_slice())
                .push_bind(row.record_response_digest.as_slice())
                .push_bind(row.cid.as_deref())
                .push_bind(row.record_evidence_kind.as_persisted_str())
                .push_bind(row.incoming.as_str())
                .push_bind(row.allow_group_invites.map(IncomingPolicy::as_str))
                .push_bind(row.resolved_group_policy.as_str())
                .push_bind(row.evidence_kind.as_persisted_str())
                .push_bind(row.fetched_at);
        });
        query.build().execute(&mut **transaction).await?;
    }
    Ok(())
}

async fn insert_relationships(
    transaction: &mut Transaction<'_, Postgres>,
    projection_id: Uuid,
    relationships: &[PersistedGraphRelationshipEvidence],
) -> Result<(), RelationshipRepositoryError> {
    for chunk in relationships.chunks(INSERT_CHUNK_ROWS) {
        let mut query = QueryBuilder::<Postgres>::new(
            r#"
            INSERT INTO chat.relationship_projection_relationships (
                projection_id, actor_did, other_did, blocking, blocked_by,
                blocking_by_list, blocked_by_list, following, followed_by,
                batch_ordinal, fetch_revision, request_digest, response_digest,
                evidence_kind, fetched_at
            )
            "#,
        );
        query.push_values(chunk, |mut values, row| {
            values
                .push_bind(projection_id)
                .push_bind(&row.actor)
                .push_bind(&row.target)
                .push_bind(row.blocking)
                .push_bind(row.blocked_by)
                .push_bind(row.blocking_by_list)
                .push_bind(row.blocked_by_list)
                .push_bind(row.following)
                .push_bind(row.followed_by)
                .push_bind(i64::from(row.batch_ordinal))
                .push_bind(i64::try_from(row.fetch_revision).expect("prevalidated revision"))
                .push_bind(row.request_digest.as_slice())
                .push_bind(row.response_digest.as_slice())
                .push_bind(row.evidence_kind.as_persisted_str())
                .push_bind(row.fetched_at);
        });
        query.build().execute(&mut **transaction).await?;
    }
    Ok(())
}

async fn force_projection_constraints(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<(), RelationshipRepositoryError> {
    sqlx::query(
        r#"
        SET CONSTRAINTS
            chat.relationship_projection_snapshots_complete_deferred,
            chat.relationship_projection_relationships_complete_deferred,
            chat.relationship_projection_declarations_complete_deferred
        IMMEDIATE
        "#,
    )
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        r#"
        SET CONSTRAINTS
            chat.relationship_projection_snapshots_complete_deferred,
            chat.relationship_projection_relationships_complete_deferred,
            chat.relationship_projection_declarations_complete_deferred
        DEFERRED
        "#,
    )
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn lock_fallback_snapshot(
    transaction: &mut Transaction<'_, Postgres>,
    operation_scope: &str,
    scope_digest: &[u8; 32],
    configuration_fingerprint: &[u8; 32],
) -> Result<Option<SnapshotRow>, RelationshipRepositoryError> {
    Ok(sqlx::query_as::<_, SnapshotRow>(
        r#"
        SELECT projection_id, projection_revision, operation_scope,
               canonical_did_set_bytes, canonical_did_set_sha256, scope_digest,
               appview_base, configuration_fingerprint, aggregate_evidence_bytes,
               aggregate_evidence_sha256, source_call_count, evidence_kind,
               started_at, completed_at
          FROM chat.relationship_projection_snapshots
         WHERE operation_scope = $1
           AND scope_digest = $2
           AND evidence_kind = 'fallback'
           AND configuration_fingerprint = $3
         ORDER BY completed_at DESC, projection_revision DESC
         LIMIT 1
         FOR SHARE
        "#,
    )
    .bind(operation_scope)
    .bind(scope_digest.as_slice())
    .bind(configuration_fingerprint.as_slice())
    .fetch_optional(&mut **transaction)
    .await?)
}

async fn lock_projection_children(
    transaction: &mut Transaction<'_, Postgres>,
    projection_id: Uuid,
) -> Result<(Vec<DeclarationRow>, Vec<RelationshipRow>), RelationshipRepositoryError> {
    let declarations = sqlx::query_as::<_, DeclarationRow>(
        r#"
        SELECT projection_id, recipient_did, resolved_pds_origin, service_id,
               fetch_revision, did_request_digest, did_document_digest,
               record_request_digest, record_response_digest, record_cid,
               record_evidence_kind, incoming_policy, allow_group_invites,
               resolved_group_policy, evidence_kind, fetched_at
          FROM chat.relationship_projection_declarations
         WHERE projection_id = $1
         FOR SHARE
        "#,
    )
    .bind(projection_id)
    .fetch_all(&mut **transaction)
    .await?;
    let relationships = sqlx::query_as::<_, RelationshipRow>(
        r#"
        SELECT projection_id, actor_did, other_did, blocking, blocked_by,
               blocking_by_list, blocked_by_list, following, followed_by,
               batch_ordinal, fetch_revision, request_digest, response_digest,
               evidence_kind, fetched_at
          FROM chat.relationship_projection_relationships
         WHERE projection_id = $1
         FOR SHARE
        "#,
    )
    .bind(projection_id)
    .fetch_all(&mut **transaction)
    .await?;
    Ok((declarations, relationships))
}

fn relationship_values(
    snapshot: SnapshotRow,
    scope: ProjectionScope,
    declarations: Vec<DeclarationRow>,
    relationships: Vec<RelationshipRow>,
) -> Result<PersistedRelationshipProjection, RelationshipRepositoryError> {
    let mut declarations = declarations
        .into_iter()
        .map(declaration_value)
        .collect::<Result<Vec<_>, _>>()?;
    declarations.sort_by(|left, right| left.recipient.cmp(&right.recipient));
    let mut relationships = relationships
        .into_iter()
        .map(relationship_value)
        .collect::<Result<Vec<_>, _>>()?;
    sort_relationship_values(&mut relationships);
    Ok(PersistedRelationshipProjection {
        projection_id: snapshot.projection_id.to_string(),
        operation_scope: ProjectionOperationScope::from_persisted_str(&snapshot.operation_scope)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
        scope,
        scope_digest: bytes_32(snapshot.scope_digest)?,
        canonical_did_set_bytes: snapshot.canonical_did_set_bytes,
        canonical_did_set_sha256: bytes_32(snapshot.canonical_did_set_sha256)?,
        appview_base: snapshot.appview_base,
        configuration_fingerprint: bytes_32(snapshot.configuration_fingerprint)?,
        projection_revision: from_i64(snapshot.projection_revision)?,
        source_call_count: from_nonnegative_i64(snapshot.source_call_count)?,
        started_at: snapshot.started_at,
        completed_at: snapshot.completed_at,
        evidence_kind: EvidenceKind::from_persisted_str(&snapshot.evidence_kind)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
        declarations,
        relationships,
        aggregate_evidence_bytes: snapshot.aggregate_evidence_bytes,
        aggregate_evidence_sha256: bytes_32(snapshot.aggregate_evidence_sha256)?,
    })
}

fn traffic_values(
    snapshot: SnapshotRow,
    scope: TrafficGraphScope,
    relationships: Vec<RelationshipRow>,
) -> Result<PersistedTrafficProjection, RelationshipRepositoryError> {
    let mut relationships = relationships
        .into_iter()
        .map(relationship_value)
        .collect::<Result<Vec<_>, _>>()?;
    sort_relationship_values(&mut relationships);
    Ok(PersistedTrafficProjection {
        projection_id: snapshot.projection_id.to_string(),
        operation_scope: ProjectionOperationScope::from_persisted_str(&snapshot.operation_scope)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
        scope,
        scope_digest: bytes_32(snapshot.scope_digest)?,
        canonical_did_set_bytes: snapshot.canonical_did_set_bytes,
        canonical_did_set_sha256: bytes_32(snapshot.canonical_did_set_sha256)?,
        appview_base: snapshot.appview_base,
        configuration_fingerprint: bytes_32(snapshot.configuration_fingerprint)?,
        projection_revision: from_i64(snapshot.projection_revision)?,
        source_call_count: from_nonnegative_i64(snapshot.source_call_count)?,
        started_at: snapshot.started_at,
        completed_at: snapshot.completed_at,
        evidence_kind: EvidenceKind::from_persisted_str(&snapshot.evidence_kind)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
        relationships,
        aggregate_evidence_bytes: snapshot.aggregate_evidence_bytes,
        aggregate_evidence_sha256: bytes_32(snapshot.aggregate_evidence_sha256)?,
    })
}

fn declaration_value(
    row: DeclarationRow,
) -> Result<PersistedDeclarationEvidence, RelationshipRepositoryError> {
    Ok(PersistedDeclarationEvidence {
        projection_id: row.projection_id.to_string(),
        recipient: row.recipient_did,
        incoming: incoming_policy(&row.incoming_policy)?,
        allow_group_invites: row
            .allow_group_invites
            .as_deref()
            .map(incoming_policy)
            .transpose()?,
        resolved_group_policy: incoming_policy(&row.resolved_group_policy)?,
        record_evidence_kind: DeclarationRecordEvidenceKind::from_persisted_str(
            &row.record_evidence_kind,
        )
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
        cid: row.record_cid,
        service_id: row.service_id,
        resolved_pds_origin: row.resolved_pds_origin,
        did_request_digest: bytes_32(row.did_request_digest)?,
        did_document_digest: bytes_32(row.did_document_digest)?,
        record_request_digest: bytes_32(row.record_request_digest)?,
        record_response_digest: bytes_32(row.record_response_digest)?,
        fetch_revision: from_i64(row.fetch_revision)?,
        fetched_at: row.fetched_at,
        evidence_kind: EvidenceKind::from_persisted_str(&row.evidence_kind)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
    })
}

fn relationship_value(
    row: RelationshipRow,
) -> Result<PersistedGraphRelationshipEvidence, RelationshipRepositoryError> {
    Ok(PersistedGraphRelationshipEvidence {
        projection_id: row.projection_id.to_string(),
        actor: row.actor_did,
        target: row.other_did,
        batch_ordinal: u16::try_from(row.batch_ordinal)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
        following: row.following,
        followed_by: row.followed_by,
        blocking: row.blocking,
        blocked_by: row.blocked_by,
        blocking_by_list: row.blocking_by_list,
        blocked_by_list: row.blocked_by_list,
        request_digest: bytes_32(row.request_digest)?,
        response_digest: bytes_32(row.response_digest)?,
        fetch_revision: from_i64(row.fetch_revision)?,
        fetched_at: row.fetched_at,
        evidence_kind: EvidenceKind::from_persisted_str(&row.evidence_kind)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?,
    })
}

fn sort_relationship_values(values: &mut [PersistedGraphRelationshipEvidence]) {
    values.sort_by(|left, right| {
        (
            left.fetch_revision,
            left.batch_ordinal,
            &left.actor,
            &left.target,
        )
            .cmp(&(
                right.fetch_revision,
                right.batch_ordinal,
                &right.actor,
                &right.target,
            ))
    });
}

fn validate_relationship_projection_for_insert(
    projection: &PersistedRelationshipProjection,
) -> Result<(), RelationshipRepositoryError> {
    validate_snapshot_for_insert(
        &projection.projection_id,
        projection.projection_revision,
        projection.operation_scope,
        &projection.scope_digest,
        &relationship_scope_digest(&projection.scope),
        relationship_scope_dids(&projection.scope),
        &projection.canonical_did_set_bytes,
        &projection.canonical_did_set_sha256,
        &projection.appview_base,
        &projection.configuration_fingerprint,
        &projection.aggregate_evidence_bytes,
        &projection.aggregate_evidence_sha256,
        projection.source_call_count,
        projection.evidence_kind,
        projection.started_at,
        projection.completed_at,
    )?;
    if !relationship_operation_matches_scope(projection.operation_scope, &projection.scope) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    validate_children(
        &projection.projection_id,
        projection.projection_revision,
        projection.evidence_kind,
        projection.source_call_count,
        &projection.declarations,
        &projection.relationships,
    )
}

fn validate_traffic_projection_for_insert(
    projection: &PersistedTrafficProjection,
) -> Result<(), RelationshipRepositoryError> {
    validate_snapshot_for_insert(
        &projection.projection_id,
        projection.projection_revision,
        projection.operation_scope,
        &projection.scope_digest,
        &traffic_scope_digest(&projection.scope),
        &projection.scope.members,
        &projection.canonical_did_set_bytes,
        &projection.canonical_did_set_sha256,
        &projection.appview_base,
        &projection.configuration_fingerprint,
        &projection.aggregate_evidence_bytes,
        &projection.aggregate_evidence_sha256,
        projection.source_call_count,
        projection.evidence_kind,
        projection.started_at,
        projection.completed_at,
    )?;
    if projection.operation_scope != ProjectionOperationScope::Traffic {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    validate_children(
        &projection.projection_id,
        projection.projection_revision,
        projection.evidence_kind,
        projection.source_call_count,
        &[],
        &projection.relationships,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_snapshot_for_insert(
    projection_id: &str,
    projection_revision: u64,
    _operation_scope: ProjectionOperationScope,
    stored_scope_digest: &[u8; 32],
    expected_scope_digest: &[u8; 32],
    scope_dids: &[String],
    canonical_did_set_bytes: &[u8],
    canonical_did_set_sha256: &[u8; 32],
    appview_base: &str,
    configuration_fingerprint: &[u8; 32],
    aggregate_evidence_bytes: &[u8],
    aggregate_evidence_sha256: &[u8; 32],
    source_call_count: u64,
    _evidence_kind: EvidenceKind,
    started_at: DateTime<Utc>,
    completed_at: DateTime<Utc>,
) -> Result<(), RelationshipRepositoryError> {
    parse_projection_id(projection_id)?;
    let fixed = fixed_production_relationship_policy_config()
        .map_err(RelationshipRepositoryError::InvalidAuthorityConfiguration)?;
    if !(1..=MAX_PROTOCOL_INTEGER).contains(&projection_revision)
        || source_call_count > MAX_PROTOCOL_INTEGER
        || stored_scope_digest != expected_scope_digest
        || canonical_did_set_bytes
            != encode_canonical_did_set(scope_dids)
                .as_deref()
                .unwrap_or(&[])
        || sha256(canonical_did_set_bytes) != *canonical_did_set_sha256
        || aggregate_evidence_bytes.is_empty()
        || sha256(aggregate_evidence_bytes) != *aggregate_evidence_sha256
        || appview_base != fixed.appview_origin().as_str()
        || configuration_fingerprint != &fixed.fingerprint()
        || completed_at < started_at
        || completed_at - started_at > chrono::TimeDelta::seconds(30)
        || !started_at.timestamp_subsec_nanos().is_multiple_of(1_000)
        || !completed_at.timestamp_subsec_nanos().is_multiple_of(1_000)
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(())
}

fn validate_children(
    projection_id: &str,
    projection_revision: u64,
    evidence_kind: EvidenceKind,
    source_call_count: u64,
    declarations: &[PersistedDeclarationEvidence],
    relationships: &[PersistedGraphRelationshipEvidence],
) -> Result<(), RelationshipRepositoryError> {
    let mut declaration_revisions = BTreeSet::new();
    for row in declarations {
        if row.projection_id != projection_id
            || row.evidence_kind != evidence_kind
            || row.fetch_revision == projection_revision
            || !(1..=MAX_PROTOCOL_INTEGER).contains(&row.fetch_revision)
            || !declaration_revisions.insert(row.fetch_revision)
        {
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
    }
    let mut graph_revisions = BTreeSet::new();
    for row in relationships {
        if row.projection_id != projection_id
            || row.evidence_kind != evidence_kind
            || row.fetch_revision == projection_revision
            || !(1..=MAX_PROTOCOL_INTEGER).contains(&row.fetch_revision)
            || declaration_revisions.contains(&row.fetch_revision)
        {
            return Err(RelationshipRepositoryError::InvalidProjection);
        }
        graph_revisions.insert(row.fetch_revision);
    }
    let expected_calls = declarations
        .len()
        .checked_mul(2)
        .and_then(|count| count.checked_add(graph_revisions.len()))
        .and_then(|count| u64::try_from(count).ok())
        .ok_or(RelationshipRepositoryError::InvalidProjection)?;
    if source_call_count != expected_calls {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(())
}

fn fixed_configuration_fingerprint() -> Result<[u8; 32], RelationshipRepositoryError> {
    fixed_production_relationship_policy_config()
        .map(|config| config.fingerprint())
        .map_err(RelationshipRepositoryError::InvalidAuthorityConfiguration)
}

fn parse_projection_id(value: &str) -> Result<Uuid, RelationshipRepositoryError> {
    let parsed =
        Uuid::parse_str(value).map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
    if parsed.to_string() != value
        || parsed.get_variant() != Variant::RFC4122
        || parsed.get_version() != Some(Version::Random)
    {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    Ok(parsed)
}

fn to_i64(value: u64) -> Result<i64, RelationshipRepositoryError> {
    i64::try_from(value).map_err(|_| RelationshipRepositoryError::InvalidProjection)
}

fn from_i64(value: i64) -> Result<u64, RelationshipRepositoryError> {
    u64::try_from(value)
        .ok()
        .filter(|value| (1..=MAX_PROTOCOL_INTEGER).contains(value))
        .ok_or(RelationshipRepositoryError::InvalidProjection)
}

fn from_nonnegative_i64(value: i64) -> Result<u64, RelationshipRepositoryError> {
    u64::try_from(value)
        .ok()
        .filter(|value| *value <= MAX_PROTOCOL_INTEGER)
        .ok_or(RelationshipRepositoryError::InvalidProjection)
}

fn relationship_load_guard(
    operation_scope: ProjectionOperationScope,
    scope: ProjectionScope,
) -> RelationshipProjectionLoadGuard {
    RelationshipProjectionLoadGuard {
        operation_scope,
        scope,
    }
}

fn traffic_load_guard(scope: TrafficGraphScope) -> TrafficProjectionLoadGuard {
    TrafficProjectionLoadGuard { scope }
}

fn bytes_32(value: Vec<u8>) -> Result<[u8; 32], RelationshipRepositoryError> {
    value
        .try_into()
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)
}

fn incoming_policy(value: &str) -> Result<IncomingPolicy, RelationshipRepositoryError> {
    match value {
        "all" => Ok(IncomingPolicy::All),
        "none" => Ok(IncomingPolicy::None),
        "following" => Ok(IncomingPolicy::Following),
        _ => Err(RelationshipRepositoryError::InvalidProjection),
    }
}

fn sha256(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

fn hash_len_bytes(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn hash_string_list(hash: &mut Sha256, values: &[String]) {
    hash.update((values.len() as u64).to_be_bytes());
    for value in values {
        hash_len_bytes(hash, value.as_bytes());
    }
}

fn relationship_scope_digest(scope: &ProjectionScope) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CATBIRD-CHAT-RELATIONSHIP-SCOPE\0");
    match scope {
        ProjectionScope::Admission(request) => {
            hash.update([0]);
            hash.update([match request.operation {
                AdmissionOperation::Direct => 0,
                AdmissionOperation::Group => 1,
            }]);
            hash_len_bytes(&mut hash, request.inviter.as_bytes());
            hash_string_list(&mut hash, &request.roster);
            hash_string_list(&mut hash, &request.pending_recipients);
        }
        ProjectionScope::BlockOnly(scope) => {
            hash.update([1]);
            hash_len_bytes(&mut hash, scope.sink.as_bytes());
            hash_string_list(&mut hash, &scope.members);
        }
    }
    hash.finalize().into()
}

fn traffic_scope_digest(scope: &TrafficGraphScope) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CATBIRD-CHAT-RELATIONSHIP-TRAFFIC-SCOPE\0");
    hash_len_bytes(&mut hash, scope.actor.as_bytes());
    hash_string_list(&mut hash, &scope.members);
    hash.finalize().into()
}

fn relationship_scope_dids(scope: &ProjectionScope) -> &[String] {
    match scope {
        ProjectionScope::Admission(request) => &request.roster,
        ProjectionScope::BlockOnly(scope) => &scope.members,
    }
}

fn encode_canonical_did_set(dids: &[String]) -> Option<Vec<u8>> {
    if dids.is_empty() || dids.windows(2).any(|pair| pair[0] >= pair[1]) || dids.len() > 100 {
        return None;
    }
    let mut output = Vec::new();
    output.extend_from_slice(b"CBDID001");
    output.extend_from_slice(&u16::try_from(dids.len()).ok()?.to_be_bytes());
    for did in dids {
        output.extend_from_slice(&u16::try_from(did.len()).ok()?.to_be_bytes());
        output.extend_from_slice(did.as_bytes());
    }
    Some(output)
}

fn relationship_operation_matches_scope(
    operation: ProjectionOperationScope,
    scope: &ProjectionScope,
) -> bool {
    matches!(
        (operation, scope),
        (
            ProjectionOperationScope::DirectRequestPreparation
                | ProjectionOperationScope::Creation
                | ProjectionOperationScope::PendingAdd
                | ProjectionOperationScope::Acceptance,
            ProjectionScope::Admission(_)
        ) | (
            ProjectionOperationScope::DirectRequestAcceptance
                | ProjectionOperationScope::DirectRequestPushEligibility
                | ProjectionOperationScope::RecoveryReservation
                | ProjectionOperationScope::RecoveryFulfillment,
            ProjectionScope::BlockOnly(_)
        )
    )
}

fn canonical_transaction_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && value.as_bytes()[0] != b'0'
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok_and(|value| value > 0)
}

/// Private request-attempt witness comes only from the signed request
/// compositor after its canonical operation and identity prefix are locked.
pub(super) async fn verify_direct_request_policy<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    witness: &super::direct_request_preparation::DirectRequestPolicyWitness,
    authority: &RelationshipAuthority<T>,
    quota_exceeded: bool,
) -> Result<(), RelationshipRepositoryError> {
    let (transaction_id, request, actor_digest, read_set_digest) = witness.parts();
    let scope = ProjectionScope::Admission(request.clone());
    let make_scope = || {
        LockedRelationshipFallbackScope::from_locked_read_set(
            transaction_id.to_owned(),
            ProjectionOperationScope::DirectRequestPreparation,
            scope.clone(),
            actor_digest,
            read_set_digest,
        )
    };
    let (projection, decision) =
        load_fallback_relationship_projection(transaction, make_scope()?, authority)
            .await?
            .ok_or(RelationshipRepositoryError::StaleOrMissingProjection)?;
    consume_resealed_relationship_projection(
        &projection,
        &decision,
        make_scope()?,
        &scope,
        authority,
        quota_exceeded,
    )
    .map_err(|_| RelationshipRepositoryError::InvalidProjection)
}

/// An evaluated denial is a negative decision, not a failure; a decision guard
/// that no longer matches its locked scope leaves the evidence unusable.
fn evaluated_decision(
    consumed: Result<(), RelationshipConsumptionError>,
) -> Result<bool, RelationshipRepositoryError> {
    match consumed {
        Ok(()) => Ok(true),
        Err(RelationshipConsumptionError::PolicyDenied) => Ok(false),
        Err(RelationshipConsumptionError::InvalidWitness) => {
            Err(RelationshipRepositoryError::InvalidProjection)
        }
    }
}

/// Recipient acceptance checks current bilateral blocks without reapplying
/// incoming-request eligibility. The opaque witness carries locked service and
/// device authority; the peer identity comes only from the immutable request.
/// An evaluated block is `Ok(false)`; a source that could not answer now is
/// `Unavailable` and this server's own store failing is `Database`.
pub(super) async fn verify_direct_request_acceptance_policy<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    witness: &super::direct_request_preparation::LockedDirectRequestAcceptance,
    authority: &RelationshipAuthority<T>,
) -> Result<bool, RelationshipRepositoryError> {
    witness
        .require_transaction(transaction)
        .await
        .map_err(|error| match error {
            super::direct_request_preparation::DirectRequestStoreError::Database(error) => {
                RelationshipRepositoryError::Database(error)
            }
            _ => RelationshipRepositoryError::InvalidProjection,
        })?;
    let signed = witness.signed();
    let request_id = Uuid::parse_str(
        signed.body()["requestId"]
            .as_str()
            .ok_or(RelationshipRepositoryError::InvalidProjection)?,
    )
    .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
    let (sender,recipient,publication_digest):(String,String,Vec<u8>)=sqlx::query_as("SELECT actor_did,recipient_did,publication_digest FROM chat.direct_request_publications WHERE request_id=$1")
        .bind(request_id).fetch_one(&mut **transaction).await?;
    if signed.body()["actorDid"].as_str() != Some(recipient.as_str()) {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let mut roster = vec![sender, recipient];
    roster.sort();
    let scope = ProjectionScope::BlockOnly(
        plan_block_only_graph(&roster)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
            .scope,
    );
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;
    let read_digest =
        Sha256::digest([publication_digest.as_slice(), request_id.as_bytes()].concat()).into();
    let make_scope = || {
        LockedRelationshipFallbackScope::from_locked_read_set(
            transaction_id.clone(),
            ProjectionOperationScope::DirectRequestAcceptance,
            scope.clone(),
            *signed.request_digest(),
            read_digest,
        )
    };
    let (projection, decision) =
        load_fallback_relationship_projection(transaction, make_scope()?, authority)
            .await?
            .ok_or(RelationshipRepositoryError::StaleOrMissingProjection)?;
    evaluated_decision(consume_resealed_relationship_projection(
        &projection,
        &decision,
        make_scope()?,
        &scope,
        authority,
        false,
    ))
}

/// Evaluate bilateral block policy for a direct-request wake inside the wake's
/// eligibility transaction using the prefetched persisted projection. Never
/// performs outbound HTTPS calls inside the transaction.
#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "relationship helper exercised by unit or test-support suites"
    )
)]
pub(crate) async fn verify_direct_request_wake_policy<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    sender: &str,
    recipient: &str,
    actor_digest: [u8; 32],
    read_set_digest: [u8; 32],
    authority: &RelationshipAuthority<T>,
) -> Result<bool, RelationshipRepositoryError> {
    verify_direct_request_wake_policy_with_min_revision(
        transaction,
        sender,
        recipient,
        actor_digest,
        read_set_digest,
        None,
        authority,
    )
    .await
}

/// Evaluate bilateral block policy for a direct-request wake, optionally
/// enforcing a minimum `projection_revision` from a fresh live preflight so a
/// 60s cached snapshot cannot mask a newly placed block.
pub(crate) async fn verify_direct_request_wake_policy_with_min_revision<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    sender: &str,
    recipient: &str,
    actor_digest: [u8; 32],
    read_set_digest: [u8; 32],
    min_projection_revision: Option<i64>,
    authority: &RelationshipAuthority<T>,
) -> Result<bool, RelationshipRepositoryError> {
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;
    let mut roster = vec![sender.to_owned(), recipient.to_owned()];
    roster.sort();
    roster.dedup();
    let scope = ProjectionScope::BlockOnly(
        plan_block_only_graph(&roster)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
            .scope,
    );
    let make_scope = || {
        LockedRelationshipFallbackScope::from_locked_read_set(
            transaction_id.clone(),
            ProjectionOperationScope::DirectRequestPushEligibility,
            scope.clone(),
            actor_digest,
            read_set_digest,
        )
    };
    let (projection, decision) = load_fallback_relationship_projection_with_min_revision(
        transaction,
        make_scope()?,
        authority,
        min_projection_revision,
    )
    .await?
    .ok_or(RelationshipRepositoryError::StaleOrMissingProjection)?;
    evaluated_decision(consume_resealed_relationship_projection(
        &projection,
        &decision,
        make_scope()?,
        &scope,
        authority,
        false,
    ))
}

/// A live direct-send check belongs to one signed request. Keep it in memory
/// and consume it once, even when a matching traffic fallback already exists.
pub(crate) struct FederatedSendProjection {
    request_digest: [u8; 32],
    live: TrafficProjection,
}

pub(crate) async fn collect_federated_send_projection<T: PublicTransport>(
    pool: &PgPool,
    actor: &str,
    peer: &str,
    request_digest: [u8; 32],
    authority: &RelationshipAuthority<T>,
) -> Result<FederatedSendProjection, RelationshipRepositoryError> {
    let revision = allocate_ephemeral_live_revision(pool).await?;
    let clock = anchor_projection_clock(pool).await?;
    let live = authority
        .collect_traffic_projection(
            &clock,
            revision,
            actor.to_owned(),
            vec![actor.to_owned(), peer.to_owned()],
        )
        .await?;
    Ok(FederatedSendProjection {
        request_digest,
        live,
    })
}

/// Bind the live result to the locked request, pair and conversation head.
/// A replay that disappeared between the precheck and lock must retry.
pub(crate) async fn verify_federated_send_policy<T: PublicTransport>(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    peer: &str,
    authenticated_request_digest: [u8; 32],
    locked_head_digest: [u8; 32],
    prefetched: Option<FederatedSendProjection>,
    authority: &RelationshipAuthority<T>,
) -> Result<bool, RelationshipRepositoryError> {
    let projection = prefetched.ok_or(RelationshipRepositoryError::StaleOrMissingProjection)?;
    if projection.request_digest != authenticated_request_digest {
        return Err(RelationshipRepositoryError::InvalidProjection);
    }
    let roster = vec![actor.to_owned(), peer.to_owned()];
    let scope = plan_traffic_graph(actor, &roster)
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
        .scope;
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **tx)
        .await?;
    let observed_at = observe_post_lock_time(tx).await?;
    let decision = TrustedRelationshipDecisionInstant::from_locked_traffic_scope(
        transaction_id,
        scope,
        authenticated_request_digest,
        locked_head_digest,
        observed_at,
    )
    .ok_or(RelationshipRepositoryError::InvalidProjection)?;
    match consume_traffic_projection(&projection.live, authority, &decision) {
        Ok(()) => Ok(true),
        Err(super::super::relationship_policy::PolicyDenial::BlockedRelationship) => Ok(false),
        Err(_) => Err(RelationshipRepositoryError::StaleOrMissingProjection),
    }
}

/// Evaluate every-pair block policy for an invite-link redemption or
/// `approvalRequired` join-request approval while the conversation head and
/// current roster are locked. Cache-only inside the transaction (never
/// performs outbound HTTPS calls), and strictly enforces `min_projection_revision`
/// from the caller's fresh preflight so a stale 60s cached snapshot can never
/// downgrade invite-link block enforcement.
pub(crate) async fn verify_invite_link_block_policy<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    mut roster: Vec<String>,
    actor_digest: [u8; 32],
    read_set_digest: [u8; 32],
    min_projection_revision: i64,
    authority: &RelationshipAuthority<T>,
) -> Result<bool, RelationshipRepositoryError> {
    roster.sort();
    roster.dedup();
    if roster.len() < 2 {
        return Ok(true);
    }
    let transaction_id: String = sqlx::query_scalar("SELECT txid_current()::text")
        .fetch_one(&mut **transaction)
        .await?;
    let scope = ProjectionScope::BlockOnly(
        plan_block_only_graph(&roster)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
            .scope,
    );
    let make_scope = || {
        LockedRelationshipFallbackScope::from_locked_read_set(
            transaction_id.clone(),
            ProjectionOperationScope::RecoveryReservation,
            scope.clone(),
            actor_digest,
            read_set_digest,
        )
    };
    let (projection, decision) = load_fallback_relationship_projection_with_min_revision(
        transaction,
        make_scope()?,
        authority,
        Some(min_projection_revision),
    )
    .await?
    .ok_or(RelationshipRepositoryError::StaleOrMissingProjection)?;
    evaluated_decision(consume_resealed_relationship_projection(
        &projection,
        &decision,
        make_scope()?,
        &scope,
        authority,
        false,
    ))
}

// ============================================================================
// Lock-free preflight & singleflight coalescing (outside write transactions)
// ============================================================================

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
struct InFlightPrefetchKey {
    authority_ptr: usize,
    operation_scope: &'static str,
    scope_digest: [u8; 32],
}

/// A possible traffic block travels only in memory. Concurrent senders can
/// share the live evidence, but each must evaluate it under its own locks.
#[derive(Debug, Clone)]
pub(crate) struct PendingTrafficBlock(Arc<TrafficProjection>);

impl PendingTrafficBlock {
    /// A pending block can never authorize a write, even if its evidence
    /// becomes invalid. A changed roster needs a new preflight outside locks.
    pub(crate) async fn under_lock<T: PublicTransport>(
        self,
        tx: &mut Transaction<'_, Postgres>,
        scope: LockedTrafficFallbackScope,
        authority: &RelationshipAuthority<T>,
    ) -> RelationshipRepositoryError {
        let decision = match observe_locked_traffic_decision(tx, scope).await {
            Ok(decision) => decision,
            Err(error) => return error,
        };
        if self.0.scope() != &decision.scope {
            return RelationshipRepositoryError::StaleOrMissingProjection;
        }
        match consume_traffic_projection(&self.0, authority, &decision.decision) {
            Err(super::super::relationship_policy::PolicyDenial::BlockedRelationship) => {
                RelationshipRepositoryError::Blocked
            }
            _ => RelationshipRepositoryError::InvalidProjection,
        }
    }
}

/// A failed lookup must not mask a concurrent accepted replay or conflict.
/// Evaluate this result only for a fresh operation under the business locks.
pub(crate) type TrafficPrefetch = Result<Option<PendingTrafficBlock>, RelationshipRepositoryError>;

#[derive(Debug, Clone)]
enum PendingEvidence {
    Traffic(PendingTrafficBlock),
    Transition(Arc<TransitionCollection>),
}

type CoalescedPrefetch = Result<Option<PendingEvidence>, RelationshipRepositoryError>;

#[derive(Debug, Clone)]
enum CoalescedPrefetchOutcome {
    Ready(Option<PendingEvidence>),
    Blocked,
    Unavailable,
    InvalidProjection,
    Database,
    Cancelled,
}

type InFlightMap = HashMap<InFlightPrefetchKey, watch::Receiver<Option<CoalescedPrefetchOutcome>>>;

static IN_FLIGHT_PREFETCH: OnceLock<Mutex<InFlightMap>> = OnceLock::new();

fn in_flight_prefetch_map() -> &'static Mutex<InFlightMap> {
    IN_FLIGHT_PREFETCH.get_or_init(|| Mutex::new(HashMap::new()))
}

struct InFlightLeaderGuard {
    key: InFlightPrefetchKey,
    sender: Option<watch::Sender<Option<CoalescedPrefetchOutcome>>>,
}

impl InFlightLeaderGuard {
    fn finish(mut self, outcome: CoalescedPrefetchOutcome) {
        if let Ok(mut map) = in_flight_prefetch_map().lock() {
            map.remove(&self.key);
        }
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(Some(outcome));
        }
    }
}

impl Drop for InFlightLeaderGuard {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            if let Ok(mut map) = in_flight_prefetch_map().lock() {
                map.remove(&self.key);
            }
            let _ = sender.send(Some(CoalescedPrefetchOutcome::Cancelled));
        }
    }
}

enum PrefetchClaim {
    Leader(InFlightLeaderGuard),
    Follower(watch::Receiver<Option<CoalescedPrefetchOutcome>>),
}

fn claim_in_flight_prefetch(key: InFlightPrefetchKey) -> PrefetchClaim {
    let mut map = in_flight_prefetch_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(receiver) = map.get(&key) {
        return PrefetchClaim::Follower(receiver.clone());
    }
    let (sender, receiver) = watch::channel(None);
    map.insert(key, receiver);
    PrefetchClaim::Leader(InFlightLeaderGuard {
        key,
        sender: Some(sender),
    })
}

fn classify_prefetch_error(error: &RelationshipRepositoryError) -> CoalescedPrefetchOutcome {
    match error {
        RelationshipRepositoryError::Blocked => CoalescedPrefetchOutcome::Blocked,
        RelationshipRepositoryError::Unavailable => CoalescedPrefetchOutcome::Unavailable,
        RelationshipRepositoryError::Database(_) => CoalescedPrefetchOutcome::Database,
        RelationshipRepositoryError::InvalidProjection
        | RelationshipRepositoryError::InvalidAuthorityConfiguration(_)
        | RelationshipRepositoryError::StaleOrMissingProjection => {
            CoalescedPrefetchOutcome::InvalidProjection
        }
    }
}

fn outcome_to_result(outcome: CoalescedPrefetchOutcome) -> CoalescedPrefetch {
    match outcome {
        CoalescedPrefetchOutcome::Ready(block) => Ok(block),
        CoalescedPrefetchOutcome::Blocked => Err(RelationshipRepositoryError::Blocked),
        CoalescedPrefetchOutcome::Unavailable | CoalescedPrefetchOutcome::Cancelled => {
            Err(RelationshipRepositoryError::Unavailable)
        }
        CoalescedPrefetchOutcome::InvalidProjection => {
            Err(RelationshipRepositoryError::InvalidProjection)
        }
        CoalescedPrefetchOutcome::Database => Err(RelationshipRepositoryError::Database(
            sqlx::Error::PoolTimedOut,
        )),
    }
}

async fn observe_pool_time(pool: &PgPool) -> Result<DateTime<Utc>, RelationshipRepositoryError> {
    if crate::sim_hooks::is_deterministic_clock_active() {
        return Ok(crate::sim_hooks::current_utc());
    }
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await?)
}

/// Allocate one monotonically increasing revision guard for in-memory live
/// collection without leaving an unconsumed row in
/// `chat.relationship_projection_revision_allocations`. PostgreSQL sequence
/// values intentionally survive transaction rollback.
async fn allocate_ephemeral_live_revision(
    pool: &PgPool,
) -> Result<AllocatedProjectionRevisionGuard, RelationshipRepositoryError> {
    let mut tx = pool.begin().await?;
    let allocation = allocate_projection_revision(&mut tx).await?;
    tx.rollback().await?;
    Ok(allocation)
}

/// Lock-free check for a fresh (<= 60s) persisted fallback snapshot.
async fn has_fresh_fallback_snapshot(
    pool: &PgPool,
    operation_scope: &str,
    scope_digest: &[u8; 32],
    configuration_fingerprint: &[u8; 32],
) -> Result<bool, RelationshipRepositoryError> {
    let completed_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        SELECT completed_at
          FROM chat.relationship_projection_snapshots
         WHERE operation_scope = $1
           AND scope_digest = $2
           AND evidence_kind = 'fallback'
           AND configuration_fingerprint = $3
         ORDER BY completed_at DESC, projection_revision DESC
         LIMIT 1
        "#,
    )
    .bind(operation_scope)
    .bind(scope_digest.as_slice())
    .bind(configuration_fingerprint.as_slice())
    .fetch_optional(pool)
    .await?;
    let Some(completed_at) = completed_at else {
        return Ok(false);
    };
    let now = observe_pool_time(pool).await?;
    Ok(completed_at <= now && now - completed_at <= TimeDelta::seconds(60))
}

async fn run_coalesced_prefetch<F, Fut>(key: InFlightPrefetchKey, work: F) -> CoalescedPrefetch
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = CoalescedPrefetch>,
{
    match claim_in_flight_prefetch(key) {
        PrefetchClaim::Leader(guard) => {
            let result = work().await;
            let outcome = match &result {
                Ok(block) => CoalescedPrefetchOutcome::Ready(block.clone()),
                Err(error) => classify_prefetch_error(error),
            };
            guard.finish(outcome);
            result
        }
        PrefetchClaim::Follower(mut receiver) => loop {
            if let Some(outcome) = receiver.borrow().clone() {
                return outcome_to_result(outcome);
            }
            if receiver.changed().await.is_err() {
                return Err(RelationshipRepositoryError::Unavailable);
            }
        },
    }
}

/// Lock-free preflight for a traffic projection. Checks the persisted fallback
/// cache without locks; on miss or >60s expiry, coalesces concurrent requests
/// per `(Traffic, scope_digest)`, collects over HTTPS outside any transaction,
/// and persists only a non-blocking fallback in a short transaction.
/// A possible block must be verified against the locked roster.
pub(crate) async fn prefetch_traffic_projection<T: PublicTransport>(
    pool: &PgPool,
    actor: &str,
    members: &[String],
    authority: &RelationshipAuthority<T>,
) -> TrafficPrefetch {
    let mut canonical_members = members.to_vec();
    canonical_members.sort();
    canonical_members.dedup();
    if canonical_members.is_empty() || !canonical_members.iter().any(|did| did == actor) {
        return Ok(None);
    }
    let scope = TrafficGraphScope {
        actor: actor.to_owned(),
        members: canonical_members,
    };
    let scope_digest = traffic_scope_digest(&scope);
    let fingerprint = fixed_configuration_fingerprint()?;
    let operation_scope = ProjectionOperationScope::Traffic.as_persisted_str();
    if has_fresh_fallback_snapshot(pool, operation_scope, &scope_digest, &fingerprint).await? {
        return Ok(None);
    }
    let key = InFlightPrefetchKey {
        authority_ptr: (authority as *const RelationshipAuthority<T>) as usize,
        operation_scope,
        scope_digest,
    };
    run_coalesced_prefetch(key, || async {
        if has_fresh_fallback_snapshot(pool, operation_scope, &scope_digest, &fingerprint).await? {
            return Ok(None);
        }
        let live_allocation = allocate_ephemeral_live_revision(pool).await?;
        let clock = anchor_projection_clock(pool).await?;
        let live = authority
            .collect_traffic_projection(
                &clock,
                live_allocation,
                scope.actor.clone(),
                scope.members.clone(),
            )
            .await
            .inspect_err(|error| {
                tracing::error!(?error, "prefetch collect_traffic_projection failed")
            })?;
        if live.has_block() {
            return Ok(Some(PendingEvidence::Traffic(PendingTrafficBlock(
                Arc::new(live),
            ))));
        }
        let mut tx = pool.begin().await?;
        let fallback_allocation = allocate_projection_revision(&mut tx).await?;
        let observation = observe_relationship_persistence(&clock);
        let sealed = live
            .export_persisted_fallback(fallback_allocation, authority, &observation)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
        persist_traffic_projection(&mut tx, sealed).await?;
        tx.commit().await?;
        Ok(None)
    })
    .await?
    .map(|pending| match pending {
        PendingEvidence::Traffic(block) => Ok(block),
        PendingEvidence::Transition(_) => Err(RelationshipRepositoryError::InvalidProjection),
    })
    .transpose()
}

/// Lock-free preflight for an admission or block-only relationship projection.
pub(crate) async fn prefetch_relationship_projection<T: PublicTransport>(
    pool: &PgPool,
    operation_scope: ProjectionOperationScope,
    scope: ProjectionScope,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipRepositoryError> {
    let scope_digest = relationship_scope_digest(&scope);
    let fingerprint = fixed_configuration_fingerprint()?;
    let operation_scope_str = operation_scope.as_persisted_str();
    if has_fresh_fallback_snapshot(pool, operation_scope_str, &scope_digest, &fingerprint).await? {
        return Ok(());
    }
    let key = InFlightPrefetchKey {
        authority_ptr: (authority as *const RelationshipAuthority<T>) as usize,
        operation_scope: operation_scope_str,
        scope_digest,
    };
    run_coalesced_prefetch(key, || async {
        if has_fresh_fallback_snapshot(pool, operation_scope_str, &scope_digest, &fingerprint)
            .await?
        {
            return Ok(None);
        }
        let live_allocation = allocate_ephemeral_live_revision(pool).await?;
        let clock = anchor_projection_clock(pool).await?;
        let live = match &scope {
            ProjectionScope::Admission(req) => authority
                .collect_admission_projection(&clock, live_allocation, operation_scope, req.clone())
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "prefetch collect_admission_projection failed")
                })?,
            ProjectionScope::BlockOnly(s) => authority
                .collect_block_projection(
                    &clock,
                    live_allocation,
                    operation_scope,
                    s.members.clone(),
                )
                .await
                .inspect_err(|error| {
                    tracing::error!(?error, "prefetch collect_block_projection failed")
                })?,
        };
        if live.has_block() {
            return Err(RelationshipRepositoryError::Blocked);
        }
        let mut tx = pool.begin().await?;
        let fallback_allocation = allocate_projection_revision(&mut tx).await?;
        let observation = observe_relationship_persistence(&clock);
        let sealed = live
            .export_persisted_fallback(fallback_allocation, authority, &observation)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
        persist_relationship_projection(&mut tx, sealed).await?;
        tx.commit().await?;
        Ok(None)
    })
    .await?
    .map_or(Ok(()), |_| {
        Err(RelationshipRepositoryError::InvalidProjection)
    })
}

/// Lock-free preflight for a block-only projection over `roster`.
pub(crate) async fn prefetch_block_projection<T: PublicTransport>(
    pool: &PgPool,
    operation_scope: ProjectionOperationScope,
    roster: &[String],
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipRepositoryError> {
    let mut canonical = roster.to_vec();
    canonical.sort();
    canonical.dedup();
    if canonical.is_empty() {
        return Ok(());
    }
    let scope = ProjectionScope::BlockOnly(
        plan_block_only_graph(&canonical)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
            .scope,
    );
    prefetch_relationship_projection(pool, operation_scope, scope, authority).await
}

/// Always collect a fresh block projection outside any transaction (for
/// direct-request push wakes and invite-link redemption/approval that must not
/// trust a 60s cached snapshot), persist it in a short standalone transaction,
/// and return the persisted snapshot's `projection_revision`.
pub(crate) async fn prefetch_fresh_block_projection<T: PublicTransport>(
    pool: &PgPool,
    operation_scope: ProjectionOperationScope,
    roster: &[String],
    authority: &RelationshipAuthority<T>,
) -> Result<Option<i64>, RelationshipRepositoryError> {
    let mut canonical = roster.to_vec();
    canonical.sort();
    canonical.dedup();
    if canonical.is_empty() {
        return Ok(None);
    }
    let live_allocation = allocate_ephemeral_live_revision(pool).await?;
    let clock = anchor_projection_clock(pool).await?;
    let live = authority
        .collect_block_projection(&clock, live_allocation, operation_scope, canonical)
        .await
        .inspect_err(|error| {
            tracing::error!(?error, "prefetch_fresh collect_block_projection failed")
        })?;
    if live.has_block() {
        return Err(RelationshipRepositoryError::Blocked);
    }
    let mut tx = pool.begin().await?;
    let fallback_allocation = allocate_projection_revision(&mut tx).await?;
    let persisted_revision = i64::try_from(fallback_allocation.projection_revision())
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
    let observation = observe_relationship_persistence(&clock);
    let sealed = live
        .export_persisted_fallback(fallback_allocation, authority, &observation)
        .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
    persist_relationship_projection(&mut tx, sealed).await?;
    tx.commit().await?;
    Ok(Some(persisted_revision))
}

/// Lock-free fresh preflight for invite-link block checks over a conversation's
/// current participants plus any `extra_dids` (e.g. invite-link joiner or join
/// requester). Always collects a live block projection outside any transaction
/// (never trusts a 60s cached snapshot) and returns the persisted snapshot's
/// `projection_revision` so the locked verifier enforces freshness.
pub(crate) async fn prefetch_fresh_conversation_block_projection<T: PublicTransport>(
    pool: &PgPool,
    conversation_id: Uuid,
    extra_dids: &[String],
    operation_scope: ProjectionOperationScope,
    authority: &RelationshipAuthority<T>,
) -> Result<Option<i64>, RelationshipRepositoryError> {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await?;
    if kind.as_deref() == Some("channel") {
        // Channels (§6.1) skip pairwise Bluesky block checks on self-initiated join.
        return Ok(None);
    }
    let mut roster: Vec<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.participants \
          WHERE conversation_id = $1 AND current_membership",
    )
    .bind(conversation_id)
    .fetch_all(pool)
    .await?;
    if roster.is_empty() {
        return Ok(None);
    }
    roster.extend(extra_dids.iter().cloned());
    prefetch_fresh_block_projection(pool, operation_scope, &roster, authority).await
}

/// Lock-free preflight for hot-path conversation traffic (message sends and
/// typing indicators). Reads active participants without `FOR UPDATE` locks.
pub(crate) async fn prefetch_conversation_traffic_projection<T: PublicTransport>(
    pool: &PgPool,
    conversation_id: Uuid,
    actor_did: &str,
    authority: &RelationshipAuthority<T>,
) -> TrafficPrefetch {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await?;
    if kind.as_deref() == Some("channel") {
        // Channels (§6.1) skip pairwise Bluesky block checks on message send & typing.
        return Ok(None);
    }
    // Avoid remote lookups or cache writes while already quarantined. A
    // fresh send or typing event still checks quarantine under the head lock.
    let roster: Vec<String> = sqlx::query_scalar(
        "SELECT user_did FROM chat.participants \
          WHERE conversation_id = $1 AND current_membership AND status = 'active' \
            AND NOT EXISTS (SELECT 1 FROM federation_sync_state \
                             WHERE convo_id = $2 AND status = 'quarantined')",
    )
    .bind(conversation_id)
    .bind(conversation_id.to_string())
    .fetch_all(pool)
    .await?;
    if roster.is_empty() || !roster.iter().any(|did| did == actor_did) {
        return Ok(None);
    }
    prefetch_traffic_projection(pool, actor_did, &roster, authority).await
}

/// A cache hit is only a hint. Cold evidence (including a refusal or failed
/// lookup) stays in memory until a first execution has locked the same scope.
pub(crate) type TransitionPrefetch =
    Result<Option<Arc<TransitionCollection>>, RelationshipRepositoryError>;

#[derive(Debug)]
pub(crate) struct TransitionCollection {
    operation: ProjectionOperationScope,
    scope: ProjectionScope,
    clock: DatabaseAnchoredProjectionClock,
    result: Result<RelationshipProjection, ProjectionRefreshFailure>,
}

async fn transition_roster(
    pool: &PgPool,
    conversation_id: Uuid,
) -> Result<Vec<String>, RelationshipRepositoryError> {
    Ok(sqlx::query_scalar(
        "SELECT user_did FROM chat.participants \
          WHERE conversation_id = $1 AND current_membership",
    )
    .bind(conversation_id)
    .fetch_all(pool)
    .await?)
}

pub(crate) async fn collect_conversation_recovery_projection<T: PublicTransport>(
    pool: &PgPool,
    conversation_id: Uuid,
    operation: ProjectionOperationScope,
    authority: &RelationshipAuthority<T>,
) -> TransitionPrefetch {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await?;
    if kind.as_deref() == Some("channel") {
        // Channels (§6.1) skip pairwise Bluesky block checks on self-initiated join/recovery.
        return Ok(None);
    }
    let roster = transition_roster(pool, conversation_id).await?;
    if roster.is_empty() {
        return Ok(None);
    }
    let scope = ProjectionScope::BlockOnly(
        plan_block_only_graph(&roster)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?
            .scope,
    );
    collect_transition_projection(pool, operation, scope, authority).await
}

pub(crate) async fn collect_conversation_pending_add_projection<T: PublicTransport>(
    pool: &PgPool,
    conversation_id: Uuid,
    inviter_did: &str,
    add_principals: &[String],
    authority: &RelationshipAuthority<T>,
) -> TransitionPrefetch {
    if add_principals.is_empty() {
        return Ok(None);
    }
    let mut roster = transition_roster(pool, conversation_id).await?;
    if roster.is_empty() {
        return Ok(None);
    }
    let mut pending = add_principals.to_vec();
    pending.sort();
    pending.dedup();
    roster.extend(pending.iter().cloned());
    roster.sort();
    roster.dedup();
    let scope = ProjectionScope::Admission(AdmissionRequest {
        inviter: inviter_did.to_owned(),
        roster,
        pending_recipients: pending,
        operation: AdmissionOperation::Group,
    });
    collect_transition_projection(pool, ProjectionOperationScope::PendingAdd, scope, authority)
        .await
}

pub(super) async fn collect_transition_projection<T: PublicTransport>(
    pool: &PgPool,
    operation: ProjectionOperationScope,
    scope: ProjectionScope,
    authority: &RelationshipAuthority<T>,
) -> TransitionPrefetch {
    let key = InFlightPrefetchKey {
        authority_ptr: (authority as *const RelationshipAuthority<T>) as usize,
        operation_scope: operation.as_persisted_str(),
        scope_digest: relationship_scope_digest(&scope),
    };
    run_coalesced_prefetch(key, || async {
        if has_fresh_fallback_snapshot(
            pool,
            operation.as_persisted_str(),
            &relationship_scope_digest(&scope),
            &fixed_configuration_fingerprint()?,
        )
        .await?
        {
            return Ok(None);
        }
        let revision = allocate_ephemeral_live_revision(pool).await?;
        let clock = anchor_projection_clock(pool).await?;
        let result = match &scope {
            ProjectionScope::Admission(request) => {
                authority
                    .collect_admission_projection(&clock, revision, operation, request.clone())
                    .await
            }
            ProjectionScope::BlockOnly(graph) => {
                authority
                    .collect_block_projection(&clock, revision, operation, graph.members.clone())
                    .await
            }
        };
        Ok(Some(PendingEvidence::Transition(Arc::new(
            TransitionCollection {
                operation,
                scope,
                clock,
                result,
            },
        ))))
    })
    .await?
    .map(|pending| match pending {
        PendingEvidence::Transition(collection) => Ok(collection),
        PendingEvidence::Traffic(_) => Err(RelationshipRepositoryError::InvalidProjection),
    })
    .transpose()
}

/// A stale roster or expired collection asks the caller to roll back and
/// refresh once. Insert only in the business transaction so even a later
/// planner refusal leaves no cached snapshot or allocation.
pub(crate) async fn load_transition_projection<T: PublicTransport>(
    transaction: &mut Transaction<'_, Postgres>,
    locked: LockedRelationshipFallbackScope,
    authority: &RelationshipAuthority<T>,
    prefetched: TransitionPrefetch,
) -> Result<(RelationshipProjection, LockedRelationshipDecisionGuard), RelationshipRepositoryError>
{
    if let Some(collection) = prefetched? {
        if collection.operation != locked.operation_scope || collection.scope != locked.scope {
            return Err(RelationshipRepositoryError::StaleOrMissingProjection);
        }
        let live = collection.result.as_ref().map_err(Clone::clone)?;
        let allocation = allocate_projection_revision(transaction).await?;
        let observation = observe_relationship_persistence(&collection.clock);
        if observation.datetime() - live.completed_at()
            > super::super::relationship_policy::MAX_PROJECTION_AGE
        {
            return Err(RelationshipRepositoryError::StaleOrMissingProjection);
        }
        let sealed = live
            .export_persisted_fallback(allocation, authority, &observation)
            .map_err(|_| RelationshipRepositoryError::InvalidProjection)?;
        persist_relationship_projection(transaction, sealed).await?;
    }
    load_fallback_relationship_projection(transaction, locked, authority)
        .await?
        .ok_or(RelationshipRepositoryError::StaleOrMissingProjection)
}

/// Lock-free preflight for `Acceptance` on a conversation (non-v2 group/direct accept).
pub(crate) async fn prefetch_conversation_acceptance_projection<T: PublicTransport>(
    pool: &PgPool,
    conversation_id: Uuid,
    accepting_did: &str,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipRepositoryError> {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM chat.conversations WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_optional(pool)
            .await?;
    let Some(kind) = kind else {
        return Ok(());
    };
    let operation = match kind.as_str() {
        "direct" => AdmissionOperation::Direct,
        "group" | "channel" => AdmissionOperation::Group,
        _ => return Ok(()),
    };
    let participants: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT user_did, status, created_by_did \
           FROM chat.participants \
          WHERE conversation_id = $1 AND current_membership",
    )
    .bind(conversation_id)
    .fetch_all(pool)
    .await?;
    let Some((_, _, Some(inviter))) = participants
        .iter()
        .find(|(did, status, _)| did == accepting_did && status == "pending")
    else {
        return Ok(());
    };
    let mut roster: Vec<String> = participants.iter().map(|(did, _, _)| did.clone()).collect();
    roster.sort();
    roster.dedup();
    let scope = ProjectionScope::Admission(AdmissionRequest {
        inviter: inviter.clone(),
        roster,
        pending_recipients: vec![accepting_did.to_owned()],
        operation,
    });
    prefetch_relationship_projection(pool, ProjectionOperationScope::Acceptance, scope, authority)
        .await
}

/// Lock-free preflight for `DirectRequestPreparation` over an `(actor_did, recipient_did)` pair.
pub(crate) async fn prefetch_direct_request_preparation_projection<T: PublicTransport>(
    pool: &PgPool,
    actor_did: &str,
    recipient_did: &str,
    authority: &RelationshipAuthority<T>,
) -> Result<(), RelationshipRepositoryError> {
    let mut roster = vec![actor_did.to_owned(), recipient_did.to_owned()];
    roster.sort();
    roster.dedup();
    if roster.len() != 2 {
        return Ok(());
    }
    let scope = ProjectionScope::Admission(AdmissionRequest {
        inviter: actor_did.to_owned(),
        roster,
        pending_recipients: vec![recipient_did.to_owned()],
        operation: AdmissionOperation::Direct,
    });
    prefetch_relationship_projection(
        pool,
        ProjectionOperationScope::DirectRequestPreparation,
        scope,
        authority,
    )
    .await
}
