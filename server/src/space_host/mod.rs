//! Option A Conversation `SpaceHost` (`atproto#5187` / Spec §6.1, §6.2, §6.5).
//!
//! Each sequencing `mls-ds` (`did:web` or `did:plc`) acts as the Space Authority and
//! Space Host for conversation Spaces (`at:space/{authority_did}/blue.catbird.partridge.conversation/{conversation_id}-{generation}`).
//!
//! Key security & federation invariants:
//! - Zero `NOT c.is_remote` local-only guards anywhere in `space_host`.
//! - `authorizeSpaceSync` and `notifyRepoUpdate` require `status = 'active'` in `chat.participants`
//!   (excluding `'pending'` / declined `C33` direct-request targets and `'left'` / `'removed'` ex-members).
//! - `listWriters` includes historical writers with `status IN ('active', 'left', 'removed')` in
//!   ascending `spaceRev` order (plus `#repoRemoved` tombstones within 72h) while strictly excluding
//!   `'pending'` `C33` targets and deleted accounts.
//! - Single-use 60s delegation `jti` replay cache (`chat.space_delegation_jtis`) and 10m credential
//!   `jti` ledger (`chat.space_credential_jtis`).
//! - Post-commit revocation & Space-update/deletion webhook fan-out (`M-F04`: never inside an open SQL transaction).

pub(crate) mod dispatcher;
pub mod handlers;
pub mod revocation_fanout;
pub use crate::space_primitives::conversation_space_ref;
pub(crate) use crate::space_primitives::tokens;
pub(crate) use crate::space_primitives::{
    decode_tid_micros, encode_tid_micros, p256_verification_key, parse_strict_space_ref,
};
mod wire;
#[cfg(feature = "test-support")]
pub use wire::add_inventory_entry;

#[cfg(any(test, feature = "test-support"))]
use std::sync::RwLock;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use p256::ecdsa::{
    signature::Signer, Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::SecretKey as P256SecretKey;
use petrel_crypto::ATProtoJWTVerificationKey as SpaceVerifyingKey;
use petrel_spaces::{SigningKeyPair, SpaceError};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokens::{ParsedToken, SpaceTokenClaims, SpaceTokenKind};

use crate::{
    net::ssrf::shared_pinned_http_client_pool,
    push_gateway::ssrf::{validate_https_url_async, ValidatedGatewayTarget},
    storage::DbPool,
};

use crate::util::outbound_body::{decode_json_bounded, ResponseBodyBudget, DID_DOCUMENT_MAX_BYTES};

pub use handlers::space_host_router;

const SPACE_IDENTITY_TIMEOUT: Duration = Duration::from_secs(10);

/// TTL for SpaceHost DID and OAuth client attestation key caches.
pub const SPACE_CACHE_TTL: Duration = Duration::from_secs(300);
/// Maximum accepted byte length for a bare DID cache key.
pub const MAX_CACHE_DID_LEN: usize = 2048;
/// Maximum accepted byte length for an OAuth `client_id` cache key component.
pub const MAX_CACHE_CLIENT_ID_LEN: usize = 2048;
/// Maximum accepted byte length for an OAuth client JWK `kid` cache key component.
pub const MAX_CACHE_KID_LEN: usize = 256;

pub const DEFAULT_DID_CACHE_MAX_CAPACITY: u64 = 10_000;
pub const DEFAULT_CLIENT_KEY_CACHE_MAX_CAPACITY: u64 = 10_000;
pub const DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS: u64 = 30;
pub const DEFAULT_IDENTITY_NEGATIVE_CACHE_TTL_SECS: u64 = 30;
pub const DEFAULT_IDENTITY_NEGATIVE_CACHE_MAX_CAPACITY: u64 = 2_048;
pub const DEFAULT_IDENTITY_FETCH_MAX_CONCURRENCY: usize = 16;
pub const DEFAULT_IDENTITY_FETCH_ACQUIRE_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_IDENTITY_FETCH_MAX_INFLIGHT: usize = 256;
pub const DEFAULT_MAX_WRITER_RECORDS: u64 = 4_096;
pub const DEFAULT_MAX_WRITER_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_SPACE_RECORDS: u64 = 16_384;
pub const DEFAULT_MAX_SPACE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MAX_EXPORT_CONCURRENCY: usize = 4;
pub const DEFAULT_MAX_EXPORT_RECORDS: u64 = 4_096;
pub const DEFAULT_MAX_EXPORT_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_WEBHOOK_QUEUE_CAPACITY: usize = 1_024;
pub const DEFAULT_WEBHOOK_MAX_CONCURRENCY: usize = 32;

fn env_positive_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

fn env_positive_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

/// Configurable cache bounds, hosted write quotas, and repository export caps for [`SpaceHostRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceHostLimits {
    pub did_cache_max_capacity: u64,
    pub client_key_cache_max_capacity: u64,
    pub identity_refresh_cooldown: Duration,
    pub identity_negative_cache_ttl: Duration,
    pub identity_negative_cache_max_capacity: u64,
    pub identity_fetch_max_concurrency: usize,
    pub identity_fetch_acquire_timeout: Duration,
    pub identity_fetch_max_inflight: usize,
    pub max_writer_records: u64,
    pub max_writer_bytes: u64,
    pub max_space_records: u64,
    pub max_space_bytes: u64,
    pub max_export_concurrency: usize,
    pub max_export_records: u64,
    pub max_export_bytes: u64,
    pub webhook_queue_capacity: usize,
    pub webhook_max_concurrency: usize,
}

impl Default for SpaceHostLimits {
    fn default() -> Self {
        Self {
            did_cache_max_capacity: DEFAULT_DID_CACHE_MAX_CAPACITY,
            client_key_cache_max_capacity: DEFAULT_CLIENT_KEY_CACHE_MAX_CAPACITY,
            identity_refresh_cooldown: Duration::from_secs(DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS),
            identity_negative_cache_ttl: Duration::from_secs(
                DEFAULT_IDENTITY_NEGATIVE_CACHE_TTL_SECS,
            ),
            identity_negative_cache_max_capacity: DEFAULT_IDENTITY_NEGATIVE_CACHE_MAX_CAPACITY,
            identity_fetch_max_concurrency: DEFAULT_IDENTITY_FETCH_MAX_CONCURRENCY,
            identity_fetch_acquire_timeout: Duration::from_millis(
                DEFAULT_IDENTITY_FETCH_ACQUIRE_TIMEOUT_MS,
            ),
            identity_fetch_max_inflight: DEFAULT_IDENTITY_FETCH_MAX_INFLIGHT,
            max_writer_records: DEFAULT_MAX_WRITER_RECORDS,
            max_writer_bytes: DEFAULT_MAX_WRITER_BYTES,
            max_space_records: DEFAULT_MAX_SPACE_RECORDS,
            max_space_bytes: DEFAULT_MAX_SPACE_BYTES,
            max_export_concurrency: DEFAULT_MAX_EXPORT_CONCURRENCY,
            max_export_records: DEFAULT_MAX_EXPORT_RECORDS,
            max_export_bytes: DEFAULT_MAX_EXPORT_BYTES,
            webhook_queue_capacity: DEFAULT_WEBHOOK_QUEUE_CAPACITY,
            webhook_max_concurrency: DEFAULT_WEBHOOK_MAX_CONCURRENCY,
        }
    }
}

impl SpaceHostLimits {
    pub fn from_env() -> Self {
        Self {
            did_cache_max_capacity: env_positive_u64(
                "SPACE_HOST_DID_CACHE_MAX_CAPACITY",
                DEFAULT_DID_CACHE_MAX_CAPACITY,
            ),
            client_key_cache_max_capacity: env_positive_u64(
                "SPACE_HOST_CLIENT_KEY_CACHE_MAX_CAPACITY",
                DEFAULT_CLIENT_KEY_CACHE_MAX_CAPACITY,
            ),
            identity_refresh_cooldown: Duration::from_secs(env_positive_u64(
                "SPACE_HOST_IDENTITY_REFRESH_COOLDOWN_SECS",
                DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS,
            )),
            identity_negative_cache_ttl: Duration::from_secs(env_positive_u64(
                "SPACE_HOST_IDENTITY_NEGATIVE_CACHE_TTL_SECS",
                DEFAULT_IDENTITY_NEGATIVE_CACHE_TTL_SECS,
            )),
            identity_negative_cache_max_capacity: env_positive_u64(
                "SPACE_HOST_IDENTITY_NEGATIVE_CACHE_MAX_CAPACITY",
                DEFAULT_IDENTITY_NEGATIVE_CACHE_MAX_CAPACITY,
            ),
            identity_fetch_max_concurrency: env_positive_usize(
                "SPACE_HOST_IDENTITY_FETCH_MAX_CONCURRENCY",
                DEFAULT_IDENTITY_FETCH_MAX_CONCURRENCY,
            ),
            identity_fetch_acquire_timeout: Duration::from_millis(env_positive_u64(
                "SPACE_HOST_IDENTITY_FETCH_ACQUIRE_TIMEOUT_MS",
                DEFAULT_IDENTITY_FETCH_ACQUIRE_TIMEOUT_MS,
            )),
            identity_fetch_max_inflight: env_positive_usize(
                "SPACE_HOST_IDENTITY_FETCH_MAX_INFLIGHT",
                DEFAULT_IDENTITY_FETCH_MAX_INFLIGHT,
            ),
            max_writer_records: env_positive_u64(
                "SPACE_HOST_MAX_WRITER_RECORDS",
                DEFAULT_MAX_WRITER_RECORDS,
            ),
            max_writer_bytes: env_positive_u64(
                "SPACE_HOST_MAX_WRITER_BYTES",
                DEFAULT_MAX_WRITER_BYTES,
            ),
            max_space_records: env_positive_u64(
                "SPACE_HOST_MAX_SPACE_RECORDS",
                DEFAULT_MAX_SPACE_RECORDS,
            ),
            max_space_bytes: env_positive_u64(
                "SPACE_HOST_MAX_SPACE_BYTES",
                DEFAULT_MAX_SPACE_BYTES,
            ),
            max_export_concurrency: env_positive_usize(
                "SPACE_HOST_MAX_EXPORT_CONCURRENCY",
                DEFAULT_MAX_EXPORT_CONCURRENCY,
            ),
            max_export_records: env_positive_u64(
                "SPACE_HOST_MAX_EXPORT_RECORDS",
                DEFAULT_MAX_EXPORT_RECORDS,
            ),
            max_export_bytes: env_positive_u64(
                "SPACE_HOST_MAX_EXPORT_BYTES",
                DEFAULT_MAX_EXPORT_BYTES,
            ),
            webhook_queue_capacity: env_positive_usize(
                "SPACE_HOST_WEBHOOK_QUEUE_CAPACITY",
                DEFAULT_WEBHOOK_QUEUE_CAPACITY,
            ),
            webhook_max_concurrency: env_positive_usize(
                "SPACE_HOST_WEBHOOK_MAX_CONCURRENCY",
                DEFAULT_WEBHOOK_MAX_CONCURRENCY,
            ),
        }
    }
}

async fn build_pinned_did_document_client(
    validated: &ValidatedGatewayTarget,
) -> Result<reqwest::Client, SpaceError> {
    shared_pinned_http_client_pool()
        .get_or_build_for_target(validated, Some(SPACE_IDENTITY_TIMEOUT), None)
        .await
        .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))
}

async fn build_pinned_client_metadata_client(
    validated: &ValidatedGatewayTarget,
) -> Result<reqwest::Client, SpaceError> {
    shared_pinned_http_client_pool()
        .get_or_build_for_target(validated, Some(SPACE_IDENTITY_TIMEOUT), None)
        .await
        .map_err(|e| SpaceError::Unauthorized(e.to_string()))
}

async fn build_pinned_jwks_client(
    validated: &ValidatedGatewayTarget,
) -> Result<reqwest::Client, SpaceError> {
    shared_pinned_http_client_pool()
        .get_or_build_for_target(validated, Some(SPACE_IDENTITY_TIMEOUT), None)
        .await
        .map_err(|e| SpaceError::Unauthorized(e.to_string()))
}

async fn fetch_space_identity_json(
    request: reqwest::RequestBuilder,
    document: &str,
) -> Result<Value, String> {
    let deadline = tokio::time::Instant::now() + SPACE_IDENTITY_TIMEOUT;
    let response = crate::sim_hooks::send_reqwest(request).await?;
    if !response.status().is_success() {
        return Err(format!("{document} HTTP {}", response.status().as_u16()));
    }
    decode_json_bounded(
        response,
        ResponseBodyBudget::new(DID_DOCUMENT_MAX_BYTES, deadline),
    )
    .await
    .map_err(|error| format!("{document}: {error}"))
}

/// JOSE `typ` of the authority's signed refusal of a Space credential. It names a token the
/// same `#atproto` key signs for no other purpose (credentials, service auth).
pub const SPACE_DENIAL_JWT_TYP: &str = "catbird-space-denial+jwt";
/// The one refusal the authority signs: the requester is not an active member of the Space.
pub const SPACE_DENIAL_REASON: &str = "notActiveMember";
/// A refusal answers one credential request and is removal proof only this long.
pub const SPACE_DENIAL_LIFETIME_SECS: u64 = 60;

#[derive(Debug, Clone)]
pub struct SpaceHostConfig {
    pub authority_did: String,
    pub signing_key: P256SigningKey,
    authority_verifying_key: SpaceVerifyingKey,
    kem_key: P256SecretKey,
    inventory_cursor_key: [u8; 32],
    limits: SpaceHostLimits,
}

impl SpaceHostConfig {
    pub fn new(authority_did: String, signing_key: P256SigningKey) -> Self {
        let authority_verifying_key = p256_verification_key(signing_key.verifying_key());
        let kem_key = P256SecretKey::from_slice(&signing_key.to_bytes())
            .expect("a valid P-256 signing scalar is a valid P-256 KEM scalar");
        let mut cursor_hasher = Sha256::new();
        cursor_hasher.update(b"catbird-space-inventory-cursor-v1");
        cursor_hasher.update(signing_key.to_bytes());
        let inventory_cursor_key = cursor_hasher.finalize().into();
        Self {
            authority_did: crate::identity::canonical_did(&authority_did).to_string(),
            signing_key,
            authority_verifying_key,
            kem_key,
            inventory_cursor_key,
            limits: SpaceHostLimits::default(),
        }
    }

    pub fn for_test(authority_did: String, signing_key: P256SigningKey) -> Self {
        Self::new(authority_did, signing_key)
    }

    pub fn with_limits(mut self, limits: SpaceHostLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn limits(&self) -> SpaceHostLimits {
        self.limits
    }

    pub fn from_env() -> Option<Self> {
        use p256::pkcs8::DecodePrivateKey as _;
        let authority_did = crate::identity::service_did_base_opt()?;
        let pem = std::env::var("SPACE_HOST_SIGNING_KEY_PEM")
            .or_else(|_| std::env::var("SIGNING_KEY_PEM"))
            .ok()?;
        let signing_key = P256SigningKey::from_pkcs8_pem(&pem).ok()?;
        Some(Self::new(authority_did, signing_key).with_limits(SpaceHostLimits::from_env()))
    }
}

#[derive(Debug, Clone)]
struct CachedDidEntry {
    verifying_key: SpaceVerifyingKey,
    endpoint_url: String,
    fetched_at: DateTime<Utc>,
    last_refresh_attempt: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub(crate) struct SimCachedDidEntry {
    verifying_key: SpaceVerifyingKey,
    endpoint_url: String,
    fetched_at: DateTime<Utc>,
    last_refresh_attempt: DateTime<Utc>,
}

#[derive(Debug, Clone)]
enum DidFetchError {
    InvalidDid(String),
    ResolutionFailed(String),
}

impl DidFetchError {
    fn into_space_error(self) -> SpaceError {
        match self {
            Self::InvalidDid(msg) => SpaceError::InvalidDid(msg),
            Self::ResolutionFailed(msg) => SpaceError::DidResolutionFailed(msg),
        }
    }
}

#[derive(Debug, Clone)]
struct NegativeDidEntry {
    error: DidFetchError,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub(crate) struct SimNegativeDidEntry {
    error: DidFetchError,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct CachedClientKeyEntry {
    verifying_key: SpaceVerifyingKey,
    fetched_at: DateTime<Utc>,
    last_refresh_attempt: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct NegativeClientKeyEntry {
    reason: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SingleflightKey {
    /// 0 for non-deterministic clocks; pointer address of `DsClockCounters` for
    /// deterministic simulation clocks so concurrent tasks within the same sim run
    /// coalesce while independent sim runs remain isolated.
    sim_scope: usize,
    key: String,
}

type DidInflightOutcome = Result<(SpaceVerifyingKey, String), DidFetchError>;
type DidInflightMap = Mutex<HashMap<SingleflightKey, watch::Receiver<Option<DidInflightOutcome>>>>;

type ClientKeyInflightOutcome = Result<SpaceVerifyingKey, String>;
type ClientKeyInflightMap =
    Mutex<HashMap<SingleflightKey, watch::Receiver<Option<ClientKeyInflightOutcome>>>>;

struct InflightGuard<'a, T: Clone> {
    inflight: &'a Mutex<HashMap<SingleflightKey, watch::Receiver<Option<T>>>>,
    key: SingleflightKey,
    active: bool,
}

impl<'a, T: Clone> InflightGuard<'a, T> {
    fn new(
        inflight: &'a Mutex<HashMap<SingleflightKey, watch::Receiver<Option<T>>>>,
        key: SingleflightKey,
    ) -> Self {
        Self {
            inflight,
            key,
            active: true,
        }
    }

    fn finish(mut self, tx: watch::Sender<Option<T>>, outcome: T) {
        let _ = tx.send(Some(outcome));
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
        self.active = false;
    }
}

impl<T: Clone> Drop for InflightGuard<'_, T> {
    fn drop(&mut self) {
        if self.active {
            self.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.key);
        }
    }
}

struct ResolvedDidEntry {
    verifying_key: SpaceVerifyingKey,
    endpoint_url: String,
    is_override: bool,
    from_cache: bool,
}

fn is_within_ttl(fetched_at: DateTime<Utc>, now: DateTime<Utc>, ttl: Duration) -> bool {
    if ttl.is_zero() {
        return false;
    }
    (now - fetched_at).to_std().is_ok_and(|age| age < ttl)
}

fn is_within_cooldown(
    last_refresh_attempt: DateTime<Utc>,
    now: DateTime<Utc>,
    cooldown: Duration,
) -> bool {
    if cooldown.is_zero() {
        return false;
    }
    match (now - last_refresh_attempt).to_std() {
        Ok(elapsed) => elapsed < cooldown,
        Err(_) => true,
    }
}

fn negative_expires_at(now: DateTime<Utc>, ttl: Duration) -> DateTime<Utc> {
    let delta = chrono::TimeDelta::from_std(ttl).unwrap_or(chrono::TimeDelta::MAX);
    now.checked_add_signed(delta)
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
struct TestDidOverride {
    verifying_key: SpaceVerifyingKey,
    p256_key: P256VerifyingKey,
    endpoint_url: String,
}

pub struct SpaceHostRuntime {
    pool: DbPool,
    config: SpaceHostConfig,
    clock: Arc<dyn crate::sim_hooks::DsClock>,
    spawner: Arc<dyn crate::sim_hooks::TaskSpawner>,
    tid_counter: AtomicU64,
    did_cache: moka::sync::Cache<String, CachedDidEntry>,
    did_negative_cache: moka::sync::Cache<String, NegativeDidEntry>,
    did_inflight: DidInflightMap,
    client_key_cache: moka::sync::Cache<String, CachedClientKeyEntry>,
    client_key_negative_cache: moka::sync::Cache<String, NegativeClientKeyEntry>,
    client_key_inflight: ClientKeyInflightMap,
    identity_fetch_semaphore: Arc<Semaphore>,
    export_semaphore: Arc<Semaphore>,
    webhook_dispatcher: Arc<dispatcher::SpaceWebhookDispatcher>,
    #[cfg(any(test, feature = "test-support"))]
    did_cache_hits: AtomicU64,
    #[cfg(any(test, feature = "test-support"))]
    test_did_overrides: RwLock<HashMap<String, TestDidOverride>>,
    #[cfg(any(test, feature = "test-support"))]
    test_client_keys: RwLock<HashMap<String, SpaceVerifyingKey>>,
}

impl SpaceHostRuntime {
    pub fn new(pool: DbPool, config: SpaceHostConfig) -> Self {
        let limits = config.limits;
        let did_cache = moka::sync::Cache::builder()
            .max_capacity(limits.did_cache_max_capacity)
            .time_to_live(SPACE_CACHE_TTL)
            .build();
        let did_negative_cache = moka::sync::Cache::builder()
            .max_capacity(limits.identity_negative_cache_max_capacity)
            .time_to_live(limits.identity_negative_cache_ttl)
            .build();
        let client_key_cache = moka::sync::Cache::builder()
            .max_capacity(limits.client_key_cache_max_capacity)
            .time_to_live(SPACE_CACHE_TTL)
            .build();
        let client_key_negative_cache = moka::sync::Cache::builder()
            .max_capacity(limits.identity_negative_cache_max_capacity)
            .time_to_live(limits.identity_negative_cache_ttl)
            .build();
        let identity_fetch_semaphore =
            Arc::new(Semaphore::new(limits.identity_fetch_max_concurrency.max(1)));
        let export_semaphore = Arc::new(Semaphore::new(limits.max_export_concurrency));
        let webhook_dispatcher = Arc::new(dispatcher::SpaceWebhookDispatcher::new(
            limits.webhook_queue_capacity,
            limits.webhook_max_concurrency,
        ));
        Self {
            pool,
            config,
            clock: Arc::new(crate::sim_hooks::SystemDsClock),
            spawner: Arc::new(crate::sim_hooks::TokioTaskSpawner),
            tid_counter: AtomicU64::new(0),
            did_cache,
            did_negative_cache,
            did_inflight: Mutex::new(HashMap::new()),
            client_key_cache,
            client_key_negative_cache,
            client_key_inflight: Mutex::new(HashMap::new()),
            identity_fetch_semaphore,
            export_semaphore,
            webhook_dispatcher,
            #[cfg(any(test, feature = "test-support"))]
            did_cache_hits: AtomicU64::new(0),
            #[cfg(any(test, feature = "test-support"))]
            test_did_overrides: RwLock::new(HashMap::new()),
            #[cfg(any(test, feature = "test-support"))]
            test_client_keys: RwLock::new(HashMap::new()),
        }
    }

    pub fn limits(&self) -> SpaceHostLimits {
        self.config.limits
    }

    pub(crate) fn config(&self) -> &SpaceHostConfig {
        &self.config
    }

    pub fn try_acquire_export_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.export_semaphore).try_acquire_owned().ok()
    }

    /// Set the clock scoped across every request served by [`space_host_router`].
    pub fn with_clock(mut self, clock: Arc<dyn crate::sim_hooks::DsClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn clock(&self) -> &Arc<dyn crate::sim_hooks::DsClock> {
        &self.clock
    }

    /// Set the task spawner used by the background webhook dispatcher.
    pub fn with_spawner(mut self, spawner: Arc<dyn crate::sim_hooks::TaskSpawner>) -> Self {
        self.spawner = spawner;
        self
    }

    pub fn spawner(&self) -> &Arc<dyn crate::sim_hooks::TaskSpawner> {
        &self.spawner
    }

    pub(crate) fn enqueue_webhook_job(self: &Arc<Self>, job: dispatcher::SpaceWebhookJob) -> bool {
        self.webhook_dispatcher.enqueue(self, job)
    }

    pub(crate) fn webhook_outbound_semaphore(&self) -> &Arc<Semaphore> {
        self.webhook_dispatcher.outbound_semaphore()
    }

    /// Deterministically wait for all queued and in-flight webhook deliveries on
    /// this runtime's background dispatcher to complete.
    pub async fn drain_webhooks(&self) {
        self.webhook_dispatcher.drain().await;
    }

    /// Number of best-effort webhook jobs shed because the dispatcher queue was full.
    pub fn webhook_dropped_jobs(&self) -> u64 {
        self.webhook_dispatcher.dropped_jobs()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn seed_did_cache_entry(
        &self,
        did: &str,
        verifying_key: &P256VerifyingKey,
        endpoint_url: &str,
    ) {
        let canonical = crate::identity::canonical_did(did).to_string();
        let now = self.clock.now_utc();
        self.did_cache.insert(
            canonical,
            CachedDidEntry {
                verifying_key: p256_verification_key(verifying_key),
                endpoint_url: endpoint_url.trim_end_matches('/').to_string(),
                fetched_at: now,
                last_refresh_attempt: now,
            },
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn did_cache_hits(&self) -> u64 {
        self.did_cache_hits.load(Ordering::SeqCst)
    }

    pub fn pool(&self) -> &DbPool {
        &self.pool
    }

    pub fn authority_did(&self) -> &str {
        &self.config.authority_did
    }

    pub(crate) fn kem_key(&self) -> &P256SecretKey {
        &self.config.kem_key
    }

    pub(crate) fn inventory_cursor_key(&self) -> &[u8; 32] {
        &self.config.inventory_cursor_key
    }

    pub fn authority_verifying_key(&self) -> SpaceVerifyingKey {
        self.config.authority_verifying_key.clone()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn register_test_did_endpoint(
        &self,
        did: &str,
        verifying_key: &P256VerifyingKey,
        endpoint_url: &str,
    ) {
        let canonical = crate::identity::canonical_did(did).to_string();
        if let Ok(mut guard) = self.test_did_overrides.write() {
            guard.insert(
                canonical,
                TestDidOverride {
                    verifying_key: p256_verification_key(verifying_key),
                    p256_key: *verifying_key,
                    endpoint_url: endpoint_url.trim_end_matches('/').to_string(),
                },
            );
        }
    }

    /// Resolve locally known `#atproto` verification keys (the SpaceHost's own
    /// authority key and any test DID overrides) into a minimal `DidDocument`
    /// for the central service-auth verifier. Returns `None` for all other
    /// DIDs so `AuthMiddleware` handles resolution and bounded caching.
    pub(crate) fn local_service_auth_did_document(
        &self,
        did: &str,
    ) -> Option<crate::auth::DidDocument> {
        let bare_did = crate::identity::canonical_did(did);
        if bare_did == self.config.authority_did {
            return Some(p256_did_document(
                bare_did,
                self.config.signing_key.verifying_key(),
            ));
        }

        #[cfg(any(test, feature = "test-support"))]
        if let Some(entry) = self
            .test_did_overrides
            .read()
            .ok()
            .and_then(|m| m.get(bare_did).cloned())
        {
            return Some(p256_did_document(bare_did, &entry.p256_key));
        }

        None
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn register_test_client_attestation_key(
        &self,
        client_id_url: &str,
        kid: &str,
        verifying_key: &P256VerifyingKey,
    ) {
        if let Ok(mut guard) = self.test_client_keys.write() {
            guard.insert(
                format!("{client_id_url}#{kid}"),
                p256_verification_key(verifying_key),
            );
        }
    }

    fn mint_credential_jti(&self, space_uri: &str, writer_did: &str) -> String {
        crate::sim_hooks::mint_outbound_jti_uuid_v4(
            b"space_host.credential",
            &[
                self.authority_did().as_bytes(),
                space_uri.as_bytes(),
                writer_did.as_bytes(),
            ],
        )
        .to_string()
    }

    pub(crate) fn mint_credential(&self, claims: &SpaceTokenClaims) -> Result<String, SpaceError> {
        let key = SigningKeyPair::from_p256_bytes(&self.config.signing_key.to_bytes())?;
        petrel_spaces::mint_credential_token(
            &key,
            &petrel_core::Did::parse(&claims.iss)
                .map_err(|e| SpaceError::InvalidDid(e.to_string()))?,
            &petrel_spaces::parse_space_ref(&claims.sub)?,
            claims.cnf_kid().ok_or(SpaceError::InvalidTokenFormat)?,
            claims
                .iat
                .try_into()
                .map_err(|_| SpaceError::InvalidTokenFormat)?,
            claims
                .exp
                .try_into()
                .map_err(|_| SpaceError::InvalidTokenFormat)?,
            Some(&claims.jti),
            Some("#atproto"),
        )
    }

    pub fn mint_service_jwt(&self, aud: &str, lxm: &str) -> Result<String, String> {
        let now = crate::sim_hooks::current_utc().timestamp();
        let jti = crate::sim_hooks::mint_outbound_jti_uuid_v4(
            b"space_host.service_jwt",
            &[aud.as_bytes(), lxm.as_bytes()],
        );
        self.sign_compact_jws(
            r##"{"alg":"ES256","typ":"JWT","kid":"#atproto"}"##,
            &json!({
                "iss": self.config.authority_did,
                "aud": aud,
                "lxm": lxm,
                "iat": now,
                "exp": now + 60,
                "jti": jti.to_string(),
            }),
        )
    }

    /// Sign the refusal of one credential request: `requester` is not an active member of
    /// `space_uri` (conversation `conversation_id`, `generation`, MLS `group_id`). `cnf.kid` is
    /// the request's fresh proof-of-possession key, so the refusal answers that request only.
    pub(crate) fn mint_space_denial(
        &self,
        space_uri: &str,
        requester: &str,
        credential_kid: &str,
        coordinates: (uuid::Uuid, i64, &[u8]),
        now_sec: u64,
    ) -> Result<String, String> {
        let (conversation_id, generation, group_id) = coordinates;
        let jti = crate::sim_hooks::mint_outbound_jti_uuid_v4(
            b"space_host.denial",
            &[
                self.authority_did().as_bytes(),
                space_uri.as_bytes(),
                requester.as_bytes(),
                credential_kid.as_bytes(),
            ],
        );
        self.sign_compact_jws(
            &format!(r##"{{"alg":"ES256","typ":"{SPACE_DENIAL_JWT_TYP}","kid":"#atproto"}}"##),
            &json!({
                "iss": self.authority_did(),
                "sub": space_uri,
                "aud": requester,
                "iat": now_sec,
                "exp": now_sec + SPACE_DENIAL_LIFETIME_SECS,
                "jti": jti.to_string(),
                "cnf": { "kid": credential_kid },
                "conversationId": conversation_id,
                "generation": generation,
                "groupId": hex::encode(group_id),
                "reason": SPACE_DENIAL_REASON,
            }),
        )
    }

    /// Compact low-S ES256 JWS of `header` (exact JSON) and `claims` under the `#atproto` key.
    fn sign_compact_jws(&self, header: &str, claims: &Value) -> Result<String, String> {
        let header = URL_SAFE_NO_PAD.encode(header);
        let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|e| e.to_string())?);
        let signing_input = format!("{header}.{claims}");
        let sig: Signature = self.config.signing_key.sign(signing_input.as_bytes());
        let norm = sig.normalize_s();
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(norm.to_bytes())
        ))
    }

    /// Generate a strictly monotonic 13-character ATProto base32-sortable TID (`> prev_rev` if present).
    pub fn next_monotonic_tid(&self, now_sec: u64, prev_rev: Option<&str>) -> String {
        let bump = self.tid_counter.fetch_add(1, Ordering::SeqCst) + 1;
        let mut micros = now_sec
            .saturating_mul(1_000_000)
            .saturating_add(bump % 1_000_000);
        if let Some(prev) = prev_rev.and_then(decode_tid_micros) {
            if micros <= prev {
                micros = prev.saturating_add(1);
            }
        }
        encode_tid_micros(micros, 0)
    }

    fn active_deterministic_clock(&self) -> Option<Arc<dyn crate::sim_hooks::DsClock>> {
        crate::sim_hooks::active_scoped_clock()
            .filter(|clock| clock.is_deterministic())
            .or_else(|| {
                self.clock
                    .is_deterministic()
                    .then(|| Arc::clone(&self.clock))
            })
    }

    fn now_utc(&self, sim_clock: Option<&Arc<dyn crate::sim_hooks::DsClock>>) -> DateTime<Utc> {
        if let Some(clock) = sim_clock {
            clock.now_utc()
        } else {
            self.clock.now_utc()
        }
    }

    fn singleflight_scope(sim_clock: Option<&Arc<dyn crate::sim_hooks::DsClock>>) -> usize {
        sim_clock
            .and_then(|clock| clock.simulation_counters())
            .map(|counters| std::ptr::from_ref(counters) as usize)
            .unwrap_or(0)
    }

    fn check_did_cache(
        &self,
        sim_clock: Option<&Arc<dyn crate::sim_hooks::DsClock>>,
        bare_did: &str,
        force_refresh: bool,
        now: DateTime<Utc>,
    ) -> Option<Result<ResolvedDidEntry, SpaceError>> {
        let cooldown = self.config.limits.identity_refresh_cooldown;
        if let Some(clock) = sim_clock {
            let counters = clock
                .simulation_counters()
                .expect("deterministic clocks own simulation counters");
            let cached = counters
                .space_did_cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(self.authority_did())
                .and_then(|cache| cache.get(bare_did))
                .cloned();
            if let Some(cached) = cached {
                if is_within_ttl(cached.fetched_at, now, SPACE_CACHE_TTL) {
                    if !force_refresh
                        || is_within_cooldown(cached.last_refresh_attempt, now, cooldown)
                    {
                        return Some(Ok(ResolvedDidEntry {
                            verifying_key: cached.verifying_key,
                            endpoint_url: cached.endpoint_url,
                            is_override: false,
                            from_cache: true,
                        }));
                    }
                    return None;
                }
            }
            let neg = counters
                .space_did_negative_cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(self.authority_did())
                .and_then(|cache| cache.get(bare_did))
                .cloned();
            if let Some(neg) = neg {
                if now < neg.expires_at {
                    return Some(Err(neg.error.into_space_error()));
                }
            }
            return None;
        }

        if let Some(cached) = self.did_cache.get(bare_did) {
            if is_within_ttl(cached.fetched_at, now, SPACE_CACHE_TTL) {
                if !force_refresh || is_within_cooldown(cached.last_refresh_attempt, now, cooldown)
                {
                    #[cfg(any(test, feature = "test-support"))]
                    self.did_cache_hits.fetch_add(1, Ordering::SeqCst);
                    return Some(Ok(ResolvedDidEntry {
                        verifying_key: cached.verifying_key,
                        endpoint_url: cached.endpoint_url,
                        is_override: false,
                        from_cache: true,
                    }));
                }
                return None;
            }
        }
        if let Some(neg) = self.did_negative_cache.get(bare_did) {
            if now < neg.expires_at {
                return Some(Err(neg.error.into_space_error()));
            }
        }
        None
    }

    fn store_did_success(
        &self,
        sim_clock: Option<&Arc<dyn crate::sim_hooks::DsClock>>,
        bare_did: String,
        vk: SpaceVerifyingKey,
        ep: String,
        now: DateTime<Utc>,
    ) {
        if let Some(clock) = sim_clock {
            let counters = clock
                .simulation_counters()
                .expect("deterministic clocks own simulation counters");
            if let Some(neg_cache) = counters
                .space_did_negative_cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(self.authority_did())
            {
                neg_cache.remove(&bare_did);
            }
            let max_cap =
                usize::try_from(self.config.limits.did_cache_max_capacity).unwrap_or(usize::MAX);
            let mut root = counters
                .space_did_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let cache = root.entry(self.authority_did().to_string()).or_default();
            if max_cap > 0 && !cache.contains_key(&bare_did) && cache.len() >= max_cap {
                cache.retain(|_, entry| is_within_ttl(entry.fetched_at, now, SPACE_CACHE_TTL));
                if cache.len() >= max_cap {
                    if let Some(oldest_key) = cache
                        .iter()
                        .min_by(|(k1, v1), (k2, v2)| {
                            v1.fetched_at.cmp(&v2.fetched_at).then_with(|| k1.cmp(k2))
                        })
                        .map(|(k, _)| k.clone())
                    {
                        cache.remove(&oldest_key);
                    }
                }
            }
            if max_cap > 0 {
                cache.insert(
                    bare_did,
                    SimCachedDidEntry {
                        verifying_key: vk,
                        endpoint_url: ep,
                        fetched_at: now,
                        last_refresh_attempt: now,
                    },
                );
            }
        } else {
            self.did_negative_cache.invalidate(&bare_did);
            self.did_cache.insert(
                bare_did,
                CachedDidEntry {
                    verifying_key: vk,
                    endpoint_url: ep,
                    fetched_at: now,
                    last_refresh_attempt: now,
                },
            );
        }
    }

    fn record_did_failure(
        &self,
        sim_clock: Option<&Arc<dyn crate::sim_hooks::DsClock>>,
        bare_did: &str,
        error: DidFetchError,
        now: DateTime<Utc>,
    ) {
        let neg_ttl = self.config.limits.identity_negative_cache_ttl;
        let neg_cap = self.config.limits.identity_negative_cache_max_capacity;
        if let Some(clock) = sim_clock {
            let counters = clock
                .simulation_counters()
                .expect("deterministic clocks own simulation counters");
            {
                let mut root = counters
                    .space_did_cache
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(cache) = root.get_mut(self.authority_did()) {
                    if let Some(existing) = cache.get_mut(bare_did) {
                        if is_within_ttl(existing.fetched_at, now, SPACE_CACHE_TTL) {
                            existing.last_refresh_attempt = now;
                            return;
                        }
                        cache.remove(bare_did);
                    }
                }
            }
            if neg_ttl.is_zero() || neg_cap == 0 {
                return;
            }
            let max_cap = usize::try_from(neg_cap).unwrap_or(usize::MAX);
            let mut root = counters
                .space_did_negative_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let cache = root.entry(self.authority_did().to_string()).or_default();
            if !cache.contains_key(bare_did) && cache.len() >= max_cap {
                cache.retain(|_, entry| now < entry.expires_at);
                if cache.len() >= max_cap {
                    if let Some(oldest_key) = cache
                        .iter()
                        .min_by(|(k1, v1), (k2, v2)| {
                            v1.expires_at.cmp(&v2.expires_at).then_with(|| k1.cmp(k2))
                        })
                        .map(|(k, _)| k.clone())
                    {
                        cache.remove(&oldest_key);
                    }
                }
            }
            cache.insert(
                bare_did.to_string(),
                SimNegativeDidEntry {
                    error,
                    expires_at: negative_expires_at(now, neg_ttl),
                },
            );
            return;
        }

        if let Some(mut existing) = self.did_cache.get(bare_did) {
            if is_within_ttl(existing.fetched_at, now, SPACE_CACHE_TTL) {
                existing.last_refresh_attempt = now;
                self.did_cache.insert(bare_did.to_string(), existing);
                return;
            }
        }
        if neg_ttl.is_zero() || neg_cap == 0 {
            return;
        }
        self.did_negative_cache.insert(
            bare_did.to_string(),
            NegativeDidEntry {
                error,
                expires_at: negative_expires_at(now, neg_ttl),
            },
        );
    }

    fn check_client_key_cache(
        &self,
        cache_key: &str,
        force_refresh: bool,
        now: DateTime<Utc>,
    ) -> Option<Result<(SpaceVerifyingKey, bool), SpaceError>> {
        let cooldown = self.config.limits.identity_refresh_cooldown;
        if let Some(cached) = self.client_key_cache.get(cache_key) {
            if is_within_ttl(cached.fetched_at, now, SPACE_CACHE_TTL) {
                if !force_refresh || is_within_cooldown(cached.last_refresh_attempt, now, cooldown)
                {
                    return Some(Ok((cached.verifying_key, true)));
                }
                return None;
            }
        }
        if let Some(neg) = self.client_key_negative_cache.get(cache_key) {
            if now < neg.expires_at {
                return Some(Err(SpaceError::Unauthorized(neg.reason)));
            }
        }
        None
    }

    fn store_client_key_success(
        &self,
        cache_key: String,
        vk: SpaceVerifyingKey,
        now: DateTime<Utc>,
    ) {
        self.client_key_negative_cache.invalidate(&cache_key);
        self.client_key_cache.insert(
            cache_key,
            CachedClientKeyEntry {
                verifying_key: vk,
                fetched_at: now,
                last_refresh_attempt: now,
            },
        );
    }

    fn record_client_key_failure(&self, cache_key: &str, reason: String, now: DateTime<Utc>) {
        if let Some(mut existing) = self.client_key_cache.get(cache_key) {
            if is_within_ttl(existing.fetched_at, now, SPACE_CACHE_TTL) {
                existing.last_refresh_attempt = now;
                self.client_key_cache
                    .insert(cache_key.to_string(), existing);
                return;
            }
        }
        let neg_ttl = self.config.limits.identity_negative_cache_ttl;
        let neg_cap = self.config.limits.identity_negative_cache_max_capacity;
        if neg_ttl.is_zero() || neg_cap == 0 {
            return;
        }
        self.client_key_negative_cache.insert(
            cache_key.to_string(),
            NegativeClientKeyEntry {
                reason,
                expires_at: negative_expires_at(now, neg_ttl),
            },
        );
    }

    /// Resolve a DID's `#atproto` verification key + service endpoint URL in a `Send`-safe async context.
    pub async fn resolve_did_entry(
        &self,
        did_or_ref: &str,
        force_refresh: bool,
    ) -> Result<(SpaceVerifyingKey, String, bool), SpaceError> {
        let resolved = self
            .resolve_did_entry_with_origin(did_or_ref, force_refresh)
            .await?;
        Ok((
            resolved.verifying_key,
            resolved.endpoint_url,
            resolved.is_override,
        ))
    }

    async fn resolve_did_entry_with_origin(
        &self,
        did_or_ref: &str,
        force_refresh: bool,
    ) -> Result<ResolvedDidEntry, SpaceError> {
        let bare_did = crate::identity::canonical_did(did_or_ref).to_string();
        if bare_did.len() > MAX_CACHE_DID_LEN || did_or_ref.len() > MAX_CACHE_DID_LEN + 256 {
            return Err(SpaceError::InvalidDid(
                "DID exceeds maximum allowed length".into(),
            ));
        }
        if bare_did == self.config.authority_did {
            #[cfg(feature = "sim")]
            if let Some(hooks) = crate::sim_hooks::active_sim_ds() {
                return Ok(ResolvedDidEntry {
                    verifying_key: self.authority_verifying_key(),
                    endpoint_url: hooks.self_endpoint.clone(),
                    is_override: false,
                    from_cache: false,
                });
            }
            let self_ep = std::env::var("SELF_ENDPOINT")
                .unwrap_or_else(|_| "https://chat.catbird.blue".to_string());
            return Ok(ResolvedDidEntry {
                verifying_key: self.authority_verifying_key(),
                endpoint_url: self_ep,
                is_override: false,
                from_cache: false,
            });
        }

        #[cfg(any(test, feature = "test-support"))]
        if let Some(entry) = self
            .test_did_overrides
            .read()
            .ok()
            .and_then(|m| m.get(&bare_did).cloned())
        {
            return Ok(ResolvedDidEntry {
                verifying_key: entry.verifying_key,
                endpoint_url: entry.endpoint_url,
                is_override: true,
                from_cache: false,
            });
        }

        let sim_clock = self.active_deterministic_clock();
        let now = self.now_utc(sim_clock.as_ref());

        // Fast path: check positive/negative caches before acquiring singleflight lock.
        if let Some(result) =
            self.check_did_cache(sim_clock.as_ref(), &bare_did, force_refresh, now)
        {
            return result;
        }

        enum SingleflightRole {
            Waiter(watch::Receiver<Option<DidInflightOutcome>>),
            Leader(watch::Sender<Option<DidInflightOutcome>>),
        }

        let sf_key = SingleflightKey {
            sim_scope: Self::singleflight_scope(sim_clock.as_ref()),
            key: bare_did.clone(),
        };

        let role = {
            let mut inflight = self.did_inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = inflight.get(&sf_key).cloned() {
                SingleflightRole::Waiter(rx)
            } else {
                // Re-check cache in case a previous leader just finished and removed itself.
                let now_recheck = self.now_utc(sim_clock.as_ref());
                if let Some(result) =
                    self.check_did_cache(sim_clock.as_ref(), &bare_did, force_refresh, now_recheck)
                {
                    return result;
                }
                if inflight.len() >= self.config.limits.identity_fetch_max_inflight {
                    return Err(SpaceError::DidResolutionFailed(
                        "DID resolution in-flight limit reached".into(),
                    ));
                }
                let (tx, rx) = watch::channel(None);
                inflight.insert(sf_key.clone(), rx);
                SingleflightRole::Leader(tx)
            }
        };

        match role {
            SingleflightRole::Waiter(mut rx) => {
                let outcome = match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => guard.clone().expect("wait_for guaranteed Some"),
                    Err(_) => Err(DidFetchError::ResolutionFailed(
                        "in-flight DID resolution cancelled".to_string(),
                    )),
                };
                match outcome {
                    Ok((verifying_key, endpoint_url)) => Ok(ResolvedDidEntry {
                        verifying_key,
                        endpoint_url,
                        is_override: false,
                        from_cache: false,
                    }),
                    Err(err) => Err(err.into_space_error()),
                }
            }
            SingleflightRole::Leader(tx) => {
                let guard = InflightGuard::new(&self.did_inflight, sf_key);

                let doc_url = if bare_did.starts_with("did:plc:") {
                    let plc_base = std::env::var("PLC_DIRECTORY_URL")
                        .unwrap_or_else(|_| "https://plc.directory".to_string());
                    Ok(format!("{}/{}", plc_base.trim_end_matches('/'), bare_did))
                } else if bare_did.starts_with("did:web:") {
                    crate::identity::did_web_document_url(&bare_did).ok_or_else(|| {
                        DidFetchError::ResolutionFailed(format!("invalid did:web: {bare_did}"))
                    })
                } else {
                    Err(DidFetchError::InvalidDid(bare_did.clone()))
                };

                let doc_url = match doc_url {
                    Ok(url) => url,
                    Err(err) => {
                        let now_err = self.now_utc(sim_clock.as_ref());
                        self.record_did_failure(
                            sim_clock.as_ref(),
                            &bare_did,
                            err.clone(),
                            now_err,
                        );
                        guard.finish(tx, Err(err.clone()));
                        return Err(err.into_space_error());
                    }
                };

                // Acquire global outbound concurrency permit with short timeout.
                // Local backpressure fails fast WITHOUT negatively caching the DID.
                let permit = match tokio::time::timeout(
                    self.config.limits.identity_fetch_acquire_timeout,
                    Arc::clone(&self.identity_fetch_semaphore).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        let err = DidFetchError::ResolutionFailed(
                            "DID resolution semaphore closed".to_string(),
                        );
                        guard.finish(tx, Err(err.clone()));
                        return Err(err.into_space_error());
                    }
                    Err(_) => {
                        let err = DidFetchError::ResolutionFailed(
                            "DID resolution concurrency acquire timed out".to_string(),
                        );
                        guard.finish(tx, Err(err.clone()));
                        return Err(err.into_space_error());
                    }
                };

                let fetch_outcome: Result<(SpaceVerifyingKey, String), DidFetchError> = async {
                    let validated = validate_https_url_async(&doc_url, None, false)
                        .await
                        .map_err(|e| DidFetchError::ResolutionFailed(e.to_string()))?;

                    let client = build_pinned_did_document_client(&validated)
                        .await
                        .map_err(|e| DidFetchError::ResolutionFailed(e.to_string()))?;

                    let doc = fetch_space_identity_json(
                        client.get(&validated.effective_url),
                        "DID document",
                    )
                    .await
                    .map_err(DidFetchError::ResolutionFailed)?;
                    let vk = extract_atproto_verifying_key(&doc, &bare_did)
                        .map_err(|e| DidFetchError::ResolutionFailed(e.to_string()))?;
                    let fragment = did_or_ref
                        .split_once('#')
                        .map(|(_, f)| format!("#{f}"))
                        .unwrap_or_else(|| "#atproto_pds".to_string());
                    let ep = extract_service_endpoint(&doc, &fragment)
                        .or_else(|| extract_service_endpoint(&doc, "#atproto_pds"))
                        .or_else(|| extract_service_endpoint(&doc, "#atproto_sync"))
                        .unwrap_or_default();
                    Ok((vk, ep))
                }
                .await;
                drop(permit);

                let now_done = self.now_utc(sim_clock.as_ref());
                match fetch_outcome {
                    Ok((vk, ep)) => {
                        self.store_did_success(
                            sim_clock.as_ref(),
                            bare_did,
                            vk.clone(),
                            ep.clone(),
                            now_done,
                        );
                        guard.finish(tx, Ok((vk.clone(), ep.clone())));
                        Ok(ResolvedDidEntry {
                            verifying_key: vk,
                            endpoint_url: ep,
                            is_override: false,
                            from_cache: false,
                        })
                    }
                    Err(err) => {
                        self.record_did_failure(
                            sim_clock.as_ref(),
                            &bare_did,
                            err.clone(),
                            now_done,
                        );
                        guard.finish(tx, Err(err.clone()));
                        Err(err.into_space_error())
                    }
                }
            }
        }
    }

    #[cfg(test)]
    async fn resolve_client_attestation_key(
        &self,
        client_id_url: &str,
        kid: &str,
        force_refresh: bool,
    ) -> Result<SpaceVerifyingKey, SpaceError> {
        self.resolve_client_attestation_key_with_origin(client_id_url, kid, force_refresh)
            .await
            .map(|(vk, _)| vk)
    }

    async fn resolve_client_attestation_key_with_origin(
        &self,
        client_id_url: &str,
        kid: &str,
        force_refresh: bool,
    ) -> Result<(SpaceVerifyingKey, bool), SpaceError> {
        if client_id_url.len() > MAX_CACHE_CLIENT_ID_LEN {
            return Err(SpaceError::Unauthorized(
                "client_id exceeds maximum allowed length".into(),
            ));
        }
        if kid.len() > MAX_CACHE_KID_LEN {
            return Err(SpaceError::Unauthorized(
                "client attestation kid exceeds maximum allowed length".into(),
            ));
        }
        let cache_key = format!("{client_id_url}#{kid}");

        #[cfg(any(test, feature = "test-support"))]
        if let Some(vk) = self
            .test_client_keys
            .read()
            .ok()
            .and_then(|m| m.get(&cache_key).cloned())
        {
            return Ok((vk, false));
        }

        let sim_clock = self.active_deterministic_clock();
        let now = self.now_utc(sim_clock.as_ref());

        // Fast path: check positive/negative caches before acquiring singleflight lock.
        if let Some(result) = self.check_client_key_cache(&cache_key, force_refresh, now) {
            return result;
        }

        enum SingleflightRole {
            Waiter(watch::Receiver<Option<ClientKeyInflightOutcome>>),
            Leader(watch::Sender<Option<ClientKeyInflightOutcome>>),
        }

        let sf_key = SingleflightKey {
            sim_scope: Self::singleflight_scope(sim_clock.as_ref()),
            key: cache_key.clone(),
        };

        let role = {
            let mut inflight = self
                .client_key_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = inflight.get(&sf_key).cloned() {
                SingleflightRole::Waiter(rx)
            } else {
                let now_recheck = self.now_utc(sim_clock.as_ref());
                if let Some(result) =
                    self.check_client_key_cache(&cache_key, force_refresh, now_recheck)
                {
                    return result;
                }
                if inflight.len() >= self.config.limits.identity_fetch_max_inflight {
                    return Err(SpaceError::Unauthorized(
                        "client key resolution in-flight limit reached".into(),
                    ));
                }
                let (tx, rx) = watch::channel(None);
                inflight.insert(sf_key.clone(), rx);
                SingleflightRole::Leader(tx)
            }
        };

        match role {
            SingleflightRole::Waiter(mut rx) => {
                let outcome = match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => guard.clone().expect("wait_for guaranteed Some"),
                    Err(_) => Err("in-flight client key resolution cancelled".to_string()),
                };
                outcome
                    .map(|vk| (vk, false))
                    .map_err(SpaceError::Unauthorized)
            }
            SingleflightRole::Leader(tx) => {
                let guard = InflightGuard::new(&self.client_key_inflight, sf_key);

                // Acquire global outbound concurrency permit with short timeout.
                // Local backpressure fails fast WITHOUT negatively caching the client key.
                let permit = match tokio::time::timeout(
                    self.config.limits.identity_fetch_acquire_timeout,
                    Arc::clone(&self.identity_fetch_semaphore).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        let msg = "client key resolution semaphore closed".to_string();
                        guard.finish(tx, Err(msg.clone()));
                        return Err(SpaceError::Unauthorized(msg));
                    }
                    Err(_) => {
                        let msg = "client key resolution concurrency acquire timed out".to_string();
                        guard.finish(tx, Err(msg.clone()));
                        return Err(SpaceError::Unauthorized(msg));
                    }
                };

                let fetch_outcome: Result<SpaceVerifyingKey, String> = async {
                    let allow_loopback =
                        revocation_fanout::allow_loopback_space_endpoint(client_id_url);
                    let validated = validate_https_url_async(client_id_url, None, allow_loopback)
                        .await
                        .map_err(|e| e.to_string())?;

                    let client = build_pinned_client_metadata_client(&validated)
                        .await
                        .map_err(|e| e.to_string())?;

                    let meta = fetch_space_identity_json(
                        client.get(&validated.effective_url),
                        "client metadata",
                    )
                    .await?;
                    if meta.get("client_id").and_then(Value::as_str) != Some(client_id_url) {
                        return Err("client metadata client_id mismatch".into());
                    }

                    let keys_val = if let Some(keys) = meta
                        .get("jwks")
                        .and_then(|j| j.get("keys"))
                        .and_then(Value::as_array)
                    {
                        keys.clone()
                    } else if let Some(jwks_uri) = meta.get("jwks_uri").and_then(Value::as_str) {
                        let allow_jwks_loopback =
                            revocation_fanout::allow_loopback_space_endpoint(jwks_uri);
                        let jwks_validated =
                            validate_https_url_async(jwks_uri, None, allow_jwks_loopback)
                                .await
                                .map_err(|e| e.to_string())?;
                        let jwks_client = build_pinned_jwks_client(&jwks_validated)
                            .await
                            .map_err(|e| e.to_string())?;
                        let jwks_doc = fetch_space_identity_json(
                            jwks_client.get(&jwks_validated.effective_url),
                            "client jwks_uri",
                        )
                        .await?;
                        jwks_doc
                            .get("keys")
                            .and_then(Value::as_array)
                            .cloned()
                            .ok_or_else(|| "client jwks_uri missing keys array".to_string())?
                    } else {
                        return Err("client metadata missing jwks and jwks_uri".into());
                    };

                    extract_client_jwk_verifying_key(&keys_val, kid).map_err(|e| e.to_string())
                }
                .await;
                drop(permit);

                let now_done = self.now_utc(sim_clock.as_ref());
                match fetch_outcome {
                    Ok(vk) => {
                        self.store_client_key_success(cache_key, vk.clone(), now_done);
                        guard.finish(tx, Ok(vk.clone()));
                        Ok((vk, false))
                    }
                    Err(reason) => {
                        self.record_client_key_failure(&cache_key, reason.clone(), now_done);
                        guard.finish(tx, Err(reason.clone()));
                        Err(SpaceError::Unauthorized(reason))
                    }
                }
            }
        }
    }

    /// Resolve the issuer key once and refresh it once on a signature mismatch (subject to cooldown).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn verify_space_token_send(
        &self,
        kind: SpaceTokenKind,
        jwt: &str,
        now: u64,
    ) -> Result<SpaceTokenClaims, SpaceError> {
        let token = ParsedToken::parse(kind, jwt, now)?;
        self.verify_parsed_space_token_send(kind, token).await
    }

    /// Verify a pre-parsed token, refreshing a cached key at most once per cooldown window
    /// on signature mismatch.
    pub(crate) async fn verify_parsed_space_token_send(
        &self,
        kind: SpaceTokenKind,
        token: ParsedToken<'_>,
    ) -> Result<SpaceTokenClaims, SpaceError> {
        let token_ref = &token;
        let resolve = |refresh: bool| async move {
            if kind == SpaceTokenKind::ClientAttestation {
                let kid = token_ref
                    .header
                    .kid
                    .as_deref()
                    .ok_or(SpaceError::InvalidTokenFormat)?;
                self.resolve_client_attestation_key_with_origin(&token_ref.claims.iss, kid, refresh)
                    .await
            } else {
                let resolved = self
                    .resolve_did_entry_with_origin(&token_ref.claims.iss, refresh)
                    .await?;
                Ok((resolved.verifying_key, resolved.from_cache))
            }
        };

        let (key, first_from_cache) = resolve(false).await?;
        if token.verify(&key) {
            return Ok(token.claims);
        }
        if !first_from_cache {
            return Err(SpaceError::InvalidSignature);
        }

        let (refreshed_key, second_from_cache) = resolve(true).await?;
        if second_from_cache {
            // Refresh was suppressed by cooldown: key is unchanged, skip redundant verify.
            return Err(SpaceError::InvalidSignature);
        }
        if token.verify(&refreshed_key) {
            return Ok(token.claims);
        }
        Err(SpaceError::InvalidSignature)
    }
}

fn extract_client_jwk_verifying_key(
    keys: &[Value],
    expected_kid: &str,
) -> Result<SpaceVerifyingKey, SpaceError> {
    for jwk in keys {
        if jwk.get("kid").and_then(Value::as_str) != Some(expected_kid) {
            continue;
        }
        if jwk.get("kty").and_then(Value::as_str) != Some("EC")
            || jwk.get("crv").and_then(Value::as_str) != Some("P-256")
        {
            return Err(SpaceError::Unauthorized(
                "client attestation JWK must be EC P-256".into(),
            ));
        }
        if let Some(alg) = jwk.get("alg").and_then(Value::as_str) {
            if alg != "ES256" {
                return Err(SpaceError::Unauthorized(format!(
                    "unsupported client attestation JWK alg {alg}"
                )));
            }
        }
        let x_b64 = jwk
            .get("x")
            .and_then(Value::as_str)
            .ok_or_else(|| SpaceError::Unauthorized("JWK missing x".into()))?;
        let y_b64 = jwk
            .get("y")
            .and_then(Value::as_str)
            .ok_or_else(|| SpaceError::Unauthorized("JWK missing y".into()))?;
        let x = URL_SAFE_NO_PAD
            .decode(x_b64)
            .map_err(|e| SpaceError::Unauthorized(e.to_string()))?;
        let y = URL_SAFE_NO_PAD
            .decode(y_b64)
            .map_err(|e| SpaceError::Unauthorized(e.to_string()))?;
        if x.len() != 32 || y.len() != 32 {
            return Err(SpaceError::Unauthorized(
                "P-256 JWK coordinates must be 32 bytes".into(),
            ));
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        let vk = P256VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|e| SpaceError::Unauthorized(e.to_string()))?;
        return Ok(p256_verification_key(&vk));
    }
    Err(SpaceError::Unauthorized(format!(
        "client metadata JWKS has no key matching kid {expected_kid}"
    )))
}

fn p256_did_document(did: &str, key: &P256VerifyingKey) -> crate::auth::DidDocument {
    crate::auth::DidDocument {
        id: did.to_string(),
        verification_method: vec![crate::auth::VerificationMethod {
            id: "#atproto".to_string(),
            key_type: "Multikey".to_string(),
            controller: did.to_string(),
            public_key_multibase: Some(crate::identity::did_doc::encode_p256_multikey(key)),
            public_key_jwk: None,
        }],
        service: None,
    }
}
fn extract_atproto_verifying_key(
    doc: &Value,
    bare_did: &str,
) -> Result<SpaceVerifyingKey, SpaceError> {
    let decoded = labyrinth_protocol::did_multikey::extract_multikey(
        doc,
        bare_did,
        labyrinth_protocol::did_multikey::MethodSelector::Fragment("#atproto"),
    )
    .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))?;
    match decoded {
        labyrinth_protocol::did_multikey::DecodedMultikey::P256(bytes) => {
            let vk = P256VerifyingKey::from_sec1_bytes(&bytes)
                .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))?;
            Ok(p256_verification_key(&vk))
        }
        labyrinth_protocol::did_multikey::DecodedMultikey::Secp256k1(bytes) => {
            SpaceVerifyingKey::from_secp256k1_public_key(&bytes)
                .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))
        }
        labyrinth_protocol::did_multikey::DecodedMultikey::Ed25519(_) => Err(
            SpaceError::DidResolutionFailed("unsupported #atproto multicodec".into()),
        ),
    }
}

fn extract_service_endpoint(doc: &Value, fragment: &str) -> Option<String> {
    let services = doc.get("service")?.as_array()?;
    for svc in services {
        let id = svc.get("id")?.as_str()?;
        if id == fragment || id.ends_with(fragment) {
            if let Some(ep) = svc.get("serviceEndpoint").and_then(Value::as_str) {
                return Some(ep.trim_end_matches('/').to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim_hooks::{with_ds_clock, DsClock as _, ManualDsClock};

    #[test]
    fn strict_space_ref_accepts_only_the_at_space_form() {
        let space = "at:space/did:web:authority.example/blue.catbird.partridge.conversation/c-0";
        let parsed = parse_strict_space_ref(space).expect("canonical Space ref");
        assert_eq!(parsed.space_did().as_str(), "did:web:authority.example");
        assert_eq!(
            parsed.space_type().as_str(),
            "blue.catbird.partridge.conversation"
        );
        assert_eq!(parsed.skey().as_str(), "c-0");
        for rejected in [
            "at://did:web:authority.example/space/blue.catbird.partridge.conversation/c-0",
            "at:space/authority.example/blue.catbird.partridge.conversation/c-0",
            "at-space://did:web:authority.example/blue.catbird.partridge.conversation/c-0",
            "at://space/did:web:authority.example/blue.catbird.partridge.conversation/c-0",
            "at://did:web:authority.example/com.atproto.space.space/blue.catbird.partridge.conversation:c-0",
            "at:space/did:web:authority.example/blue.catbird.partridge.conversation/c-0/did:plc:a/b.c.d/3l2a",
            "at:space/did:web:authority.example/blue.catbird.partridge.conversation/c-0/",
        ] {
            assert!(parse_strict_space_ref(rejected).is_none(), "{rejected}");
        }
    }

    #[tokio::test]
    async fn space_identity_json_rejects_large_documents_before_decode() {
        use axum::{body::Body, routing::get, Router};
        use futures::stream;
        let oversized = vec![b' '; DID_DOCUMENT_MAX_BYTES + 1];
        let app = Router::new()
            .route("/valid", get(|| async { r#"{"keys":[]}"# }))
            .route(
                "/declared",
                get({
                    let bytes = oversized.clone();
                    move || async move { bytes }
                }),
            )
            .route(
                "/streamed",
                get(move || async move {
                    Body::from_stream(stream::iter([Ok::<_, std::io::Error>(oversized)]))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let fetch = |path| {
            fetch_space_identity_json(client.get(format!("http://{address}/{path}")), "fixture")
        };
        assert_eq!(fetch("valid").await.unwrap(), json!({"keys": []}));
        for path in ["declared", "streamed"] {
            let error = fetch(path).await.unwrap_err();
            assert!(error.contains("exceed"), "{path}: {error}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn space_credential_jtis_and_tokens_replay_per_clock() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_credential_test")
            .unwrap();
        let runtime = SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:authority.example".to_string(),
                P256SigningKey::from_slice(&[3; 32]).unwrap(),
            ),
        );
        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let space_uri =
            "at:space/did:web:authority.example/blue.catbird.partridge.conversation/test-0";
        let credential_kid = petrel_spaces::encode_p256_did_key(
            runtime
                .config
                .signing_key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes(),
        )
        .unwrap();
        let mint = || {
            let claims = SpaceTokenClaims {
                iss: runtime.authority_did().to_string(),
                sub: space_uri.to_string(),
                aud: None,
                iat: now.timestamp() as u64,
                exp: now.timestamp() as u64 + 600,
                jti: runtime.mint_credential_jti(space_uri, "did:web:writer.example"),
                cnf: Some(petrel_spaces::CnfClaim {
                    kid: credential_kid.clone(),
                }),
            };
            let jwt = runtime.mint_credential(&claims).unwrap();
            (claims.jti, jwt)
        };
        let baseline = with_ds_clock(clock.clone(), mint);
        assert_ne!(with_ds_clock(clock.clone(), mint), baseline);
        clock.reset_counters();
        assert_eq!(with_ds_clock(clock, mint), baseline);
        assert_eq!(
            with_ds_clock(Arc::new(ManualDsClock::new(now)), mint),
            baseline
        );
        let verified = runtime
            .verify_space_token_send(
                SpaceTokenKind::Credential,
                &baseline.1,
                now.timestamp() as u64,
            )
            .await
            .unwrap();
        assert_eq!(verified.jti, baseline.0);
    }

    #[cfg(feature = "sim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn did_resolution_http_calls_are_isolated_per_run_and_follow_sim_ttl() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, SimDsHooks};

        const TARGET: &str = "did:web:scoped-space-cache.example";
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_cache_test")
            .unwrap();
        let runtime = Arc::new(SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:authority.example".to_string(),
                P256SigningKey::from_slice(&[3; 32]).unwrap(),
            ),
        ));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let spawn_run = |key_byte: u8| {
            let runtime = Arc::clone(&runtime);
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                let clock = Arc::new(ManualDsClock::new(
                    DateTime::from_timestamp(1_600_000_000, 0).unwrap(),
                ));
                let key = P256SigningKey::from_slice(&[key_byte; 32]).unwrap();
                let endpoint = format!("https://writer-{key_byte}.example");
                let document = serde_json::to_vec(&json!({
                    "id": TARGET,
                    "verificationMethod": [{
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": TARGET,
                        "publicKeyMultibase": crate::identity::did_doc::encode_p256_multikey(key.verifying_key()),
                    }],
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": endpoint,
                    }],
                }))
                .unwrap();
                let calls = Arc::new(AtomicU64::new(0));
                let transport_calls = Arc::clone(&calls);
                let hooks = Arc::new(SimDsHooks {
                    service_did: runtime.authority_did().to_string(),
                    self_endpoint: "https://authority.example".to_string(),
                    signing_key_pem: None,
                    group_relay_hmac_secret: None,
                    http_transport: Arc::new(move |_| {
                        transport_calls.fetch_add(1, Ordering::SeqCst);
                        let body = document.clone();
                        Box::pin(async move {
                            Ok(http::Response::builder()
                                .header("content-type", "application/json")
                                .body(body)
                                .unwrap())
                        })
                    }),
                    dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
                    retain_application_ciphertext: false,
                });
                scope_ds_clock(
                    clock.clone(),
                    scope_sim_ds(hooks, async {
                        let auth = crate::auth::shared_auth_middleware();
                        barrier.wait().await;
                        for _ in 0..2 {
                            let doc = auth.resolve_did(TARGET).await.unwrap();
                            assert_eq!(doc.service.unwrap()[0].service_endpoint, endpoint);
                            let (_, ep, _) =
                                runtime.resolve_did_entry(TARGET, false).await.unwrap();
                            assert_eq!(ep, endpoint);
                        }
                        assert_eq!(calls.load(Ordering::SeqCst), 2, "one miss per cache");
                        tokio::task::yield_now().await;
                        let (_, ep, _) = runtime.resolve_did_entry(TARGET, false).await.unwrap();
                        assert_eq!(
                            ep, endpoint,
                            "another worker must not replace this run's key"
                        );
                        assert_eq!(calls.load(Ordering::SeqCst), 2);
                        clock.advance(chrono::TimeDelta::seconds(300));
                        auth.resolve_did(TARGET).await.unwrap();
                        runtime.resolve_did_entry(TARGET, false).await.unwrap();
                        assert_eq!(
                            calls.load(Ordering::SeqCst),
                            4,
                            "sim time expires both caches"
                        );
                        // Within the 30-second refresh cooldown, forced refresh serves from cache.
                        runtime.resolve_did_entry(TARGET, true).await.unwrap();
                        assert_eq!(
                            calls.load(Ordering::SeqCst),
                            4,
                            "forced key refresh within cooldown reuses cached key"
                        );
                        clock.advance(chrono::TimeDelta::seconds(
                            DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS as i64,
                        ));
                        runtime.resolve_did_entry(TARGET, true).await.unwrap();
                        assert_eq!(
                            calls.load(Ordering::SeqCst),
                            5,
                            "forced key refresh past cooldown still resolves"
                        );
                        clock.reset_counters();
                        auth.resolve_did(TARGET).await.unwrap();
                        runtime.resolve_did_entry(TARGET, false).await.unwrap();
                        assert_eq!(calls.load(Ordering::SeqCst), 7, "reset starts cold");
                    }),
                )
                .await;
            })
        };
        let (first, second) = tokio::join!(spawn_run(5), spawn_run(7));
        first.unwrap();
        second.unwrap();
        runtime.did_cache.run_pending_tasks();
        assert_eq!(runtime.did_cache.entry_count(), 0);
    }

    #[tokio::test]
    async fn did_and_client_key_caches_evict_above_max_capacity() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_cache_bounds_test")
            .unwrap();
        let limits = SpaceHostLimits {
            did_cache_max_capacity: 8,
            client_key_cache_max_capacity: 6,
            ..SpaceHostLimits::default()
        };
        let runtime = SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:authority.example".to_string(),
                P256SigningKey::from_slice(&[9; 32]).unwrap(),
            )
            .with_limits(limits),
        );
        let vk = runtime.authority_verifying_key();

        let now = Utc::now();
        for i in 0..64 {
            runtime.did_cache.insert(
                format!("did:web:flood-{i}.example"),
                CachedDidEntry {
                    verifying_key: vk.clone(),
                    endpoint_url: format!("https://flood-{i}.example"),
                    fetched_at: now,
                    last_refresh_attempt: now,
                },
            );
        }
        runtime.did_cache.run_pending_tasks();
        assert!(
            runtime.did_cache.entry_count() <= limits.did_cache_max_capacity,
            "did_cache entry_count {} exceeded cap {}",
            runtime.did_cache.entry_count(),
            limits.did_cache_max_capacity
        );

        for i in 0..48 {
            runtime.client_key_cache.insert(
                format!("https://client-{i}.example/metadata.json#kid-{i}"),
                CachedClientKeyEntry {
                    verifying_key: vk.clone(),
                    fetched_at: now,
                    last_refresh_attempt: now,
                },
            );
        }
        runtime.client_key_cache.run_pending_tasks();
        assert!(
            runtime.client_key_cache.entry_count() <= limits.client_key_cache_max_capacity,
            "client_key_cache entry_count {} exceeded cap {}",
            runtime.client_key_cache.entry_count(),
            limits.client_key_cache_max_capacity
        );
    }

    #[tokio::test]
    async fn oversized_cache_keys_are_rejected_before_insertion() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_oversized_key_test")
            .unwrap();
        let runtime = SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:authority.example".to_string(),
                P256SigningKey::from_slice(&[11; 32]).unwrap(),
            ),
        );

        let long_did = format!("did:web:{}.example", "a".repeat(MAX_CACHE_DID_LEN));
        let did_err = runtime
            .resolve_did_entry(&long_did, false)
            .await
            .unwrap_err();
        assert!(
            matches!(did_err, SpaceError::InvalidDid(_)),
            "expected InvalidDid, got {did_err:?}"
        );

        let long_client_id = format!(
            "https://{}.example/client-metadata.json",
            "b".repeat(MAX_CACHE_CLIENT_ID_LEN)
        );
        let client_err = runtime
            .resolve_client_attestation_key(&long_client_id, "kid-1", false)
            .await
            .unwrap_err();
        assert!(
            matches!(client_err, SpaceError::Unauthorized(_)),
            "expected Unauthorized for long client_id, got {client_err:?}"
        );

        let long_kid = "k".repeat(MAX_CACHE_KID_LEN + 1);
        let kid_err = runtime
            .resolve_client_attestation_key(
                "https://client.example/client-metadata.json",
                &long_kid,
                false,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(kid_err, SpaceError::Unauthorized(_)),
            "expected Unauthorized for long kid, got {kid_err:?}"
        );

        runtime.did_cache.run_pending_tasks();
        runtime.client_key_cache.run_pending_tasks();
        assert_eq!(runtime.did_cache.entry_count(), 0);
        assert_eq!(runtime.client_key_cache.entry_count(), 0);
    }

    #[tokio::test]
    async fn force_refresh_keeps_cached_entries_on_failure_and_respects_cooldown() {
        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_refresh_test")
            .unwrap();
        let runtime = SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:authority.example".to_string(),
                P256SigningKey::from_slice(&[13; 32]).unwrap(),
            ),
        )
        .with_clock(clock.clone());
        let vk = runtime.authority_verifying_key();

        let invalid_did = "did:unknown:stale-entry";
        runtime.store_did_success(
            Some(&(clock.clone() as Arc<dyn crate::sim_hooks::DsClock>)),
            invalid_did.to_string(),
            vk.clone(),
            "https://stale.example".to_string(),
            now,
        );
        let (_, ep, _) = runtime.resolve_did_entry(invalid_did, false).await.unwrap();
        assert_eq!(ep, "https://stale.example");

        // Within cooldown, force_refresh returns cached entry without failing or evicting.
        let resolved = runtime
            .resolve_did_entry_with_origin(invalid_did, true)
            .await
            .unwrap();
        assert_eq!(resolved.endpoint_url, "https://stale.example");
        assert!(resolved.from_cache);

        // Past cooldown, force_refresh attempts resolution, returns the error, keeps
        // the cached entry intact, and resets last_refresh_attempt for the next cooldown window.
        clock.advance(chrono::TimeDelta::seconds(
            DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS as i64,
        ));
        let refresh_err = runtime
            .resolve_did_entry(invalid_did, true)
            .await
            .unwrap_err();
        assert!(matches!(refresh_err, SpaceError::InvalidDid(_)));

        let kept = runtime
            .resolve_did_entry_with_origin(invalid_did, true)
            .await
            .unwrap();
        assert_eq!(kept.endpoint_url, "https://stale.example");
        assert!(kept.from_cache);

        // Same keep-on-failure and cooldown behavior for client_key_cache.
        let invalid_client_id = "not-a-valid-https-url";
        let kid = "kid-stale";
        let cache_key = format!("{invalid_client_id}#{kid}");
        let client_now = clock.now_utc();
        runtime.store_client_key_success(cache_key.clone(), vk, client_now);
        assert!(runtime
            .resolve_client_attestation_key(invalid_client_id, kid, false)
            .await
            .is_ok());

        // Within cooldown: returns cached key without attempting refresh.
        let (_, from_cache) = runtime
            .resolve_client_attestation_key_with_origin(invalid_client_id, kid, true)
            .await
            .unwrap();
        assert!(from_cache);

        // Past cooldown: fails refresh, keeps cached key, and resets cooldown.
        clock.advance(chrono::TimeDelta::seconds(
            DEFAULT_IDENTITY_REFRESH_COOLDOWN_SECS as i64,
        ));
        let client_refresh_err = runtime
            .resolve_client_attestation_key(invalid_client_id, kid, true)
            .await
            .unwrap_err();
        assert!(matches!(client_refresh_err, SpaceError::Unauthorized(_)));
        assert!(runtime.client_key_cache.get(&cache_key).is_some());

        let (_, kept_from_cache) = runtime
            .resolve_client_attestation_key_with_origin(invalid_client_id, kid, true)
            .await
            .unwrap();
        assert!(kept_from_cache);
    }

    #[tokio::test]
    async fn pinned_space_host_identity_clients_ignore_env_proxies() {
        for (host, path, kind) in [
            (
                "space-did-doc-proxy-test.example",
                crate::identity::DID_WEB_WELL_KNOWN_PATH,
                0u8,
            ),
            (
                "space-oauth-meta-proxy-test.example",
                "/client-metadata.json",
                1u8,
            ),
            ("space-jwks-proxy-test.example", "/jwks.json", 2u8),
        ] {
            crate::push_gateway::ssrf::test_support::assert_pinned_client_ignores_env_proxies_async(
                host,
                |target_addr| async move {
                    let effective_url = format!("https://{host}{path}");
                    let validated = crate::push_gateway::ssrf::ValidatedGatewayTarget {
                        url: url::Url::parse(&effective_url).unwrap(),
                        host: host.to_string(),
                        pinned_addrs: vec![target_addr],
                        effective_url,
                        is_test_override: false,
                    };
                    match kind {
                        0 => build_pinned_did_document_client(&validated).await,
                        1 => build_pinned_client_metadata_client(&validated).await,
                        _ => build_pinned_jwks_client(&validated).await,
                    }
                    .expect("build pinned space identity client")
                },
            )
            .await;
        }
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn singleflight_coalesces_concurrent_did_and_client_key_fetches() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, SimDsHooks};
        use std::sync::atomic::AtomicUsize;

        const TARGET_DID: &str = "did:web:singleflight-target.example";
        const CLIENT_ID: &str = "https://sf-client.example/client-metadata.json";
        const KID: &str = "sf-kid-1";

        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_sf_test")
            .unwrap();
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::new(
                    "did:web:authority.example".to_string(),
                    P256SigningKey::from_slice(&[31; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );

        let key = P256SigningKey::from_slice(&[32; 32]).unwrap();
        let did_doc = serde_json::to_vec(&json!({
            "id": TARGET_DID,
            "verificationMethod": [{
                "id": "#atproto",
                "type": "Multikey",
                "controller": TARGET_DID,
                "publicKeyMultibase": crate::identity::did_doc::encode_p256_multikey(key.verifying_key()),
            }],
        }))
        .unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let client_doc = serde_json::to_vec(&json!({
            "client_id": CLIENT_ID,
            "jwks": {
                "keys": [{
                    "kty": "EC",
                    "crv": "P-256",
                    "alg": "ES256",
                    "kid": KID,
                    "x": URL_SAFE_NO_PAD.encode(point.x().unwrap().as_slice()),
                    "y": URL_SAFE_NO_PAD.encode(point.y().unwrap().as_slice()),
                }]
            }
        }))
        .unwrap();

        let did_calls = Arc::new(AtomicUsize::new(0));
        let client_calls = Arc::new(AtomicUsize::new(0));
        let did_calls_t = Arc::clone(&did_calls);
        let client_calls_t = Arc::clone(&client_calls);
        let release = Arc::new(tokio::sync::Notify::new());
        let release_t = Arc::clone(&release);

        let hooks = Arc::new(SimDsHooks {
            service_did: runtime.authority_did().to_string(),
            self_endpoint: "https://authority.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |req| {
                let url = req.url.as_str().to_string();
                let body = if url.contains("singleflight-target.example") {
                    did_calls_t.fetch_add(1, Ordering::SeqCst);
                    did_doc.clone()
                } else {
                    client_calls_t.fetch_add(1, Ordering::SeqCst);
                    client_doc.clone()
                };
                let release_t = Arc::clone(&release_t);
                Box::pin(async move {
                    release_t.notified().await;
                    Ok(http::Response::builder()
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks.clone(), async {
                let mut tasks = Vec::new();
                for _ in 0..5 {
                    let rt = Arc::clone(&runtime);
                    let clk = clock.clone();
                    let hk = hooks.clone();
                    tasks.push(tokio::spawn(async move {
                        scope_ds_clock(
                            clk,
                            scope_sim_ds(hk, async move {
                                rt.resolve_did_entry(TARGET_DID, false).await
                            }),
                        )
                        .await
                    }));
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                release.notify_waiters();
                for task in tasks {
                    task.await.unwrap().unwrap();
                }
                assert_eq!(
                    did_calls.load(Ordering::SeqCst),
                    1,
                    "concurrent DID misses must coalesce into one outbound fetch"
                );

                let mut client_tasks = Vec::new();
                for _ in 0..5 {
                    let rt = Arc::clone(&runtime);
                    let clk = clock.clone();
                    let hk = hooks.clone();
                    client_tasks.push(tokio::spawn(async move {
                        scope_ds_clock(
                            clk,
                            scope_sim_ds(hk, async move {
                                rt.resolve_client_attestation_key(CLIENT_ID, KID, false)
                                    .await
                            }),
                        )
                        .await
                    }));
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                release.notify_waiters();
                for task in client_tasks {
                    task.await.unwrap().unwrap();
                }
                assert_eq!(
                    client_calls.load(Ordering::SeqCst),
                    1,
                    "concurrent client key misses must coalesce into one outbound fetch"
                );
            }),
        )
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn negative_cache_suppresses_repeated_failing_did_and_client_fetches() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, SimDsHooks};

        const FAIL_DID: &str = "did:web:failing-did.example";
        const FAIL_CLIENT: &str = "https://failing-client.example/client-metadata.json";

        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_neg_test")
            .unwrap();
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::new(
                    "did:web:authority.example".to_string(),
                    P256SigningKey::from_slice(&[35; 32]).unwrap(),
                ),
            )
            .with_clock(clock.clone()),
        );

        let did_calls = Arc::new(AtomicU64::new(0));
        let client_calls = Arc::new(AtomicU64::new(0));
        let did_calls_t = Arc::clone(&did_calls);
        let client_calls_t = Arc::clone(&client_calls);
        let hooks = Arc::new(SimDsHooks {
            service_did: runtime.authority_did().to_string(),
            self_endpoint: "https://authority.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |req| {
                if req.url.as_str().contains("failing-did.example") {
                    did_calls_t.fetch_add(1, Ordering::SeqCst);
                } else {
                    client_calls_t.fetch_add(1, Ordering::SeqCst);
                }
                Box::pin(async move {
                    Ok(http::Response::builder()
                        .status(502)
                        .body(Vec::new())
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                for _ in 0..5 {
                    assert!(runtime.resolve_did_entry(FAIL_DID, false).await.is_err());
                    assert!(runtime
                        .resolve_client_attestation_key(FAIL_CLIENT, "kid-1", false)
                        .await
                        .is_err());
                }
                assert_eq!(did_calls.load(Ordering::SeqCst), 1);
                assert_eq!(client_calls.load(Ordering::SeqCst), 1);

                // Even force_refresh respects negative cache during the 30s TTL.
                assert!(runtime.resolve_did_entry(FAIL_DID, true).await.is_err());
                assert!(runtime
                    .resolve_client_attestation_key(FAIL_CLIENT, "kid-1", true)
                    .await
                    .is_err());
                assert_eq!(did_calls.load(Ordering::SeqCst), 1);
                assert_eq!(client_calls.load(Ordering::SeqCst), 1);

                // Advancing past 30s negative TTL allows a retry.
                clock.advance(chrono::TimeDelta::seconds(
                    DEFAULT_IDENTITY_NEGATIVE_CACHE_TTL_SECS as i64,
                ));
                assert!(runtime.resolve_did_entry(FAIL_DID, false).await.is_err());
                assert!(runtime
                    .resolve_client_attestation_key(FAIL_CLIENT, "kid-1", false)
                    .await
                    .is_err());
                assert_eq!(did_calls.load(Ordering::SeqCst), 2);
                assert_eq!(client_calls.load(Ordering::SeqCst), 2);
            }),
        )
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn identity_fetch_semaphore_bounds_concurrency_and_fails_fast_without_negative_caching() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, SimDsHooks};
        use std::sync::atomic::AtomicUsize;

        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_sem_test")
            .unwrap();
        let limits = SpaceHostLimits {
            identity_fetch_max_concurrency: 2,
            identity_fetch_acquire_timeout: Duration::from_millis(60),
            ..SpaceHostLimits::default()
        };
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::new(
                    "did:web:authority.example".to_string(),
                    P256SigningKey::from_slice(&[37; 32]).unwrap(),
                )
                .with_limits(limits),
            )
            .with_clock(clock.clone()),
        );

        let key = P256SigningKey::from_slice(&[38; 32]).unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let hold_first_wave = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let active_t = Arc::clone(&active);
        let max_observed_t = Arc::clone(&max_observed);
        let gate_t = Arc::clone(&gate);
        let hold_t = Arc::clone(&hold_first_wave);
        let multikey = crate::identity::did_doc::encode_p256_multikey(key.verifying_key());

        let hooks = Arc::new(SimDsHooks {
            service_did: runtime.authority_did().to_string(),
            self_endpoint: "https://authority.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |req| {
                let host = req.url.host_str().unwrap().to_string();
                let did = format!("did:web:{host}");
                let body = serde_json::to_vec(&json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": multikey,
                    }],
                }))
                .unwrap();
                let active_t = Arc::clone(&active_t);
                let max_observed_t = Arc::clone(&max_observed_t);
                let gate_t = Arc::clone(&gate_t);
                let hold_t = Arc::clone(&hold_t);
                Box::pin(async move {
                    let current = active_t.fetch_add(1, Ordering::SeqCst) + 1;
                    max_observed_t.fetch_max(current, Ordering::SeqCst);
                    if hold_t.load(Ordering::SeqCst) {
                        gate_t.notified().await;
                    }
                    active_t.fetch_sub(1, Ordering::SeqCst);
                    Ok(http::Response::builder()
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let mut tasks = Vec::new();
        for i in 0..4 {
            let rt = Arc::clone(&runtime);
            let clk = clock.clone();
            let hk = hooks.clone();
            let did = format!("did:web:sem-target-{i}.example");
            tasks.push((
                did.clone(),
                tokio::spawn(async move {
                    scope_ds_clock(
                        clk,
                        scope_sim_ds(hk, async move { rt.resolve_did_entry(&did, false).await }),
                    )
                    .await
                }),
            ));
        }

        // Let the 2 excess tasks hit the 60ms acquire timeout while the first 2 hold permits.
        tokio::time::sleep(Duration::from_millis(120)).await;
        hold_first_wave.store(false, Ordering::SeqCst);
        gate.notify_waiters();

        let mut successes = 0usize;
        let mut timed_out_dids = Vec::new();
        for (did, task) in tasks {
            match task.await.unwrap() {
                Ok(_) => successes += 1,
                Err(SpaceError::DidResolutionFailed(msg)) if msg.contains("timed out") => {
                    timed_out_dids.push(did);
                }
                Err(other) => panic!("unexpected error for {did}: {other:?}"),
            }
        }
        assert_eq!(successes, 2);
        assert_eq!(timed_out_dids.len(), 2);
        assert!(
            max_observed.load(Ordering::SeqCst) <= 2,
            "outbound concurrency {} exceeded permit cap 2",
            max_observed.load(Ordering::SeqCst)
        );

        // Local backpressure must NOT negatively cache the timed-out DIDs: retrying now succeeds.
        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                for did in timed_out_dids {
                    runtime.resolve_did_entry(&did, false).await.unwrap();
                }
            }),
        )
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn max_inflight_cap_fails_fast_when_full() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, SimDsHooks};

        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_inflight_cap_test")
            .unwrap();
        let limits = SpaceHostLimits {
            identity_fetch_max_inflight: 1,
            ..SpaceHostLimits::default()
        };
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::new(
                    "did:web:authority.example".to_string(),
                    P256SigningKey::from_slice(&[41; 32]).unwrap(),
                )
                .with_limits(limits),
            )
            .with_clock(clock.clone()),
        );

        let key = P256SigningKey::from_slice(&[42; 32]).unwrap();
        let multikey = crate::identity::did_doc::encode_p256_multikey(key.verifying_key());
        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_t = Arc::clone(&gate);

        let hooks = Arc::new(SimDsHooks {
            service_did: runtime.authority_did().to_string(),
            self_endpoint: "https://authority.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |req| {
                let host = req.url.host_str().unwrap().to_string();
                let did = format!("did:web:{host}");
                let body = serde_json::to_vec(&json!({
                    "id": did,
                    "verificationMethod": [{
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": multikey,
                    }],
                }))
                .unwrap();
                let gate_t = Arc::clone(&gate_t);
                Box::pin(async move {
                    gate_t.notified().await;
                    Ok(http::Response::builder()
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let rt1 = Arc::clone(&runtime);
        let clk1 = clock.clone();
        let hk1 = hooks.clone();
        let first = tokio::spawn(async move {
            scope_ds_clock(
                clk1,
                scope_sim_ds(hk1, async move {
                    rt1.resolve_did_entry("did:web:inflight-1.example", false)
                        .await
                }),
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let second_err = scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                runtime
                    .resolve_did_entry("did:web:inflight-2.example", false)
                    .await
                    .unwrap_err()
            }),
        )
        .await;
        assert!(
            matches!(second_err, SpaceError::DidResolutionFailed(ref msg) if msg.contains("in-flight limit")),
            "expected in-flight limit error, got {second_err:?}"
        );

        gate.notify_waiters();
        first.await.unwrap().unwrap();
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn singleflight_leader_cancellation_cleans_up_inflight_and_allows_retry() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, SimDsHooks};
        use std::sync::atomic::AtomicBool;

        const TARGET_DID: &str = "did:web:cancel-target.example";
        const CLIENT_ID: &str = "https://cancel-client.example/client-metadata.json";
        const KID: &str = "cancel-kid-1";

        let now = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let clock = Arc::new(ManualDsClock::new(now));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_cancel_test")
            .unwrap();
        // Use max_concurrency = 1 so a leaked semaphore permit on leader abort
        // would cause the follow-up retry to time out.
        let limits = SpaceHostLimits {
            identity_fetch_max_concurrency: 1,
            identity_fetch_acquire_timeout: Duration::from_millis(200),
            ..SpaceHostLimits::default()
        };
        let runtime = Arc::new(
            SpaceHostRuntime::new(
                pool,
                SpaceHostConfig::new(
                    "did:web:authority.example".to_string(),
                    P256SigningKey::from_slice(&[43; 32]).unwrap(),
                )
                .with_limits(limits),
            )
            .with_clock(clock.clone()),
        );

        let key = P256SigningKey::from_slice(&[44; 32]).unwrap();
        let did_doc = serde_json::to_vec(&json!({
            "id": TARGET_DID,
            "verificationMethod": [{
                "id": "#atproto",
                "type": "Multikey",
                "controller": TARGET_DID,
                "publicKeyMultibase": crate::identity::did_doc::encode_p256_multikey(key.verifying_key()),
            }],
        }))
        .unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let client_doc = serde_json::to_vec(&json!({
            "client_id": CLIENT_ID,
            "jwks": {
                "keys": [{
                    "kty": "EC",
                    "crv": "P-256",
                    "alg": "ES256",
                    "kid": KID,
                    "x": URL_SAFE_NO_PAD.encode(point.x().unwrap().as_slice()),
                    "y": URL_SAFE_NO_PAD.encode(point.y().unwrap().as_slice()),
                }]
            }
        }))
        .unwrap();

        let hold_request = Arc::new(AtomicBool::new(true));
        let started = Arc::new(tokio::sync::Notify::new());
        let never_release = Arc::new(tokio::sync::Notify::new());
        let hold_t = Arc::clone(&hold_request);
        let started_t = Arc::clone(&started);
        let never_t = Arc::clone(&never_release);

        let hooks = Arc::new(SimDsHooks {
            service_did: runtime.authority_did().to_string(),
            self_endpoint: "https://authority.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(move |req| {
                let url = req.url.as_str().to_string();
                let body = if url.contains("cancel-target.example") {
                    did_doc.clone()
                } else {
                    client_doc.clone()
                };
                let hold_t = Arc::clone(&hold_t);
                let started_t = Arc::clone(&started_t);
                let never_t = Arc::clone(&never_t);
                Box::pin(async move {
                    if hold_t.load(Ordering::SeqCst) {
                        started_t.notify_one();
                        never_t.notified().await;
                    }
                    Ok(http::Response::builder()
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap())
                })
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        // 1. DID singleflight leader cancellation
        let rt_l = Arc::clone(&runtime);
        let clk_l = clock.clone();
        let hk_l = hooks.clone();
        let leader = tokio::spawn(async move {
            scope_ds_clock(
                clk_l,
                scope_sim_ds(hk_l, async move {
                    rt_l.resolve_did_entry(TARGET_DID, false).await
                }),
            )
            .await
        });
        started.notified().await;

        let rt_w = Arc::clone(&runtime);
        let clk_w = clock.clone();
        let hk_w = hooks.clone();
        let waiter = tokio::spawn(async move {
            scope_ds_clock(
                clk_w,
                scope_sim_ds(hk_w, async move {
                    rt_w.resolve_did_entry(TARGET_DID, false).await
                }),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        leader.abort();
        let _ = leader.await;

        let waiter_err = waiter.await.unwrap().unwrap_err();
        assert!(
            matches!(waiter_err, SpaceError::DidResolutionFailed(ref msg) if msg.contains("cancelled")),
            "expected cancelled DID error for waiter, got {waiter_err:?}"
        );

        hold_request.store(false, Ordering::SeqCst);
        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks.clone(), async {
                runtime.resolve_did_entry(TARGET_DID, false).await.unwrap();
            }),
        )
        .await;

        // 2. Client key singleflight leader cancellation
        hold_request.store(true, Ordering::SeqCst);
        let rt_l = Arc::clone(&runtime);
        let clk_l = clock.clone();
        let hk_l = hooks.clone();
        let leader = tokio::spawn(async move {
            scope_ds_clock(
                clk_l,
                scope_sim_ds(hk_l, async move {
                    rt_l.resolve_client_attestation_key(CLIENT_ID, KID, false)
                        .await
                }),
            )
            .await
        });
        started.notified().await;

        let rt_w = Arc::clone(&runtime);
        let clk_w = clock.clone();
        let hk_w = hooks.clone();
        let waiter = tokio::spawn(async move {
            scope_ds_clock(
                clk_w,
                scope_sim_ds(hk_w, async move {
                    rt_w.resolve_client_attestation_key(CLIENT_ID, KID, false)
                        .await
                }),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        leader.abort();
        let _ = leader.await;

        let waiter_err = waiter.await.unwrap().unwrap_err();
        assert!(
            matches!(waiter_err, SpaceError::Unauthorized(ref msg) if msg.contains("cancelled")),
            "expected cancelled client key error for waiter, got {waiter_err:?}"
        );

        hold_request.store(false, Ordering::SeqCst);
        scope_ds_clock(
            clock.clone(),
            scope_sim_ds(hooks, async {
                runtime
                    .resolve_client_attestation_key(CLIENT_ID, KID, false)
                    .await
                    .unwrap();
            }),
        )
        .await;
    }

    #[tokio::test]
    async fn space_host_reuses_pooled_clients_for_did_metadata_and_jwks() {
        let host = "space-host-pool-reuse-test.example";
        let addr_a: std::net::SocketAddr = "93.184.216.71:443".parse().unwrap();
        let addr_b: std::net::SocketAddr = "93.184.216.72:443".parse().unwrap();
        let make_target = |host_str: &str, path: &str, addrs: Vec<std::net::SocketAddr>| {
            let effective_url = format!("https://{host_str}{path}");
            crate::push_gateway::ssrf::ValidatedGatewayTarget {
                url: url::Url::parse(&effective_url).unwrap(),
                host: host_str.to_string(),
                pinned_addrs: addrs,
                effective_url,
                is_test_override: false,
            }
        };

        let pool = shared_pinned_http_client_pool();
        let before = pool.build_count_for_host(host);

        let _ = build_pinned_did_document_client(&make_target(
            host,
            crate::identity::DID_WEB_WELL_KNOWN_PATH,
            vec![addr_b, addr_a],
        ))
        .await
        .expect("did client");
        let _ = build_pinned_client_metadata_client(&make_target(
            &host.to_uppercase(),
            "/client-metadata.json",
            vec![addr_a, addr_b, addr_a],
        ))
        .await
        .expect("metadata client");
        let _ = build_pinned_jwks_client(&make_target(host, "/jwks.json", vec![addr_a, addr_b]))
            .await
            .expect("jwks client");

        assert_eq!(
            pool.build_count_for_host(host) - before,
            1,
            "DID, client metadata, and JWKS calls to the same canonical (host, addrs) must share one pooled client"
        );
    }

    #[test]
    fn extract_atproto_verifying_key_enforces_strict_multikey_checks() {
        let did = "did:web:user.example";
        let p256_sk = P256SigningKey::from_slice(&[17; 32]).unwrap();
        let p256_bytes = p256_sk.verifying_key().to_sec1_point(true);
        let p256_mb = multibase::encode(
            multibase::Base::Base58Btc,
            [&[0x80u8, 0x24][..], p256_bytes.as_bytes()].concat(),
        );
        let p256_doc = serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": p256_mb,
            }],
        });
        assert!(extract_atproto_verifying_key(&p256_doc, did).is_ok());

        let k256_sk = k256::ecdsa::SigningKey::from_slice(&[19; 32]).unwrap();
        let k256_bytes = k256_sk.verifying_key().to_encoded_point(true);
        let k256_mb = multibase::encode(
            multibase::Base::Base58Btc,
            [&[0xe7u8, 0x01][..], k256_bytes.as_bytes()].concat(),
        );
        let k256_doc = serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": "#atproto",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": k256_mb,
            }],
        });
        assert!(extract_atproto_verifying_key(&k256_doc, did).is_ok());

        // Document ID mismatch rejected.
        assert!(extract_atproto_verifying_key(&p256_doc, "did:web:other.example").is_err());

        // Controller mismatch rejected.
        let mut bad_ctrl = p256_doc.clone();
        bad_ctrl["verificationMethod"][0]["controller"] =
            serde_json::json!("did:web:attacker.example");
        assert!(extract_atproto_verifying_key(&bad_ctrl, did).is_err());

        // Wrong type rejected.
        let mut bad_type = p256_doc.clone();
        bad_type["verificationMethod"][0]["type"] = serde_json::json!("LegacyKey");
        assert!(extract_atproto_verifying_key(&bad_type, did).is_err());

        // Non-Base58Btc rejected.
        let mut non_b58 = p256_doc;
        non_b58["verificationMethod"][0]["publicKeyMultibase"] =
            serde_json::json!(multibase::encode(
                multibase::Base::Base64Url,
                [&[0x80u8, 0x24][..], p256_bytes.as_bytes()].concat(),
            ));
        assert!(extract_atproto_verifying_key(&non_b58, did).is_err());
    }
}
