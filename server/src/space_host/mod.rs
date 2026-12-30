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
use std::{collections::HashMap, sync::RwLock};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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
    push_gateway::ssrf::{
        shared_pinned_http_client_pool, validate_https_url_async, ValidatedGatewayTarget,
    },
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
}

#[derive(Debug, Clone)]
pub(crate) struct SimCachedDidEntry {
    verifying_key: SpaceVerifyingKey,
    endpoint_url: String,
    fetched_at: DateTime<Utc>,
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
    did_cache: moka::future::Cache<String, CachedDidEntry>,
    client_key_cache: moka::future::Cache<String, SpaceVerifyingKey>,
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
        let did_cache = moka::future::Cache::builder()
            .max_capacity(limits.did_cache_max_capacity)
            .time_to_live(SPACE_CACHE_TTL)
            .build();
        let client_key_cache = moka::future::Cache::builder()
            .max_capacity(limits.client_key_cache_max_capacity)
            .time_to_live(SPACE_CACHE_TTL)
            .build();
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
            client_key_cache,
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
    pub async fn seed_did_cache_entry(
        &self,
        did: &str,
        verifying_key: &P256VerifyingKey,
        endpoint_url: &str,
    ) {
        let canonical = crate::identity::canonical_did(did).to_string();
        self.did_cache
            .insert(
                canonical,
                CachedDidEntry {
                    verifying_key: p256_verification_key(verifying_key),
                    endpoint_url: endpoint_url.trim_end_matches('/').to_string(),
                },
            )
            .await;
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
        let norm = sig.normalize_s().unwrap_or(sig);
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

    /// Resolve a DID's `#atproto` verification key + service endpoint URL in a `Send`-safe async context.
    pub async fn resolve_did_entry(
        &self,
        did_or_ref: &str,
        force_refresh: bool,
    ) -> Result<(SpaceVerifyingKey, String, bool), SpaceError> {
        let bare_did = crate::identity::canonical_did(did_or_ref).to_string();
        if bare_did.len() > MAX_CACHE_DID_LEN || did_or_ref.len() > MAX_CACHE_DID_LEN + 256 {
            return Err(SpaceError::InvalidDid(
                "DID exceeds maximum allowed length".into(),
            ));
        }
        if bare_did == self.config.authority_did {
            #[cfg(feature = "sim")]
            if let Some(hooks) = crate::sim_hooks::active_sim_ds() {
                return Ok((
                    self.authority_verifying_key(),
                    hooks.self_endpoint.clone(),
                    false,
                ));
            }
            let self_ep = std::env::var("SELF_ENDPOINT")
                .unwrap_or_else(|_| "https://chat.catbird.blue".to_string());
            return Ok((self.authority_verifying_key(), self_ep, false));
        }

        #[cfg(any(test, feature = "test-support"))]
        if let Some(entry) = self
            .test_did_overrides
            .read()
            .ok()
            .and_then(|m| m.get(&bare_did).cloned())
        {
            return Ok((entry.verifying_key, entry.endpoint_url, true));
        }

        let sim_clock = crate::sim_hooks::active_scoped_clock()
            .filter(|clock| clock.is_deterministic())
            .or_else(|| {
                self.clock
                    .is_deterministic()
                    .then(|| Arc::clone(&self.clock))
            });
        if let Some(clock) = sim_clock {
            if force_refresh {
                if let Some(cache) = clock
                    .simulation_counters()
                    .expect("deterministic clocks own simulation counters")
                    .space_did_cache
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(self.authority_did())
                {
                    cache.remove(&bare_did);
                }
            } else {
                let cached = clock
                    .simulation_counters()
                    .expect("deterministic clocks own simulation counters")
                    .space_did_cache
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(self.authority_did())
                    .and_then(|cache| cache.get(&bare_did))
                    .cloned();
                if let Some(cached) = cached {
                    if (clock.now_utc() - cached.fetched_at)
                        .to_std()
                        .is_ok_and(|age| age < SPACE_CACHE_TTL)
                    {
                        return Ok((cached.verifying_key, cached.endpoint_url, false));
                    }
                }
            }

            let entry = self.fetch_did_entry_uncached(&bare_did, did_or_ref).await?;
            let now = clock.now_utc();
            let max_cap =
                usize::try_from(self.config.limits.did_cache_max_capacity).unwrap_or(usize::MAX);
            let mut root = clock
                .simulation_counters()
                .expect("deterministic clocks own simulation counters")
                .space_did_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let cache = root.entry(self.authority_did().to_string()).or_default();
            if max_cap > 0 && !cache.contains_key(&bare_did) && cache.len() >= max_cap {
                cache.retain(|_, entry| {
                    (now - entry.fetched_at)
                        .to_std()
                        .is_ok_and(|age| age < SPACE_CACHE_TTL)
                });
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
                        verifying_key: entry.verifying_key.clone(),
                        endpoint_url: entry.endpoint_url.clone(),
                        fetched_at: now,
                    },
                );
            }
            return Ok((entry.verifying_key, entry.endpoint_url, false));
        }

        if force_refresh {
            self.did_cache.invalidate(&bare_did).await;
        }
        #[cfg(any(test, feature = "test-support"))]
        let mut fetched_from_origin = false;
        let entry = self
            .did_cache
            .try_get_with(bare_did.clone(), async {
                #[cfg(any(test, feature = "test-support"))]
                {
                    fetched_from_origin = true;
                }
                self.fetch_did_entry_uncached(&bare_did, did_or_ref).await
            })
            .await
            .map_err(|err| (*err).clone())?;
        #[cfg(any(test, feature = "test-support"))]
        if !fetched_from_origin {
            self.did_cache_hits.fetch_add(1, Ordering::SeqCst);
        }
        Ok((entry.verifying_key, entry.endpoint_url, false))
    }

    async fn fetch_did_entry_uncached(
        &self,
        bare_did: &str,
        did_or_ref: &str,
    ) -> Result<CachedDidEntry, SpaceError> {
        let doc_url = if bare_did.starts_with("did:plc:") {
            let plc_base = std::env::var("PLC_DIRECTORY_URL")
                .unwrap_or_else(|_| "https://plc.directory".to_string());
            format!("{}/{}", plc_base.trim_end_matches('/'), bare_did)
        } else if bare_did.starts_with("did:web:") {
            crate::identity::did_web_document_url(bare_did).ok_or_else(|| {
                SpaceError::DidResolutionFailed(format!("invalid did:web: {bare_did}"))
            })?
        } else {
            return Err(SpaceError::InvalidDid(bare_did.to_string()));
        };

        let validated = validate_https_url_async(&doc_url, None, false)
            .await
            .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))?;

        let client = build_pinned_did_document_client(&validated).await?;

        let doc = fetch_space_identity_json(client.get(&validated.effective_url), "DID document")
            .await
            .map_err(SpaceError::DidResolutionFailed)?;
        let vk = extract_atproto_verifying_key(&doc, bare_did)?;
        let fragment = did_or_ref
            .split_once('#')
            .map(|(_, f)| format!("#{f}"))
            .unwrap_or_else(|| "#atproto_pds".to_string());
        let ep = extract_service_endpoint(&doc, &fragment)
            .or_else(|| extract_service_endpoint(&doc, "#atproto_pds"))
            .or_else(|| extract_service_endpoint(&doc, "#atproto_sync"))
            .unwrap_or_default();

        Ok(CachedDidEntry {
            verifying_key: vk,
            endpoint_url: ep,
        })
    }

    async fn resolve_client_attestation_key(
        &self,
        client_id_url: &str,
        kid: &str,
        force_refresh: bool,
    ) -> Result<SpaceVerifyingKey, SpaceError> {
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
            return Ok(vk);
        }

        if force_refresh {
            self.client_key_cache.invalidate(&cache_key).await;
        }

        self.client_key_cache
            .try_get_with(cache_key, async {
                self.fetch_client_attestation_key_uncached(client_id_url, kid)
                    .await
            })
            .await
            .map_err(|err| (*err).clone())
    }

    async fn fetch_client_attestation_key_uncached(
        &self,
        client_id_url: &str,
        kid: &str,
    ) -> Result<SpaceVerifyingKey, SpaceError> {
        let allow_loopback = revocation_fanout::allow_loopback_space_endpoint(client_id_url);
        let validated = validate_https_url_async(client_id_url, None, allow_loopback)
            .await
            .map_err(|e| SpaceError::Unauthorized(e.to_string()))?;

        let client = build_pinned_client_metadata_client(&validated).await?;

        let meta =
            fetch_space_identity_json(client.get(&validated.effective_url), "client metadata")
                .await
                .map_err(SpaceError::Unauthorized)?;
        if meta.get("client_id").and_then(Value::as_str) != Some(client_id_url) {
            return Err(SpaceError::Unauthorized(
                "client metadata client_id mismatch".into(),
            ));
        }

        let keys_val = if let Some(keys) = meta
            .get("jwks")
            .and_then(|j| j.get("keys"))
            .and_then(Value::as_array)
        {
            keys.clone()
        } else if let Some(jwks_uri) = meta.get("jwks_uri").and_then(Value::as_str) {
            let allow_jwks_loopback = revocation_fanout::allow_loopback_space_endpoint(jwks_uri);
            let jwks_validated = validate_https_url_async(jwks_uri, None, allow_jwks_loopback)
                .await
                .map_err(|e| SpaceError::Unauthorized(e.to_string()))?;
            let jwks_client = build_pinned_jwks_client(&jwks_validated).await?;
            let jwks_doc = fetch_space_identity_json(
                jwks_client.get(&jwks_validated.effective_url),
                "client jwks_uri",
            )
            .await
            .map_err(SpaceError::Unauthorized)?;
            jwks_doc
                .get("keys")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| {
                    SpaceError::Unauthorized("client jwks_uri missing keys array".into())
                })?
        } else {
            return Err(SpaceError::Unauthorized(
                "client metadata missing jwks and jwks_uri".into(),
            ));
        };

        extract_client_jwk_verifying_key(&keys_val, kid)
    }

    /// Resolve the issuer key once and refresh it once on a signature mismatch.
    pub(crate) async fn verify_space_token_send(
        &self,
        kind: SpaceTokenKind,
        jwt: &str,
        now: u64,
    ) -> Result<SpaceTokenClaims, SpaceError> {
        let token = ParsedToken::parse(kind, jwt, now)?;
        for refresh in [false, true] {
            let key = if kind == SpaceTokenKind::ClientAttestation {
                self.resolve_client_attestation_key(
                    &token.claims.iss,
                    token
                        .header
                        .kid
                        .as_deref()
                        .ok_or(SpaceError::InvalidTokenFormat)?,
                    refresh,
                )
                .await?
            } else {
                self.resolve_did_entry(&token.claims.iss, refresh).await?.0
            };
            if token.verify(&key) {
                return Ok(token.claims);
            }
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
    let methods = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or_else(|| SpaceError::DidResolutionFailed("missing verificationMethod".into()))?;
    let full_id = format!("{bare_did}#atproto");
    let method = methods
        .iter()
        .find(|m| {
            matches!(
                m.get("id").and_then(Value::as_str),
                Some("#atproto") | Some(_) if m.get("id").and_then(Value::as_str) == Some("#atproto")
                    || m.get("id").and_then(Value::as_str) == Some(full_id.as_str())
            )
        })
        .ok_or_else(|| {
            SpaceError::DidResolutionFailed("missing #atproto verificationMethod".into())
        })?;
    let multibase_str = method
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .ok_or_else(|| SpaceError::DidResolutionFailed("missing publicKeyMultibase".into()))?;
    let (_, raw) = multibase::decode(multibase_str)
        .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))?;
    if raw.starts_with(&[0x80, 0x24]) && raw.len() == 35 {
        let vk = P256VerifyingKey::from_sec1_bytes(&raw[2..])
            .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))?;
        Ok(p256_verification_key(&vk))
    } else if raw.starts_with(&[0xe7, 0x01]) && raw.len() == 35 {
        let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(&raw[2..])
            .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))?;
        SpaceVerifyingKey::from_secp256k1_public_key(vk.to_encoded_point(true).as_bytes())
            .map_err(|e| SpaceError::DidResolutionFailed(e.to_string()))
    } else {
        Err(SpaceError::DidResolutionFailed(
            "unsupported #atproto multicodec".into(),
        ))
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
    use crate::sim_hooks::{with_ds_clock, ManualDsClock};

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
                .to_encoded_point(true)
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
                        runtime.resolve_did_entry(TARGET, true).await.unwrap();
                        assert_eq!(
                            calls.load(Ordering::SeqCst),
                            5,
                            "forced key refresh still resolves"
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
        runtime.did_cache.run_pending_tasks().await;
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

        for i in 0..64 {
            runtime
                .did_cache
                .insert(
                    format!("did:web:flood-{i}.example"),
                    CachedDidEntry {
                        verifying_key: vk.clone(),
                        endpoint_url: format!("https://flood-{i}.example"),
                    },
                )
                .await;
        }
        runtime.did_cache.run_pending_tasks().await;
        assert!(
            runtime.did_cache.entry_count() <= limits.did_cache_max_capacity,
            "did_cache entry_count {} exceeded cap {}",
            runtime.did_cache.entry_count(),
            limits.did_cache_max_capacity
        );

        for i in 0..48 {
            runtime
                .client_key_cache
                .insert(
                    format!("https://client-{i}.example/metadata.json#kid-{i}"),
                    vk.clone(),
                )
                .await;
        }
        runtime.client_key_cache.run_pending_tasks().await;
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

        runtime.did_cache.run_pending_tasks().await;
        runtime.client_key_cache.run_pending_tasks().await;
        assert_eq!(runtime.did_cache.entry_count(), 0);
        assert_eq!(runtime.client_key_cache.entry_count(), 0);
    }

    #[tokio::test]
    async fn force_refresh_invalidates_cached_did_and_client_keys() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_refresh_test")
            .unwrap();
        let runtime = SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:authority.example".to_string(),
                P256SigningKey::from_slice(&[13; 32]).unwrap(),
            ),
        );
        let vk = runtime.authority_verifying_key();

        let invalid_did = "did:unknown:stale-entry";
        runtime
            .did_cache
            .insert(
                invalid_did.to_string(),
                CachedDidEntry {
                    verifying_key: vk.clone(),
                    endpoint_url: "https://stale.example".to_string(),
                },
            )
            .await;
        let (_, ep, _) = runtime.resolve_did_entry(invalid_did, false).await.unwrap();
        assert_eq!(ep, "https://stale.example");

        let refresh_err = runtime
            .resolve_did_entry(invalid_did, true)
            .await
            .unwrap_err();
        assert!(matches!(refresh_err, SpaceError::InvalidDid(_)));
        assert!(runtime.did_cache.get(invalid_did).await.is_none());

        let invalid_client_id = "not-a-valid-https-url";
        let kid = "kid-stale";
        let cache_key = format!("{invalid_client_id}#{kid}");
        runtime.client_key_cache.insert(cache_key.clone(), vk).await;
        assert!(runtime
            .resolve_client_attestation_key(invalid_client_id, kid, false)
            .await
            .is_ok());

        let client_refresh_err = runtime
            .resolve_client_attestation_key(invalid_client_id, kid, true)
            .await
            .unwrap_err();
        assert!(matches!(client_refresh_err, SpaceError::Unauthorized(_)));
        assert!(runtime.client_key_cache.get(&cache_key).await.is_none());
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

    #[cfg(feature = "sim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn space_host_coalesces_concurrent_did_and_client_key_misses_and_does_not_cache_errors() {
        use crate::sim_hooks::{scope_sim_ds, SimDsHooks};

        let did_host = "space-singleflight-did.example";
        let target_did = format!("did:web:{did_host}");
        let client_host = "space-singleflight-client.example";
        let client_id = format!("https://{client_host}/client-metadata.json");
        let jwks_uri = format!("https://{client_host}/jwks.json");
        let kid = "kid-sf-1";

        let signing_key = P256SigningKey::from_slice(&[21; 32]).unwrap();
        let encoded_point = signing_key.verifying_key().to_encoded_point(false);
        let x_b64 = URL_SAFE_NO_PAD.encode(encoded_point.x().expect("x"));
        let y_b64 = URL_SAFE_NO_PAD.encode(encoded_point.y().expect("y"));

        let did_doc_body = serde_json::to_vec(&json!({
            "id": target_did,
            "verificationMethod": [{
                "id": "#atproto",
                "type": "Multikey",
                "controller": target_did,
                "publicKeyMultibase": crate::identity::did_doc::encode_p256_multikey(signing_key.verifying_key()),
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": format!("https://{did_host}"),
            }],
        }))
        .unwrap();
        let meta_body = serde_json::to_vec(&json!({
            "client_id": client_id,
            "jwks_uri": jwks_uri,
        }))
        .unwrap();
        let jwks_body = serde_json::to_vec(&json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "kid": kid,
                "x": x_b64,
                "y": y_b64,
            }]
        }))
        .unwrap();

        let did_calls = Arc::new(AtomicU64::new(0));
        let meta_calls = Arc::new(AtomicU64::new(0));
        let jwks_calls = Arc::new(AtomicU64::new(0));
        let fail_next_did = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_next_jwks = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:space-authority.example".to_string(),
            self_endpoint: "https://space-authority.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: {
                let did_calls = Arc::clone(&did_calls);
                let meta_calls = Arc::clone(&meta_calls);
                let jwks_calls = Arc::clone(&jwks_calls);
                let fail_next_did = Arc::clone(&fail_next_did);
                let fail_next_jwks = Arc::clone(&fail_next_jwks);
                let did_doc_body = did_doc_body.clone();
                let meta_body = meta_body.clone();
                let jwks_body = jwks_body.clone();
                Arc::new(move |req| {
                    let url = req.url.to_string();
                    let did_calls = Arc::clone(&did_calls);
                    let meta_calls = Arc::clone(&meta_calls);
                    let jwks_calls = Arc::clone(&jwks_calls);
                    let fail_next_did = Arc::clone(&fail_next_did);
                    let fail_next_jwks = Arc::clone(&fail_next_jwks);
                    let did_doc_body = did_doc_body.clone();
                    let meta_body = meta_body.clone();
                    let jwks_body = jwks_body.clone();
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        if url.contains(crate::identity::DID_WEB_WELL_KNOWN_PATH) {
                            did_calls.fetch_add(1, Ordering::SeqCst);
                            if fail_next_did.swap(false, Ordering::SeqCst) {
                                return Ok(http::Response::builder()
                                    .status(503)
                                    .body(b"did upstream unavailable".to_vec())
                                    .unwrap());
                            }
                            Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(did_doc_body)
                                .unwrap())
                        } else if url.ends_with("/client-metadata.json") {
                            meta_calls.fetch_add(1, Ordering::SeqCst);
                            Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(meta_body)
                                .unwrap())
                        } else {
                            jwks_calls.fetch_add(1, Ordering::SeqCst);
                            if fail_next_jwks.swap(false, Ordering::SeqCst) {
                                return Ok(http::Response::builder()
                                    .status(503)
                                    .body(b"jwks upstream unavailable".to_vec())
                                    .unwrap());
                            }
                            Ok(http::Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(jwks_body)
                                .unwrap())
                        }
                    })
                })
            },
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.73".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_singleflight_test")
            .unwrap();
        let runtime = Arc::new(SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:space-authority.example".to_string(),
                P256SigningKey::from_slice(&[23; 32]).unwrap(),
            ),
        ));

        let client_pool = shared_pinned_http_client_pool();
        let did_builds_before = client_pool.build_count_for_host(did_host);
        let client_builds_before = client_pool.build_count_for_host(client_host);

        // 1. Concurrent DID misses coalesce into one upstream fetch.
        let mut did_tasks = Vec::new();
        for _ in 0..8 {
            let rt = Arc::clone(&runtime);
            let hooks = Arc::clone(&hooks);
            let did = target_did.clone();
            did_tasks.push(tokio::spawn(async move {
                scope_sim_ds(
                    hooks,
                    async move { rt.resolve_did_entry(&did, false).await },
                )
                .await
            }));
        }
        for task in did_tasks {
            let (_, ep, _) = task.await.unwrap().expect("resolve_did_entry");
            assert_eq!(ep, format!("https://{did_host}"));
        }
        assert_eq!(
            did_calls.load(Ordering::SeqCst),
            1,
            "concurrent resolve_did_entry misses must coalesce into one upstream fetch"
        );

        // 2. Concurrent client attestation key misses coalesce into one metadata + one JWKS fetch.
        let mut key_tasks = Vec::new();
        for _ in 0..8 {
            let rt = Arc::clone(&runtime);
            let hooks = Arc::clone(&hooks);
            let cid = client_id.clone();
            key_tasks.push(tokio::spawn(async move {
                scope_sim_ds(hooks, async move {
                    rt.resolve_client_attestation_key(&cid, kid, false).await
                })
                .await
            }));
        }
        for task in key_tasks {
            task.await.unwrap().expect("resolve_client_attestation_key");
        }
        assert_eq!(meta_calls.load(Ordering::SeqCst), 1);
        assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            client_pool.build_count_for_host(did_host) - did_builds_before,
            1
        );
        assert_eq!(
            client_pool.build_count_for_host(client_host) - client_builds_before,
            1
        );

        // 3. Failed upstream DID and JWKS fetches return errors and do not poison the cache.
        fail_next_did.store(true, Ordering::SeqCst);
        scope_sim_ds(hooks.clone(), async {
            assert!(runtime.resolve_did_entry(&target_did, true).await.is_err());
            assert!(runtime.did_cache.get(&target_did).await.is_none());
            runtime
                .resolve_did_entry(&target_did, false)
                .await
                .expect("subsequent DID fetch must succeed after failure");

            fail_next_jwks.store(true, Ordering::SeqCst);
            assert!(runtime
                .resolve_client_attestation_key(&client_id, kid, true)
                .await
                .is_err());
            assert!(runtime
                .client_key_cache
                .get(&format!("{client_id}#{kid}"))
                .await
                .is_none());
            runtime
                .resolve_client_attestation_key(&client_id, kid, false)
                .await
                .expect("subsequent JWKS fetch must succeed after failure");
        })
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn space_host_singleflight_recovers_when_leader_is_cancelled() {
        use crate::sim_hooks::{scope_sim_ds, SimDsHooks};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let did_host = "space-singleflight-cancel.example";
        let did = format!("did:web:{did_host}");
        let signing_key = P256SigningKey::from_slice(&[29; 32]).unwrap();
        let multikey = crate::identity::did_doc::encode_p256_multikey(signing_key.verifying_key());
        let did_doc = serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey,
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": format!("https://{did_host}"),
            }]
        });
        let did_doc_bytes = serde_json::to_vec(&did_doc).expect("serialize DID doc");

        let calls = Arc::new(AtomicUsize::new(0));
        let first_entered = Arc::new(Notify::new());
        let first_release = Arc::new(Notify::new());

        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:space-cancel-host.example".into(),
            self_endpoint: "https://space-cancel-host.example".into(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: {
                let calls = Arc::clone(&calls);
                let first_entered = Arc::clone(&first_entered);
                let first_release = Arc::clone(&first_release);
                let did_doc_bytes = did_doc_bytes.clone();
                Arc::new(move |_| {
                    let attempt = calls.fetch_add(1, Ordering::SeqCst);
                    let first_entered = Arc::clone(&first_entered);
                    let first_release = Arc::clone(&first_release);
                    let did_doc_bytes = did_doc_bytes.clone();
                    Box::pin(async move {
                        if attempt == 0 {
                            first_entered.notify_one();
                            first_release.notified().await;
                        }
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(did_doc_bytes)
                            .map_err(|e| e.to_string())
                    })
                })
            },
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.92".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused_space_singleflight_cancel_test")
            .unwrap();
        let runtime = Arc::new(SpaceHostRuntime::new(
            pool,
            SpaceHostConfig::new(
                "did:web:space-cancel-host.example".to_string(),
                P256SigningKey::from_slice(&[31; 32]).unwrap(),
            ),
        ));

        let leader = {
            let rt = Arc::clone(&runtime);
            let did = did.clone();
            let hooks = Arc::clone(&hooks);
            tokio::spawn(async move {
                scope_sim_ds(
                    hooks,
                    async move { rt.resolve_did_entry(&did, false).await },
                )
                .await
            })
        };
        first_entered.notified().await;

        let follower = {
            let rt = Arc::clone(&runtime);
            let did = did.clone();
            let hooks = Arc::clone(&hooks);
            tokio::spawn(async move {
                scope_sim_ds(
                    hooks,
                    async move { rt.resolve_did_entry(&did, false).await },
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        leader.abort();
        let _ = leader.await;

        let (_, endpoint, is_self) = tokio::time::timeout(Duration::from_secs(5), follower)
            .await
            .expect("follower must not hang after leader cancellation")
            .expect("follower join")
            .expect("follower must recover and resolve DID entry");
        assert!(!is_self);
        assert_eq!(endpoint, format!("https://{did_host}"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Subsequent lookup hits cache without another upstream fetch.
        scope_sim_ds(hooks, async {
            let (_, cached_ep, _) = runtime
                .resolve_did_entry(&did, false)
                .await
                .expect("cached DID entry after recovery");
            assert_eq!(cached_ep, format!("https://{did_host}"));
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
