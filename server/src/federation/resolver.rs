use sqlx::PgPool;
use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
#[cfg(any(test, feature = "test-support"))]
use std::pin::Pin;
use std::sync::Arc;
use std::sync::LazyLock;
#[cfg(any(test, feature = "test-support"))]
use std::sync::OnceLock;
use std::time::Duration;
use tracing::{debug, info};

use super::errors::{FederationError, ResolutionFailureKind};
use crate::identity::{canonical_did, did_web_document_url, did_web_service_endpoint};
use crate::util::outbound_body::{
    decode_json_bounded, ResponseBodyBudget, DID_DOCUMENT_MAX_BYTES, PROFILE_OR_DEVICE_MAX_BYTES,
};

const DECLARATION_COLLECTION: &str = "blue.catbird.chat.declaration";
const DECLARATION_RKEY: &str = "self";
const PROFILE_COLLECTION: &str = "blue.catbird.chat.profile";
const PROFILE_RKEY: &str = "self";
const AUTHORITY_PAGE_SIZE: usize = 100;
const AUTHORITY_PAGE_SIZE_PARAM: &str = "100";
const MAX_AUTHORITY_PAGES: usize = 10;
const MAX_AUTHORITY_RECORDS: usize = AUTHORITY_PAGE_SIZE * MAX_AUTHORITY_PAGES;

fn repo_record_url(pds_endpoint: &str, user_did: &str, collection: &str, rkey: &str) -> String {
    format!(
        "{}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
        pds_endpoint.trim_end_matches('/'),
        urlencoding::encode(user_did),
        urlencoding::encode(collection),
        urlencoding::encode(rkey)
    )
}

fn profile_record_url(pds_endpoint: &str, user_did: &str) -> String {
    repo_record_url(pds_endpoint, user_did, PROFILE_COLLECTION, PROFILE_RKEY)
}

fn declaration_record_url(pds_endpoint: &str, user_did: &str) -> String {
    repo_record_url(
        pds_endpoint,
        user_did,
        DECLARATION_COLLECTION,
        DECLARATION_RKEY,
    )
}

/// Validate a canonical DID identifier according to ATProto and federation rules.
///
/// Rules:
/// 1. Must be non-empty, trimmed, with no whitespace or fragment (`#`).
/// 2. Must not have trailing colon (`:`).
/// 3. Must parse via ATProto parser (`petrel_core::Did`).
/// 4. Supported DID methods: exact `did:plc:` and hostname-level `did:web:`.
/// 5. `did:plc:` must have exactly 24 lowercase base32 characters (`did:plc:[a-z2-7]{24}`).
/// 6. `did:web:` must be hostname-level only (no path segments).
///    - No public port in production; development port on localhost allowed only under APP_ENV=test.
///    - Hostname must be valid with no special or malformed characters.
/// 7. Canonical round-trip must match: `canonical_did(raw) == raw`.
pub fn validate_canonical_did_web_host(host: &str, raw: &str) -> Result<String, FederationError> {
    if host.is_empty() {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!("Empty host in did:web: '{raw}'")),
        });
    }

    // Reject uppercase characters
    if host.chars().any(char::is_uppercase) {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web host must be lowercase ASCII: '{raw}'"
            )),
        });
    }

    // Reject percent-encoding
    if host.contains('%') {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web host must not contain percent-encoding: '{raw}'"
            )),
        });
    }

    // Reject path, query, fragment, auth delimiters
    if host.contains('/')
        || host.contains('\\')
        || host.contains('?')
        || host.contains('#')
        || host.contains('@')
    {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web host contains forbidden path/auth delimiter: '{raw}'"
            )),
        });
    }

    // Check for port in production vs test
    let (hostname, port_opt) = if let Some((h, p_str)) = host.split_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "Invalid port in did:web: '{raw}'"
                )),
            })?;
        if p == 0 {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!("Zero port in did:web: '{raw}'")),
            });
        }
        (h, Some(p))
    } else {
        (host, None)
    };

    let is_app_env_test = std::env::var("APP_ENV")
        .map(|v| v.eq_ignore_ascii_case("test"))
        .unwrap_or(false);
    let is_localhost = hostname.eq_ignore_ascii_case("localhost")
        || hostname == "127.0.0.1"
        || hostname.to_ascii_lowercase().ends_with(".localhost");

    if port_opt.is_some() {
        if !(is_app_env_test && allow_insecure_http() && is_localhost) {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "Port in did:web is only allowed for localhost in test environment: '{raw}'"
                )),
            });
        }
    }

    // Reject trailing dot, leading dot, consecutive dots
    if hostname.starts_with('.') || hostname.ends_with('.') {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web host must not have leading or trailing dot: '{raw}'"
            )),
        });
    }

    if hostname.contains("..") {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web host must not contain empty labels: '{raw}'"
            )),
        });
    }

    if hostname.len() > 253 {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web host exceeds 253 characters: '{raw}'"
            )),
        });
    }

    // Validate DNS labels
    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.is_empty() {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!("did:web host has no labels: '{raw}'")),
        });
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "Invalid label length in did:web host: '{raw}'"
                )),
            });
        }

        // Reject underscores
        if label.contains('_') {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "did:web host labels must not contain underscores: '{raw}'"
                )),
            });
        }

        // Reject leading or trailing hyphens in labels
        if label.starts_with('-') || label.ends_with('-') {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "did:web host label has leading or trailing hyphen: '{raw}'"
                )),
            });
        }

        // Reject non-alphanumeric/hyphen characters
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "did:web host label contains invalid characters: '{raw}'"
                )),
            });
        }
    }

    // Lowercase / IDNA roundtrip check via url::Host parser
    let host_parsed =
        url::Host::parse(hostname).map_err(|e| FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "IDNA host parsing failed for did:web host '{hostname}': {e}"
            )),
        })?;
    if let url::Host::Domain(domain) = &host_parsed {
        if domain != hostname {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!("did:web host does not match canonical IDNA ASCII representation: '{hostname}' vs '{domain}'")),
            });
        }
    }

    // URL parser check
    let check_url = url::Url::parse(&format!("https://{host}")).map_err(|e| {
        FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "URL parsing failed for did:web host '{host}': {e}"
            )),
        }
    })?;
    if check_url.host_str().unwrap_or("") != hostname {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "URL parsed host does not match did:web host: '{host}'"
            )),
        });
    }

    let canonical = crate::identity::canonical_did(raw);
    if canonical != raw {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "did:web not in canonical form: '{raw}'"
            )),
        });
    }

    Ok(canonical.to_string())
}

pub fn validate_canonical_did(raw: &str) -> Result<String, FederationError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_whitespace) {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "DID cannot contain whitespace or be empty: '{raw}'"
            )),
        });
    }

    if raw.contains('#') {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "DID must be a base DID without fragment: '{raw}'"
            )),
        });
    }

    if raw.ends_with(':') {
        return Err(FederationError::ResolutionFailed {
            did: raw.to_string(),
            kind: ResolutionFailureKind::InvalidDid(format!(
                "DID cannot have trailing colon: '{raw}'"
            )),
        });
    }

    // 1. ATProto DID parser check
    let _parsed = petrel_core::Did::parse(raw).map_err(|e| FederationError::ResolutionFailed {
        did: raw.to_string(),
        kind: ResolutionFailureKind::InvalidDid(format!("Invalid ATProto DID syntax: {e}")),
    })?;

    // 2. Exact did:plc validation
    if let Some(plc_suffix) = raw.strip_prefix("did:plc:") {
        if plc_suffix.len() != 24
            || !plc_suffix
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        {
            return Err(FederationError::ResolutionFailed {
                did: raw.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!("Invalid did:plc format: '{raw}'")),
            });
        }
        return Ok(raw.to_string());
    }

    // 3. Hostname-level did:web validation
    if let Some(web_suffix) = raw.strip_prefix("did:web:") {
        return validate_canonical_did_web_host(web_suffix, raw);
    }

    Err(FederationError::ResolutionFailed {
        did: raw.to_string(),
        kind: ResolutionFailureKind::InvalidDid(format!("Unsupported DID method: '{raw}'")),
    })
}
/// Validate a declaration record's `deliveryService` field.
pub fn validate_declaration_delivery_service(raw: &str) -> Result<String, FederationError> {
    validate_canonical_did(raw)
}

/// Validate a `blue.catbird.chat.declaration` record value object.
///
/// Returns `(canonical_delivery_service_did, allow_incoming)` on success.
pub fn validate_declaration_record_value(
    value: &serde_json::Map<String, serde_json::Value>,
) -> Result<(String, String), FederationError> {
    // 1. Exact $type: bare NSID only
    let record_type = value.get("$type").and_then(|t| t.as_str()).ok_or_else(|| {
        FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(
                "Declaration record missing $type".to_string(),
            ),
        }
    })?;
    if record_type != "blue.catbird.chat.declaration" {
        return Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(format!(
                "Declaration record invalid $type: '{record_type}' (expected exact 'blue.catbird.chat.declaration')"
            )),
        });
    }

    // 2. protocolVersion is "1", or "2" for actors whose delivery service
    // also serves encrypted direct requests (merged encrypted-requests line).
    let protocol_version = value
        .get("protocolVersion")
        .and_then(|v| v.as_str())
        .ok_or_else(|| FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(
                "Declaration record missing protocolVersion".to_string(),
            ),
        })?;
    if !matches!(protocol_version, "1" | "2") {
        return Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(format!(
                "Unsupported declaration protocolVersion: '{protocol_version}'"
            )),
        });
    }

    // 3. createdAt RFC3339 datetime
    let created_at = value
        .get("createdAt")
        .and_then(|v| v.as_str())
        .ok_or_else(|| FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(
                "Declaration record missing createdAt".to_string(),
            ),
        })?;
    if chrono::DateTime::parse_from_rfc3339(created_at).is_err() {
        return Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(format!(
                "Declaration record invalid RFC3339 createdAt: '{created_at}'"
            )),
        });
    }

    // 4. allowIncoming required field (schema verification only, not routing authz)
    let allow_incoming = value
        .get("allowIncoming")
        .and_then(|v| v.as_str())
        .ok_or_else(|| FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(
                "Declaration record missing allowIncoming".to_string(),
            ),
        })?;

    // 5. deliveryService base DID
    let delivery_service_raw = value
        .get("deliveryService")
        .and_then(|v| v.as_str())
        .ok_or_else(|| FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidDeclaration(
                "Declaration record missing deliveryService".to_string(),
            ),
        })?;

    let canonical_ds_did = validate_declaration_delivery_service(delivery_service_raw)?;

    Ok((canonical_ds_did, allow_incoming.to_string()))
}

/// Cached DS endpoint information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsEndpoint {
    pub did: String,
    pub endpoint: String,
    pub supported_cipher_suites: Option<Vec<String>>,
    pub federation_capabilities: Option<Vec<String>>,
}

#[cfg(any(test, feature = "test-support"))]
pub type DestinationResolverFn = Arc<
    dyn Fn(
            &str,
        ) -> Option<
            Pin<
                Box<
                    dyn Future<Output = Result<ValidatedRemoteDestination, FederationError>> + Send,
                >,
            >,
        > + Send
        + Sync,
>;

#[cfg(any(test, feature = "test-support"))]
pub type UserDidResolverFn =
    Arc<dyn Fn(&str) -> Option<Result<DsEndpoint, FederationError>> + Send + Sync>;

#[cfg(any(test, feature = "test-support"))]
pub type AuthorizedDeviceKeysResolverFn =
    Arc<dyn Fn(&str) -> Option<Result<Vec<Vec<u8>>, FederationError>> + Send + Sync>;

const DEFAULT_PINNED_CLIENT_CACHE_MAX_CAPACITY: u64 = 256;
const DEFAULT_PINNED_CLIENT_CACHE_TTL_SECS: u64 = 60;
const DEFAULT_DESTINATION_CACHE_MAX_CAPACITY: u64 = 512;
const DEFAULT_DESTINATION_CACHE_TTL_SECS: u64 = 60;

fn pinned_client_cache_max_capacity() -> u64 {
    std::env::var("FEDERATION_PINNED_CLIENT_CACHE_MAX_CAPACITY")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_PINNED_CLIENT_CACHE_MAX_CAPACITY)
}

fn pinned_client_cache_ttl() -> Duration {
    let secs = std::env::var("FEDERATION_PINNED_CLIENT_CACHE_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_PINNED_CLIENT_CACHE_TTL_SECS);
    Duration::from_secs(secs)
}

fn destination_cache_max_capacity() -> u64 {
    std::env::var("FEDERATION_DESTINATION_CACHE_MAX_CAPACITY")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_DESTINATION_CACHE_MAX_CAPACITY)
}

fn destination_cache_ttl(cache_ttl_secs: u64) -> Duration {
    let env_secs = std::env::var("FEDERATION_DESTINATION_CACHE_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_DESTINATION_CACHE_TTL_SECS);
    let effective = if cache_ttl_secs > 0 {
        env_secs.min(cache_ttl_secs)
    } else {
        env_secs
    };
    Duration::from_secs(effective.max(1))
}

fn clone_federation_error(err: &FederationError) -> FederationError {
    match err {
        FederationError::EndpointNotFound { did } => {
            FederationError::EndpointNotFound { did: did.clone() }
        }
        FederationError::DsUnreachable { endpoint, reason } => FederationError::DsUnreachable {
            endpoint: endpoint.clone(),
            reason: reason.clone(),
        },
        FederationError::AuthFailed { reason } => FederationError::AuthFailed {
            reason: reason.clone(),
        },
        FederationError::FederationDisabled { reason } => FederationError::FederationDisabled {
            reason: reason.clone(),
        },
        FederationError::RemoteError { status, body } => FederationError::RemoteError {
            status: *status,
            body: body.clone(),
        },
        FederationError::ResolutionFailed { did, kind } => FederationError::ResolutionFailed {
            did: did.clone(),
            kind: kind.clone(),
        },
        FederationError::ConfigError { reason } => FederationError::ConfigError {
            reason: reason.clone(),
        },
        FederationError::Storage(msg) => FederationError::Storage(msg.clone()),
        FederationError::NotFound(msg) => FederationError::NotFound(msg.clone()),
        FederationError::InvalidRequest(msg) => FederationError::InvalidRequest(msg.clone()),
        FederationError::Invariant(msg) => FederationError::Invariant(msg.clone()),
        FederationError::Forbidden(msg) => FederationError::Forbidden(msg.clone()),
        FederationError::Unsupported(msg) => FederationError::Unsupported(msg.clone()),
        other => FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::ConnectionFailed(other.to_string()),
        },
    }
}

/// Resolves a user's DID to their DS endpoint.
#[derive(Clone)]
pub struct DsResolver {
    pool: PgPool,
    http: reqwest::Client,
    self_did: String,
    self_endpoint: String,
    default_ds_did: Option<String>,
    default_ds_endpoint: Option<String>,
    cache_ttl_secs: i64,
    destination_cache: moka::future::Cache<String, ValidatedRemoteDestination>,
    #[cfg(any(test, feature = "test-support"))]
    destination_cache_misses: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    destination_resolver: Option<DestinationResolverFn>,
    #[cfg(any(test, feature = "test-support"))]
    user_did_resolver: Option<UserDidResolverFn>,
    #[cfg(any(test, feature = "test-support"))]
    authorized_device_keys_resolver: Option<AuthorizedDeviceKeysResolverFn>,
}

impl std::fmt::Debug for DsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DsResolver")
            .field("self_did", &self.self_did)
            .field("self_endpoint", &self.self_endpoint)
            .field("default_ds_did", &self.default_ds_did)
            .field("default_ds_endpoint", &self.default_ds_endpoint)
            .field("cache_ttl_secs", &self.cache_ttl_secs)
            .finish()
    }
}

impl DsResolver {
    pub fn new(
        pool: PgPool,
        http: reqwest::Client,
        self_did: String,
        self_endpoint: String,
        default_ds: Option<(String, String)>,
        cache_ttl_secs: u64,
    ) -> Self {
        let (resolved_default_did, resolved_default_endpoint) = match default_ds {
            Some((did, ep)) => (Some(canonical_did(&did).to_string()), Some(ep)),
            None => (None, None),
        };

        let destination_cache = moka::future::Cache::builder()
            .eviction_policy(moka::policy::EvictionPolicy::lru())
            .max_capacity(destination_cache_max_capacity())
            .time_to_live(destination_cache_ttl(cache_ttl_secs))
            .build();

        Self {
            pool,
            http,
            self_did,
            self_endpoint,
            default_ds_did: resolved_default_did,
            default_ds_endpoint: resolved_default_endpoint,
            cache_ttl_secs: cache_ttl_secs as i64,
            destination_cache,
            #[cfg(any(test, feature = "test-support"))]
            destination_cache_misses: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            destination_resolver: None,
            #[cfg(any(test, feature = "test-support"))]
            user_did_resolver: None,
            #[cfg(any(test, feature = "test-support"))]
            authorized_device_keys_resolver: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_destination_cache_config(mut self, max_capacity: u64, ttl: Duration) -> Self {
        self.destination_cache = moka::future::Cache::builder()
            .eviction_policy(moka::policy::EvictionPolicy::lru())
            .max_capacity(max_capacity)
            .time_to_live(ttl)
            .build();
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn destination_cache_miss_count(&self) -> u64 {
        self.destination_cache_misses
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_destination_resolver_hook(mut self, hook: DestinationResolverFn) -> Self {
        self.destination_resolver = Some(hook);
        self
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_user_did_resolver_hook(mut self, hook: UserDidResolverFn) -> Self {
        self.user_did_resolver = Some(hook);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_authorized_device_keys_hook(
        mut self,
        hook: AuthorizedDeviceKeysResolverFn,
    ) -> Self {
        self.authorized_device_keys_resolver = Some(hook);
        self
    }

    /// Encrypted-requests constructor shape: only an optional default DS
    /// endpoint is supplied; its DID comes from `DEFAULT_DS_DID` or is derived
    /// from the endpoint exactly as [`Self::with_defaults`] does.
    pub fn with_default_endpoint(
        pool: PgPool,
        http: reqwest::Client,
        self_did: String,
        self_endpoint: String,
        default_ds_endpoint: Option<String>,
        cache_ttl_secs: u64,
    ) -> Self {
        let default_ds_did = std::env::var("DEFAULT_DS_DID")
            .ok()
            .filter(|_| default_ds_endpoint.is_some());
        Self::with_defaults(
            pool,
            http,
            self_did,
            self_endpoint,
            default_ds_did,
            default_ds_endpoint,
            cache_ttl_secs,
        )
    }

    pub fn with_defaults(
        pool: PgPool,
        http: reqwest::Client,
        self_did: String,
        self_endpoint: String,
        default_ds_did: Option<String>,
        default_ds_endpoint: Option<String>,
        cache_ttl_secs: u64,
    ) -> Self {
        let default_ds = match (default_ds_did, default_ds_endpoint) {
            (Some(did), Some(ep)) => Some((did, ep)),
            (Some(did), None) => {
                let ep = did_web_service_endpoint(&did).unwrap_or_else(|| format!("https://{did}"));
                Some((did, ep))
            }
            (None, Some(ep)) => {
                let derived = derive_ds_did_from_https_endpoint(&ep).unwrap_or_else(|| {
                    let host = ep
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .trim_end_matches('/');
                    format!("did:web:{host}")
                });
                Some((derived, ep))
            }
            (None, None) => None,
        };
        Self::new(
            pool,
            http,
            self_did,
            self_endpoint,
            default_ds,
            cache_ttl_secs,
        )
    }

    /// Check if a DID refers to this DS.
    pub fn is_self(&self, ds_did: &str) -> bool {
        canonical_did(ds_did) == canonical_did(&self.self_did)
    }

    /// Get this DS's DID.
    pub fn self_did(&self) -> &str {
        &self.self_did
    }

    /// Get this DS's endpoint URL.
    pub fn self_endpoint(&self) -> &str {
        &self.self_endpoint
    }

    /// Resolve a user's DS endpoint.
    ///
    /// Ordering (ADR-010 D2 + P2-5a): self → fresh cache →
    /// `blue.catbird.chat.declaration` repo record →
    /// `blue.catbird.chat.profile` legacy repo record →
    /// cache stale by at most one cache TTL → a live path's retryable failure →
    /// default DS → not found.
    ///
    /// User home-DS discovery never inspects a user's DID document for
    /// `#atproto_mls`; `#atproto_mls` lives exclusively on each DS's own DID
    /// document (resolved by [`Self::resolve_ds_did_to_endpoint`] and
    /// [`Self::resolve_authority_ds_endpoint`]).
    ///
    /// An unexpired cache row counts as "fresh resolution" (the TTL defines
    /// freshness); expired rows are only consulted for non-authorizing routing
    /// after all live resolution paths have failed, and only until one
    /// additional cache TTL has elapsed. A live path that could not answer now
    /// (`FederationError::is_retryable`) wins over the default DS and over "not
    /// found" once that bounded stale window closes.
    pub async fn resolve(&self, user_did: &str) -> Result<DsEndpoint, FederationError> {
        let (result, outcome) = self.resolve_with_outcome(user_did).await;
        // D2 telemetry: exactly one structured event per resolution exit, with
        // a stable `outcome` discriminator so E5 can set alert thresholds.
        tracing::info!(
            target: "federation::resolve",
            did = %crate::crypto::redact_for_log(user_did),
            outcome = outcome,
            "DS resolution outcome"
        );
        metrics::counter!("ds_resolve_outcome_total", "outcome" => outcome).increment(1);
        result
    }

    /// Resolve a non-authorizing route without writing either resolution cache.
    ///
    /// This may read fresh or bounded-stale cache state. Authorization,
    /// persistence, and confidentiality decisions use [`Self::resolve_authoritative_ds`].
    pub async fn resolve_uncached(&self, user_did: &str) -> Result<DsEndpoint, FederationError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.user_did_resolver {
            if let Some(res) = hook(user_did) {
                return res;
            }
        }

        // Check if it's us
        if canonical_did(user_did) == canonical_did(&self.self_did) {
            return Ok(DsEndpoint {
                did: self.self_did.clone(),
                endpoint: self.self_endpoint.clone(),
                supported_cipher_suites: None,
                federation_capabilities: Some(super::local_federation_capabilities()),
            });
        }

        // Fresh cache (TTL-bounded)
        if let Ok(Some(cached)) = self.get_cached(user_did).await {
            return Ok(cached);
        }

        // A live path that could not answer now decided nothing (see `resolve`).
        let mut unavailable = None;

        // Declaration record (blue.catbird.chat.declaration/self)
        match self.resolve_from_declaration(user_did).await {
            Ok(endpoint) => return Ok(endpoint),
            Err(e) if e.is_retryable() && unavailable.is_none() => unavailable = Some(e),
            Err(_) => {}
        }

        // Profile record fallback (blue.catbird.chat.profile)
        match self.resolve_from_repo(user_did).await {
            Ok(endpoint) => return Ok(endpoint),
            Err(e) if e.is_retryable() && unavailable.is_none() => unavailable = Some(e),
            Err(_) => {}
        }

        // Non-authorizing degraded routing, bounded to one TTL after expiry.
        if let Ok(Some(cached)) = self.get_cached_any(user_did).await {
            return Ok(cached);
        }

        Err(
            unavailable.unwrap_or_else(|| FederationError::ResolutionFailed {
                did: user_did.to_string(),
                kind: ResolutionFailureKind::ServiceMissing(format!(
                    "Could not resolve delivery service for user {user_did}"
                )),
            }),
        )
    }

    async fn resolve_with_outcome(
        &self,
        user_did: &str,
    ) -> (Result<DsEndpoint, FederationError>, &'static str) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.user_did_resolver {
            if let Some(res) = hook(user_did) {
                return (res, "test_hook");
            }
        }

        // Check if it's us
        if canonical_did(user_did) == canonical_did(&self.self_did) {
            return (
                Ok(DsEndpoint {
                    did: self.self_did.clone(),
                    endpoint: self.self_endpoint.clone(),
                    supported_cipher_suites: None,
                    federation_capabilities: Some(super::local_federation_capabilities()),
                }),
                "self",
            );
        }

        // Fresh cache (TTL-bounded; an unexpired row counts as fresh
        // resolution per ADR-010 D2/A2)
        match self.get_cached(user_did).await {
            Ok(Some(cached)) => return (Ok(cached), "cache_fresh"),
            Ok(None) => {}
            Err(e) => return (Err(e), "hard_failure"),
        }

        // A live path that could not answer now (the PLC or PDS unreachable,
        // a temporary DNS failure, a 5xx/429) decided nothing. When no path
        // resolves and no cached row is left, the first such error is the
        // answer: settling on the default DS would write a routing decision
        // the user's own records may contradict.
        let mut unavailable = None;

        // Declaration record (blue.catbird.chat.declaration/self)
        match self.resolve_from_declaration(user_did).await {
            Ok(endpoint) => {
                if let Err(e) = self.cache_mapping(user_did, &endpoint).await {
                    return (Err(e), "hard_failure");
                }
                return (Ok(endpoint), "declaration");
            }
            Err(e) => {
                debug!(did = %crate::crypto::redact_for_log(user_did), error = %e, "Declaration record resolution failed, trying legacy profile record");
                if e.is_retryable() && unavailable.is_none() {
                    unavailable = Some(e);
                }
            }
        }

        // Profile record fallback (blue.catbird.chat.profile)
        match self.resolve_from_repo(user_did).await {
            Ok(endpoint) => {
                if let Err(e) = self.cache_mapping(user_did, &endpoint).await {
                    return (Err(e), "hard_failure");
                }
                return (Ok(endpoint), "profile_record");
            }
            Err(e) => {
                debug!(did = %crate::crypto::redact_for_log(user_did), error = %e, "Repo profile resolution failed, trying fallback");
                if e.is_retryable() && unavailable.is_none() {
                    unavailable = Some(e);
                }
            }
        }

        // Degraded routing (ADR-010 D2): all live paths failed, so use a cache
        // row only during its one-TTL post-expiry window. The row remains
        // expired, so every resolution attempt still retries live sources.
        match self.get_cached_any(user_did).await {
            Ok(Some(cached)) => {
                tracing::warn!(
                    did = %crate::crypto::redact_for_log(user_did),
                    endpoint = %cached.endpoint,
                    "Live DS resolution failed; using bounded-stale cached endpoint (degraded routing)"
                );
                return (Ok(cached), "cache_stale_degraded");
            }
            Ok(None) => {}
            Err(e) => {
                debug!(did = %crate::crypto::redact_for_log(user_did), error = %e, "Expired-cache lookup failed");
            }
        }

        if let Some(e) = unavailable {
            return (Err(e), "transient_failure");
        }

        // Fallback to default DS (ACTOR default ONLY)
        if let (Some(default_did), Some(default_ep)) =
            (&self.default_ds_did, &self.default_ds_endpoint)
        {
            info!(
                did = %crate::crypto::redact_for_log(user_did),
                default_ds_did = %default_did,
                default_ds_endpoint = %default_ep,
                "Using default DS fallback for actor"
            );
            return (
                Ok(DsEndpoint {
                    did: default_did.clone(),
                    endpoint: default_ep.clone(),
                    supported_cipher_suites: None,
                    federation_capabilities: None,
                }),
                "default_fallback",
            );
        }

        (
            Err(FederationError::EndpointNotFound {
                did: user_did.to_string(),
            }),
            "hard_failure",
        )
    }

    /// Resolve multiple DIDs, returning a vec of (DID, result) pairs.
    pub async fn resolve_many(
        &self,
        dids: &[String],
    ) -> Vec<(String, Result<DsEndpoint, FederationError>)> {
        let mut results = Vec::with_capacity(dids.len());
        for did in dids {
            let result = self.resolve(did).await;
            results.push((did.clone(), result));
        }
        results
    }

    /// Resolve a DS DID directly to a DS endpoint without default fallback.
    ///
    /// Required by reconciliation, upstream, and outbound retry queue.
    /// Returns an error if the DS DID cannot be resolved.
    pub async fn resolve_ds_did(&self, ds_did: &str) -> Result<DsEndpoint, FederationError> {
        let canonical = canonical_did(ds_did);
        if canonical.is_empty() {
            return Err(FederationError::ResolutionFailed {
                did: ds_did.to_string(),
                kind: ResolutionFailureKind::InvalidDid("Empty DS DID".to_string()),
            });
        }

        // 1. Self check
        if self.is_self(canonical) {
            return Ok(DsEndpoint {
                did: self.self_did.clone(),
                endpoint: self.self_endpoint.clone(),
                supported_cipher_suites: None,
                federation_capabilities: Some(super::local_federation_capabilities()),
            });
        }

        // 2. Fresh cache check directly on ds_endpoints
        if let Ok(Some(cached)) = self.get_cached_ds_endpoint(canonical).await {
            if cached.did == canonical {
                return Ok(cached);
            }
        }
        // 3. Live resolution
        let endpoint_url = self.resolve_ds_did_to_endpoint(canonical).await?;
        let endpoint = DsEndpoint {
            did: canonical.to_string(),
            endpoint: endpoint_url,
            supported_cipher_suites: None,
            federation_capabilities: None,
        };

        // Cache in ds_endpoints
        let _ = self.cache_endpoint(&endpoint).await;

        Ok(endpoint)
    }

    /// Resolve a DS DID to a validated remote destination with pinned socket addrs.
    ///
    /// Uses a bounded in-memory TTL cache with single-flight coalescing so
    /// concurrent lookups for the same DS DID share one DID + DNS lookup, while
    /// bypassing production caching when a test-support `destination_resolver`
    /// hook is installed.
    pub async fn resolve_ds_destination(
        &self,
        ds_did: &str,
    ) -> Result<ValidatedRemoteDestination, FederationError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.destination_resolver {
            if let Some(fut) = hook(ds_did) {
                return fut.await;
            }
            let endpoint = self.resolve_ds_did(ds_did).await?;
            if let Some(fut) = hook(&endpoint.endpoint) {
                return fut.await;
            }
            return validate_and_resolve_destination(&endpoint.endpoint, None).await;
        }
        let canonical = canonical_did(ds_did);
        if canonical.is_empty() {
            return Err(FederationError::ResolutionFailed {
                did: ds_did.to_string(),
                kind: ResolutionFailureKind::InvalidDid("Empty DS DID".to_string()),
            });
        }
        let cache_key = canonical.to_string();
        self.destination_cache
            .try_get_with(cache_key, async {
                #[cfg(any(test, feature = "test-support"))]
                self.destination_cache_misses
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let endpoint = self.resolve_ds_did(canonical).await?;
                validate_and_resolve_destination(&endpoint.endpoint, None).await
            })
            .await
            .map_err(|arc_err| {
                Arc::try_unwrap(arc_err).unwrap_or_else(|shared| clone_federation_error(&shared))
            })
    }

    /// Evict a DS DID from the in-memory destination cache (and best-effort from
    /// the persisted `ds_endpoints` table) so rotated endpoints recover quickly
    /// after a connection failure.
    pub async fn invalidate_ds_destination(&self, ds_did: &str) {
        let canonical = canonical_did(ds_did);
        if canonical.is_empty() {
            return;
        }
        self.destination_cache.invalidate(canonical).await;
        let _ = sqlx::query("DELETE FROM ds_endpoints WHERE did = $1")
            .bind(canonical)
            .execute(&self.pool)
            .await;
    }
    /// Resolve a DS DID to a validated remote destination without writing to ds_endpoints cache.
    ///
    /// Preserves test destination resolver hooks and performs live resolution with no database access.
    pub async fn resolve_ds_destination_uncached(
        &self,
        ds_did: &str,
    ) -> Result<ValidatedRemoteDestination, FederationError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.destination_resolver {
            if let Some(fut) = hook(ds_did) {
                return fut.await;
            }
        }
        let canonical = canonical_did(ds_did);
        if canonical.is_empty() {
            return Err(FederationError::ResolutionFailed {
                did: ds_did.to_string(),
                kind: ResolutionFailureKind::InvalidDid("Empty DS DID".to_string()),
            });
        }
        let endpoint_url = self.resolve_ds_did_to_endpoint(canonical).await?;

        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.destination_resolver {
            if let Some(fut) = hook(&endpoint_url) {
                return fut.await;
            }
        }
        validate_and_resolve_destination(&endpoint_url, None).await
    }

    /// Resolve an endpoint URL directly to a validated remote destination with pinned socket addrs.
    pub async fn resolve_endpoint_destination(
        &self,
        endpoint_url: &str,
    ) -> Result<ValidatedRemoteDestination, FederationError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.destination_resolver {
            if let Some(fut) = hook(endpoint_url) {
                return fut.await;
            }
        }
        validate_and_resolve_destination(endpoint_url, None).await
    }

    /// Look up cached endpoint for an actor DID from did_ds_mappings joined with ds_endpoints.
    pub async fn get_cached(&self, actor_did: &str) -> Result<Option<DsEndpoint>, FederationError> {
        let canonical = canonical_did(actor_did);
        let now = crate::sim_hooks::current_utc();
        let row = sqlx::query_as::<_, (String, String, Option<String>)>(
            "SELECT e.did, e.endpoint, e.supported_cipher_suites \
             FROM did_ds_mappings m \
             JOIN ds_endpoints e ON m.ds_did = e.did \
             WHERE m.actor_did = $1 AND m.expires_at > $2 AND e.expires_at > $2",
        )
        .bind(&canonical)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|(ds_did, endpoint, suites)| DsEndpoint {
            did: ds_did,
            endpoint,
            supported_cipher_suites: suites.and_then(|s| serde_json::from_str(&s).ok()),
            federation_capabilities: None,
        }))
    }

    /// Look up a degraded routing endpoint no more than one cache TTL after
    /// expiration. Authorization and confidentiality decisions use
    /// [`Self::resolve_authoritative_ds`] and never call this path.
    async fn get_cached_any(&self, actor_did: &str) -> Result<Option<DsEndpoint>, FederationError> {
        let canonical = canonical_did(actor_did);
        let now = crate::sim_hooks::current_utc();
        let row = sqlx::query_as::<_, (String, String, Option<String>)>(
            "SELECT e.did, e.endpoint, e.supported_cipher_suites \
             FROM did_ds_mappings m \
             JOIN ds_endpoints e ON m.ds_did = e.did \
             WHERE m.actor_did = $1 \
               AND m.expires_at > $2 - make_interval(secs => $3) \
               AND e.expires_at > $2 - make_interval(secs => $3)",
        )
        .bind(&canonical)
        .bind(now)
        .bind(self.cache_ttl_secs.max(0) as f64)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|(ds_did, endpoint, suites)| DsEndpoint {
            did: ds_did,
            endpoint,
            supported_cipher_suites: suites.and_then(|s| serde_json::from_str(&s).ok()),
            federation_capabilities: None,
        }))
    }

    /// Look up cached endpoint directly from ds_endpoints by target DS DID.
    pub(crate) async fn get_cached_ds_endpoint(
        &self,
        ds_did: &str,
    ) -> Result<Option<DsEndpoint>, FederationError> {
        let canonical = canonical_did(ds_did);
        let now = crate::sim_hooks::current_utc();
        let row = sqlx::query_as::<_, (String, String, Option<String>)>(
            "SELECT did, endpoint, supported_cipher_suites \
             FROM ds_endpoints WHERE did = $1 AND expires_at > $2",
        )
        .bind(&canonical)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|(did, endpoint, suites)| DsEndpoint {
            did,
            endpoint,
            supported_cipher_suites: suites.and_then(|s| serde_json::from_str(&s).ok()),
            federation_capabilities: None,
        }))
    }

    pub async fn cache_mapping(
        &self,
        actor_did: &str,
        endpoint: &DsEndpoint,
    ) -> Result<(), FederationError> {
        let canonical_actor = canonical_did(actor_did);
        let canonical_ds = canonical_did(&endpoint.did);
        let suites_json = endpoint
            .supported_cipher_suites
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok());
        let now = crate::sim_hooks::current_utc();

        // 1. Insert/update ds_endpoints
        sqlx::query(
            "INSERT INTO ds_endpoints (did, endpoint, supported_cipher_suites, resolved_at, expires_at) \
             VALUES ($1, $2, $3, $5, $5 + make_interval(secs => $4)) \
             ON CONFLICT (did) DO UPDATE SET \
               endpoint = $2, \
               supported_cipher_suites = $3, \
               resolved_at = $5, \
               expires_at = $5 + make_interval(secs => $4)",
        )
        .bind(&canonical_ds)
        .bind(&endpoint.endpoint)
        .bind(&suites_json)
        .bind(self.cache_ttl_secs as f64)
        .bind(now)
        .execute(&self.pool)
        .await?;

        // 2. Insert/update did_ds_mappings
        sqlx::query(
            "INSERT INTO did_ds_mappings (actor_did, ds_did, resolved_at, expires_at) \
             VALUES ($1, $2, $4, $4 + make_interval(secs => $3)) \
             ON CONFLICT (actor_did) DO UPDATE SET \
               ds_did = $2, \
               resolved_at = $4, \
               expires_at = $4 + make_interval(secs => $3)",
        )
        .bind(&canonical_actor)
        .bind(&canonical_ds)
        .bind(self.cache_ttl_secs as f64)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn cache_endpoint(&self, endpoint: &DsEndpoint) -> Result<(), FederationError> {
        let canonical_ds = canonical_did(&endpoint.did);
        let suites_json = endpoint
            .supported_cipher_suites
            .as_ref()
            .and_then(|s| serde_json::to_string(s).ok());
        let now = crate::sim_hooks::current_utc();
        sqlx::query(
            "INSERT INTO ds_endpoints (did, endpoint, supported_cipher_suites, resolved_at, expires_at) \
             VALUES ($1, $2, $3, $5, $5 + make_interval(secs => $4)) \
             ON CONFLICT (did) DO UPDATE SET \
               endpoint = $2, \
               supported_cipher_suites = $3, \
               resolved_at = $5, \
               expires_at = $5 + make_interval(secs => $4)",
        )
        .bind(&canonical_ds)
        .bind(&endpoint.endpoint)
        .bind(&suites_json)
        .bind(self.cache_ttl_secs as f64)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Fetch a bounded repo record from the user's PDS.
    pub(crate) async fn fetch_repo_record(
        &self,
        pds_endpoint: &str,
        user_did: &str,
        collection: &str,
        rkey: &str,
        deadline: tokio::time::Instant,
    ) -> Result<serde_json::Value, FederationError> {
        let url = repo_record_url(pds_endpoint, user_did, collection, rkey);
        let dest = self.resolve_endpoint_destination(&url).await?;
        let resp =
            send_hardened_resolution_request(&dest, deadline, user_did, "HTTP request failed")
                .await?;

        if !resp.status().is_success() {
            return Err(FederationError::ResolutionFailed {
                did: user_did.to_string(),
                kind: ResolutionFailureKind::HttpStatus {
                    status: resp.status().as_u16(),
                    message: format!(
                        "PDS returned status {} for record {collection}/{rkey}",
                        resp.status()
                    ),
                },
            });
        }

        decode_resolution_json(
            resp,
            PROFILE_OR_DEVICE_MAX_BYTES,
            deadline,
            user_did,
            "Invalid JSON response",
        )
        .await
    }

    /// Convert a declared DS DID into an SSRF-validated endpoint without recursive actor mapping.
    pub(crate) async fn resolve_ds_did_to_endpoint(
        &self,
        ds_did: &str,
    ) -> Result<String, FederationError> {
        if self.is_self(ds_did) {
            return Ok(self.self_endpoint.clone());
        }

        let canonical_ds = canonical_did(ds_did);
        if !canonical_ds.starts_with("did:web:") && !canonical_ds.starts_with("did:plc:") {
            return Err(FederationError::ResolutionFailed {
                did: ds_did.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "Unsupported DS DID method: '{ds_did}'"
                )),
            });
        }

        // If did:web, validate host/port
        if let Some((host_port, _)) = crate::identity::parse_did_web(&canonical_ds) {
            if let Some((_, p_str)) = host_port.split_once(':') {
                let port = p_str
                    .parse::<u16>()
                    .map_err(|_| FederationError::ResolutionFailed {
                        did: ds_did.to_string(),
                        kind: ResolutionFailureKind::InvalidDid(format!(
                            "Invalid port in did:web: '{ds_did}'"
                        )),
                    })?;
                if port == 0 {
                    return Err(FederationError::ResolutionFailed {
                        did: ds_did.to_string(),
                        kind: ResolutionFailureKind::InvalidDid(format!(
                            "Zero port in did:web: '{ds_did}'"
                        )),
                    });
                }
            }
        }
        if let (Some(configured_did), Some(configured_endpoint)) =
            (&self.default_ds_did, &self.default_ds_endpoint)
        {
            if configured_did == canonical_ds {
                self.validate_remote_url(configured_endpoint).await?;
                return Ok(configured_endpoint.clone());
            }
        }

        // Try resolving the DS's DID document for #atproto_mls service (exact type AtprotoMLSDeliveryService only)
        let unavailable = match self.fetch_did_document(&canonical_ds).await {
            Ok(doc) => {
                if let Some(endpoint) =
                    extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService"))
                {
                    self.validate_remote_url(endpoint).await?;
                    return Ok(endpoint.to_string());
                }
                None
            }
            // A document that could not be fetched now decided nothing.
            Err(e) => e.is_retryable().then_some(e),
        };

        // Fall back to direct did:web service endpoint derivation
        if let Some(derived) = did_web_service_endpoint(&canonical_ds) {
            self.validate_remote_url(&derived).await?;
            return Ok(derived);
        }

        Err(
            unavailable.unwrap_or_else(|| FederationError::ResolutionFailed {
                did: ds_did.to_string(),
                kind: ResolutionFailureKind::ServiceMissing(format!(
                    "Could not resolve DS DID {ds_did} to an HTTPS endpoint"
                )),
            }),
        )
    }

    /// Resolve DS endpoint from the user's declaration record (blue.catbird.chat.declaration).
    async fn resolve_from_declaration(
        &self,
        user_did: &str,
    ) -> Result<DsEndpoint, FederationError> {
        let pds_endpoint = self.resolve_did_to_pds(user_did).await?;
        let deadline = checked_outbound_deadline(user_did, Duration::from_secs(10))?;

        let body = self
            .fetch_repo_record(
                &pds_endpoint,
                user_did,
                DECLARATION_COLLECTION,
                DECLARATION_RKEY,
                deadline,
            )
            .await?;

        let value = body
            .get("value")
            .and_then(|v| v.as_object())
            .ok_or_else(|| FederationError::ResolutionFailed {
                did: user_did.to_string(),
                kind: ResolutionFailureKind::InvalidPayload(
                    "No 'value' object in declaration response".to_string(),
                ),
            })?;

        let (canonical_ds_did, _allow_incoming) = validate_declaration_record_value(value)
            .map_err(|e| match e {
                FederationError::ResolutionFailed { kind, .. } => {
                    FederationError::ResolutionFailed {
                        did: user_did.to_string(),
                        kind,
                    }
                }
                other => other,
            })?;
        // Convert declared DS DID to SSRF-validated endpoint without recursive actor mapping
        let endpoint = self.resolve_ds_did_to_endpoint(&canonical_ds_did).await?;

        Ok(DsEndpoint {
            did: canonical_ds_did,
            endpoint,
            supported_cipher_suites: None,
            federation_capabilities: None,
        })
    }

    /// Resolve DS endpoint from the user's legacy profile record (blue.catbird.chat.profile).
    async fn resolve_from_repo(&self, user_did: &str) -> Result<DsEndpoint, FederationError> {
        let pds_endpoint = self.resolve_did_to_pds(user_did).await?;
        let deadline = checked_outbound_deadline(user_did, Duration::from_secs(10))?;

        let body = self
            .fetch_repo_record(
                &pds_endpoint,
                user_did,
                PROFILE_COLLECTION,
                PROFILE_RKEY,
                deadline,
            )
            .await?;

        let value = body
            .get("value")
            .ok_or_else(|| FederationError::ResolutionFailed {
                did: user_did.to_string(),
                kind: ResolutionFailureKind::InvalidPayload(
                    "No 'value' field in record response".to_string(),
                ),
            })?;

        let delivery_service = value
            .get("deliveryService")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FederationError::ResolutionFailed {
                did: user_did.to_string(),
                kind: ResolutionFailureKind::InvalidPayload(
                    "No 'deliveryService' in profile record".to_string(),
                ),
            })?;

        let (ds_did, endpoint_url) = if delivery_service.starts_with("did:") {
            let canonical = canonical_did(delivery_service).to_string();
            let ep = self.resolve_ds_did_to_endpoint(&canonical).await?;
            (canonical, ep)
        } else {
            self.validate_remote_url(delivery_service).await?;
            let derived = derive_ds_did_from_https_endpoint(delivery_service).ok_or_else(|| {
                FederationError::ResolutionFailed {
                    did: user_did.to_string(),
                    kind: ResolutionFailureKind::InvalidDid(format!(
                        "Could not derive DS DID from endpoint '{delivery_service}'"
                    )),
                }
            })?;
            (derived, delivery_service.to_string())
        };

        let suites = value
            .get("supportedCipherSuites")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            });
        let federation_capabilities =
            super::parse_capabilities_from_json_array(value.get("federationCapabilities"))
                .or_else(|| super::parse_capabilities_from_json_array(value.get("capabilities")));

        Ok(DsEndpoint {
            did: ds_did,
            endpoint: endpoint_url,
            supported_cipher_suites: suites,
            federation_capabilities,
        })
    }

    /// Resolve a DID to its PDS endpoint via DID document.
    pub(crate) async fn resolve_did_to_pds(&self, did: &str) -> Result<String, FederationError> {
        let (endpoint, _) = self.resolve_did_to_pds_and_atproto_key(did).await?;
        Ok(endpoint)
    }

    /// Resolve a DID to its PDS endpoint and optional `#atproto` verification key via DID document.
    pub(crate) async fn resolve_did_to_pds_and_atproto_key(
        &self,
        did: &str,
    ) -> Result<(String, Option<petrel_crypto::ATProtoJWTVerificationKey>), FederationError> {
        let doc = self.fetch_did_document(did).await?;

        let endpoint = extract_service(&doc, "atproto_pds", None).ok_or_else(|| {
            FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::ServiceMissing(
                    "No #atproto_pds service in DID document".to_string(),
                ),
            }
        })?;

        self.validate_remote_url(endpoint).await?;
        let atproto_key = Self::atproto_key_from_document(did, &doc).ok().flatten();
        Ok((endpoint.to_string(), atproto_key))
    }

    /// Resolve the repository signing key without requiring a live PDS service.
    /// Account deletion may carry a CAR captured before the repository was removed.
    pub(crate) async fn resolve_did_to_atproto_key(
        &self,
        did: &str,
    ) -> Result<Option<petrel_crypto::ATProtoJWTVerificationKey>, FederationError> {
        let doc = self.fetch_did_document(did).await?;
        Self::atproto_key_from_document(did, &doc)
    }

    fn atproto_key_from_document(
        did: &str,
        doc: &serde_json::Value,
    ) -> Result<Option<petrel_crypto::ATProtoJWTVerificationKey>, FederationError> {
        let bytes = serde_json::to_vec(doc)
            .map_err(|e| FederationError::Unsupported(format!("invalid DID document: {e}")))?;
        if bytes.len() > DID_DOCUMENT_MAX_BYTES {
            return Err(FederationError::Unsupported(
                "DID document exceeds 256 KiB".into(),
            ));
        }
        if doc["id"].as_str() != Some(did) {
            return Err(FederationError::Unsupported(
                "DID document identifier mismatch".into(),
            ));
        }
        // Registry documents can carry JSON-LD contexts and service endpoints of
        // several shapes. Only verification methods participate in key resolution.
        let mut keys = serde_json::json!({"id": did});
        if let Some(methods) = doc.get("verificationMethod") {
            keys["verificationMethod"] = methods.clone();
            if let Some(methods) = keys["verificationMethod"].as_array_mut() {
                for method in methods {
                    if let Some(fields) = method.as_object_mut() {
                        // Earlier DID documents omit the controller on local methods.
                        fields.entry("controller").or_insert_with(|| did.into());
                    }
                }
            }
        }
        let parsed: petrel_spaces::SpaceDidDocument = serde_json::from_value(keys)
            .map_err(|e| FederationError::Unsupported(format!("invalid DID document: {e}")))?;
        if parsed.verification_method("#atproto_kem").is_some() {
            petrel_spaces::extract_kem_key(&parsed).map_err(|e| {
                FederationError::Unsupported(format!("invalid #atproto_kem key: {e}"))
            })?;
        }
        if parsed.verification_method("#atproto").is_none() {
            return Ok(None);
        }
        petrel_spaces::extract_signing_key(&parsed, "#atproto")
            .map(Some)
            .map_err(|e| FederationError::Unsupported(format!("invalid #atproto key: {e}")))
    }

    /// Fetch and parse a DID document (did:web or did:plc), with SSRF
    /// validation of the document URL.
    async fn fetch_did_document(&self, did: &str) -> Result<serde_json::Value, FederationError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(cached_doc) = crate::auth::get_cached_test_did_document_json(did).await {
            return Ok(cached_doc);
        }

        let did_doc_url = if did.starts_with("did:web:") {
            did_web_document_url(did).ok_or_else(|| FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!(
                    "Invalid did:web identifier: {did}"
                )),
            })?
        } else if did.starts_with("did:plc:") {
            format!("https://plc.directory/{did}")
        } else {
            return Err(FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::InvalidDid(format!("Unsupported DID method: {did}")),
            });
        };

        let dest = self.resolve_endpoint_destination(&did_doc_url).await?;
        let deadline = checked_outbound_deadline(did, Duration::from_secs(10))?;

        let resp =
            send_hardened_resolution_request(&dest, deadline, did, "DID resolution HTTP error")
                .await?;

        if !resp.status().is_success() {
            return Err(FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::HttpStatus {
                    status: resp.status().as_u16(),
                    message: format!("DID document server returned status {}", resp.status()),
                },
            });
        }

        decode_resolution_json(
            resp,
            DID_DOCUMENT_MAX_BYTES,
            deadline,
            did,
            "Invalid DID document JSON",
        )
        .await
    }

    /// Resolve authorized device keys for a DID via its PDS.
    pub async fn resolve_authorized_device_keys(
        &self,
        did: &str,
    ) -> Result<Vec<Vec<u8>>, FederationError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.authorized_device_keys_resolver {
            if let Some(result) = hook(did) {
                return result;
            }
        }
        let deadline = checked_outbound_deadline(did, outbound_timeout())?;
        let resolver = self.clone();
        let resolution = complete_authority_resolution_with_deadline(
            || self.resolve_did_to_pds(did),
            move |pds_endpoint| {
                let resolver = resolver.clone();
                let did_owned = did.to_string();
                async move {
                    let base_url = format!(
                        "{}/xrpc/com.atproto.repo.listRecords",
                        pds_endpoint.trim_end_matches('/')
                    );

                    // A page the PDS could not serve now (unreachable, a 5xx or
                    // 429, a temporary DNS failure) keeps its retryable kind;
                    // only a malformed listing is refused.
                    collect_authoritative_device_key_pages(
                        did,
                        move |cursor| {
                            let resolver = resolver.clone();
                            let base_url = base_url.clone();
                            let did = did_owned.clone();
                            async move {
                                let mut parsed_url =
                                    url::Url::parse(&base_url).map_err(|error| {
                                        FederationError::ResolutionFailed {
                                            did: did.clone(),
                                            kind: ResolutionFailureKind::InvalidUrl(
                                                error.to_string(),
                                            ),
                                        }
                                    })?;
                                {
                                    let mut query = parsed_url.query_pairs_mut();
                                    query.append_pair("repo", did.as_str());
                                    query.append_pair("collection", "blue.catbird.chat.device");
                                    query.append_pair("limit", AUTHORITY_PAGE_SIZE_PARAM);
                                    if let Some(cursor) = cursor.as_deref() {
                                        query.append_pair("cursor", cursor);
                                    }
                                }

                                let destination = resolver
                                    .resolve_endpoint_destination(parsed_url.as_str())
                                    .await?;
                                let response = send_hardened_resolution_request(
                                    &destination,
                                    deadline,
                                    did.as_str(),
                                    "PDS device-record page",
                                )
                                .await?;

                                let status = response.status();
                                if !status.is_success() {
                                    return Err(FederationError::ResolutionFailed {
                                        did,
                                        kind: ResolutionFailureKind::HttpStatus {
                                            status: status.as_u16(),
                                            message: format!(
                                                "PDS device-record page returned status {status}"
                                            ),
                                        },
                                    });
                                }
                                decode_resolution_json(
                                    response,
                                    PROFILE_OR_DEVICE_MAX_BYTES,
                                    deadline,
                                    did.as_str(),
                                    "PDS device-record page",
                                )
                                .await
                            }
                        },
                        deadline,
                    )
                    .await
                }
            },
            deadline,
        )
        .await;

        resolution.map_err(|_| FederationError::ResolutionFailed {
            did: did.to_string(),
            kind: ResolutionFailureKind::Timeout(
                "PDS device authority resolution exceeded its deadline".to_string(),
            ),
        })?
    }

    /// Invalidate cache entry for a DID (actor DID or DS DID).
    pub async fn invalidate(&self, did: &str) -> Result<(), FederationError> {
        let canonical = canonical_did(did);
        self.destination_cache.invalidate(canonical).await;
        sqlx::query("DELETE FROM did_ds_mappings WHERE actor_did = $1 OR ds_did = $1")
            .bind(&canonical)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM ds_endpoints WHERE did = $1")
            .bind(&canonical)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn cleanup_expired(&self) -> Result<u64, FederationError> {
        let now = crate::sim_hooks::current_utc();
        let mut deleted = 0u64;
        let r1 = sqlx::query("DELETE FROM did_ds_mappings WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?;
        deleted += r1.rows_affected();
        let r2 = sqlx::query("DELETE FROM ds_endpoints WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await?;
        deleted += r2.rows_affected();
        Ok(deleted)
    }

    /// Resolve and verify a coordinator's direct-request receipt public key.
    ///
    /// Fetch the coordinator's DID document and verify the exact receipt
    /// method. Foreign keys must not enter the local issuer's immutable
    /// `chat.direct_request_receipt_keys` history.
    pub async fn resolve_coordinator_receipt_key(
        &self,
        _pool: &PgPool,
        authority_did: &str,
        key_id: &str,
    ) -> Result<Vec<u8>, FederationError> {
        let doc = self.fetch_did_document(authority_did).await?;
        let methods = doc["verificationMethod"]
            .as_array()
            .ok_or(FederationError::InvalidProof)?;

        for method in methods {
            if method["id"].as_str().unwrap_or_default() != key_id {
                continue;
            }
            if method["controller"].as_str() != Some(authority_did)
                || method["type"].as_str() != Some("Multikey")
            {
                return Err(FederationError::InvalidProof);
            }
            let key_multibase = method["publicKeyMultibase"]
                .as_str()
                .ok_or(FederationError::InvalidProof)?;
            let (_, key) =
                multibase::decode(key_multibase).map_err(|_| FederationError::InvalidProof)?;
            if key.len() != 35 || key[..2] != [0x80, 0x24] {
                return Err(FederationError::InvalidProof);
            }
            let p256_key = key[2..].to_vec();
            let calculated_id = crate::chat_protocol::direct_request_transcript::direct_request_receipt_key_id_for_authority(
                authority_did,
                &p256_key,
            )
            .map_err(|_| FederationError::InvalidProof)?;
            if calculated_id != key_id {
                return Err(FederationError::InvalidProof);
            }
            return Ok(p256_key);
        }

        Err(FederationError::NotFound(format!(
            "receipt key {key_id} not found in DID doc for {authority_did}"
        )))
    }

    /// Resolve the sequencer's I13 receipt method that `key_id`, the `kid` of the
    /// receipt or authority being verified, names: a SEC1 P-256 key from its
    /// valid, contiguous published history, current or retained after rotation.
    pub async fn resolve_i13_receipt_key(
        &self,
        sequencer_did: &str,
        key_id: &str,
    ) -> Result<Vec<u8>, FederationError> {
        let doc = self.fetch_did_document(sequencer_did).await?;
        let key = super::receipt::retained_receipt_key(&doc, sequencer_did, key_id)
            .map_err(|_| FederationError::InvalidProof)?;
        Ok(key.to_encoded_point(true).as_bytes().to_vec())
    }

    /// Resolve the authoritative Delivery Service for a user from their live
    /// `blue.catbird.chat.declaration/self` record (encrypted direct requests,
    /// C33). Unlike [`Self::resolve`], this never consults the cache, the DID
    /// document `#atproto_mls` entry, the legacy profile or a default DS: an
    /// absent declaration fails closed with `Unsupported`.
    pub async fn resolve_authoritative_ds(
        &self,
        user_did: &str,
    ) -> Result<DsEndpoint, FederationError> {
        // Test-support route injection models the live declaration authority; it is
        // compiled out of production and must precede every network resolution.
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = &self.user_did_resolver {
            if let Some(result) = hook(user_did) {
                return result;
            }
        }

        let canonical_user = canonical_did(user_did).to_string();
        if self.is_self(&canonical_user) {
            return Ok(DsEndpoint {
                did: self.self_did.clone(),
                endpoint: self.self_endpoint.clone(),
                supported_cipher_suites: None,
                federation_capabilities: Some(super::local_federation_capabilities()),
            });
        }

        let pds_endpoint = match self.resolve_did_to_pds(&canonical_user).await {
            Ok(pds) => pds,
            // A DID document that could not be fetched now decides nothing.
            Err(e) if e.is_retryable() => return Err(e),
            Err(e) => {
                debug!(
                    did = %crate::crypto::redact_for_log(&canonical_user),
                    error = %e,
                    "Failed to resolve PDS for chat declaration"
                );
                return Err(FederationError::Unsupported(format!(
                    "Failed to resolve PDS endpoint from DID document: {e}"
                )));
            }
        };

        let record_url = declaration_record_url(&pds_endpoint, &canonical_user);
        let destination = self.resolve_endpoint_destination(&record_url).await?;
        let deadline = checked_outbound_deadline(&canonical_user, Duration::from_secs(10))?;
        let resp = send_hardened_resolution_request(
            &destination,
            deadline,
            &canonical_user,
            "Chat declaration HTTP error",
        )
        .await?;

        let invalid = |reason: String| FederationError::ResolutionFailed {
            did: canonical_user.clone(),
            kind: ResolutionFailureKind::InvalidDeclaration(reason),
        };
        let status = resp.status();
        let authority_did = if status.is_success() {
            let body_val: serde_json::Value = decode_resolution_json(
                resp,
                PROFILE_OR_DEVICE_MAX_BYTES,
                deadline,
                &canonical_user,
                "Invalid chat declaration JSON",
            )
            .await?;
            let root = body_val
                .as_object()
                .ok_or_else(|| invalid("Chat declaration response is not a JSON object".into()))?;
            let expected_uri =
                format!("at://{canonical_user}/{DECLARATION_COLLECTION}/{DECLARATION_RKEY}");
            let uri = root
                .get("uri")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid("Missing uri in chat declaration response".into()))?;
            if uri != expected_uri {
                return Err(invalid(format!(
                    "Chat declaration URI mismatch: expected {expected_uri}, got {uri}"
                )));
            }
            let value = root
                .get("value")
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    invalid("Missing value record in chat declaration response".into())
                })?;
            let record_type = value.get("$type").and_then(|v| v.as_str()).unwrap_or("");
            if record_type != DECLARATION_COLLECTION {
                return Err(invalid(format!(
                    "Unexpected $type in chat declaration: {record_type}"
                )));
            }
            let protocol_version = value.get("protocolVersion").and_then(|v| v.as_str());
            if !matches!(protocol_version, Some("1" | "2")) {
                return Err(FederationError::Unsupported(format!(
                    "Unsupported protocolVersion in chat declaration for {canonical_user}: {protocol_version:?}"
                )));
            }
            let delivery_service = value
                .get("deliveryService")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid("Missing deliveryService in chat declaration".into()))?;
            if !crate::chat_protocol::is_bare_did(delivery_service) {
                return Err(invalid(format!(
                    "Invalid deliveryService DID in chat declaration: {delivery_service}"
                )));
            }
            delivery_service.to_string()
        } else if status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::BAD_REQUEST
        {
            let err_val: Option<serde_json::Value> = decode_resolution_json(
                resp,
                PROFILE_OR_DEVICE_MAX_BYTES,
                deadline,
                &canonical_user,
                "Error response decode",
            )
            .await
            .ok();
            let is_not_found = err_val
                .as_ref()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()))
                .map(|e| e == "RecordNotFound" || e == "CouldNotLocateRecord")
                .unwrap_or(status == reqwest::StatusCode::NOT_FOUND);
            if is_not_found {
                debug!(
                    did = %crate::crypto::redact_for_log(&canonical_user),
                    "Chat declaration record absent on PDS; failing closed with unsupported authority"
                );
                return Err(FederationError::Unsupported(format!(
                    "Chat declaration record absent for {canonical_user}"
                )));
            }
            return Err(FederationError::ResolutionFailed {
                did: canonical_user.clone(),
                kind: ResolutionFailureKind::HttpStatus {
                    status: status.as_u16(),
                    message: format!("Chat declaration PDS returned error: {err_val:?}"),
                },
            });
        } else {
            return Err(FederationError::ResolutionFailed {
                did: canonical_user.clone(),
                kind: ResolutionFailureKind::HttpStatus {
                    status: status.as_u16(),
                    message: format!("Chat declaration PDS returned status {status}"),
                },
            });
        };

        let authority_endpoint = self.resolve_authority_ds_endpoint(&authority_did).await?;
        // Peer admission governs outbound federation, not this authority's own accounts.
        if canonical_did(&authority_endpoint.did) != canonical_did(&self.self_did) {
            super::peer_policy::enforce_outbound_peer_policy(&self.pool, &authority_endpoint.did)
                .await?;
        }
        Ok(authority_endpoint)
    }

    /// Map a delivery-service authority DID to the exact HTTPS endpoint its DID
    /// document declares as `#atproto_mls` / `AtprotoMLSDeliveryService`.
    /// Strict: no configured-default or did:web derivation fallback.
    pub async fn resolve_authority_ds_endpoint(
        &self,
        authority_did: &str,
    ) -> Result<DsEndpoint, FederationError> {
        let canonical_auth_did = canonical_did(authority_did).to_string();
        if self.is_self(&canonical_auth_did) {
            return Ok(DsEndpoint {
                did: self.self_did.clone(),
                endpoint: self.self_endpoint.clone(),
                supported_cipher_suites: None,
                federation_capabilities: Some(super::local_federation_capabilities()),
            });
        }
        let doc = self.fetch_did_document(&canonical_auth_did).await?;
        let endpoint_str = extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService"))
            .ok_or_else(|| FederationError::ResolutionFailed {
                did: canonical_auth_did.clone(),
                kind: ResolutionFailureKind::ServiceMissing(
                    "No AtprotoMLSDeliveryService service entry in authority DID document"
                        .to_string(),
                ),
            })?;
        self.validate_remote_url(endpoint_str).await?;
        Ok(DsEndpoint {
            did: canonical_auth_did,
            endpoint: endpoint_str.to_string(),
            supported_cipher_suites: None,
            federation_capabilities: None,
        })
    }

    async fn validate_remote_url(&self, url_str: &str) -> Result<(), FederationError> {
        self.resolve_endpoint_destination(url_str).await.map(|_| ())
    }
}

fn checked_outbound_deadline(
    did: &str,
    timeout: Duration,
) -> Result<tokio::time::Instant, FederationError> {
    tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| FederationError::ResolutionFailed {
            did: did.to_string(),
            kind: ResolutionFailureKind::Timeout(
                "Outbound resolution deadline overflowed".to_string(),
            ),
        })
}

async fn send_resolution_request(
    request: reqwest::RequestBuilder,
    deadline: tokio::time::Instant,
    did: &str,
    context: &str,
) -> Result<reqwest::Response, FederationError> {
    #[cfg(feature = "sim")]
    if let Some(response) = crate::sim_hooks::intercept_sim_http(&request) {
        let response = tokio::time::timeout_at(deadline, response)
            .await
            .map_err(|_| FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::Timeout(format!("{context}: deadline exceeded")),
            })?
            .map_err(|error| FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::ConnectionFailed(format!("{context}: {error}")),
            })?;
        if response.status().is_redirection() {
            return Err(FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::RedirectRejected(format!(
                    "{context}: redirect rejected (status {})",
                    response.status()
                )),
            });
        }
        return Ok(response);
    }
    let response = tokio::time::timeout_at(deadline, request.send())
        .await
        .map_err(|_| FederationError::ResolutionFailed {
            did: did.to_string(),
            kind: ResolutionFailureKind::Timeout(format!("{context}: deadline exceeded")),
        })?
        .map_err(|error| {
            if error.is_timeout() {
                FederationError::ResolutionFailed {
                    did: did.to_string(),
                    kind: ResolutionFailureKind::Timeout(format!("{context}: {error}")),
                }
            } else if error.is_connect() {
                FederationError::ResolutionFailed {
                    did: did.to_string(),
                    kind: ResolutionFailureKind::ConnectionFailed(format!("{context}: {error}")),
                }
            } else if let Some(status) = error.status() {
                FederationError::ResolutionFailed {
                    did: did.to_string(),
                    kind: ResolutionFailureKind::HttpStatus {
                        status: status.as_u16(),
                        message: format!("{context}: {error}"),
                    },
                }
            } else {
                FederationError::Http(error)
            }
        })?;

    if response.status().is_redirection() {
        return Err(FederationError::ResolutionFailed {
            did: did.to_string(),
            kind: ResolutionFailureKind::RedirectRejected(format!(
                "{context}: redirect rejected (status {})",
                response.status()
            )),
        });
    }

    Ok(response)
}

async fn decode_resolution_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: usize,
    deadline: tokio::time::Instant,
    did: &str,
    context: &str,
) -> Result<T, FederationError> {
    decode_json_bounded(response, ResponseBodyBudget::new(max_bytes, deadline))
        .await
        .map_err(|error| match error {
            crate::util::outbound_body::OutboundBodyError::DeadlineExceeded => {
                FederationError::ResolutionFailed {
                    did: did.to_string(),
                    kind: ResolutionFailureKind::Timeout(format!(
                        "{context}: response body read deadline exceeded"
                    )),
                }
            }
            crate::util::outbound_body::OutboundBodyError::ReadFailed(source) => {
                if source.is_timeout() {
                    FederationError::ResolutionFailed {
                        did: did.to_string(),
                        kind: ResolutionFailureKind::Timeout(format!(
                            "{context}: response body read timed out: {source}"
                        )),
                    }
                } else {
                    FederationError::ResolutionFailed {
                        did: did.to_string(),
                        kind: ResolutionFailureKind::ConnectionFailed(format!(
                            "{context}: response body read failed: {source}"
                        )),
                    }
                }
            }
            crate::util::outbound_body::OutboundBodyError::InvalidJson(msg) => {
                FederationError::ResolutionFailed {
                    did: did.to_string(),
                    kind: ResolutionFailureKind::InvalidPayload(format!(
                        "{context}: invalid JSON response: {msg}"
                    )),
                }
            }
            other => FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::InvalidPayload(format!(
                    "{context}: response body rejected: {other}"
                )),
            },
        })
}

fn outbound_timeout() -> Duration {
    let timeout_secs = std::env::var("OUTBOUND_TIMEOUT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(30);
    Duration::from_secs(timeout_secs)
}

async fn complete_authority_resolution_with_deadline<
    ResolvePds,
    ResolveFuture,
    Paginate,
    PaginateFuture,
    PdsEndpoint,
    Output,
    Error,
>(
    resolve_pds: ResolvePds,
    paginate: Paginate,
    deadline: tokio::time::Instant,
) -> Result<Result<Output, Error>, ()>
where
    ResolvePds: FnOnce() -> ResolveFuture,
    ResolveFuture: Future<Output = Result<PdsEndpoint, Error>>,
    Paginate: FnOnce(PdsEndpoint) -> PaginateFuture,
    PaginateFuture: Future<Output = Result<Output, Error>>,
{
    tokio::time::timeout_at(deadline, async move {
        let pds_endpoint = resolve_pds().await?;
        paginate(pds_endpoint).await
    })
    .await
    .map_err(|_| ())
}

/// Every authorized key across the PDS's device-record pages. A page fetch
/// keeps its own typed failure; a malformed, oversized or cycling listing is
/// `InvalidPayload`, and the overall deadline is a retryable `Timeout`.
async fn collect_authoritative_device_key_pages<Fetch, FetchFuture>(
    did: &str,
    mut fetch_page: Fetch,
    deadline: tokio::time::Instant,
) -> Result<Vec<Vec<u8>>, FederationError>
where
    Fetch: FnMut(Option<String>) -> FetchFuture,
    FetchFuture: Future<Output = Result<serde_json::Value, FederationError>>,
{
    let invalid = || FederationError::ResolutionFailed {
        did: did.to_string(),
        kind: ResolutionFailureKind::InvalidPayload(
            "PDS device-record pagination is invalid".to_string(),
        ),
    };
    tokio::time::timeout_at(deadline, async move {
        let mut cursor = None;
        let mut seen_cursors = HashSet::new();
        let mut record_count = 0usize;
        let mut authorized_keys = Vec::new();

        for _ in 0..MAX_AUTHORITY_PAGES {
            let body = fetch_page(cursor.clone()).await?;
            let records = body
                .get("records")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(invalid)?;
            if records.len() > AUTHORITY_PAGE_SIZE {
                return Err(invalid());
            }
            record_count = record_count
                .checked_add(records.len())
                .ok_or_else(invalid)?;
            if record_count > MAX_AUTHORITY_RECORDS {
                return Err(invalid());
            }
            authorized_keys.extend(parse_authoritative_device_keys(&body).map_err(|()| invalid())?);

            match body.get("cursor") {
                None => return Ok(authorized_keys),
                Some(value) => {
                    let next_cursor = value
                        .as_str()
                        .filter(|value| !value.is_empty())
                        .ok_or_else(invalid)?;
                    if !seen_cursors.insert(next_cursor.to_string()) {
                        return Err(invalid());
                    }
                    cursor = Some(next_cursor.to_string());
                }
            }
        }

        Err(invalid())
    })
    .await
    .map_err(|_| FederationError::ResolutionFailed {
        did: did.to_string(),
        kind: ResolutionFailureKind::Timeout(
            "PDS device authority resolution exceeded its deadline".to_string(),
        ),
    })?
}

fn parse_authoritative_device_keys(body: &serde_json::Value) -> Result<Vec<Vec<u8>>, ()> {
    use base64::Engine as _;

    let records = body
        .get("records")
        .and_then(|value| value.as_array())
        .ok_or(())?;
    records
        .iter()
        .map(|record| {
            let value = record.get("value").ok_or(())?;
            let algorithm = value
                .get("algorithm")
                .and_then(|value| value.as_str())
                .ok_or(())?;
            let created_at = value
                .get("createdAt")
                .and_then(|value| value.as_str())
                .ok_or(())?;
            chrono::DateTime::parse_from_rfc3339(created_at).map_err(|_| ())?;

            let encoded = value
                .get("mlsSignaturePublicKey")
                .and_then(|value| value.get("$bytes"))
                .and_then(|value| value.as_str())
                .ok_or(())?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
                .map_err(|_| ())?;
            match algorithm {
                "ed25519" => (decoded.len() == 32).then_some(Some(decoded)).ok_or(()),
                "p256" => matches!(decoded.len(), 33 | 65).then_some(None).ok_or(()),
                _ => Err(()),
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|keys| keys.into_iter().flatten().collect())
}

/// Extract the `serviceEndpoint` of the DID-document service whose `id` is
/// `#<fragment>` or `<did>#<fragment>` (suffix match, same semantics as the
/// pre-existing `#atproto_pds` loop). When `required_type` is `Some`, the
/// service's `type` must match exactly; a matching id with the wrong type is
/// logged and treated as not found (ADR-010 D1 rule 2).
fn extract_service<'a>(
    doc: &'a serde_json::Value,
    fragment: &str,
    required_type: Option<&str>,
) -> Option<&'a str> {
    let services = doc.get("service")?.as_array()?;
    let suffix = format!("#{fragment}");
    for svc in services {
        let svc_id = svc.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if !svc_id.ends_with(&suffix) {
            continue;
        }
        if let Some(required) = required_type {
            let svc_type = svc.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if svc_type != required {
                tracing::warn!(
                    service_id = svc_id,
                    service_type = svc_type,
                    required_type = required,
                    "DID document service entry has wrong type; treating as not found"
                );
                continue;
            }
        }
        if let Some(endpoint) = svc.get("serviceEndpoint").and_then(|v| v.as_str()) {
            return Some(endpoint);
        }
    }
    None
}

/// Derive a `did:web` DID from an HTTPS DS endpoint (ADR-010 D1 rules 4-6).
///
/// `https://ds.example.com` → `did:web:ds.example.com`;
/// `https://ds.example.com:8443` → `did:web:ds.example.com%3A8443` (did:web
/// percent-encodes the port colon). Hosts are lowercased. Endpoints with path
/// components or non-HTTPS schemes return `None` — the caller then fails
/// resolution rather than substituting an actor DID.
fn derive_ds_did_from_https_endpoint(endpoint: &str) -> Option<String> {
    let parsed = url::Url::parse(endpoint).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if !matches!(parsed.path(), "" | "/") {
        return None;
    }
    match parsed.port() {
        Some(port) => Some(format!("did:web:{host}%3A{port}")),
        None => Some(format!("did:web:{host}")),
    }
}

/// Returns `true` if an IPv4 address is non-global (private, loopback, link-local, unspecified, CGNAT, documentation, benchmarking, multicast, or reserved/broadcast).
pub fn is_non_global_ipv4(v4: &std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    // 0.0.0.0/8 (unspecified / "this host on this network", RFC 1122)
    octets[0] == 0
        // 10.0.0.0/8 (RFC 1918 private)
        || octets[0] == 10
        // 127.0.0.0/8 (loopback, RFC 1122)
        || octets[0] == 127
        // 100.64.0.0/10 (CGNAT / Shared Address Space, RFC 6598: 100.64.0.0 - 100.127.255.255)
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 169.254.0.0/16 (link-local, RFC 3927)
        || (octets[0] == 169 && octets[1] == 254)
        // 172.16.0.0/12 (RFC 1918 private: 172.16.0.0 - 172.31.255.255)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        // 192.0.0.0/24 (IETF protocol assignments, RFC 6890)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // 192.0.2.0/24 (TEST-NET-1 documentation, RFC 5737)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        // 192.88.99.0/24 (6to4 Relay Anycast deprecated, RFC 7526)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        // 192.168.0.0/16 (RFC 1918 private)
        || (octets[0] == 192 && octets[1] == 168)
        // 198.18.0.0/15 (benchmarking, RFC 2544: 198.18.0.0 - 198.19.255.255)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        // 198.51.100.0/24 (TEST-NET-2 documentation, RFC 5737)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        // 203.0.113.0/24 (TEST-NET-3 documentation, RFC 5737)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        // 224.0.0.0/4 (multicast, RFC 5771) & 240.0.0.0/4 (reserved / Class E / broadcast, RFC 1112)
        || octets[0] >= 224
}

/// Returns `true` if an IPv6 address is non-global (private, loopback, link-local, unspecified, unique local, IPv4-mapped/compatible non-global, NAT64 non-global, documentation, benchmarking, or discard).
pub fn is_non_global_ipv6(v6: &std::net::Ipv6Addr) -> bool {
    let segments = v6.segments();
    // 1. IPv4-mapped IPv6: ::ffff:0:0/96 (RFC 4291)
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_non_global_ipv4(&mapped_v4);
    }
    if let [0, 0, 0, 0, 0, 0xffff, high, low] = segments {
        let v4 =
            std::net::Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
        return is_non_global_ipv4(&v4);
    }
    // 2. IPv4-compatible IPv6 (deprecated RFC 4291): [0, 0, 0, 0, 0, 0, high, low]
    if let [0, 0, 0, 0, 0, 0, high, low] = segments {
        if high == 0 && low == 1 {
            return true; // ::1 loopback
        }
        if high == 0 && low == 0 {
            return true; // :: unspecified
        }
        let v4 =
            std::net::Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
        return is_non_global_ipv4(&v4);
    }
    // 3. NAT64 well-known prefix: 64:ff9b::/96 (RFC 6052)
    if let [0x64, 0xff9b, 0, 0, 0, 0, high, low] = segments {
        let v4 =
            std::net::Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
        return is_non_global_ipv4(&v4);
    }
    // 4. Standard IPv6 checks
    if v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || v6.is_unicast_link_local()
        || (segments[0] & 0xfe00) == 0xfc00 // Unique Local (fc00::/7)
        || (segments[0] & 0xffc0) == 0xfec0 // Site-Local (fec0::/10)
        || matches!(segments, [0x0100, 0, 0, 0, ..]) // Discard prefix (100::/64)
        || matches!(segments, [0x2001, 0x0db8, ..]) // Documentation (2001:db8::/32)
        || matches!(segments, [0x2001, 0x0002, ..]) // Benchmarking (2001:2::/48)
        || matches!(segments, [0x2002, ..])
    // 6to4 (2002::/16)
    {
        return true;
    }
    // Global unicast space must be within 2000::/3
    (segments[0] & 0xe000) != 0x2000
}

/// Returns `true` if the IP is private, loopback, link-local, or unspecified.
pub fn is_private_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_non_global_ipv4(v4),
        std::net::IpAddr::V6(v6) => is_non_global_ipv6(v6),
    }
}

fn allow_insecure_http() -> bool {
    // Compile-time gate from the encrypted-requests line: a production build
    // cannot be talked into plaintext federation by environment alone.
    cfg!(any(test, feature = "test-support"))
        && std::env::var("FEDERATION_ALLOW_INSECURE_HTTP")
            .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
            .unwrap_or(false)
}

static FEDERATION_HOST_ALLOWLIST: LazyLock<Option<Vec<String>>> = LazyLock::new(|| {
    std::env::var("FEDERATION_OUTBOUND_HOST_ALLOWLIST")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|entry| entry.trim().to_ascii_lowercase())
                .filter(|entry| !entry.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|entries| !entries.is_empty())
});

fn federation_dns_timeout() -> Duration {
    let timeout_ms = std::env::var("FEDERATION_DNS_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(3000);
    Duration::from_millis(timeout_ms)
}

fn host_is_allowlisted(host: &str, allowlist: &[String]) -> bool {
    let host_lc = host.to_ascii_lowercase();
    allowlist
        .iter()
        .any(|allowed| host_lc == *allowed || host_lc.ends_with(&format!(".{allowed}")))
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
struct TestFixtureHosts {
    hosts: Vec<String>,
    port: u16,
}

#[cfg(any(test, feature = "test-support"))]
static TEST_FIXTURE_HOSTS: OnceLock<TestFixtureHosts> = OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
pub fn install_test_fixture_host_resolver(hosts: &[String], port: u16) -> Result<(), String> {
    TEST_FIXTURE_HOSTS
        .set(TestFixtureHosts {
            hosts: hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
            port,
        })
        .map_err(|_| "test fixture host resolver already installed".to_string())
}

/// True only in test/test-support builds for an explicitly installed fixture
/// host (HTTPS DID fixture, relationship transport, `REQUEST_FIXTURE_DID_HOSTS`)
/// or for loopback HTTP when insecure HTTP was explicitly enabled.
pub(crate) fn is_explicit_debug_fixture(host: &str, port: u16, is_http: bool) -> bool {
    #[cfg(not(any(test, feature = "test-support")))]
    {
        let _ = (host, port, is_http);
        false
    }
    #[cfg(any(test, feature = "test-support"))]
    {
        let host_lc = host.to_ascii_lowercase();
        if crate::auth::is_test_fixture_host(host) {
            return true;
        }
        if let Some(fixture) = TEST_FIXTURE_HOSTS.get() {
            if fixture.port == port
                && fixture
                    .hosts
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&host_lc))
            {
                return true;
            }
        }
        if let Ok(fixture_hosts_raw) = std::env::var("REQUEST_FIXTURE_DID_HOSTS") {
            let fixture_port = std::env::var("REQUEST_FIXTURE_DID_PORT")
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(443);
            if port == fixture_port
                && fixture_hosts_raw
                    .split(',')
                    .any(|allowed| allowed.trim().eq_ignore_ascii_case(&host_lc))
            {
                return true;
            }
        }
        is_http
            && allow_insecure_http()
            && (host_lc == "localhost"
                || host_lc == "127.0.0.1"
                || host_lc == "::1"
                || host_lc == "[::1]"
                || host_lc.ends_with(".localhost"))
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedRemoteDestination {
    pub url: url::Url,
    pub host: String,
    pub addrs: Vec<std::net::SocketAddr>,
}

/// Validate a DS endpoint URL for SSRF protection with optional injected allowlist.
pub(crate) fn validate_endpoint_url_with_allowlist(
    url_str: &str,
    allow_http: bool,
    allowlist: Option<&[String]>,
) -> Result<url::Url, FederationError> {
    let is_app_env_test = std::env::var("APP_ENV")
        .map(|v| v.eq_ignore_ascii_case("test"))
        .unwrap_or(false);
    validate_endpoint_url_with_custom_policy(url_str, allow_http, allowlist, is_app_env_test)
}

pub fn classify_dns_io_error(e: &std::io::Error, host: &str) -> ResolutionFailureKind {
    match e.kind() {
        std::io::ErrorKind::TimedOut => {
            ResolutionFailureKind::DnsTimeout(format!("DNS lookup timed out for host {host}: {e}"))
        }
        std::io::ErrorKind::NotFound => {
            ResolutionFailureKind::DnsNxdomain(format!("Host {host} not found (NXDOMAIN): {e}"))
        }
        std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::NotConnected
        | std::io::ErrorKind::BrokenPipe => ResolutionFailureKind::ConnectionFailed(format!(
            "Connection error resolving host {host}: {e}"
        )),
        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock => {
            ResolutionFailureKind::DnsTemporary(format!(
                "Temporary DNS failure resolving host {host}: {e}"
            ))
        }
        _ => {
            let msg = e.to_string().to_ascii_lowercase();
            if msg.contains("temporary")
                || msg.contains("eai_again")
                || msg.contains("try again")
                || msg.contains("servfail")
            {
                ResolutionFailureKind::DnsTemporary(format!(
                    "Temporary failure in name resolution for {host}: {e}"
                ))
            } else if msg.contains("not found")
                || msg.contains("no such host")
                || msg.contains("nxdomain")
                || msg.contains("eai_noname")
                || msg.contains("eai_nodata")
                || msg.contains("unknown host")
                || msg.contains("does not exist")
                || msg.contains("no address associated")
            {
                ResolutionFailureKind::DnsNxdomain(format!("Host {host} not found (NXDOMAIN): {e}"))
            } else {
                ResolutionFailureKind::DnsTemporary(format!("Failed to resolve host {host}: {e}"))
            }
        }
    }
}

pub(crate) fn validate_endpoint_url_with_custom_policy(
    url_str: &str,
    allow_http: bool,
    allowlist: Option<&[String]>,
    is_app_env_test: bool,
) -> Result<url::Url, FederationError> {
    let parsed = url::Url::parse(url_str).map_err(|e| FederationError::ResolutionFailed {
        did: String::new(),
        kind: ResolutionFailureKind::InvalidUrl(format!("Invalid URL: {e}")),
    })?;

    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && allow_http) {
        return Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::SsrfBlocked(if parsed.scheme() == "http" {
                "HTTP federation endpoint rejected; set FEDERATION_ALLOW_INSECURE_HTTP=true only in trusted development"
                    .to_string()
            } else {
                format!("URL scheme must be https, got {}", parsed.scheme())
            }),
        });
    }

    if let Some(host) = parsed.host_str() {
        let host_lc = host.to_ascii_lowercase();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "http" { 80 } else { 443 });
        let is_fixture = is_explicit_debug_fixture(host, port, parsed.scheme() == "http");

        // 1. Hostname allowlist check if configured
        let effective_allowlist = allowlist.or_else(|| FEDERATION_HOST_ALLOWLIST.as_deref());
        if let Some(allowed) = effective_allowlist {
            if !host_is_allowlisted(host, allowed) && !is_fixture {
                return Err(FederationError::ResolutionFailed {
                    did: String::new(),
                    kind: ResolutionFailureKind::AllowlistBlocked(format!(
                        "Host {host} is not in FEDERATION_OUTBOUND_HOST_ALLOWLIST"
                    )),
                });
            }
        }

        let blocked = ["localhost", "127.0.0.1", "0.0.0.0", "::1"];
        if blocked.contains(&host_lc.as_str()) || host_lc.ends_with(".localhost") {
            if !(is_app_env_test && allow_http) && !is_fixture {
                return Err(FederationError::ResolutionFailed {
                    did: String::new(),
                    kind: ResolutionFailureKind::SsrfBlocked(format!(
                        "Blocked private address: {host}"
                    )),
                });
            }
        }

        // IPv6 hosts are returned by `host_str()` as bracketed strings (e.g. `[::1]`)
        let typed_ip: Option<std::net::IpAddr> = match parsed.host() {
            Some(url::Host::Ipv4(v4)) => Some(std::net::IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => Some(std::net::IpAddr::V6(v6)),
            _ => host.parse::<std::net::IpAddr>().ok(),
        };
        if let Some(ip) = typed_ip {
            if is_private_ip(&ip) && !(is_app_env_test && allow_http) && !is_fixture {
                return Err(FederationError::ResolutionFailed {
                    did: String::new(),
                    kind: ResolutionFailureKind::SsrfBlocked(format!(
                        "Blocked non-global IP: {ip}"
                    )),
                });
            }
        }
    }

    Ok(parsed)
}

pub(crate) fn validate_endpoint_url_with_policy(
    url_str: &str,
    allow_http: bool,
) -> Result<url::Url, FederationError> {
    validate_endpoint_url_with_allowlist(url_str, allow_http, None)
}

pub(crate) fn validate_endpoint_url(url_str: &str) -> Result<url::Url, FederationError> {
    validate_endpoint_url_with_allowlist(url_str, allow_insecure_http(), None)
}

pub(crate) async fn validate_and_resolve_destination(
    url_str: &str,
    allowlist: Option<&[String]>,
) -> Result<ValidatedRemoteDestination, FederationError> {
    let allow_http = allow_insecure_http();
    let is_app_env_test = std::env::var("APP_ENV")
        .map(|v| v.eq_ignore_ascii_case("test"))
        .unwrap_or(false);
    validate_and_resolve_destination_with_policy(url_str, allow_http, allowlist, is_app_env_test)
        .await
}

pub(crate) async fn validate_and_resolve_destination_with_policy(
    url_str: &str,
    allow_http: bool,
    allowlist: Option<&[String]>,
    is_app_env_test: bool,
) -> Result<ValidatedRemoteDestination, FederationError> {
    let parsed =
        validate_endpoint_url_with_custom_policy(url_str, allow_http, allowlist, is_app_env_test)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidUrl("URL host is missing".to_string()),
        })?
        .to_string();

    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "http" { 80 } else { 443 });
    let is_fixture = is_explicit_debug_fixture(&host, port, parsed.scheme() == "http");

    // Hostname allowlist check
    let effective_allowlist = allowlist.or_else(|| FEDERATION_HOST_ALLOWLIST.as_deref());
    if let Some(allowed) = effective_allowlist {
        if !host_is_allowlisted(&host, allowed) && !is_fixture {
            return Err(FederationError::ResolutionFailed {
                did: String::new(),
                kind: ResolutionFailureKind::AllowlistBlocked(format!(
                    "Host {host} is not in FEDERATION_OUTBOUND_HOST_ALLOWLIST"
                )),
            });
        }
    }

    let typed_ip: Option<std::net::IpAddr> = match parsed.host() {
        Some(url::Host::Ipv4(v4)) => Some(std::net::IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => Some(std::net::IpAddr::V6(v6)),
        _ => host.parse::<std::net::IpAddr>().ok(),
    };
    if let Some(ip) = typed_ip {
        if is_private_ip(&ip) && !(is_app_env_test && allow_http) && !is_fixture {
            return Err(FederationError::ResolutionFailed {
                did: String::new(),
                kind: ResolutionFailureKind::SsrfBlocked(format!("Blocked non-global IP: {ip}")),
            });
        }
        let sock_addr = std::net::SocketAddr::new(ip, port);
        return Ok(ValidatedRemoteDestination {
            url: parsed,
            host,
            addrs: vec![sock_addr],
        });
    }

    // Named fixture hosts (custom-CA HTTPS DID fixtures) are served on loopback.
    #[cfg(any(test, feature = "test-support"))]
    if is_fixture {
        let loopback =
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
        return Ok(ValidatedRemoteDestination {
            url: parsed,
            host,
            addrs: vec![loopback],
        });
    }

    let mut addrs: Vec<std::net::SocketAddr> = {
        #[cfg(feature = "sim")]
        if let Some(result) = crate::sim_hooks::intercept_sim_dns(&host) {
            result
                .map_err(|reason| FederationError::ResolutionFailed {
                    did: String::new(),
                    kind: ResolutionFailureKind::DnsTemporary(format!(
                        "DNS lookup failed for host {host}: {reason}"
                    )),
                })?
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, port))
                .collect()
        } else {
            resolve_system_destination_addrs(&host, port).await?
        }
        #[cfg(not(feature = "sim"))]
        {
            resolve_system_destination_addrs(&host, port).await?
        }
    };
    addrs.sort_unstable();
    addrs.dedup();

    if addrs.is_empty() {
        return Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::DnsNxdomain(format!(
                "Host {host} did not resolve to any address"
            )),
        });
    }

    // Reject mixed/private: ALL addresses must be public
    for addr in &addrs {
        if is_private_ip(&addr.ip()) && !(is_app_env_test && allow_http) && !is_fixture {
            return Err(FederationError::ResolutionFailed {
                did: String::new(),
                kind: ResolutionFailureKind::SsrfBlocked(format!(
                    "Host {host} resolved to blocked IP {}",
                    addr.ip()
                )),
            });
        }
    }

    Ok(ValidatedRemoteDestination {
        url: parsed,
        host,
        addrs,
    })
}

async fn resolve_system_destination_addrs(
    host: &str,
    port: u16,
) -> Result<Vec<std::net::SocketAddr>, FederationError> {
    match tokio::time::timeout(
        federation_dns_timeout(),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        Ok(Ok(addrs)) => Ok(addrs.collect()),
        Ok(Err(error)) => Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: classify_dns_io_error(&error, host),
        }),
        Err(_) => Err(FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::DnsTimeout(format!(
                "DNS lookup timed out for host {host}"
            )),
        }),
    }
}

pub(crate) async fn validate_resolved_host_is_public(
    parsed: &url::Url,
) -> Result<(), FederationError> {
    validate_and_resolve_destination(parsed.as_str(), None)
        .await
        .map(|_| ())
}

pub(crate) async fn send_hardened_resolution_request(
    destination: &ValidatedRemoteDestination,
    deadline: tokio::time::Instant,
    did: &str,
    context: &str,
) -> Result<reqwest::Response, FederationError> {
    let port =
        destination
            .url
            .port_or_known_default()
            .unwrap_or(if destination.url.scheme() == "http" {
                80
            } else {
                443
            });
    let client =
        if is_explicit_debug_fixture(&destination.host, port, destination.url.scheme() == "http") {
            build_pinned_client(
                &destination.host,
                &destination.addrs,
                Duration::from_secs(5),
                Duration::from_secs(30),
            )
            .map_err(|e| FederationError::ResolutionFailed {
                did: did.to_string(),
                kind: ResolutionFailureKind::InvalidConfiguration(format!(
                    "{context}: fixture client build failed: {e}"
                )),
            })?
        } else {
            static RESOLUTION_PINNED_POOL: LazyLock<
                moka::future::Cache<(String, Vec<SocketAddr>), reqwest::Client>,
            > = LazyLock::new(|| {
                moka::future::Cache::builder()
                    .eviction_policy(moka::policy::EvictionPolicy::lru())
                    .max_capacity(pinned_client_cache_max_capacity())
                    .time_to_live(pinned_client_cache_ttl())
                    .build()
            });
            let pool_key = (destination.host.clone(), destination.addrs.clone());
            RESOLUTION_PINNED_POOL
                .try_get_with(pool_key, async {
                    reqwest::Client::builder()
                        .user_agent("catbird-mls-ds/1.0")
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .resolve_to_addrs(&destination.host, &destination.addrs)
                        .build()
                        .map_err(|e| format!("{context}: client build failed: {e}"))
                })
                .await
                .map_err(|msg| FederationError::ResolutionFailed {
                    did: did.to_string(),
                    kind: ResolutionFailureKind::InvalidConfiguration(msg.to_string()),
                })?
        };

    send_resolution_request(client.get(destination.url.clone()), deadline, did, context).await
}

/// Validate `url` and resolve it to the socket addresses a client MUST be
/// pinned to (DNS-rebinding closure). Thin adapter over
/// [`validate_and_resolve_destination`] for the encrypted-requests callers.
pub(crate) async fn resolve_and_pin_destination(
    url: &url::Url,
) -> Result<(String, Vec<SocketAddr>), FederationError> {
    let destination = validate_and_resolve_destination(url.as_str(), None).await?;
    Ok((destination.host, destination.addrs))
}

type PinnedClientKey = (String, Vec<SocketAddr>, Duration, Duration);

pub(crate) struct PinnedClientCache {
    cache: moka::future::Cache<PinnedClientKey, reqwest::Client>,
    #[cfg(test)]
    builds_by_host: dashmap::DashMap<String, u64>,
    #[cfg(any(test, feature = "test-support"))]
    build_count: std::sync::atomic::AtomicU64,
}

impl PinnedClientCache {
    pub(crate) fn new(max_capacity: u64, ttl: Duration) -> Self {
        Self {
            cache: moka::future::Cache::builder()
                .eviction_policy(moka::policy::EvictionPolicy::lru())
                .max_capacity(max_capacity)
                .time_to_live(ttl)
                .build(),
            #[cfg(any(test, feature = "test-support"))]
            build_count: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            builds_by_host: dashmap::DashMap::new(),
        }
    }

    pub(crate) async fn get_or_build(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<reqwest::Client, FederationError> {
        let key = (
            host.to_string(),
            addrs.to_vec(),
            connect_timeout,
            request_timeout,
        );
        let host_owned = host.to_string();
        let addrs_owned = addrs.to_vec();
        self.cache
            .try_get_with(key, async move {
                #[cfg(any(test, feature = "test-support"))]
                self.build_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                #[cfg(test)]
                {
                    *self.builds_by_host.entry(host_owned.clone()).or_default() += 1;
                }
                build_pinned_client(&host_owned, &addrs_owned, connect_timeout, request_timeout)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|msg| FederationError::ResolutionFailed {
                did: String::new(),
                kind: ResolutionFailureKind::InvalidConfiguration(msg.to_string()),
            })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn build_count(&self) -> u64 {
        self.build_count.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn run_pending_tasks(&self) {
        self.cache.run_pending_tasks().await;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn invalidate_all(&self) {
        self.cache.invalidate_all();
    }
}

static PINNED_CLIENT_POOL: LazyLock<PinnedClientCache> = LazyLock::new(|| {
    PinnedClientCache::new(
        pinned_client_cache_max_capacity(),
        pinned_client_cache_ttl(),
    )
});

// Concurrent tests use the shared pool. Count builds only for the unique
// host assigned to each request fixture.
#[cfg(test)]
pub(crate) fn pinned_client_pool_build_count(host: &str) -> u64 {
    PINNED_CLIENT_POOL
        .builds_by_host
        .get(host)
        .map_or(0, |count| *count)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn clear_pinned_client_pool_for_test() {
    PINNED_CLIENT_POOL.invalidate_all();
    PINNED_CLIENT_POOL.run_pending_tasks().await;
}

pub(crate) async fn get_or_build_pinned_client(
    host: &str,
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, FederationError> {
    #[cfg(feature = "test-support")]
    if let Some(transport) =
        crate::chat_protocol::relationship_policy::installed_test_https_relationship_transport()
    {
        return Ok(transport.client);
    }
    #[cfg(feature = "test-support")]
    if let Some(client) = crate::auth::test_fixture_http_client() {
        return Ok(client);
    }
    #[cfg(any(test, feature = "test-support"))]
    if std::env::var_os("REQUEST_FIXTURE_DID_CA_PEM").is_some() {
        return build_pinned_client(host, addrs, connect_timeout, request_timeout);
    }

    PINNED_CLIENT_POOL
        .get_or_build(host, addrs, connect_timeout, request_timeout)
        .await
}

pub(crate) fn build_pinned_client(
    host: &str,
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, FederationError> {
    #[cfg(feature = "test-support")]
    if let Some(transport) =
        crate::chat_protocol::relationship_policy::installed_test_https_relationship_transport()
    {
        return Ok(transport.client);
    }
    #[cfg(feature = "test-support")]
    if let Some(client) = crate::auth::test_fixture_http_client() {
        return Ok(client);
    }

    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(10)
        .user_agent("catbird-mls-ds/1.0");
    if !addrs.is_empty() {
        builder = builder.resolve_to_addrs(host, addrs);
    }

    #[cfg(any(test, feature = "test-support"))]
    if let Ok(ca_path) = std::env::var("REQUEST_FIXTURE_DID_CA_PEM") {
        if let Ok(ca_bytes) = std::fs::read(&ca_path) {
            if let Ok(cert) = reqwest::Certificate::from_pem(&ca_bytes) {
                builder = builder.tls_certs_only([cert]);
            }
        }
    }

    builder
        .build()
        .map_err(|e| FederationError::ResolutionFailed {
            did: String::new(),
            kind: ResolutionFailureKind::InvalidConfiguration(format!(
                "Failed to build pinned HTTP client for {host}: {e}"
            )),
        })
}

/// HTTP client for canonical relay resolution: redirects disabled, honoring
/// installed HTTPS test fixtures in test-support builds only.
pub fn build_resolver_http_client() -> reqwest::Client {
    #[cfg(feature = "test-support")]
    if let Some(transport) =
        crate::chat_protocol::relationship_policy::installed_test_https_relationship_transport()
    {
        return transport.client;
    }
    #[cfg(feature = "test-support")]
    if let Some(client) = crate::auth::test_fixture_http_client() {
        return client;
    }

    #[cfg(any(test, feature = "test-support"))]
    if let (Ok(hosts), Ok(port_str), Ok(ca_path)) = (
        std::env::var("REQUEST_FIXTURE_DID_HOSTS"),
        std::env::var("REQUEST_FIXTURE_DID_PORT"),
        std::env::var("REQUEST_FIXTURE_DID_CA_PEM"),
    ) {
        if let (Ok(port), Ok(ca_pem)) = (port_str.parse::<u16>(), std::fs::read(&ca_path)) {
            if let Ok(cert) = reqwest::Certificate::from_pem(&ca_pem) {
                let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                let mut builder = reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .pool_max_idle_per_host(10)
                    .user_agent("catbird-mls-ds/1.0")
                    .tls_certs_only([cert]);
                for host in hosts.split(',').map(str::trim).filter(|h| !h.is_empty()) {
                    builder = builder.resolve(host, loopback);
                }
                return builder
                    .build()
                    .expect("failed to build fixture federation resolver HTTP client");
            }
        }
    }

    static RESOLVER_HTTP_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    RESOLVER_HTTP_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .pool_max_idle_per_host(10)
                .user_agent("catbird-mls-ds/1.0")
                .build()
                .expect("failed to build federation resolver HTTP client")
        })
        .clone()
}

#[cfg(test)]
mod tests {
    mod fresh_db {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/test_support/fresh_db.rs"
        ));
    }
    use super::*;
    use base64::Engine as _;

    #[test]
    fn repository_key_uses_requested_did_and_handles_legacy_document_shapes() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;

        let did = "did:web:peer.example";
        let key = p256::SecretKey::from_slice(&[3; 32]).unwrap().public_key();
        let point = key.to_encoded_point(true);
        let multikey = [0x80, 0x24]
            .into_iter()
            .chain(point.as_bytes().iter().copied())
            .collect::<Vec<_>>();
        let mut document = serde_json::json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": did,
            "service": [{"id":"#other", "type":"OtherService", "serviceEndpoint":{"url":"https://peer.example"}}],
            "verificationMethod": [{"id":"#atproto","type":"Multikey","publicKeyMultibase":multibase::encode(multibase::Base::Base58Btc, multikey)}]
        });
        let resolved = DsResolver::atproto_key_from_document(did, &document)
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved.public_key().unwrap().compressed_representation(),
            point.as_bytes()
        );
        assert!(
            DsResolver::atproto_key_from_document("did:web:elsewhere.example", &document).is_err()
        );
        document["verificationMethod"][0]["id"] = "did:web:elsewhere.example#atproto".into();
        assert!(DsResolver::atproto_key_from_document(did, &document)
            .unwrap()
            .is_none());
    }

    async fn response_from_raw(raw: Vec<u8>) -> reqwest::Response {
        use tokio::io::AsyncReadExt as _;
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept test request");
            let mut request = [0u8; 1024];
            let bytes_read = stream.read(&mut request).await.expect("read test request");
            assert!(bytes_read > 0, "test client sent a request");
            stream.write_all(&raw).await.expect("write test response");
        });

        reqwest::Client::new()
            .get(format!("http://{address}/"))
            .send()
            .await
            .expect("receive test response")
    }

    async fn declared_response(length: usize) -> reqwest::Response {
        response_from_raw(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        )
        .await
    }

    async fn chunked_response(body: &[u8]) -> reqwest::Response {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response.extend_from_slice(b"\r\n0\r\n\r\n");
        response_from_raw(response).await
    }

    async fn delayed_body_response(delay: Duration) -> reqwest::Response {
        use tokio::io::AsyncReadExt as _;
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept test request");
            let mut request = [0u8; 1024];
            let bytes_read = stream.read(&mut request).await.expect("read test request");
            assert!(bytes_read > 0, "test client sent a request");
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write test headers");
            tokio::time::sleep(delay).await;
            let _ = stream.write_all(b"{}").await;
        });

        reqwest::Client::new()
            .get(format!("http://{address}/"))
            .send()
            .await
            .expect("receive test response headers")
    }

    #[tokio::test]
    async fn resolver_json_rejects_declared_did_body_over_limit() {
        let response = declared_response(DID_DOCUMENT_MAX_BYTES + 1).await;
        let result: Result<serde_json::Value, _> = decode_resolution_json(
            response,
            DID_DOCUMENT_MAX_BYTES,
            tokio::time::Instant::now() + Duration::from_secs(30),
            "did:plc:test",
            "Invalid DID document JSON",
        )
        .await;

        let error = result.expect_err("oversized DID document must fail");
        assert!(error.to_string().contains("exceeding limit"));
    }

    #[tokio::test]
    async fn resolver_json_preserves_valid_bounded_response() {
        let response = response_from_raw(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                .to_vec(),
        )
        .await;
        let value: serde_json::Value = decode_resolution_json(
            response,
            DID_DOCUMENT_MAX_BYTES,
            tokio::time::Instant::now() + Duration::from_secs(30),
            "did:plc:test",
            "Invalid DID document JSON",
        )
        .await
        .expect("valid bounded JSON remains accepted");

        assert_eq!(value, serde_json::json!({}));
    }

    #[tokio::test]
    async fn resolver_json_rejects_chunked_did_body_over_limit_before_json() {
        let response = chunked_response(&vec![b'x'; DID_DOCUMENT_MAX_BYTES + 1]).await;
        let result: Result<serde_json::Value, _> = decode_resolution_json(
            response,
            DID_DOCUMENT_MAX_BYTES,
            tokio::time::Instant::now() + Duration::from_secs(30),
            "did:plc:test",
            "Invalid DID document JSON",
        )
        .await;

        let error = result.expect_err("oversized chunked DID document must fail");
        assert!(
            error.to_string().contains("exceeding limit"),
            "unexpected error: {error}"
        );
    }

    #[tokio::test]
    async fn resolver_json_rejects_profile_and_device_bodies_over_limit() {
        for context in ["Invalid profile JSON", "Invalid device-page JSON"] {
            let response = declared_response(PROFILE_OR_DEVICE_MAX_BYTES + 1).await;
            let result: Result<serde_json::Value, _> = decode_resolution_json(
                response,
                PROFILE_OR_DEVICE_MAX_BYTES,
                tokio::time::Instant::now() + Duration::from_secs(30),
                "did:plc:test",
                context,
            )
            .await;

            let error = result.expect_err("oversized profile/device body must fail");
            assert!(error.to_string().contains("exceeding limit"));
        }
    }

    #[tokio::test]
    async fn resolver_json_body_cannot_reset_presend_deadline() {
        let response = delayed_body_response(Duration::from_millis(50)).await;
        let result: Result<serde_json::Value, _> = decode_resolution_json(
            response,
            DID_DOCUMENT_MAX_BYTES,
            tokio::time::Instant::now() + Duration::from_millis(5),
            "did:plc:test",
            "Invalid DID document JSON",
        )
        .await;

        let error = result.expect_err("slow body must not reset the request deadline");
        assert!(error.to_string().contains("deadline exceeded"));
    }

    #[tokio::test]
    async fn resolver_request_headers_cannot_outlive_presend_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept test request");
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let result = send_resolution_request(
            reqwest::Client::new().get(format!("http://{address}/")),
            tokio::time::Instant::now() + Duration::from_millis(5),
            "did:plc:test",
            "DID resolution HTTP error",
        )
        .await;

        let error = result.expect_err("slow headers must not reset the request deadline");
        assert!(error.to_string().contains("deadline exceeded"));
    }

    #[test]
    fn resolver_deadline_rejects_overflow() {
        assert!(checked_outbound_deadline("did:plc:test", Duration::MAX).is_err());
    }

    fn authoritative_record(key: &[u8]) -> serde_json::Value {
        serde_json::json!({
            "value": {
                "mlsSignaturePublicKey": {
                    "$bytes": base64::engine::general_purpose::STANDARD.encode(key)
                },
                "algorithm": "ed25519",
                "createdAt": "2026-07-15T12:00:00Z"
            }
        })
    }

    #[test]
    fn authoritative_device_keys_accept_complete_ed25519_record() {
        let body = serde_json::json!({"records": [authoritative_record(&[0x41; 32])]});
        assert_eq!(
            parse_authoritative_device_keys(&body),
            Ok(vec![vec![0x41; 32]])
        );
    }

    #[test]
    fn authoritative_device_keys_skip_valid_p256_record_in_mixed_set() {
        let p256 = serde_json::json!({
            "value": {
                "mlsSignaturePublicKey": {
                    "$bytes": base64::engine::general_purpose::STANDARD.encode([0x04; 65])
                },
                "algorithm": "p256",
                "createdAt": "2026-07-15T12:00:00Z"
            }
        });
        let body = serde_json::json!({
            "records": [p256, authoritative_record(&[0x41; 32])]
        });
        assert_eq!(
            parse_authoritative_device_keys(&body),
            Ok(vec![vec![0x41; 32]])
        );
    }

    #[test]
    fn authoritative_device_keys_return_empty_for_p256_only_set() {
        let body = serde_json::json!({
            "records": [{
                "value": {
                    "mlsSignaturePublicKey": {
                        "$bytes": base64::engine::general_purpose::STANDARD.encode([0x04; 65])
                    },
                    "algorithm": "p256",
                    "createdAt": "2026-07-15T12:00:00Z"
                }
            }]
        });
        assert_eq!(parse_authoritative_device_keys(&body), Ok(Vec::new()));
    }

    /// A malformed, oversized or cycling device listing is a refusal.
    fn assert_invalid_listing(result: Result<Vec<Vec<u8>>, FederationError>) {
        assert!(
            matches!(
                &result,
                Err(FederationError::ResolutionFailed {
                    kind: ResolutionFailureKind::InvalidPayload(_),
                    ..
                })
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn authoritative_pagination_retains_ed25519_key_from_second_page() {
        let requested_cursors = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let cursors = requested_cursors.clone();
        let keys = collect_authoritative_device_key_pages(
            "did:plc:test",
            move |cursor| {
                cursors.lock().expect("cursor lock").push(cursor.clone());
                std::future::ready(match cursor.as_deref() {
                    None => Ok(serde_json::json!({
                        "records": [{
                            "value": {
                                "mlsSignaturePublicKey": {
                                    "$bytes": base64::engine::general_purpose::STANDARD.encode([0x04; 65])
                                },
                                "algorithm": "p256",
                                "createdAt": "2026-07-15T12:00:00Z"
                            }
                        }],
                        "cursor": "page-2"
                    })),
                    Some("page-2") => Ok(serde_json::json!({
                        "records": [authoritative_record(&[0x42; 32])]
                    })),
                    _ => Err(FederationError::NotFound("unexpected cursor".into())),
                })
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;

        assert_eq!(keys.expect("both pages are valid"), vec![vec![0x42; 32]]);
        assert_eq!(
            *requested_cursors.lock().expect("cursor lock"),
            vec![None, Some("page-2".to_string())]
        );
    }

    /// A page the PDS could not serve now keeps its retryable kind; a page it
    /// refuses (404) stays permanent.
    #[tokio::test]
    async fn authoritative_pagination_keeps_a_page_outage_retryable() {
        for (kind, retryable) in [
            (
                ResolutionFailureKind::HttpStatus {
                    status: 503,
                    message: "PDS unavailable".into(),
                },
                true,
            ),
            (
                ResolutionFailureKind::HttpStatus {
                    status: 429,
                    message: "PDS rate limited".into(),
                },
                true,
            ),
            (
                ResolutionFailureKind::ConnectionFailed("PDS unreachable".into()),
                true,
            ),
            (
                ResolutionFailureKind::DnsTemporary("PDS host SERVFAIL".into()),
                true,
            ),
            (
                ResolutionFailureKind::HttpStatus {
                    status: 404,
                    message: "repo not found".into(),
                },
                false,
            ),
        ] {
            let result = collect_authoritative_device_key_pages(
                "did:plc:test",
                |_| {
                    std::future::ready(Err::<serde_json::Value, _>(
                        FederationError::ResolutionFailed {
                            did: "did:plc:test".into(),
                            kind: kind.clone(),
                        },
                    ))
                },
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await;
            assert_eq!(
                result.expect_err("the page failed").is_retryable(),
                retryable,
                "{kind:?}"
            );
        }
    }

    #[tokio::test]
    async fn authoritative_pagination_rejects_non_progressing_cursor() {
        let result = collect_authoritative_device_key_pages(
            "did:plc:test",
            |_| {
                std::future::ready(Ok(serde_json::json!({
                    "records": [],
                    "cursor": "loop"
                })))
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert_invalid_listing(result);
    }

    #[tokio::test]
    async fn authoritative_pagination_rejects_repeated_cursor_cycle() {
        let result = collect_authoritative_device_key_pages(
            "did:plc:test",
            |cursor| {
                std::future::ready(Ok(serde_json::json!({
                    "records": [],
                    "cursor": match cursor.as_deref() {
                        None => "page-1",
                        Some("page-1") => "page-2",
                        _ => "page-1",
                    }
                })))
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert_invalid_listing(result);
    }

    #[tokio::test]
    async fn authoritative_pagination_rejects_page_limit_overflow() {
        let page_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = page_counter.clone();
        let page_limit = collect_authoritative_device_key_pages(
            "did:plc:test",
            move |_| {
                let page = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::ready(Ok(serde_json::json!({
                    "records": [],
                    "cursor": format!("page-{}", page + 1)
                })))
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert_invalid_listing(page_limit);
    }

    #[tokio::test]
    async fn authoritative_pagination_rejects_record_limit_overflow() {
        let records = vec![authoritative_record(&[0x41; 32]); MAX_AUTHORITY_RECORDS + 1];
        let record_limit = collect_authoritative_device_key_pages(
            "did:plc:test",
            move |_| {
                let records = records.clone();
                std::future::ready(Ok(serde_json::json!({
                    "records": records
                })))
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert_invalid_listing(record_limit);
    }

    #[tokio::test]
    async fn authoritative_pagination_rejects_101_records_in_one_page() {
        let records = vec![authoritative_record(&[0x41; 32]); AUTHORITY_PAGE_SIZE + 1];
        let result = collect_authoritative_device_key_pages(
            "did:plc:test",
            move |_| {
                let records = records.clone();
                std::future::ready(Ok(serde_json::json!({ "records": records })))
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;

        assert_invalid_listing(result);
    }

    #[tokio::test]
    async fn authoritative_pagination_accepts_ten_pages_of_100_records() {
        let page_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = page_counter.clone();
        let records = vec![authoritative_record(&[0x41; 32]); AUTHORITY_PAGE_SIZE];
        let result = collect_authoritative_device_key_pages(
            "did:plc:test",
            move |_| {
                let page = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let cursor = (page + 1 < MAX_AUTHORITY_PAGES).then(|| format!("page-{}", page + 1));
                let records = records.clone();
                let mut body = serde_json::json!({ "records": records });
                if let Some(cursor) = cursor {
                    body["cursor"] = serde_json::Value::String(cursor);
                }
                std::future::ready(Ok(body))
            },
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await;

        assert_eq!(
            result.expect("ten full pages remain valid").len(),
            MAX_AUTHORITY_RECORDS
        );
        assert_eq!(
            page_counter.load(std::sync::atomic::Ordering::SeqCst),
            MAX_AUTHORITY_PAGES
        );
    }

    #[tokio::test]
    async fn authoritative_pagination_enforces_overall_deadline() {
        let result = collect_authoritative_device_key_pages(
            "did:plc:test",
            |_| std::future::pending::<Result<serde_json::Value, FederationError>>(),
            tokio::time::Instant::now() + Duration::from_millis(1),
        )
        .await;
        assert!(
            matches!(
                &result,
                Err(FederationError::ResolutionFailed {
                    kind: ResolutionFailureKind::Timeout(_),
                    ..
                })
            ),
            "a PDS too slow to answer decided nothing: {result:?}"
        );
    }
    #[tokio::test]
    async fn authorized_device_pagination_revalidates_every_page_destination() {
        std::env::set_var("FEDERATION_ALLOW_INSECURE_HTTP", "true");
        std::env::set_var("APP_ENV", "test");
        use axum::extract::Query;
        use axum::response::{IntoResponse, Json};
        use axum::routing::get;
        use axum::Router;
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let forbidden_hits = Arc::new(AtomicUsize::new(0));
        let forbidden_hits_cb = forbidden_hits.clone();
        let pds_page2_hits = Arc::new(AtomicUsize::new(0));
        let pds_page2_hits_cb = pds_page2_hits.clone();

        let page1_validated = Arc::new(AtomicBool::new(false));
        let page1_validated_cb = page1_validated.clone();
        let page2_validated = Arc::new(AtomicBool::new(false));
        let page2_validated_cb = page2_validated.clone();

        let forbidden_router = Router::new().route(
            "/xrpc/com.atproto.repo.listRecords",
            get(move || {
                let hits = forbidden_hits_cb.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "records": [] })).into_response()
                }
            }),
        );
        let forbidden_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forbidden_addr = forbidden_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(forbidden_listener, forbidden_router).await;
        });

        let pds_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pds_addr = pds_listener.local_addr().unwrap();

        let pds_router = Router::new()
            .route(
                /* did-web-test */ "/.well-known/did.json",
                get(move || async move {
                    Json(serde_json::json!({
                        "id": "did:web:alice.example",
                        "service": [{
                            "id": "#atproto_pds",
                            "type": "AtprotoPersonalDataServer",
                            "serviceEndpoint": format!("http://127.0.0.1:{}", pds_addr.port())
                        }]
                    }))
                }),
            )
            .route(
                "/xrpc/com.atproto.repo.listRecords",
                get(move |Query(params): Query<HashMap<String, String>>| {
                    let p2_hits = pds_page2_hits_cb.clone();
                    async move {
                        if params.get("cursor").is_none() {
                            (
                                axum::http::StatusCode::OK,
                                Json(serde_json::json!({
                                    "records": [authoritative_record(&[0x41; 32])],
                                    "cursor": "cursor-page-2",
                                })),
                            )
                                .into_response()
                        } else {
                            p2_hits.fetch_add(1, Ordering::SeqCst);
                            (
                                axum::http::StatusCode::OK,
                                Json(serde_json::json!({
                                    "records": [],
                                })),
                            )
                                .into_response()
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(pds_listener, pds_router).await;
        });

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");

        let forbidden_addr_copy = forbidden_addr;
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        )
        .with_destination_resolver_hook(Arc::new(move |target: &str| {
            if target.contains("cursor=cursor-page-2") {
                page2_validated_cb.store(true, Ordering::SeqCst);
                Some(Box::pin(async move {
                    Err(FederationError::ResolutionFailed {
                        did: "did:web:alice.example".to_string(),
                        kind: ResolutionFailureKind::SsrfBlocked(format!(
                            "Forbidden destination address: {forbidden_addr_copy}"
                        )),
                    })
                }))
            } else if target.contains("com.atproto.repo.listRecords") {
                page1_validated_cb.store(true, Ordering::SeqCst);
                let query_str = target
                    .split_once('?')
                    .map(|(_, q)| format!("?{q}"))
                    .unwrap_or_default();
                let target_url = url::Url::parse(&format!(
                    "http://127.0.0.1:{}/xrpc/com.atproto.repo.listRecords{query_str}",
                    pds_addr.port()
                ))
                .unwrap();
                Some(Box::pin(async move {
                    Ok(ValidatedRemoteDestination {
                        url: target_url,
                        host: "127.0.0.1".to_string(),
                        addrs: vec![pds_addr],
                    })
                }))
            } else if target.contains("did.json") {
                let target_url = url::Url::parse(&format!(
                    /* did-web-test */ "http://127.0.0.1:{}/.well-known/did.json",
                    pds_addr.port()
                ))
                .unwrap();
                Some(Box::pin(async move {
                    Ok(ValidatedRemoteDestination {
                        url: target_url,
                        host: "127.0.0.1".to_string(),
                        addrs: vec![pds_addr],
                    })
                }))
            } else {
                let target_url = url::Url::parse(target).ok()?;
                Some(Box::pin(async move {
                    Ok(ValidatedRemoteDestination {
                        url: target_url,
                        host: "127.0.0.1".to_string(),
                        addrs: vec![pds_addr],
                    })
                }))
            }
        }));

        let result = resolver
            .resolve_authorized_device_keys("did:web:alice.example")
            .await;
        assert!(result.is_err());
        assert!(
            page1_validated.load(Ordering::SeqCst),
            "page 1 must be validated via destination resolver"
        );
        assert!(
            page2_validated.load(Ordering::SeqCst),
            "page 2 must be re-validated via destination resolver"
        );
        assert_eq!(
            pds_page2_hits.load(Ordering::SeqCst),
            0,
            "forbidden page 2 must not receive request"
        );
        assert_eq!(forbidden_hits.load(Ordering::SeqCst), 0);
    }

    #[allow(clippy::redundant_closure)]
    #[tokio::test]
    async fn authority_deadline_includes_pre_pagination_resolution() {
        let pagination_started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = pagination_started.clone();
        let result = complete_authority_resolution_with_deadline(
            || std::future::pending::<Result<String, ()>>(),
            move |_| {
                started.store(true, std::sync::atomic::Ordering::SeqCst);
                std::future::ready(Ok(()))
            },
            tokio::time::Instant::now() + Duration::from_millis(1),
        )
        .await;
        assert!(result.is_err());
        assert!(!pagination_started.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn authoritative_device_keys_reject_mixed_valid_and_malformed_records() {
        let body = serde_json::json!({
            "records": [
                authoritative_record(&[0x41; 32]),
                {"value": {"mlsSignaturePublicKey": {"$bytes": "not-base64"}}}
            ]
        });
        assert!(parse_authoritative_device_keys(&body).is_err());
    }

    #[test]
    fn authoritative_device_keys_reject_missing_or_wrong_length_keys() {
        for body in [
            serde_json::json!({"records": [{"value": {}}]}),
            serde_json::json!({"records": [{"value": {"mlsSignaturePublicKey": {"$bytes": base64::engine::general_purpose::STANDARD.encode([0x41; 31])}}}]}),
            serde_json::json!({}),
        ] {
            assert!(parse_authoritative_device_keys(&body).is_err());
        }
    }

    #[test]
    fn authoritative_device_keys_reject_missing_or_invalid_metadata() {
        let encoded = base64::engine::general_purpose::STANDARD.encode([0x41; 32]);
        for body in [
            serde_json::json!({"records": [{"value": {"mlsSignaturePublicKey": {"$bytes": encoded}, "createdAt": "2026-07-15T12:00:00Z"}}]}),
            serde_json::json!({"records": [{"value": {"mlsSignaturePublicKey": {"$bytes": encoded}, "algorithm": "p256", "createdAt": "2026-07-15T12:00:00Z"}}]}),
            serde_json::json!({"records": [{"value": {"mlsSignaturePublicKey": {"$bytes": encoded}, "algorithm": "ed25519"}}]}),
            serde_json::json!({"records": [{"value": {"mlsSignaturePublicKey": {"$bytes": encoded}, "algorithm": "ed25519", "createdAt": "not-a-datetime"}}]}),
        ] {
            assert!(parse_authoritative_device_keys(&body).is_err());
        }
    }

    use sqlx::postgres::PgPoolOptions;
    use std::net::IpAddr;
    use uuid::Uuid;

    // -- is_private_ip tests --

    #[test]
    fn test_loopback_v4_is_private() {
        assert!(is_private_ip(&"127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"127.1.2.3".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_10_x_is_private() {
        assert!(is_private_ip(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"10.255.255.255".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_192_168_is_private() {
        assert!(is_private_ip(&"192.168.1.1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_172_16_is_private() {
        assert!(is_private_ip(&"172.16.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"172.31.255.254".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_ipv4_cgnat_and_link_local_and_nonglobal() {
        // CGNAT (100.64.0.0/10)
        assert!(is_private_ip(&"100.64.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"100.127.255.254".parse::<IpAddr>().unwrap()));
        // Link-local
        assert!(is_private_ip(&"169.254.1.1".parse::<IpAddr>().unwrap()));
        // Documentation / benchmarking / multicast / broadcast / 0.0.0.0
        assert!(is_private_ip(&"0.0.0.0".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"192.0.2.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"198.18.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"198.51.100.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"203.0.113.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"224.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"240.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(&"255.255.255.255".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_ipv4_mapped_ipv6_is_properly_classified_and_rejected() {
        // Mapped loopback
        assert!(is_private_ip(
            &"::ffff:127.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:127.0.0.2".parse::<IpAddr>().unwrap()
        ));
        // Mapped RFC 1918
        assert!(is_private_ip(&"::ffff:10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(
            &"::ffff:172.16.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:192.168.1.1".parse::<IpAddr>().unwrap()
        ));
        // Mapped link-local
        assert!(is_private_ip(
            &"::ffff:169.254.1.1".parse::<IpAddr>().unwrap()
        ));
        // Mapped CGNAT
        assert!(is_private_ip(
            &"::ffff:100.64.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:100.127.255.254".parse::<IpAddr>().unwrap()
        ));
        // Mapped non-global / doc / multicast / 0.0.0.0
        assert!(is_private_ip(&"::ffff:0.0.0.0".parse::<IpAddr>().unwrap()));
        assert!(is_private_ip(
            &"::ffff:192.0.2.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:198.18.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:198.51.100.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:203.0.113.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:224.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:240.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_ip(
            &"::ffff:255.255.255.255".parse::<IpAddr>().unwrap()
        ));

        // Mapped public global IPs must NOT be private
        assert!(!is_private_ip(&"::ffff:8.8.8.8".parse::<IpAddr>().unwrap()));
        assert!(!is_private_ip(
            &"::ffff:93.184.216.34".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_private_ip(&"::ffff:1.1.1.1".parse::<IpAddr>().unwrap()));
    }

    #[tokio::test]
    async fn test_ssrf_rejects_direct_private_ip_even_if_allowlisted() {
        let allowlist = vec!["127.0.0.1".to_string()];
        // In production environment (is_app_env_test = false, allow_http = false), private IP must fail even if in allowlist
        let result = validate_and_resolve_destination_with_policy(
            "https://127.0.0.1:8443",
            false,
            Some(&allowlist),
            false,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_ssrf_injected_allowlist_enforcement() {
        let allowlist = vec!["allowed.example.com".to_string()];
        // Not in allowlist
        let res1 = validate_endpoint_url_with_allowlist(
            "https://disallowed.example.com",
            false,
            Some(&allowlist),
        );
        assert!(res1.is_err());
        assert!(res1
            .unwrap_err()
            .to_string()
            .contains("not in FEDERATION_OUTBOUND_HOST_ALLOWLIST"));

        // In allowlist
        let res2 = validate_endpoint_url_with_allowlist(
            "https://allowed.example.com",
            false,
            Some(&allowlist),
        );
        assert!(res2.is_ok());
    }

    #[test]
    fn test_loopback_v6_is_private() {
        assert!(is_private_ip(&"::1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_unspecified_v6_is_private() {
        assert!(is_private_ip(&"::".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn test_public_ip_not_private() {
        assert!(!is_private_ip(&"8.8.8.8".parse::<IpAddr>().unwrap()));
        assert!(!is_private_ip(&"1.1.1.1".parse::<IpAddr>().unwrap()));
    }

    // -- validate_endpoint_url tests --

    #[test]
    fn test_valid_https_endpoint() {
        assert!(validate_endpoint_url("https://ds.example.com").is_ok());
    }

    #[test]
    fn test_rejects_http_by_default() {
        assert!(validate_endpoint_url_with_policy("http://ds.example.com", false).is_err());
    }

    #[test]
    fn test_allows_http_with_override() {
        assert!(validate_endpoint_url_with_policy("http://ds.example.com", true).is_ok());
    }

    #[test]
    fn test_rejects_ftp_scheme() {
        let result = validate_endpoint_url("ftp://ds.example.com");
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_localhost() {
        let result = validate_endpoint_url_with_policy("https://localhost", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_127_0_0_1() {
        let result = validate_endpoint_url_with_policy("https://127.0.0.1", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_0_0_0_0() {
        let result = validate_endpoint_url_with_policy("https://0.0.0.0", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_private_ip_10() {
        let result = validate_endpoint_url_with_policy("https://10.0.0.1", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_private_ip_192_168() {
        let result = validate_endpoint_url_with_policy("https://192.168.1.1", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_ipv6_loopback() {
        let result = validate_endpoint_url_with_policy("https://[::1]", false);
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_invalid_url() {
        let result = validate_endpoint_url("not a url");
        assert!(result.is_err());
    }

    // -- DsEndpoint struct tests --

    #[test]
    fn test_ds_endpoint_clone() {
        let ep = DsEndpoint {
            did: "did:web:ds.example.com".to_string(),
            endpoint: "https://ds.example.com".to_string(),
            supported_cipher_suites: Some(vec![
                "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519".to_string()
            ]),
            federation_capabilities: Some(vec![
                "baseline".to_string(),
                "reconciliation-v1".to_string(),
            ]),
        };
        let cloned = ep.clone();
        assert_eq!(cloned.did, ep.did);
        assert_eq!(cloned.endpoint, ep.endpoint);
        assert_eq!(cloned.supported_cipher_suites, ep.supported_cipher_suites);
        assert_eq!(cloned.federation_capabilities, ep.federation_capabilities);
    }

    #[test]
    fn test_profile_record_url_uses_supported_collection_and_rkey() {
        let url = profile_record_url("https://pds.example.com", "did:plc:alice:123");
        let parsed = url::Url::parse(&url).expect("valid URL");
        let query: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();

        assert_eq!(query.get("repo"), Some(&"did:plc:alice:123".to_string()));
        assert_eq!(
            query.get("collection"),
            Some(&PROFILE_COLLECTION.to_string())
        );
        assert_eq!(query.get("rkey"), Some(&PROFILE_RKEY.to_string()));
    }

    // -- extract_service tests --

    fn doc_with_services(services: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "id": "did:plc:alice", "service": services })
    }

    #[test]
    fn test_extract_service_relative_id() {
        let doc = doc_with_services(serde_json::json!([
            {
                "id": "#atproto_mls",
                "type": "AtprotoMLSDeliveryService",
                "serviceEndpoint": "https://ds.example.com"
            }
        ]));
        assert_eq!(
            extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService")),
            Some("https://ds.example.com")
        );
    }

    #[test]
    fn test_extract_service_absolute_id() {
        let doc = doc_with_services(serde_json::json!([
            {
                "id": "did:plc:alice#atproto_mls",
                "type": "AtprotoMLSDeliveryService",
                "serviceEndpoint": "https://ds.example.com"
            }
        ]));
        assert_eq!(
            extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService")),
            Some("https://ds.example.com")
        );
    }

    #[test]
    fn test_extract_service_wrong_type_skipped() {
        let doc = doc_with_services(serde_json::json!([
            {
                "id": "#atproto_mls",
                "type": "SomeOtherService",
                "serviceEndpoint": "https://ds.example.com"
            }
        ]));
        assert_eq!(
            extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService")),
            None
        );
    }

    #[test]
    fn test_extract_service_wrong_type_then_correct_entry() {
        let doc = doc_with_services(serde_json::json!([
            {
                "id": "did:plc:alice#atproto_mls",
                "type": "SomeOtherService",
                "serviceEndpoint": "https://wrong.example.com"
            },
            {
                "id": "#atproto_mls",
                "type": "AtprotoMLSDeliveryService",
                "serviceEndpoint": "https://right.example.com"
            }
        ]));
        assert_eq!(
            extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService")),
            Some("https://right.example.com")
        );
    }

    #[test]
    fn test_extract_service_missing_entry() {
        let doc = doc_with_services(serde_json::json!([
            {
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com"
            }
        ]));
        assert_eq!(
            extract_service(&doc, "atproto_mls", Some("AtprotoMLSDeliveryService")),
            None
        );
    }

    #[test]
    fn test_extract_service_no_service_array() {
        let doc = serde_json::json!({ "id": "did:plc:alice" });
        assert_eq!(extract_service(&doc, "atproto_mls", None), None);
    }

    #[test]
    fn test_extract_service_atproto_pds_without_type_check() {
        let doc = doc_with_services(serde_json::json!([
            {
                "id": "did:web:user.example.com#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com"
            }
        ]));
        assert_eq!(
            extract_service(&doc, "atproto_pds", None),
            Some("https://pds.example.com")
        );
    }

    // -- derive_ds_did_from_https_endpoint tests --

    #[test]
    fn test_derive_ds_did_simple_host() {
        assert_eq!(
            derive_ds_did_from_https_endpoint("https://ds.example.com"),
            Some("did:web:ds.example.com".to_string())
        );
    }

    #[test]
    fn test_derive_ds_did_lowercases_host() {
        assert_eq!(
            derive_ds_did_from_https_endpoint("https://DS.Example.COM"),
            Some("did:web:ds.example.com".to_string())
        );
    }

    #[test]
    fn test_derive_ds_did_encodes_port() {
        assert_eq!(
            derive_ds_did_from_https_endpoint("https://ds.example.com:8443"),
            Some("did:web:ds.example.com%3A8443".to_string())
        );
    }

    #[test]
    fn test_derive_ds_did_rejects_path() {
        assert_eq!(
            derive_ds_did_from_https_endpoint("https://ds.example.com/mls"),
            None
        );
    }

    #[test]
    fn test_derive_ds_did_allows_bare_trailing_slash() {
        assert_eq!(
            derive_ds_did_from_https_endpoint("https://ds.example.com/"),
            Some("did:web:ds.example.com".to_string())
        );
    }

    #[test]
    fn test_derive_ds_did_rejects_http() {
        assert_eq!(
            derive_ds_did_from_https_endpoint("http://ds.example.com"),
            None
        );
    }

    // -- resolve ordering tests --

    #[tokio::test]
    async fn test_resolve_self_outcome() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        );
        let (result, outcome) = resolver
            .resolve_with_outcome("did:web:self.example.com")
            .await;
        assert_eq!(outcome, "self");
        let endpoint = result.expect("self resolution succeeds");
        assert_eq!(endpoint.endpoint, "https://self.example.com");
        assert!(endpoint.federation_capabilities.is_some());
    }

    #[tokio::test]
    async fn test_resolve_fresh_cache_short_circuits() {
        let (pool, _db) = setup_cache_test_pool().await;

        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some((
                "did:web:default-ds.example.com".to_string(),
                "https://default-ds.example.com".to_string(),
            )),
            3600,
        );

        let actor_did = format!("did:key:{}", Uuid::new_v4().as_simple());
        let target_endpoint = DsEndpoint {
            did: "did:web:cached-ds.example.com".to_string(),
            endpoint: "https://cached-ds.example.com".to_string(),
            supported_cipher_suites: None,
            federation_capabilities: None,
        };
        resolver
            .cache_mapping(&actor_did, &target_endpoint)
            .await
            .expect("cache insert succeeds");

        let (result, outcome) = resolver.resolve_with_outcome(&actor_did).await;
        assert_eq!(outcome, "cache_fresh");
        assert_eq!(
            result.expect("resolution succeeds").endpoint,
            "https://cached-ds.example.com"
        );
    }

    #[tokio::test]
    async fn test_resolve_expired_cache_is_bounded_to_one_degraded_ttl() {
        let (pool, _db) = setup_cache_test_pool().await;

        let resolver = resolver_whose_hosts_fail(
            pool.clone(),
            ResolutionFailureKind::DnsNxdomain("NXDOMAIN".into()),
        );

        let actor_did = "did:plc:staleroutingaaaaaaaaaaaa".to_string();
        let ds_did = format!(
            "did:web:stale-ds-{}.example.com",
            Uuid::new_v4().as_simple()
        );
        let stale_endpoint = format!(
            "https://stale-ds-{}.example.com",
            Uuid::new_v4().as_simple()
        );
        sqlx::query(
            "INSERT INTO ds_endpoints (did, endpoint, supported_cipher_suites, resolved_at, expires_at) \
             VALUES ($1, $2, NULL, NOW() - INTERVAL '90 minutes', NOW() - INTERVAL '30 minutes')",
        )
        .bind(&ds_did)
        .bind(&stale_endpoint)
        .execute(&pool)
        .await
        .expect("expired endpoint insert succeeds");
        sqlx::query(
            "INSERT INTO did_ds_mappings (actor_did, ds_did, resolved_at, expires_at) \
             VALUES ($1, $2, NOW() - INTERVAL '90 minutes', NOW() - INTERVAL '30 minutes')",
        )
        .bind(&actor_did)
        .bind(&ds_did)
        .execute(&pool)
        .await
        .expect("expired mapping insert succeeds");

        let (result, outcome) = resolver.resolve_with_outcome(&actor_did).await;
        assert_eq!(outcome, "cache_stale_degraded");
        assert_eq!(
            result.expect("degraded resolution succeeds").endpoint,
            stale_endpoint
        );

        sqlx::query(
            "UPDATE did_ds_mappings SET expires_at = NOW() - INTERVAL '2 hours' \
             WHERE actor_did = $1",
        )
        .bind(&actor_did)
        .execute(&pool)
        .await
        .expect("mapping ages beyond the degraded window");
        sqlx::query(
            "UPDATE ds_endpoints SET expires_at = NOW() - INTERVAL '2 hours' WHERE did = $1",
        )
        .bind(&ds_did)
        .execute(&pool)
        .await
        .expect("endpoint ages beyond the degraded window");

        let outage =
            resolver_whose_hosts_fail(pool, ResolutionFailureKind::DnsTemporary("SERVFAIL".into()));
        let (result, outcome) = outage.resolve_with_outcome(&actor_did).await;
        assert_eq!(outcome, "transient_failure");
        assert!(result
            .expect_err("over-age stale route must not be used for routing")
            .is_retryable());
    }

    #[tokio::test]
    async fn test_resolve_default_fallback_when_no_cache() {
        let (pool, _db) = setup_cache_test_pool().await;

        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some((
                "did:web:default-ds.example.com".to_string(),
                "https://default-ds.example.com".to_string(),
            )),
            3600,
        );

        let did = format!("did:key:{}", Uuid::new_v4().as_simple());
        let (result, outcome) = resolver.resolve_with_outcome(&did).await;
        assert_eq!(outcome, "default_fallback");
        assert_eq!(
            result.expect("default fallback succeeds").endpoint,
            "https://default-ds.example.com"
        );
    }

    #[tokio::test]
    async fn test_resolve_hard_failure_without_default() {
        let (pool, _db) = setup_cache_test_pool().await;

        let resolver = DsResolver::with_defaults(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            None,
            3600,
        );

        let did = format!("did:key:{}", Uuid::new_v4().as_simple());
        let (result, outcome) = resolver.resolve_with_outcome(&did).await;
        assert_eq!(outcome, "hard_failure");
        assert!(matches!(
            result,
            Err(FederationError::EndpointNotFound { .. })
        ));
    }

    /// Every destination fails with `kind`, as when the PLC directory or a
    /// host cannot be reached (or does not exist).
    fn resolver_whose_hosts_fail(pool: PgPool, kind: ResolutionFailureKind) -> DsResolver {
        DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some((
                "did:web:default-ds.example.com".to_string(),
                "https://default-ds.example.com".to_string(),
            )),
            3600,
        )
        .with_destination_resolver_hook(Arc::new(move |target: &str| {
            let error = FederationError::ResolutionFailed {
                did: target.to_string(),
                kind: kind.clone(),
            };
            Some(Box::pin(async move { Err(error) }))
        }))
    }

    /// An actor whose DID document cannot be fetched now (PLC outage, a
    /// temporary DNS failure) resolves to that retryable failure, never to
    /// the default DS or "not found"; a host that does not exist decides as
    /// before.
    #[tokio::test]
    async fn test_resolve_outage_stays_retryable_instead_of_default() {
        let (pool, _db) = setup_cache_test_pool().await;
        let did = "did:plc:resolveoutageaaaaaaaaaaa";
        let outage = resolver_whose_hosts_fail(
            pool.clone(),
            ResolutionFailureKind::DnsTemporary("SERVFAIL".into()),
        );
        let (result, outcome) = outage.resolve_with_outcome(did).await;
        assert_eq!(outcome, "transient_failure");
        assert!(result
            .expect_err("an outage resolves nothing")
            .is_retryable());
        assert!(outage
            .resolve_uncached(did)
            .await
            .expect_err("an outage resolves nothing")
            .is_retryable());

        let missing =
            resolver_whose_hosts_fail(pool, ResolutionFailureKind::DnsNxdomain("NXDOMAIN".into()));
        let (result, outcome) = missing.resolve_with_outcome(did).await;
        assert_eq!(outcome, "default_fallback");
        assert_eq!(
            result.expect("default fallback").endpoint,
            "https://default-ds.example.com"
        );
        assert!(matches!(
            missing.resolve_uncached(did).await,
            Err(FederationError::ResolutionFailed {
                kind: ResolutionFailureKind::ServiceMissing(_),
                ..
            })
        ));
    }

    /// A `did:plc` delivery service whose document cannot be fetched now has
    /// no `did:web` derivation to fall back on: the outage stays retryable.
    #[tokio::test]
    async fn test_ds_did_document_outage_stays_retryable() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let ds = "did:plc:dsdocumentoutageaaaaaaa";
        let outage = resolver_whose_hosts_fail(
            pool.clone(),
            ResolutionFailureKind::ConnectionFailed("PLC unreachable".into()),
        );
        assert!(outage
            .resolve_ds_did_to_endpoint(ds)
            .await
            .expect_err("an outage resolves nothing")
            .is_retryable());
        let missing =
            resolver_whose_hosts_fail(pool, ResolutionFailureKind::DnsNxdomain("NXDOMAIN".into()));
        assert!(matches!(
            missing.resolve_ds_did_to_endpoint(ds).await,
            Err(FederationError::ResolutionFailed {
                kind: ResolutionFailureKind::ServiceMissing(_),
                ..
            })
        ));
    }

    async fn setup_cache_test_pool() -> (PgPool, fresh_db::DisposableDatabase) {
        fresh_db::fresh_legacy_pool("fed_resolver_", 5, 1).await
    }

    #[tokio::test]
    async fn test_cache_refresh_and_invalidate() {
        let (pool, _db) = setup_cache_test_pool().await;

        let resolver = DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        );

        let actor_did = format!("did:plc:{}", Uuid::new_v4().as_simple());
        let ds_did_one = "did:web:ds-one.example.com";
        let first = DsEndpoint {
            did: ds_did_one.to_string(),
            endpoint: "https://ds-one.example.com".to_string(),
            supported_cipher_suites: Some(vec!["suite-a".to_string()]),
            federation_capabilities: Some(vec!["baseline".to_string()]),
        };
        resolver
            .cache_mapping(&actor_did, &first)
            .await
            .expect("cache mapping succeeds");
        let cached = resolver
            .get_cached(&actor_did)
            .await
            .expect("cache read succeeds")
            .expect("cache entry exists");
        assert_eq!(cached.endpoint, first.endpoint);

        let ds_did_two = "did:web:ds-two.example.com";
        let refreshed = DsEndpoint {
            did: ds_did_two.to_string(),
            endpoint: "https://ds-two.example.com".to_string(),
            supported_cipher_suites: Some(vec!["suite-b".to_string(), "suite-c".to_string()]),
            federation_capabilities: Some(vec!["reconciliation-v1".to_string()]),
        };
        resolver
            .cache_mapping(&actor_did, &refreshed)
            .await
            .expect("cache refresh succeeds");
        let cached_refreshed = resolver
            .get_cached(&actor_did)
            .await
            .expect("cache read succeeds")
            .expect("cache entry exists");
        assert_eq!(cached_refreshed.endpoint, refreshed.endpoint);
        assert_eq!(
            cached_refreshed.supported_cipher_suites,
            refreshed.supported_cipher_suites
        );

        resolver
            .invalidate(&actor_did)
            .await
            .expect("cache invalidation succeeds");
        let after_invalidate = resolver
            .get_cached(&actor_did)
            .await
            .expect("cache read succeeds");
        assert!(after_invalidate.is_none());
    }

    #[tokio::test]
    async fn test_two_table_cache_actor_mapping_and_ds_queue_lookup() {
        let (pool, _db) = setup_cache_test_pool().await;

        let resolver = DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        );

        let actor_did = format!("did:plc:actor-{}", Uuid::new_v4().as_simple());
        let ds_did = format!("did:web:ds-{}.example.com", Uuid::new_v4().as_simple());
        let endpoint_url = format!("https://ds-{}.example.com", Uuid::new_v4().as_simple());

        let target_endpoint = DsEndpoint {
            did: ds_did.clone(),
            endpoint: endpoint_url.clone(),
            supported_cipher_suites: Some(vec!["suite-1".to_string()]),
            federation_capabilities: None,
        };

        // Cache the mapping: actor_did -> ds_did -> endpoint_url
        resolver
            .cache_mapping(&actor_did, &target_endpoint)
            .await
            .expect("cache_mapping succeeds");

        // 1. Verify actor DID lookup returns the DS DID and endpoint
        let cached_for_actor = resolver
            .get_cached(&actor_did)
            .await
            .expect("get_cached succeeds")
            .expect("actor mapping exists");
        assert_eq!(cached_for_actor.did, ds_did);
        assert_eq!(cached_for_actor.endpoint, endpoint_url);

        let cached_for_ds = resolver
            .get_cached_ds_endpoint(&ds_did)
            .await
            .expect("get_cached_ds_endpoint succeeds")
            .expect("ds endpoint exists");
        assert_eq!(cached_for_ds.did, ds_did);
        assert_eq!(cached_for_ds.endpoint, endpoint_url);

        // 3. Verify the outbound queue's exact SQL lookup finds the endpoint by target DS DID
        let queue_lookup = sqlx::query_scalar::<_, String>(
            "SELECT endpoint FROM ds_endpoints WHERE did = $1 AND expires_at > NOW()",
        )
        .bind(&ds_did)
        .fetch_optional(&pool)
        .await
        .expect("queue query succeeds");
        assert_eq!(queue_lookup.as_deref(), Some(endpoint_url.as_str()));

        // 4. Verify did_ds_mappings contains the expected row
        let mapping_row = sqlx::query_scalar::<_, String>(
            "SELECT ds_did FROM did_ds_mappings WHERE actor_did = $1 AND expires_at > NOW()",
        )
        .bind(&actor_did)
        .fetch_optional(&pool)
        .await
        .expect("mapping query succeeds");
        assert_eq!(mapping_row.as_deref(), Some(ds_did.as_str()));

        // 5. Invalidation by actor_did removes both mapping and ds_endpoints
        resolver
            .invalidate(&actor_did)
            .await
            .expect("invalidation succeeds");
        assert!(resolver.get_cached(&actor_did).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_default_fallback_has_real_ds_identity() {
        let (pool, _db) = setup_cache_test_pool().await;

        // 1. Test HTTPS URL fallback derives did:web:<host>
        let resolver = DsResolver::with_defaults(
            pool.clone(),
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            Some("https://default-ds.example.com".to_string()),
            3600,
        );

        let actor_did = format!("did:key:{}", Uuid::new_v4().as_simple());
        let (result, outcome) = resolver.resolve_with_outcome(&actor_did).await;
        assert_eq!(outcome, "default_fallback");
        let endpoint = result.expect("default fallback succeeds");
        assert_eq!(endpoint.did, "did:web:default-ds.example.com");
        assert_ne!(endpoint.did, actor_did);
        assert_eq!(endpoint.endpoint, "https://default-ds.example.com");

        // 2. Test explicit DID fallback uses canonical DID
        let resolver_did = DsResolver::with_defaults(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some("did:web:custom-default.example.com".to_string()),
            Some("https://custom-default.example.com".to_string()),
            3600,
        );
        let (result_did, outcome_did) = resolver_did.resolve_with_outcome(&actor_did).await;
        assert_eq!(outcome_did, "default_fallback");
        let endpoint_did = result_did.expect("default fallback succeeds");
        assert_eq!(endpoint_did.did, "did:web:custom-default.example.com");
    }

    // -- Production Helper Tests: Delivery Service Base DID Validation --

    #[test]
    fn test_production_helper_delivery_service_validation() {
        // Valid did:web
        assert_eq!(
            validate_declaration_delivery_service("did:web:chat.catbird.blue").unwrap(),
            "did:web:chat.catbird.blue"
        );
        assert_eq!(
            validate_declaration_delivery_service("did:web:ds1.local").unwrap(),
            "did:web:ds1.local"
        );
        assert_eq!(
            validate_declaration_delivery_service("did:web:example.com").unwrap(),
            "did:web:example.com"
        );
        // Valid did:plc
        assert_eq!(
            validate_declaration_delivery_service("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
            "did:plc:z72i7hdynmk6r22z27h6tvur"
        );

        // Rejections for Finding 3:
        // Uppercase rejected
        assert!(validate_declaration_delivery_service("did:web:Chat.Catbird.blue").is_err());
        assert!(validate_declaration_delivery_service("did:web:CHAT.CATBIRD.BLUE").is_err());
        assert!(validate_declaration_delivery_service("did:web:chat.Catbird.blue").is_err());

        // Trailing dot rejected
        assert!(validate_declaration_delivery_service("did:web:chat.catbird.blue.").is_err());
        // Leading dot rejected
        assert!(validate_declaration_delivery_service("did:web:.chat.catbird.blue").is_err());
        // Empty labels / double dot rejected
        assert!(validate_declaration_delivery_service("did:web:chat..catbird.blue").is_err());

        // Underscores rejected
        assert!(
            validate_declaration_delivery_service("did:web:chat_service.catbird.blue").is_err()
        );
        assert!(validate_declaration_delivery_service("did:web:_chat.catbird.blue").is_err());

        // Hyphen violations (leading/trailing in label) rejected
        assert!(validate_declaration_delivery_service("did:web:-chat.catbird.blue").is_err());
        assert!(validate_declaration_delivery_service("did:web:chat-.catbird.blue").is_err());
        assert!(validate_declaration_delivery_service("did:web:-.catbird.blue").is_err());
        // Internal hyphens are valid
        assert_eq!(
            validate_declaration_delivery_service("did:web:chat-service.catbird.blue").unwrap(),
            "did:web:chat-service.catbird.blue"
        );

        // Path rejected
        assert!(validate_declaration_delivery_service("did:web:chat.catbird.blue/path").is_err());
        assert!(validate_declaration_delivery_service("did:web:chat.catbird.blue/").is_err());

        // Port in did:web rejected in production
        assert!(validate_declaration_delivery_service("did:web:chat.catbird.blue:8443").is_err());
        assert!(validate_declaration_delivery_service("did:web:chat.catbird.blue%3A8443").is_err());

        // Percent encoding rejected
        assert!(validate_declaration_delivery_service("did:web:chat%2ecatbird.blue").is_err());
        assert!(validate_declaration_delivery_service("did:web:chat%20catbird.blue").is_err());

        // Fragment not allowed
        assert!(
            validate_declaration_delivery_service("did:web:chat.catbird.blue#atproto_mls").is_err()
        );
        assert!(
            validate_declaration_delivery_service("did:plc:z72i7hdynmk6r22z27h6tvur#fragment")
                .is_err()
        );

        // URL instead of DID
        assert!(validate_declaration_delivery_service("https://chat.catbird.blue").is_err());

        // Empty / whitespace
        assert!(validate_declaration_delivery_service("").is_err());
        assert!(validate_declaration_delivery_service(" did:web:chat.catbird.blue ").is_err());
        assert!(validate_declaration_delivery_service("did:web:chat .catbird.blue").is_err());

        // Unsupported method
        assert!(validate_declaration_delivery_service(
            "did:key:z6MkhaXgBZDvotDkL5257faiz4zZbcw51635Q6phWoqnVJJN"
        )
        .is_err());
        assert!(validate_declaration_delivery_service("did:ion:12345").is_err());

        // Invalid did:plc length or chars
        assert!(validate_declaration_delivery_service("did:plc:short").is_err());
        assert!(validate_declaration_delivery_service("did:plc:z72i7hdynmk6r22z27h6tvu8").is_err());
        // '8' is not base32 [a-z2-7]
    }
    // -- Production Helper Tests: Declaration Record Value Validation --

    #[test]
    fn test_production_helper_declaration_exact_raw_validation() {
        // 1. Valid declaration
        let valid = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "allowIncoming": "all",
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        let (ds_did, allow) =
            validate_declaration_record_value(valid.as_object().unwrap()).unwrap();
        assert_eq!(ds_did, "did:web:chat.catbird.blue");
        assert_eq!(allow, "all");

        // 2. Reject #main type tag (exact bare NSID required)
        let with_main_tag = serde_json::json!({
            "$type": "blue.catbird.chat.declaration#main",
            "protocolVersion": "1",
            "allowIncoming": "following",
            "deliveryService": "did:web:ds2.example.com",
            "createdAt": "2026-08-24T12:00:00.123456Z"
        });
        assert!(validate_declaration_record_value(with_main_tag.as_object().unwrap()).is_err());

        // 3. Missing $type
        let missing_type = serde_json::json!({
            "protocolVersion": "1",
            "allowIncoming": "all",
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(missing_type.as_object().unwrap()).is_err());

        // 4. Wrong $type
        let wrong_type = serde_json::json!({
            "$type": "blue.catbird.chat.wrong",
            "protocolVersion": "1",
            "allowIncoming": "all",
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(wrong_type.as_object().unwrap()).is_err());

        // 5. Unsupported protocolVersion. The merged line accepts "1" and "2"
        // (encrypted-requests publishes v2 declarations), so "3" is the
        // first unsupported value.
        let wrong_version = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "3",
            "allowIncoming": "all",
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(wrong_version.as_object().unwrap()).is_err());

        // 6. Invalid createdAt (not RFC3339)
        let invalid_date = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "allowIncoming": "all",
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": "not-a-datetime"
        });
        assert!(validate_declaration_record_value(invalid_date.as_object().unwrap()).is_err());

        // 7. Missing allowIncoming
        let missing_allow = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "deliveryService": "did:web:chat.catbird.blue",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(missing_allow.as_object().unwrap()).is_err());

        // 8. Missing deliveryService
        let missing_ds = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "allowIncoming": "all",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(missing_ds.as_object().unwrap()).is_err());

        // 9. deliveryService with URL instead of DID
        let url_ds = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "allowIncoming": "all",
            "deliveryService": "https://chat.catbird.blue",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(url_ds.as_object().unwrap()).is_err());

        // 10. deliveryService with fragment
        let fragment_ds = serde_json::json!({
            "$type": "blue.catbird.chat.declaration",
            "protocolVersion": "1",
            "allowIncoming": "all",
            "deliveryService": "did:web:chat.catbird.blue#atproto_mls",
            "createdAt": "2026-08-24T12:00:00Z"
        });
        assert!(validate_declaration_record_value(fragment_ds.as_object().unwrap()).is_err());
    }

    #[test]
    fn test_declaration_allow_incoming_values_accepted() {
        for consent in ["all", "following", "none"] {
            let record = serde_json::json!({
                "$type": "blue.catbird.chat.declaration",
                "protocolVersion": "1",
                "allowIncoming": consent,
                "deliveryService": "did:web:ds.example.com",
                "createdAt": "2026-08-24T12:00:00Z"
            });

            let (_, allow_incoming) =
                validate_declaration_record_value(record.as_object().unwrap()).unwrap();
            assert_eq!(allow_incoming, consent);
        }
    }

    #[tokio::test]
    async fn test_resolve_ds_did_to_endpoint_non_recursive() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some((
                "did:web:8.8.4.4".to_string(),
                "https://8.8.4.4/federation".to_string(),
            )),
            3600,
        );

        // Self DID resolves to self_endpoint immediately
        let self_endpoint = resolver
            .resolve_ds_did_to_endpoint("did:web:self.example.com")
            .await
            .expect("self DS DID resolves to self endpoint");
        assert_eq!(self_endpoint, "https://self.example.com");

        // Public IP did:web resolves to direct endpoint without DNS
        let remote_endpoint = resolver
            .resolve_ds_did_to_endpoint("did:web:8.8.8.8")
            .await
            .expect("public ip did:web resolves to https endpoint");
        assert_eq!(remote_endpoint, "https://8.8.8.8");

        // The configured endpoint wins for its exact DS DID; direct did:web
        // derivation would lose the deployment-specific path.
        let configured_endpoint = resolver
            .resolve_ds_did_to_endpoint("did:web:8.8.4.4")
            .await
            .expect("configured DS DID resolves to configured endpoint");
        assert_eq!(configured_endpoint, "https://8.8.4.4/federation");
    }

    #[tokio::test]
    async fn test_resolve_ds_did_has_no_default_fallback() {
        // 1. Test offline resolution method rejects unresolvable DS DID without network/DB
        let pool_lazy = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver_lazy = DsResolver::new(
            pool_lazy,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some((
                "did:web:default-ds.example.com".to_string(),
                "https://default-ds.example.com".to_string(),
            )),
            3600,
        );
        let err_direct = resolver_lazy
            .resolve_ds_did_to_endpoint("did:key:unresolvable")
            .await
            .unwrap_err();
        assert!(matches!(
            err_direct,
            FederationError::ResolutionFailed { .. }
        ));
        let (pool, _db) = setup_cache_test_pool().await;
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            Some((
                "did:web:default-ds.example.com".to_string(),
                "https://default-ds.example.com".to_string(),
            )),
            3600,
        );
        let err = resolver
            .resolve_ds_did("did:key:unresolvable")
            .await
            .unwrap_err();
        assert!(matches!(err, FederationError::ResolutionFailed { .. }));
    }

    #[tokio::test]
    async fn test_untrusted_peer_resolves_in_naming_layer() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        );

        // Naming layer resolves untrusted peer DS successfully (peer policy is enforced at use)
        let endpoint = resolver
            .resolve_ds_did_to_endpoint("did:web:1.1.1.1")
            .await
            .expect("naming resolution succeeds for untrusted peer");
        assert_eq!(endpoint, "https://1.1.1.1");
    }

    #[tokio::test]
    async fn test_fetch_repo_record_mock_pds_and_declaration_flow() {
        std::env::set_var("FEDERATION_ALLOW_INSECURE_HTTP", "true");
        std::env::set_var("APP_ENV", "test");
        use axum::extract::Query;
        use axum::http::StatusCode;
        use axum::response::{IntoResponse, Json};
        use axum::routing::get;
        use axum::Router;
        use std::collections::HashMap;
        let router = Router::new().route(
            "/xrpc/com.atproto.repo.getRecord",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                let collection = params.get("collection").map(String::as_str).unwrap_or("");
                let rkey = params.get("rkey").map(String::as_str).unwrap_or("");

                match (collection, rkey) {
                    ("blue.catbird.chat.declaration", "self") => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "uri": "at://did:plc:alice/blue.catbird.chat.declaration/self",
                            "cid": "cid-declaration-1",
                            "value": {
                                "$type": "blue.catbird.chat.declaration",
                                "protocolVersion": "1",
                                "allowIncoming": "all",
                                "deliveryService": "did:web:8.8.8.8",
                                "createdAt": "2026-08-24T12:00:00Z"
                            }
                        })),
                    )
                        .into_response(),
                    ("blue.catbird.chat.profile", "self") => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "uri": "at://did:plc:alice/blue.catbird.chat.profile/self",
                            "cid": "cid-profile-1",
                            "value": {
                                "deliveryService": "https://8.8.8.8",
                                "supportedCipherSuites": ["MLS_128_HPKE_P256_AES128GCM_SHA256_Ed25519"]
                            }
                        })),
                    )
                        .into_response(),
                    _ => (StatusCode::NOT_FOUND, "Record not found").into_response(),
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let pds_endpoint = format!("http://{addr}");
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

        // 1. Fetch declaration record from mock PDS
        let decl_body = resolver
            .fetch_repo_record(
                &pds_endpoint,
                "did:plc:alice",
                DECLARATION_COLLECTION,
                DECLARATION_RKEY,
                deadline,
            )
            .await
            .expect("fetch declaration record succeeds");

        let decl_val = decl_body.get("value").and_then(|v| v.as_object()).unwrap();
        let (decl_ds, _) = validate_declaration_record_value(decl_val).expect("valid declaration");
        assert_eq!(decl_ds, "did:web:8.8.8.8");

        // Convert declared DS to endpoint without recursive actor mapping
        let ds_endpoint = resolver
            .resolve_ds_did_to_endpoint(&decl_ds)
            .await
            .expect("resolve declared DS DID succeeds");
        assert_eq!(ds_endpoint, "https://8.8.8.8");

        // 2. Fetch nonexistent record returns 404 error
        let err = resolver
            .fetch_repo_record(
                &pds_endpoint,
                "did:plc:alice",
                "nonexistent.collection",
                "self",
                deadline,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("PDS returned status 404"));
    }

    #[tokio::test]
    async fn test_declaration_wrong_type_falls_through_to_profile() {
        std::env::set_var("FEDERATION_ALLOW_INSECURE_HTTP", "true");
        std::env::set_var("APP_ENV", "test");

        use axum::extract::Query;
        use axum::http::StatusCode;
        use axum::response::{IntoResponse, Json};
        use axum::routing::get;
        use axum::Router;
        use std::collections::HashMap;
        // Mock PDS returns declaration with wrong $type (#main) and a valid profile
        let router = Router::new().route(
            "/xrpc/com.atproto.repo.getRecord",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                let collection = params.get("collection").map(String::as_str).unwrap_or("");
                match collection {
                    "blue.catbird.chat.declaration" => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "uri": "at://did:plc:alice/blue.catbird.chat.declaration/self",
                            "cid": "cid-declaration-wrong",
                            "value": {
                                "$type": "blue.catbird.chat.declaration#main",
                                "protocolVersion": "1",
                                "allowIncoming": "all",
                                "deliveryService": "did:web:declaration-wrong.example.com",
                                "createdAt": "2026-08-24T12:00:00Z"
                            }
                        })),
                    )
                        .into_response(),
                    "blue.catbird.chat.profile" => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "uri": "at://did:plc:alice/blue.catbird.chat.profile/self",
                            "cid": "cid-profile-1",
                            "value": {
                                "deliveryService": "https://8.8.8.8",
                                "supportedCipherSuites": ["MLS_128_HPKE_P256_AES128GCM_SHA256_Ed25519"]
                            }
                        })),
                    )
                        .into_response(),
                    _ => (StatusCode::NOT_FOUND, "Record not found").into_response(),
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let pds_endpoint = format!("http://{addr}");
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:self.example.com".to_string(),
            "https://self.example.com".to_string(),
            None,
            3600,
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

        // Fetching declaration directly and validating fails
        let decl_body = resolver
            .fetch_repo_record(
                &pds_endpoint,
                "did:plc:alice",
                DECLARATION_COLLECTION,
                DECLARATION_RKEY,
                deadline,
            )
            .await
            .expect("fetch declaration record succeeds");
        let decl_val = decl_body.get("value").and_then(|v| v.as_object()).unwrap();
        assert!(validate_declaration_record_value(decl_val).is_err());

        // Profile record fetch succeeds
        let profile_body = resolver
            .fetch_repo_record(
                &pds_endpoint,
                "did:plc:alice",
                PROFILE_COLLECTION,
                PROFILE_RKEY,
                deadline,
            )
            .await
            .expect("fetch profile record succeeds");
        assert!(profile_body.get("value").is_some());
    }

    #[tokio::test]
    async fn test_migration_purges_legacy_actor_keyed_ds_endpoints_row() {
        let (pool, _db) = fresh_db::fresh_full_catalog_pool("fed_resolver_", 2).await;
        let mut conn = pool
            .acquire()
            .await
            .expect("acquire connection for migration test");
        let schema_name = format!("test_mig_{}", Uuid::new_v4().as_simple());
        sqlx::query(&format!("CREATE SCHEMA {schema_name};"))
            .execute(&mut *conn)
            .await
            .expect("create test schema");

        sqlx::query(&format!("SET search_path TO {schema_name};"))
            .execute(&mut *conn)
            .await
            .expect("set search path");

        // Seed pre-migration table definition in isolated schema
        sqlx::query(
            "CREATE TABLE ds_endpoints (
                did TEXT PRIMARY KEY,
                endpoint TEXT NOT NULL,
                supported_cipher_suites TEXT,
                resolved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '1 hour'
            );",
        )
        .execute(&mut *conn)
        .await
        .expect("create pre-migration table");

        let actor_did = format!("did:plc:legacy{}", Uuid::new_v4().as_simple())[..32].to_string();
        sqlx::query(
            "INSERT INTO ds_endpoints (did, endpoint, supported_cipher_suites, resolved_at, expires_at)
             VALUES ($1, 'https://legacy.example.com', NULL, NOW(), NOW() + INTERVAL '1 hour');",
        )
        .bind(&actor_did)
        .execute(&mut *conn)
        .await
        .expect("insert legacy actor-keyed row");

        // Apply target migration SQL once into the isolated schema
        let migration_sql =
            include_str!("../../migrations/20260824000002_chat_actor_ds_mapping.sql");
        sqlx::raw_sql(migration_sql)
            .execute(&mut *conn)
            .await
            .expect("applying migration SQL in isolated schema must succeed");

        // Assert legacy row is gone from ds_endpoints
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ds_endpoints WHERE did = $1")
            .bind(&actor_did)
            .fetch_one(&mut *conn)
            .await
            .expect("query count of legacy row");
        assert_eq!(
            count, 0,
            "legacy actor-keyed row must be purged by migration"
        );

        // Cleanup isolated schema
        let _ = sqlx::query(&format!("DROP SCHEMA {schema_name} CASCADE;"))
            .execute(&mut *conn)
            .await;
    }

    // -- ported from the encrypted-requests line --

    #[tokio::test]
    async fn destination_pin_preserves_public_ipv6_and_rejects_mapped_private_ipv4() {
        // Other tests in this binary leave APP_ENV=test + insecure HTTP set;
        // this SSRF check must run under the production policy.
        std::env::remove_var("FEDERATION_ALLOW_INSECURE_HTTP");
        std::env::remove_var("APP_ENV");
        let public = url::Url::parse("https://[2606:4700::1111]/").unwrap();
        let (host, addrs) = resolve_and_pin_destination(&public).await.unwrap();
        assert_eq!(host, "[2606:4700::1111]");
        assert_eq!(addrs, vec!["[2606:4700::1111]:443".parse().unwrap()]);

        let mapped = url::Url::parse("https://[::ffff:127.0.0.1]/").unwrap();
        assert!(resolve_and_pin_destination(&mapped).await.is_err());
    }

    async fn redirecting_server(
        location: &'static str,
        status_line: &'static str,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept test request");
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 {status_line}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
        address
    }

    #[tokio::test]
    async fn send_resolution_request_rejects_307_and_308_redirects_to_private_targets() {
        for (status_line, location, code) in [
            (
                "307 Temporary Redirect",
                "http://169.254.169.254/latest/meta-data/",
                "307",
            ),
            (
                "308 Permanent Redirect",
                "http://10.0.0.1:8080/sensitive",
                "308",
            ),
        ] {
            let address = redirecting_server(location, status_line).await;
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let error = send_resolution_request(
                client.get(format!("http://{address}/")),
                tokio::time::Instant::now() + Duration::from_secs(1),
                "did:plc:test",
                "test context",
            )
            .await
            .expect_err("redirect must be rejected");
            assert!(error.to_string().contains("redirect rejected"));
            assert!(error.to_string().contains(code));
        }
    }

    #[tokio::test]
    async fn resolver_http_client_does_not_follow_redirects() {
        let address =
            redirecting_server("http://127.0.0.1:9/private", "307 Temporary Redirect").await;
        let error = send_resolution_request(
            build_resolver_http_client().get(format!("http://{address}/")),
            tokio::time::Instant::now() + Duration::from_secs(2),
            "did:web:request-fixture",
            "test redirect",
        )
        .await
        .expect_err("redirect must be rejected");
        assert!(error.to_string().contains("redirect rejected"));
    }

    #[tokio::test]
    async fn resolve_and_pin_destination_rejects_private_ips_fail_closed() {
        // Other tests in this binary leave APP_ENV=test + insecure HTTP set;
        // this SSRF check must run under the production policy.
        std::env::remove_var("FEDERATION_ALLOW_INSECURE_HTTP");
        std::env::remove_var("APP_ENV");
        for target in [
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://172.31.255.254/",
            "https://192.168.1.1/",
            "https://169.254.169.254/",
            "https://100.64.0.1/",
            "https://192.0.2.1/",
            "https://198.51.100.1/",
            "https://203.0.113.1/",
            "https://[fc00::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://[::ffff:169.254.169.254]/",
        ] {
            let parsed = url::Url::parse(target).unwrap();
            let result = resolve_and_pin_destination(&parsed).await;
            assert!(
                result.is_err(),
                "expected error for private target {target}, got {result:?}"
            );
        }
    }

    #[test]
    fn test_is_private_ip_coverage() {
        for private in [
            "127.0.0.1",
            "127.255.255.255",
            "::1",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "169.254.169.254",
            "fe80::1",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "fc00::1",
            "fd12:3456:789a::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(
                is_private_ip(&private.parse::<IpAddr>().unwrap()),
                "{private}"
            );
        }
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !is_private_ip(&public.parse::<IpAddr>().unwrap()),
                "{public}"
            );
        }
    }

    #[tokio::test]
    async fn test_authoritative_ds_self_resolves_without_network() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_resolver_test")
            .expect("lazy pool");
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:ds1.test".to_string(),
            "https://ds1.test".to_string(),
            None,
            3600,
        );
        let endpoint = resolver
            .resolve_authoritative_ds("did:web:ds1.test")
            .await
            .expect("self authoritative resolution succeeds");
        assert_eq!(endpoint.did, "did:web:ds1.test");
        assert_eq!(endpoint.endpoint, "https://ds1.test");
        assert!(endpoint.federation_capabilities.is_some());
    }

    #[tokio::test]
    async fn test_authoritative_ds_never_trusts_generic_cache() {
        let (pool, _db) = setup_cache_test_pool().await;
        let resolver = DsResolver::new(
            pool.clone(),
            reqwest::Client::new(),
            "did:web:ds1.test".to_string(),
            "https://ds1.test".to_string(),
            None,
            3600,
        );
        let user_did = format!("did:key:{}", Uuid::new_v4().as_simple());
        resolver
            .cache_endpoint(&DsEndpoint {
                did: user_did.clone(),
                endpoint: "https://attacker.evil.com".to_string(),
                supported_cipher_suites: None,
                federation_capabilities: None,
            })
            .await
            .expect("cache insert");
        match resolver.resolve_authoritative_ds(&user_did).await {
            Ok(ep) => panic!("authoritative resolution must not return cached row: {ep:?}"),
            Err(e) => assert!(matches!(
                e,
                FederationError::Unsupported(_) | FederationError::ResolutionFailed { .. }
            )),
        }
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn test_p2_5a_resolve_ignores_user_did_doc_atproto_mls_but_keeps_ds_did_doc() {
        use std::collections::HashMap;
        use std::sync::Arc;

        let (pool, _db) = setup_cache_test_pool().await;
        let self_ds = "did:web:self-ds.example.com";
        let peer_ds = "did:web:peer-ds.example.com";
        let peer_ds_endpoint = "https://peer-ds.example.com";
        let pds_endpoint = "https://pds.example.com";
        let user_only_did_doc = "did:web:alice-stale-diddoc.example.com";
        let user_with_declaration = "did:web:bob-declared.example.com";

        let peer_ds_doc = serde_json::json!({
            "id": peer_ds,
            "service": [{
                "id": "#atproto_mls",
                "type": "AtprotoMLSDeliveryService",
                "serviceEndpoint": peer_ds_endpoint
            }]
        });
        // User DID document erroneously carries `#atproto_mls`, plus a PDS with NO declaration record.
        let alice_doc = serde_json::json!({
            "id": user_only_did_doc,
            "service": [
                {
                    "id": "#atproto_mls",
                    "type": "AtprotoMLSDeliveryService",
                    "serviceEndpoint": peer_ds_endpoint
                },
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": pds_endpoint
                }
            ]
        });
        // User DID document has only `#atproto_pds` (no `#atproto_mls`) and publishes `blue.catbird.chat.declaration/self`.
        let bob_doc = serde_json::json!({
            "id": user_with_declaration,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds_endpoint
            }]
        });

        let mut docs: HashMap<String, serde_json::Value> = HashMap::new();
        docs.insert("peer-ds.example.com".to_owned(), peer_ds_doc);
        docs.insert("alice-stale-diddoc.example.com".to_owned(), alice_doc);
        docs.insert("bob-declared.example.com".to_owned(), bob_doc);
        let docs = Arc::new(docs);

        let http_transport: crate::sim_hooks::SimHttpTransport = Arc::new(move |req| {
            let docs = Arc::clone(&docs);
            Box::pin(async move {
                let host = req.url.host_str().unwrap_or_default().to_owned();
                let path = req.url.path().to_owned();
                let (status, body) = if path.ends_with("/did.json") {
                    match docs.get(&host) {
                        Some(doc) => (200, serde_json::to_vec(doc).unwrap()),
                        None => (404, b"{}".to_vec()),
                    }
                } else if path == "/xrpc/com.atproto.repo.getRecord" {
                    let params: HashMap<String, String> = req
                        .url
                        .query_pairs()
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    if params.get("repo").map(String::as_str) == Some(user_with_declaration)
                        && params.get("collection").map(String::as_str)
                            == Some("blue.catbird.chat.declaration")
                        && params.get("rkey").map(String::as_str) == Some("self")
                    {
                        let record = serde_json::json!({
                            "uri": format!("at://{user_with_declaration}/blue.catbird.chat.declaration/self"),
                            "value": {
                                "$type": "blue.catbird.chat.declaration",
                                "protocolVersion": "1",
                                "allowIncoming": "all",
                                "deliveryService": peer_ds,
                                "createdAt": "2026-12-15T00:00:00Z"
                            }
                        });
                        (200, serde_json::to_vec(&record).unwrap())
                    } else {
                        (
                            400,
                            serde_json::to_vec(&serde_json::json!({ "error": "RecordNotFound" }))
                                .unwrap(),
                        )
                    }
                } else {
                    (404, b"{}".to_vec())
                };
                Ok(http::Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(body)
                    .unwrap())
            })
        });
        let dns_resolver: crate::sim_hooks::SimDnsResolver = Arc::new(|_| {
            Ok(vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                93, 184, 216, 34,
            ))])
        });

        let hooks = Arc::new(crate::sim_hooks::SimDsHooks {
            service_did: self_ds.to_owned(),
            self_endpoint: "https://self-ds.example.com".to_owned(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport,
            dns_resolver,
            retain_application_ciphertext: false,
        });

        crate::sim_hooks::scope_sim_ds(hooks, async move {
            let resolver = DsResolver::new(
                pool,
                reqwest::Client::new(),
                self_ds.to_owned(),
                "https://self-ds.example.com".to_owned(),
                None,
                3600,
            );

            // 1. User DID-doc `#atproto_mls` MUST NOT resolve via `resolve()` or `resolve_uncached()`.
            let (alice_res, alice_outcome) = resolver.resolve_with_outcome(user_only_did_doc).await;
            assert!(
                alice_res.is_err(),
                "user DID-doc #atproto_mls must not be used for user discovery: {alice_res:?}"
            );
            assert_ne!(alice_outcome, "did_doc");
            assert!(
                resolver.resolve_uncached(user_only_did_doc).await.is_err(),
                "resolve_uncached must also ignore user DID-doc #atproto_mls"
            );

            // 2. Valid `blue.catbird.chat.declaration/self` resolves cleanly (`outcome == "declaration"`).
            let (bob_res, bob_outcome) = resolver.resolve_with_outcome(user_with_declaration).await;
            assert_eq!(bob_outcome, "declaration");
            let bob_ep = bob_res.expect("declaration resolution succeeds");
            assert_eq!(bob_ep.did, peer_ds);
            assert_eq!(bob_ep.endpoint, peer_ds_endpoint);

            // 3. A DS's OWN DID doc `#atproto_mls` STILL resolves cleanly.
            let ds_ep = resolver
                .resolve_ds_did_to_endpoint(peer_ds)
                .await
                .expect("DS own DID-doc #atproto_mls must continue resolving");
            assert_eq!(ds_ep, peer_ds_endpoint);

            let auth_ds_ep = resolver
                .resolve_authority_ds_endpoint(peer_ds)
                .await
                .expect("DS authority DID-doc #atproto_mls must continue resolving");
            assert_eq!(auth_ds_ep.did, peer_ds);
            assert_eq!(auth_ds_ep.endpoint, peer_ds_endpoint);
        })
        .await;
    }

    #[tokio::test]
    async fn test_pinned_client_cache_reuses_and_evicts_past_capacity() {
        let addr_a: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let addr_c: SocketAddr = "198.51.100.3:443".parse().unwrap();
        let cache = PinnedClientCache::new(2, Duration::from_secs(60));

        // Repeated calls for the same host/addrs reuse the cached client without rebuilding.
        let _c1 = cache
            .get_or_build(
                "peer-a.example",
                &[addr_a],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        let _c2 = cache
            .get_or_build(
                "peer-a.example",
                &[addr_a],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(cache.build_count(), 1);

        // Fill capacity (2) and exceed it with peer-c; new peer must still be cached after eviction.
        let _b1 = cache
            .get_or_build(
                "peer-b.example",
                &[addr_b],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(cache.build_count(), 2);

        let _c_new = cache
            .get_or_build(
                "peer-c.example",
                &[addr_c],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        cache.run_pending_tasks().await;
        assert_eq!(cache.build_count(), 3);

        // Calling peer-c again must hit the cache (proving eviction occurred rather than stopping caching).
        let _c_hit = cache
            .get_or_build(
                "peer-c.example",
                &[addr_c],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(cache.build_count(), 3);

        // Short TTL cache expires and rebuilds cleanly.
        let short_cache = PinnedClientCache::new(4, Duration::from_millis(50));
        let _s1 = short_cache
            .get_or_build(
                "ttl-peer.example",
                &[addr_a],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(short_cache.build_count(), 1);
        tokio::time::sleep(Duration::from_millis(90)).await;
        let _s2 = short_cache
            .get_or_build(
                "ttl-peer.example",
                &[addr_a],
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(short_cache.build_count(), 2);
    }

    #[tokio::test]
    async fn test_ds_destination_cache_coalesces_refreshes_and_preserves_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        static ENV_LOCK: LazyLock<tokio::sync::Mutex<()>> =
            LazyLock::new(|| tokio::sync::Mutex::new(()));
        let _guard = ENV_LOCK.lock().await;
        let prev_app_env = std::env::var("APP_ENV").ok();
        let prev_http = std::env::var("FEDERATION_ALLOW_INSECURE_HTTP").ok();
        std::env::set_var("APP_ENV", "test");
        std::env::set_var("FEDERATION_ALLOW_INSECURE_HTTP", "true");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ds_did = format!("did:web:localhost:{}", addr.port());
        let endpoint = format!("http://localhost:{}", addr.port());

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(20))
            .connect_lazy("postgres://postgres@127.0.0.1:1/unused")
            .unwrap();
        let resolver = DsResolver::new(
            lazy_pool.clone(),
            reqwest::Client::new(),
            "did:web:self.example".to_string(),
            "https://self.example".to_string(),
            Some((ds_did.clone(), endpoint.clone())),
            300,
        )
        .with_destination_cache_config(16, Duration::from_millis(120));

        // 1. Concurrent lookups for the same ds_did coalesce into one live resolution.
        let results = futures::future::join_all((0..5).map(|_| {
            let r = resolver.clone();
            let d = ds_did.clone();
            async move { r.resolve_ds_destination(&d).await }
        }))
        .await;
        for res in &results {
            let dest = res.as_ref().expect("coalesced resolution should succeed");
            assert_eq!(dest.host, "localhost");
            assert!(!dest.addrs.is_empty());
        }
        assert_eq!(
            resolver.destination_cache_miss_count(),
            1,
            "5 concurrent lookups must coalesce into a single cache miss"
        );

        // Second sequential call hits the warm cache without a miss.
        let _ = resolver.resolve_ds_destination(&ds_did).await.unwrap();
        assert_eq!(resolver.destination_cache_miss_count(), 1);

        // 2. Explicit invalidation forces immediate refresh.
        resolver.invalidate_ds_destination(&ds_did).await;
        let _ = resolver.resolve_ds_destination(&ds_did).await.unwrap();
        assert_eq!(
            resolver.destination_cache_miss_count(),
            2,
            "invalidation must trigger a fresh destination lookup"
        );

        // 3. TTL expiration triggers automatic refresh.
        tokio::time::sleep(Duration::from_millis(160)).await;
        let _ = resolver.resolve_ds_destination(&ds_did).await.unwrap();
        assert_eq!(
            resolver.destination_cache_miss_count(),
            3,
            "expired destination cache entry must refresh automatically"
        );

        // 4. Test-support destination_resolver hook continues to bypass production caching.
        let hook_hits = Arc::new(AtomicUsize::new(0));
        let hook_hits_cb = Arc::clone(&hook_hits);
        let hooked_dest = ValidatedRemoteDestination {
            url: url::Url::parse(&endpoint).unwrap(),
            host: "localhost".to_string(),
            addrs: vec![addr],
        };
        let hooked_resolver = DsResolver::new(
            lazy_pool,
            reqwest::Client::new(),
            "did:web:self.example".to_string(),
            "https://self.example".to_string(),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |_| {
            let counter = Arc::clone(&hook_hits_cb);
            let dest = hooked_dest.clone();
            Some(Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(dest)
            }))
        }));
        let _ = hooked_resolver
            .resolve_ds_destination(&ds_did)
            .await
            .unwrap();
        let _ = hooked_resolver
            .resolve_ds_destination(&ds_did)
            .await
            .unwrap();
        assert_eq!(
            hook_hits.load(Ordering::SeqCst),
            2,
            "destination_resolver hook must bypass production cache on every call"
        );
        assert_eq!(
            hooked_resolver.destination_cache_miss_count(),
            0,
            "production cache must not be consulted when destination_resolver hook is active"
        );

        drop(listener);
        match prev_app_env {
            Some(v) => std::env::set_var("APP_ENV", v),
            None => std::env::remove_var("APP_ENV"),
        }
        match prev_http {
            Some(v) => std::env::set_var("FEDERATION_ALLOW_INSECURE_HTTP", v),
            None => std::env::remove_var("FEDERATION_ALLOW_INSECURE_HTTP"),
        }
    }
}
