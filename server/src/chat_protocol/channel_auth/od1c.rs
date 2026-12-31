//! Wave 4 (`OD-1C`) server-side delegation-token channel authorizer.
//!
//! Enforces Atmosphere Group channel membership against stock `group-host`
//! (`v0.16.0+`) via `POST /xrpc/com.atproto.space.authorizeSpaceSync` behind
//! [`super::ChannelMembershipAuthorizer`]:
//! - Local JWT validation (`typ`, `kid`, `alg`, `iss == caller`, `sub == spaceUri`,
//!   `aud == "{groupDid}#atproto_pds"`, `jti`, `iat`, `exp`) before touching budgets
//!   or making any network call.
//! - Fresh throwaway P-256 `did:key` `credentialKey` per redemption and probe;
//!   private key and returned sync credential are immediately zeroized/discarded
//!   and never persisted or logged.
//! - Positive cache: jittered 4–6 min (`240..=360s`) keyed by `(memberDid, channelSpaceUri)`.
//! - Negative cache: jittered 60–300 s on `4xx` membership denials.
//! - Periodic 5-min (`300s`) unauthenticated `publicRead` probe: `200 OK`
//!   immediately fails closed and evicts all positive cache entries for that Space.
//! - Host-unreachable Policy B: 15-min (`900s`) stale-allow on `sendMessage` ONLY
//!   for active leaves with a recent positive cache entry during `5xx`/timeout or
//!   open circuit breaker; ALWAYS fails closed on `joinAdd`, `4xx`, and `429`.
//! - Per-`(callerDid, spaceUri)` redemption cap (`<= 1/min`) and per-origin
//!   outbound cap (`<= 2,400 / 5 min`) with 80% strictly reserved for active leaves.
//! - SSRF-guarded DNS-pinned HTTPS `:443` transport (`1.5s` connect, `3s` total,
//!   `16` concurrent/origin, `45s` circuit breaker) with explicit loopback-only
//!   `OD1C_LOCAL_GROUP_HOST_OVERRIDES` (netcup `:2612` / tests) attaching
//!   `X-Catbird-OD1C-Shard-IP`.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use p256::elliptic_curve::sec1::ToSec1Point;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    push_gateway::ssrf::{
        pinned_http_client_builder, system_dns_resolve, validate_https_url_with_resolver,
        PushGatewaySsrfError, ValidatedGatewayTarget,
    },
    util::outbound_body::{
        collect_bounded, ResponseBodyBudget, DID_DOCUMENT_MAX_BYTES, ERROR_RESPONSE_MAX_BYTES,
        ORDINARY_DS_CONTROL_MAX_BYTES,
    },
};

use super::{
    ChannelAuthDecision, ChannelAuthError, ChannelJoinContext, ChannelMembershipAuthorizer,
    ChannelSendContext, ChannelWorkspaceBinding,
};

pub const AUTHORIZE_SPACE_SYNC_PATH: &str = "/xrpc/com.atproto.space.authorizeSpaceSync";
pub const OD1C_SHARD_IP_HEADER: &str = "X-Catbird-OD1C-Shard-IP";
const DELEGATION_JWT_TYP: &str = "atproto-space-delegation+jwt";
const DELEGATION_JWT_KID: &str = "#atproto";
const MAX_DELEGATION_JWT_BYTES: usize = 4096;
const MIN_DELEGATION_JWT_BYTES: usize = 16;
const MAX_IAT_FUTURE_SKEW_SECS: i64 = 60;
const MAX_CACHE_ENTRIES: usize = 65_536;
const DID_ORIGIN_CACHE_TTL_SECS: i64 = 60;
const SHARD_IP_HASH_DOMAIN: &[u8] = b"CATBIRD-OD1C-SHARD-IP\0";

/// Tunable configuration for [`Od1cDelegationAuthorizer`].
#[derive(Debug, Clone)]
pub struct Od1cConfig {
    pub positive_cache_min_secs: u64,
    pub positive_cache_max_secs: u64,
    pub negative_cache_min_secs: u64,
    pub negative_cache_max_secs: u64,
    pub public_read_probe_ttl_secs: u64,
    pub stale_allow_grace_secs: u64,
    pub per_caller_window_secs: u64,
    pub per_caller_max_redemptions: u32,
    pub per_origin_window_secs: u64,
    pub per_origin_max_requests: u32,
    pub active_leaf_reserved_pct: u8,
    pub connect_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub max_concurrent_per_origin: usize,
    pub circuit_breaker_failure_threshold: u32,
    pub circuit_breaker_open_secs: u64,
    /// Explicit loopback-only overrides (`groupDid` or canonical `https://origin` -> `http://127.0.0.1:<port>`).
    pub local_origin_overrides: HashMap<String, String>,
}

impl Default for Od1cConfig {
    fn default() -> Self {
        Self {
            positive_cache_min_secs: 240,
            positive_cache_max_secs: 360,
            negative_cache_min_secs: 60,
            negative_cache_max_secs: 300,
            public_read_probe_ttl_secs: 300,
            stale_allow_grace_secs: 900,
            per_caller_window_secs: 60,
            per_caller_max_redemptions: 1,
            per_origin_window_secs: 300,
            per_origin_max_requests: 2_400,
            active_leaf_reserved_pct: 80,
            connect_timeout_ms: 1_500,
            total_timeout_ms: 3_000,
            max_concurrent_per_origin: 16,
            circuit_breaker_failure_threshold: 3,
            circuit_breaker_open_secs: 45,
            local_origin_overrides: HashMap::new(),
        }
    }
}

impl Od1cConfig {
    /// Load OD-1C configuration from process environment variables.
    ///
    /// - `OD1C_LOCAL_GROUP_HOST_OVERRIDES`: optional comma-separated `key=url` list
    ///   (e.g. `https://groups.catbird.blue=http://127.0.0.1:2612`). Targets MUST be
    ///   loopback (`127.0.0.1` or `[::1]`) with an explicit port so default SSRF
    ///   blocking for non-overridden hosts is never weakened.
    pub fn from_env() -> Result<Self, String> {
        let mut cfg = Self::default();
        if let Ok(raw) = std::env::var("OD1C_LOCAL_GROUP_HOST_OVERRIDES") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.local_origin_overrides = parse_local_origin_overrides(trimmed)?;
            }
        }
        Ok(cfg)
    }

    /// Maximum outbound requests per origin window permitted for non-active-leaf
    /// (join) traffic so `active_leaf_reserved_pct` remains strictly reserved for
    /// active leaves.
    #[must_use]
    pub fn join_lane_cap(&self) -> u32 {
        let total = u64::from(self.per_origin_max_requests);
        let pct = u64::from(self.active_leaf_reserved_pct.min(100));
        let reserved = (total * pct).div_ceil(100);
        total.saturating_sub(reserved) as u32
    }
}

/// Parse `OD1C_LOCAL_GROUP_HOST_OVERRIDES`, strictly rejecting any non-loopback target.
pub fn parse_local_origin_overrides(raw: &str) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (key, target) = entry
            .split_once('=')
            .ok_or_else(|| format!("malformed OD1C_LOCAL_GROUP_HOST_OVERRIDES entry: {entry}"))?;
        let key = key.trim().trim_end_matches('/').to_owned();
        let target_trimmed = target.trim().trim_end_matches('/');
        validate_loopback_override_url(target_trimmed)?;
        if key.is_empty() {
            return Err("empty key in OD1C_LOCAL_GROUP_HOST_OVERRIDES".to_owned());
        }
        out.insert(key, target_trimmed.to_owned());
    }
    Ok(out)
}

fn validate_loopback_override_url(raw_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw_url)
        .map_err(|e| format!("invalid OD1C loopback override URL '{raw_url}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "OD1C loopback override must use http or https scheme: {raw_url}"
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
    {
        return Err(format!(
            "OD1C loopback override must be an origin-only URL: {raw_url}"
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("OD1C loopback override missing host: {raw_url}"))?;
    let ip: IpAddr = host.trim_matches(['[', ']']).parse().map_err(|_| {
        format!("OD1C loopback override host must be literal loopback IP: {raw_url}")
    })?;
    if !ip.is_loopback() {
        return Err(format!(
            "OD1C loopback override refuses non-loopback IP {ip}: {raw_url}"
        ));
    }
    if parsed.port().is_none() {
        return Err(format!(
            "OD1C loopback override requires an explicit port: {raw_url}"
        ));
    }
    Ok(parsed)
}

/// Clock seam for deterministic testing of TTLs, windows, and Policy B grace.
pub trait Od1cClock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// Default production clock backed by `crate::sim_hooks::current_utc()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemOd1cClock;

impl Od1cClock for SystemOd1cClock {
    fn now(&self) -> DateTime<Utc> {
        crate::sim_hooks::current_utc()
    }
}

/// Deterministic controllable clock for unit and PG16 integration tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub struct ManualOd1cClock {
    current: Arc<Mutex<DateTime<Utc>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl ManualOd1cClock {
    #[must_use]
    pub fn new(initial: DateTime<Utc>) -> Self {
        Self {
            current: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn advance_secs(&self, secs: i64) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        *guard += ChronoDuration::seconds(secs);
    }

    pub fn set(&self, instant: DateTime<Utc>) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        *guard = instant;
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Od1cClock for ManualOd1cClock {
    fn now(&self) -> DateTime<Utc> {
        *self.current.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Generate a fresh throwaway P-256 `did:key` (`[0x80, 0x24] || compressed_sec1`)
/// and immediately zeroize/drop the private scalar before returning.
pub fn generate_throwaway_p256_did_key() -> Result<String, ChannelAuthError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    for _ in 0..8 {
        if getrandom::fill(&mut *raw).is_err() {
            return Err(ChannelAuthError::Unavailable);
        }
        if let Ok(secret) = p256::SecretKey::from_slice(&*raw) {
            let compressed = secret.public_key().to_sec1_point(true);
            let pub_bytes = compressed.as_bytes();
            if pub_bytes.len() != 33 {
                drop(secret);
                return Err(ChannelAuthError::Unavailable);
            }
            let mut multicodec = [0u8; 35];
            multicodec[0] = 0x80;
            multicodec[1] = 0x24;
            multicodec[2..].copy_from_slice(pub_bytes);
            drop(secret);
            drop(raw);
            let encoded = multibase::encode(multibase::Base::Base58Btc, multicodec);
            return Ok(format!("did:key:{encoded}"));
        }
    }
    Err(ChannelAuthError::Unavailable)
}

/// Deterministic RFC 6598 (`100.64.0.0/10`) shard IP hint for netcup same-host
/// loopback bypass (`Caddyfile.atmosphere-groups` `X-Catbird-OD1C-Shard-IP`).
#[must_use]
pub fn compute_shard_ip_hint(actor_did: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SHARD_IP_HASH_DOMAIN);
    hasher.update(actor_did.as_bytes());
    let digest = hasher.finalize();
    let b1 = 64u8 + (digest[0] & 0x3f);
    let b2 = digest[1];
    let b3 = digest[2];
    format!("100.{b1}.{b2}.{b3}")
}

#[derive(Deserialize)]
struct DelegationJwtHeader {
    typ: Option<String>,
    kid: Option<String>,
    alg: Option<String>,
}

#[derive(Deserialize)]
struct DelegationJwtPayload {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Value>,
    jti: Option<String>,
    iat: Option<i64>,
    exp: Option<i64>,
}

/// Strictly validate an `atproto-space-delegation+jwt` locally before spending
/// rate-limit budget or making any outbound network call to `group-host`.
pub fn validate_delegation_jwt_locally(
    token: &str,
    expected_caller_did: &str,
    expected_channel_space_uri: &str,
    expected_group_did: &str,
    now: DateTime<Utc>,
) -> Result<(), ChannelAuthError> {
    if token.len() < MIN_DELEGATION_JWT_BYTES
        || token.len() > MAX_DELEGATION_JWT_BYTES
        || token.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ChannelAuthError::DelegationTokenRejected);
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ChannelAuthError::DelegationTokenRejected)?;
    if sig_bytes.len() < 64 {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ChannelAuthError::DelegationTokenRejected)?;
    let header: DelegationJwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ChannelAuthError::DelegationTokenRejected)?;
    if header.typ.as_deref() != Some(DELEGATION_JWT_TYP) {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    if header.kid.as_deref() != Some(DELEGATION_JWT_KID) {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    if !matches!(header.alg.as_deref(), Some("ES256" | "ES256K")) {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ChannelAuthError::DelegationTokenRejected)?;
    let payload: DelegationJwtPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ChannelAuthError::DelegationTokenRejected)?;
    if payload.iss.as_deref() != Some(expected_caller_did) {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    if payload.sub.as_deref() != Some(expected_channel_space_uri) {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    let expected_aud = format!("{expected_group_did}#atproto_pds");
    if payload.aud.as_ref().and_then(Value::as_str) != Some(expected_aud.as_str()) {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    let jti = payload
        .jti
        .as_deref()
        .ok_or(ChannelAuthError::DelegationTokenRejected)?;
    if jti.is_empty() || jti.len() > 256 {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    let iat = payload
        .iat
        .ok_or(ChannelAuthError::DelegationTokenRejected)?;
    let exp = payload
        .exp
        .ok_or(ChannelAuthError::DelegationTokenRejected)?;
    let now_unix = now.timestamp();
    if exp <= iat || exp <= now_unix || iat > now_unix + MAX_IAT_FUTURE_SKEW_SECS {
        return Err(ChannelAuthError::DelegationTokenRejected);
    }
    Ok(())
}

/// Outcome of a single `POST /xrpc/com.atproto.space.authorizeSpaceSync` exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizeSpaceSyncResponse {
    /// `200 OK` (returned sync credential immediately discarded/zeroized by transport).
    Authorized,
    /// `4xx` delegation token validation/replay error.
    TokenRejected,
    /// `4xx` Space/membership access denial (`SpaceNotFound`, `AccountNotAuthorized`, etc.).
    AccessDenied,
    /// `429 RateLimitExceeded` with positive `Retry-After` seconds.
    RateLimited { retry_after_secs: u64 },
    /// `5xx`, timeout, connect failure, DNS failure, or SSRF block.
    Unavailable,
}

/// Outbound transport seam for `com.atproto.space.authorizeSpaceSync`.
#[async_trait]
pub trait Od1cSpaceSyncTransport: Send + Sync {
    /// Resolve `group_did` to its canonical origin key (e.g. `https://groups.catbird.blue`).
    async fn resolve_origin(&self, group_did: &str) -> Result<String, ChannelAuthError>;

    /// Execute one `POST /xrpc/com.atproto.space.authorizeSpaceSync` call.
    async fn authorize_space_sync(
        &self,
        origin: &str,
        group_did: &str,
        channel_space_uri: &str,
        credential_key: &str,
        delegation_token: Option<&str>,
        shard_ip_hint: Option<&str>,
    ) -> AuthorizeSpaceSyncResponse;
}

/// Validate a non-overridden OD-1C target `authorizeSpaceSync` URL with an
/// explicit DNS resolver (strict HTTPS `:443`, blocks private/loopback/metadata/CGNAT).
pub fn validate_od1c_target_url_with_resolver<F>(
    origin_url: &str,
    resolve_host: F,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError>
where
    F: FnOnce(&str) -> Result<Vec<IpAddr>, String>,
{
    let target_url = format!(
        "{}{}",
        origin_url.trim_end_matches('/'),
        AUTHORIZE_SPACE_SYNC_PATH
    );
    validate_https_url_with_resolver(
        &target_url,
        Some(AUTHORIZE_SPACE_SYNC_PATH),
        false,
        resolve_host,
    )
}

/// SSRF-guarded production HTTP transport for `Od1cDelegationAuthorizer`.
pub struct SsrfGuardedOd1cTransport {
    connect_timeout: Duration,
    total_timeout: Duration,
    local_origin_overrides: HashMap<String, String>,
    loopback_client: reqwest::Client,
    origin_cache: Mutex<HashMap<String, (String, DateTime<Utc>)>>,
    clock: Arc<dyn Od1cClock>,
}

impl SsrfGuardedOd1cTransport {
    pub fn new(config: &Od1cConfig, clock: Arc<dyn Od1cClock>) -> Result<Self, String> {
        let connect_timeout = Duration::from_millis(config.connect_timeout_ms.max(100));
        let total_timeout = Duration::from_millis(config.total_timeout_ms.max(200));
        let loopback_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(total_timeout)
            .build()
            .map_err(|e| format!("failed to build OD-1C loopback HTTP client: {e}"))?;
        Ok(Self {
            connect_timeout,
            total_timeout,
            local_origin_overrides: config.local_origin_overrides.clone(),
            loopback_client,
            origin_cache: Mutex::new(HashMap::new()),
            clock,
        })
    }

    fn loopback_override_for(&self, group_did: &str, origin: &str) -> Option<&str> {
        self.local_origin_overrides
            .get(group_did)
            .or_else(|| {
                self.local_origin_overrides
                    .get(origin.trim_end_matches('/'))
            })
            .map(String::as_str)
    }

    async fn resolve_did_doc_pds_endpoint(
        &self,
        doc_url: &str,
    ) -> Result<String, ChannelAuthError> {
        let owned_url = doc_url.to_owned();
        let validated = tokio::task::spawn_blocking(move || {
            validate_https_url_with_resolver(&owned_url, None, false, system_dns_resolve)
        })
        .await
        .map_err(|_| ChannelAuthError::Unavailable)?
        .map_err(|_| ChannelAuthError::Unavailable)?;
        let client = pinned_http_client_builder(
            &validated.host,
            &validated.pinned_addrs,
            self.total_timeout,
        )
        .connect_timeout(self.connect_timeout)
        .build()
        .map_err(|_| ChannelAuthError::Unavailable)?;
        let resp = client
            .get(&validated.effective_url)
            .send()
            .await
            .map_err(|_| ChannelAuthError::Unavailable)?;
        if !resp.status().is_success() {
            return Err(ChannelAuthError::Unavailable);
        }
        let deadline = tokio::time::Instant::now() + self.total_timeout;
        let bytes = collect_bounded(
            resp,
            ResponseBodyBudget::new(DID_DOCUMENT_MAX_BYTES, deadline),
        )
        .await
        .map_err(|_| ChannelAuthError::Unavailable)?;
        let doc: Value =
            serde_json::from_slice(&bytes).map_err(|_| ChannelAuthError::Unavailable)?;
        let endpoint = doc
            .get("service")
            .and_then(Value::as_array)
            .and_then(|services| {
                services.iter().find_map(|svc| {
                    let id = svc.get("id").and_then(Value::as_str)?;
                    if id.ends_with("#atproto_pds") {
                        svc.get("serviceEndpoint").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
            })
            .ok_or(ChannelAuthError::Unavailable)?;
        canonical_origin_from_url(endpoint).ok_or(ChannelAuthError::Unavailable)
    }
}

fn canonical_origin_from_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    match parsed.port() {
        Some(port) => Some(format!("{}://{}:{}", parsed.scheme(), host, port)),
        None => Some(format!("{}://{}", parsed.scheme(), host)),
    }
}

fn classify_4xx_error_body(body: &[u8]) -> AuthorizeSpaceSyncResponse {
    let error_code = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned));
    match error_code.as_deref() {
        Some(
            "InvalidDelegationToken"
            | "ExpiredToken"
            | "JwtExpired"
            | "BadJwt"
            | "BadJwtSignature"
            | "InvalidToken",
        ) => AuthorizeSpaceSyncResponse::TokenRejected,
        _ => AuthorizeSpaceSyncResponse::AccessDenied,
    }
}

fn validate_authorize_space_sync_ok_body(bytes: &[u8]) -> bool {
    struct NonEmptyStringField;

    impl<'de> serde::de::Deserialize<'de> for NonEmptyStringField {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::de::Deserializer<'de>,
        {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = NonEmptyStringField;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a non-empty credential string")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    if v.trim().is_empty() {
                        Err(E::custom("empty credential"))
                    } else {
                        Ok(NonEmptyStringField)
                    }
                }
            }
            deserializer.deserialize_str(Visitor)
        }
    }

    struct OkResponseCheck;

    impl<'de> serde::de::Deserialize<'de> for OkResponseCheck {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::de::Deserializer<'de>,
        {
            struct MapVisitor;
            impl<'de> serde::de::Visitor<'de> for MapVisitor {
                type Value = OkResponseCheck;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON object with a non-empty credential string")
                }
                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut saw_credential = false;
                    while let Some(key) = map.next_key::<&str>()? {
                        if key == "credential" {
                            let _ = map.next_value::<NonEmptyStringField>()?;
                            saw_credential = true;
                        } else {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    if saw_credential {
                        Ok(OkResponseCheck)
                    } else {
                        Err(serde::de::Error::missing_field("credential"))
                    }
                }
            }
            deserializer.deserialize_map(MapVisitor)
        }
    }

    serde_json::from_slice::<OkResponseCheck>(bytes).is_ok()
}

fn parse_retry_after_header(headers: &reqwest::header::HeaderMap) -> u64 {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 300))
        .unwrap_or(5)
}

#[async_trait]
impl Od1cSpaceSyncTransport for SsrfGuardedOd1cTransport {
    async fn resolve_origin(&self, group_did: &str) -> Result<String, ChannelAuthError> {
        let bare = crate::identity::canonical_did(group_did);
        if self.local_origin_overrides.contains_key(bare) {
            if let Some((host_port, _)) = crate::identity::parse_did_web(bare) {
                return Ok(format!("https://{host_port}"));
            }
            return Ok(bare.to_owned());
        }
        let now = self.clock.now();
        if let Some((origin, expires_at)) = self
            .origin_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(bare)
            .cloned()
        {
            if now < expires_at {
                return Ok(origin);
            }
        }

        let resolved = if bare.starts_with("did:web:") {
            let (host_port, path) =
                crate::identity::parse_did_web(bare).ok_or(ChannelAuthError::Unavailable)?;
            let host_origin = format!("https://{host_port}");
            if path.is_empty() || self.local_origin_overrides.contains_key(&host_origin) {
                host_origin
            } else {
                let doc_url = crate::identity::did_web_document_url(bare)
                    .ok_or(ChannelAuthError::Unavailable)?;
                match self.resolve_did_doc_pds_endpoint(&doc_url).await {
                    Ok(ep) => ep,
                    Err(_) => host_origin,
                }
            }
        } else if bare.starts_with("did:plc:") {
            let plc_base = std::env::var("PLC_DIRECTORY_URL")
                .unwrap_or_else(|_| "https://plc.directory".to_owned());
            let doc_url = format!("{}/{}", plc_base.trim_end_matches('/'), bare);
            self.resolve_did_doc_pds_endpoint(&doc_url).await?
        } else {
            return Err(ChannelAuthError::Unavailable);
        };

        let mut cache = self.origin_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, (_, exp)| *exp > now);
        }
        cache.insert(
            bare.to_owned(),
            (
                resolved.clone(),
                now + ChronoDuration::seconds(DID_ORIGIN_CACHE_TTL_SECS),
            ),
        );
        Ok(resolved)
    }

    async fn authorize_space_sync(
        &self,
        origin: &str,
        group_did: &str,
        channel_space_uri: &str,
        credential_key: &str,
        delegation_token: Option<&str>,
        shard_ip_hint: Option<&str>,
    ) -> AuthorizeSpaceSyncResponse {
        let mut payload = json!({
            "space": channel_space_uri,
            "credentialKey": credential_key,
        });
        if let Some(tok) = delegation_token {
            payload["delegationToken"] = json!(tok);
        }

        let (client, target_url, attach_shard_header): (reqwest::Client, String, bool) =
            if let Some(override_origin) = self.loopback_override_for(group_did, origin) {
                (
                    self.loopback_client.clone(),
                    format!("{override_origin}{AUTHORIZE_SPACE_SYNC_PATH}"),
                    true,
                )
            } else {
                let origin_owned = origin.to_owned();
                let validated = match tokio::task::spawn_blocking(move || {
                    validate_od1c_target_url_with_resolver(&origin_owned, system_dns_resolve)
                })
                .await
                {
                    Ok(Ok(target)) => target,
                    _ => return AuthorizeSpaceSyncResponse::Unavailable,
                };
                let client = match pinned_http_client_builder(
                    &validated.host,
                    &validated.pinned_addrs,
                    self.total_timeout,
                )
                .connect_timeout(self.connect_timeout)
                .build()
                {
                    Ok(c) => c,
                    Err(_) => return AuthorizeSpaceSyncResponse::Unavailable,
                };
                (client, validated.effective_url, false)
            };

        let mut req = client.post(&target_url).json(&payload);
        if attach_shard_header {
            if let Some(ip_hint) = shard_ip_hint {
                req = req.header(OD1C_SHARD_IP_HEADER, ip_hint);
            }
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(_) => return AuthorizeSpaceSyncResponse::Unavailable,
        };
        let status = resp.status();
        let deadline = tokio::time::Instant::now() + self.total_timeout;
        if status == StatusCode::OK {
            // Require a complete bounded response body, validate that it is a JSON object
            // carrying a non-empty `"credential"` string without copying or logging the
            // secret, and immediately zeroize/drop the raw response buffer.
            let body = match collect_bounded(
                resp,
                ResponseBodyBudget::new(ORDINARY_DS_CONTROL_MAX_BYTES, deadline),
            )
            .await
            {
                Ok(b) => Zeroizing::new(b.to_vec()),
                Err(_) => return AuthorizeSpaceSyncResponse::Unavailable,
            };
            let valid = validate_authorize_space_sync_ok_body(&body);
            drop(body);
            return if valid {
                AuthorizeSpaceSyncResponse::Authorized
            } else {
                AuthorizeSpaceSyncResponse::Unavailable
            };
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after_secs = parse_retry_after_header(resp.headers());
            return AuthorizeSpaceSyncResponse::RateLimited { retry_after_secs };
        }
        if status == StatusCode::REQUEST_TIMEOUT || status == StatusCode::TOO_EARLY {
            // Transient statuses, not an answer about this member's access.
            return AuthorizeSpaceSyncResponse::Unavailable;
        }
        if status.is_client_error() {
            let body = collect_bounded(
                resp,
                ResponseBodyBudget::new(ERROR_RESPONSE_MAX_BYTES, deadline),
            )
            .await
            .unwrap_or_default();
            return classify_4xx_error_body(&body);
        }
        AuthorizeSpaceSyncResponse::Unavailable
    }
}

#[derive(Debug, Clone, Copy)]
struct PositiveCacheEntry {
    fresh_until: DateTime<Utc>,
    stale_grace_until: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy)]
struct PublicReadCacheEntry {
    is_public_read: bool,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct OriginRateWindow {
    all_requests: VecDeque<DateTime<Utc>>,
    join_requests: VecDeque<DateTime<Utc>>,
}

#[derive(Debug, Default)]
struct OriginCircuitBreaker {
    consecutive_failures: u32,
    open_until: Option<DateTime<Utc>>,
    /// Short per-origin backoff set ONLY on genuine `Unavailable` (5xx / network
    /// timeout / malformed 200 OK) — NEVER set on `429 RateLimited` or `4xx`.
    /// Prevents active leaves inside Policy B 15-min grace from being falsely
    /// throttled with local `429` by the 1/min per-caller cap before the circuit
    /// breaker reaches its failure threshold.
    unavailable_grace_until: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct Od1cState {
    positive_cache: HashMap<(String, String), PositiveCacheEntry>,
    negative_cache: HashMap<(String, String), DateTime<Utc>>,
    public_read_cache: HashMap<String, PublicReadCacheEntry>,
    per_caller_windows: HashMap<(String, String), VecDeque<DateTime<Utc>>>,
    per_origin_windows: HashMap<String, OriginRateWindow>,
    circuit_breakers: HashMap<String, OriginCircuitBreaker>,
    origin_semaphores: HashMap<String, Arc<Semaphore>>,
}

/// Wave 4 `OD-1C` delegation-token [`ChannelMembershipAuthorizer`].
pub struct Od1cDelegationAuthorizer {
    config: Od1cConfig,
    clock: Arc<dyn Od1cClock>,
    transport: Arc<dyn Od1cSpaceSyncTransport>,
    state: Mutex<Od1cState>,
}

impl Od1cDelegationAuthorizer {
    /// Construct production `Od1cDelegationAuthorizer` using SSRF-guarded HTTP transport.
    pub fn from_config(config: Od1cConfig) -> Result<Self, String> {
        let clock: Arc<dyn Od1cClock> = Arc::new(SystemOd1cClock);
        let transport: Arc<dyn Od1cSpaceSyncTransport> =
            Arc::new(SsrfGuardedOd1cTransport::new(&config, Arc::clone(&clock))?);
        Ok(Self::with_dependencies(config, clock, transport))
    }

    /// Construct `Od1cDelegationAuthorizer` from process environment variables.
    pub fn from_env() -> Result<Self, String> {
        let config = Od1cConfig::from_env()?;
        Self::from_config(config)
    }

    /// Construct `Od1cDelegationAuthorizer` with an explicit clock and transport
    /// (used for deterministic unit tests and local loopback integration tests).
    pub fn with_dependencies(
        config: Od1cConfig,
        clock: Arc<dyn Od1cClock>,
        transport: Arc<dyn Od1cSpaceSyncTransport>,
    ) -> Self {
        Self {
            config,
            clock,
            transport,
            state: Mutex::new(Od1cState::default()),
        }
    }

    /// Construct `Od1cDelegationAuthorizer` with production SSRF-guarded HTTP
    /// transport and a custom clock (for PG16 loopback tests with time control).
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_http_transport_and_clock(
        config: Od1cConfig,
        clock: Arc<dyn Od1cClock>,
    ) -> Result<Self, String> {
        let transport: Arc<dyn Od1cSpaceSyncTransport> =
            Arc::new(SsrfGuardedOd1cTransport::new(&config, Arc::clone(&clock))?);
        Ok(Self::with_dependencies(config, clock, transport))
    }

    fn jitter_secs(min_secs: u64, max_secs: u64) -> i64 {
        let lo = min_secs.min(max_secs);
        let hi = min_secs.max(max_secs);
        if lo == hi {
            return lo as i64;
        }
        let span = hi.saturating_sub(lo).saturating_add(1);
        let mut buf = [0u8; 8];
        if getrandom::fill(&mut buf).is_err() {
            return lo as i64;
        }
        (lo + (u64::from_le_bytes(buf) % span)) as i64
    }

    fn origin_semaphore(&self, origin: &str) -> Arc<Semaphore> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .origin_semaphores
            .entry(origin.to_owned())
            .or_insert_with(|| {
                Arc::new(Semaphore::new(self.config.max_concurrent_per_origin.max(1)))
            })
            .clone()
    }

    async fn acquire_origin_permit(
        &self,
        origin: &str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, ChannelAuthError> {
        let sem = self.origin_semaphore(origin);
        let wait = Duration::from_millis(self.config.connect_timeout_ms.max(100));
        tokio::time::timeout(wait, sem.acquire_owned())
            .await
            .map_err(|_| ChannelAuthError::Unavailable)?
            .map_err(|_| ChannelAuthError::Unavailable)
    }

    fn is_circuit_open(&self, origin: &str, now: DateTime<Utc>) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .circuit_breakers
            .get(origin)
            .and_then(|cb| cb.open_until)
            .is_some_and(|until| now < until)
    }

    fn is_origin_in_unavailable_grace(&self, origin: &str, now: DateTime<Utc>) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .circuit_breakers
            .get(origin)
            .and_then(|cb| cb.unavailable_grace_until)
            .is_some_and(|until| now < until)
    }

    fn record_origin_success(&self, origin: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cb) = state.circuit_breakers.get_mut(origin) {
            cb.consecutive_failures = 0;
            cb.open_until = None;
            cb.unavailable_grace_until = None;
        }
    }

    fn clear_origin_unavailable_grace(&self, origin: &str) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cb) = state.circuit_breakers.get_mut(origin) {
            cb.unavailable_grace_until = None;
        }
    }

    fn record_origin_unavailable(&self, origin: &str, now: DateTime<Utc>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cb = state.circuit_breakers.entry(origin.to_owned()).or_default();
        cb.consecutive_failures = cb.consecutive_failures.saturating_add(1);
        let grace_secs = self
            .config
            .per_caller_window_secs
            .max(self.config.circuit_breaker_open_secs)
            .max(1) as i64;
        cb.unavailable_grace_until = Some(now + ChronoDuration::seconds(grace_secs));
        if cb.consecutive_failures >= self.config.circuit_breaker_failure_threshold.max(1) {
            cb.open_until =
                Some(now + ChronoDuration::seconds(self.config.circuit_breaker_open_secs as i64));
        }
    }

    /// Atomically enforce per-`(callerDid, spaceUri)` redemption cap (`<= 1/min`)
    /// AND per-origin outbound cap (`<= 2,400/5m` with 80% reserved for active leaves).
    fn try_consume_redemption_budgets(
        &self,
        caller_did: &str,
        space_uri: &str,
        origin: &str,
        is_active_leaf: bool,
        now: DateTime<Utc>,
    ) -> Result<(), ChannelAuthError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let caller_window = ChronoDuration::seconds(self.config.per_caller_window_secs as i64);
        let origin_window = ChronoDuration::seconds(self.config.per_origin_window_secs as i64);
        let caller_key = (caller_did.to_owned(), space_uri.to_owned());

        // 1. Check per-caller window first (without mutating origin budget on failure).
        if let Some(q) = state.per_caller_windows.get_mut(&caller_key) {
            while q.front().is_some_and(|ts| now - *ts >= caller_window) {
                q.pop_front();
            }
            if q.len() >= self.config.per_caller_max_redemptions as usize {
                let retry_after = q
                    .front()
                    .map(|oldest| ((*oldest + caller_window) - now).num_seconds().max(1) as u64)
                    .unwrap_or(self.config.per_caller_window_secs.max(1));
                return Err(ChannelAuthError::RateLimited {
                    retry_after_secs: retry_after,
                });
            }
        }

        // 2. Check per-origin window (enforcing strict active-leaf reservation).
        let total_cap = self.config.per_origin_max_requests as usize;
        let join_cap = self.config.join_lane_cap() as usize;
        if state.per_origin_windows.len() >= MAX_CACHE_ENTRIES {
            state.per_origin_windows.retain(|_, window| {
                window
                    .all_requests
                    .back()
                    .is_some_and(|ts| now - *ts < origin_window)
            });
        }
        let origin_entry = state
            .per_origin_windows
            .entry(origin.to_owned())
            .or_default();
        while origin_entry
            .all_requests
            .front()
            .is_some_and(|ts| now - *ts >= origin_window)
        {
            origin_entry.all_requests.pop_front();
        }
        while origin_entry
            .join_requests
            .front()
            .is_some_and(|ts| now - *ts >= origin_window)
        {
            origin_entry.join_requests.pop_front();
        }
        if origin_entry.all_requests.len() >= total_cap {
            let retry_after = origin_entry
                .all_requests
                .front()
                .map(|oldest| ((*oldest + origin_window) - now).num_seconds().max(1) as u64)
                .unwrap_or(5);
            return Err(ChannelAuthError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        if !is_active_leaf && origin_entry.join_requests.len() >= join_cap {
            let retry_after = origin_entry
                .join_requests
                .front()
                .map(|oldest| ((*oldest + origin_window) - now).num_seconds().max(1) as u64)
                .unwrap_or(5);
            return Err(ChannelAuthError::RateLimited {
                retry_after_secs: retry_after,
            });
        }

        // 3. Both checks passed: commit both reservations atomically.
        origin_entry.all_requests.push_back(now);
        if !is_active_leaf {
            origin_entry.join_requests.push_back(now);
        }
        if state.per_caller_windows.len() >= MAX_CACHE_ENTRIES {
            // Windows are only trimmed when their caller returns, so judge by the newest entry.
            state
                .per_caller_windows
                .retain(|_, q| q.back().is_some_and(|ts| now - *ts < caller_window));
        }
        state
            .per_caller_windows
            .entry(caller_key)
            .or_default()
            .push_back(now);
        Ok(())
    }

    /// Consume per-origin outbound budget for an unauthenticated `publicRead` probe
    /// (does NOT consume per-caller redemption cap).
    fn try_consume_probe_budget(
        &self,
        origin: &str,
        is_active_leaf: bool,
        now: DateTime<Utc>,
    ) -> Result<(), ChannelAuthError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let origin_window = ChronoDuration::seconds(self.config.per_origin_window_secs as i64);
        let total_cap = self.config.per_origin_max_requests as usize;
        let join_cap = self.config.join_lane_cap() as usize;
        if state.per_origin_windows.len() >= MAX_CACHE_ENTRIES {
            state.per_origin_windows.retain(|_, window| {
                window
                    .all_requests
                    .back()
                    .is_some_and(|ts| now - *ts < origin_window)
            });
        }
        let origin_entry = state
            .per_origin_windows
            .entry(origin.to_owned())
            .or_default();
        while origin_entry
            .all_requests
            .front()
            .is_some_and(|ts| now - *ts >= origin_window)
        {
            origin_entry.all_requests.pop_front();
        }
        while origin_entry
            .join_requests
            .front()
            .is_some_and(|ts| now - *ts >= origin_window)
        {
            origin_entry.join_requests.pop_front();
        }
        if origin_entry.all_requests.len() >= total_cap {
            let retry_after = origin_entry
                .all_requests
                .front()
                .map(|oldest| ((*oldest + origin_window) - now).num_seconds().max(1) as u64)
                .unwrap_or(5);
            return Err(ChannelAuthError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        if !is_active_leaf && origin_entry.join_requests.len() >= join_cap {
            let retry_after = origin_entry
                .join_requests
                .front()
                .map(|oldest| ((*oldest + origin_window) - now).num_seconds().max(1) as u64)
                .unwrap_or(5);
            return Err(ChannelAuthError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        origin_entry.all_requests.push_back(now);
        if !is_active_leaf {
            origin_entry.join_requests.push_back(now);
        }
        Ok(())
    }

    fn record_public_read_result(
        &self,
        channel_space_uri: &str,
        is_public_read: bool,
        now: DateTime<Utc>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.public_read_cache.len() >= MAX_CACHE_ENTRIES {
            state.public_read_cache.retain(|_, v| v.expires_at > now);
        }
        state.public_read_cache.insert(
            channel_space_uri.to_owned(),
            PublicReadCacheEntry {
                is_public_read,
                expires_at: now
                    + ChronoDuration::seconds(self.config.public_read_probe_ttl_secs as i64),
            },
        );
        if is_public_read {
            // Immediately invalidate ALL cached positive grants for this Space!
            state
                .positive_cache
                .retain(|(_, space), _| space != channel_space_uri);
        }
    }

    fn record_positive_grant(&self, actor_did: &str, channel_space_uri: &str, now: DateTime<Utc>) {
        let fresh_ttl = Self::jitter_secs(
            self.config.positive_cache_min_secs,
            self.config.positive_cache_max_secs,
        );
        let entry = PositiveCacheEntry {
            fresh_until: now + ChronoDuration::seconds(fresh_ttl),
            stale_grace_until: now
                + ChronoDuration::seconds(self.config.stale_allow_grace_secs as i64),
        };
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (actor_did.to_owned(), channel_space_uri.to_owned());
        state.negative_cache.remove(&key);
        if state.positive_cache.len() >= MAX_CACHE_ENTRIES {
            state
                .positive_cache
                .retain(|_, v| v.stale_grace_until > now);
        }
        state.positive_cache.insert(key, entry);
    }

    fn record_negative_denial(&self, actor_did: &str, channel_space_uri: &str, now: DateTime<Utc>) {
        let neg_ttl = Self::jitter_secs(
            self.config.negative_cache_min_secs,
            self.config.negative_cache_max_secs,
        );
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (actor_did.to_owned(), channel_space_uri.to_owned());
        state.positive_cache.remove(&key);
        if state.negative_cache.len() >= MAX_CACHE_ENTRIES {
            state.negative_cache.retain(|_, exp| *exp > now);
        }
        state
            .negative_cache
            .insert(key, now + ChronoDuration::seconds(neg_ttl));
    }

    async fn run_live_public_read_probe(
        &self,
        origin: &str,
        binding: &ChannelWorkspaceBinding,
        is_active_leaf: bool,
        now: DateTime<Utc>,
        for_binding_registration: bool,
    ) -> Result<(), ChannelAuthError> {
        self.try_consume_probe_budget(origin, is_active_leaf, now)?;
        let _permit = self.acquire_origin_permit(origin).await?;
        let cred_key = generate_throwaway_p256_did_key()?;
        let shard_hint = compute_shard_ip_hint(&binding.channel_space_uri);
        match self
            .transport
            .authorize_space_sync(
                origin,
                &binding.group_did,
                &binding.channel_space_uri,
                &cred_key,
                None,
                Some(&shard_hint),
            )
            .await
        {
            AuthorizeSpaceSyncResponse::Authorized => {
                self.record_origin_success(origin);
                self.record_public_read_result(&binding.channel_space_uri, true, now);
                Err(if for_binding_registration {
                    ChannelAuthError::PublicReadSpaceForbidden
                } else {
                    ChannelAuthError::AccessDenied
                })
            }
            AuthorizeSpaceSyncResponse::AccessDenied
            | AuthorizeSpaceSyncResponse::TokenRejected => {
                self.record_origin_success(origin);
                self.record_public_read_result(&binding.channel_space_uri, false, now);
                Ok(())
            }
            AuthorizeSpaceSyncResponse::RateLimited { retry_after_secs } => {
                self.clear_origin_unavailable_grace(origin);
                Err(ChannelAuthError::RateLimited { retry_after_secs })
            }
            AuthorizeSpaceSyncResponse::Unavailable => {
                self.record_origin_unavailable(origin, now);
                Err(ChannelAuthError::Unavailable)
            }
        }
    }
}

#[async_trait]
impl ChannelMembershipAuthorizer for Od1cDelegationAuthorizer {
    async fn verify_workspace_binding(
        &self,
        binding: &ChannelWorkspaceBinding,
    ) -> Result<(), ChannelAuthError> {
        let now = self.clock.now();
        let origin = self.transport.resolve_origin(&binding.group_did).await?;
        if self.is_circuit_open(&origin, now) {
            return Err(ChannelAuthError::Unavailable);
        }
        self.run_live_public_read_probe(&origin, binding, true, now, true)
            .await
    }

    async fn authorize_join(
        &self,
        ctx: &ChannelJoinContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError> {
        let Some(binding) = ctx.workspace_binding.as_ref() else {
            return Ok(ChannelAuthDecision { stale_allow: false });
        };
        let now = self.clock.now();

        // 1. Joins ALWAYS require a fresh delegation token and local JWT validation first.
        let token = ctx
            .delegation_token
            .as_deref()
            .ok_or(ChannelAuthError::AuthorizationRequired)?;
        validate_delegation_jwt_locally(
            token,
            &ctx.actor_did,
            &binding.channel_space_uri,
            &binding.group_did,
            now,
        )?;

        // 2. Check cached publicRead=true and negative cache before network calls.
        let (cached_public_read, neg_denied) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let pr = state
                .public_read_cache
                .get(&binding.channel_space_uri)
                .copied();
            let neg = state
                .negative_cache
                .get(&(ctx.actor_did.clone(), binding.channel_space_uri.clone()))
                .is_some_and(|exp| now < *exp);
            (pr, neg)
        };
        if cached_public_read.is_some_and(|e| e.is_public_read && now < e.expires_at) {
            return Err(ChannelAuthError::AccessDenied);
        }
        if neg_denied {
            return Err(ChannelAuthError::AccessDenied);
        }

        // 3. Resolve origin and check circuit breaker (joins NEVER stale-allow).
        let origin = self.transport.resolve_origin(&binding.group_did).await?;
        if self.is_circuit_open(&origin, now) {
            return Err(ChannelAuthError::Unavailable);
        }

        // 4. Periodic 5-min publicRead probe if absent or expired.
        if cached_public_read.is_none_or(|e| now >= e.expires_at) {
            self.run_live_public_read_probe(&origin, binding, false, now, false)
                .await?;
        }

        // 5. Enforce per-caller (<= 1/min) & per-origin (join lane <= 20%) budgets.
        self.try_consume_redemption_budgets(
            &ctx.actor_did,
            &binding.channel_space_uri,
            &origin,
            false,
            now,
        )?;

        // 6. Live redemption with a fresh throwaway P-256 credentialKey.
        let _permit = self.acquire_origin_permit(&origin).await?;
        let cred_key = generate_throwaway_p256_did_key()?;
        let shard_hint = compute_shard_ip_hint(&ctx.actor_did);
        match self
            .transport
            .authorize_space_sync(
                &origin,
                &binding.group_did,
                &binding.channel_space_uri,
                &cred_key,
                Some(token),
                Some(&shard_hint),
            )
            .await
        {
            AuthorizeSpaceSyncResponse::Authorized => {
                self.record_origin_success(&origin);
                self.record_positive_grant(&ctx.actor_did, &binding.channel_space_uri, now);
                Ok(ChannelAuthDecision { stale_allow: false })
            }
            AuthorizeSpaceSyncResponse::TokenRejected => {
                self.record_origin_success(&origin);
                Err(ChannelAuthError::DelegationTokenRejected)
            }
            AuthorizeSpaceSyncResponse::AccessDenied => {
                self.record_origin_success(&origin);
                self.record_negative_denial(&ctx.actor_did, &binding.channel_space_uri, now);
                Err(ChannelAuthError::AccessDenied)
            }
            AuthorizeSpaceSyncResponse::RateLimited { retry_after_secs } => {
                self.clear_origin_unavailable_grace(&origin);
                Err(ChannelAuthError::RateLimited { retry_after_secs })
            }
            AuthorizeSpaceSyncResponse::Unavailable => {
                self.record_origin_unavailable(&origin, now);
                Err(ChannelAuthError::Unavailable)
            }
        }
    }

    async fn authorize_send(
        &self,
        ctx: &ChannelSendContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError> {
        let Some(binding) = ctx.workspace_binding.as_ref() else {
            return Ok(ChannelAuthDecision { stale_allow: false });
        };
        let now = self.clock.now();

        let (cached_public_read, neg_denied, pos_entry) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let pr = state
                .public_read_cache
                .get(&binding.channel_space_uri)
                .copied();
            let key = (ctx.actor_did.clone(), binding.channel_space_uri.clone());
            let neg = state.negative_cache.get(&key).is_some_and(|exp| now < *exp);
            let pos = state.positive_cache.get(&key).copied();
            (pr, neg, pos)
        };

        // Fail closed immediately on known publicRead: true or negative cache.
        if cached_public_read.is_some_and(|e| e.is_public_read && now < e.expires_at) {
            return Err(ChannelAuthError::AccessDenied);
        }
        if neg_denied {
            return Err(ChannelAuthError::AccessDenied);
        }

        let has_fresh_positive = pos_entry.is_some_and(|e| now < e.fresh_until);
        let eligible_for_stale_grace = ctx.allow_stale_grace
            && ctx.has_active_leaf
            && pos_entry.is_some_and(|e| now < e.stale_grace_until);

        // Periodic 5-min publicRead probe runs even before serving warm positive cache
        // so flipping a Space to publicRead: true immediately evicts all cached grants.
        let mut resolved_origin: Option<String> = None;
        if cached_public_read.is_none_or(|e| now >= e.expires_at) {
            let origin = match self.transport.resolve_origin(&binding.group_did).await {
                Ok(o) => o,
                Err(ChannelAuthError::Unavailable) if eligible_for_stale_grace => {
                    return Ok(ChannelAuthDecision { stale_allow: true });
                }
                Err(err) => return Err(err),
            };
            if self.is_circuit_open(&origin, now) {
                if eligible_for_stale_grace {
                    return Ok(ChannelAuthDecision { stale_allow: true });
                }
                return Err(ChannelAuthError::Unavailable);
            }
            match self
                .run_live_public_read_probe(&origin, binding, ctx.has_active_leaf, now, false)
                .await
            {
                Ok(()) => {
                    resolved_origin = Some(origin);
                }
                Err(ChannelAuthError::Unavailable) if eligible_for_stale_grace => {
                    return Ok(ChannelAuthDecision { stale_allow: true });
                }
                Err(err) => return Err(err),
            }
        }

        // Warm positive cache hit (4–6 min jittered TTL): zero network calls required.
        if has_fresh_positive {
            return Ok(ChannelAuthDecision { stale_allow: false });
        }

        // If caller explicitly supplied a delegation token, validate it locally BEFORE
        // checking circuit breakers or budgets so invalid JWTs always fail closed.
        if let Some(token) = ctx.delegation_token.as_deref() {
            validate_delegation_jwt_locally(
                token,
                &ctx.actor_did,
                &binding.channel_space_uri,
                &binding.group_did,
                now,
            )?;
        }

        let origin = match resolved_origin {
            Some(o) => o,
            None => match self.transport.resolve_origin(&binding.group_did).await {
                Ok(o) => o,
                Err(ChannelAuthError::Unavailable) if eligible_for_stale_grace => {
                    return Ok(ChannelAuthDecision { stale_allow: true });
                }
                Err(err) => return Err(err),
            },
        };

        // If circuit breaker is already open for this host, apply Policy B immediately
        // without wasting a client's single-use delegation token.
        if self.is_circuit_open(&origin, now) {
            if eligible_for_stale_grace {
                return Ok(ChannelAuthDecision { stale_allow: true });
            }
            return Err(ChannelAuthError::Unavailable);
        }

        // If this origin just returned genuine `Unavailable` (5xx / timeout — NEVER 429)
        // within the per-caller cooldown window, honor Policy B 15-min stale-allow for
        // eligible active leaves BEFORE checking the local 1/min per-caller cap so
        // consecutive sends are not falsely throttled with 429 before the breaker trips.
        if eligible_for_stale_grace && self.is_origin_in_unavailable_grace(&origin, now) {
            return Ok(ChannelAuthDecision { stale_allow: true });
        }

        let token = ctx
            .delegation_token
            .as_deref()
            .ok_or(ChannelAuthError::AuthorizationRequired)?;

        // Enforce per-caller (<= 1/min) & per-origin (active-leaf priority) caps.
        // Rate-limit denials NEVER grant Policy B stale-allow.
        self.try_consume_redemption_budgets(
            &ctx.actor_did,
            &binding.channel_space_uri,
            &origin,
            ctx.has_active_leaf,
            now,
        )?;

        let _permit = match self.acquire_origin_permit(&origin).await {
            Ok(p) => p,
            Err(ChannelAuthError::Unavailable) if eligible_for_stale_grace => {
                return Ok(ChannelAuthDecision { stale_allow: true });
            }
            Err(err) => return Err(err),
        };
        let cred_key = generate_throwaway_p256_did_key()?;
        let shard_hint = compute_shard_ip_hint(&ctx.actor_did);
        match self
            .transport
            .authorize_space_sync(
                &origin,
                &binding.group_did,
                &binding.channel_space_uri,
                &cred_key,
                Some(token),
                Some(&shard_hint),
            )
            .await
        {
            AuthorizeSpaceSyncResponse::Authorized => {
                self.record_origin_success(&origin);
                self.record_positive_grant(&ctx.actor_did, &binding.channel_space_uri, now);
                Ok(ChannelAuthDecision { stale_allow: false })
            }
            AuthorizeSpaceSyncResponse::TokenRejected => {
                self.record_origin_success(&origin);
                Err(ChannelAuthError::DelegationTokenRejected)
            }
            AuthorizeSpaceSyncResponse::AccessDenied => {
                self.record_origin_success(&origin);
                self.record_negative_denial(&ctx.actor_did, &binding.channel_space_uri, now);
                Err(ChannelAuthError::AccessDenied)
            }
            AuthorizeSpaceSyncResponse::RateLimited { retry_after_secs } => {
                // 429 NEVER trips the circuit breaker and NEVER grants Policy B stale-allow!
                self.clear_origin_unavailable_grace(&origin);
                Err(ChannelAuthError::RateLimited { retry_after_secs })
            }
            AuthorizeSpaceSyncResponse::Unavailable => {
                self.record_origin_unavailable(&origin, now);
                if eligible_for_stale_grace {
                    Ok(ChannelAuthDecision { stale_allow: true })
                } else {
                    Err(ChannelAuthError::Unavailable)
                }
            }
        }
    }

    fn enforces_workspace_binding(&self) -> bool {
        true
    }

    fn mode_name(&self) -> &'static str {
        "od1c-delegation"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uuid::Uuid;

    const GROUP_DID: &str = "did:plc:group1234567890abcdefgh";
    const ALICE_DID: &str = "did:plc:alice0000000000000000000";
    const BOB_DID: &str = "did:plc:bob000000000000000000000";
    const SPACE_URI: &str =
        "at:space/did:plc:group1234567890abcdefgh/blue.catbird.chat.channels/default";

    fn sample_binding() -> ChannelWorkspaceBinding {
        ChannelWorkspaceBinding {
            group_did: GROUP_DID.to_owned(),
            channel_space_uri: SPACE_URI.to_owned(),
            channel_rkey: "3l7xgeneral001".to_owned(),
            channel_mode: Some("mls".to_owned()),
            history_policy: Some("shared".to_owned()),
            post_policy: Some("allMembers".to_owned()),
            predecessor_conversation_id: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_jwt(
        typ: &str,
        kid: &str,
        alg: &str,
        iss: &str,
        sub: &str,
        aud: &str,
        jti: &str,
        iat: i64,
        exp: i64,
    ) -> String {
        let header = json!({ "typ": typ, "kid": kid, "alg": alg });
        let payload = json!({
            "iss": iss,
            "sub": sub,
            "aud": aud,
            "jti": jti,
            "iat": iat,
            "exp": exp,
        });
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let s = URL_SAFE_NO_PAD.encode([0x42u8; 64]);
        format!("{h}.{p}.{s}")
    }

    fn valid_jwt(caller: &str, now: DateTime<Utc>, jti: &str) -> String {
        make_jwt(
            DELEGATION_JWT_TYP,
            DELEGATION_JWT_KID,
            "ES256K",
            caller,
            SPACE_URI,
            &format!("{GROUP_DID}#atproto_pds"),
            jti,
            now.timestamp() - 5,
            now.timestamp() + 120,
        )
    }

    struct MockTransport {
        probe_response: Mutex<AuthorizeSpaceSyncResponse>,
        redeem_response: Mutex<AuthorizeSpaceSyncResponse>,
        per_token_responses: Mutex<HashMap<String, AuthorizeSpaceSyncResponse>>,
        probe_calls: AtomicUsize,
        redeem_calls: AtomicUsize,
        seen_credential_keys: Mutex<Vec<String>>,
    }

    impl MockTransport {
        fn new() -> Self {
            Self {
                probe_response: Mutex::new(AuthorizeSpaceSyncResponse::AccessDenied),
                redeem_response: Mutex::new(AuthorizeSpaceSyncResponse::Authorized),
                per_token_responses: Mutex::new(HashMap::new()),
                probe_calls: AtomicUsize::new(0),
                redeem_calls: AtomicUsize::new(0),
                seen_credential_keys: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl Od1cSpaceSyncTransport for MockTransport {
        async fn resolve_origin(&self, _group_did: &str) -> Result<String, ChannelAuthError> {
            Ok("https://groups.catbird.blue".to_owned())
        }

        async fn authorize_space_sync(
            &self,
            _origin: &str,
            _group_did: &str,
            _channel_space_uri: &str,
            credential_key: &str,
            delegation_token: Option<&str>,
            _shard_ip_hint: Option<&str>,
        ) -> AuthorizeSpaceSyncResponse {
            self.seen_credential_keys
                .lock()
                .unwrap()
                .push(credential_key.to_owned());
            match delegation_token {
                None => {
                    self.probe_calls.fetch_add(1, Ordering::SeqCst);
                    *self.probe_response.lock().unwrap()
                }
                Some(tok) => {
                    self.redeem_calls.fetch_add(1, Ordering::SeqCst);
                    if let Some(resp) = self.per_token_responses.lock().unwrap().get(tok).copied() {
                        return resp;
                    }
                    *self.redeem_response.lock().unwrap()
                }
            }
        }
    }

    fn send_ctx(actor: &str, has_active_leaf: bool, token: Option<String>) -> ChannelSendContext {
        ChannelSendContext {
            conversation_id: Uuid::new_v4(),
            actor_did: actor.to_owned(),
            actor_device_id: Uuid::new_v4(),
            has_active_leaf,
            allow_stale_grace: true,
            delegation_token: token,
            workspace_binding: Some(sample_binding()),
        }
    }

    fn join_ctx(actor: &str, token: Option<String>) -> ChannelJoinContext {
        ChannelJoinContext {
            conversation_id: Uuid::new_v4(),
            actor_did: actor.to_owned(),
            actor_device_id: Uuid::new_v4(),
            delegation_token: token,
            workspace_binding: Some(sample_binding()),
        }
    }

    #[tokio::test]
    async fn test_od1c_429_never_grants_stale_allow_and_respects_per_caller_budget() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            clock.clone(),
            transport.clone(),
        );

        // 1. Seed a verified positive cache entry for active leaf Alice at t=0.
        let tok0 = valid_jwt(ALICE_DID, clock.now(), "jti-0");
        let decision = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok0)))
            .await
            .expect("initial send authorized");
        assert!(!decision.stale_allow);
        assert_eq!(transport.redeem_calls.load(Ordering::SeqCst), 1);

        // 2. Advance past max 6-min positive cache TTL (365s), still well inside 15-min grace.
        //    Group-host returns 429 RateLimitExceeded with Retry-After: 17.
        clock.advance_secs(365);
        *transport.redeem_response.lock().unwrap() = AuthorizeSpaceSyncResponse::RateLimited {
            retry_after_secs: 17,
        };

        let tok1 = valid_jwt(ALICE_DID, clock.now(), "jti-1");
        let err = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok1)))
            .await
            .expect_err("429 MUST NOT grant Policy B stale-allow");
        assert_eq!(
            err,
            ChannelAuthError::RateLimited {
                retry_after_secs: 17
            }
        );
        assert_eq!(transport.redeem_calls.load(Ordering::SeqCst), 2);

        // 3. Immediate retry 1s later is blocked locally by per-(callerDid, spaceUri) 1/min budget
        //    without even touching the group-host, and still NEVER grants stale-allow.
        clock.advance_secs(1);
        let tok2 = valid_jwt(ALICE_DID, clock.now(), "jti-2");
        let err2 = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok2)))
            .await
            .expect_err("per-caller 1/min budget MUST reject before transport");
        assert!(matches!(
            err2,
            ChannelAuthError::RateLimited {
                retry_after_secs: 50..=60
            }
        ));
        assert_eq!(
            transport.redeem_calls.load(Ordering::SeqCst),
            2,
            "per-caller budget must block before outbound transport call"
        );

        // 4. After 60s caller window expires, group-host is reachable again (circuit breaker was NOT tripped by 429).
        clock.advance_secs(60);
        *transport.redeem_response.lock().unwrap() = AuthorizeSpaceSyncResponse::Authorized;
        let tok3 = valid_jwt(ALICE_DID, clock.now(), "jti-3");
        let ok = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok3)))
            .await
            .expect("429 must not trip circuit breaker");
        assert!(!ok.stale_allow);
        assert_eq!(transport.redeem_calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_od1c_ejection_blocks_join_immediately_and_send_after_cache() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            clock.clone(),
            transport.clone(),
        );

        // Seed positive cache for Alice (active leaf).
        let tok_a0 = valid_jwt(ALICE_DID, clock.now(), "jti-a0");
        auth.authorize_send(&send_ctx(ALICE_DID, true, Some(tok_a0)))
            .await
            .expect("alice initial send");

        // Workspace ejects both Alice and Bob at t=10s -> group-host returns 400 SpaceNotFound.
        clock.advance_secs(10);
        *transport.redeem_response.lock().unwrap() = AuthorizeSpaceSyncResponse::AccessDenied;

        // Bob's joinAdd fails IMMEDIATELY (live redemption, never cached).
        let tok_b0 = valid_jwt(BOB_DID, clock.now(), "jti-b0");
        let join_err = auth
            .authorize_join(&join_ctx(BOB_DID, Some(tok_b0)))
            .await
            .expect_err("ejected join must fail immediately");
        assert_eq!(join_err, ChannelAuthError::AccessDenied);

        // Alice's send still succeeds during warm 4-6m positive cache (t=10s < 240s).
        let cached_ok = auth
            .authorize_send(&send_ctx(ALICE_DID, true, None))
            .await
            .expect("warm positive cache permits send until TTL expiry");
        assert!(!cached_ok.stale_allow);

        // Once cache expires (t=375s > 360s), Alice's send requires fresh redemption and fails closed!
        clock.advance_secs(365);
        let tok_a1 = valid_jwt(ALICE_DID, clock.now(), "jti-a1");
        let send_err = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok_a1)))
            .await
            .expect_err("ejected send must fail closed after cache expiry");
        assert_eq!(send_err, ChannelAuthError::AccessDenied);

        // Negative cache blocks immediate retry for 60-300s without hitting group-host again.
        let calls_before = transport.redeem_calls.load(Ordering::SeqCst);
        clock.advance_secs(5);
        let tok_a2 = valid_jwt(ALICE_DID, clock.now(), "jti-a2");
        let neg_err = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok_a2)))
            .await
            .expect_err("negative cache must block retry");
        assert_eq!(neg_err, ChannelAuthError::AccessDenied);
        assert_eq!(transport.redeem_calls.load(Ordering::SeqCst), calls_before);
    }

    #[tokio::test]
    async fn test_od1c_public_read_space_rejected() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            clock.clone(),
            transport.clone(),
        );

        // 1. Space with publicRead: true (unauthenticated authorizeSpaceSync returns 200 OK)
        //    is rejected at setWorkspaceBinding / createConversation.
        *transport.probe_response.lock().unwrap() = AuthorizeSpaceSyncResponse::Authorized;
        let bind_err = auth
            .verify_workspace_binding(&sample_binding())
            .await
            .expect_err("publicRead: true space must be rejected at binding");
        assert_eq!(bind_err, ChannelAuthError::PublicReadSpaceForbidden);

        // 2. Now Space has publicRead: false -> binding succeeds and Alice caches a 4-6m grant.
        *transport.probe_response.lock().unwrap() = AuthorizeSpaceSyncResponse::AccessDenied;
        auth.verify_workspace_binding(&sample_binding())
            .await
            .expect("private space binding succeeds");
        let tok0 = valid_jwt(ALICE_DID, clock.now(), "jti-pr0");
        auth.authorize_send(&send_ctx(ALICE_DID, true, Some(tok0)))
            .await
            .expect("initial private send succeeds");

        // 3. Space flips to publicRead: true. Once the 5-min (300s) periodic probe expires
        //    (even if Alice's positive cache were still warm up to 360s), probe catches 200 OK,
        //    evicts Alice's positive cache, and fails closed!
        *transport.probe_response.lock().unwrap() = AuthorizeSpaceSyncResponse::Authorized;
        clock.advance_secs(301);
        let flip_err = auth
            .authorize_send(&send_ctx(ALICE_DID, true, None))
            .await
            .expect_err("periodic 5-min probe must reject flipped publicRead: true space");
        assert_eq!(flip_err, ChannelAuthError::AccessDenied);

        // Even if probe flips back to false later, Alice's positive cache was evicted!
        *transport.probe_response.lock().unwrap() = AuthorizeSpaceSyncResponse::AccessDenied;
        clock.advance_secs(301);
        let after_evict = auth
            .authorize_send(&send_ctx(ALICE_DID, true, None))
            .await
            .expect_err("positive cache must have been evicted on publicRead: true");
        assert_eq!(after_evict, ChannelAuthError::AuthorizationRequired);
    }

    #[tokio::test]
    async fn test_od1c_unreachable_host_15min_send_grace_refuses_join() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            clock.clone(),
            transport.clone(),
        );

        // Seed Alice's active-leaf positive cache at t=0.
        let tok0 = valid_jwt(ALICE_DID, clock.now(), "jti-u0");
        auth.authorize_send(&send_ctx(ALICE_DID, true, Some(tok0)))
            .await
            .expect("alice initial send");

        // Host goes down (5xx / network timeout).
        *transport.probe_response.lock().unwrap() = AuthorizeSpaceSyncResponse::Unavailable;
        *transport.redeem_response.lock().unwrap() = AuthorizeSpaceSyncResponse::Unavailable;

        // At t=365s (past 6m fresh cache, inside 15m stale grace):
        // - Alice active-leaf sendMessage gets Policy B stale-allow!
        clock.advance_secs(365);
        let tok1 = valid_jwt(ALICE_DID, clock.now(), "jti-u1");
        let grace_decision = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok1)))
            .await
            .expect("active leaf must get Policy B 15-min stale-allow on 5xx/timeout");
        assert!(grace_decision.stale_allow);

        // - Non-sendMessage transition (`allow_stale_grace = false`) MUST fail closed!
        let mut non_send_ctx = send_ctx(
            ALICE_DID,
            true,
            Some(valid_jwt(ALICE_DID, clock.now(), "jti-u1b")),
        );
        non_send_ctx.allow_stale_grace = false;
        let non_send_err = auth
            .authorize_send(&non_send_ctx)
            .await
            .expect_err("Policy B stale-allow is strictly for sendMessage");
        assert_eq!(non_send_err, ChannelAuthError::Unavailable);

        // - Non-active-leaf send MUST fail closed!
        let non_leaf_err = auth
            .authorize_send(&send_ctx(
                ALICE_DID,
                false,
                Some(valid_jwt(ALICE_DID, clock.now(), "jti-u1c")),
            ))
            .await
            .expect_err("non-active leaf must fail closed");
        assert_eq!(non_leaf_err, ChannelAuthError::Unavailable);

        // - Join (joinAdd) MUST ALWAYS fail closed during outage!
        let join_err = auth
            .authorize_join(&join_ctx(
                BOB_DID,
                Some(valid_jwt(BOB_DID, clock.now(), "jti-b1")),
            ))
            .await
            .expect_err("joinAdd must always refuse when host unreachable");
        assert_eq!(join_err, ChannelAuthError::Unavailable);

        // At t=901s (past 15-min stale grace from t=0), even Alice's active-leaf send fails closed!
        clock.advance_secs(536);
        let tok2 = valid_jwt(ALICE_DID, clock.now(), "jti-u2");
        let expired_grace = auth
            .authorize_send(&send_ctx(ALICE_DID, true, Some(tok2)))
            .await
            .expect_err("stale-allow must expire strictly after 15 minutes");
        assert_eq!(expired_grace, ChannelAuthError::Unavailable);
    }

    #[tokio::test]
    async fn local_jwt_validation_rejects_mismatches_before_budget_or_transport() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            clock.clone(),
            transport.clone(),
        );

        let now = clock.now().timestamp();
        let bad_cases = [
            // wrong typ
            make_jwt(
                "JWT",
                "#atproto",
                "ES256",
                ALICE_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "j1",
                now - 5,
                now + 60,
            ),
            // wrong kid
            make_jwt(
                DELEGATION_JWT_TYP,
                "#other",
                "ES256",
                ALICE_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "j2",
                now - 5,
                now + 60,
            ),
            // wrong alg
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "HS256",
                ALICE_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "j3",
                now - 5,
                now + 60,
            ),
            // iss != authenticated caller
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "ES256",
                BOB_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "j4",
                now - 5,
                now + 60,
            ),
            // sub != channelSpaceUri
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "ES256",
                ALICE_DID,
                "at:space/did:plc:other/blue.catbird.chat.channels/default",
                &format!("{GROUP_DID}#atproto_pds"),
                "j5",
                now - 5,
                now + 60,
            ),
            // aud != {groupDid}#atproto_pds
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "ES256",
                ALICE_DID,
                SPACE_URI,
                "did:plc:wrong#atproto_pds",
                "j6",
                now - 5,
                now + 60,
            ),
            // expired
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "ES256",
                ALICE_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "j7",
                now - 120,
                now - 1,
            ),
            // iat far in future
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "ES256",
                ALICE_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "j8",
                now + 600,
                now + 720,
            ),
            // empty jti
            make_jwt(
                DELEGATION_JWT_TYP,
                "#atproto",
                "ES256",
                ALICE_DID,
                SPACE_URI,
                &format!("{GROUP_DID}#atproto_pds"),
                "",
                now - 5,
                now + 60,
            ),
        ];

        for bad in bad_cases {
            let err = auth
                .authorize_join(&join_ctx(ALICE_DID, Some(bad)))
                .await
                .expect_err("invalid JWT must be rejected locally");
            assert_eq!(err, ChannelAuthError::DelegationTokenRejected);
        }
        assert_eq!(transport.redeem_calls.load(Ordering::SeqCst), 0);
        assert_eq!(transport.probe_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn active_leaf_80pct_budget_reservation_survives_join_flood() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let cfg = Od1cConfig {
            per_origin_max_requests: 10,
            active_leaf_reserved_pct: 80, // 8 reserved for active leaves, 2 for joins
            ..Od1cConfig::default()
        };
        assert_eq!(cfg.join_lane_cap(), 2);

        let auth =
            Od1cDelegationAuthorizer::with_dependencies(cfg, clock.clone(), transport.clone());
        // Pre-warm publicRead=false probe on active-leaf lane (uses 1 of 10 total, 0 of 2 join slots).
        auth.verify_workspace_binding(&sample_binding())
            .await
            .expect("probe warm");

        // Join flood: 2 distinct joiners succeed; 3rd joiner is strictly capped at 20% join lane!
        for i in 0..2 {
            let did = format!("did:plc:joiner{i:020}");
            let tok = valid_jwt(&did, clock.now(), &format!("j-join-{i}"));
            auth.authorize_join(&join_ctx(&did, Some(tok)))
                .await
                .expect("join within 20% budget succeeds");
        }
        let flooded_did = "did:plc:joiner99999999999999999999";
        let flooded_err = auth
            .authorize_join(&join_ctx(
                flooded_did,
                Some(valid_jwt(flooded_did, clock.now(), "j-join-flood")),
            ))
            .await
            .expect_err("join flood beyond 20% cap must be rate-limited");
        assert!(matches!(flooded_err, ChannelAuthError::RateLimited { .. }));

        // Meanwhile, active leaves still have their 80% reserved budget untouched (7 remaining of 10 total).
        for i in 0..7 {
            let did = format!("did:plc:sender{i:020}");
            let tok = valid_jwt(&did, clock.now(), &format!("j-send-{i}"));
            let ok = auth
                .authorize_send(&send_ctx(&did, true, Some(tok)))
                .await
                .expect("active-leaf reserved budget must not be starved by join flood");
            assert!(!ok.stale_allow);
        }
    }

    #[tokio::test]
    async fn throwaway_p256_credential_keys_are_valid_and_never_reused() {
        let t0 = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let clock = Arc::new(ManualOd1cClock::new(t0));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            clock.clone(),
            transport.clone(),
        );

        for i in 0..5 {
            let did = format!("did:plc:user{i:022}");
            let tok = valid_jwt(&did, clock.now(), &format!("j-key-{i}"));
            auth.authorize_join(&join_ctx(&did, Some(tok)))
                .await
                .expect("join succeeds");
        }

        let keys = transport.seen_credential_keys.lock().unwrap().clone();
        // 1 publicRead probe + 5 redemptions = 6 distinct throwaway P-256 did:key values.
        assert_eq!(keys.len(), 6);
        let unique: HashSet<_> = keys.iter().collect();
        assert_eq!(
            unique.len(),
            6,
            "throwaway P-256 credentialKey must never be reused"
        );
        for key in &keys {
            assert!(
                key.starts_with("did:key:zDn"),
                "expected P-256 did:key, got {key}"
            );
            petrel_spaces::decode_p256_did_key(key).expect("must decode as valid P-256 did:key");
        }
    }

    #[test]
    fn ssrf_guard_blocks_private_ips_and_loopback_override_refuses_non_loopback() {
        // Non-overridden targets MUST block loopback, RFC1918, cloud metadata, IPv6 ULA, HTTP.
        for forbidden in [
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from([10, 0, 0, 1]),
            IpAddr::from([169, 254, 169, 254]),
            IpAddr::from([192, 168, 1, 1]),
            "fc00::1".parse().unwrap(),
            "::1".parse().unwrap(),
        ] {
            let res = validate_od1c_target_url_with_resolver("https://evil.example", |_| {
                Ok(vec![forbidden])
            });
            assert!(
                matches!(res, Err(PushGatewaySsrfError::ForbiddenIp(_))),
                "expected SSRF block for {forbidden}, got {res:?}"
            );
        }
        assert!(
            validate_od1c_target_url_with_resolver("http://groups.example", |_| {
                Ok(vec![IpAddr::from([93, 184, 216, 34])])
            })
            .is_err()
        );

        // Public global unicast HTTPS :443 passes.
        let ok = validate_od1c_target_url_with_resolver("https://groups.example", |_| {
            Ok(vec![IpAddr::from([93, 184, 216, 34])])
        })
        .expect("public HTTPS :443 allowed");
        assert_eq!(
            ok.pinned_addrs,
            vec![SocketAddr::new(IpAddr::from([93, 184, 216, 34]), 443)]
        );

        // Explicit loopback override accepts 127.0.0.1:<port> and [::1]:<port> ONLY.
        let parsed = parse_local_origin_overrides(
            "https://groups.catbird.blue=http://127.0.0.1:2612,did:plc:test=[http://[::1]:2612]"
                .replace("[http://", "http://")
                .trim_end_matches(']'),
        )
        .expect("loopback overrides allowed");
        assert_eq!(
            parsed
                .get("https://groups.catbird.blue")
                .map(String::as_str),
            Some("http://127.0.0.1:2612")
        );
        assert!(parse_local_origin_overrides(
            "https://groups.catbird.blue=http://169.254.169.254:80"
        )
        .is_err());
        assert!(
            parse_local_origin_overrides("https://groups.catbird.blue=http://10.0.0.5:2612")
                .is_err()
        );
    }

    #[tokio::test]
    async fn warm_public_read_cache_consecutive_503_sends_both_get_stale_allow_while_429_fails_closed(
    ) {
        // Part A: genuine 503/Unavailable with warm publicRead cache -> two consecutive
        // active-leaf sends 5s apart BOTH receive Policy B `stale_allow: true` (never false 429!).
        let base = Utc::now();
        let clock = Arc::new(ManualOd1cClock::new(base));
        let transport = Arc::new(MockTransport::new());
        let auth = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            Arc::clone(&clock) as Arc<dyn Od1cClock>,
            Arc::clone(&transport) as Arc<dyn Od1cSpaceSyncTransport>,
        );

        // t=0: Alice warms positive cache (4-6m fresh, 15m stale grace).
        let tok_a1 = valid_jwt(ALICE_DID, clock.now(), "jti-warm-a1");
        assert_eq!(
            auth.authorize_send(&send_ctx(ALICE_DID, true, Some(tok_a1)))
                .await,
            Ok(ChannelAuthDecision { stale_allow: false })
        );
        // t=305: Bob refreshes the 5-min publicRead probe cache (now valid until t=605!).
        clock.advance_secs(305);
        let tok_b1 = valid_jwt(BOB_DID, clock.now(), "jti-warm-b1");
        assert_eq!(
            auth.authorize_send(&send_ctx(BOB_DID, true, Some(tok_b1)))
                .await,
            Ok(ChannelAuthDecision { stale_allow: false })
        );

        // t=365: Alice's positive cache expired, publicRead cache is STILL WARM, host returns 503.
        clock.advance_secs(60);
        *transport.redeem_response.lock().unwrap() = AuthorizeSpaceSyncResponse::Unavailable;

        let tok_a2 = valid_jwt(ALICE_DID, clock.now(), "jti-warm-a2");
        assert_eq!(
            auth.authorize_send(&send_ctx(ALICE_DID, true, Some(tok_a2)))
                .await,
            Ok(ChannelAuthDecision { stale_allow: true }),
            "1st send during 503 outage must grant Policy B stale-allow"
        );
        // 5s later (still inside Alice's 1/min per-caller window, breaker still at 1/3):
        // MUST STILL grant Policy B stale-allow, NOT false 429!
        clock.advance_secs(5);
        let tok_a3 = valid_jwt(ALICE_DID, clock.now(), "jti-warm-a3");
        assert_eq!(
            auth.authorize_send(&send_ctx(ALICE_DID, true, Some(tok_a3)))
                .await,
            Ok(ChannelAuthDecision { stale_allow: true }),
            "2nd send 5s later during 503 outage with warm publicRead cache must NOT return false 429"
        );

        // Part B: 429 RateLimited with warm publicRead cache -> BOTH sends fail closed with 429!
        let clock_429 = Arc::new(ManualOd1cClock::new(base));
        let transport_429 = Arc::new(MockTransport::new());
        let auth_429 = Od1cDelegationAuthorizer::with_dependencies(
            Od1cConfig::default(),
            Arc::clone(&clock_429) as Arc<dyn Od1cClock>,
            Arc::clone(&transport_429) as Arc<dyn Od1cSpaceSyncTransport>,
        );
        let t1 = valid_jwt(ALICE_DID, clock_429.now(), "jti-429-a1");
        assert_eq!(
            auth_429
                .authorize_send(&send_ctx(ALICE_DID, true, Some(t1)))
                .await,
            Ok(ChannelAuthDecision { stale_allow: false })
        );
        clock_429.advance_secs(305);
        let tb = valid_jwt(BOB_DID, clock_429.now(), "jti-429-b1");
        assert_eq!(
            auth_429
                .authorize_send(&send_ctx(BOB_DID, true, Some(tb)))
                .await,
            Ok(ChannelAuthDecision { stale_allow: false })
        );
        clock_429.advance_secs(60);
        *transport_429.redeem_response.lock().unwrap() = AuthorizeSpaceSyncResponse::RateLimited {
            retry_after_secs: 19,
        };

        let t2 = valid_jwt(ALICE_DID, clock_429.now(), "jti-429-a2");
        assert_eq!(
            auth_429
                .authorize_send(&send_ctx(ALICE_DID, true, Some(t2)))
                .await,
            Err(ChannelAuthError::RateLimited {
                retry_after_secs: 19
            }),
            "1st send on 429 must fail closed honoring Retry-After"
        );
        clock_429.advance_secs(5);
        let t3 = valid_jwt(ALICE_DID, clock_429.now(), "jti-429-a3");
        assert!(
            matches!(
                auth_429
                    .authorize_send(&send_ctx(ALICE_DID, true, Some(t3)))
                    .await,
                Err(ChannelAuthError::RateLimited { .. })
            ),
            "2nd send 5s later on 429 must STILL fail closed with 429, never stale-allow"
        );
    }

    #[test]
    fn ok_200_body_validator_rejects_html_empty_and_missing_credential() {
        assert!(validate_authorize_space_sync_ok_body(
            br#"{"credential":"eyJhbGciOiJFUzI1NiJ9.payload.sig"}"#
        ));
        assert!(validate_authorize_space_sync_ok_body(
            br#"{"expiresAt":"2026-12-29T00:00:00Z","credential":"abc"}"#
        ));
        assert!(!validate_authorize_space_sync_ok_body(b""));
        assert!(!validate_authorize_space_sync_ok_body(
            b"<html>502 Bad Gateway</html>"
        ));
        assert!(!validate_authorize_space_sync_ok_body(b"{}"));
        assert!(!validate_authorize_space_sync_ok_body(
            br#"{"credential":""}"#
        ));
        assert!(!validate_authorize_space_sync_ok_body(
            br#"{"credential":"   "}"#
        ));
        assert!(!validate_authorize_space_sync_ok_body(
            br#"{"credential":123}"#
        ));
    }
}
