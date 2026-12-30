//! DNS-pinned SSRF validator and pinned HTTP client factory for outbound HTTPS fetches.
//!
//! Enforces:
//! - `https` scheme only (port `443` only, no explicit non-443 port, no userinfo, no fragment),
//! - exact `/xrpc/blue.catbird.push.deliver` path with no query string for Push Gateways,
//! - DNS resolution and strict rejection of non-global IPv4 ranges (loopback, RFC 1918 private,
//!   link-local / cloud metadata `169.254.0.0/16`, CGNAT `100.64.0.0/10`, IETF protocol
//!   assignments `192.0.0.0/24`, deprecated 6to4 relay `192.88.99.0/24`, benchmarking
//!   `198.18.0.0/15`, documentation, multicast, broadcast, unspecified, reserved `240.0.0.0/4`)
//!   and a strict IANA global unicast `2000::/3` allowlist for IPv6 (blocking IPv4-mapped
//!   non-global, deprecated IPv4-compatible, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4
//!   `2002::/16`, Teredo `2001:0000::/32`, ORCHIDv2 `2001:20::/28`, benchmarking `2001:2::/48`,
//!   documentation `2001:db8::/32`, discard `100::/64`, unique-local `fc00::/7`, link-local
//!   `fe80::/10`, and deprecated site-local `fec0::/10`),
//! - returns `pinned_addrs: Vec<SocketAddr>` and provides [`pinned_http_client_builder`] /
//!   [`build_pinned_http_client`] so every pinned outbound `reqwest::Client` disables environment
//!   proxies (`.no_proxy()`), disables HTTP redirects, and connects strictly to validated IPs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use url::Url;

pub const PUSH_DELIVER_PATH: &str = "/xrpc/blue.catbird.push.deliver";

/// Bounded timeout for offloaded blocking OS DNS resolution.
pub const SYSTEM_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum number of pinned `reqwest::Client` instances held by the shared pool.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_CAPACITY: u64 = 512;

/// Default time-to-live for entries in the shared pinned `reqwest::Client` pool.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_TTL: Duration = Duration::from_secs(300);

/// Default maximum idle keep-alive connections retained per destination inside each pooled client.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST: usize = 16;

/// Default idle timeout for keep-alive connections inside each pooled client.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGatewayTarget {
    pub url: Url,
    pub host: String,
    pub pinned_addrs: Vec<SocketAddr>,
    pub effective_url: String,
    pub is_test_override: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushGatewaySsrfError {
    #[error("invalid URL syntax: {0}")]
    InvalidUrl(String),
    #[error("HTTPS on port 443 is required")]
    NonHttpsOrBadPort,
    #[error("unexpected URL path, query, fragment, or credentials")]
    InvalidPathOrQuery,
    #[error("missing or forbidden hostname")]
    MissingHost,
    #[error("DNS resolution failed for {0}")]
    DnsResolutionFailed(String),
    #[error("resolved IP {0} is non-global / private / metadata (SSRF blocked)")]
    ForbiddenIp(IpAddr),
}

#[cfg(any(test, feature = "test-support"))]
fn test_gateway_overrides() -> &'static std::sync::RwLock<std::collections::HashMap<String, String>>
{
    static OVERRIDES: std::sync::LazyLock<
        std::sync::RwLock<std::collections::HashMap<String, String>>,
    > = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    &OVERRIDES
}

/// Register a test-only loopback transport override for a canonical `https://<host>/xrpc/blue.catbird.push.deliver` URL.
#[cfg(any(test, feature = "test-support"))]
pub fn register_test_gateway_override(canonical_https_url: &str, loopback_http_url: String) {
    if let Ok(mut map) = test_gateway_overrides().write() {
        map.insert(canonical_https_url.to_string(), loopback_http_url);
    }
}

/// Returns `true` iff `ip` is a publicly routable global unicast address safe for outbound server relay.
pub fn is_publicly_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_publicly_routable_ipv4(v4),
        IpAddr::V6(v6) => is_publicly_routable_ipv6(v6),
    }
}

fn is_publicly_routable_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (Carrier-Grade NAT, RFC 6598)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 169.254.0.0/16 (link-local / cloud metadata 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 192.88.99.0/24 (Deprecated 6to4 Relay Anycast, RFC 7526)
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking, RFC 2544)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved class E)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_publicly_routable_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_publicly_routable_ipv4(mapped_v4);
    }
    let seg = ip.segments();
    // Deprecated IPv4-compatible `::w.x.y.z` (`::/96`)
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // NAT64 well-known `64:ff9b::/96` and local-use `64:ff9b:1::/48`
    if (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0])
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
    {
        return false;
    }
    // Discard-only `100::/64`
    if seg[0] == 0x0100 && seg[1..4] == [0, 0, 0] {
        return false;
    }
    // Teredo `2001:0000::/32`
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return false;
    }
    // Benchmarking `2001:0002:0000::/48`
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
        return false;
    }
    // ORCHIDv2 `2001:20::/28`
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020 {
        return false;
    }
    // Documentation `2001:db8::/32`
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 6to4 `2002::/16`
    if seg[0] == 0x2002 {
        return false;
    }
    // Unique local `fc00::/7`
    if (seg[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local `fe80::/10`
    if (seg[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated site-local `fec0::/10`
    if (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    // Strict allowlist: require IANA Global Unicast `2000::/3`
    (seg[0] & 0xe000) == 0x2000
}

/// Build a `reqwest::ClientBuilder` pinned to pre-validated socket addresses with
/// environment proxies (`.no_proxy()`) and HTTP redirects disabled by construction,
/// configuring connect, per-read (idle), and optional total request timeouts separately.
///
/// Callers may chain additional transport or pool options (such as `.tcp_nodelay(true)`
/// or `.pool_max_idle_per_host(...)`) before calling `.build()`.
pub fn pinned_http_client_builder_with_timeouts(
    host: &str,
    pinned_addrs: &[SocketAddr],
    connect_timeout: Duration,
    read_timeout: Duration,
    total_timeout: Option<Duration>,
) -> reqwest::ClientBuilder {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .resolve_to_addrs(host, pinned_addrs);
    match total_timeout {
        Some(timeout) => builder.timeout(timeout),
        None => builder,
    }
}

/// Build a `reqwest::ClientBuilder` pinned to pre-validated socket addresses with
/// environment proxies (`.no_proxy()`) and HTTP redirects disabled by construction.
///
/// Callers may chain additional transport or pool options (such as `.tcp_nodelay(true)`
/// or `.pool_max_idle_per_host(...)`) before calling `.build()`.
pub fn pinned_http_client_builder(
    host: &str,
    pinned_addrs: &[SocketAddr],
    timeout: Duration,
) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .resolve_to_addrs(host, pinned_addrs)
}

/// Build a pinned `reqwest::Client` for a [`ValidatedGatewayTarget`] with
/// environment proxies and HTTP redirects disabled by construction.
pub fn build_pinned_http_client(
    target: &ValidatedGatewayTarget,
    timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    pinned_http_client_builder(&target.host, &target.pinned_addrs, timeout).build()
}

/// Canonical cache key for [`PinnedHttpClientPool`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PinnedHttpClientKey {
    host: String,
    addrs: Vec<SocketAddr>,
    timeout: Option<Duration>,
    user_agent: Option<String>,
}

impl PinnedHttpClientKey {
    /// Construct a canonical key by lowercasing `host` and sorting/deduplicating `addrs`.
    pub fn new(
        host: &str,
        addrs: &[SocketAddr],
        timeout: Option<Duration>,
        user_agent: Option<&str>,
    ) -> Self {
        let mut canonical_addrs = addrs.to_vec();
        canonical_addrs.sort_unstable();
        canonical_addrs.dedup();
        Self {
            host: host.to_ascii_lowercase(),
            addrs: canonical_addrs,
            timeout,
            user_agent: user_agent.map(str::to_string),
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

fn build_pooled_pinned_client(
    key: &PinnedHttpClientKey,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST)
        .pool_idle_timeout(DEFAULT_PINNED_HTTP_CLIENT_POOL_IDLE_TIMEOUT);
    if key.host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() && !key.addrs.is_empty() {
        builder = builder.resolve_to_addrs(&key.host, &key.addrs);
    }
    if let Some(timeout) = key.timeout {
        builder = builder.timeout(timeout);
    }
    if let Some(user_agent) = &key.user_agent {
        builder = builder.user_agent(user_agent);
    }
    builder.build()
}

/// Bounded LRU + TTL pool of DNS-pinned `reqwest::Client` instances with async
/// `try_get_with` singleflight coalescing and no outer async mutex.
#[derive(Clone)]
pub struct PinnedHttpClientPool {
    cache: moka::future::Cache<PinnedHttpClientKey, reqwest::Client>,
    #[cfg(any(test, feature = "test-support"))]
    build_count: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    builds_by_host: Arc<dashmap::DashMap<String, u64>>,
}

impl std::fmt::Debug for PinnedHttpClientPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedHttpClientPool")
            .field("entry_count", &self.cache.entry_count())
            .finish()
    }
}

impl PinnedHttpClientPool {
    /// Create a bounded pinned HTTP client pool with LRU eviction and TTL expiry.
    pub fn new(max_capacity: u64, ttl: Duration) -> Self {
        Self {
            cache: moka::future::Cache::builder()
                .eviction_policy(moka::policy::EvictionPolicy::lru())
                .max_capacity(max_capacity)
                .time_to_live(ttl)
                .build(),
            #[cfg(any(test, feature = "test-support"))]
            build_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            builds_by_host: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Return a pooled DNS-pinned `reqwest::Client` for `(host, addrs, timeout, user_agent)`,
    /// coalescing concurrent misses via `moka::future::Cache::try_get_with`.
    pub async fn get_or_build(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        timeout: Option<Duration>,
        user_agent: Option<&str>,
    ) -> Result<reqwest::Client, Arc<reqwest::Error>> {
        let key = PinnedHttpClientKey::new(host, addrs, timeout, user_agent);
        let build_key = key.clone();
        self.cache
            .try_get_with(key, async move {
                #[cfg(any(test, feature = "test-support"))]
                {
                    self.build_count
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    *self
                        .builds_by_host
                        .entry(build_key.host.clone())
                        .or_default() += 1;
                }
                build_pooled_pinned_client(&build_key)
            })
            .await
    }

    /// Return a pooled DNS-pinned `reqwest::Client` for a [`ValidatedGatewayTarget`].
    pub async fn get_or_build_for_target(
        &self,
        target: &ValidatedGatewayTarget,
        timeout: Option<Duration>,
        user_agent: Option<&str>,
    ) -> Result<reqwest::Client, Arc<reqwest::Error>> {
        self.get_or_build(&target.host, &target.pinned_addrs, timeout, user_agent)
            .await
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub fn build_count(&self) -> u64 {
        self.build_count.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub fn build_count_for_host(&self, host: &str) -> u64 {
        self.builds_by_host
            .get(&host.to_ascii_lowercase())
            .map_or(0, |count| *count)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub fn entry_count(&self) -> u64 {
        self.cache.entry_count()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub async fn run_pending_tasks(&self) {
        self.cache.run_pending_tasks().await;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub fn invalidate_all(&self) {
        self.cache.invalidate_all();
    }
}

/// Process-wide shared bounded pinned HTTP client pool.
pub fn shared_pinned_http_client_pool() -> &'static PinnedHttpClientPool {
    static SHARED_POOL: LazyLock<PinnedHttpClientPool> = LazyLock::new(|| {
        PinnedHttpClientPool::new(
            DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_CAPACITY,
            DEFAULT_PINNED_HTTP_CLIENT_POOL_TTL,
        )
    });
    &SHARED_POOL
}

/// Validate a Push Gateway URL (`https://<host>/xrpc/blue.catbird.push.deliver`) using system DNS.
pub fn validate_push_gateway_url(
    raw_url: &str,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(override_url) = test_gateway_overrides()
        .read()
        .ok()
        .and_then(|m| m.get(raw_url).cloned())
    {
        let parsed =
            Url::parse(raw_url).map_err(|e| PushGatewaySsrfError::InvalidUrl(e.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or(PushGatewaySsrfError::MissingHost)?
            .to_string();
        return Ok(ValidatedGatewayTarget {
            url: parsed,
            host,
            pinned_addrs: Vec::new(),
            effective_url: override_url,
            is_test_override: true,
        });
    }

    validate_push_gateway_url_with_resolver(raw_url, system_dns_resolve)
}

async fn run_blocking_ssrf_check<F>(
    raw_url: &str,
    check: F,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError>
where
    F: FnOnce() -> Result<ValidatedGatewayTarget, PushGatewaySsrfError> + Send + 'static,
{
    let timeout_host = Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| raw_url.to_string());

    #[cfg(feature = "sim")]
    let sim = crate::sim_hooks::active_sim_ds();

    let handle = tokio::task::spawn_blocking(move || {
        #[cfg(feature = "sim")]
        if let Some(sim) = sim {
            return crate::sim_hooks::with_sim_ds(sim, check);
        }
        check()
    });

    match tokio::time::timeout(SYSTEM_DNS_TIMEOUT, handle).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) | Err(_) => Err(PushGatewaySsrfError::DnsResolutionFailed(timeout_host)),
    }
}

/// Async version of [`validate_push_gateway_url`] that offloads blocking OS DNS
/// resolution onto Tokio's blocking pool with a bounded timeout while preserving
/// simulation DNS hook context under the `sim` feature.
pub async fn validate_push_gateway_url_async(
    raw_url: &str,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError> {
    let owned_url = raw_url.to_string();
    run_blocking_ssrf_check(raw_url, move || validate_push_gateway_url(&owned_url)).await
}

/// Async version of [`validate_https_url_with_resolver`] using [`system_dns_resolve`]
/// offloaded onto Tokio's blocking pool with a bounded timeout while preserving
/// simulation DNS hook context under the `sim` feature.
pub async fn validate_https_url_async(
    raw_url: &str,
    required_exact_path: Option<&str>,
    allow_query: bool,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError> {
    let owned_url = raw_url.to_string();
    let owned_path = required_exact_path.map(str::to_string);
    run_blocking_ssrf_check(raw_url, move || {
        validate_https_url_with_resolver(
            &owned_url,
            owned_path.as_deref(),
            allow_query,
            system_dns_resolve,
        )
    })
    .await
}

/// Validate a Push Gateway URL with an explicit hostname -> IP resolver (deterministic unit/integration testing).
pub fn validate_push_gateway_url_with_resolver<F>(
    raw_url: &str,
    resolve_host: F,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError>
where
    F: FnOnce(&str) -> Result<Vec<IpAddr>, String>,
{
    validate_https_url_with_resolver(raw_url, Some(PUSH_DELIVER_PATH), false, resolve_host)
}

/// General HTTPS `:443` DNS-pinned SSRF validator reusable for Push Gateways, Space read relays, and Space notification webhooks.
pub fn validate_https_url_with_resolver<F>(
    raw_url: &str,
    required_exact_path: Option<&str>,
    allow_query: bool,
    resolve_host: F,
) -> Result<ValidatedGatewayTarget, PushGatewaySsrfError>
where
    F: FnOnce(&str) -> Result<Vec<IpAddr>, String>,
{
    let parsed =
        Url::parse(raw_url).map_err(|e| PushGatewaySsrfError::InvalidUrl(e.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(PushGatewaySsrfError::NonHttpsOrBadPort);
    }
    if let Some(explicit_port) = parsed.port() {
        if explicit_port != 443 {
            return Err(PushGatewaySsrfError::NonHttpsOrBadPort);
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(PushGatewaySsrfError::InvalidPathOrQuery);
    }
    if !allow_query && parsed.query().is_some() {
        return Err(PushGatewaySsrfError::InvalidPathOrQuery);
    }
    if let Some(expected_path) = required_exact_path {
        if parsed.path() != expected_path {
            return Err(PushGatewaySsrfError::InvalidPathOrQuery);
        }
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(PushGatewaySsrfError::MissingHost)?
        .to_string();

    if host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".internal")
    {
        return Err(PushGatewaySsrfError::MissingHost);
    }

    let ips = if let Ok(literal_ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        vec![literal_ip]
    } else {
        resolve_host(&host).map_err(|_| PushGatewaySsrfError::DnsResolutionFailed(host.clone()))?
    };

    if ips.is_empty() {
        return Err(PushGatewaySsrfError::DnsResolutionFailed(host));
    }

    let mut pinned_addrs = Vec::with_capacity(ips.len());
    for ip in ips {
        if !is_publicly_routable_ip(ip) {
            return Err(PushGatewaySsrfError::ForbiddenIp(ip));
        }
        pinned_addrs.push(SocketAddr::new(ip, 443));
    }

    Ok(ValidatedGatewayTarget {
        effective_url: parsed.to_string(),
        url: parsed,
        host,
        pinned_addrs,
        is_test_override: false,
    })
}

pub fn system_dns_resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    #[cfg(feature = "sim")]
    if let Some(result) = crate::sim_hooks::intercept_sim_dns(host) {
        let addrs = result?;
        if addrs.is_empty() {
            return Err("no A/AAAA records".to_string());
        }
        return Ok(addrs);
    }
    let addrs: Vec<IpAddr> = (host, 443u16)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .map(|sa| sa.ip())
        .collect();
    if addrs.is_empty() {
        return Err("no A/AAAA records".to_string());
    }
    Ok(addrs)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::net::SocketAddr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct RestoreEnvVars(Vec<(&'static str, Option<String>)>);

    impl Drop for RestoreEnvVars {
        fn drop(&mut self) {
            for (key, prev) in &self.0 {
                match prev {
                    Some(val) => std::env::set_var(key, val),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Prove that a pinned `reqwest::Client` ignores `HTTPS_PROXY` and `ALL_PROXY`
    /// by pointing both env vars at a local decoy TCP listener and asserting the
    /// client connects strictly to the pinned target listener instead.
    pub(crate) async fn assert_pinned_client_ignores_env_proxies<F>(host: &str, build_client: F)
    where
        F: FnOnce(SocketAddr) -> reqwest::Client,
    {
        assert_pinned_client_ignores_env_proxies_async(host, |target_addr| async move {
            build_client(target_addr)
        })
        .await;
    }

    /// Async variant of [`assert_pinned_client_ignores_env_proxies`] for pooled pinned clients.
    pub(crate) async fn assert_pinned_client_ignores_env_proxies_async<F, Fut>(
        host: &str,
        build_client: F,
    ) where
        F: FnOnce(SocketAddr) -> Fut,
        Fut: std::future::Future<Output = reqwest::Client>,
    {
        let _env_guard = crate::auth::federation_fixture_tests::TEST_ENV_LOCK
            .lock()
            .await;

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind decoy proxy listener");
        let proxy_addr = proxy_listener.local_addr().expect("decoy proxy local_addr");
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_task = Arc::clone(&proxy_hits);
        let proxy_task = tokio::spawn(async move {
            while let Ok((stream, _)) = proxy_listener.accept().await {
                proxy_hits_task.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind pinned target listener");
        let target_addr = target_listener
            .local_addr()
            .expect("pinned target local_addr");
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_task = Arc::clone(&target_hits);
        let target_task = tokio::spawn(async move {
            while let Ok((stream, _)) = target_listener.accept().await {
                target_hits_task.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        let _restore = RestoreEnvVars(vec![
            ("HTTPS_PROXY", std::env::var("HTTPS_PROXY").ok()),
            ("ALL_PROXY", std::env::var("ALL_PROXY").ok()),
        ]);
        let proxy_url = format!("http://{proxy_addr}");
        std::env::set_var("HTTPS_PROXY", &proxy_url);
        std::env::set_var("ALL_PROXY", &proxy_url);

        let client = build_client(target_addr).await;
        let _ = client.get(format!("https://{host}/probe")).send().await;

        proxy_task.abort();
        target_task.abort();

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "pinned client must ignore HTTPS_PROXY and ALL_PROXY"
        );
        assert!(
            target_hits.load(Ordering::SeqCst) >= 1,
            "pinned client must connect directly to the pinned target address"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_publicly_routable_ip_enforces_strict_ipv6_global_unicast_allowlist() {
        for blocked in [
            // Unspecified, loopback, multicast
            "::",
            "::1",
            "ff02::1",
            // IPv4-mapped non-global
            "::ffff:0.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.88.99.1",
            "::ffff:240.0.0.1",
            // Deprecated IPv4-compatible `::w.x.y.z`
            "::8.8.8.8",
            "::127.0.0.1",
            // NAT64 `64:ff9b::/96` and local-use `64:ff9b:1::/48`
            "64:ff9b::127.0.0.1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::1",
            // Discard-only `100::/64`
            "100::1",
            // Teredo `2001:0000::/32`
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            // Benchmarking `2001:2::/48`
            "2001:2::1",
            // ORCHIDv2 `2001:20::/28`
            "2001:20::1",
            "2001:2f::1",
            // Documentation `2001:db8::/32`
            "2001:db8::1",
            // 6to4 `2002::/16`
            "2002:7f00:1::1",
            "2002:0808:0808::1",
            // Unique-local `fc00::/7`
            "fc00::1",
            "fd12:3456:789a::1",
            // Link-local `fe80::/10`
            "fe80::1",
            // Deprecated site-local `fec0::/10`
            "fec0::1",
            "feff::1",
            // Non-2000::/3 reserved unicast space
            "4000::1",
            "8000::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_publicly_routable_ip(ip),
                "expected non-global IPv6 {blocked} to be rejected"
            );
        }

        for allowed in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001:800::200e",
            "2001:30::1",
            "2003::1",
            "::ffff:8.8.8.8",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                is_publicly_routable_ip(ip),
                "expected global unicast IPv6 {allowed} to be accepted"
            );
        }
    }

    #[tokio::test]
    async fn shared_pinned_http_client_ignores_env_proxies() {
        let host = "shared-pinned-ssrf-test.example";
        test_support::assert_pinned_client_ignores_env_proxies(host, |target_addr| {
            let target = ValidatedGatewayTarget {
                url: Url::parse(&format!("https://{host}/probe")).unwrap(),
                host: host.to_string(),
                pinned_addrs: vec![target_addr],
                effective_url: format!("https://{host}/probe"),
                is_test_override: false,
            };
            build_pinned_http_client(&target, Duration::from_secs(5))
                .expect("build shared pinned client")
        })
        .await;
    }

    #[tokio::test]
    async fn async_ssrf_validators_preserve_rules_and_reject_private_ips() {
        let err = validate_push_gateway_url_async(
            "https://169.254.169.254/xrpc/blue.catbird.push.deliver",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PushGatewaySsrfError::ForbiddenIp(_)));

        let err = validate_https_url_async("https://10.0.0.1/well-known", None, false)
            .await
            .unwrap_err();
        assert!(matches!(err, PushGatewaySsrfError::ForbiddenIp(_)));

        let err = validate_https_url_async("http://93.184.216.34/well-known", None, false)
            .await
            .unwrap_err();
        assert_eq!(err, PushGatewaySsrfError::NonHttpsOrBadPort);

        let ok =
            validate_push_gateway_url_async("https://93.184.216.34/xrpc/blue.catbird.push.deliver")
                .await
                .expect("public literal IP push gateway URL");
        assert_eq!(
            ok.pinned_addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );

        let ok = validate_https_url_async("https://93.184.216.34/path?a=1", None, true)
            .await
            .expect("public literal IP https URL with query");
        assert_eq!(ok.pinned_addrs.len(), 1);
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn async_ssrf_validators_propagate_sim_dns_context() {
        use crate::sim_hooks::{scope_sim_ds, SimDsHooks};
        use std::sync::Arc;

        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:sim-ssrf.example".to_string(),
            self_endpoint: "https://sim-ssrf.example".to_string(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new(|_| Box::pin(async { Err("unused".to_string()) })),
            dns_resolver: Arc::new(|host| {
                if host == "sim-gateway.example" {
                    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
                } else {
                    Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
                }
            }),
            retain_application_ciphertext: false,
        });

        scope_sim_ds(hooks, async {
            let ok = validate_push_gateway_url_async(
                "https://sim-gateway.example/xrpc/blue.catbird.push.deliver",
            )
            .await
            .expect("sim DNS should resolve to public IP");
            assert_eq!(
                ok.pinned_addrs,
                vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    443
                )]
            );

            let err = validate_https_url_async("https://private.example/doc", None, false)
                .await
                .unwrap_err();
            assert!(matches!(err, PushGatewaySsrfError::ForbiddenIp(_)));
        })
        .await;
    }

    #[tokio::test]
    async fn pinned_http_client_pool_canonicalizes_keys_and_coalesces_concurrent_builds() {
        let pool = PinnedHttpClientPool::new(16, Duration::from_secs(60));
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)), 443);

        // Concurrent misses with unsorted/duplicated addresses and mixed host casing
        // must canonicalize to the same key and coalesce into a single client build.
        let mut tasks = Vec::new();
        for idx in 0..8 {
            let pool = pool.clone();
            let (host, addrs) = if idx % 2 == 0 {
                ("PLC.DIRECTORY", vec![addr_b, addr_a, addr_b])
            } else {
                ("plc.directory", vec![addr_a, addr_b])
            };
            tasks.push(tokio::spawn(async move {
                pool.get_or_build(host, &addrs, Some(Duration::from_secs(10)), None)
                    .await
                    .expect("pooled pinned client")
            }));
        }
        for task in tasks {
            task.await.expect("task completed");
        }
        assert_eq!(
            pool.build_count(),
            1,
            "canonicalized concurrent misses must coalesce into one build"
        );

        // Distinct timeout or user-agent profiles produce distinct pool entries.
        pool.get_or_build(
            "plc.directory",
            &[addr_a, addr_b],
            Some(Duration::from_secs(15)),
            None,
        )
        .await
        .expect("distinct timeout client");
        pool.get_or_build(
            "plc.directory",
            &[addr_a, addr_b],
            None,
            Some("catbird-chat-authority/1"),
        )
        .await
        .expect("distinct user-agent client");
        assert_eq!(pool.build_count(), 3);
    }

    #[tokio::test]
    async fn pinned_http_client_pool_evicts_by_lru_and_ttl() {
        let pool = PinnedHttpClientPool::new(2, Duration::from_secs(60));
        let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1)), 443);
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 2)), 443);
        let c = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 3)), 443);

        pool.get_or_build("a.example", &[a], Some(Duration::from_secs(5)), None)
            .await
            .unwrap();
        pool.get_or_build("b.example", &[b], Some(Duration::from_secs(5)), None)
            .await
            .unwrap();
        pool.run_pending_tasks().await;
        // Touch a.example so b.example becomes the least-recently used entry.
        pool.get_or_build("a.example", &[a], Some(Duration::from_secs(5)), None)
            .await
            .unwrap();
        pool.run_pending_tasks().await;
        assert_eq!(pool.build_count(), 2);

        // Inserting c.example exceeds capacity=2 and evicts b.example.
        pool.get_or_build("c.example", &[c], Some(Duration::from_secs(5)), None)
            .await
            .unwrap();
        pool.run_pending_tasks().await;
        assert!(pool.entry_count() <= 2);

        // a.example is still warm, while b.example must rebuild.
        let builds_before_a = pool.build_count();
        pool.get_or_build("a.example", &[a], Some(Duration::from_secs(5)), None)
            .await
            .unwrap();
        assert_eq!(pool.build_count(), builds_before_a);

        pool.get_or_build("b.example", &[b], Some(Duration::from_secs(5)), None)
            .await
            .unwrap();
        assert_eq!(pool.build_count(), builds_before_a + 1);

        // TTL expiration triggers a fresh build after the TTL elapses.
        let short_ttl_pool = PinnedHttpClientPool::new(8, Duration::from_millis(40));
        short_ttl_pool
            .get_or_build("ttl.example", &[a], None, Some("catbird-chat-authority/1"))
            .await
            .unwrap();
        assert_eq!(short_ttl_pool.build_count(), 1);
        tokio::time::sleep(Duration::from_millis(80)).await;
        short_ttl_pool.run_pending_tasks().await;
        short_ttl_pool
            .get_or_build("ttl.example", &[a], None, Some("catbird-chat-authority/1"))
            .await
            .unwrap();
        assert_eq!(short_ttl_pool.build_count(), 2);
    }

    #[tokio::test]
    async fn pooled_pinned_http_client_ignores_env_proxies() {
        let host = "pooled-pinned-ssrf-test.example";
        let pool = PinnedHttpClientPool::new(8, Duration::from_secs(60));
        test_support::assert_pinned_client_ignores_env_proxies_async(
            host,
            |target_addr| async move {
                pool.get_or_build(host, &[target_addr], Some(Duration::from_secs(5)), None)
                    .await
                    .expect("build pooled pinned client")
            },
        )
        .await;
    }
}
