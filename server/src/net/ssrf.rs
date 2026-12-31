//! Canonical outbound SSRF IP classification, DNS-pinned `reqwest::Client` builders,
//! and bounded LRU pinned client pooling shared across all `mls-ds` subsystems.
//!
//! ## IP Classification Policy
//! - **IPv4**: rejects unspecified (`0.0.0.0/8`), RFC 1918 private (`10.0.0.0/8`,
//!   `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), link-local / cloud
//!   metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), IETF protocol assignments
//!   (`192.0.0.0/24`), TEST-NET documentation (`192.0.2.0/24`, `198.51.100.0/24`,
//!   `203.0.113.0/24`), deprecated 6to4 relay (`192.88.99.0/24`), benchmarking
//!   (`198.18.0.0/15`), multicast (`224.0.0.0/4`), and reserved/broadcast (`240.0.0.0/4`).
//! - **IPv6**:
//!   - **IPv4-mapped `::ffff:0:0/96`**: unwrapped via [`Ipv6Addr::to_ipv4_mapped`] and
//!     classified under the canonical IPv4 policy (public mapped IPv4 such as
//!     `::ffff:8.8.8.8` is allowed; non-global mapped IPv4 such as `::ffff:127.0.0.1`
//!     or `::ffff:169.254.169.254` is rejected).
//!   - Rejects deprecated IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` and
//!     `64:ff9b:1::/48`, discard-only `100::/64`, Teredo `2001:0000::/32`, benchmarking
//!     `2001:2::/48`, ORCHIDv2 `2001:20::/28`, documentation `2001:db8::/32`, RFC 9637
//!     documentation `3fff::/20`, 6to4 `2002::/16`, unique-local `fc00::/7`, link-local
//!     `fe80::/10`, deprecated site-local `fec0::/10`, unspecified, loopback, and multicast.
//!   - Enforces a strict IANA Global Unicast `2000::/3` allowlist for all other IPv6
//!     addresses.
//!
//! ## Outbound HTTP Client Construction
//! Every builder and pooled client constructed through this module enforces `.no_proxy()`
//! and `reqwest::redirect::Policy::none()` by construction, and [`PinnedHttpClientPool`]
//! canonicalizes lowercased hostnames and sorted, deduplicated `SocketAddr` cache keys
//! with bounded eviction and async `try_get_with` singleflight coalescing.

use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use moka::future::Cache;
use moka::policy::EvictionPolicy;

/// Default maximum number of pinned `reqwest::Client` instances held by the shared pool.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_CAPACITY: u64 = 512;

/// Default time-to-live for entries in the shared pinned `reqwest::Client` pool.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_TTL: Duration = Duration::from_secs(300);

/// Default maximum idle keep-alive connections retained per destination inside each pooled client.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST: usize = 16;

/// Default idle timeout for keep-alive connections inside each pooled client.
pub const DEFAULT_PINNED_HTTP_CLIENT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Returns `true` iff `ip` is a publicly routable global unicast address safe for outbound
/// server HTTP requests.
///
/// IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are unwrapped via
/// [`Ipv6Addr::to_ipv4_mapped`] and classified by the canonical IPv4 rules.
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
    // 192.0.0.0/24 (IETF protocol assignments, RFC 6890)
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
    // IPv4-mapped IPv6 (`::ffff:0:0/96`): unwrap and apply canonical IPv4 policy.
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
    // Documentation `3fff::/20` (RFC 9637)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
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

/// Canonicalize a slice of socket addresses into a sorted, deduplicated vector so
/// DNS round-robin order differences share one pinned client cache entry.
pub fn canonical_pinned_addrs(pinned_addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut addrs = pinned_addrs.to_vec();
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}

/// Base outbound `reqwest::ClientBuilder` with environment proxies (`.no_proxy()`)
/// and HTTP redirects (`Policy::none()`) disabled by construction.
pub fn outbound_http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
}

/// Build a `reqwest::ClientBuilder` pinned to pre-validated socket addresses with
/// environment proxies (`.no_proxy()`) and HTTP redirects disabled by construction,
/// without setting a client-level request timeout (for callers enforcing per-request
/// deadlines via `tokio::time::timeout_at`).
pub fn pinned_http_client_builder_without_timeout(
    host: &str,
    pinned_addrs: &[SocketAddr],
) -> reqwest::ClientBuilder {
    let mut builder = outbound_http_client_builder();
    if !pinned_addrs.is_empty() && host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(host, pinned_addrs);
    }
    builder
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
    let builder = pinned_http_client_builder_without_timeout(host, pinned_addrs)
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout);
    match total_timeout {
        Some(timeout) => builder.timeout(timeout),
        None => builder,
    }
}

/// Build a `reqwest::ClientBuilder` pinned to pre-validated socket addresses with
/// environment proxies (`.no_proxy()`), disabled HTTP redirects, and a client-level
/// request `timeout` enforced by construction.
///
/// Callers may chain additional transport or pool options (such as `.user_agent(...)`,
/// `.connect_timeout(...)`, `.tcp_nodelay(true)`, or `.pool_max_idle_per_host(...)`)
/// before calling `.build()`.
pub fn pinned_http_client_builder(
    host: &str,
    pinned_addrs: &[SocketAddr],
    timeout: Duration,
) -> reqwest::ClientBuilder {
    pinned_http_client_builder_without_timeout(host, pinned_addrs).timeout(timeout)
}

/// Build a pinned `reqwest::Client` for `host` and `pinned_addrs` with environment
/// proxies and HTTP redirects disabled by construction.
pub fn build_pinned_http_client(
    host: &str,
    pinned_addrs: &[SocketAddr],
    timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    pinned_http_client_builder(host, pinned_addrs, timeout).build()
}

/// Canonical cache key for [`PinnedHttpClientPool`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PinnedHttpClientKey<K = ()> {
    host: String,
    addrs: Vec<SocketAddr>,
    timeout: Option<Duration>,
    user_agent: Option<String>,
    extra: K,
}

impl PinnedHttpClientKey<()> {
    /// Construct a canonical key by lowercasing `host` and sorting/deduplicating `addrs`.
    pub fn new(
        host: &str,
        addrs: &[SocketAddr],
        timeout: Option<Duration>,
        user_agent: Option<&str>,
    ) -> Self {
        Self::with_extra(host, addrs, timeout, user_agent, ())
    }
}

impl<K> PinnedHttpClientKey<K> {
    /// Construct a canonical key with an additional caller-specific key discriminator.
    pub fn with_extra(
        host: &str,
        addrs: &[SocketAddr],
        timeout: Option<Duration>,
        user_agent: Option<&str>,
        extra: K,
    ) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            addrs: canonical_pinned_addrs(addrs),
            timeout,
            user_agent: user_agent.map(str::to_string),
            extra,
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

/// Bounded async pool of DNS-pinned `reqwest::Client` instances with `moka::future::Cache`
/// `try_get_with` singleflight coalescing and no outer async mutex.
///
/// Every entry is constructed from [`pinned_http_client_builder_without_timeout`],
/// guaranteeing `.no_proxy()`, `reqwest::redirect::Policy::none()`, and DNS pinning
/// across all callers.
pub struct PinnedHttpClientPool<K = ()>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    cache: Cache<PinnedHttpClientKey<K>, Arc<reqwest::Client>>,
    #[cfg(any(test, feature = "test-support"))]
    build_count: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(any(test, feature = "test-support"))]
    builds_by_host: Arc<dashmap::DashMap<String, u64>>,
}

impl<K> Clone for PinnedHttpClientPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn clone(&self) -> Self {
        Self {
            cache: self.cache.clone(),
            #[cfg(any(test, feature = "test-support"))]
            build_count: Arc::clone(&self.build_count),
            #[cfg(any(test, feature = "test-support"))]
            builds_by_host: Arc::clone(&self.builds_by_host),
        }
    }
}

impl<K> fmt::Debug for PinnedHttpClientPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedHttpClientPool")
            .field("entry_count", &self.cache.entry_count())
            .finish()
    }
}

impl<K> PinnedHttpClientPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Create a bounded pinned HTTP client pool with LRU eviction and TTL expiry.
    pub fn new(max_capacity: u64, ttl: Duration) -> Self {
        Self::from_cache(
            Cache::builder()
                .eviction_policy(EvictionPolicy::lru())
                .max_capacity(max_capacity)
                .time_to_live(ttl)
                .build(),
        )
    }

    /// Create a bounded W-TinyLFU pinned HTTP client pool with idle expiration (`idle_ttl`).
    pub fn new_with_idle_ttl(max_capacity: u64, idle_ttl: Duration) -> Self {
        Self::from_cache(
            Cache::builder()
                .eviction_policy(EvictionPolicy::tiny_lfu())
                .max_capacity(max_capacity)
                .time_to_idle(idle_ttl)
                .build(),
        )
    }

    fn from_cache(cache: Cache<PinnedHttpClientKey<K>, Arc<reqwest::Client>>) -> Self {
        Self {
            cache,
            #[cfg(any(test, feature = "test-support"))]
            build_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            builds_by_host: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Look up or build a DNS-pinned `reqwest::Client` for `(host, addrs, timeout, user_agent, extra)`,
    /// coalescing concurrent misses via `moka::future::Cache::try_get_with`.
    ///
    /// `host` is lowercased and `addrs` is sorted and deduplicated before key lookup and pinning.
    /// The `customize` closure receives a [`reqwest::ClientBuilder`] that already has
    /// `.no_proxy()`, `Policy::none()`, `.resolve_to_addrs(...)`, and any requested `timeout`
    /// and `user_agent` applied.
    pub async fn get_or_try_build<F, E>(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        timeout: Option<Duration>,
        user_agent: Option<&str>,
        extra: K,
        customize: F,
    ) -> Result<Arc<reqwest::Client>, Arc<E>>
    where
        F: FnOnce(reqwest::ClientBuilder) -> Result<reqwest::Client, E>,
        E: Send + Sync + 'static,
    {
        let key = PinnedHttpClientKey::with_extra(host, addrs, timeout, user_agent, extra);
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
                let mut builder =
                    pinned_http_client_builder_without_timeout(&build_key.host, &build_key.addrs)
                        .pool_max_idle_per_host(DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST)
                        .pool_idle_timeout(DEFAULT_PINNED_HTTP_CLIENT_POOL_IDLE_TIMEOUT);
                if let Some(timeout) = build_key.timeout {
                    builder = builder.timeout(timeout);
                }
                if let Some(user_agent) = &build_key.user_agent {
                    builder = builder.user_agent(user_agent);
                }
                customize(builder).map(Arc::new)
            })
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

    #[cfg(test)]
    pub(crate) async fn get_cached(
        &self,
        key: &PinnedHttpClientKey<K>,
    ) -> Option<Arc<reqwest::Client>> {
        self.cache.get(key).await
    }

    #[cfg(test)]
    pub(crate) async fn insert_for_test(
        &self,
        key: PinnedHttpClientKey<K>,
        client: Arc<reqwest::Client>,
    ) {
        self.cache.insert(key, client).await;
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

impl PinnedHttpClientPool<()> {
    /// Return a pooled DNS-pinned `reqwest::Client` for `(host, addrs, timeout, user_agent)`,
    /// coalescing concurrent misses via `moka::future::Cache::try_get_with`.
    pub async fn get_or_build(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        timeout: Option<Duration>,
        user_agent: Option<&str>,
    ) -> Result<reqwest::Client, Arc<reqwest::Error>> {
        self.get_or_try_build(host, addrs, timeout, user_agent, (), |builder| {
            builder.build()
        })
        .await
        .map(|client| client.as_ref().clone())
    }

    /// Return a pooled DNS-pinned `reqwest::Client` for a
    /// [`crate::push_gateway::ssrf::ValidatedGatewayTarget`].
    pub async fn get_or_build_for_target(
        &self,
        target: &crate::push_gateway::ssrf::ValidatedGatewayTarget,
        timeout: Option<Duration>,
        user_agent: Option<&str>,
    ) -> Result<reqwest::Client, Arc<reqwest::Error>> {
        self.get_or_build(&target.host, &target.pinned_addrs, timeout, user_agent)
            .await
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
    fn is_publicly_routable_ip_rejects_all_non_global_ipv4_ranges() {
        for blocked in [
            // Unspecified / "this network" `0.0.0.0/8`
            "0.0.0.0",
            "0.1.2.3",
            // RFC 1918 private
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            // CGNAT `100.64.0.0/10`
            "100.64.0.1",
            "100.127.255.254",
            // Loopback `127.0.0.0/8`
            "127.0.0.1",
            "127.255.255.254",
            // Link-local / cloud metadata `169.254.0.0/16`
            "169.254.0.1",
            "169.254.169.254",
            // IETF protocol assignments `192.0.0.0/24` (including `.9` and `.10`)
            "192.0.0.1",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.0.254",
            // Documentation TEST-NET-1/2/3
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            // Deprecated 6to4 relay `192.88.99.0/24`
            "192.88.99.1",
            // Benchmarking `198.18.0.0/15`
            "198.18.0.1",
            "198.19.255.254",
            // Multicast `224.0.0.0/4`
            "224.0.0.1",
            "239.255.255.254",
            // Reserved Class E & broadcast `240.0.0.0/4`
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_publicly_routable_ip(ip),
                "expected non-global IPv4 {blocked} to be rejected"
            );
        }

        for allowed in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "192.0.1.1"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                is_publicly_routable_ip(ip),
                "expected public IPv4 {allowed} to be accepted"
            );
        }
    }

    #[test]
    fn is_publicly_routable_ip_enforces_strict_ipv6_policy_and_ipv4_mapped_unwrapping() {
        for blocked in [
            // Unspecified, loopback, multicast
            "::",
            "::1",
            "ff02::1",
            // IPv4-mapped non-global (`::ffff:0:0/96` unwraps to IPv4 rules)
            "::ffff:0.0.0.0",
            "::ffff:0.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.0.0.9",
            "::ffff:192.0.2.1",
            "::ffff:192.88.99.1",
            "::ffff:198.18.0.1",
            "::ffff:224.0.0.1",
            "::ffff:240.0.0.1",
            "::ffff:255.255.255.255",
            // Deprecated IPv4-compatible `::/96`
            "::8.8.8.8",
            "::127.0.0.1",
            // NAT64 `64:ff9b::/96` and local-use `64:ff9b:1::/48`
            "64:ff9b::127.0.0.1",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::1",
            "64:ff9b:1::808:808",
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
            // RFC 9637 Documentation `3fff::/20`
            "3fff::",
            "3fff::1",
            "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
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
            "5f00::1",
            "8000::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_publicly_routable_ip(ip),
                "expected non-global IPv6 {blocked} to be rejected"
            );
        }

        // Canonical policy: global unicast IPv6 outside blocked prefixes is allowed,
        // and IPv4-mapped `::ffff:0:0/96` unwraps to public IPv4.
        for allowed in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450:4001:800::200e",
            "2001:30::1",
            "2003::1",
            // First address outside RFC 9637 `3fff::/20`
            "3fff:1000::1",
            // IPv4-mapped public IPv4 (unwrapped via `to_ipv4_mapped()`)
            "::ffff:8.8.8.8",
            "::ffff:1.1.1.1",
            "::ffff:93.184.216.34",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                is_publicly_routable_ip(ip),
                "expected global unicast IPv6 {allowed} to be accepted"
            );
        }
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
        assert_eq!(pool.build_count_for_host("plc.directory"), 1);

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
        let host = "net-ssrf-pool-proxy-test.example";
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

    #[tokio::test]
    async fn pinned_http_client_builder_with_timeouts_ignores_env_proxies() {
        assert_eq!(DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST, 16);
        assert_eq!(
            DEFAULT_PINNED_HTTP_CLIENT_POOL_IDLE_TIMEOUT,
            Duration::from_secs(90)
        );
        let host = "net-ssrf-timeouts-proxy-test.example";
        test_support::assert_pinned_client_ignores_env_proxies(host, |target_addr| {
            pinned_http_client_builder_with_timeouts(
                host,
                &[target_addr],
                Duration::from_secs(5),
                Duration::from_secs(10),
                None,
            )
            .build()
            .expect("build pinned client with connect/read timeouts")
        })
        .await;
    }
}
