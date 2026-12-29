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
//! and `reqwest::redirect::Policy::none()` by construction, and [`PinnedClientPool`]
//! canonicalizes sorted, deduplicated `SocketAddr` cache keys with bounded LRU eviction.

use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use moka::policy::EvictionPolicy;
use moka::sync::Cache;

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

type PoolKey<K> = (String, Vec<SocketAddr>, K);

/// Bounded LRU pool of DNS-pinned `reqwest::Client` instances keyed by
/// `(host, canonical_sorted_deduped_addrs, extra_key)`.
///
/// Every entry is constructed from [`pinned_http_client_builder_without_timeout`],
/// guaranteeing `.no_proxy()`, `reqwest::redirect::Policy::none()`, and DNS pinning
/// across all callers.
pub struct PinnedClientPool<K = ()>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    cache: Cache<PoolKey<K>, Arc<reqwest::Client>>,
    #[cfg(any(test, feature = "test-support"))]
    build_count: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    builds_by_host: Arc<dashmap::DashMap<String, u64>>,
}

impl<K> Clone for PinnedClientPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn clone(&self) -> Self {
        Self {
            cache: self.cache.clone(),
            #[cfg(any(test, feature = "test-support"))]
            build_count: Arc::clone(&self.build_count),
            #[cfg(test)]
            builds_by_host: Arc::clone(&self.builds_by_host),
        }
    }
}

impl<K> fmt::Debug for PinnedClientPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedClientPool")
            .field("entry_count", &self.cache.entry_count())
            .finish()
    }
}

impl<K> PinnedClientPool<K>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
{
    /// Create a bounded LRU pinned client pool with `max_capacity` entries.
    pub fn new(max_capacity: u64) -> Self {
        Self::from_cache(
            Cache::builder()
                .eviction_policy(EvictionPolicy::lru())
                .max_capacity(max_capacity)
                .build(),
        )
    }

    /// Create a bounded LRU pinned client pool with a fixed time-to-live (`ttl`).
    pub fn new_with_ttl(max_capacity: u64, ttl: Duration) -> Self {
        Self::from_cache(
            Cache::builder()
                .eviction_policy(EvictionPolicy::lru())
                .max_capacity(max_capacity)
                .time_to_live(ttl)
                .build(),
        )
    }

    /// Create a bounded W-TinyLFU pinned client pool with an idle expiration (`idle_ttl`).
    pub fn new_with_idle_ttl(max_capacity: u64, idle_ttl: Duration) -> Self {
        Self::from_cache(
            Cache::builder()
                .eviction_policy(EvictionPolicy::tiny_lfu())
                .max_capacity(max_capacity)
                .time_to_idle(idle_ttl)
                .build(),
        )
    }

    fn from_cache(cache: Cache<PoolKey<K>, Arc<reqwest::Client>>) -> Self {
        Self {
            cache,
            #[cfg(any(test, feature = "test-support"))]
            build_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            builds_by_host: Arc::new(dashmap::DashMap::new()),
        }
    }

    /// Look up or build a DNS-pinned `reqwest::Client` for `(host, addrs, extra_key)`.
    ///
    /// `addrs` is canonicalized (sorted and deduplicated) before key lookup and pinning.
    /// The `customize` closure receives a [`reqwest::ClientBuilder`] that already has
    /// `.no_proxy()`, `Policy::none()`, and `.resolve_to_addrs(...)` applied.
    pub fn get_or_try_build<F, E>(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        extra_key: K,
        customize: F,
    ) -> Result<Arc<reqwest::Client>, Arc<E>>
    where
        F: FnOnce(reqwest::ClientBuilder) -> Result<reqwest::Client, E>,
        E: Send + Sync + 'static,
    {
        let canonical = canonical_pinned_addrs(addrs);
        let key = (host.to_owned(), canonical.clone(), extra_key);
        self.cache.try_get_with(key, || {
            #[cfg(any(test, feature = "test-support"))]
            self.build_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            #[cfg(test)]
            {
                *self.builds_by_host.entry(host.to_owned()).or_default() += 1;
            }
            let builder = pinned_http_client_builder_without_timeout(host, &canonical);
            customize(builder).map(Arc::new)
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn build_count(&self) -> u64 {
        self.build_count.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn builds_for_host(&self, host: &str) -> u64 {
        self.builds_by_host.get(host).map_or(0, |count| *count)
    }

    #[cfg(test)]
    pub(crate) fn get_cached(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        extra_key: K,
    ) -> Option<Arc<reqwest::Client>> {
        let key = (host.to_owned(), canonical_pinned_addrs(addrs), extra_key);
        self.cache.get(&key)
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        extra_key: K,
        client: Arc<reqwest::Client>,
    ) {
        let key = (host.to_owned(), canonical_pinned_addrs(addrs), extra_key);
        self.cache.insert(key, client);
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> u64 {
        self.cache.entry_count()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn run_pending_tasks(&self) {
        self.cache.run_pending_tasks();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)] // Used by test-support pool reset helpers.
    pub(crate) fn invalidate_all(&self) {
        self.cache.invalidate_all();
    }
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

        let client = build_client(target_addr);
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

    #[test]
    fn pinned_client_pool_canonicalizes_addrs_and_enforces_lru_and_ttl() {
        let addr_a: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let addr_b: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let addr_c: SocketAddr = "198.51.100.3:443".parse().unwrap();

        let pool = PinnedClientPool::new(2);
        let c1 = pool
            .get_or_try_build("peer-a.example", &[addr_a, addr_b, addr_a], (), |b| {
                b.timeout(Duration::from_secs(5)).build()
            })
            .unwrap();
        let c2 = pool
            .get_or_try_build("peer-a.example", &[addr_b, addr_a], (), |b| {
                b.timeout(Duration::from_secs(5)).build()
            })
            .unwrap();
        assert!(
            Arc::ptr_eq(&c1, &c2),
            "canonicalized sorted/deduped addrs must share one pooled client"
        );
        assert_eq!(pool.build_count(), 1);
        assert_eq!(pool.builds_for_host("peer-a.example"), 1);

        // Exceed capacity (2) and verify eviction + subsequent cache hit.
        let _b = pool
            .get_or_try_build("peer-b.example", &[addr_b], (), |b| b.build())
            .unwrap();
        let _c = pool
            .get_or_try_build("peer-c.example", &[addr_c], (), |b| b.build())
            .unwrap();
        pool.run_pending_tasks();
        assert_eq!(pool.build_count(), 3);

        let _c_hit = pool
            .get_or_try_build("peer-c.example", &[addr_c], (), |b| b.build())
            .unwrap();
        assert_eq!(pool.build_count(), 3);

        // Short TTL expires and rebuilds cleanly.
        let ttl_pool = PinnedClientPool::new_with_ttl(4, Duration::from_millis(40));
        let _t1 = ttl_pool
            .get_or_try_build("ttl.example", &[addr_a], (), |b| b.build())
            .unwrap();
        assert_eq!(ttl_pool.build_count(), 1);
        std::thread::sleep(Duration::from_millis(80));
        let _t2 = ttl_pool
            .get_or_try_build("ttl.example", &[addr_a], (), |b| b.build())
            .unwrap();
        assert_eq!(ttl_pool.build_count(), 2);
    }

    #[tokio::test]
    async fn shared_pinned_client_pool_ignores_env_proxies() {
        let host = "net-ssrf-pool-proxy-test.example";
        let pool = PinnedClientPool::new(4);
        test_support::assert_pinned_client_ignores_env_proxies(host, |target_addr| {
            pool.get_or_try_build(host, &[target_addr], (), |b| {
                b.timeout(Duration::from_secs(5)).build()
            })
            .expect("build pooled pinned client")
            .as_ref()
            .clone()
        })
        .await;
    }
}
