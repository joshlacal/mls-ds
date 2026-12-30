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

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;
use url::Url;

#[cfg(test)]
pub(crate) use crate::net::ssrf::test_support;
pub use crate::net::ssrf::{
    canonical_pinned_addrs, is_publicly_routable_ip, outbound_http_client_builder,
    pinned_http_client_builder, pinned_http_client_builder_with_timeouts,
    pinned_http_client_builder_without_timeout, shared_pinned_http_client_pool,
    PinnedHttpClientKey, PinnedHttpClientPool, DEFAULT_PINNED_HTTP_CLIENT_POOL_IDLE_TIMEOUT,
    DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_CAPACITY,
    DEFAULT_PINNED_HTTP_CLIENT_POOL_MAX_IDLE_PER_HOST, DEFAULT_PINNED_HTTP_CLIENT_POOL_TTL,
};

pub const PUSH_DELIVER_PATH: &str = "/xrpc/blue.catbird.push.deliver";

/// Bounded timeout for offloaded blocking OS DNS resolution.
pub const SYSTEM_DNS_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Build a pinned `reqwest::Client` for a [`ValidatedGatewayTarget`] with
/// environment proxies and HTTP redirects disabled by construction.
pub fn build_pinned_http_client(
    target: &ValidatedGatewayTarget,
    timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    crate::net::ssrf::build_pinned_http_client(&target.host, &target.pinned_addrs, timeout)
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
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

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
}
