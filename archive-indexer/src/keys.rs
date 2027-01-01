//! Sequencer `#mls-receipt-N` P-256 verification key resolution with bounded
//! TTL caching and strict P-256 Multikey / contiguous history checks.

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, RwLock},
    time::Duration,
};

use moka::future::Cache;
use p256::ecdsa::VerifyingKey;
use serde_json::Value;

use crate::{config::Config, error::IndexerError};

pub type KeyResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<VerifyingKey, IndexerError>> + Send + 'a>>;

/// Resolves a canonical sequencer DID's versioned `#mls-receipt-N` P-256 key.
pub trait SequencerKeyResolver: Send + Sync {
    fn resolve_receipt_key<'a>(
        &'a self,
        sequencer_did: &'a str,
        full_key_id: &'a str,
    ) -> KeyResolveFuture<'a>;
}

/// In-memory key resolver for deterministic unit/integration/benchmark tests.
#[derive(Default)]
pub struct StaticKeyResolver {
    keys: RwLock<HashMap<String, VerifyingKey>>,
}

impl StaticKeyResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, full_key_id: impl Into<String>, key: VerifyingKey) {
        let mut guard = self.keys.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(full_key_id.into(), key);
    }
}

impl SequencerKeyResolver for StaticKeyResolver {
    fn resolve_receipt_key<'a>(
        &'a self,
        sequencer_did: &'a str,
        full_key_id: &'a str,
    ) -> KeyResolveFuture<'a> {
        let result = (|| {
            labyrinth_protocol::receipt::receipt_key_generation(sequencer_did, full_key_id)
                .map_err(|_| IndexerError::InvalidArchiveToken("invalid receipt kid".into()))?;
            let guard = self.keys.read().unwrap_or_else(|e| e.into_inner());
            guard.get(full_key_id).copied().ok_or_else(|| {
                IndexerError::InvalidArchiveToken("unknown sequencer receipt key".into())
            })
        })();
        Box::pin(async move { result })
    }
}

const MAX_DID_DOCUMENT_BYTES: usize = 256 * 1024;

/// DNS resolver that hands the HTTP client only publicly routable addresses.
///
/// Filtering happens on the exact addresses the client connects to, so a hostname that
/// resolves (or is later rebound) to a loopback, private, or metadata address is refused.
struct PublicAddressResolver;

impl reqwest::dns::Resolve for PublicAddressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public = public_addresses(resolved)?;
            Ok(Box::new(public.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn public_addresses(
    resolved: impl Iterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, std::io::Error> {
    let public: Vec<SocketAddr> = resolved.filter(|addr| is_public_ip(addr.ip())).collect();
    if public.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "host has no publicly routable address",
        ));
    }
    Ok(public)
}

/// Production DID document resolver for `did:web:` and `did:plc:` sequencers,
/// enforcing bounded cache size/TTL and rejecting non-public/SSRF hosts.
pub struct DidDocumentKeyResolver {
    client: reqwest::Client,
    cache: Cache<String, BTreeMap<u64, VerifyingKey>>,
    static_keys: HashMap<String, VerifyingKey>,
}

impl DidDocumentKeyResolver {
    pub fn new(config: &Config) -> Result<Self, String> {
        let mut static_keys = HashMap::new();
        for (kid, multibase_key) in &config.static_sequencer_keys {
            let vk = decode_p256_multikey(multibase_key)
                .map_err(|e| format!("invalid static key for '{kid}': {e}"))?;
            static_keys.insert(kid.clone(), vk);
        }
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicAddressResolver))
            .user_agent("catbird-archive-indexer/0.1")
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;
        let cache = Cache::builder()
            .max_capacity(4_096)
            .time_to_live(Duration::from_secs(300))
            .build();
        Ok(Self {
            client,
            cache,
            static_keys,
        })
    }

    async fn fetch_receipt_keys(
        &self,
        sequencer_did: &str,
    ) -> Result<BTreeMap<u64, VerifyingKey>, IndexerError> {
        if let Some(cached) = self.cache.get(sequencer_did).await {
            return Ok(cached);
        }
        let url = did_document_url(sequencer_did)?;
        let mut resp = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| {
                IndexerError::InvalidArchiveToken("sequencer DID resolution failed".into())
            })?;
        if !resp.status().is_success() {
            return Err(IndexerError::InvalidArchiveToken(
                "sequencer DID document unavailable".into(),
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| {
            IndexerError::InvalidArchiveToken("sequencer DID document read failed".into())
        })? {
            append_bounded(&mut bytes, &chunk)?;
        }
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| {
            IndexerError::InvalidArchiveToken("malformed sequencer DID document".into())
        })?;
        let history = extract_receipt_key_history(&doc, sequencer_did)?;
        self.cache
            .insert(sequencer_did.to_owned(), history.clone())
            .await;
        Ok(history)
    }
}

impl SequencerKeyResolver for DidDocumentKeyResolver {
    fn resolve_receipt_key<'a>(
        &'a self,
        sequencer_did: &'a str,
        full_key_id: &'a str,
    ) -> KeyResolveFuture<'a> {
        Box::pin(async move {
            let generation =
                labyrinth_protocol::receipt::receipt_key_generation(sequencer_did, full_key_id)
                    .map_err(|_| {
                        IndexerError::InvalidArchiveToken("invalid sequencer receipt kid".into())
                    })?;
            if let Some(vk) = self.static_keys.get(full_key_id) {
                return Ok(*vk);
            }
            let history = self.fetch_receipt_keys(sequencer_did).await?;
            history.get(&generation).copied().ok_or_else(|| {
                IndexerError::InvalidArchiveToken(
                    "receipt verification method not published in sequencer DID document".into(),
                )
            })
        })
    }
}

/// Extract contiguous `1..=N` `#mls-receipt-N` P-256 Multikey verification methods
/// from a DID document, matching `mls-ds/server/src/federation/receipt.rs`.
pub fn extract_receipt_key_history(
    document: &Value,
    sequencer_did: &str,
) -> Result<BTreeMap<u64, VerifyingKey>, IndexerError> {
    if document.get("id").and_then(Value::as_str) != Some(sequencer_did) {
        return Err(IndexerError::InvalidArchiveToken(
            "DID document id mismatch".into(),
        ));
    }
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            IndexerError::InvalidArchiveToken("DID document missing verificationMethod".into())
        })?;
    let mut receipt_methods = BTreeMap::new();
    for method in methods {
        let Some(raw_id) = method.get("id").and_then(Value::as_str) else {
            continue;
        };
        let normalized_id = if raw_id.starts_with('#') {
            format!("{sequencer_did}{raw_id}")
        } else {
            raw_id.to_owned()
        };
        let Ok(generation) =
            labyrinth_protocol::receipt::receipt_key_generation(sequencer_did, &normalized_id)
        else {
            continue;
        };
        if method.get("controller").and_then(Value::as_str) != Some(sequencer_did) {
            return Err(IndexerError::InvalidArchiveToken(
                "receipt method controller mismatch".into(),
            ));
        }
        if method.get("type").and_then(Value::as_str) != Some("Multikey") {
            return Err(IndexerError::InvalidArchiveToken(
                "receipt method must be P-256 Multikey".into(),
            ));
        }
        let encoded = method
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IndexerError::InvalidArchiveToken(
                    "receipt method missing publicKeyMultibase".into(),
                )
            })?;
        let vk = decode_p256_multikey(encoded).map_err(|e| {
            IndexerError::InvalidArchiveToken(format!("invalid P-256 Multikey: {e}"))
        })?;
        if receipt_methods.insert(generation, vk).is_some() {
            return Err(IndexerError::InvalidArchiveToken(
                "duplicate receipt method generation".into(),
            ));
        }
    }
    if receipt_methods.is_empty()
        || !receipt_methods
            .keys()
            .copied()
            .eq(1..=receipt_methods.len() as u64)
    {
        return Err(IndexerError::InvalidArchiveToken(
            "non-contiguous or empty receipt key history".into(),
        ));
    }
    Ok(receipt_methods)
}

pub fn decode_p256_multikey(encoded: &str) -> Result<VerifyingKey, String> {
    let (_, decoded) = multibase::decode(encoded).map_err(|e| e.to_string())?;
    if !decoded.starts_with(&[0x80, 0x24]) || decoded.len() != 2 + 33 {
        return Err("expected P-256 multicodec prefix 0x8024 + 33-byte SEC1 key".to_owned());
    }
    VerifyingKey::from_sec1_bytes(&decoded[2..]).map_err(|e| e.to_string())
}

pub fn encode_p256_multikey(key: &VerifyingKey) -> String {
    let compressed = key.to_sec1_point(true);
    let mut buf = Vec::with_capacity(2 + 33);
    buf.extend_from_slice(&[0x80, 0x24]);
    buf.extend_from_slice(compressed.as_bytes());
    multibase::encode(multibase::Base::Base58Btc, buf)
}

fn append_bounded(buffer: &mut Vec<u8>, chunk: &[u8]) -> Result<(), IndexerError> {
    if buffer.len().saturating_add(chunk.len()) > MAX_DID_DOCUMENT_BYTES {
        return Err(IndexerError::InvalidArchiveToken(
            "sequencer DID document exceeds 256 KiB".into(),
        ));
    }
    buffer.extend_from_slice(chunk);
    Ok(())
}

fn did_document_url(did: &str) -> Result<url::Url, IndexerError> {
    if let Some(plc_id) = did.strip_prefix("did:plc:") {
        if plc_id.len() != 24
            || !plc_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            return Err(IndexerError::InvalidArchiveToken(
                "malformed did:plc".into(),
            ));
        }
        return url::Url::parse(&format!("https://plc.directory/{did}"))
            .map_err(|_| IndexerError::InvalidArchiveToken("invalid did:plc URL".into()));
    }
    let rest = did
        .strip_prefix("did:web:")
        .ok_or_else(|| IndexerError::InvalidArchiveToken("unsupported DID method".into()))?;
    let mut parts = rest.split(':');
    let raw_host = parts
        .next()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| IndexerError::InvalidArchiveToken("empty did:web host".into()))?;
    if raw_host.contains('%') || raw_host.contains('/') || raw_host.contains('?') {
        return Err(IndexerError::InvalidArchiveToken(
            "invalid did:web host".into(),
        ));
    }
    let path_segments: Vec<&str> = parts.collect();
    let url_str = if path_segments.is_empty() {
        format!("https://{raw_host}/.well-known/did.json")
    } else {
        if path_segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
        {
            return Err(IndexerError::InvalidArchiveToken(
                "invalid did:web path segment".into(),
            ));
        }
        format!("https://{raw_host}/{}/did.json", path_segments.join("/"))
    };
    let url = url::Url::parse(&url_str)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid did:web URL".into()))?;
    // The URL parser also normalizes decimal, octal, and hex IPv4 spellings, so check its
    // result rather than the raw text. An IP literal never reaches the DNS resolver.
    match url.host() {
        Some(url::Host::Domain(host)) if !is_local_hostname(host) => Ok(url),
        _ => Err(IndexerError::InvalidArchiveToken(
            "did:web host must be a public hostname".into(),
        )),
    }
}

fn is_local_hostname(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Whether `ip` is globally routable unicast. Tunnelled and mapped IPv6 forms are refused
/// because they can carry a private IPv4 destination.
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            // Only 2000::/3 is allocated as global unicast.
            (a & 0xe000) == 0x2000
                // 2001::/23 protocol assignments (Teredo, ORCHID, benchmarking).
                && !(a == 0x2001 && b < 0x0200)
                // 2001:db8::/32 and 3fff::/20 documentation.
                && !(a == 0x2001 && b == 0x0db8)
                && !(a == 0x3fff && b < 0x1000)
                // 2002::/16 6to4.
                && a != 0x2002
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_document_url_refuses_local_and_literal_hosts() {
        for did in [
            "did:web:localhost",
            "did:web:LOCALHOST",
            "did:web:api.localhost",
            "did:web:localhost.",
            "did:web:127.0.0.1",
            "did:web:2130706433",
            "did:web:0x7f.1",
            "did:web:0177.0.0.1",
            "did:web:169.254.169.254",
            "did:web:8.8.8.8",
            "did:web:chat.catbird.blue%3A8443",
            "did:web:user@10.0.0.1",
        ] {
            assert!(did_document_url(did).is_err(), "{did}");
        }
    }

    #[test]
    fn did_document_url_accepts_public_hostnames() {
        assert_eq!(
            did_document_url("did:web:chat.catbird.blue")
                .unwrap()
                .as_str(),
            "https://chat.catbird.blue/.well-known/did.json"
        );
        assert_eq!(
            did_document_url("did:web:example.com:ds:one")
                .unwrap()
                .as_str(),
            "https://example.com/ds/one/did.json"
        );
    }

    #[test]
    fn non_public_addresses_are_refused() {
        for raw in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.30.82.2",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "64:ff9b::a00:1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
        ] {
            assert!(!is_public_ip(raw.parse().unwrap()), "{raw}");
        }
    }

    #[test]
    fn public_addresses_are_accepted() {
        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.254",
            "2606:4700:4700::1111",
            "2a03:4000::1",
            "2001:4860:4860::8888",
        ] {
            assert!(is_public_ip(raw.parse().unwrap()), "{raw}");
        }
    }

    #[test]
    fn dns_answers_keep_only_public_addresses() {
        let addr = |raw: &str| SocketAddr::new(raw.parse().unwrap(), 0);
        let kept = public_addresses([addr("127.0.0.1"), addr("1.1.1.1")].into_iter()).unwrap();
        assert_eq!(kept, [addr("1.1.1.1")]);
        assert!(public_addresses([addr("127.0.0.1"), addr("fe80::1")].into_iter()).is_err());
        assert!(public_addresses(std::iter::empty()).is_err());
    }

    #[tokio::test]
    async fn dns_resolver_refuses_a_name_that_resolves_to_loopback() {
        use reqwest::dns::Resolve as _;
        let name = "localhost".parse().unwrap();
        assert!(PublicAddressResolver.resolve(name).await.is_err());
    }

    #[test]
    fn did_document_body_is_bounded_while_reading() {
        let mut buffer = vec![0_u8; MAX_DID_DOCUMENT_BYTES - 1];
        append_bounded(&mut buffer, &[0]).unwrap();
        assert!(append_bounded(&mut buffer, &[0]).is_err());
        assert_eq!(buffer.len(), MAX_DID_DOCUMENT_BYTES);
    }
}
