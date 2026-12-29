//! Sequencer `#mls-receipt-N` P-256 verification key resolution with bounded
//! TTL caching and strict P-256 Multikey / contiguous history checks.

use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::RwLock,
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
        let resp = self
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
        let bytes = resp.bytes().await.map_err(|_| {
            IndexerError::InvalidArchiveToken("sequencer DID document read failed".into())
        })?;
        if bytes.len() > 256 * 1024 {
            return Err(IndexerError::InvalidArchiveToken(
                "sequencer DID document exceeds 256 KiB".into(),
            ));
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
    let compressed = key.to_encoded_point(true);
    let mut buf = Vec::with_capacity(2 + 33);
    buf.extend_from_slice(&[0x80, 0x24]);
    buf.extend_from_slice(compressed.as_bytes());
    multibase::encode(multibase::Base::Base58Btc, buf)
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
    // Reject loopback/private IP literals in production DID resolution.
    if let Ok(ip) = raw_host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(IndexerError::InvalidArchiveToken(
                "non-public did:web IP refused".into(),
            ));
        }
    }
    if raw_host.eq_ignore_ascii_case("localhost") || raw_host.ends_with(".localhost") {
        return Err(IndexerError::InvalidArchiveToken(
            "localhost did:web refused".into(),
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
    url::Url::parse(&url_str)
        .map_err(|_| IndexerError::InvalidArchiveToken("invalid did:web URL".into()))
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_unique_local(),
    }
}
