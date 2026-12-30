//! Stateless Home-`mls-ds` Space Credential, Space Read, & Signed `mailboxKeys` Relays.
//!
//! Preserves metadata privacy when a client accesses a remote Space Authority or remote writer PDS:
//! - The client connects ONLY to its own home `mls-ds` (`blue.catbird.chat.relaySpaceCredential`,
//!   `blue.catbird.chat.relaySpaceRead`, and `blue.catbird.partridge.getMailboxKeysRecord`).
//! - The home `mls-ds` resolves the target DID's HTTPS `:443` endpoint, enforces DNS-pinned SSRF
//!   protection (`M-F06`), enforces a strict read-only `com.atproto.space.*` NSID allowlist,
//!   forwards the client's RFC 9421 PoP headers (`Authorization`, `Atproto-Space-Audience`,
//!   `Accept-Signature`, `Signature-Input`, `Signature`) untouched,
//!   preserves upstream `Atproto-Space-Commit`, `Atproto-Space-Record`, `Signature-Input`,
//!   `Signature`, and `Vary` headers, and writes ZERO operational database
//!   rows on the home `mls-ds`.
//! - `relay_mailbox_keys_record` fetches `com.atproto.sync.getRecord` (`application/vnd.ipld.car`),
//!   verifies CARv1 block CIDs, canonical IPLD DAG-CBOR encoding, the ATProto v3 root commit
//!   signature under `targetDid`'s resolved `#atproto` key, and authenticated MST inclusion or
//!   non-inclusion before accepting any record or `404 RecordNotFound`.

#[cfg(any(test, feature = "test-support"))]
use std::{
    collections::{BTreeMap, HashMap},
    sync::RwLock,
};
use std::{net::SocketAddr, time::Duration};

use crate::blue_catbird::partridge::mailbox_keys::MailboxKeys;
use crate::space_primitives::tokens::{ParsedToken, SpaceTokenKind};
use petrel_crypto::ATProtoJWTVerificationKey as SpaceVerifyingKey;
use petrel_spaces::decode_p256_did_key;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::{
    federation::{
        errors::FederationError,
        resolver::{send_hardened_resolution_request, DsResolver},
    },
    push_gateway::ssrf::PushGatewaySsrfError,
    util::outbound_body::{
        collect_bounded, OutboundBodyError, ResponseBodyBudget, DID_DOCUMENT_MAX_BYTES,
        ERROR_RESPONSE_MAX_BYTES, ORDINARY_DS_CONTROL_MAX_BYTES, PROFILE_OR_DEVICE_MAX_BYTES,
    },
};

/// Closed allowlist of read-only `com.atproto.space.*` NSIDs permitted through `relaySpaceRead`.
pub const ALLOWED_SPACE_READ_NSIDS: &[&str] = &[
    "com.atproto.space.listWriters",
    "com.atproto.space.getSpace",
    "com.atproto.space.listRecords",
    "com.atproto.space.getRecord",
    "com.atproto.space.listRepoOps",
    "com.atproto.space.getLatestCommit",
    "com.atproto.space.getRepo",
    "com.atproto.space.getBlob",
];

/// Record reads cover 1 MiB `MAX_RECORD_BYTES` payloads plus JSON envelope
/// fields and base64 expansion for binary values.
const SPACE_RECORD_RESPONSE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// List reads (`listRecords`, `listRepoOps`) cover `atproto-spacesd`'s 4 MiB
/// `MAX_LIST_RECORDS_RESPONSE_BYTES` page budget plus JSON framing overhead.
const SPACE_LIST_RESPONSE_MAX_BYTES: usize = 5 * 1024 * 1024;
/// Blob reads cover the client's 10 MiB encrypted-attachment ceiling plus
/// framing overhead. Repository exports are larger but still explicitly
/// bounded because this relay currently returns one in-memory HTTP body.
const SPACE_BLOB_RESPONSE_MAX_BYTES: usize = 16 * 1024 * 1024;
const SPACE_REPO_RESPONSE_MAX_BYTES: usize = 64 * 1024 * 1024;
const MAILBOX_KEYS_RECORD_MAX_BYTES: usize = 1024 * 1024;
/// `accountDeletedEntry.keyProof` and `accountDeletedEntry.revocationProof` lexicon ceiling, including CAR framing.
const CHAT_DEVICE_KEY_PROOF_MAX_BYTES: usize = 16 * 1024;
const CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES: usize = 16 * 1024;
const PDS_DEVICE_REVOCATION_DOMAIN: &[u8] = b"CATBIRD-CHAT-PDS-DEVICE-REVOCATION-V1\0";
const MAX_MAILBOX_EPOCH_NUMBER: i64 = 999_999_999_999;

fn space_read_response_max_bytes(nsid: &str, status: reqwest::StatusCode) -> usize {
    if !status.is_success() {
        return ERROR_RESPONSE_MAX_BYTES;
    }
    match nsid {
        "com.atproto.space.getRecord" => SPACE_RECORD_RESPONSE_MAX_BYTES,
        "com.atproto.space.listRecords" | "com.atproto.space.listRepoOps" => {
            SPACE_LIST_RESPONSE_MAX_BYTES
        }
        "com.atproto.space.getBlob" => SPACE_BLOB_RESPONSE_MAX_BYTES,
        "com.atproto.space.getRepo" => SPACE_REPO_RESPONSE_MAX_BYTES,
        "com.atproto.space.listWriters"
        | "com.atproto.space.getSpace"
        | "com.atproto.space.getLatestCommit" => ORDINARY_DS_CONTROL_MAX_BYTES,
        _ => ORDINARY_DS_CONTROL_MAX_BYTES,
    }
}

fn body_read_was_transient(error: &OutboundBodyError) -> bool {
    matches!(
        error,
        OutboundBodyError::DeadlineExceeded | OutboundBodyError::ReadFailed(_)
    )
}

pub fn is_allowed_space_read_nsid(nsid: &str) -> bool {
    ALLOWED_SPACE_READ_NSIDS.contains(&nsid)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpaceRelayError {
    #[error("invalid Space relay request: {0}")]
    InvalidRequest(String),
    #[error("disallowed Space read NSID: {0}")]
    InvalidNsid(String),
    #[error("invalid or SSRF-blocked target endpoint: {0}")]
    InvalidTargetEndpoint(String),
    #[error("invalid delegation token rejected upstream: {0}")]
    InvalidDelegationToken(String),
    /// The Space authority authenticated the request and denied it (HTTP 403): its exact
    /// response body, which a signed refusal must reach the client in unchanged.
    #[error("Space authority denied the credential")]
    Forbidden(bytes::Bytes),
    /// The target answered definitively but unusably (4xx, malformed or
    /// unverifiable response).
    #[error("upstream Space endpoint error: {0}")]
    UpstreamError(String),
    /// The target or a document it needs could not answer now (DNS, connect,
    /// timeout, body read, or HTTP 5xx/429). Nothing was decided: retry.
    #[error("upstream Space endpoint unavailable: {0}")]
    UpstreamUnavailable(String),
    /// A verified PDS repository proof establishes that the device was already revoked
    /// by a sibling or does not match the delete operation being attempted.
    #[error("device revocation proof rejected device authority: {0}")]
    DeviceRevoked(String),
}

/// A failed DNS lookup decided nothing; every other refusal is permanent.
fn target_endpoint_error(error: PushGatewaySsrfError) -> SpaceRelayError {
    match error {
        PushGatewaySsrfError::DnsResolutionFailed(_) => {
            SpaceRelayError::UpstreamUnavailable(error.to_string())
        }
        PushGatewaySsrfError::InvalidUrl(_)
        | PushGatewaySsrfError::NonHttpsOrBadPort
        | PushGatewaySsrfError::InvalidPathOrQuery
        | PushGatewaySsrfError::MissingHost
        | PushGatewaySsrfError::ForbiddenIp(_) => {
            SpaceRelayError::InvalidTargetEndpoint(error.to_string())
        }
    }
}

/// An upstream 5xx or 429 decided nothing.
fn retryable_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

#[derive(Debug, Clone)]
struct ResolvedRelayEndpoint {
    base_url: String,
    host: String,
    pinned_addrs: Vec<SocketAddr>,
    is_test_override: bool,
}

#[cfg(any(test, feature = "test-support"))]
fn test_relay_targets() -> &'static RwLock<HashMap<String, String>> {
    static TARGETS: std::sync::LazyLock<RwLock<HashMap<String, String>>> =
        std::sync::LazyLock::new(|| RwLock::new(HashMap::new()));
    &TARGETS
}

/// Register a test-only loopback Space target endpoint for `target_did`.
///
/// Credential fixtures must also serve the authority's `#atproto` DID document at the loopback
/// base URL's `/.well-known/did.json` (did-web-test); overriding transport never skips JWT
/// verification.
#[cfg(any(test, feature = "test-support"))]
pub fn register_test_space_relay_target(target_did: &str, loopback_base_url: &str) {
    let norm = crate::identity::canonical_did(target_did).to_string();
    if let Ok(mut guard) = test_relay_targets().write() {
        guard.insert(norm, loopback_base_url.trim_end_matches('/').to_string());
    }
}

const SPACE_ENDPOINT_CACHE_TTL: Duration = Duration::from_secs(60);
const SPACE_ENDPOINT_CACHE_MAX: usize = 16_384;
const PINNED_SPACE_CLIENTS_MAX: usize = 1_024;
const PINNED_SPACE_CLIENTS_IDLE_TTL: Duration = Duration::from_secs(10 * 60);

static SPACE_ENDPOINT_CACHE: std::sync::LazyLock<moka::sync::Cache<String, ResolvedRelayEndpoint>> =
    std::sync::LazyLock::new(|| {
        moka::sync::Cache::builder()
            .max_capacity(SPACE_ENDPOINT_CACHE_MAX as u64)
            .time_to_live(SPACE_ENDPOINT_CACHE_TTL)
            .build()
    });

static SPACE_CREDENTIAL_KEY_CACHE: std::sync::LazyLock<
    moka::sync::Cache<String, SpaceVerifyingKey>,
> = std::sync::LazyLock::new(|| {
    moka::sync::Cache::builder()
        .max_capacity(SPACE_ENDPOINT_CACHE_MAX as u64)
        .time_to_live(SPACE_ENDPOINT_CACHE_TTL)
        .build()
});

static PINNED_SPACE_RELAY_CLIENTS: std::sync::LazyLock<
    moka::sync::Cache<(String, Vec<SocketAddr>), reqwest::Client>,
> = std::sync::LazyLock::new(|| {
    moka::sync::Cache::builder()
        .max_capacity(PINNED_SPACE_CLIENTS_MAX as u64)
        .time_to_idle(PINNED_SPACE_CLIENTS_IDLE_TTL)
        .build()
});

async fn validate_https_url_nonblocking(
    url: &str,
) -> Result<crate::push_gateway::ssrf::ValidatedGatewayTarget, SpaceRelayError> {
    crate::push_gateway::ssrf::validate_https_url_async(url, None, false)
        .await
        .map_err(target_endpoint_error)
}

fn invalidate_cached_space_endpoint(target_did: &str) {
    let bare = crate::identity::canonical_did(target_did);
    SPACE_ENDPOINT_CACHE.invalidate(bare);
}

async fn resolve_ssrf_safe_space_endpoint(
    target_did: &str,
) -> Result<ResolvedRelayEndpoint, SpaceRelayError> {
    let bare_did = crate::identity::canonical_did(target_did).to_string();

    #[cfg(any(test, feature = "test-support"))]
    if let Some(loopback) = test_relay_targets()
        .read()
        .ok()
        .and_then(|m| m.get(&bare_did).cloned())
    {
        return Ok(ResolvedRelayEndpoint {
            base_url: loopback,
            host: "127.0.0.1".to_string(),
            pinned_addrs: Vec::new(),
            is_test_override: true,
        });
    }

    let can_cache = !crate::sim_hooks::is_deterministic_clock_active();
    if can_cache {
        if let Some(resolved) = SPACE_ENDPOINT_CACHE.get(&bare_did) {
            return Ok(resolved);
        }
    }

    if bare_did.starts_with("did:web:") {
        let base_url = crate::identity::did_web_service_endpoint(&bare_did).ok_or_else(|| {
            SpaceRelayError::InvalidTargetEndpoint(format!("bad did:web: {bare_did}"))
        })?;
        let trimmed = base_url.trim_end_matches('/').to_string();
        let validated = validate_https_url_nonblocking(&trimmed).await?;
        let resolved = ResolvedRelayEndpoint {
            base_url: trimmed,
            host: validated.host,
            pinned_addrs: validated.pinned_addrs,
            is_test_override: false,
        };
        if can_cache {
            SPACE_ENDPOINT_CACHE.insert(bare_did, resolved.clone());
        }
        return Ok(resolved);
    }

    if bare_did.starts_with("did:plc:") {
        let plc_base = std::env::var("PLC_DIRECTORY_URL")
            .unwrap_or_else(|_| "https://plc.directory".to_string());
        let plc_url = format!("{}/{}", plc_base.trim_end_matches('/'), bare_did);
        let validated_plc = validate_https_url_nonblocking(&plc_url).await?;
        let plc_target = ResolvedRelayEndpoint {
            base_url: validated_plc.effective_url.clone(),
            host: validated_plc.host,
            pinned_addrs: validated_plc.pinned_addrs,
            is_test_override: false,
        };
        let plc_client = build_pinned_client(&plc_target)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let doc_resp = crate::sim_hooks::send_reqwest(plc_client.get(&validated_plc.effective_url))
            .await
            .map_err(SpaceRelayError::UpstreamUnavailable)?;
        let status = doc_resp.status();
        if !status.is_success() {
            let reason = format!("PLC resolution HTTP {}", status.as_u16());
            return Err(if retryable_status(status) {
                SpaceRelayError::UpstreamUnavailable(reason)
            } else {
                SpaceRelayError::InvalidTargetEndpoint(reason)
            });
        }
        let doc_bytes = collect_bounded(
            doc_resp,
            ResponseBodyBudget::new(DID_DOCUMENT_MAX_BYTES, deadline),
        )
        .await
        .map_err(|error| {
            if body_read_was_transient(&error) {
                SpaceRelayError::UpstreamUnavailable(error.to_string())
            } else {
                SpaceRelayError::InvalidTargetEndpoint(error.to_string())
            }
        })?;
        let doc: Value = serde_json::from_slice(&doc_bytes)
            .map_err(|error| SpaceRelayError::InvalidTargetEndpoint(error.to_string()))?;
        let svc_ep = doc
            .get("service")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find_map(|s| {
                    let id = s.get("id").and_then(Value::as_str)?;
                    if id.ends_with("#atproto_pds") || id.ends_with("#atproto_mls") {
                        s.get("serviceEndpoint").and_then(Value::as_str)
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| {
                SpaceRelayError::InvalidTargetEndpoint(
                    "missing #atproto_pds/#atproto_mls service".into(),
                )
            })?
            .trim_end_matches('/')
            .to_string();

        let validated = validate_https_url_nonblocking(&svc_ep).await?;
        let resolved = ResolvedRelayEndpoint {
            base_url: svc_ep,
            host: validated.host,
            pinned_addrs: validated.pinned_addrs,
            is_test_override: false,
        };
        if can_cache {
            SPACE_ENDPOINT_CACHE.insert(bare_did, resolved.clone());
        }
        return Ok(resolved);
    }

    Err(SpaceRelayError::InvalidTargetEndpoint(format!(
        "unsupported DID method: {bare_did}"
    )))
}

fn build_pinned_client(target: &ResolvedRelayEndpoint) -> Result<reqwest::Client, SpaceRelayError> {
    if target.is_test_override || target.pinned_addrs.is_empty() {
        static UNPINNED_SPACE_RELAY_CLIENT: std::sync::OnceLock<reqwest::Client> =
            std::sync::OnceLock::new();
        return Ok(UNPINNED_SPACE_RELAY_CLIENT
            .get_or_init(|| {
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .tcp_nodelay(true)
                    .pool_max_idle_per_host(32)
                    .timeout(Duration::from_secs(15))
                    .build()
                    .expect("build unpinned space relay HTTP client")
            })
            .clone());
    }
    let mut canonical_addrs = target.pinned_addrs.clone();
    canonical_addrs.sort_unstable();
    canonical_addrs.dedup();
    let cache_key = (target.host.clone(), canonical_addrs.clone());
    PINNED_SPACE_RELAY_CLIENTS
        .try_get_with(cache_key, || {
            crate::push_gateway::ssrf::pinned_http_client_builder(
                &target.host,
                &canonical_addrs,
                Duration::from_secs(15),
            )
            .tcp_nodelay(true)
            .pool_max_idle_per_host(32)
            .build()
        })
        .map_err(|e| SpaceRelayError::UpstreamUnavailable(e.to_string()))
}

async fn resolve_space_credential_key(
    authority_did: &str,
    target: &ResolvedRelayEndpoint,
    force_refresh: bool,
) -> Result<SpaceVerifyingKey, SpaceRelayError> {
    let can_cache = !target.is_test_override && !crate::sim_hooks::is_deterministic_clock_active();
    if can_cache && !force_refresh {
        if let Some(key) = SPACE_CREDENTIAL_KEY_CACHE.get(authority_did) {
            return Ok(key);
        }
    }

    let document_url = if target.is_test_override {
        // The test-only loopback override serves every authority's document here.
        format!(
            /* did-web-test */ "{}/.well-known/did.json",
            target.base_url
        )
    } else if authority_did.starts_with("did:web:") {
        crate::identity::did_web_document_url(authority_did).ok_or_else(|| {
            SpaceRelayError::InvalidTargetEndpoint("invalid authority did:web".into())
        })?
    } else {
        let plc_base = std::env::var("PLC_DIRECTORY_URL")
            .unwrap_or_else(|_| "https://plc.directory".to_string());
        format!("{}/{}", plc_base.trim_end_matches('/'), authority_did)
    };
    let (document_url, client) = if target.is_test_override {
        (document_url, build_pinned_client(target)?)
    } else {
        let validated = validate_https_url_nonblocking(&document_url).await?;
        let document_target = ResolvedRelayEndpoint {
            base_url: validated.effective_url,
            host: validated.host,
            pinned_addrs: validated.pinned_addrs,
            is_test_override: false,
        };
        let client = build_pinned_client(&document_target)?;
        (document_target.base_url, client)
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let response = crate::sim_hooks::send_reqwest(client.get(&document_url))
        .await
        .map_err(SpaceRelayError::UpstreamUnavailable)?;
    let status = response.status();
    if !status.is_success() {
        let reason = format!("authority DID document HTTP {}", status.as_u16());
        return Err(if retryable_status(status) {
            SpaceRelayError::UpstreamUnavailable(reason)
        } else {
            SpaceRelayError::UpstreamError(reason)
        });
    }
    let bytes = collect_bounded(
        response,
        ResponseBodyBudget::new(DID_DOCUMENT_MAX_BYTES, deadline),
    )
    .await
    .map_err(|e| match e {
        OutboundBodyError::DeadlineExceeded | OutboundBodyError::ReadFailed(_) => {
            SpaceRelayError::UpstreamUnavailable(e.to_string())
        }
        OutboundBodyError::DeclaredTooLarge { .. }
        | OutboundBodyError::StreamedTooLarge { .. }
        | OutboundBodyError::LengthOverflow
        | OutboundBodyError::InvalidJson(_) => SpaceRelayError::UpstreamError(e.to_string()),
    })?;
    let doc = petrel_spaces::SpaceDidDocument::from_json_bytes(&bytes)
        .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    if doc.id.as_str() != authority_did {
        return Err(SpaceRelayError::UpstreamError(
            "authority DID document id mismatch".into(),
        ));
    }
    let key = petrel_spaces::extract_signing_key(&doc, "#atproto")
        .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    if can_cache {
        SPACE_CREDENTIAL_KEY_CACHE.insert(authority_did.to_string(), key.clone());
    }
    Ok(key)
}

/// Optional Nov-12 `authorizeSpaceSync` inputs forwarded through `relaySpaceCredential`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RelayCredentialOptions<'a> {
    pub client_attestation: Option<&'a str>,
    pub notify: Option<(&'a str, &'a str)>,
    pub space_rev: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpstreamNotifyTarget<'a> {
    endpoint: &'a str,
    token: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpstreamCredentialRequest<'a> {
    space: &'a str,
    credential_key: &'a str,
    delegation_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_attestation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notify: Option<UpstreamNotifyTarget<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpstreamCredentialOutput {
    credential: String,
    #[serde(default)]
    space_rev: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayedCredentialOutput {
    pub credential: String,
    pub expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_rev: Option<String>,
}

/// Exchange via standard POST JSON (`com.atproto.space.authorizeSpaceSync`) and return only an
/// authority-verified, PoP-bound credential.
pub async fn relay_space_credential_stateless(
    authority_did: &str,
    space_uri: &str,
    delegation_token: &str,
    credential_key: &str,
) -> Result<RelayedCredentialOutput, SpaceRelayError> {
    relay_space_credential_with_options(
        authority_did,
        space_uri,
        delegation_token,
        credential_key,
        RelayCredentialOptions::default(),
    )
    .await
}

/// Exchange via standard POST JSON (`com.atproto.space.authorizeSpaceSync`) with optional Nov-12
/// `clientAttestation`, `notify`, and `spaceRev` parameters.
pub async fn relay_space_credential_with_options(
    authority_did: &str,
    space_uri: &str,
    delegation_token: &str,
    credential_key: &str,
    options: RelayCredentialOptions<'_>,
) -> Result<RelayedCredentialOutput, SpaceRelayError> {
    let authority_did = crate::identity::canonical_did(authority_did);
    // Strict: exactly `at:space/{authorityDid}/{spaceType}/{skey}`, the string the
    // authority's credential `sub` must then equal.
    let space = crate::space_primitives::parse_strict_space_ref(space_uri).ok_or_else(|| {
        SpaceRelayError::InvalidRequest(
            "space must be an at:space/{did}/{spaceType}/{skey} Space ref".into(),
        )
    })?;
    if space.space_did().as_str() != authority_did {
        return Err(SpaceRelayError::InvalidRequest(
            "Space authority does not match authorityDid".into(),
        ));
    }
    decode_p256_did_key(credential_key)
        .map_err(|e| SpaceRelayError::InvalidRequest(e.to_string()))?;
    if let Some(rev) = options.space_rev {
        if crate::space_primitives::decode_tid_micros(rev).is_none() {
            return Err(SpaceRelayError::InvalidRequest(
                "spaceRev must be a canonical 13-character TID".into(),
            ));
        }
    }

    let target = resolve_ssrf_safe_space_endpoint(authority_did).await?;
    let client = build_pinned_client(&target)?;

    let url = format!(
        "{}/xrpc/com.atproto.space.authorizeSpaceSync",
        target.base_url
    );
    let request = UpstreamCredentialRequest {
        space: space_uri,
        credential_key,
        delegation_token,
        client_attestation: options.client_attestation.filter(|s| !s.is_empty()),
        notify: options
            .notify
            .map(|(endpoint, token)| UpstreamNotifyTarget { endpoint, token }),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let resp = crate::sim_hooks::send_reqwest(client.post(&url).json(&request))
        .await
        .map_err(|e| {
            invalidate_cached_space_endpoint(authority_did);
            SpaceRelayError::UpstreamUnavailable(e)
        })?;
    let status = resp.status();
    let max_bytes = if status.is_success() {
        PROFILE_OR_DEVICE_MAX_BYTES
    } else {
        ERROR_RESPONSE_MAX_BYTES
    };
    let bytes = collect_bounded(resp, ResponseBodyBudget::new(max_bytes, deadline))
        .await
        .map_err(|error| {
            let reason = error.to_string();
            if retryable_status(status) || body_read_was_transient(&error) {
                SpaceRelayError::UpstreamUnavailable(reason)
            } else if status == reqwest::StatusCode::UNAUTHORIZED {
                SpaceRelayError::InvalidDelegationToken(reason)
            } else if status == reqwest::StatusCode::FORBIDDEN {
                // An unreadable refusal carries no signature the client could verify.
                SpaceRelayError::Forbidden(bytes::Bytes::new())
            } else {
                SpaceRelayError::UpstreamError(reason)
            }
        })?;

    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Err(SpaceRelayError::InvalidDelegationToken(
            String::from_utf8_lossy(&bytes).into_owned(),
        ));
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(SpaceRelayError::Forbidden(bytes));
    }
    if !status.is_success() {
        let reason = format!(
            "upstream authorizeSpaceSync HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        );
        return Err(if retryable_status(status) {
            SpaceRelayError::UpstreamUnavailable(reason)
        } else {
            SpaceRelayError::UpstreamError(reason)
        });
    }

    let upstream: UpstreamCredentialOutput = serde_json::from_slice(&bytes)
        .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    if let Some(ref rev) = upstream.space_rev {
        if crate::space_primitives::decode_tid_micros(rev).is_none() {
            return Err(SpaceRelayError::UpstreamError(
                "upstream authorizeSpaceSync returned malformed spaceRev".into(),
            ));
        }
    }

    let key = resolve_space_credential_key(authority_did, &target, false).await?;
    let now_sec = crate::sim_hooks::current_utc().timestamp().max(0) as u64;
    let parsed = ParsedToken::parse(SpaceTokenKind::Credential, &upstream.credential, now_sec)
        .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    let claims = &parsed.claims;
    let sig_valid = if parsed.verify(&key) {
        true
    } else if !target.is_test_override {
        let refreshed_key = resolve_space_credential_key(authority_did, &target, true).await?;
        parsed.verify(&refreshed_key)
    } else {
        false
    };
    if !sig_valid
        || claims.iss != authority_did
        || claims.sub != space_uri
        || claims.cnf_kid() != Some(credential_key)
        || claims.exp <= now_sec
    {
        return Err(SpaceRelayError::UpstreamError(
            "credential failed issuer/Space/PoP-key/expiry binding checks".into(),
        ));
    }
    let expires_at = i64::try_from(claims.exp)
        .ok()
        .and_then(|exp| chrono::DateTime::from_timestamp(exp, 0))
        .ok_or_else(|| SpaceRelayError::UpstreamError("invalid credential expiry".into()))?
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    Ok(RelayedCredentialOutput {
        credential: upstream.credential,
        expires_at,
        space_rev: upstream.space_rev,
    })
}

fn valid_record_key(rkey: &str) -> bool {
    (1..=512).contains(&rkey.len())
        && rkey != "."
        && rkey != ".."
        && rkey.is_ascii()
        && rkey.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'~' | b'-')
        })
}

fn space_verifying_key_to_multikey(
    atproto_key: &SpaceVerifyingKey,
) -> Result<labyrinth_protocol::DecodedMultikey, SpaceRelayError> {
    let pk = atproto_key
        .public_key()
        .map_err(|_| SpaceRelayError::UpstreamError("invalid target #atproto public key".into()))?;
    let bytes: [u8; 33] = *pk.compressed_representation();
    match pk.curve() {
        petrel_crypto::curve::ATProtoKeyCurve::P256 => {
            Ok(labyrinth_protocol::DecodedMultikey::P256(bytes))
        }
        petrel_crypto::curve::ATProtoKeyCurve::Secp256k1 => {
            Ok(labyrinth_protocol::DecodedMultikey::Secp256k1(bytes))
        }
    }
}

fn require_current_signature(authenticated: bool) -> Result<(), SpaceRelayError> {
    if authenticated {
        Ok(())
    } else {
        Err(SpaceRelayError::UpstreamError(
            "ATProto commit signature failed verification under target #atproto key".into(),
        ))
    }
}

fn validate_mailbox_keys_cbor_value(
    record_bytes: &[u8],
    record_cid: cid::Cid,
    target_did: &str,
    rkey: &str,
) -> Result<bytes::Bytes, SpaceRelayError> {
    let typed: MailboxKeys = petrel_core::from_dag_cbor_strict(record_bytes).map_err(|_| {
        SpaceRelayError::UpstreamError("malformed mailboxKeys DAG-CBOR record".into())
    })?;
    // Petrel emits the knownValues `backend` field as a plain String.
    if matches!(typed.backend.as_deref(), Some(other) if other != "space" && other != "mlsDs") {
        return Err(SpaceRelayError::UpstreamError(
            "unknown mailboxKeys backend variant".into(),
        ));
    }
    if typed.extra_data.as_ref().is_some_and(|m| !m.is_empty())
        || typed
            .current
            .extra_data
            .as_ref()
            .is_some_and(|m| !m.is_empty())
        || typed
            .current
            .attestation
            .extra_data
            .as_ref()
            .is_some_and(|m| !m.is_empty())
    {
        return Err(SpaceRelayError::UpstreamError(
            "unexpected unknown fields in mailboxKeys record".into(),
        ));
    }

    let current = &typed.current;
    let exact_lengths = [
        (current.auth_pubkey.0.len(), 32usize),
        (current.encryption_pubkey.0.len(), 1216),
        (current.signing_pubkey.0.len(), 32),
        (current.members_hash.0.len(), 32),
        (current.epoch_head.0.len(), 32),
        (current.self_sig.0.len(), 64),
        (current.attestation.transport_pubkey.0.len(), 32),
        (current.attestation.sig.0.len(), 64),
    ];
    if !(0..=MAX_MAILBOX_EPOCH_NUMBER).contains(&current.epoch_number)
        || exact_lengths
            .iter()
            .any(|(actual, expected)| actual != expected)
        || current
            .previous_epoch_head
            .as_ref()
            .is_some_and(|value| value.0.len() != 32)
        || current
            .prev_sig
            .as_ref()
            .is_some_and(|value| value.0.len() != 64)
    {
        return Err(SpaceRelayError::UpstreamError(
            "mailboxKeys value violates the epoch schema".into(),
        ));
    }
    if rkey != "self" && rkey.len() == 12 && rkey.bytes().all(|b| b.is_ascii_digit()) {
        let expected_epoch = rkey
            .parse::<i64>()
            .map_err(|_| SpaceRelayError::UpstreamError("invalid numeric rkey".into()))?;
        if current.epoch_number != expected_epoch {
            return Err(SpaceRelayError::UpstreamError(
                "mailboxKeys epochNumber does not match 12-digit rkey".into(),
            ));
        }
    }

    let expected_uri = format!("at://{target_did}/blue.catbird.partridge.mailboxKeys/{rkey}");
    let envelope = json!({
        "uri": expected_uri,
        "cid": record_cid.to_string(),
        "value": typed,
    });
    let out = serde_json::to_vec(&envelope).map_err(|_| {
        SpaceRelayError::UpstreamError("failed to encode verified mailboxKeys JSON".into())
    })?;
    Ok(bytes::Bytes::from(out))
}

fn verify_mailbox_keys_car_proof(
    car_bytes: &[u8],
    target_did: &str,
    rkey: &str,
    atproto_key: &SpaceVerifyingKey,
) -> Result<Option<bytes::Bytes>, SpaceRelayError> {
    let (root_cid, blocks) = labyrinth_protocol::atproto_repo::parse_verified_car_v1(
        car_bytes,
        labyrinth_protocol::atproto_repo::CarLimits::server(MAILBOX_KEYS_RECORD_MAX_BYTES),
    )
    .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    let commit_bytes = blocks
        .get(&root_cid)
        .ok_or_else(|| SpaceRelayError::UpstreamError("missing root commit block".into()))?;
    let multikey = space_verifying_key_to_multikey(atproto_key)?;
    let mst_root_cid = labyrinth_protocol::atproto_repo::verify_atproto_v3_commit(
        commit_bytes,
        target_did,
        &multikey,
    )
    .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    let mst_key = format!("blue.catbird.partridge.mailboxKeys/{rkey}");
    let Some(record_cid) =
        labyrinth_protocol::atproto_repo::walk_mst_proof(&blocks, mst_root_cid, mst_key.as_bytes())
            .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?
    else {
        return Ok(None);
    };
    let record_bytes = blocks.get(&record_cid).ok_or_else(|| {
        SpaceRelayError::UpstreamError(
            "MST included mailboxKeys CID but CAR omitted record block".into(),
        )
    })?;
    let json_bytes = validate_mailbox_keys_cbor_value(record_bytes, record_cid, target_did, rkey)?;
    Ok(Some(json_bytes))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChatDeviceRecordProof {
    #[serde(rename = "$type")]
    record_type: String,
    #[serde(with = "serde_bytes")]
    mls_signature_public_key: Vec<u8>,
    algorithm: String,
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChatDeviceRevocationRecordProof {
    #[serde(rename = "$type")]
    record_type: String,
    target_device_id: String,
    actor_device_id: String,
    #[serde(with = "serde_bytes")]
    signer_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    created_at: String,
}

#[derive(Serialize)]
struct PdsDeviceRevocationTranscriptPayload<'a> {
    // Ordered strictly by DAG-CBOR map key `(byte_len, utf8_bytes)`:
    // "repoDid" (7), "createdAt" (9), "actorDeviceId" (13), "targetDeviceId" (14).
    #[serde(rename = "repoDid")]
    repo_did: &'a str,
    #[serde(rename = "createdAt")]
    created_at: &'a str,
    #[serde(rename = "actorDeviceId")]
    actor_device_id: &'a str,
    #[serde(rename = "targetDeviceId")]
    target_device_id: &'a str,
}

fn check_canonical_device_id(device_id: &str) -> Result<(), SpaceRelayError> {
    if !valid_record_key(device_id)
        || uuid::Uuid::parse_str(device_id)
            .map(|id| id.to_string() != device_id)
            .unwrap_or(true)
    {
        return Err(SpaceRelayError::InvalidRequest(
            "actorDeviceId is not a canonical UUID record key".into(),
        ));
    }
    Ok(())
}

fn verify_signed_device_rkey_car<T: for<'de> Deserialize<'de>>(
    car_bytes: &[u8],
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
    atproto_key: &SpaceVerifyingKey,
    absent_label: &str,
) -> Result<T, SpaceRelayError> {
    let (record, authenticated) = device_record_and_signature(
        car_bytes,
        did,
        collection,
        device_id,
        max_bytes,
        atproto_key,
        absent_label,
    )?;
    require_current_signature(authenticated)?;
    serde_ipld_dagcbor::from_slice(&record)
        .map_err(|_| SpaceRelayError::UpstreamError(format!("malformed {absent_label}")))
}

fn device_record_and_signature(
    car_bytes: &[u8],
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
    atproto_key: &SpaceVerifyingKey,
    absent_label: &str,
) -> Result<(Vec<u8>, bool), SpaceRelayError> {
    let (record, authenticated) = device_record_at_head(
        car_bytes,
        did,
        collection,
        device_id,
        max_bytes,
        atproto_key,
        None,
    )?;
    let record = record.ok_or_else(|| {
        SpaceRelayError::UpstreamError(format!("{absent_label} is absent from MST"))
    })?;
    Ok((record, authenticated))
}

fn device_record_at_head(
    car_bytes: &[u8],
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
    atproto_key: &SpaceVerifyingKey,
    observed_head: Option<cid::Cid>,
) -> Result<(Option<Vec<u8>>, bool), SpaceRelayError> {
    check_canonical_device_id(device_id)?;
    let (root_cid, mut blocks) = labyrinth_protocol::atproto_repo::parse_verified_car_v1(
        car_bytes,
        labyrinth_protocol::atproto_repo::CarLimits::server(max_bytes),
    )
    .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    if observed_head.is_some_and(|head| head != root_cid) {
        return Err(SpaceRelayError::UpstreamUnavailable(
            "the actor's repository head changed during the device authority read".into(),
        ));
    }
    let commit = blocks
        .get(&root_cid)
        .ok_or_else(|| SpaceRelayError::UpstreamError("missing root commit block".into()))?;
    let multikey = space_verifying_key_to_multikey(atproto_key)?;
    let inspected =
        labyrinth_protocol::atproto_repo::inspect_atproto_v3_commit(commit, did, &multikey)
            .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    let path = format!("{collection}/{device_id}");
    let record =
        labyrinth_protocol::atproto_repo::walk_mst_proof(&blocks, inspected.data, path.as_bytes())
            .map_err(|e| SpaceRelayError::UpstreamError(e.to_string()))?;
    let bytes = record
        .map(|cid| {
            blocks.remove(&cid).ok_or_else(|| {
                SpaceRelayError::UpstreamError(format!(
                    "MST included {collection} CID but CAR omitted record"
                ))
            })
        })
        .transpose()?;
    Ok((bytes, inspected.signature_valid))
}

/// When the original commit no longer verifies under the account's current key, require
/// the authoritative PDS to prove the identical record bytes at the same DID and MST key.
async fn reanchor_device_car<'a>(
    resolver: &DsResolver,
    supplied: &'a [u8],
    did: &str,
    collection: &str,
    device_id: &str,
    maximum: usize,
    current_key: &SpaceVerifyingKey,
) -> Result<std::borrow::Cow<'a, [u8]>, SpaceRelayError> {
    let (original, signed) = device_record_and_signature(
        supplied,
        did,
        collection,
        device_id,
        maximum,
        current_key,
        collection,
    )?;
    if signed {
        return Ok(std::borrow::Cow::Borrowed(supplied));
    }
    let (current, _) =
        fetch_chat_device_repo_car(resolver, did, collection, device_id, maximum).await?;
    let (record, signed) = device_record_and_signature(
        &current,
        did,
        collection,
        device_id,
        maximum,
        current_key,
        collection,
    )?;
    require_current_signature(signed)?;
    if original != record {
        return Err(SpaceRelayError::DeviceRevoked(
            "current repository record differs from deletion evidence".into(),
        ));
    }
    Ok(std::borrow::Cow::Owned(current))
}

/// Retain the original evidence for replication. The temporary current proofs only
/// authorize identical device records when the original repository key has rotated.
pub(super) async fn verify_peer_deletion_evidence(
    resolver: &DsResolver,
    did: &str,
    evidence: &crate::federation::receipt::AccountDeletionEvidence,
    key: &SpaceVerifyingKey,
) -> Result<chrono::DateTime<chrono::Utc>, SpaceRelayError> {
    evidence
        .check_shape()
        .map_err(SpaceRelayError::InvalidRequest)?;
    let write: crate::account_erasure::WriteBodyWire =
        serde_json::from_slice(&evidence.actor_write.write_body)
            .map_err(|_| SpaceRelayError::InvalidRequest("malformed actorWrite".into()))?;
    let mut authenticated = evidence.clone();
    let key_car = evidence
        .key_proof
        .as_deref()
        .ok_or_else(|| SpaceRelayError::InvalidRequest("missing device key proof".into()))?;
    if let std::borrow::Cow::Owned(current) =
        reanchor_device_key_car(resolver, key_car, did, &write.actor_device_id, key).await?
    {
        authenticated.key_proof = Some(current);
    }
    let revoked = evidence
        .revocation_proof
        .as_deref()
        .ok_or_else(|| SpaceRelayError::InvalidRequest("missing revocation proof".into()))?;
    if let std::borrow::Cow::Owned(current) = reanchor_device_car(
        resolver,
        revoked,
        did,
        "blue.catbird.chat.deviceRevocation",
        &write.actor_device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
        key,
    )
    .await?
    {
        authenticated.revocation_proof = Some(current);
    }
    verify_account_deletion_evidence(did, &authenticated, key)
}

pub(super) async fn reanchor_device_key_car<'a>(
    resolver: &DsResolver,
    supplied: &'a [u8],
    did: &str,
    device_id: &str,
    key: &SpaceVerifyingKey,
) -> Result<std::borrow::Cow<'a, [u8]>, SpaceRelayError> {
    reanchor_device_car(
        resolver,
        supplied,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
        key,
    )
    .await
}

/// Verify the exact signed repository commit, MST inclusion path, and device record
/// against the DID's independently resolved `#atproto` key. The returned CAR is
/// suitable for copying into `accountDeletedEntry.keyProof` unchanged.
pub fn verify_chat_device_key_proof(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    atproto_key: &SpaceVerifyingKey,
) -> Result<(), SpaceRelayError> {
    let (key, _) = chat_device_key_and_creation(car_bytes, did, device_id, atproto_key)?;
    if key != *signing_key {
        return Err(SpaceRelayError::UpstreamError(
            "chat device record does not bind the admitted signing key".into(),
        ));
    }
    Ok(())
}

/// Recover the signing key and enrollment instant from the account's signed record.
pub(crate) fn chat_device_key_and_creation(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    atproto_key: &SpaceVerifyingKey,
) -> Result<([u8; 32], chrono::DateTime<chrono::Utc>), SpaceRelayError> {
    let record: ChatDeviceRecordProof = verify_signed_device_rkey_car(
        car_bytes,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
        atproto_key,
        "chat device record",
    )?;
    decode_enrollment_key(record)
}

fn decode_enrollment_key(
    record: ChatDeviceRecordProof,
) -> Result<([u8; 32], chrono::DateTime<chrono::Utc>), SpaceRelayError> {
    if record.record_type != "blue.catbird.chat.device"
        || !record.algorithm.eq_ignore_ascii_case("ed25519")
    {
        return Err(SpaceRelayError::InvalidRequest(
            "unsupported device record".into(),
        ));
    }
    let key = record
        .mls_signature_public_key
        .try_into()
        .map_err(|_| SpaceRelayError::InvalidRequest("invalid device key length".into()))?;
    let created = chrono::DateTime::parse_from_rfc3339(&record.created_at)
        .map_err(|_| SpaceRelayError::InvalidRequest("invalid enrollment timestamp".into()))?;
    Ok((key, created.with_timezone(&chrono::Utc)))
}

/// Independently authorize a destructive federated action with the account's repository key.
/// Only fully proven, device-signed writes over the exact deletion payload establish a cutoff.
pub(crate) fn verify_account_deletion_evidence(
    did: &str,
    evidence: &crate::federation::receipt::AccountDeletionEvidence,
    atproto_key: &SpaceVerifyingKey,
) -> Result<chrono::DateTime<chrono::Utc>, SpaceRelayError> {
    evidence
        .check_shape()
        .map_err(SpaceRelayError::InvalidRequest)?;
    if evidence.actor_write.payload_bytes.is_none() {
        return Err(SpaceRelayError::InvalidRequest(
            "missing signed deletion payload".into(),
        ));
    }
    let write: crate::account_erasure::WriteBodyWire =
        serde_json::from_slice(&evidence.actor_write.write_body)
            .map_err(|_| SpaceRelayError::InvalidRequest("malformed actorWrite".into()))?;
    let key_car = evidence
        .key_proof
        .as_deref()
        .ok_or_else(|| SpaceRelayError::InvalidRequest("missing device key proof".into()))?;
    let revocation_car = evidence
        .revocation_proof
        .as_deref()
        .ok_or_else(|| SpaceRelayError::InvalidRequest("missing device revocation proof".into()))?;
    let signed_at = evidence
        .signed_at()
        .map_err(SpaceRelayError::InvalidRequest)?;
    let operation_id = evidence
        .operation_id()
        .map_err(SpaceRelayError::InvalidRequest)?;
    let (device_key, enrolled_at) =
        chat_device_key_and_creation(key_car, did, &write.actor_device_id, atproto_key)?;
    if enrolled_at > signed_at {
        return Err(SpaceRelayError::InvalidRequest(
            "deletion predates device enrollment".into(),
        ));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&device_key)
        .map_err(|_| SpaceRelayError::InvalidRequest("invalid device key".into()))?;
    let signature = ed25519_dalek::Signature::from_slice(&evidence.actor_write.signature)
        .map_err(|_| SpaceRelayError::InvalidRequest("invalid deletion signature length".into()))?;
    let bytes = [
        crate::account_erasure::WRITE_DOMAIN,
        evidence.actor_write.write_body.as_slice(),
    ]
    .concat();
    key.verify_strict(&bytes, &signature)
        .map_err(|_| SpaceRelayError::InvalidRequest("invalid device deletion signature".into()))?;
    let revoked_at = verified_device_revocation_instant(
        revocation_car,
        did,
        &write.actor_device_id,
        &device_key,
        &operation_id,
        signed_at,
        atproto_key,
    )?;
    if revoked_at < enrolled_at {
        return Err(SpaceRelayError::DeviceRevoked(
            "device revocation predates enrollment".into(),
        ));
    }
    Ok(signed_at)
}

/// Verify the exact signed repository commit, MST inclusion path, and self-deletion
/// `blue.catbird.chat.deviceRevocation/{device_id}` record against the DID's
/// independently resolved `#atproto` key.
///
/// Rejects sibling-authored, prior, mismatched-operation, or invalidly signed revocation
/// records with [`SpaceRelayError::DeviceRevoked`]. Missing MST inclusion returns
/// [`SpaceRelayError::UpstreamError`] so the deletion handler fails closed retryably
/// (`503 ServiceUnavailable`) before any purge occurs.
pub fn verify_chat_device_revocation_proof(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
    atproto_key: &SpaceVerifyingKey,
) -> Result<(), SpaceRelayError> {
    verified_device_revocation_instant(
        car_bytes,
        did,
        device_id,
        signing_key,
        expected_operation_id,
        expected_signed_at,
        atproto_key,
    )
    .map(|_| ())
}

fn verified_device_revocation_instant(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
    atproto_key: &SpaceVerifyingKey,
) -> Result<chrono::DateTime<chrono::Utc>, SpaceRelayError> {
    let record: ChatDeviceRevocationRecordProof = verify_signed_device_rkey_car(
        car_bytes,
        did,
        "blue.catbird.chat.deviceRevocation",
        device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
        atproto_key,
        "deviceRevocation record",
    )?;
    if record.record_type != "blue.catbird.chat.deviceRevocation" {
        return Err(SpaceRelayError::UpstreamError(
            "deviceRevocation record has unexpected $type".into(),
        ));
    }
    let expected_reason = format!("deleteAccountData:{}", hex::encode(expected_operation_id));
    if record.target_device_id != device_id
        || record.actor_device_id != device_id
        || record.signer_public_key.as_slice() != signing_key.as_slice()
        || record.reason.as_deref() != Some(expected_reason.as_str())
    {
        return Err(SpaceRelayError::DeviceRevoked(
            "deviceRevocation binds another actor or operation".into(),
        ));
    }
    if let Some(alg) = &record.algorithm {
        if !alg.eq_ignore_ascii_case("ed25519") {
            return Err(SpaceRelayError::DeviceRevoked(
                "unsupported deviceRevocation algorithm".into(),
            ));
        }
    }
    let created_at = chrono::DateTime::parse_from_rfc3339(&record.created_at)
        .map_err(|_| SpaceRelayError::DeviceRevoked("invalid deviceRevocation createdAt".into()))?;
    if created_at.with_timezone(&chrono::Utc) > expected_signed_at {
        return Err(SpaceRelayError::DeviceRevoked(
            "deviceRevocation createdAt postdates deletion signedAt".into(),
        ));
    }
    let sig_64: [u8; 64] =
        record.signature.as_slice().try_into().map_err(|_| {
            SpaceRelayError::DeviceRevoked("deviceRevocation signature length".into())
        })?;
    let payload = PdsDeviceRevocationTranscriptPayload {
        repo_did: did,
        created_at: &record.created_at,
        actor_device_id: device_id,
        target_device_id: device_id,
    };
    let cbor = serde_ipld_dagcbor::to_vec(&payload).map_err(|error| {
        SpaceRelayError::UpstreamError(format!("encode deviceRevocation DAG-CBOR: {error}"))
    })?;
    let mut transcript = Vec::with_capacity(PDS_DEVICE_REVOCATION_DOMAIN.len() + cbor.len());
    transcript.extend_from_slice(PDS_DEVICE_REVOCATION_DOMAIN);
    transcript.extend_from_slice(&cbor);
    let vk = ed25519_dalek::VerifyingKey::from_bytes(signing_key)
        .map_err(|_| SpaceRelayError::DeviceRevoked("invalid device verifying key".into()))?;
    vk.verify_strict(&transcript, &ed25519_dalek::Signature::from_bytes(&sig_64))
        .map_err(|_| {
            SpaceRelayError::DeviceRevoked("deviceRevocation signature does not verify".into())
        })?;
    Ok(created_at.with_timezone(&chrono::Utc))
}

/// Validate a caller-supplied pre-deletion CAR using a fresh DID document.
/// A PDS service is not required because the repository may already be gone.
pub async fn verify_supplied_chat_device_key_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    car_bytes: &[u8],
) -> Result<(), SpaceRelayError> {
    let atproto_key = resolver
        .resolve_did_to_atproto_key(did)
        .await
        .map_err(mailbox_resolution_error)?
        .ok_or_else(|| {
            SpaceRelayError::UpstreamError("deleted DID has no #atproto signing key".into())
        })?;
    verify_chat_device_key_proof(car_bytes, did, device_id, signing_key, &atproto_key)
}

/// Validate a caller-supplied `revocationProof` CAR using a fresh DID document.
pub async fn verify_supplied_chat_device_revocation_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
    car_bytes: &[u8],
) -> Result<(), SpaceRelayError> {
    let atproto_key = resolver
        .resolve_did_to_atproto_key(did)
        .await
        .map_err(mailbox_resolution_error)?
        .ok_or_else(|| {
            SpaceRelayError::UpstreamError("deleted DID has no #atproto signing key".into())
        })?;
    verify_chat_device_revocation_proof(
        car_bytes,
        did,
        device_id,
        signing_key,
        expected_operation_id,
        expected_signed_at,
        &atproto_key,
    )
}

async fn fetch_chat_device_repo_car(
    resolver: &DsResolver,
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, SpaceVerifyingKey), SpaceRelayError> {
    let (pds, key) = device_proof_authority(resolver, did, device_id).await?;
    let url = device_record_url(&pds, did, collection, device_id)?;
    Ok((
        fetch_device_repository_bytes(resolver, did, &url, max_bytes).await?,
        key,
    ))
}

async fn device_proof_authority(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
) -> Result<(String, SpaceVerifyingKey), SpaceRelayError> {
    if crate::identity::canonical_did(did) != did
        || petrel_core::Did::parse(did).is_err()
        || !(did.starts_with("did:plc:") || did.starts_with("did:web:"))
    {
        return Err(SpaceRelayError::InvalidRequest(
            "deleted DID must be one canonical bare did:plc or did:web".into(),
        ));
    }
    check_canonical_device_id(device_id)?;
    let (pds, atproto_key_opt) = resolver
        .resolve_did_to_pds_and_atproto_key(did)
        .await
        .map_err(mailbox_resolution_error)?;
    let atproto_key = atproto_key_opt.ok_or_else(|| {
        SpaceRelayError::UpstreamError("deleted DID has no #atproto signing key".into())
    })?;
    Ok((pds, atproto_key))
}

fn device_record_url(
    pds: &str,
    did: &str,
    collection: &str,
    device_id: &str,
) -> Result<Url, SpaceRelayError> {
    let mut url = Url::parse(&format!(
        "{}/xrpc/com.atproto.sync.getRecord",
        pds.trim_end_matches('/')
    ))
    .map_err(|error| SpaceRelayError::InvalidTargetEndpoint(error.to_string()))?;
    url.query_pairs_mut()
        .append_pair("did", did)
        .append_pair("collection", collection)
        .append_pair("rkey", device_id);
    Ok(url)
}

async fn fetch_device_repository_bytes(
    resolver: &DsResolver,
    did: &str,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, SpaceRelayError> {
    let destination = resolver
        .resolve_endpoint_destination(url.as_str())
        .await
        .map_err(mailbox_resolution_error)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let response = send_hardened_resolution_request(
        &destination,
        deadline,
        did,
        "chat device CAR proof read failed",
    )
    .await
    .map_err(mailbox_resolution_error)?;
    let status = response.status();
    let response_cap = if status.is_success() {
        max_bytes
    } else {
        ERROR_RESPONSE_MAX_BYTES
    };
    let body = collect_bounded(response, ResponseBodyBudget::new(response_cap, deadline))
        .await
        .map_err(|error| {
            if retryable_status(status) || body_read_was_transient(&error) {
                SpaceRelayError::UpstreamUnavailable(error.to_string())
            } else {
                SpaceRelayError::UpstreamError(error.to_string())
            }
        })?;
    if !status.is_success() {
        let reason = format!(
            "chat device repository read returned HTTP {}",
            status.as_u16()
        );
        return Err(if retryable_status(status) {
            SpaceRelayError::UpstreamUnavailable(reason)
        } else {
            SpaceRelayError::UpstreamError(reason)
        });
    }
    Ok(body.to_vec())
}

/// Fetch a missing proof before deleting the account's server data. The PDS URL
/// comes only from the DID document, is DNS-pinned, and receives no caller headers.
/// An unsigned HTTP 404 cannot prove the record absent and is never accepted.
pub async fn fetch_chat_device_key_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
) -> Result<Vec<u8>, SpaceRelayError> {
    let (body, atproto_key) = fetch_chat_device_repo_car(
        resolver,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
    )
    .await?;
    verify_chat_device_key_proof(&body, did, device_id, signing_key, &atproto_key)?;
    Ok(body)
}

/// Authorize the narrow post-erasure read against the actor's current signed repository.
/// Fetch both rkey witnesses from one resolved PDS, then sample its head. A moving head
/// or an incomplete witness can be retried without admitting the read.
pub(crate) async fn verify_live_recovered_enrollment(
    resolver: &DsResolver,
    did: &str,
    device: &str,
    signing_key: &[u8; 32],
) -> Result<(), SpaceRelayError> {
    let (pds, key) = device_proof_authority(resolver, did, device).await?;
    let enrollment_url = device_record_url(&pds, did, "blue.catbird.chat.device", device)?;
    let revocation_url =
        device_record_url(&pds, did, "blue.catbird.chat.deviceRevocation", device)?;
    let (enrollment, revocation) = tokio::try_join!(
        fetch_device_repository_bytes(
            resolver,
            did,
            &enrollment_url,
            CHAT_DEVICE_KEY_PROOF_MAX_BYTES
        ),
        fetch_device_repository_bytes(
            resolver,
            did,
            &revocation_url,
            CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES
        ),
    )?;
    let mut url = Url::parse(&format!(
        "{}/xrpc/com.atproto.sync.getLatestCommit",
        pds.trim_end_matches('/')
    ))
    .map_err(|error| SpaceRelayError::InvalidTargetEndpoint(error.to_string()))?;
    url.query_pairs_mut().append_pair("did", did);
    #[derive(serde::Deserialize)]
    struct LatestCommit {
        cid: String,
    }
    let latest = fetch_device_repository_bytes(resolver, did, &url, 4096).await?;
    let latest: LatestCommit = serde_json::from_slice(&latest)
        .map_err(|_| SpaceRelayError::UpstreamError("invalid latest repository commit".into()))?;
    let head = latest.cid.parse().map_err(|_| {
        SpaceRelayError::UpstreamError("invalid latest repository commit CID".into())
    })?;
    verify_current_recovered_device(
        &enrollment,
        &revocation,
        head,
        did,
        device,
        signing_key,
        &key,
    )
}

fn verify_current_recovered_device(
    key_car: &[u8],
    revocation_car: &[u8],
    observed_head: cid::Cid,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    atproto_key: &SpaceVerifyingKey,
) -> Result<(), SpaceRelayError> {
    let (record, signed) = device_record_at_head(
        key_car,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
        atproto_key,
        Some(observed_head),
    )?;
    require_current_signature(signed)?;
    let bytes = record.ok_or_else(|| {
        SpaceRelayError::UpstreamError("missing recovered device enrollment".into())
    })?;
    let enrollment = serde_ipld_dagcbor::from_slice(&bytes).map_err(|_| {
        SpaceRelayError::UpstreamError("invalid recovered device enrollment".into())
    })?;
    if decode_enrollment_key(enrollment)?.0 != *signing_key {
        return Err(SpaceRelayError::InvalidRequest(
            "recovered device signing key mismatch".into(),
        ));
    }
    let (revoked, signed) = device_record_at_head(
        revocation_car,
        did,
        "blue.catbird.chat.deviceRevocation",
        device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
        atproto_key,
        Some(observed_head),
    )?;
    require_current_signature(signed)?;
    if revoked.is_some() {
        return Err(SpaceRelayError::DeviceRevoked(
            "recovered device has a published revocation".into(),
        ));
    }
    Ok(())
}

/// Fetch and verify a missing self-deletion `blue.catbird.chat.deviceRevocation`
/// CARv1 proof from the deleting account's resolved PDS before purging data.
pub async fn fetch_chat_device_revocation_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>, SpaceRelayError> {
    let (body, atproto_key) = fetch_chat_device_repo_car(
        resolver,
        did,
        "blue.catbird.chat.deviceRevocation",
        device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
    )
    .await?;
    verify_chat_device_revocation_proof(
        &body,
        did,
        device_id,
        signing_key,
        expected_operation_id,
        expected_signed_at,
        &atproto_key,
    )?;
    Ok(body)
}

fn mailbox_resolution_error(error: FederationError) -> SpaceRelayError {
    if error.is_retryable() {
        SpaceRelayError::UpstreamUnavailable(error.to_string())
    } else {
        SpaceRelayError::InvalidTargetEndpoint(error.to_string())
    }
}

/// Read and cryptographically verify one public `mailboxKeys` record through the authenticated
/// caller's home service via `com.atproto.sync.getRecord` (`application/vnd.ipld.car`).
///
/// Only `target_did` and `rkey` influence the outbound request: the PDS endpoint and `#atproto`
/// signing key are live-resolved and DNS-pinned, the collection is fixed to
/// `blue.catbird.partridge.mailboxKeys`, and no caller URL, authorization, headers, or token are
/// forwarded. Unsigned HTTP `404`/`400` responses are NEVER trusted as `RecordNotFound`.
pub async fn relay_mailbox_keys_record(
    resolver: &DsResolver,
    target_did: &str,
    rkey: &str,
) -> Result<Option<bytes::Bytes>, SpaceRelayError> {
    if crate::identity::canonical_did(target_did) != target_did
        || petrel_core::Did::parse(target_did).is_err()
        || !(target_did.starts_with("did:plc:") || target_did.starts_with("did:web:"))
    {
        return Err(SpaceRelayError::InvalidRequest(
            "target DID must be one canonical bare did:plc or did:web".into(),
        ));
    }
    if !valid_record_key(rkey) {
        return Err(SpaceRelayError::InvalidRequest(
            "invalid mailboxKeys record key".into(),
        ));
    }

    let (pds, atproto_key_opt) = resolver
        .resolve_did_to_pds_and_atproto_key(target_did)
        .await
        .map_err(mailbox_resolution_error)?;
    let atproto_key = atproto_key_opt.ok_or_else(|| {
        SpaceRelayError::UpstreamError("target DID document has no #atproto signing key".into())
    })?;

    let mut url = Url::parse(&format!(
        "{}/xrpc/com.atproto.sync.getRecord",
        pds.trim_end_matches('/')
    ))
    .map_err(|error| SpaceRelayError::InvalidTargetEndpoint(error.to_string()))?;
    url.query_pairs_mut()
        .append_pair("did", target_did)
        .append_pair("collection", "blue.catbird.partridge.mailboxKeys")
        .append_pair("rkey", rkey);
    let destination = resolver
        .resolve_endpoint_destination(url.as_str())
        .await
        .map_err(mailbox_resolution_error)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let response = send_hardened_resolution_request(
        &destination,
        deadline,
        target_did,
        "mailboxKeys CAR proof read failed",
    )
    .await
    .map_err(mailbox_resolution_error)?;
    let status = response.status();
    let max_bytes = if status.is_success() {
        MAILBOX_KEYS_RECORD_MAX_BYTES
    } else {
        ERROR_RESPONSE_MAX_BYTES
    };
    let body = collect_bounded(response, ResponseBodyBudget::new(max_bytes, deadline))
        .await
        .map_err(|error| {
            if retryable_status(status) || body_read_was_transient(&error) {
                SpaceRelayError::UpstreamUnavailable(error.to_string())
            } else {
                SpaceRelayError::UpstreamError(error.to_string())
            }
        })?;
    if !status.is_success() {
        let reason = format!(
            "mailboxKeys sync.getRecord returned HTTP {}",
            status.as_u16()
        );
        return Err(if retryable_status(status) {
            SpaceRelayError::UpstreamUnavailable(reason)
        } else {
            SpaceRelayError::UpstreamError(reason)
        });
    }
    verify_mailbox_keys_car_proof(&body, target_did, rkey, &atproto_key)
}

pub struct RelayedSpaceReadResponse {
    pub status: u16,
    pub content_type: String,
    pub space_commit: Option<String>,
    pub space_record: Option<String>,
    pub signature_input: Option<String>,
    pub signature: Option<String>,
    pub vary: Option<String>,
    pub body: bytes::Bytes,
}

/// Statelessly relay an RFC 9421 PoP-signed `com.atproto.space.*` read request to `target_did`.
#[allow(clippy::too_many_arguments)]
pub async fn relay_space_read_stateless(
    target_did: &str,
    nsid: &str,
    query: Option<&str>,
    credential: &str,
    space_audience: &str,
    signature_input: &str,
    signature: &str,
) -> Result<RelayedSpaceReadResponse, SpaceRelayError> {
    relay_space_read_with_headers(
        target_did,
        nsid,
        query,
        credential,
        space_audience,
        None,
        signature_input,
        signature,
    )
    .await
}

/// Statelessly relay an RFC 9421 PoP-signed `com.atproto.space.*` read request, including optional
/// `Accept-Signature` negotiation and preserving signed response proof headers.
#[allow(clippy::too_many_arguments)]
pub async fn relay_space_read_with_headers(
    target_did: &str,
    nsid: &str,
    query: Option<&str>,
    credential: &str,
    space_audience: &str,
    accept_signature: Option<&str>,
    signature_input: &str,
    signature: &str,
) -> Result<RelayedSpaceReadResponse, SpaceRelayError> {
    if !is_allowed_space_read_nsid(nsid) {
        return Err(SpaceRelayError::InvalidNsid(nsid.to_string()));
    }

    let target = resolve_ssrf_safe_space_endpoint(target_did).await?;
    let client = build_pinned_client(&target)?;

    let mut url = format!("{}/xrpc/{nsid}", target.base_url);
    if let Some(q) = query.filter(|s| !s.is_empty()) {
        if q.contains('\r') || q.contains('\n') || q.contains('#') {
            return Err(SpaceRelayError::InvalidTargetEndpoint(
                "malformed query string".into(),
            ));
        }
        url.push('?');
        url.push_str(q.trim_start_matches('?'));
    }

    let mut req = client
        .get(&url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Atproto-Space-Credential {}", credential.trim()),
        )
        .header("atproto-space-audience", space_audience.trim())
        .header("signature-input", signature_input.trim())
        .header("signature", signature.trim());
    if let Some(accept_sig) = accept_signature.filter(|s| !s.is_empty()) {
        req = req.header("accept-signature", accept_sig.trim());
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let resp = crate::sim_hooks::send_reqwest(req).await.map_err(|e| {
        invalidate_cached_space_endpoint(target_did);
        SpaceRelayError::UpstreamUnavailable(e)
    })?;
    let status = resp.status();
    let header_str = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let space_commit = header_str("atproto-space-commit");
    let space_record = header_str("atproto-space-record");
    let resp_signature_input = header_str("signature-input");
    let resp_signature = header_str("signature");
    let vary = header_str("vary");
    let max_bytes = space_read_response_max_bytes(nsid, status);
    let body = collect_bounded(resp, ResponseBodyBudget::new(max_bytes, deadline))
        .await
        .map_err(|error| {
            match &error {
                OutboundBodyError::DeclaredTooLarge {
                    declared_bytes,
                    max_bytes: budget_max_bytes,
                } => {
                    tracing::warn!(
                        nsid,
                        status = status.as_u16(),
                        declared_bytes = *declared_bytes,
                        max_bytes = *budget_max_bytes,
                        "upstream Space read response declared body exceeded relay budget"
                    );
                }
                OutboundBodyError::StreamedTooLarge {
                    observed_at_least_bytes,
                    max_bytes: budget_max_bytes,
                } => {
                    tracing::warn!(
                        nsid,
                        status = status.as_u16(),
                        observed_at_least_bytes = *observed_at_least_bytes,
                        max_bytes = *budget_max_bytes,
                        "upstream Space read response streamed body exceeded relay budget"
                    );
                }
                _ => {}
            }
            if retryable_status(status) || body_read_was_transient(&error) {
                SpaceRelayError::UpstreamUnavailable(error.to_string())
            } else {
                SpaceRelayError::UpstreamError(error.to_string())
            }
        })?;
    let status = status.as_u16();

    // A 5xx/429 decided nothing; any other status is the target's answer.
    if status >= 500 || status == 429 {
        return Err(SpaceRelayError::UpstreamUnavailable(format!(
            "upstream {nsid} returned HTTP {status}"
        )));
    }

    Ok(RelayedSpaceReadResponse {
        status,
        content_type,
        space_commit,
        space_record,
        signature_input: resp_signature_input,
        signature: resp_signature,
        vary,
        body,
    })
}

/// Test-support builder for canonical DAG-CBOR + CARv1 + signed ATProto v3 commit + MST proofs.
#[cfg(any(test, feature = "test-support"))]
pub mod test_car_builder {
    fn compute_dagcbor_cid(data: &[u8]) -> cid::Cid {
        cid::Cid::try_from(petrel_core::Cid::for_dag_cbor(data).as_bytes()).unwrap()
    }

    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    /// Build a complete device-authorized operation for the federated retention fixtures.
    pub fn deletion_evidence(
        did: &str,
        device: uuid::Uuid,
        operation: [u8; 16],
        at: chrono::DateTime<chrono::Utc>,
    ) -> crate::federation::receipt::AccountDeletionEvidence {
        deletion_evidence_with_repository(
            did,
            device,
            operation,
            at,
            &p256::SecretKey::from_slice(&[0x5b; 32]).unwrap(),
        )
    }

    pub fn deletion_evidence_with_repository(
        did: &str,
        device: uuid::Uuid,
        operation: [u8; 16],
        at: chrono::DateTime<chrono::Utc>,
        repository: &p256::SecretKey,
    ) -> crate::federation::receipt::AccountDeletionEvidence {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x5d; 32]);
        let id = device.to_string();
        let created = at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let pk = STANDARD.encode(signer.verifying_key().to_bytes());
        let payload = PdsDeviceRevocationTranscriptPayload {
            repo_did: did,
            created_at: &created,
            actor_device_id: &id,
            target_device_id: &id,
        };
        let cbor = serde_ipld_dagcbor::to_vec(&payload).unwrap();
        let signature = ed25519_dalek::Signer::sign(
            &signer,
            &[PDS_DEVICE_REVOCATION_DOMAIN, cbor.as_slice()].concat(),
        );
        let device_record = json!({"$type":"blue.catbird.chat.device", "mlsSignaturePublicKey":{"$bytes":pk}, "createdAt":created, "algorithm":"ed25519"});
        let revoked = json!({"$type":"blue.catbird.chat.deviceRevocation", "actorDeviceId":id, "targetDeviceId":id,
            "signerPublicKey":{"$bytes":pk}, "signature":{"$bytes":STANDARD.encode(signature.to_bytes())}, "createdAt":created,
            "reason":format!("deleteAccountData:{}",hex::encode(operation)), "algorithm":"ed25519"});
        let car = |collection: &str, value: &Value| {
            build_signed_repo_car(
                did,
                "3l2aaaaaaaaaa",
                repository,
                &[(&format!("{collection}/{id}"), value)],
            )
            .0
        };
        crate::federation::receipt::AccountDeletionEvidence::signed_for_test(
            &signer,
            device,
            operation,
            at,
            0,
            Some(car("blue.catbird.chat.device", &device_record)),
        )
        .with_revocation_proof(Some(car("blue.catbird.chat.deviceRevocation", &revoked)))
    }

    pub fn local_deletion_evidence(
        did: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> crate::federation::receipt::AccountDeletionEvidence {
        let mut operation = [0; 16];
        operation[..8].copy_from_slice(&at.timestamp_millis().to_be_bytes());
        deletion_evidence(
            did,
            uuid::uuid!("00000000-0000-4000-8000-000000000001"),
            operation,
            at,
        )
    }

    pub fn deletion_repository_method(did: &str) -> crate::auth::VerificationMethod {
        let repo_key = SigningKey::from_slice(&[0x5b; 32]).unwrap();
        crate::auth::VerificationMethod {
            id: format!("{did}#atproto"),
            key_type: "Multikey".into(),
            controller: did.to_string(),
            public_key_jwk: None,
            public_key_multibase: Some(crate::identity::did_doc::encode_p256_multikey(
                repo_key.verifying_key(),
            )),
        }
    }

    pub async fn cache_deletion_repository(did: &str) {
        let previous = crate::auth::get_cached_test_did_document_json(did)
            .await
            .and_then(|v| serde_json::from_value::<crate::auth::DidDocument>(v).ok());
        #[cfg(feature = "sim")]
        let previous = if previous.is_none() && crate::sim_hooks::active_sim_ds().is_some() {
            crate::auth::shared_auth_middleware()
                .resolve_did(did)
                .await
                .ok()
        } else {
            previous
        };
        crate::auth::cache_test_did_document(crate::auth::DidDocument {
            id: did.to_owned(),
            service: Some(previous.and_then(|doc| doc.service).unwrap_or_default()),
            verification_method: vec![deletion_repository_method(did)],
        })
        .await;
    }

    pub fn encode_uvarint(val: u64, out: &mut Vec<u8>) {
        labyrinth_protocol::atproto_repo::write_uvarint(out, val);
    }

    /// Encode an ATProto JSON value (`{"$bytes": ...}`, `{"$link": ...}`, primitives, arrays,
    /// objects) as canonical IPLD DAG-CBOR with `(key.len(), key)` sorted map keys.
    pub fn json_to_canonical_dagcbor(value: &Value) -> Vec<u8> {
        labyrinth_protocol::atproto_repo::atproto_json_to_canonical_dagcbor(value)
            .expect("valid ATProto JSON for canonical DAG-CBOR")
    }

    /// Build a signed CARv1 proof over a flat MST leaf containing `records` (sorted automatically
    /// by `collection/rkey`), signed by `p256_secret` (`#atproto`).
    pub fn build_signed_repo_car(
        did: &str,
        rev: &str,
        p256_secret: &p256::SecretKey,
        records: &[(&str, &Value)],
    ) -> (Vec<u8>, BTreeMap<String, cid::Cid>) {
        build_signed_repo_car_under_entryless_nodes(did, rev, p256_secret, records, 0)
    }

    /// Like [`build_signed_repo_car`], with the node that holds the records placed under
    /// `entryless_layers` nodes that have a left subtree and no entries. The reference PDS
    /// writes such nodes wherever a key's layer is more than one below its parent's.
    pub fn build_signed_repo_car_under_entryless_nodes(
        did: &str,
        rev: &str,
        p256_secret: &p256::SecretKey,
        records: &[(&str, &Value)],
        entryless_layers: usize,
    ) -> (Vec<u8>, BTreeMap<String, cid::Cid>) {
        let mut sorted: Vec<(&str, &Value)> = records.to_vec();
        sorted.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));

        let mut blocks: Vec<(cid::Cid, Vec<u8>)> = Vec::new();
        let mut record_cids = BTreeMap::new();
        let mut entries_json = Vec::new();
        let mut prev_key: &[u8] = &[];

        for (full_key, val) in sorted {
            let rec_cbor = json_to_canonical_dagcbor(val);
            let rec_cid = compute_dagcbor_cid(&rec_cbor);
            blocks.push((rec_cid, rec_cbor));
            record_cids.insert(full_key.to_string(), rec_cid);

            let key_bytes = full_key.as_bytes();
            let prefix_len = prev_key
                .iter()
                .zip(key_bytes.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let suffix = &key_bytes[prefix_len..];
            entries_json.push(json!({
                "p": prefix_len,
                "k": { "$bytes": STANDARD.encode(suffix) },
                "v": { "$link": rec_cid.to_string() },
                "t": Value::Null,
            }));
            prev_key = key_bytes;
        }

        let mst_cbor = json_to_canonical_dagcbor(&json!({
            "l": Value::Null,
            "e": entries_json,
        }));
        let mut mst_cid = compute_dagcbor_cid(&mst_cbor);
        blocks.push((mst_cid, mst_cbor));
        for _ in 0..entryless_layers {
            let node_cbor = json_to_canonical_dagcbor(&json!({
                "l": { "$link": mst_cid.to_string() },
                "e": [],
            }));
            mst_cid = compute_dagcbor_cid(&node_cbor);
            blocks.push((mst_cid, node_cbor));
        }

        let unsigned_cbor = json_to_canonical_dagcbor(&json!({
            "did": did,
            "version": 3,
            "data": { "$link": mst_cid.to_string() },
            "rev": rev,
            "prev": Value::Null,
        }));
        let signing_key = SigningKey::from(p256_secret);
        let sig: Signature = signing_key.sign(&unsigned_cbor);
        let sig = sig.normalize_s().unwrap_or(sig);
        let commit_cbor = json_to_canonical_dagcbor(&json!({
            "did": did,
            "version": 3,
            "data": { "$link": mst_cid.to_string() },
            "rev": rev,
            "prev": Value::Null,
            "sig": { "$bytes": STANDARD.encode(sig.to_bytes()) },
        }));
        let commit_cid = compute_dagcbor_cid(&commit_cbor);
        blocks.insert(0, (commit_cid, commit_cbor));

        let header_cbor = json_to_canonical_dagcbor(&json!({
            "version": 1,
            "roots": [{ "$link": commit_cid.to_string() }],
        }));

        let mut car = Vec::new();
        encode_uvarint(header_cbor.len() as u64, &mut car);
        car.extend_from_slice(&header_cbor);
        for (cid, data) in blocks {
            let cid_bytes = cid.to_bytes();
            encode_uvarint((cid_bytes.len() + data.len()) as u64, &mut car);
            car.extend_from_slice(&cid_bytes);
            car.extend_from_slice(&data);
        }
        (car, record_cids)
    }
}

#[cfg(test)]
mod tests {
    use super::test_car_builder::{
        build_signed_repo_car, encode_uvarint, json_to_canonical_dagcbor,
    };
    use super::*;
    use crate::federation::resolver::ValidatedRemoteDestination;
    use crate::space_primitives::{p256_verification_key, tokens::SpaceTokenClaims};
    use petrel_spaces::{CnfClaim, SigningKeyPair};

    fn encode_p256_did_key(key: &p256::PublicKey) -> String {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        petrel_spaces::encode_p256_did_key(key.to_encoded_point(true).as_bytes()).unwrap()
    }

    fn mint_test_credential(
        key: &SigningKeyPair,
        claims: &SpaceTokenClaims,
    ) -> petrel_spaces::Result<String> {
        petrel_spaces::mint_credential_token(
            key,
            &petrel_core::Did::parse(&claims.iss).unwrap(),
            &petrel_spaces::parse_space_ref(&claims.sub)?,
            claims.cnf_kid().unwrap(),
            claims.iat as i64,
            claims.exp as i64,
            Some(&claims.jti),
            Some("#atproto"),
        )
    }
    use axum::{
        extract::{OriginalUri, Query},
        http::HeaderMap,
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    };
    use serde_json::json;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };

    const NOW: u64 = 1_700_000_000;

    fn sample_mailbox_value(epoch_number: i64) -> Value {
        let bytes = |len| json!({ "$bytes": STANDARD.encode(vec![0x42u8; len]) });
        json!({
            "$type": "blue.catbird.partridge.mailboxKeys",
            "current": {
                "epochNumber": epoch_number,
                "authPubkey": bytes(32),
                "encryptionPubkey": bytes(1216),
                "signingPubkey": bytes(32),
                "membersHash": bytes(32),
                "epochHead": bytes(32),
                "selfSig": bytes(64),
                "attestation": {
                    "transportPubkey": bytes(32),
                    "sig": bytes(64),
                },
            },
            "updatedAt": "2026-11-04T00:00:00Z",
        })
    }

    #[test]
    fn only_a_failed_dns_lookup_of_the_target_is_retryable() {
        let dns = PushGatewaySsrfError::DnsResolutionFailed("space.example".into());
        assert!(matches!(
            target_endpoint_error(dns),
            SpaceRelayError::UpstreamUnavailable(_)
        ));
        for refusal in [
            PushGatewaySsrfError::ForbiddenIp("169.254.169.254".parse().unwrap()),
            PushGatewaySsrfError::NonHttpsOrBadPort,
            PushGatewaySsrfError::MissingHost,
            PushGatewaySsrfError::InvalidUrl("not a url".into()),
        ] {
            assert!(matches!(
                target_endpoint_error(refusal),
                SpaceRelayError::InvalidTargetEndpoint(_)
            ));
        }
    }

    #[test]
    fn read_body_budgets_are_explicit_per_response_class() {
        assert_eq!(
            space_read_response_max_bytes("com.atproto.space.getRecord", reqwest::StatusCode::OK),
            SPACE_RECORD_RESPONSE_MAX_BYTES
        );
        assert_eq!(SPACE_RECORD_RESPONSE_MAX_BYTES, 2 * 1024 * 1024);
        assert_eq!(
            space_read_response_max_bytes("com.atproto.space.listRecords", reqwest::StatusCode::OK),
            SPACE_LIST_RESPONSE_MAX_BYTES
        );
        assert_eq!(
            space_read_response_max_bytes("com.atproto.space.listRepoOps", reqwest::StatusCode::OK),
            SPACE_LIST_RESPONSE_MAX_BYTES
        );
        assert_eq!(SPACE_LIST_RESPONSE_MAX_BYTES, 5 * 1024 * 1024);
        for control_nsid in [
            "com.atproto.space.listWriters",
            "com.atproto.space.getSpace",
            "com.atproto.space.getLatestCommit",
        ] {
            assert_eq!(
                space_read_response_max_bytes(control_nsid, reqwest::StatusCode::OK),
                ORDINARY_DS_CONTROL_MAX_BYTES,
                "control NSID {control_nsid} must stay at 1 MiB"
            );
        }
        assert_eq!(
            space_read_response_max_bytes("com.atproto.space.getBlob", reqwest::StatusCode::OK),
            SPACE_BLOB_RESPONSE_MAX_BYTES
        );
        assert_eq!(
            space_read_response_max_bytes("com.atproto.space.getRepo", reqwest::StatusCode::OK),
            SPACE_REPO_RESPONSE_MAX_BYTES
        );
        for (nsid, status) in [
            (
                "com.atproto.space.getRecord",
                reqwest::StatusCode::NOT_FOUND,
            ),
            (
                "com.atproto.space.listRecords",
                reqwest::StatusCode::BAD_REQUEST,
            ),
            (
                "com.atproto.space.getRepo",
                reqwest::StatusCode::BAD_GATEWAY,
            ),
        ] {
            assert_eq!(
                space_read_response_max_bytes(nsid, status),
                ERROR_RESPONSE_MAX_BYTES,
                "non-2xx {nsid} ({status}) must stay at ERROR_RESPONSE_MAX_BYTES"
            );
        }
    }

    /// The reference PDS's tree has nodes with a left subtree and no entries. Production
    /// answered 502 "the target PDS returned an invalid mailboxKeys record" for an account
    /// on that PDS on 2026-11-20, from "non-root MST node cannot be empty".
    #[test]
    fn car_proof_follows_entryless_nodes_as_the_reference_pds_writes_them() {
        let did = "did:web:mailbox.example";
        let secret = p256::SecretKey::from_slice(&[0x51; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let value = sample_mailbox_value(7);
        let (car, _) = super::test_car_builder::build_signed_repo_car_under_entryless_nodes(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[("blue.catbird.partridge.mailboxKeys/000000000007", &value)],
            2,
        );

        assert!(
            verify_mailbox_keys_car_proof(&car, did, "000000000007", &vk)
                .expect("a proof through entry-less nodes is valid")
                .is_some(),
            "the record is found below the entry-less nodes"
        );
        assert!(
            verify_mailbox_keys_car_proof(&car, did, "self", &vk)
                .expect("absence is provable through the same nodes")
                .is_none(),
            "a key that is not there is proven absent"
        );
    }

    /// A node below the root with neither entries nor a subtree is still not a tree.
    #[test]
    fn car_proof_refuses_a_non_root_node_with_no_entries_and_no_subtree() {
        let did = "did:web:mailbox.example";
        let secret = p256::SecretKey::from_slice(&[0x51; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let (car, _) = super::test_car_builder::build_signed_repo_car_under_entryless_nodes(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[],
            1,
        );

        assert!(verify_mailbox_keys_car_proof(&car, did, "self", &vk).is_err());
    }

    #[test]
    fn signed_car_proof_verifies_inclusion_non_inclusion_and_rejects_tampering() {
        let did = "did:web:mailbox.example";
        let secret = p256::SecretKey::from_slice(&[0x51; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let wrong_secret = p256::SecretKey::from_slice(&[0x52; 32]).unwrap();
        let wrong_vk =
            p256_verification_key(&p256::ecdsa::VerifyingKey::from(wrong_secret.public_key()));

        let val_7 = sample_mailbox_value(7);
        let (car, cids) = build_signed_repo_car(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[("blue.catbird.partridge.mailboxKeys/000000000007", &val_7)],
        );
        let verified = verify_mailbox_keys_car_proof(&car, did, "000000000007", &vk)
            .expect("valid inclusion proof")
            .expect("record present");
        let parsed: Value = serde_json::from_slice(&verified).unwrap();
        assert_eq!(
            parsed["uri"],
            format!("at://{did}/blue.catbird.partridge.mailboxKeys/000000000007")
        );
        assert_eq!(
            parsed["cid"],
            cids["blue.catbird.partridge.mailboxKeys/000000000007"].to_string()
        );
        assert_eq!(parsed["value"]["current"]["epochNumber"], 7);

        // Authenticated non-inclusion for `self` in the same signed MST returns `Ok(None)`.
        assert!(verify_mailbox_keys_car_proof(&car, did, "self", &vk)
            .expect("valid non-inclusion proof")
            .is_none());

        // Wrong DID or wrong signing key fails closed.
        assert!(
            verify_mailbox_keys_car_proof(&car, "did:web:other.example", "000000000007", &vk)
                .is_err()
        );
        assert!(verify_mailbox_keys_car_proof(&car, did, "000000000007", &wrong_vk).is_err());

        // Numeric 12-digit rkey mismatch with epochNumber fails closed.
        let (mismatch_car, _) = build_signed_repo_car(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[("blue.catbird.partridge.mailboxKeys/000000000008", &val_7)],
        );
        assert!(verify_mailbox_keys_car_proof(&mismatch_car, did, "000000000008", &vk).is_err());

        // epochNumber > 999_999_999_999 fails closed.
        let val_overflow = sample_mailbox_value(1_000_000_000_000);
        let (overflow_car, _) = build_signed_repo_car(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[("blue.catbird.partridge.mailboxKeys/self", &val_overflow)],
        );
        assert!(verify_mailbox_keys_car_proof(&overflow_car, did, "self", &vk).is_err());

        // Truncated CAR block section shorter than CID fails closed without panic/underflow.
        let header = json_to_canonical_dagcbor(&json!({
            "version": 1,
            "roots": [{ "$link": cids["blue.catbird.partridge.mailboxKeys/000000000007"].to_string() }],
        }));
        let mut truncated = Vec::new();
        encode_uvarint(header.len() as u64, &mut truncated);
        truncated.extend_from_slice(&header);
        encode_uvarint(3, &mut truncated);
        truncated.extend_from_slice(&[0x01, 0x71, 0x12]);
        assert!(verify_mailbox_keys_car_proof(&truncated, did, "self", &vk).is_err());

        assert_eq!(MAILBOX_KEYS_RECORD_MAX_BYTES, 1024 * 1024);
        for invalid in ["", ".", "..", "bad/key", "bad key", &"x".repeat(513)] {
            assert!(!valid_record_key(invalid), "{invalid:?}");
        }
        for valid in ["self", "000000000007", "a.b_c:d~e-f"] {
            assert!(valid_record_key(valid), "{valid:?}");
        }
    }

    #[test]
    fn device_key_car_proof_binds_did_record_key_and_admitted_signer() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let did = "did:web:deleting.example";
        let device_id = "f65aa2fd-6fae-4fc9-955b-088ce430f8d6";
        let secret = p256::SecretKey::from_slice(&[0x59; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let wrong_secret = p256::SecretKey::from_slice(&[0x5a; 32]).unwrap();
        let wrong_vk =
            p256_verification_key(&p256::ecdsa::VerifyingKey::from(wrong_secret.public_key()));
        let signing_key = [0x42; 32];
        let record = json!({
            "$type": "blue.catbird.chat.device",
            "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(signing_key) },
            "algorithm": "ed25519",
            "createdAt": "2026-11-16T00:00:00Z",
        });
        let key = format!("blue.catbird.chat.device/{device_id}");
        let (car, _) =
            build_signed_repo_car(did, "3l2aaaaaaaaaa", &secret, &[(key.as_str(), &record)]);
        verify_chat_device_key_proof(&car, did, device_id, &signing_key, &vk).unwrap();
        assert!(verify_chat_device_key_proof(&car, did, device_id, &[0x43; 32], &vk).is_err());
        assert!(
            verify_chat_device_key_proof(&car, did, device_id, &signing_key, &wrong_vk).is_err()
        );
        assert!(verify_chat_device_key_proof(
            &car,
            did,
            "a3814970-35ec-4d0e-b37a-c39f87849469",
            &signing_key,
            &vk,
        )
        .is_err());
        assert!(verify_chat_device_key_proof(
            &car,
            "did:web:other.example",
            device_id,
            &signing_key,
            &vk
        )
        .is_err());
        let mut corrupt = car.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(verify_chat_device_key_proof(&corrupt, did, device_id, &signing_key, &vk).is_err());
        let oversized = vec![0; CHAT_DEVICE_KEY_PROOF_MAX_BYTES + 1];
        assert!(
            verify_chat_device_key_proof(&oversized, did, device_id, &signing_key, &vk).is_err()
        );
    }

    #[test]
    fn device_revocation_car_proof_binds_self_deletion_and_rejects_sibling() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use ed25519_dalek::Signer as _;

        let did = "did:web:deleting-rev.example";
        let device_id = "f65aa2fd-6fae-4fc9-955b-088ce430f8d6";
        let sibling_id = "a3814970-35ec-4d0e-b37a-c39f87849469";
        let secret = p256::SecretKey::from_slice(&[0x5b; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let op_id = [0x9A; 16];
        let signed_at_str = "2026-11-17T03:00:00.123Z";
        let signed_at = chrono::DateTime::parse_from_rfc3339(signed_at_str)
            .unwrap()
            .with_timezone(&chrono::Utc);

        let sign_record = |actor: &str, signer: &ed25519_dalek::SigningKey, reason: &str| {
            let payload = PdsDeviceRevocationTranscriptPayload {
                repo_did: did,
                created_at: signed_at_str,
                actor_device_id: actor,
                target_device_id: device_id,
            };
            let cbor = serde_ipld_dagcbor::to_vec(&payload).unwrap();
            let transcript = [PDS_DEVICE_REVOCATION_DOMAIN, cbor.as_slice()].concat();
            let sig = signer.sign(&transcript).to_bytes();
            let record = json!({
                "$type": "blue.catbird.chat.deviceRevocation",
                "targetDeviceId": device_id,
                "actorDeviceId": actor,
                "signerPublicKey": { "$bytes": STANDARD.encode(signer.verifying_key().to_bytes()) },
                "signature": { "$bytes": STANDARD.encode(sig) },
                "algorithm": "ed25519",
                "reason": reason,
                "createdAt": signed_at_str,
            });
            let key = format!("blue.catbird.chat.deviceRevocation/{device_id}");
            build_signed_repo_car(did, "3l2aaaaaaaaaa", &secret, &[(key.as_str(), &record)]).0
        };

        let valid = sign_record(
            device_id,
            &ed_sk,
            &format!("deleteAccountData:{}", hex::encode(op_id)),
        );
        verify_chat_device_revocation_proof(&valid, did, device_id, &ed_pk, &op_id, signed_at, &vk)
            .unwrap();

        // Sibling revocation -> DeviceRevoked (non-retryable)
        let sibling_sk = ed25519_dalek::SigningKey::from_bytes(&[0x45; 32]);
        let sibling_car = sign_record(sibling_id, &sibling_sk, "revoked_by_sibling");
        assert!(matches!(
            verify_chat_device_revocation_proof(
                &sibling_car,
                did,
                device_id,
                &ed_pk,
                &op_id,
                signed_at,
                &vk
            ),
            Err(SpaceRelayError::DeviceRevoked(_))
        ));

        // Mismatched operation id -> DeviceRevoked
        assert!(matches!(
            verify_chat_device_revocation_proof(
                &valid,
                did,
                device_id,
                &ed_pk,
                &[0x9B; 16],
                signed_at,
                &vk
            ),
            Err(SpaceRelayError::DeviceRevoked(_))
        ));

        // Retry with write signedAt > record createdAt succeeds when operationId matches;
        // createdAt postdating write signedAt is rejected.
        let later_retry = signed_at + chrono::TimeDelta::seconds(600);
        verify_chat_device_revocation_proof(
            &valid,
            did,
            device_id,
            &ed_pk,
            &op_id,
            later_retry,
            &vk,
        )
        .expect("retry after 300s skew window with prior createdAt succeeds");
        let earlier_write = signed_at - chrono::TimeDelta::seconds(1);
        assert!(matches!(
            verify_chat_device_revocation_proof(
                &valid,
                did,
                device_id,
                &ed_pk,
                &op_id,
                earlier_write,
                &vk
            ),
            Err(SpaceRelayError::DeviceRevoked(_))
        ));
    }

    #[tokio::test]
    async fn mailbox_relay_resolves_the_pds_and_verifies_signed_sync_get_record_car() {
        let target = "did:web:peer.example";
        let pds_secret = p256::SecretKey::from_slice(&[0x61; 32]).unwrap();
        let pds_did_key = encode_p256_did_key(&pds_secret.public_key());
        let mode = Arc::new(AtomicUsize::new(0)); // 0 = valid CAR, 1 = unsigned 404 JSON, 2 = oversized
        let record_hits = Arc::new(AtomicUsize::new(0));
        let val = sample_mailbox_value(1);
        let (valid_car, cids) = build_signed_repo_car(
            target,
            "3l2aaaaaaaaaa",
            &pds_secret,
            &[("blue.catbird.partridge.mailboxKeys/self", &val)],
        );
        let valid_car = Arc::new(valid_car);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .route(
                /* did-web-test */ "/.well-known/did.json",
                get({
                    let multibase = pds_did_key.strip_prefix("did:key:").unwrap().to_string();
                    move || {
                        let multibase = multibase.clone();
                        async move {
                            Json(json!({
                                "id": target,
                                "verificationMethod": [{
                                    "id": format!("{target}#atproto"),
                                    "type": "Multikey",
                                    "controller": target,
                                    "publicKeyMultibase": multibase,
                                }],
                                "service": [{
                                    "id": "#atproto_pds",
                                    "type": "AtprotoPersonalDataServer",
                                    "serviceEndpoint": "https://peer-pds.example",
                                }],
                            }))
                        }
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.sync.getRecord",
                get({
                    let mode = mode.clone();
                    let record_hits = record_hits.clone();
                    let valid_car = valid_car.clone();
                    move |Query(query): Query<std::collections::BTreeMap<String, String>>,
                          headers: HeaderMap| {
                        let mode = mode.clone();
                        let record_hits = record_hits.clone();
                        let valid_car = valid_car.clone();
                        async move {
                            record_hits.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(query.len(), 3);
                            assert_eq!(query.get("did").map(String::as_str), Some(target));
                            assert_eq!(
                                query.get("collection").map(String::as_str),
                                Some("blue.catbird.partridge.mailboxKeys")
                            );
                            for forbidden in [
                                "authorization",
                                "cookie",
                                "atproto-proxy",
                                "x-forwarded-for",
                            ] {
                                assert!(headers.get(forbidden).is_none(), "{forbidden}");
                            }
                            match mode.load(Ordering::SeqCst) {
                                1 => (
                                    axum::http::StatusCode::NOT_FOUND,
                                    Json(json!({"error": "RecordNotFound"})),
                                )
                                    .into_response(),
                                2 => http::Response::builder()
                                    .status(200)
                                    .header(
                                        http::header::CONTENT_LENGTH,
                                        (MAILBOX_KEYS_RECORD_MAX_BYTES + 1).to_string(),
                                    )
                                    .body(axum::body::Body::empty())
                                    .unwrap(),
                                _ => (
                                    [(http::header::CONTENT_TYPE, "application/vnd.ipld.car")],
                                    valid_car.as_ref().clone(),
                                )
                                    .into_response(),
                            }
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://localhost/nonexistent_mailbox_relay_test")
            .unwrap();
        let resolver = DsResolver::new(
            pool,
            reqwest::Client::new(),
            "did:web:home.example".to_owned(),
            "https://home.example".to_owned(),
            None,
            300,
        )
        .with_destination_resolver_hook(Arc::new(move |target_url: &str| {
            let remote = Url::parse(target_url).unwrap();
            let mut local = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
            local.set_path(remote.path());
            local.set_query(remote.query());
            Some(Box::pin(async move {
                Ok(ValidatedRemoteDestination {
                    url: local,
                    host: "127.0.0.1".to_owned(),
                    addrs: vec![addr],
                })
            }))
        }));

        let relayed = relay_mailbox_keys_record(&resolver, target, "self")
            .await
            .unwrap()
            .expect("verified record");
        let parsed: Value = serde_json::from_slice(&relayed).unwrap();
        assert_eq!(
            parsed["cid"],
            cids["blue.catbird.partridge.mailboxKeys/self"].to_string()
        );
        assert_eq!(record_hits.load(Ordering::SeqCst), 1);

        // Authenticated non-inclusion in signed MST returns None (`404 RecordNotFound` downstream).
        assert!(relay_mailbox_keys_record(&resolver, target, "000000000009")
            .await
            .unwrap()
            .is_none());
        assert_eq!(record_hits.load(Ordering::SeqCst), 2);

        // Unsigned HTTP 404 RecordNotFound JSON is NEVER trusted — fails closed with UpstreamError!
        mode.store(1, Ordering::SeqCst);
        assert!(matches!(
            relay_mailbox_keys_record(&resolver, target, "self").await,
            Err(SpaceRelayError::UpstreamError(_))
        ));
        assert_eq!(record_hits.load(Ordering::SeqCst), 3);

        // Invalid inputs fail before touching upstream.
        for (did, rkey) in [
            ("did:web:peer.example#fragment", "self"),
            (target, "bad/key"),
        ] {
            assert!(matches!(
                relay_mailbox_keys_record(&resolver, did, rkey).await,
                Err(SpaceRelayError::InvalidRequest(_))
            ));
        }
        assert_eq!(record_hits.load(Ordering::SeqCst), 3);

        mode.store(2, Ordering::SeqCst);
        assert!(matches!(
            relay_mailbox_keys_record(&resolver, target, "self").await,
            Err(SpaceRelayError::UpstreamError(_))
        ));
        assert_eq!(record_hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn read_relay_rejects_a_declared_body_over_the_nsid_budget() {
        let target = "did:web:space-read-budget.example";
        let router = Router::new().route(
            "/xrpc/com.atproto.space.listWriters",
            get(|| async {
                let declared_bytes = ORDINARY_DS_CONTROL_MAX_BYTES + 1;
                http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_LENGTH, declared_bytes.to_string())
                    .body(axum::body::Body::from(vec![0; declared_bytes]))
                    .unwrap()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        register_test_space_relay_target(
            target,
            &format!("http://{}", listener.local_addr().unwrap()),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let error = relay_space_read_stateless(
            target,
            "com.atproto.space.listWriters",
            None,
            "credential",
            "space",
            "sig1=(\"@method\")",
            "sig1=:AA==:",
        )
        .await
        .err()
        .expect("declared oversized response must be refused");
        assert!(matches!(error, SpaceRelayError::UpstreamError(_)));
        server.abort();
    }

    #[tokio::test]
    async fn read_relay_forwards_large_get_record_and_list_records_and_rejects_oversize_with_log() {
        use std::io::Write;
        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for CaptureWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let target = "did:web:space-read-aligned-budgets.example";
        let get_record_payload = {
            let prefix = br#"{"uri":"at:space/did:web:space-read-aligned-budgets.example/blue.catbird.partridge.mailbox/self/did:plc:writer/blue.catbird.partridge.entry/3l2aaaaaaaaaa","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":{"$type":"blue.catbird.partridge.entry","ciphertext":""#;
            let suffix = br#""}}"#;
            let target_len = 1_153_434; // ~1.1 MiB wrapped getRecord response
            let mut body = Vec::with_capacity(target_len);
            body.extend_from_slice(prefix);
            body.resize(target_len - suffix.len(), b'a');
            body.extend_from_slice(suffix);
            bytes::Bytes::from(body)
        };
        let list_records_4mib_payload = {
            let prefix = br#"{"records":[{"uri":"at:space/did:web:space-read-aligned-budgets.example/blue.catbird.partridge.mailbox/self/did:plc:writer/blue.catbird.partridge.entry/3l2aaaaaaaaaa","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":{"$type":"blue.catbird.partridge.entry","ciphertext":""#;
            let suffix = br#""}}],"cursor":"3l2aaaaaaaaaa"}"#;
            let target_len = 4 * 1024 * 1024; // 4 MiB listRecords page
            let mut body = Vec::with_capacity(target_len);
            body.extend_from_slice(prefix);
            body.resize(target_len - suffix.len(), b'b');
            body.extend_from_slice(suffix);
            bytes::Bytes::from(body)
        };
        let oversize_list_len = 5 * 1024 * 1024 + 102_400; // ~5.1 MiB > 5 MiB ceiling

        let get_record_body = get_record_payload.clone();
        let list_records_body = list_records_4mib_payload.clone();
        let router = Router::new()
            .route(
                "/xrpc/com.atproto.space.getRecord",
                get({
                    let body = get_record_body.clone();
                    move || {
                        let body = body.clone();
                        async move {
                            http::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_TYPE, "application/json")
                                .header("atproto-space-commit", "bafycommit123")
                                .header("atproto-space-record", "bafyrecord456")
                                .header(
                                    "signature-input",
                                    "sig1=(\"@status\" \"atproto-space-record\")",
                                )
                                .header("signature", "sig1=:BB==:")
                                .header("vary", "Accept-Signature")
                                .body(axum::body::Body::from(body))
                                .unwrap()
                        }
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.space.listRecords",
                get({
                    let body = list_records_body.clone();
                    move |OriginalUri(uri): OriginalUri| {
                        let body = body.clone();
                        async move {
                            match uri.query() {
                                Some("mode=oversize-declared") => http::Response::builder()
                                    .status(200)
                                    .header(http::header::CONTENT_TYPE, "application/json")
                                    .header(
                                        http::header::CONTENT_LENGTH,
                                        oversize_list_len.to_string(),
                                    )
                                    .body(axum::body::Body::from(vec![b'x'; oversize_list_len]))
                                    .unwrap(),
                                Some("mode=oversize-streamed") => {
                                    let chunk = bytes::Bytes::from(vec![b'y'; 256 * 1024]);
                                    let chunk_count = (oversize_list_len / chunk.len()) + 1;
                                    let stream = futures::stream::iter(
                                        (0..chunk_count)
                                            .map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
                                    );
                                    http::Response::builder()
                                        .status(200)
                                        .header(http::header::CONTENT_TYPE, "application/json")
                                        .body(axum::body::Body::from_stream(stream))
                                        .unwrap()
                                }
                                _ => http::Response::builder()
                                    .status(200)
                                    .header(http::header::CONTENT_TYPE, "application/json")
                                    .header("atproto-space-commit", "bafylistcommit")
                                    .header(
                                        "signature-input",
                                        "sig1=(\"@status\" \"atproto-space-commit\")",
                                    )
                                    .header("signature", "sig1=:CC==:")
                                    .header("vary", "Accept-Signature")
                                    .body(axum::body::Body::from(body))
                                    .unwrap(),
                            }
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        register_test_space_relay_target(
            target,
            &format!("http://{}", listener.local_addr().unwrap()),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let record_resp = relay_space_read_with_headers(
            target,
            "com.atproto.space.getRecord",
            None,
            "credential",
            "space",
            Some("sig1=(\"@status\")"),
            "sig1=(\"@method\")",
            "sig1=:AA==:",
        )
        .await
        .expect("1.1 MiB wrapped getRecord response must succeed");
        assert_eq!(record_resp.status, 200);
        assert_eq!(record_resp.body, get_record_payload);
        assert_eq!(record_resp.space_commit.as_deref(), Some("bafycommit123"));
        assert_eq!(record_resp.space_record.as_deref(), Some("bafyrecord456"));
        assert_eq!(
            record_resp.signature_input.as_deref(),
            Some("sig1=(\"@status\" \"atproto-space-record\")")
        );
        assert_eq!(record_resp.signature.as_deref(), Some("sig1=:BB==:"));
        assert_eq!(record_resp.vary.as_deref(), Some("Accept-Signature"));

        let list_resp = relay_space_read_with_headers(
            target,
            "com.atproto.space.listRecords",
            None,
            "credential",
            "space",
            Some("sig1=(\"@status\")"),
            "sig1=(\"@method\")",
            "sig1=:AA==:",
        )
        .await
        .expect("4 MiB listRecords page must succeed");
        assert_eq!(list_resp.status, 200);
        assert_eq!(list_resp.body, list_records_4mib_payload);
        assert_eq!(list_resp.space_commit.as_deref(), Some("bafylistcommit"));
        assert_eq!(list_resp.signature.as_deref(), Some("sig1=:CC==:"));

        let captured = CaptureWriter::default();
        let make_writer = {
            let captured = captured.clone();
            move || captured.clone()
        };
        let subscriber = Arc::new(
            tracing_subscriber::fmt::Subscriber::builder()
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .with_writer(make_writer)
                .finish(),
        );

        let declared_err = relay_space_read_stateless(
            target,
            "com.atproto.space.listRecords",
            Some("mode=oversize-declared"),
            "credential",
            "space",
            "sig1=(\"@method\")",
            "sig1=:AA==:",
        )
        .with_subscriber(Arc::clone(&subscriber))
        .await
        .err()
        .expect("5.1 MiB declared listRecords response must be rejected");
        assert!(matches!(declared_err, SpaceRelayError::UpstreamError(_)));

        let streamed_err = relay_space_read_stateless(
            target,
            "com.atproto.space.listRecords",
            Some("mode=oversize-streamed"),
            "credential",
            "space",
            "sig1=(\"@method\")",
            "sig1=:AA==:",
        )
        .with_subscriber(subscriber)
        .await
        .err()
        .expect("5.1 MiB streamed listRecords response must be rejected");
        assert!(matches!(streamed_err, SpaceRelayError::UpstreamError(_)));

        let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("com.atproto.space.listRecords"),
            "warning log must include NSID; got: {logs}"
        );
        assert!(
            logs.contains(&SPACE_LIST_RESPONSE_MAX_BYTES.to_string()),
            "warning log must include active budget ceiling {}; got: {logs}",
            SPACE_LIST_RESPONSE_MAX_BYTES
        );
        assert!(
            logs.contains("declared_bytes="),
            "warning log must record DeclaredTooLarge; got: {logs}"
        );
        assert!(
            logs.contains("observed_at_least_bytes="),
            "warning log must record StreamedTooLarge; got: {logs}"
        );

        server.abort();
    }

    fn credential_fixture(authority: &str) -> (SigningKeyPair, SpaceTokenClaims, Value) {
        let secret = p256::SecretKey::from_slice(&[0x21; 32]).unwrap();
        let pop = p256::SecretKey::from_slice(&[0x31; 32]).unwrap();
        let kem = p256::SecretKey::from_slice(&[0x22; 32]).unwrap();
        let public_key = encode_p256_did_key(&secret.public_key());
        let kem_key = encode_p256_did_key(&kem.public_key());
        let document = json!({
            "id": authority,
            "verificationMethod": [
                {
                    "id": "#atproto_kem", "type": "Multikey", "controller": authority,
                    "publicKeyMultibase": kem_key.strip_prefix("did:key:").unwrap(),
                },
                {
                    "id": format!("{authority}#atproto"), "type": "Multikey",
                    "controller": authority,
                    "publicKeyMultibase": public_key.strip_prefix("did:key:").unwrap(),
                },
            ],
        });
        (
            SigningKeyPair::from_p256_bytes(&secret.to_bytes()).unwrap(),
            SpaceTokenClaims {
                iss: authority.into(),
                sub: format!("at:space/{authority}/blue.catbird.partridge.mailbox/self"),
                aud: None,
                iat: NOW,
                exp: NOW + 600,
                jti: "credential-relay-test".into(),
                cnf: Some(CnfClaim {
                    kid: encode_p256_did_key(&pop.public_key()),
                }),
            },
            document,
        )
    }

    #[tokio::test]
    async fn standard_post_verifies_jwt_only_response_and_all_credential_bindings() {
        let authority = "did:web:credential-relay-post.example";
        let (signing_key, claims, document) = credential_fixture(authority);
        let jwt = mint_test_credential(&signing_key, &claims).unwrap();
        let response = Arc::new(Mutex::new(
            json!({"credential": jwt, "spaceRev": "3l2aaaaaaaaaa"}),
        ));
        let document = Arc::new(Mutex::new(document));
        let requests = Arc::new(AtomicUsize::new(0));
        let expected_body = json!({
            "space": claims.sub,
            "credentialKey": claims.cnf_kid(),
            "delegationToken": "secret-delegation.jwt",
        });
        let router = Router::new()
            .route(
                "/xrpc/com.atproto.space.authorizeSpaceSync",
                post({
                    let response = response.clone();
                    let requests = requests.clone();
                    move |OriginalUri(uri): OriginalUri,
                          headers: HeaderMap,
                          Json(body): Json<Value>| {
                        let response = response.clone();
                        let requests = requests.clone();
                        let expected_body = expected_body.clone();
                        async move {
                            assert!(uri.query().is_none(), "delegation must never enter the URL");
                            assert_eq!(headers["content-type"], "application/json");
                            assert_eq!(body, expected_body);
                            requests.fetch_add(1, Ordering::SeqCst);
                            Json(response.lock().unwrap().clone())
                        }
                    }
                }),
            )
            .route(
                /* did-web-test */ "/.well-known/did.json",
                get({
                    let document = document.clone();
                    move || {
                        let document = document.clone();
                        async move { Json(document.lock().unwrap().clone()) }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        register_test_space_relay_target(
            authority,
            &format!("http://{}", listener.local_addr().unwrap()),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let clock = Arc::new(crate::sim_hooks::ManualDsClock::new(
            chrono::DateTime::from_timestamp(NOW as i64, 0).unwrap(),
        ));
        crate::sim_hooks::scope_ds_clock(clock.clone(), async {
            let kid = claims.cnf_kid().unwrap();
            let exchange = || {
                relay_space_credential_stateless(
                    authority,
                    &claims.sub,
                    "secret-delegation.jwt",
                    kid,
                )
            };
            let output = exchange()
                .await
                .expect("standard POST with JWT-only response");
            assert_eq!(output.credential, jwt);
            let expected_expiry = chrono::DateTime::from_timestamp(claims.exp as i64, 0)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            assert_eq!(output.expires_at, expected_expiry);
            assert!(output.expires_at.ends_with(".000Z"));
            assert_eq!(output.space_rev.as_deref(), Some("3l2aaaaaaaaaa"));

            response.lock().unwrap()["expiresAt"] = json!("9999-01-01T00:00:00.000Z");
            assert_eq!(exchange().await.unwrap().expires_at, expected_expiry);

            let attacker = p256::SecretKey::from_slice(&[0x22; 32]).unwrap();
            let attacker_key = SigningKeyPair::from_p256_bytes(&attacker.to_bytes()).unwrap();
            let forged = mint_test_credential(&attacker_key, &claims).unwrap();
            let parts: Vec<_> = jwt.split('.').collect();
            let mut unsigned: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
            unsigned["exp"] = json!(NOW + 1200);
            let tampered_expiry = format!(
                "{}.{}.{}",
                parts[0],
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&unsigned).unwrap()),
                parts[2]
            );
            let mut wrong_space = claims.clone();
            wrong_space.sub = format!("at:space/{authority}/blue.catbird.partridge.mailbox/other");
            let mut wrong_pop = claims.clone();
            wrong_pop.cnf = Some(CnfClaim {
                kid: encode_p256_did_key(&attacker.public_key()),
            });
            let mut wrong_authority = claims.clone();
            wrong_authority.iss = "did:web:another-authority.example".into();
            wrong_authority.sub =
                "at:space/did:web:another-authority.example/blue.catbird.partridge.mailbox/self"
                    .into();
            let mut expired = claims.clone();
            expired.iat = NOW - 600;
            expired.exp = NOW - 1;
            for invalid in [
                forged,
                tampered_expiry,
                mint_test_credential(&signing_key, &wrong_space).unwrap(),
                mint_test_credential(&signing_key, &wrong_pop).unwrap(),
                mint_test_credential(&signing_key, &wrong_authority).unwrap(),
                mint_test_credential(&signing_key, &expired).unwrap(),
            ] {
                *response.lock().unwrap() =
                    json!({"credential": invalid, "expiresAt": expected_expiry});
                assert!(matches!(
                    exchange().await,
                    Err(SpaceRelayError::UpstreamError(_))
                ));
            }
            *response.lock().unwrap() = json!({"credential": jwt});
            document.lock().unwrap()["id"] = json!("did:web:unrelated-document.example");
            assert!(matches!(
                exchange().await,
                Err(SpaceRelayError::UpstreamError(_))
            ));
            document.lock().unwrap()["id"] = json!(authority);
            clock.set_utc(chrono::DateTime::from_timestamp(claims.exp as i64, 0).unwrap());
            assert!(matches!(
                exchange().await,
                Err(SpaceRelayError::UpstreamError(_))
            ));
            clock.set_utc(chrono::DateTime::from_timestamp(NOW as i64, 0).unwrap());
            assert!(exchange().await.is_ok());

            let before = requests.load(Ordering::SeqCst);
            let at_space_scheme =
                format!("at-space://{authority}/blue.catbird.partridge.mailbox/self");
            let legacy_form = format!("at://{authority}/space/blue.catbird.partridge.mailbox/self");
            let record_uri = format!(
                "{}/did:plc:alice/blue.catbird.partridge.entry/3l2aaaaaaaaaa",
                claims.sub
            );
            for (target, space, pop_key) in [
                (authority, claims.sub.as_str(), "not-a-P256-did-key"),
                (authority, at_space_scheme.as_str(), kid),
                (authority, legacy_form.as_str(), kid),
                (authority, record_uri.as_str(), kid),
                ("did:web:wrong-target.example", claims.sub.as_str(), kid),
            ] {
                assert!(
                    matches!(
                        relay_space_credential_stateless(
                            target,
                            space,
                            "secret-delegation.jwt",
                            pop_key
                        )
                        .await,
                        Err(SpaceRelayError::InvalidRequest(_))
                    ),
                    "{target} {space} {pop_key}"
                );
            }
            assert_eq!(
                requests.load(Ordering::SeqCst),
                before,
                "invalid inputs must not forward delegation"
            );
        })
        .await;
        server.abort();
    }

    #[tokio::test]
    async fn credential_exchange_does_not_follow_redirects() {
        let authority = "did:web:credential-relay-redirect.example";
        let (_, claims, _) = credential_fixture(authority);
        let followed = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .route(
                "/xrpc/com.atproto.space.authorizeSpaceSync",
                post(|| async {
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [("location", "/leak")],
                    )
                }),
            )
            .route(
                "/leak",
                post({
                    let followed = followed.clone();
                    move || {
                        let followed = followed.clone();
                        async move {
                            followed.fetch_add(1, Ordering::SeqCst);
                            "must not forward delegation"
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        register_test_space_relay_target(
            authority,
            &format!("http://{}", listener.local_addr().unwrap()),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        assert!(matches!(
            relay_space_credential_stateless(
                authority,
                &claims.sub,
                "private-delegation",
                claims.cnf_kid().unwrap()
            )
            .await,
            Err(SpaceRelayError::UpstreamError(_))
        ));
        assert_eq!(followed.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn credential_post_and_did_lookup_use_scoped_simulator_transport() {
        let authority = "did:web:credential-relay-sim.example";
        let (key, claims, document) = credential_fixture(authority);
        let jwt = mint_test_credential(&key, &claims).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hooks = Arc::new(crate::sim_hooks::SimDsHooks {
            service_did: "did:web:home-relay-sim.example".into(),
            self_endpoint: "https://home-relay-sim.example".into(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: Arc::new({
                let requests = requests.clone();
                let jwt = jwt.clone();
                let expected_space = claims.sub.clone();
                let expected_kid = claims.cnf_kid().unwrap().to_owned();
                move |request| {
                    let requests = requests.clone();
                    let jwt = jwt.clone();
                    let document = document.clone();
                    let expected_space = expected_space.clone();
                    let expected_kid = expected_kid.clone();
                    Box::pin(async move {
                        assert!(request.url.query().is_none());
                        requests
                            .lock()
                            .unwrap()
                            .push((request.method.clone(), request.url.path().to_string()));
                        let body = match request.url.path() {
                            "/xrpc/com.atproto.space.authorizeSpaceSync" => {
                                assert_eq!(request.method, http::Method::POST);
                                assert_eq!(
                                    serde_json::from_slice::<Value>(&request.body).unwrap(),
                                    json!({
                                        "space": expected_space, "credentialKey": expected_kid,
                                        "delegationToken": "simulated-private-delegation",
                                    })
                                );
                                json!({"credential": jwt})
                            }
                            path if path == /* did-web-test */ "/.well-known/did.json" => {
                                assert_eq!(request.method, http::Method::GET);
                                document
                            }
                            path => panic!("unexpected outbound request: {path}"),
                        };
                        Ok(http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(&body).unwrap())
                            .unwrap())
                    })
                }
            }),
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.34".parse().unwrap()])),
            retain_application_ciphertext: false,
        });
        let clock = Arc::new(crate::sim_hooks::ManualDsClock::new(
            chrono::DateTime::from_timestamp(NOW as i64, 0).unwrap(),
        ));
        let output = crate::sim_hooks::scope_ds_clock(
            clock,
            crate::sim_hooks::scope_sim_ds(
                hooks,
                relay_space_credential_stateless(
                    authority,
                    &claims.sub,
                    "simulated-private-delegation",
                    claims.cnf_kid().unwrap(),
                ),
            ),
        )
        .await
        .unwrap();
        assert_eq!(output.credential, jwt);
        assert_eq!(requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn pinned_space_read_relay_client_ignores_env_proxies() {
        let host = "space-relay-proxy-test.example";
        crate::push_gateway::ssrf::test_support::assert_pinned_client_ignores_env_proxies(
            host,
            |target_addr| {
                let target = ResolvedRelayEndpoint {
                    base_url: format!("https://{host}"),
                    host: host.to_string(),
                    pinned_addrs: vec![target_addr],
                    is_test_override: false,
                };
                build_pinned_client(&target).expect("build pinned space read relay client")
            },
        )
        .await;
    }

    #[test]
    fn space_endpoint_cache_stays_bounded_and_invalidates() {
        let sample_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let target_did = "did:web:invalidate-target.cache-bound.invalid";
        SPACE_ENDPOINT_CACHE.insert(
            target_did.to_string(),
            ResolvedRelayEndpoint {
                base_url: "https://invalidate-target.cache-bound.invalid".to_string(),
                host: "invalidate-target.cache-bound.invalid".to_string(),
                pinned_addrs: vec![sample_addr],
                is_test_override: false,
            },
        );
        assert!(SPACE_ENDPOINT_CACHE.get(target_did).is_some());
        invalidate_cached_space_endpoint(target_did);
        assert!(SPACE_ENDPOINT_CACHE.get(target_did).is_none());

        for idx in 0..(SPACE_ENDPOINT_CACHE_MAX + 512) {
            let host = format!("ep-{idx}.cache-bound.invalid");
            SPACE_ENDPOINT_CACHE.insert(
                format!("did:web:{host}"),
                ResolvedRelayEndpoint {
                    base_url: format!("https://{host}"),
                    host,
                    pinned_addrs: vec![sample_addr],
                    is_test_override: false,
                },
            );
        }
        SPACE_ENDPOINT_CACHE.run_pending_tasks();
        assert!(
            SPACE_ENDPOINT_CACHE.entry_count() <= SPACE_ENDPOINT_CACHE_MAX as u64,
            "SPACE_ENDPOINT_CACHE entry_count {} exceeded cap {}",
            SPACE_ENDPOINT_CACHE.entry_count(),
            SPACE_ENDPOINT_CACHE_MAX
        );
    }

    #[test]
    fn space_credential_key_cache_stays_bounded() {
        let (_, _, document) = credential_fixture("did:web:key-fixture.cache-bound.invalid");
        let parsed_doc = petrel_spaces::SpaceDidDocument::from_json_bytes(
            &serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        let key = petrel_spaces::extract_signing_key(&parsed_doc, "#atproto").unwrap();

        for idx in 0..(SPACE_ENDPOINT_CACHE_MAX + 512) {
            SPACE_CREDENTIAL_KEY_CACHE.insert(
                format!("did:web:key-{idx}.cache-bound.invalid"),
                key.clone(),
            );
        }
        SPACE_CREDENTIAL_KEY_CACHE.run_pending_tasks();
        assert!(
            SPACE_CREDENTIAL_KEY_CACHE.entry_count() <= SPACE_ENDPOINT_CACHE_MAX as u64,
            "SPACE_CREDENTIAL_KEY_CACHE entry_count {} exceeded cap {}",
            SPACE_CREDENTIAL_KEY_CACHE.entry_count(),
            SPACE_ENDPOINT_CACHE_MAX
        );
    }

    #[test]
    fn pinned_space_relay_clients_stays_bounded_and_retains_hot_host() {
        let hot_host = "hot-tenant.cache-bound.invalid".to_string();
        let hot_addrs: Vec<SocketAddr> = vec!["93.184.216.34:443".parse().unwrap()];
        let hot_target = ResolvedRelayEndpoint {
            base_url: format!("https://{hot_host}"),
            host: hot_host.clone(),
            pinned_addrs: hot_addrs.clone(),
            is_test_override: false,
        };
        let hot_client = build_pinned_client(&hot_target).expect("build hot pinned client");
        let hot_key = (hot_host, hot_addrs);

        // Warm the TinyLFU frequency sketch for the hot host before flooding.
        for _ in 0..32 {
            assert!(PINNED_SPACE_RELAY_CLIENTS.get(&hot_key).is_some());
        }
        PINNED_SPACE_RELAY_CLIENTS.run_pending_tasks();

        for idx in 0..(PINNED_SPACE_CLIENTS_MAX + 512) {
            let octet_hi = ((idx >> 8) & 0xff) as u8;
            let octet_lo = (idx & 0xff) as u8;
            let addr: SocketAddr = SocketAddr::from(([198, 51, octet_hi, octet_lo], 443));
            PINNED_SPACE_RELAY_CLIENTS.insert(
                (format!("flood-{idx}.cache-bound.invalid"), vec![addr]),
                hot_client.clone(),
            );
        }
        PINNED_SPACE_RELAY_CLIENTS.run_pending_tasks();

        assert!(
            PINNED_SPACE_RELAY_CLIENTS.entry_count() <= PINNED_SPACE_CLIENTS_MAX as u64,
            "PINNED_SPACE_RELAY_CLIENTS entry_count {} exceeded cap {}",
            PINNED_SPACE_RELAY_CLIENTS.entry_count(),
            PINNED_SPACE_CLIENTS_MAX
        );
        assert!(
            PINNED_SPACE_RELAY_CLIENTS.get(&hot_key).is_some(),
            "frequently accessed hot host should remain cached under TinyLFU admission"
        );
    }
}

#[cfg(test)]
#[path = "space_read_relay_recovered_tests.rs"]
mod recovered_tests;
