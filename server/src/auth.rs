use axum::{
    extract::FromRef,
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use governor::{
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use moka::future::Cache;
use petrel_crypto::{
    ATProtoKeyCurve, PublicKey as PetrelPublicKey, ReplayStoreError, ServiceAuthAudience,
    ServiceAuthError, ServiceAuthKeyResolver, ServiceAuthMethodPolicy, ServiceAuthReplayStore,
    ServiceAuthRequiredClaims, ServiceAuthVerifier, ServiceAuthVerifierConfig, ServiceJWT,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    num::NonZeroU32,
    sync::{Arc, LazyLock},
    time::Duration,
};
use thiserror::Error;
use tracing::debug;

pub const MLS_APPVIEW_SERVICE_REF: &str = "did:web:chat.catbird.blue#atproto_mls";

/// Exact expected MLS service audience for this DS instance.
pub fn expected_mls_service_ref() -> String {
    if let Some(base) = crate::identity::service_did_base_opt() {
        format!("{base}#atproto_mls")
    } else {
        MLS_APPVIEW_SERVICE_REF.to_string()
    }
}
const SERVICE_AUTH_MAX_LIFETIME_SECONDS: i64 = 60;
const SERVICE_AUTH_FUTURE_IAT_LEEWAY_SECONDS: i64 = 60;

use crate::identity::{canonical_did, did_web_document_url};
use crate::util::outbound_body::{
    decode_json_bounded, OutboundBodyError, ResponseBodyBudget, DID_DOCUMENT_MAX_BYTES,
};

fn audience_matches_expected(claimed: &str, expected: &str) -> bool {
    claimed == expected || (expected.contains('#') && claimed == canonical_did(expected))
}

fn audience_matches_any_expected(claimed: &str, expected: &[&str]) -> bool {
    expected
        .iter()
        .any(|candidate| audience_matches_expected(claimed, candidate))
}

/// Authentication errors
#[derive(Debug, Clone, Error)]
pub enum AuthError {
    #[error("Missing authorization header")]
    MissingAuthHeader,

    #[error("Invalid authorization header format")]
    InvalidAuthFormat,

    #[error("Invalid JWT token: {0}")]
    InvalidToken(String),

    #[error("Token has expired")]
    TokenExpired,

    #[error("Invalid DID format: {0}")]
    InvalidDid(String),

    /// The DID's authority answered definitively (4xx, malformed or oversized
    /// document) or local policy refuses its host: retrying changes nothing.
    #[error("Failed to resolve DID document: {0}")]
    DidResolutionFailed(String),

    /// The DID document could not be fetched now (DNS, connect, deadline, body
    /// read, or the authority's 5xx/429). Nothing was decided about the caller.
    #[error("DID document temporarily unavailable: {0}")]
    DidResolutionUnavailable(String),

    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Rate limit exceeded (retry after {retry_after_secs}s)")]
    RateLimitExceeded { retry_after_secs: u64 },

    #[error("DID document missing verification method")]
    MissingVerificationMethod,

    #[error("Unsupported key type: {0}")]
    UnsupportedKeyType(String),

    #[error("Missing jti claim")]
    MissingJti,

    #[error("Replay detected")]
    ReplayDetected,

    #[error("Missing lxm claim")]
    MissingLxm,

    #[error("lxm does not match endpoint")]
    LxmMismatch,

    #[error("Authentication or device authorization denied")]
    DeviceAuthorizationDenied,

    /// The operator took this account down in Ozone (`!takedown` /
    /// `!suspend` label). See [`crate::moderation`].
    #[error("Account has been taken down")]
    AccountTakendown,

    #[error("Internal error: {0}")]
    Internal(String),
}

impl AuthError {
    /// The caller could not be authenticated *now* and nothing was decided:
    /// the identical request may succeed later. `Internal` (this DS's own
    /// replay-store failure) is a storage failure, not included here.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::DidResolutionUnavailable(_) | Self::RateLimitExceeded { .. }
        )
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        // ATProto-compatible error format: { "error": "ErrorName", "message": "Human-readable" }
        let (status, error_name, error_message) = match &self {
            AuthError::MissingAuthHeader => {
                (StatusCode::UNAUTHORIZED, "AuthMissing", self.to_string())
            }
            AuthError::InvalidAuthFormat => {
                (StatusCode::UNAUTHORIZED, "InvalidAuth", self.to_string())
            }
            AuthError::InvalidToken(_) => {
                (StatusCode::UNAUTHORIZED, "InvalidToken", self.to_string())
            }
            AuthError::TokenExpired => (StatusCode::UNAUTHORIZED, "ExpiredToken", self.to_string()),
            AuthError::InvalidDid(_) => (StatusCode::BAD_REQUEST, "InvalidDid", self.to_string()),
            AuthError::DidResolutionFailed(_) => (
                StatusCode::BAD_REQUEST,
                "DidResolutionFailed",
                self.to_string(),
            ),
            AuthError::DidResolutionUnavailable(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "DidResolutionUnavailable",
                self.to_string(),
            ),
            AuthError::InvalidSignature => (
                StatusCode::UNAUTHORIZED,
                "InvalidSignature",
                self.to_string(),
            ),
            AuthError::RateLimitExceeded { .. } => (
                StatusCode::TOO_MANY_REQUESTS,
                "RateLimitExceeded",
                self.to_string(),
            ),
            AuthError::MissingVerificationMethod => (
                StatusCode::BAD_REQUEST,
                "MissingVerificationMethod",
                self.to_string(),
            ),
            AuthError::UnsupportedKeyType(_) => (
                StatusCode::BAD_REQUEST,
                "UnsupportedKeyType",
                self.to_string(),
            ),
            AuthError::MissingJti => (StatusCode::UNAUTHORIZED, "MissingJti", self.to_string()),
            AuthError::ReplayDetected => {
                (StatusCode::UNAUTHORIZED, "ReplayDetected", self.to_string())
            }
            AuthError::MissingLxm => (StatusCode::UNAUTHORIZED, "MissingLxm", self.to_string()),
            AuthError::LxmMismatch => (StatusCode::UNAUTHORIZED, "LxmMismatch", self.to_string()),
            AuthError::DeviceAuthorizationDenied => (
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "Authentication or device authorization denied".to_string(),
            ),
            AuthError::AccountTakendown => {
                (StatusCode::FORBIDDEN, "AccountTakedown", self.to_string())
            }
            AuthError::Internal(e) => {
                tracing::error!("Internal auth error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    format!("Internal error: {}", e),
                )
            }
        };

        if status.is_server_error() {
            tracing::error!(
                status = %status,
                error = %error_message,
                "Returning server error for auth failure"
            );
        } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            tracing::warn!(
                status = %status,
                error = %error_message,
                "Auth failure"
            );
        }

        let body = Json(json!({
            "error": error_name,
            "message": error_message,
        }));

        let mut resp = (status, body).into_response();

        // Attach Retry-After header for retryable responses
        let retry_after_secs = match &self {
            AuthError::RateLimitExceeded { retry_after_secs } => Some(*retry_after_secs),
            AuthError::DidResolutionUnavailable(_) => Some(5),
            _ => None,
        };
        if let Some(retry_after_secs) = retry_after_secs {
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(retry_after_secs),
            );
        }

        resp
    }
}

/// AT Protocol JWT claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtProtoClaims {
    pub iss: String,         // Issuer (DID)
    pub aud: String,         // Audience (service DID or URL)
    pub exp: i64,            // Expiration time
    pub iat: Option<i64>,    // Issued at
    pub sub: Option<String>, // Subject (can be same as iss)
    pub lxm: Option<String>, // Optional: authorized endpoint NSID
    pub jti: Option<String>, // Optional: nonce for replay-prevention
}

#[derive(Debug, Clone, Deserialize)]
struct SubClaimOnly {
    sub: Option<String>,
}

fn extract_verified_sub_claim(token: &str) -> Result<Option<String>, AuthError> {
    let payload_b64 = token
        .split('.')
        .nth(1)
        .ok_or_else(|| AuthError::InvalidToken("Invalid JWT format".into()))?;
    let payload_json = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| AuthError::InvalidToken(format!("Invalid base64 payload: {e}")))?;
    let parsed: SubClaimOnly = serde_json::from_slice(&payload_json)
        .map_err(|e| AuthError::InvalidToken(format!("Invalid claims JSON: {e}")))?;
    Ok(parsed.sub)
}

fn unix_secs_to_system_time(secs: i64) -> std::time::SystemTime {
    if secs >= 0 {
        std::time::UNIX_EPOCH + Duration::from_secs(secs as u64)
    } else {
        std::time::UNIX_EPOCH
            .checked_sub(Duration::from_secs(secs.unsigned_abs()))
            .unwrap_or(std::time::UNIX_EPOCH)
    }
}

fn system_time_to_unix_secs(time: std::time::SystemTime) -> i64 {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

fn build_service_auth_audiences(expected_auds: &[&str]) -> ServiceAuthAudience {
    let mut accepted = Vec::with_capacity(expected_auds.len() * 2);
    for &expected in expected_auds {
        accepted.push(expected.to_owned());
        if expected.contains('#') {
            accepted.push(canonical_did(expected).to_owned());
        }
    }
    ServiceAuthAudience::any_of(accepted)
}

fn peek_jwt_issuer_did(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct IssuerOnly {
        iss: String,
    }
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let payload: IssuerOnly = serde_json::from_slice(&payload_bytes).ok()?;
    Some(canonical_did(&payload.iss).to_owned())
}

fn allow_development_dids() -> bool {
    cfg!(any(test, feature = "test-support", feature = "sim"))
}

struct MlsDidKeyResolver {
    middleware: AuthMiddleware,
    override_doc: Option<(String, CachedDidDoc)>,
    last_error: Arc<std::sync::Mutex<Option<AuthError>>>,
}

impl MlsDidKeyResolver {
    fn new(
        middleware: AuthMiddleware,
        override_doc: Option<(String, CachedDidDoc)>,
    ) -> (Self, Arc<std::sync::Mutex<Option<AuthError>>>) {
        let last_error = Arc::new(std::sync::Mutex::new(None));
        (
            Self {
                middleware,
                override_doc,
                last_error: Arc::clone(&last_error),
            },
            last_error,
        )
    }

    fn record_error(&self, err: AuthError) -> String {
        let reason = err.to_string();
        if let Ok(mut slot) = self.last_error.lock() {
            *slot = Some(err);
        }
        reason
    }

    async fn resolve_public_key(
        &self,
        did: &str,
        key_id: &str,
    ) -> Result<PetrelPublicKey, AuthError> {
        let fetched;
        let cached = match &self.override_doc {
            Some((override_did, doc)) if override_did == did => doc,
            _ => {
                fetched = self.middleware.resolve_cached_did(did).await?;
                &fetched
            }
        };
        let did_doc = cached.doc.as_ref();
        if did_doc.id == did && key_id == "#atproto" {
            if let Some(ref pk) = cached.atproto_public_key {
                return Ok(pk.clone());
            }
        }
        let vm = select_verification_method(did_doc, Some(key_id))?;
        let absolute_atproto = format!("{did}#atproto");
        if did_doc.id != did
            || vm.controller != did
            || (vm.id != "#atproto" && vm.id != absolute_atproto)
        {
            return Err(AuthError::InvalidToken(
                "verification method does not belong to the issuer".into(),
            ));
        }
        extract_petrel_public_key_from_vm(vm)
    }
}

impl ServiceAuthKeyResolver for MlsDidKeyResolver {
    fn signing_key<'a>(
        &'a self,
        did: &'a str,
        force_refresh: bool,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<PetrelPublicKey, ServiceAuthError>> + Send + 'a,
        >,
    > {
        self.signing_key_for_id(did, "#atproto", force_refresh)
    }

    fn signing_key_for_id<'a>(
        &'a self,
        did: &'a str,
        key_id: &'a str,
        _force_refresh: bool,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<PetrelPublicKey, ServiceAuthError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            self.resolve_public_key(did, key_id).await.map_err(|err| {
                let reason = self.record_error(err);
                ServiceAuthError::KeyResolutionFailed {
                    did: did.to_owned(),
                    key_id: key_id.to_owned(),
                    reason,
                }
            })
        })
    }
}

struct MlsServiceAuthReplayStore {
    pool: crate::storage::DbPool,
    endpoint_nsid: String,
    configured_ttl_secs: u64,
    now_ts: i64,
}

impl ServiceAuthReplayStore for MlsServiceAuthReplayStore {
    fn claim<'a>(
        &'a self,
        nonce: &'a str,
        issuer: &'a str,
        expires_at: std::time::SystemTime,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<bool, ReplayStoreError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let exp_ts = system_time_to_unix_secs(expires_at);
            let ttl_seconds =
                nonce_retention_seconds(self.configured_ttl_secs, exp_ts, self.now_ts);
            let canonical_issuer = canonical_did(issuer);
            let local_key = (!crate::sim_hooks::is_deterministic_clock_active())
                .then(|| format!("{canonical_issuer}|{nonce}"));
            if let Some(key) = &local_key {
                if JTI_CACHE.get(key).is_some() {
                    return Ok(false);
                }
            }
            let inserted = PostgresJtiReplayStore(&self.pool)
                .insert_if_absent(canonical_issuer, nonce, &self.endpoint_nsid, ttl_seconds)
                .await
                .map_err(|err| ReplayStoreError::Backend(err.to_string()))?;
            if inserted {
                if let Some(key) = local_key {
                    JTI_CACHE.insert(key, ());
                }
            }
            Ok(inserted)
        })
    }
}

fn extract_petrel_public_key_from_vm(
    vm: &VerificationMethod,
) -> Result<PetrelPublicKey, AuthError> {
    match extract_p256_key_from_vm(vm) {
        Ok(vk) => {
            let compressed = vk.to_sec1_point(true);
            PetrelPublicKey::from_sec1(ATProtoKeyCurve::P256, compressed.as_bytes())
                .map_err(|e| AuthError::InvalidToken(format!("invalid P-256 key: {e}")))
        }
        Err(p256_err) => match AuthMiddleware::extract_secp256k1_key(vm) {
            Ok(sec1) => PetrelPublicKey::from_sec1(ATProtoKeyCurve::Secp256k1, &sec1)
                .map_err(|e| AuthError::InvalidToken(format!("invalid secp256k1 key: {e}"))),
            Err(k256_err) => {
                if matches!(k256_err, AuthError::UnsupportedKeyType(_))
                    && !matches!(p256_err, AuthError::UnsupportedKeyType(_))
                {
                    Err(p256_err)
                } else {
                    Err(k256_err)
                }
            }
        },
    }
}

fn map_service_auth_error(
    err: ServiceAuthError,
    last_key_error: &std::sync::Mutex<Option<AuthError>>,
    expected_aud_label: Option<&str>,
) -> AuthError {
    match err {
        ServiceAuthError::MissingAuthorization => AuthError::MissingAuthHeader,
        ServiceAuthError::UnsupportedAuthorizationScheme => AuthError::InvalidAuthFormat,
        ServiceAuthError::Expired => AuthError::TokenExpired,
        ServiceAuthError::AudienceMismatch { .. } => {
            let msg = match expected_aud_label {
                Some(label) => format!("aud does not match {label}"),
                None => "aud does not match SERVICE_DID".to_string(),
            };
            AuthError::InvalidToken(msg)
        }
        ServiceAuthError::LexiconMethodMismatch { actual: None, .. } => AuthError::MissingLxm,
        ServiceAuthError::LexiconMethodMismatch {
            actual: Some(_), ..
        } => AuthError::LxmMismatch,
        ServiceAuthError::MissingClaim(name) if name == "jti" => AuthError::MissingJti,
        ServiceAuthError::MissingClaim(name) => {
            AuthError::InvalidToken(format!("missing {name} claim"))
        }
        ServiceAuthError::Replayed => AuthError::ReplayDetected,
        ServiceAuthError::ReplayStoreFailed(msg) => {
            AuthError::Internal(format!("shared jti store failed: {msg}"))
        }
        ServiceAuthError::UnsupportedAlgorithm(alg) => {
            AuthError::UnsupportedKeyType(format!("Unsupported alg: {alg}"))
        }
        ServiceAuthError::KeyNotAccepted { .. } => AuthError::InvalidToken(
            "service auth must use the DID #atproto verification method".into(),
        ),
        ServiceAuthError::InvalidSignature => AuthError::InvalidSignature,
        ServiceAuthError::KeyResolutionFailed { reason, .. } => {
            if let Ok(mut slot) = last_key_error.lock() {
                if let Some(auth_err) = slot.take() {
                    return auth_err;
                }
            }
            AuthError::InvalidToken(reason)
        }
        ServiceAuthError::InvalidIssuer(iss) => {
            AuthError::InvalidToken(format!("iss is not a valid DID: {iss}"))
        }
        ServiceAuthError::MalformedToken(detail) => AuthError::InvalidToken(detail),
        ServiceAuthError::DisallowedTokenType(typ) => {
            AuthError::InvalidToken(format!("disallowed JWT typ: {typ}"))
        }
        ServiceAuthError::ExcessiveLifetime { maximum_secs } => {
            AuthError::InvalidToken(format!("JWT lifetime exceeds maximum ({maximum_secs}s)"))
        }
    }
}

/// DID Document (simplified for AT Protocol)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidDocument {
    pub id: String,
    #[serde(rename = "verificationMethod", default)]
    pub verification_method: Vec<VerificationMethod>,
    #[serde(default)]
    pub service: Option<Vec<Service>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationMethod {
    pub id: String,
    #[serde(rename = "type")]
    pub key_type: String,
    pub controller: String,
    #[serde(rename = "publicKeyMultibase")]
    pub public_key_multibase: Option<String>,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: Option<PublicKeyJwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    #[serde(rename = "type")]
    pub service_type: String,
    #[serde(rename = "serviceEndpoint")]
    pub service_endpoint: String,
}

/// Cached DID document with expiration and pre-parsed `#atproto` verifying key.
#[derive(Debug, Clone)]
pub struct CachedDidDoc {
    doc: Arc<DidDocument>,
    /// Insertion time used for simulation-clock TTL checks.
    cached_at: DateTime<Utc>,
    atproto_public_key: Option<PetrelPublicKey>,
}

impl CachedDidDoc {
    pub(crate) fn new(doc: DidDocument, cached_at: DateTime<Utc>) -> Self {
        let atproto_public_key = if let Ok(vm) = select_verification_method(&doc, None) {
            if vm.controller == doc.id
                && (vm.id == "#atproto" || vm.id.strip_prefix(&doc.id) == Some("#atproto"))
            {
                extract_petrel_public_key_from_vm(vm).ok()
            } else {
                None
            }
        } else {
            None
        };
        Self {
            doc: Arc::new(doc),
            cached_at,
            atproto_public_key,
        }
    }
}

/// Authenticated user extracted from request
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub did: String,
    pub claims: AtProtoClaims,
}

impl AuthUser {
    /// Canonical cryptographic issuer DID that signed the verified JWT.
    pub fn issuer_did(&self) -> &str {
        canonical_did(&self.claims.iss)
    }

    /// True when a configured trusted gateway issued a JWT delegating a different `sub`.
    pub fn is_delegated_gateway(&self) -> bool {
        let issuer = self.issuer_did();
        canonical_did(&self.did) != issuer
            || self
                .claims
                .sub
                .as_deref()
                .is_some_and(|sub| canonical_did(sub) != issuer)
    }
}

/// Opaque account principal admitted for a standard ATProto AppView request.
///
/// The raw bearer is retained only so the chat admission layer can bind its
/// audit digest. It is never exposed through Debug or to endpoint handlers.
#[derive(Clone)]
pub struct VerifiedServicePrincipal {
    did: String,
    endpoint_nsid: String,
    jti: String,
    iat: i64,
    exp: i64,
    token: String,
}

impl std::fmt::Debug for VerifiedServicePrincipal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedServicePrincipal")
            .field("did", &crate::crypto::redact_for_log(&self.did))
            .field("endpoint_nsid", &self.endpoint_nsid)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl VerifiedServicePrincipal {
    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn endpoint_nsid(&self) -> &str {
        &self.endpoint_nsid
    }

    pub fn jti(&self) -> &str {
        &self.jti
    }

    pub fn iat(&self) -> i64 {
        self.iat
    }

    pub fn exp(&self) -> i64 {
        self.exp
    }

    pub fn token_bytes(&self) -> &[u8] {
        self.token.as_bytes()
    }

    pub fn for_federated_s2s(did: &str, endpoint_nsid: &str) -> Self {
        let now = crate::sim_hooks::current_utc().timestamp();
        let jti = crate::sim_hooks::mint_outbound_jti_uuid_v4(
            b"auth.for_federated_s2s",
            &[did.as_bytes(), endpoint_nsid.as_bytes()],
        );
        Self {
            did: did.to_string(),
            endpoint_nsid: endpoint_nsid.to_string(),
            jti: jti.to_string(),
            iat: now,
            exp: now + SERVICE_AUTH_MAX_LIFETIME_SECONDS,
            token: "federated-s2s-token".to_string(),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_jti(did: &str, endpoint_nsid: &str, jti: &str) -> Self {
        let now = crate::sim_hooks::current_utc().timestamp();
        Self {
            did: did.to_string(),
            endpoint_nsid: endpoint_nsid.to_string(),
            jti: jti.to_string(),
            iat: now,
            exp: now + SERVICE_AUTH_MAX_LIFETIME_SECONDS,
            token: format!("test.jwt.{jti}"),
        }
    }
}

/// Opaque exact bearer artifact produced only after `AuthMiddleware` accepts
/// the token signature and standard claims. Debug output never exposes it.
#[derive(Clone)]
// Retained for test/feature-gated surfaces (tests, test-support, or sim).
#[allow(dead_code)]
pub struct VerifiedGatewayBearer {
    claims: AtProtoClaims,
    token: String,
    effective_user_did: String,
    delegated_gateway: bool,
}

impl std::fmt::Debug for VerifiedGatewayBearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedGatewayBearer")
            .field("issuer", &crate::crypto::redact_for_log(&self.claims.iss))
            .field("token", &"<redacted>")
            .finish()
    }
}

type RateLimiterCache =
    Arc<moka::sync::Cache<String, Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>>>;

/// Authentication middleware state
#[derive(Clone)]
pub struct AuthMiddleware {
    did_cache: Cache<String, CachedDidDoc>,
    did_cache_ttl: Duration,
    rate_limiters: RateLimiterCache,
    http_client: reqwest::Client,
    did_resolution_timeout: Duration,
    rate_limit_quota: Quota,
    did_host_allowlist: Option<Vec<String>>,
    #[cfg(feature = "test-support")]
    test_https_fixture: Option<TestHttpsDidFixture>,
    #[cfg(test)]
    service_did_override: Option<String>,
    #[cfg(test)]
    test_service_did_source: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
}

#[cfg(feature = "test-support")]
#[derive(Clone)]
struct TestHttpsDidFixture {
    hosts: Vec<String>,
    port: u16,
}

impl AuthMiddleware {
    pub fn new() -> Self {
        let rate_limit = std::env::var("AUTH_RATE_LIMIT_PER_SECOND")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);
        Self::with_config(300, rate_limit, 60)
    }

    pub fn with_config(
        cache_ttl_seconds: u64,
        rate_limit_requests: u32,
        _rate_limit_period_seconds: u64,
    ) -> Self {
        let did_resolution_timeout_seconds = std::env::var("DID_RESOLUTION_TIMEOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(10);
        let did_host_allowlist = parse_host_allowlist("DID_RESOLUTION_HOST_ALLOWLIST");

        let did_cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(std::time::Duration::from_secs(cache_ttl_seconds))
            .build();

        // SAFETY: rate_limit_requests.max(1) is always >= 1, so NonZeroU32::new() cannot fail
        let quota = Quota::per_second(
            NonZeroU32::new(rate_limit_requests.max(1))
                .expect("BUG: rate_limit_requests.max(1) should always be >= 1"),
        )
        .allow_burst(
            NonZeroU32::new((rate_limit_requests.max(1) / 10).max(1))
                .expect("BUG: burst calculation should always be >= 1"),
        );

        struct DefaultDidHttpClient {
            http_client: reqwest::Client,
        }
        static DEFAULT_DID_HTTP_CLIENT: std::sync::OnceLock<DefaultDidHttpClient> =
            std::sync::OnceLock::new();
        let http_client = if did_resolution_timeout_seconds == 10 {
            DEFAULT_DID_HTTP_CLIENT
                .get_or_init(|| DefaultDidHttpClient {
                    http_client: reqwest::Client::builder()
                        .timeout(Duration::from_secs(10))
                        .redirect(reqwest::redirect::Policy::none())
                        .no_proxy()
                        .build()
                        .unwrap_or_else(|_| reqwest::Client::new()),
                })
                .http_client
                .clone()
        } else {
            crate::net::ssrf::outbound_http_client_builder()
                .timeout(Duration::from_secs(did_resolution_timeout_seconds))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        };

        Self {
            did_cache,
            did_cache_ttl: Duration::from_secs(cache_ttl_seconds),
            rate_limiters: Arc::new(
                moka::sync::Cache::builder()
                    .max_capacity(50_000)
                    .time_to_live(std::time::Duration::from_secs(300))
                    .build(),
            ),
            http_client,
            did_resolution_timeout: Duration::from_secs(did_resolution_timeout_seconds),
            rate_limit_quota: quota,
            did_host_allowlist,
            #[cfg(feature = "test-support")]
            test_https_fixture: None,
            #[cfg(test)]
            service_did_override: None,
            #[cfg(test)]
            test_service_did_source: None,
        }
    }

    /// Construct the standard authentication middleware with one explicitly
    /// trusted loopback HTTPS DID authority for an external-process fixture.
    ///
    /// This exists only in `test-support` builds. It does not seed the DID
    /// cache or bypass JWT verification: the resolver still performs a real
    /// HTTPS request and the ordinary signature, audience, lxm, JTI, device,
    /// and operation admission checks run unchanged.
    #[cfg(feature = "test-support")]
    fn with_test_https_did_fixture(
        hosts: &[String],
        port: u16,
        ca_certificate_pem: &[u8],
    ) -> Result<Self, String> {
        let normalized_hosts = hosts
            .iter()
            .map(|host| host.trim().to_ascii_lowercase())
            .collect::<Vec<_>>();
        if normalized_hosts.is_empty()
            || normalized_hosts.iter().any(|host| {
                host.is_empty()
                    || host == "localhost"
                    || host.parse::<std::net::IpAddr>().is_ok()
                    || url::Host::parse(host).is_err()
            })
            || port == 0
        {
            return Err(
                "test HTTPS DID fixture requires explicit non-IP DNS hosts and a port".into(),
            );
        }
        let certificate = reqwest::Certificate::from_pem(ca_certificate_pem)
            .map_err(|_| "test HTTPS DID fixture CA is not a PEM certificate".to_owned())?;
        let timeout_seconds = std::env::var("DID_RESOLUTION_TIMEOUT_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(10);
        let mut middleware = Self::with_config(300, 100, 60);
        let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let mut client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_seconds))
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only([certificate]);
        for host in &normalized_hosts {
            client = client.resolve(host, loopback);
        }
        middleware.http_client = client
            .build()
            .map_err(|_| "failed to construct test HTTPS DID resolver".to_owned())?;
        middleware.test_https_fixture = Some(TestHttpsDidFixture {
            hosts: normalized_hosts,
            port,
        });
        Ok(middleware)
    }

    #[cfg(test)]
    fn with_test_service_did(mut self, service_did: &str) -> Self {
        self.service_did_override = Some(service_did.to_string());
        self.test_service_did_source = None;
        self
    }

    #[cfg(test)]
    fn with_test_service_did_source(
        mut self,
        source: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        self.service_did_override = None;
        self.test_service_did_source = Some(source);
        self
    }

    fn configured_service_did(&self) -> Option<String> {
        #[cfg(test)]
        {
            if let Some(source) = &self.test_service_did_source {
                return source();
            }
            if let Some(service_did) = &self.service_did_override {
                return Some(service_did.clone());
            }
        }

        #[cfg(feature = "sim")]
        if let Some(hooks) = crate::sim_hooks::active_sim_ds() {
            return Some(hooks.service_did.clone());
        }
        std::env::var("SERVICE_DID").ok()
    }

    /// Verify JWT token and extract claims.
    pub async fn verify_jwt(&self, token: &str) -> Result<AtProtoClaims, AuthError> {
        self.verify_jwt_for_audience(token, None).await
    }

    /// Verify JWT token with an explicit expected audience (or fall back to configured SERVICE_DID).
    pub async fn verify_jwt_for_audience(
        &self,
        token: &str,
        expected_aud: Option<&str>,
    ) -> Result<AtProtoClaims, AuthError> {
        let single = expected_aud.map(|aud| [aud]);
        self.verify_jwt_for_audiences_with_key_resolver(
            token,
            single.as_ref().map(|auds| auds.as_slice()),
            None,
        )
        .await
    }

    /// Verify JWT token against an allowlist of expected audiences and an optional local DID
    /// document resolver hook (used by `SpaceHostRuntime` for its own authority key and test
    /// overrides).
    pub(crate) async fn verify_jwt_for_audiences_with_key_resolver(
        &self,
        token: &str,
        expected_auds: Option<&[&str]>,
        key_resolver: Option<LocalDidKeyResolver<'_>>,
    ) -> Result<AtProtoClaims, AuthError> {
        let (audience, aud_label) = if let Some(expected_list) = expected_auds {
            (
                build_service_auth_audiences(expected_list),
                Some(expected_list.join(", ")),
            )
        } else if let Some(service_did) = self.configured_service_did() {
            tracing::debug!("Validating JWT audience against configured SERVICE_DID");
            (ServiceAuthAudience::exactly(service_did), None)
        } else {
            (ServiceAuthAudience::unchecked(), None)
        };

        let mut config = ServiceAuthVerifierConfig::new(audience);
        config.clock_skew = Duration::from_secs(MAX_SERVICE_JWT_FUTURE_SKEW_SECS as u64);
        config.maximum_lifetime = Duration::from_secs(MAX_SERVICE_JWT_LIFETIME_SECS as u64);
        config.required_claims = ServiceAuthRequiredClaims::REFERENCE;
        config.allow_development_dids = allow_development_dids();

        self.verify_with_config(
            token,
            config,
            &ServiceAuthMethodPolicy::Optional,
            None,
            aud_label.as_deref(),
            MAX_SERVICE_JWT_LIFETIME_SECS,
            key_resolver,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_with_config(
        &self,
        token: &str,
        config: ServiceAuthVerifierConfig,
        method: &ServiceAuthMethodPolicy,
        replay_store: Option<Arc<dyn ServiceAuthReplayStore>>,
        expected_aud_label: Option<&str>,
        max_lifetime_secs: i64,
        local_key_resolver: Option<LocalDidKeyResolver<'_>>,
    ) -> Result<AtProtoClaims, AuthError> {
        let override_doc = local_key_resolver.and_then(|resolve| {
            let issuer_did = peek_jwt_issuer_did(token)?;
            let doc = resolve(&issuer_did)?;
            Some((
                issuer_did,
                CachedDidDoc::new(doc, crate::sim_hooks::current_utc()),
            ))
        });
        let (key_resolver, last_error) = MlsDidKeyResolver::new(self.clone(), override_doc.clone());
        // Verify signature and claims without consuming the replay store first:
        // `ServiceAuthVerifier` applies `config.clock_skew` symmetrically to both
        // `iat` and `exp`, so passing `replay_store` into `ServiceAuthVerifier`
        // would claim nonces (and hit Postgres) for expired tokens whose `exp`
        // falls within `[now - clock_skew, now)`. Enforce `exp < now_ts` and
        // lifetime checks fail-closed before touching `replay_store`.
        let verifier =
            ServiceAuthVerifier::from_config(config.clone(), Arc::new(key_resolver), None);
        let now_ts = crate::sim_hooks::current_utc().timestamp();
        let claims = match verifier
            .verify_token_at(token, method, unix_secs_to_system_time(now_ts))
            .await
        {
            Ok(verified) => {
                let claims = verified.claims;
                let sub = extract_verified_sub_claim(token)?;
                AtProtoClaims {
                    iss: claims.iss,
                    aud: claims.aud,
                    exp: claims.exp,
                    iat: claims.iat,
                    sub,
                    lxm: claims.lxm,
                    jti: claims.jti,
                }
            }
            Err(ServiceAuthError::MalformedToken(ref detail))
                if detail.contains("kid is not a DID document fragment") =>
            {
                self.verify_legacy_atproto_kid_token(
                    token,
                    &config,
                    method,
                    replay_store.is_some(),
                    expected_aud_label,
                    max_lifetime_secs,
                    now_ts,
                    override_doc,
                )
                .await?
            }
            Err(err) => return Err(map_service_auth_error(err, &last_error, expected_aud_label)),
        };

        let max_life = i64::try_from(config.maximum_lifetime.as_secs())
            .unwrap_or(max_lifetime_secs)
            .min(max_lifetime_secs);
        if claims.exp < now_ts {
            return Err(AuthError::TokenExpired);
        }
        if let Some(iat) = claims.iat {
            if claims.exp < iat {
                return Err(AuthError::InvalidToken("exp is earlier than iat".into()));
            }
            if claims.exp.saturating_sub(iat) > max_life {
                return Err(AuthError::InvalidToken(format!(
                    "JWT lifetime exceeds maximum ({max_life}s)"
                )));
            }
        } else if claims.exp.saturating_sub(now_ts) > max_life {
            return Err(AuthError::InvalidToken(format!(
                "JWT lifetime exceeds maximum ({max_life}s)"
            )));
        }

        let issuer_did = canonical_did(&claims.iss);
        if let Some(store) = replay_store {
            let nonce = claims
                .jti
                .as_deref()
                .filter(|j| !j.is_empty())
                .ok_or(AuthError::MissingJti)?;
            let skew_secs = i64::try_from(config.clock_skew.as_secs()).unwrap_or(0);
            let replay_exp = claims.exp.saturating_add(skew_secs).saturating_add(1);
            let first_use = store
                .claim(nonce, issuer_did, unix_secs_to_system_time(replay_exp))
                .await
                .map_err(|e| AuthError::Internal(format!("shared jti store failed: {e}")))?;
            if !first_use {
                return Err(AuthError::ReplayDetected);
            }
        }
        tracing::debug!(
            iss = %crate::crypto::redact_for_log(issuer_did),
            aud = %crate::crypto::redact_for_log(&claims.aud),
            exp = claims.exp,
            has_lxm = claims.lxm.is_some(),
            has_jti = claims.jti.is_some(),
            "Verified JWT claims via ServiceAuthVerifier"
        );

        Ok(claims)
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_legacy_atproto_kid_token(
        &self,
        token: &str,
        config: &ServiceAuthVerifierConfig,
        method: &ServiceAuthMethodPolicy,
        require_nonce: bool,
        expected_aud_label: Option<&str>,
        max_lifetime_secs: i64,
        now_ts: i64,
        override_doc: Option<(String, CachedDidDoc)>,
    ) -> Result<AtProtoClaims, AuthError> {
        #[derive(Deserialize)]
        struct LegacyJwtHeader {
            alg: String,
            typ: Option<String>,
            kid: Option<String>,
            crit: Option<serde_json::Value>,
            b64: Option<serde_json::Value>,
        }

        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::InvalidToken("Invalid JWT format".into()));
        };

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| AuthError::InvalidToken(format!("Failed to decode JWT header: {e}")))?;
        let header: LegacyJwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| AuthError::InvalidToken(format!("Failed to parse JWT header: {e}")))?;

        if header.crit.is_some() || header.b64.is_some() {
            return Err(AuthError::InvalidToken(
                "unsupported critical header parameters".into(),
            ));
        }
        if let Some(typ) = header.typ.as_deref() {
            if !typ.eq_ignore_ascii_case("jwt") && !typ.eq_ignore_ascii_case("at+jwt") {
                return Err(AuthError::InvalidToken(format!(
                    "disallowed JWT typ: {typ}"
                )));
            }
        } else if config
            .required_claims
            .contains(ServiceAuthRequiredClaims::TYPE)
        {
            return Err(AuthError::InvalidToken("missing typ claim".into()));
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| AuthError::InvalidToken(format!("Failed to decode JWT payload: {e}")))?;
        let claims: AtProtoClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| AuthError::InvalidToken(format!("Failed to parse JWT claims: {e}")))?;

        let issuer_did = canonical_did(&claims.iss);
        if !ServiceJWT::is_did_with_development_hosts(issuer_did, config.allow_development_dids) {
            return Err(AuthError::InvalidToken(format!(
                "iss is not a valid DID: {}",
                claims.iss
            )));
        }

        let Some(kid) = header.kid.as_deref() else {
            return Err(AuthError::InvalidToken(
                "service auth must use the DID #atproto verification method".into(),
            ));
        };
        let absolute_atproto = format!("{issuer_did}#atproto");
        if kid != "atproto" && kid != absolute_atproto {
            return Err(AuthError::InvalidToken(
                "service auth must use the DID #atproto verification method".into(),
            ));
        }

        let skew_secs = i64::try_from(config.clock_skew.as_secs()).unwrap_or(0);
        let max_life = i64::try_from(config.maximum_lifetime.as_secs())
            .unwrap_or(max_lifetime_secs)
            .min(max_lifetime_secs);
        if claims.exp < now_ts {
            return Err(AuthError::TokenExpired);
        }
        if let Some(iat) = claims.iat {
            if claims.exp < iat {
                return Err(AuthError::InvalidToken("exp is earlier than iat".into()));
            }
            if iat > now_ts.saturating_add(skew_secs) {
                return Err(AuthError::InvalidToken("iat is in the future".into()));
            }
            if claims.exp.saturating_sub(iat) > max_life {
                return Err(AuthError::InvalidToken(format!(
                    "JWT lifetime exceeds maximum ({max_life}s)"
                )));
            }
        } else {
            if config
                .required_claims
                .contains(ServiceAuthRequiredClaims::ISSUED_AT)
            {
                return Err(AuthError::InvalidToken("missing iat claim".into()));
            }
            if claims.exp.saturating_sub(now_ts) > max_life {
                return Err(AuthError::InvalidToken(format!(
                    "JWT lifetime exceeds maximum ({max_life}s)"
                )));
            }
        }

        if !config.audience.accepts(&claims.aud) {
            let msg = match expected_aud_label {
                Some(label) => format!("aud does not match {label}"),
                None => "aud does not match SERVICE_DID".to_string(),
            };
            return Err(AuthError::InvalidToken(msg));
        }

        if let Err(err) = method.check(claims.lxm.as_deref()) {
            let empty_err = std::sync::Mutex::new(None);
            return Err(map_service_auth_error(err, &empty_err, expected_aud_label));
        }

        if (config
            .required_claims
            .contains(ServiceAuthRequiredClaims::NONCE)
            || require_nonce)
            && claims.jti.as_deref().is_none_or(str::is_empty)
        {
            return Err(AuthError::MissingJti);
        }

        if header.alg != "ES256" && header.alg != "ES256K" {
            return Err(AuthError::UnsupportedKeyType(format!(
                "Unsupported alg: {}",
                header.alg
            )));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| AuthError::InvalidToken(format!("Failed to decode JWT signature: {e}")))?;
        let signing_input = format!("{header_b64}.{payload_b64}");

        let (key_resolver, _) = MlsDidKeyResolver::new(self.clone(), override_doc);
        let public_key = key_resolver
            .resolve_public_key(issuer_did, "#atproto")
            .await?;
        if public_key.jwt_algorithm() != header.alg
            || !public_key.is_valid_signature(
                &sig_bytes,
                signing_input.as_bytes(),
                config.signature_options,
            )
        {
            return Err(AuthError::InvalidSignature);
        }

        Ok(claims)
    }

    /// Extract secp256k1 public key bytes from DID verification method
    /// Support explicit JWK, Multikey, and legacy ATProto secp256k1 types.
    /// The legacy format is base58btc of an uncompressed SEC1 point, without
    /// a multicodec prefix: https://atproto.com/specs/did#legacy-representation.
    /// Never infer that format after a failed Multikey decode.
    fn extract_secp256k1_key(vm: &VerificationMethod) -> Result<Vec<u8>, AuthError> {
        if vm.public_key_multibase.is_some() && vm.public_key_jwk.is_some() {
            return Err(AuthError::InvalidToken(
                "ambiguous secp256k1 verification method encoding".into(),
            ));
        }
        if let Some(multibase) = &vm.public_key_multibase {
            return match vm.key_type.as_str() {
                "Multikey" => Self::decode_multikey_secp256k1(multibase),
                "EcdsaSecp256k1VerificationKey2019" => {
                    let (base, bytes) = multibase::decode(multibase).map_err(|e| {
                        AuthError::InvalidToken(format!("legacy multibase decode failed: {e}"))
                    })?;
                    if base != multibase::Base::Base58Btc || bytes.len() != 65 || bytes[0] != 0x04 {
                        return Err(AuthError::InvalidToken(
                            "legacy secp256k1 requires base58btc of an uncompressed SEC1 point"
                                .into(),
                        ));
                    }
                    Ok(bytes)
                }
                _ => Err(AuthError::UnsupportedKeyType(vm.key_type.clone())),
            };
        }

        if let Some(jwk) = &vm.public_key_jwk {
            if vm.key_type != "JsonWebKey2020" {
                return Err(AuthError::UnsupportedKeyType(vm.key_type.clone()));
            }
            if jwk.kty != "EC" {
                return Err(AuthError::UnsupportedKeyType(format!(
                    "Expected EC, got {}",
                    jwk.kty
                )));
            }
            let crv = jwk.crv.to_ascii_lowercase();
            if crv != "secp256k1" && crv != "k-256" && crv != "p-256k" {
                return Err(AuthError::UnsupportedKeyType(format!(
                    "Expected secp256k1, got {}",
                    jwk.crv
                )));
            }

            let x = URL_SAFE_NO_PAD
                .decode(&jwk.x)
                .map_err(|e| AuthError::InvalidToken(format!("bad jwk.x: {}", e)))?;
            let y = URL_SAFE_NO_PAD
                .decode(jwk.y.as_ref().ok_or(AuthError::MissingVerificationMethod)?)
                .map_err(|e| AuthError::InvalidToken(format!("bad jwk.y: {}", e)))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(AuthError::InvalidToken(
                    "invalid secp256k1 JWK coordinate length".into(),
                ));
            }

            // Uncompressed point: 0x04 || x || y
            let mut key_bytes = Vec::with_capacity(65);
            key_bytes.push(0x04);
            key_bytes.extend_from_slice(&x);
            key_bytes.extend_from_slice(&y);
            return Ok(key_bytes);
        }

        Err(AuthError::MissingVerificationMethod)
    }

    /// Decode a Multikey format public key for secp256k1
    /// Format: multibase(multicodec || public_key_bytes)
    /// For secp256k1: multicodec = 0xe7 0x01 (varint encoded 0xe7 = secp256k1-pub)
    fn decode_multikey_secp256k1(multibase_str: &str) -> Result<Vec<u8>, AuthError> {
        // Decode multibase (z prefix = base58btc)
        let (_base, bytes) = multibase::decode(multibase_str)
            .map_err(|e| AuthError::InvalidToken(format!("multibase decode failed: {}", e)))?;

        // Check multicodec prefix for secp256k1-pub (0xe7, varint encoded as 0xe7 0x01)
        if bytes.len() < 2 {
            return Err(AuthError::InvalidToken("multikey too short".into()));
        }

        // secp256k1-pub multicodec: 0xe7 0x01
        if bytes[0] == 0xe7 && bytes[1] == 0x01 {
            // Compressed or uncompressed public key follows
            Ok(bytes[2..].to_vec())
        } else {
            Err(AuthError::UnsupportedKeyType(format!(
                "Expected secp256k1-pub multicodec (0xe7 0x01), got {:02x} {:02x}",
                bytes[0],
                bytes.get(1).unwrap_or(&0)
            )))
        }
    }

    /// Resolve DID document with caching
    pub async fn resolve_did(&self, did: &str) -> Result<DidDocument, AuthError> {
        let cached = self.resolve_cached_did(did).await?;
        Ok((*cached.doc).clone())
    }

    async fn resolve_cached_did(&self, did: &str) -> Result<CachedDidDoc, AuthError> {
        // Validate DID format
        if !did.starts_with("did:") {
            return Err(AuthError::InvalidDid(format!(
                "DID must start with 'did:': {}",
                did
            )));
        }

        if crate::sim_hooks::active_scoped_clock().is_some_and(|clock| clock.is_deterministic()) {
            if let Some(cached) = self.cached_did_document(did).await {
                debug!(
                    did = %crate::crypto::redact_for_log(did),
                    "DID document cache hit"
                );
                return Ok(cached);
            }
            let resolution = self.resolve_did_uncached(did).await;
            return self.cache_successful_did_resolution(did, resolution).await;
        }

        if !did.starts_with("did:plc:") && !did.starts_with("did:web:") {
            return Err(AuthError::InvalidDid(format!(
                "Unsupported DID method: {}",
                did
            )));
        }

        self.did_cache
            .try_get_with(did.to_string(), async {
                let doc = self.resolve_did_uncached(did).await?;
                Ok::<CachedDidDoc, AuthError>(CachedDidDoc::new(
                    doc,
                    crate::sim_hooks::current_utc(),
                ))
            })
            .await
            .map_err(|err| (*err).clone())
    }

    async fn resolve_did_uncached(&self, did: &str) -> Result<DidDocument, AuthError> {
        debug!(
            did = %crate::crypto::redact_for_log(did),
            "Resolving DID document"
        );

        // Resolve based on DID method
        if did.starts_with("did:plc:") {
            self.resolve_plc_did(did).await
        } else if did.starts_with("did:web:") {
            self.resolve_web_did(did).await
        } else {
            Err(AuthError::InvalidDid(format!(
                "Unsupported DID method: {}",
                did
            )))
        }
    }

    async fn cache_successful_did_resolution(
        &self,
        did: &str,
        resolution: Result<DidDocument, AuthError>,
    ) -> Result<CachedDidDoc, AuthError> {
        let doc = resolution?;
        Ok(self.insert_did_document(did.to_string(), doc).await)
    }

    /// Trust `doc` without resolving it. Absent from production builds.
    #[cfg(any(test, feature = "test-support", feature = "sim"))]
    pub async fn cache_did_document(&self, doc: DidDocument) {
        let _ = self.insert_did_document(doc.id.clone(), doc).await;
    }

    async fn cached_did_document(&self, did: &str) -> Option<CachedDidDoc> {
        if let Some(clock) =
            crate::sim_hooks::active_scoped_clock().filter(|clock| clock.is_deterministic())
        {
            let counters = clock
                .simulation_counters()
                .expect("deterministic clocks own simulation counters");
            let cached = counters
                .auth_did_cache
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(did)
                .cloned()?;
            return (clock.now_utc() - cached.cached_at)
                .to_std()
                .is_ok_and(|age| age < self.did_cache_ttl)
                .then_some(cached);
        }
        self.did_cache.get(did).await
    }

    async fn insert_did_document(&self, did: String, doc: DidDocument) -> CachedDidDoc {
        let cached = CachedDidDoc::new(doc, crate::sim_hooks::current_utc());
        if let Some(clock) =
            crate::sim_hooks::active_scoped_clock().filter(|clock| clock.is_deterministic())
        {
            clock
                .simulation_counters()
                .expect("deterministic clocks own simulation counters")
                .auth_did_cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(did, cached.clone());
        } else {
            self.did_cache.insert(did, cached.clone()).await;
        }
        cached
    }

    async fn build_pinned_did_http_client(
        &self,
        host: &str,
        resolved_addrs: &[std::net::SocketAddr],
    ) -> Result<reqwest::Client, AuthError> {
        crate::net::ssrf::shared_pinned_http_client_pool()
            .get_or_build(
                host,
                resolved_addrs,
                Some(self.did_resolution_timeout),
                None,
            )
            .await
            .map_err(|e| {
                AuthError::DidResolutionUnavailable(format!(
                    "failed to build pinned HTTP client: {e}"
                ))
            })
    }

    /// Resolve did:plc DID via PLC directory
    async fn resolve_plc_did(&self, did: &str) -> Result<DidDocument, AuthError> {
        let plc_id = did
            .strip_prefix("did:plc:")
            .filter(|id| {
                id.len() == 24
                    && id
                        .as_bytes()
                        .iter()
                        .all(|&b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
            })
            .ok_or_else(|| AuthError::InvalidDid(format!("Invalid PLC DID: {}", did)))?;
        let plc_host = "plc.directory";
        if let Some(allowlist) = &self.did_host_allowlist {
            if !host_is_allowlisted(plc_host, allowlist) {
                return Err(AuthError::DidResolutionFailed(
                    "plc.directory is not allowlisted".to_string(),
                ));
            }
        }
        #[cfg(feature = "test-support")]
        let is_exact_test_fixture = self.test_https_fixture.as_ref().is_some_and(|fixture| {
            fixture
                .hosts
                .iter()
                .any(|allowed| plc_host.eq_ignore_ascii_case(allowed))
        });
        #[cfg(not(feature = "test-support"))]
        let is_exact_test_fixture = false;

        let client = if is_exact_test_fixture {
            self.http_client.clone()
        } else {
            let resolved_addrs = validate_resolved_host_is_public(plc_host, 443).await?;
            self.build_pinned_did_http_client(plc_host, &resolved_addrs)
                .await?
        };
        let url = format!("https://plc.directory/did:plc:{plc_id}");

        tracing::debug!(
            did = %crate::crypto::redact_for_log(did),
            "Resolving DID document via PLC directory"
        );

        self.send_and_decode_did_document(client.get(&url), |status| {
            tracing::error!(
                status = status.as_u16(),
                "Failed to resolve DID from PLC directory"
            );
            format!("PLC directory returned status {status}")
        })
        .await
    }

    /// Resolve did:web DID via HTTPS
    async fn resolve_web_did(&self, did: &str) -> Result<DidDocument, AuthError> {
        let url = did_web_document_url(did)
            .ok_or_else(|| AuthError::InvalidDid(format!("Invalid WEB DID: {}", did)))?;
        #[cfg_attr(not(feature = "test-support"), allow(unused_mut))]
        let mut parsed = url::Url::parse(&url).map_err(|e| {
            AuthError::DidResolutionFailed(format!("Invalid did:web URL for {}: {}", did, e))
        })?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(AuthError::InvalidDid(format!("Invalid WEB DID: {}", did)));
        }
        // A test-support resolver connects a standards-shaped did:web identity
        // to its injected ephemeral HTTPS port.  The logical DID remains
        // `did:web:localhost:<path>` (and therefore passes the production bare
        // DID constraints); only this explicitly trusted resolver's transport
        // destination changes.  Hostname verification, CA validation, and all
        // JWT checks still run through the normal path.
        #[cfg(feature = "test-support")]
        if let Some(fixture) = &self.test_https_fixture {
            if parsed.host_str().is_some_and(|host| {
                fixture
                    .hosts
                    .iter()
                    .any(|allowed| host.eq_ignore_ascii_case(allowed))
            }) && parsed.port().is_none()
            {
                parsed.set_port(Some(fixture.port)).map_err(|_| {
                    AuthError::DidResolutionFailed(
                        "failed to bind test did:web resolver port".into(),
                    )
                })?;
            }
        }
        let host = parsed.host_str().unwrap_or("");
        let port = parsed.port_or_known_default().unwrap_or(443);
        #[cfg(feature = "test-support")]
        let is_exact_test_fixture = self.test_https_fixture.as_ref().is_some_and(|fixture| {
            fixture
                .hosts
                .iter()
                .any(|allowed| host.eq_ignore_ascii_case(allowed))
                && port == fixture.port
        });
        #[cfg(not(feature = "test-support"))]
        let is_exact_test_fixture = false;
        if is_disallowed_host(host) && !is_exact_test_fixture {
            return Err(AuthError::DidResolutionFailed(
                "disallowed did:web host".into(),
            ));
        }
        if let Some(allowlist) = &self.did_host_allowlist {
            if !host_is_allowlisted(host, allowlist) {
                return Err(AuthError::DidResolutionFailed(
                    "did:web host is not allowlisted".to_string(),
                ));
            }
        }
        let client = if is_exact_test_fixture {
            self.http_client.clone()
        } else {
            let resolved_addrs = validate_resolved_host_is_public(host, port).await?;
            self.build_pinned_did_http_client(host, &resolved_addrs)
                .await?
        };

        self.send_and_decode_did_document(client.get(parsed.as_str()), |status| {
            format!("Web server returned status {status}")
        })
        .await
    }

    async fn send_and_decode_did_document<F>(
        &self,
        request: reqwest::RequestBuilder,
        status_error: F,
    ) -> Result<DidDocument, AuthError>
    where
        F: FnOnce(StatusCode) -> String,
    {
        let deadline = tokio::time::Instant::now()
            .checked_add(self.did_resolution_timeout)
            .ok_or_else(|| {
                AuthError::DidResolutionUnavailable(
                    "DID resolution deadline could not be represented".to_string(),
                )
            })?;
        // The simulation transport replaces only the send; both paths share the
        // status check and the one bounded decoder below.
        let sent = async move {
            #[cfg(feature = "sim")]
            if let Some(response) = crate::sim_hooks::intercept_sim_http(&request) {
                return response.await.map_err(|error| {
                    AuthError::DidResolutionUnavailable(format!(
                        "DID resolution request failed: {error}"
                    ))
                });
            }
            request.send().await.map_err(map_did_request_error)
        };
        let response = tokio::time::timeout_at(deadline, sent)
            .await
            .map_err(|_| {
                AuthError::DidResolutionUnavailable("DID resolution deadline exceeded".to_string())
            })??;

        let status = response.status();
        if !status.is_success() {
            let reason = status_error(status);
            // The authority's 5xx/429 decided nothing; any other status is its answer.
            let retryable = status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS;
            return Err(if retryable {
                AuthError::DidResolutionUnavailable(reason)
            } else {
                AuthError::DidResolutionFailed(reason)
            });
        }

        decode_json_bounded(
            response,
            ResponseBodyBudget::new(DID_DOCUMENT_MAX_BYTES, deadline),
        )
        .await
        .map_err(|error| match error {
            OutboundBodyError::DeadlineExceeded | OutboundBodyError::ReadFailed(_) => {
                AuthError::DidResolutionUnavailable(format!("DID document read failed: {error}"))
            }
            OutboundBodyError::DeclaredTooLarge { .. }
            | OutboundBodyError::StreamedTooLarge { .. }
            | OutboundBodyError::LengthOverflow
            | OutboundBodyError::InvalidJson(_) => {
                AuthError::DidResolutionFailed(format!("Failed to parse DID document: {error}"))
            }
        })
    }
    /// Check rate limit for a DID
    fn check_rate_limit(&self, did: &str) -> Result<(), AuthError> {
        // Simulation admission must not spend another worker's wall-clock bucket.
        if crate::sim_hooks::is_deterministic_clock_active() {
            return Ok(());
        }
        let limiter = if let Some(existing) = self.rate_limiters.get(did) {
            existing
        } else {
            let quota = self.rate_limit_quota;
            self.rate_limiters
                .get_with(did.to_string(), || Arc::new(RateLimiter::direct(quota)))
        };

        limiter.check().map_err(|_| AuthError::RateLimitExceeded {
            retry_after_secs: 1,
        })?;

        Ok(())
    }
}

fn map_did_request_error(error: reqwest::Error) -> AuthError {
    tracing::warn!(
        did_resolution_error_is_timeout = error.is_timeout(),
        did_resolution_error_is_connect = error.is_connect(),
        did_resolution_error_is_request = error.is_request(),
        did_resolution_error_is_builder = error.is_builder(),
        "DID resolution HTTP request failed"
    );
    AuthError::DidResolutionUnavailable("DID resolution HTTP request failed".into())
}

impl Default for AuthMiddleware {
    fn default() -> Self {
        Self::new()
    }
}

// -----------------------------------------------------------------------------
// P-256 key extraction helper
// -----------------------------------------------------------------------------

/// Extract a P-256 [`p256::ecdsa::VerifyingKey`] from a [`VerificationMethod`].
/// Supports declared JWK, Multikey, and legacy ATProto P-256 representations.
/// Legacy keys use base58btc of an uncompressed SEC1 point, without a codec:
/// https://atproto.com/specs/did#legacy-representation.
/// This validates key encoding and curve, not DID ownership or JWT identity.
pub fn extract_p256_key_from_vm(
    vm: &VerificationMethod,
) -> Result<p256::ecdsa::VerifyingKey, AuthError> {
    use p256::ecdsa::VerifyingKey;

    if vm.public_key_multibase.is_some() && vm.public_key_jwk.is_some() {
        return Err(AuthError::InvalidToken(
            "ambiguous P-256 verification method encoding".into(),
        ));
    }

    if let Some(ref jwk) = vm.public_key_jwk {
        if vm.key_type != "JsonWebKey2020" {
            return Err(AuthError::UnsupportedKeyType(vm.key_type.clone()));
        }
        if jwk.kty != "EC" || !jwk.crv.eq_ignore_ascii_case("P-256") {
            return Err(AuthError::UnsupportedKeyType(
                "Expected EC P-256 JWK".into(),
            ));
        }
        let x = URL_SAFE_NO_PAD
            .decode(&jwk.x)
            .map_err(|e| AuthError::InvalidToken(format!("bad jwk.x: {}", e)))?;
        let y = URL_SAFE_NO_PAD
            .decode(jwk.y.as_ref().ok_or(AuthError::MissingVerificationMethod)?)
            .map_err(|e| AuthError::InvalidToken(format!("bad jwk.y: {}", e)))?;
        if x.len() != 32 || y.len() != 32 {
            return Err(AuthError::InvalidToken(
                "invalid P-256 JWK coordinate length".into(),
            ));
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        return VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| AuthError::InvalidToken("invalid P-256 point".into()));
    }

    if let Some(ref mb) = vm.public_key_multibase {
        let (base, bytes) = multibase::decode(mb)
            .map_err(|e| AuthError::InvalidToken(format!("bad multibase key: {}", e)))?;
        let sec1_bytes = match vm.key_type.as_str() {
            "Multikey" => {
                // Preserve the modern codec and compressed-point requirements.
                if bytes.len() != 35 || bytes[0] != 0x80 || bytes[1] != 0x24 {
                    return Err(AuthError::UnsupportedKeyType(format!(
                        "Expected p256-pub multicodec (0x80 0x24) with 33-byte key, got {} bytes",
                        bytes.len(),
                    )));
                }
                &bytes[2..]
            }
            "EcdsaSecp256r1VerificationKey2019" => {
                if base != multibase::Base::Base58Btc || bytes.len() != 65 || bytes[0] != 0x04 {
                    return Err(AuthError::InvalidToken(
                        "legacy P-256 requires base58btc of an uncompressed SEC1 point".into(),
                    ));
                }
                bytes.as_slice()
            }
            _ => return Err(AuthError::UnsupportedKeyType(vm.key_type.clone())),
        };
        return VerifyingKey::from_sec1_bytes(sec1_bytes)
            .map_err(|e| AuthError::InvalidToken(format!("invalid P-256 SEC1 key: {}", e)));
    }

    Err(AuthError::MissingVerificationMethod)
}

/// Extract the first P-256 [`p256::ecdsa::VerifyingKey`] from a DID document's
/// verification methods using the declared key encoding. This helper does not
/// authenticate document ownership or select an authorized service method.
pub fn extract_p256_key(did_doc: &DidDocument) -> Option<p256::ecdsa::VerifyingKey> {
    for vm in &did_doc.verification_method {
        if let Ok(vk) = extract_p256_key_from_vm(vm) {
            return Some(vk);
        }
    }
    None
}

// -----------------------------------------------------------------------------
// lxm/jti enforcement helpers
// -----------------------------------------------------------------------------

const MAX_SERVICE_JWT_LIFETIME_SECS: i64 = 300;
const MAX_SERVICE_JWT_FUTURE_SKEW_SECS: i64 = 60;
pub const MIN_JTI_TTL_SECS: u64 =
    (MAX_SERVICE_JWT_LIFETIME_SECS + MAX_SERVICE_JWT_FUTURE_SKEW_SECS) as u64;
const DEFAULT_JTI_TTL_SECS: u64 = MIN_JTI_TTL_SECS;

/// Ensure JTI nonces are retained across the entire accepted JWT validity window
/// (including the whole second numbered by `exp`).
fn nonce_retention_seconds(configured: u64, exp: i64, now: i64) -> u64 {
    let remaining = exp.saturating_sub(now).max(0) as u64;
    configured.max(remaining + 1)
}

/// Validate `JTI_TTL_SECONDS` at startup so operator configuration cannot set a
/// nonce retention window shorter than the maximum accepted JWT lifetime + skew.
pub fn validate_jti_ttl_startup(raw: Option<&str>) -> Result<(), &'static str> {
    let Some(raw) = raw else {
        return Ok(());
    };
    let parsed = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| "JTI_TTL_SECONDS must be a valid integer >= 360")?;
    if parsed < MIN_JTI_TTL_SECS {
        return Err(
            "JTI_TTL_SECONDS must be at least 360 seconds (max JWT lifetime + future skew)",
        );
    }
    Ok(())
}

static JTI_CACHE: LazyLock<moka::sync::Cache<String, ()>> = LazyLock::new(|| {
    use std::time::Duration;
    moka::sync::Cache::builder()
        .time_to_live(Duration::from_secs(
            std::env::var("JTI_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_JTI_TTL_SECS)
                .max(DEFAULT_JTI_TTL_SECS + 1),
        ))
        .max_capacity(100_000)
        .build()
});

static AUTH_MIDDLEWARE: LazyLock<AuthMiddleware> = LazyLock::new(AuthMiddleware::new);
/// Process-wide middleware, including an installed test-support HTTPS DID
/// fixture resolver when one exists (encrypted-requests fixture processes).
#[doc(hidden)]
pub fn shared_auth_middleware() -> AuthMiddleware {
    shared_auth_middleware_ref().clone()
}

#[cfg(feature = "test-support")]
static TEST_AUTH_MIDDLEWARE: std::sync::OnceLock<AuthMiddleware> = std::sync::OnceLock::new();

fn shared_auth_middleware_ref() -> &'static AuthMiddleware {
    #[cfg(feature = "test-support")]
    if let Some(middleware) = TEST_AUTH_MIDDLEWARE.get() {
        return middleware;
    }
    &AUTH_MIDDLEWARE
}

/// Install the one process-wide resolver used by the external-process
/// encrypted-request fixture. The caller must do this before serving requests.
/// Installation is single-assignment so later test code cannot swap trust
/// authority underneath an already authenticated process.
#[cfg(feature = "test-support")]
pub fn install_test_https_did_resolver(
    hosts: &[String],
    port: u16,
    ca_certificate_pem: &[u8],
) -> Result<(), String> {
    let middleware = AuthMiddleware::with_test_https_did_fixture(hosts, port, ca_certificate_pem)?;
    TEST_AUTH_MIDDLEWARE
        .set(middleware)
        .map_err(|_| "test HTTPS DID resolver is already installed".to_owned())
}

#[cfg(any(test, feature = "test-support"))]
pub async fn cache_test_did_document(doc: DidDocument) {
    shared_auth_middleware_ref().cache_did_document(doc).await;
}

#[cfg(any(test, feature = "test-support", feature = "sim"))]
pub(crate) async fn cache_sim_did_document(doc: DidDocument) {
    shared_auth_middleware_ref().cache_did_document(doc).await;
}

#[cfg(any(test, feature = "test-support"))]
pub async fn get_cached_test_did_document_json(did: &str) -> Option<serde_json::Value> {
    let cached = shared_auth_middleware_ref()
        .cached_did_document(did)
        .await?;
    serde_json::to_value(&cached.doc).ok()
}
pub fn is_test_fixture_host(
    #[cfg_attr(not(feature = "test-support"), allow(unused_variables))] host: &str,
) -> bool {
    #[cfg(feature = "test-support")]
    let host_lc = host.trim().to_ascii_lowercase();
    #[cfg(feature = "test-support")]
    if let Some(middleware) = TEST_AUTH_MIDDLEWARE.get() {
        if let Some(fixture) = &middleware.test_https_fixture {
            if fixture.hosts.iter().any(|h| *h == host_lc) {
                return true;
            }
        }
    }
    #[cfg(feature = "test-support")]
    if let Some(transport) =
        crate::chat_protocol::relationship_policy::installed_test_https_relationship_transport()
    {
        if transport.hosts.iter().any(|h| *h == host_lc) {
            return true;
        }
    }
    #[cfg(feature = "test-support")]
    if let Ok(hosts) = std::env::var("REQUEST_FIXTURE_DID_HOSTS") {
        if hosts
            .split(',')
            .map(|h| h.trim().to_ascii_lowercase())
            .any(|h| h == host_lc)
        {
            return true;
        }
    }
    false
}

#[cfg(feature = "test-support")]
pub fn test_fixture_http_client() -> Option<reqwest::Client> {
    TEST_AUTH_MIDDLEWARE.get().map(|m| m.http_client.clone())
}

#[cfg(not(feature = "test-support"))]
pub fn test_fixture_http_client() -> Option<reqwest::Client> {
    None
}

/// Loads test DID document fixtures from environment variables (`TEST_DID_DOCUMENT_PATHS` or `TEST_DID_DOCUMENTS_DIR`).
///
/// # Security
/// This is strictly forbidden outside `APP_ENV=test`. If any fixture configuration is present
/// while `APP_ENV` is not `"test"`, this function aborts startup immediately.
#[cfg(any(test, feature = "test-support"))]
pub async fn load_test_did_fixtures_from_env() -> Result<usize, AuthError> {
    let paths_var = std::env::var("TEST_DID_DOCUMENT_PATHS")
        .or_else(|_| std::env::var("TEST_DID_DOC_PATHS"))
        .ok();
    let dir_var = std::env::var("TEST_DID_DOCUMENTS_DIR")
        .or_else(|_| std::env::var("TEST_DID_DOC_DIR"))
        .ok();

    if paths_var.is_none() && dir_var.is_none() {
        return Ok(0);
    }

    let is_test = std::env::var("APP_ENV")
        .map(|v| v.eq_ignore_ascii_case("test"))
        .unwrap_or(false);

    if !is_test {
        panic!(
            "Refusing to start: test DID document fixtures are configured via environment, \
             but APP_ENV is not 'test'. Offline DID fixtures are forbidden outside test mode."
        );
    }

    let mut paths = Vec::new();

    if let Some(raw_paths) = paths_var {
        for path_str in raw_paths
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            paths.push(std::path::PathBuf::from(path_str));
        }
    }

    if let Some(dir_str) = dir_var {
        let dir = std::path::Path::new(&dir_str);
        if !dir.is_dir() {
            return Err(AuthError::InvalidDid(format!(
                "Configured TEST_DID_DOCUMENTS_DIR '{}' is not a directory",
                dir_str
            )));
        }
        let entries = std::fs::read_dir(dir).map_err(|e| {
            AuthError::InvalidDid(format!(
                "Failed to read TEST_DID_DOCUMENTS_DIR '{}': {e}",
                dir_str
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                AuthError::InvalidDid(format!("Error reading directory entry: {e}"))
            })?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                paths.push(path);
            }
        }
    }

    let mut count = 0;
    for path in &paths {
        let content = std::fs::read_to_string(path).map_err(|e| {
            AuthError::InvalidDid(format!(
                "Failed to read test DID doc fixture at '{}': {e}",
                path.display()
            ))
        })?;
        let doc: DidDocument = serde_json::from_str(&content).map_err(|e| {
            AuthError::InvalidDid(format!(
                "Failed to parse test DID doc fixture at '{}': {e}",
                path.display()
            ))
        })?;
        tracing::info!(
            did = %doc.id,
            path = %path.display(),
            "Cached offline test DID document fixture"
        );
        cache_test_did_document(doc).await;
        count += 1;
    }

    Ok(count)
}

/// Keep the binary startup gate and library request gate on identical flag semantics.
#[doc(hidden)]
pub fn auth_enforcement_flag_enabled(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes")
}

fn parse_host_allowlist(var_name: &str) -> Option<Vec<String>> {
    let raw = std::env::var(var_name).ok()?;
    let hosts: Vec<String> = raw
        .split(',')
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .collect();
    if hosts.is_empty() {
        None
    } else {
        Some(hosts)
    }
}

fn host_is_allowlisted(host: &str, allowlist: &[String]) -> bool {
    let host_lc = host.to_ascii_lowercase();
    allowlist
        .iter()
        .any(|allowed| host_lc == *allowed || host_lc.ends_with(&format!(".{allowed}")))
}

fn ip_is_disallowed(ip: &std::net::IpAddr) -> bool {
    !crate::net::ssrf::is_publicly_routable_ip(*ip)
}

fn kid_matches(vm_id: &str, kid: &str) -> bool {
    if vm_id == kid {
        return true;
    }
    let kid_fragment = kid.trim_start_matches('#');
    vm_id
        .rsplit('#')
        .next()
        .map(|frag| frag == kid_fragment)
        .unwrap_or(false)
}

pub(crate) fn select_verification_method<'a>(
    did_doc: &'a DidDocument,
    kid: Option<&str>,
) -> Result<&'a VerificationMethod, AuthError> {
    if did_doc.verification_method.is_empty() {
        return Err(AuthError::MissingVerificationMethod);
    }

    if let Some(kid_value) = kid {
        let absolute_atproto = format!("{}#atproto", did_doc.id);
        if kid_value != "#atproto" && kid_value != "atproto" && kid_value != absolute_atproto {
            return Err(AuthError::InvalidToken(
                "service auth must use the DID #atproto verification method".into(),
            ));
        }
        return did_doc
            .verification_method
            .iter()
            .find(|vm| kid_matches(&vm.id, kid_value))
            .ok_or_else(|| {
                AuthError::InvalidToken(format!(
                    "No verification method matches JWT kid '{}'",
                    kid_value
                ))
            });
    }

    if let Some(vm) = did_doc
        .verification_method
        .iter()
        .find(|vm| vm.id.rsplit('#').next() == Some("atproto"))
    {
        return Ok(vm);
    }

    Err(AuthError::MissingVerificationMethod)
}

fn is_disallowed_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ip_is_disallowed(&ip)
    } else {
        false
    }
}

async fn validate_resolved_host_is_public(
    host: &str,
    port: u16,
) -> Result<Vec<std::net::SocketAddr>, AuthError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if ip_is_disallowed(&ip) {
            return Err(AuthError::DidResolutionFailed(format!(
                "host resolved to blocked IP: {ip}"
            )));
        }
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }

    // getaddrinfo types no NXDOMAIN apart from a temporary failure, so a
    // failed lookup decided nothing: retry rather than refuse the caller.
    let addrs: Vec<std::net::SocketAddr> = {
        #[cfg(feature = "sim")]
        if let Some(result) = crate::sim_hooks::intercept_sim_dns(host) {
            result
                .map_err(|error| {
                    AuthError::DidResolutionUnavailable(format!("DNS resolution failed: {error}"))
                })?
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, port))
                .collect()
        } else {
            tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| {
                    AuthError::DidResolutionUnavailable(format!("DNS resolution failed: {e}"))
                })?
                .collect()
        }
        #[cfg(not(feature = "sim"))]
        {
            tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| {
                    AuthError::DidResolutionUnavailable(format!("DNS resolution failed: {e}"))
                })?
                .collect()
        }
    };

    let mut resolved = Vec::new();
    for addr in addrs {
        if ip_is_disallowed(&addr.ip()) {
            return Err(AuthError::DidResolutionFailed(format!(
                "host resolved to blocked IP: {}",
                addr.ip()
            )));
        }
        resolved.push(addr);
    }

    if resolved.is_empty() {
        return Err(AuthError::DidResolutionFailed(
            "host resolved to zero addresses".to_string(),
        ));
    }
    Ok(resolved)
}

/// Enforce optional lxm and jti-claim presence.
/// Replay uniqueness must be enforced with `enforce_standard_with_replay_store`.
pub fn enforce_standard(claims: &AtProtoClaims, endpoint_nsid: &str) -> Result<(), AuthError> {
    enforce_standard_with_policy(claims, endpoint_nsid, AuthEnforcementPolicy::from_env())
}

#[derive(Clone, Copy)]
struct AuthEnforcementPolicy {
    enforce_lxm: bool,
    enforce_jti: bool,
    jti_ttl_seconds: u64,
}

impl AuthEnforcementPolicy {
    fn from_env() -> Self {
        Self {
            enforce_lxm: std::env::var("ENFORCE_LXM")
                .map(|value| auth_enforcement_flag_enabled(&value))
                .unwrap_or(true),
            enforce_jti: std::env::var("ENFORCE_JTI")
                .map(|value| auth_enforcement_flag_enabled(&value))
                .unwrap_or(true),
            jti_ttl_seconds: std::env::var("JTI_TTL_SECONDS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(DEFAULT_JTI_TTL_SECS),
        }
    }

    #[cfg(test)]
    const fn strict_for_test() -> Self {
        Self {
            enforce_lxm: true,
            enforce_jti: true,
            jti_ttl_seconds: DEFAULT_JTI_TTL_SECS,
        }
    }
}

fn enforce_standard_with_policy(
    claims: &AtProtoClaims,
    endpoint_nsid: &str,
    policy: AuthEnforcementPolicy,
) -> Result<(), AuthError> {
    tracing::debug!(
        iss = %crate::crypto::redact_for_log(&claims.iss),
        endpoint = endpoint_nsid,
        lxm = claims.lxm.as_deref().unwrap_or("none"),
        jti = claims.jti.as_deref().unwrap_or("none"),
        "Enforcing authorization constraints"
    );

    // Enforce lxm if requested
    // Default to enforcing LXM unless explicitly disabled
    if policy.enforce_lxm {
        if let Some(lxm) = &claims.lxm {
            if lxm != endpoint_nsid {
                tracing::warn!("LXM mismatch: JWT lxm does not match endpoint NSID");
                return Err(AuthError::LxmMismatch);
            }
        } else {
            return Err(AuthError::MissingLxm);
        }
    }

    // Enforce jti presence unless disabled
    if policy.enforce_jti && claims.jti.is_none() {
        tracing::warn!(
            iss = %crate::crypto::redact_for_log(&claims.iss),
            endpoint = endpoint_nsid,
            "Missing jti claim when ENFORCE_JTI is enabled"
        );
        return Err(AuthError::MissingJti);
    }
    Ok(())
}

pub async fn enforce_standard_with_replay_store(
    claims: &AtProtoClaims,
    endpoint_nsid: &str,
    pool: &crate::storage::DbPool,
) -> Result<(), AuthError> {
    enforce_standard_with_store(
        claims,
        endpoint_nsid,
        &PostgresJtiReplayStore(pool),
        AuthEnforcementPolicy::from_env(),
    )
    .await
}

#[async_trait::async_trait]
trait JtiReplayStore: Sync {
    async fn insert_if_absent(
        &self,
        issuer_did: &str,
        jti: &str,
        endpoint_nsid: &str,
        ttl_seconds: u64,
    ) -> Result<bool, AuthError>;
}

struct PostgresJtiReplayStore<'a>(&'a crate::storage::DbPool);

#[async_trait::async_trait]
impl JtiReplayStore for PostgresJtiReplayStore<'_> {
    async fn insert_if_absent(
        &self,
        issuer_did: &str,
        jti: &str,
        endpoint_nsid: &str,
        ttl_seconds: u64,
    ) -> Result<bool, AuthError> {
        let inserted: Option<String> = sqlx::query_scalar(
            "INSERT INTO auth_jti_nonce (issuer_did, jti, endpoint_nsid, expires_at, created_at) \
             VALUES ($1, $2, $3, $5::timestamptz + make_interval(secs => $4), $5) \
             ON CONFLICT (issuer_did, jti) DO NOTHING \
             RETURNING issuer_did",
        )
        .bind(issuer_did)
        .bind(jti)
        .bind(endpoint_nsid)
        .bind(ttl_seconds as f64)
        .bind(crate::sim_hooks::current_utc())
        .fetch_optional(self.0)
        .await
        .map_err(|e| AuthError::Internal(format!("shared jti store failed: {e}")))?;

        Ok(inserted.is_some())
    }
}

async fn enforce_standard_with_store(
    claims: &AtProtoClaims,
    endpoint_nsid: &str,
    store: &impl JtiReplayStore,
    policy: AuthEnforcementPolicy,
) -> Result<(), AuthError> {
    tracing::debug!(
        iss = %crate::crypto::redact_for_log(&claims.iss),
        endpoint = endpoint_nsid,
        lxm = claims.lxm.as_deref().unwrap_or("none"),
        jti = claims.jti.as_deref().unwrap_or("none"),
        "Enforcing authorization constraints with shared replay store"
    );

    if policy.enforce_lxm {
        match &claims.lxm {
            Some(lxm) if lxm == endpoint_nsid => {}
            Some(_) => return Err(AuthError::LxmMismatch),
            None => return Err(AuthError::MissingLxm),
        }
    }

    if !policy.enforce_jti {
        return Ok(());
    }

    let ttl_seconds = nonce_retention_seconds(
        policy.jti_ttl_seconds,
        claims.exp,
        crate::sim_hooks::current_utc().timestamp(),
    );

    let jti = claims.jti.as_ref().ok_or(AuthError::MissingJti)?;
    let canonical_issuer = canonical_did(&claims.iss);
    // The database remains authoritative for replay detection. The process cache
    // is only a production fast path and must not couple isolated worker stores.
    let local_key = (!crate::sim_hooks::is_deterministic_clock_active())
        .then(|| format!("{}|{}", canonical_issuer, jti));
    if let Some(key) = &local_key {
        if JTI_CACHE.get(key).is_some() {
            return Err(AuthError::ReplayDetected);
        }
    }

    if !store
        .insert_if_absent(canonical_issuer, jti, endpoint_nsid, ttl_seconds)
        .await?
    {
        return Err(AuthError::ReplayDetected);
    }

    if let Some(key) = local_key {
        JTI_CACHE.insert(key, ());
    }
    Ok(())
}

pub async fn cleanup_expired_jti_nonces(pool: &crate::storage::DbPool) -> Result<u64, sqlx::Error> {
    let result = sqlx::query("DELETE FROM auth_jti_nonce WHERE expires_at < $1")
        .bind(crate::sim_hooks::current_utc())
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Verify the standard account-to-AppView service-auth contract used by every
/// `blue.catbird.chat.*` HTTP route.
pub(crate) async fn verify_mls_service_principal(
    headers: &axum::http::HeaderMap,
    pool: &crate::storage::DbPool,
    endpoint_nsid: &str,
) -> Result<VerifiedServicePrincipal, AuthError> {
    let expected_service_ref = expected_mls_service_ref();
    verify_mls_service_principal_inner(
        headers,
        pool,
        endpoint_nsid,
        true,
        &[expected_service_ref.as_str()],
        None,
    )
    .await
}

/// Optional local DID document resolver hook for self-authority keys and test overrides.
pub(crate) type LocalDidKeyResolver<'a> = &'a (dyn Fn(&str) -> Option<DidDocument> + Sync + 'a);

/// Verify a service-auth JWT against an explicit allowlist of expected audiences
/// (such as a `SpaceHostRuntime::authority_did` `#atproto_pds` / `#atproto_mls` /
/// `#atproto_space_host` service reference) with an optional local DID document
/// resolver hook for self-authority keys and test overrides.
#[cfg(any(test, feature = "compat-servers"))]
pub(crate) async fn verify_service_principal_with_audiences(
    headers: &axum::http::HeaderMap,
    pool: &crate::storage::DbPool,
    endpoint_nsid: &str,
    expected_service_refs: &[&str],
    key_resolver: Option<LocalDidKeyResolver<'_>>,
) -> Result<VerifiedServicePrincipal, AuthError> {
    verify_mls_service_principal_inner(
        headers,
        pool,
        endpoint_nsid,
        true,
        expected_service_refs,
        key_resolver,
    )
    .await
}

/// Authenticate a deletion without consuming its service nonce yet. The
/// device-signed intent is checked and bound to that nonce by the caller.
pub(crate) async fn verify_account_deletion_service_principal(
    headers: &axum::http::HeaderMap,
    pool: &crate::storage::DbPool,
    endpoint_nsid: &str,
) -> Result<VerifiedServicePrincipal, AuthError> {
    if !crate::federation::receipt::is_delete_account_data_nsid(endpoint_nsid) {
        return Err(AuthError::InvalidToken(
            "deletion retry admission used for another endpoint".into(),
        ));
    }
    let expected_service_ref = expected_mls_service_ref();
    verify_mls_service_principal_inner(
        headers,
        pool,
        endpoint_nsid,
        false,
        &[expected_service_ref.as_str()],
        None,
    )
    .await
}

/// Reserve a short-lived service nonce for this exact authenticated deletion.
/// A retry must present the identical JWT and signed request bytes. The
/// unsigned keyProof header may change after a failed repository lookup.
pub(crate) async fn bind_account_deletion_service_nonce(
    principal: &VerifiedServicePrincipal,
    pool: &crate::storage::DbPool,
    intent_sha256: [u8; 32],
) -> Result<(), AuthError> {
    use sha2::{Digest as _, Sha256};

    if !crate::federation::receipt::is_delete_account_data_nsid(&principal.endpoint_nsid) {
        return Err(AuthError::InvalidToken(
            "deletion retry binding used for another endpoint".into(),
        ));
    }
    let token_sha256 = Sha256::digest(principal.token.as_bytes());
    let now = crate::sim_hooks::current_utc();
    let ttl = nonce_retention_seconds(
        AuthEnforcementPolicy::from_env().jti_ttl_seconds,
        principal.exp(),
        now.timestamp(),
    );
    // The conflict update is a no-op. Its WHERE clause atomically rejects a
    // reused JTI with a changed token, signed intent, or endpoint, including
    // concurrent requests handled by different server processes.
    let admitted: Option<String> = sqlx::query_scalar(
        "INSERT INTO auth_jti_nonce \
           (issuer_did, jti, endpoint_nsid, expires_at, created_at, \
            deletion_token_sha256, deletion_intent_sha256) \
         VALUES ($1, $2, $3, $4::timestamptz + make_interval(secs => $5), $4, $6, $7) \
         ON CONFLICT (issuer_did, jti) DO UPDATE SET jti = EXCLUDED.jti \
         WHERE auth_jti_nonce.endpoint_nsid = EXCLUDED.endpoint_nsid \
           AND auth_jti_nonce.expires_at > $4 \
           AND auth_jti_nonce.deletion_token_sha256 = EXCLUDED.deletion_token_sha256 \
           AND auth_jti_nonce.deletion_intent_sha256 = EXCLUDED.deletion_intent_sha256 \
         RETURNING issuer_did",
    )
    .bind(&principal.did)
    .bind(&principal.jti)
    .bind(&principal.endpoint_nsid)
    .bind(now)
    .bind(ttl as f64)
    .bind(token_sha256.as_slice())
    .bind(intent_sha256.as_slice())
    .fetch_optional(pool)
    .await
    .map_err(|error| AuthError::Internal(format!("deletion jti binding failed: {error}")))?;
    admitted.ok_or(AuthError::ReplayDetected).map(|_| ())
}

async fn verify_mls_service_principal_inner(
    headers: &axum::http::HeaderMap,
    pool: &crate::storage::DbPool,
    endpoint_nsid: &str,
    consume_nonce: bool,
    expected_service_refs: &[&str],
    key_resolver: Option<LocalDidKeyResolver<'_>>,
) -> Result<VerifiedServicePrincipal, AuthError> {
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(AuthError::MissingAuthHeader)?;
    let token = authorization
        .strip_prefix("Bearer ")
        .ok_or(AuthError::InvalidAuthFormat)?;
    let policy = AuthEnforcementPolicy::from_env();
    let now = crate::sim_hooks::current_utc().timestamp();

    let mut config =
        ServiceAuthVerifierConfig::new(build_service_auth_audiences(expected_service_refs));
    config.clock_skew = Duration::from_secs(SERVICE_AUTH_FUTURE_IAT_LEEWAY_SECONDS as u64);
    config.maximum_lifetime = Duration::from_secs(SERVICE_AUTH_MAX_LIFETIME_SECONDS as u64);
    config.required_claims =
        ServiceAuthRequiredClaims::ISSUED_AT | ServiceAuthRequiredClaims::NONCE;
    config.allow_development_dids = allow_development_dids();

    let replay_store: Option<Arc<dyn ServiceAuthReplayStore>> =
        if consume_nonce && policy.enforce_jti {
            Some(Arc::new(MlsServiceAuthReplayStore {
                pool: pool.clone(),
                endpoint_nsid: endpoint_nsid.to_owned(),
                configured_ttl_secs: policy.jti_ttl_seconds,
                now_ts: now,
            }))
        } else {
            None
        };

    let expected_aud_label = expected_service_refs.join(", ");
    let claims = shared_auth_middleware_ref()
        .verify_with_config(
            token,
            config,
            &ServiceAuthMethodPolicy::Exactly(endpoint_nsid.to_owned()),
            replay_store,
            Some(&expected_aud_label),
            SERVICE_AUTH_MAX_LIFETIME_SECONDS,
            key_resolver,
        )
        .await?;
    let (issuer, iat) = validate_mls_service_claims_with_audiences(
        &claims,
        endpoint_nsid,
        expected_service_refs,
        now,
    )?;
    // Operator takedowns (Ozone labels mirrored by `crate::moderation`). The
    // check runs after the signature and audience are proven, so an
    // unauthenticated caller learns nothing about who is restricted.
    if crate::moderation::enforcement_enabled()
        && !crate::moderation::exempt_from_account_restriction(endpoint_nsid)
        && crate::moderation::is_account_restricted(pool, issuer)
            .await
            .map_err(|error| AuthError::Internal(format!("moderation lookup failed: {error}")))?
    {
        return Err(AuthError::AccountTakendown);
    }
    // A bad recovery-share token is deliberately throttled by the handler
    // per signed device and network origin. Charging every attempt to this
    // account's global buckets lets one ghost device lock out a legitimate
    // pending device after enough wrong-token attempts.
    if endpoint_nsid != "blue.catbird.partridge.getRecoveryShare" {
        AUTH_MIDDLEWARE.check_rate_limit(issuer)?;
        if let Err(retry_after) =
            crate::middleware::rate_limit::DID_RATE_LIMITER.check_did_limit(issuer, endpoint_nsid)
        {
            return Err(AuthError::RateLimitExceeded {
                retry_after_secs: retry_after,
            });
        }
    }

    Ok(VerifiedServicePrincipal {
        did: issuer.to_owned(),
        endpoint_nsid: endpoint_nsid.to_owned(),
        jti: claims.jti.ok_or(AuthError::MissingJti)?,
        iat,
        exp: claims.exp,
        token: token.to_owned(),
    })
}

// Retained for test/feature-gated surfaces (tests, test-support, or sim).
#[allow(dead_code)]
fn validate_mls_service_claims<'a>(
    claims: &'a AtProtoClaims,
    endpoint_nsid: &str,
    now: i64,
) -> Result<(&'a str, i64), AuthError> {
    let expected_aud = expected_mls_service_ref();
    validate_mls_service_claims_with_audiences(claims, endpoint_nsid, &[expected_aud.as_str()], now)
}

fn validate_mls_service_claims_with_audiences<'a>(
    claims: &'a AtProtoClaims,
    endpoint_nsid: &str,
    expected_auds: &[&str],
    now: i64,
) -> Result<(&'a str, i64), AuthError> {
    if !audience_matches_any_expected(&claims.aud, expected_auds) {
        return Err(AuthError::InvalidToken(
            "aud does not match the expected service reference".into(),
        ));
    }
    let issuer = canonical_valid_did(&claims.iss)
        .ok_or_else(|| AuthError::InvalidToken("iss is not a valid account DID".into()))?;
    if issuer != claims.iss
        || claims
            .iss
            .chars()
            .any(|character| matches!(character, '#' | '?'))
    {
        return Err(AuthError::InvalidToken(
            "iss must be the exact bare account DID".into(),
        ));
    }
    if claims
        .sub
        .as_deref()
        .is_some_and(|subject| subject != issuer)
    {
        return Err(AuthError::InvalidToken(
            "delegated service-auth tokens are not accepted by MLS v2".into(),
        ));
    }

    let iat = claims
        .iat
        .ok_or_else(|| AuthError::InvalidToken("missing iat claim".into()))?;
    if claims.exp < now {
        return Err(AuthError::TokenExpired);
    }
    if claims.exp <= iat
        || claims.exp - iat > SERVICE_AUTH_MAX_LIFETIME_SECONDS
        || iat > now + SERVICE_AUTH_FUTURE_IAT_LEEWAY_SECONDS
    {
        return Err(AuthError::InvalidToken(
            "service-auth token is outside the short-lived time profile".into(),
        ));
    }
    match claims.lxm.as_deref() {
        Some(lxm) if lxm == endpoint_nsid => {}
        Some(_) => return Err(AuthError::LxmMismatch),
        None => return Err(AuthError::MissingLxm),
    }
    if claims.jti.as_deref().is_none_or(str::is_empty) {
        return Err(AuthError::MissingJti);
    }
    Ok((issuer, iat))
}

fn endpoint_nsid_from_path(path: &str) -> Option<&str> {
    path.strip_prefix("/xrpc/")
}

fn canonical_valid_did(value: &str) -> Option<&str> {
    if value.trim() != value || value.chars().any(char::is_whitespace) {
        return None;
    }

    let did = canonical_did(value);
    let mut parts = did.splitn(3, ':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some("did"), Some(method), Some(identifier))
            if !method.is_empty() && !identifier.is_empty() =>
        {
            Some(did)
        }
        _ => None,
    }
}

/// Bind the authenticated principal to the verified JWT issuer unless that
/// issuer is explicitly configured as a trusted delegating gateway.
pub(crate) fn resolve_authenticated_principal(
    claims: &AtProtoClaims,
    trusted_gateway_dids: Option<&str>,
) -> Result<String, AuthError> {
    let issuer = canonical_valid_did(&claims.iss)
        .ok_or_else(|| AuthError::InvalidToken("iss is not a valid DID".into()))?;
    let Some(subject_claim) = claims.sub.as_deref() else {
        return Ok(issuer.to_string());
    };
    let subject = canonical_valid_did(subject_claim)
        .ok_or_else(|| AuthError::InvalidToken("sub is not a valid DID".into()))?;

    if subject == issuer {
        return Ok(issuer.to_string());
    }

    let raw_allowlist = trusted_gateway_dids
        .filter(|raw| !raw.trim().is_empty())
        .ok_or_else(|| {
            AuthError::InvalidToken("JWT subject differs from untrusted issuer".into())
        })?;
    let configured_gateways: Option<Vec<&str>> = raw_allowlist
        .split(',')
        .map(str::trim)
        .map(canonical_valid_did)
        .collect();
    let configured_gateways = configured_gateways
        .filter(|gateways| !gateways.is_empty())
        .ok_or_else(|| AuthError::InvalidToken("TRUSTED_GATEWAY_DIDS is malformed".into()))?;

    if configured_gateways.contains(&issuer) {
        Ok(subject.to_string())
    } else {
        Err(AuthError::InvalidToken(
            "JWT subject differs from untrusted issuer".into(),
        ))
    }
}

fn resolve_and_check_endpoint_rate_limit(
    limiter: &crate::middleware::rate_limit::DidRateLimiter,
    claims: &AtProtoClaims,
    trusted_gateway_dids: Option<&str>,
    endpoint: &str,
) -> Result<String, AuthError> {
    let user_did = resolve_authenticated_principal(claims, trusted_gateway_dids)?;
    if let Err(retry_after) = limiter.check_did_limit(&user_did, endpoint) {
        tracing::warn!(
            did = %crate::crypto::redact_for_log(&user_did),
            endpoint = endpoint,
            retry_after = retry_after,
            "DID rate limit exceeded for endpoint"
        );
        return Err(AuthError::RateLimitExceeded {
            retry_after_secs: retry_after,
        });
    }
    Ok(user_did)
}

/// Axum extractor for authenticated requests
impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
    crate::storage::DbPool: FromRef<S>,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let has_authorization = parts.headers.contains_key("authorization");
        let has_atproto_proxy = parts.headers.contains_key("atproto-proxy");
        tracing::debug!(
            method = %parts.method,
            uri = %parts.uri,
            has_authorization = has_authorization,
            has_atproto_proxy = has_atproto_proxy,
            "Processing authentication for request"
        );

        // Extract authorization header (do not log token)
        let auth_header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                tracing::error!("Missing authorization header");
                AuthError::MissingAuthHeader
            })?;

        // Parse bearer token (redacted in logs)
        let token = auth_header.strip_prefix("Bearer ").ok_or_else(|| {
            tracing::error!("Invalid auth format - expected 'Bearer <token>'");
            AuthError::InvalidAuthFormat
        })?;

        // Use shared auth middleware (cached DID docs, rate limiting)
        let middleware: &AuthMiddleware = shared_auth_middleware_ref();

        // Verify JWT and extract claims
        let claims = middleware.verify_jwt(token).await?;

        // Enforce lxm/jti + shared replay store across all authenticated XRPC endpoints.
        let endpoint = parts.uri.path();
        let mut issuer_for_limits = claims.iss.clone();
        if let Some(endpoint_nsid) = endpoint_nsid_from_path(endpoint) {
            let pool = crate::storage::DbPool::from_ref(state);
            if let Err(err) =
                enforce_standard_with_replay_store(&claims, endpoint_nsid, &pool).await
            {
                if endpoint_nsid.starts_with("blue.catbird.mlsDS.") {
                    crate::federation::peer_policy::record_invalid_token(
                        &pool,
                        canonical_did(&claims.iss),
                    )
                    .await;
                }
                return Err(err);
            }
            issuer_for_limits = canonical_did(&claims.iss).to_string();
        }

        // Check rate limit
        middleware.check_rate_limit(&issuer_for_limits)?;

        // Resolve trusted delegation before the endpoint-specific limiter so
        // gateway users receive independent buckets. The issuer-scoped
        // limiter above remains as the aggregate gateway abuse boundary.
        let endpoint = parts.uri.path();
        let trusted_gateway_dids = std::env::var("TRUSTED_GATEWAY_DIDS").ok();
        let user_did = resolve_and_check_endpoint_rate_limit(
            &crate::middleware::rate_limit::DID_RATE_LIMITER,
            &claims,
            trusted_gateway_dids.as_deref(),
            endpoint,
        )?;
        let delegated_gateway = canonical_did(&claims.iss) != user_did;
        let verified_bearer = VerifiedGatewayBearer {
            claims: claims.clone(),
            token: token.to_string(),
            effective_user_did: user_did.clone(),
            delegated_gateway,
        };
        parts.extensions.insert(verified_bearer);

        debug!(
            "Authenticated request from DID: {} (issuer: {})",
            crate::crypto::redact_for_log(&user_did),
            crate::crypto::redact_for_log(&claims.iss)
        );

        Ok(AuthUser {
            did: user_did,
            claims,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn did_caches_are_clock_local_across_workers_and_reset_with_the_run() {
        use crate::sim_hooks::{scope_ds_clock, ManualDsClock};

        let did = "did:web:scoped-auth-cache.test";
        let document = |endpoint: &str| DidDocument {
            id: did.to_string(),
            verification_method: Vec::new(),
            service: Some(vec![Service {
                id: "#atproto_pds".to_string(),
                service_type: "AtprotoPersonalDataServer".to_string(),
                service_endpoint: endpoint.to_string(),
            }]),
        };
        let middleware = Arc::new(AuthMiddleware::with_config(300, 100, 60));
        middleware.cache_did_document(document("production")).await;
        let t0 = DateTime::from_timestamp(1_600_000_000, 0).unwrap();
        let first = Arc::new(ManualDsClock::new(t0));
        let second = Arc::new(ManualDsClock::new(t0));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let spawn_run = |clock: Arc<ManualDsClock>, endpoint: &'static str, reset: bool| {
            let middleware = Arc::clone(&middleware);
            let barrier = Arc::clone(&barrier);
            let doc = document(endpoint);
            tokio::spawn(scope_ds_clock(clock.clone(), async move {
                let was_cold = middleware.cached_did_document(did).await.is_none();
                middleware.cache_did_document(doc).await;
                barrier.wait().await;
                tokio::task::yield_now().await;
                let cached = middleware.cached_did_document(did).await;
                let production_cached = middleware.did_cache.get(did).await.is_some();
                if reset {
                    clock.reset_counters();
                }
                barrier.wait().await;
                assert!(was_cold);
                assert_eq!(
                    cached.unwrap().doc.service.as_ref().unwrap()[0].service_endpoint,
                    endpoint
                );
                assert!(production_cached);
                if reset {
                    assert!(middleware.cached_did_document(did).await.is_none());
                }
                if !reset {
                    assert!(middleware.cached_did_document(did).await.is_some());
                    clock.advance(chrono::TimeDelta::seconds(300));
                    assert!(middleware.cached_did_document(did).await.is_none());
                }
            }))
        };
        let (first, second) = tokio::join!(
            spawn_run(first, "worker-a", true),
            spawn_run(second, "worker-b", false),
        );
        first.unwrap();
        second.unwrap();
        assert_eq!(
            middleware.resolve_did(did).await.unwrap().service.unwrap()[0].service_endpoint,
            "production"
        );

        // The process-wide middleware follows the same clock-owned storage path.
        let shared_clock = Arc::new(ManualDsClock::new(t0));
        scope_ds_clock(shared_clock.clone(), async {
            cache_sim_did_document(document("shared-scoped")).await;
            assert_eq!(
                shared_auth_middleware()
                    .resolve_did(did)
                    .await
                    .unwrap()
                    .service
                    .unwrap()[0]
                    .service_endpoint,
                "shared-scoped"
            );
        })
        .await;
        assert!(shared_auth_middleware_ref()
            .did_cache
            .get(did)
            .await
            .is_none());
        scope_ds_clock(Arc::new(ManualDsClock::new(t0)), async {
            assert!(shared_auth_middleware_ref()
                .cached_did_document(did)
                .await
                .is_none());
        })
        .await;
        scope_ds_clock(shared_clock, async {
            assert!(shared_auth_middleware_ref()
                .cached_did_document(did)
                .await
                .is_some());
        })
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn expired_scoped_did_cache_resolves_only_through_simulated_dns_and_http() {
        use crate::sim_hooks::{scope_ds_clock, scope_sim_ds, ManualDsClock, SimDsHooks};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
        let document = |endpoint: &str| DidDocument {
            id: did.to_string(),
            verification_method: Vec::new(),
            service: Some(vec![Service {
                id: "#atproto_pds".to_string(),
                service_type: "AtprotoPersonalDataServer".to_string(),
                service_endpoint: endpoint.to_string(),
            }]),
        };
        let middleware = AuthMiddleware::with_config(1, 100, 60);
        let resolved_body =
            serde_json::to_vec(&document("simulated-http")).expect("serialize DID document");
        let dns_calls = Arc::new(AtomicUsize::new(0));
        let http_calls = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:sim-ds.test".into(),
            self_endpoint: "https://sim-ds.test".into(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: {
                let http_calls = Arc::clone(&http_calls);
                Arc::new(move |request| {
                    http_calls.fetch_add(1, Ordering::Relaxed);
                    assert_eq!(
                        request.url.as_str(),
                        "https://plc.directory/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
                    );
                    let body = resolved_body.clone();
                    Box::pin(async move {
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(body)
                            .map_err(|error| error.to_string())
                    })
                })
            },
            dns_resolver: {
                let dns_calls = Arc::clone(&dns_calls);
                Arc::new(move |host| {
                    assert_eq!(host, "plc.directory");
                    dns_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(vec![std::net::IpAddr::from([93, 184, 216, 34])])
                })
            },
            retain_application_ciphertext: false,
        });
        let clock = Arc::new(ManualDsClock::new(
            DateTime::from_timestamp(1_600_000_000, 0).unwrap(),
        ));

        let resolved = scope_ds_clock(
            Arc::clone(&clock) as Arc<dyn crate::sim_hooks::DsClock>,
            scope_sim_ds(hooks, async {
                middleware.cache_did_document(document("seeded")).await;
                clock.advance(chrono::TimeDelta::seconds(1));
                middleware.resolve_did(did).await
            }),
        )
        .await
        .expect("expired simulated DID resolves");

        assert_eq!(
            resolved.service.unwrap()[0].service_endpoint,
            "simulated-http"
        );
        assert_eq!(dns_calls.load(Ordering::Relaxed), 1);
        assert_eq!(http_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn did_document_resolution_has_no_unbounded_success_collector() {
        let source = include_str!("auth.rs");
        let response_json = [".json::<", "DidDocument>()"].concat();
        let response_bytes = [".by", "tes()"].concat();
        let response_text = [".te", "xt()"].concat();

        assert!(!source.contains(&response_json));
        assert!(!source.contains(&response_bytes));
        assert!(!source.contains(&response_text));
    }

    #[test]
    fn did_resolution_client_rejects_redirects() {
        let source = include_str!("auth.rs");
        let builder = source
            .split("http_client: reqwest::Client::builder()")
            .nth(1)
            .expect("auth DID client builder")
            .split(".build()")
            .next()
            .expect("auth DID client builder boundary");

        assert!(
            builder.contains("redirect(reqwest::redirect::Policy::none())"),
            "DID resolution must not follow an unvalidated redirect hop"
        );
    }

    #[test]
    fn malformed_p256_jwk_coordinates_are_rejected_without_panicking() {
        let issuer = "did:plc:malformed-p256";
        let document = DidDocument {
            id: issuer.to_string(),
            verification_method: vec![VerificationMethod {
                id: format!("{issuer}#atproto"),
                key_type: "JsonWebKey2020".to_string(),
                controller: issuer.to_string(),
                public_key_multibase: None,
                public_key_jwk: Some(PublicKeyJwk {
                    kty: "EC".to_string(),
                    crv: "P-256".to_string(),
                    x: URL_SAFE_NO_PAD.encode([1_u8; 31]),
                    y: Some(URL_SAFE_NO_PAD.encode([2_u8; 33])),
                }),
            }],
            service: None,
        };

        let result = std::panic::catch_unwind(|| extract_p256_key(&document));
        assert!(result.is_ok(), "malformed public input must not panic");
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn did_request_error_telemetry_is_classified_without_formatting_the_error() {
        let source = include_str!("auth.rs");
        let mapper = source
            .split("fn map_did_request_error")
            .nth(1)
            .expect("dedicated request error mapper")
            .split("impl Default for AuthMiddleware")
            .next()
            .expect("mapper source boundary");

        for classifier in ["is_timeout", "is_connect", "is_request", "is_builder"] {
            assert!(
                mapper.contains(&format!("error.{classifier}()")),
                "missing sanitized {classifier} classifier"
            );
        }
        for prohibited in [
            "format!(",
            "format_args!(",
            ".to_string()",
            "%error",
            "?error",
            "error =",
            "source =",
            "url",
        ] {
            assert!(
                !mapper.contains(prohibited),
                "request error mapper must not contain {prohibited:?}"
            );
        }
    }

    fn did_test_middleware(timeout: Duration) -> AuthMiddleware {
        let mut middleware = AuthMiddleware::with_config(300, 100, 60);
        middleware.http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .expect("test HTTP client");
        middleware.did_resolution_timeout = timeout;
        middleware
    }

    async fn spawn_raw_http_response(parts: Vec<(Duration, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind raw HTTP fixture");
        let address = listener.local_addr().expect("fixture address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept fixture request");
            let mut request = [0_u8; 4096];
            let _ = stream.readable().await;
            let _ = stream.try_read(&mut request);
            for (delay, bytes) in parts {
                tokio::time::sleep(delay).await;
                if stream.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        format!("http://{address}/did.json")
    }

    fn exact_size_did_document(size: usize) -> Vec<u8> {
        let mut document = serde_json::json!({
            "id": "did:plc:bounded",
            "verificationMethod": [],
            "service": null,
            "padding": ""
        });
        let base = serde_json::to_vec(&document).expect("serialize base DID document");
        let padding = size.checked_sub(base.len()).expect("target fits base JSON");
        document["padding"] = serde_json::Value::String("x".repeat(padding));
        let encoded = serde_json::to_vec(&document).expect("serialize padded DID document");
        assert_eq!(encoded.len(), size);
        encoded
    }

    #[tokio::test]
    async fn declared_oversize_did_document_is_rejected_before_body_and_not_cached() {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            DID_DOCUMENT_MAX_BYTES + 1
        )
        .into_bytes();
        let url = spawn_raw_http_response(vec![
            (Duration::ZERO, header),
            (Duration::from_secs(2), vec![b'x']),
        ])
        .await;
        let middleware = did_test_middleware(Duration::from_secs(5));
        let started = tokio::time::Instant::now();

        let resolution = middleware
            .send_and_decode_did_document(middleware.http_client.get(url), |_| {
                unreachable!("success response")
            })
            .await;
        let error = middleware
            .cache_successful_did_resolution("did:plc:bounded", resolution)
            .await
            .expect_err("declared oversize response must fail");

        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(error, AuthError::DidResolutionFailed(_)));
        assert!(middleware.did_cache.get("did:plc:bounded").await.is_none());
    }

    #[tokio::test]
    async fn chunked_did_document_is_rejected_at_crossing_chunk() {
        let first = vec![b' '; DID_DOCUMENT_MAX_BYTES];
        let response = [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec(),
            format!("{:X}\r\n", first.len()).into_bytes(),
            first,
            b"\r\n1\r\nx\r\n0\r\n\r\n".to_vec(),
        ]
        .concat();
        let url = spawn_raw_http_response(vec![(Duration::ZERO, response)]).await;
        let middleware = did_test_middleware(Duration::from_secs(1));

        let error = middleware
            .send_and_decode_did_document(middleware.http_client.get(url), |_| {
                unreachable!("success response")
            })
            .await
            .expect_err("streamed oversize response must fail");

        let message = error.to_string();
        assert!(message.contains("exceeding limit 262144"), "{message}");
    }

    #[tokio::test]
    async fn exactly_maximum_sized_did_document_succeeds() {
        let body = exact_size_did_document(DID_DOCUMENT_MAX_BYTES);
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let url = spawn_raw_http_response(vec![(Duration::ZERO, [header, body].concat())]).await;
        let middleware = did_test_middleware(Duration::from_secs(1));

        let document = middleware
            .send_and_decode_did_document(middleware.http_client.get(url), |_| {
                unreachable!("success response")
            })
            .await
            .expect("exactly bounded response succeeds");

        assert_eq!(document.id, "did:plc:bounded");
    }

    #[tokio::test]
    async fn bounded_malformed_did_document_fails_closed_and_is_not_cached() {
        let body = b"{not-json}".to_vec();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let url = spawn_raw_http_response(vec![(Duration::ZERO, [header, body].concat())]).await;
        let middleware = did_test_middleware(Duration::from_secs(1));

        let resolution = middleware
            .send_and_decode_did_document(middleware.http_client.get(url), |_| {
                unreachable!("success response")
            })
            .await;
        let error = middleware
            .cache_successful_did_resolution("did:plc:bounded", resolution)
            .await
            .expect_err("malformed JSON must fail");

        assert!(matches!(error, AuthError::DidResolutionFailed(_)));
        assert!(middleware.did_cache.get("did:plc:bounded").await.is_none());
    }

    #[tokio::test]
    async fn send_and_body_decode_share_one_pre_send_deadline() {
        let body = br#"{"id":"did:plc:bounded","verificationMethod":[],"service":null}"#.to_vec();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        let url = spawn_raw_http_response(vec![
            (Duration::from_millis(120), header),
            (Duration::from_millis(120), body),
        ])
        .await;
        let middleware = did_test_middleware(Duration::from_millis(200));

        let error = middleware
            .send_and_decode_did_document(middleware.http_client.get(&url), |_| {
                unreachable!("success response")
            })
            .await
            .expect_err("body phase must receive only the pre-send time remaining");

        let diagnostic = format!("{error:?} {error}");
        assert!(diagnostic.contains("deadline exceeded"));
        assert!(!diagnostic.contains(&url), "{diagnostic}");
        // A read that ran out of time decided nothing about the caller.
        assert!(error.is_retryable(), "{diagnostic}");
    }

    #[test]
    fn plc_and_web_success_paths_use_the_common_bounded_decoder() {
        let source = include_str!("auth.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests")
            .next()
            .expect("production auth source");

        assert_eq!(
            production.matches(".send_and_decode_did_document(").count(),
            2
        );
        assert_eq!(production.matches("decode_json_bounded(").count(), 1);
        assert!(production.contains("ResponseBodyBudget::new(DID_DOCUMENT_MAX_BYTES, deadline)"));
    }

    #[tokio::test]
    async fn non_success_statuses_keep_messages_and_do_not_collect_bodies() {
        for expected in [
            "PLC directory returned status 404 Not Found",
            "Web server returned status 404 Not Found",
        ] {
            let header =
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"
                    .to_vec();
            let url = spawn_raw_http_response(vec![
                (Duration::ZERO, header),
                (Duration::from_secs(2), vec![b'x']),
            ])
            .await;
            let middleware = did_test_middleware(Duration::from_secs(5));
            let started = tokio::time::Instant::now();
            let expected_owned = expected.to_string();

            let error = middleware
                .send_and_decode_did_document(middleware.http_client.get(url), |_| expected_owned)
                .await
                .expect_err("non-success status must fail before reading body");

            assert_eq!(
                error.to_string(),
                format!("Failed to resolve DID document: {expected}")
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        }
    }

    /// An authority that could not answer now (5xx, 429, or unreachable) decided
    /// nothing about the caller: a retryable 503 with `Retry-After`. Its 4xx is
    /// a definitive refusal.
    #[tokio::test]
    async fn did_document_outages_are_retryable_503_and_authority_refusals_stay_400() {
        let middleware = did_test_middleware(Duration::from_secs(5));
        for (status_line, retryable) in [
            ("503 Service Unavailable", true),
            ("429 Too Many Requests", true),
            ("404 Not Found", false),
            ("410 Gone", false),
        ] {
            let header =
                format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let url = spawn_raw_http_response(vec![(Duration::ZERO, header.into_bytes())]).await;
            let error = middleware
                .send_and_decode_did_document(middleware.http_client.get(url), |status| {
                    format!("authority returned {status}")
                })
                .await
                .expect_err("non-success status");
            assert_eq!(error.is_retryable(), retryable, "{status_line}");
            let response = error.into_response();
            let (status, retry_after) = if retryable {
                (StatusCode::SERVICE_UNAVAILABLE, Some("5"))
            } else {
                (StatusCode::BAD_REQUEST, None)
            };
            assert_eq!(response.status(), status, "{status_line}");
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .map(|value| value.to_str().unwrap()),
                retry_after,
                "{status_line}"
            );
        }

        let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}/did.json", closed.local_addr().unwrap());
        drop(closed);
        let refused = middleware
            .send_and_decode_did_document(middleware.http_client.get(url), |_| {
                unreachable!("nothing listens")
            })
            .await
            .expect_err("connection refused");
        assert!(
            matches!(refused, AuthError::DidResolutionUnavailable(_)),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn body_limit_diagnostics_omit_content_credentials_and_urls() {
        let sentinel = "Bearer SECRET Cookie=SESSION https://sensitive.example/path";
        let body = sentinel.repeat((DID_DOCUMENT_MAX_BYTES / sentinel.len()) + 2);
        let response = [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec(),
            format!("{:X}\r\n", body.len()).into_bytes(),
            body.into_bytes(),
            b"\r\n0\r\n\r\n".to_vec(),
        ]
        .concat();
        let url = spawn_raw_http_response(vec![(Duration::ZERO, response)]).await;
        let middleware = did_test_middleware(Duration::from_secs(1));

        let error = middleware
            .send_and_decode_did_document(middleware.http_client.get(&url), |_| {
                unreachable!("success response")
            })
            .await
            .expect_err("oversize body must fail");
        let diagnostic = format!("{error:?} {error}");

        assert!(!diagnostic.contains("SECRET"), "{diagnostic}");
        assert!(!diagnostic.contains("SESSION"), "{diagnostic}");
        assert!(!diagnostic.contains("sensitive.example"), "{diagnostic}");
        assert!(!diagnostic.contains(&url), "{diagnostic}");
    }

    #[test]
    fn auth_enforcement_flags_use_case_insensitive_boolean_semantics() {
        for enabled in [
            "1", "true", "TRUE", "True", "tRuE", "yes", "YES", "Yes", "yEs",
        ] {
            assert!(
                auth_enforcement_flag_enabled(enabled),
                "expected {enabled:?} to enable enforcement"
            );
        }

        for disabled in ["0", "false", "False", "no", "No", "", " true "] {
            assert!(
                !auth_enforcement_flag_enabled(disabled),
                "expected {disabled:?} to disable enforcement"
            );
        }
    }

    #[test]
    fn nonce_retention_covers_the_entire_validity_window() {
        let now = 1_800_000_000;
        assert_eq!(nonce_retention_seconds(120, now + 360, now), 361);
        assert_eq!(nonce_retention_seconds(0, now, now), 1);
        assert_eq!(nonce_retention_seconds(600, now + 60, now), 600);
    }

    #[test]
    fn mixed_case_flags_enable_both_lxm_and_jti_policy_gates() {
        let policy = AuthEnforcementPolicy {
            enforce_lxm: auth_enforcement_flag_enabled("True"),
            enforce_jti: auth_enforcement_flag_enabled("Yes"),
            jti_ttl_seconds: 120,
        };
        let mut claims = claims("did:plc:alice", None);
        claims.lxm = Some("blue.catbird.chat.sendMessage".to_string());
        assert!(matches!(
            enforce_standard_with_policy(&claims, "blue.catbird.chat.getConversations", policy,),
            Err(AuthError::LxmMismatch)
        ));

        claims.lxm = Some("blue.catbird.chat.getConversations".to_string());
        claims.jti = None;
        assert!(matches!(
            enforce_standard_with_policy(&claims, "blue.catbird.chat.getConversations", policy,),
            Err(AuthError::MissingJti)
        ));
    }

    #[tokio::test]
    async fn deterministic_auth_bypasses_process_caches_but_enforces_store_replays() {
        #[derive(Default)]
        struct ReplayStore(std::sync::Mutex<std::collections::HashSet<(String, String)>>);

        #[async_trait::async_trait]
        impl JtiReplayStore for ReplayStore {
            async fn insert_if_absent(
                &self,
                issuer_did: &str,
                jti: &str,
                _endpoint_nsid: &str,
                _ttl_seconds: u64,
            ) -> Result<bool, AuthError> {
                Ok(self
                    .0
                    .lock()
                    .unwrap()
                    .insert((issuer_did.to_owned(), jti.to_owned())))
            }
        }

        let mut claims = claims("did:plc:deterministic-cache-isolation", None);
        claims.jti = Some(uuid::Uuid::new_v4().to_string());
        let key = format!("{}|{}", claims.iss, claims.jti.as_ref().unwrap());
        JTI_CACHE.insert(key.clone(), ());
        let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let first = Arc::new(crate::sim_hooks::ManualDsClock::new(now));
        let second = Arc::new(crate::sim_hooks::ManualDsClock::new(now));
        let store = ReplayStore::default();
        let other_store = ReplayStore::default();
        let endpoint = "blue.catbird.chat.getConversations";
        let policy = AuthEnforcementPolicy::strict_for_test();
        let middleware = AuthMiddleware::new();
        crate::sim_hooks::scope_ds_clock(first, async {
            assert!(middleware.check_rate_limit(&claims.iss).is_ok());
            assert!(middleware.rate_limiters.get(&claims.iss).is_none());
            enforce_standard_with_store(&claims, endpoint, &store, policy)
                .await
                .unwrap();
            assert!(matches!(
                enforce_standard_with_store(&claims, endpoint, &store, policy).await,
                Err(AuthError::ReplayDetected)
            ));
        })
        .await;
        crate::sim_hooks::scope_ds_clock(second, async {
            enforce_standard_with_store(&claims, endpoint, &other_store, policy)
                .await
                .unwrap();
        })
        .await;
        assert!(
            JTI_CACHE.get(&key).is_some(),
            "worker must not clear production cache"
        );
        JTI_CACHE.invalidate(&key);
    }

    fn claims(iss: &str, sub: Option<&str>) -> AtProtoClaims {
        AtProtoClaims {
            iss: iss.to_string(),
            aud: "did:web:mls.example.com".to_string(),
            exp: Utc::now().timestamp() + 60,
            iat: None,
            sub: sub.map(str::to_string),
            lxm: Some("blue.catbird.chat.getConversations".to_string()),
            jti: Some("test-jti".to_string()),
        }
    }

    #[tokio::test]
    async fn cached_es256k_did_document_verifies_production_jwt_branch() {
        use k256::ecdsa::{signature::Signer, Signature, SigningKey};

        let issuer = "did:plc:es256kcompatfixture22222";
        let key_id = format!("{issuer}#atproto");
        let mut scalar = [0_u8; 32];
        scalar[31] = 7;
        let signing_key =
            SigningKey::from_slice(&scalar).expect("fixture scalar is valid secp256k1");
        let point = signing_key.verifying_key().to_encoded_point(false);
        let document = DidDocument {
            id: issuer.to_string(),
            verification_method: vec![VerificationMethod {
                id: key_id.clone(),
                key_type: "JsonWebKey2020".to_string(),
                controller: issuer.to_string(),
                public_key_multibase: None,
                public_key_jwk: Some(PublicKeyJwk {
                    kty: "EC".to_string(),
                    crv: "secp256k1".to_string(),
                    x: URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed point has x")),
                    y: Some(URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed point has y"))),
                }),
            }],
            service: None,
        };
        let middleware = AuthMiddleware::with_config(300, 100, 60)
            .with_test_service_did("did:web:mls.example.com");
        middleware
            .did_cache
            .insert(issuer.to_string(), CachedDidDoc::new(document, Utc::now()))
            .await;
        let claims = claims(issuer, None);
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"alg": "ES256K", "typ": "JWT", "kid": "#atproto"}))
                .expect("serialize ES256K header"),
        );
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serialize ES256K claims"));
        let signing_input = format!("{header}.{payload}");
        let signature: Signature = signing_key.sign(signing_input.as_bytes());
        let token = format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );

        let verified = middleware
            .verify_jwt(&token)
            .await
            .expect("production ES256K branch verifies cached DID key");

        assert_eq!(verified.iss, issuer);
        assert!(middleware.did_cache.get(issuer).await.is_some());
    }

    const ES256K_FIXTURE_ISSUER: &str = "did:plc:es256klegacyfixture22222";
    const ES256K_FIXTURE_AUDIENCE: &str = "did:web:mls.example.com#atproto_mls";

    fn es256k_fixture_key() -> k256::ecdsa::SigningKey {
        let mut scalar = [0_u8; 32];
        scalar[31] = 7;
        k256::ecdsa::SigningKey::from_slice(&scalar).unwrap()
    }

    fn es256k_fixture_document() -> DidDocument {
        let point = es256k_fixture_key().verifying_key().to_encoded_point(false);
        DidDocument {
            id: ES256K_FIXTURE_ISSUER.into(),
            verification_method: vec![VerificationMethod {
                id: "#atproto".into(),
                key_type: "EcdsaSecp256k1VerificationKey2019".into(),
                controller: ES256K_FIXTURE_ISSUER.into(),
                public_key_multibase: Some(multibase::encode(
                    multibase::Base::Base58Btc,
                    point.as_bytes(),
                )),
                public_key_jwk: None,
            }],
            service: None,
        }
    }

    fn es256k_fixture_token(algorithm: &str, kid: Option<&str>) -> String {
        use k256::ecdsa::{signature::Signer, Signature};
        let mut header = json!({"alg": algorithm, "typ": "JWT"});
        if let Some(kid) = kid {
            header["kid"] = json!(kid);
        }
        let now = Utc::now().timestamp();
        let claims = json!({
            "iss": ES256K_FIXTURE_ISSUER,
            "aud": ES256K_FIXTURE_AUDIENCE,
            "iat": now,
            "exp": now + 60,
            "lxm": "blue.catbird.partridge.getEpochHead",
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
        );
        let signature: Signature = es256k_fixture_key().sign(message.as_bytes());
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    async fn es256k_verify_fixture_document(
        document: DidDocument,
        algorithm: &str,
        kid: Option<&str>,
    ) -> Result<AtProtoClaims, AuthError> {
        let middleware = AuthMiddleware::with_config(300, 100, 60);
        // Cache under the requested issuer, just as a resolver would. The
        // wrong-document-id case must be denied by production JWT verification.
        middleware
            .did_cache
            .insert(
                ES256K_FIXTURE_ISSUER.into(),
                CachedDidDoc::new(document, Utc::now()),
            )
            .await;
        middleware
            .verify_jwt_for_audience(
                &es256k_fixture_token(algorithm, kid),
                Some(ES256K_FIXTURE_AUDIENCE),
            )
            .await
    }

    #[tokio::test]
    async fn es256k_legacy_multikey_and_jwk_verify_signed_service_jwts() {
        let legacy = es256k_fixture_document();
        let mut modern = legacy.clone();
        modern.verification_method[0].key_type = "Multikey".into();
        let compressed = es256k_fixture_key().verifying_key().to_encoded_point(true);
        let mut multikey = vec![0xe7, 0x01];
        multikey.extend_from_slice(compressed.as_bytes());
        modern.verification_method[0].public_key_multibase =
            Some(multibase::encode(multibase::Base::Base58Btc, multikey));
        let mut jwk = legacy.clone();
        let point = es256k_fixture_key().verifying_key().to_encoded_point(false);
        jwk.verification_method[0].key_type = "JsonWebKey2020".into();
        jwk.verification_method[0].public_key_multibase = None;
        jwk.verification_method[0].public_key_jwk = Some(PublicKeyJwk {
            kty: "EC".into(),
            crv: "secp256k1".into(),
            x: URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            y: Some(URL_SAFE_NO_PAD.encode(point.y().unwrap())),
        });
        for document in [legacy, modern, jwk] {
            for kid in [None, Some("#atproto")] {
                let verified = es256k_verify_fixture_document(document.clone(), "ES256K", kid)
                    .await
                    .expect("declared secp256k1 encoding verifies its real signature");
                assert_eq!(verified.iss, ES256K_FIXTURE_ISSUER);
                assert_eq!(verified.aud, ES256K_FIXTURE_AUDIENCE);
            }
        }
    }

    #[tokio::test]
    async fn service_auth_accepts_absolute_and_bare_atproto_kid_and_rejects_foreign_did_kid() {
        let document = es256k_fixture_document();
        let absolute_kid = format!("{ES256K_FIXTURE_ISSUER}#atproto");
        for kid in ["atproto", absolute_kid.as_str()] {
            let verified = es256k_verify_fixture_document(document.clone(), "ES256K", Some(kid))
                .await
                .expect("issuer atproto kid form should verify");
            assert_eq!(verified.iss, ES256K_FIXTURE_ISSUER);
            assert_eq!(verified.aud, ES256K_FIXTURE_AUDIENCE);
        }
        assert!(matches!(
            es256k_verify_fixture_document(document, "ES256K", Some("did:plc:other#atproto")).await,
            Err(AuthError::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn es256k_rejects_mislabeled_malformed_and_wrong_curve_keys() {
        let original = es256k_fixture_document();
        let point = es256k_fixture_key().verifying_key().to_encoded_point(false);
        let compressed = es256k_fixture_key().verifying_key().to_encoded_point(true);
        let p256_point = p256::ecdsa::SigningKey::from_slice(&[9_u8; 32])
            .unwrap()
            .verifying_key()
            .to_sec1_point(false);
        let mut cases: Vec<(&str, DidDocument)> = Vec::new();
        for kind in [
            "Multikey",
            "EcdsaSecp256r1VerificationKey2019",
            "JsonWebKey2020",
            "OtherKey",
        ] {
            let mut doc = original.clone();
            doc.verification_method[0].key_type = kind.into();
            cases.push((kind, doc));
        }
        let mut prefixed = vec![0xe7, 0x01];
        prefixed.extend_from_slice(point.as_bytes());
        let mut mislabeled_multikey = original.clone();
        mislabeled_multikey.verification_method[0].key_type = "OtherKey".into();
        mislabeled_multikey.verification_method[0].public_key_multibase =
            Some(multibase::encode(multibase::Base::Base58Btc, &prefixed));
        cases.push((
            "unrecognized type with valid multicodec",
            mislabeled_multikey,
        ));
        for (label, bytes) in [
            ("compressed legacy", compressed.as_bytes().to_vec()),
            ("multicodec in legacy", prefixed),
            ("short SEC1", point.as_bytes()[..64].to_vec()),
            ("long SEC1", [point.as_bytes(), &[0]].concat()),
            ("non-point", vec![0x04; 65]),
            ("wrong curve", p256_point.as_bytes().to_vec()),
            ("point at infinity", vec![0]),
        ] {
            let mut doc = original.clone();
            doc.verification_method[0].public_key_multibase =
                Some(multibase::encode(multibase::Base::Base58Btc, bytes));
            cases.push((label, doc));
        }
        let mut wrong_base = original.clone();
        wrong_base.verification_method[0].public_key_multibase =
            Some(multibase::encode(multibase::Base::Base64, point.as_bytes()));
        cases.push(("legacy non-base58btc", wrong_base));
        for (label, doc) in cases {
            assert!(
                es256k_verify_fixture_document(doc, "ES256K", None)
                    .await
                    .is_err(),
                "accepted invalid key: {label}"
            );
        }
        for algorithm in ["ES256", "HS256", "none"] {
            assert!(
                es256k_verify_fixture_document(original.clone(), algorithm, None)
                    .await
                    .is_err(),
                "accepted wrong algorithm: {algorithm}"
            );
        }
    }

    #[tokio::test]
    async fn es256k_legacy_rejects_bad_signatures_and_wrong_audiences() {
        let middleware = AuthMiddleware::with_config(300, 100, 60);
        middleware
            .cache_did_document(es256k_fixture_document())
            .await;
        let token = es256k_fixture_token("ES256K", None);
        assert!(middleware
            .verify_jwt_for_audience(&token, Some("did:web:other.example"))
            .await
            .is_err());
        let (message, encoded_signature) = token.rsplit_once('.').unwrap();
        let mut signature = URL_SAFE_NO_PAD.decode(encoded_signature).unwrap();
        signature[10] ^= 1;
        let tampered = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
        assert!(matches!(
            middleware
                .verify_jwt_for_audience(&tampered, Some(ES256K_FIXTURE_AUDIENCE))
                .await,
            Err(AuthError::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn es256k_rejects_foreign_document_controller_and_method_identity() {
        for field in ["document", "controller", "foreign method", "wrong fragment"] {
            let mut document = es256k_fixture_document();
            match field {
                "document" => document.id = "did:plc:other".into(),
                "controller" => document.verification_method[0].controller = "did:plc:other".into(),
                "foreign method" => {
                    document.verification_method[0].id = "did:plc:other#atproto".into()
                }
                _ => document.verification_method[0].id = "#atproto_kem".into(),
            }
            assert!(
                es256k_verify_fixture_document(document, "ES256K", None)
                    .await
                    .is_err(),
                "accepted foreign identity: {field}"
            );
        }
        for kid in ["did:plc:other#atproto", "#atproto_kem"] {
            assert!(
                es256k_verify_fixture_document(es256k_fixture_document(), "ES256K", Some(kid))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn es256k_jwk_coordinates_curve_and_encoding_are_unambiguous() {
        let point = es256k_fixture_key().verifying_key().to_encoded_point(false);
        let mut original = es256k_fixture_document();
        original.verification_method[0].key_type = "JsonWebKey2020".into();
        original.verification_method[0].public_key_multibase = None;
        original.verification_method[0].public_key_jwk = Some(PublicKeyJwk {
            kty: "EC".into(),
            crv: "secp256k1".into(),
            x: URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            y: Some(URL_SAFE_NO_PAD.encode(point.y().unwrap())),
        });
        for field in ["coordinate split", "curve", "kty", "type", "ambiguous"] {
            let mut document = original.clone();
            let method = &mut document.verification_method[0];
            let jwk = method.public_key_jwk.as_mut().unwrap();
            match field {
                "coordinate split" => {
                    // Same concatenated SEC1 bytes, but invalid 31/33-byte JWK
                    // coordinates. Length must be checked before concatenation.
                    jwk.x = URL_SAFE_NO_PAD.encode(&point.as_bytes()[1..32]);
                    jwk.y = Some(URL_SAFE_NO_PAD.encode(&point.as_bytes()[32..]));
                }
                "curve" => jwk.crv = "P-256".into(),
                "kty" => jwk.kty = "RSA".into(),
                "type" => method.key_type = "Multikey".into(),
                _ => {
                    method.public_key_multibase = es256k_fixture_document().verification_method[0]
                        .public_key_multibase
                        .clone()
                }
            }
            assert!(
                es256k_verify_fixture_document(document, "ES256K", None)
                    .await
                    .is_err(),
                "accepted invalid JWK: {field}"
            );
        }
    }

    #[test]
    fn es256k_official_legacy_vector_and_actual_plc_public_key_decode() {
        // Independent public example from https://atproto.com/specs/did,
        // plus the unchanged public #atproto key captured from the local PLC.
        let mut vm = es256k_fixture_document().verification_method.remove(0);
        vm.public_key_multibase = Some("zQYEBzXeuTM9UR3rfvNag6L3RNAs5pQZyYPsomTsgQhsxLdEgCrPTLgFna8yqCnxPpNT7DBk6Ym3dgPKNu86vt9GR".into());
        let legacy = k256::ecdsa::VerifyingKey::from_sec1_bytes(
            &AuthMiddleware::extract_secp256k1_key(&vm).unwrap(),
        )
        .unwrap();
        let modern_bytes = AuthMiddleware::decode_multikey_secp256k1(
            "zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF",
        )
        .unwrap();
        let modern = k256::ecdsa::VerifyingKey::from_sec1_bytes(&modern_bytes).unwrap();
        assert_eq!(legacy, modern);
        vm.public_key_multibase = Some("zNVCaBSJF2qk9ZcQ9kMSoXHDx8AiuuwpPuuSNEoewTZXkw67X7FLn32TXAxFWxZW7cBSu6j7R4XWnobjd3wsDkqUk".into());
        k256::ecdsa::VerifyingKey::from_sec1_bytes(
            &AuthMiddleware::extract_secp256k1_key(&vm).unwrap(),
        )
        .unwrap();
    }

    const ES256_FIXTURE_ISSUER: &str = "did:plc:es256legacyfixture222222";
    const ES256_FIXTURE_AUDIENCE: &str = "did:web:mls.example.com#atproto_mls";

    fn es256_fixture_key() -> p256::ecdsa::SigningKey {
        let mut scalar = [0_u8; 32];
        scalar[31] = 7;
        p256::ecdsa::SigningKey::from_slice(&scalar).unwrap()
    }

    fn es256_fixture_document() -> DidDocument {
        let point = es256_fixture_key().verifying_key().to_sec1_point(false);
        DidDocument {
            id: ES256_FIXTURE_ISSUER.into(),
            verification_method: vec![VerificationMethod {
                id: "#atproto".into(),
                key_type: "EcdsaSecp256r1VerificationKey2019".into(),
                controller: ES256_FIXTURE_ISSUER.into(),
                public_key_multibase: Some(multibase::encode(
                    multibase::Base::Base58Btc,
                    point.as_bytes(),
                )),
                public_key_jwk: None,
            }],
            service: None,
        }
    }

    fn es256_fixture_token(algorithm: &str, kid: Option<&str>) -> String {
        use p256::ecdsa::{signature::Signer, Signature};
        let mut header = json!({"alg": algorithm, "typ": "JWT"});
        if let Some(kid) = kid {
            header["kid"] = json!(kid);
        }
        let now = Utc::now().timestamp();
        let claims = json!({
            "iss": ES256_FIXTURE_ISSUER,
            "aud": ES256_FIXTURE_AUDIENCE,
            "iat": now,
            "exp": now + 60,
            "lxm": "blue.catbird.partridge.getSpaceMembership",
            "jti": uuid::Uuid::new_v4().to_string(),
        });
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
        );
        let signature: Signature = es256_fixture_key().sign(message.as_bytes());
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    async fn es256_verify_fixture_document(
        document: DidDocument,
        algorithm: &str,
        kid: Option<&str>,
    ) -> Result<AtProtoClaims, AuthError> {
        let middleware = AuthMiddleware::with_config(300, 100, 60);
        // Cache under the requested issuer, just as a resolver would. The
        // wrong-document-id case must be denied by production JWT verification.
        middleware
            .did_cache
            .insert(
                ES256_FIXTURE_ISSUER.into(),
                CachedDidDoc::new(document, Utc::now()),
            )
            .await;
        middleware
            .verify_jwt_for_audience(
                &es256_fixture_token(algorithm, kid),
                Some(ES256_FIXTURE_AUDIENCE),
            )
            .await
    }

    #[tokio::test]
    async fn es256_legacy_multikey_and_jwk_verify_signed_service_jwts() {
        let legacy = es256_fixture_document();
        let mut modern = legacy.clone();
        modern.verification_method[0].key_type = "Multikey".into();
        let compressed = es256_fixture_key().verifying_key().to_sec1_point(true);
        let mut multikey = vec![0x80, 0x24];
        multikey.extend_from_slice(compressed.as_bytes());
        modern.verification_method[0].public_key_multibase =
            Some(multibase::encode(multibase::Base::Base58Btc, multikey));
        let mut jwk = legacy.clone();
        let point = es256_fixture_key().verifying_key().to_sec1_point(false);
        jwk.verification_method[0].key_type = "JsonWebKey2020".into();
        jwk.verification_method[0].public_key_multibase = None;
        jwk.verification_method[0].public_key_jwk = Some(PublicKeyJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            y: Some(URL_SAFE_NO_PAD.encode(point.y().unwrap())),
        });
        let mut documents = vec![legacy, modern, jwk];
        for mut document in documents.clone() {
            document.verification_method[0].id = format!("{ES256_FIXTURE_ISSUER}#atproto");
            documents.push(document);
        }
        for document in documents {
            for kid in [None, Some("#atproto")] {
                let verified = es256_verify_fixture_document(document.clone(), "ES256", kid)
                    .await
                    .expect("declared P-256 encoding verifies its real signature");
                assert_eq!(verified.iss, ES256_FIXTURE_ISSUER);
                assert_eq!(verified.aud, ES256_FIXTURE_AUDIENCE);
            }
        }
    }

    #[tokio::test]
    async fn es256_rejects_mislabeled_malformed_and_wrong_curve_keys() {
        let original = es256_fixture_document();
        let point = es256_fixture_key().verifying_key().to_sec1_point(false);
        let compressed = es256_fixture_key().verifying_key().to_sec1_point(true);
        let k256_point = k256::ecdsa::SigningKey::from_slice(&[9_u8; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(false);
        let mut cases: Vec<(&str, DidDocument)> = Vec::new();
        for kind in [
            "Multikey",
            "EcdsaSecp256k1VerificationKey2019",
            "JsonWebKey2020",
            "OtherKey",
        ] {
            let mut doc = original.clone();
            doc.verification_method[0].key_type = kind.into();
            cases.push((kind, doc));
        }
        let mut prefixed = vec![0x80, 0x24];
        prefixed.extend_from_slice(point.as_bytes());
        let mut mislabeled_multikey = original.clone();
        mislabeled_multikey.verification_method[0].key_type = "OtherKey".into();
        let mut valid_modern = vec![0x80, 0x24];
        valid_modern.extend_from_slice(compressed.as_bytes());
        mislabeled_multikey.verification_method[0].public_key_multibase =
            Some(multibase::encode(multibase::Base::Base58Btc, &valid_modern));
        cases.push((
            "unrecognized type with valid multicodec",
            mislabeled_multikey,
        ));
        for (label, bytes) in [
            (
                "wrong modern codec",
                [vec![0xe7, 0x01], compressed.as_bytes().to_vec()].concat(),
            ),
            ("modern uncompressed point", prefixed.clone()),
            ("short modern key", valid_modern[..34].to_vec()),
            ("long modern key", [valid_modern.clone(), vec![0]].concat()),
            (
                "invalid modern point",
                [vec![0x80, 0x24], vec![0x04; 33]].concat(),
            ),
        ] {
            let mut doc = original.clone();
            doc.verification_method[0].key_type = "Multikey".into();
            doc.verification_method[0].public_key_multibase =
                Some(multibase::encode(multibase::Base::Base58Btc, bytes));
            cases.push((label, doc));
        }
        for (label, bytes) in [
            ("compressed legacy", compressed.as_bytes().to_vec()),
            ("multicodec in legacy", prefixed),
            ("short SEC1", point.as_bytes()[..64].to_vec()),
            ("long SEC1", [point.as_bytes(), &[0]].concat()),
            ("non-point", vec![0x04; 65]),
            ("wrong curve", k256_point.as_bytes().to_vec()),
            ("point at infinity", vec![0]),
        ] {
            let mut doc = original.clone();
            doc.verification_method[0].public_key_multibase =
                Some(multibase::encode(multibase::Base::Base58Btc, bytes));
            cases.push((label, doc));
        }
        let mut wrong_base = original.clone();
        wrong_base.verification_method[0].public_key_multibase =
            Some(multibase::encode(multibase::Base::Base64, point.as_bytes()));
        cases.push(("legacy non-base58btc", wrong_base));
        for (label, doc) in cases {
            assert!(
                es256_verify_fixture_document(doc, "ES256", None)
                    .await
                    .is_err(),
                "accepted invalid key: {label}"
            );
        }
        for algorithm in ["ES256K", "HS256", "none"] {
            assert!(
                es256_verify_fixture_document(original.clone(), algorithm, None)
                    .await
                    .is_err(),
                "accepted wrong algorithm: {algorithm}"
            );
        }
    }

    #[tokio::test]
    async fn es256_legacy_rejects_bad_signatures_and_wrong_audiences() {
        let middleware = AuthMiddleware::with_config(300, 100, 60);
        middleware
            .cache_did_document(es256_fixture_document())
            .await;
        let token = es256_fixture_token("ES256", None);
        assert!(middleware
            .verify_jwt_for_audience(&token, Some("did:web:other.example"))
            .await
            .is_err());
        let (message, encoded_signature) = token.rsplit_once('.').unwrap();
        let mut signature = URL_SAFE_NO_PAD.decode(encoded_signature).unwrap();
        signature[10] ^= 1;
        let tampered = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
        assert!(matches!(
            middleware
                .verify_jwt_for_audience(&tampered, Some(ES256_FIXTURE_AUDIENCE))
                .await,
            Err(AuthError::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn es256_rejects_foreign_document_controller_and_method_identity() {
        for field in ["document", "controller", "foreign method", "wrong fragment"] {
            let mut document = es256_fixture_document();
            match field {
                "document" => document.id = "did:plc:other".into(),
                "controller" => document.verification_method[0].controller = "did:plc:other".into(),
                "foreign method" => {
                    document.verification_method[0].id = "did:plc:other#atproto".into()
                }
                _ => document.verification_method[0].id = "#atproto_kem".into(),
            }
            assert!(
                es256_verify_fixture_document(document, "ES256", None)
                    .await
                    .is_err(),
                "accepted foreign identity: {field}"
            );
        }
        for kid in ["did:plc:other#atproto", "#atproto_kem"] {
            assert!(
                es256_verify_fixture_document(es256_fixture_document(), "ES256", Some(kid))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn es256_jwk_coordinates_curve_and_encoding_are_unambiguous() {
        let point = es256_fixture_key().verifying_key().to_sec1_point(false);
        let mut original = es256_fixture_document();
        original.verification_method[0].key_type = "JsonWebKey2020".into();
        original.verification_method[0].public_key_multibase = None;
        original.verification_method[0].public_key_jwk = Some(PublicKeyJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            y: Some(URL_SAFE_NO_PAD.encode(point.y().unwrap())),
        });
        for field in ["coordinate split", "curve", "kty", "type", "ambiguous"] {
            let mut document = original.clone();
            let method = &mut document.verification_method[0];
            let jwk = method.public_key_jwk.as_mut().unwrap();
            match field {
                "coordinate split" => {
                    // Same concatenated SEC1 bytes, but invalid 31/33-byte JWK
                    // coordinates. Length must be checked before concatenation.
                    jwk.x = URL_SAFE_NO_PAD.encode(&point.as_bytes()[1..32]);
                    jwk.y = Some(URL_SAFE_NO_PAD.encode(&point.as_bytes()[32..]));
                }
                "curve" => jwk.crv = "secp256k1".into(),
                "kty" => jwk.kty = "RSA".into(),
                "type" => method.key_type = "Multikey".into(),
                _ => {
                    method.public_key_multibase = es256_fixture_document().verification_method[0]
                        .public_key_multibase
                        .clone()
                }
            }
            assert!(
                es256_verify_fixture_document(document, "ES256", None)
                    .await
                    .is_err(),
                "accepted invalid JWK: {field}"
            );
        }
    }

    #[test]
    fn es256_actual_swan_plc_public_key_decodes_without_document_rewriting() {
        // Unmodified public #atproto key from the local Swan authority PLC
        // document. Its signature was independently verified by the smoke driver.
        let mut vm = es256_fixture_document().verification_method.remove(0);
        vm.public_key_multibase = Some("zMosNxEo2K51Fso2HtduLi7YrhMKZMbz8XfPBAw5aFfZDWrNaCtPdBBZdk8ZvsdnAHZbjA5DHnkBTUUiDaVA9u3sQ".into());
        let legacy = extract_p256_key_from_vm(&vm).expect("actual legacy P-256 point");
        let mut modern_bytes = vec![0x80, 0x24];
        modern_bytes.extend_from_slice(legacy.to_sec1_point(true).as_bytes());
        vm.key_type = "Multikey".into();
        vm.public_key_multibase = Some(multibase::encode(multibase::Base::Base58Btc, modern_bytes));
        assert_eq!(extract_p256_key_from_vm(&vm).unwrap(), legacy);

        // Shared extraction also feeds receipt verification: decoding alone
        // must not silently imply that a method belongs to a JWT issuer.
        vm.id = "did:plc:other#receipt".into();
        vm.controller = "did:plc:other".into();
        assert_eq!(extract_p256_key_from_vm(&vm).unwrap(), legacy);
    }

    #[test]
    fn direct_token_without_subject_uses_canonical_issuer() {
        let claims = claims("did:plc:alice#atproto", None);

        assert_eq!(
            resolve_authenticated_principal(&claims, None).unwrap(),
            "did:plc:alice"
        );
    }

    #[test]
    fn direct_token_accepts_canonically_equal_subject() {
        let claims = claims("did:plc:alice#atproto", Some("did:plc:alice#device"));

        assert_eq!(
            resolve_authenticated_principal(&claims, None).unwrap(),
            "did:plc:alice"
        );
    }

    #[test]
    fn untrusted_issuer_cannot_impersonate_victim_or_admin() {
        for subject in ["did:plc:victim", "did:web:admin.catbird.blue"] {
            let claims = claims("did:plc:attacker", Some(subject));

            assert!(matches!(
                resolve_authenticated_principal(&claims, None),
                Err(AuthError::InvalidToken(_))
            ));
        }
    }

    #[test]
    fn configured_nest_gateway_can_delegate_subject() {
        let claims = claims(
            "did:web:api.catbird.blue#atproto",
            Some("did:plc:alice#device"),
        );

        assert_eq!(
            resolve_authenticated_principal(
                &claims,
                Some("did:web:other.example, did:web:api.catbird.blue"),
            )
            .unwrap(),
            "did:plc:alice"
        );
    }

    #[test]
    fn delegated_subjects_have_independent_endpoint_rate_limits() {
        let limiter = crate::middleware::rate_limit::DidRateLimiter::new();
        let endpoint = "/xrpc/blue.catbird.chat.replenishKeyPackages";
        let trusted_gateway = Some("did:web:api.catbird.blue");
        let alice = claims("did:web:api.catbird.blue", Some("did:plc:alice"));
        let bob = claims("did:web:api.catbird.blue", Some("did:plc:bob"));

        let mut alice_exhausted = false;
        for _ in 0..1_000 {
            match resolve_and_check_endpoint_rate_limit(&limiter, &alice, trusted_gateway, endpoint)
            {
                Ok(principal) => assert_eq!(principal, "did:plc:alice"),
                Err(AuthError::RateLimitExceeded { .. }) => {
                    alice_exhausted = true;
                    break;
                }
                Err(error) => panic!("unexpected Alice error: {error}"),
            }
        }
        assert!(
            alice_exhausted,
            "Alice must exhaust her own endpoint bucket"
        );

        assert_eq!(
            resolve_and_check_endpoint_rate_limit(&limiter, &bob, trusted_gateway, endpoint,)
                .expect("Bob has an independent endpoint bucket"),
            "did:plc:bob"
        );
    }

    #[test]
    fn missing_empty_or_malformed_allowlist_fails_closed_for_delegation() {
        let claims = claims("did:web:api.catbird.blue", Some("did:plc:alice"));

        for allowlist in [None, Some(""), Some(" , "), Some("api.catbird.blue")] {
            assert!(matches!(
                resolve_authenticated_principal(&claims, allowlist),
                Err(AuthError::InvalidToken(_))
            ));
        }
    }

    #[test]
    fn malformed_entries_do_not_make_an_issuer_trusted() {
        let claims = claims("did:web:api.catbird.blue", Some("did:plc:alice"));

        for allowlist in [
            "not-a-did, did:web:api.catbird.blue.example",
            "not-a-did, did:web:api.catbird.blue",
        ] {
            assert!(matches!(
                resolve_authenticated_principal(&claims, Some(allowlist)),
                Err(AuthError::InvalidToken(_))
            ));
        }
    }

    fn atproto_method_doc() -> DidDocument {
        DidDocument {
            id: "did:plc:alice".into(),
            verification_method: vec![VerificationMethod {
                id: "did:plc:alice#atproto".into(),
                key_type: "Multikey".into(),
                controller: "did:plc:alice".into(),
                public_key_multibase: Some("zInvalidButSelectionDoesNotDecode".into()),
                public_key_jwk: None,
            }],
            service: None,
        }
    }

    #[test]
    fn service_auth_kid_is_exactly_the_issuer_atproto_method() {
        let doc = atproto_method_doc();
        assert!(select_verification_method(&doc, Some("#atproto")).is_ok());
        assert!(select_verification_method(&doc, Some("did:plc:alice#atproto")).is_ok());

        for wrong in [
            "did:plc:mallory#atproto",
            "attacker#atproto",
            "did:plc:alice#other",
        ] {
            assert!(matches!(
                select_verification_method(&doc, Some(wrong)),
                Err(AuthError::InvalidToken(_))
            ));
        }
    }

    #[test]
    fn service_auth_without_kid_never_falls_back_to_another_method() {
        let mut doc = atproto_method_doc();
        doc.verification_method[0].id = "did:plc:alice#recovery".into();
        assert!(matches!(
            select_verification_method(&doc, None),
            Err(AuthError::MissingVerificationMethod)
        ));
    }

    fn standard_claims(now: i64) -> AtProtoClaims {
        AtProtoClaims {
            iss: "did:plc:alice".into(),
            aud: MLS_APPVIEW_SERVICE_REF.into(),
            exp: now + 60,
            iat: Some(now),
            sub: None,
            lxm: Some("blue.catbird.chat.getOwnDevices".into()),
            jti: Some("one-use-jti".into()),
        }
    }

    #[test]
    fn standard_service_claim_profile_is_exact() {
        let _guard = super::federation_fixture_tests::TEST_ENV_LOCK.blocking_lock();
        let _cleanup = super::federation_fixture_tests::EnvVarCleanup::new(&["SERVICE_DID"]);
        std::env::remove_var("SERVICE_DID");
        let now = 2_000_000_000;
        let endpoint = "blue.catbird.chat.getOwnDevices";
        let valid = standard_claims(now);
        assert_eq!(
            validate_mls_service_claims(&valid, endpoint, now).unwrap(),
            ("did:plc:alice", now)
        );

        let mut legacy_bare_aud = valid.clone();
        legacy_bare_aud.aud = "did:web:chat.catbird.blue".into();
        assert_eq!(
            validate_mls_service_claims(&legacy_bare_aud, endpoint, now).unwrap(),
            ("did:plc:alice", now)
        );

        let mut wrong_aud = valid.clone();
        wrong_aud.aud = "did:web:other.example#atproto_mls".into();
        assert!(matches!(
            validate_mls_service_claims(&wrong_aud, endpoint, now),
            Err(AuthError::InvalidToken(_))
        ));

        let mut wrong_lxm = valid.clone();
        wrong_lxm.lxm = Some("blue.catbird.chat.getDevices".into());
        assert!(matches!(
            validate_mls_service_claims(&wrong_lxm, endpoint, now),
            Err(AuthError::LxmMismatch)
        ));

        let mut delegated = valid.clone();
        delegated.sub = Some("did:plc:bob".into());
        assert!(matches!(
            validate_mls_service_claims(&delegated, endpoint, now),
            Err(AuthError::InvalidToken(_))
        ));

        let mut bare_violation = valid.clone();
        bare_violation.iss = "did:plc:alice#device".into();
        assert!(matches!(
            validate_mls_service_claims(&bare_violation, endpoint, now),
            Err(AuthError::InvalidToken(_))
        ));

        let mut expired = valid.clone();
        expired.iat = Some(now - 61);
        expired.exp = now - 1;
        assert!(matches!(
            validate_mls_service_claims(&expired, endpoint, now),
            Err(AuthError::TokenExpired)
        ));

        let mut future = valid.clone();
        future.iat = Some(now + 61);
        future.exp = now + 120;
        assert!(matches!(
            validate_mls_service_claims(&future, endpoint, now),
            Err(AuthError::InvalidToken(_))
        ));

        let mut too_long = valid;
        too_long.exp = now + SERVICE_AUTH_MAX_LIFETIME_SECONDS + 1;
        assert!(matches!(
            validate_mls_service_claims(&too_long, endpoint, now),
            Err(AuthError::InvalidToken(_))
        ));
    }

    #[test]
    fn federated_s2s_principal_fits_the_service_auth_profile() {
        let principal = VerifiedServicePrincipal::for_federated_s2s(
            "did:plc:alice",
            "blue.catbird.chat.acceptConversation",
        );
        assert!(principal.exp() > principal.iat());
        assert!(principal.exp() - principal.iat() <= SERVICE_AUTH_MAX_LIFETIME_SECONDS);
    }

    #[test]
    fn service_claims_audience_allowlist_accepts_space_host_fragments_and_rejects_foreign() {
        let _guard = super::federation_fixture_tests::TEST_ENV_LOCK.blocking_lock();
        let _cleanup = super::federation_fixture_tests::EnvVarCleanup::new(&["SERVICE_DID"]);
        std::env::remove_var("SERVICE_DID");
        let now = 2_000_000_000;
        let endpoint = "com.atproto.space.notifyRepoUpdate";
        let authority = "did:web:space.example.test";
        let allowed = [
            format!("{authority}#atproto_pds"),
            format!("{authority}#atproto_mls"),
            format!("{authority}#atproto_space_host"),
            format!("{authority}#atproto_space"),
        ];
        let allowed_refs: Vec<&str> = allowed.iter().map(String::as_str).collect();

        let mut base = standard_claims(now);
        base.lxm = Some(endpoint.into());

        for accepted_aud in [
            format!("{authority}#atproto_pds"),
            format!("{authority}#atproto_mls"),
            format!("{authority}#atproto_space_host"),
            format!("{authority}#atproto_space"),
            authority.to_string(),
        ] {
            let mut claims = base.clone();
            claims.aud = accepted_aud.clone();
            assert_eq!(
                validate_mls_service_claims_with_audiences(&claims, endpoint, &allowed_refs, now)
                    .unwrap_or_else(|e| panic!("expected {accepted_aud} accepted, got {e:?}")),
                ("did:plc:alice", now)
            );
        }

        for rejected_aud in [
            "did:web:other.example#atproto_pds",
            "did:web:other.example#atproto_mls",
            "did:web:other.example",
            "did:web:space.example.test#bsky_appview",
            "did:web:space.example.test#atproto",
            "did:web:space.example.test#",
            "",
        ] {
            let mut claims = base.clone();
            claims.aud = rejected_aud.to_string();
            assert!(
                matches!(
                    validate_mls_service_claims_with_audiences(
                        &claims,
                        endpoint,
                        &allowed_refs,
                        now
                    ),
                    Err(AuthError::InvalidToken(_))
                ),
                "expected {rejected_aud:?} to be rejected"
            );
        }

        // Standard MLS AppView validation remains restricted to `#atproto_mls` / bare DID.
        let mut pds_aud_for_mls = standard_claims(now);
        pds_aud_for_mls.aud = "did:web:chat.catbird.blue#atproto_pds".into();
        assert!(matches!(
            validate_mls_service_claims(&pds_aud_for_mls, "blue.catbird.chat.getOwnDevices", now),
            Err(AuthError::InvalidToken(_))
        ));
    }
}

#[cfg(test)]
pub(crate) mod federation_fixture_tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::DecodePrivateKey;
    use tokio::sync::Mutex;

    /// Serializes every lib test that mutates process environment variables.
    pub(crate) static TEST_ENV_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

    pub(super) struct EnvVarCleanup(Vec<(&'static str, Option<std::ffi::OsString>)>);

    impl EnvVarCleanup {
        pub(super) fn new(keys: &[&'static str]) -> Self {
            Self(
                keys.iter()
                    .map(|&key| (key, std::env::var_os(key)))
                    .collect(),
            )
        }
    }

    impl Drop for EnvVarCleanup {
        fn drop(&mut self) {
            for (key, previous) in &self.0 {
                match previous {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[tokio::test]
    async fn test_offline_did_fixtures_loaded_and_verified() {
        let _guard = TEST_ENV_LOCK.lock().await;
        let _cleanup = EnvVarCleanup::new(&["APP_ENV", "TEST_DID_DOCUMENT_PATHS"]);

        let fixture_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("e2e-tests/fixtures");
        let ds1_did_path = fixture_dir.join("ds1-did.json");
        let ds2_did_path = fixture_dir.join("ds2-did.json");
        let ds1_key_path = fixture_dir.join("ds1-key.pem");
        let ds2_key_path = fixture_dir.join("ds2-key.pem");

        assert!(ds1_did_path.exists(), "ds1-did.json fixture exists");
        assert!(ds2_did_path.exists(), "ds2-did.json fixture exists");
        assert!(ds1_key_path.exists(), "ds1-key.pem fixture exists");
        assert!(ds2_key_path.exists(), "ds2-key.pem fixture exists");

        // Set environment for test fixture loading
        std::env::set_var("APP_ENV", "test");
        std::env::set_var(
            "TEST_DID_DOCUMENT_PATHS",
            format!("{},{}", ds1_did_path.display(), ds2_did_path.display()),
        );

        let loaded_count = load_test_did_fixtures_from_env()
            .await
            .expect("load test DID fixtures in test env");
        assert_eq!(loaded_count, 2, "must load exactly 2 DID documents");

        // Verify resolution from cache
        let doc1 = AUTH_MIDDLEWARE
            .resolve_did("did:web:ds1.catbird.blue")
            .await
            .expect("resolve ds1 did from cache");
        assert_eq!(doc1.id, "did:web:ds1.catbird.blue");
        let key1 = extract_p256_key(&doc1).expect("extract p256 key for ds1");

        let shared_middleware = shared_auth_middleware();
        let doc2 = shared_middleware
            .resolve_did("did:web:ds2.catbird.blue")
            .await
            .expect("resolve ds2 did from cache");
        assert_eq!(doc2.id, "did:web:ds2.catbird.blue");
        let key2 = extract_p256_key(&doc2).expect("extract p256 key for ds2");

        // Verify matching private keys
        let pem1 = std::fs::read_to_string(&ds1_key_path).expect("read ds1-key.pem");
        let sk1 = SigningKey::from_pkcs8_pem(&pem1).expect("parse ds1 pkcs8 pem");
        assert_eq!(*sk1.verifying_key(), key1);

        let pem2 = std::fs::read_to_string(&ds2_key_path).expect("read ds2-key.pem");
        let sk2 = SigningKey::from_pkcs8_pem(&pem2).expect("parse ds2 pkcs8 pem");
        assert_eq!(*sk2.verifying_key(), key2);

        // Test signing a request with DS1 key and verifying with AUTH_MIDDLEWARE
        let auth_client = crate::federation::ServiceAuthClient::from_es256_pem(
            "did:web:ds1.catbird.blue".to_string(),
            pem1.as_bytes(),
            Some("#atproto".to_string()),
        )
        .expect("create service auth client for ds1");

        let token = auth_client
            .sign_request("did:web:ds2.catbird.blue", "blue.catbird.mlsDS.healthCheck")
            .expect("sign request");

        // Verify the token using auth middleware
        let claims = AUTH_MIDDLEWARE
            .verify_jwt_for_audience(&token, Some("did:web:ds2.catbird.blue"))
            .await
            .expect("verify DS1 service JWT using cached DID doc");
        assert_eq!(claims.iss, "did:web:ds1.catbird.blue");
        assert_eq!(claims.aud, "did:web:ds2.catbird.blue");
        assert_eq!(
            claims.lxm.as_deref(),
            Some("blue.catbird.mlsDS.healthCheck")
        );
        assert!(claims.jti.is_some(), "service auth claims must include JTI");
        // Clean up env vars
        std::env::remove_var("TEST_DID_DOCUMENT_PATHS");
    }

    #[tokio::test]
    #[should_panic(expected = "Offline DID fixtures are forbidden outside test mode")]
    async fn test_offline_did_fixtures_aborts_outside_test_mode() {
        let _guard = TEST_ENV_LOCK.lock().await;
        let _cleanup = EnvVarCleanup::new(&["APP_ENV", "TEST_DID_DOCUMENT_PATHS"]);
        std::env::set_var("APP_ENV", "production");
        std::env::set_var("TEST_DID_DOCUMENT_PATHS", "/nonexistent/path.json");

        let res = load_test_did_fixtures_from_env().await;
        let _ = res;
    }

    #[tokio::test]
    async fn test_federation_config_loads_key_from_file_and_health_check_payload() {
        let _guard = TEST_ENV_LOCK.lock().await;
        let _cleanup = EnvVarCleanup::new(&[
            "APP_ENV",
            "SERVICE_DID",
            "FEDERATION_ENABLED",
            "FEDERATION_MODE",
            "SIGNING_KEY_FILE",
            "FEDERATION_CAPABILITIES",
        ]);

        let fixture_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("e2e-tests/fixtures");
        let ds1_key_path = fixture_dir.join("ds1-key.pem");

        std::env::set_var("APP_ENV", "test");
        std::env::set_var("SERVICE_DID", "did:web:ds1.catbird.blue");
        std::env::set_var("FEDERATION_ENABLED", "true");
        std::env::set_var("FEDERATION_MODE", "allowlist");
        std::env::set_var("SIGNING_KEY_FILE", ds1_key_path.to_str().unwrap());
        std::env::set_var("FEDERATION_CAPABILITIES", "baseline,reconciliation-v1");

        let fed_config = crate::federation::FederationConfig::from_env();
        assert!(fed_config.enabled);
        assert_eq!(fed_config.self_did, "did:web:ds1.catbird.blue");
        assert!(fed_config.signing_key_pem.is_some());

        let caps = crate::federation::local_federation_capabilities();
        assert!(caps.contains(&"baseline".to_string()));
        assert!(caps.contains(&"reconciliation-v1".to_string()));

        // Verify health check handler
        let res = crate::handlers::ds::health_check()
            .await
            .expect("health check ok");
        let value = res.0;
        assert_eq!(value["did"], "did:web:ds1.catbird.blue");
        assert_eq!(value["version"], "1.0.0");
        let res_caps: Vec<String> = serde_json::from_value(value["federationCapabilities"].clone())
            .expect("parse caps array");
        assert_eq!(
            res_caps,
            vec!["baseline".to_string(), "reconciliation-v1".to_string()]
        );

        std::env::remove_var("SIGNING_KEY_FILE");
        std::env::remove_var("FEDERATION_CAPABILITIES");
    }

    #[tokio::test]
    #[should_panic(expected = "could not be read")]
    async fn test_unreadable_signing_key_file_panics_in_every_environment() {
        let _guard = TEST_ENV_LOCK.lock().await;
        let _cleanup = EnvVarCleanup::new(&["SERVICE_DID", "SIGNING_KEY_FILE"]);
        std::env::set_var("SERVICE_DID", "did:web:ds1.catbird.blue");
        std::env::set_var("SIGNING_KEY_FILE", "/nonexistent/path/to/signing_key.pem");
        let res = crate::federation::FederationConfig::from_env();
        let _ = res;
    }

    #[test]
    fn mf02_ip_is_disallowed_blocks_ipv4_mapped_ipv6_cgnat_benchmark_and_broadcast() {
        for blocked in [
            "0.0.0.0",
            "0.0.0.1",
            "0.255.255.255",
            "::ffff:0.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:240.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
            "254.255.255.254",
            "255.255.255.255",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:7f00:1::1",
        ] {
            let ip: std::net::IpAddr = blocked.parse().unwrap();
            assert!(
                ip_is_disallowed(&ip),
                "expected {blocked} to be disallowed for outbound DID SSRF guard"
            );
        }

        for allowed in [
            "::ffff:8.8.8.8",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "2606:4700:4700::1111",
        ] {
            let ip: std::net::IpAddr = allowed.parse().unwrap();
            assert!(
                !ip_is_disallowed(&ip),
                "expected public IP {allowed} to remain allowed"
            );
        }
    }

    #[test]
    fn nonce_retention_covers_entire_validity_window_and_startup_guard_rejects_short_ttl() {
        let now = 1_800_000_000;
        assert_eq!(nonce_retention_seconds(120, now + 360, now), 361);
        assert_eq!(nonce_retention_seconds(0, now, now), 1);
        assert_eq!(nonce_retention_seconds(600, now + 60, now), 600);

        assert!(validate_jti_ttl_startup(None).is_ok());
        assert!(validate_jti_ttl_startup(Some("360")).is_ok());
        assert!(validate_jti_ttl_startup(Some("600")).is_ok());
        assert!(validate_jti_ttl_startup(Some("120")).is_err());
        assert!(validate_jti_ttl_startup(Some("359")).is_err());
        assert!(validate_jti_ttl_startup(Some("0")).is_err());
        assert!(validate_jti_ttl_startup(Some("not-an-int")).is_err());
    }

    #[tokio::test]
    async fn mf02_did_plc_and_did_web_reject_malformed_identifiers_before_network() {
        let middleware = AuthMiddleware::with_config(300, 100, 60);
        for bad_plc in [
            "did:plc:../admin",
            "did:plc:short",
            "did:plc:UPPERCASE234567890123456",
            "did:plc:0189invalidbase32chars00",
            "did:plc:abcdefghijklmnopqrstuvwx/extra",
        ] {
            let err = middleware
                .resolve_plc_did(bad_plc)
                .await
                .expect_err("malformed did:plc must fail closed before network");
            assert!(
                matches!(err, AuthError::InvalidDid(_)),
                "expected InvalidDid for {bad_plc}, got {err:?}"
            );
        }

        for bad_web in [
            "did:web:user%40evil.com",
            "did:web:evil.com%2F..%2Fadmin",
            "did:web:evil.com:..:secret",
            "did:web:evil.com%3Fquery",
        ] {
            let err = middleware
                .resolve_web_did(bad_web)
                .await
                .expect_err("malformed did:web must fail closed before network");
            assert!(
                matches!(err, AuthError::InvalidDid(_)),
                "expected InvalidDid for {bad_web}, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn mf03_jwt_enforces_max_lifetime_iat_bounds_and_360s_jti_ttl() {
        use k256::ecdsa::{signature::Signer, Signature};

        assert_eq!(
            AuthEnforcementPolicy::strict_for_test().jti_ttl_seconds,
            360
        );

        let issuer = "did:plc:es256kmffixture222222222";
        let mut scalar = [0_u8; 32];
        scalar[31] = 7;
        let signing_key = k256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
        let point = signing_key.verifying_key().to_encoded_point(false);
        let doc = DidDocument {
            id: issuer.into(),
            verification_method: vec![VerificationMethod {
                id: "#atproto".into(),
                key_type: "EcdsaSecp256k1VerificationKey2019".into(),
                controller: issuer.into(),
                public_key_multibase: Some(multibase::encode(
                    multibase::Base::Base58Btc,
                    point.as_bytes(),
                )),
                public_key_jwk: None,
            }],
            service: None,
        };

        let middleware = AuthMiddleware::with_config(300, 100, 60)
            .with_test_service_did("did:web:mls.example.com");
        middleware
            .did_cache
            .insert(issuer.to_string(), CachedDidDoc::new(doc, Utc::now()))
            .await;

        let sign_claims = |claims_val: serde_json::Value| -> String {
            let header = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({"alg": "ES256K", "typ": "JWT", "kid": "#atproto"}))
                    .unwrap(),
            );
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims_val).unwrap());
            let signing_input = format!("{header}.{payload}");
            let sig: Signature = signing_key.sign(signing_input.as_bytes());
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        };

        let now = Utc::now().timestamp();

        // 1. Excessive lifetime (exp - now > 300s) rejected.
        let long_lived = sign_claims(json!({
            "iss": issuer,
            "aud": "did:web:mls.example.com",
            "iat": now,
            "exp": now + 301,
            "jti": "jti-long"
        }));
        assert!(matches!(
            middleware.verify_jwt(&long_lived).await,
            Err(AuthError::InvalidToken(_))
        ));

        // 2. Future iat (> now + 60s) rejected.
        let future_iat = sign_claims(json!({
            "iss": issuer,
            "aud": "did:web:mls.example.com",
            "iat": now + 61,
            "exp": now + 120,
            "jti": "jti-future-iat"
        }));
        assert!(matches!(
            middleware.verify_jwt(&future_iat).await,
            Err(AuthError::InvalidToken(_))
        ));

        // 3. exp < iat rejected.
        let inverted_bounds = sign_claims(json!({
            "iss": issuer,
            "aud": "did:web:mls.example.com",
            "iat": now + 30,
            "exp": now + 10,
            "jti": "jti-inverted"
        }));
        assert!(matches!(
            middleware.verify_jwt(&inverted_bounds).await,
            Err(AuthError::InvalidToken(_))
        ));

        // 4. Valid bounded JWT (exp - now <= 300, valid iat) succeeds.
        let valid_bounded = sign_claims(json!({
            "iss": issuer,
            "aud": "did:web:mls.example.com",
            "iat": now,
            "exp": now + 300,
            "jti": "jti-ok"
        }));
        let verified = middleware
            .verify_jwt(&valid_bounded)
            .await
            .expect("valid bounded JWT must verify");
        assert_eq!(verified.iss, issuer);
    }

    #[tokio::test]
    async fn auth_middleware_reuses_pooled_pinned_client_for_same_host_and_addrs() {
        let middleware = AuthMiddleware::with_config(60, 100, 60);
        let host = "auth-pool-reuse-test.example";
        let addr_a: std::net::SocketAddr = "93.184.216.51:443".parse().unwrap();
        let addr_b: std::net::SocketAddr = "93.184.216.52:443".parse().unwrap();

        let pool = crate::net::ssrf::shared_pinned_http_client_pool();
        let before = pool.build_count_for_host(host);

        let _ = middleware
            .build_pinned_did_http_client(host, &[addr_b, addr_a])
            .await
            .expect("first pinned DID client");
        let _ = middleware
            .build_pinned_did_http_client(&host.to_uppercase(), &[addr_a, addr_b, addr_a])
            .await
            .expect("second pinned DID client");

        let after = pool.build_count_for_host(host);
        assert_eq!(
            after - before,
            1,
            "repeated AuthMiddleware pinned client lookups for the same canonical host/addrs must reuse one pooled client"
        );
    }

    #[cfg(feature = "sim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_middleware_coalesces_concurrent_did_misses_and_reuses_pooled_client() {
        use crate::sim_hooks::{scope_sim_ds, SimDsHooks};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let host = "auth-singleflight-test.example";
        let did = format!("did:web:{host}");
        let doc = DidDocument {
            id: did.clone(),
            verification_method: Vec::new(),
            service: Some(vec![Service {
                id: "#atproto_pds".to_string(),
                service_type: "AtprotoPersonalDataServer".to_string(),
                service_endpoint: format!("https://{host}"),
            }]),
        };
        let body = serde_json::to_vec(&doc).expect("serialize DID document");
        let http_calls = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:sim-auth-singleflight.test".into(),
            self_endpoint: "https://sim-auth-singleflight.test".into(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: {
                let http_calls = Arc::clone(&http_calls);
                Arc::new(move |_| {
                    http_calls.fetch_add(1, Ordering::SeqCst);
                    let body = body.clone();
                    Box::pin(async move {
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(body)
                            .map_err(|e| e.to_string())
                    })
                })
            },
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.61".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let middleware = Arc::new(AuthMiddleware::with_config(60, 100, 60));
        let pool = crate::net::ssrf::shared_pinned_http_client_pool();
        let builds_before = pool.build_count_for_host(host);

        scope_sim_ds(hooks.clone(), async {
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let mw = Arc::clone(&middleware);
                let did = did.clone();
                let hooks = Arc::clone(&hooks);
                tasks.push(tokio::spawn(async move {
                    scope_sim_ds(hooks, async move { mw.resolve_did(&did).await }).await
                }));
            }
            for task in tasks {
                let resolved = task.await.expect("join").expect("resolve DID");
                assert_eq!(resolved.id, did);
            }
            assert_eq!(
                http_calls.load(Ordering::SeqCst),
                1,
                "concurrent cache misses for one DID must coalesce into one upstream HTTP request"
            );

            // Force a second production miss after invalidation; HTTP call increments to 2
            // while the pinned reqwest::Client for (host, addrs) is reused without rebuilding.
            middleware.did_cache.invalidate(&did).await;
            let resolved_again = middleware.resolve_did(&did).await.expect("re-resolve DID");
            assert_eq!(resolved_again.id, did);
            assert_eq!(http_calls.load(Ordering::SeqCst), 2);
        })
        .await;

        assert_eq!(
            pool.build_count_for_host(host) - builds_before,
            1,
            "repeated production DID misses to the same (host, addrs) must reuse one pooled client"
        );
    }

    #[cfg(feature = "sim")]
    #[tokio::test]
    async fn auth_middleware_does_not_cache_failed_did_lookups() {
        use crate::sim_hooks::{scope_sim_ds, SimDsHooks};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let host = "auth-error-nocache-test.example";
        let did = format!("did:web:{host}");
        let doc = DidDocument {
            id: did.clone(),
            verification_method: Vec::new(),
            service: None,
        };
        let ok_body = serde_json::to_vec(&doc).expect("serialize DID document");
        let calls = Arc::new(AtomicUsize::new(0));
        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:sim-auth-error.test".into(),
            self_endpoint: "https://sim-auth-error.test".into(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: {
                let calls = Arc::clone(&calls);
                Arc::new(move |_| {
                    let attempt = calls.fetch_add(1, Ordering::SeqCst);
                    let ok_body = ok_body.clone();
                    Box::pin(async move {
                        if attempt == 0 {
                            http::Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(b"upstream down".to_vec())
                                .map_err(|e| e.to_string())
                        } else {
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .body(ok_body)
                                .map_err(|e| e.to_string())
                        }
                    })
                })
            },
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.62".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let middleware = AuthMiddleware::with_config(60, 100, 60);
        scope_sim_ds(hooks, async {
            let err = middleware
                .resolve_did(&did)
                .await
                .expect_err("first lookup must fail on 503");
            assert!(matches!(err, AuthError::DidResolutionUnavailable(_)));
            assert!(middleware.did_cache.get(&did).await.is_none());

            let resolved = middleware
                .resolve_did(&did)
                .await
                .expect("subsequent lookup must retry and succeed");
            assert_eq!(resolved.id, did);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        })
        .await;
    }

    #[cfg(feature = "sim")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn auth_middleware_singleflight_recovers_when_leader_or_follower_is_cancelled() {
        use crate::sim_hooks::{scope_sim_ds, SimDsHooks};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let host = "auth-singleflight-cancel-test.example";
        let did = format!("did:web:{host}");
        let doc = DidDocument {
            id: did.clone(),
            verification_method: Vec::new(),
            service: None,
        };
        let body = serde_json::to_vec(&doc).expect("serialize DID document");
        let calls = Arc::new(AtomicUsize::new(0));
        let first_entered = Arc::new(Notify::new());
        let first_release = Arc::new(Notify::new());

        let hooks = Arc::new(SimDsHooks {
            service_did: "did:web:sim-auth-cancel.test".into(),
            self_endpoint: "https://sim-auth-cancel.test".into(),
            signing_key_pem: None,
            group_relay_hmac_secret: None,
            http_transport: {
                let calls = Arc::clone(&calls);
                let first_entered = Arc::clone(&first_entered);
                let first_release = Arc::clone(&first_release);
                let body = body.clone();
                Arc::new(move |_| {
                    let attempt = calls.fetch_add(1, Ordering::SeqCst);
                    let first_entered = Arc::clone(&first_entered);
                    let first_release = Arc::clone(&first_release);
                    let body = body.clone();
                    Box::pin(async move {
                        if attempt == 0 {
                            first_entered.notify_one();
                            first_release.notified().await;
                        }
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(body)
                            .map_err(|e| e.to_string())
                    })
                })
            },
            dns_resolver: Arc::new(|_| Ok(vec!["93.184.216.63".parse().unwrap()])),
            retain_application_ciphertext: false,
        });

        let middleware = Arc::new(AuthMiddleware::with_config(60, 100, 60));

        // 1. Leader cancelled mid-flight: coalesced follower must take over and populate cache.
        let leader = {
            let mw = Arc::clone(&middleware);
            let did = did.clone();
            let hooks = Arc::clone(&hooks);
            tokio::spawn(async move {
                scope_sim_ds(hooks, async move { mw.resolve_did(&did).await }).await
            })
        };
        first_entered.notified().await;

        let follower = {
            let mw = Arc::clone(&middleware);
            let did = did.clone();
            let hooks = Arc::clone(&hooks);
            tokio::spawn(async move {
                scope_sim_ds(hooks, async move { mw.resolve_did(&did).await }).await
            })
        };
        // Yield briefly so follower enters try_get_with waiter queue behind leader.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        leader.abort();
        let _ = leader.await;

        let resolved = tokio::time::timeout(Duration::from_secs(5), follower)
            .await
            .expect("follower must not hang after leader cancellation")
            .expect("follower join")
            .expect("follower must recover and resolve DID");
        assert_eq!(resolved.id, did);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Subsequent call hits cache without another upstream fetch.
        scope_sim_ds(hooks.clone(), async {
            let cached = middleware
                .resolve_did(&did)
                .await
                .expect("cached DID after recovery");
            assert_eq!(cached.id, did);
        })
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 2. Follower cancelled mid-flight: leader must still complete and populate cache.
        middleware.did_cache.invalidate(&did).await;
        calls.store(0, Ordering::SeqCst);

        let leader2 = {
            let mw = Arc::clone(&middleware);
            let did = did.clone();
            let hooks = Arc::clone(&hooks);
            tokio::spawn(async move {
                scope_sim_ds(hooks, async move { mw.resolve_did(&did).await }).await
            })
        };
        first_entered.notified().await;

        let follower2 = {
            let mw = Arc::clone(&middleware);
            let did = did.clone();
            let hooks = Arc::clone(&hooks);
            tokio::spawn(async move {
                scope_sim_ds(hooks, async move { mw.resolve_did(&did).await }).await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        follower2.abort();
        let _ = follower2.await;

        first_release.notify_one();
        let resolved2 = tokio::time::timeout(Duration::from_secs(5), leader2)
            .await
            .expect("leader must complete after follower cancellation")
            .expect("leader join")
            .expect("leader must resolve DID");
        assert_eq!(resolved2.id, did);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn expired_and_overlong_service_auth_tokens_fail_closed_before_replay_store_claim() {
        use k256::ecdsa::{signature::Signer, Signature};
        use std::collections::HashSet;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RecordingReplayStore {
            claim_calls: AtomicUsize,
            seen: std::sync::Mutex<HashSet<(String, String)>>,
        }

        impl RecordingReplayStore {
            fn new() -> Self {
                Self {
                    claim_calls: AtomicUsize::new(0),
                    seen: std::sync::Mutex::new(HashSet::new()),
                }
            }

            fn calls(&self) -> usize {
                self.claim_calls.load(Ordering::SeqCst)
            }
        }

        impl ServiceAuthReplayStore for RecordingReplayStore {
            fn claim<'a>(
                &'a self,
                nonce: &'a str,
                issuer: &'a str,
                _expires_at: std::time::SystemTime,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<bool, ReplayStoreError>> + Send + 'a>,
            > {
                self.claim_calls.fetch_add(1, Ordering::SeqCst);
                let inserted = self
                    .seen
                    .lock()
                    .unwrap()
                    .insert((issuer.to_owned(), nonce.to_owned()));
                Box::pin(async move { Ok(inserted) })
            }
        }

        let issuer = "did:plc:replayorderfixture222222";
        let audience = "did:web:mls.example.com#atproto_mls";
        let method = "blue.catbird.chat.getMessages";
        let mut scalar = [0_u8; 32];
        scalar[31] = 9;
        let signing_key = k256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
        let point = signing_key.verifying_key().to_encoded_point(false);
        let doc = DidDocument {
            id: issuer.into(),
            verification_method: vec![VerificationMethod {
                id: "#atproto".into(),
                key_type: "EcdsaSecp256k1VerificationKey2019".into(),
                controller: issuer.into(),
                public_key_multibase: Some(multibase::encode(
                    multibase::Base::Base58Btc,
                    point.as_bytes(),
                )),
                public_key_jwk: None,
            }],
            service: None,
        };

        let middleware = AuthMiddleware::with_config(300, 100, 60);
        middleware
            .did_cache
            .insert(issuer.to_string(), CachedDidDoc::new(doc, Utc::now()))
            .await;

        let sign_claims = |kid: &str, claims_val: serde_json::Value| -> String {
            let header = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({"alg": "ES256K", "typ": "JWT", "kid": kid})).unwrap(),
            );
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims_val).unwrap());
            let signing_input = format!("{header}.{payload}");
            let sig: Signature = signing_key.sign(signing_input.as_bytes());
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
        };

        let make_config = || {
            let mut config =
                ServiceAuthVerifierConfig::new(build_service_auth_audiences(&[audience]));
            config.clock_skew = Duration::from_secs(SERVICE_AUTH_FUTURE_IAT_LEEWAY_SECONDS as u64);
            config.maximum_lifetime = Duration::from_secs(SERVICE_AUTH_MAX_LIFETIME_SECONDS as u64);
            config.required_claims =
                ServiceAuthRequiredClaims::ISSUED_AT | ServiceAuthRequiredClaims::NONCE;
            config.allow_development_dids = true;
            config
        };

        let replay_store = Arc::new(RecordingReplayStore::new());
        let replay_dyn: Arc<dyn ServiceAuthReplayStore> = replay_store.clone();
        let method_policy = ServiceAuthMethodPolicy::Exactly(method.to_owned());
        let now = crate::sim_hooks::current_utc().timestamp();

        // 1. Expired JWT whose `exp` is within `clock_skew` (`now - 60` and `now - 1`)
        //    must return `TokenExpired` without invoking `replay_store.claim`.
        for (iat_offset, exp_offset, jti) in [
            (-120, -60, "jti-expired-at-skew-boundary"),
            (-61, -1, "jti-expired-one-second-ago"),
        ] {
            let expired = sign_claims(
                "#atproto",
                json!({
                    "iss": issuer,
                    "aud": audience,
                    "lxm": method,
                    "iat": now + iat_offset,
                    "exp": now + exp_offset,
                    "jti": jti,
                }),
            );
            let err = middleware
                .verify_with_config(
                    &expired,
                    make_config(),
                    &method_policy,
                    Some(replay_dyn.clone()),
                    Some(audience),
                    SERVICE_AUTH_MAX_LIFETIME_SECONDS,
                    None,
                )
                .await
                .expect_err("expired service-auth JWT must be rejected");
            assert!(
                matches!(err, AuthError::TokenExpired),
                "expected TokenExpired for {jti}, got {err:?}"
            );
            assert_eq!(
                replay_store.calls(),
                0,
                "replay_store.claim must not be called for expired JWT {jti}"
            );
        }

        // 2. Over-lifetime JWT must fail closed before touching `replay_store`.
        let overlong = sign_claims(
            "#atproto",
            json!({
                "iss": issuer,
                "aud": audience,
                "lxm": method,
                "iat": now,
                "exp": now + SERVICE_AUTH_MAX_LIFETIME_SECONDS + 1,
                "jti": "jti-overlong",
            }),
        );
        let err = middleware
            .verify_with_config(
                &overlong,
                make_config(),
                &method_policy,
                Some(replay_dyn.clone()),
                Some(audience),
                SERVICE_AUTH_MAX_LIFETIME_SECONDS,
                None,
            )
            .await
            .expect_err("over-lifetime JWT must be rejected");
        assert!(
            matches!(err, AuthError::InvalidToken(_)),
            "expected InvalidToken for overlong JWT, got {err:?}"
        );
        assert_eq!(
            replay_store.calls(),
            0,
            "replay_store.claim must not be called for over-lifetime JWT"
        );

        // 3. Valid JWT with future `iat` within `SERVICE_AUTH_FUTURE_IAT_LEEWAY_SECONDS`
        //    is accepted and claims the nonce exactly once; replaying it returns ReplayDetected.
        let future_iat_valid = sign_claims(
            "#atproto",
            json!({
                "iss": issuer,
                "aud": audience,
                "lxm": method,
                "iat": now + 30,
                "exp": now + 90,
                "jti": "jti-future-iat-ok",
            }),
        );
        let claims = middleware
            .verify_with_config(
                &future_iat_valid,
                make_config(),
                &method_policy,
                Some(replay_dyn.clone()),
                Some(audience),
                SERVICE_AUTH_MAX_LIFETIME_SECONDS,
                None,
            )
            .await
            .expect("valid future-iat JWT within leeway must succeed");
        assert_eq!(claims.iss, issuer);
        assert_eq!(replay_store.calls(), 1);

        let replay_err = middleware
            .verify_with_config(
                &future_iat_valid,
                make_config(),
                &method_policy,
                Some(replay_dyn.clone()),
                Some(audience),
                SERVICE_AUTH_MAX_LIFETIME_SECONDS,
                None,
            )
            .await
            .expect_err("replayed JWT must be rejected");
        assert!(
            matches!(replay_err, AuthError::ReplayDetected),
            "expected ReplayDetected on replay, got {replay_err:?}"
        );
        assert_eq!(replay_store.calls(), 2);

        // 4. Legacy absolute `kid` path also preserves fail-closed expiry before replay claim.
        let legacy_expired = sign_claims(
            &format!("{issuer}#atproto"),
            json!({
                "iss": issuer,
                "aud": audience,
                "lxm": method,
                "iat": now - 120,
                "exp": now - 60,
                "jti": "jti-legacy-expired",
            }),
        );
        let legacy_err = middleware
            .verify_with_config(
                &legacy_expired,
                make_config(),
                &method_policy,
                Some(replay_dyn.clone()),
                Some(audience),
                SERVICE_AUTH_MAX_LIFETIME_SECONDS,
                None,
            )
            .await
            .expect_err("expired legacy-kid JWT must be rejected");
        assert!(matches!(legacy_err, AuthError::TokenExpired));
        assert_eq!(
            replay_store.calls(),
            2,
            "replay_store.claim must not be called for expired legacy-kid JWT"
        );
    }
}

#[cfg(test)]
#[path = "auth/staging_identity_fixture_tests.rs"]
mod staging_identity_fixture_tests;
