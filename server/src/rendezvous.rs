//! Untrusted stateless rendezvous relay (`POST /rendezvous`, `GET/PUT/DELETE /rendezvous/{id}`).
//!
//! Implements Section 3 of `docs/specs/atproto-device-delegation-rendezvous-draft.md`:
//! - Strictly unauthenticated: zero OAuth tokens, cookies, DIDs, handles, or user identifiers.
//! - 100% opaque bytes (`application/octet-stream`), `1..=16384` bytes per message.
//! - Hard 180-second TTL from creation; `PUT` never extends expiry.
//! - 256-bit CSPRNG channel IDs (43-char unpadded base64url).
//! - Monotonic sequence number `seq ∈ {1, 2, 3}` surfaced as strong `ETag` (`"1"`, `"2"`, `"3"`).
//! - Bounded in-memory channel table (default 10,000 concurrent channels) — rejects with `503`
//!   rather than evicting live unexpired channels, and zeroizes payloads on overwrite, delete,
//!   or expiration.
//! - Per-IP rate limiting and strict no-cache / no-referrer headers on every response.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::{connect_info::ConnectInfo, DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use parking_lot::Mutex;
use rand::{rngs::OsRng, RngCore as _};
use serde_json::json;
use zeroize::Zeroize as _;

use crate::middleware::rate_limit::{recovery_client_ip, RateLimiter};

/// Hard maximum opaque payload size (16 KiB).
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Hard channel lifetime from creation (180 seconds; never extended on `PUT`).
pub const CHANNEL_TTL: Duration = Duration::from_secs(180);
/// Default maximum concurrent live channels held in memory.
pub const DEFAULT_MAX_CHANNELS: usize = 10_000;
/// Maximum monotonic sequence number (`seq = 1` offer, `2` kem_accept, `3` handoff_bundle).
pub const MAX_SEQ: u8 = 3;
/// Expected base64url unpadded length of a 256-bit (32-byte) channel ID.
const CHANNEL_ID_LEN: usize = 43;

const X_RENDEZVOUS_EXPIRES_IN: HeaderName = HeaderName::from_static("x-rendezvous-expires-in");
const REFERRER_POLICY: HeaderName = HeaderName::from_static("referrer-policy");

struct Channel {
    payload: Vec<u8>,
    seq: u8,
    expires_at: Instant,
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

impl Channel {
    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    fn remaining_secs(&self, now: Instant) -> u64 {
        self.expires_at
            .saturating_duration_since(now)
            .as_secs()
            .max(1)
    }

    fn etag(&self) -> String {
        format!("\"{}\"", self.seq)
    }
}

/// Clock abstraction so unit tests can advance time deterministically without sleeping.
pub trait RendezvousClock: Send + Sync + 'static {
    fn now(&self) -> Instant;
}

struct SystemClock;
impl RendezvousClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Shared state for the stateless rendezvous relay.
pub struct RendezvousState {
    channels: Mutex<HashMap<String, Channel>>,
    max_channels: usize,
    ttl: Duration,
    public_base_url: Option<String>,
    create_limiter: RateLimiter,
    channel_limiter: RateLimiter,
    clock: Arc<dyn RendezvousClock>,
}

impl RendezvousState {
    pub fn new(public_base_url: Option<String>) -> Arc<Self> {
        let public_base_url = public_base_url
            .map(|url| url.trim().trim_end_matches('/').to_owned())
            .filter(|url| !url.is_empty());
        Arc::new(Self {
            channels: Mutex::new(HashMap::new()),
            max_channels: DEFAULT_MAX_CHANNELS,
            ttl: CHANNEL_TTL,
            public_base_url,
            // 30 creates/min per IP (burst 60); 180 polling/updates per min per IP (burst 180).
            create_limiter: RateLimiter::new(60, 0.5),
            channel_limiter: RateLimiter::new(180, 3.0),
            clock: Arc::new(SystemClock),
        })
    }

    #[cfg(test)]
    fn for_test(
        max_channels: usize,
        create_burst: u32,
        channel_burst: u32,
        clock: Arc<dyn RendezvousClock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            channels: Mutex::new(HashMap::new()),
            max_channels,
            ttl: CHANNEL_TTL,
            public_base_url: Some("https://relay.example.test".to_owned()),
            create_limiter: RateLimiter::new(create_burst, 0.0001),
            channel_limiter: RateLimiter::new(channel_burst, 0.0001),
            clock,
        })
    }

    /// Reap expired channels and zeroize their payloads. Returns count removed.
    pub fn sweep_expired(&self) -> usize {
        let now = self.clock.now();
        let mut guard = self.channels.lock();
        let before = guard.len();
        guard.retain(|_, ch| !ch.is_expired(now));
        before - guard.len()
    }

    /// Spawn a background task that sweeps expired channels every `interval`.
    pub fn spawn_sweeper(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let _ = state.sweep_expired();
            }
        })
    }
}

/// Build the unauthenticated `/rendezvous` and `/rendezvous/{id}` router.
pub fn rendezvous_router(state: Arc<RendezvousState>) -> Router {
    Router::new()
        .route("/rendezvous", post(create_channel))
        .route(
            "/rendezvous/{id}",
            get(get_channel).put(update_channel).delete(delete_channel),
        )
        // Allow slightly more than MAX_PAYLOAD_BYTES into the extractor so the handler
        // itself returns an explicit `413 Payload Too Large` with privacy headers.
        .layer(DefaultBodyLimit::max(MAX_PAYLOAD_BYTES + 1024))
        .with_state(state)
}

/// Redact `:id` from rendezvous paths for privacy-safe access logs.
pub fn redact_rendezvous_path(path: &str) -> &str {
    if path.starts_with("/rendezvous/") {
        "/rendezvous/<redacted>"
    } else {
        path
    }
}

fn apply_privacy_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
}

fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    apply_privacy_headers(resp.headers_mut());
    resp
}

fn empty_response(status: StatusCode) -> Response {
    let mut resp = status.into_response();
    apply_privacy_headers(resp.headers_mut());
    resp
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    json_response(status, json!({ "error": code, "message": message }))
}

fn check_rate_limit(
    limiter: &RateLimiter,
    bucket_prefix: &str,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Option<Response> {
    let peer_addr = peer.map(|Extension(ConnectInfo(addr))| addr);
    let ip = recovery_client_ip(headers, peer_addr);
    let key = format!("{bucket_prefix}:{ip}");
    match limiter.check(&key) {
        Ok(()) => None,
        Err(retry_after) => {
            let mut resp = error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "RateLimited",
                "rendezvous rate limit exceeded",
            );
            if let Ok(v) = HeaderValue::from_str(&retry_after.max(1).to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
            Some(resp)
        }
    }
}

fn check_octet_stream_content_type(headers: &HeaderMap) -> Option<Response> {
    let Some(raw) = headers.get(header::CONTENT_TYPE) else {
        return Some(error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UnsupportedMediaType",
            "Content-Type must be application/octet-stream",
        ));
    };
    let Ok(ct) = raw.to_str() else {
        return Some(error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UnsupportedMediaType",
            "Content-Type must be application/octet-stream",
        ));
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/octet-stream") {
        return Some(error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UnsupportedMediaType",
            "Content-Type must be application/octet-stream",
        ));
    }
    None
}

fn validate_payload_len(body: &Bytes) -> Option<Response> {
    if body.is_empty() {
        return Some(error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "payload must be between 1 and 16384 bytes",
        ));
    }
    if body.len() > MAX_PAYLOAD_BYTES {
        return Some(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "PayloadTooLarge",
            "payload exceeds 16384 byte limit",
        ));
    }
    None
}

fn is_valid_channel_id(id: &str) -> bool {
    if id.len() != CHANNEL_ID_LEN {
        return false;
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    matches!(URL_SAFE_NO_PAD.decode(id), Ok(bytes) if bytes.len() == 32)
}

fn generate_channel_id() -> String {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

fn derive_channel_url(state: &RendezvousState, headers: &HeaderMap, id: &str) -> String {
    if let Some(base) = &state.public_base_url {
        return format!("{base}/rendezvous/{id}");
    }
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && !h.contains('/')
                && !h.contains('@')
                && !h.contains('?')
                && !h.contains('#')
                && h.bytes()
                    .all(|b| !b.is_ascii_control() && !b.is_ascii_whitespace())
        })
    {
        let forwarded_proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim);
        let scheme = match forwarded_proto {
            Some("http")
                if host.starts_with("127.0.0.1")
                    || host.starts_with("[::1]")
                    || host.starts_with("localhost") =>
            {
                "http"
            }
            Some("https") => "https",
            _ if host.starts_with("127.0.0.1")
                || host.starts_with("[::1]")
                || host.starts_with("localhost") =>
            {
                "http"
            }
            _ => "https",
        };
        return format!("{scheme}://{host}/rendezvous/{id}");
    }
    format!("/rendezvous/{id}")
}

fn header_matches_etag(raw: &str, current_etag: &str, allow_weak: bool) -> bool {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return true;
    }
    for candidate in trimmed.split(',') {
        let token = candidate.trim();
        let candidate_tag = if allow_weak {
            token.strip_prefix("W/").unwrap_or(token).trim()
        } else {
            if token.starts_with("W/") {
                continue;
            }
            token
        };
        if candidate_tag == current_etag {
            return true;
        }
    }
    false
}

/// `POST /rendezvous` — create channel (`seq = 1`, 180s TTL).
async fn create_channel(
    State(state): State<Arc<RendezvousState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_rate_limit(&state.create_limiter, "rendezvous:create", &headers, peer)
    {
        return resp;
    }
    if let Some(resp) = check_octet_stream_content_type(&headers) {
        return resp;
    }
    if let Some(resp) = validate_payload_len(&body) {
        return resp;
    }

    let now = state.clock.now();
    let expires_at = now + state.ttl;
    let id = {
        let mut guard = state.channels.lock();
        if guard.len() >= state.max_channels {
            guard.retain(|_, ch| !ch.is_expired(now));
        }
        if guard.len() >= state.max_channels {
            let mut resp = error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "ServiceUnavailable",
                "rendezvous channel capacity reached",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            return resp;
        }
        let mut candidate = generate_channel_id();
        while guard.contains_key(&candidate) {
            candidate = generate_channel_id();
        }
        guard.insert(
            candidate.clone(),
            Channel {
                payload: body.to_vec(),
                seq: 1,
                expires_at,
            },
        );
        candidate
    };

    let url = derive_channel_url(&state, &headers, &id);
    let expires_in = state.ttl.as_secs();
    let mut resp = json_response(
        StatusCode::CREATED,
        json!({
            "id": id,
            "url": url,
            "expires_in": expires_in,
            "etag": "\"1\"",
        }),
    );
    if let Ok(loc) = HeaderValue::from_str(&format!("/rendezvous/{id}")) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    resp.headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("\"1\""));
    if let Ok(exp) = HeaderValue::from_str(&expires_in.to_string()) {
        resp.headers_mut().insert(X_RENDEZVOUS_EXPIRES_IN, exp);
    }
    resp
}

/// `GET /rendezvous/{id}` — fetch current channel payload (supports `If-None-Match` -> `304`).
async fn get_channel(
    State(state): State<Arc<RendezvousState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = check_rate_limit(&state.channel_limiter, "rendezvous:io", &headers, peer) {
        return resp;
    }
    if !is_valid_channel_id(&id) {
        return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
    }

    let now = state.clock.now();
    let snapshot = {
        let mut guard = state.channels.lock();
        let Some(ch) = guard.get(&id) else {
            return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
        };
        if ch.is_expired(now) {
            guard.remove(&id);
            return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
        }
        let etag = ch.etag();
        let remaining = ch.remaining_secs(now);
        let not_modified = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|raw| header_matches_etag(raw, &etag, true));
        if not_modified {
            (etag, remaining, None)
        } else {
            (etag, remaining, Some(ch.payload.clone()))
        }
    };

    let (etag, remaining, payload) = snapshot;
    match payload {
        None => {
            let mut resp = empty_response(StatusCode::NOT_MODIFIED);
            if let Ok(v) = HeaderValue::from_str(&etag) {
                resp.headers_mut().insert(header::ETAG, v);
            }
            if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
                resp.headers_mut().insert(X_RENDEZVOUS_EXPIRES_IN, v);
            }
            resp
        }
        Some(bytes) => {
            let mut resp = (StatusCode::OK, bytes).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(v) = HeaderValue::from_str(&etag) {
                resp.headers_mut().insert(header::ETAG, v);
            }
            if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
                resp.headers_mut().insert(X_RENDEZVOUS_EXPIRES_IN, v);
            }
            apply_privacy_headers(resp.headers_mut());
            resp
        }
    }
}

/// `PUT /rendezvous/{id}` — advance channel payload (`seq = 1 -> 2` or `2 -> 3`, never extends TTL).
async fn update_channel(
    State(state): State<Arc<RendezvousState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = check_rate_limit(&state.channel_limiter, "rendezvous:io", &headers, peer) {
        return resp;
    }
    if let Some(resp) = check_octet_stream_content_type(&headers) {
        return resp;
    }
    if let Some(resp) = validate_payload_len(&body) {
        return resp;
    }
    if !is_valid_channel_id(&id) {
        return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
    }

    let now = state.clock.now();
    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let (new_etag, remaining) = {
        let mut guard = state.channels.lock();
        let Some(ch) = guard.get_mut(&id) else {
            return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
        };
        if ch.is_expired(now) {
            guard.remove(&id);
            return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
        }
        let current_etag = ch.etag();
        if let Some(expected) = if_match.as_deref() {
            // RFC 9110 §13.1.1: `If-Match` uses strong comparison (reject weak `W/` tags).
            if !header_matches_etag(expected, &current_etag, false) {
                let mut resp = error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "PreconditionFailed",
                    "ETag mismatch",
                );
                if let Ok(v) = HeaderValue::from_str(&current_etag) {
                    resp.headers_mut().insert(header::ETAG, v);
                }
                return resp;
            }
        }
        if ch.seq >= MAX_SEQ {
            let mut resp = error_response(
                StatusCode::CONFLICT,
                "Conflict",
                "channel has reached final sequence number",
            );
            if let Ok(v) = HeaderValue::from_str(&current_etag) {
                resp.headers_mut().insert(header::ETAG, v);
            }
            return resp;
        }
        ch.payload.zeroize();
        ch.payload = body.to_vec();
        ch.seq += 1;
        (ch.etag(), ch.remaining_secs(now))
    };

    let mut resp = json_response(
        StatusCode::OK,
        json!({
            "etag": new_etag,
            "expires_in": remaining,
        }),
    );
    if let Ok(v) = HeaderValue::from_str(&new_etag) {
        resp.headers_mut().insert(header::ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
        resp.headers_mut().insert(X_RENDEZVOUS_EXPIRES_IN, v);
    }
    resp
}

/// `DELETE /rendezvous/{id}` — destroy and zeroize channel immediately.
async fn delete_channel(
    State(state): State<Arc<RendezvousState>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = check_rate_limit(&state.channel_limiter, "rendezvous:io", &headers, peer) {
        return resp;
    }
    if !is_valid_channel_id(&id) {
        return error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found");
    }

    let now = state.clock.now();
    let existed_live = {
        let mut guard = state.channels.lock();
        match guard.remove(&id) {
            Some(ch) => !ch.is_expired(now),
            None => false,
        }
    };

    if existed_live {
        empty_response(StatusCode::NO_CONTENT)
    } else {
        error_response(StatusCode::NOT_FOUND, "NotFound", "channel not found")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower_util::ServiceExt as _;

    struct FakeClock {
        now: Mutex<Instant>,
    }

    impl FakeClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new(Instant::now()),
            })
        }

        fn advance(&self, delta: Duration) {
            *self.now.lock() += delta;
        }
    }

    impl RendezvousClock for FakeClock {
        fn now(&self) -> Instant {
            *self.now.lock()
        }
    }

    async fn read_body(resp: Response) -> Vec<u8> {
        axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body")
            .to_vec()
    }

    fn assert_privacy_headers(resp: &Response) {
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get(header::PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            resp.headers()
                .get(REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }

    #[tokio::test]
    async fn full_three_stage_lifecycle_and_conditional_headers() {
        let clock = FakeClock::new();
        let state = RendezvousState::for_test(16, 100, 100, clock.clone());
        let app = rendezvous_router(state);

        // 1. POST /rendezvous (seq=1)
        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(b"offer-frame-v1".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_privacy_headers(&resp);
        assert_eq!(
            resp.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some("\"1\"")
        );
        let location = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        let created: serde_json::Value = serde_json::from_slice(&read_body(resp).await).unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        assert!(is_valid_channel_id(&id));
        assert_eq!(location, format!("/rendezvous/{id}"));
        assert_eq!(
            created["url"].as_str().unwrap(),
            format!("https://relay.example.test/rendezvous/{id}")
        );
        assert_eq!(created["expires_in"].as_u64(), Some(180));
        assert_eq!(created["etag"].as_str(), Some("\"1\""));

        // 2. GET /rendezvous/{id} returns raw bytes + ETag "1"
        let resp = app
            .clone()
            .oneshot(Request::get(&location).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_privacy_headers(&resp);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(read_body(resp).await, b"offer-frame-v1");

        // 3. GET with matching If-None-Match (strong or weak) -> 304 Not Modified
        let resp = app
            .clone()
            .oneshot(
                Request::get(&location)
                    .header(header::IF_NONE_MATCH, "\"1\"")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
        assert_privacy_headers(&resp);
        let resp = app
            .clone()
            .oneshot(
                Request::get(&location)
                    .header(header::IF_NONE_MATCH, "W/\"1\"")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

        // 4. PUT with stale or weak If-Match -> 412 Precondition Failed (RFC 9110 §13.1.1)
        let resp = app
            .clone()
            .oneshot(
                Request::put(&location)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::IF_MATCH, "\"2\"")
                    .body(Body::from(b"kem-accept".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
        let resp = app
            .clone()
            .oneshot(
                Request::put(&location)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::IF_MATCH, "W/\"1\"")
                    .body(Body::from(b"kem-accept".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);

        // 5. Advance 40s, PUT with If-Match: "1" -> seq=2, TTL NOT extended (140s left)
        clock.advance(Duration::from_secs(40));
        let resp = app
            .clone()
            .oneshot(
                Request::put(&location)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::IF_MATCH, "\"1\"")
                    .body(Body::from(b"kem-accept".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_privacy_headers(&resp);
        assert_eq!(
            resp.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some("\"2\"")
        );
        let put2: serde_json::Value = serde_json::from_slice(&read_body(resp).await).unwrap();
        assert_eq!(put2["etag"].as_str(), Some("\"2\""));
        assert_eq!(put2["expires_in"].as_u64(), Some(140));

        // 6. PUT seq 2 -> 3 succeeds
        let resp = app
            .clone()
            .oneshot(
                Request::put(&location)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::IF_MATCH, "\"2\"")
                    .body(Body::from(b"handoff-ciphertext".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some("\"3\"")
        );

        // 7. PUT past seq=3 -> 409 Conflict
        let resp = app
            .clone()
            .oneshot(
                Request::put(&location)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(b"fourth-write".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        // 8. DELETE -> 204, subsequent GET/DELETE -> 404
        let resp = app
            .clone()
            .oneshot(Request::delete(&location).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_privacy_headers(&resp);

        let resp = app
            .clone()
            .oneshot(Request::get(&location).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn enforces_size_content_type_ttl_and_capacity_bounds() {
        let clock = FakeClock::new();
        let state = RendezvousState::for_test(1, 100, 100, clock.clone());
        let app = rendezvous_router(state);

        // Empty body -> 400
        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Wrong content-type -> 415
        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(b"{}".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Oversized (> 16 KiB) -> 413
        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(vec![0xAB; MAX_PAYLOAD_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Exact 16 KiB succeeds and fills capacity (1)
        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(vec![0xCD; MAX_PAYLOAD_BYTES]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let first_loc = resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();

        // Second concurrent create hits capacity -> 503 (never evicts first channel!)
        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(b"second".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        // First channel is still intact before 180s
        let resp = app
            .clone()
            .oneshot(Request::get(&first_loc).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // After 180s, first channel expires -> 404, and new POST succeeds
        clock.advance(Duration::from_secs(180));
        let resp = app
            .clone()
            .oneshot(Request::get(&first_loc).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let resp = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(b"after-expiry".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn enforces_rate_limit_and_rejects_malformed_ids() {
        let clock = FakeClock::new();
        let state = RendezvousState::for_test(16, 1, 100, clock);
        let app = rendezvous_router(state);

        // Malformed ID -> 404
        let resp = app
            .clone()
            .oneshot(
                Request::get("/rendezvous/not-a-valid-id")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // First POST uses the single burst token; second returns 429 + Retry-After
        let resp1 = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(b"one".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::CREATED);

        let resp2 = app
            .clone()
            .oneshot(
                Request::post("/rendezvous")
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(b"two".as_slice()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp2.headers().contains_key(header::RETRY_AFTER));
    }

    #[test]
    fn redact_rendezvous_path_hides_channel_id() {
        assert_eq!(redact_rendezvous_path("/rendezvous"), "/rendezvous");
        assert_eq!(
            redact_rendezvous_path("/rendezvous/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "/rendezvous/<redacted>"
        );
        assert_eq!(
            redact_rendezvous_path("/xrpc/blue.catbird.partridge.getEpochHead"),
            "/xrpc/blue.catbird.partridge.getEpochHead"
        );
    }
}
