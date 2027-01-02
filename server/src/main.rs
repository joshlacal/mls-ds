#![forbid(unsafe_code)]

#[cfg(debug_assertions)]
use axum::routing::any;
use axum::{
    body::HttpBody as _,
    extract::{DefaultBodyLimit, FromRef},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use sqlx::PgPool;
use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
};
use tokio::{
    sync::Semaphore,
    time::{interval, timeout, Duration, Instant},
};
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

// Import from library crate instead of re-declaring modules
#[cfg(feature = "compat-servers")]
use catbird_server::labyrinth::{
    recovery_crypto::RecoveryCrypto, recovery_tombstones::RecoveryTombstones,
};
use catbird_server::{
    auth, config, db, federation, handlers, health, metrics, middleware, realtime,
    request_body_limit, workers, CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES,
    DEFAULT_REQUEST_BODY_LIMIT_BYTES,
};
#[cfg(test)]
use catbird_server::{
    CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES, SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES,
};

mod xrpc_proxy;

// Composite state for Axum 0.7
#[derive(Clone, FromRef)]
struct AppState {
    db_pool: PgPool,
    sse_state: Arc<realtime::SseState>,
    // Federation
    federation_config: federation::FederationConfig,
    resolver: Arc<federation::DsResolver>,
    service_auth: Option<Arc<federation::ServiceAuthClient>>,
    outbound: Arc<federation::outbound::OutboundClient>,
    outbound_queue: Arc<federation::queue::OutboundQueue>,
    sequencer: Arc<federation::Sequencer>,
    sequencer_transfer: Arc<federation::SequencerTransfer>,
    ack_signer: Option<Arc<federation::AckSigner>>,
    device_client: Arc<federation::DeviceRecordClient>,
    chat_runtime: Arc<catbird_server::handlers::chat::ChatRuntime>,
}

fn receipt_did_document_router<S>(document: Option<serde_json::Value>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let Some(document) = document else {
        return Router::new();
    };
    let route_path = match document.get("id").and_then(|v| v.as_str()) {
        Some(did) => match catbird_server::identity::did_web_document_path(did) {
            Some(path) => path,
            None => return Router::new(),
        },
        None => catbird_server::identity::DID_WEB_WELL_KNOWN_PATH.to_owned(),
    };
    let document = Arc::new(document);
    Router::new().route(
        &route_path,
        get(move || {
            let document = document.clone();
            async move { axum::Json((*document).clone()).into_response() }
        }),
    )
}

#[cfg(feature = "compat-servers")]
fn mount_space_host_router_with_runtime(
    base_router: Router,
    space_rt: Option<Arc<catbird_server::space_host::SpaceHostRuntime>>,
) -> Router {
    if let Some(space_rt) = space_rt {
        base_router.merge(catbird_server::space_host::space_host_router(space_rt))
    } else {
        base_router
    }
}

#[cfg(all(test, feature = "compat-servers"))]
fn mount_space_host_router(
    base_router: Router,
    db_pool: PgPool,
    space_cfg: Option<catbird_server::space_host::SpaceHostConfig>,
) -> Router {
    let space_rt = space_cfg.map(|space_cfg| {
        tracing::info!(
            authority_did = %space_cfg.authority_did,
            "Option A Conversation SpaceHost enabled (com.atproto.space.*)"
        );
        Arc::new(catbird_server::space_host::SpaceHostRuntime::new(
            db_pool, space_cfg,
        ))
    });
    mount_space_host_router_with_runtime(base_router, space_rt)
}

#[cfg(feature = "compat-servers")]
fn mount_partridge_router<S>(base_router: Router, app_state: S, partridge_enabled: bool) -> Router
where
    S: Clone + Send + Sync + 'static,
    catbird_server::storage::DbPool: FromRef<S>,
    Arc<catbird_server::handlers::chat::ChatRuntime>: FromRef<S>,
{
    if partridge_enabled {
        base_router.merge(
            catbird_server::handlers::labyrinth::labyrinth_router::<S>().with_state(app_state),
        )
    } else {
        base_router
    }
}

fn truthy_env_var(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

/// Validate the mounted KEK, verify the external deletion journal and replay
/// it against a potentially restored PostgreSQL backup before any worker or
/// listener can expose a share.
#[cfg(feature = "compat-servers")]
async fn prepare_recovery_shares(
    pool: &PgPool,
    required: bool,
) -> anyhow::Result<Option<(Arc<RecoveryCrypto>, Arc<RecoveryTombstones>)>> {
    let crypto = RecoveryCrypto::from_env().map_err(anyhow::Error::msg)?;
    let Some(crypto) = crypto else {
        anyhow::ensure!(
            !required,
            "CHAT_CUTOVER_ENABLED requires a recovery-share KEK mount"
        );
        return Ok(None);
    };
    let path = std::env::var("LABYRINTH_RECOVERY_SHARE_TOMBSTONE_FILE").map_err(|_| {
        anyhow::anyhow!("recovery-share tombstone journal path is required with a KEK")
    })?;
    let tombstones = RecoveryTombstones::open_existing(path, crypto.journal_key())
        .map_err(anyhow::Error::msg)?;
    let key_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kek_key_id FROM partridge.recovery_shares \
         WHERE deleted_at IS NULL AND kek_key_id IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        key_ids.iter().all(|id| id == crypto.key_id()),
        "recovery-share KEK ID does not match stored live shares; rewrap before rotation"
    );
    tombstones
        .replay(pool)
        .await
        .map_err(|error| anyhow::anyhow!("recovery-share tombstone replay failed: {error}"))?;
    Ok(Some((Arc::new(crypto), Arc::new(tombstones))))
}

fn validate_receipt_startup(
    receipt_issuance_required: bool,
    receipt_signer_configured: bool,
) -> Result<(), &'static str> {
    if receipt_issuance_required && !receipt_signer_configured {
        Err("chat or federation receipt issuance requires RECEIPT_ISSUANCE_MODE=issue and a valid receipt signer")
    } else {
        Ok(())
    }
}

fn validate_direct_xrpc_proxy_startup(
    is_production: bool,
    release_build: bool,
    proxy_env_present: bool,
) -> Result<(), &'static str> {
    if !proxy_env_present {
        return Ok(());
    }
    if release_build {
        return Err(
            "SECURITY ERROR: ENABLE_DIRECT_XRPC_PROXY is set in a RELEASE build. \
             This debug-only feature exposes all XRPC traffic and must never be enabled in release builds.",
        );
    }
    if is_production {
        return Err(
            "SECURITY ERROR: ENABLE_DIRECT_XRPC_PROXY is set in a PRODUCTION environment. \
             Refusing to mount unauthenticated XRPC proxy when APP_ENV/runtime is production.",
        );
    }
    Ok(())
}

fn is_production_environment() -> bool {
    let explicit_env = std::env::var("APP_ENV")
        .or_else(|_| std::env::var("ENVIRONMENT"))
        .or_else(|_| std::env::var("RUST_ENV"))
        .or_else(|_| std::env::var("DEPLOY_ENV"))
        .ok()
        .map(|v| v.to_ascii_lowercase());

    match explicit_env.as_deref() {
        Some("prod") | Some("production") => true,
        Some("dev") | Some("development") | Some("test") | Some("testing") | Some("staging") => {
            false
        }
        Some(_) => !cfg!(debug_assertions),
        None => !cfg!(debug_assertions),
    }
}

/// Point DID resolution for `REQUEST_FIXTURE_DID_HOSTS` at the loopback HTTPS
/// fixture on `REQUEST_FIXTURE_DID_PORT`, trusting only the CA in
/// `REQUEST_FIXTURE_DID_CA_PEM`: the seam `encrypted_request_server_fixture`
/// installs. Only the transport changes; every JWT and DID check still runs.
/// Refuses unless `APP_ENV=test`.
#[cfg(feature = "test-support")]
fn install_test_https_did_resolver_from_env() -> Result<(), String> {
    let Ok(hosts) = std::env::var("REQUEST_FIXTURE_DID_HOSTS") else {
        return Ok(());
    };
    if std::env::var("APP_ENV").as_deref() != Ok("test") {
        return Err("REQUEST_FIXTURE_DID_HOSTS is only permitted when APP_ENV=test".to_owned());
    }
    let hosts: Vec<String> = hosts
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .collect();
    let port = std::env::var("REQUEST_FIXTURE_DID_PORT")
        .map_err(|_| "REQUEST_FIXTURE_DID_PORT is required".to_owned())?
        .parse::<u16>()
        .map_err(|_| "REQUEST_FIXTURE_DID_PORT is not a port number".to_owned())?;
    let ca_path = std::env::var("REQUEST_FIXTURE_DID_CA_PEM")
        .map_err(|_| "REQUEST_FIXTURE_DID_CA_PEM is required".to_owned())?;
    let ca = std::fs::read(&ca_path).map_err(|e| format!("read {ca_path}: {e}"))?;
    auth::install_test_https_did_resolver(&hosts, port, &ca)
}

#[cfg(feature = "test-support")]
async fn init_federation_test_chat_fence(pool: &sqlx::PgPool) -> Result<(), String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let app_env = std::env::var("APP_ENV").map_err(|_| {
        "FEDERATION_TEST_INITIALIZE_CHAT_FENCE requires APP_ENV to be set".to_string()
    })?;
    if app_env != "test" {
        return Err(format!(
            "FEDERATION_TEST_INITIALIZE_CHAT_FENCE is only permitted when APP_ENV=test (found: {app_env})"
        ));
    }

    let raw_key_id = std::env::var("CHAT_CURSOR_KEY_ID").map_err(|_| {
        "CHAT_CURSOR_KEY_ID is required for test chat fence initialization".to_string()
    })?;
    let decoded_key_id = URL_SAFE_NO_PAD
        .decode(raw_key_id.trim())
        .map_err(|_| "CHAT_CURSOR_KEY_ID is not canonical base64url".to_string())?;
    if decoded_key_id.len() != 32 {
        return Err("CHAT_CURSOR_KEY_ID must decode to exactly 32 bytes".to_string());
    }
    let expected_key_id = URL_SAFE_NO_PAD.encode(&decoded_key_id);

    let existing_instance = sqlx::query_as::<_, (uuid::Uuid, String)>(
        "SELECT protocol_instance_id, cursor_key_id FROM chat.protocol_instances WHERE singleton = TRUE",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("failed to query chat.protocol_instances: {e}"))?;

    let protocol_instance_id = match existing_instance {
        Some((existing_id, existing_cursor_key_id)) => {
            if existing_cursor_key_id != expected_key_id {
                return Err(format!(
                    "existing protocol_instances cursor_key_id mismatch: expected {}, found {}",
                    expected_key_id, existing_cursor_key_id
                ));
            }
            existing_id
        }
        None => {
            let new_id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO chat.protocol_instances (singleton, protocol_version, protocol_instance_id, cursor_key_id, created_at) \
                 VALUES (TRUE, '1', $1, $2, clock_timestamp()) \
                 ON CONFLICT (singleton) DO NOTHING",
            )
            .bind(new_id)
            .bind(&expected_key_id)
            .execute(pool)
            .await
            .map_err(|e| format!("failed to insert chat.protocol_instances: {e}"))?;

            let confirmed = sqlx::query_as::<_, (uuid::Uuid, String)>(
                "SELECT protocol_instance_id, cursor_key_id FROM chat.protocol_instances WHERE singleton = TRUE",
            )
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("failed to re-query chat.protocol_instances: {e}"))?
            .ok_or_else(|| "chat.protocol_instances singleton row not found after insert".to_string())?;

            if confirmed.1 != expected_key_id {
                return Err(format!(
                    "inserted protocol_instances cursor_key_id mismatch: expected {}, found {}",
                    expected_key_id, confirmed.1
                ));
            }
            confirmed.0
        }
    };

    let existing_retention = sqlx::query_scalar::<_, i64>(
        "SELECT retained_floor FROM chat.event_retention WHERE protocol_instance_id = $1",
    )
    .bind(protocol_instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("failed to query chat.event_retention: {e}"))?;

    match existing_retention {
        Some(retained_floor) => {
            if retained_floor < 0 {
                return Err(format!(
                    "existing event_retention retained_floor is invalid: {retained_floor}"
                ));
            }
        }
        None => {
            sqlx::query(
                "INSERT INTO chat.event_retention (protocol_instance_id, retained_floor, updated_at) \
                 VALUES ($1, 0, clock_timestamp()) \
                 ON CONFLICT (protocol_instance_id) DO NOTHING",
            )
            .bind(protocol_instance_id)
            .execute(pool)
            .await
            .map_err(|e| format!("failed to insert chat.event_retention: {e}"))?;

            let confirmed_retention = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM chat.event_retention WHERE protocol_instance_id = $1)",
            )
            .bind(protocol_instance_id)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("failed to verify chat.event_retention existence: {e}"))?;

            if !confirmed_retention {
                return Err(format!(
                    "chat.event_retention row missing for protocol instance {protocol_instance_id} after insert"
                ));
            }
        }
    }

    tracing::info!(
        protocol_instance_id = %protocol_instance_id,
        cursor_key_id = %expected_key_id,
        "Federation test chat fence initialized"
    );
    Ok(())
}
// MLS JSON encodes `bytes` fields as base64. A valid 10 MiB ciphertext or
// GroupInfo therefore needs nearly 13.34 MiB on the wire before the small JSON
// envelope is counted. Keep the ordinary 4 MiB default, but preserve the
// existing MLS contracts on routes that carry one or more large artifacts.
const INGRESS_BODY_BUDGET_MIB: usize = 64;
const BYTES_PER_INGRESS_PERMIT: usize = 1024 * 1024;
const DEFAULT_REQUEST_BODY_READ_TIMEOUT_MS: u64 = 15_000;
const MAX_REQUEST_BODY_READ_TIMEOUT_MS: u64 = 60_000;
const DEFAULT_REQUEST_BODY_TOTAL_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_LARGE_BODY_TOTAL_TIMEOUT_MS: u64 = 300_000;
const MAX_REQUEST_BODY_TOTAL_TIMEOUT_MS: u64 = 600_000;
static INGRESS_BODY_BUDGET: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(INGRESS_BODY_BUDGET_MIB)));

#[derive(Clone)]
struct IngressBodyPolicy {
    budget: Arc<Semaphore>,
    read_idle_timeout: Duration,
    read_total_timeout: Duration,
    large_body_total_timeout: Duration,
}

impl IngressBodyPolicy {
    // Retained for test/feature-gated surfaces (tests, test-support, or sim).
    #[allow(dead_code)]
    fn new(budget: Arc<Semaphore>, read_idle_timeout: Duration) -> Self {
        Self {
            budget,
            read_idle_timeout,
            read_total_timeout: Duration::from_millis(DEFAULT_REQUEST_BODY_TOTAL_TIMEOUT_MS),
            large_body_total_timeout: Duration::from_millis(DEFAULT_LARGE_BODY_TOTAL_TIMEOUT_MS),
        }
    }

    #[cfg(test)]
    fn with_timeouts(
        budget: Arc<Semaphore>,
        read_idle_timeout: Duration,
        read_total_timeout: Duration,
    ) -> Self {
        Self {
            budget,
            read_idle_timeout,
            read_total_timeout,
            large_body_total_timeout: read_total_timeout,
        }
    }

    fn from_env() -> Self {
        let timeout_ms = std::env::var("REQUEST_BODY_READ_IDLE_TIMEOUT_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| (1..=MAX_REQUEST_BODY_READ_TIMEOUT_MS).contains(value))
            .unwrap_or(DEFAULT_REQUEST_BODY_READ_TIMEOUT_MS);

        let total_timeout_ms = std::env::var("REQUEST_BODY_READ_TOTAL_TIMEOUT_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| (1..=MAX_REQUEST_BODY_TOTAL_TIMEOUT_MS).contains(value))
            .unwrap_or(DEFAULT_REQUEST_BODY_TOTAL_TIMEOUT_MS);
        let large_total_timeout_ms = std::env::var("LARGE_BODY_READ_TOTAL_TIMEOUT_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| (1..=MAX_REQUEST_BODY_TOTAL_TIMEOUT_MS).contains(value))
            .unwrap_or(DEFAULT_LARGE_BODY_TOTAL_TIMEOUT_MS);

        Self {
            budget: INGRESS_BODY_BUDGET.clone(),
            read_idle_timeout: Duration::from_millis(timeout_ms),
            read_total_timeout: Duration::from_millis(total_timeout_ms),
            large_body_total_timeout: Duration::from_millis(large_total_timeout_ms),
        }
    }

    fn total_timeout(&self, path: &str) -> Duration {
        if request_body_limit(path) > DEFAULT_REQUEST_BODY_LIMIT_BYTES {
            self.large_body_total_timeout
        } else {
            self.read_total_timeout
        }
    }
}

fn method_has_no_application_body(method: &axum::http::Method) -> bool {
    matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    )
}

fn ingress_body_permits(request: &axum::extract::Request) -> u32 {
    if method_has_no_application_body(request.method()) {
        return 0;
    }

    let limit = request_body_limit(request.uri().path());
    let has_transfer_encoding = request
        .headers()
        .contains_key(axum::http::header::TRANSFER_ENCODING);
    let declared_length = request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    let hinted_length = request
        .body()
        .size_hint()
        .upper()
        .map(|value| value as usize);

    let reserved_bytes = if has_transfer_encoding {
        limit
    } else {
        declared_length
            .into_iter()
            .chain(hinted_length)
            .max()
            .map(|length| length.min(limit))
            .unwrap_or(limit)
    };

    if reserved_bytes == 0 {
        0
    } else {
        reserved_bytes.div_ceil(BYTES_PER_INGRESS_PERMIT) as u32
    }
}

async fn enforce_ingress_body_budget(
    axum::extract::State(policy): axum::extract::State<IngressBodyPolicy>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    let permits = ingress_body_permits(&request);
    let _reservation = if permits == 0 {
        None
    } else {
        Some(
            policy
                .budget
                .try_acquire_many_owned(permits)
                .map_err(|_| axum::http::StatusCode::SERVICE_UNAVAILABLE)?,
        )
    };

    Ok(next.run(request).await)
}

async fn buffer_limited_request_body(
    axum::extract::State(policy): axum::extract::State<IngressBodyPolicy>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    if method_has_no_application_body(request.method()) {
        return Ok(next.run(request).await);
    }

    let limit = request_body_limit(request.uri().path());
    if let Some(raw_length) = request.headers().get(axum::http::header::CONTENT_LENGTH) {
        let declared_length = raw_length
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(axum::http::StatusCode::BAD_REQUEST)?;

        if declared_length > limit as u64 {
            return Err(axum::http::StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    let total_timeout = policy.total_timeout(request.uri().path());
    let (mut parts, body) = request.into_parts();
    let mut stream = body.into_data_stream();
    let mut bytes = bytes::BytesMut::new();
    let started_at = Instant::now();
    let mut last_progress_at = started_at;
    loop {
        let now = Instant::now();
        let idle_remaining = policy
            .read_idle_timeout
            .saturating_sub(now.duration_since(last_progress_at));
        let total_remaining = total_timeout.saturating_sub(now.duration_since(started_at));
        let wait_for_progress = idle_remaining.min(total_remaining);
        if wait_for_progress.is_zero() {
            return Err(axum::http::StatusCode::REQUEST_TIMEOUT);
        }

        let chunk = timeout(wait_for_progress, futures::StreamExt::next(&mut stream))
            .await
            .map_err(|_| axum::http::StatusCode::REQUEST_TIMEOUT)?;
        let Some(chunk) = chunk else {
            break;
        };
        let chunk = chunk.map_err(|_| axum::http::StatusCode::PAYLOAD_TOO_LARGE)?;
        if chunk.is_empty() {
            continue;
        }
        let next_length = bytes
            .len()
            .checked_add(chunk.len())
            .ok_or(axum::http::StatusCode::PAYLOAD_TOO_LARGE)?;
        if next_length > limit {
            return Err(axum::http::StatusCode::PAYLOAD_TOO_LARGE);
        }
        bytes.extend_from_slice(&chunk);
        last_progress_at = Instant::now();
    }
    let bytes = bytes.freeze();
    parts.headers.remove(axum::http::header::TRANSFER_ENCODING);
    parts.headers.insert(
        axum::http::header::CONTENT_LENGTH,
        axum::http::HeaderValue::from_str(&bytes.len().to_string())
            .map_err(|_| axum::http::StatusCode::BAD_REQUEST)?,
    );
    let request = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));

    Ok(next.run(request).await)
}

#[cfg(test)]
fn merge_application_routers(
    base_router: Router,
    ds_router: Router,
    db_pool: PgPool,
    ingress_body_policy: IngressBodyPolicy,
) -> Router {
    merge_application_routers_with_cors(
        base_router,
        ds_router,
        db_pool,
        ingress_body_policy,
        &config::CorsConfig::default(),
    )
}

/// Applies `tower_http::cors::CorsLayer` to all browser requests and genuine
/// CORS preflights (`OPTIONS` carrying both `Origin` and
/// `Access-Control-Request-Method`), while letting non-CORS `OPTIONS` requests
/// traverse the normal router and ingress middleware stack per the Fetch spec.
async fn cors_middleware(
    axum::extract::State(cors_layer): axum::extract::State<tower_http::cors::CorsLayer>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use tower::{Layer, Service};

    let path = request.uri().path();
    if !path.starts_with("/xrpc/") && path != "/rendezvous" && !path.starts_with("/rendezvous/") {
        return next.run(request).await;
    }
    let is_options = request.method() == axum::http::Method::OPTIONS;
    let is_cors_preflight = is_options
        && request.headers().contains_key(axum::http::header::ORIGIN)
        && request
            .headers()
            .contains_key(axum::http::header::ACCESS_CONTROL_REQUEST_METHOD);
    if is_options && !is_cors_preflight {
        return next.run(request).await;
    }

    let mut service = cors_layer.layer(next);
    std::future::poll_fn(|cx| service.poll_ready(cx))
        .await
        .unwrap_or_else(|err| match err {});
    let mut response = service
        .call(request)
        .await
        .unwrap_or_else(|err| match err {});
    if is_cors_preflight && response.status() == axum::http::StatusCode::OK {
        *response.status_mut() = axum::http::StatusCode::NO_CONTENT;
    }
    response
}

fn merge_application_routers_with_cors(
    base_router: Router,
    ds_router: Router,
    db_pool: PgPool,
    ingress_body_policy: IngressBodyPolicy,
    cors_config: &config::CorsConfig,
) -> Router {
    base_router
        .merge(ds_router)
        .layer(axum::middleware::from_fn_with_state(
            middleware::idempotency::IdempotencyLayer::new(db_pool),
            middleware::idempotency::idempotency_middleware,
        ))
        // The path-aware outer buffer enforces the narrower effective limit.
        // Configure the extractor ceiling to the largest valid route (16 MiB for direct request)
        // so it cannot re-reject a body already accepted by that policy.
        .layer(DefaultBodyLimit::max(CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            ingress_body_policy.clone(),
            buffer_limited_request_body,
        ))
        .layer(axum::middleware::from_fn_with_state(
            ingress_body_policy,
            enforce_ingress_body_budget,
        ))
        .layer(axum::middleware::from_fn(
            middleware::rate_limit::rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn(
            middleware::response_content_type::response_content_type_middleware,
        ))
        .layer(axum::middleware::from_fn(
            middleware::logging::log_headers_middleware,
        ))
        .layer(axum::middleware::from_fn(metrics::track_request_metrics))
        .layer(axum::middleware::from_fn_with_state(
            cors_config.layer(),
            cors_middleware,
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
                let path = catbird_server::rendezvous::redact_rendezvous_path(request.uri().path());
                tracing::debug_span!("request", method = %request.method(), path = %path)
            }),
        )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load environment variables from .env file
    dotenvy::dotenv().ok();

    // Initialize tracing with production-safe defaults
    // Default to warn in production, debug in development
    let log_level = std::env::var("RUST_LOG").unwrap_or_else(|_| {
        #[cfg(debug_assertions)]
        {
            "debug".to_string()
        }

        #[cfg(not(debug_assertions))]
        {
            "warn".to_string()
        }
    });

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(&log_level))
        .with(tracing_subscriber::fmt::layer().json())
        .init();

    tracing::info!("Starting Catbird MLS Server");

    let is_production = is_production_environment();
    tracing::info!(is_production, "Runtime environment detected");

    // Log authentication configuration at startup
    tracing::info!(
        enforce_lxm = %std::env::var("ENFORCE_LXM").unwrap_or_else(|_| "true".to_string()),
        enforce_jti = %std::env::var("ENFORCE_JTI").unwrap_or_else(|_| "true".to_string()),
        jti_ttl_seconds = %std::env::var("JTI_TTL_SECONDS").unwrap_or_else(|_| "360".to_string()),
        "Authentication configuration loaded"
    );

    auth::validate_jti_ttl_startup(std::env::var("JTI_TTL_SECONDS").ok().as_deref())
        .unwrap_or_else(|error| panic!("Refusing to start: {error}"));

    let trusted_proxy_header =
        middleware::rate_limit::validate_trusted_proxy_client_ip_header_startup(
            std::env::var("TRUSTED_PROXY_CLIENT_IP_HEADER")
                .ok()
                .as_deref(),
        )
        .unwrap_or_else(|error| panic!("Refusing to start: {error}"));
    tracing::info!(
        trusted_proxy_client_ip_header = trusted_proxy_header.as_str(),
        "Trusted proxy client IP header mode configured"
    );

    let enable_metrics = truthy_env_var("ENABLE_METRICS");
    metrics::validate_metrics_startup(
        enable_metrics,
        std::env::var("METRICS_TOKEN").ok().as_deref(),
    )
    .unwrap_or_else(|error| panic!("Refusing to start: {error}"));

    validate_direct_xrpc_proxy_startup(
        is_production,
        cfg!(not(debug_assertions)),
        std::env::var_os("ENABLE_DIRECT_XRPC_PROXY").is_some(),
    )
    .unwrap_or_else(|error| panic!("Refusing to start: {error}"));

    if is_production {
        if truthy_env_var("ALLOW_UNSAFE_AUTH") {
            panic!(
                "Refusing to start in production: ALLOW_UNSAFE_AUTH=true is forbidden in production."
            );
        }
        if truthy_env_var("FEDERATION_ALLOW_INSECURE_HTTP") {
            panic!(
                "Refusing to start in production: FEDERATION_ALLOW_INSECURE_HTTP=true is forbidden."
            );
        }
        if std::env::var("REDIS_ENCRYPTION_KEY").is_err() {
            panic!("Refusing to start in production: REDIS_ENCRYPTION_KEY is required.");
        }
        if std::env::var("SERVICE_DID")
            .map(|v| v.is_empty())
            .unwrap_or(true)
        {
            panic!(
                "Refusing to start in production: SERVICE_DID is not configured. \
                 This is required for JWT audience validation."
            );
        }
    }

    // Check LXM/JTI enforcement safety
    let enforce_lxm = std::env::var("ENFORCE_LXM")
        .map(|value| auth::auth_enforcement_flag_enabled(&value))
        .unwrap_or(true);
    let enforce_jti = std::env::var("ENFORCE_JTI")
        .map(|value| auth::auth_enforcement_flag_enabled(&value))
        .unwrap_or(true);

    if !enforce_lxm || !enforce_jti {
        let allow_unsafe = truthy_env_var("ALLOW_UNSAFE_AUTH");
        if allow_unsafe {
            if is_production {
                panic!(
                    "Refusing to start in production with LXM/JTI disabled and ALLOW_UNSAFE_AUTH=true."
                );
            }
            tracing::warn!(
                enforce_lxm,
                enforce_jti,
                "⚠️ AUTH SAFETY OVERRIDE: LXM/JTI enforcement disabled with ALLOW_UNSAFE_AUTH=true. This is NOT safe for production."
            );
        } else {
            panic!(
                "Refusing to start: LXM enforcement={}, JTI enforcement={}. \
                 Anti-replay protections are disabled. Set ALLOW_UNSAFE_AUTH=true to override (NOT recommended for production).",
                enforce_lxm, enforce_jti
            );
        }
    }

    // Receipt issuance is a startup prerequisite for clean chat. Validate it
    // before opening the database or starting any worker.
    let fed_config = federation::FederationConfig::from_env();
    tracing::info!(
        federation_enabled = fed_config.enabled,
        federation_mode = fed_config.mode.as_str(),
        self_did = %fed_config.self_did,
        self_endpoint = %fed_config.self_endpoint,
        "Federation config loaded"
    );
    // The one receipt signer: the commit sequencer, the chat runtime and the
    // group relay all issue with this validated key, or none of them do.
    let receipt_signer = fed_config
        .receipt_signer()
        .unwrap_or_else(|error| panic!("Invalid sequencer receipt configuration: {error}"))
        .map(Arc::new);
    validate_receipt_startup(
        truthy_env_var("CHAT_CUTOVER_ENABLED") || fed_config.enabled,
        receipt_signer.is_some(),
    )
    .unwrap_or_else(|error| panic!("Refusing to start: {error}"));

    // Offline DID fixtures (strictly gated to APP_ENV=test). Install the HTTPS
    // fixture resolver first so seeded documents land in its cache.
    #[cfg(feature = "test-support")]
    if let Err(e) = install_test_https_did_resolver_from_env() {
        panic!("Failed to install the test HTTPS DID resolver: {e}");
    }
    #[cfg(feature = "test-support")]
    if let Err(e) = auth::load_test_did_fixtures_from_env().await {
        panic!("Failed to load test DID document fixtures: {e}");
    }

    let server_bind = config::ServerBindConfig::from_env()?;
    let cors_config = config::CorsConfig::from_env()?;

    // Initialize metrics
    let metrics_recorder = metrics::MetricsRecorder::new();
    let metrics_handle = metrics_recorder.handle().clone();
    tracing::info!("Metrics initialized");

    // Initialize database
    let db_pool = db::init_db_default().await?;
    metrics::record_db_pool_stats(&db_pool);
    {
        let pool_for_metrics = db_pool.clone();
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(10));
            loop {
                ticker.tick().await;
                metrics::record_db_pool_stats(&pool_for_metrics);
            }
        });
    }
    tracing::info!("Database initialized");

    #[cfg(feature = "compat-servers")]
    let recovery_shares =
        prepare_recovery_shares(&db_pool, truthy_env_var("CHAT_CUTOVER_ENABLED")).await?;

    // Initialize SSE state for realtime events
    let sse_buffer_size = std::env::var("SSE_BUFFER_SIZE")
        .unwrap_or_else(|_| "128".to_string())
        .parse()
        .unwrap_or(128);
    let sse_state = Arc::new(realtime::SseState::new(sse_buffer_size));
    tracing::info!("SSE state initialized with buffer size {}", sse_buffer_size);

    let federation_outbox_pool = db_pool.clone();
    tokio::spawn(async move {
        workers::run_federation_outbox_worker(federation_outbox_pool).await;
    });
    tracing::info!("Federation outbox worker started");

    // Spawn rate limiter cleanup worker (clean up stale buckets every 5 minutes)
    tokio::spawn(async move {
        let mut interval_timer = interval(Duration::from_secs(300));
        loop {
            interval_timer.tick().await;
            let max_age = Duration::from_secs(600);
            middleware::rate_limit::DID_RATE_LIMITER
                .cleanup_old_buckets(max_age)
                .await;
            middleware::rate_limit::FEDERATION_DS_RATE_LIMITER
                .cleanup_old_buckets(max_age)
                .await;
            middleware::rate_limit::IP_LIMITER
                .cleanup_old_buckets(max_age)
                .await;
            tracing::debug!("Rate limiter cleanup completed");
        }
    });
    tracing::info!("Rate limiter cleanup worker started");

    // Cleanup shared JTI replay store entries
    let replay_cleanup_pool = db_pool.clone();
    tokio::spawn(async move {
        let mut interval_timer = interval(Duration::from_secs(300));
        loop {
            interval_timer.tick().await;
            match auth::cleanup_expired_jti_nonces(&replay_cleanup_pool).await {
                Ok(rows) => tracing::debug!(rows, "Shared JTI nonce cleanup completed"),
                Err(e) => tracing::warn!(error = %e, "Shared JTI nonce cleanup failed"),
            }
        }
    });
    tracing::info!("Shared JTI cleanup worker started");

    // ── Federation setup ──────────────────────────────────────────────

    let http_client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(
            fed_config.outbound_connect_timeout_secs,
        ))
        .timeout(std::time::Duration::from_secs(
            fed_config.outbound_timeout_secs,
        ))
        .user_agent("catbird-mls-ds/1.0")
        .build()
        .expect("Failed to build HTTP client");

    // ── Operator moderation (Ozone takedown labels) ─────────────────────
    let moderation_cfg = catbird_server::moderation::ModerationLabelConfig::from_env();
    catbird_server::moderation::set_enforcement_enabled(moderation_cfg.is_some());
    match catbird_server::moderation::prune_to_config(&db_pool, moderation_cfg.as_ref()).await {
        Ok(0) => {}
        Ok(rows) => tracing::info!(rows, "dropped moderation labels no longer enforced"),
        Err(error) => tracing::error!(%error, "pruning moderation labels failed"),
    }
    match moderation_cfg {
        Some(moderation_cfg) => {
            tokio::spawn(catbird_server::moderation::run_label_poller(
                db_pool.clone(),
                http_client.clone(),
                moderation_cfg,
            ));
        }
        None if is_production => {
            tracing::warn!("MODERATION_LABELER_DID/URL unset: Ozone takedowns are NOT enforced")
        }
        None => tracing::info!("Ozone moderation labels not configured"),
    }

    let resolver = federation::DsResolver::new(
        db_pool.clone(),
        http_client.clone(),
        fed_config.self_did.clone(),
        fed_config.self_endpoint.clone(),
        fed_config.default_ds.clone(),
        fed_config.endpoint_cache_ttl_secs,
    );
    #[cfg(feature = "test-support")]
    let resolver = catbird_server::chat_protocol::test_support::with_federation_test_user_routes(
        resolver,
        &fed_config,
    )
    .map_err(anyhow::Error::msg)?;
    let resolver = Arc::new(resolver);

    let service_auth = if let Some(key_pem) = &fed_config.signing_key_pem {
        match federation::ServiceAuthClient::from_es256_pem(
            fed_config.self_did.clone(),
            key_pem.as_bytes(),
            None,
        ) {
            Ok(auth) => {
                tracing::info!(
                    self_did = %fed_config.self_did,
                    "Federation service auth client initialized"
                );
                Some(Arc::new(auth))
            }
            Err(e) => {
                panic!(
                    "Failed to create federation service auth client from configured signing key: {}",
                    e
                );
            }
        }
    } else {
        None
    };

    if is_production && fed_config.enabled && service_auth.is_none() {
        panic!(
            "Refusing to start in production: federation is enabled but SIGNING_KEY_PEM is not configured."
        );
    }

    let ack_signer = fed_config.signing_key_pem.as_ref().and_then(|key_pem| {
        match federation::AckSigner::from_pem(key_pem, fed_config.self_did.clone()) {
            Ok(signer) => {
                tracing::info!("AckSigner initialized for delivery acknowledgments");
                Some(Arc::new(signer))
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to create AckSigner, delivery acks disabled");
                None
            }
        }
    });

    let outbound = Arc::new(federation::outbound::OutboundClient::new(
        fed_config.outbound_connect_timeout_secs,
        fed_config.outbound_timeout_secs,
    ));

    let auth_middleware = auth::shared_auth_middleware();

    let outbound_queue = Arc::new(federation::queue::OutboundQueue::new(
        db_pool.clone(),
        auth_middleware.clone(),
        resolver.clone(),
    ));
    let commit_submitter = if fed_config.enabled {
        let auth = service_auth.as_ref().unwrap_or_else(|| {
            panic!(
                "Refusing to start: federation is enabled but service_auth is unavailable for RemoteCommitSubmitter"
            );
        });
        Some(Arc::new(
            federation::commit_submitter::RemoteCommitSubmitter::new(
                resolver.clone(),
                outbound.clone(),
                auth.clone(),
                auth_middleware.clone(),
            ),
        ))
    } else {
        None
    };

    let receipt_did_document = if receipt_signer.is_some() {
        Some(
            serde_json::from_str(
                fed_config
                    .receipt_did_document_json
                    .as_deref()
                    .expect("validated issue mode has a DID document"),
            )
            .expect("validated issue-mode DID document is JSON"),
        )
    } else {
        None
    };
    if let Some(signer) = &receipt_signer {
        tracing::info!(
            verification_method = signer.key_id(),
            "Dedicated receipt signer initialized"
        );
    }

    let sequencer = Arc::new(
        federation::Sequencer::new(db_pool.clone(), fed_config.self_did.clone())
            .with_receipt_signer(receipt_signer.clone()),
    );

    let sequencer_transfer = Arc::new(federation::SequencerTransfer::new(
        db_pool.clone(),
        fed_config.self_did.clone(),
    ));

    tracing::info!("Federation components initialized");

    let device_client = Arc::new(federation::DeviceRecordClient::new(
        http_client.clone(),
        resolver.clone(),
    ));

    let shutdown_token = tokio_util::sync::CancellationToken::new();

    #[cfg(feature = "compat-servers")]
    let shared_space_runtime =
        catbird_server::space_host::SpaceHostConfig::from_env().map(|space_cfg| {
            tracing::info!(
                authority_did = %space_cfg.authority_did,
                "Option A Conversation SpaceHost enabled (com.atproto.space.*)"
            );
            Arc::new(catbird_server::space_host::SpaceHostRuntime::new(
                db_pool.clone(),
                space_cfg,
            ))
        });

    #[cfg_attr(not(feature = "compat-servers"), allow(unused_mut))]
    let mut chat_runtime = catbird_server::handlers::chat::ChatRuntime::from_env_with_federation(
        sse_state.clone(),
        resolver.clone(),
        commit_submitter,
        receipt_signer.clone(),
    )
    .unwrap_or_else(|error| {
        tracing::error!("clean-chat runtime configuration rejected: {error}");
        std::process::exit(1);
    });
    #[cfg(feature = "compat-servers")]
    if let Some(space_rt) = shared_space_runtime.as_ref() {
        chat_runtime = chat_runtime.with_space_host_runtime(Arc::clone(space_rt));
    }
    #[cfg(feature = "compat-servers")]
    if let Some((crypto, tombstones)) = recovery_shares {
        chat_runtime = chat_runtime.with_recovery_shares(crypto, tombstones);
    }
    let chat_runtime = Arc::new(chat_runtime);

    #[cfg(feature = "test-support")]
    if truthy_env_var("FEDERATION_TEST_INITIALIZE_CHAT_FENCE") {
        init_federation_test_chat_fence(&db_pool)
            .await
            .unwrap_or_else(|error| {
                tracing::error!("federation test chat fence initialization failed: {error}");
                std::process::exit(1);
            });
    }

    #[cfg(not(feature = "test-support"))]
    if truthy_env_var("FEDERATION_TEST_INITIALIZE_CHAT_FENCE") {
        panic!("FEDERATION_TEST_INITIALIZE_CHAT_FENCE is not supported without the test-support feature");
    }

    if chat_runtime.cutover_enabled() {
        #[cfg(feature = "test-support")]
        {
            let key_id = std::env::var("CHAT_CURSOR_KEY_ID").unwrap_or_else(|_| {
                tracing::error!("CHAT_CURSOR_KEY_ID disappeared after runtime validation");
                std::process::exit(1);
            });
            maybe_initialize_chat_fence_for_test(&db_pool, key_id.trim())
                .await
                .unwrap_or_else(|error| {
                    tracing::error!("clean-chat test fence initialization failed: {error}");
                    std::process::exit(1);
                });
        }

        chat_runtime
            .validate_protocol_fence(&db_pool)
            .await
            .unwrap_or_else(|error| {
                tracing::error!("clean-chat protocol fence rejected: {error}");
                std::process::exit(1);
            });
        chat_runtime.ensure_event_coordinator_started(&db_pool);
        tracing::info!("Clean-chat device dispatch event coordinator started (cutover enabled)");
        let chat_expiry_pool = db_pool.clone();
        let chat_expiry_runtime = chat_runtime.clone();
        tokio::spawn(async move {
            catbird_server::handlers::chat::run_chat_expiry_sweeper(
                chat_expiry_pool,
                chat_expiry_runtime,
            )
            .await;
        });
        tracing::info!("Clean-chat expiry sweeper worker started (cutover enabled)");

        if chat_runtime.request_push_enabled() {
            let request_push_pool = db_pool.clone();
            let request_push_runtime = chat_runtime.clone();
            tokio::spawn(async move {
                catbird_server::workers::run_request_push_worker(
                    request_push_pool,
                    request_push_runtime,
                )
                .await;
            });
            tracing::info!("Direct-request push outbox worker started");
        } else {
            tracing::info!(
                "Direct-request push outbox worker NOT started (CHAT_REQUEST_PUSH_ENABLED is off)"
            );
        }
    } else {
        tracing::info!(
            "Clean-chat expiry sweeper worker NOT started (CHAT_CUTOVER_ENABLED is off)"
        );
    }

    let app_state = AppState {
        db_pool: db_pool.clone(),
        sse_state,
        federation_config: fed_config.clone(),
        resolver,
        service_auth: service_auth.clone(),
        outbound: outbound.clone(),
        outbound_queue: outbound_queue.clone(),
        sequencer,
        sequencer_transfer,
        ack_signer,
        device_client,
        chat_runtime,
    };

    if fed_config.enabled {
        if let Some(ref auth) = service_auth {
            let queue_clone = outbound_queue.clone();
            let outbound_clone = outbound.clone();
            let auth_clone = auth.clone();
            let worker_shutdown = shutdown_token.child_token();

            let auth_fn: federation::queue::OutboundAuthSignFn =
                Arc::new(move |target: &str, method: &str| {
                    auth_clone
                        .sign_request(target, method)
                        .map_err(|e| e.to_string())
                });

            tokio::spawn(async move {
                queue_clone
                    .run_worker(outbound_clone, auth_fn, worker_shutdown)
                    .await;
            });
            tracing::info!("Federation outbound queue worker started");

            let reconcile_pool = db_pool.clone();
            let reconcile_resolver = app_state.resolver.clone();
            let reconcile_outbound = outbound.clone();
            let reconcile_shutdown = shutdown_token.child_token();
            let reconcile_self_did = fed_config.self_did.clone();
            let auth_clone = auth.clone();
            let reconcile_auth_fn: federation::queue::OutboundAuthSignFn =
                Arc::new(move |target: &str, method: &str| {
                    auth_clone
                        .sign_request(target, method)
                        .map_err(|e| e.to_string())
                });

            tokio::spawn(async move {
                federation::reconciliation::run_reconciliation_worker(
                    reconcile_pool,
                    reconcile_resolver,
                    reconcile_outbound,
                    reconcile_auth_fn,
                    reconcile_self_did,
                    reconcile_shutdown,
                )
                .await;
            });
            tracing::info!("Federation reconciliation worker started");
        } else {
            tracing::warn!(
                "Federation enabled but no service auth configured; federation workers not started"
            );
        }
    }

    let metrics_router = if enable_metrics {
        Router::new()
            .route("/metrics", get(metrics::metrics_handler))
            .with_state(metrics_handle)
    } else {
        Router::new()
    };

    let base_router = Router::new()
        .route("/health", get(health::health))
        .route("/health/live", get(health::liveness))
        .route("/health/ready", get(health::readiness))
        .merge(receipt_did_document_router(receipt_did_document))
        .merge(metrics_router)
        .with_state(app_state.clone());

    #[cfg(debug_assertions)]
    let base_router = {
        let mut base_router = base_router;
        if !is_production && truthy_env_var("ENABLE_DIRECT_XRPC_PROXY") {
            let upstream = std::env::var("UPSTREAM_XRPC_BASE")
                .unwrap_or_else(|_| "http://127.0.0.1:3000".to_string());
            let proxy_state = xrpc_proxy::ProxyState::try_new_loopback(&upstream)
                .unwrap_or_else(|error| panic!("Refusing to start debug XRPC proxy: {error}"));
            let proxy_router = Router::new()
                .route("/xrpc/*rest", any(xrpc_proxy::proxy))
                .with_state(proxy_state);
            base_router = base_router.merge(proxy_router);
            tracing::warn!("⚠️  ENABLE_DIRECT_XRPC_PROXY is enabled (NON-PROD DEBUG BUILD ONLY); loopback /xrpc/* proxy is active");
        }
        base_router
    };

    let ds_router = Router::new()
        .route(
            "/xrpc/blue.catbird.mlsDS.deliverMessage",
            post(handlers::ds::deliver_message),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.deliverWelcome",
            post(handlers::ds::deliver_welcome),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.submitCommit",
            post(handlers::ds::submit_commit),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.fetchKeyPackage",
            get(handlers::ds::fetch_key_package),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getConvoDigest",
            get(handlers::ds::get_convo_digest),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getConvoEvents",
            get(handlers::ds::get_convo_events),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.transferSequencer",
            post(handlers::ds::transfer_sequencer),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.healthCheck",
            get(handlers::ds::health_check),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getFederationPeers",
            get(handlers::get_federation_peers),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.upsertFederationPeer",
            post(handlers::upsert_federation_peer),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.deleteFederationPeer",
            post(handlers::delete_federation_peer),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.getFederationMode",
            get(handlers::get_federation_mode),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.setFederationMode",
            post(handlers::set_federation_mode),
        )
        .route(
            "/xrpc/blue.catbird.mlsDS.resolveDeliveryService",
            get(handlers::resolve_delivery_service::resolve),
        )
        .with_state(app_state.clone());

    let ds_router = ds_router.merge(catbird_server::federation::group_relay::group_relay_router(
        catbird_server::federation::group_relay::GroupRelayState::for_production(
            db_pool.clone(),
            fed_config.self_did.clone(),
            receipt_signer,
            app_state.chat_runtime.push_gateway_client().cloned(),
            Arc::clone(&app_state.chat_runtime),
        ),
    ));

    let chat_router =
        catbird_server::handlers::chat::chat_router::<AppState>().with_state(app_state.clone());
    let base_router = base_router.merge(chat_router);

    #[cfg(feature = "compat-servers")]
    let base_router = mount_space_host_router_with_runtime(base_router, shared_space_runtime);

    #[cfg(feature = "compat-servers")]
    let partridge_enabled =
        truthy_env_var("PARTRIDGE_ENABLED") || truthy_env_var("LABYRINTH_ENABLED");
    #[cfg(feature = "compat-servers")]
    if partridge_enabled {
        tracing::info!(
            "Partridge recovery/epoch-head directory enabled (blue.catbird.partridge.*)"
        );
        tokio::spawn(catbird_server::labyrinth::repo::retention::gc_worker(
            db_pool.clone(),
            std::time::Duration::from_secs(3600),
        ));
    }
    #[cfg(feature = "compat-servers")]
    let base_router = mount_partridge_router(base_router, app_state.clone(), partridge_enabled);

    let rendezvous_base_url = std::env::var("RENDEZVOUS_PUBLIC_URL")
        .ok()
        .or_else(|| std::env::var("PUBLIC_URL").ok());
    let rendezvous_state = catbird_server::rendezvous::RendezvousState::new(rendezvous_base_url);
    rendezvous_state.spawn_sweeper(std::time::Duration::from_secs(30));
    let base_router = base_router.merge(catbird_server::rendezvous::rendezvous_router(
        rendezvous_state,
    ));

    tracing::info!(
        cors_allowed_origins = %cors_config.summary(),
        "CORS configuration loaded"
    );

    let app = merge_application_routers_with_cors(
        base_router,
        ds_router,
        db_pool.clone(),
        IngressBodyPolicy::from_env(),
        &cors_config,
    );

    let addr = server_bind.socket_addr();
    tracing::info!("Server listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("failed to install SIGTERM handler");
            tokio::select! {
                _ = ctrl_c => tracing::info!("Received SIGINT, shutting down"),
                _ = sigterm.recv() => tracing::info!("Received SIGTERM, shutting down"),
            }
        }
        #[cfg(not(unix))]
        {
            ctrl_c.await.ok();
            tracing::info!("Received SIGINT, shutting down");
        }

        shutdown_token.cancel();
    })
    .await?;

    Ok(())
}

#[cfg(feature = "test-support")]
async fn maybe_initialize_chat_fence_for_test(
    pool: &PgPool,
    cursor_key_id: &str,
) -> Result<(), String> {
    let app_env = std::env::var("APP_ENV").unwrap_or_default();
    let init_flag = std::env::var("FEDERATION_TEST_INITIALIZE_CHAT_FENCE").unwrap_or_default();
    if app_env != "test" || init_flag != "true" {
        return Ok(());
    }

    if cursor_key_id.is_empty() {
        return Err("cursor_key_id cannot be empty for chat fence initialization".to_string());
    }

    let existing: Option<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT protocol_instance_id, cursor_key_id, protocol_version \
         FROM chat.protocol_instances WHERE singleton = TRUE",
    )
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("failed to query protocol_instances: {e}"))?;

    let protocol_instance_id = match existing {
        Some((id, existing_key, version)) => {
            if version != "1" {
                return Err(format!(
                    "existing protocol_instances row has invalid version '{version}' (expected '1')"
                ));
            }
            if existing_key != cursor_key_id {
                return Err(format!(
                    "existing protocol_instances cursor_key_id '{existing_key}' does not match expected '{cursor_key_id}'"
                ));
            }
            id
        }
        None => {
            let new_id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO chat.protocol_instances (singleton, protocol_version, protocol_instance_id, cursor_key_id, created_at) \
                 VALUES (TRUE, '1', $1, $2, clock_timestamp()) \
                 ON CONFLICT (singleton) DO NOTHING",
            )
            .bind(new_id)
            .bind(cursor_key_id)
            .execute(pool)
            .await
            .map_err(|e| format!("failed to insert protocol_instances: {e}"))?;

            let (id, key, version): (uuid::Uuid, String, String) = sqlx::query_as(
                "SELECT protocol_instance_id, cursor_key_id, protocol_version \
                 FROM chat.protocol_instances WHERE singleton = TRUE",
            )
            .fetch_one(pool)
            .await
            .map_err(|e| format!("failed to fetch protocol_instances after insert: {e}"))?;

            if version != "1" || key != cursor_key_id {
                return Err("protocol_instances insert/fetch invariant violation".to_string());
            }
            id
        }
    };

    let existing_retention: Option<(uuid::Uuid, i64)> = sqlx::query_as(
        "SELECT protocol_instance_id, retained_floor \
         FROM chat.event_retention WHERE protocol_instance_id = $1",
    )
    .bind(protocol_instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("failed to query event_retention: {e}"))?;

    match existing_retention {
        Some((ret_id, floor)) => {
            if ret_id != protocol_instance_id {
                return Err("event_retention protocol_instance_id mismatch".to_string());
            }
            if floor != 0 {
                return Err(format!(
                    "event_retention retained_floor is {floor} (expected 0)"
                ));
            }
        }
        None => {
            sqlx::query(
                "INSERT INTO chat.event_retention (protocol_instance_id, retained_floor, updated_at) \
                 VALUES ($1, 0, clock_timestamp()) \
                 ON CONFLICT (protocol_instance_id) DO NOTHING",
            )
            .bind(protocol_instance_id)
            .execute(pool)
            .await
            .map_err(|e| format!("failed to insert event_retention: {e}"))?;

            let (ret_id, floor): (uuid::Uuid, i64) = sqlx::query_as(
                "SELECT protocol_instance_id, retained_floor \
                 FROM chat.event_retention WHERE protocol_instance_id = $1",
            )
            .bind(protocol_instance_id)
            .fetch_one(pool)
            .await
            .map_err(|e| format!("failed to fetch event_retention after insert: {e}"))?;

            if ret_id != protocol_instance_id || floor != 0 {
                return Err("event_retention insert/fetch invariant violation".to_string());
            }
        }
    }

    tracing::info!(
        protocol_instance_id = %protocol_instance_id,
        "Clean-chat test infrastructure fence initialized/verified"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, Bytes},
        http::{Method, Request, StatusCode},
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tower::ServiceExt;

    #[test]
    fn chat_or_federation_receipt_issuance_requires_signer_at_startup() {
        assert_eq!(
            validate_receipt_startup(true, false),
            Err(
                "chat or federation receipt issuance requires RECEIPT_ISSUANCE_MODE=issue and a valid receipt signer"
            )
        );
        assert_eq!(validate_receipt_startup(true, true), Ok(()));
        assert_eq!(validate_receipt_startup(false, false), Ok(()));
    }

    async fn consume_body(body: Bytes) -> StatusCode {
        let _ = body;
        StatusCode::NO_CONTENT
    }

    #[test]
    fn clean_chat_body_limit_tiers_match_declared_artifact_sizes() {
        // enroll/replenish carry up to 100 KeyPackages
        // (`blue.catbird.chat.defs#keyPackageArtifact.bytes` maxLength 65536 ×
        // `keyPackages` maxLength 100), base64-expanded — the 12 MiB tier (OQ-10).
        assert_eq!(
            request_body_limit("/xrpc/blue.catbird.chat.enrollDevice"),
            CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES
        );
        assert_eq!(
            request_body_limit("/xrpc/blue.catbird.chat.replenishKeyPackages"),
            CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES
        );
        // Small signed-body procedures fall through to the default tier.
        assert_eq!(
            request_body_limit("/xrpc/blue.catbird.chat.revokeDevice"),
            DEFAULT_REQUEST_BODY_LIMIT_BYTES
        );
    }

    #[tokio::test]
    async fn receipt_did_route_serves_only_the_startup_validated_document() {
        let document = serde_json::json!({
            "id": "did:web:chat.catbird.blue",
            "verificationMethod": [{
                "id": federation::RECEIPT_VERIFICATION_METHOD,
                "controller": "did:web:chat.catbird.blue",
                "type": "Multikey",
                "publicKeyMultibase": "zPublishedByOperations"
            }]
        });
        let app: Router = receipt_did_document_router(Some(document.clone()));
        let response = app
            .oneshot(
                Request::get(catbird_server::identity::DID_WEB_WELL_KNOWN_PATH)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("bounded response body");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).expect("DID JSON"),
            document
        );

        let disabled: Router = receipt_did_document_router(None);
        let response = disabled
            .oneshot(
                Request::get(catbird_server::identity::DID_WEB_WELL_KNOWN_PATH)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    async fn require_normalized_framing(headers: axum::http::HeaderMap, body: Bytes) -> StatusCode {
        let content_length = headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        if headers.contains_key(axum::http::header::TRANSFER_ENCODING)
            || content_length != Some(body.len())
        {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::NO_CONTENT
        }
    }

    fn lazy_test_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1/unused")
            .expect("lazy pool")
    }

    fn test_ingress_policy() -> IngressBodyPolicy {
        IngressBodyPolicy::new(
            Arc::new(Semaphore::new(INGRESS_BODY_BUDGET_MIB)),
            Duration::from_secs(1),
        )
    }

    #[test]
    fn empty_mutation_reserves_no_memory_budget() {
        let empty = Request::post("/write")
            .body(Body::empty())
            .expect("request");
        let nonempty = Request::post("/write")
            .body(Body::from("{}"))
            .expect("request");

        assert_eq!(ingress_body_permits(&empty), 0);
        assert_eq!(ingress_body_permits(&nonempty), 1);
    }

    #[test]
    fn large_mls_json_routes_preserve_binary_contracts() {
        const MAX_MLS_ARTIFACT_BYTES: usize = 10 * 1024 * 1024;
        let base64_bytes = 4 * MAX_MLS_ARTIFACT_BYTES.div_ceil(3);
        assert!(SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES > base64_bytes);

        for path in [
            "/xrpc/blue.catbird.mlsDS.deliverMessage",
            "/xrpc/blue.catbird.mlsDS.deliverWelcome",
            "/xrpc/blue.catbird.mlsDS.submitCommit",
        ] {
            assert_eq!(
                request_body_limit(path),
                SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES
            );
        }
        for path in [
            "/xrpc/blue.catbird.chat.enrollDevice",
            "/xrpc/blue.catbird.chat.replenishKeyPackages",
        ] {
            assert_eq!(
                request_body_limit(path),
                CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES
            );
        }
    }

    #[test]
    fn large_route_caps_fit_weighted_global_budget() {
        for (path, expected_permits) in [
            ("/xrpc/blue.catbird.mlsDS.deliverMessage", 15),
            ("/xrpc/blue.catbird.chat.enrollDevice", 12),
        ] {
            let limit = request_body_limit(path);
            let request = Request::post(path)
                .header(axum::http::header::CONTENT_LENGTH, limit)
                .body(Body::empty())
                .expect("request");
            assert_eq!(ingress_body_permits(&request), expected_permits, "{path}");
            assert!(expected_permits <= INGRESS_BODY_BUDGET_MIB as u32, "{path}");
        }
    }

    #[test]
    fn large_mls_routes_receive_extended_total_timeout() {
        let policy = IngressBodyPolicy {
            budget: Arc::new(Semaphore::new(INGRESS_BODY_BUDGET_MIB)),
            read_idle_timeout: Duration::from_secs(1),
            read_total_timeout: Duration::from_secs(2),
            large_body_total_timeout: Duration::from_secs(3),
        };

        assert_eq!(policy.total_timeout("/ordinary"), Duration::from_secs(2));
        for path in [
            "/xrpc/blue.catbird.chat.publishDirectRequest",
            "/xrpc/blue.catbird.mlsDS.deliverMessage",
            "/xrpc/blue.catbird.chat.enrollDevice",
        ] {
            assert_eq!(policy.total_timeout(path), Duration::from_secs(3), "{path}");
        }
    }

    #[tokio::test]
    async fn http_trace_omits_query_values_from_emitted_json() {
        #[derive(Clone)]
        struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);

        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = Capture(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || capture.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        // With a single registered dispatcher, tracing decides whether a new
        // callsite is enabled from the registering thread alone, so a concurrent
        // test without a subscriber would cache these callsites as disabled.
        // A second live dispatcher makes it ask every registered one.
        let _all_dispatchers = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::callsite::rebuild_interest_cache();
        let app = merge_application_routers(
            Router::new().route("/trace-check", get(|| async { StatusCode::NO_CONTENT })),
            Router::new(),
            lazy_test_pool(),
            IngressBodyPolicy::from_env(),
        );
        let response = app
            .oneshot(
                Request::get("/trace-check?ticket=private-test-marker")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("/trace-check"));
        assert!(logs.contains("started processing request"));
        assert!(!logs.contains("private-test-marker"));
    }

    #[tokio::test]
    async fn body_limit_covers_every_merged_router() {
        let base_router = Router::new().route("/base", post(consume_body));
        let ds_router = Router::new().route("/ds", post(consume_body));
        let app = merge_application_routers(
            base_router,
            ds_router,
            lazy_test_pool(),
            test_ingress_policy(),
        );

        for path in ["/base", "/ds"] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .body(Body::from(vec![0_u8; 4 * 1024 * 1024 + 1]))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
    }

    #[tokio::test]
    async fn clean_chat_enroll_body_limit_tier_is_enforced_through_merged_router() {
        // M-5: the 12 MiB key-package-batch tier (OQ-10) is not merely returned by
        // `request_body_limit` — it is actually ENFORCED by the merged router's
        // body-limit layer. `chat_router` is merged into the base router before
        // `merge_application_routers`, so register the enroll route on the base
        // router exactly as production assembly does.
        let base_router =
            Router::new().route("/xrpc/blue.catbird.chat.enrollDevice", post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        // Over the 12 MiB tier → 413.
        let over = app
            .clone()
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.enrollDevice")
                    .body(Body::from(vec![
                        0_u8;
                        CHAT_KEY_PACKAGE_BATCH_BODY_LIMIT_BYTES + 1
                    ]))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Above the 4 MiB default but within the 12 MiB tier → admitted (204),
        // proving the elevated tier is applied to this route, not the default.
        let within = app
            .clone()
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.enrollDevice")
                    .body(Body::from(vec![0_u8; 4 * 1024 * 1024 + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(within.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn direct_request_publication_tier_admits_exact_16mib_through_ingress() {
        // F4/T16: Nest forwards exact 16 MiB publications; the ingress layer
        // must admit exactly that (it used to cut them at the 4 MiB default,
        // which Nest surfaced as a 500) and refuse one byte more. The route
        // carries the same limit as its production registration.
        for path in [
            "/xrpc/blue.catbird.chat.publishDirectRequest",
            "/xrpc/blue.catbird.chat.publishDirectRequestKeys",
        ] {
            let base_router = Router::new().route(
                path,
                post(consume_body).layer(DefaultBodyLimit::max(16_777_216)),
            );
            let app = merge_application_routers(
                base_router,
                Router::new(),
                lazy_test_pool(),
                test_ingress_policy(),
            );
            for (size, status) in [
                (CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES, StatusCode::NO_CONTENT),
                (
                    CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES + 1,
                    StatusCode::PAYLOAD_TOO_LARGE,
                ),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::post(path)
                            .body(Body::from(vec![0_u8; size]))
                            .expect("request"),
                    )
                    .await
                    .expect("response");
                assert_eq!(response.status(), status, "{path} {size}");
            }
        }
    }

    #[tokio::test]
    async fn idempotency_policy_preserves_optional_contract_and_enrollment_bypass() {
        let base_router = Router::new()
            .route("/xrpc/blue.catbird.chat.sendMessage", post(consume_body))
            .route("/xrpc/blue.catbird.chat.enrollDevice", post(consume_body))
            .route(
                "/xrpc/blue.catbird.mlsDS.deliverMessage",
                post(consume_body),
            );
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        for path in [
            "/xrpc/blue.catbird.chat.enrollDevice",
            "/xrpc/blue.catbird.chat.sendMessage",
            "/xrpc/blue.catbird.mlsDS.deliverMessage",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header("Idempotency-Key", "   ")
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{path}");
        }
    }

    #[tokio::test]
    async fn oversized_mls_write_is_rejected_before_idempotency() {
        let base_router =
            Router::new().route("/xrpc/blue.catbird.chat.testPolicy", post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let body_length = DEFAULT_REQUEST_BODY_LIMIT_BYTES + 1;
        let response = app
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.testPolicy")
                    .header(axum::http::header::CONTENT_LENGTH, body_length)
                    .body(Body::from(vec![0_u8; body_length]))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn unknown_length_mls_write_is_bounded_before_idempotency() {
        let base_router =
            Router::new().route("/xrpc/blue.catbird.chat.testPolicy", post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let response = app
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.testPolicy")
                    .body(Body::from(vec![0_u8; DEFAULT_REQUEST_BODY_LIMIT_BYTES + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn unknown_length_body_is_consumed_before_idempotency_early_return() {
        let base_router =
            Router::new().route("/xrpc/blue.catbird.chat.testPolicy", post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );
        let body_was_polled = Arc::new(AtomicBool::new(false));
        let body_was_polled_by_stream = body_was_polled.clone();
        let body = Body::from_stream(futures::stream::once(async move {
            body_was_polled_by_stream.store(true, Ordering::SeqCst);
            Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"{}"))
        }));

        let response = app
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.testPolicy")
                    .body(body)
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(body_was_polled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn route_specific_upload_limit_reaches_idempotency_above_default() {
        let path = "/xrpc/blue.catbird.chat.publishDirectRequest";
        let base_router = Router::new().route(
            path,
            post(consume_body).layer(DefaultBodyLimit::max(CHAT_DIRECT_REQUEST_BODY_LIMIT_BYTES)),
        );
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let response = app
            .oneshot(
                Request::post(path)
                    .body(Body::from(vec![0_u8; 4 * 1024 * 1024 + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn valid_large_mls_wire_body_is_not_rejected_by_default_limit() {
        let path = "/xrpc/blue.catbird.mlsDS.deliverMessage";
        let ds_router = Router::new().route(path, post(consume_body));
        let app = merge_application_routers(
            Router::new(),
            ds_router,
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let response = app
            .oneshot(
                Request::post(path)
                    .body(Body::from(vec![0_u8; DEFAULT_REQUEST_BODY_LIMIT_BYTES + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");

        // A 413 here would prove the shared body limit still breaks the
        // established MLS wire contract. Missing idempotency remains valid.
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn large_mls_route_still_rejects_above_its_wire_budget() {
        let path = "/xrpc/blue.catbird.mlsDS.deliverMessage";
        let ds_router = Router::new().route(path, post(consume_body));
        let app = merge_application_routers(
            Router::new(),
            ds_router,
            lazy_test_pool(),
            test_ingress_policy(),
        );
        let body_length = SINGLE_MLS_ARTIFACT_BODY_LIMIT_BYTES + 1;

        let response = app
            .oneshot(
                Request::post(path)
                    .header(axum::http::header::CONTENT_LENGTH, body_length)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    // The server gives `x-mls-recovery-mode` no meaning: a key-package
    // request that carries it spends the pre-auth per-IP bucket like any
    // other request from its address.
    #[tokio::test]
    async fn recovery_mode_header_is_rate_limited_like_any_other_request() {
        let path = "/xrpc/blue.catbird.chat.replenishKeyPackages";
        let app = merge_application_routers(
            Router::new().route(path, post(consume_body)),
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );
        // An address no other test uses, so the shared per-IP limiter
        // starts this test with a full bucket.
        let client = SocketAddr::from(([198, 51, 100, 73], 443));
        let call = || {
            let mut request = Request::post(path)
                .header("x-mls-recovery-mode", "true")
                .body(Body::from("{}"))
                .expect("request");
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(client));
            app.clone().oneshot(request)
        };

        // The bucket refills slowly next to these calls, so it runs dry
        // within a bounded number of them. The test stops at the first
        // limited call: any later call races the refill.
        let mut throttled = None;
        for _ in 0..10_000 {
            let response = call().await.expect("response");
            if response.status() != StatusCode::NO_CONTENT {
                throttled = Some(response.status());
                break;
            }
        }
        assert_eq!(
            throttled.expect("requests carrying the header were never limited"),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    // The memory budget gate must refuse a body it cannot reserve at once,
    // and it must run before the body buffer reads anything.
    #[tokio::test]
    async fn exhausted_ingress_budget_rejects_post_before_polling_body() {
        let path = "/xrpc/blue.catbird.chat.replenishKeyPackages";
        let base_router = Router::new().route(path, post(consume_body));
        let exhausted_budget = Arc::new(Semaphore::new(1));
        let _held = exhausted_budget
            .clone()
            .try_acquire_owned()
            .expect("reserve test budget");
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            IngressBodyPolicy::new(exhausted_budget, Duration::from_secs(1)),
        );
        let body_was_polled = Arc::new(AtomicBool::new(false));
        let body_was_polled_by_stream = body_was_polled.clone();
        let body = Body::from_stream(futures::stream::once(async move {
            body_was_polled_by_stream.store(true, Ordering::SeqCst);
            Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"{}"))
        }));
        let mut request = Request::post(path).body(body).expect("request");
        // An address no other test uses, so the shared per-IP limiter lets
        // the request reach the budget gate.
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(SocketAddr::from((
                [198, 51, 100, 74],
                443,
            ))));

        let response = tokio::time::timeout(Duration::from_secs(1), app.oneshot(request))
            .await
            .expect("an exhausted budget must reject without waiting for permits")
            .expect("response");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body_was_polled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn bodyless_methods_bypass_exhausted_budget_and_body_buffering() {
        let exhausted_budget = Arc::new(Semaphore::new(1));
        let _held = exhausted_budget
            .clone()
            .try_acquire_owned()
            .expect("reserve test budget");
        let safe_routes = get(|| async { StatusCode::OK })
            .head(|| async { StatusCode::OK })
            .options(|| async { StatusCode::NO_CONTENT });
        let app = merge_application_routers(
            Router::new().route("/safe", safe_routes),
            Router::new(),
            lazy_test_pool(),
            IngressBodyPolicy::new(exhausted_budget, Duration::from_millis(20)),
        );

        for (method, expected) in [
            (Method::GET, StatusCode::OK),
            (Method::HEAD, StatusCode::OK),
            (Method::OPTIONS, StatusCode::NO_CONTENT),
        ] {
            let pending_body = Body::from_stream(futures::stream::pending::<
                Result<Bytes, std::convert::Infallible>,
            >());
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                app.clone().oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri("/safe")
                        .body(pending_body)
                        .expect("request"),
                ),
            )
            .await
            .expect("bodyless method must not poll a pending body")
            .expect("response");

            assert_eq!(response.status(), expected, "{method}");
        }
    }

    #[tokio::test]
    async fn progressing_body_may_exceed_one_idle_window_in_total() {
        let path = "/xrpc/blue.catbird.chat.enrollDevice";
        let base_router = Router::new().route(path, post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            IngressBodyPolicy::new(
                Arc::new(Semaphore::new(INGRESS_BODY_BUDGET_MIB)),
                Duration::from_millis(100),
            ),
        );
        let body = Body::from_stream(futures::stream::unfold(0_u8, |index| async move {
            if index == 4 {
                None
            } else {
                tokio::time::sleep(Duration::from_millis(40)).await;
                Some((
                    Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"x")),
                    index + 1,
                ))
            }
        }));

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            app.oneshot(Request::post(path).body(body).expect("request")),
        )
        .await
        .expect("progressing body must finish")
        .expect("response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn empty_frames_do_not_reset_idle_timeout() {
        let path = "/xrpc/blue.catbird.chat.enrollDevice";
        let budget = Arc::new(Semaphore::new(12));
        let base_router = Router::new().route(path, post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            IngressBodyPolicy::with_timeouts(
                budget.clone(),
                Duration::from_millis(60),
                Duration::from_millis(500),
            ),
        );
        let body = Body::from_stream(futures::stream::unfold((), |_| async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Some((Ok::<Bytes, std::convert::Infallible>(Bytes::new()), ()))
        }));

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            app.oneshot(Request::post(path).body(body).expect("request")),
        )
        .await
        .expect("empty-frame stream must hit idle timeout")
        .expect("response");

        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(budget.available_permits(), 12);
    }

    #[tokio::test]
    async fn progress_trickle_hits_total_timeout_and_releases_budget() {
        let path = "/xrpc/blue.catbird.chat.enrollDevice";
        let budget = Arc::new(Semaphore::new(12));
        let base_router = Router::new()
            .route("/normal", get(|| async { StatusCode::OK }))
            .route(path, post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            IngressBodyPolicy::with_timeouts(
                budget.clone(),
                Duration::from_millis(100),
                Duration::from_millis(130),
            ),
        );
        let body = Body::from_stream(futures::stream::unfold((), |_| async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            Some((
                Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(b"x")),
                (),
            ))
        }));

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            app.clone()
                .oneshot(Request::post(path).body(body).expect("request")),
        )
        .await
        .expect("trickle stream must hit total timeout")
        .expect("response");

        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(budget.available_permits(), 12);

        let normal = app
            .oneshot(
                Request::get("/normal")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(normal.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn timed_out_body_releases_ingress_budget_for_later_request() {
        let budget = Arc::new(Semaphore::new(
            DEFAULT_REQUEST_BODY_LIMIT_BYTES / 1024 / 1024,
        ));
        let policy = IngressBodyPolicy::new(budget.clone(), Duration::from_millis(20));
        let base_router = Router::new()
            .route("/normal", get(|| async { StatusCode::OK }))
            .route("/slow", post(consume_body));
        let app = merge_application_routers(base_router, Router::new(), lazy_test_pool(), policy);
        let stalled_body = Body::from_stream(futures::stream::pending::<
            Result<Bytes, std::convert::Infallible>,
        >());

        let timed_out = tokio::time::timeout(
            Duration::from_secs(1),
            app.clone()
                .oneshot(Request::post("/slow").body(stalled_body).expect("request")),
        )
        .await
        .expect("body deadline must complete the request")
        .expect("response");

        assert_eq!(timed_out.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(budget.available_permits(), 4);

        let normal = app
            .oneshot(
                Request::get("/normal")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(normal.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn buffered_body_replaces_stale_framing_headers() {
        let base_router = Router::new().route("/normalized", post(require_normalized_framing));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let response = app
            .oneshot(
                Request::post("/normalized")
                    .header(axum::http::header::CONTENT_LENGTH, "99")
                    .header(axum::http::header::TRANSFER_ENCODING, "chunked")
                    .body(Body::from("{}"))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn lf10_labyrinth_routes_enforce_tightened_ingress_body_limits() {
        assert_eq!(
            request_body_limit("/xrpc/blue.catbird.partridge.publishEpochHead"),
            1_572_864
        );
        assert_eq!(
            request_body_limit("/xrpc/blue.catbird.partridge.purgeMailbox"),
            1_572_864
        );
        assert_eq!(
            request_body_limit("/rendezvous"),
            catbird_server::rendezvous::MAX_PAYLOAD_BYTES
        );

        let base_router = Router::new()
            .route(
                "/xrpc/blue.catbird.partridge.publishEpochHead",
                post(consume_body),
            )
            .route(
                "/xrpc/blue.catbird.partridge.purgeMailbox",
                post(consume_body),
            );
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let within_limit = app
            .clone()
            .oneshot(
                Request::post("/xrpc/blue.catbird.partridge.publishEpochHead")
                    .body(Body::from(vec![b'x'; 1_572_864]))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(within_limit.status(), StatusCode::NO_CONTENT);

        let too_large_labyrinth = app
            .oneshot(
                Request::post("/xrpc/blue.catbird.partridge.purgeMailbox")
                    .body(Body::from(vec![b'x'; 1_572_864 + 1]))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(too_large_labyrinth.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
    #[tokio::test]
    async fn federated_cors_preflight_and_responses_allow_browser_xrpc_without_credentials() {
        let base_router =
            Router::new().route("/xrpc/blue.catbird.chat.enrollDevice", post(consume_body));
        let app = merge_application_routers(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
        );

        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(axum::http::Method::OPTIONS)
                    .uri("/xrpc/blue.catbird.partridge.getEpochHead")
                    .header("origin", "https://thirdparty-client.example")
                    .header("access-control-request-method", "GET")
                    .header(
                        "access-control-request-headers",
                        "authorization, catbird-chat-read, catbird-chat-read-signature, catbird-partridge-read, catbird-partridge-read-signature",
                    )
                    .body(Body::empty())
                    .expect("preflight"),
            )
            .await
            .expect("response");
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        assert!(preflight
            .headers()
            .get("access-control-allow-credentials")
            .is_none());
        let allow_headers = preflight
            .headers()
            .get("access-control-allow-headers")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        for required in [
            "authorization",
            "content-type",
            "if-match",
            "if-none-match",
            "catbird-chat-read",
            "catbird-chat-read-signature",
            "catbird-partridge-read",
            "catbird-partridge-read-signature",
            "catbird-partridge-write",
            "catbird-partridge-write-signature",
            "catbird-partridge-key-proof",
            "catbird-partridge-revocation-proof",
        ] {
            assert!(
                allow_headers.split(',').any(|h| h.trim() == required),
                "missing `{required}` in `{allow_headers}`"
            );
        }

        let post_resp = app
            .clone()
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.enrollDevice")
                    .header("origin", "https://thirdparty-client.example")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("post"),
            )
            .await
            .expect("response");
        assert_eq!(post_resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            post_resp
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
        let expose_headers = post_resp
            .headers()
            .get("access-control-expose-headers")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        for required in [
            "retry-after",
            "etag",
            "location",
            "dpop-nonce",
            "x-rendezvous-expires-in",
            "atproto-space-commit",
            "atproto-space-record",
            "signature-input",
            "signature",
        ] {
            assert!(expose_headers.split(',').any(|h| h.trim() == required));
        }
        assert!(
            !expose_headers
                .split(',')
                .any(|h| h.trim() == "atproto-space-mac"),
            "retired Oct-29 atproto-space-mac must not be exposed"
        );

        let missing_route_error = app
            .oneshot(
                Request::get("/xrpc/blue.catbird.chat.doesNotExist")
                    .header("origin", "https://thirdparty-client.example")
                    .body(Body::empty())
                    .expect("missing route"),
            )
            .await
            .expect("response");
        assert_eq!(missing_route_error.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            missing_route_error
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("*")
        );
    }

    #[tokio::test]
    async fn cors_allowlist_restricts_origins_when_configured() {
        let base_router =
            Router::new().route("/xrpc/blue.catbird.chat.enrollDevice", post(consume_body));
        let cors_config =
            config::CorsConfig::from_raw("https://catmos.catbird.blue").expect("valid allowlist");
        let app = merge_application_routers_with_cors(
            base_router,
            Router::new(),
            lazy_test_pool(),
            test_ingress_policy(),
            &cors_config,
        );

        let allowed = app
            .clone()
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.enrollDevice")
                    .header("origin", "https://catmos.catbird.blue")
                    .body(Body::from("{}"))
                    .expect("allowed"),
            )
            .await
            .expect("response");
        assert_eq!(
            allowed
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://catmos.catbird.blue")
        );

        let denied = app
            .oneshot(
                Request::post("/xrpc/blue.catbird.chat.enrollDevice")
                    .header("origin", "https://unlisted.example")
                    .body(Body::from("{}"))
                    .expect("denied"),
            )
            .await
            .expect("response");
        assert!(denied
            .headers()
            .get("access-control-allow-origin")
            .is_none());
    }

    #[test]
    fn direct_xrpc_proxy_startup_rejects_production_and_release_builds() {
        assert!(validate_direct_xrpc_proxy_startup(false, false, false).is_ok());
        assert!(validate_direct_xrpc_proxy_startup(true, false, false).is_ok());
        assert!(validate_direct_xrpc_proxy_startup(false, true, false).is_ok());
        assert!(validate_direct_xrpc_proxy_startup(true, true, false).is_ok());

        // Non-production debug build may opt in (still constrained to loopback upstream).
        assert!(validate_direct_xrpc_proxy_startup(false, false, true).is_ok());

        // Debug build running with APP_ENV=production MUST refuse to start.
        assert!(validate_direct_xrpc_proxy_startup(true, false, true).is_err());

        // Any release build with ENABLE_DIRECT_XRPC_PROXY set MUST refuse to start.
        assert!(validate_direct_xrpc_proxy_startup(false, true, true).is_err());
        assert!(validate_direct_xrpc_proxy_startup(true, true, true).is_err());
    }

    #[cfg(feature = "compat-servers")]
    #[tokio::test]
    async fn default_build_registers_space_host_routes_only_when_runtime_configured() {
        const SPACE_ROUTES: &[(&str, Method)] = &[
            ("/xrpc/com.atproto.space.authorizeSpaceSync", Method::POST),
            ("/xrpc/com.atproto.space.listWriters", Method::GET),
            ("/xrpc/com.atproto.space.getSpace", Method::GET),
            ("/xrpc/com.atproto.space.notifyRepoUpdate", Method::POST),
            ("/xrpc/com.atproto.space.removeWriter", Method::POST),
            ("/xrpc/com.atproto.space.putRecord", Method::POST),
            ("/xrpc/com.atproto.space.getRecord", Method::GET),
            ("/xrpc/com.atproto.space.getRepo", Method::GET),
            ("/xrpc/com.atproto.memberspace.putMembers", Method::POST),
            ("/xrpc/com.atproto.memberspace.removeMembers", Method::POST),
            ("/xrpc/com.atproto.memberspace.listMembers", Method::GET),
            ("/xrpc/com.atproto.managedspace.checkAccess", Method::GET),
        ];

        let disabled = mount_space_host_router(Router::new(), lazy_test_pool(), None);
        for (path, method) in SPACE_ROUTES {
            let response = disabled
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(*path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "{path} must stay unmounted when SpaceHostConfig is absent"
            );
        }

        let signing_key =
            p256::ecdsa::SigningKey::from_bytes((&[0x42_u8; 32]).into()).expect("test signing key");
        let space_cfg = catbird_server::space_host::SpaceHostConfig::for_test(
            "did:web:space.example.test".to_owned(),
            signing_key,
        );
        let enabled = mount_space_host_router(Router::new(), lazy_test_pool(), Some(space_cfg));

        for (path, method) in SPACE_ROUTES {
            let wrong_method = if *method == Method::GET {
                Method::POST
            } else {
                Method::GET
            };
            let wrong_response = enabled
                .clone()
                .oneshot(
                    Request::builder()
                        .method(wrong_method)
                        .uri(*path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                wrong_response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} must be registered for {method} when SpaceHostConfig is configured"
            );

            let declared_response = enabled
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(*path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_ne!(
                declared_response.status(),
                StatusCode::NOT_FOUND,
                "{path} must not return 404 when SpaceHostConfig is configured"
            );
            assert_ne!(
                declared_response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} must accept {method} when SpaceHostConfig is configured"
            );
        }
    }

    #[cfg(feature = "compat-servers")]
    #[tokio::test]
    async fn default_build_registers_partridge_routes_only_when_runtime_opted_in() {
        #[derive(Clone, FromRef)]
        struct PartridgeRouteTestState {
            db_pool: PgPool,
            chat_runtime: Arc<catbird_server::handlers::chat::ChatRuntime>,
        }

        let chat_runtime = Arc::new(
            catbird_server::handlers::chat::ChatRuntime::from_env(Arc::new(
                realtime::SseState::new(16),
            ))
            .expect("default chat runtime"),
        );
        let state = PartridgeRouteTestState {
            db_pool: lazy_test_pool(),
            chat_runtime,
        };

        let disabled = mount_partridge_router(Router::new(), state.clone(), false);
        let enabled = mount_partridge_router(Router::new(), state, true);

        let procedures = catbird_server::handlers::labyrinth::PROCEDURES
            .iter()
            .map(|(name, _)| (*name, Method::POST));
        let queries = catbird_server::handlers::labyrinth::QUERIES
            .iter()
            .map(|name| (*name, Method::GET));

        for (name, method) in procedures.chain(queries) {
            let path = format!(
                "/xrpc/{}{}",
                catbird_server::handlers::labyrinth::NSID_PREFIX,
                name
            );

            let disabled_response = disabled
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(&path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                disabled_response.status(),
                StatusCode::NOT_FOUND,
                "{path} must stay unmounted when Partridge opt-in is disabled"
            );

            let wrong_method = if method == Method::GET {
                Method::POST
            } else {
                Method::GET
            };
            let wrong_response = enabled
                .clone()
                .oneshot(
                    Request::builder()
                        .method(wrong_method)
                        .uri(&path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                wrong_response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} must be registered for {method} when Partridge opt-in is enabled"
            );

            let declared_response = enabled
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(&path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_ne!(
                declared_response.status(),
                StatusCode::NOT_FOUND,
                "{path} must not return 404 when Partridge opt-in is enabled"
            );
            assert_ne!(
                declared_response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} must accept {method} when Partridge opt-in is enabled"
            );
        }
    }
}
