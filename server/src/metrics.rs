use axum::{http::StatusCode, response::IntoResponse};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use subtle::ConstantTimeEq as _;

pub struct MetricsRecorder {
    handle: PrometheusHandle,
}

impl Default for MetricsRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRecorder {
    pub fn new() -> Self {
        let handle = PrometheusBuilder::new()
            .install_recorder()
            .expect("failed to install Prometheus recorder");

        // Initialize metrics
        metrics::describe_counter!("http_requests_total", "Total number of HTTP requests");
        metrics::describe_histogram!(
            "http_request_duration_seconds",
            "HTTP request duration in seconds"
        );
        metrics::describe_gauge!(
            "database_connections_active",
            "Number of active in-use database connections"
        );
        metrics::describe_gauge!(
            "database_connections_idle",
            "Number of idle database connections in the pool"
        );
        metrics::describe_gauge!(
            "database_connections_total",
            "Total number of open database connections in the pool"
        );
        metrics::describe_gauge!(
            "database_connections_max",
            "Configured maximum number of database connections in the pool"
        );
        metrics::describe_counter!("database_queries_total", "Total number of database queries");
        metrics::describe_gauge!(
            "chat_active_websocket_connections",
            "Number of active subscribeEvents WebSocket connections"
        );
        metrics::describe_counter!(
            "chat_websocket_closes_total",
            "Total subscribeEvents WebSocket disconnections by closed low-cardinality reason"
        );
        metrics::describe_counter!(
            "chat_websocket_slot_rejections_total",
            "Total subscribeEvents WebSocket slot rejections by closed limit scope (global | did | device)"
        );
        metrics::describe_counter!(
            "mls_messages_sent_total",
            "Total number of MLS messages sent"
        );
        metrics::describe_counter!(
            "mls_groups_created_total",
            "Total number of MLS groups created"
        );
        metrics::describe_gauge!(
            "process_resident_memory_bytes",
            "Process resident memory in bytes"
        );
        metrics::describe_gauge!(
            "process_cpu_seconds_total",
            "Total user and system CPU time"
        );

        // Actor system metrics
        metrics::describe_counter!("actor_spawns_total", "Total number of actors spawned");
        metrics::describe_counter!("actor_stops_total", "Total number of actors stopped");
        metrics::describe_counter!("actor_restarts_total", "Total number of actor restarts");
        metrics::describe_gauge!(
            "actor_mailbox_depth",
            "Number of messages waiting in actor mailbox"
        );
        metrics::describe_histogram!(
            "actor_message_duration_seconds",
            "Time spent processing actor messages"
        );
        metrics::describe_counter!(
            "actor_message_drops_total",
            "Number of messages dropped due to full mailbox"
        );
        metrics::describe_counter!(
            "actor_mailbox_full_events_total",
            "Number of times actor mailbox became full"
        );

        // Epoch safety metrics
        metrics::describe_histogram!(
            "epoch_increment_duration_seconds",
            "Time spent incrementing epoch"
        );
        metrics::describe_counter!(
            "epoch_conflicts_total",
            "Number of detected epoch conflicts"
        );

        // Idempotency metrics
        metrics::describe_counter!(
            "idempotency_cache_hits_total",
            "Total number of idempotency cache hits"
        );
        metrics::describe_counter!(
            "idempotency_cache_misses_total",
            "Total number of idempotency cache misses"
        );
        metrics::describe_counter!(
            "idempotency_requests_without_key_total",
            "Total number of write requests without an idempotency key"
        );
        metrics::describe_counter!(
            "idempotency_cache_check_errors_total",
            "Total number of idempotency cache check errors"
        );
        metrics::describe_counter!(
            "idempotency_cache_stores_total",
            "Total number of responses stored in the idempotency cache"
        );
        metrics::describe_counter!(
            "idempotency_cache_store_errors_total",
            "Total number of idempotency cache store errors"
        );
        metrics::describe_counter!(
            "idempotency_cache_skipped_total",
            "Total number of responses skipped for idempotency caching"
        );
        metrics::describe_counter!(
            "idempotency_cache_cleanup_deleted_total",
            "Total number of idempotency cache entries deleted during cleanup"
        );
        metrics::describe_histogram!(
            "idempotency_cache_check_duration_seconds",
            "Idempotency cache check duration in seconds"
        );
        metrics::describe_histogram!(
            "idempotency_cache_store_duration_seconds",
            "Idempotency cache store duration in seconds"
        );
        metrics::describe_counter!(
            "federation_auto_quarantine_total",
            "Total number of federation peers automatically quarantined"
        );
        metrics::describe_counter!(
            "federation_rejections_total",
            "Total number of federation rejection outcomes by category"
        );
        metrics::describe_counter!(
            "federation_queue_capacity_rejections_total",
            "Total number of outbound federation queue capacity rejections"
        );
        metrics::describe_counter!(
            "federation_risk_transitions_total",
            "Total number of federation peer risk tier transitions"
        );
        metrics::describe_counter!(
            "federation_trust_transitions_total",
            "Total number of federation trust score transitions"
        );
        metrics::describe_counter!(
            "ds_resolve_outcome_total",
            "Total number of DS resolution exits, labeled by outcome (self | cache_fresh | declaration | profile_record | cache_stale_degraded | transient_failure | default_fallback | hard_failure)"
        );

        // Fan-out failure metrics
        metrics::describe_counter!(
            "fanout_failures_total",
            "Total number of fan-out failures by stage"
        );

        // Key package safety metrics
        metrics::describe_counter!(
            "key_package_claim_total",
            "Total number of key package claim attempts, labeled by state_after (claimed | no_match)"
        );
        metrics::describe_counter!(
            "key_package_exhaustion_total",
            "Total number of times a claim found no available key packages for the requested DID"
        );
        metrics::describe_counter!(
            "key_package_last_resort_use_total",
            "Total number of times a last-resort key package was claimed because no regular available rows existed"
        );
        metrics::describe_counter!(
            "key_package_enumeration_suspected_total",
            "Total getKeyPackages calls flagged by the per-caller unique-target-DID cardinality detector (N26 detection half)"
        );
        metrics::describe_counter!(
            "device_auth_binding_requests_total",
            "Device-auth binding requests by closed endpoint and outcome labels"
        );
        metrics::describe_counter!(
            "device_auth_policy_observations_total",
            "Device-auth policy observations by closed verified or would_deny outcome"
        );

        Self { handle }
    }

    pub fn handle(&self) -> &PrometheusHandle {
        &self.handle
    }
}

/// Validate `/metrics` startup configuration so operator deployments cannot
/// accidentally expose an unauthenticated Prometheus scrape surface.
pub fn validate_metrics_startup(
    metrics_enabled: bool,
    configured_token: Option<&str>,
) -> Result<(), &'static str> {
    if !metrics_enabled {
        return Ok(());
    }
    match configured_token.map(str::trim) {
        Some(token) if !token.is_empty() => Ok(()),
        _ => Err("ENABLE_METRICS=true requires a non-empty METRICS_TOKEN"),
    }
}

fn verify_metrics_bearer(
    configured_token: Option<&str>,
    headers: &axum::http::HeaderMap,
) -> Result<(), (StatusCode, &'static str)> {
    let Some(expected_token) = configured_token.map(str::trim).filter(|t| !t.is_empty()) else {
        tracing::error!(
            "Metrics endpoint invoked without a non-empty METRICS_TOKEN; failing closed"
        );
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Metrics authentication is not configured",
        ));
    };

    let provided_token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    let Some(token) = provided_token else {
        tracing::warn!("Metrics endpoint accessed without authentication");
        return Err((
            StatusCode::UNAUTHORIZED,
            "Missing or malformed Authorization header",
        ));
    };

    // Compare SHA-256 digests in constant time so neither token bytes nor
    // expected token length leak via response timing.
    let provided_digest = Sha256::digest(token.as_bytes());
    let expected_digest = Sha256::digest(expected_token.as_bytes());
    if provided_digest.ct_eq(&expected_digest).into() {
        Ok(())
    } else {
        tracing::warn!("Metrics endpoint accessed with invalid token");
        Err((StatusCode::UNAUTHORIZED, "Invalid metrics token"))
    }
}

/// Handler for Prometheus metrics endpoint.
///
/// # Security
/// This endpoint fails closed unless BOTH:
/// 1. `ENABLE_METRICS` is explicitly enabled at startup, AND
/// 2. `METRICS_TOKEN` is configured to a non-empty secret matched by
///    `Authorization: Bearer <token>` in constant time.
pub async fn metrics_handler(
    handle: axum::extract::State<PrometheusHandle>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let configured = std::env::var("METRICS_TOKEN").ok();
    metrics_response_with_token(&handle, &headers, configured.as_deref())
}

fn metrics_response_with_token(
    handle: &PrometheusHandle,
    headers: &axum::http::HeaderMap,
    configured_token: Option<&str>,
) -> axum::response::Response {
    if let Err((status, message)) = verify_metrics_bearer(configured_token, headers) {
        return (status, message.to_string()).into_response();
    }

    let metrics = render_prometheus_metrics(handle);
    (StatusCode::OK, metrics).into_response()
}

fn render_prometheus_metrics(handle: &PrometheusHandle) -> String {
    append_key_package_metric_baselines(handle.render())
}

fn append_key_package_metric_baselines(mut rendered: String) -> String {
    append_counter_sample_if_missing(
        &mut rendered,
        "key_package_claim_total",
        "Total number of key package claim attempts, labeled by state_after (claimed | no_match)",
        "key_package_claim_total{state_after=\"claimed\"}",
    );
    append_counter_sample_if_missing(
        &mut rendered,
        "key_package_claim_total",
        "Total number of key package claim attempts, labeled by state_after (claimed | no_match)",
        "key_package_claim_total{state_after=\"no_match\"}",
    );
    append_counter_sample_if_missing(
        &mut rendered,
        "key_package_exhaustion_total",
        "Total number of times a claim found no available key packages for the requested DID",
        "key_package_exhaustion_total",
    );
    append_counter_sample_if_missing(
        &mut rendered,
        "key_package_last_resort_use_total",
        "Total number of times a last-resort key package was claimed because no regular available rows existed",
        "key_package_last_resort_use_total",
    );
    append_counter_sample_if_missing(
        &mut rendered,
        "key_package_enumeration_suspected_total",
        "Total getKeyPackages calls flagged by the per-caller unique-target-DID cardinality detector (N26 detection half)",
        "key_package_enumeration_suspected_total",
    );
    append_gauge_sample_if_missing(
        &mut rendered,
        "chat_active_websocket_connections",
        "Number of active subscribeEvents WebSocket connections",
        "chat_active_websocket_connections",
    );
    rendered
}

fn append_gauge_sample_if_missing(
    rendered: &mut String,
    metric_name: &str,
    help: &str,
    sample_prefix: &str,
) {
    if rendered.lines().any(|line| {
        !line.starts_with('#')
            && line
                .strip_prefix(sample_prefix)
                .is_some_and(|suffix| suffix.starts_with(' '))
    }) {
        return;
    }

    if !rendered.ends_with('\n') && !rendered.is_empty() {
        rendered.push('\n');
    }
    if !rendered.contains(&format!("# TYPE {metric_name} gauge")) {
        rendered.push_str(&format!("# HELP {metric_name} {help}\n"));
        rendered.push_str(&format!("# TYPE {metric_name} gauge\n"));
    }
    rendered.push_str(sample_prefix);
    rendered.push_str(" 0\n");
}

fn append_counter_sample_if_missing(
    rendered: &mut String,
    metric_name: &str,
    help: &str,
    sample_prefix: &str,
) {
    if rendered.lines().any(|line| {
        !line.starts_with('#')
            && line
                .strip_prefix(sample_prefix)
                .is_some_and(|suffix| suffix.starts_with(' '))
    }) {
        return;
    }

    if !rendered.ends_with('\n') && !rendered.is_empty() {
        rendered.push('\n');
    }
    if !rendered.contains(&format!("# TYPE {metric_name} counter")) {
        rendered.push_str(&format!("# HELP {metric_name} {help}\n"));
        rendered.push_str(&format!("# TYPE {metric_name} counter\n"));
    }
    rendered.push_str(sample_prefix);
    rendered.push_str(" 0\n");
}

/// Classify an HTTP method into a closed, low-cardinality label set.
pub fn classify_http_method(method: &axum::http::Method) -> &'static str {
    match *method {
        axum::http::Method::GET => "GET",
        axum::http::Method::POST => "POST",
        axum::http::Method::PUT => "PUT",
        axum::http::Method::DELETE => "DELETE",
        axum::http::Method::OPTIONS => "OPTIONS",
        axum::http::Method::HEAD => "HEAD",
        axum::http::Method::PATCH => "PATCH",
        _ => "OTHER",
    }
}

/// Classify an HTTP status code into a closed, allocation-free label set.
pub fn classify_http_status(status: StatusCode) -> &'static str {
    match status.as_u16() {
        101 => "101",
        200 => "200",
        201 => "201",
        202 => "202",
        204 => "204",
        301 => "301",
        302 => "302",
        304 => "304",
        307 => "307",
        308 => "308",
        400 => "400",
        401 => "401",
        403 => "403",
        404 => "404",
        405 => "405",
        408 => "408",
        409 => "409",
        410 => "410",
        413 => "413",
        415 => "415",
        422 => "422",
        429 => "429",
        500 => "500",
        501 => "501",
        502 => "502",
        503 => "503",
        504 => "504",
        c if (100..=199).contains(&c) => "1xx",
        c if (200..=299).contains(&c) => "2xx",
        c if (300..=399).contains(&c) => "3xx",
        c if (400..=499).contains(&c) => "4xx",
        c if (500..=599).contains(&c) => "5xx",
        _ => "other",
    }
}

/// Normalize an HTTP request route into a bounded, low-cardinality label.
///
/// Uses Axum's router-assigned `MatchedPath` template whenever available (redacting
/// dynamic `/rendezvous/*` and wildcard debug proxy templates), and collapses
/// all unmatched arbitrary URI paths into `"/xrpc/unmatched"` or `"unmatched"`
/// so attacker-controlled paths never create unbounded Prometheus time series.
pub fn classify_http_route(matched_path: Option<&str>, raw_path: &str) -> String {
    if raw_path == "/rendezvous"
        || raw_path.starts_with("/rendezvous/")
        || matched_path.is_some_and(|mp| mp == "/rendezvous" || mp.starts_with("/rendezvous/"))
    {
        return "/rendezvous".to_owned();
    }
    if raw_path == "/.well-known"
        || raw_path.starts_with("/.well-known/")
        || matched_path.is_some_and(|mp| mp == "/.well-known" || mp.starts_with("/.well-known/"))
    {
        return "/.well-known".to_owned();
    }
    if let Some(mp) = matched_path {
        if mp == "/xrpc/*rest" {
            return "/xrpc/debug_proxy".to_owned();
        }
        if !mp.is_empty()
            && mp.len() <= 128
            && !mp.contains('?')
            && !mp.chars().any(char::is_control)
        {
            return mp.to_owned();
        }
    }
    match raw_path {
        "/health" | "/health/live" | "/health/ready" | "/metrics" => raw_path.to_owned(),
        p if p.starts_with("/xrpc/") => "/xrpc/unmatched".to_owned(),
        _ => "unmatched".to_owned(),
    }
}

/// Classify a raw request path into a closed rate-limit surface family.
pub fn classify_rate_limit_surface(path: &str) -> &'static str {
    if path.starts_with("/xrpc/blue.catbird.chat.") {
        "clean_chat"
    } else if path.starts_with("/xrpc/blue.catbird.mlsDS.") {
        "federation_ds"
    } else if path.starts_with("/xrpc/blue.catbird.partridge.")
        || path.starts_with("/xrpc/blue.catbird.labyrinth.")
    {
        "partridge"
    } else if path.starts_with("/xrpc/com.atproto.space.") {
        "space_host"
    } else if path == "/rendezvous" || path.starts_with("/rendezvous/") {
        "rendezvous"
    } else if path == "/health" || path.starts_with("/health/") || path == "/metrics" {
        "health_metrics"
    } else {
        "other"
    }
}

/// Middleware to track low-cardinality HTTP request counts and latency histograms.
pub async fn track_request_metrics(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> impl IntoResponse {
    let method = classify_http_method(req.method());
    let matched_path = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(axum::extract::MatchedPath::as_str);
    let route = classify_http_route(matched_path, req.uri().path());
    let start = std::time::Instant::now();

    let response = next.run(req).await;

    let duration = start.elapsed();
    let status = classify_http_status(response.status());

    metrics::counter!(
        "http_requests_total",
        "method" => method,
        "route" => route.clone(),
        "status" => status
    )
    .increment(1);
    metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "route" => route
    )
    .record(duration.as_secs_f64());

    response
}

/// Record SQLx PostgreSQL connection pool occupancy gauges.
pub fn record_db_pool_stats(pool: &sqlx::PgPool) {
    record_db_pool_counts(
        pool.size(),
        pool.num_idle(),
        pool.options().get_max_connections(),
    );
}

/// Record connection pool occupancy gauges from raw pool counts.
pub fn record_db_pool_counts(total: u32, idle: usize, max: u32) {
    let idle_u32 = u32::try_from(idle).unwrap_or(u32::MAX);
    let active = total.saturating_sub(idle_u32);
    metrics::gauge!("database_connections_active").set(f64::from(active));
    metrics::gauge!("database_connections_idle").set(f64::from(idle_u32));
    metrics::gauge!("database_connections_total").set(f64::from(total));
    metrics::gauge!("database_connections_max").set(f64::from(max));
}

/// Update the process-wide active `subscribeEvents` WebSocket connection gauge.
pub fn record_active_ws_connections(active: usize) {
    metrics::gauge!("chat_active_websocket_connections").set(active as f64);
}

/// Record a `subscribeEvents` WebSocket disconnection by closed reason label.
pub fn record_ws_close(reason: &'static str) {
    metrics::counter!("chat_websocket_closes_total", "reason" => reason).increment(1);
}

/// Record a `subscribeEvents` WebSocket slot exhaustion rejection by closed limit scope.
pub fn record_ws_slot_rejection(scope: &'static str) {
    metrics::counter!("chat_websocket_slot_rejections_total", "scope" => scope).increment(1);
}

/// Record database query metrics
pub fn record_db_query(_query_type: &str, duration: Duration, _success: bool) {
    metrics::counter!("database_queries_total").increment(1);
    metrics::histogram!("database_query_duration_seconds").record(duration.as_secs_f64());
}

/// Record MLS-specific metrics
pub fn record_mls_message_sent() {
    metrics::counter!("mls_messages_sent_total").increment(1);
}

pub fn record_mls_group_created() {
    metrics::counter!("mls_groups_created_total").increment(1);
}

pub fn record_mls_member_added() {
    metrics::counter!("mls_members_added_total").increment(1);
}

/// Record realtime metrics
pub fn record_realtime_queue_depth(_convo_id: &str, depth: i64) {
    // Avoid high-cardinality labels; record aggregate only
    metrics::gauge!("realtime_queue_depth").set(depth as f64);
}

pub fn record_fanout_operation(provider: &str, success: bool) {
    let status = if success { "success" } else { "error" };
    metrics::counter!("fanout_operations_total", "provider" => provider.to_string(), "status" => status.to_string()).increment(1);
}

pub fn record_envelope_write_duration(_convo_id: &str, duration: Duration) {
    // Avoid high-cardinality labels; record aggregate only
    metrics::histogram!("envelope_write_duration_seconds").record(duration.as_secs_f64());
}

pub fn record_cursor_operation(operation: &str, success: bool) {
    let status = if success { "success" } else { "error" };
    metrics::counter!("cursor_operations_total", "operation" => operation.to_string(), "status" => status.to_string()).increment(1);
}

pub fn record_rate_limit_drop(endpoint: &str) {
    let surface = classify_rate_limit_surface(endpoint);
    metrics::counter!("rate_limit_drops_total", "surface" => surface).increment(1);
}

pub fn record_federation_auto_quarantine(trigger: &str) {
    metrics::counter!("federation_auto_quarantine_total", "trigger" => trigger.to_string())
        .increment(1);
}

pub fn record_federation_rejection_reason(reason_category: &str) {
    metrics::counter!("federation_rejections_total", "reason_category" => reason_category.to_string()).increment(1);
}

pub fn record_federation_queue_capacity_rejection(scope: &str, risk_tier: &str) {
    metrics::counter!("federation_queue_capacity_rejections_total", "scope" => scope.to_string(), "risk_tier" => risk_tier.to_string()).increment(1);
}

pub fn record_federation_risk_transition(from: &str, to: &str, status: &str) {
    metrics::counter!("federation_risk_transitions_total", "from" => from.to_string(), "to" => to.to_string(), "status" => status.to_string()).increment(1);
}

pub fn record_federation_trust_transition(
    direction: &str,
    from_risk_tier: &str,
    to_risk_tier: &str,
) {
    metrics::counter!("federation_trust_transitions_total", "direction" => direction.to_string(), "from_risk_tier" => from_risk_tier.to_string(), "to_risk_tier" => to_risk_tier.to_string()).increment(1);
}

pub fn record_event_stream_size(size_bytes: i64) {
    metrics::gauge!("event_stream_size_bytes").set(size_bytes as f64);
}

pub fn record_active_sse_connections(_convo_id: &str, count: i64) {
    metrics::gauge!("active_sse_connections").set(count as f64);
}

/// Update system resource metrics
pub fn update_system_metrics() {
    // Basic system metrics - can be enhanced with platform-specific monitoring
    // For production, integrate with system monitoring tools
}

// ============================================================================
// Actor System Metrics
// ============================================================================

/// Record actor spawn event
pub fn record_actor_spawn(actor_type: &str) {
    metrics::counter!("actor_spawns_total", "actor_type" => actor_type.to_string()).increment(1);
}

/// Record actor stop event
pub fn record_actor_stop(actor_type: &str, reason: &str) {
    metrics::counter!("actor_stops_total", "actor_type" => actor_type.to_string(), "reason" => reason.to_string()).increment(1);
}

/// Record actor restart event
pub fn record_actor_restart(actor_type: &str, reason: &str) {
    metrics::counter!("actor_restarts_total", "actor_type" => actor_type.to_string(), "reason" => reason.to_string()).increment(1);
}

/// Record actor mailbox depth
/// Note: convo_id removed from labels per security hardening (high cardinality)
pub fn record_actor_mailbox_depth(actor_type: &str, _convo_id: &str, depth: i64) {
    metrics::gauge!("actor_mailbox_depth", "actor_type" => actor_type.to_string())
        .set(depth as f64);
}

/// Record actor message processing duration
pub fn record_actor_message_duration(actor_type: &str, message_type: &str, duration: Duration) {
    metrics::histogram!("actor_message_duration_seconds", "actor_type" => actor_type.to_string(), "message_type" => message_type.to_string()).record(duration.as_secs_f64());
}

/// Record actor message drop event (due to full mailbox or other reasons)
pub fn record_actor_message_drop(actor_type: &str, reason: &str) {
    metrics::counter!("actor_message_drops_total", "actor_type" => actor_type.to_string(), "reason" => reason.to_string()).increment(1);
}

/// Record actor mailbox full event
/// Note: convo_id removed from labels per security hardening (high cardinality)
pub fn record_actor_mailbox_full(_convo_id: &str) {
    metrics::counter!("actor_mailbox_full_events_total").increment(1);
}

// ============================================================================
// Epoch Safety Metrics
// ============================================================================

/// Record epoch increment operation duration
/// Note: convo_id removed from labels per security hardening (high cardinality)
pub fn record_epoch_increment(_convo_id: &str, duration: Duration) {
    metrics::histogram!("epoch_increment_duration_seconds").record(duration.as_secs_f64());
}

/// Record epoch conflict detection
/// Note: convo_id removed from labels per security hardening (high cardinality)
pub fn record_epoch_conflict(_convo_id: &str) {
    metrics::counter!("epoch_conflicts_total").increment(1);
}

// ============================================================================
// Key Package Safety Metrics
// ============================================================================

/// Record a key-package claim outcome.
/// `state_after` is one of "claimed" (atomic transition succeeded) or
/// "no_match" (the row was already claimed/expired/revoked or no `available`
/// row existed for the request).
pub fn record_key_package_claim(state_after: &'static str) {
    metrics::counter!("key_package_claim_total", "state_after" => state_after).increment(1);
}

/// Record an exhaustion event — a claim was attempted for a DID that has zero
/// `available` key packages (regular or last-resort).
pub fn record_key_package_exhaustion() {
    metrics::counter!("key_package_exhaustion_total").increment(1);
}

/// Record that the claim path fell through to a last-resort key package.
pub fn record_key_package_last_resort_use() {
    metrics::counter!("key_package_last_resort_use_total").increment(1);
}

/// Record a getKeyPackages call flagged by the enumeration detector (N26):
/// the caller's unique-target-DID cardinality over the sliding window
/// exceeded the configured threshold. Detection-only signal.
pub fn record_key_package_enumeration_suspected() {
    metrics::counter!("key_package_enumeration_suspected_total").increment(1);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAuthMetricEndpoint {
    Begin,
    Complete,
}

impl DeviceAuthMetricEndpoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Begin => "begin",
            Self::Complete => "complete",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAuthMetricOutcome {
    Success,
    WouldDeny,
    Unauthorized,
    InvalidInput,
    NotFound,
    Conflict,
    Expired,
    InvalidSignature,
    Unavailable,
}

impl DeviceAuthMetricOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::WouldDeny => "would_deny",
            Self::Unauthorized => "unauthorized",
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Expired => "expired",
            Self::InvalidSignature => "invalid_signature",
            Self::Unavailable => "unavailable",
        }
    }
}

pub fn record_device_auth_binding(
    endpoint: DeviceAuthMetricEndpoint,
    outcome: DeviceAuthMetricOutcome,
) {
    metrics::counter!("device_auth_binding_requests_total", "endpoint" => endpoint.as_str(), "outcome" => outcome.as_str()).increment(1);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAuthPolicyMetricOutcome {
    Verified,
    WouldDeny,
}

impl DeviceAuthPolicyMetricOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::WouldDeny => "would_deny",
        }
    }
}

pub fn record_device_auth_policy(outcome: DeviceAuthPolicyMetricOutcome) {
    metrics::counter!("device_auth_policy_observations_total", "outcome" => outcome.as_str())
        .increment(1);
}

#[cfg(test)]
mod tests {
    use super::{metrics_response_with_token, validate_metrics_startup, MetricsRecorder};
    use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue, StatusCode};
    use std::sync::LazyLock;

    static TEST_RECORDER: LazyLock<MetricsRecorder> = LazyLock::new(MetricsRecorder::new);

    #[test]
    fn key_package_safety_metrics_are_visible_at_zero_baseline() {
        let rendered = super::render_prometheus_metrics(TEST_RECORDER.handle());

        assert!(
            rendered.contains("key_package_claim_total"),
            "claim counter should be visible before the first claim event:\n{rendered}"
        );
        assert!(
            rendered.contains("state_after=\"claimed\""),
            "claim counter should expose the claimed label baseline:\n{rendered}"
        );
        assert!(
            rendered.contains("state_after=\"no_match\""),
            "claim counter should expose the no_match label baseline:\n{rendered}"
        );
        assert!(
            rendered.contains("key_package_exhaustion_total"),
            "exhaustion counter should be visible before the first exhaustion event:\n{rendered}"
        );
        assert!(
            rendered.contains("key_package_enumeration_suspected_total"),
            "enumeration counter should be visible before the first detector event:\n{rendered}"
        );
    }

    #[test]
    fn recorded_counters_reach_the_prometheus_exporter() {
        LazyLock::force(&TEST_RECORDER);
        super::record_federation_rejection_reason("recorder_wiring_test");

        let rendered = super::render_prometheus_metrics(TEST_RECORDER.handle());

        assert!(
            rendered.contains("federation_rejections_total")
                && rendered.contains("reason_category=\"recorder_wiring_test\""),
            "a recorded counter should reach the Prometheus exporter:\n{rendered}"
        );
    }

    #[test]
    fn recorded_samples_replace_their_zero_baselines() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        metrics::with_local_recorder(&recorder, || {
            super::record_key_package_claim("claimed");
            super::record_key_package_exhaustion();
        });

        let rendered = super::render_prometheus_metrics(&recorder.handle());

        for (series, value) in [
            ("key_package_claim_total{state_after=\"claimed\"}", "1"),
            ("key_package_claim_total{state_after=\"no_match\"}", "0"),
            ("key_package_exhaustion_total", "1"),
        ] {
            let values: Vec<&str> = rendered
                .lines()
                .filter_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
                .collect();
            assert_eq!(values, [value], "series {series}:\n{rendered}");
        }
    }

    #[test]
    fn metrics_startup_and_handler_fail_closed_without_non_empty_token() {
        assert!(validate_metrics_startup(false, None).is_ok());
        assert!(validate_metrics_startup(false, Some("")).is_ok());
        assert!(validate_metrics_startup(true, None).is_err());
        assert!(validate_metrics_startup(true, Some("")).is_err());
        assert!(validate_metrics_startup(true, Some("   ")).is_err());
        assert!(validate_metrics_startup(true, Some("metrics-secret")).is_ok());

        let empty_headers = HeaderMap::new();
        assert_eq!(
            metrics_response_with_token(TEST_RECORDER.handle(), &empty_headers, None).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            metrics_response_with_token(TEST_RECORDER.handle(), &empty_headers, Some("")).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            metrics_response_with_token(TEST_RECORDER.handle(), &empty_headers, Some("   "))
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            metrics_response_with_token(
                TEST_RECORDER.handle(),
                &empty_headers,
                Some("metrics-secret"),
            )
            .status(),
            StatusCode::UNAUTHORIZED
        );

        let mut wrong_headers = HeaderMap::new();
        wrong_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        assert_eq!(
            metrics_response_with_token(
                TEST_RECORDER.handle(),
                &wrong_headers,
                Some("metrics-secret"),
            )
            .status(),
            StatusCode::UNAUTHORIZED
        );

        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer metrics-secret"),
        );
        assert_eq!(
            metrics_response_with_token(
                TEST_RECORDER.handle(),
                &valid_headers,
                Some("metrics-secret"),
            )
            .status(),
            StatusCode::OK
        );
    }

    #[test]
    fn route_and_rate_limit_classifiers_bound_cardinality_and_redact_dynamic_paths() {
        assert_eq!(
            super::classify_http_route(
                Some("/xrpc/blue.catbird.chat.sendMessage"),
                "/xrpc/blue.catbird.chat.sendMessage"
            ),
            "/xrpc/blue.catbird.chat.sendMessage"
        );
        // Unmatched probe paths must collapse rather than echoing attacker input.
        assert_eq!(
            super::classify_http_route(None, "/xrpc/blue.catbird.chat.attacker_99999"),
            "/xrpc/unmatched"
        );
        assert_eq!(
            super::classify_http_route(None, "/random/did:plc:alice/convo-123"),
            "unmatched"
        );
        // Rendezvous channel capabilities must never appear in metric labels.
        assert_eq!(
            super::classify_http_route(Some("/rendezvous/{channel_id}"), "/rendezvous/secret-chan"),
            "/rendezvous"
        );
        assert_eq!(
            super::classify_http_route(Some("/xrpc/*rest"), "/xrpc/com.atproto.repo.getRecord"),
            "/xrpc/debug_proxy"
        );
        assert_eq!(
            super::classify_rate_limit_surface("/xrpc/blue.catbird.chat.getEntries"),
            "clean_chat"
        );
        assert_eq!(
            super::classify_rate_limit_surface("/rendezvous/secret-chan"),
            "rendezvous"
        );
        assert_eq!(
            super::classify_rate_limit_surface("/arbitrary/probe-12345"),
            "other"
        );
    }

    #[tokio::test]
    async fn request_middleware_db_pool_and_ws_metrics_reach_prometheus_without_high_cardinality() {
        use axum::{body::Body, http::Request, middleware, routing::get, Router};
        use tower::ServiceExt as _;

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let app = Router::new()
            .route(
                "/xrpc/blue.catbird.chat.getConversations",
                get(|| async { StatusCode::OK }),
            )
            .route(
                "/rendezvous/{channel_id}",
                get(|| async { StatusCode::NO_CONTENT }),
            )
            .layer(middleware::from_fn(super::track_request_metrics));

        let ok_req = Request::builder()
            .method("GET")
            .uri("/xrpc/blue.catbird.chat.getConversations?actorDeviceId=11111111-1111-4111-8111-111111111111")
            .body(Body::empty())
            .unwrap();
        let rdv_req = Request::builder()
            .method("GET")
            .uri("/rendezvous/secret-capability-token")
            .body(Body::empty())
            .unwrap();
        let miss_req = Request::builder()
            .method("POST")
            .uri("/xrpc/blue.catbird.chat.unknownMethod_did:plc:secret")
            .body(Body::empty())
            .unwrap();

        LazyLock::force(&TEST_RECORDER);
        let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
        let rdv_resp = app.clone().oneshot(rdv_req).await.unwrap();
        let miss_resp = app.oneshot(miss_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(rdv_resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(miss_resp.status(), StatusCode::NOT_FOUND);

        metrics::with_local_recorder(&recorder, || {
            super::record_db_pool_counts(12, 7, 90);
            super::record_active_ws_connections(3);
            super::record_ws_close("cursor_expired");
            super::record_ws_slot_rejection("device");
            super::record_rate_limit_drop("/xrpc/blue.catbird.chat.getConversations");
        });

        let rendered = super::render_prometheus_metrics(&handle);
        assert!(
            rendered.contains("database_connections_active 5"),
            "{rendered}"
        );
        assert!(
            rendered.contains("database_connections_idle 7"),
            "{rendered}"
        );
        assert!(
            rendered.contains("database_connections_total 12"),
            "{rendered}"
        );
        assert!(
            rendered.contains("database_connections_max 90"),
            "{rendered}"
        );
        assert!(
            rendered.contains("chat_active_websocket_connections 3"),
            "{rendered}"
        );
        assert!(
            rendered.contains("chat_websocket_closes_total{reason=\"cursor_expired\"} 1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("chat_websocket_slot_rejections_total{scope=\"device\"} 1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("rate_limit_drops_total{surface=\"clean_chat\"} 1"),
            "{rendered}"
        );

        let global_app = Router::new()
            .route("/health/live", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn(super::track_request_metrics));
        let resp = global_app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let global_rendered = super::render_prometheus_metrics(TEST_RECORDER.handle());
        assert!(
            global_rendered.contains(
                "http_requests_total{method=\"GET\",route=\"/health/live\",status=\"200\"}"
            ),
            "HTTP middleware counter should reach global Prometheus recorder:\n{global_rendered}"
        );
        assert!(
            global_rendered.contains(
                "http_requests_total{method=\"GET\",route=\"/rendezvous\",status=\"204\"}"
            ),
            "rendezvous path must collapse to low-cardinality /rendezvous:\n{global_rendered}"
        );
        assert!(
            global_rendered.contains(
                "http_requests_total{method=\"POST\",route=\"/xrpc/unmatched\",status=\"404\"}"
            ),
            "unmatched XRPC path must collapse to /xrpc/unmatched:\n{global_rendered}"
        );
        assert!(
            global_rendered.contains("http_request_duration_seconds"),
            "HTTP middleware histogram should reach global Prometheus recorder:\n{global_rendered}"
        );
        assert!(
            !global_rendered.contains("secret-capability-token"),
            "{global_rendered}"
        );
        assert!(
            !global_rendered.contains("did:plc:secret"),
            "{global_rendered}"
        );
        assert!(
            !global_rendered.contains("11111111-1111-4111-8111-111111111111"),
            "{global_rendered}"
        );
    }
}
