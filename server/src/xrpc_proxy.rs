use axum::{
    body::Bytes,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::IntoResponse,
};
use std::time::Duration;

const MAX_PROXY_UPSTREAM_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const PROXY_TIMEOUT_SECS: u64 = 15;

#[derive(Clone)]
pub struct ProxyState {
    pub client: reqwest::Client,
    pub base: String,
}

impl ProxyState {
    /// Construct a debug-only local XRPC proxy restricted to loopback HTTP upstreams,
    /// with redirects and ambient proxies disabled.
    pub fn try_new_loopback(base: &str) -> Result<Self, String> {
        let parsed = url::Url::parse(base)
            .map_err(|e| format!("invalid UPSTREAM_XRPC_BASE URL '{base}': {e}"))?;
        if parsed.scheme() != "http" {
            return Err("UPSTREAM_XRPC_BASE must use http:// loopback".to_owned());
        }
        let is_loopback = match parsed.host() {
            Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
            Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
            None => false,
        };
        if !is_loopback || !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(
                "UPSTREAM_XRPC_BASE must target a loopback host without credentials".to_owned(),
            );
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(PROXY_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| format!("failed to build loopback XRPC proxy client: {e}"))?;
        Ok(Self {
            client,
            base: base.to_owned(),
        })
    }
}

pub async fn proxy(
    OriginalUri(orig): OriginalUri,
    State(state): State<ProxyState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let path_and_query = orig
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(orig.path());
    if !path_and_query.starts_with("/xrpc/") {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({
                "error": "InvalidRequest",
                "message": "direct XRPC proxy only accepts /xrpc/* paths",
            })),
        )
            .into_response();
    }
    let dest = format!("{}{}", state.base.trim_end_matches('/'), path_and_query);

    let mut req = state
        .client
        .request(
            reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET),
            &dest,
        )
        .body(body);

    // Do NOT forward caller Authorization credentials through the unauthenticated debug proxy.
    if let Some(ct) = headers.get(axum::http::header::CONTENT_TYPE) {
        if let Ok(s) = ct.to_str() {
            req = req.header(reqwest::header::CONTENT_TYPE, s);
        }
    }

    let mut res = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            let body = axum::Json(serde_json::json!({
                "error": "ProxyError",
                "message": format!("failed to contact upstream: {}", e),
            }));
            return (StatusCode::BAD_GATEWAY, body).into_response();
        }
    };

    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if res
        .content_length()
        .is_some_and(|len| len > MAX_PROXY_UPSTREAM_RESPONSE_BYTES as u64)
    {
        let body = axum::Json(serde_json::json!({
            "error": "ProxyResponseTooLarge",
            "message": "upstream response exceeds proxy byte limit",
        }));
        return (StatusCode::BAD_GATEWAY, body).into_response();
    }

    let mut collected = Vec::new();
    loop {
        let next_chunk = match res.chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => {
                let body = axum::Json(serde_json::json!({
                    "error": "ProxyError",
                    "message": format!("failed to read upstream body: {}", e),
                }));
                return (StatusCode::BAD_GATEWAY, body).into_response();
            }
        };
        if collected.len().saturating_add(next_chunk.len()) > MAX_PROXY_UPSTREAM_RESPONSE_BYTES {
            let body = axum::Json(serde_json::json!({
                "error": "ProxyResponseTooLarge",
                "message": "upstream response exceeds proxy byte limit",
            }));
            return (StatusCode::BAD_GATEWAY, body).into_response();
        }
        collected.extend_from_slice(&next_chunk);
    }

    (status, Bytes::from(collected)).into_response()
}

#[cfg(test)]
mod tests {
    use super::ProxyState;

    #[test]
    fn loopback_proxy_rejects_non_loopback_https_and_credentialed_upstreams() {
        assert!(ProxyState::try_new_loopback("http://127.0.0.1:3000").is_ok());
        assert!(ProxyState::try_new_loopback("http://[::1]:3000").is_ok());
        assert!(ProxyState::try_new_loopback("http://localhost:3000").is_ok());
        assert!(ProxyState::try_new_loopback("https://127.0.0.1:3000").is_err());
        assert!(ProxyState::try_new_loopback("http://169.254.169.254:80").is_err());
        assert!(ProxyState::try_new_loopback("http://bsky.social").is_err());
        assert!(ProxyState::try_new_loopback("http://user:pass@127.0.0.1:3000").is_err());
    }
}
