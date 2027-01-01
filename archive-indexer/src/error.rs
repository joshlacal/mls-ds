//! Closed XRPC error mapping for `archive-indexer`.

use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IndexerError {
    #[error("invalid archive token: {0}")]
    InvalidArchiveToken(String),
    #[error("archive token expired")]
    ArchiveTokenExpired,
    #[error("not authorized: {0}")]
    NotAuthorized(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid I13 receipt: {0}")]
    InvalidReceipt(String),
    #[error("batch hash mismatch")]
    BatchHashMismatch,
    #[error("writer quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("rate limited")]
    RateLimited { retry_after_secs: u64 },
    #[error("internal storage error: {0}")]
    Internal(String),
}

impl IndexerError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArchiveToken(_) => "InvalidArchiveToken",
            Self::ArchiveTokenExpired => "ArchiveTokenExpired",
            Self::NotAuthorized(_) => "NotAuthorized",
            Self::InvalidSignature(_) => "InvalidSignature",
            Self::InvalidReceipt(_) => "InvalidReceipt",
            Self::BatchHashMismatch => "BatchHashMismatch",
            Self::QuotaExceeded(_) => "QuotaExceeded",
            Self::InvalidRequest(_) => "InvalidRequest",
            Self::RateLimited { .. } => "RateLimited",
            Self::Internal(_) => "InternalServerError",
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::InvalidArchiveToken(_) | Self::ArchiveTokenExpired => StatusCode::UNAUTHORIZED,
            Self::NotAuthorized(_) => StatusCode::FORBIDDEN,
            Self::InvalidSignature(_)
            | Self::InvalidReceipt(_)
            | Self::BatchHashMismatch
            | Self::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            Self::QuotaExceeded(_) | Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for IndexerError {
    fn into_response(self) -> Response {
        let status = self.status();
        let code = self.code();
        let retry_after = match &self {
            Self::RateLimited { retry_after_secs } => Some((*retry_after_secs).max(1)),
            _ => None,
        };
        let message = match &self {
            Self::Internal(detail) => {
                tracing::error!(%detail, "archive-indexer internal failure");
                "InternalServerError".to_owned()
            }
            other => other.to_string(),
        };
        let mut response = (
            status,
            Json(json!({
                "error": code,
                "message": message,
            })),
        )
            .into_response();
        if let Some(secs) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}
