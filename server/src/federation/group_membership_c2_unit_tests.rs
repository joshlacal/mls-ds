//! Fast pure C2 unit tests for `group_membership.rs` unscored classifiers.

use super::*;
use crate::federation::bootstrap::RemotePrefixBootstrapError;
use crate::federation::outbound::OutboundError;
use axum::response::IntoResponse as _;

fn c2_status_and_code(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes =
        futures::executor::block_on(axum::body::to_bytes(response.into_body(), 16 * 1024)).unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (
        status,
        body.get("error")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    )
}

#[test]
fn c2_relay_failure_federation_outbound_and_bootstrap_classifications() {
    // RelayFailure::federation: Database -> 500, retryable -> 503, 5xx -> 500, 4xx -> 403.
    assert_eq!(
        c2_status_and_code(
            RelayFailure::federation(FederationError::Database(sqlx::Error::PoolTimedOut))
                .into_response()
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError".into()
        )
    );
    assert_eq!(
        c2_status_and_code(
            RelayFailure::federation(FederationError::DsUnreachable {
                endpoint: "https://home.example.com".into(),
                reason: "timeout".into(),
            })
            .into_response()
        ),
        (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable".into())
    );
    assert_eq!(
        c2_status_and_code(
            RelayFailure::federation(FederationError::ConfigError {
                reason: "missing key".into(),
            })
            .into_response()
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError".into()
        )
    );
    assert_eq!(
        c2_status_and_code(
            RelayFailure::federation(FederationError::Forbidden("denied".into())).into_response()
        ),
        (StatusCode::FORBIDDEN, "NotAuthorized".into())
    );

    // RelayFailure::outbound
    assert_eq!(
        c2_status_and_code(
            RelayFailure::outbound(OutboundError::Timeout {
                endpoint: "https://home.example.com".into(),
                method: "getGroupState".into(),
            })
            .into_response()
        ),
        (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable".into())
    );
    assert_eq!(
        c2_status_and_code(
            RelayFailure::outbound(OutboundError::InvalidResponse {
                reason: "bad json".into(),
            })
            .into_response()
        ),
        (StatusCode::FORBIDDEN, "NotAuthorized".into())
    );

    // RelayFailure::bootstrap
    for internal in [
        RemotePrefixBootstrapError::Database,
        RemotePrefixBootstrapError::ServiceAuth,
    ] {
        assert_eq!(
            c2_status_and_code(RelayFailure::bootstrap(internal).into_response()),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError".into()
            )
        );
    }
    assert_eq!(
        c2_status_and_code(
            RelayFailure::bootstrap(RemotePrefixBootstrapError::Unavailable).into_response()
        ),
        (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable".into())
    );
    assert_eq!(
        c2_status_and_code(
            RelayFailure::bootstrap(RemotePrefixBootstrapError::Authority).into_response()
        ),
        (StatusCode::FORBIDDEN, "NotAuthorized".into())
    );
}
