//! Pluggable channel membership authorization seam (`OD-1A` / `OD-1C`).
//!
//! Phase 1 ships with [`ServerBlindAuthorizer`] (`OD-1A`), which keeps `mls-ds`
//! strictly blind to Atmosphere Group membership and performs zero outbound
//! network I/O; workspace membership enforcement lives in clients (§5.5).
//! Wave 4 (`OD-1C`) plugs `Od1cDelegationAuthorizer` into this exact trait
//! without refactoring any chat handler.

use async_trait::async_trait;
use serde_json::Value;
use uuid::Uuid;

use crate::chat_protocol::error::ChatProtocolErrorCode;

/// Context supplied to [`ChannelMembershipAuthorizer::authorize_join`] on
/// self-initiated `channel` joins (`redeemInviteLink`, `requestLeafRecovery`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelJoinContext {
    pub conversation_id: Uuid,
    pub actor_did: String,
    pub actor_device_id: Uuid,
    pub delegation_token: Option<String>,
}

/// Context supplied to [`ChannelMembershipAuthorizer::authorize_send`] on
/// `channel` traffic and transitions (`sendMessage`, `publishTyping`,
/// `submitTransition`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSendContext {
    pub conversation_id: Uuid,
    pub actor_did: String,
    pub actor_device_id: Uuid,
    pub has_active_leaf: bool,
    pub delegation_token: Option<String>,
}

/// Positive authorization decision for a `channel` operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelAuthDecision {
    /// True when authorization succeeded via Wave 4 Policy B bounded
    /// stale-allow grace while a workspace host is temporarily unreachable.
    /// Always `false` under `OD-1A` (`ServerBlindAuthorizer`).
    pub stale_allow: bool,
}

/// Typed authorization failure surfaced from [`ChannelMembershipAuthorizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelAuthError {
    /// Caller must present a fresh single-use delegation token.
    AuthorizationRequired,
    /// Presented delegation token failed structural, signature, or audience validation.
    DelegationTokenRejected,
    /// Workspace host explicitly denied channel access for the caller.
    AccessDenied,
    /// Workspace host was unreachable and Policy B does not permit stale-allow.
    Unavailable,
    /// Workspace host or per-caller budget rate-limited token redemption.
    RateLimited { retry_after_secs: u64 },
}

impl ChannelAuthError {
    /// Map a protocol-level denial to its `blue.catbird.chat` XRPC error code.
    /// Returns `None` for transport unavailability or rate-limiting, which map
    /// via `ChatFailure::unavailable` / `ChatFailure::rate_limited`.
    #[must_use]
    pub const fn protocol_error_code(self) -> Option<ChatProtocolErrorCode> {
        match self {
            Self::AuthorizationRequired => {
                Some(ChatProtocolErrorCode::ChannelAuthorizationRequired)
            }
            Self::DelegationTokenRejected => Some(ChatProtocolErrorCode::DelegationTokenRejected),
            Self::AccessDenied => Some(ChatProtocolErrorCode::ChannelAccessDenied),
            Self::Unavailable | Self::RateLimited { .. } => None,
        }
    }
}

/// Async authorization seam for `conversationKind = "channel"` operations.
///
/// Implementations MUST NEVER be invoked inside a PostgreSQL write
/// transaction (invariant `O3` / zero network I/O under locks).
#[async_trait]
pub trait ChannelMembershipAuthorizer: Send + Sync {
    /// Authorize a self-initiated join or recovery request on a `channel`.
    async fn authorize_join(
        &self,
        ctx: &ChannelJoinContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError>;

    /// Authorize an application message send, typing event, or transition on a `channel`.
    async fn authorize_send(
        &self,
        ctx: &ChannelSendContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError>;

    /// Stable identifier for startup diagnostics and logs.
    fn mode_name(&self) -> &'static str;
}

/// Phase 1 (`OD-1A`) server-blind authorizer.
///
/// Unconditionally permits `channel` joins and sends with zero external I/O;
/// `mls-ds` stores no `groupDid` and learns no Atmosphere Group roster state.
#[derive(Debug, Default, Clone, Copy)]
pub struct ServerBlindAuthorizer;

#[async_trait]
impl ChannelMembershipAuthorizer for ServerBlindAuthorizer {
    async fn authorize_join(
        &self,
        _ctx: &ChannelJoinContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError> {
        Ok(ChannelAuthDecision { stale_allow: false })
    }

    async fn authorize_send(
        &self,
        _ctx: &ChannelSendContext,
    ) -> Result<ChannelAuthDecision, ChannelAuthError> {
        Ok(ChannelAuthDecision { stale_allow: false })
    }

    fn mode_name(&self) -> &'static str {
        "od1a-server-blind"
    }
}

/// Extract the optional `delegationToken` field from a clean-chat XRPC JSON
/// request envelope (`sendMessage`, `redeemInviteLink`, `requestLeafRecovery`,
/// `submitTransition`).
///
/// Supports both the Wave 0 `#delegationToken` object shape
/// `{"jwt": "..."}` / `{"token": "..."}` and a bare string JWT.
pub(crate) fn extract_delegation_token(body_json: Option<&Value>) -> Option<String> {
    let token = body_json?.get("delegationToken")?;
    if let Some(raw) = token.as_str() {
        return (!raw.is_empty()).then(|| raw.to_owned());
    }
    let obj = token.as_object()?;
    for key in ["jwt", "token"] {
        if let Some(raw) = obj.get(key).and_then(Value::as_str) {
            if !raw.is_empty() {
                return Some(raw.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn server_blind_authorizer_allows_join_and_send() {
        let auth = ServerBlindAuthorizer;
        assert_eq!(auth.mode_name(), "od1a-server-blind");

        let join_ctx = ChannelJoinContext {
            conversation_id: Uuid::new_v4(),
            actor_did: "did:plc:alice0000000000000000000".to_owned(),
            actor_device_id: Uuid::new_v4(),
            delegation_token: None,
        };
        let join_decision = auth.authorize_join(&join_ctx).await.expect("od1a join");
        assert!(!join_decision.stale_allow);

        let send_ctx = ChannelSendContext {
            conversation_id: join_ctx.conversation_id,
            actor_did: join_ctx.actor_did,
            actor_device_id: join_ctx.actor_device_id,
            has_active_leaf: true,
            delegation_token: None,
        };
        let send_decision = auth.authorize_send(&send_ctx).await.expect("od1a send");
        assert!(!send_decision.stale_allow);
    }

    #[test]
    fn extract_delegation_token_handles_string_and_object_shapes() {
        assert_eq!(extract_delegation_token(None), None);
        assert_eq!(extract_delegation_token(Some(&json!({}))), None);
        assert_eq!(
            extract_delegation_token(Some(&json!({"delegationToken": "eyJ.abc.def"}))),
            Some("eyJ.abc.def".to_owned())
        );
        assert_eq!(
            extract_delegation_token(Some(&json!({"delegationToken": {"jwt": "eyJ.obj.sig"}}))),
            Some("eyJ.obj.sig".to_owned())
        );
        assert_eq!(
            extract_delegation_token(Some(&json!({"delegationToken": {"token": "eyJ.tok.sig"}}))),
            Some("eyJ.tok.sig".to_owned())
        );
    }

    #[test]
    fn channel_auth_error_protocol_codes_match_wave0_lexicons() {
        assert_eq!(
            ChannelAuthError::AuthorizationRequired.protocol_error_code(),
            Some(ChatProtocolErrorCode::ChannelAuthorizationRequired)
        );
        assert_eq!(
            ChannelAuthError::DelegationTokenRejected.protocol_error_code(),
            Some(ChatProtocolErrorCode::DelegationTokenRejected)
        );
        assert_eq!(
            ChannelAuthError::AccessDenied.protocol_error_code(),
            Some(ChatProtocolErrorCode::ChannelAccessDenied)
        );
        assert_eq!(ChannelAuthError::Unavailable.protocol_error_code(), None);
        assert_eq!(
            ChannelAuthError::RateLimited {
                retry_after_secs: 5
            }
            .protocol_error_code(),
            None
        );
    }
}
