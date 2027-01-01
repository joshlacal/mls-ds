//! Pluggable channel membership authorization seam (`OD-1A` / `OD-1C`).
//!
//! Phase 1 ships with [`ServerBlindAuthorizer`] (`OD-1A`), which keeps `mls-ds`
//! strictly blind to Atmosphere Group membership and performs zero outbound
//! network I/O; workspace membership enforcement lives in clients (§5.5).
//! Wave 4 (`OD-1C`) plugs [`od1c::Od1cDelegationAuthorizer`] into this exact
//! trait without refactoring any chat handler.

pub mod od1c;

use async_trait::async_trait;
use serde_json::Value;
use uuid::Uuid;

use crate::chat_protocol::{error::ChatProtocolErrorCode, validation::BareDid};

/// HTTP response header surfaced whenever Wave 4 Policy B bounded stale-allow
/// authorizes a `channel` operation while the workspace `group-host` is
/// temporarily unreachable (`5xx`/timeout).
pub const WORKSPACE_HOST_STALE_ALLOW_HEADER: &str = "X-Catbird-Workspace-Host-Stale-Allow";

const CHANNEL_SPACE_COLLECTION_SEGMENT: &str = "/blue.catbird.chat.channels/";

/// Registered Atmosphere Group workspace binding for a `kind = "channel"`
/// conversation (`chat.channel_workspace_bindings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelWorkspaceBinding {
    pub group_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub channel_mode: Option<String>,
    pub history_policy: Option<String>,
    pub post_policy: Option<String>,
    pub predecessor_conversation_id: Option<Uuid>,
}

impl ChannelWorkspaceBinding {
    /// Extract the Space key (`<skey>`) from `at:space/<groupDid>/blue.catbird.chat.channels/<skey>`.
    #[must_use]
    pub fn space_key(&self) -> Option<&str> {
        let prefix = format!(
            "at:space/{}{}",
            self.group_did, CHANNEL_SPACE_COLLECTION_SEGMENT
        );
        self.channel_space_uri.strip_prefix(&prefix)
    }

    /// True iff this channel resides in the workspace's default channels Space
    /// (`channels/default`). Unlisted/role-gated Spaces (`space_key != "default"`)
    /// default to `approvalRequired` knocks on linkless OD-1C admission (§12 OQ-3).
    #[must_use]
    pub fn is_default_channel_space(&self) -> bool {
        self.space_key() == Some("default")
    }

    /// Validate structural invariants matching `blue.catbird.chat.defs#workspaceBinding`
    /// and `chat.channel_workspace_bindings` CHECK constraints.
    pub fn validate(&self) -> Result<(), &'static str> {
        BareDid::parse(&self.group_did).map_err(|_| "invalid workspaceBinding.groupDid")?;
        if self.channel_space_uri.len() < 16 || self.channel_space_uri.len() > 512 {
            return Err("invalid workspaceBinding.channelSpaceUri length");
        }
        let skey = self
            .space_key()
            .ok_or("workspaceBinding.channelSpaceUri must match at:space/<groupDid>/blue.catbird.chat.channels/<skey>")?;
        if !is_valid_space_key(skey) {
            return Err("invalid workspaceBinding.channelSpaceUri space key");
        }
        if !is_valid_record_key(&self.channel_rkey) {
            return Err("invalid workspaceBinding.channelRkey");
        }
        if let Some(mode) = self.channel_mode.as_deref() {
            if mode != "mls" {
                return Err("invalid workspaceBinding.channelMode");
            }
        }
        if let Some(policy) = self.history_policy.as_deref() {
            if !matches!(policy, "shared" | "fromJoin") {
                return Err("invalid workspaceBinding.historyPolicy");
            }
        }
        if let Some(policy) = self.post_policy.as_deref() {
            if !matches!(policy, "allMembers" | "moderatorsAndAdmins" | "adminsOnly") {
                return Err("invalid workspaceBinding.postPolicy");
            }
        }
        if let Some(pred) = self.predecessor_conversation_id {
            if pred.get_version_num() != 4 || pred.get_variant() != uuid::Variant::RFC4122 {
                return Err("invalid workspaceBinding.predecessorConversationId");
            }
        }
        Ok(())
    }
}

fn is_valid_space_key(skey: &str) -> bool {
    !skey.is_empty()
        && skey.len() <= 64
        && skey != "."
        && skey != ".."
        && skey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_valid_record_key(rkey: &str) -> bool {
    !rkey.is_empty()
        && rkey.len() <= 64
        && rkey != "."
        && rkey != ".."
        && rkey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'~' | b'-'))
}

/// Context supplied to [`ChannelMembershipAuthorizer::authorize_join`] on
/// self-initiated `channel` joins (`redeemInviteLink`, `requestLeafRecovery`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelJoinContext {
    pub conversation_id: Uuid,
    pub actor_did: String,
    pub actor_device_id: Uuid,
    pub delegation_token: Option<String>,
    pub workspace_binding: Option<ChannelWorkspaceBinding>,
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
    pub allow_stale_grace: bool,
    pub delegation_token: Option<String>,
    pub workspace_binding: Option<ChannelWorkspaceBinding>,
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
    /// Target workspace channel Space has `publicRead: true` and is forbidden for OD-1C binding.
    PublicReadSpaceForbidden,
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
            Self::PublicReadSpaceForbidden => Some(ChatProtocolErrorCode::PublicReadSpaceForbidden),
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

    /// Verify that a candidate `(groupDid, channelSpaceUri)` workspace binding
    /// does NOT have `publicRead: true` before registering it at `createConversation`
    /// or `setWorkspaceBinding`.
    ///
    /// Default implementation is a no-op (`OD-1A` server-blind fallback).
    async fn verify_workspace_binding(
        &self,
        _binding: &ChannelWorkspaceBinding,
    ) -> Result<(), ChannelAuthError> {
        Ok(())
    }

    /// True iff this authorizer enforces OD-1C workspace bindings on the server
    /// (permitting linkless OD-1C `redeemInviteLink` admission & `approvalRequired`
    /// knocks on workspace-bound channels after live delegation-token redemption).
    fn enforces_workspace_binding(&self) -> bool {
        false
    }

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
        assert!(!auth.enforces_workspace_binding());

        let join_ctx = ChannelJoinContext {
            conversation_id: Uuid::new_v4(),
            actor_did: "did:plc:alice0000000000000000000".to_owned(),
            actor_device_id: Uuid::new_v4(),
            delegation_token: None,
            workspace_binding: None,
        };
        let join_decision = auth.authorize_join(&join_ctx).await.expect("od1a join");
        assert!(!join_decision.stale_allow);

        let send_ctx = ChannelSendContext {
            conversation_id: join_ctx.conversation_id,
            actor_did: join_ctx.actor_did,
            actor_device_id: join_ctx.actor_device_id,
            has_active_leaf: true,
            allow_stale_grace: true,
            delegation_token: None,
            workspace_binding: None,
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
        assert_eq!(
            ChannelAuthError::PublicReadSpaceForbidden.protocol_error_code(),
            Some(ChatProtocolErrorCode::PublicReadSpaceForbidden)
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

    #[test]
    fn workspace_binding_validation_enforces_space_uri_and_rkey() {
        let valid = ChannelWorkspaceBinding {
            group_did: "did:plc:group234567abcdef234567a".to_owned(),
            channel_space_uri:
                "at:space/did:plc:group234567abcdef234567a/blue.catbird.chat.channels/default"
                    .to_owned(),
            channel_rkey: "3l7xabc123def".to_owned(),
            channel_mode: Some("mls".to_owned()),
            history_policy: Some("shared".to_owned()),
            post_policy: Some("allMembers".to_owned()),
            predecessor_conversation_id: None,
        };
        assert!(valid.validate().is_ok());
        assert!(valid.is_default_channel_space());
        assert_eq!(valid.space_key(), Some("default"));

        let valid_web = ChannelWorkspaceBinding {
            group_did: "did:web:team.groups.catbird.blue".to_owned(),
            channel_space_uri:
                "at:space/did:web:team.groups.catbird.blue/blue.catbird.chat.channels/officers"
                    .to_owned(),
            channel_rkey: "3l7xabc123def".to_owned(),
            channel_mode: Some("mls".to_owned()),
            history_policy: Some("fromJoin".to_owned()),
            post_policy: Some("moderatorsAndAdmins".to_owned()),
            predecessor_conversation_id: None,
        };
        assert!(valid_web.validate().is_ok());
        assert!(!valid_web.is_default_channel_space());
        assert_eq!(valid_web.space_key(), Some("officers"));

        let mut wrong_group = valid.clone();
        wrong_group.channel_space_uri =
            "at:space/did:plc:other234567abcdef234567a/blue.catbird.chat.channels/default"
                .to_owned();
        assert!(wrong_group.validate().is_err());

        let mut bad_rkey = valid;
        bad_rkey.channel_rkey = "..".to_owned();
        assert!(bad_rkey.validate().is_err());
    }
}
