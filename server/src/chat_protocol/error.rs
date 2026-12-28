//! Closed error vocabulary for the clean chat protocol.
//!
//! Protocol-facing failures are represented by [`ChatProtocolErrorCode`].
//! Storage and invariant failures deliberately live in [`ErrorExposure`] and
//! have no protocol code, so internal details cannot become an accidental XRPC
//! error string.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! define_error_codes {
    ($($variant:ident),+ $(,)?) => {
        /// Exact public errors declared by the frozen `blue.catbird.chat.*`
        /// Lexicons. The spelling is part of the wire contract.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ChatProtocolErrorCode {
            $($variant),+
        }

        impl ChatProtocolErrorCode {
            /// Complete frozen public vocabulary. This deliberately excludes
            /// internal storage and invariant failures.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($variant)),+
                }
            }
        }

        impl FromStr for ChatProtocolErrorCode {
            type Err = UnknownChatProtocolErrorCode;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $(stringify!($variant) => Ok(Self::$variant)),+,
                    _ => Err(UnknownChatProtocolErrorCode(value.to_owned())),
                }
            }
        }
    };
}

define_error_codes!(
    AccessOutsideMembershipInterval,
    AccountSessionExpired,
    AccountTakedown,
    AcknowledgementConflict,
    AdminRequired,
    AuthenticationGenerationConflict,
    BlobBindingConflict,
    BlobNotFound,
    BlockedRelationship,
    CancellationConflict,
    CommitterSelfRemovalForbidden,
    ConversationAlreadyExists,
    ConversationCloseNotAllowed,
    ConversationLeafLimitReached,
    ConversationNotAccepted,
    ConversationNotFound,
    CoordinateOverflow,
    CursorExpired,
    CutoverRequired,
    DeviceAlreadyActive,
    DeviceAlreadyExists,
    DeviceBindingMismatch,
    DeviceKeyNotFound,
    DeviceLimitReached,
    DeviceNotFound,
    DeviceNotLeaf,
    DeviceNotRegistered,
    DeviceRevoked,
    DeviceTombstoned,
    DirectParticipantMutationForbidden,
    DuplicateDeviceLeaf,
    ExternalCommitForbidden,
    GroupInvitesDisabled,
    IdempotencyConflict,
    InvalidApplicationMessage,
    InvalidCommit,
    InvalidGenesisGroupInfo,
    InvalidKeyPackage,
    InvalidLeaveManifest,
    InvalidMetadataSnapshot,
    InvalidMlsArtifact,
    InvalidRequest,
    InvalidSignature,
    InvalidTicket,
    InvalidWelcomeMapping,
    InventoryIncomplete,
    InventorySessionExpired,
    InventorySessionMismatch,
    InvitationLimitReached,
    InvitationNotFound,
    InvitationNotPending,
    InvitationProvenanceMismatch,
    KeyPackageInventoryLimitReached,
    KeyPackageUnavailable,
    LastAdminRequired,
    LeafRecoveryAlreadyOpen,
    LeafRecoveryExpired,
    LeafRecoveryNotFound,
    LeafRecoverySuperseded,
    LeaveAlreadyPending,
    LeaveRequestExpired,
    LeaveRequestNotFound,
    LeaveRequestStale,
    MessagesDisabled,
    MetadataNonceReuse,
    MetadataVersionOverflow,
    MissingMetadataSnapshot,
    NotAuthorized,
    NotEntitled,
    NotFollowedByRecipient,
    NotMember,
    NotParticipant,
    ParticipantLeafLimitReached,
    ParticipantLimitReached,
    ProtocolUpgradeRequired,
    RateLimited,
    RecipientNotReady,
    RejectionConflict,
    RelationshipPolicyUnavailable,
    ResetAlreadyPending,
    ResetRequestNotFound,
    ResetRequestStale,
    SignedOperationExpired,
    StaleCoordinates,
    StandaloneProposalForbidden,
    UnsupportedMlsProfile,
    WelcomeExpired,
    WelcomeNotFound,
    WelcomeSuperseded,
    RecipientKeysUnavailable,
    RequestPolicyDenied,
    PreparationExpired,
    PreparationCancelled,
    PreparationRevoked,
    PreparationConflict,
    ExistingDirect,
    ArtifactTooLarge,
    CapacityUnavailable,
    InvalidBootstrap,
    ImportHorizonTooShort,
    StaleLegacyPrior,
    RequestNotAccepted,
    UnavailableIntroduction,
    RecipientAuthorityUnsupported,
    InvalidDelegationToken,
    InvalidGatewayUrl,
    InvalidNsid,
    InvalidTargetEndpoint,
    UpstreamError,
    StaleSend,
    DevicePendingApproval,
    DeviceUnattested,
    FederationRelayUnavailable,
    GroupFull,
    InvalidLinkProof,
    InvalidPreview,
    InviteLinkAlreadyRevoked,
    InviteLinkExhausted,
    InviteLinkExpired,
    InviteLinkLimitReached,
    InviteLinkNotFound,
    InviteLinkRevoked,
    JoinRequestAlreadyPending,
    JoinRequestAlreadyResolved,
    JoinRequestExpired,
    JoinRequestLimitReached,
    JoinRequestNotFound,
    NotAllowedByInviteLink,
    RemovedFromConversation,
    PeerErasurePending,
    PeerErasureUnverified,
    PeerHomeUnavailable,
    ServiceUnavailable,
    SignerUnavailable,
    ChannelAuthorizationRequired,
    DelegationTokenRejected,
    ChannelAccessDenied,
    ModeratorRequired,
    PublicReadSpaceForbidden,
    BatchMixedRecoveryKinds,
);

impl ChatProtocolErrorCode {
    /// Public failures whose frozen semantics explicitly permit a retry after
    /// waiting for capacity or fresh relationship evidence.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::RelationshipPolicyUnavailable)
    }
}

impl fmt::Display for ChatProtocolErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for ChatProtocolErrorCode {}

impl Serialize for ChatProtocolErrorCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ChatProtocolErrorCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownChatProtocolErrorCode(String);

impl fmt::Display for UnknownChatProtocolErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("unknown clean-chat protocol error code")
    }
}

impl std::error::Error for UnknownChatProtocolErrorCode {}

macro_rules! define_endpoint_contracts {
    ($($variant:ident => ($nsid:literal, [$($error:ident),+ $(,)?])),+ $(,)?) => {
        /// Known clean-chat endpoint. Unknown names under the namespace never
        /// acquire a contract through this type.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ChatEndpoint {
            $($variant),+
        }

        impl ChatEndpoint {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            #[must_use]
            pub const fn nsid(self) -> &'static str {
                match self {
                    $(Self::$variant => $nsid),+
                }
            }

            #[must_use]
            pub const fn declared_errors(self) -> &'static [ChatProtocolErrorCode] {
                match self {
                    $(Self::$variant => &[$(ChatProtocolErrorCode::$error),+]),+
                }
            }

            #[must_use]
            pub fn declares(self, code: ChatProtocolErrorCode) -> bool {
                self.declared_errors().contains(&code)
            }
        }

        impl FromStr for ChatEndpoint {
            type Err = UnknownChatEndpoint;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($nsid => Ok(Self::$variant)),+,
                    _ => Err(UnknownChatEndpoint),
                }
            }
        }
    };
}

define_endpoint_contracts!(
    PublishDirectRequestKeys => ("blue.catbird.chat.publishDirectRequestKeys", [
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        CutoverRequired,
        SignedOperationExpired,
        RecipientKeysUnavailable,
        RequestPolicyDenied,
        PreparationExpired,
        PreparationCancelled,
        PreparationRevoked,
        PreparationConflict,
        ExistingDirect,
        ArtifactTooLarge,
        CapacityUnavailable,
        InvalidBootstrap,
        ImportHorizonTooShort,
        StaleLegacyPrior,
        InvalidSignature,
        IdempotencyConflict,
        ProtocolUpgradeRequired,
        RequestNotAccepted,
        UnavailableIntroduction,
        RateLimited,
        RecipientAuthorityUnsupported
    ]),
    PrepareDirectRequest => ("blue.catbird.chat.prepareDirectRequest", [
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        CutoverRequired,
        SignedOperationExpired,
        RecipientKeysUnavailable,
        RequestPolicyDenied,
        PreparationExpired,
        PreparationCancelled,
        PreparationRevoked,
        PreparationConflict,
        ExistingDirect,
        ArtifactTooLarge,
        CapacityUnavailable,
        InvalidBootstrap,
        ImportHorizonTooShort,
        StaleLegacyPrior,
        InvalidSignature,
        IdempotencyConflict,
        ProtocolUpgradeRequired,
        RequestNotAccepted,
        UnavailableIntroduction,
        RateLimited,
        RecipientAuthorityUnsupported
    ]),
    GetDirectRequestOutcome => ("blue.catbird.chat.getDirectRequestOutcome", [
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        CutoverRequired,
        SignedOperationExpired,
        RecipientKeysUnavailable,
        RequestPolicyDenied,
        PreparationExpired,
        PreparationCancelled,
        PreparationRevoked,
        PreparationConflict,
        ExistingDirect,
        ArtifactTooLarge,
        CapacityUnavailable,
        InvalidBootstrap,
        ImportHorizonTooShort,
        StaleLegacyPrior,
        InvalidSignature,
        IdempotencyConflict,
        ProtocolUpgradeRequired,
        RequestNotAccepted,
        UnavailableIntroduction,
        RateLimited,
        RecipientAuthorityUnsupported
    ]),
    CancelDirectRequestPreparation => ("blue.catbird.chat.cancelDirectRequestPreparation", [
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        CutoverRequired,
        SignedOperationExpired,
        RecipientKeysUnavailable,
        RequestPolicyDenied,
        PreparationExpired,
        PreparationCancelled,
        PreparationRevoked,
        PreparationConflict,
        ExistingDirect,
        ArtifactTooLarge,
        CapacityUnavailable,
        InvalidBootstrap,
        ImportHorizonTooShort,
        StaleLegacyPrior,
        InvalidSignature,
        IdempotencyConflict,
        ProtocolUpgradeRequired,
        RequestNotAccepted,
        UnavailableIntroduction,
        RateLimited,
        RecipientAuthorityUnsupported
    ]),
    PublishDirectRequest => ("blue.catbird.chat.publishDirectRequest", [
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        CutoverRequired,
        SignedOperationExpired,
        RecipientKeysUnavailable,
        RequestPolicyDenied,
        PreparationExpired,
        PreparationCancelled,
        PreparationRevoked,
        PreparationConflict,
        ExistingDirect,
        ArtifactTooLarge,
        CapacityUnavailable,
        InvalidBootstrap,
        ImportHorizonTooShort,
        StaleLegacyPrior,
        InvalidSignature,
        IdempotencyConflict,
        ProtocolUpgradeRequired,
        RequestNotAccepted,
        UnavailableIntroduction,
        RateLimited,
        RecipientAuthorityUnsupported
    ]),
    AcceptConversation => ("blue.catbird.chat.acceptConversation", [
        AccountSessionExpired,
        BlockedRelationship,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        GroupInvitesDisabled,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        InvitationNotFound,
        InvitationNotPending,
        InvitationProvenanceMismatch,
        KeyPackageUnavailable,
        MessagesDisabled,
        NotFollowedByRecipient,
        NotParticipant,
        RateLimited,
        RelationshipPolicyUnavailable,
        StaleCoordinates,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        CapacityUnavailable,
    ]),
    AcknowledgeWelcome => ("blue.catbird.chat.acknowledgeWelcome", [
        AccountSessionExpired,
        AcknowledgementConflict,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InvalidSignature,
        RateLimited,
        WelcomeExpired,
        WelcomeNotFound,
        WelcomeSuperseded,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        CapacityUnavailable,
    ]),
    ActivateReset => ("blue.catbird.chat.activateReset", [
        AccountSessionExpired,
        AdminRequired,
        ConversationNotAccepted,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidGenesisGroupInfo,
        InvalidMetadataSnapshot,
        InvalidMlsArtifact,
        InvalidRequest,
        InvalidSignature,
        MetadataNonceReuse,
        NotAuthorized,
        AccountTakedown,
        NotMember,
        RateLimited,
        ResetRequestNotFound,
        ResetRequestStale,
        StaleCoordinates,
        UnsupportedMlsProfile,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    CancelLeafRecovery => ("blue.catbird.chat.cancelLeafRecovery", [
        AccountSessionExpired,
        CancellationConflict,
        ConversationNotAccepted,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        LeafRecoveryNotFound,
        NotAuthorized,
        AccountTakedown,
        RateLimited,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    CancelLeave => ("blue.catbird.chat.cancelLeave", [
        AccountSessionExpired,
        CancellationConflict,
        ConversationNotAccepted,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        LeaveRequestNotFound,
        NotAuthorized,
        AccountTakedown,
        RateLimited,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    CloseConversation => ("blue.catbird.chat.closeConversation", [
        AccountSessionExpired,
        ConversationCloseNotAllowed,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        NotParticipant,
        RateLimited,
        StaleCoordinates,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        CapacityUnavailable,
    ]),
    CreateConversation => ("blue.catbird.chat.createConversation", [
        AccountSessionExpired,
        BlockedRelationship,
        ConversationAlreadyExists,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        GroupInvitesDisabled,
        IdempotencyConflict,
        InvalidGenesisGroupInfo,
        InvalidMetadataSnapshot,
        InvalidMlsArtifact,
        InvalidRequest,
        InvalidSignature,
        InvitationLimitReached,
        MessagesDisabled,
        MetadataNonceReuse,
        NotAuthorized,
        AccountTakedown,
        NotFollowedByRecipient,
        RateLimited,
        RelationshipPolicyUnavailable,
        SignedOperationExpired,
        UnsupportedMlsProfile,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    AcknowledgeEntries => ("blue.catbird.chat.acknowledgeEntries", [
        AccountSessionExpired,
        ConversationNotFound,
        CutoverRequired,
        DeviceBindingMismatch,
        DeviceNotLeaf,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InvalidSignature,
        NotAuthorized,
        AccountTakedown,
        ProtocolUpgradeRequired,
    ]),
    EnrollDevice => ("blue.catbird.chat.enrollDevice", [
        AccountSessionExpired,
        AuthenticationGenerationConflict,
        CutoverRequired,
        DeviceAlreadyExists,
        DeviceLimitReached,
        DeviceTombstoned,
        IdempotencyConflict,
        InvalidKeyPackage,
        InvalidRequest,
        InvalidSignature,
        KeyPackageInventoryLimitReached,
        NotAuthorized,
        AccountTakedown,
        RateLimited,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    GetConversationState => ("blue.catbird.chat.getConversationState", [
        AccountSessionExpired,
        AccessOutsideMembershipInterval,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        NotEntitled,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetConversations => ("blue.catbird.chat.getConversations", [
        AccountSessionExpired,
        CursorExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InventorySessionMismatch,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetDeviceKey => ("blue.catbird.chat.getDeviceKey", [
        AccountSessionExpired, CutoverRequired, DeviceNotRegistered,
        DeviceRevoked, DeviceKeyNotFound, InvalidRequest, RateLimited,
        ProtocolUpgradeRequired, NotAuthorized, AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetDevices => ("blue.catbird.chat.getDevices", [
        AccountSessionExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetEntries => ("blue.catbird.chat.getEntries", [
        AccountSessionExpired,
        AccessOutsideMembershipInterval,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        NotEntitled,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetLeafRecoveryInbox => ("blue.catbird.chat.getLeafRecoveryInbox", [
        AccountSessionExpired,
        CursorExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InventorySessionExpired,
        InventorySessionMismatch,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetOwnDevices => ("blue.catbird.chat.getOwnDevices", [
        AccountSessionExpired,
        CursorExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetPendingWelcomes => ("blue.catbird.chat.getPendingWelcomes", [
        AccountSessionExpired,
        CursorExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InventorySessionExpired,
        InventorySessionMismatch,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    GetSubscriptionTicket => ("blue.catbird.chat.getSubscriptionTicket", [
        AccountSessionExpired,
        CursorExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InventoryIncomplete,
        InventorySessionExpired,
        InventorySessionMismatch,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    RegisterPushGateway => ("blue.catbird.chat.registerPushGateway", [
        AccountSessionExpired,
        CutoverRequired,
        DeviceBindingMismatch,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidGatewayUrl,
        InvalidRequest,
        InvalidSignature,
        NotAuthorized,
        AccountTakedown,
        ProtocolUpgradeRequired,
    ]),
    RelaySpaceCredential => ("blue.catbird.chat.relaySpaceCredential", [
        AccountSessionExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidDelegationToken,
        InvalidRequest,
        InvalidTargetEndpoint,
        NotAuthorized,
        AccountTakedown,
        ProtocolUpgradeRequired,
        UpstreamError,
    ]),
    RelaySpaceRead => ("blue.catbird.chat.relaySpaceRead", [
        AccountSessionExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidNsid,
        InvalidRequest,
        InvalidTargetEndpoint,
        NotAuthorized,
        AccountTakedown,
        ProtocolUpgradeRequired,
        UpstreamError,
    ]),
    PublishTyping => ("blue.catbird.chat.publishTyping", [
        AccountSessionExpired,
        BlockedRelationship,
        ConversationNotAccepted,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotLeaf,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        RateLimited,
        RecipientNotReady,
        RelationshipPolicyUnavailable,
        StaleCoordinates,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    RejectWelcome => ("blue.catbird.chat.rejectWelcome", [
        AccountSessionExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidRequest,
        InvalidSignature,
        RateLimited,
        RejectionConflict,
        WelcomeExpired,
        WelcomeNotFound,
        WelcomeSuperseded,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        CapacityUnavailable,
    ]),
    ReplenishKeyPackages => ("blue.catbird.chat.replenishKeyPackages", [
        AccountSessionExpired,
        AuthenticationGenerationConflict,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidKeyPackage,
        InvalidRequest,
        InvalidSignature,
        KeyPackageInventoryLimitReached,
        NotAuthorized,
        AccountTakedown,
        RateLimited,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    RequestLeafRecovery => ("blue.catbird.chat.requestLeafRecovery", [
        AccountSessionExpired,
        BlockedRelationship,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        DeviceUnattested,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        KeyPackageUnavailable,
        LeafRecoveryAlreadyOpen,
        NotParticipant,
        RateLimited,
        RelationshipPolicyUnavailable,
        StaleCoordinates,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ChannelAuthorizationRequired,
        DelegationTokenRejected,
        ChannelAccessDenied,
    ]),
    RequestLeave => ("blue.catbird.chat.requestLeave", [
        AccountSessionExpired,
        ConversationNotAccepted,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        DirectParticipantMutationForbidden,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        LastAdminRequired,
        LeaveAlreadyPending,
        NotMember,
        RateLimited,
        StaleCoordinates,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    RequestReset => ("blue.catbird.chat.requestReset", [
        AccountSessionExpired,
        ConversationNotAccepted,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        NotMember,
        RateLimited,
        ResetAlreadyPending,
        StaleCoordinates,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    RevokeDevice => ("blue.catbird.chat.revokeDevice", [
        AccountSessionExpired,
        AuthenticationGenerationConflict,
        CutoverRequired,
        DeviceNotFound,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        NotAuthorized,
        AccountTakedown,
        RateLimited,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
    ]),
    DeleteAccountData => ("blue.catbird.chat.deleteAccountData", [
        AccountSessionExpired,
        AccountTakedown,
        CutoverRequired,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        NotAuthorized,
        PeerErasurePending,
        PeerErasureUnverified,
        PeerHomeUnavailable,
        RateLimited,
        ServiceUnavailable,
        SignerUnavailable,
    ]),
    ApproveDevice => ("blue.catbird.chat.approveDevice", [
        AccountSessionExpired,
        AuthenticationGenerationConflict,
        CutoverRequired,
        DeviceAlreadyActive,
        DeviceBindingMismatch,
        DeviceLimitReached,
        DeviceNotFound,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        NotAuthorized,
        AccountTakedown,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    SendMessage => ("blue.catbird.chat.sendMessage", [
        AccountSessionExpired,
        BlobBindingConflict,
        BlobNotFound,
        BlockedRelationship,
        ConversationNotAccepted,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotLeaf,
        DeviceNotRegistered,
        DeviceRevoked,
        IdempotencyConflict,
        InvalidApplicationMessage,
        InvalidRequest,
        InvalidSignature,
        NotMember,
        RateLimited,
        RecipientNotReady,
        RelationshipPolicyUnavailable,
        StaleCoordinates,
        StaleSend,
        UnsupportedMlsProfile,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ChannelAuthorizationRequired,
        DelegationTokenRejected,
        ChannelAccessDenied,
    ]),
    SubmitTransition => ("blue.catbird.chat.submitTransition", [
        AccountSessionExpired,
        AdminRequired,
        BlockedRelationship,
        CommitterSelfRemovalForbidden,
        ConversationLeafLimitReached,
        ConversationNotAccepted,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotLeaf,
        DeviceNotRegistered,
        DeviceRevoked,
        DirectParticipantMutationForbidden,
        DuplicateDeviceLeaf,
        ExternalCommitForbidden,
        GroupInvitesDisabled,
        IdempotencyConflict,
        InvalidCommit,
        InvalidLeaveManifest,
        InvalidMetadataSnapshot,
        InvalidRequest,
        InvalidSignature,
        InvalidWelcomeMapping,
        InvitationLimitReached,
        LastAdminRequired,
        LeafRecoveryExpired,
        LeafRecoveryNotFound,
        LeafRecoverySuperseded,
        LeaveRequestExpired,
        LeaveRequestNotFound,
        LeaveRequestStale,
        MetadataNonceReuse,
        MetadataVersionOverflow,
        MissingMetadataSnapshot,
        NotAuthorized,
        AccountTakedown,
        NotFollowedByRecipient,
        NotMember,
        ParticipantLeafLimitReached,
        ParticipantLimitReached,
        RateLimited,
        RelationshipPolicyUnavailable,
        SignedOperationExpired,
        StaleCoordinates,
        StandaloneProposalForbidden,
        UnsupportedMlsProfile,
        ProtocolUpgradeRequired,
        DeviceBindingMismatch,
        ChannelAuthorizationRequired,
        DelegationTokenRejected,
        ChannelAccessDenied,
        PublicReadSpaceForbidden,
        BatchMixedRecoveryKinds,
        ModeratorRequired,
    ]),
    SubscribeEvents => ("blue.catbird.chat.subscribeEvents", [
        AccountSessionExpired,
        CursorExpired,
        CutoverRequired,
        DeviceNotRegistered,
        DeviceRevoked,
        InvalidTicket,
        RateLimited,
        ProtocolUpgradeRequired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
    ]),
    CreateInviteLink => ("blue.catbird.chat.createInviteLink", [
        AdminRequired,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        DirectParticipantMutationForbidden,
        FederationRelayUnavailable,
        IdempotencyConflict,
        InvalidPreview,
        InvalidRequest,
        InvalidSignature,
        InviteLinkLimitReached,
        InviteLinkNotFound,
        NotMember,
        SignedOperationExpired,
        StaleCoordinates,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    RevokeInviteLink => ("blue.catbird.chat.revokeInviteLink", [
        AdminRequired,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        DirectParticipantMutationForbidden,
        FederationRelayUnavailable,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        InviteLinkAlreadyRevoked,
        InviteLinkNotFound,
        NotMember,
        SignedOperationExpired,
        StaleCoordinates,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    GetInviteLinkPreview => ("blue.catbird.chat.getInviteLinkPreview", [
        FederationRelayUnavailable,
        InvalidRequest,
        RateLimited,
    ]),
    ListInviteLinks => ("blue.catbird.chat.listInviteLinks", [
        AdminRequired,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        DirectParticipantMutationForbidden,
        FederationRelayUnavailable,
        InvalidRequest,
        NotEntitled,
        NotMember,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    RedeemInviteLink => ("blue.catbird.chat.redeemInviteLink", [
        BlockedRelationship,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        FederationRelayUnavailable,
        GroupFull,
        IdempotencyConflict,
        InvalidKeyPackage,
        InvalidLinkProof,
        InvalidRequest,
        InvalidSignature,
        InviteLinkExhausted,
        InviteLinkExpired,
        InviteLinkNotFound,
        InviteLinkRevoked,
        JoinRequestAlreadyPending,
        JoinRequestLimitReached,
        KeyPackageUnavailable,
        NotAllowedByInviteLink,
        RelationshipPolicyUnavailable,
        RemovedFromConversation,
        SignedOperationExpired,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
        ChannelAuthorizationRequired,
        DelegationTokenRejected,
        ChannelAccessDenied,
    ]),
    ResolveJoinRequest => ("blue.catbird.chat.resolveJoinRequest", [
        AdminRequired,
        BlockedRelationship,
        ConversationNotFound,
        CoordinateOverflow,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        FederationRelayUnavailable,
        GroupFull,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        InviteLinkExhausted,
        InviteLinkExpired,
        InviteLinkRevoked,
        JoinRequestAlreadyResolved,
        JoinRequestExpired,
        JoinRequestNotFound,
        NotMember,
        RelationshipPolicyUnavailable,
        RemovedFromConversation,
        SignedOperationExpired,
        StaleCoordinates,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    WithdrawJoinRequest => ("blue.catbird.chat.withdrawJoinRequest", [
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        FederationRelayUnavailable,
        IdempotencyConflict,
        InvalidRequest,
        InvalidSignature,
        JoinRequestAlreadyResolved,
        JoinRequestNotFound,
        SignedOperationExpired,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    ListJoinRequests => ("blue.catbird.chat.listJoinRequests", [
        AdminRequired,
        ConversationNotFound,
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        DirectParticipantMutationForbidden,
        FederationRelayUnavailable,
        InvalidRequest,
        NotEntitled,
        NotMember,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
    ListOwnJoinRequests => ("blue.catbird.chat.listOwnJoinRequests", [
        CutoverRequired,
        DeviceNotRegistered,
        DevicePendingApproval,
        DeviceRevoked,
        InvalidRequest,
        AccountSessionExpired,
        NotAuthorized,
        AccountTakedown,
        DeviceBindingMismatch,
        ProtocolUpgradeRequired,
        RateLimited,
    ]),
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownChatEndpoint;

impl fmt::Display for UnknownChatEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("unknown clean-chat endpoint")
    }
}

impl std::error::Error for UnknownChatEndpoint {}

/// A public error that has been checked against the exact endpoint Lexicon.
/// Its fields are private so an adapter cannot manufacture an undeclared pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointProtocolError {
    endpoint: ChatEndpoint,
    code: ChatProtocolErrorCode,
}

impl EndpointProtocolError {
    pub fn new(
        endpoint: ChatEndpoint,
        code: ChatProtocolErrorCode,
    ) -> Result<Self, UndeclaredEndpointError> {
        if endpoint.declares(code) {
            Ok(Self { endpoint, code })
        } else {
            Err(UndeclaredEndpointError { endpoint, code })
        }
    }

    #[must_use]
    pub const fn endpoint(self) -> ChatEndpoint {
        self.endpoint
    }

    #[must_use]
    pub const fn code(self) -> ChatProtocolErrorCode {
        self.code
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndeclaredEndpointError {
    endpoint: ChatEndpoint,
    code: ChatProtocolErrorCode,
}

impl UndeclaredEndpointError {
    #[must_use]
    pub const fn endpoint(self) -> ChatEndpoint {
        self.endpoint
    }

    #[must_use]
    pub const fn code(self) -> ChatProtocolErrorCode {
        self.code
    }
}

impl fmt::Display for UndeclaredEndpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("error code is not declared for clean-chat endpoint")
    }
}

impl std::error::Error for UndeclaredEndpointError {}

/// Controls whether a failure may cross the protocol boundary. Internal
/// variants intentionally carry no database error, artifact, identifier, or
/// free-form string that an adapter could leak to a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorExposure {
    Protocol(EndpointProtocolError),
    InvariantViolation,
    StorageFailure,
}

impl ErrorExposure {
    #[must_use]
    pub const fn public_code(self) -> Option<ChatProtocolErrorCode> {
        match self {
            Self::Protocol(error) => Some(error.code()),
            Self::InvariantViolation | Self::StorageFailure => None,
        }
    }

    #[must_use]
    pub const fn public_error(self) -> Option<EndpointProtocolError> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::InvariantViolation | Self::StorageFailure => None,
        }
    }
}
