//! Test harness mounting of chat_protocol modules for integration test suites.
//!
//! Provides the complete `chat_protocol` module tree in its canonical hierarchy
//! without modifying production rustdoc or relaxing production visibility.

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/cursor.rs"]
pub mod cursor;

#[allow(unused_imports)]
pub(crate) use cursor::{
    decode_capability_token, mint_capability_token, CapabilityToken, CursorCodec, CursorCodecError,
    CursorSealer, DeviceCursorBinding, EventCursor, InventoryPageBinding, InventoryPageDomain,
    InventoryPageLocator, InventorySessionBinding, InventorySessionToken,
    LockedInventoryPageVerification, OsSecureRandom, OwnDeviceCursorBinding, SealedCapability,
    SealerBinding, SealerError, SecureRandom, SecureRandomError, VerifiedInventoryPageCursor,
};

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/model.rs"]
pub mod model;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/transcript.rs"]
pub mod transcript;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/validation.rs"]
pub mod validation;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/relationship_policy.rs"]
pub mod relationship_policy;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/read_projection.rs"]
pub mod read_projection;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/federation_routing.rs"]
pub mod federation_routing;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/read_authority.rs"]
pub mod read_authority;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/dpop.rs"]
pub mod dpop;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/device_activity.rs"]
pub mod device_activity;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/public_state.rs"]
pub mod public_state;

// Encrypted-requests modules referenced by the mounted repository/state files.
#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/direct_request_transcript.rs"]
pub mod direct_request_transcript;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/invite_link.rs"]
pub mod invite_link;

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/request_push.rs"]
pub mod request_push;
#[allow(unused_imports)]
pub mod error {
    pub use catbird_server::chat_protocol::error::*;
}

#[allow(dead_code)]
pub fn is_bare_did(value: &str) -> bool {
    catbird_server::chat_protocol::is_bare_did(value)
}
pub mod snapshot {
    pub use catbird_server::chat_protocol::snapshot::*;
}
// `repository/recovery_erasure_read.rs` carries an inline test that seeds through the
// server's own fixtures.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use catbird_server::chat_protocol::test_support::*;
}
pub mod wire {
    pub use catbird_server::chat_protocol::wire::*;
}

#[allow(dead_code, unused_imports, unfulfilled_lint_expectations)]
#[path = "."]
pub mod repository {
    #[path = "../../../server/src/chat_protocol/repository/acceptance.rs"]
    pub mod acceptance;
    #[path = "../../../server/src/chat_protocol/repository/auth.rs"]
    pub mod auth;
    #[path = "../../../server/src/chat_protocol/repository/close_terminal.rs"]
    pub mod close_terminal;
    #[path = "../../../server/src/chat_protocol/repository/conversation.rs"]
    pub mod conversation;
    #[path = "../../../server/src/chat_protocol/repository/coordinate.rs"]
    pub mod coordinate;
    #[path = "../../../server/src/chat_protocol/repository/core.rs"]
    pub mod core;
    #[path = "../../../server/src/chat_protocol/repository/creation.rs"]
    pub mod creation;
    #[path = "../../../server/src/chat_protocol/repository/delivery.rs"]
    pub mod delivery;
    #[path = "../../../server/src/chat_protocol/repository/device_approval.rs"]
    pub mod device_approval;
    #[allow(unused_imports, clippy::manual_is_multiple_of)]
    #[path = "../../../server/src/chat_protocol/repository/device_directory.rs"]
    pub mod device_directory;
    #[path = "../../../server/src/chat_protocol/repository/direct_request_lifecycle.rs"]
    pub mod direct_request_lifecycle;
    #[path = "../../../server/src/chat_protocol/repository/direct_request_opening.rs"]
    pub mod direct_request_opening;
    #[path = "../../../server/src/chat_protocol/repository/direct_request_preparation.rs"]
    pub mod direct_request_preparation;
    #[path = "../../../server/src/chat_protocol/repository/direct_request_publication.rs"]
    pub mod direct_request_publication;
    #[path = "../../../server/src/chat_protocol/repository/direct_request_receipts.rs"]
    pub mod direct_request_receipts;
    #[path = "../../../server/src/chat_protocol/repository/direct_request_retention.rs"]
    pub mod direct_request_retention;
    #[path = "../../../server/src/chat_protocol/repository/entry_read.rs"]
    pub mod entry_read;
    #[path = "../../../server/src/chat_protocol/repository/execution_context.rs"]
    pub mod execution_context;
    #[path = "../../../server/src/chat_protocol/repository/expiry_sweep.rs"]
    pub mod expiry_sweep;
    #[path = "../../../server/src/chat_protocol/repository/inventory.rs"]
    pub mod inventory;
    pub mod invite_links {
        use crate::chat_protocol::transcript::SignedMutationKind;
        use uuid::Uuid;

        pub(in crate::chat_protocol::repository) struct InviteLinkReplayPostStateProof {
            _sealed: (),
            bytes32: [u8; 32],
            bytes64: [u8; 64],
            mutation_kind: SignedMutationKind,
        }

        impl InviteLinkReplayPostStateProof {
            pub(in crate::chat_protocol::repository) fn transaction_id(&self) -> &str {
                ""
            }
            pub(in crate::chat_protocol::repository) fn operation_id(&self) -> Uuid {
                Uuid::nil()
            }
            pub(in crate::chat_protocol::repository) fn principal_did(&self) -> &str {
                ""
            }
            pub(in crate::chat_protocol::repository) fn endpoint_nsid(&self) -> &str {
                ""
            }
            pub(in crate::chat_protocol::repository) fn mutation_kind(&self) -> SignedMutationKind {
                self.mutation_kind
            }
            pub(in crate::chat_protocol::repository) fn request_digest(&self) -> &[u8; 32] {
                &self.bytes32
            }
            pub(in crate::chat_protocol::repository) fn accepted_request_sha256(
                &self,
            ) -> &[u8; 32] {
                &self.bytes32
            }
            pub(in crate::chat_protocol::repository) fn signature(&self) -> &[u8; 64] {
                &self.bytes64
            }
            pub(in crate::chat_protocol::repository) fn post_state_digest(&self) -> &[u8; 32] {
                &self.bytes32
            }
            pub(in crate::chat_protocol::repository) fn expected_response_sha256(
                &self,
            ) -> &[u8; 32] {
                &self.bytes32
            }
            pub(in crate::chat_protocol::repository) fn expected_status(&self) -> i32 {
                0
            }
            pub(in crate::chat_protocol::repository) fn validates_seal(&self) -> bool {
                false
            }
        }
    }
    #[path = "../../../server/src/chat_protocol/repository/key_packages.rs"]
    pub mod key_packages;
    #[path = "../../../server/src/chat_protocol/repository/leave.rs"]
    pub mod leave;
    #[path = "../../../server/src/chat_protocol/repository/message_delivery.rs"]
    pub mod message_delivery;
    #[path = "../../../server/src/chat_protocol/repository/message_event.rs"]
    pub mod message_event;
    #[path = "../../../server/src/chat_protocol/repository/prelude.rs"]
    pub mod prelude;
    #[path = "../../../server/src/chat_protocol/repository/recovery.rs"]
    pub mod recovery;
    #[path = "../../../server/src/chat_protocol/repository/relationship.rs"]
    pub mod relationship;
    pub mod remote_prefix {
        use sha2::{Digest, Sha256};
        use uuid::Uuid;
        #[derive(Debug)]
        pub struct HistoricalWriteWitness {
            _sealed: (),
        }
        impl HistoricalWriteWitness {
            pub fn allows_direct_welcome_creation(&self) -> bool {
                false
            }
        }
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum BootstrapLocalIdLabel {
            ParticipantPeriod,
            LeafPeriod,
            MetadataSnapshot,
        }
        impl BootstrapLocalIdLabel {
            pub fn as_str(&self) -> &'static str {
                match self {
                    Self::ParticipantPeriod => "participant-period",
                    Self::LeafPeriod => "leaf-period",
                    Self::MetadataSnapshot => "metadata-snapshot",
                }
            }
        }

        pub fn derive_bootstrap_local_id(
            conversation_id: Uuid,
            source_entry_id: Uuid,
            label: BootstrapLocalIdLabel,
            entity_key: &[u8],
        ) -> Uuid {
            let mut hasher = Sha256::new();
            hasher.update(b"CATBIRD-CLEAN-REMOTE-BOOTSTRAP-LOCAL-ID-V1\0");
            hasher.update(conversation_id.as_bytes());
            hasher.update(source_entry_id.as_bytes());
            let label = label.as_str().as_bytes();
            hasher.update((label.len() as u16).to_be_bytes());
            hasher.update(label);
            hasher.update((entity_key.len() as u32).to_be_bytes());
            hasher.update(entity_key);
            let mut bytes: [u8; 16] = hasher.finalize()[..16].try_into().expect("fixed length");
            bytes[6] = (bytes[6] & 0x0f) | 0x40;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            Uuid::from_bytes(bytes)
        }
    }
    #[path = "../../../server/src/chat_protocol/repository/reset.rs"]
    pub mod reset;
    #[path = "../../../server/src/chat_protocol/repository/revocation.rs"]
    pub mod revocation;
    #[path = "../../../server/src/chat_protocol/repository/submit_transition.rs"]
    pub mod submit_transition;
    #[path = "../../../server/src/chat_protocol/repository/subscription.rs"]
    pub mod subscription;
    #[path = "../../../server/src/chat_protocol/repository/ticket.rs"]
    pub mod ticket;
    #[path = "../../../server/src/chat_protocol/repository/transition.rs"]
    pub mod transition;
    #[path = "../../../server/src/chat_protocol/repository/welcome.rs"]
    pub mod welcome;
    #[path = "../../../server/src/chat_protocol/repository/welcome_terminal.rs"]
    pub mod welcome_terminal;
    pub mod federation {
        use catbird_server::blue_catbird::chat::ConversationCoordinates;
        use catbird_server::blue_catbird::mls_ds::submit_commit::Input as SubmitCommit;
        use uuid::Uuid;

        #[allow(clippy::too_many_arguments)]
        pub async fn enqueue_federated_welcome_job(
            _transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
            _conversation_id: Uuid,
            _target_ds_did: &str,
            _recipient_did_str: &str,
            _recipient_device_id: Uuid,
            _welcome_id: Uuid,
            _recovery_request_id: Uuid,
            _reserved_ref: &[u8; 32],
            _opaque_welcome: &[u8],
            _sha256: &[u8; 32],
            _append: &super::delivery::AppendEntry,
            _seq: u64,
            _coordinates: ConversationCoordinates,
            _pub_snap_sha: &[u8; 32],
            _tree_sum_sha: &[u8; 32],
            _sequencer_term: u64,
        ) -> Result<Uuid, super::super::state_machine::ExecutorError> {
            Ok(Uuid::nil())
        }

        pub async fn enqueue_clean_federation_message_jobs(
            _tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
            _conversation_id: Uuid,
            _entry: &super::delivery::AppendEntry,
            _seq: u64,
            _sequencer_term: u64,
        ) -> Result<usize, catbird_server::federation::errors::FederationError> {
            Ok(0)
        }

        pub fn build_federated_commit_envelope(
            _conversation_id: Uuid,
            _transition_id: Uuid,
            _sequencer_ds_did: &str,
            _signed_request_bytes: &[u8],
            _sequencer_term: u64,
            _received_at: &crate::chat_protocol::validation::CanonicalTimestamp,
        ) -> Result<SubmitCommit, catbird_server::federation::errors::FederationError> {
            Err(
                catbird_server::federation::errors::FederationError::InvalidEnvelope {
                    reason: "test stub".to_string(),
                },
            )
        }
    }
}

#[allow(dead_code, unfulfilled_lint_expectations)]
#[path = "../../../server/src/chat_protocol/state_machine.rs"]
pub mod state_machine;

#[allow(dead_code)]
pub(crate) fn mint_signed_repository_authority(
    pre_replay: dpop::PreReplayCryptographicVerification,
    canonical: transcript::CanonicalSignedMutation,
    stored_public_key: &[u8],
    repository_receipt: repository::auth::RepositoryAuthorityReceipt,
) -> Result<dpop::VerifiedChatDeviceRequest, model::AuthPrimitiveError> {
    dpop::mint_signed_repository_authority(
        pre_replay,
        canonical,
        stored_public_key,
        repository_receipt,
    )
}

#[allow(dead_code)]
pub(crate) fn mint_unsigned_repository_authority(
    pre_replay: dpop::PreReplayCryptographicVerification,
    repository_receipt: repository::auth::RepositoryAuthorityReceipt,
) -> dpop::VerifiedChatDeviceRequest {
    dpop::mint_unsigned_repository_authority(pre_replay, repository_receipt)
}
