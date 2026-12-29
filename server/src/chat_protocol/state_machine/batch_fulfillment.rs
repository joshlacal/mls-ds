//! Channel batched membership fulfillment (`signedBatchMembershipFulfillment`,
//! Spec §6.3 / Review Focus #2).
//!
//! Pure validation and canonical derivation helpers shared between the
//! transactional repository executor (`repository/batch_fulfillment.rs`) and
//! historical state-machine hydration.

use sha2::{Digest, Sha256};

use super::*;

pub(crate) const MAX_BATCH_RECOVERY_REQUESTS: usize = 64;
pub(crate) const MAX_BATCH_LEAVE_REQUESTS: usize = 64;
pub(crate) const MAX_BATCH_LEAF_CHANGES: usize = 128;
pub(crate) const MAX_BATCH_PARTICIPANT_CHANGES: usize = 64;

const BATCH_DELIVERY_WELCOME_ID_DOMAIN: &[u8] = b"CATBIRD-CHAT-BATCH-WELCOME-ID\0";

/// Derive the canonical, deterministic per-delivery UUIDv4 `welcomeId` for one
/// recipient in a multi-recipient `batchWelcomeBundle`.
///
/// Each recipient receives its own 1:1 `chat.welcome_bundles` and
/// `chat.welcome_deliveries` row keyed by this UUIDv4 while all recipients in
/// the batch share one `chat.welcome_shared_group_info` row keyed by
/// `bundle_welcome_id`.
pub(crate) fn derive_batch_delivery_welcome_id(
    bundle_welcome_id: &[u8; 16],
    recovery_request_id: &[u8; 16],
) -> [u8; 16] {
    let mut digest = Sha256::new();
    digest.update(BATCH_DELIVERY_WELCOME_ID_DOMAIN);
    digest.update(bundle_welcome_id);
    digest.update(recovery_request_id);
    let hash: [u8; 32] = digest.finalize().into();
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

/// Enforce the MANDATORY channel batch composition rule (Spec §6.3 / Review
/// Focus #2, `D-2`/`O13`):
///
/// A `signedBatchMembershipFulfillment` batch that contains ANY `joinAdd`
/// recovery request MUST NOT also contain ANY `add` or `replace` recovery
/// request. Because an RFC 9420 multi-recipient Welcome encrypts one shared
/// `GroupInfo` (carrying optional `0xFF03` history keys) under a single
/// `welcome_secret`, mixing `joinAdd` with same-DID sibling `add`/`replace`
/// would leak prior history keys to a `pending_approval` sibling device.
/// Committers MUST split work into a `joinAdd`-only batch and an
/// `add`/`replace`/`leave` batch.
pub(crate) fn enforce_batch_recovery_composition(
    recovery_kinds: &[LeafRecoveryKind],
) -> Result<(), StateMachineError> {
    let has_join_add = recovery_kinds
        .iter()
        .any(|kind| *kind == LeafRecoveryKind::JoinAdd);
    let has_add_or_replace = recovery_kinds
        .iter()
        .any(|kind| matches!(kind, LeafRecoveryKind::Add | LeafRecoveryKind::Replace));
    if has_join_add && has_add_or_replace {
        return Err(StateMachineError::BatchMixedRecoveryKinds);
    }
    Ok(())
}

/// Parse a closed `#batchMembershipFulfillmentManifest` object into its
/// sealed state-machine binding.
pub(crate) fn parse_batch_membership_fulfillment_manifest(
    manifest: &crate::chat_protocol::transcript::ClosedObjectRef<'_>,
) -> Result<BatchMembershipFulfillmentManifestBinding, StateMachineError> {
    let participant_values = match manifest.get("participantChanges") {
        Some(CanonicalValueRef::Array(values)) => values,
        _ => return Err(StateMachineError::InvalidHydrationAuthority),
    };
    if participant_values.len() > MAX_BATCH_PARTICIPANT_CHANGES {
        return Err(StateMachineError::InvalidHydrationAuthority);
    }
    let mut participant_changes = Vec::with_capacity(participant_values.len());
    for index in 0..participant_values.len() {
        let Some(CanonicalValueRef::Object(change)) = participant_values.get(index) else {
            return Err(StateMachineError::InvalidHydrationAuthority);
        };
        let principal = closed_principal(&change, "userDid")?;
        participant_changes.push(match closed_text(&change, "$type")? {
            "blue.catbird.chat.defs#addParticipant" => ManifestParticipantChange::Add(principal),
            "blue.catbird.chat.defs#removeParticipant" => {
                ManifestParticipantChange::Remove(principal)
            }
            "blue.catbird.chat.defs#changeParticipantRole" => {
                ManifestParticipantChange::ChangeRole(
                    principal,
                    parse_participant_role(closed_text(&change, "role")?)?,
                )
            }
            _ => return Err(StateMachineError::InvalidHydrationAuthority),
        });
    }

    let leaf_values = match manifest.get("leafChanges") {
        Some(CanonicalValueRef::Array(values)) => values,
        _ => return Err(StateMachineError::InvalidHydrationAuthority),
    };
    if leaf_values.is_empty() || leaf_values.len() > MAX_BATCH_LEAF_CHANGES {
        return Err(StateMachineError::InvalidHydrationAuthority);
    }
    let mut leaf_changes = Vec::with_capacity(leaf_values.len());
    for index in 0..leaf_values.len() {
        let Some(CanonicalValueRef::Object(change)) = leaf_values.get(index) else {
            return Err(StateMachineError::InvalidHydrationAuthority);
        };
        let device = closed_device(&change, "userDid", "deviceId")?;
        leaf_changes.push(match closed_text(&change, "$type")? {
            "blue.catbird.chat.defs#addLeafByRecovery" => ManifestLeafChange::Add {
                device,
                recovery_request_id: closed_uuid(&change, "recoveryRequestId")?,
                key_package_ref: closed_fixed_bytes(&change, "keyPackageRef")?,
            },
            "blue.catbird.chat.defs#removeLeaf" => ManifestLeafChange::Remove(device),
            _ => return Err(StateMachineError::InvalidHydrationAuthority),
        });
    }

    let recovery_request_ids = match manifest.get("recoveryRequestIds") {
        None => Vec::new(),
        Some(CanonicalValueRef::Array(values)) => {
            if values.is_empty() || values.len() > MAX_BATCH_RECOVERY_REQUESTS {
                return Err(StateMachineError::InvalidHydrationAuthority);
            }
            let mut ids = Vec::with_capacity(values.len());
            for index in 0..values.len() {
                let Some(CanonicalValueRef::Uuid(id)) = values.get(index) else {
                    return Err(StateMachineError::InvalidHydrationAuthority);
                };
                ids.push(*id.as_bytes());
            }
            ids
        }
        _ => return Err(StateMachineError::InvalidHydrationAuthority),
    };

    let leave_request_ids = match manifest.get("leaveRequestIds") {
        None => Vec::new(),
        Some(CanonicalValueRef::Array(values)) => {
            if values.is_empty() || values.len() > MAX_BATCH_LEAVE_REQUESTS {
                return Err(StateMachineError::InvalidHydrationAuthority);
            }
            let mut ids = Vec::with_capacity(values.len());
            for index in 0..values.len() {
                let Some(CanonicalValueRef::Uuid(id)) = values.get(index) else {
                    return Err(StateMachineError::InvalidHydrationAuthority);
                };
                ids.push(*id.as_bytes());
            }
            ids
        }
        _ => return Err(StateMachineError::InvalidHydrationAuthority),
    };

    let welcome_bundle = match manifest.get("welcomeBundle") {
        None => None,
        Some(CanonicalValueRef::Object(bundle)) => {
            let welcome_id = closed_uuid(&bundle, "welcomeId")?;
            let opaque_welcome = match bundle.get("opaqueWelcome") {
                Some(CanonicalValueRef::Bytes(value)) => value.to_vec(),
                _ => return Err(StateMachineError::InvalidHydrationAuthority),
            };
            let shared_encrypted_group_info_sha256 =
                closed_fixed_bytes::<32>(&bundle, "sharedEncryptedGroupInfoSha256")?;
            let delivery_values = match bundle.get("deliveries") {
                Some(CanonicalValueRef::Array(values))
                    if !values.is_empty() && values.len() <= MAX_BATCH_RECOVERY_REQUESTS =>
                {
                    values
                }
                _ => return Err(StateMachineError::InvalidHydrationAuthority),
            };
            let mut deliveries = Vec::with_capacity(delivery_values.len());
            for index in 0..delivery_values.len() {
                let Some(CanonicalValueRef::Object(delivery)) = delivery_values.get(index) else {
                    return Err(StateMachineError::InvalidHydrationAuthority);
                };
                deliveries.push(BatchWelcomeDeliveryBinding {
                    recipient: closed_device(&delivery, "recipientDid", "recipientDeviceId")?,
                    recovery_request_id: closed_uuid(&delivery, "recoveryRequestId")?,
                    key_package_ref: closed_fixed_bytes(&delivery, "keyPackageRef")?,
                    encrypted_group_secrets_sha256: closed_fixed_bytes(
                        &delivery,
                        "encryptedGroupSecretsSha256",
                    )?,
                });
            }
            Some(BatchWelcomeBundleBinding {
                welcome_id,
                opaque_welcome,
                shared_encrypted_group_info_sha256,
                deliveries,
            })
        }
        _ => return Err(StateMachineError::InvalidHydrationAuthority),
    };

    Ok(BatchMembershipFulfillmentManifestBinding {
        participant_changes,
        leaf_changes,
        recovery_request_ids,
        leave_request_ids,
        welcome_bundle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_composition_allows_pure_join_add_or_pure_add_replace() {
        assert!(enforce_batch_recovery_composition(&[]).is_ok());
        assert!(enforce_batch_recovery_composition(&[
            LeafRecoveryKind::JoinAdd,
            LeafRecoveryKind::JoinAdd,
        ])
        .is_ok());
        assert!(enforce_batch_recovery_composition(&[
            LeafRecoveryKind::Add,
            LeafRecoveryKind::Replace,
        ])
        .is_ok());
    }

    #[test]
    fn batch_composition_rejects_mixing_join_add_with_add_or_replace() {
        assert_eq!(
            enforce_batch_recovery_composition(
                &[LeafRecoveryKind::JoinAdd, LeafRecoveryKind::Add,]
            ),
            Err(StateMachineError::BatchMixedRecoveryKinds)
        );
        assert_eq!(
            enforce_batch_recovery_composition(&[
                LeafRecoveryKind::JoinAdd,
                LeafRecoveryKind::Replace,
            ]),
            Err(StateMachineError::BatchMixedRecoveryKinds)
        );
    }

    #[test]
    fn derived_batch_delivery_welcome_id_is_valid_deterministic_uuid_v4() {
        let bundle = *Uuid::new_v4().as_bytes();
        let req_a = *Uuid::new_v4().as_bytes();
        let req_b = *Uuid::new_v4().as_bytes();
        let derived_a1 = derive_batch_delivery_welcome_id(&bundle, &req_a);
        let derived_a2 = derive_batch_delivery_welcome_id(&bundle, &req_a);
        let derived_b = derive_batch_delivery_welcome_id(&bundle, &req_b);
        assert!(is_uuid_v4(&derived_a1));
        assert!(is_uuid_v4(&derived_b));
        assert_eq!(derived_a1, derived_a2);
        assert_ne!(derived_a1, derived_b);
        assert_ne!(derived_a1, bundle);
    }
}
