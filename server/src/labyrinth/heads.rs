//! Epoch-head verification delegated to `labyrinth_protocol::epoch_chain` (`Gate 3`, `Gate 6`).

use labyrinth_protocol::epoch_chain::{
    compute_epoch_head as protocol_compute_epoch_head, ed25519_verify_strict,
    promotion_sig_message as protocol_promotion_sig_message,
    verify_promotion_sig as protocol_verify_promotion_sig, xeddsa_verify,
};
pub use labyrinth_protocol::transcripts::EPOCH_PROMOTE_SIG_PREFIX;
use labyrinth_protocol::transcripts::{
    EPOCH_ATTEST_PREFIX, EPOCH_PREV_SIG_PREFIX, EPOCH_SELF_SIG_PREFIX,
};

use super::error::{LabyrinthError, LabyrinthResult};
use super::wire::records::EpochPublic;

/// The parsed fixed-size parts of an `epochPublic` the server checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadParts {
    pub epoch_number: u64,
    pub head: [u8; 32],
    pub members_hash: [u8; 32],
    pub previous_head: Option<[u8; 32]>,
    pub attestation_key: [u8; 32],
    /// The epoch's XEdDSA signing key (X25519 u-coordinate).
    pub signing_key: [u8; 32],
    pub prev_sig: Option<[u8; 64]>,
}

/// `get_epoch_head` (`SPEC §5.3` + `Gate 3` `membersHash` binding) with `user_did`.
pub fn compute_epoch_head(
    epoch_number: u64,
    auth_pubkey: &[u8; 32],
    encryption_pubkey: &[u8],
    signing_pubkey: &[u8; 32],
    members_hash: &[u8; 32],
    previous_head: Option<&[u8; 32]>,
    did: &str,
) -> [u8; 32] {
    protocol_compute_epoch_head(
        epoch_number,
        auth_pubkey,
        encryption_pubkey,
        signing_pubkey,
        members_hash,
        previous_head,
        did,
    )
}

/// The `[CB-18]` attestation message.
pub fn attestation_message(did: &str, head: &[u8; 32]) -> Vec<u8> {
    [
        format!("{EPOCH_ATTEST_PREFIX}{did}:").as_bytes(),
        head.as_slice(),
    ]
    .concat()
}

fn bad_sig(what: &str) -> LabyrinthError {
    LabyrinthError::invalid(format!("{what} does not verify"))
}

/// Verify `EpochPublic` recomputation, `membersHash` binding, Ed25519 attestation,
/// and XEdDSA `selfSig` via `labyrinth_protocol::epoch_chain`.
pub fn verify_epoch_public(did: &str, epoch: &EpochPublic) -> LabyrinthResult<HeadParts> {
    epoch.validate()?;
    let auth_pubkey = epoch.auth_pubkey.array::<32>("authPubkey")?;
    let signing_key = epoch.signing_pubkey.array::<32>("signingPubkey")?;
    let members_hash = epoch.members_hash.array::<32>("membersHash")?;
    let previous_head = epoch
        .previous_epoch_head
        .as_ref()
        .map(|h| h.array::<32>("previousEpochHead"))
        .transpose()?;
    let valid_link_shape = if epoch.epoch_number == 0 {
        previous_head.is_none() && epoch.prev_sig.is_none()
    } else {
        previous_head.is_none() == epoch.prev_sig.is_none()
    };
    if !valid_link_shape {
        return Err(LabyrinthError::invalid(
            "epoch 0 has no previousEpochHead/prevSig and later epochs carry both or neither",
        ));
    }
    let head = epoch.epoch_head.array::<32>("epochHead")?;
    let expected = compute_epoch_head(
        epoch.epoch_number,
        &auth_pubkey,
        &epoch.encryption_pubkey.0,
        &signing_key,
        &members_hash,
        previous_head.as_ref(),
        did,
    );
    if expected != head {
        return Err(LabyrinthError::invalid(
            "epochHead does not match the recomputed head",
        ));
    }
    let attestation_key = epoch
        .attestation
        .transport_pubkey
        .array::<32>("attestation.transportPubkey")?;
    let sig = epoch.attestation.sig.array::<64>("attestation.sig")?;
    ed25519_verify_strict(&attestation_key, &attestation_message(did, &head), &sig)
        .map_err(|_| LabyrinthError::invalid("attestation signature does not verify"))?;

    let self_sig = epoch.self_sig.array::<64>("selfSig")?;
    xeddsa_verify(
        &signing_key,
        &[EPOCH_SELF_SIG_PREFIX, head.as_slice()].concat(),
        &self_sig,
    )
    .map_err(|_| bad_sig("selfSig"))?;

    let prev_sig = epoch
        .prev_sig
        .as_ref()
        .map(|s| s.array::<64>("prevSig"))
        .transpose()?;
    Ok(HeadParts {
        epoch_number: epoch.epoch_number,
        head,
        members_hash,
        previous_head,
        attestation_key,
        signing_key,
        prev_sig,
    })
}

/// Canonical `PARTRIDGE-PROMOTE-V1:` byte transcript signed by `previous_signing_key`
/// or `epoch.signing_pubkey` on `publishEpochHead`.
///
/// Binds the private epoch signing secret to `(did, device_id, caller_signing_key, head)`
/// so a public `EpochPublic` copied from the account's PDS `mailboxKeys` repository
/// cannot be re-attested by an attacker-controlled pending device.
pub fn promotion_sig_message(
    did: &str,
    device_id: uuid::Uuid,
    caller_signing_key: &[u8; 32],
    head: &[u8; 32],
) -> Vec<u8> {
    let device_id_str = device_id.hyphenated().to_string();
    protocol_promotion_sig_message(did, &device_id_str, caller_signing_key, head)
}

/// SPEC §5.3 `prev_sig`: epoch `n`'s head signed by epoch `n - 1`'s signing key.
pub fn verify_prev_sig(parts: &HeadParts, previous_signing_key: &[u8; 32]) -> LabyrinthResult<()> {
    match &parts.prev_sig {
        Some(sig)
            if xeddsa_verify(
                previous_signing_key,
                &[EPOCH_PREV_SIG_PREFIX, parts.head.as_slice()].concat(),
                sig,
            )
            .is_ok() =>
        {
            Ok(())
        }
        _ => Err(bad_sig("prevSig")),
    }
}

/// Verify a `PARTRIDGE-PROMOTE-V1:` `promotionSig` via `labyrinth_protocol::epoch_chain`
/// under either epoch `n - 1`'s XEdDSA signing key (`previous_signing_key`, when chained)
/// or epoch `n`'s XEdDSA signing key (`parts.signing_key`).
pub fn verify_promotion_sig(
    parts: &HeadParts,
    previous_signing_key: Option<&[u8; 32]>,
    did: &str,
    device_id: uuid::Uuid,
    caller_signing_key: &[u8; 32],
    promotion_sig: &[u8; 64],
) -> LabyrinthResult<()> {
    let device_id_str = device_id.hyphenated().to_string();
    protocol_verify_promotion_sig(
        did,
        &device_id_str,
        caller_signing_key,
        &parts.head,
        previous_signing_key,
        &parts.signing_key,
        promotion_sig,
    )
    .map_err(|_| bad_sig("promotionSig"))
}

/// Check genesis / post-purge `floor + 1` restart / contiguous `latest + 1` extension.
pub fn check_chain_link(
    parts: &HeadParts,
    latest: Option<(u64, [u8; 32])>,
    floor: Option<u64>,
) -> LabyrinthResult<()> {
    let ok = match (latest, floor) {
        (None, None) => parts.epoch_number == 0 && parts.previous_head.is_none(),
        (None, Some(prior_max)) => {
            prior_max.checked_add(1) == Some(parts.epoch_number)
                && parts.previous_head.is_none()
                && parts.prev_sig.is_none()
        }
        (Some((n, head)), _) => {
            n.checked_add(1) == Some(parts.epoch_number) && parts.previous_head == Some(head)
        }
    };
    if ok {
        Ok(())
    } else {
        Err(LabyrinthError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "InvalidEpochChain",
            "epoch head must be genesis, restart at floor + 1, or extend the latest head by one",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_link_rules() {
        let parts = |n, prev| HeadParts {
            epoch_number: n,
            head: [9; 32],
            members_hash: [5; 32],
            previous_head: prev,
            attestation_key: [0; 32],
            signing_key: [0; 32],
            prev_sig: prev.map(|_| [7; 64]),
        };
        assert!(check_chain_link(&parts(0, None), None, None).is_ok());
        assert!(check_chain_link(&parts(1, Some([1; 32])), None, None).is_err());
        assert!(check_chain_link(&parts(1, Some([1; 32])), Some((0, [1; 32])), None).is_ok());
        assert!(check_chain_link(&parts(1, Some([2; 32])), Some((0, [1; 32])), None).is_err());
        assert!(check_chain_link(&parts(2, Some([1; 32])), Some((0, [1; 32])), None).is_err());
        assert!(check_chain_link(&parts(0, None), Some((0, [1; 32])), None).is_err());
        // Post-purge floor enforcement:
        assert!(check_chain_link(&parts(0, None), None, Some(1)).is_err());
        assert!(check_chain_link(&parts(1, None), None, Some(1)).is_err());
        assert!(check_chain_link(&parts(2, Some([1; 32])), None, Some(1)).is_err());
        assert!(check_chain_link(&parts(3, None), None, Some(1)).is_err());
        assert!(check_chain_link(&parts(2, None), None, Some(1)).is_ok());
    }

    fn xeddsa_pub_for_test(seed: [u8; 32]) -> [u8; 32] {
        use curve25519_dalek::montgomery::MontgomeryPoint;
        MontgomeryPoint::mul_base_clamped(seed).to_bytes()
    }

    fn xeddsa_sign_for_test(seed: [u8; 32], msg: &[u8]) -> [u8; 64] {
        use curve25519_dalek::edwards::EdwardsPoint;
        use curve25519_dalek::scalar::{clamp_integer, Scalar};
        use sha2::{Digest as _, Sha512};

        let mut a = Scalar::from_bytes_mod_order(clamp_integer(seed));
        let mut a_point = EdwardsPoint::mul_base(&a);
        if a_point.compress().as_bytes()[31] >> 7 == 1 {
            a = -a;
            a_point = -a_point;
        }
        let nonce: [u8; 64] = Sha512::digest([&seed[..], msg].concat()).into();
        let r = Scalar::from_bytes_mod_order_wide(&nonce);
        let r_bytes = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let mut h = Sha512::new();
        h.update(r_bytes);
        h.update(a_point.compress().as_bytes());
        h.update(msg);
        let h = Scalar::from_bytes_mod_order_wide(&h.finalize().into());
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_bytes);
        sig[32..].copy_from_slice((r + h * a).as_bytes());
        sig
    }

    #[test]
    fn promotion_sig_binds_epoch_secret_to_did_device_and_attestation_key() {
        let did = "did:plc:alicepromotiontest000001";
        let device_id = uuid::Uuid::parse_str("018f3f6a-7b2c-4d91-8a5e-0f123456789a").unwrap();
        let other_device = uuid::Uuid::parse_str("018f3f6a-7b2c-4d91-8a5e-999999999999").unwrap();
        let caller_key = [0x44; 32];
        let other_caller_key = [0x55; 32];
        let prev_seed = [0x11; 32];
        let next_seed = [0x22; 32];
        let wrong_seed = [0x33; 32];
        let prev_pub = xeddsa_pub_for_test(prev_seed);
        let next_pub = xeddsa_pub_for_test(next_seed);
        let head = [0x7a; 32];
        let prev_sig = xeddsa_sign_for_test(
            prev_seed,
            &[EPOCH_PREV_SIG_PREFIX, head.as_slice()].concat(),
        );
        let parts = HeadParts {
            epoch_number: 1,
            head,
            members_hash: [0x05; 32],
            previous_head: Some([0x01; 32]),
            attestation_key: caller_key,
            signing_key: next_pub,
            prev_sig: Some(prev_sig),
        };

        let msg = promotion_sig_message(did, device_id, &caller_key, &head);
        let sig_by_prev = xeddsa_sign_for_test(prev_seed, &msg);
        let sig_by_next = xeddsa_sign_for_test(next_seed, &msg);
        let sig_by_wrong = xeddsa_sign_for_test(wrong_seed, &msg);

        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            did,
            device_id,
            &caller_key,
            &sig_by_prev
        )
        .is_ok());
        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            did,
            device_id,
            &caller_key,
            &sig_by_next
        )
        .is_ok());
        // Public prevSig cannot be reused as promotionSig.
        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            did,
            device_id,
            &caller_key,
            &prev_sig
        )
        .is_err());
        // Wrong key, wrong DID, wrong device_id, or wrong caller signing key all fail closed.
        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            did,
            device_id,
            &caller_key,
            &sig_by_wrong
        )
        .is_err());
        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            "did:plc:otheruser000000000000000",
            device_id,
            &caller_key,
            &sig_by_prev
        )
        .is_err());
        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            did,
            other_device,
            &caller_key,
            &sig_by_prev
        )
        .is_err());
        assert!(verify_promotion_sig(
            &parts,
            Some(&prev_pub),
            did,
            device_id,
            &other_caller_key,
            &sig_by_prev
        )
        .is_err());
    }
}
