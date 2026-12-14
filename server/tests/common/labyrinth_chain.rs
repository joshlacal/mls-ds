//! Test-built epoch chains (`epochPublic`, labyrinth SPEC §5.3) with keys the
//! test controls: a deterministic XEdDSA signer for `selfSig` / `prevSig`
//! and the [CB-18] attestation by a harness chat device. The crate's golden
//! vectors (`harness::vectors`) cover crate interop; these cover chains the
//! crate never signs (wrong `prevSig`, attacker-built heads).

#![allow(dead_code)]

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::{clamp_integer, Scalar};
use ed25519_dalek::Signer as _;
use serde_json::Value;
use sha2::{Digest, Sha512};

use catbird_server::labyrinth::heads::{attestation_message, compute_epoch_head};

use crate::harness::{b, Device};

/// XEdDSA public key (X25519 u-coordinate) of private key `k`.
pub fn xpub(k: [u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(k).to_bytes()
}

/// XEdDSA signature (Signal spec §2.3-2.4) with a deterministic nonce.
pub fn xsign(k: [u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut a = Scalar::from_bytes_mod_order(clamp_integer(k));
    let mut a_point = EdwardsPoint::mul_base(&a);
    if a_point.compress().as_bytes()[31] >> 7 == 1 {
        a = -a;
        a_point = -a_point;
    }
    let nonce: [u8; 64] = Sha512::digest([&k[..], msg].concat()).into();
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

/// One link of a test chain: the epoch's signing key and its head.
#[derive(Clone, Copy)]
pub struct Link {
    pub signing_seed: [u8; 32],
    pub head: [u8; 32],
}

/// Build epoch `n` of `attester`'s DID: signing key `signing_seed`, linked
/// to `prev` (`None` for genesis) whose key signs `prevSig` unless
/// `prev_signer` overrides it.
pub fn epoch_public(
    attester: &Device,
    n: u64,
    signing_seed: [u8; 32],
    prev: Option<Link>,
    prev_signer: Option<[u8; 32]>,
) -> (Value, Link) {
    epoch_public_for_key(
        &attester.did,
        &attester.chat_key,
        n,
        signing_seed,
        prev,
        prev_signer,
    )
}

pub fn epoch_public_for_key(
    did: &str,
    chat_key: &ed25519_dalek::SigningKey,
    n: u64,
    signing_seed: [u8; 32],
    prev: Option<Link>,
    prev_signer: Option<[u8; 32]>,
) -> (Value, Link) {
    let auth = [n as u8 ^ signing_seed[0] ^ 0x21; 32];
    let enc = vec![n as u8 ^ signing_seed[0] ^ 0x42; 1216];
    let signing = xpub(signing_seed);
    let members_hash = [n as u8 ^ signing_seed[0] ^ 0x55; 32];
    let head = compute_epoch_head(
        n,
        &auth,
        &enc,
        &signing,
        &members_hash,
        prev.as_ref().map(|p| &p.head),
        did,
    );
    let self_sig = xsign(
        signing_seed,
        &[
            b"minos.unstructured_signature.epoch_self:".as_slice(),
            &head,
        ]
        .concat(),
    );
    let chat_pub = chat_key.verifying_key().to_bytes();
    let mut v = serde_json::json!({
        "epochNumber": n,
        "authPubkey": b(&auth),
        "encryptionPubkey": b(&enc),
        "signingPubkey": b(&signing),
        "membersHash": b(&members_hash),
        "epochHead": b(&head),
        "selfSig": b(&self_sig),
        "attestation": {
            "transportPubkey": b(&chat_pub),
            "sig": b(&chat_key.sign(&attestation_message(did, &head)).to_bytes()),
        },
    });
    if let Some(p) = prev {
        let signer = prev_signer.unwrap_or(p.signing_seed);
        let prev_sig = xsign(
            signer,
            &[
                b"minos.unstructured_signature.epoch_prev:".as_slice(),
                &head,
            ]
            .concat(),
        );
        v["previousEpochHead"] = b(&p.head);
        v["prevSig"] = b(&prev_sig);
    }
    (v, Link { signing_seed, head })
}

/// Sign `PARTRIDGE-PROMOTE-V1:` binding `(did, device_id, caller_signing_key, head)`
/// with `prev.signing_seed` (when chained) or `link.signing_seed` (on genesis).
pub fn promotion_sig(device: &Device, link: &Link, prev: Option<Link>) -> [u8; 64] {
    let msg = catbird_server::labyrinth::heads::promotion_sig_message(
        &device.did,
        device.device_id,
        &device.chat_pub(),
        &link.head,
    );
    let signer = prev.map(|p| p.signing_seed).unwrap_or(link.signing_seed);
    xsign(signer, &msg)
}

/// Build the `publishEpochHead` JSON input with a valid `promotionSig`.
pub fn publish_input(device: &Device, epoch: &Value, link: &Link, prev: Option<Link>) -> Value {
    let sig = promotion_sig(device, link, prev);
    serde_json::json!({
        "epoch": epoch,
        "promotionSig": b(&sig),
    })
}

/// Build the `publishEpochHead` JSON input for a pre-built golden-vector epoch
/// using its XEdDSA signing seed.
pub fn publish_with_seed(device: &Device, epoch: &Value, signing_seed: [u8; 32]) -> Value {
    let head: [u8; 32] = crate::harness::unb(&epoch["epochHead"])
        .try_into()
        .expect("32-byte epochHead");
    let msg = catbird_server::labyrinth::heads::promotion_sig_message(
        &device.did,
        device.device_id,
        &device.chat_pub(),
        &head,
    );
    let sig = xsign(signing_seed, &msg);
    serde_json::json!({
        "epoch": epoch,
        "promotionSig": b(&sig),
    })
}
