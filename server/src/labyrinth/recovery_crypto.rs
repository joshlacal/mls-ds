//! Recovery-share encryption at rest and single-use-key response sealing.
//!
//! The KEK is supplied by a separate mounted file. It is never stored in
//! PostgreSQL, in the tombstone journal, or in an idempotency response.

use std::path::Path;

pub use labyrinth_protocol::limits::{
    RECOVERY_SHARE_ENC_LEN, RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN, RECOVERY_SHARE_SEALED_LEN,
};
pub use labyrinth_protocol::recovery_transit::{
    fetch_verifier, validate_recovery_recipient_public_key, verifier_matches,
    RECOVERY_SHARE_PQ_SUITE, RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
};
use labyrinth_protocol::{RecoveryCrypto as ProtocolRecoveryCrypto, FETCH_VERIFIER_PREFIX};
use zeroize::Zeroizing;

use super::error::{LabyrinthError, LabyrinthResult};

pub const FETCH_PREFIX: &[u8] = FETCH_VERIFIER_PREFIX;

/// One configured KEK. Rotation requires explicit rewrapping of every live
/// row; startup checks all stored key IDs and refuses mismatches.
#[derive(Debug)]
pub struct RecoveryCrypto(ProtocolRecoveryCrypto);

impl RecoveryCrypto {
    /// Load a raw 32-byte KEK from a mounted file. Both environment variables
    /// must be present together; a partial configuration is a startup error.
    pub fn from_env() -> Result<Option<Self>, String> {
        let path = std::env::var("LABYRINTH_RECOVERY_SHARE_KEK_FILE").ok();
        let key_id = std::env::var("LABYRINTH_RECOVERY_SHARE_KEK_ID").ok();
        match (path, key_id) {
            (None, None) => Ok(None),
            (Some(path), Some(key_id)) => {
                let path = Path::new(&path);
                let metadata = std::fs::metadata(path)
                    .map_err(|e| format!("read recovery-share KEK metadata: {e}"))?;
                if !metadata.is_file() {
                    return Err("recovery-share KEK path is not a regular file".into());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err("recovery-share KEK file permits group/other access".into());
                    }
                }
                let key = std::fs::read(path)
                    .map_err(|e| format!("read recovery-share KEK file: {e}"))?;
                Self::new(key_id, key).map(Some)
            }
            _ => Err("set both LABYRINTH_RECOVERY_SHARE_KEK_FILE and _KEK_ID".into()),
        }
    }

    /// Construct from key material and perform a canary encrypt/decrypt.
    pub fn new(key_id: String, key: Vec<u8>) -> Result<Self, String> {
        ProtocolRecoveryCrypto::new(key_id, key)
            .map(Self)
            .map_err(|e| e.to_string())
    }

    pub fn key_id(&self) -> &str {
        self.0.key_id()
    }

    /// A separate MAC key for the append-only erasure journal.
    pub fn journal_key(&self) -> Zeroizing<[u8; 32]> {
        self.0.journal_key()
    }

    /// Returns (12-byte random nonce, 48-byte AES-GCM ciphertext).
    pub fn encrypt_share(
        &self,
        did: &str,
        vid: &[u8; 16],
        share: &[u8; 32],
    ) -> LabyrinthResult<([u8; 12], Vec<u8>)> {
        let (_key_id, nonce, sealed) = self
            .0
            .encrypt_share(did, vid, share)
            .map_err(|_| LabyrinthError::internal())?;
        Ok((nonce, sealed.to_vec()))
    }

    /// Storage-layer representation, including the key ID that must match on
    /// every subsequent read and at startup.
    pub fn encrypt(
        &self,
        did: &str,
        vid: &[u8; 16],
        share: &[u8; 32],
    ) -> LabyrinthResult<(String, [u8; 12], [u8; 48])> {
        self.0
            .encrypt_share(did, vid, share)
            .map_err(|_| LabyrinthError::internal())
    }

    pub fn decrypt_share(
        &self,
        did: &str,
        vid: &[u8; 16],
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> LabyrinthResult<Zeroizing<[u8; 32]>> {
        self.0
            .decrypt_share(did, vid, key_id, nonce, ciphertext)
            .map_err(|_| LabyrinthError::internal())
    }
}

/// Hybrid post-quantum (`ML-KEM-768 + X25519` + `HKDF-SHA256` + `AES-256-GCM`)
/// single-use transit seal for V3 recovery shares (Rule I16), delegated to
/// `labyrinth_protocol::recovery_transit::seal_recovery_share`.
pub fn seal_to_ephemeral_key(
    did: &str,
    vid: &[u8; 16],
    recipient_public_key: &[u8; RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN],
    share: &[u8; 32],
) -> LabyrinthResult<(
    [u8; RECOVERY_SHARE_ENC_LEN],
    [u8; RECOVERY_SHARE_SEALED_LEN],
)> {
    labyrinth_protocol::recovery_transit::seal_recovery_share(did, vid, recipient_public_key, share)
        .map_err(|_| LabyrinthError::invalid("recipientPublicKey is unusable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_binds_did_vid_and_key_id() {
        let c = RecoveryCrypto::new("a".into(), vec![7; 32]).unwrap();
        let vid = [9; 16];
        let share = [3; 32];
        let (nonce, sealed) = c
            .encrypt_share("did:plc:abcdefghijklmnopqrstuvwx", &vid, &share)
            .unwrap();
        assert_eq!(
            c.decrypt_share(
                "did:plc:abcdefghijklmnopqrstuvwx",
                &vid,
                "a",
                &nonce,
                &sealed
            )
            .unwrap()
            .as_ref(),
            &share
        );
        assert!(c
            .decrypt_share(
                "did:plc:abcdefghijklmnopqrstuvwy",
                &vid,
                "a",
                &nonce,
                &sealed
            )
            .is_err());
        assert!(c
            .decrypt_share(
                "did:plc:abcdefghijklmnopqrstuvwx",
                &[8; 16],
                "a",
                &nonce,
                &sealed
            )
            .is_err());
        assert!(c
            .decrypt_share(
                "did:plc:abcdefghijklmnopqrstuvwx",
                &vid,
                "b",
                &nonce,
                &sealed
            )
            .is_err());
    }

    #[test]
    fn key_id_bounds_and_zeroized_journal_key() {
        assert!(RecoveryCrypto::new(String::new(), vec![7; 32]).is_err());
        assert!(RecoveryCrypto::new("k".repeat(64), vec![7; 32]).is_ok());
        assert!(RecoveryCrypto::new("k".repeat(65), vec![7; 32]).is_err());
        let c = RecoveryCrypto::new("k1".into(), vec![0x42; 32]).unwrap();
        let jk: Zeroizing<[u8; 32]> = c.journal_key();
        assert_eq!(jk.len(), 32);
    }
}
