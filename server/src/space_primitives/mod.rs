//! Narrow Space primitives shared by core `mls-ds` federation and chat routes.
//!
//! These helpers stay unconditionally available when the opt-in `compat-servers`
//! feature (built-in `SpaceHost` HTTP server) is disabled.

pub(crate) mod tokens;

use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use petrel_crypto::{ATProtoJWTVerificationKey as SpaceVerifyingKey, ATProtoKeyCurve, PublicKey};
use petrel_spaces::SpaceRef;

#[allow(dead_code)]
pub(crate) fn p256_verification_key(key: &P256VerifyingKey) -> SpaceVerifyingKey {
    let encoded = key.to_encoded_point(true);
    let public_key = PublicKey::from_sec1(ATProtoKeyCurve::P256, encoded.as_bytes())
        .expect("validated P-256 point");
    SpaceVerifyingKey::from_public_key(&public_key)
}

pub(crate) fn parse_strict_space_ref(raw: &str) -> Option<SpaceRef> {
    SpaceRef::parse(raw).ok()
}

pub fn conversation_space_ref(
    authority: &str,
    key: &str,
) -> Result<SpaceRef, petrel_core::SyntaxError> {
    SpaceRef::from_parts(
        &petrel_core::Did::parse(authority)?,
        &petrel_core::Nsid::parse("blue.catbird.partridge.conversation")?,
        &petrel_core::RecordKey::parse(key)?,
    )
}

#[cfg(feature = "compat-servers")]
const TID_CHARS: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

#[cfg(feature = "compat-servers")]
pub(crate) fn encode_tid_micros(micros: u64, clock_id: u16) -> String {
    let val = ((micros & 0x1fff_ffff_ffff_ffff) << 10) | u64::from(clock_id & 0x03ff);
    let mut out = [b'2'; 13];
    for (idx_pos, slot) in out.iter_mut().enumerate().rev() {
        let shift = (12 - idx_pos) * 5;
        let idx = ((val >> shift) & 0x1f) as usize;
        *slot = TID_CHARS[idx];
    }
    String::from_utf8(out.to_vec()).expect("ASCII TID")
}

pub(crate) fn decode_tid_micros(tid: &str) -> Option<u64> {
    if tid.len() != 13 {
        return None;
    }
    let bytes = tid.as_bytes();
    if bytes[0] > b'j' {
        return None;
    }
    let mut val = 0_u64;
    for &b in bytes {
        let digit = match b {
            b'2'..=b'7' => u64::from(b - b'2'),
            b'a'..=b'z' => u64::from(b - b'a' + 6),
            _ => return None,
        };
        val = (val << 5) | digit;
    }
    Some(val >> 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_space_ref_accepts_only_the_at_space_form() {
        let space = "at:space/did:web:authority.example/blue.catbird.partridge.conversation/c-0";
        let parsed = parse_strict_space_ref(space).expect("canonical Space ref");
        assert_eq!(parsed.space_did().as_str(), "did:web:authority.example");
        assert_eq!(
            parsed.space_type().as_str(),
            "blue.catbird.partridge.conversation"
        );
        assert_eq!(parsed.skey().as_str(), "c-0");
        assert!(parse_strict_space_ref("at://did:web:authority.example/foo/bar").is_none());
    }

    #[test]
    fn conversation_space_ref_formats_canonical_uri() {
        let space =
            conversation_space_ref("did:web:authority.example", "conv-0").expect("valid space ref");
        assert_eq!(
            space.as_str(),
            "at:space/did:web:authority.example/blue.catbird.partridge.conversation/conv-0"
        );
    }

    #[test]
    fn decode_tid_micros_rejects_malformed_tids() {
        assert!(decode_tid_micros("short").is_none());
        assert!(decode_tid_micros("zzzzzzzzzzzzz").is_none());
        assert!(decode_tid_micros("3jui7kd54zh2y").is_some());
    }
}
