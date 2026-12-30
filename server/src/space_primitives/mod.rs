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

#[cfg(any(test, feature = "compat-servers"))]
pub(crate) fn encode_tid_micros(micros: u64, clock_id: u16) -> String {
    petrel_core::Tid::from_parts(
        micros & petrel_core::Tid::MAX_TIMESTAMP_MICROS,
        clock_id & 0x03ff,
    )
    .expect("53-bit timestamp and 10-bit clock ID always form a valid TID")
    .into_string()
}

pub(crate) fn decode_tid_micros(tid: &str) -> Option<u64> {
    petrel_core::Tid::parse(tid)
        .ok()
        .map(|parsed| parsed.timestamp_micros())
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
        // Leading characters 'c'..'j' set bit 63 and are rejected by draft-holmgren-at-repository-04.
        assert!(decode_tid_micros("c222222222222").is_none());
        assert!(decode_tid_micros("jzzzzzzzzzzzz").is_none());
        assert!(decode_tid_micros("0222222222222").is_none());
        assert!(decode_tid_micros("3jui7kd54zh2y").is_some());
        assert_eq!(decode_tid_micros("2222222222222"), Some(0));
        assert_eq!(
            decode_tid_micros("bzzzzzzzzzzzz"),
            Some(petrel_core::Tid::MAX_TIMESTAMP_MICROS)
        );
    }

    #[test]
    fn encode_tid_micros_enforces_53_bit_timestamp_and_10_bit_clock_id() {
        assert_eq!(encode_tid_micros(0, 0), "2222222222222");
        assert_eq!(
            encode_tid_micros(petrel_core::Tid::MAX_TIMESTAMP_MICROS, 0x03ff),
            "bzzzzzzzzzzzz"
        );
        // Bits above 53 in micros and above 10 in clock_id are masked off.
        let high_bits_micros = (0b1011u64 << 53) | 1_700_000_000_123_456;
        let encoded = encode_tid_micros(high_bits_micros, 0xfc00 | 42);
        let parsed = petrel_core::Tid::parse(&encoded).expect("canonical TID");
        assert_eq!(parsed.timestamp_micros(), 1_700_000_000_123_456);
        assert_eq!(parsed.clock_id(), 42);
        assert_eq!(decode_tid_micros(&encoded), Some(1_700_000_000_123_456));
    }
}
