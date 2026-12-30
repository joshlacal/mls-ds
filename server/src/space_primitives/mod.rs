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
        assert!(decode_tid_micros("").is_none());
        assert!(decode_tid_micros("short").is_none());
        assert!(decode_tid_micros("222222222222").is_none());
        assert!(decode_tid_micros("22222222222222").is_none());
        assert!(decode_tid_micros("zzzzzzzzzzzzz").is_none());
        // Leading characters 'c'..'j' set bit 63 and are rejected by draft-holmgren-at-repository-04.
        assert!(decode_tid_micros("c222222222222").is_none());
        assert!(decode_tid_micros("jzzzzzzzzzzzz").is_none());
        assert!(decode_tid_micros("k222222222222").is_none());
        // Non-alphabet characters (including uppercase and 0/1/8/9) are rejected.
        assert!(decode_tid_micros("0222222222222").is_none());
        assert!(decode_tid_micros("1222222222222").is_none());
        assert!(decode_tid_micros("8222222222222").is_none());
        assert!(decode_tid_micros("9222222222222").is_none());
        assert!(decode_tid_micros("222222222222A").is_none());
        assert!(decode_tid_micros("2222222222220").is_none());

        let known = petrel_core::Tid::parse("3jui7kd54zh2y").expect("canonical TID");
        assert_eq!(
            decode_tid_micros("3jui7kd54zh2y"),
            Some(known.timestamp_micros())
        );
        assert_eq!(decode_tid_micros("2222222222222"), Some(0));
        assert_eq!(
            decode_tid_micros("bzzzzzzzzzz22"),
            Some(petrel_core::Tid::MAX_TIMESTAMP_MICROS)
        );
        assert_eq!(
            decode_tid_micros("bzzzzzzzzzzzz"),
            Some(petrel_core::Tid::MAX_TIMESTAMP_MICROS)
        );
    }

    #[test]
    fn encode_tid_micros_matches_reference_encoding_and_boundaries() {
        const REF_ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
        fn reference_encode(micros: u64, clock_id: u16) -> String {
            let val = ((micros & ((1u64 << 53) - 1)) << 10) | u64::from(clock_id & 0x03ff);
            let mut out = [b'2'; 13];
            for (idx_pos, slot) in out.iter_mut().enumerate().rev() {
                let shift = (12 - idx_pos) * 5;
                *slot = REF_ALPHABET[((val >> shift) & 0x1f) as usize];
            }
            String::from_utf8(out.to_vec()).expect("ASCII TID")
        }

        let exact_fixtures = [
            (0u64, 0u16, "2222222222222"),
            (0, 1, "2222222222223"),
            (0, 31, "222222222222z"),
            (0, 32, "2222222222232"),
            (0, 1023, "22222222222zz"),
            (1, 0, "2222222222322"),
            (1, 1023, "22222222223zz"),
            (petrel_core::Tid::MAX_TIMESTAMP_MICROS, 0, "bzzzzzzzzzz22"),
            (
                petrel_core::Tid::MAX_TIMESTAMP_MICROS,
                1023,
                "bzzzzzzzzzzzz",
            ),
        ];
        for (micros, clock_id, expected) in exact_fixtures {
            let encoded = encode_tid_micros(micros, clock_id);
            assert_eq!(encoded, expected);
            assert_eq!(encoded, reference_encode(micros, clock_id));
            assert_eq!(
                encoded,
                petrel_core::Tid::from_parts(micros, clock_id)
                    .expect("valid parts")
                    .as_str()
            );
            assert_eq!(decode_tid_micros(&encoded), Some(micros));
        }

        // Timestamp and clock ID boundary values, including overflow bits above 53 / 10 bits.
        let timestamp_cases = [
            0u64,
            1,
            31,
            32,
            1_700_000_000_123_456,
            (1u64 << 52) - 1,
            1u64 << 52,
            petrel_core::Tid::MAX_TIMESTAMP_MICROS,
            petrel_core::Tid::MAX_TIMESTAMP_MICROS + 1,
            (0b1011u64 << 53) | 1_700_000_000_123_456,
            u64::MAX,
        ];
        let clock_id_cases = [
            0u16,
            1,
            31,
            32,
            42,
            511,
            512,
            1023,
            1024,
            0xfc00 | 42,
            u16::MAX,
        ];

        for &micros in &timestamp_cases {
            for &clock_id in &clock_id_cases {
                let masked_micros = micros & petrel_core::Tid::MAX_TIMESTAMP_MICROS;
                let masked_clock_id = clock_id & 0x03ff;
                let encoded = encode_tid_micros(micros, clock_id);
                let expected = reference_encode(micros, clock_id);
                let from_petrel = petrel_core::Tid::from_parts(masked_micros, masked_clock_id)
                    .expect("masked parts always form a valid TID");

                assert_eq!(encoded, expected);
                assert_eq!(encoded, from_petrel.as_str());

                let parsed = petrel_core::Tid::parse(&encoded).expect("canonical TID");
                assert_eq!(parsed.timestamp_micros(), masked_micros);
                assert_eq!(parsed.clock_id(), masked_clock_id);
                assert_eq!(decode_tid_micros(&encoded), Some(masked_micros));
            }
        }

        // Confirm petrel_core::Tid::from_parts itself rejects out-of-range parts directly.
        assert!(
            petrel_core::Tid::from_parts(petrel_core::Tid::MAX_TIMESTAMP_MICROS + 1, 0).is_err()
        );
        assert!(petrel_core::Tid::from_parts(0, 1024).is_err());
    }
}
