//! Strict, fail-closed parsing of the P-256 `Multikey` verification methods in
//! a DID document.
//!
//! Every matching method must belong to the expected DID, be controlled by it,
//! have type `Multikey`, and hold one Base58Btc-encoded, compressed P-256 key
//! that is a valid curve point. Duplicate matching IDs are an error, so a
//! document can never offer two keys under one name.

use std::collections::HashSet;

use p256::ecdsa::VerifyingKey;
use serde_json::Value;

const MULTIKEY_TYPE: &str = "Multikey";
/// Multicodec varint prefix for a compressed P-256 key (`p256-pub`, `0x1200`).
const MULTICODEC_P256_PUB: [u8; 2] = [0x80, 0x24];
/// Byte length of a compressed SEC1 P-256 public key.
pub const P256_COMPRESSED_LEN: usize = 33;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DidMultikeyError {
    #[error("DID document missing id")]
    MissingDocumentId,
    #[error("DID document id mismatch")]
    DocumentOwnerMismatch,
    #[error("DID document missing verificationMethod array")]
    MissingVerificationMethods,
    #[error("verification method not found")]
    MethodNotFound,
    #[error("duplicate or ambiguous verification method")]
    AmbiguousMethod,
    #[error("verification method missing id")]
    MissingMethodId,
    #[error("verification method controller mismatch")]
    ControllerMismatch,
    #[error("verification method type must be Multikey")]
    InvalidMethodType,
    #[error("verification method missing publicKeyMultibase")]
    MissingPublicKeyMultibase,
    #[error("invalid multibase encoding")]
    InvalidMultibase,
    #[error("publicKeyMultibase must use Base58Btc encoding")]
    InvalidMultibaseBase,
    #[error("unsupported or mismatched multicodec prefix")]
    UnsupportedMulticodec,
    #[error("invalid multikey byte length")]
    InvalidKeyLength,
    #[error("invalid cryptographic public key or off-curve point")]
    InvalidPublicKey,
}

type Result<T> = std::result::Result<T, DidMultikeyError>;
type P256Key = [u8; P256_COMPRESSED_LEN];

fn decode_p256_multikey(encoded: &str) -> Result<P256Key> {
    let (base, raw) = multibase::decode(encoded).map_err(|_| DidMultikeyError::InvalidMultibase)?;
    if base != multibase::Base::Base58Btc {
        return Err(DidMultikeyError::InvalidMultibaseBase);
    }
    if raw.len() < MULTICODEC_P256_PUB.len() {
        return Err(DidMultikeyError::InvalidKeyLength);
    }
    let key = raw
        .strip_prefix(&MULTICODEC_P256_PUB)
        .ok_or(DidMultikeyError::UnsupportedMulticodec)?;
    let key: P256Key = key
        .try_into()
        .map_err(|_| DidMultikeyError::InvalidKeyLength)?;
    VerifyingKey::from_sec1_bytes(&key).map_err(|_| DidMultikeyError::InvalidPublicKey)?;
    Ok(key)
}

fn decode_p256_method(method: &Value, controller: &str) -> Result<P256Key> {
    if method.get("controller").and_then(Value::as_str) != Some(controller) {
        return Err(DidMultikeyError::ControllerMismatch);
    }
    if method.get("type").and_then(Value::as_str) != Some(MULTIKEY_TYPE) {
        return Err(DidMultikeyError::InvalidMethodType);
    }
    decode_p256_multikey(
        method
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .ok_or(DidMultikeyError::MissingPublicKeyMultibase)?,
    )
}

fn extract(
    document: &Value,
    expected_did: &str,
    require_all_ids: bool,
    mut matches: impl FnMut(&str) -> bool,
) -> Result<Vec<(String, P256Key)>> {
    let document_id = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(DidMultikeyError::MissingDocumentId)?;
    if document_id != expected_did {
        return Err(DidMultikeyError::DocumentOwnerMismatch);
    }
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .ok_or(DidMultikeyError::MissingVerificationMethods)?;
    let mut seen = HashSet::new();
    let mut extracted = Vec::new();
    for method in methods {
        let Some(id) = method.get("id").and_then(Value::as_str) else {
            if require_all_ids {
                return Err(DidMultikeyError::MissingMethodId);
            }
            continue;
        };
        if !matches(id) {
            continue;
        }
        if !seen.insert(id) {
            return Err(DidMultikeyError::AmbiguousMethod);
        }
        extracted.push((id.to_owned(), decode_p256_method(method, expected_did)?));
    }
    Ok(extracted)
}

/// The one P-256 key that `expected_did` publishes under exactly `method_id`.
pub fn extract_p256_multikey(
    document: &Value,
    expected_did: &str,
    method_id: &str,
) -> Result<P256Key> {
    extract(document, expected_did, false, |id| id == method_id)?
        .pop()
        .map(|(_, key)| key)
        .ok_or(DidMultikeyError::MethodNotFound)
}

/// Every P-256 key whose method ID starts with `id_prefix`. With
/// `require_all_ids`, a method without a string `id` is an error.
pub fn extract_p256_multikeys_by_prefix(
    document: &Value,
    expected_did: &str,
    id_prefix: &str,
    require_all_ids: bool,
) -> Result<Vec<(String, P256Key)>> {
    extract(document, expected_did, require_all_ids, |id| {
        id.starts_with(id_prefix)
    })
}

/// Every P-256 key whose method ID satisfies `predicate`.
pub fn extract_p256_multikeys_where(
    document: &Value,
    expected_did: &str,
    predicate: impl FnMut(&str) -> bool,
) -> Result<Vec<(String, P256Key)>> {
    extract(document, expected_did, false, predicate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use multibase::Base;
    use p256::ecdsa::SigningKey;
    use serde_json::json;

    const DID: &str = "did:web:ds.example";

    fn key(seed: u8) -> P256Key {
        SigningKey::from_slice(&[seed; 32])
            .unwrap()
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap()
    }

    fn encode(base: Base, prefix: &[u8], key: &[u8]) -> String {
        multibase::encode(base, [prefix, key].concat())
    }

    fn method(id: &str, seed: u8) -> Value {
        json!({
            "id": id,
            "controller": DID,
            "type": "Multikey",
            "publicKeyMultibase": encode(Base::Base58Btc, &MULTICODEC_P256_PUB, &key(seed)),
        })
    }

    fn document(methods: Vec<Value>) -> Value {
        json!({"id": DID, "verificationMethod": methods})
    }

    #[test]
    fn extracts_exact_prefixed_and_selected_methods() {
        let first = format!("{DID}#receipt-1");
        let second = format!("{DID}#receipt-2");
        let other = format!("{DID}#atproto");
        let doc = document(vec![
            method(&first, 1),
            method(&second, 2),
            method(&other, 3),
        ]);
        assert_eq!(extract_p256_multikey(&doc, DID, &second), Ok(key(2)));
        assert_eq!(
            extract_p256_multikeys_by_prefix(&doc, DID, &format!("{DID}#receipt-"), true),
            Ok(vec![(first, key(1)), (second, key(2))])
        );
        assert_eq!(
            extract_p256_multikeys_where(&doc, DID, |id| id.ends_with("#atproto")),
            Ok(vec![(other, key(3))])
        );
        assert_eq!(
            extract_p256_multikey(&doc, DID, "#receipt-1"),
            Err(DidMultikeyError::MethodNotFound)
        );
    }

    #[test]
    fn rejects_bad_key_encodings() {
        let mut off_curve = [0xff; P256_COMPRESSED_LEN];
        off_curve[0] = 0x02;
        for (encoded, expected) in [
            (
                "not multibase".to_owned(),
                DidMultikeyError::InvalidMultibase,
            ),
            (
                encode(Base::Base64, &MULTICODEC_P256_PUB, &key(1)),
                DidMultikeyError::InvalidMultibaseBase,
            ),
            (
                encode(Base::Base58Btc, &[0xe7, 0x01], &key(1)),
                DidMultikeyError::UnsupportedMulticodec,
            ),
            (
                encode(Base::Base58Btc, &[0x80], &[]),
                DidMultikeyError::InvalidKeyLength,
            ),
            (
                encode(Base::Base58Btc, &MULTICODEC_P256_PUB, &key(1)[..32]),
                DidMultikeyError::InvalidKeyLength,
            ),
            (
                encode(Base::Base58Btc, &MULTICODEC_P256_PUB, &off_curve),
                DidMultikeyError::InvalidPublicKey,
            ),
        ] {
            assert_eq!(decode_p256_multikey(&encoded), Err(expected), "{encoded}");
        }
    }

    #[test]
    fn rejects_wrong_owner_controller_type_and_duplicates() {
        let id = format!("{DID}#receipt-1");
        let exact = |doc: &Value| extract_p256_multikey(doc, DID, &id);

        let mut doc = document(vec![method(&id, 1)]);
        doc["id"] = json!("did:web:other.example");
        assert_eq!(exact(&doc), Err(DidMultikeyError::DocumentOwnerMismatch));
        assert_eq!(
            exact(&json!({"verificationMethod": []})),
            Err(DidMultikeyError::MissingDocumentId)
        );
        assert_eq!(
            exact(&json!({"id": DID})),
            Err(DidMultikeyError::MissingVerificationMethods)
        );

        for (field, value, expected) in [
            (
                "controller",
                json!("did:web:other.example"),
                DidMultikeyError::ControllerMismatch,
            ),
            (
                "type",
                json!("JsonWebKey2020"),
                DidMultikeyError::InvalidMethodType,
            ),
            (
                "publicKeyMultibase",
                Value::Null,
                DidMultikeyError::MissingPublicKeyMultibase,
            ),
        ] {
            let mut bad = method(&id, 1);
            bad[field] = value;
            assert_eq!(exact(&document(vec![bad])), Err(expected), "{field}");
        }

        let duplicated = document(vec![method(&id, 1), method(&id, 2)]);
        assert_eq!(exact(&duplicated), Err(DidMultikeyError::AmbiguousMethod));

        let mut unnamed = method(&id, 2);
        unnamed.as_object_mut().unwrap().remove("id");
        let doc = document(vec![method(&id, 1), unnamed]);
        assert_eq!(exact(&doc), Ok(key(1)));
        assert_eq!(
            extract_p256_multikeys_by_prefix(&doc, DID, &id, true),
            Err(DidMultikeyError::MissingMethodId)
        );
    }
}
