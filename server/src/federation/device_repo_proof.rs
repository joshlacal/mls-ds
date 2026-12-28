//! Verified ATProto repository CARv1 / MST / v3-commit proofs for MLS chat
//! device enrollment (`blue.catbird.chat.device`) and device revocation
//! (`blue.catbird.chat.deviceRevocation`).

use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
    time::Duration,
};

use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use petrel_crypto::{
    ATProtoJWTVerificationKey as RepoVerifyingKey, ATProtoKeyCurve,
    ATProtoSignatureVerificationOptions, PublicKey,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    federation::{
        errors::FederationError,
        receipt::{WriteBodyWire, WRITE_DOMAIN},
        resolver::{send_hardened_resolution_request, DsResolver},
    },
    push_gateway::ssrf::PushGatewaySsrfError,
    util::outbound_body::{
        collect_bounded, OutboundBodyError, ResponseBodyBudget, ERROR_RESPONSE_MAX_BYTES,
    },
};

/// `accountDeletedEntry.keyProof` and `accountDeletedEntry.revocationProof` lexicon ceiling, including CAR framing.
pub(crate) const CHAT_DEVICE_KEY_PROOF_MAX_BYTES: usize = 16 * 1024;
const CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES: usize = 16 * 1024;
const PDS_DEVICE_REVOCATION_DOMAIN: &[u8] = b"CATBIRD-CHAT-PDS-DEVICE-REVOCATION-V1\0";
const CAR_HEADER_MAX_BYTES: usize = 64 * 1024;
const CAR_MAX_BLOCKS: usize = 512;
const MST_MAX_DEPTH: usize = 64;
const DAGCBOR_MAX_DEPTH: usize = 32;
const DAG_CBOR_CODEC: u64 = 0x71;

fn body_read_was_transient(error: &OutboundBodyError) -> bool {
    matches!(
        error,
        OutboundBodyError::DeadlineExceeded | OutboundBodyError::ReadFailed(_)
    )
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeviceRepoProofError {
    #[error("invalid device proof request: {0}")]
    InvalidRequest(String),
    #[error("invalid or SSRF-blocked target endpoint: {0}")]
    InvalidTargetEndpoint(String),
    /// The target answered definitively but unusably (4xx, malformed or
    /// unverifiable response).
    #[error("upstream repository endpoint error: {0}")]
    UpstreamError(String),
    /// The target or a document it needs could not answer now (DNS, connect,
    /// timeout, body read, or HTTP 5xx/429). Nothing was decided: retry.
    #[error("upstream repository endpoint unavailable: {0}")]
    UpstreamUnavailable(String),
    /// A verified PDS repository proof establishes that the device was already revoked
    /// by a sibling or does not match the delete operation being attempted.
    #[error("device revocation proof rejected device authority: {0}")]
    DeviceRevoked(String),
}

fn retryable_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

#[allow(dead_code)]
fn target_endpoint_error(error: PushGatewaySsrfError) -> DeviceRepoProofError {
    match error {
        PushGatewaySsrfError::DnsResolutionFailed(_) => {
            DeviceRepoProofError::UpstreamUnavailable(error.to_string())
        }
        PushGatewaySsrfError::InvalidUrl(_)
        | PushGatewaySsrfError::NonHttpsOrBadPort
        | PushGatewaySsrfError::InvalidPathOrQuery
        | PushGatewaySsrfError::MissingHost
        | PushGatewaySsrfError::ForbiddenIp(_) => {
            DeviceRepoProofError::InvalidTargetEndpoint(error.to_string())
        }
    }
}

pub(crate) fn p256_verification_key(key: &P256VerifyingKey) -> RepoVerifyingKey {
    let encoded = key.to_encoded_point(true);
    let public_key = PublicKey::from_sec1(ATProtoKeyCurve::P256, encoded.as_bytes())
        .expect("validated P-256 point");
    RepoVerifyingKey::from_public_key(&public_key)
}

fn verify_compact(key: &RepoVerifyingKey, alg: &str, input: &[u8], sig: &[u8]) -> bool {
    key.verify_with_options(sig, input, alg, ATProtoSignatureVerificationOptions::JWT)
        .unwrap_or(false)
}

fn decode_tid_micros(tid: &str) -> Option<u64> {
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

fn valid_record_key(rkey: &str) -> bool {
    (1..=512).contains(&rkey.len())
        && rkey != "."
        && rkey != ".."
        && rkey.is_ascii()
        && rkey.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'~' | b'-')
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CarHeader {
    roots: Vec<cid::Cid>,
    version: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UnsignedAtprotoCommitV3 {
    did: String,
    rev: String,
    data: cid::Cid,
    prev: Option<cid::Cid>,
    version: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAtprotoCommitV3 {
    did: String,
    rev: String,
    #[serde(with = "serde_bytes")]
    sig: Vec<u8>,
    data: cid::Cid,
    prev: Option<cid::Cid>,
    version: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MstTreeEntry {
    #[serde(with = "serde_bytes")]
    k: Vec<u8>,
    p: usize,
    t: Option<cid::Cid>,
    v: cid::Cid,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MstNodeData {
    e: Vec<MstTreeEntry>,
    l: Option<cid::Cid>,
}

fn read_uvarint(bytes: &[u8], pos: &mut usize) -> Result<u64, DeviceRepoProofError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..9 {
        let byte = *bytes
            .get(*pos)
            .ok_or_else(|| DeviceRepoProofError::UpstreamError("truncated CAR varint".into()))?;
        *pos += 1;
        if byte < 0x80 {
            if shift > 0 && byte == 0 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-minimal CAR varint".into(),
                ));
            }
            return Ok(value | ((byte as u64) << shift));
        }
        value |= ((byte & 0x7f) as u64) << shift;
        shift += 7;
    }
    Err(DeviceRepoProofError::UpstreamError(
        "CAR varint overflow".into(),
    ))
}

fn read_cbor_uint(bytes: &[u8], pos: &mut usize, info: u8) -> Result<u64, DeviceRepoProofError> {
    match info {
        0..=23 => Ok(info as u64),
        24 => {
            let v = *bytes.get(*pos).ok_or_else(|| {
                DeviceRepoProofError::UpstreamError("truncated CBOR uint8".into())
            })?;
            *pos += 1;
            if v < 24 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-canonical CBOR uint8".into(),
                ));
            }
            Ok(v as u64)
        }
        25 => {
            let slice = bytes
                .get(*pos..pos.saturating_add(2))
                .filter(|s| s.len() == 2)
                .ok_or_else(|| {
                    DeviceRepoProofError::UpstreamError("truncated CBOR uint16".into())
                })?;
            *pos += 2;
            let v = u16::from_be_bytes([slice[0], slice[1]]);
            if v <= u8::MAX as u16 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-canonical CBOR uint16".into(),
                ));
            }
            Ok(v as u64)
        }
        26 => {
            let slice = bytes
                .get(*pos..pos.saturating_add(4))
                .filter(|s| s.len() == 4)
                .ok_or_else(|| {
                    DeviceRepoProofError::UpstreamError("truncated CBOR uint32".into())
                })?;
            *pos += 4;
            let v = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if v <= u16::MAX as u32 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-canonical CBOR uint32".into(),
                ));
            }
            Ok(v as u64)
        }
        27 => {
            let slice = bytes
                .get(*pos..pos.saturating_add(8))
                .filter(|s| s.len() == 8)
                .ok_or_else(|| {
                    DeviceRepoProofError::UpstreamError("truncated CBOR uint64".into())
                })?;
            *pos += 8;
            let v = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if v <= u32::MAX as u64 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-canonical CBOR uint64".into(),
                ));
            }
            Ok(v)
        }
        _ => Err(DeviceRepoProofError::UpstreamError(
            "indefinite or reserved CBOR additional info".into(),
        )),
    }
}

fn verify_canonical_dagcbor_item(
    bytes: &[u8],
    pos: &mut usize,
    depth: usize,
) -> Result<(), DeviceRepoProofError> {
    if depth > DAGCBOR_MAX_DEPTH {
        return Err(DeviceRepoProofError::UpstreamError(
            "DAG-CBOR nesting depth exceeded".into(),
        ));
    }
    let head = *bytes
        .get(*pos)
        .ok_or_else(|| DeviceRepoProofError::UpstreamError("truncated DAG-CBOR item".into()))?;
    *pos += 1;
    let major = head >> 5;
    let info = head & 0x1f;
    match major {
        0 | 1 => {
            read_cbor_uint(bytes, pos, info)?;
            Ok(())
        }
        2 => {
            let len = usize::try_from(read_cbor_uint(bytes, pos, info)?).map_err(|_| {
                DeviceRepoProofError::UpstreamError("CBOR bytes length overflow".into())
            })?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or_else(|| {
                    DeviceRepoProofError::UpstreamError("truncated CBOR bytes".into())
                })?;
            *pos = end;
            Ok(())
        }
        3 => {
            let len = usize::try_from(read_cbor_uint(bytes, pos, info)?).map_err(|_| {
                DeviceRepoProofError::UpstreamError("CBOR text length overflow".into())
            })?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or_else(|| DeviceRepoProofError::UpstreamError("truncated CBOR text".into()))?;
            std::str::from_utf8(&bytes[*pos..end]).map_err(|_| {
                DeviceRepoProofError::UpstreamError("invalid UTF-8 in CBOR text".into())
            })?;
            *pos = end;
            Ok(())
        }
        4 => {
            let count = usize::try_from(read_cbor_uint(bytes, pos, info)?).map_err(|_| {
                DeviceRepoProofError::UpstreamError("CBOR array length overflow".into())
            })?;
            for _ in 0..count {
                verify_canonical_dagcbor_item(bytes, pos, depth + 1)?;
            }
            Ok(())
        }
        5 => {
            let count = usize::try_from(read_cbor_uint(bytes, pos, info)?).map_err(|_| {
                DeviceRepoProofError::UpstreamError("CBOR map length overflow".into())
            })?;
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..count {
                let key_head = *bytes.get(*pos).ok_or_else(|| {
                    DeviceRepoProofError::UpstreamError("truncated CBOR map key".into())
                })?;
                if (key_head >> 5) != 3 {
                    return Err(DeviceRepoProofError::UpstreamError(
                        "DAG-CBOR map key must be a UTF-8 string".into(),
                    ));
                }
                *pos += 1;
                let key_len = usize::try_from(read_cbor_uint(bytes, pos, key_head & 0x1f)?)
                    .map_err(|_| {
                        DeviceRepoProofError::UpstreamError("CBOR map key length overflow".into())
                    })?;
                let key_end = pos
                    .checked_add(key_len)
                    .filter(|&end| end <= bytes.len())
                    .ok_or_else(|| {
                        DeviceRepoProofError::UpstreamError("truncated CBOR map key".into())
                    })?;
                let key_slice = &bytes[*pos..key_end];
                std::str::from_utf8(key_slice).map_err(|_| {
                    DeviceRepoProofError::UpstreamError("invalid UTF-8 in CBOR map key".into())
                })?;
                if let Some(prev) = prev_key {
                    if (prev.len(), prev) >= (key_slice.len(), key_slice) {
                        return Err(DeviceRepoProofError::UpstreamError(
                            "non-canonical or duplicate DAG-CBOR map key order".into(),
                        ));
                    }
                }
                prev_key = Some(key_slice);
                *pos = key_end;
                verify_canonical_dagcbor_item(bytes, pos, depth + 1)?;
            }
            Ok(())
        }
        6 => {
            let tag = read_cbor_uint(bytes, pos, info)?;
            if tag != 42 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "unsupported CBOR tag in DAG-CBOR".into(),
                ));
            }
            let payload_head = *bytes.get(*pos).ok_or_else(|| {
                DeviceRepoProofError::UpstreamError("truncated CBOR CID tag".into())
            })?;
            if (payload_head >> 5) != 2 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "DAG-CBOR tag 42 payload must be byte string".into(),
                ));
            }
            *pos += 1;
            let len = usize::try_from(read_cbor_uint(bytes, pos, payload_head & 0x1f)?).map_err(
                |_| DeviceRepoProofError::UpstreamError("CBOR CID tag length overflow".into()),
            )?;
            let end = pos
                .checked_add(len)
                .filter(|&end| end <= bytes.len())
                .ok_or_else(|| {
                    DeviceRepoProofError::UpstreamError("truncated CBOR CID bytes".into())
                })?;
            let cid_bytes = &bytes[*pos..end];
            if cid_bytes.first() != Some(&0x00) {
                return Err(DeviceRepoProofError::UpstreamError(
                    "DAG-CBOR tag 42 CID missing identity multibase prefix".into(),
                ));
            }
            let parsed = cid::Cid::try_from(&cid_bytes[1..]).map_err(|_| {
                DeviceRepoProofError::UpstreamError("invalid CID inside tag 42".into())
            })?;
            if parsed.to_bytes().as_slice() != &cid_bytes[1..] {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-canonical CID bytes inside tag 42".into(),
                ));
            }
            *pos = end;
            Ok(())
        }
        7 => match info {
            20..=22 => Ok(()),
            _ => Err(DeviceRepoProofError::UpstreamError(
                "floats and undefined are forbidden in ATProto DAG-CBOR".into(),
            )),
        },
        _ => Err(DeviceRepoProofError::UpstreamError(
            "invalid CBOR major".into(),
        )),
    }
}

fn verify_canonical_dagcbor(bytes: &[u8]) -> Result<(), DeviceRepoProofError> {
    let mut pos = 0usize;
    verify_canonical_dagcbor_item(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(DeviceRepoProofError::UpstreamError(
            "trailing bytes after DAG-CBOR block".into(),
        ));
    }
    Ok(())
}

pub(crate) fn parse_verified_car_v1(
    car_bytes: &[u8],
    max_bytes: usize,
) -> Result<(cid::Cid, HashMap<cid::Cid, Vec<u8>>), DeviceRepoProofError> {
    if car_bytes.is_empty() || car_bytes.len() > max_bytes {
        return Err(DeviceRepoProofError::UpstreamError(
            "CARv1 response empty or exceeds size ceiling".into(),
        ));
    }
    let mut pos = 0usize;
    let header_len = usize::try_from(read_uvarint(car_bytes, &mut pos)?)
        .map_err(|_| DeviceRepoProofError::UpstreamError("CAR header length overflow".into()))?;
    if !(1..=CAR_HEADER_MAX_BYTES).contains(&header_len) {
        return Err(DeviceRepoProofError::UpstreamError(
            "CAR header length outside [1, 65536]".into(),
        ));
    }
    let header_end = pos
        .checked_add(header_len)
        .filter(|&end| end <= car_bytes.len())
        .ok_or_else(|| DeviceRepoProofError::UpstreamError("truncated CAR header".into()))?;
    let header_bytes = &car_bytes[pos..header_end];
    pos = header_end;
    verify_canonical_dagcbor(header_bytes)?;
    let header: CarHeader = serde_ipld_dagcbor::from_slice(header_bytes)
        .map_err(|_| DeviceRepoProofError::UpstreamError("malformed CARv1 header".into()))?;
    if header.version != 1 || header.roots.len() != 1 {
        return Err(DeviceRepoProofError::UpstreamError(
            "CARv1 header must have version 1 and exactly 1 root CID".into(),
        ));
    }
    let root_cid = header.roots[0];

    let mut blocks = HashMap::new();
    while pos < car_bytes.len() {
        if blocks.len() >= CAR_MAX_BLOCKS {
            return Err(DeviceRepoProofError::UpstreamError(
                "CARv1 block count exceeds 512".into(),
            ));
        }
        let section_len = usize::try_from(read_uvarint(car_bytes, &mut pos)?).map_err(|_| {
            DeviceRepoProofError::UpstreamError("CAR section length overflow".into())
        })?;
        if section_len == 0 {
            return Err(DeviceRepoProofError::UpstreamError(
                "empty CAR block section".into(),
            ));
        }
        let section_end = pos
            .checked_add(section_len)
            .filter(|&end| end <= car_bytes.len())
            .ok_or_else(|| {
                DeviceRepoProofError::UpstreamError("truncated CAR block section".into())
            })?;
        let section = &car_bytes[pos..section_end];
        pos = section_end;

        let mut reader = Cursor::new(section);
        let block_cid = cid::Cid::read_bytes(&mut reader).map_err(|_| {
            DeviceRepoProofError::UpstreamError("malformed CID in CAR section".into())
        })?;
        let cid_len = usize::try_from(reader.position())
            .map_err(|_| DeviceRepoProofError::UpstreamError("CAR CID length overflow".into()))?;
        let _data_len = section_len.checked_sub(cid_len).ok_or_else(|| {
            DeviceRepoProofError::UpstreamError("CAR section shorter than CID".into())
        })?;
        if block_cid.to_bytes().as_slice() != &section[..cid_len] {
            return Err(DeviceRepoProofError::UpstreamError(
                "non-canonical CID encoding in CAR block".into(),
            ));
        }
        if block_cid.version() != cid::Version::V1 || block_cid.codec() != DAG_CBOR_CODEC {
            return Err(DeviceRepoProofError::UpstreamError(
                "CAR block must use CIDv1 dag-cbor (0x71)".into(),
            ));
        }
        let block_data = &section[cid_len..];
        verify_canonical_dagcbor(block_data)?;
        if petrel_core::Cid::for_dag_cbor(block_data).as_bytes() != block_cid.to_bytes() {
            return Err(DeviceRepoProofError::UpstreamError(
                "CAR block CID digest mismatch".into(),
            ));
        }
        if blocks.insert(block_cid, block_data.to_vec()).is_some() {
            return Err(DeviceRepoProofError::UpstreamError(
                "duplicate CID block in CAR proof".into(),
            ));
        }
    }

    if !blocks.contains_key(&root_cid) {
        return Err(DeviceRepoProofError::UpstreamError(
            "CARv1 proof missing root commit block".into(),
        ));
    }
    Ok((root_cid, blocks))
}

fn require_current_signature(authenticated: bool) -> Result<(), DeviceRepoProofError> {
    if authenticated {
        Ok(())
    } else {
        Err(DeviceRepoProofError::UpstreamError(
            "ATProto commit signature failed verification under target #atproto key".into(),
        ))
    }
}

fn atproto_commit_signature(
    commit_bytes: &[u8],
    expected_did: &str,
    atproto_key: &RepoVerifyingKey,
) -> Result<(cid::Cid, bool), DeviceRepoProofError> {
    let commit: SignedAtprotoCommitV3 = serde_ipld_dagcbor::from_slice(commit_bytes)
        .map_err(|_| DeviceRepoProofError::UpstreamError("malformed ATProto v3 commit".into()))?;
    if commit.version != 3 {
        return Err(DeviceRepoProofError::UpstreamError(
            "ATProto commit version must be 3".into(),
        ));
    }
    if commit.did != expected_did {
        return Err(DeviceRepoProofError::UpstreamError(
            "ATProto commit DID does not match target DID".into(),
        ));
    }
    if decode_tid_micros(&commit.rev).is_none() {
        return Err(DeviceRepoProofError::UpstreamError(
            "ATProto commit rev is not a valid TID".into(),
        ));
    }
    if commit.sig.len() != 64 {
        return Err(DeviceRepoProofError::UpstreamError(
            "ATProto commit signature must be 64 bytes".into(),
        ));
    }
    let unsigned = UnsignedAtprotoCommitV3 {
        did: commit.did,
        rev: commit.rev,
        data: commit.data,
        prev: commit.prev,
        version: commit.version,
    };
    let unsigned_bytes = serde_ipld_dagcbor::to_vec(&unsigned).map_err(|_| {
        DeviceRepoProofError::UpstreamError("failed to encode unsigned ATProto commit".into())
    })?;
    Ok((
        commit.data,
        verify_compact(
            atproto_key,
            match atproto_key {
                RepoVerifyingKey::P256(_) => "ES256",
                RepoVerifyingKey::Secp256k1(_) => "ES256K",
            },
            &unsigned_bytes,
            &commit.sig,
        ),
    ))
}

fn walk_mst_proof(
    blocks: &HashMap<cid::Cid, Vec<u8>>,
    node_cid: cid::Cid,
    target_key: &[u8],
    lower_bound: Option<&[u8]>,
    upper_bound: Option<&[u8]>,
    visited: &mut HashSet<cid::Cid>,
    depth: usize,
) -> Result<Option<cid::Cid>, DeviceRepoProofError> {
    if depth > MST_MAX_DEPTH {
        return Err(DeviceRepoProofError::UpstreamError(
            "MST proof exceeded maximum depth".into(),
        ));
    }
    if !visited.insert(node_cid) {
        return Err(DeviceRepoProofError::UpstreamError(
            "cycle detected in MST proof".into(),
        ));
    }
    let node_bytes = blocks.get(&node_cid).ok_or_else(|| {
        DeviceRepoProofError::UpstreamError("missing MST node block in CAR proof".into())
    })?;
    let node: MstNodeData = serde_ipld_dagcbor::from_slice(node_bytes)
        .map_err(|_| DeviceRepoProofError::UpstreamError("malformed MST node block".into()))?;
    if depth > 0 && node.e.is_empty() && node.l.is_none() {
        return Err(DeviceRepoProofError::UpstreamError(
            "non-root MST node cannot be empty".into(),
        ));
    }

    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(node.e.len());
    for (idx, entry) in node.e.iter().enumerate() {
        if entry.k.is_empty() {
            return Err(DeviceRepoProofError::UpstreamError(
                "MST entry key suffix cannot be empty".into(),
            ));
        }
        let full_key = if idx == 0 {
            if entry.p != 0 {
                return Err(DeviceRepoProofError::UpstreamError(
                    "first MST entry must have zero prefix length".into(),
                ));
            }
            entry.k.clone()
        } else {
            let prev = &keys[idx - 1];
            if entry.p > prev.len() {
                return Err(DeviceRepoProofError::UpstreamError(
                    "MST entry prefix length exceeds previous key".into(),
                ));
            }
            if entry.p < prev.len() && prev[entry.p] == entry.k[0] {
                return Err(DeviceRepoProofError::UpstreamError(
                    "non-canonical MST entry prefix length".into(),
                ));
            }
            let mut full = Vec::with_capacity(entry.p + entry.k.len());
            full.extend_from_slice(&prev[..entry.p]);
            full.extend_from_slice(&entry.k);
            if prev.as_slice() >= full.as_slice() {
                return Err(DeviceRepoProofError::UpstreamError(
                    "MST entries are not in strict lexicographic order".into(),
                ));
            }
            full
        };
        if std::str::from_utf8(&full_key).is_err() {
            return Err(DeviceRepoProofError::UpstreamError(
                "MST entry key is not valid UTF-8".into(),
            ));
        }
        if let Some(lo) = lower_bound {
            if full_key.as_slice() <= lo {
                return Err(DeviceRepoProofError::UpstreamError(
                    "MST entry key violates parent lower bound".into(),
                ));
            }
        }
        if let Some(hi) = upper_bound {
            if full_key.as_slice() >= hi {
                return Err(DeviceRepoProofError::UpstreamError(
                    "MST entry key violates parent upper bound".into(),
                ));
            }
        }
        keys.push(full_key);
    }

    if keys.is_empty() {
        return match node.l {
            Some(left_cid) => walk_mst_proof(
                blocks,
                left_cid,
                target_key,
                lower_bound,
                upper_bound,
                visited,
                depth + 1,
            ),
            None => Ok(None),
        };
    }

    match keys.binary_search_by(|candidate| candidate.as_slice().cmp(target_key)) {
        Ok(idx) => Ok(Some(node.e[idx].v)),
        Err(0) => match node.l {
            Some(left_cid) => walk_mst_proof(
                blocks,
                left_cid,
                target_key,
                lower_bound,
                Some(keys[0].as_slice()),
                visited,
                depth + 1,
            ),
            None => Ok(None),
        },
        Err(insert_pos) => {
            let idx = insert_pos - 1;
            let next_upper = keys.get(insert_pos).map(Vec::as_slice).or(upper_bound);
            match node.e[idx].t {
                Some(sub_cid) => walk_mst_proof(
                    blocks,
                    sub_cid,
                    target_key,
                    Some(keys[idx].as_slice()),
                    next_upper,
                    visited,
                    depth + 1,
                ),
                None => Ok(None),
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChatDeviceRecordProof {
    #[serde(rename = "$type")]
    record_type: String,
    #[serde(with = "serde_bytes")]
    mls_signature_public_key: Vec<u8>,
    algorithm: String,
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChatDeviceRevocationRecordProof {
    #[serde(rename = "$type")]
    record_type: String,
    target_device_id: String,
    actor_device_id: String,
    #[serde(with = "serde_bytes")]
    signer_public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signature: Vec<u8>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    created_at: String,
}

#[derive(Serialize)]
struct PdsDeviceRevocationTranscriptPayload<'a> {
    #[serde(rename = "repoDid")]
    repo_did: &'a str,
    #[serde(rename = "createdAt")]
    created_at: &'a str,
    #[serde(rename = "actorDeviceId")]
    actor_device_id: &'a str,
    #[serde(rename = "targetDeviceId")]
    target_device_id: &'a str,
}

fn check_canonical_device_id(device_id: &str) -> Result<(), DeviceRepoProofError> {
    if !valid_record_key(device_id)
        || uuid::Uuid::parse_str(device_id)
            .map(|id| id.to_string() != device_id)
            .unwrap_or(true)
    {
        return Err(DeviceRepoProofError::InvalidRequest(
            "actorDeviceId is not a canonical UUID record key".into(),
        ));
    }
    Ok(())
}

fn verify_signed_device_rkey_car<T: for<'de> Deserialize<'de>>(
    car_bytes: &[u8],
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
    atproto_key: &RepoVerifyingKey,
    absent_label: &str,
) -> Result<T, DeviceRepoProofError> {
    let (record, authenticated) = device_record_and_signature(
        car_bytes,
        did,
        collection,
        device_id,
        max_bytes,
        atproto_key,
        absent_label,
    )?;
    require_current_signature(authenticated)?;
    serde_ipld_dagcbor::from_slice(&record)
        .map_err(|_| DeviceRepoProofError::UpstreamError(format!("malformed {absent_label}")))
}

fn device_record_and_signature(
    car_bytes: &[u8],
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
    atproto_key: &RepoVerifyingKey,
    absent_label: &str,
) -> Result<(Vec<u8>, bool), DeviceRepoProofError> {
    let (record, authenticated) = device_record_at_head(
        car_bytes,
        did,
        collection,
        device_id,
        max_bytes,
        atproto_key,
        None,
    )?;
    let record = record.ok_or_else(|| {
        DeviceRepoProofError::UpstreamError(format!("{absent_label} is absent from MST"))
    })?;
    Ok((record, authenticated))
}

fn device_record_at_head(
    car_bytes: &[u8],
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
    atproto_key: &RepoVerifyingKey,
    observed_head: Option<cid::Cid>,
) -> Result<(Option<Vec<u8>>, bool), DeviceRepoProofError> {
    check_canonical_device_id(device_id)?;
    let (root_cid, mut blocks) = parse_verified_car_v1(car_bytes, max_bytes)?;
    if observed_head.is_some_and(|head| head != root_cid) {
        return Err(DeviceRepoProofError::UpstreamUnavailable(
            "the actor's repository head changed during the device authority read".into(),
        ));
    }
    let commit = blocks
        .get(&root_cid)
        .ok_or_else(|| DeviceRepoProofError::UpstreamError("missing root commit block".into()))?;
    let (tree, signed) = atproto_commit_signature(commit, did, atproto_key)?;
    let path = format!("{collection}/{device_id}");
    let record = walk_mst_proof(
        &blocks,
        tree,
        path.as_bytes(),
        None,
        None,
        &mut HashSet::new(),
        0,
    )?;
    let bytes = record
        .map(|cid| {
            blocks.remove(&cid).ok_or_else(|| {
                DeviceRepoProofError::UpstreamError(format!(
                    "MST included {collection} CID but CAR omitted record"
                ))
            })
        })
        .transpose()?;
    Ok((bytes, signed))
}

async fn reanchor_device_car<'a>(
    resolver: &DsResolver,
    supplied: &'a [u8],
    did: &str,
    collection: &str,
    device_id: &str,
    maximum: usize,
    current_key: &RepoVerifyingKey,
) -> Result<std::borrow::Cow<'a, [u8]>, DeviceRepoProofError> {
    let (original, signed) = device_record_and_signature(
        supplied,
        did,
        collection,
        device_id,
        maximum,
        current_key,
        collection,
    )?;
    if signed {
        return Ok(std::borrow::Cow::Borrowed(supplied));
    }
    let (current, _) =
        fetch_chat_device_repo_car(resolver, did, collection, device_id, maximum).await?;
    let (record, signed) = device_record_and_signature(
        &current,
        did,
        collection,
        device_id,
        maximum,
        current_key,
        collection,
    )?;
    require_current_signature(signed)?;
    if original != record {
        return Err(DeviceRepoProofError::DeviceRevoked(
            "current repository record differs from deletion evidence".into(),
        ));
    }
    Ok(std::borrow::Cow::Owned(current))
}

/// Retain the original evidence for replication. The temporary current proofs only
/// authorize identical device records when the original repository key has rotated.
pub(super) async fn verify_peer_deletion_evidence(
    resolver: &DsResolver,
    did: &str,
    evidence: &crate::federation::receipt::AccountDeletionEvidence,
    key: &RepoVerifyingKey,
) -> Result<chrono::DateTime<chrono::Utc>, DeviceRepoProofError> {
    evidence
        .check_shape()
        .map_err(DeviceRepoProofError::InvalidRequest)?;
    let write: WriteBodyWire = serde_json::from_slice(&evidence.actor_write.write_body)
        .map_err(|_| DeviceRepoProofError::InvalidRequest("malformed actorWrite".into()))?;
    let mut authenticated = evidence.clone();
    let key_car = evidence
        .key_proof
        .as_deref()
        .ok_or_else(|| DeviceRepoProofError::InvalidRequest("missing device key proof".into()))?;
    if let std::borrow::Cow::Owned(current) =
        reanchor_device_key_car(resolver, key_car, did, &write.actor_device_id, key).await?
    {
        authenticated.key_proof = Some(current);
    }
    let revoked = evidence
        .revocation_proof
        .as_deref()
        .ok_or_else(|| DeviceRepoProofError::InvalidRequest("missing revocation proof".into()))?;
    if let std::borrow::Cow::Owned(current) = reanchor_device_car(
        resolver,
        revoked,
        did,
        "blue.catbird.chat.deviceRevocation",
        &write.actor_device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
        key,
    )
    .await?
    {
        authenticated.revocation_proof = Some(current);
    }
    verify_account_deletion_evidence(did, &authenticated, key)
}

pub(super) async fn reanchor_device_key_car<'a>(
    resolver: &DsResolver,
    supplied: &'a [u8],
    did: &str,
    device_id: &str,
    key: &RepoVerifyingKey,
) -> Result<std::borrow::Cow<'a, [u8]>, DeviceRepoProofError> {
    reanchor_device_car(
        resolver,
        supplied,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
        key,
    )
    .await
}

/// Verify the exact signed repository commit, MST inclusion path, and device record
/// against the DID's independently resolved `#atproto` key.
pub fn verify_chat_device_key_proof(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    atproto_key: &RepoVerifyingKey,
) -> Result<(), DeviceRepoProofError> {
    let (key, _) = chat_device_key_and_creation(car_bytes, did, device_id, atproto_key)?;
    if key != *signing_key {
        return Err(DeviceRepoProofError::UpstreamError(
            "chat device record does not bind the admitted signing key".into(),
        ));
    }
    Ok(())
}

/// Recover the signing key and enrollment instant from the account's signed record.
pub(crate) fn chat_device_key_and_creation(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    atproto_key: &RepoVerifyingKey,
) -> Result<([u8; 32], chrono::DateTime<chrono::Utc>), DeviceRepoProofError> {
    let record: ChatDeviceRecordProof = verify_signed_device_rkey_car(
        car_bytes,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
        atproto_key,
        "chat device record",
    )?;
    decode_enrollment_key(record)
}

fn decode_enrollment_key(
    record: ChatDeviceRecordProof,
) -> Result<([u8; 32], chrono::DateTime<chrono::Utc>), DeviceRepoProofError> {
    if record.record_type != "blue.catbird.chat.device"
        || !record.algorithm.eq_ignore_ascii_case("ed25519")
    {
        return Err(DeviceRepoProofError::InvalidRequest(
            "unsupported device record".into(),
        ));
    }
    let key = record
        .mls_signature_public_key
        .try_into()
        .map_err(|_| DeviceRepoProofError::InvalidRequest("invalid device key length".into()))?;
    let created = chrono::DateTime::parse_from_rfc3339(&record.created_at)
        .map_err(|_| DeviceRepoProofError::InvalidRequest("invalid enrollment timestamp".into()))?;
    Ok((key, created.with_timezone(&chrono::Utc)))
}

/// Independently authorize a destructive federated action with the account's repository key.
/// Only fully proven, device-signed writes over the exact deletion payload establish a cutoff.
pub(crate) fn verify_account_deletion_evidence(
    did: &str,
    evidence: &crate::federation::receipt::AccountDeletionEvidence,
    atproto_key: &RepoVerifyingKey,
) -> Result<chrono::DateTime<chrono::Utc>, DeviceRepoProofError> {
    evidence
        .check_shape()
        .map_err(DeviceRepoProofError::InvalidRequest)?;
    if evidence.actor_write.payload_bytes.is_none() {
        return Err(DeviceRepoProofError::InvalidRequest(
            "missing signed deletion payload".into(),
        ));
    }
    let write: WriteBodyWire = serde_json::from_slice(&evidence.actor_write.write_body)
        .map_err(|_| DeviceRepoProofError::InvalidRequest("malformed actorWrite".into()))?;
    let key_car = evidence
        .key_proof
        .as_deref()
        .ok_or_else(|| DeviceRepoProofError::InvalidRequest("missing device key proof".into()))?;
    let revocation_car = evidence.revocation_proof.as_deref().ok_or_else(|| {
        DeviceRepoProofError::InvalidRequest("missing device revocation proof".into())
    })?;
    let signed_at = evidence
        .signed_at()
        .map_err(DeviceRepoProofError::InvalidRequest)?;
    let operation_id = evidence
        .operation_id()
        .map_err(DeviceRepoProofError::InvalidRequest)?;
    let (device_key, enrolled_at) =
        chat_device_key_and_creation(key_car, did, &write.actor_device_id, atproto_key)?;
    if enrolled_at > signed_at {
        return Err(DeviceRepoProofError::InvalidRequest(
            "deletion predates device enrollment".into(),
        ));
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&device_key)
        .map_err(|_| DeviceRepoProofError::InvalidRequest("invalid device key".into()))?;
    let signature =
        ed25519_dalek::Signature::from_slice(&evidence.actor_write.signature).map_err(|_| {
            DeviceRepoProofError::InvalidRequest("invalid deletion signature length".into())
        })?;
    let bytes = [WRITE_DOMAIN, evidence.actor_write.write_body.as_slice()].concat();
    key.verify_strict(&bytes, &signature).map_err(|_| {
        DeviceRepoProofError::InvalidRequest("invalid device deletion signature".into())
    })?;
    let revoked_at = verified_device_revocation_instant(
        revocation_car,
        did,
        &write.actor_device_id,
        &device_key,
        &operation_id,
        signed_at,
        atproto_key,
    )?;
    if revoked_at < enrolled_at {
        return Err(DeviceRepoProofError::DeviceRevoked(
            "device revocation predates enrollment".into(),
        ));
    }
    Ok(signed_at)
}

/// Verify the exact signed repository commit, MST inclusion path, and self-deletion
/// `blue.catbird.chat.deviceRevocation/{device_id}` record against the DID's
/// independently resolved `#atproto` key.
pub fn verify_chat_device_revocation_proof(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
    atproto_key: &RepoVerifyingKey,
) -> Result<(), DeviceRepoProofError> {
    verified_device_revocation_instant(
        car_bytes,
        did,
        device_id,
        signing_key,
        expected_operation_id,
        expected_signed_at,
        atproto_key,
    )
    .map(|_| ())
}

fn verified_device_revocation_instant(
    car_bytes: &[u8],
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
    atproto_key: &RepoVerifyingKey,
) -> Result<chrono::DateTime<chrono::Utc>, DeviceRepoProofError> {
    let record: ChatDeviceRevocationRecordProof = verify_signed_device_rkey_car(
        car_bytes,
        did,
        "blue.catbird.chat.deviceRevocation",
        device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
        atproto_key,
        "deviceRevocation record",
    )?;
    if record.record_type != "blue.catbird.chat.deviceRevocation" {
        return Err(DeviceRepoProofError::UpstreamError(
            "deviceRevocation record has unexpected $type".into(),
        ));
    }
    let expected_reason = format!("deleteAccountData:{}", hex::encode(expected_operation_id));
    if record.target_device_id != device_id
        || record.actor_device_id != device_id
        || record.signer_public_key.as_slice() != signing_key.as_slice()
        || record.reason.as_deref() != Some(expected_reason.as_str())
    {
        return Err(DeviceRepoProofError::DeviceRevoked(
            "deviceRevocation binds another actor or operation".into(),
        ));
    }
    if let Some(alg) = &record.algorithm {
        if !alg.eq_ignore_ascii_case("ed25519") {
            return Err(DeviceRepoProofError::DeviceRevoked(
                "unsupported deviceRevocation algorithm".into(),
            ));
        }
    }
    let created_at = chrono::DateTime::parse_from_rfc3339(&record.created_at).map_err(|_| {
        DeviceRepoProofError::DeviceRevoked("invalid deviceRevocation createdAt".into())
    })?;
    if created_at.with_timezone(&chrono::Utc) > expected_signed_at {
        return Err(DeviceRepoProofError::DeviceRevoked(
            "deviceRevocation createdAt postdates deletion signedAt".into(),
        ));
    }
    let sig_64: [u8; 64] = record.signature.as_slice().try_into().map_err(|_| {
        DeviceRepoProofError::DeviceRevoked("deviceRevocation signature length".into())
    })?;
    let payload = PdsDeviceRevocationTranscriptPayload {
        repo_did: did,
        created_at: &record.created_at,
        actor_device_id: device_id,
        target_device_id: device_id,
    };
    let cbor = serde_ipld_dagcbor::to_vec(&payload).map_err(|error| {
        DeviceRepoProofError::UpstreamError(format!("encode deviceRevocation DAG-CBOR: {error}"))
    })?;
    let mut transcript = Vec::with_capacity(PDS_DEVICE_REVOCATION_DOMAIN.len() + cbor.len());
    transcript.extend_from_slice(PDS_DEVICE_REVOCATION_DOMAIN);
    transcript.extend_from_slice(&cbor);
    let vk = ed25519_dalek::VerifyingKey::from_bytes(signing_key)
        .map_err(|_| DeviceRepoProofError::DeviceRevoked("invalid device verifying key".into()))?;
    vk.verify_strict(&transcript, &ed25519_dalek::Signature::from_bytes(&sig_64))
        .map_err(|_| {
            DeviceRepoProofError::DeviceRevoked("deviceRevocation signature does not verify".into())
        })?;
    Ok(created_at.with_timezone(&chrono::Utc))
}

/// Validate a caller-supplied pre-deletion CAR using a fresh DID document.
/// A PDS service is not required because the repository may already be gone.
pub async fn verify_supplied_chat_device_key_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    car_bytes: &[u8],
) -> Result<(), DeviceRepoProofError> {
    let atproto_key = deleted_account_signing_key(resolver, did).await?;
    verify_chat_device_key_proof(car_bytes, did, device_id, signing_key, &atproto_key)
}

/// Validate a caller-supplied `revocationProof` CAR using a fresh DID document.
pub async fn verify_supplied_chat_device_revocation_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
    car_bytes: &[u8],
) -> Result<(), DeviceRepoProofError> {
    let atproto_key = deleted_account_signing_key(resolver, did).await?;
    verify_chat_device_revocation_proof(
        car_bytes,
        did,
        device_id,
        signing_key,
        expected_operation_id,
        expected_signed_at,
        &atproto_key,
    )
}

async fn deleted_account_signing_key(
    resolver: &DsResolver,
    did: &str,
) -> Result<RepoVerifyingKey, DeviceRepoProofError> {
    resolver
        .resolve_did_to_atproto_key(did)
        .await
        .map_err(repo_resolution_error)?
        .ok_or_else(|| {
            DeviceRepoProofError::UpstreamError("deleted DID has no #atproto signing key".into())
        })
}

fn repo_resolution_error(error: FederationError) -> DeviceRepoProofError {
    if error.is_retryable() {
        DeviceRepoProofError::UpstreamUnavailable(error.to_string())
    } else {
        DeviceRepoProofError::InvalidTargetEndpoint(error.to_string())
    }
}

async fn fetch_chat_device_repo_car(
    resolver: &DsResolver,
    did: &str,
    collection: &str,
    device_id: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, RepoVerifyingKey), DeviceRepoProofError> {
    let (pds, key) = device_proof_authority(resolver, did, device_id).await?;
    let url = device_record_url(&pds, did, collection, device_id)?;
    Ok((
        fetch_device_repository_bytes(resolver, did, &url, max_bytes).await?,
        key,
    ))
}

async fn device_proof_authority(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
) -> Result<(String, RepoVerifyingKey), DeviceRepoProofError> {
    if crate::identity::canonical_did(did) != did
        || petrel_core::Did::parse(did).is_err()
        || !(did.starts_with("did:plc:") || did.starts_with("did:web:"))
    {
        return Err(DeviceRepoProofError::InvalidRequest(
            "deleted DID must be one canonical bare did:plc or did:web".into(),
        ));
    }
    check_canonical_device_id(device_id)?;
    let (pds, atproto_key_opt) = resolver
        .resolve_did_to_pds_and_atproto_key(did)
        .await
        .map_err(repo_resolution_error)?;
    let atproto_key = atproto_key_opt.ok_or_else(|| {
        DeviceRepoProofError::UpstreamError("deleted DID has no #atproto signing key".into())
    })?;
    Ok((pds, atproto_key))
}

fn device_record_url(
    pds: &str,
    did: &str,
    collection: &str,
    device_id: &str,
) -> Result<Url, DeviceRepoProofError> {
    let mut url = Url::parse(&format!(
        "{}/xrpc/com.atproto.sync.getRecord",
        pds.trim_end_matches('/')
    ))
    .map_err(|error| DeviceRepoProofError::InvalidTargetEndpoint(error.to_string()))?;
    url.query_pairs_mut()
        .append_pair("did", did)
        .append_pair("collection", collection)
        .append_pair("rkey", device_id);
    Ok(url)
}

async fn fetch_device_repository_bytes(
    resolver: &DsResolver,
    did: &str,
    url: &Url,
    max_bytes: usize,
) -> Result<Vec<u8>, DeviceRepoProofError> {
    let destination = resolver
        .resolve_endpoint_destination(url.as_str())
        .await
        .map_err(repo_resolution_error)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let response = send_hardened_resolution_request(
        &destination,
        deadline,
        did,
        "chat device CAR proof read failed",
    )
    .await
    .map_err(repo_resolution_error)?;
    let status = response.status();
    let response_cap = if status.is_success() {
        max_bytes
    } else {
        ERROR_RESPONSE_MAX_BYTES
    };
    let body = collect_bounded(response, ResponseBodyBudget::new(response_cap, deadline))
        .await
        .map_err(|error| {
            if retryable_status(status) || body_read_was_transient(&error) {
                DeviceRepoProofError::UpstreamUnavailable(error.to_string())
            } else {
                DeviceRepoProofError::UpstreamError(error.to_string())
            }
        })?;
    if !status.is_success() {
        let reason = format!(
            "chat device repository read returned HTTP {}",
            status.as_u16()
        );
        return Err(if retryable_status(status) {
            DeviceRepoProofError::UpstreamUnavailable(reason)
        } else {
            DeviceRepoProofError::UpstreamError(reason)
        });
    }
    Ok(body.to_vec())
}

/// Authorize the narrow post-erasure read against the actor's current signed repository.
pub(crate) async fn verify_live_recovered_enrollment(
    resolver: &DsResolver,
    did: &str,
    device: &str,
    signing_key: &[u8; 32],
) -> Result<(), DeviceRepoProofError> {
    let (pds, key) = device_proof_authority(resolver, did, device).await?;
    let enrollment_url = device_record_url(&pds, did, "blue.catbird.chat.device", device)?;
    let revocation_url =
        device_record_url(&pds, did, "blue.catbird.chat.deviceRevocation", device)?;
    let (enrollment, revocation) = tokio::try_join!(
        fetch_device_repository_bytes(
            resolver,
            did,
            &enrollment_url,
            CHAT_DEVICE_KEY_PROOF_MAX_BYTES
        ),
        fetch_device_repository_bytes(
            resolver,
            did,
            &revocation_url,
            CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES
        ),
    )?;
    let mut url = Url::parse(&format!(
        "{}/xrpc/com.atproto.sync.getLatestCommit",
        pds.trim_end_matches('/')
    ))
    .map_err(|error| DeviceRepoProofError::InvalidTargetEndpoint(error.to_string()))?;
    url.query_pairs_mut().append_pair("did", did);
    #[derive(serde::Deserialize)]
    struct LatestCommit {
        cid: String,
    }
    let latest = fetch_device_repository_bytes(resolver, did, &url, 4096).await?;
    let latest: LatestCommit = serde_json::from_slice(&latest).map_err(|_| {
        DeviceRepoProofError::UpstreamError("invalid latest repository commit".into())
    })?;
    let head = latest.cid.parse().map_err(|_| {
        DeviceRepoProofError::UpstreamError("invalid latest repository commit CID".into())
    })?;
    verify_current_recovered_device(
        &enrollment,
        &revocation,
        head,
        did,
        device,
        signing_key,
        &key,
    )
}

fn verify_current_recovered_device(
    key_car: &[u8],
    revocation_car: &[u8],
    observed_head: cid::Cid,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    atproto_key: &RepoVerifyingKey,
) -> Result<(), DeviceRepoProofError> {
    let (record, signed) = device_record_at_head(
        key_car,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
        atproto_key,
        Some(observed_head),
    )?;
    require_current_signature(signed)?;
    let bytes = record.ok_or_else(|| {
        DeviceRepoProofError::UpstreamError("missing recovered device enrollment".into())
    })?;
    let enrollment = serde_ipld_dagcbor::from_slice(&bytes).map_err(|_| {
        DeviceRepoProofError::UpstreamError("invalid recovered device enrollment".into())
    })?;
    if decode_enrollment_key(enrollment)?.0 != *signing_key {
        return Err(DeviceRepoProofError::InvalidRequest(
            "recovered device signing key mismatch".into(),
        ));
    }
    let (revoked, signed) = device_record_at_head(
        revocation_car,
        did,
        "blue.catbird.chat.deviceRevocation",
        device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
        atproto_key,
        Some(observed_head),
    )?;
    require_current_signature(signed)?;
    if revoked.is_some() {
        return Err(DeviceRepoProofError::DeviceRevoked(
            "recovered device has a published revocation".into(),
        ));
    }
    Ok(())
}

/// Fetch a missing proof before deleting the account's server data. The PDS URL
/// comes only from the DID document, is DNS-pinned, and receives no caller headers.
/// An unsigned HTTP 404 cannot prove the record absent and is never accepted.
pub async fn fetch_chat_device_key_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
) -> Result<Vec<u8>, DeviceRepoProofError> {
    let (body, atproto_key) = fetch_chat_device_repo_car(
        resolver,
        did,
        "blue.catbird.chat.device",
        device_id,
        CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
    )
    .await?;
    verify_chat_device_key_proof(&body, did, device_id, signing_key, &atproto_key)?;
    Ok(body)
}

/// Fetch and verify a missing self-deletion `blue.catbird.chat.deviceRevocation`
/// CARv1 proof from the deleting account's resolved PDS before purging data.
pub async fn fetch_chat_device_revocation_proof(
    resolver: &DsResolver,
    did: &str,
    device_id: &str,
    signing_key: &[u8; 32],
    expected_operation_id: &[u8; 16],
    expected_signed_at: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>, DeviceRepoProofError> {
    let (body, atproto_key) = fetch_chat_device_repo_car(
        resolver,
        did,
        "blue.catbird.chat.deviceRevocation",
        device_id,
        CHAT_DEVICE_REVOCATION_PROOF_MAX_BYTES,
    )
    .await?;
    verify_chat_device_revocation_proof(
        &body,
        did,
        device_id,
        signing_key,
        expected_operation_id,
        expected_signed_at,
        &atproto_key,
    )?;
    Ok(body)
}

/// Test-support builder for canonical DAG-CBOR + CARv1 + signed ATProto v3 commit + MST proofs.
#[cfg(any(test, feature = "test-support"))]
pub mod test_car_builder {
    use std::collections::BTreeMap;

    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::{json, Value};

    fn compute_dagcbor_cid(data: &[u8]) -> cid::Cid {
        cid::Cid::try_from(petrel_core::Cid::for_dag_cbor(data).as_bytes()).unwrap()
    }

    /// Build a complete device-authorized operation for the federated retention fixtures.
    pub fn deletion_evidence(
        did: &str,
        device: uuid::Uuid,
        operation: [u8; 16],
        at: chrono::DateTime<chrono::Utc>,
    ) -> crate::federation::receipt::AccountDeletionEvidence {
        deletion_evidence_with_repository(
            did,
            device,
            operation,
            at,
            &p256::SecretKey::from_slice(&[0x5b; 32]).unwrap(),
        )
    }

    pub fn deletion_evidence_with_repository(
        did: &str,
        device: uuid::Uuid,
        operation: [u8; 16],
        at: chrono::DateTime<chrono::Utc>,
        repository: &p256::SecretKey,
    ) -> crate::federation::receipt::AccountDeletionEvidence {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x5d; 32]);
        let id = device.to_string();
        let created = at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let pk = STANDARD.encode(signer.verifying_key().to_bytes());
        let payload = PdsDeviceRevocationTranscriptPayload {
            repo_did: did,
            created_at: &created,
            actor_device_id: &id,
            target_device_id: &id,
        };
        let cbor = serde_ipld_dagcbor::to_vec(&payload).unwrap();
        let signature = ed25519_dalek::Signer::sign(
            &signer,
            &[PDS_DEVICE_REVOCATION_DOMAIN, cbor.as_slice()].concat(),
        );
        let device_record = json!({"$type":"blue.catbird.chat.device", "mlsSignaturePublicKey":{"$bytes":pk}, "createdAt":created, "algorithm":"ed25519"});
        let revoked = json!({"$type":"blue.catbird.chat.deviceRevocation", "actorDeviceId":id, "targetDeviceId":id,
            "signerPublicKey":{"$bytes":pk}, "signature":{"$bytes":STANDARD.encode(signature.to_bytes())}, "createdAt":created,
            "reason":format!("deleteAccountData:{}",hex::encode(operation)), "algorithm":"ed25519"});
        let car = |collection: &str, value: &Value| {
            build_signed_repo_car(
                did,
                "3l2aaaaaaaaaa",
                repository,
                &[(&format!("{collection}/{id}"), value)],
            )
            .0
        };
        crate::federation::receipt::AccountDeletionEvidence::signed_for_test(
            &signer,
            device,
            operation,
            at,
            0,
            Some(car("blue.catbird.chat.device", &device_record)),
        )
        .with_revocation_proof(Some(car("blue.catbird.chat.deviceRevocation", &revoked)))
    }

    pub fn local_deletion_evidence(
        did: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> crate::federation::receipt::AccountDeletionEvidence {
        let mut operation = [0; 16];
        operation[..8].copy_from_slice(&at.timestamp_millis().to_be_bytes());
        deletion_evidence(
            did,
            uuid::uuid!("00000000-0000-4000-8000-000000000001"),
            operation,
            at,
        )
    }

    pub fn deletion_repository_method(did: &str) -> crate::auth::VerificationMethod {
        let repo_key = SigningKey::from_slice(&[0x5b; 32]).unwrap();
        crate::auth::VerificationMethod {
            id: format!("{did}#atproto"),
            key_type: "Multikey".into(),
            controller: did.to_string(),
            public_key_jwk: None,
            public_key_multibase: Some(crate::identity::did_doc::encode_p256_multikey(
                repo_key.verifying_key(),
            )),
        }
    }

    pub async fn cache_deletion_repository(did: &str) {
        let previous = crate::auth::get_cached_test_did_document_json(did)
            .await
            .and_then(|v| serde_json::from_value::<crate::auth::DidDocument>(v).ok());
        #[cfg(feature = "sim")]
        let previous = if previous.is_none() && crate::sim_hooks::active_sim_ds().is_some() {
            crate::auth::shared_auth_middleware()
                .resolve_did(did)
                .await
                .ok()
        } else {
            previous
        };
        crate::auth::cache_test_did_document(crate::auth::DidDocument {
            id: did.to_owned(),
            service: Some(previous.and_then(|doc| doc.service).unwrap_or_default()),
            verification_method: vec![deletion_repository_method(did)],
        })
        .await;
    }

    fn write_cbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
        let prefix = major << 5;
        if val < 24 {
            out.push(prefix | (val as u8));
        } else if val <= u8::MAX as u64 {
            out.push(prefix | 24);
            out.push(val as u8);
        } else if val <= u16::MAX as u64 {
            out.push(prefix | 25);
            out.extend_from_slice(&(val as u16).to_be_bytes());
        } else if val <= u32::MAX as u64 {
            out.push(prefix | 26);
            out.extend_from_slice(&(val as u32).to_be_bytes());
        } else {
            out.push(prefix | 27);
            out.extend_from_slice(&val.to_be_bytes());
        }
    }

    pub fn encode_uvarint(mut val: u64, out: &mut Vec<u8>) {
        while val >= 0x80 {
            out.push(((val as u8) & 0x7f) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }

    pub fn encode_cid_link(cid: &cid::Cid, out: &mut Vec<u8>) {
        write_cbor_head(out, 6, 42);
        let raw = cid.to_bytes();
        write_cbor_head(out, 2, (raw.len() + 1) as u64);
        out.push(0x00);
        out.extend_from_slice(&raw);
    }

    /// Encode an ATProto JSON value (`{"$bytes": ...}`, `{"$link": ...}`, primitives, arrays,
    /// objects) as canonical IPLD DAG-CBOR with `(key.len(), key)` sorted map keys.
    pub fn json_to_canonical_dagcbor(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        encode_json_item(value, &mut out);
        out
    }

    fn encode_json_item(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Null => out.push(0xf6),
            Value::Bool(false) => out.push(0xf4),
            Value::Bool(true) => out.push(0xf5),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    write_cbor_head(out, 0, u);
                } else if let Some(i) = n.as_i64() {
                    assert!(i < 0);
                    let mag = (-1i128 - (i as i128)) as u64;
                    write_cbor_head(out, 1, mag);
                } else {
                    panic!("floats not allowed in ATProto DAG-CBOR");
                }
            }
            Value::String(s) => {
                write_cbor_head(out, 3, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
            Value::Array(arr) => {
                write_cbor_head(out, 4, arr.len() as u64);
                for item in arr {
                    encode_json_item(item, out);
                }
            }
            Value::Object(map) => {
                if map.len() == 1 {
                    if let Some(Value::String(b64)) = map.get("$bytes") {
                        let raw = STANDARD.decode(b64).expect("valid $bytes base64");
                        write_cbor_head(out, 2, raw.len() as u64);
                        out.extend_from_slice(&raw);
                        return;
                    }
                    if let Some(Value::String(cid_str)) = map.get("$link") {
                        let parsed: cid::Cid = cid_str.parse().expect("valid $link CID");
                        encode_cid_link(&parsed, out);
                        return;
                    }
                }
                let mut entries: Vec<(&str, &Value)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_by(|(a, _), (b, _)| {
                    (a.len(), a.as_bytes()).cmp(&(b.len(), b.as_bytes()))
                });
                write_cbor_head(out, 5, entries.len() as u64);
                for (k, v) in entries {
                    write_cbor_head(out, 3, k.len() as u64);
                    out.extend_from_slice(k.as_bytes());
                    encode_json_item(v, out);
                }
            }
        }
    }

    /// Build a signed CARv1 proof over a flat MST leaf containing `records` (sorted automatically
    /// by `collection/rkey`), signed by `p256_secret` (`#atproto`).
    pub fn build_signed_repo_car(
        did: &str,
        rev: &str,
        p256_secret: &p256::SecretKey,
        records: &[(&str, &Value)],
    ) -> (Vec<u8>, BTreeMap<String, cid::Cid>) {
        build_signed_repo_car_under_entryless_nodes(did, rev, p256_secret, records, 0)
    }

    /// Like [`build_signed_repo_car`], with the node that holds the records placed under
    /// `entryless_layers` nodes that have a left subtree and no entries.
    pub fn build_signed_repo_car_under_entryless_nodes(
        did: &str,
        rev: &str,
        p256_secret: &p256::SecretKey,
        records: &[(&str, &Value)],
        entryless_layers: usize,
    ) -> (Vec<u8>, BTreeMap<String, cid::Cid>) {
        let mut sorted: Vec<(&str, &Value)> = records.to_vec();
        sorted.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));

        let mut blocks: Vec<(cid::Cid, Vec<u8>)> = Vec::new();
        let mut record_cids = BTreeMap::new();
        let mut entries_json = Vec::new();
        let mut prev_key: &[u8] = &[];

        for (full_key, val) in sorted {
            let rec_cbor = json_to_canonical_dagcbor(val);
            let rec_cid = compute_dagcbor_cid(&rec_cbor);
            blocks.push((rec_cid, rec_cbor));
            record_cids.insert(full_key.to_string(), rec_cid);

            let key_bytes = full_key.as_bytes();
            let prefix_len = prev_key
                .iter()
                .zip(key_bytes.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let suffix = &key_bytes[prefix_len..];
            entries_json.push(json!({
                "p": prefix_len,
                "k": { "$bytes": STANDARD.encode(suffix) },
                "v": { "$link": rec_cid.to_string() },
                "t": Value::Null,
            }));
            prev_key = key_bytes;
        }

        let mst_cbor = json_to_canonical_dagcbor(&json!({
            "l": Value::Null,
            "e": entries_json,
        }));
        let mut mst_cid = compute_dagcbor_cid(&mst_cbor);
        blocks.push((mst_cid, mst_cbor));
        for _ in 0..entryless_layers {
            let node_cbor = json_to_canonical_dagcbor(&json!({
                "l": { "$link": mst_cid.to_string() },
                "e": [],
            }));
            mst_cid = compute_dagcbor_cid(&node_cbor);
            blocks.push((mst_cid, node_cbor));
        }

        let unsigned_cbor = json_to_canonical_dagcbor(&json!({
            "did": did,
            "version": 3,
            "data": { "$link": mst_cid.to_string() },
            "rev": rev,
            "prev": Value::Null,
        }));
        let signing_key = SigningKey::from(p256_secret);
        let sig: Signature = signing_key.sign(&unsigned_cbor);
        let sig = sig.normalize_s().unwrap_or(sig);
        let commit_cbor = json_to_canonical_dagcbor(&json!({
            "did": did,
            "version": 3,
            "data": { "$link": mst_cid.to_string() },
            "rev": rev,
            "prev": Value::Null,
            "sig": { "$bytes": STANDARD.encode(sig.to_bytes()) },
        }));
        let commit_cid = compute_dagcbor_cid(&commit_cbor);
        blocks.insert(0, (commit_cid, commit_cbor));

        let header_cbor = json_to_canonical_dagcbor(&json!({
            "version": 1,
            "roots": [{ "$link": commit_cid.to_string() }],
        }));

        let mut car = Vec::new();
        encode_uvarint(header_cbor.len() as u64, &mut car);
        car.extend_from_slice(&header_cbor);
        for (cid, data) in blocks {
            let cid_bytes = cid.to_bytes();
            encode_uvarint((cid_bytes.len() + data.len()) as u64, &mut car);
            car.extend_from_slice(&cid_bytes);
            car.extend_from_slice(&data);
        }
        (car, record_cids)
    }
}

#[cfg(test)]
mod tests {
    use super::test_car_builder::{
        build_signed_repo_car, encode_uvarint, json_to_canonical_dagcbor,
    };
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ed25519_dalek::Signer as _;
    use serde_json::json;

    #[test]
    fn only_a_failed_dns_lookup_of_the_target_is_retryable() {
        let dns = PushGatewaySsrfError::DnsResolutionFailed("repo.example".into());
        assert!(matches!(
            target_endpoint_error(dns),
            DeviceRepoProofError::UpstreamUnavailable(_)
        ));
        for refusal in [
            PushGatewaySsrfError::ForbiddenIp("169.254.169.254".parse().unwrap()),
            PushGatewaySsrfError::NonHttpsOrBadPort,
            PushGatewaySsrfError::MissingHost,
            PushGatewaySsrfError::InvalidUrl("not a url".into()),
        ] {
            assert!(matches!(
                target_endpoint_error(refusal),
                DeviceRepoProofError::InvalidTargetEndpoint(_)
            ));
        }
    }

    #[test]
    fn car_proof_follows_entryless_nodes_as_the_reference_pds_writes_them() {
        let did = "did:web:device.example";
        let device_id = "f65aa2fd-6fae-4fc9-955b-088ce430f8d6";
        let other_id = "a3814970-35ec-4d0e-b37a-c39f87849469";
        let secret = p256::SecretKey::from_slice(&[0x51; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let signing_key = [0x42; 32];
        let value = json!({
            "$type": "blue.catbird.chat.device",
            "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(signing_key) },
            "algorithm": "ed25519",
            "createdAt": "2026-11-16T00:00:00Z",
        });
        let key = format!("blue.catbird.chat.device/{device_id}");
        let (car, _) = super::test_car_builder::build_signed_repo_car_under_entryless_nodes(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[(key.as_str(), &value)],
            2,
        );

        let (found, signed) = device_record_at_head(
            &car,
            did,
            "blue.catbird.chat.device",
            device_id,
            CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
            &vk,
            None,
        )
        .expect("a proof through entry-less nodes is valid");
        assert!(
            signed && found.is_some(),
            "device record found below entryless nodes"
        );

        let (absent, signed_absent) = device_record_at_head(
            &car,
            did,
            "blue.catbird.chat.device",
            other_id,
            CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
            &vk,
            None,
        )
        .expect("absence is provable through the same nodes");
        assert!(signed_absent && absent.is_none());
    }

    #[test]
    fn car_proof_refuses_a_non_root_node_with_no_entries_and_no_subtree() {
        let did = "did:web:device.example";
        let device_id = "f65aa2fd-6fae-4fc9-955b-088ce430f8d6";
        let secret = p256::SecretKey::from_slice(&[0x51; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let (car, _) = super::test_car_builder::build_signed_repo_car_under_entryless_nodes(
            did,
            "3l2aaaaaaaaaa",
            &secret,
            &[],
            1,
        );

        assert!(device_record_at_head(
            &car,
            did,
            "blue.catbird.chat.device",
            device_id,
            CHAT_DEVICE_KEY_PROOF_MAX_BYTES,
            &vk,
            None
        )
        .is_err());

        // Truncated CAR block section shorter than CID fails closed without panic/underflow.
        let (_, cids) = build_signed_repo_car(did, "3l2aaaaaaaaaa", &secret, &[]);
        let header = json_to_canonical_dagcbor(&json!({
            "version": 1,
            "roots": [{ "$link": cids.values().next().map(|c| c.to_string()).unwrap_or_else(|| "bafyreigbtj4x7ip5legnfznufuopl4ja4knoy2uggnbucb42vi76s3f3qi".to_string()) }],
        }));
        let mut truncated = Vec::new();
        encode_uvarint(header.len() as u64, &mut truncated);
        truncated.extend_from_slice(&header);
        encode_uvarint(3, &mut truncated);
        truncated.extend_from_slice(&[0x01, 0x71, 0x12]);
        assert!(parse_verified_car_v1(&truncated, CHAT_DEVICE_KEY_PROOF_MAX_BYTES).is_err());
    }

    #[test]
    fn device_key_car_proof_binds_did_record_key_and_admitted_signer() {
        let did = "did:web:deleting.example";
        let device_id = "f65aa2fd-6fae-4fc9-955b-088ce430f8d6";
        let secret = p256::SecretKey::from_slice(&[0x59; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let wrong_secret = p256::SecretKey::from_slice(&[0x5a; 32]).unwrap();
        let wrong_vk =
            p256_verification_key(&p256::ecdsa::VerifyingKey::from(wrong_secret.public_key()));
        let signing_key = [0x42; 32];
        let record = json!({
            "$type": "blue.catbird.chat.device",
            "mlsSignaturePublicKey": { "$bytes": STANDARD.encode(signing_key) },
            "algorithm": "ed25519",
            "createdAt": "2026-11-16T00:00:00Z",
        });
        let key = format!("blue.catbird.chat.device/{device_id}");
        let (car, _) =
            build_signed_repo_car(did, "3l2aaaaaaaaaa", &secret, &[(key.as_str(), &record)]);
        verify_chat_device_key_proof(&car, did, device_id, &signing_key, &vk).unwrap();
        assert!(verify_chat_device_key_proof(&car, did, device_id, &[0x43; 32], &vk).is_err());
        assert!(
            verify_chat_device_key_proof(&car, did, device_id, &signing_key, &wrong_vk).is_err()
        );
        assert!(verify_chat_device_key_proof(
            &car,
            did,
            "a3814970-35ec-4d0e-b37a-c39f87849469",
            &signing_key,
            &vk,
        )
        .is_err());
        assert!(verify_chat_device_key_proof(
            &car,
            "did:web:other.example",
            device_id,
            &signing_key,
            &vk
        )
        .is_err());
        let mut corrupt = car.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(verify_chat_device_key_proof(&corrupt, did, device_id, &signing_key, &vk).is_err());
        let oversized = vec![0; CHAT_DEVICE_KEY_PROOF_MAX_BYTES + 1];
        assert!(
            verify_chat_device_key_proof(&oversized, did, device_id, &signing_key, &vk).is_err()
        );
    }

    #[test]
    fn device_revocation_car_proof_binds_self_deletion_and_rejects_sibling() {
        let did = "did:web:deleting-rev.example";
        let device_id = "f65aa2fd-6fae-4fc9-955b-088ce430f8d6";
        let sibling_id = "a3814970-35ec-4d0e-b37a-c39f87849469";
        let secret = p256::SecretKey::from_slice(&[0x5b; 32]).unwrap();
        let vk = p256_verification_key(&p256::ecdsa::VerifyingKey::from(secret.public_key()));
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let op_id = [0x9A; 16];
        let signed_at_str = "2026-11-17T03:00:00.123Z";
        let signed_at = chrono::DateTime::parse_from_rfc3339(signed_at_str)
            .unwrap()
            .with_timezone(&chrono::Utc);

        let sign_record = |actor: &str, signer: &ed25519_dalek::SigningKey, reason: &str| {
            let payload = PdsDeviceRevocationTranscriptPayload {
                repo_did: did,
                created_at: signed_at_str,
                actor_device_id: actor,
                target_device_id: device_id,
            };
            let cbor = serde_ipld_dagcbor::to_vec(&payload).unwrap();
            let transcript = [PDS_DEVICE_REVOCATION_DOMAIN, cbor.as_slice()].concat();
            let sig = signer.sign(&transcript).to_bytes();
            let record = json!({
                "$type": "blue.catbird.chat.deviceRevocation",
                "targetDeviceId": device_id,
                "actorDeviceId": actor,
                "signerPublicKey": { "$bytes": STANDARD.encode(signer.verifying_key().to_bytes()) },
                "signature": { "$bytes": STANDARD.encode(sig) },
                "algorithm": "ed25519",
                "reason": reason,
                "createdAt": signed_at_str,
            });
            let key = format!("blue.catbird.chat.deviceRevocation/{device_id}");
            build_signed_repo_car(did, "3l2aaaaaaaaaa", &secret, &[(key.as_str(), &record)]).0
        };

        let valid = sign_record(
            device_id,
            &ed_sk,
            &format!("deleteAccountData:{}", hex::encode(op_id)),
        );
        verify_chat_device_revocation_proof(&valid, did, device_id, &ed_pk, &op_id, signed_at, &vk)
            .unwrap();

        let sibling_sk = ed25519_dalek::SigningKey::from_bytes(&[0x45; 32]);
        let sibling_car = sign_record(sibling_id, &sibling_sk, "revoked_by_sibling");
        assert!(matches!(
            verify_chat_device_revocation_proof(
                &sibling_car,
                did,
                device_id,
                &ed_pk,
                &op_id,
                signed_at,
                &vk
            ),
            Err(DeviceRepoProofError::DeviceRevoked(_))
        ));

        assert!(matches!(
            verify_chat_device_revocation_proof(
                &valid,
                did,
                device_id,
                &ed_pk,
                &[0x9B; 16],
                signed_at,
                &vk
            ),
            Err(DeviceRepoProofError::DeviceRevoked(_))
        ));

        let later_retry = signed_at + chrono::TimeDelta::seconds(600);
        verify_chat_device_revocation_proof(
            &valid,
            did,
            device_id,
            &ed_pk,
            &op_id,
            later_retry,
            &vk,
        )
        .expect("retry after 300s skew window with prior createdAt succeeds");
        let earlier_write = signed_at - chrono::TimeDelta::seconds(1);
        assert!(matches!(
            verify_chat_device_revocation_proof(
                &valid,
                did,
                device_id,
                &ed_pk,
                &op_id,
                earlier_write,
                &vk
            ),
            Err(DeviceRepoProofError::DeviceRevoked(_))
        ));
    }
}

#[cfg(test)]
#[path = "device_repo_proof_recovered_tests.rs"]
mod recovered_tests;
