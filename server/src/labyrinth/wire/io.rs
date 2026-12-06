//! Procedure inputs and shared output pieces of the active Labyrinth directory endpoints.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::labyrinth::error::{LabyrinthError, LabyrinthResult};

/// A record exactly as received: its typed shape, its JSON text (stored as
/// JSONB) and its byte length for size accounting.
pub struct Received<T> {
    pub value: T,
    pub text: String,
    pub bytes: i32,
}

impl<T: DeserializeOwned> Received<T> {
    pub fn parse(raw: &RawValue, what: &str) -> LabyrinthResult<Self> {
        let text = raw.get();
        let value = serde_json::from_str(text)
            .map_err(|e| LabyrinthError::invalid(format!("{what}: {e}")))?;
        let bytes = i32::try_from(text.len())
            .map_err(|_| LabyrinthError::invalid(format!("{what} is too large")))?;
        Ok(Self {
            value,
            text: text.to_owned(),
            bytes,
        })
    }
}

/// Parse a procedure body.
pub fn body<T: DeserializeOwned>(bytes: &[u8]) -> LabyrinthResult<T> {
    serde_json::from_slice(bytes).map_err(|e| LabyrinthError::invalid(e.to_string()))
}

/// Optional 64-byte XEdDSA pending-device promotion signature (`promotionSig`),
/// accepted as either a bare base64/base64url string or ATProto `{"$bytes": "..."}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionSigInput(pub Vec<u8>);

impl PromotionSigInput {
    pub fn array(&self) -> LabyrinthResult<[u8; 64]> {
        self.0
            .as_slice()
            .try_into()
            .map_err(|_| LabyrinthError::invalid("promotionSig must be 64 bytes"))
    }
}

impl<'de> Deserialize<'de> for PromotionSigInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Raw(String),
            AtBytes(super::bytes::Bytes),
        }

        match Repr::deserialize(deserializer)? {
            Repr::AtBytes(bytes) => Ok(Self(bytes.0)),
            Repr::Raw(encoded) => {
                use base64::engine::general_purpose::{
                    STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
                };
                use base64::Engine as _;
                let trimmed = encoded.trim();
                let decoded = URL_SAFE_NO_PAD
                    .decode(trimmed)
                    .or_else(|_| URL_SAFE.decode(trimmed))
                    .or_else(|_| STANDARD.decode(trimmed))
                    .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
                    .map_err(|_| {
                        serde::de::Error::custom("promotionSig must be valid base64 or $bytes")
                    })?;
                Ok(Self(decoded))
            }
        }
    }
}

/// `publishEpochHead` input.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishHeadIn {
    pub epoch: Box<RawValue>,
    #[serde(default)]
    pub promotion_sig: Option<PromotionSigInput>,
}

/// `{items, cursor?}`.
#[derive(Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// RFC 3339 UTC with milliseconds, as every Labyrinth datetime is written.
pub fn datetime(at: chrono::DateTime<chrono::Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// JSON bytes of a response value.
pub fn to_bytes<T: Serialize>(value: &T) -> LabyrinthResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|error| {
        tracing::error!(?error, "labyrinth response serialization failed");
        LabyrinthError::internal()
    })
}
