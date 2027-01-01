//! Closed clean-chat signing and outer-control transcript authority.
//!
//! The public API never accepts a caller-defined schema, domain, or type ID.
//! Raw JSON is decoded with duplicate/null/float rejection and projected only
//! through the embedded canonical `blue.catbird.chat.defs` contract before any
//! generated DTO or cryptographic authority can exist.

use std::{collections::BTreeMap, fmt, sync::OnceLock};

use base64::{engine::general_purpose::STANDARD, Engine};
use catbird_server::blue_catbird::chat as chat_dto;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    ser::{SerializeMap, SerializeSeq},
    Deserialize, Deserializer, Serialize, Serializer,
};
use serde_json::Value as SchemaValue;
use sha2::{Digest, Sha256};

use super::{
    model::AuthPrimitiveError,
    validation::{
        ed25519_key_id, BareDid, CanonicalTimestamp, CanonicalUuidV4, KeyThumbprint,
        TrustedRequestInstant, ValidatedChatNsid, MAX_SAFE_INTEGER,
    },
};

const TYPE_PREFIX: &str = "blue.catbird.chat.defs#";
const APPLICATION_FINGERPRINT_DOMAIN: &[u8] = b"CATBIRD-CHAT-APPLICATION-ENTRY-FINGERPRINT\0";
const CONTROL_FINGERPRINT_DOMAIN: &[u8] = b"CATBIRD-CHAT-CONTROL-ENTRY-FINGERPRINT\0";
// The frozen contract permits 100 maximum-size 64-KiB KeyPackages. Their
// compact canonical-base64 JSON representation is under 9 MiB; 16 MiB admits
// that maximum batch while retaining a hard pre-deserialization transport cap.
const MAX_SIGNED_JSON_BYTES: usize = 16 * 1024 * 1024;
const CONTRACT_JSON: &str =
    include_str!("../../../lexicon/blue/catbird/chat/blue.catbird.chat.defs.json");

#[derive(Debug)]
enum RawJson {
    String(String),
    Integer(u64),
    Bool(bool),
    Array(Vec<RawJson>),
    Object(BTreeMap<String, RawJson>),
}

impl<'de> Deserialize<'de> for RawJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(RawJsonVisitor)
    }
}

struct RawJsonVisitor;

impl<'de> Visitor<'de> for RawJsonVisitor {
    type Value = RawJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("closed non-null clean-chat JSON")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(RawJson::Bool(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(RawJson::Integer(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        u64::try_from(value)
            .map(RawJson::Integer)
            .map_err(|_| E::custom("negative integers are not in the clean-chat profile"))
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom("floats are not in the clean-chat profile"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(RawJson::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(RawJson::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom("null is forbidden"))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom("null is forbidden"))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element()? {
            values.push(value);
        }
        Ok(RawJson::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value()?;
            if values.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
        }
        Ok(RawJson::Object(values))
    }
}

fn decode_raw_json(raw: &[u8]) -> Result<RawJson, AuthPrimitiveError> {
    if raw.is_empty() || raw.len() > MAX_SIGNED_JSON_BYTES {
        return Err(AuthPrimitiveError::invalid("signed JSON size"));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    let value = RawJson::deserialize(&mut deserializer)
        .map_err(|_| AuthPrimitiveError::invalid("invalid strict signed JSON"))?;
    deserializer
        .end()
        .map_err(|_| AuthPrimitiveError::invalid("trailing signed JSON data"))?;
    Ok(value)
}

/// Lossless subset accepted at the bytes-based public-entry boundary. It is
/// deliberately separate from `RawJson`: byte strings remain byte strings,
/// and no JSON or generated DTO can inhabit this decode path.
#[derive(Clone, Debug)]
enum RawCbor {
    Text(String),
    Bytes(Vec<u8>),
    Integer(u64),
    Bool(bool),
    Array(Vec<RawCbor>),
    Map(BTreeMap<String, RawCbor>),
}

impl<'de> Deserialize<'de> for RawCbor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(RawCborVisitor)
    }
}

struct RawCborVisitor;

impl<'de> Visitor<'de> for RawCborVisitor {
    type Value = RawCbor;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("closed canonical clean-chat DAG-CBOR")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(RawCbor::Bool(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(RawCbor::Integer(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        u64::try_from(value)
            .map(RawCbor::Integer)
            .map_err(|_| E::custom("negative integers are not in the clean-chat profile"))
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom("floats are not in the clean-chat profile"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(RawCbor::Text(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(RawCbor::Text(value))
    }

    fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E> {
        Ok(RawCbor::Bytes(value.to_vec()))
    }

    fn visit_byte_buf<E>(self, value: Vec<u8>) -> Result<Self::Value, E> {
        Ok(RawCbor::Bytes(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom("null is forbidden"))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom("null is forbidden"))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element()? {
            values.push(value);
        }
        Ok(RawCbor::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value()?;
            if values.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate DAG-CBOR map key"));
            }
        }
        Ok(RawCbor::Map(values))
    }
}

impl Serialize for RawCbor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Text(value) => serializer.serialize_str(value),
            Self::Bytes(value) => serializer.serialize_bytes(value),
            Self::Integer(value) => serializer.serialize_u64(*value),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Array(values) => {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(value)?;
                }
                sequence.end()
            }
            Self::Map(values) => {
                let mut map = serializer.serialize_map(Some(values.len()))?;
                for (key, value) in values {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

fn decode_canonical_raw_cbor(raw: &[u8]) -> Result<RawCbor, AuthPrimitiveError> {
    if raw.is_empty() || raw.len() > MAX_SIGNED_JSON_BYTES {
        return Err(AuthPrimitiveError::invalid("application entry size"));
    }
    let value: RawCbor = serde_ipld_dagcbor::from_slice(raw)
        .map_err(|_| AuthPrimitiveError::invalid("invalid application entry DAG-CBOR"))?;
    let canonical = serde_ipld_dagcbor::to_vec(&value)
        .map_err(|_| AuthPrimitiveError::invalid("application entry DAG-CBOR encoding"))?;
    if canonical != raw {
        return Err(AuthPrimitiveError::invalid(
            "noncanonical or trailing application entry DAG-CBOR",
        ));
    }
    Ok(value)
}

#[derive(Clone, Debug)]
enum DagValue {
    Text(String),
    Uuid(CanonicalUuidV4),
    Did(BareDid),
    Thumbprint(KeyThumbprint),
    Timestamp(CanonicalTimestamp),
    Bytes(Vec<u8>),
    Integer(u64),
    Bool(bool),
    Array(Vec<DagValue>),
    Map(BTreeMap<String, DagValue>),
}

impl Serialize for DagValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Text(value) => serializer.serialize_str(value),
            Self::Uuid(value) => serializer.serialize_bytes(value.as_bytes()),
            Self::Did(value) => serializer.serialize_str(value.as_str()),
            Self::Thumbprint(value) => serializer.serialize_str(value.as_str()),
            Self::Timestamp(value) => serializer.serialize_str(value.as_str()),
            Self::Bytes(value) => serializer.serialize_bytes(value),
            Self::Integer(value) => serializer.serialize_u64(*value),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Array(values) => {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(value)?;
                }
                sequence.end()
            }
            Self::Map(values) => {
                let mut map = serializer.serialize_map(Some(values.len()))?;
                for (key, value) in values {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

fn contract() -> &'static SchemaValue {
    static CONTRACT: OnceLock<SchemaValue> = OnceLock::new();
    CONTRACT.get_or_init(|| {
        serde_json::from_str(CONTRACT_JSON).expect("embedded clean-chat lexicon must be valid JSON")
    })
}

pub(super) fn definition(name: &str) -> Result<&'static SchemaValue, AuthPrimitiveError> {
    contract()["defs"]
        .get(name)
        .ok_or_else(|| AuthPrimitiveError::invalid("unknown embedded contract definition"))
}

fn cbor_ref_to_raw_json(
    name: &str,
    input: &RawCbor,
    tagged: bool,
) -> Result<RawJson, AuthPrimitiveError> {
    match name {
        "operationId" | "deviceId" => match input {
            RawCbor::Bytes(value) => {
                let bytes: [u8; 16] = value
                    .as_slice()
                    .try_into()
                    .map_err(|_| AuthPrimitiveError::invalid("UUID byte length"))?;
                let text = uuid::Uuid::from_bytes(bytes).hyphenated().to_string();
                CanonicalUuidV4::parse(&text)?;
                Ok(RawJson::String(text))
            }
            _ => Err(AuthPrimitiveError::invalid("UUID DAG-CBOR field type")),
        },
        "bareDid" | "keyId" | "canonicalDatetime" => match input {
            RawCbor::Text(value) => Ok(RawJson::String(value.clone())),
            _ => Err(AuthPrimitiveError::invalid("text DAG-CBOR field type")),
        },
        _ => cbor_schema_to_raw_json(definition(name)?, input, Some(name), tagged),
    }
}

fn cbor_schema_to_raw_json(
    schema: &SchemaValue,
    input: &RawCbor,
    definition_name: Option<&str>,
    tagged: bool,
) -> Result<RawJson, AuthPrimitiveError> {
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema["ref"]
                .as_str()
                .and_then(|value| value.strip_prefix('#'))
                .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded CBOR ref"))?;
            cbor_ref_to_raw_json(name, input, false)
        }
        Some("union") => {
            let RawCbor::Map(values) = input else {
                return Err(AuthPrimitiveError::invalid(
                    "closed CBOR union must be an object",
                ));
            };
            let type_id = match values.get("$type") {
                Some(RawCbor::Text(value)) => value.as_str(),
                _ => {
                    return Err(AuthPrimitiveError::invalid(
                        "closed CBOR union requires exact $type",
                    ));
                }
            };
            let name = type_id
                .strip_prefix(TYPE_PREFIX)
                .ok_or_else(|| AuthPrimitiveError::invalid("closed CBOR union namespace"))?;
            let allowed = schema["refs"]
                .as_array()
                .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded CBOR union refs"))?
                .iter()
                .filter_map(SchemaValue::as_str)
                .filter_map(|value| value.strip_prefix('#'))
                .any(|candidate| candidate == name);
            if !allowed {
                return Err(AuthPrimitiveError::invalid(
                    "unknown closed CBOR union variant",
                ));
            }
            cbor_ref_to_raw_json(name, input, true)
        }
        Some("object") => {
            let RawCbor::Map(values) = input else {
                return Err(AuthPrimitiveError::invalid("CBOR object field type"));
            };
            let properties = schema["properties"].as_object().ok_or_else(|| {
                AuthPrimitiveError::invalid("invalid embedded CBOR object properties")
            })?;
            let mut output = BTreeMap::new();
            for (name, value) in values {
                if name == "$type" {
                    if !tagged {
                        return Err(AuthPrimitiveError::invalid("unexpected CBOR $type"));
                    }
                    let expected = format!("{TYPE_PREFIX}{}", definition_name.unwrap_or_default());
                    match value {
                        RawCbor::Text(actual) if actual == &expected => {
                            output.insert(name.clone(), RawJson::String(actual.clone()));
                        }
                        _ => {
                            return Err(AuthPrimitiveError::invalid(
                                "wrong closed CBOR object $type",
                            ));
                        }
                    }
                    continue;
                }
                let property = properties
                    .get(name)
                    .ok_or_else(|| AuthPrimitiveError::invalid("unknown closed CBOR field"))?;
                output.insert(
                    name.clone(),
                    cbor_schema_to_raw_json(property, value, Some(name), false)?,
                );
            }
            if tagged && !output.contains_key("$type") {
                return Err(AuthPrimitiveError::invalid(
                    "missing closed CBOR object $type",
                ));
            }
            let required = schema["required"].as_array().ok_or_else(|| {
                AuthPrimitiveError::invalid("invalid embedded CBOR required fields")
            })?;
            if required
                .iter()
                .filter_map(SchemaValue::as_str)
                .any(|name| !output.contains_key(name))
            {
                return Err(AuthPrimitiveError::invalid(
                    "missing required closed CBOR object field",
                ));
            }
            Ok(RawJson::Object(output))
        }
        Some("string") => match input {
            RawCbor::Text(value) => Ok(RawJson::String(value.clone())),
            _ => Err(AuthPrimitiveError::invalid("CBOR string field type")),
        },
        Some("bytes") => match input {
            RawCbor::Bytes(value) => Ok(RawJson::String(STANDARD.encode(value))),
            _ => Err(AuthPrimitiveError::invalid("CBOR bytes field type")),
        },
        Some("integer") => match input {
            RawCbor::Integer(value) => Ok(RawJson::Integer(*value)),
            _ => Err(AuthPrimitiveError::invalid("CBOR integer field type")),
        },
        Some("boolean") => match input {
            RawCbor::Bool(value) => Ok(RawJson::Bool(*value)),
            _ => Err(AuthPrimitiveError::invalid("CBOR boolean field type")),
        },
        Some("array") => {
            let RawCbor::Array(values) = input else {
                return Err(AuthPrimitiveError::invalid("CBOR array field type"));
            };
            let items = schema
                .get("items")
                .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded CBOR array items"))?;
            values
                .iter()
                .map(|value| cbor_schema_to_raw_json(items, value, None, false))
                .collect::<Result<Vec<_>, _>>()
                .map(RawJson::Array)
        }
        _ => Err(AuthPrimitiveError::invalid(
            "unsupported embedded CBOR schema type",
        )),
    }
}

fn project_ref(name: &str, input: &RawJson, tagged: bool) -> Result<DagValue, AuthPrimitiveError> {
    match name {
        "operationId" | "deviceId" => match input {
            RawJson::String(value) => Ok(DagValue::Uuid(CanonicalUuidV4::parse(value)?)),
            _ => Err(AuthPrimitiveError::invalid("UUID field type")),
        },
        "bareDid" => match input {
            RawJson::String(value) => Ok(DagValue::Did(BareDid::parse(value)?)),
            _ => Err(AuthPrimitiveError::invalid("DID field type")),
        },
        "keyId" => match input {
            RawJson::String(value) => Ok(DagValue::Thumbprint(KeyThumbprint::parse(value)?)),
            _ => Err(AuthPrimitiveError::invalid("key ID field type")),
        },
        "canonicalDatetime" => match input {
            RawJson::String(value) => Ok(DagValue::Timestamp(CanonicalTimestamp::parse(value)?)),
            _ => Err(AuthPrimitiveError::invalid("timestamp field type")),
        },
        _ => project_schema(definition(name)?, input, Some(name), tagged),
    }
}

fn project_schema(
    schema: &SchemaValue,
    input: &RawJson,
    field_name: Option<&str>,
    tagged_object: bool,
) -> Result<DagValue, AuthPrimitiveError> {
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema["ref"]
                .as_str()
                .and_then(|value| value.strip_prefix('#'))
                .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded ref"))?;
            project_ref(name, input, false)
        }
        Some("union") => project_union(schema, input),
        Some("object") => project_object(schema, input, field_name, tagged_object),
        Some("string") => project_string(schema, input, field_name),
        Some("bytes") => project_bytes(schema, input),
        Some("integer") => project_integer(schema, input),
        Some("boolean") => project_boolean(schema, input),
        Some("array") => project_array(schema, input, field_name),
        _ => Err(AuthPrimitiveError::invalid(
            "unsupported embedded schema type",
        )),
    }
}

fn project_union(schema: &SchemaValue, input: &RawJson) -> Result<DagValue, AuthPrimitiveError> {
    let RawJson::Object(values) = input else {
        return Err(AuthPrimitiveError::invalid(
            "closed union must be an object",
        ));
    };
    let type_id = match values.get("$type") {
        Some(RawJson::String(value)) => value.as_str(),
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "closed union requires exact $type",
            ));
        }
    };
    let name = type_id
        .strip_prefix(TYPE_PREFIX)
        .ok_or_else(|| AuthPrimitiveError::invalid("closed union type namespace"))?;
    let allowed = schema["refs"]
        .as_array()
        .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded union refs"))?
        .iter()
        .filter_map(SchemaValue::as_str)
        .filter_map(|value| value.strip_prefix('#'))
        .any(|candidate| candidate == name);
    if !allowed {
        return Err(AuthPrimitiveError::invalid("unknown closed union variant"));
    }
    project_ref(name, input, true)
}

fn project_object(
    schema: &SchemaValue,
    input: &RawJson,
    definition_name: Option<&str>,
    tagged: bool,
) -> Result<DagValue, AuthPrimitiveError> {
    let RawJson::Object(values) = input else {
        return Err(AuthPrimitiveError::invalid("object field type"));
    };
    let properties = schema["properties"]
        .as_object()
        .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded object properties"))?;
    let mut output = BTreeMap::new();
    for (name, value) in values {
        if name == "$type" {
            if !tagged {
                return Err(AuthPrimitiveError::invalid("unexpected $type"));
            }
            let expected = format!("{TYPE_PREFIX}{}", definition_name.unwrap_or_default());
            match value {
                RawJson::String(actual) if actual == &expected => {
                    output.insert(name.clone(), DagValue::Text(actual.clone()));
                }
                _ => return Err(AuthPrimitiveError::invalid("wrong closed object $type")),
            }
            continue;
        }
        let property = properties
            .get(name)
            .ok_or_else(|| AuthPrimitiveError::invalid("unknown closed object field"))?;
        output.insert(
            name.clone(),
            project_schema(property, value, Some(name), false)?,
        );
    }
    if tagged && !output.contains_key("$type") {
        return Err(AuthPrimitiveError::invalid("missing closed object $type"));
    }
    let required = schema["required"]
        .as_array()
        .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded required fields"))?;
    for name in required.iter().filter_map(SchemaValue::as_str) {
        if !output.contains_key(name) {
            return Err(AuthPrimitiveError::invalid(
                "missing required closed object field",
            ));
        }
    }
    if let Some(name) = definition_name {
        enforce_contract_order(name, &output)?;
    }
    Ok(DagValue::Map(output))
}

fn project_string(
    schema: &SchemaValue,
    input: &RawJson,
    field_name: Option<&str>,
) -> Result<DagValue, AuthPrimitiveError> {
    let RawJson::String(value) = input else {
        return Err(AuthPrimitiveError::invalid("string field type"));
    };
    if let Some(expected) = schema["const"].as_str() {
        if value != expected {
            return Err(AuthPrimitiveError::invalid("wrong constant string"));
        }
    }
    if let Some(values) = schema["enum"].as_array() {
        if !values
            .iter()
            .filter_map(SchemaValue::as_str)
            .any(|item| item == value)
        {
            return Err(AuthPrimitiveError::invalid("string outside closed enum"));
        }
    }
    if let Some(values) = schema["knownValues"].as_array() {
        if !values
            .iter()
            .filter_map(SchemaValue::as_str)
            .any(|item| item == value)
        {
            return Err(AuthPrimitiveError::invalid(
                "string outside closed known values",
            ));
        }
    }
    let length = value.len() as u64;
    if schema["minLength"].as_u64().is_some_and(|min| length < min)
        || schema["maxLength"].as_u64().is_some_and(|max| length > max)
    {
        return Err(AuthPrimitiveError::invalid("string length bound"));
    }
    if matches!(
        field_name,
        Some("dpopJkt" | "currentDpopJkt" | "newDpopJkt")
    ) {
        return Ok(DagValue::Thumbprint(KeyThumbprint::parse(value)?));
    }
    Ok(DagValue::Text(value.clone()))
}

fn decode_standard_base64(value: &str) -> Result<Vec<u8>, AuthPrimitiveError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| AuthPrimitiveError::invalid("invalid standard base64 bytes"))?;
    if STANDARD.encode(&decoded) != value {
        return Err(AuthPrimitiveError::invalid(
            "noncanonical standard base64 bytes",
        ));
    }
    Ok(decoded)
}

fn project_bytes(schema: &SchemaValue, input: &RawJson) -> Result<DagValue, AuthPrimitiveError> {
    let value = match input {
        RawJson::String(value) => value.as_str(),
        RawJson::Object(values) if values.len() == 1 => match values.get("$bytes") {
            Some(RawJson::String(value)) => value.as_str(),
            _ => return Err(AuthPrimitiveError::invalid("bytes field type")),
        },
        _ => return Err(AuthPrimitiveError::invalid("bytes field type")),
    };
    let decoded = decode_standard_base64(value)?;
    let length = decoded.len() as u64;
    if schema["minLength"].as_u64().is_some_and(|min| length < min)
        || schema["maxLength"].as_u64().is_some_and(|max| length > max)
    {
        return Err(AuthPrimitiveError::invalid("bytes length bound"));
    }
    Ok(DagValue::Bytes(decoded))
}

fn project_integer(schema: &SchemaValue, input: &RawJson) -> Result<DagValue, AuthPrimitiveError> {
    let RawJson::Integer(value) = input else {
        return Err(AuthPrimitiveError::invalid("integer field type"));
    };
    if *value > MAX_SAFE_INTEGER as u64
        || schema["minimum"].as_u64().is_some_and(|min| *value < min)
        || schema["maximum"].as_u64().is_some_and(|max| *value > max)
        || schema["const"]
            .as_u64()
            .is_some_and(|constant| *value != constant)
    {
        return Err(AuthPrimitiveError::invalid("integer value bound"));
    }
    Ok(DagValue::Integer(*value))
}

fn project_boolean(schema: &SchemaValue, input: &RawJson) -> Result<DagValue, AuthPrimitiveError> {
    let RawJson::Bool(value) = input else {
        return Err(AuthPrimitiveError::invalid("boolean field type"));
    };
    if schema["const"]
        .as_bool()
        .is_some_and(|constant| *value != constant)
    {
        return Err(AuthPrimitiveError::invalid("wrong constant boolean"));
    }
    Ok(DagValue::Bool(*value))
}

fn project_array(
    schema: &SchemaValue,
    input: &RawJson,
    field_name: Option<&str>,
) -> Result<DagValue, AuthPrimitiveError> {
    let RawJson::Array(values) = input else {
        return Err(AuthPrimitiveError::invalid("array field type"));
    };
    let length = values.len() as u64;
    if schema["minLength"].as_u64().is_some_and(|min| length < min)
        || schema["maxLength"].as_u64().is_some_and(|max| length > max)
    {
        return Err(AuthPrimitiveError::invalid("array length bound"));
    }
    let items = schema
        .get("items")
        .ok_or_else(|| AuthPrimitiveError::invalid("invalid embedded array items"))?;
    values
        .iter()
        .map(|value| project_schema(items, value, field_name, false))
        .collect::<Result<Vec<_>, _>>()
        .map(DagValue::Array)
}

fn map_value<'a>(
    map: &'a BTreeMap<String, DagValue>,
    name: &str,
) -> Result<&'a DagValue, AuthPrimitiveError> {
    map.get(name)
        .ok_or_else(|| AuthPrimitiveError::invalid("missing canonical field"))
}

fn value_map(value: &DagValue) -> Result<&BTreeMap<String, DagValue>, AuthPrimitiveError> {
    match value {
        DagValue::Map(value) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("canonical object expected")),
    }
}

fn value_array(value: &DagValue) -> Result<&[DagValue], AuthPrimitiveError> {
    match value {
        DagValue::Array(value) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("canonical array expected")),
    }
}

fn value_did(value: &DagValue) -> Result<&BareDid, AuthPrimitiveError> {
    match value {
        DagValue::Did(value) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("canonical DID expected")),
    }
}

fn value_uuid(value: &DagValue) -> Result<&CanonicalUuidV4, AuthPrimitiveError> {
    match value {
        DagValue::Uuid(value) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("canonical UUID expected")),
    }
}

fn value_bytes(value: &DagValue) -> Result<&[u8], AuthPrimitiveError> {
    match value {
        DagValue::Bytes(value) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("canonical bytes expected")),
    }
}

fn enforce_contract_order(
    definition_name: &str,
    object: &BTreeMap<String, DagValue>,
) -> Result<(), AuthPrimitiveError> {
    if matches!(
        definition_name,
        "creationManifest" | "resetActivationManifest"
    ) {
        enforce_did_array(object, "participants", "userDid")?;
    }
    if matches!(
        definition_name,
        "transitionManifest" | "policyTransitionBody" | "batchMembershipFulfillmentManifest"
    ) {
        enforce_did_array(object, "participantChanges", "userDid")?;
    }
    if matches!(
        definition_name,
        "transitionManifest" | "batchMembershipFulfillmentManifest"
    ) {
        let values = value_array(map_value(object, "leafChanges")?)?;
        let mut prior: Option<(&[u8], &[u8; 16], u8)> = None;
        for value in values {
            let item = value_map(value)?;
            let did = value_did(map_value(item, "userDid")?)?.as_str().as_bytes();
            let device = value_uuid(map_value(item, "deviceId")?)?.as_bytes();
            let operation_rank = match map_value(item, "$type")? {
                DagValue::Text(value) if value == "blue.catbird.chat.defs#removeLeaf" => 0,
                DagValue::Text(value) if value == "blue.catbird.chat.defs#addLeafByRecovery" => 1,
                _ => return Err(AuthPrimitiveError::invalid("unknown leaf change operation")),
            };
            if prior.is_some_and(|previous| {
                (previous.0, previous.1.as_slice(), previous.2)
                    >= (did, device.as_slice(), operation_rank)
            }) {
                return Err(AuthPrimitiveError::invalid(
                    "leaf changes are not strictly ordered",
                ));
            }
            prior = Some((did, device, operation_rank));
        }
    }
    if definition_name == "batchMembershipFulfillmentManifest" {
        for field in ["recoveryRequestIds", "leaveRequestIds"] {
            if let Some(raw_ids) = object.get(field) {
                let ids = value_array(raw_ids)?;
                let mut seen = std::collections::BTreeSet::new();
                for id in ids {
                    let bytes = *value_uuid(id)?.as_bytes();
                    if !seen.insert(bytes) {
                        return Err(AuthPrimitiveError::invalid(
                            "duplicate request id in batch manifest",
                        ));
                    }
                }
            }
        }
    }
    if definition_name == "batchWelcomeBundle" {
        let deliveries = value_array(map_value(object, "deliveries")?)?;
        let mut seen_devices = std::collections::BTreeSet::new();
        let mut seen_requests = std::collections::BTreeSet::new();
        let mut seen_refs = std::collections::BTreeSet::new();
        for delivery in deliveries {
            let item = value_map(delivery)?;
            let did = value_did(map_value(item, "recipientDid")?)?
                .as_str()
                .as_bytes();
            let device = *value_uuid(map_value(item, "recipientDeviceId")?)?.as_bytes();
            let request_id = *value_uuid(map_value(item, "recoveryRequestId")?)?.as_bytes();
            let kp_ref = value_bytes(map_value(item, "keyPackageRef")?)?;
            if !seen_devices.insert((did, device))
                || !seen_requests.insert(request_id)
                || !seen_refs.insert(kp_ref)
            {
                return Err(AuthPrimitiveError::invalid(
                    "duplicate delivery target, request, or keyPackageRef in batchWelcomeBundle",
                ));
            }
        }
    }
    if matches!(
        definition_name,
        "deviceEnrollmentBody" | "keyPackageReplenishmentBody"
    ) {
        let values = value_array(map_value(object, "keyPackages")?)?;
        let mut prior: Option<&[u8]> = None;
        for value in values {
            let item = value_map(value)?;
            let key_package_ref = value_bytes(map_value(item, "keyPackageRef")?)?;
            if prior.is_some_and(|previous| previous >= key_package_ref) {
                return Err(AuthPrimitiveError::invalid(
                    "KeyPackage refs are not strictly ordered",
                ));
            }
            prior = Some(key_package_ref);
        }
    }
    if definition_name == "inviteLinkCreateBody" {
        if let Some(allowed) = object.get("allowedDids") {
            let values = value_array(allowed)?;
            let mut prior: Option<&[u8]> = None;
            for value in values {
                let did = value_did(value)?.as_str().as_bytes();
                if prior.is_some_and(|previous| previous >= did) {
                    return Err(AuthPrimitiveError::invalid(
                        "allowedDids are not strictly ordered and unique",
                    ));
                }
                prior = Some(did);
            }
        }
    }
    Ok(())
}

fn enforce_did_array(
    object: &BTreeMap<String, DagValue>,
    array_name: &str,
    did_name: &str,
) -> Result<(), AuthPrimitiveError> {
    let values = value_array(map_value(object, array_name)?)?;
    let mut prior: Option<&[u8]> = None;
    for value in values {
        let item = value_map(value)?;
        let did = value_did(map_value(item, did_name)?)?.as_str().as_bytes();
        if prior.is_some_and(|previous| previous >= did) {
            return Err(AuthPrimitiveError::invalid(
                "DID array is not strictly ordered",
            ));
        }
        prior = Some(did);
    }
    Ok(())
}

macro_rules! signed_mutation_kinds {
    ($(($variant:ident, $body:literal, $domain:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum SignedMutationKind { $($variant),+ }

        impl SignedMutationKind {
            pub const ALL: [Self; signed_mutation_kinds!(@count $($variant),+)] = [$(Self::$variant),+];

            pub const fn type_id(self) -> &'static str {
                match self { $(Self::$variant => concat!("blue.catbird.chat.defs#", $body)),+ }
            }

            pub const fn body_name(self) -> &'static str {
                match self { $(Self::$variant => $body),+ }
            }

            pub const fn domain(self) -> &'static [u8] {
                match self { $(Self::$variant => $domain.as_bytes()),+ }
            }

            fn from_type_id(value: &str) -> Option<Self> {
                match value { $(concat!("blue.catbird.chat.defs#", $body) => Some(Self::$variant)),+, _ => None }
            }
        }
    };
    (@count $head:ident $(,$tail:ident)*) => { 1usize $(+ signed_mutation_kinds!(@one $tail))* };
    (@one $item:ident) => { 1usize };
}

signed_mutation_kinds!(
    (
        DirectRequestPublication,
        "directRequestPublicationBody",
        "CATBIRD-DIRECT-REQUEST-PUBLISH\0"
    ),
    (
        DirectRequestAcceptance,
        "directRequestAcceptanceBody",
        "CATBIRD-DIRECT-REQUEST-ACCEPT\0"
    ),
    (
        DeviceEnrollment,
        "deviceEnrollmentBody",
        "CATBIRD-CHAT-DEVICE-ENROLL\0"
    ),
    (
        KeyPackageReplenishment,
        "keyPackageReplenishmentBody",
        "CATBIRD-CHAT-DEVICE-REPLENISH\0"
    ),
    (
        DeviceRevocation,
        "deviceRevocationBody",
        "CATBIRD-CHAT-DEVICE-REVOKE\0"
    ),
    (
        DeviceApproval,
        "deviceApprovalBody",
        "CATBIRD-CHAT-DEVICE-APPROVE\0"
    ),
    (
        BlobUploadPreparation,
        "blobUploadPreparationBody",
        "CATBIRD-CHAT-BLOB-PREPARE\0"
    ),
    (
        BlobDeletion,
        "blobDeletionBody",
        "CATBIRD-CHAT-BLOB-DELETE\0"
    ),
    (Creation, "creationBody", "CATBIRD-CHAT-CREATE\0"),
    (
        CommitTransition,
        "commitTransitionBody",
        "CATBIRD-CHAT-COMMIT\0"
    ),
    (
        PolicyTransition,
        "policyTransitionBody",
        "CATBIRD-CHAT-POLICY\0"
    ),
    (
        ParticipantAcceptance,
        "participantAcceptanceBody",
        "CATBIRD-CHAT-ACCEPT\0"
    ),
    (
        ApplicationSend,
        "applicationSendBody",
        "CATBIRD-CHAT-MESSAGE\0"
    ),
    (Typing, "typingBody", "CATBIRD-CHAT-TYPING\0"),
    (
        MetadataTransition,
        "metadataTransitionBody",
        "CATBIRD-CHAT-METADATA\0"
    ),
    (
        ResetRequest,
        "resetRequestBody",
        "CATBIRD-CHAT-RESET-REQUEST\0"
    ),
    (
        ResetActivation,
        "resetActivationBody",
        "CATBIRD-CHAT-RESET-ACTIVATE\0"
    ),
    (
        LeafRecoveryRequest,
        "leafRecoveryRequestBody",
        "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\0"
    ),
    (
        LeafRecoveryCancellation,
        "leafRecoveryCancellationBody",
        "CATBIRD-CHAT-LEAF-RECOVERY-CANCEL\0"
    ),
    (
        LeafRecoveryFulfillment,
        "leafRecoveryFulfillmentBody",
        "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0"
    ),
    (
        BatchMembershipFulfillment,
        "batchMembershipFulfillmentBody",
        "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\0"
    ),
    (
        SetWorkspaceBinding,
        "setWorkspaceBindingBody",
        "CATBIRD-CHAT-SET-WORKSPACE-BINDING\0"
    ),
    (
        ConversationClose,
        "conversationCloseBody",
        "CATBIRD-CHAT-CLOSE\0"
    ),
    (
        LeaveRequest,
        "leaveRequestBody",
        "CATBIRD-CHAT-LEAVE-REQUEST\0"
    ),
    (
        ZeroLeafLeave,
        "zeroLeafLeaveBody",
        "CATBIRD-CHAT-LEAVE-ZERO-LEAF\0"
    ),
    (
        LeaveCancellation,
        "leaveCancellationBody",
        "CATBIRD-CHAT-LEAVE-CANCEL\0"
    ),
    (
        LeaveCommitFulfillment,
        "leaveCommitFulfillmentBody",
        "CATBIRD-CHAT-LEAVE-FULFILL-COMMIT\0"
    ),
    (
        WelcomeAcknowledgement,
        "welcomeAcknowledgementBody",
        "CATBIRD-CHAT-WELCOME-ACK\0"
    ),
    (
        WelcomeRejection,
        "welcomeRejectionBody",
        "CATBIRD-CHAT-WELCOME-REJECT\0"
    ),
    (
        InviteLinkCreate,
        "inviteLinkCreateBody",
        "CATBIRD-CHAT-INVITE-LINK-CREATE\0"
    ),
    (
        InviteLinkRevoke,
        "inviteLinkRevokeBody",
        "CATBIRD-CHAT-INVITE-LINK-REVOKE\0"
    ),
    (
        InviteLinkRedemption,
        "inviteLinkRedemptionBody",
        "CATBIRD-CHAT-INVITE-LINK-REDEEM\0"
    ),
    (
        JoinRequestApprove,
        "joinRequestApproveBody",
        "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\0"
    ),
    (
        JoinRequestReject,
        "joinRequestRejectBody",
        "CATBIRD-CHAT-JOIN-REQUEST-REJECT\0"
    ),
    (
        JoinRequestWithdraw,
        "joinRequestWithdrawBody",
        "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\0"
    ),
);

#[derive(Debug)]
struct SigningTranscript {
    canonical_projection: Vec<u8>,
    bytes: Vec<u8>,
    request_digest: [u8; 32],
}

impl SigningTranscript {
    fn clone_for_verified_cache(&self) -> Self {
        Self {
            canonical_projection: self.canonical_projection.clone(),
            bytes: self.bytes.clone(),
            request_digest: self.request_digest,
        }
    }
}

fn transcript_for(
    kind: SignedMutationKind,
    body: &BTreeMap<String, DagValue>,
) -> Result<SigningTranscript, AuthPrimitiveError> {
    let canonical_projection = serde_ipld_dagcbor::to_vec(&DagMapRef(body))
        .map_err(|_| AuthPrimitiveError::invalid("DAG-CBOR signing projection"))?;
    let mut bytes = Vec::with_capacity(kind.domain().len() + canonical_projection.len());
    bytes.extend_from_slice(kind.domain());
    bytes.extend_from_slice(&canonical_projection);
    let request_digest = Sha256::digest(&bytes).into();
    Ok(SigningTranscript {
        canonical_projection,
        bytes,
        request_digest,
    })
}

// `serde_ipld_dagcbor::to_vec` owns its argument. This borrowed serializable
// wrapper avoids cloning any authority-bearing canonical value.
struct DagMapRef<'a>(&'a BTreeMap<String, DagValue>);

impl Serialize for DagMapRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// Canonical `#metadataAvatarBlobAad` derived only from signed metadata origin
/// fields and repository-locked immutable blob columns.
#[expect(
    dead_code,
    reason = "transcript staged protocol or integration-harness API"
)]
const METADATA_AVATAR_BLOB_AAD_DOMAIN: &[u8] = b"CATBIRD-CHAT-METADATA-AVATAR-BLOB\0";

#[allow(clippy::too_many_arguments)]
#[expect(
    dead_code,
    reason = "transcript staged protocol or integration-harness API"
)]
pub(crate) fn canonical_metadata_avatar_blob_aad(
    conversation_id: [u8; 16],
    origin_transition_id: [u8; 16],
    original_metadata_version: u64,
    blob_id: [u8; 16],
    media_type: &str,
    plaintext_size: u64,
) -> Vec<u8> {
    let fields = BTreeMap::from([
        ("blobId".to_owned(), DagValue::Bytes(blob_id.to_vec())),
        (
            "conversationId".to_owned(),
            DagValue::Bytes(conversation_id.to_vec()),
        ),
        (
            "mediaType".to_owned(),
            DagValue::Text(media_type.to_owned()),
        ),
        (
            "originTransitionId".to_owned(),
            DagValue::Bytes(origin_transition_id.to_vec()),
        ),
        (
            "originalMetadataVersion".to_owned(),
            DagValue::Integer(original_metadata_version),
        ),
        (
            "plaintextSize".to_owned(),
            DagValue::Integer(plaintext_size),
        ),
        (
            "protocol".to_owned(),
            DagValue::Text("blue.catbird.chat.metadata.avatar".to_owned()),
        ),
        ("purpose".to_owned(), DagValue::Text("metadata".to_owned())),
    ]);
    let canonical = serde_ipld_dagcbor::to_vec(&DagMapRef(&fields))
        .expect("closed metadata-avatar AAD always encodes");
    let mut aad = Vec::with_capacity(METADATA_AVATAR_BLOB_AAD_DOMAIN.len() + canonical.len());
    aad.extend_from_slice(METADATA_AVATAR_BLOB_AAD_DOMAIN);
    aad.extend_from_slice(&canonical);
    aad
}

/// Strictly decoded and canonically projected, but not yet Ed25519-authorized.
/// It is intentionally non-Clone and cannot be deserialized or forged.
#[derive(Debug)]
pub struct CanonicalSignedMutation {
    kind: SignedMutationKind,
    body: BTreeMap<String, DagValue>,
    signature: [u8; 64],
    transcript: SigningTranscript,
    // Present only when this authority was decoded from an exact signed-wrapper
    // byte string. A mutation reconstructed from a returned control row cannot
    // prove the original wrapper bytes and deliberately carries `None`.
    accepted_wrapper_bytes: Option<Vec<u8>>,
}

impl CanonicalSignedMutation {
    fn clone_for_verified_cache(&self) -> Self {
        Self {
            kind: self.kind,
            body: self.body.clone(),
            signature: self.signature,
            transcript: self.transcript.clone_for_verified_cache(),
            accepted_wrapper_bytes: self.accepted_wrapper_bytes.clone(),
        }
    }

    /// Replicate an already-verified canonical mutation solely when retrying
    /// after a rolled-back transaction (for example, on `StaleOrMissingProjection`).
    /// `CanonicalSignedMutation` intentionally remains `!Clone`.
    pub(crate) fn clone_for_rolled_back_retry(&self) -> Self {
        self.clone_for_verified_cache()
    }

    pub fn kind(&self) -> SignedMutationKind {
        self.kind
    }
    pub fn type_id(&self) -> &'static str {
        self.kind.type_id()
    }
    pub fn domain(&self) -> &'static [u8] {
        self.kind.domain()
    }
    pub fn canonical_projection(&self) -> &[u8] {
        &self.transcript.canonical_projection
    }
    pub fn transcript_bytes(&self) -> &[u8] {
        &self.transcript.bytes
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        &self.transcript.request_digest
    }
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
    pub fn accepted_wrapper_bytes(&self) -> Option<&[u8]> {
        self.accepted_wrapper_bytes.as_deref()
    }
    pub fn actor_did(&self) -> &BareDid {
        body_did(&self.body, "actorDid")
    }
    pub fn actor_device_id(&self) -> &CanonicalUuidV4 {
        let field = if self.kind == SignedMutationKind::DeviceEnrollment {
            "deviceId"
        } else {
            "actorDeviceId"
        };
        body_uuid(&self.body, field)
    }
    pub fn key_id(&self) -> &KeyThumbprint {
        body_thumbprint(&self.body, "keyId")
    }
    pub fn auth_generation(&self) -> u64 {
        let field = if self.kind == SignedMutationKind::DeviceEnrollment {
            "expectedAuthGeneration"
        } else {
            "authGeneration"
        };
        body_integer(&self.body, field)
    }
    pub fn signed_at(&self) -> &CanonicalTimestamp {
        body_timestamp(&self.body, "signedAt")
    }
    pub(crate) fn conversation_id(&self) -> Result<&CanonicalUuidV4, AuthPrimitiveError> {
        signed_body_conversation_id(self)
    }

    /// Return the exact client-generated operation identity for this signed
    /// mutation. Clean application sends and typing publications deliberately
    /// use their protocol identities (`messageId` and `typingId`) rather than
    /// the generic `idempotencyKey`; every other idempotent mutation carries
    /// the generic field. The value comes from the canonical projection, never
    /// from reparsing accepted wrapper JSON.
    pub fn operation_id(&self) -> Result<&CanonicalUuidV4, AuthPrimitiveError> {
        let field = match self.kind {
            SignedMutationKind::ApplicationSend => "messageId",
            SignedMutationKind::Typing => "typingId",
            _ => "idempotencyKey",
        };
        match self.body.get(field) {
            Some(DagValue::Uuid(value)) => Ok(value),
            _ => Err(AuthPrimitiveError::invalid("signed operation identity")),
        }
    }
    pub fn creation_conversation_kind(&self) -> Result<&str, AuthPrimitiveError> {
        if self.kind != SignedMutationKind::Creation {
            return Err(AuthPrimitiveError::invalid("creation mutation kind"));
        }
        match self.body.get("conversationKind") {
            Some(DagValue::Text(value)) => Ok(value),
            _ => Err(AuthPrimitiveError::invalid("creation conversationKind")),
        }
    }

    pub(crate) fn workspace_binding_object(&self) -> Option<ClosedObjectRef<'_>> {
        if !matches!(
            self.kind,
            SignedMutationKind::Creation | SignedMutationKind::SetWorkspaceBinding
        ) {
            return None;
        }
        match self.body.get("workspaceBinding") {
            Some(DagValue::Map(value)) => Some(ClosedObjectRef(value)),
            _ => None,
        }
    }

    pub fn recovery_request_id(&self) -> Result<&CanonicalUuidV4, AuthPrimitiveError> {
        if !matches!(
            self.kind,
            SignedMutationKind::LeafRecoveryRequest
                | SignedMutationKind::LeafRecoveryCancellation
                | SignedMutationKind::ParticipantAcceptance
                | SignedMutationKind::LeafRecoveryFulfillment
                | SignedMutationKind::InviteLinkRedemption
        ) {
            return Err(AuthPrimitiveError::invalid("recovery mutation kind"));
        }
        match self.body.get("recoveryRequestId") {
            Some(DagValue::Uuid(value)) => Ok(value),
            _ => Err(AuthPrimitiveError::invalid("recoveryRequestId")),
        }
    }

    pub fn join_request_id(&self) -> Result<&CanonicalUuidV4, AuthPrimitiveError> {
        if !matches!(
            self.kind,
            SignedMutationKind::JoinRequestApprove
                | SignedMutationKind::JoinRequestReject
                | SignedMutationKind::JoinRequestWithdraw
        ) {
            return Err(AuthPrimitiveError::invalid("join request mutation kind"));
        }
        match self.body.get("joinRequestId") {
            Some(DagValue::Uuid(value)) => Ok(value),
            _ => Err(AuthPrimitiveError::invalid("joinRequestId")),
        }
    }

    pub fn recovery_fulfillment_next(&self) -> Result<ClosedObjectRef<'_>, AuthPrimitiveError> {
        if self.kind != SignedMutationKind::LeafRecoveryFulfillment {
            return Err(AuthPrimitiveError::invalid("fulfillment mutation kind"));
        }
        match self.body.get("next") {
            Some(DagValue::Map(value)) => Ok(ClosedObjectRef(value)),
            _ => Err(AuthPrimitiveError::invalid("fulfillment next")),
        }
    }

    pub fn recovery_fulfillment_manifest(&self) -> Result<ClosedObjectRef<'_>, AuthPrimitiveError> {
        if self.kind != SignedMutationKind::LeafRecoveryFulfillment {
            return Err(AuthPrimitiveError::invalid("fulfillment mutation kind"));
        }
        match self.body.get("manifest") {
            Some(DagValue::Map(value)) => Ok(ClosedObjectRef(value)),
            _ => Err(AuthPrimitiveError::invalid("fulfillment manifest")),
        }
    }

    pub fn creation_participant_dids(&self) -> Result<Vec<String>, AuthPrimitiveError> {
        let manifest = match self.body.get("manifest") {
            Some(DagValue::Map(map)) => map,
            _ => return Err(AuthPrimitiveError::invalid("creation manifest")),
        };
        let participants = match manifest.get("participants") {
            Some(DagValue::Array(array)) => array,
            _ => return Err(AuthPrimitiveError::invalid("creation participants")),
        };
        let mut dids = Vec::with_capacity(participants.len());
        for item in participants {
            match item {
                DagValue::Map(map) => match map.get("userDid") {
                    Some(DagValue::Did(did)) => dids.push(did.as_str().to_owned()),
                    Some(DagValue::Text(did)) => dids.push(did.clone()),
                    _ => return Err(AuthPrimitiveError::invalid("participant userDid")),
                },
                _ => return Err(AuthPrimitiveError::invalid("participant row")),
            }
        }
        Ok(dids)
    }

    pub fn policy_addition_dids(&self) -> Result<Vec<String>, AuthPrimitiveError> {
        let changes = match self.body.get("participantChanges") {
            Some(DagValue::Array(array)) => array,
            _ => return Ok(Vec::new()),
        };
        let mut additions = Vec::new();
        for item in changes {
            if let DagValue::Map(map) = item {
                if let Some(DagValue::Text(type_tag)) = map.get("$type") {
                    if type_tag == "blue.catbird.chat.defs#addParticipant" {
                        match map.get("userDid") {
                            Some(DagValue::Did(did)) => additions.push(did.as_str().to_owned()),
                            Some(DagValue::Text(did)) => additions.push(did.clone()),
                            _ => return Err(AuthPrimitiveError::invalid("addParticipant userDid")),
                        }
                    }
                }
            }
        }
        Ok(additions)
    }

    pub fn policy_change_kinds(&self) -> Result<Vec<String>, AuthPrimitiveError> {
        let changes = match self.body.get("participantChanges") {
            Some(DagValue::Array(array)) => array,
            _ => return Ok(Vec::new()),
        };
        let mut kinds = Vec::new();
        for item in changes {
            if let DagValue::Map(map) = item {
                if let Some(DagValue::Text(type_tag)) = map.get("$type") {
                    kinds.push(type_tag.clone());
                } else {
                    return Err(AuthPrimitiveError::invalid(
                        "participant change missing $type",
                    ));
                }
            } else {
                return Err(AuthPrimitiveError::invalid("participant change row"));
            }
        }
        Ok(kinds)
    }

    pub fn reset_new_sequencer_did(&self) -> Option<&BareDid> {
        if !matches!(
            self.kind,
            SignedMutationKind::ResetRequest | SignedMutationKind::ResetActivation
        ) {
            return None;
        }
        match self.body.get("newSequencerDid") {
            Some(DagValue::Did(did)) => Some(did),
            None => None,
            _ => unreachable!("verified newSequencerDid"),
        }
    }

    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "transcript helper exercised by unit or test-support suites"
        )
    )]
    pub fn reset_new_sequencer_term(&self) -> Option<u64> {
        if self.kind != SignedMutationKind::ResetActivation {
            return None;
        }
        match self.body.get("newSequencerTerm") {
            Some(DagValue::Integer(term)) => Some(*term),
            None => None,
            _ => unreachable!("verified newSequencerTerm"),
        }
    }
}

fn exact_wrapper_fields(
    mut object: BTreeMap<String, RawJson>,
) -> Result<(RawJson, [u8; 64]), AuthPrimitiveError> {
    if object.len() != 2 {
        return Err(AuthPrimitiveError::invalid("signed wrapper field set"));
    }
    let body = object
        .remove("body")
        .ok_or_else(|| AuthPrimitiveError::invalid("missing signed body"))?;
    let signature = match object.remove("signature") {
        Some(RawJson::String(value)) => decode_standard_base64(&value)?,
        _ => return Err(AuthPrimitiveError::invalid("signed wrapper signature")),
    };
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("Ed25519 signature length"))?;
    Ok((body, signature))
}

// Generated clients encode the closed signedTransition union using an outer
// discriminator. These are the only wrappers for which the generated wire
// presentation is accepted; all other signed operations retain their existing
// exact field and representation rules.
fn generated_transition_body_name(type_id: &str) -> Result<&'static str, AuthPrimitiveError> {
    let (union_name, wrapper_name, body_name) = match type_id.strip_prefix(TYPE_PREFIX) {
        Some("signedCommitTransition") => (
            "signedTransition",
            "signedCommitTransition",
            "commitTransitionBody",
        ),
        Some("signedPolicyTransition") => (
            "signedTransition",
            "signedPolicyTransition",
            "policyTransitionBody",
        ),
        Some("signedLeafRecoveryFulfillment") => (
            "signedTransition",
            "signedLeafRecoveryFulfillment",
            "leafRecoveryFulfillmentBody",
        ),
        Some("signedBatchMembershipFulfillment") => (
            "signedTransition",
            "signedBatchMembershipFulfillment",
            "batchMembershipFulfillmentBody",
        ),
        Some("signedSetWorkspaceBinding") => (
            "signedTransition",
            "signedSetWorkspaceBinding",
            "setWorkspaceBindingBody",
        ),
        Some("signedMetadataTransition") => (
            "signedTransition",
            "signedMetadataTransition",
            "metadataTransitionBody",
        ),
        Some("signedLeaveCommitFulfillment") => (
            "signedTransition",
            "signedLeaveCommitFulfillment",
            "leaveCommitFulfillmentBody",
        ),
        Some("signedJoinRequestApprove") => (
            "signedJoinRequestResolution",
            "signedJoinRequestApprove",
            "joinRequestApproveBody",
        ),
        Some("signedJoinRequestReject") => (
            "signedJoinRequestResolution",
            "signedJoinRequestReject",
            "joinRequestRejectBody",
        ),
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "unknown generated transition wrapper",
            ))
        }
    };
    let union = definition(union_name)?;
    let wrapper_ref = format!("#{wrapper_name}");
    let body_ref = format!("#{body_name}");
    let allowed_wrapper = union["type"] == "union"
        && union["closed"] == true
        && union["refs"]
            .as_array()
            .is_some_and(|refs| refs.iter().any(|item| item.as_str() == Some(&wrapper_ref)));
    let body = &definition(wrapper_name)?["properties"]["body"];
    let exact_body = body["type"] == "union"
        && body["closed"] == true
        && body["refs"]
            .as_array()
            .is_some_and(|refs| refs.len() == 1 && refs[0].as_str() == Some(body_ref.as_str()));
    if !allowed_wrapper || !exact_body {
        return Err(AuthPrimitiveError::invalid(
            "embedded generated transition contract",
        ));
    }
    Ok(body_name)
}

// This walk changes presentation only. It validates optional generated tags on
// concrete references against the exact embedded definition before omitting
// them. Closed-union tags remain mandatory and are preserved. The existing
// strict projector below still validates every scalar, required field, bound,
// ordering constraint and canonical byte representation.
fn generated_transition_body_presentation(
    schema: &SchemaValue,
    input: RawJson,
    definition_name: Option<&str>,
    tagged: bool,
) -> Result<RawJson, AuthPrimitiveError> {
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema["ref"]
                .as_str()
                .and_then(|value| value.strip_prefix('#'))
                .ok_or_else(|| AuthPrimitiveError::invalid("invalid generated transition ref"))?;
            generated_transition_body_presentation(definition(name)?, input, Some(name), false)
        }
        Some("union") => {
            let RawJson::Object(values) = &input else {
                return Err(AuthPrimitiveError::invalid(
                    "generated transition union object",
                ));
            };
            let name = match values.get("$type") {
                Some(RawJson::String(type_id)) => {
                    type_id.strip_prefix(TYPE_PREFIX).ok_or_else(|| {
                        AuthPrimitiveError::invalid("generated transition union namespace")
                    })?
                }
                _ => {
                    return Err(AuthPrimitiveError::invalid(
                        "generated transition union exact $type",
                    ))
                }
            };
            let allowed = schema["refs"].as_array().is_some_and(|refs| {
                refs.iter().any(|value| {
                    value.as_str().and_then(|value| value.strip_prefix('#')) == Some(name)
                })
            });
            if !allowed {
                return Err(AuthPrimitiveError::invalid(
                    "unknown generated transition union variant",
                ));
            }
            let definition = definition(name)?;
            let name = name.to_owned();
            generated_transition_body_presentation(definition, input, Some(&name), true)
        }
        Some("object") => {
            let RawJson::Object(mut values) = input else {
                return Err(AuthPrimitiveError::invalid(
                    "generated transition object field type",
                ));
            };
            if let Some(type_value) = values.get("$type") {
                let name = definition_name.ok_or_else(|| {
                    AuthPrimitiveError::invalid("unexpected generated object $type")
                })?;
                let expected = format!("{TYPE_PREFIX}{name}");
                if !matches!(type_value, RawJson::String(actual) if actual == &expected) {
                    return Err(AuthPrimitiveError::invalid("wrong generated object $type"));
                }
                if !tagged {
                    values.remove("$type");
                }
            } else if tagged {
                return Err(AuthPrimitiveError::invalid("missing generated union $type"));
            }
            let properties = schema["properties"].as_object().ok_or_else(|| {
                AuthPrimitiveError::invalid("invalid generated object properties")
            })?;
            let mut output = BTreeMap::new();
            for (name, value) in values {
                if name == "$type" {
                    output.insert(name, value);
                    continue;
                }
                let property = properties
                    .get(&name)
                    .ok_or_else(|| AuthPrimitiveError::invalid("unknown generated object field"))?;
                output.insert(
                    name,
                    generated_transition_body_presentation(property, value, None, false)?,
                );
            }
            Ok(RawJson::Object(output))
        }
        Some("array") => {
            let RawJson::Array(values) = input else {
                return Err(AuthPrimitiveError::invalid(
                    "generated transition array field type",
                ));
            };
            let items = schema.get("items").ok_or_else(|| {
                AuthPrimitiveError::invalid("invalid generated transition array items")
            })?;
            values
                .into_iter()
                .map(|value| generated_transition_body_presentation(items, value, None, false))
                .collect::<Result<Vec<_>, _>>()
                .map(RawJson::Array)
        }
        _ => Ok(input),
    }
}

fn generated_transition_wrapper_fields(
    mut object: BTreeMap<String, RawJson>,
) -> Result<(RawJson, [u8; 64]), AuthPrimitiveError> {
    if object.len() != 3 {
        return Err(AuthPrimitiveError::invalid(
            "generated signed wrapper field set",
        ));
    }
    let body_name = match object.remove("$type") {
        Some(RawJson::String(type_id)) => generated_transition_body_name(&type_id)?,
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "generated signed wrapper exact $type",
            ))
        }
    };
    let Some(RawJson::Object(mut body)) = object.remove("body") else {
        return Err(AuthPrimitiveError::invalid(
            "generated signed body must be object",
        ));
    };
    // Rust represents this singleton union as a concrete body DTO. Only the
    // validated outer union can supply its missing tag; an existing tag is
    // checked by the schema walk and may never be replaced.
    body.entry("$type".to_owned())
        .or_insert_with(|| RawJson::String(format!("{TYPE_PREFIX}{body_name}")));
    let signature = match object.remove("signature") {
        Some(RawJson::String(value)) => decode_standard_base64(&value)?,
        Some(RawJson::Object(mut values)) if values.len() == 1 => match values.remove("$bytes") {
            Some(RawJson::String(value)) => decode_standard_base64(&value)?,
            _ => {
                return Err(AuthPrimitiveError::invalid(
                    "generated signed wrapper signature",
                ))
            }
        },
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "generated signed wrapper signature",
            ))
        }
    };
    let signature = signature
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("Ed25519 signature length"))?;
    let body = generated_transition_body_presentation(
        definition(body_name)?,
        RawJson::Object(body),
        Some(body_name),
        true,
    )?;
    Ok((body, signature))
}

fn canonical_from_projected(
    body: BTreeMap<String, DagValue>,
    signature: [u8; 64],
    accepted_wrapper_bytes: Option<Vec<u8>>,
) -> Result<CanonicalSignedMutation, AuthPrimitiveError> {
    let type_id = match body.get("$type") {
        Some(DagValue::Text(value)) => value.as_str(),
        _ => return Err(AuthPrimitiveError::invalid("signed body $type")),
    };
    let kind = SignedMutationKind::from_type_id(type_id)
        .ok_or_else(|| AuthPrimitiveError::invalid("unknown signed mutation type"))?;
    match body.get("signatureDomain") {
        Some(DagValue::Text(value)) if value.as_bytes() == kind.domain() => {}
        _ => return Err(AuthPrimitiveError::invalid("signed body domain")),
    }
    if kind == SignedMutationKind::ResetActivation {
        let has_did = body.contains_key("newSequencerDid");
        let has_term = body.contains_key("newSequencerTerm");
        if has_did != has_term {
            return Err(AuthPrimitiveError::invalid(
                "resetActivationBody requires newSequencerDid and newSequencerTerm as an atomic pair",
            ));
        }
        if matches!(body.get("newSequencerTerm"), Some(DagValue::Integer(0))) {
            return Err(AuthPrimitiveError::invalid(
                "resetActivationBody newSequencerTerm must be >= 1",
            ));
        }
    }
    let transcript = transcript_for(kind, &body)?;
    Ok(CanonicalSignedMutation {
        kind,
        body,
        signature,
        transcript,
        accepted_wrapper_bytes,
    })
}

pub fn decode_canonical_signed_mutation(
    raw_json: &[u8],
) -> Result<CanonicalSignedMutation, AuthPrimitiveError> {
    let canonical = decode_historical_signed_mutation(raw_json)?;
    if matches!(
        canonical.kind(),
        SignedMutationKind::DirectRequestPublication | SignedMutationKind::DirectRequestAcceptance
    ) {
        return Err(AuthPrimitiveError::invalid(
            "direct request requires dedicated admission",
        ));
    }
    Ok(canonical)
}

fn decode_historical_signed_mutation(
    raw_json: &[u8],
) -> Result<CanonicalSignedMutation, AuthPrimitiveError> {
    let raw = decode_raw_json(raw_json)?;
    let RawJson::Object(wrapper) = raw else {
        return Err(AuthPrimitiveError::invalid("signed wrapper must be object"));
    };
    let (body, signature) = if wrapper.contains_key("$type") {
        generated_transition_wrapper_fields(wrapper)?
    } else {
        exact_wrapper_fields(wrapper)?
    };
    let RawJson::Object(body_fields) = &body else {
        return Err(AuthPrimitiveError::invalid("signed body must be object"));
    };
    let type_id = match body_fields.get("$type") {
        Some(RawJson::String(value)) => value.as_str(),
        _ => return Err(AuthPrimitiveError::invalid("signed body exact $type")),
    };
    let kind = SignedMutationKind::from_type_id(type_id)
        .ok_or_else(|| AuthPrimitiveError::invalid("unknown signed body variant"))?;
    let projected = project_ref(kind.body_name(), &body, true)?;
    let DagValue::Map(body) = projected else {
        unreachable!()
    };
    canonical_from_projected(body, signature, Some(raw_json.to_vec()))
}

pub fn verify_ed25519_strict(
    public_key: &[u8],
    transcript: &[u8],
    signature: &[u8],
) -> Result<(), AuthPrimitiveError> {
    let public_key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("Ed25519 public key length"))?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| AuthPrimitiveError::invalid("invalid Ed25519 public key"))?;
    let signature = Signature::from_slice(signature)
        .map_err(|_| AuthPrimitiveError::invalid("Ed25519 signature length"))?;
    verifying_key
        .verify_strict(transcript, &signature)
        .map_err(|_| AuthPrimitiveError::invalid("invalid Ed25519 signature"))
}

/// Ed25519-verified signed mutation. Construction is possible only by strict
/// raw decode/canonical projection followed by `verify_strict`.
#[derive(Debug)]
pub struct VerifiedSignedMutation {
    canonical: CanonicalSignedMutation,
    historical_public_key: [u8; 32],
}

pub fn verify_signed_mutation(
    canonical: CanonicalSignedMutation,
    historical_public_key: &[u8],
) -> Result<VerifiedSignedMutation, AuthPrimitiveError> {
    let historical_public_key: [u8; 32] = historical_public_key
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("Ed25519 public key length"))?;
    if &ed25519_key_id(&historical_public_key)? != canonical.key_id() {
        return Err(AuthPrimitiveError::invalid("signed body key ID mismatch"));
    }
    verify_ed25519_strict(
        &historical_public_key,
        canonical.transcript_bytes(),
        canonical.signature(),
    )?;
    Ok(VerifiedSignedMutation {
        canonical,
        historical_public_key,
    })
}

pub fn decode_and_verify_signed_mutation(
    raw_json: &[u8],
    historical_public_key: &[u8],
) -> Result<VerifiedSignedMutation, AuthPrimitiveError> {
    // Keep decoded mutations request-scoped: bodies can be too large for a count-bounded cache.
    verify_signed_mutation(
        decode_canonical_signed_mutation(raw_json)?,
        historical_public_key,
    )
}

impl VerifiedSignedMutation {
    fn clone_for_verified_cache(&self) -> Self {
        Self {
            canonical: self.canonical.clone_for_verified_cache(),
            historical_public_key: self.historical_public_key,
        }
    }
    pub(crate) fn historical_public_key(&self) -> &[u8; 32] {
        &self.historical_public_key
    }

    pub fn kind(&self) -> SignedMutationKind {
        self.canonical.kind()
    }
    pub fn type_id(&self) -> &'static str {
        self.canonical.type_id()
    }
    pub fn domain(&self) -> &'static [u8] {
        self.canonical.domain()
    }
    pub fn canonical_projection(&self) -> &[u8] {
        self.canonical.canonical_projection()
    }
    pub fn transcript_bytes(&self) -> &[u8] {
        self.canonical.transcript_bytes()
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        self.canonical.request_digest()
    }
    pub fn signature(&self) -> &[u8; 64] {
        self.canonical.signature()
    }
    pub fn accepted_wrapper_bytes(&self) -> Option<&[u8]> {
        self.canonical.accepted_wrapper_bytes()
    }
    pub fn actor_did(&self) -> &BareDid {
        self.canonical.actor_did()
    }
    pub fn actor_device_id(&self) -> &CanonicalUuidV4 {
        self.canonical.actor_device_id()
    }
    pub fn key_id(&self) -> &KeyThumbprint {
        self.canonical.key_id()
    }
    pub fn auth_generation(&self) -> u64 {
        self.canonical.auth_generation()
    }
    pub fn idempotency_key(&self) -> &CanonicalUuidV4 {
        body_uuid(&self.canonical.body, "idempotencyKey")
    }
    pub fn signed_at(&self) -> &CanonicalTimestamp {
        self.canonical.signed_at()
    }
    pub fn projection(&self) -> VerifiedMutationProjection<'_> {
        projection_for(self)
    }
}

fn body_did<'a>(body: &'a BTreeMap<String, DagValue>, name: &str) -> &'a BareDid {
    match body.get(name) {
        Some(DagValue::Did(value)) => value,
        _ => unreachable!("strict contract DID"),
    }
}
fn body_uuid<'a>(body: &'a BTreeMap<String, DagValue>, name: &str) -> &'a CanonicalUuidV4 {
    match body.get(name) {
        Some(DagValue::Uuid(value)) => value,
        _ => unreachable!("strict contract UUID"),
    }
}
fn body_thumbprint<'a>(body: &'a BTreeMap<String, DagValue>, name: &str) -> &'a KeyThumbprint {
    match body.get(name) {
        Some(DagValue::Thumbprint(value)) => value,
        _ => unreachable!("strict contract thumbprint"),
    }
}
fn body_timestamp<'a>(body: &'a BTreeMap<String, DagValue>, name: &str) -> &'a CanonicalTimestamp {
    match body.get(name) {
        Some(DagValue::Timestamp(value)) => value,
        _ => unreachable!("strict contract timestamp"),
    }
}
fn body_integer(body: &BTreeMap<String, DagValue>, name: &str) -> u64 {
    match body.get(name) {
        Some(DagValue::Integer(value)) => *value,
        _ => unreachable!("strict contract integer"),
    }
}
fn body_object<'a>(body: &'a BTreeMap<String, DagValue>, name: &str) -> ClosedObjectRef<'a> {
    match body.get(name) {
        Some(DagValue::Map(value)) => ClosedObjectRef(value),
        _ => unreachable!("strict contract object"),
    }
}
fn body_text<'a>(body: &'a BTreeMap<String, DagValue>, name: &str) -> &'a str {
    match body.get(name) {
        Some(DagValue::Text(value)) => value,
        _ => unreachable!("strict contract text"),
    }
}

fn body_bool(body: &BTreeMap<String, DagValue>, name: &str) -> bool {
    match body.get(name) {
        Some(DagValue::Bool(value)) => *value,
        _ => unreachable!("strict contract boolean"),
    }
}

pub struct ClosedObjectRef<'a>(&'a BTreeMap<String, DagValue>);

impl ClosedObjectRef<'_> {
    pub fn canonical_dag_cbor(&self) -> Vec<u8> {
        serde_ipld_dagcbor::to_vec(&DagMapRef(self.0)).expect("verified canonical object encodes")
    }
    pub fn get(&self, name: &str) -> Option<CanonicalValueRef<'_>> {
        self.0.get(name).map(CanonicalValueRef::from)
    }
}

pub enum CanonicalValueRef<'a> {
    Text(&'a str),
    Uuid(&'a CanonicalUuidV4),
    Did(&'a BareDid),
    Thumbprint(&'a KeyThumbprint),
    Timestamp(&'a CanonicalTimestamp),
    Bytes(&'a [u8]),
    Integer(u64),
    Bool(bool),
    Array(CanonicalArrayRef<'a>),
    Object(ClosedObjectRef<'a>),
}

impl<'a> From<&'a DagValue> for CanonicalValueRef<'a> {
    fn from(value: &'a DagValue) -> Self {
        match value {
            DagValue::Text(v) => Self::Text(v),
            DagValue::Uuid(v) => Self::Uuid(v),
            DagValue::Did(v) => Self::Did(v),
            DagValue::Thumbprint(v) => Self::Thumbprint(v),
            DagValue::Timestamp(v) => Self::Timestamp(v),
            DagValue::Bytes(v) => Self::Bytes(v),
            DagValue::Integer(v) => Self::Integer(*v),
            DagValue::Bool(v) => Self::Bool(*v),
            DagValue::Array(v) => Self::Array(CanonicalArrayRef(v)),
            DagValue::Map(v) => Self::Object(ClosedObjectRef(v)),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct VerifiedApplicationArchive {
    commitment: [u8; 32],
}

impl VerifiedApplicationArchive {
    pub(crate) fn commitment(&self) -> &[u8; 32] {
        &self.commitment
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_original_sender_archive_attestation(
    sender_did: &str,
    sender_device_id: &str,
    transport_public_key: &[u8],
    signature: &[u8],
    expected_sender_did: &str,
    expected_sender_device_id: &str,
    expected_sender_public_key: &[u8],
    conversation_id: &str,
    message_id: &str,
    archive_commitment: &[u8; 32],
) -> Result<(), AuthPrimitiveError> {
    let transport_public_key: [u8; 32] = transport_public_key
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("original sender archive public key length"))?;
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("original sender archive signature length"))?;
    let transcript = catbird_server::federation::receipt::original_sender_archive_transcript_v2(
        sender_did,
        sender_device_id,
        &transport_public_key,
        conversation_id,
        message_id,
        archive_commitment,
    );
    if sender_did != expected_sender_did
        || sender_device_id != expected_sender_device_id
        || transport_public_key.as_slice() != expected_sender_public_key
        || VerifyingKey::from_bytes(&transport_public_key)
            .and_then(|key| key.verify_strict(&transcript, &Signature::from_bytes(&signature)))
            .is_err()
    {
        return Err(AuthPrimitiveError::invalid(
            "invalid original sender archive attestation",
        ));
    }
    Ok(())
}

pub(crate) fn verify_application_archive_attestation(
    aad: ClosedObjectRef<'_>,
    expected_sender_did: &str,
    expected_sender_device_id: uuid::Uuid,
    expected_sender_public_key: &[u8],
    conversation_id: uuid::Uuid,
    message_id: uuid::Uuid,
) -> Result<Option<VerifiedApplicationArchive>, AuthPrimitiveError> {
    if !matches!(
        aad.get("conversationId"),
        Some(CanonicalValueRef::Bytes(value)) if value == conversation_id.as_bytes()
    ) || !matches!(
        aad.get("messageId"),
        Some(CanonicalValueRef::Bytes(value)) if value == message_id.as_bytes()
    ) {
        return Err(AuthPrimitiveError::invalid(
            "application archive coordinates differ",
        ));
    }
    let commitment = match aad.get("archiveCommitment") {
        None => {
            if aad.get("originalSenderAttestation").is_some() {
                return Err(AuthPrimitiveError::invalid(
                    "original sender archive attestation has no commitment",
                ));
            }
            return Ok(None);
        }
        Some(CanonicalValueRef::Bytes(value)) => <[u8; 32]>::try_from(value)
            .map_err(|_| AuthPrimitiveError::invalid("archive commitment length"))?,
        Some(_) => {
            return Err(AuthPrimitiveError::invalid(
                "archive commitment is not bytes",
            ))
        }
    };
    let attestation = match aad.get("originalSenderAttestation") {
        Some(CanonicalValueRef::Object(value)) => value,
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "archive commitment has no original sender attestation",
            ))
        }
    };
    let sender_did = match attestation.get("senderDid") {
        Some(CanonicalValueRef::Did(value)) => value.as_str(),
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "invalid original sender archive DID",
            ))
        }
    };
    let sender_device_id = match attestation.get("senderDeviceId") {
        Some(CanonicalValueRef::Uuid(value))
            if value.as_bytes() == expected_sender_device_id.as_bytes() =>
        {
            value.as_str()
        }
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "invalid original sender archive device",
            ))
        }
    };
    let transport_public_key = match attestation.get("senderTransportPubkey") {
        Some(CanonicalValueRef::Bytes(value)) => value,
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "invalid original sender archive public key",
            ))
        }
    };
    let signature = match attestation.get("signature") {
        Some(CanonicalValueRef::Bytes(value)) => value,
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "invalid original sender archive signature",
            ))
        }
    };
    let mut conversation_buffer = uuid::Uuid::encode_buffer();
    let conversation_id = conversation_id
        .hyphenated()
        .encode_lower(&mut conversation_buffer);
    let mut message_buffer = uuid::Uuid::encode_buffer();
    let message_id = message_id.hyphenated().encode_lower(&mut message_buffer);
    verify_original_sender_archive_attestation(
        sender_did,
        sender_device_id,
        transport_public_key,
        signature,
        expected_sender_did,
        sender_device_id,
        expected_sender_public_key,
        conversation_id,
        message_id,
        &commitment,
    )?;
    Ok(Some(VerifiedApplicationArchive { commitment }))
}

pub struct CanonicalArrayRef<'a>(&'a [DagValue]);
impl CanonicalArrayRef<'_> {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, index: usize) -> Option<CanonicalValueRef<'_>> {
        self.0.get(index).map(CanonicalValueRef::from)
    }
}

macro_rules! projection_types {
    ($(($variant:ident, $name:ident)),+ $(,)?) => {
        $(pub struct $name<'a>(&'a VerifiedSignedMutation);)+
        pub enum VerifiedMutationProjection<'a> { $($variant($name<'a>)),+ }
    };
}

projection_types!(
    (DirectRequestPublication, DirectRequestPublicationProjection),
    (DirectRequestAcceptance, DirectRequestAcceptanceProjection),
    (DeviceEnrollment, DeviceEnrollmentProjection),
    (KeyPackageReplenishment, KeyPackageReplenishmentProjection),
    (DeviceRevocation, DeviceRevocationProjection),
    (DeviceApproval, DeviceApprovalProjection),
    (BlobUploadPreparation, BlobUploadPreparationProjection),
    (BlobDeletion, BlobDeletionProjection),
    (Creation, CreationProjection),
    (CommitTransition, CommitTransitionProjection),
    (PolicyTransition, PolicyTransitionProjection),
    (ParticipantAcceptance, ParticipantAcceptanceProjection),
    (ApplicationSend, ApplicationSendProjection),
    (Typing, TypingProjection),
    (MetadataTransition, MetadataTransitionProjection),
    (ResetRequest, ResetRequestProjection),
    (ResetActivation, ResetActivationProjection),
    (LeafRecoveryRequest, LeafRecoveryRequestProjection),
    (LeafRecoveryCancellation, LeafRecoveryCancellationProjection),
    (LeafRecoveryFulfillment, LeafRecoveryFulfillmentProjection),
    (
        BatchMembershipFulfillment,
        BatchMembershipFulfillmentProjection
    ),
    (SetWorkspaceBinding, SetWorkspaceBindingProjection),
    (ConversationClose, ConversationCloseProjection),
    (LeaveRequest, LeaveRequestProjection),
    (ZeroLeafLeave, ZeroLeafLeaveProjection),
    (LeaveCancellation, LeaveCancellationProjection),
    (LeaveCommitFulfillment, LeaveCommitFulfillmentProjection),
    (WelcomeAcknowledgement, WelcomeAcknowledgementProjection),
    (WelcomeRejection, WelcomeRejectionProjection),
    (InviteLinkCreate, InviteLinkCreateProjection),
    (InviteLinkRevoke, InviteLinkRevokeProjection),
    (InviteLinkRedemption, InviteLinkRedemptionProjection),
    (JoinRequestApprove, JoinRequestApproveProjection),
    (JoinRequestReject, JoinRequestRejectProjection),
    (JoinRequestWithdraw, JoinRequestWithdrawProjection),
);

fn projection_for(value: &VerifiedSignedMutation) -> VerifiedMutationProjection<'_> {
    match value.kind() {
        SignedMutationKind::DirectRequestPublication => {
            VerifiedMutationProjection::DirectRequestPublication(
                DirectRequestPublicationProjection(value),
            )
        }
        SignedMutationKind::DirectRequestAcceptance => {
            VerifiedMutationProjection::DirectRequestAcceptance(DirectRequestAcceptanceProjection(
                value,
            ))
        }
        SignedMutationKind::DeviceEnrollment => {
            VerifiedMutationProjection::DeviceEnrollment(DeviceEnrollmentProjection(value))
        }
        SignedMutationKind::KeyPackageReplenishment => {
            VerifiedMutationProjection::KeyPackageReplenishment(KeyPackageReplenishmentProjection(
                value,
            ))
        }
        SignedMutationKind::DeviceRevocation => {
            VerifiedMutationProjection::DeviceRevocation(DeviceRevocationProjection(value))
        }
        SignedMutationKind::DeviceApproval => {
            VerifiedMutationProjection::DeviceApproval(DeviceApprovalProjection(value))
        }
        SignedMutationKind::BlobUploadPreparation => {
            VerifiedMutationProjection::BlobUploadPreparation(BlobUploadPreparationProjection(
                value,
            ))
        }
        SignedMutationKind::BlobDeletion => {
            VerifiedMutationProjection::BlobDeletion(BlobDeletionProjection(value))
        }
        SignedMutationKind::Creation => {
            VerifiedMutationProjection::Creation(CreationProjection(value))
        }
        SignedMutationKind::CommitTransition => {
            VerifiedMutationProjection::CommitTransition(CommitTransitionProjection(value))
        }
        SignedMutationKind::PolicyTransition => {
            VerifiedMutationProjection::PolicyTransition(PolicyTransitionProjection(value))
        }
        SignedMutationKind::ParticipantAcceptance => {
            VerifiedMutationProjection::ParticipantAcceptance(ParticipantAcceptanceProjection(
                value,
            ))
        }
        SignedMutationKind::ApplicationSend => {
            VerifiedMutationProjection::ApplicationSend(ApplicationSendProjection(value))
        }
        SignedMutationKind::Typing => VerifiedMutationProjection::Typing(TypingProjection(value)),
        SignedMutationKind::MetadataTransition => {
            VerifiedMutationProjection::MetadataTransition(MetadataTransitionProjection(value))
        }
        SignedMutationKind::ResetRequest => {
            VerifiedMutationProjection::ResetRequest(ResetRequestProjection(value))
        }
        SignedMutationKind::ResetActivation => {
            VerifiedMutationProjection::ResetActivation(ResetActivationProjection(value))
        }
        SignedMutationKind::LeafRecoveryRequest => {
            VerifiedMutationProjection::LeafRecoveryRequest(LeafRecoveryRequestProjection(value))
        }
        SignedMutationKind::LeafRecoveryCancellation => {
            VerifiedMutationProjection::LeafRecoveryCancellation(
                LeafRecoveryCancellationProjection(value),
            )
        }
        SignedMutationKind::LeafRecoveryFulfillment => {
            VerifiedMutationProjection::LeafRecoveryFulfillment(LeafRecoveryFulfillmentProjection(
                value,
            ))
        }
        SignedMutationKind::BatchMembershipFulfillment => {
            VerifiedMutationProjection::BatchMembershipFulfillment(
                BatchMembershipFulfillmentProjection(value),
            )
        }
        SignedMutationKind::SetWorkspaceBinding => {
            VerifiedMutationProjection::SetWorkspaceBinding(SetWorkspaceBindingProjection(value))
        }
        SignedMutationKind::ConversationClose => {
            VerifiedMutationProjection::ConversationClose(ConversationCloseProjection(value))
        }
        SignedMutationKind::LeaveRequest => {
            VerifiedMutationProjection::LeaveRequest(LeaveRequestProjection(value))
        }
        SignedMutationKind::ZeroLeafLeave => {
            VerifiedMutationProjection::ZeroLeafLeave(ZeroLeafLeaveProjection(value))
        }
        SignedMutationKind::LeaveCancellation => {
            VerifiedMutationProjection::LeaveCancellation(LeaveCancellationProjection(value))
        }
        SignedMutationKind::LeaveCommitFulfillment => {
            VerifiedMutationProjection::LeaveCommitFulfillment(LeaveCommitFulfillmentProjection(
                value,
            ))
        }
        SignedMutationKind::WelcomeAcknowledgement => {
            VerifiedMutationProjection::WelcomeAcknowledgement(WelcomeAcknowledgementProjection(
                value,
            ))
        }
        SignedMutationKind::WelcomeRejection => {
            VerifiedMutationProjection::WelcomeRejection(WelcomeRejectionProjection(value))
        }
        SignedMutationKind::InviteLinkCreate => {
            VerifiedMutationProjection::InviteLinkCreate(InviteLinkCreateProjection(value))
        }
        SignedMutationKind::InviteLinkRevoke => {
            VerifiedMutationProjection::InviteLinkRevoke(InviteLinkRevokeProjection(value))
        }
        SignedMutationKind::InviteLinkRedemption => {
            VerifiedMutationProjection::InviteLinkRedemption(InviteLinkRedemptionProjection(value))
        }
        SignedMutationKind::JoinRequestApprove => {
            VerifiedMutationProjection::JoinRequestApprove(JoinRequestApproveProjection(value))
        }
        SignedMutationKind::JoinRequestReject => {
            VerifiedMutationProjection::JoinRequestReject(JoinRequestRejectProjection(value))
        }
        SignedMutationKind::JoinRequestWithdraw => {
            VerifiedMutationProjection::JoinRequestWithdraw(JoinRequestWithdrawProjection(value))
        }
    }
}

macro_rules! projection_body {
    ($($name:ident),+ $(,)?) => {$(
        impl<'a> $name<'a> {
            pub fn body(&self) -> ClosedObjectRef<'a> { ClosedObjectRef(&self.0.canonical.body) }
        }
    )+};
}
projection_body!(
    DeviceEnrollmentProjection,
    KeyPackageReplenishmentProjection,
    DeviceRevocationProjection,
    DeviceApprovalProjection,
    BlobUploadPreparationProjection,
    BlobDeletionProjection,
    CreationProjection,
    CommitTransitionProjection,
    PolicyTransitionProjection,
    ParticipantAcceptanceProjection,
    ApplicationSendProjection,
    TypingProjection,
    MetadataTransitionProjection,
    ResetRequestProjection,
    ResetActivationProjection,
    LeafRecoveryRequestProjection,
    LeafRecoveryCancellationProjection,
    LeafRecoveryFulfillmentProjection,
    BatchMembershipFulfillmentProjection,
    SetWorkspaceBindingProjection,
    ConversationCloseProjection,
    LeaveRequestProjection,
    ZeroLeafLeaveProjection,
    LeaveCancellationProjection,
    LeaveCommitFulfillmentProjection,
    WelcomeAcknowledgementProjection,
    WelcomeRejectionProjection,
    InviteLinkCreateProjection,
    InviteLinkRevokeProjection,
    InviteLinkRedemptionProjection,
    JoinRequestApproveProjection,
    JoinRequestRejectProjection,
    JoinRequestWithdrawProjection
);

impl<'a> ApplicationSendProjection<'a> {
    pub fn message_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "messageId")
    }

    pub fn send_counter(&self) -> u64 {
        body_integer(&self.0.canonical.body, "sendCounter")
    }

    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }

    pub fn aad(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "aad")
    }

    pub fn application_message(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "applicationMessage")
    }

    pub fn blob_bindings(&self) -> CanonicalArrayRef<'a> {
        match self.0.canonical.body.get("blobBindings") {
            Some(DagValue::Array(value)) => CanonicalArrayRef(value),
            _ => unreachable!("strict contract blob bindings array"),
        }
    }
}

impl<'a> TypingProjection<'a> {
    pub fn typing_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "typingId")
    }

    pub fn coordinates(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "coordinates")
    }

    pub fn is_typing(&self) -> bool {
        body_bool(&self.0.canonical.body, "isTyping")
    }
}

macro_rules! transition_projection {
    ($name:ident, $id:literal) => {
        impl<'a> $name<'a> {
            pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
                body_uuid(&self.0.canonical.body, $id)
            }
            pub fn prior(&self) -> ClosedObjectRef<'a> {
                body_object(&self.0.canonical.body, "prior")
            }
            pub fn next(&self) -> ClosedObjectRef<'a> {
                body_object(&self.0.canonical.body, "next")
            }
        }
    };
}
transition_projection!(CommitTransitionProjection, "transitionId");
transition_projection!(PolicyTransitionProjection, "transitionId");
transition_projection!(ParticipantAcceptanceProjection, "transitionId");
transition_projection!(MetadataTransitionProjection, "transitionId");
transition_projection!(LeafRecoveryFulfillmentProjection, "transitionId");
transition_projection!(BatchMembershipFulfillmentProjection, "transitionId");
transition_projection!(SetWorkspaceBindingProjection, "transitionId");
transition_projection!(ZeroLeafLeaveProjection, "transitionId");
transition_projection!(LeaveCommitFulfillmentProjection, "transitionId");
transition_projection!(InviteLinkCreateProjection, "transitionId");
transition_projection!(InviteLinkRevokeProjection, "transitionId");
transition_projection!(JoinRequestApproveProjection, "transitionId");

impl<'a> CreationProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "transitionId")
    }
    pub fn conversation_kind(&self) -> &'a str {
        body_text(&self.0.canonical.body, "conversationKind")
    }
    pub fn next(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "next")
    }
    pub fn manifest(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "manifest")
    }
    pub fn genesis_group_info(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "genesisGroupInfo")
    }
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
    pub fn workspace_binding(&self) -> Option<ClosedObjectRef<'a>> {
        match self.0.canonical.body.get("workspaceBinding") {
            Some(DagValue::Map(value)) => Some(ClosedObjectRef(value)),
            _ => None,
        }
    }
}

impl<'a> BlobUploadPreparationProjection<'a> {
    pub fn blob_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "blobId")
    }
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn ciphertext_sha256(&self) -> &'a [u8] {
        match self.0.canonical.body.get("ciphertextSha256") {
            Some(DagValue::Bytes(value)) => value,
            _ => unreachable!("verified blob hash"),
        }
    }
    pub fn ciphertext_size(&self) -> u64 {
        body_integer(&self.0.canonical.body, "ciphertextSize")
    }
    pub fn plaintext_size(&self) -> u64 {
        body_integer(&self.0.canonical.body, "plaintextSize")
    }
    pub fn media_type(&self) -> &'a str {
        body_text(&self.0.canonical.body, "mediaType")
    }
    pub fn purpose(&self) -> &'a str {
        body_text(&self.0.canonical.body, "purpose")
    }
    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }
    /// The signed prior coordinate is not a conversation-state mutation for
    /// blob preparation, but its conversation identity must still agree with
    /// the request's explicit conversationId. The later bind/send authority
    /// validates the remaining coordinate fields against the locked head.
    pub fn prior_conversation_id(&self) -> &'a CanonicalUuidV4 {
        match self.0.canonical.body.get("prior") {
            Some(DagValue::Map(value)) => match value.get("conversationId") {
                Some(DagValue::Uuid(value)) => value,
                _ => unreachable!("verified blob prior conversation id"),
            },
            _ => unreachable!("verified blob prior conversation id"),
        }
    }
}

impl<'a> BlobDeletionProjection<'a> {
    pub fn blob_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "blobId")
    }
}
impl<'a> CommitTransitionProjection<'a> {
    pub fn aad(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "aad")
    }
    pub fn manifest(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "manifest")
    }
    pub fn commit(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "commit")
    }
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
}
impl<'a> PolicyTransitionProjection<'a> {
    pub fn participant_changes(&self) -> CanonicalValueRef<'a> {
        CanonicalValueRef::from(self.0.canonical.body.get("participantChanges").unwrap())
    }
}
impl<'a> ParticipantAcceptanceProjection<'a> {
    pub fn recovery_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "recoveryRequestId")
    }
    pub fn invitation_provenance(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "invitationProvenance")
    }
}
impl<'a> MetadataTransitionProjection<'a> {
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
}
impl<'a> ResetRequestProjection<'a> {
    pub fn reset_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "resetRequestId")
    }
    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }
    pub fn reason(&self) -> &'a str {
        body_text(&self.0.canonical.body, "reason")
    }
    pub fn new_sequencer_did(&self) -> Option<&'a BareDid> {
        match self.0.canonical.body.get("newSequencerDid") {
            Some(DagValue::Did(value)) => Some(value),
            None => None,
            _ => unreachable!("verified reset request newSequencerDid"),
        }
    }
}
impl<'a> ResetActivationProjection<'a> {
    pub fn reset_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "resetRequestId")
    }
    pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "transitionId")
    }
    pub fn conversation_kind(&self) -> &'a str {
        body_text(&self.0.canonical.body, "conversationKind")
    }
    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }
    pub fn retired(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "retired")
    }
    pub fn successor(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "successor")
    }
    pub fn manifest(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "manifest")
    }
    pub fn genesis_group_info(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "genesisGroupInfo")
    }
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
    pub fn new_sequencer_did(&self) -> Option<&'a BareDid> {
        match self.0.canonical.body.get("newSequencerDid") {
            Some(DagValue::Did(value)) => Some(value),
            None => None,
            _ => unreachable!("verified reset activation newSequencerDid"),
        }
    }
    pub fn new_sequencer_term(&self) -> Option<u64> {
        match self.0.canonical.body.get("newSequencerTerm") {
            Some(DagValue::Integer(value)) => Some(*value),
            None => None,
            _ => unreachable!("verified reset activation newSequencerTerm"),
        }
    }
}
impl<'a> LeafRecoveryRequestProjection<'a> {
    pub fn recovery_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "recoveryRequestId")
    }
    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }
    pub fn recovery_kind(&self) -> &'a str {
        body_text(&self.0.canonical.body, "recoveryKind")
    }
}
impl<'a> LeafRecoveryCancellationProjection<'a> {
    pub fn recovery_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "recoveryRequestId")
    }
}
impl<'a> LeafRecoveryFulfillmentProjection<'a> {
    pub fn recovery_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "recoveryRequestId")
    }
    pub fn aad(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "aad")
    }
    pub fn manifest(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "manifest")
    }
    pub fn commit(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "commit")
    }
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
}
impl<'a> BatchMembershipFulfillmentProjection<'a> {
    pub fn aad(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "aad")
    }
    pub fn manifest(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "manifest")
    }
    pub fn commit(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "commit")
    }
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
    pub fn era_roll(&self) -> bool {
        match self.0.canonical.body.get("eraRoll") {
            Some(DagValue::Bool(value)) => *value,
            _ => false,
        }
    }
}
impl<'a> SetWorkspaceBindingProjection<'a> {
    pub fn workspace_binding(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "workspaceBinding")
    }
}
impl<'a> ConversationCloseProjection<'a> {
    pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "transitionId")
    }
    pub fn conversation_kind(&self) -> &'a str {
        body_text(&self.0.canonical.body, "conversationKind")
    }
    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }
    pub fn retired(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "retired")
    }
}
impl<'a> LeaveRequestProjection<'a> {
    pub fn leave_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "leaveRequestId")
    }
    pub fn prior(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "prior")
    }
}
impl<'a> LeaveCancellationProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn leave_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "leaveRequestId")
    }
}
impl<'a> LeaveCommitFulfillmentProjection<'a> {
    pub fn leave_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "leaveRequestId")
    }
    pub fn aad(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "aad")
    }
    pub fn manifest(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "manifest")
    }
    pub fn commit(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "commit")
    }
    pub fn metadata_snapshot(&self) -> ClosedObjectRef<'a> {
        body_object(&self.0.canonical.body, "metadataSnapshot")
    }
}
impl<'a> InviteLinkCreateProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn invite_link_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "inviteLinkId")
    }
    pub fn invite_public_key(&self) -> &'a [u8] {
        match self.0.canonical.body.get("invitePublicKey") {
            Some(DagValue::Bytes(value)) => value,
            _ => unreachable!("verified invitePublicKey"),
        }
    }
    pub fn invite_key_id(&self) -> &'a KeyThumbprint {
        body_thumbprint(&self.0.canonical.body, "inviteKeyId")
    }
    pub fn mode(&self) -> &'a str {
        body_text(&self.0.canonical.body, "mode")
    }
    pub fn allowed_dids(&self) -> Option<Vec<&'a str>> {
        match self.0.canonical.body.get("allowedDids") {
            Some(DagValue::Array(items)) => Some(
                items
                    .iter()
                    .map(|item| match item {
                        DagValue::Did(did) => did.as_str(),
                        DagValue::Text(did) => did.as_str(),
                        _ => unreachable!("verified allowedDids element"),
                    })
                    .collect(),
            ),
            None => None,
            _ => unreachable!("verified allowedDids"),
        }
    }
    pub fn max_uses(&self) -> Option<u64> {
        match self.0.canonical.body.get("maxUses") {
            Some(DagValue::Integer(value)) => Some(*value),
            None => None,
            _ => unreachable!("verified maxUses"),
        }
    }
    pub fn expires_at(&self) -> Option<&'a CanonicalTimestamp> {
        match self.0.canonical.body.get("expiresAt") {
            Some(DagValue::Timestamp(value)) => Some(value),
            None => None,
            _ => unreachable!("verified expiresAt"),
        }
    }
    pub fn replace_invite_link_id(&self) -> Option<&'a CanonicalUuidV4> {
        match self.0.canonical.body.get("replaceInviteLinkId") {
            Some(DagValue::Uuid(value)) => Some(value),
            None => None,
            _ => unreachable!("verified replaceInviteLinkId"),
        }
    }
    pub fn preview_sha256(&self) -> &'a [u8] {
        match self.0.canonical.body.get("previewSha256") {
            Some(DagValue::Bytes(value)) => value,
            _ => unreachable!("verified previewSha256"),
        }
    }
    pub fn preview_nonce(&self) -> &'a [u8] {
        match self.0.canonical.body.get("previewNonce") {
            Some(DagValue::Bytes(value)) => value,
            _ => unreachable!("verified previewNonce"),
        }
    }
}
impl<'a> InviteLinkRevokeProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn invite_link_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "inviteLinkId")
    }
}
impl<'a> InviteLinkRedemptionProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn sequencer_did(&self) -> &'a BareDid {
        body_did(&self.0.canonical.body, "sequencerDid")
    }
    pub fn invite_link_id(&self) -> Option<&'a CanonicalUuidV4> {
        match self.0.canonical.body.get("inviteLinkId") {
            Some(DagValue::Uuid(value)) => Some(value),
            None => None,
            _ => unreachable!("verified inviteLinkId"),
        }
    }
    pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "transitionId")
    }
    pub fn recovery_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "recoveryRequestId")
    }
    pub fn key_package_ref(&self) -> &'a [u8] {
        match self.0.canonical.body.get("keyPackageRef") {
            Some(DagValue::Bytes(value)) => value,
            _ => unreachable!("verified keyPackageRef"),
        }
    }
    pub fn link_proof_signature(&self) -> Option<&'a [u8]> {
        match self.0.canonical.body.get("linkProofSignature") {
            Some(DagValue::Bytes(value)) => Some(value),
            None => None,
            _ => unreachable!("verified linkProofSignature"),
        }
    }
}
impl<'a> JoinRequestApproveProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn join_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "joinRequestId")
    }
    pub fn join_request_digest(&self) -> &'a [u8] {
        match self.0.canonical.body.get("joinRequestDigest") {
            Some(DagValue::Bytes(value)) => value,
            _ => unreachable!("verified joinRequestDigest"),
        }
    }
    pub fn decision(&self) -> &'a str {
        body_text(&self.0.canonical.body, "decision")
    }
}
impl<'a> JoinRequestRejectProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn join_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "joinRequestId")
    }
    pub fn decision(&self) -> &'a str {
        body_text(&self.0.canonical.body, "decision")
    }
    pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "transitionId")
    }
}
impl<'a> JoinRequestWithdrawProjection<'a> {
    pub fn conversation_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "conversationId")
    }
    pub fn sequencer_did(&self) -> &'a BareDid {
        body_did(&self.0.canonical.body, "sequencerDid")
    }
    pub fn join_request_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "joinRequestId")
    }
    pub fn transition_id(&self) -> &'a CanonicalUuidV4 {
        body_uuid(&self.0.canonical.body, "transitionId")
    }
}

/// Enrollment evidence issued only after strict contract decode, exact key-ID
/// derivation/signing-key digest, and Ed25519 verification under the immutable
/// public key carried by the body. Freshness is deliberately deferred until
/// repository arbitration has ruled out exact completed digest/signature replay.
#[derive(Debug)]
pub struct VerifiedEnrollmentBody {
    verified: VerifiedSignedMutation,
    signing_key_sha256: [u8; 32],
}

pub fn decode_and_verify_enrollment_body(
    raw_json: &[u8],
) -> Result<VerifiedEnrollmentBody, AuthPrimitiveError> {
    let canonical = decode_canonical_signed_mutation(raw_json)?;
    if canonical.kind() != SignedMutationKind::DeviceEnrollment {
        return Err(AuthPrimitiveError::invalid("enrollment body type"));
    }
    let public_key: [u8; 32] = value_bytes(map_value(&canonical.body, "signaturePublicKey")?)?
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("enrollment signing key length"))?;
    if &ed25519_key_id(&public_key)? != canonical.key_id() {
        return Err(AuthPrimitiveError::invalid("enrollment key ID mismatch"));
    }
    let signing_key_sha256 = Sha256::digest(public_key).into();
    let verified = verify_signed_mutation(canonical, &public_key)?;
    Ok(VerifiedEnrollmentBody {
        verified,
        signing_key_sha256,
    })
}

#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "transcript helper exercised by unit or test-support suites"
    )
)]
impl VerifiedEnrollmentBody {
    pub fn mutation(&self) -> &VerifiedSignedMutation {
        &self.verified
    }
    pub fn subject(&self) -> &BareDid {
        self.verified.actor_did()
    }
    pub fn device_id(&self) -> &CanonicalUuidV4 {
        self.verified.actor_device_id()
    }
    pub fn key_id(&self) -> &KeyThumbprint {
        self.verified.key_id()
    }
    pub fn signing_key_sha256(&self) -> &[u8; 32] {
        &self.signing_key_sha256
    }
    pub fn enrollment_transcript_sha256(&self) -> &[u8; 32] {
        self.verified.request_digest()
    }
    pub fn request_digest(&self) -> &[u8; 32] {
        self.verified.request_digest()
    }
    pub fn signature(&self) -> &[u8; 64] {
        self.verified.signature()
    }
    pub fn signed_at(&self) -> &CanonicalTimestamp {
        self.verified.signed_at()
    }
    pub fn idempotency_key(&self) -> &CanonicalUuidV4 {
        body_uuid(&self.verified.canonical.body, "idempotencyKey")
    }
    pub fn accepted_wrapper_bytes(&self) -> &[u8] {
        self.verified
            .accepted_wrapper_bytes()
            .expect("enrollment evidence is decoded from an exact signed wrapper")
    }

    pub(crate) fn clone_for_rolled_back_retry(&self) -> Self {
        Self {
            verified: self.verified.clone_for_verified_cache(),
            signing_key_sha256: self.signing_key_sha256,
        }
    }
}

/// Repository-private authority for one exact, closed
/// `blue.catbird.chat.defs#applicationEntry`.
///
/// This type is intentionally non-Clone and has no raw-field constructor. Its
/// two entry paths either consume an already Ed25519-verified application-send
/// mutation plus repository row identity, or strictly decode exact canonical
/// bytes and re-verify the historical signature.
#[derive(Debug)]
pub(crate) struct VerifiedApplicationEntry {
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: CanonicalTimestamp,
    canonical_entry_bytes: Vec<u8>,
    accepted_payload_sha256: [u8; 32],
    outer_application_projection: Vec<u8>,
    outer_application_fingerprint: [u8; 32],
    mutation: VerifiedSignedMutation,
}

/// Seal a fresh append row. Raw JSON, generated DTOs, unsigned projections,
/// caller-selected digests, and caller-selected fingerprints are not inputs.
pub(crate) fn build_verified_application_entry(
    mutation: VerifiedSignedMutation,
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: &TrustedRequestInstant,
) -> Result<VerifiedApplicationEntry, AuthPrimitiveError> {
    if mutation.kind() != SignedMutationKind::ApplicationSend {
        return Err(AuthPrimitiveError::invalid(
            "mutation is not an application send",
        ));
    }
    if mutation.accepted_wrapper_bytes().is_none() {
        return Err(AuthPrimitiveError::invalid(
            "fresh application send lacks exact accepted wrapper bytes",
        ));
    }
    finish_verified_application_entry(
        entry_id,
        conversation_id,
        seq,
        received_at.as_canonical().clone(),
        mutation,
    )
}

/// Strictly decode the exact bytes-based DAG-CBOR public row and verify its
/// embedded historical send signature before returning any fingerprint or
/// application authority. JSON and signature-wrapper reserialization are not
/// accepted at this boundary.
pub(crate) fn decode_and_verify_application_entry(
    canonical_entry_bytes: &[u8],
    historical_public_key: &[u8],
) -> Result<VerifiedApplicationEntry, AuthPrimitiveError> {
    let raw = decode_canonical_raw_cbor(canonical_entry_bytes)?;
    let json_projection = cbor_ref_to_raw_json("applicationEntry", &raw, false)?;
    let projected = project_ref("applicationEntry", &json_projection, false)?;
    let DagValue::Map(mut row) = projected else {
        unreachable!("applicationEntry is an object in the embedded contract")
    };

    let entry_id = take_uuid(&mut row, "entryId")?;
    let conversation_id = take_uuid(&mut row, "conversationId")?;
    let seq = take_integer(&mut row, "seq")?;
    let received_at = take_timestamp(&mut row, "receivedAt")?;
    let mut signed = match row.remove("signedRequest") {
        Some(DagValue::Map(value)) => value,
        _ => return Err(AuthPrimitiveError::invalid("application signedRequest")),
    };
    if !row.is_empty() {
        return Err(AuthPrimitiveError::invalid("extra application row fields"));
    }
    let body = match signed.remove("body") {
        Some(DagValue::Map(value)) => value,
        _ => return Err(AuthPrimitiveError::invalid("application signed body")),
    };
    let signature: [u8; 64] = match signed.remove("signature") {
        Some(DagValue::Bytes(value)) => value
            .try_into()
            .map_err(|_| AuthPrimitiveError::invalid("application signature length"))?,
        _ => return Err(AuthPrimitiveError::invalid("application signature")),
    };
    if !signed.is_empty() {
        return Err(AuthPrimitiveError::invalid(
            "application signed wrapper fields",
        ));
    }
    let canonical = canonical_from_projected(body, signature, None)?;
    if canonical.kind() != SignedMutationKind::ApplicationSend {
        return Err(AuthPrimitiveError::invalid(
            "application row/signed variant mismatch",
        ));
    }
    if signed_body_conversation_id(&canonical)? != &conversation_id {
        return Err(AuthPrimitiveError::invalid(
            "application row/body conversation mismatch",
        ));
    }
    let mutation = verify_signed_mutation(canonical, historical_public_key)?;
    let entry =
        finish_verified_application_entry(entry_id, conversation_id, seq, received_at, mutation)?;
    if entry.canonical_entry_bytes != canonical_entry_bytes {
        return Err(AuthPrimitiveError::invalid(
            "application entry canonical byte mismatch",
        ));
    }
    Ok(entry)
}

/// Re-enter a persisted application row only after every independently stored
/// crypto column agrees with the exact public-row bytes and a separately
/// retained signed wrapper verifies under the historical device key.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebind_persisted_application_entry(
    entry: VerifiedApplicationEntry,
    accepted_payload_bytes: &[u8],
    accepted_payload_sha256: &[u8; 32],
    raw_signed_wrapper: &[u8],
    persisted_request_digest: &[u8; 32],
    persisted_signature: &[u8; 64],
    persisted_outer_fingerprint: &[u8; 32],
    historical_public_key: &[u8],
) -> Result<VerifiedApplicationEntry, AuthPrimitiveError> {
    let payload_sha256: [u8; 32] = Sha256::digest(accepted_payload_bytes).into();
    if accepted_payload_bytes != entry.canonical_entry_bytes
        || accepted_payload_sha256 != &payload_sha256
        || accepted_payload_sha256 != &entry.accepted_payload_sha256
        || persisted_request_digest != entry.mutation.request_digest()
        || persisted_signature != entry.mutation.signature()
        || persisted_outer_fingerprint != &entry.outer_application_fingerprint
    {
        return Err(AuthPrimitiveError::invalid(
            "persisted application crypto-column mismatch",
        ));
    }

    let mutation = decode_and_verify_signed_mutation(raw_signed_wrapper, historical_public_key)?;
    let original = entry.mutation();
    if mutation.kind() != SignedMutationKind::ApplicationSend
        || mutation.kind() != original.kind()
        || mutation.type_id() != original.type_id()
        || mutation.domain() != original.domain()
        || mutation.canonical_projection() != original.canonical_projection()
        || mutation.transcript_bytes() != original.transcript_bytes()
        || mutation.request_digest() != original.request_digest()
        || mutation.signature() != original.signature()
        || mutation.actor_did() != original.actor_did()
        || mutation.actor_device_id() != original.actor_device_id()
        || mutation.key_id() != original.key_id()
        || mutation.auth_generation() != original.auth_generation()
        || mutation.signed_at() != original.signed_at()
        || mutation.historical_public_key() != original.historical_public_key()
        || mutation.accepted_wrapper_bytes() != Some(raw_signed_wrapper)
    {
        return Err(AuthPrimitiveError::invalid(
            "persisted application signed-wrapper splice",
        ));
    }

    let original_entry_bytes = entry.canonical_entry_bytes.clone();
    let original_payload_sha256 = entry.accepted_payload_sha256;
    let original_outer_projection = entry.outer_application_projection.clone();
    let original_outer_fingerprint = entry.outer_application_fingerprint;
    let rebuilt = finish_verified_application_entry(
        entry.entry_id,
        entry.conversation_id,
        entry.seq,
        entry.received_at,
        mutation,
    )?;
    if rebuilt.canonical_entry_bytes != original_entry_bytes
        || rebuilt.accepted_payload_sha256 != original_payload_sha256
        || rebuilt.outer_application_projection != original_outer_projection
        || rebuilt.outer_application_fingerprint != original_outer_fingerprint
    {
        return Err(AuthPrimitiveError::invalid(
            "persisted application outer-row splice",
        ));
    }
    Ok(rebuilt)
}

fn finish_verified_application_entry(
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: CanonicalTimestamp,
    mutation: VerifiedSignedMutation,
) -> Result<VerifiedApplicationEntry, AuthPrimitiveError> {
    if !(1..=MAX_SAFE_INTEGER as u64).contains(&seq) {
        return Err(AuthPrimitiveError::invalid("application seq"));
    }
    if mutation.kind() != SignedMutationKind::ApplicationSend {
        return Err(AuthPrimitiveError::invalid(
            "application row/signed variant mismatch",
        ));
    }
    if signed_body_conversation_id(&mutation.canonical)? != &conversation_id {
        return Err(AuthPrimitiveError::invalid(
            "application row/body conversation mismatch",
        ));
    }

    let signed_request = BTreeMap::from([
        (
            "body".to_owned(),
            DagValue::Map(mutation.canonical.body.clone()),
        ),
        (
            "signature".to_owned(),
            DagValue::Bytes(mutation.signature().to_vec()),
        ),
    ]);
    let row = BTreeMap::from([
        ("entryId".to_owned(), DagValue::Uuid(entry_id.clone())),
        (
            "conversationId".to_owned(),
            DagValue::Uuid(conversation_id.clone()),
        ),
        ("seq".to_owned(), DagValue::Integer(seq)),
        ("signedRequest".to_owned(), DagValue::Map(signed_request)),
        (
            "receivedAt".to_owned(),
            DagValue::Timestamp(received_at.clone()),
        ),
    ]);
    let canonical_entry_bytes = serde_ipld_dagcbor::to_vec(&DagMapRef(&row))
        .map_err(|_| AuthPrimitiveError::invalid("application entry DAG-CBOR"))?;
    let accepted_payload_sha256 = Sha256::digest(&canonical_entry_bytes).into();

    let fingerprint_projection = BTreeMap::from([
        ("entryId".to_owned(), DagValue::Uuid(entry_id.clone())),
        (
            "conversationId".to_owned(),
            DagValue::Uuid(conversation_id.clone()),
        ),
        ("seq".to_owned(), DagValue::Integer(seq)),
        (
            "requestDigest".to_owned(),
            DagValue::Bytes(mutation.request_digest().to_vec()),
        ),
        (
            "signature".to_owned(),
            DagValue::Bytes(mutation.signature().to_vec()),
        ),
        (
            "receivedAt".to_owned(),
            DagValue::Timestamp(received_at.clone()),
        ),
    ]);
    let outer_application_projection =
        serde_ipld_dagcbor::to_vec(&DagMapRef(&fingerprint_projection)).map_err(|_| {
            AuthPrimitiveError::invalid("application fingerprint projection DAG-CBOR")
        })?;
    let mut digest = Sha256::new();
    digest.update(APPLICATION_FINGERPRINT_DOMAIN);
    digest.update(&outer_application_projection);
    let outer_application_fingerprint = digest.finalize().into();

    Ok(VerifiedApplicationEntry {
        entry_id,
        conversation_id,
        seq,
        received_at,
        canonical_entry_bytes,
        accepted_payload_sha256,
        outer_application_projection,
        outer_application_fingerprint,
        mutation,
    })
}

impl VerifiedApplicationEntry {
    pub(crate) fn entry_id(&self) -> &CanonicalUuidV4 {
        &self.entry_id
    }

    pub(crate) fn conversation_id(&self) -> &CanonicalUuidV4 {
        &self.conversation_id
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    pub(crate) fn received_at(&self) -> &CanonicalTimestamp {
        &self.received_at
    }

    pub(crate) fn canonical_entry_bytes(&self) -> &[u8] {
        &self.canonical_entry_bytes
    }

    pub(crate) fn accepted_payload_sha256(&self) -> &[u8; 32] {
        &self.accepted_payload_sha256
    }

    #[expect(
        dead_code,
        reason = "transcript staged protocol or integration-harness API"
    )]
    pub(crate) fn outer_application_projection(&self) -> &[u8] {
        &self.outer_application_projection
    }

    pub(crate) fn outer_application_fingerprint(&self) -> &[u8; 32] {
        &self.outer_application_fingerprint
    }

    pub(crate) fn mutation(&self) -> &VerifiedSignedMutation {
        &self.mutation
    }
}

macro_rules! control_entry_kinds {
    ($(($variant:ident, $entry:literal, $signed:ident, $server:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum ControlEntryKind { $($variant),+ }
        impl ControlEntryKind {
            pub const ALL: [Self; control_entry_kinds!(@count $($variant),+)] = [$(Self::$variant),+];
            pub const fn type_id(self) -> &'static str { match self { $(Self::$variant => concat!("blue.catbird.chat.defs#", $entry)),+ } }
            pub const fn signed_kind(self) -> SignedMutationKind { match self { $(Self::$variant => SignedMutationKind::$signed),+ } }
            const fn server_fields(self) -> &'static [&'static str] { match self { $(Self::$variant => $server),+ } }
            pub(crate) fn from_type_id(value: &str) -> Option<Self> { match value { $(concat!("blue.catbird.chat.defs#", $entry) => Some(Self::$variant)),+, _ => None } }
            pub(crate) fn from_signed_kind(value: SignedMutationKind) -> Option<Self> {
                Self::ALL.into_iter().find(|kind| kind.signed_kind() == value)
            }
        }
    };
    (@count $head:ident $(,$tail:ident)*) => { 1usize $(+ control_entry_kinds!(@one $tail))* };
    (@one $item:ident) => { 1usize };
}

control_entry_kinds!(
    (
        DirectRequestPublication,
        "directRequestEntry",
        DirectRequestPublication,
        &["publicationReceipt", "sequencerReceipt"]
    ),
    (
        DirectRequestAcceptance,
        "directRequestAcceptanceEntry",
        DirectRequestAcceptance,
        &["sequencerReceipt"]
    ),
    (Commit, "commitEntry", CommitTransition, &[]),
    (Policy, "policyEntry", PolicyTransition, &[]),
    (Metadata, "metadataEntry", MetadataTransition, &[]),
    (Creation, "creationEntry", Creation, &[]),
    (
        ParticipantAcceptance,
        "participantAcceptanceEntry",
        ParticipantAcceptance,
        &["recovery"]
    ),
    (
        ConversationClose,
        "conversationCloseEntry",
        ConversationClose,
        &["tombstone"]
    ),
    (ResetRequest, "resetRequestEntry", ResetRequest, &[]),
    (
        ResetActivation,
        "resetActivationEntry",
        ResetActivation,
        &[]
    ),
    (
        LeafRecoveryFulfillment,
        "leafRecoveryFulfillmentEntry",
        LeafRecoveryFulfillment,
        &[]
    ),
    (
        BatchMembershipFulfillment,
        "batchMembershipFulfillmentEntry",
        BatchMembershipFulfillment,
        &[]
    ),
    (
        SetWorkspaceBinding,
        "setWorkspaceBindingEntry",
        SetWorkspaceBinding,
        &[]
    ),
    (LeaveRequest, "leaveRequestEntry", LeaveRequest, &[]),
    (ZeroLeafLeave, "zeroLeafLeaveEntry", ZeroLeafLeave, &[]),
    (
        LeaveCancellation,
        "leaveCancellationEntry",
        LeaveCancellation,
        &[]
    ),
    (
        LeaveCommitFulfillment,
        "leaveCommitFulfillmentEntry",
        LeaveCommitFulfillment,
        &[]
    ),
    (
        InviteLinkCreated,
        "inviteLinkCreatedEntry",
        InviteLinkCreate,
        &[]
    ),
    (
        InviteLinkRevoked,
        "inviteLinkRevokedEntry",
        InviteLinkRevoke,
        &[]
    ),
    (
        InviteLinkRedemption,
        "inviteLinkRedemptionEntry",
        InviteLinkRedemption,
        &["next", "recovery"]
    ),
    (
        JoinRequestApproved,
        "joinRequestApprovedEntry",
        JoinRequestApprove,
        &[]
    ),
);

impl ControlEntryKind {
    const fn optional_server_fields(self) -> &'static [&'static str] {
        match self {
            Self::JoinRequestApproved => &["recovery"],
            _ => &[],
        }
    }

    const fn required_extra_wire_fields(self) -> &'static [&'static str] {
        match self {
            Self::InviteLinkCreated | Self::InviteLinkRevoked | Self::InviteLinkRedemption => {
                &["sequencerReceipt"]
            }
            Self::JoinRequestApproved => &["redemptionRequest", "sequencerReceipt"],
            _ => &[],
        }
    }

    fn endpoint(self) -> &'static str {
        match self {
            Self::DirectRequestPublication | Self::DirectRequestAcceptance => "historical-only",
            Self::Creation => "blue.catbird.chat.createConversation",
            Self::ParticipantAcceptance => "blue.catbird.chat.acceptConversation",
            Self::ConversationClose => "blue.catbird.chat.closeConversation",
            Self::ResetRequest => "blue.catbird.chat.requestReset",
            Self::ResetActivation => "blue.catbird.chat.activateReset",
            Self::LeaveRequest | Self::ZeroLeafLeave => "blue.catbird.chat.requestLeave",
            Self::LeaveCancellation => "blue.catbird.chat.cancelLeave",
            Self::InviteLinkCreated => "blue.catbird.chat.createInviteLink",
            Self::InviteLinkRevoked => "blue.catbird.chat.revokeInviteLink",
            Self::InviteLinkRedemption => "blue.catbird.chat.redeemInviteLink",
            Self::JoinRequestApproved => "blue.catbird.chat.resolveJoinRequest",
            Self::Commit
            | Self::Policy
            | Self::Metadata
            | Self::LeafRecoveryFulfillment
            | Self::BatchMembershipFulfillment
            | Self::SetWorkspaceBinding
            | Self::LeaveCommitFulfillment => "blue.catbird.chat.submitTransition",
        }
    }
}

pub const APPLICATION_ENTRY_TYPE_ID: &str = "blue.catbird.chat.defs#applicationEntry";
pub const ACCOUNT_DELETED_ENTRY_TYPE_ID: &str = "blue.catbird.chat.defs#accountDeletedEntry";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CleanEntryKind {
    Application,
    Commit,
    Policy,
    Metadata,
    Creation,
    ParticipantAcceptance,
    ConversationClose,
    ResetRequest,
    ResetActivation,
    LeafRecoveryFulfillment,
    BatchMembershipFulfillment,
    SetWorkspaceBinding,
    LeaveRequest,
    ZeroLeafLeave,
    LeaveCancellation,
    LeaveCommitFulfillment,
    InviteLinkCreated,
    InviteLinkRevoked,
    InviteLinkRedemption,
    JoinRequestApproved,
    /// Encrypted first-contact entries (encrypted-requests line).
    DirectRequestPublication,
    DirectRequestAcceptance,
    AccountDeletion,
}

impl CleanEntryKind {
    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "transcript helper exercised by unit or test-support suites"
        )
    )]
    pub(crate) const ALL: [Self; 23] = [
        Self::Application,
        Self::Commit,
        Self::Policy,
        Self::Metadata,
        Self::Creation,
        Self::ParticipantAcceptance,
        Self::ConversationClose,
        Self::ResetRequest,
        Self::ResetActivation,
        Self::LeafRecoveryFulfillment,
        Self::BatchMembershipFulfillment,
        Self::SetWorkspaceBinding,
        Self::LeaveRequest,
        Self::ZeroLeafLeave,
        Self::LeaveCancellation,
        Self::LeaveCommitFulfillment,
        Self::InviteLinkCreated,
        Self::InviteLinkRevoked,
        Self::InviteLinkRedemption,
        Self::JoinRequestApproved,
        Self::DirectRequestPublication,
        Self::DirectRequestAcceptance,
        Self::AccountDeletion,
    ];

    pub(crate) const fn type_id(self) -> &'static str {
        match self {
            Self::Application => APPLICATION_ENTRY_TYPE_ID,
            Self::Commit => ControlEntryKind::Commit.type_id(),
            Self::Policy => ControlEntryKind::Policy.type_id(),
            Self::Metadata => ControlEntryKind::Metadata.type_id(),
            Self::Creation => ControlEntryKind::Creation.type_id(),
            Self::ParticipantAcceptance => ControlEntryKind::ParticipantAcceptance.type_id(),
            Self::ConversationClose => ControlEntryKind::ConversationClose.type_id(),
            Self::ResetRequest => ControlEntryKind::ResetRequest.type_id(),
            Self::ResetActivation => ControlEntryKind::ResetActivation.type_id(),
            Self::LeafRecoveryFulfillment => ControlEntryKind::LeafRecoveryFulfillment.type_id(),
            Self::BatchMembershipFulfillment => {
                ControlEntryKind::BatchMembershipFulfillment.type_id()
            }
            Self::SetWorkspaceBinding => ControlEntryKind::SetWorkspaceBinding.type_id(),
            Self::LeaveRequest => ControlEntryKind::LeaveRequest.type_id(),
            Self::ZeroLeafLeave => ControlEntryKind::ZeroLeafLeave.type_id(),
            Self::LeaveCancellation => ControlEntryKind::LeaveCancellation.type_id(),
            Self::LeaveCommitFulfillment => ControlEntryKind::LeaveCommitFulfillment.type_id(),
            Self::InviteLinkCreated => ControlEntryKind::InviteLinkCreated.type_id(),
            Self::InviteLinkRevoked => ControlEntryKind::InviteLinkRevoked.type_id(),
            Self::InviteLinkRedemption => ControlEntryKind::InviteLinkRedemption.type_id(),
            Self::JoinRequestApproved => ControlEntryKind::JoinRequestApproved.type_id(),
            Self::DirectRequestPublication => ControlEntryKind::DirectRequestPublication.type_id(),
            Self::DirectRequestAcceptance => ControlEntryKind::DirectRequestAcceptance.type_id(),
            Self::AccountDeletion => ACCOUNT_DELETED_ENTRY_TYPE_ID,
        }
    }
    pub(crate) const fn requires_sequencer_receipt(self) -> bool {
        !matches!(self, Self::AccountDeletion)
    }

    pub(crate) fn from_type_id(value: &str) -> Option<Self> {
        match value {
            APPLICATION_ENTRY_TYPE_ID => Some(Self::Application),
            ACCOUNT_DELETED_ENTRY_TYPE_ID => Some(Self::AccountDeletion),
            _ => ControlEntryKind::from_type_id(value).map(Self::from_control_kind),
        }
    }

    pub(crate) const fn from_control_kind(kind: ControlEntryKind) -> Self {
        match kind {
            ControlEntryKind::Commit => Self::Commit,
            ControlEntryKind::Policy => Self::Policy,
            ControlEntryKind::Metadata => Self::Metadata,
            ControlEntryKind::Creation => Self::Creation,
            ControlEntryKind::ParticipantAcceptance => Self::ParticipantAcceptance,
            ControlEntryKind::ConversationClose => Self::ConversationClose,
            ControlEntryKind::ResetRequest => Self::ResetRequest,
            ControlEntryKind::ResetActivation => Self::ResetActivation,
            ControlEntryKind::LeafRecoveryFulfillment => Self::LeafRecoveryFulfillment,
            ControlEntryKind::BatchMembershipFulfillment => Self::BatchMembershipFulfillment,
            ControlEntryKind::SetWorkspaceBinding => Self::SetWorkspaceBinding,
            ControlEntryKind::LeaveRequest => Self::LeaveRequest,
            ControlEntryKind::ZeroLeafLeave => Self::ZeroLeafLeave,
            ControlEntryKind::LeaveCancellation => Self::LeaveCancellation,
            ControlEntryKind::LeaveCommitFulfillment => Self::LeaveCommitFulfillment,
            ControlEntryKind::InviteLinkCreated => Self::InviteLinkCreated,
            ControlEntryKind::InviteLinkRevoked => Self::InviteLinkRevoked,
            ControlEntryKind::InviteLinkRedemption => Self::InviteLinkRedemption,
            ControlEntryKind::JoinRequestApproved => Self::JoinRequestApproved,
            ControlEntryKind::DirectRequestPublication => Self::DirectRequestPublication,
            ControlEntryKind::DirectRequestAcceptance => Self::DirectRequestAcceptance,
        }
    }
}

/// Exact, closed server-authored fields for one control entry kind. The type
/// is non-Clone and its map is private, so callers cannot splice unvalidated
/// fields into a fingerprint.
#[derive(Debug)]
pub struct CanonicalControlServerFields {
    kind: ControlEntryKind,
    fields: BTreeMap<String, DagValue>,
}

impl CanonicalControlServerFields {
    pub fn empty(kind: ControlEntryKind) -> Result<Self, AuthPrimitiveError> {
        if !kind.server_fields().is_empty() {
            return Err(AuthPrimitiveError::invalid(
                "special control entry requires exact serverFields",
            ));
        }
        Ok(Self {
            kind,
            fields: BTreeMap::new(),
        })
    }

    /// Strictly closes only the server-authored `serverFields` object. This
    /// never accepts or reparses a signed request wrapper.
    pub fn decode(
        kind: ControlEntryKind,
        raw_server_fields_json: &[u8],
    ) -> Result<Self, AuthPrimitiveError> {
        let raw = decode_raw_json(raw_server_fields_json)?;
        let fields = project_server_fields(kind, &raw)?;
        Ok(Self { kind, fields })
    }

    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "transcript helper exercised by unit or test-support suites"
        )
    )]
    pub fn canonical_dag_cbor(&self) -> Vec<u8> {
        serde_ipld_dagcbor::to_vec(&DagMapRef(&self.fields))
            .expect("closed serverFields always encode")
    }
}

/// Exact, closed non-fingerprint wire fields required on newer control entries
/// (such as `sequencerReceipt` and `redemptionRequest` on invite-link entries).
/// These fields are serialized onto the wire entry and validated against the
/// embedded schema, but are deliberately excluded from the control-entry
/// fingerprint `serverFields` map.
#[derive(Debug)]
pub struct CanonicalControlExtraWireFields {
    kind: ControlEntryKind,
    fields: BTreeMap<String, DagValue>,
}

impl CanonicalControlExtraWireFields {
    pub fn empty(kind: ControlEntryKind) -> Result<Self, AuthPrimitiveError> {
        if !kind.required_extra_wire_fields().is_empty() {
            return Err(AuthPrimitiveError::invalid(
                "control entry requires exact extra wire fields",
            ));
        }
        Ok(Self {
            kind,
            fields: BTreeMap::new(),
        })
    }

    pub fn decode(
        kind: ControlEntryKind,
        raw_wire_fields_json: &[u8],
    ) -> Result<Self, AuthPrimitiveError> {
        let raw = decode_raw_json(raw_wire_fields_json)?;
        let fields = project_extra_wire_fields(kind, &raw)?;
        Ok(Self { kind, fields })
    }
}

#[derive(Debug)]
pub struct CanonicalControlFingerprint {
    kind: ControlEntryKind,
    canonical_projection: Vec<u8>,
    fingerprint: [u8; 32],
}

impl CanonicalControlFingerprint {
    fn clone_for_verified_cache(&self) -> Self {
        Self {
            kind: self.kind,
            canonical_projection: self.canonical_projection.clone(),
            fingerprint: self.fingerprint,
        }
    }

    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "transcript helper exercised by unit or test-support suites"
        )
    )]
    pub fn kind(&self) -> ControlEntryKind {
        self.kind
    }
    pub fn canonical_projection(&self) -> &[u8] {
        &self.canonical_projection
    }
    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }
}

#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "transcript helper exercised by unit or test-support suites"
    )
)]
fn decode_control_projection_object(
    mut object: BTreeMap<String, RawJson>,
) -> Result<(ControlEntryKind, BTreeMap<String, DagValue>), AuthPrimitiveError> {
    const FIELDS: [&str; 8] = [
        "entryKind",
        "entryId",
        "conversationId",
        "seq",
        "requestDigest",
        "signature",
        "serverFields",
        "receivedAt",
    ];
    if object.len() != FIELDS.len() || FIELDS.iter().any(|field| !object.contains_key(*field)) {
        return Err(AuthPrimitiveError::invalid("control fingerprint field set"));
    }
    let entry_kind_text = match object.remove("entryKind") {
        Some(RawJson::String(value)) => value,
        _ => return Err(AuthPrimitiveError::invalid("control entry kind")),
    };
    let kind = ControlEntryKind::from_type_id(&entry_kind_text)
        .ok_or_else(|| AuthPrimitiveError::invalid("unknown control entry kind"))?;
    let entry_id = match object.remove("entryId") {
        Some(RawJson::String(value)) => CanonicalUuidV4::parse(&value)?,
        _ => return Err(AuthPrimitiveError::invalid("control entry ID")),
    };
    let conversation_id = match object.remove("conversationId") {
        Some(RawJson::String(value)) => CanonicalUuidV4::parse(&value)?,
        _ => return Err(AuthPrimitiveError::invalid("control conversation ID")),
    };
    let seq = match object.remove("seq") {
        Some(RawJson::Integer(value)) if (1..=MAX_SAFE_INTEGER as u64).contains(&value) => value,
        _ => return Err(AuthPrimitiveError::invalid("control seq")),
    };
    let request_digest = fixed_standard_bytes(object.remove("requestDigest"), 32)?;
    let signature = fixed_standard_bytes(object.remove("signature"), 64)?;
    let received_at = match object.remove("receivedAt") {
        Some(RawJson::String(value)) => CanonicalTimestamp::parse(&value)?,
        _ => return Err(AuthPrimitiveError::invalid("control receivedAt")),
    };
    let server_fields_raw = object.remove("serverFields").unwrap();
    let server_fields = project_server_fields(kind, &server_fields_raw)?;
    let mut projection = BTreeMap::new();
    projection.insert("entryKind".into(), DagValue::Text(entry_kind_text));
    projection.insert("entryId".into(), DagValue::Uuid(entry_id));
    projection.insert("conversationId".into(), DagValue::Uuid(conversation_id));
    projection.insert("seq".into(), DagValue::Integer(seq));
    projection.insert("requestDigest".into(), DagValue::Bytes(request_digest));
    projection.insert("signature".into(), DagValue::Bytes(signature));
    projection.insert("serverFields".into(), DagValue::Map(server_fields));
    projection.insert("receivedAt".into(), DagValue::Timestamp(received_at));
    Ok((kind, projection))
}

#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "transcript helper exercised by unit or test-support suites"
    )
)]
fn fixed_standard_bytes(
    raw: Option<RawJson>,
    length: usize,
) -> Result<Vec<u8>, AuthPrimitiveError> {
    let RawJson::String(value) =
        raw.ok_or_else(|| AuthPrimitiveError::invalid("missing bytes field"))?
    else {
        return Err(AuthPrimitiveError::invalid("bytes field type"));
    };
    let decoded = decode_standard_base64(&value)?;
    if decoded.len() != length {
        return Err(AuthPrimitiveError::invalid("fixed bytes length"));
    }
    Ok(decoded)
}

/// The closed lexicon schema of one server-authored field of a control row.
fn server_field_schema(
    kind: ControlEntryKind,
    field: &str,
) -> Result<&'static SchemaValue, AuthPrimitiveError> {
    let entry = kind
        .type_id()
        .strip_prefix(TYPE_PREFIX)
        .ok_or_else(|| AuthPrimitiveError::invalid("control entry namespace"))?;
    definition(entry)?["properties"]
        .get(field)
        .ok_or_else(|| AuthPrimitiveError::invalid("unknown control server field"))
}

fn project_server_fields(
    kind: ControlEntryKind,
    raw: &RawJson,
) -> Result<BTreeMap<String, DagValue>, AuthPrimitiveError> {
    let RawJson::Object(values) = raw else {
        return Err(AuthPrimitiveError::invalid("serverFields object"));
    };
    let required = kind.server_fields();
    let optional = kind.optional_server_fields();
    if required.iter().any(|field| !values.contains_key(*field))
        || values
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(AuthPrimitiveError::invalid(
            if required.is_empty() && optional.is_empty() {
                "ordinary control serverFields must be empty"
            } else {
                "special control serverFields set"
            },
        ));
    }
    values
        .iter()
        .map(|(field, value)| {
            let schema = server_field_schema(kind, field)?;
            Ok((
                field.clone(),
                project_schema(schema, value, Some(field), false)?,
            ))
        })
        .collect()
}

fn project_extra_wire_fields(
    kind: ControlEntryKind,
    raw: &RawJson,
) -> Result<BTreeMap<String, DagValue>, AuthPrimitiveError> {
    let RawJson::Object(values) = raw else {
        return Err(AuthPrimitiveError::invalid("extra wire fields object"));
    };
    let required = kind.required_extra_wire_fields();
    if values.len() != required.len() || required.iter().any(|field| !values.contains_key(*field)) {
        return Err(AuthPrimitiveError::invalid("control extra wire fields set"));
    }
    required
        .iter()
        .map(|field| {
            let schema = server_field_schema(kind, field)?;
            Ok((
                (*field).to_owned(),
                project_schema(schema, &values[*field], Some(field), false)?,
            ))
        })
        .collect()
}

fn control_fingerprint_from_projection(
    kind: ControlEntryKind,
    projection: &BTreeMap<String, DagValue>,
) -> Result<CanonicalControlFingerprint, AuthPrimitiveError> {
    let canonical_projection = serde_ipld_dagcbor::to_vec(&DagMapRef(projection))
        .map_err(|_| AuthPrimitiveError::invalid("control fingerprint DAG-CBOR"))?;
    let mut digest = Sha256::new();
    digest.update(CONTROL_FINGERPRINT_DOMAIN);
    digest.update(&canonical_projection);
    Ok(CanonicalControlFingerprint {
        kind,
        canonical_projection,
        fingerprint: digest.finalize().into(),
    })
}

#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "transcript helper exercised by unit or test-support suites"
    )
)]
pub fn decode_control_fingerprint(
    raw_json: &[u8],
) -> Result<CanonicalControlFingerprint, AuthPrimitiveError> {
    let raw = decode_raw_json(raw_json)?;
    let RawJson::Object(object) = raw else {
        return Err(AuthPrimitiveError::invalid("control fingerprint object"));
    };
    let (kind, projection) = decode_control_projection_object(object)?;
    control_fingerprint_from_projection(kind, &projection)
}

#[derive(Debug)]
pub struct VerifiedControlEntry {
    kind: ControlEntryKind,
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: CanonicalTimestamp,
    server_fields: BTreeMap<String, DagValue>,
    extra_wire_fields: BTreeMap<String, DagValue>,
    fingerprint: CanonicalControlFingerprint,
    mutation: VerifiedSignedMutation,
}

impl VerifiedControlEntry {
    fn clone_for_verified_cache(&self) -> Self {
        Self {
            kind: self.kind,
            entry_id: self.entry_id.clone(),
            conversation_id: self.conversation_id.clone(),
            seq: self.seq,
            received_at: self.received_at.clone(),
            server_fields: self.server_fields.clone(),
            extra_wire_fields: self.extra_wire_fields.clone(),
            fingerprint: self.fingerprint.clone_for_verified_cache(),
            mutation: self.mutation.clone_for_verified_cache(),
        }
    }
}

/// The two public encodings of one verified control row. Construction is
/// intentionally crate-private and the fields are opaque: callers can only
/// receive products minted from a `VerifiedControlEntry`.
pub(crate) struct CanonicalControlEntryProducts {
    durable_json: Vec<u8>,
    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "transcript field exercised by test-support transcript integration suites"
        )
    )]
    response_entry: chat_dto::ConversationEntry,
    canonical_response_json: Vec<u8>,
}

/// One private, closed projection is the sole source for both persistence JSON
/// and the generated response DTO. In particular, this type cannot be
/// deserialized from caller JSON or assembled from a caller DTO.
struct CanonicalControlEntryProjection {
    row: BTreeMap<String, DagValue>,
}

#[derive(Clone, Copy)]
enum ControlJsonBytes {
    BareStandardBase64,
    DagJson,
}

impl CanonicalControlEntryProjection {
    fn from_verified(entry: &VerifiedControlEntry) -> Self {
        let signed_request = BTreeMap::from([
            (
                "body".to_owned(),
                DagValue::Map(entry.mutation.canonical.body.clone()),
            ),
            (
                "signature".to_owned(),
                DagValue::Bytes(entry.mutation.signature().to_vec()),
            ),
        ]);
        let mut row = BTreeMap::from([
            (
                "$type".to_owned(),
                DagValue::Text(entry.kind.type_id().to_owned()),
            ),
            (
                "conversationId".to_owned(),
                DagValue::Uuid(entry.conversation_id.clone()),
            ),
            ("entryId".to_owned(), DagValue::Uuid(entry.entry_id.clone())),
            (
                "receivedAt".to_owned(),
                DagValue::Timestamp(entry.received_at.clone()),
            ),
            ("seq".to_owned(), DagValue::Integer(entry.seq)),
            ("signedRequest".to_owned(), DagValue::Map(signed_request)),
        ]);
        for (name, value) in &entry.server_fields {
            row.insert(name.clone(), value.clone());
        }
        for (name, value) in &entry.extra_wire_fields {
            row.insert(name.clone(), value.clone());
        }
        Self { row }
    }

    fn json_value(&self, bytes: ControlJsonBytes) -> SchemaValue {
        dag_value_json(&DagValue::Map(self.row.clone()), bytes)
    }

    fn generated_dto_json_value(&self) -> Result<SchemaValue, AuthPrimitiveError> {
        dag_value_generated_json(
            definition("conversationEntry")?,
            &DagValue::Map(self.row.clone()),
        )
    }
}

fn dag_value_json(value: &DagValue, bytes: ControlJsonBytes) -> SchemaValue {
    match value {
        DagValue::Text(value) => SchemaValue::String(value.clone()),
        DagValue::Uuid(value) => SchemaValue::String(value.as_str().to_owned()),
        DagValue::Did(value) => SchemaValue::String(value.as_str().to_owned()),
        DagValue::Thumbprint(value) => SchemaValue::String(value.as_str().to_owned()),
        DagValue::Timestamp(value) => SchemaValue::String(value.as_str().to_owned()),
        DagValue::Bytes(value) => {
            let encoded = SchemaValue::String(STANDARD.encode(value));
            match bytes {
                ControlJsonBytes::BareStandardBase64 => encoded,
                ControlJsonBytes::DagJson => SchemaValue::Object(serde_json::Map::from_iter([(
                    "$bytes".to_owned(),
                    encoded,
                )])),
            }
        }
        DagValue::Integer(value) => SchemaValue::Number((*value).into()),
        DagValue::Bool(value) => SchemaValue::Bool(*value),
        DagValue::Array(values) => SchemaValue::Array(
            values
                .iter()
                .map(|value| dag_value_json(value, bytes))
                .collect(),
        ),
        DagValue::Map(values) => SchemaValue::Object(
            values
                .iter()
                .map(|(name, value)| (name.clone(), dag_value_json(value, bytes)))
                .collect(),
        ),
    }
}

fn dag_value_generated_json(
    schema: &SchemaValue,
    value: &DagValue,
) -> Result<SchemaValue, AuthPrimitiveError> {
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema["ref"]
                .as_str()
                .and_then(|value| value.strip_prefix('#'))
                .ok_or_else(|| AuthPrimitiveError::invalid("generated control entry ref"))?;
            match name {
                "operationId" | "deviceId" => {
                    Ok(dag_value_json(value, ControlJsonBytes::BareStandardBase64))
                }
                _ => dag_value_generated_json(definition(name)?, value),
            }
        }
        Some("union") => {
            let DagValue::Map(values) = value else {
                return Err(AuthPrimitiveError::invalid("generated control entry union"));
            };
            let type_id = match values.get("$type") {
                Some(DagValue::Text(value)) => value.as_str(),
                _ => {
                    return Err(AuthPrimitiveError::invalid(
                        "generated control entry union type",
                    ));
                }
            };
            let name = type_id
                .strip_prefix(TYPE_PREFIX)
                .ok_or_else(|| AuthPrimitiveError::invalid("generated control entry namespace"))?;
            let allowed = schema["refs"].as_array().is_some_and(|refs| {
                refs.iter()
                    .any(|reference| reference.as_str() == Some(&format!("#{name}")))
            });
            if !allowed {
                return Err(AuthPrimitiveError::invalid(
                    "generated control entry union variant",
                ));
            }
            dag_value_generated_json(definition(name)?, value)
        }
        Some("object") => {
            let DagValue::Map(values) = value else {
                return Err(AuthPrimitiveError::invalid(
                    "generated control entry object",
                ));
            };
            let properties = schema["properties"].as_object().ok_or_else(|| {
                AuthPrimitiveError::invalid("generated control entry object schema")
            })?;
            let mut output = serde_json::Map::new();
            for (name, value) in values {
                if name == "$type" {
                    output.insert(
                        name.clone(),
                        dag_value_json(value, ControlJsonBytes::BareStandardBase64),
                    );
                    continue;
                }
                let property = properties.get(name).ok_or_else(|| {
                    AuthPrimitiveError::invalid("generated control entry field schema")
                })?;
                output.insert(name.clone(), dag_value_generated_json(property, value)?);
            }
            Ok(SchemaValue::Object(output))
        }
        Some("bytes") => Ok(dag_value_json(value, ControlJsonBytes::DagJson)),
        Some("array") => {
            let DagValue::Array(values) = value else {
                return Err(AuthPrimitiveError::invalid("generated control entry array"));
            };
            let items = schema.get("items").ok_or_else(|| {
                AuthPrimitiveError::invalid("generated control entry array schema")
            })?;
            values
                .iter()
                .map(|value| dag_value_generated_json(items, value))
                .collect::<Result<Vec<_>, _>>()
                .map(SchemaValue::Array)
        }
        Some("string") | Some("integer") | Some("boolean") => {
            Ok(dag_value_json(value, ControlJsonBytes::BareStandardBase64))
        }
        _ => Err(AuthPrimitiveError::invalid(
            "generated control entry schema",
        )),
    }
}

fn normalize_generated_response_json(
    schema: &SchemaValue,
    value: &SchemaValue,
) -> Result<SchemaValue, AuthPrimitiveError> {
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema["ref"]
                .as_str()
                .and_then(|value| value.strip_prefix('#'))
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response ref"))?;
            match name {
                "operationId" | "deviceId" => {
                    if !value.is_string() {
                        return Err(AuthPrimitiveError::invalid("generated response identifier"));
                    }
                    Ok(value.clone())
                }
                _ => normalize_generated_response_json(definition(name)?, value),
            }
        }
        Some("union") => {
            let values = value
                .as_object()
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response union"))?;
            let type_id = values
                .get("$type")
                .and_then(SchemaValue::as_str)
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response union type"))?;
            let name = type_id
                .strip_prefix(TYPE_PREFIX)
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response namespace"))?;
            let allowed = schema["refs"].as_array().is_some_and(|refs| {
                refs.iter()
                    .any(|reference| reference.as_str() == Some(&format!("#{name}")))
            });
            if !allowed {
                return Err(AuthPrimitiveError::invalid(
                    "generated response union variant",
                ));
            }
            normalize_generated_response_json(definition(name)?, value)
        }
        Some("object") => {
            let values = value
                .as_object()
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response object"))?;
            let properties = schema["properties"]
                .as_object()
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response object schema"))?;
            let mut output = serde_json::Map::new();
            for (name, value) in values {
                if name == "$type" {
                    if !value.is_string() {
                        return Err(AuthPrimitiveError::invalid(
                            "generated response object type",
                        ));
                    }
                    output.insert(name.clone(), value.clone());
                    continue;
                }
                let property = properties.get(name).ok_or_else(|| {
                    AuthPrimitiveError::invalid("generated response field schema")
                })?;
                output.insert(
                    name.clone(),
                    normalize_generated_response_json(property, value)?,
                );
            }
            Ok(SchemaValue::Object(output))
        }
        Some("bytes") => {
            let values = value
                .as_object()
                .filter(|values| values.len() == 1)
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response DAG-JSON bytes"))?;
            let encoded = values
                .get("$bytes")
                .and_then(SchemaValue::as_str)
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response DAG-JSON bytes"))?;
            let canonical =
                catbird_server::atproto_conv::padded_chat_bytes(encoded).map_err(|_| {
                    AuthPrimitiveError::invalid("generated response noncanonical bytes")
                })?;
            Ok(SchemaValue::String(canonical))
        }
        Some("array") => {
            let values = value
                .as_array()
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response array"))?;
            let items = schema
                .get("items")
                .ok_or_else(|| AuthPrimitiveError::invalid("generated response array schema"))?;
            values
                .iter()
                .map(|value| normalize_generated_response_json(items, value))
                .collect::<Result<Vec<_>, _>>()
                .map(SchemaValue::Array)
        }
        Some("string") if value.is_string() => Ok(value.clone()),
        Some("integer") if value.is_u64() || value.is_i64() => Ok(value.clone()),
        Some("boolean") if value.is_boolean() => Ok(value.clone()),
        _ => Err(AuthPrimitiveError::invalid("generated response schema")),
    }
}

fn verified_control_entries_match(
    expected: &VerifiedControlEntry,
    actual: &VerifiedControlEntry,
) -> bool {
    let expected_mutation = expected.mutation();
    let actual_mutation = actual.mutation();
    let expected_server_fields = serde_ipld_dagcbor::to_vec(&DagMapRef(&expected.server_fields))
        .expect("verified serverFields encode");
    let actual_server_fields = serde_ipld_dagcbor::to_vec(&DagMapRef(&actual.server_fields))
        .expect("verified serverFields encode");
    let expected_extra_wire_fields =
        serde_ipld_dagcbor::to_vec(&DagMapRef(&expected.extra_wire_fields))
            .expect("verified extra wire fields encode");
    let actual_extra_wire_fields =
        serde_ipld_dagcbor::to_vec(&DagMapRef(&actual.extra_wire_fields))
            .expect("verified extra wire fields encode");
    expected.kind == actual.kind
        && expected.entry_id == actual.entry_id
        && expected.conversation_id == actual.conversation_id
        && expected.seq == actual.seq
        && expected.received_at == actual.received_at
        && expected_server_fields == actual_server_fields
        && expected_extra_wire_fields == actual_extra_wire_fields
        && expected.outer_control_projection() == actual.outer_control_projection()
        && expected.outer_control_fingerprint() == actual.outer_control_fingerprint()
        && expected_mutation.kind() == actual_mutation.kind()
        && expected_mutation.type_id() == actual_mutation.type_id()
        && expected_mutation.domain() == actual_mutation.domain()
        && expected_mutation.canonical_projection() == actual_mutation.canonical_projection()
        && expected_mutation.transcript_bytes() == actual_mutation.transcript_bytes()
        && expected_mutation.request_digest() == actual_mutation.request_digest()
        && expected_mutation.signature() == actual_mutation.signature()
        && expected_mutation.historical_public_key() == actual_mutation.historical_public_key()
        && expected_mutation.actor_did() == actual_mutation.actor_did()
        && expected_mutation.actor_device_id() == actual_mutation.actor_device_id()
        && expected_mutation.key_id() == actual_mutation.key_id()
        && expected_mutation.auth_generation() == actual_mutation.auth_generation()
        && expected_mutation.signed_at() == actual_mutation.signed_at()
}

impl CanonicalControlEntryProducts {
    pub(crate) fn mint(entry: &VerifiedControlEntry) -> Result<Self, AuthPrimitiveError> {
        let projection = CanonicalControlEntryProjection::from_verified(entry);
        let durable_json =
            serde_json::to_vec(&projection.json_value(ControlJsonBytes::BareStandardBase64))
                .map_err(|_| AuthPrimitiveError::invalid("durable control entry JSON"))?;
        let reverified =
            decode_and_verify_control_entry(&durable_json, entry.mutation.historical_public_key())?;
        if !verified_control_entries_match(entry, &reverified) {
            return Err(AuthPrimitiveError::invalid(
                "durable control entry self-verification",
            ));
        }

        let generated_dto_json = serde_json::to_vec(&projection.generated_dto_json_value()?)
            .map_err(|_| AuthPrimitiveError::invalid("generated control entry JSON"))?;
        let response_entry: chat_dto::ConversationEntry =
            serde_json::from_slice(&generated_dto_json)
                .map_err(|_| AuthPrimitiveError::invalid("generated control entry decode"))?;
        let generated_round_trip =
            catbird_server::atproto_conv::wire_json_bytes(&response_entry)
                .map_err(|_| AuthPrimitiveError::invalid("generated control entry encode"))?;
        let round_tripped: chat_dto::ConversationEntry =
            serde_json::from_slice(&generated_round_trip)
                .map_err(|_| AuthPrimitiveError::invalid("generated control entry round-trip"))?;
        if round_tripped != response_entry {
            return Err(AuthPrimitiveError::invalid(
                "generated control entry semantic round-trip",
            ));
        }
        let canonical_response_json = generated_round_trip;
        let generated_response_value: SchemaValue =
            serde_json::from_slice(&canonical_response_json)
                .map_err(|_| AuthPrimitiveError::invalid("generated response JSON"))?;
        let normalized_response = normalize_generated_response_json(
            definition("conversationEntry")?,
            &generated_response_value,
        )?;
        if normalized_response != projection.json_value(ControlJsonBytes::BareStandardBase64) {
            return Err(AuthPrimitiveError::invalid(
                "generated response/durable projection mismatch",
            ));
        }

        Ok(Self {
            durable_json,
            response_entry,
            canonical_response_json,
        })
    }

    pub(crate) fn durable_json(&self) -> &[u8] {
        &self.durable_json
    }

    #[cfg_attr(
        not(feature = "test-support"),
        expect(
            dead_code,
            reason = "transcript API exercised by test-support transcript integration suites"
        )
    )]
    pub(crate) fn response_entry(&self) -> &chat_dto::ConversationEntry {
        &self.response_entry
    }

    pub(crate) fn canonical_response_json(&self) -> &[u8] {
        &self.canonical_response_json
    }
}

/// Reconstruct the generated control-entry JSON from the canonical persisted
/// signed wrapper and server-fields DAG-CBOR. This is a read-only projection:
/// persisted rows have already passed the transition executor's verification;
/// this seam only re-applies the closed lexicon's generated JSON byte rules.
pub(crate) fn persisted_control_entry_response_json(
    entry_kind: &str,
    entry_id: &str,
    conversation_id: &str,
    seq: u64,
    received_at: &str,
    signed_request_bytes: &[u8],
    server_fields_bytes: &[u8],
) -> Result<Vec<u8>, AuthPrimitiveError> {
    let kind = ControlEntryKind::from_type_id(entry_kind)
        .ok_or_else(|| AuthPrimitiveError::invalid("persisted control kind"))?;
    let signed = decode_canonical_signed_mutation(signed_request_bytes)?;
    if signed.kind() != kind.signed_kind() {
        return Err(AuthPrimitiveError::invalid("persisted control signed kind"));
    }
    let raw_server_fields = decode_canonical_raw_cbor(server_fields_bytes)?;
    let RawCbor::Map(raw_fields) = &raw_server_fields else {
        return Err(AuthPrimitiveError::invalid(
            "persisted control server fields",
        ));
    };
    let required = kind.server_fields();
    let optional = kind.optional_server_fields();
    if required
        .iter()
        .any(|field| !raw_fields.contains_key(*field))
        || raw_fields
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(AuthPrimitiveError::invalid(
            "persisted control server fields",
        ));
    }
    let mut server_fields = serde_json::Map::new();
    for (field, field_value) in raw_fields {
        let raw = cbor_schema_to_raw_json(
            server_field_schema(kind, field)?,
            field_value,
            Some(field),
            false,
        )?;
        server_fields.insert(field.clone(), raw_json_value(&raw));
    }
    let server_fields = SchemaValue::Object(server_fields);
    let mut signed_request: SchemaValue = serde_json::from_slice(signed_request_bytes)
        .map_err(|_| AuthPrimitiveError::invalid("persisted control signed JSON"))?;
    if signed_request.get("$type").is_some() {
        // The exact submitted representation remains in signed_request_bytes
        // and the operation journal. Public rows carry the canonical semantic
        // body instead, as do the independently persisted control-row products.
        // Neither stored payload hash is exposed as a hash of this presentation.
        signed_request = dag_value_json(
            &DagValue::Map(BTreeMap::from([
                ("body".to_owned(), DagValue::Map(signed.body.clone())),
                (
                    "signature".to_owned(),
                    DagValue::Bytes(signed.signature().to_vec()),
                ),
            ])),
            ControlJsonBytes::DagJson,
        );
    }
    let mut object = serde_json::Map::from_iter([
        (
            "$type".to_owned(),
            SchemaValue::String(entry_kind.to_owned()),
        ),
        (
            "conversationId".to_owned(),
            SchemaValue::String(conversation_id.to_owned()),
        ),
        (
            "entryId".to_owned(),
            SchemaValue::String(entry_id.to_owned()),
        ),
        (
            "receivedAt".to_owned(),
            SchemaValue::String(received_at.to_owned()),
        ),
        ("seq".to_owned(), SchemaValue::Number(seq.into())),
        ("signedRequest".to_owned(), signed_request),
    ]);
    let SchemaValue::Object(fields) = server_fields else {
        unreachable!()
    };
    object.extend(fields);
    serde_json::to_vec(&SchemaValue::Object(object))
        .map_err(|_| AuthPrimitiveError::invalid("persisted control response JSON"))
}

fn raw_json_value(value: &RawJson) -> SchemaValue {
    match value {
        RawJson::String(value) => SchemaValue::String(value.clone()),
        RawJson::Integer(value) => SchemaValue::Number((*value).into()),
        RawJson::Bool(value) => SchemaValue::Bool(*value),
        RawJson::Array(values) => SchemaValue::Array(values.iter().map(raw_json_value).collect()),
        RawJson::Object(values) => SchemaValue::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), raw_json_value(value)))
                .collect(),
        ),
    }
}

/// Seals an already verified mutation with repository-allocated row identity
/// and the request's one trusted instant. No raw signed wrapper, signature, or
/// caller-selected fingerprint enters this path.
pub fn build_verified_control_entry(
    mutation: VerifiedSignedMutation,
    endpoint: &ValidatedChatNsid,
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: &TrustedRequestInstant,
    server_fields: CanonicalControlServerFields,
) -> Result<VerifiedControlEntry, AuthPrimitiveError> {
    let kind = ControlEntryKind::from_signed_kind(mutation.kind())
        .ok_or_else(|| AuthPrimitiveError::invalid("mutation is not a control entry kind"))?;
    let extra_wire_fields = CanonicalControlExtraWireFields::empty(kind)?;
    build_verified_control_entry_with_wire_fields(
        mutation,
        endpoint,
        entry_id,
        conversation_id,
        seq,
        received_at,
        server_fields,
        extra_wire_fields,
    )
}

/// Seals a verified mutation for control entry kinds that require closed
/// non-fingerprint wire fields (such as `sequencerReceipt` and
/// `redemptionRequest` on invite-link / join-request control entries).
#[allow(clippy::too_many_arguments)]
pub fn build_verified_control_entry_with_wire_fields(
    mutation: VerifiedSignedMutation,
    endpoint: &ValidatedChatNsid,
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: &TrustedRequestInstant,
    server_fields: CanonicalControlServerFields,
    extra_wire_fields: CanonicalControlExtraWireFields,
) -> Result<VerifiedControlEntry, AuthPrimitiveError> {
    let kind = ControlEntryKind::from_signed_kind(mutation.kind())
        .ok_or_else(|| AuthPrimitiveError::invalid("mutation is not a control entry kind"))?;
    if kind.endpoint() != endpoint.as_str() {
        return Err(AuthPrimitiveError::invalid(
            "control endpoint/signed variant mismatch",
        ));
    }
    finish_verified_control_entry(
        kind,
        entry_id,
        conversation_id,
        seq,
        received_at.as_canonical().clone(),
        server_fields,
        extra_wire_fields,
        mutation,
    )
}

/// Project a public control row and decode its signed mutation without verifying the
/// signature. Returns the kind, the remaining row fields and the canonical mutation.
fn decode_control_row(
    raw_json: &[u8],
) -> Result<
    (
        ControlEntryKind,
        BTreeMap<String, DagValue>,
        CanonicalSignedMutation,
    ),
    AuthPrimitiveError,
> {
    let raw = decode_raw_json(raw_json)?;
    let projected = project_ref("conversationEntry", &raw, false)?;
    let DagValue::Map(mut row) = projected else {
        unreachable!()
    };
    let type_id = match row.remove("$type") {
        Some(DagValue::Text(value)) => value,
        _ => return Err(AuthPrimitiveError::invalid("control row $type")),
    };
    let kind = ControlEntryKind::from_type_id(&type_id)
        .ok_or_else(|| AuthPrimitiveError::invalid("application row is not control authority"))?;
    let mut signed = match row.remove("signedRequest") {
        Some(DagValue::Map(value)) => value,
        _ => return Err(AuthPrimitiveError::invalid("control signedRequest")),
    };
    let body = match signed.remove("body") {
        Some(DagValue::Map(value)) => value,
        _ => return Err(AuthPrimitiveError::invalid("control signed body")),
    };
    let signature: [u8; 64] = match signed.remove("signature") {
        Some(DagValue::Bytes(value)) => value
            .try_into()
            .map_err(|_| AuthPrimitiveError::invalid("control signature length"))?,
        _ => return Err(AuthPrimitiveError::invalid("control signature")),
    };
    if !signed.is_empty() {
        return Err(AuthPrimitiveError::invalid("control signed wrapper fields"));
    }
    let canonical = canonical_from_projected(body, signature, None)?;
    if canonical.kind() != kind.signed_kind() {
        return Err(AuthPrimitiveError::invalid(
            "control row/signed variant mismatch",
        ));
    }
    Ok((kind, row, canonical))
}

/// The signed mutation of a public control row in its wire presentation, without
/// signature verification. Callers bind fields of a row whose device signature is
/// verified separately (`decode_and_verify_control_entry`).
pub fn decode_control_entry_mutation_unverified(
    raw_json: &[u8],
) -> Result<CanonicalSignedMutation, AuthPrimitiveError> {
    decode_control_row(raw_json).map(|(_, _, canonical)| canonical)
}

pub fn decode_and_verify_control_entry(
    raw_json: &[u8],
    historical_public_key: &[u8],
) -> Result<VerifiedControlEntry, AuthPrimitiveError> {
    type VerifiedControlEntryCache =
        std::sync::RwLock<std::collections::HashMap<([u8; 32], [u8; 32]), VerifiedControlEntry>>;
    static VERIFIED_CONTROL_ENTRY_CACHE: std::sync::LazyLock<VerifiedControlEntryCache> =
        std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

    let cache_key = <[u8; 32]>::try_from(historical_public_key)
        .ok()
        .map(|pk| (<[u8; 32]>::from(Sha256::digest(raw_json)), pk));
    if let Some(key) = cache_key {
        if let Some(cached) = VERIFIED_CONTROL_ENTRY_CACHE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .map(VerifiedControlEntry::clone_for_verified_cache)
        {
            return Ok(cached);
        }
    }

    let (kind, mut row, canonical) = decode_control_row(raw_json)?;
    let entry_id = take_uuid(&mut row, "entryId")?;
    let conversation_id = take_uuid(&mut row, "conversationId")?;
    let seq = take_integer(&mut row, "seq")?;
    let received_at = take_timestamp(&mut row, "receivedAt")?;
    let body_conversation = signed_body_conversation_id(&canonical)?;
    if body_conversation != &conversation_id {
        return Err(AuthPrimitiveError::invalid(
            "control row/body conversation mismatch",
        ));
    }
    let mutation = verify_signed_mutation(canonical, historical_public_key)?;
    let mut server_fields = BTreeMap::new();
    for field in kind.server_fields() {
        let value = row
            .remove(*field)
            .ok_or_else(|| AuthPrimitiveError::invalid("missing special control server field"))?;
        server_fields.insert((*field).to_owned(), value);
    }
    for field in kind.optional_server_fields() {
        if let Some(value) = row.remove(*field) {
            server_fields.insert((*field).to_owned(), value);
        }
    }
    let mut extra_wire_fields = BTreeMap::new();
    for field in kind.required_extra_wire_fields() {
        let value = row
            .remove(*field)
            .ok_or_else(|| AuthPrimitiveError::invalid("missing control extra wire field"))?;
        extra_wire_fields.insert((*field).to_owned(), value);
    }
    if !row.is_empty() {
        return Err(AuthPrimitiveError::invalid("extra control row fields"));
    }
    let verified = finish_verified_control_entry(
        kind,
        entry_id,
        conversation_id,
        seq,
        received_at,
        CanonicalControlServerFields {
            kind,
            fields: server_fields,
        },
        CanonicalControlExtraWireFields {
            kind,
            fields: extra_wire_fields,
        },
        mutation,
    )?;
    if let Some(key) = cache_key {
        let mut guard = VERIFIED_CONTROL_ENTRY_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 4_096 {
            guard.clear();
        }
        guard.insert(key, verified.clone_for_verified_cache());
    }
    Ok(verified)
}

/// Re-pair a decoded persisted public control row with the separately retained
/// exact signed wrapper. The public-row decoder deliberately carries no raw
/// wrapper authority; this seam re-verifies the wrapper with the historical
/// key, compares every signed projection field, rebuilds the outer projection
/// from the retained row identity/server fields, and rejects any splice.
pub fn rebind_persisted_control_entry(
    entry: VerifiedControlEntry,
    raw_signed_wrapper: &[u8],
    historical_public_key: &[u8],
) -> Result<VerifiedControlEntry, AuthPrimitiveError> {
    static REBOUND_CONTROL_ENTRY_CACHE: std::sync::LazyLock<
        std::sync::RwLock<std::collections::HashMap<[u8; 32], VerifiedControlEntry>>,
    > = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

    let cache_key = if historical_public_key.len() == 32 {
        let mut h = Sha256::new();
        h.update(b"CATBIRD-REBOUND-CONTROL-ENTRY-V1\0");
        h.update(entry.entry_id.as_bytes());
        h.update(entry.conversation_id.as_bytes());
        h.update(entry.seq.to_be_bytes());
        h.update((entry.received_at.as_str().len() as u32).to_be_bytes());
        h.update(entry.received_at.as_str().as_bytes());
        h.update((entry.outer_control_projection().len() as u64).to_be_bytes());
        h.update(entry.outer_control_projection());
        h.update(entry.outer_control_fingerprint());
        h.update((entry.mutation.canonical_projection().len() as u64).to_be_bytes());
        h.update(entry.mutation.canonical_projection());
        h.update(entry.mutation.signature());
        h.update(entry.mutation.historical_public_key());
        let extra_wire_bytes =
            serde_ipld_dagcbor::to_vec(&DagMapRef(&entry.extra_wire_fields)).unwrap_or_default();
        h.update((extra_wire_bytes.len() as u64).to_be_bytes());
        h.update(&extra_wire_bytes);
        h.update((raw_signed_wrapper.len() as u64).to_be_bytes());
        h.update(raw_signed_wrapper);
        h.update(historical_public_key);
        Some(<[u8; 32]>::from(h.finalize()))
    } else {
        None
    };

    if let Some(key) = cache_key {
        if let Some(cached) = REBOUND_CONTROL_ENTRY_CACHE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .map(VerifiedControlEntry::clone_for_verified_cache)
        {
            return Ok(cached);
        }
    }

    let canonical = decode_historical_signed_mutation(raw_signed_wrapper)?;
    let mutation = verify_signed_mutation(canonical, historical_public_key)?;
    let original = entry.mutation();
    if mutation.kind() != original.kind()
        || mutation.type_id() != original.type_id()
        || mutation.domain() != original.domain()
        || mutation.canonical_projection() != original.canonical_projection()
        || mutation.transcript_bytes() != original.transcript_bytes()
        || mutation.request_digest() != original.request_digest()
        || mutation.signature() != original.signature()
        || mutation.actor_did() != original.actor_did()
        || mutation.actor_device_id() != original.actor_device_id()
        || mutation.key_id() != original.key_id()
        || mutation.auth_generation() != original.auth_generation()
        || mutation.signed_at() != original.signed_at()
        || mutation.historical_public_key() != original.historical_public_key()
        || mutation.accepted_wrapper_bytes() != Some(raw_signed_wrapper)
    {
        return Err(AuthPrimitiveError::invalid(
            "persisted control signed-wrapper splice",
        ));
    }
    let original_outer_projection = entry.fingerprint.canonical_projection().to_vec();
    let original_fingerprint = *entry.outer_control_fingerprint();
    let original_server_fields = serde_ipld_dagcbor::to_vec(&DagMapRef(&entry.server_fields))
        .map_err(|_| AuthPrimitiveError::invalid("persisted control serverFields DAG-CBOR"))?;
    let rebuilt = finish_verified_control_entry(
        entry.kind,
        entry.entry_id,
        entry.conversation_id,
        entry.seq,
        entry.received_at,
        CanonicalControlServerFields {
            kind: entry.kind,
            fields: entry.server_fields,
        },
        CanonicalControlExtraWireFields {
            kind: entry.kind,
            fields: entry.extra_wire_fields,
        },
        mutation,
    )?;
    if rebuilt.outer_control_projection() != original_outer_projection
        || rebuilt.outer_control_fingerprint() != &original_fingerprint
        || rebuilt.server_fields_dag_cbor()? != original_server_fields
    {
        return Err(AuthPrimitiveError::invalid(
            "persisted control outer-row splice",
        ));
    }
    if let Some(key) = cache_key {
        let mut guard = REBOUND_CONTROL_ENTRY_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 4_096 {
            guard.clear();
        }
        guard.insert(key, rebuilt.clone_for_verified_cache());
    }
    Ok(rebuilt)
}

/// A coordinator's `directRequestEntry` whose opening ciphertext was pruned (O7):
/// `redacted_row_json` is the frozen row with
/// `signedRequest.body.artifacts.initialCiphertext` replaced by that ciphertext's
/// 32-byte SHA-256, every other byte unchanged. The sender signature cannot be
/// re-verified without the erased bytes, so the original request digest and outer
/// fingerprint come from the row's immutable columns, and the caller must first
/// bind the redacted body to the sequencer's own signed publication receipt. The
/// historical key still binds the body's key id.
pub fn decode_pruned_direct_request_entry(
    redacted_row_json: &[u8],
    historical_public_key: &[u8],
    request_digest: [u8; 32],
    outer_fingerprint: [u8; 32],
) -> Result<VerifiedControlEntry, AuthPrimitiveError> {
    let (kind, mut row, from_row) = decode_control_row(redacted_row_json)?;
    if kind != ControlEntryKind::DirectRequestPublication {
        return Err(AuthPrimitiveError::invalid("pruned opening kind"));
    }
    let presented: SchemaValue = serde_json::from_slice(redacted_row_json)
        .map_err(|_| AuthPrimitiveError::invalid("pruned opening JSON"))?;
    let wrapper = serde_json::to_vec(&presented["signedRequest"])
        .map_err(|_| AuthPrimitiveError::invalid("pruned opening wrapper"))?;
    let mut canonical = decode_historical_signed_mutation(&wrapper)?;
    if canonical.kind() != SignedMutationKind::DirectRequestPublication
        || canonical.canonical_projection() != from_row.canonical_projection()
        || canonical.signature() != from_row.signature()
    {
        return Err(AuthPrimitiveError::invalid(
            "pruned opening row/wrapper splice",
        ));
    }
    match map_value(
        value_map(map_value(&canonical.body, "artifacts")?)?,
        "initialCiphertext",
    )? {
        DagValue::Bytes(placeholder) if placeholder.len() == 32 => {}
        _ => {
            return Err(AuthPrimitiveError::invalid(
                "pruned opening keeps no ciphertext digest",
            ))
        }
    }
    let historical_public_key: [u8; 32] = historical_public_key
        .try_into()
        .map_err(|_| AuthPrimitiveError::invalid("Ed25519 public key length"))?;
    if &ed25519_key_id(&historical_public_key)? != canonical.key_id() {
        return Err(AuthPrimitiveError::invalid("signed body key ID mismatch"));
    }
    canonical.transcript.request_digest = request_digest;
    let mutation = VerifiedSignedMutation {
        canonical,
        historical_public_key,
    };
    let entry_id = take_uuid(&mut row, "entryId")?;
    let conversation_id = take_uuid(&mut row, "conversationId")?;
    let seq = take_integer(&mut row, "seq")?;
    let received_at = take_timestamp(&mut row, "receivedAt")?;
    let mut server_fields = BTreeMap::new();
    for field in kind.server_fields() {
        let value = row
            .remove(*field)
            .ok_or_else(|| AuthPrimitiveError::invalid("missing special control server field"))?;
        server_fields.insert((*field).to_owned(), value);
    }
    if !row.is_empty() {
        return Err(AuthPrimitiveError::invalid("extra control row fields"));
    }
    let mut entry = finish_verified_control_entry(
        kind,
        entry_id,
        conversation_id,
        seq,
        received_at,
        CanonicalControlServerFields {
            kind,
            fields: server_fields,
        },
        CanonicalControlExtraWireFields::empty(kind)?,
        mutation,
    )?;
    entry.fingerprint.fingerprint = outer_fingerprint;
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
fn finish_verified_control_entry(
    kind: ControlEntryKind,
    entry_id: CanonicalUuidV4,
    conversation_id: CanonicalUuidV4,
    seq: u64,
    received_at: CanonicalTimestamp,
    server_fields: CanonicalControlServerFields,
    extra_wire_fields: CanonicalControlExtraWireFields,
    mutation: VerifiedSignedMutation,
) -> Result<VerifiedControlEntry, AuthPrimitiveError> {
    if !(1..=MAX_SAFE_INTEGER as u64).contains(&seq) {
        return Err(AuthPrimitiveError::invalid("control seq"));
    }
    if mutation.kind() != kind.signed_kind() {
        return Err(AuthPrimitiveError::invalid(
            "control row/signed variant mismatch",
        ));
    }
    if server_fields.kind != kind {
        return Err(AuthPrimitiveError::invalid(
            "control kind/serverFields mismatch",
        ));
    }
    if extra_wire_fields.kind != kind {
        return Err(AuthPrimitiveError::invalid(
            "control kind/extra wire fields mismatch",
        ));
    }
    let required_extra = kind.required_extra_wire_fields();
    if extra_wire_fields.fields.len() != required_extra.len()
        || required_extra
            .iter()
            .any(|field| !extra_wire_fields.fields.contains_key(*field))
    {
        return Err(AuthPrimitiveError::invalid(
            "control required extra wire fields set",
        ));
    }
    if signed_body_conversation_id(&mutation.canonical)? != &conversation_id {
        return Err(AuthPrimitiveError::invalid(
            "control row/body conversation mismatch",
        ));
    }
    if kind == ControlEntryKind::JoinRequestApproved {
        let redemption = match extra_wire_fields.fields.get("redemptionRequest") {
            Some(DagValue::Map(map)) => map,
            _ => {
                return Err(AuthPrimitiveError::invalid(
                    "joinRequestApprovedEntry missing redemptionRequest",
                ))
            }
        };
        let redemption_body = match redemption.get("body") {
            Some(DagValue::Map(map)) => map.clone(),
            _ => {
                return Err(AuthPrimitiveError::invalid(
                    "joinRequestApprovedEntry redemptionRequest body",
                ))
            }
        };
        let redemption_sig: [u8; 64] = match redemption.get("signature") {
            Some(DagValue::Bytes(bytes)) => bytes.as_slice().try_into().map_err(|_| {
                AuthPrimitiveError::invalid(
                    "joinRequestApprovedEntry redemptionRequest signature length",
                )
            })?,
            _ => {
                return Err(AuthPrimitiveError::invalid(
                    "joinRequestApprovedEntry redemptionRequest signature",
                ))
            }
        };
        let canonical_redemption = canonical_from_projected(redemption_body, redemption_sig, None)?;
        if canonical_redemption.kind() != SignedMutationKind::InviteLinkRedemption
            || signed_body_conversation_id(&canonical_redemption)? != &conversation_id
        {
            return Err(AuthPrimitiveError::invalid(
                "joinRequestApprovedEntry redemptionRequest kind or conversation mismatch",
            ));
        }
        let expected_digest = match mutation.canonical.body.get("joinRequestDigest") {
            Some(DagValue::Bytes(bytes)) => bytes.as_slice(),
            _ => {
                return Err(AuthPrimitiveError::invalid(
                    "joinRequestApprovedEntry joinRequestDigest",
                ))
            }
        };
        if canonical_redemption.request_digest().as_slice() != expected_digest {
            return Err(AuthPrimitiveError::invalid(
                "joinRequestApprovedEntry redemptionRequest digest mismatch",
            ));
        }
    }

    let server_fields = server_fields.fields;
    let extra_wire_fields = extra_wire_fields.fields;
    let mut projection = BTreeMap::new();
    projection.insert(
        "entryKind".into(),
        DagValue::Text(kind.type_id().to_owned()),
    );
    projection.insert("entryId".into(), DagValue::Uuid(entry_id.clone()));
    projection.insert(
        "conversationId".into(),
        DagValue::Uuid(conversation_id.clone()),
    );
    projection.insert("seq".into(), DagValue::Integer(seq));
    projection.insert(
        "requestDigest".into(),
        DagValue::Bytes(mutation.request_digest().to_vec()),
    );
    projection.insert(
        "signature".into(),
        DagValue::Bytes(mutation.signature().to_vec()),
    );
    projection.insert("serverFields".into(), DagValue::Map(server_fields.clone()));
    projection.insert(
        "receivedAt".into(),
        DagValue::Timestamp(received_at.clone()),
    );
    let fingerprint = if matches!(
        kind,
        ControlEntryKind::DirectRequestPublication | ControlEntryKind::DirectRequestAcceptance
    ) {
        let mut row = BTreeMap::from([
            ("entryId".to_owned(), DagValue::Uuid(entry_id.clone())),
            (
                "conversationId".to_owned(),
                DagValue::Uuid(conversation_id.clone()),
            ),
            ("seq".to_owned(), DagValue::Integer(seq)),
            (
                "receivedAt".to_owned(),
                DagValue::Timestamp(received_at.clone()),
            ),
            (
                "signedRequest".to_owned(),
                DagValue::Map(BTreeMap::from([
                    (
                        "body".to_owned(),
                        DagValue::Map(mutation.canonical.body.clone()),
                    ),
                    (
                        "signature".to_owned(),
                        DagValue::Bytes(mutation.signature().to_vec()),
                    ),
                ])),
            ),
        ]);
        // Publication receipts are part of its write-time entry hash. An acceptance's
        // independently signed I13 receipt is attached after its legacy commit hash.
        for (name, value) in &server_fields {
            if kind != ControlEntryKind::DirectRequestAcceptance || name != "sequencerReceipt" {
                row.insert(name.clone(), value.clone());
            }
        }
        let canonical_projection = serde_ipld_dagcbor::to_vec(&DagMapRef(&row))
            .map_err(|_| AuthPrimitiveError::invalid("direct entry canonical encoding"))?;
        let domain: &[u8] = match kind {
            ControlEntryKind::DirectRequestPublication => b"CATBIRD-DIRECT-REQUEST-ENTRY\0",
            _ => b"CATBIRD-DIRECT-REQUEST-ACCEPTANCE-ENTRY\0",
        };
        let mut hash = Sha256::new();
        hash.update(domain);
        hash.update(&canonical_projection);
        CanonicalControlFingerprint {
            kind,
            canonical_projection,
            fingerprint: hash.finalize().into(),
        }
    } else {
        control_fingerprint_from_projection(kind, &projection)?
    };
    Ok(VerifiedControlEntry {
        kind,
        entry_id,
        conversation_id,
        seq,
        received_at,
        server_fields,
        extra_wire_fields,
        fingerprint,
        mutation,
    })
}

fn take_uuid(
    map: &mut BTreeMap<String, DagValue>,
    name: &str,
) -> Result<CanonicalUuidV4, AuthPrimitiveError> {
    match map.remove(name) {
        Some(DagValue::Uuid(value)) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("control UUID field")),
    }
}
fn take_integer(
    map: &mut BTreeMap<String, DagValue>,
    name: &str,
) -> Result<u64, AuthPrimitiveError> {
    match map.remove(name) {
        Some(DagValue::Integer(value)) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("control integer field")),
    }
}
fn take_timestamp(
    map: &mut BTreeMap<String, DagValue>,
    name: &str,
) -> Result<CanonicalTimestamp, AuthPrimitiveError> {
    match map.remove(name) {
        Some(DagValue::Timestamp(value)) => Ok(value),
        _ => Err(AuthPrimitiveError::invalid("control timestamp field")),
    }
}
fn signed_body_conversation_id(
    canonical: &CanonicalSignedMutation,
) -> Result<&CanonicalUuidV4, AuthPrimitiveError> {
    if matches!(
        canonical.kind(),
        SignedMutationKind::Creation
            | SignedMutationKind::LeaveCancellation
            | SignedMutationKind::DirectRequestPublication
            | SignedMutationKind::InviteLinkCreate
            | SignedMutationKind::InviteLinkRevoke
            | SignedMutationKind::InviteLinkRedemption
            | SignedMutationKind::JoinRequestApprove
            | SignedMutationKind::JoinRequestReject
            | SignedMutationKind::JoinRequestWithdraw
    ) {
        return Ok(body_uuid(&canonical.body, "conversationId"));
    }
    let coordinate_field = match canonical.kind() {
        SignedMutationKind::Typing => "coordinates",
        _ => "prior",
    };
    let coordinates = value_map(map_value(&canonical.body, coordinate_field)?)?;
    value_uuid(map_value(coordinates, "conversationId")?)
}

impl VerifiedControlEntry {
    pub fn kind(&self) -> ControlEntryKind {
        self.kind
    }
    pub fn entry_id(&self) -> &CanonicalUuidV4 {
        &self.entry_id
    }
    pub fn conversation_id(&self) -> &CanonicalUuidV4 {
        &self.conversation_id
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn received_at(&self) -> &CanonicalTimestamp {
        &self.received_at
    }
    pub fn outer_control_fingerprint(&self) -> &[u8; 32] {
        self.fingerprint.fingerprint()
    }
    pub fn outer_control_projection(&self) -> &[u8] {
        self.fingerprint.canonical_projection()
    }
    pub fn server_fields_dag_cbor(&self) -> Result<Vec<u8>, AuthPrimitiveError> {
        serde_ipld_dagcbor::to_vec(&DagMapRef(&self.server_fields))
            .map_err(|_| AuthPrimitiveError::invalid("control serverFields DAG-CBOR"))
    }
    pub fn server_fields(&self) -> ClosedObjectRef<'_> {
        ClosedObjectRef(&self.server_fields)
    }
    pub fn extra_wire_fields(&self) -> ClosedObjectRef<'_> {
        ClosedObjectRef(&self.extra_wire_fields)
    }
    pub fn mutation(&self) -> &VerifiedSignedMutation {
        &self.mutation
    }
}

/// Strict projection bridge for the closed direct-request transcript module.
pub(crate) fn project_direct_request_contract(
    raw: &[u8],
    name: &str,
    tagged: bool,
) -> Result<Vec<u8>, AuthPrimitiveError> {
    let input = decode_raw_json(raw)?;
    let value = project_ref(name, &input, tagged)?;
    serde_ipld_dagcbor::to_vec(&value)
        .map_err(|_| AuthPrimitiveError::invalid("direct request DAG-CBOR projection"))
}

/// Presentation-only bridge after signature verification. The generated DTO's
/// byte helpers and byte aliases have different JSON forms; the schema owns
/// that distinction. Re-projecting the generated round trip must preserve the
/// complete canonical DAG value, including every signature and exact type tag.
pub(crate) fn decode_direct_request_generated_view<T: serde::de::DeserializeOwned + Serialize>(
    raw: &[u8],
    name: &str,
    tagged: bool,
) -> Result<T, AuthPrimitiveError> {
    if !matches!(name, "directRequestState" | "directRequestWelcomeView") {
        return Err(AuthPrimitiveError::invalid(
            "direct request presentation definition",
        ));
    }
    let canonical = project_ref(name, &decode_raw_json(raw)?, tagged)?;
    let generated = dag_value_generated_json(definition(name)?, &canonical)?;
    let dto: T = serde_json::from_value(generated)
        .map_err(|_| AuthPrimitiveError::invalid("direct request generated view decode"))?;
    let encoded = serde_json::to_value(&dto)
        .map_err(|_| AuthPrimitiveError::invalid("direct request generated view encode"))?;
    let normalized = normalize_generated_response_json(definition(name)?, &encoded)?;
    let round_trip = project_ref(
        name,
        &decode_raw_json(
            &serde_json::to_vec(&normalized)
                .map_err(|_| AuthPrimitiveError::invalid("direct request presentation JSON"))?,
        )?,
        tagged,
    )?;
    let before = serde_ipld_dagcbor::to_vec(&canonical)
        .map_err(|_| AuthPrimitiveError::invalid("direct request original presentation CBOR"))?;
    let after = serde_ipld_dagcbor::to_vec(&round_trip)
        .map_err(|_| AuthPrimitiveError::invalid("direct request generated presentation CBOR"))?;
    if before != after {
        return Err(AuthPrimitiveError::invalid(
            "direct request presentation changed signed material",
        ));
    }
    Ok(dto)
}

pub(crate) fn direct_request_generated_view_wire<T: Serialize>(
    dto: &T,
    name: &str,
    tagged: bool,
) -> Result<SchemaValue, AuthPrimitiveError> {
    if !matches!(name, "directRequestState" | "directRequestWelcomeView") {
        return Err(AuthPrimitiveError::invalid(
            "direct request presentation definition",
        ));
    }
    let generated = serde_json::to_value(dto)
        .map_err(|_| AuthPrimitiveError::invalid("direct request generated view encode"))?;
    let normalized = normalize_generated_response_json(definition(name)?, &generated)?;
    project_ref(
        name,
        &decode_raw_json(
            &serde_json::to_vec(&normalized)
                .map_err(|_| AuthPrimitiveError::invalid("direct request presentation JSON"))?,
        )?,
        tagged,
    )?;
    Ok(normalized)
}

pub(crate) fn validate_direct_request_strict_json(raw: &[u8]) -> Result<(), AuthPrimitiveError> {
    decode_raw_json(raw)?;
    Ok(())
}

impl<'a> DirectRequestPublicationProjection<'a> {
    pub fn body(&self) -> ClosedObjectRef<'a> {
        ClosedObjectRef(&self.0.canonical.body)
    }
}
impl<'a> DirectRequestAcceptanceProjection<'a> {
    pub fn body(&self) -> ClosedObjectRef<'a> {
        ClosedObjectRef(&self.0.canonical.body)
    }
}

#[cfg(test)]
mod request_presentation_tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> SchemaValue {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/direct_request_vectors.json"
        ))
        .unwrap()
    }
    fn body(kind: &str) -> SchemaValue {
        fixture()["signed"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["kind"] == kind)
            .unwrap()["body"]
            .clone()
    }
    fn state(accepted: bool) -> SchemaValue {
        let p = body("Publish");
        let mut state = json!({"requestId":p["requestId"],"senderDid":p["actorDid"],
            "recipientDid":p["recipientDid"],"firstMessageId":p["firstMessageId"],
            "contextHash":p["contextHash"],"preparationDigest":p["preparationDigest"],
            "importUntil":p["importUntil"],"consent":if accepted {"accepted"} else {"incomingPending"}});
        if accepted {
            // Presentation tests deliberately do not mint authority. Live C02
            // independently verifies real native and server signatures.
            state["acceptanceProof"] = json!({"entry":{"seq":2,"entryId":body("Accept")["transitionId"],"conversationId":body("Accept")["prior"]["conversationId"],"receivedAt":body("Accept")["signedAt"],"signedRequest":{
                "body":body("Accept"),"signature":STANDARD.encode([17u8;64])}},
                "receipt":{"body":body("AcceptanceCommit"),"signature":STANDARD.encode([23u8;64])}});
        }
        state
    }
    #[test]
    fn pending_and_accepted_request_views_preserve_all_canonical_binary_material() {
        for accepted in [false, true] {
            let value = state(accepted);
            let raw = serde_json::to_vec(&value).unwrap();
            let typed: chat_dto::DirectRequestState =
                decode_direct_request_generated_view(&raw, "directRequestState", false).unwrap();
            let wire =
                direct_request_generated_view_wire(&typed, "directRequestState", false).unwrap();
            assert_eq!(wire, value);
            assert_eq!(
                typed.context_hash.0.as_slice(),
                STANDARD
                    .decode(value["contextHash"].as_str().unwrap())
                    .unwrap()
            );
            assert_eq!(
                typed.preparation_digest.0.as_slice(),
                STANDARD
                    .decode(value["preparationDigest"].as_str().unwrap())
                    .unwrap()
            );
            if accepted {
                let proof = typed.acceptance_proof.unwrap();
                assert_eq!(
                    proof.entry.signed_request.signature.0.as_slice(),
                    &[17u8; 64]
                );
                assert_eq!(proof.receipt.signature.0.as_slice(), &[23u8; 64]);
            }
        }
    }
    #[test]
    fn tagged_welcome_and_inventory_proof_round_trip_without_binary_changes() {
        let p = body("Publish");
        let welcome = &p["artifacts"]["welcome"];
        let delivery = &welcome["deliveries"][0];
        let view = json!({"$type":"blue.catbird.chat.defs#directRequestWelcomeView",
            "welcomeId":p["requestId"],"conversationId":p["conversationId"],
            "transitionSeq":1,"coordinates":p["next"],"status":"pending",
            "opaqueWelcome":welcome["opaqueWelcome"],"sha256":welcome["sha256"],
            "recipientDid":delivery["recipientDid"],"recipientDeviceId":delivery["recipientDeviceId"],
            "provenance":delivery["provenance"]});
        type Welcome = chat_dto::get_pending_welcomes::OutputItems;
        let typed: Welcome = decode_direct_request_generated_view(
            &serde_json::to_vec(&view).unwrap(),
            "directRequestWelcomeView",
            true,
        )
        .unwrap();
        assert_eq!(
            direct_request_generated_view_wire(&typed, "directRequestWelcomeView", true).unwrap(),
            view
        );
        let mut changed = view.clone();
        changed["$type"] = json!("blue.catbird.chat.defs#welcomeView");
        assert!(decode_direct_request_generated_view::<Welcome>(
            &serde_json::to_vec(&changed).unwrap(),
            "directRequestWelcomeView",
            true
        )
        .is_err());
        let value = state(true);
        let typed: chat_dto::DirectRequestState = decode_direct_request_generated_view(
            &serde_json::to_vec(&value).unwrap(),
            "directRequestState",
            false,
        )
        .unwrap();
        let inventory =
            crate::chat_protocol::read_projection::encode_canonical_generated_chat_json_v1(
                &typed,
                "blue.catbird.chat.defs#directRequestState",
            )
            .unwrap();
        let reparsed: chat_dto::DirectRequestState =
            decode_direct_request_generated_view(inventory.bytes(), "directRequestState", false)
                .unwrap();
        assert_eq!(
            direct_request_generated_view_wire(&reparsed, "directRequestState", false).unwrap(),
            value
        );
    }

    #[test]
    fn request_view_bridge_rejects_unknown_or_changed_signed_type() {
        for bad_type in ["blue.catbird.chat.defs#directRequestGrantBody", "unknown"] {
            let mut value = state(true);
            value["acceptanceProof"]["entry"]["signedRequest"]["body"]["$type"] = json!(bad_type);
            assert!(
                decode_direct_request_generated_view::<chat_dto::DirectRequestState>(
                    &serde_json::to_vec(&value).unwrap(),
                    "directRequestState",
                    false
                )
                .is_err()
            );
        }
        let mut value = state(true);
        value["acceptanceProof"]["extra"] = json!(true);
        assert!(
            decode_direct_request_generated_view::<chat_dto::DirectRequestState>(
                &serde_json::to_vec(&value).unwrap(),
                "directRequestState",
                false
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_entry_kind_matches_all_twenty_one_definitions() {
        assert_eq!(CleanEntryKind::ALL.len(), 23);
        for kind in CleanEntryKind::ALL {
            let type_id = kind.type_id();
            assert!(type_id.starts_with("blue.catbird.chat.defs#"));
            assert_eq!(CleanEntryKind::from_type_id(type_id), Some(kind));
        }
        assert_eq!(
            CleanEntryKind::Application.type_id(),
            APPLICATION_ENTRY_TYPE_ID
        );
        for control in ControlEntryKind::ALL {
            assert_eq!(
                CleanEntryKind::from_control_kind(control).type_id(),
                control.type_id()
            );
        }

        assert_eq!(CleanEntryKind::from_type_id("invalid"), None);
        assert_eq!(CleanEntryKind::from_type_id("applicationEntry"), None);
    }

    #[test]
    fn c2_clean_entry_kind_receipt_requirement_and_type_ids() {
        for kind in CleanEntryKind::ALL {
            assert_eq!(
                kind.requires_sequencer_receipt(),
                kind != CleanEntryKind::AccountDeletion,
                "{kind:?}"
            );
        }
    }

    fn sign_test_wrapper(body: &serde_json::Value, key: &ed25519_dalek::SigningKey) -> Vec<u8> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use ed25519_dalek::Signer as _;

        let mut wrapper = serde_json::json!({
            "body": body,
            "signature": STANDARD.encode([0_u8; 64]),
        });
        let unsigned = serde_json::to_vec(&wrapper).unwrap();
        let canonical = decode_canonical_signed_mutation(&unsigned).unwrap();
        let sig = key.sign(canonical.transcript_bytes());
        wrapper["signature"] = serde_json::json!(STANDARD.encode(sig.to_bytes()));
        serde_json::to_vec(&wrapper).unwrap()
    }

    fn sample_prior_json(conversation_id: uuid::Uuid) -> serde_json::Value {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        serde_json::json!({
            "conversationId": conversation_id,
            "generation": 0,
            "stateVersion": 2,
            "groupId": STANDARD.encode([0x11_u8; 32]),
            "epoch": 2,
            "groupContextHash": STANDARD.encode([0x22_u8; 32]),
            "confirmationTag": STANDARD.encode([0x33_u8; 32]),
            "lifecycle": "active",
        })
    }

    fn sample_reset_activation_body(
        actor_did: &str,
        actor_device_id: uuid::Uuid,
        actor_key_id: &str,
        signing_key: &ed25519_dalek::SigningKey,
        new_sequencer_did: Option<&str>,
        new_sequencer_term: Option<u64>,
    ) -> serde_json::Value {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use sha2::{Digest as _, Sha256};

        let convo_id = uuid::Uuid::new_v4();
        let transition_id = uuid::Uuid::new_v4();
        let reset_request_id = uuid::Uuid::new_v4();
        let prior = sample_prior_json(convo_id);
        let mut retired = prior.clone();
        retired["stateVersion"] = serde_json::json!(3);
        retired["lifecycle"] = serde_json::json!("superseded");
        let group_info = [0x44_u8; 32];
        let ciphertext = [0x55_u8; 16];
        let mut body = serde_json::json!({
            "$type": "blue.catbird.chat.defs#resetActivationBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-ACTIVATE\u{0000}",
            "resetRequestId": reset_request_id,
            "transitionId": transition_id,
            "conversationKind": "group",
            "actorDid": actor_did,
            "actorDeviceId": actor_device_id,
            "keyId": actor_key_id,
            "authGeneration": 1,
            "prior": prior,
            "retired": retired,
            "successor": {
                "conversationId": convo_id,
                "generation": 1,
                "stateVersion": 0,
                "groupId": STANDARD.encode([0x66_u8; 32]),
                "epoch": 0,
                "groupContextHash": STANDARD.encode([0x77_u8; 32]),
                "confirmationTag": STANDARD.encode([0x88_u8; 32]),
                "lifecycle": "active",
            },
            "manifest": {
                "participants": [
                    { "userDid": actor_did, "status": "active", "role": "admin" }
                ],
                "actorLeaf": {
                    "userDid": actor_did,
                    "deviceId": actor_device_id,
                    "leafOrigin": "genesis",
                },
            },
            "genesisGroupInfo": {
                "framing": "mlsMessage",
                "contentType": "groupInfo",
                "bytes": STANDARD.encode(group_info),
                "sha256": STANDARD.encode(Sha256::digest(group_info)),
            },
            "metadataSnapshot": {
                "coordinate": {
                    "conversationId": STANDARD.encode(convo_id.as_bytes()),
                    "generation": 1,
                    "groupId": STANDARD.encode([0x66_u8; 32]),
                    "epoch": 0,
                    "groupContextHash": STANDARD.encode([0x77_u8; 32]),
                    "confirmationTag": STANDARD.encode([0x88_u8; 32]),
                },
                "originTransitionId": transition_id,
                "metadataVersion": 2,
                "nonce": STANDARD.encode([0x99_u8; 12]),
                "ciphertext": STANDARD.encode(ciphertext),
                "ciphertextSha256": STANDARD.encode(Sha256::digest(ciphertext)),
                "ciphertextSize": ciphertext.len(),
                "authorProof": {
                    "authorDid": actor_did,
                    "authorDeviceId": actor_device_id,
                    "authorKeyId": actor_key_id,
                    "signaturePublicKey": STANDARD.encode(signing_key.verifying_key().to_bytes()),
                    "authGenerationAtOrigin": 1,
                    "originTransitionId": transition_id,
                    "originSeq": 4,
                    "roleAtOrigin": "admin",
                    "deviceStatusAtOrigin": "active",
                },
            },
            "idempotencyKey": transition_id,
            "signedAt": "2026-12-15T07:00:00.000Z",
        });
        if let Some(did) = new_sequencer_did {
            body["newSequencerDid"] = serde_json::json!(did);
        }
        if let Some(term) = new_sequencer_term {
            body["newSequencerTerm"] = serde_json::json!(term);
        }
        body
    }

    #[test]
    fn p2_5a_reset_request_and_activation_migration_projections_decode_valid_fields() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x42_u8; 32]);
        let pk = key.verifying_key().to_bytes();
        let key_id = ed25519_key_id(&pk).unwrap().as_str().to_owned();
        let actor_did = "did:plc:p25aunitactoraaaaaaaaaaa";
        let actor_device_id = uuid::Uuid::new_v4();
        let convo_id = uuid::Uuid::new_v4();
        let req_id = uuid::Uuid::new_v4();
        let target_ds = "did:web:beta.p2-5a.example.com";

        let req_body = serde_json::json!({
            "$type": "blue.catbird.chat.defs#resetRequestBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
            "resetRequestId": req_id,
            "idempotencyKey": req_id,
            "actorDid": actor_did,
            "actorDeviceId": actor_device_id,
            "keyId": key_id,
            "authGeneration": 1,
            "prior": sample_prior_json(convo_id),
            "reason": "manualRecovery",
            "newSequencerDid": target_ds,
            "signedAt": "2026-12-15T07:00:00.000Z",
        });
        let req_bytes = sign_test_wrapper(&req_body, &key);
        let canonical_req = decode_canonical_signed_mutation(&req_bytes).unwrap();
        assert_eq!(
            canonical_req.reset_new_sequencer_did().map(BareDid::as_str),
            Some(target_ds)
        );
        assert_eq!(canonical_req.reset_new_sequencer_term(), None);
        let verified_req = decode_and_verify_signed_mutation(&req_bytes, &pk).unwrap();
        match verified_req.projection() {
            VerifiedMutationProjection::ResetRequest(proj) => {
                assert_eq!(
                    proj.new_sequencer_did().map(BareDid::as_str),
                    Some(target_ds)
                );
            }
            _ => panic!("expected ResetRequest projection"),
        }

        let act_body = sample_reset_activation_body(
            actor_did,
            actor_device_id,
            &key_id,
            &key,
            Some(target_ds),
            Some(1),
        );
        let act_bytes = sign_test_wrapper(&act_body, &key);
        let canonical_act = decode_canonical_signed_mutation(&act_bytes).unwrap();
        assert_eq!(
            canonical_act.reset_new_sequencer_did().map(BareDid::as_str),
            Some(target_ds)
        );
        assert_eq!(canonical_act.reset_new_sequencer_term(), Some(1));
        let verified_act = decode_and_verify_signed_mutation(&act_bytes, &pk).unwrap();
        match verified_act.projection() {
            VerifiedMutationProjection::ResetActivation(proj) => {
                assert_eq!(
                    proj.new_sequencer_did().map(BareDid::as_str),
                    Some(target_ds)
                );
                assert_eq!(proj.new_sequencer_term(), Some(1));
            }
            _ => panic!("expected ResetActivation projection"),
        }
    }

    #[test]
    fn p2_5a_reset_activation_rejects_half_present_migration_pair() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let key = ed25519_dalek::SigningKey::from_bytes(&[0x43_u8; 32]);
        let pk = key.verifying_key().to_bytes();
        let key_id = ed25519_key_id(&pk).unwrap().as_str().to_owned();
        let actor_did = "did:plc:p25aunitactorbbbbbbbbbbb";
        let actor_device_id = uuid::Uuid::new_v4();

        for (did, term) in [
            (Some("did:web:beta.p2-5a.example.com"), None),
            (None, Some(1)),
        ] {
            let body =
                sample_reset_activation_body(actor_did, actor_device_id, &key_id, &key, did, term);
            let wrapper = serde_json::to_vec(&serde_json::json!({
                "body": body,
                "signature": STANDARD.encode([0_u8; 64]),
            }))
            .unwrap();
            assert!(
                decode_canonical_signed_mutation(&wrapper).is_err(),
                "half-present pair ({did:?}, {term:?}) must fail closed"
            );
            assert!(
                decode_and_verify_signed_mutation(&wrapper, &pk).is_err(),
                "half-present pair ({did:?}, {term:?}) must fail closed in verify"
            );
        }
    }

    #[test]
    fn p2_5a_reset_migration_rejects_zero_term_and_fragment_did() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let key = ed25519_dalek::SigningKey::from_bytes(&[0x44_u8; 32]);
        let pk = key.verifying_key().to_bytes();
        let key_id = ed25519_key_id(&pk).unwrap().as_str().to_owned();
        let actor_did = "did:plc:p25aunitactorccccccccccc";
        let actor_device_id = uuid::Uuid::new_v4();

        // Zero term on resetActivationBody must fail closed.
        let zero_term = sample_reset_activation_body(
            actor_did,
            actor_device_id,
            &key_id,
            &key,
            Some("did:web:beta.p2-5a.example.com"),
            Some(0),
        );
        let wrapper = serde_json::to_vec(&serde_json::json!({
            "body": zero_term,
            "signature": STANDARD.encode([0_u8; 64]),
        }))
        .unwrap();
        assert!(decode_canonical_signed_mutation(&wrapper).is_err());

        // Fragment DID on resetActivationBody must fail closed.
        let frag_act = sample_reset_activation_body(
            actor_did,
            actor_device_id,
            &key_id,
            &key,
            Some("did:web:beta.p2-5a.example.com#atproto_mls"),
            Some(1),
        );
        let wrapper = serde_json::to_vec(&serde_json::json!({
            "body": frag_act,
            "signature": STANDARD.encode([0_u8; 64]),
        }))
        .unwrap();
        assert!(decode_canonical_signed_mutation(&wrapper).is_err());

        // Fragment DID on resetRequestBody must fail closed.
        let convo_id = uuid::Uuid::new_v4();
        let req_id = uuid::Uuid::new_v4();
        let frag_req = serde_json::json!({
            "$type": "blue.catbird.chat.defs#resetRequestBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-REQUEST\u{0000}",
            "resetRequestId": req_id,
            "idempotencyKey": req_id,
            "actorDid": actor_did,
            "actorDeviceId": actor_device_id,
            "keyId": key_id,
            "authGeneration": 1,
            "prior": sample_prior_json(convo_id),
            "reason": "manualRecovery",
            "newSequencerDid": "did:web:beta.p2-5a.example.com#atproto_mls",
            "signedAt": "2026-12-15T07:00:00.000Z",
        });
        let wrapper = serde_json::to_vec(&serde_json::json!({
            "body": frag_req,
            "signature": STANDARD.encode([0_u8; 64]),
        }))
        .unwrap();
        assert!(decode_canonical_signed_mutation(&wrapper).is_err());
    }
}
