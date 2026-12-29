//! Deterministic, zero-DOM binary `serde` codec for `CBPGSNAP` v4 records.
//!
//! OpenMLS `MemoryStorage` serializes `TreeSync`, `GroupContext`,
//! `InterimTranscriptHash`, and `ConfirmationTag` via `serde_json`, which expands
//! every `Vec<u8>` (1,216-byte XWing keys, credentials, signatures) into JSON
//! integer arrays (`[12,34,255,...]`, ~3.5x size bloat) and requires full JSON
//! DOM/lexer overhead on every commit.
//!
//! This codec encodes the exact structured `serde` data model in big-endian
//! binary form with zero type tags and 1 byte per `u8`, shrinking a 1,000-leaf
//! snapshot from ~14 MiB JSON to ~3 MiB raw binary with zero JSON allocations.
//! Every sequence/map/byte length is checked against remaining input bytes
//! before allocation, and trailing bytes are rejected.

use std::fmt;

use serde::{
    de::{
        self, DeserializeOwned, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess,
        Visitor,
    },
    ser::{
        self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
        SerializeTuple, SerializeTupleStruct, SerializeTupleVariant,
    },
};
use thiserror::Error;

const MAX_NESTING_DEPTH: usize = 64;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum BinarySerdeError {
    #[error("binary serde error: {0}")]
    Message(String),
    #[error("unexpected end of binary input")]
    UnexpectedEof,
    #[error("trailing bytes after binary value")]
    TrailingBytes,
    #[error("invalid boolean byte {0}")]
    InvalidBool(u8),
    #[error("invalid option tag {0}")]
    InvalidOptionTag(u8),
    #[error("invalid unicode scalar {0:#x}")]
    InvalidChar(u32),
    #[error("invalid UTF-8 string")]
    InvalidUtf8,
    #[error("length exceeds u32 or remaining buffer")]
    LengthOutOfRange,
    #[error("maximum nesting depth exceeded")]
    DepthExceeded,
    #[error("indeterminate-length sequence or map is unsupported")]
    MissingLength,
    #[error("self-describing deserialization is unsupported")]
    UnsupportedSelfDescribing,
}

impl ser::Error for BinarySerdeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::Message(msg.to_string())
    }
}

impl de::Error for BinarySerdeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::Message(msg.to_string())
    }
}

pub(crate) fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, BinarySerdeError> {
    let mut serializer = BinarySerializer {
        out: Vec::new(),
        depth: 0,
    };
    value.serialize(&mut serializer)?;
    Ok(serializer.out)
}

pub(crate) fn from_slice<T: DeserializeOwned>(input: &[u8]) -> Result<T, BinarySerdeError> {
    let mut deserializer = BinaryDeserializer {
        input,
        offset: 0,
        depth: 0,
    };
    let value = T::deserialize(&mut deserializer)?;
    if deserializer.offset != deserializer.input.len() {
        return Err(BinarySerdeError::TrailingBytes);
    }
    Ok(value)
}

struct BinarySerializer {
    out: Vec<u8>,
    depth: usize,
}

impl BinarySerializer {
    fn push_len(&mut self, len: usize) -> Result<(), BinarySerdeError> {
        let len = u32::try_from(len).map_err(|_| BinarySerdeError::LengthOutOfRange)?;
        self.out.extend_from_slice(&len.to_be_bytes());
        Ok(())
    }

    fn enter(&mut self) -> Result<(), BinarySerdeError> {
        if self.depth >= MAX_NESTING_DEPTH {
            return Err(BinarySerdeError::DepthExceeded);
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

impl<'a> ser::Serializer for &'a mut BinarySerializer {
    type Ok = ();
    type Error = BinarySerdeError;

    type SerializeSeq = CompoundSerializer<'a>;
    type SerializeTuple = CompoundSerializer<'a>;
    type SerializeTupleStruct = CompoundSerializer<'a>;
    type SerializeTupleVariant = CompoundSerializer<'a>;
    type SerializeMap = CompoundSerializer<'a>;
    type SerializeStruct = CompoundSerializer<'a>;
    type SerializeStructVariant = CompoundSerializer<'a>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<(), Self::Error> {
        self.out.push(u8::from(v));
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Result<(), Self::Error> {
        self.out.push(v as u8);
        Ok(())
    }

    fn serialize_i16(self, v: i16) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_i32(self, v: i32) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_i64(self, v: i64) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_i128(self, v: i128) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_u8(self, v: u8) -> Result<(), Self::Error> {
        self.out.push(v);
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_u128(self, v: u128) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_f32(self, v: f32) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(())
    }

    fn serialize_f64(self, v: f64) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(())
    }

    fn serialize_char(self, v: char) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&u32::from(v).to_be_bytes());
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Result<(), Self::Error> {
        self.push_len(v.len())?;
        self.out.extend_from_slice(v.as_bytes());
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), Self::Error> {
        self.push_len(v.len())?;
        self.out.extend_from_slice(v);
        Ok(())
    }

    fn serialize_none(self) -> Result<(), Self::Error> {
        self.out.push(0);
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
        self.out.push(1);
        self.enter()?;
        let res = value.serialize(&mut *self);
        self.leave();
        res
    }

    fn serialize_unit(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Self::Error> {
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&variant_index.to_be_bytes());
        Ok(())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.enter()?;
        let res = value.serialize(&mut *self);
        self.leave();
        res
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.out.extend_from_slice(&variant_index.to_be_bytes());
        self.enter()?;
        let res = value.serialize(&mut *self);
        self.leave();
        res
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        let len = len.ok_or(BinarySerdeError::MissingLength)?;
        self.push_len(len)?;
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        self.out.extend_from_slice(&variant_index.to_be_bytes());
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        let len = len.ok_or(BinarySerdeError::MissingLength)?;
        self.push_len(len)?;
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        self.out.extend_from_slice(&variant_index.to_be_bytes());
        self.enter()?;
        Ok(CompoundSerializer { ser: self })
    }
}

struct CompoundSerializer<'a> {
    ser: &'a mut BinarySerializer,
}

impl SerializeSeq for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

impl SerializeTuple for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

impl SerializeTupleStruct for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

impl SerializeTupleVariant for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

impl SerializeMap for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        key.serialize(&mut *self.ser)
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

impl SerializeStruct for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

impl SerializeStructVariant for CompoundSerializer<'_> {
    type Ok = ();
    type Error = BinarySerdeError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(&mut *self.ser)
    }

    fn end(self) -> Result<(), Self::Error> {
        self.ser.leave();
        Ok(())
    }
}

struct BinaryDeserializer<'de> {
    input: &'de [u8],
    offset: usize,
    depth: usize,
}

impl<'de> BinaryDeserializer<'de> {
    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    fn take(&mut self, len: usize) -> Result<&'de [u8], BinarySerdeError> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.input.len())
            .ok_or(BinarySerdeError::UnexpectedEof)?;
        let slice = &self.input[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], BinarySerdeError> {
        self.take(N)?
            .try_into()
            .map_err(|_| BinarySerdeError::UnexpectedEof)
    }

    fn take_u32(&mut self) -> Result<u32, BinarySerdeError> {
        Ok(u32::from_be_bytes(self.take_array::<4>()?))
    }

    fn take_bounded_len(&mut self) -> Result<usize, BinarySerdeError> {
        let len =
            usize::try_from(self.take_u32()?).map_err(|_| BinarySerdeError::LengthOutOfRange)?;
        if len > self.remaining() {
            return Err(BinarySerdeError::UnexpectedEof);
        }
        Ok(len)
    }

    fn enter(&mut self) -> Result<(), BinarySerdeError> {
        if self.depth >= MAX_NESTING_DEPTH {
            return Err(BinarySerdeError::DepthExceeded);
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

impl<'de> de::Deserializer<'de> for &mut BinaryDeserializer<'de> {
    type Error = BinarySerdeError;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
        Err(BinarySerdeError::UnsupportedSelfDescribing)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.take_array::<1>()?[0] {
            0 => visitor.visit_bool(false),
            1 => visitor.visit_bool(true),
            other => Err(BinarySerdeError::InvalidBool(other)),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i8(self.take_array::<1>()?[0] as i8)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i16(i16::from_be_bytes(self.take_array::<2>()?))
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i32(i32::from_be_bytes(self.take_array::<4>()?))
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(i64::from_be_bytes(self.take_array::<8>()?))
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i128(i128::from_be_bytes(self.take_array::<16>()?))
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u8(self.take_array::<1>()?[0])
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u16(u16::from_be_bytes(self.take_array::<2>()?))
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u32(self.take_u32()?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(u64::from_be_bytes(self.take_array::<8>()?))
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u128(u128::from_be_bytes(self.take_array::<16>()?))
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_f32(f32::from_bits(self.take_u32()?))
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_f64(f64::from_bits(u64::from_be_bytes(self.take_array::<8>()?)))
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let code = self.take_u32()?;
        let ch = char::from_u32(code).ok_or(BinarySerdeError::InvalidChar(code))?;
        visitor.visit_char(ch)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let len = self.take_bounded_len()?;
        let bytes = self.take(len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| BinarySerdeError::InvalidUtf8)?;
        visitor.visit_borrowed_str(s)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let len = self.take_bounded_len()?;
        let bytes = self.take(len)?;
        visitor.visit_borrowed_bytes(bytes)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.take_array::<1>()?[0] {
            0 => visitor.visit_none(),
            1 => {
                self.enter()?;
                let res = visitor.visit_some(&mut *self);
                self.leave();
                res
            }
            other => Err(BinarySerdeError::InvalidOptionTag(other)),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.enter()?;
        let res = visitor.visit_newtype_struct(&mut *self);
        self.leave();
        res
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let len =
            usize::try_from(self.take_u32()?).map_err(|_| BinarySerdeError::LengthOutOfRange)?;
        // Note: a sequence of zero-sized units could have `len > remaining()`,
        // so bound only by a sanity ceiling (16M elements) and let `take()` catch
        // non-ZST EOF, while capping size_hint at `remaining()`.
        if len > 16_777_216 {
            return Err(BinarySerdeError::LengthOutOfRange);
        }
        self.enter()?;
        let res = visitor.visit_seq(FixedSeqAccess {
            de: &mut *self,
            remaining: len,
        });
        self.leave();
        res
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.enter()?;
        let res = visitor.visit_seq(FixedSeqAccess {
            de: &mut *self,
            remaining: len,
        });
        self.leave();
        res
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let len =
            usize::try_from(self.take_u32()?).map_err(|_| BinarySerdeError::LengthOutOfRange)?;
        if len > 16_777_216 {
            return Err(BinarySerdeError::LengthOutOfRange);
        }
        self.enter()?;
        let res = visitor.visit_map(FixedMapAccess {
            de: &mut *self,
            remaining: len,
        });
        self.leave();
        res
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_tuple(fields.len(), visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.enter()?;
        let res = visitor.visit_enum(BinaryEnumAccess { de: &mut *self });
        self.leave();
        res
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_u32(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(BinarySerdeError::UnsupportedSelfDescribing)
    }
}

struct FixedSeqAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
}

impl<'de> SeqAccess<'de> for FixedSeqAccess<'_, 'de> {
    type Error = BinarySerdeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining.min(self.de.remaining()))
    }
}

struct FixedMapAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
}

impl<'de> MapAccess<'de> for FixedMapAccess<'_, 'de> {
    type Error = BinarySerdeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        seed.deserialize(&mut *self.de)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining.min(self.de.remaining()))
    }
}

struct BinaryEnumAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
}

impl<'de> EnumAccess<'de> for BinaryEnumAccess<'_, 'de> {
    type Error = BinarySerdeError;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let val = seed.deserialize(&mut *self.de)?;
        Ok((val, self))
    }
}

impl<'de> VariantAccess<'de> for BinaryEnumAccess<'_, 'de> {
    type Error = BinarySerdeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(&mut *self.de)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        de::Deserializer::deserialize_tuple(&mut *self.de, len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        de::Deserializer::deserialize_tuple(&mut *self.de, fields.len(), visitor)
    }
}
